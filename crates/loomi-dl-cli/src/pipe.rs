use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use loomi_dl_core::bt_engine::{BtInspectRequest, BtSource};
use loomi_dl_core::models::{
    AuthSessionKind, PluginUpdateRequest, SettingsPatch, StagingNoticeStatus, TaskState,
};
use loomi_dl_core::stream_engine::StreamInspectRequest;
use loomi_dl_core::{
    CreateTaskRequest, DetectRequest, EngineCore, ErrorCode, LoomiError, LoomiResult,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::build_engine;
use crate::cli::{GlobalArgs, PipeArgs};

fn default_params_object() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Debug, Deserialize)]
struct PipeRequest {
    id: String,
    method: String,
    #[serde(default = "default_params_object")]
    params: Value,
}

/// Runs headless `stdin`/`stdout` NDJSON IPC daemon mode (`spec.md` §4.1–§4.2).
/// Guarantees serialized single-line writes to `stdout` so responses and events never interleave.
pub async fn run_pipe(global: &GlobalArgs, args: &PipeArgs) -> Result<u8, LoomiError> {
    let overrides = global.to_overrides(None, args.allow_loopback_downloads);
    let (_lock, engine) = build_engine(&overrides).await?;

    let (out_tx, mut out_rx) = mpsc::channel::<String>(512);

    // Single dedicated stdout writer ensures atomic line framing.
    let writer_handle = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = out_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    // Forward all 7 EngineEvent variants to stdout.
    let mut rx_events = engine.events.subscribe();
    let event_tx = out_tx.clone();
    let event_cancel = engine.root_cancel().clone();
    let event_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = event_cancel.cancelled() => break,
                ev = rx_events.recv() => match ev {
                    Ok(event) => {
                        if let Ok(line) = serde_json::to_string(&event) {
                            let _ = event_tx.send(line).await;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    });

    // Emit `ready` immediately after engine startup.
    let plugins_count = engine.plugin_list().await.map(|v| v.len()).unwrap_or(0);
    if let Ok(ready_line) = serde_json::to_string(&engine.ready_event(plugins_count)) {
        let _ = out_tx.send(ready_line).await;
    }

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut shutdown_requested = false;
    let mut shutdown_deadline: Option<tokio::time::Instant> = None;
    let mut in_flight = tokio::task::JoinSet::new();

    loop {
        let next = tokio::select! {
            _ = engine.root_cancel().cancelled() => {
                shutdown_requested = true;
                break;
            }
            line_res = lines.next_line() => line_res,
        };
        let Ok(Some(line)) = next else {
            // EOF on stdin triggers graceful shutdown and lock release.
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: PipeRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let err_line = json!({
                    "id": "",
                    "ok": false,
                    "error": LoomiError::new(ErrorCode::InvalidArgument, format!("invalid JSON request: {err}")).to_detail(),
                });
                let _ = out_tx.send(err_line.to_string()).await;
                continue;
            }
        };

        if req.id.trim().is_empty() {
            let err_line = json!({
                "id": "",
                "ok": false,
                "error": LoomiError::new(ErrorCode::InvalidArgument, "request 'id' must not be empty").to_detail(),
            });
            let _ = out_tx.send(err_line.to_string()).await;
            continue;
        }
        if !req.params.is_object() {
            let err_line = json!({
                "id": req.id,
                "ok": false,
                "error": LoomiError::new(ErrorCode::InvalidArgument, "request 'params' must be a JSON object").to_detail(),
            });
            let _ = out_tx.send(err_line.to_string()).await;
            continue;
        }

        if req.method == "shutdown" {
            // Share a single 5s shutdown deadline across request drain, engine shutdown, and writer flush.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            shutdown_deadline = Some(deadline);
            let drain_cap = Duration::from_secs(2)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            let drain_fut = async { while in_flight.join_next().await.is_some() {} };
            let _ = tokio::time::timeout(drain_cap, drain_fut).await;
            let resp = json!({ "id": req.id, "ok": true, "data": { "shuttingDown": true } });
            let _ = out_tx.send(resp.to_string()).await;
            shutdown_requested = true;
            break;
        }

        // Reap completed handles to keep JoinSet memory bounded in long-lived sessions.
        while in_flight.try_join_next().is_some() {}

        let eng = engine.clone();
        let tx = out_tx.clone();
        in_flight.spawn(async move {
            let envelope = match dispatch_pipe(&eng, &req.method, req.params).await {
                Ok(data) => json!({ "id": req.id, "ok": true, "data": data }),
                Err(err) => json!({ "id": req.id, "ok": false, "error": err.to_detail() }),
            };
            let _ = tx.send(envelope.to_string()).await;
        });
    }

    let was_interrupted = engine.root_cancel().is_cancelled() && !shutdown_requested;
    let deadline =
        shutdown_deadline.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(5));
    engine
        .shutdown(deadline.saturating_duration_since(tokio::time::Instant::now()))
        .await;
    event_handle.abort();
    drop(out_tx);
    let writer_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let _ = tokio::time::timeout(writer_rem, writer_handle).await;

    if was_interrupted {
        Ok(ErrorCode::Interrupted.exit_code())
    } else {
        Ok(0)
    }
}

async fn dispatch_pipe(
    engine: &Arc<EngineCore>,
    method: &str,
    params: Value,
) -> LoomiResult<Value> {
    match method {
        "ping" => Ok(json!({ "pong": true })),
        "detect" => {
            let req: DetectRequest = serde_json::from_value(params).map_err(|e| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid detect params: {e}"),
                )
            })?;
            Ok(serde_json::to_value(engine.detect(&req).await?)?)
        }
        "tasks.create" => {
            let req: CreateTaskRequest = serde_json::from_value(params).map_err(|e| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid tasks.create params: {e}"),
                )
            })?;
            Ok(serde_json::to_value(engine.create_task(req).await?)?)
        }
        "tasks.list" => {
            let cursor = opt_str(&params, "cursor")?;
            let limit = opt_usize(&params, "limit")?;
            let batch_id = opt_str_nonempty(&params, "batchId")?;
            let status = match params.get("status") {
                None | Some(Value::Null) => None,
                Some(Value::String(v)) => Some(TaskState::from_db_str(v).ok_or_else(|| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid task status '{v}'"),
                    )
                })?),
                Some(_) => {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "'status' must be a string",
                    ));
                }
            };
            Ok(serde_json::to_value(engine.list_tasks(
                cursor.as_deref(),
                limit,
                batch_id.as_deref(),
                status,
            )?)?)
        }
        "tasks.get" => {
            let id = req_str(&params, "taskId")?;
            Ok(serde_json::to_value(engine.get_task(&id)?)?)
        }
        "tasks.pause" => {
            let ids = req_str_vec(&params, "taskIds")?;
            Ok(serde_json::to_value(engine.pause_tasks(&ids).await)?)
        }
        "tasks.cancel" => {
            let ids = req_str_vec(&params, "taskIds")?;
            Ok(serde_json::to_value(engine.cancel_tasks(&ids).await)?)
        }
        "tasks.resume" => {
            let ids = req_str_vec(&params, "taskIds")?;
            let confirm = opt_bool(&params, "confirmRestart")?;
            let new_dir = opt_str_nonempty(&params, "newSaveDir")?;
            let new_code = opt_str_nonempty(&params, "newAccessCode")?;
            Ok(serde_json::to_value(
                engine
                    .resume_tasks(&ids, confirm, new_dir.as_deref(), new_code.as_deref())
                    .await?,
            )?)
        }
        "tasks.remove" => {
            let ids = req_str_vec(&params, "taskIds")?;
            let delete_files = opt_bool(&params, "deleteFiles")?;
            Ok(serde_json::to_value(
                engine.remove_tasks(&ids, delete_files).await,
            )?)
        }
        "tasks.confirm_staging" => {
            let id = req_str(&params, "taskId")?;
            let allow = req_bool(&params, "allow")?;
            let remember = req_bool(&params, "rememberForAccount")?;
            Ok(serde_json::to_value(
                engine.confirm_staging(&id, allow, remember).await?,
            )?)
        }
        "tasks.switch_account" => {
            let tid = req_str(&params, "taskId")?;
            let aid = req_str(&params, "accountId")?;
            Ok(serde_json::to_value(
                engine.switch_account(&tid, &aid).await?,
            )?)
        }
        "stream.inspect" => {
            let url = req_str(&params, "url")?;
            let headers = parse_headers_opt(&params)?;
            let cookies = opt_str(&params, "cookies")?;
            let proxy = engine.proxy.read().map(|g| g.clone()).unwrap_or_default();
            let view = engine
                .stream_inspect(StreamInspectRequest {
                    url,
                    headers,
                    cookies,
                    allow_loopback: engine.allow_loopback(),
                    proxy,
                })
                .await?;
            Ok(serde_json::to_value(view)?)
        }
        "bt.inspect" => {
            let source = parse_bt_source(&params)?;
            let cursor = opt_str(&params, "cursor")?;
            let limit = opt_usize(&params, "limit")?;
            let proxy = engine.proxy.read().map(|g| g.clone()).unwrap_or_default();
            let view = engine
                .bt_inspect(BtInspectRequest {
                    source,
                    cursor,
                    limit,
                    allow_loopback: engine.allow_loopback(),
                    proxy,
                    metadata_timeout: Duration::from_secs(180),
                })
                .await?;
            Ok(serde_json::to_value(view)?)
        }
        "bt.inspect_close" => {
            let tok = req_str(&params, "inspectToken")?;
            engine.bt_inspect_close(&tok).await?;
            Ok(json!({ "closedInspectToken": tok }))
        }
        "bt.update_files" => {
            let tid = req_str(&params, "taskId")?;
            let indices: Vec<usize> = params
                .get("selectedFileIndices")
                .cloned()
                .ok_or_else(|| {
                    LoomiError::new(ErrorCode::InvalidArgument, "missing selectedFileIndices")
                })
                .and_then(|v| {
                    serde_json::from_value(v).map_err(|e| {
                        LoomiError::new(
                            ErrorCode::InvalidArgument,
                            format!("invalid selectedFileIndices: {e}"),
                        )
                    })
                })?;
            Ok(serde_json::to_value(
                engine.bt_update_files(&tid, indices).await?,
            )?)
        }
        "bt.stop_seeding" => {
            let tid = req_str(&params, "taskId")?;
            Ok(serde_json::to_value(engine.bt_stop_seeding(&tid).await?)?)
        }
        "settings.get" => Ok(serde_json::to_value(engine.get_settings())?),
        "settings.update" => {
            let patch: SettingsPatch = serde_json::from_value(params).map_err(|e| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid settings.update params: {e}"),
                )
            })?;
            Ok(serde_json::to_value(engine.update_settings(patch)?)?)
        }
        "plugins.list" => Ok(serde_json::to_value(engine.plugin_list().await?)?),
        "plugins.install" => {
            let p = req_str(&params, "path")?;
            Ok(serde_json::to_value(
                engine.plugin_install(std::path::Path::new(&p)).await?,
            )?)
        }
        "plugins.reload" => {
            let id = opt_str_nonempty(&params, "id")?;
            Ok(serde_json::to_value(
                engine.plugin_reload(id.as_deref()).await?,
            )?)
        }
        "plugins.set_enabled" => {
            let id = req_str(&params, "id")?;
            let enabled = req_bool(&params, "enabled")?;
            Ok(serde_json::to_value(
                engine.plugin_set_enabled(&id, enabled).await?,
            )?)
        }
        "plugins.rollback" => {
            let id = req_str(&params, "id")?;
            Ok(serde_json::to_value(engine.plugin_rollback(&id).await?)?)
        }
        "plugins.uninstall" => {
            let id = req_str(&params, "id")?;
            Ok(serde_json::to_value(engine.plugin_uninstall(&id).await?)?)
        }
        "plugins.check_updates" => {
            let registry_urls = opt_str_vec(&params, "registryUrls")?;
            Ok(serde_json::to_value(
                engine
                    .plugin_check_updates(registry_urls.as_deref())
                    .await?,
            )?)
        }
        "plugins.update" => {
            let req: PluginUpdateRequest = serde_json::from_value(params).map_err(|e| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid plugins.update params: {e}"),
                )
            })?;
            Ok(serde_json::to_value(engine.plugin_update(&req).await?)?)
        }
        "share.open" => {
            let url = req_str(&params, "url")?;
            let code = opt_str_nonempty(&params, "accessCode")?;
            let aid = opt_str_nonempty(&params, "accountId")?;
            Ok(serde_json::to_value(
                engine
                    .share_open_with_handoff(
                        &url,
                        code.as_deref(),
                        aid.as_deref(),
                        serde_json::from_value(params["handoff"].clone()).map_err(|_| {
                            LoomiError::new(ErrorCode::InvalidArgument, "invalid handoff")
                        })?,
                    )
                    .await?,
            )?)
        }
        "share.list_dir" => {
            let sid = req_str(&params, "sessionId")?;
            let pid = opt_str(&params, "parentId")?;
            let cursor = opt_str(&params, "cursor")?;
            let limit = opt_usize(&params, "limit")?;
            Ok(serde_json::to_value(
                engine
                    .share_list_dir(&sid, pid.as_deref(), cursor.as_deref(), limit)
                    .await?,
            )?)
        }
        "share.close" => {
            let sid = req_str(&params, "sessionId")?;
            engine.share_close(&sid).await?;
            Ok(json!({ "closedSessionId": sid }))
        }
        "accounts.list" => {
            let pid = opt_str_nonempty(&params, "providerId")?;
            Ok(serde_json::to_value(engine.list_accounts(pid.as_deref())?)?)
        }
        "accounts.login_token" => {
            let pid = req_str(&params, "providerId")?;
            let tok = req_str(&params, "tokenInput")?;
            let label = opt_str_nonempty(&params, "label")?;
            let aid = opt_str_nonempty(&params, "accountId")?;
            let (view, wake) = engine
                .accounts
                .login_token(&pid, &tok, label.as_deref(), aid.as_deref())
                .await?;
            let _ = engine.wake_tasks_for_account(&pid, &view.account_id, wake);
            Ok(serde_json::to_value(view)?)
        }
        "accounts.login_qr_start" => {
            let pid = req_str(&params, "providerId")?;
            let label = opt_str_nonempty(&params, "label")?;
            let aid = opt_str_nonempty(&params, "accountId")?;
            Ok(serde_json::to_value(
                engine
                    .accounts
                    .login_qr_start(&pid, label.as_deref(), aid.as_deref())
                    .await?,
            )?)
        }
        "accounts.login_qr_poll" => {
            let qid = req_str(&params, "qrId")?;
            let (polled, wake) = engine.accounts.login_qr_poll(&qid).await?;
            if let Some(ref acct) = polled.account {
                let _ = engine.wake_tasks_for_account(&acct.provider_id, &acct.account_id, wake);
            }
            Ok(serde_json::to_value(polled)?)
        }
        "accounts.login_oauth_start" => {
            let pid = req_str(&params, "providerId")?;
            let label = opt_str_nonempty(&params, "label")?;
            let aid = opt_str_nonempty(&params, "accountId")?;
            let mode = opt_str_nonempty(&params, "callbackMode")?;
            let eng_w = engine.clone();
            let pid_w = pid.clone();
            let view = engine
                .accounts
                .login_oauth_start(
                    &pid,
                    label.as_deref(),
                    aid.as_deref(),
                    mode.as_deref(),
                    move |acct, wake| {
                        let _ = eng_w.wake_tasks_for_account(&pid_w, &acct.account_id, wake);
                    },
                )
                .await?;
            Ok(serde_json::to_value(view)?)
        }
        "accounts.login_oauth_poll" => {
            let sid = req_str(&params, "oauthSessionId")?;
            Ok(serde_json::to_value(
                engine.accounts.login_oauth_poll(&sid).await?,
            )?)
        }
        "accounts.login_oauth_finish" => {
            let sid = req_str(&params, "oauthSessionId")?;
            let code = req_str(&params, "codeOrRedirectUrl")?;
            let (view, wake) = engine.accounts.login_oauth_finish(&sid, &code).await?;
            let _ = engine.wake_tasks_for_account(&view.provider_id, &view.account_id, wake);
            Ok(serde_json::to_value(view)?)
        }
        "accounts.login_cancel" => {
            let kind_str = req_str(&params, "kind")?;
            let kind = match kind_str.as_str() {
                "qr" => AuthSessionKind::Qr,
                "oauth" => AuthSessionKind::Oauth,
                _ => {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "kind must be 'qr' or 'oauth'",
                    ));
                }
            };
            let sid = req_str(&params, "sessionId")?;
            engine.accounts.login_cancel(kind, &sid).await?;
            Ok(json!({ "cancelledSessionId": sid }))
        }
        "accounts.check" => {
            let aid = req_str(&params, "accountId")?;
            Ok(serde_json::to_value(
                engine.accounts.check_account(&aid).await?,
            )?)
        }
        "accounts.set_default" => {
            let aid = req_str(&params, "accountId")?;
            Ok(serde_json::to_value(engine.accounts.set_default(&aid)?)?)
        }
        "accounts.set_staging_policy" => {
            let aid = req_str(&params, "accountId")?;
            let auto = params
                .get("autoAllowStaging")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    LoomiError::new(ErrorCode::InvalidArgument, "missing autoAllowStaging")
                })?;
            Ok(serde_json::to_value(
                engine.accounts.set_staging_policy(&aid, auto)?,
            )?)
        }
        "accounts.remove" => {
            let aid = req_str(&params, "accountId")?;
            Ok(serde_json::to_value(engine.remove_account(&aid).await?)?)
        }
        "staging.list" => {
            let status = match params.get("status") {
                None | Some(Value::Null) => None,
                Some(Value::String(v)) => {
                    Some(StagingNoticeStatus::parse_strict(v).ok_or_else(|| {
                        LoomiError::new(
                            ErrorCode::InvalidArgument,
                            format!("invalid staging status '{v}'"),
                        )
                    })?)
                }
                Some(_) => {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "'status' must be a string",
                    ));
                }
            };
            let pid = opt_str_nonempty(&params, "providerId")?;
            let aid = opt_str_nonempty(&params, "accountId")?;
            let cursor = opt_str(&params, "cursor")?;
            let limit = opt_usize(&params, "limit")?;
            Ok(serde_json::to_value(engine.staging_list(
                status,
                pid.as_deref(),
                aid.as_deref(),
                cursor.as_deref(),
                limit,
            )?)?)
        }
        "staging.acknowledge" => {
            let nid = req_str(&params, "noticeId")?;
            Ok(serde_json::to_value(engine.staging_acknowledge(&nid)?)?)
        }
        "captcha.list" => Ok(json!({ "items": engine.captcha_list() })),
        "captcha.submit" => {
            let cid = req_str(&params, "challengeId")?;
            let payload = serde_json::from_value(params).map_err(|_| {
                LoomiError::new(ErrorCode::InvalidArgument, "invalid captcha payload")
            })?;
            Ok(serde_json::to_value(
                engine.captcha_submit_payload(&cid, payload).await?,
            )?)
        }
        "captcha.refresh" => {
            let cid = req_str(&params, "challengeId")?;
            Ok(serde_json::to_value(engine.captcha_refresh(&cid).await?)?)
        }
        "captcha.cancel" => {
            let cid = req_str(&params, "challengeId")?;
            Ok(serde_json::to_value(engine.captcha_cancel(&cid)?)?)
        }
        other => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("unknown pipe method '{other}'"),
        )),
    }
}

fn req_str(params: &Value, key: &str) -> LoomiResult<String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("missing or invalid string '{key}'"),
            )
        })
}

fn opt_str(params: &Value, key: &str) -> LoomiResult<Option<String>> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be a string"),
        )),
    }
}

fn opt_str_nonempty(params: &Value, key: &str) -> LoomiResult<Option<String>> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim().to_string())),
        Some(Value::String(_)) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must not be empty"),
        )),
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be a string"),
        )),
    }
}

fn req_bool(params: &Value, key: &str) -> LoomiResult<bool> {
    params.get(key).and_then(Value::as_bool).ok_or_else(|| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("missing or invalid boolean '{key}'"),
        )
    })
}

fn req_str_vec(params: &Value, key: &str) -> LoomiResult<Vec<String>> {
    let arr = params
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| LoomiError::new(ErrorCode::InvalidArgument, format!("missing '{key}'")))?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let Some(s) = v.as_str() else {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("'{key}' entries must be strings"),
            ));
        };
        if s.trim().is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("'{key}' entries must not be empty"),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_str_vec(params: &Value, key: &str) -> LoomiResult<Option<Vec<String>>> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let Some(s) = v.as_str() else {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        format!("'{key}' entries must be strings"),
                    ));
                };
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be an array of strings"),
        )),
    }
}

fn opt_bool(params: &Value, key: &str) -> LoomiResult<bool> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be a boolean"),
        )),
    }
}

fn opt_usize(params: &Value, key: &str) -> LoomiResult<Option<usize>> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|u| usize::try_from(u).ok())
            .map(Some)
            .ok_or_else(|| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("'{key}' must be a non-negative integer"),
                )
            }),
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be a non-negative integer"),
        )),
    }
}

fn parse_headers_opt(params: &Value) -> LoomiResult<BTreeMap<String, String>> {
    match params.get("headers") {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid 'headers': {e}"),
            )
        }),
    }
}

fn parse_bt_source(params: &Value) -> LoomiResult<BtSource> {
    let url = opt_str_nonempty(params, "url")?;
    let path = opt_str_nonempty(params, "torrentFilePath")?;
    let tok = opt_str_nonempty(params, "inspectToken")?;
    let count =
        usize::from(url.is_some()) + usize::from(path.is_some()) + usize::from(tok.is_some());
    if count != 1 {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "bt.inspect requires exactly one of url, torrentFilePath, or inspectToken",
        ));
    }
    if let Some(u) = url {
        Ok(BtSource::Url(u))
    } else if let Some(p) = path {
        Ok(BtSource::TorrentFilePath(PathBuf::from(p)))
    } else {
        Ok(BtSource::InspectToken(tok.unwrap()))
    }
}
