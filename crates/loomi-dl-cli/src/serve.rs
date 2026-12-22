use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use axum::extract::{FromRequest, Path as AxumPath, Query, Request, State};
use axum::http::{StatusCode, header::AUTHORIZATION};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use loomi_dl_core::bt_engine::{BtInspectRequest, BtSource};
use loomi_dl_core::models::{
    API_VERSION, AuthSessionKind, PluginUpdateRequest, SettingsPatch, StagingNoticeStatus,
    TaskState,
};
use loomi_dl_core::stream_engine::StreamInspectRequest;
use loomi_dl_core::{CreateTaskRequest, DetectRequest, EngineCore, ErrorCode, LoomiError};
use rand::RngExt;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::build_engine;
use crate::cli::{GlobalArgs, ServeArgs};
use crate::openapi::{HealthResponse, build_openapi_doc};

#[derive(Clone)]
struct AppState {
    engine: Arc<EngineCore>,
    token: Arc<Vec<u8>>,
}

/// Runs the local loopback HTTP REST + SSE + OpenAPI 3 daemon (`spec.md` §4.1–§4.2).
/// Rejects non-loopback `--host` without an explicit non-empty `--token` / `LOOMI_DL_TOKEN` (`12`).
pub async fn run_serve(global: &GlobalArgs, args: &ServeArgs) -> Result<u8, LoomiError> {
    let is_loopback_bind = is_loopback_host(&args.host);
    let token_str = match args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(t) => t.to_string(),
        None if is_loopback_bind => generate_random_token(),
        None => {
            return Err(LoomiError::new(
                ErrorCode::InvalidConfig,
                "refusing to bind non-loopback --host without non-empty --token or LOOMI_DL_TOKEN",
            ));
        }
    };

    let overrides = global.to_overrides(None, args.allow_loopback_downloads);
    let (_lock, engine) = build_engine(&overrides).await?;

    let bind_addr = format!("{}:{}", args.host, args.port);
    let listener = TcpListener::bind(&bind_addr).await.map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("failed to bind {bind_addr}: {err}"),
        )
    })?;
    let local_addr = listener.local_addr().map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("local_addr failed: {err}"),
        )
    })?;

    let state = AppState {
        engine: engine.clone(),
        token: Arc::new(token_str.as_bytes().to_vec()),
    };
    let app = build_router(state);

    // Emit single JSON handshake line to stdout before accepting requests.
    println!(
        "{}",
        json!({
            "url": format!("http://{local_addr}"),
            "token": token_str,
        })
    );

    let cancel = engine.root_cancel().clone();
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            cancel.cancelled().await;
        })
        .await;

    engine.shutdown(Duration::from_secs(5)).await;
    Ok(if engine.root_cancel().is_cancelled() {
        ErrorCode::Interrupted.exit_code()
    } else {
        0
    })
}

fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/v1/events", get(events_sse))
        .route("/v1/openapi.json", get(openapi_json))
        .route("/v1/detect", post(detect_handler))
        .route(
            "/v1/tasks",
            get(list_tasks_handler).post(create_task_handler),
        )
        .route("/v1/tasks/batch/pause", post(batch_pause_handler))
        .route("/v1/tasks/batch/resume", post(batch_resume_handler))
        .route("/v1/tasks/batch/cancel", post(batch_cancel_handler))
        .route(
            "/v1/tasks/{id}",
            get(get_task_handler).delete(remove_task_handler),
        )
        .route("/v1/tasks/{id}/pause", post(pause_task_handler))
        .route("/v1/tasks/{id}/resume", post(resume_task_handler))
        .route("/v1/tasks/{id}/cancel", post(cancel_task_handler))
        .route("/v1/tasks/{id}/stop-seeding", post(stop_seeding_handler))
        .route("/v1/tasks/{id}/bt-files", patch(bt_update_files_handler))
        .route(
            "/v1/tasks/{id}/staging-confirm",
            post(staging_confirm_handler),
        )
        .route("/v1/tasks/{id}/account", post(switch_account_handler))
        .route("/v1/streams/inspect", post(stream_inspect_handler))
        .route("/v1/bt/inspect", post(bt_inspect_handler))
        .route("/v1/bt/inspect/{token}", delete(bt_inspect_close_handler))
        .route(
            "/v1/settings",
            get(get_settings_handler).patch(update_settings_handler),
        )
        .route("/v1/plugins", get(list_plugins_handler))
        .route(
            "/v1/plugins/check-updates",
            post(check_plugin_updates_handler),
        )
        .route("/v1/plugins/update", post(update_plugins_handler))
        .route("/v1/plugins/install", post(install_plugin_handler))
        .route("/v1/plugins/reload", post(reload_plugin_handler))
        .route(
            "/v1/plugins/{id}",
            patch(set_plugin_enabled_handler).delete(uninstall_plugin_handler),
        )
        .route("/v1/plugins/{id}/rollback", post(rollback_plugin_handler))
        .route("/v1/shares/open", post(share_open_handler))
        .route("/v1/shares/{sid}/entries", get(share_entries_handler))
        .route("/v1/shares/{sid}", delete(share_close_handler))
        .route("/v1/accounts", get(list_accounts_handler))
        .route("/v1/accounts/login/qr/start", post(qr_start_handler))
        .route("/v1/accounts/login/qr/{qrId}", get(qr_poll_handler))
        .route("/v1/accounts/login/token", post(login_token_handler))
        .route("/v1/accounts/login/oauth/start", post(oauth_start_handler))
        .route("/v1/accounts/login/oauth/{sid}", get(oauth_poll_handler))
        .route(
            "/v1/accounts/login/oauth/{sid}/finish",
            post(oauth_finish_handler),
        )
        .route(
            "/v1/accounts/login/{kind}/{sid}",
            delete(login_cancel_handler),
        )
        .route("/v1/accounts/{id}/check", post(account_check_handler))
        .route("/v1/accounts/{id}/default", patch(account_default_handler))
        .route(
            "/v1/accounts/{id}/staging-policy",
            patch(account_staging_policy_handler),
        )
        .route("/v1/accounts/{id}", delete(account_remove_handler))
        .route("/v1/staging-notices", get(staging_list_handler))
        .route(
            "/v1/staging-notices/{id}/acknowledge",
            post(staging_ack_handler),
        )
        .route("/v1/captchas", get(captcha_list_handler))
        .route("/v1/captchas/{cid}/submit", post(captcha_submit_handler))
        .route("/v1/captchas/{cid}/refresh", post(captcha_refresh_handler))
        .route("/v1/captchas/{cid}/cancel", post(captcha_cancel_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .route("/v1/health", get(health_handler))
        .merge(protected)
        .with_state(state)
}

async fn auth_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let auth_hdr = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let presented = auth_hdr
        .trim()
        .split_once(char::is_whitespace)
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim_start())
        .unwrap_or("");
    let valid = presented.as_bytes().len() == state.token.len()
        && presented.as_bytes().ct_eq(&state.token).unwrap_u8() == 1;
    if !valid {
        return api_err(LoomiError::new(
            ErrorCode::Unauthorized,
            "missing or invalid Bearer token",
        ));
    }
    next.run(req).await
}

fn api_err(err: LoomiError) -> Response {
    let status =
        StatusCode::from_u16(err.code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({ "error": err.to_detail() }))).into_response()
}

fn ok_json<T: serde::Serialize>(val: T) -> Response {
    (StatusCode::OK, Json(val)).into_response()
}

struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(v)| ApiJson(v))
            .map_err(|rej| {
                api_err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid JSON request: {rej}"),
                ))
            })
    }
}

struct OptApiJson<T>(Option<T>);

impl<S, T> FromRequest<S> for OptApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let content_type_ok = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|raw| {
                raw.split(';')
                    .next()
                    .is_some_and(|mt| mt.trim().eq_ignore_ascii_case("application/json"))
            });
        let bytes = to_bytes(req.into_body(), 2 * 1024 * 1024)
            .await
            .map_err(|err| {
                api_err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid JSON request body: {err}"),
                ))
            })?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(OptApiJson(None));
        }
        if !content_type_ok {
            return Err(api_err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "request Content-Type must be application/json when body is non-empty",
            )));
        }
        let val: Value = serde_json::from_slice(&bytes).map_err(|err| {
            api_err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid JSON request: {err}"),
            ))
        })?;
        if !val.is_object() {
            return Err(api_err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "JSON request body must be an object",
            )));
        }
        serde_json::from_value(val)
            .map(|v| OptApiJson(Some(v)))
            .map_err(|err| {
                api_err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid JSON request: {err}"),
                ))
            })
    }
}

async fn health_handler(State(s): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        version: s.engine.version().to_string(),
        api_version: API_VERSION,
        uptime_secs: s.engine.uptime_secs(),
    })
}

async fn openapi_json() -> Response {
    match serde_json::to_string_pretty(&build_openapi_doc()) {
        Ok(mut body) => {
            body.push('\n');
            (
                StatusCode::OK,
                [(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                )],
                body,
            )
                .into_response()
        }
        Err(err) => api_err(LoomiError::from(err)),
    }
}

async fn events_sse(
    State(s): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = s.engine.events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => {
            let name = ev.event_name();
            let data = ev.data_json().to_string();
            Some(Ok(Event::default().event(name).data(data)))
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

async fn detect_handler(
    State(s): State<AppState>,
    ApiJson(req): ApiJson<DetectRequest>,
) -> Response {
    match s.engine.detect(&req).await {
        Ok(res) => ok_json(res),
        Err(e) => api_err(e),
    }
}

async fn list_tasks_handler(
    State(s): State<AppState>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let cursor = match opt_query_nonempty(&q, "cursor") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let limit = match parse_query_limit(&q) {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let batch_id = match opt_query_nonempty(&q, "batchId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let status = match q.get("status") {
        None => None,
        Some(v) => match TaskState::from_db_str(v) {
            Some(st) => Some(st),
            None => {
                return api_err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid task status '{v}'"),
                ));
            }
        },
    };
    match s.engine.list_tasks(cursor, limit, batch_id, status) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn create_task_handler(
    State(s): State<AppState>,
    ApiJson(req): ApiJson<CreateTaskRequest>,
) -> Response {
    match s.engine.create_task(req).await {
        Ok(res) => (StatusCode::CREATED, Json(res)).into_response(),
        Err(e) => api_err(e),
    }
}

async fn get_task_handler(State(s): State<AppState>, AxumPath(id): AxumPath<String>) -> Response {
    match s.engine.get_task(&id) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn pause_task_handler(State(s): State<AppState>, AxumPath(id): AxumPath<String>) -> Response {
    match s.engine.pause_one(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn resume_task_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    OptApiJson(body): OptApiJson<Value>,
) -> Response {
    let val = body.unwrap_or_else(|| json!({}));
    let confirm = match opt_bool(&val, "confirmRestart") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let new_dir = match opt_str_nonempty(&val, "newSaveDir") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let new_code = match opt_str_nonempty(&val, "newAccessCode") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s
        .engine
        .resume_one(&id, confirm, new_dir.as_deref(), new_code.as_deref())
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn cancel_task_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.cancel_one(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn stop_seeding_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.bt_stop_seeding(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn remove_task_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let delete_files = match q.get("deleteFiles") {
        None => false,
        Some(v) if v == "true" || v == "1" => true,
        Some(v) if v == "false" || v == "0" => false,
        Some(v) => {
            return api_err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid deleteFiles value '{v}'"),
            ));
        }
    };
    match s.engine.remove_one(&id, delete_files).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn batch_pause_handler(State(s): State<AppState>, ApiJson(body): ApiJson<Value>) -> Response {
    let ids = match extract_ids(&body) {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    ok_json(s.engine.pause_tasks(&ids).await)
}

async fn batch_resume_handler(
    State(s): State<AppState>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let ids = match extract_ids(&body) {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let confirm = match opt_bool(&body, "confirmRestart") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.resume_tasks(&ids, confirm, None, None).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn batch_cancel_handler(
    State(s): State<AppState>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let ids = match extract_ids(&body) {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    ok_json(s.engine.cancel_tasks(&ids).await)
}

async fn bt_update_files_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let Some(raw_indices) = body.get("selectedFileIndices").cloned() else {
        return api_err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "missing 'selectedFileIndices'",
        ));
    };
    let indices: Vec<usize> = match serde_json::from_value(raw_indices) {
        Ok(v) => v,
        Err(e) => {
            return api_err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid 'selectedFileIndices': {e}"),
            ));
        }
    };
    match s.engine.bt_update_files(&id, indices).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn staging_confirm_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let allow = match req_bool(&body, "allow") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let remember = match req_bool(&body, "rememberForAccount") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.confirm_staging(&id, allow, remember).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn switch_account_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let aid = match req_str(&body, "accountId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.switch_account(&id, &aid).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn stream_inspect_handler(
    State(s): State<AppState>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let url = match req_str(&body, "url") {
        Ok(u) => u,
        Err(e) => return api_err(e),
    };
    let headers = match parse_headers_opt(&body) {
        Ok(h) => h,
        Err(e) => return api_err(e),
    };
    let cookies = match opt_str(&body, "cookies") {
        Ok(c) => c,
        Err(e) => return api_err(e),
    };
    let proxy = s.engine.proxy.read().map(|g| g.clone()).unwrap_or_default();
    match s
        .engine
        .stream_inspect(StreamInspectRequest {
            url,
            headers,
            cookies,
            allow_loopback: s.engine.allow_loopback(),
            proxy,
        })
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn bt_inspect_handler(State(s): State<AppState>, ApiJson(body): ApiJson<Value>) -> Response {
    let source = match parse_bt_source(&body) {
        Ok(src) => src,
        Err(e) => return api_err(e),
    };
    let cursor = match opt_str(&body, "cursor") {
        Ok(c) => c,
        Err(e) => return api_err(e),
    };
    let limit = match opt_usize_json(&body, "limit") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let proxy = s.engine.proxy.read().map(|g| g.clone()).unwrap_or_default();
    match s
        .engine
        .bt_inspect(BtInspectRequest {
            source,
            cursor,
            limit,
            allow_loopback: s.engine.allow_loopback(),
            proxy,
            metadata_timeout: Duration::from_secs(180),
        })
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn bt_inspect_close_handler(
    State(s): State<AppState>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    match s.engine.bt_inspect_close(&token).await {
        Ok(()) => ok_json(json!({ "closedInspectToken": token })),
        Err(e) => api_err(e),
    }
}

async fn get_settings_handler(State(s): State<AppState>) -> Response {
    ok_json(s.engine.get_settings())
}

async fn update_settings_handler(
    State(s): State<AppState>,
    ApiJson(patch): ApiJson<SettingsPatch>,
) -> Response {
    match s.engine.update_settings(patch) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn list_plugins_handler(State(s): State<AppState>) -> Response {
    match s.engine.plugin_list().await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn check_plugin_updates_handler(
    State(s): State<AppState>,
    OptApiJson(body): OptApiJson<Value>,
) -> Response {
    let registry_urls = match body.as_ref() {
        None => None,
        Some(v) => match opt_str_vec(v, "registryUrls") {
            Ok(urls) => urls,
            Err(e) => return api_err(e),
        },
    };
    match s
        .engine
        .plugin_check_updates(registry_urls.as_deref())
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn update_plugins_handler(
    State(s): State<AppState>,
    ApiJson(req): ApiJson<PluginUpdateRequest>,
) -> Response {
    match s.engine.plugin_update(&req).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn install_plugin_handler(
    State(s): State<AppState>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let p = match req_str(&body, "path") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.plugin_install(Path::new(&p)).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn reload_plugin_handler(
    State(s): State<AppState>,
    OptApiJson(body): OptApiJson<Value>,
) -> Response {
    let id = match body.as_ref() {
        None => None,
        Some(v) => match opt_str_nonempty(v, "id") {
            Ok(id) => id,
            Err(e) => return api_err(e),
        },
    };
    match s.engine.plugin_reload(id.as_deref()).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn set_plugin_enabled_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let enabled = match req_bool(&body, "enabled") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.plugin_set_enabled(&id, enabled).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn rollback_plugin_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.plugin_rollback(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn uninstall_plugin_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.plugin_uninstall(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn share_open_handler(State(s): State<AppState>, ApiJson(body): ApiJson<Value>) -> Response {
    let url = match req_str(&body, "url") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let code = match opt_str_nonempty(&body, "accessCode") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let aid = match opt_str_nonempty(&body, "accountId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let Ok(handoff) = serde_json::from_value(body["handoff"].clone()) else {
        return api_err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "invalid handoff",
        ));
    };
    match s
        .engine
        .share_open_with_handoff(&url, code.as_deref(), aid.as_deref(), handoff)
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn share_entries_handler(
    State(s): State<AppState>,
    AxumPath(sid): AxumPath<String>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let pid = q.get("parentId").map(String::as_str);
    let cursor = q.get("cursor").map(String::as_str);
    let limit = match parse_query_limit(&q) {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.share_list_dir(&sid, pid, cursor, limit).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn share_close_handler(
    State(s): State<AppState>,
    AxumPath(sid): AxumPath<String>,
) -> Response {
    match s.engine.share_close(&sid).await {
        Ok(()) => ok_json(json!({ "closedSessionId": sid })),
        Err(e) => api_err(e),
    }
}

async fn list_accounts_handler(
    State(s): State<AppState>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let pid = match opt_query_nonempty(&q, "providerId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.list_accounts(pid) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn qr_start_handler(State(s): State<AppState>, ApiJson(body): ApiJson<Value>) -> Response {
    let pid = match req_str(&body, "providerId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let label = match opt_str_nonempty(&body, "label") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let aid = match opt_str_nonempty(&body, "accountId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s
        .engine
        .accounts
        .login_qr_start(&pid, label.as_deref(), aid.as_deref())
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn qr_poll_handler(State(s): State<AppState>, AxumPath(qr_id): AxumPath<String>) -> Response {
    match s.engine.accounts.login_qr_poll(&qr_id).await {
        Ok((polled, wake)) => {
            if let Some(ref acct) = polled.account {
                let _ = s
                    .engine
                    .wake_tasks_for_account(&acct.provider_id, &acct.account_id, wake);
            }
            ok_json(polled)
        }
        Err(e) => api_err(e),
    }
}

async fn login_token_handler(State(s): State<AppState>, ApiJson(body): ApiJson<Value>) -> Response {
    let pid = match req_str(&body, "providerId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let tok = match req_str(&body, "tokenInput") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let label = match opt_str_nonempty(&body, "label") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let aid = match opt_str_nonempty(&body, "accountId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s
        .engine
        .accounts
        .login_token(&pid, &tok, label.as_deref(), aid.as_deref())
        .await
    {
        Ok((view, wake)) => {
            let _ = s
                .engine
                .wake_tasks_for_account(&pid, &view.account_id, wake);
            ok_json(view)
        }
        Err(e) => api_err(e),
    }
}

async fn oauth_start_handler(State(s): State<AppState>, ApiJson(body): ApiJson<Value>) -> Response {
    let pid = match req_str(&body, "providerId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let label = match opt_str_nonempty(&body, "label") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let aid = match opt_str_nonempty(&body, "accountId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let mode = match opt_str_nonempty(&body, "callbackMode") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let eng_w = s.engine.clone();
    let pid_w = pid.clone();
    match s
        .engine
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
        .await
    {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn oauth_poll_handler(
    State(s): State<AppState>,
    AxumPath(sid): AxumPath<String>,
) -> Response {
    match s.engine.accounts.login_oauth_poll(&sid).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn oauth_finish_handler(
    State(s): State<AppState>,
    AxumPath(sid): AxumPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let code = match req_str(&body, "codeOrRedirectUrl") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.accounts.login_oauth_finish(&sid, &code).await {
        Ok((view, wake)) => {
            let _ = s
                .engine
                .wake_tasks_for_account(&view.provider_id, &view.account_id, wake);
            ok_json(view)
        }
        Err(e) => api_err(e),
    }
}

async fn login_cancel_handler(
    State(s): State<AppState>,
    AxumPath((kind_str, sid)): AxumPath<(String, String)>,
) -> Response {
    let kind = match kind_str.as_str() {
        "qr" => AuthSessionKind::Qr,
        "oauth" => AuthSessionKind::Oauth,
        _ => {
            return api_err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "kind must be qr or oauth",
            ));
        }
    };
    match s.engine.accounts.login_cancel(kind, &sid).await {
        Ok(()) => ok_json(json!({ "cancelledSessionId": sid })),
        Err(e) => api_err(e),
    }
}

async fn account_check_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.accounts.check_account(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn account_default_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.accounts.set_default(&id) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn account_staging_policy_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> Response {
    let auto = match req_bool(&body, "autoAllowStaging") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.accounts.set_staging_policy(&id, auto) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn account_remove_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.remove_account(&id).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn staging_list_handler(
    State(s): State<AppState>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let status = match q.get("status") {
        None => None,
        Some(v) => match StagingNoticeStatus::parse_strict(v) {
            Some(st) => Some(st),
            None => {
                return api_err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid staging status '{v}'"),
                ));
            }
        },
    };
    let pid = match opt_query_nonempty(&q, "providerId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let aid = match opt_query_nonempty(&q, "accountId") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let cursor = match opt_query_nonempty(&q, "cursor") {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    let limit = match parse_query_limit(&q) {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    match s.engine.staging_list(status, pid, aid, cursor, limit) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn staging_ack_handler(
    State(s): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match s.engine.staging_acknowledge(&id) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn captcha_list_handler(State(s): State<AppState>) -> Response {
    ok_json(json!({ "items": s.engine.captcha_list() }))
}

async fn captcha_submit_handler(
    State(s): State<AppState>,
    AxumPath(cid): AxumPath<String>,
    ApiJson(body): ApiJson<loomi_dl_core::models::CaptchaSubmitPayload>,
) -> Response {
    match s.engine.captcha_submit_payload(&cid, body).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn captcha_refresh_handler(
    State(s): State<AppState>,
    AxumPath(cid): AxumPath<String>,
) -> Response {
    match s.engine.captcha_refresh(&cid).await {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

async fn captcha_cancel_handler(
    State(s): State<AppState>,
    AxumPath(cid): AxumPath<String>,
) -> Response {
    match s.engine.captcha_cancel(&cid) {
        Ok(v) => ok_json(v),
        Err(e) => api_err(e),
    }
}

fn extract_ids(body: &Value) -> Result<Vec<String>, LoomiError> {
    let arr = body
        .get("taskIds")
        .and_then(Value::as_array)
        .ok_or_else(|| LoomiError::new(ErrorCode::InvalidArgument, "missing 'taskIds'"))?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let Some(s) = v.as_str() else {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "'taskIds' entries must be strings",
            ));
        };
        if s.trim().is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "'taskIds' entries must not be empty",
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_query_nonempty<'a>(
    q: &'a BTreeMap<String, String>,
    key: &str,
) -> Result<Option<&'a str>, LoomiError> {
    match q.get(key) {
        None => Ok(None),
        Some(v) if v.trim().is_empty() => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("query parameter '{key}' must not be empty"),
        )),
        Some(v) => Ok(Some(v.as_str())),
    }
}

fn req_str(body: &Value, key: &str) -> Result<String, LoomiError> {
    body.get(key)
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

fn opt_str(body: &Value, key: &str) -> Result<Option<String>, LoomiError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be a string"),
        )),
    }
}

fn opt_str_nonempty(body: &Value, key: &str) -> Result<Option<String>, LoomiError> {
    match body.get(key) {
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

fn opt_str_vec(body: &Value, key: &str) -> Result<Option<Vec<String>>, LoomiError> {
    match body.get(key) {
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

fn req_bool(body: &Value, key: &str) -> Result<bool, LoomiError> {
    body.get(key).and_then(Value::as_bool).ok_or_else(|| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("missing or invalid boolean '{key}'"),
        )
    })
}

fn opt_bool(body: &Value, key: &str) -> Result<bool, LoomiError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("'{key}' must be a boolean"),
        )),
    }
}

fn parse_query_limit(q: &BTreeMap<String, String>) -> Result<Option<usize>, LoomiError> {
    match q.get("limit") {
        None => Ok(None),
        Some(raw) => {
            let n = raw.parse::<usize>().map_err(|_| {
                LoomiError::new(ErrorCode::InvalidArgument, format!("invalid limit '{raw}'"))
            })?;
            Ok(Some(n))
        }
    }
}

fn opt_usize_json(body: &Value, key: &str) -> Result<Option<usize>, LoomiError> {
    match body.get(key) {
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

fn parse_headers_opt(body: &Value) -> Result<BTreeMap<String, String>, LoomiError> {
    match body.get("headers") {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid 'headers': {e}"),
            )
        }),
    }
}

fn parse_bt_source(body: &Value) -> Result<BtSource, LoomiError> {
    let url = opt_str_nonempty(body, "url")?;
    let path = opt_str_nonempty(body, "torrentFilePath")?;
    let tok = opt_str_nonempty(body, "inspectToken")?;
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

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}
