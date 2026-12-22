use std::path::Path;
use std::time::Duration;

use loomi_dl_core::models::{ChecksumAlgorithm, ExpectedChecksum, TaskState, TransferOutput};
use loomi_dl_core::{CreateTaskRequest, ErrorCode, LoomiError, LoomiResult};
use serde::Serialize;

use crate::build_engine;
use crate::cli::{FetchArgs, GlobalArgs};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FetchFailureItem {
    #[serde(flatten)]
    challenge: Option<serde_json::Value>,
    source: String,
    code: String,
    exit_code: u8,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FetchSummary {
    succeeded: Vec<TransferOutput>,
    failed: Vec<FetchFailureItem>,
}

// A download token can occupy any path segment, even without a query string.
fn failure_source(source: &str) -> String {
    match url::Url::parse(source.trim()) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => url.origin().ascii_serialization(),
        Err(_) if source.contains("://") => "<invalid-url>".to_string(),
        _ => loomi_dl_core::error::redact_url_secrets(source),
    }
}

/// Runs the one-shot `loomi-dl fetch <source...>` command.
/// Never blocks indefinitely on login, staging confirmation, or captcha (`21`/`22`/`23`).
pub async fn run_fetch(global: &GlobalArgs, args: &FetchArgs) -> Result<u8, LoomiError> {
    if args.sources.is_empty() || args.sources.iter().all(|s| s.trim().is_empty()) {
        return Err(LoomiError::new(
            ErrorCode::EmptyInput,
            "fetch requires at least one non-empty source",
        ));
    }
    if args.sources.len() > 1 && args.checksum.is_some() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "--checksum is forbidden when fetching multiple sources",
        ));
    }

    let mut context = loomi_dl_core::models::HandoffContext::default();
    context.cookies = args.cookie.clone();
    for raw in &args.headers {
        let invalid = || {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                "expected --header KEY:VALUE without newlines",
            )
        };
        if raw.contains(['\r', '\n']) {
            return Err(invalid());
        }
        let (key, value) = raw.split_once(':').ok_or_else(invalid)?;
        let key = key.trim();
        context
            .extra_headers
            .retain(|name, _| !name.eq_ignore_ascii_case(key));
        let name = if key.eq_ignore_ascii_case("cookie") {
            "cookie"
        } else {
            key
        };
        context
            .extra_headers
            .insert(name.into(), value.trim().into());
    }
    context.validate_no_crlf()?;
    if let Some(cookie) = context.extra_headers.remove("cookie") {
        context.cookies = Some(loomi_dl_core::http_engine::merge_cookies_managed_priority(
            context.cookies.as_deref().unwrap_or_default(),
            Some(&cookie),
        ));
    }
    let expected_checksum = args
        .checksum
        .as_deref()
        .map(parse_checksum_arg)
        .transpose()?;

    let overrides = global.to_overrides(args.save_dir.clone(), args.allow_loopback_downloads);
    let (_lock, engine) = build_engine(&overrides).await?;

    let mut succeeded: Vec<TransferOutput> = Vec::new();
    let mut failed: Vec<FetchFailureItem> = Vec::new();
    let mut first_error_exit: Option<u8> = None;

    let loop_res: Result<Option<u8>, LoomiError> = async {
        for source in &args.sources {
            let is_local_torrent = !source.contains("://")
                && !source.to_ascii_lowercase().starts_with("magnet:")
                && Path::new(source)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("torrent"));

            let create_req = CreateTaskRequest {headers:context.extra_headers.clone(),cookies:context.cookies.clone(),
                url: if is_local_torrent {
                    None
                } else {
                    Some(source.clone())
                },
                torrent_file_path: if is_local_torrent {
                    Some(source.clone())
                } else {
                    None
                },
                save_dir: args
                    .save_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                expected_checksum: expected_checksum.clone(),
                access_code: args.access_code.clone(),
                account_id: args.account_id.clone(),
                allow_staging: args.allow_staging,
                ..Default::default()
            };

            let created = match engine.create_fetch_task(create_req).await {
                Ok(c) => c,
                Err(err) => {
                    if first_error_exit.is_none() {
                        first_error_exit = Some(err.code.exit_code());
                    }
                    failed.push(FetchFailureItem {
                        challenge:None,source:failure_source(source),
                        code: err.code.code_str().to_string(),
                        exit_code: err.code.exit_code(),
                        message: err.message,
                    });
                    continue;
                }
            };

            let mut last_logged_bytes = 0u64;
            loop {
                if engine.root_cancel().is_cancelled() {
                    return Ok(Some(ErrorCode::Interrupted.exit_code()));
                }
                let view = engine.get_task(&created.task_id)?;
                if global.verbose && view.downloaded_bytes != last_logged_bytes {
                    last_logged_bytes = view.downloaded_bytes;
                    eprintln!(
                        "[{}] {} {}/{:?} bytes ({} B/s)",
                        view.id, view.phase, view.downloaded_bytes, view.total_bytes, view.speed_bps
                    );
                }
                match view.status {
                    TaskState::Completed | TaskState::Seeding => {
                        succeeded.extend(view.outputs);
                        break;
                    }
                    TaskState::AwaitingLogin => {
                        let err = LoomiError::new(
                            ErrorCode::LoginRequired,
                            "provider requires login; run `loomi-dl accounts login` first",
                        );
                        if first_error_exit.is_none() {
                            first_error_exit = Some(err.code.exit_code());
                        }
                        failed.push(FetchFailureItem {
                            challenge:None,source:failure_source(source),
                            code: err.code.code_str().to_string(),
                            exit_code: err.code.exit_code(),
                            message: err.message,
                        });
                        break;
                    }
                    TaskState::AwaitingStagingConfirm => {
                        let err = LoomiError::new(
                            ErrorCode::StagingConfirmRequired,
                            "temporary cloud staging confirmation required; pass --allow-staging or enable account auto-allow",
                        );
                        if first_error_exit.is_none() {
                            first_error_exit = Some(err.code.exit_code());
                        }
                        failed.push(FetchFailureItem {
                            challenge:None,source:failure_source(source),
                            code: err.code.code_str().to_string(),
                            exit_code: err.code.exit_code(),
                            message: err.message,
                        });
                        break;
                    }
                    TaskState::AwaitingCaptcha => {
                        let challenge = engine.captcha_list().into_iter().find(|c| c.task_id==view.id);
                        let browser = challenge.as_ref().is_some_and(|c| c.challenge_type == Some(loomi_dl_core::models::CaptchaChallengeType::BrowserHandoff));
                        let err = LoomiError::new(
                            ErrorCode::CaptchaRequired,
                            "interactive captcha required; use pipe or serve mode for manual entry",
                        );
                        if first_error_exit.is_none() {
                            first_error_exit = Some(err.code.exit_code());
                        }
                        failed.push(FetchFailureItem {
                            challenge:challenge.filter(|_| browser).map(|c|serde_json::json!({"challengeType":c.challenge_type,"challengeUrl":c.challenge_url,"acceptedHandoffModes":c.accepted_handoff_modes,"hint":c.hint})),source:failure_source(source),
                            code: err.code.code_str().to_string(),
                            exit_code: err.code.exit_code(),
                            message: err.message,
                        });
                        if browser {
                            return Ok(Some(ErrorCode::CaptchaRequired.exit_code()));
                        }
                        break;
                    }
                    TaskState::Paused => {
                        let code = view
                            .error_code
                            .as_deref()
                            .and_then(ErrorCode::from_code_str)
                            .unwrap_or(ErrorCode::InvalidStateTransition);
                        if first_error_exit.is_none() {
                            first_error_exit = Some(code.exit_code());
                        }
                        failed.push(FetchFailureItem {
                            challenge:None,source:failure_source(source),
                            code: code.code_str().to_string(),
                            exit_code: code.exit_code(),
                            message: view.error_message.unwrap_or_else(|| {
                                "task paused during non-interactive fetch".to_string()
                            }),
                        });
                        break;
                    }
                    TaskState::Failed | TaskState::Cancelled => {
                        let code = view
                            .error_code
                            .as_deref()
                            .and_then(ErrorCode::from_code_str)
                            .unwrap_or(ErrorCode::UpstreamHttpError);
                        if first_error_exit.is_none() {
                            first_error_exit = Some(code.exit_code());
                        }
                        failed.push(FetchFailureItem {
                            challenge:None,source:failure_source(source),
                            code: code.code_str().to_string(),
                            exit_code: code.exit_code(),
                            message: view
                                .error_message
                                .unwrap_or_else(|| "download failed".to_string()),
                        });
                        break;
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
        Ok(None)
    }
    .await;

    engine.shutdown(Duration::from_secs(5)).await;
    let exit = loop_res?;
    if exit == Some(ErrorCode::Interrupted.exit_code()) {
        return Ok(ErrorCode::Interrupted.exit_code());
    }

    let summary = FetchSummary { succeeded, failed };
    println!("{}", serde_json::to_string(&summary)?);

    if let Some(code) = exit {
        Ok(code)
    } else if summary.failed.is_empty() {
        Ok(0)
    } else if !summary.succeeded.is_empty() {
        Ok(ErrorCode::PartialSuccess.exit_code())
    } else {
        Ok(first_error_exit.unwrap_or(ErrorCode::UpstreamHttpError.exit_code()))
    }
}

fn parse_checksum_arg(raw: &str) -> LoomiResult<ExpectedChecksum> {
    let (alg_str, hex_str) = raw.split_once(':').ok_or_else(|| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "checksum must be formatted as md5:<hex> or sha256:<hex>",
        )
    })?;
    let algorithm = match alg_str.trim().to_ascii_lowercase().as_str() {
        "md5" => ChecksumAlgorithm::Md5,
        "sha256" => ChecksumAlgorithm::Sha256,
        _ => {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "checksum algorithm must be md5 or sha256",
            ));
        }
    };
    let h = hex_str.trim();
    let expected_len = match algorithm {
        ChecksumAlgorithm::Md5 => 32,
        ChecksumAlgorithm::Sha256 => 64,
    };
    if h.len() != expected_len || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "{} checksum hex digest must be exactly {expected_len} hex characters",
                alg_str.trim().to_ascii_lowercase()
            ),
        ));
    }
    Ok(ExpectedChecksum {
        algorithm,
        hex: h.to_string(),
    })
}
