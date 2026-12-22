use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use loomi_dl_core::accounts::{decode_qr_png_base64, render_qr_terminal};
use loomi_dl_core::models::{
    AuthMethod, AuthSessionStatus, OAUTH_TIMEOUT_SECS, PluginRuntimeBridge, PluginUpdateRequest,
    QR_TIMEOUT_SECS,
};
use loomi_dl_core::{DetectRequest, ErrorCode, LoomiError, StateDb, UrlDetector, resolve_config};
use loomi_dl_plugin::PluginManager;

const MAX_STDIN_TOKEN_BYTES: u64 = 256 * 1024;

struct TempQrFileGuard(PathBuf);

impl Drop for TempQrFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn sanitize_qr_provider_name(provider: &str) -> String {
    provider
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

use crate::cli::{
    AccountAction, AccountsArgs, CliLoginMethod, DetectArgs, GlobalArgs, PluginAction, PluginsArgs,
};
use crate::{BUILTIN_PLUGINS, build_engine};

/// Runs `loomi-dl detect <text> [--probe]` using read-only WAL snapshot (never locks `engine.lock`).
pub async fn run_detect(global: &GlobalArgs, args: &DetectArgs) -> Result<u8, LoomiError> {
    let Some(text) = args.text.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(LoomiError::new(
            ErrorCode::EmptyInput,
            "detect requires non-empty text or URL input",
        ));
    };
    let overrides = global.to_overrides(None, false);
    let data_dir = loomi_dl_core::resolve_data_dir(overrides.data_dir.as_deref())?;
    let db = Arc::new(StateDb::open_readonly(&data_dir)?);
    let stored = db.load_settings().unwrap_or_default();
    let cfg = resolve_config(&overrides, &stored)?;
    let proxy = Arc::new(RwLock::new(cfg.proxy.clone()));

    // Read-only detect never opens AccountVault so fresh directories suffer zero disk writes
    // (no vault.key.dpapi, state.db, or engine.lock created).
    let prim = Arc::new(ReadonlyNullPrimitives {
        proxy: proxy.clone(),
        allow_loopback: false,
    });
    let plugins = Some(
        PluginManager::load_readonly(&data_dir, db, prim, BUILTIN_PLUGINS).await?
            as Arc<dyn PluginRuntimeBridge>,
    );

    let detector = UrlDetector::new(plugins, cfg.allow_loopback_downloads, cfg.proxy);
    let result = detector
        .detect(&DetectRequest {
            text: Some(text.to_string()),
            probe: args.probe,
            ..Default::default()
        })
        .await?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(0)
}

/// Runs `loomi-dl plugins <subcommand>`. `plugins list` and `plugins check-updates` open
/// read-only WAL without locking `engine.lock` or writing to fresh directories.
pub async fn run_plugins(global: &GlobalArgs, args: &PluginsArgs) -> Result<u8, LoomiError> {
    if matches!(args.action, PluginAction::List) {
        let overrides = global.to_overrides(None, false);
        let data_dir = loomi_dl_core::resolve_data_dir(overrides.data_dir.as_deref())?;
        let db = Arc::new(StateDb::open_readonly(&data_dir)?);
        let stored = db.load_settings().unwrap_or_default();
        let cfg = resolve_config(&overrides, &stored)?;
        let proxy = Arc::new(RwLock::new(cfg.proxy.clone()));
        let prim = Arc::new(ReadonlyNullPrimitives {
            proxy,
            allow_loopback: false,
        });
        let mgr = PluginManager::load_readonly(&data_dir, db, prim, BUILTIN_PLUGINS).await?;
        let list = mgr.list_plugins().await?;
        println!("{}", serde_json::to_string(&list)?);
        return Ok(0);
    }

    if let PluginAction::CheckUpdates {
        registry_urls,
        allow_loopback_downloads,
    } = &args.action
    {
        let mut overrides = global.to_overrides(None, *allow_loopback_downloads);
        overrides.plugin_registry_urls = (!registry_urls.is_empty()).then(|| registry_urls.clone());
        let data_dir = loomi_dl_core::resolve_data_dir(overrides.data_dir.as_deref())?;
        let db = Arc::new(StateDb::open_readonly(&data_dir)?);
        let stored = db.load_settings()?;
        let cfg = resolve_config(&overrides, &stored)?;
        let proxy = Arc::new(RwLock::new(cfg.proxy.clone()));
        let prim = Arc::new(ReadonlyNullPrimitives {
            proxy,
            allow_loopback: cfg.allow_loopback_downloads,
        });
        let mgr = PluginManager::load_readonly(&data_dir, db, prim, BUILTIN_PLUGINS).await?;
        let cancel = tokio_util::sync::CancellationToken::new();
        let sig_task = spawn_ctrl_c_cancel(cancel.clone());
        let check_res = mgr
            .check_plugin_updates(&cfg.plugin_registry_urls, env!("CARGO_PKG_VERSION"), cancel)
            .await;
        sig_task.abort();
        let result = check_res?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(0);
    }

    if let PluginAction::Update {
        ids,
        all,
        registry_urls,
        allow_loopback_downloads,
    } = &args.action
    {
        if (*all && !ids.is_empty()) || (!*all && ids.is_empty()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "specify either plugin IDs or --all (mutually exclusive)",
            )
            .with_retryable(false));
        }
        let mut overrides = global.to_overrides(None, *allow_loopback_downloads);
        let req_urls = (!registry_urls.is_empty()).then(|| registry_urls.clone());
        overrides.plugin_registry_urls = req_urls.clone();
        let (_lock, engine) = build_engine(&overrides).await?;
        let req = PluginUpdateRequest {
            plugin_ids: ids.clone(),
            all: *all,
            registry_urls: req_urls,
        };
        let update_res = engine.plugin_update(&req).await;
        engine.shutdown(Duration::from_secs(5)).await;
        let out = update_res?;
        println!("{}", serde_json::to_string(&out)?);
        let exit_code = if out.failed.is_empty() {
            0
        } else if !out.updated.is_empty() || !out.skipped.is_empty() {
            ErrorCode::PartialSuccess.exit_code()
        } else {
            ErrorCode::from_code_str(&out.failed[0].code)
                .unwrap_or(ErrorCode::IntegrityCheckFailed)
                .exit_code()
        };
        return Ok(exit_code);
    }

    let overrides = global.to_overrides(None, false);
    let (_lock, engine) = build_engine(&overrides).await?;
    let action_res: Result<serde_json::Value, LoomiError> = async {
        match &args.action {
            PluginAction::List
            | PluginAction::CheckUpdates { .. }
            | PluginAction::Update { .. } => unreachable!(),
            PluginAction::Install { path } => {
                Ok(serde_json::to_value(engine.plugin_install(path).await?)?)
            }
            PluginAction::Reload { id } => Ok(serde_json::to_value(
                engine.plugin_reload(id.as_deref()).await?,
            )?),
            PluginAction::Enable { id } => Ok(serde_json::to_value(
                engine.plugin_set_enabled(id, true).await?,
            )?),
            PluginAction::Disable { id } => Ok(serde_json::to_value(
                engine.plugin_set_enabled(id, false).await?,
            )?),
            PluginAction::Rollback { id } => {
                Ok(serde_json::to_value(engine.plugin_rollback(id).await?)?)
            }
            PluginAction::Uninstall { id } => {
                Ok(serde_json::to_value(engine.plugin_uninstall(id).await?)?)
            }
        }
    }
    .await;
    engine.shutdown(Duration::from_secs(5)).await;
    let out = action_res?;
    println!("{}", serde_json::to_string(&out)?);
    Ok(0)
}

/// Runs `loomi-dl accounts <subcommand>`. `accounts list` opens read-only WAL without locking `engine.lock`.
pub async fn run_accounts(global: &GlobalArgs, args: &AccountsArgs) -> Result<u8, LoomiError> {
    if matches!(args.action, AccountAction::List) {
        let overrides = global.to_overrides(None, false);
        let data_dir = loomi_dl_core::resolve_data_dir(overrides.data_dir.as_deref())?;
        let db = StateDb::open_readonly(&data_dir)?;
        let views: Vec<loomi_dl_core::models::AccountView> = db
            .list_accounts(None)?
            .into_iter()
            .map(Into::into)
            .collect();
        println!("{}", serde_json::to_string(&views)?);
        return Ok(0);
    }

    let overrides = global.to_overrides(None, false);
    let (_lock, engine) = build_engine(&overrides).await?;

    let result: Result<Option<serde_json::Value>, LoomiError> = async {
        match &args.action {
            AccountAction::List => unreachable!(),
            AccountAction::Login {
                provider,
                method,
                account_id,
                label,
                token,
                non_tty_wait,
            } => {
                let eff_label = label.as_deref();
                match method {
                    CliLoginMethod::Token => {
                        let owned_tok = if token.as_deref() == Some("-") {
                            use tokio::io::{AsyncBufReadExt, AsyncReadExt};
                            let mut reader =
                                tokio::io::BufReader::new(tokio::io::stdin().take(MAX_STDIN_TOKEN_BYTES));
                            let mut line = String::new();
                            let n = reader.read_line(&mut line).await.map_err(|e| {
                                LoomiError::new(
                                    ErrorCode::InvalidArgument,
                                    format!("failed reading token from stdin: {e}"),
                                )
                            })?;
                            if n == 0 || line.trim().is_empty() {
                                return Err(LoomiError::new(
                                    ErrorCode::InvalidArgument,
                                    "--token - read empty credential from stdin",
                                ));
                            }
                            line.trim().to_string()
                        } else {
                            token.clone().unwrap_or_default()
                        };
                        if owned_tok.trim().is_empty() {
                            Err(LoomiError::new(
                                ErrorCode::InvalidArgument,
                                "--method token requires non-empty --token",
                            ))
                        } else {
                            let (view, wake) = engine
                                .accounts
                                .login_token(
                                    provider,
                                    owned_tok.trim(),
                                    eff_label,
                                    account_id.as_deref(),
                                )
                                .await?;
                            let _ = engine.wake_tasks_for_account(provider, &view.account_id, wake);
                            Ok(Some(serde_json::to_value(view)?))
                        }
                    }
                    CliLoginMethod::Qr => {
                        engine
                            .accounts
                            .ensure_auth_method_supported(provider, &[AuthMethod::Qr])
                            .await?;
                        if !std::io::stdin().is_terminal() && !*non_tty_wait {
                            return Err(LoomiError::new(
                                ErrorCode::InvalidConfig,
                                "non-interactive terminal detected for --method qr; pass --non-tty-wait to poll",
                            ));
                        }
                        let start = engine
                            .accounts
                            .login_qr_start(provider, eff_label, account_id.as_deref())
                            .await?;
                        // Interactive QR prompts go strictly to stderr so stdout stays pure JSON.
                        let safe_provider = sanitize_qr_provider_name(provider);
                        let qr_png_path = std::env::temp_dir()
                            .join(format!("loomi-dl-qr-{safe_provider}.png"));
                        let _qr_guard = match decode_qr_png_base64(&start.qr_png_base64)
                            .and_then(|bytes| {
                                std::fs::write(&qr_png_path, bytes).map_err(|e| {
                                    LoomiError::new(
                                        ErrorCode::InvalidConfig,
                                        format!("failed writing temporary QR image: {e}"),
                                    )
                                })
                            }) {
                            Ok(()) => Some(TempQrFileGuard(qr_png_path.clone())),
                            Err(err) => {
                                eprintln!("QR image save warning: {}", err.message);
                                None
                            }
                        };
                        eprintln!("QR login hint: {}", start.hint);
                        eprintln!("QR content: {}", start.qr_content);
                        if _qr_guard.is_some() {
                            eprintln!("QR image saved to: {}", qr_png_path.display());
                        }
                        match render_qr_terminal(&start.qr_content) {
                            Ok(art) => eprint!("{art}"),
                            Err(err) => eprintln!("QR terminal render warning: {}", err.message),
                        }
                        let deadline =
                            tokio::time::Instant::now() + Duration::from_secs(QR_TIMEOUT_SECS);
                        let cancel = engine.root_cancel().clone();
                        loop {
                            if cancel.is_cancelled() {
                                let _ = engine
                                    .accounts
                                    .login_cancel(
                                        loomi_dl_core::models::AuthSessionKind::Qr,
                                        &start.qr_id,
                                    )
                                    .await;
                                break Ok(None);
                            }
                            if tokio::time::Instant::now() >= deadline {
                                break Err(LoomiError::new(
                                    ErrorCode::QrExpiredOrRejected,
                                    "QR login timed out after 180s",
                                ));
                            }
                            let poll_res = tokio::select! {
                                _ = cancel.cancelled() => {
                                    let _ = engine
                                        .accounts
                                        .login_cancel(
                                            loomi_dl_core::models::AuthSessionKind::Qr,
                                            &start.qr_id,
                                        )
                                        .await;
                                    return Ok(None);
                                }
                                r = engine.accounts.login_qr_poll(&start.qr_id) => r,
                            };
                            let (polled, wake) = match poll_res {
                                Ok(pair) => pair,
                                Err(err)
                                    if matches!(
                                        err.code,
                                        ErrorCode::NetworkErrorOrTimeout | ErrorCode::PluginTimeout
                                    ) =>
                                {
                                    eprintln!(
                                        "QR poll transient error ({}); retrying...",
                                        err.code.code_str()
                                    );
                                    tokio::select! {
                                        _ = cancel.cancelled() => {
                                            let _ = engine
                                                .accounts
                                                .login_cancel(
                                                    loomi_dl_core::models::AuthSessionKind::Qr,
                                                    &start.qr_id,
                                                )
                                                .await;
                                            return Ok(None);
                                        }
                                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                                    }
                                    continue;
                                }
                                Err(err) => return Err(err),
                            };
                            match polled.status {
                                AuthSessionStatus::Completed => {
                                    let acct = polled.account.ok_or_else(|| {
                                        LoomiError::new(
                                            ErrorCode::ProviderUpstreamChanged,
                                            "QR login completed without account view",
                                        )
                                    })?;
                                    let _ = engine.wake_tasks_for_account(
                                        provider,
                                        &acct.account_id,
                                        wake,
                                    );
                                    break Ok(Some(serde_json::to_value(acct)?));
                                }
                                AuthSessionStatus::Expired
                                | AuthSessionStatus::Rejected
                                | AuthSessionStatus::Cancelled
                                | AuthSessionStatus::Failed => {
                                    break Err(LoomiError::new(
                                        ErrorCode::QrExpiredOrRejected,
                                        format!("QR login ended with status {:?}", polled.status),
                                    ));
                                }
                                _ => {
                                    tokio::select! {
                                        _ = cancel.cancelled() => {
                                            let _ = engine
                                                .accounts
                                                .login_cancel(
                                                    loomi_dl_core::models::AuthSessionKind::Qr,
                                                    &start.qr_id,
                                                )
                                                .await;
                                            return Ok(None);
                                        }
                                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                                    }
                                }
                            }
                        }
                    }
                    CliLoginMethod::Oauth => {
                        engine
                            .accounts
                            .ensure_auth_method_supported(
                                provider,
                                &[AuthMethod::OauthLoopback, AuthMethod::OauthManual],
                            )
                            .await?;
                        if !std::io::stdin().is_terminal() && !*non_tty_wait {
                            return Err(LoomiError::new(
                                ErrorCode::InvalidConfig,
                                "non-interactive terminal detected for --method oauth; pass --non-tty-wait to wait",
                            ));
                        }
                        let eng_wake = engine.clone();
                        let pid_wake = provider.clone();
                        let start = engine
                            .accounts
                            .login_oauth_start(
                                provider,
                                eff_label,
                                account_id.as_deref(),
                                None,
                                move |acct, wake| {
                                    let _ = eng_wake.wake_tasks_for_account(
                                        &pid_wake,
                                        &acct.account_id,
                                        wake,
                                    );
                                },
                            )
                            .await?;
                        // Authorize URL goes strictly to stderr so stdout emits only sanitized AccountView JSON.
                        eprintln!("Open this URL to authorize: {}", start.authorize_url);
                        let deadline =
                            tokio::time::Instant::now() + Duration::from_secs(OAUTH_TIMEOUT_SECS);
                        let cancel = engine.root_cancel().clone();
                        if start.callback_mode == "manual_code" {
                            use tokio::io::AsyncBufReadExt;
                            eprintln!("Paste the authorization code or redirect URL and press Enter:");
                            let mut reader = tokio::io::BufReader::new(tokio::io::stdin());
                            let mut line = String::new();
                            let read_res = tokio::select! {
                                _ = cancel.cancelled() => {
                                    let _ = engine
                                        .accounts
                                        .login_cancel(
                                            loomi_dl_core::models::AuthSessionKind::Oauth,
                                            &start.oauth_session_id,
                                        )
                                        .await;
                                    return Ok(None);
                                }
                                _ = tokio::time::sleep_until(deadline) => {
                                    let _ = engine
                                        .accounts
                                        .login_cancel(
                                            loomi_dl_core::models::AuthSessionKind::Oauth,
                                            &start.oauth_session_id,
                                        )
                                        .await;
                                    return Err(LoomiError::new(
                                        ErrorCode::QrExpiredOrRejected,
                                        "OAuth manual login timed out after 300s",
                                    ));
                                }
                                r = reader.read_line(&mut line) => r,
                            };
                            let n = read_res.map_err(|e| {
                                LoomiError::new(
                                    ErrorCode::InvalidArgument,
                                    format!("failed reading OAuth code from stdin: {e}"),
                                )
                            })?;
                            if n == 0 || line.trim().is_empty() {
                                let _ = engine
                                    .accounts
                                    .login_cancel(
                                        loomi_dl_core::models::AuthSessionKind::Oauth,
                                        &start.oauth_session_id,
                                    )
                                    .await;
                                return Err(LoomiError::new(
                                    ErrorCode::InvalidArgument,
                                    "empty OAuth authorization code input",
                                ));
                            }
                            let (view, wake) = engine
                                .accounts
                                .login_oauth_finish(&start.oauth_session_id, line.trim())
                                .await?;
                            let _ = engine.wake_tasks_for_account(provider, &view.account_id, wake);
                            return Ok(Some(serde_json::to_value(view)?));
                        }
                        loop {
                            if cancel.is_cancelled() {
                                let _ = engine
                                    .accounts
                                    .login_cancel(
                                        loomi_dl_core::models::AuthSessionKind::Oauth,
                                        &start.oauth_session_id,
                                    )
                                    .await;
                                break Ok(None);
                            }
                            if tokio::time::Instant::now() >= deadline {
                                break Err(LoomiError::new(
                                    ErrorCode::QrExpiredOrRejected,
                                    "OAuth login timed out after 300s",
                                ));
                            }
                            let poll_res = tokio::select! {
                                _ = cancel.cancelled() => {
                                    let _ = engine
                                        .accounts
                                        .login_cancel(
                                            loomi_dl_core::models::AuthSessionKind::Oauth,
                                            &start.oauth_session_id,
                                        )
                                        .await;
                                    return Ok(None);
                                }
                                r = engine.accounts.login_oauth_poll(&start.oauth_session_id) => r,
                            };
                            let polled = poll_res?;
                            match polled.status {
                                AuthSessionStatus::Completed => {
                                    let acct = polled.account.ok_or_else(|| {
                                        LoomiError::new(
                                            ErrorCode::ProviderUpstreamChanged,
                                            "OAuth login completed without account view",
                                        )
                                    })?;
                                    break Ok(Some(serde_json::to_value(acct)?));
                                }
                                AuthSessionStatus::Expired
                                | AuthSessionStatus::Rejected
                                | AuthSessionStatus::Cancelled
                                | AuthSessionStatus::Failed => {
                                    break Err(LoomiError::new(
                                        ErrorCode::QrExpiredOrRejected,
                                        format!("OAuth login ended with status {:?}", polled.status),
                                    ));
                                }
                                _ => {
                                    tokio::select! {
                                        _ = cancel.cancelled() => {
                                            let _ = engine
                                                .accounts
                                                .login_cancel(
                                                    loomi_dl_core::models::AuthSessionKind::Oauth,
                                                    &start.oauth_session_id,
                                                )
                                                .await;
                                            return Ok(None);
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            AccountAction::Check { id } => Ok(Some(serde_json::to_value(
                engine.accounts.check_account(id).await?,
            )?)),
            AccountAction::SetDefault { id } => Ok(Some(serde_json::to_value(
                engine.accounts.set_default(id)?,
            )?)),
            AccountAction::SetStagingPolicy { id, auto } => Ok(Some(serde_json::to_value(
                engine.accounts.set_staging_policy(id, *auto)?,
            )?)),
            AccountAction::Remove { id } => Ok(Some(serde_json::to_value(
                engine.remove_account(id).await?,
            )?)),
        }
    }
    .await;

    engine.shutdown(Duration::from_secs(5)).await;
    match result? {
        Some(json) => {
            println!("{}", serde_json::to_string(&json)?);
            Ok(0)
        }
        None => Ok(ErrorCode::Interrupted.exit_code()),
    }
}

fn spawn_ctrl_c_cancel(cancel: tokio_util::sync::CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => { cancel.cancel(); }
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => { cancel.cancel(); }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            cancel.cancel();
        }
    })
}

struct ReadonlyNullPrimitives {
    proxy: Arc<RwLock<loomi_dl_core::models::ProxyConfig>>,
    allow_loopback: bool,
}

#[async_trait::async_trait]
impl loomi_dl_core::models::HostPrimitives for ReadonlyNullPrimitives {
    async fn get_account_credentials(
        &self,
        _p: &str,
        _a: &str,
    ) -> loomi_dl_core::LoomiResult<Option<loomi_dl_core::models::AccountCredentials>> {
        Ok(None)
    }
    async fn get_account_context(
        &self,
        p: &str,
        _a: &str,
    ) -> loomi_dl_core::LoomiResult<loomi_dl_core::models::PluginAccountContext> {
        Ok(loomi_dl_core::models::PluginAccountContext {
            account_id: None,
            provider_id: p.to_string(),
            has_credentials: false,
            expires_at: None,
            public_meta: serde_json::json!({}),
        })
    }
    async fn kv_get(
        &self,
        _p: &str,
        _a: &str,
        _k: &str,
    ) -> loomi_dl_core::LoomiResult<Option<String>> {
        Ok(None)
    }
    async fn kv_set(
        &self,
        _p: &str,
        _a: &str,
        _k: &str,
        _v: &str,
    ) -> loomi_dl_core::LoomiResult<()> {
        Ok(())
    }
    fn allow_loopback_downloads(&self) -> bool {
        self.allow_loopback
    }
    fn proxy_config(&self) -> loomi_dl_core::models::ProxyConfig {
        self.proxy.read().map(|g| g.clone()).unwrap_or_default()
    }
}
