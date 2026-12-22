use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use chrono::Utc;
use dashmap::DashMap;
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;

use crate::db::StateDb;
use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::events::{EngineEvent, EventBroadcaster};
use crate::models::{
    AccountCredentials, AccountProfile, AccountRecord, AccountStatus, AccountView, AuthHookCommit,
    AuthMethod, AuthSessionEvent, AuthSessionKind, AuthSessionStatus, OAUTH_TIMEOUT_SECS,
    PluginHookRequest, PluginRuntimeBridge, QR_TIMEOUT_SECS, now_rfc3339,
};
use crate::oauth_loopback::{OAuthCallbackOutcome, OAuthLoopbackHandle, start_oauth_loopback};
use crate::vault::AccountVault;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QrStartView {
    pub qr_id: String,
    pub qr_content: String,
    pub qr_png_base64: String,
    pub hint: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QrPollView {
    pub qr_id: String,
    pub status: AuthSessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<crate::error::ErrorDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStartView {
    pub oauth_session_id: String,
    pub authorize_url: String,
    pub callback_mode: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OAuthPollView {
    pub oauth_session_id: String,
    pub status: AuthSessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<crate::error::ErrorDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountRemoveResult {
    pub removed_id: String,
    pub affected_task_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_default_account_id: Option<String>,
    pub settled_staging_notice_ids: Vec<String>,
}

struct ActiveQrSession {
    provider_id: String,
    session_token: String,
    label: Option<String>,
    relogin_account_id: Option<String>,
    status: AuthSessionStatus,
    account: Option<AccountView>,
    error: Option<crate::error::ErrorDetail>,
    cancel: CancellationToken,
    expires_at: chrono::DateTime<Utc>,
}

struct ActiveOAuthSession {
    provider_id: String,
    label: Option<String>,
    relogin_account_id: Option<String>,
    callback_mode: String,
    state: String,
    status: AuthSessionStatus,
    account: Option<AccountView>,
    error: Option<crate::error::ErrorDetail>,
    loopback: Option<OAuthLoopbackHandle>,
    expires_at: chrono::DateTime<Utc>,
}

// A login owns its own refresh queue. Replacing the queue also invalidates
// outstanding responses when a provider reissues identical credentials.
#[derive(Default)]
struct LoginRefresh {
    queue: Arc<Mutex<()>>,
    epoch: u64,
    last_error: Option<(ErrorCode, String)>,
}

/// Multi-account orchestrator owning credential writes, QR/OAuth sessions,
/// coalesced single-account `refreshAuth`, and account lifecycle state.
pub struct AccountService {
    allow_loopback: bool,
    db: Arc<StateDb>,
    vault: Arc<AccountVault>,
    plugins: Arc<dyn PluginRuntimeBridge>,
    events: Arc<EventBroadcaster>,
    qr_sessions: Arc<Mutex<BTreeMap<String, ActiveQrSession>>>,
    oauth_sessions: Arc<Mutex<BTreeMap<String, ActiveOAuthSession>>>,
    refresh: DashMap<String, LoginRefresh>,
    qr_timeout: Duration,
    oauth_timeout: Duration,
}

// Keep the original hook private to the task. Clients still see the v1 browser challenge.
pub(crate) fn refresh_error(err: LoomiError) -> LoomiError {
    if err.code == ErrorCode::CaptchaRequired && err.details.contains_key("challengeType") {
        err.with_detail("refreshAuth", serde_json::json!(true))
    } else {
        err
    }
}

impl AccountService {
    pub fn new(
        db: Arc<StateDb>,
        vault: Arc<AccountVault>,
        plugins: Arc<dyn PluginRuntimeBridge>,
        events: Arc<EventBroadcaster>,
    ) -> Arc<Self> {
        Self::with_allow_loopback(db, vault, plugins, events, false)
    }
    pub fn with_allow_loopback(
        db: Arc<StateDb>,
        vault: Arc<AccountVault>,
        plugins: Arc<dyn PluginRuntimeBridge>,
        events: Arc<EventBroadcaster>,
        allow_loopback: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            allow_loopback,
            db,
            vault,
            plugins,
            events,
            qr_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            oauth_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            refresh: DashMap::new(),
            qr_timeout: Duration::from_secs(QR_TIMEOUT_SECS),
            oauth_timeout: Duration::from_secs(OAUTH_TIMEOUT_SECS),
        })
    }

    pub fn list(&self, provider_id: Option<&str>) -> LoomiResult<Vec<AccountView>> {
        Ok(self
            .db
            .list_accounts(provider_id)?
            .into_iter()
            .map(AccountView::from)
            .collect())
    }

    pub fn get(&self, account_id: &str) -> LoomiResult<AccountRecord> {
        self.db.get_account(account_id)?.ok_or_else(|| {
            LoomiError::new(
                ErrorCode::AccountNotFound,
                format!("account '{account_id}' not found"),
            )
        })
    }

    pub fn get_default_for_provider(
        &self,
        provider_id: &str,
    ) -> LoomiResult<Option<AccountRecord>> {
        let accounts = self.db.list_accounts(Some(provider_id))?;
        Ok(accounts
            .iter()
            .find(|a| a.is_default)
            .cloned()
            .or_else(|| accounts.into_iter().next()))
    }

    /// Commits credentials returned strictly from the 4 allowed auth hooks
    /// (`loginQrPoll` completed, `loginToken`, `loginOAuthFinish`, `refreshAuth`).
    /// Returns `(AccountView, was_promoted_or_first_default)`.
    pub fn commit_auth_result(
        &self,
        provider_id: &str,
        label: Option<&str>,
        relogin_account_id: Option<&str>,
        commit: AuthHookCommit,
    ) -> LoomiResult<(AccountView, bool)> {
        let now = now_rfc3339();
        if let Some(aid) = relogin_account_id {
            let mut login = self.refresh.entry(aid.to_string()).or_default();
            let prev = self.get(aid)?;
            if prev.provider_id != provider_id {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "relogin accountId belongs to a different provider",
                ));
            }
            let mut existing = prev.clone();
            if let Some(new_label) = label
                && !new_label.trim().is_empty()
            {
                let trimmed = new_label.trim();
                let siblings = self.db.list_accounts(Some(provider_id))?;
                if siblings
                    .iter()
                    .any(|a| a.account_id != aid && a.label == trimmed)
                {
                    return Err(LoomiError::new(
                        ErrorCode::DuplicateAccountLabel,
                        format!(
                            "account label '{trimmed}' already exists for provider '{provider_id}'"
                        ),
                    ));
                }
                existing.label = trimmed.to_string();
            }
            existing.status = AccountStatus::Active;
            existing.plugin_missing = false;
            if let Some(p) = commit.profile {
                existing.profile = Some(p);
            }
            existing.updated_at = now;
            // Update DB metadata before writing vault so duplicate-label errors never clobber creds.
            self.db.update_account(&existing)?;
            if let Err(err) =
                self.vault
                    .set_credentials(provider_id, &existing.account_id, commit.credentials)
            {
                let _ = self.db.update_account(&prev);
                return Err(err);
            }
            *login = LoginRefresh::default();
            let was_default = existing.is_default;
            return Ok((AccountView::from(existing), was_default));
        }

        let trimmed_label = label.map(str::trim).unwrap_or("");
        if trimmed_label.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "label is required when adding a new account",
            ));
        }
        let existing_same = self.db.list_accounts(Some(provider_id))?;
        let is_first = existing_same.is_empty();
        if existing_same.iter().any(|a| a.label == trimmed_label) {
            return Err(LoomiError::new(
                ErrorCode::DuplicateAccountLabel,
                format!(
                    "account label '{trimmed_label}' already exists for provider '{provider_id}'"
                ),
            ));
        }

        let account_id = format!("acc-{}", uuid::Uuid::new_v4());
        let record = AccountRecord {
            account_id: account_id.clone(),
            provider_id: provider_id.to_string(),
            label: trimmed_label.to_string(),
            is_default: is_first,
            auto_allow_staging: false,
            status: AccountStatus::Active,
            profile: commit.profile,
            plugin_missing: false,
            created_at: now.clone(),
            updated_at: now,
        };
        self.db.insert_account(&record)?;
        if let Err(err) = self
            .vault
            .set_credentials(provider_id, &account_id, commit.credentials)
        {
            let _ = self.db.delete_account(&account_id);
            return Err(err);
        }
        // Carry over pre-login device identifiers / captcha tokens stored under `__default__`.
        if let Err(err) = self
            .vault
            .migrate_kv_default_to_account(provider_id, &account_id)
        {
            let _ = self.vault.remove_account(provider_id, &account_id);
            let _ = self.db.delete_account(&account_id);
            return Err(err);
        }
        Ok((AccountView::from(record), is_first))
    }

    pub async fn ensure_auth_method_supported(
        &self,
        provider_id: &str,
        required: &[AuthMethod],
    ) -> LoomiResult<crate::models::PluginView> {
        let Some(plugin) = self.plugins.get_plugin(provider_id).await? else {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("plugin '{provider_id}' not found"),
            ));
        };
        if !plugin.enabled {
            return Err(LoomiError::new(
                ErrorCode::UnsupportedHost,
                format!("plugin '{provider_id}' is disabled"),
            ));
        }
        if !required.iter().any(|r| plugin.auth_methods.contains(r)) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("plugin '{provider_id}' does not support requested login method"),
            ));
        }
        Ok(plugin)
    }

    pub async fn login_token(
        &self,
        provider_id: &str,
        token_input: &str,
        label: Option<&str>,
        relogin_account_id: Option<&str>,
    ) -> LoomiResult<(AccountView, bool)> {
        self.ensure_auth_method_supported(provider_id, &[AuthMethod::Token])
            .await?;
        if token_input.trim().is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "tokenInput must not be empty",
            ));
        }
        if relogin_account_id.is_none() && label.is_none_or(|l| l.trim().is_empty()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "label is required for new token login",
            ));
        }
        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.to_string(),
                hook: "loginToken".to_string(),
                account_id: relogin_account_id.map(ToString::to_string),
                payload: serde_json::json!({ "tokenInput": token_input }),
                allow_refresh_token_inject: false,
                is_auth_hook: true,
            })
            .await?;
        if let Some(challenge) =
            crate::captcha::parse_browser_handoff_payload(&ret, self.allow_loopback)?
        {
            return Err(crate::captcha::browser_handoff_to_error(&challenge));
        }
        let commit = parse_auth_commit(&ret)?;
        self.commit_auth_result(provider_id, label, relogin_account_id, commit)
    }

    pub async fn login_qr_start(
        &self,
        provider_id: &str,
        label: Option<&str>,
        relogin_account_id: Option<&str>,
    ) -> LoomiResult<QrStartView> {
        self.ensure_auth_method_supported(provider_id, &[AuthMethod::Qr])
            .await?;
        if relogin_account_id.is_none() && label.is_none_or(|l| l.trim().is_empty()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "label is required for new QR login",
            ));
        }
        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.to_string(),
                hook: "loginQrStart".to_string(),
                account_id: relogin_account_id.map(ToString::to_string),
                payload: serde_json::json!({}),
                allow_refresh_token_inject: false,
                is_auth_hook: true,
            })
            .await?;
        let session_token = ret
            .get("sessionToken")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let qr_content = ret
            .get("qrContent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let hint = ret
            .get("hint")
            .and_then(|v| v.as_str())
            .unwrap_or("Scan QR code to sign in")
            .to_string();
        let qr_png_base64 = render_qr_png_base64(&qr_content)?;
        let qr_id = format!("qr-{}", uuid::Uuid::new_v4());
        let expires_at =
            Utc::now() + chrono::Duration::milliseconds(self.qr_timeout.as_millis() as i64);

        self.qr_sessions.lock().await.insert(
            qr_id.clone(),
            ActiveQrSession {
                provider_id: provider_id.to_string(),
                session_token,
                label: label.map(ToString::to_string),
                relogin_account_id: relogin_account_id.map(ToString::to_string),
                status: AuthSessionStatus::Waiting,
                account: None,
                error: None,
                cancel: CancellationToken::new(),
                expires_at,
            },
        );
        self.events
            .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                kind: AuthSessionKind::Qr,
                session_id: qr_id.clone(),
                provider_id: provider_id.to_string(),
                status: AuthSessionStatus::Waiting,
                account: None,
                error: None,
            }));

        Ok(QrStartView {
            qr_id,
            qr_content,
            qr_png_base64,
            hint,
            expires_at: expires_at.to_rfc3339(),
        })
    }

    pub async fn login_qr_poll(&self, qr_id: &str) -> LoomiResult<(QrPollView, bool)> {
        let (
            provider_id,
            session_token,
            label,
            relogin_id,
            expired,
            current_status,
            acct,
            err_opt,
            cancel,
        ) = {
            let mut map = self.qr_sessions.lock().await;
            let Some(sess) = map.get_mut(qr_id) else {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    format!("QR session '{qr_id}' not found"),
                ));
            };
            let is_exp = Utc::now() >= sess.expires_at && !is_terminal_auth_status(sess.status);
            if is_exp {
                sess.status = AuthSessionStatus::Expired;
            }
            (
                sess.provider_id.clone(),
                sess.session_token.clone(),
                sess.label.clone(),
                sess.relogin_account_id.clone(),
                is_exp,
                sess.status,
                sess.account.clone(),
                sess.error.clone(),
                sess.cancel.clone(),
            )
        };

        if is_terminal_auth_status(current_status) || expired {
            if expired {
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Qr,
                        session_id: qr_id.to_string(),
                        provider_id,
                        status: AuthSessionStatus::Expired,
                        account: None,
                        error: None,
                    }));
            }
            return Ok((
                QrPollView {
                    qr_id: qr_id.to_string(),
                    status: if expired {
                        AuthSessionStatus::Expired
                    } else {
                        current_status
                    },
                    account: acct,
                    error: err_opt,
                },
                false,
            ));
        }

        if cancel.is_cancelled() {
            return Ok((
                QrPollView {
                    qr_id: qr_id.to_string(),
                    status: AuthSessionStatus::Cancelled,
                    account: None,
                    error: None,
                },
                false,
            ));
        }

        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.clone(),
                hook: "loginQrPoll".to_string(),
                account_id: relogin_id.clone(),
                payload: serde_json::json!({ "sessionToken": session_token }),
                allow_refresh_token_inject: false,
                is_auth_hook: true,
            })
            .await?;
        let status_str = ret
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("waiting");
        match status_str {
            "scanned" => {
                let mut map = self.qr_sessions.lock().await;
                let Some(s) = map.get_mut(qr_id) else {
                    return Err(LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        format!("QR session '{qr_id}' not found"),
                    ));
                };
                if s.cancel.is_cancelled() || is_terminal_auth_status(s.status) {
                    return Ok((
                        QrPollView {
                            qr_id: qr_id.to_string(),
                            status: s.status,
                            account: s.account.clone(),
                            error: s.error.clone(),
                        },
                        false,
                    ));
                }
                s.status = AuthSessionStatus::Scanned;
                drop(map);
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Qr,
                        session_id: qr_id.to_string(),
                        provider_id,
                        status: AuthSessionStatus::Scanned,
                        account: None,
                        error: None,
                    }));
                Ok((
                    QrPollView {
                        qr_id: qr_id.to_string(),
                        status: AuthSessionStatus::Scanned,
                        account: None,
                        error: None,
                    },
                    false,
                ))
            }
            "completed" => {
                // Re-check terminal/cancel guard while holding the session lock before committing credentials.
                let commit = parse_auth_commit(&ret)?;
                let mut map = self.qr_sessions.lock().await;
                let Some(s) = map.get_mut(qr_id) else {
                    return Err(LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        format!("QR session '{qr_id}' not found"),
                    ));
                };
                if s.cancel.is_cancelled() || is_terminal_auth_status(s.status) {
                    return Ok((
                        QrPollView {
                            qr_id: qr_id.to_string(),
                            status: s.status,
                            account: s.account.clone(),
                            error: s.error.clone(),
                        },
                        false,
                    ));
                }
                let (view, wake_default) = self.commit_auth_result(
                    &provider_id,
                    label.as_deref(),
                    relogin_id.as_deref(),
                    commit,
                )?;
                s.status = AuthSessionStatus::Completed;
                s.account = Some(view.clone());
                drop(map);
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Qr,
                        session_id: qr_id.to_string(),
                        provider_id,
                        status: AuthSessionStatus::Completed,
                        account: Some(view.clone()),
                        error: None,
                    }));
                Ok((
                    QrPollView {
                        qr_id: qr_id.to_string(),
                        status: AuthSessionStatus::Completed,
                        account: Some(view),
                        error: None,
                    },
                    wake_default,
                ))
            }
            "expired" => {
                let mut map = self.qr_sessions.lock().await;
                if let Some(s) = map.get_mut(qr_id) {
                    if is_terminal_auth_status(s.status) {
                        return Ok((
                            QrPollView {
                                qr_id: qr_id.to_string(),
                                status: s.status,
                                account: s.account.clone(),
                                error: s.error.clone(),
                            },
                            false,
                        ));
                    }
                    s.status = AuthSessionStatus::Expired;
                }
                drop(map);
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Qr,
                        session_id: qr_id.to_string(),
                        provider_id,
                        status: AuthSessionStatus::Expired,
                        account: None,
                        error: None,
                    }));
                Ok((
                    QrPollView {
                        qr_id: qr_id.to_string(),
                        status: AuthSessionStatus::Expired,
                        account: None,
                        error: None,
                    },
                    false,
                ))
            }
            "rejected" => {
                let mut map = self.qr_sessions.lock().await;
                if let Some(s) = map.get_mut(qr_id) {
                    if is_terminal_auth_status(s.status) {
                        return Ok((
                            QrPollView {
                                qr_id: qr_id.to_string(),
                                status: s.status,
                                account: s.account.clone(),
                                error: s.error.clone(),
                            },
                            false,
                        ));
                    }
                    s.status = AuthSessionStatus::Rejected;
                }
                drop(map);
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Qr,
                        session_id: qr_id.to_string(),
                        provider_id,
                        status: AuthSessionStatus::Rejected,
                        account: None,
                        error: None,
                    }));
                Ok((
                    QrPollView {
                        qr_id: qr_id.to_string(),
                        status: AuthSessionStatus::Rejected,
                        account: None,
                        error: None,
                    },
                    false,
                ))
            }
            _ => Ok((
                QrPollView {
                    qr_id: qr_id.to_string(),
                    status: AuthSessionStatus::Waiting,
                    account: None,
                    error: None,
                },
                false,
            )),
        }
    }

    /// Starts an OAuth flow. When `callback_mode` is omitted, defaults to `"loopback"` if the
    /// plugin declares `oauth_loopback`, otherwise `"manual_code"`.
    pub async fn login_oauth_start<F>(
        self: &Arc<Self>,
        provider_id: &str,
        label: Option<&str>,
        relogin_account_id: Option<&str>,
        callback_mode: Option<&str>,
        on_completed: F,
    ) -> LoomiResult<OAuthStartView>
    where
        F: Fn(AccountView, bool) + Send + Sync + 'static,
    {
        let plugin = self
            .ensure_auth_method_supported(
                provider_id,
                &[AuthMethod::OauthLoopback, AuthMethod::OauthManual],
            )
            .await?;
        if relogin_account_id.is_none() && label.is_none_or(|l| l.trim().is_empty()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "label is required for new OAuth login",
            ));
        }

        let chosen_mode = match callback_mode {
            Some("loopback") => {
                if !plugin.auth_methods.contains(&AuthMethod::OauthLoopback) {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "plugin does not support loopback OAuth",
                    ));
                }
                "loopback"
            }
            Some("manual_code") => {
                if !plugin.auth_methods.contains(&AuthMethod::OauthManual) {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "plugin does not support manual_code OAuth",
                    ));
                }
                "manual_code"
            }
            Some(other) => {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid callbackMode '{other}'"),
                ));
            }
            None => {
                if plugin.auth_methods.contains(&AuthMethod::OauthLoopback) {
                    "loopback"
                } else {
                    "manual_code"
                }
            }
        };

        let (loopback_handle, loopback_rx, redirect_uri, state) = if chosen_mode == "loopback" {
            let (h, rx) = start_oauth_loopback(self.oauth_timeout).await?;
            let uri = h.redirect_uri.clone();
            let st = h.state.clone();
            (Some(h), Some(rx), uri, st)
        } else {
            let st = uuid::Uuid::new_v4().simple().to_string();
            (None, None, "urn:ietf:wg:oauth:2.0:oob".to_string(), st)
        };

        let ret = match self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.to_string(),
                hook: "loginOAuthStart".to_string(),
                account_id: relogin_account_id.map(ToString::to_string),
                payload: serde_json::json!({
                    "redirectUri": redirect_uri,
                    "state": state,
                }),
                allow_refresh_token_inject: false,
                is_auth_hook: true,
            })
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if let Some(h) = loopback_handle {
                    h.cancel();
                }
                return Err(err);
            }
        };

        let authorize_url = ret
            .get("authorizeUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let oauth_session_id = format!("oa-{}", uuid::Uuid::new_v4());
        let expires_at =
            Utc::now() + chrono::Duration::milliseconds(self.oauth_timeout.as_millis() as i64);

        self.oauth_sessions.lock().await.insert(
            oauth_session_id.clone(),
            ActiveOAuthSession {
                provider_id: provider_id.to_string(),
                label: label.map(ToString::to_string),
                relogin_account_id: relogin_account_id.map(ToString::to_string),
                callback_mode: chosen_mode.to_string(),
                state,
                status: AuthSessionStatus::Waiting,
                account: None,
                error: None,
                loopback: loopback_handle,
                expires_at,
            },
        );
        self.events
            .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                kind: AuthSessionKind::Oauth,
                session_id: oauth_session_id.clone(),
                provider_id: provider_id.to_string(),
                status: AuthSessionStatus::Waiting,
                account: None,
                error: None,
            }));

        if let Some(rx) = loopback_rx {
            let svc = self.clone();
            let sid = oauth_session_id.clone();
            let pid = provider_id.to_string();
            let lbl = label.map(ToString::to_string);
            let relogin = relogin_account_id.map(ToString::to_string);
            tokio::spawn(async move {
                let Ok(outcome) = rx.await else {
                    return;
                };
                match outcome {
                    OAuthCallbackOutcome::Code(code) => {
                        match svc
                            .finish_oauth_internal(
                                &sid,
                                &pid,
                                lbl.as_deref(),
                                relogin.as_deref(),
                                &code,
                            )
                            .await
                        {
                            Ok((view, wake)) => on_completed(view, wake),
                            Err(err) => {
                                let detail = err.to_detail();
                                let mut should_emit = false;
                                if let Some(s) = svc.oauth_sessions.lock().await.get_mut(&sid)
                                    && !is_terminal_auth_status(s.status)
                                {
                                    s.status = AuthSessionStatus::Failed;
                                    s.error = Some(detail.clone());
                                    s.loopback = None;
                                    should_emit = true;
                                }
                                if should_emit {
                                    svc.events.emit(EngineEvent::AuthSessionUpdated(
                                        AuthSessionEvent {
                                            kind: AuthSessionKind::Oauth,
                                            session_id: sid,
                                            provider_id: pid,
                                            status: AuthSessionStatus::Failed,
                                            account: None,
                                            error: Some(detail),
                                        },
                                    ));
                                }
                            }
                        }
                    }
                    OAuthCallbackOutcome::Rejected(msg) => {
                        let detail =
                            LoomiError::new(ErrorCode::QrExpiredOrRejected, msg).to_detail();
                        let mut should_emit = false;
                        if let Some(s) = svc.oauth_sessions.lock().await.get_mut(&sid)
                            && !is_terminal_auth_status(s.status)
                        {
                            s.status = AuthSessionStatus::Rejected;
                            s.error = Some(detail.clone());
                            s.loopback = None;
                            should_emit = true;
                        }
                        if should_emit {
                            svc.events
                                .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                                    kind: AuthSessionKind::Oauth,
                                    session_id: sid,
                                    provider_id: pid,
                                    status: AuthSessionStatus::Rejected,
                                    account: None,
                                    error: Some(detail),
                                }));
                        }
                    }
                    OAuthCallbackOutcome::Expired => {
                        let mut should_emit = false;
                        if let Some(s) = svc.oauth_sessions.lock().await.get_mut(&sid)
                            && !is_terminal_auth_status(s.status)
                        {
                            s.status = AuthSessionStatus::Expired;
                            s.loopback = None;
                            should_emit = true;
                        }
                        if should_emit {
                            svc.events
                                .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                                    kind: AuthSessionKind::Oauth,
                                    session_id: sid,
                                    provider_id: pid,
                                    status: AuthSessionStatus::Expired,
                                    account: None,
                                    error: None,
                                }));
                        }
                    }
                    OAuthCallbackOutcome::Cancelled => {
                        if let Some(s) = svc.oauth_sessions.lock().await.get_mut(&sid) {
                            if !is_terminal_auth_status(s.status) {
                                s.status = AuthSessionStatus::Cancelled;
                            }
                            s.loopback = None;
                        }
                    }
                }
            });
        }

        Ok(OAuthStartView {
            oauth_session_id,
            authorize_url,
            callback_mode: chosen_mode.to_string(),
            expires_at: expires_at.to_rfc3339(),
        })
    }

    pub async fn login_oauth_poll(&self, oauth_session_id: &str) -> LoomiResult<OAuthPollView> {
        let mut map = self.oauth_sessions.lock().await;
        let Some(sess) = map.get_mut(oauth_session_id) else {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("OAuth session '{oauth_session_id}' not found"),
            ));
        };
        if Utc::now() >= sess.expires_at && !is_terminal_auth_status(sess.status) {
            sess.status = AuthSessionStatus::Expired;
            if let Some(h) = sess.loopback.take() {
                h.cancel();
            }
            self.events
                .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                    kind: AuthSessionKind::Oauth,
                    session_id: oauth_session_id.to_string(),
                    provider_id: sess.provider_id.clone(),
                    status: AuthSessionStatus::Expired,
                    account: None,
                    error: None,
                }));
        }
        Ok(OAuthPollView {
            oauth_session_id: oauth_session_id.to_string(),
            status: sess.status,
            account: sess.account.clone(),
            error: sess.error.clone(),
        })
    }

    /// Manual code finish endpoint (`callbackMode == "manual_code"` only).
    pub async fn login_oauth_finish(
        &self,
        oauth_session_id: &str,
        code_or_redirect_url: &str,
    ) -> LoomiResult<(AccountView, bool)> {
        let (pid, lbl, relogin, mode, expected_state) = {
            let map = self.oauth_sessions.lock().await;
            let Some(sess) = map.get(oauth_session_id) else {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    format!("OAuth session '{oauth_session_id}' not found"),
                ));
            };
            (
                sess.provider_id.clone(),
                sess.label.clone(),
                sess.relogin_account_id.clone(),
                sess.callback_mode.clone(),
                sess.state.clone(),
            )
        };
        if mode != "manual_code" {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "login_oauth_finish is only valid for manual_code OAuth sessions",
            ));
        }
        let code = extract_oauth_code(code_or_redirect_url, &expected_state)?;
        self.finish_oauth_internal(
            oauth_session_id,
            &pid,
            lbl.as_deref(),
            relogin.as_deref(),
            &code,
        )
        .await
    }

    async fn finish_oauth_internal(
        &self,
        sid: &str,
        provider_id: &str,
        label: Option<&str>,
        relogin_id: Option<&str>,
        code: &str,
    ) -> LoomiResult<(AccountView, bool)> {
        {
            let map = self.oauth_sessions.lock().await;
            let Some(s) = map.get(sid) else {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    format!("OAuth session '{sid}' not found"),
                ));
            };
            if is_terminal_auth_status(s.status) {
                return Err(LoomiError::new(
                    ErrorCode::QrExpiredOrRejected,
                    format!(
                        "OAuth session '{sid}' already ended with status {:?}",
                        s.status
                    ),
                ));
            }
        }
        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.to_string(),
                hook: "loginOAuthFinish".to_string(),
                account_id: relogin_id.map(ToString::to_string),
                payload: serde_json::json!({ "code": code, "codeOrRedirectUrl": code }),
                allow_refresh_token_inject: false,
                is_auth_hook: true,
            })
            .await?;
        let commit = parse_auth_commit(&ret)?;
        // Re-check terminal status under session lock after awaiting hook before committing creds.
        let mut map = self.oauth_sessions.lock().await;
        let Some(s) = map.get_mut(sid) else {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("OAuth session '{sid}' not found"),
            ));
        };
        if is_terminal_auth_status(s.status) {
            return Err(LoomiError::new(
                ErrorCode::QrExpiredOrRejected,
                format!("OAuth session '{sid}' cancelled or expired during token exchange"),
            ));
        }
        let (view, wake) = self.commit_auth_result(provider_id, label, relogin_id, commit)?;
        s.status = AuthSessionStatus::Completed;
        s.account = Some(view.clone());
        s.loopback = None;
        drop(map);
        self.events
            .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                kind: AuthSessionKind::Oauth,
                session_id: sid.to_string(),
                provider_id: provider_id.to_string(),
                status: AuthSessionStatus::Completed,
                account: Some(view.clone()),
                error: None,
            }));
        Ok((view, wake))
    }

    pub async fn login_cancel(&self, kind: AuthSessionKind, session_id: &str) -> LoomiResult<()> {
        match kind {
            AuthSessionKind::Qr => {
                let mut map = self.qr_sessions.lock().await;
                let Some(sess) = map.get_mut(session_id) else {
                    return Err(LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        format!("QR session '{session_id}' not found"),
                    ));
                };
                if is_terminal_auth_status(sess.status) {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!(
                            "QR session '{session_id}' already in terminal status {:?}",
                            sess.status
                        ),
                    ));
                }
                sess.cancel.cancel();
                sess.status = AuthSessionStatus::Cancelled;
                let pid = sess.provider_id.clone();
                drop(map);
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Qr,
                        session_id: session_id.to_string(),
                        provider_id: pid,
                        status: AuthSessionStatus::Cancelled,
                        account: None,
                        error: None,
                    }));
                Ok(())
            }
            AuthSessionKind::Oauth => {
                let mut map = self.oauth_sessions.lock().await;
                let Some(sess) = map.get_mut(session_id) else {
                    return Err(LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        format!("OAuth session '{session_id}' not found"),
                    ));
                };
                if is_terminal_auth_status(sess.status) {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!(
                            "OAuth session '{session_id}' already in terminal status {:?}",
                            sess.status
                        ),
                    ));
                }
                if let Some(h) = sess.loopback.take() {
                    h.cancel();
                }
                sess.status = AuthSessionStatus::Cancelled;
                let pid = sess.provider_id.clone();
                drop(map);
                self.events
                    .emit(EngineEvent::AuthSessionUpdated(AuthSessionEvent {
                        kind: AuthSessionKind::Oauth,
                        session_id: session_id.to_string(),
                        provider_id: pid,
                        status: AuthSessionStatus::Cancelled,
                        account: None,
                        error: None,
                    }));
                Ok(())
            }
        }
    }

    pub async fn check_account(&self, account_id: &str) -> LoomiResult<AccountView> {
        let mut refreshed = false;
        loop {
            let mut record = self.get(account_id)?;
            let ret = self
                .plugins
                .invoke_hook(PluginHookRequest {
                    provider_id: record.provider_id.clone(),
                    hook: "checkAccount".to_string(),
                    account_id: Some(account_id.to_string()),
                    payload: serde_json::json!({}),
                    allow_refresh_token_inject: false,
                    is_auth_hook: false,
                })
                .await;
            match ret {
                Ok(val) => {
                    crate::captcha::check_browser_handoff(&val, self.allow_loopback)?;
                    if val.get("valid").and_then(serde_json::Value::as_bool) == Some(false) {
                        record.status = AccountStatus::Expired;
                        record.updated_at = now_rfc3339();
                        self.db.update_account(&record)?;
                        return Err(LoomiError::new(
                            ErrorCode::AuthExpired,
                            "account credentials reported invalid by provider",
                        ));
                    }
                    record.status = AccountStatus::Active;
                    if let Some(profile_val) = val.get("profile")
                        && !profile_val.is_null()
                        && let Ok(profile) =
                            serde_json::from_value::<AccountProfile>(profile_val.clone())
                    {
                        record.profile = Some(profile);
                    }
                    record.updated_at = now_rfc3339();
                    self.db.update_account(&record)?;
                    return Ok(AccountView::from(record));
                }
                Err(err) if err.code == ErrorCode::AuthExpired => {
                    if !refreshed
                        && self
                            .vault
                            .get_credentials(&record.provider_id, account_id)?
                            .as_ref()
                            .and_then(|c| c.refresh_token.as_deref())
                            .is_some_and(|rt| !rt.trim().is_empty())
                    {
                        self.ensure_fresh_token(&record.provider_id, account_id, true)
                            .await?;
                        refreshed = true;
                        continue;
                    }
                    record.status = AccountStatus::Expired;
                    record.updated_at = now_rfc3339();
                    self.db.update_account(&record)?;
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Coalesced per-account `refreshAuth` preventing concurrent requests from rotating
    /// and invalidating each other's refresh token (even when `force = true`).
    pub async fn ensure_fresh_token(
        &self,
        provider_id: &str,
        account_id: &str,
        force: bool,
    ) -> LoomiResult<()> {
        self.ensure_fresh_token_with_credit(provider_id, account_id, force, None)
            .await
    }

    /// Pass browser credit only to this refresh invocation, never to the credential store.
    pub(crate) async fn ensure_fresh_token_with_credit(
        &self,
        provider_id: &str,
        account_id: &str,
        force: bool,
        credit_key: Option<&str>,
    ) -> LoomiResult<()> {
        let stale = || {
            LoomiError::new(
                ErrorCode::StaleGeneration,
                "account changed while refreshing credentials",
            )
        };
        let (queue, epoch) = {
            let login = self.refresh.entry(account_id.to_owned()).or_default();
            (login.queue.clone(), login.epoch)
        };
        let _guard = queue.lock().await;
        let existing_creds = {
            let login = self
                .refresh
                .get(account_id)
                .filter(|s| Arc::ptr_eq(&s.queue, &queue))
                .ok_or_else(stale)?;
            if login.epoch != epoch {
                return match &login.last_error {
                    Some((code, message)) => Err(LoomiError::new(*code, message.clone())),
                    None => Ok(()),
                };
            }
            self.vault.get_credentials(provider_id, account_id)?
        };

        let now_secs = Utc::now().timestamp();
        let needs_refresh = if force {
            true
        } else {
            existing_creds
                .as_ref()
                .and_then(|c| c.expires_at)
                .is_some_and(|exp| exp - now_secs < 60)
        };
        if !needs_refresh {
            return Ok(());
        }
        let expected = existing_creds.ok_or_else(|| {
            LoomiError::new(
                ErrorCode::AccountNotFound,
                "refresh credentials no longer exist",
            )
        })?;

        let res = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.to_string(),
                hook: "refreshAuth".to_string(),
                account_id: Some(account_id.to_string()),
                payload: match credit_key {
                    Some(key) => serde_json::json!({"handoff":{"creditKey":key}}),
                    None => serde_json::json!({}),
                },
                allow_refresh_token_inject: true,
                is_auth_hook: true,
            })
            .await;

        // Serialize only the synchronous commit with relogin and deletion; the
        // network request above must not keep either operation waiting.
        let mut login = self
            .refresh
            .get_mut(account_id)
            .filter(|s| Arc::ptr_eq(&s.queue, &queue))
            .ok_or_else(stale)?;
        let result = match res {
            Ok(val) => {
                crate::captcha::check_browser_handoff(&val, self.allow_loopback)?;
                let mut commit = parse_auth_commit(&val)?;
                // Preserve existing refresh_token if upstream did not rotate it.
                if commit.credentials.refresh_token.is_none() {
                    commit.credentials.refresh_token = expected.refresh_token.clone();
                }
                if !self.vault.store_credentials(
                    provider_id,
                    account_id,
                    Some(&expected),
                    commit.credentials,
                )? {
                    return Err(stale());
                }
                let mut rec = self.get(account_id)?;
                rec.status = AccountStatus::Active;
                // A rotation response may only identify the user. Preserve membership
                // and storage fields last obtained from checkAccount when omitted.
                if let Some(mut p) = commit.profile {
                    if let Some(old) = rec.profile.as_ref()
                        && (p.uid.is_none() || old.uid.is_none() || old.uid == p.uid)
                    {
                        if val["profile"].get("isVip").is_none() {
                            p.is_vip = old.is_vip;
                        }
                        p.uid = p.uid.or_else(|| old.uid.clone());
                        p.vip_summary = p.vip_summary.or_else(|| old.vip_summary.clone());
                        p.space_free_bytes = p.space_free_bytes.or(old.space_free_bytes);
                        p.space_total_bytes = p.space_total_bytes.or(old.space_total_bytes);
                    }
                    rec.profile = Some(p);
                }
                rec.updated_at = now_rfc3339();
                self.db.update_account(&rec)
            }
            Err(err) => {
                if self
                    .vault
                    .get_credentials(provider_id, account_id)?
                    .as_ref()
                    != Some(&expected)
                {
                    return Err(stale());
                }
                // Only mark account expired on explicit AUTH_EXPIRED, never transient network errors.
                if err.code == ErrorCode::AuthExpired {
                    let mut rec = self.get(account_id)?;
                    rec.status = AccountStatus::Expired;
                    rec.updated_at = now_rfc3339();
                    self.db.update_account(&rec)?;
                }
                Err(err)
            }
        };
        login.epoch = epoch.saturating_add(1);
        login.last_error = result
            .as_ref()
            .err()
            .map(|err| (err.code, err.message.clone()));
        result
    }

    /// Cancels and tears down all active QR and OAuth loopback listeners during shutdown.
    pub async fn shutdown(&self) {
        {
            let mut qrs = self.qr_sessions.lock().await;
            for sess in qrs.values_mut() {
                sess.cancel.cancel();
                if !is_terminal_auth_status(sess.status) {
                    sess.status = AuthSessionStatus::Cancelled;
                }
            }
        }
        {
            let mut oas = self.oauth_sessions.lock().await;
            for sess in oas.values_mut() {
                if let Some(h) = sess.loopback.take() {
                    h.cancel();
                }
                if !is_terminal_auth_status(sess.status) {
                    sess.status = AuthSessionStatus::Cancelled;
                }
            }
        }
    }

    pub fn set_default(&self, account_id: &str) -> LoomiResult<AccountView> {
        let rec = self.get(account_id)?;
        self.db.set_default_account(&rec.provider_id, account_id)?;
        Ok(AccountView::from(self.get(account_id)?))
    }

    pub fn set_staging_policy(
        &self,
        account_id: &str,
        auto_allow: bool,
    ) -> LoomiResult<AccountView> {
        let mut rec = self.get(account_id)?;
        rec.auto_allow_staging = auto_allow;
        rec.updated_at = now_rfc3339();
        self.db.update_account(&rec)?;
        Ok(AccountView::from(rec))
    }

    /// Finalizes credential deletion and promotes the earliest remaining sibling account if default.
    /// Callers MUST settle active cloud staging BEFORE invoking this method.
    pub fn finalize_remove(&self, account_id: &str) -> LoomiResult<Option<String>> {
        let login = self.refresh.entry(account_id.to_owned());
        let rec = self.get(account_id)?;
        let was_default = rec.is_default;
        self.vault.remove_account(&rec.provider_id, account_id)?;
        self.db.delete_account(account_id)?;
        if let dashmap::mapref::entry::Entry::Occupied(slot) = login {
            slot.remove();
        }
        if was_default {
            let remaining = self.db.list_accounts(Some(&rec.provider_id))?;
            if let Some(next_default) = remaining.first() {
                self.db
                    .set_default_account(&rec.provider_id, &next_default.account_id)?;
                return Ok(Some(next_default.account_id.clone()));
            }
        }
        Ok(None)
    }

    pub fn mark_provider_plugin_missing(
        &self,
        provider_id: &str,
        missing: bool,
    ) -> LoomiResult<()> {
        self.db.set_accounts_plugin_missing(provider_id, missing)
    }

    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_timeouts_for_test(&mut self, qr: Duration, oauth: Duration) {
        self.qr_timeout = qr;
        self.oauth_timeout = oauth;
    }
}

fn is_terminal_auth_status(st: AuthSessionStatus) -> bool {
    matches!(
        st,
        AuthSessionStatus::Completed
            | AuthSessionStatus::Cancelled
            | AuthSessionStatus::Expired
            | AuthSessionStatus::Rejected
            | AuthSessionStatus::Failed
    )
}

fn parse_auth_commit(val: &serde_json::Value) -> LoomiResult<AuthHookCommit> {
    let creds_val = val.get("credentials").ok_or_else(|| {
        LoomiError::new(
            ErrorCode::ProviderUpstreamChanged,
            "auth hook response missing credentials object",
        )
    })?;
    let credentials: AccountCredentials =
        serde_json::from_value(creds_val.clone()).map_err(|err| {
            LoomiError::new(
                ErrorCode::ProviderUpstreamChanged,
                format!("invalid credentials payload from auth hook: {err}"),
            )
        })?;
    let profile: Option<AccountProfile> = val
        .get("profile")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    Ok(AuthHookCommit {
        credentials,
        profile,
    })
}

fn extract_oauth_code(input: &str, expected_state: &str) -> LoomiResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "OAuth code or redirect URL must not be empty",
        ));
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        if let Some(st) = parsed
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.to_string())
            && st != expected_state
        {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "OAuth state mismatch",
            ));
        }
        if let Some(code) = parsed
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.to_string())
        {
            return Ok(code);
        }
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "redirect URL missing code parameter",
        ));
    }
    Ok(trimmed.to_string())
}

/// Renders a QR code directly into a Base64-encoded PNG using `qrcode` + `png` (zero `image` crate).
pub fn render_qr_png_base64(content: &str) -> LoomiResult<String> {
    let code = QrCode::new(content.as_bytes()).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("QR encode failed: {err}"),
        )
    })?;
    let modules = code.width();
    let scale = 4usize;
    let border = 2usize;
    let dim = (modules + border * 2) * scale;
    let mut pixels = vec![255u8; dim * dim];
    for y in 0..modules {
        for x in 0..modules {
            if code[(x, y)] == Color::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let py = (y + border) * scale + dy;
                        let px = (x + border) * scale + dx;
                        pixels[py * dim + px] = 0;
                    }
                }
            }
        }
    }
    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, dim as u32, dim as u32);
        encoder.set_color(png::ColorType::Grayscale);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("PNG header failed: {err}"),
            )
        })?;
        writer.write_image_data(&pixels).map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("PNG encode failed: {err}"),
            )
        })?;
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(png_bytes))
}

/// Decodes a Base64 PNG payload returned by `login_qr_start`.
pub fn decode_qr_png_base64(b64: &str) -> LoomiResult<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("QR PNG base64 decode failed: {err}"),
            )
        })
}

/// Renders a compact terminal QR code using Unicode half-block characters (`▀`/`▄`/`█`/` `).
pub fn render_qr_terminal(content: &str) -> LoomiResult<String> {
    let code = QrCode::new(content.as_bytes()).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("QR encode failed: {err}"),
        )
    })?;
    let modules = code.width();
    let border = 1usize;
    let total = modules + border * 2;
    let is_dark = |x: usize, y: usize| -> bool {
        if x < border || y < border || x >= modules + border || y >= modules + border {
            return false;
        }
        code[(x - border, y - border)] == Color::Dark
    };
    // Paint light modules with bright blocks so dark modules stay scannable on dark terminals.
    let mut out = String::new();
    let mut y = 0usize;
    while y < total {
        for x in 0..total {
            let top = is_dark(x, y);
            let bot = if y + 1 < total {
                is_dark(x, y + 1)
            } else {
                false
            };
            let ch = match (top, bot) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}
