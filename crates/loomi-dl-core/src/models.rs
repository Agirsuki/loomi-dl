use std::collections::BTreeMap;
use std::path::Path;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ErrorDetail, LoomiResult};

pub const API_VERSION: u32 = 1;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub const MAX_PAGE_LIMIT: usize = 200;
pub const MAX_TASK_BUFFER_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_KV_BYTES: usize = 64 * 1024;
pub const MAX_TORRENT_BYTES: u64 = 20 * 1024 * 1024;
pub const DISK_SAFETY_MARGIN_BYTES: u64 = 100 * 1024 * 1024;
pub const SESSION_TTL_SECS: i64 = 30 * 60;
pub const QR_TIMEOUT_SECS: u64 = 180;
pub const OAUTH_TIMEOUT_SECS: u64 = 300;
pub const CAPTCHA_TIMEOUT_SECS: u64 = 120;
pub const SHUTDOWN_TIMEOUT_SECS: u64 = 5;
pub const PROGRESS_THROTTLE_MS: u64 = 500;
pub const DEFAULT_MAX_CONCURRENT: u32 = 3;
pub const MAX_CONCURRENT_LIMIT: u32 = 16;
pub const DEFAULT_CONNECTIONS: u32 = 4;
pub const MAX_CONNECTIONS_LIMIT: u32 = 16;
pub const NETDISK_NON_VIP_MAX_CONNECTIONS: u32 = 2;
pub const NETDISK_VIP_MAX_CONNECTIONS: u32 = 8;

/// Task transfer protocol kind matching `spec.md` §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Http,
    Hls,
    Dash,
    Bt,
    Plugin,
}

impl ProtocolKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Hls => "hls",
            Self::Dash => "dash",
            Self::Bt => "bt",
            Self::Plugin => "plugin",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "hls" => Self::Hls,
            "dash" => Self::Dash,
            "bt" => Self::Bt,
            "plugin" => Self::Plugin,
            _ => Self::Http,
        }
    }
}

/// Detection result kind strictly aligned with `ProtocolKind` plus `unsupported_host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectKind {
    Http,
    Hls,
    Dash,
    Bt,
    Plugin,
    UnsupportedHost,
}

/// Unified 14-state task lifecycle machine (`spec.md` §2 F2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Resolving,
    AwaitingLogin,
    AwaitingStagingConfirm,
    AwaitingCaptcha,
    Staging,
    Running,
    Muxing,
    Verifying,
    Seeding,
    Completed,
    Paused,
    Cancelled,
    Failed,
}

impl TaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Resolving => "resolving",
            Self::AwaitingLogin => "awaiting_login",
            Self::AwaitingStagingConfirm => "awaiting_staging_confirm",
            Self::AwaitingCaptcha => "awaiting_captcha",
            Self::Staging => "staging",
            Self::Running => "running",
            Self::Muxing => "muxing",
            Self::Verifying => "verifying",
            Self::Seeding => "seeding",
            Self::Completed => "completed",
            Self::Paused => "paused",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => Self::Queued,
            "resolving" => Self::Resolving,
            "awaiting_login" => Self::AwaitingLogin,
            "awaiting_staging_confirm" => Self::AwaitingStagingConfirm,
            "awaiting_captcha" => Self::AwaitingCaptcha,
            "staging" => Self::Staging,
            "running" => Self::Running,
            "muxing" => Self::Muxing,
            "verifying" => Self::Verifying,
            "seeding" => Self::Seeding,
            "completed" => Self::Completed,
            "paused" => Self::Paused,
            "cancelled" => Self::Cancelled,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled)
    }

    pub const fn is_transient_active(self) -> bool {
        matches!(
            self,
            Self::Resolving
                | Self::Staging
                | Self::Running
                | Self::Muxing
                | Self::Verifying
                | Self::Seeding
        )
    }

    pub const fn can_pause(self) -> bool {
        matches!(
            self,
            Self::Queued
                | Self::Resolving
                | Self::Staging
                | Self::Running
                | Self::Muxing
                | Self::Verifying
        )
    }

    pub const fn can_resume(self) -> bool {
        matches!(
            self,
            Self::Paused | Self::Failed | Self::Cancelled | Self::AwaitingLogin
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumAlgorithm {
    Md5,
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedChecksum {
    pub algorithm: ChecksumAlgorithm,
    pub hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Qr,
    Token,
    OauthLoopback,
    OauthManual,
    None,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qr => "qr",
            Self::Token => "token",
            Self::OauthLoopback => "oauth_loopback",
            Self::OauthManual => "oauth_manual",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CredentialBindingMode {
    None,
    Cookie,
    Bearer,
    QueryToken,
    CustomHeader,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CredentialBinding {
    pub mode: CredentialBindingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_param: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_cookie_names: Vec<String>,
}

impl Default for CredentialBinding {
    fn default() -> Self {
        Self {
            mode: CredentialBindingMode::None,
            header_name: None,
            query_param: None,
            protected_cookie_names: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PluginSource {
    Builtin,
    UserOverride,
    UserThirdParty,
}

impl PluginSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::UserOverride => "user_override",
            Self::UserThirdParty => "user_third_party",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "user_override" => Self::UserOverride,
            "user_third_party" => Self::UserThirdParty,
            _ => Self::Builtin,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginView {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub source: PluginSource,
    pub enabled: bool,
    pub can_rollback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_version: Option<String>,
    pub auth_methods: Vec<AuthMethod>,
    pub allowed_domains: Vec<String>,
    pub allowed_auth_domains: Vec<String>,
    pub credential_binding: CredentialBinding,
    pub capabilities: Vec<String>,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PluginUpdateStatus {
    UpToDate,
    UpdateAvailable,
    CoreUpgradeRequired,
    NewOfficialAvailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginUpdateItem {
    pub id: String,
    pub name: String,
    pub status: PluginUpdateStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_source: Option<PluginSource>,
    pub remote_version: String,
    pub api_version: u32,
    pub min_core_version: String,
    pub zip_size_bytes: u64,
    pub zip_sha256: String,
    pub plugin_js_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginUpdateCheckResult {
    pub registry_url: String,
    pub revision: u64,
    pub generated_at: String,
    pub expires_at: String,
    pub current_core_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_revision: Option<u64>,
    pub available_count: usize,
    pub items: Vec<PluginUpdateItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginUpdateApplyResult {
    pub registry_url: String,
    pub revision: u64,
    pub updated: Vec<PluginView>,
    pub skipped: Vec<String>,
    pub failed: Vec<PluginFailureItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginUpdateRequest {
    #[serde(default)]
    pub plugin_ids: Vec<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_urls: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginFailureItem {
    pub id: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginReloadResult {
    pub reloaded: Vec<PluginView>,
    pub failed: Vec<PluginFailureItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PluginUninstallResult {
    pub uninstalled_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginMatchOutcome {
    pub provider_id: String,
    pub share_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_code_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginHookRequest {
    pub provider_id: String,
    pub hook: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub payload: serde_json::Value,
    #[serde(default)]
    pub allow_refresh_token_inject: bool,
    #[serde(default)]
    pub is_auth_hook: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Expired,
}

impl AccountStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "expired" => Self::Expired,
            _ => Self::Active,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip_summary: Option<String>,
    #[serde(default)]
    pub is_vip: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_total_bytes: Option<u64>,
}

/// Non-sensitive account metadata stored in SQLite `accounts` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRecord {
    pub account_id: String,
    pub provider_id: String,
    pub label: String,
    pub is_default: bool,
    pub auto_allow_staging: bool,
    pub status: AccountStatus,
    pub profile: Option<AccountProfile>,
    pub plugin_missing: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Public sanitized account view exposed over CLI, `pipe`, and HTTP.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountView {
    pub account_id: String,
    pub provider_id: String,
    pub label: String,
    pub is_default: bool,
    pub auto_allow_staging: bool,
    pub status: AccountStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AccountProfile>,
    pub plugin_missing: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl From<AccountRecord> for AccountView {
    fn from(r: AccountRecord) -> Self {
        Self {
            account_id: r.account_id,
            provider_id: r.provider_id,
            label: r.label,
            is_default: r.is_default,
            auto_allow_staging: r.auto_allow_staging,
            status: r.status,
            profile: r.profile,
            plugin_missing: r.plugin_missing,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

/// Sensitive account credentials stored exclusively inside `accounts.vault`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookies: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl Zeroize for AccountCredentials {
    fn zeroize(&mut self) {
        self.cookies.zeroize();
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        for (mut k, mut v) in std::mem::take(&mut self.extra) {
            k.zeroize();
            v.zeroize();
        }
        self.expires_at.zeroize();
    }
}

impl Drop for AccountCredentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AccountCredentials {}

/// Canonical credential write-back structure returned solely by the 4 auth hooks.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthHookCommit {
    pub credentials: AccountCredentials,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AccountProfile>,
}

/// Non-sensitive account context exposed to JS plugins via `host.account.getContext()`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginAccountContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub provider_id: String,
    pub has_credentials: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub public_meta: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthSessionKind {
    Qr,
    Oauth,
}

/// Unified 7-state authentication session enum across events and polling (`spec.md` §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthSessionStatus {
    Waiting,
    Scanned,
    Completed,
    Expired,
    Rejected,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthSessionEvent {
    pub kind: AuthSessionKind,
    pub session_id: String,
    pub provider_id: String,
    pub status: AuthSessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StagingCleanupMode {
    AutoDelete,
    MoveToTrash,
    RetainedManual,
}

impl StagingCleanupMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoDelete => "auto_delete",
            Self::MoveToTrash => "move_to_trash",
            Self::RetainedManual => "retained_manual",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "auto_delete" => Self::AutoDelete,
            "move_to_trash" => Self::MoveToTrash,
            _ => Self::RetainedManual,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StagingNoticeStatus {
    StagingActive,
    Cleaned,
    Trashed,
    RetainedManual,
}

impl StagingNoticeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StagingActive => "staging_active",
            Self::Cleaned => "cleaned",
            Self::Trashed => "trashed",
            Self::RetainedManual => "retained_manual",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        Self::parse_strict(s).unwrap_or(Self::StagingActive)
    }

    pub fn parse_strict(s: &str) -> Option<Self> {
        match s {
            "staging_active" => Some(Self::StagingActive),
            "cleaned" => Some(Self::Cleaned),
            "trashed" => Some(Self::Trashed),
            "retained_manual" => Some(Self::RetainedManual),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StagingNoticeView {
    pub notice_id: String,
    pub task_id: String,
    pub provider_id: String,
    pub account_id: String,
    pub staging_ref: String,
    pub staging_batch_key: String,
    pub cloud_dir_name: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub cleanup_mode: StagingCleanupMode,
    pub status: StagingNoticeStatus,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaskFileEntry {
    pub file_index: u32,
    pub entry_id: String,
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub downloaded_bytes: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransferOutput {
    pub entry_id: String,
    pub rel_path: String,
    pub abs_path: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StagingPromptView {
    pub provider_id: String,
    pub account_id: String,
    pub file_count: u64,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_free_bytes: Option<u64>,
    pub cleanup_mode: StagingCleanupMode,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountRequiredView {
    pub provider_id: String,
    pub auth_methods: Vec<AuthMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaskView {
    pub id: String,
    pub generation: u64,
    pub protocol: ProtocolKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    pub save_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    pub status: TaskState,
    pub phase: String,
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub seed_after_complete: bool,
    pub allow_staging: bool,
    pub staging_reconcile_required: bool,
    pub no_resume: bool,
    pub partial_success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<TaskFileEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<TransferOutput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_files: Vec<TaskFileEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_prompt: Option<StagingPromptView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_required: Option<AccountRequiredView>,
    pub created_at: String,
    pub updated_at: String,
}

pub const BROWSER_HANDOFF_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaChallengeType {
    #[default]
    ImageCode,
    BrowserHandoff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandoffMode {
    DirectUrl,
    Cookies,
    CreditKey,
}

#[derive(Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookies: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_key: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

#[derive(Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CaptchaSubmitPayload {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub direct_url: Option<String>,
    #[serde(default)]
    pub cookies: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub credit_key: Option<String>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CaptchaChallengeView {
    pub challenge_id: String,
    pub task_id: String,
    pub generation: u64,
    pub provider_id: String,
    pub image_base64: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_type: Option<CaptchaChallengeType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_handoff_modes: Vec<HandoffMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl HandoffContext {
    /// Reject malformed request headers before any browser credentials are retained.
    pub fn validate_no_crlf(&self) -> LoomiResult<()> {
        use reqwest::header::{HeaderName, HeaderValue};
        if self
            .extra_headers
            .keys()
            .any(|k| HeaderName::from_bytes(k.as_bytes()).is_err())
            || self
                .cookies
                .iter()
                .chain(&self.user_agent)
                .chain(&self.credit_key)
                .chain(self.extra_headers.values())
                .any(|v| HeaderValue::from_str(v).is_err())
        {
            return Err(crate::LoomiError::new(
                crate::ErrorCode::InvalidArgument,
                "invalid browser handoff header",
            ));
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.cookies.is_none()
            && self.user_agent.is_none()
            && self.credit_key.is_none()
            && self.extra_headers.is_empty()
    }
}

impl std::fmt::Debug for HandoffContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HandoffContext([redacted])")
    }
}
impl Zeroize for HandoffContext {
    fn zeroize(&mut self) {
        self.cookies.zeroize();
        self.credit_key.zeroize();
        self.user_agent.zeroize();
        for (mut k, mut v) in std::mem::take(&mut self.extra_headers) {
            k.zeroize();
            v.zeroize();
        }
    }
}
impl Drop for HandoffContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for HandoffContext {}

impl std::fmt::Debug for CaptchaSubmitPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaptchaSubmitPayload([redacted])")
    }
}
impl Zeroize for CaptchaSubmitPayload {
    fn zeroize(&mut self) {
        self.cookies.zeroize();
        self.credit_key.zeroize();
        self.user_agent.zeroize();
        self.code.zeroize();
        self.direct_url.zeroize();
        for (mut k, mut v) in std::mem::take(&mut self.extra_headers) {
            k.zeroize();
            v.zeroize();
        }
    }
}
impl Drop for CaptchaSubmitPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for CaptchaSubmitPayload {}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    #[default]
    System,
    Direct,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConfig {
    pub mode: ProxyMode,
    pub url: Option<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            mode: ProxyMode::System,
            url: None,
        }
    }
}

impl ProxyConfig {
    /// Parses `"system"`, `"direct"`, or an `http(s)://`/`socks5(h)://` URL.
    pub fn parse(raw: &str) -> LoomiResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("system") {
            return Ok(Self {
                mode: ProxyMode::System,
                url: None,
            });
        }
        if trimmed.eq_ignore_ascii_case("direct") {
            return Ok(Self {
                mode: ProxyMode::Direct,
                url: None,
            });
        }
        let parsed = url::Url::parse(trimmed).map_err(|_| {
            crate::error::LoomiError::new(
                crate::error::ErrorCode::InvalidConfig,
                "invalid proxy URL",
            )
        })?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
            return Err(crate::error::LoomiError::new(
                crate::error::ErrorCode::InvalidConfig,
                "proxy scheme must be http, https, socks5, or socks5h",
            ));
        }
        Ok(Self {
            mode: ProxyMode::Custom,
            url: Some(trimmed.to_string()),
        })
    }

    pub fn to_wire_string(&self) -> String {
        match self.mode {
            ProxyMode::System => "system".to_string(),
            ProxyMode::Direct => "direct".to_string(),
            ProxyMode::Custom => self.url.clone().unwrap_or_else(|| "system".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub download_dir: String,
    pub max_concurrent: u32,
    pub default_connections: u32,
    pub speed_limit_bps: u64,
    pub proxy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffmpeg_path: Option<String>,
    pub plugin_registry_urls: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_limit_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffmpeg_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_registry_urls: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchFailedItem {
    pub id: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchResult {
    pub succeeded: Vec<String>,
    pub failed: Vec<BatchFailedItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileProgressItem {
    pub index: u32,
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgressPayload {
    pub task_id: String,
    pub generation: u64,
    pub phase: String,
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub active_connections: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segments_done: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segments_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileProgressItem>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ShareEntry {
    pub entry_id: String,
    pub parent_id: String,
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_id: Option<String>,
}

/// Cross-crate host primitive boundary implemented by `loomi-dl-core::vault::CoreHostPrimitives`.
#[async_trait]
pub trait HostPrimitives: Send + Sync {
    async fn get_account_credentials(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<Option<AccountCredentials>>;

    /// Host-only compare-and-swap after a successful account check. Never exposed to JS.
    fn rotate_account_cookies(
        &self,
        _provider_id: &str,
        _account_id: &str,
        _expected: &AccountCredentials,
        _cookies: zeroize::Zeroizing<String>,
    ) -> LoomiResult<()> {
        Ok(())
    }

    async fn get_account_context(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<PluginAccountContext>;

    async fn kv_get(
        &self,
        provider_id: &str,
        account_id: &str,
        key: &str,
    ) -> LoomiResult<Option<String>>;

    async fn kv_set(
        &self,
        provider_id: &str,
        account_id: &str,
        key: &str,
        val: &str,
    ) -> LoomiResult<()>;

    fn allow_loopback_downloads(&self) -> bool;

    fn proxy_config(&self) -> ProxyConfig;
}

/// Cross-crate plugin runtime boundary implemented by `loomi-dl-plugin::PluginManager`.
#[async_trait]
pub trait PluginRuntimeBridge: Send + Sync {
    async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>>;
    async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>>;
    async fn install_plugin(&self, source_path: &Path) -> LoomiResult<PluginView>;
    async fn reload_plugins(&self, id: Option<&str>) -> LoomiResult<PluginReloadResult>;
    async fn set_enabled(&self, id: &str, enabled: bool) -> LoomiResult<PluginView>;
    async fn rollback_plugin(&self, id: &str) -> LoomiResult<PluginView>;
    async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult>;
    async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>>;
    async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value>;
    async fn check_plugin_updates(
        &self,
        _registry_urls: &[String],
        _core_version: &str,
        _cancel: tokio_util::sync::CancellationToken,
    ) -> LoomiResult<PluginUpdateCheckResult> {
        Err(crate::error::LoomiError::new(
            crate::error::ErrorCode::InvalidConfig,
            "plugin update check unsupported",
        ))
    }
    async fn update_plugins(
        &self,
        _req: &PluginUpdateRequest,
        _registry_urls: &[String],
        _core_version: &str,
        _cancel: tokio_util::sync::CancellationToken,
    ) -> LoomiResult<PluginUpdateApplyResult> {
        Err(crate::error::LoomiError::new(
            crate::error::ErrorCode::InvalidConfig,
            "plugin update unsupported",
        ))
    }
}

/// Validates and clamps/rejects cursor pagination limits (`1..=200`, default `100`).
pub fn resolve_page_limit(limit: Option<usize>) -> LoomiResult<usize> {
    match limit {
        None => Ok(DEFAULT_PAGE_LIMIT),
        Some(n) if (1..=MAX_PAGE_LIMIT).contains(&n) => Ok(n),
        Some(n) => Err(crate::error::LoomiError::new(
            crate::error::ErrorCode::InvalidArgument,
            format!("limit {n} out of range 1..={MAX_PAGE_LIMIT}"),
        )),
    }
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}
