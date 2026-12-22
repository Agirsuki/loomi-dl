use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;

/// Canonical error codes mapping 1:1 with `spec.md` §4.3 (48 variants, 47 distinct exit codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Ok,
    PartialSuccess,
    EmptyInput,
    DataDirLocked,
    InvalidConfig,
    InvalidArgument,
    Unauthorized,
    VaultUnavailableOrCorrupt,
    InvalidUrl,
    LoginRequired,
    StagingConfirmRequired,
    CaptchaRequired,
    FfmpegMissing,
    UnsupportedHost,
    DiskSpaceLow,
    FakeHtmlPage,
    DrmProtected,
    LiveStreamUnsupported,
    BtMetadataTimeout,
    TaskNotFound,
    InvalidStateTransition,
    RestartConfirmRequired,
    SaveDirUnwritableOrInvalid,
    NetworkErrorOrTimeout,
    UpstreamHttpError,
    IntegrityCheckFailed,
    FfmpegMuxFailed,
    PluginBuiltinProtected,
    PluginNoRollbackTarget,
    PluginManifestInvalid,
    PluginDomainDenied,
    PluginTimeout,
    PluginOom,
    ProviderUpstreamChanged,
    ShareExpiredOrInvalid,
    BadAccessCode,
    QuotaExceeded,
    ShareSessionExpired,
    BtInspectExpired,
    DuplicateAccountLabel,
    AccountNotFound,
    AuthExpired,
    QrExpiredOrRejected,
    CloudSpaceInsufficient,
    CaptchaExpired,
    StaleGeneration,
    ResourceNotFound,
    Interrupted,
}

impl ErrorCode {
    /// Returns the process exit code defined in `spec.md` §4.3.
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::PartialSuccess => 1,
            Self::EmptyInput => 2,
            Self::DataDirLocked => 11,
            Self::InvalidConfig => 12,
            Self::InvalidArgument => 13,
            Self::Unauthorized => 14,
            Self::VaultUnavailableOrCorrupt => 15,
            Self::InvalidUrl => 20,
            Self::LoginRequired => 21,
            Self::StagingConfirmRequired => 22,
            Self::CaptchaRequired => 23,
            Self::FfmpegMissing => 24,
            Self::UnsupportedHost => 25,
            Self::DiskSpaceLow => 26,
            Self::FakeHtmlPage => 27,
            Self::DrmProtected | Self::LiveStreamUnsupported => 28,
            Self::BtMetadataTimeout => 29,
            Self::TaskNotFound => 30,
            Self::InvalidStateTransition => 31,
            Self::RestartConfirmRequired => 32,
            Self::SaveDirUnwritableOrInvalid => 33,
            Self::NetworkErrorOrTimeout => 34,
            Self::UpstreamHttpError => 35,
            Self::IntegrityCheckFailed => 36,
            Self::FfmpegMuxFailed => 37,
            Self::PluginBuiltinProtected => 38,
            Self::PluginNoRollbackTarget => 39,
            Self::PluginManifestInvalid => 40,
            Self::PluginDomainDenied => 41,
            Self::PluginTimeout => 42,
            Self::PluginOom => 43,
            Self::ProviderUpstreamChanged => 44,
            Self::ShareExpiredOrInvalid => 45,
            Self::BadAccessCode => 46,
            Self::QuotaExceeded => 47,
            Self::ShareSessionExpired => 48,
            Self::BtInspectExpired => 49,
            Self::DuplicateAccountLabel => 50,
            Self::AccountNotFound => 51,
            Self::AuthExpired => 52,
            Self::QrExpiredOrRejected => 53,
            Self::CloudSpaceInsufficient => 54,
            Self::CaptchaExpired => 55,
            Self::StaleGeneration => 56,
            Self::ResourceNotFound => 57,
            Self::Interrupted => 130,
        }
    }

    /// Returns the mapped HTTP status code (fallback 500 for CLI-only codes like `DataDirLocked`/`Interrupted`).
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::PartialSuccess => 207,
            Self::EmptyInput
            | Self::InvalidConfig
            | Self::InvalidArgument
            | Self::InvalidUrl
            | Self::SaveDirUnwritableOrInvalid
            | Self::PluginManifestInvalid => 400,
            Self::Unauthorized | Self::LoginRequired | Self::AuthExpired => 401,
            Self::PluginDomainDenied => 403,
            Self::TaskNotFound
            | Self::ShareExpiredOrInvalid
            | Self::AccountNotFound
            | Self::ResourceNotFound => 404,
            Self::StagingConfirmRequired
            | Self::CaptchaRequired
            | Self::InvalidStateTransition
            | Self::RestartConfirmRequired
            | Self::PluginBuiltinProtected
            | Self::PluginNoRollbackTarget
            | Self::DuplicateAccountLabel
            | Self::StaleGeneration => 409,
            Self::ShareSessionExpired
            | Self::BtInspectExpired
            | Self::QrExpiredOrRejected
            | Self::CaptchaExpired => 410,
            Self::UnsupportedHost
            | Self::DrmProtected
            | Self::LiveStreamUnsupported
            | Self::BadAccessCode => 422,
            Self::FfmpegMissing => 424,
            Self::QuotaExceeded => 429,
            Self::VaultUnavailableOrCorrupt
            | Self::FfmpegMuxFailed
            | Self::PluginOom
            | Self::DataDirLocked
            | Self::Interrupted => 500,
            Self::FakeHtmlPage
            | Self::UpstreamHttpError
            | Self::IntegrityCheckFailed
            | Self::ProviderUpstreamChanged => 502,
            Self::BtMetadataTimeout | Self::NetworkErrorOrTimeout | Self::PluginTimeout => 504,
            Self::DiskSpaceLow | Self::CloudSpaceInsufficient => 507,
        }
    }

    /// Returns the canonical uppercase wire string for the error code.
    pub const fn code_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::PartialSuccess => "PARTIAL_SUCCESS",
            Self::EmptyInput => "EMPTY_INPUT",
            Self::DataDirLocked => "DATA_DIR_LOCKED",
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::VaultUnavailableOrCorrupt => "VAULT_UNAVAILABLE_OR_CORRUPT",
            Self::InvalidUrl => "INVALID_URL",
            Self::LoginRequired => "LOGIN_REQUIRED",
            Self::StagingConfirmRequired => "STAGING_CONFIRM_REQUIRED",
            Self::CaptchaRequired => "CAPTCHA_REQUIRED",
            Self::FfmpegMissing => "FFMPEG_MISSING",
            Self::UnsupportedHost => "UNSUPPORTED_HOST",
            Self::DiskSpaceLow => "DISK_SPACE_LOW",
            Self::FakeHtmlPage => "FAKE_HTML_PAGE",
            Self::DrmProtected => "DRM_PROTECTED",
            Self::LiveStreamUnsupported => "LIVE_STREAM_UNSUPPORTED",
            Self::BtMetadataTimeout => "BT_METADATA_TIMEOUT",
            Self::TaskNotFound => "TASK_NOT_FOUND",
            Self::InvalidStateTransition => "INVALID_STATE_TRANSITION",
            Self::RestartConfirmRequired => "RESTART_CONFIRM_REQUIRED",
            Self::SaveDirUnwritableOrInvalid => "SAVE_DIR_UNWRITABLE_OR_INVALID",
            Self::NetworkErrorOrTimeout => "NETWORK_ERROR_OR_TIMEOUT",
            Self::UpstreamHttpError => "UPSTREAM_HTTP_ERROR",
            Self::IntegrityCheckFailed => "INTEGRITY_CHECK_FAILED",
            Self::FfmpegMuxFailed => "FFMPEG_MUX_FAILED",
            Self::PluginBuiltinProtected => "PLUGIN_BUILTIN_PROTECTED",
            Self::PluginNoRollbackTarget => "PLUGIN_NO_ROLLBACK_TARGET",
            Self::PluginManifestInvalid => "PLUGIN_MANIFEST_INVALID",
            Self::PluginDomainDenied => "PLUGIN_DOMAIN_DENIED",
            Self::PluginTimeout => "PLUGIN_TIMEOUT",
            Self::PluginOom => "PLUGIN_OOM",
            Self::ProviderUpstreamChanged => "PROVIDER_UPSTREAM_CHANGED",
            Self::ShareExpiredOrInvalid => "SHARE_EXPIRED_OR_INVALID",
            Self::BadAccessCode => "BAD_ACCESS_CODE",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::ShareSessionExpired => "SHARE_SESSION_EXPIRED",
            Self::BtInspectExpired => "BT_INSPECT_EXPIRED",
            Self::DuplicateAccountLabel => "DUPLICATE_ACCOUNT_LABEL",
            Self::AccountNotFound => "ACCOUNT_NOT_FOUND",
            Self::AuthExpired => "AUTH_EXPIRED",
            Self::QrExpiredOrRejected => "QR_EXPIRED_OR_REJECTED",
            Self::CloudSpaceInsufficient => "CLOUD_SPACE_INSUFFICIENT",
            Self::CaptchaExpired => "CAPTCHA_EXPIRED",
            Self::StaleGeneration => "STALE_GENERATION",
            Self::ResourceNotFound => "RESOURCE_NOT_FOUND",
            Self::Interrupted => "INTERRUPTED",
        }
    }

    /// Parses an error code from its uppercase wire name.
    pub fn from_code_str(s: &str) -> Option<Self> {
        Some(match s {
            "OK" => Self::Ok,
            "PARTIAL_SUCCESS" => Self::PartialSuccess,
            "EMPTY_INPUT" => Self::EmptyInput,
            "DATA_DIR_LOCKED" => Self::DataDirLocked,
            "INVALID_CONFIG" => Self::InvalidConfig,
            "INVALID_ARGUMENT" => Self::InvalidArgument,
            "UNAUTHORIZED" => Self::Unauthorized,
            "VAULT_UNAVAILABLE_OR_CORRUPT" => Self::VaultUnavailableOrCorrupt,
            "INVALID_URL" => Self::InvalidUrl,
            "LOGIN_REQUIRED" => Self::LoginRequired,
            "STAGING_CONFIRM_REQUIRED" => Self::StagingConfirmRequired,
            "CAPTCHA_REQUIRED" => Self::CaptchaRequired,
            "FFMPEG_MISSING" => Self::FfmpegMissing,
            "UNSUPPORTED_HOST" => Self::UnsupportedHost,
            "DISK_SPACE_LOW" => Self::DiskSpaceLow,
            "FAKE_HTML_PAGE" => Self::FakeHtmlPage,
            "DRM_PROTECTED" => Self::DrmProtected,
            "LIVE_STREAM_UNSUPPORTED" => Self::LiveStreamUnsupported,
            "BT_METADATA_TIMEOUT" => Self::BtMetadataTimeout,
            "TASK_NOT_FOUND" => Self::TaskNotFound,
            "INVALID_STATE_TRANSITION" => Self::InvalidStateTransition,
            "RESTART_CONFIRM_REQUIRED" => Self::RestartConfirmRequired,
            "SAVE_DIR_UNWRITABLE_OR_INVALID" => Self::SaveDirUnwritableOrInvalid,
            "NETWORK_ERROR_OR_TIMEOUT" => Self::NetworkErrorOrTimeout,
            "UPSTREAM_HTTP_ERROR" => Self::UpstreamHttpError,
            "INTEGRITY_CHECK_FAILED" => Self::IntegrityCheckFailed,
            "FFMPEG_MUX_FAILED" => Self::FfmpegMuxFailed,
            "PLUGIN_BUILTIN_PROTECTED" => Self::PluginBuiltinProtected,
            "PLUGIN_NO_ROLLBACK_TARGET" => Self::PluginNoRollbackTarget,
            "PLUGIN_MANIFEST_INVALID" => Self::PluginManifestInvalid,
            "PLUGIN_DOMAIN_DENIED" => Self::PluginDomainDenied,
            "PLUGIN_TIMEOUT" => Self::PluginTimeout,
            "PLUGIN_OOM" => Self::PluginOom,
            "PROVIDER_UPSTREAM_CHANGED" => Self::ProviderUpstreamChanged,
            "SHARE_EXPIRED_OR_INVALID" => Self::ShareExpiredOrInvalid,
            "BAD_ACCESS_CODE" => Self::BadAccessCode,
            "QUOTA_EXCEEDED" => Self::QuotaExceeded,
            "SHARE_SESSION_EXPIRED" => Self::ShareSessionExpired,
            "BT_INSPECT_EXPIRED" => Self::BtInspectExpired,
            "DUPLICATE_ACCOUNT_LABEL" => Self::DuplicateAccountLabel,
            "ACCOUNT_NOT_FOUND" => Self::AccountNotFound,
            "AUTH_EXPIRED" => Self::AuthExpired,
            "QR_EXPIRED_OR_REJECTED" => Self::QrExpiredOrRejected,
            "CLOUD_SPACE_INSUFFICIENT" => Self::CloudSpaceInsufficient,
            "CAPTCHA_EXPIRED" => Self::CaptchaExpired,
            "STALE_GENERATION" => Self::StaleGeneration,
            "RESOURCE_NOT_FOUND" => Self::ResourceNotFound,
            "INTERRUPTED" => Self::Interrupted,
            _ => return None,
        })
    }

    /// Returns whether the error is retryable by default without modifying inputs.
    pub const fn default_retryable(self) -> bool {
        matches!(
            self,
            Self::BtMetadataTimeout
                | Self::NetworkErrorOrTimeout
                | Self::IntegrityCheckFailed
                | Self::FfmpegMuxFailed
                | Self::PluginTimeout
                | Self::CaptchaExpired
                | Self::Interrupted
        )
    }

    /// Returns all 48 variants for contract verification tests.
    pub const ALL: [Self; 48] = [
        Self::Ok,
        Self::PartialSuccess,
        Self::EmptyInput,
        Self::DataDirLocked,
        Self::InvalidConfig,
        Self::InvalidArgument,
        Self::Unauthorized,
        Self::VaultUnavailableOrCorrupt,
        Self::InvalidUrl,
        Self::LoginRequired,
        Self::StagingConfirmRequired,
        Self::CaptchaRequired,
        Self::FfmpegMissing,
        Self::UnsupportedHost,
        Self::DiskSpaceLow,
        Self::FakeHtmlPage,
        Self::DrmProtected,
        Self::LiveStreamUnsupported,
        Self::BtMetadataTimeout,
        Self::TaskNotFound,
        Self::InvalidStateTransition,
        Self::RestartConfirmRequired,
        Self::SaveDirUnwritableOrInvalid,
        Self::NetworkErrorOrTimeout,
        Self::UpstreamHttpError,
        Self::IntegrityCheckFailed,
        Self::FfmpegMuxFailed,
        Self::PluginBuiltinProtected,
        Self::PluginNoRollbackTarget,
        Self::PluginManifestInvalid,
        Self::PluginDomainDenied,
        Self::PluginTimeout,
        Self::PluginOom,
        Self::ProviderUpstreamChanged,
        Self::ShareExpiredOrInvalid,
        Self::BadAccessCode,
        Self::QuotaExceeded,
        Self::ShareSessionExpired,
        Self::BtInspectExpired,
        Self::DuplicateAccountLabel,
        Self::AccountNotFound,
        Self::AuthExpired,
        Self::QrExpiredOrRejected,
        Self::CloudSpaceInsufficient,
        Self::CaptchaExpired,
        Self::StaleGeneration,
        Self::ResourceNotFound,
        Self::Interrupted,
    ];
}

/// Wire-level sanitized error payload used in `pipe` NDJSON, HTTP responses, and events.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ErrorDetail {
    pub code: String,
    pub exit_code: u8,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, serde_json::Value>,
}

/// Structured engine error carrying sanitized message and machine-readable metadata.
#[derive(Debug, Clone, Error)]
#[error("{code_str}: {message}", code_str = self.code.code_str())]
pub struct LoomiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub details: BTreeMap<String, serde_json::Value>,
}

impl LoomiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: redact_url_secrets(&message.into()),
            retryable: code.default_retryable(),
            details: BTreeMap::new(),
        }
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.details.insert(key.into(), value);
        self
    }

    pub fn to_detail(&self) -> ErrorDetail {
        ErrorDetail {
            code: self.code.code_str().to_string(),
            exit_code: self.code.exit_code(),
            message: redact_url_secrets(&self.message),
            retryable: self.retryable,
            details: self.details.clone(),
        }
    }

    pub fn from_detail(detail: &ErrorDetail) -> Self {
        let code = ErrorCode::from_code_str(&detail.code).unwrap_or(ErrorCode::UpstreamHttpError);
        Self {
            code,
            message: redact_url_secrets(&detail.message),
            retryable: detail.retryable,
            details: detail.details.clone(),
        }
    }
}

pub type LoomiResult<T> = Result<T, LoomiError>;

/// Strips query strings, fragments, and userinfo from embedded `http(s)://` URLs
/// (case-insensitive scheme matching, preserving bracketed IPv6 literals) so logs and
/// error payloads never leak signed tokens, access codes, or embedded credentials.
pub fn redact_url_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some((start, scheme_len)) = find_http_scheme_ci(rest) {
        out.push_str(&rest[..start]);
        let after_scheme_slice = &rest[start..];
        let url_end = find_url_end(after_scheme_slice, scheme_len);
        let raw_url = &after_scheme_slice[..url_end];
        if let Ok(mut parsed) = url::Url::parse(raw_url) {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            out.push_str(parsed.as_str());
        } else {
            out.push_str(&after_scheme_slice[..scheme_len]);
            let body = &after_scheme_slice[scheme_len..url_end];
            let no_query = body.split(['?', '#']).next().unwrap_or(body);
            let no_user = match no_query.rfind('@') {
                Some(at) => &no_query[at + 1..],
                None => no_query,
            };
            out.push_str(no_user);
        }
        rest = &after_scheme_slice[url_end..];
    }
    out.push_str(rest);
    out
}

fn find_http_scheme_ci(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 7 <= bytes.len() {
        if i + 8 <= bytes.len() && bytes[i..i + 8].eq_ignore_ascii_case(b"https://") {
            return Some((i, 8));
        }
        if bytes[i..i + 7].eq_ignore_ascii_case(b"http://") {
            return Some((i, 7));
        }
        i += 1;
    }
    None
}

fn find_url_end(s: &str, scheme_len: usize) -> usize {
    let mut in_authority = true;
    let mut ipv6_bracket_depth = 0usize;
    for (offset, ch) in s[scheme_len..].char_indices() {
        let abs = scheme_len + offset;
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '>' | ')') {
            return abs;
        }
        if in_authority {
            match ch {
                '[' => ipv6_bracket_depth += 1,
                ']' => {
                    if ipv6_bracket_depth > 0 {
                        ipv6_bracket_depth -= 1;
                    } else {
                        return abs;
                    }
                }
                '/' | '?' | '#' => {
                    in_authority = false;
                }
                _ => {}
            }
        } else if ch == ']' {
            return abs;
        }
    }
    s.len()
}

impl From<std::io::Error> for LoomiError {
    fn from(err: std::io::Error) -> Self {
        Self::new(ErrorCode::SaveDirUnwritableOrInvalid, err.to_string())
    }
}

impl From<rusqlite::Error> for LoomiError {
    fn from(err: rusqlite::Error) -> Self {
        Self::new(ErrorCode::InvalidConfig, format!("database error: {err}"))
    }
}

impl From<serde_json::Error> for LoomiError {
    fn from(err: serde_json::Error) -> Self {
        Self::new(ErrorCode::InvalidArgument, format!("json error: {err}"))
    }
}

/// Helper converting an optional `url::Url` into a redacted host+path string for logs.
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}
