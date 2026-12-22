use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use loomi_dl_core::config::validate_registry_urls;
use loomi_dl_core::http_engine::build_http_client;
use loomi_dl_core::models::ProxyConfig;
use loomi_dl_core::ssrf::validate_url_and_dns_with_timeout;
use loomi_dl_core::{ErrorCode, LoomiError, LoomiResult, atomic_write_file, redact_url};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::manager::is_valid_plugin_id;
use crate::manifest::MAX_PLUGIN_ZIP_BYTES;

/// Hardcoded official Ed25519 public keys (`(key_id_16_lower_hex, pubkey_32_base64)`).
/// Populated before tagging a production release; verified by the release workflow gate.
pub const OFFICIAL_PLUGIN_PUBLIC_KEYS: &[(&str, &str)] = &[(
    "567f7b0d481c4a1a",
    "Au7qJ+y1iI19yPK2YbDroI6um05Bk57ec/Jjini/uwQ=",
)];

pub const MAX_REGISTRY_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_REGISTRY_SIG_BYTES: usize = 4 * 1024;
pub const REGISTRY_FETCH_TIMEOUT_SECS: u64 = 15;
pub const PLUGIN_ZIP_DOWNLOAD_TIMEOUT_SECS: u64 = 30;
pub const EXPIRY_CLOCK_SKEW_SECS: i64 = 300;
pub const REGISTRY_STATE_FILENAME: &str = ".registry-state.json";

const REGISTRY_SCHEMA_VERSION: u32 = 1;
const MAX_REGISTRY_STATE_BYTES: u64 = 64 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const KEY_ID_HEX_LEN: usize = 16;
const SHA256_HEX_LEN: usize = 64;
const ED25519_PUBKEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRegistry {
    pub schema_version: u32,
    pub revision: u64,
    pub generated_at: String,
    pub expires_at: String,
    pub key_id: String,
    pub plugins: Vec<RegistryPluginEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryPluginEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub min_core_version: String,
    pub plugin_js_sha256: String,
    pub zip_sha256: String,
    pub zip_size_bytes: u64,
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignature {
    pub key_id: String,
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryStateFile {
    pub schema_version: u32,
    pub last_seen_revision: u64,
    pub last_checked_at: String,
    pub last_registry_url: String,
}

/// Verified registry payload together with the redacted mirror URL and prior rollback watermark.
pub(crate) struct FetchedRegistry {
    pub registry_url: String,
    pub registry: SignedRegistry,
    pub last_seen_revision: Option<u64>,
}

/// RAII guard that removes a temporary downloaded archive unless already deleted.
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn remove_if_exists(&self) {
        if let Some(ref p) = self.path
            && p.exists()
            && let Err(err) = std::fs::remove_file(p)
        {
            tracing::warn!(
                path = %p.display(),
                error = %err,
                "failed removing temporary plugin download file"
            );
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take()
            && p.exists()
            && let Err(err) = std::fs::remove_file(&p)
        {
            tracing::warn!(
                path = %p.display(),
                error = %err,
                "failed removing temporary plugin download file"
            );
        }
    }
}

pub(crate) fn is_lower_hex_exact(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the 16-character lowercase hex identifier for a raw 32-byte Ed25519 public key.
pub fn compute_key_id(pubkey_32: &[u8]) -> String {
    let digest = Sha256::digest(pubkey_32);
    hex::encode(&digest[..8])
}

/// Formats a detached Ed25519 signature file in canonical two-line UTF-8 + LF format.
pub fn format_detached_sig(key_id: &str, sig_64: &[u8]) -> String {
    format!(
        "keyId={key_id}\nsignature={}\n",
        BASE64_STANDARD.encode(sig_64)
    )
}

/// Parses a detached two-line `registry.json.sig` document.
pub fn parse_detached_sig(raw: &str) -> LoomiResult<DetachedSignature> {
    if raw.len() > MAX_REGISTRY_SIG_BYTES {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("registry signature exceeds {MAX_REGISTRY_SIG_BYTES} byte limit"),
        )
        .with_retryable(false));
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let lines: Vec<&str> = trimmed
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if lines.len() != 2 {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            "detached signature must contain exactly two lines (keyId and signature)",
        )
        .with_retryable(false));
    }

    let mut key_id: Option<String> = None;
    let mut sig_bytes: Option<[u8; ED25519_SIGNATURE_LEN]> = None;

    for line in lines {
        let (field, value) = line.split_once('=').ok_or_else(|| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                "detached signature line missing '=' separator",
            )
            .with_retryable(false)
        })?;
        match field {
            "keyId" => {
                if key_id.is_some() {
                    return Err(LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "duplicate keyId field in detached signature",
                    )
                    .with_retryable(false));
                }
                if !is_lower_hex_exact(value, KEY_ID_HEX_LEN) {
                    return Err(LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "detached signature keyId must be 16 lowercase hex characters",
                    )
                    .with_retryable(false));
                }
                key_id = Some(value.to_string());
            }
            "signature" => {
                if sig_bytes.is_some() {
                    return Err(LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "duplicate signature field in detached signature",
                    )
                    .with_retryable(false));
                }
                let decoded = BASE64_STANDARD.decode(value).map_err(|_| {
                    LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "detached signature is not valid base64",
                    )
                    .with_retryable(false)
                })?;
                let arr: [u8; ED25519_SIGNATURE_LEN] = decoded.try_into().map_err(|_| {
                    LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "detached Ed25519 signature must decode to 64 bytes",
                    )
                    .with_retryable(false)
                })?;
                sig_bytes = Some(arr);
            }
            other => {
                return Err(LoomiError::new(
                    ErrorCode::IntegrityCheckFailed,
                    format!("unexpected field '{other}' in detached signature"),
                )
                .with_retryable(false));
            }
        }
    }

    match (key_id, sig_bytes) {
        (Some(key_id), Some(signature)) => Ok(DetachedSignature { key_id, signature }),
        _ => Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            "detached signature missing keyId or signature field",
        )
        .with_retryable(false)),
    }
}

/// Parses and validates `(keyId, base64Pubkey)` tuples, ensuring each `keyId` matches
/// `hex(sha256(pubkey))[0..16]` and contains no duplicates.
pub fn parse_pubkey_entries(raw_pairs: &[(&str, &str)]) -> LoomiResult<Vec<(String, [u8; 32])>> {
    let mut out = Vec::with_capacity(raw_pairs.len());
    let mut seen = BTreeSet::new();
    for (raw_id, raw_b64) in raw_pairs {
        let key_id = raw_id.trim();
        if !is_lower_hex_exact(key_id, KEY_ID_HEX_LEN) {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("public key id '{key_id}' must be 16 lowercase hex characters"),
            )
            .with_retryable(false));
        }
        if !seen.insert(key_id.to_string()) {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("duplicate public key id '{key_id}'"),
            )
            .with_retryable(false));
        }
        let decoded = BASE64_STANDARD.decode(raw_b64.trim()).map_err(|_| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("public key '{key_id}' is not valid base64"),
            )
            .with_retryable(false)
        })?;
        let pubkey: [u8; ED25519_PUBKEY_LEN] = decoded.try_into().map_err(|_| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("public key '{key_id}' must decode to 32 bytes"),
            )
            .with_retryable(false)
        })?;
        let computed = compute_key_id(&pubkey);
        if computed != key_id {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("public key id mismatch: declared '{key_id}', computed '{computed}'"),
            )
            .with_retryable(false));
        }
        out.push((key_id.to_string(), pubkey));
    }
    Ok(out)
}

/// Resolves trusted Ed25519 public keys. Release builds trust only `OFFICIAL_PLUGIN_PUBLIC_KEYS`.
pub fn resolve_trusted_public_keys() -> LoomiResult<Vec<(String, [u8; 32])>> {
    #[cfg(debug_assertions)]
    {
        if let Ok(raw) = std::env::var("LOOMI_DL_TEST_REGISTRY_PUBKEY") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let (key_id, b64) = trimmed.split_once(':').ok_or_else(|| {
                    LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "invalid LOOMI_DL_TEST_REGISTRY_PUBKEY format; expected <keyId>:<base64>",
                    )
                    .with_retryable(false)
                })?;
                return parse_pubkey_entries(&[(key_id.trim(), b64.trim())]);
            }
        }
    }
    parse_pubkey_entries(OFFICIAL_PLUGIN_PUBLIC_KEYS)
}

/// Verifies the detached Ed25519 signature over the exact raw UTF-8 `registry.json` bytes,
/// enforces `sig.keyId == registry.keyId`, expiry (with 300s clock skew), and full schema validity.
pub fn verify_registry_bytes(
    registry_bytes: &[u8],
    sig_text: &str,
    trusted_keys: &[(String, [u8; 32])],
    now_utc: DateTime<Utc>,
    allow_loopback: bool,
) -> LoomiResult<SignedRegistry> {
    if registry_bytes.len() > MAX_REGISTRY_JSON_BYTES {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("registry.json exceeds {MAX_REGISTRY_JSON_BYTES} byte limit"),
        )
        .with_retryable(false));
    }
    if trusted_keys.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            "no trusted official plugin public keys configured",
        )
        .with_retryable(false));
    }

    let sig = parse_detached_sig(sig_text)?;
    let (_, pubkey) = trusted_keys
        .iter()
        .find(|(id, _)| id == &sig.key_id)
        .ok_or_else(|| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("unknown registry signing keyId '{}'", sig.key_id),
            )
            .with_retryable(false)
        })?;

    // Verify Ed25519 over the exact wire bytes before touching JSON deserialization.
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey);
    verifier
        .verify(registry_bytes, &sig.signature)
        .map_err(|_| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "registry signature verification failed for keyId '{}'",
                    sig.key_id
                ),
            )
            .with_retryable(false)
        })?;

    let registry: SignedRegistry = serde_json::from_slice(registry_bytes).map_err(|err| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("invalid registry.json: {err}"),
        )
        .with_retryable(false)
    })?;

    if registry.key_id != sig.key_id {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!(
                "registry keyId '{}' does not match signature keyId '{}'",
                registry.key_id, sig.key_id
            ),
        )
        .with_retryable(false));
    }

    if registry.schema_version != REGISTRY_SCHEMA_VERSION {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!(
                "unsupported registry schemaVersion {}; expected {REGISTRY_SCHEMA_VERSION}",
                registry.schema_version
            ),
        )
        .with_retryable(false));
    }
    if registry.revision < 1 {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "registry revision must be >= 1",
        )
        .with_retryable(false));
    }
    DateTime::parse_from_rfc3339(&registry.generated_at).map_err(|_| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "registry generatedAt must be valid RFC 3339 timestamp",
        )
        .with_retryable(false)
    })?;
    let expires_at = DateTime::parse_from_rfc3339(&registry.expires_at)
        .map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "registry expiresAt must be valid RFC 3339 timestamp",
            )
            .with_retryable(false)
        })?
        .with_timezone(&Utc);
    let max_allowed_now = expires_at + chrono::Duration::seconds(EXPIRY_CLOCK_SKEW_SECS);
    if now_utc > max_allowed_now {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("plugin registry expired at {}", registry.expires_at),
        )
        .with_retryable(false));
    }

    let mut seen_ids = BTreeSet::new();
    for entry in &registry.plugins {
        validate_registry_entry(entry, allow_loopback, &mut seen_ids)?;
    }

    Ok(registry)
}

fn validate_registry_entry(
    entry: &RegistryPluginEntry,
    allow_loopback: bool,
    seen_ids: &mut BTreeSet<String>,
) -> LoomiResult<()> {
    let invalid =
        |msg: String| LoomiError::new(ErrorCode::PluginManifestInvalid, msg).with_retryable(false);

    if !is_valid_plugin_id(&entry.id) {
        return Err(invalid(format!(
            "invalid registry plugin id '{}'",
            entry.id
        )));
    }
    if !seen_ids.insert(entry.id.clone()) {
        return Err(invalid(format!(
            "duplicate registry plugin id '{}'",
            entry.id
        )));
    }
    if entry.name.trim().is_empty() {
        return Err(invalid(format!(
            "registry plugin '{}' name must not be empty",
            entry.id
        )));
    }
    for (label, ver) in [
        ("version", entry.version.as_str()),
        ("minCoreVersion", entry.min_core_version.as_str()),
    ] {
        if ver.contains('/')
            || ver.contains('\\')
            || ver.contains("..")
            || semver::Version::parse(ver).is_err()
        {
            return Err(invalid(format!(
                "registry plugin '{}' has invalid {label} '{ver}'",
                entry.id
            )));
        }
    }
    if !is_lower_hex_exact(&entry.plugin_js_sha256, SHA256_HEX_LEN) {
        return Err(invalid(format!(
            "registry plugin '{}' pluginJsSha256 must be 64 lowercase hex characters",
            entry.id
        )));
    }
    if !is_lower_hex_exact(&entry.zip_sha256, SHA256_HEX_LEN) {
        return Err(invalid(format!(
            "registry plugin '{}' zipSha256 must be 64 lowercase hex characters",
            entry.id
        )));
    }
    if entry.zip_size_bytes == 0 || entry.zip_size_bytes > MAX_PLUGIN_ZIP_BYTES {
        return Err(invalid(format!(
            "registry plugin '{}' zipSizeBytes {} out of range 1..={MAX_PLUGIN_ZIP_BYTES}",
            entry.id, entry.zip_size_bytes
        )));
    }
    if entry.urls.is_empty() {
        return Err(invalid(format!(
            "registry plugin '{}' urls must not be empty",
            entry.id
        )));
    }
    for u in &entry.urls {
        validate_registry_urls(std::slice::from_ref(u), allow_loopback).map_err(|err| {
            invalid(format!(
                "registry plugin '{}' has invalid download URL: {}",
                entry.id, err.message
            ))
        })?;
    }
    Ok(())
}

/// Derives the detached signature URL by appending `.sig` only to the URL path while preserving
/// scheme, host, port, and query string and stripping any `#fragment`.
pub fn derive_sig_url(raw_registry_url: &str) -> LoomiResult<String> {
    let mut parsed = Url::parse(raw_registry_url.trim())
        .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "malformed registry URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(LoomiError::new(
            ErrorCode::InvalidUrl,
            "registry URL must use http(s):// with a valid host",
        ));
    }
    let sig_path = format!("{}.sig", parsed.path());
    parsed.set_path(&sig_path);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

/// Validates a relative static site path prefix matching `^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`.
pub fn validate_path_prefix(prefix: &str) -> LoomiResult<String> {
    if prefix.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "pathPrefix must not be empty",
        ));
    }
    for seg in prefix.split('/') {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid pathPrefix '{prefix}'"),
            ));
        }
    }
    Ok(prefix.to_string())
}

/// Reads the persisted anti-rollback watermark from `<plugins_dir>/.registry-state.json`.
/// Returns `Ok(None)` when absent; fails closed with `INVALID_CONFIG(12)` if corrupt or invalid.
pub fn read_registry_state(plugins_dir: &Path) -> LoomiResult<Option<RegistryStateFile>> {
    let path = plugins_dir.join(REGISTRY_STATE_FILENAME);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot stat registry state file");
            return Err(LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("cannot stat registry state file: {err}"),
            )
            .with_retryable(false));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        tracing::warn!(path = %path.display(), "registry state path is not a regular file");
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            "registry state file must be a regular non-symlink file",
        )
        .with_retryable(false));
    }
    if meta.len() > MAX_REGISTRY_STATE_BYTES {
        tracing::warn!(path = %path.display(), size = meta.len(), "registry state file exceeds size limit");
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            "registry state file exceeds maximum allowed size",
        )
        .with_retryable(false));
    }
    let file = std::fs::File::open(&path).map_err(|err| {
        tracing::warn!(path = %path.display(), error = %err, "cannot open registry state file");
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot read registry state file: {err}"),
        )
        .with_retryable(false)
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_REGISTRY_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            tracing::warn!(path = %path.display(), error = %err, "failed reading registry state file");
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("cannot read registry state file: {err}"),
            )
            .with_retryable(false)
        })?;
    if bytes.len() as u64 > MAX_REGISTRY_STATE_BYTES {
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            "registry state file exceeds maximum allowed size",
        )
        .with_retryable(false));
    }
    let state: RegistryStateFile = serde_json::from_slice(&bytes).map_err(|err| {
        tracing::warn!(path = %path.display(), error = %err, "corrupted registry state JSON");
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("corrupted registry state file: {err}"),
        )
        .with_retryable(false)
    })?;
    if state.schema_version != REGISTRY_SCHEMA_VERSION
        || state.last_seen_revision < 1
        || DateTime::parse_from_rfc3339(&state.last_checked_at).is_err()
        || state.last_registry_url.trim().is_empty()
    {
        tracing::warn!(
            path = %path.display(),
            schema_version = state.schema_version,
            last_seen_revision = state.last_seen_revision,
            "invalid registry state fields"
        );
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            "invalid registry state file schema or fields",
        )
        .with_retryable(false));
    }
    Ok(Some(state))
}

/// Atomically writes `<plugins_dir>/.registry-state.json` with a redacted `lastRegistryUrl`.
pub fn write_registry_state_atomic(
    plugins_dir: &Path,
    state: &RegistryStateFile,
) -> LoomiResult<()> {
    let mut sanitized = state.clone();
    sanitized.last_registry_url = redact_url(&state.last_registry_url);
    let mut json = serde_json::to_string_pretty(&sanitized)?;
    json.push('\n');
    atomic_write_file(&plugins_dir.join(REGISTRY_STATE_FILENAME), json.as_bytes())
}

/// Fetches, verifies, and rollback-checks the signed plugin registry across primary/backup mirrors.
/// Performs zero filesystem writes.
pub(crate) async fn fetch_signed_registry(
    plugins_dir: &Path,
    registry_urls: &[String],
    proxy: &ProxyConfig,
    allow_loopback: bool,
    cancel: &CancellationToken,
) -> LoomiResult<FetchedRegistry> {
    let state = read_registry_state(plugins_dir)?;
    let validated_urls = validate_registry_urls(registry_urls, allow_loopback)?;
    let client = build_http_client(proxy)?;
    let fetch_timeout = Duration::from_secs(REGISTRY_FETCH_TIMEOUT_SECS);
    let mut last_err: Option<LoomiError> = None;

    for raw_url in &validated_urls {
        if cancel.is_cancelled() {
            return Err(LoomiError::new(
                ErrorCode::Interrupted,
                "registry check cancelled",
            ));
        }
        let sig_url = derive_sig_url(raw_url)?;
        let redacted = redact_url(raw_url);

        let registry_bytes = match fetch_bounded_bytes(
            &client,
            raw_url,
            MAX_REGISTRY_JSON_BYTES as u64,
            fetch_timeout,
            allow_loopback,
            cancel,
        )
        .await
        {
            Ok(b) => b,
            Err(err)
                if matches!(
                    err.code,
                    ErrorCode::NetworkErrorOrTimeout | ErrorCode::UpstreamHttpError
                ) =>
            {
                tracing::warn!(
                    url = %redacted,
                    error_code = err.code.code_str(),
                    error = %err.message,
                    "plugin registry mirror failed; trying next mirror"
                );
                last_err = Some(err.with_retryable(true));
                continue;
            }
            Err(err) => return Err(err),
        };

        let sig_bytes = match fetch_bounded_bytes(
            &client,
            &sig_url,
            MAX_REGISTRY_SIG_BYTES as u64,
            fetch_timeout,
            allow_loopback,
            cancel,
        )
        .await
        {
            Ok(b) => b,
            Err(err)
                if matches!(
                    err.code,
                    ErrorCode::NetworkErrorOrTimeout | ErrorCode::UpstreamHttpError
                ) =>
            {
                tracing::warn!(
                    url = %redact_url(&sig_url),
                    error_code = err.code.code_str(),
                    error = %err.message,
                    "plugin registry signature mirror failed; trying next mirror"
                );
                last_err = Some(err.with_retryable(true));
                continue;
            }
            Err(err) => return Err(err),
        };

        let sig_text = std::str::from_utf8(&sig_bytes).map_err(|_| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                "detached registry signature is not valid UTF-8",
            )
            .with_retryable(false)
        })?;

        let trusted_keys = resolve_trusted_public_keys()?;
        let registry = verify_registry_bytes(
            &registry_bytes,
            sig_text,
            &trusted_keys,
            Utc::now(),
            allow_loopback,
        )?;

        if let Some(ref st) = state
            && registry.revision < st.last_seen_revision
        {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "registry rollback detected: revision {} < lastSeenRevision {}",
                    registry.revision, st.last_seen_revision
                ),
            )
            .with_retryable(false));
        }

        return Ok(FetchedRegistry {
            registry_url: redacted,
            registry,
            last_seen_revision: state.map(|s| s.last_seen_revision),
        });
    }

    Err(last_err.unwrap_or_else(|| {
        LoomiError::new(
            ErrorCode::NetworkErrorOrTimeout,
            "all plugin registry mirrors failed",
        )
        .with_retryable(true)
    }))
}

/// Streams a verified plugin `.zip` archive to a temporary file under `plugins_dir`.
/// Falls back across `entry.urls` only on network/timeout/HTTP/oversize errors;
/// any size or SHA-256 mismatch deletes the temporary file and fails closed immediately.
pub(crate) async fn download_verified_plugin_zip(
    client: &reqwest::Client,
    entry: &RegistryPluginEntry,
    plugins_dir: &Path,
    allow_loopback: bool,
    cancel: &CancellationToken,
) -> LoomiResult<TempFileGuard> {
    let tmp_path = plugins_dir.join(format!(".download-{}.zip", uuid::Uuid::new_v4()));
    let guard = TempFileGuard::new(tmp_path);
    let timeout_dur = Duration::from_secs(PLUGIN_ZIP_DOWNLOAD_TIMEOUT_SECS);
    let mut last_err: Option<LoomiError> = None;

    for raw_url in &entry.urls {
        if cancel.is_cancelled() {
            return Err(LoomiError::new(
                ErrorCode::Interrupted,
                "plugin download cancelled",
            ));
        }
        let redacted = redact_url(raw_url);
        guard.remove_if_exists();
        match stream_url_to_file_and_hash(
            client,
            raw_url,
            guard.path(),
            MAX_PLUGIN_ZIP_BYTES,
            timeout_dur,
            allow_loopback,
            cancel,
        )
        .await
        {
            Ok((written, actual_sha256)) => {
                if written != entry.zip_size_bytes || actual_sha256 != entry.zip_sha256 {
                    guard.remove_if_exists();
                    return Err(LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        format!(
                            "plugin '{}' zip integrity mismatch: expected {} bytes / {}, got {} bytes / {}",
                            entry.id, entry.zip_size_bytes, entry.zip_sha256, written, actual_sha256
                        ),
                    )
                    .with_retryable(false));
                }
                return Ok(guard);
            }
            Err(err)
                if matches!(
                    err.code,
                    ErrorCode::NetworkErrorOrTimeout | ErrorCode::UpstreamHttpError
                ) =>
            {
                guard.remove_if_exists();
                tracing::warn!(
                    plugin_id = %entry.id,
                    url = %redacted,
                    error_code = err.code.code_str(),
                    error = %err.message,
                    "plugin zip mirror failed; trying next mirror"
                );
                last_err = Some(err.with_retryable(true));
            }
            Err(err) => {
                guard.remove_if_exists();
                return Err(err);
            }
        }
    }

    guard.remove_if_exists();
    Err(last_err.unwrap_or_else(|| {
        LoomiError::new(
            ErrorCode::NetworkErrorOrTimeout,
            format!("all download mirrors failed for plugin '{}'", entry.id),
        )
        .with_retryable(true)
    }))
}

async fn open_validated_get(
    client: &reqwest::Client,
    raw_url: &str,
    deadline: tokio::time::Instant,
    allow_loopback: bool,
    cancel: &CancellationToken,
) -> LoomiResult<(reqwest::Response, String)> {
    let mut current_url = raw_url.to_string();
    for hop in 0..=MAX_REDIRECT_HOPS {
        if cancel.is_cancelled() {
            return Err(LoomiError::new(ErrorCode::Interrupted, "request cancelled"));
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("request timed out for {}", redact_url(&current_url)),
            )
            .with_retryable(true));
        }

        let validated_url = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(LoomiError::new(ErrorCode::Interrupted, "request cancelled"));
            }
            res = validate_url_and_dns_with_timeout(&current_url, allow_loopback, remaining) => res?,
        };

        let send_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if send_remaining.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("request timed out for {}", redact_url(&current_url)),
            )
            .with_retryable(true));
        }
        let redacted = redact_url(&current_url);
        let resp = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(LoomiError::new(ErrorCode::Interrupted, "request cancelled"));
            }
            res = tokio::time::timeout(send_remaining, client.get(validated_url.clone()).send()) => {
                match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(err)) => {
                        return Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("HTTP request failed for {redacted}: {}", err.without_url()),
                        )
                        .with_retryable(true));
                    }
                    Err(_) => {
                        return Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("HTTP request timed out for {redacted}"),
                        )
                        .with_retryable(true));
                    }
                }
            }
        };

        if resp.status().is_redirection() {
            if hop == MAX_REDIRECT_HOPS {
                return Err(LoomiError::new(
                    ErrorCode::UpstreamHttpError,
                    format!("too many redirects from {redacted}"),
                )
                .with_retryable(true));
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    LoomiError::new(
                        ErrorCode::UpstreamHttpError,
                        format!("redirect missing Location header from {redacted}"),
                    )
                    .with_retryable(true)
                })?;
            let resolved = validated_url.join(location).map_err(|_| {
                LoomiError::new(
                    ErrorCode::UpstreamHttpError,
                    format!("invalid redirect Location from {redacted}"),
                )
                .with_retryable(true)
            })?;
            validate_registry_urls(&[resolved.to_string()], allow_loopback)?;
            current_url = resolved.to_string();
            continue;
        }

        if !resp.status().is_success() {
            return Err(LoomiError::new(
                ErrorCode::UpstreamHttpError,
                format!("HTTP {} from {redacted}", resp.status().as_u16()),
            )
            .with_retryable(true));
        }

        return Ok((resp, redacted));
    }

    Err(LoomiError::new(
        ErrorCode::UpstreamHttpError,
        format!("too many redirects from {}", redact_url(raw_url)),
    )
    .with_retryable(true))
}

async fn fetch_bounded_bytes(
    client: &reqwest::Client,
    raw_url: &str,
    max_bytes: u64,
    timeout_dur: Duration,
    allow_loopback: bool,
    cancel: &CancellationToken,
) -> LoomiResult<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let (mut resp, redacted) =
        open_validated_get(client, raw_url, deadline, allow_loopback, cancel).await?;
    if resp.content_length().is_some_and(|n| n > max_bytes) {
        return Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            format!("response from {redacted} exceeds {max_bytes} byte limit"),
        )
        .with_retryable(true));
    }
    let mut buf = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("response body timed out for {redacted}"),
            )
            .with_retryable(true));
        }
        let chunk = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(LoomiError::new(ErrorCode::Interrupted, "request cancelled"));
            }
            res = tokio::time::timeout(remaining, resp.chunk()) => {
                match res {
                    Ok(Ok(c)) => c,
                    Ok(Err(err)) => {
                        return Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("failed reading body from {redacted}: {}", err.without_url()),
                        )
                        .with_retryable(true));
                    }
                    Err(_) => {
                        return Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("response body timed out for {redacted}"),
                        )
                        .with_retryable(true));
                    }
                }
            }
        };
        let Some(chunk) = chunk else {
            break;
        };
        if (buf.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(LoomiError::new(
                ErrorCode::UpstreamHttpError,
                format!("response from {redacted} exceeds {max_bytes} byte limit"),
            )
            .with_retryable(true));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn stream_url_to_file_and_hash(
    client: &reqwest::Client,
    raw_url: &str,
    dest_path: &Path,
    max_bytes: u64,
    timeout_dur: Duration,
    allow_loopback: bool,
    cancel: &CancellationToken,
) -> LoomiResult<(u64, String)> {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let (mut resp, redacted) =
        open_validated_get(client, raw_url, deadline, allow_loopback, cancel).await?;
    if resp.content_length().is_some_and(|n| n > max_bytes) {
        return Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            format!("response from {redacted} exceeds {max_bytes} byte limit"),
        )
        .with_retryable(true));
    }

    let mut file = std::fs::File::create(dest_path)?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("download timed out for {redacted}"),
            )
            .with_retryable(true));
        }
        let chunk = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(LoomiError::new(ErrorCode::Interrupted, "plugin download cancelled"));
            }
            res = tokio::time::timeout(remaining, resp.chunk()) => {
                match res {
                    Ok(Ok(c)) => c,
                    Ok(Err(err)) => {
                        return Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("failed streaming body from {redacted}: {}", err.without_url()),
                        )
                        .with_retryable(true));
                    }
                    Err(_) => {
                        return Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("download timed out for {redacted}"),
                        )
                        .with_retryable(true));
                    }
                }
            }
        };
        let Some(chunk) = chunk else {
            break;
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > max_bytes {
            return Err(LoomiError::new(
                ErrorCode::UpstreamHttpError,
                format!("download from {redacted} exceeds {max_bytes} byte limit"),
            )
            .with_retryable(true));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }

    file.sync_all()?;
    drop(file);
    Ok((written, hex::encode(hasher.finalize())))
}
