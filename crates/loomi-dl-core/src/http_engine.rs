use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use md5::{Digest as Md5Digest, Md5};
use reqwest::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, COOKIE, ETAG, HeaderMap, HeaderName, HeaderValue, IF_RANGE,
    LAST_MODIFIED, LOCATION, RANGE,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::fs_util::{
    atomic_write_file, check_disk_space_available, ensure_path_within, ensure_unique_target_path,
    ensure_writable_save_dir, sanitize_relative_path,
};
use crate::mega_crypto::{MegaCryptoParams, MegaDecryptor};
use crate::models::{
    ChecksumAlgorithm, ExpectedChecksum, MAX_CONNECTIONS_LIMIT, MAX_TASK_BUFFER_BYTES, ProxyConfig,
    ProxyMode, TransferOutput,
};
use crate::ssrf::validate_url_and_dns;

pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub const HTTP_STALL_TIMEOUT: Duration = Duration::from_secs(180);
pub const MAX_REDIRECTS: usize = 10;
pub const DEFAULT_RETRY_BACKOFF_SECS: [u64; 3] = [2, 5, 10];
const DEFAULT_PART_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(250);

/// Refreshed short-lived download source returned by `SourceRefreshHook::refresh_full`.
#[derive(Debug, Clone)]
pub struct RefreshedSource {
    pub url: String,
    pub headers: Option<BTreeMap<String, String>>,
    pub cookies: Option<String>,
}

/// Refreshes an expired short-lived download URL on HTTP `401`/`403`/`410`.
#[async_trait]
pub trait SourceRefreshHook: Send + Sync {
    async fn refresh(&self) -> LoomiResult<String>;

    /// Plugins may classify a bounded JSON rejection and replace the redirect policy with the URL.
    /// A missing policy preserves the caller's original rules for legacy refresh hooks.
    async fn refresh_after_error(
        &self,
        _forbidden: Option<serde_json::Value>,
    ) -> LoomiResult<(RefreshedSource, Option<Vec<String>>)> {
        self.refresh_full().await.map(|source| (source, None))
    }

    /// Optional landing-page name to use only when the response does not supply a filename.
    fn fallback_filename(&self) -> Option<&str> {
        None
    }

    /// The first trusted checksum learned during refresh of this file, if any.
    /// The caller's original expectation always takes precedence.
    fn refreshed_checksum(&self) -> Option<&ExpectedChecksum> {
        None
    }

    /// Refreshes both the URL and optional request headers/cookies (default delegates to `refresh`).
    async fn refresh_full(&self) -> LoomiResult<RefreshedSource> {
        Ok(RefreshedSource {
            url: self.refresh().await?,
            headers: None,
            cookies: None,
        })
    }
}

#[derive(Debug, Clone)]
struct ActiveSource {
    redirect_header_allowlist: Vec<String>,
    url: String,
    headers: BTreeMap<String, String>,
    cookies: Option<String>,
}

impl ActiveSource {
    fn from_req(req: &HttpDownloadRequest) -> Self {
        Self {
            url: req.url.clone(),
            redirect_header_allowlist: req.redirect_header_allowlist.clone(),
            headers: req.headers.clone(),
            cookies: req.cookies.clone(),
        }
    }

    fn apply_refresh(&mut self, (refreshed, domains): (RefreshedSource, Option<Vec<String>>)) {
        if let Some(domains) = domains {
            self.redirect_header_allowlist = domains;
        }
        self.url = refreshed.url;
        if let Some(headers) = refreshed.headers {
            self.headers = headers;
            self.cookies = refreshed.cookies;
        } else if refreshed.cookies.is_some() {
            self.cookies = refreshed.cookies;
        }
    }
}

// Never attach an upstream body to a public error, task, or log. Only a small,
// complete JSON response can be used for a provider's refresh decision.
async fn forbidden_json(mut response: reqwest::Response) -> Option<serde_json::Value> {
    const MAX_ERROR_BODY: usize = 8 * 1024;
    if response.status().as_u16() != 403 {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_ERROR_BODY - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

async fn refresh_source(
    hook: &dyn SourceRefreshHook,
    response: Option<reqwest::Response>,
    cancel: &CancellationToken,
) -> LoomiResult<(RefreshedSource, Option<Vec<String>>)> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(LoomiError::new(ErrorCode::Interrupted,"refresh cancelled")),
        result = async {
            let forbidden = match response {
                Some(r) => tokio::time::timeout(Duration::from_secs(2),forbidden_json(r)).await.ok().flatten(),
                None => None
            };
            hook.refresh_after_error(forbidden).await
        } => result
    }
}

/// Optional progress sink called during HTTP transfers.
pub type HttpProgressFn = Arc<dyn Fn(u64, Option<u64>, u64, u32) + Send + Sync>;

/// Optional callback fired immediately once a transfer is confirmed non-resumable.
pub type HttpNoResumeFn = Arc<dyn Fn() + Send + Sync>;

/// Shared dynamic token-bucket speed limiter across all concurrent tasks (0 = unlimited).
#[derive(Debug)]
pub struct SpeedLimiter {
    bytes_per_sec: AtomicU64,
    state: Mutex<TokenBucketState>,
}

#[derive(Debug)]
struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
    last_rate: u64,
}

impl SpeedLimiter {
    pub fn new(bytes_per_sec: u64) -> Self {
        let initial_tokens = if bytes_per_sec == 0 {
            0.0
        } else {
            bytes_per_sec.min(1024 * 1024) as f64
        };
        Self {
            bytes_per_sec: AtomicU64::new(bytes_per_sec),
            state: Mutex::new(TokenBucketState {
                tokens: initial_tokens,
                last_refill: Instant::now(),
                last_rate: bytes_per_sec,
            }),
        }
    }

    pub fn set_limit(&self, bytes_per_sec: u64) {
        self.bytes_per_sec.store(bytes_per_sec, Ordering::Relaxed);
    }

    pub fn limit(&self) -> u64 {
        self.bytes_per_sec.load(Ordering::Relaxed)
    }

    pub async fn acquire(&self, bytes: u64, cancel: &CancellationToken) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut remaining = bytes as f64;
        loop {
            let rate = self.bytes_per_sec.load(Ordering::Relaxed);
            if rate == 0 {
                return true;
            }
            let wait_dur = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                let burst = (rate as f64).max(64.0 * 1024.0);
                if st.last_rate != rate {
                    st.last_rate = rate;
                    st.tokens = st.tokens.min(burst);
                    st.last_refill = now;
                } else {
                    let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
                    st.last_refill = now;
                    st.tokens = (st.tokens + elapsed * (rate as f64)).min(burst);
                }

                if st.tokens >= remaining {
                    st.tokens -= remaining;
                    return true;
                }
                let take = st.tokens.max(0.0);
                remaining -= take;
                st.tokens = 0.0;
                let needed_secs = (remaining / (rate as f64)).min(0.1);
                Duration::from_secs_f64(needed_secs.max(0.001))
            };
            tokio::select! {
                _ = cancel.cancelled() => return false,
                _ = tokio::time::sleep(wait_dur) => {}
            }
        }
    }
}

#[derive(Clone)]
pub struct HttpDownloadRequest {
    pub task_id: String,
    pub entry_id: String,
    pub generation: u64,
    pub url: String,
    pub save_dir: PathBuf,
    pub filename_override: Option<String>,
    /// Set only for user-submitted public HTTP sources, never provider or manual links.
    pub allow_url_path_filename: bool,
    pub headers: BTreeMap<String, String>,
    pub cookies: Option<String>,
    pub redirect_header_allowlist: Vec<String>,
    pub allowed_auth_domains: Vec<String>,
    pub expected_checksum: Option<ExpectedChecksum>,
    pub max_connections: u32,
    pub max_chunk_bytes: Option<u64>,
    pub mega_crypto: Option<MegaCryptoParams>,
    pub confirm_restart: bool,
    pub no_resume_hint: bool,
    pub allow_loopback: bool,
    pub proxy: ProxyConfig,
    pub source_refresh_hook: Option<Arc<dyn SourceRefreshHook>>,
    pub retry_backoff: Vec<Duration>,
}

impl Default for HttpDownloadRequest {
    fn default() -> Self {
        Self {
            task_id: String::new(),
            entry_id: "0".to_string(),
            generation: 1,
            url: String::new(),
            save_dir: PathBuf::new(),
            filename_override: None,
            allow_url_path_filename: false,
            headers: BTreeMap::new(),
            cookies: None,
            redirect_header_allowlist: Vec::new(),
            allowed_auth_domains: Vec::new(),
            expected_checksum: None,
            max_connections: 4,
            max_chunk_bytes: None,
            mega_crypto: None,
            confirm_restart: false,
            no_resume_hint: false,
            allow_loopback: false,
            proxy: ProxyConfig::default(),
            source_refresh_hook: None,
            retry_backoff: DEFAULT_RETRY_BACKOFF_SECS
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
        }
    }
}

pub struct HttpDownloadControl {
    pub cancel: CancellationToken,
    pub limiter: Arc<SpeedLimiter>,
    pub on_progress: Option<HttpProgressFn>,
}

#[derive(Debug, Clone)]
pub struct HttpDownloadOutcome {
    pub output: TransferOutput,
    pub no_resume: bool,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartMeta {
    url_hash: String,
    #[serde(default)]
    owner_hash: Option<String>,
    total_bytes: u64,
    chunk_size: u64,
    completed_chunks: Vec<bool>,
    filename: String,
    no_resume: bool,
    #[serde(default)]
    single_stream: bool,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
}

// Sanitized part names can collide. Bind checkpoints to the original identifiers
// without persisting provider IDs or temporary download URLs.
fn checkpoint_owner(req: &HttpDownloadRequest) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(&(req.task_id.len() as u64).to_le_bytes());
    hash.update(req.task_id.as_bytes());
    hash.update(req.entry_id.as_bytes());
    hash.finalize().to_hex().to_string()
}

fn is_quoted_strong_etag(value: &str) -> bool {
    value
        .trim()
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .is_some_and(|tag| {
            !tag.is_empty() && tag.bytes().all(|b| b == b'!' || (b'#'..=b'~').contains(&b))
        })
}

fn is_unquoted_hex_strong_etag(value: &str) -> bool {
    let trimmed = value.trim();
    (32..=64).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn strong_etag(value: &str) -> bool {
    let trimmed = value.trim();
    is_quoted_strong_etag(trimmed) || is_unquoted_hex_strong_etag(trimmed)
}

fn source_hash(url: &str) -> String {
    blake3::hash(url.as_bytes()).to_hex().to_string()
}

impl PartMeta {
    // Neither an unchanged URL (including a shared redirect target) nor a
    // Last-Modified timestamp identifies the bytes in a persisted checkpoint.
    fn matches_content(&self, owner: &str, total: Option<u64>, etag: Option<&str>) -> bool {
        self.owner_hash.as_deref() == Some(owner)
            && self.total_bytes > 0
            && total == Some(self.total_bytes)
            && etag.is_some_and(strong_etag)
            && self.etag.as_deref().map(str::trim) == etag.map(str::trim)
    }
}

pub struct HttpDownloader;

impl HttpDownloader {
    pub fn part_file_path(save_dir: &Path, task_id: &str, entry_id: &str) -> PathBuf {
        let safe_id = format!("{}-{}", sanitize_key(task_id), sanitize_key(entry_id));
        save_dir.join(format!(".{safe_id}.loomi-part"))
    }

    pub fn meta_file_path(part_path: &Path) -> PathBuf {
        let mut s = part_path.as_os_str().to_os_string();
        s.push(".meta");
        PathBuf::from(s)
    }

    /// Removes any leftover `.loomi-part` and `.loomi-part.meta` for a task/entry in `dir`.
    pub fn cleanup_part_files(save_dir: &Path, task_id: &str, entry_id: &str) {
        let part = Self::part_file_path(save_dir, task_id, entry_id);
        let meta = Self::meta_file_path(&part);
        let _ = std::fs::remove_file(&part);
        let _ = std::fs::remove_file(&meta);
    }

    /// Executes an HTTP/HTTPS download with manual redirect header isolation, Range resume,
    /// fake-HTML double check, optional Mega decryption/CBC-MAC, checksum check, and atomic rename.
    pub async fn download(
        req: HttpDownloadRequest,
        ctrl: HttpDownloadControl,
    ) -> LoomiResult<HttpDownloadOutcome> {
        Self::download_with_no_resume(req, ctrl, None).await
    }

    /// Executes an HTTP/HTTPS download and notifies `on_no_resume` immediately once the
    /// transfer is confirmed non-resumable (before partial bytes are written or on `32`).
    /// Kept separate from `HttpDownloadControl` to preserve struct-literal compatibility.
    pub async fn download_with_no_resume(
        req: HttpDownloadRequest,
        ctrl: HttpDownloadControl,
        on_no_resume: Option<HttpNoResumeFn>,
    ) -> LoomiResult<HttpDownloadOutcome> {
        Self::download_with_fallback(req, ctrl, on_no_resume, None).await
    }

    /// A manually verified link bypasses source refresh but keeps its page filename.
    pub(crate) async fn download_with_fallback(
        req: HttpDownloadRequest,
        ctrl: HttpDownloadControl,
        on_no_resume: Option<HttpNoResumeFn>,
        page_filename: Option<&str>,
    ) -> LoomiResult<HttpDownloadOutcome> {
        crate::init_crypto_provider();
        ensure_writable_save_dir(&req.save_dir)?;

        let client = build_http_client(&req.proxy)?;
        let part_path = Self::part_file_path(&req.save_dir, &req.task_id, &req.entry_id);
        let meta_path = Self::meta_file_path(&part_path);

        // If previously marked non-resumable and partial data exists, require explicit confirmRestart.
        if req.no_resume_hint && part_path.exists() && !req.confirm_restart {
            emit_no_resume(&on_no_resume);
            return Err(LoomiError::new(
                ErrorCode::RestartConfirmRequired,
                "previous non-resumable download requires confirmRestart=true",
            ));
        }

        let mut active_source = ActiveSource::from_req(&req);
        let mut refresh_attempts = 0usize;
        let mut probe_retry_attempts = 0usize;

        let resolved = loop {
            if ctrl.cancel.is_cancelled() {
                return Err(LoomiError::new(
                    ErrorCode::Interrupted,
                    "download cancelled",
                ));
            }
            let mut rejection = None;
            match probe_and_resolve(&client, &active_source, &req, &ctrl.cancel, &mut rejection)
                .await
            {
                Ok(info) => break info,
                Err(SendError { err, .. })
                    if source_rejected(&err)
                        && req.source_refresh_hook.is_some()
                        && refresh_attempts < req.retry_backoff.len() =>
                {
                    let wait = req.retry_backoff[refresh_attempts];
                    refresh_attempts += 1;
                    tokio::select! {
                        _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                        _ = tokio::time::sleep(wait) => {}
                    }
                    let refreshed = refresh_source(
                        req.source_refresh_hook.as_deref().unwrap(),
                        rejection,
                        &ctrl.cancel,
                    )
                    .await?;
                    active_source.apply_refresh(refreshed);
                }
                Err(SendError {
                    err,
                    connection_refused,
                }) if !source_rejected(&err)
                    && !connection_refused
                    && err.retryable
                    && probe_retry_attempts < req.retry_backoff.len() =>
                {
                    let wait = req.retry_backoff[probe_retry_attempts];
                    probe_retry_attempts += 1;
                    tokio::select! {
                        _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
                Err(SendError { err, .. }) => {
                    if let Some(resp) = rejection.take() {
                        let diag = extract_safe_403_diag(resp, &ctrl.cancel).await;
                        tracing::warn!(
                            task_id = %req.task_id,
                            generation = req.generation,
                            phase = "http_probe",
                            error_code = err.code.code_str(),
                            retryable = err.retryable,
                            oss_ec = diag.oss_ec.as_deref().unwrap_or(""),
                            xml_code = diag.xml_code.as_deref().unwrap_or(""),
                            oss_add_hdrs = diag.oss_add_hdrs.as_deref().unwrap_or(""),
                            oss_sig_ver = diag.oss_sig_ver.as_deref().unwrap_or(""),
                            has_encoded_quote = diag.has_encoded_quote,
                            "HTTP probe failed"
                        );
                    } else {
                        tracing::warn!(
                            task_id = %req.task_id,
                            generation = req.generation,
                            phase = "http_probe",
                            error_code = err.code.code_str(),
                            retryable = err.retryable,
                            "HTTP probe failed"
                        );
                    }
                    return Err(err);
                }
            }
        };

        let (target_rel, is_explicit_html) =
            determine_target(&req, resolved.content_disposition.as_deref(), page_filename)?;
        let candidate_target = req.save_dir.join(&target_rel);
        ensure_path_within(&req.save_dir, &candidate_target)?;

        if !is_explicit_html && is_html_content_type(resolved.content_type.as_deref()) {
            return Err(LoomiError::new(
                ErrorCode::FakeHtmlPage,
                "upstream returned HTML page instead of file payload",
            ));
        }

        if let Some(total) = resolved.total_bytes {
            check_disk_space_available(&req.save_dir, total)?;
        } else {
            check_disk_space_available(&req.save_dir, 0)?;
        }

        let mega_decryptor = match &req.mega_crypto {
            Some(p) => Some(Arc::new(MegaDecryptor::new(p)?)),
            None => None,
        };

        let url_hash = resolved.url_hash;
        let no_resume;
        let final_size: u64;
        let mut expected_final_len = resolved.total_bytes;

        // Zero-byte non-HTML payload completes immediately without Range chunks.
        if resolved.total_bytes == Some(0) {
            atomic_write_file(&part_path, &[])?;
            no_resume = false;
            final_size = 0;
        } else if resolved.supports_range
            && let Some(total) = resolved.total_bytes
            && req.max_connections > 1
            // Even the first two requests can observe different versions at the same URL.
            && let Some(etag) = resolved.etag.as_deref().filter(|v| strong_etag(v))
        {
            let outcome = download_multiconn(
                &client,
                active_source,
                total,
                etag,
                resolved.last_modified.as_deref(),
                &req,
                &ctrl,
                &on_no_resume,
                &part_path,
                &meta_path,
                &url_hash,
                &target_rel.to_string_lossy(),
                is_explicit_html,
                mega_decryptor.clone(),
                refresh_attempts,
            )
            .await?;
            if outcome.fell_back_single {
                no_resume = true;
                final_size = outcome.written_bytes;
                expected_final_len = if outcome.fell_back_encoded {
                    None
                } else {
                    outcome.effective_total
                };
            } else {
                no_resume = false;
                final_size = total;
            }
        } else {
            // Unverified bytes must come from one complete response, including on retry.
            let can_mark_no_resume = !resolved.supports_range;
            if can_mark_no_resume
                && part_path.exists()
                && !req.confirm_restart
                && part_path.metadata().map(|m| m.len()).unwrap_or(0) > 0
            {
                emit_no_resume(&on_no_resume);
                return Err(LoomiError::new(
                    ErrorCode::RestartConfirmRequired,
                    "server does not support Range resume; pass confirmRestart=true to restart",
                ));
            }
            let outcome = download_single_stream(
                &client,
                active_source,
                &req,
                &ctrl,
                &on_no_resume,
                &part_path,
                &meta_path,
                &url_hash,
                &target_rel.to_string_lossy(),
                resolved.total_bytes,
                resolved.supports_range,
                resolved.etag.as_deref(),
                is_explicit_html,
                mega_decryptor.clone(),
                refresh_attempts,
                req.confirm_restart && can_mark_no_resume,
            )
            .await?;
            no_resume = can_mark_no_resume || outcome.fell_back_encoded;
            final_size = outcome.written_bytes;
            expected_final_len = if outcome.fell_back_encoded {
                None
            } else {
                outcome.effective_total
            };
        }

        // Verify expected length if server provided one; remove corrupt partial artifacts on 36.
        if let Some(expected_len) = expected_final_len
            && final_size != expected_len
        {
            let _ = std::fs::remove_file(&part_path);
            let _ = std::fs::remove_file(&meta_path);
            tracing::error!(
                task_id = %req.task_id,
                generation = req.generation,
                phase = "http_verify_length",
                error_code = ErrorCode::IntegrityCheckFailed.code_str(),
                retryable = false,
                expected_len,
                final_size,
                "HTTP length mismatch; cleared partial artifacts"
            );
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("length mismatch: expected {expected_len}, got {final_size}"),
            ));
        }

        // Verify Mega CBC-MAC if applicable.
        if let Some(ref dec) = mega_decryptor
            && let Err(err) = dec.verify_cbc_mac_file(&part_path)
        {
            let _ = std::fs::remove_file(&part_path);
            let _ = std::fs::remove_file(&meta_path);
            tracing::error!(
                task_id = %req.task_id,
                generation = req.generation,
                phase = "http_verify_mega_mac",
                error_code = err.code.code_str(),
                retryable = err.retryable,
                "Mega CBC-MAC mismatch; cleared partial artifacts"
            );
            return Err(err);
        }

        // Probe, Range workers and single-stream retries share one hook for this file.
        let expected = req
            .expected_checksum
            .as_ref()
            .or_else(|| req.source_refresh_hook.as_deref()?.refreshed_checksum());
        let checksum_hex = match expected {
            Some(expected) => {
                let actual = compute_file_checksum(&part_path, expected.algorithm)?;
                if !actual.eq_ignore_ascii_case(expected.hex.trim()) {
                    let _ = std::fs::remove_file(&part_path);
                    let _ = std::fs::remove_file(&meta_path);
                    tracing::error!(
                        task_id = %req.task_id,
                        generation = req.generation,
                        phase = "http_verify_checksum",
                        error_code = ErrorCode::IntegrityCheckFailed.code_str(),
                        retryable = false,
                        "checksum mismatch; cleared partial artifacts"
                    );
                    return Err(LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        format!("checksum mismatch for {:?}", expected.algorithm),
                    ));
                }
                Some(actual)
            }
            None => None,
        };

        // Ensure final parent dirs exist and never overwrite an existing file.
        if let Some(parent) = candidate_target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        ensure_path_within(&req.save_dir, &candidate_target)?;
        let final_path = ensure_unique_target_path(&candidate_target);
        std::fs::rename(&part_path, &final_path)?;
        let _ = std::fs::remove_file(&meta_path);

        let rel_out = final_path
            .strip_prefix(&req.save_dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| target_rel.to_string_lossy().replace('\\', "/"));

        Ok(HttpDownloadOutcome {
            output: TransferOutput {
                entry_id: req.entry_id,
                rel_path: rel_out,
                abs_path: final_path.to_string_lossy().to_string(),
                size_bytes: final_size,
                checksum_hex,
            },
            no_resume,
            total_bytes: final_size,
        })
    }
}

struct MultiConnResult {
    fell_back_single: bool,
    fell_back_encoded: bool,
    written_bytes: u64,
    effective_total: Option<u64>,
}

struct SingleStreamOutcome {
    written_bytes: u64,
    effective_total: Option<u64>,
    fell_back_encoded: bool,
}

#[allow(clippy::too_many_arguments)]
async fn download_multiconn(
    client: &reqwest::Client,
    initial_source: ActiveSource,
    total_bytes: u64,
    etag: &str,
    last_modified: Option<&str>,
    req: &HttpDownloadRequest,
    ctrl: &HttpDownloadControl,
    on_no_resume: &Option<HttpNoResumeFn>,
    part_path: &Path,
    meta_path: &Path,
    url_hash: &str,
    filename: &str,
    is_explicit_html: bool,
    mega: Option<Arc<MegaDecryptor>>,
    initial_refresh_attempts: usize,
) -> LoomiResult<MultiConnResult> {
    let max_conns = (req.max_connections.clamp(1, MAX_CONNECTIONS_LIMIT)) as usize;
    let chunk_size = req
        .max_chunk_bytes
        .unwrap_or(DEFAULT_PART_CHUNK_BYTES)
        .max(64 * 1024);
    let chunk_count = total_bytes.div_ceil(chunk_size) as usize;

    let owner = checkpoint_owner(req);
    let part_valid_for_resume = part_path
        .metadata()
        .map(|m| m.is_file() && m.len() == total_bytes)
        .unwrap_or(false);

    let mut meta = part_valid_for_resume
        .then(|| load_part_meta(meta_path))
        .flatten()
        .filter(|m| {
            m.matches_content(&owner, Some(total_bytes), Some(etag))
                && !m.single_stream
                && !m.no_resume
                && m.chunk_size == chunk_size
                && m.completed_chunks.len() == chunk_count
        })
        .unwrap_or_else(|| PartMeta {
            url_hash: url_hash.to_string(),
            owner_hash: Some(owner),
            total_bytes,
            chunk_size,
            completed_chunks: vec![false; chunk_count],
            filename: filename.to_string(),
            no_resume: false,
            single_stream: false,
            etag: Some(etag.to_owned()),
            last_modified: last_modified.map(ToString::to_string),
        });
    meta.url_hash = url_hash.to_string();
    if meta_path.exists() {
        // Invalidate an old bitmap before any worker can overwrite the old bytes.
        atomic_write_file(meta_path, &serde_json::to_vec(&meta)?)?;
    }

    // Ensure `.loomi-part` exists with full reserved length.
    {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(part_path)?;
        file.set_len(total_bytes)?;
    }

    let already_done: u64 = meta
        .completed_chunks
        .iter()
        .enumerate()
        .filter(|(_, done)| **done)
        .map(|(idx, _)| chunk_len(idx, total_bytes, chunk_size))
        .sum();

    let downloaded = Arc::new(AtomicU64::new(already_done));
    let meta_lock = Arc::new(Mutex::new(meta.clone()));
    // Workers must see the source and its refresh generation together.
    let active_source = Arc::new(tokio::sync::RwLock::new((initial_source, 0u64)));
    let refresh_count = Arc::new(std::sync::atomic::AtomicUsize::new(
        initial_refresh_attempts,
    ));
    let refresh_lock = Arc::new(Mutex::new(()));
    let sem = Arc::new(Semaphore::new(max_conns));
    let active_conns = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let start_time = Instant::now();
    let initial_done = already_done;
    let last_emit = Arc::new(Mutex::new(Instant::now() - PROGRESS_EMIT_INTERVAL));
    let server_ignored_range = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_cancel = ctrl.cancel.child_token();
    let read_buf_cap = (MAX_TASK_BUFFER_BYTES / max_conns).clamp(16 * 1024, 64 * 1024);
    let expected_etag = etag.trim().to_string();
    // RFC 9110 §13.1.5 forbids unquoted If-Range values; unquoted hex hashes
    // are validated strictly on every 206 response ETag instead.
    let if_range_val = if is_quoted_strong_etag(&expected_etag) {
        Some(
            HeaderValue::from_str(&expected_etag)
                .map_err(|_| LoomiError::new(ErrorCode::UpstreamHttpError, "invalid ETag"))?,
        )
    } else {
        None
    };

    let mut handles = Vec::new();
    for idx in 0..chunk_count {
        if meta.completed_chunks[idx] {
            continue;
        }
        let start = (idx as u64) * chunk_size;
        let len = chunk_len(idx, total_bytes, chunk_size);
        let end = start + len - 1;

        let client = client.clone();
        let req = req.clone();
        let cancel = worker_cancel.clone();
        let limiter = ctrl.limiter.clone();
        let on_progress = ctrl.on_progress.clone();
        let on_no_resume = on_no_resume.clone();
        let part_path = part_path.to_path_buf();
        let meta_path = meta_path.to_path_buf();
        let downloaded = downloaded.clone();
        let meta_lock = meta_lock.clone();
        let active_source = active_source.clone();
        let refresh_count = refresh_count.clone();
        let refresh_lock = refresh_lock.clone();
        let sem = sem.clone();
        let active_conns = active_conns.clone();
        let last_emit = last_emit.clone();
        let mega = mega.clone();
        let server_ignored_range = server_ignored_range.clone();
        let expected_etag = expected_etag.clone();
        let if_range_val = if_range_val.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| LoomiError::new(ErrorCode::Interrupted, "semaphore closed"))?;
            if cancel.is_cancelled() {
                return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled"));
            }
            active_conns.fetch_add(1, Ordering::Relaxed);
            let _guard = ConnCountGuard(active_conns.clone());

            let mut attempt = 0usize;
            loop {
                let (src_now, observed_epoch) = active_source.read().await.clone();
                let mut rejection = None;
                let res = fetch_range_chunk(
                    &mut rejection,
                    &client,
                    &src_now,
                    start,
                    end,
                    &expected_etag,
                    if_range_val.as_ref(),
                    &req,
                    &cancel,
                    &limiter,
                    &part_path,
                    is_explicit_html,
                    mega.as_deref(),
                    read_buf_cap,
                    &downloaded,
                    total_bytes,
                    &on_progress,
                    &last_emit,
                    start_time,
                    initial_done,
                    &active_conns,
                )
                .await;

                match res {
                    Ok(response_hash) => {
                        let mut m = meta_lock.lock().await;
                        if observed_epoch == active_source.read().await.1 {
                            m.url_hash = response_hash;
                        }
                        m.completed_chunks[idx] = true;
                        let json = serde_json::to_vec(&*m)?;
                        atomic_write_file(&meta_path, &json)?;
                        return Ok(());
                    }
                    Err(ChunkErr::IgnoredRange) => {
                        server_ignored_range.store(true, Ordering::Relaxed);
                        emit_no_resume(&on_no_resume);
                        cancel.cancel();
                        return Ok(());
                    }
                    Err(ChunkErr::Fatal(err)) => {
                        if source_rejected(&err) && let Some(ref hook) = req.source_refresh_hook {
                            let _rg = refresh_lock.lock().await;
                            // Coalesce concurrent refreshes: reuse URL if another worker refreshed it.
                            if active_source.read().await.1 != observed_epoch {
                                continue;
                            }
                            let cur = refresh_count.load(Ordering::Relaxed);
                            if cur < req.retry_backoff.len() {
                                let wait = req.retry_backoff[cur];
                                refresh_count.store(cur + 1, Ordering::Relaxed);
                                tokio::select! {
                                    _ = cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                                    _ = tokio::time::sleep(wait) => {}
                                }
                                let refreshed = match refresh_source(hook.as_ref(),rejection,&cancel).await {
                                    Ok(r) => r,
                                    Err(refresh_err) => {
                                        cancel.cancel();
                                        return Err(refresh_err);
                                    }
                                };
                                let mut current = active_source.write().await;
                                current.0.apply_refresh(refreshed);
                                current.1 += 1;
                                continue;
                            }
                        }
                        if err.retryable && attempt < req.retry_backoff.len() {
                            let wait = req.retry_backoff[attempt];
                            attempt += 1;
                            tokio::select! {
                                _ = cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                                _ = tokio::time::sleep(wait) => {}
                            }
                            continue;
                        }
                        tracing::warn!(
                            task_id = %req.task_id,
                            generation = req.generation,
                            phase = "http_range_chunk",
                            error_code = err.code.code_str(),
                            retryable = err.retryable,
                            chunk_index = idx,
                            "HTTP range chunk failed"
                        );
                        cancel.cancel();
                        return Err(err);
                    }
                }
            }
        }));
    }

    let mut first_err = None;
    for handle in handles {
        match handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err
                    .as_ref()
                    .is_none_or(|first: &LoomiError| first.code == ErrorCode::Interrupted)
                {
                    worker_cancel.cancel();
                    first_err = Some(err);
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    worker_cancel.cancel();
                    first_err = Some(LoomiError::new(
                        ErrorCode::Interrupted,
                        "download worker panicked",
                    ));
                }
            }
        }
        if server_ignored_range.load(Ordering::Relaxed) {
            worker_cancel.cancel();
        }
    }

    if server_ignored_range.load(Ordering::Relaxed) {
        if ctrl.cancel.is_cancelled() {
            return Err(LoomiError::new(
                ErrorCode::Interrupted,
                "download cancelled",
            ));
        }
        // Server ignored Range or returned non-identity encoding mid-flight -> restart single stream from 0.
        let src_now = active_source.read().await.0.clone();
        let outcome = download_single_stream(
            client,
            src_now,
            req,
            ctrl,
            on_no_resume,
            part_path,
            meta_path,
            url_hash,
            filename,
            Some(total_bytes),
            false,
            Some(etag),
            is_explicit_html,
            mega,
            refresh_count.load(Ordering::Relaxed),
            true,
        )
        .await?;
        return Ok(MultiConnResult {
            fell_back_single: true,
            fell_back_encoded: outcome.fell_back_encoded,
            written_bytes: outcome.written_bytes,
            effective_total: outcome.effective_total,
        });
    }
    if let Some(err) = first_err {
        if err.code == ErrorCode::FakeHtmlPage {
            remove_part_and_meta(part_path, meta_path);
        }
        return Err(err);
    }

    Ok(MultiConnResult {
        fell_back_single: false,
        fell_back_encoded: false,
        written_bytes: total_bytes,
        effective_total: Some(total_bytes),
    })
}

enum ChunkErr {
    IgnoredRange,
    Fatal(LoomiError),
}

#[allow(clippy::too_many_arguments)]
async fn fetch_range_chunk(
    rejection: &mut Option<reqwest::Response>,
    client: &reqwest::Client,
    src: &ActiveSource,
    start: u64,
    end: u64,
    expected_etag: &str,
    if_range_val: Option<&HeaderValue>,
    req: &HttpDownloadRequest,
    cancel: &CancellationToken,
    limiter: &Arc<SpeedLimiter>,
    part_path: &Path,
    is_explicit_html: bool,
    mega: Option<&MegaDecryptor>,
    read_buf_cap: usize,
    downloaded: &Arc<AtomicU64>,
    total_bytes: u64,
    on_progress: &Option<HttpProgressFn>,
    last_emit: &Arc<Mutex<Instant>>,
    start_time: Instant,
    initial_done: u64,
    active_conns: &Arc<std::sync::atomic::AtomicU32>,
) -> Result<String, ChunkErr> {
    let mut headers = build_initial_headers(&src.headers, src.cookies.as_deref());
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    headers.insert(
        RANGE,
        HeaderValue::from_str(&format!("bytes={start}-{end}")).map_err(|_| {
            ChunkErr::Fatal(LoomiError::new(ErrorCode::InvalidArgument, "bad range"))
        })?,
    );
    if let Some(val) = if_range_val {
        headers.insert(IF_RANGE, val.clone());
    }

    let (resp, _, _) = send_with_manual_redirects_inner(
        client,
        reqwest::Method::GET,
        &src.url,
        headers,
        req,
        cancel,
        &src.redirect_header_allowlist,
    )
    .await
    .map_err(|send_err| ChunkErr::Fatal(send_err.err))?;

    let status = resp.status();
    if status.as_u16() == 200 {
        return Err(ChunkErr::IgnoredRange);
    }
    if status.as_u16() != 206 {
        if status.as_u16() == 403 {
            *rejection = Some(resp);
        }
        return Err(ChunkErr::Fatal(map_http_status_error(
            status.as_u16(),
            "range request failed",
        )));
    }
    let response_hash = source_hash(resp.url().as_str());
    if resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        != Some(expected_etag)
    {
        return Err(ChunkErr::IgnoredRange);
    }
    if is_non_identity_encoding(resp.headers()) {
        return Err(ChunkErr::IgnoredRange);
    }

    if let Some(cr) = resp
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        if !validate_content_range_bounds(cr, start, end, Some(total_bytes)) {
            return Err(ChunkErr::Fatal(
                LoomiError::new(
                    ErrorCode::NetworkErrorOrTimeout,
                    format!("server returned mismatched Content-Range: {cr}"),
                )
                .with_retryable(false),
            ));
        }
    } else {
        return Err(ChunkErr::Fatal(LoomiError::new(
            ErrorCode::NetworkErrorOrTimeout,
            "206 response missing Content-Range header",
        )));
    }

    let expected_len = end - start + 1;
    // A proxy or client decoder can strip `Content-Encoding` while retaining
    // the compressed Content-Length.  Such a response cannot satisfy the
    // requested identity byte range safely, so restart through the bounded
    // single-stream path instead of writing decoded bytes into a range slot.
    if resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|length| length != expected_len)
    {
        return Err(ChunkErr::IgnoredRange);
    }
    if resp.headers().get(CONTENT_LENGTH).is_none() {
        return Err(ChunkErr::IgnoredRange);
    }
    if !is_explicit_html
        && is_html_content_type(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        )
    {
        return Err(ChunkErr::Fatal(LoomiError::new(
            ErrorCode::FakeHtmlPage,
            "range response returned HTML",
        )));
    }

    let mut file = OpenOptions::new()
        .write(true)
        .open(part_path)
        .map_err(|e| ChunkErr::Fatal(e.into()))?;
    file.seek(SeekFrom::Start(start))
        .map_err(|e| ChunkErr::Fatal(e.into()))?;

    let mut stream = resp.bytes_stream();
    let mut chunk_written = 0u64;
    let mut head_sample = Vec::with_capacity(64);
    let mut pending_offset = start;
    let step_cap = read_buf_cap.max(16 * 1024);
    let mut work_buf = Vec::with_capacity(step_cap);

    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => return Err(ChunkErr::Fatal(LoomiError::new(ErrorCode::Interrupted, "cancelled"))),
            res = tokio::time::timeout(HTTP_STALL_TIMEOUT, stream.next()) => {
                match res {
                    Ok(item) => item,
                    Err(_) => return Err(ChunkErr::Fatal(LoomiError::new(ErrorCode::NetworkErrorOrTimeout, "stream stall timeout"))),
                }
            }
        };
        let Some(chunk_res) = next else {
            break;
        };
        let bytes = chunk_res.map_err(|e| {
            ChunkErr::Fatal(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("stream read error: {}", e.without_url()),
            ))
        })?;
        if bytes.is_empty() {
            continue;
        }
        // Process incoming network buffers in strictly bounded slices <= MAX_TASK_BUFFER_BYTES / max_conns.
        for slice in bytes.chunks(step_cap) {
            if !limiter.acquire(slice.len() as u64, cancel).await {
                return Err(ChunkErr::Fatal(LoomiError::new(
                    ErrorCode::Interrupted,
                    "cancelled",
                )));
            }
            work_buf.clear();
            work_buf.extend_from_slice(slice);
            if let Some(dec) = mega {
                dec.decrypt_chunk(pending_offset, &mut work_buf);
            }
            if start == 0 && !is_explicit_html && head_sample.len() < 64 {
                let take = (64 - head_sample.len()).min(work_buf.len());
                head_sample.extend_from_slice(&work_buf[..take]);
                if head_sample.len() >= 32 && looks_like_html_bytes(&head_sample) {
                    return Err(ChunkErr::Fatal(LoomiError::new(
                        ErrorCode::FakeHtmlPage,
                        "first 32 bytes look like an HTML login or error page",
                    )));
                }
            }

            let write_len =
                (work_buf.len() as u64).min(expected_len.saturating_sub(chunk_written)) as usize;
            file.write_all(&work_buf[..write_len])
                .map_err(|e| ChunkErr::Fatal(e.into()))?;
            chunk_written += write_len as u64;
            pending_offset += write_len as u64;

            let now_done =
                downloaded.fetch_add(write_len as u64, Ordering::Relaxed) + write_len as u64;
            maybe_emit_progress(
                on_progress,
                last_emit,
                now_done,
                Some(total_bytes),
                start_time,
                initial_done,
                active_conns.load(Ordering::Relaxed),
            )
            .await;

            if chunk_written >= expected_len {
                break;
            }
        }
        if chunk_written >= expected_len {
            break;
        }
    }

    if start == 0 && !is_explicit_html && looks_like_html_bytes(&head_sample) {
        return Err(ChunkErr::Fatal(LoomiError::new(
            ErrorCode::FakeHtmlPage,
            "first bytes look like an HTML page",
        )));
    }
    if chunk_written != expected_len {
        return Err(ChunkErr::Fatal(LoomiError::new(
            ErrorCode::NetworkErrorOrTimeout,
            format!("incomplete range chunk: expected {expected_len}, got {chunk_written}"),
        )));
    }
    file.sync_data().map_err(|e| ChunkErr::Fatal(e.into()))?;
    Ok(response_hash)
}

#[allow(clippy::too_many_arguments)]
async fn download_single_stream(
    client: &reqwest::Client,
    initial_source: ActiveSource,
    req: &HttpDownloadRequest,
    ctrl: &HttpDownloadControl,
    on_no_resume: &Option<HttpNoResumeFn>,
    part_path: &Path,
    meta_path: &Path,
    url_hash: &str,
    filename: &str,
    expected_total: Option<u64>,
    supports_range: bool,
    etag: Option<&str>,
    is_explicit_html: bool,
    mega: Option<Arc<MegaDecryptor>>,
    initial_refresh_attempts: usize,
    initial_force_restart: bool,
) -> LoomiResult<SingleStreamOutcome> {
    let owner = checkpoint_owner(req);
    let mut active_source = initial_source;
    let mut refresh_attempts = initial_refresh_attempts;
    let mut retry_attempt = 0usize;
    let mut force_restart = initial_force_restart;
    let step_cap = MAX_TASK_BUFFER_BYTES.min(64 * 1024);
    let mut work_buf = Vec::with_capacity(step_cap);
    let start_time = Instant::now();
    let last_emit = Arc::new(Mutex::new(Instant::now() - PROGRESS_EMIT_INTERVAL));

    loop {
        let stored_meta = if !force_restart && supports_range {
            load_part_meta(meta_path).filter(|m| {
                m.single_stream
                    && !m.no_resume
                    && (m.matches_content(&owner, expected_total, etag)
                        // A server can answer an old same-URL If-Range with
                        // a full 200. This permits the request, never a splice.
                        || (m.url_hash == url_hash
                            && m.owner_hash.as_deref().is_none_or(|stored| stored == owner)
                            && Some(m.total_bytes) == expected_total
                            && m.etag.as_deref().is_some_and(strong_etag)
                            && etag.is_some_and(strong_etag)))
            })
        } else {
            None
        };
        let existing_len = if stored_meta.is_some() {
            part_path
                .metadata()
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .unwrap_or(0)
        } else {
            0
        };
        let verified = stored_meta
            .as_ref()
            .is_some_and(|m| m.matches_content(&owner, expected_total, etag));
        if let Some(total) = expected_total
            && let Some(ref m) = stored_meta
            && existing_len == total
            && m.completed_chunks.first().copied().unwrap_or(false)
            && verified
        {
            return Ok(SingleStreamOutcome {
                written_bytes: existing_len,
                effective_total: Some(total),
                fell_back_encoded: false,
            });
        }
        let resume_from = if expected_total.is_some_and(|total| existing_len < total) {
            existing_len
        } else {
            0
        };

        let mut headers =
            build_initial_headers(&active_source.headers, active_source.cookies.as_deref());
        if resume_from > 0 {
            if let Ok(hv) = HeaderValue::from_str(&format!("bytes={resume_from}-")) {
                headers.insert(RANGE, hv);
            }
            if let Some(val) = stored_meta.as_ref().and_then(|m| m.etag.as_deref())
                && is_quoted_strong_etag(val)
                && let Ok(hv) = HeaderValue::from_str(val.trim())
            {
                headers.insert(IF_RANGE, hv);
            }
        }

        let mut resp = match send_with_manual_redirects_inner(
            client,
            reqwest::Method::GET,
            &active_source.url,
            headers,
            req,
            &ctrl.cancel,
            &active_source.redirect_header_allowlist,
        )
        .await
        {
            Ok((r, _, _)) if r.status().is_success() => r,
            Ok((r, _, _)) => {
                let code = r.status().as_u16();
                let err = map_http_status_error(code, "download request failed");
                if source_rejected(&err)
                    && let Some(ref hook) = req.source_refresh_hook
                    && refresh_attempts < req.retry_backoff.len()
                {
                    let wait = req.retry_backoff[refresh_attempts];
                    refresh_attempts += 1;
                    tokio::select! {
                        _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                        _ = tokio::time::sleep(wait) => {}
                    }
                    let refreshed = refresh_source(hook.as_ref(), Some(r), &ctrl.cancel).await?;
                    active_source.apply_refresh(refreshed);
                    // A new source may only append to an identified, validated range.
                    force_restart |= expected_total.is_none() || !etag.is_some_and(strong_etag);
                    continue;
                }
                if err.retryable && retry_attempt < req.retry_backoff.len() {
                    let wait = req.retry_backoff[retry_attempt];
                    retry_attempt += 1;
                    tokio::select! {
                        _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                        _ = tokio::time::sleep(wait) => {}
                    }
                    continue;
                }
                tracing::warn!(
                    task_id = %req.task_id,
                    generation = req.generation,
                    phase = "http_single_stream",
                    error_code = err.code.code_str(),
                    retryable = err.retryable,
                    "single-stream HTTP request failed"
                );
                return Err(err);
            }
            Err(SendError { err, .. }) => {
                if err.retryable && retry_attempt < req.retry_backoff.len() {
                    let wait = req.retry_backoff[retry_attempt];
                    retry_attempt += 1;
                    tokio::select! {
                        _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                        _ = tokio::time::sleep(wait) => {}
                    }
                    continue;
                }
                return Err(err);
            }
        };

        if !is_explicit_html
            && is_html_content_type(
                resp.headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
            )
        {
            remove_part_and_meta(part_path, meta_path);
            return Err(LoomiError::new(
                ErrorCode::FakeHtmlPage,
                "upstream returned HTML page instead of file payload",
            ));
        }

        let mut is_encoded = is_non_identity_encoding(resp.headers());
        let mut fell_back_encoded = false;
        if is_encoded && resume_from == 0 && resp.status().as_u16() == 200 {
            // The range client must keep wire bytes intact, while a single-stream
            // 200 response can safely be retried through reqwest's decoder.
            let decoding_client = build_decoding_http_client(&req.proxy)?;
            let (decoded_resp, _, _) = send_with_manual_redirects_inner(
                &decoding_client,
                reqwest::Method::GET,
                &active_source.url,
                build_initial_headers(&active_source.headers, active_source.cookies.as_deref()),
                req,
                &ctrl.cancel,
                &active_source.redirect_header_allowlist,
            )
            .await
            .map_err(|send_err| send_err.err)?;
            if !decoded_resp.status().is_success() {
                return Err(map_http_status_error(
                    decoded_resp.status().as_u16(),
                    "decoded single-stream retry failed",
                ));
            }
            resp = decoded_resp;
            is_encoded = is_non_identity_encoding(resp.headers());
            fell_back_encoded = true;
        }
        let resp_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let resp_last_mod = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let resp_content_len = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        if is_encoded && resume_from > 0 {
            // Non-identity encoding cannot be safely spliced onto a partial byte offset.
            let _ = std::fs::remove_file(part_path);
            let _ = std::fs::remove_file(meta_path);
            force_restart = true;
            continue;
        }

        let response_hash = source_hash(resp.url().as_str());
        let changed_source =
            response_hash != url_hash || refresh_attempts != initial_refresh_attempts;
        let resp_status = resp.status().as_u16();
        let actual_offset = if resume_from > 0 && resp_status == 206 {
            let valid_range = resp
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|cr| validate_content_range_start(cr, resume_from));
            let same_length = expected_total.is_none_or(|total| {
                resp.headers()
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total)
                    == Some(total)
            });
            if !verified || resp_etag.as_deref() != etag || !valid_range || !same_length {
                // Server ignored If-Range or returned a mismatched/missing Content-Range; restart cleanly from 0.
                remove_part_and_meta(part_path, meta_path);
                force_restart = true;
                continue;
            }
            resume_from
        } else {
            0
        };

        let effective_total = if fell_back_encoded || is_encoded {
            None
        } else if actual_offset == 0 && resp_status == 200 {
            resp_content_len.or(if changed_source { None } else { expected_total })
        } else if resp_status == 206 {
            resp.headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total)
                .or(expected_total)
        } else {
            expected_total
        };

        // The probe can predate a refresh or redirect. Bind partial bytes only
        // to the URL and validators of the response that actually supplied them.
        let mut active_meta = PartMeta {
            url_hash: response_hash,
            owner_hash: Some(owner.clone()),
            total_bytes: effective_total.unwrap_or(0),
            chunk_size: 0,
            completed_chunks: vec![false],
            filename: filename.to_string(),
            no_resume: !supports_range || is_encoded || fell_back_encoded,
            single_stream: true,
            etag: resp_etag,
            last_modified: resp_last_mod,
        };
        if active_meta.no_resume {
            emit_no_resume(on_no_resume);
        }
        let mut file = if actual_offset > 0 {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(part_path)?;
            f.seek(SeekFrom::Start(actual_offset))?;
            f
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(part_path)?
        };
        atomic_write_file(meta_path, &serde_json::to_vec(&active_meta)?)?;
        force_restart = false;

        let mut stream = resp.bytes_stream();
        let mut written = actual_offset;
        let initial_done = actual_offset;
        let mut head_sample = Vec::with_capacity(64);
        let mut stream_err = None;

        loop {
            let next = tokio::select! {
                _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                res = tokio::time::timeout(HTTP_STALL_TIMEOUT, stream.next()) => {
                    match res {
                        Ok(item) => item,
                        Err(_) => {
                            stream_err = Some(LoomiError::new(ErrorCode::NetworkErrorOrTimeout, "stream stall timeout"));
                            break;
                        }
                    }
                }
            };
            let Some(chunk_res) = next else {
                break;
            };
            let bytes = match chunk_res {
                Ok(b) => b,
                Err(e) => {
                    stream_err = Some(LoomiError::new(
                        ErrorCode::NetworkErrorOrTimeout,
                        format!("stream error: {}", e.without_url()),
                    ));
                    break;
                }
            };
            if bytes.is_empty() {
                continue;
            }
            for slice in bytes.chunks(step_cap) {
                if !ctrl.limiter.acquire(slice.len() as u64, &ctrl.cancel).await {
                    return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled"));
                }
                work_buf.clear();
                work_buf.extend_from_slice(slice);
                if let Some(ref dec) = mega {
                    dec.decrypt_chunk(written, &mut work_buf);
                }
                if actual_offset == 0 && head_sample.len() < 64 && !is_explicit_html {
                    let take = (64 - head_sample.len()).min(work_buf.len());
                    head_sample.extend_from_slice(&work_buf[..take]);
                    if head_sample.len() >= 32 && looks_like_html_bytes(&head_sample) {
                        drop(file);
                        remove_part_and_meta(part_path, meta_path);
                        return Err(LoomiError::new(
                            ErrorCode::FakeHtmlPage,
                            "first 32 bytes look like an HTML login or error page",
                        ));
                    }
                }
                file.write_all(&work_buf)?;
                written += work_buf.len() as u64;
                maybe_emit_progress(
                    &ctrl.on_progress,
                    &last_emit,
                    written,
                    effective_total,
                    start_time,
                    initial_done,
                    1,
                )
                .await;
            }
        }

        file.sync_data()?;
        if stream_err.is_none()
            && let Some(total) = effective_total
            && written < total
        {
            stream_err = Some(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("early EOF: expected {total}, got {written}"),
            ));
        }
        if let Some(err) = stream_err {
            if err.retryable && retry_attempt < req.retry_backoff.len() {
                let wait = req.retry_backoff[retry_attempt];
                retry_attempt += 1;
                tokio::select! {
                    _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
            return Err(err);
        }

        if actual_offset == 0 && !is_explicit_html && looks_like_html_bytes(&head_sample) {
            drop(file);
            remove_part_and_meta(part_path, meta_path);
            return Err(LoomiError::new(
                ErrorCode::FakeHtmlPage,
                "response payload looks like an HTML page",
            ));
        }
        active_meta.total_bytes = written;
        active_meta.completed_chunks = vec![true];
        atomic_write_file(meta_path, &serde_json::to_vec(&active_meta)?)?;
        return Ok(SingleStreamOutcome {
            written_bytes: written,
            effective_total,
            fell_back_encoded: is_encoded || fell_back_encoded,
        });
    }
}

struct ResolvedInfo {
    url_hash: String,
    total_bytes: Option<u64>,
    supports_range: bool,
    content_type: Option<String>,
    content_disposition: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
}

struct SendError {
    err: LoomiError,
    connection_refused: bool,
}

impl From<LoomiError> for SendError {
    fn from(err: LoomiError) -> Self {
        Self {
            err,
            connection_refused: false,
        }
    }
}

fn is_connection_refused(err: &reqwest::Error) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(current) = source {
        if let Some(io_err) = current.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return true;
        }
        source = current.source();
    }
    false
}

const MAX_403_DIAG_BODY_BYTES: usize = 4096;
const DIAG_403_READ_TIMEOUT: Duration = Duration::from_secs(1);

struct Safe403Diag {
    oss_ec: Option<String>,
    xml_code: Option<String>,
    oss_add_hdrs: Option<String>,
    oss_sig_ver: Option<String>,
    has_encoded_quote: bool,
}

fn sanitize_oss_token(raw: &str) -> Option<String> {
    let s = raw.trim();
    if (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Some(s.to_string())
    } else {
        None
    }
}

fn sanitize_oss_add_hdrs(raw: &str) -> Option<String> {
    let s = raw.trim();
    if (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b';' | b'-'))
    {
        Some(s.to_string())
    } else {
        None
    }
}

// Log only bounded whitelisted query metadata; never emit raw URLs, query strings, or body text.
fn extract_safe_403_query_diag(url: &reqwest::Url) -> (Option<String>, Option<String>, bool) {
    let mut oss_add_hdrs = None;
    let mut oss_sig_ver = None;
    let mut seen_add_hdrs = false;
    let mut seen_sig_ver = false;
    for (k, v) in url.query_pairs() {
        if !seen_add_hdrs && k.eq_ignore_ascii_case("x-oss-additional-headers") {
            seen_add_hdrs = true;
            oss_add_hdrs = sanitize_oss_add_hdrs(&v);
        } else if !seen_sig_ver && k.eq_ignore_ascii_case("x-oss-signature-version") {
            seen_sig_ver = true;
            oss_sig_ver = sanitize_oss_token(&v);
        }
        if seen_add_hdrs && seen_sig_ver {
            break;
        }
    }
    let has_encoded_quote = url.query().is_some_and(|q| q.contains("%27"));
    (oss_add_hdrs, oss_sig_ver, has_encoded_quote)
}

fn sanitize_xml_error_code(raw: &str) -> Option<String> {
    let s = raw.trim();
    if (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Some(s.to_string())
    } else {
        None
    }
}

fn parse_safe_xml_code(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !(trimmed.starts_with("<?xml") || trimmed.starts_with("<Error")) {
        return None;
    }
    let start_tag = "<Code>";
    let end_tag = "</Code>";
    let start = trimmed.find(start_tag)? + start_tag.len();
    let rest = &trimmed[start..];
    let end = rest.find(end_tag)?;
    sanitize_xml_error_code(&rest[..end])
}

async fn extract_safe_403_diag(
    mut resp: reqwest::Response,
    cancel: &CancellationToken,
) -> Safe403Diag {
    let oss_ec = resp
        .headers()
        .get("x-oss-ec")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_oss_token);
    let (oss_add_hdrs, oss_sig_ver, has_encoded_quote) = extract_safe_403_query_diag(resp.url());
    if cancel.is_cancelled() {
        return Safe403Diag {
            oss_ec,
            xml_code: None,
            oss_add_hdrs,
            oss_sig_ver,
            has_encoded_quote,
        };
    }
    let mut body = Vec::new();
    let _ = tokio::time::timeout(DIAG_403_READ_TIMEOUT, async {
        loop {
            if body.len() >= MAX_403_DIAG_BODY_BYTES {
                break;
            }
            let chunk = tokio::select! {
                _ = cancel.cancelled() => break,
                res = resp.chunk() => match res {
                    Ok(Some(c)) => c,
                    _ => break,
                }
            };
            let take = chunk.len().min(MAX_403_DIAG_BODY_BYTES - body.len());
            body.extend_from_slice(&chunk[..take]);
        }
    })
    .await;
    let xml_code = parse_safe_xml_code(&body);
    Safe403Diag {
        oss_ec,
        xml_code,
        oss_add_hdrs,
        oss_sig_ver,
        has_encoded_quote,
    }
}

async fn probe_and_resolve(
    client: &reqwest::Client,
    src: &ActiveSource,
    req: &HttpDownloadRequest,
    cancel: &CancellationToken,
    rejection: &mut Option<reqwest::Response>,
) -> Result<ResolvedInfo, SendError> {
    let mut headers = build_initial_headers(&src.headers, src.cookies.as_deref());
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    headers.insert(RANGE, HeaderValue::from_static("bytes=0-0"));

    let (resp, final_url, mut final_headers) = send_with_manual_redirects_inner(
        client,
        reqwest::Method::GET,
        &src.url,
        headers,
        req,
        cancel,
        &src.redirect_header_allowlist,
    )
    .await?;
    let status = resp.status().as_u16();
    if status == 416 {
        // Confirm zero-byte payload via HEAD without Range using redirect-stripped headers.
        final_headers.remove(RANGE);
        final_headers.remove(IF_RANGE);
        let (head_resp, _, _) = send_with_manual_redirects_inner(
            client,
            reqwest::Method::HEAD,
            &final_url,
            final_headers,
            req,
            cancel,
            &src.redirect_header_allowlist,
        )
        .await?;
        if !head_resp.status().is_success() {
            return Err(map_http_status_error(
                head_resp.status().as_u16(),
                "HEAD confirmation after 416 failed",
            )
            .into());
        }
        let ct = head_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let cd = head_resp
            .headers()
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let etag = head_resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let last_modified = head_resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let total = head_resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let Some(confirmed_total) = total else {
            return Err(map_http_status_error(
                416,
                "upstream returned 416 without Content-Length confirming empty resource",
            )
            .into());
        };
        return Ok(ResolvedInfo {
            url_hash: source_hash(head_resp.url().as_str()),
            total_bytes: Some(confirmed_total),
            supports_range: false,
            content_type: ct,
            content_disposition: cd,
            etag,
            last_modified,
        });
    }
    if !(200..300).contains(&status) {
        if status == 403 {
            *rejection = Some(resp);
        }
        return Err(map_http_status_error(status, "probe request failed").into());
    }

    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let cd = resp
        .headers()
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let last_modified = resp
        .headers()
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let accept_ranges_bytes = resp
        .headers()
        .get(ACCEPT_RANGES)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("bytes"));
    let is_encoded = is_non_identity_encoding(resp.headers());

    // With transparent gzip/deflate/brotli decoding enabled, compressed Content-Length does
    // not equal decoded byte length and Range offsets would be unsafe.
    let (supports_range, total_bytes) = if is_encoded {
        (false, None)
    } else if status == 206 {
        let total = resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range_total);
        (total.is_some(), total)
    } else {
        let total = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        // Server ignored Range header and answered 200 -> do not use Range workers.
        let _ = accept_ranges_bytes;
        (false, total)
    };

    Ok(ResolvedInfo {
        url_hash: source_hash(resp.url().as_str()),
        total_bytes,
        supports_range,
        content_type: ct,
        content_disposition: cd,
        etag,
        last_modified,
    })
}

/// Sends an HTTP request with manual redirect handling so every hop is SSRF-checked
/// and sensitive headers (`Cookie`, `Authorization`) are stripped across registrable domains
/// unless explicitly listed in `redirect_header_allowlist` or `allowed_auth_domains`.
pub async fn send_with_manual_redirects(
    client: &reqwest::Client,
    method: reqwest::Method,
    start_url: &str,
    headers: HeaderMap,
    req: &HttpDownloadRequest,
    cancel: &CancellationToken,
) -> LoomiResult<(reqwest::Response, String)> {
    let (resp, final_url, _) = send_with_manual_redirects_inner(
        client,
        method,
        start_url,
        headers,
        req,
        cancel,
        &req.redirect_header_allowlist,
    )
    .await
    .map_err(|send_err| send_err.err)?;
    Ok((resp, final_url))
}

async fn send_with_manual_redirects_inner(
    client: &reqwest::Client,
    method: reqwest::Method,
    start_url: &str,
    mut headers: HeaderMap,
    req: &HttpDownloadRequest,
    cancel: &CancellationToken,
    redirect_header_allowlist: &[String],
) -> Result<(reqwest::Response, String, HeaderMap), SendError> {
    let mut current_url = start_url.to_string();
    let origin_parsed = validate_url_and_dns(&current_url, req.allow_loopback).await?;
    let mut cur_method = method;

    for _hop in 0..=MAX_REDIRECTS {
        let parsed = validate_url_and_dns(&current_url, req.allow_loopback).await?;
        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled").into()),
            res = client.request(cur_method.clone(), parsed.clone()).headers(headers.clone()).send() => {
                res.map_err(|err| SendError {
                    connection_refused: is_connection_refused(&err),
                    err: LoomiError::new(
                        ErrorCode::NetworkErrorOrTimeout,
                        format!("HTTP request failed for {}: {}", parsed.origin().ascii_serialization(), err.without_url()),
                    ),
                })?
            }
        };

        let status = resp.status();
        if status.is_redirection()
            && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        {
            let next_url = parsed
                .join(loc)
                .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "invalid redirect location"))?;
            apply_redirect_policy(
                &mut headers,
                &origin_parsed,
                &parsed,
                &next_url,
                redirect_header_allowlist,
                &req.allowed_auth_domains,
            );
            if status.as_u16() == 303
                || (matches!(status.as_u16(), 301 | 302)
                    && !matches!(cur_method, reqwest::Method::GET | reqwest::Method::HEAD))
            {
                cur_method = reqwest::Method::GET;
            }
            current_url = next_url.to_string();
            continue;
        }

        return Ok((resp, current_url, headers));
    }

    Err(LoomiError::new(ErrorCode::UpstreamHttpError, "too many HTTP redirects").into())
}

fn apply_redirect_policy(
    headers: &mut HeaderMap,
    origin: &Url,
    current: &Url,
    next: &Url,
    redirect_domains: &[String],
    auth_domains: &[String],
) {
    let next_host = next.host_str().unwrap_or_default();
    let downgrade =
        (origin.scheme() == "https" || current.scheme() == "https") && next.scheme() == "http";
    if downgrade
        || !(is_same_registrable_domain(origin.host_str().unwrap_or_default(), next_host)
            || host_in_allowlist(next_host, redirect_domains)
            || host_in_allowlist(next_host, auth_domains))
    {
        headers.retain(|name, _| {
            is_safe_redirect_header(name) && !(downgrade && name.as_str() == "accept-language")
        });
    }
}

#[test]
fn cross_domain_redirect_policy_rejects_downgrade_even_when_allowlisted() {
    let origin = Url::parse("https://origin.example/a").unwrap();
    let mut headers = HeaderMap::new();
    for name in ["referer", "cookie", "accept-language", "range"] {
        headers.insert(name, HeaderValue::from_static("fixture"));
    }
    let allow = ["cdn.example.org".to_string()];
    let cdn = Url::parse("https://cdn.example.org/b").unwrap();
    apply_redirect_policy(&mut headers, &origin, &origin, &cdn, &allow, &[]);
    assert_eq!(headers.len(), 4);
    let insecure = Url::parse("http://cdn.example.org/b").unwrap();
    apply_redirect_policy(&mut headers, &origin, &cdn, &insecure, &allow, &[]);
    assert_eq!(headers.len(), 1);
    assert!(headers.contains_key(RANGE));
}

/// Checks whether two hosts share the same registrable domain via the Public Suffix List (`psl`).
/// Falls back to exact lowercase equality for IP literals and `localhost`.
pub fn is_same_registrable_domain(a: &str, b: &str) -> bool {
    let a_low = a.trim_end_matches('.').to_ascii_lowercase();
    let b_low = b.trim_end_matches('.').to_ascii_lowercase();
    if a_low == b_low {
        return true;
    }
    match (psl::domain(a_low.as_bytes()), psl::domain(b_low.as_bytes())) {
        (Some(da), Some(db)) => da.as_bytes() == db.as_bytes(),
        _ => false,
    }
}

pub fn host_in_allowlist(host: &str, allowlist: &[String]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    allowlist.iter().any(|entry| {
        let e = entry.trim().trim_start_matches('.').to_ascii_lowercase();
        !e.is_empty() && (h == e || h.ends_with(&format!(".{e}")))
    })
}

pub fn build_http_client(proxy: &ProxyConfig) -> LoomiResult<reqwest::Client> {
    crate::init_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .read_timeout(HTTP_STALL_TIMEOUT)
        // Range transfers must observe wire encoding and byte lengths exactly.
        .no_gzip()
        .no_deflate()
        .no_brotli();
    match proxy.mode {
        ProxyMode::System => {}
        ProxyMode::Direct => builder = builder.no_proxy(),
        ProxyMode::Custom => {
            if let Some(ref url) = proxy.url {
                let p = reqwest::Proxy::all(url).map_err(|err| {
                    LoomiError::new(ErrorCode::InvalidConfig, format!("invalid proxy: {err}"))
                })?;
                builder = builder.proxy(p);
            }
        }
    }
    builder.build().map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot build HTTP client: {err}"),
        )
    })
}

fn build_decoding_http_client(proxy: &ProxyConfig) -> LoomiResult<reqwest::Client> {
    crate::init_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .read_timeout(HTTP_STALL_TIMEOUT);
    match proxy.mode {
        ProxyMode::System => {}
        ProxyMode::Direct => builder = builder.no_proxy(),
        ProxyMode::Custom => {
            if let Some(ref url) = proxy.url {
                let p = reqwest::Proxy::all(url).map_err(|err| {
                    LoomiError::new(ErrorCode::InvalidConfig, format!("invalid proxy: {err}"))
                })?;
                builder = builder.proxy(p);
            }
        }
    }
    builder.build().map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot build decoding HTTP client: {err}"),
        )
    })
}

fn sanitize_cookie_pairs(raw: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for pair in raw.split(';') {
        let p = pair.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, _)) = p.split_once('=')
            && !k.trim().is_empty()
            && HeaderValue::from_str(p).is_ok()
        {
            pairs.push((k.trim().to_ascii_lowercase(), p.to_string()));
        }
    }
    pairs
}

/// Merges cookies giving managed account cookies strict priority (plugins cannot overwrite account keys).
pub fn merge_cookies_managed_priority(managed: &str, plugin_extra: Option<&str>) -> String {
    let mut managed_keys = BTreeSet::new();
    let mut parts = Vec::new();
    for (key, pair) in sanitize_cookie_pairs(managed) {
        managed_keys.insert(key);
        parts.push(pair);
    }
    if let Some(extra) = plugin_extra {
        for (key, pair) in sanitize_cookie_pairs(extra) {
            if !managed_keys.contains(&key) {
                parts.push(pair);
            }
        }
    }
    parts.join("; ")
}

fn build_initial_headers(headers: &BTreeMap<String, String>, cookies: Option<&str>) -> HeaderMap {
    let mut map = HeaderMap::new();
    let mut plugin_cookie_parts = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                plugin_cookie_parts.push(trimmed.to_string());
            }
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            map.insert(name, val);
        }
    }
    let plugin_cookie = (!plugin_cookie_parts.is_empty()).then(|| plugin_cookie_parts.join("; "));
    let effective_cookie = match cookies.map(str::trim).filter(|c| !c.is_empty()) {
        Some(managed) => Some(merge_cookies_managed_priority(
            managed,
            plugin_cookie.as_deref(),
        )),
        None => plugin_cookie.map(|raw| {
            sanitize_cookie_pairs(&raw)
                .into_iter()
                .map(|(_, pair)| pair)
                .collect::<Vec<_>>()
                .join("; ")
        }),
    };
    if let Some(cookie_str) = effective_cookie
        && !cookie_str.is_empty()
        && let Ok(val) = HeaderValue::from_str(&cookie_str)
    {
        map.insert(COOKIE, val);
    }
    map
}

fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_str) = header_val.split_once('/')?;
    let trimmed = total_str.trim();
    if trimmed == "*" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn validate_content_range_bounds(
    header_val: &str,
    expected_start: u64,
    expected_end: u64,
    expected_total: Option<u64>,
) -> bool {
    let Some(rest) = header_val.trim().strip_prefix("bytes ") else {
        return false;
    };
    let Some((range_part, total_part)) = rest.split_once('/') else {
        return false;
    };
    let Some((s, e)) = range_part.split_once('-') else {
        return false;
    };
    let (Ok(start), Ok(end)) = (s.trim().parse::<u64>(), e.trim().parse::<u64>()) else {
        return false;
    };
    if start != expected_start || end != expected_end {
        return false;
    }
    if let Some(exp_total) = expected_total {
        if total_part.trim().parse::<u64>().ok() != Some(exp_total) {
            return false;
        }
    } else if total_part.trim() != "*" && total_part.trim().parse::<u64>().is_err() {
        return false;
    }
    true
}

fn validate_content_range_start(header_val: &str, expected_start: u64) -> bool {
    let Some(rest) = header_val.trim().strip_prefix("bytes ") else {
        return false;
    };
    let Some((range_part, _)) = rest.split_once('/') else {
        return false;
    };
    let Some((s, _)) = range_part.split_once('-') else {
        return false;
    };
    s.trim().parse::<u64>().ok() == Some(expected_start)
}

fn is_non_identity_encoding(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("identity"))
}

pub(crate) fn is_safe_redirect_header(hdr: &HeaderName) -> bool {
    matches!(
        hdr.as_str(),
        "accept" | "accept-encoding" | "accept-language" | "range" | "if-range" | "user-agent"
    )
}

fn remove_part_and_meta(part_path: &Path, meta_path: &Path) {
    for p in [part_path, meta_path] {
        if let Err(err) = std::fs::remove_file(p)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %p.display(), error = %err, "failed removing partial download artifact");
        }
    }
}

fn is_html_content_type(ct: Option<&str>) -> bool {
    ct.is_some_and(|s| {
        let lower = s.to_ascii_lowercase();
        lower.contains("text/html") || lower.contains("application/xhtml+xml")
    })
}

fn looks_like_html_bytes(bytes: &[u8]) -> bool {
    let sample = String::from_utf8_lossy(bytes);
    let trimmed = sample.trim_start().to_ascii_lowercase();
    trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html")
}

fn has_html_extension(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        ["html", "htm", "xhtml"]
            .iter()
            .any(|kind| ext.eq_ignore_ascii_case(kind))
    })
}

fn determine_target(
    req: &HttpDownloadRequest,
    content_disposition: Option<&str>,
    page_filename: Option<&str>,
) -> LoomiResult<(PathBuf, bool)> {
    let named = |path: PathBuf| {
        let html = has_html_extension(&path);
        Ok((path, html))
    };
    if let Some(ref name) = req.filename_override
        && !name.trim().is_empty()
    {
        return named(sanitize_relative_path(name)?);
    }
    let fallback = req
        .source_refresh_hook
        .as_deref()
        .and_then(|hook| hook.fallback_filename())
        .or(page_filename)
        .map(sanitize_relative_path)
        .transpose()?;
    if let Some(cd) = content_disposition
        && let Some(parsed_name) = parse_content_disposition_filename(cd)
    {
        let name = sanitize_relative_path(&parsed_name)?;
        if let (Some(path), Some(leaf)) = (&fallback, name.file_name()) {
            return named(path.with_file_name(leaf));
        }
        return named(name);
    }
    if let Some(name) = fallback {
        return named(name);
    }
    // The initial request is the sole public path. Redirect targets can contain tokens.
    if req.allow_url_path_filename
        && req.source_refresh_hook.is_none()
        && let Ok(url) = Url::parse(&req.url)
        && public_http_path_allowed(&url)
        && let Some(leaf) = url.path_segments().and_then(|mut parts| parts.next_back())
    {
        let name = percent_decode_lossy(leaf);
        if !name.trim_matches([' ', '.']).is_empty()
            && !name.contains(['/', '\\'])
            && !name.chars().any(char::is_control)
            && let Ok(path) = sanitize_relative_path(&name)
        {
            return named(path);
        }
    }
    Ok((PathBuf::from("download.bin"), false))
}

/// Even user-supplied URLs can identify a private provider download or contain credentials.
pub(crate) fn public_http_path_allowed(url: &Url) -> bool {
    url.username().is_empty() && url.password().is_none() && !crate::detect::is_download_url(url)
}

fn parse_content_disposition_filename(cd: &str) -> Option<String> {
    let mut fallback = None;
    for part in cd.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        if value.is_empty() {
            continue;
        }
        if key.trim().eq_ignore_ascii_case("filename*") {
            let encoded = value.splitn(3, '\'').nth(2).unwrap_or(value);
            if !encoded.is_empty() {
                return Some(percent_decode_lossy(encoded));
            }
        } else if key.trim().eq_ignore_ascii_case("filename") {
            fallback.get_or_insert_with(|| value.to_owned());
        }
    }
    fallback
}

fn percent_decode_lossy(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let Some(digits) = input.get(i + 1..i + 3)
            && let Ok(val) = u8::from_str_radix(digits, 16)
        {
            bytes.push(val);
            i += 3;
            continue;
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).to_string()
}

fn compute_file_checksum(path: &Path, algorithm: ChecksumAlgorithm) -> LoomiResult<String> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 65_536];
    match algorithm {
        ChecksumAlgorithm::Md5 => {
            let mut hasher = Md5::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        ChecksumAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
    }
}

fn load_part_meta(path: &Path) -> Option<PartMeta> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn chunk_len(idx: usize, total: u64, chunk_size: u64) -> u64 {
    let start = (idx as u64) * chunk_size;
    (total - start).min(chunk_size)
}

/// These HTTP responses can require replacement of the current download URL.
pub(crate) fn source_rejected(err: &LoomiError) -> bool {
    matches!(
        err.details.get("httpStatus").and_then(|v| v.as_u64()),
        Some(401 | 403 | 410)
    )
}

fn map_http_status_error(status: u16, msg: &str) -> LoomiError {
    let code = match status {
        401 => ErrorCode::AuthExpired,
        403 | 404 | 410 | 429 => ErrorCode::UpstreamHttpError,
        500..=599 => ErrorCode::NetworkErrorOrTimeout,
        _ => ErrorCode::UpstreamHttpError,
    };
    let retryable = matches!(status, 429 | 500..=599);
    LoomiError::new(code, format!("{msg} (HTTP {status})"))
        .with_retryable(retryable)
        .with_detail("httpStatus", serde_json::json!(status))
}

fn emit_no_resume(on_no_resume: &Option<HttpNoResumeFn>) {
    if let Some(cb) = on_no_resume {
        cb();
    }
}

async fn maybe_emit_progress(
    on_progress: &Option<HttpProgressFn>,
    last_emit: &Arc<Mutex<Instant>>,
    downloaded: u64,
    total: Option<u64>,
    start_time: Instant,
    initial_done: u64,
    active_conns: u32,
) {
    let Some(cb) = on_progress else {
        return;
    };
    let should_emit = {
        let mut last = last_emit.lock().await;
        if last.elapsed() >= PROGRESS_EMIT_INTERVAL {
            *last = Instant::now();
            true
        } else {
            false
        }
    };
    if should_emit {
        let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
        let speed = ((downloaded.saturating_sub(initial_done)) as f64 / elapsed) as u64;
        cb(downloaded, total, speed, active_conns);
    }
}

fn sanitize_key(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

struct ConnCountGuard(Arc<std::sync::atomic::AtomicU32>);

impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[test]
fn filename_provenance_and_cookie_validation() {
    let mut req = HttpDownloadRequest::default();
    req.url = "https://example.org/releases/download/app.gguf?token=secret".into();
    assert_eq!(
        determine_target(&req, None, None).unwrap().0,
        Path::new("download.bin")
    );
    for (url, name) in [
        ("https://user:pass@example.org/a.pdf", "download.bin"),
        ("https://pixeldrain.com/api/file/abcd", "download.bin"),
        ("https://buzzheavier.com/abcd/download", "download.bin"),
        ("https://example.org/sub%2Fsecret", "download.bin"),
        ("https://example.org/%00name", "download.bin"),
        ("https://example.org/a/..", "download.bin"),
        (
            "https://example.org/name%20%26%20data.gguf",
            "name & data.gguf",
        ),
    ] {
        req.url = url.into();
        req.allow_url_path_filename = true;
        assert_eq!(
            determine_target(&req, None, None).unwrap().0,
            Path::new(name)
        );
    }
    assert_eq!(
        parse_content_disposition_filename(
            "attachment; FiLeNaMe = FALLBACK; FILENAME*=UTF-8''abc%20d"
        )
        .as_deref(),
        Some("abc d")
    );
    assert_eq!(
        parse_content_disposition_filename("attachment; FILENAME=plain").as_deref(),
        Some("plain")
    );
    let headers = build_initial_headers(
        &BTreeMap::from([("Cookie".into(), "bad=ab\r\nc; good=xyz; SID=shadow".into())]),
        Some("sid=managed"),
    );
    assert_eq!(headers[COOKIE], "sid=managed; good=xyz");
    let managed_bad = build_initial_headers(
        &BTreeMap::from([("Cookie".into(), "good=1; bad=c\r\nd".into())]),
        Some("sid=managed; inject=x\r\ny"),
    );
    assert_eq!(managed_bad[COOKIE], "sid=managed; good=1");
    let unmanaged_bad = build_initial_headers(
        &BTreeMap::from([("Cookie".into(), "good=1; bad=a\r\nb; ok=2".into())]),
        None,
    );
    assert_eq!(unmanaged_bad[COOKIE], "good=1; ok=2");
    assert!(!strong_etag(""));
    assert!(!strong_etag("\"\""));
    assert!(!strong_etag("W/\"bb349111a81a75ef1fe42a1ef06d8939\""));
    assert!(!strong_etag("w/\"bb349111a81a75ef1fe42a1ef06d8939\""));
    assert!(!strong_etag("not-hex-at-all-0123456789abcdef01"));
    assert!(is_unquoted_hex_strong_etag(
        "bb349111a81a75ef1fe42a1ef06d8939"
    ));
    assert!(is_quoted_strong_etag("\"v1\""));
}
