use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;

use crate::accounts::{AccountRemoveResult, AccountService, refresh_error};
use crate::bt_engine::{
    BtAddRequest, BtEngine, BtEngineConfig, BtInspectRequest, BtInspectView, BtSource,
};
use crate::captcha::CaptchaStore;
use crate::config::ResolvedConfig;
use crate::db::{StateDb, TaskRow};
use crate::detect::{DetectRequest, DetectResult, UrlDetector};
use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::events::{EngineEvent, EventBroadcaster};
use crate::http_engine::{
    HttpDownloadControl, HttpDownloadRequest, HttpDownloader, RefreshedSource, SourceRefreshHook,
    SpeedLimiter, source_rejected,
};
use crate::mega_crypto::MegaCryptoParams;
use crate::models::{
    API_VERSION, AccountRequiredView, AccountStatus, AccountView, AuthMethod, BatchFailedItem,
    BatchResult, ExpectedChecksum, MAX_CONCURRENT_LIMIT, MAX_CONNECTIONS_LIMIT,
    NETDISK_NON_VIP_MAX_CONNECTIONS, NETDISK_VIP_MAX_CONNECTIONS, PluginHookRequest,
    PluginReloadResult, PluginRuntimeBridge, PluginUninstallResult, PluginUpdateApplyResult,
    PluginUpdateCheckResult, PluginUpdateRequest, PluginView, ProgressPayload, ProtocolKind,
    ProxyConfig, SettingsPatch, SettingsView, StagingCleanupMode, StagingNoticeStatus,
    StagingNoticeView, StagingPromptView, TaskFileEntry, TaskState, TaskView, TransferOutput,
    now_rfc3339,
};
use crate::process_guard::JobObjectGuard;
use crate::share_session::{ShareListDirView, ShareOpenView, ShareSessionManager};
use crate::ssrf::validate_http_url_syntax;
use crate::staging::{ReconciledStaging, StagingCoordinator, StagingListView};
use crate::stream_engine::{
    StreamDownloadControl, StreamDownloadRequest, StreamEngine, StreamInspectRequest,
    StreamInspectView,
};
use crate::vault::AccountVault;

const MAX_AUTO_LIST_DIR_CALLS: usize = 30;
const MAX_AUTO_EXPAND_FILES: usize = 2000;
const AUTO_LIST_DIR_PAGE_LIMIT: usize = 200;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolvedSourceCache {
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    max_chunk_bytes: Option<u64>,
    #[serde(default)]
    mega_crypto: Option<MegaCryptoParams>,
}

impl std::fmt::Debug for ResolvedSourceCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSourceCache")
            .field("url", &self.url)
            .field("headers_count", &self.headers.len())
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .field("has_mega_crypto", &self.mega_crypto.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaskMeta {
    #[serde(default)]
    redirect_header_allowlist: Vec<String>,
    #[serde(default)]
    stream_quality: Option<String>,
    #[serde(default)]
    torrent_file_path: Option<String>,
    #[serde(default)]
    inspect_token: Option<String>,
    #[serde(default)]
    info_hash: Option<String>,
    #[serde(default)]
    bt_handle_id: Option<usize>,
    #[serde(default)]
    entry_ids: Option<Vec<String>>,
    #[serde(default)]
    selected_file_indices: Option<Vec<usize>>,
    #[serde(default)]
    max_connections: Option<u32>,
    #[serde(default)]
    staging_batch_key: Option<String>,
    #[serde(default)]
    staging_cloud_dir_name: Option<String>,
    #[serde(default)]
    staged_ref: Option<String>,
    #[serde(default)]
    staged_fids: BTreeMap<String, String>,
    // Older tasks used this field. New plugin metadata belongs only in EncryptedTaskHeaders.
    #[serde(default, rename = "shareMeta", skip_serializing_if = "Option::is_none")]
    legacy_share_meta: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reopen_share: bool,
    #[serde(default)]
    has_resolved_direct_url: bool,
    #[serde(default)]
    resolved_direct_url: Option<String>,
    #[serde(default)]
    resolved_sources: BTreeMap<String, ResolvedSourceCache>,
    #[serde(default)]
    share_id: Option<String>,
    #[serde(default)]
    entry_tokens: BTreeMap<String, String>,
    #[serde(default)]
    entry_names: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    entry_sha256: BTreeMap<String, String>,
    #[serde(default)]
    staging_cleanup_mode: Option<StagingCleanupMode>,
    #[serde(default)]
    cached_plugin_auth_methods: Option<Vec<AuthMethod>>,
}

impl TaskMeta {
    // The first valid digest belongs to the file, even after a handoff or restart.
    fn remember_sha256(&mut self, entry_id: &str, hash: &str) {
        self.entry_sha256
            .entry(entry_id.to_owned())
            .or_insert_with(|| hash.to_ascii_lowercase());
    }

    fn share_meta<'a>(
        &'a self,
        private: Option<&'a serde_json::Value>,
    ) -> Option<&'a serde_json::Value> {
        private.or(self.legacy_share_meta.as_ref())
    }
}

/// Resizable concurrency limiter so updating `max_concurrent` live never allows old+new overlap.
struct DynamicLimiter {
    limit: std::sync::atomic::AtomicUsize,
    active: AsyncMutex<usize>,
    notify: Notify,
}

impl DynamicLimiter {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: std::sync::atomic::AtomicUsize::new(limit.max(1)),
            active: AsyncMutex::new(0),
            notify: Notify::new(),
        })
    }

    fn set_limit(&self, new_limit: usize) {
        self.limit
            .store(new_limit.max(1), std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn acquire(self: &Arc<Self>, cancel: &CancellationToken) -> Option<DynamicPermit> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register waiter BEFORE locking active count to prevent lost wakeups.
            notified.as_mut().enable();
            {
                let mut act = self.active.lock().await;
                let lim = self.limit.load(std::sync::atomic::Ordering::Acquire);
                if *act < lim {
                    *act += 1;
                    return Some(DynamicPermit(self.clone()));
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => return None,
                _ = &mut notified => {}
            }
        }
    }
}

struct DynamicPermit(Arc<DynamicLimiter>);

impl Drop for DynamicPermit {
    fn drop(&mut self) {
        let limiter = self.0.clone();
        if let Ok(mut act) = limiter.active.try_lock() {
            *act = act.saturating_sub(1);
            limiter.notify.notify_waiters();
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut act = limiter.active.lock().await;
                *act = act.saturating_sub(1);
                limiter.notify.notify_waiters();
            });
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedTaskHeaders {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_url: Option<String>,
    // Even a public share URL may yield private provider tokens, cookies and download links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    share_meta: Option<serde_json::Value>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    cookies: Option<String>,
}

fn private_task_source(protocol: ProtocolKind, raw: &str) -> bool {
    match protocol {
        ProtocolKind::Http => true,
        ProtocolKind::Plugin => url::Url::parse(raw).map_or(true, |url| {
            url.query().is_some()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
        }),
        _ => false,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateTaskRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub torrent_file_path: Option<String>,
    #[serde(default)]
    pub share_session_id: Option<String>,
    #[serde(default)]
    pub inspect_token: Option<String>,
    #[serde(default)]
    pub save_dir: Option<String>,
    #[serde(default)]
    pub entry_ids: Option<Vec<String>>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub expected_checksum: Option<ExpectedChecksum>,
    #[serde(default)]
    pub access_code: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub client_ref: Option<String>,
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: Option<String>,
    #[serde(default)]
    pub redirect_header_allowlist: Vec<String>,
    #[serde(default)]
    pub stream_quality: Option<String>,
    #[serde(default)]
    pub selected_file_indices: Option<Vec<usize>>,
    #[serde(default)]
    pub seed_after_complete: bool,
    #[serde(default)]
    pub max_connections: Option<u32>,
    #[serde(default)]
    pub allow_staging: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateTaskResponse {
    pub task_id: String,
    pub generation: u64,
    pub protocol: ProtocolKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    pub status: TaskState,
    pub save_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaskListView {
    pub items: Vec<TaskView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemoveTaskResult {
    pub removed_id: String,
    pub deleted_files_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CaptchaSubmitResult {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<crate::models::CaptchaChallengeView>,
}

#[derive(Clone)]
struct RunningTaskHandle {
    generation: u64,
    cancel: CancellationToken,
    done: tokio::sync::watch::Receiver<bool>,
}

struct DoneGuard(tokio::sync::watch::Sender<bool>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

async fn wait_handles_exit(handles: Vec<RunningTaskHandle>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    for mut h in handles {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let _ = tokio::time::timeout(rem, h.done.wait_for(|&done| done)).await;
    }
}

use crate::captcha::{BrowserHandoffChallenge, CaptchaStage};
use crate::models::{CaptchaChallengeType, CaptchaSubmitPayload, HandoffContext, HandoffMode};
use zeroize::Zeroizing;

#[derive(Default)]
struct TaskHandoffSlot {
    handoff: HandoffContext,
    restart_confirmed_entries: BTreeSet<String>,
    refresh_required: bool,
    // Serialized in memory so all nested provider fields are wiped on drop.
    pending_open_share: Option<Zeroizing<String>>,
    resolved_sources: BTreeMap<String, MemoryResolvedSource>,
}

struct MemoryResolvedSource {
    url: Zeroizing<String>,
    headers: BTreeMap<String, String>,
    max_chunk_bytes: Option<u64>,
    mega_crypto: Option<MegaCryptoParams>,
    redirect_header_allowlist: Vec<String>,
    direct_challenge: Option<BrowserHandoffChallenge>,
    prefer_server_filename: bool,
}
impl Drop for MemoryResolvedSource {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (mut k, mut v) in std::mem::take(&mut self.headers) {
            k.zeroize();
            v.zeroize();
        }
    }
}
impl std::fmt::Debug for MemoryResolvedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryResolvedSource([redacted])")
    }
}
impl MemoryResolvedSource {
    fn parse(
        v: &serde_json::Value,
        allow_loopback: bool,
        direct_challenge: Option<BrowserHandoffChallenge>,
    ) -> LoomiResult<Self> {
        let invalid = || {
            LoomiError::new(
                ErrorCode::ProviderUpstreamChanged,
                "invalid resolved source",
            )
        };
        Ok(Self {
            url: Zeroizing::new(
                v["url"]
                    .as_str()
                    .filter(|v| !v.trim().is_empty())
                    .ok_or_else(invalid)?
                    .into(),
            ),
            headers: v
                .get("headers")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|_| invalid())?
                .unwrap_or_default(),
            max_chunk_bytes: v["maxChunkBytes"].as_u64(),
            mega_crypto: serde_json::from_value(v["megaCrypto"].clone()).map_err(|_| invalid())?,
            redirect_header_allowlist: redirect_domains(v, allow_loopback)?,
            direct_challenge,
            prefer_server_filename: v["preferServerFilename"] == true,
        })
    }
    fn as_payload(&self) -> serde_json::Value {
        serde_json::json!({"url":self.url.as_str(),"headers":self.headers,"maxChunkBytes":self.max_chunk_bytes,"megaCrypto":self.mega_crypto,"redirectHeaderAllowlist":self.redirect_header_allowlist,"preferServerFilename":self.prefer_server_filename})
    }
}

fn source_sha256(source: &serde_json::Value) -> Option<&str> {
    const SHA256_HEX_LEN: usize = 32 * 2;
    source["hashSha256"]
        .as_str()
        .filter(|s| s.len() == SHA256_HEX_LEN && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn redirect_domains(value: &serde_json::Value, allow_loopback: bool) -> LoomiResult<Vec<String>> {
    let Some(domains) = value.get("redirectHeaderAllowlist") else {
        return Ok(Vec::new());
    };
    let invalid = || {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "invalid redirectHeaderAllowlist",
        )
    };
    domains
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|d| {
            crate::ssrf::validate_domain_entry(d.as_str().ok_or_else(invalid)?, allow_loopback)
        })
        .collect()
}

fn inject_browser_headers(context: &HandoffContext, headers: &mut BTreeMap<String, String>) {
    for (key, value) in context
        .extra_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .chain(context.cookies.iter().map(|v| ("Cookie", v)))
        .chain(context.user_agent.iter().map(|v| ("User-Agent", v)))
    {
        headers.retain(|k, _| !k.eq_ignore_ascii_case(key));
        headers.insert(key.into(), value.clone());
    }
}

/// Unified download engine orchestrating CLI, `pipe`, and `serve` over one authoritative state core.
pub struct EngineCore {
    task_handoffs: DashMap<String, TaskHandoffSlot>,
    pub data_dir: PathBuf,
    pub db: Arc<StateDb>,
    pub vault: Arc<AccountVault>,
    pub plugins: Arc<dyn PluginRuntimeBridge>,
    pub accounts: Arc<AccountService>,
    pub staging: Arc<StagingCoordinator>,
    pub captcha: Arc<CaptchaStore>,
    pub shares: Arc<ShareSessionManager>,
    pub events: Arc<EventBroadcaster>,
    pub proxy: Arc<RwLock<ProxyConfig>>,
    pub limiter: Arc<SpeedLimiter>,
    pub job_guard: Option<Arc<JobObjectGuard>>,
    settings: RwLock<SettingsView>,
    concurrency_limiter: Arc<DynamicLimiter>,
    running: DashMap<String, RunningTaskHandle>,
    bt: tokio::sync::OnceCell<Arc<BtEngine>>,
    allow_loopback: bool,
    root_cancel: CancellationToken,
    started_at: std::time::Instant,
    version: String,
}

impl EngineCore {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        config: ResolvedConfig,
        db: Arc<StateDb>,
        vault: Arc<AccountVault>,
        plugins: Arc<dyn PluginRuntimeBridge>,
        proxy: Arc<RwLock<ProxyConfig>>,
    ) -> LoomiResult<Arc<Self>> {
        crate::init_crypto_provider();
        let events = Arc::new(EventBroadcaster::new());
        let accounts = AccountService::with_allow_loopback(
            db.clone(),
            vault.clone(),
            plugins.clone(),
            events.clone(),
            config.allow_loopback_downloads,
        );
        let staging = StagingCoordinator::with_accounts(
            db.clone(),
            plugins.clone(),
            events.clone(),
            accounts.clone(),
        );
        let captcha = CaptchaStore::new();
        let shares = ShareSessionManager::with_allow_loopback(
            plugins.clone(),
            events.clone(),
            config.allow_loopback_downloads,
        );
        let limiter = Arc::new(SpeedLimiter::new(config.speed_limit_bps));
        let settings_view = config.to_settings_view();
        let concurrency_limiter = DynamicLimiter::new(config.max_concurrent as usize);

        let engine = Arc::new(Self {
            data_dir: config.data_dir,
            db,
            vault,
            plugins,
            accounts,
            staging,
            captcha,
            shares,
            events,
            proxy,
            limiter,
            job_guard: JobObjectGuard::new().map(Arc::new),
            settings: RwLock::new(settings_view),
            concurrency_limiter,
            running: DashMap::new(),
            task_handoffs: DashMap::new(),
            bt: tokio::sync::OnceCell::new(),
            allow_loopback: config.allow_loopback_downloads,
            root_cancel: CancellationToken::new(),
            started_at: std::time::Instant::now(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        engine.recover_on_startup()?;
        engine.spawn_captcha_reaper();
        Ok(engine)
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }

    pub fn ready_event(&self, plugins_count: usize) -> EngineEvent {
        EngineEvent::Ready {
            version: self.version.clone(),
            api_version: API_VERSION,
            data_dir: self.data_dir.to_string_lossy().to_string(),
            settings: self.get_settings(),
            plugins_count,
        }
    }

    /// Startup crash recovery (`spec.md` §2 F2.4 ⑥):
    /// - Transient states (`resolving`/`staging`/`running`/`muxing`/`verifying`/`seeding`) -> `paused`
    ///   (and `staging` additionally sets `staging_reconcile_required = true`).
    /// - `awaiting_captcha` -> `failed` (`CAPTCHA_EXPIRED(55)`, `retryable: true`).
    fn recover_on_startup(&self) -> LoomiResult<()> {
        let tasks = self.db.list_all_tasks()?;
        for mut row in tasks {
            if row.status.is_transient_active() {
                if row.status == TaskState::Staging {
                    row.staging_reconcile_required = true;
                }
                row.status = TaskState::Paused;
                row.phase = "paused".to_string();
                row.speed_bps = 0;
                row.generation = row.generation.saturating_add(1);
                row.updated_at = now_rfc3339();
                self.db.update_task(&row)?;
            } else if row.status == TaskState::AwaitingCaptcha {
                row.status = TaskState::Failed;
                row.phase = "failed".to_string();
                row.speed_bps = 0;
                row.error_code = Some(ErrorCode::CaptchaExpired.code_str().to_string());
                row.error_message = Some("captcha challenge expired across restart".to_string());
                row.retryable = true;
                row.generation = row.generation.saturating_add(1);
                row.updated_at = now_rfc3339();
                self.db.update_task(&row)?;
            }
        }
        Ok(())
    }

    fn spawn_captcha_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let cancel = self.root_cancel.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let Some(eng) = weak.upgrade() else { break; };
                        eng.shares.evict_expired().await;
                        let expired = eng.captcha.reap_expired();
                        for item in expired {
                            let _ = eng.mark_captcha_expired(&item.task_id, item.generation);
                        }
                    }
                }
            }
        });
    }

    pub fn mark_captcha_expired(&self, task_id: &str, generation: u64) -> LoomiResult<()> {
        let Some(mut row) = self.db.get_task(task_id)? else {
            return Ok(());
        };
        if row.generation != generation || row.status != TaskState::AwaitingCaptcha {
            return Ok(());
        }
        row.status = TaskState::Failed;
        row.phase = "failed".to_string();
        row.error_code = Some(ErrorCode::CaptchaExpired.code_str().to_string());
        row.error_message = Some("captcha challenge expired".to_string());
        row.retryable = true;
        row.updated_at = now_rfc3339();
        if !self.db.update_task_if_gen(&row, generation)? {
            return Ok(());
        }
        self.task_handoffs.remove(task_id);
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view),
        });
        Ok(())
    }

    // ---------------- settings ----------------

    pub fn get_settings(&self) -> SettingsView {
        self.settings.read().unwrap().clone()
    }

    pub fn update_settings(&self, patch: SettingsPatch) -> LoomiResult<SettingsView> {
        let mut next = self.get_settings();
        let parsed_proxy = patch
            .proxy
            .as_ref()
            .map(|raw| ProxyConfig::parse(raw.as_str()))
            .transpose()?;
        let mut writes = Vec::new();
        if let Some(dir) = patch.download_dir {
            if dir.trim().is_empty() {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "downloadDir must not be empty",
                ));
            }
            next.download_dir = dir.clone();
            writes.push(("download_dir", serde_json::json!(Some(dir))));
        }
        if let Some(mc) = patch.max_concurrent {
            if !(1..=MAX_CONCURRENT_LIMIT).contains(&mc) {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("maxConcurrent must be 1..={MAX_CONCURRENT_LIMIT}"),
                ));
            }
            next.max_concurrent = mc;
            writes.push(("max_concurrent", serde_json::json!(Some(mc))));
        }
        if let Some(dc) = patch.default_connections {
            if !(1..=MAX_CONNECTIONS_LIMIT).contains(&dc) {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("defaultConnections must be 1..={MAX_CONNECTIONS_LIMIT}"),
                ));
            }
            next.default_connections = dc;
            writes.push(("default_connections", serde_json::json!(Some(dc))));
        }
        if let Some(bps) = patch.speed_limit_bps {
            next.speed_limit_bps = bps;
            writes.push(("speed_limit_bps", serde_json::json!(Some(bps))));
        }
        if patch.proxy.is_some() {
            let Some(parsed) = parsed_proxy.clone() else {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "proxy configuration could not be parsed",
                ));
            };
            next.proxy = parsed.to_wire_string();
            writes.push(("proxy", serde_json::json!(Some(next.proxy.clone()))));
        }
        if let Some(ff) = patch.ffmpeg_path {
            let val = if ff.trim().is_empty() { None } else { Some(ff) };
            next.ffmpeg_path = val.clone();
            writes.push(("ffmpeg_path", serde_json::json!(val)));
        }
        if let Some(urls) = patch.plugin_registry_urls {
            if urls.is_empty() {
                next.plugin_registry_urls =
                    crate::config::resolve_plugin_registry_urls(None, None, self.allow_loopback)?;
                writes.push(("plugin_registry_urls", serde_json::Value::Null));
            } else {
                let normalized = crate::config::validate_registry_urls(&urls, self.allow_loopback)?;
                next.plugin_registry_urls = normalized.clone();
                writes.push(("plugin_registry_urls", serde_json::json!(Some(normalized))));
            }
        }
        let write_refs: Vec<(&str, serde_json::Value)> = writes;
        self.db.set_settings_atomic(&write_refs)?;
        if let Some(mc) = patch.max_concurrent {
            self.concurrency_limiter.set_limit(mc as usize);
        }
        if let Some(bps) = patch.speed_limit_bps {
            self.limiter.set_limit(bps);
        }
        if let Some(parsed) = parsed_proxy {
            *self.proxy.write().unwrap() = parsed;
        }
        *self.settings.write().unwrap() = next.clone();
        Ok(next)
    }

    // ---------------- detect ----------------

    pub async fn detect(&self, req: &DetectRequest) -> LoomiResult<DetectResult> {
        let detector = UrlDetector::new(
            Some(self.plugins.clone()),
            self.allow_loopback,
            self.proxy.read().unwrap().clone(),
        );
        detector.detect(req).await
    }

    // ---------------- stream & bt inspect ----------------

    pub async fn stream_inspect(
        &self,
        req: StreamInspectRequest,
    ) -> LoomiResult<StreamInspectView> {
        let mut r = req;
        r.allow_loopback = self.allow_loopback;
        r.proxy = self.proxy.read().unwrap().clone();
        StreamEngine::inspect(&r).await
    }

    async fn bt_engine(&self) -> LoomiResult<Arc<BtEngine>> {
        self.bt
            .get_or_try_init(|| async {
                let settings = self.get_settings();
                BtEngine::new(BtEngineConfig::new(
                    self.data_dir.clone(),
                    PathBuf::from(settings.download_dir),
                ))
                .await
            })
            .await
            .cloned()
    }

    pub async fn bt_inspect(&self, req: BtInspectRequest) -> LoomiResult<BtInspectView> {
        let bt = self.bt_engine().await?;
        let mut r = req;
        r.allow_loopback = self.allow_loopback;
        r.proxy = self.proxy.read().unwrap().clone();
        bt.inspect(r).await
    }

    pub async fn bt_inspect_close(&self, token: &str) -> LoomiResult<()> {
        let bt = self.bt_engine().await?;
        bt.inspect_close(token).await
    }

    pub async fn bt_update_files(
        self: &Arc<Self>,
        task_id: &str,
        selected_indices: Vec<usize>,
    ) -> LoomiResult<TaskView> {
        if selected_indices.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "selectedFileIndices must not be empty",
            ));
        }
        let mut row = self.require_task(task_id)?;
        if row.protocol != ProtocolKind::Bt {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                "bt.update_files applies only to BT tasks",
            ));
        }
        if !matches!(
            row.status,
            TaskState::Queued
                | TaskState::Paused
                | TaskState::Running
                | TaskState::Seeding
                | TaskState::Completed
        ) {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                format!("cannot update BT files in state '{}'", row.status.as_str()),
            ));
        }

        let mut meta = parse_meta(&row.meta_json);
        let prev_set: BTreeSet<usize> = meta
            .selected_file_indices
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let added_new = selected_indices.iter().any(|i| !prev_set.contains(i));
        meta.selected_file_indices = Some(selected_indices.clone());

        let bt = self.bt_engine().await?;
        let resolved_hid = meta.bt_handle_id.or_else(|| {
            meta.info_hash
                .as_deref()
                .and_then(|h| bt.find_handle_id_by_info_hash(h).ok().flatten())
        });
        let active_hid = resolved_hid.filter(|&hid| bt.stats(hid).is_some());

        let mut restart_monitor_gen = None;
        let mut spawn_runner_gen = None;
        if let Some(handle_id) = active_hid {
            meta.bt_handle_id = Some(handle_id);
            let managed = bt
                .update_files(handle_id, &selected_indices, Path::new(&row.save_dir))
                .await?;
            self.db.replace_managed_paths(task_id, &managed)?;
            if matches!(row.status, TaskState::Completed | TaskState::Seeding) && added_new {
                row.generation = row.generation.saturating_add(1);
                row.status = TaskState::Running;
                row.phase = "downloading".to_string();
                restart_monitor_gen = Some((row.generation, handle_id));
            }
        } else {
            meta.bt_handle_id = None;
            if matches!(row.status, TaskState::Completed | TaskState::Seeding) && added_new {
                row.generation = row.generation.saturating_add(1);
                row.status = TaskState::Queued;
                row.phase = "queued".to_string();
                spawn_runner_gen = Some(row.generation);
            }
        }
        row.meta_json = serde_json::to_string(&meta)?;
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        if let Some((task_gen, handle_id)) = restart_monitor_gen {
            self.spawn_bt_monitor(task_id.to_string(), task_gen, handle_id);
        } else if let Some(task_gen) = spawn_runner_gen {
            self.spawn_task_runner(task_id.to_string(), task_gen, false);
        }
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        Ok(view)
    }

    pub async fn bt_stop_seeding(&self, task_id: &str) -> LoomiResult<TaskView> {
        let mut row = self.require_task(task_id)?;
        if row.protocol != ProtocolKind::Bt || row.status != TaskState::Seeding {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                "bt.stop_seeding is only valid for tasks currently seeding",
            ));
        }
        let meta = parse_meta(&row.meta_json);
        if let Some(handle_id) = meta.bt_handle_id {
            let bt = self.bt_engine().await?;
            bt.stop_seeding(handle_id).await?;
        }
        row.status = TaskState::Completed;
        row.phase = "completed".to_string();
        row.speed_bps = 0;
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        Ok(view)
    }

    // ---------------- share sessions ----------------

    pub async fn share_open(
        &self,
        url: &str,
        access_code: Option<&str>,
        account_id: Option<&str>,
    ) -> LoomiResult<ShareOpenView> {
        self.share_open_with_handoff(url, access_code, account_id, None)
            .await
    }
    pub async fn share_open_with_handoff(
        &self,
        url: &str,
        access_code: Option<&str>,
        account_id: Option<&str>,
        handoff: Option<HandoffContext>,
    ) -> LoomiResult<ShareOpenView> {
        let Some(matched) = self.plugins.match_url(url).await? else {
            return Err(LoomiError::new(
                ErrorCode::UnsupportedHost,
                "no enabled plugin matches this share URL",
            ));
        };
        let eff_account = match account_id {
            Some(a) => Some(a.to_string()),
            None => self
                .accounts
                .get_default_for_provider(&matched.provider_id)?
                .map(|r| r.account_id),
        };
        let hint_code = access_code.or(matched.access_code_hint.as_deref());
        match self
            .shares
            .open_with_handoff(
                &matched.provider_id,
                url,
                hint_code,
                eff_account.as_deref(),
                handoff.clone(),
            )
            .await
        {
            Ok(view) => Ok(view),
            Err(err) if err.code == ErrorCode::AuthExpired => {
                if let Some(ref aid) = eff_account {
                    self.accounts
                        .ensure_fresh_token_with_credit(
                            &matched.provider_id,
                            aid,
                            true,
                            handoff.as_ref().and_then(|h| h.credit_key.as_deref()),
                        )
                        .await?;
                    self.shares
                        .open_with_handoff(
                            &matched.provider_id,
                            url,
                            hint_code,
                            Some(aid.as_str()),
                            handoff,
                        )
                        .await
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    pub async fn share_list_dir(
        &self,
        session_id: &str,
        parent_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> LoomiResult<ShareListDirView> {
        self.shares
            .list_dir(session_id, parent_id, cursor, limit)
            .await
    }

    pub async fn share_close(&self, session_id: &str) -> LoomiResult<()> {
        self.shares.close(session_id).await
    }

    // ---------------- tasks CRUD & control ----------------

    /// CLI downloads use the same recoverable, encrypted HTTP task sources as the API.
    pub async fn create_fetch_task(
        self: &Arc<Self>,
        req: CreateTaskRequest,
    ) -> LoomiResult<CreateTaskResponse> {
        self.create_task(req).await
    }

    pub async fn create_task(
        self: &Arc<Self>,
        mut req: CreateTaskRequest,
    ) -> LoomiResult<CreateTaskResponse> {
        // Strictly enforce mutually exclusive 4-way source selection (`spec.md` §4.2).
        let sources_set = usize::from(req.url.as_deref().is_some_and(|s| !s.trim().is_empty()))
            + usize::from(
                req.torrent_file_path
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
            )
            + usize::from(
                req.share_session_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
            )
            + usize::from(
                req.inspect_token
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
            );
        if sources_set != 1 {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "exactly one of url, torrentFilePath, shareSessionId, or inspectToken is required",
            ));
        }

        if let Some(ref sel) = req.selected_file_indices
            && sel.is_empty()
        {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "selectedFileIndices must not be empty",
            ));
        }
        let is_multi_file = req
            .selected_file_indices
            .as_ref()
            .is_some_and(|v| v.len() > 1)
            || req.entry_ids.as_ref().is_some_and(|v| v.len() > 1);
        if is_multi_file && (req.filename.is_some() || req.expected_checksum.is_some()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "filename and expectedChecksum are forbidden for multi-file tasks",
            ));
        }

        let settings = self.get_settings();
        let save_dir = req
            .save_dir
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(settings.download_dir);

        let mut pre_seeded_files: Option<Vec<TaskFileEntry>> = None;
        let mut inherited_handoff = None;
        let mut inherited_access_code: Option<String> = None;
        let mut headers = EncryptedTaskHeaders {
            headers: req.headers,
            cookies: req.cookies,
            ..Default::default()
        };
        let (protocol, provider_id, source_url, share_session_id, initial_meta) =
            if let Some(ref url_raw) = req.url {
                let u = url_raw.trim();
                if u.to_ascii_lowercase().starts_with("magnet:") {
                    (
                        ProtocolKind::Bt,
                        None,
                        Some(u.to_string()),
                        None,
                        TaskMeta::default(),
                    )
                } else {
                    let parsed = validate_http_url_syntax(u, self.allow_loopback)?;
                    if !crate::detect::is_download_url(&parsed)
                        && let Some(matched) = self.plugins.match_url(u).await?
                    {
                        inherited_access_code =
                            matched.access_code_hint.filter(|s| !s.trim().is_empty());
                        (
                            ProtocolKind::Plugin,
                            Some(matched.provider_id),
                            Some(u.to_string()),
                            None,
                            TaskMeta {
                                entry_ids: req.entry_ids.clone(),
                                ..Default::default()
                            },
                        )
                    } else {
                        // Reject disabled plugin hosts explicitly rather than treating them as raw HTTP.
                        let det = self
                            .detect(&DetectRequest {
                                urls: vec![u.to_string()],
                                probe: false,
                                ..Default::default()
                            })
                            .await?;
                        if let Some(item) = det.items.first()
                            && item.kind == crate::models::DetectKind::UnsupportedHost
                        {
                            let mut err = LoomiError::new(
                                ErrorCode::UnsupportedHost,
                                "host is unsupported or its plugin is disabled",
                            );
                            if let Some(ref r) = item.reason {
                                err = err.with_detail("reason", serde_json::json!(r));
                            }
                            return Err(err);
                        }
                        let lower = u.split('?').next().unwrap_or(u).to_ascii_lowercase();
                        let proto = if lower.ends_with(".torrent") {
                            ProtocolKind::Bt
                        } else if lower.ends_with(".m3u8") {
                            ProtocolKind::Hls
                        } else if lower.ends_with(".mpd") {
                            ProtocolKind::Dash
                        } else {
                            ProtocolKind::Http
                        };
                        (proto, None, Some(u.to_string()), None, TaskMeta::default())
                    }
                }
            } else if let Some(ref tp) = req.torrent_file_path {
                // Validate local .torrent upfront (57 missing / 13 corrupt or >20 MiB).
                let _ = BtEngine::read_local_torrent_bytes(Path::new(tp))?;
                (
                    ProtocolKind::Bt,
                    None,
                    None,
                    None,
                    TaskMeta {
                        torrent_file_path: Some(tp.clone()),
                        ..Default::default()
                    },
                )
            } else if let Some(ref tok) = req.inspect_token {
                // Validate inspectToken upfront (49 expired/closed / 57 unknown), matching shareSessionId.
                self.bt_engine().await?.validate_inspect_token(tok).await?;
                (
                    ProtocolKind::Bt,
                    None,
                    None,
                    None,
                    TaskMeta {
                        inspect_token: Some(tok.clone()),
                        ..Default::default()
                    },
                )
            } else {
                let Some(sid) = req.share_session_id.clone() else {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "shareSessionId is required for share-session tasks",
                    ));
                };
                let snap = self.shares.get(&sid).await?;
                if snap.account_id.is_some() {
                    if req.account_id.is_some() && req.account_id != snap.account_id {
                        return Err(LoomiError::new(
                            ErrorCode::InvalidArgument,
                            "accountId differs from share session",
                        ));
                    }
                    req.account_id = snap.account_id.clone();
                }
                inherited_access_code = snap.access_code.clone();
                inherited_handoff = snap.handoff.clone();
                headers.share_meta = Some(snap.share_meta);
                let mut entry_tokens = BTreeMap::new();
                let mut entry_names = BTreeMap::new();
                let chosen_entries: Vec<_> = match req.entry_ids.as_ref() {
                    Some(ids) if !ids.is_empty() => snap
                        .entries
                        .iter()
                        .filter(|e| !e.is_dir && ids.contains(&e.entry_id))
                        .cloned()
                        .collect(),
                    _ => snap.entries.iter().filter(|e| !e.is_dir).cloned().collect(),
                };
                if req.entry_ids.as_ref().is_some_and(|v| !v.is_empty())
                    && chosen_entries.is_empty()
                {
                    return Err(LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        "none of the requested entryIds exist as files in this shareSession",
                    ));
                }
                let task_files: Vec<TaskFileEntry> = chosen_entries
                    .into_iter()
                    .enumerate()
                    .map(|(i, e)| {
                        if let Some(tok) = e.fs_id.clone() {
                            entry_tokens.insert(e.entry_id.clone(), tok);
                        }
                        entry_names.insert(e.entry_id.clone(), e.name);
                        TaskFileEntry {
                            file_index: i as u32,
                            entry_id: e.entry_id,
                            rel_path: e.rel_path,
                            size_bytes: e.size_bytes,
                            downloaded_bytes: 0,
                            status: "pending".to_string(),
                            error_code: None,
                            error_message: None,
                        }
                    })
                    .collect();
                pre_seeded_files = Some(task_files);
                (
                    ProtocolKind::Plugin,
                    Some(snap.provider_id),
                    Some(snap.share_url),
                    Some(sid),
                    TaskMeta {
                        entry_ids: req.entry_ids.clone(),
                        share_id: Some(snap.share_id),
                        entry_tokens,
                        entry_names,
                        ..Default::default()
                    },
                )
            };

        // Direct creation and share sessions must cross the same persistence boundary.
        let mut source_url = source_url;
        let mut meta = initial_meta;
        if source_url
            .as_deref()
            .is_some_and(|url| private_task_source(protocol, url))
        {
            headers.source_url = source_url.take();
        }
        meta.redirect_header_allowlist = req
            .redirect_header_allowlist
            .iter()
            .map(|domain| {
                crate::ssrf::validate_domain_entry(domain, self.allow_loopback).map_err(|_| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "invalid redirectHeaderAllowlist",
                    )
                })
            })
            .collect::<LoomiResult<_>>()?;
        meta.stream_quality = req.stream_quality;
        meta.selected_file_indices = req.selected_file_indices;
        meta.max_connections = req
            .max_connections
            .map(|n| n.clamp(1, MAX_CONNECTIONS_LIMIT));

        // Encrypt sensitive task access code (falling back to session snapshot code) and headers.
        let effective_access_code = req
            .access_code
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| inherited_access_code.as_deref().filter(|s| !s.is_empty()));
        let access_code_enc = effective_access_code
            .map(|s| self.vault.encrypt_secret(s))
            .transpose()?;
        let request_headers_enc = self.encrypt_task_headers(&headers)?;

        // Resolve account binding for plugin tasks.
        let (account_id, initial_status) = if protocol == ProtocolKind::Plugin {
            let pid = provider_id.as_deref().unwrap_or("");
            let plugin_opt = self.plugins.get_plugin(pid).await?;
            if let Some(ref p) = plugin_opt {
                meta.cached_plugin_auth_methods = Some(p.auth_methods.clone());
            }
            let needs_login = plugin_opt
                .as_ref()
                .is_some_and(|p| !p.auth_methods.contains(&AuthMethod::None));
            let supports_login = plugin_opt
                .as_ref()
                .is_some_and(|p| p.auth_methods.iter().any(|m| *m != AuthMethod::None));
            if !needs_login {
                if let Some(ref explicit_aid) = req.account_id {
                    let rec = self.accounts.get(explicit_aid)?;
                    if rec.provider_id != pid {
                        return Err(LoomiError::new(
                            ErrorCode::InvalidArgument,
                            "accountId belongs to a different provider",
                        ));
                    }
                    let st = if rec.status == AccountStatus::Expired {
                        TaskState::AwaitingLogin
                    } else {
                        TaskState::Queued
                    };
                    (Some(explicit_aid.clone()), st)
                } else if supports_login
                    && share_session_id.is_none()
                    && let Some(def) = self.accounts.get_default_for_provider(pid)?
                {
                    let st = if def.status == AccountStatus::Expired {
                        TaskState::AwaitingLogin
                    } else {
                        TaskState::Queued
                    };
                    (Some(def.account_id), st)
                } else {
                    (None, TaskState::Queued)
                }
            } else if let Some(ref explicit_aid) = req.account_id {
                let rec = self.accounts.get(explicit_aid)?;
                if rec.provider_id != pid {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "accountId belongs to a different provider",
                    ));
                }
                if rec.status == AccountStatus::Expired {
                    (Some(explicit_aid.clone()), TaskState::AwaitingLogin)
                } else {
                    (Some(explicit_aid.clone()), TaskState::Queued)
                }
            } else if let Some(def) = self.accounts.get_default_for_provider(pid)? {
                let st = if def.status == AccountStatus::Expired {
                    TaskState::AwaitingLogin
                } else {
                    TaskState::Queued
                };
                (Some(def.account_id), st)
            } else {
                (None, TaskState::AwaitingLogin)
            }
        } else {
            (req.account_id, TaskState::Queued)
        };

        let now = now_rfc3339();
        let task_id = format!("t-{}", uuid::Uuid::new_v4());
        let row = TaskRow {
            id: task_id.clone(),
            generation: 1,
            protocol,
            provider_id: provider_id.clone(),
            account_id,
            source_url,
            share_session_id,
            access_code_enc,
            request_headers_enc,
            save_dir: save_dir.clone(),
            filename_override: req.filename,
            expected_checksum_json: req
                .expected_checksum
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
            client_ref: req.client_ref,
            batch_id: req.batch_id,
            status: initial_status,
            phase: initial_status.as_str().to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            speed_bps: 0,
            seed_after_complete: req.seed_after_complete,
            allow_staging: req.allow_staging,
            staging_reconcile_required: false,
            no_resume: false,
            partial_success: false,
            error_code: None,
            error_message: None,
            retryable: false,
            meta_json: serde_json::to_string(&meta)?,
            created_at: now.clone(),
            updated_at: now,
        };
        self.db.insert_task(&row)?;
        if let Some(ref files) = pre_seeded_files {
            self.db.replace_task_files(&row.id, files)?;
        }
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view),
        });

        if let Some(handoff) = inherited_handoff {
            self.task_handoffs
                .entry(task_id.clone())
                .or_default()
                .handoff = handoff;
        }
        if initial_status == TaskState::Queued {
            self.spawn_task_runner(task_id.clone(), 1, false);
        }

        Ok(CreateTaskResponse {
            task_id,
            generation: 1,
            protocol,
            provider_id,
            status: initial_status,
            save_dir,
        })
    }

    pub fn get_task(&self, task_id: &str) -> LoomiResult<TaskView> {
        let row = self.require_task(task_id)?;
        self.build_task_view(&row)
    }

    pub fn list_tasks(
        &self,
        cursor: Option<&str>,
        limit: Option<usize>,
        batch_id: Option<&str>,
        status: Option<TaskState>,
    ) -> LoomiResult<TaskListView> {
        let page = self.db.list_tasks_page(cursor, limit, batch_id, status)?;
        let mut items = Vec::with_capacity(page.items.len());
        for row in &page.items {
            items.push(self.build_task_view(row)?);
        }
        Ok(TaskListView {
            items,
            next_cursor: page.next_cursor,
        })
    }

    /// Rejects stale asynchronous callbacks whose `generation` does not match the current row (`56`).
    pub fn report_progress_guarded(
        &self,
        task_id: &str,
        generation: u64,
        phase: &str,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        speed_bps: u64,
        active_connections: u32,
    ) -> LoomiResult<()> {
        self.report_progress_guarded_inner(
            task_id,
            generation,
            phase,
            downloaded_bytes,
            total_bytes,
            speed_bps,
            active_connections,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn report_progress_guarded_inner(
        &self,
        task_id: &str,
        generation: u64,
        phase: &str,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        speed_bps: u64,
        active_connections: u32,
        force_emit: bool,
    ) -> LoomiResult<()> {
        let entering_muxing = if phase == "muxing" {
            let Some(cur) = self.db.get_task(task_id)? else {
                return Err(LoomiError::new(ErrorCode::TaskNotFound, "task not found"));
            };
            if cur.generation != generation {
                return Err(LoomiError::new(
                    ErrorCode::StaleGeneration,
                    format!("stale generation {generation} != {}", cur.generation),
                ));
            }
            cur.status != TaskState::Muxing
        } else {
            false
        };
        let next_status = entering_muxing.then_some(TaskState::Muxing);
        let now = now_rfc3339();
        if !self.db.update_task_progress_if_gen(
            task_id,
            generation,
            downloaded_bytes,
            total_bytes,
            speed_bps,
            phase,
            next_status,
            &now,
        )? {
            return match self.db.get_task(task_id)? {
                None => Err(LoomiError::new(ErrorCode::TaskNotFound, "task not found")),
                Some(cur) => Err(LoomiError::new(
                    ErrorCode::StaleGeneration,
                    format!("stale generation {generation} != {}", cur.generation),
                )),
            };
        }
        if entering_muxing
            && let Some(latest) = self.db.get_task(task_id)?
            && latest.generation == generation
        {
            let view = self.build_task_view(&latest)?;
            self.events.emit(EngineEvent::TaskUpdated {
                task: Box::new(view),
            });
        }
        self.events.emit_progress_throttled(
            ProgressPayload {
                task_id: task_id.to_string(),
                generation,
                phase: phase.to_string(),
                downloaded_bytes,
                total_bytes,
                speed_bps,
                active_connections,
                segments_done: None,
                segments_total: None,
                files: None,
            },
            phase == "muxing" || force_emit,
        );
        Ok(())
    }

    /// Persists `no_resume = true` immediately for the active task generation without overwriting other columns.
    fn mark_no_resume_guarded(&self, task_id: &str, generation: u64) -> LoomiResult<()> {
        let now = now_rfc3339();
        if !self
            .db
            .mark_task_no_resume_if_gen(task_id, generation, &now)?
        {
            return Ok(());
        }
        if let Some(latest) = self.db.get_task(task_id)?
            && latest.generation == generation
        {
            let view = self.build_task_view(&latest)?;
            self.events.emit(EngineEvent::TaskUpdated {
                task: Box::new(view),
            });
        }
        Ok(())
    }

    pub async fn pause_tasks(&self, task_ids: &[String]) -> BatchResult {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for id in task_ids {
            match self.pause_one(id).await {
                Ok(_) => succeeded.push(id.clone()),
                Err(err) => failed.push(BatchFailedItem {
                    id: id.clone(),
                    code: err.code.code_str().to_string(),
                    message: err.message,
                }),
            }
        }
        BatchResult { succeeded, failed }
    }

    pub async fn pause_one(&self, task_id: &str) -> LoomiResult<TaskView> {
        let mut row = self.require_task(task_id)?;
        if !row.status.can_pause() {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                format!("cannot pause task in state '{}'", row.status.as_str()),
            ));
        }
        if row.status == TaskState::Staging {
            row.staging_reconcile_required = true;
        }
        row.generation = row.generation.saturating_add(1);
        row.status = TaskState::Paused;
        row.phase = "paused".to_string();
        row.speed_bps = 0;
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        if let Some((_, handle)) = self.running.remove(task_id) {
            handle.cancel.cancel();
        }
        if let Some(mut slot) = self.task_handoffs.get_mut(task_id) {
            slot.restart_confirmed_entries.clear();
        }
        let meta = parse_meta(&row.meta_json);
        if let Some(hid) = meta.bt_handle_id
            && let Some(bt) = self.bt.get()
        {
            let _ = bt.pause_task(hid).await;
        }
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        Ok(view)
    }

    pub async fn cancel_tasks(&self, task_ids: &[String]) -> BatchResult {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for id in task_ids {
            match self.cancel_one(id).await {
                Ok(_) => succeeded.push(id.clone()),
                Err(err) => failed.push(BatchFailedItem {
                    id: id.clone(),
                    code: err.code.code_str().to_string(),
                    message: err.message,
                }),
            }
        }
        BatchResult { succeeded, failed }
    }

    pub async fn cancel_one(&self, task_id: &str) -> LoomiResult<TaskView> {
        let mut row = self.require_task(task_id)?;
        if row.status.is_terminal() {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                format!(
                    "cannot cancel task in terminal state '{}'",
                    row.status.as_str()
                ),
            ));
        }
        let unsettled = row.status == TaskState::Staging || row.staging_reconcile_required;
        row.generation = row.generation.saturating_add(1);
        row.status = TaskState::Cancelled;
        row.phase = "cancelled".to_string();
        row.speed_bps = 0;
        row.allow_staging = false;
        row.staging_reconcile_required = false;
        let mut meta = parse_meta(&row.meta_json);
        let pending_batch = meta
            .staging_batch_key
            .clone()
            .filter(|_| unsettled && meta.staged_ref.is_none());
        clear_transient_plugin_resolution(&mut meta);
        row.meta_json = serde_json::to_string(&meta)?;
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        if let Some((_, handle)) = self.running.remove(task_id) {
            handle.cancel.cancel();
            wait_handles_exit(vec![handle]).await;
        }
        self.task_handoffs.remove(task_id);
        self.captcha.remove_by_task(task_id);
        if let Some(hid) = meta.bt_handle_id
            && let Some(bt) = self.bt.get()
        {
            let _ = bt.pause_task(hid).await;
        }
        self.staging.settle_for_task(task_id).await?;
        if let (Some(batch), Some(provider), Some(account)) = (
            pending_batch,
            row.provider_id.as_deref(),
            row.account_id.as_deref(),
        ) {
            self.staging
                .retain_unverified_batch(task_id, provider, account, &batch)
                .await?;
        }
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        Ok(view)
    }

    pub async fn resume_tasks(
        self: &Arc<Self>,
        task_ids: &[String],
        confirm_restart: bool,
        new_save_dir: Option<&str>,
        new_access_code: Option<&str>,
    ) -> LoomiResult<BatchResult> {
        if task_ids.len() > 1 && (new_save_dir.is_some() || new_access_code.is_some()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "newSaveDir and newAccessCode are only allowed for single-task resume",
            ));
        }
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for id in task_ids {
            match self
                .resume_one(id, confirm_restart, new_save_dir, new_access_code)
                .await
            {
                Ok(_) => succeeded.push(id.clone()),
                Err(err) => failed.push(BatchFailedItem {
                    id: id.clone(),
                    code: err.code.code_str().to_string(),
                    message: err.message,
                }),
            }
        }
        Ok(BatchResult { succeeded, failed })
    }

    pub async fn resume_one(
        self: &Arc<Self>,
        task_id: &str,
        confirm_restart: bool,
        new_save_dir: Option<&str>,
        new_access_code: Option<&str>,
    ) -> LoomiResult<TaskView> {
        let mut row = self.require_task(task_id)?;
        if !row.status.can_resume() {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                format!("cannot resume task in state '{}'", row.status.as_str()),
            ));
        }
        if row.no_resume && !confirm_restart && new_save_dir.is_none() {
            return Err(LoomiError::new(
                ErrorCode::RestartConfirmRequired,
                "non-resumable transfer requires confirmRestart=true",
            ));
        }

        let was_cancelled = row.status == TaskState::Cancelled;
        // Re-check preconditions for cancelled or plugin tasks so gates are never bypassed.
        if row.protocol == ProtocolKind::Plugin
            && let Some(ref pid) = row.provider_id
        {
            let plugin = self.plugins.get_plugin(pid).await?.ok_or_else(|| {
                LoomiError::new(ErrorCode::UnsupportedHost, "plugin uninstalled")
                    .with_detail("reason", serde_json::json!("plugin_uninstalled"))
            })?;
            if !plugin.enabled {
                return Err(
                    LoomiError::new(ErrorCode::UnsupportedHost, "plugin disabled")
                        .with_detail("reason", serde_json::json!("plugin_disabled")),
                );
            }
            if !plugin.auth_methods.contains(&AuthMethod::None) && row.account_id.is_none() {
                if let Some(def) = self.accounts.get_default_for_provider(pid)? {
                    row.account_id = Some(def.account_id);
                } else {
                    return Err(LoomiError::new(
                        ErrorCode::LoginRequired,
                        "login required before resuming task",
                    ));
                }
            }
            if was_cancelled {
                row.allow_staging = false;
            }
        }

        if let Some(dir) = new_save_dir {
            if dir.trim().is_empty() {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "newSaveDir must not be empty",
                ));
            }
            // Remove partial `.loomi-part` and `.loomi-stream-*` artifacts from the old full directory.
            HttpDownloader::cleanup_part_files(Path::new(&row.save_dir), &row.id, "0");
            for f in self.db.list_task_files(&row.id)? {
                HttpDownloader::cleanup_part_files(Path::new(&row.save_dir), &row.id, &f.entry_id);
            }
            let old_stream_dir =
                Path::new(&row.save_dir).join(format!(".loomi-stream-{}", sanitize_key(&row.id)));
            if old_stream_dir.is_dir() {
                let _ = std::fs::remove_dir_all(&old_stream_dir);
            }
            if row.protocol == ProtocolKind::Bt {
                let mut meta = parse_meta(&row.meta_json);
                if let Some(hid) = meta.bt_handle_id.take()
                    && let Some(bt) = self.bt.get()
                {
                    let _ = bt.remove_task(hid, meta.info_hash.as_deref()).await;
                }
                row.meta_json = serde_json::to_string(&meta)?;
            }
            row.save_dir = dir.trim().to_string();
            row.downloaded_bytes = 0;
            row.no_resume = false;
        }
        if let Some(code) = new_access_code {
            if code.trim().is_empty() {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "newAccessCode must not be empty",
                ));
            }
            let mut meta = parse_meta(&row.meta_json);
            // A new code invalidates share credentials, not the cloud writes
            // already made for this task or the order of its selected entries.
            clear_resolved_sources(&mut meta);
            meta.legacy_share_meta = None;
            if row.protocol == ProtocolKind::Plugin {
                let mut headers = self.decrypt_task_headers(&row)?;
                if headers.share_meta.take().is_some() {
                    row.request_headers_enc = self.encrypt_task_headers(&headers)?;
                }
            }
            meta.reopen_share = row.protocol == ProtocolKind::Plugin;
            if let Some(mut slot) = self.task_handoffs.get_mut(task_id) {
                slot.pending_open_share = None;
                slot.resolved_sources.clear();
            }
            row.meta_json = serde_json::to_string(&meta)?;
            row.access_code_enc = Some(self.vault.encrypt_secret(code.trim())?);
        }
        let mut restart_entries = BTreeSet::new();
        if confirm_restart {
            row.no_resume = false;
            if row.protocol == ProtocolKind::Plugin {
                let files = self.db.list_task_files(task_id)?;
                if files.is_empty() {
                    // The sole synthetic entry for a pre-listing direct handoff.
                    restart_entries.insert("0".to_owned());
                } else {
                    restart_entries.extend(
                        pending_files(&files)
                            .iter()
                            .map(|file| file.entry_id.clone()),
                    );
                }
            }
        }

        row.generation = row.generation.saturating_add(1);
        let next_gen = row.generation;
        row.status = TaskState::Queued;
        row.phase = "queued".to_string();
        row.error_code = None;
        row.error_message = None;
        row.retryable = false;
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        if !restart_entries.is_empty() {
            self.task_handoffs
                .entry(task_id.to_owned())
                .or_default()
                .restart_confirmed_entries = restart_entries;
        }
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        self.spawn_task_runner(task_id.to_string(), next_gen, confirm_restart);
        Ok(view)
    }

    pub async fn remove_tasks(&self, task_ids: &[String], delete_files: bool) -> BatchResult {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for id in task_ids {
            match self.remove_one(id, delete_files).await {
                Ok(_) => succeeded.push(id.clone()),
                Err(err) => failed.push(BatchFailedItem {
                    id: id.clone(),
                    code: err.code.code_str().to_string(),
                    message: err.message,
                }),
            }
        }
        BatchResult { succeeded, failed }
    }

    pub async fn remove_one(
        &self,
        task_id: &str,
        delete_files: bool,
    ) -> LoomiResult<RemoveTaskResult> {
        let row = self.require_task(task_id)?;
        // Cancel active handles and settle staging before removing record (even for failed tasks).
        if let Some((_, handle)) = self.running.remove(task_id) {
            handle.cancel.cancel();
            wait_handles_exit(vec![handle]).await;
        }
        self.task_handoffs.remove(task_id);
        self.captcha.remove_by_task(task_id);
        let meta = parse_meta(&row.meta_json);
        if let Some(hid) = meta.bt_handle_id
            && let Some(bt) = self.bt.get()
        {
            let _ = bt.remove_task(hid, meta.info_hash.as_deref()).await;
        }
        let _ = self.staging.settle_for_task(task_id).await;

        let mut deleted_files_count = 0usize;
        if delete_files {
            let save_dir = Path::new(&row.save_dir);
            // 1. Delete this task's own TransferOutput files if not shared with another task.
            for out in self.db.list_task_outputs(task_id)? {
                if !self
                    .db
                    .is_path_referenced_by_other_task(task_id, &out.abs_path)?
                {
                    let p = Path::new(&out.abs_path);
                    if p.is_file() && std::fs::remove_file(p).is_ok() {
                        deleted_files_count += 1;
                    }
                    cleanup_empty_parents_strictly_inside(p.parent(), save_dir);
                }
            }
            // 2. Delete this task's own unfinished BT managedPaths if not referenced by another task.
            for mp in self.db.list_managed_paths(task_id)? {
                if !self.db.is_path_referenced_by_other_task(task_id, &mp)? {
                    let p = Path::new(&mp);
                    if p.is_file() && std::fs::remove_file(p).is_ok() {
                        deleted_files_count += 1;
                    }
                    cleanup_empty_parents_strictly_inside(p.parent(), save_dir);
                }
            }
            // 3. Delete this task's own `.loomi-part` / `.meta` (all entries) & stream cache dir only.
            let mut part_ids = vec!["0".to_string()];
            for f in self.db.list_task_files(task_id)? {
                if f.entry_id != "0" {
                    part_ids.push(f.entry_id);
                }
            }
            for eid in part_ids {
                let part = HttpDownloader::part_file_path(save_dir, &row.id, &eid);
                if part.is_file() && std::fs::remove_file(&part).is_ok() {
                    deleted_files_count += 1;
                }
                let _ = std::fs::remove_file(HttpDownloader::meta_file_path(&part));
            }
            let stream_dir = save_dir.join(format!(".loomi-stream-{}", sanitize_key(&row.id)));
            if stream_dir.is_dir() {
                let _ = std::fs::remove_dir_all(&stream_dir);
            }
        }

        self.db.delete_task(task_id)?;
        self.events.clear_task_throttle(task_id);
        Ok(RemoveTaskResult {
            removed_id: task_id.to_string(),
            deleted_files_count,
        })
    }

    pub async fn switch_account(
        self: &Arc<Self>,
        task_id: &str,
        target_account_id: &str,
    ) -> LoomiResult<TaskView> {
        let mut row = self.require_task(task_id)?;
        if row.protocol != ProtocolKind::Plugin || row.status.is_terminal() {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                "switch_account is only allowed on non-terminal netdisk plugin tasks",
            ));
        }
        let pid = row.provider_id.clone().ok_or_else(|| {
            LoomiError::new(
                ErrorCode::InvalidStateTransition,
                "task has no associated provider",
            )
        })?;
        let plugin = self.plugins.get_plugin(&pid).await?;
        if plugin.is_some_and(|p| {
            p.auth_methods.len() == 1 && p.auth_methods.contains(&AuthMethod::None)
        }) {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                "anonymous provider tasks do not support switch_account",
            ));
        }
        let target = self.accounts.get(target_account_id)?;
        if target.provider_id != pid {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "target account belongs to a different provider",
            ));
        }

        if let Some((_, handle)) = self.running.remove(task_id) {
            handle.cancel.cancel();
            wait_handles_exit(vec![handle]).await;
        }
        self.task_handoffs.remove(task_id);
        self.captcha.remove_by_task(task_id);
        // Settle any active staging belonging to the previous account before switching.
        let _ = self.staging.settle_for_task(task_id).await;

        let mut meta = parse_meta(&row.meta_json);
        clear_transient_plugin_resolution(&mut meta);
        row.meta_json = serde_json::to_string(&meta)?;
        row.generation = row.generation.saturating_add(1);
        let next_gen = row.generation;
        row.account_id = Some(target_account_id.to_string());
        row.allow_staging = false;
        row.staging_reconcile_required = false;
        row.status = TaskState::Queued;
        row.phase = "queued".to_string();
        row.error_code = None;
        row.error_message = None;
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        self.spawn_task_runner(task_id.to_string(), next_gen, false);
        Ok(view)
    }

    // ---------------- staging confirmation ----------------

    pub async fn confirm_staging(
        self: &Arc<Self>,
        task_id: &str,
        allow: bool,
        remember_for_account: bool,
    ) -> LoomiResult<TaskView> {
        StagingCoordinator::validate_confirm_args(allow, remember_for_account)?;
        let mut row = self.require_task(task_id)?;
        if row.status != TaskState::AwaitingStagingConfirm {
            return Err(LoomiError::new(
                ErrorCode::InvalidStateTransition,
                "task is not awaiting staging confirmation",
            ));
        }
        if !allow {
            row.status = TaskState::Paused;
            row.phase = "paused".to_string();
            row.allow_staging = false;
            row.generation = row.generation.saturating_add(1);
            row.updated_at = now_rfc3339();
            self.db.update_task(&row)?;
            if let Some(mut slot) = self.task_handoffs.get_mut(task_id) {
                slot.restart_confirmed_entries.clear();
            }
            let view = self.build_task_view(&row)?;
            self.events.emit(EngineEvent::TaskUpdated {
                task: Box::new(view.clone()),
            });
            return Ok(view);
        }

        if remember_for_account && let Some(ref aid) = row.account_id {
            let _ = self.accounts.set_staging_policy(aid, true);
        }
        row.allow_staging = true;
        row.generation = row.generation.saturating_add(1);
        let next_gen = row.generation;
        row.status = TaskState::Queued;
        row.phase = "queued".to_string();
        row.updated_at = now_rfc3339();
        self.db.update_task(&row)?;
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        self.spawn_task_runner(task_id.to_string(), next_gen, false);
        Ok(view)
    }

    pub fn staging_list(
        &self,
        status: Option<StagingNoticeStatus>,
        provider_id: Option<&str>,
        account_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> LoomiResult<StagingListView> {
        self.staging
            .list(status, provider_id, account_id, cursor, limit)
    }

    pub fn staging_acknowledge(&self, notice_id: &str) -> LoomiResult<StagingNoticeView> {
        self.staging.acknowledge(notice_id)
    }

    // ---------------- captcha ----------------

    pub fn captcha_list(&self) -> Vec<crate::models::CaptchaChallengeView> {
        self.captcha.list_active()
    }

    pub async fn captcha_submit(
        self: &Arc<Self>,
        challenge_id: &str,
        code: &str,
    ) -> LoomiResult<CaptchaSubmitResult> {
        let mut payload = CaptchaSubmitPayload::default();
        payload.code = Some(code.into());
        self.captcha_submit_payload(challenge_id, payload).await
    }

    fn task_handoff(
        &self,
        row: &TaskRow,
        initial: &EncryptedTaskHeaders,
    ) -> LoomiResult<HandoffContext> {
        let mut h = self
            .task_handoffs
            .get(&row.id)
            .map(|s| s.handoff.clone())
            .unwrap_or_default();
        if h.cookies.is_none() {
            h.cookies = initial.cookies.clone();
        }
        for (k, v) in &initial.headers {
            if k.eq_ignore_ascii_case("user-agent") {
                h.user_agent.get_or_insert_with(|| v.clone());
            } else if k.eq_ignore_ascii_case("cookie") {
                h.cookies.get_or_insert_with(|| v.clone());
            } else if !h
                .extra_headers
                .keys()
                .any(|existing| existing.eq_ignore_ascii_case(k))
            {
                h.extra_headers.insert(k.clone(), v.clone());
            }
        }
        h.validate_no_crlf()?;
        Ok(h)
    }

    /// Submit an image code or ephemeral browser credentials for this task generation.
    pub async fn captcha_submit_payload(
        self: &Arc<Self>,
        challenge_id: &str,
        payload: CaptchaSubmitPayload,
    ) -> LoomiResult<CaptchaSubmitResult> {
        let (taken, browser, lock) = self.captcha.get_with_browser(challenge_id)?;
        let row = self.require_task(&taken.task_id)?;
        if row.generation != taken.generation || row.status != TaskState::AwaitingCaptcha {
            self.captcha.remove(challenge_id);
            return Err(LoomiError::new(
                ErrorCode::StaleGeneration,
                "captcha challenge no longer matches active task generation",
            ));
        }

        let code = payload.code.as_deref().unwrap_or_default().trim();
        let invalid = || {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                "missing or unsupported verification response",
            )
        };
        let direct = payload
            .direct_url
            .as_deref()
            .filter(|v| !v.trim().is_empty());
        let headers = self.decrypt_task_headers(&row)?;
        // Browser headers submitted with a manual link belong to that URL alone.
        let mut handoff = if direct.is_some() {
            let mut base = HandoffContext::default();
            // A manual destination may be unrelated to the share. Never forward
            // account cookies, custom credentials or a prior handoff's headers.
            for (key, value) in headers.headers {
                if key.eq_ignore_ascii_case("user-agent") {
                    base.user_agent = Some(value);
                } else if reqwest::header::HeaderName::from_bytes(key.as_bytes())
                    .is_ok_and(|name| crate::http_engine::is_safe_redirect_header(&name))
                {
                    base.extra_headers.insert(key, value);
                }
            }
            base
        } else {
            self.task_handoff(&row, &headers)?
        };
        if payload
            .direct_url
            .iter()
            .chain(&payload.cookies)
            .chain(&payload.user_agent)
            .chain(&payload.credit_key)
            .chain(payload.extra_headers.values())
            .any(|value| value.contains(['\r', '\n']))
        {
            return Err(invalid());
        }
        if taken.challenge_type == CaptchaChallengeType::ImageCode {
            if code.is_empty() || direct.is_some() {
                return Err(invalid());
            }
        } else {
            let provided = |value: &String| !value.trim().is_empty();
            let cookies = payload.cookies.as_ref().filter(|v| provided(v));
            let credit = payload.credit_key.as_ref().filter(|v| provided(v));
            let allows = |mode| taken.accepted_handoff_modes.contains(&mode);
            if direct.is_some() && !allows(HandoffMode::DirectUrl)
                || credit.is_some() && !allows(HandoffMode::CreditKey)
                || direct.is_none() && cookies.is_none() && credit.is_none()
                || direct.is_none()
                    && !allows(HandoffMode::Cookies)
                    && (cookies.is_some()
                        || payload
                            .extra_headers
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case("cookie")))
            {
                return Err(invalid());
            }
            for (key, value) in &payload.extra_headers {
                if key.eq_ignore_ascii_case("cookie") {
                    if provided(value) {
                        handoff.cookies = Some(value.clone());
                    }
                } else if key.eq_ignore_ascii_case("user-agent") {
                    if provided(value) {
                        handoff.user_agent = Some(value.clone());
                    }
                } else {
                    handoff
                        .extra_headers
                        .retain(|k, _| !k.eq_ignore_ascii_case(key));
                    handoff.extra_headers.insert(key.clone(), value.clone());
                }
            }
            if let Some(value) = cookies {
                handoff.cookies = Some(value.clone());
            }
            if let Some(value) = payload.user_agent.as_ref().filter(|v| provided(v)) {
                handoff.user_agent = Some(value.clone());
            }
            if let Some(value) = credit {
                handoff.credit_key = Some(value.clone());
            }
            handoff.validate_no_crlf()?;
        }
        let opening = taken.stage == CaptchaStage::OpenShare;
        let meta = parse_meta(&row.meta_json);
        let task_files = self.db.list_task_files(&row.id)?;
        let is_single_file =
            task_files.len() <= 1 && meta.entry_ids.as_ref().is_none_or(|v| v.len() <= 1);
        let entry_id = if opening && direct.is_some() {
            // A manual URL cannot replace an outstanding cloud reconciliation.
            if row.staging_reconcile_required {
                return Err(invalid());
            }
            open_handoff_target(&task_files, &meta)
                .ok_or_else(invalid)?
                .to_owned()
        } else {
            taken
                .entry_id
                .clone()
                .or_else(|| meta.entry_ids.as_ref().and_then(|v| v.first()).cloned())
                .unwrap_or_default()
        };
        let entry_row = task_files.iter().find(|e| e.entry_id == entry_id);
        let fs_id = meta
            .entry_tokens
            .get(&entry_id)
            .cloned()
            .unwrap_or_default();
        let staged_fid = meta.staged_fids.get(&entry_id).cloned().or_else(|| {
            if is_single_file {
                meta.staged_ref.clone()
            } else {
                None
            }
        });
        let size_bytes = entry_row.as_ref().and_then(|e| e.size_bytes);
        let rel_path = entry_row.as_ref().map(|e| e.rel_path.clone());
        let entry_name = meta.entry_names.get(&entry_id).cloned().or_else(|| {
            rel_path
                .as_deref()
                .and_then(|p| p.rsplit('/').next())
                .map(ToString::to_string)
        });
        // Consumers can submit the same challenge concurrently through pipe and REST.
        // Serialize the actual retry (including writes), then recheck the challenge.
        let _submit = lock
            .try_lock_owned()
            .map_err(|_| LoomiError::new(ErrorCode::StaleGeneration, "verification in progress"))?;
        self.captcha.get(challenge_id)?;
        let refresh_required = self
            .task_handoffs
            .get(&row.id)
            .is_some_and(|slot| slot.refresh_required);
        let resuming_staging = opening
            && !meta.reopen_share
            && !task_files.is_empty()
            && row.staging_reconcile_required;
        let retry_operation = refresh_required || resuming_staging;
        if retry_operation && direct.is_some() {
            return Err(invalid());
        }
        let access = row
            .access_code_enc
            .as_deref()
            .map(|blob| self.vault.decrypt_secret(blob))
            .transpose()?;
        let result = if retry_operation {
            let retry: LoomiResult<()> = async {
                if refresh_required {
                    let account = row.account_id.as_deref().ok_or_else(invalid)?;
                    self.accounts
                        .ensure_fresh_token_with_credit(
                            &taken.provider_id,
                            account,
                            true,
                            handoff.credit_key.as_deref(),
                        )
                        .await
                        .map_err(refresh_error)?;
                }
                if resuming_staging {
                    let mut pending = row.clone();
                    let mut meta = meta.clone();
                    let task_files = pending_files(&task_files);
                    let entries = task_entry_payload(&task_files, &meta);
                    let total = task_files.iter().filter_map(|file| file.size_bytes).sum();
                    self.stage_plugin_batch(
                        &mut pending,
                        &mut meta,
                        headers.share_meta.as_ref(),
                        &task_files,
                        &entries,
                        &handoff,
                        total,
                        &self.root_cancel,
                    )
                    .await?;
                }
                Ok(())
            }
            .await;
            retry.map(|_| serde_json::Value::Null)
        } else if let Some(url) = direct {
            let parsed =
                crate::ssrf::validate_challenge_url(url, self.allow_loopback).map_err(|_| {
                    LoomiError::new(ErrorCode::InvalidUrl, "directUrl requires a secure URL")
                })?;
            crate::ssrf::validate_parsed_url_and_dns(&parsed, self.allow_loopback).await?;
            Ok(serde_json::json!({"url":url,"preferServerFilename":!opening}))
        } else if opening {
            self.invoke_plugin_with_auth_retry(
                &taken.provider_id,
                "openShare",
                row.account_id.as_deref(),
                serde_json::json!({
                    "url":headers.source_url.as_ref().or(row.source_url.as_ref()),
                    "accessCode":access,
                    "shareId":meta.share_id,
                    "handoff":handoff
                }),
            )
            .await
        } else {
            self.invoke_plugin_with_auth_retry(
                &taken.provider_id,
                "resolveSource",
                row.account_id.as_deref(),
                serde_json::json!({
                    "shareId": meta.share_id,
                    "entryId": entry_id,
                    "stagedFid": staged_fid,
                    "stagingRef": meta.staged_ref,
                    "cloudDirName": meta.staging_cloud_dir_name,
                    "fsId": fs_id,
                    "entryName": entry_name,
                    "relPath": rel_path,
                    "sizeBytes": size_bytes,
                    "shareMeta": meta.share_meta(headers.share_meta.as_ref()),
                    "captchaId": taken.provider_captcha_id,
                    "captchaCode":code,"handoff":handoff,"accessCode":access,
                }),
            )
            .await
        };
        // Re-fetch and re-verify generation & state after awaiting plugin hook.
        let mut row = self.require_task(&taken.task_id)?;
        if row.generation != taken.generation || row.status != TaskState::AwaitingCaptcha {
            self.captcha.remove(challenge_id);
            return Err(LoomiError::new(
                ErrorCode::StaleGeneration,
                "captcha challenge expired or task changed while verifying code",
            ));
        }

        let mut retry_refresh = false;
        let ret = match result {
            Ok(ret) => ret,
            Err(err)
                if err.code == ErrorCode::CaptchaRequired
                    && err.details.contains_key("challengeType") =>
            {
                retry_refresh = err.details.get("refreshAuth").is_some_and(|v| v == true);
                let mut challenge = serde_json::to_value(err.details)?;
                challenge["status"] = serde_json::json!("captcha_required");
                challenge
            }
            Err(err) if err.code == ErrorCode::AuthExpired => {
                row.status = TaskState::AwaitingLogin;
                row.phase = "awaiting_login".into();
                row.updated_at = now_rfc3339();
                self.captcha.consume_after(challenge_id, || {
                    self.db.update_task_if_gen(&row, taken.generation)
                })?;
                self.task_handoffs.remove(&row.id);
                self.events.emit(EngineEvent::TaskUpdated {
                    task: Box::new(self.build_task_view(&row)?),
                });
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let source_hash = source_sha256(&ret).filter(|_| !opening);
        if let Some(hash) = source_hash {
            let mut meta = parse_meta(&row.meta_json);
            meta.remember_sha256(&entry_id, hash);
            row.meta_json = serde_json::to_string(&meta)?;
        }
        if ret.get("status").and_then(|v| v.as_str()) == Some("captcha_required") {
            let browser = crate::captcha::parse_browser_handoff_payload(&ret, self.allow_loopback)?;
            self.captcha.consume_after(challenge_id, || {
                if source_hash.is_some() {
                    self.db.update_task_if_gen(&row, taken.generation)
                } else {
                    Ok(true)
                }
            })?;
            {
                let mut slot = self.task_handoffs.entry(row.id.clone()).or_default();
                slot.handoff = handoff;
                slot.refresh_required = retry_refresh;
            }
            let new_cap = if let Some(browser) = browser {
                self.captcha.put_browser_handoff(
                    &row.id,
                    row.generation,
                    &taken.provider_id,
                    taken.entry_id,
                    taken.file_index,
                    taken.stage,
                    browser,
                )
            } else {
                self.captcha.put_for_entry(
                    &row.id,
                    row.generation,
                    &taken.provider_id,
                    ret.get("captchaId").and_then(|v| v.as_str()).unwrap_or(""),
                    Some(entry_id),
                    taken.file_index,
                    ret.get("imageBase64")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                )
            };
            if !self.is_current_gen(&row.id, row.generation) {
                self.captcha.remove(&new_cap.challenge_id);
                self.task_handoffs.remove(&row.id);
                return Err(LoomiError::new(
                    ErrorCode::StaleGeneration,
                    "task changed during verification",
                ));
            }
            self.events
                .emit(EngineEvent::CaptchaRequired(new_cap.clone()));
            return Ok(CaptchaSubmitResult {
                status: "retry".to_string(),
                task: None,
                challenge: Some(new_cap),
            });
        }

        let source = if retry_operation {
            None
        } else if opening && direct.is_none() {
            crate::share_session::parse_share_entries(&ret)?;
            None
        } else {
            let challenge = if direct.is_some() {
                Some(browser.ok_or_else(invalid)?)
            } else {
                None
            };
            let mut source = MemoryResolvedSource::parse(&ret, self.allow_loopback, challenge)?;
            if direct.is_some() {
                inject_browser_headers(&handoff, &mut source.headers);
            }
            Some(source)
        };
        row.generation = row.generation.saturating_add(1);
        let next_gen = row.generation;
        row.status = TaskState::Queued;
        row.phase = "queued".to_string();
        row.updated_at = now_rfc3339();
        self.captcha.consume_after(challenge_id, || {
            self.db.update_task_if_gen(&row, taken.generation)
        })?;
        {
            let mut slot = self.task_handoffs.entry(row.id.clone()).or_default();
            if !self.is_current_gen(&row.id, next_gen) {
                drop(slot);
                self.task_handoffs.remove(&row.id);
                return Err(LoomiError::new(
                    ErrorCode::StaleGeneration,
                    "task changed while resuming",
                ));
            }
            if direct.is_none() {
                slot.handoff = handoff;
            }
            slot.refresh_required = false;
            if let Some(source) = source {
                slot.resolved_sources.insert(entry_id, source);
            } else if !retry_operation {
                slot.pending_open_share = Some(Zeroizing::new(serde_json::to_string(&ret)?));
            }
        }
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        self.spawn_task_runner(row.id.clone(), next_gen, false);
        Ok(CaptchaSubmitResult {
            status: "accepted".to_string(),
            task: Some(view),
            challenge: None,
        })
    }

    pub async fn captcha_refresh(
        &self,
        challenge_id: &str,
    ) -> LoomiResult<crate::models::CaptchaChallengeView> {
        let existing = self.captcha.get(challenge_id)?;
        let row = self.require_task(&existing.task_id)?;
        if row.generation != existing.generation || row.status != TaskState::AwaitingCaptcha {
            self.captcha.remove(challenge_id);
            return Err(LoomiError::new(
                ErrorCode::StaleGeneration,
                "captcha challenge no longer matches active task generation",
            ));
        }
        if existing.challenge_type == CaptchaChallengeType::BrowserHandoff {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "browser verification must be completed in a browser",
            ));
        }
        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: existing.provider_id.clone(),
                hook: "refreshCaptcha".to_string(),
                account_id: row.account_id.clone(),
                payload: serde_json::json!({ "captchaId": existing.provider_captcha_id }),
                allow_refresh_token_inject: false,
                is_auth_hook: false,
            })
            .await?;
        let latest = self.require_task(&existing.task_id)?;
        if latest.generation != existing.generation || latest.status != TaskState::AwaitingCaptcha {
            self.captcha.remove(challenge_id);
            return Err(LoomiError::new(
                ErrorCode::StaleGeneration,
                "task changed while refreshing captcha",
            ));
        }
        let new_cap = self.captcha.put_for_entry(
            &latest.id,
            latest.generation,
            &existing.provider_id,
            ret.get("captchaId").and_then(|v| v.as_str()).unwrap_or(""),
            existing.entry_id,
            existing.file_index,
            ret.get("imageBase64")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        );
        self.events
            .emit(EngineEvent::CaptchaRequired(new_cap.clone()));
        Ok(new_cap)
    }

    pub fn captcha_cancel(&self, challenge_id: &str) -> LoomiResult<TaskView> {
        // Do not take submit_lock: a user must be able to cancel immediately while
        // cloud reconciliation is blocked so the late submit sees StaleGeneration and cleans up.
        let taken = self.captcha.get(challenge_id)?;
        let mut row = self.require_task(&taken.task_id)?;
        if row.generation != taken.generation || row.status != TaskState::AwaitingCaptcha {
            self.captcha.remove(challenge_id);
            return Err(LoomiError::new(
                ErrorCode::StaleGeneration,
                "captcha challenge no longer matches active task generation",
            ));
        }
        row.generation = row.generation.saturating_add(1);
        row.status = TaskState::Paused;
        row.phase = "paused".to_string();
        row.speed_bps = 0;
        row.updated_at = now_rfc3339();
        self.captcha.consume_after(challenge_id, || {
            self.db.update_task_if_gen(&row, taken.generation)
        })?;
        self.task_handoffs.remove(&row.id);
        let view = self.build_task_view(&row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view.clone()),
        });
        Ok(view)
    }

    // ---------------- plugin lifecycle cascading ----------------

    pub async fn plugin_uninstall(&self, plugin_id: &str) -> LoomiResult<PluginUninstallResult> {
        let res = self.plugins.uninstall_plugin(plugin_id).await?;
        self.shares.discard_provider(plugin_id).await;
        // Mark accounts belonging to uninstalled plugin as plugin_missing = true.
        let _ = self.accounts.mark_provider_plugin_missing(plugin_id, true);
        // Move unresolved queued/waiting tasks for this provider to failed(25, plugin_uninstalled);
        // tasks that already resolved a direct URL continue transferring uninterrupted.
        let all_tasks = self.db.list_all_tasks()?;
        for mut row in all_tasks {
            if row.provider_id.as_deref() != Some(plugin_id) || row.status.is_terminal() {
                continue;
            }
            self.task_handoffs.remove(&row.id);
            self.captcha.remove_by_task(&row.id);
            let meta = parse_meta(&row.meta_json);
            if row.status == TaskState::Running && meta.has_resolved_direct_url {
                continue;
            }
            if matches!(
                row.status,
                TaskState::Queued
                    | TaskState::AwaitingLogin
                    | TaskState::AwaitingStagingConfirm
                    | TaskState::AwaitingCaptcha
                    | TaskState::Resolving
                    | TaskState::Staging
            ) {
                if let Some((_, h)) = self.running.remove(&row.id) {
                    h.cancel.cancel();
                }
                row.generation = row.generation.saturating_add(1);
                row.status = TaskState::Failed;
                row.phase = "failed".to_string();
                row.speed_bps = 0;
                row.error_code = Some(ErrorCode::UnsupportedHost.code_str().to_string());
                row.error_message = Some("plugin_uninstalled".to_string());
                row.retryable = false;
                row.updated_at = now_rfc3339();
                self.db.update_task(&row)?;
                let view = self.build_task_view(&row)?;
                self.events.emit(EngineEvent::TaskUpdated {
                    task: Box::new(view),
                });
            }
        }
        Ok(res)
    }

    pub async fn plugin_reload(&self, id: Option<&str>) -> LoomiResult<PluginReloadResult> {
        self.plugins.reload_plugins(id).await
    }

    pub async fn plugin_list(&self) -> LoomiResult<Vec<PluginView>> {
        self.plugins.list_plugins().await
    }

    pub async fn plugin_install(&self, path: &Path) -> LoomiResult<PluginView> {
        let view = self.plugins.install_plugin(path).await?;
        let _ = self.accounts.mark_provider_plugin_missing(&view.id, false);
        Ok(view)
    }

    pub async fn plugin_set_enabled(&self, id: &str, enabled: bool) -> LoomiResult<PluginView> {
        self.plugins.set_enabled(id, enabled).await
    }

    pub async fn plugin_rollback(&self, id: &str) -> LoomiResult<PluginView> {
        self.plugins.rollback_plugin(id).await
    }

    pub async fn plugin_check_updates(
        &self,
        registry_urls: Option<&[String]>,
    ) -> LoomiResult<PluginUpdateCheckResult> {
        let stored = self.db.load_settings()?.plugin_registry_urls;
        let urls = crate::config::resolve_plugin_registry_urls(
            registry_urls,
            stored.as_deref(),
            self.allow_loopback,
        )?;
        self.plugins
            .check_plugin_updates(&urls, self.version(), self.root_cancel().clone())
            .await
    }

    pub async fn plugin_update(
        &self,
        req: &PluginUpdateRequest,
    ) -> LoomiResult<PluginUpdateApplyResult> {
        if (req.all && !req.plugin_ids.is_empty()) || (!req.all && req.plugin_ids.is_empty()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "specify either pluginIds or all=true (mutually exclusive)",
            )
            .with_retryable(false));
        }
        let stored = self.db.load_settings()?.plugin_registry_urls;
        let urls = crate::config::resolve_plugin_registry_urls(
            req.registry_urls.as_deref(),
            stored.as_deref(),
            self.allow_loopback,
        )?;
        let res = self
            .plugins
            .update_plugins(req, &urls, self.version(), self.root_cancel().clone())
            .await?;
        for view in &res.updated {
            let _ = self.accounts.mark_provider_plugin_missing(&view.id, false);
        }
        Ok(res)
    }

    // ---------------- account cascading & wakeup ----------------

    /// Wakes `awaiting_login` tasks bound to `account_id`, and (if `bind_unbound_default`)
    /// binds & wakes unbound `awaiting_login` tasks for `provider_id`.
    pub fn wake_tasks_for_account(
        self: &Arc<Self>,
        provider_id: &str,
        account_id: &str,
        bind_unbound_default: bool,
    ) -> LoomiResult<Vec<String>> {
        let all = self.db.list_all_tasks()?;
        let mut woken = Vec::new();
        for mut row in all {
            if row.status != TaskState::AwaitingLogin
                || row.provider_id.as_deref() != Some(provider_id)
            {
                continue;
            }
            let matches_bound = row.account_id.as_deref() == Some(account_id);
            let matches_unbound = bind_unbound_default && row.account_id.is_none();
            if matches_bound || matches_unbound {
                row.account_id = Some(account_id.to_string());
                row.generation = row.generation.saturating_add(1);
                let next_gen = row.generation;
                row.status = TaskState::Queued;
                row.phase = "queued".to_string();
                row.error_code = None;
                row.error_message = None;
                row.updated_at = now_rfc3339();
                self.db.update_task(&row)?;
                let view = self.build_task_view(&row)?;
                self.events.emit(EngineEvent::TaskUpdated {
                    task: Box::new(view),
                });
                self.spawn_task_runner(row.id.clone(), next_gen, false);
                woken.push(row.id);
            }
        }
        Ok(woken)
    }

    /// Removes an account:
    /// 1. Cancels and detaches unfinished tasks FIRST so no in-flight task creates new staging.
    /// 2. Settles ALL `staging_active` notices BEFORE destroying credentials.
    /// 3. Destroys credentials & DB record, promoting the earliest remaining sibling as default.
    pub async fn remove_account(&self, account_id: &str) -> LoomiResult<AccountRemoveResult> {
        let rec = self.accounts.get(account_id)?;

        // 1. Stop in-flight handles, detach `accountId`, and clear cached staging/direct URLs.
        let all = self.db.list_all_tasks()?;
        let mut affected_task_ids = Vec::new();
        let mut cancelled_handles = Vec::new();
        for mut row in all {
            if row.account_id.as_deref() == Some(account_id) && !row.status.is_terminal() {
                if let Some((_, handle)) = self.running.remove(&row.id) {
                    handle.cancel.cancel();
                    cancelled_handles.push(handle);
                }
                self.task_handoffs.remove(&row.id);
                self.captcha.remove_by_task(&row.id);
                let mut meta = parse_meta(&row.meta_json);
                clear_transient_plugin_resolution(&mut meta);
                row.meta_json = serde_json::to_string(&meta)?;
                row.account_id = None;
                row.allow_staging = false;
                row.staging_reconcile_required = false;
                row.generation = row.generation.saturating_add(1);
                row.status = TaskState::AwaitingLogin;
                row.phase = "awaiting_login".to_string();
                row.speed_bps = 0;
                row.updated_at = now_rfc3339();
                self.db.update_task(&row)?;
                let view = self.build_task_view(&row)?;
                self.events.emit(EngineEvent::TaskUpdated {
                    task: Box::new(view),
                });
                affected_task_ids.push(row.id);
            }
        }
        // Snapshot notice IDs before awaiting cancelled runners so late staging settled
        // ephemerally during runner exit is still reported in settled_staging_notice_ids.
        let pre_notice_ids = self.collect_account_notice_ids(account_id)?;

        // Truly wait for cancelled runners to exit before cloud staging cleanup.
        wait_handles_exit(cancelled_handles).await;

        // 2. Settle cloud staging BEFORE vault credentials are destroyed.
        let mut settled_staging_notice_ids = self
            .staging
            .settle_for_account(account_id, rec.plugin_missing)
            .await?;
        for nid in self.collect_account_notice_ids(account_id)? {
            if !pre_notice_ids.contains(&nid) && !settled_staging_notice_ids.contains(&nid) {
                settled_staging_notice_ids.push(nid);
            }
        }

        // 3. Destroy credentials & DB record, promoting earliest sibling if default.
        let promoted_default_account_id = self.accounts.finalize_remove(account_id)?;
        Ok(AccountRemoveResult {
            removed_id: account_id.to_string(),
            affected_task_ids,
            promoted_default_account_id,
            settled_staging_notice_ids,
        })
    }

    // ---------------- execution runner ----------------

    fn spawn_task_runner(
        self: &Arc<Self>,
        task_id: String,
        generation: u64,
        confirm_restart: bool,
    ) {
        let cancel = self.root_cancel.child_token();
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        self.running.insert(
            task_id.clone(),
            RunningTaskHandle {
                generation,
                cancel: cancel.clone(),
                done: done_rx,
            },
        );
        let eng = self.clone();
        tokio::spawn(async move {
            let _done = DoneGuard(done_tx);
            let Some(_permit) = eng.concurrency_limiter.acquire(&cancel).await else {
                return;
            };
            if let Err(err) = eng
                .run_task_attempt(&task_id, generation, confirm_restart, cancel.clone())
                .await
            {
                if let Ok(Some(mut row)) = eng.db.get_task(&task_id) {
                    let _ = eng.fail_task(&mut row, generation, err);
                }
            }
            if let Some(entry) = eng.running.get(&task_id)
                && entry.generation == generation
            {
                drop(entry);
                eng.running.remove(&task_id);
            }
        });
    }

    fn spawn_bt_monitor(self: &Arc<Self>, task_id: String, generation: u64, handle_id: usize) {
        let cancel = self.root_cancel.child_token();
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        self.running.insert(
            task_id.clone(),
            RunningTaskHandle {
                generation,
                cancel: cancel.clone(),
                done: done_rx,
            },
        );
        let eng = self.clone();
        tokio::spawn(async move {
            let _done = DoneGuard(done_tx);
            let Ok(bt) = eng.bt_engine().await else {
                return;
            };
            let _ = eng
                .monitor_bt_loop(&bt, &task_id, generation, handle_id, cancel)
                .await;
            if let Some(entry) = eng.running.get(&task_id)
                && entry.generation == generation
            {
                drop(entry);
                eng.running.remove(&task_id);
            }
        });
    }

    async fn monitor_bt_loop(
        &self,
        bt: &Arc<BtEngine>,
        task_id: &str,
        generation: u64,
        handle_id: usize,
        cancel: CancellationToken,
    ) -> LoomiResult<()> {
        loop {
            if cancel.is_cancelled() || !self.is_current_gen(task_id, generation) {
                let _ = bt.pause_task(handle_id).await;
                return Ok(());
            }
            if let Some(st) = bt.stats(handle_id) {
                let _ = self.report_progress_guarded(
                    task_id,
                    generation,
                    "downloading",
                    st.progress_bytes,
                    Some(st.total_bytes),
                    st.download_speed_bps,
                    1,
                );
                if let Some(e) = st.error {
                    if let Some(mut row) = self.db.get_task(task_id)?
                        && row.generation == generation
                    {
                        self.fail_task(
                            &mut row,
                            generation,
                            LoomiError::new(ErrorCode::NetworkErrorOrTimeout, e),
                        )?;
                    }
                    return Ok(());
                }
                if st.is_finished {
                    if let Some(mut row) = self.db.get_task(task_id)?
                        && row.generation == generation
                    {
                        let latest_meta = parse_meta(&row.meta_json);
                        let outs = bt.build_outputs(
                            handle_id,
                            Path::new(&row.save_dir),
                            latest_meta.selected_file_indices.as_deref(),
                        )?;
                        if !self.is_current_gen(&row.id, generation) {
                            return Ok(());
                        }
                        for o in &outs {
                            self.db.upsert_task_output(&row.id, o)?;
                        }
                        if row.seed_after_complete {
                            row.downloaded_bytes = st.total_bytes;
                            row.speed_bps = 0;
                            self.set_state(&mut row, generation, TaskState::Seeding, "seeding")?;
                        } else {
                            let _ = bt.pause_task(handle_id).await;
                            row.downloaded_bytes = st.total_bytes;
                            row.speed_bps = 0;
                            self.set_state(
                                &mut row,
                                generation,
                                TaskState::Completed,
                                "completed",
                            )?;
                        }
                    }
                    return Ok(());
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(400)) => {}
            }
        }
    }

    async fn run_task_attempt(
        self: &Arc<Self>,
        task_id: &str,
        generation: u64,
        confirm_restart: bool,
        cancel: CancellationToken,
    ) -> LoomiResult<()> {
        let Some(mut row) = self.db.get_task(task_id)? else {
            return Ok(());
        };
        if row.generation != generation || cancel.is_cancelled() {
            return Ok(());
        }

        let headers = self.decrypt_task_headers(&row)?;
        let access_code = match row.access_code_enc.as_deref() {
            Some(blob) => Some(self.vault.decrypt_secret(blob)?),
            None => None,
        };
        let expected_checksum: Option<ExpectedChecksum> = row
            .expected_checksum_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let settings = self.get_settings();
        let meta = parse_meta(&row.meta_json);
        let proxy = self.proxy.read().unwrap().clone();

        match row.protocol {
            ProtocolKind::Http => {
                self.set_state(&mut row, generation, TaskState::Running, "running")?;
                let eng_prog = self.clone();
                let tid_prog = task_id.to_string();
                let eng_nr = self.clone();
                let tid_nr = task_id.to_string();
                let no_resume_hit = Arc::new(std::sync::atomic::AtomicBool::new(row.no_resume));
                let no_resume_hit_cb = no_resume_hit.clone();
                let url = row
                    .source_url
                    .clone()
                    .or(headers.source_url)
                    .ok_or_else(|| {
                        LoomiError::new(ErrorCode::InvalidUrl, "HTTP task has no source URL")
                    })?;
                let allow_url_path_filename = crate::http_engine::public_http_path_allowed(
                    &validate_http_url_syntax(&url, self.allow_loopback)?,
                );
                let req = HttpDownloadRequest {
                    task_id: row.id.clone(),
                    entry_id: "0".to_string(),
                    generation,
                    url,
                    allow_url_path_filename,
                    save_dir: PathBuf::from(&row.save_dir),
                    filename_override: row.filename_override.clone(),
                    headers: headers.headers,
                    cookies: headers.cookies,
                    redirect_header_allowlist: meta.redirect_header_allowlist,
                    allowed_auth_domains: Vec::new(),
                    expected_checksum,
                    max_connections: meta.max_connections.unwrap_or(settings.default_connections),
                    max_chunk_bytes: None,
                    mega_crypto: None,
                    confirm_restart,
                    no_resume_hint: row.no_resume,
                    allow_loopback: self.allow_loopback,
                    proxy,
                    source_refresh_hook: None,
                    retry_backoff: vec![
                        Duration::from_secs(2),
                        Duration::from_secs(5),
                        Duration::from_secs(10),
                    ],
                };
                let ctrl = HttpDownloadControl {
                    cancel,
                    limiter: self.limiter.clone(),
                    on_progress: Some(Arc::new(move |done, total, speed, conns| {
                        let _ = eng_prog.report_progress_guarded(
                            &tid_prog, generation, "running", done, total, speed, conns,
                        );
                    })),
                };
                let on_no_resume = Arc::new(move || {
                    no_resume_hit_cb.store(true, std::sync::atomic::Ordering::Release);
                    let _ = eng_nr.mark_no_resume_guarded(&tid_nr, generation);
                });
                match HttpDownloader::download_with_no_resume(req, ctrl, Some(on_no_resume)).await {
                    Ok(out) => {
                        self.finish_task_success(&mut row, generation, out.output, out.no_resume)?;
                    }
                    Err(err) if err.code == ErrorCode::Interrupted => {}
                    Err(err) => {
                        row.no_resume = no_resume_hit.load(std::sync::atomic::Ordering::Acquire)
                            || err.code == ErrorCode::RestartConfirmRequired;
                        self.fail_task(&mut row, generation, err)?;
                    }
                }
            }
            ProtocolKind::Hls | ProtocolKind::Dash => {
                self.set_state(
                    &mut row,
                    generation,
                    TaskState::Running,
                    "downloading_segments",
                )?;
                let eng_prog = self.clone();
                let tid_prog = task_id.to_string();
                let req = StreamDownloadRequest {
                    task_id: row.id.clone(),
                    generation,
                    url: row.source_url.clone().unwrap_or_default(),
                    save_dir: PathBuf::from(&row.save_dir),
                    filename_override: row.filename_override.clone(),
                    headers: headers.headers,
                    cookies: headers.cookies,
                    stream_quality: meta.stream_quality,
                    ffmpeg_path: settings.ffmpeg_path.map(PathBuf::from),
                    allow_loopback: self.allow_loopback,
                    proxy,
                    ..Default::default()
                };
                let ctrl = StreamDownloadControl {
                    cancel,
                    limiter: self.limiter.clone(),
                    job_guard: self.job_guard.clone(),
                    on_progress: Some(Arc::new(move |phase, seg_done, seg_total, bytes, speed| {
                        let entering_muxing = if phase == "muxing" {
                            eng_prog
                                .db
                                .get_task(&tid_prog)
                                .ok()
                                .flatten()
                                .is_some_and(|cur| {
                                    cur.generation == generation && cur.status != TaskState::Muxing
                                })
                        } else {
                            false
                        };
                        let next_status = entering_muxing.then_some(TaskState::Muxing);
                        let now = now_rfc3339();
                        if eng_prog
                            .db
                            .update_task_progress_if_gen(
                                &tid_prog,
                                generation,
                                bytes,
                                None,
                                speed,
                                phase,
                                next_status,
                                &now,
                            )
                            .unwrap_or(false)
                        {
                            if entering_muxing
                                && let Ok(Some(latest)) = eng_prog.db.get_task(&tid_prog)
                                && latest.generation == generation
                                && let Ok(view) = eng_prog.build_task_view(&latest)
                            {
                                eng_prog.events.emit(EngineEvent::TaskUpdated {
                                    task: Box::new(view),
                                });
                            }
                            eng_prog.events.emit_progress_throttled(
                                ProgressPayload {
                                    task_id: tid_prog.clone(),
                                    generation,
                                    phase: phase.to_string(),
                                    downloaded_bytes: bytes,
                                    total_bytes: None,
                                    speed_bps: speed,
                                    active_connections: 1,
                                    segments_done: Some(seg_done),
                                    segments_total: Some(seg_total),
                                    files: None,
                                },
                                phase == "muxing",
                            );
                        }
                    })),
                };
                match StreamEngine::download(req, ctrl).await {
                    Ok(out) => self.finish_task_success(&mut row, generation, out, false)?,
                    Err(err) if err.code == ErrorCode::Interrupted => {}
                    Err(err) => self.fail_task(&mut row, generation, err)?,
                }
            }
            ProtocolKind::Bt => {
                self.set_state(
                    &mut row,
                    generation,
                    TaskState::Resolving,
                    "resolving_metadata",
                )?;
                let bt = match self.bt_engine().await {
                    Ok(b) => b,
                    Err(err) => {
                        self.fail_task(&mut row, generation, err)?;
                        return Ok(());
                    }
                };
                // Reconnect & unpause an existing or persistence-restored BT handle on resume.
                let existing_hid = meta.bt_handle_id.or_else(|| {
                    meta.info_hash
                        .as_deref()
                        .and_then(|h| bt.find_handle_id_by_info_hash(h).ok().flatten())
                });
                let (handle_id, _next_meta) = if let Some(hid) = existing_hid
                    && bt.stats(hid).is_some()
                {
                    if let Some(ref sel) = meta.selected_file_indices {
                        match bt.update_files(hid, sel, Path::new(&row.save_dir)).await {
                            Ok(paths) => {
                                self.db.replace_managed_paths(&row.id, &paths)?;
                            }
                            Err(err) => {
                                self.fail_task(&mut row, generation, err)?;
                                return Ok(());
                            }
                        }
                    }
                    if let Err(err) = bt.resume_task(hid).await {
                        self.fail_task(&mut row, generation, err)?;
                        return Ok(());
                    }
                    let mut nm = meta;
                    nm.bt_handle_id = Some(hid);
                    row.meta_json = serde_json::to_string(&nm)?;
                    self.set_state(&mut row, generation, TaskState::Running, "downloading")?;
                    (hid, nm)
                } else {
                    let source = if let Some(ref tok) = meta.inspect_token {
                        BtSource::InspectToken(tok.clone())
                    } else if let Some(ref tp) = meta.torrent_file_path {
                        BtSource::TorrentFilePath(PathBuf::from(tp))
                    } else {
                        BtSource::Url(row.source_url.clone().unwrap_or_default())
                    };
                    let added = match bt
                        .add_task(BtAddRequest {
                            source,
                            save_dir: PathBuf::from(&row.save_dir),
                            selected_file_indices: meta.selected_file_indices.clone(),
                            seed_after_complete: row.seed_after_complete,
                            initial_peers: None,
                            allow_loopback: self.allow_loopback,
                            proxy,
                            metadata_timeout: crate::bt_engine::BT_METADATA_TIMEOUT,
                        })
                        .await
                    {
                        Ok(a) => a,
                        Err(err) => {
                            self.fail_task(&mut row, generation, err)?;
                            return Ok(());
                        }
                    };
                    if !self.is_current_gen(&row.id, generation) {
                        let _ = bt
                            .remove_task(added.task_handle_id, Some(&added.info_hash))
                            .await;
                        return Ok(());
                    }
                    let mut nm = meta;
                    nm.bt_handle_id = Some(added.task_handle_id);
                    nm.info_hash = Some(added.info_hash.clone());
                    row.meta_json = serde_json::to_string(&nm)?;
                    row.total_bytes = Some(added.total_bytes);
                    self.db
                        .replace_managed_paths(&row.id, &added.managed_paths)?;
                    self.set_state(&mut row, generation, TaskState::Running, "downloading")?;
                    (added.task_handle_id, nm)
                };

                self.monitor_bt_loop(&bt, &row.id, generation, handle_id, cancel)
                    .await?;
            }
            ProtocolKind::Plugin => {
                self.run_plugin_task(
                    &mut row,
                    generation,
                    confirm_restart,
                    access_code.as_deref(),
                    headers,
                    meta,
                    expected_checksum,
                    proxy,
                    cancel,
                )
                .await?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_plugin_task(
        self: &Arc<Self>,
        row: &mut TaskRow,
        generation: u64,
        confirm_restart: bool,
        access_code: Option<&str>,
        mut headers: EncryptedTaskHeaders,
        mut meta: TaskMeta,
        expected_checksum: Option<ExpectedChecksum>,
        proxy: ProxyConfig,
        cancel: CancellationToken,
    ) -> LoomiResult<()> {
        let provider_id = row.provider_id.clone().unwrap_or_default();
        let plugin = match self.plugins.get_plugin(&provider_id).await? {
            Some(p) if p.enabled => p,
            Some(_) => {
                self.fail_task(
                    row,
                    generation,
                    LoomiError::new(ErrorCode::UnsupportedHost, "plugin_disabled"),
                )?;
                return Ok(());
            }
            None => {
                self.fail_task(
                    row,
                    generation,
                    LoomiError::new(ErrorCode::UnsupportedHost, "plugin_uninstalled"),
                )?;
                return Ok(());
            }
        };
        if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }

        let needs_login = !plugin.auth_methods.contains(&AuthMethod::None);
        let supports_login = plugin.auth_methods.iter().any(|m| *m != AuthMethod::None);
        if supports_login && row.account_id.is_none() && row.share_session_id.is_none() {
            if let Some(def) = self.accounts.get_default_for_provider(&provider_id)? {
                row.account_id = Some(def.account_id);
                if !self.db.update_task_if_gen(row, generation)? {
                    return Ok(());
                }
            }
        }
        if needs_login && row.account_id.is_none() {
            self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
            return Ok(());
        }
        if let Some(ref aid) = row.account_id {
            if let Ok(rec) = self.accounts.get(aid)
                && rec.status == AccountStatus::Expired
            {
                self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                return Ok(());
            }
            // Proactive refresh when access token is <60s from expiry.
            if let Err(err) = self
                .accounts
                .ensure_fresh_token(&provider_id, aid, false)
                .await
            {
                if err.code == ErrorCode::AuthExpired {
                    self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                } else {
                    self.fail_task(row, generation, refresh_error(err))?;
                }
                return Ok(());
            }
            if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }
        }

        self.set_state(row, generation, TaskState::Resolving, "resolving")?;

        // 1. Open share if we don't yet have cached share entries/meta.
        let mut entries_for_task: Vec<TaskFileEntry> = self.db.list_task_files(&row.id)?;
        let handoff = self.task_handoff(row, &headers)?;
        let open_target = open_handoff_target(&entries_for_task, &meta);
        let (pending, direct_open) = self
            .task_handoffs
            .get_mut(&row.id)
            .map(|mut slot| {
                (
                    slot.pending_open_share.take(),
                    open_target
                        .and_then(|id| slot.resolved_sources.get(id))
                        .is_some_and(|s| s.direct_challenge.is_some()),
                )
            })
            .unwrap_or_default();
        let synthetic_entry = direct_open && entries_for_task.is_empty();
        if synthetic_entry {
            entries_for_task.push(TaskFileEntry {
                entry_id: "0".into(),
                file_index: 0,
                rel_path: row
                    .filename_override
                    .clone()
                    .unwrap_or_else(|| "download.bin".into()),
                size_bytes: None,
                downloaded_bytes: 0,
                status: "pending".into(),
                error_code: None,
                error_message: None,
            });
            // No provider entry exists for an openShare direct handoff. Never persist a
            // synthetic entry that could be passed to planDownload after a restart.
        }
        let reopen = meta.reopen_share
            && !direct_open
            && entries_for_task
                .iter()
                .any(|file| file.status != "completed");
        let opened = if entries_for_task.is_empty() || reopen {
            let share_ret = if let Some(raw) = pending {
                serde_json::from_str(&raw)?
            } else {
                match tokio::select! {biased; _=cancel.cancelled()=>return Ok(()),value=self
                .invoke_plugin_with_auth_retry(
                    &provider_id,
                    "openShare",
                    row.account_id.as_deref(),
                    serde_json::json!({
                        "shareId": meta.share_id,
                        "url":headers.source_url.as_ref().or(row.source_url.as_ref()),"handoff":handoff,
                        "accessCode": access_code,
                    }),
                )=>value}
                {
                    Ok(v) => v,
                    Err(err) if err.code == ErrorCode::AuthExpired => {
                        self.set_state(
                            row,
                            generation,
                            TaskState::AwaitingLogin,
                            "awaiting_login",
                        )?;
                        return Ok(());
                    }
                    Err(err) => {
                        self.fail_task(row, generation, err)?;
                        return Ok(());
                    }
                }
            };
            if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }
            if let Some(browser) =
                crate::captcha::parse_browser_handoff_payload(&share_ret, self.allow_loopback)?
            {
                let cap = self.captcha.put_browser_handoff(
                    &row.id,
                    generation,
                    &provider_id,
                    None,
                    None,
                    CaptchaStage::OpenShare,
                    browser,
                );
                self.set_state(
                    row,
                    generation,
                    TaskState::AwaitingCaptcha,
                    "awaiting_captcha",
                )?;
                self.events.emit(EngineEvent::CaptchaRequired(cap));
                return Ok(());
            }
            if let Some(sid) = share_ret.get("shareId").and_then(|v| v.as_str())
                && !sid.is_empty()
            {
                if meta.reopen_share && meta.share_id.as_deref().is_some_and(|old| old != sid) {
                    return Err(LoomiError::new(
                        ErrorCode::ProviderUpstreamChanged,
                        "share identity changed while updating the access code",
                    ));
                }
                meta.share_id = Some(sid.to_string());
            }
            let raw_entries = crate::share_session::parse_share_entries(&share_ret)?;
            meta.reopen_share = false;
            Some((share_ret, raw_entries))
        } else {
            None
        };
        if let Some((share_ret, raw_entries)) = opened {
            // Keep completed files at their original indices. Only outstanding
            // entries must still exist on the fresh share page.
            let existing_ids = (!entries_for_task.is_empty()).then(|| {
                pending_files(&entries_for_task)
                    .iter()
                    .map(|e| e.entry_id.clone())
                    .collect::<Vec<_>>()
            });
            let chosen = {
                let root_has_more = share_ret
                    .get("hasMore")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let root_cursor = share_ret
                    .get("nextCursor")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                let mut expanded_meta = share_ret
                    .get("shareMeta")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                match self
                    .expand_share_entries_bounded(
                        &row.id,
                        generation,
                        &provider_id,
                        row.account_id.as_deref(),
                        meta.share_id.as_deref(),
                        &mut expanded_meta,
                        raw_entries,
                        existing_ids.as_deref().or(meta.entry_ids.as_deref()),
                        root_has_more,
                        root_cursor,
                        &handoff,
                        access_code,
                        &cancel,
                    )
                    .await
                {
                    Ok(Some(files)) => {
                        headers.share_meta = (share_ret.get("shareMeta").is_some()
                            || expanded_meta.as_object().is_some_and(|m| !m.is_empty()))
                        .then_some(expanded_meta);
                        meta.legacy_share_meta = None;
                        files
                    }
                    Ok(None) => return Ok(()),
                    Err(err) if err.code == ErrorCode::AuthExpired => {
                        self.set_state(
                            row,
                            generation,
                            TaskState::AwaitingLogin,
                            "awaiting_login",
                        )?;
                        return Ok(());
                    }
                    Err(err) => {
                        self.fail_task(row, generation, err)?;
                        return Ok(());
                    }
                }
            };
            let previous = entries_for_task
                .iter()
                .enumerate()
                .map(|(index, file)| (file.entry_id.clone(), index))
                .collect::<BTreeMap<_, _>>();
            let mut tokens = BTreeMap::new();
            let mut files_changed = existing_ids.is_none();
            for (i, e) in chosen.into_iter().enumerate() {
                if let Some(token) = e.fs_id.filter(|token| !token.trim().is_empty()) {
                    tokens.insert(e.entry_id.clone(), token);
                } else if meta.entry_tokens.contains_key(&e.entry_id) {
                    return Err(LoomiError::new(
                        ErrorCode::ProviderUpstreamChanged,
                        "missing file token while updating the access code",
                    ));
                }
                meta.entry_names.insert(e.entry_id.clone(), e.name);
                if let Some(&index) = previous.get(&e.entry_id) {
                    let file = &mut entries_for_task[index];
                    if file.status != "completed"
                        && (file.size_bytes != e.size_bytes || file.rel_path != e.rel_path)
                    {
                        file.size_bytes = e.size_bytes;
                        file.rel_path = e.rel_path;
                        files_changed = true;
                    }
                } else {
                    entries_for_task.push(TaskFileEntry {
                        file_index: i as u32,
                        entry_id: e.entry_id,
                        rel_path: e.rel_path,
                        size_bytes: e.size_bytes,
                        downloaded_bytes: 0,
                        status: "pending".to_string(),
                        error_code: None,
                        error_message: None,
                    });
                }
            }
            meta.entry_tokens = tokens;
            row.request_headers_enc = self.encrypt_task_headers(&headers)?;
            if !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }
            if files_changed {
                self.db.replace_task_files(&row.id, &entries_for_task)?;
            }
            row.meta_json = serde_json::to_string(&meta)?;
            if !self.db.update_task_if_gen(row, generation)? {
                return Ok(());
            }
        }

        // 2. Plan download & staging gate (pass complete entry metadata including name/fsId/sizeBytes).
        let pending = pending_files(&entries_for_task);
        let rich_entries = task_entry_payload(&pending, &meta);
        let plan_ret = if direct_open || pending.is_empty() {
            serde_json::json!({"allowAnonymous":true})
        } else {
            match tokio::select! {biased; _=cancel.cancelled()=>return Ok(()),value=self
            .invoke_plugin_with_auth_retry(
                &provider_id,
                "planDownload",
                row.account_id.as_deref(),
                serde_json::json!({
                    "shareId": meta.share_id,
                    "entries": rich_entries,
                    "shareMeta": meta.share_meta(headers.share_meta.as_ref()),
                }),
            )=>value}
            {
                Ok(v) => v,
                Err(err) if err.code == ErrorCode::AuthExpired => {
                    self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                    return Ok(());
                }
                Err(err) => {
                    self.fail_task(row, generation, err)?;
                    return Ok(());
                }
            }
        };
        if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }

        // For hybrid plugins declaring both "none" and login methods (e.g. PikPak), require login
        // whenever planDownload does not authorize anonymous access.
        let allow_anonymous = plan_ret
            .get("allowAnonymous")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if supports_login && !allow_anonymous && row.account_id.is_none() {
            if let Some(def) = self.accounts.get_default_for_provider(&provider_id)? {
                row.account_id = Some(def.account_id);
                if !self.db.update_task_if_gen(row, generation)? {
                    return Ok(());
                }
            } else {
                self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                return Ok(());
            }
        }

        let needs_staging = plan_ret
            .get("needsStaging")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let cleanup_mode = StagingCleanupMode::from_db_str(
            plan_ret
                .get("cleanupMode")
                .and_then(|v| v.as_str())
                .unwrap_or("retained_manual"),
        );
        meta.staging_cleanup_mode = Some(cleanup_mode);
        row.meta_json = serde_json::to_string(&meta)?;
        if !self.db.update_task_if_gen(row, generation)? {
            return Ok(());
        }

        if needs_staging && meta.staged_ref.is_none() {
            let total_bytes: u64 = if pending.len() < entries_for_task.len()
                && pending.iter().all(|file| file.size_bytes.is_some())
            {
                pending.iter().filter_map(|file| file.size_bytes).sum()
            } else {
                plan_ret["totalBytes"]
                    .as_u64()
                    .unwrap_or_else(|| pending.iter().filter_map(|e| e.size_bytes).sum())
            };
            let free_bytes = plan_ret.get("spaceFreeBytes").and_then(|v| v.as_u64());
            if let Err(err) = StagingCoordinator::check_cloud_space(total_bytes, free_bytes) {
                self.fail_task(row, generation, err)?;
                return Ok(());
            }
            let auto_allowed = row
                .account_id
                .as_deref()
                .and_then(|aid| self.accounts.get(aid).ok())
                .is_some_and(|a| a.auto_allow_staging);
            if !auto_allowed && !row.allow_staging {
                self.set_state(
                    row,
                    generation,
                    TaskState::AwaitingStagingConfirm,
                    "awaiting_staging_confirm",
                )?;
                return Ok(());
            }

            // Retries keep the persisted key. A new transfer after settlement
            // must not inherit the previous folder or its cleanup result.
            if let Some(previous) = meta.staging_batch_key.as_deref()
                && self.db.staging_batch_settled(&row.id, previous)?
            {
                meta.staging_batch_key = None;
                row.staging_reconcile_required = false;
            }
            meta.staging_batch_key.get_or_insert_with(|| {
                if generation == 1 {
                    format!("b-{}", row.id)
                } else {
                    format!("b-{}-{generation}", row.id)
                }
            });
            row.meta_json = serde_json::to_string(&meta)?;
            self.set_state(row, generation, TaskState::Staging, "staging")?;

            if let Err(err) = self
                .stage_plugin_batch(
                    row,
                    &mut meta,
                    headers.share_meta.as_ref(),
                    &pending,
                    &rich_entries,
                    &handoff,
                    total_bytes,
                    &cancel,
                )
                .await
            {
                row.staging_reconcile_required = true;
                if err.code == ErrorCode::AuthExpired {
                    self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                } else {
                    self.fail_task(row, generation, err)?;
                }
                return Ok(());
            }
        }

        // Enforce VIP vs non-VIP netdisk connection caps (`spec.md` §2 F3.3).
        let anonymous = row.account_id.is_none()
            && (allow_anonymous || (!supports_login && plan_ret.get("allowAnonymous").is_none()));
        let is_vip = row
            .account_id
            .as_deref()
            .and_then(|aid| self.accounts.get(aid).ok())
            .and_then(|a| a.profile)
            .is_some_and(|p| p.is_vip);
        let configured_conns = meta
            .max_connections
            .unwrap_or(self.get_settings().default_connections);
        let effective_conns = if is_vip || anonymous {
            configured_conns.clamp(1, NETDISK_VIP_MAX_CONNECTIONS)
        } else {
            configured_conns.clamp(1, NETDISK_NON_VIP_MAX_CONNECTIONS)
        };

        let effective_conns = plan_ret["recommendedMaxConnections"]
            .as_u64()
            .filter(|n| (1..=8).contains(n))
            .map_or(effective_conns, |n| effective_conns.min(n as u32));
        // Load account credentials so host injects CDN auth strictly for allowedAuthDomains.
        let account_creds = match row.account_id.as_deref() {
            Some(aid) => self.vault.get_credentials(&provider_id, aid).ok().flatten(),
            None => None,
        };

        let mut any_failed = false;
        let mut any_succeeded = false;
        let mut completed_bytes_so_far: u64 = entries_for_task
            .iter()
            .filter(|e| e.status == "completed")
            .map(|e| e.downloaded_bytes)
            .sum();
        let total_known_bytes: Option<u64> = {
            let all_known = entries_for_task.iter().all(|e| e.size_bytes.is_some());
            if all_known && !entries_for_task.is_empty() {
                Some(entries_for_task.iter().filter_map(|e| e.size_bytes).sum())
            } else {
                None
            }
        };
        self.set_state(row, generation, TaskState::Running, "running")?;

        let entry_count = entries_for_task.len();
        let initial_no_resume = row.no_resume;
        let mut any_no_resume = false;
        let mut any_failed_no_resume = false;
        for entry in entries_for_task.iter_mut() {
            if entry.status == "completed" {
                any_succeeded = true;
                continue;
            }
            if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }

            let fs_id = meta
                .entry_tokens
                .get(&entry.entry_id)
                .cloned()
                .unwrap_or_default();
            let is_single_file =
                entry_count <= 1 && meta.entry_ids.as_ref().is_none_or(|v| v.len() <= 1);
            let entry_staged_fid = meta.staged_fids.get(&entry.entry_id).cloned().or_else(|| {
                if is_single_file {
                    meta.staged_ref.clone()
                } else {
                    None
                }
            });
            let entry_name = meta
                .entry_names
                .get(&entry.entry_id)
                .cloned()
                .unwrap_or_else(|| {
                    entry
                        .rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&entry.rel_path)
                        .to_string()
                });
            let mut consumed_cache = false;
            let memory = self.task_handoffs.get(&row.id).and_then(|slot| {
                slot.resolved_sources
                    .get(&entry.entry_id)
                    .map(|source| (source.as_payload(), source.direct_challenge.is_some()))
            });
            let bypass = memory.as_ref().is_some_and(|(_, direct)| *direct);
            let src_res = if let Some((payload, _)) = memory {
                Ok(payload)
            } else if let Some(cached) = meta.resolved_sources.remove(&entry.entry_id) {
                consumed_cache = true;
                Ok(serde_json::json!({
                    "status": "ready",
                    "url": cached.url,
                    "headers": cached.headers,
                    "maxChunkBytes": cached.max_chunk_bytes,
                    "megaCrypto": cached.mega_crypto,
                }))
            } else if let Some(pre_url) = meta.resolved_direct_url.take() {
                consumed_cache = true;
                Ok(serde_json::json!({ "status": "ready", "url": pre_url }))
            } else {
                tokio::select! {biased; _=cancel.cancelled()=>return Ok(()),value=self.invoke_plugin_with_auth_retry(
                    &provider_id,
                    "resolveSource",
                    row.account_id.as_deref(),
                    serde_json::json!({
                        "shareId": meta.share_id,
                        "entryId": entry.entry_id,
                        "stagedFid": entry_staged_fid,
                        "stagingRef": meta.staged_ref,
                        "cloudDirName": meta.staging_cloud_dir_name,
                        "fsId": fs_id,
                        "entryName": entry_name,
                        "relPath": entry.rel_path,
                        "sizeBytes": entry.size_bytes,
                        "shareMeta": meta.share_meta(headers.share_meta.as_ref()),
                        "allowAnonymous": allow_anonymous,"handoff":handoff,"accessCode":access_code,
                    }),
                )=>value}
            };
            if consumed_cache {
                row.meta_json = serde_json::to_string(&meta)?;
                if !self.db.update_task_if_gen(row, generation)? {
                    return Ok(());
                }
            }
            if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }

            let src_val = match src_res {
                Ok(v) => v,
                Err(err) if err.code == ErrorCode::AuthExpired => {
                    self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                    return Ok(());
                }
                Err(err)
                    if err.code == ErrorCode::CaptchaRequired
                        && err.details.contains_key("challengeType") =>
                {
                    self.await_browser_error(
                        row,
                        generation,
                        err,
                        Some((entry.entry_id.clone(), entry.file_index)),
                    )?;
                    return Ok(());
                }
                Err(err) => {
                    entry.status = "failed".to_string();
                    entry.error_code = Some(err.code.code_str().to_string());
                    entry.error_message = Some(err.message);
                    any_failed = true;
                    continue;
                }
            };

            if let Some(hash) = source_sha256(&src_val) {
                meta.remember_sha256(&entry.entry_id, hash);
            }
            if src_val.get("status").and_then(|v| v.as_str()) == Some("captcha_required") {
                row.meta_json = serde_json::to_string(&meta)?;
                let cap = if let Some(browser) =
                    crate::captcha::parse_browser_handoff_payload(&src_val, self.allow_loopback)?
                {
                    self.captcha.put_browser_handoff(
                        &row.id,
                        generation,
                        &provider_id,
                        Some(entry.entry_id.clone()),
                        Some(entry.file_index),
                        CaptchaStage::ResolveSource,
                        browser,
                    )
                } else {
                    self.captcha.put_for_entry(
                        &row.id,
                        generation,
                        &provider_id,
                        src_val
                            .get("captchaId")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                        Some(entry.entry_id.clone()),
                        Some(entry.file_index),
                        src_val
                            .get("imageBase64")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    )
                };
                self.db.replace_task_files(&row.id, &entries_for_task)?;
                self.set_state(
                    row,
                    generation,
                    TaskState::AwaitingCaptcha,
                    "awaiting_captcha",
                )?;
                self.events.emit(EngineEvent::CaptchaRequired(cap));
                return Ok(());
            }

            let mut dlink = src_val
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut req_headers = BTreeMap::new();
            if let Some(hobj) = src_val.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in hobj {
                    if let Some(s) = v.as_str() {
                        req_headers.insert(k.clone(), s.to_string());
                    }
                }
            }
            let max_chunk = src_val.get("maxChunkBytes").and_then(|v| v.as_u64());
            let mega_crypto: Option<MegaCryptoParams> = src_val
                .get("megaCrypto")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());

            if !bypass {
                inject_browser_headers(&handoff, &mut req_headers);
            }
            let mut redirect_header_allowlist = meta.redirect_header_allowlist.clone();
            for domain in redirect_domains(&src_val, self.allow_loopback)? {
                if !redirect_header_allowlist.contains(&domain) {
                    redirect_header_allowlist.push(domain);
                }
            }
            let cookies = apply_managed_download_auth(
                &plugin.allowed_auth_domains,
                &plugin.credential_binding,
                account_creds.as_ref().filter(|_| !bypass),
                &mut dlink,
                &mut req_headers,
            );

            meta.has_resolved_direct_url = true;
            row.meta_json = serde_json::to_string(&meta)?;
            if !self.db.update_task_if_gen(row, generation)? {
                return Ok(());
            }

            let prefer_server_filename =
                entry_count == 1 && src_val["preferServerFilename"] == true;
            let refresh_hook: Arc<dyn SourceRefreshHook> = Arc::new(PluginSourceRefresh {
                db: self.db.clone(),
                task_id: row.id.clone(),
                generation,
                refreshed_checksum: OnceLock::new(),
                access_code: access_code.map(|s| Zeroizing::new(s.to_string())),
                allow_loopback: self.allow_loopback,
                base_redirect_domains: meta.redirect_header_allowlist.clone(),
                prefer_server_filename,
                handoff: handoff.clone(),
                plugins: self.plugins.clone(),
                accounts: self.accounts.clone(),
                vault: self.vault.clone(),
                provider_id: provider_id.clone(),
                account_id: row.account_id.clone(),
                allowed_auth_domains: plugin.allowed_auth_domains.clone(),
                credential_binding: plugin.credential_binding.clone(),
                share_id: meta.share_id.clone(),
                entry_id: entry.entry_id.clone(),
                staged_fid: entry_staged_fid,
                staging_ref: meta.staged_ref.clone(),
                cloud_dir_name: meta.staging_cloud_dir_name.clone(),
                fs_id: fs_id.clone(),
                entry_name,
                rel_path: entry.rel_path.clone(),
                size_bytes: entry.size_bytes,
                share_meta: meta.share_meta(headers.share_meta.as_ref()).cloned(),
                allow_anonymous,
            });

            let target_rel = if direct_open || prefer_server_filename {
                row.filename_override.clone()
            } else if entry_count == 1 {
                row.filename_override
                    .clone()
                    .or_else(|| Some(entry.rel_path.clone()))
            } else {
                Some(entry.rel_path.clone())
            };

            let eng_prog = self.clone();
            let tid_prog = row.id.clone();
            let eng_nr = self.clone();
            let tid_nr = row.id.clone();
            let entry_no_resume = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let entry_no_resume_cb = entry_no_resume.clone();
            let base_done = completed_bytes_so_far;
            let on_no_resume = Arc::new(move || {
                entry_no_resume_cb.store(true, std::sync::atomic::Ordering::Release);
                let _ = eng_nr.mark_no_resume_guarded(&tid_nr, generation);
            });
            let dl_res = HttpDownloader::download_with_fallback(
                HttpDownloadRequest {
                    task_id: row.id.clone(),
                    entry_id: entry.entry_id.clone(),
                    generation,
                    url: dlink,
                    allow_url_path_filename: false,
                    save_dir: PathBuf::from(&row.save_dir),
                    filename_override: target_rel,
                    headers: req_headers,
                    cookies,
                    redirect_header_allowlist,
                    allowed_auth_domains: plugin.allowed_auth_domains.clone(),
                    expected_checksum: expected_checksum
                        .clone()
                        .filter(|_| entry_count == 1)
                        .or_else(|| {
                            meta.entry_sha256
                                .get(&entry.entry_id)
                                .map(|hash| ExpectedChecksum {
                                    algorithm: crate::models::ChecksumAlgorithm::Sha256,
                                    hex: hash.clone(),
                                })
                        }),
                    max_connections: effective_conns,
                    max_chunk_bytes: max_chunk,
                    mega_crypto,
                    confirm_restart: confirm_restart
                        || self.task_handoffs.get(&row.id).is_some_and(|slot| {
                            slot.restart_confirmed_entries.contains(&entry.entry_id)
                        }),
                    no_resume_hint: initial_no_resume,
                    allow_loopback: self.allow_loopback,
                    proxy: proxy.clone(),
                    source_refresh_hook: (!bypass).then_some(refresh_hook.clone()),
                    ..Default::default()
                },
                HttpDownloadControl {
                    cancel: cancel.clone(),
                    limiter: self.limiter.clone(),
                    on_progress: Some(Arc::new(move |entry_done, entry_total, speed, conns| {
                        let reported_total = if entry_count > 1 {
                            total_known_bytes
                        } else {
                            total_known_bytes.or(entry_total)
                        };
                        let _ = eng_prog.report_progress_guarded(
                            &tid_prog,
                            generation,
                            "running",
                            base_done.saturating_add(entry_done),
                            reported_total,
                            speed,
                            conns,
                        );
                    })),
                },
                Some(on_no_resume),
                (direct_open || (bypass && prefer_server_filename))
                    .then_some(entry.rel_path.as_str()),
            )
            .await;

            if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }

            // A refresh may have learned the digest before another rejection or challenge.
            // Keep subsequent state transitions from overwriting that durable update.
            if let Some(checksum) = refresh_hook.refreshed_checksum() {
                meta.remember_sha256(&entry.entry_id, &checksum.hex);
                row.meta_json = serde_json::to_string(&meta)?;
            }
            match dl_res {
                Ok(out) => {
                    entry.status = "completed".to_string();
                    entry.downloaded_bytes = out.total_bytes;
                    entry.error_code = None;
                    entry.error_message = None;
                    any_no_resume |= out.no_resume;
                    completed_bytes_so_far = completed_bytes_so_far.saturating_add(out.total_bytes);
                    if !self.db.complete_plugin_file_if_gen(
                        &row.id,
                        generation,
                        (!synthetic_entry).then_some(entry.file_index),
                        &out.output,
                    )? {
                        return Ok(());
                    }
                    let completed_total = if entry_count > 1 {
                        total_known_bytes
                    } else {
                        total_known_bytes.or(Some(out.total_bytes))
                    };
                    // Keep the in-memory TaskRow aligned with SQLite so final set_state does not overwrite total_bytes.
                    row.total_bytes = completed_total;
                    let _ = self.report_progress_guarded_inner(
                        &row.id,
                        generation,
                        "running",
                        completed_bytes_so_far,
                        completed_total,
                        0,
                        0,
                        true,
                    );
                    any_succeeded = true;
                }
                Err(err) if err.code == ErrorCode::Interrupted => return Ok(()),
                Err(err) if bypass && source_rejected(&err) => {
                    // Only the submitted URL was rejected. Remove its headers and
                    // restore the original browser stage without changing account state.
                    let Some(challenge) = self
                        .task_handoffs
                        .get_mut(&row.id)
                        .filter(|_| self.is_current_gen(&row.id, generation))
                        .and_then(|mut slot| slot.resolved_sources.remove(&entry.entry_id))
                        .and_then(|mut source| source.direct_challenge.take())
                    else {
                        return self.fail_task(row, generation, err);
                    };
                    meta.has_resolved_direct_url = false;
                    row.meta_json = serde_json::to_string(&meta)?;
                    let target = (!direct_open).then(|| (entry.entry_id.clone(), entry.file_index));
                    return self.await_browser_challenge(row, generation, challenge, target);
                }
                Err(err)
                    if err.code == ErrorCode::CaptchaRequired
                        && err.details.contains_key("challengeType") =>
                {
                    let current = (entry.entry_id.clone(), entry.file_index);
                    self.db.replace_task_files(&row.id, &entries_for_task)?;
                    self.await_browser_error(row, generation, err, Some(current))?;
                    return Ok(());
                }
                Err(err) if err.code == ErrorCode::AuthExpired => {
                    if entry_no_resume.load(std::sync::atomic::Ordering::Acquire) {
                        row.no_resume = true;
                    }
                    self.set_state(row, generation, TaskState::AwaitingLogin, "awaiting_login")?;
                    return Ok(());
                }
                Err(err) => {
                    if err.code == ErrorCode::RestartConfirmRequired
                        || entry_no_resume.load(std::sync::atomic::Ordering::Acquire)
                    {
                        any_failed_no_resume = true;
                        row.no_resume = true;
                    }
                    entry.status = "failed".to_string();
                    entry.error_code = Some(err.code.code_str().to_string());
                    entry.error_message = Some(err.message);
                    any_failed = true;
                }
            }
        }

        if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }
        if !synthetic_entry || !any_failed {
            self.db.replace_task_files(&row.id, &entries_for_task)?;
        }
        row.no_resume = if any_failed {
            initial_no_resume || any_failed_no_resume
        } else {
            any_no_resume
        };
        row.partial_success = any_succeeded && any_failed;
        if any_failed {
            // Preserve the exact error code when a single-file share fails (e.g. Mega bad MAC 36).
            let rollup_err = if !row.partial_success
                && entry_count == 1
                && let Some(only) = entries_for_task.iter().find(|e| e.status == "failed")
                && let Some(code) = only
                    .error_code
                    .as_deref()
                    .and_then(ErrorCode::from_code_str)
            {
                LoomiError::new(
                    code,
                    only.error_message
                        .clone()
                        .unwrap_or_else(|| "share file failed".to_string()),
                )
            } else {
                LoomiError::new(
                    ErrorCode::UpstreamHttpError,
                    if row.partial_success {
                        "some share files failed; resume retries only failed items"
                    } else {
                        "all share files failed"
                    },
                )
                .with_retryable(true)
            };
            self.fail_task(row, generation, rollup_err)?;
        } else {
            // Settle staging upon task completion (`retained_manual` / `auto_delete` / `move_to_trash`).
            let _ = self.staging.settle_for_task(&row.id).await;
            if cancel.is_cancelled() || !self.is_current_gen(&row.id, generation) {
                return Ok(());
            }
            row.downloaded_bytes = entries_for_task.iter().map(|e| e.downloaded_bytes).sum();
            row.speed_bps = 0;
            self.task_handoffs.remove(&row.id);
            self.set_state(row, generation, TaskState::Completed, "completed")?;
        }
        Ok(())
    }

    // The runner and captcha.submit must reconcile the same key before issuing any write.
    #[allow(clippy::too_many_arguments)]
    async fn stage_plugin_batch(
        &self,
        row: &mut TaskRow,
        meta: &mut TaskMeta,
        private_share_meta: Option<&serde_json::Value>,
        files: &[&TaskFileEntry],
        entries: &[serde_json::Value],
        handoff: &HandoffContext,
        total_bytes: u64,
        cancel: &CancellationToken,
    ) -> LoomiResult<()> {
        let stale = || LoomiError::new(ErrorCode::StaleGeneration, "staging task changed");
        let provider = row.provider_id.as_deref().ok_or_else(stale)?;
        let batch = meta.staging_batch_key.as_deref().ok_or_else(stale)?;
        let account = row.account_id.as_deref();
        let entry_ids: Vec<_> = files.iter().map(|e| e.entry_id.clone()).collect();
        let generation = row.generation;
        let current = || {
            !cancel.is_cancelled()
                && self.is_active_task_gen(&row.id, generation)
                && account.is_none_or(|aid| self.accounts.get(aid).is_ok())
        };
        if !current() {
            return Err(stale());
        }
        let reconciled = if row.staging_reconcile_required
            && let Some(aid) = account
        {
            let share_entries: Vec<_> = files
                .iter()
                .zip(entries)
                .map(|(file, payload)| crate::models::ShareEntry {
                    entry_id: file.entry_id.clone(),
                    parent_id: String::new(),
                    is_dir: false,
                    rel_path: file.rel_path.clone(),
                    size_bytes: file.size_bytes,
                    name: payload["name"]
                        .as_str()
                        .unwrap_or(&file.rel_path)
                        .to_string(),
                    fs_id: meta.entry_tokens.get(&file.entry_id).cloned(),
                })
                .collect();
            self.staging
                .reconcile_with_handoff(
                    provider,
                    aid,
                    batch,
                    &entry_ids,
                    &share_entries,
                    Some(handoff),
                    self.allow_loopback,
                    meta.share_id.as_deref(),
                    meta.share_meta(private_share_meta),
                )
                .await?
        } else {
            None
        };
        let rec = if let Some(rec) = reconciled {
            rec
        } else {
            if !current() {
                return Err(stale());
            }
            // Providers without tokens receive null. Never turn a file ID into a credential.
            let tokens: Option<Vec<_>> = entry_ids
                .iter()
                .map(|id| meta.entry_tokens.get(id).filter(|v| !v.trim().is_empty()))
                .collect();
            let result = self
                .invoke_plugin_with_auth_retry(
                    provider,
                    "executeStaging",
                    account,
                    serde_json::json!({
                        "shareId":meta.share_id,"taskId":row.id,"stagingBatchKey":batch,
                        "entryIds":entry_ids,"entryTokens":tokens,"handoff":handoff,
                        "entries":entries,"shareMeta":meta.share_meta(private_share_meta),"totalBytes":total_bytes,
                    }),
                )
                .await?;
            crate::captcha::check_browser_handoff(&result, self.allow_loopback)?;
            ReconciledStaging {
                staging_ref: result["stagingRef"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        LoomiError::new(
                            ErrorCode::ProviderUpstreamChanged,
                            "executeStaging missing stagingRef",
                        )
                    })?
                    .to_owned(),
                cloud_dir_name: result["cloudDirName"].as_str().unwrap_or(batch).to_owned(),
                staged_fids: result
                    .get("stagedFids")
                    .filter(|v| !v.is_null())
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .map_err(|_| {
                        LoomiError::new(ErrorCode::ProviderUpstreamChanged, "invalid stagedFids")
                    })?
                    .unwrap_or_default(),
            }
        };
        let mode = meta
            .staging_cleanup_mode
            .unwrap_or(StagingCleanupMode::RetainedManual);
        meta.staged_ref = Some(rec.staging_ref.clone());
        meta.staging_cloud_dir_name = Some(rec.cloud_dir_name.clone());
        meta.staged_fids.extend(rec.staged_fids);
        row.staging_reconcile_required = false;
        row.meta_json = serde_json::to_string(meta)?;
        if !current() || !self.db.update_task_if_gen(row, generation)? {
            if let Some(aid) = account {
                self.staging
                    .settle_ephemeral_staging(
                        &row.id,
                        provider,
                        aid,
                        &rec.staging_ref,
                        batch,
                        &rec.cloud_dir_name,
                        files.len() as u64,
                        total_bytes,
                        mode,
                        false,
                    )
                    .await?;
            }
            return Err(stale());
        }
        if let Some(aid) = account {
            self.staging.record_active_staging(
                &row.id,
                provider,
                aid,
                &rec.staging_ref,
                batch,
                &rec.cloud_dir_name,
                files.len() as u64,
                total_bytes,
                mode,
            )?;
            if !current() {
                self.staging.settle_for_task(&row.id).await?;
                return Err(stale());
            }
        }
        Ok(())
    }

    async fn invoke_plugin_with_auth_retry(
        &self,
        provider_id: &str,
        hook: &str,
        account_id: Option<&str>,
        payload: serde_json::Value,
    ) -> LoomiResult<serde_json::Value> {
        invoke_plugin_with_auth_retry(
            &self.plugins,
            &self.accounts,
            provider_id,
            hook,
            account_id,
            payload,
        )
        .await
    }

    fn finish_task_success(
        &self,
        row: &mut TaskRow,
        generation: u64,
        output: TransferOutput,
        no_resume: bool,
    ) -> LoomiResult<()> {
        if !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }
        self.db.upsert_task_output(&row.id, &output)?;
        self.task_handoffs.remove(&row.id);
        row.downloaded_bytes = output.size_bytes;
        row.total_bytes = Some(output.size_bytes);
        row.speed_bps = 0;
        row.no_resume = no_resume;
        self.set_state(row, generation, TaskState::Completed, "completed")
    }

    fn await_browser_error(
        &self,
        row: &mut TaskRow,
        generation: u64,
        err: LoomiError,
        entry: Option<(String, u32)>,
    ) -> LoomiResult<()> {
        if !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }
        let mut payload = serde_json::to_value(&err.details)?;
        payload["status"] = serde_json::json!("captcha_required");
        let Some(browser) =
            crate::captcha::parse_browser_handoff_payload(&payload, self.allow_loopback)?
        else {
            return Err(err);
        };
        if err.details.get("refreshAuth").is_some_and(|v| v == true) {
            self.task_handoffs
                .entry(row.id.clone())
                .or_default()
                .refresh_required = true;
        }
        self.await_browser_challenge(row, generation, browser, entry)
    }

    fn await_browser_challenge(
        &self,
        row: &mut TaskRow,
        generation: u64,
        browser: BrowserHandoffChallenge,
        entry: Option<(String, u32)>,
    ) -> LoomiResult<()> {
        let stage = if entry.is_some() {
            CaptchaStage::ResolveSource
        } else {
            CaptchaStage::OpenShare
        };
        let (id, index) = entry.unzip();
        let cap = self.captcha.put_browser_handoff(
            &row.id,
            generation,
            row.provider_id.as_deref().unwrap_or_default(),
            id,
            index,
            stage,
            browser,
        );
        self.set_state(
            row,
            generation,
            TaskState::AwaitingCaptcha,
            "awaiting_captcha",
        )?;
        if self.is_current_gen(&row.id, generation) {
            self.events.emit(EngineEvent::CaptchaRequired(cap));
        } else {
            self.captcha.remove(&cap.challenge_id);
        }
        Ok(())
    }

    fn fail_task(&self, row: &mut TaskRow, generation: u64, err: LoomiError) -> LoomiResult<()> {
        if err.code == ErrorCode::CaptchaRequired && err.details.contains_key("challengeType") {
            return self.await_browser_error(row, generation, err, None);
        }
        if self.is_current_gen(&row.id, generation) {
            self.task_handoffs.remove(&row.id);
        }
        if !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }
        if err.code == ErrorCode::RestartConfirmRequired {
            row.no_resume = true;
        }
        row.status = TaskState::Failed;
        row.phase = "failed".to_string();
        row.speed_bps = 0;
        row.error_code = Some(err.code.code_str().to_string());
        row.error_message = Some(err.message);
        row.retryable = err.retryable;
        row.updated_at = now_rfc3339();
        if !self.db.update_task_if_gen(row, generation)? {
            return Ok(());
        }
        let view = self.build_task_view(row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view),
        });
        Ok(())
    }

    fn set_state(
        &self,
        row: &mut TaskRow,
        generation: u64,
        state: TaskState,
        phase: &str,
    ) -> LoomiResult<()> {
        if !self.is_current_gen(&row.id, generation) {
            return Ok(());
        }
        row.status = state;
        row.phase = phase.to_string();
        row.updated_at = now_rfc3339();
        if !self.db.update_task_if_gen(row, generation)? {
            return Ok(());
        }
        let view = self.build_task_view(row)?;
        self.events.emit(EngineEvent::TaskUpdated {
            task: Box::new(view),
        });
        Ok(())
    }

    fn is_current_gen(&self, task_id: &str, generation: u64) -> bool {
        self.db
            .get_task(task_id)
            .ok()
            .flatten()
            .is_some_and(|r| r.generation == generation)
    }

    fn is_active_task_gen(&self, task_id: &str, generation: u64) -> bool {
        self.db.get_task(task_id).ok().flatten().is_some_and(|r| {
            r.generation == generation && !r.status.is_terminal() && r.status != TaskState::Paused
        })
    }

    fn collect_account_notice_ids(
        &self,
        account_id: &str,
    ) -> LoomiResult<std::collections::BTreeSet<String>> {
        let mut ids = std::collections::BTreeSet::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.db.list_staging_notices_page(
                None,
                None,
                Some(account_id),
                cursor.as_deref(),
                Some(200),
            )?;
            for item in page.items {
                ids.insert(item.notice_id);
            }
            match page.next_cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(ids)
    }

    fn require_task(&self, task_id: &str) -> LoomiResult<TaskRow> {
        self.db.get_task(task_id)?.ok_or_else(|| {
            LoomiError::new(
                ErrorCode::TaskNotFound,
                format!("task '{task_id}' not found"),
            )
        })
    }

    fn encrypt_task_headers(&self, headers: &EncryptedTaskHeaders) -> LoomiResult<Option<Vec<u8>>> {
        if headers.source_url.is_none()
            && headers.share_meta.is_none()
            && headers.headers.is_empty()
            && headers.cookies.is_none()
        {
            return Ok(None);
        }
        self.vault
            .encrypt_secret(&serde_json::to_string(headers)?)
            .map(Some)
    }

    fn decrypt_task_headers(&self, row: &TaskRow) -> LoomiResult<EncryptedTaskHeaders> {
        let Some(ref blob) = row.request_headers_enc else {
            return Ok(EncryptedTaskHeaders::default());
        };
        let json = self.vault.decrypt_secret(blob)?;
        serde_json::from_str(&json).map_err(Into::into)
    }

    pub fn build_task_view(&self, row: &TaskRow) -> LoomiResult<TaskView> {
        let files = self.db.list_task_files(&row.id)?;
        let outputs = self.db.list_task_outputs(&row.id)?;
        let managed_paths = self.db.list_managed_paths(&row.id)?;
        let failed_files = files
            .iter()
            .filter(|f| f.status == "failed")
            .cloned()
            .collect();
        let meta = parse_meta(&row.meta_json);
        let staging_prompt = if row.status == TaskState::AwaitingStagingConfirm {
            let pid = row.provider_id.clone().unwrap_or_default();
            let cleanup_mode = meta
                .staging_cleanup_mode
                .unwrap_or(StagingCleanupMode::RetainedManual);
            let pending = pending_files(&files);
            Some(StagingPromptView {
                provider_id: pid,
                account_id: row.account_id.clone().unwrap_or_default(),
                file_count: pending.len() as u64,
                total_bytes: pending.iter().filter_map(|f| f.size_bytes).sum(),
                space_free_bytes: row
                    .account_id
                    .as_deref()
                    .and_then(|aid| self.accounts.get(aid).ok())
                    .and_then(|a| a.profile)
                    .and_then(|p| p.space_free_bytes),
                cleanup_mode,
                reason: "staging_confirm_required".to_string(),
            })
        } else {
            None
        };
        let account_required = if row.status == TaskState::AwaitingLogin {
            row.provider_id.as_ref().map(|pid| {
                let auth_methods = meta
                    .cached_plugin_auth_methods
                    .clone()
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| {
                        vec![
                            AuthMethod::Qr,
                            AuthMethod::Token,
                            AuthMethod::OauthLoopback,
                            AuthMethod::OauthManual,
                        ]
                    });
                AccountRequiredView {
                    provider_id: pid.clone(),
                    auth_methods,
                    account_id: row.account_id.clone(),
                }
            })
        } else {
            None
        };

        Ok(TaskView {
            id: row.id.clone(),
            generation: row.generation,
            protocol: row.protocol,
            provider_id: row.provider_id.clone(),
            account_id: row.account_id.clone(),
            source_url: row
                .source_url
                .clone()
                .filter(|url| !private_task_source(row.protocol, url)),
            save_dir: row.save_dir.clone(),
            filename_override: row.filename_override.clone(),
            client_ref: row.client_ref.clone(),
            batch_id: row.batch_id.clone(),
            status: row.status,
            phase: row.phase.clone(),
            downloaded_bytes: row.downloaded_bytes,
            total_bytes: row.total_bytes,
            speed_bps: row.speed_bps,
            seed_after_complete: row.seed_after_complete,
            allow_staging: row.allow_staging,
            staging_reconcile_required: row.staging_reconcile_required,
            no_resume: row.no_resume,
            partial_success: row.partial_success,
            error_code: row.error_code.clone(),
            error_message: row.error_message.clone(),
            retryable: row.retryable,
            files,
            outputs,
            failed_files,
            managed_paths,
            staging_prompt,
            account_required,
            created_at: row.created_at.clone(),
            updated_at: row.updated_at.clone(),
        })
    }

    /// Graceful bounded shutdown (`<= timeout`): cancels active tasks, tears down OAuth/QR listeners,
    /// flushes BT & SQLite WAL.
    pub async fn shutdown(&self, timeout: Duration) {
        self.task_handoffs.clear();
        self.root_cancel.cancel();
        let fut = async {
            self.accounts.shutdown().await;
            if let Some(bt) = self.bt.get() {
                bt.shutdown().await;
            }
            // Wait briefly for active tasks to drop handles.
            let deadline = tokio::time::Instant::now() + timeout;
            while !self.running.is_empty() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        let _ = tokio::time::timeout(timeout, fut).await;
        // Always checkpoint SQLite WAL even if waiting for tasks timed out.
        let _ = self.db.checkpoint();
    }

    /// Helper exposing current account list through `EngineCore`.
    pub fn list_accounts(&self, provider_id: Option<&str>) -> LoomiResult<Vec<AccountView>> {
        self.accounts.list(provider_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn expand_share_entries_bounded(
        &self,
        task_id: &str,
        generation: u64,
        provider_id: &str,
        account_id: Option<&str>,
        share_id: Option<&str>,
        share_meta: &mut serde_json::Value,
        initial_entries: Vec<crate::models::ShareEntry>,
        selected_ids: Option<&[String]>,
        root_has_more: bool,
        root_cursor: Option<String>,
        handoff: &HandoffContext,
        access_code: Option<&str>,
        cancel: &CancellationToken,
    ) -> LoomiResult<Option<Vec<crate::models::ShareEntry>>> {
        let mut seen_entries = Vec::new();
        let mut seen_entry_ids = BTreeSet::new();
        let mut seen_dir_ids = BTreeSet::new();
        let mut dir_queue = VecDeque::new();
        let mut collected_files = Vec::new();
        let mut list_dir_calls = 0usize;
        let selected = selected_ids
            .unwrap_or_default()
            .iter()
            .collect::<BTreeSet<_>>();
        let selection_complete = |files: &[crate::models::ShareEntry]| {
            !selected.is_empty()
                && files
                    .iter()
                    .filter(|e| selected.contains(&e.entry_id))
                    .count()
                    == selected.len()
        };

        for entry in initial_entries {
            ingest_share_entry(
                entry,
                None,
                &mut seen_entries,
                &mut seen_entry_ids,
                &mut seen_dir_ids,
                &mut dir_queue,
                &mut collected_files,
            );
            if collected_files.len() > MAX_AUTO_EXPAND_FILES {
                return Err(expansion_limit());
            }
        }

        // First drain additional root-level pages if openShare reported `hasMore: true`.
        let mut pending_cursor = if root_has_more { root_cursor } else { None };
        while let Some(cur) = pending_cursor.take() {
            if cur.is_empty() || selection_complete(&collected_files) {
                break;
            }
            if list_dir_calls >= MAX_AUTO_LIST_DIR_CALLS
                || collected_files.len() >= MAX_AUTO_EXPAND_FILES
            {
                return Err(expansion_limit());
            }
            if cancel.is_cancelled() || !self.is_current_gen(task_id, generation) {
                return Ok(None);
            }
            list_dir_calls += 1;
            let page_ret = tokio::select! {biased; _=cancel.cancelled()=>return Ok(None),value=self
            .invoke_plugin_with_auth_retry(
                provider_id,
                "listDir",
                account_id,
                serde_json::json!({
                    "shareId": share_id,
                    "parentId": "",
                    "parentPath": serde_json::Value::Null,
                    "cursor": cur,
                    "limit": AUTO_LIST_DIR_PAGE_LIMIT,
                    "shareMeta": &*share_meta,
                    "cachedEntries": &seen_entries,"handoff":handoff,"accessCode":access_code,
                }),
            )=>value}?;
            crate::captcha::check_browser_handoff(&page_ret, self.allow_loopback)?;
            if let Some(patch) = page_ret.get("shareMetaPatch") {
                crate::share_session::merge_share_meta(share_meta, patch);
            }
            let page_entries = crate::share_session::parse_share_entries(&page_ret)?;
            for entry in page_entries {
                ingest_share_entry(
                    entry,
                    None,
                    &mut seen_entries,
                    &mut seen_entry_ids,
                    &mut seen_dir_ids,
                    &mut dir_queue,
                    &mut collected_files,
                );
                if collected_files.len() > MAX_AUTO_EXPAND_FILES {
                    return Err(expansion_limit());
                }
            }
            let has_more = page_ret
                .get("hasMore")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let next = page_ret
                .get("nextCursor")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            if has_more
                && let Some(nc) = next
                && !nc.is_empty()
                && nc != cur
            {
                pending_cursor = Some(nc);
            }
        }

        // BFS through discovered subdirectories with strict call & file count caps.
        while !selection_complete(&collected_files)
            && let Some((dir_id, dir_path)) = dir_queue.pop_front()
        {
            let mut cursor: Option<String> = None;
            while !selection_complete(&collected_files) {
                if list_dir_calls >= MAX_AUTO_LIST_DIR_CALLS
                    || collected_files.len() >= MAX_AUTO_EXPAND_FILES
                {
                    return Err(expansion_limit());
                }
                if cancel.is_cancelled() || !self.is_current_gen(task_id, generation) {
                    return Ok(None);
                }
                list_dir_calls += 1;
                let page_ret = tokio::select! {biased; _=cancel.cancelled()=>return Ok(None),value=self
                .invoke_plugin_with_auth_retry(
                    provider_id,
                    "listDir",
                    account_id,
                    serde_json::json!({
                        "shareId": share_id,
                        "parentId": dir_id,
                        "parentPath": dir_path,
                        "cursor": cursor.as_deref(),
                        "limit": AUTO_LIST_DIR_PAGE_LIMIT,
                        "shareMeta": &*share_meta,
                        "cachedEntries": &seen_entries,"handoff":handoff,"accessCode":access_code,
                    }),
                )=>value}?;
                crate::captcha::check_browser_handoff(&page_ret, self.allow_loopback)?;
                if let Some(patch) = page_ret.get("shareMetaPatch") {
                    crate::share_session::merge_share_meta(share_meta, patch);
                }
                let page_entries = crate::share_session::parse_share_entries(&page_ret)?;
                for entry in page_entries {
                    ingest_share_entry(
                        entry,
                        Some(&dir_path),
                        &mut seen_entries,
                        &mut seen_entry_ids,
                        &mut seen_dir_ids,
                        &mut dir_queue,
                        &mut collected_files,
                    );
                    if collected_files.len() > MAX_AUTO_EXPAND_FILES {
                        return Err(expansion_limit());
                    }
                }
                let has_more = page_ret
                    .get("hasMore")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let next = page_ret
                    .get("nextCursor")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                match (has_more, next) {
                    (true, Some(nc))
                        if !nc.is_empty() && Some(nc.as_str()) != cursor.as_deref() =>
                    {
                        cursor = Some(nc);
                    }
                    _ => break,
                }
            }
        }

        if !selected.is_empty() {
            collected_files.retain(|e| selected.contains(&e.entry_id));
            if collected_files.len() != selected.len() {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    "requested share entry not found",
                ));
            }
        }
        Ok(Some(collected_files))
    }

    /// Exposes the cancellation token for graceful shutdown coordination.
    pub fn root_cancel(&self) -> &CancellationToken {
        &self.root_cancel
    }
}

async fn invoke_plugin_with_auth_retry(
    plugins: &Arc<dyn PluginRuntimeBridge>,
    accounts: &Arc<AccountService>,
    provider_id: &str,
    hook: &str,
    account_id: Option<&str>,
    payload: serde_json::Value,
) -> LoomiResult<serde_json::Value> {
    let req = PluginHookRequest {
        provider_id: provider_id.to_string(),
        hook: hook.to_string(),
        account_id: account_id.map(ToString::to_string),
        payload,
        allow_refresh_token_inject: false,
        is_auth_hook: false,
    };
    match plugins.invoke_hook(req.clone()).await {
        Ok(v) => Ok(v),
        Err(err) if err.code == ErrorCode::AuthExpired && account_id.is_some() => {
            let Some(aid) = account_id else {
                return Err(err);
            };
            accounts
                .ensure_fresh_token(provider_id, aid, true)
                .await
                .map_err(refresh_error)?;
            plugins.invoke_hook(req).await
        }
        Err(err) => Err(err),
    }
}

// Both submission and resumption must bind a share-wide URL to the same file.
// Only a share not yet listed may use a synthetic entry.
fn open_handoff_target<'a>(files: &'a [TaskFileEntry], meta: &TaskMeta) -> Option<&'a str> {
    if meta.entry_ids.as_ref().is_some_and(|ids| ids.len() > 1) {
        return None;
    }
    match files {
        [] => Some("0"),
        [entry] if meta.reopen_share && entry.status != "completed" => Some(&entry.entry_id),
        _ => None,
    }
}

fn pending_files(files: &[TaskFileEntry]) -> Vec<&TaskFileEntry> {
    files
        .iter()
        .filter(|file| file.status != "completed")
        .collect()
}

fn task_entry_payload(
    entries_for_task: &[&TaskFileEntry],
    meta: &TaskMeta,
) -> Vec<serde_json::Value> {
    entries_for_task
        .iter()
        .map(|e| {
            let name = meta
                .entry_names
                .get(&e.entry_id)
                .cloned()
                .unwrap_or_else(|| {
                    e.rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&e.rel_path)
                        .to_string()
                });
            serde_json::json!({
                "entryId": e.entry_id,
                "name": name,
                "relPath": e.rel_path,
                "sizeBytes": e.size_bytes,
                "fsId": meta.entry_tokens.get(&e.entry_id),
            })
        })
        .collect()
}

fn expansion_limit() -> LoomiError {
    LoomiError::new(
        ErrorCode::InvalidArgument,
        "share exceeds automatic expansion limit (2000 files / 30 pages); use share.open + share.list_dir to select entries",
    )
}

fn ingest_share_entry(
    mut entry: crate::models::ShareEntry,
    parent_path: Option<&str>,
    seen_entries: &mut Vec<crate::models::ShareEntry>,
    seen_entry_ids: &mut BTreeSet<String>,
    seen_dir_ids: &mut BTreeSet<String>,
    dir_queue: &mut VecDeque<(String, String)>,
    collected_files: &mut Vec<crate::models::ShareEntry>,
) {
    if let Some(pp) = parent_path.filter(|p| !p.is_empty())
        && (entry.rel_path.trim().is_empty()
            || (!entry.rel_path.contains('/') && entry.rel_path == entry.name))
    {
        entry.rel_path = format!("{}/{}", pp.trim_end_matches('/'), entry.name);
    }
    if !seen_entry_ids.insert(entry.entry_id.clone()) {
        return;
    }
    if entry.is_dir {
        if seen_dir_ids.insert(entry.entry_id.clone()) {
            dir_queue.push_back((entry.entry_id.clone(), entry.rel_path.clone()));
        }
    } else {
        collected_files.push(entry.clone());
    }
    seen_entries.push(entry);
}

fn apply_managed_download_auth(
    allowed_auth_domains: &[String],
    credential_binding: &crate::models::CredentialBinding,
    account_creds: Option<&crate::models::AccountCredentials>,
    dlink: &mut String,
    req_headers: &mut BTreeMap<String, String>,
) -> Option<String> {
    let mut cookies = None;
    let mut plugin_cookie_parts = Vec::new();
    if let Some(c) = account_creds {
        let host = url::Url::parse(dlink)
            .ok()
            .and_then(|u| u.host_str().map(ToString::to_string))
            .unwrap_or_default();
        let auth_ok = allowed_auth_domains.iter().any(|d| {
            let dl = d.to_ascii_lowercase();
            let hl = host.to_ascii_lowercase();
            hl == dl || hl.ends_with(&format!(".{dl}"))
        });
        if auth_ok {
            match credential_binding.mode {
                crate::models::CredentialBindingMode::Cookie
                | crate::models::CredentialBindingMode::Bearer => {
                    if matches!(
                        credential_binding.mode,
                        crate::models::CredentialBindingMode::Bearer
                    ) {
                        if let Some(ref tok) = c.access_token {
                            req_headers.retain(|k, _| !k.eq_ignore_ascii_case("authorization"));
                            req_headers
                                .insert("Authorization".to_string(), format!("Bearer {tok}"));
                        }
                    }
                    req_headers.retain(|k, v| {
                        if k.eq_ignore_ascii_case("cookie") {
                            let trimmed = v.trim();
                            if !trimmed.is_empty() {
                                plugin_cookie_parts.push(trimmed.to_string());
                            }
                            false
                        } else {
                            true
                        }
                    });
                    if let Some(managed) = c.cookies.as_ref().filter(|v| !v.trim().is_empty()) {
                        let extra = (!plugin_cookie_parts.is_empty())
                            .then(|| plugin_cookie_parts.join("; "));
                        cookies = Some(crate::http_engine::merge_cookies_managed_priority(
                            managed,
                            extra.as_deref(),
                        ));
                    } else if !plugin_cookie_parts.is_empty() {
                        cookies = Some(plugin_cookie_parts.join("; "));
                    }
                }
                crate::models::CredentialBindingMode::QueryToken => {
                    if let (Some(param), Some(tok)) = (
                        credential_binding.query_param.as_deref(),
                        c.access_token.as_deref(),
                    ) && let Ok(mut parsed) = url::Url::parse(dlink)
                    {
                        let already_present = parsed
                            .query_pairs()
                            .any(|(k, _)| k.eq_ignore_ascii_case(param));
                        if !already_present {
                            parsed.query_pairs_mut().append_pair(param, tok);
                            *dlink = parsed.to_string();
                        }
                    }
                }
                crate::models::CredentialBindingMode::CustomHeader => {
                    if let (Some(name), Some(tok)) = (
                        credential_binding.header_name.as_deref(),
                        c.access_token.as_deref(),
                    ) {
                        req_headers.retain(|k, _| !k.eq_ignore_ascii_case(name));
                        req_headers.insert(name.to_string(), tok.to_string());
                    }
                }
                crate::models::CredentialBindingMode::None => {}
            }
        }
    }
    cookies
}

struct PluginSourceRefresh {
    db: Arc<StateDb>,
    task_id: String,
    generation: u64,
    refreshed_checksum: OnceLock<ExpectedChecksum>,
    access_code: Option<Zeroizing<String>>,
    allow_loopback: bool,
    base_redirect_domains: Vec<String>,
    prefer_server_filename: bool,
    handoff: HandoffContext,
    plugins: Arc<dyn PluginRuntimeBridge>,
    accounts: Arc<AccountService>,
    vault: Arc<AccountVault>,
    provider_id: String,
    account_id: Option<String>,
    allowed_auth_domains: Vec<String>,
    credential_binding: crate::models::CredentialBinding,
    share_id: Option<String>,
    entry_id: String,
    staged_fid: Option<String>,
    staging_ref: Option<String>,
    cloud_dir_name: Option<String>,
    fs_id: String,
    entry_name: String,
    rel_path: String,
    size_bytes: Option<u64>,
    share_meta: Option<serde_json::Value>,
    allow_anonymous: bool,
}

#[async_trait]
impl SourceRefreshHook for PluginSourceRefresh {
    async fn refresh(&self) -> LoomiResult<String> {
        Ok(self.refresh_full().await?.url)
    }

    async fn refresh_full(&self) -> LoomiResult<RefreshedSource> {
        self.refresh_after_error(None)
            .await
            .map(|(source, _)| source)
    }

    fn fallback_filename(&self) -> Option<&str> {
        self.prefer_server_filename.then_some(&self.rel_path)
    }

    fn refreshed_checksum(&self) -> Option<&ExpectedChecksum> {
        self.refreshed_checksum.get()
    }

    async fn refresh_after_error(
        &self,
        forbidden: Option<serde_json::Value>,
    ) -> LoomiResult<(RefreshedSource, Option<Vec<String>>)> {
        let val = invoke_plugin_with_auth_retry(
            &self.plugins,
            &self.accounts,
            &self.provider_id,
            "resolveSource",
            self.account_id.as_deref(),
            serde_json::json!({
                "shareId": self.share_id,
                "entryId": self.entry_id,
                "stagedFid": self.staged_fid,
                "stagingRef": self.staging_ref,
                "cloudDirName": self.cloud_dir_name,
                "fsId": self.fs_id,
                "entryName": self.entry_name,
                "relPath": self.rel_path,
                "sizeBytes": self.size_bytes,
                "shareMeta": self.share_meta,
                "allowAnonymous": self.allow_anonymous,"handoff":self.handoff,
                "accessCode":self.access_code.as_ref().map(|s| s.as_str()),"refresh":true,"downloadError":forbidden,
            }),
        )
        .await?;
        // Persist before using the replacement URL: pause or restart can interrupt its transfer.
        if self.refreshed_checksum.get().is_none()
            && let Some(hash) = source_sha256(&val)
        {
            let stale = || LoomiError::new(ErrorCode::StaleGeneration, "refresh task changed");
            let mut row = self
                .db
                .get_task(&self.task_id)?
                .filter(|row| row.generation == self.generation)
                .ok_or_else(stale)?;
            let mut meta: TaskMeta = serde_json::from_str(&row.meta_json)?;
            if !meta.entry_sha256.contains_key(&self.entry_id) {
                meta.remember_sha256(&self.entry_id, hash);
                row.meta_json = serde_json::to_string(&meta)?;
                if !self.db.update_task_if_gen(&row, self.generation)? {
                    return Err(stale());
                }
                self.refreshed_checksum.get_or_init(|| ExpectedChecksum {
                    algorithm: crate::models::ChecksumAlgorithm::Sha256,
                    hex: hash.to_ascii_lowercase(),
                });
            }
        }
        crate::captcha::check_browser_handoff(&val, self.allow_loopback)?;
        let mut domains = self.base_redirect_domains.clone();
        for domain in redirect_domains(&val, self.allow_loopback)? {
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        let mut url = val
            .get("url")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| {
                LoomiError::new(
                    ErrorCode::ProviderUpstreamChanged,
                    "refresh resolveSource missing url",
                )
            })?;
        let mut headers = BTreeMap::new();
        if let Some(hobj) = val.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in hobj {
                if let Some(s) = v.as_str() {
                    headers.insert(k.clone(), s.to_string());
                }
            }
        }
        inject_browser_headers(&self.handoff, &mut headers);
        let fresh_creds = match self.account_id.as_deref() {
            Some(aid) => self
                .vault
                .get_credentials(&self.provider_id, aid)
                .ok()
                .flatten(),
            None => None,
        };
        let cookies = apply_managed_download_auth(
            &self.allowed_auth_domains,
            &self.credential_binding,
            fresh_creds.as_ref(),
            &mut url,
            &mut headers,
        );
        Ok((
            RefreshedSource {
                url,
                headers: Some(headers),
                cookies,
            },
            Some(domains),
        ))
    }
}

fn clear_transient_plugin_resolution(meta: &mut TaskMeta) {
    meta.staged_ref = None;
    meta.staging_cloud_dir_name = None;
    meta.staged_fids.clear();
    meta.staging_batch_key = None;
    clear_resolved_sources(meta);
}

fn clear_resolved_sources(meta: &mut TaskMeta) {
    meta.resolved_direct_url = None;
    meta.resolved_sources.clear();
    meta.has_resolved_direct_url = false;
}

fn parse_meta(json: &str) -> TaskMeta {
    serde_json::from_str(json).unwrap_or_default()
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

/// Removes empty subdirectories created for a removed torrent strictly inside `save_dir`
/// (never deletes `save_dir` itself).
fn cleanup_empty_parents_strictly_inside(start_dir: Option<&Path>, save_dir: &Path) {
    let Ok(canon_base) = std::fs::canonicalize(save_dir) else {
        return;
    };
    let mut cur = start_dir.map(Path::to_path_buf);
    while let Some(dir) = cur {
        let Ok(canon_cur) = std::fs::canonicalize(&dir) else {
            break;
        };
        if canon_cur == canon_base || !canon_cur.starts_with(&canon_base) {
            break;
        }
        let is_empty = std::fs::read_dir(&dir)
            .ok()
            .is_some_and(|mut it| it.next().is_none());
        if !is_empty {
            break;
        }
        if std::fs::remove_dir(&dir).is_err() {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
}
