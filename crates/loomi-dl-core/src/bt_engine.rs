use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use librqbit::api::TorrentIdOrHash;
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ListenerOptions, ManagedTorrent, Session,
    SessionOptions, SessionPersistenceConfig, TorrentStats, TorrentStatsState,
};

type ManagedTorrentHandle = Arc<ManagedTorrent>;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use utoipa::ToSchema;

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::fs_util::{
    atomic_write_file, check_disk_space_available, ensure_writable_save_dir, sanitize_relative_path,
};
use crate::http_engine::{HttpDownloadRequest, build_http_client, send_with_manual_redirects};
use crate::models::{
    MAX_TORRENT_BYTES, ProxyConfig, SESSION_TTL_SECS, TransferOutput, resolve_page_limit,
};
use crate::ssrf::validate_url_and_dns;

pub const BT_METADATA_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BtFileEntryView {
    pub index: usize,
    pub rel_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BtInspectView {
    pub inspect_token: String,
    pub info_hash: String,
    pub name: String,
    pub total_bytes: u64,
    pub total_files: usize,
    pub files: Vec<BtFileEntryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub enum BtSource {
    Url(String),
    TorrentFilePath(PathBuf),
    InspectToken(String),
}

#[derive(Debug, Clone)]
pub struct BtInspectRequest {
    pub source: BtSource,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
    pub allow_loopback: bool,
    pub proxy: ProxyConfig,
    pub metadata_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct BtAddRequest {
    pub source: BtSource,
    pub save_dir: PathBuf,
    pub selected_file_indices: Option<Vec<usize>>,
    pub seed_after_complete: bool,
    pub initial_peers: Option<Vec<SocketAddr>>,
    pub allow_loopback: bool,
    pub proxy: ProxyConfig,
    pub metadata_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct BtAddedInfo {
    pub task_handle_id: usize,
    pub info_hash: String,
    pub managed_paths: Vec<String>,
    pub total_bytes: u64,
    pub files: Vec<BtFileEntryView>,
}

#[derive(Debug, Clone)]
pub struct BtStatusSnapshot {
    pub is_paused: bool,
    pub is_finished: bool,
    pub progress_bytes: u64,
    pub total_bytes: u64,
    pub uploaded_bytes: u64,
    pub download_speed_bps: u64,
    pub file_progress: Vec<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtSessionSnapshotEntry {
    pub info_hash: String,
    pub save_dir: String,
    pub selected_files: Vec<usize>,
    pub seed_after_complete: bool,
}

struct CachedInspectSession {
    info_hash: String,
    name: String,
    torrent_bytes: Bytes,
    files: Vec<BtFileEntryView>,
    total_bytes: u64,
    last_access: Instant,
    expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone, Debug)]
pub struct BtEngineConfig {
    pub state_dir: PathBuf,
    pub default_download_dir: PathBuf,
    pub enable_dht: bool,
    pub enable_listen: bool,
    pub listen_addr: Option<SocketAddr>,
    pub metadata_timeout: Duration,
}

impl BtEngineConfig {
    pub fn new(state_dir: PathBuf, default_download_dir: PathBuf) -> Self {
        Self {
            state_dir,
            default_download_dir,
            enable_dht: true,
            enable_listen: true,
            listen_addr: None,
            metadata_timeout: BT_METADATA_TIMEOUT,
        }
    }
}

/// Pure Rust BitTorrent/magnet adapter built on standard `librqbit 9.1.0`.
/// Keeps `loomi-dl` atomic session snapshots to prevent 0-byte corruption on disk-full errors.
const MAX_TRACKED_EXPIRED_TOKENS: usize = 1024;

pub struct BtEngine {
    session: Arc<Session>,
    snapshot_path: PathBuf,
    inspect_sessions: Mutex<BTreeMap<String, CachedInspectSession>>,
    expired_or_closed_tokens: Mutex<Vec<String>>,
    active_handles: RwLock<BTreeMap<usize, ManagedTorrentHandle>>,
    snapshot_entries: Mutex<BTreeMap<String, BtSessionSnapshotEntry>>,
    default_timeout: Duration,
    ttl: Duration,
}

impl BtEngine {
    pub async fn new(cfg: BtEngineConfig) -> LoomiResult<Arc<Self>> {
        crate::init_crypto_provider();
        std::fs::create_dir_all(&cfg.state_dir)?;
        std::fs::create_dir_all(&cfg.default_download_dir)?;

        let snapshot_path = cfg.state_dir.join("bt-session.snapshot.json");
        // Fail closed on corrupt snapshot files instead of silently overwriting them.
        let existing_snapshot = load_snapshot(&snapshot_path)?;

        let mut opts = SessionOptions::default();
        opts.fastresume = true;
        let persistence_dir = cfg.state_dir.join("bt-persistence");
        std::fs::create_dir_all(&persistence_dir)?;
        opts.persistence = Some(SessionPersistenceConfig::Json {
            folder: Some(persistence_dir),
        });
        opts.disable_trackers = false;
        if !cfg.enable_dht {
            opts.dht = None;
        }
        if cfg.enable_listen {
            let mut lopts = ListenerOptions::default();
            if let Some(addr) = cfg.listen_addr {
                lopts.listen_addr = addr;
            }
            opts.listen = Some(lopts);
        } else {
            opts.listen = None;
        }

        let session = Session::new_with_opts(cfg.default_download_dir.clone(), opts)
            .await
            .map_err(|err| {
                tracing::error!(phase = "bt_init", error = %err, "failed to start librqbit session");
                LoomiError::new(
                    ErrorCode::InvalidConfig,
                    format!("failed to start librqbit session: {err}"),
                )
            })?;

        // Re-index any torrents restored by librqbit persistence so callers can resume them.
        let restored_handles = std::sync::Mutex::new(BTreeMap::new());
        session.with_torrents(|iter| {
            let mut map = restored_handles.lock().unwrap_or_else(|e| e.into_inner());
            for (id, handle) in iter {
                map.insert(id, handle.clone());
            }
        });
        let restored_handles = restored_handles.into_inner().unwrap_or_default();

        Ok(Arc::new(Self {
            session,
            snapshot_path,
            inspect_sessions: Mutex::new(BTreeMap::new()),
            expired_or_closed_tokens: Mutex::new(Vec::new()),
            active_handles: RwLock::new(restored_handles),
            snapshot_entries: Mutex::new(existing_snapshot),
            default_timeout: cfg.metadata_timeout,
            ttl: Duration::from_secs(SESSION_TTL_SECS as u64),
        }))
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    /// Finds an active or persisted torrent handle ID by lowercase hex `info_hash`.
    pub fn find_handle_id_by_info_hash(&self, info_hash: &str) -> LoomiResult<Option<usize>> {
        let target = info_hash.trim().to_ascii_lowercase();
        let guard = self.active_handles.read().map_err(|_| {
            LoomiError::new(ErrorCode::InvalidConfig, "BT handle registry poisoned")
        })?;
        Ok(guard
            .iter()
            .find(|(_, h)| h.info_hash().as_string().eq_ignore_ascii_case(&target))
            .map(|(id, _)| *id))
    }

    /// Reads local `.torrent` file enforcing existence (`57`), regular file, `<=20 MiB`, and valid bencode (`13`).
    pub fn read_local_torrent_bytes(path: &Path) -> LoomiResult<Bytes> {
        if !path.exists() {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("torrent file not found: {}", path.display()),
            ));
        }
        let meta = std::fs::metadata(path).map_err(|_| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                "cannot read torrent file metadata",
            )
        })?;
        if !meta.is_file() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "torrentFilePath must refer to a regular file",
            ));
        }
        if meta.len() > MAX_TORRENT_BYTES {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("torrent file exceeds {MAX_TORRENT_BYTES} byte limit"),
            ));
        }
        let raw = std::fs::read(path)
            .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "cannot read torrent file"))?;
        librqbit::torrent_from_bytes(&raw).map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid bencode torrent file: {err}"),
            )
        })?;
        Ok(Bytes::from(raw))
    }

    /// Inspects a magnet URI, remote `.torrent` URL (SSRF-checked), local `.torrent`,
    /// or reuses an existing `inspectToken` for cursor pagination.
    pub async fn inspect(&self, req: BtInspectRequest) -> LoomiResult<BtInspectView> {
        let limit = resolve_page_limit(req.limit)?;
        self.evict_expired_inspects().await;

        let offset = parse_offset_cursor(req.cursor.as_deref())?;

        if let BtSource::InspectToken(ref token) = req.source {
            let mut map = self.inspect_sessions.lock().await;
            let Some(sess) = map.get_mut(token) else {
                let expired = self.expired_or_closed_tokens.lock().await;
                if expired.iter().any(|t| t == token) {
                    return Err(LoomiError::new(
                        ErrorCode::BtInspectExpired,
                        "bt inspect session expired or closed",
                    ));
                }
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    format!("bt inspect token {token} not found"),
                ));
            };
            sess.last_access = Instant::now();
            sess.expires_at = chrono::Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECS);
            return Ok(build_inspect_page(token, sess, offset, limit));
        }

        let (add, _is_magnet) = self
            .resolve_add_torrent(&req.source, req.allow_loopback, &req.proxy)
            .await?;
        let timeout = if req.metadata_timeout.is_zero() {
            self.default_timeout
        } else {
            req.metadata_timeout
        };
        let list_fut = self.session.add_torrent(
            add,
            Some(AddTorrentOptions {
                list_only: true,
                ..Default::default()
            }),
        );
        let resp = tokio::time::timeout(timeout, list_fut)
            .await
            .map_err(|_| {
                LoomiError::new(
                    ErrorCode::BtMetadataTimeout,
                    "timed out waiting for torrent metadata",
                )
            })?
            .map_err(|err| map_bt_add_error(err))?;

        let AddTorrentResponse::ListOnly(info) = resp else {
            return Err(LoomiError::new(
                ErrorCode::InvalidConfig,
                "unexpected librqbit list_only response",
            ));
        };

        let mut files = Vec::new();
        let mut total_bytes = 0u64;
        for (idx, fd) in info.info.iter_file_details().enumerate() {
            let raw_rel = fd.filename.to_pathbuf().to_string_lossy().to_string();
            let safe_rel = sanitize_relative_path(&raw_rel)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| format!("file-{idx}"));
            total_bytes = total_bytes.saturating_add(fd.len);
            files.push(BtFileEntryView {
                index: idx,
                rel_path: safe_rel,
                size_bytes: fd.len,
            });
        }
        let name = info
            .info
            .name()
            .map(|n| n.to_string())
            .unwrap_or_else(|| info.info_hash.as_string());

        let token = format!("bti-{}", uuid::Uuid::new_v4());
        let sess = CachedInspectSession {
            info_hash: info.info_hash.as_string(),
            name,
            torrent_bytes: info.torrent_bytes,
            files,
            total_bytes,
            last_access: Instant::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECS),
        };
        let view = build_inspect_page(&token, &sess, offset, limit);
        self.inspect_sessions.lock().await.insert(token, sess);
        Ok(view)
    }

    /// Explicitly releases a cached `BtInspectSession`.
    pub async fn inspect_close(&self, token: &str) -> LoomiResult<()> {
        let removed = self.inspect_sessions.lock().await.remove(token);
        if removed.is_none() {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("inspect token {token} not found"),
            ));
        }
        self.record_expired_token(token).await;
        Ok(())
    }

    /// Validates that `inspectToken` refers to an active `BtInspectSession` (`49` expired/closed, `57` unknown).
    pub async fn validate_inspect_token(&self, token: &str) -> LoomiResult<()> {
        self.evict_expired_inspects().await;
        if self.inspect_sessions.lock().await.contains_key(token) {
            return Ok(());
        }
        let expired = self.expired_or_closed_tokens.lock().await;
        if expired.iter().any(|t| t == token) {
            return Err(LoomiError::new(
                ErrorCode::BtInspectExpired,
                "bt inspect session expired or closed",
            ));
        }
        Err(LoomiError::new(
            ErrorCode::ResourceNotFound,
            format!("bt inspect token {token} not found"),
        ))
    }

    /// Adds a torrent/magnet task with optional file selection and returns registered `managedPaths`.
    pub async fn add_task(&self, req: BtAddRequest) -> LoomiResult<BtAddedInfo> {
        ensure_writable_save_dir(&req.save_dir)?;
        if let Some(ref indices) = req.selected_file_indices
            && indices.is_empty()
        {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "selectedFileIndices must not be empty",
            ));
        }

        let (add, known_bytes) = match req.source {
            BtSource::InspectToken(ref token) => {
                self.evict_expired_inspects().await;
                let mut map = self.inspect_sessions.lock().await;
                let Some(sess) = map.get_mut(token) else {
                    let expired = self.expired_or_closed_tokens.lock().await;
                    if expired.iter().any(|t| t == token) {
                        return Err(LoomiError::new(
                            ErrorCode::BtInspectExpired,
                            "bt inspect session expired or closed",
                        ));
                    }
                    return Err(LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        format!("bt inspect token {token} not found"),
                    ));
                };
                sess.last_access = Instant::now();
                let est =
                    estimate_selected_bytes(&sess.files, req.selected_file_indices.as_deref());
                // Keep inspect session valid until TTL or explicit close (`spec.md` §2 F2.3).
                (
                    AddTorrent::from_bytes(sess.torrent_bytes.clone()),
                    Some(est),
                )
            }
            ref other => {
                let (add, raw_torrent_bytes) = self
                    .resolve_add_torrent(other, req.allow_loopback, &req.proxy)
                    .await?;
                let est = raw_torrent_bytes.as_deref().and_then(|raw| {
                    estimate_torrent_bytes(raw, req.selected_file_indices.as_deref())
                });
                (add, est)
            }
        };

        // Pre-flight disk space check before starting peer I/O when torrent size is known.
        if let Some(est) = known_bytes {
            check_disk_space_available(&req.save_dir, est)?;
        }

        let timeout = if req.metadata_timeout.is_zero() {
            self.default_timeout
        } else {
            req.metadata_timeout
        };
        let add_opts = AddTorrentOptions {
            paused: false,
            overwrite: true,
            only_files: req.selected_file_indices.clone(),
            output_folder: Some(req.save_dir.to_string_lossy().to_string()),
            initial_peers: req.initial_peers,
            ..Default::default()
        };

        let resp = tokio::time::timeout(timeout, self.session.add_torrent(add, Some(add_opts)))
            .await
            .map_err(|_| {
                tracing::warn!(phase = "bt_add", "timed out waiting for BT metadata");
                LoomiError::new(
                    ErrorCode::BtMetadataTimeout,
                    "timed out waiting for BT metadata",
                )
            })?
            .map_err(|err| {
                let mapped = map_bt_add_error(err);
                tracing::warn!(
                    phase = "bt_add",
                    error_code = mapped.code.code_str(),
                    "failed to add BT torrent"
                );
                mapped
            })?;

        let (tid, handle, was_newly_added) = match resp {
            AddTorrentResponse::Added(id, h) => (id, h, true),
            AddTorrentResponse::AlreadyManaged(id, h) => (id, h, false),
            AddTorrentResponse::ListOnly(_) => {
                return Err(LoomiError::new(
                    ErrorCode::InvalidConfig,
                    "unexpected list_only response while adding torrent",
                ));
            }
        };

        // Ensure storage initialization finishes so subsequent pause/update_files act on Paused/Live.
        tokio::time::timeout(timeout, handle.wait_until_initialized())
            .await
            .map_err(|_| {
                LoomiError::new(
                    ErrorCode::BtMetadataTimeout,
                    "timed out waiting for BT storage initialization",
                )
            })?
            .map_err(map_bt_add_error)?;

        // Align existing AlreadyManaged handle selection to this request before computing outputs.
        if !was_newly_added && let Some(ref sel) = req.selected_file_indices {
            let set: HashSet<usize> = sel.iter().copied().collect();
            self.session
                .update_only_files(&handle, &set)
                .await
                .map_err(|err| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        format!("failed to align existing torrent file selection: {err}"),
                    )
                })?;
        }

        let (info_hash, files, total_bytes, managed_paths) =
            extract_handle_metadata(&handle, &req.save_dir, req.selected_file_indices.as_deref())?;

        // Check disk space again for magnet links whose size was unknown before metadata fetch.
        // Only remove newly added handles; never tear down AlreadyManaged shared handles.
        if let Err(err) = check_disk_space_available(&req.save_dir, total_bytes) {
            if was_newly_added
                && let Err(del_err) = self.session.delete(TorrentIdOrHash::Id(tid), false).await
            {
                tracing::warn!(phase = "bt_disk_check", error = %del_err, "failed removing newly added BT handle after disk check failure");
            }
            tracing::warn!(
                phase = "bt_disk_check",
                error_code = err.code.code_str(),
                info_hash = %info_hash,
                "insufficient disk space for BT torrent"
            );
            return Err(err);
        }

        self.active_handles
            .write()
            .map_err(|_| LoomiError::new(ErrorCode::InvalidConfig, "BT handle registry poisoned"))?
            .insert(tid, handle.clone());

        self.persist_snapshot_entry(BtSessionSnapshotEntry {
            info_hash: info_hash.clone(),
            save_dir: req.save_dir.to_string_lossy().to_string(),
            selected_files: req
                .selected_file_indices
                .unwrap_or_else(|| files.iter().map(|f| f.index).collect()),
            seed_after_complete: req.seed_after_complete,
        })
        .await?;

        Ok(BtAddedInfo {
            task_handle_id: tid,
            info_hash,
            managed_paths,
            total_bytes,
            files,
        })
    }

    /// Updates selected files on an active/paused/completed/seeding torrent.
    /// Explicitly unpauses when the torrent was paused after completion and newly added files need fetching.
    pub async fn update_files(
        &self,
        handle_id: usize,
        selected_indices: &[usize],
        save_dir: &Path,
    ) -> LoomiResult<Vec<String>> {
        if selected_indices.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "selectedFileIndices must not be empty",
            ));
        }
        let handle = self.get_handle(handle_id)?;
        if matches!(handle.stats().state, TorrentStatsState::Initializing { .. }) {
            tokio::time::timeout(Duration::from_secs(30), handle.wait_until_initialized())
                .await
                .map_err(|_| {
                    LoomiError::new(
                        ErrorCode::BtMetadataTimeout,
                        "timed out waiting for BT torrent initialization before updating files",
                    )
                })?
                .map_err(map_bt_add_error)?;
        }
        let (info_hash, files, _total_cur, managed_paths) =
            extract_handle_metadata(&handle, save_dir, Some(selected_indices))?;
        let stats_before = handle.stats();
        let needed_bytes: u64 = files
            .iter()
            .filter(|f| selected_indices.contains(&f.index))
            .fold(0u64, |acc, f| {
                let done = stats_before
                    .file_progress
                    .get(f.index)
                    .copied()
                    .unwrap_or(0);
                acc.saturating_add(f.size_bytes.saturating_sub(done))
            });
        if needed_bytes > 0 {
            check_disk_space_available(save_dir, needed_bytes)?;
        }

        let set: HashSet<usize> = selected_indices.iter().copied().collect();
        let was_live = matches!(stats_before.state, TorrentStatsState::Live);
        if was_live {
            self.session.pause(&handle).await.map_err(|err| {
                LoomiError::new(
                    ErrorCode::InvalidStateTransition,
                    format!("failed to pause live torrent before updating files: {err}"),
                )
            })?;
        }
        if let Err(err) = self.session.update_only_files(&handle, &set).await {
            if was_live && let Err(unpause_err) = self.session.unpause(&handle).await {
                tracing::warn!(phase = "bt_update_files", error = %unpause_err, "failed restoring live torrent after update_only_files error");
            }
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("failed to update torrent files: {err}"),
            ));
        }

        let stats_after = handle.stats();
        // librqbit leaves paused torrents paused after update_only_files; also unpause live seeding
        // torrents toggled through pause -> update_only_files so newly added files start immediately.
        if was_live
            || (matches!(
                stats_after.state,
                TorrentStatsState::Paused | TorrentStatsState::Initializing { paused: true }
            ) && !stats_after.finished)
        {
            self.session.unpause(&handle).await.map_err(|err| {
                LoomiError::new(
                    ErrorCode::InvalidStateTransition,
                    format!("failed to resume torrent after file update: {err}"),
                )
            })?;
        }

        {
            let mut snaps = self.snapshot_entries.lock().await;
            let mut candidate = snaps.clone();
            if let Some(entry) = candidate.get_mut(&info_hash) {
                entry.selected_files = selected_indices.to_vec();
            }
            self.save_snapshot_locked(&candidate)?;
            *snaps = candidate;
        }
        Ok(managed_paths)
    }

    pub async fn pause_task(&self, handle_id: usize) -> LoomiResult<()> {
        let handle = self.get_handle(handle_id)?;
        self.session.pause(&handle).await.map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidStateTransition,
                format!("failed to pause torrent: {err}"),
            )
        })
    }

    pub async fn resume_task(&self, handle_id: usize) -> LoomiResult<()> {
        let handle = self.get_handle(handle_id)?;
        self.session.unpause(&handle).await.map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidStateTransition,
                format!("failed to resume torrent: {err}"),
            )
        })
    }

    /// Stops uploading for a completed/seeding torrent without removing the task or local files.
    pub async fn stop_seeding(&self, handle_id: usize) -> LoomiResult<()> {
        self.pause_task(handle_id).await
    }

    pub async fn remove_task(&self, handle_id: usize, info_hash: Option<&str>) -> LoomiResult<()> {
        self.active_handles
            .write()
            .map_err(|_| LoomiError::new(ErrorCode::InvalidConfig, "BT handle registry poisoned"))?
            .remove(&handle_id);
        if let Err(err) = self
            .session
            .delete(TorrentIdOrHash::Id(handle_id), false)
            .await
        {
            tracing::warn!(phase = "bt_remove", handle_id, error = %err, "failed removing BT handle from session");
        }
        if let Some(hash) = info_hash {
            let mut snaps = self.snapshot_entries.lock().await;
            let mut candidate = snaps.clone();
            candidate.remove(hash);
            self.save_snapshot_locked(&candidate)?;
            *snaps = candidate;
        }
        Ok(())
    }

    pub fn stats(&self, handle_id: usize) -> Option<BtStatusSnapshot> {
        let handle = self.active_handles.read().ok()?.get(&handle_id).cloned()?;
        let st: TorrentStats = handle.stats();
        let down_bps = st
            .live
            .as_ref()
            .map(|l| l.download_speed.as_bytes())
            .unwrap_or(0);
        Some(BtStatusSnapshot {
            is_paused: matches!(
                st.state,
                TorrentStatsState::Paused | TorrentStatsState::Initializing { paused: true }
            ),
            is_finished: st.finished,
            progress_bytes: st.progress_bytes,
            total_bytes: st.total_bytes,
            uploaded_bytes: st.uploaded_bytes,
            download_speed_bps: down_bps,
            file_progress: st.file_progress,
            error: st.error,
        })
    }

    /// Builds `TransferOutput[]` exclusively for the selected files of a completed torrent.
    pub fn build_outputs(
        &self,
        handle_id: usize,
        save_dir: &Path,
        selected_indices: Option<&[usize]>,
    ) -> LoomiResult<Vec<TransferOutput>> {
        let handle = self.get_handle(handle_id)?;
        let (_hash, files, _total, _managed) =
            extract_handle_metadata(&handle, save_dir, selected_indices)?;
        let selected_set: Option<HashSet<usize>> =
            selected_indices.map(|s| s.iter().copied().collect());
        let mut out = Vec::new();
        for f in files {
            if let Some(ref set) = selected_set
                && !set.contains(&f.index)
            {
                continue;
            }
            let abs = save_dir.join(&f.rel_path);
            let size = std::fs::metadata(&abs)
                .map_err(|err| {
                    LoomiError::new(
                        ErrorCode::ResourceNotFound,
                        format!(
                            "torrent output file '{}' missing on disk: {err}",
                            abs.display()
                        ),
                    )
                })?
                .len();
            out.push(TransferOutput {
                entry_id: f.index.to_string(),
                rel_path: f.rel_path,
                abs_path: abs.to_string_lossy().to_string(),
                size_bytes: size,
                checksum_hex: None,
            });
        }
        Ok(out)
    }

    /// Persists the current BT snapshot atomically without clobbering existing data on error.
    pub async fn write_snapshot_atomic(&self) -> LoomiResult<()> {
        let snaps = self.snapshot_entries.lock().await;
        self.save_snapshot_locked(&snaps)
    }

    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_path
    }

    pub async fn shutdown(&self) {
        if let Err(err) = self.write_snapshot_atomic().await {
            tracing::warn!(phase = "bt_shutdown", error = %err, "failed persisting BT snapshot during shutdown");
        }
        let handles: Vec<ManagedTorrentHandle> = match self.active_handles.read() {
            Ok(guard) => guard.values().cloned().collect(),
            Err(_) => {
                tracing::warn!(
                    phase = "bt_shutdown",
                    "BT handle registry poisoned during shutdown"
                );
                return;
            }
        };
        for h in handles {
            if let Err(err) = self.session.pause(&h).await {
                tracing::warn!(phase = "bt_shutdown", error = %err, "failed pausing BT handle during shutdown");
            }
        }
    }

    async fn resolve_add_torrent(
        &self,
        source: &BtSource,
        allow_loopback: bool,
        proxy: &ProxyConfig,
    ) -> LoomiResult<(AddTorrent<'static>, Option<Bytes>)> {
        match source {
            BtSource::TorrentFilePath(path) => {
                let bytes = Self::read_local_torrent_bytes(path)?;
                Ok((AddTorrent::from_bytes(bytes.clone()), Some(bytes)))
            }
            BtSource::Url(raw) if raw.trim().to_ascii_lowercase().starts_with("magnet:") => {
                Ok((AddTorrent::from_url(raw.trim().to_string()), None))
            }
            BtSource::Url(raw) => {
                // Fetch remote .torrent through host SSRF + redirect + 20 MiB checks.
                validate_url_and_dns(raw, allow_loopback).await?;
                let client = build_http_client(proxy)?;
                let req = HttpDownloadRequest {
                    allow_loopback,
                    ..Default::default()
                };
                let cancel = tokio_util::sync::CancellationToken::new();
                let (resp, _) = send_with_manual_redirects(
                    &client,
                    reqwest::Method::GET,
                    raw,
                    reqwest::header::HeaderMap::new(),
                    &req,
                    &cancel,
                )
                .await?;
                if !resp.status().is_success() {
                    return Err(LoomiError::new(
                        ErrorCode::UpstreamHttpError,
                        format!(
                            "failed to fetch remote .torrent (HTTP {})",
                            resp.status().as_u16()
                        ),
                    ));
                }
                let mut buf = Vec::new();
                let mut stream = resp.bytes_stream();
                while let Some(chunk_res) = stream.next().await {
                    let chunk = chunk_res.map_err(|err| {
                        LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            format!("error reading remote .torrent: {}", err.without_url()),
                        )
                    })?;
                    if (buf.len() + chunk.len()) as u64 > MAX_TORRENT_BYTES {
                        return Err(LoomiError::new(
                            ErrorCode::InvalidArgument,
                            format!("remote torrent exceeds {MAX_TORRENT_BYTES} byte limit"),
                        ));
                    }
                    buf.extend_from_slice(&chunk);
                }
                librqbit::torrent_from_bytes(&buf).map_err(|err| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid remote bencode torrent: {err}"),
                    )
                })?;
                let b = Bytes::from(buf);
                Ok((AddTorrent::from_bytes(b.clone()), Some(b)))
            }
            BtSource::InspectToken(_) => Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "unexpected inspectToken branch",
            )),
        }
    }

    async fn evict_expired_inspects(&self) {
        let mut evicted = Vec::new();
        {
            let mut map = self.inspect_sessions.lock().await;
            map.retain(|k, v| {
                let keep = v.last_access.elapsed() < self.ttl;
                if !keep {
                    evicted.push(k.clone());
                }
                keep
            });
        }
        for tok in evicted {
            self.record_expired_token(&tok).await;
        }
    }

    async fn record_expired_token(&self, token: &str) {
        let mut list = self.expired_or_closed_tokens.lock().await;
        if !list.iter().any(|t| t == token) {
            if list.len() >= MAX_TRACKED_EXPIRED_TOKENS {
                list.remove(0);
            }
            list.push(token.to_string());
        }
    }

    fn get_handle(&self, handle_id: usize) -> LoomiResult<ManagedTorrentHandle> {
        self.active_handles
            .read()
            .map_err(|_| LoomiError::new(ErrorCode::InvalidConfig, "BT handle registry poisoned"))?
            .get(&handle_id)
            .cloned()
            .ok_or_else(|| {
                LoomiError::new(
                    ErrorCode::TaskNotFound,
                    format!("BT torrent handle {handle_id} not found"),
                )
            })
    }

    async fn persist_snapshot_entry(&self, entry: BtSessionSnapshotEntry) -> LoomiResult<()> {
        let mut snaps = self.snapshot_entries.lock().await;
        let mut candidate = snaps.clone();
        candidate.insert(entry.info_hash.clone(), entry);
        self.save_snapshot_locked(&candidate)?;
        *snaps = candidate;
        Ok(())
    }

    fn save_snapshot_locked(
        &self,
        snaps: &BTreeMap<String, BtSessionSnapshotEntry>,
    ) -> LoomiResult<()> {
        let json = serde_json::to_vec_pretty(snaps)?;
        atomic_write_file(&self.snapshot_path, &json)
    }

    /// Expires a cached inspect session immediately (helper used in tests).
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub async fn expire_inspect_for_test(&self, token: &str) {
        if let Some(sess) = self.inspect_sessions.lock().await.get_mut(token) {
            sess.last_access = Instant::now() - self.ttl - Duration::from_secs(1);
        }
    }
}

fn load_snapshot(path: &Path) -> LoomiResult<BTreeMap<String, BtSessionSnapshotEntry>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read(path).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot read BT session snapshot {}: {err}", path.display()),
        )
    })?;
    serde_json::from_slice(&raw).map_err(|err| {
        tracing::error!(
            phase = "bt_snapshot_load",
            path = %path.display(),
            error = %err,
            "BT session snapshot corrupted; preserving original file"
        );
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("corrupt BT session snapshot {}: {err}", path.display()),
        )
    })
}

fn estimate_selected_bytes(files: &[BtFileEntryView], selected: Option<&[usize]>) -> u64 {
    let selected_set: Option<HashSet<usize>> = selected.map(|s| s.iter().copied().collect());
    files
        .iter()
        .filter(|f| selected_set.as_ref().is_none_or(|s| s.contains(&f.index)))
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes))
}

fn estimate_torrent_bytes(raw: &[u8], selected: Option<&[usize]>) -> Option<u64> {
    let meta = librqbit::torrent_from_bytes(raw).ok()?;
    let selected_set: Option<HashSet<usize>> = selected.map(|s| s.iter().copied().collect());
    let mut total = 0u64;
    if let Some(files) = meta.info.data.files.as_ref() {
        for (idx, fd) in files.iter().enumerate() {
            if selected_set.as_ref().is_none_or(|s| s.contains(&idx)) {
                total = total.saturating_add(fd.length);
            }
        }
    } else if let Some(len) = meta.info.data.length {
        if selected_set.as_ref().is_none_or(|s| s.contains(&0)) {
            total = len;
        }
    }
    Some(total)
}

fn extract_handle_metadata(
    handle: &ManagedTorrentHandle,
    save_dir: &Path,
    selected: Option<&[usize]>,
) -> LoomiResult<(String, Vec<BtFileEntryView>, u64, Vec<String>)> {
    let info_hash = handle.info_hash().as_string();
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    let mut managed_paths = Vec::new();
    let selected_set: Option<HashSet<usize>> = selected.map(|s| s.iter().copied().collect());

    handle
        .with_metadata(|meta| {
            // librqbit writes every file directly under output_folder + fi.relative_filename
            // without prepending meta.info.name().
            for (idx, fi) in meta.file_infos.iter().enumerate() {
                let raw_rel = fi.relative_filename.to_string_lossy().to_string();
                let rel_path = sanitize_relative_path(&raw_rel)
                    .unwrap_or_else(|_| PathBuf::from(format!("file-{idx}")));
                let rel_str = rel_path.to_string_lossy().replace('\\', "/");
                let include = selected_set
                    .as_ref()
                    .map(|set| set.contains(&idx))
                    .unwrap_or(true);
                if include {
                    total_bytes = total_bytes.saturating_add(fi.len);
                    managed_paths.push(save_dir.join(&rel_path).to_string_lossy().to_string());
                }
                files.push(BtFileEntryView {
                    index: idx,
                    rel_path: rel_str,
                    size_bytes: fi.len,
                });
            }
        })
        .map_err(|err| {
            LoomiError::new(
                ErrorCode::BtMetadataTimeout,
                format!("torrent metadata unavailable: {err}"),
            )
        })?;

    Ok((info_hash, files, total_bytes, managed_paths))
}

fn build_inspect_page(
    token: &str,
    sess: &CachedInspectSession,
    offset: usize,
    limit: usize,
) -> BtInspectView {
    let total_files = sess.files.len();
    let end = (offset + limit).min(total_files);
    let page_files = if offset < total_files {
        sess.files[offset..end].to_vec()
    } else {
        Vec::new()
    };
    let next_cursor = if end < total_files {
        Some(end.to_string())
    } else {
        None
    };
    BtInspectView {
        inspect_token: token.to_string(),
        info_hash: sess.info_hash.clone(),
        name: sess.name.clone(),
        total_bytes: sess.total_bytes,
        total_files,
        files: page_files,
        next_cursor,
        expires_at: sess.expires_at.to_rfc3339(),
    }
}

fn parse_offset_cursor(cursor: Option<&str>) -> LoomiResult<usize> {
    match cursor {
        None => Ok(0),
        Some(c) if c.trim().is_empty() => Ok(0),
        Some(c) => c
            .trim()
            .parse::<usize>()
            .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "invalid bt inspect cursor")),
    }
}

fn map_bt_add_error(err: impl std::fmt::Display) -> LoomiError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("timeout") || lower.contains("timed out") {
        LoomiError::new(ErrorCode::BtMetadataTimeout, msg)
    } else if lower.contains("bencode") || lower.contains("invalid") {
        LoomiError::new(ErrorCode::InvalidArgument, msg)
    } else {
        LoomiError::new(ErrorCode::NetworkErrorOrTimeout, msg)
    }
}
