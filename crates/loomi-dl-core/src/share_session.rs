use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore};
use utoipa::ToSchema;

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::events::{EngineEvent, EventBroadcaster};
use crate::models::{
    PluginHookRequest, PluginRuntimeBridge, SESSION_TTL_SECS, ShareEntry, resolve_page_limit,
};

const DIR_EXPAND_CONCURRENCY: usize = 3;
const MAX_TRACKED_EXPIRED_SESSIONS: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ShareOpenView {
    pub session_id: String,
    pub provider_id: String,
    pub entries: Vec<ShareEntry>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ShareListDirView {
    pub entries: Vec<ShareEntry>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ShareSessionSnapshot {
    pub handoff: Option<crate::models::HandoffContext>,
    pub session_id: String,
    pub provider_id: String,
    pub share_id: String,
    pub share_url: String,
    pub access_code: Option<String>,
    pub account_id: Option<String>,
    pub share_meta: serde_json::Value,
    pub entries: Vec<ShareEntry>,
}

struct StoredShareSession {
    snapshot: ShareSessionSnapshot,
    last_access: Instant,
    expires_at: chrono::DateTime<Utc>,
}

/// Merges a plugin-returned `shareMetaPatch` object into `base` with a one-level object merge
/// so keyed maps (`fileMeta`, `dirPaths`, `directUrls`) accumulate across pages and subdirectories.
pub fn merge_share_meta(base: &mut serde_json::Value, patch: &serde_json::Value) {
    let Some(patch_obj) = patch.as_object() else {
        return;
    };
    if !base.is_object() {
        *base = serde_json::json!({});
    }
    let Some(base_obj) = base.as_object_mut() else {
        return;
    };
    for (k, v) in patch_obj {
        if let Some(sub_patch) = v.as_object()
            && let Some(sub_base) = base_obj.get_mut(k).and_then(|x| x.as_object_mut())
        {
            for (sk, sv) in sub_patch {
                sub_base.insert(sk.clone(), sv.clone());
            }
        } else {
            base_obj.insert(k.clone(), v.clone());
        }
    }
}

/// Bounded in-memory manager for opened netdisk `ShareSession` instances (`30m` idle TTL).
/// Sessions stay alive after task creation until TTL expiry or explicit `share.close`.
pub struct ShareSessionManager {
    allow_loopback: bool,
    sessions: Mutex<BTreeMap<String, StoredShareSession>>,
    expired_or_closed: Mutex<Vec<String>>,
    dir_expand_sem: Arc<Semaphore>,
    plugins: Arc<dyn PluginRuntimeBridge>,
    events: Arc<EventBroadcaster>,
    ttl: Duration,
}

impl ShareSessionManager {
    pub fn new(plugins: Arc<dyn PluginRuntimeBridge>, events: Arc<EventBroadcaster>) -> Arc<Self> {
        Self::with_allow_loopback(plugins, events, false)
    }
    pub fn with_allow_loopback(
        plugins: Arc<dyn PluginRuntimeBridge>,
        events: Arc<EventBroadcaster>,
        allow_loopback: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            allow_loopback,
            sessions: Mutex::new(BTreeMap::new()),
            expired_or_closed: Mutex::new(Vec::new()),
            dir_expand_sem: Arc::new(Semaphore::new(DIR_EXPAND_CONCURRENCY)),
            plugins,
            events,
            ttl: Duration::from_secs(SESSION_TTL_SECS as u64),
        })
    }

    pub async fn open(
        &self,
        provider_id: &str,
        share_url: &str,
        access_code: Option<&str>,
        account_id: Option<&str>,
    ) -> LoomiResult<ShareOpenView> {
        self.open_with_handoff(provider_id, share_url, access_code, account_id, None)
            .await
    }
    pub async fn open_with_handoff(
        &self,
        provider_id: &str,
        share_url: &str,
        access_code: Option<&str>,
        account_id: Option<&str>,
        handoff: Option<crate::models::HandoffContext>,
    ) -> LoomiResult<ShareOpenView> {
        if let Some(h) = &handoff {
            h.validate_no_crlf()?;
        }
        self.evict_expired().await;
        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id: provider_id.to_string(),
                hook: "openShare".to_string(),
                account_id: account_id.map(ToString::to_string),
                payload: serde_json::json!({
                    "url":share_url,"handoff":handoff,
                    "accessCode": access_code,
                }),
                allow_refresh_token_inject: false,
                is_auth_hook: false,
            })
            .await?;

        if let Some(challenge) =
            crate::captcha::parse_browser_handoff_payload(&ret, self.allow_loopback)?
        {
            return Err(crate::captcha::browser_handoff_to_error(&challenge));
        }
        let share_id = ret
            .get("shareId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let share_meta = ret
            .get("shareMeta")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let entries = parse_share_entries(&ret)?;
        let has_more = ret
            .get("hasMore")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let next_cursor = ret
            .get("nextCursor")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        let session_id = format!("sh-{}", uuid::Uuid::new_v4());
        let expires_at = Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECS);
        let snapshot = ShareSessionSnapshot {
            handoff,
            session_id: session_id.clone(),
            provider_id: provider_id.to_string(),
            share_id,
            share_url: share_url.to_string(),
            access_code: access_code.map(ToString::to_string),
            account_id: account_id.map(ToString::to_string),
            share_meta,
            entries: entries.clone(),
        };

        self.events.emit(EngineEvent::ListProgress {
            session_id: session_id.clone(),
            scanned_entries: entries.len(),
            scanned_dirs: entries.iter().filter(|e| e.is_dir).count(),
        });

        self.sessions.lock().await.insert(
            session_id.clone(),
            StoredShareSession {
                snapshot,
                last_access: Instant::now(),
                expires_at,
            },
        );

        Ok(ShareOpenView {
            session_id,
            provider_id: provider_id.to_string(),
            entries,
            has_more,
            next_cursor,
            expires_at: expires_at.to_rfc3339(),
        })
    }

    pub async fn list_dir(
        &self,
        session_id: &str,
        parent_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> LoomiResult<ShareListDirView> {
        let page_limit = resolve_page_limit(limit)?;
        self.evict_expired().await;

        let (
            provider_id,
            share_id,
            share_meta,
            account_id,
            cached_entries,
            parent_path,
            handoff,
            access_code,
        ) = {
            let mut map = self.sessions.lock().await;
            let Some(sess) = map.get_mut(session_id) else {
                drop(map);
                return Err(self.missing_session_error(session_id).await);
            };
            sess.last_access = Instant::now();
            sess.expires_at = Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECS);
            let p_path = parent_id.and_then(|pid| {
                sess.snapshot
                    .entries
                    .iter()
                    .find(|e| e.entry_id == pid)
                    .map(|e| e.rel_path.clone())
            });
            (
                sess.snapshot.provider_id.clone(),
                sess.snapshot.share_id.clone(),
                sess.snapshot.share_meta.clone(),
                sess.snapshot.account_id.clone(),
                sess.snapshot.entries.clone(),
                p_path,
                sess.snapshot.handoff.clone(),
                sess.snapshot.access_code.clone(),
            )
        };

        // Shared global semaphore capping concurrent listDir expansions across all sessions at 3.
        let _permit = self
            .dir_expand_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| LoomiError::new(ErrorCode::Interrupted, "share dir limiter closed"))?;

        let ret = self
            .plugins
            .invoke_hook(PluginHookRequest {
                provider_id,
                hook: "listDir".to_string(),
                account_id,
                payload: serde_json::json!({
                    "shareId": share_id,
                    "parentId": parent_id.unwrap_or(""),
                    "parentPath": parent_path,
                    "accessCode":access_code,
                    "cursor": cursor,
                    "limit": page_limit,
                    "shareMeta": share_meta,
                    "cachedEntries": cached_entries,"handoff":handoff,
                }),
                allow_refresh_token_inject: false,
                is_auth_hook: false,
            })
            .await?;

        if let Some(browser) =
            crate::captcha::parse_browser_handoff_payload(&ret, self.allow_loopback)?
        {
            return Err(crate::captcha::browser_handoff_to_error(&browser));
        }
        let entries = parse_share_entries(&ret)?;
        let has_more = ret
            .get("hasMore")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let next_cursor = ret
            .get("nextCursor")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let share_meta_patch = ret.get("shareMetaPatch").cloned();

        // Merge newly discovered entries and metadata patches into session snapshot so tasks.create inherits them.
        let mut map = self.sessions.lock().await;
        if let Some(sess) = map.get_mut(session_id) {
            if let Some(ref patch) = share_meta_patch {
                merge_share_meta(&mut sess.snapshot.share_meta, patch);
            }
            for e in &entries {
                if !sess
                    .snapshot
                    .entries
                    .iter()
                    .any(|x| x.entry_id == e.entry_id)
                {
                    sess.snapshot.entries.push(e.clone());
                }
            }
            self.events.emit(EngineEvent::ListProgress {
                session_id: session_id.to_string(),
                scanned_entries: sess.snapshot.entries.len(),
                scanned_dirs: sess.snapshot.entries.iter().filter(|x| x.is_dir).count(),
            });
        }

        Ok(ShareListDirView {
            entries,
            has_more,
            next_cursor,
        })
    }

    pub async fn get(&self, session_id: &str) -> LoomiResult<ShareSessionSnapshot> {
        self.evict_expired().await;
        let mut map = self.sessions.lock().await;
        let Some(sess) = map.get_mut(session_id) else {
            drop(map);
            return Err(self.missing_session_error(session_id).await);
        };
        sess.last_access = Instant::now();
        sess.expires_at = Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECS);
        Ok(sess.snapshot.clone())
    }

    pub async fn close(&self, session_id: &str) -> LoomiResult<()> {
        self.evict_expired().await;
        let removed = self.sessions.lock().await.remove(session_id);
        if removed.is_none() {
            return Err(self.missing_session_error(session_id).await);
        }
        self.record_expired(session_id).await;
        Ok(())
    }

    async fn missing_session_error(&self, session_id: &str) -> LoomiError {
        let expired = self.expired_or_closed.lock().await;
        if expired.iter().any(|s| s == session_id) {
            LoomiError::new(
                ErrorCode::ShareSessionExpired,
                format!("share session '{session_id}' expired or closed"),
            )
        } else {
            LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("share session '{session_id}' not found"),
            )
        }
    }

    async fn record_expired(&self, session_id: &str) {
        let mut expired = self.expired_or_closed.lock().await;
        if !expired.iter().any(|s| s == session_id) {
            if expired.len() >= MAX_TRACKED_EXPIRED_SESSIONS {
                expired.remove(0);
            }
            expired.push(session_id.to_string());
        }
    }

    pub(crate) async fn discard_provider(&self, provider_id: &str) {
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, s| s.snapshot.provider_id != provider_id);
    }

    pub(crate) async fn evict_expired(&self) {
        let mut evicted = Vec::new();
        {
            let mut map = self.sessions.lock().await;
            map.retain(|k, v| {
                let keep = v.last_access.elapsed() < self.ttl;
                if !keep {
                    evicted.push(k.clone());
                }
                keep
            });
        }
        for id in evicted {
            self.record_expired(&id).await;
        }
    }
}

/// Validate complete pages at the plugin boundary. Missing fields cannot be treated as an empty page.
pub(crate) fn parse_share_entries(value: &serde_json::Value) -> LoomiResult<Vec<ShareEntry>> {
    serde_json::from_value(value["entries"].clone())
        .map_err(|_| LoomiError::new(ErrorCode::ProviderUpstreamChanged, "invalid share entries"))
}
