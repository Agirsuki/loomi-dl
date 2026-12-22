use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::accounts::AccountService;
use crate::db::StateDb;
use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::events::{EngineEvent, EventBroadcaster};
use crate::models::{
    PluginHookRequest, PluginRuntimeBridge, ShareEntry, StagingCleanupMode, StagingNoticeStatus,
    StagingNoticeView, now_rfc3339,
};

#[derive(Debug, Clone)]
pub struct ReconciledStaging {
    pub staging_ref: String,
    pub cloud_dir_name: String,
    pub staged_fids: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StagingListView {
    pub items: Vec<StagingNoticeView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Manages cloud temporary transfer prechecks, reconciliation after timeouts, and
/// provider-specific lifecycle settlement (`retained_manual` / `auto_delete` / `move_to_trash`).
pub struct StagingCoordinator {
    db: Arc<StateDb>,
    plugins: Arc<dyn PluginRuntimeBridge>,
    events: Arc<EventBroadcaster>,
    accounts: Option<Arc<AccountService>>,
}

impl StagingCoordinator {
    pub fn new(
        db: Arc<StateDb>,
        plugins: Arc<dyn PluginRuntimeBridge>,
        events: Arc<EventBroadcaster>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            plugins,
            events,
            accounts: None,
        })
    }

    pub fn with_accounts(
        db: Arc<StateDb>,
        plugins: Arc<dyn PluginRuntimeBridge>,
        events: Arc<EventBroadcaster>,
        accounts: Arc<AccountService>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            plugins,
            events,
            accounts: Some(accounts),
        })
    }

    async fn invoke_with_auth_retry(
        &self,
        provider_id: &str,
        hook: &str,
        account_id: &str,
        payload: serde_json::Value,
    ) -> LoomiResult<serde_json::Value> {
        let req = PluginHookRequest {
            provider_id: provider_id.to_string(),
            hook: hook.to_string(),
            account_id: Some(account_id.to_string()),
            payload,
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        };
        match self.plugins.invoke_hook(req.clone()).await {
            Ok(v) => Ok(v),
            Err(err) if err.code == ErrorCode::AuthExpired => {
                if let Some(ref accounts) = self.accounts {
                    accounts
                        .ensure_fresh_token(provider_id, account_id, true)
                        .await
                        .map_err(crate::accounts::refresh_error)?;
                    self.plugins.invoke_hook(req).await
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Checks whether the account has enough cloud free space before initiating staging.
    pub fn check_cloud_space(required_bytes: u64, free_bytes: Option<u64>) -> LoomiResult<()> {
        if let Some(free) = free_bytes
            && required_bytes > free
        {
            return Err(LoomiError::new(
                ErrorCode::CloudSpaceInsufficient,
                format!("cloud space insufficient: required={required_bytes}B, free={free}B"),
            ));
        }
        Ok(())
    }

    /// Validates `tasks.confirm_staging` arguments (`allow=false && rememberForAccount=true` -> `13`).
    pub fn validate_confirm_args(allow: bool, remember_for_account: bool) -> LoomiResult<()> {
        if !allow && remember_for_account {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "rememberForAccount=true cannot be combined with allow=false",
            ));
        }
        Ok(())
    }

    /// Records a newly created active staging object immediately after `executeStaging` succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn record_active_staging(
        &self,
        task_id: &str,
        provider_id: &str,
        account_id: &str,
        staging_ref: &str,
        staging_batch_key: &str,
        cloud_dir_name: &str,
        file_count: u64,
        total_bytes: u64,
        cleanup_mode: StagingCleanupMode,
    ) -> LoomiResult<StagingNoticeView> {
        let now = now_rfc3339();
        let mut notice = StagingNoticeView {
            notice_id: format!("stg-{}", uuid::Uuid::new_v4()),
            task_id: task_id.to_string(),
            provider_id: provider_id.to_string(),
            account_id: account_id.to_string(),
            staging_ref: staging_ref.to_string(),
            staging_batch_key: staging_batch_key.to_string(),
            cloud_dir_name: cloud_dir_name.to_string(),
            file_count,
            total_bytes,
            cleanup_mode,
            status: StagingNoticeStatus::StagingActive,
            created_at: now.clone(),
            updated_at: now,
        };
        self.db.claim_staging_notice(&mut notice)?;
        Ok(notice)
    }

    /// Queries the provider via `queryStaging` to reconcile an interrupted or timed-out staging write.
    pub async fn reconcile_staging(
        &self,
        provider_id: &str,
        account_id: &str,
        staging_batch_key: &str,
    ) -> LoomiResult<Option<(String, String)>> {
        Ok(self
            .reconcile_staging_detail(provider_id, account_id, staging_batch_key, &[], &[])
            .await?
            .map(|r| (r.staging_ref, r.cloud_dir_name)))
    }

    /// Queries the provider via `queryStaging` returning reconciled `stagingRef`, `cloudDirName`,
    /// and any per-entry `stagedFids` mapping.
    pub async fn reconcile_staging_detail(
        &self,
        provider_id: &str,
        account_id: &str,
        staging_batch_key: &str,
        entry_ids: &[String],
        entries: &[ShareEntry],
    ) -> LoomiResult<Option<ReconciledStaging>> {
        self.reconcile_with_handoff(
            provider_id,
            account_id,
            staging_batch_key,
            entry_ids,
            entries,
            None,
            false,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn reconcile_with_handoff(
        &self,
        provider_id: &str,
        account_id: &str,
        staging_batch_key: &str,
        entry_ids: &[String],
        entries: &[ShareEntry],
        handoff: Option<&crate::models::HandoffContext>,
        allow_loopback: bool,
        share_id: Option<&str>,
        share_meta: Option<&serde_json::Value>,
    ) -> LoomiResult<Option<ReconciledStaging>> {
        let entry_meta: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "entryId": e.entry_id,
                    "name": e.name,
                    "relPath": e.rel_path,
                    "sizeBytes": e.size_bytes,
                })
            })
            .collect();
        let res = self
            .invoke_with_auth_retry(
                provider_id,
                "queryStaging",
                account_id,
                serde_json::json!({
                    "stagingBatchKey": staging_batch_key,
                    "entryIds": entry_ids,
                    "entries": entry_meta,
                    "handoff":handoff,
                    "shareId":share_id, "shareMeta":share_meta,
                }),
            )
            .await?;
        crate::captcha::check_browser_handoff(&res, allow_loopback)?;
        let exists = res.get("exists").and_then(|v| v.as_bool()).ok_or_else(|| {
            LoomiError::new(
                ErrorCode::ProviderUpstreamChanged,
                "queryStaging missing exists",
            )
        })?;
        if exists {
            let sref = res
                .get("stagingRef")
                .and_then(|v| v.as_str())
                .unwrap_or(staging_batch_key)
                .to_string();
            let dir = res
                .get("cloudDirName")
                .and_then(|v| v.as_str())
                .unwrap_or(staging_batch_key)
                .to_string();
            let mut staged_fids = BTreeMap::new();
            if let Some(obj) = res.get("stagedFids").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(fid) = v.as_str() {
                        staged_fids.insert(k.clone(), fid.to_string());
                    }
                }
            }
            Ok(Some(ReconciledStaging {
                staging_ref: sref,
                cloud_dir_name: dir,
                staged_fids,
            }))
        } else {
            Ok(None)
        }
    }

    /// Settles all `staging_active` notices for a task according to provider policy.
    pub async fn settle_for_task(&self, task_id: &str) -> LoomiResult<Vec<String>> {
        let active = self.db.list_active_staging_by_task(task_id)?;
        let mut settled_ids = Vec::with_capacity(active.len());
        for notice in active {
            let final_notice = self.settle_one(&notice, false).await?;
            settled_ids.push(final_notice.notice_id);
        }
        Ok(settled_ids)
    }

    /// A cancelled write may have created a folder without returning a verified ID.
    /// Never call queryStaging here: some providers may continue the pending copy.
    pub(crate) async fn retain_unverified_batch(
        &self,
        task_id: &str,
        provider_id: &str,
        account_id: &str,
        batch: &str,
    ) -> LoomiResult<()> {
        // No verified reference or count exists. The batch name is a hint for human inspection only.
        self.settle_ephemeral_staging(
            task_id,
            provider_id,
            account_id,
            "",
            batch,
            &format!("loomi-{batch}"),
            0,
            0,
            StagingCleanupMode::RetainedManual,
            false,
        )
        .await?;
        Ok(())
    }

    /// Settles all `staging_active` notices belonging to an account before its credentials are destroyed.
    pub async fn settle_for_account(
        &self,
        account_id: &str,
        plugin_missing: bool,
    ) -> LoomiResult<Vec<String>> {
        let active = self.db.list_active_staging_by_account(account_id)?;
        let mut settled_ids = Vec::with_capacity(active.len());
        for notice in active {
            let final_notice = self.settle_one(&notice, plugin_missing).await?;
            settled_ids.push(final_notice.notice_id);
        }
        Ok(settled_ids)
    }

    /// Immediately settles a late staging completion whose owning task was cancelled, paused,
    /// deleted, or replaced while `executeStaging`/`queryStaging` was in flight, so no orphan
    /// `staging_active` row is ever written to the database.
    #[allow(clippy::too_many_arguments)]
    pub async fn settle_ephemeral_staging(
        &self,
        task_id: &str,
        provider_id: &str,
        account_id: &str,
        staging_ref: &str,
        staging_batch_key: &str,
        cloud_dir_name: &str,
        file_count: u64,
        total_bytes: u64,
        cleanup_mode: StagingCleanupMode,
        plugin_missing: bool,
    ) -> LoomiResult<StagingNoticeView> {
        let now = now_rfc3339();
        // Keep a safe manual result if interrupted during remote cleanup.
        let mut notice = StagingNoticeView {
            notice_id: format!("stg-{}", uuid::Uuid::new_v4()),
            task_id: task_id.to_string(),
            provider_id: provider_id.to_string(),
            account_id: account_id.to_string(),
            staging_ref: staging_ref.to_string(),
            staging_batch_key: staging_batch_key.to_string(),
            cloud_dir_name: cloud_dir_name.to_string(),
            file_count,
            total_bytes,
            cleanup_mode,
            status: StagingNoticeStatus::RetainedManual,
            created_at: now.clone(),
            updated_at: now,
        };
        if self.db.get_task(task_id)?.is_some() && !self.db.claim_staging_notice(&mut notice)? {
            return Ok(notice);
        }
        if staging_ref.is_empty() {
            // The placeholder is already durable. A second status write here
            // could race a verified result and revert its completed cleanup.
            self.events.emit(EngineEvent::StagingNotice {
                notice: notice.clone(),
            });
            return Ok(notice);
        }
        self.settle_one(&notice, plugin_missing).await
    }

    async fn run_cleanup_hook(
        &self,
        task_id: &str,
        provider_id: &str,
        account_id: &str,
        staging_ref: &str,
        staging_batch_key: &str,
    ) -> StagingNoticeStatus {
        let res = self
            .invoke_with_auth_retry(
                provider_id,
                "cleanupStaging",
                account_id,
                serde_json::json!({
                    "stagingRef": staging_ref,
                    "expectedStagingRef": staging_ref,
                    "expectedAccountId": account_id,
                    "stagingBatchKey": staging_batch_key,
                    "expectedBatchKey": staging_batch_key,
                }),
            )
            .await;
        match res {
            Ok(val) => match val.get("status").and_then(|v| v.as_str()) {
                Some("cleaned") => StagingNoticeStatus::Cleaned,
                Some("trashed") => StagingNoticeStatus::Trashed,
                _ => StagingNoticeStatus::RetainedManual,
            },
            Err(err) => {
                tracing::warn!(
                    task_id,
                    provider_id,
                    error_code = err.code.code_str(),
                    "staging cleanup failed; downgrading to retained_manual"
                );
                StagingNoticeStatus::RetainedManual
            }
        }
    }

    async fn settle_one(
        &self,
        notice: &StagingNoticeView,
        plugin_missing: bool,
    ) -> LoomiResult<StagingNoticeView> {
        let target_status =
            if plugin_missing || notice.cleanup_mode == StagingCleanupMode::RetainedManual {
                StagingNoticeStatus::RetainedManual
            } else {
                // Ask plugin cleanupStaging (quark auto_delete / pikpak move_to_trash); degrade to retained_manual on failure.
                self.run_cleanup_hook(
                    &notice.task_id,
                    &notice.provider_id,
                    &notice.account_id,
                    &notice.staging_ref,
                    &notice.staging_batch_key,
                )
                .await
            };

        let updated = self
            .db
            .update_staging_notice_status(&notice.notice_id, target_status)?
            .unwrap_or_else(|| {
                let mut cloned = notice.clone();
                cloned.status = target_status;
                cloned.updated_at = now_rfc3339();
                cloned
            });

        self.events.emit(EngineEvent::StagingNotice {
            notice: updated.clone(),
        });
        Ok(updated)
    }

    pub fn list(
        &self,
        status: Option<StagingNoticeStatus>,
        provider_id: Option<&str>,
        account_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> LoomiResult<StagingListView> {
        let page =
            self.db
                .list_staging_notices_page(status, provider_id, account_id, cursor, limit)?;
        Ok(StagingListView {
            items: page.items,
            next_cursor: page.next_cursor,
        })
    }

    pub fn acknowledge(&self, notice_id: &str) -> LoomiResult<StagingNoticeView> {
        let Some(existing) = self.db.get_staging_notice(notice_id)? else {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("staging notice '{notice_id}' not found"),
            ));
        };
        if existing.status == StagingNoticeStatus::StagingActive {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "cannot acknowledge an active staging notice before settlement",
            ));
        }
        let next_status = if existing.cleanup_mode == StagingCleanupMode::MoveToTrash {
            StagingNoticeStatus::Trashed
        } else {
            StagingNoticeStatus::Cleaned
        };
        self.db
            .update_staging_notice_status(notice_id, next_status)?
            .ok_or_else(|| LoomiError::new(ErrorCode::ResourceNotFound, "notice disappeared"))
    }
}
