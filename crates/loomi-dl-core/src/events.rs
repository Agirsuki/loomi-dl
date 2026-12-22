use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::models::{
    AuthSessionEvent, CaptchaChallengeView, PROGRESS_THROTTLE_MS, ProgressPayload, SettingsView,
    StagingNoticeView, TaskView,
};

const EVENT_CHANNEL_CAPACITY: usize = 1024;

/// Unified 7 event types mapped 1:1 to `pipe` NDJSON and `serve` SSE (`spec.md` §4.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum EngineEvent {
    #[serde(rename_all = "camelCase")]
    Ready {
        version: String,
        api_version: u32,
        data_dir: String,
        settings: SettingsView,
        plugins_count: usize,
    },
    Progress(ProgressPayload),
    TaskUpdated {
        task: Box<TaskView>,
    },
    #[serde(rename_all = "camelCase")]
    ListProgress {
        session_id: String,
        scanned_entries: usize,
        scanned_dirs: usize,
    },
    StagingNotice {
        notice: StagingNoticeView,
    },
    CaptchaRequired(CaptchaChallengeView),
    AuthSessionUpdated(AuthSessionEvent),
}

impl EngineEvent {
    /// Returns the canonical wire event name used by SSE `event:` headers and NDJSON `"event"`.
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Progress(_) => "progress",
            Self::TaskUpdated { .. } => "task_updated",
            Self::ListProgress { .. } => "list_progress",
            Self::StagingNotice { .. } => "staging_notice",
            Self::CaptchaRequired(_) => "captcha_required",
            Self::AuthSessionUpdated(_) => "auth_session_updated",
        }
    }

    /// Extracts the `data` JSON object for SSE `data:` frames.
    pub fn data_json(&self) -> serde_json::Value {
        let full = serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}));
        full.get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}))
    }
}

/// Broadcast hub with per-task `500 ms` progress throttling so UI/pipe streams stay bounded.
pub struct EventBroadcaster {
    tx: broadcast::Sender<EngineEvent>,
    last_progress_emit: DashMap<String, Instant>,
    throttle: Duration,
}

impl EventBroadcaster {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            tx,
            last_progress_emit: DashMap::new(),
            throttle: Duration::from_millis(PROGRESS_THROTTLE_MS),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.tx.subscribe()
    }

    pub fn emit(&self, event: EngineEvent) {
        let _ = self.tx.send(event);
    }

    /// Emits a `progress` event only if at least `500 ms` elapsed since the last emission for this task.
    pub fn emit_progress_throttled(&self, payload: ProgressPayload, force: bool) {
        let now = Instant::now();
        let should_send = if force {
            self.last_progress_emit.insert(payload.task_id.clone(), now);
            true
        } else {
            let throttled = self
                .last_progress_emit
                .get(&payload.task_id)
                .is_some_and(|last| now.duration_since(*last) < self.throttle);
            if throttled {
                false
            } else {
                self.last_progress_emit.insert(payload.task_id.clone(), now);
                true
            }
        };
        if should_send {
            let _ = self.tx.send(EngineEvent::Progress(payload));
        }
    }

    pub fn clear_task_throttle(&self, task_id: &str) {
        self.last_progress_emit.remove(task_id);
    }
}

impl Default for EventBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}
