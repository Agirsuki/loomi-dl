use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use zeroize::Zeroize;

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::models::{CAPTCHA_TIMEOUT_SECS, CaptchaChallengeView};

use crate::models::{BROWSER_HANDOFF_TIMEOUT_SECS, CaptchaChallengeType, HandoffMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptchaStage {
    OpenShare,
    ResolveSource,
}

#[derive(Clone)]
pub struct BrowserHandoffChallenge {
    pub provider_captcha_id: String,
    pub challenge_url: String,
    pub accepted_handoff_modes: Vec<HandoffMode>,
    pub hint: String,
}

/// Validate the plugin boundary before returning a browser URL to any client.
pub fn parse_browser_handoff_payload(
    val: &serde_json::Value,
    allow_loopback: bool,
) -> LoomiResult<Option<BrowserHandoffChallenge>> {
    if val["challengeType"] != "browser_handoff" {
        return Ok(None);
    }
    let invalid = || {
        LoomiError::new(
            ErrorCode::ProviderUpstreamChanged,
            "invalid browser handoff",
        )
    };
    let url = val["challengeUrl"].as_str().ok_or_else(invalid)?;
    crate::ssrf::validate_challenge_url(url, allow_loopback)?;
    let modes: Vec<HandoffMode> =
        serde_json::from_value(val["acceptedHandoffModes"].clone()).map_err(|_| invalid())?;
    if modes.is_empty() || val["status"] != "captcha_required" {
        return Err(invalid());
    }
    Ok(Some(BrowserHandoffChallenge {
        provider_captcha_id: val["captchaId"].as_str().unwrap_or_default().into(),
        challenge_url: url.into(),
        accepted_handoff_modes: modes,
        hint: val["hint"].as_str().unwrap_or_default().into(),
    }))
}

/// Stateless clients retry the original request with browser credentials.
pub fn browser_handoff_to_error(c: &BrowserHandoffChallenge) -> LoomiError {
    use serde_json::json;
    LoomiError::new(ErrorCode::CaptchaRequired, "browser verification required")
        .with_retryable(true)
        .with_detail("challengeType", json!("browser_handoff"))
        .with_detail("challengeUrl", json!(c.challenge_url))
        .with_detail("acceptedHandoffModes", json!(c.accepted_handoff_modes))
        .with_detail("hint", json!(c.hint))
}

/// Reject browser challenges before interpreting a response as an account, page or staging result.
pub(crate) fn check_browser_handoff(
    val: &serde_json::Value,
    allow_loopback: bool,
) -> LoomiResult<()> {
    if let Some(challenge) = parse_browser_handoff_payload(val, allow_loopback)? {
        return Err(browser_handoff_to_error(&challenge));
    }
    Ok(())
}

struct StoredChallenge {
    submit_lock: Arc<tokio::sync::Mutex<()>>,
    stage: CaptchaStage,
    browser: Option<BrowserHandoffChallenge>,
    challenge_id: String,
    task_id: String,
    generation: u64,
    provider_id: String,
    provider_captcha_id: String,
    entry_id: Option<String>,
    file_index: Option<u32>,
    image_base64: String,
    expires_at_instant: Instant,
    expires_at: chrono::DateTime<Utc>,
}

impl Drop for StoredChallenge {
    fn drop(&mut self) {
        self.image_base64.zeroize();
        self.provider_captcha_id.zeroize();
    }
}

impl StoredChallenge {
    fn taken(&self) -> TakenCaptcha {
        TakenCaptcha {
            stage: self.stage,
            challenge_type: if self.browser.is_some() {
                CaptchaChallengeType::BrowserHandoff
            } else {
                CaptchaChallengeType::ImageCode
            },
            accepted_handoff_modes: self
                .browser
                .as_ref()
                .map(|b| b.accepted_handoff_modes.clone())
                .unwrap_or_default(),
            challenge_id: self.challenge_id.clone(),
            task_id: self.task_id.clone(),
            generation: self.generation,
            provider_id: self.provider_id.clone(),
            provider_captcha_id: self.provider_captcha_id.clone(),
            entry_id: self.entry_id.clone(),
            file_index: self.file_index,
        }
    }
    fn to_view(&self) -> CaptchaChallengeView {
        CaptchaChallengeView {
            challenge_type: Some(if self.browser.is_some() {
                CaptchaChallengeType::BrowserHandoff
            } else {
                CaptchaChallengeType::ImageCode
            }),
            challenge_url: self.browser.as_ref().map(|b| b.challenge_url.clone()),
            hint: self.browser.as_ref().map(|b| b.hint.clone()),
            accepted_handoff_modes: self
                .browser
                .as_ref()
                .map(|b| b.accepted_handoff_modes.clone())
                .unwrap_or_default(),
            challenge_id: self.challenge_id.clone(),
            task_id: self.task_id.clone(),
            generation: self.generation,
            provider_id: self.provider_id.clone(),
            image_base64: self.image_base64.clone(),
            expires_at: self.expires_at.to_rfc3339(),
        }
    }
}

/// Pure in-memory captcha store (`spec.md` §2 F4.3): never writes captcha images or codes to disk/logs.
/// Keeps at most one active challenge per task with a modality-specific TTL.
pub struct CaptchaStore {
    inner: Mutex<BTreeMap<String, StoredChallenge>>,
    // As for expired share sessions, retain only the latest IDs, never the payload.
    expired_ids: Mutex<VecDeque<String>>,
    ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct ExpiredCaptchaInfo {
    pub challenge_id: String,
    pub task_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone)]
pub struct TakenCaptcha {
    pub stage: CaptchaStage,
    pub challenge_type: CaptchaChallengeType,
    pub accepted_handoff_modes: Vec<HandoffMode>,
    pub challenge_id: String,
    pub task_id: String,
    pub generation: u64,
    pub provider_id: String,
    pub provider_captcha_id: String,
    pub entry_id: Option<String>,
    pub file_index: Option<u32>,
}

impl CaptchaStore {
    pub fn new() -> Arc<Self> {
        Self::with_ttl(Duration::from_secs(CAPTCHA_TIMEOUT_SECS))
    }

    pub fn with_ttl(ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(BTreeMap::new()),
            expired_ids: Mutex::default(),
            ttl,
        })
    }

    /// Registers a new captcha challenge for `task_id`, replacing any prior challenge for that task.
    pub fn put(
        &self,
        task_id: &str,
        generation: u64,
        provider_id: &str,
        provider_captcha_id: &str,
        image_base64: String,
    ) -> CaptchaChallengeView {
        self.put_for_entry(
            task_id,
            generation,
            provider_id,
            provider_captcha_id,
            None,
            None,
            image_base64,
        )
    }

    /// Registers a captcha challenge bound to a specific file entry in a multi-file task.
    #[allow(clippy::too_many_arguments)]
    pub fn put_for_entry(
        &self,
        task_id: &str,
        generation: u64,
        provider_id: &str,
        provider_captcha_id: &str,
        entry_id: Option<String>,
        file_index: Option<u32>,
        image_base64: String,
    ) -> CaptchaChallengeView {
        self.register(
            task_id,
            generation,
            provider_id,
            provider_captcha_id,
            entry_id,
            file_index,
            image_base64,
            CaptchaStage::ResolveSource,
            None,
        )
    }

    /// Store only the browser challenge, never the submitted credentials.
    #[allow(clippy::too_many_arguments)]
    pub fn put_browser_handoff(
        &self,
        task_id: &str,
        generation: u64,
        provider_id: &str,
        entry_id: Option<String>,
        file_index: Option<u32>,
        stage: CaptchaStage,
        browser: BrowserHandoffChallenge,
    ) -> CaptchaChallengeView {
        self.register(
            task_id,
            generation,
            provider_id,
            &browser.provider_captcha_id.clone(),
            entry_id,
            file_index,
            String::new(),
            stage,
            Some(browser),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn register(
        &self,
        task_id: &str,
        generation: u64,
        provider_id: &str,
        provider_captcha_id: &str,
        entry_id: Option<String>,
        file_index: Option<u32>,
        image_base64: String,
        stage: CaptchaStage,
        browser: Option<BrowserHandoffChallenge>,
    ) -> CaptchaChallengeView {
        let ttl = if browser.is_some() {
            Duration::from_secs(BROWSER_HANDOFF_TIMEOUT_SECS)
        } else {
            self.ttl
        };
        let mut map = self.inner.lock().unwrap();
        map.retain(|_, c| c.task_id != task_id);
        let challenge_id = format!("cap-{}", uuid::Uuid::new_v4());
        let entry = StoredChallenge {
            submit_lock: Arc::default(),
            stage,
            browser,
            challenge_id: challenge_id.clone(),
            task_id: task_id.to_string(),
            generation,
            provider_id: provider_id.to_string(),
            provider_captcha_id: provider_captcha_id.to_string(),
            entry_id,
            file_index,
            image_base64,
            expires_at_instant: Instant::now() + ttl,
            expires_at: Utc::now() + chrono::Duration::milliseconds(ttl.as_millis() as i64),
        };
        let view = entry.to_view();
        map.insert(challenge_id, entry);
        view
    }

    pub fn list_active(&self) -> Vec<CaptchaChallengeView> {
        // Only the reaper removes expired records so awaiting tasks also transition to failed.
        let map = self.inner.lock().unwrap();
        let now = Instant::now();
        map.values()
            .filter(|c| c.expires_at_instant > now)
            .map(StoredChallenge::to_view)
            .collect()
    }

    pub fn get(&self, challenge_id: &str) -> LoomiResult<TakenCaptcha> {
        self.get_with_browser(challenge_id).map(|(taken, ..)| taken)
    }

    /// A direct link may expire after submission. Preserve its validated browser
    /// instructions in memory so a replacement can use a new challenge ID and TTL.
    pub(crate) fn get_with_browser(
        &self,
        challenge_id: &str,
    ) -> LoomiResult<(
        TakenCaptcha,
        Option<BrowserHandoffChallenge>,
        Arc<tokio::sync::Mutex<()>>,
    )> {
        let map = self.inner.lock().unwrap();
        let Some(entry) = map.get(challenge_id) else {
            if self
                .expired_ids
                .lock()
                .unwrap()
                .iter()
                .any(|id| id == challenge_id)
            {
                return Err(LoomiError::new(
                    ErrorCode::CaptchaExpired,
                    "captcha challenge expired",
                ));
            }
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("captcha challenge '{challenge_id}' not found"),
            ));
        };
        if Instant::now() >= entry.expires_at_instant {
            return Err(LoomiError::new(
                ErrorCode::CaptchaExpired,
                "captcha challenge expired",
            ));
        }
        Ok((
            entry.taken(),
            entry.browser.clone(),
            entry.submit_lock.clone(),
        ))
    }

    /// Keep the challenge available on storage failure. The synchronous commit and
    /// removal race neither cancellation nor expiry while holding the store lock.
    pub(crate) fn consume_after(
        &self,
        id: &str,
        commit: impl FnOnce() -> LoomiResult<bool>,
    ) -> LoomiResult<()> {
        let mut map = self.inner.lock().unwrap();
        if map
            .get(id)
            .is_none_or(|entry| Instant::now() >= entry.expires_at_instant)
            || !commit()?
        {
            return Err(LoomiError::new(
                ErrorCode::StaleGeneration,
                "verification expired or task changed",
            ));
        }
        map.remove(id);
        Ok(())
    }

    pub fn remove(&self, challenge_id: &str) -> Option<TakenCaptcha> {
        let mut map = self.inner.lock().unwrap();
        let entry = map.remove(challenge_id)?;
        Some(entry.taken())
    }

    pub fn remove_by_task(&self, task_id: &str) {
        let mut map = self.inner.lock().unwrap();
        map.retain(|_, c| c.task_id != task_id);
    }

    /// Reaps expired challenges and returns their task IDs so callers can mark tasks `failed(55)`.
    pub fn reap_expired(&self) -> Vec<ExpiredCaptchaInfo> {
        let mut map = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut expired = Vec::new();
        map.retain(|_, c| {
            if c.expires_at_instant <= now {
                expired.push(ExpiredCaptchaInfo {
                    challenge_id: c.challenge_id.clone(),
                    task_id: c.task_id.clone(),
                    generation: c.generation,
                });
                false
            } else {
                true
            }
        });
        const MAX_EXPIRED_IDS: usize = 1024;
        let mut ids = self.expired_ids.lock().unwrap();
        for item in &expired {
            if ids.len() == MAX_EXPIRED_IDS {
                ids.pop_front();
            }
            ids.push_back(item.challenge_id.clone());
        }
        expired
    }

    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn expire_all_for_test(&self) {
        let mut map = self.inner.lock().unwrap();
        for c in map.values_mut() {
            c.expires_at_instant = Instant::now() - Duration::from_secs(1);
        }
    }
}
