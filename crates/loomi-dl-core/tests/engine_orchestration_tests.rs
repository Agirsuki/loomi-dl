use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use loomi_dl_core::db::TaskRow;
use loomi_dl_core::models::{
    AuthMethod, AuthSessionKind, AuthSessionStatus, CredentialBinding, PluginHookRequest,
    PluginMatchOutcome, PluginReloadResult, PluginRuntimeBridge, PluginSource,
    PluginUninstallResult, PluginView, ProtocolKind, ProxyConfig, SettingsPatch,
    StagingCleanupMode, StagingNoticeStatus, TaskState, TransferOutput, now_rfc3339,
};
use loomi_dl_core::{
    AccountVault, CreateTaskRequest, EngineCore, ErrorCode, LoomiError, LoomiResult,
    ResolvedConfig, StateDb, VaultMasterKeySource, init_crypto_provider,
};
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());
const PUBLIC_SHARE: &str = "https://mega.nz/public";
// Use the HTTP engine's minimum chunk size to exercise two actual Range workers.
const HASH_TEST_CHUNK: usize = 64 * 1024;
const PRIVATE_SHARES: [&str; 3] = [
    "https://mega.nz/link?pwd=private-code&sig=private-query",
    "https://mega.nz/link#private-fragment",
    "https://private-user:private-password@mega.nz/link",
];

struct OrchestrationPluginStub {
    plugins: RwLock<BTreeMap<String, PluginView>>,
    refresh_calls: Arc<AtomicUsize>,
    execute_staging_calls: Arc<AtomicUsize>,
    verification_calls: AtomicUsize,
    active_list_dir: Arc<AtomicUsize>,
    peak_list_dir: Arc<AtomicUsize>,
    cleanup_should_fail: AtomicUsize,
    query_staging_exists: AtomicUsize,
    query_staging_err: AtomicUsize,
    refresh_transient_err: AtomicUsize,
    refresh_gate: AtomicBool,
    delayed_stage_error: AtomicBool,
    delay_reconciliation: AtomicBool,
    delay_refresh: AtomicBool,
    refresh_expired: AtomicBool,
    cleanup_calls: AtomicUsize,
    fail_second_file_once: AtomicUsize,
    captcha_accept_code: RwLock<String>,
    direct_url: RwLock<String>,
    resolved_entry_ids: Mutex<Vec<String>>,
    verification_started: tokio::sync::Notify,
    verification_release: tokio::sync::Notify,
}

impl OrchestrationPluginStub {
    fn new() -> Arc<Self> {
        let mut map = BTreeMap::new();
        for (id, auth, domain) in [
            (
                "baidu",
                vec![AuthMethod::Qr, AuthMethod::Token],
                "pan.baidu.com",
            ),
            (
                "quark",
                vec![AuthMethod::Qr, AuthMethod::Token],
                "pan.quark.cn",
            ),
            (
                "pan123",
                vec![AuthMethod::Qr, AuthMethod::Token],
                "123pan.com",
            ),
            (
                "pikpak",
                vec![AuthMethod::OauthLoopback, AuthMethod::OauthManual],
                "mypikpak.com",
            ),
            ("mega", vec![AuthMethod::None], "mega.nz"),
            ("thirdp", vec![AuthMethod::Token], "thirdp.example"),
        ] {
            map.insert(
                id.to_string(),
                PluginView {
                    id: id.to_string(),
                    name: id.to_string(),
                    version: "1.0.0".to_string(),
                    api_version: 1,
                    source: if id == "thirdp" {
                        PluginSource::UserThirdParty
                    } else {
                        PluginSource::Builtin
                    },
                    enabled: true,
                    can_rollback: false,
                    prev_version: None,
                    auth_methods: auth,
                    allowed_domains: vec![domain.to_string()],
                    allowed_auth_domains: vec![domain.to_string()],
                    credential_binding: CredentialBinding::default(),
                    capabilities: vec![],
                    sha256: String::new(),
                    builtin_version: None,
                    last_error: None,
                },
            );
        }
        Arc::new(Self {
            plugins: RwLock::new(map),
            refresh_calls: Arc::new(AtomicUsize::new(0)),
            execute_staging_calls: Arc::new(AtomicUsize::new(0)),
            verification_calls: AtomicUsize::new(0),
            active_list_dir: Arc::new(AtomicUsize::new(0)),
            peak_list_dir: Arc::new(AtomicUsize::new(0)),
            cleanup_should_fail: AtomicUsize::new(0),
            query_staging_exists: AtomicUsize::new(0),
            query_staging_err: AtomicUsize::new(0),
            refresh_transient_err: AtomicUsize::new(0),
            refresh_gate: AtomicBool::new(false),
            delayed_stage_error: AtomicBool::new(false),
            delay_reconciliation: AtomicBool::new(false),
            delay_refresh: AtomicBool::new(false),
            refresh_expired: AtomicBool::new(false),
            cleanup_calls: AtomicUsize::new(0),
            fail_second_file_once: AtomicUsize::new(0),
            captcha_accept_code: RwLock::new("GOOD".to_string()),
            direct_url: RwLock::new("http://127.0.0.1:1/file.bin".to_string()),
            resolved_entry_ids: Mutex::new(Vec::new()),
            verification_started: tokio::sync::Notify::new(),
            verification_release: tokio::sync::Notify::new(),
        })
    }
}

#[async_trait]
impl PluginRuntimeBridge for OrchestrationPluginStub {
    async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
        Ok(self.plugins.read().unwrap().values().cloned().collect())
    }
    async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
        Ok(self.plugins.read().unwrap().get(id).cloned())
    }
    async fn install_plugin(&self, _p: &Path) -> LoomiResult<PluginView> {
        unimplemented!()
    }
    async fn reload_plugins(&self, _id: Option<&str>) -> LoomiResult<PluginReloadResult> {
        Ok(PluginReloadResult {
            reloaded: vec![],
            failed: vec![],
        })
    }
    async fn set_enabled(&self, id: &str, enabled: bool) -> LoomiResult<PluginView> {
        let mut g = self.plugins.write().unwrap();
        let p = g.get_mut(id).unwrap();
        p.enabled = enabled;
        Ok(p.clone())
    }
    async fn rollback_plugin(&self, _id: &str) -> LoomiResult<PluginView> {
        unimplemented!()
    }
    async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult> {
        self.plugins.write().unwrap().remove(id);
        Ok(PluginUninstallResult {
            uninstalled_id: id.to_string(),
        })
    }
    async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
        for (pid, pat) in [
            ("baidu", "pan.baidu.com"),
            ("quark", "pan.quark.cn"),
            ("pan123", "123pan.com"),
            ("pikpak", "mypikpak.com"),
            ("mega", "mega.nz"),
            ("thirdp", "thirdp.example"),
        ] {
            if url.contains(pat) && self.plugins.read().unwrap().contains_key(pid) {
                return Ok(Some(PluginMatchOutcome {
                    provider_id: pid.to_string(),
                    share_id: "sid".to_string(),
                    access_code_hint: PRIVATE_SHARES.contains(&url).then(|| "private-code".into()),
                }));
            }
        }
        Ok(None)
    }
    async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
        match req.hook.as_str() {
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|url| url == PUBLIC_SHARE || PRIVATE_SHARES.contains(&url)) =>
            {
                if req.payload["accessCode"] == "renewed" {
                    if req.payload["handoff"]["cookies"] != "verified=yes" {
                        return Ok(browser_fixture());
                    }
                } else {
                    assert_eq!(req.payload["accessCode"], "private-code");
                }
                Ok(serde_json::json!({
                    "shareId":"private","shareMeta":{
                        "keyB64":"private-fragment","accessCode":req.payload["accessCode"],
                        "directUrls":{"one":"https://example.org/private-direct"},
                        "shareCookies":"private-cookie","passCodeToken":"private-token"
                    },
                    "entries":[{"entryId":"one","name":"public.bin","relPath":"public.bin","parentId":"","isDir":false}]
                }))
            }
            "resolveSource" if req.payload["shareId"] == "private" => {
                let meta = &req.payload["shareMeta"];
                assert_eq!(meta["keyB64"], "private-fragment");
                assert_eq!(meta["accessCode"], req.payload["accessCode"]);
                assert_eq!(
                    meta["directUrls"]["one"],
                    "https://example.org/private-direct"
                );
                assert_eq!(meta["shareCookies"], "private-cookie");
                assert_eq!(meta["passCodeToken"], "private-token");
                if req.payload["accessCode"] == "private-code" {
                    return Ok(browser_fixture());
                }
                assert_eq!(req.payload["accessCode"], "renewed");
                Ok(serde_json::json!({"url":self.direct_url.read().unwrap().clone()}))
            }
            "openShare" if req.payload["url"] == "https://mega.nz/auto-hash" => {
                Ok(serde_json::json!({
                    "shareId":"auto-hash","shareMeta":{"token":"private-refresh-token"},
                    "entries":[{"entryId":"one","name":"one.bin","relPath":"one.bin","parentId":"","isDir":false}]
                }))
            }
            "resolveSource" if req.payload["shareId"] == "auto-hash" => {
                assert_eq!(req.payload["shareMeta"]["token"], "private-refresh-token");
                if req.payload["refresh"] == true {
                    return Ok(req.payload["downloadError"]["replacement"].clone());
                }
                Ok(serde_json::json!({
                    "url":self.direct_url.read().unwrap().clone(),"maxChunkBytes":HASH_TEST_CHUNK
                }))
            }
            "openShare" if req.payload["url"] == "https://mega.nz/hash-refresh" => {
                Ok(serde_json::json!({"shareId":"hash-refresh","entries":[
                    {"entryId":"one","name":"one.bin","relPath":"one.bin","parentId":"","isDir":false},
                    {"entryId":"two","name":"two.bin","relPath":"two.bin","parentId":"","isDir":false}
                ]}))
            }
            "resolveSource" if req.payload["shareId"] == "hash-refresh" => {
                use sha2::{Digest, Sha256};
                if req.payload["refresh"] == true {
                    return Ok(browser_fixture());
                }
                let content = if req.payload["entryId"] == "one" {
                    b"GOOD"
                } else {
                    b"NEXT"
                };
                Ok(serde_json::json!({
                    "url":self.direct_url.read().unwrap().clone(),
                    "hashSha256":hex::encode_upper(Sha256::digest(content))
                }))
            }
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|url| url.contains("/limit/")) =>
            {
                let id = req.payload["url"]
                    .as_str()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap();
                Ok(
                    serde_json::json!({"shareId":id,"entries":[{"entryId":id,"parentId":"","name":id,"relPath":id,"isDir":false,"sizeBytes":655360}],"hasMore":id=="pages","nextCursor":"1"}),
                )
            }
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|u| u.ends_with("/selection")) =>
            {
                if req.payload["handoff"]["cookies"] != "verified=secret" {
                    return Ok(browser_fixture());
                }
                Ok(
                    serde_json::json!({"shareId":"selection","hasMore":true,"nextCursor":"p2","entries":[
                    {"parentId":"","entryId":"first","name":"one","relPath":"one","isDir":false},
                    {"parentId":"","entryId":"dir","name":"d","relPath":"d","isDir":true}]}),
                )
            }
            "listDir" if req.payload["shareId"] == "selection" => {
                let parent = &req.payload["parentId"];
                let id = if parent == "dir" {
                    "child"
                } else {
                    assert_eq!(req.payload["cursor"], "p2");
                    "second"
                };
                Ok(
                    serde_json::json!({"entries":[{"parentId":parent,"entryId":id,"name":id,"relPath":id,"isDir":false}]}),
                )
            }
            "listDir" if req.payload["shareId"] == "pages" => {
                let index = req.payload["cursor"]
                    .as_str()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                assert!(index <= 30);
                Ok(
                    serde_json::json!({"entries":[],"hasMore":true,"nextCursor":(index+1).to_string()}),
                )
            }
            "planDownload"
                if req.payload["shareId"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("peak")) =>
            {
                Ok(
                    serde_json::json!({"allowAnonymous":true,"recommendedMaxConnections":if req.payload["shareId"]=="peak3"{Some(3)}else{None}}),
                )
            }
            "resolveSource"
                if req.payload["shareId"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("peak")) =>
            {
                Ok(
                    serde_json::json!({"url":self.direct_url.read().unwrap().clone(),"maxChunkBytes":65536,"redirectHeaderAllowlist":[if req.payload["shareId"]=="peakbad"{"*.example.org"}else{"example.org"}]}),
                )
            }
            "openShare" if req.payload["url"] == "https://mega.nz/manual-only" => {
                let mut challenge = browser_fixture();
                challenge["acceptedHandoffModes"] = serde_json::json!(["direct_url"]);
                Ok(challenge)
            }
            "openShare" if req.payload["url"] == "https://mega.nz/credit-only" => {
                let h = &req.payload["handoff"];
                if h["creditKey"] == "expired" {
                    return Err(LoomiError::new(ErrorCode::AuthExpired, "expired"));
                }
                if h["creditKey"] == "check" {
                    assert_eq!(h["cookies"], "original=1");
                    assert_eq!(h["userAgent"], "Base");
                    assert_eq!(h["extraHeaders"].as_object().unwrap().len(), 1);
                    assert_eq!(h["extraHeaders"]["x-mode"], "fresh");
                }
                let mut challenge = browser_fixture();
                challenge["acceptedHandoffModes"] = serde_json::json!(["credit_key"]);
                Ok(challenge)
            }
            "openShare" if req.payload["url"] == "https://mega.nz/hash" => Ok(serde_json::json!({
                "shareId":"hash","entries":[{"entryId":"hashed","name":"hashed.bin","relPath":"hashed.bin","parentId":"","isDir":false}]
            })),
            "resolveSource" if req.payload["shareId"] == "hash" => {
                if let Some(stage) = req.payload["accessCode"].as_str() {
                    let mut challenge = browser_fixture();
                    challenge["hashSha256"] = if stage == "initial"
                        || req.payload["handoff"]["cookies"] == "verify=yes"
                    {
                        serde_json::json!("A".repeat(64))
                    } else {
                        serde_json::json!("invalid")
                    };
                    return Ok(challenge);
                }
                if req.payload["handoff"]["cookies"] != "verify=yes" {
                    return Ok(browser_fixture());
                }
                Ok(
                    serde_json::json!({"url":self.direct_url.read().unwrap().clone(),"hashSha256":"A".repeat(64)}),
                )
            }
            "planDownload" | "executeStaging" | "queryStaging"
                if req.payload["shareId"] == "pending" =>
            {
                let p = &req.payload;
                assert_eq!(p["entries"].as_array().unwrap().len(), 1);
                assert_eq!(p["entries"][0]["entryId"], "b");
                if req.hook == "planDownload" {
                    return Ok(
                        serde_json::json!({"needsStaging":true,"totalBytes":105,"spaceFreeBytes":5}),
                    );
                }
                assert_eq!(p["entryIds"], serde_json::json!(["b"]));
                if req.hook == "queryStaging" {
                    self.verification_calls.fetch_add(1, Ordering::SeqCst);
                    if self.delay_reconciliation.load(Ordering::SeqCst) {
                        self.verification_started.notify_one();
                        self.verification_release.notified().await;
                    }
                    return Ok(serde_json::json!({"exists":false}));
                }
                assert_eq!(p["totalBytes"], 5);
                assert_eq!(p["entryTokens"], serde_json::json!(["token-b"]));
                self.execute_staging_calls.fetch_add(1, Ordering::SeqCst);
                if p["handoff"]["creditKey"] != "passed" {
                    return Ok(browser_fixture());
                }
                Ok(serde_json::json!({"stagingRef":"dir","stagedFids":{"b":"file"}}))
            }
            "resolveSource" if req.payload["shareId"] == "pending" => {
                assert_eq!(req.payload["entryId"], "b");
                assert_eq!(req.payload["stagedFid"], "file");
                Ok(serde_json::json!({"url":self.direct_url.read().unwrap().clone()}))
            }
            "loginToken" if req.payload["tokenInput"] == "browser" => Ok(browser_fixture()),
            "checkAccount" if req.provider_id == "thirdp" => Ok(browser_fixture()),
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|url| url.ends_with("/verify-stage")) =>
            {
                Ok(serde_json::json!({
                    "shareId":"verify-stage","shareMeta":{"token":"private-stage-token"},
                    "entries":[{"entryId":"stage","name":"need_stage.bin","relPath":"need_stage.bin","parentId":"","isDir":false}]
                }))
            }
            "executeStaging" if req.payload["shareId"] == "verify-stage" => {
                assert_eq!(req.payload["shareMeta"]["token"], "private-stage-token");
                assert!(req.payload["entryTokens"].is_null());
                self.execute_staging_calls.fetch_add(1, Ordering::SeqCst);
                if self.delayed_stage_error.load(Ordering::SeqCst) {
                    self.verification_started.notify_one();
                    self.verification_release.notified().await;
                    return Err(LoomiError::new(
                        ErrorCode::CloudSpaceInsufficient,
                        "second batch failed",
                    ));
                }
                Ok(browser_fixture())
            }
            "queryStaging" if req.payload["shareId"] == "verify-stage" => {
                assert_eq!(req.payload["shareMeta"]["token"], "private-stage-token");
                if self.delay_reconciliation.load(Ordering::SeqCst) {
                    self.verification_started.notify_one();
                    self.verification_release.notified().await;
                }
                if req.payload["handoff"]["creditKey"] != "passed" {
                    return Ok(browser_fixture());
                }
                Ok(
                    serde_json::json!({"exists":true,"stagingRef":"dir","cloudDirName":"verified","stagedFids":{"stage":"file"}}),
                )
            }
            "resolveSource" if self.refresh_gate.load(Ordering::SeqCst) => Err(LoomiError::new(
                ErrorCode::AuthExpired,
                "forced token rotation",
            )),
            "resolveSource" if req.payload["shareId"] == "verify-stage" => {
                assert_eq!(req.payload["shareMeta"]["token"], "private-stage-token");
                assert_eq!(req.payload["stagedFid"], "file");
                Ok(serde_json::json!({"url":self.direct_url.read().unwrap().clone()}))
            }
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|url| url.ends_with("/nested-handoff")) =>
            {
                Ok(serde_json::json!({
                    "shareId":"nested-handoff","entries":[{"entryId":"nested","name":"one.bin","relPath":"subdir/one.bin","parentId":"subdir","isDir":false}]
                }))
            }
            "resolveSource" if req.payload["shareId"] == "nested-handoff" => Ok(browser_fixture()),
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|url| url.ends_with("/browser")) =>
            {
                if req.payload["handoff"]["cookies"] == "wait=cancel" {
                    self.verification_started.notify_one();
                    self.verification_release.notified().await;
                }
                if req.payload["handoff"]["cookies"] != "verified=secret" {
                    return Ok(browser_fixture());
                }
                Ok(serde_json::json!({"shareId":"browser","entries":[
                    {"parentId":"","entryId":"first","name":"one","relPath":"one","isDir":false},
                    {"parentId":"","entryId":"second","name":"two","relPath":"two","isDir":false}
                ]}))
            }
            "openShare"
                if req.payload["url"]
                    .as_str()
                    .is_some_and(|url| url.ends_with("/overflow")) =>
            {
                let entries=(0..2001).map(|i|serde_json::json!({"parentId":"","entryId":i.to_string(),"name":"file","relPath":i.to_string(),"isDir":false})).collect::<Vec<_>>();
                Ok(serde_json::json!({"shareId":"large","entries":entries}))
            }
            "resolveSource" if req.payload["shareId"] == "browser" => {
                assert_eq!(req.payload["handoff"]["cookies"], "verified=secret");
                if req.payload["handoff"]["creditKey"] != "test-credit" {
                    return Ok(browser_fixture());
                }
                Ok(
                    serde_json::json!({"url":self.direct_url.read().unwrap().clone(),"redirectHeaderAllowlist":["example.org"]}),
                )
            }
            "loginToken" => Ok(serde_json::json!({
                "credentials": {
                    "accessToken": format!("tok-{}", req.payload["tokenInput"].as_str().unwrap_or("x")),
                    "refreshToken": "ref-x",
                    "expiresAt": chrono::Utc::now().timestamp() + if req.payload["tokenInput"]=="near"{10}else{3600}
                },
                "profile": { "uid": "u1", "isVip": true, "spaceFreeBytes": 1000000 }
            })),
            "loginQrStart" => Ok(serde_json::json!({
                "sessionToken": "qr-tok",
                "qrContent": "https://example.com/qr/1",
                "hint": "scan"
            })),
            "loginQrPoll" => Ok(serde_json::json!({ "status": "waiting" })),
            "loginOAuthStart" => Ok(serde_json::json!({
                "authorizeUrl": "https://user.mypikpak.com/oauth?state=1"
            })),
            "checkAccount" => Ok(serde_json::json!({
                "valid": true,
                "profile": { "uid": "u1", "isVip": true, "spaceFreeBytes": 555555, "spaceTotalBytes": 999999 }
            })),
            "refreshAuth" => {
                self.refresh_calls.fetch_add(1, Ordering::Relaxed);
                if self.delay_refresh.load(Ordering::SeqCst) {
                    self.verification_started.notify_one();
                    self.verification_release.notified().await;
                }
                if self.refresh_expired.load(Ordering::SeqCst) {
                    return Err(LoomiError::new(ErrorCode::AuthExpired, "token_expired"));
                }
                if self.refresh_gate.load(Ordering::SeqCst) {
                    if req.payload["handoff"]["creditKey"] == "hold-credit" {
                        self.verification_started.notify_one();
                        self.verification_release.notified().await;
                    }
                    if req.payload["handoff"]["creditKey"] != "verified-credit" {
                        return Ok(browser_fixture());
                    }
                    self.refresh_gate.store(false, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                if self.refresh_transient_err.load(Ordering::Relaxed) == 1 {
                    return Err(LoomiError::new(
                        ErrorCode::NetworkErrorOrTimeout,
                        "transient DNS error",
                    ));
                }
                Ok(serde_json::json!({
                    "profile":{"uid":"u1"},
                    "credentials": {
                        "accessToken": "refreshed-tok",
                        "refreshToken": "refreshed-rt",
                        "expiresAt": chrono::Utc::now().timestamp() + 7200
                    }
                }))
            }
            "executeStaging" => {
                self.execute_staging_calls.fetch_add(1, Ordering::Relaxed);
                Ok(serde_json::json!({
                    "stagingRef": "stg-ref-1",
                    "cloudDirName": "/loomi-staging/b1"
                }))
            }
            "listDir" => {
                let cur = self.active_list_dir.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak_list_dir.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                self.active_list_dir.fetch_sub(1, Ordering::SeqCst);
                Ok(serde_json::json!({
                    "entries": [
                        { "entryId": "sub1", "parentId": "dir1", "name": "nested.bin", "relPath": "dir1/nested.bin", "isDir": false, "sizeBytes": 4 }
                    ],
                    "hasMore": false
                }))
            }
            "cleanupStaging" => {
                self.cleanup_calls.fetch_add(1, Ordering::SeqCst);
                if self.delay_reconciliation.load(Ordering::SeqCst) {
                    return Ok(serde_json::json!({"status":"trashed","deleted":true}));
                }
                if self.cleanup_should_fail.load(Ordering::Relaxed) == 1 {
                    return Err(LoomiError::new(
                        ErrorCode::NetworkErrorOrTimeout,
                        "simulated cleanup failure",
                    ));
                }
                if req.provider_id == "pikpak" {
                    Ok(serde_json::json!({ "status": "trashed", "deleted": true }))
                } else {
                    Ok(serde_json::json!({ "status": "cleaned", "deleted": true }))
                }
            }
            "queryStaging" => {
                if self.query_staging_err.load(Ordering::Relaxed) == 1 {
                    return Err(LoomiError::new(
                        ErrorCode::NetworkErrorOrTimeout,
                        "queryStaging temporarily unreachable",
                    ));
                }
                if self.query_staging_exists.load(Ordering::Relaxed) == 1 {
                    Ok(serde_json::json!({
                        "exists": true,
                        "stagingRef": "existing-ref",
                        "cloudDirName": "/loomi-staging/b1"
                    }))
                } else {
                    Ok(serde_json::json!({ "exists": false }))
                }
            }
            "openShare" => Ok(serde_json::json!({
                "shareId": "s1",
                "entries": [
                    { "entryId": "dir1", "parentId": "", "name": "dir1", "relPath": "dir1", "isDir": true },
                    { "entryId": "f1", "parentId": "", "name": "f1.bin", "relPath": "f1.bin", "isDir": false, "sizeBytes": 4 },
                    { "entryId": "f2", "parentId": "", "name": "f2.bin", "relPath": "f2.bin", "isDir": false, "sizeBytes": 4 }
                ]
            })),
            "planDownload" if self.delay_reconciliation.load(Ordering::SeqCst) => {
                Ok(serde_json::json!({"needsStaging":true,"cleanupMode":"move_to_trash"}))
            }
            "planDownload" => Ok(serde_json::json!({
                "needsStaging": req.payload.get("entries").and_then(|v| v.as_array()).is_some_and(|a| a.iter().any(|e| e.get("name").and_then(|n| n.as_str()) == Some("need_stage.bin"))),
                "cleanupMode": "retained_manual",
                "fileCount": 2,
                "totalBytes": 8
            })),
            "resolveSource" => {
                if let Some(code) = req.payload.get("captchaCode").and_then(|v| v.as_str()) {
                    if code == *self.captcha_accept_code.read().unwrap() {
                        return Ok(serde_json::json!({
                            "status": "ready",
                            "url": self.direct_url.read().unwrap().clone(),
                        }));
                    }
                    return Ok(serde_json::json!({
                        "status": "captcha_required",
                        "captchaId": "cap2",
                        "imageBase64": "SECOND_IMG"
                    }));
                }
                let eid = req
                    .payload
                    .get("entryId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                self.resolved_entry_ids
                    .lock()
                    .unwrap()
                    .push(eid.to_string());
                if eid == "f2" && self.fail_second_file_once.swap(0, Ordering::Relaxed) == 1 {
                    return Err(LoomiError::new(
                        ErrorCode::UpstreamHttpError,
                        "temp failure on f2",
                    ));
                }
                Ok(serde_json::json!({
                    "status": "ready",
                    "url": self.direct_url.read().unwrap().clone(),
                }))
            }
            "refreshCaptcha" => Ok(serde_json::json!({
                "captchaId": "cap-refreshed",
                "imageBase64": "REFRESHED_IMG"
            })),
            _ => Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("unhandled stub hook {}", req.hook),
            )),
        }
    }
}

async fn make_engine(dir: &TempDir) -> (Arc<EngineCore>, Arc<OrchestrationPluginStub>) {
    init_crypto_provider();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-test-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let stub = OrchestrationPluginStub::new();
    let proxy = Arc::new(RwLock::new(ProxyConfig::default()));
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let cfg = ResolvedConfig {
        data_dir: dir.path().to_path_buf(),
        download_dir: dl_dir,
        ffmpeg_path: None,
        proxy: ProxyConfig::default(),
        max_concurrent: 3,
        default_connections: 4,
        speed_limit_bps: 0,
        plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        allow_loopback_downloads: true,
    };
    let eng = EngineCore::new(cfg, db, vault, stub.clone(), proxy)
        .await
        .unwrap();
    (eng, stub)
}

fn insert_raw_task(
    eng: &EngineCore,
    id: &str,
    status: TaskState,
    proto: ProtocolKind,
    provider: Option<&str>,
    account: Option<&str>,
    save_dir: &Path,
) {
    let now = now_rfc3339();
    eng.db
        .insert_task(&TaskRow {
            id: id.to_string(),
            generation: 1,
            protocol: proto,
            provider_id: provider.map(ToString::to_string),
            account_id: account.map(ToString::to_string),
            source_url: Some("http://127.0.0.1:9/x.bin".to_string()),
            share_session_id: None,
            access_code_enc: None,
            request_headers_enc: None,
            save_dir: save_dir.to_string_lossy().to_string(),
            filename_override: None,
            expected_checksum_json: None,
            client_ref: None,
            batch_id: Some("b1".to_string()),
            status,
            phase: status.as_str().to_string(),
            downloaded_bytes: 0,
            total_bytes: Some(100),
            speed_bps: 0,
            seed_after_complete: false,
            allow_staging: false,
            staging_reconcile_required: false,
            no_resume: false,
            partial_success: false,
            error_code: None,
            error_message: None,
            retryable: false,
            meta_json: "{}".to_string(),
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();
}

#[tokio::test]
async fn test_10000_tasks_pagination_and_control_latency_under_150ms() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    for i in 0..10_000 {
        let ts = format!(
            "2026-12-20T00:{:02}:{:02}.{:03}Z",
            (i / 60000) % 60,
            (i / 1000) % 60,
            i % 1000
        );
        eng.db
            .insert_task(&TaskRow {
                id: format!("t-{i:05}"),
                generation: 1,
                protocol: ProtocolKind::Http,
                provider_id: None,
                account_id: None,
                source_url: Some("https://example.com/a.bin".to_string()),
                share_session_id: None,
                access_code_enc: None,
                request_headers_enc: None,
                save_dir: dl.to_string_lossy().to_string(),
                filename_override: None,
                expected_checksum_json: None,
                client_ref: None,
                batch_id: None,
                status: TaskState::Paused,
                phase: "paused".to_string(),
                downloaded_bytes: 0,
                total_bytes: Some(1),
                speed_bps: 0,
                seed_after_complete: false,
                allow_staging: false,
                staging_reconcile_required: false,
                no_resume: false,
                partial_success: false,
                error_code: None,
                error_message: None,
                retryable: false,
                meta_json: "{}".to_string(),
                created_at: ts.clone(),
                updated_at: ts,
            })
            .unwrap();
    }

    let t0 = Instant::now();
    let page1 = eng.list_tasks(None, Some(100), None, None).unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(page1.items.len(), 100);
    assert!(page1.next_cursor.is_some());
    assert!(
        elapsed < Duration::from_millis(150),
        "pagination latency {elapsed:?} exceeded 150ms"
    );

    // Walk remaining pages to verify zero truncation across all 10,000 tasks.
    let mut seen = page1.items.len();
    let mut cursor = page1.next_cursor;
    while let Some(c) = cursor {
        let p = eng.list_tasks(Some(&c), Some(200), None, None).unwrap();
        seen += p.items.len();
        cursor = p.next_cursor;
    }
    assert_eq!(seen, 10_000);
    eng.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn test_pause_running_and_queued_without_starting_next_and_staging_reconcile() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    insert_raw_task(
        &eng,
        "r1",
        TaskState::Running,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    insert_raw_task(
        &eng,
        "q1",
        TaskState::Queued,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    insert_raw_task(
        &eng,
        "s1",
        TaskState::Staging,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );
    insert_raw_task(
        &eng,
        "c1",
        TaskState::Completed,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    insert_raw_task(
        &eng,
        "sd1",
        TaskState::Seeding,
        ProtocolKind::Bt,
        None,
        None,
        &dl,
    );

    let batch = eng
        .pause_tasks(&[
            "r1".into(),
            "q1".into(),
            "s1".into(),
            "c1".into(),
            "sd1".into(),
        ])
        .await;
    assert_eq!(batch.succeeded.len(), 3);
    assert_eq!(batch.failed.len(), 2);
    assert_eq!(eng.get_task("r1").unwrap().status, TaskState::Paused);
    assert_eq!(eng.get_task("q1").unwrap().status, TaskState::Paused);
    let s1 = eng.get_task("s1").unwrap();
    assert_eq!(s1.status, TaskState::Paused);
    assert!(s1.staging_reconcile_required);
    assert!(
        batch
            .failed
            .iter()
            .all(|f| f.code == "INVALID_STATE_TRANSITION")
    );
}

#[tokio::test]
async fn test_remove_delete_files_protects_shared_save_dir_siblings_and_cleans_empty_bt_subdirs() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    let file_a = dl.join("a.bin");
    let bt_sub = dl.join("torrent_pack").join("sub");
    std::fs::create_dir_all(&bt_sub).unwrap();
    let file_b = bt_sub.join("b.bin");
    let file_c = dl.join("c.bin");
    std::fs::write(&file_a, b"aaa").unwrap();
    std::fs::write(&file_b, b"bbb").unwrap();
    std::fs::write(&file_c, b"ccc").unwrap();

    insert_raw_task(
        &eng,
        "A",
        TaskState::Completed,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    eng.db
        .upsert_task_output(
            "A",
            &TransferOutput {
                entry_id: "0".into(),
                rel_path: "a.bin".into(),
                abs_path: file_a.to_string_lossy().into(),
                size_bytes: 3,
                checksum_hex: None,
            },
        )
        .unwrap();

    insert_raw_task(
        &eng,
        "B",
        TaskState::Paused,
        ProtocolKind::Bt,
        None,
        None,
        &dl,
    );
    eng.db
        .replace_managed_paths("B", &[file_b.to_string_lossy().into()])
        .unwrap();

    insert_raw_task(
        &eng,
        "C",
        TaskState::Completed,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    eng.db
        .upsert_task_output(
            "C",
            &TransferOutput {
                entry_id: "0".into(),
                rel_path: "c.bin".into(),
                abs_path: file_c.to_string_lossy().into(),
                size_bytes: 3,
                checksum_hex: None,
            },
        )
        .unwrap();

    eng.remove_one("A", true).await.unwrap();
    eng.remove_one("B", true).await.unwrap();

    assert!(!file_a.exists());
    assert!(!file_b.exists());
    assert!(!bt_sub.exists());
    assert!(!dl.join("torrent_pack").exists());
    assert!(dl.exists());
    assert!(file_c.exists());
}

#[tokio::test]
async fn test_crash_recovery_resets_transient_to_paused_and_captcha_to_failed_55_and_restores_encrypted_headers()
 {
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-rec-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let enc_hdr = vault
        .encrypt_secret("{\"headers\":{\"X-Auth\":\"secret-h\"},\"cookies\":\"S=1\"}")
        .unwrap();
    let dl = dir.path().join("dl");
    let now = now_rfc3339();
    for (id, st, hdr) in [
        ("t-run", TaskState::Running, Some(enc_hdr)),
        ("t-stg", TaskState::Staging, None),
        ("t-cap", TaskState::AwaitingCaptcha, None),
    ] {
        db.insert_task(&TaskRow {
            id: id.into(),
            generation: 1,
            protocol: ProtocolKind::Http,
            provider_id: None,
            account_id: None,
            source_url: Some("http://127.0.0.1:9/a".into()),
            share_session_id: None,
            access_code_enc: None,
            request_headers_enc: hdr,
            save_dir: dl.to_string_lossy().into(),
            filename_override: None,
            expected_checksum_json: None,
            client_ref: None,
            batch_id: None,
            status: st,
            phase: st.as_str().into(),
            downloaded_bytes: 0,
            total_bytes: None,
            speed_bps: 0,
            seed_after_complete: false,
            allow_staging: false,
            staging_reconcile_required: false,
            no_resume: false,
            partial_success: false,
            error_code: None,
            error_message: None,
            retryable: false,
            meta_json: "{}".into(),
            created_at: now.clone(),
            updated_at: now.clone(),
        })
        .unwrap();
    }

    let cfg = ResolvedConfig {
        data_dir: dir.path().to_path_buf(),
        download_dir: dl,
        ffmpeg_path: None,
        proxy: ProxyConfig::default(),
        max_concurrent: 3,
        default_connections: 4,
        speed_limit_bps: 0,
        plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        allow_loopback_downloads: true,
    };
    let eng = EngineCore::new(
        cfg,
        db,
        vault.clone(),
        OrchestrationPluginStub::new(),
        Arc::new(RwLock::new(ProxyConfig::default())),
    )
    .await
    .unwrap();

    assert_eq!(eng.get_task("t-run").unwrap().status, TaskState::Paused);
    let stg = eng.get_task("t-stg").unwrap();
    assert_eq!(stg.status, TaskState::Paused);
    assert!(stg.staging_reconcile_required);
    let cap = eng.get_task("t-cap").unwrap();
    assert_eq!(cap.status, TaskState::Failed);
    assert_eq!(cap.error_code.as_deref(), Some("CAPTCHA_EXPIRED"));
    assert!(cap.retryable);

    // Confirm encrypted headers persisted without plaintext in DB and decrypt properly.
    let raw_row = eng.db.get_task("t-run").unwrap().unwrap();
    let blob = raw_row.request_headers_enc.unwrap();
    assert!(!String::from_utf8_lossy(&blob).contains("secret-h"));
    assert!(vault.decrypt_secret(&blob).unwrap().contains("secret-h"));
}

#[tokio::test]
async fn test_stale_generation_callback_rejected_56() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);
    insert_raw_task(
        &eng,
        "g1",
        TaskState::Running,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    eng.pause_one("g1").await.unwrap(); // generation becomes 2
    let err = eng
        .report_progress_guarded("g1", 1, "running", 99, Some(100), 10, 1)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::StaleGeneration);
    assert_eq!(eng.get_task("g1").unwrap().downloaded_bytes, 0);
}

#[tokio::test]
async fn test_account_first_add_relogin_wakeup_check_set_default_non_retroactive_login_cancel_and_remove_settles_staging()
 {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    // Unbound task waiting for login.
    insert_raw_task(
        &eng,
        "wt1",
        TaskState::AwaitingLogin,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );

    // First added account becomes default and wakes unbound awaiting_login task.
    let (acc_a, wake_a) = eng
        .accounts
        .login_token("baidu", "t1", Some("accA"), None)
        .await
        .unwrap();
    assert!(acc_a.is_default);
    assert!(wake_a);
    let woken = eng
        .wake_tasks_for_account("baidu", &acc_a.account_id, wake_a)
        .unwrap();
    assert_eq!(woken, vec!["wt1".to_string()]);
    assert_eq!(
        eng.get_task("wt1").unwrap().account_id.as_deref(),
        Some(acc_a.account_id.as_str())
    );

    // Duplicate label rejected with 50.
    assert_eq!(
        eng.accounts
            .login_token("baidu", "t2", Some("accA"), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::DuplicateAccountLabel
    );

    // Second account does not override default; set_default doesn't rewrite existing task binding.
    let (acc_b, _) = eng
        .accounts
        .login_token("baidu", "t3", Some("accB"), None)
        .await
        .unwrap();
    assert!(!acc_b.is_default);
    eng.accounts.set_default(&acc_b.account_id).unwrap();
    assert_eq!(
        eng.get_task("wt1").unwrap().account_id.as_deref(),
        Some(acc_a.account_id.as_str())
    );
    eng.accounts.set_default(&acc_a.account_id).unwrap();

    // Check account updates profile free space.
    let checked = eng.accounts.check_account(&acc_a.account_id).await.unwrap();
    assert_eq!(checked.profile.unwrap().space_free_bytes, Some(555555));

    // QR login cancel emits cancelled status consistent with poll.
    let qr = eng
        .accounts
        .login_qr_start("baidu", Some("qrAcc"), None)
        .await
        .unwrap();
    eng.accounts
        .login_cancel(AuthSessionKind::Qr, &qr.qr_id)
        .await
        .unwrap();
    let (polled, _) = eng.accounts.login_qr_poll(&qr.qr_id).await.unwrap();
    assert_eq!(polled.status, AuthSessionStatus::Cancelled);

    // OAuth login cancel emits cancelled status consistent with poll.
    let oa = eng
        .accounts
        .login_oauth_start(
            "pikpak",
            Some("pkAcc"),
            None,
            Some("manual_code"),
            |_, _| {},
        )
        .await
        .unwrap();
    eng.accounts
        .login_cancel(AuthSessionKind::Oauth, &oa.oauth_session_id)
        .await
        .unwrap();
    assert_eq!(
        eng.accounts
            .login_oauth_poll(&oa.oauth_session_id)
            .await
            .unwrap()
            .status,
        AuthSessionStatus::Cancelled
    );

    // Add staging_active notice on default account A, then remove A -> settles staging & promotes B.
    let notice = eng
        .staging
        .record_active_staging(
            "wt1",
            "baidu",
            &acc_a.account_id,
            "r1",
            "bk1",
            "/dir",
            1,
            100,
            StagingCleanupMode::RetainedManual,
        )
        .unwrap();
    let rem = eng.remove_account(&acc_a.account_id).await.unwrap();
    assert_eq!(
        rem.promoted_default_account_id.as_deref(),
        Some(acc_b.account_id.as_str())
    );
    assert_eq!(
        rem.settled_staging_notice_ids,
        vec![notice.notice_id.clone()]
    );
    assert_eq!(
        eng.db
            .get_staging_notice(&notice.notice_id)
            .unwrap()
            .unwrap()
            .status,
        StagingNoticeStatus::RetainedManual
    );
}

#[tokio::test]
async fn test_plugin_uninstall_marks_unresolved_tasks_failed_25_and_accounts_plugin_missing() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    let (acc, _) = eng
        .accounts
        .login_token("thirdp", "t1", Some("tp1"), None)
        .await
        .unwrap();
    insert_raw_task(
        &eng,
        "tp-q",
        TaskState::Queued,
        ProtocolKind::Plugin,
        Some("thirdp"),
        Some(&acc.account_id),
        &dl,
    );

    eng.plugin_uninstall("thirdp").await.unwrap();
    let task = eng.get_task("tp-q").unwrap();
    assert_eq!(task.status, TaskState::Failed);
    assert_eq!(task.error_code.as_deref(), Some("UNSUPPORTED_HOST"));
    assert_eq!(task.error_message.as_deref(), Some("plugin_uninstalled"));
    assert!(eng.accounts.get(&acc.account_id).unwrap().plugin_missing);
}

#[tokio::test]
async fn test_switch_account_settles_old_staging_and_validates_provider_and_state() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    let (b1, _) = eng
        .accounts
        .login_token("baidu", "t1", Some("b1"), None)
        .await
        .unwrap();
    let (b2, _) = eng
        .accounts
        .login_token("baidu", "t2", Some("b2"), None)
        .await
        .unwrap();
    let (q1, _) = eng
        .accounts
        .login_token("quark", "t3", Some("q1"), None)
        .await
        .unwrap();

    insert_raw_task(
        &eng,
        "http-t",
        TaskState::Paused,
        ProtocolKind::Http,
        None,
        None,
        &dl,
    );
    assert_eq!(
        eng.switch_account("http-t", &b1.account_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidStateTransition
    );

    insert_raw_task(
        &eng,
        "bd-t",
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("baidu"),
        Some(&b1.account_id),
        &dl,
    );
    assert_eq!(
        eng.switch_account("bd-t", &q1.account_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    let notice = eng
        .staging
        .record_active_staging(
            "bd-t",
            "baidu",
            &b1.account_id,
            "r1",
            "bk1",
            "/dir",
            1,
            10,
            StagingCleanupMode::RetainedManual,
        )
        .unwrap();
    let switched = eng.switch_account("bd-t", &b2.account_id).await.unwrap();
    assert_eq!(switched.account_id.as_deref(), Some(b2.account_id.as_str()));
    assert_eq!(
        eng.db
            .get_staging_notice(&notice.notice_id)
            .unwrap()
            .unwrap()
            .status,
        StagingNoticeStatus::RetainedManual
    );
}

#[tokio::test]
async fn test_settings_update_live_concurrency_speed_proxy_and_netdisk_vip_connection_caps() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;

    let updated = eng
        .update_settings(SettingsPatch {
            max_concurrent: Some(6),
            default_connections: Some(12),
            speed_limit_bps: Some(1_048_576),
            proxy: Some("http://127.0.0.1:8888".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(updated.max_concurrent, 6);
    assert_eq!(updated.default_connections, 12);
    assert_eq!(eng.limiter.limit(), 1_048_576);
    assert_eq!(
        eng.proxy.read().unwrap().to_wire_string(),
        "http://127.0.0.1:8888"
    );
}

#[tokio::test]
async fn test_settings_update_plugin_registry_urls_persists_and_resets() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;

    let defaults: Vec<String> = loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(eng.get_settings().plugin_registry_urls, defaults);

    let custom = vec![
        "https://mirror1.example.com/loomi-dl/plugins/registry.json#frag".to_string(),
        "http://127.0.0.1:18080/loomi-dl/plugins/registry.json?token=abc".to_string(),
    ];
    let updated = eng
        .update_settings(SettingsPatch {
            plugin_registry_urls: Some(custom),
            ..Default::default()
        })
        .unwrap();
    let expected = vec![
        "https://mirror1.example.com/loomi-dl/plugins/registry.json".to_string(),
        "http://127.0.0.1:18080/loomi-dl/plugins/registry.json?token=abc".to_string(),
    ];
    assert_eq!(updated.plugin_registry_urls, expected);
    assert_eq!(
        eng.db.load_settings().unwrap().plugin_registry_urls,
        Some(expected.clone())
    );

    // > 8 URLs must fail with INVALID_ARGUMENT(13) without mutating DB or memory.
    let too_many = (0..9)
        .map(|i| format!("https://m{i}.example.com/registry.json"))
        .collect::<Vec<_>>();
    let err_many = eng
        .update_settings(SettingsPatch {
            plugin_registry_urls: Some(too_many),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err_many.code, ErrorCode::InvalidArgument);
    assert_eq!(eng.get_settings().plugin_registry_urls, expected);
    assert_eq!(
        eng.db.load_settings().unwrap().plugin_registry_urls,
        Some(expected.clone())
    );

    // Non-HTTPS external URL must fail with INVALID_URL(20) without mutating DB or memory.
    let err_scheme = eng
        .update_settings(SettingsPatch {
            plugin_registry_urls: Some(vec!["http://evil.example.com/registry.json".to_string()]),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err_scheme.code, ErrorCode::InvalidUrl);
    assert_eq!(eng.get_settings().plugin_registry_urls, expected);
    assert_eq!(
        eng.db.load_settings().unwrap().plugin_registry_urls,
        Some(expected)
    );

    // Empty array clears SQLite override and resets to default (or env if set).
    let reset = eng
        .update_settings(SettingsPatch {
            plugin_registry_urls: Some(vec![]),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(reset.plugin_registry_urls, defaults);
    assert_eq!(eng.db.load_settings().unwrap().plugin_registry_urls, None);
    assert_eq!(eng.get_settings().plugin_registry_urls, defaults);
}

#[tokio::test]
async fn test_staging_confirm_rules_timeout_reconcile_and_all_provider_settlements() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    assert_eq!(
        loomi_dl_core::StagingCoordinator::check_cloud_space(200, Some(100))
            .unwrap_err()
            .code,
        ErrorCode::CloudSpaceInsufficient
    );
    assert_eq!(
        loomi_dl_core::StagingCoordinator::validate_confirm_args(false, true)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    insert_raw_task(
        &eng,
        "st-deny",
        TaskState::AwaitingStagingConfirm,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );
    let denied = eng.confirm_staging("st-deny", false, false).await.unwrap();
    assert_eq!(denied.status, TaskState::Paused);

    // Timeout reconcile returns existing staging entry.
    stub.query_staging_exists.store(1, Ordering::Relaxed);
    let rec = eng
        .staging
        .reconcile_staging("baidu", "a1", "b1")
        .await
        .unwrap();
    assert!(rec.is_some());

    // Quark cleanup failure degrades to retained_manual.
    stub.cleanup_should_fail.store(1, Ordering::Relaxed);
    let nq = eng
        .staging
        .record_active_staging(
            "q-t",
            "quark",
            "a1",
            "rq",
            "bq",
            "/d",
            1,
            10,
            StagingCleanupMode::AutoDelete,
        )
        .unwrap();
    eng.staging.settle_for_task("q-t").await.unwrap();
    assert_eq!(
        eng.db
            .get_staging_notice(&nq.notice_id)
            .unwrap()
            .unwrap()
            .status,
        StagingNoticeStatus::RetainedManual
    );

    // PikPak normal settlement -> trashed.
    stub.cleanup_should_fail.store(0, Ordering::Relaxed);
    let np = eng
        .staging
        .record_active_staging(
            "p-t",
            "pikpak",
            "a1",
            "rp",
            "bp",
            "/d",
            1,
            10,
            StagingCleanupMode::MoveToTrash,
        )
        .unwrap();
    eng.staging.settle_for_task("p-t").await.unwrap();
    assert_eq!(
        eng.db
            .get_staging_notice(&np.notice_id)
            .unwrap()
            .unwrap()
            .status,
        StagingNoticeStatus::Trashed
    );

    // Pagination + acknowledge.
    let list = eng.staging_list(None, None, None, None, Some(100)).unwrap();
    assert_eq!(list.items.len(), 2);
    let ack = eng.staging_acknowledge(&nq.notice_id).unwrap();
    assert_eq!(ack.status, StagingNoticeStatus::Cleaned);
}

#[tokio::test]
async fn test_captcha_expire_55_manual_refresh_and_cancel_transitions_to_paused() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl = PathBuf::from(eng.get_settings().download_dir);

    insert_raw_task(
        &eng,
        "cap-t",
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );
    let c1 = eng.captcha.put("cap-t", 1, "baidu", "p1", "IMG1".into());
    let c2 = eng.captcha_refresh(&c1.challenge_id).await.unwrap();
    assert_ne!(c1.challenge_id, c2.challenge_id);
    assert_eq!(c2.image_base64, "REFRESHED_IMG");

    // Cancel clears memory image and transitions task deterministically to paused.
    let paused = eng.captcha_cancel(&c2.challenge_id).unwrap();
    assert_eq!(paused.status, TaskState::Paused);
    assert!(eng.captcha_list().is_empty());

    // Expiry moves awaiting_captcha -> failed(55).
    insert_raw_task(
        &eng,
        "cap-exp",
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );
    let c3 = eng.captcha.put("cap-exp", 1, "baidu", "p3", "IMG3".into());
    eng.captcha.expire_all_for_test();
    let reaped = eng.captcha.reap_expired();
    assert_eq!(reaped.len(), 1);
    eng.mark_captcha_expired(&reaped[0].task_id, reaped[0].generation)
        .unwrap();
    assert_eq!(
        eng.captcha.get(&c3.challenge_id).unwrap_err().code,
        ErrorCode::CaptchaExpired
    );
    assert_eq!(
        eng.captcha.get("unknown").unwrap_err().code,
        ErrorCode::ResourceNotFound
    );
    let t = eng.get_task("cap-exp").unwrap();
    assert_eq!(t.status, TaskState::Failed);
    assert_eq!(t.error_code.as_deref(), Some("CAPTCHA_EXPIRED"));
}

#[tokio::test]
async fn test_partial_success_multifile_resume_and_concurrent_refresh_auth_coalescing() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/file.bin"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(b"ABCD".to_vec()))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    *stub.direct_url.write().unwrap() = format!("{}/file.bin", server.uri());
    let (acc, _) = eng
        .accounts
        .login_token("baidu", "tok", Some("m1"), None)
        .await
        .unwrap();

    // Concurrent refreshAuth calls coalesce into exactly ONE plugin invocation.
    let mut set = Vec::new();
    for _ in 0..8 {
        let accts = eng.accounts.clone();
        let aid = acc.account_id.clone();
        set.push(tokio::spawn(async move {
            accts.ensure_fresh_token("baidu", &aid, false).await
        }));
    }
    // Set token expiry into the past so proactive refresh triggers (second waiter skips after update).
    let mut creds = eng
        .vault
        .get_credentials("baidu", &acc.account_id)
        .unwrap()
        .unwrap();
    creds.expires_at = Some(1);
    eng.vault
        .set_credentials("baidu", &acc.account_id, creds)
        .unwrap();
    let mut coalesced_handles = Vec::new();
    for _ in 0..8 {
        let accts = eng.accounts.clone();
        let aid = acc.account_id.clone();
        coalesced_handles.push(tokio::spawn(async move {
            accts.ensure_fresh_token("baidu", &aid, false).await
        }));
    }
    for h in set {
        h.await.unwrap().unwrap();
    }
    for h in coalesced_handles {
        h.await.unwrap().unwrap();
    }
    assert_eq!(stub.refresh_calls.load(Ordering::Relaxed), 1);

    // Partial success: f2 fails once, f1 completes; resume retries only f2 and finishes task.
    stub.fail_second_file_once.store(1, Ordering::Relaxed);
    let created = eng
        .create_task(CreateTaskRequest {
            url: Some("https://pan.baidu.com/s/1partial".to_string()),
            account_id: Some(acc.account_id),
            ..Default::default()
        })
        .await
        .unwrap();

    let mut final_state = None;
    for _ in 0..50 {
        let v = eng.get_task(&created.task_id).unwrap();
        if v.status == TaskState::Failed {
            final_state = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let failed_view = final_state.expect("expected partial failure");
    assert!(failed_view.partial_success);
    assert_eq!(failed_view.outputs.len(), 2);
    assert!(
        failed_view.outputs.iter().any(|o| o.rel_path == "f1.bin")
            && failed_view
                .outputs
                .iter()
                .any(|o| o.rel_path == "dir1/nested.bin")
    );
    assert_eq!(failed_view.failed_files.len(), 1);
    assert_eq!(failed_view.failed_files[0].rel_path, "f2.bin");

    let resolved_before_resume = stub.resolved_entry_ids.lock().unwrap().len();
    eng.resume_one(&created.task_id, false, None, None)
        .await
        .unwrap();
    let mut done_view = None;
    for _ in 0..50 {
        let v = eng.get_task(&created.task_id).unwrap();
        if v.status == TaskState::Completed {
            done_view = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let completed = done_view.expect("expected completion after resume");
    assert_eq!(completed.outputs.len(), 3);
    let retried_entries =
        stub.resolved_entry_ids.lock().unwrap()[resolved_before_resume..].to_vec();
    assert_eq!(
        retried_entries,
        vec!["f2".to_string()],
        "resume must retry only failed f2 without re-downloading f1 or dir1/nested.bin"
    );
}

#[tokio::test]
async fn test_create_task_without_share_session_id_returns_invalid_argument() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let err = eng
        .create_task(CreateTaskRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("exactly one"));
}

#[tokio::test]
async fn test_rc7_force_refresh_coalescing_transient_err_relogin_dup_reconcile_abort_share_nested_and_guards()
 {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/nested.bin"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(b"NEST".to_vec()))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    *stub.direct_url.write().unwrap() = format!("{}/nested.bin", server.uri());

    let (acc1, _) = eng
        .accounts
        .login_token("baidu", "tok1", Some("lbl1"), None)
        .await
        .unwrap();
    let (acc2, _) = eng
        .accounts
        .login_token("baidu", "tok2", Some("lbl2"), None)
        .await
        .unwrap();

    // 1. 16 concurrent force=true calls coalesce into exactly ONE refreshAuth call.
    stub.refresh_calls.store(0, Ordering::Relaxed);
    let mut fhs = Vec::new();
    for _ in 0..16 {
        let accts = eng.accounts.clone();
        let aid = acc1.account_id.clone();
        fhs.push(tokio::spawn(async move {
            accts.ensure_fresh_token("baidu", &aid, true).await
        }));
    }
    for h in fhs {
        h.await.unwrap().unwrap();
    }
    assert_eq!(stub.refresh_calls.load(Ordering::Relaxed), 1);

    // 2. Transient network error in refreshAuth must NOT mark account Expired.
    stub.refresh_transient_err.store(1, Ordering::Relaxed);
    let terr = eng
        .accounts
        .ensure_fresh_token("baidu", &acc1.account_id, true)
        .await
        .unwrap_err();
    assert_eq!(terr.code, ErrorCode::NetworkErrorOrTimeout);
    assert_eq!(
        eng.accounts.get(&acc1.account_id).unwrap().status,
        loomi_dl_core::models::AccountStatus::Active
    );
    stub.refresh_transient_err.store(0, Ordering::Relaxed);

    // 3. Relogin renaming to another account's label returns DuplicateAccountLabel(50) without clobbering vault.
    let dup_err = eng
        .accounts
        .login_token(
            "baidu",
            "NEW_SHOULD_NOT_SAVE",
            Some("lbl2"),
            Some(&acc1.account_id),
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::DuplicateAccountLabel);
    let saved_tok = eng
        .vault
        .get_credentials("baidu", &acc1.account_id)
        .unwrap()
        .unwrap()
        .access_token
        .clone();
    assert_eq!(saved_tok.as_deref(), Some("refreshed-tok"));
    let _ = acc2;

    // 4. ShareSessionManager: unknown ID -> 57, closed ID -> 48, global listDir concurrency <= 3.
    let unk = eng.shares.get("sh-never-existed").await.unwrap_err();
    assert_eq!(unk.code, ErrorCode::ResourceNotFound);
    let s1 = eng
        .share_open(
            "https://pan.baidu.com/s/1abc",
            Some("pwd1"),
            Some(&acc1.account_id),
        )
        .await
        .unwrap();
    let mut dir_tasks = Vec::new();
    for _ in 0..8 {
        let eng_c = eng.clone();
        let sid_c = s1.session_id.clone();
        dir_tasks.push(tokio::spawn(async move {
            eng_c
                .share_list_dir(&sid_c, Some("dir1"), None, Some(50))
                .await
        }));
    }
    for t in dir_tasks {
        t.await.unwrap().unwrap();
    }
    assert!(stub.peak_list_dir.load(Ordering::SeqCst) <= 3);

    // Nested subdirectory file selected via shareSessionId downloads cleanly without re-calling top-level openShare.
    let created = eng
        .create_task(CreateTaskRequest {
            share_session_id: Some(s1.session_id.clone()),
            entry_ids: Some(vec!["sub1".to_string()]),
            account_id: Some(acc1.account_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut done_nested = false;
    for _ in 0..50 {
        let v = eng.get_task(&created.task_id).unwrap();
        if v.status == TaskState::Completed {
            assert_eq!(v.outputs.len(), 1);
            assert!(v.outputs[0].rel_path.ends_with("nested.bin"));
            done_nested = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(done_nested, "nested ShareSession task did not complete");

    eng.share_close(&s1.session_id).await.unwrap();
    let closed_err = eng.shares.get(&s1.session_id).await.unwrap_err();
    assert_eq!(closed_err.code, ErrorCode::ShareSessionExpired);

    // 5. reconcile_staging error must abort task and NEVER call executeStaging.
    let dl = PathBuf::from(eng.get_settings().download_dir);
    let now = now_rfc3339();
    eng.db
        .insert_task(&TaskRow {
            id: "rec-abort".to_string(),
            generation: 1,
            protocol: ProtocolKind::Plugin,
            provider_id: Some("baidu".to_string()),
            account_id: Some(acc1.account_id.clone()),
            source_url: Some("https://pan.baidu.com/s/1rec".to_string()),
            share_session_id: None,
            access_code_enc: None,
            request_headers_enc: None,
            save_dir: dl.to_string_lossy().to_string(),
            filename_override: None,
            expected_checksum_json: None,
            client_ref: None,
            batch_id: None,
            status: TaskState::Paused,
            phase: "paused".to_string(),
            downloaded_bytes: 0,
            total_bytes: Some(8),
            speed_bps: 0,
            seed_after_complete: false,
            allow_staging: true,
            staging_reconcile_required: true,
            no_resume: false,
            partial_success: false,
            error_code: None,
            error_message: None,
            retryable: false,
            meta_json: r#"{"entryNames":{"ns1":"need_stage.bin"}}"#.to_string(),
            created_at: now.clone(),
            updated_at: now.clone(),
        })
        .unwrap();
    eng.db
        .replace_task_files(
            "rec-abort",
            &[loomi_dl_core::models::TaskFileEntry {
                file_index: 0,
                entry_id: "ns1".to_string(),
                rel_path: "need_stage.bin".to_string(),
                size_bytes: Some(8),
                downloaded_bytes: 0,
                status: "pending".to_string(),
                error_code: None,
                error_message: None,
            }],
        )
        .unwrap();
    stub.query_staging_err.store(1, Ordering::Relaxed);
    stub.execute_staging_calls.store(0, Ordering::Relaxed);
    eng.resume_one("rec-abort", false, None, None)
        .await
        .unwrap();
    for _ in 0..50 {
        if eng.get_task("rec-abort").unwrap().status == TaskState::Failed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(eng.get_task("rec-abort").unwrap().status, TaskState::Failed);
    assert_eq!(stub.execute_staging_calls.load(Ordering::Relaxed), 0);

    // 6. cancel_one clears staged_ref / resolved_direct_url / allow_staging.
    eng.db
        .insert_task(&TaskRow {
            id: "clr-task".to_string(),
            generation: 1,
            protocol: ProtocolKind::Plugin,
            provider_id: Some("baidu".to_string()),
            account_id: Some(acc1.account_id.clone()),
            source_url: Some("https://pan.baidu.com/s/1clr".to_string()),
            share_session_id: None,
            access_code_enc: None,
            request_headers_enc: None,
            save_dir: dl.to_string_lossy().to_string(),
            filename_override: None,
            expected_checksum_json: None,
            client_ref: None,
            batch_id: None,
            status: TaskState::Paused,
            phase: "paused".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            speed_bps: 0,
            seed_after_complete: false,
            allow_staging: true,
            staging_reconcile_required: false,
            no_resume: false,
            partial_success: false,
            error_code: None,
            error_message: None,
            retryable: false,
            meta_json: r#"{"stagedRef":"old-ref","resolvedDirectUrl":"http://old","hasResolvedDirectUrl":true}"#.to_string(),
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();
    let cancelled = eng.cancel_one("clr-task").await.unwrap();
    assert!(!cancelled.allow_staging);
    let raw_meta = eng.db.get_task("clr-task").unwrap().unwrap().meta_json;
    assert!(!raw_meta.contains("old-ref"));
    assert!(!raw_meta.contains("http://old"));

    // 7. captcha_refresh and captcha_cancel enforce generation guard (StaleGeneration 56).
    insert_raw_task(
        &eng,
        "cap-gen",
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        Some(&acc1.account_id),
        &dl,
    );
    let stale_cap = eng.captcha.put("cap-gen", 99, "baidu", "p1", "IMG".into());
    assert_eq!(
        eng.captcha_refresh(&stale_cap.challenge_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::StaleGeneration
    );
    let stale_cap2 = eng.captcha.put("cap-gen", 99, "baidu", "p1", "IMG".into());
    assert_eq!(
        eng.captcha_cancel(&stale_cap2.challenge_id)
            .unwrap_err()
            .code,
        ErrorCode::StaleGeneration
    );

    // 8. Engine shutdown cancels active OAuth loopback listener cleanly.
    let oa = eng
        .accounts
        .login_oauth_start("pikpak", Some("oa-sd"), None, Some("loopback"), |_, _| {})
        .await
        .unwrap();
    eng.shutdown(Duration::from_secs(2)).await;
    let oa_state = eng
        .accounts
        .login_oauth_poll(&oa.oauth_session_id)
        .await
        .unwrap();
    assert_eq!(oa_state.status, AuthSessionStatus::Cancelled);
}

#[tokio::test]
async fn test_rc7_round2_guards_captcha_cache_hybrid_account_refresh_coalesce_fail_and_p2_1() {
    use loomi_dl_core::models::{AccountCredentials, AccountRecord, AccountStatus, AuthHookCommit};

    struct Round2Stub {
        refresh_calls: AtomicUsize,
        refresh_fail: AtomicUsize,
        stage_started: tokio::sync::Notify,
        stage_release: tokio::sync::Notify,
        stage_settled: AtomicUsize,
        saw_allow_anon: AtomicUsize,
        check_returns_false: AtomicUsize,
        refresh_403_mode: AtomicUsize,
        disable_staging: AtomicUsize,
        resolve_cap_url: RwLock<String>,
        resolve_cap_delay_ms: AtomicUsize,
        resolve_cap_started: tokio::sync::Notify,
        resolve_cap_release: tokio::sync::Notify,
    }
    #[async_trait]
    impl PluginRuntimeBridge for Round2Stub {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![
                PluginView {
                    id: "pikpak".into(),
                    name: "pikpak".into(),
                    version: "1.0.0".into(),
                    api_version: 1,
                    source: PluginSource::Builtin,
                    enabled: true,
                    can_rollback: false,
                    prev_version: None,
                    auth_methods: vec![
                        AuthMethod::None,
                        AuthMethod::OauthLoopback,
                        AuthMethod::Token,
                    ],
                    allowed_domains: vec!["mypikpak.com".into(), "127.0.0.1".into()],
                    allowed_auth_domains: vec!["mypikpak.com".into()],
                    credential_binding: CredentialBinding::default(),
                    capabilities: vec![],
                    sha256: String::new(),
                    builtin_version: None,
                    last_error: None,
                },
                PluginView {
                    id: "baidu".into(),
                    name: "baidu".into(),
                    version: "1.0.0".into(),
                    api_version: 1,
                    source: PluginSource::Builtin,
                    enabled: true,
                    can_rollback: false,
                    prev_version: None,
                    auth_methods: vec![AuthMethod::Qr, AuthMethod::Token],
                    allowed_domains: vec!["pan.baidu.com".into(), "127.0.0.1".into()],
                    allowed_auth_domains: vec!["pan.baidu.com".into()],
                    credential_binding: CredentialBinding::default(),
                    capabilities: vec![],
                    sha256: String::new(),
                    builtin_version: None,
                    last_error: None,
                },
            ])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            Ok(self.list_plugins().await?.into_iter().find(|p| p.id == id))
        }
        async fn install_plugin(&self, _: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _: Option<&str>) -> LoomiResult<PluginReloadResult> {
            unimplemented!()
        }
        async fn set_enabled(&self, _: &str, _: bool) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn rollback_plugin(&self, _: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult> {
            Ok(PluginUninstallResult {
                uninstalled_id: id.into(),
            })
        }
        async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            if url.contains("mypikpak.com") {
                return Ok(Some(PluginMatchOutcome {
                    provider_id: "pikpak".into(),
                    share_id: "s1".into(),
                    access_code_hint: None,
                }));
            }
            if url.contains("pan.baidu.com") {
                return Ok(Some(PluginMatchOutcome {
                    provider_id: "baidu".into(),
                    share_id: "s1".into(),
                    access_code_hint: None,
                }));
            }
            Ok(None)
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match req.hook.as_str() {
                "loginToken" => Ok(serde_json::json!({
                    "credentials": { "accessToken": "tok-1", "refreshToken": "rt-1", "expiresAt": chrono::Utc::now().timestamp() + 3600 },
                    "profile": { "uid": "u1", "isVip": false, "spaceFreeBytes": 1024 }
                })),
                "loginQrStart" => Ok(
                    serde_json::json!({ "sessionToken": "qt", "qrContent": "https://pan.baidu.com/qr" }),
                ),
                "loginQrPoll" => Ok(
                    serde_json::json!({ "status": "completed", "credentials": { "accessToken": "tok-qr" } }),
                ),
                "checkAccount" => {
                    if self.check_returns_false.load(Ordering::Relaxed) == 1 {
                        Ok(serde_json::json!({ "valid": false }))
                    } else {
                        Ok(
                            serde_json::json!({ "valid": true, "profile": { "uid": "u1", "isVip": false, "spaceFreeBytes": 1024 } }),
                        )
                    }
                }
                "refreshAuth" => {
                    self.refresh_calls.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    if self.refresh_fail.load(Ordering::Relaxed) == 1 {
                        return Err(LoomiError::new(ErrorCode::AuthExpired, "refresh dead"));
                    }
                    Ok(serde_json::json!({
                        "credentials": { "accessToken": "tok-2", "refreshToken": "rt-2", "expiresAt": chrono::Utc::now().timestamp() + 3600 }
                    }))
                }
                "openShare" => Ok(serde_json::json!({
                    "shareId": "s1",
                    "entries": [
                        { "entryId": "e1", "parentId": "", "name": "need_stage.bin", "relPath": "need_stage.bin", "isDir": false, "sizeBytes": 4 }
                    ]
                })),
                "planDownload" => Ok(serde_json::json!({
                    "needsStaging": req.provider_id == "baidu" && self.disable_staging.load(Ordering::Relaxed) == 0,
                    "cleanupMode": "auto_delete",
                    "allowAnonymous": req.provider_id == "pikpak" && req.account_id.is_none(),
                    "fileCount": 1,
                    "totalBytes": 4,
                    "spaceFreeBytes": 1024
                })),
                "executeStaging" => {
                    self.stage_started.notify_one();
                    self.stage_release.notified().await;
                    Ok(serde_json::json!({
                        "stagingRef": "slow-stg-ref",
                        "cloudDirName": "/loomi-slow",
                        "stagedFids": { "e1": "mapped-fid-1" }
                    }))
                }
                "cleanupStaging" => {
                    self.stage_settled.fetch_add(1, Ordering::Relaxed);
                    Ok(serde_json::json!({ "status": "cleaned", "deleted": true }))
                }
                "resolveSource" => {
                    if req.payload.get("allowAnonymous").and_then(|v| v.as_bool()) == Some(true) {
                        self.saw_allow_anon.fetch_add(1, Ordering::Relaxed);
                    }
                    if req.payload.get("captchaCode").is_some() {
                        if self.resolve_cap_delay_ms.load(Ordering::Relaxed) == 1 {
                            self.resolve_cap_started.notify_one();
                            self.resolve_cap_release.notified().await;
                        }
                        return Ok(serde_json::json!({
                            "status": "ready",
                            "url": self.resolve_cap_url.read().unwrap().clone(),
                            "headers": { "X-Cap-Header": "cap-ok" },
                            "maxChunkBytes": 65536
                        }));
                    }
                    let mode = self.refresh_403_mode.load(Ordering::Relaxed);
                    if mode == 1 {
                        self.refresh_403_mode.store(2, Ordering::Relaxed);
                        return Ok(
                            serde_json::json!({ "status": "ready", "url": self.resolve_cap_url.read().unwrap().clone() }),
                        );
                    } else if mode == 2 {
                        return Err(LoomiError::new(
                            ErrorCode::AuthExpired,
                            "token died on refresh",
                        ));
                    }
                    Ok(
                        serde_json::json!({ "status": "ready", "url": self.resolve_cap_url.read().unwrap().clone() }),
                    )
                }
                _ => Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "unexpected hook",
                )),
            }
        }
    }

    init_crypto_provider();
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/cap-file"))
        .and(wiremock::matchers::header("x-cap-header", "cap-ok"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(b"CAP!".to_vec()))
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/expired-403"))
        .respond_with(wiremock::ResponseTemplate::new(403))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-r2-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let stub = Arc::new(Round2Stub {
        refresh_calls: AtomicUsize::new(0),
        refresh_fail: AtomicUsize::new(0),
        stage_started: tokio::sync::Notify::new(),
        stage_release: tokio::sync::Notify::new(),
        stage_settled: AtomicUsize::new(0),
        saw_allow_anon: AtomicUsize::new(0),
        check_returns_false: AtomicUsize::new(0),
        refresh_403_mode: AtomicUsize::new(0),
        disable_staging: AtomicUsize::new(0),
        resolve_cap_url: RwLock::new(format!("{}/cap-file", server.uri())),
        resolve_cap_delay_ms: AtomicUsize::new(0),
        resolve_cap_started: tokio::sync::Notify::new(),
        resolve_cap_release: tokio::sync::Notify::new(),
    });
    let dl = dir.path().join("downloads");
    std::fs::create_dir_all(&dl).unwrap();
    let eng = EngineCore::new(
        ResolvedConfig {
            data_dir: dir.path().to_path_buf(),
            download_dir: dl.clone(),
            ffmpeg_path: None,
            proxy: ProxyConfig::default(),
            max_concurrent: 1,
            default_connections: 4,
            speed_limit_bps: 0,
            plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allow_loopback_downloads: true,
        },
        db,
        vault,
        stub.clone(),
        Arc::new(RwLock::new(ProxyConfig::default())),
    )
    .await
    .unwrap();

    // 1. db::update_account unique label constraint maps to DuplicateAccountLabel(50).
    let (a1, _) = eng
        .accounts
        .login_token("baidu", "t1", Some("L1"), None)
        .await
        .unwrap();
    let (a2, _) = eng
        .accounts
        .login_token("baidu", "t2", Some("L2"), None)
        .await
        .unwrap();
    let mut dup_rec = eng.accounts.get(&a2.account_id).unwrap();
    dup_rec.label = "L1".to_string();
    assert_eq!(
        eng.db.update_account(&dup_rec).unwrap_err().code,
        ErrorCode::DuplicateAccountLabel
    );

    // 2. login_cancel refuses to overwrite Completed terminal state.
    let qr = eng
        .accounts
        .login_qr_start("baidu", Some("LQR"), None)
        .await
        .unwrap();
    let (polled, _) = eng.accounts.login_qr_poll(&qr.qr_id).await.unwrap();
    assert_eq!(polled.status, AuthSessionStatus::Completed);
    assert_eq!(
        eng.accounts
            .login_cancel(AuthSessionKind::Qr, &qr.qr_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidStateTransition
    );

    // 3. check_account handling `{ valid: false }` marks account Expired and returns AuthExpired.
    stub.check_returns_false.store(1, Ordering::Relaxed);
    assert_eq!(
        eng.accounts
            .check_account(&a1.account_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::AuthExpired
    );
    assert_eq!(
        eng.accounts.get(&a1.account_id).unwrap().status,
        AccountStatus::Expired
    );
    stub.check_returns_false.store(0, Ordering::Relaxed);

    // 4. Hybrid plugin (PikPak) blocks Expired default account with AwaitingLogin in create_task.
    let mut pk_creds = AccountCredentials::default();
    pk_creds.access_token = Some("old".into());
    let (pk_acc, _) = eng
        .accounts
        .commit_auth_result(
            "pikpak",
            Some("pk-exp"),
            None,
            AuthHookCommit {
                credentials: pk_creds,
                profile: None,
            },
        )
        .unwrap();
    let mut pk_row: AccountRecord = eng.accounts.get(&pk_acc.account_id).unwrap();
    pk_row.status = AccountStatus::Expired;
    eng.db.update_account(&pk_row).unwrap();
    let pk_task = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mypikpak.com/s/Vexp".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(pk_task.status, TaskState::AwaitingLogin);
    assert_eq!(
        eng.get_task(&pk_task.task_id)
            .unwrap()
            .account_id
            .as_deref(),
        Some(pk_acc.account_id.as_str())
    );

    // 5. ensure_fresh_token coalesces concurrent FAILURES into 1 refreshAuth call.
    stub.refresh_calls.store(0, Ordering::Relaxed);
    stub.refresh_fail.store(1, Ordering::Relaxed);
    let mut fails = Vec::new();
    for _ in 0..8 {
        let accts = eng.accounts.clone();
        let aid = a2.account_id.clone();
        fails.push(tokio::spawn(async move {
            accts.ensure_fresh_token("baidu", &aid, true).await
        }));
    }
    for h in fails {
        assert_eq!(h.await.unwrap().unwrap_err().code, ErrorCode::AuthExpired);
    }
    assert_eq!(stub.refresh_calls.load(Ordering::Relaxed), 1);
    stub.refresh_fail.store(0, Ordering::Relaxed);

    // Restore a2 to Active so it can be used for remove_account & captcha tests.
    let mut a2_rec = eng.accounts.get(&a2.account_id).unwrap();
    a2_rec.status = AccountStatus::Active;
    eng.db.update_account(&a2_rec).unwrap();

    // 6. remove_account truly waits for slow in-flight executeStaging and settles orphan staging.
    let stg_task = eng
        .create_task(CreateTaskRequest {
            url: Some("https://pan.baidu.com/s/slowstg".into()),
            account_id: Some(a2.account_id.clone()),
            allow_staging: true,
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), stub.stage_started.notified())
        .await
        .unwrap();
    let eng_rem = eng.clone();
    let aid_rem = a2.account_id.clone();
    let rem_task = tokio::spawn(async move { eng_rem.remove_account(&aid_rem).await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !rem_task.is_finished(),
        "remove_account must wait for in-flight runner exit"
    );
    stub.stage_release.notify_one();
    let rem_res = rem_task.await.unwrap().unwrap();
    assert_eq!(rem_res.settled_staging_notice_ids.len(), 1);
    assert_eq!(stub.stage_settled.load(Ordering::Relaxed), 1);
    assert!(
        eng.db
            .list_active_staging_by_account(&a2.account_id)
            .unwrap()
            .is_empty()
    );
    let _ = stg_task;

    // 7. captcha_submit preserves headers per entry_id and downloads with X-Cap-Header.
    stub.disable_staging.store(1, Ordering::Relaxed);
    let (a3, _) = eng
        .accounts
        .login_token("baidu", "t3", Some("L3"), None)
        .await
        .unwrap();
    insert_raw_task(
        &eng,
        "cap-hdr",
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        Some(&a3.account_id),
        &dl,
    );
    eng.db
        .replace_task_files(
            "cap-hdr",
            &[loomi_dl_core::models::TaskFileEntry {
                file_index: 0,
                entry_id: "e1".into(),
                rel_path: "cap.bin".into(),
                size_bytes: Some(4),
                downloaded_bytes: 0,
                status: "pending".into(),
                error_code: None,
                error_message: None,
            }],
        )
        .unwrap();
    let ch = eng.captcha.put_for_entry(
        "cap-hdr",
        1,
        "baidu",
        "pc1",
        Some("e1".into()),
        Some(0),
        "IMG".into(),
    );
    eng.captcha_submit(&ch.challenge_id, "OK").await.unwrap();
    let mut cap_done = false;
    for _ in 0..50 {
        if eng.get_task("cap-hdr").unwrap().status == TaskState::Completed {
            cap_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        cap_done,
        "captcha_submit must pass preserved headers to download"
    );

    // 8. captcha_submit rejects StaleGeneration if task changed while awaiting resolveSource.
    insert_raw_task(
        &eng,
        "cap-stale",
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        Some(&a3.account_id),
        &dl,
    );
    let ch2 = eng.captcha.put_for_entry(
        "cap-stale",
        1,
        "baidu",
        "pc2",
        Some("e1".into()),
        Some(0),
        "IMG".into(),
    );
    stub.resolve_cap_delay_ms.store(1, Ordering::Relaxed);
    let eng_cap = eng.clone();
    let cid2 = ch2.challenge_id.clone();
    let cap_fut = tokio::spawn(async move { eng_cap.captcha_submit(&cid2, "OK").await });
    tokio::time::timeout(Duration::from_secs(3), stub.resolve_cap_started.notified())
        .await
        .unwrap();
    eng.cancel_one("cap-stale").await.unwrap();
    stub.resolve_cap_release.notify_one();
    assert_eq!(
        cap_fut.await.unwrap().unwrap_err().code,
        ErrorCode::StaleGeneration
    );
    stub.resolve_cap_delay_ms.store(0, Ordering::Relaxed);

    // 9. share_session.close() on already-closed session returns ShareSessionExpired(48).
    let ss = eng
        .share_open("https://pan.baidu.com/s/1abc", None, Some(&a3.account_id))
        .await
        .unwrap();
    eng.share_close(&ss.session_id).await.unwrap();
    assert_eq!(
        eng.share_close(&ss.session_id).await.unwrap_err().code,
        ErrorCode::ShareSessionExpired
    );

    // 10. bt_update_files without handle transitions Completed->Queued (never fake Running).
    insert_raw_task(
        &eng,
        "bt-no-handle",
        TaskState::Completed,
        ProtocolKind::Bt,
        None,
        None,
        &dl,
    );
    let btv = eng
        .bt_update_files("bt-no-handle", vec![0, 1])
        .await
        .unwrap();
    assert_eq!(btv.status, TaskState::Queued);

    // 11. resume_one rejects empty/whitespace newAccessCode with InvalidArgument(13).
    insert_raw_task(
        &eng,
        "acc-code-t",
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("baidu"),
        Some(&a3.account_id),
        &dl,
    );
    assert_eq!(
        eng.resume_one("acc-code-t", false, None, Some("   "))
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    // 11b. HTTP 403 -> PluginSourceRefresh -> AuthExpired(52) transitions task to AwaitingLogin.
    *stub.resolve_cap_url.write().unwrap() = format!("{}/expired-403", server.uri());
    stub.disable_staging.store(1, Ordering::Relaxed);
    stub.refresh_403_mode.store(1, Ordering::Relaxed);
    stub.refresh_fail.store(1, Ordering::Relaxed);
    let dl403 = eng
        .create_task(CreateTaskRequest {
            url: Some("https://pan.baidu.com/s/403reauth".into()),
            account_id: Some(a3.account_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut became_login = false;
    for _ in 0..100 {
        if eng.get_task(&dl403.task_id).unwrap().status == TaskState::AwaitingLogin {
            became_login = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(
        became_login,
        "AuthExpired from PluginSourceRefresh must transition task to AwaitingLogin"
    );
    stub.refresh_403_mode.store(0, Ordering::Relaxed);
    stub.refresh_fail.store(0, Ordering::Relaxed);

    // 11c. DynamicLimiter live concurrency update (max_concurrent 1 -> 4) wakes queued task without deadlock.
    let updated_cfg = eng
        .update_settings(SettingsPatch {
            max_concurrent: Some(4),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(updated_cfg.max_concurrent, 4);

    // 12. plugin_uninstall handles Staging tasks, clears captcha, and zeroes speed_bps.
    insert_raw_task(
        &eng,
        "un-stg",
        TaskState::Staging,
        ProtocolKind::Plugin,
        Some("baidu"),
        Some(&a3.account_id),
        &dl,
    );
    let mut ur = eng.db.get_task("un-stg").unwrap().unwrap();
    ur.speed_bps = 9999;
    eng.db.update_task(&ur).unwrap();
    eng.captcha.put("un-stg", 1, "baidu", "px", "IMG".into());
    eng.plugin_uninstall("baidu").await.unwrap();
    let un_after = eng.get_task("un-stg").unwrap();
    assert_eq!(un_after.status, TaskState::Failed);
    assert_eq!(un_after.speed_bps, 0);
    assert!(eng.captcha_list().iter().all(|c| c.task_id != "un-stg"));

    eng.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn test_p0_3_and_p1_11_to_15_real_limiter_vip_caps_staged_fid_late_staging_auth_retry_muxing_and_vault_15()
 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct Batch1Stub {
        file_url: RwLock<String>,
        login_token_calls: AtomicUsize,
        refresh_calls: AtomicUsize,
        query_auth_expired_once: AtomicUsize,
        cleanup_auth_expired_once: AtomicUsize,
        seen_resolve_staged_fids: RwLock<Vec<(String, Option<String>)>>,
        stage_gate: Arc<tokio::sync::Notify>,
        stage_entered: Arc<tokio::sync::Notify>,
        cleanup_calls: AtomicUsize,
    }
    #[async_trait]
    impl PluginRuntimeBridge for Batch1Stub {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![self.get_plugin("quark").await?.unwrap()])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            if id != "quark" {
                return Ok(None);
            }
            Ok(Some(PluginView {
                id: "quark".into(),
                name: "quark".into(),
                version: "1.0.0".into(),
                api_version: 1,
                source: PluginSource::Builtin,
                enabled: true,
                can_rollback: false,
                prev_version: None,
                auth_methods: vec![AuthMethod::Token],
                allowed_domains: vec!["pan.quark.cn".into()],
                allowed_auth_domains: vec!["pan.quark.cn".into()],
                credential_binding: CredentialBinding::default(),
                capabilities: vec![],
                sha256: String::new(),
                builtin_version: None,
                last_error: None,
            }))
        }
        async fn install_plugin(&self, _p: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _id: Option<&str>) -> LoomiResult<PluginReloadResult> {
            unimplemented!()
        }
        async fn set_enabled(&self, _id: &str, _enabled: bool) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn rollback_plugin(&self, _id: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, _id: &str) -> LoomiResult<PluginUninstallResult> {
            unimplemented!()
        }
        async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            if url.contains("pan.quark.cn") {
                Ok(Some(PluginMatchOutcome {
                    provider_id: "quark".into(),
                    share_id: "qs1".into(),
                    access_code_hint: None,
                }))
            } else {
                Ok(None)
            }
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match req.hook.as_str() {
                "loginToken" => {
                    self.login_token_calls.fetch_add(1, Ordering::Relaxed);
                    let tok = req.payload["tokenInput"].as_str().unwrap_or("");
                    let is_vip = tok.contains("vip");
                    Ok(serde_json::json!({
                        "credentials": {
                            "accessToken": format!("acc-{tok}"),
                            "refreshToken": "ref-1",
                            "expiresAt": chrono::Utc::now().timestamp() + 3600
                        },
                        "profile": { "uid": tok, "isVip": is_vip, "spaceFreeBytes": 1_000_000_000u64 }
                    }))
                }
                "refreshAuth" => {
                    self.refresh_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(serde_json::json!({
                        "credentials": {
                            "accessToken": "acc-renewed",
                            "refreshToken": "ref-renewed",
                            "expiresAt": chrono::Utc::now().timestamp() + 3600
                        }
                    }))
                }
                "openShare" => {
                    let sid = req.payload["shareId"].as_str().unwrap_or("qs1");
                    Ok(serde_json::json!({
                        "shareId": sid,
                        "entries": [
                            { "entryId": "f1", "parentId": "", "name": "f1.bin", "relPath": "f1.bin", "isDir": false, "sizeBytes": 100 },
                            { "entryId": "f2", "parentId": "", "name": "f2.bin", "relPath": "f2.bin", "isDir": false, "sizeBytes": 100 }
                        ]
                    }))
                }
                "planDownload" => Ok(serde_json::json!({
                    "needsStaging": req.payload["shareId"].as_str() == Some("late-stage"),
                    "cleanupMode": "auto_delete",
                    "fileCount": 2,
                    "totalBytes": 200
                })),
                "executeStaging" => {
                    self.stage_entered.notify_one();
                    self.stage_gate.notified().await;
                    Ok(serde_json::json!({
                        "stagingRef": "late-ref-1",
                        "cloudDirName": "loomi-late-1",
                        "stagedFids": {}
                    }))
                }
                "queryStaging" => {
                    if self.query_auth_expired_once.swap(0, Ordering::Relaxed) == 1 {
                        return Err(LoomiError::new(ErrorCode::AuthExpired, "expired"));
                    }
                    Ok(serde_json::json!({
                        "exists": true,
                        "stagingRef": "rec-ref",
                        "cloudDirName": "loomi-rec"
                    }))
                }
                "cleanupStaging" => {
                    self.cleanup_calls.fetch_add(1, Ordering::Relaxed);
                    if self.cleanup_auth_expired_once.swap(0, Ordering::Relaxed) == 1 {
                        return Err(LoomiError::new(ErrorCode::AuthExpired, "expired"));
                    }
                    Ok(serde_json::json!({ "status": "cleaned", "deleted": true }))
                }
                "resolveSource" => {
                    let eid = req.payload["entryId"].as_str().unwrap_or("").to_string();
                    let sfid = req.payload["stagedFid"].as_str().map(ToString::to_string);
                    self.seen_resolve_staged_fids
                        .write()
                        .unwrap()
                        .push((eid, sfid));
                    Ok(serde_json::json!({
                        "status": "ready",
                        "url": self.file_url.read().unwrap().clone(),
                        "maxChunkBytes": 64 * 1024
                    }))
                }
                _ => Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("unexpected hook {}", req.hook),
                )),
            }
        }
    }

    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "batch1-orch-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let stage_gate = Arc::new(tokio::sync::Notify::new());
    let stage_entered = Arc::new(tokio::sync::Notify::new());
    let stub = Arc::new(Batch1Stub {
        file_url: RwLock::new("http://127.0.0.1:9/f.bin".into()),
        login_token_calls: AtomicUsize::new(0),
        refresh_calls: AtomicUsize::new(0),
        query_auth_expired_once: AtomicUsize::new(1),
        cleanup_auth_expired_once: AtomicUsize::new(1),
        seen_resolve_staged_fids: RwLock::new(Vec::new()),
        stage_gate: stage_gate.clone(),
        stage_entered: stage_entered.clone(),
        cleanup_calls: AtomicUsize::new(0),
    });
    let proxy = Arc::new(RwLock::new(ProxyConfig::default()));
    let ffmpeg = loomi_dl_core::resolve_ffmpeg_path(None, None);
    let eng = EngineCore::new(
        ResolvedConfig {
            data_dir: dir.path().to_path_buf(),
            download_dir: dl_dir.clone(),
            ffmpeg_path: ffmpeg.clone(),
            proxy: ProxyConfig::default(),
            max_concurrent: 1,
            default_connections: 12,
            speed_limit_bps: 0,
            plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allow_loopback_downloads: true,
        },
        db,
        vault,
        stub.clone(),
        proxy,
    )
    .await
    .unwrap();

    // 1. P1-14: login_token rejects missing/blank label for new account with ZERO remote hook calls.
    let no_label_err = eng
        .accounts
        .login_token("quark", "tok-abc", Some("   "), None)
        .await
        .unwrap_err();
    assert_eq!(no_label_err.code, ErrorCode::InvalidArgument);
    assert_eq!(stub.login_token_calls.load(Ordering::Relaxed), 0);

    let (vip_acc, _) = eng
        .accounts
        .login_token("quark", "vip-user", Some("vip"), None)
        .await
        .unwrap();
    let (free_acc, _) = eng
        .accounts
        .login_token("quark", "free-user", Some("free"), None)
        .await
        .unwrap();

    // 2. P1-15: Real DynamicLimiter wakeup (max_concurrent 1 -> 4).
    let gate_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_addr = gate_listener.local_addr().unwrap();
    let fast_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/fast.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"FAST".to_vec()))
        .mount(&fast_server)
        .await;
    let first_connected = Arc::new(tokio::sync::Notify::new());
    let first_connected_srv = first_connected.clone();
    let release_first = Arc::new(tokio::sync::Notify::new());
    let release_first_srv = release_first.clone();
    let gate_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = gate_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            first_connected_srv.notify_one();
            release_first_srv.notified().await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nHOLD")
                .await;
            let _ = sock.shutdown().await;
        }
    });
    let t_hold = eng
        .create_task(CreateTaskRequest {
            url: Some(format!("http://{gate_addr}/hold.bin")),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), first_connected.notified())
        .await
        .expect("holder task must occupy the single concurrency slot");
    let t_q1 = eng
        .create_task(CreateTaskRequest {
            url: Some(format!("{}/fast.bin", fast_server.uri())),
            filename: Some("q1.bin".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let t_q2 = eng
        .create_task(CreateTaskRequest {
            url: Some(format!("{}/fast.bin", fast_server.uri())),
            filename: Some("q2.bin".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        eng.get_task(&t_q1.task_id).unwrap().status,
        TaskState::Queued
    );
    assert_eq!(
        eng.get_task(&t_q2.task_id).unwrap().status,
        TaskState::Queued
    );
    eng.update_settings(SettingsPatch {
        max_concurrent: Some(4),
        ..Default::default()
    })
    .unwrap();
    let mut both_done = false;
    for _ in 0..50 {
        if eng.get_task(&t_q1.task_id).unwrap().status == TaskState::Completed
            && eng.get_task(&t_q2.task_id).unwrap().status == TaskState::Completed
        {
            both_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        both_done,
        "raising max_concurrent 1->4 must immediately wake queued tasks while holder is still blocked"
    );
    release_first.notify_one();
    for _ in 0..50 {
        if eng.get_task(&t_hold.task_id).unwrap().status == TaskState::Completed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gate_task.abort();

    // 3. P1-15: Real VIP (<=8) vs non-VIP (<=2) netdisk connection caps with default_connections=12.
    let big_payload = Arc::new(vec![0x42u8; 640 * 1024]); // 10 chunks of 64 KiB
    let active_free = Arc::new(AtomicUsize::new(0));
    let peak_free = Arc::new(AtomicUsize::new(0));
    let active_vip = Arc::new(AtomicUsize::new(0));
    let peak_vip = Arc::new(AtomicUsize::new(0));
    let (free_addr, free_srv) =
        spawn_peak_range_server(big_payload.clone(), active_free, peak_free.clone()).await;
    let (vip_addr, vip_srv) =
        spawn_peak_range_server(big_payload, active_vip, peak_vip.clone()).await;
    *stub.file_url.write().unwrap() = format!("http://{free_addr}/cap-free.bin");
    let t_free = eng
        .create_task(CreateTaskRequest {
            url: Some("https://pan.quark.cn/s/free".into()),
            account_id: Some(free_acc.account_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut t_free_done = false;
    for _ in 0..100 {
        if eng.get_task(&t_free.task_id).unwrap().status == TaskState::Completed {
            t_free_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    free_srv.abort();
    assert!(t_free_done, "t_free task did not complete");
    let free_peak = peak_free.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&free_peak),
        "non-VIP peak connections must be <=2, got {free_peak}"
    );
    *stub.file_url.write().unwrap() = format!("http://{vip_addr}/cap-vip.bin");
    let t_vip = eng
        .create_task(CreateTaskRequest {
            url: Some("https://pan.quark.cn/s/vip".into()),
            account_id: Some(vip_acc.account_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut t_vip_done = false;
    for _ in 0..100 {
        if eng.get_task(&t_vip.task_id).unwrap().status == TaskState::Completed {
            t_vip_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    vip_srv.abort();
    assert!(t_vip_done, "t_vip task did not complete");
    let vip_peak = peak_vip.load(Ordering::SeqCst);
    assert!(
        (3..=8).contains(&vip_peak),
        "VIP peak connections must be in 3..=8 (exceeding free cap 2, capped at 8), got {vip_peak}"
    );

    // 4. P0-3: Multi-file staged task must NOT pass batch staged_ref as stagedFid for unmapped files.
    *stub.file_url.write().unwrap() = format!("{}/fast.bin", fast_server.uri());
    stub.seen_resolve_staged_fids.write().unwrap().clear();
    insert_raw_task(
        &eng,
        "mf-stage",
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("quark"),
        Some(&vip_acc.account_id),
        &dl_dir,
    );
    let mut mf_row = eng.db.get_task("mf-stage").unwrap().unwrap();
    mf_row.meta_json = serde_json::json!({
        "shareId": "qs1",
        "entryIds": ["f1", "f2"],
        "stagedRef": "BATCH_DIR_REF",
        "stagedFids": { "f1": "REAL_FID_1" }
    })
    .to_string();
    eng.db.update_task(&mf_row).unwrap();
    eng.db
        .replace_task_files(
            "mf-stage",
            &[
                loomi_dl_core::models::TaskFileEntry {
                    file_index: 0,
                    entry_id: "f1".into(),
                    rel_path: "f1.bin".into(),
                    size_bytes: Some(4),
                    downloaded_bytes: 0,
                    status: "pending".into(),
                    error_code: None,
                    error_message: None,
                },
                loomi_dl_core::models::TaskFileEntry {
                    file_index: 1,
                    entry_id: "f2".into(),
                    rel_path: "f2.bin".into(),
                    size_bytes: Some(4),
                    downloaded_bytes: 0,
                    status: "pending".into(),
                    error_code: None,
                    error_message: None,
                },
            ],
        )
        .unwrap();
    eng.resume_one("mf-stage", false, None, None).await.unwrap();
    for _ in 0..80 {
        if eng.get_task("mf-stage").unwrap().status == TaskState::Completed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let seen = stub.seen_resolve_staged_fids.read().unwrap().clone();
    assert_eq!(seen.len(), 2);
    let f1_fid = seen.iter().find(|(e, _)| e == "f1").unwrap().1.as_deref();
    let f2_fid = seen.iter().find(|(e, _)| e == "f2").unwrap().1.as_deref();
    assert_eq!(f1_fid, Some("REAL_FID_1"));
    assert_eq!(
        f2_fid, None,
        "multi-file unmapped entry must never inherit batch stagedRef"
    );

    // 5. P1-13: acknowledge rejects StagingActive(13); queryStaging/cleanupStaging retry after AuthExpired(52).
    let active_notice = eng
        .staging
        .record_active_staging(
            "ack-t",
            "quark",
            &vip_acc.account_id,
            "s-act",
            "b-act",
            "loomi-b-act",
            1,
            10,
            StagingCleanupMode::AutoDelete,
        )
        .unwrap();
    assert_eq!(
        eng.staging_acknowledge(&active_notice.notice_id)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let rec = eng
        .staging
        .reconcile_staging_detail("quark", &vip_acc.account_id, "b-act", &[], &[])
        .await
        .unwrap();
    assert!(rec.is_some());
    eng.staging.settle_for_task("ack-t").await.unwrap();
    assert_eq!(
        eng.db
            .get_staging_notice(&active_notice.notice_id)
            .unwrap()
            .unwrap()
            .status,
        StagingNoticeStatus::Cleaned
    );
    assert!(stub.refresh_calls.load(Ordering::Relaxed) >= 2);

    // 6. P1-12: Late executeStaging finishing after cancel must NOT leave an orphan StagingActive row.
    insert_raw_task(
        &eng,
        "late-t",
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("quark"),
        Some(&vip_acc.account_id),
        &dl_dir,
    );
    let mut lt = eng.db.get_task("late-t").unwrap().unwrap();
    lt.allow_staging = true;
    lt.meta_json =
        serde_json::json!({ "shareId": "late-stage", "entryIds": ["f1", "f2"] }).to_string();
    eng.db.update_task(&lt).unwrap();
    eng.resume_one("late-t", false, None, None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), stage_entered.notified())
        .await
        .expect("late-t must enter executeStaging");
    let before_clean = stub.cleanup_calls.load(Ordering::Relaxed);
    let cancel_eng = eng.clone();
    let cancel_task = tokio::spawn(async move { cancel_eng.cancel_one("late-t").await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    stage_gate.notify_one();
    cancel_task.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        eng.db
            .list_active_staging_by_task("late-t")
            .unwrap()
            .is_empty(),
        "late executeStaging completion must never leave orphan staging_active rows"
    );
    assert!(stub.cleanup_calls.load(Ordering::Relaxed) > before_clean);

    // 7. P1-14: Corrupt access_code_enc fails task with VaultUnavailableOrCorrupt(15) (never .ok()-swallowed).
    insert_raw_task(
        &eng,
        "bad-code",
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("quark"),
        Some(&vip_acc.account_id),
        &dl_dir,
    );
    let mut bc = eng.db.get_task("bad-code").unwrap().unwrap();
    bc.access_code_enc = Some(b"not-valid-aes-gcm-blob".to_vec());
    eng.db.update_task(&bc).unwrap();
    eng.resume_one("bad-code", false, None, None).await.unwrap();
    let mut failed_15 = false;
    for _ in 0..50 {
        let view = eng.get_task("bad-code").unwrap();
        if view.status == TaskState::Failed {
            assert_eq!(
                view.error_code.as_deref(),
                Some("VAULT_UNAVAILABLE_OR_CORRUPT")
            );
            failed_15 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        failed_15,
        "corrupt access_code_enc must fail task with code 15"
    );

    // 8. P1-14: HLS muxing phase persists TaskState::Muxing to SQLite and emits TaskUpdated.
    if let Some(ff) = ffmpeg {
        let mut rx = eng.events.subscribe();
        let ts_path = dir.path().join("mux_test.ts");
        let st = std::process::Command::new(&ff)
            .args([
                "-y",
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=red:s=64x64:d=0.5",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-f",
                "mpegts",
            ])
            .arg(&ts_path)
            .status()
            .unwrap();
        assert!(st.success());
        let ts_bytes = std::fs::read(&ts_path).unwrap();
        Mock::given(method("GET"))
            .and(path("/mux.m3u8"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXTINF:0.5,\nseg.ts\n#EXT-X-ENDLIST\n",
            ))
            .mount(&fast_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/seg.ts"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(ts_bytes))
            .mount(&fast_server)
            .await;
        let t_hls = eng
            .create_task(CreateTaskRequest {
                url: Some(format!("{}/mux.m3u8", fast_server.uri())),
                ..Default::default()
            })
            .await
            .unwrap();
        let mut saw_muxing_state = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(ev) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && let Ok(loomi_dl_core::EngineEvent::TaskUpdated { task }) = ev
                && task.id == t_hls.task_id
            {
                if task.status == TaskState::Muxing {
                    saw_muxing_state = true;
                }
                if task.status == TaskState::Completed {
                    break;
                }
            }
        }
        assert!(
            saw_muxing_state,
            "HLS task must persist and broadcast TaskState::Muxing during FFmpeg muxing"
        );
    }

    eng.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_no_resume_persisted_live_and_on_restart_confirm_required_32() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let payload_v1: Vec<u8> = (0..(512 * 1024))
        .map(|i| ((i * 29 + 3) & 0xff) as u8)
        .collect();
    let payload_v2: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 19 + 11) & 0xff) as u8)
        .collect();
    let get_count = Arc::new(AtomicUsize::new(0));
    let force_200 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let slow = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let p1 = Arc::new(payload_v1.clone());
    let p2 = Arc::new(payload_v2.clone());
    let gc = get_count.clone();
    let f200 = force_200.clone();
    let sl = slow.clone();
    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let p1 = p1.clone();
            let p2 = p2.clone();
            let gc = gc.clone();
            let f200 = f200.clone();
            let sl = sl.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let is_range_path = first_line.contains("/range-switch.bin");
                gc.fetch_add(1, Ordering::AcqRel);

                let range_hdr = req_text.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("range") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                });

                if is_range_path && !f200.load(Ordering::Acquire) {
                    if let Some(rh) = range_hdr
                        && let Some(spec) = rh.strip_prefix("bytes=")
                        && let Some((s, e)) = spec.split_once('-')
                        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                    {
                        let total = p1.len();
                        let clamped = end.min(total - 1);
                        let body = &p1[start..=clamped];
                        let head = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"v1\"\r\nContent-Range: bytes {start}-{clamped}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        for (i, chunk) in body.chunks(64 * 1024).enumerate() {
                            if i > 0 && sl.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                            }
                            if sock.write_all(chunk).await.is_err() {
                                return;
                            }
                        }
                        return;
                    }
                }

                let body = if is_range_path && f200.load(Ordering::Acquire) {
                    p2.as_slice()
                } else {
                    p1.as_slice()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                for (i, chunk) in body.chunks(64 * 1024).enumerate() {
                    if i > 0 && sl.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if sock.write_all(chunk).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;

    // 1. Non-Range 200 slow stream marks tasks.no_resume=1 live before pause and blocks resume synchronously.
    let t1 = eng
        .create_task(CreateTaskRequest {
            url: Some(format!("http://{addr}/no-range.bin")),
            max_connections: Some(4),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut saw_live_no_resume = false;
    for _ in 0..100 {
        let v = eng.get_task(&t1.task_id).unwrap();
        if v.status == TaskState::Running && v.downloaded_bytes > 0 {
            assert!(
                v.no_resume,
                "no_resume must already be true once non-Range bytes land"
            );
            saw_live_no_resume = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_live_no_resume, "task did not enter running with bytes");
    let paused = eng.pause_one(&t1.task_id).await.unwrap();
    assert_eq!(paused.status, TaskState::Paused);
    assert!(paused.no_resume);

    let gets_before = get_count.load(Ordering::Acquire);
    let err = eng
        .resume_one(&t1.task_id, false, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RestartConfirmRequired);
    assert_eq!(err.code.exit_code(), 32);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(get_count.load(Ordering::Acquire), gets_before);

    slow.store(false, Ordering::Release);
    eng.resume_one(&t1.task_id, true, None, None).await.unwrap();
    let mut done1 = None;
    for _ in 0..100 {
        let v = eng.get_task(&t1.task_id).unwrap();
        if v.status == TaskState::Completed || v.status == TaskState::Failed {
            done1 = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let done1 = done1.expect("task1 must finish");
    assert_eq!(done1.status, TaskState::Completed);
    assert!(done1.no_resume);
    assert_eq!(
        std::fs::read(&done1.outputs[0].abs_path).unwrap(),
        payload_v1
    );

    // 2. Range task switched to 200 fails with 32 and persists no_resume=1 for subsequent sync rejection.
    slow.store(true, Ordering::Release);
    let t2 = eng
        .create_task(CreateTaskRequest {
            url: Some(format!("http://{addr}/range-switch.bin")),
            max_connections: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut started_t2 = false;
    for _ in 0..100 {
        let v = eng.get_task(&t2.task_id).unwrap();
        if v.status == TaskState::Running && v.downloaded_bytes > 0 {
            assert!(!v.no_resume);
            started_t2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        started_t2,
        "t2 should enter Running with downloaded_bytes > 0 before pause"
    );
    eng.pause_one(&t2.task_id).await.unwrap();
    force_200.store(true, Ordering::Release);
    slow.store(false, Ordering::Release);
    eng.resume_one(&t2.task_id, false, None, None)
        .await
        .unwrap();
    let mut failed = None;
    for _ in 0..100 {
        let v = eng.get_task(&t2.task_id).unwrap();
        if v.status == TaskState::Failed || v.status == TaskState::Completed {
            failed = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let failed = failed.expect("task2 must hit failed(32)");
    assert_eq!(failed.status, TaskState::Failed);
    assert_eq!(
        failed.error_code.as_deref(),
        Some("RESTART_CONFIRM_REQUIRED")
    );
    assert!(
        failed.no_resume,
        "RESTART_CONFIRM_REQUIRED failure must persist no_resume=1"
    );

    let gets_before_2nd = get_count.load(Ordering::Acquire);
    let err2 = eng
        .resume_one(&t2.task_id, false, None, None)
        .await
        .unwrap_err();
    assert_eq!(err2.code, ErrorCode::RestartConfirmRequired);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(get_count.load(Ordering::Acquire), gets_before_2nd);

    eng.resume_one(&t2.task_id, true, None, None).await.unwrap();
    let mut done2 = None;
    for _ in 0..100 {
        let v = eng.get_task(&t2.task_id).unwrap();
        if v.status == TaskState::Completed || v.status == TaskState::Failed {
            done2 = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let done2 = done2.expect("task2 must complete on confirmRestart");
    assert_eq!(done2.status, TaskState::Completed);
    assert_eq!(
        std::fs::read(&done2.outputs[0].abs_path).unwrap(),
        payload_v2
    );

    eng.shutdown(Duration::from_secs(2)).await;
    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_p1_1_narrow_column_no_resume_and_multiconn_fallback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let dl_dir = dir.path().join("downloads");

    // Part A: fixed-generation narrow-column atomicity between mark_task_no_resume_if_gen and report_progress_guarded.
    insert_raw_task(
        &eng,
        "nr-atomic",
        TaskState::Running,
        ProtocolKind::Http,
        None,
        None,
        &dl_dir,
    );
    let sentinel_meta = r#"{"sentinel":"keep-me","count":7}"#.to_string();
    let sentinel_err_code = Some("UPSTREAM_HTTP_ERROR".to_string());
    let sentinel_err_msg = Some("keep error message".to_string());
    let mut seeded = eng.db.get_task("nr-atomic").unwrap().unwrap();
    seeded.meta_json = sentinel_meta.clone();
    seeded.error_code = sentinel_err_code.clone();
    seeded.error_message = sentinel_err_msg.clone();
    eng.db.update_task(&seeded).unwrap();
    assert!(
        eng.db
            .mark_task_no_resume_if_gen("nr-atomic", 1, &now_rfc3339())
            .unwrap()
    );
    let after_mark = eng.db.get_task("nr-atomic").unwrap().unwrap();
    assert_eq!(after_mark.meta_json, sentinel_meta);
    assert_eq!(after_mark.error_code, sentinel_err_code);
    assert_eq!(after_mark.error_message, sentinel_err_msg);
    assert!(
        !eng.db
            .mark_task_no_resume_if_gen("nr-atomic", 1, &now_rfc3339())
            .unwrap()
    );
    assert!(
        !eng.db
            .mark_task_no_resume_if_gen("nr-atomic", 99, &now_rfc3339())
            .unwrap()
    );

    eng.report_progress_guarded("nr-atomic", 1, "running", 1234, Some(4096), 500, 4)
        .unwrap();
    let after_prog = eng.db.get_task("nr-atomic").unwrap().unwrap();
    assert!(
        after_prog.no_resume,
        "progress update must never overwrite no_resume=1 back to 0"
    );
    assert_eq!(after_prog.meta_json, sentinel_meta);
    assert_eq!(after_prog.error_code, sentinel_err_code);
    assert_eq!(after_prog.error_message, sentinel_err_msg);
    assert_eq!(after_prog.downloaded_bytes, 1234);
    assert_eq!(after_prog.total_bytes, Some(4096));
    assert_eq!(after_prog.speed_bps, 500);
    assert_eq!(after_prog.phase, "running");
    assert_eq!(after_prog.status, TaskState::Running);

    eng.report_progress_guarded("nr-atomic", 1, "muxing", 2048, Some(4096), 600, 1)
        .unwrap();
    let after_mux = eng.db.get_task("nr-atomic").unwrap().unwrap();
    assert!(
        after_mux.no_resume,
        "muxing progress transition must preserve no_resume=1"
    );
    assert_eq!(after_mux.meta_json, sentinel_meta);
    assert_eq!(after_mux.error_code, sentinel_err_code);
    assert_eq!(after_mux.error_message, sentinel_err_msg);
    assert_eq!(after_mux.status, TaskState::Muxing);
    assert_eq!(after_mux.downloaded_bytes, 2048);

    let stale = eng
        .report_progress_guarded("nr-atomic", 99, "running", 9999, Some(4096), 0, 1)
        .unwrap_err();
    assert_eq!(stale.code, ErrorCode::StaleGeneration);
    assert_eq!(
        eng.db
            .get_task("nr-atomic")
            .unwrap()
            .unwrap()
            .downloaded_bytes,
        2048
    );

    // Part B: maxConnections=4 experiencing mid-flight 206 -> 200 fallback keeps no_resume=true and progress persisted.
    // Use 4 * 4 MiB so DEFAULT_PART_CHUNK_BYTES spawns 4 parallel Range workers.
    let payload_v1: Vec<u8> = (0..(16 * 1024 * 1024))
        .map(|i| ((i * 17 + 5) & 0xff) as u8)
        .collect();
    let payload_200: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 23 + 9) & 0xff) as u8)
        .collect();
    let real_range_reqs = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let p1 = Arc::new(payload_v1);
    let p2 = Arc::new(payload_200.clone());
    let rr = real_range_reqs.clone();
    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let p1 = p1.clone();
            let p2 = p2.clone();
            let rr = rr.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                if first_line.starts_with("HEAD ") {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        p1.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    return;
                }
                let range_hdr = req_text.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("range") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                });
                if let Some(rh) = range_hdr
                    && let Some(spec) = rh.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                    && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                {
                    if start == 0 && end == 0 {
                        let head = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"v1\"\r\nContent-Range: bytes 0-0/{}\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
                            p1.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&p1[..1]).await;
                        return;
                    }
                    let idx = rr.fetch_add(1, Ordering::AcqRel);
                    if idx < 2 {
                        let total = p1.len();
                        let clamped = end.min(total - 1);
                        let body = &p1[start..=clamped];
                        let head = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"v1\"\r\nContent-Range: bytes {start}-{clamped}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        for chunk in body.chunks(32 * 1024) {
                            if sock.write_all(chunk).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(40)).await;
                        }
                        return;
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    p2.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                for chunk in p2.chunks(32 * 1024) {
                    if sock.write_all(chunk).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            });
        }
    });

    let t = eng
        .create_task(CreateTaskRequest {
            url: Some(format!("http://{addr}/fallback.bin")),
            max_connections: Some(4),
            ..Default::default()
        })
        .await
        .unwrap();

    let mut saw_no_resume = false;
    let mut saw_no_resume_with_progress = false;
    let mut done = None;
    for _ in 0..250 {
        let v = eng.get_task(&t.task_id).unwrap();
        if v.no_resume {
            saw_no_resume = true;
            if v.downloaded_bytes > 0 {
                saw_no_resume_with_progress = true;
            }
        } else {
            assert!(
                !saw_no_resume,
                "no_resume must never regress from true back to false during concurrent progress updates"
            );
        }
        if v.status == TaskState::Completed || v.status == TaskState::Failed {
            done = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let done = done.expect("multiconn fallback task must finish");
    assert_eq!(done.status, TaskState::Completed);
    assert!(done.no_resume);
    assert!(
        saw_no_resume_with_progress,
        "fallback task must persist both no_resume=true and downloaded_bytes>0"
    );
    assert_eq!(done.downloaded_bytes, payload_200.len() as u64);
    assert!(eng.db.get_task(&t.task_id).unwrap().unwrap().no_resume);
    assert_eq!(
        std::fs::read(&done.outputs[0].abs_path).unwrap(),
        payload_200
    );

    eng.shutdown(Duration::from_secs(2)).await;
    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_p1_2_run_plugin_task_preserves_no_resume_across_entries_captcha_and_auth_expired() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct NoResumeShareStub {
        base_url: String,
        f2_resolve_calls: Arc<AtomicUsize>,
        f1_auth_resolve_calls: Arc<AtomicUsize>,
        fail_f1_auth_regular: Arc<AtomicBool>,
    }

    #[async_trait]
    impl PluginRuntimeBridge for NoResumeShareStub {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![self.plugin_view()])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            Ok((id == "quark").then(|| self.plugin_view()))
        }
        async fn install_plugin(&self, _p: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _id: Option<&str>) -> LoomiResult<PluginReloadResult> {
            Ok(PluginReloadResult {
                reloaded: vec![],
                failed: vec![],
            })
        }
        async fn set_enabled(&self, _id: &str, _enabled: bool) -> LoomiResult<PluginView> {
            Ok(self.plugin_view())
        }
        async fn rollback_plugin(&self, _id: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult> {
            Ok(PluginUninstallResult {
                uninstalled_id: id.to_string(),
            })
        }
        async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            if url.contains("pan.quark.cn") {
                Ok(Some(PluginMatchOutcome {
                    provider_id: "quark".to_string(),
                    share_id: if url.contains("auth-case") {
                        "sh-auth".to_string()
                    } else {
                        "sh-multi".to_string()
                    },
                    access_code_hint: None,
                }))
            } else {
                Ok(None)
            }
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match req.hook.as_str() {
                "loginToken" => Ok(serde_json::json!({
                    "credentials": {
                        "accessToken": "tok-valid",
                        "refreshToken": "ref-valid",
                        "expiresAt": chrono::Utc::now().timestamp() + 3600
                    },
                    "profile": { "uid": "u-p1-2", "isVip": true, "spaceFreeBytes": 10000000 }
                })),
                "refreshAuth" => Err(LoomiError::new(
                    ErrorCode::AuthExpired,
                    "refresh token expired",
                )),
                "openShare" => {
                    let sid = req
                        .payload
                        .get("shareId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let url = req
                        .payload
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if sid == "sh-auth" || url.contains("auth-case") {
                        Ok(serde_json::json!({
                            "shareId": "sh-auth",
                            "entries": [
                                { "entryId": "f1_auth", "parentId": "", "name": "f1_auth.bin", "relPath": "f1_auth.bin", "isDir": false, "sizeBytes": 262144 }
                            ]
                        }))
                    } else {
                        Ok(serde_json::json!({
                            "shareId": "sh-multi",
                            "entries": [
                                { "entryId": "f1", "parentId": "", "name": "f1.bin", "relPath": "f1.bin", "isDir": false, "sizeBytes": 262144 },
                                { "entryId": "f2", "parentId": "", "name": "f2.bin", "relPath": "f2.bin", "isDir": false, "sizeBytes": 1024 },
                                { "entryId": "f3", "parentId": "", "name": "f3.bin", "relPath": "f3.bin", "isDir": false, "sizeBytes": 1024 }
                            ]
                        }))
                    }
                }
                "planDownload" => Ok(serde_json::json!({
                    "needsStaging": false,
                    "cleanupMode": "retained_manual",
                    "fileCount": 1,
                    "totalBytes": 262144
                })),
                "resolveSource" => {
                    let eid = req
                        .payload
                        .get("entryId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    match eid {
                        "f1" => Ok(serde_json::json!({
                            "status": "ready",
                            "url": format!("{}/f1-fail.bin", self.base_url),
                        })),
                        "f2" => {
                            self.f2_resolve_calls.fetch_add(1, Ordering::AcqRel);
                            Ok(serde_json::json!({
                                "status": "ready",
                                "url": format!("{}/f2-404.bin", self.base_url),
                            }))
                        }
                        "f3" => Ok(serde_json::json!({
                            "status": "captcha_required",
                            "captchaId": "cap-p1-2",
                            "imageBase64": "CAP_IMG"
                        })),
                        "f1_auth" => {
                            let call_idx =
                                self.f1_auth_resolve_calls.fetch_add(1, Ordering::AcqRel);
                            if self.fail_f1_auth_regular.load(Ordering::Acquire) {
                                Err(LoomiError::new(
                                    ErrorCode::QuotaExceeded,
                                    "quota exceeded on resolveSource",
                                ))
                            } else if call_idx == 0 {
                                Ok(serde_json::json!({
                                    "status": "ready",
                                    "url": format!("{}/f1-auth.bin", self.base_url),
                                }))
                            } else {
                                Err(LoomiError::new(ErrorCode::AuthExpired, "token expired"))
                            }
                        }
                        _ => Err(LoomiError::new(ErrorCode::InvalidArgument, "unknown entry")),
                    }
                }
                _ => Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("unexpected hook {}", req.hook),
                )),
            }
        }
    }

    impl NoResumeShareStub {
        fn plugin_view(&self) -> PluginView {
            PluginView {
                id: "quark".to_string(),
                name: "quark".to_string(),
                version: "1.0.0".to_string(),
                api_version: 1,
                source: PluginSource::Builtin,
                enabled: true,
                can_rollback: false,
                prev_version: None,
                auth_methods: vec![AuthMethod::Token],
                allowed_domains: vec!["pan.quark.cn".to_string()],
                allowed_auth_domains: vec![],
                credential_binding: CredentialBinding::default(),
                capabilities: vec![],
                sha256: String::new(),
                builtin_version: None,
                last_error: None,
            }
        }
    }

    let f1_hits = Arc::new(AtomicUsize::new(0));
    let f1_auth_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let f1_h = f1_hits.clone();
    let f1_ah = f1_auth_hits.clone();
    let server_handle = tokio::spawn(async move {
        let partial = vec![0x5a_u8; 64 * 1024];
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let f1_h = f1_h.clone();
            let f1_ah = f1_ah.clone();
            let partial = partial.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let is_probe = req_text
                    .lines()
                    .any(|line| line.trim().eq_ignore_ascii_case("range: bytes=0-0"));
                if first_line.contains("/f1-fail.bin") {
                    if is_probe {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(head.as_bytes()).await;
                    } else if f1_h.fetch_add(1, Ordering::AcqRel) == 0 {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&partial).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    return;
                }
                if first_line.contains("/f1-auth.bin") {
                    if is_probe {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(head.as_bytes()).await;
                    } else if f1_ah.fetch_add(1, Ordering::AcqRel) == 0 {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&partial).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    return;
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });

    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-p1-2-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let f2_resolve_calls = Arc::new(AtomicUsize::new(0));
    let f1_auth_resolve_calls = Arc::new(AtomicUsize::new(0));
    let fail_f1_auth_regular = Arc::new(AtomicBool::new(false));
    let stub = Arc::new(NoResumeShareStub {
        base_url: format!("http://{addr}"),
        f2_resolve_calls: f2_resolve_calls.clone(),
        f1_auth_resolve_calls: f1_auth_resolve_calls.clone(),
        fail_f1_auth_regular: fail_f1_auth_regular.clone(),
    });
    let proxy = Arc::new(RwLock::new(ProxyConfig::default()));
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let cfg = ResolvedConfig {
        data_dir: dir.path().to_path_buf(),
        download_dir: dl_dir,
        ffmpeg_path: None,
        proxy: ProxyConfig::default(),
        max_concurrent: 3,
        default_connections: 4,
        speed_limit_bps: 0,
        plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        allow_loopback_downloads: true,
    };
    let eng = EngineCore::new(cfg, db, vault, stub, proxy).await.unwrap();
    let (acc, _) = eng
        .accounts
        .login_token("quark", "tok", Some("acc1"), None)
        .await
        .unwrap();

    // Scenario A: multi-file share where f1 writes non-Range bytes then fails, f2 writes meta_json, f3 triggers captcha.
    let s_multi = eng
        .share_open(
            "https://pan.quark.cn/s/multi-case",
            None,
            Some(&acc.account_id),
        )
        .await
        .unwrap();
    let t_multi = eng
        .create_task(CreateTaskRequest {
            share_session_id: Some(s_multi.session_id.clone()),
            entry_ids: Some(vec!["f1".to_string(), "f2".to_string(), "f3".to_string()]),
            account_id: Some(acc.account_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut hit_captcha = false;
    for _ in 0..200 {
        let v = eng.get_task(&t_multi.task_id).unwrap();
        if v.status == TaskState::AwaitingCaptcha {
            hit_captcha = true;
            break;
        }
        assert_ne!(
            v.status,
            TaskState::Failed,
            "multi-file task unexpectedly failed: {:?}",
            v.error_message
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(hit_captcha, "multi-file task must enter AwaitingCaptcha");
    assert_eq!(f2_resolve_calls.load(Ordering::Acquire), 1);
    assert!(
        eng.db
            .get_task(&t_multi.task_id)
            .unwrap()
            .unwrap()
            .no_resume,
        "SQLite tasks.no_resume must remain true after f2 meta_json write and f3 AwaitingCaptcha"
    );
    assert!(eng.get_task(&t_multi.task_id).unwrap().no_resume);

    let challenge_id = eng
        .captcha_list()
        .into_iter()
        .find(|c| c.task_id == t_multi.task_id)
        .expect("active captcha challenge must exist")
        .challenge_id;
    let paused = eng.captcha_cancel(&challenge_id).unwrap();
    assert_eq!(paused.status, TaskState::Paused);
    assert!(paused.no_resume);
    let err = eng
        .resume_one(&t_multi.task_id, false, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RestartConfirmRequired);
    assert_eq!(err.code.exit_code(), 32);

    // Scenario B: share file writes non-Range bytes then hits 401 -> AuthExpired -> AwaitingLogin.
    let mut rx = eng.events.subscribe();
    let s_auth = eng
        .share_open(
            "https://pan.quark.cn/s/auth-case",
            None,
            Some(&acc.account_id),
        )
        .await
        .unwrap();
    let t_auth = eng
        .create_task(CreateTaskRequest {
            share_session_id: Some(s_auth.session_id.clone()),
            entry_ids: Some(vec!["f1_auth".to_string()]),
            account_id: Some(acc.account_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut saw_awaiting_login_event_no_resume = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(Ok(loomi_dl_core::EngineEvent::TaskUpdated { task })) =
            tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
            && task.id == t_auth.task_id
            && task.status == TaskState::AwaitingLogin
        {
            assert!(
                task.no_resume,
                "AwaitingLogin TaskUpdated event must carry no_resume=true"
            );
            saw_awaiting_login_event_no_resume = true;
            break;
        }
    }
    assert!(
        saw_awaiting_login_event_no_resume,
        "auth-expired task must transition to AwaitingLogin with no_resume=true"
    );
    assert!(eng.db.get_task(&t_auth.task_id).unwrap().unwrap().no_resume);
    assert!(eng.get_task(&t_auth.task_id).unwrap().no_resume);

    // Re-login wakes t_auth with initial_no_resume=true and confirm_restart=false; failing in resolveSource
    // must keep no_resume=true so a subsequent unconfirmed resume_tasks is rejected synchronously with 32.
    let resolve_calls_before_wake = f1_auth_resolve_calls.load(Ordering::Acquire);
    fail_f1_auth_regular.store(true, Ordering::Release);
    let (relogged, wake_unbound) = eng
        .accounts
        .login_token("quark", "tok-renewed", Some("acc1"), Some(&acc.account_id))
        .await
        .unwrap();
    let woken = eng
        .wake_tasks_for_account("quark", &relogged.account_id, wake_unbound)
        .unwrap();
    assert!(
        woken.contains(&t_auth.task_id),
        "re-login must wake awaiting_login task"
    );

    let mut failed_after_wake = None;
    let fail_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < fail_deadline {
        let v = eng.get_task(&t_auth.task_id).unwrap();
        if v.status == TaskState::Failed {
            failed_after_wake = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let failed_after_wake =
        failed_after_wake.expect("woken task must enter Failed on resolveSource QuotaExceeded");
    assert_eq!(
        failed_after_wake.error_code.as_deref(),
        Some(ErrorCode::QuotaExceeded.code_str())
    );
    assert!(
        eng.db.get_task(&t_auth.task_id).unwrap().unwrap().no_resume,
        "SQLite tasks.no_resume must remain true when woken task fails in resolveSource"
    );
    assert!(
        failed_after_wake.no_resume,
        "TaskView.no_resume must remain true when woken task fails in resolveSource"
    );
    let resolve_calls_after_fail = f1_auth_resolve_calls.load(Ordering::Acquire);
    assert_eq!(
        resolve_calls_after_fail,
        resolve_calls_before_wake + 1,
        "woken task must have hit resolveSource exactly once before failing"
    );

    let batch = eng
        .resume_tasks(std::slice::from_ref(&t_auth.task_id), false, None, None)
        .await
        .unwrap();
    assert!(batch.succeeded.is_empty());
    assert_eq!(batch.failed.len(), 1);
    assert_eq!(batch.failed[0].id, t_auth.task_id);
    assert_eq!(
        batch.failed[0].code,
        ErrorCode::RestartConfirmRequired.code_str()
    );
    assert_eq!(ErrorCode::RestartConfirmRequired.exit_code(), 32);
    assert_eq!(
        f1_auth_resolve_calls.load(Ordering::Acquire),
        resolve_calls_after_fail,
        "unconfirmed resume_tasks must intercept with 32 without calling resolveSource again"
    );

    eng.shutdown(Duration::from_secs(2)).await;
    server_handle.abort();
}

#[tokio::test]
async fn test_live_batch1_cookie_merge_refresh_headers_dir_expand_access_hint_kv_migrate_and_anon_conns()
 {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tokio::net::TcpListener;

    init_crypto_provider();
    let payload_bytes: Vec<u8> = (0..(160 * 1024)).map(|i| (i % 251) as u8).collect();
    let payload_arc = Arc::new(payload_bytes.clone());
    let anon_active = Arc::new(AtomicUsize::new(0));
    let anon_peak = Arc::new(AtomicUsize::new(0));
    let saw_merged_cookie = Arc::new(AtomicBool::new(false));
    let saw_refreshed_referer = Arc::new(AtomicBool::new(false));

    let p_cookie = payload_arc.clone();
    let f_cookie = saw_merged_cookie.clone();
    let p_ref = payload_arc.clone();
    let f_ref = saw_refreshed_referer.clone();
    let p_anon = payload_arc.clone();
    let a_act = anon_active.clone();
    let a_pk = anon_peak.clone();

    let app = Router::new()
        .route(
            "/cookie-file",
            get(move |headers: HeaderMap| {
                let data = p_cookie.clone();
                let flag = f_cookie.clone();
                async move {
                    let cookie = headers
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ok = cookie.contains("BDUSS=managed_ok")
                        && cookie.contains("STOKEN=s1")
                        && cookie.contains("BDCLND=share_ok")
                        && !cookie.contains("BDUSS=spoof");
                    if !ok {
                        return (StatusCode::FORBIDDEN, "bad cookie").into_response();
                    }
                    flag.store(true, Ordering::Release);
                    let body = data[..1024].to_vec();
                    let range = headers.get("range").and_then(|v| v.to_str().ok());
                    if range == Some("bytes=0-0") {
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", "bytes 0-0/1024"),
                                ("accept-ranges", "bytes"),
                                ("content-length", "1"),
                            ],
                            vec![body[0]],
                        )
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        [("accept-ranges", "bytes"), ("content-length", "1024")],
                        body,
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/old-expired",
            get(|| async { (StatusCode::FORBIDDEN, "expired").into_response() }),
        )
        .route(
            "/refreshed-file",
            get(move |headers: HeaderMap| {
                let data = p_ref.clone();
                let flag = f_ref.clone();
                async move {
                    let ref_hdr = headers
                        .get("referer")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ua_hdr = headers
                        .get("user-agent")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if ref_hdr != "https://refreshed.example/ok" || ua_hdr != "RefreshedUA/2.0" {
                        return (StatusCode::FORBIDDEN, "missing refreshed headers")
                            .into_response();
                    }
                    flag.store(true, Ordering::Release);
                    let body = data[..1024].to_vec();
                    let range = headers.get("range").and_then(|v| v.to_str().ok());
                    if range == Some("bytes=0-0") {
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", "bytes 0-0/1024"),
                                ("accept-ranges", "bytes"),
                                ("content-length", "1"),
                            ],
                            vec![body[0]],
                        )
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        [("accept-ranges", "bytes"), ("content-length", "1024")],
                        body,
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/anon-multi",
            get(move |headers: HeaderMap| {
                let data = p_anon.clone();
                let act = a_act.clone();
                let pk = a_pk.clone();
                async move {
                    let total = data.len();
                    let range = headers.get("range").and_then(|v| v.to_str().ok());
                    if range == Some("bytes=0-0") {
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", format!("bytes 0-0/{total}")),
                                ("etag", "\"anon-v1\"".to_string()),
                                ("accept-ranges", "bytes".to_string()),
                                ("content-length", "1".to_string()),
                            ],
                            vec![data[0]],
                        )
                            .into_response();
                    }
                    if let Some(r) = range.and_then(|s| s.strip_prefix("bytes="))
                        && let Some((s_str, e_str)) = r.split_once('-')
                        && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                    {
                        let cur = act.fetch_add(1, Ordering::AcqRel) + 1;
                        pk.fetch_max(cur, Ordering::AcqRel);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        act.fetch_sub(1, Ordering::AcqRel);
                        let end = e.min(total - 1);
                        let slice = data[s..=end].to_vec();
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", format!("bytes {s}-{end}/{total}")),
                                ("etag", "\"anon-v1\"".to_string()),
                                ("accept-ranges", "bytes".to_string()),
                                ("content-length", slice.len().to_string()),
                            ],
                            slice,
                        )
                            .into_response();
                    }
                    (StatusCode::OK, data.as_ref().clone()).into_response()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    struct Batch1PluginStub {
        base_url: String,
        seen_access_code: Mutex<Option<String>>,
        list_dir_calls: AtomicUsize,
        resolve_contexts: Mutex<Vec<serde_json::Value>>,
        resolve_attempts: Mutex<BTreeMap<String, usize>>,
    }

    #[async_trait]
    impl PluginRuntimeBridge for Batch1PluginStub {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![
                self.get_plugin("baidu").await?.unwrap(),
                self.get_plugin("mega").await?.unwrap(),
            ])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            match id {
                "baidu" => Ok(Some(PluginView {
                    id: "baidu".to_string(),
                    name: "baidu".to_string(),
                    version: "1.0.0".to_string(),
                    api_version: 1,
                    source: PluginSource::Builtin,
                    enabled: true,
                    can_rollback: false,
                    prev_version: None,
                    auth_methods: vec![AuthMethod::Token],
                    allowed_domains: vec!["pan.baidu.com".to_string(), "127.0.0.1".to_string()],
                    allowed_auth_domains: vec!["127.0.0.1".to_string()],
                    credential_binding: CredentialBinding {
                        mode: loomi_dl_core::models::CredentialBindingMode::Cookie,
                        ..Default::default()
                    },
                    capabilities: vec![],
                    sha256: String::new(),
                    builtin_version: None,
                    last_error: None,
                })),
                "mega" => Ok(Some(PluginView {
                    id: "mega".to_string(),
                    name: "mega".to_string(),
                    version: "1.0.0".to_string(),
                    api_version: 1,
                    source: PluginSource::Builtin,
                    enabled: true,
                    can_rollback: false,
                    prev_version: None,
                    auth_methods: vec![AuthMethod::None],
                    allowed_domains: vec!["mega.nz".to_string(), "127.0.0.1".to_string()],
                    allowed_auth_domains: vec![],
                    credential_binding: CredentialBinding::default(),
                    capabilities: vec![],
                    sha256: String::new(),
                    builtin_version: None,
                    last_error: None,
                })),
                _ => Ok(None),
            }
        }
        async fn install_plugin(&self, _p: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _id: Option<&str>) -> LoomiResult<PluginReloadResult> {
            unimplemented!()
        }
        async fn set_enabled(&self, _id: &str, _e: bool) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn rollback_plugin(&self, _id: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, _id: &str) -> LoomiResult<PluginUninstallResult> {
            unimplemented!()
        }
        async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            if url.contains("pan.baidu.com/s/") {
                return Ok(Some(PluginMatchOutcome {
                    provider_id: "baidu".to_string(),
                    share_id: "s-batch1".to_string(),
                    access_code_hint: Some("hint99".to_string()),
                }));
            }
            if url.contains("mega.nz/file/") {
                return Ok(Some(PluginMatchOutcome {
                    provider_id: "mega".to_string(),
                    share_id: "m-batch1".to_string(),
                    access_code_hint: None,
                }));
            }
            Ok(None)
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match (req.provider_id.as_str(), req.hook.as_str()) {
                ("baidu", "loginToken") => Ok(serde_json::json!({
                    "credentials": { "cookies": "BDUSS=managed_ok; STOKEN=s1" },
                    "profile": { "uid": "u1", "isVip": false }
                })),
                ("baidu", "openShare") => {
                    *self.seen_access_code.lock().unwrap() = req
                        .payload
                        .get("accessCode")
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string);
                    Ok(serde_json::json!({
                        "shareId": "s-batch1",
                        "hasMore": true,
                        "nextCursor": "p2",
                        "entries": [
                            {
                                "entryId": "d1",
                                "parentId": "",
                                "name": "folder",
                                "relPath": "folder",
                                "isDir": true,
                                "fsId": "fs-d1"
                            }
                        ]
                    }))
                }
                ("baidu", "listDir") => {
                    self.list_dir_calls.fetch_add(1, Ordering::AcqRel);
                    let parent = req
                        .payload
                        .get("parentId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let cursor = req
                        .payload
                        .get("cursor")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if parent.is_empty() && cursor == "p2" {
                        Ok(serde_json::json!({
                            "hasMore": false,
                            "entries": [
                                {
                                    "entryId": "f-root",
                                    "parentId": "",
                                    "name": "cookie.bin",
                                    "relPath": "cookie.bin",
                                    "isDir": false,
                                    "sizeBytes": 1024,
                                    "fsId": "fs-root"
                                }
                            ]
                        }))
                    } else if parent == "d1" {
                        Ok(serde_json::json!({
                            "hasMore": false,
                            "entries": [
                                {
                                    "entryId": "f-deep",
                                    "parentId": "d1",
                                    "name": "deep.bin",
                                    "relPath": "deep.bin",
                                    "isDir": false,
                                    "sizeBytes": 1024,
                                    "fsId": "fs-deep"
                                }
                            ]
                        }))
                    } else {
                        Ok(serde_json::json!({ "hasMore": false, "entries": [] }))
                    }
                }
                ("baidu", "planDownload") => Ok(serde_json::json!({
                    "needsStaging": true,
                    "cleanupMode": "retained_manual",
                    "totalBytes": 2048
                })),
                ("baidu", "executeStaging") => Ok(serde_json::json!({
                    "stagingRef": "stage-ref-1",
                    "cloudDirName": "/loomi-staging/batch1",
                    "stagedFids": {
                        "f-root": "sf-root",
                        "f-deep": "sf-deep"
                    }
                })),
                ("baidu", "resolveSource") => {
                    self.resolve_contexts
                        .lock()
                        .unwrap()
                        .push(req.payload.clone());
                    let eid = req
                        .payload
                        .get("entryId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let mut attempts = self.resolve_attempts.lock().unwrap();
                    let n = attempts.entry(eid.clone()).or_insert(0);
                    *n += 1;
                    let attempt_no = *n;
                    drop(attempts);
                    if eid == "f-root" {
                        Ok(serde_json::json!({
                            "status": "ready",
                            "url": format!("{}/cookie-file", self.base_url),
                            "headers": { "cookie": "BDUSS=spoof; BDCLND=share_ok" }
                        }))
                    } else if attempt_no == 1 {
                        Ok(serde_json::json!({
                            "status": "ready",
                            "url": format!("{}/old-expired", self.base_url),
                            "headers": { "Referer": "https://old.example" }
                        }))
                    } else {
                        Ok(serde_json::json!({
                            "status": "ready",
                            "url": format!("{}/refreshed-file", self.base_url),
                            "headers": {
                                "Referer": "https://refreshed.example/ok",
                                "User-Agent": "RefreshedUA/2.0"
                            }
                        }))
                    }
                }
                ("mega", "openShare") => Ok(serde_json::json!({
                    "shareId": "m-batch1",
                    "entries": [
                        {
                            "entryId": "m1",
                            "parentId": "",
                            "name": "anon.bin",
                            "relPath": "anon.bin",
                            "isDir": false,
                            "sizeBytes": 160 * 1024
                        }
                    ]
                })),
                ("mega", "planDownload") => Ok(serde_json::json!({
                    "needsStaging": false,
                    "cleanupMode": "retained_manual",
                    "totalBytes": 160 * 1024
                })),
                ("mega", "resolveSource") => Ok(serde_json::json!({
                    "status": "ready",
                    "url": format!("{}/anon-multi", self.base_url),
                    "maxChunkBytes": 16384
                })),
                _ => Ok(serde_json::json!({})),
            }
        }
    }

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-batch1-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    // Seed pre-login KV under `__default__` before calling login_token.
    vault
        .kv_set("baidu", "__default__", "device_id", "dev-before-login")
        .unwrap();

    let stub = Arc::new(Batch1PluginStub {
        base_url: format!("http://{addr}"),
        seen_access_code: Mutex::new(None),
        list_dir_calls: AtomicUsize::new(0),
        resolve_contexts: Mutex::new(Vec::new()),
        resolve_attempts: Mutex::new(BTreeMap::new()),
    });
    let proxy = Arc::new(RwLock::new(ProxyConfig::default()));
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let cfg = ResolvedConfig {
        data_dir: dir.path().to_path_buf(),
        download_dir: dl_dir.clone(),
        ffmpeg_path: None,
        proxy: ProxyConfig::default(),
        max_concurrent: 2,
        default_connections: 6,
        speed_limit_bps: 0,
        plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        allow_loopback_downloads: true,
    };
    let eng = EngineCore::new(cfg, db, vault.clone(), stub.clone(), proxy)
        .await
        .unwrap();

    let (acc, _) = eng
        .accounts
        .login_token("baidu", "tok", Some("b1"), None)
        .await
        .unwrap();
    assert_eq!(
        vault
            .kv_get("baidu", &acc.account_id, "device_id")
            .unwrap()
            .as_deref(),
        Some("dev-before-login"),
        "new account creation must migrate __default__ KV entries"
    );

    // Create task without explicit access_code; inherits matched access_code_hint and expands folder+page.
    let t_baidu = eng
        .create_task(CreateTaskRequest {
            url: Some("https://pan.baidu.com/s/1batch1?pwd=ignored".to_string()),
            allow_staging: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let done_baidu = loop {
        let view = eng.get_task(&t_baidu.task_id).unwrap();
        if matches!(
            view.status,
            TaskState::Completed | TaskState::Failed | TaskState::AwaitingLogin
        ) {
            break view;
        }
        assert!(Instant::now() < deadline, "baidu task timed out: {view:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(done_baidu.status, TaskState::Completed, "{done_baidu:?}");
    assert_eq!(
        stub.seen_access_code.lock().unwrap().as_deref(),
        Some("hint99")
    );
    assert!(stub.list_dir_calls.load(Ordering::Acquire) >= 2);
    assert!(saw_merged_cookie.load(Ordering::Acquire));
    assert!(saw_refreshed_referer.load(Ordering::Acquire));
    assert!(
        done_baidu
            .outputs
            .iter()
            .any(|o| o.rel_path == "folder/deep.bin"),
        "expected nested rel_path folder/deep.bin in {:?}",
        done_baidu.outputs
    );
    let contexts = stub.resolve_contexts.lock().unwrap();
    assert!(contexts.iter().any(|c| {
        c.get("cloudDirName").and_then(|v| v.as_str()) == Some("/loomi-staging/batch1")
            && c.get("stagingRef").and_then(|v| v.as_str()) == Some("stage-ref-1")
            && c.get("entryName").and_then(|v| v.as_str()) == Some("deep.bin")
            && c.get("relPath").and_then(|v| v.as_str()) == Some("folder/deep.bin")
    }));

    // Anonymous-only plugin (`mega` with AuthMethod::None and omitted allowAnonymous) uses default_connections (6), not 2.
    let t_mega = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/file/abc#key".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    let deadline2 = Instant::now() + Duration::from_secs(20);
    let done_mega = loop {
        let view = eng.get_task(&t_mega.task_id).unwrap();
        if matches!(view.status, TaskState::Completed | TaskState::Failed) {
            break view;
        }
        assert!(Instant::now() < deadline2, "mega task timed out: {view:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(done_mega.status, TaskState::Completed, "{done_mega:?}");
    let peak = anon_peak.load(Ordering::Acquire);
    assert!(
        peak > 2,
        "anonymous-only plugin must honor default_connections > 2 (observed peak={peak})"
    );

    eng.shutdown(Duration::from_secs(2)).await;
    server_handle.abort();
}

#[tokio::test]
async fn test_round1_share_meta_patch_merge_and_reconcile_entries_payload() {
    init_crypto_provider();
    struct PatchPlugin {
        seen_list_meta: Arc<Mutex<Vec<serde_json::Value>>>,
        seen_query_payload: Arc<Mutex<Option<serde_json::Value>>>,
    }
    #[async_trait]
    impl PluginRuntimeBridge for PatchPlugin {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            if id == "pan123" {
                return Ok(Some(PluginView {
                    id: "pan123".to_string(),
                    name: "pan123".to_string(),
                    version: "1.0.0".to_string(),
                    api_version: 1,
                    source: PluginSource::Builtin,
                    enabled: true,
                    can_rollback: false,
                    prev_version: None,
                    auth_methods: vec![AuthMethod::None],
                    allowed_domains: vec!["123pan.com".to_string()],
                    allowed_auth_domains: vec![],
                    credential_binding: CredentialBinding::default(),
                    capabilities: vec![],
                    sha256: String::new(),
                    builtin_version: None,
                    last_error: None,
                }));
            }
            Ok(None)
        }
        async fn install_plugin(&self, _p: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _id: Option<&str>) -> LoomiResult<PluginReloadResult> {
            unimplemented!()
        }
        async fn set_enabled(&self, _id: &str, _enabled: bool) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn rollback_plugin(&self, _id: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, _id: &str) -> LoomiResult<PluginUninstallResult> {
            unimplemented!()
        }
        async fn match_url(&self, _url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            Ok(Some(PluginMatchOutcome {
                provider_id: "pan123".to_string(),
                share_id: "s-patch".to_string(),
                access_code_hint: None,
            }))
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match req.hook.as_str() {
                "openShare" => Ok(serde_json::json!({
                    "shareId": "s-patch",
                    "shareMeta": { "fileMeta": { "1": { "etag": "e1" } } },
                    "entries": [
                        { "entryId": "d1", "parentId": "0", "name": "sub", "relPath": "sub", "isDir": true }
                    ],
                    "hasMore": false
                })),
                "listDir" => {
                    self.seen_list_meta
                        .lock()
                        .unwrap()
                        .push(req.payload["shareMeta"].clone());
                    Ok(serde_json::json!({
                        "entries": [
                            { "entryId": "2", "parentId": "d1", "name": "child.bin", "relPath": "sub/child.bin", "isDir": false, "sizeBytes": 10 }
                        ],
                        "hasMore": false,
                        "shareMetaPatch": { "fileMeta": { "2": { "etag": "e2" } } }
                    }))
                }
                "queryStaging" => {
                    *self.seen_query_payload.lock().unwrap() = Some(req.payload.clone());
                    Ok(serde_json::json!({
                        "exists": true,
                        "stagingRef": "dir-99",
                        "cloudDirName": "loomi-bk",
                        "stagedFids": { "2": "9002" }
                    }))
                }
                "planDownload" => Ok(serde_json::json!({
                    "needsStaging": false,
                    "allowAnonymous": true,
                    "cleanupMode": "retained_manual"
                })),
                "resolveSource" => Ok(serde_json::json!({
                    "status": "ready",
                    "url": "http://127.0.0.1:9/unused"
                })),
                other => Err(LoomiError::new(ErrorCode::InvalidArgument, other)),
            }
        }
    }

    let seen_list_meta = Arc::new(Mutex::new(Vec::new()));
    let seen_query_payload = Arc::new(Mutex::new(None));
    let bridge = Arc::new(PatchPlugin {
        seen_list_meta: seen_list_meta.clone(),
        seen_query_payload: seen_query_payload.clone(),
    });
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "patch-test-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let cfg = ResolvedConfig {
        data_dir: dir.path().to_path_buf(),
        download_dir: dl_dir,
        ffmpeg_path: None,
        proxy: ProxyConfig::default(),
        max_concurrent: 3,
        default_connections: 4,
        speed_limit_bps: 0,
        plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        allow_loopback_downloads: true,
    };
    let eng = EngineCore::new(
        cfg,
        db,
        vault,
        bridge,
        Arc::new(RwLock::new(ProxyConfig::default())),
    )
    .await
    .unwrap();

    // 1. ShareSessionManager::list_dir merges shareMetaPatch one level deep.
    let opened = eng
        .share_open("https://www.123pan.com/s/s-patch", None, None)
        .await
        .unwrap();
    eng.share_list_dir(&opened.session_id, Some("d1"), None, Some(50))
        .await
        .unwrap();
    let snap = eng.shares.get(&opened.session_id).await.unwrap();
    assert_eq!(snap.share_meta["fileMeta"]["1"]["etag"], "e1");
    assert_eq!(snap.share_meta["fileMeta"]["2"]["etag"], "e2");

    // 2. Automatic expansion must preserve the merge only inside the encrypted payload.
    let created = eng
        .create_task(CreateTaskRequest {
            url: Some("https://www.123pan.com/s/s-patch".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let row = eng.db.get_task(&created.task_id).unwrap().unwrap();
        let meta_val: serde_json::Value = serde_json::from_str(&row.meta_json).unwrap();
        assert!(meta_val["shareMeta"].is_null());
        if let Some(blob) = row.request_headers_enc {
            let data: serde_json::Value =
                serde_json::from_str(&eng.vault.decrypt_secret(&blob).unwrap()).unwrap();
            assert_eq!(data["shareMeta"], snap.share_meta);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expected encrypted merged share metadata"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. StagingCoordinator::reconcile_staging_detail forwards entryIds and entries metadata.
    let entry = loomi_dl_core::models::ShareEntry {
        entry_id: "2".to_string(),
        parent_id: "d1".to_string(),
        name: "child.bin".to_string(),
        rel_path: "sub/child.bin".to_string(),
        is_dir: false,
        size_bytes: Some(10),
        fs_id: Some("tok-2".to_string()),
    };
    let rec = eng
        .staging
        .reconcile_staging_detail("pan123", "acc-1", "bk", &["2".to_string()], &[entry])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.staged_fids.get("2").map(String::as_str), Some("9002"));
    let qp = seen_query_payload.lock().unwrap().clone().unwrap();
    assert_eq!(qp["entryIds"][0], "2");
    assert_eq!(qp["entries"][0]["entryId"], "2");
    assert_eq!(qp["entries"][0]["name"], "child.bin");
    assert_eq!(qp["entries"][0]["relPath"], "sub/child.bin");
    assert_eq!(qp["entries"][0]["sizeBytes"], 10);

    eng.shutdown(Duration::from_secs(2)).await;
}

fn browser_fixture() -> serde_json::Value {
    serde_json::json!({"status":"captcha_required","challengeType":"browser_handoff","captchaId":"gate","challengeUrl":"https://example.org/challenge","acceptedHandoffModes":["direct_url","cookies","credit_key"],"hint":"verify"})
}
async fn await_fixture_state(engine: &EngineCore, id: &str, state: TaskState) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let view = engine.get_task(id).unwrap();
            if view.status == state {
                return;
            }
            assert_ne!(view.status, TaskState::Failed, "{:?}", view.error_code);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {:?}, actual {:?}",
            state,
            engine.get_task(id).unwrap()
        )
    });
}

#[tokio::test]
async fn test_f1_3_browser_handoff_dual_mode_multifile_ssrf_crlf_ttl_and_compat() {
    use serde_json::json;
    let dir = TempDir::new().unwrap();
    let (engine, stub) = make_engine(&dir).await;
    let login = engine
        .accounts
        .login_token("baidu", "browser", Some("main"), None)
        .await
        .unwrap_err();
    assert_eq!(login.code, ErrorCode::CaptchaRequired);
    assert!(engine.accounts.list(None).unwrap().is_empty());
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::header("cookie", "verified=secret"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/private-url", server.uri());
    let url = "https://mega.nz/browser";
    assert_eq!(
        engine.share_open(url, None, None).await.unwrap_err().code,
        ErrorCode::CaptchaRequired
    );
    let task = engine
        .create_task(CreateTaskRequest {
            url: Some(url.into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let id = &task.task_id;
    await_fixture_state(&engine, id, TaskState::AwaitingCaptcha).await;
    let challenge = engine.captcha_list().pop().unwrap();
    let expiry = chrono::DateTime::parse_from_rfc3339(&challenge.expires_at).unwrap();
    assert!((295..=300).contains(&(expiry.timestamp() - chrono::Utc::now().timestamp())));
    let cid = &challenge.challenge_id;
    for (payload, error) in [
        (
            json!({"directUrl":"http://10.0.0.1/a"}),
            ErrorCode::InvalidUrl,
        ),
        (
            json!({"directUrl":"http://8.8.8.8/file"}),
            ErrorCode::InvalidUrl,
        ),
        (json!({"cookies":"a=b\r\nx:y"}), ErrorCode::InvalidArgument),
    ] {
        let result = engine
            .captcha_submit_payload(cid, serde_json::from_value(payload).unwrap())
            .await;
        assert_eq!(result.unwrap_err().code, error);
    }
    let retry = engine
        .captcha_submit_payload(
            cid,
            serde_json::from_value(json!({"cookies":"invalid"})).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry.status, "retry");
    let cid = retry.challenge.unwrap().challenge_id;
    engine
        .captcha_submit_payload(
            &cid,
            serde_json::from_value(json!({"cookies":"verified=secret"})).unwrap(),
        )
        .await
        .unwrap();
    await_fixture_state(&engine, id, TaskState::AwaitingCaptcha).await;
    let cid = engine.captcha_list().pop().unwrap().challenge_id;
    engine
        .captcha_submit_payload(
            &cid,
            serde_json::from_value(json!({"creditKey":"test-credit"})).unwrap(),
        )
        .await
        .unwrap();
    await_fixture_state(&engine, id, TaskState::Completed).await;
    let row = engine.db.get_task(id).unwrap().unwrap();
    for secret in ["verified=secret", "test-credit", "private-url"] {
        assert!(!row.meta_json.contains(secret));
    }
    assert_eq!(engine.db.list_task_files(id).unwrap().len(), 2);
    let selected = engine
        .create_task(CreateTaskRequest {
            url: Some(url.into()),
            entry_ids: Some(vec!["second".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    await_fixture_state(&engine, &selected.task_id, TaskState::AwaitingCaptcha).await;
    engine
        .captcha_submit_payload(
            &engine.captcha_list()[0].challenge_id,
            serde_json::from_value(json!({"cookies":"verified=secret","creditKey":"test-credit"}))
                .unwrap(),
        )
        .await
        .unwrap();
    await_fixture_state(&engine, &selected.task_id, TaskState::Completed).await;
    let files = engine.db.list_task_files(&selected.task_id).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].entry_id, "second");
    engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_f1_4_recommended_conns_redirect_allowlist_and_auto_expand_overflow_13() {
    let dir = TempDir::new().unwrap();
    let (engine, stub) = make_engine(&dir).await;
    let extra = engine
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/limit/pages".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    await_fixture_state(&engine, &extra.task_id, TaskState::Failed).await;
    assert_eq!(
        engine
            .get_task(&extra.task_id)
            .unwrap()
            .error_code
            .as_deref(),
        Some("INVALID_ARGUMENT")
    );
    for bad in ["*.example.org", "host:80", "127.0.0.1", "example.org/path"] {
        assert_eq!(
            loomi_dl_core::ssrf::validate_domain_entry(bad, false)
                .unwrap_err()
                .code,
            ErrorCode::PluginManifestInvalid
        );
    }
    let task = engine
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/overflow".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    await_fixture_state(&engine, &task.task_id, TaskState::Failed).await;
    let view = engine.get_task(&task.task_id).unwrap();
    assert_eq!(view.error_code.as_deref(), Some("INVALID_ARGUMENT"));
    assert!(view.error_message.unwrap().contains("share.list_dir"));
    stub.plugins
        .write()
        .unwrap()
        .get_mut("mega")
        .unwrap()
        .auth_methods
        .push(AuthMethod::Token);
    for n in [3, 4, 8, 0] {
        let peak = Arc::new(AtomicUsize::new(0));
        let (addr, server) = spawn_peak_range_server(
            Arc::new(vec![0x42; 640 * 1024]),
            Default::default(),
            peak.clone(),
        )
        .await;
        *stub.direct_url.write().unwrap() = format!("http://{addr}/file.bin");
        let id = if n == 0 {
            "peakbad".to_string()
        } else {
            format!("peak{n}")
        };
        let task = engine
            .create_task(CreateTaskRequest {
                url: Some(format!("https://mega.nz/limit/{id}")),
                max_connections: Some(if n == 8 { 8 } else { 4 }),
                ..Default::default()
            })
            .await
            .unwrap();
        await_fixture_state(
            &engine,
            &task.task_id,
            if n == 0 {
                TaskState::Failed
            } else {
                TaskState::Completed
            },
        )
        .await;
        server.abort();
        if n == 0 {
            assert_eq!(
                engine
                    .get_task(&task.task_id)
                    .unwrap()
                    .error_code
                    .as_deref(),
                Some("PLUGIN_MANIFEST_INVALID")
            );
        }
        assert_eq!(peak.load(Ordering::Acquire), n);
    }
    engine.shutdown(Duration::from_secs(1)).await;
}

async fn spawn_peak_range_server(
    payload: Arc<Vec<u8>>,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let payload = payload.clone();
            let active = active.clone();
            let peak = peak.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let range_hdr = req_text.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("range") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                });
                if let Some(rh) = range_hdr
                    && let Some(spec) = rh.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                    && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                {
                    let total = payload.len();
                    let clamped = end.min(total - 1);
                    if rh != "bytes=0-0" {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                    let body = &payload[start..=clamped];
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"cap-v1\"\r\nContent-Range: bytes {start}-{clamped}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn test_nondefault_share_account_retained_and_challenge_reconciliation_preserves_profile() {
    use serde_json::json;
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let (a, _) = eng
        .accounts
        .login_token("thirdp", "one", Some("first"), None)
        .await
        .unwrap();
    let (b, _) = eng
        .accounts
        .login_token("thirdp", "two", Some("second"), None)
        .await
        .unwrap();
    assert!(!b.is_default);
    let check = eng.accounts.check_account(&b.account_id).await.unwrap_err();
    assert_eq!(check.code, ErrorCode::CaptchaRequired);
    assert_eq!(
        check.details["challengeUrl"],
        "https://example.org/challenge"
    );
    eng.accounts
        .ensure_fresh_token("thirdp", &b.account_id, true)
        .await
        .unwrap();
    let profile = eng.accounts.get(&b.account_id).unwrap().profile.unwrap();
    assert!(profile.is_vip);
    assert_eq!(profile.space_free_bytes, Some(1000000));
    let open = eng
        .share_open(
            "https://thirdp.example/verify-stage",
            Some("first-password"),
            Some(&b.account_id),
        )
        .await
        .unwrap();
    let req = CreateTaskRequest {
        share_session_id: Some(open.session_id.clone()),
        allow_staging: true,
        ..Default::default()
    };
    assert_eq!(
        eng.create_task(CreateTaskRequest {
            account_id: Some(a.account_id),
            ..req.clone()
        })
        .await
        .unwrap_err()
        .code,
        ErrorCode::InvalidArgument
    );
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/done"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/done", server.uri());
    let id = eng.create_task(req).await.unwrap().task_id;
    for credit in ["retry", "passed"] {
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        let view = eng.get_task(&id).unwrap();
        assert!(view.staging_reconcile_required);
        assert_eq!(view.account_id.as_deref(), Some(b.account_id.as_str()));
        assert!(eng.db.list_active_staging_by_task(&id).unwrap().is_empty());
        let challenge = eng.captcha_list().pop().unwrap();
        let reply = eng
            .captcha_submit_payload(
                &challenge.challenge_id,
                serde_json::from_value(json!({"creditKey":credit})).unwrap(),
            )
            .await
            .unwrap();
        if credit == "passed" {
            assert_eq!(reply.status, "accepted");
        } else {
            assert_eq!(reply.status, "retry");
            assert_ne!(
                reply.challenge.unwrap().challenge_id,
                challenge.challenge_id
            );
        }
    }
    await_fixture_state(&eng, &id, TaskState::Completed).await;
    assert_eq!(stub.execute_staging_calls.load(Ordering::SeqCst), 1);
    eng.plugin_uninstall("thirdp").await.unwrap();
    assert!(eng.shares.get(&open.session_id).await.is_err());
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_direct_url_pause_resume_and_encrypted_http_restart() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::query_param("sig", "opaque-handoff"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_string("done")
                .set_delay(Duration::from_millis(150)),
        )
        .mount(&server)
        .await;
    let signed = format!("{}/file.bin?sig=opaque-handoff", server.uri());
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/browser".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    eng.captcha_submit_payload(
        &eng.captcha_list()[0].challenge_id,
        serde_json::from_value(serde_json::json!({"directUrl":signed})).unwrap(),
    )
    .await
    .unwrap();
    await_fixture_state(&eng, &id, TaskState::Running).await;
    eng.pause_one(&id).await.unwrap();
    assert!(eng.db.list_task_files(&id).unwrap().is_empty());
    eng.resume_one(&id, true, None, None).await.unwrap();
    await_fixture_state(&eng, &id, TaskState::Completed).await;
    assert!(stub.resolved_entry_ids.lock().unwrap().is_empty());
    let regular = eng
        .create_task(CreateTaskRequest {
            url: Some(signed),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &regular, TaskState::Running).await;
    eng.pause_one(&regular).await.unwrap();
    let row = eng.db.get_task(&regular).unwrap().unwrap();
    assert!(row.source_url.is_none() && row.request_headers_enc.is_some());
    assert!(
        !serde_json::to_string(&eng.get_task(&regular).unwrap())
            .unwrap()
            .contains("opaque-handoff")
    );
    eng.shutdown(Duration::from_secs(1)).await;
    drop(eng);
    let (restart, _) = make_engine(&dir).await;
    restart
        .resume_one(&regular, true, None, None)
        .await
        .unwrap();
    await_fixture_state(&restart, &regular, TaskState::Completed).await;
    restart.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round5_reopen_handoff_rejects_ambiguous_target_and_survives_pause() {
    use serde_json::json;
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/verified"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_string("done")
                .set_delay(Duration::from_millis(100)),
        )
        .mount(&server)
        .await;
    let signed = format!("{}/verified?key=reopen-secret", server.uri());
    *stub.direct_url.write().unwrap() = format!("{}/verified", server.uri());
    for multi in [true, false] {
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://mega.nz/browser".into()),
                entry_ids: (!multi).then(|| vec!["second".into()]),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        eng.captcha_submit_payload(
            &eng.captcha_list()[0].challenge_id,
            serde_json::from_value(json!({"cookies":"verified=secret"})).unwrap(),
        )
        .await
        .unwrap();
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        eng.captcha_cancel(&eng.captcha_list()[0].challenge_id)
            .unwrap();
        eng.resume_one(&id, false, None, Some("new")).await.unwrap();
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        let challenge = &eng.captcha_list()[0].challenge_id;
        let submit = eng
            .captcha_submit_payload(
                challenge,
                serde_json::from_value(json!({"directUrl":signed})).unwrap(),
            )
            .await;
        if multi {
            assert_eq!(submit.unwrap_err().code, ErrorCode::InvalidArgument);
            eng.captcha_submit_payload(
                challenge,
                serde_json::from_value(
                    json!({"cookies":"verified=secret","creditKey":"test-credit"}),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        } else {
            assert_eq!(submit.unwrap().status, "accepted");
            await_fixture_state(&eng, &id, TaskState::Running).await;
            eng.pause_one(&id).await.unwrap();
            eng.resume_one(&id, true, None, None).await.unwrap();
        }
        await_fixture_state(&eng, &id, TaskState::Completed).await;
        let view = eng.get_task(&id).unwrap();
        assert_eq!(view.outputs.len(), if multi { 2 } else { 1 });
        assert!(
            !eng.db
                .get_task(&id)
                .unwrap()
                .unwrap()
                .meta_json
                .contains("reopen-secret")
        );
        if !multi {
            assert_eq!(view.outputs[0].entry_id, "second");
        }
    }
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_browser_handoff_late_retry_after_cancellation_is_discarded() {
    let dir = TempDir::new().unwrap();
    let (engine, stub) = make_engine(&dir).await;
    let id = engine
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/browser".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&engine, &id, TaskState::AwaitingCaptcha).await;
    let challenge = engine.captcha_list().pop().unwrap();
    let verifier = engine.clone();
    let verification = tokio::spawn(async move {
        verifier
            .captcha_submit_payload(
                &challenge.challenge_id,
                serde_json::from_value(serde_json::json!({"cookies":"wait=cancel"})).unwrap(),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), stub.verification_started.notified())
        .await
        .unwrap();
    engine.cancel_one(&id).await.unwrap();
    stub.verification_release.notify_one();
    assert_eq!(
        verification.await.unwrap().unwrap_err().code,
        ErrorCode::StaleGeneration
    );
    assert!(engine.captcha_list().is_empty());
    assert_eq!(engine.get_task(&id).unwrap().status, TaskState::Cancelled);
    engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round2_selection_pages_children_limits_and_missing_ids() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/payload", server.uri());
    for (url, ids, err) in [
        ("selection", vec!["second", "child"], None),
        ("selection", vec!["missing"], Some("RESOURCE_NOT_FOUND")),
        ("limit/pages", vec!["missing"], Some("INVALID_ARGUMENT")),
        ("limit/pages", vec!["pages"], None),
    ] {
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some(format!("https://mega.nz/{url}")),
                entry_ids: Some(ids.into_iter().map(String::from).collect()),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        if url == "selection" {
            await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
            let reply = eng
                .captcha_submit_payload(
                    &eng.captcha_list()[0].challenge_id,
                    serde_json::from_value(serde_json::json!({"cookies":"verified=secret"}))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(reply.status, "accepted");
        }
        await_fixture_state(
            &eng,
            &id,
            if err.is_some() {
                TaskState::Failed
            } else {
                TaskState::Completed
            },
        )
        .await;
        assert_eq!(eng.get_task(&id).unwrap().error_code.as_deref(), err);
    }
    assert_eq!(
        *stub.resolved_entry_ids.lock().unwrap(),
        ["second", "child", "pages"]
    );
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round2_pause_second_file_keeps_first_completed() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_string("body")
                .set_delay(Duration::from_millis(100)),
        )
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/payload", server.uri());
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/pause".into()),
            entry_ids: Some(vec!["f1".into(), "f2".into()]),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    tokio::time::timeout(Duration::from_secs(3), async {
        while server.received_requests().await.unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    eng.pause_one(&id).await.unwrap();
    assert_eq!(eng.db.list_task_files(&id).unwrap()[0].status, "completed");
    assert_eq!(eng.db.list_task_outputs(&id).unwrap().len(), 1);
    eng.resume_one(&id, true, None, None).await.unwrap();
    await_fixture_state(&eng, &id, TaskState::Completed).await;
    assert_eq!(eng.db.list_task_outputs(&id).unwrap().len(), 2);
    assert_eq!(
        stub.resolved_entry_ids
            .lock()
            .unwrap()
            .iter()
            .filter(|s| *s == "f1")
            .count(),
        1
    );
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round2_manual_source_disposition_precedence() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/named"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header(
                    "content-disposition",
                    "attachment; filename*=UTF-8''server%20file.bin",
                )
                .set_body_string("ok"),
        )
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::path("/unnamed"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    for (path, name, expected) in [
        ("named", None, "server file.bin"),
        ("unnamed", None, "one"),
        ("named", Some("override.bin"), "override.bin"),
    ] {
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://mega.nz/browser".into()),
                entry_ids: Some(vec!["first".into()]),
                filename: name.map(String::from),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        for payload in [
            serde_json::json!({"cookies":"verified=secret"}),
            serde_json::json!({"directUrl":format!("{}/{path}", server.uri())}),
        ] {
            await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
            eng.captcha_submit_payload(
                &eng.captcha_list()[0].challenge_id,
                serde_json::from_value(payload).unwrap(),
            )
            .await
            .unwrap();
        }
        await_fixture_state(&eng, &id, TaskState::Completed).await;
        assert_eq!(eng.get_task(&id).unwrap().outputs[0].rel_path, expected);
    }
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round2_cancel_staging_challenge_retains_manual_notice() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let (a, _) = eng
        .accounts
        .login_token("thirdp", "test", Some("user"), None)
        .await
        .unwrap();
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://thirdp.example/verify-stage".into()),
            allow_staging: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    eng.cancel_one(&id).await.unwrap();
    let notices = eng
        .staging
        .list(None, None, Some(&a.account_id), None, None)
        .unwrap()
        .items;
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].status, StagingNoticeStatus::RetainedManual);
    assert_eq!(notices[0].staging_batch_key, format!("b-{id}"));
    assert_eq!(stub.execute_staging_calls.load(Ordering::SeqCst), 1);
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round2_refresh_challenges_proactive_forced_and_cancelled() {
    use serde_json::json;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    for mode in ["near", "force", "cancel"] {
        let dir = TempDir::new().unwrap();
        let (eng, stub) = make_engine(&dir).await;
        *stub.direct_url.write().unwrap() = format!("{}/done", server.uri());
        let (account, _) = eng
            .accounts
            .login_token("thirdp", mode, Some("test"), None)
            .await
            .unwrap();
        stub.refresh_gate.store(true, Ordering::SeqCst);
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://thirdp.example/file".into()),
                account_id: Some(account.account_id.clone()),
                entry_ids: Some(vec!["f1".into()]),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
        let challenge = eng.captcha_list().pop().unwrap();
        let result = eng
            .captcha_submit_payload(
                &challenge.challenge_id,
                serde_json::from_value(json!({"creditKey":"bad-credit"})).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(result.status, "retry");
        let retry = result.challenge.unwrap();
        assert_ne!(retry.challenge_id, challenge.challenge_id);
        if mode == "cancel" {
            let verifier = eng.clone();
            let submit = tokio::spawn(async move {
                verifier
                    .captcha_submit_payload(
                        &retry.challenge_id,
                        serde_json::from_value(json!({"creditKey":"hold-credit"})).unwrap(),
                    )
                    .await
            });
            tokio::time::timeout(Duration::from_secs(2), stub.verification_started.notified())
                .await
                .unwrap();
            eng.cancel_one(&id).await.unwrap();
            stub.verification_release.notify_one();
            assert_eq!(
                submit.await.unwrap().unwrap_err().code,
                ErrorCode::StaleGeneration
            );
            assert!(eng.captcha_list().is_empty());
        } else {
            let success = eng
                .captcha_submit_payload(
                    &retry.challenge_id,
                    serde_json::from_value(json!({"creditKey":"verified-credit"})).unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(success.status, "accepted");
            await_fixture_state(&eng, &id, TaskState::Completed).await;
            assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 3);
        }
        let db = StateDb::db_path(dir.path());
        for file in [db.with_extension("db-wal"), db] {
            let bytes = std::fs::read(file).unwrap();
            for key in ["bad-credit", "verified-credit", "hold-credit"] {
                assert!(!bytes.windows(key.len()).any(|w| w == key.as_bytes()));
            }
        }
        eng.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn test_round2_cancel_during_second_batch_late_error() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    eng.accounts
        .login_token("thirdp", "test", Some("user"), None)
        .await
        .unwrap();
    stub.delayed_stage_error.store(true, Ordering::SeqCst);
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://thirdp.example/verify-stage".into()),
            allow_staging: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    tokio::time::timeout(Duration::from_secs(2), stub.verification_started.notified())
        .await
        .unwrap();
    let target = id.clone();
    let closer = eng.clone();
    let cancel = tokio::spawn(async move { closer.cancel_one(&target).await.unwrap() });
    await_fixture_state(&eng, &id, TaskState::Cancelled).await;
    stub.verification_release.notify_one();
    cancel.await.unwrap();
    let notices = eng
        .staging
        .list(None, None, None, None, None)
        .unwrap()
        .items;
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].status, StagingNoticeStatus::RetainedManual);
    assert_eq!(notices[0].staging_batch_key, format!("b-{id}"));
    assert_eq!(stub.execute_staging_calls.load(Ordering::SeqCst), 1);
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round6_rejected_resolve_source_restores_original_entry_and_can_cancel() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/expired"))
        .respond_with(|req: &wiremock::Request| {
            if req.headers.contains_key("range") {
                wiremock::ResponseTemplate::new(200).set_body_string("file")
            } else {
                wiremock::ResponseTemplate::new(403)
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/nested-handoff".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    let first = eng.captcha_list()[0].challenge_id.clone();
    eng.captcha_submit_payload(
        &first,
        serde_json::from_value(serde_json::json!({
            "directUrl":format!("{}/expired", server.uri())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    let current = &eng.captcha_list()[0].challenge_id;
    assert_ne!(current, &first);
    let retry = eng.captcha.get(current).unwrap();
    assert_eq!(
        retry.stage,
        loomi_dl_core::captcha::CaptchaStage::ResolveSource
    );
    assert_eq!(retry.entry_id.as_deref(), Some("nested"));
    assert_eq!(retry.file_index, Some(0));
    assert_eq!(
        eng.captcha_cancel(current).unwrap().status,
        TaskState::Paused
    );
    assert!(eng.captcha_list().is_empty());
    eng.cancel_one(&id).await.unwrap();
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round3_manual_link_keeps_selected_directory() {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/signed"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header(
                    "content-disposition",
                    "attachment; filename*=UTF-8''one.bin",
                )
                .set_body_string("selected"),
        )
        .mount(&server)
        .await;
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/nested-handoff".into()),
            entry_ids: Some(vec!["nested".into()]),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    eng.captcha_submit_payload(
        &eng.captcha_list()[0].challenge_id,
        serde_json::from_value(serde_json::json!({"directUrl":format!("{}/signed",server.uri())}))
            .unwrap(),
    )
    .await
    .unwrap();
    await_fixture_state(&eng, &id, TaskState::Completed).await;
    let view = eng.get_task(&id).unwrap();
    let path = dir.path().join("downloads/subdir/one.bin");
    assert_eq!(view.outputs[0].rel_path, "subdir/one.bin");
    assert_eq!(Path::new(&view.outputs[0].abs_path), path);
    assert_eq!(std::fs::read(path).unwrap(), b"selected");
    assert!(!dir.path().join("downloads/one.bin").exists());
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round3_cancel_during_reconciliation_then_cancel_new_batch() {
    for pause_verification in [false, true] {
        let dir = TempDir::new().unwrap();
        let (eng, stub) = make_engine(&dir).await;
        eng.accounts
            .login_token("thirdp", "test", Some("user"), None)
            .await
            .unwrap();
        stub.delay_reconciliation.store(true, Ordering::SeqCst);
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://thirdp.example/verify-stage".into()),
                allow_staging: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        let challenge = eng.captcha_list().pop().unwrap();
        let challenge_id = challenge.challenge_id.clone();
        let verifier = eng.clone();
        let submit = tokio::spawn(async move {
            verifier
                .captcha_submit_payload(
                    &challenge.challenge_id,
                    serde_json::from_value(serde_json::json!({"creditKey":"passed"})).unwrap(),
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), stub.verification_started.notified())
            .await
            .unwrap();
        if pause_verification {
            eng.captcha_cancel(&challenge_id).unwrap();
        } else {
            eng.cancel_one(&id).await.unwrap();
        }
        let notices = || {
            eng.staging
                .list(None, None, None, None, None)
                .unwrap()
                .items
        };
        let pending = notices();
        if pause_verification {
            assert!(pending.is_empty());
        } else {
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].status, StagingNoticeStatus::RetainedManual);
        }
        stub.verification_release.notify_one();
        assert_eq!(
            submit.await.unwrap().unwrap_err().code,
            ErrorCode::StaleGeneration
        );
        let first = notices();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].status, StagingNoticeStatus::Trashed);
        if !pause_verification {
            assert_eq!(first[0].notice_id, pending[0].notice_id);
        }
        assert_eq!(first[0].staging_ref, "dir");
        let previous = &first[0];
        let duplicate = eng
            .staging
            .settle_ephemeral_staging(
                &id,
                &previous.provider_id,
                &previous.account_id,
                &previous.staging_ref,
                &previous.staging_batch_key,
                &previous.cloud_dir_name,
                previous.file_count,
                previous.total_bytes,
                previous.cleanup_mode,
                false,
            )
            .await
            .unwrap();
        assert_eq!(duplicate.notice_id, previous.notice_id);
        stub.delay_reconciliation.store(false, Ordering::SeqCst);
        eng.resume_one(&id, true, None, None).await.unwrap();
        if !pause_verification {
            await_fixture_state(&eng, &id, TaskState::AwaitingStagingConfirm).await;
            eng.confirm_staging(&id, true, false).await.unwrap();
        }
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        eng.cancel_one(&id).await.unwrap();
        let both = notices();
        assert_eq!(both.len(), 2);
        assert_ne!(both[0].staging_batch_key, both[1].staging_batch_key);
        assert!(
            both.iter().any(
                |n| n.status == StagingNoticeStatus::RetainedManual && n.staging_ref.is_empty()
            )
        );
        assert!(
            both.iter()
                .any(|n| n.status == StagingNoticeStatus::Trashed)
        );
        assert_eq!(stub.cleanup_calls.load(Ordering::SeqCst), 1);
        assert_eq!(stub.execute_staging_calls.load(Ordering::SeqCst), 2);
        eng.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn test_round4_late_refresh_failure_does_not_expire_a_new_login() {
    use loomi_dl_core::models::{AccountStatus, AuthHookCommit};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/file.bin"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    for same_credentials in [false, true] {
        let dir = TempDir::new().unwrap();
        let (eng, stub) = make_engine(&dir).await;
        *stub.direct_url.write().unwrap() = format!("{}/file.bin", server.uri());
        let (user, _) = eng
            .accounts
            .login_token("thirdp", "old", Some("user"), None)
            .await
            .unwrap();
        let id = user.account_id;
        stub.delay_refresh.store(true, Ordering::SeqCst);
        stub.refresh_expired.store(true, Ordering::SeqCst);
        let accounts = eng.accounts.clone();
        let target = id.clone();
        let refresh =
            tokio::spawn(async move { accounts.ensure_fresh_token("thirdp", &target, true).await });
        tokio::time::timeout(Duration::from_secs(2), stub.verification_started.notified())
            .await
            .unwrap();
        if same_credentials {
            let credentials = eng.vault.get_credentials("thirdp", &id).unwrap().unwrap();
            eng.accounts
                .commit_auth_result(
                    "thirdp",
                    None,
                    Some(&id),
                    AuthHookCommit {
                        credentials,
                        profile: None,
                    },
                )
                .unwrap();
        } else {
            eng.accounts
                .login_token("thirdp", "new", None, Some(&id))
                .await
                .unwrap();
        }
        let expected = eng.vault.get_credentials("thirdp", &id).unwrap();
        let (fresh, _) = tokio::join!(
            biased;
            eng.accounts.ensure_fresh_token("thirdp", &id, false),
            async { stub.verification_release.notify_one() }
        );
        let late = refresh.await.unwrap().unwrap_err();
        assert_eq!(eng.accounts.get(&id).unwrap().status, AccountStatus::Active);
        assert_eq!(late.code, ErrorCode::StaleGeneration);
        fresh.unwrap();
        assert_eq!(eng.vault.get_credentials("thirdp", &id).unwrap(), expected);
        let task = eng
            .create_task(CreateTaskRequest {
                url: Some("https://thirdp.example/file".into()),
                account_id: Some(id.clone()),
                entry_ids: Some(vec!["f1".into()]),
                ..Default::default()
            })
            .await
            .unwrap();
        await_fixture_state(&eng, &task.task_id, TaskState::Completed).await;
        stub.delay_refresh.store(false, Ordering::SeqCst);
        let err = eng
            .accounts
            .ensure_fresh_token("thirdp", &id, true)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthExpired);
        assert_eq!(
            eng.accounts.get(&id).unwrap().status,
            AccountStatus::Expired
        );
        eng.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn test_round3_refresh_cannot_restore_or_overwrite_credentials() {
    for remove in [true, false] {
        let dir = TempDir::new().unwrap();
        let (eng, stub) = make_engine(&dir).await;
        let (account, _) = eng
            .accounts
            .login_token("thirdp", "old", Some("user"), None)
            .await
            .unwrap();
        let id = account.account_id;
        stub.delay_refresh.store(true, Ordering::SeqCst);
        let accounts = eng.accounts.clone();
        let target = id.clone();
        let refresh =
            tokio::spawn(async move { accounts.ensure_fresh_token("thirdp", &target, true).await });
        tokio::time::timeout(Duration::from_secs(2), stub.verification_started.notified())
            .await
            .unwrap();
        if remove {
            eng.remove_account(&id).await.unwrap();
        } else {
            eng.accounts
                .login_token("thirdp", "new", None, Some(&id))
                .await
                .unwrap();
        }
        let expected = eng.vault.get_credentials("thirdp", &id).unwrap();
        assert_eq!(
            expected.as_ref().and_then(|c| c.access_token.as_deref()),
            (!remove).then_some("tok-new")
        );
        stub.verification_release.notify_one();
        let result = refresh.await.unwrap();
        assert_eq!(eng.vault.get_credentials("thirdp", &id).unwrap(), expected);
        assert!(result.is_err());
        assert_eq!(eng.accounts.get(&id).is_err(), remove);
        eng.shutdown(Duration::from_secs(1)).await;
        drop(eng);
        let (restart, _) = make_engine(&dir).await;
        assert_eq!(restart.accounts.get(&id).is_err(), remove);
        assert_eq!(
            restart.vault.get_credentials("thirdp", &id).unwrap(),
            expected
        );
        restart.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn test_round7_only_pending_entries_are_planned_confirmed_and_staged_after_captcha() {
    verify_pending_staging(false).await;
}

#[tokio::test]
async fn test_round8_concurrent_submits_only_verify_and_stage_pending_entries_once() {
    verify_pending_staging(true).await;
}

async fn verify_pending_staging(concurrent: bool) {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("hello"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/file", server.uri());
    let (account, _) = eng
        .accounts
        .login_token("thirdp", "test", Some("user"), None)
        .await
        .unwrap();
    let id = "pending";
    insert_raw_task(
        &eng,
        id,
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("thirdp"),
        Some(&account.account_id),
        dir.path(),
    );
    let mut row = eng.db.get_task(id).unwrap().unwrap();
    row.meta_json =
        serde_json::json!({"shareId":"pending","entryTokens":{"b":"token-b"}}).to_string();
    eng.db.update_task(&row).unwrap();
    let files =
        [("a", 0, 100, "completed"), ("b", 1, 5, "pending")].map(|(id, index, size, status)| {
            loomi_dl_core::models::TaskFileEntry {
                entry_id: id.into(),
                file_index: index,
                rel_path: format!("{id}.bin"),
                size_bytes: Some(size),
                downloaded_bytes: if index == 0 { size } else { 0 },
                status: status.into(),
                error_code: None,
                error_message: None,
            }
        });
    eng.db.replace_task_files(id, &files).unwrap();
    eng.resume_one(id, false, None, None).await.unwrap();
    await_fixture_state(&eng, id, TaskState::AwaitingStagingConfirm).await;
    let prompt = eng.get_task(id).unwrap().staging_prompt.unwrap();
    assert_eq!((prompt.file_count, prompt.total_bytes), (1, 5));
    eng.confirm_staging(id, true, false).await.unwrap();
    await_fixture_state(&eng, id, TaskState::AwaitingCaptcha).await;
    assert_eq!(stub.execute_staging_calls.load(Ordering::SeqCst), 1);
    stub.delay_reconciliation
        .store(concurrent, Ordering::SeqCst);
    let challenge = eng.captcha_list()[0].challenge_id.clone();
    let submit = || {
        eng.captcha_submit_payload(
            &challenge,
            serde_json::from_value(serde_json::json!({"creditKey":"passed"})).unwrap(),
        )
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        let (first, ()) = tokio::join!(submit(), async {
            if !concurrent {
                return;
            }
            stub.verification_started.notified().await;
            let duplicate = submit().await.unwrap_err();
            assert_eq!(duplicate.code, ErrorCode::StaleGeneration);
            assert!(eng.captcha.get(&challenge).is_ok());
            stub.verification_release.notify_one();
        });
        assert_eq!(first.unwrap().status, "accepted");
    })
    .await
    .unwrap();
    await_fixture_state(&eng, id, TaskState::Completed).await;
    assert_eq!(stub.verification_calls.load(Ordering::SeqCst), 1);
    assert!(eng.captcha.get(&challenge).is_err());
    assert_eq!(stub.execute_staging_calls.load(Ordering::SeqCst), 2);
    assert_eq!(eng.db.list_task_files(id).unwrap()[1].file_index, 1);
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round7_manual_restart_authorization_headers_and_private_path() {
    use serde_json::json;
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/manual-only".into()),
            headers: BTreeMap::from([
                ("User-Agent".into(), "Base".into()),
                ("Accept-Language".into(), "en".into()),
                ("Authorization".into(), "never".into()),
            ]),
            cookies: Some("initial=never".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    eng.captcha_cancel(&eng.captcha_list()[0].challenge_id)
        .unwrap();
    let save = PathBuf::from(eng.get_settings().download_dir);
    let part = loomi_dl_core::http_engine::HttpDownloader::part_file_path(&save, &id, "0");
    std::fs::write(&part, b"previous partial").unwrap();
    eng.resume_one(&id, true, None, None).await.unwrap();
    for status in [401, 403, 410, 200] {
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        let challenge = eng.captcha_list()[0].challenge_id.clone();
        let route = format!("/private-{status}.zip");
        wiremock::Mock::given(wiremock::matchers::path(&route))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_string("done"))
            .mount(&server)
            .await;
        let mut payload = json!({"directUrl": format!("{}{route}",server.uri())});
        if status == 401 {
            payload["cookies"] = json!("once=value");
            payload["userAgent"] = json!("Submitted");
            payload["extraHeaders"] = json!({"X-Once":"yes","user-agent":"shadow"});
        }
        eng.captcha_submit_payload(&challenge, serde_json::from_value(payload).unwrap())
            .await
            .unwrap();
        assert!(eng.captcha.get(&challenge).is_err());
    }
    await_fixture_state(&eng, &id, TaskState::Completed).await;
    for request in server.received_requests().await.unwrap() {
        let headers = &request.headers;
        assert!(!headers.contains_key("authorization"));
        assert_eq!(headers["accept-language"], "en");
        if request.url.path() == "/private-401.zip" {
            assert_eq!(headers["user-agent"], "Submitted");
            assert_eq!(headers["cookie"], "once=value");
            assert_eq!(headers["x-once"], "yes");
        } else {
            assert_eq!(headers["user-agent"], "Base");
            assert!(!headers.contains_key("cookie") && !headers.contains_key("x-once"));
        }
    }
    assert_eq!(std::fs::read(save.join("download.bin")).unwrap(), b"done");
    assert!(
        !serde_json::to_string(&eng.get_task(&id).unwrap())
            .unwrap()
            .contains("private-")
    );
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round7_handoff_validation_failed_commit_and_auth_expiry() {
    use serde_json::json;
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let invalid = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/credit-only".into()),
            redirect_header_allowlist: vec!["*.example.com".into()],
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(invalid.code, ErrorCode::InvalidArgument);
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/credit-only".into()),
            headers: BTreeMap::from([
                ("User-Agent".into(), "Base".into()),
                ("X-Mode".into(), "old".into()),
            ]),
            cookies: Some("original=1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
    let challenge = eng.captcha_list()[0].challenge_id.clone();
    let bad = eng
        .captcha_submit_payload(
            &challenge,
            serde_json::from_value(json!({"creditKey":"check","extraHeaders":{"cOoKIE":"bad=1"}}))
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidArgument);
    let result=eng.captcha_submit_payload(&challenge,serde_json::from_value(json!({"creditKey":"check","cookies":"  ","userAgent":"  ","extraHeaders":{"x-mode":"fresh"}})).unwrap()).await.unwrap();
    let next = result.challenge.unwrap().challenge_id;
    let conn = rusqlite::Connection::open(eng.db.path()).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_commit BEFORE UPDATE ON tasks BEGIN SELECT RAISE(FAIL,'fixture'); END;").unwrap();
    let submit = || {
        eng.captcha_submit_payload(
            &next,
            serde_json::from_value(json!({"creditKey":"expired"})).unwrap(),
        )
    };
    assert!(submit().await.is_err());
    assert!(eng.captcha.get(&next).is_ok());
    assert_eq!(
        eng.get_task(&id).unwrap().status,
        TaskState::AwaitingCaptcha
    );
    conn.execute_batch("DROP TRIGGER fail_commit").unwrap();
    assert_eq!(submit().await.unwrap_err().code, ErrorCode::AuthExpired);
    assert_eq!(eng.get_task(&id).unwrap().status, TaskState::AwaitingLogin);
    assert!(eng.captcha_list().is_empty());
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round8_private_plugin_sources_stay_encrypted_across_restart_and_reopen() {
    verify_private_share_metadata(&PRIVATE_SHARES).await;
}

#[tokio::test]
async fn test_round9_public_url_private_metadata_direct_and_session() {
    verify_private_share_metadata(&[PUBLIC_SHARE]).await;
}

async fn verify_private_share_metadata(urls: &[&str]) {
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    let mut events = eng.events.subscribe();
    let db = eng.db.path().to_path_buf();
    let assert_private = |bytes: &[u8]| {
        for marker in [
            "private-user",
            "private-password",
            "private-code",
            "private-query",
            "private-fragment",
            "private-cookie",
            "private-token",
            "private-direct",
            "renewed",
        ] {
            assert!(
                !bytes.windows(marker.len()).any(|b| b == marker.as_bytes()),
                "{marker}"
            );
        }
    };
    let mut ids = Vec::new();
    for (url, session) in urls.iter().flat_map(|&u| [(u, false), (u, true)]) {
        let code = (url == PUBLIC_SHARE).then_some("private-code");
        let mut req = CreateTaskRequest::default();
        if session {
            let opened = eng.share_open(url, code, None).await.unwrap();
            assert_private(&serde_json::to_vec(&opened).unwrap());
            req.share_session_id = Some(opened.session_id);
        } else {
            req.url = Some(url.into());
            req.access_code = code.map(str::to_owned);
        }
        let id = eng.create_task(req).await.unwrap().task_id;
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        let row = eng.db.get_task(&id).unwrap().unwrap();
        assert_private(&serde_json::to_vec(&eng.get_task(&id).unwrap()).unwrap());
        let public_url = (url == PUBLIC_SHARE).then_some(url);
        assert_eq!(row.source_url.as_deref(), public_url);
        assert_eq!(eng.get_task(&id).unwrap().source_url.as_deref(), public_url);
        assert_private(row.meta_json.as_bytes());
        assert!(row.request_headers_enc.is_some());
        let mut legacy = row.clone();
        legacy.source_url = Some(url.into());
        assert_private(&serde_json::to_vec(&eng.build_task_view(&legacy).unwrap()).unwrap());
        eng.captcha_cancel(&eng.captcha_list()[0].challenge_id)
            .unwrap();
        ids.push(id);
    }
    assert_private(&serde_json::to_vec(&eng.list_tasks(None, None, None, None).unwrap()).unwrap());
    while !events.is_empty() {
        assert_private(&serde_json::to_vec(&events.try_recv().unwrap()).unwrap());
    }
    let wal = db.with_file_name("state.db-wal");
    let check_disk = || {
        let data = std::fs::read(&wal).unwrap();
        assert!(!data.is_empty());
        assert_private(&data);
        assert_private(&std::fs::read(&db).unwrap());
    };
    check_disk();
    eng.shutdown(Duration::from_secs(1)).await;
    drop(eng);
    assert_private(&std::fs::read(&db).unwrap());
    let (restart, stub) = make_engine(&dir).await;
    let mut events = restart.events.subscribe();
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/download", server.uri());
    for id in ids {
        restart.resume_one(&id, false, None, None).await.unwrap();
        await_fixture_state(&restart, &id, TaskState::AwaitingCaptcha).await;
        restart
            .captcha_cancel(&restart.captcha_list()[0].challenge_id)
            .unwrap();
        restart
            .resume_one(&id, false, None, Some("renewed"))
            .await
            .unwrap();
        await_fixture_state(&restart, &id, TaskState::AwaitingCaptcha).await;
        restart
            .captcha_submit_payload(
                &restart.captcha_list()[0].challenge_id,
                serde_json::from_value(serde_json::json!({"cookies":"verified=yes"})).unwrap(),
            )
            .await
            .unwrap();
        await_fixture_state(&restart, &id, TaskState::Completed).await;
        let view = restart.get_task(&id).unwrap();
        assert_eq!(view.outputs.len(), 1);
        assert_private(&serde_json::to_vec(&view).unwrap());
    }
    while !events.is_empty() {
        assert_private(&serde_json::to_vec(&events.try_recv().unwrap()).unwrap());
    }
    check_disk();
    restart.shutdown(Duration::from_secs(1)).await;
    drop(restart);
    assert_private(&std::fs::read(db).unwrap());
}

#[tokio::test]
async fn test_round9_hash_first_reported_during_initial_or_repeat_challenge() {
    use serde_json::json;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("WRNG"))
        .mount(&server)
        .await;
    let dir = TempDir::new().unwrap();
    let (eng, _) = make_engine(&dir).await;
    for stage in ["initial", "retry"] {
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://mega.nz/hash".into()),
                access_code: Some(stage.into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        if stage == "retry" {
            let reply = eng
                .captcha_submit_payload(
                    &eng.captcha_list()[0].challenge_id,
                    serde_json::from_value(json!({"cookies":"verify=yes"})).unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(reply.status, "retry");
        }
        let row = eng.db.get_task(&id).unwrap().unwrap();
        let meta: serde_json::Value = serde_json::from_str(&row.meta_json).unwrap();
        assert_eq!(meta["entrySha256"]["hashed"], "a".repeat(64));
        eng.captcha_submit_payload(
            &eng.captcha_list()[0].challenge_id,
            serde_json::from_value(json!({"directUrl":server.uri()})).unwrap(),
        )
        .await
        .unwrap();
        await_fixture_state(&eng, &id, TaskState::Failed).await;
        assert_eq!(
            eng.get_task(&id).unwrap().error_code.as_deref(),
            Some("INTEGRITY_CHECK_FAILED")
        );
    }
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round9_probe_and_single_stream_refresh_verify_late_hash_and_user_override() {
    use loomi_dl_core::models::{ChecksumAlgorithm, ExpectedChecksum};
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{header, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = MockServer::start().await;
    let good = hex::encode(Sha256::digest(b"GOOD"));
    let wrong = hex::encode(Sha256::digest(b"WRNG"));
    // The probe succeeds only on /single, so this route refreshes during the body GET.
    Mock::given(path("/single"))
        .and(header("range", "bytes=0-0"))
        .respond_with(ResponseTemplate::new(200).set_body_string("GOOD"))
        .mount(&server)
        .await;
    for (route, content) in [("probe", "GOOD"), ("single", "WRNG")] {
        Mock::given(path(format!("/{route}")))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "replacement":{"url":format!("{}/{content}",server.uri()),"hashSha256":good.to_uppercase()}
            })))
            .mount(&server)
            .await;
        Mock::given(path(format!("/{content}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(content))
            .mount(&server)
            .await;
    }
    for (route, explicit, expected) in [
        ("probe", false, TaskState::Completed),
        ("single", false, TaskState::Failed),
        ("single", true, TaskState::Completed),
    ] {
        *stub.direct_url.write().unwrap() = format!("{}/{route}", server.uri());
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://mega.nz/auto-hash".into()),
                expected_checksum: explicit.then(|| ExpectedChecksum {
                    algorithm: ChecksumAlgorithm::Sha256,
                    hex: wrong.clone(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        await_fixture_state(&eng, &id, expected).await;
        let view = eng.get_task(&id).unwrap();
        if expected == TaskState::Failed {
            assert_eq!(view.error_code.as_deref(), Some("INTEGRITY_CHECK_FAILED"));
            assert!(view.outputs.is_empty());
        } else {
            assert_eq!(
                view.outputs[0].checksum_hex.as_ref(),
                Some(if explicit { &wrong } else { &good })
            );
        }
    }
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round9_range_refresh_checks_the_assembled_file() {
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{header, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    const CHUNK: usize = HASH_TEST_CHUNK;
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = MockServer::start().await;
    let partial = |range: &str, body| {
        ResponseTemplate::new(206)
            .insert_header("etag", "\"v1\"")
            .insert_header("content-range", format!("bytes {range}/{}", 2 * CHUNK))
            .set_body_bytes(body)
    };
    Mock::given(path("/expired"))
        .and(header("range", "bytes=0-0"))
        .respond_with(partial("0-0", vec![0]))
        .mount(&server)
        .await;
    Mock::given(path("/expired"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "replacement":{"url":format!("{}/fresh",server.uri()),"hashSha256":hex::encode(Sha256::digest(vec![0; CHUNK * 2]))}
        })))
        .mount(&server).await;
    for index in 0..2 {
        let range = format!("{}-{}", index * CHUNK, (index + 1) * CHUNK - 1);
        Mock::given(path("/fresh"))
            .and(header("range", format!("bytes={range}")))
            .respond_with(partial(&range, vec![index as u8; CHUNK]))
            .expect(1)
            .mount(&server)
            .await;
    }
    *stub.direct_url.write().unwrap() = format!("{}/expired", server.uri());
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/auto-hash".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &id, TaskState::Failed).await;
    let view = eng.get_task(&id).unwrap();
    assert_eq!(view.error_code.as_deref(), Some("INTEGRITY_CHECK_FAILED"));
    assert!(view.outputs.is_empty());
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round9_refresh_hash_survives_another_403_handoff_failure_and_restart() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = MockServer::start().await;
    let digest = hex::encode(Sha256::digest(b"GOOD"));
    Mock::given(path("/expired"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "replacement":{"url":format!("{}/again",server.uri()),"hashSha256":digest}
        })))
        .mount(&server)
        .await;
    let next_request = Arc::new(tokio::sync::Notify::new());
    let started = next_request.clone();
    Mock::given(path("/again"))
        .respond_with(move |_: &wiremock::Request| {
            started.notify_one();
            let mut challenge = browser_fixture();
            challenge["hashSha256"] = json!("");
            ResponseTemplate::new(403).set_body_json(json!({"replacement":challenge}))
        })
        .mount(&server)
        .await;
    for content in ["WRNG", "GOOD"] {
        Mock::given(path(format!("/{content}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(content))
            .mount(&server)
            .await;
    }
    *stub.direct_url.write().unwrap() = format!("{}/expired", server.uri());
    let mut events = eng.events.subscribe();
    let id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/auto-hash".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    // The digest must be durable before the new source finishes or requests another handoff.
    tokio::time::timeout(Duration::from_secs(5), next_request.notified())
        .await
        .unwrap();
    let row = eng.db.get_task(&id).unwrap().unwrap();
    let meta: serde_json::Value = serde_json::from_str(&row.meta_json).unwrap();
    assert_eq!(meta["entrySha256"]["one"], digest);
    // The second real HTTP retry has a 5 s backoff.
    tokio::time::timeout(Duration::from_secs(10), async {
        while eng.get_task(&id).unwrap().status != TaskState::AwaitingCaptcha {
            events.recv().await.unwrap();
        }
    })
    .await
    .unwrap();
    eng.captcha_submit_payload(
        &eng.captcha_list()[0].challenge_id,
        serde_json::from_value(json!({"directUrl":format!("{}/WRNG",server.uri())})).unwrap(),
    )
    .await
    .unwrap();
    await_fixture_state(&eng, &id, TaskState::Failed).await;
    assert_eq!(
        eng.get_task(&id).unwrap().error_code.as_deref(),
        Some("INTEGRITY_CHECK_FAILED")
    );
    eng.shutdown(Duration::from_secs(1)).await;
    drop(eng);
    let (restart, stub) = make_engine(&dir).await;
    for (body, state) in [("WRNG", TaskState::Failed), ("GOOD", TaskState::Completed)] {
        *stub.direct_url.write().unwrap() = format!("{}/{body}", server.uri());
        restart.resume_one(&id, true, None, None).await.unwrap();
        await_fixture_state(&restart, &id, state).await;
        let view = restart.get_task(&id).unwrap();
        if state == TaskState::Failed {
            assert_eq!(view.error_code.as_deref(), Some("INTEGRITY_CHECK_FAILED"));
            assert!(view.outputs.is_empty());
        } else {
            assert_eq!(view.outputs[0].checksum_hex.as_ref(), Some(&digest));
        }
    }
    restart.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round8_plugin_checksum_is_bound_to_the_entry_across_rejected_sources() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    for (route, status, content) in [
        ("expired", 403, "denied"),
        ("again", 410, "gone"),
        ("correct", 200, "GOOD"),
        ("second", 200, "NEXT"),
        ("wrong", 200, "WRNG"),
    ] {
        wiremock::Mock::given(wiremock::matchers::path(format!("/{route}")))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_string(content))
            .mount(&server)
            .await;
    }
    *stub.direct_url.write().unwrap() = format!("{}/expired", server.uri());
    for (routes, explicit, expected_state) in [
        (&["again", "wrong"][..], false, TaskState::Failed),
        (&["wrong"][..], true, TaskState::Completed),
        (&["correct", "second"][..], false, TaskState::Completed),
    ] {
        let multi = routes.contains(&"second");
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://mega.nz/hash-refresh".into()),
                entry_ids: (!multi).then(|| vec!["one".into()]),
                expected_checksum: explicit.then(|| loomi_dl_core::models::ExpectedChecksum {
                    algorithm: loomi_dl_core::models::ChecksumAlgorithm::Sha256,
                    hex: hex::encode(Sha256::digest(b"WRNG")),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        for route in routes {
            await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
            eng.captcha_submit_payload(
                &eng.captcha_list()[0].challenge_id,
                serde_json::from_value(json!({"directUrl":format!("{}/{route}",server.uri())}))
                    .unwrap(),
            )
            .await
            .unwrap();
        }
        await_fixture_state(&eng, &id, expected_state).await;
        let view = eng.get_task(&id).unwrap();
        if expected_state == TaskState::Failed {
            assert_eq!(view.error_code.as_deref(), Some("INTEGRITY_CHECK_FAILED"));
            assert!(view.outputs.is_empty());
        } else {
            assert_eq!(view.outputs.len(), if multi { 2 } else { 1 });
            for output in view.outputs {
                let content = std::fs::read(output.abs_path).unwrap();
                assert_eq!(
                    output.checksum_hex,
                    Some(hex::encode(Sha256::digest(content)))
                );
            }
        }
    }
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_round7_plugin_sha256_survives_verification_and_yields_to_user_checksum() {
    use sha2::{Digest, Sha256};
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("payload"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/secret-name", server.uri());
    for explicit in [false, true] {
        let id = eng
            .create_task(CreateTaskRequest {
                url: Some("https://mega.nz/hash".into()),
                expected_checksum: explicit.then(|| loomi_dl_core::models::ExpectedChecksum {
                    algorithm: loomi_dl_core::models::ChecksumAlgorithm::Sha256,
                    hex: hex::encode(Sha256::digest(b"payload")),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .task_id;
        await_fixture_state(&eng, &id, TaskState::AwaitingCaptcha).await;
        eng.captcha_submit_payload(
            &eng.captcha_list()[0].challenge_id,
            serde_json::from_value(serde_json::json!({"cookies":"verify=yes"})).unwrap(),
        )
        .await
        .unwrap();
        if explicit {
            await_fixture_state(&eng, &id, TaskState::Completed).await;
        } else {
            await_fixture_state(&eng, &id, TaskState::Failed).await;
            assert_eq!(
                eng.get_task(&id).unwrap().error_code.as_deref(),
                Some("INTEGRITY_CHECK_FAILED")
            );
            assert!(eng.db.list_task_outputs(&id).unwrap().is_empty());
        }
    }
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_multifile_unknown_size_progress_never_exceeds_total_and_single_keeps_content_length()
{
    struct ProgressPluginStub {
        plugin: PluginView,
        server_uri: String,
    }

    #[async_trait]
    impl PluginRuntimeBridge for ProgressPluginStub {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![self.plugin.clone()])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            Ok((id == self.plugin.id).then(|| self.plugin.clone()))
        }
        async fn install_plugin(&self, _p: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _id: Option<&str>) -> LoomiResult<PluginReloadResult> {
            Ok(PluginReloadResult {
                reloaded: vec![],
                failed: vec![],
            })
        }
        async fn set_enabled(&self, _id: &str, _enabled: bool) -> LoomiResult<PluginView> {
            Ok(self.plugin.clone())
        }
        async fn rollback_plugin(&self, _id: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult> {
            Ok(PluginUninstallResult {
                uninstalled_id: id.to_string(),
            })
        }
        async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            if url.contains("prog.example") {
                return Ok(Some(PluginMatchOutcome {
                    provider_id: self.plugin.id.clone(),
                    share_id: if url.contains("/multi") {
                        "multi".into()
                    } else {
                        "single".into()
                    },
                    access_code_hint: None,
                }));
            }
            Ok(None)
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match req.hook.as_str() {
                "openShare" => {
                    if req.payload["url"].as_str().unwrap_or("").contains("/multi") {
                        Ok(serde_json::json!({
                            "shareId": "multi",
                            "entries": [
                                {"entryId": "f1", "name": "f1.bin", "relPath": "f1.bin", "parentId": "", "isDir": false, "sizeBytes": 100},
                                {"entryId": "f2", "name": "f2.bin", "relPath": "f2.bin", "parentId": "", "isDir": false, "sizeBytes": null}
                            ]
                        }))
                    } else {
                        Ok(serde_json::json!({
                            "shareId": "single",
                            "entries": [
                                {"entryId": "s1", "name": "s1.bin", "relPath": "s1.bin", "parentId": "", "isDir": false, "sizeBytes": null}
                            ]
                        }))
                    }
                }
                "planDownload" => Ok(serde_json::json!({
                    "allowAnonymous": true,
                    "requiresStaging": false
                })),
                "resolveSource" => {
                    let eid = req.payload["entryId"].as_str().unwrap_or("");
                    let route = match eid {
                        "f1" => "f1",
                        "f2" => "f2",
                        _ => "s1",
                    };
                    Ok(serde_json::json!({
                        "status": "ready",
                        "url": format!("{}/{route}", self.server_uri)
                    }))
                }
                _ => Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("unhandled hook {}", req.hook),
                )),
            }
        }
    }

    init_crypto_provider();
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::path("/f1"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-length", "100")
                .set_body_bytes(vec![b'1'; 100]),
        )
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::path("/f2"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-length", "250")
                .set_body_bytes(vec![b'2'; 250]),
        )
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::path("/s1"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-length", "1024")
                .set_body_bytes(vec![b'S'; 1024]),
        )
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-prog-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let stub = Arc::new(ProgressPluginStub {
        plugin: PluginView {
            id: "prog".into(),
            name: "prog".into(),
            version: "1.0.0".into(),
            api_version: 1,
            source: PluginSource::Builtin,
            enabled: true,
            can_rollback: false,
            prev_version: None,
            auth_methods: vec![AuthMethod::None],
            allowed_domains: vec!["prog.example".into()],
            allowed_auth_domains: vec![],
            credential_binding: CredentialBinding::default(),
            capabilities: vec![],
            sha256: String::new(),
            builtin_version: None,
            last_error: None,
        },
        server_uri: server.uri(),
    });
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let cfg = ResolvedConfig {
        data_dir: dir.path().to_path_buf(),
        download_dir: dl_dir,
        ffmpeg_path: None,
        proxy: ProxyConfig::default(),
        max_concurrent: 2,
        default_connections: 2,
        speed_limit_bps: 0,
        plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        allow_loopback_downloads: true,
    };
    let eng = EngineCore::new(
        cfg,
        db,
        vault,
        stub,
        Arc::new(RwLock::new(ProxyConfig::default())),
    )
    .await
    .unwrap();
    let mut rx = eng.events.subscribe();

    // 1. Multi-file with one unknown-size entry: total_bytes must stay None and emit forced completion frames.
    let multi_id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://prog.example/multi".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    let mut multi_events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
            match ev {
                loomi_dl_core::EngineEvent::Progress(p) if p.task_id == multi_id => {
                    assert_eq!(
                        p.total_bytes, None,
                        "multi-file task with unknown entry must keep total_bytes=None: {p:?}"
                    );
                    multi_events.push(p);
                }
                loomi_dl_core::EngineEvent::TaskUpdated { task }
                    if task.id == multi_id && task.status == TaskState::Completed =>
                {
                    break;
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        eng.get_task(&multi_id).unwrap().status,
        TaskState::Completed
    );
    assert!(
        multi_events.iter().any(|p| p.downloaded_bytes == 100),
        "expected forced progress frame right after first file completed: {multi_events:?}"
    );
    assert!(
        multi_events.iter().any(|p| p.downloaded_bytes == 350),
        "expected forced progress frame right after second file completed: {multi_events:?}"
    );

    // 2. Single-file with unknown estimated size keeps Content-Length=1024 during and after completion.
    let single_id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://prog.example/single".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    let mut single_events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
            match ev {
                loomi_dl_core::EngineEvent::Progress(p) if p.task_id == single_id => {
                    single_events.push(p);
                }
                loomi_dl_core::EngineEvent::TaskUpdated { task }
                    if task.id == single_id && task.status == TaskState::Completed =>
                {
                    break;
                }
                _ => {}
            }
        }
    }
    let single_view = eng.get_task(&single_id).unwrap();
    assert_eq!(single_view.status, TaskState::Completed);
    assert_eq!(single_view.total_bytes, Some(1024));
    assert!(
        !single_events.is_empty(),
        "expected progress frames for single-file task"
    );
    assert!(
        single_events.iter().all(|p| p.total_bytes == Some(1024)),
        "single-file unknown estimate must preserve Content-Length=1024: {single_events:?}"
    );
    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_captcha_cancel_atomic_consume_expired_55_and_preserves_slot_on_failure() {
    let dir = TempDir::new().unwrap();
    let (eng, stub) = make_engine(&dir).await;
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("hello"))
        .mount(&server)
        .await;
    *stub.direct_url.write().unwrap() = format!("{}/file", server.uri());
    let (account, _) = eng
        .accounts
        .login_token("thirdp", "test", Some("user"), None)
        .await
        .unwrap();

    // 1. Expired challenge returns CAPTCHA_EXPIRED(55).
    let dl = PathBuf::from(eng.get_settings().download_dir);
    insert_raw_task(
        &eng,
        "cap-cancel-exp",
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );
    let exp_cap = eng
        .captcha
        .put("cap-cancel-exp", 1, "baidu", "p", "IMG".into());
    eng.captcha.expire_all_for_test();
    assert_eq!(
        eng.captcha_cancel(&exp_cap.challenge_id).unwrap_err().code,
        ErrorCode::CaptchaExpired
    );
    let _ = eng.captcha.reap_expired();

    // 2. While captcha_submit is blocked in reconciliation holding submit_lock, captcha_cancel
    // immediately transitions to Paused and removes the slot so the late submit gets StaleGeneration(56).
    let id = "cap-lock-race";
    insert_raw_task(
        &eng,
        id,
        TaskState::Paused,
        ProtocolKind::Plugin,
        Some("thirdp"),
        Some(&account.account_id),
        &dl,
    );
    let mut row = eng.db.get_task(id).unwrap().unwrap();
    row.meta_json =
        serde_json::json!({"shareId":"pending","entryTokens":{"b":"token-b"}}).to_string();
    eng.db.update_task(&row).unwrap();
    eng.db
        .replace_task_files(
            id,
            &[
                loomi_dl_core::models::TaskFileEntry {
                    entry_id: "a".into(),
                    file_index: 0,
                    rel_path: "a.bin".into(),
                    size_bytes: Some(100),
                    downloaded_bytes: 100,
                    status: "completed".into(),
                    error_code: None,
                    error_message: None,
                },
                loomi_dl_core::models::TaskFileEntry {
                    entry_id: "b".into(),
                    file_index: 1,
                    rel_path: "b.bin".into(),
                    size_bytes: Some(5),
                    downloaded_bytes: 0,
                    status: "pending".into(),
                    error_code: None,
                    error_message: None,
                },
            ],
        )
        .unwrap();
    eng.resume_one(id, false, None, None).await.unwrap();
    await_fixture_state(&eng, id, TaskState::AwaitingStagingConfirm).await;
    eng.confirm_staging(id, true, false).await.unwrap();
    await_fixture_state(&eng, id, TaskState::AwaitingCaptcha).await;
    stub.delay_reconciliation.store(true, Ordering::SeqCst);
    let race_cid = eng.captcha_list()[0].challenge_id.clone();
    let submit_fut = eng.captcha_submit_payload(
        &race_cid,
        serde_json::from_value(serde_json::json!({"creditKey":"passed"})).unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        let (res, ()) = tokio::join!(submit_fut, async {
            stub.verification_started.notified().await;
            let paused = eng.captcha_cancel(&race_cid).unwrap();
            assert_eq!(paused.status, TaskState::Paused);
            assert!(eng.captcha.get(&race_cid).is_err());
            stub.verification_release.notify_one();
        });
        assert_eq!(res.unwrap_err().code, ErrorCode::StaleGeneration);
    })
    .await
    .unwrap();
    assert_eq!(eng.get_task(id).unwrap().status, TaskState::Paused);

    // 3. DB write failure keeps challenge slot and task_handoffs intact; clearing trigger allows clean cancel.
    let db_fail_id = eng
        .create_task(CreateTaskRequest {
            url: Some("https://mega.nz/credit-only".into()),
            headers: BTreeMap::from([
                ("User-Agent".into(), "Base".into()),
                ("X-Mode".into(), "old".into()),
            ]),
            cookies: Some("original=1".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .task_id;
    await_fixture_state(&eng, &db_fail_id, TaskState::AwaitingCaptcha).await;
    let first_cid = eng.captcha_list()[0].challenge_id.clone();
    let retry_res = eng
        .captcha_submit_payload(
            &first_cid,
            serde_json::from_value(
                serde_json::json!({"creditKey":"check","extraHeaders":{"x-mode":"fresh"}}),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let fail_cid = retry_res.challenge.unwrap().challenge_id;
    let conn = rusqlite::Connection::open(eng.db.path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_cancel_update BEFORE UPDATE ON tasks BEGIN SELECT RAISE(FAIL,'cancel-db-fail'); END;",
    )
    .unwrap();
    assert!(eng.captcha_cancel(&fail_cid).is_err());
    assert!(eng.captcha.get(&fail_cid).is_ok());
    assert_eq!(
        eng.get_task(&db_fail_id).unwrap().status,
        TaskState::AwaitingCaptcha
    );
    conn.execute_batch("DROP TRIGGER fail_cancel_update")
        .unwrap();
    let paused = eng.captcha_cancel(&fail_cid).unwrap();
    assert_eq!(paused.status, TaskState::Paused);
    assert!(eng.captcha_list().is_empty());

    // 4. Stale DB generation detected rejects with StaleGeneration(56).
    let stale_id = "cap-cancel-stale";
    insert_raw_task(
        &eng,
        stale_id,
        TaskState::AwaitingCaptcha,
        ProtocolKind::Plugin,
        Some("baidu"),
        None,
        &dl,
    );
    let stale_cap = eng.captcha.put(stale_id, 1, "baidu", "p", "IMG".into());
    conn.execute("UPDATE tasks SET generation = 2 WHERE id = ?1", [stale_id])
        .unwrap();
    let stale_err = eng.captcha_cancel(&stale_cap.challenge_id).unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::StaleGeneration);

    eng.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn test_check_account_auto_refreshes_on_auth_expired_with_refresh_token() {
    use loomi_dl_core::models::{AccountCredentials, AccountStatus, AuthHookCommit};
    struct CheckRefreshStub {
        check_mode: AtomicUsize, // 0=ok, 1=auth_expired_once_then_ok, 2=always_auth_expired, 3=valid_false
        refresh_mode: AtomicUsize, // 0=ok, 1=auth_expired, 2=network_err
        check_calls: AtomicUsize,
        refresh_calls: AtomicUsize,
    }
    #[async_trait]
    impl PluginRuntimeBridge for CheckRefreshStub {
        async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
            Ok(vec![PluginView {
                id: "pikpak".into(),
                name: "PikPak".into(),
                version: "1.0.0".into(),
                api_version: 1,
                source: PluginSource::Builtin,
                enabled: true,
                can_rollback: false,
                prev_version: None,
                auth_methods: vec![AuthMethod::Token],
                allowed_domains: vec!["mypikpak.com".into()],
                allowed_auth_domains: vec!["user.mypikpak.com".into()],
                credential_binding: CredentialBinding::default(),
                capabilities: vec![],
                sha256: String::new(),
                builtin_version: None,
                last_error: None,
            }])
        }
        async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
            Ok(self.list_plugins().await?.into_iter().find(|p| p.id == id))
        }
        async fn install_plugin(&self, _: &Path) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn reload_plugins(&self, _: Option<&str>) -> LoomiResult<PluginReloadResult> {
            unimplemented!()
        }
        async fn set_enabled(&self, _: &str, _: bool) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn rollback_plugin(&self, _: &str) -> LoomiResult<PluginView> {
            unimplemented!()
        }
        async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult> {
            Ok(PluginUninstallResult {
                uninstalled_id: id.into(),
            })
        }
        async fn match_url(&self, _: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
            Ok(None)
        }
        async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
            match req.hook.as_str() {
                "checkAccount" => {
                    let n = self.check_calls.fetch_add(1, Ordering::SeqCst);
                    match self.check_mode.load(Ordering::SeqCst) {
                        1 if n == 0 => Err(LoomiError::new(ErrorCode::AuthExpired, "tok expired")),
                        2 => Err(LoomiError::new(ErrorCode::AuthExpired, "still expired")),
                        3 => Ok(serde_json::json!({ "valid": false })),
                        _ => Ok(serde_json::json!({
                            "valid": true,
                            "profile": { "uid": "pk-refreshed", "isVip": true, "spaceFreeBytes": 2048 }
                        })),
                    }
                }
                "refreshAuth" => {
                    self.refresh_calls.fetch_add(1, Ordering::SeqCst);
                    match self.refresh_mode.load(Ordering::SeqCst) {
                        1 => Err(LoomiError::new(ErrorCode::AuthExpired, "rt revoked")),
                        2 => Err(LoomiError::new(
                            ErrorCode::NetworkErrorOrTimeout,
                            "temporary timeout",
                        )),
                        _ => Ok(serde_json::json!({
                            "credentials": {
                                "accessToken": "new-at",
                                "refreshToken": "new-rt",
                                "expiresAt": chrono::Utc::now().timestamp() + 7200
                            }
                        })),
                    }
                }
                other => Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("unexpected hook {other}"),
                )),
            }
        }
    }

    let dir = TempDir::new().unwrap();
    let dl = dir.path().join("downloads");
    std::fs::create_dir_all(&dl).unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "orch-rc7-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let stub = Arc::new(CheckRefreshStub {
        check_mode: AtomicUsize::new(1),
        refresh_mode: AtomicUsize::new(0),
        check_calls: AtomicUsize::new(0),
        refresh_calls: AtomicUsize::new(0),
    });
    let eng = EngineCore::new(
        ResolvedConfig {
            data_dir: dir.path().to_path_buf(),
            download_dir: dl,
            ffmpeg_path: None,
            proxy: ProxyConfig::default(),
            max_concurrent: 1,
            default_connections: 4,
            speed_limit_bps: 0,
            plugin_registry_urls: loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allow_loopback_downloads: true,
        },
        db,
        vault,
        stub.clone(),
        Arc::new(RwLock::new(ProxyConfig::default())),
    )
    .await
    .unwrap();

    let commit_acc = |label: &str, rt: Option<&str>| {
        let mut creds = AccountCredentials::default();
        creds.access_token = Some("stale-at".into());
        creds.refresh_token = rt.map(str::to_string);
        eng.accounts
            .commit_auth_result(
                "pikpak",
                Some(label),
                None,
                AuthHookCommit {
                    credentials: creds,
                    profile: None,
                },
            )
            .unwrap()
            .0
    };

    // 1. AuthExpired + valid refresh_token refreshes once and recovers Active with updated profile.
    let acc_ok = commit_acc("pk-refresh-ok", Some("rt-valid"));
    let checked = eng
        .accounts
        .check_account(&acc_ok.account_id)
        .await
        .unwrap();
    assert_eq!(checked.status, AccountStatus::Active);
    assert_eq!(
        checked.profile.as_ref().and_then(|p| p.uid.as_deref()),
        Some("pk-refreshed")
    );
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stub.check_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        eng.vault
            .get_credentials("pikpak", &acc_ok.account_id)
            .unwrap()
            .unwrap()
            .access_token
            .as_deref(),
        Some("new-at")
    );

    // 2. AuthExpired without refresh_token (None or whitespace) marks Expired without calling refreshAuth.
    for (label, rt) in [("pk-no-rt", None), ("pk-blank-rt", Some("   "))] {
        stub.check_mode.store(2, Ordering::SeqCst);
        stub.refresh_calls.store(0, Ordering::SeqCst);
        let acc = commit_acc(label, rt);
        let err = eng
            .accounts
            .check_account(&acc.account_id)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthExpired);
        assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            eng.accounts.get(&acc.account_id).unwrap().status,
            AccountStatus::Expired
        );
    }

    // 3. AuthExpired + refreshAuth AuthExpired marks Expired after a single refresh attempt.
    stub.check_mode.store(2, Ordering::SeqCst);
    stub.refresh_mode.store(1, Ordering::SeqCst);
    stub.refresh_calls.store(0, Ordering::SeqCst);
    let acc_rf_fail = commit_acc("pk-rf-fail", Some("rt-dead"));
    let err = eng
        .accounts
        .check_account(&acc_rf_fail.account_id)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthExpired);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        eng.accounts.get(&acc_rf_fail.account_id).unwrap().status,
        AccountStatus::Expired
    );

    // 4. AuthExpired + refreshAuth ok + retried checkAccount still AuthExpired stops after 1 retry and marks Expired.
    stub.check_mode.store(2, Ordering::SeqCst);
    stub.refresh_mode.store(0, Ordering::SeqCst);
    stub.refresh_calls.store(0, Ordering::SeqCst);
    stub.check_calls.store(0, Ordering::SeqCst);
    let acc_retry_fail = commit_acc("pk-retry-fail", Some("rt-valid"));
    let err = eng
        .accounts
        .check_account(&acc_retry_fail.account_id)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthExpired);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stub.check_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        eng.accounts.get(&acc_retry_fail.account_id).unwrap().status,
        AccountStatus::Expired
    );

    // 5. `{ valid: false }` preserves immediate Expired semantics with zero refreshAuth calls.
    stub.check_mode.store(3, Ordering::SeqCst);
    stub.refresh_calls.store(0, Ordering::SeqCst);
    let acc_false = commit_acc("pk-valid-false", Some("rt-valid"));
    let err = eng
        .accounts
        .check_account(&acc_false.account_id)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthExpired);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        eng.accounts.get(&acc_false.account_id).unwrap().status,
        AccountStatus::Expired
    );

    // 6. Transient refreshAuth error propagates without falsely marking account Expired.
    stub.check_mode.store(2, Ordering::SeqCst);
    stub.refresh_mode.store(2, Ordering::SeqCst);
    stub.refresh_calls.store(0, Ordering::SeqCst);
    let acc_net = commit_acc("pk-rf-net", Some("rt-valid"));
    let err = eng
        .accounts
        .check_account(&acc_net.account_id)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NetworkErrorOrTimeout);
    assert_eq!(stub.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        eng.accounts.get(&acc_net.account_id).unwrap().status,
        AccountStatus::Active
    );

    eng.shutdown(Duration::from_secs(1)).await;
}
