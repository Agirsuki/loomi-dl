use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use loomi_dl_core::models::{
    AccountCredentials, AuthMethod, CredentialBinding, DetectKind, HostPrimitives,
    PluginHookRequest, PluginMatchOutcome, PluginReloadResult, PluginRuntimeBridge, PluginSource,
    PluginUninstallResult, PluginView, ProxyConfig,
};
use loomi_dl_core::{
    AccountVault, CoreHostPrimitives, DetectRequest, ErrorCode, LoomiResult, StateDb, UrlDetector,
    VaultMasterKeySource, init_crypto_provider,
};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct StubPluginBridge {
    plugins: Vec<PluginView>,
}

#[async_trait]
impl PluginRuntimeBridge for StubPluginBridge {
    async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
        Ok(self.plugins.clone())
    }
    async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
        Ok(self.plugins.iter().find(|p| p.id == id).cloned())
    }
    async fn install_plugin(&self, _source_path: &Path) -> LoomiResult<PluginView> {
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
        if url.contains("pan.baidu.com/s/") {
            return Ok(Some(PluginMatchOutcome {
                provider_id: "baidu".to_string(),
                share_id: "abc".to_string(),
                access_code_hint: None,
            }));
        }
        if url.contains("pan.quark.cn/s/") {
            return Ok(Some(PluginMatchOutcome {
                provider_id: "quark".to_string(),
                share_id: "q1".to_string(),
                access_code_hint: None,
            }));
        }
        if url.contains("mega.nz/file/") {
            return Ok(Some(PluginMatchOutcome {
                provider_id: "mega".to_string(),
                share_id: "m1".to_string(),
                access_code_hint: None,
            }));
        }
        if url.contains("mypikpak.com/s/") {
            return Ok(Some(PluginMatchOutcome {
                provider_id: "pikpak".to_string(),
                share_id: "p1".to_string(),
                access_code_hint: None,
            }));
        }
        if url.ends_with("/login") || url.ends_with("/api") || url.ends_with("/info") {
            return Ok(None);
        }
        if let Some(host) = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            && let Some(plugin) = self
                .plugins
                .iter()
                .find(|p| p.enabled && p.allowed_domains.contains(&host))
        {
            return Ok(Some(PluginMatchOutcome {
                provider_id: plugin.id.clone(),
                share_id: "fixture".into(),
                access_code_hint: None,
            }));
        }
        Ok(None)
    }
    async fn invoke_hook(&self, _req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
        unimplemented!()
    }
}

fn stub_plugin(id: &str, domains: &[&str], enabled: bool) -> PluginView {
    PluginView {
        id: id.to_string(),
        name: id.to_string(),
        version: "1.0.0".to_string(),
        api_version: 1,
        source: PluginSource::Builtin,
        enabled,
        can_rollback: false,
        prev_version: None,
        auth_methods: vec![AuthMethod::Token],
        allowed_domains: domains.iter().map(|s| s.to_string()).collect(),
        allowed_auth_domains: domains.iter().map(|s| s.to_string()).collect(),
        credential_binding: CredentialBinding::default(),
        capabilities: vec![],
        sha256: String::new(),
        builtin_version: None,
        last_error: None,
    }
}

#[test]
fn test_vault_fails_closed_without_protector_or_master_key() {
    let dir = TempDir::new().unwrap();
    let err = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::DisabledForTest)
        .err()
        .unwrap();
    assert_eq!(err.code, ErrorCode::VaultUnavailableOrCorrupt);
    assert_eq!(err.code.exit_code(), 15);
    assert!(!dir.path().join("accounts.vault").exists());
}

#[test]
fn test_vault_aes_gcm_roundtrip_atomic_replace_and_kv_64k_limit() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = TempDir::new().unwrap();
    unsafe {
        std::env::set_var("LOOMI_DL_MASTER_KEY", "test-master-secret-key-2026");
    }

    let vault = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
    vault
        .set_credentials(
            "baidu",
            "acc-1",
            AccountCredentials {
                cookies: Some("BDUSS=secret-cookie-value".to_string()),
                access_token: Some("tok-123".to_string()),
                refresh_token: Some("ref-456".to_string()),
                extra: Default::default(),
                expires_at: Some(9_999_999_999),
            },
        )
        .unwrap();
    vault
        .kv_set("pikpak", "acc-2", "device_id", "dev-abc")
        .unwrap();

    // Ensure raw file on disk contains zero plaintext credentials.
    let raw = std::fs::read(vault.path()).unwrap();
    assert!(raw.starts_with(b"LDLV1"));
    let raw_lossy = String::from_utf8_lossy(&raw);
    assert!(!raw_lossy.contains("secret-cookie-value"));
    assert!(!raw_lossy.contains("ref-456"));

    // Exceeding 64 KiB per-account KV limit fails with INVALID_ARGUMENT(13) without corrupting existing keys.
    let huge = "x".repeat(70 * 1024);
    let err = vault.kv_set("pikpak", "acc-2", "big", &huge).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(
        vault.kv_get("pikpak", "acc-2", "device_id").unwrap(),
        Some("dev-abc".to_string())
    );

    // Reopen and verify persistence + secret blob encryption.
    let secret_blob = vault.encrypt_secret("access-code-9876").unwrap();
    assert!(!String::from_utf8_lossy(&secret_blob).contains("access-code-9876"));
    assert_eq!(
        vault.decrypt_secret(&secret_blob).unwrap(),
        "access-code-9876"
    );
    drop(vault);

    let reopened =
        AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
    let creds = reopened.get_credentials("baidu", "acc-1").unwrap().unwrap();
    assert_eq!(creds.cookies.as_deref(), Some("BDUSS=secret-cookie-value"));

    // Tampered ciphertext must fail closed with exit code 15.
    let mut tampered = std::fs::read(reopened.path()).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    std::fs::write(reopened.path(), tampered).unwrap();
    let corrupt_err = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly)
        .err()
        .unwrap();
    assert_eq!(corrupt_err.code, ErrorCode::VaultUnavailableOrCorrupt);

    unsafe {
        std::env::remove_var("LOOMI_DL_MASTER_KEY");
    }
}

#[tokio::test]
async fn test_core_host_primitives_reads_live_proxy_and_account_context() {
    let dir = TempDir::new().unwrap();
    let vault = Arc::new({
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "primitives-test-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    });
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let proxy = Arc::new(RwLock::new(ProxyConfig::default()));
    let prim = CoreHostPrimitives::new(vault.clone(), db, true, proxy.clone());

    let ctx = prim.get_account_context("baidu", "").await.unwrap();
    assert!(!ctx.has_credentials);
    assert!(prim.allow_loopback_downloads());

    let mut original = AccountCredentials::default();
    original.cookies = Some("__puus=original".into());
    vault.set_credentials("uc", "a", original.clone()).unwrap();
    let rotate = |value: &str| {
        prim.rotate_account_cookies(
            "uc",
            "a",
            &original,
            zeroize::Zeroizing::new(value.to_owned()),
        )
    };
    rotate("__puus=fresh").unwrap();
    rotate("__puus=stale").unwrap();
    assert_eq!(
        vault
            .get_credentials("uc", "a")
            .unwrap()
            .unwrap()
            .cookies
            .as_deref(),
        Some("__puus=fresh")
    );
    vault.remove_account("uc", "a").unwrap();
    rotate("__puus=late").unwrap();
    assert!(vault.get_credentials("uc", "a").unwrap().is_none());
    vault.set_credentials("uc", "a", original.clone()).unwrap();
    std::fs::remove_file(vault.path()).unwrap();
    std::fs::create_dir(vault.path()).unwrap();
    assert!(rotate("__puus=uncommitted").is_err());
    assert_eq!(
        vault
            .get_credentials("uc", "a")
            .unwrap()
            .unwrap()
            .cookies
            .as_deref(),
        Some("__puus=original")
    );

    *proxy.write().unwrap() = ProxyConfig::parse("http://127.0.0.1:7890").unwrap();
    assert_eq!(
        prim.proxy_config().to_wire_string(),
        "http://127.0.0.1:7890"
    );
}

#[tokio::test]
async fn test_detect_500_mixed_links_offline_zero_network_and_code_vs_extract_pwd() {
    let bridge = Arc::new(StubPluginBridge {
        plugins: vec![
            stub_plugin("baidu", &["pan.baidu.com"], true),
            stub_plugin("quark", &["pan.quark.cn"], true),
            stub_plugin("pan123", &["123pan.com"], false), // Disabled plugin!
            stub_plugin("mega", &["mega.nz"], true),
            stub_plugin("pikpak", &["mypikpak.com"], true),
        ],
    });
    let detector = UrlDetector::new(Some(bridge), false, ProxyConfig::default());

    let mut lines = Vec::new();
    for i in 0..492 {
        lines.push(format!("https://cdn.example.com/file-{i}.zip"));
    }
    lines.push("https://pan.baidu.com/s/1abc 提取码: ab12 解压密码: zip999".to_string());
    lines.push("https://pan.quark.cn/s/2def 解压密码: zzz888".to_string());
    lines.push("https://mega.nz/file/3ghi#key".to_string());
    lines.push("https://mypikpak.com/s/4jkl".to_string());
    lines.push("https://123pan.com/s/5mno".to_string()); // Disabled plugin -> unsupported_host
    lines.push("https://www.115.com/s/6pqr".to_string()); // Unsupported host
    lines.push("https://cdn.example.com/video.m3u8".to_string());
    lines.push("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".to_string());
    lines.push("ftp://bad.example.com/broken".to_string());

    let res = detector
        .detect(&DetectRequest {
            text: Some(lines.join("\n")),
            probe: false,
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(res.items.len(), 500);
    assert_eq!(res.invalid.len(), 1);
    assert!(res.invalid[0].reason.contains("unsupported_scheme"));

    let baidu = res
        .items
        .iter()
        .find(|i| i.url.contains("pan.baidu.com"))
        .unwrap();
    assert_eq!(baidu.kind, DetectKind::Plugin);
    assert_eq!(baidu.provider_id.as_deref(), Some("baidu"));
    assert_eq!(baidu.access_code.as_deref(), Some("ab12"));

    let quark = res
        .items
        .iter()
        .find(|i| i.url.contains("pan.quark.cn"))
        .unwrap();
    assert_eq!(quark.access_code, None);

    let pan123 = res
        .items
        .iter()
        .find(|i| i.url.contains("123pan.com"))
        .unwrap();
    assert_eq!(pan123.kind, DetectKind::UnsupportedHost);
    assert_eq!(pan123.reason.as_deref(), Some("plugin_disabled"));

    let host115 = res
        .items
        .iter()
        .find(|i| i.url.contains("115.com"))
        .unwrap();
    assert_eq!(host115.kind, DetectKind::UnsupportedHost);

    assert!(res.items.iter().any(|i| i.kind == DetectKind::Hls));
    assert!(res.items.iter().any(|i| i.kind == DetectKind::Bt));
}

#[tokio::test]
async fn test_detect_probe_head_and_first_2kib_identifies_hidden_hls_html_and_blocks_ssrf() {
    init_crypto_provider();
    let server = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path("/hidden-stream"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hidden-stream"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/octet-stream")
                .set_body_string("#EXTM3U\n#EXT-X-VERSION:3\n"),
        )
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/login-page"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("content-type", "text/html; charset=utf-8"),
        )
        .mount(&server)
        .await;

    // 1. With allow_loopback=false, probe blocks SSRF loopback targets.
    let strict = UrlDetector::new(None, false, ProxyConfig::default());
    let blocked = strict
        .detect(&DetectRequest {
            urls: vec![format!("{}/hidden-stream", server.uri())],
            probe: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(blocked.items.is_empty());
    assert_eq!(blocked.invalid.len(), 1);
    assert_eq!(blocked.invalid[0].reason, "ssrf_blocked");

    // 2. With allow_loopback=true, probe detects hidden #EXTM3U and HTML landing pages.
    let permissive = UrlDetector::new(None, true, ProxyConfig::default());
    let res = permissive
        .detect(&DetectRequest {
            urls: vec![
                format!("{}/hidden-stream", server.uri()),
                format!("{}/login-page", server.uri()),
            ],
            probe: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(res.items.len(), 2);
    assert_eq!(res.items[0].kind, DetectKind::Hls);
    assert_eq!(res.items[1].kind, DetectKind::UnsupportedHost);
    assert_eq!(res.items[1].reason.as_deref(), Some("html_landing_page"));
}

#[tokio::test]
async fn test_rc2_vault_rollback_missing_key_cross_provider_ssrf_and_probe_redirects() {
    // 1. Existing accounts.vault with missing DPAPI key must fail closed (15) without generating a new key.
    #[cfg(windows)]
    {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("accounts.vault"),
            b"LDLV1dummyciphertextdata",
        )
        .unwrap();
        let err = AccountVault::open(dir.path()).err().unwrap();
        assert_eq!(err.code, ErrorCode::VaultUnavailableOrCorrupt);
        assert_eq!(err.code.exit_code(), 15);
        assert!(
            !dir.path().join("vault.key.dpapi").exists(),
            "must never generate a replacement key when accounts.vault already exists"
        );
    }

    // 2. Vault mutation rollback on persist error (replace accounts.vault with directory after opening).
    {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = TempDir::new().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "rollback-test-key");
        }
        let vault =
            AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        vault
            .set_credentials(
                "baidu",
                "acc-1",
                AccountCredentials {
                    cookies: None,
                    access_token: Some("old-tok".to_string()),
                    refresh_token: None,
                    extra: Default::default(),
                    expires_at: None,
                },
            )
            .unwrap();
        vault.kv_set("baidu", "acc-1", "k", "old-v").unwrap();

        // Force atomic persist failure by replacing vault file with a directory.
        let vpath = vault.path().to_path_buf();
        std::fs::remove_file(&vpath).unwrap();
        std::fs::create_dir(&vpath).unwrap();

        assert!(
            vault
                .set_credentials(
                    "baidu",
                    "acc-1",
                    AccountCredentials {
                        cookies: None,
                        access_token: Some("new-tok".to_string()),
                        refresh_token: None,
                        extra: Default::default(),
                        expires_at: None,
                    },
                )
                .is_err()
        );
        assert_eq!(
            vault
                .get_credentials("baidu", "acc-1")
                .unwrap()
                .unwrap()
                .access_token
                .as_deref(),
            Some("old-tok")
        );

        assert!(vault.kv_set("baidu", "acc-1", "k", "new-v").is_err());
        assert_eq!(
            vault.kv_get("baidu", "acc-1", "k").unwrap().as_deref(),
            Some("old-v")
        );
        assert!(vault.remove_account("baidu", "acc-1").is_err());
        assert!(vault.get_credentials("baidu", "acc-1").unwrap().is_some());
    }

    // 3. Cross-provider isolation in CoreHostPrimitives.
    {
        let dir = TempDir::new().unwrap();
        let vault = Arc::new({
            let _g = ENV_LOCK.lock().unwrap();
            unsafe {
                std::env::set_var("LOOMI_DL_MASTER_KEY", "iso-test-key");
            }
            let v =
                AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
            unsafe {
                std::env::remove_var("LOOMI_DL_MASTER_KEY");
            }
            v
        });
        let db = Arc::new(StateDb::open(dir.path()).unwrap());
        db.insert_account(&loomi_dl_core::models::AccountRecord {
            account_id: "acc-shared-id".to_string(),
            provider_id: "baidu".to_string(),
            label: "b1".to_string(),
            is_default: true,
            auto_allow_staging: false,
            status: loomi_dl_core::models::AccountStatus::Active,
            profile: Some(loomi_dl_core::models::AccountProfile {
                uid: Some("secret-uid".to_string()),
                vip_summary: Some("SVIP".to_string()),
                is_vip: true,
                space_free_bytes: Some(1024),
                space_total_bytes: Some(2048),
            }),
            plugin_missing: false,
            created_at: "2026-12-20T00:00:00Z".to_string(),
            updated_at: "2026-12-20T00:00:00Z".to_string(),
        })
        .unwrap();
        vault
            .set_credentials(
                "baidu",
                "acc-shared-id",
                AccountCredentials {
                    cookies: None,
                    access_token: Some("baidu-tok".to_string()),
                    refresh_token: None,
                    extra: Default::default(),
                    expires_at: None,
                },
            )
            .unwrap();
        let prim = CoreHostPrimitives::new(
            vault,
            db,
            false,
            Arc::new(RwLock::new(ProxyConfig::default())),
        );
        let right = prim
            .get_account_context("baidu", "acc-shared-id")
            .await
            .unwrap();
        assert!(right.has_credentials);
        assert_eq!(right.public_meta["uid"], "secret-uid");

        let wrong = prim
            .get_account_context("quark", "acc-shared-id")
            .await
            .unwrap();
        assert!(!wrong.has_credentials);
        assert_eq!(wrong.public_meta, serde_json::json!({}));
        assert!(
            prim.get_account_credentials("quark", "acc-shared-id")
                .await
                .unwrap()
                .is_none()
        );
    }

    // 4. SSRF blocks IPv6 transition ranges and case/trailing-dot localhost variants.
    for blocked_url in [
        "http://[::1]/a",
        "http://[::ffff:10.0.0.1]/a",
        "http://[64:ff9b::127.0.0.1]/a",
        "http://[64:ff9b:1::1]/a",
        "http://[2002:7f00:0001::]/a",
        "http://[2001:0000:4136:e378:8000:63bf:80ff:fffe]/a",
        "http://SUB.LOCALHOST./a",
        "http://LOCALHOST./a",
    ] {
        let err = loomi_dl_core::ssrf::validate_url_and_dns(blocked_url, false)
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::InvalidUrl,
            "expected SSRF block for {blocked_url}, got {err:?}"
        );
    }

    // 5. Probe checks HTTP status codes, follows redirects with SSRF validation, and falls back 405 -> GET.
    init_crypto_provider();
    let server = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path("/err500"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/redir-ssrf"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "http://10.0.0.1/secret"),
        )
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/no-head-hls"))
        .respond_with(ResponseTemplate::new(405))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/no-head-hls"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/octet-stream")
                .set_body_string("#EXTM3U\n#EXT-X-VERSION:3\n"),
        )
        .mount(&server)
        .await;

    let detector = UrlDetector::new(None, true, ProxyConfig::default());
    let probed = detector
        .detect(&DetectRequest {
            urls: vec![
                format!("{}/err500", server.uri()),
                format!("{}/redir-ssrf", server.uri()),
                format!("{}/no-head-hls", server.uri()),
            ],
            probe: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(probed.items.len(), 2);
    assert!(probed.items.iter().any(|e| e.kind == DetectKind::Hls));
    assert!(
        probed
            .items
            .iter()
            .any(|e| e.reason.as_deref() == Some("probe_http_500"))
    );
    assert_eq!(probed.invalid.len(), 1);
    assert!(probed.invalid.iter().any(|e| e.reason == "ssrf_blocked"));

    // 6. HEAD 302 cross-domain redirect must strip Cookie & Authorization on the follow-up GET probe.
    let target = MockServer::start().await;
    let cross_url = format!(
        "http://localhost:{}/after-head-redir",
        target.address().port()
    );
    Mock::given(method("HEAD"))
        .and(path("/head-redir-cross"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", cross_url.as_str()))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/after-head-redir"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("content-type", "application/octet-stream"),
        )
        .mount(&target)
        .await;
    Mock::given(method("GET"))
        .and(path("/after-head-redir"))
        .and(wiremock::matchers::header_exists("cookie"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>LEAKED_COOKIE</html>"),
        )
        .mount(&target)
        .await;
    Mock::given(method("GET"))
        .and(path("/after-head-redir"))
        .and(wiremock::matchers::header_exists("authorization"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>LEAKED_AUTH</html>"),
        )
        .mount(&target)
        .await;
    Mock::given(method("GET"))
        .and(path("/after-head-redir"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/octet-stream")
                .set_body_string("#EXTM3U\n#EXT-X-VERSION:3\n"),
        )
        .mount(&target)
        .await;

    let mut auth_headers = std::collections::BTreeMap::new();
    auth_headers.insert("Authorization".to_string(), "Bearer top-secret".to_string());
    auth_headers.insert("X-Api-Key".to_string(), "secret-api-key".to_string());
    auth_headers.insert("X-Auth-Token".to_string(), "secret-auth-token".to_string());
    Mock::given(method("GET"))
        .and(path("/after-head-redir"))
        .and(wiremock::matchers::header_exists("x-api-key"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>LEAKED_API_KEY</html>"),
        )
        .mount(&target)
        .await;
    Mock::given(method("GET"))
        .and(path("/after-head-redir"))
        .and(wiremock::matchers::header_exists("x-auth-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>LEAKED_AUTH_TOKEN</html>"),
        )
        .mount(&target)
        .await;
    let cross_res = detector
        .detect(&DetectRequest {
            urls: vec![format!("{}/head-redir-cross", server.uri())],
            headers: auth_headers,
            cookies: Some("SESSION=top-secret-cookie".to_string()),
            probe: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cross_res.items.len(), 1);
    assert_eq!(
        cross_res.items[0].kind,
        DetectKind::Hls,
        "follow-up GET must not send Cookie/Authorization/X-Api-Key/X-Auth-Token to cross-domain redirect target"
    );
}

#[tokio::test]
async fn test_detect_live_batch1_share_templates_cjk_bare_hosts_mega_and_kv_migration() {
    // 1. Multi-line official templates, archive password phrase masking, CJK tight split,
    // no cross-link bleed, scheme-less share URLs, MEGA fragment preservation, balanced parens,
    // disabled domain variants, generic labels with stopwords, and 500-link latency bound.
    let detector = UrlDetector::new(None, false, ProxyConfig::default());

    let sample = [
        "我用夸克网盘分享了「资料包」，点击链接即可保存。",
        "链接：https://pan.quark.cn/s/quarkline1",
        "提取码：qk88",
        "",
        "通过网盘分享的文件：demo.zip",
        "链接: https://pan.baidu.com/s/1baidumix 解压密码: zip999 提取码: ab12",
        "",
        "https://pan.baidu.com/s/1onlyunzip 解压密码: zip999",
        "https://pan.quark.cn/s/onlyeng Unzip password: mypass",
        "https://www.123pan.com/s/abc-123.html提取码:8888",
        "免密链接 https://www.123pan.com/s/nocode1",
        "带码链接 https://pan.baidu.com/s/1coded2 提取码: cd34",
        "pan.quark.cn/s/demo123",
        "https://mega.nz/file/abc#key123",
        "https://cdn.example.com/file(1).zip",
        "(https://cdn.example.com/wrapped.zip)",
        "https://yun.baidu.com/s/1yundis",
        "https://www.123952.com/s/p1",
        "https://www.123866.com/s/p2",
        "https://mega.io/file/m2#k2",
        "https://api.123278.com/s/p3",
        "https://pan.baidu.com/s/1genok 密码: ef56",
        "https://pan.baidu.com/s/1genstop 密码: none",
        "https://example.com/notshare pass: gh78",
        "https://pan.baidu.com/s/1qwins?pwd=q123 提取码: bad9",
    ]
    .join("\n");

    let res = detector
        .detect(&DetectRequest {
            text: Some(sample),
            probe: false,
            ..Default::default()
        })
        .await
        .unwrap();

    let find = |needle: &str| {
        res.items
            .iter()
            .find(|i| i.url.contains(needle))
            .unwrap_or_else(|| {
                panic!(
                    "missing detected item containing '{needle}': {:?}",
                    res.items
                )
            })
    };

    assert_eq!(find("quarkline1").access_code.as_deref(), Some("qk88"));
    assert_eq!(find("1baidumix").access_code.as_deref(), Some("ab12"));
    assert_eq!(find("1onlyunzip").access_code, None);
    assert_eq!(find("onlyeng").access_code, None);
    let tight = find("abc-123.html");
    assert_eq!(tight.url, "https://www.123pan.com/s/abc-123.html");
    assert_eq!(tight.access_code.as_deref(), Some("8888"));
    assert_eq!(find("nocode1").access_code, None);
    assert_eq!(find("1coded2").access_code.as_deref(), Some("cd34"));
    let bare = find("demo123");
    assert_eq!(bare.url, "https://pan.quark.cn/s/demo123");
    assert_eq!(
        find("mega.nz/file/abc").url,
        "https://mega.nz/file/abc#key123"
    );
    assert_eq!(
        find("file(1).zip").url,
        "https://cdn.example.com/file(1).zip"
    );
    assert_eq!(
        find("wrapped.zip").url,
        "https://cdn.example.com/wrapped.zip"
    );
    for disabled in [
        "yun.baidu.com",
        "123952.com",
        "123866.com",
        "mega.io",
        "api.123278.com",
    ] {
        let item = find(disabled);
        assert_eq!(item.kind, DetectKind::UnsupportedHost);
        assert_eq!(item.reason.as_deref(), Some("plugin_disabled"));
    }
    assert_eq!(find("1genok").access_code.as_deref(), Some("ef56"));
    assert_eq!(find("1genstop").access_code, None);
    assert_eq!(find("notshare").access_code, None);
    assert_eq!(find("1qwins").access_code.as_deref(), Some("q123"));

    // 500 mixed links must complete well under 500ms.
    let mut bulk = Vec::with_capacity(500);
    for i in 0..500 {
        if i % 5 == 0 {
            bulk.push(format!("https://pan.baidu.com/s/1b{i} 提取码: ab12"));
        } else {
            bulk.push(format!("https://cdn.example.com/file-{i}.zip"));
        }
    }
    let started = std::time::Instant::now();
    let bulk_res = detector
        .detect(&DetectRequest {
            text: Some(bulk.join("\n")),
            probe: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(bulk_res.items.len(), 500);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "500-link detect took {:?}",
        started.elapsed()
    );

    // 2. AccountVault::migrate_kv_default_to_account atomically moves `__default__` keys
    //    without overwriting existing destination keys, clears `__default__`, isolates accounts,
    //    clears `__default__` even when copied == 0, and rolls back both src and dst on failure.
    let dir = TempDir::new().unwrap();
    let vault = {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("LOOMI_DL_MASTER_KEY", "kv-migrate-test-key");
        }
        let v = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly).unwrap();
        unsafe {
            std::env::remove_var("LOOMI_DL_MASTER_KEY");
        }
        v
    };
    vault
        .kv_set("pikpak", "__default__", "device_id", "dev-from-login-a")
        .unwrap();
    vault
        .kv_set("pikpak", "__default__", "user_id", "uid-a")
        .unwrap();
    vault
        .kv_set("pikpak", "__default__", "captcha_token", "cap-from-login")
        .unwrap();
    vault
        .kv_set("pikpak", "acc-a", "captcha_token", "already-set")
        .unwrap();
    let copied = vault
        .migrate_kv_default_to_account("pikpak", "acc-a")
        .unwrap();
    assert_eq!(copied, 2);
    assert_eq!(
        vault
            .kv_get("pikpak", "acc-a", "device_id")
            .unwrap()
            .as_deref(),
        Some("dev-from-login-a")
    );
    assert_eq!(
        vault
            .kv_get("pikpak", "acc-a", "user_id")
            .unwrap()
            .as_deref(),
        Some("uid-a")
    );
    assert_eq!(
        vault
            .kv_get("pikpak", "acc-a", "captcha_token")
            .unwrap()
            .as_deref(),
        Some("already-set")
    );
    // `__default__` must be completely cleared so account B cannot inherit account A's state.
    assert_eq!(
        vault.kv_get("pikpak", "__default__", "device_id").unwrap(),
        None
    );
    assert_eq!(
        vault.kv_get("pikpak", "__default__", "user_id").unwrap(),
        None
    );
    assert_eq!(
        vault
            .kv_get("pikpak", "__default__", "captcha_token")
            .unwrap(),
        None
    );
    let copied_b = vault
        .migrate_kv_default_to_account("pikpak", "acc-b")
        .unwrap();
    assert_eq!(copied_b, 0);
    assert_eq!(vault.kv_get("pikpak", "acc-b", "device_id").unwrap(), None);
    assert_eq!(vault.kv_get("pikpak", "acc-b", "user_id").unwrap(), None);

    // Even when copied == 0 (all keys already present on destination), `__default__` is still cleared.
    vault
        .kv_set("pikpak", "__default__", "captcha_token", "stale-relogin")
        .unwrap();
    let copied_zero = vault
        .migrate_kv_default_to_account("pikpak", "acc-a")
        .unwrap();
    assert_eq!(copied_zero, 0);
    assert_eq!(
        vault
            .kv_get("pikpak", "__default__", "captcha_token")
            .unwrap(),
        None
    );
    assert_eq!(
        vault
            .kv_get("pikpak", "acc-a", "captcha_token")
            .unwrap()
            .as_deref(),
        Some("already-set")
    );

    // Persist failure must roll back both src (`__default__`) and dst (`acc-c`).
    vault
        .kv_set("pikpak", "__default__", "device_id", "dev-keep-on-fail")
        .unwrap();
    let vpath = vault.path().to_path_buf();
    std::fs::remove_file(&vpath).unwrap();
    std::fs::create_dir(&vpath).unwrap();
    assert!(
        vault
            .migrate_kv_default_to_account("pikpak", "acc-c")
            .is_err()
    );
    assert_eq!(
        vault
            .kv_get("pikpak", "__default__", "device_id")
            .unwrap()
            .as_deref(),
        Some("dev-keep-on-fail")
    );
    assert_eq!(vault.kv_get("pikpak", "acc-c", "device_id").unwrap(), None);
}

#[tokio::test]
async fn test_detect_markdown_wrappers_fragment_pwd_and_long_token_boundary() {
    let detector = UrlDetector::new(None, false, ProxyConfig::default());
    let sample = [
        "https://pan.quark.cn/s/75bd6999eb80 （提取码：`VHSC`）",
        "https://pan.quark.cn/s/bold1 （提取码：**VHSC**）",
        "https://pan.quark.cn/s/boldlabel **提取码：** `B2CD`",
        "https://pan.quark.cn/s/boldclose1 **提取码**：`B2CD`",
        "https://pan.quark.cn/s/boldclose2 **提取码**: VHSC",
        "https://pan.quark.cn/s/boldgen **密码**：`GH78`",
        "https://pan.quark.cn/s/boldgennosep **密码** GH78",
        "https://pan.quark.cn/s/bracklabel 【提取码】：AB12",
        "https://pan.quark.cn/s/cquotelabel 「提取码」：CD34",
        "https://pan.quark.cn/s/fullparen 提取码：（AB12）",
        "https://pan.quark.cn/s/brack1 提取码：【AB12】",
        "https://pan.quark.cn/s/cquote1 提取码：「CD34」",
        "https://pan.quark.cn/s/dquote1 提取码：『EF56』",
        "https://pan.quark.cn/s/generic1 密码：**GH78**",
        "`https://pan.quark.cn/s/inlineurl1`",
        "**https://pan.quark.cn/s/boldurl1**",
        "https://www.123pan.com/s/frag1#/list/share?pwd=M3Th",
        "https://www.123pan.com/s/frag2#?pwd=N4Uj",
        "https://www.123pan.com/s/qwins2?pwd=Q123#/list/share?pwd=M3Th",
        "https://pan.quark.cn/s/longtok1 提取码：123456789012",
        "https://pan.quark.cn/s/longtok2 （提取码：`abcdefghijkl`）",
        "https://pan.quark.cn/s/longtok3 密码：abcdefghijkl",
        "https://pan.baidu.com/s/1tightwrap 提取码:ab12解压密码:zip999",
        "https://pan.baidu.com/s/1unzipwrap 解压密码:`zip999` 提取码:`Z9Y8`",
        "https://pan.baidu.com/s/1unzipboldonly **解压密码**：`zip999`",
        "https://pan.baidu.com/s/1unzipbrack 【解压密码】：zip999",
    ]
    .join("\n");

    let res = detector
        .detect(&DetectRequest {
            text: Some(sample),
            probe: false,
            ..Default::default()
        })
        .await
        .unwrap();

    let find = |needle: &str| {
        res.items
            .iter()
            .find(|i| i.url.contains(needle))
            .unwrap_or_else(|| {
                panic!(
                    "missing detected item containing '{needle}': {:?}",
                    res.items
                )
            })
    };

    assert_eq!(
        find("75bd6999eb80").url,
        "https://pan.quark.cn/s/75bd6999eb80"
    );
    assert_eq!(find("75bd6999eb80").access_code.as_deref(), Some("VHSC"));
    assert_eq!(find("bold1").access_code.as_deref(), Some("VHSC"));
    assert_eq!(find("boldlabel").access_code.as_deref(), Some("B2CD"));
    assert_eq!(find("boldclose1").access_code.as_deref(), Some("B2CD"));
    assert_eq!(find("boldclose2").access_code.as_deref(), Some("VHSC"));
    assert_eq!(
        res.items
            .iter()
            .find(|i| i.url.ends_with("/boldgen"))
            .unwrap()
            .access_code
            .as_deref(),
        Some("GH78")
    );
    assert_eq!(find("boldgennosep").access_code, None);
    assert_eq!(find("bracklabel").access_code.as_deref(), Some("AB12"));
    assert_eq!(find("cquotelabel").access_code.as_deref(), Some("CD34"));
    assert_eq!(find("fullparen").access_code.as_deref(), Some("AB12"));
    assert_eq!(find("brack1").access_code.as_deref(), Some("AB12"));
    assert_eq!(find("cquote1").access_code.as_deref(), Some("CD34"));
    assert_eq!(find("dquote1").access_code.as_deref(), Some("EF56"));
    assert_eq!(find("generic1").access_code.as_deref(), Some("GH78"));
    assert_eq!(find("inlineurl1").url, "https://pan.quark.cn/s/inlineurl1");
    assert_eq!(find("boldurl1").url, "https://pan.quark.cn/s/boldurl1");
    assert_eq!(find("frag1").access_code.as_deref(), Some("M3Th"));
    assert_eq!(find("frag2").access_code.as_deref(), Some("N4Uj"));
    assert_eq!(find("qwins2").access_code.as_deref(), Some("Q123"));
    assert_eq!(find("longtok1").access_code, None);
    assert_eq!(find("longtok2").access_code, None);
    assert_eq!(find("longtok3").access_code, None);
    assert_eq!(find("1tightwrap").access_code.as_deref(), Some("ab12"));
    assert_eq!(find("1unzipwrap").access_code.as_deref(), Some("Z9Y8"));
    assert_eq!(find("1unzipboldonly").access_code, None);
    assert_eq!(find("1unzipbrack").access_code, None);

    // `DetectRequest.urls` extracts fragment `?pwd=` and percent-encoded `?pwd=` consistently with `text`.
    let urls_res = detector
        .detect(&DetectRequest {
            urls: vec![
                "https://www.123pan.com/s/urlfrag1#/list/share?pwd=M3Th".to_string(),
                "https://pan.baidu.com/s/1urlenc?pwd=ab%31%32".to_string(),
            ],
            probe: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(urls_res.items.len(), 2);
    assert_eq!(urls_res.items[0].access_code.as_deref(), Some("M3Th"));
    assert_eq!(urls_res.items[1].access_code.as_deref(), Some("ab12"));
}

#[tokio::test]
async fn test_verified_download_paths_do_not_match_share_pages() {
    let detector = UrlDetector::new(None, false, ProxyConfig::default());
    let result = detector
        .detect(&DetectRequest {
            urls: vec![
                "https://pixeldrain.com/api/file/id?download".into(),
                "https://store1.gofile.io/download/web/key/file.bin".into(),
                "https://download42.mediafire.com/key/file.bin".into(),
                "https://pixeldrain.com/u/id".into(),
                "https://www.ilanzou.com/s/id".into(),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(result.items.len(), 5);
    for item in &result.items[..3] {
        assert_eq!(item.kind, DetectKind::Http);
    }
    for item in &result.items[3..] {
        assert_eq!(item.kind, DetectKind::UnsupportedHost);
    }
}

#[tokio::test]
async fn test_f1_5_detect_13_providers_ilanzou_isolation_and_disabled_fallback() {
    let domains = [
        ("baidu", "pan.baidu.com"),
        ("quark", "pan.quark.cn"),
        ("pan123", "123pan.com"),
        ("mega", "mega.nz"),
        ("pikpak", "mypikpak.com"),
        ("pixeldrain", "pixeldrain.com"),
        ("gofile", "gofile.io"),
        ("mediafire", "mediafire.com"),
        ("buzzheavier", "buzzheavier.com"),
        ("uc", "drive.uc.cn"),
        ("alipan", "alipan.com"),
        ("xunlei", "pan.xunlei.com"),
        ("lanzou", "lanzoux.com"),
    ];
    for enabled in [true, false] {
        let detector = UrlDetector::new(
            Some(Arc::new(StubPluginBridge {
                plugins: domains
                    .iter()
                    .map(|(id, d)| stub_plugin(id, &[d], *id != "lanzou" || enabled))
                    .collect(),
            })),
            false,
            ProxyConfig::default(),
        );
        for prefix in ["https://", ""] {
            let mut lines = domains
                .iter()
                .map(|(_, host)| format!("[file]({prefix}{host}/s/test) **access code**: ab12"))
                .collect::<Vec<_>>();
            lines.push(format!("{prefix}www.ilanzou.com/s/abc"));
            let result = detector
                .detect(&DetectRequest {
                    text: Some(lines.join("\n")),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(result.items.len(), 14);
            for (item, (id, _)) in result.items.iter().zip(domains) {
                if id == "lanzou" && !enabled {
                    assert_eq!(item.reason.as_deref(), Some("plugin_disabled"));
                } else {
                    assert_eq!(item.provider_id.as_deref(), Some(id));
                }
                assert_eq!(item.access_code.as_deref(), Some("ab12"));
            }
            assert_eq!(
                result.items[13].reason.as_deref(),
                Some("unsupported_provider_ilanzou")
            );
        }
    }
}

#[tokio::test]
async fn test_round7_reserved_paths_download_and_trailing_dot_hosts() {
    for enabled in [true, false] {
        let detector = UrlDetector::new(
            Some(Arc::new(StubPluginBridge {
                plugins: vec![
                    stub_plugin("buzzheavier", &["buzzheavier.com"], enabled),
                    stub_plugin("pixeldrain", &["pixeldrain.com"], enabled),
                ],
            })),
            false,
            ProxyConfig::default(),
        );
        let result = detector
            .detect(&DetectRequest {
                urls: [
                    "https://buzzheavier.com/login",
                    "https://buzzheavier.com/api",
                    "https://pixeldrain.com/api/file/abc/info",
                    "https://buzzheavier.com/abcdef/download",
                    "https://www.ilanzou.com./s/abc",
                    "https://buzzheavier.com./login",
                ]
                .map(str::to_string)
                .to_vec(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(result.items.len(), 6);
        for n in [0, 1, 2, 5] {
            assert_eq!(result.items[n].kind, DetectKind::UnsupportedHost);
            assert_eq!(
                result.items[n].reason.as_deref() == Some("plugin_disabled"),
                !enabled
            );
        }
        assert_eq!(
            result.items[4].reason.as_deref(),
            Some("unsupported_provider_ilanzou")
        );
        assert_eq!(
            result.items[3].kind,
            if enabled {
                DetectKind::Http
            } else {
                DetectKind::UnsupportedHost
            }
        );
    }
}
