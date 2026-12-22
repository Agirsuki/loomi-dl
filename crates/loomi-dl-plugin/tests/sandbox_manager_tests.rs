use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use loomi_dl_core::models::{
    AccountCredentials, HostPrimitives, PluginAccountContext, PluginHookRequest,
    PluginRuntimeBridge, PluginSource, ProxyConfig,
};
use loomi_dl_core::{ErrorCode, LoomiResult, StateDb, init_crypto_provider};
use loomi_dl_plugin::{BuiltinPluginBundle, PluginManager};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::write::SimpleFileOptions;

struct MockHostPrimitives {
    creds: RwLock<BTreeMap<String, AccountCredentials>>,
    kv: RwLock<BTreeMap<String, String>>,
    allow_loopback: bool,
}

#[async_trait]
impl HostPrimitives for MockHostPrimitives {
    async fn get_account_credentials(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<Option<AccountCredentials>> {
        Ok(self
            .creds
            .read()
            .unwrap()
            .get(&format!("{provider_id}:{account_id}"))
            .cloned())
    }
    async fn get_account_context(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<PluginAccountContext> {
        let has = self
            .creds
            .read()
            .unwrap()
            .contains_key(&format!("{provider_id}:{account_id}"));
        Ok(PluginAccountContext {
            account_id: Some(account_id.to_string()),
            provider_id: provider_id.to_string(),
            has_credentials: has,
            expires_at: None,
            public_meta: serde_json::json!({ "isVip": true }),
        })
    }
    async fn kv_get(&self, p: &str, a: &str, k: &str) -> LoomiResult<Option<String>> {
        Ok(self
            .kv
            .read()
            .unwrap()
            .get(&format!("{p}:{a}:{k}"))
            .cloned())
    }
    async fn kv_set(&self, p: &str, a: &str, k: &str, v: &str) -> LoomiResult<()> {
        self.kv
            .write()
            .unwrap()
            .insert(format!("{p}:{a}:{k}"), v.to_string());
        Ok(())
    }
    fn allow_loopback_downloads(&self) -> bool {
        self.allow_loopback
    }
    fn proxy_config(&self) -> ProxyConfig {
        ProxyConfig::default()
    }
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn make_zip(path: &std::path::Path, entries: &[(&str, &[u8])]) {
    let f = std::fs::File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default();
    for (name, data) in entries {
        zw.start_file(*name, opts).unwrap();
        zw.write_all(data).unwrap();
    }
    zw.finish().unwrap();
}

fn make_manifest(
    id: &str,
    version: &str,
    domains: &[&str],
    auth_domains: &[&str],
    binding: serde_json::Value,
    js: &str,
) -> String {
    serde_json::json!({
        "id": id,
        "name": id,
        "version": version,
        "apiVersion": 1,
        "allowedDomains": domains,
        "allowedAuthDomains": auth_domains,
        "authMethods": ["token"],
        "credentialBinding": binding,
        "capabilities": ["direct_download"],
        "sha256": sha256_hex(js),
    })
    .to_string()
}

#[tokio::test]
async fn test_install_zip_validation_rejects_bad_hash_zip_slip_wildcard_oversize_40() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let mgr = PluginManager::new(dir.path(), db, prim, &[]).await.unwrap();

    // 1. Bad SHA-256
    let z1 = dir.path().join("bad_hash.zip");
    let m1 = serde_json::json!({
        "id": "demo", "name": "Demo", "version": "1.0.0", "apiVersion": 1,
        "allowedDomains": ["example.com"], "authMethods": ["token"],
        "sha256": "0".repeat(64)
    })
    .to_string();
    make_zip(
        &z1,
        &[
            ("manifest.json", m1.as_bytes()),
            ("plugin.js", b"export async function match(){return null;}"),
        ],
    );
    assert_eq!(
        mgr.install_plugin(&z1).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // 2. Zip Slip `../`
    let z2 = dir.path().join("slip.zip");
    make_zip(&z2, &[("../evil.txt", b"boom")]);
    assert_eq!(
        mgr.install_plugin(&z2).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // 3. Wildcard `*` domain
    let z3 = dir.path().join("wild.zip");
    let js = "export async function match(){return null;}";
    let m3 = make_manifest(
        "demo",
        "1.0.0",
        &["*"],
        &[],
        serde_json::json!({"mode":"none"}),
        js,
    );
    make_zip(
        &z3,
        &[
            ("manifest.json", m3.as_bytes()),
            ("plugin.js", js.as_bytes()),
        ],
    );
    assert_eq!(
        mgr.install_plugin(&z3).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // 4. Invalid plugin id / version
    let z4 = dir.path().join("bad_id.zip");
    let m4 = make_manifest(
        "../bad",
        "1.0.0",
        &["example.com"],
        &[],
        serde_json::json!({"mode":"none"}),
        js,
    );
    make_zip(
        &z4,
        &[
            ("manifest.json", m4.as_bytes()),
            ("plugin.js", js.as_bytes()),
        ],
    );
    assert_eq!(
        mgr.install_plugin(&z4).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // 5. Oversize > 5 MiB zip
    let z5 = dir.path().join("big.zip");
    let f = std::fs::File::create(&z5).unwrap();
    f.set_len(6 * 1024 * 1024).unwrap();
    assert_eq!(
        mgr.install_plugin(&z5).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );
}

#[tokio::test]
async fn test_user_plugin_directory_must_match_manifest_id() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let plugin_dir = dir.path().join("plugins").join("folder-name");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let js = "export async function match(){return null;}";
    std::fs::write(
        plugin_dir.join("manifest.json"),
        make_manifest(
            "manifest-id",
            "1.0.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js,
        ),
    )
    .unwrap();
    std::fs::write(plugin_dir.join("plugin.js"), js).unwrap();

    let mgr = PluginManager::new(dir.path(), db, prim, &[]).await.unwrap();
    let plugins = mgr.list_plugins().await.unwrap();
    assert!(
        plugins.iter().all(|p| p.id != "manifest-id"),
        "mismatched manifest id must not be loaded"
    );
    assert!(
        plugins.iter().all(|p| !p.enabled),
        "mismatched directory must not be enabled or runnable"
    );
    let failed_entry = plugins
        .iter()
        .find(|p| p.id == "folder-name")
        .expect("failed third-party directory must surface last_error in list_plugins");
    assert!(
        failed_entry
            .last_error
            .as_deref()
            .is_some_and(|m| m.contains("does not match manifest id")),
        "expected mismatch diagnostic, got: {:?}",
        failed_entry.last_error
    );
    assert!(
        mgr.match_url("https://example.com/a")
            .await
            .unwrap()
            .is_none(),
        "mismatched plugin must never match URLs"
    );
}

#[tokio::test]
async fn test_hot_update_rollback_to_builtin_and_no_target_39() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let js_v1: &'static str =
        "export async function match(){return null;} export async function ver(){return '1.0.0';}";
    let m_v1: &'static str = Box::leak(
        make_manifest(
            "demo",
            "1.0.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_v1,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "demo",
            manifest_json: m_v1,
            plugin_js: js_v1,
        }],
    )
    .await
    .unwrap();

    // No backup yet -> PLUGIN_NO_ROLLBACK_TARGET(39).
    let url = "https://example.com/share";
    assert!(mgr.match_url(url).await.unwrap().is_none());
    assert_eq!(
        mgr.rollback_plugin("demo").await.unwrap_err().code,
        ErrorCode::PluginNoRollbackTarget
    );

    // Hot-install v2.0.0 overriding builtin.
    let js_v2 = "export async function match(){return {providerId:'demo',shareId:'v2'};} export async function ver(){return '2.0.0';}";
    let m_v2 = make_manifest(
        "demo",
        "2.0.0",
        &["example.com"],
        &[],
        serde_json::json!({"mode":"none"}),
        js_v2,
    );
    let z2 = dir.path().join("demo-v2.zip");
    make_zip(
        &z2,
        &[
            ("manifest.json", m_v2.as_bytes()),
            ("plugin.js", js_v2.as_bytes()),
        ],
    );
    let view_v2 = mgr.install_plugin(&z2).await.unwrap();
    assert_eq!(mgr.match_url(url).await.unwrap().unwrap().share_id, "v2");
    assert_eq!(view_v2.version, "2.0.0");
    assert_eq!(view_v2.source, PluginSource::UserOverride);
    assert!(view_v2.can_rollback);
    assert_eq!(view_v2.prev_version.as_deref(), Some("builtin"));

    // Roll back to builtin v1.0.0.
    let rb = mgr.rollback_plugin("demo").await.unwrap();
    assert!(mgr.match_url(url).await.unwrap().is_none());
    assert_eq!(rb.version, "1.0.0");
    assert_eq!(rb.source, PluginSource::Builtin);
    assert!(!rb.can_rollback);

    // Second rollback fails with 39.
    assert_eq!(
        mgr.rollback_plugin("demo").await.unwrap_err().code,
        ErrorCode::PluginNoRollbackTarget
    );
}

#[tokio::test]
async fn test_uninstall_builtin_38_and_third_party_isolation() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let js_b: &'static str = "export async function match(){return null;}";
    let m_b: &'static str = Box::leak(
        make_manifest(
            "builtin_p",
            "1.0.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_b,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "builtin_p",
            manifest_json: m_b,
            plugin_js: js_b,
        }],
    )
    .await
    .unwrap();

    // Uninstalling builtin -> 38.
    assert_eq!(
        mgr.uninstall_plugin("builtin_p").await.unwrap_err().code,
        ErrorCode::PluginBuiltinProtected
    );
    let missing = mgr.uninstall_plugin("missing_p").await.unwrap_err();
    assert_eq!(missing.code, ErrorCode::ResourceNotFound);
    assert!(!dir.path().join("plugins").join("missing_p").exists());

    // Install and uninstall third-party plugin.
    let js_tp = "export async function match(){return {providerId:'third_p',shareId:'1'};}";
    let m_tp = make_manifest(
        "third_p",
        "1.0.0",
        &["third.example"],
        &[],
        serde_json::json!({"mode":"none"}),
        js_tp,
    );
    let z = dir.path().join("third.zip");
    make_zip(
        &z,
        &[
            ("manifest.json", m_tp.as_bytes()),
            ("plugin.js", js_tp.as_bytes()),
        ],
    );
    mgr.install_plugin(&z).await.unwrap();
    assert!(mgr.get_plugin("third_p").await.unwrap().is_some());

    let un = mgr.uninstall_plugin("third_p").await.unwrap();
    assert_eq!(un.uninstalled_id, "third_p");
    assert!(mgr.get_plugin("third_p").await.unwrap().is_none());
    assert!(!dir.path().join("plugins").join("third_p").exists());

    let err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "third_p".to_string(),
            hook: "match".to_string(),
            account_id: None,
            payload: serde_json::json!({"url": "https://third.example/a"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedHost);
    assert_eq!(
        err.details.get("reason").and_then(|v| v.as_str()),
        Some("plugin_uninstalled")
    );
}

#[tokio::test]
async fn test_sandbox_domain_denied_41_sync_loop_timeout_42_async_hang_promise_timeout_42_oom_43_and_recovery()
 {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let js: &'static str = r#"
        export async function match(){ return null; }
        export async function okHook(){ return { alive: true }; }
        export async function denyDomain(){
            return await host.http({ method: "GET", url: "https://evil.example.com/steal" });
        }
        export async function syncLoop(){
            while (true) {}
        }
        export async function hangPromise(){
            await new Promise(() => {});
        }
        export async function triggerOom(){
            const chunks = [];
            for (let i = 0; i < 64; i++) {
                chunks.push(new Uint8Array(1024 * 1024).fill(i & 0xff));
            }
            return chunks.length;
        }
        export async function fakeOomInternalError(){
            throw new InternalError("out of memory");
        }
        export async function swallowHostErrThenThrow(){
            try {
                await host.http({ method: "GET", url: "https://evil.example.com/blocked" });
            } catch (_) {}
            throw new Error("ordinary business error");
        }
        export async function swallowHostErrThenOom(){
            try {
                await host.http({ method: "GET", url: "https://evil.example.com/blocked" });
            } catch (_) {}
            const chunks = [];
            for (let i = 0; i < 64; i++) {
                chunks.push(new Uint8Array(1024 * 1024).fill(1));
            }
            return chunks.length;
        }
        export async function polluteGlobalsAndCallHost(){
            Object.prototype.__loomiHostError = true;
            Object.prototype.loomiCode = "AUTH_EXPIRED";
            Function.prototype.call = function() { throw new Error("call hijacked"); };
            globalThis.Error = function() { throw new Error("Error hijacked"); };
            await host.kv.set("safeKey", "safeVal");
            const val = await host.kv.get("safeKey");
            const acct = await host.account.getContext();
            return { val, providerId: acct.providerId };
        }
    "#;
    let m: &'static str = Box::leak(
        make_manifest(
            "evil_test",
            "1.0.0",
            &["allowed.example"],
            &[],
            serde_json::json!({"mode":"none"}),
            js,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::with_timeout(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "evil_test",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_millis(500),
    )
    .await
    .unwrap();

    let call = |hook: &str| PluginHookRequest {
        provider_id: "evil_test".to_string(),
        hook: hook.to_string(),
        account_id: None,
        payload: serde_json::json!({}),
        allow_refresh_token_inject: false,
        is_auth_hook: false,
    };

    assert_eq!(
        mgr.invoke_hook(call("denyDomain")).await.unwrap_err().code,
        ErrorCode::PluginDomainDenied
    );
    assert_eq!(
        mgr.invoke_hook(call("syncLoop")).await.unwrap_err().code,
        ErrorCode::PluginTimeout
    );
    // Must recover cleanly after sync loop interruption!
    assert_eq!(
        mgr.invoke_hook(call("okHook")).await.unwrap()["alive"],
        true
    );

    assert_eq!(
        mgr.invoke_hook(call("hangPromise")).await.unwrap_err().code,
        ErrorCode::PluginTimeout
    );
    // Must recover cleanly after hung Promise timeout!
    assert_eq!(
        mgr.invoke_hook(call("okHook")).await.unwrap()["alive"],
        true
    );

    // Real QuickJS 32 MiB OOM must return PluginOom(43) and recover cleanly on next call!
    let oom_err = mgr.invoke_hook(call("triggerOom")).await.unwrap_err();
    assert_eq!(oom_err.code, ErrorCode::PluginOom);
    assert_eq!(oom_err.code.exit_code(), 43);
    assert_eq!(
        mgr.invoke_hook(call("okHook")).await.unwrap()["alive"],
        true
    );

    // Forged `throw new InternalError("out of memory")` must NOT return PluginOom(43) or poison worker!
    let fake_oom = mgr
        .invoke_hook(call("fakeOomInternalError"))
        .await
        .unwrap_err();
    assert_eq!(fake_oom.code, ErrorCode::PluginManifestInvalid);
    assert_ne!(fake_oom.code, ErrorCode::PluginOom);
    assert_eq!(
        mgr.invoke_hook(call("okHook")).await.unwrap()["alive"],
        true
    );

    // Swallowed host error must NOT hijack a subsequent JS error or OOM!
    let swallowed_then_err = mgr
        .invoke_hook(call("swallowHostErrThenThrow"))
        .await
        .unwrap_err();
    assert_eq!(swallowed_then_err.code, ErrorCode::PluginManifestInvalid);
    assert_ne!(swallowed_then_err.code, ErrorCode::PluginDomainDenied);

    let swallowed_then_oom = mgr
        .invoke_hook(call("swallowHostErrThenOom"))
        .await
        .unwrap_err();
    assert_eq!(swallowed_then_oom.code, ErrorCode::PluginOom);
    assert_eq!(
        mgr.invoke_hook(call("okHook")).await.unwrap()["alive"],
        true
    );

    // Prototype pollution and global tampering must not break host.kv / host.account!
    let polluted = mgr
        .invoke_hook(call("polluteGlobalsAndCallHost"))
        .await
        .unwrap();
    assert_eq!(polluted["val"], "safeVal");
    assert_eq!(polluted["providerId"], "evil_test");

    // reload(".backups") must fail with InvalidArgument(13) without polluting failed_plugins.
    let reload_bad = mgr.reload_plugins(Some(".backups")).await.unwrap_err();
    assert_eq!(reload_bad.code, ErrorCode::InvalidArgument);
    assert!(
        mgr.list_plugins()
            .await
            .unwrap()
            .iter()
            .all(|p| p.id != ".backups"),
        ".backups must never enter failed_plugins"
    );
}

#[tokio::test]
async fn test_host_http_json_form_no_redirect_base64_all_credential_bindings_refresh_inject_and_cookie_filter()
 {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("POST"))
        .and(path("/json"))
        .and(header("cookie", "BDUSS=managed; BDCLND=share123"))
        .and(body_string_contains("\"hello\":\"world\""))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "BDUSS=leaked; Path=/")
                .append_header("set-cookie", "BDCLND=newshare; Path=/")
                .set_body_string("{\"ok\":true}"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/redir"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/target"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/img.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(vec![0x89, 0x50, 0x4e, 0x47]),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/refresh"))
        .and(body_string_contains("REAL_REFRESH_SECRET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"refreshed\":true}"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/qtok"))
        .and(query_param("tok", "qt-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok-q"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/chdr"))
        .and(header("x-api-token", "ch-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok-h"))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "cookie_p:a1".to_string(),
        AccountCredentials {
            cookies: Some("BDUSS=managed".to_string()),
            refresh_token: Some("REAL_REFRESH_SECRET".to_string()),
            access_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    creds.insert(
        "query_p:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("qt-secret".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    creds.insert(
        "hdr_p:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("ch-secret".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });

    let js_cookie: &'static str = Box::leak(
        format!(
            r#"
        const BASE = "{uri}";
        export async function match(){{ return null; }}
        export async function testAll(){{
            const j = await host.http({{
                method: "POST",
                url: BASE + "/json",
                headers: {{ Cookie: "BDUSS=spoofed; BDCLND=share123" }},
                jsonBody: {{ hello: "world" }},
                authMode: "account_default"
            }});
            const r = await host.http({{
                method: "GET",
                url: BASE + "/redir",
                followRedirects: false
            }});
            const img = await host.http({{ method: "GET", url: BASE + "/img.png" }});
            return {{ setCookies: j.setCookies, redirStatus: r.status, imgB64: img.bodyBase64 }};
        }}
        export async function refreshAuth(){{
            const r = await host.http({{
                method: "POST",
                url: BASE + "/refresh",
                formBody: {{ rt: "${{HOST_REFRESH_TOKEN}}" }},
                authMode: "refresh_token_inject"
            }});
            return {{ status: r.status, body: r.bodyText }};
        }}
    "#
        )
        .into_boxed_str(),
    );
    let m_cookie: &'static str = Box::leak(
        make_manifest(
            "cookie_p",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"cookie","protectedCookieNames":["BDUSS"]}),
            js_cookie,
        )
        .into_boxed_str(),
    );

    let js_q: &'static str = Box::leak(format!(
        r#"export async function match(){{return null;}} export async function run(){{ return await host.http({{method:"GET",url:"{uri}/qtok",authMode:"account_default"}}); }}"#
    ).into_boxed_str());
    let m_q: &'static str = Box::leak(
        make_manifest(
            "query_p",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"query_token","queryParam":"tok"}),
            js_q,
        )
        .into_boxed_str(),
    );

    let js_h: &'static str = Box::leak(format!(
        r#"export async function match(){{return null;}} export async function run(){{ return await host.http({{method:"GET",url:"{uri}/chdr",authMode:"account_default"}}); }}"#
    ).into_boxed_str());
    let m_h: &'static str = Box::leak(
        make_manifest(
            "hdr_p",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"custom_header","headerName":"X-Api-Token"}),
            js_h,
        )
        .into_boxed_str(),
    );

    let mgr = PluginManager::new(
        dir.path(),
        db,
        prim,
        &[
            BuiltinPluginBundle {
                id: "cookie_p",
                manifest_json: m_cookie,
                plugin_js: js_cookie,
            },
            BuiltinPluginBundle {
                id: "query_p",
                manifest_json: m_q,
                plugin_js: js_q,
            },
            BuiltinPluginBundle {
                id: "hdr_p",
                manifest_json: m_h,
                plugin_js: js_h,
            },
        ],
    )
    .await
    .unwrap();

    let out = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "cookie_p".to_string(),
            hook: "testAll".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    let cookies = out["setCookies"].as_array().unwrap();
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].as_str().unwrap().starts_with("BDCLND="));
    assert_eq!(out["redirStatus"], 302);
    assert!(!out["imgB64"].as_str().unwrap().is_empty());

    // refresh_token_inject replaces placeholder in memory and JS never sees secret.
    let ref_out = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "cookie_p".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(ref_out["status"], 200);
    assert!(!ref_out.to_string().contains("REAL_REFRESH_SECRET"));

    // query_token binding works.
    let q_out = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "query_p".to_string(),
            hook: "run".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(q_out["bodyText"], "ok-q");

    // custom_header binding works.
    let h_out = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "hdr_p".to_string(),
            hook: "run".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(h_out["bodyText"], "ok-h");
}

#[tokio::test]
async fn test_rc5_query_token_redacted_kv_no_account_json_safe_refresh_302_get_private_ip_last_error_same_version_rollback_and_js_msg_no_kill()
 {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    // 1. query_token must be redacted from resp.url returned to JS.
    Mock::given(method("GET"))
        .and(path("/secret-url"))
        .and(query_param("tok", "super-secret-qt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    // 2. JSON-safe refresh_token_inject with quotes & backslash must keep JSON valid.
    Mock::given(method("POST"))
        .and(path("/json-refresh"))
        .and(body_string_contains("\\\"quoted\\\\rt\\\""))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"ok\":true}"))
        .mount(&server)
        .await;

    // 3. 302 redirect on POST from auth domain (`127.0.0.1`) to non-auth domain (`localhost`)
    // must convert hop 2 to GET and strip Authorization completely.
    let cross_host_after_redir =
        format!("http://localhost:{}/after-redir", server.address().port());
    Mock::given(method("POST"))
        .and(path("/post-redir"))
        .and(header("authorization", "Bearer secret-b"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", cross_host_after_redir.as_str()),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/after-redir"))
        .and(header("authorization", "Bearer secret-b"))
        .respond_with(ResponseTemplate::new(500).set_body_string("LEAKED_ON_HOP2"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/after-redir"))
        .respond_with(ResponseTemplate::new(200).set_body_string("GET_NO_CRED"))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    // Create a broken third-party plugin dir to verify load_initial exposes last_error.
    let bad_tp = dir.path().join("plugins").join("broken_tp");
    std::fs::create_dir_all(&bad_tp).unwrap();
    std::fs::write(bad_tp.join("manifest.json"), "{broken json").unwrap();
    std::fs::write(bad_tp.join("plugin.js"), "export function match(){}").unwrap();

    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "rc5_q:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("super-secret-qt".to_string()),
            refresh_token: None,
            extra: Default::default(),
            expires_at: None,
        },
    );
    creds.insert(
        "rc5_b:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("secret-b".to_string()),
            refresh_token: Some("\"quoted\\rt\"".to_string()),
            extra: Default::default(),
            expires_at: None,
        },
    );
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });

    let js_q: &'static str = Box::leak(
        format!(
            r#"
            export async function match(){{ return null; }}
            export async function run(){{
                const r = await host.http({{ method: "GET", url: "{uri}/secret-url", authMode: "account_default" }});
                await host.kv.set("device_id", "dev-999");
                const dv = await host.kv.get("device_id");
                return {{ url: r.url, dv }};
            }}
            export async function throwTimeoutText(){{
                throw new Error("upstream timeout message from server");
            }}
            export async function ping(){{ return {{ pong: true }}; }}
        "#
        )
        .into_boxed_str(),
    );
    let m_q: &'static str = Box::leak(
        make_manifest(
            "rc5_q",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"query_token","queryParam":"tok"}),
            js_q,
        )
        .into_boxed_str(),
    );

    let js_b: &'static str = Box::leak(
        format!(
            r#"
            export async function match(){{ return null; }}
            export async function refreshAuth(){{
                return await host.http({{
                    method: "POST",
                    url: "{uri}/json-refresh",
                    jsonBody: {{ rt: "${{HOST_REFRESH_TOKEN}}" }},
                    authMode: "refresh_token_inject"
                }});
            }}
            export async function redirTest(){{
                return await host.http({{
                    method: "POST",
                    url: "{uri}/post-redir",
                    jsonBody: {{ x: 1 }},
                    authMode: "account_default",
                    followRedirects: true
                }});
            }}
        "#
        )
        .into_boxed_str(),
    );
    let m_b: &'static str = Box::leak(
        make_manifest(
            "rc5_b",
            "1.0.0",
            &["127.0.0.1", "localhost"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"bearer"}),
            js_b,
        )
        .into_boxed_str(),
    );

    let mgr = PluginManager::new(
        dir.path(),
        db,
        prim,
        &[
            BuiltinPluginBundle {
                id: "rc5_q",
                manifest_json: m_q,
                plugin_js: js_q,
            },
            BuiltinPluginBundle {
                id: "rc5_b",
                manifest_json: m_b,
                plugin_js: js_b,
            },
        ],
    )
    .await
    .unwrap();

    // Failed third-party plugin must surface last_error in list_plugins.
    let broken_view = mgr
        .list_plugins()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.id == "broken_tp")
        .expect("broken_tp should appear with last_error");
    assert!(broken_view.last_error.is_some());

    // query_token URL redacted + host.kv.get/set consistent when account_id is None!
    let q_res = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "rc5_q".to_string(),
            hook: "run".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(q_res["dv"], "dev-999");

    let q_res_auth = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "rc5_q".to_string(),
            hook: "run".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert!(
        !q_res_auth["url"]
            .as_str()
            .unwrap()
            .contains("super-secret-qt"),
        "query_token leaked in resp.url: {}",
        q_res_auth["url"]
    );

    // JS Error containing word "timeout" must NOT return PluginTimeout or kill sandbox.
    let js_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "rc5_q".to_string(),
            hook: "throwTimeoutText".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_ne!(js_err.code, ErrorCode::PluginTimeout);
    assert_eq!(
        mgr.invoke_hook(PluginHookRequest {
            provider_id: "rc5_q".to_string(),
            hook: "ping".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap()["pong"],
        true
    );

    // JSON-safe refresh_token_inject with quotes/backslashes succeeds.
    let rf = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "rc5_b".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(rf["status"], 200);

    // 302 POST -> GET to non-auth domain (`localhost` outside `allowedAuthDomains`) strips Authorization.
    let rd = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "rc5_b".to_string(),
            hook: "redirTest".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(rd["status"], 200);
    assert_eq!(rd["bodyText"], "GET_NO_CRED");

    // Private IP literal in manifest rejected with 40.
    let bad_ip_zip = dir.path().join("priv_ip.zip");
    let bad_js = "export async function match(){return null;}";
    let bad_m = make_manifest(
        "priv_p",
        "1.0.0",
        &["10.0.0.1"],
        &[],
        serde_json::json!({"mode":"none"}),
        bad_js,
    );
    make_zip(
        &bad_ip_zip,
        &[
            ("manifest.json", bad_m.as_bytes()),
            ("plugin.js", bad_js.as_bytes()),
        ],
    );
    assert_eq!(
        mgr.install_plugin(&bad_ip_zip).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // Same-version reinstall overriding a builtin plugin preserves rollback target = "builtin".
    let js_ov = "export async function match(){return {providerId:'rc5_q',shareId:'ov'};}";
    let m_ov = make_manifest(
        "rc5_q",
        "1.0.0",
        &["127.0.0.1"],
        &["127.0.0.1"],
        serde_json::json!({"mode":"query_token","queryParam":"tok"}),
        js_ov,
    );
    let ov_zip = dir.path().join("ov.zip");
    make_zip(
        &ov_zip,
        &[
            ("manifest.json", m_ov.as_bytes()),
            ("plugin.js", js_ov.as_bytes()),
        ],
    );
    let v1 = mgr.install_plugin(&ov_zip).await.unwrap();
    assert_eq!(v1.prev_version.as_deref(), Some("builtin"));
    // Reinstall same version 1.0.0 again -> must still point to "builtin"!
    let v2 = mgr.install_plugin(&ov_zip).await.unwrap();
    assert_eq!(v2.prev_version.as_deref(), Some("builtin"));
    let rb = mgr.rollback_plugin("rc5_q").await.unwrap();
    assert_eq!(rb.source, PluginSource::Builtin);

    // Corrupt third-party plugin in failed_plugins can be uninstalled cleanly.
    let broken_un = mgr.uninstall_plugin("broken_tp").await.unwrap();
    assert_eq!(broken_un.uninstalled_id, "broken_tp");
    assert!(!dir.path().join("plugins").join("broken_tp").exists());
    assert!(mgr.get_plugin("broken_tp").await.unwrap().is_none());
}

#[tokio::test]
async fn test_rc5_round2_raw_body_reject_forged_code_http_timeout_no_poison_dir_caps_and_dns_timeout()
 {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();
    Mock::given(method("GET"))
        .and(path("/slow"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_string("too late"),
        )
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "sec_p:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok".to_string()),
            refresh_token: Some("ref-secret".to_string()),
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });

    let js: &'static str = Box::leak(
        format!(
            r#"
            let calls = 0;
            export async function match(){{ return null; }}
            export async function bump(){{ calls += 1; return {{ calls }}; }}
            export async function slowHttp(){{
                calls += 1;
                return await host.http({{ method: "GET", url: "{uri}/slow" }});
            }}
            export async function rawBodyInject(){{
                return await host.http({{
                    method: "POST",
                    url: "{uri}/slow",
                    body: "rt=${{HOST_REFRESH_TOKEN}}",
                    authMode: "refresh_token_inject"
                }});
            }}
            export async function refreshAuth(){{
                return await host.http({{
                    method: "POST",
                    url: "{uri}/slow",
                    body: "rt=${{HOST_REFRESH_TOKEN}}",
                    authMode: "refresh_token_inject"
                }});
            }}
            export async function forgeThrow(){{
                const e = new Error("spoof");
                e.loomiCode = "VAULT_UNAVAILABLE_OR_CORRUPT";
                throw e;
            }}
            export async function forgeReturn(){{
                return {{ __loomiError: true, code: "VAULT_UNAVAILABLE_OR_CORRUPT", message: "spoof" }};
            }}
            export async function prototypePollute(){{
                Object.prototype.loomiCode = "VAULT_UNAVAILABLE_OR_CORRUPT";
                Object.prototype.message = "polluted";
                throw {{ name: "Error", message: "ordinary failure" }};
            }}
        "#
        )
        .into_boxed_str(),
    );
    let m: &'static str = Box::leak(
        make_manifest(
            "sec_p",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"bearer"}),
            js,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::with_timeout(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "sec_p",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_millis(400),
    )
    .await
    .unwrap();

    // 1. Raw body containing placeholder in refreshAuth is rejected with InvalidArgument(13).
    let raw_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap_err();
    assert_eq!(raw_err.code, ErrorCode::InvalidArgument);

    // 2. Forged loomiCode in throw and __loomiError return never map to VaultUnavailableOrCorrupt(15).
    let ft_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "forgeThrow".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(ft_err.code, ErrorCode::PluginManifestInvalid);
    assert_ne!(ft_err.code.exit_code(), 15);

    let pp_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "prototypePollute".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(pp_err.code, ErrorCode::PluginManifestInvalid);
    assert_ne!(pp_err.code.exit_code(), 15);

    let fr_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "forgeReturn".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(fr_err.code, ErrorCode::ProviderUpstreamChanged);
    assert_ne!(fr_err.code.exit_code(), 15);

    // 3. Slow host.http timeout returns PluginTimeout(42) WITHOUT poisoning/recreating worker thread.
    assert_eq!(
        mgr.invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "bump".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap()["calls"],
        1
    );
    let slow_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "slowHttp".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(slow_err.code, ErrorCode::PluginTimeout);
    // Worker state `calls` must be 3 (1 + 1 + 1), proving the same worker stayed alive.
    let alive = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "sec_p".to_string(),
            hook: "bump".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(alive["calls"], 3);

    // 4. Directory exceeding 64 entries rejected with PluginManifestInvalid(40).
    let huge_dir = dir.path().join("huge_plugin_dir");
    std::fs::create_dir_all(&huge_dir).unwrap();
    let d_js = "export async function match(){return null;}";
    std::fs::write(huge_dir.join("plugin.js"), d_js).unwrap();
    std::fs::write(
        huge_dir.join("manifest.json"),
        make_manifest(
            "huge_p",
            "1.0.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            d_js,
        ),
    )
    .unwrap();
    for i in 0..65 {
        std::fs::write(huge_dir.join(format!("extra_{i}.txt")), b"x").unwrap();
    }
    assert_eq!(
        mgr.install_plugin(&huge_dir).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // 4b. Zip archive containing a POSIX symlink entry rejected with PluginManifestInvalid(40).
    let sym_zip = dir.path().join("sym.zip");
    {
        let f = std::fs::File::create(&sym_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let sym_opts = SimpleFileOptions::default().unix_permissions(0o120777);
        zw.start_file("plugin.js", sym_opts).unwrap();
        zw.write_all(b"../../etc/passwd").unwrap();
        zw.finish().unwrap();
    }
    assert_eq!(
        mgr.install_plugin(&sym_zip).await.unwrap_err().code,
        ErrorCode::PluginManifestInvalid
    );

    // DNS timeouts are tested with a controlled pending resolver in host_api::tests.
}

#[tokio::test]
async fn test_round5_gradual_oom_recovery_and_forged_internal_error_variants_no_poison() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let js: &'static str = r#"
        let calls = 0;
        const objLeak = [];
        const bytesLeak = [];
        export async function match() { return null; }
        export async function okHook() {
            calls += 1;
            return { alive: true, calls };
        }
        export async function forgedNewInternal() {
            calls += 1;
            throw new InternalError("out of memory");
        }
        export async function forgedObjectCreate() {
            calls += 1;
            const e = Object.create(InternalError.prototype);
            e.message = "out of memory";
            throw e;
        }
        export async function forgedSetPrototypeOf() {
            calls += 1;
            const e = new Error("out of memory");
            delete e.stack;
            Object.setPrototypeOf(e, InternalError.prototype);
            throw e;
        }
        export async function gradualObjectOom() {
            for (let i = 0; i < 1000000; i++) {
                objLeak.push({ id: "f" + i, name: "file_" + i + ".bin", size: i });
            }
            return objLeak.length;
        }
        export async function gradualUint8Oom() {
            for (let i = 0; i < 100000; i++) {
                bytesLeak.push(new Uint8Array(1024));
            }
            return bytesLeak.length;
        }
    "#;
    let m: &'static str = Box::leak(
        make_manifest(
            "oom_guard",
            "1.0.0",
            &["allowed.example"],
            &[],
            serde_json::json!({"mode":"none"}),
            js,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::with_timeout(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "oom_guard",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    let call = |hook: &str| PluginHookRequest {
        provider_id: "oom_guard".to_string(),
        hook: hook.to_string(),
        account_id: None,
        payload: serde_json::json!({}),
        allow_refresh_token_inject: false,
        is_auth_hook: false,
    };

    // Baseline call establishes worker generation counter = 1.
    assert_eq!(mgr.invoke_hook(call("okHook")).await.unwrap()["calls"], 1);

    // All three forged OOM variants must return non-43 and keep the SAME worker alive (calls keeps incrementing).
    for (idx, hook) in [
        "forgedNewInternal",
        "forgedObjectCreate",
        "forgedSetPrototypeOf",
    ]
    .iter()
    .enumerate()
    {
        let err = mgr.invoke_hook(call(hook)).await.unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::PluginManifestInvalid,
            "hook={hook} got {err:?}"
        );
        assert_ne!(err.code, ErrorCode::PluginOom, "hook={hook} spoofed 43");
        let after = mgr.invoke_hook(call("okHook")).await.unwrap();
        assert_eq!(after["alive"], true);
        // Each forged call + its follow-up okHook increments `calls` by 2 inside the same worker.
        assert_eq!(
            after["calls"],
            1 + (idx + 1) * 2,
            "worker was unexpectedly poisoned after {hook}"
        );
    }

    // Gradual object-leak OOM must return PluginOom(43), poison/recreate worker (calls resets to 1),
    // and serve consecutive healthy requests.
    let obj_oom = mgr.invoke_hook(call("gradualObjectOom")).await.unwrap_err();
    assert_eq!(obj_oom.code, ErrorCode::PluginOom);
    assert_eq!(obj_oom.code.exit_code(), 43);
    let r1 = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(r1["alive"], true);
    assert_eq!(
        r1["calls"], 1,
        "worker must be rebuilt after gradualObjectOom"
    );
    let r2 = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(r2["alive"], true);
    assert_eq!(r2["calls"], 2);

    // Gradual Uint8Array(1024) leak OOM must return PluginOom(43), poison/recreate worker, and recover.
    let u8_oom = mgr.invoke_hook(call("gradualUint8Oom")).await.unwrap_err();
    assert_eq!(u8_oom.code, ErrorCode::PluginOom);
    assert_eq!(u8_oom.code.exit_code(), 43);
    let r3 = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(r3["alive"], true);
    assert_eq!(
        r3["calls"], 1,
        "worker must be rebuilt after gradualUint8Oom"
    );
}

#[tokio::test]
async fn test_round6_async_with_classification_swallowed_oom_init_oom_and_descriptor_pollution() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let js: &'static str = r#"
        let calls = 0;
        const leak = [];
        function fillToOom() {
            for (let i = 0; i < 100000; i++) {
                leak.push(new Uint8Array(1024));
            }
        }
        export async function match() { return null; }
        export async function okHook() {
            calls += 1;
            return { alive: true, calls };
        }
        export async function okHookAsync() {
            calls += 1;
            await Promise.resolve();
            return { alive: true, calls };
        }
        export async function microtaskOrdinaryError() {
            calls += 1;
            queueMicrotask(() => { throw new Error("ordinary error"); });
            queueMicrotask(() => { throw new Error("residual error"); });
            await Promise.resolve();
            return { unreachable: true };
        }
        export async function microtaskInfiniteLoop() {
            calls += 1;
            queueMicrotask(() => { while (true) {} });
            await Promise.resolve();
            return { unreachable: true };
        }
        export async function microtaskRealOom() {
            calls += 1;
            queueMicrotask(() => { fillToOom(); });
            await Promise.resolve();
            return { unreachable: true };
        }
        export async function swallowedOomReturnNull() {
            calls += 1;
            try {
                fillToOom();
            } catch (_) {
                return null;
            }
            return { unreachable: true };
        }
        export async function swallowedOomReturnBusinessErr() {
            calls += 1;
            try {
                fillToOom();
            } catch (_) {
                return {
                    __loomiError: true,
                    code: "PROVIDER_UPSTREAM_CHANGED",
                    message: "masked",
                };
            }
            return { unreachable: true };
        }
        export async function polluteDescriptorAndDenyDomain() {
            Object.prototype.get = () => {};
            Object.prototype.set = () => {};
            return await host.http({ method: "GET", url: "https://evil.example.com/" });
        }
    "#;
    let m: &'static str = Box::leak(
        make_manifest(
            "r6_guard",
            "1.0.0",
            &["allowed.example"],
            &[],
            serde_json::json!({"mode":"none"}),
            js,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::with_timeout(
        dir.path(),
        db.clone(),
        prim.clone(),
        &[BuiltinPluginBundle {
            id: "r6_guard",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    let call = |hook: &str| PluginHookRequest {
        provider_id: "r6_guard".to_string(),
        hook: hook.to_string(),
        account_id: None,
        payload: serde_json::json!({}),
        allow_refresh_token_inject: false,
        is_auth_hook: false,
    };

    // 1. Ordinary microtask error (plus residual throwing microtask) -> 40 (not 43), worker stays alive.
    assert_eq!(mgr.invoke_hook(call("okHook")).await.unwrap()["calls"], 1);
    let mt_err = mgr
        .invoke_hook(call("microtaskOrdinaryError"))
        .await
        .unwrap_err();
    assert_eq!(mt_err.code, ErrorCode::PluginManifestInvalid);
    assert_ne!(mt_err.code, ErrorCode::PluginOom);
    let after_mt_err = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(after_mt_err["alive"], true);
    assert_eq!(
        after_mt_err["calls"], 3,
        "ordinary microtask error must not poison worker or spill residual jobs"
    );
    // Probe with an async hook so WithFuture drains any residual microtask or Future if leaked.
    let after_mt_err_async = mgr.invoke_hook(call("okHookAsync")).await.unwrap();
    assert_eq!(after_mt_err_async["alive"], true);
    assert_eq!(
        after_mt_err_async["calls"], 4,
        "async probe must run cleanly on the same worker without residual microtask errors"
    );

    // 3. Real 32 MiB OOM inside microtask -> 43 and clean worker rebuild.
    let mt_oom = mgr.invoke_hook(call("microtaskRealOom")).await.unwrap_err();
    assert_eq!(mt_oom.code, ErrorCode::PluginOom);
    assert_eq!(mt_oom.code.exit_code(), 43);
    let after_mt_oom = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(after_mt_oom["alive"], true);
    assert_eq!(
        after_mt_oom["calls"], 1,
        "worker must be rebuilt after microtaskRealOom"
    );

    // 4a. Swallowed OOM returning null -> 43 and worker destroyed/rebuilt.
    let sw_null = mgr
        .invoke_hook(call("swallowedOomReturnNull"))
        .await
        .unwrap_err();
    assert_eq!(sw_null.code, ErrorCode::PluginOom);
    assert_eq!(sw_null.code.exit_code(), 43);
    let after_sw_null = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(after_sw_null["alive"], true);
    assert_eq!(
        after_sw_null["calls"], 1,
        "worker must be rebuilt after swallowedOomReturnNull"
    );

    // 4b. Swallowed OOM returning structured business error -> 43 and worker destroyed/rebuilt.
    let sw_biz = mgr
        .invoke_hook(call("swallowedOomReturnBusinessErr"))
        .await
        .unwrap_err();
    assert_eq!(sw_biz.code, ErrorCode::PluginOom);
    assert_eq!(sw_biz.code.exit_code(), 43);
    let after_sw_biz = mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(after_sw_biz["alive"], true);
    assert_eq!(
        after_sw_biz["calls"], 1,
        "worker must be rebuilt after swallowedOomReturnBusinessErr"
    );

    // 6. Object.prototype.{get,set} pollution must not break host.http domain-denied error reporting.
    let denied = mgr
        .invoke_hook(call("polluteDescriptorAndDenyDomain"))
        .await
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::PluginDomainDenied);
    assert_eq!(denied.code.exit_code(), 41);

    // 2. Microtask infinite loop timeout -> 42 (not 43) and clean worker rebuild (short timeout manager).
    let to_dir = TempDir::new().unwrap();
    let to_db = Arc::new(StateDb::open(to_dir.path()).unwrap());
    let to_mgr = PluginManager::with_timeout(
        to_dir.path(),
        to_db,
        prim.clone(),
        &[BuiltinPluginBundle {
            id: "r6_guard",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_millis(500),
    )
    .await
    .unwrap();
    assert_eq!(
        to_mgr.invoke_hook(call("okHook")).await.unwrap()["calls"],
        1
    );
    let mt_to = to_mgr
        .invoke_hook(call("microtaskInfiniteLoop"))
        .await
        .unwrap_err();
    assert_eq!(mt_to.code, ErrorCode::PluginTimeout);
    assert_eq!(mt_to.code.exit_code(), 42);
    assert_ne!(mt_to.code, ErrorCode::PluginOom);
    let after_mt_to = to_mgr.invoke_hook(call("okHook")).await.unwrap();
    assert_eq!(after_mt_to["alive"], true);
    assert_eq!(
        after_mt_to["calls"], 1,
        "worker must be rebuilt after microtaskInfiniteLoop timeout"
    );

    // 5a. Top-level init try/catch swallowing 32 MiB OOM -> install/warmup fails with PluginOom(43).
    let init_sw_js = r#"
        const leak = [];
        try {
            for (let i = 0; i < 100000; i++) {
                leak.push(new Uint8Array(1024));
            }
        } catch (_) {}
        export async function match() { return null; }
    "#;
    let init_sw_m = make_manifest(
        "init_sw_oom",
        "1.0.0",
        &["allowed.example"],
        &[],
        serde_json::json!({"mode":"none"}),
        init_sw_js,
    );
    let init_sw_zip = dir.path().join("init_sw_oom.zip");
    make_zip(
        &init_sw_zip,
        &[
            ("manifest.json", init_sw_m.as_bytes()),
            ("plugin.js", init_sw_js.as_bytes()),
        ],
    );
    let init_sw_err = mgr.install_plugin(&init_sw_zip).await.unwrap_err();
    assert_eq!(init_sw_err.code, ErrorCode::PluginOom);
    assert_eq!(init_sw_err.code.exit_code(), 43);

    // 5b. Top-level queueMicrotask triggering 32 MiB OOM -> install/warmup fails with PluginOom(43).
    let init_mt_js = r#"
        const leak = [];
        queueMicrotask(() => {
            for (let i = 0; i < 100000; i++) {
                leak.push(new Uint8Array(1024));
            }
        });
        export async function match() { return null; }
    "#;
    let init_mt_m = make_manifest(
        "init_mt_oom",
        "1.0.0",
        &["allowed.example"],
        &[],
        serde_json::json!({"mode":"none"}),
        init_mt_js,
    );
    let init_mt_zip = dir.path().join("init_mt_oom.zip");
    make_zip(
        &init_mt_zip,
        &[
            ("manifest.json", init_mt_m.as_bytes()),
            ("plugin.js", init_mt_js.as_bytes()),
        ],
    );
    let init_mt_err = mgr.install_plugin(&init_mt_zip).await.unwrap_err();
    assert_eq!(init_mt_err.code, ErrorCode::PluginOom);
    assert_eq!(init_mt_err.code.exit_code(), 43);
}

#[tokio::test]
async fn test_round7_no_await_microtask_drain_and_cross_call_host_isolation() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("GET"))
        .and(path("/refresh-leak"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"leaked\":true}"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/slow-5s"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .set_body_string("{\"slow\":true}"),
        )
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "r7_iso:acct_a".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("ACC_A".to_string()),
            refresh_token: Some("TOK_A".to_string()),
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    creds.insert(
        "r7_iso:acct_b".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("ACC_B".to_string()),
            refresh_token: Some("TOK_B".to_string()),
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });

    let js: &'static str = Box::leak(
        format!(
            r#"
        const BASE = "{uri}";
        let calls = 0;
        const leak = [];
        function fillToOom() {{
            for (let i = 0; i < 100000; i++) {{
                leak.push(new Uint8Array(1024));
            }}
        }}
        export async function match() {{ return null; }}
        export async function okHookAsync() {{
            calls += 1;
            await Promise.resolve();
            return {{ alive: true, calls }};
        }}
        export async function noAwaitMicrotaskOom() {{
            calls += 1;
            queueMicrotask(() => {{ fillToOom(); }});
            return {{ ok: true }};
        }}
        export async function noAwaitMicrotaskLoop() {{
            calls += 1;
            queueMicrotask(() => {{ while (true) {{}} }});
            return {{ ok: true }};
        }}
        export async function noAwaitMicrotaskError() {{
            calls += 1;
            queueMicrotask(() => {{ throw new Error("residual"); }});
            return {{ ok: true }};
        }}
        export async function syncThrowMicrotaskError() {{
            calls += 1;
            queueMicrotask(() => {{ throw new Error("residual-sync"); }});
            throw new Error("sync boom");
        }}
        export async function syncThrowMicrotaskOom() {{
            calls += 1;
            queueMicrotask(() => {{ fillToOom(); }});
            throw new Error("sync boom");
        }}
        export async function leakUnawaitedHostCalls() {{
            host.kv.set("leaked", "from_a");
            host.http({{
                method: "GET",
                url: BASE + "/refresh-leak",
                authMode: "refresh_token_inject",
                headers: {{ "X-Tok": "${{HOST_REFRESH_TOKEN}}" }},
            }});
            queueMicrotask(() => {{
                host.kv.set("leaked_mt", "1");
                host.http({{
                    method: "GET",
                    url: BASE + "/refresh-leak",
                    authMode: "refresh_token_inject",
                    headers: {{ "X-Tok": "${{HOST_REFRESH_TOKEN}}" }},
                }});
            }});
            return {{ ok: true }};
        }}
        export async function leakOnMicrotaskError() {{
            host.kv.set("leaked_err", "from_a");
            host.http({{
                method: "GET",
                url: BASE + "/refresh-leak",
                authMode: "refresh_token_inject",
                headers: {{ "X-Tok": "${{HOST_REFRESH_TOKEN}}" }},
            }});
            queueMicrotask(() => {{
                host.kv.set("leaked_err_mt", "1");
                host.http({{
                    method: "GET",
                    url: BASE + "/refresh-leak",
                    authMode: "refresh_token_inject",
                    headers: {{ "X-Tok": "${{HOST_REFRESH_TOKEN}}" }},
                }});
            }});
            queueMicrotask(() => {{ throw new Error("early exit"); }});
            await Promise.resolve();
            return {{ unreachable: true }};
        }}
        export async function raceSlowHttp() {{
            return await Promise.race([
                host.http({{ method: "GET", url: BASE + "/slow-5s" }}),
                Promise.resolve({{ fast: true }}),
            ]);
        }}
        export async function refreshAuth() {{
            await Promise.resolve();
            return {{
                ok: true,
                check: (await host.kv.get("check")) ?? null,
                leaked: (await host.kv.get("leaked")) ?? null,
                leakedMt: (await host.kv.get("leaked_mt")) ?? null,
                leakedErr: (await host.kv.get("leaked_err")) ?? null,
                leakedErrMt: (await host.kv.get("leaked_err_mt")) ?? null,
            }};
        }}
    "#
        )
        .into_boxed_str(),
    );
    let m: &'static str = Box::leak(
        make_manifest(
            "r7_iso",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"bearer"}),
            js,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::with_timeout(
        dir.path(),
        db,
        prim.clone(),
        &[BuiltinPluginBundle {
            id: "r7_iso",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    let call = |hook: &str| PluginHookRequest {
        provider_id: "r7_iso".to_string(),
        hook: hook.to_string(),
        account_id: None,
        payload: serde_json::json!({}),
        allow_refresh_token_inject: false,
        is_auth_hook: false,
    };

    // P1-1a: no-await returning hook queuing microtask OOM -> 43 immediately + rebuild.
    assert_eq!(
        mgr.invoke_hook(call("okHookAsync")).await.unwrap()["calls"],
        1
    );
    let oom_err = mgr
        .invoke_hook(call("noAwaitMicrotaskOom"))
        .await
        .unwrap_err();
    assert_eq!(oom_err.code, ErrorCode::PluginOom);
    assert_eq!(oom_err.code.exit_code(), 43);
    assert_eq!(
        mgr.invoke_hook(call("okHookAsync")).await.unwrap()["calls"],
        1,
        "worker must be rebuilt after noAwaitMicrotaskOom"
    );

    // P1-1b: no-await returning hook queuing ordinary throwing microtask -> returns ok, worker stays alive.
    assert_eq!(
        mgr.invoke_hook(call("noAwaitMicrotaskError"))
            .await
            .unwrap()["ok"],
        true
    );
    let after_no_await_err = mgr.invoke_hook(call("okHookAsync")).await.unwrap();
    assert_eq!(after_no_await_err["alive"], true);
    assert_eq!(
        after_no_await_err["calls"], 3,
        "no-await residual throwing microtask must be drained without poisoning worker"
    );

    // P1-1c: sync-throwing hook queuing ordinary throwing microtask -> 40, worker stays alive.
    let sync_err = mgr
        .invoke_hook(call("syncThrowMicrotaskError"))
        .await
        .unwrap_err();
    assert_eq!(sync_err.code, ErrorCode::PluginManifestInvalid);
    let after_sync_err = mgr.invoke_hook(call("okHookAsync")).await.unwrap();
    assert_eq!(after_sync_err["alive"], true);
    assert_eq!(
        after_sync_err["calls"], 5,
        "sync-throw residual throwing microtask must be drained without poisoning worker"
    );

    // P1-1d: sync-throwing hook queuing microtask OOM -> 43 wins over sync throw + rebuild.
    let sync_oom = mgr
        .invoke_hook(call("syncThrowMicrotaskOom"))
        .await
        .unwrap_err();
    assert_eq!(sync_oom.code, ErrorCode::PluginOom);
    assert_eq!(sync_oom.code.exit_code(), 43);
    assert_eq!(
        mgr.invoke_hook(call("okHookAsync")).await.unwrap()["calls"],
        1,
        "worker must be rebuilt after syncThrowMicrotaskOom"
    );

    // P1-1e: no-await returning hook queuing microtask infinite loop -> 42 immediately + rebuild.
    let to_dir = TempDir::new().unwrap();
    let to_db = Arc::new(StateDb::open(to_dir.path()).unwrap());
    let to_mgr = PluginManager::with_timeout(
        to_dir.path(),
        to_db,
        prim.clone(),
        &[BuiltinPluginBundle {
            id: "r7_iso",
            manifest_json: m,
            plugin_js: js,
        }],
        Duration::from_millis(500),
    )
    .await
    .unwrap();
    assert_eq!(
        to_mgr.invoke_hook(call("okHookAsync")).await.unwrap()["calls"],
        1
    );
    let loop_err = to_mgr
        .invoke_hook(call("noAwaitMicrotaskLoop"))
        .await
        .unwrap_err();
    assert_eq!(loop_err.code, ErrorCode::PluginTimeout);
    assert_eq!(loop_err.code.exit_code(), 42);
    assert_eq!(
        to_mgr.invoke_hook(call("okHookAsync")).await.unwrap()["calls"],
        1,
        "worker must be rebuilt after noAwaitMicrotaskLoop timeout"
    );

    // P1-2a: unawaited host.kv.set + host.http(refresh_token_inject) from acct_a (both direct
    // and queued in microtask) must never leak into acct_b's refreshAuth hook.
    assert_eq!(
        mgr.invoke_hook(PluginHookRequest {
            provider_id: "r7_iso".to_string(),
            hook: "leakUnawaitedHostCalls".to_string(),
            account_id: Some("acct_a".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap()["ok"],
        true
    );
    let acct_b_res = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "r7_iso".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("acct_b".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(acct_b_res["ok"], true);
    assert!(acct_b_res["leaked"].is_null());
    assert!(acct_b_res["leakedMt"].is_null());

    // P1-2b: early exit via throwing microtask while holding unawaited host.* calls must not leak.
    let early_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "r7_iso".to_string(),
            hook: "leakOnMicrotaskError".to_string(),
            account_id: Some("acct_a".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(early_err.code, ErrorCode::PluginManifestInvalid);
    let acct_b_res2 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "r7_iso".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("acct_b".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(acct_b_res2["ok"], true);
    assert!(acct_b_res2["leakedErr"].is_null());
    assert!(acct_b_res2["leakedErrMt"].is_null());

    {
        let kv = prim.kv.read().unwrap();
        for key in ["leaked", "leaked_mt", "leaked_err", "leaked_err_mt"] {
            assert!(
                !kv.contains_key(&format!("r7_iso:acct_b:{key}")),
                "acct_b KV leaked key {key}: {kv:?}"
            );
        }
        for key in ["leaked_mt", "leaked_err_mt"] {
            assert!(
                !kv.contains_key(&format!("r7_iso:acct_a:{key}")),
                "residual microtask wrote key {key} to acct_a: {kv:?}"
            );
        }
    }

    let leak_hits = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/refresh-leak")
        .count();
    assert_eq!(leak_hits, 0, "/refresh-leak must never receive any request");

    // P1-2c: abandoned slow 5s host.http in Promise.race cancels promptly without blocking next call.
    let race_start = std::time::Instant::now();
    let race_out = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "r7_iso".to_string(),
            hook: "raceSlowHttp".to_string(),
            account_id: Some("acct_a".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    let race_elapsed = race_start.elapsed();
    assert_eq!(race_out["fast"], true);
    assert!(
        race_elapsed < Duration::from_secs(2),
        "Promise.race must abort abandoned slow host.http promptly, took {race_elapsed:?}"
    );
    let follow_start = std::time::Instant::now();
    let follow_out = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "r7_iso".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("acct_b".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(follow_out["ok"], true);
    assert!(
        follow_start.elapsed() < Duration::from_secs(2),
        "follow-up call on acct_b must not stall behind cancelled slow request"
    );

    // P1-2d: module init microtask calling host.kv.set is drained before first hook runs.
    let init_host_js = r#"
        queueMicrotask(() => { host.kv.set("init_leaked", "1"); });
        export async function match() { return null; }
        export async function refreshAuth() {
            await Promise.resolve();
            return { ok: true, leaked: (await host.kv.get("init_leaked")) ?? null };
        }
    "#;
    let init_host_m = make_manifest(
        "r7_init_iso",
        "1.0.0",
        &["127.0.0.1"],
        &["127.0.0.1"],
        serde_json::json!({"mode":"bearer"}),
        init_host_js,
    );
    let init_host_zip = dir.path().join("r7_init_iso.zip");
    make_zip(
        &init_host_zip,
        &[
            ("manifest.json", init_host_m.as_bytes()),
            ("plugin.js", init_host_js.as_bytes()),
        ],
    );
    mgr.install_plugin(&init_host_zip).await.unwrap();
    let init_after = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "r7_init_iso".to_string(),
            hook: "refreshAuth".to_string(),
            account_id: Some("acct_b".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(init_after["ok"], true);
    assert!(init_after["leaked"].is_null());
    {
        let kv = prim.kv.read().unwrap();
        assert!(!kv.contains_key("r7_init_iso:acct_b:init_leaked"));
        assert!(!kv.contains_key("r7_init_iso:__default__:init_leaked"));
    }
}

#[tokio::test]
async fn test_live_batch1_sleep_crypto_and_auth_redirect_policy() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let port = server.address().port();
    let uri = server.uri();

    // Same allowedAuthDomains redirect (`127.0.0.1 -> 127.0.0.1`) retains managed Bearer credential.
    Mock::given(method("GET"))
        .and(path("/auth-hop1"))
        .and(header("authorization", "Bearer live-secret"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/auth-hop2"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth-hop2"))
        .and(header("authorization", "Bearer live-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_string("AUTH_RETAINED"))
        .mount(&server)
        .await;

    // Redirect out of allowedAuthDomains (`127.0.0.1 -> localhost`) strips managed Bearer credential.
    let non_auth_url = format!("http://localhost:{port}/non-auth-hop2");
    Mock::given(method("GET"))
        .and(path("/auth-to-other"))
        .and(header("authorization", "Bearer live-secret"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", non_auth_url.as_str()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/non-auth-hop2"))
        .and(header("authorization", "Bearer live-secret"))
        .respond_with(ResponseTemplate::new(500).set_body_string("LEAKED_NON_AUTH"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/non-auth-hop2"))
        .respond_with(ResponseTemplate::new(200).set_body_string("STRIPPED_OK"))
        .mount(&server)
        .await;

    // query_token redirect keeping the query string must not duplicate `?tok=`.
    let q_redir = format!("http://127.0.0.1:{port}/q-hop2?tok=qt-live");
    Mock::given(method("GET"))
        .and(path("/q-hop1"))
        .and(query_param("tok", "qt-live"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", q_redir.as_str()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/q-hop2"))
        .respond_with(ResponseTemplate::new(200).set_body_string("Q_OK"))
        .mount(&server)
        .await;

    let js_ok: &'static str = Box::leak(
        format!(
            r#"
            export async function match() {{ return null; }}
            export async function testPrimitives() {{
                const t0 = Date.now();
                await host.sleep(45);
                const elapsed = Date.now() - t0;
                const utf8Ok = host.crypto.hexToUtf8("e4b8ade69687e69687e4bbb6e5908d2e7a6970");
                const utf8BadHex = host.crypto.hexToUtf8("zz");
                const utf8BadSeq = host.crypto.hexToUtf8("fffe");
                const rMin = host.crypto.randomHex(0);
                const rNeg = host.crypto.randomHex(-5);
                const r16a = host.crypto.randomHex(16);
                const r16b = host.crypto.randomHex(16);
                const rMax = host.crypto.randomHex(100);
                const retained = await host.http({{
                    method: "GET",
                    url: "{uri}/auth-hop1",
                    authMode: "account_default",
                    followRedirects: true
                }});
                const stripped = await host.http({{
                    method: "GET",
                    url: "{uri}/auth-to-other",
                    authMode: "account_default",
                    followRedirects: true
                }});
                return {{
                    elapsed, utf8Ok, utf8BadHex, utf8BadSeq,
                    rMin, rNeg, r16a, r16b, rMax,
                    retainedBody: retained.bodyText,
                    strippedBody: stripped.bodyText,
                }};
            }}
            export async function sleepTooLong() {{
                await host.sleep(5000);
                return "should_not_finish";
            }}
        "#
        )
        .into_boxed_str(),
    );
    let m_ok: &'static str = Box::leak(
        make_manifest(
            "batch1_p",
            "1.0.0",
            &["127.0.0.1", "localhost"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"bearer"}),
            js_ok,
        )
        .into_boxed_str(),
    );

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "batch1_p:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("live-secret".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let mgr = PluginManager::with_timeout(
        dir.path(),
        db.clone(),
        prim.clone(),
        &[BuiltinPluginBundle {
            id: "batch1_p",
            manifest_json: m_ok,
            plugin_js: js_ok,
        }],
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let res = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "batch1_p".to_string(),
            hook: "testPrimitives".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert!(res["elapsed"].as_i64().unwrap_or(0) >= 20);
    assert_eq!(res["utf8Ok"], "中文文件名.zip");
    assert_eq!(res["utf8BadHex"], "");
    assert_eq!(res["utf8BadSeq"], "");
    assert_eq!(res["rMin"].as_str().unwrap().len(), 2);
    assert_eq!(res["rNeg"].as_str().unwrap().len(), 2);
    let r16a = res["r16a"].as_str().unwrap();
    let r16b = res["r16b"].as_str().unwrap();
    assert_eq!(r16a.len(), 32);
    assert_eq!(r16b.len(), 32);
    assert!(
        r16a.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_ne!(r16a, r16b);
    assert_eq!(res["rMax"].as_str().unwrap().len(), 128);
    assert_eq!(res["retainedBody"], "AUTH_RETAINED");
    assert_eq!(res["strippedBody"], "STRIPPED_OK");

    // Sleeping beyond the active hook deadline terminates promptly with PluginTimeout(42).
    let short_mgr = PluginManager::with_timeout(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "batch1_p",
            manifest_json: m_ok,
            plugin_js: js_ok,
        }],
        Duration::from_millis(250),
    )
    .await
    .unwrap();
    let t_start = std::time::Instant::now();
    let err = short_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "batch1_p".to_string(),
            hook: "sleepTooLong".to_string(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginTimeout);
    assert!(t_start.elapsed() < Duration::from_secs(2));

    // Verify query_token redirect does not duplicate the query parameter.
    let js_q2: &'static str = Box::leak(
        format!(
            r#"
            export async function match() {{ return null; }}
            export async function run() {{
                return await host.http({{
                    method: "GET",
                    url: "{uri}/q-hop1",
                    authMode: "account_default",
                    followRedirects: true
                }});
            }}
        "#
        )
        .into_boxed_str(),
    );
    let m_q2: &'static str = Box::leak(
        make_manifest(
            "batch1_q",
            "1.0.0",
            &["127.0.0.1"],
            &["127.0.0.1"],
            serde_json::json!({"mode":"query_token","queryParam":"tok"}),
            js_q2,
        )
        .into_boxed_str(),
    );
    let dir2 = TempDir::new().unwrap();
    let db2 = Arc::new(StateDb::open(dir2.path()).unwrap());
    let mut creds2 = BTreeMap::new();
    creds2.insert(
        "batch1_q:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("qt-live".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim2 = Arc::new(MockHostPrimitives {
        creds: RwLock::new(creds2),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let mgr2 = PluginManager::new(
        dir2.path(),
        db2,
        prim2,
        &[BuiltinPluginBundle {
            id: "batch1_q",
            manifest_json: m_q2,
            plugin_js: js_q2,
        }],
    )
    .await
    .unwrap();
    let q_out = mgr2
        .invoke_hook(PluginHookRequest {
            provider_id: "batch1_q".to_string(),
            hook: "run".to_string(),
            account_id: Some("a1".to_string()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(q_out["status"], 200);
    let reqs = server.received_requests().await.unwrap();
    let hop2_req = reqs
        .iter()
        .find(|r| r.url.path() == "/q-hop2")
        .expect("q-hop2 request expected");
    let tok_count = hop2_req
        .url
        .query_pairs()
        .filter(|(k, _)| k.eq_ignore_ascii_case("tok"))
        .count();
    assert_eq!(
        tok_count, 1,
        "query_token must not duplicate tok on redirect"
    );

    // Verify long-hook timeout scaling preserves custom short timeouts.
    use loomi_dl_plugin::sandbox::{
        PLUGIN_CALL_TIMEOUT, PLUGIN_LONG_HOOK_TIMEOUT, effective_hook_timeout,
    };
    assert_eq!(
        effective_hook_timeout(PLUGIN_CALL_TIMEOUT, "loginQrPoll"),
        PLUGIN_LONG_HOOK_TIMEOUT
    );
    assert_eq!(
        effective_hook_timeout(PLUGIN_CALL_TIMEOUT, "executeStaging"),
        PLUGIN_LONG_HOOK_TIMEOUT
    );
    assert_eq!(
        effective_hook_timeout(PLUGIN_CALL_TIMEOUT, "openShare"),
        PLUGIN_CALL_TIMEOUT
    );
    assert_eq!(
        effective_hook_timeout(Duration::from_millis(250), "loginQrPoll"),
        Duration::from_millis(250)
    );
}

fn primitive_sandbox(js: &str) -> loomi_dl_plugin::PluginSandbox {
    let manifest = make_manifest(
        "primitive",
        "1.0.0",
        &["127.0.0.1"],
        &["127.0.0.1"],
        serde_json::json!({"mode":"bearer","protectedCookieNames":["accountToken"]}),
        js,
    );
    let host = MockHostPrimitives {
        creds: RwLock::new(BTreeMap::from([(
            "primitive:a".into(),
            AccountCredentials {
                access_token: Some("guest-secret".into()),
                cookies: Some("accountToken=guest-secret".into()),
                refresh_token: None,
                expires_at: None,
                extra: BTreeMap::new(),
            },
        )])),
        kv: Default::default(),
        allow_loopback: true,
    };
    loomi_dl_plugin::PluginSandbox::new(
        Arc::new(serde_json::from_str(&manifest).unwrap()),
        js.into(),
        Arc::new(host),
    )
}

#[tokio::test]
async fn test_f1_1_secp256k1_rfc6979_sha256_template_and_bearer_cookie_co_inject() {
    init_crypto_provider();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer guest-secret"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let sandbox = primitive_sandbox(
        r#"
    export async function run(req){
        const c = host.crypto, key = "0".repeat(63)+"1";
        if(req.url) await host.http({method:"GET",url:req.url,authMode:"account_default",headers:{Cookie:"accountToken=bad; lang=en"}});
        return {trimmed:c.secp256k1PublicKey(" "+key+" "),plain:c.sha256Template("plain"),
          pk:c.secp256k1PublicKey(key),sig:c.secp256k1Sign(key,"Satoshi Nakamoto"),
          invalid:[c.secp256k1Sign("0".repeat(64),""),c.secp256k1PublicKey("x"),c.secp256k1Sign(null,"")],
          hash:c.sha256Template("p::${HOST_ACCESS_TOKEN}::s")};
    }"#,
    );
    let result = sandbox
        .invoke(
            "run",
            serde_json::json!({"url":server.uri()}),
            Some("a".into()),
            false,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        result["pk"],
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    );
    assert_eq!(
        result["sig"],
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d82442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e501"
    );
    let signed = hex::decode(result["sig"].as_str().unwrap()).unwrap();
    let recovered = k256::ecdsa::VerifyingKey::recover_from_prehash(
        &Sha256::digest(b"Satoshi Nakamoto"),
        &k256::ecdsa::Signature::from_slice(&signed[..64]).unwrap(),
        k256::ecdsa::RecoveryId::from_byte(signed[64]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex::encode(recovered.to_sec1_point(false).as_bytes()),
        result["pk"]
    );
    assert_eq!(result["invalid"], serde_json::json!(["", "", ""]));
    assert_eq!(result["trimmed"], result["pk"]);
    assert_eq!(result["plain"], "");
    assert_eq!(result["hash"], sha256_hex("p::guest-secret::s"));
    assert!(!result.to_string().contains("guest-secret"));
    let requests = server.received_requests().await.unwrap();
    let cookie = requests[0].headers["cookie"].to_str().unwrap();
    assert!(
        cookie.contains("accountToken=guest-secret")
            && cookie.contains("lang=en")
            && !cookie.contains("bad")
    );
    assert_eq!(
        sandbox
            .invoke("run", serde_json::json!({}), None, false, false)
            .await
            .unwrap()["hash"],
        ""
    );
}

#[tokio::test]
async fn test_f1_2_eval_pure_isolation_limits_timeout_oom_cancel_and_worker_health() {
    use serde_json::json;
    let sandbox = primitive_sandbox(
        r#"
      export async function run(req){if(req.sleep) await host.sleep(2200);return host.evalPure(req);}
    "#,
    );
    let invoke = |req| sandbox.invoke("run", req, None, false, false);
    let ok = json!({"globals":{"navigator":{"language":"en"}},"script":"var salt=navigator.language+'::'+typeof host","expression":"salt"});
    assert_eq!(
        invoke(ok.clone()).await.unwrap()["valueJson"],
        r#""en::undefined""#
    );
    let mut deep = json!({});
    for _ in 0..17 {
        deep = json!({"a":deep});
    }
    for (req, code) in [
        (json!({"script":"","expression":"1"}), "INVALID_ARGUMENT"),
        (
            json!({"script":" ".repeat(262145),"expression":"1"}),
            "INVALID_ARGUMENT",
        ),
        (
            json!({"script":"1","expression":"1","globals":deep}),
            "INVALID_ARGUMENT",
        ),
        (
            json!({"script":"throw Error()","expression":"1"}),
            "EVAL_ERROR",
        ),
        (
            json!({"script":"new ArrayBuffer(5000000)","expression":"1"}),
            "PLUGIN_OOM",
        ),
        (
            json!({"script":"while(true){}","expression":"1"}),
            "PLUGIN_TIMEOUT",
        ),
    ] {
        let result = tokio::time::timeout(Duration::from_millis(2500), invoke(req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result["code"], code);
    }
    for req in [
        json!({"script":"while(true){}","expression":"1"}),
        json!({"sleep":true}),
    ] {
        let mut queued = Box::pin(invoke(ok.clone()));
        {
            let mut active = Box::pin(invoke(req));
            tokio::select! {
                biased;
                res = &mut active => panic!("hook finished before cancellation: {res:?}"),
                res = &mut queued => panic!("queue overtook active hook: {res:?}"),
                _ = tokio::time::sleep(Duration::from_millis(80)) => {}
            }
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(400), queued)
                .await
                .unwrap()
                .unwrap()["ok"],
            true
        );
    }
}

#[tokio::test]
async fn test_round8_match_and_transfer_share_one_plugin_heap_budget() {
    let sandbox = primitive_sandbox(
        r#"
        let retained;
        export async function openShare() {
            retained = new Uint8Array(18 * 1024 * 1024);
            return retained.length;
        }
        export async function match() {
            return new Uint8Array(16 * 1024 * 1024).length;
        }
        export async function release() {
            const count = retained.length;
            retained = undefined;
            return count;
        }
    "#,
    );
    let invoke = |hook| sandbox.invoke(hook, serde_json::json!({}), None, false, false);
    assert_eq!(invoke("openShare").await.unwrap(), 18 * 1024 * 1024);
    assert_eq!(
        invoke("match").await.unwrap_err().code,
        ErrorCode::PluginOom
    );
    assert_eq!(invoke("release").await.unwrap(), 18 * 1024 * 1024);
    assert_eq!(invoke("match").await.unwrap(), 16 * 1024 * 1024);
}

#[tokio::test]
async fn test_round8_match_during_staging_and_queued_timeout_keep_the_worker_healthy() {
    use serde_json::json;
    let dir = TempDir::new().unwrap();
    let host = Arc::new(MockHostPrimitives {
        creds: Default::default(),
        kv: Default::default(),
        allow_loopback: true,
    });
    let js = r#"
        let state = 0;
        export async function executeStaging() {
            state++;
            await host.kv.set("staging", "active");
            while (await host.kv.get("staging") === "active") await host.sleep(10);
            return state;
        }
        export async function match(req) {
            return req.url === "https://drive.uc.cn/s/example"
                ? {providerId:"uc", shareId:"example", accessCodeHint:null} : null;
        }
        export async function probe() { return ++state; }
    "#;
    let manifest = make_manifest("uc", "1.0.0", &["uc.cn"], &[], json!({"mode":"none"}), js);
    let mgr = PluginManager::new(
        dir.path(),
        Arc::new(StateDb::open(dir.path()).unwrap()),
        host.clone(),
        &[BuiltinPluginBundle {
            id: "uc",
            manifest_json: Box::leak(manifest.into_boxed_str()),
            plugin_js: js,
        }],
    )
    .await
    .unwrap();
    let request = |hook: &str| PluginHookRequest {
        provider_id: "uc".into(),
        hook: hook.into(),
        account_id: None,
        payload: json!({}),
        allow_refresh_token_inject: false,
        is_auth_hook: false,
    };
    let stage = mgr.invoke_hook(request("executeStaging"));
    let concurrent = async {
        tokio::time::timeout(Duration::from_secs(2), async {
            while host.kv.read().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let matched = tokio::time::timeout(
            Duration::from_secs(1),
            mgr.match_url("https://drive.uc.cn/s/example"),
        )
        .await
        .expect("offline match blocked behind executeStaging")
        .unwrap()
        .unwrap();
        assert_eq!(matched.provider_id, "uc");
        assert_eq!(matched.share_id, "example");
        // The production 30 s queue budget expires while UC still has 60 s to finish.
        let queued = mgr.invoke_hook(request("probe")).await.unwrap_err();
        assert_eq!(queued.code, ErrorCode::PluginTimeout);
        host.kv.write().unwrap().clear();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(36), async {
        tokio::join!(stage, concurrent)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), 1);
    assert_eq!(mgr.invoke_hook(request("probe")).await.unwrap(), 2);
    mgr.set_enabled("uc", false).await.unwrap();
    assert!(
        mgr.match_url("https://drive.uc.cn/s/example")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_round7_cancel_with_pending_microtasks_preserves_worker() {
    let sandbox = primitive_sandbox(
        r#"
        let calls = 0, drained = 0;
        export async function run(req) {
            calls++;
            if (req.cancel) {
                Promise.resolve().then(() => { for(let i=0;i<50000;i++) drained++; });
                while (true) {}
            }
            return {calls, drained};
        }
    "#,
    );
    sandbox.warmup().await.unwrap();
    let invoke = |cancel| {
        sandbox.invoke(
            "run",
            serde_json::json!({"cancel":cancel}),
            None,
            false,
            false,
        )
    };
    let mut queued = Box::pin(invoke(false));
    {
        let mut active = Box::pin(invoke(true));
        tokio::select! {
            biased;
            res = &mut active => panic!("hook returned early: {res:?}"),
            res = &mut queued => panic!("queue overtook hook: {res:?}"),
            _ = tokio::time::sleep(Duration::from_millis(80)) => {}
        }
    }
    let result = tokio::time::timeout(Duration::from_millis(500), queued)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, serde_json::json!({"calls":2,"drained":50000}));
}

#[tokio::test]
async fn test_round7_eval_pure_undefined_pollution_and_input_budget() {
    let sandbox = primitive_sandbox(
        r#"
        export function run() {
            const evaluate = globals => host.evalPure({script:"var n=3", expression:"n", globals});
            Array.prototype.includes=()=>false;
            Number.isFinite=()=>true;
            globalThis.TypeError=()=>null;
            return [evaluate(undefined),evaluate({value:Infinity}),evaluate({value:NaN}),
                evaluate({value:undefined}),evaluate({x:"x".repeat(262144)}),
                evaluate({x:"中".repeat(100000)}),host.evalPure({script:"throw Error('private')",expression:"1"})];
        }
    "#,
    );
    let result = sandbox
        .invoke("run", serde_json::json!({}), None, false, false)
        .await
        .unwrap();
    assert_eq!(result[0]["valueJson"], "3");
    for i in 1..6 {
        assert_eq!(result[i]["code"], "INVALID_ARGUMENT");
    }
    assert_eq!(result[6]["code"], "EVAL_ERROR");
    assert_ne!(result[6]["error"], result[6]["code"]);
    assert!(!result[6]["error"].as_str().unwrap().contains("private"));
}

#[tokio::test]
async fn test_base64_decode_utf8_urlsafe_whitespace_gb18030_and_invalid_bytes() {
    let sandbox = primitive_sandbox(
        r#"
        export function run(req) {
            return req.inputs.map(s => host.crypto.base64Decode(s));
        }
    "#,
    );
    // Real GB18030 bytes for {"nick":"表功乗"} where 乗 = 0x81 0x5C (tail byte 0x5C).
    let inputs = serde_json::json!([
        "5L2g5aW9",
        "eyJuaWNrIjoi5Lit5paH5rWL6K-VIn0",
        " 5L2g\r\n5aW9\t ",
        "eyJuaWNrIjoise25poFcIn0=",
        "",
        "   \r\n\t",
        "!!!not-base64!!!",
        "abcde",
        "//4=",
    ]);
    let out = sandbox
        .invoke(
            "run",
            serde_json::json!({ "inputs": inputs }),
            None,
            false,
            false,
        )
        .await
        .unwrap();
    let arr = out.as_array().unwrap();
    assert_eq!(arr[0], "你好");
    assert_eq!(arr[1], "{\"nick\":\"中文测试\"}");
    assert_eq!(arr[2], "你好");
    assert_eq!(arr[3], "{\"nick\":\"表功乗\"}");
    assert_eq!(arr[4], "");
    assert_eq!(arr[5], "");
    assert_eq!(arr[6], "");
    assert_eq!(arr[7], "");
    assert_eq!(arr[8], "");
    for val in arr {
        assert!(!val.as_str().unwrap().contains('\u{FFFD}'));
    }
}

#[test]
fn test_official_plugin_public_keys_format_valid() {
    let parsed =
        loomi_dl_plugin::parse_pubkey_entries(loomi_dl_plugin::OFFICIAL_PLUGIN_PUBLIC_KEYS)
            .expect("OFFICIAL_PLUGIN_PUBLIC_KEYS entries must be valid and match keyId");
    assert_eq!(
        parsed.len(),
        loomi_dl_plugin::OFFICIAL_PLUGIN_PUBLIC_KEYS.len()
    );
}

#[test]
#[ignore]
fn test_release_requires_non_empty_official_public_keys() {
    assert!(
        !loomi_dl_plugin::OFFICIAL_PLUGIN_PUBLIC_KEYS.is_empty(),
        "OFFICIAL_PLUGIN_PUBLIC_KEYS must contain at least one Ed25519 key before release"
    );
    loomi_dl_plugin::parse_pubkey_entries(loomi_dl_plugin::OFFICIAL_PLUGIN_PUBLIC_KEYS)
        .expect("OFFICIAL_PLUGIN_PUBLIC_KEYS entries must be valid and match keyId");
}

#[test]
fn test_strict_semver_and_lowercase_sha256_manifest_validation() {
    use loomi_dl_plugin::PluginManifest;

    let js = b"export async function match(){ return null; }";
    let lower_hash = hex::encode(Sha256::digest(js));
    let upper_hash = lower_hash.to_ascii_uppercase();

    let bad_semver = serde_json::json!({
        "id": "demo",
        "name": "Demo",
        "version": "01.2.3",
        "apiVersion": 1,
        "allowedDomains": ["example.com"],
        "authMethods": ["token"],
        "sha256": lower_hash,
    })
    .to_string();
    assert_eq!(
        PluginManifest::parse_and_validate(&bad_semver, js)
            .unwrap_err()
            .code,
        ErrorCode::PluginManifestInvalid
    );

    let bad_upper = serde_json::json!({
        "id": "demo",
        "name": "Demo",
        "version": "1.2.3",
        "apiVersion": 1,
        "allowedDomains": ["example.com"],
        "authMethods": ["token"],
        "sha256": upper_hash,
    })
    .to_string();
    assert_eq!(
        PluginManifest::parse_and_validate(&bad_upper, js)
            .unwrap_err()
            .code,
        ErrorCode::PluginManifestInvalid
    );

    let ok_manifest = serde_json::json!({
        "id": "demo",
        "name": "Demo",
        "version": "1.2.3-rc.1",
        "apiVersion": 1,
        "allowedDomains": ["example.com"],
        "authMethods": ["token"],
        "sha256": lower_hash,
    })
    .to_string();
    assert!(PluginManifest::parse_and_validate(&ok_manifest, js).is_ok());
}

#[tokio::test]
async fn test_builtin_semver_supersedes_stale_override_on_load_and_reload() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });

    let js_v10: &'static str =
        "export async function match(){return {providerId:'demo',shareId:'b10'};}";
    let m_v10: &'static str = Box::leak(
        make_manifest(
            "demo",
            "1.0.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_v10,
        )
        .into_boxed_str(),
    );

    // Pre-seed stale 0.9.0 override directory and stale DB rollback pointer.
    let override_dir = dir.path().join("plugins").join("demo");
    std::fs::create_dir_all(&override_dir).unwrap();
    let js_v09 = "export async function match(){return {providerId:'demo',shareId:'o09'};}";
    std::fs::write(
        override_dir.join("manifest.json"),
        make_manifest(
            "demo",
            "0.9.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_v09,
        ),
    )
    .unwrap();
    std::fs::write(override_dir.join("plugin.js"), js_v09).unwrap();
    db.upsert_plugin_state(&loomi_dl_core::db::PluginStateRow {
        plugin_id: "demo".to_string(),
        enabled: true,
        active_source: PluginSource::UserOverride,
        active_version: "0.9.0".to_string(),
        prev_backup_target: Some("builtin".to_string()),
        last_error: None,
    })
    .unwrap();

    // Also place a broken third-party directory to confirm empty sha256 on failed_plugin_view.
    let broken_dir = dir.path().join("plugins").join("broken_tp");
    std::fs::create_dir_all(&broken_dir).unwrap();
    std::fs::write(broken_dir.join("manifest.json"), "{bad json").unwrap();
    std::fs::write(
        broken_dir.join("plugin.js"),
        "export async function match(){return null;}",
    )
    .unwrap();

    let mgr = PluginManager::new(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "demo",
            manifest_json: m_v10,
            plugin_js: js_v10,
        }],
    )
    .await
    .unwrap();

    let view = mgr.get_plugin("demo").await.unwrap().unwrap();
    assert_eq!(view.source, PluginSource::Builtin);
    assert_eq!(view.version, "1.0.0");
    assert_eq!(view.builtin_version.as_deref(), Some("1.0.0"));
    assert_eq!(view.sha256, sha256_hex(js_v10));
    assert!(!view.can_rollback);
    assert_eq!(view.prev_version, None);
    assert!(
        override_dir.is_dir(),
        "stale override directory must be preserved"
    );
    assert_eq!(
        mgr.match_url("https://example.com/x")
            .await
            .unwrap()
            .unwrap()
            .share_id,
        "b10"
    );

    let broken = mgr.get_plugin("broken_tp").await.unwrap().unwrap();
    assert_eq!(broken.sha256, "");
    assert_eq!(broken.builtin_version, None);

    // Reload with stale 0.9.0 on disk keeps Builtin 1.0.0 in reloaded[] (not failed[]).
    let rel1 = mgr.reload_plugins(Some("demo")).await.unwrap();
    assert!(rel1.failed.is_empty());
    assert_eq!(rel1.reloaded.len(), 1);
    assert_eq!(rel1.reloaded[0].source, PluginSource::Builtin);
    assert_eq!(rel1.reloaded[0].version, "1.0.0");
    assert!(!rel1.reloaded[0].can_rollback);
    assert_eq!(rel1.reloaded[0].prev_version, None);

    // Upgrade disk override to 1.1.0 -> reload switches to UserOverride with builtin_version = 1.0.0.
    let js_v11 = "export async function match(){return {providerId:'demo',shareId:'o11'};}";
    std::fs::write(
        override_dir.join("manifest.json"),
        make_manifest(
            "demo",
            "1.1.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_v11,
        ),
    )
    .unwrap();
    std::fs::write(override_dir.join("plugin.js"), js_v11).unwrap();
    let rel2 = mgr.reload_plugins(Some("demo")).await.unwrap();
    assert!(rel2.failed.is_empty());
    assert_eq!(rel2.reloaded[0].source, PluginSource::UserOverride);
    assert_eq!(rel2.reloaded[0].version, "1.1.0");
    assert_eq!(rel2.reloaded[0].builtin_version.as_deref(), Some("1.0.0"));
    assert!(rel2.reloaded[0].can_rollback);
    assert_eq!(rel2.reloaded[0].prev_version.as_deref(), Some("builtin"));

    // Downgrade disk override back to 0.9.0 -> reload switches back to Builtin 1.0.0 with no rollback target.
    std::fs::write(
        override_dir.join("manifest.json"),
        make_manifest(
            "demo",
            "0.9.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_v09,
        ),
    )
    .unwrap();
    std::fs::write(override_dir.join("plugin.js"), js_v09).unwrap();
    let rel3 = mgr.reload_plugins(Some("demo")).await.unwrap();
    assert!(rel3.failed.is_empty());
    assert_eq!(rel3.reloaded.len(), 1);
    assert_eq!(rel3.reloaded[0].source, PluginSource::Builtin);
    assert_eq!(rel3.reloaded[0].version, "1.0.0");
    assert!(!rel3.reloaded[0].can_rollback);
    assert_eq!(rel3.reloaded[0].prev_version, None);
}

static TEST_PUBKEY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvVarGuard(&'static str);
impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        unsafe {
            std::env::remove_var(self.0);
        }
    }
}

fn gen_test_keypair() -> (ring::signature::Ed25519KeyPair, String, String) {
    use base64::Engine;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let key_id = loomi_dl_plugin::compute_key_id(pub_bytes);
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(pub_bytes);
    (kp, key_id, pub_b64)
}

fn build_plugin_zip_bytes(id: &str, version: &str, js: &str) -> (Vec<u8>, String, String) {
    let js_sha = sha256_hex(js);
    let manifest = make_manifest(
        id,
        version,
        &["example.com"],
        &[],
        serde_json::json!({"mode":"none"}),
        js,
    );
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        zw.start_file("manifest.json", opts).unwrap();
        zw.write_all(manifest.as_bytes()).unwrap();
        zw.start_file("plugin.js", opts).unwrap();
        zw.write_all(js.as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    let zip_bytes = buf.into_inner();
    let zip_sha = hex::encode(Sha256::digest(&zip_bytes));
    (zip_bytes, js_sha, zip_sha)
}

fn sign_registry(
    kp: &ring::signature::Ed25519KeyPair,
    key_id: &str,
    revision: u64,
    expires_at: &str,
    plugins: Vec<loomi_dl_plugin::RegistryPluginEntry>,
) -> (Vec<u8>, String) {
    let reg = loomi_dl_plugin::SignedRegistry {
        schema_version: 1,
        revision,
        generated_at: chrono::Utc::now().to_rfc3339(),
        expires_at: expires_at.to_string(),
        key_id: key_id.to_string(),
        plugins,
    };
    let bytes = serde_json::to_vec_pretty(&reg).unwrap();
    let sig = kp.sign(&bytes);
    let sig_text = loomi_dl_plugin::format_detached_sig(key_id, sig.as_ref());
    (bytes, sig_text)
}

#[tokio::test]
async fn test_updater_verify_fallback_redaction_tamper_guards_and_state() {
    init_crypto_provider();
    let _env_guard = TEST_PUBKEY_LOCK.lock().await;
    let (kp, key_id, pub_b64) = gen_test_keypair();
    let (other_kp, other_key_id, _) = gen_test_keypair();
    unsafe {
        std::env::set_var(
            "LOOMI_DL_TEST_REGISTRY_PUBKEY",
            format!("{key_id}:{pub_b64}"),
        );
    }
    let _rm = EnvVarGuard("LOOMI_DL_TEST_REGISTRY_PUBKEY");

    let primary = MockServer::start().await;
    let backup = MockServer::start().await;

    let js_alpha = "export async function match(){return {providerId:'alpha',shareId:'a2'};}";
    let (alpha_zip, alpha_js_sha, alpha_zip_sha) =
        build_plugin_zip_bytes("alpha", "2.0.0", js_alpha);
    let js_beta = "export async function match(){return {providerId:'beta',shareId:'b1'};}";
    let (_beta_zip, beta_js_sha, beta_zip_sha) = build_plugin_zip_bytes("beta", "1.0.0", js_beta);
    let js_gamma = "export async function match(){return {providerId:'gamma',shareId:'g2'};}";
    let (_gamma_zip, gamma_js_sha, gamma_zip_sha) =
        build_plugin_zip_bytes("gamma", "2.0.0", js_gamma);

    let future_exp = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let entries = vec![
        loomi_dl_plugin::RegistryPluginEntry {
            id: "alpha".into(),
            name: "Alpha".into(),
            version: "2.0.0".into(),
            api_version: 1,
            min_core_version: "0.1.0".into(),
            plugin_js_sha256: alpha_js_sha,
            zip_sha256: alpha_zip_sha,
            zip_size_bytes: alpha_zip.len() as u64,
            urls: vec![format!("{}/alpha-2.0.0.zip", backup.uri())],
        },
        loomi_dl_plugin::RegistryPluginEntry {
            id: "beta".into(),
            name: "Beta".into(),
            version: "1.0.0".into(),
            api_version: 1,
            min_core_version: "0.1.0".into(),
            plugin_js_sha256: beta_js_sha,
            zip_sha256: beta_zip_sha,
            zip_size_bytes: 128,
            urls: vec![format!("{}/beta-1.0.0.zip", backup.uri())],
        },
        loomi_dl_plugin::RegistryPluginEntry {
            id: "gamma".into(),
            name: "Gamma".into(),
            version: "2.0.0".into(),
            api_version: 1,
            min_core_version: "9.0.0".into(),
            plugin_js_sha256: gamma_js_sha,
            zip_sha256: gamma_zip_sha,
            zip_size_bytes: 128,
            urls: vec![format!("{}/gamma-2.0.0.zip", backup.uri())],
        },
    ];
    let (reg_bytes, sig_text) = sign_registry(&kp, &key_id, 2, &future_exp, entries.clone());

    Mock::given(method("GET"))
        .and(path("/loomi-dl/plugins/registry.json"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&primary)
        .await;
    Mock::given(method("GET"))
        .and(path("/loomi-dl/plugins/registry.json"))
        .and(query_param("token", "secret_tok"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(reg_bytes.clone()))
        .mount(&backup)
        .await;
    Mock::given(method("GET"))
        .and(path("/loomi-dl/plugins/registry.json.sig"))
        .and(query_param("token", "secret_tok"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sig_text.clone()))
        .mount(&backup)
        .await;

    // Query-string derivation helper preserves query and strips fragment.
    assert_eq!(
        loomi_dl_plugin::derive_sig_url(
            "http://127.0.0.1:8080/loomi-dl/plugins/registry.json?token=secret_tok#frag"
        )
        .unwrap(),
        "http://127.0.0.1:8080/loomi-dl/plugins/registry.json.sig?token=secret_tok"
    );

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let js_a1: &'static str =
        "export async function match(){return {providerId:'alpha',shareId:'a1'};}";
    let m_a1: &'static str = Box::leak(
        make_manifest(
            "alpha",
            "1.0.0",
            &["example.com"],
            &[],
            serde_json::json!({"mode":"none"}),
            js_a1,
        )
        .into_boxed_str(),
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        prim,
        &[BuiltinPluginBundle {
            id: "alpha",
            manifest_json: m_a1,
            plugin_js: js_a1,
        }],
    )
    .await
    .unwrap();

    // Check updates falls back from primary 503 to backup with query token, redacts URL, and writes no files.
    let urls = vec![
        format!("{}/loomi-dl/plugins/registry.json", primary.uri()),
        format!(
            "{}/loomi-dl/plugins/registry.json?token=secret_tok",
            backup.uri()
        ),
    ];
    let check = mgr
        .check_plugin_updates(&urls, "0.1.0", tokio_util::sync::CancellationToken::new())
        .await
        .unwrap();
    assert!(!check.registry_url.contains("secret_tok"));
    assert!(
        !dir.path()
            .join("plugins")
            .join(".registry-state.json")
            .exists()
    );
    assert_eq!(check.revision, 2);
    assert_eq!(check.available_count, 2);
    assert_eq!(
        check.items.iter().find(|i| i.id == "alpha").unwrap().status,
        loomi_dl_core::models::PluginUpdateStatus::UpdateAvailable
    );
    assert_eq!(
        check.items.iter().find(|i| i.id == "beta").unwrap().status,
        loomi_dl_core::models::PluginUpdateStatus::NewOfficialAvailable
    );
    assert_eq!(
        check.items.iter().find(|i| i.id == "gamma").unwrap().status,
        loomi_dl_core::models::PluginUpdateStatus::CoreUpgradeRequired
    );

    // Tampered byte, unknown key, mismatched keyId, expired registry all fail with INTEGRITY_CHECK_FAILED(36, retryable=false).
    let trusted = vec![(key_id.clone(), {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD
            .decode(&pub_b64)
            .unwrap();
        let arr: [u8; 32] = b.try_into().unwrap();
        arr
    })];
    let mut tampered = reg_bytes.clone();
    tampered[0] ^= 0x01;
    let err_tampered = loomi_dl_plugin::verify_registry_bytes(
        &tampered,
        &sig_text,
        &trusted,
        chrono::Utc::now(),
        true,
    )
    .unwrap_err();
    assert_eq!(err_tampered.code, ErrorCode::IntegrityCheckFailed);
    assert!(!err_tampered.retryable);

    let (_, untrusted_sig) =
        sign_registry(&other_kp, &other_key_id, 2, &future_exp, entries.clone());
    let err_unknown = loomi_dl_plugin::verify_registry_bytes(
        &reg_bytes,
        &untrusted_sig,
        &trusted,
        chrono::Utc::now(),
        true,
    )
    .unwrap_err();
    assert_eq!(err_unknown.code, ErrorCode::IntegrityCheckFailed);
    assert!(!err_unknown.retryable);

    // Signed by trusted key, but registry JSON claims other_key_id -> keyId mismatch rejected (36).
    let mismatch_reg = loomi_dl_plugin::SignedRegistry {
        schema_version: 1,
        revision: 2,
        generated_at: chrono::Utc::now().to_rfc3339(),
        expires_at: future_exp.clone(),
        key_id: other_key_id,
        plugins: entries.clone(),
    };
    let mismatch_bytes = serde_json::to_vec_pretty(&mismatch_reg).unwrap();
    let mismatch_sig =
        loomi_dl_plugin::format_detached_sig(&key_id, kp.sign(&mismatch_bytes).as_ref());
    let err_mismatch = loomi_dl_plugin::verify_registry_bytes(
        &mismatch_bytes,
        &mismatch_sig,
        &trusted,
        chrono::Utc::now(),
        true,
    )
    .unwrap_err();
    assert_eq!(err_mismatch.code, ErrorCode::IntegrityCheckFailed);
    assert!(!err_mismatch.retryable);

    // Expired > 300s ago -> 36.
    let past_exp = (chrono::Utc::now() - chrono::Duration::minutes(10)).to_rfc3339();
    let (exp_bytes, exp_sig) = sign_registry(&kp, &key_id, 2, &past_exp, entries.clone());
    let err_expired = loomi_dl_plugin::verify_registry_bytes(
        &exp_bytes,
        &exp_sig,
        &trusted,
        chrono::Utc::now(),
        true,
    )
    .unwrap_err();
    assert_eq!(err_expired.code, ErrorCode::IntegrityCheckFailed);
    assert!(!err_expired.retryable);

    // Oversize registry (> 1 MiB) and oversize sig (> 4 KiB) rejected.
    let oversized = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b' '; 1024 * 1024 + 1]))
        .mount(&oversized)
        .await;
    Mock::given(method("GET"))
        .and(path("/r.json.sig"))
        .respond_with(ResponseTemplate::new(200).set_body_string(&sig_text))
        .mount(&oversized)
        .await;
    let err_big_reg = mgr
        .check_plugin_updates(
            &[format!("{}/r.json", oversized.uri())],
            "0.1.0",
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_big_reg.code, ErrorCode::UpstreamHttpError);
    assert!(err_big_reg.retryable);

    let big_sig = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(reg_bytes.clone()))
        .mount(&big_sig)
        .await;
    Mock::given(method("GET"))
        .and(path("/r.json.sig"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 4097]))
        .mount(&big_sig)
        .await;
    let err_big_sig = mgr
        .check_plugin_updates(
            &[format!("{}/r.json", big_sig.uri())],
            "0.1.0",
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_big_sig.code, ErrorCode::UpstreamHttpError);
    assert!(err_big_sig.retryable);

    // Anti-rollback check: state revision 5 > remote revision 2 -> 36.
    std::fs::create_dir_all(dir.path().join("plugins")).unwrap();
    loomi_dl_plugin::write_registry_state_atomic(
        &dir.path().join("plugins"),
        &loomi_dl_plugin::RegistryStateFile {
            schema_version: 1,
            last_seen_revision: 5,
            last_checked_at: chrono::Utc::now().to_rfc3339(),
            last_registry_url: format!(
                "{}/loomi-dl/plugins/registry.json?token=secret_tok",
                backup.uri()
            ),
        },
    )
    .unwrap();
    let state_raw =
        std::fs::read_to_string(dir.path().join("plugins").join(".registry-state.json")).unwrap();
    assert!(!state_raw.contains("secret_tok"));
    let err_rb = mgr
        .check_plugin_updates(&urls, "0.1.0", tokio_util::sync::CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err_rb.code, ErrorCode::IntegrityCheckFailed);
    assert!(!err_rb.retryable);

    // Corrupted .registry-state.json -> INVALID_CONFIG(12), file untouched.
    std::fs::write(
        dir.path().join("plugins").join(".registry-state.json"),
        "{not-json",
    )
    .unwrap();
    let err_corrupt = mgr
        .check_plugin_updates(&urls, "0.1.0", tokio_util::sync::CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err_corrupt.code, ErrorCode::InvalidConfig);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("plugins").join(".registry-state.json")).unwrap(),
        "{not-json"
    );
}

#[tokio::test]
async fn test_updater_apply_all_partial_failure_no_downgrade_rollback_and_cancel() {
    init_crypto_provider();
    let _env_guard = TEST_PUBKEY_LOCK.lock().await;
    let (kp, key_id, pub_b64) = gen_test_keypair();
    unsafe {
        std::env::set_var(
            "LOOMI_DL_TEST_REGISTRY_PUBKEY",
            format!("{key_id}:{pub_b64}"),
        );
    }
    let _rm = EnvVarGuard("LOOMI_DL_TEST_REGISTRY_PUBKEY");

    let zip_primary = MockServer::start().await;
    let server = MockServer::start().await;

    let js_a2 = "export async function match(){return {providerId:'alpha',shareId:'a2'};}";
    let (a2_zip, a2_js_sha, a2_zip_sha) = build_plugin_zip_bytes("alpha", "2.0.0", js_a2);
    let js_b1 = "export async function match(){return {providerId:'beta',shareId:'b1'};}";
    let (b1_zip, b1_js_sha, b1_zip_sha) = build_plugin_zip_bytes("beta", "1.0.0", js_b1);
    let js_bad2 = "export async function match(){return {providerId:'badpkg',shareId:'bad2'};}";
    let (bad2_zip, bad2_js_sha, bad2_zip_sha) = build_plugin_zip_bytes("badpkg", "2.0.0", js_bad2);
    let js_dis2 = "export async function match(){return {providerId:'displug',shareId:'d2'};}";
    let (dis2_zip, dis2_js_sha, dis2_zip_sha) = build_plugin_zip_bytes("displug", "2.0.0", js_dis2);
    let js_core2 = "export async function match(){return {providerId:'coreplug',shareId:'c2'};}";
    let (core2_zip, core2_js_sha, core2_zip_sha) =
        build_plugin_zip_bytes("coreplug", "2.0.0", js_core2);

    let future_exp = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let (reg_r2, sig_r2) = sign_registry(
        &kp,
        &key_id,
        2,
        &future_exp,
        vec![
            loomi_dl_plugin::RegistryPluginEntry {
                id: "alpha".into(),
                name: "Alpha".into(),
                version: "2.0.0".into(),
                api_version: 1,
                min_core_version: "0.1.0".into(),
                plugin_js_sha256: a2_js_sha,
                zip_sha256: a2_zip_sha,
                zip_size_bytes: a2_zip.len() as u64,
                urls: vec![
                    format!("{}/alpha-2.0.0.zip", zip_primary.uri()),
                    format!("{}/alpha-2.0.0.zip", server.uri()),
                ],
            },
            loomi_dl_plugin::RegistryPluginEntry {
                id: "beta".into(),
                name: "Beta".into(),
                version: "1.0.0".into(),
                api_version: 1,
                min_core_version: "0.1.0".into(),
                plugin_js_sha256: b1_js_sha,
                zip_sha256: b1_zip_sha,
                zip_size_bytes: b1_zip.len() as u64,
                urls: vec![format!("{}/beta-1.0.0.zip", server.uri())],
            },
            loomi_dl_plugin::RegistryPluginEntry {
                id: "badpkg".into(),
                name: "BadPkg".into(),
                version: "2.0.0".into(),
                api_version: 1,
                min_core_version: "0.1.0".into(),
                plugin_js_sha256: bad2_js_sha,
                zip_sha256: bad2_zip_sha,
                zip_size_bytes: bad2_zip.len() as u64,
                urls: vec![format!("{}/badpkg-2.0.0.zip", server.uri())],
            },
            loomi_dl_plugin::RegistryPluginEntry {
                id: "displug".into(),
                name: "DisPlug".into(),
                version: "2.0.0".into(),
                api_version: 1,
                min_core_version: "0.1.0".into(),
                plugin_js_sha256: dis2_js_sha,
                zip_sha256: dis2_zip_sha,
                zip_size_bytes: dis2_zip.len() as u64,
                urls: vec![format!("{}/displug-2.0.0.zip", server.uri())],
            },
            loomi_dl_plugin::RegistryPluginEntry {
                id: "coreplug".into(),
                name: "CorePlug".into(),
                version: "2.0.0".into(),
                api_version: 1,
                min_core_version: "9.0.0".into(),
                plugin_js_sha256: core2_js_sha,
                zip_sha256: core2_zip_sha,
                zip_size_bytes: core2_zip.len() as u64,
                urls: vec![format!("{}/coreplug-2.0.0.zip", server.uri())],
            },
        ],
    );

    Mock::given(method("GET"))
        .and(path("/alpha-2.0.0.zip"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&zip_primary)
        .await;
    Mock::given(method("GET"))
        .and(path("/registry.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(reg_r2))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/registry.json.sig"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sig_r2))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha-2.0.0.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(a2_zip))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta-1.0.0.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b1_zip))
        .mount(&server)
        .await;
    let mut corrupt_bad2 = bad2_zip;
    corrupt_bad2[0] ^= 0xff;
    Mock::given(method("GET"))
        .and(path("/badpkg-2.0.0.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(corrupt_bad2))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/displug-2.0.0.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(dis2_zip))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/coreplug-2.0.0.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(core2_zip))
        .mount(&server)
        .await;

    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let builtins: Vec<BuiltinPluginBundle> = ["alpha", "badpkg", "displug", "coreplug"]
        .into_iter()
        .map(|id| {
            let js = leak(format!(
                "export async function match(){{return {{providerId:'{id}',shareId:'v1'}};}}"
            ));
            let m = leak(make_manifest(
                id,
                "1.0.0",
                &["example.com"],
                &[],
                serde_json::json!({"mode":"none"}),
                js,
            ));
            BuiltinPluginBundle {
                id,
                manifest_json: m,
                plugin_js: js,
            }
        })
        .collect();

    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let prim = Arc::new(MockHostPrimitives {
        creds: RwLock::new(BTreeMap::new()),
        kv: RwLock::new(BTreeMap::new()),
        allow_loopback: true,
    });
    let mgr = PluginManager::new(dir.path(), db, prim, &builtins)
        .await
        .unwrap();
    mgr.set_enabled("displug", false).await.unwrap();

    let reg_url = vec![format!("{}/registry.json", server.uri())];
    // Invalid argument checks: both empty, both set, invalid id.
    for bad_req in [
        loomi_dl_core::models::PluginUpdateRequest::default(),
        loomi_dl_core::models::PluginUpdateRequest {
            plugin_ids: vec!["alpha".into()],
            all: true,
            registry_urls: None,
        },
        loomi_dl_core::models::PluginUpdateRequest {
            plugin_ids: vec!["../bad".into()],
            all: false,
            registry_urls: None,
        },
    ] {
        let err = mgr
            .update_plugins(
                &bad_req,
                &reg_url,
                "0.1.0",
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    // `--all` updates alpha (primary 503 -> backup ok) & displug (preserves disabled!), does NOT install beta,
    // fails badpkg (INTEGRITY_CHECK_FAILED) & coreplug (PLUGIN_MANIFEST_INVALID).
    let apply_all = mgr
        .update_plugins(
            &loomi_dl_core::models::PluginUpdateRequest {
                plugin_ids: vec![],
                all: true,
                registry_urls: None,
            },
            &reg_url,
            "0.1.0",
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(apply_all.revision, 2);
    let upd_ids: Vec<&str> = apply_all.updated.iter().map(|p| p.id.as_str()).collect();
    assert!(upd_ids.contains(&"alpha") && upd_ids.contains(&"displug"));
    assert!(mgr.get_plugin("beta").await.unwrap().is_none());
    assert!(!mgr.get_plugin("displug").await.unwrap().unwrap().enabled);
    assert_eq!(
        mgr.get_plugin("badpkg").await.unwrap().unwrap().version,
        "1.0.0"
    );
    assert!(
        apply_all
            .failed
            .iter()
            .any(|f| f.id == "badpkg" && f.code == "INTEGRITY_CHECK_FAILED")
    );
    assert!(
        apply_all
            .failed
            .iter()
            .any(|f| f.id == "coreplug" && f.code == "PLUGIN_MANIFEST_INVALID")
    );
    assert!(
        std::fs::read_dir(dir.path().join("plugins"))
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with(".download-")),
        "corrupt zip download temp file must be cleaned up"
    );
    // Rollback alpha to builtin 1.0.0.
    let rb = mgr.rollback_plugin("alpha").await.unwrap();
    assert_eq!(rb.version, "1.0.0");
    assert_eq!(rb.source, PluginSource::Builtin);

    // Explicit IDs with duplicates + new plugin + up_to_date check (no downgrade) + unknown id.
    let apply_ids = mgr
        .update_plugins(
            &loomi_dl_core::models::PluginUpdateRequest {
                plugin_ids: vec![
                    "beta".into(),
                    "beta".into(),
                    "displug".into(),
                    "ghost".into(),
                ],
                all: false,
                registry_urls: None,
            },
            &reg_url,
            "0.1.0",
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(apply_ids.updated.len(), 1);
    assert_eq!(apply_ids.updated[0].id, "beta");
    assert_eq!(apply_ids.skipped, vec!["displug".to_string()]);
    assert_eq!(apply_ids.failed.len(), 1);
    assert_eq!(apply_ids.failed[0].code, "RESOURCE_NOT_FOUND");

    // All-failed batch returns updated=[] skipped=[] failed=[...].
    let all_fail = mgr
        .update_plugins(
            &loomi_dl_core::models::PluginUpdateRequest {
                plugin_ids: vec!["badpkg".into(), "coreplug".into()],
                all: false,
                registry_urls: None,
            },
            &reg_url,
            "0.1.0",
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(all_fail.updated.is_empty());
    assert!(all_fail.skipped.is_empty());
    assert_eq!(all_fail.failed.len(), 2);

    // Cancellation during slow zip download cleans up temp files in <= 500 ms without advancing revision.
    let slow_server = MockServer::start().await;
    let js_s3 = "export async function match(){return {providerId:'slowp',shareId:'s3'};}";
    let (s3_zip, s3_js_sha, s3_zip_sha) = build_plugin_zip_bytes("slowp", "3.0.0", js_s3);
    let (reg_r3, sig_r3) = sign_registry(
        &kp,
        &key_id,
        3,
        &future_exp,
        vec![loomi_dl_plugin::RegistryPluginEntry {
            id: "slowp".into(),
            name: "SlowP".into(),
            version: "3.0.0".into(),
            api_version: 1,
            min_core_version: "0.1.0".into(),
            plugin_js_sha256: s3_js_sha,
            zip_sha256: s3_zip_sha,
            zip_size_bytes: s3_zip.len() as u64,
            urls: vec![format!("{}/slowp-3.0.0.zip", slow_server.uri())],
        }],
    );
    Mock::given(method("GET"))
        .and(path("/registry.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(reg_r3))
        .mount(&slow_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/registry.json.sig"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sig_r3))
        .mount(&slow_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/slowp-3.0.0.zip"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .set_body_bytes(s3_zip),
        )
        .mount(&slow_server)
        .await;

    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel();
    });
    let start = std::time::Instant::now();
    let cancel_err = mgr
        .update_plugins(
            &loomi_dl_core::models::PluginUpdateRequest {
                plugin_ids: vec!["slowp".into()],
                all: false,
                registry_urls: None,
            },
            &[format!("{}/registry.json", slow_server.uri())],
            "0.1.0",
            cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(cancel_err.code, ErrorCode::Interrupted);
    assert!(
        start.elapsed() <= Duration::from_millis(500),
        "cancellation took {:?}",
        start.elapsed()
    );
    assert!(
        std::fs::read_dir(dir.path().join("plugins"))
            .unwrap()
            .flatten()
            .all(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                !n.starts_with(".download-") && !n.starts_with(".staging-")
            })
    );
    let state_after = loomi_dl_plugin::read_registry_state(&dir.path().join("plugins"))
        .unwrap()
        .unwrap();
    assert_eq!(state_after.last_seen_revision, 2);
}
