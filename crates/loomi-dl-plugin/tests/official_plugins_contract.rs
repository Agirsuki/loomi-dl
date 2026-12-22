use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use async_trait::async_trait;
use base64::Engine;
use loomi_dl_core::models::{
    AccountCredentials, AuthMethod, HostPrimitives, PluginAccountContext, PluginHookRequest,
    PluginRuntimeBridge, ProxyConfig,
};
use loomi_dl_core::{ErrorCode, LoomiResult, StateDb, init_crypto_provider};
use loomi_dl_plugin::{BuiltinPluginBundle, PluginManager, PluginManifest};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct TestPrimitives {
    creds: RwLock<BTreeMap<String, AccountCredentials>>,
    kv: RwLock<BTreeMap<String, String>>,
}

#[async_trait]
impl HostPrimitives for TestPrimitives {
    async fn get_account_credentials(
        &self,
        p: &str,
        a: &str,
    ) -> LoomiResult<Option<AccountCredentials>> {
        Ok(self.creds.read().unwrap().get(&format!("{p}:{a}")).cloned())
    }
    async fn get_account_context(&self, p: &str, a: &str) -> LoomiResult<PluginAccountContext> {
        let has = self.creds.read().unwrap().contains_key(&format!("{p}:{a}"));
        Ok(PluginAccountContext {
            account_id: if a.is_empty() {
                None
            } else {
                Some(a.to_string())
            },
            provider_id: p.to_string(),
            has_credentials: has,
            expires_at: None,
            public_meta: if p == "pan123" {
                serde_json::json!({ "isVip": false })
            } else {
                serde_json::json!({ "isVip": false, "spaceFreeBytes": 10_000_000_000u64 })
            },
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
        if matches!(p, "alipan" | "xunlei") && matches!(k, "device_id" | "sig_privkey") {
            assert!(
                self.kv_get(p, a, k).await?.as_deref() != Some(v),
                "redundant {p} {k} write"
            );
        }
        self.kv
            .write()
            .unwrap()
            .insert(format!("{p}:{a}:{k}"), v.to_string());
        Ok(())
    }
    fn allow_loopback_downloads(&self) -> bool {
        true
    }
    fn proxy_config(&self) -> ProxyConfig {
        ProxyConfig::default()
    }
}

struct SequenceResponder {
    hits: Arc<AtomicUsize>,
    responses: Vec<(u16, String)>,
}

impl Respond for SequenceResponder {
    fn respond(&self, _req: &Request) -> ResponseTemplate {
        let idx = self.hits.fetch_add(1, Ordering::AcqRel);
        let chosen = idx.min(self.responses.len() - 1);
        let (status, ref body) = self.responses[chosen];
        ResponseTemplate::new(status).set_body_string(body.clone())
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn leak_str(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn mega_encrypt_ecb(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key.into());
    let mut out = data.to_vec();
    for chunk in out.chunks_exact_mut(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        cipher.encrypt_block((&mut blk).into());
        chunk.copy_from_slice(&blk);
    }
    out
}

fn mega_encrypt_attr(key: &[u8; 16], name: &str) -> String {
    let mut plain = format!("MEGA{}", serde_json::json!({ "n": name })).into_bytes();
    while plain.len() % 16 != 0 {
        plain.push(0);
    }
    let cipher = Aes128::new(key.into());
    let mut prev = [0u8; 16];
    let mut out = Vec::with_capacity(plain.len());
    for chunk in plain.chunks_exact(16) {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        cipher.encrypt_block((&mut blk).into());
        prev = blk;
        out.extend_from_slice(&blk);
    }
    b64url(&out)
}

fn mega_xor_file_key(raw32: &[u8; 32]) -> [u8; 16] {
    let mut k = [0u8; 16];
    for i in 0..16 {
        k[i] = raw32[i] ^ raw32[i + 16];
    }
    k
}

fn build_rewritten_bundle(
    provider_id: &str,
    replacements: &[(&str, &str)],
    mock_host: &str,
) -> BuiltinPluginBundle {
    let dir = repo_root().join("plugins").join(provider_id);
    let mut js = std::fs::read_to_string(dir.join("plugin.js")).unwrap();
    for (from, to) in replacements {
        js = js.replace(from, to);
    }
    let hash = hex::encode(Sha256::digest(js.as_bytes()));
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    manifest["sha256"] = serde_json::json!(hash);
    let mut allowed: Vec<String> = manifest["allowedDomains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    if !allowed.iter().any(|d| d == mock_host) {
        allowed.push(mock_host.to_string());
    }
    manifest["allowedDomains"] = serde_json::json!(allowed);
    if !manifest["allowedAuthDomains"]
        .as_array()
        .unwrap()
        .is_empty()
    {
        let mut auth: Vec<String> = manifest["allowedAuthDomains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        if !auth.iter().any(|d| d == mock_host) {
            auth.push(mock_host.to_string());
        }
        manifest["allowedAuthDomains"] = serde_json::json!(auth);
    }
    BuiltinPluginBundle {
        id: leak_str(provider_id.to_string()),
        manifest_json: leak_str(manifest.to_string()),
        plugin_js: leak_str(js),
    }
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn assert_pan123_signature_query_for(url: &reqwest::Url, platform: &str, app_version: &str) {
    let mut found = false;
    for (k, v) in url.query_pairs() {
        if k.bytes().all(|b| b.is_ascii_digit()) && !k.is_empty() {
            let parts: Vec<&str> = v.split('-').collect();
            if parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                let payload = format!(
                    "{}|{}|{}|{}|{}|{}",
                    parts[0],
                    parts[1],
                    url.path(),
                    platform,
                    app_version,
                    k
                );
                assert_eq!(
                    parts[2],
                    crc32_ieee(payload.as_bytes()).to_string(),
                    "CRC32 checksum mismatch for {platform}|{app_version} in {url}"
                );
                found = true;
                break;
            }
        }
    }
    assert!(
        found,
        "missing IEEE CRC32 signature query param for {platform}|{app_version} in {url}"
    );
}

fn assert_pan123_signature_query(url: &reqwest::Url) {
    let mut found = false;
    for (k, v) in url.query_pairs() {
        if k.bytes().all(|b| b.is_ascii_digit()) && !k.is_empty() {
            let parts: Vec<&str> = v.split('-').collect();
            if parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                found = true;
                break;
            }
        }
    }
    assert!(found, "missing IEEE CRC32 signature query param in {url}");
}

#[test]
fn test_all_thirteen_official_manifests_sha256_and_fields_valid() {
    for id in [
        "baidu",
        "quark",
        "pan123",
        "mega",
        "pikpak",
        "pixeldrain",
        "gofile",
        "mediafire",
        "buzzheavier",
        "uc",
        "lanzou",
        "alipan",
        "xunlei",
    ] {
        let dir = repo_root().join("plugins").join(id);
        let m_str = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        let js_bytes = std::fs::read(dir.join("plugin.js")).unwrap();
        let js_str = std::str::from_utf8(&js_bytes).unwrap();
        let parsed = PluginManifest::parse_and_validate(&m_str, &js_bytes)
            .unwrap_or_else(|e| panic!("official plugin {id} failed manifest check: {e}"));
        assert_eq!(parsed.id, id);
        assert_eq!(parsed.api_version, 1);
        assert_eq!(parsed.sha256, parsed.sha256.to_ascii_lowercase());
        assert_eq!(parsed.sha256.len(), 64);

        let frozen = match id {
            "baidu" => Some("86b6a57c16d1fe172d4cf897fef6ebbe205877da959ff06370a1a2fae24c66ed"),
            "quark" => Some("248bb6b6562a38390cd144a2ad08e66a94afc61f3195394829a75c3bf827143b"),
            "pan123" => Some("7194a14f41e5b2b211c96ea3942d3ce301ca4044d0b5ab0305277f6f69903f9c"),
            "mega" => Some("fb54e9d3c2dbbaaa645a0a5720b2983c28af2cf18040742063cc7992e92cb5c7"),
            "pikpak" => Some("bd314b3e2102467398764a4c669711227b8cbd5254806d0e289d8147ec29feed"),
            _ => None,
        };
        if let Some(expected) = frozen {
            assert_eq!(parsed.sha256, expected);
        }
        match id {
            "mega" => {
                assert!(parsed.allowed_domains.iter().any(|d| d == "mega.io"));
                assert!(parsed.allowed_auth_domains.is_empty());
                assert_eq!(parsed.auth_methods, vec![AuthMethod::None]);
            }
            "quark" => {
                assert!(parsed.allowed_domains.iter().any(|d| d == "uop.quark.cn"));
                assert!(parsed.allowed_domains.iter().any(|d| d == "drive.quark.cn"));
                assert!(
                    parsed
                        .allowed_auth_domains
                        .iter()
                        .any(|d| d == "pds.quark.cn")
                );
                assert!(
                    parsed
                        .allowed_auth_domains
                        .iter()
                        .any(|d| d == "drive.quark.cn")
                );
                assert!(loomi_dl_core::http_engine::host_in_allowlist(
                    "dl-pc-hz.drive.quark.cn",
                    &parsed.allowed_auth_domains
                ));
                assert!(!js_str.contains("/account/qr/token"));
            }
            "baidu" => {
                assert!(parsed.allowed_domains.iter().any(|d| d == "yun.baidu.com"));
                assert!(
                    parsed
                        .allowed_auth_domains
                        .iter()
                        .any(|d| d == "baidupcs.com")
                );
                assert!(!js_str.to_ascii_lowercase().contains("origin=dlna"));
            }
            "pan123" => {
                assert!(parsed.allowed_domains.iter().any(|d| d == "api.123278.com"));
                assert!(parsed.allowed_domains.iter().any(|d| d == "123866.com"));
                assert!(
                    parsed
                        .allowed_auth_domains
                        .iter()
                        .any(|d| d == "api.123278.com")
                );
                assert!(
                    parsed
                        .allowed_auth_domains
                        .iter()
                        .any(|d| d == "login.123pan.com")
                );
                assert!(
                    parsed
                        .allowed_auth_domains
                        .iter()
                        .any(|d| d == "login.123pan.cn")
                );
                assert!(js_str.contains(r#"const API_BASE = "https://api.123278.com";"#));
            }
            "pikpak" => {
                assert!(
                    parsed
                        .allowed_domains
                        .iter()
                        .any(|d| d == "api-drive.mypikpak.net")
                );
                assert!(parsed.auth_methods.contains(&AuthMethod::Token));
                assert!(parsed.auth_methods.contains(&AuthMethod::None));
                assert!(!js_str.contains("loomi-dl"));
                assert!(!js_str.contains("parent_name"));
            }
            "pixeldrain" | "gofile" | "mediafire" | "buzzheavier" | "uc" | "lanzou" | "alipan"
            | "xunlei" => {
                let raw: Value = serde_json::from_str(&m_str).unwrap();
                let (methods, binding) = match id {
                    "pixeldrain" => (json!(["token", "none"]), json!({"mode":"bearer"})),
                    "gofile" => (
                        json!(["token", "none"]),
                        json!({"mode":"bearer","protectedCookieNames":["accountToken"]}),
                    ),
                    "uc" => (
                        json!(["qr", "token"]),
                        json!({"mode":"cookie","protectedCookieNames":["__pus","__puus"]}),
                    ),
                    "alipan" => (json!(["qr", "token"]), json!({"mode":"bearer"})),
                    "xunlei" => (json!(["token"]), json!({"mode":"bearer"})),
                    _ => (json!(["none"]), json!({"mode":"none"})),
                };
                assert_eq!(raw["authMethods"], methods, "{id}");
                assert_eq!(raw["credentialBinding"], binding, "{id}");
                assert!(!parsed.allowed_domains.is_empty());
                assert!(!m_str.contains('*'));
                let forbidden: &[&str] = match id {
                    "alipan" => &[
                        "openapi",
                        "open.aliyundrive",
                        "open.alipan",
                        "openapi.aliyundrive",
                    ],
                    "buzzheavier" => &["fuckingfast.co", "trashbytes.net"],
                    "lanzou" => &["ilanzou.com"],
                    _ => &[],
                };
                for pattern in forbidden {
                    assert!(
                        !m_str.to_ascii_lowercase().contains(pattern),
                        "{id} {pattern}"
                    );
                    assert!(
                        !js_str.to_ascii_lowercase().contains(pattern),
                        "{id} {pattern}"
                    );
                }
            }
            other => panic!("unknown official plugin {other}"),
        }
    }
}

#[tokio::test]
async fn test_mega_2026_attr_cbc_utf8_multi_key_nested_tree_and_link_variants() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    let file_raw32: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_add(0x13));
    let file_key16 = mega_xor_file_key(&file_raw32);
    let file_key_b64 = b64url(&file_raw32);
    let enc_file_at = mega_encrypt_attr(&file_key16, "中文电影.mp4");

    let folder_key: [u8; 16] = [0x55u8; 16];
    let folder_key_b64 = b64url(&folder_key);
    let subdir_key: [u8; 16] = [0x77u8; 16];
    let enc_subdir_k = b64url(&mega_encrypt_ecb(&folder_key, &subdir_key));
    let enc_subdir_a = mega_encrypt_attr(&subdir_key, "子目录");
    let wrong_raw32: [u8; 32] = [0xaa; 32];
    let enc_wrong_k = b64url(&mega_encrypt_ecb(&folder_key, &wrong_raw32));
    let enc_right_k = b64url(&mega_encrypt_ecb(&folder_key, &file_raw32));
    let enc_nested_a = mega_encrypt_attr(&file_key16, "电影.mp4");

    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("\"p\":\"FENC1\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            { "s": 2048, "at": enc_file_at, "g": "https://mega.nz/dl/enc1" }
        ])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("\"a\":\"f\""))
        .and(query_param("n", "F123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([{
            "f": [
                { "h": "sub1", "p": "root", "t": 1, "a": enc_subdir_a, "k": format!("F123:{enc_subdir_k}") },
                { "h": "node1", "p": "sub1", "t": 0, "s": 123, "a": enc_nested_a, "k": format!("other:{enc_wrong_k}/F123:{enc_right_k}") },
                { "h": "node2", "p": "root", "t": 0, "s": 55, "name": "plain.bin", "k": format!("F123:{enc_right_k}") }
            ]
        }])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("\"a\":\"f\""))
        .and(query_param("n", "FNK"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"[{"f":[{"h":"node_nok","p":"root","t":0,"s":123,"name":"nokey.bin"}]}]"#,
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("\"a\":\"g\""))
        .and(body_string_contains("\"n\":\"node1\""))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"[{"g":"https://mega.nz/dl/node1"}]"#),
        )
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle("mega", &[("https://g.api.mega.co.nz", &uri)], "127.0.0.1");
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    // Link variants across mega.nz / mega.co.nz / mega.io.
    for url in [
        format!("https://mega.nz/file/FENC1#{file_key_b64}"),
        format!("https://mega.io/embed/FENC1#{file_key_b64}"),
        format!("https://mega.co.nz/#!FENC1!{file_key_b64}"),
        format!("https://mega.io/folder/F123#{folder_key_b64}/file/node1"),
        format!("https://mega.nz/#F!F123!{folder_key_b64}"),
        "https://mega.nz/#P!protectedpayload".to_string(),
    ] {
        assert_eq!(
            mgr.match_url(&url).await.unwrap().unwrap().provider_id,
            "mega",
            "{url}"
        );
    }

    // Password-protected link returns BAD_ACCESS_CODE(46).
    let prot_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": "https://mega.nz/#P!protectedpayload"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(prot_err.code, ErrorCode::BadAccessCode);

    // Single file decrypts UTF-8 Chinese filename from `at`.
    let opened_file = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": format!("https://mega.io/embed/FENC1#{file_key_b64}")}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(opened_file["entries"][0]["name"], "中文电影.mp4");
    assert_eq!(opened_file["entries"][0]["relPath"], "中文电影.mp4");

    // Folder share decrypts multi-segment `n.k`, folder name, and nested `relPath`.
    let opened_folder = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": format!("https://mega.nz/folder/F123#{folder_key_b64}")}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    let entries = opened_folder["entries"].as_array().unwrap();
    let sub = entries.iter().find(|e| e["entryId"] == "sub1").unwrap();
    assert_eq!(sub["name"], "子目录");
    let n1 = entries.iter().find(|e| e["entryId"] == "node1").unwrap();
    assert_eq!(n1["name"], "电影.mp4");
    assert_eq!(n1["relPath"], "子目录/电影.mp4");
    assert_eq!(
        opened_folder["shareMeta"]["fileKeys"]["node1"]["ivHex"],
        hex::encode(&file_raw32[16..24])
    );
    assert_eq!(
        opened_folder["shareMeta"]["fileKeys"]["node1"]["metaMacHex"],
        hex::encode(&file_raw32[24..32])
    );

    // Sub-target `/file/node1` and `/folder/sub1` filter cleanly.
    let target_file = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": format!("https://mega.io/folder/F123#{folder_key_b64}/file/node1")}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(target_file["entries"].as_array().unwrap().len(), 1);
    assert_eq!(target_file["entries"][0]["relPath"], "电影.mp4");

    let target_dir = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": format!("https://mega.nz/folder/F123#{folder_key_b64}/folder/sub1")}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(target_dir["entries"].as_array().unwrap().len(), 2);

    // resolveSource propagates decrypted file key parameters.
    let resolved = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "resolveSource".into(),
            account_id: None,
            payload: serde_json::json!({"shareId":"F123","entryId":"node1","shareMeta":opened_folder["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(
        resolved["megaCrypto"]["ivHex"],
        hex::encode(&file_raw32[16..24])
    );

    // planDownload declares anonymous direct download with retained_manual cleanup.
    let plan = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "planDownload".into(),
            account_id: None,
            payload: serde_json::json!({"entries":[{"entryId":"node1","sizeBytes":123}]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(plan["needsStaging"], false);
    assert_eq!(plan["allowAnonymous"], true);
    assert_eq!(plan["cleanupMode"], "retained_manual");

    // Missing n.k fails closed with BAD_ACCESS_CODE(46).
    let nok_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": format!("https://mega.nz/folder/FNK#{folder_key_b64}")}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(nok_err.code, ErrorCode::BadAccessCode);

    // listDir filters strictly by parentId (empty -> top-level entries only; "sub1" -> children of sub1).
    let top_ls = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "listDir".into(),
            account_id: None,
            payload: serde_json::json!({"parentId": "", "cachedEntries": opened_folder["entries"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    let top_ids: Vec<&str> = top_ls["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["entryId"].as_str().unwrap())
        .collect();
    assert_eq!(top_ids, vec!["sub1", "node2"]);
    let sub_ls = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "listDir".into(),
            account_id: None,
            payload: serde_json::json!({"parentId": "sub1", "cachedEntries": opened_folder["entries"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    let sub_ids: Vec<&str> = sub_ls["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["entryId"].as_str().unwrap())
        .collect();
    assert_eq!(sub_ids, vec!["node1"]);

    // Top-level bare numeric `/cs` error responses (-4 and -17) map cleanly on both openShare and resolveSource.
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("\"p\":\"FNUM4\""))
        .respond_with(ResponseTemplate::new(200).set_body_string("-4"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("\"p\":\"FNUM17\""))
        .respond_with(ResponseTemplate::new(200).set_body_string("-17"))
        .mount(&server)
        .await;
    let err_num4 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": format!("https://mega.nz/file/FNUM4#{file_key_b64}")}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_num4.code, ErrorCode::ProviderUpstreamChanged);
    assert!(err_num4.message.contains("-4"));
    let err_num17 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "mega".into(),
            hook: "resolveSource".into(),
            account_id: None,
            payload: serde_json::json!({"shareId": "FNUM17", "entryId": "FNUM17", "shareMeta": {"kind": "file"}}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_num17.code, ErrorCode::QuotaExceeded);
}

#[tokio::test]
async fn test_quark_2026_qr_flush_puus_chunked_staging_task_poll_and_triple_cleanup() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    let qr_poll_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/cas/ajax/getTokenForQrcodeLogin"))
        .and(query_param("client_id", "386"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 2000000,
            "data": { "members": { "token": "qk-qr-tok" } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cas/ajax/getServiceTicketByQrcodeToken"))
        .respond_with(SequenceResponder {
            hits: qr_poll_hits,
            responses: vec![
                (200, r#"{"status":50004001}"#.to_string()),
                (
                    200,
                    r#"{"status":2000000,"data":{"members":{"service_ticket":"st-ok"}}}"#
                        .to_string(),
                ),
                (200, r#"{"status":50004002}"#.to_string()),
            ],
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/account/info"))
        .and(query_param("st", "st-ok"))
        .and(query_param("lw", "scan"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "__pus=pus_from_scan; Path=/; HttpOnly")
                .set_body_json(serde_json::json!({ "status": 200, "data": { "uid": "qu1" } })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/auth/pc/flush"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "__puus=puus_flushed; Path=/; HttpOnly")
                .set_body_json(serde_json::json!({ "status": 200, "code": 0 })),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "stoken": "st-share" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/share/sharepage/detail"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0,
            "data": { "is_owner": 1, "list": [{ "fid": "f1", "file_name": "owned.mp4", "dir": false, "size": 99, "share_fid_token": "tok1" }] },
            "metadata": { "_total": 150 }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/1/clouddrive/file"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "fid": "dir-real-fid" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/save"))
        .and(body_string_contains("\"to_pdir_fid\":\"dir-real-fid\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "task_id": "task-save-1" }
        })))
        .mount(&server)
        .await;
    let task_hits = Arc::new(AtomicUsize::new(0));
    let mut batch1_fids: Vec<String> = (0..100).map(|i| format!("sf-{i}")).collect();
    let batch2_fids = vec!["sf-100".to_string()];
    let task_resp_1 =
        serde_json::json!({ "status": 200, "code": 0, "data": { "status": 1 } }).to_string();
    let task_resp_2 = serde_json::json!({
        "status": 200, "code": 0,
        "data": { "status": 2, "save_as": { "save_as_top_fids": batch1_fids } }
    })
    .to_string();
    let task_resp_3 = serde_json::json!({
        "status": 200, "code": 0,
        "data": { "status": 2, "save_as": { "save_as_top_fids": batch2_fids } }
    })
    .to_string();
    batch1_fids.clear();
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/task"))
        .respond_with(SequenceResponder {
            hits: task_hits,
            responses: vec![(200, task_resp_1), (200, task_resp_2), (200, task_resp_3)],
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/file/download"))
        .and(query_param("ve", "2.5.56"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": [{ "download_url": "https://pds.quark.cn/dl/big.mkv" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/file/sort"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "list": [{ "fid": "dir-real-fid", "file_name": "loomi-qb1" }] }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/file/delete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "finish": true }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/member"))
        .and(query_param("fetch_subscribe", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "member_id": 7, "total_capacity": 1000, "use_capacity": 100 }
        })))
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle(
        "quark",
        &[
            ("https://pan.quark.cn", &uri),
            ("https://drive-pc.quark.cn", &uri),
            ("https://uop.quark.cn", &uri),
        ],
        "127.0.0.1",
    );
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "quark:a1".to_string(),
        AccountCredentials {
            cookies: Some("__pus=q1; __puus=p1".to_string()),
            access_token: None,
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim = Arc::new(TestPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
    });
    let mgr = PluginManager::new(dir.path(), db, prim.clone(), &[bundle])
        .await
        .unwrap();

    // match extracts ?pwd=
    let matched = mgr
        .match_url("https://pan.quark.cn/s/abc123?pwd=ab12")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(matched.access_code_hint.as_deref(), Some("ab12"));

    // 5-step QR login + flush __puus
    let qs = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "loginQrStart".into(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(qs["sessionToken"], "qk-qr-tok");
    assert!(
        qs["qrContent"]
            .as_str()
            .unwrap()
            .contains("https://su.quark.cn/4_eMHBJ?token=qk-qr-tok")
    );

    let p1 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "loginQrPoll".into(),
            account_id: None,
            payload: serde_json::json!({"sessionToken":"qk-qr-tok"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(p1["status"], "waiting");
    let p2 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "loginQrPoll".into(),
            account_id: None,
            payload: serde_json::json!({"sessionToken":"qk-qr-tok"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(p2["status"], "completed");
    let cookies = p2["credentials"]["cookies"].as_str().unwrap();
    assert!(cookies.contains("__pus=pus_from_scan"));
    assert!(cookies.contains("__puus=puus_flushed"));
    let p3 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "loginQrPoll".into(),
            account_id: None,
            payload: serde_json::json!({"sessionToken":"qk-qr-tok"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(p3["status"], "expired");

    // loginToken complements missing __puus via /auth/pc/flush
    let lt = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":"__pus=manual"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert!(
        lt["credentials"]["cookies"]
            .as_str()
            .unwrap()
            .contains("__puus=puus_flushed")
    );

    // openShare reads metadata._total and is_owner
    let opened = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/abc123"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(opened["hasMore"], true);
    assert_eq!(opened["shareMeta"]["isOwner"], true);

    // executeStaging with 101 entries splits into 2 batches (<=100), polls /task, uses dirFid as stagingRef
    let entry_ids: Vec<String> = (0..101).map(|i| format!("e-{i}")).collect();
    let entry_tokens: Vec<String> = (0..101).map(|i| format!("t-{i}")).collect();
    let stg = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "abc123",
                "entryIds": entry_ids,
                "entryTokens": entry_tokens,
                "stagingBatchKey": "qb1",
                "shareMeta": { "stoken": "st-share" }
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(stg["stagingRef"], "dir-real-fid");
    assert_eq!(stg["stagedFids"]["e-0"], "sf-0");
    assert_eq!(stg["stagedFids"]["e-100"], "sf-100");
    let save_calls = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/1/clouddrive/share/sharepage/save")
        .count();
    assert_eq!(save_calls, 2);

    // resolveSource sends desktop UA
    let src = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"stagedFid":"sf-0"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert!(
        src["headers"]["User-Agent"]
            .as_str()
            .unwrap()
            .contains("quark-cloud-drive/2.5.56")
    );

    // cleanupStaging rejects mismatch (0 deletes), then accepts exact match (1 delete)
    let bad = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "cleanupStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"stagingRef":"dir-real-fid","expectedStagingRef":"wrong","expectedAccountId":"a1","stagingBatchKey":"qb1","expectedBatchKey":"qb1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(bad["status"], "retained_manual");
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/1/clouddrive/file/delete")
            .count(),
        0
    );
    let ok = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "cleanupStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"stagingRef":"dir-real-fid","expectedStagingRef":"dir-real-fid","expectedAccountId":"a1","stagingBatchKey":"qb1","expectedBatchKey":"qb1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(ok["status"], "cleaned");
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/1/clouddrive/file/delete")
            .count(),
        1
    );

    // checkAccount returns strict boolean false when member_type absent
    let chk = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "checkAccount".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(chk["profile"]["isVip"].as_bool(), Some(false));

    // queryStaging paginates root folders (_page=2) and lists children under pdir_fid to map stagedFids by file_name.
    let qpage1_list: Vec<serde_json::Value> = (0..100)
        .map(|i| serde_json::json!({ "fid": format!("other-{i}"), "file_name": format!("unrelated-{i}"), "dir": true }))
        .collect();
    let qs_server = MockServer::start().await;
    let qs_uri = qs_server.uri();
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/file/sort"))
        .and(query_param("pdir_fid", "0"))
        .and(query_param("_page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "list": qpage1_list }
        })))
        .mount(&qs_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/file/sort"))
        .and(query_param("pdir_fid", "0"))
        .and(query_param("_page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "list": [{ "fid": "qdir-p2", "file_name": "loomi-qp2", "dir": true }] }
        })))
        .mount(&qs_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/file/sort"))
        .and(query_param("pdir_fid", "qdir-p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 200, "code": 0, "data": { "list": [{ "fid": "qchild-fid-9", "file_name": "movie.mkv", "dir": false }] }
        })))
        .mount(&qs_server)
        .await;
    let qs_bundle = build_rewritten_bundle(
        "quark",
        &[("https://drive-pc.quark.cn", &qs_uri)],
        "127.0.0.1",
    );
    let qdir = TempDir::new().unwrap();
    let qdb = Arc::new(StateDb::open(qdir.path()).unwrap());
    let qmgr = PluginManager::new(
        qdir.path(),
        qdb,
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[qs_bundle],
    )
    .await
    .unwrap();
    let qrec = qmgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "queryStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "stagingBatchKey": "qp2",
                "entryIds": ["orig-q"],
                "entries": [{ "entryId": "orig-q", "name": "movie.mkv" }]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(qrec["exists"], true);
    assert_eq!(qrec["stagingRef"], "qdir-p2");
    assert_eq!(qrec["stagedFids"]["orig-q"], "qchild-fid-9");
}

#[tokio::test]
async fn test_quark_passcode_41007_41008_and_expired_41006_mapping() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41007\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "code": 41007,
            "message": "提取码错误"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41008\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 400,
            "code": 41008,
            "message": "需要提取码"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41009\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 400,
            "code": 41009,
            "message": "提取码不正确"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41006\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "code": 41006,
            "message": "分享不存在或提取码失效"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41010\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "code": 41010,
            "message": "文件违规已屏蔽"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41011\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "code": 41011,
            "message": "分享已过期"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err41004\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "code": 41004,
            "message": "分享不存在"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err404bare\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err404invalid\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "message": "分享不存在或提取码失效"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .and(body_string_contains("\"pwd_id\":\"err404msg\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": 404,
            "message": "访问码不正确"
        })))
        .mount(&server)
        .await;

    let bundle =
        build_rewritten_bundle("quark", &[("https://drive-pc.quark.cn", &uri)], "127.0.0.1");
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    let e41007 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41007","accessCode":"BAD1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41007.code, ErrorCode::BadAccessCode);
    assert!(e41007.message.contains("提取码错误"));

    let e41008 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41008"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41008.code, ErrorCode::BadAccessCode);
    assert!(e41008.message.contains("需要提取码"));

    let e41009 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41009","accessCode":"BAD2"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41009.code, ErrorCode::BadAccessCode);
    assert!(e41009.message.contains("提取码不正确"));

    let e41006 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41006"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41006.code, ErrorCode::ShareExpiredOrInvalid);

    let e41010 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41010"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41010.code, ErrorCode::ShareExpiredOrInvalid);
    assert!(e41010.message.contains("违规"));

    let e41011 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41011"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41011.code, ErrorCode::ShareExpiredOrInvalid);

    let e41004 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err41004"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e41004.code, ErrorCode::ShareExpiredOrInvalid);

    let e404bare = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err404bare"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e404bare.code, ErrorCode::ShareExpiredOrInvalid);

    let e404invalid = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err404invalid"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e404invalid.code, ErrorCode::ShareExpiredOrInvalid);

    let e404msg = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "quark".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url":"https://pan.quark.cn/s/err404msg"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e404msg.code, ErrorCode::BadAccessCode);
    assert!(e404msg.message.contains("访问码不正确"));
}

#[tokio::test]
async fn test_baidu_2026_qr_3step_verify_referer_transfer_taskquery_and_filemetas_no_dlna() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    let stoken64 = "a".repeat(64);
    let poll_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/v2/api/getqrcode"))
        .and(query_param("tpl", "netdisk"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sign": "bd-sign-1",
            "imgurl": "//passport.baidu.com/v2/api/qrcode?sign=bd-sign-1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/channel/unicast"))
        .respond_with(SequenceResponder {
            hits: poll_hits,
            responses: vec![
                (200, r#"{"errno":1}"#.to_string()),
                (
                    200,
                    r#"{"errno":0,"channel_v":"{\"status\":1}"}"#.to_string(),
                ),
                (
                    200,
                    r#"{"errno":0,"channel_v":"{\"status\":0,\"v\":\"tmp-bduss-v\"}"}"#.to_string(),
                ),
                (
                    200,
                    r#"{"errno":0,"channel_v":"{\"status\":-1}"}"#.to_string(),
                ),
            ],
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/login/main/qrbdusslogin"))
        .and(query_param("bduss", "tmp-bduss-v"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "BAIDUID=bid123; Path=/")
                .set_body_string(format!(
                    r#"{{"errno":0,"bduss":"real-bduss","stokenList":"[&quot;netdisk#{stoken64}&quot;]","uid":"42"}}"#
                )),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/share/verify"))
        .and(header("referer", format!("{uri}/s/1abc").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0, "randsk": "rk%3Dabc"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/share/verify"))
        .and(header("referer", format!("{uri}/s/1badpwd9").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": -9, "errmsg": "access code invalid"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/share/verify"))
        .and(header("referer", format!("{uri}/s/1badpwd12").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": -12, "errmsg": "access code mismatch"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/shorturlinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 2, "shareid": 999, "uk": 888
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "abc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0,
            "sign": "bd-sign-dl",
            "timestamp": 1700000000,
            "list": [
                { "fs_id": 11, "server_filename": "demo.mp4", "path": "/root/demo.mp4", "isdir": 0, "size": 50 },
                { "fs_id": 1, "server_filename": "sub", "path": "/root/nested/sub", "isdir": 1, "size": 0 }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "expired9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": -9
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shareid", "999"))
        .and(query_param("uk", "888"))
        .and(query_param("dir", "/root/nested/sub"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0,
            "list": [{ "fs_id": 12, "server_filename": "child.mp4", "path": "/root/nested/sub/child.mp4", "isdir": 0, "size": 10 }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/gettemplatevariable"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0, "result": { "bdstoken": "bds-tok-1" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/create"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "errno": -8 })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/share/transfer"))
        .and(header("referer", format!("{uri}/s/1abc").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0, "task_id": "bt-async-1"
        })))
        .mount(&server)
        .await;
    let tq_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/share/taskquery"))
        .and(query_param("taskid", "bt-async-1"))
        .respond_with(SequenceResponder {
            hits: tq_hits,
            responses: vec![
                (200, r#"{"errno":0,"status":"running"}"#.to_string()),
                (200, r#"{"errno":0,"status":"success","list":[{"from_fs_id":11,"to":"/loomi-staging/bb1/demo.mp4"}]}"#.to_string()),
            ],
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0, "list": [{ "fs_id": 7711, "path": "/loomi-staging/bb1/demo.mp4", "server_filename": "demo.mp4" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/filemetas"))
        .and(query_param("dlink", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0, "info": [{ "dlink": "https://d.pcs.baidu.com/file/ok" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/sharedownload"))
        .and(query_param("sign", "bd-sign-dl"))
        .and(query_param("timestamp", "1700000000"))
        .and(body_string_contains("primaryid=999"))
        .and(body_string_contains("uk=888"))
        .and(body_string_contains("fid_list=%5B11%5D"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"{{"errno":-20,"vcode":"vc1","img":"{uri}/cap.png"}}"#
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cap.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/quota"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "errno": 0, "total": 10000, "used": 2000
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/2.0/membership/user/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "error_code": 0, "user_info": { "uk": 55, "is_svip": true }
        })))
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle(
        "baidu",
        &[
            ("https://pan.baidu.com", &uri),
            ("https://passport.baidu.com", &uri),
        ],
        "127.0.0.1",
    );
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "baidu:a1".to_string(),
        AccountCredentials {
            cookies: Some("BDUSS=b1; STOKEN=s1".to_string()),
            access_token: None,
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    // match variants & enterprise rejection
    assert!(
        mgr.match_url("https://yun.baidu.com/wap/init?surl=abc&pwd=1234")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        mgr.match_url("https://pan.baidu.com/apaas/share/1abc")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        mgr.match_url("https://pan.baidu.com/netdisk/share/1abc")
            .await
            .unwrap()
            .is_none()
    );

    // 3-step QR login
    let qr = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "loginQrStart".into(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert!(
        qr["qrContent"]
            .as_str()
            .unwrap()
            .contains("wappass.baidu.com/wp/?qrlogin=")
    );
    for expected in ["waiting", "scanned", "completed", "expired"] {
        let p = mgr
            .invoke_hook(PluginHookRequest {
                provider_id: "baidu".into(),
                hook: "loginQrPoll".into(),
                account_id: None,
                payload: serde_json::json!({"sessionToken":"bd-sign-1"}),
                allow_refresh_token_inject: false,
                is_auth_hook: true,
            })
            .await
            .unwrap();
        assert_eq!(p["status"], expected);
        if expected == "completed" {
            let c = p["credentials"]["cookies"].as_str().unwrap();
            assert!(c.contains("BDUSS=real-bduss"));
            assert!(c.contains(&format!("STOKEN={stoken64}")));
            assert!(c.contains("BAIDUID=bid123"));
        }
    }

    // openShare + shorturlinfo non-zero errno tolerated + listDir subdir uses uk/shareid/dir
    let opened = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"url":"https://pan.baidu.com/s/1abc","accessCode":"9999"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(opened["shareMeta"]["shareid"], "999");
    assert_eq!(opened["shareMeta"]["uk"], "888");
    assert_eq!(opened["shareMeta"]["dirPaths"]["1"], "/root/nested/sub");
    assert_eq!(opened["shareMeta"]["sign"], "bd-sign-dl");
    assert_eq!(opened["shareMeta"]["timestamp"], "1700000000");
    let sub = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "listDir".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"shareId":"1abc","parentId":"1","parentPath":"sub","shareMeta":opened["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(sub["entries"][0]["relPath"], "sub/child.mp4");
    assert_eq!(
        sub["shareMetaPatch"]["dirPaths"]["12"],
        "/root/nested/sub/child.mp4"
    );

    // /share/list errno -9 maps to SHARE_EXPIRED_OR_INVALID (45), not BAD_ACCESS_CODE (46).
    let exp9_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"url":"https://pan.baidu.com/s/1expired9"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(exp9_err.code, ErrorCode::ShareExpiredOrInvalid);

    // /share/verify errno -9 and -12 both map to BAD_ACCESS_CODE (46).
    for bad_share in ["1badpwd9", "1badpwd12"] {
        let bad_pwd_err = mgr
            .invoke_hook(PluginHookRequest {
                provider_id: "baidu".into(),
                hook: "openShare".into(),
                account_id: Some("a1".into()),
                payload: serde_json::json!({
                    "url": format!("https://pan.baidu.com/s/{bad_share}"),
                    "accessCode": "0000"
                }),
                allow_refresh_token_inject: false,
                is_auth_hook: false,
            })
            .await
            .unwrap_err();
        assert_eq!(
            bad_pwd_err.code,
            ErrorCode::BadAccessCode,
            "expected BAD_ACCESS_CODE for {bad_share}"
        );
    }

    // queryStaging maps stagedFids by server_filename against req.entries.
    let bd_qs = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "queryStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "stagingBatchKey": "bb1",
                "entryIds": ["11"],
                "entries": [{ "entryId": "11", "name": "demo.mp4" }]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(bd_qs["exists"], true);
    assert_eq!(bd_qs["stagedFids"]["11"], "7711");

    // planDownload defaults to staging
    let plan = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "planDownload".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"entries":[{"entryId":"11","sizeBytes":50}]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(plan["needsStaging"], true);
    assert_eq!(plan["cleanupMode"], "retained_manual");
    assert_eq!(plan["recommendedMaxConnections"], 4);

    // executeStaging creates dir (-8 tolerated), transfers with Referer, polls taskquery, backfills fs_id via /api/list
    let stg = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "1abc",
                "entryIds": ["11"],
                "stagingBatchKey": "bb1",
                "shareMeta": opened["shareMeta"]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(stg["stagingRef"], "bt-async-1");
    assert_eq!(stg["stagedFids"]["11"], "7711");

    // Staged resolveSource calls /api/filemetas?dlink=1 with NO origin=dlna
    let src = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"entryId":"11","stagedFid":"7711","cloudDirName":"/loomi-staging/bb1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(src["status"], "ready");
    assert_eq!(src["maxChunkBytes"], 4 * 1024 * 1024);
    assert!(
        src["headers"]["User-Agent"]
            .as_str()
            .unwrap()
            .starts_with("netdisk;P2SP;")
    );
    for req in server.received_requests().await.unwrap() {
        assert!(
            !req.url
                .as_str()
                .to_ascii_lowercase()
                .contains("origin=dlna"),
            "forbidden origin=dlna in request URL: {}",
            req.url
        );
    }

    // Unstaged resolveSource hits /api/sharedownload captcha flow
    let cap = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"shareId":"1abc","entryId":"11","shareMeta":opened["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(cap["status"], "captcha_required");

    // checkAccount merges membership VIP enrichment
    let chk = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "baidu".into(),
            hook: "checkAccount".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(chk["profile"]["uid"], "55");
    assert_eq!(chk["profile"]["isVip"], true);
    assert_eq!(chk["profile"]["vipSummary"], "SVIP");
}

#[tokio::test]
async fn test_pan123_2026_crc32_headers_domains_copy_save_and_download_info() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(header("platform", "web"))
        .and(header("app-version", "3"))
        .and(header("origin", "https://yun.123pan.cn"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0,
            "data": { "InfoList": [{ "FileId": 77, "FileName": "p.bin", "Type": 0, "Size": 1234, "Etag": "etag77", "S3KeyFlag": "s3-77", "ParentFileId": 0 }] }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/user/info"))
        .and(header("platform", "web"))
        .and(header("app-version", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "UID": 42, "vip": true, "SpacePermanent": 10000, "SpaceUsed": 1000 }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/share/download/info"))
        .and(body_string_contains("\"FileID\":77"))
        .and(body_string_contains("\"S3keyFlag\":\"s3-77\""))
        .and(body_string_contains("\"Etag\":\"etag77\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 5120, "message": "traffic exhausted"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/file/upload_request"))
        .and(body_string_contains("\"driveId\":0"))
        .and(body_string_contains("\"fileName\":\"loomi-b1\""))
        .and(body_string_contains("\"type\":1"))
        .and(body_string_contains("\"duplicate\":1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "Info": { "FileId": 5001 } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/restful/goapi/v1/file/copy/save"))
        .and(body_string_contains("\"currentLevel\":1"))
        .and(body_string_contains("\"fileID\":77"))
        .and(body_string_contains("\"driveID\":0"))
        .and(body_string_contains("\"parentFileID\":5001"))
        .and(body_string_contains("\"sharePwd\":null"))
        .and(body_string_contains("\"superAdmin\":null"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "taskId": "p123t" }
        })))
        .mount(&server)
        .await;
    let p123_root_p1: Vec<serde_json::Value> = (0..100)
        .map(|i| serde_json::json!({ "FileId": 1000 + i, "FileName": format!("other-{i}"), "Type": 1 }))
        .collect();
    Mock::given(method("GET"))
        .and(path("/b/api/file/list/new"))
        .and(query_param("driveId", "0"))
        .and(query_param("next", "0"))
        .and(query_param("parentFileId", "0"))
        .and(query_param("orderBy", "file_id"))
        .and(query_param("orderDirection", "desc"))
        .and(query_param("trashed", "false"))
        .and(query_param("SearchData", ""))
        .and(query_param("OnlyLookAbnormalFile", "0"))
        .and(query_param("event", "homeListFile"))
        .and(query_param("operateType", "4"))
        .and(query_param("inDirectSpace", "false"))
        .and(query_param("Page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "InfoList": p123_root_p1 }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/file/list/new"))
        .and(query_param("driveId", "0"))
        .and(query_param("next", "0"))
        .and(query_param("parentFileId", "0"))
        .and(query_param("orderBy", "file_id"))
        .and(query_param("orderDirection", "desc"))
        .and(query_param("trashed", "false"))
        .and(query_param("SearchData", ""))
        .and(query_param("OnlyLookAbnormalFile", "0"))
        .and(query_param("event", "homeListFile"))
        .and(query_param("operateType", "4"))
        .and(query_param("inDirectSpace", "false"))
        .and(query_param("Page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "InfoList": [{ "FileId": 5001, "FileName": "loomi-b1", "Type": 1 }] }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/file/list/new"))
        .and(query_param("driveId", "0"))
        .and(query_param("next", "0"))
        .and(query_param("parentFileId", "5001"))
        .and(query_param("orderBy", "file_id"))
        .and(query_param("orderDirection", "desc"))
        .and(query_param("trashed", "false"))
        .and(query_param("SearchData", ""))
        .and(query_param("OnlyLookAbnormalFile", "0"))
        .and(query_param("event", "homeListFile"))
        .and(query_param("operateType", "4"))
        .and(query_param("inDirectSpace", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "Next": "-1", "InfoList": [{ "FileId": 9077, "FileName": "p.bin", "Type": 0, "Etag": "child-etag-77", "S3KeyFlag": "child-s3-77", "Size": 1234 }] }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/file/download_info"))
        .and(body_string_contains("\"fileId\":9077"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "DownloadUrl": "https://123866.com/dl/personal.bin" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/user/qr-code/wx_code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "qrId": "qr123", "qrUrl": "https://www.123pan.com/qr/qr123" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/user/qr-code/wx_code"))
        .and(query_param("qrId", "qr123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "status": "confirmed", "wechatCode": "wx-code-9" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/user/qr-code/wx_code"))
        .and(query_param("qrId", "qr200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "status": "confirmed", "wechatCode": "wx-code-200" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/user/sign_in"))
        .and(body_string_contains("\"type\":4"))
        .and(body_string_contains("\"wechatCode\":\"wx-code-9\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "token": "jwt-wx-123" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/user/sign_in"))
        .and(body_string_contains("\"type\":4"))
        .and(body_string_contains("\"wechatCode\":\"wx-code-200\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 200, "data": { "token": "jwt-wx-200" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/user/sign_in"))
        .and(body_string_contains("\"type\":1"))
        .and(body_string_contains("\"passport\":\"13800001111\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "token": "jwt-pw-123" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/user/sign_in"))
        .and(body_string_contains("\"type\":1"))
        .and(body_string_contains("\"passport\":\"13800138000\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 200, "data": { "token": "jwt-phone-200" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/user/sign_in"))
        .and(body_string_contains("\"type\":2"))
        .and(body_string_contains("\"mail\":\"user@example.com\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 200, "data": { "token": "jwt-mail-200" }
        })))
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle(
        "pan123",
        &[
            ("https://api.123278.com", &uri),
            ("https://login.123pan.com", &uri),
        ],
        "127.0.0.1",
    );
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "pan123:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok123".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    // Multi-domain .html stripping + ?pwd= hint
    let m = mgr
        .match_url("https://www.123866.com/s/AbC-123.html?pwd=pw99")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.share_id, "AbC-123");
    assert_eq!(m.access_code_hint.as_deref(), Some("pw99"));

    let opened = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"url":"https://123pan.com/s/AbC-123"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(opened["shareMeta"]["fileMeta"]["77"]["etag"], "etag77");

    // listDir emits shareMetaPatch.fileMeta so subdirectory/page-2 etags accumulate.
    let p123_ls = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "listDir".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"shareId":"AbC-123","parentId":"0","cursor":"1","shareMeta":opened["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(
        p123_ls["shareMetaPatch"]["fileMeta"]["77"]["etag"],
        "etag77"
    );

    let plan = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "planDownload".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"shareId":"AbC-123","entries":opened["entries"],"shareMeta":opened["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(plan["needsStaging"], true);
    assert_eq!(plan["spaceFreeBytes"], 9000);

    let stg = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"shareId":"AbC-123","entryIds":["77"],"entries":opened["entries"],"shareMeta":opened["shareMeta"],"stagingBatchKey":"b1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(stg["stagingRef"], "5001");
    assert_eq!(stg["stagedFids"]["77"], "9077");
    assert_eq!(stg["stagedFileMeta"]["77"]["etag"], "child-etag-77");
    assert_eq!(stg["stagedFileMeta"]["77"]["s3KeyFlag"], "child-s3-77");
    assert_eq!(stg["stagedFileMeta"]["77"]["fileName"], "p.bin");
    assert_eq!(stg["stagedFileMeta"]["77"]["size"], 1234);

    let p123_qs = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "queryStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "stagingBatchKey": "b1",
                "entryIds": ["77"],
                "entries": [{ "entryId": "77", "name": "p.bin" }]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(p123_qs["exists"], true);
    assert_eq!(p123_qs["stagingRef"], "5001");
    assert_eq!(p123_qs["stagedFids"]["77"], "9077");

    let personal_dl = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"shareId":"AbC-123","entryId":"77","stagedFid":"9077","shareMeta":opened["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(personal_dl["url"], "https://123866.com/dl/personal.bin");

    // loginToken strips Bearer prefix and parses JSON
    let t1 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":"Bearer abc-tok"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t1["credentials"]["accessToken"], "abc-tok");
    let t2 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":r#"{"token":"json-tok"}"#}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t2["credentials"]["accessToken"], "json-tok");
    let t3 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":"13800001111:secretpw"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t3["credentials"]["accessToken"], "jwt-pw-123");
    let t4 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":r#"{"username":"13800001111","password":"secretpw"}"#}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t4["credentials"]["accessToken"], "jwt-pw-123");
    let t_mail = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":"user@example.com:pw123"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t_mail["credentials"]["accessToken"], "jwt-mail-200");
    let t_mail_json = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":r#"{"mail":"user@example.com","password":"pw123"}"#}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t_mail_json["credentials"]["accessToken"], "jwt-mail-200");
    let t_phone_200 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":"13800138000:pw123"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(t_phone_200["credentials"]["accessToken"], "jwt-phone-200");

    // QR endpoints aligned to /api/user/qr-code/wx_code + /api/user/sign_in (type: 4, wechatCode)
    let qs = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginQrStart".into(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    let qp = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginQrPoll".into(),
            account_id: None,
            payload: serde_json::json!({"sessionToken":qs["sessionToken"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(qp["status"], "completed");
    assert_eq!(qp["credentials"]["accessToken"], "jwt-wx-123");
    let qp200 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginQrPoll".into(),
            account_id: None,
            payload: serde_json::json!({"sessionToken":"qr200"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(qp200["status"], "completed");
    assert_eq!(qp200["credentials"]["accessToken"], "jwt-wx-200");

    let reqs = server.received_requests().await.unwrap();
    let mut saw_mail_payload = false;
    let mut saw_phone_payload = false;
    for req in &reqs {
        assert_pan123_signature_query(&req.url);
        if req.url.path() == "/api/user/sign_in" {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            if body.get("mail").and_then(|v| v.as_str()) == Some("user@example.com") {
                assert_eq!(body.get("type").and_then(|v| v.as_i64()), Some(2));
                assert!(body.get("passport").is_none());
                saw_mail_payload = true;
            }
            if body.get("passport").and_then(|v| v.as_str()) == Some("13800138000") {
                assert_eq!(body.get("type").and_then(|v| v.as_i64()), Some(1));
                assert!(body.get("mail").is_none());
                saw_phone_payload = true;
            }
        }
    }
    assert!(saw_mail_payload, "missing email sign_in type:2 payload");
    assert!(saw_phone_payload, "missing phone sign_in type:1 payload");

    // Verify signInWithPassword falls back from login.123pan.com to api.123278.com/b/api/user/sign_in.
    let fb_server = MockServer::start().await;
    let fb_uri = fb_server.uri();
    Mock::given(method("POST"))
        .and(path("/api/user/sign_in"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&fb_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/user/sign_in"))
        .and(header("platform", "web"))
        .and(header("app-version", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "token": "jwt-fb-123" }
        })))
        .mount(&fb_server)
        .await;
    let fb_bundle = build_rewritten_bundle(
        "pan123",
        &[
            ("https://api.123278.com", &fb_uri),
            ("https://login.123pan.com", &fb_uri),
        ],
        "127.0.0.1",
    );
    let fb_dir = TempDir::new().unwrap();
    let fb_db = Arc::new(StateDb::open(fb_dir.path()).unwrap());
    let fb_mgr = PluginManager::new(
        fb_dir.path(),
        fb_db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[fb_bundle],
    )
    .await
    .unwrap();
    let fb_res = fb_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "loginToken".into(),
            account_id: None,
            payload: serde_json::json!({"tokenInput":"13800001111:secretpw"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(fb_res["credentials"]["accessToken"], "jwt-fb-123");
    for req in fb_server.received_requests().await.unwrap() {
        assert_pan123_signature_query(&req.url);
    }

    // Verify real-world error codes: 5112/5113 trigger staging and QUOTA_EXCEEDED,
    // 5103 stays BAD_ACCESS_CODE, Expired:true and 400 ShareKey map to SHARE_EXPIRED_OR_INVALID.
    let code_server = MockServer::start().await;
    let code_uri = code_server.uri();
    Mock::given(method("GET"))
        .and(path("/b/api/user/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "UID": 42, "SpacePermanent": 10000, "SpaceUsed": 1000 }
        })))
        .mount(&code_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/share/download/info"))
        .and(body_string_contains("\"ShareKey\":\"Q5112\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 5112, "message": "分享方提取流量包不足"
        })))
        .mount(&code_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/share/download/info"))
        .and(body_string_contains("\"ShareKey\":\"Q5113\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 5113, "message": "share traffic quota exhausted"
        })))
        .mount(&code_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(query_param("shareKey", "BADPWD"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 5103, "message": "提取码错误"
        })))
        .mount(&code_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(query_param("shareKey", "EXPFLAG"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "Expired": true, "InfoList": [] }
        })))
        .mount(&code_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(query_param("shareKey", "BADKEY"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 400, "message": "invalid ShareKey"
        })))
        .mount(&code_server)
        .await;
    let code_bundle = build_rewritten_bundle(
        "pan123",
        &[
            ("https://api.123278.com", &code_uri),
            ("https://login.123pan.com", &code_uri),
        ],
        "127.0.0.1",
    );
    let code_dir = TempDir::new().unwrap();
    let code_db = Arc::new(StateDb::open(code_dir.path()).unwrap());
    let mut code_creds = BTreeMap::new();
    code_creds.insert(
        "pan123:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok123".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let code_mgr = PluginManager::new(
        code_dir.path(),
        code_db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(code_creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[code_bundle],
    )
    .await
    .unwrap();
    for share_id in ["Q5112", "Q5113"] {
        let plan_q = code_mgr
            .invoke_hook(PluginHookRequest {
                provider_id: "pan123".into(),
                hook: "planDownload".into(),
                account_id: Some("a1".into()),
                payload: serde_json::json!({
                    "shareId": share_id,
                    "entries": opened["entries"],
                    "shareMeta": opened["shareMeta"]
                }),
                allow_refresh_token_inject: false,
                is_auth_hook: false,
            })
            .await
            .unwrap();
        assert_eq!(
            plan_q["needsStaging"], true,
            "expected staging for {share_id}"
        );
    }
    let err_5113 = code_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "Q5113",
                "entryId": "77",
                "shareMeta": opened["shareMeta"]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_5113.code, ErrorCode::QuotaExceeded);
    assert!(err_5113.message.contains("5113"));
    assert!(err_5113.message.contains("share traffic quota exhausted"));
    let err_5103 = code_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"url": "https://123pan.com/s/BADPWD"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_5103.code, ErrorCode::BadAccessCode);
    assert!(err_5103.message.contains("5103"));
    assert!(err_5103.message.contains("提取码错误"));
    for share_id in ["EXPFLAG", "BADKEY"] {
        let err_exp = code_mgr
            .invoke_hook(PluginHookRequest {
                provider_id: "pan123".into(),
                hook: "openShare".into(),
                account_id: Some("a1".into()),
                payload: serde_json::json!({"url": format!("https://123pan.com/s/{share_id}")}),
                allow_refresh_token_inject: false,
                is_auth_hook: false,
            })
            .await
            .unwrap_err();
        assert_eq!(
            err_exp.code,
            ErrorCode::ShareExpiredOrInvalid,
            "expected expired for {share_id}"
        );
    }
    for req in code_server.received_requests().await.unwrap() {
        assert_pan123_signature_query(&req.url);
    }

    // Verify Round 3 live protocol hotfixes:
    // - copy/save flips currentLevel (1 <-> 0) once on "转存ID无效"
    // - list/new stops immediately when Next == "-1"
    // - resolveSource recovers child FileId/meta when stagedFid falls back to stagingRef
    // - DownloadUrl with ?params=<url-safe base64> unwraps to https://... while non-http keeps raw URL
    let hf_server = MockServer::start().await;
    let hf_uri = hf_server.uri();
    Mock::given(method("POST"))
        .and(path("/b/api/file/upload_request"))
        .and(body_string_contains("\"driveId\":0"))
        .and(body_string_contains("\"fileName\":\"loomi-hf1\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "Info": { "FileId": 6001 } }
        })))
        .mount(&hf_server)
        .await;
    let copy_save_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/b/api/restful/goapi/v1/file/copy/save"))
        .respond_with(SequenceResponder {
            hits: copy_save_hits,
            responses: vec![
                (
                    200,
                    serde_json::json!({ "code": 400, "message": "转存ID无效" }).to_string(),
                ),
                (
                    200,
                    serde_json::json!({ "code": 0, "data": { "taskId": "p123-retry-ok" } })
                        .to_string(),
                ),
            ],
        })
        .mount(&hf_server)
        .await;
    let hf_full_p1: Vec<serde_json::Value> = (0..100)
        .map(|i| serde_json::json!({ "FileId": 2000 + i, "FileName": format!("skip-{i}"), "Type": 1 }))
        .collect();
    Mock::given(method("GET"))
        .and(path("/b/api/file/list/new"))
        .and(query_param("parentFileId", "0"))
        .and(query_param("Page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "Next": "-1", "InfoList": hf_full_p1 }
        })))
        .mount(&hf_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/file/list/new"))
        .and(query_param("parentFileId", "6001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0,
            "data": {
                "Next": "-1",
                "InfoList": [{
                    "FileId": 9188,
                    "FileName": "real.bin",
                    "Type": 0,
                    "Etag": "real-etag",
                    "S3KeyFlag": "real-s3",
                    "Size": 4321
                }]
            }
        })))
        .mount(&hf_server)
        .await;
    let real_dl_url = "https://123866.com/dl/unwrapped.bin?token=a+b";
    let wrapped_http = format!(
        "https://web-pro2.123952.com/download-v2/?params={}&is_s3=0",
        b64url(real_dl_url.as_bytes())
    );
    let wrapped_non_http = format!(
        "https://web-pro2.123952.com/download-v2/?params={}&is_s3=0",
        b64url(b"ftp://ignored.invalid/file")
    );
    let dl_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/b/api/file/download_info"))
        .and(body_string_contains("\"fileId\":9188"))
        .and(body_string_contains("\"etag\":\"real-etag\""))
        .and(body_string_contains("\"s3keyFlag\":\"real-s3\""))
        .and(body_string_contains("\"fileName\":\"real.bin\""))
        .and(body_string_contains("\"size\":4321"))
        .respond_with(SequenceResponder {
            hits: dl_hits,
            responses: vec![
                (
                    200,
                    serde_json::json!({ "code": 0, "data": { "DownloadUrl": wrapped_http } })
                        .to_string(),
                ),
                (
                    200,
                    serde_json::json!({ "code": 0, "data": { "DownloadUrl": wrapped_non_http } })
                        .to_string(),
                ),
            ],
        })
        .mount(&hf_server)
        .await;
    let hf_bundle = build_rewritten_bundle(
        "pan123",
        &[
            ("https://api.123278.com", &hf_uri),
            ("https://login.123pan.com", &hf_uri),
        ],
        "127.0.0.1",
    );
    let hf_dir = TempDir::new().unwrap();
    let hf_db = Arc::new(StateDb::open(hf_dir.path()).unwrap());
    let mut hf_creds = BTreeMap::new();
    hf_creds.insert(
        "pan123:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok123".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let hf_mgr = PluginManager::new(
        hf_dir.path(),
        hf_db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(hf_creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[hf_bundle],
    )
    .await
    .unwrap();
    let hf_stg = hf_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "AbC-123",
                "entryIds": ["77"],
                "entries": [{ "entryId": "77", "name": "real.bin", "sizeBytes": 4321 }],
                "shareMeta": opened["shareMeta"],
                "stagingBatchKey": "hf1"
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(hf_stg["stagingRef"], "6001");
    assert_eq!(hf_stg["stagedFids"]["77"], "9188");

    let hf_qs = hf_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "queryStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "stagingBatchKey": "hf-missing",
                "entryIds": ["77"],
                "entries": [{ "entryId": "77", "name": "real.bin" }]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(hf_qs["exists"], false);

    let unwrapped = hf_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "AbC-123",
                "entryId": "77",
                "stagedFid": "6001",
                "stagingRef": "6001",
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(unwrapped["url"], real_dl_url);

    let kept_raw = hf_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "AbC-123",
                "entryId": "77",
                "stagedFid": "9188",
                "stagingRef": "6001",
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(kept_raw["url"], wrapped_non_http);

    let mut copy_save_levels = Vec::new();
    let mut saw_root_page_2 = false;
    for req in hf_server.received_requests().await.unwrap() {
        assert_pan123_signature_query(&req.url);
        if req.url.path() == "/b/api/restful/goapi/v1/file/copy/save" {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            copy_save_levels.push(body["currentLevel"].as_i64().unwrap());
        }
        if req.url.path() == "/b/api/file/list/new" {
            let mut is_root = false;
            let mut page = String::new();
            for (k, v) in req.url.query_pairs() {
                if k == "parentFileId" && v == "0" {
                    is_root = true;
                }
                if k == "Page" {
                    page = v.into_owned();
                }
            }
            if is_root && page == "2" {
                saw_root_page_2 = true;
            }
        }
    }
    assert_eq!(copy_save_levels, vec![1, 0]);
    assert!(!saw_root_page_2, "list/new must stop when Next == -1");

    // Verify Round 4: personal download_info falls back to Android headers + android|69 CRC32
    // signature when Web returns code 5113, skips fallback on 401, and unwraps ?params= on both
    // resolveSource branches.
    let fb4_server = MockServer::start().await;
    let fb4_uri = fb4_server.uri();
    let android_ua = "123pan/v2.4.7 (Android_13;Xiaomi)";
    let real_android_url = "https://123866.com/dl/android-ok.bin?sig=ok";
    let wrapped_android_url = format!(
        "https://web-pro2.123952.com/download-v2/?params={}&is_s3=0",
        b64url(real_android_url.as_bytes())
    );
    let real_share_url = "https://123866.com/dl/share-ok.bin?sig=ok";
    let wrapped_share_url = format!(
        "https://web-pro2.123952.com/download-v2/?params={}&is_s3=0",
        b64url(real_share_url.as_bytes())
    );
    Mock::given(method("POST"))
        .and(path("/b/api/file/download_info"))
        .and(header("platform", "web"))
        .and(header("app-version", "3"))
        .and(body_string_contains("\"fileId\":9201"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 5113, "message": "web traffic limited"
        })))
        .mount(&fb4_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/file/download_info"))
        .and(header("platform", "android"))
        .and(header("app-version", "69"))
        .and(header("x-app-version", "2.4.7"))
        .and(body_string_contains("\"fileId\":9201"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "DownloadUrl": wrapped_android_url }
        })))
        .mount(&fb4_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/file/download_info"))
        .and(header("platform", "web"))
        .and(body_string_contains("\"fileId\":9202"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 401, "message": "token expired"
        })))
        .mount(&fb4_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/share/download/info"))
        .and(body_string_contains("\"ShareKey\":\"WRAPSHARE\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0, "data": { "DownloadURL": wrapped_share_url }
        })))
        .mount(&fb4_server)
        .await;
    let fb4_bundle = build_rewritten_bundle(
        "pan123",
        &[
            ("https://api.123278.com", &fb4_uri),
            ("https://login.123pan.com", &fb4_uri),
        ],
        "127.0.0.1",
    );
    let fb4_dir = TempDir::new().unwrap();
    let fb4_db = Arc::new(StateDb::open(fb4_dir.path()).unwrap());
    let mut fb4_creds = BTreeMap::new();
    fb4_creds.insert(
        "pan123:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok123".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let fb4_mgr = PluginManager::new(
        fb4_dir.path(),
        fb4_db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(fb4_creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[fb4_bundle],
    )
    .await
    .unwrap();
    let android_dl = fb4_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "AbC-123",
                "entryId": "77",
                "stagedFid": "9201",
                "stagedFileMeta": {
                    "77": { "etag": "e9201", "s3KeyFlag": "s9201", "fileName": "a.bin", "size": 100 }
                },
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(android_dl["url"], real_android_url);
    assert_eq!(android_dl["headers"]["User-Agent"], android_ua);

    let auth_err = fb4_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "AbC-123",
                "entryId": "77",
                "stagedFid": "9202",
                "stagedFileMeta": {
                    "77": { "etag": "e9202", "s3KeyFlag": "s9202", "fileName": "b.bin", "size": 100 }
                },
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(auth_err.code, ErrorCode::AuthExpired);

    let share_dl = fb4_mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "WRAPSHARE",
                "entryId": "77",
                "shareMeta": opened["shareMeta"]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(share_dl["url"], real_share_url);
    assert!(
        share_dl["headers"]["User-Agent"]
            .as_str()
            .unwrap()
            .contains("Chrome/131.0.0.0")
    );

    let mut dl_9201_attempts = Vec::new();
    let mut dl_9202_count = 0usize;
    for req in fb4_server.received_requests().await.unwrap() {
        let plat = req
            .headers
            .get("platform")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ver = req
            .headers
            .get("app-version")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_pan123_signature_query_for(&req.url, plat, ver);
        if req.url.path() == "/b/api/file/download_info" {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["fileId"].as_i64() {
                Some(9201) => {
                    if plat == "android" {
                        assert_eq!(
                            req.headers.get("user-agent").and_then(|v| v.to_str().ok()),
                            Some(android_ua)
                        );
                        assert_eq!(
                            req.headers
                                .get("x-app-version")
                                .and_then(|v| v.to_str().ok()),
                            Some("2.4.7")
                        );
                    }
                    dl_9201_attempts.push((plat.to_string(), ver.to_string()));
                }
                Some(9202) => dl_9202_count += 1,
                _ => {}
            }
        }
    }
    assert_eq!(
        dl_9201_attempts,
        vec![
            ("web".to_string(), "3".to_string()),
            ("android".to_string(), "69".to_string()),
        ]
    );
    assert_eq!(dl_9202_count, 1, "401 must not trigger Android retry");
}

#[tokio::test]
async fn test_pan123_non_quota_transfer_failure_maps_to_upstream_changed() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("POST"))
        .and(path("/b/api/file/upload_request"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0,
            "data": { "Info": { "FileId": 9001 } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/restful/goapi/v1/file/copy/save"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 400,
            "message": "转存失败"
        })))
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle("pan123", &[("https://api.123278.com", &uri)], "127.0.0.1");
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "pan123:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok123".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    let err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "SHARE1",
                "stagingBatchKey": "bfail1",
                "entryIds": ["11"],
                "entries": [{ "entryId": "11", "name": "demo.bin", "sizeBytes": 12 }]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);
    assert_ne!(err.code, ErrorCode::QuotaExceeded);
    assert!(err.message.contains("转存失败"));
}

#[tokio::test]
async fn test_pan123_5120_http_429_and_code0_traffic_message() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(query_param("shareKey", "S5120"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 5120,
            "message": "share traffic limit exceeded"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(query_param("shareKey", "S400Q"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 400,
            "message": "分享流量已用尽"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/share/download/info"))
        .and(body_string_contains("\"ShareKey\":\"S429\""))
        .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/b/api/share/download/info"))
        .and(body_string_contains("\"ShareKey\":\"SOKTRAF\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0,
            "message": "ok traffic",
            "data": { "DownloadURL": "https://cdn.123pan.cn/dl/ok.bin" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b/api/user/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 0,
            "data": { "SpacePermanent": 1000, "SpaceTemp": 0, "SpaceUsed": 100 }
        })))
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle("pan123", &[("https://api.123278.com", &uri)], "127.0.0.1");
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "pan123:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok123".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    let e5120 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({ "url": "https://www.123pan.com/s/S5120" }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e5120.code, ErrorCode::QuotaExceeded);

    let e400q = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "openShare".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({ "url": "https://www.123pan.com/s/S400Q" }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e400q.code, ErrorCode::QuotaExceeded);

    let e429 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "S429",
                "entryId": "11",
                "sizeBytes": 12,
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e429.code, ErrorCode::QuotaExceeded);

    let plan_ok = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pan123".into(),
            hook: "planDownload".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "SOKTRAF",
                "entries": [{ "entryId": "11", "name": "ok.bin", "sizeBytes": 12 }],
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(plan_ok["needsStaging"], false);
}

#[tokio::test]
async fn test_pikpak_2026_captcha_sign_cache_login_token_mkdir_restore_and_trash() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .and(body_string_contains("\"client_id\":\"YUMx5nI8ZU8Ap8pm\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "captcha_token": "cap-tok-cached", "expires_in": 300
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(body_string_contains("\"client_id\":\"YUMx5nI8ZU8Ap8pm\""))
        .and(body_string_contains("\"captcha_token\":\"cap-tok-cached\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "pw-acc", "refresh_token": "pw-ref", "expires_in": 7200, "sub": "pk-u9"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/token"))
        .and(body_string_contains("\"client_id\":\"YUMx5nI8ZU8Ap8pm\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "new-acc", "refresh_token": "new-ref", "expires_in": 7200, "sub": "pk-u9"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/files"))
        .and(header("x-captcha-token", "cap-tok-cached"))
        .and(body_string_contains("\"kind\":\"drive#folder\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "file": { "id": "pk-folder-1", "name": "loomi-pkb1" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/share/restore"))
        .and(header("x-captcha-token", "cap-tok-cached"))
        .and(body_string_contains("\"parent_id\":\"pk-folder-1\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "restore_task_id": "rt-1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", "pk-folder-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "files": [{ "id": "restored-1", "name": "video.mp4" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files/pub-vid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "medias": [{ "link": { "url": "https://mypikpak.com/media/pub.mp4" } }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/files:batchTrash"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/about"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "user_id": "pk-u9", "quota": { "limit": 10000, "usage": 1000, "usage_in_trash": 500 }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/privilege/vip"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "status": "ok", "type": "platinum" }
        })))
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle(
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri),
            ("https://user.mypikpak.com", &uri),
        ],
        "127.0.0.1",
    );
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "pikpak:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("old-acc".to_string()),
            refresh_token: Some("PK_REFRESH_TOKEN_REAL".to_string()),
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let prim = Arc::new(TestPrimitives {
        creds: RwLock::new(creds),
        kv: RwLock::new(BTreeMap::new()),
    });
    let mgr = PluginManager::new(dir.path(), db, prim.clone(), &[bundle])
        .await
        .unwrap();

    // match supports /s/<id>/<parentId>?pwd=
    let matched = mgr
        .match_url("https://mypikpak.net/s/Vshare/Vdir?pwd=p123")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(matched.share_id, "Vshare");
    assert_eq!(matched.access_code_hint.as_deref(), Some("p123"));

    // OAuth uses real public client_id
    let oa = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "loginOAuthStart".into(),
            account_id: None,
            payload: serde_json::json!({"redirectUri":"http://127.0.0.1/cb","state":"st1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert!(
        oa["authorizeUrl"]
            .as_str()
            .unwrap()
            .contains("client_id=YUMx5nI8ZU8Ap8pm")
    );

    // loginToken: email:password, rt:<token>, bare accessToken
    let pw = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "loginToken".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"tokenInput":"user@example.com:p@ss:word"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(pw["credentials"]["accessToken"], "pw-acc");
    assert_eq!(pw["profile"]["uid"], "pk-u9");
    assert_eq!(
        prim.kv
            .read()
            .unwrap()
            .get("pikpak:a1:user_id")
            .map(String::as_str),
        Some("pk-u9")
    );

    let rt = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "loginToken".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"tokenInput":"rt:old-rt"}),
            allow_refresh_token_inject: false,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(rt["credentials"]["refreshToken"], "new-ref");

    // checkAccount + executeStaging reuse cached x-captcha-token (only 1 non-signin captcha init!)
    let chk = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "checkAccount".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(chk["profile"]["isVip"], true);
    assert_eq!(chk["profile"]["vipSummary"], "platinum");
    assert_eq!(chk["profile"]["spaceFreeBytes"], 8500);

    let stg = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "Vshare",
                "entryIds": ["orig-1"],
                "entries": [{ "entryId": "orig-1", "name": "video.mp4" }],
                "stagingBatchKey": "pkb1",
                "shareMeta": { "passCodeToken": "pct" }
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(stg["stagingRef"], "pk-folder-1");
    assert_eq!(stg["stagedFids"]["orig-1"], "restored-1");

    // Verify 15-round MD5 captcha_sign format ("1." + 32 hex) and per-action caching
    // (a repeated checkAccount must NOT re-init GET:/drive/v1/about or GET:/drive/v1/privilege/vip).
    let cap_count_before = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/v1/shield/captcha/init")
        .count();
    let _chk2 = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "checkAccount".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    let cap_reqs: Vec<serde_json::Value> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/v1/shield/captcha/init")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(
        cap_reqs.len(),
        cap_count_before,
        "repeating checkAccount must reuse per-action cached x-captcha-token"
    );
    let drive_inits: Vec<&serde_json::Value> = cap_reqs
        .iter()
        .filter(|b| b["action"] != "POST:/v1/auth/signin")
        .collect();
    let about_inits = drive_inits
        .iter()
        .filter(|b| b["action"] == "GET:/drive/v1/about")
        .count();
    assert_eq!(about_inits, 1, "GET:/drive/v1/about must init captcha once");
    let sign = drive_inits[0]["meta"]["captcha_sign"].as_str().unwrap();
    assert!(
        sign.starts_with("1.") && sign.len() == 34,
        "bad captcha_sign: {sign}"
    );

    // Public small media boundary:
    // (a) without shareMeta.directUrls -> planDownload requires staging & anonymous resolveSource fails closed (AUTH_EXPIRED -> awaiting_login) with 0 drive calls.
    let plan_no_direct = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "planDownload".into(),
            account_id: None,
            payload: serde_json::json!({
                "entries": [{ "entryId": "pub-vid", "name": "cover.jpg", "sizeBytes": 1234 }],
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(plan_no_direct["needsStaging"], true);
    assert_ne!(plan_no_direct["allowAnonymous"], true);
    let anon_denied = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "resolveSource".into(),
            account_id: None,
            payload: serde_json::json!({"entryId":"pub-vid","allowAnonymous":true,"shareMeta":{}}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(anon_denied.code, ErrorCode::AuthExpired);
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/drive/v1/files/pub-vid")
            .count(),
        0,
        "must never anonymously probe personal drive /drive/v1/files/{{id}} for unstaged share entry"
    );

    // (b) with shareMeta.directUrls -> planDownload allows anonymous direct and resolveSource returns cached URL directly.
    let direct_meta =
        serde_json::json!({ "directUrls": { "pub-vid": "https://mypikpak.com/media/pub.mp4" } });
    let plan_with_direct = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "planDownload".into(),
            account_id: None,
            payload: serde_json::json!({
                "entries": [{ "entryId": "pub-vid", "name": "clip.mp3", "sizeBytes": 1234 }],
                "shareMeta": direct_meta
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(plan_with_direct["needsStaging"], false);
    assert_eq!(plan_with_direct["allowAnonymous"], true);
    let anon_src = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "resolveSource".into(),
            account_id: None,
            payload: serde_json::json!({"entryId":"pub-vid","allowAnonymous":true,"shareMeta":direct_meta}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(anon_src["url"], "https://mypikpak.com/media/pub.mp4");

    // refreshAuth injects ${HOST_REFRESH_TOKEN} and returns rotated refresh token
    let refreshed = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "refreshAuth".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: true,
            is_auth_hook: true,
        })
        .await
        .unwrap();
    assert_eq!(refreshed["credentials"]["refreshToken"], "new-ref");
    assert!(!refreshed.to_string().contains("PK_REFRESH_TOKEN_REAL"));

    // cleanupStaging trashes folderId
    let cl = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "cleanupStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({"stagingRef":"pk-folder-1","expectedStagingRef":"pk-folder-1","expectedAccountId":"a1","stagingBatchKey":"pkb1","expectedBatchKey":"pkb1"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(cl["status"], "trashed");

    // Interactive slider challenge returns CAPTCHA_REQUIRED
    let slider_server = MockServer::start().await;
    let slider_uri = slider_server.uri();
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "url": "https://mypikpak.com/verify/slider"
        })))
        .mount(&slider_server)
        .await;
    let slider_bundle = build_rewritten_bundle(
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &slider_uri),
            ("https://user.mypikpak.com", &slider_uri),
        ],
        "127.0.0.1",
    );
    let sdir = TempDir::new().unwrap();
    let sdb = Arc::new(StateDb::open(sdir.path()).unwrap());
    let smgr = PluginManager::new(
        sdir.path(),
        sdb,
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[slider_bundle],
    )
    .await
    .unwrap();
    let slider_res = smgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "checkAccount".into(),
            account_id: None,
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(slider_res["status"], "captcha_required");
    assert_eq!(slider_res["challengeType"], "browser_handoff");
    assert_eq!(
        slider_res["challengeUrl"],
        "https://mypikpak.com/verify/slider"
    );
    assert_eq!(
        slider_res["acceptedHandoffModes"],
        serde_json::json!(["credit_key"])
    );

    // Error code 9 clears that action's captcha cache and retries once; persistent code 9 maps to CAPTCHA_REQUIRED; HTTP 429 maps to QUOTA_EXCEEDED.
    let retry_server = MockServer::start().await;
    let retry_uri = retry_server.uri();
    let retry_cap_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(SequenceResponder {
            hits: retry_cap_hits.clone(),
            responses: vec![
                (
                    200,
                    r#"{"captcha_token":"stale-tok","expires_in":300}"#.to_string(),
                ),
                (
                    200,
                    r#"{"captcha_token":"fresh-tok","expires_in":300}"#.to_string(),
                ),
                (
                    200,
                    r#"{"captcha_token":"fresh-tok-2","expires_in":300}"#.to_string(),
                ),
                (
                    200,
                    r#"{"captcha_token":"fresh-tok-3","expires_in":300}"#.to_string(),
                ),
                (
                    200,
                    r#"{"captcha_token":"fresh-tok-4","expires_in":300}"#.to_string(),
                ),
            ],
        })
        .mount(&retry_server)
        .await;
    let share_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/drive/v1/share"))
        .respond_with(SequenceResponder {
            hits: share_hits,
            responses: vec![
                (400, r#"{"error_code":9,"error":"captcha_invalid"}"#.to_string()),
                (
                    200,
                    serde_json::json!({
                        "pass_code_token": "pct-1",
                        "files": [{ "id": "sf-1", "name": "pic.jpg", "kind": "drive#file", "size": 500, "web_content_link": "https://mypikpak.com/dl/pic.jpg" }]
                    })
                    .to_string(),
                ),
            ],
        })
        .mount(&retry_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share/detail"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "files": [{ "id": "sf-2", "name": "pic2.png", "kind": "drive#file", "size": 600, "medias": [{ "link": { "url": "https://mypikpak.com/dl/pic2.png" } }] }]
        })))
        .mount(&retry_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/about"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error_code": 9, "error_description": "captcha invalid forever"
        })))
        .mount(&retry_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", ""))
        .and(query_param("page_token", ""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "files": [{ "id": "other-dir", "name": "other", "kind": "drive#folder" }],
            "next_page_token": "pk-p2"
        })))
        .mount(&retry_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", ""))
        .and(query_param("page_token", "pk-p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "files": [{ "id": "pk-dir-p2", "name": "loomi-pkq2", "kind": "drive#folder" }]
        })))
        .mount(&retry_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", "pk-dir-p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "files": [{ "id": "pk-child-88", "name": "movie.mp4", "kind": "drive#file" }]
        })))
        .mount(&retry_server)
        .await;
    let retry_bundle = build_rewritten_bundle(
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &retry_uri),
            ("https://user.mypikpak.com", &retry_uri),
        ],
        "127.0.0.1",
    );
    let rdir = TempDir::new().unwrap();
    let rdb = Arc::new(StateDb::open(rdir.path()).unwrap());
    let rmgr = PluginManager::new(
        rdir.path(),
        rdb,
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[retry_bundle],
    )
    .await
    .unwrap();
    let pk_open = rmgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({"url": "https://mypikpak.com/s/Vretry"}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(
        pk_open["shareMeta"]["directUrls"]["sf-1"],
        "https://mypikpak.com/dl/pic.jpg"
    );
    let pk_ls = rmgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "listDir".into(),
            account_id: None,
            payload: serde_json::json!({"shareId": "Vretry", "shareMeta": pk_open["shareMeta"]}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(
        pk_ls["shareMetaPatch"]["directUrls"]["sf-2"],
        "https://mypikpak.com/dl/pic2.png"
    );
    let pk_q = rmgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "queryStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "stagingBatchKey": "pkq2",
                "entryIds": ["orig-pk"],
                "entries": [{ "entryId": "orig-pk", "name": "movie.mp4" }]
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(pk_q["exists"], true);
    assert_eq!(pk_q["stagingRef"], "pk-dir-p2");
    assert_eq!(pk_q["stagedFids"]["orig-pk"], "pk-child-88");

    let persist_9 = rmgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "checkAccount".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({}),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(persist_9.code, ErrorCode::CaptchaRequired);
    assert_ne!(persist_9.code, ErrorCode::QuotaExceeded);
    assert!(retry_cap_hits.load(Ordering::Acquire) >= 2);
}

#[tokio::test]
async fn test_pikpak_share_status_trace_restore_batch_move_trash_and_resolve_retry() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();

    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "captcha_token": "cap-tok-trace", "expires_in": 300
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share"))
        .and(query_param("share_id", "Sexp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "share_status": "EXPIRED",
            "share_status_text": "share link expired"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share"))
        .and(query_param("share_id", "Spwd"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "share_status": "PASS_CODE_EMPTY",
            "share_status_text": "pass code required"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share/detail"))
        .and(query_param("share_id", "SpwdErr"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "share_status": "PASS_CODE_ERROR",
            "share_status_text": "wrong pass code"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/files"))
        .and(body_string_contains("\"kind\":\"drive#folder\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "file": { "id": "pk-folder-trace", "name": "loomi-pktrace" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/share/restore"))
        .and(body_string_contains("\"share_id\":\"Srestore\""))
        .and(body_string_contains("\"trace_file_ids\":\"orig-1\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "restore_status": "RESTORE_START",
            "restore_task_id": "rt-trace-1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/tasks/rt-trace-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "task": {
                "phase": "PHASE_TYPE_COMPLETE",
                "params": {
                    "trace_file_ids": r#"{"orig-1":"restored-trace-1"}"#
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/share/restore"))
        .and(body_string_contains("\"share_id\":\"SrestoreErr\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "restore_status": "RESTORE_START",
            "restore_task_id": "rt-err-1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/tasks/rt-err-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "task": {
                "phase": "PHASE_TYPE_ERROR",
                "message": "upstream restore failed"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/files:batchMove"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/drive/v1/files:batchTrash"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;
    let resolve_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/drive/v1/files/restored-trace-1"))
        .respond_with(SequenceResponder {
            hits: resolve_hits.clone(),
            responses: vec![
                (
                    200,
                    r#"{"file":{"id":"restored-trace-1","links":{}}}"#.to_string(),
                ),
                (
                    200,
                    serde_json::json!({
                        "file": {
                            "id": "restored-trace-1",
                            "web_content_link": "https://mypikpak.com/dl/web-content",
                            "links": {
                                "application/octet-stream": { "url": "https://mypikpak.com/dl/octet-stream" }
                            },
                            "medias": [{ "link": { "url": "https://mypikpak.com/dl/media" } }]
                        }
                    })
                    .to_string(),
                ),
            ],
        })
        .mount(&server)
        .await;

    let bundle = build_rewritten_bundle(
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri),
            ("https://user.mypikpak.com", &uri),
        ],
        "127.0.0.1",
    );
    let dir = TempDir::new().unwrap();
    let db = Arc::new(StateDb::open(dir.path()).unwrap());
    let mut creds = BTreeMap::new();
    creds.insert(
        "pikpak:a1".to_string(),
        AccountCredentials {
            cookies: None,
            access_token: Some("tok-trace".to_string()),
            refresh_token: None,
            extra: BTreeMap::new(),
            expires_at: None,
        },
    );
    let mgr = PluginManager::new(
        dir.path(),
        db,
        Arc::new(TestPrimitives {
            creds: RwLock::new(creds),
            kv: RwLock::new(BTreeMap::new()),
        }),
        &[bundle],
    )
    .await
    .unwrap();

    let exp_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({ "url": "https://mypikpak.com/s/Sexp" }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(exp_err.code, ErrorCode::ShareExpiredOrInvalid);
    assert!(exp_err.message.contains("share link expired"));

    let pwd_empty_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "openShare".into(),
            account_id: None,
            payload: serde_json::json!({ "url": "https://mypikpak.com/s/Spwd" }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(pwd_empty_err.code, ErrorCode::BadAccessCode);

    let pwd_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "listDir".into(),
            account_id: None,
            payload: serde_json::json!({ "shareId": "SpwdErr", "shareMeta": {} }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(pwd_err.code, ErrorCode::BadAccessCode);

    let stg = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "Srestore",
                "entryIds": ["orig-1"],
                "entries": [{ "entryId": "orig-1", "name": "movie.mp4" }],
                "stagingBatchKey": "pktrace",
                "shareMeta": { "passCodeToken": "pct-trace" }
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(stg["stagingRef"], "pk-folder-trace");
    assert_eq!(stg["stagedFids"]["orig-1"], "restored-trace-1");

    let task_err = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "executeStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "SrestoreErr",
                "entryIds": ["orig-e"],
                "entries": [{ "entryId": "orig-e", "name": "bad.mp4" }],
                "stagingBatchKey": "pkerr",
                "shareMeta": { "passCodeToken": "pct-err" }
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap_err();
    assert_eq!(task_err.code, ErrorCode::ProviderUpstreamChanged);
    assert!(task_err.message.contains("upstream restore failed"));

    let resolved = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "resolveSource".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "shareId": "Srestore",
                "entryId": "orig-1",
                "stagedFid": "restored-trace-1",
                "shareMeta": {}
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(resolved["url"], "https://mypikpak.com/dl/octet-stream");
    assert_eq!(resolve_hits.load(Ordering::Acquire), 2);

    let cl = mgr
        .invoke_hook(PluginHookRequest {
            provider_id: "pikpak".into(),
            hook: "cleanupStaging".into(),
            account_id: Some("a1".into()),
            payload: serde_json::json!({
                "stagingRef": "pk-folder-trace",
                "expectedStagingRef": "pk-folder-trace",
                "expectedAccountId": "a1",
                "stagingBatchKey": "pktrace",
                "expectedBatchKey": "pktrace"
            }),
            allow_refresh_token_inject: false,
            is_auth_hook: false,
        })
        .await
        .unwrap();
    assert_eq!(cl["status"], "trashed");

    let reqs = server.received_requests().await.unwrap();
    let restore_req = reqs
        .iter()
        .find(|r| {
            r.url.path() == "/drive/v1/share/restore"
                && String::from_utf8_lossy(&r.body).contains("Srestore\"")
        })
        .expect("missing restore request");
    let restore_body: serde_json::Value = serde_json::from_slice(&restore_req.body).unwrap();
    assert_eq!(restore_body["params"]["trace_file_ids"], "orig-1");

    let move_req = reqs
        .iter()
        .find(|r| r.url.path() == "/drive/v1/files:batchMove")
        .expect("missing batchMove request");
    let move_body: serde_json::Value = serde_json::from_slice(&move_req.body).unwrap();
    assert_eq!(move_body["ids"], serde_json::json!(["restored-trace-1"]));
    assert_eq!(move_body["to"]["parent_id"], "pk-folder-trace");

    let dir_polls = reqs
        .iter()
        .filter(|r| {
            r.url.path() == "/drive/v1/files"
                && r.url
                    .query_pairs()
                    .any(|(k, v)| k == "parent_id" && v == "pk-folder-trace")
        })
        .count();
    assert_eq!(
        dir_polls, 0,
        "must skip folder poll when task trace_file_ids resolves every entry"
    );

    let trash_req = reqs
        .iter()
        .find(|r| r.url.path() == "/drive/v1/files:batchTrash")
        .expect("missing batchTrash request");
    let trash_body: serde_json::Value = serde_json::from_slice(&trash_req.body).unwrap();
    assert_eq!(
        trash_body["ids"],
        serde_json::json!(["pk-folder-trace", "restored-trace-1"])
    );
}

use loomi_dl_plugin::PluginSandbox;
use serde_json::{Value, json};

fn local_plugin(id: &str, server: &MockServer, origins: &[&str]) -> PluginSandbox {
    local_plugin_with_storage(id, server, origins).0
}

fn local_plugin_with_storage(
    id: &str,
    server: &MockServer,
    origins: &[&str],
) -> (PluginSandbox, Arc<TestPrimitives>) {
    init_crypto_provider();
    let uri = server.uri();
    let changes = origins
        .iter()
        .map(|o| (*o, uri.as_str()))
        .collect::<Vec<_>>();
    let bundle = build_rewritten_bundle(id, &changes, "127.0.0.1");
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let creds = BTreeMap::from([(
        format!("{id}:a"),
        AccountCredentials {
            access_token: Some("bound-token".into()),
            refresh_token: Some("bound-refresh".into()),
            expires_at: None,
            extra: BTreeMap::new(),
            cookies: Some("accountToken=bound-token".into()),
        },
    )]);
    let storage = Arc::new(TestPrimitives {
        creds: RwLock::new(creds),
        kv: Default::default(),
    });
    (
        PluginSandbox::new(Arc::new(manifest), bundle.plugin_js.into(), storage.clone()),
        storage,
    )
}
async fn hook(plugin: &PluginSandbox, name: &str, req: Value) -> Value {
    plugin
        .invoke(name, req, None, name.starts_with("login"), false)
        .await
        .unwrap()
}
async fn bound(plugin: &PluginSandbox, name: &str, req: Value) -> Value {
    plugin
        .invoke(
            name,
            req,
            Some("a".into()),
            name == "refreshAuth",
            name == "refreshAuth",
        )
        .await
        .unwrap()
}
async fn fixture(server: &MockServer, route: &str, body: Value) {
    Mock::given(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_pixeldrain_u_l_d_auth_quota_and_captcha_handoff_contract() {
    let server = MockServer::start().await;
    let plugin = local_plugin("pixeldrain", &server, &["https://pixeldrain.com"]);
    for domain in [
        "pixeldrain.com",
        "pixeldrain.net",
        "pixeldrain.dev",
        "pixeldra.in",
    ] {
        assert_eq!(
            hook(
                &plugin,
                "match",
                json!({"url":format!("https://{domain}/u/abc")})
            )
            .await["shareId"],
            "abc"
        );
    }
    fixture(
        &server,
        "/api/file/abc/info",
        json!({"id":"abc","name":"ok","hash_sha256":"hash","size":4}),
    )
    .await;
    fixture(
        &server,
        "/api/list/l1",
        json!({"files":[{"id":"a","name":"a"},{"id":"b","name":"b"}]}),
    )
    .await;
    fixture(
        &server,
        "/api/filesystem/root",
        json!({"children":[{"name":"sub","type":"dir"}]}),
    )
    .await;
    fixture(
        &server,
        "/api/user",
        json!({"username":"user","plan":"premium"}),
    )
    .await;
    for (id, value) in [
        ("gate", "ip_download_limited_captcha_required"),
        ("quota", "transfer_limit_exceeded"),
    ] {
        Mock::given(path(format!("/api/file/{id}/info")))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({"value":value})))
            .mount(&server)
            .await;
    }
    let open = |suffix: &str| {
        hook(
            &plugin,
            "openShare",
            json!({"url":format!("https://pixeldrain.com/{suffix}"),"limit":1}),
        )
    };
    assert_eq!(open("u/abc").await["entries"][0]["sizeBytes"], 4);
    assert_eq!(open("u/gate").await["challengeType"], "browser_handoff");
    assert!(
        open("d/root").await["entries"][0]["isDir"]
            .as_bool()
            .unwrap()
    );
    let list = open("l/l1").await;
    assert_eq!(
        hook(
            &plugin,
            "listDir",
            json!({"shareMeta":list["shareMeta"],"cursor":list["nextCursor"]})
        )
        .await["entries"][0]["entryId"],
        "b"
    );
    assert_eq!(
        hook(&plugin, "planDownload", json!({})).await["recommendedMaxConnections"],
        3
    );
    assert_eq!(
        bound(&plugin, "planDownload", json!({})).await["recommendedMaxConnections"],
        8
    );
    assert_eq!(
        bound(&plugin, "checkAccount", json!({})).await["profile"]["uid"],
        "user"
    );
    for (id, code) in [
        ("quota", ErrorCode::QuotaExceeded),
        ("missing", ErrorCode::ShareExpiredOrInvalid),
    ] {
        assert_eq!(
            plugin
                .invoke("resolveSource", json!({"entryId":id}), None, false, false)
                .await
                .unwrap_err()
                .code,
            code
        );
    }
}

#[tokio::test]
async fn test_gofile_guest_cache_account_sha256_template_eval_pure_wt_and_slot_retry_contract() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "gofile",
        &server,
        &["https://api.gofile.io", "https://gofile.io"],
    );
    Mock::given(path("/accounts"))
        .and(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"status":"ok","data":{"token":"guest"}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/js/wt.obf.js"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![(200, "var salt='old-salt';".into()), (404, String::new())],
        })
        .mount(&server)
        .await;
    Mock::given(path("/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<script src='js/wt.new.js'></script>"),
        )
        .mount(&server)
        .await;
    // Guest and account KV scopes refresh independently.
    Mock::given(path("/js/wt.new.js"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("var salt=navigator.language+'-salt';"),
        )
        .expect(2)
        .mount(&server)
        .await;
    let data = json!({"status":"ok","data":{"children":{"frozen":{"id":"frozen","name":"f","isFrozen":true},"x":{"id":"x","name":"x","type":"file","link":"overloaded","directLink":"https://store1.gofile.io/file"}}}});
    Mock::given(path("/contents/test"))
        .and(query_param(
            "password",
            hex::encode(Sha256::digest(b"1234")),
        ))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (401, json!({"status":"error-notPremium"}).to_string()),
                (401, json!({"status":"error-notPremium"}).to_string()),
                (200, data.to_string()),
            ],
        })
        .mount(&server)
        .await;
    let input = json!({"url":"https://gofile.io/d/test","accessCode":"1234"});
    let opened = hook(&p, "openShare", input.clone()).await;
    assert_eq!(opened["entries"].as_array().unwrap().len(), 1);
    let src = hook(
        &p,
        "resolveSource",
        json!({"shareId":"test","entryId":"x","shareMeta":opened["shareMeta"]}),
    )
    .await;
    assert_eq!(src["url"], "https://store1.gofile.io/file");
    assert_eq!(src["headers"]["Cookie"], "accountToken=guest");
    assert!(
        !bound(&p, "openShare", input)
            .await
            .to_string()
            .contains("bound-token")
    );
    let requests = server.received_requests().await.unwrap();
    let last = requests.last().unwrap();
    assert_eq!(last.headers["authorization"], "Bearer bound-token");
    assert_eq!(last.headers["cookie"], "accountToken=bound-token");
    assert_eq!(last.headers["x-website-token"].len(), 64);
    let slot = chrono::Utc::now().timestamp() / 14400;
    let hash = |r: &Request, token: &str, n: i64| {
        hex::encode(Sha256::digest(format!(
            "{}::en-US::{token}::{n}::en-US-salt",
            r.headers["user-agent"].to_str().unwrap()
        )))
    };
    assert_eq!(
        last.headers["x-website-token"],
        hash(last, "bound-token", slot)
    );
    let guest = requests
        .iter()
        .filter(|r| r.url.path() == "/contents/test")
        .take(3)
        .collect::<Vec<_>>();
    let old = format!(
        "{}::en-US::guest::{slot}::old-salt",
        guest[0].headers["user-agent"].to_str().unwrap()
    );
    assert_eq!(
        guest[0].headers["x-website-token"],
        hex::encode(Sha256::digest(old))
    );
    assert_eq!(
        guest[1].headers["x-website-token"],
        hash(guest[1], "guest", slot)
    );
    assert_eq!(
        guest[2].headers["x-website-token"],
        hash(guest[2], "guest", slot - 1)
    );
}

#[tokio::test]
async fn test_mediafire_api15_recursive_scrambled_url_password_46_and_handoff_contract() {
    let server = MockServer::start().await;
    let p = local_plugin("mediafire", &server, &["https://www.mediafire.com"]);
    fixture(
        &server,
        "/api/1.5/folder/get_info.php",
        json!({"response":{"folder_info":{"name":"root"}}}),
    )
    .await;
    fixture(&server,"/api/1.5/folder/get_content.php",json!({"response":{"folder_content":{"folders":[{"folderkey":"sub","name":"sub"}],"more_chunks":"yes"}}})).await;
    let folder = hook(
        &p,
        "openShare",
        json!({"url":"https://mediafire.com/FOLDER/root"}),
    )
    .await;
    assert_eq!(folder["nextCursor"], "folders:2");
    let encoded =
        base64::engine::general_purpose::STANDARD.encode("https://download1.mediafire.com/data");
    for (id, status, body) in [
        (
            "key",
            200,
            format!(
                r#"<input type="password"><a href='https://bad.example' data-scrambled-url='{encoded}' id='downloadButton'>"#
            ),
        ),
        ("gate", 403, "Just a moment".into()),
        ("lock", 200, "password protected".into()),
    ] {
        Mock::given(path(format!("/file/{id}")))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
    }
    assert_eq!(
        hook(&p, "resolveSource", json!({"entryId":"key"})).await["url"],
        "https://download1.mediafire.com/data"
    );
    assert_eq!(
        hook(&p, "resolveSource", json!({"entryId":"gate"})).await["challengeType"],
        "browser_handoff"
    );
    assert_eq!(
        p.invoke(
            "resolveSource",
            json!({"entryId":"lock"}),
            None,
            false,
            false
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::BadAccessCode
    );
}

#[tokio::test]
async fn test_buzzheavier_htmx_redirect_mirrors_reserved_paths_and_cf_handoff_contract() {
    let server = MockServer::start().await;
    let p = local_plugin("buzzheavier", &server, &[]);
    for host in ["buzzheavier.com", "bzzhr.to", "bzzhr.co", "fuckingfast.net"] {
        assert_eq!(
            hook(&p, "match", json!({"url":format!("https://{host}/abcdef")})).await["shareId"],
            "abcdef"
        );
    }
    for path in [
        "developers",
        "abcdef/unknown",
        "abcdef/download",
        "settings",
        "uploads",
        "register",
        "account",
        "privacy",
    ] {
        assert!(
            hook(
                &p,
                "match",
                json!({"url":format!("https://buzzheavier.com/{path}")})
            )
            .await
            .is_null()
        );
    }
    Mock::given(path("/abcdef"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<title>A &amp; B &#39;test&#x27;</title><i class='icon-folder btn-folder no-directory'></i><a class='download-btn' hx-get='/main'>"),
        )
        .mount(&server)
        .await;
    Mock::given(path("/main"))
        .and(header("hx-request", "true"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("hx-redirect", "https://cdn.example/file"),
        )
        .mount(&server)
        .await;
    let src = hook(
        &p,
        "resolveSource",
        json!({"shareMeta":{"page":format!("{}/abcdef",server.uri())}}),
    )
    .await;
    assert_eq!(src["url"], "https://cdn.example/file");
    assert_eq!(src["preferServerFilename"], true);
    let rewritten = build_rewritten_bundle(
        "buzzheavier",
        &[("\"https://\" + m[1]", &format!("\"{}\"", server.uri()))],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        rewritten.manifest_json,
        rewritten.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let local = PluginSandbox::new(
        Arc::new(manifest),
        rewritten.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: Default::default(),
            kv: Default::default(),
        }),
    );
    let opened = hook(
        &local,
        "openShare",
        json!({"url":"https://buzzheavier.com/abcdef"}),
    )
    .await;
    assert_eq!(opened["entries"][0]["name"], "A & B 'test'");
    Mock::given(path("/shield"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    assert_eq!(
        hook(
            &local,
            "openShare",
            json!({"url":"https://buzzheavier.com/shield"})
        )
        .await["challengeType"],
        "browser_handoff"
    );
    assert_eq!(
        hook(
            &local,
            "resolveSource",
            json!({"shareMeta":{"page":format!("{}/shield",server.uri())}})
        )
        .await["challengeType"],
        "browser_handoff"
    );
}

#[tokio::test]
async fn test_uc_cas_qr_token_staging_query_staging_and_error_codes_contract() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "uc",
        &server,
        &[
            "https://pc-api.uc.cn",
            "https://api.open.uc.cn",
            "https://drive.uc.cn",
        ],
    );
    Mock::given(path("/cas/ajax/getTokenForQrcodeLogin"))
        .and(method("GET"))
        .and(query_param("client_id", "381"))
        .and(query_param("v", "1.2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"status":2000000,"data":{"members":{"token":"qr"}}})),
        )
        .mount(&server)
        .await;
    assert!(
        hook(&p, "loginQrStart", json!({})).await["qrContent"]
            .as_str()
            .unwrap()
            .contains("token=qr")
    );
    Mock::given(path("/cas/ajax/getServiceTicketByQrcodeToken"))
        .and(method("GET"))
        .and(query_param("token", "qr"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status":50004001})))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        hook(&p, "loginQrPoll", json!({"sessionToken":"qr"})).await["status"],
        "waiting"
    );
    Mock::given(path("/1/clouddrive/member"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "__puus=fresh; Path=/")
                .set_body_json(json!({"code":0,"data":{"member_id":"u","member_type":"VIP"}})),
        )
        .mount(&server)
        .await;
    let login = hook(&p, "loginToken", json!({"tokenInput":"__pus=fixture"})).await;
    assert!(
        login["credentials"]["cookies"]
            .as_str()
            .unwrap()
            .contains("__puus=fresh")
    );
    for (route, data) in [
        ("file", json!({"fid":"dir"})),
        ("share/sharepage/save", json!({"task_id":"t"})),
        ("task", json!({"status":2,"save_as_top_fids":["new"]})),
        ("file/delete", json!({})),
        (
            "file/download",
            json!([{"download_url":"https://cdn.example/file"}]),
        ),
    ] {
        fixture(
            &server,
            &format!("/1/clouddrive/{route}"),
            json!({"data":data}),
        )
        .await;
    }
    for (parent, child) in [
        ("0", json!({"fid":"dir","file_name":"loomi-key","dir":true})),
        ("dir", json!({"fid":"new","file_name":"item","file_type":1})),
    ] {
        Mock::given(path("/1/clouddrive/file/sort"))
            .and(query_param("pdir_fid", parent))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"data":{"list":[child]}})),
            )
            .mount(&server)
            .await;
    }
    let req = json!({"entryIds":["old"],"entryTokens":["token"],"entries":[{"entryId":"old","name":"item"}],"stagingBatchKey":"key","shareId":"share","shareMeta":{"stoken":"s"}});
    for name in ["executeStaging", "queryStaging"] {
        assert_eq!(
            bound(&p, name, req.clone()).await["stagedFids"]["old"],
            "new"
        );
    }
    let source = bound(&p, "resolveSource", json!({"stagedFid":"new"})).await;
    assert_eq!(source["url"], "https://cdn.example/file");
    assert_eq!(source["redirectHeaderAllowlist"], json!(["uc.cn"]));
    let missing = p
        .invoke(
            "executeStaging",
            json!({"entryIds":["file"],"stagingBatchKey":"missing"}),
            Some("a".into()),
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::InvalidArgument);
    let mut clear = json!({"expectedStagingRef":"dir","stagingRef":"dir","expectedAccountId":"other","stagingBatchKey":"key","expectedBatchKey":"key"});
    assert_eq!(
        bound(&p, "cleanupStaging", clear.clone()).await["status"],
        "retained_manual"
    );
    clear["expectedAccountId"] = json!("a");
    assert_eq!(
        bound(&p, "cleanupStaging", clear).await["status"],
        "trashed"
    );
    let codes = [
        41007, 41008, 41009, 41004, 41006, 41010, 41011, 41012, 31001, 401, 32003, 507, 41020, 429,
        23018,
    ];
    Mock::given(path("/1/clouddrive/share/sharepage/token"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: codes
                .iter()
                .map(|n| (200, json!({"code":n}).to_string()))
                .collect(),
        })
        .mount(&server)
        .await;
    for exit in [46, 46, 46, 45, 45, 45, 45, 45, 52, 52, 54, 54, 47, 47, 44] {
        assert_eq!(
            p.invoke(
                "openShare",
                json!({"url":"https://fast.uc.cn/s/abc"}),
                Some("a".into()),
                false,
                false
            )
            .await
            .unwrap_err()
            .code
            .exit_code(),
            exit
        );
    }
}
#[tokio::test]
async fn test_lanzou_35_domains_manual_waf_single_file_mobile_dir_sleep_cancel_and_slider_contract()
{
    let server = MockServer::start().await;
    let p = local_plugin("lanzou", &server, &[]);
    let domains = p
        .manifest()
        .allowed_domains
        .iter()
        .filter(|s| s.as_str() != "127.0.0.1")
        .collect::<Vec<_>>();
    assert_eq!(domains.len(), 37);
    for host in &domains[..35] {
        assert_eq!(
            hook(&p, "match", json!({"url":format!("https://{host}/abc")})).await["providerId"],
            "lanzou"
        );
    }
    assert!(
        hook(&p, "match", json!({"url":"https://www.ilanzou.com/s/abc"}))
            .await
            .is_null()
    );
    let origin = server.uri();
    let bundle = build_rewritten_bundle(
        "lanzou",
        &[
            ("\"https://\" + domain", &format!("\"{origin}\"")),
            ("data.dom +", &format!("\"{origin}\" +")),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let p = PluginSandbox::new(
        Arc::new(manifest),
        bundle.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: Default::default(),
            kv: Default::default(),
        }),
    );
    Mock::given(path("/abc"))
        .and(header("cookie", "verified=manual"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<title>file</title>"))
        .mount(&server)
        .await;
    Mock::given(path("/abc"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                "<script>var arg1='abc'; document.cookie='acw_sc__v2='+arg1</script>",
            ),
        )
        .mount(&server)
        .await;
    Mock::given(path("/gate"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<div class='nc-container'></div>"),
        )
        .mount(&server)
        .await;
    assert_eq!(
        hook(&p, "openShare", json!({"url":"https://lanzoux.com/abc"})).await["challengeType"],
        "browser_handoff"
    );
    for status in [405, 521] {
        let route = format!("/waf{status}");
        Mock::given(path(&route))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            hook(
                &p,
                "openShare",
                json!({"url":format!("https://lanzoux.com{route}")})
            )
            .await["challengeType"],
            "browser_handoff"
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
    assert!(
        hook(
            &p,
            "match",
            json!({"url":"https://lanzoux.com/s/abc/ajax.php"})
        )
        .await
        .is_null()
    );
    assert_eq!(
        hook(
            &p,
            "openShare",
            json!({"url":"https://lanzoux.com/abc","handoff":{"cookies":"verified=manual"}})
        )
        .await["entries"][0]["name"],
        "file"
    );
    assert_eq!(
        hook(&p, "openShare", json!({"url":"https://lanzoux.com/gate"})).await["challengeType"],
        "browser_handoff"
    );
    Mock::given(path("/i1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<iframe src='/fn-test'></iframe>"),
        )
        .mount(&server)
        .await;
    Mock::given(path("/fn-test"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("var sign='token';var endpoint='ajaxfiles.php'"),
        )
        .mount(&server)
        .await;
    Mock::given(path("/ajaxfiles.php"))
        .and(body_string_contains("sign=token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"dom":"https://lanrar.com","url":"confirm"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/file/confirm"))
        .and(header("cookie", "down_ip=1"))
        .respond_with(ResponseTemplate::new(200).set_body_string("down_r"))
        .mount(&server)
        .await;
    Mock::given(path("/file/ajax.php"))
        .and(method("POST"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "https://cdn.example/ok"),
        )
        .mount(&server)
        .await;
    let start = std::time::Instant::now();
    let resolved=hook(&p,"resolveSource",json!({"entryId":"i1","shareMeta":{"original":"https://lanzoux.com/i1","domain":"lanzoux.com"}})).await;
    assert!(start.elapsed() >= std::time::Duration::from_millis(2200));
    assert_eq!(resolved["url"], "https://cdn.example/ok");
    Mock::given(path("/btest")).respond_with(ResponseTemplate::new(200).set_body_string("<script>var fid='file';var uid='user';var t='timestamp';var k='token';var lx='1';</script>")).mount(&server).await;
    assert_eq!(resolved["headers"]["Accept-Language"], "zh-CN,zh;q=0.9");
    let rows = (0..50)
        .map(|i| {
            if i == 0 {
                json!({"id":"-1"})
            } else {
                json!({"id":format!("i{i}"),"name":"item","size":"1.2 M"})
            }
        })
        .collect::<Vec<_>>();
    Mock::given(path("/filemoreajax.php"))
        .and(body_string_contains("pg=1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":1,"text":rows})))
        .mount(&server)
        .await;
    Mock::given(path("/filemoreajax.php"))
        .and(body_string_contains("pg=2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"zt":1,"text":[{"id":"-1"},{"id":"i51","name":"last"}]})),
        )
        .mount(&server)
        .await;
    let first = hook(&p, "openShare", json!({"url":"https://lanzoux.com/btest"})).await;
    assert_eq!(first["hasMore"], true);
    assert_eq!(first["entries"].as_array().unwrap().len(), 49);
    assert_eq!(first["entries"][0]["sizeBytes"], 1258291);
    let start = std::time::Instant::now();
    let last = hook(
        &p,
        "listDir",
        json!({"shareMeta":first["shareMeta"],"cursor":first["nextCursor"]}),
    )
    .await;
    assert!(start.elapsed() >= std::time::Duration::from_millis(1500));
    assert_eq!(last["entries"].as_array().unwrap().len(), 1);
    assert_eq!(last["entries"][0]["entryId"], "i51");
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/filemoreajax.php")
            .all(|r| r.headers["user-agent"]
                .to_str()
                .unwrap()
                .contains("Android"))
    );
}
#[tokio::test]
async fn test_alipan_internal_qr_secp256k1_session_staging_query_and_forbidden_47_contract() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "alipan",
        &server,
        &[
            "https://api.alipan.com",
            "https://auth.alipan.com",
            "https://passport.aliyundrive.com",
        ],
    );
    fixture(&server,"/v2/account/token",json!({"user_id":"u","default_drive_id":"drive","access_token":"access","refresh_token":"rotated"})).await;
    assert_eq!(
        hook(&p, "loginToken", json!({"tokenInput":"refresh"})).await["credentials"]["refreshToken"],
        "rotated"
    );
    assert_eq!(
        bound(&p, "refreshAuth", json!({})).await["credentials"]["accessToken"],
        "access"
    );
    fixture(
        &server,
        "/v2/user/get",
        json!({"user_id":"u","default_drive_id":"drive"}),
    )
    .await;
    fixture(
        &server,
        "/v2/databox/get_personal_info",
        json!({"personal_space_info":{"total_size":100,"used_size":7}}),
    )
    .await;
    assert_eq!(
        bound(&p, "checkAccount", json!({})).await["profile"]["spaceFreeBytes"],
        93
    );
    Mock::given(path("/users/v1/users/device/create_session"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    400,
                    json!({"code":"DeviceSessionSignatureInvalid"}).to_string(),
                ),
                (200, "{}".into()),
            ],
        })
        .mount(&server)
        .await;
    Mock::given(path("/v2/file/get_download_url"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (200, json!({"url":"https://cdn.example/a"}).to_string()),
                (
                    403,
                    json!({"code":"ForbiddenSizeLimit","message":"file too large"}).to_string(),
                ),
            ],
        })
        .mount(&server)
        .await;
    let input = json!({"stagedFid":"id"});
    let resolved = bound(&p, "resolveSource", input.clone()).await;
    assert_eq!(resolved["url"], "https://cdn.example/a");
    assert_eq!(resolved["headers"]["Referer"], "https://www.alipan.com/");
    let ua = resolved["headers"]["User-Agent"].as_str().unwrap();
    assert!(
        ua.contains("Mozilla/5.0") && ua.contains("Chrome/"),
        "expected desktop browser User-Agent, got {ua}"
    );
    assert_eq!(
        resolved["redirectHeaderAllowlist"],
        json!([
            "alipan.com",
            "aliyundrive.com",
            "aliyundrive.net",
            "aliyundrive.cloud",
            "alicloudccp.com",
            "aliyuncs.com",
            "aliyunpds.com",
            "alicdn.com"
        ])
    );
    let err = p
        .invoke("resolveSource", input, Some("a".into()), false, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::QuotaExceeded);
    assert_eq!(err.message, "file too large");
    let reqs = server.received_requests().await.unwrap();
    let sessions = reqs
        .iter()
        .filter(|r| r.url.path().ends_with("/create_session"))
        .collect::<Vec<_>>();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].headers["x-signature"].len(), 130);
    assert_eq!(
        sessions[0].headers["x-canary"],
        "client=web,app=adrive,version=v6.8.12"
    );
    assert!(
        sessions[0].headers["user-agent"]
            .to_str()
            .unwrap()
            .contains("Chrome/")
    );
    let session_body = sessions[0].body_json::<Value>().unwrap();
    assert_eq!(session_body["deviceName"], "Chrome浏览器");
    assert_eq!(session_body["modelName"], "Windows网页版");
    assert_eq!(sessions[1].body_json::<Value>().unwrap()["nonce"], 1);
    assert!(reqs[1].body_json::<Value>().unwrap()["refresh_token"] == "bound-refresh");
    assert_eq!(
        bound(&p, "planDownload", json!({})).await["needsStaging"],
        true
    );
}
#[tokio::test]
async fn test_xunlei_token_reviewurl_handoff_captcha_init_staging_medias_fallback_contract() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "xunlei",
        &server,
        &[
            "https://api-pan.xunlei.com",
            "https://xluser-ssl.xunlei.com",
        ],
    );
    fixture(
        &server,
        "/v1/auth/token",
        json!({"access_token":"access","refresh_token":"rotated","user_id":"u"}),
    )
    .await;
    for token in ["rt:refresh", r#"{"refreshToken":"refresh"}"#] {
        assert_eq!(
            hook(&p, "loginToken", json!({"tokenInput":token})).await["credentials"]["accessToken"],
            "access"
        );
    }
    Mock::given(path("/v1/auth/signin"))
        .and(header("x-captcha-token", "approved"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token":"access","refresh_token":"rotated"})),
        )
        .mount(&server)
        .await;
    fixture(
        &server,
        "/v1/auth/signin",
        json!({"reviewurl":"https://example.org/verify"}),
    )
    .await;
    let mut credentials = json!({"username":"+8613800000000","password":"test"});
    assert_eq!(
        hook(
            &p,
            "loginToken",
            json!({"tokenInput":credentials.to_string()})
        )
        .await["acceptedHandoffModes"],
        json!(["credit_key"])
    );
    credentials["creditKey"] = json!("approved");
    assert_eq!(
        hook(
            &p,
            "loginToken",
            json!({"tokenInput":credentials.to_string()})
        )
        .await["credentials"]["accessToken"],
        "access"
    );
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"captcha_token":"challenge"}),
    )
    .await;
    Mock::given(path("/drive/v1/files/item")).respond_with(SequenceResponder{hits:Default::default(),responses:vec![(400,json!({"error_code":9}).to_string()),(200,json!({"web_content_link":"https://example.org/file","medias":[{"link":{"url":"https://example.org/video"}}]}).to_string()),(200,json!({"medias":[{"width":1,"height":1,"link":{"url":"https://example.org/low"}},{"width":2,"height":2,"link":{"url":"https://example.org/high"}}]}).to_string())]}).mount(&server).await;
    for suffix in ["file", "high"] {
        assert_eq!(
            bound(&p, "resolveSource", json!({"stagedFid":"item"})).await["url"],
            format!("https://example.org/{suffix}")
        );
    }
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/captcha/init"))
            .count(),
        2
    );
}

async fn assert_staging_cycle(p: &PluginSandbox) {
    let req = json!({"entryIds":["old"],"entries":[{"entryId":"old","name":"item"}],"stagingBatchKey":"key","shareId":"share","shareMeta":{"shareToken":"token","passCodeToken":"pass"}});
    for name in ["executeStaging", "queryStaging"] {
        let result = bound(p, name, req.clone()).await;
        assert_eq!(result["stagedFids"]["old"], "new", "{name}");
        assert_eq!(result["stagingRef"], "dir");
    }
    let clear = json!({"expectedStagingRef":"dir","stagingRef":"dir","expectedAccountId":"a","stagingBatchKey":"key","expectedBatchKey":"key"});
    for key in [
        "expectedStagingRef",
        "expectedAccountId",
        "expectedBatchKey",
    ] {
        let mut bad = clear.clone();
        bad[key] = json!("other");
        assert_eq!(
            bound(p, "cleanupStaging", bad).await["status"],
            "retained_manual"
        );
    }
    assert_eq!(
        bound(p, "cleanupStaging", clear.clone()).await["status"],
        "trashed"
    );
    assert_eq!(
        bound(p, "cleanupStaging", clear).await["status"],
        "retained_manual"
    );
}

#[tokio::test]
async fn test_alipan_xunlei_staging_copy_reconcile_cleanup_ownership() {
    let server = MockServer::start().await;
    let ali = local_plugin("alipan", &server, &["https://api.alipan.com"]);
    let xl = local_plugin(
        "xunlei",
        &server,
        &[
            "https://api-pan.xunlei.com",
            "https://xluser-ssl.xunlei.com",
        ],
    );
    for (route, data) in [
        (
            "/v2/user/get",
            json!({"user_id":"u","default_drive_id":"d"}),
        ),
        ("/users/v1/users/device/create_session", json!({})),
        (
            "/adrive/v2/file/createWithFolders",
            json!({"file_id":"dir"}),
        ),
        (
            "/adrive/v2/batch",
            json!({"responses":[{"id":"old","status":200,"body":{"file_id":"new"}}]}),
        ),
        (
            "/v1/shield/captcha/init",
            json!({"captcha_token":"verified"}),
        ),
        ("/drive/v1/share/restore", json!({"task_id":"task"})),
        (
            "/drive/v1/tasks/task",
            json!({"phase":"PHASE_TYPE_COMPLETE","params":{"trace_file_ids":"new"}}),
        ),
        ("/drive/v1/files:batchMove", json!({})),
    ] {
        fixture(&server, route, data).await;
    }
    for path_name in ["/v2/recyclebin/trash", "/drive/v1/files:batchTrash"] {
        Mock::given(path(path_name))
            .and(body_string_contains("dir"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(path("/drive/v1/files"))
        .and(method("POST"))
        .and(body_string_contains("loomi-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"dir"})))
        .mount(&server)
        .await;
    for (parent, id, name, folder) in [
        ("root", "dir", "loomi-key", true),
        ("dir", "new", "item", false),
    ] {
        Mock::given(path("/adrive/v3/file/list")).and(body_string_contains(format!("\"parent_file_id\":\"{parent}\""))).respond_with(ResponseTemplate::new(200).set_body_json(json!({"items":[{"file_id":id,"name":name,"type":if folder{"folder"}else{"file"}}]}))).mount(&server).await;
        Mock::given(path("/drive/v1/files")).and(method("GET")).and(query_param("parent_id",if folder{""}else{"dir"})).respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[{"id":id,"name":name,"kind":if folder{"drive#folder"}else{"drive#file"}}]}))).mount(&server).await;
    }
    assert_staging_cycle(&ali).await;
    assert_staging_cycle(&xl).await;
    let requests = server.received_requests().await.unwrap();
    let batch = requests
        .iter()
        .find(|r| r.url.path() == "/adrive/v2/batch")
        .unwrap();
    assert_eq!(
        batch.body_json::<Value>().unwrap()["requests"][0]["headers"]["Content-Type"],
        "application/json"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().ends_with("/create_session"))
            .count(),
        1
    );
}

#[tokio::test]
async fn test_uc_split_101_entries_and_share_pagination() {
    let server = MockServer::start().await;
    let p = local_plugin("uc", &server, &["https://pc-api.uc.cn"]);
    fixture(
        &server,
        "/1/clouddrive/share/sharepage/token",
        json!({"data":{"stoken":"s"}}),
    )
    .await;
    for (page, name) in [("1", "first"), ("2", "last")] {
        Mock::given(path("/1/clouddrive/share/sharepage/detail")).and(query_param("_page",page)).respond_with(ResponseTemplate::new(200).set_body_json(json!({"metadata":{"_total":2},"data":{"list":[{"fid":name,"file_name":name,"file_type":1,"share_fid_token":"token"}]}}))).mount(&server).await;
    }
    let opened = bound(
        &p,
        "openShare",
        json!({"url":"https://drive.uc.cn/s/test","limit":1}),
    )
    .await;
    assert_eq!(opened["entries"][0]["fsId"], "token");
    let more=bound(&p,"listDir",json!({"shareId":"test","cursor":opened["nextCursor"],"shareMeta":opened["shareMeta"],"limit":1})).await;
    assert_eq!(more["entries"][0]["name"], "last");
    assert_eq!(more["hasMore"], false);
    fixture(&server, "/1/clouddrive/file", json!({"data":{"fid":"dir"}})).await;
    let ids = (0..101).map(|i| i.to_string()).collect::<Vec<_>>();
    Mock::given(path("/1/clouddrive/share/sharepage/save"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    200,
                    json!({"data":{"save_as_top_fids":&ids[..100]}}).to_string(),
                ),
                (
                    200,
                    json!({"data":{"save_as_top_fids":["100"]}}).to_string(),
                ),
            ],
        })
        .expect(2)
        .mount(&server)
        .await;
    let stage=bound(&p,"executeStaging",json!({"shareId":"test","stagingBatchKey":"k","entryIds":ids,"entryTokens":ids,"shareMeta":opened["shareMeta"]})).await;
    assert_eq!(stage["stagedFids"].as_object().unwrap().len(), 101);
}

#[tokio::test]
async fn test_pixeldrain_nested_directory_login_and_download_rejections() {
    let server = MockServer::start().await;
    let p = local_plugin("pixeldrain", &server, &["https://pixeldrain.com"]);
    Mock::given(path("/api/user"))
        .and(header("authorization", "Bearer account-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"username":"x","plan":"premium","transfer_limit":30,"transfer_used":7}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let login = hook(&p, "loginToken", json!({"tokenInput":"account-key"})).await;
    assert_eq!(login["profile"]["spaceFreeBytes"], 23);
    fixture(
        &server,
        "/api/filesystem/root/one/two",
        json!({"children":[{"name":"leaf.bin","type":"file"}]}),
    )
    .await;
    let opened = hook(
        &p,
        "openShare",
        json!({"url":"https://pixeldrain.com/d/root/one/two?x"}),
    )
    .await;
    assert_eq!(opened["entries"][0]["entryId"], "root/one/two/leaf.bin");
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/api/filesystem/root")
    );
    let gate = hook(
        &p,
        "resolveSource",
        json!({"entryId":"file","downloadError":{"value":"file_rate_limited_captcha_required"}}),
    )
    .await;
    assert_eq!(gate["challengeType"], "browser_handoff");
    assert_eq!(
        p.invoke(
            "resolveSource",
            json!({"entryId":"file","downloadError":{"value":"transfer_limit_exceeded"}}),
            None,
            false,
            false
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::QuotaExceeded
    );
}

#[tokio::test]
async fn test_round8_mediafire_whitespace_around_download_button_attributes() {
    let server = MockServer::start().await;
    let media = local_plugin("mediafire", &server, &["https://www.mediafire.com"]);
    let url = "https://storage.mediafire.com/file?a=1&b=2";
    let encoded = base64::engine::general_purpose::STANDARD.encode(url);
    for (id, attrs) in [
        (
            "encoded",
            format!("data-scrambled-url = \"{encoded}\" href='https://other.example/file'"),
        ),
        (
            "plain",
            "href \n=\t'https://storage.mediafire.com/file?a=1&amp;b=2'".into(),
        ),
    ] {
        Mock::given(path(format!("/file/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "<input type='password'><a {attrs} id = 'downloadButton'>Get</a>"
            )))
            .mount(&server)
            .await;
        let result = hook(&media, "resolveSource", json!({"entryId":id})).await;
        assert_eq!(result["status"], "ready");
        assert_eq!(result["url"], url);
    }
}

#[tokio::test]
async fn test_mediafire_json_password_flag_and_file_pages() {
    let server = MockServer::start().await;
    let p = local_plugin("mediafire", &server, &["https://www.mediafire.com"]);
    for (id, flag) in [("public", "no"), ("locked", "yes")] {
        Mock::given(path("/api/1.5/file/get_info.php")).and(query_param("quick_key",id))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"response":{"file_info":{"password_protected":flag,"quickkey":id,"filename":"test"}}}))).mount(&server).await;
    }
    assert_eq!(
        hook(
            &p,
            "openShare",
            json!({"url":"https://mediafire.com/file/public"})
        )
        .await["entries"][0]["entryId"],
        "public"
    );
    assert_eq!(
        p.invoke(
            "openShare",
            json!({"url":"https://mediafire.com/file/locked"}),
            None,
            false,
            false
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::BadAccessCode
    );
    for code in [110, 293] {
        Mock::given(path("/api/1.5/file/get_info.php"))
            .and(query_param("quick_key", code.to_string()))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"response":{"error":code}})),
            )
            .mount(&server)
            .await;
        assert_eq!(
            p.invoke(
                "openShare",
                json!({"url":format!("https://mediafire.com/file/{code}")}),
                None,
                false,
                false
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::ShareExpiredOrInvalid
        );
    }
    for (chunk, more) in [("1", "yes"), ("2", "no")] {
        Mock::given(path("/api/1.5/folder/get_content.php")).and(query_param("chunk",chunk)).and(query_param("folder_key","sub"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"response":{"folder_content":{"files":[{"quickkey":chunk,"filename":"file","md5":"digest"}],"more_chunks":more}}}))).mount(&server).await;
    }
    let mut cursor = json!("files:1");
    for id in ["1", "2"] {
        let result = hook(
            &p,
            "listDir",
            json!({"parentId":"sub","parentPath":"dir","cursor":cursor}),
        )
        .await;
        assert_eq!(result["shareMetaPatch"]["fileMeta"][id]["md5"], "digest");
        assert_eq!(result["entries"][0]["relPath"], "dir/file");
        cursor = result["nextCursor"].clone();
    }
    assert!(cursor.is_null());
}

#[tokio::test]
async fn test_uc_changing_requested_limit_does_not_skip_fifty_entries() {
    let server = MockServer::start().await;
    let p = local_plugin("uc", &server, &["https://pc-api.uc.cn"]);
    fixture(
        &server,
        "/1/clouddrive/share/sharepage/token",
        json!({"data":{"stoken":"s"}}),
    )
    .await;
    for page in 1..=2 {
        let files = ((page - 1) * 100..(page * 100).min(150usize))
            .map(|n| json!({"fid":n.to_string(),"file_name":n.to_string(),"file_type":1}))
            .collect::<Vec<_>>();
        Mock::given(path("/1/clouddrive/share/sharepage/detail"))
            .and(query_param("_page", page.to_string()))
            .and(query_param("_size", "100"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"metadata":{"_total":150},"data":{"list":files}})),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let first = bound(&p, "openShare", json!({"url":"https://drive.uc.cn/s/test"})).await;
    let next=bound(&p,"listDir",json!({"shareId":"test","shareMeta":first["shareMeta"],"cursor":first["nextCursor"],"limit":200})).await;
    let all = [&first, &next]
        .into_iter()
        .flat_map(|v| v["entries"].as_array().unwrap())
        .map(|e| e["entryId"].as_str().unwrap().parse::<usize>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(all, (0..150).collect::<Vec<_>>());
    assert_eq!(next["hasMore"], false);
}

#[tokio::test]
async fn test_gofile_nested_reuse_refresh_and_salt_override() {
    let server = MockServer::start().await;
    let origin = server.uri();
    let b = build_rewritten_bundle(
        "gofile",
        &[
            ("https://api.gofile.io", &origin),
            ("https://gofile.io", &origin),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        b.manifest_json,
        b.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let host = Arc::new(TestPrimitives {
        creds: Default::default(),
        kv: Default::default(),
    });
    host.kv_set("gofile", "__default__", "wt_salt_override", "test-salt")
        .await
        .unwrap();
    let p = PluginSandbox::new(Arc::new(manifest), b.plugin_js.into(), host);
    fixture(
        &server,
        "/accounts",
        json!({"status":"ok","data":{"token":"guest"}}),
    )
    .await;
    fixture(
        &server,
        "/contents/root",
        json!({"status":"ok","data":{"children":{"d":{"id":"d","name":"dir","type":"folder"}}}}),
    )
    .await;
    let body = |n: &str| {
        json!({"status":"ok","data":{"children":{"a":{"id":"a","name":"a","link":format!("https://store.gofile.io/download/{n}")},"b":{"id":"b","name":"b","link":"https://store.gofile.io/download/b"}}}}).to_string()
    };
    Mock::given(path("/contents/d"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![(200, body("old")), (200, body("new"))],
        })
        .expect(2)
        .mount(&server)
        .await;
    let open = hook(&p, "openShare", json!({"url":"https://gofile.io/d/root"})).await;
    let page = hook(
        &p,
        "listDir",
        json!({"shareId":"root","parentId":"d","shareMeta":open["shareMeta"]}),
    )
    .await;
    assert!(!page.to_string().contains("store.gofile.io"));
    for (id, refresh, want) in [("a", false, "old"), ("b", false, "b"), ("a", true, "new")] {
        let result=hook(&p,"resolveSource",json!({"shareId":"root","entryId":id,"shareMeta":page["shareMetaPatch"],"refresh":refresh})).await;
        assert_eq!(
            result["url"],
            format!("https://store.gofile.io/download/{want}")
        );
    }
    let requests = server.received_requests().await.unwrap();
    let req = requests
        .iter()
        .find(|r| r.url.path() == "/contents/root")
        .unwrap();
    let slot = chrono::Utc::now().timestamp() / 14400;
    let input = format!(
        "{}::en-US::guest::{slot}::test-salt",
        req.headers["user-agent"].to_str().unwrap()
    );
    assert_eq!(
        req.headers["x-website-token"],
        hex::encode(Sha256::digest(input))
    );
}

#[tokio::test]
async fn test_failed_second_batch_retains_ownership_and_never_creates_a_second_folder() {
    let server = MockServer::start().await;
    let ids = (0..101).map(|n| n.to_string()).collect::<Vec<_>>();
    let req = json!({"entryIds":ids,"entryTokens":ids,"entries":ids.iter().map(|id|json!({"entryId":id,"name":id})).collect::<Vec<_>>(),"stagingBatchKey":"partial","shareId":"share","shareMeta":{"shareToken":"s","stoken":"s","passCodeToken":"s"}});
    for (route, body) in [
        (
            "/v2/user/get",
            json!({"user_id":"u","default_drive_id":"d"}),
        ),
        ("/users/v1/users/device/create_session", json!({})),
        ("/v1/shield/captcha/init", json!({"captcha_token":"ok"})),
        (
            "/drive/v1/tasks/t",
            json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":&ids[..100]}),
        ),
        ("/drive/v1/files:batchMove", json!({})),
        ("/adrive/v3/file/list", json!({"items":[]})),
        ("/1/clouddrive/file/sort", json!({"data":{"list":[]}})),
    ] {
        fixture(&server, route, body).await;
    }
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
        .mount(&server)
        .await;
    for (route, body) in [
        ("/1/clouddrive/file", json!({"data":{"fid":"dir"}})),
        (
            "/adrive/v2/file/createWithFolders",
            json!({"file_id":"dir"}),
        ),
        ("/drive/v1/files", json!({"id":"dir"})),
    ] {
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
    }
    let responses = ids[..100]
        .iter()
        .map(|id| json!({"id":id,"status":200,"body":{"file_id":id}}))
        .collect::<Vec<_>>();
    for (route, ok, err) in [
        (
            "/1/clouddrive/share/sharepage/save",
            json!({"data":{"save_as_top_fids":&ids[..100]}}),
            json!({"code":32003}),
        ),
        (
            "/adrive/v2/batch",
            json!({"responses":responses}),
            json!({"code":"QuotaExhausted.Drive"}),
        ),
        (
            "/drive/v1/share/restore",
            json!({"task_id":"t"}),
            json!({"error":"space_not_enough"}),
        ),
    ] {
        Mock::given(path(route))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![(200, ok.to_string()), (200, err.to_string())],
            })
            .expect(2)
            .mount(&server)
            .await;
    }
    for (id, origins) in [
        ("uc", vec!["https://pc-api.uc.cn"]),
        ("alipan", vec!["https://api.alipan.com"]),
        (
            "xunlei",
            vec![
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        ),
    ] {
        let p = local_plugin(id, &server, &origins);
        let err = p
            .invoke(
                "executeStaging",
                req.clone(),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CloudSpaceInsufficient, "{id}");
        assert!(err.message.contains("loomi-partial"), "{id}");
        for name in ["queryStaging", "executeStaging"] {
            let err = p
                .invoke(name, req.clone(), Some("a".into()), false, false)
                .await
                .unwrap_err();
            assert!(err.message.contains("loomi-partial"), "{id}");
        }
        let bad = json!({"stagingBatchKey":"partial","expectedBatchKey":"partial","stagingRef":"dir","expectedStagingRef":"dir","expectedAccountId":"unknown"});
        assert_eq!(
            bound(&p, "cleanupStaging", bad).await["status"],
            "retained_manual"
        );
    }
}

#[tokio::test]
async fn test_uc_and_alipan_qr_terminal_states_and_marker_pagination() {
    let server = MockServer::start().await;
    let uc = local_plugin(
        "uc",
        &server,
        &[
            "https://api.open.uc.cn",
            "https://drive.uc.cn",
            "https://pc-api.uc.cn",
        ],
    );
    fixture(
        &server,
        "/cas/ajax/getServiceTicketByQrcodeToken",
        json!({"data":{"members":{"service_ticket":"ticket"}}}),
    )
    .await;
    Mock::given(path("/account/info"))
        .and(query_param("st", "ticket"))
        .respond_with(ResponseTemplate::new(200).insert_header("set-cookie", "__pus=scan; Path=/"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/1/clouddrive/member"))
        .and(header("cookie", "__pus=scan"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "__puus=rotated; Path=/")
                .set_body_json(json!({"data":{"member_id":"u"}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let completed = hook(&uc, "loginQrPoll", json!({"sessionToken":"qr"})).await;
    assert_eq!(completed["status"], "completed");
    assert_eq!(
        completed["credentials"]["cookies"],
        "__pus=scan; __puus=rotated"
    );
    let ali = local_plugin(
        "alipan",
        &server,
        &["https://passport.aliyundrive.com", "https://api.alipan.com"],
    );
    fixture(
        &server,
        "/newlogin/qrcode/generate.do",
        json!({"content":{"data":{"codeContent":"scan","ck":"key","t":1}}}),
    )
    .await;
    let qr = hook(&ali, "loginQrStart", json!({})).await;
    assert_eq!(qr["qrContent"], "scan");
    let ext = base64::engine::general_purpose::STANDARD.encode(
        json!({"pds_login_result":{"accessToken":"qr-access","refreshToken":"qr-refresh"}})
            .to_string(),
    );
    Mock::given(path("/newlogin/qrcode/query.do"))
        .and(body_string_contains("ck=key"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: ["CANCELED", "CONFIRMED"]
                .map(|s| {
                    (
                        200,
                        json!({"content":{"data":{"qrCodeStatus":s,"bizExt":ext}}}).to_string(),
                    )
                })
                .into(),
        })
        .mount(&server)
        .await;
    let token = json!({"sessionToken":qr["sessionToken"]});
    assert_eq!(
        hook(&ali, "loginQrPoll", token.clone()).await["status"],
        "rejected"
    );
    assert_eq!(
        hook(&ali, "loginQrPoll", token).await["credentials"]["refreshToken"],
        "qr-refresh"
    );
    fixture(
        &server,
        "/adrive/v3/share_link/get_share_by_anonymous",
        json!({}),
    )
    .await;
    fixture(
        &server,
        "/v2/share_link/get_share_token",
        json!({"share_token":"bound"}),
    )
    .await;
    for (marker, id, next) in [("", "first", "m2"), ("m2", "second", "")] {
        Mock::given(path("/adrive/v2/file/list_by_share"))
            .and(header("x-share-token", "bound"))
            .and(body_string_contains(format!(r#""marker":"{marker}""#)))
            .and(body_string_contains(r#""parent_file_id":"chosen""#))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items":[{"file_id":id,"name":"n"}],"next_marker":next})),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let open = bound(
        &ali,
        "openShare",
        json!({"url":"https://www.alipan.com/s/share/folder/chosen"}),
    )
    .await;
    assert_eq!(open["nextCursor"], "m2");
    let next = bound(
        &ali,
        "listDir",
        json!({"shareId":"share","cursor":open["nextCursor"],"shareMeta":open["shareMeta"]}),
    )
    .await;
    assert_eq!(next["entries"][0]["entryId"], "second");
    assert_eq!(next["hasMore"], false);
}

#[tokio::test]
async fn test_xunlei_reviewurl_during_staging_resumes_the_existing_restore_and_limits_tokens() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "xunlei",
        &server,
        &[
            "https://api-pan.xunlei.com",
            "https://xluser-ssl.xunlei.com",
        ],
    );
    Mock::given(path("/v1/auth/token"))
        .and(body_string_contains("bound-refresh"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token":"new","refresh_token":"rotated"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        bound(&p, "refreshAuth", json!({})).await["credentials"]["refreshToken"],
        "rotated"
    );
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"captcha_token":"challenge"}),
    )
    .await;
    let challenge = json!({"reviewurl":"https://example.org/review"});
    for (route, hook_name) in [
        ("/drive/v1/about", "checkAccount"),
        ("/drive/v1/share/detail", "listDir"),
    ] {
        fixture(&server, route, challenge.clone()).await;
        assert_eq!(
            bound(&p, hook_name, json!({"shareId":"s"})).await["challengeType"],
            "browser_handoff"
        );
    }
    Mock::given(path("/drive/v1/files"))
        .and(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"dir"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/share/restore"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"restore-id"})))
        .expect(1)
        .mount(&server)
        .await;
    let credit = header("x-captcha-token", "accepted");
    Mock::given(path("/drive/v1/tasks/restore-id"))
        .and(credit)
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":["new"]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/tasks/restore-id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge.clone()))
        .expect(1)
        .mount(&server)
        .await;
    for (parent, files) in [
        (
            "",
            json!([{"id":"dir","name":"loomi-b","kind":"drive#folder"}]),
        ),
        ("dir", json!([])),
    ] {
        Mock::given(path("/drive/v1/files"))
            .and(method("GET"))
            .and(header("x-captcha-token", "accepted"))
            .and(query_param("parent_id", parent))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":files})))
            .expect(1)
            .mount(&server)
            .await;
    }
    fixture(&server, "/drive/v1/files", challenge).await;
    Mock::given(path("/drive/v1/files:batchMove"))
        .and(header("x-captcha-token", "accepted"))
        .and(body_string_contains("new"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut req = json!({"entryIds":["old"],"entries":[{"entryId":"old","name":"f"}],"stagingBatchKey":"b","shareId":"s"});
    for name in ["executeStaging", "queryStaging"] {
        assert_eq!(
            bound(&p, name, req.clone()).await["challengeType"],
            "browser_handoff"
        );
    }
    req["handoff"] = json!({"creditKey":"accepted"});
    assert_eq!(
        bound(&p, "queryStaging", req).await["stagedFids"]["old"],
        "new"
    );
    for n in 0..17 {
        fixture(
            &server,
            &format!("/drive/v1/files/{n}"),
            json!({"web_content_link":"https://cdn.example/file"}),
        )
        .await;
        bound(&p, "resolveSource", json!({"stagedFid":n.to_string()})).await;
    }
    for id in ["16", "0"] {
        bound(&p, "resolveSource", json!({"stagedFid":id})).await;
    }
    let requests = server.received_requests().await.unwrap();
    let count = |id: &str| {
        requests
            .iter()
            .filter(|r| {
                r.url.path() == "/v1/shield/captcha/init"
                    && r.body_json::<Value>().unwrap()["action"]
                        == format!("GET:/drive/v1/files/{id}")
            })
            .count()
    };
    assert_eq!(count("16"), 1);
    assert_eq!(count("0"), 2);
}

#[tokio::test]
async fn test_lanzou_transport_fallback_and_password_scope() {
    let server = MockServer::start().await;
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let down = unused.local_addr().unwrap();
    drop(unused);
    let replacements = format!(
        r#"(domain==="lanzoux.com"?"http://{down}":"{}")"#,
        server.uri()
    );
    let b = build_rewritten_bundle(
        "lanzou",
        &[("\"https://\" + domain", &replacements)],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        b.manifest_json,
        b.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let p = PluginSandbox::new(
        Arc::new(manifest),
        b.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: Default::default(),
            kv: Default::default(),
        }),
    );
    Mock::given(path("/item"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<title>file</title>down_p"))
        .mount(&server)
        .await;
    let url = "https://lanzoux.com/item";
    let first = hook(&p, "openShare", json!({"url":url,"accessCode":"first"})).await;
    let second = hook(&p, "openShare", json!({"url":url,"accessCode":"second"})).await;
    assert!(!first.to_string().contains("first"));
    for (code, meta) in [
        ("first", &first["shareMeta"]),
        ("second", &second["shareMeta"]),
    ] {
        Mock::given(path("/ajaxm.php"))
            .and(body_string_contains(format!("p={code}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":3})))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            p.invoke(
                "resolveSource",
                json!({"shareMeta":meta,"entryId":"item","accessCode":code}),
                None,
                false,
                false
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::BadAccessCode
        );
    }
    assert_eq!(
        p.invoke(
            "resolveSource",
            json!({"shareMeta":first["shareMeta"],"entryId":"item"}),
            None,
            false,
            false
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::BadAccessCode
    );
    assert_eq!(
        p.invoke(
            "openShare",
            json!({"url":"https://lanzoux.com/gone"}),
            None,
            false,
            false
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ShareExpiredOrInvalid
    );
}

#[tokio::test]
async fn test_xunlei_timeout_reconciles_task_without_resubmitting_restore() {
    let server = MockServer::start().await;
    let origin = server.uri();
    let b = build_rewritten_bundle(
        "xunlei",
        &[
            ("https://api-pan.xunlei.com", &origin),
            ("https://xluser-ssl.xunlei.com", &origin),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        b.manifest_json,
        b.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let p = PluginSandbox::with_timeout(
        Arc::new(manifest),
        b.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: RwLock::new(BTreeMap::from([(
                "xunlei:a".into(),
                AccountCredentials {
                    access_token: Some("bound".into()),
                    refresh_token: None,
                    cookies: None,
                    expires_at: None,
                    extra: Default::default(),
                },
            )])),
            kv: Default::default(),
        }),
        std::time::Duration::from_millis(800),
    );
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"captcha_token":"ok"}),
    )
    .await;
    for (path_name, body) in [
        ("/drive/v1/files", json!({"id":"d"})),
        ("/drive/v1/share/restore", json!({"task_id":"t"})),
        ("/drive/v1/files:batchMove", json!({})),
    ] {
        Mock::given(path(path_name))
            .and(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(path("/drive/v1/tasks/t"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (200, json!({"phase":"PHASE_TYPE_RUNNING"}).to_string()),
                (
                    200,
                    json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":["new"]}).to_string(),
                ),
            ],
        })
        .expect(2)
        .mount(&server)
        .await;
    for (parent, files) in [
        (
            "",
            json!([{"id":"d","kind":"drive#folder","name":"loomi-timeout"}]),
        ),
        ("d", json!([])),
    ] {
        Mock::given(path("/drive/v1/files"))
            .and(method("GET"))
            .and(query_param("parent_id", parent))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":files})))
            .mount(&server)
            .await;
    }
    let req = json!({"shareId":"s","entryIds":["old"],"entries":[{"entryId":"old","name":"f"}],"stagingBatchKey":"timeout"});
    let err = p
        .invoke(
            "executeStaging",
            req.clone(),
            Some("a".into()),
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginTimeout);
    assert_eq!(
        bound(&p, "queryStaging", req).await["stagedFids"]["old"],
        "new"
    );
}

#[tokio::test]
async fn test_round2_xunlei_refresh_receives_credit() {
    let server = MockServer::start().await;
    let p = local_plugin("xunlei", &server, &["https://xluser-ssl.xunlei.com"]);
    Mock::given(path("/v1/auth/token"))
        .and(header("x-captcha-token", "verified-credit"))
        .and(body_string_contains("bound-refresh"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token":"new","refresh_token":"rotated"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/v1/auth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"reviewurl":"https://example.org/review"})),
        )
        .expect(2)
        .mount(&server)
        .await;
    for key in ["first-attempt", "still-locked", "verified-credit"] {
        let result = bound(&p, "refreshAuth", json!({"handoff":{"creditKey":key}})).await;
        if key == "verified-credit" {
            assert_eq!(result["credentials"]["accessToken"], "new");
        } else {
            assert_eq!(result["challengeType"], "browser_handoff");
        }
    }
}

#[tokio::test]
async fn test_round2_xunlei_duplicate_names_across_batches_use_recorded_ids() {
    let server = MockServer::start().await;
    let (p, storage) = local_plugin_with_storage(
        "xunlei",
        &server,
        &[
            "https://api-pan.xunlei.com",
            "https://xluser-ssl.xunlei.com",
        ],
    );
    let source = (0..101).map(|i| format!("s{i}")).collect::<Vec<_>>();
    let copied = (0..101).map(|i| format!("d{i}")).collect::<Vec<_>>();
    let entries = source
        .iter()
        .map(|id| json!({"entryId":id,"name":"same"}))
        .collect::<Vec<_>>();
    let req = json!({"shareId":"s","stagingBatchKey":"dup","entryIds":source,"entries":entries});
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"captcha_token":"ok"}),
    )
    .await;
    Mock::given(path("/drive/v1/files"))
        .and(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"dir"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/share/restore"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (200, json!({"task_id":"t1"}).to_string()),
                (200, json!({"task_id":"t2"}).to_string()),
            ],
        })
        .expect(2)
        .mount(&server)
        .await;
    for (task, ids) in [("t1", &copied[..100]), ("t2", &copied[100..])] {
        fixture(
            &server,
            &format!("/drive/v1/tasks/{task}"),
            json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":ids}),
        )
        .await;
    }
    Mock::given(path("/drive/v1/files:batchMove"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/files"))
        .and(method("GET"))
        .and(query_param("parent_id", ""))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"files":[{"id":"dir","kind":"drive#folder","name":"loomi-dup"}]}),
        ))
        .mount(&server)
        .await;
    let mut files = copied
        .iter()
        .rev()
        .map(|id| json!({"id":id,"name":"same"}))
        .collect::<Vec<_>>();
    let normal = json!({"files":files});
    files[0]["id"] = json!("unrelated");
    Mock::given(path("/drive/v1/files"))
        .and(method("GET"))
        .and(query_param("parent_id", "dir"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (200, normal.to_string()),
                (200, json!({"files":files}).to_string()),
            ],
        })
        .mount(&server)
        .await;
    let staged = bound(&p, "executeStaging", req.clone()).await;
    let owners: Value = serde_json::from_str(
        &storage
            .kv_get("xunlei", "a", "staging_owners")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(owners["dup"]["stagedFileIds"], json!(copied));
    assert_eq!(owners["dup"]["stagedFileIds"][100], "d100");
    assert_eq!(
        staged["stagedFids"].as_object().unwrap().len(),
        source.len()
    );
    for (original, saved) in source.iter().zip(&copied) {
        assert_eq!(staged["stagedFids"][original], *saved);
    }
    assert_eq!(
        bound(&p, "queryStaging", req.clone()).await["stagedFids"],
        staged["stagedFids"]
    );
    assert_eq!(
        p.invoke("queryStaging", req, Some("a".into()), false, false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ProviderUpstreamChanged
    );
    let clean = json!({"expectedStagingRef":"dir","stagingRef":"dir","expectedAccountId":"a","stagingBatchKey":"dup","expectedBatchKey":"dup"});
    assert_eq!(
        bound(&p, "cleanupStaging", clean).await["status"],
        "retained_manual"
    );
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path().ends_with(":batchTrash"))
    );
}

#[tokio::test]
async fn test_round2_lanzou_connect_timeout_falls_back_before_hook_deadline() {
    init_crypto_provider();
    let server = MockServer::start().await;
    Mock::given(path("/item"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<title>file</title>"))
        .expect(1)
        .mount(&server)
        .await;
    // Keep TCP open but never finish TLS. This exercises the real connect timer,
    // distinct from both connection refusal and a slow response body.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap();
    let replacements = format!(
        r#"(domain==="lanzoux.com"?"https://{host}":"{}")"#,
        server.uri()
    );
    let bundle = build_rewritten_bundle(
        "lanzou",
        &[("\"https://\" + domain", &replacements)],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let p = PluginSandbox::new(
        Arc::new(manifest),
        bundle.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: Default::default(),
            kv: Default::default(),
        }),
    );
    let started = std::time::Instant::now();
    let (result, accepted) = tokio::join!(
        p.invoke(
            "openShare",
            json!({"url":"https://lanzoux.com/item"}),
            None,
            false,
            false
        ),
        tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
    );
    let (_socket, _) = accepted.unwrap().unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_secs(14));
    assert_eq!(result.unwrap()["entries"][0]["entryId"], "item");
}

#[tokio::test]
async fn test_round3_xunlei_real_vault_2000_duplicate_names_and_order() {
    xunlei_large_staging(false).await;
    xunlei_large_staging(true).await;
}

async fn xunlei_large_staging(large_tokens: bool) {
    use loomi_dl_core::{AccountVault, CoreHostPrimitives, VaultMasterKeySource};
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let key = "LOOMI_DL_MASTER_KEY";
    let original = std::env::var_os(key);
    unsafe {
        std::env::set_var(key, "xunlei-contract-test");
    }
    let vault = AccountVault::open_with_source(dir.path(), VaultMasterKeySource::EnvOnly);
    unsafe {
        if let Some(value) = original {
            std::env::set_var(key, value)
        } else {
            std::env::remove_var(key)
        }
    }
    let vault = Arc::new(vault.unwrap());
    let mut credentials = AccountCredentials::default();
    credentials.access_token = Some("bound-token".into());
    vault.set_credentials("xunlei", "a", credentials).unwrap();
    let primitives = Arc::new(CoreHostPrimitives::new(
        vault.clone(),
        Arc::new(StateDb::open(dir.path()).unwrap()),
        true,
        Arc::new(RwLock::new(ProxyConfig::default())),
    ));
    let server = MockServer::start().await;
    let base = server.uri();
    let bundle = build_rewritten_bundle(
        "xunlei",
        &[
            ("https://api-pan.xunlei.com", base.as_str()),
            ("https://xluser-ssl.xunlei.com", base.as_str()),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let plugin = PluginSandbox::new(Arc::new(manifest), bundle.plugin_js.into(), primitives);
    let source = (0..2000).map(|i| format!("s{i:019}")).collect::<Vec<_>>();
    let copied = (0..2000).map(|i| format!("d{i:019}")).collect::<Vec<_>>();
    let entries = source
        .iter()
        .map(|id| json!({"entryId":id,"name":"same"}))
        .collect::<Vec<_>>();
    let req = json!({"shareId":"s","entryIds":source,"entries":entries,"stagingBatchKey":"large"});
    if large_tokens {
        // A provider can return IDs far larger than the source IDs used for preflight.
        Mock::given(path("/drive/v1/files"))
            .and(method("POST"))
            .and(body_string_contains("loomi-overflow"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"overflow-dir"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/drive/v1/share/restore"))
            .and(body_string_contains("short-id"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "task_id":"overflow-task","file_ids":["z".repeat(64 * 1024)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/drive/v1/files"))
            .and(method("GET"))
            .and(query_param("parent_id", "overflow-dir"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
            .mount(&server)
            .await;
    }
    Mock::given(path("/v1/shield/captcha/init"))
        .respond_with(move |req: &Request| {
            let action = req.body_json::<Value>().unwrap();
            let token = if !large_tokens {
                "ok".to_owned()
            } else if action["action"] == "GET:/drive/v1/tasks/task19" {
                "x".repeat(1024)
            } else {
                "x".repeat(858)
            };
            ResponseTemplate::new(200).set_body_json(json!({"captcha_token":token}))
        })
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/files"))
        .and(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"dir"})))
        .expect(1)
        .mount(&server)
        .await;
    let mut tasks = Vec::new();
    for (i, ids) in copied.chunks(100).enumerate() {
        tasks.push((
            200,
            json!({"task_id":format!("task{i}"),"file_ids":ids}).to_string(),
        ));
        fixture(
            &server,
            &format!("/drive/v1/tasks/task{i}"),
            json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":ids}),
        )
        .await;
        let page = 19 - i;
        let mut result = json!({"files":ids.iter().rev().map(|id|json!({"id":id,"name":"same"})).collect::<Vec<_>>()});
        if page < 19 {
            result["next_page_token"] = json!((page + 1).to_string());
        }
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir"))
            .and(query_param(
                "page_token",
                if page == 0 {
                    String::new()
                } else {
                    page.to_string()
                },
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(result))
            .mount(&server)
            .await;
    }
    Mock::given(path("/drive/v1/share/restore"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: tasks,
        })
        .expect(20)
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/files:batchMove"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(20)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", ""))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"files":[{"id":"dir","name":"loomi-large","kind":"drive#folder"},
                {"id":"overflow-dir","name":"loomi-overflow","kind":"drive#folder"}]}),
        ))
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/files:batchTrash"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let oversized = json!({"entryIds":source.iter().map(|s|s.repeat(2)).collect::<Vec<_>>(),"shareId":"s","stagingBatchKey":"oversized"});
    let rejected = plugin
        .invoke("executeStaging", oversized, Some("a".into()), false, false)
        .await
        .unwrap_err();
    assert_eq!(rejected.code, ErrorCode::InvalidArgument);
    assert!(server.received_requests().await.unwrap().is_empty());
    let staged = bound(&plugin, "executeStaging", req.clone()).await;
    for (s, d) in source.iter().zip(&copied) {
        assert_eq!(staged["stagedFids"][s], *d);
    }
    let raw = vault
        .kv_get("xunlei", "a", "staging_owners")
        .unwrap()
        .unwrap();
    let ledger: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(ledger["large"]["stagedFileIds"], json!(copied));
    assert!(ledger["large"]["pending"].is_null());
    if large_tokens {
        let cache = vault
            .kv_get("xunlei", "a", "captcha_tokens")
            .unwrap()
            .unwrap();
        let tokens = serde_json::from_str::<Vec<Value>>(&cache).unwrap();
        assert!(tokens.len() < 16);
        let repeat = bound(&plugin, "executeStaging", req.clone()).await;
        assert_eq!(repeat["stagedFids"], staged["stagedFids"]);
    }
    assert_eq!(
        bound(&plugin, "queryStaging", req.clone()).await["stagedFids"],
        staged["stagedFids"]
    );
    let mut wrong = req;
    wrong["entryIds"].as_array_mut().unwrap().swap(0, 1999);
    assert_eq!(
        plugin
            .invoke("queryStaging", wrong, Some("a".into()), false, false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ProviderUpstreamChanged
    );
    let clean = json!({"expectedStagingRef":"dir","stagingRef":"dir","expectedAccountId":"a","stagingBatchKey":"large","expectedBatchKey":"large"});
    assert_eq!(
        bound(&plugin, "cleanupStaging", clean).await["status"],
        "trashed"
    );
    assert_eq!(
        vault
            .kv_get("xunlei", "a", "staging_owners")
            .unwrap()
            .as_deref(),
        Some("{}")
    );
    if large_tokens {
        let req = json!({"shareId":"s","entryIds":["short-id"],"stagingBatchKey":"overflow"});
        for code in [
            ErrorCode::InvalidArgument,
            ErrorCode::ProviderUpstreamChanged,
        ] {
            let err = plugin
                .invoke(
                    "executeStaging",
                    req.clone(),
                    Some("a".into()),
                    false,
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, code);
            assert!(err.message.contains("loomi-overflow"), "{}", err.message);
        }
    }
}

#[tokio::test]
async fn test_round7_pixeldrain_directory_traversal_limits_and_challenge_routes() {
    let server = MockServer::start().await;
    let p = local_plugin("pixeldrain", &server, &["https://pixeldrain.com"]);
    for (kind, route) in [
        ("u", "file/gate/info"),
        ("l", "list/gate"),
        ("d", "filesystem/gate"),
    ] {
        Mock::given(path(format!("/api/{route}")))
            .and(header("cookie", "new=1"))
            .and(header("user-agent", "primary"))
            .respond_with(
                ResponseTemplate::new(403).set_body_json(json!({"value":"hotlink_detected"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let result=hook(&p,"openShare",json!({"url":format!("https://pixeldrain.com/{kind}/gate"),
        "handoff":{"cookies":"new=1","userAgent":"primary","extraHeaders":{"cookie":"shadow","user-agent":"shadow"}}})).await;
        assert_eq!(
            result["challengeUrl"],
            format!("{}/{kind}/gate", server.uri())
        );
        assert!(result.get("shareMeta").is_none() && result.get("shareId").is_none());
    }
    for (index, name) in ["", ".", "..", "a/b", "a\\b", "a\0b"].iter().enumerate() {
        fixture(
            &server,
            &format!("/api/filesystem/dir{index}"),
            json!({"children":[{"name":name}]}),
        )
        .await;
        let err = p
            .invoke(
                "openShare",
                json!({"url":format!("https://pixeldrain.com/d/dir{index}")}),
                None,
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);
    }
    for limit in [json!(0), json!(-1), json!(1.2), json!("1")] {
        let err = p
            .invoke(
                "openShare",
                json!({"url":"https://pixeldrain.com/d/gate","limit":limit}),
                None,
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
    fixture(&server, "/api/user", json!({"value":"hotlink_detected"})).await;
    let err = p
        .invoke("checkAccount", json!({}), Some("a".into()), false, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthExpired);
}

#[tokio::test]
async fn test_round7_mediafire_and_buzz_headers_error_pages_and_folder_classes() {
    let server = MockServer::start().await;
    let media = local_plugin("mediafire", &server, &["https://www.mediafire.com"]);
    let buzz = local_plugin("buzzheavier", &server, &[]);
    let handoff = json!({"userAgent":"selected","cookies":"verified=1","extraHeaders":{"user-agent":"shadow","Cookie":"shadow"}});
    Mock::given(path("/api/1.5/file/get_info.php"))
        .and(header("cookie", "verified=1"))
        .and(header("user-agent", "selected"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"response":{"file_info":{"quickkey":"abc","filename":"abc","size":""}}}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let opened = hook(
        &media,
        "openShare",
        json!({"url":"https://mediafire.com/file/abc","handoff":handoff}),
    )
    .await;
    assert!(opened["entries"][0].get("sizeBytes").is_none());
    Mock::given(path("/file/bad"))
        .respond_with(
            ResponseTemplate::new(500).set_body_string(
                "<a id='downloadButton' href='https://download1.mediafire.com/bad'>",
            ),
        )
        .mount(&server)
        .await;
    assert_eq!(
        media
            .invoke(
                "resolveSource",
                json!({"entryId":"bad"}),
                None,
                false,
                false
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::ProviderUpstreamChanged
    );
    Mock::given(path("/folder"))
        .and(header("cookie", "verified=1"))
        .and(header("user-agent", "selected"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<i class='entry folder item'>"))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        buzz.invoke(
            "resolveSource",
            json!({"shareMeta":{"page":format!("{}/folder",server.uri())},"handoff":handoff}),
            None,
            false,
            false
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn test_round7_uc_poll_budget_and_cookie_deletion() {
    let server = MockServer::start().await;
    let base = server.uri();
    // Substitute only the clock delay. All sixty polls traverse the native HTTP bridge.
    let bundle = build_rewritten_bundle(
        "uc",
        &[
            ("https://pc-api.uc.cn", &base),
            (
                "await host.sleep(intervalMs);",
                "if (intervalMs !== 1000) throw Error('interval');",
            ),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let p = PluginSandbox::new(
        Arc::new(manifest),
        bundle.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: Default::default(),
            kv: Default::default(),
        }),
    );
    Mock::given(path("/1/clouddrive/member"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "__pus=; Max-Age=0")
                .set_body_json(json!({"data":{"member_id":"test"}})),
        )
        .mount(&server)
        .await;
    let login = hook(&p, "loginToken", json!({"tokenInput":"__pus=valid"})).await;
    assert_eq!(login["credentials"]["cookies"], "__pus=valid");
    fixture(&server, "/1/clouddrive/file", json!({"data":{"fid":"dir"}})).await;
    fixture(
        &server,
        "/1/clouddrive/share/sharepage/save",
        json!({"data":{"task_id":"pending"}}),
    )
    .await;
    Mock::given(path("/1/clouddrive/task"))
        .and(query_param("task_id", "pending"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data":{"status":1}})))
        .expect(60)
        .mount(&server)
        .await;
    let err=p.invoke("executeStaging",json!({"entryIds":["x"],"entryTokens":["token"],"shareId":"s","shareMeta":{"stoken":"s"},"stagingBatchKey":"poll"}),Some("a".into()),false,false).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::NetworkErrorOrTimeout, "{err}");
}

#[tokio::test]
async fn test_round7_cross_page_duplicate_blocks_staging_and_cleanup_for_all_providers() {
    for id in ["uc", "alipan", "xunlei"] {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            id,
            &server,
            &[
                "https://pc-api.uc.cn",
                "https://api.alipan.com",
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        let record = json!({"batch":{"stagingRef":"owned","cloudDirName":"loomi-batch","accountId":"a","createdAt":chrono::Utc::now().timestamp_millis()}});
        host.kv_set(id, "a", "staging_owners", &record.to_string())
            .await
            .unwrap();
        fixture(
            &server,
            "/v2/user/get",
            json!({"user_id":"u","default_drive_id":"d"}),
        )
        .await;
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"ok"}),
        )
        .await;
        for (page, identity) in [(1, "owned"), (2, "other")] {
            let (matcher, body) = match id {
                "uc" => {
                    let mut rows =
                        vec![json!({"fid":identity,"file_name":"loomi-batch","dir":true})];
                    if page == 1 {
                        rows.extend((1..100).map(|i|json!({"fid":format!("unrelated{i}"),"file_name":"other","dir":false})));
                    }
                    (
                        Mock::given(path("/1/clouddrive/file/sort"))
                            .and(query_param("_page", page.to_string())),
                        json!({"data":{"list":rows}}),
                    )
                }
                "alipan" => (
                    Mock::given(path("/adrive/v3/file/list")).and(body_string_contains(
                        if page == 1 {
                            r#""marker":"""#
                        } else {
                            r#""marker":"more""#
                        },
                    )),
                    json!({"items":[{"file_id":identity,"name":"loomi-batch","type":"folder"}],"next_marker":if page==1{"more"}else{""}}),
                ),
                _ => (
                    Mock::given(path("/drive/v1/files")).and(query_param(
                        "page_token",
                        if page == 1 { "" } else { "more" },
                    )),
                    json!({"files":[{"id":identity,"name":"loomi-batch","kind":"drive#folder"}],"next_page_token":if page==1{"more"}else{""}}),
                ),
            };
            matcher
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(2)
                .mount(&server)
                .await;
        }
        let req = json!({"stagingBatchKey":"batch","expectedBatchKey":"batch","stagingRef":"owned","expectedStagingRef":"owned","expectedAccountId":"a"});
        let err = p
            .invoke("queryStaging", req.clone(), Some("a".into()), false, false)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged, "{id}");
        assert_eq!(
            bound(&p, "cleanupStaging", req).await["status"],
            "retained_manual",
            "{id}"
        );
    }
}

#[tokio::test]
async fn test_round7_xunlei_share_token_and_terminal_restore_retry() {
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "xunlei",
        &server,
        &[
            "https://api-pan.xunlei.com",
            "https://xluser-ssl.xunlei.com",
        ],
    );
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"captcha_token":"ok"}),
    )
    .await;
    Mock::given(path("/drive/v1/share/detail"))
        .and(query_param("pass_code_token", "opaque+token"))
        .and(query_param("parent_id", "child"))
        .and(query_param("page_token", "page"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
        .expect(1)
        .mount(&server)
        .await;
    bound(&p,"listDir",json!({"shareId":"s","parentId":"child","cursor":"page","shareMeta":{"passCodeToken":"opaque+token"}})).await;
    let received = server.received_requests().await.unwrap();
    let list = received
        .iter()
        .find(|r| r.url.path() == "/drive/v1/share/detail")
        .unwrap();
    assert!(!list.url.query_pairs().any(|(k, _)| k == "pass_code"));
    for key in ["share_status", "error", "error_description"] {
        let mut body = json!({"error":"generic","share_status":"EXPIRED"});
        body[key] = json!(if key == "error" {
            "PASS_CODE_EMPTY"
        } else {
            "PASS_CODE_ERROR"
        });
        Mock::given(path("/drive/v1/share/detail"))
            .and(query_param("share_id", key))
            .respond_with(ResponseTemplate::new(400).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let err = p
            .invoke(
                "listDir",
                json!({"shareId":key}),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::BadAccessCode, "{key}");
    }
    Mock::given(path("/drive/v1/files"))
        .and(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"d"})))
        .expect(1)
        .mount(&server)
        .await;
    for (parent, files) in [
        (
            "",
            json!([{"id":"d","name":"loomi-retry","kind":"drive#folder"}]),
        ),
        ("d", json!([])),
    ] {
        Mock::given(path("/drive/v1/files"))
            .and(method("GET"))
            .and(query_param("parent_id", parent))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":files})))
            .mount(&server)
            .await;
    }
    Mock::given(path("/drive/v1/share/restore"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (200, json!({"task_id":"bad"}).to_string()),
                (200, json!({"task_id":"good"}).to_string()),
            ],
        })
        .expect(2)
        .mount(&server)
        .await;
    fixture(
        &server,
        "/drive/v1/tasks/bad",
        json!({"phase":"PHASE_TYPE_ERROR","message":"remote failure"}),
    )
    .await;
    fixture(
        &server,
        "/drive/v1/tasks/good",
        json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":["new"]}),
    )
    .await;
    fixture(&server, "/drive/v1/files:batchMove", json!({})).await;
    let req = json!({"entryIds":["old"],"shareId":"s","stagingBatchKey":"retry"});
    let err = p
        .invoke(
            "executeStaging",
            req.clone(),
            Some("a".into()),
            false,
            false,
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("remote failure"), "{err}");
    let raw = host
        .kv_get("xunlei", "a", "staging_owners")
        .await
        .unwrap()
        .unwrap();
    let stored: Value = serde_json::from_str(&raw).unwrap();
    assert!(stored["retry"].get("pending").is_none());
    assert_eq!(
        bound(&p, "queryStaging", req).await["stagedFids"]["old"],
        "new"
    );
}

#[tokio::test]
async fn test_alipan_gb18030_qr_invalid_session_create_with_folders_batch_and_404_split() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "alipan",
        &server,
        &[
            "https://api.alipan.com",
            "https://auth.alipan.com",
            "https://passport.aliyundrive.com",
        ],
    );
    // 1. Invalid sessionToken JSON / missing ck or t return INVALID_ARGUMENT.
    for bad in ["{bad-json", r#"{"ck":"only"}"#, r#"{"t":"123"}"#] {
        let err = p
            .invoke(
                "loginQrPoll",
                json!({"sessionToken": bad}),
                None,
                false,
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "sessionToken={bad}");
    }
    // 2. Real GB18030 bizExt JSON with 0x81 0x5C (`乗`) decodes cleanly.
    Mock::given(method("POST"))
        .and(path("/newlogin/qrcode/query.do"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content": {
                "data": {
                    "qrCodeStatus": "CONFIRMED",
                    "bizExt": "eyJwZHNfbG9naW5fcmVzdWx0Ijp7ImFjY2Vzc190b2tlbiI6ImF0IiwicmVmcmVzaF90b2tlbiI6InJ0IiwidXNlcl9pZCI6InUxIiwiZGVmYXVsdF9kcml2ZV9pZCI6ImQxIiwiZXhwaXJlc19pbiI6NzIwMCwibmlja19uYW1lIjoise25poFcIn19"
                }
            }
        })))
        .mount(&server)
        .await;
    let qr = hook(
        &p,
        "loginQrPoll",
        json!({"sessionToken": r#"{"ck":"c","t":"1"}"#}),
    )
    .await;
    assert_eq!(qr["status"], "completed");
    assert_eq!(qr["credentials"]["accessToken"], "at");
    assert_eq!(qr["profile"]["uid"], "u1");

    // 3. Staging hits /adrive/v2/file/createWithFolders and /adrive/v2/batch omits top-level drive_id.
    fixture(
        &server,
        "/v2/user/get",
        json!({"user_id":"u","default_drive_id":"d"}),
    )
    .await;
    fixture(&server, "/users/v1/users/device/create_session", json!({})).await;
    fixture(
        &server,
        "/adrive/v2/file/createWithFolders",
        json!({"file_id":"folder-1"}),
    )
    .await;
    fixture(
        &server,
        "/adrive/v2/batch",
        json!({"responses":[{"id":"old","status":200,"body":{"file_id":"new"}}]}),
    )
    .await;
    let staged = bound(
        &p,
        "executeStaging",
        json!({"entryIds":["old"],"stagingBatchKey":"b1","shareId":"s","shareMeta":{"shareToken":"t"}}),
    )
    .await;
    assert_eq!(staged["stagedFids"]["old"], "new");
    let reqs = server.received_requests().await.unwrap();
    let batch_req = reqs
        .iter()
        .find(|r| r.url.path() == "/adrive/v2/batch")
        .unwrap();
    let batch_body: Value = batch_req.body_json().unwrap();
    assert!(
        batch_body.get("drive_id").is_none(),
        "batch payload must not inject top-level drive_id: {batch_body}"
    );

    // 4. 404 classification: NotFound -> 44, NotFound.ShareLink / NotFound.File -> 45.
    Mock::given(path("/v2/share_link/get_share_token"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    404,
                    json!({"code":"NotFound","message":"route missing"}).to_string(),
                ),
                (404, json!({"code":"NotFound.ShareLink"}).to_string()),
                (404, json!({"code":"NotFound.File"}).to_string()),
            ],
        })
        .mount(&server)
        .await;
    fixture(
        &server,
        "/adrive/v3/share_link/get_share_by_anonymous",
        json!({"share_name":"ok"}),
    )
    .await;
    for expected in [
        ErrorCode::ProviderUpstreamChanged,
        ErrorCode::ShareExpiredOrInvalid,
        ErrorCode::ShareExpiredOrInvalid,
    ] {
        let err = p
            .invoke(
                "openShare",
                json!({"url":"https://www.alipan.com/s/abc123"}),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, expected);
    }
}

#[tokio::test]
async fn test_xunlei_live_web_sign_detail_pagination_and_legacy_restore_failed_migration() {
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "xunlei",
        &server,
        &[
            "https://api-pan.xunlei.com",
            "https://xluser-ssl.xunlei.com",
        ],
    );
    // 1. match extracts ?pwd= and ?pass_code=.
    assert_eq!(
        hook(
            &p,
            "match",
            json!({"url":"https://pan.xunlei.com/s/abc?pwd=pw1"})
        )
        .await["accessCodeHint"],
        "pw1"
    );
    assert_eq!(
        hook(
            &p,
            "match",
            json!({"url":"https://pan.xunlei.com/s/abc?pass_code=pw2"})
        )
        .await["accessCodeHint"],
        "pw2"
    );

    // 2. Seed invalid overrides and verify safe fallback to 1.93.53 + 15-round web salts.
    host.kv_set("xunlei", "a", "user_id", "u-live")
        .await
        .unwrap();
    host.kv_set("xunlei", "a", "client_version_override", "   ")
        .await
        .unwrap();
    host.kv_set("xunlei", "a", "captcha_salts_override", "[123]")
        .await
        .unwrap();
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"captcha_token":"live-tok","expires_in":300}),
    )
    .await;
    fixture(
        &server,
        "/drive/v1/share",
        json!({"files":[{"id":"d1","name":"folder","kind":"drive#folder"}],"pass_code_token":"pt1","next_page_token":"p2"}),
    )
    .await;
    fixture(
        &server,
        "/drive/v1/share/detail",
        json!({"files":[{"id":"f2","name":"file2.bin","kind":"drive#file","size":"12"}],"pass_code_token":"pt1"}),
    )
    .await;
    let opened = bound(
        &p,
        "openShare",
        json!({"url":"https://pan.xunlei.com/s/abc","accessCode":"pw1"}),
    )
    .await;
    assert_eq!(opened["hasMore"], true);
    let page2 = bound(
        &p,
        "listDir",
        json!({"shareId":"abc","parentId":"","cursor":"p2","shareMeta":opened["shareMeta"]}),
    )
    .await;
    assert_eq!(page2["entries"][0]["entryId"], "f2");
    let sub = bound(
        &p,
        "listDir",
        json!({"shareId":"abc","parentId":"d1","shareMeta":opened["shareMeta"]}),
    )
    .await;
    assert_eq!(sub["entries"][0]["entryId"], "f2");

    let reqs = server.received_requests().await.unwrap();
    let cap_req = reqs
        .iter()
        .find(|r| r.url.path() == "/v1/shield/captcha/init")
        .unwrap();
    assert!(cap_req.headers.get("authorization").is_none());
    assert_eq!(cap_req.headers["x-client-version"], "1.93.53");
    assert_eq!(cap_req.headers["referer"], "https://pan.xunlei.com/");
    let cap_body: Value = cap_req.body_json().unwrap();
    let meta = &cap_body["meta"];
    assert_eq!(meta["package_name"], "pan.xunlei.com");
    assert_eq!(meta["client_version"], "1.93.53");
    assert_eq!(meta["user_id"], "u-live");
    let ts = meta["timestamp"].as_str().unwrap();
    let dev = cap_body["device_id"].as_str().unwrap();
    let cid = cap_body["client_id"].as_str().unwrap();
    let salts = [
        "yTP3WC",
        "5GS1SSNCRObOc7",
        "atqEtdbML",
        "4bZLdTk4gM/3EfnvrvEoI4X7Wc1kB9",
        "3+14s9a",
        "w/UlY/dGNHm9rGQyXV1Co7",
        "PO7YhjkWCuNQvUz",
        "HMUQU//0/H9",
        "lMZdYAwM7XV4LWKHh/CQutSM6i",
        "UdCArKGY2405k+2V6ZRKx",
        "8btgR",
        "jm5q/Q3hR3XTMPxB2oGTVhWBs",
        "0l+U5Z",
        "mEnUV9xgNE84QuEJ1OX+eljUDIX",
        "YUivl+m5coDiNXOrboAAcTYH5",
    ];
    let mut acc = format!("{cid}1.93.53pan.xunlei.com{dev}{ts}");
    for salt in salts {
        acc = hex::encode(md5::Md5::digest(format!("{acc}{salt}").as_bytes()));
    }
    assert_eq!(meta["captcha_sign"], format!("1.{acc}"));

    // 3. Legacy object-map ledger with restoreFailed=true and missing pending migrates safely.
    let now_ms = chrono::Utc::now().timestamp_millis();
    host.kv_set(
        "xunlei",
        "a",
        "staging_owners",
        &json!({
            "legacy-rf": {
                "stagingRef": "dir-leg",
                "cloudDirName": "loomi-legacy-rf",
                "accountId": "a",
                "createdAt": now_ms,
                "stagedFileIds": {},
                "restoreFailed": true
            }
        })
        .to_string(),
    )
    .await
    .unwrap();
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", ""))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"files":[{"id":"dir-leg","name":"loomi-legacy-rf","kind":"drive#folder"}]}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/files"))
        .and(query_param("parent_id", "dir-leg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
        .mount(&server)
        .await;
    fixture(
        &server,
        "/drive/v1/share/restore",
        json!({"task_id":"t-leg"}),
    )
    .await;
    fixture(
        &server,
        "/drive/v1/tasks/t-leg",
        json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":["new-1"]}),
    )
    .await;
    fixture(&server, "/drive/v1/files:batchMove", json!({})).await;
    let migrated = bound(
        &p,
        "queryStaging",
        json!({"entryIds":["old-1"],"shareId":"abc","stagingBatchKey":"legacy-rf"}),
    )
    .await;
    assert_eq!(migrated["stagedFids"]["old-1"], "new-1");
    let ledger: Value = serde_json::from_str(
        &host
            .kv_get("xunlei", "a", "staging_owners")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(ledger["legacy-rf"]["stagedFileIds"].is_array());
}

#[tokio::test]
async fn test_lanzou_real_dir_proxy_stub_cookie_priority_and_zt_states() {
    let server = MockServer::start().await;
    let origin = server.uri();
    let bundle = build_rewritten_bundle(
        "lanzou",
        &[
            ("\"https://\" + domain", &format!("\"{origin}\"")),
            ("data.dom +", &format!("\"{origin}\" +")),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let p = PluginSandbox::new(
        Arc::new(manifest),
        bundle.plugin_js.into(),
        Arc::new(TestPrimitives {
            creds: Default::default(),
            kv: Default::default(),
        }),
    );
    let real_html = r#"
        <script type="application/ld+json">{"fid":"wrong-ld"}</script>
        <script>
            document.title = "demo";
            document.getElementById("save").addEventListener("click", function(){});
            var _gwlcm = "tok-" + "123";
            var _kk = "sig-" + "456";
            var pgs = 1;
            function file() {
                $.ajax({
                    type: 'post',
                    url: '/filemoreajax.php?file=9876',
                    data: { 'lx':2,'fid':9876,'uid':'5432','pg':pgs,'rep':'0','t':_gwlcm,'k':_kk,'up':1,'pwd':pwd },
                    dataType: 'json'
                });
            }
        </script>
        <script>
            $.ajax({ url: '/savep.php', data: { 'fid': 1, 'uid': 'evil' } });
        </script>
    "#;
    Mock::given(path("/b01real"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "acw_tc=landing1; Path=/")
                .insert_header("set-cookie", "cdn_sec_tc=cdn1; Path=/")
                .set_body_string(real_html),
        )
        .mount(&server)
        .await;
    let page1_rows: Vec<_> = (0..50)
        .map(|i| json!({"id": format!("f{i}"), "name_all": format!("f{i}.zip"), "size": "2 M"}))
        .collect();
    Mock::given(path("/filemoreajax.php"))
        .and(query_param("file", "9876"))
        .and(body_string_contains("pg=1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":1,"text":page1_rows})))
        .mount(&server)
        .await;
    Mock::given(path("/filemoreajax.php"))
        .and(query_param("file", "9876"))
        .and(body_string_contains("pg=2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"zt":1,"text":[{"id":"f51","name_all":"last.zip","size":"1 M"}]}),
        ))
        .mount(&server)
        .await;
    let opened = hook(
        &p,
        "openShare",
        json!({"url":"https://w1.lanzn.com/b01real"}),
    )
    .await;
    assert_eq!(opened["entries"].as_array().unwrap().len(), 50);
    assert_eq!(opened["hasMore"], true);
    let page2 = hook(
        &p,
        "listDir",
        json!({
            "shareMeta": opened["shareMeta"],
            "cursor": opened["nextCursor"],
            "handoff": { "cookies": "acw_tc=manual" }
        }),
    )
    .await;
    assert_eq!(page2["entries"][0]["entryId"], "f51");
    let reqs = server.received_requests().await.unwrap();
    let p2_req = reqs
        .iter()
        .find(|r| {
            r.url.path() == "/filemoreajax.php" && String::from_utf8_lossy(&r.body).contains("pg=2")
        })
        .unwrap();
    let p2_body = String::from_utf8_lossy(&p2_req.body);
    assert!(p2_body.contains("t=tok-123"));
    assert!(p2_body.contains("k=sig-456"));
    assert!(p2_body.contains("fid=9876"));
    assert!(p2_body.contains("uid=5432"));
    let p2_cookie = p2_req.headers["cookie"].to_str().unwrap();
    assert!(p2_cookie.contains("acw_tc=manual"));
    assert!(!p2_cookie.contains("acw_tc=landing1"));
    assert!(p2_cookie.contains("cdn_sec_tc=cdn1"));
    assert_eq!(p2_req.headers["origin"].to_str().unwrap(), origin);

    // zt=2 empty, zt=3 bad password, zt=4 retries once then splits quota vs upstream changed.
    Mock::given(path("/bzt2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(real_html))
        .mount(&server)
        .await;
    Mock::given(path("/filemoreajax.php"))
        .and(query_param("file", "9876"))
        .and(body_string_contains("pg=9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":2,"text":[]})))
        .mount(&server)
        .await;
    let empty = hook(
        &p,
        "listDir",
        json!({"shareMeta": opened["shareMeta"], "cursor": "9"}),
    )
    .await;
    assert_eq!(empty["entries"], json!([]));
    assert_eq!(empty["hasMore"], false);

    Mock::given(path("/filemoreajax.php"))
        .and(query_param("file", "9876"))
        .and(body_string_contains("pg=8"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":3,"info":"密码错误"})))
        .mount(&server)
        .await;
    let bad_pwd = p
        .invoke(
            "listDir",
            json!({"shareMeta": opened["shareMeta"], "cursor": "8"}),
            None,
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_pwd.code, ErrorCode::BadAccessCode);

    Mock::given(path("/filemoreajax.php"))
        .and(query_param("file", "9876"))
        .and(body_string_contains("pg=7"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"zt":4,"info":"请求频繁请稍候"})),
        )
        .mount(&server)
        .await;
    let quota_err = p
        .invoke(
            "listDir",
            json!({"shareMeta": opened["shareMeta"], "cursor": "7"}),
            None,
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(quota_err.code, ErrorCode::QuotaExceeded);

    Mock::given(path("/filemoreajax.php"))
        .and(query_param("file", "9876"))
        .and(body_string_contains("pg=6"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":4,"info":"签名已失效"})))
        .mount(&server)
        .await;
    let changed_err = p
        .invoke(
            "listDir",
            json!({"shareMeta": opened["shareMeta"], "cursor": "6"}),
            None,
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(changed_err.code, ErrorCode::ProviderUpstreamChanged);
    assert!(changed_err.message.contains("签名已失效"));
}

#[tokio::test]
async fn test_gofile_generate_wt_charcodeat_4h_fail_closed_and_guest_renew() {
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "gofile",
        &server,
        &["https://api.gofile.io", "https://gofile.io"],
    );
    Mock::given(path("/js/wt.obf.js"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"
            function generateWT(tok) {
                var slot = Math.floor(Date.now() / 14400000);
                var s = navigator.userAgent + "::en-US::" + tok + "::" + slot + "::live-dyn-salt";
                var acc = 0;
                for (var i = 0; i < s.length; i++) acc = (acc + s.charCodeAt(i)) | 0;
                return String(acc);
            }
            "#,
        ))
        .mount(&server)
        .await;
    Mock::given(path("/accounts"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    200,
                    json!({"status":"ok","data":{"token":"guest-old"}}).to_string(),
                ),
                (
                    200,
                    json!({"status":"ok","data":{"token":"guest-new"}}).to_string(),
                ),
            ],
        })
        .mount(&server)
        .await;
    Mock::given(path("/contents/gf1"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (401, json!({"status":"error-token"}).to_string()),
                (200, json!({"status":"ok","data":{"children":{"f1":{"id":"f1","name":"a.bin","type":"file","link":"https://store.gofile.io/download/a"}}}}).to_string()),
            ],
        })
        .mount(&server)
        .await;
    let src = hook(
        &p,
        "resolveSource",
        json!({"shareId":"gf1","entryId":"f1","shareMeta":{}}),
    )
    .await;
    assert_eq!(src["url"], "https://store.gofile.io/download/a");
    assert_eq!(src["headers"]["Cookie"], "accountToken=guest-new");
    let reqs = server.received_requests().await.unwrap();
    let content_req = reqs
        .iter()
        .find(|r| r.url.path() == "/contents/gf1")
        .unwrap();
    assert_eq!(content_req.headers["x-bl"], "en-US");
    let slot = chrono::Utc::now().timestamp() / 14400;
    let expected_wt = hex::encode(Sha256::digest(format!(
        "{}::en-US::guest-old::{slot}::live-dyn-salt",
        content_req.headers["user-agent"].to_str().unwrap()
    )));
    assert_eq!(content_req.headers["x-website-token"], expected_wt);

    // Fail-closed test: expired salt (> 4h) + failing wt.obf.js must NOT call /contents/.
    let fail_server = MockServer::start().await;
    let (fail_p, fail_host) = local_plugin_with_storage(
        "gofile",
        &fail_server,
        &["https://api.gofile.io", "https://gofile.io"],
    );
    let stale_ms = chrono::Utc::now().timestamp_millis() - (4 * 3600 * 1000 + 60_000);
    fail_host
        .kv_set("gofile", "__default__", "wt_salt", "ancient-banned-salt")
        .await
        .unwrap();
    fail_host
        .kv_set(
            "gofile",
            "__default__",
            "wt_salt_time",
            &stale_ms.to_string(),
        )
        .await
        .unwrap();
    fixture(
        &fail_server,
        "/accounts",
        json!({"status":"ok","data":{"token":"guest-fc"}}),
    )
    .await;
    Mock::given(path("/js/wt.obf.js"))
        .respond_with(ResponseTemplate::new(500).set_body_string("broken"))
        .mount(&fail_server)
        .await;
    let err = fail_p
        .invoke(
            "openShare",
            json!({"url":"https://gofile.io/d/gf2"}),
            None,
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);
    assert!(err.message.contains("loomi-dl plugins install"));
    let fail_reqs = fail_server.received_requests().await.unwrap();
    assert_eq!(
        fail_reqs
            .iter()
            .filter(|r| r.url.path().starts_with("/contents/"))
            .count(),
        0
    );
    let _ = host;
}

#[tokio::test]
async fn test_pikpak_web_json_persist_and_full_browser_handoff_credit_key_contract() {
    struct CountingHost {
        inner: TestPrimitives,
        user_id_writes: AtomicUsize,
    }
    #[async_trait]
    impl HostPrimitives for CountingHost {
        async fn get_account_credentials(
            &self,
            p: &str,
            a: &str,
        ) -> LoomiResult<Option<AccountCredentials>> {
            self.inner.get_account_credentials(p, a).await
        }
        async fn get_account_context(&self, p: &str, a: &str) -> LoomiResult<PluginAccountContext> {
            self.inner.get_account_context(p, a).await
        }
        async fn kv_get(&self, p: &str, a: &str, k: &str) -> LoomiResult<Option<String>> {
            self.inner.kv_get(p, a, k).await
        }
        async fn kv_set(&self, p: &str, a: &str, k: &str, v: &str) -> LoomiResult<()> {
            if k == "user_id" {
                self.user_id_writes.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.kv_set(p, a, k, v).await
        }
        fn allow_loopback_downloads(&self) -> bool {
            true
        }
        fn proxy_config(&self) -> ProxyConfig {
            ProxyConfig::default()
        }
    }

    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();
    let bundle = build_rewritten_bundle(
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri),
            ("https://user.mypikpak.com", &uri),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let host = Arc::new(CountingHost {
        inner: TestPrimitives {
            creds: RwLock::new(BTreeMap::from([(
                "pikpak:a".into(),
                AccountCredentials {
                    access_token: Some("bound-token".into()),
                    refresh_token: Some("bound-refresh".into()),
                    expires_at: None,
                    cookies: None,
                    extra: BTreeMap::new(),
                },
            )])),
            kv: Default::default(),
        },
        user_id_writes: AtomicUsize::new(0),
    });
    let p = PluginSandbox::new(Arc::new(manifest), bundle.plugin_js.into(), host.clone());

    // 1. Web JSON access_token login persists sub & expires_in; refreshAuth / checkAccount skip redundant writes.
    let now_s = chrono::Utc::now().timestamp();
    let login = p
        .invoke(
            "loginToken",
            json!({"tokenInput": json!({"access_token":"at1","refresh_token":"rt1","sub":"u-json","expires_in":7200}).to_string()}),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(login["profile"]["uid"], "u-json");
    let exp = login["credentials"]["expiresAt"].as_i64().unwrap();
    assert!((exp - (now_s + 7200)).abs() <= 5);
    assert_eq!(
        host.kv_get("pikpak", "a", "user_id")
            .await
            .unwrap()
            .as_deref(),
        Some("u-json")
    );
    assert_eq!(host.user_id_writes.load(Ordering::SeqCst), 1);

    fixture(
        &server,
        "/v1/auth/token",
        json!({"access_token":"at2","refresh_token":"rt2","sub":"u-ref","expires_in":7200}),
    )
    .await;
    let refreshed = bound(&p, "refreshAuth", json!({})).await;
    assert_eq!(refreshed["profile"]["uid"], "u-ref");
    assert_eq!(
        host.kv_get("pikpak", "a", "user_id")
            .await
            .unwrap()
            .as_deref(),
        Some("u-ref")
    );
    assert_eq!(host.user_id_writes.load(Ordering::SeqCst), 2);
    let refreshed = bound(&p, "refreshAuth", json!({})).await;
    assert_eq!(refreshed["profile"]["uid"], "u-ref");
    assert_eq!(host.user_id_writes.load(Ordering::SeqCst), 2);

    // 2. Slider URL propagates browser_handoff across all supported hooks; cleanupStaging stays retained_manual.
    fixture(
        &server,
        "/v1/shield/captcha/init",
        json!({"url":"https://mypikpak.com/verify/slider"}),
    )
    .await;
    for (hook_name, payload) in [
        ("openShare", json!({"url":"https://mypikpak.com/s/s1"})),
        ("listDir", json!({"shareId":"s1"})),
        (
            "executeStaging",
            json!({"shareId":"s1","entryIds":["e1"],"stagingBatchKey":"bk"}),
        ),
        (
            "queryStaging",
            json!({"shareId":"s1","entryIds":["e1"],"stagingBatchKey":"bk"}),
        ),
        ("resolveSource", json!({"stagedFid":"f1"})),
        ("checkAccount", json!({})),
    ] {
        let res = bound(&p, hook_name, payload).await;
        assert_eq!(res["status"], "captcha_required", "{hook_name}");
        assert_eq!(res["challengeType"], "browser_handoff", "{hook_name}");
        assert_eq!(
            res["challengeUrl"], "https://mypikpak.com/verify/slider",
            "{hook_name}"
        );
        assert_eq!(
            res["acceptedHandoffModes"],
            json!(["credit_key"]),
            "{hook_name}"
        );
    }
    let pw_res = p
        .invoke(
            "loginToken",
            json!({"tokenInput": json!({"username":"u@example.com","password":"pw"}).to_string()}),
            None,
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(pw_res["challengeType"], "browser_handoff");
    assert_eq!(pw_res["acceptedHandoffModes"], json!(["credit_key"]));

    host.kv_set(
        "pikpak",
        "a",
        "staging_owners",
        &json!({
            "bk": {
                "stagingRef": "dir1",
                "accountId": "a",
                "cloudDirName": "loomi-bk",
                "stagedFileIds": [],
                "createdAt": chrono::Utc::now().timestamp_millis()
            }
        })
        .to_string(),
    )
    .await
    .unwrap();
    let cl = bound(
        &p,
        "cleanupStaging",
        json!({"stagingBatchKey":"bk","expectedBatchKey":"bk","stagingRef":"dir1","expectedStagingRef":"dir1","expectedAccountId":"a"}),
    )
    .await;
    assert_eq!(cl["status"], "retained_manual");

    // 3. Stale creditKey on business hook & password login falls back to exactly one forceRefresh without looping.
    Mock::given(method("GET"))
        .and(path("/drive/v1/files/f1"))
        .and(header("x-captcha-token", "stale-ck"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error_code":9})))
        .expect(1)
        .mount(&server)
        .await;
    let stale_res = bound(
        &p,
        "resolveSource",
        json!({"stagedFid":"f1","handoff":{"creditKey":"stale-ck"}}),
    )
    .await;
    assert_eq!(stale_res["challengeType"], "browser_handoff");

    let ck_server = MockServer::start().await;
    let (ck_p, _) = local_plugin_with_storage(
        "pikpak",
        &ck_server,
        &[
            "https://api-drive.mypikpak.com",
            "https://user.mypikpak.com",
        ],
    );
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(header("x-captcha-token", "ck-bad"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error_code":9})))
        .expect(1)
        .mount(&ck_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(header("x-captcha-token", "ck-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"access_token":"pa","refresh_token":"pr","sub":"pu","expires_in":7200}),
        ))
        .expect(1)
        .mount(&ck_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"ck-ok"})))
        .expect(1)
        .mount(&ck_server)
        .await;
    let pw_ok = hook(
        &ck_p,
        "loginToken",
        json!({"tokenInput": json!({"username":"u@example.com","password":"pw","creditKey":"ck-bad"}).to_string()}),
    )
    .await;
    assert_eq!(pw_ok["credentials"]["accessToken"], "pa");
}

#[tokio::test]
async fn test_pikpak_rc7_client_secret_iso_expiry_device_id_and_url_priority() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "pikpak",
        &server,
        &[
            "https://api-drive.mypikpak.com",
            "https://user.mypikpak.com",
        ],
    );

    // 1. ISO-8601 expires_at + div101.<32hex>... device_id normalization.
    let iso_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "web-at",
                    "refresh_token": "web-rt",
                    "sub": "web-uid",
                    "expires_at": "2026-12-22T11:30:00Z",
                    "device_id": "div101.0123456789abcdef0123456789abcdef9999"
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        iso_login["credentials"]["expiresAt"].as_i64(),
        Some(
            chrono::DateTime::parse_from_rfc3339("2026-12-22T11:30:00Z")
                .unwrap()
                .timestamp()
        )
    );
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
    let ws_fallback_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "web-at-ws",
                    "device_id": "   ",
                    "deviceId": "ws-fallback"
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(ws_fallback_login["credentials"]["accessToken"], "web-at-ws");
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("ws-fallback")
    );
    let ms_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "web-at-2",
                    "expires_at": 1_797_939_000_000_i64,
                    "device_id": "div101.",
                    "deviceId": "custom-dev-id"
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        ms_login["credentials"]["expiresAt"].as_i64(),
        Some(1_797_939_000)
    );
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("custom-dev-id")
    );
    let now_s = chrono::Utc::now().timestamp();
    let fallback_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "web-at-3",
                    "expires_at": "invalid-date",
                    "expires_in": 3600
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert!(
        (fallback_login["credentials"]["expiresAt"].as_i64().unwrap() - (now_s + 3600)).abs() <= 5
    );

    // 2. /v1/auth/token (refresh, oauth finish, refreshAuth) and /v1/auth/signin carry ?client_id and client_secret.
    Mock::given(method("POST"))
        .and(path("/v1/auth/token"))
        .and(wiremock::matchers::query_param(
            "client_id",
            "YUMx5nI8ZU8Ap8pm",
        ))
        .and(body_string_contains(
            "\"client_secret\":\"dbw2OtmVEeuUvIptb1Coyg\"",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-new",
            "refresh_token": "rt-new",
            "expires_in": 7200,
            "sub": "web-uid"
        })))
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(wiremock::matchers::query_param(
            "client_id",
            "YUMx5nI8ZU8Ap8pm",
        ))
        .and(header("x-device-id", "custom-dev-id"))
        .and(body_string_contains(
            "\"client_secret\":\"dbw2OtmVEeuUvIptb1Coyg\"",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "pw-new",
            "refresh_token": "pw-rt",
            "expires_in": 7200,
            "sub": "web-uid"
        })))
        .expect(1)
        .mount(&server)
        .await;

    assert_eq!(
        p.invoke(
            "loginToken",
            json!({"tokenInput": "rt:old-rt"}),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap()["credentials"]["accessToken"],
        "tok-new"
    );
    assert_eq!(
        p.invoke(
            "loginOAuthFinish",
            json!({"code": "auth-code"}),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap()["credentials"]["accessToken"],
        "tok-new"
    );
    let refreshed = bound(&p, "refreshAuth", json!({})).await;
    assert_eq!(refreshed["credentials"]["accessToken"], "tok-new");
    assert_eq!(refreshed["profile"]["uid"], "web-uid");
    assert_eq!(
        p.invoke(
            "loginToken",
            json!({"tokenInput": json!({"username":"u@example.com","password":"pw","creditKey":"ck-ok"}).to_string()}),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap()["credentials"]["accessToken"],
        "pw-new"
    );

    // 3. captcha/init returning both data.url and placeholder captcha_token prefers browser_handoff and skips cache write.
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": "  https://mypikpak.com/verify/both  ",
            "captcha_token": "unverified-placeholder",
            "expires_in": 300
        })))
        .expect(1)
        .mount(&server)
        .await;
    let handoff = bound(&p, "checkAccount", json!({})).await;
    assert_eq!(handoff["status"], "captcha_required");
    assert_eq!(handoff["challengeType"], "browser_handoff");
    assert_eq!(handoff["challengeUrl"], "https://mypikpak.com/verify/both");
    assert_eq!(handoff["acceptedHandoffModes"], json!(["credit_key"]));
    assert_eq!(
        host.kv_get("pikpak", "a", "captcha_token_cache")
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn test_qa_hotfix_edge_cases_lanzou_alipan_xunlei_gofile_pikpak() {
    init_crypto_provider();

    // 1. Lanzou: zt=4 refreshes landing once, returns refreshed shareMetaPatch, and never loops past 2 tries.
    {
        let server = MockServer::start().await;
        let origin = server.uri();
        let bundle = build_rewritten_bundle(
            "lanzou",
            &[
                ("\"https://\" + domain", &format!("\"{origin}\"")),
                ("data.dom +", &format!("\"{origin}\" +")),
            ],
            "127.0.0.1",
        );
        let manifest = PluginManifest::parse_and_validate_with_loopback(
            bundle.manifest_json,
            bundle.plugin_js.as_bytes(),
            true,
        )
        .unwrap();
        let p = PluginSandbox::new(
            Arc::new(manifest),
            bundle.plugin_js.into(),
            Arc::new(TestPrimitives {
                creds: Default::default(),
                kv: Default::default(),
            }),
        );
        Mock::given(path("/bzt4"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("set-cookie", "acw_tc=refreshed-cookie; Path=/")
                    .set_body_string(
                        r#"<script>var _t2="t-fresh";var _k2="k-fresh";function file(){$.ajax({url:'/filemoreajax.php?file=42',data:{'lx':2,'fid':42,'uid':'9','pg':1,'rep':'0','t':_t2,'k':_k2,'up':1,'pwd':pwd}});}</script>"#,
                    ),
            )
            .mount(&server)
            .await;
        Mock::given(path("/filemoreajax.php"))
            .and(query_param("file", "42"))
            .and(body_string_contains("pg=2"))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![
                    (200, json!({"zt": 4, "info": "expired"}).to_string()),
                    (
                        200,
                        json!({"zt": 1, "text": [{"id": "ok1", "name_all": "ok.zip", "size": "1 M"}]}).to_string(),
                    ),
                ],
            })
            .mount(&server)
            .await;
        let retried = hook(
            &p,
            "listDir",
            json!({
                "cursor": "2",
                "shareMeta": {
                    "domain": "w1.lanzn.com",
                    "path": "bzt4",
                    "original": "https://w1.lanzn.com/bzt4",
                    "origin": origin,
                    "url": format!("{origin}/bzt4"),
                    "endpoint": "/filemoreajax.php?file=42",
                    "formBase": {"lx":"2","fid":"42","uid":"9","rep":"0","t":"stale","k":"stale","up":"1"},
                    "landingCookies": "acw_tc=stale"
                }
            }),
        )
        .await;
        assert_eq!(retried["entries"][0]["entryId"], "ok1");
        assert_eq!(retried["shareMetaPatch"]["formBase"]["t"], "t-fresh");
        assert_eq!(
            retried["shareMetaPatch"]["landingCookies"],
            "acw_tc=refreshed-cookie"
        );
        let reqs = server.received_requests().await.unwrap();
        let ajax_p2: Vec<_> = reqs
            .iter()
            .filter(|r| {
                r.url.path() == "/filemoreajax.php"
                    && String::from_utf8_lossy(&r.body).contains("pg=2")
            })
            .collect();
        assert_eq!(ajax_p2.len(), 2);
        assert!(String::from_utf8_lossy(&ajax_p2[1].body).contains("t=t-fresh"));
        assert!(
            ajax_p2[1].headers["cookie"]
                .to_str()
                .unwrap()
                .contains("acw_tc=refreshed-cookie")
        );
    }

    // 2. Alipan: pure HTTP 404 (no code) and share/file 404 variants map to 45; unknown 404 maps to 44.
    {
        let server = MockServer::start().await;
        let p = local_plugin(
            "alipan",
            &server,
            &["https://api.alipan.com", "https://auth.alipan.com"],
        );
        fixture(
            &server,
            "/adrive/v3/share_link/get_share_by_anonymous",
            json!({"share_name": "ok"}),
        )
        .await;
        Mock::given(path("/v2/share_link/get_share_token"))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![
                    (404, json!({}).to_string()),
                    (404, json!({"code": "ShareLink.Expired"}).to_string()),
                    (404, json!({"code": "ShareLink.Cancelled"}).to_string()),
                    (404, json!({"code": "NotFound.FileId"}).to_string()),
                    (
                        404,
                        json!({"code": "UnknownRoute.Error", "message": "boom"}).to_string(),
                    ),
                ],
            })
            .mount(&server)
            .await;
        for expected in [
            ErrorCode::ShareExpiredOrInvalid,
            ErrorCode::ShareExpiredOrInvalid,
            ErrorCode::ShareExpiredOrInvalid,
            ErrorCode::ShareExpiredOrInvalid,
            ErrorCode::ProviderUpstreamChanged,
        ] {
            let err = p
                .invoke(
                    "openShare",
                    json!({"url": "https://www.alipan.com/s/edge123"}),
                    Some("a".into()),
                    false,
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, expected);
        }
    }

    // 3. Xunlei: missing user_id defaults to "0", corrupt captcha_tokens recovers, valid overrides work, error_code=9 retries once.
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        host.kv_set("xunlei", "a", "captcha_tokens", "{corrupt-json")
            .await
            .unwrap();
        host.kv_set("xunlei", "a", "client_version_override", "2.0.1")
            .await
            .unwrap();
        host.kv_set("xunlei", "a", "captcha_salts_override", r#"["sA","sB"]"#)
            .await
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![
                    (
                        200,
                        json!({"captcha_token": "tok-stale", "expires_in": 300}).to_string(),
                    ),
                    (
                        200,
                        json!({"captcha_token": "tok-fresh", "expires_in": 300}).to_string(),
                    ),
                ],
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/share"))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![
                    (400, json!({"error_code": 9}).to_string()),
                    (
                        200,
                        json!({"files": [], "pass_code_token": "pt"}).to_string(),
                    ),
                ],
            })
            .mount(&server)
            .await;
        let opened = bound(
            &p,
            "openShare",
            json!({"url": "https://pan.xunlei.com/s/edge"}),
        )
        .await;
        assert_eq!(opened["entries"], json!([]));
        let reqs = server.received_requests().await.unwrap();
        let cap_reqs: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path() == "/v1/shield/captcha/init")
            .collect();
        assert_eq!(cap_reqs.len(), 2);
        let body: Value = cap_reqs[0].body_json().unwrap();
        assert_eq!(body["meta"]["user_id"], "0");
        assert_eq!(body["meta"]["client_version"], "2.0.1");
        let ts = body["meta"]["timestamp"].as_str().unwrap();
        let dev = body["device_id"].as_str().unwrap();
        let cid = body["client_id"].as_str().unwrap();
        let mut acc = format!("{cid}2.0.1pan.xunlei.com{dev}{ts}");
        for s in ["sA", "sB"] {
            acc = hex::encode(md5::Md5::digest(format!("{acc}{s}").as_bytes()));
        }
        assert_eq!(body["meta"]["captcha_sign"], format!("1.{acc}"));
    }

    // 4. Gofile: 404 on wt.obf.js falls back to homepage relative wt*.js (skipping external URL) with UA header.
    {
        let server = MockServer::start().await;
        let (p, _) = local_plugin_with_storage(
            "gofile",
            &server,
            &["https://api.gofile.io", "https://gofile.io"],
        );
        Mock::given(path("/js/wt.obf.js"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<html><script src="https://evil.example/wt.js"></script><script src="/js/wt.v2.js?v=9"></script></html>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(path("/js/wt.v2.js"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("var wt_salt = 'fallback-v2-salt';"),
            )
            .mount(&server)
            .await;
        fixture(
            &server,
            "/accounts",
            json!({"status": "ok", "data": {"token": "guest-fb"}}),
        )
        .await;
        fixture(
            &server,
            "/contents/gff",
            json!({"status": "ok", "data": {"children": {}}}),
        )
        .await;
        let res = hook(&p, "openShare", json!({"url": "https://gofile.io/d/gff"})).await;
        assert_eq!(res["entries"], json!([]));
        let reqs = server.received_requests().await.unwrap();
        let script_req = reqs
            .iter()
            .find(|r| r.url.path() == "/js/wt.v2.js")
            .unwrap();
        assert!(script_req.headers.get("user-agent").is_some());
        let content_req = reqs
            .iter()
            .find(|r| r.url.path().starts_with("/contents/"))
            .unwrap();
        let slot = chrono::Utc::now().timestamp() / 14400;
        let expected_wt = hex::encode(Sha256::digest(format!(
            "{}::en-US::guest-fb::{slot}::fallback-v2-salt",
            content_req.headers["user-agent"].to_str().unwrap()
        )));
        assert_eq!(content_req.headers["x-website-token"], expected_wt);
    }

    // 5. PikPak: checkAccount normal path persists user_id and skips redundant writes when unchanged.
    {
        struct CheckCountingHost {
            inner: TestPrimitives,
            user_id_writes: AtomicUsize,
        }
        #[async_trait]
        impl HostPrimitives for CheckCountingHost {
            async fn get_account_credentials(
                &self,
                p: &str,
                a: &str,
            ) -> LoomiResult<Option<AccountCredentials>> {
                self.inner.get_account_credentials(p, a).await
            }
            async fn get_account_context(
                &self,
                p: &str,
                a: &str,
            ) -> LoomiResult<PluginAccountContext> {
                self.inner.get_account_context(p, a).await
            }
            async fn kv_get(&self, p: &str, a: &str, k: &str) -> LoomiResult<Option<String>> {
                self.inner.kv_get(p, a, k).await
            }
            async fn kv_set(&self, p: &str, a: &str, k: &str, v: &str) -> LoomiResult<()> {
                if k == "user_id" {
                    self.user_id_writes.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.kv_set(p, a, k, v).await
            }
            fn allow_loopback_downloads(&self) -> bool {
                true
            }
            fn proxy_config(&self) -> ProxyConfig {
                ProxyConfig::default()
            }
        }
        let server = MockServer::start().await;
        let uri = server.uri();
        let bundle = build_rewritten_bundle(
            "pikpak",
            &[
                ("https://api-drive.mypikpak.com", &uri),
                ("https://user.mypikpak.com", &uri),
            ],
            "127.0.0.1",
        );
        let manifest = PluginManifest::parse_and_validate_with_loopback(
            bundle.manifest_json,
            bundle.plugin_js.as_bytes(),
            true,
        )
        .unwrap();
        let host = Arc::new(CheckCountingHost {
            inner: TestPrimitives {
                creds: RwLock::new(BTreeMap::from([(
                    "pikpak:a".into(),
                    AccountCredentials {
                        access_token: Some("pk-at".into()),
                        refresh_token: Some("pk-rt".into()),
                        expires_at: None,
                        cookies: None,
                        extra: BTreeMap::new(),
                    },
                )])),
                kv: Default::default(),
            },
            user_id_writes: AtomicUsize::new(0),
        });
        let p = PluginSandbox::new(Arc::new(manifest), bundle.plugin_js.into(), host.clone());
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token": "ck-ok", "expires_in": 300}),
        )
        .await;
        fixture(
            &server,
            "/drive/v1/about",
            json!({"user_id": "u-about-1", "quota": {"limit": 100, "usage": 10}}),
        )
        .await;
        fixture(
            &server,
            "/drive/v1/privilege/vip",
            json!({"data": {"status": "ok", "type": "platinum"}}),
        )
        .await;
        let c1 = bound(&p, "checkAccount", json!({})).await;
        assert_eq!(c1["valid"], true);
        assert_eq!(c1["profile"]["uid"], "u-about-1");
        assert_eq!(host.user_id_writes.load(Ordering::SeqCst), 1);
        let c2 = bound(&p, "checkAccount", json!({})).await;
        assert_eq!(c2["valid"], true);
        assert_eq!(host.user_id_writes.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn test_xunlei_live_mkdir_nested_file_restore_complete_scan_and_patch_trash_fallback() {
    // Scenario A: { file: { id } } + space:"" + RESTORE_COMPLETE (no file_ids) -> scan(ref) + 404 batchTrash -> PATCH trash fallback.
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"live-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .and(body_string_contains("\"space\":\"\""))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"file":{"id":"xl-dir-1","name":"loomi-live-sync"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .and(body_string_contains("\"parent_id\":\"xl-dir-1\""))
            .and(body_string_contains("\"specify_parent_id\":true"))
            .and(body_string_contains("\"ancestor_ids\":[]"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"restore_task_id":"rt-sync","restore_status":"RESTORE_COMPLETE"}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"xl-dir-1","name":"loomi-live-sync","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "xl-dir-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"restored-sync-1","name":"file.bin","kind":"drive#file"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error":"not_found"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/drive/v1/files/xl-dir-1/trash"))
            .and(header("x-captcha-token", "live-cap"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let staged = bound(
            &p,
            "executeStaging",
            json!({
                "entryIds":["src-1"],
                "entries":[{"entryId":"src-1","name":"file.bin"}],
                "stagingBatchKey":"live-sync",
                "shareId":"s-live",
                "shareMeta":{"passCodeToken":"pt"}
            }),
        )
        .await;
        assert_eq!(staged["stagingRef"], "xl-dir-1");
        assert_eq!(staged["stagedFids"]["src-1"], "restored-sync-1");

        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":"live-sync",
                "expectedBatchKey":"live-sync",
                "stagingRef":"xl-dir-1",
                "expectedStagingRef":"xl-dir-1",
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], "trashed");
        assert_eq!(cleaned["deleted"], true);
        let ledger: Value = serde_json::from_str(
            &host
                .kv_get("xunlei", "a", "staging_owners")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(ledger.get("live-sync").is_none());

        let reqs = server.received_requests().await.unwrap();
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/tasks/rt-sync")
        );
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/files:batchMove")
        );
        let cap_actions: Vec<String> = reqs
            .iter()
            .filter(|r| r.url.path() == "/v1/shield/captcha/init")
            .map(|r| {
                r.body_json::<Value>().unwrap()["action"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert!(
            cap_actions
                .iter()
                .any(|a| a == "PATCH:/drive/v1/files/xl-dir-1/trash"),
            "expected PATCH trash captcha action, got {cap_actions:?}"
        );
    }

    // Scenario B: restore_task_id async task echoing source ID falls back to scan(ref); 400 batchTrash falls back to PATCH trash.
    {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"live-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"xl-dir-2"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"restore_task_id":"rt-async"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        fixture(
            &server,
            "/drive/v1/tasks/rt-async",
            json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":["src-echo"]}),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"xl-dir-2","name":"loomi-live-async","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "xl-dir-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"real-new-2","name":"file2.bin","kind":"drive#file"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error":"unsupported"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/drive/v1/files/xl-dir-2/trash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let staged = bound(
            &p,
            "executeStaging",
            json!({
                "entryIds":["src-echo"],
                "entries":[{"entryId":"src-echo","name":"file2.bin"}],
                "stagingBatchKey":"live-async",
                "shareId":"s-live",
                "shareMeta":{"passCodeToken":"pt"}
            }),
        )
        .await;
        assert_eq!(staged["stagingRef"], "xl-dir-2");
        assert_eq!(staged["stagedFids"]["src-echo"], "real-new-2");
        let reqs = server.received_requests().await.unwrap();
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/files:batchMove")
        );

        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":"live-async",
                "expectedBatchKey":"live-async",
                "stagingRef":"xl-dir-2",
                "expectedStagingRef":"xl-dir-2",
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], "trashed");
        assert_eq!(cleaned["deleted"], true);
    }
}

#[tokio::test]
async fn test_xunlei_rc4_name_alignment_ambiguity_direct_ref_recovery_and_echo_fail_closed() {
    // 1. Multi-file out-of-order scan aligns stagedFids strictly by req.entries name.
    {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"rc4-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-order"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"restore_status":"RESTORE_COMPLETE"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-order"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[
                    {"id":"new-b","name":"beta.bin","kind":"drive#file"},
                    {"id":"new-a","name":"alpha.bin","kind":"drive#file"}
                ]
            })))
            .mount(&server)
            .await;
        let staged = bound(
            &p,
            "executeStaging",
            json!({
                "entryIds":["s1","s2"],
                "entries":[
                    {"entryId":"s1","name":"alpha.bin"},
                    {"entryId":"s2","name":"beta.bin"}
                ],
                "stagingBatchKey":"rc4-order",
                "shareId":"sh-1",
                "shareMeta":{"passCodeToken":"pt"}
            }),
        )
        .await;
        assert_eq!(staged["stagedFids"]["s1"], "new-a");
        assert_eq!(staged["stagedFids"]["s2"], "new-b");
    }

    // 2. Duplicate filenames and single-file name mismatch fail closed without blind binding.
    for (batch_key, entries, scan_files) in [
        (
            "rc4-dup-req",
            json!([
                {"entryId":"d1","name":"dup.bin"},
                {"entryId":"d2","name":"dup.bin"}
            ]),
            json!([
                {"id":"n1","name":"dup.bin","kind":"drive#file"},
                {"id":"n2","name":"dup.bin","kind":"drive#file"}
            ]),
        ),
        (
            "rc4-dup-scan",
            json!([
                {"entryId":"d1","name":"a.bin"},
                {"entryId":"d2","name":"b.bin"}
            ]),
            json!([
                {"id":"n1","name":"a.bin","kind":"drive#file"},
                {"id":"n2","name":"a.bin","kind":"drive#file"}
            ]),
        ),
        (
            "rc4-single-mismatch",
            json!([{"entryId":"d1","name":"expected.bin"}]),
            json!([{"id":"n1","name":"wrong.bin","kind":"drive#file"}]),
        ),
    ] {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"rc4-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-amb"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"restore_status":"RESTORE_COMPLETE"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-amb"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files": scan_files})))
            .mount(&server)
            .await;
        let entry_ids: Vec<Value> = entries
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["entryId"].clone())
            .collect();
        let err = p
            .invoke(
                "executeStaging",
                json!({
                    "entryIds": entry_ids,
                    "entries": entries,
                    "stagingBatchKey": batch_key,
                    "shareId":"sh-amb",
                    "shareMeta":{"passCodeToken":"pt"}
                }),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged, "{batch_key}");
    }

    // 3a. directRef + syncComplete interrupted -> queryStaging reconciles landed files without re-restore, then cleans up.
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"rc4-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-landed"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"restore_status":"RESTORE_COMPLETE"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-landed","name":"loomi-rc4-landed","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        let landed_body = json!({
            "files":[
                {"id":"d2","name":"b.bin","kind":"drive#file"},
                {"id":"d1","name":"a.bin","kind":"drive#file"}
            ]
        })
        .to_string();
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-landed"))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![
                    (200, json!({"files":[]}).to_string()),
                    (200, json!({"files":[]}).to_string()),
                    (200, json!({"files":[]}).to_string()),
                    (200, landed_body.clone()),
                    (200, landed_body),
                ],
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let req = json!({
            "entryIds":["s1","s2"],
            "entries":[
                {"entryId":"s1","name":"a.bin"},
                {"entryId":"s2","name":"b.bin"}
            ],
            "stagingBatchKey":"rc4-landed",
            "shareId":"sh-rec",
            "shareMeta":{"passCodeToken":"pt"}
        });
        let err = p
            .invoke(
                "executeStaging",
                req.clone(),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);
        let ledger: Value = serde_json::from_str(
            &host
                .kv_get("xunlei", "a", "staging_owners")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ledger["rc4-landed"]["pending"]["directRef"], true);
        assert_eq!(ledger["rc4-landed"]["pending"]["syncComplete"], true);
        assert!(ledger["rc4-landed"]["pending"].get("task").is_none());

        let recovered = bound(&p, "queryStaging", req).await;
        assert_eq!(recovered["stagedFids"]["s1"], "d1");
        assert_eq!(recovered["stagedFids"]["s2"], "d2");
        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":"rc4-landed",
                "expectedBatchKey":"rc4-landed",
                "stagingRef":"dir-landed",
                "expectedStagingRef":"dir-landed",
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], "trashed");
        assert_eq!(cleaned["deleted"], true);
    }

    // 3b. restore_task_id + RESTORE_COMPLETE not yet landed on queryStaging -> polls scanRestoredIds without re-restore or /tasks poll.
    {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"rc4-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-unlanded"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "restore_task_id":"rt-sync-rec",
                "restore_status":"RESTORE_COMPLETE"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-unlanded","name":"loomi-rc4-unlanded","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        let delayed_body = json!({
            "files":[{"id":"delayed-1","name":"delayed.bin","kind":"drive#file"}]
        })
        .to_string();
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-unlanded"))
            .respond_with(SequenceResponder {
                hits: Default::default(),
                responses: vec![
                    (200, json!({"files":[]}).to_string()),
                    (200, json!({"files":[]}).to_string()),
                    (200, json!({"files":[]}).to_string()),
                    (200, json!({"files":[]}).to_string()),
                    (200, delayed_body.clone()),
                    (200, delayed_body),
                ],
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let req = json!({
            "entryIds":["s-delay"],
            "entries":[{"entryId":"s-delay","name":"delayed.bin"}],
            "stagingBatchKey":"rc4-unlanded",
            "shareId":"sh-rec2",
            "shareMeta":{"passCodeToken":"pt"}
        });
        let err = p
            .invoke(
                "executeStaging",
                req.clone(),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);

        let recovered = bound(&p, "queryStaging", req).await;
        assert_eq!(recovered["stagedFids"]["s-delay"], "delayed-1");
        let reqs = server.received_requests().await.unwrap();
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/tasks/rt-sync-rec")
        );
        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":"rc4-unlanded",
                "expectedBatchKey":"rc4-unlanded",
                "stagingRef":"dir-unlanded",
                "expectedStagingRef":"dir-unlanded",
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], "trashed");
        assert_eq!(cleaned["deleted"], true);
    }

    // 4. Echoed source IDs from trace_file_ids or restore_task_id with empty scan fail closed (no batchMove, no pending.moving).
    for (batch_key, src_id, restore_body, task_id, task_body) in [
        (
            "rc4-trace-echo",
            "src-trace",
            json!({"task_id":"t-trace"}),
            "t-trace",
            json!({
                "phase":"PHASE_TYPE_COMPLETE",
                "params":{"trace_file_ids":"src-trace"},
                "file_ids":["src-trace"]
            }),
        ),
        (
            "rc4-rt-echo",
            "src-rt",
            json!({"restore_task_id":"rt-echo"}),
            "rt-echo",
            json!({
                "phase":"PHASE_TYPE_COMPLETE",
                "file_ids":["src-rt"]
            }),
        ),
    ] {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"rc4-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-echo"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(restore_body))
            .expect(1)
            .mount(&server)
            .await;
        fixture(&server, &format!("/drive/v1/tasks/{task_id}"), task_body).await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-echo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
            .mount(&server)
            .await;
        let err = p
            .invoke(
                "executeStaging",
                json!({
                    "entryIds":[src_id],
                    "entries":[{"entryId":src_id,"name":"echo.bin"}],
                    "stagingBatchKey": batch_key,
                    "shareId":"sh-echo",
                    "shareMeta":{"passCodeToken":"pt"}
                }),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged, "{batch_key}");
        let reqs = server.received_requests().await.unwrap();
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/files:batchMove"),
            "{batch_key} must never call batchMove on echoed source IDs"
        );
        let ledger: Value = serde_json::from_str(
            &host
                .kv_get("xunlei", "a", "staging_owners")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            ledger[batch_key]["pending"].get("moving").is_none(),
            "{batch_key} must not pollute pending.moving: {}",
            ledger[batch_key]
        );
    }
}

#[tokio::test]
async fn test_qa_r2_alipan_allowlist_and_xunlei_rc4_edge_cases() {
    // 1. RC-3: alipan redirectHeaderAllowlist matches real CDN/CCP/OSS subdomains and rejects spoofed hosts.
    {
        let server = MockServer::start().await;
        let p = local_plugin("alipan", &server, &["https://api.alipan.com"]);
        fixture(
            &server,
            "/v2/user/get",
            json!({"user_id":"u","default_drive_id":"d"}),
        )
        .await;
        fixture(&server, "/users/v1/users/device/create_session", json!({})).await;
        fixture(
            &server,
            "/v2/file/get_download_url",
            json!({"url":"https://bj29.cn-beijing.data.alicloudccp.com/file"}),
        )
        .await;
        let resolved = bound(&p, "resolveSource", json!({"stagedFid":"f1"})).await;
        let allowlist: Vec<String> = resolved["redirectHeaderAllowlist"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        for host in [
            "bj29.cn-beijing.data.alicloudccp.com",
            "oss-cn-beijing.aliyuncs.com",
            "cdn.alicdn.com",
            "file.aliyundrive.net",
            "api.aliyundrive.com",
            "www.alipan.com",
        ] {
            assert!(
                loomi_dl_core::http_engine::host_in_allowlist(host, &allowlist),
                "expected allowlist {allowlist:?} to match {host}"
            );
        }
        for spoof in ["evil-alicloudccp.com", "aliyuncs.com.evil.example"] {
            assert!(
                !loomi_dl_core::http_engine::host_in_allowlist(spoof, &allowlist),
                "expected allowlist {allowlist:?} to reject {spoof}"
            );
        }
    }

    // 2. RC-4: RESTORE_COMPLETE echoing source ID with empty directory fails closed (no echoed fid, no batchMove).
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"qa-r2-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-sync-echo"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "restore_status":"RESTORE_COMPLETE",
                "file_ids":["src-sync-echo"]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-sync-echo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
            .mount(&server)
            .await;
        let err = p
            .invoke(
                "executeStaging",
                json!({
                    "entryIds":["src-sync-echo"],
                    "entries":[{"entryId":"src-sync-echo","name":"sync.bin"}],
                    "stagingBatchKey":"qa-r2-sync-echo",
                    "shareId":"sh-sync-echo",
                    "shareMeta":{"passCodeToken":"pt"}
                }),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);
        let reqs = server.received_requests().await.unwrap();
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/files:batchMove")
        );
        let ledger: Value = serde_json::from_str(
            &host
                .kv_get("xunlei", "a", "staging_owners")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(ledger["qa-r2-sync-echo"]["pending"].get("moving").is_none());
    }

    // 3. RC-4: queryStaging with directRef + syncComplete rejects partial landing and duplicate-name ambiguity without re-restore.
    for (batch_key, scan_files) in [
        (
            "qa-r2-partial",
            json!([{"id":"only-1","name":"a.bin","kind":"drive#file"}]),
        ),
        (
            "qa-r2-dup-rec",
            json!([
                {"id":"dup-1","name":"a.bin","kind":"drive#file"},
                {"id":"dup-2","name":"a.bin","kind":"drive#file"}
            ]),
        ),
    ] {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"qa-r2-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-rec-bad"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"restore_status":"RESTORE_COMPLETE"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-rec-bad","name":format!("loomi-{batch_key}"),"kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-rec-bad"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files": scan_files})))
            .mount(&server)
            .await;
        let req = json!({
            "entryIds":["s1","s2"],
            "entries":[
                {"entryId":"s1","name":"a.bin"},
                {"entryId":"s2","name":"b.bin"}
            ],
            "stagingBatchKey": batch_key,
            "shareId":"sh-rec-bad",
            "shareMeta":{"passCodeToken":"pt"}
        });
        assert_eq!(
            p.invoke(
                "executeStaging",
                req.clone(),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::ProviderUpstreamChanged,
            "{batch_key} executeStaging"
        );
        assert_eq!(
            p.invoke("queryStaging", req, Some("a".into()), false, false)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ProviderUpstreamChanged,
            "{batch_key} queryStaging"
        );
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(
            reqs.iter()
                .filter(|r| r.url.path() == "/drive/v1/share/restore")
                .count(),
            1,
            "{batch_key} must never resubmit /share/restore"
        );
    }

    // 4. RC-4: directRef + async task_id failing poll, then files land directly in ref -> queryStaging aligns by name and cleans up.
    {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        fixture(
            &server,
            "/v1/shield/captcha/init",
            json!({"captcha_token":"qa-r2-cap"}),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-task-direct"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"t-direct"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/tasks/t-direct"))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({"error":"temp"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-task-direct","name":"loomi-qa-r2-task-direct","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-task-direct"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[
                    {"id":"id-b","name":"b.bin","kind":"drive#file"},
                    {"id":"id-a","name":"a.bin","kind":"drive#file"}
                ]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let req = json!({
            "entryIds":["s1","s2"],
            "entries":[
                {"entryId":"s1","name":"a.bin"},
                {"entryId":"s2","name":"b.bin"}
            ],
            "stagingBatchKey":"qa-r2-task-direct",
            "shareId":"sh-task-direct",
            "shareMeta":{"passCodeToken":"pt"}
        });
        assert_eq!(
            p.invoke(
                "executeStaging",
                req.clone(),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::ProviderUpstreamChanged
        );
        let recovered = bound(&p, "queryStaging", req).await;
        assert_eq!(recovered["stagedFids"]["s1"], "id-a");
        assert_eq!(recovered["stagedFids"]["s2"], "id-b");
        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":"qa-r2-task-direct",
                "expectedBatchKey":"qa-r2-task-direct",
                "stagingRef":"dir-task-direct",
                "expectedStagingRef":"dir-task-direct",
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], "trashed");
        assert_eq!(cleaned["deleted"], true);
        let reqs = server.received_requests().await.unwrap();
        assert!(
            !reqs
                .iter()
                .any(|r| r.url.path() == "/drive/v1/files:batchMove")
        );
        assert_eq!(
            reqs.iter()
                .filter(|r| r.url.path() == "/drive/v1/tasks/t-direct")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn test_alipan_web_identity_allowlist_and_cdn_url_fallback() {
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage("alipan", &server, &["https://api.alipan.com"]);
    fixture(
        &server,
        "/v2/user/get",
        json!({"user_id":"u","default_drive_id":"d"}),
    )
    .await;
    fixture(&server, "/users/v1/users/device/create_session", json!({})).await;
    fixture(
        &server,
        "/v2/file/get_download_url",
        json!({"url":"   ","cdn_url":"https://dl1.aliyundrive.cloud/fallback"}),
    )
    .await;
    let resolved = bound(&p, "resolveSource", json!({"stagedFid":"f-cdn"})).await;
    assert_eq!(resolved["url"], "https://dl1.aliyundrive.cloud/fallback");
    let allowlist: Vec<String> = resolved["redirectHeaderAllowlist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    for host in [
        "dl1.aliyundrive.cloud",
        "bj29.aliyunpds.com",
        "bj29.cn-beijing.data.alicloudccp.com",
        "oss-cn-beijing.aliyuncs.com",
        "cdn.alicdn.com",
        "file.aliyundrive.net",
        "api.aliyundrive.com",
        "www.alipan.com",
    ] {
        assert!(
            loomi_dl_core::http_engine::host_in_allowlist(host, &allowlist),
            "expected allowlist {allowlist:?} to match {host}"
        );
    }
    for spoof in ["evil-aliyundrive.cloud", "aliyunpds.com.evil.example"] {
        assert!(
            !loomi_dl_core::http_engine::host_in_allowlist(spoof, &allowlist),
            "expected allowlist {allowlist:?} to reject {spoof}"
        );
    }
    let reqs = server.received_requests().await.unwrap();
    for req in &reqs {
        assert_eq!(
            req.headers["origin"],
            "https://www.alipan.com",
            "missing Origin header on {}",
            req.url.path()
        );
        assert_eq!(
            req.headers["x-canary"],
            "client=web,app=adrive,version=v6.8.12",
            "missing web x-canary on {}",
            req.url.path()
        );
        assert!(
            req.headers["user-agent"]
                .to_str()
                .unwrap()
                .contains("Chrome/"),
            "missing desktop User-Agent on {}",
            req.url.path()
        );
    }
    let session_req = reqs
        .iter()
        .find(|r| r.url.path() == "/users/v1/users/device/create_session")
        .unwrap();
    let session = session_req.body_json::<Value>().unwrap();
    assert_eq!(session["deviceName"], "Chrome浏览器");
    assert_eq!(session["modelName"], "Windows网页版");
    let device_id = host
        .kv_get("alipan", "a", "device_id")
        .await
        .unwrap()
        .unwrap();
    let priv_hex = host
        .kv_get("alipan", "a", "sig_privkey")
        .await
        .unwrap()
        .unwrap();
    let priv_bytes = hex::decode(priv_hex).unwrap();
    let signing_key = k256::ecdsa::SigningKey::from_slice(&priv_bytes).unwrap();
    let expected_msg = format!("5dde4e1bdf9e4966b387ba58f4b3fdc3:{device_id}:u:0");
    let (sig, rec_id) =
        signing_key.sign_prehash_recoverable(&Sha256::digest(expected_msg.as_bytes()));
    let expected_sig = format!("{}{:02x}", hex::encode(sig.to_bytes()), rec_id.to_byte());
    assert_eq!(
        session_req.headers["x-signature"].to_str().unwrap(),
        expected_sig,
        "create_session must sign with official web defaultApp 5dde4e1bdf9e4966b387ba58f4b3fdc3"
    );
    let dl_req = reqs
        .iter()
        .find(|r| r.url.path() == "/v2/file/get_download_url")
        .unwrap();
    let dl_body = dl_req.body_json::<Value>().unwrap();
    assert_eq!(dl_body["expire_sec"], 14400);
}

#[tokio::test]
async fn test_xunlei_shield_data_url_handoff_resume_and_cleanup() {
    // 1. shield/captcha/init returning both url and placeholder captcha_token must return
    // browser_handoff immediately (no /share/restore, no cached placeholder), persist
    // captchaPending: true (without directRef), and resume cleanly via queryStaging(creditKey).
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .and(body_string_contains("POST:/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "url": "https://verify.xunlei.com/shield?case=resume",
                "captcha_token": "unverified-placeholder"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"mkdir-ok"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-shield"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(header("x-captcha-token", "verified-ck"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-shield","name":"loomi-rc6-resume","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(header("x-captcha-token", "verified-ck"))
            .and(query_param("parent_id", "dir-shield"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .and(header("x-captcha-token", "verified-ck"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "restore_status":"RESTORE_COMPLETE",
                "file_ids":["new-f1"]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut req = json!({
            "entryIds":["s1"],
            "entries":[{"entryId":"s1","name":"a.bin"}],
            "stagingBatchKey":"rc6-resume",
            "shareId":"sh-rc6",
            "shareMeta":{"passCodeToken":"pt"}
        });
        let challenge = bound(&p, "executeStaging", req.clone()).await;
        assert_eq!(challenge["challengeType"], "browser_handoff");
        assert_eq!(
            challenge["challengeUrl"],
            "https://verify.xunlei.com/shield?case=resume"
        );
        assert_eq!(challenge["acceptedHandoffModes"], json!(["credit_key"]));
        let reqs_before = server.received_requests().await.unwrap();
        assert!(
            !reqs_before
                .iter()
                .any(|r| r.url.path() == "/drive/v1/share/restore")
        );
        let ledger: Value = serde_json::from_str(
            &host
                .kv_get("xunlei", "a", "staging_owners")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ledger["rc6-resume"]["pending"],
            json!({"captchaPending": true})
        );
        let tokens_raw = host
            .kv_get("xunlei", "a", "captcha_tokens")
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(!tokens_raw.contains("unverified-placeholder"));

        req["handoff"] = json!({"creditKey":"verified-ck"});
        let recovered = bound(&p, "queryStaging", req).await;
        assert_eq!(recovered["stagedFids"]["s1"], "new-f1");
        let reqs_after = server.received_requests().await.unwrap();
        assert_eq!(
            reqs_after
                .iter()
                .filter(|r| r.url.path() == "/drive/v1/files" && r.method.as_str() == "POST")
                .count(),
            1
        );
    }

    // 2. Cancelling while captchaPending with an empty folder safely trashes it;
    // unexpected files still force retained_manual.
    for (batch_key, dir_id, children, expected_status, expected_deleted) in [
        ("rc6-clean-empty", "dir-empty", json!([]), "trashed", true),
        (
            "rc6-clean-nonempty",
            "dir-nonempty",
            json!([{"id":"unexpected","name":"x.bin","kind":"drive#file"}]),
            "retained_manual",
            false,
        ),
    ] {
        let server = MockServer::start().await;
        let p = local_plugin(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .and(body_string_contains("POST:/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "url": "https://verify.xunlei.com/shield?case=cancel",
                "captcha_token": "placeholder-cancel"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"clean-ok"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"file":{"id":dir_id}})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":dir_id,"name":format!("loomi-{batch_key}"),"kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", dir_id))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":children})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(if expected_deleted { 1 } else { 0 })
            .mount(&server)
            .await;
        let challenge = bound(
            &p,
            "executeStaging",
            json!({
                "entryIds":["s1"],
                "entries":[{"entryId":"s1","name":"a.bin"}],
                "stagingBatchKey":batch_key,
                "shareId":"sh-rc6",
                "shareMeta":{"passCodeToken":"pt"}
            }),
        )
        .await;
        assert_eq!(challenge["challengeType"], "browser_handoff");
        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":batch_key,
                "expectedBatchKey":batch_key,
                "stagingRef":dir_id,
                "expectedStagingRef":dir_id,
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], expected_status, "{batch_key}");
        assert_eq!(cleaned["deleted"], expected_deleted, "{batch_key}");
    }
}

#[tokio::test]
async fn test_qa_r3_alipan_empty_urls_and_xunlei_shield_data_url_edge_cases() {
    // 1. Alipan resolveSource rejects null/whitespace url + cdn_url.
    {
        let server = MockServer::start().await;
        let p = local_plugin("alipan", &server, &["https://api.alipan.com"]);
        fixture(
            &server,
            "/v2/user/get",
            json!({"user_id":"u","default_drive_id":"d"}),
        )
        .await;
        fixture(&server, "/users/v1/users/device/create_session", json!({})).await;
        fixture(
            &server,
            "/v2/file/get_download_url",
            json!({"url": null, "cdn_url": "   "}),
        )
        .await;
        let err = p
            .invoke(
                "resolveSource",
                json!({"stagedFid":"f-empty"}),
                Some("a".into()),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);
    }

    // 2. Xunlei whitespace-only data.url does NOT trigger browser_handoff; real data.url on openShare does.
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "url": "   ",
                "captcha_token": "ws-ok-token"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/share"))
            .and(header("x-captcha-token", "ws-ok-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pass_code_token": "pt",
                "files": [{"id":"f1","name":"a.bin","kind":"drive#file","size":"1"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let opened = bound(
            &p,
            "openShare",
            json!({"url":"https://pan.xunlei.com/s/ws1","accessCode":""}),
        )
        .await;
        assert_eq!(opened["entries"][0]["entryId"], "f1");
        assert!(
            host.kv_get("xunlei", "a", "captcha_tokens")
                .await
                .unwrap()
                .unwrap()
                .contains("ws-ok-token")
        );
    }
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "url": "https://verify.xunlei.com/shield?case=open",
                "captcha_token": "bad-open-placeholder"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let ch = bound(
            &p,
            "openShare",
            json!({"url":"https://pan.xunlei.com/s/ch1","accessCode":""}),
        )
        .await;
        assert_eq!(ch["challengeType"], "browser_handoff");
        assert_eq!(
            ch["challengeUrl"],
            "https://verify.xunlei.com/shield?case=open"
        );
        assert_eq!(ch["acceptedHandoffModes"], json!(["credit_key"]));
        assert!(
            !server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|r| r.url.path() == "/drive/v1/share")
        );
        let tokens = host
            .kv_get("xunlei", "a", "captcha_tokens")
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(!tokens.contains("bad-open-placeholder"));
    }

    // 3. queryStaging(creditKey) falls back to fresh captcha/init when GET /files rejects creditKey with error_code=9,
    // and still consumes creditKey on POST /drive/v1/share/restore.
    {
        let server = MockServer::start().await;
        let (p, _host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .and(body_string_contains("POST:/drive/v1/share/restore"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "url": "https://verify.xunlei.com/shield?case=scoped",
                "captcha_token": "scoped-placeholder"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .and(body_string_contains("GET:/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"list-fresh"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"mkdir-ok"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-scoped"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(header("x-captcha-token", "restore-only-ck"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"error_code": 9})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(header("x-captcha-token", "list-fresh"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-scoped","name":"loomi-scoped","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(header("x-captcha-token", "list-fresh"))
            .and(query_param("parent_id", "dir-scoped"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .and(header("x-captcha-token", "restore-only-ck"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "restore_status":"RESTORE_COMPLETE",
                "file_ids":["restored-scoped"]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut req = json!({
            "entryIds":["s1"],
            "entries":[{"entryId":"s1","name":"a.bin"}],
            "stagingBatchKey":"scoped",
            "shareId":"sh-scoped",
            "shareMeta":{"passCodeToken":"pt"}
        });
        let ch = bound(&p, "executeStaging", req.clone()).await;
        assert_eq!(ch["challengeType"], "browser_handoff");
        req["handoff"] = json!({"creditKey":"restore-only-ck"});
        let done = bound(&p, "queryStaging", req).await;
        assert_eq!(done["stagedFids"]["s1"], "restored-scoped");
    }

    // 4. Expired creditKey rejected on /share/restore re-triggers data.url handoff and keeps captchaPending: true.
    {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        let init_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let init_ref = init_count.clone();
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .and(body_string_contains("POST:/drive/v1/share/restore"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = init_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "url": format!("https://verify.xunlei.com/shield?case=retry-{n}"),
                    "captcha_token": format!("placeholder-retry-{n}")
                }))
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"ok"})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"file":{"id":"dir-retry"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":"dir-retry","name":"loomi-retry-ck","kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", "dir-retry"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":[]})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/share/restore"))
            .and(header("x-captcha-token", "expired-ck"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"error_code": 9})))
            .expect(1)
            .mount(&server)
            .await;
        let mut req = json!({
            "entryIds":["s1"],
            "entries":[{"entryId":"s1","name":"a.bin"}],
            "stagingBatchKey":"retry-ck",
            "shareId":"sh-retry",
            "shareMeta":{"passCodeToken":"pt"}
        });
        let ch1 = bound(&p, "executeStaging", req.clone()).await;
        assert_eq!(
            ch1["challengeUrl"],
            "https://verify.xunlei.com/shield?case=retry-0"
        );
        req["handoff"] = json!({"creditKey":"expired-ck"});
        let ch2 = bound(&p, "queryStaging", req).await;
        assert_eq!(ch2["challengeType"], "browser_handoff");
        assert_eq!(
            ch2["challengeUrl"],
            "https://verify.xunlei.com/shield?case=retry-1"
        );
        let ledger: Value = serde_json::from_str(
            &host
                .kv_get("xunlei", "a", "staging_owners")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ledger["retry-ck"]["pending"],
            json!({"captchaPending": true})
        );
        let tokens = host
            .kv_get("xunlei", "a", "captcha_tokens")
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(!tokens.contains("placeholder-retry-"));
    }

    // 5. cleanupStaging safety matrix: mixed captchaPending+directRef stays retained_manual;
    // partial batch stagedFileIds with exact children trashes safely; extra stray stays retained_manual.
    for (batch_key, dir_id, pending, staged_ids, children, exp_status, exp_deleted) in [
        (
            "mix-unsafe",
            "dir-mix",
            json!({"captchaPending": true, "directRef": true}),
            json!([]),
            json!([]),
            "retained_manual",
            false,
        ),
        (
            "batch2-exact",
            "dir-b2-ok",
            json!({"captchaPending": true}),
            json!(["f1"]),
            json!([{"id":"f1","name":"a.bin","kind":"drive#file"}]),
            "trashed",
            true,
        ),
        (
            "batch2-stray",
            "dir-b2-stray",
            json!({"captchaPending": true}),
            json!(["f1"]),
            json!([
                {"id":"f1","name":"a.bin","kind":"drive#file"},
                {"id":"stray","name":"x.bin","kind":"drive#file"}
            ]),
            "retained_manual",
            false,
        ),
    ] {
        let server = MockServer::start().await;
        let (p, host) = local_plugin_with_storage(
            "xunlei",
            &server,
            &[
                "https://api-pan.xunlei.com",
                "https://xluser-ssl.xunlei.com",
            ],
        );
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        host.kv_set(
            "xunlei",
            "a",
            "staging_owners",
            &json!({
                batch_key: {
                    "stagingRef": dir_id,
                    "cloudDirName": format!("loomi-{batch_key}"),
                    "accountId": "a",
                    "createdAt": now_ms,
                    "requestOrder": "unused",
                    "stagedFileIds": staged_ids,
                    "pending": pending
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        Mock::given(method("POST"))
            .and(path("/v1/shield/captcha/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"captcha_token":"ok"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", ""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "files":[{"id":dir_id,"name":format!("loomi-{batch_key}"),"kind":"drive#folder"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", dir_id))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":children})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/drive/v1/files:batchTrash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(if exp_deleted { 1 } else { 0 })
            .mount(&server)
            .await;
        let cleaned = bound(
            &p,
            "cleanupStaging",
            json!({
                "stagingBatchKey":batch_key,
                "expectedBatchKey":batch_key,
                "stagingRef":dir_id,
                "expectedStagingRef":dir_id,
                "expectedAccountId":"a"
            }),
        )
        .await;
        assert_eq!(cleaned["status"], exp_status, "{batch_key}");
        assert_eq!(cleaned["deleted"], exp_deleted, "{batch_key}");
    }
}

#[tokio::test]
async fn test_qa_r4_alipan_origin_default_app_override_and_download_body() {
    // 1. Fresh account (no KV app_id) signs retry nonce=1 with official web defaultApp,
    // sends Origin on auth/api requests, and passes drive_id + expire_sec=14400 on download URL.
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "alipan",
        &server,
        &["https://api.alipan.com", "https://auth.alipan.com"],
    );
    fixture(
        &server,
        "/v2/account/token",
        json!({
            "user_id": "u-r4",
            "default_drive_id": "d-r4",
            "access_token": "tok-a",
            "refresh_token": "tok-r"
        }),
    )
    .await;
    assert_eq!(
        hook(&p, "loginToken", json!({"tokenInput": "seed-refresh"})).await["credentials"]["accessToken"],
        "tok-a"
    );
    fixture(
        &server,
        "/v2/user/get",
        json!({"user_id": "u-r4", "default_drive_id": "d-r4"}),
    )
    .await;
    Mock::given(path("/users/v1/users/device/create_session"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    400,
                    json!({"code": "DeviceSessionSignatureInvalid"}).to_string(),
                ),
                (200, "{}".into()),
            ],
        })
        .mount(&server)
        .await;
    fixture(
        &server,
        "/v2/file/get_download_url",
        json!({"url": "https://dl1.aliyundrive.cloud/r4.bin"}),
    )
    .await;
    let resolved = bound(&p, "resolveSource", json!({"stagedFid": "fid-r4"})).await;
    assert_eq!(resolved["url"], "https://dl1.aliyundrive.cloud/r4.bin");
    assert_eq!(resolved["headers"]["Referer"], "https://www.alipan.com/");
    assert!(
        resolved["headers"]["User-Agent"]
            .as_str()
            .unwrap()
            .contains("Chrome/")
    );
    assert!(resolved["headers"].get("Origin").is_none());

    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().any(|r| r.url.path() == "/v2/account/token"));
    for req in &reqs {
        assert_eq!(
            req.headers["origin"],
            "https://www.alipan.com",
            "missing Origin on {}",
            req.url.path()
        );
    }
    let dl_body = reqs
        .iter()
        .find(|r| r.url.path() == "/v2/file/get_download_url")
        .unwrap()
        .body_json::<Value>()
        .unwrap();
    assert_eq!(dl_body["expire_sec"], 14400);
    assert_eq!(dl_body["file_id"], "fid-r4");
    assert_eq!(dl_body["drive_id"], "d-r4");

    let sessions: Vec<_> = reqs
        .iter()
        .filter(|r| r.url.path() == "/users/v1/users/device/create_session")
        .collect();
    assert_eq!(sessions.len(), 2);
    let device_id = host
        .kv_get("alipan", "a", "device_id")
        .await
        .unwrap()
        .unwrap();
    let priv_bytes = hex::decode(
        host.kv_get("alipan", "a", "sig_privkey")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let signing_key = k256::ecdsa::SigningKey::from_slice(&priv_bytes).unwrap();
    for (nonce, sess) in sessions.iter().enumerate() {
        let msg = format!("5dde4e1bdf9e4966b387ba58f4b3fdc3:{device_id}:u-r4:{nonce}");
        let (sig, rec_id) = signing_key.sign_prehash_recoverable(&Sha256::digest(msg.as_bytes()));
        let expected_sig = format!("{}{:02x}", hex::encode(sig.to_bytes()), rec_id.to_byte());
        assert_eq!(
            sess.headers["x-signature"].to_str().unwrap(),
            expected_sig,
            "nonce={nonce} must sign with official defaultApp"
        );
    }

    // 2. Explicit app_id stored via /v2/user/get overrides defaultApp cleanly.
    let srv_override = MockServer::start().await;
    let (p2, host2) =
        local_plugin_with_storage("alipan", &srv_override, &["https://api.alipan.com"]);
    fixture(
        &srv_override,
        "/v2/user/get",
        json!({
            "user_id": "u-ov",
            "default_drive_id": "d-ov",
            "app_id": "custom-kv-app-id"
        }),
    )
    .await;
    fixture(
        &srv_override,
        "/users/v1/users/device/create_session",
        json!({}),
    )
    .await;
    fixture(
        &srv_override,
        "/v2/file/get_download_url",
        json!({"url": "https://dl1.aliyundrive.cloud/ov.bin"}),
    )
    .await;
    let resolved2 = bound(&p2, "resolveSource", json!({"stagedFid": "fid-ov"})).await;
    assert_eq!(resolved2["url"], "https://dl1.aliyundrive.cloud/ov.bin");
    let dev2 = host2
        .kv_get("alipan", "a", "device_id")
        .await
        .unwrap()
        .unwrap();
    let priv2 = hex::decode(
        host2
            .kv_get("alipan", "a", "sig_privkey")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let key2 = k256::ecdsa::SigningKey::from_slice(&priv2).unwrap();
    let msg2 = format!("custom-kv-app-id:{dev2}:u-ov:0");
    let (sig2, rec2) = key2.sign_prehash_recoverable(&Sha256::digest(msg2.as_bytes()));
    let expected2 = format!("{}{:02x}", hex::encode(sig2.to_bytes()), rec2.to_byte());
    let sess2 = srv_override
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.url.path() == "/users/v1/users/device/create_session")
        .unwrap();
    assert_eq!(sess2.headers["x-signature"].to_str().unwrap(), expected2);
}

#[tokio::test]
async fn test_alipan_domain_migration_and_refresh_referer_rotation() {
    let server = MockServer::start().await;
    let p = local_plugin(
        "alipan",
        &server,
        &["https://api.alipan.com", "https://auth.alipan.com"],
    );
    fixture(
        &server,
        "/v2/account/token",
        json!({
            "user_id": "u-rot",
            "default_drive_id": "d-rot",
            "access_token": "tok-a",
            "refresh_token": "tok-r"
        }),
    )
    .await;
    fixture(
        &server,
        "/v2/user/get",
        json!({"user_id": "u-rot", "default_drive_id": "d-rot"}),
    )
    .await;
    fixture(&server, "/users/v1/users/device/create_session", json!({})).await;
    Mock::given(path("/v2/file/get_download_url"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/1"}).to_string(),
                ),
                (500, json!({"code": "InternalError"}).to_string()),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/2"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/3"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/4"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/5"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/6"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/7"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/8"}).to_string(),
                ),
                (
                    200,
                    json!({"url": "https://dl1.aliyundrive.cloud/9"}).to_string(),
                ),
            ],
        })
        .mount(&server)
        .await;

    assert_eq!(
        hook(&p, "loginToken", json!({"tokenInput": "seed"})).await["credentials"]["accessToken"],
        "tok-a"
    );

    let r0 = bound(&p, "resolveSource", json!({"stagedFid": "f1"})).await;
    assert_eq!(r0["headers"]["Referer"], "https://www.alipan.com/");

    // Failed refresh API call must not consume or skip a Referer slot.
    let err = p
        .invoke(
            "resolveSource",
            json!({"stagedFid": "f1", "refresh": true}),
            Some("a".into()),
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);

    let r1 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f1", "refresh": true}),
    )
    .await;
    assert_eq!(r1["headers"]["Referer"], "https://www.aliyundrive.com/");

    let r2 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f1", "refresh": true}),
    )
    .await;
    assert_eq!(r2["headers"]["Referer"], "https://alipan.com/");

    let r3 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f1", "refresh": true}),
    )
    .await;
    assert!(
        r3["headers"].get("Referer").is_none(),
        "4th slot must omit Referer header: {r3}"
    );
    assert!(
        r3["headers"]["User-Agent"]
            .as_str()
            .unwrap()
            .contains("Chrome/")
    );

    // 5th refresh wraps back to slot 0.
    let r4 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f1", "refresh": true}),
    )
    .await;
    assert_eq!(r4["headers"]["Referer"], "https://www.alipan.com/");

    // Advance f1 to slot 1, then verify switching stagedFid resets to slot 0 even with refresh=true.
    let r5 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f1", "refresh": true}),
    )
    .await;
    assert_eq!(r5["headers"]["Referer"], "https://www.aliyundrive.com/");

    let r6 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f2", "refresh": true}),
    )
    .await;
    assert_eq!(r6["headers"]["Referer"], "https://www.alipan.com/");

    // Advance f2 to slot 1, then verify non-refresh call resets to slot 0.
    let r7 = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f2", "refresh": true}),
    )
    .await;
    assert_eq!(r7["headers"]["Referer"], "https://www.aliyundrive.com/");

    let r8 = bound(&p, "resolveSource", json!({"stagedFid": "f2"})).await;
    assert_eq!(r8["headers"]["Referer"], "https://www.alipan.com/");
}

#[tokio::test]
async fn test_qa_r5_alipan_cold_refresh_empty_url_and_http_refresh_drops_referer() {
    use loomi_dl_core::http_engine::{
        HttpDownloadControl, HttpDownloadRequest, HttpDownloader, RefreshedSource,
        SourceRefreshHook, SpeedLimiter,
    };
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    let api_server = MockServer::start().await;
    let cdn_server = MockServer::start().await;
    let p = Arc::new(local_plugin(
        "alipan",
        &api_server,
        &["https://api.alipan.com", "https://auth.alipan.com"],
    ));
    let dl_url = format!("{}/object.bin", cdn_server.uri());
    fixture(
        &api_server,
        "/v2/user/get",
        json!({"user_id": "u-r5", "default_drive_id": "d-r5"}),
    )
    .await;
    fixture(
        &api_server,
        "/users/v1/users/device/create_session",
        json!({}),
    )
    .await;
    Mock::given(path("/v2/file/get_download_url"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                // 1. Cold refresh=true call must start at slot 0.
                (200, json!({"url": &dl_url}).to_string()),
                // 2. Empty url + whitespace cdn_url failure must not skip slot 1.
                (200, json!({"url": "", "cdn_url": "   "}).to_string()),
                // 3. Subsequent refresh calls feed HttpDownloader probes 1, 2, 3.
                (200, json!({"url": &dl_url}).to_string()),
                (200, json!({"url": &dl_url}).to_string()),
                (200, json!({"url": &dl_url}).to_string()),
            ],
        })
        .mount(&api_server)
        .await;

    // Cold-start refresh=true starts at slot 0 (https://www.alipan.com/).
    let initial = bound(
        &p,
        "resolveSource",
        json!({"stagedFid": "f-cold", "refresh": true}),
    )
    .await;
    assert_eq!(initial["headers"]["Referer"], "https://www.alipan.com/");

    // Empty url + cdn_url failure must NOT advance downloadAttempt.
    let err = p
        .invoke(
            "resolveSource",
            json!({"stagedFid": "f-cold", "refresh": true}),
            Some("a".into()),
            false,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderUpstreamChanged);

    // Real download CDN rejects the first 3 Referer headers with 403 and accepts only omitted Referer.
    let payload = b"alipan-r5-ok-bytes".to_vec();
    Mock::given(method("GET"))
        .and(path("/object.bin"))
        .respond_with(SequenceResponder {
            hits: Default::default(),
            responses: vec![
                (
                    403,
                    "<Error><Code>SignatureDoesNotMatch</Code></Error>".into(),
                ),
                (
                    403,
                    "<Error><Code>SignatureDoesNotMatch</Code></Error>".into(),
                ),
                (
                    403,
                    "<Error><Code>SignatureDoesNotMatch</Code></Error>".into(),
                ),
                (200, String::from_utf8(payload.clone()).unwrap()),
            ],
        })
        .mount(&cdn_server)
        .await;

    struct AlipanRefreshHook(Arc<PluginSandbox>);

    #[async_trait]
    impl SourceRefreshHook for AlipanRefreshHook {
        async fn refresh(&self) -> LoomiResult<String> {
            Ok(self.refresh_full().await?.url)
        }
        async fn refresh_after_error(
            &self,
            _forbidden: Option<Value>,
        ) -> LoomiResult<(RefreshedSource, Option<Vec<String>>)> {
            let val = self
                .0
                .invoke(
                    "resolveSource",
                    json!({"stagedFid": "f-cold", "refresh": true}),
                    Some("a".into()),
                    false,
                    false,
                )
                .await?;
            let mut headers = BTreeMap::new();
            if let Some(obj) = val.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        headers.insert(k.clone(), s.to_string());
                    }
                }
            }
            Ok((
                RefreshedSource {
                    url: val["url"].as_str().unwrap().to_string(),
                    headers: Some(headers),
                    cookies: None,
                },
                None,
            ))
        }
    }

    let mut init_headers = BTreeMap::new();
    for (k, v) in initial["headers"].as_object().unwrap() {
        init_headers.insert(k.clone(), v.as_str().unwrap().to_string());
    }
    let dir = TempDir::new().unwrap();
    let req = HttpDownloadRequest {
        task_id: "qa-r5-alipan".into(),
        entry_id: "0".into(),
        generation: 1,
        url: initial["url"].as_str().unwrap().to_string(),
        save_dir: dir.path().to_path_buf(),
        filename_override: Some("object.bin".into()),
        headers: init_headers,
        allow_loopback: true,
        max_connections: 1,
        retry_backoff: vec![Duration::ZERO; 3],
        source_refresh_hook: Some(Arc::new(AlipanRefreshHook(p.clone()))),
        ..Default::default()
    };
    let ctrl = HttpDownloadControl {
        cancel: CancellationToken::new(),
        limiter: Arc::new(SpeedLimiter::new(0)),
        on_progress: None,
    };
    let outcome = HttpDownloader::download(req, ctrl).await.unwrap();
    assert_eq!(std::fs::read(&outcome.output.abs_path).unwrap(), payload);

    let cdn_reqs = cdn_server.received_requests().await.unwrap();
    // Probes 0..=2 get 403 and rotate Referer; probe 3 gets 200 without Referer, followed by the GET body fetch without Referer.
    assert_eq!(cdn_reqs.len(), 5);
    assert_eq!(cdn_reqs[0].headers["referer"], "https://www.alipan.com/");
    assert_eq!(
        cdn_reqs[1].headers["referer"],
        "https://www.aliyundrive.com/"
    );
    assert_eq!(cdn_reqs[2].headers["referer"], "https://alipan.com/");
    for idx in [3usize, 4usize] {
        assert!(
            !cdn_reqs[idx].headers.contains_key("referer"),
            "probe/download {idx} must drop Referer header after refresh: {:?}",
            cdn_reqs[idx].headers
        );
    }
    for (idx, r) in cdn_reqs.iter().enumerate() {
        assert!(
            r.headers["user-agent"]
                .to_str()
                .unwrap()
                .contains("Chrome/"),
            "request {idx} missing Chrome User-Agent"
        );
    }
}

#[tokio::test]
async fn test_qa_r6_pikpak_expiry_variants_refresh_no_sub_and_pw_retry_url_priority() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "pikpak",
        &server,
        &[
            "https://api-drive.mypikpak.com",
            "https://user.mypikpak.com",
        ],
    );

    // 1. Timezone-offset ISO-8601, numeric string seconds, and zero expires_at falling back to expires_in.
    let expected_ts = chrono::DateTime::parse_from_rfc3339("2026-12-22T11:30:00Z")
        .unwrap()
        .timestamp();
    let tz_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "at-tz",
                    "expires_at": "2026-12-22T19:30:00+08:00"
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        tz_login["credentials"]["expiresAt"].as_i64(),
        Some(expected_ts)
    );

    let str_sec_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "at-str-sec",
                    "expires_at": expected_ts.to_string()
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        str_sec_login["credentials"]["expiresAt"].as_i64(),
        Some(expected_ts)
    );

    let now_s = chrono::Utc::now().timestamp();
    let zero_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "at-zero",
                    "expires_at": 0,
                    "expires_in": 1800
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    let zero_exp = zero_login["credentials"]["expiresAt"].as_i64().unwrap();
    assert!(
        (zero_exp - (now_s + 1800)).abs() <= 5,
        "zero_exp={zero_exp} now_s={now_s}"
    );

    // 2. Refresh JSON carries div101.<32hex>... device_id and sends normalized value on X-Device-Id; missing sub -> profile: null.
    Mock::given(method("POST"))
        .and(path("/v1/auth/token"))
        .and(query_param("client_id", "YUMx5nI8ZU8Ap8pm"))
        .and(header("x-device-id", "abcdef0123456789abcdef0123456789"))
        .and(body_string_contains(
            "\"client_secret\":\"dbw2OtmVEeuUvIptb1Coyg\"",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-no-sub",
            "refresh_token": "rt-no-sub",
            "expires_in": 7200
        })))
        .expect(2)
        .mount(&server)
        .await;
    let rf_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "refresh_token": "seed-rt",
                    "device_id": "DIV101.abcdef0123456789abcdef01234567899999"
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(rf_login["credentials"]["accessToken"], "tok-no-sub");
    assert!(rf_login["profile"].is_null(), "{rf_login}");
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("abcdef0123456789abcdef0123456789")
    );
    let refreshed = bound(&p, "refreshAuth", json!({})).await;
    assert_eq!(refreshed["credentials"]["accessToken"], "tok-no-sub");
    assert!(refreshed["profile"].is_null(), "{refreshed}");

    // 3. Password login with rejected creditKey retries once via captcha/init; {url, captcha_token} prefers browser_handoff and skips cache.
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(header("x-captcha-token", "ck-rejected"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({ "error_code": 9 })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": "https://mypikpak.com/verify/pw-retry",
            "captcha_token": "placeholder-never-cache",
            "expires_in": 300
        })))
        .expect(1)
        .mount(&server)
        .await;
    let pw_handoff = hook(
        &p,
        "loginToken",
        json!({
            "tokenInput": json!({
                "username": "u@example.com",
                "password": "pw",
                "creditKey": "ck-rejected"
            }).to_string()
        }),
    )
    .await;
    assert_eq!(pw_handoff["status"], "captcha_required");
    assert_eq!(pw_handoff["challengeType"], "browser_handoff");
    assert_eq!(
        pw_handoff["challengeUrl"],
        "https://mypikpak.com/verify/pw-retry"
    );
    assert_eq!(pw_handoff["acceptedHandoffModes"], json!(["credit_key"]));
    assert_eq!(
        host.kv_get("pikpak", "a", "captcha_token_cache")
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn test_pikpak_rc7_r3_device_id_dot_normalization_self_heal_and_bare_token_whitespace() {
    const PIKPAK_MD5_SALTS: [&str; 15] = [
        "C9qPpZLN8ucRTaTiUMWYS9cQvWOE",
        "+r6CQVxjzJV6LCV",
        "F",
        "pFJRC",
        "9WXYIDGrwTCz2OiVlgZa90qpECPD6olt",
        "/750aCr4lm/Sly/c",
        "RB+DT/gZCrbV",
        "",
        "CyLsf7hdkIRxRm215hl",
        "7xHvLi2tOYP0Y92b",
        "ZGTXXxu8E/MIWaEDB+Sm/",
        "1UI3",
        "E7fP5Pfijd+7K+t6Tg/NhuLq0eEUVChpJSkrKxpO",
        "ihtqpG6FMt65+Xk+tWUH2",
        "NhXXU9rg4XXdzo7u5o",
    ];
    let expected_sign = |device_id: &str, ts: &str| {
        let mut acc = format!("YUMx5nI8ZU8Ap8pm2.0.0mypikpak.com{device_id}{ts}");
        for salt in PIKPAK_MD5_SALTS {
            acc = hex::encode(md5::Md5::digest(format!("{acc}{salt}").as_bytes()));
        }
        format!("1.{acc}")
    };

    init_crypto_provider();
    let server = MockServer::start().await;
    let (p, host) = local_plugin_with_storage(
        "pikpak",
        &server,
        &[
            "https://api-drive.mypikpak.com",
            "https://user.mypikpak.com",
        ],
    );

    // 1. wdi10.<32hex>..., multi-segment wdi10.mid.<32hex>..., and trailing-empty "wdi10." fallback.
    let wdi_login = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "access_token": "at-wdi-1",
                    "device_id": "wdi10.0123456789abcdef0123456789abcdefextra"
                }).to_string()
            }),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(wdi_login["credentials"]["accessToken"], "at-wdi-1");
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );

    p.invoke(
        "loginToken",
        json!({
            "tokenInput": json!({
                "access_token": "at-wdi-2",
                "device_id": "wdi10.mid.fedcba9876543210fedcba9876543210extra"
            }).to_string()
        }),
        Some("a".into()),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("fedcba9876543210fedcba9876543210")
    );

    p.invoke(
        "loginToken",
        json!({
            "tokenInput": json!({
                "access_token": "at-wdi-3",
                "device_id": "wdi10.",
                "deviceId": "wdi10.aabbccddeeff00112233445566778899tail"
            }).to_string()
        }),
        Some("a".into()),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("aabbccddeeff00112233445566778899")
    );

    // Trailing-empty alone does not overwrite an existing valid device_id.
    p.invoke(
        "loginToken",
        json!({
            "tokenInput": json!({
                "access_token": "at-wdi-4",
                "device_id": "wdi10."
            }).to_string()
        }),
        Some("a".into()),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        host.kv_get("pikpak", "a", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("aabbccddeeff00112233445566778899")
    );

    // 2. Pre-seeded unnormalized wdi10.* KV values self-heal on first checkAccount and openShare,
    // and invalid "wdi10." regenerates a 32-char lowercase hex device_id.
    // Note: each checkAccount triggers captcha/init for both /drive/v1/about and /drive/v1/privilege/vip.
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "captcha_token": "cap-healed",
            "expires_in": 300
        })))
        .expect(5)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/about"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "u-heal",
            "quota": {"limit": 1000, "usage": 100, "usage_in_trash": 0}
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/privilege/vip"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"status": "ok"}})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [],
            "pass_code_token": "pt-heal"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let check_healed_id = "11112222333344445555666677778888";
    host.kv_set(
        "pikpak",
        "acct-check",
        "device_id",
        &format!("wdi10.{check_healed_id}suffix"),
    )
    .await
    .unwrap();
    let check_res = p
        .invoke(
            "checkAccount",
            json!({}),
            Some("acct-check".into()),
            false,
            false,
        )
        .await
        .unwrap();
    assert_eq!(check_res["valid"], true);
    assert_eq!(
        host.kv_get("pikpak", "acct-check", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some(check_healed_id)
    );

    let share_healed_id = "99998888777766665555444433332222";
    host.kv_set(
        "pikpak",
        "acct-share",
        "device_id",
        &format!("wdi10.mid.{share_healed_id}suffix"),
    )
    .await
    .unwrap();
    let share_res = p
        .invoke(
            "openShare",
            json!({"url": "https://mypikpak.com/s/VHealShare"}),
            Some("acct-share".into()),
            false,
            false,
        )
        .await
        .unwrap();
    assert_eq!(share_res["shareId"], "VHealShare");
    assert_eq!(
        host.kv_get("pikpak", "acct-share", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some(share_healed_id)
    );

    host.kv_set("pikpak", "acct-invalid", "device_id", "wdi10.")
        .await
        .unwrap();
    let invalid_res = p
        .invoke(
            "checkAccount",
            json!({}),
            Some("acct-invalid".into()),
            false,
            false,
        )
        .await
        .unwrap();
    assert_eq!(invalid_res["valid"], true);
    let regen_id = host
        .kv_get("pikpak", "acct-invalid", "device_id")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(regen_id.len(), 32, "regenerated id={regen_id}");
    assert!(
        regen_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "regenerated id must be hex: {regen_id}"
    );

    let reqs = server.received_requests().await.unwrap();
    let cap_reqs: Vec<_> = reqs
        .iter()
        .filter(|r| r.url.path() == "/v1/shield/captcha/init")
        .collect();
    assert_eq!(cap_reqs.len(), 5);
    let expected_caps = [
        ("GET:/drive/v1/about", check_healed_id),
        ("GET:/drive/v1/privilege/vip", check_healed_id),
        ("GET:/drive/v1/share", share_healed_id),
        ("GET:/drive/v1/about", regen_id.as_str()),
        ("GET:/drive/v1/privilege/vip", regen_id.as_str()),
    ];
    for (req, (expected_action, expected_dev)) in cap_reqs.iter().zip(expected_caps) {
        assert_eq!(req.headers["x-device-id"].to_str().unwrap(), expected_dev);
        let body: Value = req.body_json().unwrap();
        assert_eq!(body["action"], expected_action);
        assert_eq!(body["device_id"], expected_dev);
        let ts = body["meta"]["timestamp"].as_str().unwrap();
        assert_eq!(
            body["meta"]["captcha_sign"],
            expected_sign(expected_dev, ts)
        );
    }

    let share_req = reqs
        .iter()
        .find(|r| r.url.path() == "/drive/v1/share")
        .unwrap();
    assert_eq!(
        share_req.headers["x-device-id"].to_str().unwrap(),
        share_healed_id
    );
    let about_devs: Vec<_> = reqs
        .iter()
        .filter(|r| r.url.path() == "/drive/v1/about")
        .map(|r| r.headers["x-device-id"].to_str().unwrap())
        .collect();
    assert_eq!(about_devs, vec![check_healed_id, regen_id.as_str()]);

    // 3. Bare access token containing whitespace is rejected with INVALID_ARGUMENT, while non-whitespace token still succeeds.
    for bad in ["eyJabc def", "token\twith\ttab", "loomi-dl accounts login"] {
        let err = p
            .invoke(
                "loginToken",
                json!({"tokenInput": bad}),
                Some("a".into()),
                false,
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "input={bad:?}");
        assert!(
            err.message.contains("must not contain whitespace"),
            "unexpected message for {bad:?}: {}",
            err.message
        );
    }
    let ok_bare = p
        .invoke(
            "loginToken",
            json!({"tokenInput": "valid-bare-token"}),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(ok_bare["credentials"]["accessToken"], "valid-bare-token");
    assert!(ok_bare["credentials"]["refreshToken"].is_null());
}

#[tokio::test]
async fn test_qa_r7_pikpak_dot_device_id_zero_redundant_write_and_whitespace_edges() {
    struct CountingPrimitives {
        inner: Arc<TestPrimitives>,
        device_id_writes: AtomicUsize,
    }
    #[async_trait]
    impl HostPrimitives for CountingPrimitives {
        async fn get_account_credentials(
            &self,
            p: &str,
            a: &str,
        ) -> LoomiResult<Option<AccountCredentials>> {
            self.inner.get_account_credentials(p, a).await
        }
        async fn get_account_context(&self, p: &str, a: &str) -> LoomiResult<PluginAccountContext> {
            self.inner.get_account_context(p, a).await
        }
        async fn kv_get(&self, p: &str, a: &str, k: &str) -> LoomiResult<Option<String>> {
            self.inner.kv_get(p, a, k).await
        }
        async fn kv_set(&self, p: &str, a: &str, k: &str, v: &str) -> LoomiResult<()> {
            if p == "pikpak" && k == "device_id" {
                self.device_id_writes.fetch_add(1, Ordering::AcqRel);
            }
            self.inner.kv_set(p, a, k, v).await
        }
        fn allow_loopback_downloads(&self) -> bool {
            self.inner.allow_loopback_downloads()
        }
        fn proxy_config(&self) -> ProxyConfig {
            self.inner.proxy_config()
        }
    }

    init_crypto_provider();
    let server = MockServer::start().await;
    let uri = server.uri();
    let bundle = build_rewritten_bundle(
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", uri.as_str()),
            ("https://user.mypikpak.com", uri.as_str()),
        ],
        "127.0.0.1",
    );
    let manifest = PluginManifest::parse_and_validate_with_loopback(
        bundle.manifest_json,
        bundle.plugin_js.as_bytes(),
        true,
    )
    .unwrap();
    let inner = Arc::new(TestPrimitives {
        creds: RwLock::new(BTreeMap::from([(
            "pikpak:a".into(),
            AccountCredentials {
                access_token: Some("tok".into()),
                refresh_token: Some("rt".into()),
                expires_at: None,
                extra: BTreeMap::new(),
                cookies: None,
            },
        )])),
        kv: Default::default(),
    });
    let host = Arc::new(CountingPrimitives {
        inner: inner.clone(),
        device_id_writes: AtomicUsize::new(0),
    });
    let p = PluginSandbox::new(Arc::new(manifest), bundle.plugin_js.into(), host.clone());

    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "captcha_token": "cap-ok",
            "expires_in": 300
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [],
            "pass_code_token": "pt"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/about"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "u-r7",
            "quota": {"limit": 1000, "usage": 0, "usage_in_trash": 0}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/privilege/vip"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"status": "ok"}})))
        .mount(&server)
        .await;

    // 1. Already-normalized 32-hex device_id causes zero redundant kv_set writes on checkAccount, openShare, and loginToken re-import.
    let norm = "0123456789abcdef0123456789abcdef";
    inner
        .kv_set("pikpak", "a", "device_id", norm)
        .await
        .unwrap();
    host.device_id_writes.store(0, Ordering::Release);
    p.invoke("checkAccount", json!({}), Some("a".into()), false, false)
        .await
        .unwrap();
    p.invoke(
        "openShare",
        json!({"url": "https://mypikpak.com/s/VNoredun"}),
        Some("a".into()),
        false,
        false,
    )
    .await
    .unwrap();
    p.invoke(
        "loginToken",
        json!({
            "tokenInput": json!({
                "access_token": "at-reimport",
                "device_id": format!("wdi10.mid.{norm}extra")
            }).to_string()
        }),
        Some("a".into()),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        host.device_id_writes.load(Ordering::Acquire),
        0,
        "already-normalized device_id must not trigger redundant kv_set"
    );

    // 2. Leading/trailing spaces self-heal once; dotless custom ID is untouched; >32 dotless ID truncates to 32; invalid forms regenerate 32-hex.
    inner
        .kv_set("pikpak", "acct-ws", "device_id", &format!("  {norm}  "))
        .await
        .unwrap();
    host.device_id_writes.store(0, Ordering::Release);
    p.invoke(
        "openShare",
        json!({"url": "https://mypikpak.com/s/VWsHeal"}),
        Some("acct-ws".into()),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        inner
            .kv_get("pikpak", "acct-ws", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some(norm)
    );
    assert_eq!(host.device_id_writes.load(Ordering::Acquire), 1);

    inner
        .kv_set("pikpak", "acct-custom", "device_id", "custom-dev-id")
        .await
        .unwrap();
    host.device_id_writes.store(0, Ordering::Release);
    p.invoke(
        "openShare",
        json!({"url": "https://mypikpak.com/s/VCustom"}),
        Some("acct-custom".into()),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        inner
            .kv_get("pikpak", "acct-custom", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("custom-dev-id")
    );
    assert_eq!(host.device_id_writes.load(Ordering::Acquire), 0);

    let long_dotless = "z".repeat(48);
    inner
        .kv_set("pikpak", "acct-long", "device_id", &long_dotless)
        .await
        .unwrap();
    p.invoke(
        "openShare",
        json!({"url": "https://mypikpak.com/s/VLong"}),
        Some("acct-long".into()),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        inner
            .kv_get("pikpak", "acct-long", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some("z".repeat(32).as_str())
    );

    for (acct, bad_dev) in [
        ("acct-inv-div", "div101."),
        ("acct-inv-dot", "."),
        ("acct-inv-dots", "..."),
        ("acct-inv-space", "   "),
    ] {
        inner
            .kv_set("pikpak", acct, "device_id", bad_dev)
            .await
            .unwrap();
        p.invoke(
            "openShare",
            json!({"url": "https://mypikpak.com/s/VInv"}),
            Some(acct.into()),
            false,
            false,
        )
        .await
        .unwrap();
        let healed = inner
            .kv_get("pikpak", acct, "device_id")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(healed.len(), 32, "bad_dev={bad_dev:?} healed={healed}");
        assert!(
            healed
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "bad_dev={bad_dev:?} healed={healed}"
        );
    }

    // 3. wdi10.* device_id propagates normalized into refresh and password login requests.
    let refresh_dev = "abcdefabcdef01234567890123456789";
    let signin_dev = "1234567890abcdef1234567890abcdef";
    Mock::given(method("POST"))
        .and(path("/v1/auth/token"))
        .and(header("x-device-id", refresh_dev))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "at-rf-wdi",
            "refresh_token": "rt-rf-wdi",
            "expires_in": 7200,
            "sub": "u-rf"
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(header("x-device-id", signin_dev))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "at-pw-wdi",
            "refresh_token": "rt-pw-wdi",
            "expires_in": 7200,
            "sub": "u-pw"
        })))
        .expect(3)
        .mount(&server)
        .await;
    let rf_res = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "refresh_token": "rt-seed",
                    "device_id": format!("wdi10.edge.{refresh_dev}tail")
                }).to_string()
            }),
            Some("acct-rf".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(rf_res["credentials"]["accessToken"], "at-rf-wdi");
    assert_eq!(
        inner
            .kv_get("pikpak", "acct-rf", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some(refresh_dev)
    );
    let pw_res = p
        .invoke(
            "loginToken",
            json!({
                "tokenInput": json!({
                    "username": "u@example.com",
                    "password": "pw",
                    "device_id": format!("wdi10.{signin_dev}tail")
                }).to_string()
            }),
            Some("acct-pw".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(pw_res["credentials"]["accessToken"], "at-pw-wdi");
    assert_eq!(
        inner
            .kv_get("pikpak", "acct-pw", "device_id")
            .await
            .unwrap()
            .as_deref(),
        Some(signin_dev)
    );

    // 4. Bare token whitespace edge cases (CR, NBSP, ideographic space, colon w/o email) reject; surrounding whitespace trims; rt:, user\npass, email:pass stay intact.
    for bad in [
        "tok\rpart",
        "tok\u{00A0}part",
        "tok\u{3000}part",
        "error: invalid token",
    ] {
        let err = p
            .invoke(
                "loginToken",
                json!({"tokenInput": bad}),
                Some("a".into()),
                false,
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "bad={bad:?}");
        assert!(err.message.contains("must not contain whitespace"));
    }
    let trimmed = p
        .invoke(
            "loginToken",
            json!({"tokenInput": "  \nvalid-trimmed-tok\r\n  "}),
            Some("a".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(trimmed["credentials"]["accessToken"], "valid-trimmed-tok");

    // Existing rt:, user\npass, and email:pass login modes remain intact.
    let rt_prefix = p
        .invoke(
            "loginToken",
            json!({"tokenInput": "rt:seed-rt-2"}),
            Some("acct-rf".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(rt_prefix["credentials"]["accessToken"], "at-rf-wdi");

    let nl_pw = p
        .invoke(
            "loginToken",
            json!({"tokenInput": "u@example.com\npw"}),
            Some("acct-pw".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(nl_pw["credentials"]["accessToken"], "at-pw-wdi");

    let colon_pw = p
        .invoke(
            "loginToken",
            json!({"tokenInput": "u@example.com:pw"}),
            Some("acct-pw".into()),
            false,
            true,
        )
        .await
        .unwrap();
    assert_eq!(colon_pw["credentials"]["accessToken"], "at-pw-wdi");
}
