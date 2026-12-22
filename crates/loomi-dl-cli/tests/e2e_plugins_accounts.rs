use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use loomi_dl_core::mega_crypto::{MegaCryptoParams, MegaDecryptor};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use wiremock::matchers::{body_string_contains, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::write::SimpleFileOptions;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_loomi-dl")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn b64url_nopad(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn bump_patch_version(ver: &str) -> String {
    let mut parts: Vec<u64> = ver.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    while parts.len() < 3 {
        parts.push(0);
    }
    parts[2] += 1;
    format!("{}.{}.{}", parts[0], parts[1], parts[2])
}

fn write_plugin_zip(zip_path: &Path, manifest: Value, js: &str) {
    let f = std::fs::File::create(zip_path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default();
    zw.start_file("manifest.json", opts).unwrap();
    zw.write_all(manifest.to_string().as_bytes()).unwrap();
    zw.start_file("plugin.js", opts).unwrap();
    zw.write_all(js.as_bytes()).unwrap();
    zw.finish().unwrap();
}

/// Reads a real official plugin from `plugins/<id>/`, rewrites ONLY external API base URLs
/// to the local mock server, permits `127.0.0.1`, bumps patch version, and recomputes SHA-256.
fn build_official_plugin_zip(
    out_dir: &Path,
    provider_id: &str,
    replacements: &[(&str, &str)],
    mock_host: &str,
) -> (PathBuf, String) {
    let dir = repo_root().join("plugins").join(provider_id);
    let mut js = std::fs::read_to_string(dir.join("plugin.js")).unwrap();
    for (from, to) in replacements {
        js = js.replace(from, to);
    }
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let new_ver = bump_patch_version(manifest["version"].as_str().unwrap());
    manifest["version"] = json!(new_ver);
    manifest["sha256"] = json!(sha256_hex(js.as_bytes()));

    let mut allowed: Vec<String> = manifest["allowedDomains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    if !allowed.iter().any(|d| d == mock_host) {
        allowed.push(mock_host.to_string());
    }
    manifest["allowedDomains"] = json!(allowed);

    let auth_arr = manifest["allowedAuthDomains"].as_array().unwrap();
    if !auth_arr.is_empty() {
        let mut auth: Vec<String> = auth_arr
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        if !auth.iter().any(|d| d == mock_host) {
            auth.push(mock_host.to_string());
        }
        manifest["allowedAuthDomains"] = json!(auth);
    }

    let zip_path = out_dir.join(format!("{provider_id}-override.zip"));
    write_plugin_zip(&zip_path, manifest, &js);
    (zip_path, new_ver)
}

fn scan_dir_for_needle(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = std::fs::read(&path)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                hits.push(path);
            }
        }
    }
    hits
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn wait_success(mut self) -> std::process::ExitStatus {
        self.child
            .take()
            .expect("child already reaped")
            .wait()
            .expect("failed waiting for child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

struct PipeSession {
    child: ChildGuard,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
    stdout_log: Vec<String>,
    pending_replies: HashMap<String, Value>,
    line_buf: String,
}

impl PipeSession {
    fn spawn(data_dir: &Path, master_key: &str, extra_args: &[&str]) -> Self {
        let mut cmd = Command::new(bin_path());
        cmd.arg("pipe")
            .args(extra_args)
            .arg("--data-dir")
            .arg(data_dir)
            .env("LOOMI_DL_MASTER_KEY", master_key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("failed spawning loomi-dl pipe");
        let stdin = child.stdin.take().unwrap();
        let stdout_raw = child.stdout.take().unwrap();
        let stderr_raw = child.stderr.take().unwrap();
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_clone = stderr_buf.clone();
        let stderr_thread = std::thread::spawn(move || {
            let mut r = BufReader::new(stderr_raw);
            let mut tmp = String::new();
            while r.read_line(&mut tmp).unwrap_or(0) > 0 {
                stderr_clone.lock().unwrap().push_str(&tmp);
                tmp.clear();
            }
        });
        let mut stdout = BufReader::new(stdout_raw);
        let mut line_buf = String::new();
        let n = stdout.read_line(&mut line_buf).unwrap();
        assert!(n > 0, "pipe exited before emitting ready event");
        let ready: Value = serde_json::from_str(&line_buf).expect("ready must be valid JSON");
        assert_eq!(ready["event"], "ready");
        let stdout_log = vec![line_buf.clone()];
        Self {
            child: ChildGuard::new(child),
            stdin,
            stdout,
            stderr_buf,
            stderr_thread: Some(stderr_thread),
            stdout_log,
            pending_replies: HashMap::new(),
            line_buf,
        }
    }

    fn call(&mut self, id: &str, method: &str, params: Value) -> Value {
        let req = json!({ "id": id, "method": method, "params": params });
        writeln!(self.stdin, "{req}").unwrap();
        self.stdin.flush().unwrap();
        if let Some(v) = self.pending_replies.remove(id) {
            return v;
        }
        loop {
            self.line_buf.clear();
            let n = self.stdout.read_line(&mut self.line_buf).unwrap();
            assert!(n > 0, "pipe closed waiting for reply '{id}'");
            self.stdout_log.push(self.line_buf.clone());
            let v: Value = serde_json::from_str(&self.line_buf).unwrap();
            if let Some(rid) = v.get("id").and_then(Value::as_str) {
                if rid == id {
                    return v;
                }
                self.pending_replies.insert(rid.to_string(), v);
            }
        }
    }

    fn wait_task_until(
        &mut self,
        prefix: &str,
        task_id: &str,
        max_iters: usize,
        delay: Duration,
        pred: impl Fn(&Value) -> bool,
    ) -> Value {
        let mut last = Value::Null;
        for i in 0..max_iters {
            let resp = self.call(
                &format!("{prefix}-{i}"),
                "tasks.get",
                json!({ "taskId": task_id }),
            );
            last = resp["data"].clone();
            if pred(&last) {
                return last;
            }
            std::thread::sleep(delay);
        }
        panic!("task {task_id} did not satisfy predicate in time; last={last}");
    }

    fn kill(mut self) -> (String, String) {
        self.child.kill_and_wait();
        if let Some(t) = self.stderr_thread.take() {
            let _ = t.join();
        }
        (
            self.stdout_log.join(""),
            self.stderr_buf.lock().unwrap().clone(),
        )
    }

    fn shutdown(mut self) -> (String, String) {
        let _ = self.call("sd-final", "shutdown", json!({}));
        let st = self.child.wait_success();
        assert!(st.success(), "pipe shutdown failed: {st:?}");
        if let Some(t) = self.stderr_thread.take() {
            let _ = t.join();
        }
        (
            self.stdout_log.join(""),
            self.stderr_buf.lock().unwrap().clone(),
        )
    }
}

#[test]
fn test_ac7_ac9_cli_non_tty_login_secret_echo_builtin_uninstall_38_and_vault_15() {
    let dir = TempDir::new().unwrap();

    // 1. CLI accounts login non-TTY guard (12) and invalid methods/missing token (13).
    assert_eq!(
        Command::new(bin_path())
            .args([
                "accounts",
                "login",
                "pikpak",
                "--method",
                "oauth",
                "--data-dir"
            ])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
            .stdin(Stdio::null())
            .output()
            .unwrap()
            .status
            .code(),
        Some(12)
    );
    assert_eq!(
        Command::new(bin_path())
            .args([
                "accounts",
                "login",
                "mega",
                "--method",
                "token",
                "--token",
                "x",
                "--data-dir"
            ])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(13)
    );
    assert_eq!(
        Command::new(bin_path())
            .args([
                "accounts",
                "login",
                "baidu",
                "--method",
                "oauth",
                "--data-dir"
            ])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(13)
    );
    assert_eq!(
        Command::new(bin_path())
            .args([
                "accounts",
                "login",
                "baidu",
                "--method",
                "token",
                "--data-dir"
            ])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(13)
    );

    // 2. Token login prints ONLY sanitized AccountView JSON on stdout.
    let login_ok = Command::new(bin_path())
        .args([
            "accounts",
            "login",
            "baidu",
            "--method",
            "token",
            "--label",
            "main",
            "--token",
            "BDUSS=super_secret_token_never_echo",
            "--data-dir",
        ])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
        .output()
        .unwrap();
    assert!(login_ok.status.success());
    let stdout_str = String::from_utf8_lossy(&login_ok.stdout);
    assert!(!stdout_str.contains("super_secret_token_never_echo"));
    let acct: Value = serde_json::from_str(&stdout_str).unwrap();
    assert_eq!(acct["status"], "active");
    assert_eq!(acct["isDefault"], true);

    // 3. Builtin uninstall rejected (38).
    assert_eq!(
        Command::new(bin_path())
            .args(["plugins", "uninstall", "baidu", "--data-dir"])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(38)
    );

    // 4. Non-interactive fetch requiring login exits 21.
    assert_eq!(
        Command::new(bin_path())
            .args(["fetch", "https://pan.quark.cn/s/abc123", "--data-dir"])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-acc-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(21)
    );

    // 5. Vault wrong master key exits 15 without overwriting accounts.vault.
    let vault_before = std::fs::read(dir.path().join("accounts.vault")).unwrap();
    assert!(
        Command::new(bin_path())
            .args(["accounts", "list", "--data-dir"])
            .arg(dir.path())
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        Command::new(bin_path())
            .args(["fetch", "https://pan.quark.cn/s/abc123", "--data-dir"])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "wrong-key-must-fail-15")
            .output()
            .unwrap()
            .status
            .code(),
        Some(15)
    );
    assert_eq!(
        std::fs::read(dir.path().join("accounts.vault")).unwrap(),
        vault_before
    );
}

#[tokio::test]
async fn test_ac7_sandbox_all_error_codes_oom_43_fake_internal_error_and_refresh_token_zero_leak() {
    let work = TempDir::new().unwrap();
    let data_dir = work.path().join("data");
    let server = MockServer::start().await;
    let refresh_secret = "SUPER_SECRET_REFRESH_999";

    Mock::given(method("POST"))
        .and(path("/refresh"))
        .and(body_string_contains(refresh_secret))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({ "access_token": "NEW_ACC_AFTER_REFRESH", "expires_in": 3600 }),
            ),
        )
        .mount(&server)
        .await;
    let refresh_url = format!("{}/refresh", server.uri());

    // 1. Invalid plugin packages rejected with exit 40: private IP, bad sha256, wildcard `*`, Zip Slip.
    let simple_js = "export async function match(){ return null; }";
    let priv_zip = work.path().join("priv.zip");
    write_plugin_zip(
        &priv_zip,
        json!({
            "id": "priv_bad", "name": "Priv Bad", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["192.168.1.1"], "allowedAuthDomains": ["192.168.1.1"],
            "authMethods": ["none"], "credentialBinding": {"mode": "none"},
            "capabilities": [], "sha256": sha256_hex(simple_js.as_bytes())
        }),
        simple_js,
    );
    let bad_hash_zip = work.path().join("badhash.zip");
    write_plugin_zip(
        &bad_hash_zip,
        json!({
            "id": "bad_hash", "name": "Bad Hash", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["example.com"], "allowedAuthDomains": [],
            "authMethods": ["none"], "credentialBinding": {"mode": "none"},
            "capabilities": [], "sha256": "a".repeat(64)
        }),
        simple_js,
    );
    let wildcard_zip = work.path().join("wildcard.zip");
    write_plugin_zip(
        &wildcard_zip,
        json!({
            "id": "wild_bad", "name": "Wild Bad", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["*.example.com"], "allowedAuthDomains": [],
            "authMethods": ["none"], "credentialBinding": {"mode": "none"},
            "capabilities": [], "sha256": sha256_hex(simple_js.as_bytes())
        }),
        simple_js,
    );
    let slip_zip = work.path().join("zipslip.zip");
    {
        let f = std::fs::File::create(&slip_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        zw.start_file("../evil.txt", opts).unwrap();
        zw.write_all(b"evil").unwrap();
        zw.start_file("manifest.json", opts).unwrap();
        zw.write_all(
            json!({
                "id": "slip_bad", "name": "Slip", "version": "1.0.0", "apiVersion": 1,
                "allowedDomains": ["example.com"], "allowedAuthDomains": [],
                "authMethods": ["none"], "credentialBinding": {"mode": "none"},
                "capabilities": [], "sha256": sha256_hex(simple_js.as_bytes())
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        zw.start_file("plugin.js", opts).unwrap();
        zw.write_all(simple_js.as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    for bad_zip in [&priv_zip, &bad_hash_zip, &wildcard_zip, &slip_zip] {
        let out = Command::new(bin_path())
            .args(["plugins", "install"])
            .arg(bad_zip)
            .args(["--data-dir"])
            .arg(&data_dir)
            .env("LOOMI_DL_MASTER_KEY", "e2e-sbx-key")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(40),
            "expected 40 for {}",
            bad_zip.display()
        );
    }

    // 2. Sandbox error plugin calling EVERY hook (no dead branches!): 41, 42 sync, 42 async, 43 OOM,
    //    forged InternalError("out of memory") NOT returning 43, and ${HOST_REFRESH_TOKEN} zero leak.
    let js = format!(
        r#"
const REFRESH_URL = {refresh_url:?};
let expiredOnce = true;
const gradualLeak = [];
export async function match(ctx) {{
  if (ctx.url.includes("deny.test")) return {{ providerId: "sbxtest", shareId: "deny1" }};
  if (ctx.url.includes("timeout.test")) return {{ providerId: "sbxtest", shareId: "to1" }};
  if (ctx.url.includes("async-hang.test")) return {{ providerId: "sbxtest", shareId: "ah1" }};
  if (ctx.url.includes("oom.test")) return {{ providerId: "sbxtest", shareId: "oom1" }};
  if (ctx.url.includes("gradual-oom.test")) return {{ providerId: "sbxtest", shareId: "goom1" }};
  if (ctx.url.includes("internal-error.test")) return {{ providerId: "sbxtest", shareId: "ie1" }};
  if (ctx.url.includes("forged-proto-oom.test")) return {{ providerId: "sbxtest", shareId: "fpo1" }};
  if (ctx.url.includes("ok.test")) return {{ providerId: "sbxtest", shareId: "ok1" }};
  return null;
}}
export async function loginToken(r) {{
  return {{
    credentials: {{ accessToken: r.tokenInput, refreshToken: "{refresh_secret}" }},
    profile: {{ displayName: "sbx" }}
  }};
}}
export async function openShare(r) {{
  if (r.url.includes("deny.test")) {{
    await host.http({{ url: "https://evil-not-allowed.example/x", method: "GET" }});
  }}
  if (r.url.includes("timeout.test")) {{
    while (true) {{}}
  }}
  if (r.url.includes("async-hang.test")) {{
    return new Promise(() => {{}});
  }}
  if (r.url.includes("internal-error.test")) {{
    const e = new Error("out of memory");
    e.name = "InternalError";
    throw e;
  }}
  if (r.url.includes("forged-proto-oom.test")) {{
    const e = Object.create(InternalError.prototype);
    e.message = "out of memory";
    throw e;
  }}
  if (r.url.includes("oom.test")) {{
    const buf = new ArrayBuffer(64 * 1024 * 1024);
    new Uint8Array(buf)[0] = 1;
    return {{ shareId: "oom1", entries: [] }};
  }}
  if (r.url.includes("gradual-oom.test")) {{
    for (let i = 0; i < 1000000; i++) {{
      gradualLeak.push({{ id: "f" + i, name: "file_" + i + ".bin", size: i }});
    }}
    return {{ shareId: "goom1", entries: [] }};
  }}
  if (expiredOnce) {{
    expiredOnce = false;
    return {{ __loomiError: true, code: "AUTH_EXPIRED", message: "token expired" }};
  }}
  return {{
    shareId: "ok1",
    entries: [{{ entryId: "e1", parentId: "", name: "ok.bin", relPath: "ok.bin", isDir: false, sizeBytes: 4 }}]
  }};
}}
export async function refreshAuth() {{
  const resp = await host.http({{
    method: "POST",
    url: REFRESH_URL,
    jsonBody: {{ refresh_token: "${{HOST_REFRESH_TOKEN}}" }},
    authMode: "refresh_token_inject"
  }});
  const data = JSON.parse(resp.bodyText || "{{}}");
  return {{
    credentials: {{ accessToken: data.access_token || "", refreshToken: null }},
    profile: null
  }};
}}
"#
    );
    let zip_path = work.path().join("sbxtest.zip");
    write_plugin_zip(
        &zip_path,
        json!({
            "id": "sbxtest", "name": "SbxTest", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["deny.test", "timeout.test", "async-hang.test", "oom.test", "gradual-oom.test", "internal-error.test", "forged-proto-oom.test", "ok.test", "127.0.0.1"],
            "allowedAuthDomains": ["127.0.0.1"],
            "authMethods": ["token"], "credentialBinding": {"mode": "bearer"},
            "capabilities": [],
            "sha256": sha256_hex(js.as_bytes())
        }),
        &js,
    );

    let mut pipe = PipeSession::spawn(&data_dir, "e2e-sbx-key", &["--allow-loopback-downloads"]);
    assert_eq!(
        pipe.call(
            "inst",
            "plugins.install",
            json!({ "path": zip_path.to_string_lossy() })
        )["ok"],
        true
    );
    let acct_resp = pipe.call(
        "acct",
        "accounts.login_token",
        json!({ "providerId": "sbxtest", "tokenInput": "OLD_ACC_TOK", "label": "main" }),
    );
    let aid = acct_resp["data"]["accountId"].as_str().unwrap().to_string();

    // 41 domain denied
    assert_eq!(
        pipe.call(
            "e41",
            "share.open",
            json!({ "url": "https://deny.test/1", "accountId": aid })
        )["error"]["exitCode"],
        41
    );
    // 42 sync infinite loop timeout
    assert_eq!(
        pipe.call(
            "e42",
            "share.open",
            json!({ "url": "https://timeout.test/1", "accountId": aid })
        )["error"]["exitCode"],
        42
    );
    // 42 async never-resolving promise timeout
    assert_eq!(
        pipe.call(
            "e42a",
            "share.open",
            json!({ "url": "https://async-hang.test/1", "accountId": aid })
        )["error"]["exitCode"],
        42
    );
    // forged InternalError("out of memory") and Object.create(InternalError.prototype)
    // MUST NOT map to 43 and MUST NOT poison worker
    let ie_resp = pipe.call(
        "ie",
        "share.open",
        json!({ "url": "https://internal-error.test/1", "accountId": aid }),
    );
    assert_eq!(ie_resp["ok"], false);
    assert_ne!(
        ie_resp["error"]["exitCode"], 43,
        "forged InternalError must not spoof OOM 43: {ie_resp}"
    );
    let fpo_resp = pipe.call(
        "fpo",
        "share.open",
        json!({ "url": "https://forged-proto-oom.test/1", "accountId": aid }),
    );
    assert_eq!(fpo_resp["ok"], false);
    assert_ne!(
        fpo_resp["error"]["exitCode"], 43,
        "Object.create(InternalError.prototype) must not spoof OOM 43: {fpo_resp}"
    );
    assert_eq!(pipe.call("p-ie", "ping", json!({}))["data"]["pong"], true);

    // Real OOM (`oom.test`) and gradual object-leak OOM (`gradual-oom.test`) MUST return 43
    // AND subsequent call MUST recover!
    let oom_resp = pipe.call(
        "oom",
        "share.open",
        json!({ "url": "https://oom.test/1", "accountId": aid }),
    );
    assert_eq!(oom_resp["ok"], false);
    assert_eq!(
        oom_resp["error"]["exitCode"], 43,
        "expected OOM exitCode 43: {oom_resp}"
    );
    let goom_resp = pipe.call(
        "goom",
        "share.open",
        json!({ "url": "https://gradual-oom.test/1", "accountId": aid }),
    );
    assert_eq!(goom_resp["ok"], false);
    assert_eq!(
        goom_resp["error"]["exitCode"], 43,
        "expected gradual OOM exitCode 43: {goom_resp}"
    );

    // Recovery + AUTH_EXPIRED auto-refresh using ${HOST_REFRESH_TOKEN}
    let ok_resp = pipe.call(
        "ok",
        "share.open",
        json!({ "url": "https://ok.test/1", "accountId": aid }),
    );
    assert_eq!(
        ok_resp["ok"], true,
        "expected recovery + auto-refresh: {ok_resp}"
    );
    assert!(!ok_resp.to_string().contains(refresh_secret));

    let (stdout_all, stderr_all) = pipe.shutdown();
    assert!(
        !stdout_all.contains(refresh_secret),
        "refresh token leaked to stdout"
    );
    assert!(
        !stderr_all.contains(refresh_secret),
        "refresh token leaked to stderr"
    );
    // Confirm mock server actually received the real refresh token from host injection.
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/refresh"
                && String::from_utf8_lossy(&r.body).contains(refresh_secret)),
        "expected refresh endpoint to receive injected refresh token"
    );
    // Exclude plugins/ (Wait: our test plugin's loginToken returned refresh_secret literal so we
    // only assert state.db/WAL/vault/logs contain zero plaintext!).
    for entry in std::fs::read_dir(&data_dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_file() {
            let bytes = std::fs::read(&p).unwrap();
            assert!(
                !bytes
                    .windows(refresh_secret.len())
                    .any(|w| w == refresh_secret.as_bytes()),
                "refresh token leaked on disk in {}",
                p.display()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac7_hot_update_inflight_survives_rollback_builtin_39_and_uninstall_25() {
    let work = TempDir::new().unwrap();
    let data_dir = work.path().join("data");
    let dl_dir = work.path().join("dl");
    std::fs::create_dir_all(&dl_dir).unwrap();

    // Slow streaming server so hot-update definitely happens mid-download.
    let payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i & 0xff) as u8).collect();
    let expected_sha = sha256_hex(&payload);
    let delay_ms = Arc::new(tokio::sync::RwLock::new(60u64));
    let delay_clone = delay_ms.clone();
    let body_arc = Arc::new(payload);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new().route(
        "/slow.bin",
        get(move || {
            let b = body_arc.clone();
            let d = delay_clone.clone();
            async move {
                let d_ms = *d.read().await;
                let total = b.len();
                let stream =
                    futures_util::stream::unfold((b, 0usize, d_ms), |(buf, pos, ms)| async move {
                        if pos >= buf.len() {
                            return None;
                        }
                        if ms > 0 {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                        }
                        let next = (pos + 256 * 1024).min(buf.len());
                        Some((
                            Ok::<_, std::convert::Infallible>(axum::body::Bytes::copy_from_slice(
                                &buf[pos..next],
                            )),
                            (buf, next, ms),
                        ))
                    });
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_LENGTH, total.to_string()),
                        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    ],
                    Body::from_stream(stream),
                )
                    .into_response()
            }
        }),
    );
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let file_url = format!("http://127.0.0.1:{port}/slow.bin");

    let mk_tp = |ver: &str| {
        let js = format!(
            r#"
const URL = {file_url:?};
const VER = {ver:?};
export async function match(ctx) {{
  if (ctx.url.includes("hot.test")) return {{ providerId: "hotplug", shareId: ctx.url.includes("staged") ? "h-stg" : "h1" }};
  return null;
}}
export async function loginToken(r) {{
  return {{ credentials: {{ accessToken: r.tokenInput }}, profile: {{ uid: VER }} }};
}}
export async function openShare(r) {{
  const isStaged = r.url.includes("staged");
  return {{
    shareId: isStaged ? "h-stg" : "h1",
    entries: [{{ entryId: "f1", parentId: "", name: "slow.bin", relPath: "slow.bin", isDir: false, sizeBytes: {} }}]
  }};
}}
export async function planDownload(r) {{
  return {{ needsStaging: r.shareId === "h-stg", cleanupMode: "retained_manual", fileCount: 1, totalBytes: {}, spaceFreeBytes: 99999999 }};
}}
export async function resolveSource() {{
  return {{ status: "ready", url: URL }};
}}
"#,
            2 * 1024 * 1024,
            2 * 1024 * 1024
        );
        let manifest = json!({
            "id": "hotplug", "name": "HotPlug", "version": ver, "apiVersion": 1,
            "allowedDomains": ["hot.test", "127.0.0.1"], "allowedAuthDomains": ["127.0.0.1"],
            "authMethods": ["token"], "credentialBinding": {"mode": "bearer"},
            "capabilities": [], "sha256": sha256_hex(js.as_bytes())
        });
        (manifest, js)
    };
    let (m1, j1) = mk_tp("1.0.0");
    let z1 = work.path().join("hot_v1.zip");
    write_plugin_zip(&z1, m1, &j1);
    let (m2, j2) = mk_tp("2.0.0");
    let z2 = work.path().join("hot_v2.zip");
    write_plugin_zip(&z2, m2, &j2);

    // Override zip for official builtin `baidu` plugin (without modifying repo source!).
    let (baidu_override_zip, baidu_override_ver) =
        build_official_plugin_zip(work.path(), "baidu", &[], "127.0.0.1");

    let mut pipe = PipeSession::spawn(&data_dir, "e2e-hot-key", &["--allow-loopback-downloads"]);
    assert_eq!(
        pipe.call(
            "i1",
            "plugins.install",
            json!({ "path": z1.to_string_lossy() })
        )["data"]["version"],
        "1.0.0"
    );
    let acct1 = pipe.call(
        "a1",
        "accounts.login_token",
        json!({ "providerId": "hotplug", "tokenInput": "tok-hot", "label": "main" }),
    )["data"]["accountId"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Start slow download on v1.0.0, hot-update to v2.0.0 mid-flight, verify completion + v2 active.
    let tid = pipe.call(
        "t1",
        "tasks.create",
        json!({ "url": "https://hot.test/s/1", "saveDir": dl_dir.to_string_lossy(), "accountId": acct1 }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wrun", &tid, 100, Duration::from_millis(25), |tv| {
        tv["status"] == "running" && tv["downloadedBytes"].as_u64().unwrap_or(0) > 0
    });
    assert_eq!(
        pipe.call(
            "i2",
            "plugins.install",
            json!({ "path": z2.to_string_lossy() })
        )["data"]["version"],
        "2.0.0"
    );
    *delay_ms.write().await = 0;
    let done = pipe.wait_task_until("wdn", &tid, 200, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(
        done["status"], "completed",
        "in-flight task broke on hot-update: {done}"
    );
    assert_eq!(
        sha256_hex(&std::fs::read(done["outputs"][0]["absPath"].as_str().unwrap()).unwrap()),
        expected_sha
    );
    let a2 = pipe.call(
        "a2",
        "accounts.login_token",
        json!({ "providerId": "hotplug", "tokenInput": "tok-hot-2", "label": "second" }),
    );
    assert_eq!(a2["data"]["profile"]["uid"], "2.0.0");

    // 2. Builtin override -> rollback to builtin -> second rollback returns 39.
    let b_inst = pipe.call(
        "bi",
        "plugins.install",
        json!({ "path": baidu_override_zip.to_string_lossy() }),
    );
    assert_eq!(b_inst["data"]["version"], baidu_override_ver);
    let b_rb1 = pipe.call("brb1", "plugins.rollback", json!({ "id": "baidu" }));
    assert_eq!(b_rb1["ok"], true);
    assert_eq!(b_rb1["data"]["source"], "builtin");
    let b_rb2 = pipe.call("brb2", "plugins.rollback", json!({ "id": "baidu" }));
    assert_eq!(b_rb2["ok"], false);
    assert_eq!(b_rb2["error"]["exitCode"], 39);

    // 3. Uninstall third-party plugin with an unresolved waiting task & account -> task fails 25, account pluginMissing=true.
    let tid_un = pipe.call(
        "tun",
        "tasks.create",
        json!({ "url": "https://hot.test/staged", "saveDir": dl_dir.to_string_lossy(), "accountId": acct1 }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wun-wait", &tid_un, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "awaiting_staging_confirm"
    });
    let un = pipe.call("un", "plugins.uninstall", json!({ "id": "hotplug" }));
    assert_eq!(un["data"]["uninstalledId"], "hotplug");

    let failed_tv = pipe.wait_task_until("wun-f", &tid_un, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "failed"
    });
    assert_eq!(failed_tv["errorCode"], "UNSUPPORTED_HOST");
    assert_eq!(failed_tv["errorMessage"], "plugin_uninstalled");
    let accts = pipe.call("al", "accounts.list", json!({ "providerId": "hotplug" }));
    let arr = accts["data"].as_array().unwrap();
    assert!(!arr.is_empty());
    assert!(arr.iter().all(|a| a["pluginMissing"] == true));

    pipe.shutdown();
    srv_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac8_five_official_plugins_wiremock_e2e_share_partial_resume_mega_and_errors() {
    let work = TempDir::new().unwrap();
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();

    // --- Baidu mocks: openShare + list_dir pagination + multi-file partial failure & resume + error codes ---
    let f1_bytes = b"BAIDU_FILE_1_OK".to_vec();
    let f2_bytes = b"BAIDU_FILE_2_RETRY_OK".to_vec();
    let f1_hits = Arc::new(AtomicUsize::new(0));
    let f2_hits = Arc::new(AtomicUsize::new(0));
    let f1_hits_c = f1_hits.clone();
    let f2_hits_c = f2_hits.clone();
    let f1_b = f1_bytes.clone();
    let f2_b = f2_bytes.clone();
    let dl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dl_port = dl_listener.local_addr().unwrap().port();
    let dl_app = Router::new()
        .route(
            "/bd/1.bin",
            get(move |req: axum::extract::Request| {
                let is_get = req.method() == axum::http::Method::GET;
                let hits = f1_hits_c.clone();
                let b = f1_b.clone();
                async move {
                    if is_get {
                        hits.fetch_add(1, Ordering::AcqRel);
                    }
                    (
                        StatusCode::OK,
                        [(header::CONTENT_LENGTH, b.len().to_string())],
                        b,
                    )
                }
            }),
        )
        .route(
            "/pk/cover2.jpg",
            get(|| async {
                let b = vec![0x5au8; 567];
                (
                    StatusCode::OK,
                    [(header::CONTENT_LENGTH, b.len().to_string())],
                    b,
                )
                    .into_response()
            }),
        )
        .route(
            "/bd/2.bin",
            get(move |req: axum::extract::Request| {
                let is_get = req.method() == axum::http::Method::GET;
                let hits = f2_hits_c.clone();
                let b = f2_b.clone();
                async move {
                    if !is_get {
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_LENGTH, b.len().to_string())],
                            Vec::new(),
                        )
                            .into_response();
                    }
                    let n = hits.fetch_add(1, Ordering::AcqRel) + 1;
                    if n == 1 {
                        (StatusCode::NOT_FOUND, Vec::new()).into_response()
                    } else {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_LENGTH, b.len().to_string())],
                            b,
                        )
                            .into_response()
                    }
                }
            }),
        );
    let dl_handle = tokio::spawn(async move {
        let _ = axum::serve(dl_listener, dl_app).await;
    });

    Mock::given(method("POST"))
        .and(path("/share/verify"))
        .and(wiremock::matchers::header(
            "referer",
            format!("{uri}/s/1multi").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "randsk": "rk_e2e_ok"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/shorturlinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "uk": 11, "shareid": 22
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "multi"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "uk": 11, "shareid": 22,
            "list": [
                { "fs_id": 101, "server_filename": "b1.bin", "isdir": 0, "size": f1_bytes.len() },
                { "fs_id": 102, "server_filename": "b2.bin", "isdir": 0, "size": f2_bytes.len() }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "multi"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0,
            "list": [{ "fs_id": 103, "server_filename": "b3.bin", "isdir": 0, "size": 5 }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/gettemplatevariable"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "result": { "bdstoken": "bds-e2e" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/create"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "errno": 0 })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/share/transfer"))
        .and(wiremock::matchers::header(
            "referer",
            format!("{uri}/s/1multi").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "task_id": "bd-task-e2e"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/taskquery"))
        .and(query_param("taskid", "bd-task-e2e"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0,
            "status": "success",
            "list": [
                { "from_fs_id": 101, "to_fs_id": 7101 },
                { "from_fs_id": 102, "to_fs_id": 7102 }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/filemetas"))
        .and(query_param("dlink", "1"))
        .and(query_param("fsids", "[7101]"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "info": [{ "dlink": format!("http://127.0.0.1:{dl_port}/bd/1.bin") }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/filemetas"))
        .and(query_param("dlink", "1"))
        .and(query_param("fsids", "[7102]"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errno": 0, "info": [{ "dlink": format!("http://127.0.0.1:{dl_port}/bd/2.bin") }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "err45"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"errno":-7}"#))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "err46"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"errno":-62}"#))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "err47"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"errno":-12}"#))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/share/list"))
        .and(query_param("shorturl", "err44"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>broken</html>"))
        .mount(&server)
        .await;

    // --- Quark mocks ---
    Mock::given(method("POST"))
        .and(path("/1/clouddrive/share/sharepage/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": 200, "code": 0, "data": { "stoken": "qk-tok" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/1/clouddrive/share/sharepage/detail"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": 200, "code": 0,
            "data": { "list": [{ "fid": "qf1", "file_name": "q.bin", "dir": false, "size": 10 }] }
        })))
        .mount(&server)
        .await;

    // --- 123pan mocks ---
    Mock::given(method("GET"))
        .and(path("/b/api/share/get"))
        .and(wiremock::matchers::header("platform", "web"))
        .and(wiremock::matchers::header("app-version", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "code": 0, "data": { "InfoList": [{ "FileId": 77, "FileName": "p123.bin", "Type": 0, "Size": 10, "S3KeyFlag": "s3", "Etag": "et" }] }
        })))
        .mount(&server)
        .await;

    // --- PikPak mocks ---
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .and(body_string_contains("\"client_id\":\"YUMx5nI8ZU8Ap8pm\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "captcha_token": "pk-e2e-cap", "expires_in": 300
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(body_string_contains("\"captcha_token\":\"pk-e2e-cap\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "pk-e2e-acc", "refresh_token": "pk-e2e-ref", "expires_in": 7200, "sub": "pk-e2e-u1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share"))
        .and(wiremock::matchers::header("x-captcha-token", "pk-e2e-cap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{ "id": "pk1", "name": "cover.jpg", "kind": "drive#file", "size": "1234" }],
            "next_page_token": "tok2"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/share/detail"))
        .and(wiremock::matchers::header("x-captcha-token", "pk-e2e-cap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "files": [{
                "id": "pk2",
                "name": "cover2.jpg",
                "kind": "drive#file",
                "size": "567",
                "web_content_link": format!("http://127.0.0.1:{dl_port}/pk/cover2.jpg")
            }]
        })))
        .mount(&server)
        .await;

    // --- Mega mocks: valid AES-128-CTR + CBC-MAC AND tampered ciphertext (36) ---
    let mega_plain: Vec<u8> = (0..4096usize).map(|i| ((i * 7 + 1) & 0xff) as u8).collect();
    let mega_key = [0x22u8; 16];
    let mega_iv = [0x33u8; 8];
    let zero_params = MegaCryptoParams::from_raw(mega_key, mega_iv, [0u8; 8]);
    let mega_mac = MegaDecryptor::new(&zero_params)
        .unwrap()
        .compute_cbc_mac_bytes(&mega_plain);
    let mut node_key_32 = [0u8; 32];
    for i in 0..16 {
        node_key_32[i] = mega_key[i] ^ if i < 8 { mega_iv[i] } else { mega_mac[i - 8] };
    }
    node_key_32[16..24].copy_from_slice(&mega_iv);
    node_key_32[24..32].copy_from_slice(&mega_mac);
    let mega_key_b64 = b64url_nopad(&node_key_32);

    let real_dec =
        MegaDecryptor::new(&MegaCryptoParams::from_raw(mega_key, mega_iv, mega_mac)).unwrap();
    let mut mega_cipher = mega_plain.clone();
    real_dec.decrypt_chunk(0, &mut mega_cipher);
    let mut mega_bad_cipher = mega_cipher.clone();
    mega_bad_cipher[10] ^= 0xff;

    Mock::given(method("GET"))
        .and(path("/mega/good.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", mega_cipher.len().to_string())
                .set_body_bytes(mega_cipher),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mega/bad.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", mega_bad_cipher.len().to_string())
                .set_body_bytes(mega_bad_cipher),
        )
        .mount(&server)
        .await;
    // Zero-IV zero-padded AES-128-CBC encryption of `MEGA{"n":"解密测试.bin"}` under `mega_key = [0x22; 16]`.
    let mega_good_at = "-FH6uLz6wPEx-CB98GAazY2ZimRF2SGU912CBblwRWw";
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("MGOOD1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "s": mega_plain.len(), "at": mega_good_at, "g": format!("{uri}/mega/good.bin") }
        ])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cs"))
        .and(body_string_contains("MBAD01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "s": mega_plain.len(), "name": "mega-bad.bin", "g": format!("{uri}/mega/bad.bin") }
        ])))
        .mount(&server)
        .await;

    // Build override zips from the real repo plugins (repo files stay untouched).
    let (z_baidu, _) = build_official_plugin_zip(
        work.path(),
        "baidu",
        &[
            ("https://pan.baidu.com", &uri),
            ("https://passport.baidu.com", &uri),
        ],
        "127.0.0.1",
    );
    let (z_quark, _) = build_official_plugin_zip(
        work.path(),
        "quark",
        &[
            ("https://pan.quark.cn", &uri),
            ("https://drive-pc.quark.cn", &uri),
            ("https://uop.quark.cn", &uri),
        ],
        "127.0.0.1",
    );
    let (z_123, _) = build_official_plugin_zip(
        work.path(),
        "pan123",
        &[
            ("https://www.123pan.com", &uri),
            ("https://api.123278.com", &uri),
        ],
        "127.0.0.1",
    );
    let (z_mega, _) = build_official_plugin_zip(
        work.path(),
        "mega",
        &[("https://g.api.mega.co.nz", &uri)],
        "127.0.0.1",
    );
    let (z_pikpak, _) = build_official_plugin_zip(
        work.path(),
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri),
            ("https://user.mypikpak.com", &uri),
        ],
        "127.0.0.1",
    );

    let mut pipe = PipeSession::spawn(
        &work.path().join("data"),
        "e2e-ac8-key",
        &["--allow-loopback-downloads"],
    );
    for (i, zp) in [&z_baidu, &z_quark, &z_123, &z_mega, &z_pikpak]
        .iter()
        .enumerate()
    {
        let r = pipe.call(
            &format!("inst-{i}"),
            "plugins.install",
            json!({ "path": zp.to_string_lossy() }),
        );
        assert_eq!(r["ok"], true, "failed installing {}: {r}", zp.display());
    }

    // Accounts for login-required plugins.
    let bd_aid = pipe.call(
        "ab",
        "accounts.login_token",
        json!({ "providerId": "baidu", "tokenInput": "BDUSS=bd_e2e", "label": "b1" }),
    )["data"]["accountId"]
        .as_str()
        .unwrap()
        .to_string();
    let qk_aid = pipe.call(
        "aq",
        "accounts.login_token",
        json!({ "providerId": "quark", "tokenInput": "__pus=qk_e2e", "label": "q1" }),
    )["data"]["accountId"]
        .as_str()
        .unwrap()
        .to_string();
    let p123_aid = pipe.call(
        "a123",
        "accounts.login_token",
        json!({ "providerId": "pan123", "tokenInput": "Bearer tok123", "label": "p1" }),
    )["data"]["accountId"]
        .as_str()
        .unwrap()
        .to_string();
    let pk_login_pw = "e2e_secret_pikpak_pw_99";
    let pk_login_resp = pipe.call(
        "apk",
        "accounts.login_token",
        json!({ "providerId": "pikpak", "tokenInput": format!("tester@example.com:{pk_login_pw}"), "label": "pk1" }),
    );
    assert_eq!(pk_login_resp["ok"], true, "{pk_login_resp}");
    assert_eq!(pk_login_resp["data"]["profile"]["uid"], "pk-e2e-u1");
    assert!(!pk_login_resp.to_string().contains(pk_login_pw));

    // 1. Baidu share.open (with Referer verify + BDCLND + shorturlinfo) -> share.list_dir page 2
    //    -> staged multi-file tasks.create -> confirm staging -> /api/filemetas (zero origin=dlna)
    //    -> partial fail -> resume skips file 1 -> share.close.
    let bd_open = pipe.call(
        "bd-open",
        "share.open",
        json!({ "url": "https://pan.baidu.com/s/1multi", "accessCode": "8888", "accountId": bd_aid }),
    );
    assert_eq!(bd_open["ok"], true, "{bd_open}");
    let bd_sid = bd_open["data"]["sessionId"].as_str().unwrap().to_string();
    let bd_p2 = pipe.call(
        "bd-p2",
        "share.list_dir",
        json!({ "sessionId": bd_sid, "cursor": "2", "limit": 1 }),
    );
    assert_eq!(bd_p2["data"]["entries"][0]["entryId"], "103");
    let bd_task = pipe.call(
        "bd-tc",
        "tasks.create",
        json!({ "shareSessionId": bd_sid, "entryIds": ["101", "102"], "saveDir": dl.to_string_lossy() }),
    );
    let bd_tid = bd_task["data"]["taskId"].as_str().unwrap().to_string();
    pipe.wait_task_until(
        "bd-wait-stg",
        &bd_tid,
        100,
        Duration::from_millis(30),
        |tv| tv["status"] == "awaiting_staging_confirm",
    );
    assert_eq!(
        pipe.call(
            "bd-stg-ok",
            "tasks.confirm_staging",
            json!({ "taskId": bd_tid, "allow": true, "rememberForAccount": false })
        )["ok"],
        true
    );
    let bd_part = pipe.wait_task_until("bd-w1", &bd_tid, 120, Duration::from_millis(40), |tv| {
        tv["status"] == "failed" || tv["status"] == "completed"
    });
    assert_eq!(
        bd_part["status"], "failed",
        "expected partial failure on first pass: {bd_part}"
    );
    assert_eq!(
        bd_part["partialSuccess"], true,
        "expected partialSuccess=true: {bd_part}"
    );
    let f1_before_resume = f1_hits.load(Ordering::Acquire);
    assert!(
        f1_before_resume >= 1,
        "expected file 1 to be fetched during first pass"
    );

    let _ = pipe.call("bd-res", "tasks.resume", json!({ "taskIds": [bd_tid] }));
    let bd_done = pipe.wait_task_until("bd-w2", &bd_tid, 120, Duration::from_millis(40), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(bd_done["status"], "completed", "resume failed: {bd_done}");
    assert_eq!(
        f1_hits.load(Ordering::Acquire),
        f1_before_resume,
        "completed sub-file must NOT be re-downloaded on resume"
    );
    assert!(f2_hits.load(Ordering::Acquire) >= 2);
    assert_eq!(
        pipe.call("bd-cl", "share.close", json!({ "sessionId": bd_sid }))["ok"],
        true
    );

    // 2. Baidu error codes 44, 45, 46, 47.
    for (slug, expected_exit) in [
        ("1err44", 44),
        ("1err45", 45),
        ("1err46", 46),
        ("1err47", 47),
    ] {
        let r = pipe.call(
            slug,
            "share.open",
            json!({ "url": format!("https://pan.baidu.com/s/{slug}"), "accountId": bd_aid }),
        );
        assert_eq!(r["ok"], false, "expected error for {slug}");
        assert_eq!(r["error"]["exitCode"], expected_exit, "slug={slug}: {r}");
    }

    // 3. Quark / 123pan / PikPak share.open + list_dir + share.close.
    let q_open = pipe.call(
        "qk-open",
        "share.open",
        json!({ "url": "https://pan.quark.cn/s/demo", "accountId": qk_aid }),
    );
    assert_eq!(q_open["ok"], true, "{q_open}");
    let q_sid = q_open["data"]["sessionId"].as_str().unwrap().to_string();
    assert_eq!(
        pipe.call("qk-ls", "share.list_dir", json!({ "sessionId": q_sid }))["ok"],
        true
    );
    assert_eq!(
        pipe.call("qk-cl", "share.close", json!({ "sessionId": q_sid }))["ok"],
        true
    );

    let p_open = pipe.call(
        "p123-open",
        "share.open",
        json!({ "url": "https://www.123pan.com/s/demo", "accountId": p123_aid }),
    );
    assert_eq!(p_open["ok"], true, "{p_open}");
    let p_sid = p_open["data"]["sessionId"].as_str().unwrap().to_string();
    assert_eq!(
        pipe.call("p123-ls", "share.list_dir", json!({ "sessionId": p_sid }))["ok"],
        true
    );
    assert_eq!(
        pipe.call("p123-cl", "share.close", json!({ "sessionId": p_sid }))["ok"],
        true
    );

    let pk_open = pipe.call(
        "pk-open",
        "share.open",
        json!({ "url": "https://mypikpak.com/s/Vdemo" }),
    );
    assert_eq!(pk_open["ok"], true, "{pk_open}");
    let pk_sid = pk_open["data"]["sessionId"].as_str().unwrap().to_string();
    let pk_ls = pipe.call(
        "pk-ls",
        "share.list_dir",
        json!({ "sessionId": pk_sid, "cursor": "tok2" }),
    );
    assert_eq!(pk_ls["data"]["entries"][0]["entryId"], "pk2");
    // pk2 received web_content_link via shareMetaPatch.directUrls during share.list_dir and downloads directly.
    let pk2_tid = pipe.call(
        "pk2-tc",
        "tasks.create",
        json!({ "shareSessionId": pk_sid, "entryIds": ["pk2"], "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let pk2_done = pipe.wait_task_until("pk2-w", &pk2_tid, 120, Duration::from_millis(40), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(
        pk2_done["status"], "completed",
        "pk2 direct download failed: {pk2_done}"
    );
    let pk2_out = pk2_done["outputs"][0]["absPath"].as_str().unwrap();
    assert_eq!(std::fs::read(pk2_out).unwrap(), vec![0x5au8; 567]);
    // pk1 has no directUrls even though it is a small jpg -> must require staging confirmation, never anonymous direct.
    let pk1_tid = pipe.call(
        "pk1-tc",
        "tasks.create",
        json!({ "shareSessionId": pk_sid, "entryIds": ["pk1"], "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let pk1_wait = pipe.wait_task_until("pk1-w", &pk1_tid, 100, Duration::from_millis(30), |tv| {
        tv["status"] == "awaiting_staging_confirm"
            || tv["status"] == "failed"
            || tv["status"] == "completed"
    });
    assert_eq!(
        pk1_wait["status"], "awaiting_staging_confirm",
        "pk1 without directUrls must require staging: {pk1_wait}"
    );
    assert_eq!(
        pipe.call(
            "pk1-cancel",
            "tasks.cancel",
            json!({ "taskIds": [pk1_tid] })
        )["ok"],
        true
    );
    assert_eq!(
        pipe.call("pk-cl", "share.close", json!({ "sessionId": pk_sid }))["ok"],
        true
    );

    // 4. Mega valid decrypt (including UTF-8 Chinese filename from `at`), bad MAC (36),
    //    missing #KEY (46), and password-protected #P! link (46).
    let mg_nokey = pipe.call(
        "mg-nk",
        "share.open",
        json!({ "url": "https://mega.nz/file/MGOOD1" }),
    );
    assert_eq!(mg_nokey["error"]["exitCode"], 46);
    let mg_prot = pipe.call(
        "mg-prot",
        "share.open",
        json!({ "url": "https://mega.nz/#P!secretpayload" }),
    );
    assert_eq!(mg_prot["error"]["exitCode"], 46);

    let mg_open = pipe.call(
        "mg-ok",
        "share.open",
        json!({ "url": format!("https://mega.io/file/MGOOD1#{mega_key_b64}") }),
    );
    assert_eq!(mg_open["ok"], true, "{mg_open}");
    assert_eq!(mg_open["data"]["entries"][0]["name"], "解密测试.bin");
    let mg_sid = mg_open["data"]["sessionId"].as_str().unwrap().to_string();
    let mg_tid = pipe.call(
        "mg-tc",
        "tasks.create",
        json!({ "shareSessionId": mg_sid, "entryIds": ["MGOOD1"], "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let mg_done = pipe.wait_task_until("mg-w", &mg_tid, 120, Duration::from_millis(40), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(
        mg_done["status"], "completed",
        "mega decrypt failed: {mg_done}"
    );
    let mg_out_path = mg_done["outputs"][0]["absPath"].as_str().unwrap();
    assert!(
        mg_out_path.ends_with("解密测试.bin"),
        "expected decrypted Chinese filename in output path: {mg_out_path}"
    );
    assert_eq!(std::fs::read(mg_out_path).unwrap(), mega_plain);
    assert_eq!(
        pipe.call("mg-cl", "share.close", json!({ "sessionId": mg_sid }))["ok"],
        true
    );

    let mg_bad_open = pipe.call(
        "mg-bad",
        "share.open",
        json!({ "url": format!("https://mega.nz/file/MBAD01#{mega_key_b64}") }),
    );
    let mg_bad_sid = mg_bad_open["data"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let mg_bad_tid = pipe.call(
        "mg-bt",
        "tasks.create",
        json!({ "shareSessionId": mg_bad_sid, "entryIds": ["MBAD01"], "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let mg_bad_done =
        pipe.wait_task_until("mg-bw", &mg_bad_tid, 120, Duration::from_millis(40), |tv| {
            tv["status"] == "failed" || tv["status"] == "completed"
        });
    assert_eq!(mg_bad_done["status"], "failed", "{mg_bad_done}");
    assert_eq!(
        mg_bad_done["errorCode"], "INTEGRITY_CHECK_FAILED",
        "{mg_bad_done}"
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
    let (stdout_all, stderr_all) = pipe.shutdown();
    assert!(!stdout_all.contains(pk_login_pw));
    assert!(!stderr_all.contains(pk_login_pw));
    dl_handle.abort();
}

#[tokio::test]
async fn test_ac9_multi_account_governance_and_zero_plaintext_disk_scan() {
    let work = TempDir::new().unwrap();
    let data_dir = work.path().join("data");
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .insert_header("content-length", "8")
                .set_body_bytes(b"ACC_OK!!".to_vec()),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cleanup"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&server)
        .await;
    let file_url = format!("{}/file.bin", server.uri());
    let cleanup_url = format!("{}/cleanup", server.uri());

    // Distinct secrets for zero-plaintext recursive disk + stdout/stderr scan.
    let secret_a = "BDUSS=SECRET_PLAINTEXT_ACCT_A_9081";
    let secret_b = "ACCESS_SECRET_PLAINTEXT_ACCT_B_7162";

    let js = format!(
        r#"
const FILE_URL = {file_url:?};
const CLEANUP_URL = {cleanup_url:?};
export async function match(ctx) {{
  if (ctx.url.includes("acctdisk.test")) return {{ providerId: "acctdisk", shareId: "s1" }};
  return null;
}}
export async function loginToken(r) {{
  return {{
    credentials: {{ accessToken: r.tokenInput }},
    profile: {{ uid: "u1", isVip: false, spaceFreeBytes: 5000 }}
  }};
}}
export async function refreshAuth() {{
  return {{ __loomiError: true, code: "AUTH_EXPIRED", message: "manual relogin required" }};
}}
export async function checkAccount() {{
  return {{
    valid: true,
    profile: {{ uid: "u1", isVip: true, vipSummary: "VIP", spaceTotalBytes: 99999, spaceFreeBytes: 88888 }}
  }};
}}
export async function openShare(r) {{
  if (r.url.includes("needlogin")) return {{ __loomiError: true, code: "AUTH_EXPIRED", message: "expired" }};
  return {{
    shareId: "s1",
    entries: [{{ entryId: "f1", parentId: "", name: "a.bin", relPath: "a.bin", isDir: false, sizeBytes: 8 }}]
  }};
}}
export async function planDownload() {{
  return {{ needsStaging: true, cleanupMode: "auto_delete", fileCount: 1, totalBytes: 8, spaceFreeBytes: 5000 }};
}}
export async function executeStaging(r) {{
  return {{ stagingRef: "stg-ref-" + r.stagingBatchKey, cloudDirName: "loomi-" + r.stagingBatchKey }};
}}
export async function queryStaging() {{ return {{ exists: false }}; }}
export async function cleanupStaging(r) {{
  await host.http({{ method: "POST", url: CLEANUP_URL, jsonBody: {{ ref: r.stagingRef }}, authMode: "none" }});
  return {{ status: "cleaned", deleted: true }};
}}
export async function resolveSource() {{
  return {{ status: "ready", url: FILE_URL }};
}}
"#
    );
    let zip_path = work.path().join("acctdisk.zip");
    write_plugin_zip(
        &zip_path,
        json!({
            "id": "acctdisk", "name": "AcctDisk", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["acctdisk.test", "127.0.0.1"], "allowedAuthDomains": ["127.0.0.1"],
            "authMethods": ["token"], "credentialBinding": {"mode": "bearer"},
            "capabilities": ["staging"], "sha256": sha256_hex(js.as_bytes())
        }),
        &js,
    );

    let mut pipe = PipeSession::spawn(&data_dir, "e2e-ac9-key", &["--allow-loopback-downloads"]);
    assert_eq!(
        pipe.call(
            "inst",
            "plugins.install",
            json!({ "path": zip_path.to_string_lossy() })
        )["ok"],
        true
    );

    let a1 = pipe.call(
        "a1",
        "accounts.login_token",
        json!({ "providerId": "acctdisk", "tokenInput": secret_a, "label": "primary" }),
    )["data"]["accountId"]
        .as_str()
        .unwrap()
        .to_string();
    // 1. Duplicate label returns 50.
    let dup = pipe.call(
        "dup",
        "accounts.login_token",
        json!({ "providerId": "acctdisk", "tokenInput": "other", "label": "primary" }),
    );
    assert_eq!(dup["error"]["exitCode"], 50);

    let a2 = pipe.call(
        "a2",
        "accounts.login_token",
        json!({ "providerId": "acctdisk", "tokenInput": secret_b, "label": "backup" }),
    )["data"]["accountId"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. accounts.check refreshes VIP & free space.
    let chk = pipe.call("chk", "accounts.check", json!({ "accountId": a1 }));
    assert_eq!(chk["data"]["profile"]["isVip"], true);
    assert_eq!(chk["data"]["profile"]["spaceFreeBytes"], 88888);

    // 3. Create staged task on default account A1, confirm, wait until complete or active.
    let t_stg = pipe.call(
        "ts",
        "tasks.create",
        json!({ "url": "https://acctdisk.test/s/1", "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wts", &t_stg, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "awaiting_staging_confirm"
    });
    // Changing default to A2 does NOT mutate existing task's accountId.
    assert_eq!(
        pipe.call("sd", "accounts.set_default", json!({ "accountId": a2 }))["ok"],
        true
    );
    assert_eq!(
        pipe.call("gt", "tasks.get", json!({ "taskId": t_stg }))["data"]["accountId"],
        a1
    );

    // Switch task account back to A2 via switch_account (works cleanly), then confirm staging.
    assert_eq!(
        pipe.call(
            "sw",
            "tasks.switch_account",
            json!({ "taskId": t_stg, "accountId": a2 })
        )["data"]["accountId"],
        a2
    );
    // Switch back to A1 as default so removing default A1 tests auto-promotion of A2 + cleanup settlement.
    let _ = pipe.call("sd1", "accounts.set_default", json!({ "accountId": a1 }));
    let _ = pipe.call(
        "sw1",
        "tasks.switch_account",
        json!({ "taskId": t_stg, "accountId": a1 }),
    );
    pipe.wait_task_until("wts2", &t_stg, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "awaiting_staging_confirm"
    });

    // Confirm staging on t_stg; while download is still active (slow stream), wait until staging_active
    // is recorded, then trigger accounts.remove on default A1 so remove ITSELF settles staging.
    assert_eq!(
        pipe.call(
            "sc",
            "tasks.confirm_staging",
            json!({ "taskId": t_stg, "allow": true, "rememberForAccount": false })
        )["ok"],
        true
    );
    let mut active_notice = false;
    for n in 0..80 {
        let items = pipe.call(
            &format!("sln-{n}"),
            "staging.list",
            json!({ "status": "staging_active" }),
        )["data"]["items"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if !items.is_empty() {
            active_notice = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        active_notice,
        "expected staging_active notice before removing account A1"
    );
    let cleanups_before_remove = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/cleanup")
        .count();

    // Trigger AUTH_EXPIRED (52) -> awaiting_login -> in-place re-login wakes task.
    let t_login = pipe.call(
        "tl",
        "tasks.create",
        json!({ "url": "https://acctdisk.test/needlogin", "saveDir": dl.to_string_lossy(), "accountId": a1 }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wtl", &t_login, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "awaiting_login"
    });
    let relog = pipe.call(
        "rl",
        "accounts.login_token",
        json!({ "providerId": "acctdisk", "accountId": a1, "tokenInput": format!("{secret_a}_RELOGIN_OK") }),
    );
    assert_eq!(relog["ok"], true);
    // Re-login in place wakes the awaiting_login task (leaves awaiting_login).
    pipe.wait_task_until("wrl", &t_login, 80, Duration::from_millis(25), |tv| {
        tv["status"] != "awaiting_login"
    });

    // Removing default account A1 settles active staging AND promotes backup A2 to default.
    let rm = pipe.call("rm", "accounts.remove", json!({ "accountId": a1 }));
    assert_eq!(rm["ok"], true);
    assert!(
        !rm["data"]["settledStagingNoticeIds"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected accounts.remove to settle active staging: {rm}"
    );
    let cleanups_after_remove = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/cleanup")
        .count();
    assert!(
        cleanups_after_remove > cleanups_before_remove,
        "expected /cleanup call triggered by accounts.remove"
    );
    let remaining = pipe.call("al", "accounts.list", json!({ "providerId": "acctdisk" }));
    let arr = remaining["data"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["accountId"], a2);
    assert_eq!(arr[0]["isDefault"], true);

    let (stdout_all, stderr_all) = pipe.shutdown();
    for secret in [secret_a, secret_b] {
        assert!(
            !stdout_all.contains(secret),
            "plaintext secret leaked to stdout"
        );
        assert!(
            !stderr_all.contains(secret),
            "plaintext secret leaked to stderr"
        );
        let hits = scan_dir_for_needle(&data_dir, secret.as_bytes());
        assert!(hits.is_empty(), "plaintext secret found on disk: {hits:?}");
    }
}

#[tokio::test]
async fn test_ac10_staging_governance_space_54_invalid_13_timeout_reconcile_and_fetch_22() {
    let work = TempDir::new().unwrap();
    let data_dir = work.path().join("data");
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "8")
                .set_body_bytes(b"RECON_OK".to_vec()),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/exec-stage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&server)
        .await;
    let file_url = format!("{}/ok.bin", server.uri());
    let exec_url = format!("{}/exec-stage", server.uri());

    let js = format!(
        r#"
const FILE_URL = {file_url:?};
const EXEC_URL = {exec_url:?};
let timeoutOnce = true;
export async function match(ctx) {{
  if (ctx.url.includes("stg.test")) return {{ providerId: "stgdisk", shareId: "s1" }};
  return null;
}}
export async function loginToken(r) {{
  return {{ credentials: {{ accessToken: r.tokenInput }}, profile: {{ uid: "u1" }} }};
}}
export async function openShare(r) {{
  const isBig = r.url.includes("big");
  return {{
    shareId: isBig ? "big" : "s1",
    entries: [{{ entryId: "e1", parentId: "", name: isBig ? "big.bin" : "ok.bin", relPath: isBig ? "big.bin" : "ok.bin", isDir: false, sizeBytes: isBig ? 999999 : 8 }}]
  }};
}}
export async function planDownload(r) {{
  const isBig = r.shareId === "big";
  return {{
    needsStaging: true,
    cleanupMode: "retained_manual",
    fileCount: 1,
    totalBytes: isBig ? 999999 : 8,
    spaceFreeBytes: isBig ? 100 : 100000
  }};
}}
export async function executeStaging(r) {{
  await host.http({{ method: "POST", url: EXEC_URL, jsonBody: {{ batchKey: r.stagingBatchKey }}, authMode: "none" }});
  if (r.shareId === "s1" && timeoutOnce) {{
    timeoutOnce = false;
    return {{ __loomiError: true, code: "NETWORK_ERROR_OR_TIMEOUT", message: "simulated staging timeout" }};
  }}
  return {{ stagingRef: "ref-" + r.stagingBatchKey, cloudDirName: "loomi-" + r.stagingBatchKey }};
}}
export async function queryStaging(r) {{
  return {{ exists: true, stagingRef: "rec-" + r.stagingBatchKey, cloudDirName: "loomi-" + r.stagingBatchKey }};
}}
export async function cleanupStaging() {{ return {{ status: "retained_manual", deleted: false }}; }}
export async function resolveSource() {{ return {{ status: "ready", url: FILE_URL }}; }}
"#
    );
    let zip_path = work.path().join("stgdisk.zip");
    write_plugin_zip(
        &zip_path,
        json!({
            "id": "stgdisk", "name": "StgDisk", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["stg.test", "127.0.0.1"], "allowedAuthDomains": ["127.0.0.1"],
            "authMethods": ["token"], "credentialBinding": {"mode": "bearer"},
            "capabilities": ["staging"], "sha256": sha256_hex(js.as_bytes())
        }),
        &js,
    );

    let mut pipe = PipeSession::spawn(&data_dir, "e2e-ac10-key", &["--allow-loopback-downloads"]);
    assert_eq!(
        pipe.call(
            "inst",
            "plugins.install",
            json!({ "path": zip_path.to_string_lossy() })
        )["ok"],
        true
    );
    let _ = pipe.call(
        "a1",
        "accounts.login_token",
        json!({ "providerId": "stgdisk", "tokenInput": "tok", "label": "main" }),
    );

    // 1. Space insufficient returns CLOUD_SPACE_INSUFFICIENT(54) with ZERO executeStaging writes.
    let t_big = pipe.call(
        "tb",
        "tasks.create",
        json!({ "url": "https://stg.test/big", "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let big_tv = pipe.wait_task_until("wtb", &t_big, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "failed" || tv["status"] == "awaiting_staging_confirm"
    });
    assert_eq!(big_tv["errorCode"], "CLOUD_SPACE_INSUFFICIENT");
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/exec-stage")
            .count(),
        0
    );

    // 2. allow=false && rememberForAccount=true returns INVALID_ARGUMENT(13).
    let t_rec = pipe.call(
        "tr",
        "tasks.create",
        json!({ "url": "https://stg.test/reconcile", "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wtr", &t_rec, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "awaiting_staging_confirm"
    });
    let bad_confirm = pipe.call(
        "bc",
        "tasks.confirm_staging",
        json!({ "taskId": t_rec, "allow": false, "rememberForAccount": true }),
    );
    assert_eq!(bad_confirm["error"]["exitCode"], 13);

    // 3. executeStaging timeout -> resume invokes queryStaging and does NOT call executeStaging again.
    let ok_confirm = pipe.call(
        "oc",
        "tasks.confirm_staging",
        json!({ "taskId": t_rec, "allow": true, "rememberForAccount": false }),
    );
    assert_eq!(ok_confirm["ok"], true);
    let timed_out = pipe.wait_task_until("wto", &t_rec, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "failed"
    });
    assert_eq!(timed_out["errorCode"], "NETWORK_ERROR_OR_TIMEOUT");
    assert_eq!(timed_out["stagingReconcileRequired"], true);
    let exec_count_after_timeout = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/exec-stage")
        .count();
    assert_eq!(exec_count_after_timeout, 1);

    let _ = pipe.call("res", "tasks.resume", json!({ "taskIds": [t_rec] }));
    let done = pipe.wait_task_until("wdn", &t_rec, 120, Duration::from_millis(40), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(
        done["status"], "completed",
        "reconcile resume failed: {done}"
    );
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/exec-stage")
            .count(),
        1,
        "reconcile must NOT re-execute executeStaging when queryStaging finds existing batch dir"
    );

    // 4. Remember auto-allow for account skips awaiting_staging_confirm on the next task.
    let t_rem1 = pipe.call(
        "trem1",
        "tasks.create",
        json!({ "url": "https://stg.test/rem1", "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wtrem1", &t_rem1, 80, Duration::from_millis(30), |tv| {
        tv["status"] == "awaiting_staging_confirm"
    });
    assert_eq!(
        pipe.call(
            "crem1",
            "tasks.confirm_staging",
            json!({ "taskId": t_rem1, "allow": true, "rememberForAccount": true })
        )["ok"],
        true
    );
    let d_rem1 = pipe.wait_task_until("wdrem1", &t_rem1, 120, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(d_rem1["status"], "completed");

    let t_rem2 = pipe.call(
        "trem2",
        "tasks.create",
        json!({ "url": "https://stg.test/rem2", "saveDir": dl.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let d_rem2 = pipe.wait_task_until("wdrem2", &t_rem2, 120, Duration::from_millis(30), |tv| {
        tv["status"] == "completed"
            || tv["status"] == "failed"
            || tv["status"] == "awaiting_staging_confirm"
    });
    assert_eq!(
        d_rem2["status"], "completed",
        "second task must skip staging confirmation when autoAllowStaging is remembered: {d_rem2}"
    );

    pipe.shutdown();

    // 5. Non-interactive fetch requiring staging exits 22 on an account without rememberForAccount.
    let dir_22 = work.path().join("data-22");
    let mut p22 = PipeSession::spawn(&dir_22, "e2e-ac10-key", &["--allow-loopback-downloads"]);
    assert_eq!(
        p22.call(
            "i22",
            "plugins.install",
            json!({ "path": zip_path.to_string_lossy() })
        )["ok"],
        true
    );
    let _ = p22.call(
        "a22",
        "accounts.login_token",
        json!({ "providerId": "stgdisk", "tokenInput": "tok", "label": "main" }),
    );
    p22.shutdown();
    assert_eq!(
        Command::new(bin_path())
            .args([
                "fetch",
                "https://stg.test/cli",
                "--allow-loopback-downloads",
                "--data-dir"
            ])
            .arg(&dir_22)
            .args(["--save-dir"])
            .arg(&dl)
            .env("LOOMI_DL_MASTER_KEY", "e2e-ac10-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(22)
    );
}

#[tokio::test]
async fn test_ac11_captcha_refresh_cancel_restart_expiry_55_fetch_23_and_zero_residue_scan() {
    let work = TempDir::new().unwrap();
    let data_dir = work.path().join("data");
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    // Serve captcha images and code verification via MockServer so sensitive literals NEVER appear in plugin.js.
    let img1 = "IMG1_UNIQUE_BASE64_PAYLOAD";
    let img2 = "IMG2_UNIQUE_BASE64_PAYLOAD";
    let secret_ok = "CAPCODE_SECRET_7749";
    let secret_bad = "CAPCODE_WRONG_3381";

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cap-init"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "captchaId": "c1", "imageBase64": img1 })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cap-refresh"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "captchaId": "c2", "imageBase64": img2 })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cap-verify"))
        .and(query_param("code", secret_ok))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cap-verify"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "ok": false, "captchaId": "c3", "imageBase64": img1 })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cap-file.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "7")
                .set_body_bytes(b"CAP_OK!".to_vec()),
        )
        .mount(&server)
        .await;
    let base = server.uri();

    let js = format!(
        r#"
const BASE = {base:?};
export async function match(ctx) {{
  if (ctx.url.includes("capdisk.test")) return {{ providerId: "capdisk", shareId: "c1" }};
  return null;
}}
export async function loginToken(r) {{
  return {{ credentials: {{ accessToken: r.tokenInput }}, profile: {{ uid: "u1" }} }};
}}
export async function openShare() {{
  return {{
    shareId: "c1",
    entries: [{{ entryId: "cf1", parentId: "", name: "cap.bin", relPath: "cap.bin", isDir: false, sizeBytes: 7 }}]
  }};
}}
export async function planDownload() {{
  return {{ needsStaging: false, cleanupMode: "retained_manual", fileCount: 1, totalBytes: 7 }};
}}
export async function resolveSource(r) {{
  if (!r.captchaCode) {{
    const d = JSON.parse((await host.http({{ method: "GET", url: BASE + "/cap-init", authMode: "none" }})).bodyText);
    return {{ status: "captcha_required", captchaId: d.captchaId, imageBase64: d.imageBase64 }};
  }}
  const v = JSON.parse((await host.http({{ method: "GET", url: BASE + "/cap-verify?code=" + encodeURIComponent(r.captchaCode), authMode: "none" }})).bodyText);
  if (!v.ok) {{
    return {{ status: "captcha_required", captchaId: v.captchaId, imageBase64: v.imageBase64 }};
  }}
  return {{ status: "ready", url: BASE + "/cap-file.bin" }};
}}
export async function refreshCaptcha() {{
  const d = JSON.parse((await host.http({{ method: "GET", url: BASE + "/cap-refresh", authMode: "none" }})).bodyText);
  return {{ captchaId: d.captchaId, imageBase64: d.imageBase64 }};
}}
"#
    );
    let zip_path = work.path().join("capdisk.zip");
    write_plugin_zip(
        &zip_path,
        json!({
            "id": "capdisk", "name": "CapDisk", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["capdisk.test", "127.0.0.1"], "allowedAuthDomains": ["127.0.0.1"],
            "authMethods": ["token"], "credentialBinding": {"mode": "bearer"},
            "capabilities": ["captcha"], "sha256": sha256_hex(js.as_bytes())
        }),
        &js,
    );

    let wait_captcha = |pipe: &mut PipeSession, task_id: &str| -> String {
        for n in 0..80 {
            let items = pipe.call(&format!("cl-{task_id}-{n}"), "captcha.list", json!({}))["data"]
                ["items"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if let Some(it) = items.iter().find(|i| i["taskId"] == task_id) {
                return it["challengeId"].as_str().unwrap().to_string();
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        panic!("captcha challenge never appeared for {task_id}");
    };

    let (stdout1, stderr1, tid_exp, cid_exp);
    {
        let mut pipe =
            PipeSession::spawn(&data_dir, "e2e-ac11-key", &["--allow-loopback-downloads"]);
        assert_eq!(
            pipe.call(
                "inst",
                "plugins.install",
                json!({ "path": zip_path.to_string_lossy() })
            )["ok"],
            true
        );
        let _ = pipe.call(
            "a1",
            "accounts.login_token",
            json!({ "providerId": "capdisk", "tokenInput": "tok", "label": "main" }),
        );

        // 1. Refresh -> wrong code (retry) -> right code (accepted + completed).
        let t1 = pipe.call(
            "t1",
            "tasks.create",
            json!({ "url": "https://capdisk.test/1", "saveDir": dl.to_string_lossy() }),
        )["data"]["taskId"]
            .as_str()
            .unwrap()
            .to_string();
        let cid1 = wait_captcha(&mut pipe, &t1);
        let ref_d =
            pipe.call("ref", "captcha.refresh", json!({ "challengeId": cid1 }))["data"].clone();
        assert_eq!(ref_d["imageBase64"], img2);
        let cid_ref = ref_d["challengeId"].as_str().unwrap().to_string();
        let bad = pipe.call(
            "bad",
            "captcha.submit",
            json!({ "challengeId": cid_ref, "code": secret_bad }),
        );
        assert_eq!(bad["data"]["status"], "retry");
        let cid2 = bad["data"]["challenge"]["challengeId"]
            .as_str()
            .unwrap()
            .to_string();
        let ok = pipe.call(
            "ok",
            "captcha.submit",
            json!({ "challengeId": cid2, "code": secret_ok }),
        );
        assert_eq!(ok["data"]["status"], "accepted");
        let d1 = pipe.wait_task_until("wd1", &t1, 100, Duration::from_millis(40), |tv| {
            tv["status"] == "completed" || tv["status"] == "failed"
        });
        assert_eq!(d1["status"], "completed");

        // 2. Cancel -> paused.
        let t2 = pipe.call(
            "t2",
            "tasks.create",
            json!({ "url": "https://capdisk.test/2", "saveDir": dl.to_string_lossy() }),
        )["data"]["taskId"]
            .as_str()
            .unwrap()
            .to_string();
        let cid_c = wait_captcha(&mut pipe, &t2);
        assert_eq!(
            pipe.call("can", "captcha.cancel", json!({ "challengeId": cid_c }))["data"]["status"],
            "paused"
        );

        // 3. Leave t3 in awaiting_captcha across restart to verify CAPTCHA_EXPIRED(55).
        tid_exp = pipe.call(
            "t3",
            "tasks.create",
            json!({ "url": "https://capdisk.test/3", "saveDir": dl.to_string_lossy() }),
        )["data"]["taskId"]
            .as_str()
            .unwrap()
            .to_string();
        cid_exp = wait_captcha(&mut pipe, &tid_exp);
        let (s1, e1) = pipe.kill();
        stdout1 = s1;
        stderr1 = e1;
    }

    let mut pipe2 = PipeSession::spawn(&data_dir, "e2e-ac11-key", &["--allow-loopback-downloads"]);
    let exp_tv = pipe2.call("exp", "tasks.get", json!({ "taskId": tid_exp }))["data"].clone();
    assert_eq!(exp_tv["status"], "failed");
    assert_eq!(exp_tv["errorCode"], "CAPTCHA_EXPIRED");
    assert_eq!(exp_tv["retryable"], true);
    let old_sub = pipe2.call(
        "old-sub",
        "captcha.submit",
        json!({ "challengeId": cid_exp, "code": secret_ok }),
    );
    assert_eq!(old_sub["ok"], false);
    assert_eq!(
        pipe2.call("res3", "tasks.resume", json!({ "taskIds": [tid_exp] }))["ok"],
        true
    );
    let (stdout2, stderr2) = pipe2.shutdown();

    // 4. Non-interactive fetch exits 23.
    let f23 = Command::new(bin_path())
        .args([
            "fetch",
            "https://capdisk.test/cli",
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(&data_dir)
        .args(["--save-dir"])
        .arg(&dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-ac11-key")
        .output()
        .unwrap();
    assert_eq!(f23.status.code(), Some(23));

    // 5. Recursive scan confirms ZERO disk or stderr residue of captcha images/codes.
    // Note: stdout1 contains the intentional live JSON responses to captcha.refresh; stderr and disk MUST have zero!
    let _ = stdout1;
    let _ = stdout2;
    for needle in [img1, img2, secret_ok, secret_bad] {
        assert!(
            !stderr1.contains(needle),
            "captcha residue leaked to stderr1: {needle}"
        );
        assert!(
            !stderr2.contains(needle),
            "captcha residue leaked to stderr2: {needle}"
        );
        let hits = scan_dir_for_needle(&data_dir, needle.as_bytes());
        assert!(
            hits.is_empty(),
            "captcha residue '{needle}' found on disk: {hits:?}"
        );
    }
}

fn start_local_plugin(dir: &TempDir, provider: &str, replacements: &[(&str, &str)]) -> PipeSession {
    let mut pipe = PipeSession::spawn(
        &dir.path().join("data"),
        "test-key",
        &["--allow-loopback-downloads"],
    );
    let (zip, _) = build_official_plugin_zip(dir.path(), provider, replacements, "127.0.0.1");
    let installed = pipe.call("install", "plugins.install", json!({"path":zip}));
    assert_eq!(installed["ok"], true, "{installed}");
    pipe
}

fn resume_with_code(pipe: &mut PipeSession, id: &str, code: &str) {
    let resumed = pipe.call(
        "resume",
        "tasks.resume",
        json!({"taskIds":[id],"newAccessCode":code}),
    );
    assert_eq!(resumed["data"]["succeeded"], json!([id]), "{resumed}");
}

async fn start_local_gofile(dir: &TempDir, server: &MockServer) -> PipeSession {
    let uri = server.uri();
    let pipe = start_local_plugin(
        dir,
        "gofile",
        &[
            ("https://api.gofile.io", &uri),
            ("https://gofile.io", &uri),
            (
                "    url,",
                &format!("    url: url.replace('https://store.gofile.io','{uri}'),"),
            ),
        ],
    );
    Mock::given(path("/accounts"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"status":"ok","data":{"token":"guest"}})),
        )
        .mount(server)
        .await;
    Mock::given(path("/js/wt.obf.js"))
        .respond_with(ResponseTemplate::new(200).set_body_string("var salt='local';"))
        .mount(server)
        .await;
    pipe
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round6_gofile_new_code_only_requires_unfinished_files() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let mut pipe = start_local_gofile(&dir, &server).await;
    let first_downloads = Arc::new(AtomicUsize::new(0));
    let count = first_downloads.clone();
    Mock::given(path("/download/first"))
        .respond_with(move |req: &wiremock::Request| {
            if !req.headers.contains_key("range") {
                count.fetch_add(1, Ordering::SeqCst);
            }
            ResponseTemplate::new(200).set_body_string("A")
        })
        .mount(&server)
        .await;
    let count = first_downloads.clone();
    Mock::given(path("/contents/root"))
        .and(query_param("password", sha256_hex(b"old")))
        .respond_with(move |_: &wiremock::Request| {
            let value = if count.load(Ordering::SeqCst) == 0 {
                json!({"status":"ok","data":{"children":{
                    "a":{"id":"a","name":"first.bin","link":"https://store.gofile.io/download/first"},
                    "b":{"id":"b","name":"old.bin"}
                }}})
            } else {
                json!({"status":"error-passwordWrong"})
            };
            ResponseTemplate::new(200).set_body_json(value)
        })
        .mount(&server)
        .await;
    for code in ["missing", "new"] {
        let mut children = json!({"other":{"id":"other","name":"other.bin"}});
        if code == "new" {
            children["b"] = json!({
                "id":"b","name":"updated.bin","size":2,
                "link":"https://store.gofile.io/download/last"
            });
        }
        Mock::given(path("/contents/root"))
            .and(query_param("password", sha256_hex(code.as_bytes())))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"status":"ok","data":{"children":children}})),
            )
            .mount(&server)
            .await;
    }
    Mock::given(path("/download/last"))
        .respond_with(ResponseTemplate::new(200).set_body_string("BB"))
        .mount(&server)
        .await;
    let created = pipe.call(
        "create",
        "tasks.create",
        json!({"url":"https://gofile.io/d/root","accessCode":"old","saveDir":dir.path()}),
    );
    let id = created["data"]["taskId"].as_str().unwrap();
    let wait = |pipe: &mut PipeSession| {
        pipe.wait_task_until("wait", id, 200, Duration::from_millis(20), |task| {
            matches!(task["status"].as_str(), Some("completed" | "failed"))
        })
    };
    let first = wait(&mut pipe);
    assert_eq!(first["outputs"][0]["entryId"], "a", "{first}");
    assert_eq!(first["files"][1]["errorCode"], "BAD_ACCESS_CODE", "{first}");
    resume_with_code(&mut pipe, id, "missing");
    assert_eq!(wait(&mut pipe)["errorCode"], "RESOURCE_NOT_FOUND");
    resume_with_code(&mut pipe, id, "new");
    let done = wait(&mut pipe);
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["files"].as_array().unwrap().len(), 2);
    assert_eq!(done["files"][0], first["files"][0]);
    assert_eq!(done["outputs"][0], first["outputs"][0]);
    assert_eq!(done["files"][1]["fileIndex"], 1);
    assert_eq!(done["files"][1]["entryId"], "b");
    assert_eq!(done["files"][1]["status"], "completed");
    assert_eq!(done["files"][1]["relPath"], "updated.bin");
    assert_eq!(std::fs::read(dir.path().join("first.bin")).unwrap(), b"A");
    assert_eq!(
        std::fs::read(dir.path().join("updated.bin")).unwrap(),
        b"BB"
    );
    assert_eq!(first_downloads.load(Ordering::SeqCst), 1);
    pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round5_gofile_new_code_refreshes_child_page() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let mut pipe = start_local_gofile(&dir, &server).await;
    Mock::given(path("/contents/root"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status":"ok","data":{"children":{"dir":{"id":"dir","name":"dir","type":"folder"}}}
        })))
        .mount(&server)
        .await;
    Mock::given(path("/contents/dir"))
        .and(query_param("page", "1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"status":"ok","data":{"children":{},"totalPage":2}})),
        )
        .mount(&server)
        .await;
    let page = json!({"status":"ok","data":{"children":{"leaf":{"id":"leaf","name":"leaf.bin"}}}});
    Mock::given(path("/contents/dir"))
        .and(query_param("page", "2"))
        .and(query_param("password", sha256_hex(b"old")))
        .respond_with(ResponseTemplate::new(200).set_body_json(page.clone()))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let mut refreshed = page;
    refreshed["data"]["children"]["leaf"]["link"] =
        json!("https://store.gofile.io/download/verified");
    Mock::given(path("/contents/dir"))
        .and(query_param("page", "2"))
        .and(query_param("password", sha256_hex(b"new")))
        .respond_with(ResponseTemplate::new(200).set_body_json(refreshed))
        .expect(1..)
        .mount(&server)
        .await;
    Mock::given(path("/contents/dir"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status":"error-passwordWrong"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/download/verified"))
        .respond_with(ResponseTemplate::new(200).set_body_string("new"))
        .mount(&server)
        .await;
    let created = pipe.call(
        "create",
        "tasks.create",
        json!({
            "url":"https://gofile.io/d/root","accessCode":"old","saveDir":dir.path()
        }),
    );
    let id = created["data"]["taskId"].as_str().unwrap();
    let first = pipe.wait_task_until("initial", id, 200, Duration::from_millis(20), |v| {
        v["status"] == "failed"
    });
    assert_eq!(first["errorCode"], "BAD_ACCESS_CODE", "{first}");
    resume_with_code(&mut pipe, id, "new");
    let done = pipe.wait_task_until("after", id, 200, Duration::from_millis(20), |v| {
        v["status"] == "completed" || v["status"] == "failed"
    });
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(
        std::fs::read(dir.path().join("dir/leaf.bin")).unwrap(),
        b"new"
    );
    pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round5_uc_new_code_refreshes_only_selected_tokens_in_original_order() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();
    let mut pipe = start_local_plugin(&dir, "uc", &[("https://pc-api.uc.cn", &uri)]);
    for (route, data) in [
        ("member", json!({"uid":"user"})),
        ("file", json!({"fid":"dir"})),
        (
            "share/sharepage/save",
            json!({"save_as_top_fids":["copy1", "copy2"]}),
        ),
        (
            "file/download",
            json!([{"download_url":format!("{uri}/bytes")}]),
        ),
        ("file/sort", json!({"list":[]})),
    ] {
        Mock::given(path(format!("/1/clouddrive/{route}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data":data})))
            .mount(&server)
            .await;
    }
    Mock::given(path("/bytes"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    for (code, ids) in [
        ("old", vec!["first", "second"]),
        ("missing", vec!["first"]),
        ("new", vec!["extra", "second", "first"]),
    ] {
        let stoken = format!("st-{code}");
        Mock::given(path("/1/clouddrive/share/sharepage/token"))
            .and(body_string_contains(format!(r#""passcode":"{code}""#)))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"data":{"stoken":stoken}})),
            )
            .mount(&server)
            .await;
        let list: Vec<_> = ids
            .into_iter()
            .map(|id| {
                json!({
                    "fid":id, "file_name":format!("{id}.bin"),
                    "size":if code == "old" { 1 } else { 2 },
                    "share_fid_token":format!("fid-{code}-{id}")
                })
            })
            .collect();
        Mock::given(path("/1/clouddrive/share/sharepage/detail"))
            .and(query_param("stoken", stoken))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data":{"list":list}})))
            .mount(&server)
            .await;
    }
    let login = pipe.call(
        "login",
        "accounts.login_token",
        json!({"providerId":"uc","tokenInput":"__pus=fixture; __puus=fixture","label":"test"}),
    );
    assert_eq!(login["ok"], true, "{login}");
    let created = pipe.call(
        "create",
        "tasks.create",
        json!({"url":"https://drive.uc.cn/s/sample","accessCode":"old","saveDir":dir.path()}),
    );
    let id = created["data"]["taskId"].as_str().unwrap();
    let wait_confirm = |pipe: &mut PipeSession| {
        pipe.wait_task_until("confirm", id, 200, Duration::from_millis(20), |v| {
            v["status"] == "awaiting_staging_confirm" || v["status"] == "failed"
        })
    };
    assert_eq!(
        wait_confirm(&mut pipe)["status"],
        "awaiting_staging_confirm"
    );
    let pause = pipe.call(
        "pause",
        "tasks.confirm_staging",
        json!({"taskId":id,"allow":false,"rememberForAccount":false}),
    );
    assert_eq!(pause["data"]["status"], "paused", "{pause}");
    resume_with_code(&mut pipe, id, "new");
    let updated = wait_confirm(&mut pipe);
    assert_eq!(updated["status"], "awaiting_staging_confirm");
    assert_eq!(updated["stagingPrompt"]["totalBytes"], 4);
    let confirm = pipe.call(
        "approve",
        "tasks.confirm_staging",
        json!({"taskId":id,"allow":true,"rememberForAccount":false}),
    );
    assert_eq!(confirm["ok"], true, "{confirm}");
    let done = pipe.wait_task_until("after", id, 200, Duration::from_millis(20), |v| {
        v["status"] == "completed" || v["status"] == "failed"
    });
    let saves: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/save"))
        .map(|r| r.body_json::<Value>().unwrap())
        .collect();
    assert_eq!(saves.len(), 1, "{done}");
    assert_eq!(saves[0]["stoken"], "st-new");
    assert_eq!(saves[0]["fid_list"], json!(["first", "second"]));
    assert_eq!(
        saves[0]["fid_token_list"],
        json!(["fid-new-first", "fid-new-second"])
    );
    assert_eq!(done["status"], "completed", "{done}");
    let missing = pipe.call(
        "other",
        "tasks.create",
        json!({"url":"https://drive.uc.cn/s/sample","accessCode":"old","saveDir":dir.path()}),
    );
    let other = missing["data"]["taskId"].as_str().unwrap();
    pipe.wait_task_until("before", other, 200, Duration::from_millis(20), |v| {
        v["status"] == "awaiting_staging_confirm"
    });
    let pause = pipe.call(
        "decline",
        "tasks.confirm_staging",
        json!({"taskId":other,"allow":false,"rememberForAccount":false}),
    );
    assert_eq!(pause["data"]["status"], "paused", "{pause}");
    resume_with_code(&mut pipe, other, "missing");
    let missing = pipe.wait_task_until("missing", other, 200, Duration::from_millis(20), |v| {
        v["status"] == "awaiting_staging_confirm" || v["status"] == "failed"
    });
    assert_eq!(missing["errorCode"], "RESOURCE_NOT_FOUND", "{missing}");
    pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round5_lanzou_reopened_entry_consumes_direct_url_once() {
    verify_lanzou_reopened_entry(&[]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round6_lanzou_rejected_direct_urls_reissue_browser_challenge() {
    verify_lanzou_reopened_entry(&[401, 403, 410]).await;
}

async fn verify_lanzou_reopened_entry(rejections: &[u16]) {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();
    let mut pipe = start_local_plugin(
        &dir,
        "lanzou",
        &[("\"https://\" + domain", &format!("\"{uri}\""))],
    );
    Mock::given(path("/i123"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<title>original.zip</title><script>var sign='key'</script>"),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(path("/ajaxm.php"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"zt":3})))
        .mount(&server)
        .await;
    Mock::given(path("/i123"))
        .respond_with(ResponseTemplate::new(200).set_body_string("nc-container"))
        .mount(&server)
        .await;
    let secret = "reopened-private-handoff";
    Mock::given(path(format!("/{secret}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    let created = pipe.call(
        "create",
        "tasks.create",
        json!({"url":"https://lanzoux.com/i123","accessCode":"old","saveDir":dir.path()}),
    );
    let id = created["data"]["taskId"].as_str().unwrap();
    let first = pipe.wait_task_until("before", id, 200, Duration::from_millis(20), |v| {
        v["status"] == "failed"
    });
    assert_eq!(first["errorCode"], "BAD_ACCESS_CODE", "{first}");
    resume_with_code(&mut pipe, id, "new");
    pipe.wait_task_until("verify", id, 200, Duration::from_millis(20), |v| {
        v["status"] == "awaiting_captcha"
    });
    for &status in rejections {
        let route = format!("/{secret}-{status}");
        Mock::given(path(&route))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        let challenge = pipe.call("list", "captcha.list", json!({}))["data"]["items"][0].clone();
        let rejected = json!({
            "challengeId":challenge["challengeId"], "directUrl":format!("{uri}{route}"),
            "cookies":"proof=old","extraHeaders":{"X-Proof":"old"}
        });
        let submit = pipe.call("reject", "captcha.submit", rejected.clone());
        assert_eq!(submit["data"]["status"], "accepted", "{submit}");
        let next = pipe.wait_task_until("retry", id, 200, Duration::from_millis(20), |task| {
            matches!(
                task["status"].as_str(),
                Some("awaiting_login" | "awaiting_captcha" | "failed" | "completed")
            )
        });
        assert_eq!(next["status"], "awaiting_captcha", "{next}");
        let fresh = pipe.call("renewed", "captcha.list", json!({}))["data"]["items"][0].clone();
        assert_ne!(fresh["challengeId"], challenge["challengeId"]);
        assert_ne!(fresh["expiresAt"], challenge["expiresAt"]);
        assert_eq!(fresh["generation"], next["generation"]);
        assert_eq!(fresh["challengeUrl"], challenge["challengeUrl"]);
        assert_eq!(
            fresh["acceptedHandoffModes"],
            challenge["acceptedHandoffModes"]
        );
        assert_eq!(pipe.call("replay", "captcha.submit", rejected)["ok"], false);
    }
    let challenges = pipe.call("list", "captcha.list", json!({}));
    let cid = &challenges["data"]["items"][0]["challengeId"];
    let submit = pipe.call(
        "submit",
        "captcha.submit",
        json!({"challengeId":cid,"directUrl":format!("{uri}/{secret}")}),
    );
    assert_eq!(submit["data"]["status"], "accepted", "{submit}");
    let done = pipe.wait_task_until("after", id, 200, Duration::from_millis(20), |v| {
        matches!(
            v["status"].as_str(),
            Some("awaiting_captcha" | "completed" | "failed")
        )
    });
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["outputs"][0]["entryId"], "i123");
    assert_eq!(
        std::fs::read(dir.path().join("original.zip")).unwrap(),
        b"done"
    );
    let requests = server.received_requests().await.unwrap();
    for req in requests
        .iter()
        .filter(|req| req.url.path().contains(secret))
    {
        if req.url.path().ends_with(secret) {
            assert!(!req.headers.contains_key("cookie"));
            assert!(!req.headers.contains_key("x-proof"));
        } else {
            assert_eq!(req.headers.get("cookie").unwrap(), "proof=old");
            assert_eq!(req.headers.get("x-proof").unwrap(), "old");
        }
    }
    assert_eq!(
        requests.iter().filter(|r| r.url.path() == "/i123").count(),
        3
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().contains(secret) && !r.headers.contains_key("range"))
            .count(),
        1
    );
    let (output, logs) = pipe.shutdown();
    assert!(!output.contains(secret) && !logs.contains(secret));
    assert!(scan_dir_for_needle(&dir.path().join("data"), secret.as_bytes()).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round4_xunlei_new_access_code_reconciles_original_batch() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();
    let first: Vec<_> = (0..100).map(|i| format!("d{i}")).collect();
    let files: Vec<_> = (0..101)
        .map(|i| json!({"id":format!("s{i}"),"name":format!("f{i}")}))
        .collect();
    for (route, response) in [
        (
            "/v1/auth/token",
            json!({"access_token":"access","refresh_token":"refresh","user_id":"user"}),
        ),
        (
            "/v1/shield/captcha/init",
            json!({"captcha_token":"verified"}),
        ),
        (
            "/drive/v1/tasks/first",
            json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":first}),
        ),
        (
            "/drive/v1/tasks/last",
            json!({"phase":"PHASE_TYPE_COMPLETE","file_ids":["d100"]}),
        ),
        ("/drive/v1/files:batchMove", json!({})),
        (
            "/drive/v1/files/d0",
            json!({"reviewurl":"https://example.org/verify"}),
        ),
    ] {
        Mock::given(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(&server)
            .await;
    }
    for code in ["old", "new"] {
        Mock::given(path("/drive/v1/share"))
            .and(query_param("pass_code", code))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    json!({"files":files,"pass_code_token":format!("{code}-token")}),
                ),
            )
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/drive/v1/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"dir"})))
        .mount(&server)
        .await;
    Mock::given(path("/drive/v1/share/restore"))
        .respond_with(|request: &wiremock::Request| {
            let body = request.body_json::<Value>().unwrap();
            let reply = if body["file_ids"][0] == "s0" {
                json!({"task_id":"first"})
            } else if body["pass_code_token"] == "new-token" {
                json!({"task_id":"last"})
            } else {
                json!({"error":"PASS_CODE_ERROR"})
            };
            ResponseTemplate::new(200).set_body_json(reply)
        })
        .mount(&server)
        .await;
    let mut pipe = PipeSession::spawn(
        &dir.path().join("data"),
        "test-key",
        &["--allow-loopback-downloads"],
    );
    let (zip, _) = build_official_plugin_zip(
        dir.path(),
        "xunlei",
        &[
            ("https://api-pan.xunlei.com", &uri),
            ("https://xluser-ssl.xunlei.com", &uri),
        ],
        "127.0.0.1",
    );
    assert_eq!(
        pipe.call("install", "plugins.install", json!({"path":zip}))["ok"],
        true
    );
    let login = pipe.call(
        "login",
        "accounts.login_token",
        json!({"providerId":"xunlei","label":"test","tokenInput":"rt:initial"}),
    );
    assert_eq!(login["ok"], true, "{login}");
    let created = pipe.call(
        "create",
        "tasks.create",
        json!({
            "url":"https://pan.xunlei.com/s/share",
            "allowStaging":true,
            "accessCode":"old",
            "saveDir":dir.path().join("downloads")
        }),
    );
    let id = created["data"]["taskId"].as_str().unwrap();
    let failed = pipe.wait_task_until("initial", id, 200, Duration::from_millis(20), |view| {
        view["status"] == "failed"
    });
    assert_eq!(failed["errorCode"], "BAD_ACCESS_CODE", "{failed}");
    let batch = format!("b-{id}");
    for (parent, rows) in [
        (
            "",
            json!([{"id":"dir","name":format!("loomi-{batch}"),"kind":"drive#folder"}]),
        ),
        (
            "dir",
            json!(
                first
                    .iter()
                    .map(|id| json!({"name":"same","id":id}))
                    .collect::<Vec<_>>()
            ),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/drive/v1/files"))
            .and(query_param("parent_id", parent))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"files":rows})))
            .mount(&server)
            .await;
    }
    let resumed = pipe.call(
        "retry",
        "tasks.resume",
        json!({"taskIds":[id],"newAccessCode":"new"}),
    );
    assert_eq!(resumed["data"]["succeeded"], json!([id]), "{resumed}");
    let current = pipe.wait_task_until("retried", id, 200, Duration::from_millis(20), |view| {
        view["status"] == "failed" || view["status"] == "awaiting_captcha"
    });
    let requests = server.received_requests().await.unwrap();
    let writes = |route: &str| {
        requests
            .iter()
            .filter(|r| r.method == "POST" && r.url.path() == route)
            .map(|r| r.body_json::<Value>().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(writes("/drive/v1/files").len(), 1);
    let restores = writes("/drive/v1/share/restore");
    assert_eq!(restores.len(), 3);
    assert_eq!(restores[0]["file_ids"].as_array().unwrap().len(), 100);
    assert_eq!(restores[1]["file_ids"], json!(["s100"]));
    assert_eq!(restores[2]["file_ids"], json!(["s100"]));
    assert_eq!(restores[2]["pass_code_token"], "new-token");
    assert_eq!(writes("/drive/v1/files:batchMove").len(), 2);
    assert_eq!(current["status"], "awaiting_captcha");
    assert!(current["generation"].as_u64().unwrap() > failed["generation"].as_u64().unwrap());
    let notices = pipe.call(
        "notices",
        "staging.list",
        json!({"status":"staging_active"}),
    );
    assert_eq!(notices["data"]["items"][0]["stagingBatchKey"], batch);
    assert_eq!(notices["data"]["items"][0]["fileCount"], 101);
    pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_extended_eight_plugins_cli_pipe_serve_handoff_and_cancel_e2e() {
    loomi_dl_core::init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let dl = dir.path().join("files");
    let key = "e2e-handoff-key";
    let server = MockServer::start().await;
    let uri = server.uri();
    let url = "https://pixeldrain.com/u/test";
    let cookie = "verified=browser-fixture-secret";
    Mock::given(path("/api/file/test/info"))
        .and(wiremock::matchers::header("cookie", cookie))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id":"test","name":"ok.bin","size":4})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/api/file/test/info"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(json!({"value":"ip_download_limited_captcha_required"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/api/file/test"))
        .respond_with(ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    Mock::given(path("/v1/auth/signin")).and(wiremock::matchers::header("x-captcha-token","verified-credit-key")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token":"private-access","refresh_token":"private-refresh","user_id":"user"}))).mount(&server).await;
    Mock::given(path("/v1/auth/signin"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"reviewurl":"https://example.org/verify"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/i123"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<title>slow.bin</title><script>var sign='key'</script>"),
        )
        .mount(&server)
        .await;
    Mock::given(path("/ajaxm.php"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"zt":1,"dom":"https://lanrar.com","url":"confirm"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/file/confirm"))
        .respond_with(ResponseTemplate::new(200).set_body_string("down_r"))
        .mount(&server)
        .await;
    let mut pipe = PipeSession::spawn(&data, key, &["--allow-loopback-downloads"]);
    let quoted = format!("\"{uri}\"");
    let plugins = pipe.call("plugins", "plugins.list", json!({}));
    for id in [
        "uc",
        "alipan",
        "xunlei",
        "lanzou",
        "pixeldrain",
        "gofile",
        "mediafire",
        "buzzheavier",
    ] {
        assert!(
            plugins["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|plugin| plugin["id"] == id && plugin["enabled"] == true)
        );
    }
    for (id, substitutions) in [
        (
            "pixeldrain",
            vec![
                ("https://pixeldrain.com", uri.as_str()),
                ("\"https://\" + req.shareMeta.host + \"/api\"", "api"),
            ],
        ),
        (
            "xunlei",
            vec![("https://xluser-ssl.xunlei.com", uri.as_str())],
        ),
        (
            "lanzou",
            vec![
                ("\"https://\" + domain", quoted.as_str()),
                ("data.dom +", &format!("{quoted} +")),
            ],
        ),
    ] {
        let (zip, _) = build_official_plugin_zip(dir.path(), id, &substitutions, "127.0.0.1");
        let installed = pipe.call(id, "plugins.install", json!({"path":zip}));
        assert_eq!(installed["ok"], true, "{installed}");
    }
    let denied = pipe.call("open", "share.open", json!({"url":url}));
    assert_eq!(denied["error"]["exitCode"], 23, "{denied}");
    assert_eq!(
        denied["error"]["details"]["challengeType"],
        "browser_handoff"
    );
    let opened = pipe.call(
        "again",
        "share.open",
        json!({"url":url,"handoff":{"cookies":cookie}}),
    );
    assert_eq!(opened["data"]["entries"][0]["name"], "ok.bin", "{opened}");
    let login = |credentials: Value| json!({"providerId":"xunlei","label":"fixture","tokenInput":credentials.to_string()});
    let mut input = json!({"username":"+8613000000000","password":"private-password"});
    let shield = pipe.call("login", "accounts.login_token", login(input.clone()));
    assert_eq!(
        shield["error"]["details"]["acceptedHandoffModes"],
        json!(["credit_key"]),
        "{shield}"
    );
    input["creditKey"] = json!("verified-credit-key");
    let signed = pipe.call("approved", "accounts.login_token", login(input));
    assert_eq!(signed["ok"], true, "{signed}");
    let task = pipe.call("t", "tasks.create", json!({"url":url,"saveDir":dl}));
    let tid = task["data"]["taskId"].as_str().unwrap();
    pipe.wait_task_until("check", tid, 100, Duration::from_millis(20), |v| {
        v["status"] == "awaiting_captcha"
    });
    let challenges = pipe.call("cl", "captcha.list", json!({}));
    let cid = &challenges["data"]["items"][0]["challengeId"];
    let submit = pipe.call(
        "sub",
        "captcha.submit",
        json!({"challengeId":cid,"cookies":cookie}),
    );
    assert_eq!(submit["data"]["status"], "accepted", "{submit}");
    pipe.wait_task_until("finish", tid, 100, Duration::from_millis(20), |v| {
        v["status"] == "completed"
    });
    let slow = pipe.call(
        "slow",
        "tasks.create",
        json!({"url":"https://lanzoux.com/i123","saveDir":dl}),
    );
    let id = &slow["data"]["taskId"];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|r| r.url.path() == "/file/confirm")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    let cancelled = pipe.call("stop", "tasks.cancel", json!({"taskIds":[id]}));
    assert_eq!(cancelled["ok"], true);
    assert_eq!(cancelled["data"]["succeeded"], json!([id]));
    assert_eq!(cancelled["data"]["failed"], json!([]));
    assert_eq!(
        pipe.call("cancelled", "tasks.get", json!({"taskId":id}))["data"]["status"],
        "cancelled"
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    let (stdout, stderr) = pipe.shutdown();
    for secret in [
        cookie,
        "private-access",
        "private-refresh",
        "private-password",
        "verified-credit-key",
    ] {
        assert!(!stdout.contains(secret) && !stderr.contains(secret));
        assert!(scan_dir_for_needle(&data, secret.as_bytes()).is_empty());
    }
    let mut process = Command::new(bin_path())
        .args([
            "serve",
            "--allow-loopback-downloads",
            "--port",
            "0",
            "--data-dir",
        ])
        .arg(&data)
        .env("LOOMI_DL_MASTER_KEY", key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = process.stdout.take().unwrap();
    let _guard = ChildGuard::new(process);
    let handshake: Value =
        serde_json::from_str(&BufReader::new(stdout).lines().next().unwrap().unwrap()).unwrap();
    let base = handshake["url"].as_str().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let post = |endpoint: &str, input: Value| {
        client
            .post(format!("{base}/v1/{endpoint}"))
            .bearer_auth(handshake["token"].as_str().unwrap())
            .json(&input)
    };
    let blocked: Value = post("shares/open", json!({"url":url}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blocked["error"]["exitCode"], 23, "{blocked}");
    let opened: Value = post(
        "shares/open",
        json!({"url":url,"handoff":{"cookies":cookie}}),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(opened["entries"][0]["entryId"], "test", "{opened}");
    let created: Value = post(
        "tasks",
        json!({"url":url,"saveDir":dir.path().join("rest")}),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let id = created["taskId"].as_str().expect("REST task id");
    let get = |endpoint: &str| {
        client
            .get(format!("{base}/v1/{endpoint}"))
            .bearer_auth(handshake["token"].as_str().unwrap())
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let cid = loop {
            let list: Value = get("captchas").send().await.unwrap().json().await.unwrap();
            if let Some(c) = list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["taskId"] == id)
            {
                break c["challengeId"].as_str().unwrap().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let submitted: Value = post(
            &format!("captchas/{cid}/submit"),
            json!({
                "directUrl":format!("{uri}/api/file/test?sig=rest-signed-secret"),
                "extraHeaders":{"X-Proof":"rest-private-proof"}
            }),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(submitted["status"], "accepted", "{submitted}");
        loop {
            let task: Value = get(&format!("tasks/{id}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(!task.to_string().contains("rest-signed-secret"));
            assert_ne!(task["status"], "failed", "{task}");
            if task["status"] == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(server.received_requests().await.unwrap().iter().any(|req| {
        req.url.query() == Some("sig=rest-signed-secret")
            && req
                .headers
                .get("x-proof")
                .is_some_and(|v| v == "rest-private-proof")
    }));
    for secret in ["rest-signed-secret", "rest-private-proof"] {
        assert!(scan_dir_for_needle(&data, secret.as_bytes()).is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_download_response_403_pixeldrain_quota_and_buzz_refresh_handoff() {
    loomi_dl_core::init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let dl = dir.path().join("files");
    let server = MockServer::start().await;
    let origin = server.uri();
    let mut pipe = PipeSession::spawn(&data, "403-fixture", &["--allow-loopback-downloads"]);
    for (provider, rewrites) in [
        (
            "pixeldrain",
            vec![
                ("https://pixeldrain.com", origin.clone()),
                (
                    "\"https://\" + req.shareMeta.host + \"/api\"",
                    "api".to_string(),
                ),
            ],
        ),
        (
            "buzzheavier",
            vec![("\"https://\" + m[1]", format!("\"{origin}\""))],
        ),
    ] {
        let changes = rewrites
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect::<Vec<_>>();
        let (zip, _) = build_official_plugin_zip(dir.path(), provider, &changes, "127.0.0.1");
        assert_eq!(
            pipe.call(provider, "plugins.install", json!({"path":zip}))["ok"],
            true
        );
    }
    for (id, value) in [
        ("quota", "transfer_limit_exceeded"),
        ("captcha", "file_rate_limited_captcha_required"),
    ] {
        Mock::given(path(format!("/api/file/{id}/info")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":id,"name":id})))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path(format!("/api/file/{id}")))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({"value":value})))
            .expect(1)
            .mount(&server)
            .await;
    }
    let html = "<title>page.bin</title><a class='download-btn' hx-get='/go'>";
    Mock::given(path("/abcdef"))
        .respond_with(ResponseTemplate::new(200).set_body_string(html))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(path("/abcdef"))
        .and(wiremock::matchers::header("cookie", "verified=1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(html))
        .mount(&server)
        .await;
    Mock::given(path("/abcdef"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Just a moment"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/go"))
        .and(wiremock::matchers::header("cookie", "verified=1"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("hx-redirect", format!("{origin}/fresh")),
        )
        .mount(&server)
        .await;
    Mock::given(path("/go"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("hx-redirect", format!("{origin}/expired")),
        )
        .mount(&server)
        .await;
    Mock::given(path("/expired"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/fresh"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "content-disposition",
                    "attachment; filename*=UTF-8''from%20server.bin",
                )
                .set_body_string("ok"),
        )
        .mount(&server)
        .await;
    let mut tasks = Vec::new();
    for url in [
        "https://pixeldrain.com/u/quota",
        "https://pixeldrain.com/u/captcha",
        "https://buzzheavier.com/abcdef",
    ] {
        let task = pipe.call("create", "tasks.create", json!({"url":url,"saveDir":dl}));
        tasks.push(task["data"]["taskId"].as_str().unwrap().to_string());
    }
    let quota = pipe.wait_task_until("quota", &tasks[0], 250, Duration::from_millis(25), |v| {
        v["status"] == "failed"
    });
    assert_eq!(quota["errorCode"], "QUOTA_EXCEEDED");
    assert!(!dl.join("quota").exists());
    for (index, id) in tasks.iter().enumerate().skip(1) {
        pipe.wait_task_until("wait", id, 200, Duration::from_millis(25), |v| {
            v["status"] == "awaiting_captcha"
        });
        let caps = pipe.call("caps", "captcha.list", json!({}));
        let cap = caps["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["taskId"] == id.as_str())
            .unwrap();
        assert_eq!(cap["challengeType"], "browser_handoff");
        if index == 1 {
            assert!(!dl.join("captcha").exists());
            assert_eq!(
                pipe.call(
                    "cancel",
                    "captcha.cancel",
                    json!({"challengeId":cap["challengeId"]})
                )["data"]["status"],
                "paused"
            );
        } else {
            assert_eq!(
                pipe.call(
                    "verify",
                    "captcha.submit",
                    json!({"challengeId":cap["challengeId"],"cookies":"verified=1"})
                )["data"]["status"],
                "accepted"
            );
            pipe.wait_task_until("done", id, 100, Duration::from_millis(25), |v| {
                v["status"] == "completed"
            });
            assert_eq!(std::fs::read(dl.join("from server.bin")).unwrap(), b"ok");
        }
    }
    let _ = pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_pikpak_slider_browser_handoff_and_credit_key_e2e() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();
    let mut pipe = start_local_plugin(
        &dir,
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri),
            ("https://user.mypikpak.com", &uri),
        ],
    );
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": "https://mypikpak.com/verify/slider"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/signin"))
        .and(wiremock::matchers::header("x-captcha-token", "ck-approved"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "pk-slider-at",
            "refresh_token": "pk-slider-rt",
            "expires_in": 7200,
            "sub": "pk-slider-uid"
        })))
        .mount(&server)
        .await;

    let failed = pipe.call(
        "pw-slider",
        "accounts.login_token",
        json!({
            "providerId": "pikpak",
            "label": "slider",
            "tokenInput": json!({"username":"slider@example.com","password":"pw"}).to_string()
        }),
    );
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["error"]["code"], "CAPTCHA_REQUIRED", "{failed}");
    assert_eq!(failed["error"]["exitCode"], 23, "{failed}");
    assert_eq!(
        failed["error"]["details"]["challengeType"], "browser_handoff",
        "{failed}"
    );
    assert_eq!(
        failed["error"]["details"]["challengeUrl"], "https://mypikpak.com/verify/slider",
        "{failed}"
    );
    assert_eq!(
        failed["error"]["details"]["acceptedHandoffModes"],
        json!(["credit_key"]),
        "{failed}"
    );

    let recovered = pipe.call(
        "pw-credit",
        "accounts.login_token",
        json!({
            "providerId": "pikpak",
            "label": "slider",
            "tokenInput": json!({"username":"slider@example.com","password":"pw","creditKey":"ck-approved"}).to_string()
        }),
    );
    assert_eq!(recovered["ok"], true, "{recovered}");
    assert_eq!(recovered["data"]["status"], "active", "{recovered}");
    let _ = pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_qa_r6_pikpak_web_json_check_auto_refreshes_end_to_end() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();
    let mut pipe = start_local_plugin(
        &dir,
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri),
            ("https://user.mypikpak.com", &uri),
        ],
    );

    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "captcha_token": "cap-r6-ok",
            "expires_in": 300
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/about"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer stale-web-at",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error_code": 16,
            "error_description": "token expired"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/token"))
        .and(wiremock::matchers::query_param(
            "client_id",
            "YUMx5nI8ZU8Ap8pm",
        ))
        .and(wiremock::matchers::header(
            "x-device-id",
            "abcdef0123456789abcdef0123456789",
        ))
        .and(wiremock::matchers::body_string_contains(
            "\"client_secret\":\"dbw2OtmVEeuUvIptb1Coyg\"",
        ))
        .and(wiremock::matchers::body_string_contains(
            "\"refresh_token\":\"valid-web-rt\"",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh-web-at",
            "refresh_token": "fresh-web-rt",
            "expires_in": 7200,
            "sub": "pk-r6-uid"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drive/v1/about"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer fresh-web-at",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "pk-r6-uid",
            "quota": { "limit": 20000000000_i64, "usage": 1000, "usage_in_trash": 0 }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let login = pipe.call(
        "r6-login",
        "accounts.login_token",
        json!({
            "providerId": "pikpak",
            "label": "web-r6",
            "tokenInput": json!({
                "access_token": "stale-web-at",
                "refresh_token": "valid-web-rt",
                "sub": "pk-r6-uid",
                "expires_at": "2026-12-22T19:30:00+08:00",
                "device_id": "div101.abcdef0123456789abcdef0123456789ffff"
            }).to_string()
        }),
    );
    assert_eq!(login["ok"], true, "{login}");
    let account_id = login["data"]["accountId"].as_str().unwrap().to_string();

    let checked = pipe.call(
        "r6-check",
        "accounts.check",
        json!({ "accountId": account_id }),
    );
    assert_eq!(checked["ok"], true, "{checked}");
    assert_eq!(checked["data"]["status"], "active", "{checked}");
    assert_eq!(checked["data"]["profile"]["uid"], "pk-r6-uid", "{checked}");

    // Second isolated account hitting {url, captcha_token} returns CAPTCHA_REQUIRED(23) and preserves active status.
    let dir2 = TempDir::new().unwrap();
    let server2 = MockServer::start().await;
    let uri2 = server2.uri();
    let mut pipe2 = start_local_plugin(
        &dir2,
        "pikpak",
        &[
            ("https://api-drive.mypikpak.com", &uri2),
            ("https://user.mypikpak.com", &uri2),
        ],
    );
    Mock::given(method("POST"))
        .and(path("/v1/shield/captcha/init"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": "https://mypikpak.com/verify/r6",
            "captcha_token": "placeholder-token"
        })))
        .expect(1)
        .mount(&server2)
        .await;
    let login2 = pipe2.call(
        "r6-login-2",
        "accounts.login_token",
        json!({
            "providerId": "pikpak",
            "label": "web-r6-cap",
            "tokenInput": json!({
                "access_token": "some-at",
                "sub": "pk-r6-cap-uid",
                "expires_in": 7200
            }).to_string()
        }),
    );
    assert_eq!(login2["ok"], true, "{login2}");
    let acc2_id = login2["data"]["accountId"].as_str().unwrap().to_string();
    let check2 = pipe2.call(
        "r6-check-2",
        "accounts.check",
        json!({ "accountId": acc2_id }),
    );
    assert_eq!(check2["ok"], false, "{check2}");
    assert_eq!(check2["error"]["code"], "CAPTCHA_REQUIRED", "{check2}");
    assert_eq!(check2["error"]["exitCode"], 23, "{check2}");
    assert_eq!(
        check2["error"]["details"]["challengeUrl"], "https://mypikpak.com/verify/r6",
        "{check2}"
    );
    let listed2 = pipe2.call(
        "r6-list-2",
        "accounts.list",
        json!({ "providerId": "pikpak" }),
    );
    assert_eq!(listed2["ok"], true, "{listed2}");
    let matched2 = listed2["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["accountId"] == acc2_id)
        .unwrap();
    assert_eq!(matched2["status"], "active", "{matched2}");

    let _ = pipe.shutdown();
    let _ = pipe2.shutdown();
}

fn pack_bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_loomi-dl-pack")
}

fn write_plugin_dir(dir: &Path, id: &str, name: &str, version: &str, js: &str, domains: &[&str]) {
    std::fs::create_dir_all(dir).unwrap();
    let manifest = json!({
        "id": id,
        "name": name,
        "version": version,
        "apiVersion": 1,
        "allowedDomains": domains,
        "allowedAuthDomains": [],
        "authMethods": ["none"],
        "credentialBinding": { "mode": "none" },
        "capabilities": ["share"],
        "sha256": sha256_hex(js.as_bytes()),
    });
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("plugin.js"), js.as_bytes()).unwrap();
}

fn clone_official_plugin_bumped(
    dest_plugins_root: &Path,
    id: &str,
    patch_bumps: u64,
) -> (String, String, PathBuf) {
    let src = repo_root().join("plugins").join(id);
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(src.join("manifest.json")).unwrap()).unwrap();
    let js_bytes = std::fs::read(src.join("plugin.js")).unwrap();
    let old_ver = manifest["version"].as_str().unwrap().to_string();
    let mut v = semver::Version::parse(&old_ver).unwrap();
    v.patch += patch_bumps;
    let new_ver = v.to_string();
    manifest["version"] = json!(new_ver);
    let dest = dest_plugins_root.join(id);
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(
        dest.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(dest.join("plugin.js"), &js_bytes).unwrap();
    (old_ver, new_ver, dest)
}

fn load_keypair_from_file(path: &Path) -> ring::signature::Ed25519KeyPair {
    use base64::Engine;
    let raw = std::fs::read_to_string(path).unwrap();
    let der = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .unwrap();
    ring::signature::Ed25519KeyPair::from_pkcs8(&der).unwrap()
}

fn sign_raw_registry(
    kp: &ring::signature::Ed25519KeyPair,
    key_id: &str,
    registry: &Value,
) -> (Vec<u8>, String) {
    let mut text = serde_json::to_string_pretty(registry).unwrap();
    text.push('\n');
    let bytes = text.into_bytes();
    let sig = kp.sign(&bytes);
    let sig_text = loomi_dl_plugin::format_detached_sig(key_id, sig.as_ref());
    (bytes, sig_text)
}

struct ServeGuard {
    _child: ChildGuard,
    base_url: String,
    token: String,
}

impl ServeGuard {
    fn spawn(data_dir: &Path, master_key: &str, test_pubkey: &str, extra_args: &[&str]) -> Self {
        let mut cmd = Command::new(bin_path());
        cmd.arg("serve")
            .args(["--port", "0"])
            .args(extra_args)
            .arg("--data-dir")
            .arg(data_dir)
            .env("LOOMI_DL_MASTER_KEY", master_key)
            .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", test_pubkey)
            .env_remove("LOOMI_DL_PLUGIN_REGISTRY_URLS")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("failed spawning loomi-dl serve");
        let stdout_raw = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout_raw);
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "serve exited before emitting handshake");
        let hs: Value = serde_json::from_str(&line).expect("serve handshake must be JSON");
        Self {
            _child: ChildGuard::new(child),
            base_url: hs["url"].as_str().unwrap().to_string(),
            token: hs["token"].as_str().unwrap().to_string(),
        }
    }
}

#[test]
fn test_loomi_dl_pack_keygen_build_verify_deterministic_and_tamper_guards() {
    let work = TempDir::new().unwrap();
    let key_path = work.path().join("offline-key.pkcs8");

    // 1. CLI parse error exits 13 with ErrorDetail JSON on stderr; --help exits 0.
    let help = Command::new(pack_bin_path())
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success(), "loomi-dl-pack --help must exit 0");

    let missing_out = Command::new(pack_bin_path())
        .arg("keygen")
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(13));
    assert!(missing_out.stdout.is_empty());
    let missing_err: Value = serde_json::from_slice(&missing_out.stderr).unwrap();
    assert_eq!(missing_err["code"], "INVALID_ARGUMENT");
    assert_eq!(missing_err["exitCode"], 13);

    // 2. Reject key generation inside repo tree (Cargo.toml ancestor) and inside cwd.
    let repo_key = repo_root().join("target").join("forbidden-test-key.pkcs8");
    let _ = std::fs::remove_file(&repo_key);
    let in_repo = Command::new(pack_bin_path())
        .args(["keygen", "--out"])
        .arg(&repo_key)
        .output()
        .unwrap();
    assert_eq!(in_repo.status.code(), Some(13));
    assert!(!repo_key.exists());

    let cwd_dir = work.path().join("cwd-box");
    std::fs::create_dir_all(&cwd_dir).unwrap();
    let in_cwd = Command::new(pack_bin_path())
        .current_dir(&cwd_dir)
        .args(["keygen", "--out", "relative-key.pkcs8"])
        .output()
        .unwrap();
    assert_eq!(in_cwd.status.code(), Some(13));
    assert!(!cwd_dir.join("relative-key.pkcs8").exists());

    // 3. Generate valid keypair outside repo; stdout must omit private key material.
    let keygen = Command::new(pack_bin_path())
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let key_bytes_on_disk = std::fs::read_to_string(&key_path).unwrap();
    let key_secret = key_bytes_on_disk.trim();
    let keygen_stdout = String::from_utf8_lossy(&keygen.stdout);
    let keygen_stderr = String::from_utf8_lossy(&keygen.stderr);
    assert!(!keygen_stdout.contains(key_secret));
    assert!(!keygen_stderr.contains(key_secret));
    let key_info: Value = serde_json::from_str(&keygen_stdout).unwrap();
    let key_id = key_info["keyId"].as_str().unwrap().to_string();
    let pub_b64 = key_info["publicKeyBase64"].as_str().unwrap().to_string();
    assert_eq!(key_id.len(), 16);
    assert!(
        key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(pub_b64.len(), 44);

    // 4. Refuse overwriting existing key without --force; allow with --force.
    let no_force = Command::new(pack_bin_path())
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert_eq!(no_force.status.code(), Some(13));
    assert_eq!(
        std::fs::read_to_string(&key_path).unwrap(),
        key_bytes_on_disk
    );

    let with_force = Command::new(pack_bin_path())
        .args(["keygen", "--out"])
        .arg(&key_path)
        .arg("--force")
        .output()
        .unwrap();
    assert!(with_force.status.success());
    let key_info2: Value = serde_json::from_slice(&with_force.stdout).unwrap();
    let key_id = key_info2["keyId"].as_str().unwrap().to_string();
    let pub_b64 = key_info2["publicKeyBase64"].as_str().unwrap().to_string();
    let pub_spec = format!("{key_id}:{pub_b64}");
    let key_bytes_on_disk = std::fs::read_to_string(&key_path).unwrap();

    // 5. Build all 13 official plugins twice deterministically, plus overwrite existing output dir.
    let plugins_dir = repo_root().join("plugins");
    let out1 = work.path().join("site-1");
    let out2 = work.path().join("site-2");
    let base_primary = "https://updates.loomistudio.dev/loomi-dl/plugins";
    let base_backup = "https://github.com/Agirsuki/loomi-dl/releases/download/plugins-r1";

    for out_dir in [&out1, &out2, &out1] {
        let build = Command::new(pack_bin_path())
            .args(["build", "--plugins-dir"])
            .arg(&plugins_dir)
            .args(["--out-dir"])
            .arg(out_dir)
            .args(["--private-key"])
            .arg(&key_path)
            .args([
                "--revision",
                "1",
                "--base-url",
                base_primary,
                "--base-url",
                base_backup,
            ])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&build.stdout).contains(key_bytes_on_disk.trim()),
            "private key leaked to stdout"
        );
        assert!(
            !String::from_utf8_lossy(&build.stderr).contains(key_bytes_on_disk.trim()),
            "private key leaked to stderr"
        );
        let summary: Value = serde_json::from_slice(&build.stdout).unwrap();
        assert_eq!(summary["revision"], 1);
        assert_eq!(summary["keyId"], key_id);
        assert_eq!(summary["pluginCount"], 13);
    }

    // Verify root `_headers` has all rules starting with `/`.
    let headers_text = std::fs::read_to_string(out1.join("_headers")).unwrap();
    let rule_lines: Vec<&str> = headers_text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with(' '))
        .collect();
    assert_eq!(rule_lines.len(), 3);
    assert!(rule_lines.iter().all(|l| l.starts_with('/')));
    assert!(headers_text.contains("/loomi-dl/plugins/registry.json"));
    assert!(headers_text.contains("/loomi-dl/plugins/registry.json.sig"));
    assert!(headers_text.contains("/loomi-dl/plugins/*.zip"));
    assert!(headers_text.contains("max-age=60, must-revalidate"));
    assert!(headers_text.contains("max-age=31536000, immutable"));

    let bundle1 = out1.join("loomi-dl/plugins");
    let bundle2 = out2.join("loomi-dl/plugins");
    // No leftover staging or backup directories beside bundle dir.
    let parent_entries: Vec<String> = std::fs::read_dir(out1.join("loomi-dl"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(parent_entries, vec!["plugins".to_string()]);

    let reg1_bytes = std::fs::read(bundle1.join("registry.json")).unwrap();
    let reg1: Value = serde_json::from_slice(&reg1_bytes).unwrap();
    let plugins_arr = reg1["plugins"].as_array().unwrap();
    assert_eq!(plugins_arr.len(), 13);

    for entry in plugins_arr {
        let id = entry["id"].as_str().unwrap();
        let ver = entry["version"].as_str().unwrap();
        let zip_name = format!("{id}-{ver}.zip");
        let z1 = std::fs::read(bundle1.join(&zip_name)).unwrap();
        let z2 = std::fs::read(bundle2.join(&zip_name)).unwrap();
        assert_eq!(z1, z2, "non-deterministic zip output for {zip_name}");
        assert_eq!(sha256_hex(&z1), entry["zipSha256"].as_str().unwrap());
        let urls = entry["urls"].as_array().unwrap();
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0], format!("{base_primary}/{zip_name}"));
        assert_eq!(urls[1], format!("{base_backup}/{zip_name}"));
        assert!(
            urls.iter()
                .all(|u| !u.as_str().unwrap().contains("/packages/"))
        );
    }
    assert!(bundle1.join("SHA256SUMS.txt").is_file());

    // 6. Verify succeeds on both site root and direct bundle dir.
    for target in [&out1, &bundle1] {
        let verify_ok = Command::new(pack_bin_path())
            .args(["verify", "--dir"])
            .arg(target)
            .args(["--pubkey", &pub_spec])
            .output()
            .unwrap();
        assert!(
            verify_ok.status.success(),
            "verify failed: {}",
            String::from_utf8_lossy(&verify_ok.stderr)
        );
        let v: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["revision"], 1);
        assert_eq!(v["keyId"], key_id);
        assert_eq!(v["verifiedPlugins"], 13);
    }

    // Missing directory returns 57 (RESOURCE_NOT_FOUND).
    let verify_missing = Command::new(pack_bin_path())
        .args(["verify", "--dir"])
        .arg(work.path().join("does-not-exist"))
        .args(["--pubkey", &pub_spec])
        .output()
        .unwrap();
    assert_eq!(verify_missing.status.code(), Some(57));

    // 7. Tamper checks: registry byte flip, sig keyId mismatch, zip byte flip -> all exit 36.
    let copy_dir = |dst: &Path| {
        std::fs::create_dir_all(dst).unwrap();
        for ent in std::fs::read_dir(&bundle1).unwrap() {
            let ent = ent.unwrap();
            std::fs::copy(ent.path(), dst.join(ent.file_name())).unwrap();
        }
    };

    let tamper_reg = work.path().join("tamper-reg");
    copy_dir(&tamper_reg);
    let mut reg_mod = std::fs::read(tamper_reg.join("registry.json")).unwrap();
    reg_mod[0] = b' ';
    std::fs::write(tamper_reg.join("registry.json"), reg_mod).unwrap();
    assert_eq!(
        Command::new(pack_bin_path())
            .args(["verify", "--dir"])
            .arg(&tamper_reg)
            .args(["--pubkey", &pub_spec])
            .output()
            .unwrap()
            .status
            .code(),
        Some(36)
    );

    // Re-sign a registry whose internal `keyId` differs from the detached sig's `keyId`.
    let tamper_keyid = work.path().join("tamper-keyid");
    copy_dir(&tamper_keyid);
    let kp = load_keypair_from_file(&key_path);
    let mut reg_wrong_kid = reg1.clone();
    reg_wrong_kid["keyId"] = json!("0000000000000000");
    let (wk_bytes, wk_sig) = sign_raw_registry(&kp, &key_id, &reg_wrong_kid);
    std::fs::write(tamper_keyid.join("registry.json"), wk_bytes).unwrap();
    std::fs::write(tamper_keyid.join("registry.json.sig"), wk_sig).unwrap();
    assert_eq!(
        Command::new(pack_bin_path())
            .args(["verify", "--dir"])
            .arg(&tamper_keyid)
            .args(["--pubkey", &pub_spec])
            .output()
            .unwrap()
            .status
            .code(),
        Some(36)
    );

    let tamper_zip = work.path().join("tamper-zip");
    copy_dir(&tamper_zip);
    let first_id = plugins_arr[0]["id"].as_str().unwrap();
    let first_ver = plugins_arr[0]["version"].as_str().unwrap();
    let first_zip = tamper_zip.join(format!("{first_id}-{first_ver}.zip"));
    let mut zbytes = std::fs::read(&first_zip).unwrap();
    let last = zbytes.len() - 1;
    zbytes[last] ^= 0xff;
    std::fs::write(&first_zip, zbytes).unwrap();
    assert_eq!(
        Command::new(pack_bin_path())
            .args(["verify", "--dir"])
            .arg(&tamper_zip)
            .args(["--pubkey", &pub_spec])
            .output()
            .unwrap()
            .status
            .code(),
        Some(36)
    );

    // 8. Bad plugin manifest and corrupt private key leave zero registry.json.sig behind.
    let bad_plugins = work.path().join("bad-plugins");
    let bad_p = bad_plugins.join("badplug");
    std::fs::create_dir_all(&bad_p).unwrap();
    std::fs::write(
        bad_p.join("plugin.js"),
        "export async function match(){return null;}",
    )
    .unwrap();
    std::fs::write(
        bad_p.join("manifest.json"),
        json!({
            "id": "badplug",
            "name": "Bad",
            "version": "1.0.0",
            "apiVersion": 1,
            "allowedDomains": ["example.com"],
            "allowedAuthDomains": [],
            "authMethods": ["none"],
            "credentialBinding": { "mode": "none" },
            "capabilities": [],
            "sha256": "A".repeat(64)
        })
        .to_string(),
    )
    .unwrap();
    let bad_out = work.path().join("bad-out");
    let bad_build = Command::new(pack_bin_path())
        .args(["build", "--plugins-dir"])
        .arg(&bad_plugins)
        .args(["--out-dir"])
        .arg(&bad_out)
        .args(["--private-key"])
        .arg(&key_path)
        .args(["--revision", "1", "--base-url", base_primary])
        .output()
        .unwrap();
    assert_eq!(bad_build.status.code(), Some(40));
    assert!(!bad_out.join("loomi-dl/plugins/registry.json.sig").exists());

    let corrupt_key = work.path().join("corrupt.pkcs8");
    std::fs::write(&corrupt_key, "not-valid-base64-!!!").unwrap();
    let bad_key_out = work.path().join("bad-key-out");
    let bad_key_build = Command::new(pack_bin_path())
        .args(["build", "--plugins-dir"])
        .arg(&plugins_dir)
        .args(["--out-dir"])
        .arg(&bad_key_out)
        .args(["--private-key"])
        .arg(&corrupt_key)
        .args(["--revision", "1", "--base-url", base_primary])
        .output()
        .unwrap();
    assert_eq!(bad_key_build.status.code(), Some(13));
    assert!(
        !bad_key_out
            .join("loomi-dl/plugins/registry.json.sig")
            .exists()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_plugins_online_check_and_update_cli_pipe_serve_e2e() {
    loomi_dl_core::init_crypto_provider();
    let work = TempDir::new().unwrap();
    let key_path = work.path().join("update-key.pkcs8");
    let other_key_path = work.path().join("other-key.pkcs8");

    let kg = Command::new(pack_bin_path())
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(kg.status.success());
    let kg_json: Value = serde_json::from_slice(&kg.stdout).unwrap();
    let key_id = kg_json["keyId"].as_str().unwrap().to_string();
    let pub_b64 = kg_json["publicKeyBase64"].as_str().unwrap().to_string();
    let pub_spec = format!("{key_id}:{pub_b64}");
    let kp = load_keypair_from_file(&key_path);

    let okg = Command::new(pack_bin_path())
        .args(["keygen", "--out"])
        .arg(&other_key_path)
        .output()
        .unwrap();
    assert!(okg.status.success());
    let okg_json: Value = serde_json::from_slice(&okg.stdout).unwrap();
    let other_key_id = okg_json["keyId"].as_str().unwrap().to_string();
    let other_kp = load_keypair_from_file(&other_key_path);

    // Start primary (503) and backup (token-protected query string) mock servers.
    let primary = MockServer::start().await;
    let backup = MockServer::start().await;
    let secret_tok = "secret_tok";

    Mock::given(method("GET"))
        .and(path("/loomi-dl/plugins/registry.json"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&primary)
        .await;

    // Build real plugin packages via `loomi-dl-pack build --allow-loopback`.
    let plugins_src = work.path().join("plugins-r2");
    let (baidu_builtin_ver, baidu_new_ver, _) =
        clone_official_plugin_bumped(&plugins_src, "baidu", 1);
    let (_quark_builtin_ver, quark_new_ver, _) =
        clone_official_plugin_bumped(&plugins_src, "quark", 1);
    let (_gofile_builtin_ver, _gofile_same_ver, _) =
        clone_official_plugin_bumped(&plugins_src, "gofile", 0);
    let new_official_js = "export async function match(ctx){ return ctx.url.includes('newoff.example') ? { providerId: 'new_official', shareId: '1' } : null; }";
    write_plugin_dir(
        &plugins_src.join("new_official"),
        "new_official",
        "New Official",
        "1.0.0",
        new_official_js,
        &["newoff.example"],
    );
    let future_js = "export async function match(){ return null; }";
    write_plugin_dir(
        &plugins_src.join("future_plug"),
        "future_plug",
        "Future Plug",
        "2.0.0",
        future_js,
        &["future.example"],
    );

    let site_dir = work.path().join("site");
    let base_url = format!("{}/loomi-dl/plugins", backup.uri());
    let build = Command::new(pack_bin_path())
        .args(["build", "--plugins-dir"])
        .arg(&plugins_src)
        .args(["--out-dir"])
        .arg(&site_dir)
        .args(["--private-key"])
        .arg(&key_path)
        .args([
            "--revision",
            "2",
            "--base-url",
            &base_url,
            "--allow-loopback",
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "loomi-dl-pack build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let bundle_dir = site_dir.join("loomi-dl/plugins");

    // Verify the built loopback bundle via `loomi-dl-pack verify --allow-loopback`.
    let ver_ok = Command::new(pack_bin_path())
        .args(["verify", "--dir"])
        .arg(&site_dir)
        .args(["--pubkey", &pub_spec, "--allow-loopback"])
        .output()
        .unwrap();
    assert!(ver_ok.status.success());

    // Customize registry revision=2 so `future_plug` requires core 99.0.0 (covering all 4 statuses).
    let mut reg_r2: Value =
        serde_json::from_slice(&std::fs::read(bundle_dir.join("registry.json")).unwrap()).unwrap();
    for entry in reg_r2["plugins"].as_array_mut().unwrap() {
        if entry["id"] == "future_plug" {
            entry["minCoreVersion"] = json!("99.0.0");
        }
    }
    let (reg_r2_bytes, sig_r2_text) = sign_raw_registry(&kp, &key_id, &reg_r2);

    let reg_state = Arc::new(Mutex::new((reg_r2_bytes.clone(), sig_r2_text.clone())));
    let reg_state_for_json = reg_state.clone();
    let reg_state_for_sig = reg_state.clone();

    let backup_app = Router::new()
        .route(
            "/loomi-dl/plugins/registry.json",
            get(
                move |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| {
                    let st = reg_state_for_json.clone();
                    async move {
                        if q.get("token").map(String::as_str) != Some("secret_tok") {
                            return (StatusCode::FORBIDDEN, Body::from("missing token"))
                                .into_response();
                        }
                        let (bytes, _) = st.lock().unwrap().clone();
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            bytes,
                        )
                            .into_response()
                    }
                },
            ),
        )
        .route(
            "/loomi-dl/plugins/registry.json.sig",
            get(
                move |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| {
                    let st = reg_state_for_sig.clone();
                    async move {
                        if q.get("token").map(String::as_str) != Some("secret_tok") {
                            return (StatusCode::FORBIDDEN, Body::from("missing token"))
                                .into_response();
                        }
                        let (_, sig) = st.lock().unwrap().clone();
                        (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain")], sig)
                            .into_response()
                    }
                },
            ),
        );
    // Mount static zip files from bundle_dir on wiremock backup and serve registry via axum router.
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_srv = tokio::spawn(async move {
        let _ = axum::serve(reg_listener, backup_app).await;
    });

    for entry in reg_r2["plugins"].as_array().unwrap() {
        let fname = format!(
            "{}-{}.zip",
            entry["id"].as_str().unwrap(),
            entry["version"].as_str().unwrap()
        );
        let zbytes = std::fs::read(bundle_dir.join(&fname)).unwrap();
        Mock::given(method("GET"))
            .and(path(format!("/loomi-dl/plugins/{fname}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(zbytes)
                    .insert_header("content-type", "application/zip"),
            )
            .mount(&backup)
            .await;
    }

    let primary_url = format!("{}/loomi-dl/plugins/registry.json", primary.uri());
    let backup_url_with_tok =
        format!("http://{reg_addr}/loomi-dl/plugins/registry.json?token={secret_tok}");
    let backup_url_redacted = format!("http://{reg_addr}/loomi-dl/plugins/registry.json");

    // --- AC-6: Empty dir CLI check-updates (zero writes + primary->backup fallback + query redaction) ---
    let empty_dir = work.path().join("empty-check");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let cli_check = Command::new(bin_path())
        .args(["plugins", "check-updates", "--data-dir"])
        .arg(&empty_dir)
        .args([
            "--registry-url",
            &primary_url,
            "--registry-url",
            &backup_url_with_tok,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .env_remove("LOOMI_DL_PLUGIN_REGISTRY_URLS")
        .output()
        .unwrap();
    assert!(
        cli_check.status.success(),
        "cli check-updates failed: {}",
        String::from_utf8_lossy(&cli_check.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&empty_dir).unwrap().count(),
        0,
        "empty data dir must stay completely untouched after plugins check-updates"
    );
    let cli_check_stdout = String::from_utf8_lossy(&cli_check.stdout);
    let cli_check_stderr = String::from_utf8_lossy(&cli_check.stderr);
    assert!(!cli_check_stdout.contains(secret_tok));
    assert!(!cli_check_stderr.contains(secret_tok));
    let check_json: Value = serde_json::from_str(&cli_check_stdout).unwrap();
    assert_eq!(check_json["registryUrl"], backup_url_redacted);
    assert_eq!(check_json["revision"], 2);
    assert_eq!(check_json["availableCount"], 3); // baidu, quark, new_official
    let status_of = |doc: &Value, id: &str| -> String {
        doc["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap()["status"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(status_of(&check_json, "baidu"), "update_available");
    assert_eq!(status_of(&check_json, "quark"), "update_available");
    assert_eq!(status_of(&check_json, "gofile"), "up_to_date");
    assert_eq!(
        status_of(&check_json, "new_official"),
        "new_official_available"
    );
    assert_eq!(
        status_of(&check_json, "future_plug"),
        "core_upgrade_required"
    );

    // --- AC-6 / AC-9: REST auth, OptApiJson empty body, settings persistence & 4-tier priority ---
    let serve_dir = work.path().join("serve-data");
    let srv = ServeGuard::spawn(
        &serve_dir,
        "e2e-upd-key",
        &pub_spec,
        &["--allow-loopback-downloads"],
    );
    let client = reqwest::Client::new();
    assert_eq!(
        client
            .post(format!("{}/v1/plugins/check-updates", srv.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        client
            .post(format!("{}/v1/plugins/update", srv.base_url))
            .json(&json!({ "all": true }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // Reject >8 URLs (13 -> 400) and non-HTTPS non-loopback URL (20 -> 400).
    let nine_urls: Vec<String> = (0..9)
        .map(|i| format!("https://m{i}.example.com/registry.json"))
        .collect();
    assert_eq!(
        client
            .patch(format!("{}/v1/settings", srv.base_url))
            .bearer_auth(&srv.token)
            .json(&json!({ "pluginRegistryUrls": nine_urls }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        client
            .patch(format!("{}/v1/settings", srv.base_url))
            .bearer_auth(&srv.token)
            .json(&json!({ "pluginRegistryUrls": ["http://example.com/registry.json"] }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    // Persist SQLite settings URLs, then call check-updates with EMPTY body!
    let patch_ok = client
        .patch(format!("{}/v1/settings", srv.base_url))
        .bearer_auth(&srv.token)
        .json(&json!({ "pluginRegistryUrls": [primary_url, backup_url_with_tok] }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_ok.status().as_u16(), 200);
    let rest_check_empty = client
        .post(format!("{}/v1/plugins/check-updates", srv.base_url))
        .bearer_auth(&srv.token)
        .send()
        .await
        .unwrap();
    assert_eq!(rest_check_empty.status().as_u16(), 200);
    let rest_check_text = rest_check_empty.text().await.unwrap();
    assert!(!rest_check_text.contains(secret_tok));
    let rest_check_json: Value = serde_json::from_str(&rest_check_text).unwrap();
    assert_eq!(rest_check_json["registryUrl"], backup_url_redacted);
    assert_eq!(rest_check_json["availableCount"], 3);

    // Explicit request URL overrides SQLite setting (tier 1 > tier 3).
    let rest_check_override = client
        .post(format!("{}/v1/plugins/check-updates", srv.base_url))
        .bearer_auth(&srv.token)
        .json(&json!({ "registryUrls": [backup_url_with_tok] }))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_check_override.status().as_u16(), 200);
    let rest_upd_skip = client
        .post(format!("{}/v1/plugins/update", srv.base_url))
        .bearer_auth(&srv.token)
        .json(&json!({ "pluginIds": ["gofile"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_upd_skip.status().as_u16(), 200);
    let rest_upd_skip_json: Value = rest_upd_skip.json().await.unwrap();
    assert_eq!(rest_upd_skip_json["skipped"], json!(["gofile"]));

    // Empty array resets pluginRegistryUrls to default.
    let reset_resp = client
        .patch(format!("{}/v1/settings", srv.base_url))
        .bearer_auth(&srv.token)
        .json(&json!({ "pluginRegistryUrls": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_resp.status().as_u16(), 200);
    let reset_json: Value = reset_resp.json().await.unwrap();
    assert_eq!(
        reset_json["pluginRegistryUrls"],
        json!(loomi_dl_core::config::DEFAULT_PLUGIN_REGISTRY_URLS)
    );
    drop(srv);

    // --- AC-8: CLI parameter mutual exclusion (exit 13), --all preserving disabled, rollback, explicit new install, no-downgrade ---
    let data_dir = work.path().join("main-data");
    assert_eq!(
        Command::new(bin_path())
            .args(["plugins", "update", "--data-dir"])
            .arg(&data_dir)
            .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(13)
    );
    assert_eq!(
        Command::new(bin_path())
            .args(["plugins", "update", "baidu", "--all", "--data-dir"])
            .arg(&data_dir)
            .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
            .output()
            .unwrap()
            .status
            .code(),
        Some(13)
    );

    // Disable quark first so we can assert `--all` keeps it disabled after upgrading.
    let dis = Command::new(bin_path())
        .args(["plugins", "disable", "quark", "--data-dir"])
        .arg(&data_dir)
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .output()
        .unwrap();
    assert!(dis.status.success());

    let upd_all = Command::new(bin_path())
        .args(["plugins", "update", "--all", "--data-dir"])
        .arg(&data_dir)
        .args([
            "--registry-url",
            &backup_url_with_tok,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .output()
        .unwrap();
    assert!(
        upd_all.status.success(),
        "plugins update --all failed: stdout={} stderr={}",
        String::from_utf8_lossy(&upd_all.stdout),
        String::from_utf8_lossy(&upd_all.stderr)
    );
    let upd_all_out = String::from_utf8_lossy(&upd_all.stdout);
    let upd_all_err = String::from_utf8_lossy(&upd_all.stderr);
    assert!(!upd_all_out.contains(secret_tok));
    assert!(!upd_all_err.contains(secret_tok));
    let upd_all_json: Value = serde_json::from_str(&upd_all_out).unwrap();
    assert_eq!(upd_all_json["registryUrl"], backup_url_redacted);
    assert_eq!(upd_all_json["revision"], 2);
    assert!(upd_all_json["failed"].as_array().unwrap().is_empty());
    let updated_ids: Vec<&str> = upd_all_json["updated"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert!(updated_ids.contains(&"baidu"));
    assert!(updated_ids.contains(&"quark"));
    assert!(!updated_ids.contains(&"new_official"));
    let quark_view = upd_all_json["updated"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "quark")
        .unwrap();
    assert_eq!(quark_view["enabled"], false);
    assert_eq!(quark_view["version"], quark_new_ver);
    let baidu_view = upd_all_json["updated"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "baidu")
        .unwrap();
    assert_eq!(baidu_view["version"], baidu_new_ver);
    assert_eq!(baidu_view["builtinVersion"], baidu_builtin_ver);
    assert!(
        upd_all_json["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "gofile")
    );

    // State file persisted without secret query string.
    let state_path = data_dir.join("plugins").join(".registry-state.json");
    let state_text = std::fs::read_to_string(&state_path).unwrap();
    assert!(!state_text.contains(secret_tok));
    let state_json: Value = serde_json::from_str(&state_text).unwrap();
    assert_eq!(state_json["lastSeenRevision"], 2);
    assert_eq!(state_json["lastRegistryUrl"], backup_url_redacted);

    // Rollback baidu back to builtin version.
    let rb = Command::new(bin_path())
        .args(["plugins", "rollback", "baidu", "--data-dir"])
        .arg(&data_dir)
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .output()
        .unwrap();
    assert!(rb.status.success());
    let rb_json: Value = serde_json::from_slice(&rb.stdout).unwrap();
    assert_eq!(rb_json["version"], baidu_builtin_ver);
    assert_eq!(rb_json["source"], "builtin");

    // Pipe: settings.update + env override (LOOMI_DL_PLUGIN_REGISTRY_URLS) + explicit new install + no-downgrade.
    let mut pipe = PipeSession::spawn(&data_dir, "e2e-upd-key", &["--allow-loopback-downloads"]);
    let pipe_set = pipe.call(
        "s1",
        "settings.update",
        json!({ "pluginRegistryUrls": [backup_url_with_tok] }),
    );
    assert_eq!(pipe_set["ok"], true);
    drop(pipe);

    let mut pipe_cmd = Command::new(bin_path());
    pipe_cmd
        .args(["pipe", "--allow-loopback-downloads", "--data-dir"])
        .arg(&data_dir)
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .env(
            "LOOMI_DL_PLUGIN_REGISTRY_URLS",
            format!("{primary_url},{backup_url_with_tok}"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut pchild = pipe_cmd.spawn().unwrap();
    let mut pin = pchild.stdin.take().unwrap();
    let mut pout = BufReader::new(pchild.stdout.take().unwrap());
    let perr = pchild.stderr.take().unwrap();
    let perr_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let mut r = BufReader::new(perr);
        let _ = std::io::Read::read_to_string(&mut r, &mut s);
        s
    });
    let pguard = ChildGuard::new(pchild);
    let mut line = String::new();
    pout.read_line(&mut line).unwrap(); // ready
    // Check updates via pipe (uses ENV primary->backup over SQLite setting).
    writeln!(
        pin,
        "{}",
        json!({ "id": "c1", "method": "plugins.check_updates", "params": {} })
    )
    .unwrap();
    // Explicit install of `new_official` via pipe.
    writeln!(pin, "{}", json!({ "id": "u1", "method": "plugins.update", "params": { "pluginIds": ["new_official"] } })).unwrap();
    // Re-running quark with same version hits `skipped` (no downgrade).
    writeln!(
        pin,
        "{}",
        json!({ "id": "u2", "method": "plugins.update", "params": { "pluginIds": ["quark"] } })
    )
    .unwrap();
    writeln!(
        pin,
        "{}",
        json!({ "id": "sd", "method": "shutdown", "params": {} })
    )
    .unwrap();
    pin.flush().unwrap();
    let mut replies = HashMap::new();
    loop {
        line.clear();
        if pout.read_line(&mut line).unwrap() == 0 {
            break;
        }
        assert!(
            !line.contains(secret_tok),
            "secret query token leaked to pipe stdout"
        );
        let v: Value = serde_json::from_str(&line).unwrap();
        if let Some(id) = v.get("id").and_then(Value::as_str) {
            replies.insert(id.to_string(), v);
        }
    }
    drop(pin);
    assert!(pguard.wait_success().success());
    let pipe_stderr = perr_thread.join().unwrap();
    assert!(
        !pipe_stderr.contains(secret_tok),
        "secret query token leaked to pipe stderr"
    );
    assert_eq!(replies["c1"]["ok"], true);
    assert_eq!(replies["u1"]["ok"], true);
    assert_eq!(replies["u1"]["data"]["updated"][0]["id"], "new_official");
    assert_eq!(replies["u2"]["ok"], true);
    assert_eq!(replies["u2"]["data"]["skipped"], json!(["quark"]));

    // --- AC-7: Tampered JSON, mismatched keyId, expired, rollback -> 36; corrupt state -> 12 ---
    let bad_scenarios = [
        // 1. Tampered byte
        {
            let mut tampered = reg_r2_bytes.clone();
            tampered[0] = b' ';
            (tampered, sig_r2_text.clone())
        },
        // 2. Untrusted signer
        sign_raw_registry(&other_kp, &other_key_id, &reg_r2),
        // 2b. sig.keyId != registry.keyId
        {
            let mut r = reg_r2.clone();
            r["keyId"] = json!("deadbeefdeadbeef");
            sign_raw_registry(&kp, &key_id, &r)
        },
        // 3. Expired 10 minutes ago
        {
            let mut r = reg_r2.clone();
            r["expiresAt"] =
                json!((chrono::Utc::now() - chrono::Duration::minutes(10)).to_rfc3339());
            sign_raw_registry(&kp, &key_id, &r)
        },
        // 4. Rollback revision 1 < lastSeenRevision 2
        {
            let mut r = reg_r2.clone();
            r["revision"] = json!(1);
            sign_raw_registry(&kp, &key_id, &r)
        },
    ];
    for (idx, payload) in bad_scenarios.into_iter().enumerate() {
        *reg_state.lock().unwrap() = payload;
        let out = Command::new(bin_path())
            .args(["plugins", "check-updates", "--data-dir"])
            .arg(&data_dir)
            .args([
                "--registry-url",
                &backup_url_with_tok,
                "--allow-loopback-downloads",
            ])
            .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
            .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(36),
            "scenario {idx} expected exit 36, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["retryable"], false);
        assert!(!String::from_utf8_lossy(&out.stderr).contains(secret_tok));
    }

    // 5. Corrupt .registry-state.json fails closed with 12 without overwriting file.
    *reg_state.lock().unwrap() = (reg_r2_bytes.clone(), sig_r2_text.clone());
    let corrupt_dir = work.path().join("corrupt-state");
    std::fs::create_dir_all(corrupt_dir.join("plugins")).unwrap();
    let corrupt_state_path = corrupt_dir.join("plugins").join(".registry-state.json");
    std::fs::write(&corrupt_state_path, "{broken").unwrap();
    let corrupt_out = Command::new(bin_path())
        .args(["plugins", "check-updates", "--data-dir"])
        .arg(&corrupt_dir)
        .args([
            "--registry-url",
            &backup_url_with_tok,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .output()
        .unwrap();
    assert_eq!(corrupt_out.status.code(), Some(12));
    assert_eq!(
        std::fs::read_to_string(&corrupt_state_path).unwrap(),
        "{broken"
    );

    // --- AC-8: Partial success (exit 1) & all-failed (exit failed[0].code) ---
    let mut partial_reg = reg_r2.clone();
    partial_reg["revision"] = json!(3);
    for entry in partial_reg["plugins"].as_array_mut().unwrap() {
        if entry["id"] == "new_official" {
            // Point to valid zip URL with mismatched zipSha256.
            entry["zipSha256"] = json!("b".repeat(64));
        }
    }
    *reg_state.lock().unwrap() = sign_raw_registry(&kp, &key_id, &partial_reg);

    // Partial success in a fresh data dir: baidu & quark succeed while new_official fails zip SHA-256 check.
    let partial_dir = work.path().join("partial-data");
    let partial_out = Command::new(bin_path())
        .args([
            "plugins",
            "update",
            "baidu",
            "quark",
            "new_official",
            "--data-dir",
        ])
        .arg(&partial_dir)
        .args([
            "--registry-url",
            &backup_url_with_tok,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .output()
        .unwrap();
    assert_eq!(
        partial_out.status.code(),
        Some(1),
        "expected PARTIAL_SUCCESS(1), stdout={} stderr={}",
        String::from_utf8_lossy(&partial_out.stdout),
        String::from_utf8_lossy(&partial_out.stderr)
    );
    let partial_json: Value = serde_json::from_slice(&partial_out.stdout).unwrap();
    assert_eq!(partial_json["updated"].as_array().unwrap().len(), 2);
    assert_eq!(partial_json["failed"].as_array().unwrap().len(), 1);
    assert_eq!(partial_json["failed"][0]["code"], "INTEGRITY_CHECK_FAILED");
    assert!(
        !std::fs::read_dir(partial_dir.join("plugins"))
            .unwrap()
            .any(|e| {
                e.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".download-")
            }),
        "temporary download archive must be cleaned up on integrity failure"
    );

    // All failed (corrupted zip) -> stdout still emits JSON, exits 36.
    let all_fail_out = Command::new(bin_path())
        .args(["plugins", "update", "new_official", "--data-dir"])
        .arg(&partial_dir)
        .args([
            "--registry-url",
            &backup_url_with_tok,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .output()
        .unwrap();
    assert_eq!(all_fail_out.status.code(), Some(36));
    let all_fail_json: Value = serde_json::from_slice(&all_fail_out.stdout).unwrap();
    assert!(all_fail_json["updated"].as_array().unwrap().is_empty());
    assert!(all_fail_json["skipped"].as_array().unwrap().is_empty());
    assert_eq!(all_fail_json["failed"][0]["code"], "INTEGRITY_CHECK_FAILED");

    // All failed (core_upgrade_required) -> stdout JSON, exits 40.
    let core_fail_out = Command::new(bin_path())
        .args(["plugins", "update", "future_plug", "--data-dir"])
        .arg(&partial_dir)
        .args([
            "--registry-url",
            &backup_url_with_tok,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_MASTER_KEY", "e2e-upd-key")
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .output()
        .unwrap();
    assert_eq!(core_fail_out.status.code(), Some(40));
    let core_fail_json: Value = serde_json::from_slice(&core_fail_out.stdout).unwrap();
    assert_eq!(
        core_fail_json["failed"][0]["code"],
        "PLUGIN_MANIFEST_INVALID"
    );

    reg_srv.abort();
}

#[ignore = "requires prebuilt target/release/loomi-dl.exe via `cargo build --release --locked -p loomi-dl-cli --bin loomi-dl`"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_release_binary_ignores_test_registry_pubkey_env() {
    use base64::Engine;
    use ring::signature::KeyPair;

    loomi_dl_core::init_crypto_provider();
    let release_bin = repo_root()
        .join("target")
        .join("release")
        .join(if cfg!(windows) {
            "loomi-dl.exe"
        } else {
            "loomi-dl"
        });
    assert!(
        release_bin.is_file(),
        "release binary missing at {}; run `cargo build --release --locked -p loomi-dl-cli --bin loomi-dl` first",
        release_bin.display()
    );

    // 1. Version matches workspace Cargo.toml version.
    let ver_out = Command::new(&release_bin)
        .arg("--version")
        .output()
        .expect("failed executing release binary --version");
    assert!(
        ver_out.status.success(),
        "--version failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        format!("loomi-dl {}", env!("CARGO_PKG_VERSION"))
    );

    // 2. Serve a validly signed registry backed by an ephemeral test keypair.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let key_id = loomi_dl_plugin::compute_key_id(kp.public_key().as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
    let pub_spec = format!("{key_id}:{pub_b64}");

    let now = chrono::Utc::now();
    let registry = json!({
        "schemaVersion": 1,
        "revision": 1,
        "generatedAt": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "expiresAt": (now + chrono::Duration::days(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "keyId": key_id,
        "plugins": []
    });
    let (reg_bytes, sig_text) = sign_raw_registry(&kp, &key_id, &registry);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/loomi-dl/plugins/registry.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(reg_bytes)
                .insert_header("content-type", "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/loomi-dl/plugins/registry.json.sig"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(sig_text)
                .insert_header("content-type", "text/plain"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let registry_url = format!("{}/loomi-dl/plugins/registry.json", server.uri());
    let work = TempDir::new().unwrap();
    let empty_dir = work.path().join("empty-release-check");
    std::fs::create_dir_all(&empty_dir).unwrap();

    // 3. Release binary MUST ignore LOOMI_DL_TEST_REGISTRY_PUBKEY and reject with exit 36.
    let out = Command::new(&release_bin)
        .args(["plugins", "check-updates", "--data-dir"])
        .arg(&empty_dir)
        .args([
            "--registry-url",
            &registry_url,
            "--allow-loopback-downloads",
        ])
        .env("LOOMI_DL_TEST_REGISTRY_PUBKEY", &pub_spec)
        .env_remove("LOOMI_DL_PLUGIN_REGISTRY_URLS")
        .output()
        .expect("failed executing release binary plugins check-updates");
    assert_eq!(
        out.status.code(),
        Some(36),
        "release binary must reject test pubkey env with exit 36; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["code"], "INTEGRITY_CHECK_FAILED");
    assert_eq!(err["exitCode"], 36);
    assert_eq!(err["retryable"], false);
    assert_eq!(
        std::fs::read_dir(&empty_dir).unwrap().count(),
        0,
        "empty data dir must stay untouched on read-only check-updates"
    );
}
