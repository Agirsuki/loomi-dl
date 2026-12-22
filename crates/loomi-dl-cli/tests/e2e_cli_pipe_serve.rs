use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use loomi_dl_core::StateDb;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_loomi-dl")
}

/// Ensures every spawned `loomi-dl.exe` child process is killed and reaped even on assertion panic.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child already reaped")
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
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct PipeSession {
    child: ChildGuard,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
    ready_event: Value,
    pending_replies: HashMap<String, Value>,
    stdout_lines: Vec<String>,
    line_buf: String,
}

impl PipeSession {
    fn spawn(mut cmd: Command) -> (Self, Duration) {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = Instant::now();
        let mut child = cmd.spawn().expect("failed spawning loomi-dl pipe");
        let stdin = child.stdin.take().unwrap();
        let stdout_raw = child.stdout.take().unwrap();
        let stderr_raw = child.stderr.take().unwrap();
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_buf_clone = stderr_buf.clone();
        let stderr_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr_raw);
            let mut tmp = String::new();
            while reader.read_line(&mut tmp).unwrap_or(0) > 0 {
                stderr_buf_clone.lock().unwrap().push_str(&tmp);
                tmp.clear();
            }
        });

        let mut stdout = BufReader::new(stdout_raw);
        let mut line_buf = String::new();
        let n = stdout.read_line(&mut line_buf).unwrap();
        assert!(n > 0, "pipe exited before emitting ready event");
        let ready_elapsed = started.elapsed();
        let ready_event: Value =
            serde_json::from_str(&line_buf).expect("ready line must be valid JSON");
        let stdout_lines = vec![line_buf.clone()];

        (
            Self {
                child: ChildGuard::new(child),
                stdin,
                stdout,
                stderr_buf,
                stderr_thread: Some(stderr_thread),
                ready_event,
                pending_replies: HashMap::new(),
                stdout_lines,
                line_buf,
            },
            ready_elapsed,
        )
    }

    fn send_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn call(&mut self, id: &str, method: &str, params: Value) -> Value {
        let req = json!({ "id": id, "method": method, "params": params });
        self.send_raw(&req.to_string());
        self.read_reply(id)
    }

    fn read_reply(&mut self, id: &str) -> Value {
        if let Some(v) = self.pending_replies.remove(id) {
            return v;
        }
        loop {
            self.line_buf.clear();
            let n = self.stdout.read_line(&mut self.line_buf).unwrap();
            assert!(n > 0, "pipe closed before reply '{id}'");
            self.stdout_lines.push(self.line_buf.clone());
            let v: Value =
                serde_json::from_str(&self.line_buf).expect("pipe stdout line must be valid JSON");
            if let Some(rid) = v.get("id").and_then(Value::as_str) {
                if rid == id {
                    return v;
                }
                self.pending_replies.insert(rid.to_string(), v);
            }
        }
    }

    fn shutdown(mut self) -> (Vec<String>, String) {
        let sd = self.call("sd-final", "shutdown", json!({}));
        assert_eq!(sd["data"]["shuttingDown"], true);
        let status = self.child.wait_success();
        assert!(status.success(), "pipe shutdown failed: {status:?}");
        if let Some(t) = self.stderr_thread.take() {
            let _ = t.join();
        }
        let stderr = self.stderr_buf.lock().unwrap().clone();
        (self.stdout_lines, stderr)
    }
}

#[test]
fn test_ac1_zero_arg_guide_and_readonly_empty_dir() {
    // 1. Zero args print bilingual usage guide and exit 0.
    let out = Command::new(bin_path()).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("loomi-dl fetch"));
    assert!(stdout.contains("loomi-dl pipe"));
    assert!(stdout.contains("loomi-dl serve"));

    // 2. Read-only detect/plugins list/accounts list work on a fresh directory without creating files.
    let fresh = TempDir::new().unwrap();
    let d_out = Command::new(bin_path())
        .args(["detect", "https://example.com/a.zip", "--data-dir"])
        .arg(fresh.path())
        .output()
        .unwrap();
    assert!(
        d_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&d_out.stderr)
    );
    let d_json: Value = serde_json::from_slice(&d_out.stdout).unwrap();
    assert_eq!(d_json["items"][0]["kind"], "http");
    assert!(!StateDb::db_path(fresh.path()).exists());
    assert!(!fresh.path().join("engine.lock").exists());
    assert!(
        !fresh.path().join("vault.key.dpapi").exists(),
        "read-only detect must not create vault.key.dpapi"
    );
    assert_eq!(
        std::fs::read_dir(fresh.path()).unwrap().count(),
        0,
        "fresh data dir must remain completely empty after read-only detect"
    );

    let p_out = Command::new(bin_path())
        .args(["plugins", "list", "--data-dir"])
        .arg(fresh.path())
        .output()
        .unwrap();
    assert!(p_out.status.success());
    let p_json: Value = serde_json::from_slice(&p_out.stdout).unwrap();
    assert_eq!(p_json.as_array().unwrap().len(), 13);

    let a_out = Command::new(bin_path())
        .args(["accounts", "list", "--data-dir"])
        .arg(fresh.path())
        .output()
        .unwrap();
    assert!(a_out.status.success());
    assert_eq!(String::from_utf8_lossy(&a_out.stdout).trim(), "[]");

    // 3. `loomi-dl fetch` with zero sources exits 2 (EMPTY_INPUT), not clap 12.
    let empty_fetch = Command::new(bin_path()).args(["fetch"]).output().unwrap();
    assert_eq!(
        empty_fetch.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&empty_fetch.stderr)
    );
}

#[tokio::test]
async fn test_ac1_config_priority_all_four_keys() {
    let root = TempDir::new().unwrap();
    let db_data = root.path().join("db-data");
    let env_data = root.path().join("env-data");
    let cli_data = root.path().join("cli-data");
    let db_dl = root.path().join("db-dl");
    let env_dl = root.path().join("env-dl");
    let cli_dl = root.path().join("cli-dl");
    let save_dl = root.path().join("save-dl");
    let db_ff = root.path().join("db-ffmpeg.exe");
    let env_ff = root.path().join("env-ffmpeg.exe");
    let cli_ff = root.path().join("cli-ffmpeg.exe");

    // 1. Persist DB values for proxy, download_dir, and ffmpeg_path in db_data.
    {
        let mut cmd = Command::new(bin_path());
        cmd.args(["pipe", "--data-dir"])
            .arg(&db_data)
            .env("LOOMI_DL_MASTER_KEY", "e2e-cfg-key")
            .env_remove("LOOMI_DL_DATA_DIR")
            .env_remove("LOOMI_DL_DOWNLOAD_DIR")
            .env_remove("LOOMI_DL_FFMPEG")
            .env_remove("LOOMI_DL_PROXY");
        let (mut pipe, _) = PipeSession::spawn(cmd);
        let upd = pipe.call(
            "u1",
            "settings.update",
            json!({
                "proxy": "http://127.0.0.1:8111",
                "downloadDir": db_dl.to_string_lossy(),
                "ffmpegPath": db_ff.to_string_lossy(),
            }),
        );
        assert_eq!(upd["ok"], true, "settings.update failed: {upd}");
        let got = pipe.call("g1", "settings.get", json!({}));
        assert_eq!(got["data"]["proxy"], "http://127.0.0.1:8111");
        assert_eq!(got["data"]["downloadDir"], db_dl.to_string_lossy().as_ref());
        assert_eq!(got["data"]["ffmpegPath"], db_ff.to_string_lossy().as_ref());
        pipe.shutdown();
    }

    // 2. LOOMI_DL_* env overrides DB values (proxy, download_dir, ffmpeg_path).
    {
        let mut cmd = Command::new(bin_path());
        cmd.args(["pipe", "--data-dir"])
            .arg(&db_data)
            .env("LOOMI_DL_MASTER_KEY", "e2e-cfg-key")
            .env("LOOMI_DL_PROXY", "http://127.0.0.1:8222")
            .env("LOOMI_DL_DOWNLOAD_DIR", &env_dl)
            .env("LOOMI_DL_FFMPEG", &env_ff);
        let (mut pipe, _) = PipeSession::spawn(cmd);
        let got = pipe.call("g2", "settings.get", json!({}));
        assert_eq!(got["data"]["proxy"], "http://127.0.0.1:8222");
        assert_eq!(
            got["data"]["downloadDir"],
            env_dl.to_string_lossy().as_ref()
        );
        assert_eq!(got["data"]["ffmpegPath"], env_ff.to_string_lossy().as_ref());
        pipe.shutdown();
    }

    // 3. CLI flags override both LOOMI_DL_* env and DB values across all 4 keys (including data_dir).
    {
        let mut cmd = Command::new(bin_path());
        cmd.args(["pipe", "--data-dir"])
            .arg(&cli_data)
            .args(["--proxy", "http://127.0.0.1:8333"])
            .args(["--download-dir"])
            .arg(&cli_dl)
            .args(["--ffmpeg-path"])
            .arg(&cli_ff)
            .env("LOOMI_DL_MASTER_KEY", "e2e-cfg-key")
            .env("LOOMI_DL_DATA_DIR", &env_data)
            .env("LOOMI_DL_PROXY", "http://127.0.0.1:8222")
            .env("LOOMI_DL_DOWNLOAD_DIR", &env_dl)
            .env("LOOMI_DL_FFMPEG", &env_ff);
        let (mut pipe, _) = PipeSession::spawn(cmd);
        assert_eq!(
            pipe.ready_event["data"]["dataDir"],
            cli_data.to_string_lossy().as_ref()
        );
        assert!(
            !env_data.exists(),
            "CLI --data-dir must take precedence over LOOMI_DL_DATA_DIR"
        );
        let got = pipe.call("g3", "settings.get", json!({}));
        assert_eq!(got["data"]["proxy"], "http://127.0.0.1:8333");
        assert_eq!(
            got["data"]["downloadDir"],
            cli_dl.to_string_lossy().as_ref()
        );
        assert_eq!(got["data"]["ffmpegPath"], cli_ff.to_string_lossy().as_ref());
        pipe.shutdown();
    }

    // 4. LOOMI_DL_DATA_DIR is used when CLI --data-dir is omitted.
    {
        let mut cmd = Command::new(bin_path());
        cmd.args(["pipe"])
            .env("LOOMI_DL_MASTER_KEY", "e2e-cfg-key")
            .env("LOOMI_DL_DATA_DIR", &env_data)
            .env_remove("LOOMI_DL_PROXY")
            .env_remove("LOOMI_DL_DOWNLOAD_DIR")
            .env_remove("LOOMI_DL_FFMPEG");
        let (pipe, _) = PipeSession::spawn(cmd);
        assert_eq!(
            pipe.ready_event["data"]["dataDir"],
            env_data.to_string_lossy().as_ref()
        );
        assert!(StateDb::db_path(&env_data).exists());
        pipe.shutdown();
    }

    // 5. `fetch --save-dir` overrides `--download-dir`, `LOOMI_DL_DOWNLOAD_DIR`, and DB setting.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/savedir.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "4")
                .set_body_bytes(b"DATA".to_vec()),
        )
        .mount(&server)
        .await;
    let fetch_out = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/savedir.bin", server.uri()),
            "--allow-loopback-downloads",
            "--proxy",
            "direct",
            "--data-dir",
        ])
        .arg(&db_data)
        .args(["--download-dir"])
        .arg(&cli_dl)
        .args(["--save-dir"])
        .arg(&save_dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-cfg-key")
        .env("LOOMI_DL_DOWNLOAD_DIR", &env_dl)
        .output()
        .unwrap();
    assert!(
        fetch_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fetch_out.stderr)
    );
    assert!(save_dl.join("savedir.bin").exists());
    assert!(!cli_dl.join("savedir.bin").exists());
    assert!(!env_dl.join("savedir.bin").exists());
}

#[test]
fn test_ac1_pipe_ready_under_1s_lock_isolation_and_shutdown_5s() {
    // Warm OS page cache / binary loader once with read-only help call.
    let _ = Command::new(bin_path()).arg("--version").output().unwrap();

    let dir = TempDir::new().unwrap();
    let mut cmd = Command::new(bin_path());
    cmd.args(["pipe", "--data-dir"])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-pipe-key");
    let (mut pipe, ready_elapsed) = PipeSession::spawn(cmd);

    assert_eq!(pipe.ready_event["event"], "ready");
    assert_eq!(pipe.ready_event["data"]["apiVersion"], 1);
    assert_eq!(pipe.ready_event["data"]["pluginsCount"], 13);
    assert!(
        ready_elapsed < Duration::from_secs(1),
        "pipe ready took {ready_elapsed:?}, expected < 1s"
    );

    // Second writer targeting same --data-dir fails with DATA_DIR_LOCKED(11).
    let second = Command::new(bin_path())
        .args(["fetch", "https://example.com/x.bin", "--data-dir"])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-pipe-key")
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(11));

    // Read-only CLI succeeds while pipe holds engine.lock.
    let ro_list = Command::new(bin_path())
        .args(["accounts", "list", "--data-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(ro_list.status.success());

    let pong = pipe.call("1", "ping", json!({}));
    assert_eq!(pong["ok"], true);
    assert_eq!(pong["data"]["pong"], true);

    let sd_start = Instant::now();
    let _ = pipe.shutdown();
    assert!(
        sd_start.elapsed() < Duration::from_secs(5),
        "shutdown took {:?}, expected < 5s",
        sd_start.elapsed()
    );

    // Lock must be released cleanly.
    let _lock = loomi_dl_core::DataDirLock::acquire(dir.path()).unwrap();
}

#[tokio::test]
async fn test_ac1_stdout_json_isolation_with_verbose_and_debug_logs() {
    let dir = TempDir::new().unwrap();
    let dl = dir.path().join("dl");
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/iso.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "12")
                .set_body_bytes(b"JSON_ONLY_OK".to_vec()),
        )
        .mount(&server)
        .await;

    // 1. `pipe --verbose` with `RUST_LOG=debug`: every stdout line is valid JSON.
    let mut pipe_cmd = Command::new(bin_path());
    pipe_cmd
        .args(["pipe", "--verbose", "--data-dir"])
        .arg(&dir.path().join("pipe-data"))
        .env("LOOMI_DL_MASTER_KEY", "e2e-iso-key")
        .env("RUST_LOG", "debug");
    let (mut pipe, _) = PipeSession::spawn(pipe_cmd);
    let _ = pipe.call("p1", "ping", json!({}));
    let _ = pipe.call(
        "d1",
        "detect",
        json!({ "text": "https://example.com/a.bin" }),
    );
    let (stdout_lines, _pipe_stderr) = pipe.shutdown();
    assert!(!stdout_lines.is_empty());
    for line in stdout_lines {
        let trimmed = line.trim();
        assert!(!trimmed.is_empty(), "unexpected blank line on pipe stdout");
        let parsed: Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|e| panic!("non-JSON leaked into pipe stdout ({e}): {trimmed}"));
        assert!(parsed.is_object());
    }

    // 2. `detect --verbose` with `RUST_LOG=debug`: stdout is valid JSON only.
    let det_out = Command::new(bin_path())
        .args([
            "detect",
            "--verbose",
            "https://example.com/file.zip",
            "--data-dir",
        ])
        .arg(dir.path().join("det-data"))
        .env("RUST_LOG", "debug")
        .output()
        .unwrap();
    assert!(det_out.status.success());
    let det_stdout = String::from_utf8_lossy(&det_out.stdout);
    let _: Value =
        serde_json::from_str(&det_stdout).expect("detect --verbose stdout must be pure JSON");

    // 3. `fetch --verbose` with `RUST_LOG=debug`: stdout is pure JSON, progress logs go to stderr.
    let fetch_out = Command::new(bin_path())
        .args([
            "fetch",
            "--verbose",
            &format!("{}/iso.bin", server.uri()),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path().join("fetch-data"))
        .args(["--save-dir"])
        .arg(&dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-iso-key")
        .env("RUST_LOG", "debug")
        .output()
        .unwrap();
    assert!(fetch_out.status.success());
    let fetch_stdout = String::from_utf8_lossy(&fetch_out.stdout);
    let fetch_stderr = String::from_utf8_lossy(&fetch_out.stderr);
    let fetch_json: Value =
        serde_json::from_str(&fetch_stdout).expect("fetch --verbose stdout must be pure JSON");
    assert_eq!(fetch_json["succeeded"].as_array().unwrap().len(), 1);
    assert!(
        !fetch_stderr.trim().is_empty(),
        "expected diagnostic/verbose logs on stderr"
    );
}

#[test]
fn test_ac1_pipe_strict_validation_invalid_argument_13() {
    let dir = TempDir::new().unwrap();
    let mut cmd = Command::new(bin_path());
    cmd.args(["pipe", "--data-dir"])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-pipe-val-key");
    let (mut pipe, _) = PipeSession::spawn(cmd);

    // Malformed JSON and empty id both emit id="" with INVALID_ARGUMENT(13).
    pipe.send_raw("{not-json");
    let mut bad_json_line = String::new();
    pipe.stdout.read_line(&mut bad_json_line).unwrap();
    let bad_json: Value = serde_json::from_str(&bad_json_line).unwrap();
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(bad_json["error"]["exitCode"], 13);

    pipe.send_raw(r#"{"id":"","method":"ping","params":{}}"#);
    let mut empty_id_line = String::new();
    pipe.stdout.read_line(&mut empty_id_line).unwrap();
    let empty_id: Value = serde_json::from_str(&empty_id_line).unwrap();
    assert_eq!(empty_id["ok"], false);
    assert_eq!(empty_id["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(empty_id["error"]["exitCode"], 13);

    // Non-object params: 123 and []
    for (rid, raw_params) in [("p-num", "123"), ("p-arr", "[]")] {
        pipe.send_raw(&format!(
            r#"{{"id":"{rid}","method":"ping","params":{raw_params}}}"#
        ));
        let resp = pipe.read_reply(rid);
        assert_eq!(resp["ok"], false, "expected error for params={raw_params}");
        assert_eq!(resp["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(resp["error"]["exitCode"], 13);
    }

    // Batch taskIds containing blank/whitespace elements must return INVALID_ARGUMENT(13).
    for (rid, method, ids) in [
        ("b-pause", "tasks.pause", json!(["t1", "   "])),
        ("b-resume", "tasks.resume", json!(["t1", ""])),
        ("b-cancel", "tasks.cancel", json!(["  "])),
    ] {
        let resp = pipe.call(rid, method, json!({ "taskIds": ids }));
        assert_eq!(resp["ok"], false, "expected error for {method}: {resp}");
        assert_eq!(resp["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(resp["error"]["exitCode"], 13);
    }

    pipe.shutdown();
}

#[tokio::test]
async fn test_ac1_serve_auth_openapi_sse_and_strict_validation() {
    let dir = TempDir::new().unwrap();

    // Non-loopback host without --token MUST fail immediately with exit code 12.
    let bad = Command::new(bin_path())
        .args(["serve", "--host", "0.0.0.0", "--data-dir"])
        .arg(dir.path())
        .env_remove("LOOMI_DL_TOKEN")
        .env("LOOMI_DL_MASTER_KEY", "e2e-serve-key")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(12));

    let mut child = ChildGuard::new(
        Command::new(bin_path())
            .args(["serve", "--port", "0", "--data-dir"])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "e2e-serve-key")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let stdout = child.as_mut().stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut hs_line = String::new();
    reader.read_line(&mut hs_line).unwrap();
    let hs: Value = serde_json::from_str(&hs_line).unwrap();
    let base_url = hs["url"].as_str().unwrap().to_string();
    let token = hs["token"].as_str().unwrap().to_string();
    assert!(base_url.starts_with("http://127.0.0.1:"));
    assert!(token.len() >= 32);

    loomi_dl_core::init_crypto_provider();
    let client = reqwest::Client::new();

    // /v1/health is unauthenticated.
    let h: Value = client
        .get(format!("{base_url}/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h["status"], "ok");
    assert_eq!(h["apiVersion"], 1);

    // /v1/tasks without token -> 401; mixed-case bearer -> 200; wrong token -> 401.
    assert_eq!(
        client
            .get(format!("{base_url}/v1/tasks"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        client
            .get(format!("{base_url}/v1/tasks"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("  bEaReR   {token}")
            )
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .get(format!("{base_url}/v1/tasks"))
            .header(reqwest::header::AUTHORIZATION, "BEARER definitely-wrong")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // /v1/openapi.json matches docs/protocol/openapi.json byte-for-byte.
    let openapi_resp = client
        .get(format!("{base_url}/v1/openapi.json"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(openapi_resp.status().as_u16(), 200);
    let ct = openapi_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("application/json"),
        "unexpected OpenAPI content-type: {ct}"
    );
    let live_bytes = openapi_resp.bytes().await.unwrap();
    let live_doc: Value = serde_json::from_slice(&live_bytes).unwrap();
    assert_eq!(live_doc["paths"].as_object().unwrap().len(), 48);
    assert_eq!(live_doc["info"]["version"], env!("CARGO_PKG_VERSION"));
    for (p, item) in live_doc["paths"].as_object().unwrap() {
        for (verb, op) in item.as_object().unwrap() {
            let responses = op["responses"].as_object().expect("responses object");
            let ok_resp = responses
                .get("200")
                .or_else(|| responses.get("201"))
                .expect("200 or 201 response");
            assert!(
                ok_resp.get("content").is_some(),
                "OpenAPI {verb} {p} success response missing content schema"
            );
            if p != "/v1/health" {
                assert!(op.get("security").is_some());
                assert!(responses.contains_key("401"));
            }
        }
    }
    let disk_doc_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol/openapi.json");
    let disk_bytes = std::fs::read(&disk_doc_path).unwrap();
    let printed = Command::new(bin_path())
        .arg("--print-openapi")
        .output()
        .unwrap();
    assert!(printed.status.success());
    assert!(
        printed.stdout == disk_bytes,
        "CLI schema differs from checked-in OpenAPI"
    );
    assert_eq!(
        live_bytes.as_ref(),
        disk_bytes.as_slice(),
        "GET /v1/openapi.json must match docs/protocol/openapi.json byte-for-byte"
    );
    let disk_doc: Value = serde_json::from_slice(&disk_bytes).unwrap();
    assert_eq!(live_doc, disk_doc);

    // Strict HTTP REST 400 (INVALID_ARGUMENT=13) checks, including non-JSON Content-Type,
    // non-object JSON array body, and empty query string `?providerId=`.
    let bad_requests = vec![
        client
            .get(format!("{base_url}/v1/tasks?limit=abc"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap(),
        client
            .get(format!("{base_url}/v1/tasks?status=bogus"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap(),
        client
            .delete(format!("{base_url}/v1/tasks/t1?deleteFiles=maybe"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap(),
        client
            .post(format!("{base_url}/v1/tasks/t1/staging-confirm"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap(),
        client
            .patch(format!("{base_url}/v1/plugins/baidu"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap(),
        client
            .patch(format!("{base_url}/v1/accounts/a1/staging-policy"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap(),
        client
            .patch(format!("{base_url}/v1/tasks/t1/bt-files"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap(),
        client
            .post(format!("{base_url}/v1/tasks/batch/pause"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap(),
        client
            .post(format!("{base_url}/v1/streams/inspect"))
            .bearer_auth(&token)
            .json(&json!({ "url": "https://example.com/a.m3u8", "headers": "bad" }))
            .send()
            .await
            .unwrap(),
        client
            .post(format!("{base_url}/v1/bt/inspect"))
            .bearer_auth(&token)
            .json(&json!({ "url": "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567", "torrentFilePath": "x.torrent" }))
            .send()
            .await
            .unwrap(),
        client
            .get(format!("{base_url}/v1/staging-notices?status=invalid_state"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap(),
        // Non-JSON Content-Type
        client
            .post(format!("{base_url}/v1/detect"))
            .bearer_auth(&token)
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body(r#"{"text":"https://example.com/a.zip"}"#)
            .send()
            .await
            .unwrap(),
        // Non-object JSON body [1,2,3]
        client
            .post(format!("{base_url}/v1/tasks"))
            .bearer_auth(&token)
            .json(&json!([1, 2, 3]))
            .send()
            .await
            .unwrap(),
        client
            .post(format!("{base_url}/v1/detect"))
            .bearer_auth(&token)
            .json(&json!([1, 2, 3]))
            .send()
            .await
            .unwrap(),
        // Empty query param `?providerId=`
        client
            .get(format!("{base_url}/v1/accounts?providerId="))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap(),
        client
            .get(format!("{base_url}/v1/staging-notices?providerId="))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap(),
    ];
    for resp in bad_requests {
        let url = resp.url().to_string();
        assert_eq!(resp.status().as_u16(), 400, "expected 400 for {url}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "INVALID_ARGUMENT", "url={url}");
        assert_eq!(body["error"]["exitCode"], 13, "url={url}");
    }

    // /v1/events returns text/event-stream and emits real event:/data: frames on task lifecycle.
    let mut sse_resp = client
        .get(format!("{base_url}/v1/events"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert!(
        sse_resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("text/event-stream")
    );
    let create_req = client
        .post(format!("{base_url}/v1/tasks"))
        .bearer_auth(&token)
        .json(&json!({ "url": "https://pan.quark.cn/s/sse123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_req.status().as_u16(), 201);
    let chunk = tokio::time::timeout(Duration::from_secs(5), sse_resp.chunk())
        .await
        .expect("SSE frame timeout")
        .unwrap()
        .expect("SSE chunk");
    let sse_text = String::from_utf8_lossy(&chunk);
    let event_name = sse_text
        .lines()
        .find_map(|line| line.strip_prefix("event:"))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .expect("SSE frame must contain event:");
    let data_json: Value = sse_text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .filter(|data| !data.is_empty())
        .map(serde_json::from_str)
        .transpose()
        .expect("SSE data must be valid JSON")
        .expect("SSE frame must contain data:");
    assert_eq!(event_name, "task_updated");
    assert!(data_json["task"]["id"].is_string());

    let tasks: Value = client
        .get(format!("{base_url}/v1/tasks?limit=50"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(tasks["items"].is_array());
}

#[test]
fn test_ac2_detect_500_all_protocols_under_500ms_and_archive_password_guard() {
    let dir = TempDir::new().unwrap();
    let mut lines = Vec::with_capacity(502);
    for i in 0..482 {
        lines.push(format!("https://cdn.example.com/item-{i}.bin"));
    }
    lines.push("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=demo".to_string());
    lines.push("https://cdn.example.com/movie.m3u8".to_string());
    lines.push("https://cdn.example.com/stream.mpd".to_string());
    lines.push("https://pan.baidu.com/s/1abc 提取码: xy89 解压密码: zz11".to_string());
    lines.push("https://pan.quark.cn/s/2def".to_string());
    lines.push("https://www.123pan.com/s/3ghi".to_string());
    lines.push("https://mega.nz/file/4jkl#key".to_string());
    lines.push("https://mypikpak.com/s/5mno".to_string());
    lines.push("https://www.115.com/s/6pqr".to_string());
    lines.push("https://pixeldrain.com/u/abc".to_string());
    lines.push("https://gofile.io/d/abc".to_string());
    lines.push("https://mediafire.com/file/test".to_string());
    lines.push("https://buzzheavier.com/abcdef".to_string());
    lines.push("https://drive.uc.cn/s/abc".to_string());
    lines.push("https://lanzoux.com/abc".to_string());
    lines.push("https://alipan.com/s/abc".to_string());
    lines.push("https://pan.xunlei.com/s/abc".to_string());
    lines.push("https://www.ilanzou.com/s/abc".to_string());
    lines.push("ftp://bad.example.com/nope".to_string());
    let batch_text = lines.join("\n");

    // Run offline 500-item detect via pipe to measure pure detection latency (< 500ms).
    let mut cmd = Command::new(bin_path());
    cmd.args(["pipe", "--data-dir"])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-det500-key");
    let (mut pipe, _) = PipeSession::spawn(cmd);

    let t0 = Instant::now();
    let resp = pipe.call("det500", "detect", json!({ "text": batch_text }));
    let elapsed = t0.elapsed();
    assert_eq!(resp["ok"], true);
    assert!(
        elapsed < Duration::from_millis(500),
        "500-link offline detect took {elapsed:?}, expected < 500ms"
    );

    let items = resp["data"]["items"].as_array().unwrap();
    let invalid = resp["data"]["invalid"].as_array().unwrap();
    assert_eq!(items.len(), 500);
    assert_eq!(invalid.len(), 1);

    let find_item = |needle: &str| {
        items
            .iter()
            .find(|i| i["url"].as_str().unwrap_or("").contains(needle))
            .unwrap_or_else(|| panic!("missing detected item containing {needle}"))
    };
    assert_eq!(find_item("item-0.bin")["kind"], "http");
    assert_eq!(find_item("magnet:?xt=")["kind"], "bt");
    assert_eq!(find_item("movie.m3u8")["kind"], "hls");
    assert_eq!(find_item("stream.mpd")["kind"], "dash");
    assert_eq!(
        find_item("ilanzou.com")["reason"],
        "unsupported_provider_ilanzou"
    );
    assert_eq!(find_item("www.115.com")["kind"], "unsupported_host");

    for (needle, provider) in [
        ("pan.baidu.com", "baidu"),
        ("pan.quark.cn", "quark"),
        ("123pan.com", "pan123"),
        ("mega.nz", "mega"),
        ("mypikpak.com", "pikpak"),
        ("pixeldrain.com/u/abc", "pixeldrain"),
        ("gofile.io/d/abc", "gofile"),
        ("mediafire.com/file/test", "mediafire"),
        ("buzzheavier.com/abcdef", "buzzheavier"),
        ("drive.uc.cn/s/abc", "uc"),
        ("lanzoux.com/abc", "lanzou"),
        ("alipan.com/s/abc", "alipan"),
        ("pan.xunlei.com/s/abc", "xunlei"),
    ] {
        let item = find_item(needle);
        assert_eq!(item["kind"], "plugin", "needle={needle}");
        assert_eq!(item["providerId"], provider, "needle={needle}");
    }
    assert_eq!(find_item("pan.baidu.com")["accessCode"], "xy89");

    // Archive extraction passwords must NEVER be misclassified as share access codes.
    let guard_text = [
        "https://pan.baidu.com/s/1guardA 解压密码: 1234",
        "https://pan.baidu.com/s/1guardB 压缩包密码: abcd",
        "https://pan.baidu.com/s/1guardC unzip password: xyz",
        "https://pan.baidu.com/s/1guardD 提取码: real1 解压密码: fake9",
    ]
    .join("\n");
    let guard_resp = pipe.call("guard", "detect", json!({ "text": guard_text }));
    assert_eq!(guard_resp["ok"], true);
    let g_items = guard_resp["data"]["items"].as_array().unwrap();
    assert_eq!(g_items.len(), 4);
    for needle in ["1guardA", "1guardB", "1guardC"] {
        let it = g_items
            .iter()
            .find(|i| i["url"].as_str().unwrap().contains(needle))
            .unwrap();
        assert!(
            it.get("accessCode").is_none() || it["accessCode"].is_null(),
            "{needle} must not mistake archive password for accessCode: {it}"
        );
    }
    let mixed = g_items
        .iter()
        .find(|i| i["url"].as_str().unwrap().contains("1guardD"))
        .unwrap();
    assert_eq!(mixed["accessCode"], "real1");

    pipe.shutdown();
}

#[tokio::test]
async fn test_ac2_detect_probe_mode_and_plugin_disabled() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path("/p"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-type", "text/html"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/p"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>login</html>"),
        )
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/hidden-hls"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/vnd.apple.mpegurl"),
        )
        .mount(&server)
        .await;

    // Without --allow-loopback-downloads, loopback probe is SSRF-blocked.
    let probe_out = Command::new(bin_path())
        .args([
            "detect",
            &format!("{}/p", server.uri()),
            "--probe",
            "--data-dir",
        ])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(probe_out.status.success());
    let p_json: Value = serde_json::from_slice(&probe_out.stdout).unwrap();
    assert_eq!(p_json["invalid"][0]["reason"], "ssrf_blocked");

    // With --allow-loopback-downloads, probe detects HTML landing page & hidden HLS; disabling plugin yields `plugin_disabled`.
    let mut cmd = Command::new(bin_path());
    cmd.args(["pipe", "--allow-loopback-downloads", "--data-dir"])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-detect-key");
    let (mut pipe, _) = PipeSession::spawn(cmd);

    let pr = pipe.call(
        "pr1",
        "detect",
        json!({
            "text": format!("{}/p\n{}/hidden-hls", server.uri(), server.uri()),
            "probe": true
        }),
    );
    let dis = pipe.call(
        "dis",
        "plugins.set_enabled",
        json!({ "id": "baidu", "enabled": false }),
    );
    assert_eq!(dis["ok"], true);
    let dd = pipe.call(
        "dd",
        "detect",
        json!({ "text": "https://pan.baidu.com/s/1abc" }),
    );
    pipe.shutdown();

    let pr_items = pr["data"]["items"].as_array().unwrap();
    let html_item = pr_items
        .iter()
        .find(|i| i["url"].as_str().unwrap().ends_with("/p"))
        .unwrap();
    assert_eq!(html_item["kind"], "unsupported_host");
    assert_eq!(html_item["reason"], "html_landing_page");
    let hls_item = pr_items
        .iter()
        .find(|i| i["url"].as_str().unwrap().ends_with("/hidden-hls"))
        .unwrap();
    assert_eq!(hls_item["kind"], "hls");
    assert_eq!(dd["data"]["items"][0]["reason"], "plugin_disabled");
}

fn browser_test_dir() -> TempDir {
    use sha2::{Digest, Sha256};
    let dir = TempDir::new().unwrap();
    let plugin = dir.path().join("plugins").join("gatefixture");
    std::fs::create_dir_all(&plugin).unwrap();
    let script = r#"
 export function match(req){return req.url.startsWith("https://fixture.example/")?{providerId:"gatefixture",shareId:"s"}:null}
 export function openShare(req){
 if(!req.handoff?.cookies)return {status:"captcha_required",challengeType:"browser_handoff",challengeUrl:"https://fixture.example/check",acceptedHandoffModes:["cookies","direct_url"],hint:"Verify"};
 if(req.handoff.extraHeaders?.["X-Return"]!=="yes")return {__loomiError:true,code:"BAD_ACCESS_CODE",message:"Missing return header"};
 return {shareId:"s",entries:[{entryId:"f",parentId:"",name:"ok.bin",relPath:"ok.bin",isDir:false}]}
 }
 export function planDownload(){return {allowAnonymous:true}}
 export function resolveSource(req){
 if(req.handoff.extraHeaders?.["X-Image"])return {status:"captcha_required",captchaId:"image",imageBase64:"aW1n"};
 return {url:req.handoff.extraHeaders["X-Target"]}}
 "#;
    let manifest = json!({"id":"gatefixture","name":"Fixture","version":"1.0.0","apiVersion":1,"allowedDomains":["fixture.example"],"allowedAuthDomains":[],"authMethods":["none"],"credentialBinding":{"mode":"none"},"capabilities":["direct_download"],"sha256":hex::encode(Sha256::digest(script.as_bytes()))});
    std::fs::write(plugin.join("plugin.js"), script).unwrap();
    std::fs::write(plugin.join("manifest.json"), manifest.to_string()).unwrap();
    dir
}
fn fixture_fetch(dir: &TempDir, extra: &[&str]) -> std::process::Output {
    Command::new(bin_path())
        .args(["fetch", "https://fixture.example/share", "--data-dir"])
        .arg(dir.path())
        .arg("--save-dir")
        .arg(dir.path().join("download"))
        .arg("--allow-loopback-downloads")
        .args(extra)
        .env("LOOMI_DL_MASTER_KEY", "test-fixture-key")
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac3_cli_fetch_browser_handoff_cookie_header_and_empty_guide() {
    let dir = browser_test_dir();
    let guide = Command::new(bin_path())
        .env("LOOMI_DL_DATA_DIR", dir.path())
        .output()
        .unwrap();
    let text = String::from_utf8(guide.stdout).unwrap();
    for cmd in ["plugins list", "accounts list", "--help"] {
        assert!(text.contains(cmd));
    }
    let failed = fixture_fetch(&dir, &[]);
    assert_eq!(
        failed.status.code(),
        Some(23),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let failure: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(
        failure["failed"][0]["challengeUrl"],
        "https://fixture.example/check"
    );
    let image = fixture_fetch(
        &dir,
        &[
            "--cookie",
            "ok=1",
            "--header",
            "X-Return:yes",
            "--header",
            "X-Image:1",
        ],
    );
    assert_eq!(image.status.code(), Some(23));
    let failure: Value = serde_json::from_slice(&image.stdout).unwrap();
    for key in [
        "challengeType",
        "challengeUrl",
        "acceptedHandoffModes",
        "hint",
    ] {
        assert!(failure["failed"][0].get(key).is_none());
    }
    let server = MockServer::start().await;
    Mock::given(path("/file"))
        .and(wiremock::matchers::header(
            "cookie",
            "verified=test; next=value",
        ))
        .and(wiremock::matchers::header("x-return", "yes"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    Mock::given(path("/signed.bin"))
        .and(wiremock::matchers::query_param("sig", "cli-signed-marker"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    Mock::given(path("/never"))
        .respond_with(ResponseTemplate::new(404))
        .expect(0)
        .mount(&server)
        .await;
    let batch = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/signed.bin?sig=cli-signed-marker", server.uri()),
            "https://fixture.example/share",
            &format!("{}/never", server.uri()),
            "--data-dir",
        ])
        .arg(dir.path())
        .arg("--save-dir")
        .arg(dir.path().join("download"))
        .arg("--allow-loopback-downloads")
        .env("LOOMI_DL_MASTER_KEY", "test-fixture-key")
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        batch.status.code(),
        Some(23),
        "{}",
        String::from_utf8_lossy(&batch.stderr)
    );
    let mixed: Value = serde_json::from_slice(&batch.stdout).unwrap();
    assert_eq!(mixed["succeeded"].as_array().unwrap().len(), 1);
    assert_eq!(mixed["failed"][0]["challengeType"], "browser_handoff");
    for bytes in [
        batch.stdout,
        batch.stderr,
        std::fs::read(StateDb::db_path(dir.path())).unwrap(),
    ] {
        assert!(!String::from_utf8_lossy(&bytes).contains("cli-signed-marker"));
    }
    let success = fixture_fetch(
        &dir,
        &[
            "--cookie",
            "verified=test",
            "--header",
            "cOoKiE:verified=shadow; next=value",
            "--header",
            "x-return:no",
            "--header",
            "X-Return:yes",
            "--header",
            &format!("X-Target:{}/file", server.uri()),
        ],
    );
    assert_eq!(
        success.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&success.stdout)
    );
    assert_eq!(
        std::fs::read(dir.path().join("download/ok.bin")).unwrap(),
        b"ok"
    );
    for arg in ["missingcolon", "Key:value\r\nbad"] {
        assert_eq!(
            fixture_fetch(&dir, &["--header", arg]).status.code(),
            Some(13)
        );
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac14_zero_plaintext_secrets_in_logs_errors_and_sqlite() {
    let dir = browser_test_dir();
    let keys = [
        "sig_privkey",
        "refreshToken",
        "accountToken",
        "__pus",
        "__puus",
        "apiKey",
        "cookies",
        "creditKey",
        "directUrl",
    ];
    let values = keys
        .iter()
        .map(|k| format!("private-fixture-{k}-value"))
        .collect::<Vec<_>>();
    let failed = fixture_fetch(&dir, &["--cookie", &format!("session={}", values[6])]);
    assert_eq!(failed.status.code(), Some(46));
    let server = MockServer::start().await;
    let url = server.uri();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unreachable = format!("http://{}/{}/file", closed.local_addr().unwrap(), values[8]);
    drop(closed);
    Mock::given(path(format!("/{}/forbidden", values[8])))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/redirect"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", unreachable.clone()))
        .mount(&server)
        .await;
    let cli = Command::new(bin_path())
        .args(["--verbose", "--data-dir"])
        .arg(dir.path())
        .args(["fetch", "--allow-loopback-downloads", "--save-dir"])
        .arg(dir.path())
        .args([
            format!("{url}/{}/forbidden", values[8]),
            unreachable.clone(),
            format!("{url}/redirect"),
        ])
        .env("RUST_LOG", "debug")
        .env("LOOMI_DL_MASTER_KEY", "test-fixture-key")
        .output()
        .unwrap();
    let summary: Value = serde_json::from_slice(&cli.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&cli.stderr)));
    let failures = summary["failed"].as_array().unwrap();
    assert_eq!(failures.len(), 3);
    assert!(failures[0]["message"].as_str().unwrap().contains("403"));
    assert_eq!(failures[1]["code"], "NETWORK_ERROR_OR_TIMEOUT");
    assert_eq!(failures[2]["code"], "NETWORK_ERROR_OR_TIMEOUT");
    let script = r#"
      export function match(r){return r.url.startsWith("https://secrets.example/")?{providerId:"secretfixture",shareId:"s"}:null}
      export async function loginToken(req){
        const input=JSON.parse(req.tokenInput);
        await host.kv.set("sig_privkey",input.sig_privkey);
        if((await host.kv.get("sig_privkey"))!==input.sig_privkey) throw Error("KV mismatch");
        return {credentials:{accessToken:input.apiKey,refreshToken:input.refreshToken,
            cookies:"accountToken="+input.accountToken+"; __pus="+input.__pus+"; __puus="+input.__puus,expiresAt:1}};
      }
      export async function refreshAuth(){
        const r=await host.http({url:"BASE/refresh",method:"POST",authMode:"refresh_token_inject",jsonBody:{refresh_token:"${HOST_REFRESH_TOKEN}"}});
        return {credentials:JSON.parse(r.bodyText)};
      }
      export async function openShare(req){
        if(req.handoff?.creditKey) {
          const result=await host.http({url:"BASE/credit",authMode:"account_default",headers:{"X-Credit-Key":req.handoff.creditKey}});
          if(result.status!==403)throw Error("credit fixture mismatch");
        }
        return {status:"captcha_required",challengeType:"browser_handoff",
          challengeUrl:"https://secrets.example/check",acceptedHandoffModes:req.handoff?.creditKey?["direct_url"]:["credit_key"]}}
    "#.replace("BASE",&url);
    let plugin = dir.path().join("plugins/secretfixture");
    std::fs::create_dir_all(&plugin).unwrap();
    use sha2::{Digest, Sha256};
    let manifest = json!({"id":"secretfixture","name":"Secret","version":"1.0.0","apiVersion":1,
        "allowedDomains":["secrets.example","127.0.0.1"],"allowedAuthDomains":["127.0.0.1"],
        "authMethods":["token"],"credentialBinding":{"mode":"bearer","protectedCookieNames":["accountToken","__pus","__puus"]},
        "capabilities":["direct_download"],"sha256":hex::encode(Sha256::digest(script.as_bytes()))});
    std::fs::write(plugin.join("manifest.json"), manifest.to_string()).unwrap();
    std::fs::write(plugin.join("plugin.js"), script).unwrap();
    Mock::given(path("/refresh"))
        .and(wiremock::matchers::body_string_contains(&values[1]))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"accessToken":values[5],"refreshToken":format!("{}-rotated",values[1]),
                   "cookies":format!("accountToken={}; __pus={}; __puus={}",values[2],values[3],values[4])}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/credit"))
        .and(wiremock::matchers::header(
            "x-credit-key",
            values[7].clone(),
        ))
        .and(wiremock::matchers::header(
            "authorization",
            format!("Bearer {}", values[5]),
        ))
        .and(wiremock::matchers::header(
            "cookie",
            format!(
                "accountToken={}; __pus={}; __puus={}",
                values[2], values[3], values[4]
            ),
        ))
        .respond_with(ResponseTemplate::new(403))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(path(format!("/download/{}/file", values[8])))
        .and(wiremock::matchers::query_param("sig", values[8].clone()))
        .and(wiremock::matchers::header(
            "cookie",
            format!("session={}", values[6]),
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let mut cmd = Command::new(bin_path());
    cmd.args(["pipe", "--allow-loopback-downloads", "--data-dir"])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "test-fixture-key")
        .env("RUST_LOG", "debug");
    let (mut pipe, _) = PipeSession::spawn(cmd);
    let input: serde_json::Map<_, _> = keys
        .iter()
        .zip(&values)
        .take(6)
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
    let login=pipe.call("login","accounts.login_token",json!({"providerId":"secretfixture","tokenInput":Value::Object(input).to_string(),"label":"secret"}));
    assert_eq!(login["ok"], true, "{login}");
    for (direct, code) in [
        (
            format!("{url}/download/{0}/file?sig={0}", values[8]),
            "UPSTREAM_HTTP_ERROR",
        ),
        (unreachable, "NETWORK_ERROR_OR_TIMEOUT"),
    ] {
        let task=pipe.call("create","tasks.create",json!({"url":"https://secrets.example/share","saveDir":dir.path().join("download"),"accountId":login["data"]["accountId"]}));
        let id = &task["data"]["taskId"];
        let deadline = Instant::now() + Duration::from_secs(8);
        let challenge = loop {
            let caps = pipe.call("caps", "captcha.list", json!({}));
            if let Some(cap) = caps["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["taskId"] == *id)
            {
                break cap["challengeId"].clone();
            }
            assert!(Instant::now() < deadline, "{task}");
            tokio::time::sleep(Duration::from_millis(15)).await;
        };
        let retry = pipe.call(
            "credit",
            "captcha.submit",
            json!({"challengeId":challenge,"creditKey":values[7]}),
        );
        assert_eq!(retry["data"]["status"], "retry", "{retry}");
        let next = &retry["data"]["challenge"]["challengeId"];
        assert_ne!(next, &challenge);
        let accepted = pipe.call(
            "submit",
            "captcha.submit",
            json!({"challengeId":next,"cookies":format!("session={}",values[6]),"directUrl":direct}),
        );
        assert_eq!(accepted["data"]["status"], "accepted", "{accepted}");
        loop {
            let view = pipe.call("view", "tasks.get", json!({"taskId":id}));
            if view["data"]["status"] == "failed" {
                assert_eq!(view["data"]["errorCode"], code);
                break;
            }
            assert!(Instant::now() < deadline, "{view}");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
    let db = StateDb::db_path(dir.path());
    let wal = std::fs::read(db.with_extension("db-wal")).unwrap();
    let (lines, stderr) = pipe.shutdown();
    assert!(lines.iter().any(|line| line.contains("task_updated")));
    for buffer in [
        cli.stdout,
        cli.stderr,
        failed.stdout,
        failed.stderr,
        lines.concat().into_bytes(),
        stderr.into_bytes(),
        wal,
        std::fs::read(db).unwrap(),
    ] {
        for value in &values {
            assert!(!buffer.windows(value.len()).any(|b| b == value.as_bytes()));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round6_html_intent_is_independent_of_safe_output_name() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let body = "<html>document</html>";
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string(body),
        )
        .mount(&server)
        .await;
    let result = Command::new(bin_path())
        .args(["fetch", "--allow-loopback-downloads", "--data-dir"])
        .arg(dir.path())
        .arg("--save-dir")
        .arg(dir.path())
        .args(
            [
                "docs/guide.en.html",
                "guide.zh-CN.html",
                "guide%20(1).html",
                "download/private-capability.html",
                "guide.bin",
            ]
            .map(|path| format!("{}/{path}", server.uri())),
        )
        .env("LOOMI_DL_MASTER_KEY", "html-test-key")
        .output()
        .unwrap();
    let summary: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        summary["succeeded"].as_array().unwrap().len(),
        4,
        "{summary}"
    );
    assert_eq!(summary["failed"].as_array().unwrap().len(), 1);
    assert_eq!(summary["failed"][0]["code"], "FAKE_HTML_PAGE");
    assert!(!dir.path().join("guide.bin").exists());
    for file in [
        "guide.en.html",
        "guide.zh-CN.html",
        "guide (1).html",
        "private-capability.html",
    ] {
        assert_eq!(
            std::fs::read_to_string(dir.path().join(file)).unwrap(),
            body
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_round3_http_path_secret_redirect_and_fetch_resume() {
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let base = server.uri();
    let secret = format!(
        "opaque-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let to = format!("/download/{secret}");
    let private = format!("/dl/{secret}/contents.bin");
    let dotted = "abc.def.ghi";
    let routes = [
        ("/releases/download/v1.2.3/AppSetup.exe", "AppSetup.exe"),
        ("/dl/vdqnwzcfjpkrxmea.zip", "vdqnwzcfjpkrxmea.zip"),
        ("/UserDocumentationGuide.pdf", "UserDocumentationGuide.pdf"),
        (
            "/docs/Report%2C%20March%202026.pdf",
            "Report, March 2026.pdf",
        ),
        ("/notes%20%26%20examples.pdf", "notes & examples.pdf"),
        ("/files/model.safetensors", "model.safetensors"),
        ("/files/model.gguf", "model.gguf"),
        ("/download/abc.def.ghi", dotted),
        ("/README", "README"),
        ("/empty/", "download.bin"),
        ("/invalid%0Dname", "download.bin"),
    ];
    for (route, _) in &routes {
        Mock::given(path(*route))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
    }
    Mock::given(path("/redirect"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", to.clone()))
        .mount(&server)
        .await;
    Mock::given(path(to))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    Mock::given(path(&private))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/archive.zip"))
        .respond_with(ResponseTemplate::new(403))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(path("/archive.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_string("archive"))
        .mount(&server)
        .await;
    let command = |mode: &str| {
        let mut cmd = Command::new(bin_path());
        cmd.args([mode, "--allow-loopback-downloads", "--data-dir"])
            .arg(dir.path())
            .env("LOOMI_DL_MASTER_KEY", "http-test-key");
        cmd
    };
    for (i, (route, expected)) in routes.into_iter().enumerate() {
        let save = dir.path().join(i.to_string());
        let result = command("fetch")
            .arg("--save-dir")
            .arg(&save)
            .arg(format!("{base}{route}"))
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(std::fs::read(save.join(expected)).unwrap(), b"ok");
    }
    let fetch = command("fetch")
        .arg("--save-dir")
        .arg(dir.path())
        .args([format!("{base}/redirect"), format!("{base}/archive.zip")])
        .output()
        .unwrap();
    assert_eq!(fetch.status.code(), Some(1));
    let summary: Value = serde_json::from_slice(&fetch.stdout).unwrap();
    assert_eq!(summary["succeeded"].as_array().unwrap().len(), 1);
    assert_eq!(summary["failed"].as_array().unwrap().len(), 1);
    let (mut pipe, _) = PipeSession::spawn(command("pipe"));
    let failed = pipe.call("list", "tasks.list", json!({"status":"failed"}));
    let id = &failed["data"]["items"][0]["id"];
    assert!(id.is_string(), "{failed}");
    let resume = pipe.call("resume", "tasks.resume", json!({"taskIds":[id]}));
    assert_eq!(resume["ok"], true, "{resume}");
    let created = pipe.call(
        "private",
        "tasks.create",
        json!({"url":format!("{base}{private}"),"saveDir":dir.path()}),
    );
    let other = &created["data"]["taskId"];
    let dotted_task = pipe.call(
        "dotted",
        "tasks.create",
        json!({"url":format!("{base}/download/{dotted}"),"saveDir":dir.path().join("pipe")}),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut terminal = |id: &Value| loop {
        let view = pipe.call("view", "tasks.get", json!({"taskId":id}));
        if matches!(
            view["data"]["status"].as_str(),
            Some("failed" | "completed")
        ) {
            break view;
        }
        assert!(Instant::now() < deadline, "{view}");
        std::thread::sleep(Duration::from_millis(10));
    };
    let archive = terminal(id);
    let forbidden = terminal(other);
    let direct = terminal(&dotted_task["data"]["taskId"]);
    assert_eq!(direct["data"]["status"], "completed");
    assert_eq!(
        std::fs::read(dir.path().join("pipe").join(dotted)).unwrap(),
        b"ok"
    );
    let db = StateDb::db_path(dir.path());
    let wal = std::fs::read(db.with_extension("db-wal")).unwrap();
    let (lines, stderr) = pipe.shutdown();
    assert!(lines.iter().any(|line| line.contains("task_updated")));
    assert_eq!(forbidden["data"]["errorCode"], "UPSTREAM_HTTP_ERROR");
    assert_eq!(
        std::fs::read(summary["succeeded"][0]["absPath"].as_str().unwrap()).unwrap(),
        b"ok"
    );
    let mut leaks = Vec::new();
    for (name, buffer) in [
        ("fetch", fetch.stdout),
        ("stderr", fetch.stderr),
        ("events", lines.concat().into_bytes()),
        ("logs", stderr.into_bytes()),
        ("WAL", wal),
        ("DB", std::fs::read(db).unwrap()),
    ] {
        if buffer.windows(secret.len()).any(|w| w == secret.as_bytes()) {
            leaks.push(name);
        }
    }
    assert!(
        leaks.is_empty() && archive["data"]["status"] == "completed",
        "leaks={leaks:?}, resumed={}",
        archive["data"]["status"]
    );
    assert_eq!(
        std::fs::read(dir.path().join("archive.zip")).unwrap(),
        b"archive"
    );
    assert_eq!(std::fs::read(dir.path().join("redirect")).unwrap(), b"ok");
    assert!(!dir.path().join(secret).exists());
}
