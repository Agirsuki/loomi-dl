use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use librqbit::spawn_utils::BlockingSpawner;
use librqbit::{CreateTorrentOptions, create_torrent};
use loomi_dl_core::StateDb;
use loomi_dl_core::bt_engine::{BtAddRequest, BtEngine, BtEngineConfig, BtSource};
use loomi_dl_core::models::ProxyConfig;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::write::SimpleFileOptions;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_loomi-dl")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line_buf = String::new();
        let n = stdout.read_line(&mut line_buf).unwrap();
        assert!(n > 0, "pipe exited before emitting ready event");
        let ready: Value = serde_json::from_str(&line_buf).expect("ready must be valid JSON");
        assert_eq!(ready["event"], "ready");
        Self {
            child: ChildGuard::new(child),
            stdin,
            stdout,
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

    fn kill(mut self) {
        self.child.kill_and_wait();
    }

    fn shutdown(mut self) {
        let _ = self.call("sd-final", "shutdown", json!({}));
        let st = self.child.wait_success();
        assert!(st.success(), "pipe shutdown failed: {st:?}");
    }
}

fn find_part_and_meta_files(dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut parts = Vec::new();
    let mut metas = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".loomi-part") {
                parts.push(entry.path());
            } else if name.ends_with(".meta") {
                metas.push(entry.path());
            }
        }
    }
    (parts, metas)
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

#[derive(Clone)]
struct RangeServerState {
    payload_v1: Arc<Vec<u8>>,
    payload_v2: Arc<Vec<u8>>,
    force_200: Arc<AtomicBool>,
    chunk_delay_ms: Arc<tokio::sync::RwLock<u64>>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
    range_requests: Arc<AtomicUsize>,
    dest_headers: Arc<Mutex<Vec<(String, String)>>>,
}

async fn start_range_server(
    payload_v1: Vec<u8>,
    payload_v2: Vec<u8>,
    initial_delay_ms: u64,
) -> (RangeServerState, u16, Vec<tokio::task::JoinHandle<()>>) {
    let state = RangeServerState {
        payload_v1: Arc::new(payload_v1),
        payload_v2: Arc::new(payload_v2),
        force_200: Arc::new(AtomicBool::new(false)),
        chunk_delay_ms: Arc::new(tokio::sync::RwLock::new(initial_delay_ms)),
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_in_flight: Arc::new(AtomicUsize::new(0)),
        range_requests: Arc::new(AtomicUsize::new(0)),
        dest_headers: Arc::new(Mutex::new(Vec::new())),
    };
    let app = Router::new()
        .route("/blob.bin", get(serve_blob).head(head_blob))
        .route("/hop", get(redirect_hop))
        .route("/dest", get(redirect_dest).head(redirect_dest_head))
        .route("/reserved", get(serve_reserved).head(serve_reserved))
        .route("/traversal", get(serve_traversal).head(serve_traversal))
        .route("/demo.bin", get(serve_demo).head(serve_demo))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut handles = Vec::new();
    let app_v4 = app.clone();
    handles.push(tokio::spawn(async move {
        let _ = axum::serve(listener, app_v4).await;
    }));
    // Also attempt IPv6 loopback on the same port so `localhost` resolves reliably on Windows.
    if let Ok(listener_v6) = TcpListener::bind(format!("[::1]:{port}")).await {
        handles.push(tokio::spawn(async move {
            let _ = axum::serve(listener_v6, app).await;
        }));
    }
    (state, port, handles)
}

async fn head_blob(State(st): State<RangeServerState>) -> Response {
    if st.force_200.load(Ordering::Relaxed) {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_LENGTH, st.payload_v2.len().to_string()),
                (header::ETAG, "\"v2\"".to_string()),
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            ],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_LENGTH, st.payload_v1.len().to_string()),
            (header::ACCEPT_RANGES, "bytes".to_string()),
            (header::ETAG, "\"v1\"".to_string()),
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        ],
    )
        .into_response()
}

struct InFlightGuard(Arc<AtomicUsize>);
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn serve_blob(State(st): State<RangeServerState>, headers: HeaderMap) -> Response {
    if st.force_200.load(Ordering::Relaxed) {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_LENGTH, st.payload_v2.len().to_string()),
                (header::ETAG, "\"v2\"".to_string()),
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            ],
            st.payload_v2.as_ref().clone(),
        )
            .into_response();
    }

    let cur = st.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
    st.max_in_flight.fetch_max(cur, Ordering::AcqRel);
    let _g = InFlightGuard(st.in_flight.clone());

    let total = st.payload_v1.len();
    let delay_ms = *st.chunk_delay_ms.read().await;

    let (start, end, is_partial) = if let Some(val) = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("bytes="))
    {
        st.range_requests.fetch_add(1, Ordering::AcqRel);
        let (s_str, e_str) = val.split_once('-').unwrap_or(("0", ""));
        let s = s_str.parse::<usize>().unwrap_or(0);
        let e = if e_str.is_empty() {
            total.saturating_sub(1)
        } else {
            e_str
                .parse::<usize>()
                .unwrap_or(total - 1)
                .min(total.saturating_sub(1))
        };
        (s, e, true)
    } else {
        (0, total.saturating_sub(1), false)
    };

    let slice = st.payload_v1[start..=end].to_vec();
    // Keep chunk 0 fast when pacing is enabled so `.meta` flushes immediately while sibling Range chunks stay in-flight.
    let eff_delay = if is_partial && start == 0 {
        0
    } else {
        delay_ms
    };
    let body_stream =
        futures_util::stream::unfold((slice, 0usize, eff_delay), |(buf, pos, d_ms)| async move {
            if pos >= buf.len() {
                return None;
            }
            if d_ms > 0 {
                tokio::time::sleep(Duration::from_millis(d_ms)).await;
            }
            let next = (pos + 256 * 1024).min(buf.len());
            let chunk = Ok::<_, std::convert::Infallible>(axum::body::Bytes::copy_from_slice(
                &buf[pos..next],
            ));
            Some((chunk, (buf, next, d_ms)))
        });

    if is_partial {
        (
            StatusCode::PARTIAL_CONTENT,
            [
                (header::ACCEPT_RANGES, "bytes".to_string()),
                (header::ETAG, "\"v1\"".to_string()),
                (
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{total}"),
                ),
                (header::CONTENT_LENGTH, (end - start + 1).to_string()),
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            ],
            Body::from_stream(body_stream),
        )
            .into_response()
    } else {
        (
            StatusCode::OK,
            [
                (header::ACCEPT_RANGES, "bytes".to_string()),
                (header::ETAG, "\"v1\"".to_string()),
                (header::CONTENT_LENGTH, total.to_string()),
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            ],
            Body::from_stream(body_stream),
        )
            .into_response()
    }
}

async fn redirect_hop(headers: HeaderMap) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:80");
    let port = host.rsplit_once(':').map(|(_, p)| p).unwrap_or("80");
    (
        StatusCode::FOUND,
        [(header::LOCATION, format!("http://127.0.0.1:{port}/dest"))],
    )
        .into_response()
}

async fn redirect_dest_head(State(st): State<RangeServerState>, headers: HeaderMap) -> Response {
    let mut rec = st.dest_headers.lock().unwrap();
    for (k, v) in &headers {
        rec.push((
            k.as_str().to_ascii_lowercase(),
            v.to_str().unwrap_or("").to_string(),
        ));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_LENGTH, "8".to_string()),
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        ],
    )
        .into_response()
}

async fn redirect_dest(State(st): State<RangeServerState>, headers: HeaderMap) -> Response {
    let mut rec = st.dest_headers.lock().unwrap();
    for (k, v) in &headers {
        rec.push((
            k.as_str().to_ascii_lowercase(),
            v.to_str().unwrap_or("").to_string(),
        ));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_LENGTH, "8".to_string()),
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        ],
        b"REDIRECT".to_vec(),
    )
        .into_response()
}

async fn serve_reserved() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"CON.txt\"".to_string(),
            ),
            (header::CONTENT_LENGTH, "8".to_string()),
            (header::CONTENT_TYPE, "text/plain".to_string()),
        ],
        b"RESERVED".to_vec(),
    )
        .into_response()
}

async fn serve_traversal() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"../../evil.bin\"".to_string(),
            ),
            (header::CONTENT_LENGTH, "4".to_string()),
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        ],
        b"SAFE".to_vec(),
    )
        .into_response()
}

async fn serve_demo() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_LENGTH, "7".to_string()),
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        ],
        b"NEWDATA".to_vec(),
    )
        .into_response()
}

#[tokio::test]
async fn test_ac3_ac12_fetch_http_checksum_fake_html_ssrf_rename_and_partial_exit_1() {
    let payload = b"hello loomi-dl end-to-end payload!".to_vec();
    let sha = sha256_hex(&payload);
    let wrong_sha = "0".repeat(64);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", payload.len().to_string())
                .set_body_bytes(payload.clone()),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fake.zip"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>login required</html>"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/missing.bin"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "7")
                .set_body_bytes(b"NEWDATA".to_vec()),
        )
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let dl = dir.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    // 1. SSRF loopback blocked without --allow-loopback-downloads (exit 20).
    let blocked = Command::new(bin_path())
        .args(["fetch", &format!("{}/ok.bin", server.uri()), "--data-dir"])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(20));

    // 2. `file://` SSRF blocked with exit 20.
    let file_ssrf = Command::new(bin_path())
        .args([
            "fetch",
            "file:///C:/Windows/win.ini",
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert_eq!(file_ssrf.status.code(), Some(20));

    // 3. Multi-source --checksum rejected (exit 13).
    let bad_multi = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/ok.bin", server.uri()),
            &format!("{}/fake.zip", server.uri()),
            "--checksum",
            &format!("sha256:{sha}"),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert_eq!(bad_multi.status.code(), Some(13));

    // 4. Wrong checksum returns exit 36 with NO bad file or .loomi-part/.meta residue.
    let bad_dl = dir.path().join("bad-dl");
    let bad_ck = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/ok.bin", server.uri()),
            "--checksum",
            &format!("sha256:{wrong_sha}"),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&bad_dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert_eq!(bad_ck.status.code(), Some(36));
    assert!(!bad_dl.join("ok.bin").exists());
    let (p_ck, m_ck) = find_part_and_meta_files(&bad_dl);
    assert!(p_ck.is_empty() && m_ck.is_empty());

    // 5. Fake HTML page returns exit 27 with NO .loomi-part/.meta residue.
    let html_dl = dir.path().join("html-dl");
    let html_out = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/fake.zip", server.uri()),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&html_dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert_eq!(html_out.status.code(), Some(27));
    assert!(!html_dl.join("fake.zip").exists());
    let (p_ht, m_ht) = find_part_and_meta_files(&html_dl);
    assert!(p_ht.is_empty() && m_ht.is_empty());

    // 6. Existing demo.bin is NEVER overwritten; atomic rename produces `demo (1).bin`.
    let rename_dl = dir.path().join("rename-dl");
    std::fs::create_dir_all(&rename_dl).unwrap();
    std::fs::write(rename_dl.join("demo.bin"), b"ORIGINAL").unwrap();
    let ren_out = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/demo.bin", server.uri()),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&rename_dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert!(ren_out.status.success());
    assert_eq!(
        std::fs::read(rename_dl.join("demo.bin")).unwrap(),
        b"ORIGINAL"
    );
    assert_eq!(
        std::fs::read(rename_dl.join("demo (1).bin")).unwrap(),
        b"NEWDATA"
    );

    // 7. Single fetch with valid SHA-256 succeeds (exit 0).
    let ok = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/ok.bin", server.uri()),
            "--checksum",
            &format!("sha256:{sha}"),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_json["succeeded"].as_array().unwrap().len(), 1);
    assert_eq!(
        std::fs::read(ok_json["succeeded"][0]["absPath"].as_str().unwrap()).unwrap(),
        payload
    );

    // 8. Partial success (1 valid + 1 404) exits 1 and writes the valid file.
    let part_dl = dir.path().join("partial-dl");
    let partial = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/ok.bin", server.uri()),
            &format!("{}/missing.bin", server.uri()),
            "--allow-loopback-downloads",
            "--data-dir",
        ])
        .arg(dir.path())
        .args(["--save-dir"])
        .arg(&part_dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-tr-key")
        .output()
        .unwrap();
    assert_eq!(partial.status.code(), Some(1));
    let p_json: Value = serde_json::from_slice(&partial.stdout).unwrap();
    assert_eq!(p_json["succeeded"].as_array().unwrap().len(), 1);
    assert_eq!(p_json["failed"].as_array().unwrap().len(), 1);
    assert_eq!(std::fs::read(part_dl.join("ok.bin")).unwrap(), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac3_http_4conn_range_pause_resume_and_200_fallback_32() {
    // 16 MiB payload => 4 x 4 MiB chunks for true 4-connection Range download.
    let payload_v1: Vec<u8> = (0..(16 * 1024 * 1024))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let payload_v2: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect();
    let expected_v1_sha = sha256_hex(&payload_v1);
    let expected_v2_sha = sha256_hex(&payload_v2);

    let (st, port, handles) = start_range_server(payload_v1, payload_v2, 80).await;
    let url = format!("http://127.0.0.1:{port}/blob.bin");
    let work = TempDir::new().unwrap();
    let dl1 = work.path().join("dl1");
    let dl2 = work.path().join("dl2");
    std::fs::create_dir_all(&dl1).unwrap();
    std::fs::create_dir_all(&dl2).unwrap();

    let mut pipe = PipeSession::spawn(
        &work.path().join("data"),
        "e2e-range-key",
        &["--allow-loopback-downloads"],
    );

    // 1. 4-connection Range download -> pause mid-flight -> verify .loomi-part & .meta -> resume -> SHA-256.
    let c1 = pipe.call(
        "c1",
        "tasks.create",
        json!({ "url": url, "saveDir": dl1.to_string_lossy(), "maxConnections": 4 }),
    );
    assert_eq!(c1["ok"], true);
    let tid1 = c1["data"]["taskId"].as_str().unwrap().to_string();

    pipe.wait_task_until("wait-run", &tid1, 200, Duration::from_millis(10), |tv| {
        st.max_in_flight.load(Ordering::Acquire) >= 2
            && tv["status"] == "running"
            && !find_part_and_meta_files(&dl1).1.is_empty()
    });
    assert!(
        st.max_in_flight.load(Ordering::Acquire) >= 2,
        "expected concurrent Range connections >= 2"
    );

    let p1 = pipe.call("p1", "tasks.pause", json!({ "taskIds": [tid1] }));
    assert_eq!(p1["data"]["succeeded"].as_array().unwrap().len(), 1);
    pipe.wait_task_until("wait-p", &tid1, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "paused"
    });
    let (parts, metas) = find_part_and_meta_files(&dl1);
    assert!(!parts.is_empty(), "expected .loomi-part while paused");
    assert!(!metas.is_empty(), "expected .meta while paused");

    // Speed up server after verifying pause artifacts, then resume to completion.
    *st.chunk_delay_ms.write().await = 0;
    let r1 = pipe.call("r1", "tasks.resume", json!({ "taskIds": [tid1] }));
    assert_eq!(r1["data"]["succeeded"].as_array().unwrap().len(), 1);
    let done1 = pipe.wait_task_until("wait-d1", &tid1, 200, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(done1["status"], "completed", "task1 failed: {done1}");
    let out1 = done1["outputs"][0]["absPath"].as_str().unwrap();
    assert_eq!(sha256_hex(&std::fs::read(out1).unwrap()), expected_v1_sha);

    // 2. 200 fallback / ETag change -> RESTART_CONFIRM_REQUIRED(32) -> confirmRestart=true completes.
    *st.chunk_delay_ms.write().await = 40;
    let c2 = pipe.call(
        "c2",
        "tasks.create",
        json!({ "url": url, "saveDir": dl2.to_string_lossy(), "maxConnections": 1 }),
    );
    let tid2 = c2["data"]["taskId"].as_str().unwrap().to_string();
    pipe.wait_task_until("wait-run2", &tid2, 100, Duration::from_millis(25), |tv| {
        tv["downloadedBytes"].as_u64().unwrap_or(0) > 0 && tv["status"] == "running"
    });
    let _ = pipe.call("p2", "tasks.pause", json!({ "taskIds": [tid2] }));
    pipe.wait_task_until("wait-p2", &tid2, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "paused"
    });

    // Switch server to non-Range 200 OK with different ETag and payload_v2.
    st.force_200.store(true, Ordering::Release);
    *st.chunk_delay_ms.write().await = 0;
    let _ = pipe.call("r2", "tasks.resume", json!({ "taskIds": [tid2] }));
    let need_confirm =
        pipe.wait_task_until("wait-32", &tid2, 100, Duration::from_millis(30), |tv| {
            tv["status"] == "failed" || tv["status"] == "completed"
        });
    assert_eq!(
        need_confirm["errorCode"], "RESTART_CONFIRM_REQUIRED",
        "expected 32 error on 200 fallback: {need_confirm}"
    );
    assert_eq!(
        need_confirm["noResume"], true,
        "RESTART_CONFIRM_REQUIRED failure must persist noResume=true: {need_confirm}"
    );
    let second_blocked = pipe.call(
        "r2b",
        "tasks.resume",
        json!({ "taskIds": [tid2], "confirmRestart": false }),
    );
    assert!(
        second_blocked["data"]["succeeded"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        second_blocked["data"]["failed"][0]["code"],
        "RESTART_CONFIRM_REQUIRED"
    );

    // Retry with confirmRestart=true succeeds with v2 bytes.
    let rc = pipe.call(
        "rc2",
        "tasks.resume",
        json!({ "taskIds": [tid2], "confirmRestart": true }),
    );
    assert_eq!(rc["data"]["succeeded"].as_array().unwrap().len(), 1);
    let done2 = pipe.wait_task_until("wait-d2", &tid2, 100, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(
        done2["status"], "completed",
        "confirmRestart failed: {done2}"
    );
    let out2 = done2["outputs"][0]["absPath"].as_str().unwrap();
    assert_eq!(sha256_hex(&std::fs::read(out2).unwrap()), expected_v2_sha);

    pipe.shutdown();
    for h in handles {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac3_cross_origin_redirect_strips_credentials_and_403_plugin_refresh() {
    let (st, port, handles) = start_range_server(b"DATA".to_vec(), b"DATA".to_vec(), 0).await;
    let work = TempDir::new().unwrap();
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    // Also run a mock server for plugin 403 link refresh.
    let mock = MockServer::start().await;
    let refreshed_body = b"REFRESHED_OK_PAYLOAD_12345".to_vec();
    Mock::given(method("GET"))
        .and(path("/expired-403"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/fresh-200"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", refreshed_body.len().to_string())
                .set_body_bytes(refreshed_body.clone()),
        )
        .mount(&mock)
        .await;

    let expired_url = format!("{}/expired-403", mock.uri());
    let fresh_url = format!("{}/fresh-200", mock.uri());
    let plugin_js = format!(
        r#"
let resolveCount = 0;
export async function match(ctx) {{
  if (ctx.url.includes("refresh.test")) return {{ providerId: "mockrefresh", shareId: "rf1" }};
  return null;
}}
export async function openShare() {{
  return {{
    shareId: "rf1",
    entries: [{{ entryId: "f1", parentId: "", name: "rf.bin", relPath: "rf.bin", isDir: false, sizeBytes: {} }}]
  }};
}}
export async function planDownload() {{
  return {{ needsStaging: false, cleanupMode: "retained_manual", fileCount: 1, totalBytes: {} }};
}}
export async function resolveSource() {{
  resolveCount += 1;
  return {{ status: "ready", url: resolveCount === 1 ? {expired_url:?} : {fresh_url:?} }};
}}
"#,
        refreshed_body.len(),
        refreshed_body.len()
    );
    let zip_path = work.path().join("mockrefresh.zip");
    write_plugin_zip(
        &zip_path,
        json!({
            "id": "mockrefresh", "name": "MockRefresh", "version": "1.0.0", "apiVersion": 1,
            "allowedDomains": ["refresh.test", "127.0.0.1"],
            "allowedAuthDomains": [],
            "authMethods": ["none"],
            "credentialBinding": { "mode": "none" },
            "capabilities": [],
            "sha256": sha256_hex(plugin_js.as_bytes()),
        }),
        &plugin_js,
    );

    let mut pipe = PipeSession::spawn(
        &work.path().join("data"),
        "e2e-redir-key",
        &["--allow-loopback-downloads"],
    );

    // 1. Cross-origin redirect localhost -> 127.0.0.1 strips Cookie & Authorization.
    let c1 = pipe.call(
        "redir",
        "tasks.create",
        json!({
            "url": format!("http://localhost:{port}/hop"),
            "saveDir": dl.to_string_lossy(),
            "headers": { "Authorization": "Bearer TOP_SECRET_TOKEN" },
            "cookies": "SID=TOP_SECRET_COOKIE"
        }),
    );
    let tid1 = c1["data"]["taskId"].as_str().unwrap().to_string();
    let d1 = pipe.wait_task_until("wr", &tid1, 100, Duration::from_millis(25), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(d1["status"], "completed", "redirect failed: {d1}");
    let leaked = st.dest_headers.lock().unwrap().iter().any(|(k, v)| {
        ((k == "cookie" || k == "authorization") && !v.is_empty())
            || v.contains("TOP_SECRET_TOKEN")
            || v.contains("TOP_SECRET_COOKIE")
    });
    assert!(
        !leaked,
        "cross-origin redirect leaked credentials: {:?}",
        st.dest_headers.lock().unwrap()
    );

    // 2. 403 link refresh via plugin resolveSource succeeds transparently.
    let inst = pipe.call(
        "inst",
        "plugins.install",
        json!({ "path": zip_path.to_string_lossy() }),
    );
    assert_eq!(inst["ok"], true, "install failed: {inst}");
    let c2 = pipe.call(
        "rf",
        "tasks.create",
        json!({ "url": "https://refresh.test/s/1", "saveDir": dl.to_string_lossy() }),
    );
    let tid2 = c2["data"]["taskId"].as_str().unwrap().to_string();
    let d2 = pipe.wait_task_until("wrf", &tid2, 120, Duration::from_millis(40), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(d2["status"], "completed", "403 refresh failed: {d2}");
    let out2 = d2["outputs"][0]["absPath"].as_str().unwrap();
    assert_eq!(std::fs::read(out2).unwrap(), refreshed_body);

    pipe.shutdown();
    for h in handles {
        h.abort();
    }
}

#[tokio::test]
async fn test_ac4_hls_aes128_variant_select_missing_ffmpeg_24_and_drm_live_28() {
    let work = TempDir::new().unwrap();
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    // Generate REAL AES-128 encrypted HLS segment & playlist using system ffmpeg `-hls_key_info_file`.
    let aes_dir = work.path().join("aes-hls");
    std::fs::create_dir_all(&aes_dir).unwrap();
    let key_bytes = [0x42u8; 16];
    let key_file = aes_dir.join("enc.key");
    std::fs::write(&key_file, key_bytes).unwrap();
    let key_info = aes_dir.join("key_info.txt");
    std::fs::write(
        &key_info,
        format!(
            "enc.key\n{}\n0102030405060708090a0b0c0d0e0f10\n",
            key_file.to_string_lossy()
        ),
    )
    .unwrap();
    let enc_m3u8 = aes_dir.join("index.m3u8");
    let ff_enc = Command::new("ffmpeg")
        .args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=160x120:d=1",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=44100:cl=stereo",
            "-shortest",
            "-c:v",
            "mpeg2video",
            "-c:a",
            "mp2",
            "-hls_time",
            "2",
            "-hls_list_size",
            "0",
            "-hls_key_info_file",
        ])
        .arg(&key_info)
        .arg(&enc_m3u8)
        .output()
        .expect("ffmpeg must be available on host");
    assert!(
        ff_enc.status.success(),
        "ffmpeg AES-128 HLS generation failed: {}",
        String::from_utf8_lossy(&ff_enc.stderr)
    );
    let media_m3u8 = std::fs::read_to_string(&enc_m3u8).unwrap();
    assert!(media_m3u8.contains("METHOD=AES-128"));
    let seg_name = media_m3u8
        .lines()
        .find(|l| l.ends_with(".ts"))
        .unwrap()
        .trim()
        .to_string();
    let enc_ts_bytes = std::fs::read(aes_dir.join(&seg_name)).unwrap();

    let server = MockServer::start().await;
    let master = "#EXTM3U\n\
#EXT-X-STREAM-INF:BANDWIDTH=400000,RESOLUTION=640x360\n\
low/index.m3u8\n\
#EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1280x720\n\
hd/index.m3u8\n";
    let low_media = media_m3u8.replace("enc.key", "/enc.key");
    let hd_media = media_m3u8.replace("enc.key", "/enc.key");

    Mock::given(method("GET"))
        .and(path("/master.m3u8"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/vnd.apple.mpegurl")
                .set_body_string(master),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/enc.key"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(key_bytes.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/low/index.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(low_media))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hd/index.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(hd_media))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/low/{seg_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(enc_ts_bytes.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/hd/{seg_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(enc_ts_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/live.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXTINF:1.0,\nseg0.ts\n",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sample-aes.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#EXTM3U\n#EXT-X-VERSION:5\n#EXT-X-TARGETDURATION:2\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://k\"\n#EXTINF:1.0,\nseg0.ts\n#EXT-X-ENDLIST\n",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drm-keyfmt.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#EXTM3U\n#EXT-X-VERSION:5\n#EXT-X-TARGETDURATION:2\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://example.com/k\",KEYFORMAT=\"com.apple.streamingkeydelivery\"\n#EXTINF:1.0,\nseg0.ts\n#EXT-X-ENDLIST\n",
        ))
        .mount(&server)
        .await;
    let drm_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" minBufferTime="PT2S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc"/>
      <Representation id="1" bandwidth="500000" width="640" height="360"><BaseURL>v.mp4</BaseURL></Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
    Mock::given(method("GET"))
        .and(path("/drm.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(drm_mpd))
        .mount(&server)
        .await;
    let vod_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" minBufferTime="PT2S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <Representation id="1" bandwidth="500000" width="640" height="360"><BaseURL>v.mp4</BaseURL></Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
    Mock::given(method("GET"))
        .and(path("/vod.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(vod_mpd))
        .mount(&server)
        .await;

    // 1. Missing FFmpeg -> exit 24.
    let missing_ff = Command::new(bin_path())
        .args([
            "fetch",
            &format!("{}/master.m3u8", server.uri()),
            "--allow-loopback-downloads",
            "--ffmpeg-path",
        ])
        .arg(work.path().join("definitely-missing-ffmpeg.exe"))
        .args(["--data-dir"])
        .arg(work.path().join("data-noff"))
        .args(["--save-dir"])
        .arg(&dl)
        .env("LOOMI_DL_MASTER_KEY", "e2e-hls-key")
        .output()
        .unwrap();
    assert_eq!(missing_ff.status.code(), Some(24));

    let mut pipe = PipeSession::spawn(
        &work.path().join("data-pipe"),
        "e2e-hls-key",
        &["--allow-loopback-downloads"],
    );

    // 2. stream.inspect DASH MPD and multi-variant HLS master.
    let dash_ins = pipe.call(
        "d-ins",
        "stream.inspect",
        json!({ "url": format!("{}/vod.mpd", server.uri()) }),
    );
    assert_eq!(dash_ins["ok"], true);
    assert_eq!(dash_ins["data"]["protocol"], "dash");

    let hls_ins = pipe.call(
        "h-ins",
        "stream.inspect",
        json!({ "url": format!("{}/master.m3u8", server.uri()) }),
    );
    assert_eq!(hls_ins["ok"], true);
    let variants = hls_ins["data"]["variants"].as_array().unwrap();
    assert_eq!(variants.len(), 2);
    let low_var_id = variants
        .iter()
        .min_by_key(|v| v["bandwidth"].as_u64().unwrap_or(u64::MAX))
        .unwrap()["variantId"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Download AES-128 HLS selecting non-default variant (low) -> ONLY low segment fetched!
    let c = pipe.call(
        "hls-c",
        "tasks.create",
        json!({
            "url": format!("{}/master.m3u8", server.uri()),
            "saveDir": dl.to_string_lossy(),
            "streamQuality": low_var_id,
        }),
    );
    let tid = c["data"]["taskId"].as_str().unwrap().to_string();
    let done = pipe.wait_task_until("whls", &tid, 150, Duration::from_millis(50), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(done["status"], "completed", "AES-128 HLS failed: {done}");
    let out_file = done["outputs"][0]["absPath"].as_str().unwrap();
    assert!(std::fs::metadata(out_file).unwrap().len() > 0);

    let reqs = server.received_requests().await.unwrap();
    assert!(
        reqs.iter()
            .any(|r| r.url.path() == format!("/low/{seg_name}"))
    );
    assert!(
        reqs.iter()
            .all(|r| r.url.path() != format!("/hd/{seg_name}"))
    );

    // 4. Live HLS, SAMPLE-AES, non-identity KEYFORMAT, and DASH DRM all return exitCode 28.
    for (id, route) in [
        ("live", "/live.m3u8"),
        ("saes", "/sample-aes.m3u8"),
        ("kfmt", "/drm-keyfmt.m3u8"),
        ("drmd", "/drm.mpd"),
    ] {
        let resp = pipe.call(
            id,
            "stream.inspect",
            json!({ "url": format!("{}{route}", server.uri()) }),
        );
        assert_eq!(resp["ok"], false, "expected error for {route}");
        assert_eq!(
            resp["error"]["exitCode"], 28,
            "expected exitCode 28 for {route}: {resp}"
        );
    }

    pipe.shutdown();
}

#[tokio::test]
async fn test_ac4_ffmpeg_mux_midflight_cancel_kills_process_within_2s() {
    let work = TempDir::new().unwrap();
    let dl = work.path().join("dl");
    std::fs::create_dir_all(&dl).unwrap();

    // Generate valid tiny MPEG-TS segment with real ffmpeg.
    let ts_path = work.path().join("seg0.ts");
    let ff_gen = Command::new("ffmpeg")
        .args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=64x64:d=0.5",
            "-c:v",
            "mpeg2video",
            "-f",
            "mpegts",
        ])
        .arg(&ts_path)
        .output()
        .unwrap();
    assert!(ff_gen.status.success());
    let ts_bytes = std::fs::read(&ts_path).unwrap();

    // Compile a tiny native wrapper executable that records its PID and sleeps 30s during muxing.
    let pid_file = work.path().join("fake_ffmpeg.pid");
    let fake_src = work.path().join("fake_ffmpeg.rs");
    let fake_exe = work.path().join(if cfg!(windows) {
        "fake_ffmpeg.exe"
    } else {
        "fake_ffmpeg"
    });
    std::fs::write(
        &fake_src,
        format!(
            r#"
fn main() {{
    let _ = std::fs::write({:?}, std::process::id().to_string());
    std::thread::sleep(std::time::Duration::from_secs(30));
}}
"#,
            pid_file.to_string_lossy()
        ),
    )
    .unwrap();
    let rustc_out = Command::new("rustc")
        .args(["-O", "-o"])
        .arg(&fake_exe)
        .arg(&fake_src)
        .output()
        .expect("rustc must be available to build fake ffmpeg wrapper");
    assert!(
        rustc_out.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&rustc_out.stderr)
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/mux.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXTINF:0.5,\nseg0.ts\n#EXT-X-ENDLIST\n",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/seg0.ts"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ts_bytes))
        .mount(&server)
        .await;

    let mut pipe = PipeSession::spawn(
        &work.path().join("data"),
        "e2e-ffcancel-key",
        &[
            "--allow-loopback-downloads",
            "--ffmpeg-path",
            fake_exe.to_str().unwrap(),
        ],
    );

    let c = pipe.call(
        "c-mux",
        "tasks.create",
        json!({ "url": format!("{}/mux.m3u8", server.uri()), "saveDir": dl.to_string_lossy() }),
    );
    let tid = c["data"]["taskId"].as_str().unwrap().to_string();

    // Wait until fake_ffmpeg.exe has actually spawned and written its PID.
    let wait_start = Instant::now();
    let pid: u32 = loop {
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(id) = raw.trim().parse::<u32>()
        {
            break id;
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(10),
            "fake_ffmpeg.exe was never spawned"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    // Cancel mid-mux and verify <= 2s transition to cancelled AND wrapper PID is terminated.
    let cancel_t0 = Instant::now();
    let can = pipe.call("can", "tasks.cancel", json!({ "taskIds": [tid] }));
    assert_eq!(can["data"]["succeeded"].as_array().unwrap().len(), 1);
    pipe.wait_task_until("wc", &tid, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "cancelled"
    });
    let cancel_elapsed = cancel_t0.elapsed();
    assert!(
        cancel_elapsed <= Duration::from_secs(2),
        "cancel took {cancel_elapsed:?}, expected <= 2s"
    );

    // Confirm PID is no longer alive (allow brief OS reaping margin).
    let mut alive = true;
    for _ in 0..20 {
        let check = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&check.stdout);
        if !text.contains(&pid.to_string()) {
            alive = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if alive {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
    assert!(
        !alive,
        "fake_ffmpeg.exe PID {pid} was not terminated on cancel"
    );

    pipe.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac5_bt_local_loopback_5files_inspect_select_autostop_update_and_expired_49() {
    let work = TempDir::new().unwrap();
    let src_dir = work.path().join("pack5");
    std::fs::create_dir_all(&src_dir).unwrap();
    let mut expected_bytes = Vec::new();
    for i in 0..5u8 {
        let data = vec![b'A' + i; 32 * 1024];
        std::fs::write(src_dir.join(format!("f{i}.bin")), &data).unwrap();
        expected_bytes.push(data);
    }

    // Start local seeder BtEngine listening on loopback TCP.
    let seeder_dl = work.path().join("seeder-dl");
    std::fs::create_dir_all(&seeder_dl).unwrap();
    for i in 0..5u8 {
        std::fs::copy(
            src_dir.join(format!("f{i}.bin")),
            seeder_dl.join(format!("f{i}.bin")),
        )
        .unwrap();
    }
    let seeder = BtEngine::new(BtEngineConfig {
        state_dir: work.path().join("seeder-state"),
        default_download_dir: seeder_dl.clone(),
        enable_dht: false,
        enable_listen: true,
        listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        metadata_timeout: Duration::from_secs(10),
    })
    .await
    .unwrap();
    let seeder_port = seeder
        .session()
        .listen_addr()
        .expect("seeder must listen on loopback")
        .port();

    // Spin up a minimal BEP-3/BEP-23 compact HTTP tracker returning 127.0.0.1:<seeder_port>.
    let tracker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracker_port = tracker_listener.local_addr().unwrap().port();
    let tracker_app = Router::new().route(
        "/announce",
        get(move || async move {
            let mut body = b"d8:intervali10e5:peers6:".to_vec();
            body.extend_from_slice(&[127, 0, 0, 1]);
            body.extend_from_slice(&seeder_port.to_be_bytes());
            body.push(b'e');
            (StatusCode::OK, body)
        }),
    );
    let tracker_handle = tokio::spawn(async move {
        let _ = axum::serve(tracker_listener, tracker_app).await;
    });

    let spawner = BlockingSpawner::new(2);
    let created = create_torrent(
        &src_dir,
        CreateTorrentOptions {
            name: Some("pack5"),
            trackers: vec![format!("http://127.0.0.1:{tracker_port}/announce")],
            piece_length: Some(16 * 1024),
        },
        &spawner,
    )
    .await
    .unwrap();
    let torrent_path = work.path().join("pack5.torrent");
    std::fs::write(&torrent_path, created.as_bytes().unwrap()).unwrap();

    let seeded = seeder
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(torrent_path.clone()),
            save_dir: seeder_dl,
            selected_file_indices: None,
            seed_after_complete: true,
            initial_peers: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(10),
        })
        .await
        .unwrap();
    let seed_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < seed_deadline {
        if seeder
            .stats(seeded.task_handle_id)
            .is_some_and(|s| s.is_finished)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(seeder.stats(seeded.task_handle_id).unwrap().is_finished);

    // Note: BT_METADATA_TIMEOUT(29) is fixed at 180s in pipe/CLI per spec.md with no runtime
    // override; short-timeout 29 verification lives in loomi-dl-core stream_bt_tests.
    let mut pipe = PipeSession::spawn(
        &work.path().join("data"),
        "e2e-bt-key",
        &["--allow-loopback-downloads"],
    );

    // 1. bt.inspect pagination across 5 files (2 + 2 + 1) + close -> 49 on reuse.
    let p1 = pipe.call(
        "bi1",
        "bt.inspect",
        json!({ "torrentFilePath": torrent_path.to_string_lossy(), "limit": 2 }),
    );
    assert_eq!(p1["ok"], true);
    assert_eq!(p1["data"]["totalFiles"], 5);
    assert_eq!(p1["data"]["files"].as_array().unwrap().len(), 2);
    let tok = p1["data"]["inspectToken"].as_str().unwrap().to_string();
    let c1 = p1["data"]["nextCursor"].as_str().unwrap().to_string();

    let p2 = pipe.call(
        "bi2",
        "bt.inspect",
        json!({ "inspectToken": tok, "cursor": c1, "limit": 2 }),
    );
    assert_eq!(p2["data"]["files"].as_array().unwrap().len(), 2);
    let c2 = p2["data"]["nextCursor"].as_str().unwrap().to_string();

    let p3 = pipe.call(
        "bi3",
        "bt.inspect",
        json!({ "inspectToken": tok, "cursor": c2, "limit": 2 }),
    );
    assert_eq!(p3["data"]["files"].as_array().unwrap().len(), 1);
    assert!(p3["data"].get("nextCursor").is_none() || p3["data"]["nextCursor"].is_null());

    let cl = pipe.call("bc", "bt.inspect_close", json!({ "inspectToken": tok }));
    assert_eq!(cl["ok"], true);
    let exp = pipe.call(
        "bexp",
        "tasks.create",
        json!({ "inspectToken": tok, "saveDir": work.path().join("dl-exp").to_string_lossy() }),
    );
    assert_eq!(exp["ok"], false);
    assert_eq!(exp["error"]["exitCode"], 49);

    // 2. Download only files [0, 1] with default seedAfterComplete=false (auto-stops seeding).
    let dl = work.path().join("leech-dl");
    std::fs::create_dir_all(&dl).unwrap();
    let tc = pipe.call(
        "btc",
        "tasks.create",
        json!({
            "torrentFilePath": torrent_path.to_string_lossy(),
            "saveDir": dl.to_string_lossy(),
            "selectedFileIndices": [0, 1],
            "seedAfterComplete": false,
        }),
    );
    assert_eq!(tc["ok"], true, "bt create failed: {tc}");
    let tid = tc["data"]["taskId"].as_str().unwrap().to_string();
    let done = pipe.wait_task_until("wbt", &tid, 300, Duration::from_millis(50), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(done["status"], "completed", "bt download failed: {done}");
    let out_names: Vec<&str> = done["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["relPath"].as_str().unwrap())
        .collect();
    assert_eq!(
        out_names.len(),
        2,
        "expected exactly 2 outputs: {out_names:?}"
    );
    for i in [0usize, 1usize] {
        let p = dl.join(format!("f{i}.bin"));
        assert!(p.exists(), "expected {} on disk", p.display());
        assert_eq!(
            sha256_hex(&std::fs::read(&p).unwrap()),
            sha256_hex(&expected_bytes[i])
        );
    }
    for i in [2usize, 3usize, 4usize] {
        let p = dl.join(format!("f{i}.bin"));
        assert!(
            !out_names.iter().any(|n| n.ends_with(&format!("f{i}.bin"))),
            "unselected f{i}.bin must not be in outputs: {out_names:?}"
        );
        if p.exists() {
            assert_eq!(
                std::fs::metadata(&p).unwrap().len(),
                0,
                "unselected f{i}.bin has non-zero bytes on disk: {}",
                std::fs::metadata(&p).unwrap().len()
            );
        }
    }

    // 3. bt.update_files adding file 2 after completion -> auto-resumes and outputs f2.bin.
    let upd = pipe.call(
        "btu",
        "bt.update_files",
        json!({ "taskId": tid, "selectedFileIndices": [0, 1, 2] }),
    );
    assert_eq!(upd["ok"], true, "bt.update_files failed: {upd}");
    let done2 = pipe.wait_task_until("wbt2", &tid, 300, Duration::from_millis(50), |tv| {
        tv["status"] == "completed" && tv["outputs"].as_array().is_some_and(|a| a.len() == 3)
            || tv["status"] == "failed"
    });
    assert_eq!(done2["status"], "completed", "bt update failed: {done2}");
    let f2 = dl.join("f2.bin");
    assert!(f2.exists());
    assert_eq!(
        sha256_hex(&std::fs::read(&f2).unwrap()),
        sha256_hex(&expected_bytes[2])
    );
    let out2_names: Vec<&str> = done2["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["relPath"].as_str().unwrap())
        .collect();
    assert_eq!(
        out2_names.len(),
        3,
        "expected 3 outputs after update: {out2_names:?}"
    );
    for i in [3usize, 4usize] {
        let p = dl.join(format!("f{i}.bin"));
        assert!(
            !out2_names.iter().any(|n| n.ends_with(&format!("f{i}.bin"))),
            "unselected f{i}.bin must not be in outputs: {out2_names:?}"
        );
        if p.exists() {
            assert_eq!(
                std::fs::metadata(&p).unwrap().len(),
                0,
                "unselected f{i}.bin has non-zero bytes on disk"
            );
        }
    }

    // 4. seedAfterComplete=true (distinct info_hash) enters seeding; bt.stop_seeding stops seeding keeping files intact.
    let seed_src = work.path().join("seed_pack");
    std::fs::create_dir_all(&seed_src).unwrap();
    std::fs::write(seed_src.join("s0.bin"), vec![0x5au8; 32 * 1024]).unwrap();
    let seed_only_dl = work.path().join("seed-only-src");
    std::fs::create_dir_all(&seed_only_dl).unwrap();
    std::fs::copy(seed_src.join("s0.bin"), seed_only_dl.join("s0.bin")).unwrap();
    let created_seed = create_torrent(
        &seed_src,
        CreateTorrentOptions {
            name: Some("seed_pack"),
            trackers: vec![format!("http://127.0.0.1:{tracker_port}/announce")],
            piece_length: Some(16 * 1024),
        },
        &spawner,
    )
    .await
    .unwrap();
    let seed_torrent_path = work.path().join("seed_pack.torrent");
    std::fs::write(&seed_torrent_path, created_seed.as_bytes().unwrap()).unwrap();
    let seeded2 = seeder
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(seed_torrent_path.clone()),
            save_dir: seed_only_dl,
            selected_file_indices: None,
            seed_after_complete: true,
            initial_peers: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(10),
        })
        .await
        .unwrap();
    let s2_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < s2_deadline {
        if seeder
            .stats(seeded2.task_handle_id)
            .is_some_and(|s| s.is_finished)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let dl_seed = work.path().join("leech-seed");
    std::fs::create_dir_all(&dl_seed).unwrap();
    let tcs = pipe.call(
        "btcs",
        "tasks.create",
        json!({
            "torrentFilePath": seed_torrent_path.to_string_lossy(),
            "saveDir": dl_seed.to_string_lossy(),
            "selectedFileIndices": [0],
            "seedAfterComplete": true,
        }),
    );
    let tid_seed = tcs["data"]["taskId"].as_str().unwrap().to_string();
    let seeding_tv = pipe.wait_task_until("ws", &tid_seed, 300, Duration::from_millis(50), |tv| {
        tv["status"] == "seeding" || tv["status"] == "failed"
    });
    assert_eq!(
        seeding_tv["status"], "seeding",
        "expected seeding: {seeding_tv}"
    );
    let stop = pipe.call("bst", "bt.stop_seeding", json!({ "taskId": tid_seed }));
    assert_eq!(stop["ok"], true, "bt.stop_seeding failed: {stop}");
    assert_eq!(stop["data"]["status"], "completed");
    assert!(dl_seed.join("s0.bin").exists());

    pipe.shutdown();
    seeder.shutdown().await;
    tracker_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac6_kill_restart_recovery_batch_pause_resume_and_shared_dir_delete() {
    let payload: Vec<u8> = (0..(12 * 1024 * 1024))
        .map(|i| ((i * 13 + 5) & 0xff) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    let (st, port, handles) = start_range_server(payload, b"v2".to_vec(), 40).await;
    let url = format!("http://127.0.0.1:{port}/blob.bin");

    let work = TempDir::new().unwrap();
    let data_dir = work.path().join("data");
    let shared_dir = work.path().join("shared");
    std::fs::create_dir_all(&shared_dir).unwrap();
    let keep_file = shared_dir.join("user-keep.txt");
    std::fs::write(&keep_file, b"USER_FILE_KEEP").unwrap();

    // 1. Start slow download, wait until running with bytes > 0, then hard-kill child process.
    let tid_crash;
    {
        let mut pipe =
            PipeSession::spawn(&data_dir, "e2e-ac6-key", &["--allow-loopback-downloads"]);
        let c = pipe.call(
            "cr",
            "tasks.create",
            json!({ "url": url, "saveDir": shared_dir.to_string_lossy(), "maxConnections": 2 }),
        );
        tid_crash = c["data"]["taskId"].as_str().unwrap().to_string();
        pipe.wait_task_until("wcr", &tid_crash, 120, Duration::from_millis(25), |tv| {
            tv["status"] == "running" && tv["downloadedBytes"].as_u64().unwrap_or(0) > 0
        });
        pipe.kill();
    }

    // 2. Restart pipe on same --data-dir -> interrupted task recovers as `paused`, then resumes cleanly.
    *st.chunk_delay_ms.write().await = 0;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/s1.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "5")
                .set_body_bytes(b"FILE1".to_vec()),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/s2.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "5")
                .set_body_bytes(b"FILE2".to_vec()),
        )
        .mount(&server)
        .await;

    let mut pipe2 = PipeSession::spawn(&data_dir, "e2e-ac6-key", &["--allow-loopback-downloads"]);
    let rec = pipe2.call("rec", "tasks.get", json!({ "taskId": tid_crash }));
    assert_eq!(
        rec["data"]["status"], "paused",
        "crashed active task must recover as paused: {rec}"
    );
    let res = pipe2.call("res", "tasks.resume", json!({ "taskIds": [tid_crash] }));
    assert_eq!(res["data"]["succeeded"].as_array().unwrap().len(), 1);
    let done = pipe2.wait_task_until("wdn", &tid_crash, 200, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(done["status"], "completed", "resumed task failed: {done}");
    assert_eq!(
        sha256_hex(&std::fs::read(done["outputs"][0]["absPath"].as_str().unwrap()).unwrap()),
        expected_sha
    );

    // 3. Batch pause/resume + deleteFiles=true isolation in shared directory.
    *st.chunk_delay_ms.write().await = 40;
    let b1 = pipe2.call(
        "b1",
        "tasks.create",
        json!({ "url": url, "saveDir": shared_dir.to_string_lossy(), "filename": "b1.bin" }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let b2 = pipe2.call(
        "b2",
        "tasks.create",
        json!({ "url": url, "saveDir": shared_dir.to_string_lossy(), "filename": "b2.bin" }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let bp = pipe2.call("bp", "tasks.pause", json!({ "taskIds": [b1, b2] }));
    assert_eq!(bp["data"]["succeeded"].as_array().unwrap().len(), 2);
    pipe2.wait_task_until("wb1p", &b1, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "paused"
    });
    pipe2.wait_task_until("wb2p", &b2, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "paused"
    });
    let br = pipe2.call("br", "tasks.resume", json!({ "taskIds": [b1, b2] }));
    assert_eq!(br["data"]["succeeded"].as_array().unwrap().len(), 2);
    let _ = pipe2.call("bp2", "tasks.pause", json!({ "taskIds": [b1, b2] }));

    let t1 = pipe2.call(
        "t1",
        "tasks.create",
        json!({ "url": format!("{}/s1.bin", server.uri()), "saveDir": shared_dir.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let t2 = pipe2.call(
        "t2",
        "tasks.create",
        json!({ "url": format!("{}/s2.bin", server.uri()), "saveDir": shared_dir.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let d1 = pipe2.wait_task_until("wt1", &t1, 100, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    let d2 = pipe2.wait_task_until("wt2", &t2, 100, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    let f1 = d1["outputs"][0]["absPath"].as_str().unwrap().to_string();
    let f2 = d2["outputs"][0]["absPath"].as_str().unwrap().to_string();

    let rm = pipe2.call(
        "rm1",
        "tasks.remove",
        json!({ "taskIds": [t1], "deleteFiles": true }),
    );
    assert_eq!(rm["data"]["succeeded"].as_array().unwrap().len(), 1);
    assert!(!Path::new(&f1).exists());
    assert!(Path::new(&f2).exists());
    assert!(keep_file.exists());

    pipe2.shutdown();
    for h in handles {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ac12_db_migration_rollback_new_save_dir_cleanup_and_windows_reserved_names() {
    let work = TempDir::new().unwrap();

    // 1. Old v1 DB migration failure via real loomi-dl.exe triggers hot backup & atomic rollback.
    let mig_dir = work.path().join("mig-data");
    std::fs::create_dir_all(&mig_dir).unwrap();
    {
        let conn = StateDb::init_v1_schema_for_test(&mig_dir).unwrap();
        conn.execute(
            "INSERT INTO accounts(account_id, provider_id, label, is_default, auto_allow_staging, status, created_at, updated_at)
             VALUES('acc-e2e-1', 'baidu', 'main', 1, 0, 'active', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tasks(id, generation, protocol, save_dir, status, phase, downloaded_bytes, speed_bps, seed_after_complete, allow_staging, retryable, meta_json, created_at, updated_at)
             VALUES('task-e2e-1', 1, 'http', 'D:/dl', 'paused', 'paused', 256, 0, 0, 0, 0, '{}', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let clean_v1_copy = work.path().join("clean-v1.db");
        std::fs::copy(StateDb::db_path(&mig_dir), &clean_v1_copy).unwrap();

        conn.execute_batch(
            "CREATE TRIGGER fail_v2_mig BEFORE INSERT ON schema_meta BEGIN SELECT RAISE(ABORT, 'simulated v2 migration fault'); END;",
        )
        .unwrap();
    }
    let fail_mig = Command::new(bin_path())
        .args(["pipe", "--data-dir"])
        .arg(&mig_dir)
        .env("LOOMI_DL_MASTER_KEY", "e2e-mig-key")
        .output()
        .unwrap();
    assert!(
        !fail_mig.status.success(),
        "migration fault must fail startup"
    );
    assert!(mig_dir.join("state.db.bak.v1").exists());
    {
        let ro = StateDb::open_readonly(&mig_dir).unwrap();
        assert_eq!(ro.schema_version().unwrap(), 1);
        assert_eq!(ro.list_accounts(None).unwrap()[0].account_id, "acc-e2e-1");
    }
    // Restoring clean v1 copy upgrades cleanly to v2 preserving records.
    let retry_mig_dir = work.path().join("mig-retry-data");
    std::fs::create_dir_all(&retry_mig_dir).unwrap();
    std::fs::copy(
        work.path().join("clean-v1.db"),
        StateDb::db_path(&retry_mig_dir),
    )
    .unwrap();
    {
        let mut pipe = PipeSession::spawn(&retry_mig_dir, "e2e-mig-key", &[]);
        let t = pipe.call("t", "tasks.get", json!({ "taskId": "task-e2e-1" }));
        assert_eq!(t["ok"], true);
        assert_eq!(t["data"]["downloadedBytes"], 256);
        let a = pipe.call("a", "accounts.list", json!({}));
        assert_eq!(a["data"][0]["accountId"], "acc-e2e-1");
        pipe.shutdown();
    }

    // 2. Resume with newSaveDir moves download to dir B and cleans .loomi-part/.meta in dir A.
    // Wait until at least one chunk flushes `.meta` while chunk 1 is still downloading.
    let payload: Vec<u8> = (0..(12 * 1024 * 1024))
        .map(|i| ((i * 29 + 1) & 0xff) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    let (st, port, handles) = start_range_server(payload, b"v2".to_vec(), 80).await;
    let dir_a = work.path().join("dir-a");
    let dir_b = work.path().join("dir-b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let mut pipe = PipeSession::spawn(
        &work.path().join("data-move"),
        "e2e-move-key",
        &["--allow-loopback-downloads"],
    );
    let tid = pipe.call(
        "cm",
        "tasks.create",
        json!({ "url": format!("http://127.0.0.1:{port}/blob.bin"), "saveDir": dir_a.to_string_lossy(), "maxConnections": 2 }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    pipe.wait_task_until("wm-run", &tid, 200, Duration::from_millis(10), |tv| {
        tv["status"] == "running" && !find_part_and_meta_files(&dir_a).1.is_empty()
    });
    let _ = pipe.call("pm", "tasks.pause", json!({ "taskIds": [tid] }));
    pipe.wait_task_until("wm-p", &tid, 80, Duration::from_millis(25), |tv| {
        tv["status"] == "paused"
    });
    let (parts_a, metas_a) = find_part_and_meta_files(&dir_a);
    assert!(!parts_a.is_empty() && !metas_a.is_empty());

    *st.chunk_delay_ms.write().await = 0;
    let mv = pipe.call(
        "mv",
        "tasks.resume",
        json!({ "taskIds": [tid], "newSaveDir": dir_b.to_string_lossy() }),
    );
    assert_eq!(mv["data"]["succeeded"].as_array().unwrap().len(), 1);
    let done_mv = pipe.wait_task_until("wm-d", &tid, 200, Duration::from_millis(30), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(done_mv["status"], "completed");
    let moved_out = done_mv["outputs"][0]["absPath"].as_str().unwrap();
    assert!(
        Path::new(moved_out).starts_with(&dir_b),
        "expected output in dir_b, got {moved_out}"
    );
    assert_eq!(sha256_hex(&std::fs::read(moved_out).unwrap()), expected_sha);
    let (parts_after, metas_after) = find_part_and_meta_files(&dir_a);
    assert!(parts_after.is_empty(), "stale .loomi-part left in dir_a");
    assert!(metas_after.is_empty(), "stale .meta left in dir_a");

    // 3. Windows reserved name `CON.txt` and path traversal `../../evil.bin`.
    let safe_dir = work.path().join("safe");
    std::fs::create_dir_all(&safe_dir).unwrap();
    let tid_res = pipe.call(
        "cr",
        "tasks.create",
        json!({ "url": format!("http://127.0.0.1:{port}/reserved"), "saveDir": safe_dir.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let done_res = pipe.wait_task_until("wres", &tid_res, 100, Duration::from_millis(25), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    assert_eq!(
        done_res["status"], "completed",
        "reserved name task failed: {done_res}"
    );
    let res_path = PathBuf::from(done_res["outputs"][0]["absPath"].as_str().unwrap());
    assert_eq!(res_path.file_name().unwrap().to_string_lossy(), "_CON.txt");
    assert_eq!(std::fs::read(&res_path).unwrap(), b"RESERVED");

    let tid_tr = pipe.call(
        "ct",
        "tasks.create",
        json!({ "url": format!("http://127.0.0.1:{port}/traversal"), "saveDir": safe_dir.to_string_lossy() }),
    )["data"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    let done_tr = pipe.wait_task_until("wtr", &tid_tr, 100, Duration::from_millis(25), |tv| {
        tv["status"] == "completed" || tv["status"] == "failed"
    });
    if done_tr["status"] == "failed" {
        assert_eq!(done_tr["errorCode"], "SAVE_DIR_UNWRITABLE_OR_INVALID");
    } else {
        let out_tr = PathBuf::from(done_tr["outputs"][0]["absPath"].as_str().unwrap());
        assert!(
            out_tr
                .canonicalize()
                .unwrap()
                .starts_with(safe_dir.canonicalize().unwrap())
        );
    }
    assert!(!work.path().join("evil.bin").exists());

    pipe.shutdown();
    for h in handles {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_qa_r1_no_resume_pause_and_restart_confirm_sync_409_32() {
    #[derive(Clone)]
    struct SlowNoRangeState {
        payload_v1: Arc<Vec<u8>>,
        payload_v2: Arc<Vec<u8>>,
        chunk_delay_ms: Arc<tokio::sync::RwLock<u64>>,
        force_200: Arc<AtomicBool>,
        no_range_gets: Arc<AtomicUsize>,
        switch_gets: Arc<AtomicUsize>,
    }

    async fn serve_no_range(State(st): State<SlowNoRangeState>) -> Response {
        st.no_range_gets.fetch_add(1, Ordering::AcqRel);
        let delay_ms = *st.chunk_delay_ms.read().await;
        let data = st.payload_v1.clone();
        let total = data.len();
        let body_stream =
            futures_util::stream::unfold((data, 0usize, delay_ms), |(buf, pos, d_ms)| async move {
                if pos >= buf.len() {
                    return None;
                }
                if pos > 0 && d_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(d_ms)).await;
                }
                let next = (pos + 64 * 1024).min(buf.len());
                let chunk = Ok::<_, std::convert::Infallible>(axum::body::Bytes::copy_from_slice(
                    &buf[pos..next],
                ));
                Some((chunk, (buf, next, d_ms)))
            });
        (
            StatusCode::OK,
            [
                (header::CONTENT_LENGTH, total.to_string()),
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            ],
            Body::from_stream(body_stream),
        )
            .into_response()
    }

    async fn serve_range_switch(
        State(st): State<SlowNoRangeState>,
        headers: HeaderMap,
    ) -> Response {
        st.switch_gets.fetch_add(1, Ordering::AcqRel);
        if st.force_200.load(Ordering::Acquire) {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_LENGTH, st.payload_v2.len().to_string()),
                    (header::ETAG, "\"sw-v2\"".to_string()),
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                ],
                st.payload_v2.as_ref().clone(),
            )
                .into_response();
        }
        let delay_ms = *st.chunk_delay_ms.read().await;
        let total = st.payload_v1.len();
        let (start, end, is_partial) = if let Some(val) = headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("bytes="))
        {
            let (s_str, e_str) = val.split_once('-').unwrap_or(("0", ""));
            let s = s_str.parse::<usize>().unwrap_or(0);
            let e = if e_str.is_empty() {
                total.saturating_sub(1)
            } else {
                e_str
                    .parse::<usize>()
                    .unwrap_or(total - 1)
                    .min(total.saturating_sub(1))
            };
            (s, e, true)
        } else {
            (0, total.saturating_sub(1), false)
        };
        let slice = st.payload_v1[start..=end].to_vec();
        let body_stream = futures_util::stream::unfold(
            (slice, 0usize, delay_ms),
            |(buf, pos, d_ms)| async move {
                if pos >= buf.len() {
                    return None;
                }
                if pos > 0 && d_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(d_ms)).await;
                }
                let next = (pos + 64 * 1024).min(buf.len());
                let chunk = Ok::<_, std::convert::Infallible>(axum::body::Bytes::copy_from_slice(
                    &buf[pos..next],
                ));
                Some((chunk, (buf, next, d_ms)))
            },
        );
        if is_partial {
            (
                StatusCode::PARTIAL_CONTENT,
                [
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::ETAG, "\"sw-v1\"".to_string()),
                    (
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{total}"),
                    ),
                    (header::CONTENT_LENGTH, (end - start + 1).to_string()),
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                ],
                Body::from_stream(body_stream),
            )
                .into_response()
        } else {
            (
                StatusCode::OK,
                [
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::ETAG, "\"sw-v1\"".to_string()),
                    (header::CONTENT_LENGTH, total.to_string()),
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                ],
                Body::from_stream(body_stream),
            )
                .into_response()
        }
    }

    let payload_v1: Vec<u8> = (0..(1024 * 1024))
        .map(|i| ((i * 37 + 1) & 0xff) as u8)
        .collect();
    let payload_v2: Vec<u8> = (0..(192 * 1024))
        .map(|i| ((i * 23 + 9) & 0xff) as u8)
        .collect();
    let expected_v1_sha = sha256_hex(&payload_v1);
    let expected_v2_sha = sha256_hex(&payload_v2);

    let st = SlowNoRangeState {
        payload_v1: Arc::new(payload_v1),
        payload_v2: Arc::new(payload_v2),
        chunk_delay_ms: Arc::new(tokio::sync::RwLock::new(80)),
        force_200: Arc::new(AtomicBool::new(false)),
        no_range_gets: Arc::new(AtomicUsize::new(0)),
        switch_gets: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/slow-no-range.bin", get(serve_no_range))
        .route("/range-then-200.bin", get(serve_range_switch))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let no_range_url = format!("http://127.0.0.1:{port}/slow-no-range.bin");
    let switch_url = format!("http://127.0.0.1:{port}/range-then-200.bin");

    let work = TempDir::new().unwrap();
    let dl_pipe = work.path().join("dl-pipe");
    let dl_serve = work.path().join("dl-serve");
    std::fs::create_dir_all(&dl_pipe).unwrap();
    std::fs::create_dir_all(&dl_serve).unwrap();

    // 1. `pipe` channel: slow non-Range 200 -> pause -> noResume=true -> sync 32 with zero extra GET.
    {
        let mut pipe = PipeSession::spawn(
            &work.path().join("data-pipe"),
            "e2e-nr-pipe",
            &["--allow-loopback-downloads"],
        );
        let tid = pipe.call(
            "nr-create",
            "tasks.create",
            json!({ "url": no_range_url, "saveDir": dl_pipe.to_string_lossy(), "maxConnections": 4 }),
        )["data"]["taskId"]
            .as_str()
            .unwrap()
            .to_string();
        let running = pipe.wait_task_until("nr-run", &tid, 120, Duration::from_millis(20), |tv| {
            tv["status"] == "running" && tv["downloadedBytes"].as_u64().unwrap_or(0) > 0
        });
        assert_eq!(
            running["noResume"], true,
            "expected live noResume=true: {running}"
        );

        let p = pipe.call("nr-pause", "tasks.pause", json!({ "taskIds": [tid] }));
        assert_eq!(p["data"]["succeeded"].as_array().unwrap().len(), 1);
        let paused = pipe.wait_task_until("nr-paused", &tid, 80, Duration::from_millis(20), |tv| {
            tv["status"] == "paused"
        });
        assert_eq!(
            paused["noResume"], true,
            "paused task must keep noResume=true: {paused}"
        );

        let gets_before = st.no_range_gets.load(Ordering::Acquire);
        let blocked = pipe.call(
            "nr-res-no",
            "tasks.resume",
            json!({ "taskIds": [tid], "confirmRestart": false }),
        );
        assert!(blocked["data"]["succeeded"].as_array().unwrap().is_empty());
        assert_eq!(blocked["data"]["failed"].as_array().unwrap().len(), 1);
        assert_eq!(blocked["data"]["failed"][0]["id"], tid);
        assert_eq!(
            blocked["data"]["failed"][0]["code"],
            "RESTART_CONFIRM_REQUIRED"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            st.no_range_gets.load(Ordering::Acquire),
            gets_before,
            "sync resume rejection must not issue extra origin GET"
        );

        *st.chunk_delay_ms.write().await = 0;
        let ok = pipe.call(
            "nr-res-yes",
            "tasks.resume",
            json!({ "taskIds": [tid], "confirmRestart": true }),
        );
        assert_eq!(ok["data"]["succeeded"].as_array().unwrap().len(), 1);
        let done = pipe.wait_task_until("nr-done", &tid, 120, Duration::from_millis(25), |tv| {
            tv["status"] == "completed" || tv["status"] == "failed"
        });
        assert_eq!(done["status"], "completed", "confirmRestart failed: {done}");
        assert_eq!(
            sha256_hex(&std::fs::read(done["outputs"][0]["absPath"].as_str().unwrap()).unwrap()),
            expected_v1_sha
        );
        pipe.shutdown();
    }

    // 2. `serve` channel: non-Range 200 pause AND Range->200 failed(32) both reject synchronously with HTTP 409 / exitCode 32 and zero extra GET.
    {
        *st.chunk_delay_ms.write().await = 80;
        let mut child = ChildGuard::new(
            Command::new(bin_path())
                .args([
                    "serve",
                    "--port",
                    "0",
                    "--allow-loopback-downloads",
                    "--data-dir",
                ])
                .arg(work.path().join("data-serve"))
                .env("LOOMI_DL_MASTER_KEY", "e2e-nr-serve")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = child.child.as_mut().unwrap().stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut hs_line = String::new();
        reader.read_line(&mut hs_line).unwrap();
        let hs: Value = serde_json::from_str(&hs_line).unwrap();
        let base_url = hs["url"].as_str().unwrap().to_string();
        let token = hs["token"].as_str().unwrap().to_string();

        loomi_dl_core::init_crypto_provider();
        let client = reqwest::Client::new();

        // 2a. Non-Range 200 slow stream pause -> sync 409/32 -> confirmRestart=true completes.
        let created: Value = client
            .post(format!("{base_url}/v1/tasks"))
            .bearer_auth(&token)
            .json(&json!({ "url": no_range_url, "saveDir": dl_serve.to_string_lossy(), "maxConnections": 4 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tid_a = created["taskId"].as_str().unwrap().to_string();

        let mut started_a = false;
        for _ in 0..120 {
            let tv: Value = client
                .get(format!("{base_url}/v1/tasks/{tid_a}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if tv["status"] == "running" && tv["downloadedBytes"].as_u64().unwrap_or(0) > 0 {
                assert_eq!(tv["noResume"], true);
                started_a = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(started_a, "serve non-Range task did not start");

        let paused_a: Value = client
            .post(format!("{base_url}/v1/tasks/{tid_a}/pause"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused_a["status"], "paused");
        assert_eq!(paused_a["noResume"], true);

        let gets_before_a = st.no_range_gets.load(Ordering::Acquire);
        let resp_409_a = client
            .post(format!("{base_url}/v1/tasks/{tid_a}/resume"))
            .bearer_auth(&token)
            .json(&json!({ "confirmRestart": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_409_a.status().as_u16(), 409);
        let err_a: Value = resp_409_a.json().await.unwrap();
        assert_eq!(err_a["error"]["code"], "RESTART_CONFIRM_REQUIRED");
        assert_eq!(err_a["error"]["exitCode"], 32);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(st.no_range_gets.load(Ordering::Acquire), gets_before_a);

        *st.chunk_delay_ms.write().await = 0;
        let resp_ok_a = client
            .post(format!("{base_url}/v1/tasks/{tid_a}/resume"))
            .bearer_auth(&token)
            .json(&json!({ "confirmRestart": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_ok_a.status().as_u16(), 200);
        let mut done_a = Value::Null;
        for _ in 0..120 {
            let tv: Value = client
                .get(format!("{base_url}/v1/tasks/{tid_a}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if tv["status"] == "completed" || tv["status"] == "failed" {
                done_a = tv;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            done_a["status"], "completed",
            "serve task a failed: {done_a}"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(done_a["outputs"][0]["absPath"].as_str().unwrap()).unwrap()),
            expected_v1_sha
        );

        // 2b. Range -> switch to 200 -> first resume fails(32) persisting noResume=true -> second resume sync 409/32 with zero extra GET.
        *st.chunk_delay_ms.write().await = 80;
        let created_b: Value = client
            .post(format!("{base_url}/v1/tasks"))
            .bearer_auth(&token)
            .json(&json!({ "url": switch_url, "saveDir": dl_serve.to_string_lossy(), "maxConnections": 1 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tid_b = created_b["taskId"].as_str().unwrap().to_string();

        let mut started_b = false;
        for _ in 0..120 {
            let tv: Value = client
                .get(format!("{base_url}/v1/tasks/{tid_b}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if tv["status"] == "running" && tv["downloadedBytes"].as_u64().unwrap_or(0) > 0 {
                assert_eq!(tv["noResume"], false);
                started_b = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(started_b, "serve range task did not start");

        let paused_b: Value = client
            .post(format!("{base_url}/v1/tasks/{tid_b}/pause"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused_b["status"], "paused");

        st.force_200.store(true, Ordering::Release);
        *st.chunk_delay_ms.write().await = 0;
        let r1_b = client
            .post(format!("{base_url}/v1/tasks/{tid_b}/resume"))
            .bearer_auth(&token)
            .json(&json!({ "confirmRestart": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1_b.status().as_u16(), 200);
        let mut failed_b = Value::Null;
        for _ in 0..120 {
            let tv: Value = client
                .get(format!("{base_url}/v1/tasks/{tid_b}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if tv["status"] == "failed" || tv["status"] == "completed" {
                failed_b = tv;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(failed_b["status"], "failed");
        assert_eq!(failed_b["errorCode"], "RESTART_CONFIRM_REQUIRED");
        assert_eq!(failed_b["noResume"], true);

        let gets_before_b2 = st.switch_gets.load(Ordering::Acquire);
        let resp_409_b = client
            .post(format!("{base_url}/v1/tasks/{tid_b}/resume"))
            .bearer_auth(&token)
            .json(&json!({ "confirmRestart": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_409_b.status().as_u16(), 409);
        let err_b: Value = resp_409_b.json().await.unwrap();
        assert_eq!(err_b["error"]["code"], "RESTART_CONFIRM_REQUIRED");
        assert_eq!(err_b["error"]["exitCode"], 32);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(st.switch_gets.load(Ordering::Acquire), gets_before_b2);

        let resp_ok_b = client
            .post(format!("{base_url}/v1/tasks/{tid_b}/resume"))
            .bearer_auth(&token)
            .json(&json!({ "confirmRestart": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_ok_b.status().as_u16(), 200);
        let mut done_b = Value::Null;
        for _ in 0..120 {
            let tv: Value = client
                .get(format!("{base_url}/v1/tasks/{tid_b}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if tv["status"] == "completed" || tv["status"] == "failed" {
                done_b = tv;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            done_b["status"], "completed",
            "serve task b failed: {done_b}"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(done_b["outputs"][0]["absPath"].as_str().unwrap()).unwrap()),
            expected_v2_sha
        );

        child.kill_and_wait();
    }

    server_handle.abort();
}
