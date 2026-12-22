use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use loomi_dl_core::http_engine::{
    HttpDownloadControl, HttpDownloadRequest, HttpDownloader, SourceRefreshHook, SpeedLimiter,
};
use loomi_dl_core::mega_crypto::{MegaCryptoParams, MegaDecryptor};
use loomi_dl_core::models::{ChecksumAlgorithm, ExpectedChecksum};
use loomi_dl_core::{ErrorCode, LoomiResult, init_crypto_provider};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct RangeResponder {
    payload: Arc<Vec<u8>>,
}

impl Respond for RangeResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok())
            && let Some(spec) = range_hdr.strip_prefix("bytes=")
            && let Some((s, e)) = spec.split_once('-')
            && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
        {
            let total = self.payload.len();
            let clamped_end = end.min(total - 1);
            if start > clamped_end {
                return ResponseTemplate::new(416);
            }
            return ResponseTemplate::new(206)
                .insert_header("etag", "\"payload-v1\"")
                .insert_header("accept-ranges", "bytes")
                .insert_header(
                    "content-range",
                    format!("bytes {start}-{clamped_end}/{total}"),
                )
                .insert_header("content-length", (clamped_end - start + 1).to_string())
                .set_body_bytes(self.payload[start..=clamped_end].to_vec());
        }
        ResponseTemplate::new(200)
            .insert_header("content-length", self.payload.len().to_string())
            .set_body_bytes(self.payload.as_slice().to_vec())
    }
}

struct StubRefreshHook {
    new_url: String,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SourceRefreshHook for StubRefreshHook {
    async fn refresh(&self) -> LoomiResult<String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.new_url.clone())
    }
}

fn ctrl() -> HttpDownloadControl {
    HttpDownloadControl {
        cancel: CancellationToken::new(),
        limiter: Arc::new(SpeedLimiter::new(0)),
        on_progress: None,
    }
}

#[tokio::test]
async fn test_http_4conn_range_pause_resume_sha256_match() {
    init_crypto_provider();
    let payload: Vec<u8> = (0..512_000u32).map(|i| (i % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let server = MockServer::start().await;
    let served_ranges = Arc::new(AtomicUsize::new(0));
    let pause_cancel = CancellationToken::new();
    struct CountingRangeResponder {
        payload: Arc<Vec<u8>>,
        served_ranges: Arc<AtomicUsize>,
        cancel_after_first: Option<CancellationToken>,
        cancelled_once: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Respond for CountingRangeResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok())
                && let Some(spec) = range_hdr.strip_prefix("bytes=")
                && let Some((s, e)) = spec.split_once('-')
                && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
            {
                let total = self.payload.len();
                let clamped_end = end.min(total - 1);
                if start > clamped_end {
                    return ResponseTemplate::new(416);
                }
                if range_hdr != "bytes=0-0" {
                    let count = self.served_ranges.fetch_add(1, Ordering::Relaxed) + 1;
                    if count == 1
                        && let Some(ref tok) = self.cancel_after_first
                        && !self.cancelled_once.swap(true, Ordering::Relaxed)
                    {
                        let tok_clone = tok.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            tok_clone.cancel();
                        });
                    }
                    if start >= 128 * 1024 && self.cancel_after_first.is_some() {
                        return ResponseTemplate::new(206)
                            .set_delay(Duration::from_millis(200))
                            .insert_header("accept-ranges", "bytes")
                            .insert_header("etag", "\"big-v1\"")
                            .insert_header(
                                "content-range",
                                format!("bytes {start}-{clamped_end}/{total}"),
                            )
                            .insert_header("content-length", (clamped_end - start + 1).to_string())
                            .set_body_bytes(self.payload[start..=clamped_end].to_vec());
                    }
                }
                return ResponseTemplate::new(206)
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("etag", "\"big-v1\"")
                    .insert_header(
                        "content-range",
                        format!("bytes {start}-{clamped_end}/{total}"),
                    )
                    .insert_header("content-length", (clamped_end - start + 1).to_string())
                    .set_body_bytes(self.payload[start..=clamped_end].to_vec());
            }
            ResponseTemplate::new(200)
                .insert_header("etag", "\"big-v1\"")
                .insert_header("content-length", self.payload.len().to_string())
                .set_body_bytes(self.payload.as_slice().to_vec())
        }
    }
    let cancelled_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    Mock::given(method("GET"))
        .and(path("/big.bin"))
        .respond_with(CountingRangeResponder {
            payload: Arc::new(payload.clone()),
            served_ranges: served_ranges.clone(),
            cancel_after_first: Some(pause_cancel.clone()),
            cancelled_once,
        })
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    // Create existing sibling file to confirm atomic rename never overwrites existing files.
    let existing = dir.path().join("big.bin");
    std::fs::write(&existing, b"keep-me").unwrap();

    let req = HttpDownloadRequest {
        task_id: "t-range".to_string(),
        allow_url_path_filename: true,
        url: format!("{}/big.bin", server.uri()),
        save_dir: dir.path().to_path_buf(),
        max_connections: 4,
        max_chunk_bytes: Some(128 * 1024),
        expected_checksum: Some(ExpectedChecksum {
            algorithm: ChecksumAlgorithm::Sha256,
            hex: expected_sha.clone(),
        }),
        allow_loopback: true,
        retry_backoff: vec![Duration::from_millis(10)],
        ..Default::default()
    };

    // Phase 1: cancel mid-transfer after chunk 0 completes -> leaves resumable .loomi-part + .meta.
    let pause_ctrl = HttpDownloadControl {
        cancel: pause_cancel,
        limiter: Arc::new(SpeedLimiter::new(0)),
        on_progress: None,
    };
    let paused_err = HttpDownloader::download(req.clone(), pause_ctrl)
        .await
        .unwrap_err();
    assert_eq!(paused_err.code, ErrorCode::Interrupted);
    let part = HttpDownloader::part_file_path(dir.path(), "t-range", "0");
    let meta = HttpDownloader::meta_file_path(&part);
    assert!(part.exists());
    assert!(meta.exists());
    let meta_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta).unwrap()).unwrap();
    let completed_before = meta_json["completed_chunks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v.as_bool() == Some(true))
        .count();
    assert!(
        (1..4).contains(&completed_before),
        "expected partial checkpoint (1..4 chunks done), got {completed_before}"
    );

    // Phase 2: resume cleanly; only unfinished chunks are fetched and final SHA-256 matches.
    served_ranges.store(0, Ordering::Relaxed);
    let mut req = req;
    req.url.push_str("?signature=rotated");
    let outcome = HttpDownloader::download(req, ctrl()).await.unwrap();
    let resumed_fetches = served_ranges.load(Ordering::Relaxed);
    assert_eq!(
        resumed_fetches,
        4 - completed_before,
        "resume must fetch only unfinished chunks, not restart from 0"
    );
    assert!(!outcome.no_resume);
    assert_eq!(outcome.output.size_bytes, payload.len() as u64);
    assert_eq!(
        outcome.output.checksum_hex.as_deref(),
        Some(expected_sha.as_str())
    );
    assert!(outcome.output.rel_path.contains("big (1).bin"));
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep-me");
    assert_eq!(std::fs::read(&outcome.output.abs_path).unwrap(), payload);
}

#[tokio::test]
async fn test_http_no_range_fallback_and_restart_confirm_required_32() {
    init_crypto_provider();
    let payload = b"non-resumable payload bytes 1234567890".to_vec();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/stream.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", payload.len().to_string())
                .set_body_bytes(payload.clone()),
        )
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let part = HttpDownloader::part_file_path(dir.path(), "t-nr", "0");
    std::fs::write(&part, b"partial").unwrap();

    // Without confirmRestart -> RESTART_CONFIRM_REQUIRED(32).
    let req_block = HttpDownloadRequest {
        task_id: "t-nr".to_string(),
        url: format!("{}/stream.bin", server.uri()),
        save_dir: dir.path().to_path_buf(),
        max_connections: 4,
        no_resume_hint: true,
        confirm_restart: false,
        allow_loopback: true,
        ..Default::default()
    };
    let err = HttpDownloader::download(req_block, ctrl())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RestartConfirmRequired);
    assert_eq!(err.code.exit_code(), 32);

    // With confirmRestart=true -> completes cleanly.
    let req_ok = HttpDownloadRequest {
        task_id: "t-nr".to_string(),
        url: format!("{}/stream.bin", server.uri()),
        save_dir: dir.path().to_path_buf(),
        max_connections: 4,
        no_resume_hint: true,
        confirm_restart: true,
        allow_loopback: true,
        ..Default::default()
    };
    let outcome = HttpDownloader::download(req_ok, ctrl()).await.unwrap();
    assert!(outcome.no_resume);
    assert_eq!(std::fs::read(&outcome.output.abs_path).unwrap(), payload);
}

#[tokio::test]
async fn test_http_redirect_strips_cookie_cross_domain_unless_allowlisted() {
    init_crypto_provider();
    let origin = MockServer::start().await;
    let target = MockServer::start().await;
    // Rewrite target URI from 127.0.0.1 to localhost so host differs for cross-domain header test.
    let target_port = target.address().port();
    let cross_url = format!("http://localhost:{target_port}/final.bin");

    Mock::given(method("GET"))
        .and(path("/redir"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", cross_url.as_str()))
        .mount(&origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/final.bin"))
        .and(header_exists("cookie"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"WITH_COOKIE".to_vec()))
        .mount(&target)
        .await;

    Mock::given(method("GET"))
        .and(path("/final.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"STRIPPED".to_vec()))
        .mount(&target)
        .await;

    let dir = TempDir::new().unwrap();
    // 1. Default cross-domain redirect strips Cookie.
    let req1 = HttpDownloadRequest {
        task_id: "t-strip".to_string(),
        url: format!("{}/redir", origin.uri()),
        save_dir: dir.path().to_path_buf(),
        cookies: Some("SESSION=secret".to_string()),
        allow_loopback: true,
        ..Default::default()
    };
    let out1 = HttpDownloader::download(req1, ctrl()).await.unwrap();
    assert_eq!(std::fs::read(&out1.output.abs_path).unwrap(), b"STRIPPED");

    // 2. Allowlisted cross-domain host preserves Cookie.
    let req2 = HttpDownloadRequest {
        task_id: "t-keep".to_string(),
        url: format!("{}/redir", origin.uri()),
        save_dir: dir.path().to_path_buf(),
        cookies: Some("SESSION=secret".to_string()),
        redirect_header_allowlist: vec!["localhost".to_string()],
        allow_loopback: true,
        ..Default::default()
    };
    let out2 = HttpDownloader::download(req2, ctrl()).await.unwrap();
    assert_eq!(
        std::fs::read(&out2.output.abs_path).unwrap(),
        b"WITH_COOKIE"
    );
}

#[tokio::test]
async fn test_http_ssrf_and_file_scheme_blocked_20() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    for bad in [
        "file:///C:/Windows/win.ini",
        "http://127.0.0.1:9/a",
        "http://10.0.0.1/a",
    ] {
        let req = HttpDownloadRequest {
            task_id: "t-ssrf".to_string(),
            url: bad.to_string(),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: false,
            ..Default::default()
        };
        let err = HttpDownloader::download(req, ctrl()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidUrl);
        assert_eq!(err.code.exit_code(), 20);
    }
}

#[tokio::test]
async fn test_http_fake_html_27_and_checksum_mismatch_36_and_403_refresh_hook() {
    init_crypto_provider();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/fake.zip"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>login</html>"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/expired.bin"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fresh.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"FRESH_OK".to_vec()))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();

    // Fake HTML -> 27.
    let err_html = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-html".to_string(),
            url: format!("{}/fake.zip", server.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_html.code, ErrorCode::FakeHtmlPage);
    let html_part = HttpDownloader::part_file_path(dir.path(), "t-html", "0");
    assert!(!html_part.exists());
    assert!(!HttpDownloader::meta_file_path(&html_part).exists());

    // 403 triggers refresh hook and downloads fresh URL.
    let calls = Arc::new(AtomicUsize::new(0));
    let out = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-ref".to_string(),
            url: format!("{}/expired.bin", server.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            source_refresh_hook: Some(Arc::new(StubRefreshHook {
                new_url: format!("{}/fresh.bin", server.uri()),
                calls: calls.clone(),
            })),
            retry_backoff: vec![Duration::from_millis(10)],
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(std::fs::read(&out.output.abs_path).unwrap(), b"FRESH_OK");

    // Checksum mismatch -> 36 and removes .loomi-part + .meta.
    let err_ck = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-ck".to_string(),
            url: format!("{}/fresh.bin", server.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            expected_checksum: Some(ExpectedChecksum {
                algorithm: ChecksumAlgorithm::Sha256,
                hex: "0".repeat(64),
            }),
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_ck.code, ErrorCode::IntegrityCheckFailed);
    let ck_part = HttpDownloader::part_file_path(dir.path(), "t-ck", "0");
    assert!(!ck_part.exists());
    assert!(!HttpDownloader::meta_file_path(&ck_part).exists());
}

#[test]
fn test_mega_ctr_range_decrypt_and_cbc_mac_tamper_36() {
    let key = [0x11u8; 16];
    let iv = [0x22u8; 8];
    let plaintext: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(31) % 256) as u8)
        .collect();
    let base_params = MegaCryptoParams::from_raw(key, iv, [0u8; 8]);
    let mac = MegaDecryptor::new(&base_params)
        .unwrap()
        .compute_cbc_mac_bytes(&plaintext);
    let params = MegaCryptoParams::from_raw(key, iv, mac);
    let decryptor = MegaDecryptor::new(&params).unwrap();

    // Encrypt whole buffer symmetrically with CTR, then decrypt an arbitrary unaligned Range slice.
    let mut ciphertext = plaintext.clone();
    decryptor.decrypt_chunk(0, &mut ciphertext);
    assert_ne!(ciphertext, plaintext);

    let mut slice = ciphertext[12345..200_000].to_vec();
    decryptor.decrypt_chunk(12345, &mut slice);
    assert_eq!(slice, plaintext[12345..200_000]);

    let dir = TempDir::new().unwrap();
    let good_file = dir.path().join("good.bin");
    std::fs::write(&good_file, &plaintext).unwrap();
    decryptor.verify_cbc_mac_file(&good_file).unwrap();

    let mut tampered = plaintext;
    tampered[42] ^= 0x01;
    let bad_file = dir.path().join("bad.bin");
    std::fs::write(&bad_file, &tampered).unwrap();
    let err = decryptor.verify_cbc_mac_file(&bad_file).unwrap_err();
    assert_eq!(err.code, ErrorCode::IntegrityCheckFailed);
    assert_eq!(err.code.exit_code(), 36);
}

#[tokio::test]
async fn test_rc3_416_head_check_custom_header_strip_gzip_html_sniff_and_cleanup_on_36() {
    init_crypto_provider();
    let origin = MockServer::start().await;
    let target = MockServer::start().await;
    let target_port = target.address().port();

    // 1. 416 -> HEAD 500 must fail (never fake 0B success).
    Mock::given(method("GET"))
        .and(path("/broken-416"))
        .respond_with(ResponseTemplate::new(416))
        .mount(&origin)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/broken-416"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&origin)
        .await;

    // 2. 416 -> HEAD 200 Content-Length: 0 completes as real 0B file.
    Mock::given(method("GET"))
        .and(path("/empty.bin"))
        .respond_with(ResponseTemplate::new(416))
        .mount(&origin)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/empty.bin"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "0"))
        .mount(&origin)
        .await;

    // 3. Cross-domain redirect must strip custom headers (x-custom-secret) as well as Cookie/Auth.
    let cross_url = format!("http://localhost:{target_port}/custom-check");
    Mock::given(method("GET"))
        .and(path("/redir-custom"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", cross_url.as_str()))
        .mount(&origin)
        .await;
    Mock::given(method("GET"))
        .and(path("/custom-check"))
        .and(header_exists("x-custom-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"LEAKED".to_vec()))
        .mount(&target)
        .await;
    Mock::given(method("GET"))
        .and(path("/custom-check"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"CUSTOM_STRIPPED".to_vec()))
        .mount(&target)
        .await;

    // 4. Gzip compressed payload with Content-Length smaller than decoded bytes completes cleanly.
    let plain = "loomi-dl gzip test payload line!\n".repeat(100);
    let gz_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        "H4sIAAAAAAAEAO3KwQnAIBBFwbtVrAVYlKDIwk9WiBet3joCb86jiMdLk43j01b/ls26FbWZ/O05iUAgEAgEAoFAIBD+Ey61ik/S5AwAAA==",
    )
    .unwrap();
    assert!(gz_bytes.len() < plain.len());
    Mock::given(method("GET"))
        .and(path("/data.txt"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .insert_header("content-length", gz_bytes.len().to_string())
                .set_body_bytes(gz_bytes),
        )
        .mount(&origin)
        .await;

    // 5. First-32B HTML sniff catches disguised HTML even when Content-Type is octet-stream.
    Mock::given(method("GET"))
        .and(path("/disguised.bin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/octet-stream")
                .set_body_bytes(b"<!DOCTYPE html><html><body>blocked</body></html>".to_vec()),
        )
        .mount(&origin)
        .await;

    let dir = TempDir::new().unwrap();

    // Verify 416 -> HEAD 500 fails.
    let err_416 = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-416-bad".to_string(),
            url: format!("{}/broken-416", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            retry_backoff: vec![Duration::from_millis(5)],
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_416.code, ErrorCode::NetworkErrorOrTimeout);

    // Verify 416 -> HEAD 200 Content-Length: 0 succeeds with 0 bytes.
    let out_empty = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-416-ok".to_string(),
            url: format!("{}/empty.bin", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(out_empty.output.size_bytes, 0);

    // Verify custom header stripped cross-domain.
    let mut custom_hdrs = std::collections::BTreeMap::new();
    custom_hdrs.insert("x-custom-secret".to_string(), "topsecret".to_string());
    let out_custom = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-custom".to_string(),
            url: format!("{}/redir-custom", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            headers: custom_hdrs,
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(&out_custom.output.abs_path).unwrap(),
        b"CUSTOM_STRIPPED"
    );

    // Verify gzip decoded payload matches plaintext without length mismatch 36.
    let out_gz = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-gzip".to_string(),
            url: format!("{}/data.txt", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&out_gz.output.abs_path).unwrap(),
        plain
    );

    // Verify first-32B HTML sniff returns FakeHtmlPage(27).
    let err_sniff = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-sniff".to_string(),
            url: format!("{}/disguised.bin", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_sniff.code, ErrorCode::FakeHtmlPage);
    assert_eq!(err_sniff.code.exit_code(), 27);
    let sniff_part = HttpDownloader::part_file_path(dir.path(), "t-sniff", "0");
    assert!(!sniff_part.exists());
    assert!(!HttpDownloader::meta_file_path(&sniff_part).exists());
}

struct MidFlightFallbackResponder {
    payload: Arc<Vec<u8>>,
    range_calls: Arc<AtomicUsize>,
}

impl Respond for MidFlightFallbackResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
            let n = self.range_calls.fetch_add(1, Ordering::Relaxed);
            // Probe (bytes=0-0) answers 206; subsequent chunk requests ignore Range with 200.
            if n == 0 && range_hdr == "bytes=0-0" {
                return ResponseTemplate::new(206)
                    .insert_header("etag", "\"fallback-v1\"")
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("content-range", format!("bytes 0-0/{}", self.payload.len()))
                    .insert_header("content-length", "1")
                    .set_body_bytes(vec![self.payload[0]]);
            }
        }
        ResponseTemplate::new(200)
            .insert_header("content-length", self.payload.len().to_string())
            .set_body_bytes(self.payload.as_slice().to_vec())
    }
}

struct PauseAfterChunkResponder {
    payload: Arc<Vec<u8>>,
    fail_high_chunks: Arc<std::sync::atomic::AtomicBool>,
    served_ranges: Arc<AtomicUsize>,
    meta_path: std::path::PathBuf,
}

impl Respond for PauseAfterChunkResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if let Some(range_hdr) = req.headers.get("range").and_then(|v| v.to_str().ok())
            && let Some(spec) = range_hdr.strip_prefix("bytes=")
            && let Some((s, e)) = spec.split_once('-')
            && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
        {
            if self.fail_high_chunks.load(Ordering::Relaxed) && start >= 128 * 1024 {
                let deadline = std::time::Instant::now() + Duration::from_millis(1000);
                while !self.meta_path.exists() && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                return ResponseTemplate::new(404);
            }
            let total = self.payload.len();
            let clamped = end.min(total - 1);
            if range_hdr != "bytes=0-0" {
                self.served_ranges.fetch_add(1, Ordering::Relaxed);
            }
            return ResponseTemplate::new(206)
                .insert_header("etag", "\"v1-etag\"")
                .insert_header("accept-ranges", "bytes")
                .insert_header("content-range", format!("bytes {start}-{clamped}/{total}"))
                .insert_header("content-length", (clamped - start + 1).to_string())
                .set_body_bytes(self.payload[start..=clamped].to_vec());
        }
        ResponseTemplate::new(200).set_body_bytes(self.payload.as_slice().to_vec())
    }
}

#[tokio::test]
async fn test_rc3_true_resume_midflight_200_fallback_mega_e2e_and_tamper_36_cleans_meta() {
    init_crypto_provider();
    let payload: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(17) % 253) as u8)
        .collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let dir = TempDir::new().unwrap();
    let part = HttpDownloader::part_file_path(dir.path(), "t-real-resume", "0");
    let meta = HttpDownloader::meta_file_path(&part);

    let server = MockServer::start().await;
    let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let served = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/resumable.bin"))
        .respond_with(PauseAfterChunkResponder {
            payload: Arc::new(payload.clone()),
            fail_high_chunks: fail_flag.clone(),
            served_ranges: served.clone(),
            meta_path: meta.clone(),
        })
        .mount(&server)
        .await;

    let fallback_ranges = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/fallback.bin"))
        .respond_with(MidFlightFallbackResponder {
            payload: Arc::new(payload.clone()),
            range_calls: fallback_ranges.clone(),
        })
        .mount(&server)
        .await;

    // 1. First run writes chunk 0..128K and fails on higher chunks -> leaves .loomi-part + .meta.
    let req_resume = HttpDownloadRequest {
        task_id: "t-real-resume".to_string(),
        url: format!("{}/resumable.bin", server.uri()),
        save_dir: dir.path().to_path_buf(),
        max_connections: 4,
        max_chunk_bytes: Some(128 * 1024),
        expected_checksum: Some(ExpectedChecksum {
            algorithm: ChecksumAlgorithm::Sha256,
            hex: expected_sha.clone(),
        }),
        allow_loopback: true,
        retry_backoff: vec![],
        ..Default::default()
    };
    assert!(
        HttpDownloader::download(req_resume.clone(), ctrl())
            .await
            .is_err()
    );
    assert!(part.exists());
    assert!(meta.exists());

    // 2. Resume with server healthy -> only remaining chunks fetched, final SHA-256 matches.
    fail_flag.store(false, Ordering::Relaxed);
    served.store(0, Ordering::Relaxed);
    let out = HttpDownloader::download(req_resume, ctrl()).await.unwrap();
    assert_eq!(served.load(Ordering::Relaxed), 2);
    assert_eq!(
        out.output.checksum_hex.as_deref(),
        Some(expected_sha.as_str())
    );
    assert_eq!(std::fs::read(&out.output.abs_path).unwrap(), payload);

    // 3. Mid-flight 206 -> 200 fallback finishes cleanly and sets no_resume = true.
    let fb = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-fallback".to_string(),
            url: format!("{}/fallback.bin", server.uri()),
            save_dir: dir.path().to_path_buf(),
            max_connections: 4,
            max_chunk_bytes: Some(128 * 1024),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert!(fb.no_resume);
    assert!(fallback_ranges.load(Ordering::Relaxed) > 1);
    assert_eq!(std::fs::read(&fb.output.abs_path).unwrap(), payload);

    // 4. Mega end-to-end download via HttpDownloader (streaming CTR + CBC-MAC) and tamper 36 cleans meta.
    let key = [0x33u8; 16];
    let iv = [0x44u8; 8];
    let mac = MegaDecryptor::new(&MegaCryptoParams::from_raw(key, iv, [0u8; 8]))
        .unwrap()
        .compute_cbc_mac_bytes(&payload);
    let mega_params = MegaCryptoParams::from_raw(key, iv, mac);
    let mut ciphertext = payload.clone();
    MegaDecryptor::new(&mega_params)
        .unwrap()
        .decrypt_chunk(0, &mut ciphertext);
    Mock::given(method("GET"))
        .and(path("/mega.bin"))
        .respond_with(RangeResponder {
            payload: Arc::new(ciphertext.clone()),
        })
        .mount(&server)
        .await;
    let out_mega = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-mega-e2e".to_string(),
            url: format!("{}/mega.bin", server.uri()),
            save_dir: dir.path().to_path_buf(),
            max_connections: 4,
            max_chunk_bytes: Some(128 * 1024),
            mega_crypto: Some(mega_params),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&out_mega.output.abs_path).unwrap(), payload);

    // 5. Mega end-to-end CBC-MAC tamper (36) deletes both .loomi-part and .loomi-part.meta.
    let bad_mega = MegaCryptoParams::from_raw(key, iv, [0xAA; 8]);
    let mega_err = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-mega-tamper".to_string(),
            url: format!("{}/mega.bin", server.uri()),
            save_dir: dir.path().to_path_buf(),
            max_connections: 4,
            max_chunk_bytes: Some(128 * 1024),
            mega_crypto: Some(bad_mega),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(mega_err.code, ErrorCode::IntegrityCheckFailed);
    assert_eq!(mega_err.code.exit_code(), 36);
    let mt_part = HttpDownloader::part_file_path(dir.path(), "t-mega-tamper", "0");
    assert!(!mt_part.exists());
    assert!(!HttpDownloader::meta_file_path(&mt_part).exists());

    // Checksum mismatch (36) deletes both .loomi-part and .loomi-part.meta.
    let bad_err = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-ck-clean".to_string(),
            url: format!("{}/mega.bin", server.uri()),
            save_dir: dir.path().to_path_buf(),
            max_connections: 4,
            max_chunk_bytes: Some(128 * 1024),
            expected_checksum: Some(ExpectedChecksum {
                algorithm: ChecksumAlgorithm::Sha256,
                hex: "f".repeat(64),
            }),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_err.code, ErrorCode::IntegrityCheckFailed);
    let ck_part = HttpDownloader::part_file_path(dir.path(), "t-ck-clean", "0");
    assert!(!ck_part.exists());
    assert!(!HttpDownloader::meta_file_path(&ck_part).exists());
}

#[tokio::test]
async fn test_rc3_round2_416_cross_domain_single_resume_if_range_early_eof_cancel_and_206_gzip() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    init_crypto_provider();
    let origin = MockServer::start().await;
    let target = MockServer::start().await;
    let target_port = target.address().port();
    let dir = TempDir::new().unwrap();

    // 1. 416 -> HEAD cross-domain strips Cookie, Authorization, and custom headers.
    let cross_416 = format!("http://localhost:{target_port}/zero-cross");
    Mock::given(method("GET"))
        .and(path("/redir-416"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", cross_416.as_str()))
        .mount(&origin)
        .await;
    Mock::given(method("GET"))
        .and(path("/zero-cross"))
        .respond_with(ResponseTemplate::new(416))
        .mount(&target)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/zero-cross"))
        .and(header_exists("cookie"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&target)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/zero-cross"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&target)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/zero-cross"))
        .and(header_exists("x-api-token"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&target)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/zero-cross"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "0"))
        .mount(&target)
        .await;
    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert("authorization".to_string(), "Bearer top-secret".to_string());
    hdrs.insert("x-api-token".to_string(), "tok123".to_string());
    let out_416 = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-416-cross".to_string(),
            url: format!("{}/redir-416", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            headers: hdrs,
            cookies: Some("SID=secret".to_string()),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(out_416.output.size_bytes, 0);

    // 2. Multi-conn preallocated `.loomi-part` (zero-filled hole) resumed with max_connections=1 must redownload cleanly.
    let payload: Vec<u8> = (0..100_000u32)
        .map(|i| ((i.wrapping_mul(19) % 251) + 1) as u8)
        .collect();
    let sha_payload = hex::encode(Sha256::digest(&payload));
    Mock::given(method("GET"))
        .and(path("/hole.bin"))
        .respond_with(RangeResponder {
            payload: Arc::new(payload.clone()),
        })
        .mount(&origin)
        .await;
    let hole_part = HttpDownloader::part_file_path(dir.path(), "t-hole", "0");
    let hole_meta = HttpDownloader::meta_file_path(&hole_part);
    std::fs::write(&hole_part, vec![0u8; payload.len()]).unwrap();
    let hole_url = format!("{}/hole.bin", origin.uri());
    let fake_mc_meta = serde_json::json!({
        "url_hash": blake3::hash(hole_url.as_bytes()).to_hex().to_string(),
        "total_bytes": payload.len(),
        "chunk_size": 65536,
        "completed_chunks": [false, false],
        "filename": "hole.bin",
        "no_resume": false,
        "single_stream": false
    });
    std::fs::write(&hole_meta, serde_json::to_vec(&fake_mc_meta).unwrap()).unwrap();
    let out_hole = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-hole".to_string(),
            url: hole_url,
            save_dir: dir.path().to_path_buf(),
            max_connections: 1,
            expected_checksum: Some(ExpectedChecksum {
                algorithm: ChecksumAlgorithm::Sha256,
                hex: sha_payload,
            }),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&out_hole.output.abs_path).unwrap(), payload);

    // 3. Remote ETag change on single-conn resume sends stored old ETag in If-Range -> 200 full v2 without splicing.
    let v1 = b"OLD_VERSION_BYTES_123456".to_vec();
    let v2 = b"NEW_VERSION_BYTES_ABCDEF_LONGER".to_vec();
    let seen_if_range = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    struct EtagChangeResponder {
        v2: Vec<u8>,
        seen_if_range: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl Respond for EtagChangeResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let range_hdr = req.headers.get("range").and_then(|v| v.to_str().ok());
            if let Some(ir) = req.headers.get("if-range").and_then(|v| v.to_str().ok()) {
                self.seen_if_range.lock().unwrap().push(ir.to_string());
            }
            if range_hdr == Some("bytes=0-0") {
                return ResponseTemplate::new(206)
                    .insert_header("etag", "\"v2-etag\"")
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("content-range", format!("bytes 0-0/{}", self.v2.len()))
                    .insert_header("content-length", "1")
                    .set_body_bytes(vec![self.v2[0]]);
            }
            if req.headers.get("if-range").and_then(|v| v.to_str().ok()) == Some("\"v1-etag\"") {
                return ResponseTemplate::new(200)
                    .insert_header("etag", "\"v2-etag\"")
                    .insert_header("content-length", self.v2.len().to_string())
                    .set_body_bytes(self.v2.clone());
            }
            // If wrong (new) ETag were sent, maliciously splice 206 tail so test fails loudly.
            ResponseTemplate::new(206)
                .insert_header("etag", "\"v2-etag\"")
                .insert_header("content-range", format!("bytes 10-30/{}", self.v2.len()))
                .set_body_bytes(self.v2[10..].to_vec())
        }
    }
    Mock::given(method("GET"))
        .and(path("/etag.bin"))
        .respond_with(EtagChangeResponder {
            v2: v2.clone(),
            seen_if_range: seen_if_range.clone(),
        })
        .mount(&origin)
        .await;
    let etag_url = format!("{}/etag.bin", origin.uri());
    let etag_part = HttpDownloader::part_file_path(dir.path(), "t-etag", "0");
    let etag_meta = HttpDownloader::meta_file_path(&etag_part);
    std::fs::write(&etag_part, &v1[..10]).unwrap();
    let old_meta = serde_json::json!({
        "url_hash": blake3::hash(etag_url.as_bytes()).to_hex().to_string(),
        "total_bytes": v2.len(),
        "chunk_size": 0,
        "completed_chunks": [false],
        "filename": "etag.bin",
        "no_resume": false,
        "single_stream": true,
        "etag": "\"v1-etag\""
    });
    std::fs::write(&etag_meta, serde_json::to_vec(&old_meta).unwrap()).unwrap();
    let out_etag = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-etag".to_string(),
            url: etag_url,
            save_dir: dir.path().to_path_buf(),
            max_connections: 1,
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&out_etag.output.abs_path).unwrap(), v2);
    assert!(
        seen_if_range
            .lock()
            .unwrap()
            .iter()
            .any(|v| v == "\"v1-etag\"")
    );

    // 4. Clean TCP early EOF retries and preserves .loomi-part/.meta on exhaustion (never 36).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eof_addr = listener.local_addr().unwrap();
    let eof_hits = Arc::new(AtomicUsize::new(0));
    let eof_hits_srv = eof_hits.clone();
    let srv_task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let hit = eof_hits_srv.fetch_add(1, Ordering::Relaxed);
            if hit == 0 {
                // Probe: 200 without Range support, claiming 100 bytes but sending 40 bytes.
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&[b'A'; 40]).await;
                let _ = sock.shutdown().await;
            } else {
                // Retry attempts: send 40 bytes then cleanly close TCP.
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&[b'A'; 40]).await;
                let _ = sock.shutdown().await;
            }
        }
    });
    let err_eof = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-eof".to_string(),
            url: format!("http://{eof_addr}/short.bin"),
            save_dir: dir.path().to_path_buf(),
            max_connections: 1,
            allow_loopback: true,
            retry_backoff: vec![Duration::from_millis(5)],
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    srv_task.abort();
    assert_eq!(err_eof.code, ErrorCode::NetworkErrorOrTimeout);
    assert!(eof_hits.load(Ordering::Relaxed) >= 3);
    let eof_part = HttpDownloader::part_file_path(dir.path(), "t-eof", "0");
    assert!(eof_part.exists());
    assert!(HttpDownloader::meta_file_path(&eof_part).exists());

    // 5. 206 -> 200 fallback cancels slow sibling worker immediately.
    struct SlowSiblingResponder {
        payload: Arc<Vec<u8>>,
        n: Arc<AtomicUsize>,
    }
    impl Respond for SlowSiblingResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let range_hdr = req.headers.get("range").and_then(|v| v.to_str().ok());
            let idx = self.n.fetch_add(1, Ordering::Relaxed);
            if idx == 0 && range_hdr == Some("bytes=0-0") {
                return ResponseTemplate::new(206)
                    .insert_header("etag", "\"sibling-v1\"")
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("content-range", format!("bytes 0-0/{}", self.payload.len()))
                    .insert_header("content-length", "1")
                    .set_body_bytes(vec![self.payload[0]]);
            }
            if range_hdr.is_some_and(|r| r.starts_with("bytes=65536-")) {
                return ResponseTemplate::new(206)
                    .insert_header("etag", "\"sibling-v1\"")
                    .set_delay(Duration::from_secs(5))
                    .insert_header(
                        "content-range",
                        format!(
                            "bytes 65536-{}/{}",
                            self.payload.len() - 1,
                            self.payload.len()
                        ),
                    )
                    .set_body_bytes(self.payload[65536..].to_vec());
            }
            ResponseTemplate::new(200)
                .insert_header("content-length", self.payload.len().to_string())
                .set_body_bytes(self.payload.as_slice().to_vec())
        }
    }
    let slow_payload = vec![0x5Au8; 128 * 1024];
    Mock::given(method("GET"))
        .and(path("/cancel-sibling.bin"))
        .respond_with(SlowSiblingResponder {
            payload: Arc::new(slow_payload.clone()),
            n: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&origin)
        .await;
    let started = std::time::Instant::now();
    let out_fb = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-fb-cancel".to_string(),
            url: format!("{}/cancel-sibling.bin", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            max_connections: 2,
            max_chunk_bytes: Some(64 * 1024),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert!(out_fb.no_resume);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "slow sibling should be cancelled immediately, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        std::fs::read(&out_fb.output.abs_path).unwrap(),
        slow_payload
    );

    // 6. 206 + gzip on chunk falls back cleanly to single stream without length mismatch 36.
    let plain_gz = "loomi-dl gzip test payload line!\n".repeat(100);
    let gz_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        "H4sIAAAAAAAEAO3KwQnAIBBFwbtVrAVYlKDIwk9WiBet3joCb86jiMdLk43j01b/ls26FbWZ/O05iUAgEAgEAoFAIBD+Ey61ik/S5AwAAA==",
    )
    .unwrap();
    struct MidFlightGzipResponder {
        gz_bytes: Vec<u8>,
        plain_len: usize,
        calls: Arc<AtomicUsize>,
    }
    impl Respond for MidFlightGzipResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let range_hdr = req.headers.get("range").and_then(|v| v.to_str().ok());
            let idx = self.calls.fetch_add(1, Ordering::Relaxed);
            if idx == 0 && range_hdr == Some("bytes=0-0") {
                return ResponseTemplate::new(206)
                    .insert_header("etag", "\"gzip-v1\"")
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("content-range", format!("bytes 0-0/{}", self.plain_len))
                    .insert_header("content-length", "1")
                    .set_body_bytes(vec![b'l']);
            }
            if range_hdr.is_some() {
                return ResponseTemplate::new(206)
                    .insert_header("etag", "\"gzip-v1\"")
                    .insert_header("content-encoding", "gzip")
                    .insert_header(
                        "content-range",
                        format!("bytes 0-{}/{}", self.plain_len - 1, self.plain_len),
                    )
                    .insert_header("content-length", self.gz_bytes.len().to_string())
                    .set_body_bytes(self.gz_bytes.clone());
            }
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .insert_header("content-length", self.gz_bytes.len().to_string())
                .set_body_bytes(self.gz_bytes.clone())
        }
    }
    Mock::given(method("GET"))
        .and(path("/mid-gzip.txt"))
        .respond_with(MidFlightGzipResponder {
            gz_bytes,
            plain_len: plain_gz.len(),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&origin)
        .await;
    let out_mgz = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-mid-gzip".to_string(),
            url: format!("{}/mid-gzip.txt", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            max_connections: 2,
            max_chunk_bytes: Some(64 * 1024),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert!(out_mgz.no_resume);
    let requests = origin.received_requests().await.unwrap();
    for (route, tag) in [
        ("/cancel-sibling.bin", "\"sibling-v1\""),
        ("/mid-gzip.txt", "\"gzip-v1\""),
    ] {
        assert!(requests.iter().any(|req| {
            req.url.path() == route
                && req
                    .headers
                    .get("if-range")
                    .is_some_and(|value| value == tag)
        }));
    }
    assert_eq!(
        std::fs::read_to_string(&out_mgz.output.abs_path).unwrap(),
        plain_gz
    );

    // 7. Single-connection early disconnect resumes cleanly from checkpoint to matching SHA-256.
    let single_payload: Vec<u8> = (0..1024u32).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    let single_sha = hex::encode(Sha256::digest(&single_payload));
    let single_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let single_addr = single_listener.local_addr().unwrap();
    let sp_srv = single_payload.clone();
    let saw_resume_range = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_resume_bg = saw_resume_range.clone();
    let single_srv = tokio::spawn(async move {
        for hit in 0..4 {
            let Ok((mut sock, _)) = single_listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            if req_text.contains("bytes=0-0") || req_text.contains("Range: bytes=0-0") {
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"s-v1\"\r\nContent-Range: bytes 0-0/{}\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
                    sp_srv.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&sp_srv[..1]).await;
            } else if hit == 1 {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: \"s-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    sp_srv.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&sp_srv[..400]).await;
            } else if req_text.to_ascii_lowercase().contains("range: bytes=400-") {
                saw_resume_bg.store(true, Ordering::Relaxed);
                let rem = &sp_srv[400..];
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: \"s-v1\"\r\nContent-Range: bytes 400-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    sp_srv.len() - 1,
                    sp_srv.len(),
                    rem.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(rem).await;
            } else {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: \"s-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    sp_srv.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&sp_srv).await;
            }
            let _ = sock.shutdown().await;
        }
    });
    let out_single_resume = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-single-resume".to_string(),
            url: format!("http://{single_addr}/single.bin"),
            save_dir: dir.path().to_path_buf(),
            max_connections: 1,
            expected_checksum: Some(ExpectedChecksum {
                algorithm: ChecksumAlgorithm::Sha256,
                hex: single_sha,
            }),
            allow_loopback: true,
            retry_backoff: vec![Duration::from_millis(5)],
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    single_srv.abort();
    assert!(
        saw_resume_range.load(Ordering::Relaxed),
        "single-stream retry must resume from byte 400"
    );
    assert_eq!(
        std::fs::read(&out_single_resume.output.abs_path).unwrap(),
        single_payload
    );

    // 8. Single-stream 206 omitting both ETag and Last-Modified when stored_if_range is set,
    //    and 206 with mismatched Content-Range start offset, must restart from 0 without corrupting file.
    for (task_id, route, mode) in [
        ("t-206-noval", "/noval.bin", "no_validator"),
        ("t-206-badcr", "/badcr.bin", "bad_range"),
    ] {
        let full = b"FULL_INTACT_PAYLOAD_0123456789ABCDEF".to_vec();
        let full_resp = full.clone();
        struct Bad206Responder {
            full: Vec<u8>,
            mode: &'static str,
        }
        impl Respond for Bad206Responder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let r = req.headers.get("range").and_then(|v| v.to_str().ok());
                if r == Some("bytes=0-0") {
                    return ResponseTemplate::new(206)
                        .insert_header("accept-ranges", "bytes")
                        .insert_header("etag", "\"orig\"")
                        .insert_header("content-range", format!("bytes 0-0/{}", self.full.len()))
                        .insert_header("content-length", "1")
                        .set_body_bytes(vec![self.full[0]]);
                }
                if r.is_some_and(|v| v.starts_with("bytes=10-")) {
                    if self.mode == "no_validator" {
                        // Omit ETag and Last-Modified completely -> must trigger full restart.
                        return ResponseTemplate::new(206)
                            .insert_header(
                                "content-range",
                                format!("bytes 10-{}/{}", self.full.len() - 1, self.full.len()),
                            )
                            .set_body_bytes(b"CORRUPT_TAIL".to_vec());
                    }
                    // Mismatched Content-Range start offset (5 instead of 10).
                    return ResponseTemplate::new(206)
                        .insert_header("etag", "\"orig\"")
                        .insert_header(
                            "content-range",
                            format!("bytes 5-{}/{}", self.full.len() - 1, self.full.len()),
                        )
                        .set_body_bytes(b"SHIFTED_BAD".to_vec());
                }
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"orig\"")
                    .insert_header("content-length", self.full.len().to_string())
                    .set_body_bytes(self.full.clone())
            }
        }
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(Bad206Responder {
                full: full_resp,
                mode,
            })
            .mount(&origin)
            .await;
        let url = format!("{}{route}", origin.uri());
        let p = HttpDownloader::part_file_path(dir.path(), task_id, "0");
        let m = HttpDownloader::meta_file_path(&p);
        std::fs::write(&p, b"STALE_PART").unwrap();
        let meta = serde_json::json!({
            "url_hash": blake3::hash(url.as_bytes()).to_hex().to_string(),
            "total_bytes": full.len(),
            "chunk_size": 0,
            "completed_chunks": [false],
            "filename": format!("{task_id}.bin"),
            "no_resume": false,
            "single_stream": true,
            "etag": "\"orig\""
        });
        std::fs::write(&m, serde_json::to_vec(&meta).unwrap()).unwrap();
        let res = HttpDownloader::download(
            HttpDownloadRequest {
                task_id: task_id.to_string(),
                url,
                save_dir: dir.path().to_path_buf(),
                max_connections: 1,
                allow_loopback: true,
                ..Default::default()
            },
            ctrl(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&res.output.abs_path).unwrap(), full);
    }
}

#[tokio::test]
async fn test_redirect_after_refresh_strips_added_sensitive_header() {
    init_crypto_provider();
    let origin = MockServer::start().await;
    let target = MockServer::start().await;
    let cross_url = format!(
        "http://localhost:{}/final-after-refresh.bin",
        target.address().port()
    );

    Mock::given(method("GET"))
        .and(path("/expired-401"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&origin)
        .await;
    Mock::given(method("GET"))
        .and(path("/refreshed-redir"))
        .and(header_exists("x-refresh-secret"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", cross_url.as_str()))
        .mount(&origin)
        .await;
    Mock::given(method("GET"))
        .and(path("/final-after-refresh.bin"))
        .and(header_exists("x-refresh-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"LEAKED_REFRESH_SECRET".to_vec()))
        .mount(&target)
        .await;
    Mock::given(method("GET"))
        .and(path("/final-after-refresh.bin"))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(b"REFRESH_HEADER_STRIPPED".to_vec()),
        )
        .mount(&target)
        .await;

    struct FullRefreshHook {
        new_url: String,
    }
    #[async_trait]
    impl SourceRefreshHook for FullRefreshHook {
        async fn refresh(&self) -> LoomiResult<String> {
            Ok(self.new_url.clone())
        }
        async fn refresh_full(&self) -> LoomiResult<loomi_dl_core::http_engine::RefreshedSource> {
            let mut headers = std::collections::BTreeMap::new();
            headers.insert(
                "X-Refresh-Secret".to_string(),
                "super-secret-refresh-token".to_string(),
            );
            Ok(loomi_dl_core::http_engine::RefreshedSource {
                url: self.new_url.clone(),
                headers: Some(headers),
                cookies: None,
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let out = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "t-refresh-strip".to_string(),
            url: format!("{}/expired-401", origin.uri()),
            save_dir: dir.path().to_path_buf(),
            allow_loopback: true,
            source_refresh_hook: Some(Arc::new(FullRefreshHook {
                new_url: format!("{}/refreshed-redir", origin.uri()),
            })),
            retry_backoff: vec![Duration::from_millis(5)],
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(&out.output.abs_path).unwrap(),
        b"REFRESH_HEADER_STRIPPED",
        "cross-domain redirect must strip sensitive headers added by refresh_full()"
    );
}

#[tokio::test]
async fn test_refresh_replaces_redirect_policy_cancels_and_prefers_disposition() {
    use loomi_dl_core::http_engine::RefreshedSource;
    struct Refresh {
        url: String,
        cancel: Option<CancellationToken>,
    }
    #[async_trait]
    impl SourceRefreshHook for Refresh {
        async fn refresh(&self) -> LoomiResult<String> {
            Ok(self.url.clone())
        }
        fn fallback_filename(&self) -> Option<&str> {
            Some("page.bin")
        }
        async fn refresh_after_error(
            &self,
            forbidden: Option<serde_json::Value>,
        ) -> LoomiResult<(RefreshedSource, Option<Vec<String>>)> {
            assert_eq!(forbidden.unwrap()["value"], "expired");
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
                return std::future::pending().await;
            }
            Ok((
                RefreshedSource {
                    url: self.url.clone(),
                    headers: Some([("X-Current".into(), "new".into())].into()),
                    cookies: None,
                },
                Some(vec!["localhost".into()]),
            ))
        }
    }
    let server = MockServer::start().await;
    Mock::given(path("/old"))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(serde_json::json!({"value":"expired"})),
        )
        .mount(&server)
        .await;
    for (name, disposition) in [("file", true), ("fallback", false)] {
        Mock::given(path(format!("/redirect/{name}")))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("http://localhost:{}/{name}", server.address().port()),
            ))
            .mount(&server)
            .await;
        let mut response = ResponseTemplate::new(200).set_body_string("fresh");
        if disposition {
            response = response.insert_header(
                "content-disposition",
                "attachment; filename=plain; filename*=UTF-8''server%20name.bin",
            );
        }
        Mock::given(path(format!("/{name}")))
            .and(wiremock::matchers::header("x-current", "new"))
            .respond_with(response)
            .mount(&server)
            .await;
    }
    for (name, override_name, want) in [
        ("file", None, "server name.bin"),
        ("file", Some("custom.bin"), "custom.bin"),
        ("fallback", None, "page.bin"),
        ("cancel", None, ""),
    ] {
        let dir = TempDir::new().unwrap();
        let control = ctrl();
        let req = HttpDownloadRequest {
            url: format!("{}/old", server.uri()),
            task_id: "refresh".into(),
            save_dir: dir.path().into(),
            allow_loopback: true,
            filename_override: override_name.map(str::to_owned),
            source_refresh_hook: Some(Arc::new(Refresh {
                url: format!("{}/redirect/{name}", server.uri()),
                cancel: (name == "cancel").then(|| control.cancel.clone()),
            })),
            retry_backoff: vec![Duration::ZERO],
            ..Default::default()
        };
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            HttpDownloader::download(req, control),
        )
        .await
        .unwrap();
        if name == "cancel" {
            assert_eq!(outcome.unwrap_err().code, ErrorCode::Interrupted);
        } else {
            assert_eq!(
                std::fs::read(outcome.unwrap().output.abs_path).unwrap(),
                b"fresh"
            );
            assert!(dir.path().join(want).exists());
        }
    }
}

#[tokio::test]
async fn test_signed_single_resume_requires_exact_owner_length_and_strong_validator() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    const SIZE: usize = 512 * 1024;
    for (case, old, new, len, changed_owner, should_resume) in [
        ("valid", Some("\"v1\""), Some("\"v1\""), SIZE, false, true),
        (
            "changed",
            Some("\"v1\""),
            Some("\"v2\""),
            SIZE,
            false,
            false,
        ),
        (
            "weak",
            Some("W/\"v1\""),
            Some("W/\"v1\""),
            SIZE,
            false,
            false,
        ),
        ("absent", None, None, SIZE, false, false),
        (
            "length",
            Some("\"v1\""),
            Some("\"v1\""),
            SIZE + 1,
            false,
            false,
        ),
        ("other", Some("\"v1\""), Some("\"v1\""), SIZE, true, false),
    ] {
        let tail_requests = Arc::new(AtomicUsize::new(0));
        let counter = tail_requests.clone();
        Mock::given(path(format!("/{case}.bin")))
            .respond_with(move |req: &Request| {
                let rotated = req.url.query() == Some("new");
                let tag = if rotated { new } else { old };
                let size = if rotated { len } else { SIZE };
                let byte = if rotated && !should_resume {
                    b'b'
                } else {
                    b'a'
                };
                let range = req.headers.get("range").and_then(|h| h.to_str().ok());
                let mut response = ResponseTemplate::new(if range.is_some() { 206 } else { 200 })
                    .insert_header("accept-ranges", "bytes");
                if let Some(tag) = tag {
                    response = response.insert_header("etag", tag);
                }
                let count = match range {
                    Some("bytes=0-0") => {
                        response =
                            response.insert_header("content-range", format!("bytes 0-0/{size}"));
                        1
                    }
                    Some(value) => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let start: usize = value
                            .strip_prefix("bytes=")
                            .unwrap()
                            .trim_end_matches('-')
                            .parse()
                            .unwrap();
                        response = response.insert_header(
                            "content-range",
                            format!("bytes {start}-{}/{size}", size - 1),
                        );
                        size - start
                    }
                    None => size,
                };
                response.set_body_bytes(vec![byte; count])
            })
            .mount(&server)
            .await;
        let mut req = HttpDownloadRequest {
            task_id: format!("task-{case}"),
            entry_id: "a/b".into(),
            url: format!("{}/{case}.bin?old", server.uri()),
            save_dir: dir.path().into(),
            max_connections: 1,
            allow_loopback: true,
            ..Default::default()
        };
        let mut control = ctrl();
        let cancel = control.cancel.clone();
        control.on_progress = Some(Arc::new(move |written, _, _, _| {
            if written > 0 {
                cancel.cancel()
            }
        }));
        assert_eq!(
            HttpDownloader::download(req.clone(), control)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Interrupted
        );
        let part = HttpDownloader::part_file_path(dir.path(), &req.task_id, &req.entry_id);
        assert!((1..SIZE as u64).contains(&part.metadata().unwrap().len()));
        req.url = format!("{}/{case}.bin?new", server.uri());
        if changed_owner {
            req.entry_id = "a_b".into();
        }
        let out = HttpDownloader::download(req, ctrl()).await.unwrap();
        assert_eq!(
            tail_requests.load(Ordering::SeqCst),
            usize::from(should_resume),
            "{case}"
        );
        assert_eq!(
            std::fs::read(out.output.abs_path).unwrap(),
            vec![if should_resume { b'a' } else { b'b' }; len],
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_round5_explicit_html_leaves_and_disguised_responses() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>document</html>"),
        )
        .mount(&server)
        .await;
    for route in [
        "docs/manual.html",
        "release-notes-archive.html",
        "v1.2.html",
        "docs/manual.pdf",
    ] {
        let outcome = HttpDownloader::download(
            HttpDownloadRequest {
                allow_url_path_filename: true,
                url: format!("{}/{route}", server.uri()),
                save_dir: dir.path().into(),
                allow_loopback: true,
                ..Default::default()
            },
            ctrl(),
        )
        .await;
        if route.ends_with(".html") {
            assert_eq!(
                outcome.unwrap().output.rel_path,
                route.rsplit('/').next().unwrap()
            );
        } else {
            assert_eq!(outcome.unwrap_err().code, ErrorCode::FakeHtmlPage);
        }
    }
}

#[tokio::test]
async fn test_round6_only_strong_validators_allow_initial_ranges_across_retries() {
    const CHUNK: usize = 4 * 1024 * 1024;
    const SIZE: usize = 2 * CHUNK;
    for validator in [
        None,
        Some(("etag", "W/\"same\"")),
        Some(("last-modified", "Sat, 01 Jan 2022 00:00:00 GMT")),
    ] {
        let dir = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let attempts = AtomicUsize::new(0);
        Mock::given(path("/version.bin"))
            .respond_with(move |req: &Request| {
                let range = req.headers.get("range").and_then(|v| v.to_str().ok());
                if let Some(spec) = range.and_then(|s| s.strip_prefix("bytes=")) {
                    let (start, end) = spec.split_once('-').unwrap();
                    let start = start.parse::<usize>().unwrap();
                    let end = end.parse::<usize>().unwrap();
                    if start == CHUNK && attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        return ResponseTemplate::new(503);
                    }
                    let mut response = ResponseTemplate::new(206)
                        .insert_header("content-range", format!("bytes {start}-{end}/{SIZE}"));
                    if let Some((header, value)) = validator {
                        response = response.insert_header(header, value);
                    }
                    let byte = if start == 0 { b'A' } else { b'B' };
                    return response.set_body_bytes(vec![byte; end - start + 1]);
                }
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return ResponseTemplate::new(503);
                }
                ResponseTemplate::new(200).set_body_bytes(vec![b'B'; SIZE])
            })
            .mount(&server)
            .await;
        let result = HttpDownloader::download(
            HttpDownloadRequest {
                save_dir: dir.path().into(),
                url: format!("{}/version.bin", server.uri()),
                max_connections: 2,
                max_chunk_bytes: Some(CHUNK as u64),
                retry_backoff: vec![Duration::ZERO],
                allow_loopback: true,
                ..Default::default()
            },
            ctrl(),
        )
        .await
        .unwrap();
        let payload = std::fs::read(result.output.abs_path).unwrap();
        assert_eq!(payload.len(), SIZE);
        assert_eq!(
            payload.iter().filter(|&&b| b != b'B').count(),
            0,
            "{validator:?}"
        );
        let requests = server.received_requests().await.unwrap();
        let ranges: Vec<_> = requests
            .iter()
            .map(|r| r.headers.get("range").map(|v| v.to_str().unwrap()))
            .collect();
        assert_eq!(ranges, [Some("bytes=0-0"), None, None]);
    }
}

#[tokio::test]
async fn test_round5_reused_url_never_certifies_an_unvalidated_checkpoint() {
    let server = MockServer::start().await;
    Mock::given(path("/signed"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/latest.bin"))
        .mount(&server)
        .await;
    let mut contaminated = Vec::new();
    for single in [true, false] {
        let (size, prefix) = if single {
            (524288, 65536)
        } else {
            (8388608, 4194304)
        };
        let latest = format!("{}/latest.bin", server.uri());
        for (redirect, complete) in [(true, false), (false, false), (false, true)] {
            let dir = TempDir::new().unwrap();
            let initial = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let old = initial.clone();
            let _mock = Mock::given(path("/latest.bin"))
                .respond_with(move |request: &Request| {
                    let byte = if old.load(Ordering::SeqCst) {
                        b'A'
                    } else {
                        b'B'
                    };
                    let range = request.headers.get("range").and_then(|h| h.to_str().ok());
                    if let Some(spec) = range.and_then(|s| s.strip_prefix("bytes=")) {
                        let (start, end) = spec.split_once('-').unwrap();
                        let start = start.parse::<usize>().unwrap();
                        let end = end.parse::<usize>().unwrap_or(size - 1);
                        if byte == b'A' && start == prefix {
                            return ResponseTemplate::new(503).set_delay(Duration::from_secs(10));
                        }
                        let mut response = ResponseTemplate::new(206)
                            .insert_header("content-range", format!("bytes {start}-{end}/{size}"));
                        if !single && byte == b'A' {
                            response = response.insert_header("etag", "\"initial\"");
                        }
                        return response.set_body_bytes(vec![byte; end - start + 1]);
                    }
                    ResponseTemplate::new(200).set_body_bytes(vec![byte; size])
                })
                .mount_as_scoped(&server)
                .await;
            let mut req = HttpDownloadRequest {
                task_id: "version".into(),
                url: if redirect {
                    format!("{}/signed?old", server.uri())
                } else {
                    latest.clone()
                },
                max_connections: if single { 1 } else { 2 },
                save_dir: dir.path().into(),
                allow_loopback: true,
                ..Default::default()
            };
            let part = HttpDownloader::part_file_path(dir.path(), &req.task_id, &req.entry_id);
            let meta = HttpDownloader::meta_file_path(&part);
            let mut control = ctrl();
            let cancel = control.cancel.clone();
            if single {
                control.limiter.set_limit(prefix as u64);
                control.on_progress = Some(Arc::new(move |written, _, _, _| {
                    if written >= prefix as u64 {
                        cancel.cancel();
                    }
                }));
                let result = HttpDownloader::download(req.clone(), control).await;
                assert_eq!(result.unwrap_err().code, ErrorCode::Interrupted);
            } else {
                let download = HttpDownloader::download(req.clone(), control);
                let stop = async {
                    while !meta.exists() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    cancel.cancel();
                };
                let (result, _) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(download, stop)
                })
                .await
                .unwrap();
                assert_eq!(result.unwrap_err().code, ErrorCode::Interrupted);
            }
            let bytes = std::fs::read(&part).unwrap();
            assert!(bytes[..prefix].iter().all(|&b| b == b'A'));
            if single {
                std::fs::write(&part, &bytes[..prefix]).unwrap();
            } else {
                // Current versions only create verified bitmaps. Simulate an older
                // unverified checkpoint while retaining its actual first chunk.
                let mut checkpoint: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&meta).unwrap()).unwrap();
                checkpoint["etag"] = serde_json::Value::Null;
                std::fs::write(&meta, checkpoint.to_string()).unwrap();
            }
            if complete {
                // Simulate a stop between the last checkpoint and the atomic rename.
                std::fs::write(&part, vec![b'A'; size]).unwrap();
                let mut checkpoint: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&meta).unwrap()).unwrap();
                checkpoint["completed_chunks"] =
                    serde_json::json!(vec![true; if single { 1 } else { 2 }]);
                std::fs::write(&meta, checkpoint.to_string()).unwrap();
            }
            initial.store(false, Ordering::SeqCst);
            if redirect {
                req.url = format!("{}/signed?new", server.uri());
            }
            let output = HttpDownloader::download(req, ctrl()).await.unwrap();
            let bytes = std::fs::read(output.output.abs_path).unwrap();
            assert_eq!(bytes.len(), size);
            let stale = bytes.iter().filter(|&&b| b != b'B').count();
            if stale != 0 {
                contaminated.push((single, redirect, complete, stale));
            }
        }
    }
    assert!(
        contaminated.is_empty(),
        "(single, redirect, complete, stale bytes) {contaminated:?}"
    );
}

#[tokio::test]
async fn test_round4_range_redirect_cannot_certify_an_unvalidated_prefix() {
    const SIZE: usize = 512 * 1024;
    const PREFIX: usize = 64 * 1024;
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let req = HttpDownloadRequest {
        task_id: "redirect".into(),
        entry_id: "entry".into(),
        url: format!("{}/old.bin", server.uri()),
        save_dir: dir.path().into(),
        max_connections: 1,
        allow_loopback: true,
        ..Default::default()
    };
    Mock::given(path("/old.bin"))
        .and(wiremock::matchers::header("range", "bytes=0-0"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", format!("bytes 0-0/{SIZE}"))
                .set_body_bytes(vec![b'A']),
        )
        .mount(&server)
        .await;
    Mock::given(path("/old.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'A'; SIZE]))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(path("/old.bin"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/new.bin"))
        .mount(&server)
        .await;
    Mock::given(path("/new.bin"))
        .respond_with(|request: &Request| {
            if request.headers.contains_key("range") {
                ResponseTemplate::new(206)
                    .insert_header("etag", "\"new\"")
                    .insert_header(
                        "content-range",
                        format!("bytes {PREFIX}-{}/{SIZE}", SIZE - 1),
                    )
                    .set_body_bytes(vec![b'B'; SIZE - PREFIX])
            } else {
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"new\"")
                    .set_body_bytes(vec![b'B'; SIZE])
            }
        })
        .mount(&server)
        .await;
    let mut control = ctrl();
    control.limiter.set_limit(PREFIX as u64);
    let cancel = control.cancel.clone();
    control.on_progress = Some(Arc::new(move |written, _, _, _| {
        if written >= PREFIX as u64 {
            cancel.cancel();
        }
    }));
    assert_eq!(
        HttpDownloader::download(req.clone(), control)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Interrupted
    );
    let part = HttpDownloader::part_file_path(dir.path(), &req.task_id, &req.entry_id);
    let bytes = std::fs::read(&part).unwrap();
    assert!(bytes.len() >= PREFIX && bytes.iter().all(|&b| b == b'A'));
    std::fs::write(&part, &bytes[..PREFIX]).unwrap();
    let output = HttpDownloader::download(req, ctrl()).await.unwrap();
    let bytes = std::fs::read(output.output.abs_path).unwrap();
    assert_eq!(bytes.len(), SIZE);
    assert_eq!(bytes.iter().position(|&b| b != b'B'), None);
}

#[tokio::test]
async fn test_round3_single_refresh_never_labels_new_bytes_with_old_probe() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    init_crypto_provider();
    const SIZE: usize = 512 * 1024;
    const BLOCK: usize = 64 * 1024;
    struct Rotate {
        origin: String,
        partial: String,
        rotations: usize,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl SourceRefreshHook for Rotate {
        async fn refresh(&self) -> LoomiResult<String> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(if n + 1 == self.rotations {
                self.partial.clone()
            } else {
                format!("{}/source.bin?{n}", self.origin)
            })
        }
    }
    for (same_url, rotations) in [(false, 1), (true, 2)] {
        let dir = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let ready = Arc::new(AtomicUsize::new(0));
        let phase = ready.clone();
        Mock::given(path("/source.bin"))
            .respond_with(move |req: &Request| {
                let range = req.headers.get("range").and_then(|v| v.to_str().ok());
                if range == Some("bytes=0-0") {
                    return ResponseTemplate::new(206)
                        .insert_header("etag", "\"v1\"")
                        .insert_header("content-range", format!("bytes 0-0/{SIZE}"))
                        .set_body_bytes(vec![b'A']);
                }
                if phase.load(Ordering::SeqCst) == 0 {
                    return ResponseTemplate::new(403);
                }
                let mut response = ResponseTemplate::new(if range.is_some() { 206 } else { 200 })
                    .insert_header("etag", "\"v1\"");
                let start = range.map_or(0, |r| {
                    r.trim_start_matches("bytes=")
                        .trim_end_matches('-')
                        .parse::<usize>()
                        .unwrap()
                });
                if start > 0 {
                    response = response.insert_header(
                        "content-range",
                        format!("bytes {start}-{}/{SIZE}", SIZE - 1),
                    );
                }
                response.set_body_bytes(vec![b'A'; SIZE - start])
            })
            .mount(&server)
            .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let actual = format!("http://{}/partial.bin", listener.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut req = HttpDownloadRequest {
            task_id: "rotate".into(),
            entry_id: "entry".into(),
            save_dir: dir.path().into(),
            url: format!("{}/source.bin?old", server.uri()),
            max_connections: 1,
            allow_loopback: true,
            retry_backoff: vec![Duration::ZERO; 2],
            source_refresh_hook: Some(Arc::new(Rotate {
                origin: server.uri(),
                partial: actual.clone(),
                rotations,
                calls: calls.clone(),
            })),
            ..Default::default()
        };
        let control = ctrl();
        let cancel = control.cancel.clone();
        let part = HttpDownloader::part_file_path(dir.path(), &req.task_id, &req.entry_id);
        let partial_response = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert!(socket.read(&mut [0u8; 2048]).await.unwrap() > 0);
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(&vec![b'B'; BLOCK]).await.unwrap();
            while !part.metadata().is_ok_and(|m| m.len() == BLOCK as u64) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cancel.cancel();
            socket
        };
        let (download, _connection) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                HttpDownloader::download(req.clone(), control),
                partial_response
            )
        })
        .await
        .unwrap();
        assert_eq!(download.unwrap_err().code, ErrorCode::Interrupted);
        assert_eq!(calls.load(Ordering::SeqCst), rotations);
        let prefix = std::fs::read(&part).unwrap();
        assert!(prefix.len() == BLOCK && prefix.iter().all(|b| *b == b'B'));
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(HttpDownloader::meta_file_path(&part)).unwrap())
                .unwrap();
        ready.store(1, Ordering::SeqCst);
        if !same_url {
            req.url = format!("{}/source.bin?fresh", server.uri())
        }
        let out = HttpDownloader::download(req, ctrl()).await.unwrap();
        let bytes = std::fs::read(out.output.abs_path).unwrap();
        assert_eq!(bytes.len(), SIZE);
        assert!(
            bytes.iter().all(|b| *b == b'A'),
            "resumed with stale prefix length {}",
            prefix.len()
        );
        assert!(meta["etag"].is_null());
        assert_eq!(
            meta["url_hash"],
            blake3::hash(actual.as_bytes()).to_hex().to_string()
        );
    }
}

#[tokio::test]
async fn test_round3_multi_rejects_unverified_chunk_before_refresh() {
    init_crypto_provider();
    const CHUNK: usize = 65536;
    const TOTAL: usize = 8 * CHUNK;
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(path("/multi.bin"))
        .respond_with(move |req: &Request| {
            let range = req.headers.get("range").and_then(|v| v.to_str().ok());
            let Some(range) = range else {
                return ResponseTemplate::new(200)
                    .insert_header("etag", "\"v1\"")
                    .set_body_bytes(vec![b'A'; TOTAL]);
            };
            let (start, end) = range.trim_start_matches("bytes=").split_once('-').unwrap();
            let start = start.parse::<usize>().unwrap();
            let end = end.parse::<usize>().unwrap();
            let response = ResponseTemplate::new(206)
                .insert_header("content-range", format!("bytes {start}-{end}/{TOTAL}"));
            if req.url.query() == Some("old") && end > 0 {
                if start == 0 {
                    return response.set_body_bytes(vec![b'B'; CHUNK]);
                }
                return ResponseTemplate::new(403);
            }
            response
                .insert_header("etag", "\"v1\"")
                .set_body_bytes(vec![b'A'; end - start + 1])
        })
        .mount(&server)
        .await;
    let req = HttpDownloadRequest {
        task_id: "refresh-ranges".into(),
        entry_id: "entry".into(),
        save_dir: dir.path().into(),
        url: format!("{}/multi.bin?old", server.uri()),
        max_connections: 2,
        max_chunk_bytes: Some(CHUNK as u64),
        allow_loopback: true,
        retry_backoff: vec![Duration::ZERO],
        source_refresh_hook: Some(Arc::new(StubRefreshHook {
            new_url: format!("{}/multi.bin?new", server.uri()),
            calls: Default::default(),
        })),
        ..Default::default()
    };
    let out = HttpDownloader::download(req, ctrl()).await.unwrap();
    let bytes = std::fs::read(out.output.abs_path).unwrap();
    assert_eq!(bytes.len(), TOTAL);
    assert!(
        bytes.iter().all(|b| *b == b'A'),
        "unverified chunk mixed into the new source"
    );
}

#[tokio::test]
async fn test_unquoted_hex_etag_multiconn_and_single_resume_without_if_range() {
    use std::sync::atomic::AtomicBool;
    init_crypto_provider();
    const HEX_ETAG: &str = "bb349111a81a75ef1fe42a1ef06d8939";
    const CHUNK: usize = 64 * 1024;
    const TOTAL: usize = 8 * CHUNK;
    let payload: Vec<u8> = (0..TOTAL).map(|i| ((i * 7 + 13) % 251) as u8).collect();

    // 1. Multi-connection (4 conns) pause and resume with unquoted 32-hex ETag and zero If-Range headers.
    let dir_multi = TempDir::new().unwrap();
    let server_multi = MockServer::start().await;
    let saw_if_range_multi = Arc::new(AtomicBool::new(false));
    let served_multi = Arc::new(AtomicUsize::new(0));
    let pause_multi = CancellationToken::new();
    let paused_multi = Arc::new(AtomicBool::new(false));
    let first_run_active = Arc::new(AtomicBool::new(true));
    {
        let payload = Arc::new(payload.clone());
        let saw_if_range = saw_if_range_multi.clone();
        let served = served_multi.clone();
        let cancel_on_first = pause_multi.clone();
        let cancelled = paused_multi.clone();
        let delay_tail = first_run_active.clone();
        Mock::given(path("/hex-multi.bin"))
            .respond_with(move |req: &Request| {
                if req.headers.get("if-range").is_some() {
                    saw_if_range.store(true, Ordering::SeqCst);
                }
                let range = req.headers.get("range").and_then(|v| v.to_str().ok());
                let Some(range) = range.and_then(|s| s.strip_prefix("bytes=")) else {
                    return ResponseTemplate::new(200)
                        .insert_header("etag", HEX_ETAG)
                        .set_body_bytes(payload.as_slice().to_vec());
                };
                let (s, e) = range.split_once('-').unwrap();
                let start = s.parse::<usize>().unwrap();
                let end = e.parse::<usize>().unwrap().min(TOTAL - 1);
                if !(start == 0 && end == 0) {
                    let count = served.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 1 && !cancelled.swap(true, Ordering::SeqCst) {
                        let c = cancel_on_first.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            c.cancel();
                        });
                    }
                }
                let mut resp = ResponseTemplate::new(206)
                    .insert_header("etag", HEX_ETAG)
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("content-range", format!("bytes {start}-{end}/{TOTAL}"))
                    .insert_header("content-length", (end - start + 1).to_string())
                    .set_body_bytes(payload[start..=end].to_vec());
                if start >= 2 * CHUNK && delay_tail.load(Ordering::SeqCst) {
                    resp = resp.set_delay(Duration::from_millis(200));
                }
                resp
            })
            .mount(&server_multi)
            .await;
    }

    let req_multi = HttpDownloadRequest {
        task_id: "hex-multi".into(),
        entry_id: "f1".into(),
        save_dir: dir_multi.path().into(),
        url: format!("{}/hex-multi.bin", server_multi.uri()),
        filename_override: Some("hex-multi.bin".into()),
        max_connections: 4,
        max_chunk_bytes: Some(CHUNK as u64),
        allow_loopback: true,
        ..Default::default()
    };
    let paused_ctrl = HttpDownloadControl {
        cancel: pause_multi,
        limiter: Arc::new(SpeedLimiter::new(0)),
        on_progress: None,
    };
    let first = HttpDownloader::download(req_multi.clone(), paused_ctrl).await;
    assert_eq!(first.unwrap_err().code, ErrorCode::Interrupted);
    let meta_path = HttpDownloader::meta_file_path(&HttpDownloader::part_file_path(
        dir_multi.path(),
        "hex-multi",
        "f1",
    ));
    let meta_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    let done_before = meta_json["completed_chunks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v.as_bool() == Some(true))
        .count();
    assert!(done_before >= 1, "expected at least one completed chunk");
    first_run_active.store(false, Ordering::SeqCst);
    let served_before_resume = served_multi.load(Ordering::SeqCst);
    let resumed_out = HttpDownloader::download(req_multi, ctrl()).await.unwrap();
    assert!(!saw_if_range_multi.load(Ordering::SeqCst));
    assert_eq!(std::fs::read(resumed_out.output.abs_path).unwrap(), payload);
    assert_eq!(
        served_multi.load(Ordering::SeqCst) - served_before_resume,
        8 - done_before,
        "expected resume to request only unfinished chunks"
    );

    // 2. Single-stream (1 conn) pause and resume with unquoted 32-hex ETag and zero If-Range headers.
    let dir_single = TempDir::new().unwrap();
    let server_single = MockServer::start().await;
    let saw_if_range_single = Arc::new(AtomicBool::new(false));
    let saw_resume_range_single = Arc::new(AtomicBool::new(false));
    let partial_size = 128 * 1024usize;
    let single_req = HttpDownloadRequest {
        task_id: "hex-single".into(),
        entry_id: "f1".into(),
        save_dir: dir_single.path().into(),
        url: format!("{}/hex-single.bin", server_single.uri()),
        filename_override: Some("hex-single.bin".into()),
        max_connections: 1,
        allow_loopback: true,
        ..Default::default()
    };
    let single_part = HttpDownloader::part_file_path(dir_single.path(), "hex-single", "f1");
    let single_meta = HttpDownloader::meta_file_path(&single_part);
    std::fs::write(&single_part, &payload[..partial_size]).unwrap();
    let owner_hash = {
        let mut h = blake3::Hasher::new();
        h.update(&(single_req.task_id.len() as u64).to_le_bytes());
        h.update(single_req.task_id.as_bytes());
        h.update(single_req.entry_id.as_bytes());
        h.finalize().to_hex().to_string()
    };
    std::fs::write(
        &single_meta,
        serde_json::to_vec(&serde_json::json!({
            "url_hash": blake3::hash(single_req.url.as_bytes()).to_hex().to_string(),
            "owner_hash": owner_hash,
            "total_bytes": TOTAL,
            "chunk_size": 0,
            "completed_chunks": [false],
            "filename": "hex-single.bin",
            "no_resume": false,
            "single_stream": true,
            "etag": HEX_ETAG,
            "last_modified": null
        }))
        .unwrap(),
    )
    .unwrap();
    {
        let payload = Arc::new(payload.clone());
        let saw_if_range = saw_if_range_single.clone();
        let saw_resume = saw_resume_range_single.clone();
        Mock::given(path("/hex-single.bin"))
            .respond_with(move |req: &Request| {
                if req.headers.get("if-range").is_some() {
                    saw_if_range.store(true, Ordering::SeqCst);
                }
                let range = req.headers.get("range").and_then(|v| v.to_str().ok());
                if range == Some("bytes=0-0") {
                    return ResponseTemplate::new(206)
                        .insert_header("etag", HEX_ETAG)
                        .insert_header("accept-ranges", "bytes")
                        .insert_header("content-range", format!("bytes 0-0/{TOTAL}"))
                        .insert_header("content-length", "1")
                        .set_body_bytes(vec![payload[0]]);
                }
                let expected = format!("bytes={partial_size}-");
                if range == Some(expected.as_str()) {
                    saw_resume.store(true, Ordering::SeqCst);
                    let rest = payload[partial_size..].to_vec();
                    return ResponseTemplate::new(206)
                        .insert_header("etag", HEX_ETAG)
                        .insert_header("accept-ranges", "bytes")
                        .insert_header(
                            "content-range",
                            format!("bytes {partial_size}-{}/{TOTAL}", TOTAL - 1),
                        )
                        .insert_header("content-length", rest.len().to_string())
                        .set_body_bytes(rest);
                }
                ResponseTemplate::new(200)
                    .insert_header("etag", HEX_ETAG)
                    .insert_header("content-length", TOTAL.to_string())
                    .set_body_bytes(payload.as_slice().to_vec())
            })
            .mount(&server_single)
            .await;
    }
    let single_out = HttpDownloader::download(single_req, ctrl()).await.unwrap();
    assert!(!saw_if_range_single.load(Ordering::SeqCst));
    assert!(saw_resume_range_single.load(Ordering::SeqCst));
    assert_eq!(std::fs::read(single_out.output.abs_path).unwrap(), payload);
}

#[tokio::test]
async fn test_unquoted_hex_etag_mismatch_restarts_cleanly_and_rejects_empty_or_nonhex() {
    init_crypto_provider();
    const OLD_ETAG: &str = "11111111111111111111111111111111";
    const NEW_ETAG: &str = "22222222222222222222222222222222";
    const CHUNK: usize = 64 * 1024;
    const TOTAL: usize = 4 * CHUNK;

    // 1. Multi-conn switches unquoted ETag on chunk fetch -> must restart cleanly with pure B bytes.
    let dir_multi = TempDir::new().unwrap();
    let server_multi = MockServer::start().await;
    let switched = Arc::new(AtomicUsize::new(0));
    {
        let switched = switched.clone();
        Mock::given(path("/swap-multi.bin"))
            .respond_with(move |req: &Request| {
                let range = req.headers.get("range").and_then(|v| v.to_str().ok());
                if range == Some("bytes=0-0") {
                    return ResponseTemplate::new(206)
                        .insert_header("etag", OLD_ETAG)
                        .insert_header("accept-ranges", "bytes")
                        .insert_header("content-range", format!("bytes 0-0/{TOTAL}"))
                        .insert_header("content-length", "1")
                        .set_body_bytes(vec![b'A']);
                }
                if let Some(spec) = range.and_then(|s| s.strip_prefix("bytes="))
                    && let Some((s, e)) = spec.split_once('-')
                    && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                {
                    let n = switched.fetch_add(1, Ordering::SeqCst);
                    let (etag, byte) = if n == 0 {
                        (OLD_ETAG, b'A')
                    } else {
                        (NEW_ETAG, b'B')
                    };
                    return ResponseTemplate::new(206)
                        .insert_header("etag", etag)
                        .insert_header("accept-ranges", "bytes")
                        .insert_header("content-range", format!("bytes {start}-{end}/{TOTAL}"))
                        .insert_header("content-length", (end - start + 1).to_string())
                        .set_body_bytes(vec![byte; end - start + 1]);
                }
                ResponseTemplate::new(200)
                    .insert_header("etag", NEW_ETAG)
                    .insert_header("content-length", TOTAL.to_string())
                    .set_body_bytes(vec![b'B'; TOTAL])
            })
            .mount(&server_multi)
            .await;
    }
    let out_multi = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "swap-multi".into(),
            entry_id: "f1".into(),
            save_dir: dir_multi.path().into(),
            url: format!("{}/swap-multi.bin", server_multi.uri()),
            filename_override: Some("swap-multi.bin".into()),
            max_connections: 4,
            max_chunk_bytes: Some(CHUNK as u64),
            allow_loopback: true,
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap();
    let bytes_multi = std::fs::read(out_multi.output.abs_path).unwrap();
    assert_eq!(bytes_multi.len(), TOTAL);
    assert!(bytes_multi.iter().all(|b| *b == b'B'));

    // 2. Single-stream resume receives a mismatched unquoted ETag on 206 -> restarts cleanly from 0.
    let dir_single = TempDir::new().unwrap();
    let server_single = MockServer::start().await;
    let partial_len = 32 * 1024usize;
    let single_req = HttpDownloadRequest {
        task_id: "swap-single".into(),
        entry_id: "f1".into(),
        save_dir: dir_single.path().into(),
        url: format!("{}/swap-single.bin", server_single.uri()),
        filename_override: Some("swap-single.bin".into()),
        max_connections: 1,
        allow_loopback: true,
        ..Default::default()
    };
    let single_part = HttpDownloader::part_file_path(dir_single.path(), "swap-single", "f1");
    let single_meta = HttpDownloader::meta_file_path(&single_part);
    std::fs::write(&single_part, vec![b'A'; partial_len]).unwrap();
    let owner_hash = {
        let mut h = blake3::Hasher::new();
        h.update(&(single_req.task_id.len() as u64).to_le_bytes());
        h.update(single_req.task_id.as_bytes());
        h.update(single_req.entry_id.as_bytes());
        h.finalize().to_hex().to_string()
    };
    std::fs::write(
        &single_meta,
        serde_json::to_vec(&serde_json::json!({
            "url_hash": blake3::hash(single_req.url.as_bytes()).to_hex().to_string(),
            "owner_hash": owner_hash,
            "total_bytes": TOTAL,
            "chunk_size": 0,
            "completed_chunks": [false],
            "filename": "swap-single.bin",
            "no_resume": false,
            "single_stream": true,
            "etag": OLD_ETAG,
            "last_modified": null
        }))
        .unwrap(),
    )
    .unwrap();
    Mock::given(path("/swap-single.bin"))
        .respond_with(move |req: &Request| {
            let range = req.headers.get("range").and_then(|v| v.to_str().ok());
            if range == Some("bytes=0-0") {
                return ResponseTemplate::new(206)
                    .insert_header("etag", OLD_ETAG)
                    .insert_header("accept-ranges", "bytes")
                    .insert_header("content-range", format!("bytes 0-0/{TOTAL}"))
                    .insert_header("content-length", "1")
                    .set_body_bytes(vec![b'A']);
            }
            if range == Some(&format!("bytes={partial_len}-")) {
                return ResponseTemplate::new(206)
                    .insert_header("etag", NEW_ETAG)
                    .insert_header("accept-ranges", "bytes")
                    .insert_header(
                        "content-range",
                        format!("bytes {partial_len}-{}/{TOTAL}", TOTAL - 1),
                    )
                    .insert_header("content-length", (TOTAL - partial_len).to_string())
                    .set_body_bytes(vec![b'B'; TOTAL - partial_len]);
            }
            ResponseTemplate::new(200)
                .insert_header("etag", NEW_ETAG)
                .insert_header("content-length", TOTAL.to_string())
                .set_body_bytes(vec![b'B'; TOTAL])
        })
        .mount(&server_single)
        .await;
    let out_single = HttpDownloader::download(single_req, ctrl()).await.unwrap();
    let bytes_single = std::fs::read(out_single.output.abs_path).unwrap();
    assert_eq!(bytes_single.len(), TOTAL);
    assert!(bytes_single.iter().all(|b| *b == b'B'));

    // 3. Empty quoted "", weak W/"...", and non-hex unquoted ETags must never use multi-conn chunks.
    for (idx, bad_etag) in [
        "\"\"",
        "W/\"11111111111111111111111111111111\"",
        "not-a-hex-etag-0123456789abcdef01",
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let range_hits = Arc::new(AtomicUsize::new(0));
        let hits = range_hits.clone();
        Mock::given(path("/bad-etag.bin"))
            .respond_with(move |req: &Request| {
                let range = req.headers.get("range").and_then(|v| v.to_str().ok());
                if range == Some("bytes=0-0") {
                    return ResponseTemplate::new(206)
                        .insert_header("etag", bad_etag)
                        .insert_header("accept-ranges", "bytes")
                        .insert_header("content-range", format!("bytes 0-0/{TOTAL}"))
                        .insert_header("content-length", "1")
                        .set_body_bytes(vec![b'Z']);
                }
                if range.is_some() {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                ResponseTemplate::new(200)
                    .insert_header("etag", bad_etag)
                    .insert_header("content-length", TOTAL.to_string())
                    .set_body_bytes(vec![b'Z'; TOTAL])
            })
            .mount(&server)
            .await;
        let out = HttpDownloader::download(
            HttpDownloadRequest {
                task_id: format!("bad-etag-{idx}"),
                entry_id: "f1".into(),
                save_dir: dir.path().into(),
                url: format!("{}/bad-etag.bin", server.uri()),
                filename_override: Some("bad-etag.bin".into()),
                max_connections: 4,
                max_chunk_bytes: Some(CHUNK as u64),
                allow_loopback: true,
                ..Default::default()
            },
            ctrl(),
        )
        .await
        .unwrap();
        assert_eq!(range_hits.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(out.output.abs_path).unwrap().len(), TOTAL);
    }
}

#[tokio::test]
async fn test_probe_retries_429_503_and_respects_cancel() {
    init_crypto_provider();
    for status in [429u16, 503u16] {
        let dir = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        Mock::given(path("/flaky"))
            .respond_with(move |_req: &Request| {
                let n = calls_ref.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    ResponseTemplate::new(status)
                } else {
                    ResponseTemplate::new(200)
                        .insert_header("content-length", "4")
                        .set_body_bytes(b"OKAY".to_vec())
                }
            })
            .mount(&server)
            .await;
        let out = HttpDownloader::download(
            HttpDownloadRequest {
                task_id: format!("retry-{status}"),
                entry_id: "f1".into(),
                save_dir: dir.path().into(),
                url: format!("{}/flaky", server.uri()),
                filename_override: Some("flaky.bin".into()),
                allow_loopback: true,
                retry_backoff: vec![Duration::from_millis(10), Duration::from_millis(10)],
                ..Default::default()
            },
            ctrl(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(out.output.abs_path).unwrap(), b"OKAY");
        assert!(calls.load(Ordering::SeqCst) >= 3);
    }

    // Exhaustion error codes and retryability.
    for (status, expected_code) in [
        (429u16, ErrorCode::UpstreamHttpError),
        (503u16, ErrorCode::NetworkErrorOrTimeout),
    ] {
        let dir = TempDir::new().unwrap();
        let server = MockServer::start().await;
        Mock::given(path("/always"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        let err = HttpDownloader::download(
            HttpDownloadRequest {
                task_id: format!("exhaust-{status}"),
                entry_id: "f1".into(),
                save_dir: dir.path().into(),
                url: format!("{}/always", server.uri()),
                allow_loopback: true,
                retry_backoff: vec![Duration::from_millis(5), Duration::from_millis(5)],
                ..Default::default()
            },
            ctrl(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, expected_code);
        assert!(err.retryable);
    }

    // Cancellation during retry backoff stops within 200 ms.
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(path("/wait"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_trigger.cancel();
    });
    let started = std::time::Instant::now();
    let err = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "cancel-backoff".into(),
            entry_id: "f1".into(),
            save_dir: dir.path().into(),
            url: format!("{}/wait", server.uri()),
            allow_loopback: true,
            retry_backoff: vec![Duration::from_secs(10)],
            ..Default::default()
        },
        HttpDownloadControl {
            cancel,
            limiter: Arc::new(SpeedLimiter::new(0)),
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Interrupted);
    assert!(
        started.elapsed() < Duration::from_millis(240),
        "backoff cancel took {:?}",
        started.elapsed()
    );

    // TCP ConnectionRefused on a closed local port fails fast without sleeping through probe backoff.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);
    let refused_dir = TempDir::new().unwrap();
    let refused_started = std::time::Instant::now();
    let refused_err = HttpDownloader::download(
        HttpDownloadRequest {
            task_id: "probe-refused".into(),
            entry_id: "f1".into(),
            save_dir: refused_dir.path().into(),
            url: format!("http://{closed_addr}/file"),
            allow_loopback: true,
            retry_backoff: vec![Duration::from_secs(30)],
            ..Default::default()
        },
        ctrl(),
    )
    .await
    .unwrap_err();
    assert_eq!(refused_err.code, ErrorCode::NetworkErrorOrTimeout);
    assert!(
        refused_started.elapsed() < Duration::from_secs(5),
        "connection refused waited through backoff: {:?}",
        refused_started.elapsed()
    );
}

#[test]
fn test_terminal_403_logs_safe_oss_ec_and_xml_code_only() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct WarnCapture(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

    struct FieldVisitor<'a>(&'a mut BTreeMap<String, String>);

    impl tracing::field::Visit for FieldVisitor<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut fields = BTreeMap::new();
                event.record(&mut FieldVisitor(&mut fields));
                self.0.lock().unwrap().push(fields);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = WarnCapture::default();
    let logs = capture.0.clone();
    tracing::subscriber::with_default(capture, || {
        rt.block_on(async {
            init_crypto_provider();
            let cases = [
                (
                    "/safe-xml",
                    Some("0003-00000001"),
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>AccessDenied</Code><Message>SUPER_SECRET_MSG</Message><HostId>SUPER_SECRET_HOST</HostId></Error>".to_string(),
                    "0003-00000001",
                    "AccessDenied",
                ),
                (
                    "/invalid-chars",
                    Some("bad_ec?token=1"),
                    "<Error><Code>bad code?x=1</Code><Message>SECRET</Message></Error>".to_string(),
                    "",
                    "",
                ),
                (
                    "/too-long",
                    Some("123456789012345678901234567890123"),
                    format!("<Error><Code>{}</Code></Error>", "A".repeat(65)),
                    "",
                    "",
                ),
                (
                    "/non-xml",
                    None,
                    "<html><body><Code>NotXml</Code></body></html>".to_string(),
                    "",
                    "",
                ),
                (
                    "/large-xml",
                    Some("0048-00000123"),
                    format!(
                        "<Error><Code>SignatureDoesNotMatch</Code><Message>{}</Message></Error>",
                        "SECRET_PAD_".repeat(1024)
                    ),
                    "0048-00000123",
                    "SignatureDoesNotMatch",
                ),
            ];
            for (route, oss_ec, body, exp_ec, exp_code) in cases {
                logs.lock().unwrap().clear();
                let dir = TempDir::new().unwrap();
                let server = MockServer::start().await;
                let mut tpl = ResponseTemplate::new(403).set_body_string(body);
                if let Some(ec) = oss_ec {
                    tpl = tpl.insert_header("x-oss-ec", ec);
                }
                Mock::given(path(route)).respond_with(tpl).mount(&server).await;
                let err = HttpDownloader::download(
                    HttpDownloadRequest {
                        task_id: "diag-403".into(),
                        entry_id: "f1".into(),
                        save_dir: dir.path().into(),
                        url: format!("{}{}?sig=SUPER_SECRET_SIG", server.uri(), route),
                        allow_loopback: true,
                        retry_backoff: vec![],
                        ..Default::default()
                    },
                    ctrl(),
                )
                .await
                .unwrap_err();
                assert_eq!(err.code, ErrorCode::UpstreamHttpError);
                let captured = logs.lock().unwrap();
                let probe_event = captured
                    .iter()
                    .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                    .unwrap_or_else(|| panic!("missing http_probe warn for {route}: {captured:?}"));
                assert_eq!(
                    probe_event.get("oss_ec").map(String::as_str),
                    Some(exp_ec),
                    "unexpected oss_ec for {route}"
                );
                assert_eq!(
                    probe_event.get("xml_code").map(String::as_str),
                    Some(exp_code),
                    "unexpected xml_code for {route}"
                );
                let serialized = format!("{probe_event:?}");
                for forbidden in [
                    "SUPER_SECRET_SIG",
                    "SUPER_SECRET_MSG",
                    "SUPER_SECRET_HOST",
                    "SECRET_PAD_",
                    route,
                    "sig=",
                ] {
                    assert!(
                        !serialized.contains(forbidden),
                        "forbidden fragment {forbidden} leaked in warn log for {route}: {serialized}"
                    );
                }
            }
        });
    });
}

#[test]
fn test_qa_r3_terminal_403_bom_refresh_exhaustion_and_slow_body_timeout() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct WarnCapture(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

    struct FieldVisitor<'a>(&'a mut BTreeMap<String, String>);

    impl tracing::field::Visit for FieldVisitor<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut fields = BTreeMap::new();
                event.record(&mut FieldVisitor(&mut fields));
                self.0.lock().unwrap().push(fields);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = WarnCapture::default();
    let logs = capture.0.clone();
    tracing::subscriber::with_default(capture, || {
        rt.block_on(async {
            init_crypto_provider();

            // 1. Refresh hook exhausts backoff onto a BOM + whitespace-padded 403 XML response.
            logs.lock().unwrap().clear();
            let dir = TempDir::new().unwrap();
            let server = MockServer::start().await;
            let refresh_calls = Arc::new(AtomicUsize::new(0));
            Mock::given(path("/first-403"))
                .respond_with(ResponseTemplate::new(403).insert_header("x-oss-ec", "0001-FIRST"))
                .mount(&server)
                .await;
            Mock::given(path("/final-403"))
                .respond_with(
                    ResponseTemplate::new(403)
                        .insert_header("x-oss-ec", "  0003-FINAL99  ")
                        .set_body_string(
                            "\u{feff}  <Error xmlns=\"https://example.invalid\"><Code> Access_Denied-1.0 </Code><Message>QA_SECRET_REFRESH_MSG</Message></Error>",
                        ),
                )
                .mount(&server)
                .await;
            let err = HttpDownloader::download(
                HttpDownloadRequest {
                    task_id: "qa-r3-403-refresh".into(),
                    entry_id: "f1".into(),
                    save_dir: dir.path().into(),
                    url: format!("{}/first-403?token=QA_SECRET_TOK1", server.uri()),
                    allow_loopback: true,
                    retry_backoff: vec![Duration::from_millis(5)],
                    source_refresh_hook: Some(Arc::new(StubRefreshHook {
                        new_url: format!("{}/final-403?token=QA_SECRET_TOK2", server.uri()),
                        calls: refresh_calls.clone(),
                    })),
                    ..Default::default()
                },
                ctrl(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::UpstreamHttpError);
            assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
            {
                let captured = logs.lock().unwrap();
                let ev = captured
                    .iter()
                    .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                    .unwrap();
                assert_eq!(ev.get("oss_ec").map(String::as_str), Some("0003-FINAL99"));
                assert_eq!(
                    ev.get("xml_code").map(String::as_str),
                    Some("Access_Denied-1.0")
                );
                let dump = format!("{ev:?}");
                for secret in [
                    "QA_SECRET_REFRESH_MSG",
                    "QA_SECRET_TOK1",
                    "QA_SECRET_TOK2",
                    "/final-403",
                ] {
                    assert!(!dump.contains(secret), "leaked {secret} in {dump}");
                }
            }

            // 2. Empty <Code>, unclosed <Code>, and JSON 403 bodies emit empty xml_code.
            for (route, body) in [
                ("/empty-code", "<Error><Code></Code></Error>"),
                ("/unclosed-code", "<Error><Code>AccessDenied"),
                ("/json-403", "{\"code\":\"AccessDenied\"}"),
            ] {
                logs.lock().unwrap().clear();
                let d = TempDir::new().unwrap();
                let s = MockServer::start().await;
                Mock::given(path(route))
                    .respond_with(ResponseTemplate::new(403).set_body_string(body))
                    .mount(&s)
                    .await;
                let e = HttpDownloader::download(
                    HttpDownloadRequest {
                        task_id: "qa-r3-403-edge".into(),
                        entry_id: "f1".into(),
                        save_dir: d.path().into(),
                        url: format!("{}{route}", s.uri()),
                        allow_loopback: true,
                        retry_backoff: vec![],
                        ..Default::default()
                    },
                    ctrl(),
                )
                .await
                .unwrap_err();
                assert_eq!(e.code, ErrorCode::UpstreamHttpError);
                let captured = logs.lock().unwrap();
                let ev = captured
                    .iter()
                    .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                    .unwrap();
                assert_eq!(ev.get("xml_code").map(String::as_str), Some(""), "{route}");
            }

            // 3. Stalled 403 response body hits the 1s diag timeout promptly while keeping x-oss-ec.
            use tokio::io::AsyncWriteExt;
            logs.lock().unwrap().clear();
            let d = TempDir::new().unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 403 Forbidden\r\nx-oss-ec: 0003-99990001\r\nContent-Length: 200\r\n\r\n<Error><Code>Half",
                        )
                        .await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            });
            let started = std::time::Instant::now();
            let e = HttpDownloader::download(
                HttpDownloadRequest {
                    task_id: "qa-r3-403-slow".into(),
                    entry_id: "f1".into(),
                    save_dir: d.path().into(),
                    url: format!("http://{addr}/slow-403"),
                    allow_loopback: true,
                    retry_backoff: vec![],
                    ..Default::default()
                },
                ctrl(),
            )
            .await
            .unwrap_err();
            let elapsed = started.elapsed();
            srv.abort();
            assert_eq!(e.code, ErrorCode::UpstreamHttpError);
            assert!(
                elapsed < Duration::from_millis(2500),
                "slow 403 body read exceeded timeout budget: {elapsed:?}"
            );
            let captured = logs.lock().unwrap();
            let ev = captured
                .iter()
                .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                .unwrap();
            assert_eq!(ev.get("oss_ec").map(String::as_str), Some("0003-99990001"));
            assert_eq!(ev.get("xml_code").map(String::as_str), Some(""));
        });
    });
}

#[test]
fn test_terminal_403_logs_safe_oss_query_diag_and_rejects_invalid_values() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct WarnCapture(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

    struct FieldVisitor<'a>(&'a mut BTreeMap<String, String>);

    impl tracing::field::Visit for FieldVisitor<'_> {
        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.0
                .insert(field.name().to_string(), format!("bool:{value}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut fields = BTreeMap::new();
                event.record(&mut FieldVisitor(&mut fields));
                self.0.lock().unwrap().push(fields);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = WarnCapture::default();
    let logs = capture.0.clone();
    tracing::subscriber::with_default(capture, || {
        rt.block_on(async {
            init_crypto_provider();
            let add_64 = format!("host;{};x-a", "a".repeat(55));
            assert_eq!(add_64.len(), 64);
            let add_65 = format!("{add_64}b");
            let sig_32 = "OSS4-HMAC-SHA256-0123456789abcde";
            assert_eq!(sig_32.len(), 32);
            let sig_33 = format!("{sig_32}f");
            let cases = [
                (
                    "/v4-ok",
                    "x-oss-additional-headers=host%3Breferer&x-oss-signature-version=OSS4-HMAC-SHA256&x-oss-credential=SECRET_CRED%2F2026&response-content-disposition=attachment%3Bfilename%3D%27a%27",
                    "host;referer",
                    "OSS4-HMAC-SHA256",
                    "bool:true",
                ),
                (
                    "/v4-invalid",
                    "x-oss-additional-headers=Host;BAD!&x-oss-additional-headers=host&x-oss-signature-version=bad_ver?x=1&sig=SECRET_SIG",
                    "",
                    "",
                    "bool:false",
                ),
                (
                    "/v4-too-long",
                    &format!("x-oss-additional-headers={add_65}&x-oss-signature-version={sig_33}&sig=SECRET_LONG"),
                    "",
                    "",
                    "bool:false",
                ),
                (
                    "/v4-exact-max",
                    &format!("x-oss-additional-headers={add_64}&x-oss-signature-version={sig_32}"),
                    add_64.as_str(),
                    sig_32,
                    "bool:false",
                ),
            ];
            for (route, query, exp_add_hdrs, exp_sig_ver, exp_quote) in cases {
                logs.lock().unwrap().clear();
                let dir = TempDir::new().unwrap();
                let server = MockServer::start().await;
                Mock::given(path(route))
                    .respond_with(
                        ResponseTemplate::new(403)
                            .insert_header("x-oss-ec", "0002-00000201")
                            .set_body_string(
                                "<Error><Code>SignatureDoesNotMatch</Code><Message>SECRET_OSS_MSG</Message></Error>",
                            ),
                    )
                    .mount(&server)
                    .await;
                let err = HttpDownloader::download(
                    HttpDownloadRequest {
                        task_id: "diag-403-v4".into(),
                        entry_id: "f1".into(),
                        save_dir: dir.path().into(),
                        url: format!("{}{route}?{query}", server.uri()),
                        allow_loopback: true,
                        retry_backoff: vec![],
                        ..Default::default()
                    },
                    ctrl(),
                )
                .await
                .unwrap_err();
                assert_eq!(err.code, ErrorCode::UpstreamHttpError);
                let captured = logs.lock().unwrap();
                let ev = captured
                    .iter()
                    .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                    .unwrap_or_else(|| panic!("missing http_probe warn for {route}: {captured:?}"));
                assert_eq!(ev.get("oss_ec").map(String::as_str), Some("0002-00000201"));
                assert_eq!(
                    ev.get("xml_code").map(String::as_str),
                    Some("SignatureDoesNotMatch")
                );
                assert_eq!(ev.get("oss_add_hdrs").map(String::as_str), Some(exp_add_hdrs), "{route}");
                assert_eq!(ev.get("oss_sig_ver").map(String::as_str), Some(exp_sig_ver), "{route}");
                assert_eq!(ev.get("has_encoded_quote").map(String::as_str), Some(exp_quote), "{route}");
                let serialized = format!("{ev:?}");
                for forbidden in [
                    "SECRET_CRED",
                    "SECRET_SIG",
                    "SECRET_LONG",
                    "SECRET_OSS_MSG",
                    "x-oss-credential",
                    "response-content-disposition",
                    "bad_ver",
                    "BAD!",
                    "%27",
                    route,
                ] {
                    assert!(
                        !serialized.contains(forbidden),
                        "forbidden fragment {forbidden} leaked for {route}: {serialized}"
                    );
                }
            }
        });
    });
}

#[test]
fn test_qa_r4_terminal_403_query_diag_redirect_refresh_case_and_path_quote() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct WarnCapture(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

    struct FieldVisitor<'a>(&'a mut BTreeMap<String, String>);

    impl tracing::field::Visit for FieldVisitor<'_> {
        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.0
                .insert(field.name().to_string(), format!("bool:{value}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut fields = BTreeMap::new();
                event.record(&mut FieldVisitor(&mut fields));
                self.0.lock().unwrap().push(fields);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = WarnCapture::default();
    let logs = capture.0.clone();
    tracing::subscriber::with_default(capture, || {
        rt.block_on(async {
            init_crypto_provider();

            // 1. Mixed-case query keys, duplicate/empty/secret-laden keys, and %27 only in path.
            for (route, query, exp_add, exp_sig, exp_quote) in [
                (
                    "/path%27quote",
                    "X-OSS-Additional-Headers=host%3Breferer&X-OSS-Signature-Version=OSS4-HMAC-SHA256&sig=QA_R4_SECRET_A",
                    "host;referer",
                    "OSS4-HMAC-SHA256",
                    "bool:false",
                ),
                (
                    "/empty-and-eq",
                    "x-oss-additional-headers=&x-oss-signature-version=",
                    "",
                    "",
                    "bool:false",
                ),
                (
                    "/upper-and-eq",
                    "x-oss-additional-headers=host;tok%3DQA_R4_SECRET_B&x-oss-signature-version=OSS4%20BAD",
                    "",
                    "",
                    "bool:false",
                ),
                (
                    "/dup-first-valid",
                    "x-oss-additional-headers=host&x-oss-additional-headers=bad!&x-oss-signature-version=OSS4-HMAC-SHA256&x-oss-signature-version=bad!",
                    "host",
                    "OSS4-HMAC-SHA256",
                    "bool:false",
                ),
            ] {
                logs.lock().unwrap().clear();
                let dir = TempDir::new().unwrap();
                let server = MockServer::start().await;
                Mock::given(path(route))
                    .respond_with(ResponseTemplate::new(403))
                    .mount(&server)
                    .await;
                let err = HttpDownloader::download(
                    HttpDownloadRequest {
                        task_id: "qa-r4-query-edge".into(),
                        entry_id: "f1".into(),
                        save_dir: dir.path().into(),
                        url: format!("{}{route}?{query}", server.uri()),
                        allow_loopback: true,
                        retry_backoff: vec![],
                        ..Default::default()
                    },
                    ctrl(),
                )
                .await
                .unwrap_err();
                assert_eq!(err.code, ErrorCode::UpstreamHttpError);
                let captured = logs.lock().unwrap();
                let ev = captured
                    .iter()
                    .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                    .unwrap();
                assert_eq!(
                    ev.get("oss_add_hdrs").map(String::as_str),
                    Some(exp_add),
                    "{route}"
                );
                assert_eq!(
                    ev.get("oss_sig_ver").map(String::as_str),
                    Some(exp_sig),
                    "{route}"
                );
                assert_eq!(
                    ev.get("has_encoded_quote").map(String::as_str),
                    Some(exp_quote),
                    "{route}"
                );
                let dump = format!("{ev:?}");
                for forbidden in ["QA_R4_SECRET_A", "QA_R4_SECRET_B", route, "tok="] {
                    assert!(!dump.contains(forbidden), "leaked {forbidden} in {dump}");
                }
            }

            // 2. 302 redirect target metadata is logged without leaking the redirect URL.
            logs.lock().unwrap().clear();
            let dir = TempDir::new().unwrap();
            let server = MockServer::start().await;
            let redir_target = format!(
                "{}/oss-hop?x-oss-additional-headers=host%3Brange&x-oss-signature-version=OSS4-HMAC-SHA256&d=QA_R4_REDIR_%27x%27",
                server.uri()
            );
            Mock::given(path("/start-redir"))
                .respond_with(
                    ResponseTemplate::new(302).insert_header("location", redir_target.as_str()),
                )
                .mount(&server)
                .await;
            Mock::given(path("/oss-hop"))
                .respond_with(
                    ResponseTemplate::new(403)
                        .insert_header("x-oss-ec", "0002-00000201")
                        .set_body_string("<Error><Code>SignatureDoesNotMatch</Code></Error>"),
                )
                .mount(&server)
                .await;
            let err = HttpDownloader::download(
                HttpDownloadRequest {
                    task_id: "qa-r4-redir-403".into(),
                    entry_id: "f1".into(),
                    save_dir: dir.path().into(),
                    url: format!("{}/start-redir?init=QA_R4_INIT", server.uri()),
                    allow_loopback: true,
                    retry_backoff: vec![],
                    ..Default::default()
                },
                ctrl(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::UpstreamHttpError);
            {
                let captured = logs.lock().unwrap();
                let ev = captured
                    .iter()
                    .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                    .unwrap();
                assert_eq!(ev.get("oss_add_hdrs").map(String::as_str), Some("host;range"));
                assert_eq!(
                    ev.get("oss_sig_ver").map(String::as_str),
                    Some("OSS4-HMAC-SHA256")
                );
                assert_eq!(
                    ev.get("has_encoded_quote").map(String::as_str),
                    Some("bool:true")
                );
                let dump = format!("{ev:?}");
                for forbidden in ["QA_R4_REDIR_", "QA_R4_INIT", "/oss-hop", "/start-redir", "%27"] {
                    assert!(!dump.contains(forbidden), "leaked {forbidden} in {dump}");
                }
            }

            // 3. Refreshed terminal 403 logs only the final response metadata (zero bleed-over).
            logs.lock().unwrap().clear();
            let dir = TempDir::new().unwrap();
            let server = MockServer::start().await;
            let refresh_calls = Arc::new(AtomicUsize::new(0));
            Mock::given(path("/r1"))
                .respond_with(ResponseTemplate::new(403).insert_header("x-oss-ec", "0001-STALE"))
                .mount(&server)
                .await;
            Mock::given(path("/r2"))
                .respond_with(ResponseTemplate::new(403))
                .mount(&server)
                .await;
            let err = HttpDownloader::download(
                HttpDownloadRequest {
                    task_id: "qa-r4-refresh-clear".into(),
                    entry_id: "f1".into(),
                    save_dir: dir.path().into(),
                    url: format!(
                        "{}/r1?x-oss-additional-headers=host&x-oss-signature-version=OSS4-HMAC-SHA256&a=%27",
                        server.uri()
                    ),
                    allow_loopback: true,
                    retry_backoff: vec![Duration::from_millis(5)],
                    source_refresh_hook: Some(Arc::new(StubRefreshHook {
                        new_url: format!("{}/r2?clean=1", server.uri()),
                        calls: refresh_calls.clone(),
                    })),
                    ..Default::default()
                },
                ctrl(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::UpstreamHttpError);
            assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
            let captured = logs.lock().unwrap();
            let ev = captured
                .iter()
                .find(|f| f.get("phase").map(String::as_str) == Some("http_probe"))
                .unwrap();
            assert_eq!(ev.get("oss_ec").map(String::as_str), Some(""));
            assert_eq!(ev.get("oss_add_hdrs").map(String::as_str), Some(""));
            assert_eq!(ev.get("oss_sig_ver").map(String::as_str), Some(""));
            assert_eq!(
                ev.get("has_encoded_quote").map(String::as_str),
                Some("bool:false")
            );
        });
    });
}
