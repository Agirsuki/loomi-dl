use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aes::Aes128;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeEncrypt, KeyIvInit};
use cbc::Encryptor as CbcEncryptor;
use librqbit::spawn_utils::BlockingSpawner;
use librqbit::{CreateTorrentOptions, create_torrent};
use loomi_dl_core::bt_engine::{
    BtAddRequest, BtEngine, BtEngineConfig, BtInspectRequest, BtSource,
};
use loomi_dl_core::http_engine::SpeedLimiter;
use loomi_dl_core::models::ProxyConfig;
use loomi_dl_core::stream_engine::{
    StreamDownloadControl, StreamDownloadRequest, StreamEngine, StreamInspectRequest,
};
use loomi_dl_core::{ErrorCode, JobObjectGuard, init_crypto_provider, resolve_ffmpeg_path};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

type Aes128CbcEnc = CbcEncryptor<Aes128>;

fn generate_tiny_ts(out_path: &std::path::Path, ffmpeg: &std::path::Path) {
    let status = std::process::Command::new(ffmpeg)
        .args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=64x64:d=0.5",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=44100:cl=mono",
            "-shortest",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-c:a",
            "aac",
            "-f",
            "mpegts",
        ])
        .arg(out_path)
        .status()
        .unwrap();
    assert!(status.success(), "ffmpeg failed generating sample ts");
}

#[tokio::test]
async fn test_hls_aes128_inspect_select_mux_custom_headers_and_cancel_kills_ffmpeg() {
    init_crypto_provider();
    let ffmpeg = resolve_ffmpeg_path(None, None).expect("ffmpeg must be installed in PATH");
    let work = TempDir::new().unwrap();
    let ts_path = work.path().join("sample.ts");
    generate_tiny_ts(&ts_path, &ffmpeg);
    let plain_ts = std::fs::read(&ts_path).unwrap();

    let key = [0x42u8; 16];
    let iv = [0x01u8; 16];
    let enc_ts = Aes128CbcEnc::new(&key.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(&plain_ts);

    let server = MockServer::start().await;
    let master = "#EXTM3U\n\
#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360,CODECS=\"avc1.42e01e,mp4a.40.2\"\n\
low/index.m3u8\n\
#EXT-X-STREAM-INF:BANDWIDTH=2400000,RESOLUTION=1280x720,CODECS=\"avc1.4d401f,mp4a.40.2\"\n\
hd/index.m3u8\n";
    let media = "#EXTM3U\n\
#EXT-X-VERSION:3\n\
#EXT-X-TARGETDURATION:2\n\
#EXT-X-MEDIA-SEQUENCE:0\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"/enc.key\",IV=0x01010101010101010101010101010101\n\
#EXTINF:0.5,\n\
seg0.ts\n\
#EXT-X-ENDLIST\n";

    Mock::given(method("GET"))
        .and(path("/master.m3u8"))
        .and(header("x-custom-auth", "tok-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_string(master))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/low/index.m3u8"))
        .and(header("x-custom-auth", "tok-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_string(media))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hd/index.m3u8"))
        .and(header("x-custom-auth", "tok-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_string(media))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/enc.key"))
        .and(header("x-custom-auth", "tok-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(key.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/low/seg0.ts"))
        .and(header("x-custom-auth", "tok-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(enc_ts.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hd/seg0.ts"))
        .and(header("x-custom-auth", "tok-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(enc_ts))
        .mount(&server)
        .await;

    let mut headers = BTreeMap::new();
    headers.insert("x-custom-auth".to_string(), "tok-ok".to_string());

    let inspected = StreamEngine::inspect(&StreamInspectRequest {
        url: format!("{}/master.m3u8", server.uri()),
        headers: headers.clone(),
        allow_loopback: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(inspected.protocol, "hls");
    assert_eq!(inspected.variants.len(), 2);

    // Invalid variantId returns INVALID_ARGUMENT(13).
    let bad_var = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "hls-bad".to_string(),
            url: format!("{}/master.m3u8", server.uri()),
            save_dir: work.path().join("out"),
            headers: headers.clone(),
            stream_quality: Some("v99".to_string()),
            ffmpeg_path: Some(ffmpeg.clone()),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(bad_var.code, ErrorCode::InvalidArgument);

    // Download using fallback resolution selector "480p" (falls back to 360p v0).
    let saw_mux = Arc::new(AtomicBool::new(false));
    let saw_mux_cb = saw_mux.clone();
    let out_dir = work.path().join("out");
    let out = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "hls-ok".to_string(),
            url: format!("{}/master.m3u8", server.uri()),
            save_dir: out_dir.clone(),
            headers,
            stream_quality: Some("480p".to_string()),
            ffmpeg_path: Some(ffmpeg.clone()),
            allow_loopback: true,
            retry_backoff: vec![Duration::from_millis(10)],
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: Some(Arc::new(move |phase, _, _, _, _| {
                if phase == "muxing" {
                    saw_mux_cb.store(true, Ordering::Relaxed);
                }
            })),
        },
    )
    .await
    .unwrap();
    assert!(out.size_bytes > 0);
    assert!(saw_mux.load(Ordering::Relaxed));
    assert!(!out_dir.join(".loomi-stream-hls-ok").exists());

    // Pre-cancelled download exits promptly with Interrupted(130).
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "hls-cancel".to_string(),
            url: format!("{}/master.m3u8", server.uri()),
            save_dir: out_dir,
            ffmpeg_path: Some(ffmpeg),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: cancelled,
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Interrupted);
}

#[tokio::test]
async fn test_dash_mpd_inspect_fallback_and_drm_live_rejected_28() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let vod_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT10S" minBufferTime="PT2S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <Representation id="1" bandwidth="500000" width="640" height="360" codecs="avc1.42e01e">
        <BaseURL>v360.mp4</BaseURL>
      </Representation>
      <Representation id="2" bandwidth="1500000" width="1280" height="720" codecs="avc1.4d401f">
        <BaseURL>v720.mp4</BaseURL>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
    let drm_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" minBufferTime="PT2S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc"/>
      <Representation id="1" bandwidth="500000" width="640" height="360">
        <BaseURL>v.mp4</BaseURL>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
    let live_hls = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXTINF:2.0,\nseg0.ts\n";

    Mock::given(method("GET"))
        .and(path("/vod.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(vod_mpd))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/drm.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(drm_mpd))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/live.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(live_hls))
        .mount(&server)
        .await;

    let inspected = StreamEngine::inspect(&StreamInspectRequest {
        url: format!("{}/vod.mpd", server.uri()),
        allow_loopback: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(inspected.protocol, "dash");
    assert_eq!(inspected.variants.len(), 2);

    let drm_err = StreamEngine::inspect(&StreamInspectRequest {
        url: format!("{}/drm.mpd", server.uri()),
        allow_loopback: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(drm_err.code, ErrorCode::DrmProtected);
    assert_eq!(drm_err.code.exit_code(), 28);

    let live_err = StreamEngine::inspect(&StreamInspectRequest {
        url: format!("{}/live.m3u8", server.uri()),
        allow_loopback: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(live_err.code, ErrorCode::LiveStreamUnsupported);
    assert_eq!(live_err.code.exit_code(), 28);
}

#[tokio::test]
async fn test_stream_missing_ffmpeg_24_and_mux_failed_37() {
    init_crypto_provider();
    let dir = TempDir::new().unwrap();
    let err = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "no-ff".to_string(),
            url: "http://127.0.0.1:9/a.m3u8".to_string(),
            save_dir: dir.path().to_path_buf(),
            ffmpeg_path: None,
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: None,
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::FfmpegMissing);
    assert_eq!(err.code.exit_code(), 24);

    // Invalid segment bytes fed into real FFmpeg must yield FFMPEG_MUX_FAILED(37).
    let ffmpeg = resolve_ffmpeg_path(None, None).unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/bad.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXTINF:2.0,\nbad.ts\n#EXT-X-ENDLIST\n",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bad.ts"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"not-a-valid-mpegts".to_vec()))
        .mount(&server)
        .await;
    let mux_err = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "bad-mux".to_string(),
            url: format!("{}/bad.m3u8", server.uri()),
            save_dir: dir.path().to_path_buf(),
            ffmpeg_path: Some(ffmpeg),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: None,
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(mux_err.code, ErrorCode::FfmpegMuxFailed);
    assert_eq!(mux_err.code.exit_code(), 37);
}

#[tokio::test]
async fn test_bt_local_torrent_inspect_pagination_expire_update_files_resumes_paused_completed_and_stop_seeding()
 {
    init_crypto_provider();
    let work = TempDir::new().unwrap();
    let src_dir = work.path().join("pack");
    std::fs::create_dir_all(&src_dir).unwrap();
    for i in 0..5 {
        let data = vec![b'a' + i as u8; 16 * 1024];
        std::fs::write(src_dir.join(format!("file_{i}.bin")), data).unwrap();
    }

    let spawner = BlockingSpawner::new(2);
    let created = create_torrent(
        &src_dir,
        CreateTorrentOptions {
            name: Some("pack"),
            trackers: vec![],
            piece_length: Some(16 * 1024),
        },
        &spawner,
    )
    .await
    .unwrap();
    let torrent_path = work.path().join("pack.torrent");
    std::fs::write(&torrent_path, created.as_bytes().unwrap()).unwrap();

    let engine = BtEngine::new(BtEngineConfig {
        state_dir: work.path().join("state"),
        default_download_dir: work.path().join("dl"),
        enable_dht: false,
        enable_listen: false,
        listen_addr: None,
        metadata_timeout: Duration::from_secs(5),
    })
    .await
    .unwrap();

    // Missing torrent file -> 57.
    let miss_err = engine
        .inspect(BtInspectRequest {
            source: BtSource::TorrentFilePath(PathBuf::from(work.path().join("missing.torrent"))),
            cursor: None,
            limit: Some(2),
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap_err();
    assert_eq!(miss_err.code, ErrorCode::ResourceNotFound);

    // Paginate 5-file torrent with limit=2 reusing inspectToken.
    let page1 = engine
        .inspect(BtInspectRequest {
            source: BtSource::TorrentFilePath(torrent_path.clone()),
            cursor: None,
            limit: Some(2),
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(page1.total_files, 5);
    assert_eq!(page1.files.len(), 2);
    assert_eq!(page1.next_cursor.as_deref(), Some("2"));

    let page2 = engine
        .inspect(BtInspectRequest {
            source: BtSource::InspectToken(page1.inspect_token.clone()),
            cursor: page1.next_cursor.clone(),
            limit: Some(2),
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(page2.files.len(), 2);
    assert_eq!(page2.next_cursor.as_deref(), Some("4"));

    // Expire token -> BT_INSPECT_EXPIRED(49).
    engine.expire_inspect_for_test(&page1.inspect_token).await;
    let exp_err = engine
        .inspect(BtInspectRequest {
            source: BtSource::InspectToken(page1.inspect_token.clone()),
            cursor: None,
            limit: Some(2),
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap_err();
    assert_eq!(exp_err.code, ErrorCode::BtInspectExpired);

    // Empty selectedFileIndices -> 13.
    let empty_err = engine
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(torrent_path.clone()),
            save_dir: work.path().join("dl"),
            selected_file_indices: Some(vec![]),
            seed_after_complete: false,
            initial_peers: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap_err();
    assert_eq!(empty_err.code, ErrorCode::InvalidArgument);

    // Add task with files 0 and 1, pause, then update_files to [0,1,2] and verify auto-unpause.
    let added = engine
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(torrent_path),
            save_dir: work.path().join("dl"),
            selected_file_indices: Some(vec![0, 1]),
            seed_after_complete: false,
            initial_peers: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(added.files.len(), 5);
    assert_eq!(added.managed_paths.len(), 2);

    engine.pause_task(added.task_handle_id).await.unwrap();
    assert!(engine.stats(added.task_handle_id).unwrap().is_paused);

    let updated = engine
        .update_files(added.task_handle_id, &[0, 1, 2], &work.path().join("dl"))
        .await
        .unwrap();
    assert_eq!(updated.len(), 3);
    assert!(!engine.stats(added.task_handle_id).unwrap().is_paused);

    engine.stop_seeding(added.task_handle_id).await.unwrap();
    assert!(engine.stats(added.task_handle_id).unwrap().is_paused);

    engine.shutdown().await;
}

#[tokio::test]
async fn test_bt_metadata_timeout_29_and_atomic_snapshot_protection() {
    init_crypto_provider();
    let work = TempDir::new().unwrap();
    let engine = BtEngine::new(BtEngineConfig {
        state_dir: work.path().join("state"),
        default_download_dir: work.path().join("dl"),
        enable_dht: false,
        enable_listen: false,
        listen_addr: None,
        metadata_timeout: Duration::from_millis(300),
    })
    .await
    .unwrap();

    // Unreachable peer magnet triggers BT_METADATA_TIMEOUT(29).
    let err = engine
        .inspect(BtInspectRequest {
            source: BtSource::Url(
                "magnet:?xt=urn:btih:0000000000000000000000000000000000000001".to_string(),
            ),
            cursor: None,
            limit: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_millis(300),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::BtMetadataTimeout);
    assert_eq!(err.code.exit_code(), 29);

    // Atomic snapshot write creates non-empty valid JSON.
    engine.write_snapshot_atomic().await.unwrap();
    let raw = std::fs::read_to_string(engine.snapshot_path()).unwrap();
    assert!(raw.trim().starts_with('{'));
    engine.shutdown().await;
}

#[tokio::test]
async fn test_rc4_dash_duration_template_drm_all_levels_bt_paths_corrupt_snapshot_and_unknown_token()
 {
    init_crypto_provider();
    let server = MockServer::start().await;

    // 1. DASH SegmentTemplate with @duration + @timescale (no SegmentTimeline) downloads cleanly.
    let ffmpeg = resolve_ffmpeg_path(None, None).expect("ffmpeg required");
    let work = TempDir::new().unwrap();
    let seg_ts = work.path().join("seg.ts");
    generate_tiny_ts(&seg_ts, &ffmpeg);
    let ts_bytes = std::fs::read(&seg_ts).unwrap();

    let tpl_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT4S" minBufferTime="PT2S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <SegmentTemplate timescale="1000" duration="2000" startNumber="1" media="seg_$Number$.ts"/>
      <Representation id="v1" bandwidth="500000" width="640" height="360" codecs="avc1.42e01e"/>
    </AdaptationSet>
  </Period>
</MPD>"#;
    Mock::given(method("GET"))
        .and(path("/tpl.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tpl_mpd))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/seg_1.ts"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ts_bytes.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/seg_2.ts"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ts_bytes.clone()))
        .mount(&server)
        .await;

    let dash_out = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "dash-tpl".to_string(),
            url: format!("{}/tpl.mpd", server.uri()),
            save_dir: work.path().join("dash-out"),
            ffmpeg_path: Some(ffmpeg),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap();
    assert!(dash_out.size_bytes > 0);

    // 2. DASH DRM ContentProtection rejected with exit code 28 at MPD, Period, and Representation levels.
    let drm_cases = [
        (
            "/drm-mpd.mpd",
            r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static"><ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011"/><Period><AdaptationSet contentType="video"><Representation id="1" bandwidth="1"><BaseURL>v.mp4</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
        ),
        (
            "/drm-period.mpd",
            r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static"><Period><ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011"/><AdaptationSet contentType="video"><Representation id="1" bandwidth="1"><BaseURL>v.mp4</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
        ),
        (
            "/drm-rep.mpd",
            r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static"><Period><AdaptationSet contentType="video"><Representation id="1" bandwidth="1"><ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011"/><BaseURL>v.mp4</BaseURL></Representation></AdaptationSet></Period></MPD>"#,
        ),
    ];
    for (route, xml) in drm_cases {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_string(xml))
            .mount(&server)
            .await;
        let err = StreamEngine::inspect(&StreamInspectRequest {
            url: format!("{}{route}", server.uri()),
            allow_loopback: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::DrmProtected, "route={route}");
        assert_eq!(err.code.exit_code(), 28);
    }

    // 3. Corrupt bt-session.snapshot.json must fail startup and stay untouched.
    let bad_state = work.path().join("bad-bt-state");
    std::fs::create_dir_all(&bad_state).unwrap();
    let bad_snap = bad_state.join("bt-session.snapshot.json");
    std::fs::write(&bad_snap, b"{not-valid-json").unwrap();
    let bt_err = BtEngine::new(BtEngineConfig {
        state_dir: bad_state,
        default_download_dir: work.path().join("bad-dl"),
        enable_dht: false,
        enable_listen: false,
        listen_addr: None,
        metadata_timeout: Duration::from_secs(2),
    })
    .await
    .err()
    .unwrap();
    assert_eq!(bt_err.code, ErrorCode::InvalidConfig);
    assert_eq!(std::fs::read(&bad_snap).unwrap(), b"{not-valid-json");

    // 4. Unknown inspectToken returns ResourceNotFound(57) (distinct from expired 49),
    //    and multi-file BT managed_paths match real disk layout without double-nested pack/pack/.
    let src_dir = work.path().join("srcpack");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("alpha.bin"), vec![1u8; 32 * 1024]).unwrap();
    std::fs::write(src_dir.join("beta.bin"), vec![2u8; 32 * 1024]).unwrap();
    let spawner = BlockingSpawner::new(2);
    let created = create_torrent(
        &src_dir,
        CreateTorrentOptions {
            name: Some("srcpack"),
            trackers: vec![],
            piece_length: Some(16 * 1024),
        },
        &spawner,
    )
    .await
    .unwrap();
    let torrent_path = work.path().join("srcpack.torrent");
    std::fs::write(&torrent_path, created.as_bytes().unwrap()).unwrap();

    let seeder_dl = work.path().join("seeder-dl");
    std::fs::create_dir_all(&seeder_dl).unwrap();
    std::fs::copy(src_dir.join("alpha.bin"), seeder_dl.join("alpha.bin")).unwrap();
    std::fs::copy(src_dir.join("beta.bin"), seeder_dl.join("beta.bin")).unwrap();

    let seeder = BtEngine::new(BtEngineConfig {
        state_dir: work.path().join("seeder-state"),
        default_download_dir: seeder_dl.clone(),
        enable_dht: false,
        enable_listen: true,
        listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        metadata_timeout: Duration::from_secs(5),
    })
    .await
    .unwrap();
    let unk_err = seeder
        .inspect(BtInspectRequest {
            source: BtSource::InspectToken("bti-never-existed".to_string()),
            cursor: None,
            limit: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(2),
        })
        .await
        .unwrap_err();
    assert_eq!(unk_err.code, ErrorCode::ResourceNotFound);
    assert_eq!(unk_err.code.exit_code(), 57);

    let seeded = seeder
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(torrent_path.clone()),
            save_dir: seeder_dl.clone(),
            selected_file_indices: None,
            seed_after_complete: true,
            initial_peers: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    // Every managed_path must resolve directly inside seeder_dl without double-nesting.
    for mp in &seeded.managed_paths {
        assert!(
            std::path::Path::new(mp).exists(),
            "managed_path does not match real disk file: {mp}"
        );
    }
    let outputs = seeder
        .build_outputs(seeded.task_handle_id, &seeder_dl, Some(&[0, 1]))
        .unwrap();
    assert_eq!(outputs.len(), 2);
    for out in &outputs {
        assert!(
            std::path::Path::new(&out.abs_path).exists(),
            "TransferOutput missing on disk: {}",
            out.abs_path
        );
    }

    // 5. Real local loopback BT transfer: leecher downloads file [0], then update_files([0,1]).
    let listen_port = seeder
        .session()
        .listen_addr()
        .expect("seeder must bind loopback TCP listener")
        .port();
    assert!(listen_port > 0);
    {
        let leech_dl = work.path().join("leech-dl");
        let leecher = BtEngine::new(BtEngineConfig {
            state_dir: work.path().join("leech-state"),
            default_download_dir: leech_dl.clone(),
            enable_dht: false,
            enable_listen: false,
            listen_addr: None,
            metadata_timeout: Duration::from_secs(10),
        })
        .await
        .unwrap();
        let peer_addr = format!("127.0.0.1:{listen_port}").parse().unwrap();
        let leech = leecher
            .add_task(BtAddRequest {
                source: BtSource::TorrentFilePath(torrent_path),
                save_dir: leech_dl.clone(),
                selected_file_indices: Some(vec![0]),
                seed_after_complete: false,
                initial_peers: Some(vec![peer_addr]),
                allow_loopback: true,
                proxy: ProxyConfig::default(),
                metadata_timeout: Duration::from_secs(10),
            })
            .await
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            if leecher
                .stats(leech.task_handle_id)
                .is_some_and(|s| s.is_finished)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(leech.managed_paths.len(), 1);
        assert!(leech.managed_paths[0].ends_with("alpha.bin"));
        assert!(leech_dl.join("alpha.bin").exists());
        assert_eq!(
            std::fs::read(leech_dl.join("alpha.bin")).unwrap(),
            vec![1u8; 32 * 1024]
        );

        // Mirror engine stop-seeding after completion when seed_after_complete=false.
        leecher.stop_seeding(leech.task_handle_id).await.unwrap();
        let paused_st = leecher.stats(leech.task_handle_id).unwrap();
        assert!(paused_st.is_paused, "expected paused after stop_seeding");
        assert!(paused_st.is_finished, "expected finished after file [0]");

        let updated_paths = leecher
            .update_files(leech.task_handle_id, &[0, 1], &leech_dl)
            .await
            .unwrap();
        assert_eq!(updated_paths.len(), 2);
        let after_update_st = leecher.stats(leech.task_handle_id).unwrap();
        assert!(
            !after_update_st.is_paused,
            "update_files must auto-unpause completed paused torrent when adding files"
        );
        let deadline2 = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline2 {
            if leecher
                .stats(leech.task_handle_id)
                .is_some_and(|s| s.is_finished)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(leech_dl.join("beta.bin").exists());
        assert_eq!(
            std::fs::read(leech_dl.join("beta.bin")).unwrap(),
            vec![2u8; 32 * 1024]
        );
        leecher.stop_seeding(leech.task_handle_id).await.unwrap();
        assert!(leecher.stats(leech.task_handle_id).unwrap().is_paused);
        leecher.shutdown().await;
    }

    seeder.shutdown().await;
}

#[tokio::test]
async fn test_rc4_round2_manifest_8mib_limit_master_session_key_init_retry_and_real_ffmpeg_cancel()
{
    init_crypto_provider();
    let server = MockServer::start().await;
    let work = TempDir::new().unwrap();
    let ffmpeg = resolve_ffmpeg_path(None, None).expect("ffmpeg must be installed");

    // 1. 9 MiB manifest rejected against <=8 MiB limit.
    let big_manifest = format!("#EXTM3U\n{}", "# comment line\n".repeat(650_000));
    assert!(big_manifest.len() > 8 * 1024 * 1024);
    Mock::given(method("GET"))
        .and(path("/huge.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(big_manifest))
        .mount(&server)
        .await;
    let big_err = StreamEngine::inspect(&StreamInspectRequest {
        url: format!("{}/huge.m3u8", server.uri()),
        allow_loopback: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(big_err.code, ErrorCode::UpstreamHttpError);

    // 2. HLS master playlist #EXT-X-SESSION-KEY:METHOD=SAMPLE-AES rejected with DRM exit 28.
    let drm_master = "#EXTM3U\n\
#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI=\"skd://example\",KEYFORMAT=\"com.apple.streamingkeydelivery\"\n\
#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360\n\
v0.m3u8\n";
    Mock::given(method("GET"))
        .and(path("/drm-master.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(drm_master))
        .mount(&server)
        .await;
    let drm_err = StreamEngine::inspect(&StreamInspectRequest {
        url: format!("{}/drm-master.m3u8", server.uri()),
        allow_loopback: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert_eq!(drm_err.code, ErrorCode::DrmProtected);
    assert_eq!(drm_err.code.exit_code(), 28);

    // 3. init.seg HTTP 503 on first attempt retries and succeeds on second attempt.
    let seg_ts = work.path().join("init_retry.ts");
    generate_tiny_ts(&seg_ts, &ffmpeg);
    let ts_bytes = std::fs::read(&seg_ts).unwrap();
    let init_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    struct InitRetryResponder {
        hits: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl wiremock::Respond for InitRetryResponder {
        fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
            let n = self.hits.fetch_add(1, Ordering::Relaxed);
            if n == 0 {
                ResponseTemplate::new(503)
            } else {
                ResponseTemplate::new(200).set_body_bytes(Vec::new())
            }
        }
    }
    let init_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT1S" minBufferTime="PT1S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <SegmentList>
        <Initialization sourceURL="init.seg"/>
        <SegmentURL media="seg1.ts"/>
      </SegmentList>
      <Representation id="v0" bandwidth="500000" width="64" height="64" codecs="avc1.42e01e"/>
    </AdaptationSet>
  </Period>
</MPD>"#;
    Mock::given(method("GET"))
        .and(path("/init-retry.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(init_mpd))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/init.seg"))
        .respond_with(InitRetryResponder {
            hits: init_hits.clone(),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/seg1.ts"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ts_bytes.clone()))
        .mount(&server)
        .await;
    let init_out = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "init-retry".to_string(),
            url: format!("{}/init-retry.mpd", server.uri()),
            save_dir: work.path().join("init-out"),
            ffmpeg_path: Some(ffmpeg.clone()),
            allow_loopback: true,
            retry_backoff: vec![Duration::from_millis(10), Duration::from_millis(10)],
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap();
    assert!(init_out.size_bytes > 0);
    assert_eq!(init_hits.load(Ordering::Relaxed), 2);

    // 4. Real FFmpeg child process cancelled mid-run terminates within <=2s with zero residual PID.
    let pid_file = work.path().join("ffmpeg.pid");
    let ff_out = work.path().join("real-cancel.mp4");
    #[cfg(windows)]
    let wrapper = {
        let ps1 = work.path().join("ff_slow.ps1");
        let p = work.path().join("ff_slow.cmd");
        let ff_str = ffmpeg.to_string_lossy().replace('\'', "''");
        let pid_str = pid_file.to_string_lossy().replace('\'', "''");
        let out_str = ff_out.to_string_lossy().replace('\'', "''");
        let ps1_body = format!(
            "$ff = '{ff_str}'\r\n$out = '{out_str}'\r\n$pidf = '{pid_str}'\r\n$args = @('-y','-hide_banner','-loglevel','error','-re','-f','lavfi','-i','testsrc=size=128x128:rate=10:duration=30','-c:v','libx264','-preset','ultrafast','-f','mp4',('\"' + $out + '\"'))\r\n$p = Start-Process -FilePath $ff -ArgumentList $args -NoNewWindow -PassThru\r\n[IO.File]::WriteAllText($pidf, $p.Id.ToString())\r\n$p.WaitForExit()\r\nexit $p.ExitCode\r\n"
        );
        std::fs::write(&ps1, ps1_body).unwrap();
        let body = format!(
            "@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -File \"{}\"\r\n",
            ps1.to_string_lossy()
        );
        std::fs::write(&p, body).unwrap();
        p
    };
    #[cfg(not(windows))]
    let wrapper = {
        use std::os::unix::fs::PermissionsExt;
        let p = work.path().join("ff_slow.sh");
        let body = format!(
            "#!/bin/sh\n'{}' -y -hide_banner -loglevel error -re -f lavfi -i testsrc=size=128x128:rate=10:duration=30 -c:v libx264 -preset ultrafast -f mp4 '{}' &\nPID=$!\necho \"$PID\" > '{}'\nwait \"$PID\"\n",
            ffmpeg.to_string_lossy(),
            ff_out.to_string_lossy(),
            pid_file.to_string_lossy()
        );
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    let cancel_hls = "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXTINF:0.5,\nseg1.ts\n#EXT-X-ENDLIST\n";
    Mock::given(method("GET"))
        .and(path("/cancel-ff.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(cancel_hls))
        .mount(&server)
        .await;
    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();
    let pid_file_poll = pid_file.clone();
    let cancel_time_cell = Arc::new(std::sync::Mutex::new(None::<std::time::Instant>));
    let cancel_time_bg = cancel_time_cell.clone();
    let trigger = tokio::spawn(async move {
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < wait_deadline {
            if let Ok(s) = std::fs::read_to_string(&pid_file_poll)
                && s.trim().parse::<u32>().is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        *cancel_time_bg.lock().unwrap() = Some(std::time::Instant::now());
        cancel_clone.cancel();
    });
    let err = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "real-ff-cancel".to_string(),
            url: format!("{}/cancel-ff.m3u8", server.uri()),
            save_dir: work.path().join("ff-cancel-out"),
            ffmpeg_path: Some(wrapper),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel,
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    trigger.await.unwrap();
    let cancel_elapsed = cancel_time_cell
        .lock()
        .unwrap()
        .expect("cancel must have been triggered")
        .elapsed();
    assert_eq!(err.code, ErrorCode::Interrupted);
    assert!(
        cancel_elapsed <= Duration::from_secs(2),
        "real FFmpeg cancel took {cancel_elapsed:?} (>2s)"
    );
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .expect("wrapper must have recorded real ffmpeg PID")
        .trim()
        .parse()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(&pid.to_string()),
            "residual real ffmpeg PID {pid} still alive: {stdout}"
        );
    }
    #[cfg(not(windows))]
    {
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success());
        assert!(!alive, "residual real ffmpeg PID {pid} still alive");
    }
}

#[tokio::test]
async fn test_p1_5_6_hls_keyformat_skd_zero_init_seg_401_auth_and_bt_live_seeding_update() {
    init_crypto_provider();
    let server = MockServer::start().await;
    let work = TempDir::new().unwrap();
    let ffmpeg = resolve_ffmpeg_path(None, None).expect("ffmpeg required");

    // 1. Non-identity KEYFORMAT and skd:// key URI on AES-128 must return DrmProtected(28).
    for (route, body) in [
        (
            "/aes-keyfmt.m3u8",
            "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://cdn.example/k\",KEYFORMAT=\"com.apple.fps.1_0\"\n#EXTINF:1,\ns.ts\n#EXT-X-ENDLIST\n",
        ),
        (
            "/aes-skd.m3u8",
            "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXT-X-KEY:METHOD=AES-128,URI=\"skd://drm-key-1\"\n#EXTINF:1,\ns.ts\n#EXT-X-ENDLIST\n",
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let err = StreamEngine::inspect(&StreamInspectRequest {
            url: format!("{}{route}", server.uri()),
            allow_loopback: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::DrmProtected, "route={route}");
        assert_eq!(err.code.exit_code(), 28);
    }

    // 2. Segment HTTP 401 maps to ErrorCode::AuthExpired(52).
    Mock::given(method("GET"))
        .and(path("/auth401.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXTINF:1,\npriv.ts\n#EXT-X-ENDLIST\n",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv.ts"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let err401 = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "hls-401".to_string(),
            url: format!("{}/auth401.m3u8", server.uri()),
            save_dir: work.path().join("out401"),
            ffmpeg_path: Some(ffmpeg.clone()),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err401.code, ErrorCode::AuthExpired);

    // 3. Pre-existing 0-byte init.seg must be re-downloaded instead of skipped.
    let seg_ts = work.path().join("zero_init.ts");
    generate_tiny_ts(&seg_ts, &ffmpeg);
    let ts_bytes = std::fs::read(&seg_ts).unwrap();
    let zero_init_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    struct ZeroInitCounter(Arc<std::sync::atomic::AtomicUsize>);
    impl wiremock::Respond for ZeroInitCounter {
        fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
            self.0.fetch_add(1, Ordering::Relaxed);
            ResponseTemplate::new(200).set_body_bytes(Vec::new())
        }
    }
    let zero_mpd = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT1S" minBufferTime="PT1S">
  <Period>
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <SegmentList>
        <Initialization sourceURL="zinit.seg"/>
        <SegmentURL media="zseg1.ts"/>
      </SegmentList>
      <Representation id="v0" bandwidth="500000" width="64" height="64" codecs="avc1.42e01e"/>
    </AdaptationSet>
  </Period>
</MPD>"#;
    Mock::given(method("GET"))
        .and(path("/zinit.mpd"))
        .respond_with(ResponseTemplate::new(200).set_body_string(zero_mpd))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zinit.seg"))
        .respond_with(ZeroInitCounter(zero_init_hits.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zseg1.ts"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ts_bytes))
        .mount(&server)
        .await;
    let z_save = work.path().join("z-out");
    let z_track = z_save.join(".loomi-stream-z-init").join("v0").join("video");
    std::fs::create_dir_all(&z_track).unwrap();
    std::fs::write(z_track.join("init.seg"), b"").unwrap();
    let _z_out = StreamEngine::download(
        StreamDownloadRequest {
            task_id: "z-init".to_string(),
            url: format!("{}/zinit.mpd", server.uri()),
            save_dir: z_save,
            ffmpeg_path: Some(ffmpeg),
            allow_loopback: true,
            ..Default::default()
        },
        StreamDownloadControl {
            cancel: CancellationToken::new(),
            limiter: Arc::new(SpeedLimiter::new(0)),
            job_guard: JobObjectGuard::new().map(Arc::new),
            on_progress: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(zero_init_hits.load(Ordering::Relaxed), 1);

    // 4. BT completed live seeding torrent: update_files pauses -> updates -> unpauses and fetches newly selected file.
    let src_dir = work.path().join("seedpack");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("one.bin"), vec![0x11u8; 32 * 1024]).unwrap();
    std::fs::write(src_dir.join("two.bin"), vec![0x22u8; 32 * 1024]).unwrap();
    let spawner = BlockingSpawner::new(2);
    let created = create_torrent(
        &src_dir,
        CreateTorrentOptions {
            name: Some("seedpack"),
            trackers: vec![],
            piece_length: Some(16 * 1024),
        },
        &spawner,
    )
    .await
    .unwrap();
    let tpath = work.path().join("seedpack.torrent");
    std::fs::write(&tpath, created.as_bytes().unwrap()).unwrap();
    let seeder_dl = work.path().join("s-dl");
    std::fs::create_dir_all(&seeder_dl).unwrap();
    std::fs::copy(src_dir.join("one.bin"), seeder_dl.join("one.bin")).unwrap();
    std::fs::copy(src_dir.join("two.bin"), seeder_dl.join("two.bin")).unwrap();
    let seeder = BtEngine::new(BtEngineConfig {
        state_dir: work.path().join("s-state"),
        default_download_dir: seeder_dl.clone(),
        enable_dht: false,
        enable_listen: true,
        listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        metadata_timeout: Duration::from_secs(5),
    })
    .await
    .unwrap();
    let _s_add = seeder
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(tpath.clone()),
            save_dir: seeder_dl,
            selected_file_indices: None,
            seed_after_complete: true,
            initial_peers: None,
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    let peer_addr = format!(
        "127.0.0.1:{}",
        seeder.session().listen_addr().unwrap().port()
    )
    .parse()
    .unwrap();
    let leech_dl = work.path().join("l-dl");
    let leecher = BtEngine::new(BtEngineConfig {
        state_dir: work.path().join("l-state"),
        default_download_dir: leech_dl.clone(),
        enable_dht: false,
        enable_listen: false,
        listen_addr: None,
        metadata_timeout: Duration::from_secs(10),
    })
    .await
    .unwrap();
    let l_add = leecher
        .add_task(BtAddRequest {
            source: BtSource::TorrentFilePath(tpath),
            save_dir: leech_dl.clone(),
            selected_file_indices: Some(vec![0]),
            seed_after_complete: true,
            initial_peers: Some(vec![peer_addr]),
            allow_loopback: true,
            proxy: ProxyConfig::default(),
            metadata_timeout: Duration::from_secs(10),
        })
        .await
        .unwrap();
    let d1 = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < d1 {
        if leecher
            .stats(l_add.task_handle_id)
            .is_some_and(|s| s.is_finished)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(leecher.stats(l_add.task_handle_id).unwrap().is_finished);
    assert!(!leecher.stats(l_add.task_handle_id).unwrap().is_paused);
    // Expanding file selection while still Live/seeding must fetch two.bin.
    leecher
        .update_files(l_add.task_handle_id, &[0, 1], &leech_dl)
        .await
        .unwrap();
    let d2 = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < d2 {
        if leecher
            .stats(l_add.task_handle_id)
            .is_some_and(|s| s.is_finished && leech_dl.join("two.bin").exists())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(
        std::fs::read(leech_dl.join("two.bin")).unwrap(),
        vec![0x22u8; 32 * 1024]
    );
    leecher.shutdown().await;
    seeder.shutdown().await;
}
