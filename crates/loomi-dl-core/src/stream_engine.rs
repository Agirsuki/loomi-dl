use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, KeyInit};
use dash_mpd_core::{AdaptationSet, MPD, Representation, SegmentList, SegmentTemplate};
use futures_util::StreamExt;
use m3u8_rs::{KeyMethod, MasterPlaylist, MediaPlaylist, Playlist};
use reqwest::header::{COOKIE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;
use utoipa::ToSchema;

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::fs_util::{
    check_disk_space_available, ensure_path_within, ensure_unique_target_path,
    ensure_writable_save_dir, sanitize_relative_path,
};
use crate::http_engine::{
    HTTP_STALL_TIMEOUT, HttpDownloadRequest, SpeedLimiter, build_http_client,
    send_with_manual_redirects,
};
use crate::models::{ProxyConfig, TransferOutput};
use crate::process_guard::{JobObjectGuard, configure_no_window};
use crate::ssrf::validate_url_and_dns;

const SEGMENT_CONCURRENCY: usize = 6;
const SEGMENT_MAX_RETRIES: usize = 3;
const SEGMENT_BACKOFF_SECS: [u64; 3] = [2, 5, 10];
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_SEGMENT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DASH_TEMPLATE_SEGMENTS: u64 = 100_000;
const MAX_STDERR_TAIL_BYTES: usize = 16 * 1024;
const STREAM_IO_CHUNK_BYTES: usize = 64 * 1024;

/// Callback reporting `(phase, segments_done, segments_total, downloaded_bytes, speed_bps)`.
pub type StreamProgressFn = Arc<dyn Fn(&str, u64, u64, u64, u64) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StreamVariantView {
    pub variant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codecs: Option<String>,
    pub has_audio: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StreamAudioTrackView {
    pub track_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codecs: Option<String>,
    pub default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StreamInspectView {
    /// `"hls"` or `"dash"`.
    pub protocol: String,
    pub variants: Vec<StreamVariantView>,
    pub audio_tracks: Vec<StreamAudioTrackView>,
}

#[derive(Debug, Clone, Default)]
pub struct StreamInspectRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub cookies: Option<String>,
    pub allow_loopback: bool,
    pub proxy: ProxyConfig,
}

#[derive(Clone)]
pub struct StreamDownloadRequest {
    pub task_id: String,
    pub generation: u64,
    pub url: String,
    pub save_dir: PathBuf,
    pub filename_override: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub cookies: Option<String>,
    pub stream_quality: Option<String>,
    pub ffmpeg_path: Option<PathBuf>,
    pub allow_loopback: bool,
    pub proxy: ProxyConfig,
    pub retry_backoff: Vec<Duration>,
}

impl Default for StreamDownloadRequest {
    fn default() -> Self {
        Self {
            task_id: String::new(),
            generation: 1,
            url: String::new(),
            save_dir: PathBuf::new(),
            filename_override: None,
            headers: BTreeMap::new(),
            cookies: None,
            stream_quality: None,
            ffmpeg_path: None,
            allow_loopback: false,
            proxy: ProxyConfig::default(),
            retry_backoff: SEGMENT_BACKOFF_SECS
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
        }
    }
}

pub struct StreamDownloadControl {
    pub cancel: CancellationToken,
    pub limiter: Arc<SpeedLimiter>,
    pub job_guard: Option<Arc<JobObjectGuard>>,
    pub on_progress: Option<StreamProgressFn>,
}

#[derive(Debug, Clone)]
struct ResolvedSegment {
    index: usize,
    url: String,
    aes_key_url: Option<String>,
    aes_iv: Option<[u8; 16]>,
    media_sequence: u64,
}

#[derive(Debug, Clone)]
struct SelectedTrack {
    segments: Vec<ResolvedSegment>,
    init_segment_url: Option<String>,
    codecs: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedVariant {
    view: StreamVariantView,
    video_playlist_url: String,
    audio_group_id: Option<String>,
    dash_video_track: Option<SelectedTrack>,
}

#[derive(Debug, Clone)]
struct ParsedAudio {
    view: StreamAudioTrackView,
    group_id: Option<String>,
    uri: Option<String>,
    dash_audio_track: Option<SelectedTrack>,
}

pub struct StreamEngine;

impl StreamEngine {
    /// Inspects an HLS (`.m3u8`) or DASH (`.mpd`) manifest, returning available variants and audio tracks.
    /// Rejects live streams and DRM-protected streams with exit code `28`.
    pub async fn inspect(req: &StreamInspectRequest) -> LoomiResult<StreamInspectView> {
        crate::init_crypto_provider();
        let cancel = CancellationToken::new();
        let client = build_http_client(&req.proxy)?;
        let (body, final_url) = fetch_bytes_checked(
            &client,
            &req.url,
            &req.headers,
            req.cookies.as_deref(),
            req.allow_loopback,
            MAX_MANIFEST_BYTES,
            &cancel,
        )
        .await?;
        let base_url = Url::parse(&final_url)
            .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "invalid manifest URL"))?;
        let parsed = parse_stream_manifest(&body, &base_url)?;
        Ok(StreamInspectView {
            protocol: parsed.protocol,
            variants: parsed.variants.into_iter().map(|v| v.view).collect(),
            audio_tracks: parsed.audios.into_iter().map(|a| a.view).collect(),
        })
    }

    /// Downloads VOD HLS/DASH segments concurrently (max 6), decrypts AES-128-CBC in memory,
    /// and muxes losslessly via controlled `FFmpeg` (`-c copy`) into MP4 (or MKV for Opus/VP9).
    pub async fn download(
        req: StreamDownloadRequest,
        ctrl: StreamDownloadControl,
    ) -> LoomiResult<TransferOutput> {
        crate::init_crypto_provider();
        let ffmpeg_bin = req.ffmpeg_path.clone().ok_or_else(|| {
            LoomiError::new(
                ErrorCode::FfmpegMissing,
                "FFmpeg not found; configure --ffmpeg-path, LOOMI_DL_FFMPEG, or settings.update.ffmpegPath",
            )
        })?;
        if !ffmpeg_bin.exists() && ffmpeg_bin.is_absolute() {
            return Err(LoomiError::new(
                ErrorCode::FfmpegMissing,
                format!(
                    "configured FFmpeg binary does not exist: {}",
                    ffmpeg_bin.display()
                ),
            ));
        }

        ensure_writable_save_dir(&req.save_dir)?;
        check_disk_space_available(&req.save_dir, 0)?;

        let client = build_http_client(&req.proxy)?;
        let (manifest_bytes, final_url) = fetch_bytes_checked(
            &client,
            &req.url,
            &req.headers,
            req.cookies.as_deref(),
            req.allow_loopback,
            MAX_MANIFEST_BYTES,
            &ctrl.cancel,
        )
        .await?;
        let base_url = Url::parse(&final_url)
            .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "invalid manifest URL"))?;
        let parsed = parse_stream_manifest(&manifest_bytes, &base_url)?;

        let selector = req.stream_quality.as_deref().unwrap_or("best").trim();
        let (chosen_variant, chosen_audio) = select_variant_and_audio(&parsed, selector)?;
        let chosen_audio_codecs = chosen_audio.as_ref().and_then(|a| a.view.codecs.clone());
        let variant_key = sanitize_key(&chosen_variant.view.variant_id);
        let audio_key = chosen_audio
            .as_ref()
            .map(|a| sanitize_key(&a.view.track_id))
            .unwrap_or_else(|| "none".to_string());

        let (video_track, audio_track) = match parsed.protocol.as_str() {
            "hls" => {
                let v = if let Some(ref direct) = chosen_variant.dash_video_track {
                    direct.clone()
                } else {
                    let (v_bytes, v_url) = fetch_bytes_checked(
                        &client,
                        &chosen_variant.video_playlist_url,
                        &req.headers,
                        req.cookies.as_deref(),
                        req.allow_loopback,
                        MAX_MANIFEST_BYTES,
                        &ctrl.cancel,
                    )
                    .await?;
                    let v_base = Url::parse(&v_url).map_err(|_| {
                        LoomiError::new(ErrorCode::InvalidUrl, "invalid variant URL")
                    })?;
                    parse_hls_media_track(&v_bytes, &v_base, chosen_variant.view.codecs.clone())?
                };
                let a = if let Some(audio) = chosen_audio {
                    if let Some(uri) = audio.uri {
                        let (a_bytes, a_url) = fetch_bytes_checked(
                            &client,
                            &uri,
                            &req.headers,
                            req.cookies.as_deref(),
                            req.allow_loopback,
                            MAX_MANIFEST_BYTES,
                            &ctrl.cancel,
                        )
                        .await?;
                        let a_base = Url::parse(&a_url).map_err(|_| {
                            LoomiError::new(ErrorCode::InvalidUrl, "invalid audio URL")
                        })?;
                        Some(parse_hls_media_track(&a_bytes, &a_base, audio.view.codecs)?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                (v, a)
            }
            "dash" => (
                chosen_variant.dash_video_track.ok_or_else(|| {
                    LoomiError::new(ErrorCode::UpstreamHttpError, "DASH video track empty")
                })?,
                chosen_audio.and_then(|a| a.dash_audio_track),
            ),
            _ => {
                return Err(LoomiError::new(
                    ErrorCode::UpstreamHttpError,
                    "unsupported stream protocol",
                ));
            }
        };

        if video_track.segments.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::UpstreamHttpError,
                "stream manifest contains zero video segments",
            ));
        }

        // Dedicated per-task, per-variant segment cache so switching quality never mixes segments.
        let temp_dir = req
            .save_dir
            .join(format!(".loomi-stream-{}", sanitize_key(&req.task_id)));
        let variant_dir = temp_dir.join(format!("{variant_key}-{audio_key}"));
        std::fs::create_dir_all(&variant_dir)?;

        let total_segments = video_track.segments.len() as u64
            + audio_track
                .as_ref()
                .map(|a| a.segments.len() as u64)
                .unwrap_or(0);
        let done_segments = Arc::new(AtomicU64::new(0));
        let downloaded_bytes = Arc::new(AtomicU64::new(0));
        let start_time = Instant::now();

        let video_concat = download_track_segments(
            &client,
            &video_track,
            &variant_dir.join("video"),
            &req,
            &ctrl,
            &done_segments,
            total_segments,
            &downloaded_bytes,
            start_time,
        )
        .await?;

        let audio_concat = match audio_track {
            Some(ref atrack) if !atrack.segments.is_empty() => Some(
                download_track_segments(
                    &client,
                    atrack,
                    &variant_dir.join("audio"),
                    &req,
                    &ctrl,
                    &done_segments,
                    total_segments,
                    &downloaded_bytes,
                    start_time,
                )
                .await?,
            ),
            _ => None,
        };

        if let Some(ref cb) = ctrl.on_progress {
            cb(
                "muxing",
                total_segments,
                total_segments,
                downloaded_bytes.load(Ordering::Relaxed),
                0,
            );
        }

        let needs_mkv = is_mkv_preferred(
            video_track.codecs.as_deref(),
            chosen_audio_codecs.as_deref(),
        );
        let ext = if needs_mkv { "mkv" } else { "mp4" };

        let target_rel = if let Some(ref name) = req.filename_override
            && !name.trim().is_empty()
        {
            sanitize_relative_path(name)?
        } else {
            let base_stem = base_url
                .path_segments()
                .and_then(|mut s| s.next_back())
                .and_then(|s| s.split('.').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("stream");
            sanitize_relative_path(&format!("{base_stem}.{ext}"))?
        };
        let candidate_target = req.save_dir.join(&target_rel);
        ensure_path_within(&req.save_dir, &candidate_target)?;
        let temp_output = temp_dir.join(format!("muxed.{ext}"));

        run_ffmpeg_mux(
            &ffmpeg_bin,
            &video_concat,
            audio_concat.as_deref(),
            &temp_output,
            &ctrl,
        )
        .await?;

        let out_meta = std::fs::metadata(&temp_output).map_err(|err| {
            LoomiError::new(
                ErrorCode::FfmpegMuxFailed,
                format!("muxed output missing: {err}"),
            )
        })?;
        if out_meta.len() == 0 {
            return Err(LoomiError::new(
                ErrorCode::FfmpegMuxFailed,
                "FFmpeg produced an empty output file",
            ));
        }

        if let Some(parent) = candidate_target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let final_path = ensure_unique_target_path(&candidate_target);
        if std::fs::rename(&temp_output, &final_path).is_err() {
            std::fs::copy(&temp_output, &final_path)?;
            let _ = std::fs::remove_file(&temp_output);
        }

        // Remove only this task's temporary segment cache directory.
        let _ = std::fs::remove_dir_all(&temp_dir);

        let rel_out = final_path
            .strip_prefix(&req.save_dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| target_rel.to_string_lossy().replace('\\', "/"));

        Ok(TransferOutput {
            entry_id: "0".to_string(),
            rel_path: rel_out,
            abs_path: final_path.to_string_lossy().to_string(),
            size_bytes: out_meta.len(),
            checksum_hex: None,
        })
    }
}

struct ParsedManifest {
    protocol: String,
    variants: Vec<ParsedVariant>,
    audios: Vec<ParsedAudio>,
}

fn parse_stream_manifest(bytes: &[u8], base_url: &Url) -> LoomiResult<ParsedManifest> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start();
    if trimmed.starts_with("#EXTM3U") {
        parse_hls_manifest(bytes, base_url)
    } else if trimmed.starts_with("<MPD") || trimmed.contains("<MPD") {
        parse_dash_manifest(&text, base_url)
    } else {
        Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            "response is neither a valid HLS (#EXTM3U) nor DASH (<MPD>) manifest",
        ))
    }
}

fn parse_hls_manifest(bytes: &[u8], base_url: &Url) -> LoomiResult<ParsedManifest> {
    let playlist = m3u8_rs::parse_playlist_res(bytes).map_err(|_| {
        LoomiError::new(ErrorCode::UpstreamHttpError, "failed to parse HLS playlist")
    })?;
    match playlist {
        Playlist::MasterPlaylist(master) => parse_hls_master(&master, base_url),
        Playlist::MediaPlaylist(media) => {
            let track = parse_hls_media_from_struct(&media, base_url, None)?;
            Ok(ParsedManifest {
                protocol: "hls".to_string(),
                variants: vec![ParsedVariant {
                    view: StreamVariantView {
                        variant_id: "v0".to_string(),
                        resolution: None,
                        width: None,
                        height: None,
                        bandwidth_bps: None,
                        codecs: None,
                        has_audio: true,
                    },
                    video_playlist_url: base_url.to_string(),
                    audio_group_id: None,
                    dash_video_track: Some(track),
                }],
                audios: Vec::new(),
            })
        }
    }
}

fn parse_hls_master(master: &MasterPlaylist, base_url: &Url) -> LoomiResult<ParsedManifest> {
    for sk in &master.session_key {
        match &sk.0.method {
            KeyMethod::None => {}
            KeyMethod::AES128 => {
                validate_hls_aes128_key(base_url, sk.0.uri.as_deref(), sk.0.keyformat.as_deref())?;
            }
            KeyMethod::SampleAES | KeyMethod::Other(_) => {
                return Err(LoomiError::new(
                    ErrorCode::DrmProtected,
                    "DRM-protected HLS master playlist (EXT-X-SESSION-KEY) is unsupported",
                ));
            }
        }
    }
    let mut audios = Vec::new();
    for (idx, alt) in master.alternatives.iter().enumerate() {
        if alt.media_type == m3u8_rs::AlternativeMediaType::Audio {
            let uri = alt
                .uri
                .as_deref()
                .map(|u| resolve_relative_url(base_url, u))
                .transpose()?;
            audios.push(ParsedAudio {
                view: StreamAudioTrackView {
                    track_id: format!("a{idx}"),
                    language: alt.language.clone(),
                    codecs: None,
                    default: alt.default,
                },
                group_id: Some(alt.group_id.clone()),
                uri,
                dash_audio_track: None,
            });
        }
    }

    let mut variants = Vec::new();
    for (idx, v) in master.variants.iter().enumerate() {
        if v.is_i_frame {
            continue;
        }
        let abs = resolve_relative_url(base_url, &v.uri)?;
        let (width, height) = match v.resolution {
            Some(res) => (Some(res.width), Some(res.height)),
            None => (None, None),
        };
        let resolution = match (width, height) {
            (Some(w), Some(h)) => Some(format!("{w}x{h}")),
            _ => None,
        };
        let has_audio = v.audio.is_some()
            || v.codecs
                .as_deref()
                .is_some_and(|c| c.contains("mp4a") || c.contains("opus"));
        variants.push(ParsedVariant {
            view: StreamVariantView {
                variant_id: format!("v{idx}"),
                resolution,
                width,
                height,
                bandwidth_bps: Some(v.bandwidth),
                codecs: v.codecs.clone(),
                has_audio,
            },
            video_playlist_url: abs,
            audio_group_id: v.audio.clone(),
            dash_video_track: None,
        });
    }

    if variants.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            "HLS master playlist has no playable variants",
        ));
    }

    Ok(ParsedManifest {
        protocol: "hls".to_string(),
        variants,
        audios,
    })
}

fn parse_hls_media_track(
    bytes: &[u8],
    base_url: &Url,
    codecs: Option<String>,
) -> LoomiResult<SelectedTrack> {
    let playlist = m3u8_rs::parse_playlist_res(bytes).map_err(|_| {
        LoomiError::new(
            ErrorCode::UpstreamHttpError,
            "failed to parse HLS media playlist",
        )
    })?;
    match playlist {
        Playlist::MediaPlaylist(media) => parse_hls_media_from_struct(&media, base_url, codecs),
        Playlist::MasterPlaylist(_) => Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            "expected HLS media playlist but received master playlist",
        )),
    }
}

fn parse_hls_media_from_struct(
    media: &MediaPlaylist,
    base_url: &Url,
    codecs: Option<String>,
) -> LoomiResult<SelectedTrack> {
    if !media.end_list {
        return Err(LoomiError::new(
            ErrorCode::LiveStreamUnsupported,
            "live HLS streams without #EXT-X-ENDLIST are unsupported",
        ));
    }

    let mut current_key_url: Option<String> = None;
    let mut current_iv: Option<[u8; 16]> = None;
    let mut init_segment_url: Option<String> = None;
    let mut segments = Vec::with_capacity(media.segments.len());

    for (idx, seg) in media.segments.iter().enumerate() {
        if let Some(ref key) = seg.key {
            match &key.method {
                KeyMethod::None => {
                    current_key_url = None;
                    current_iv = None;
                }
                KeyMethod::AES128 => {
                    let resolved = validate_hls_aes128_key(
                        base_url,
                        key.uri.as_deref(),
                        key.keyformat.as_deref(),
                    )?;
                    current_key_url = Some(resolved);
                    current_iv = key.iv.as_deref().map(parse_hex_iv_16).transpose()?;
                }
                KeyMethod::SampleAES | KeyMethod::Other(_) => {
                    return Err(LoomiError::new(
                        ErrorCode::DrmProtected,
                        "DRM-protected HLS stream (SAMPLE-AES / custom encryption) is unsupported",
                    ));
                }
            }
        }
        if let Some(ref map) = seg.map
            && init_segment_url.is_none()
        {
            init_segment_url = Some(resolve_relative_url(base_url, &map.uri)?);
        }
        let seg_url = resolve_relative_url(base_url, &seg.uri)?;
        segments.push(ResolvedSegment {
            index: idx,
            url: seg_url,
            aes_key_url: current_key_url.clone(),
            aes_iv: current_iv,
            media_sequence: media.media_sequence + (idx as u64),
        });
    }

    Ok(SelectedTrack {
        segments,
        init_segment_url,
        codecs,
    })
}

fn parse_dash_manifest(xml: &str, base_url: &Url) -> LoomiResult<ParsedManifest> {
    let mpd: MPD = dash_mpd_core::parse(xml).map_err(|err| {
        LoomiError::new(
            ErrorCode::UpstreamHttpError,
            format!("failed to parse DASH MPD: {err}"),
        )
    })?;

    if mpd
        .mpdtype
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("dynamic"))
    {
        return Err(LoomiError::new(
            ErrorCode::LiveStreamUnsupported,
            "dynamic/live DASH streams are unsupported",
        ));
    }

    if !mpd.ContentProtection.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::DrmProtected,
            "DRM-protected DASH MPD (ContentProtection) is unsupported",
        ));
    }

    let mpd_base = mpd
        .base_url
        .first()
        .and_then(|b| resolve_relative_url(base_url, &b.base).ok())
        .and_then(|u| Url::parse(&u).ok())
        .unwrap_or_else(|| base_url.clone());

    let mut variants = Vec::new();
    let mut audios = Vec::new();

    for period in &mpd.periods {
        if !period.ContentProtection.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::DrmProtected,
                "DRM-protected DASH Period (ContentProtection) is unsupported",
            ));
        }
        let p_base = period
            .BaseURL
            .first()
            .and_then(|b| resolve_relative_url(&mpd_base, &b.base).ok())
            .and_then(|u| Url::parse(&u).ok())
            .unwrap_or_else(|| mpd_base.clone());
        let effective_duration = period.duration.or(mpd.mediaPresentationDuration);

        for aset in &period.adaptations {
            if !aset.ContentProtection.is_empty() {
                return Err(LoomiError::new(
                    ErrorCode::DrmProtected,
                    "DRM-protected DASH AdaptationSet (ContentProtection) is unsupported",
                ));
            }
            let as_base = aset
                .BaseURL
                .first()
                .and_then(|b| resolve_relative_url(&p_base, &b.base).ok())
                .and_then(|u| Url::parse(&u).ok())
                .unwrap_or_else(|| p_base.clone());

            let is_audio = is_dash_audio_set(aset);
            for rep in &aset.representations {
                if !rep.ContentProtection.is_empty() {
                    return Err(LoomiError::new(
                        ErrorCode::DrmProtected,
                        "DRM-protected DASH Representation (ContentProtection) is unsupported",
                    ));
                }
                let track = extract_dash_track(
                    &as_base,
                    period.SegmentList.as_ref(),
                    period.SegmentTemplate.as_ref(),
                    effective_duration,
                    aset,
                    rep,
                )?;
                if is_audio {
                    let tid = format!("a{}", audios.len());
                    audios.push(ParsedAudio {
                        view: StreamAudioTrackView {
                            track_id: tid,
                            language: aset.lang.clone(),
                            codecs: rep.codecs.clone().or_else(|| aset.codecs.clone()),
                            default: audios.is_empty(),
                        },
                        group_id: None,
                        uri: None,
                        dash_audio_track: Some(track),
                    });
                } else {
                    let vid = format!("v{}", variants.len());
                    let width = rep.width.or(aset.width);
                    let height = rep.height.or(aset.height);
                    let resolution = match (width, height) {
                        (Some(w), Some(h)) => Some(format!("{w}x{h}")),
                        _ => None,
                    };
                    variants.push(ParsedVariant {
                        view: StreamVariantView {
                            variant_id: vid,
                            resolution,
                            width,
                            height,
                            bandwidth_bps: rep.bandwidth,
                            codecs: rep.codecs.clone().or_else(|| aset.codecs.clone()),
                            has_audio: false,
                        },
                        video_playlist_url: as_base.to_string(),
                        audio_group_id: None,
                        dash_video_track: Some(track),
                    });
                }
            }
        }
    }

    if variants.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            "DASH MPD contains no playable video representations",
        ));
    }
    let has_audio = !audios.is_empty();
    for v in &mut variants {
        v.view.has_audio = has_audio;
    }

    Ok(ParsedManifest {
        protocol: "dash".to_string(),
        variants,
        audios,
    })
}

fn is_dash_audio_set(aset: &AdaptationSet) -> bool {
    if aset
        .contentType
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("audio"))
    {
        return true;
    }
    aset.mimeType
        .as_deref()
        .is_some_and(|m| m.to_ascii_lowercase().starts_with("audio/"))
}

fn extract_dash_track(
    as_base: &Url,
    period_list: Option<&SegmentList>,
    period_tpl: Option<&SegmentTemplate>,
    effective_duration: Option<Duration>,
    aset: &AdaptationSet,
    rep: &Representation,
) -> LoomiResult<SelectedTrack> {
    let rep_base = rep
        .BaseURL
        .first()
        .and_then(|b| resolve_relative_url(as_base, &b.base).ok())
        .and_then(|u| Url::parse(&u).ok())
        .unwrap_or_else(|| as_base.clone());
    let codecs = rep.codecs.clone().or_else(|| aset.codecs.clone());

    if let Some(list) = rep
        .SegmentList
        .as_ref()
        .or(aset.SegmentList.as_ref())
        .or(period_list)
    {
        let init_url = list
            .Initialization
            .as_ref()
            .and_then(|i| i.sourceURL.as_deref())
            .map(|u| resolve_relative_url(&rep_base, u))
            .transpose()?;
        let mut segments = Vec::with_capacity(list.segment_urls.len());
        for (idx, su) in list.segment_urls.iter().enumerate() {
            if let Some(ref media) = su.media {
                segments.push(ResolvedSegment {
                    index: idx,
                    url: resolve_relative_url(&rep_base, media)?,
                    aes_key_url: None,
                    aes_iv: None,
                    media_sequence: idx as u64,
                });
            }
        }
        return Ok(SelectedTrack {
            segments,
            init_segment_url: init_url,
            codecs,
        });
    }

    if let Some(tpl) = rep
        .SegmentTemplate
        .as_ref()
        .or(aset.SegmentTemplate.as_ref())
        .or(period_tpl)
    {
        let rep_id = rep.id.as_deref().unwrap_or("");
        let bandwidth = rep.bandwidth.unwrap_or(0).to_string();
        let init_url = tpl
            .initialization
            .as_deref()
            .map(|s| {
                let sub = s
                    .replace("$RepresentationID$", rep_id)
                    .replace("$Bandwidth$", &bandwidth);
                resolve_relative_url(&rep_base, &sub)
            })
            .transpose()?;
        let mut segments = Vec::new();
        if let Some(ref media_tpl) = tpl.media {
            let start_num = tpl.startNumber.unwrap_or(1);
            if let Some(ref timeline) = tpl.SegmentTimeline {
                let mut num = start_num;
                let mut time = 0u64;
                for s in &timeline.segments {
                    if let Some(t) = s.t {
                        time = t;
                    }
                    let repeat = s.r.unwrap_or(0).max(0) as u64;
                    for _ in 0..=repeat {
                        let resolved = media_tpl
                            .replace("$RepresentationID$", rep_id)
                            .replace("$Bandwidth$", &bandwidth)
                            .replace("$Number$", &num.to_string())
                            .replace("$Time$", &time.to_string());
                        segments.push(ResolvedSegment {
                            index: segments.len(),
                            url: resolve_relative_url(&rep_base, &resolved)?,
                            aes_key_url: None,
                            aes_iv: None,
                            media_sequence: num,
                        });
                        num += 1;
                        time = time.saturating_add(s.d);
                    }
                }
            } else if let Some(seg_dur) = tpl.duration
                && seg_dur > 0.0
                && let Some(total_dur) = effective_duration
            {
                let timescale = tpl.timescale.unwrap_or(1).max(1) as f64;
                let seg_secs = seg_dur / timescale;
                let count = ((total_dur.as_secs_f64() / seg_secs).ceil() as u64)
                    .min(MAX_DASH_TEMPLATE_SEGMENTS);
                for i in 0..count {
                    let num = start_num.saturating_add(i);
                    let time = (i as f64 * seg_dur) as u64;
                    let resolved = media_tpl
                        .replace("$RepresentationID$", rep_id)
                        .replace("$Bandwidth$", &bandwidth)
                        .replace("$Number$", &num.to_string())
                        .replace("$Time$", &time.to_string());
                    segments.push(ResolvedSegment {
                        index: segments.len(),
                        url: resolve_relative_url(&rep_base, &resolved)?,
                        aes_key_url: None,
                        aes_iv: None,
                        media_sequence: num,
                    });
                }
            }
        }
        return Ok(SelectedTrack {
            segments,
            init_segment_url: init_url,
            codecs,
        });
    }

    // Single self-contained BaseURL segment (common for simple VOD MPD).
    Ok(SelectedTrack {
        segments: vec![ResolvedSegment {
            index: 0,
            url: rep_base.to_string(),
            aes_key_url: None,
            aes_iv: None,
            media_sequence: 0,
        }],
        init_segment_url: None,
        codecs,
    })
}

fn select_variant_and_audio(
    parsed: &ParsedManifest,
    selector: &str,
) -> LoomiResult<(ParsedVariant, Option<ParsedAudio>)> {
    let chosen_variant = if selector.is_empty() || selector.eq_ignore_ascii_case("best") {
        parsed
            .variants
            .iter()
            .max_by_key(|v| {
                (
                    v.view.height.unwrap_or(0),
                    v.view.bandwidth_bps.unwrap_or(0),
                )
            })
            .cloned()
    } else if selector.starts_with('v') && selector[1..].chars().all(|c| c.is_ascii_digit()) {
        // Exact variantId selection; non-existent ID returns INVALID_ARGUMENT(13).
        let exact = parsed
            .variants
            .iter()
            .find(|v| v.view.variant_id == selector)
            .cloned();
        if exact.is_none() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("stream variantId '{selector}' not found"),
            ));
        }
        exact
    } else if let Some(target_h) = parse_height_selector(selector) {
        // Deterministic fallback: highest variant <= target_h, else lowest available variant.
        let le = parsed
            .variants
            .iter()
            .filter(|v| v.view.height.unwrap_or(0) <= target_h)
            .max_by_key(|v| {
                (
                    v.view.height.unwrap_or(0),
                    v.view.bandwidth_bps.unwrap_or(0),
                )
            })
            .cloned();
        le.or_else(|| {
            parsed
                .variants
                .iter()
                .min_by_key(|v| {
                    (
                        v.view.height.unwrap_or(u64::MAX),
                        v.view.bandwidth_bps.unwrap_or(0),
                    )
                })
                .cloned()
        })
    } else {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid streamQuality selector '{selector}'"),
        ));
    }
    .ok_or_else(|| LoomiError::new(ErrorCode::UpstreamHttpError, "no variants available"))?;

    let chosen_audio = if let Some(ref group) = chosen_variant.audio_group_id {
        parsed
            .audios
            .iter()
            .find(|a| a.group_id.as_deref() == Some(group.as_str()) && a.view.default)
            .or_else(|| {
                parsed
                    .audios
                    .iter()
                    .find(|a| a.group_id.as_deref() == Some(group.as_str()))
            })
            .cloned()
    } else {
        parsed
            .audios
            .iter()
            .find(|a| a.view.default)
            .or_else(|| parsed.audios.first())
            .cloned()
    };

    Ok((chosen_variant, chosen_audio))
}

fn parse_height_selector(s: &str) -> Option<u64> {
    let digits = s.strip_suffix('p').or_else(|| s.strip_suffix('P'))?;
    digits.parse::<u64>().ok()
}

#[allow(clippy::too_many_arguments)]
async fn download_track_segments(
    client: &reqwest::Client,
    track: &SelectedTrack,
    track_dir: &Path,
    req: &StreamDownloadRequest,
    ctrl: &StreamDownloadControl,
    done_segments: &Arc<AtomicU64>,
    total_segments: u64,
    downloaded_bytes: &Arc<AtomicU64>,
    start_time: Instant,
) -> LoomiResult<PathBuf> {
    std::fs::create_dir_all(track_dir)?;
    let init_path = if let Some(ref init_url) = track.init_segment_url {
        let p = track_dir.join("init.seg");
        if !p.exists() || p.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
            let mut attempt = 0usize;
            let written = loop {
                if ctrl.cancel.is_cancelled() {
                    return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled"));
                }
                match download_to_file_checked(
                    client,
                    init_url,
                    &req.headers,
                    req.cookies.as_deref(),
                    req.allow_loopback,
                    MAX_SEGMENT_BYTES,
                    &p,
                    &ctrl.limiter,
                    &ctrl.cancel,
                )
                .await
                {
                    Ok(sz) => break sz,
                    Err(err) if err.code == ErrorCode::Interrupted => return Err(err),
                    Err(err)
                        if err.retryable
                            && attempt < SEGMENT_MAX_RETRIES.min(req.retry_backoff.len()) =>
                    {
                        let wait = req.retry_backoff[attempt];
                        attempt += 1;
                        tracing::warn!(
                            task_id = %req.task_id,
                            generation = req.generation,
                            phase = "stream_init_retry",
                            attempt,
                            error_code = err.code.code_str(),
                            "retrying transient stream init segment error"
                        );
                        tokio::select! {
                            _ = ctrl.cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                    Err(err) => return Err(err),
                }
            };
            downloaded_bytes.fetch_add(written, Ordering::Relaxed);
        }
        Some(p)
    } else {
        None
    };

    let key_cache: Arc<tokio::sync::Mutex<BTreeMap<String, [u8; 16]>>> =
        Arc::new(tokio::sync::Mutex::new(BTreeMap::new()));
    let sem = Arc::new(Semaphore::new(SEGMENT_CONCURRENCY));
    let worker_cancel = ctrl.cancel.child_token();

    let mut handles = Vec::with_capacity(track.segments.len());
    for seg in &track.segments {
        let seg_path = track_dir.join(format!("seg_{:06}.bin", seg.index));
        if seg_path.exists() && seg_path.metadata().map(|m| m.len()).unwrap_or(0) > 0 {
            let d = done_segments.fetch_add(1, Ordering::Relaxed) + 1;
            let b = downloaded_bytes.load(Ordering::Relaxed);
            if let Some(ref cb) = ctrl.on_progress {
                cb("downloading_segments", d, total_segments, b, 0);
            }
            continue;
        }
        let seg = seg.clone();
        let client = client.clone();
        let req = req.clone();
        let cancel = worker_cancel.clone();
        let limiter = ctrl.limiter.clone();
        let on_progress = ctrl.on_progress.clone();
        let sem = sem.clone();
        let key_cache = key_cache.clone();
        let done_segments = done_segments.clone();
        let downloaded_bytes = downloaded_bytes.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| LoomiError::new(ErrorCode::Interrupted, "semaphore closed"))?;
            let mut attempt = 0usize;
            loop {
                if cancel.is_cancelled() {
                    return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled"));
                }
                let res = async {
                    if let Some(ref key_url) = seg.aes_key_url {
                        let enc_path = seg_path.with_extension("enc.tmp");
                        let _enc_len = download_to_file_checked(
                            &client,
                            &seg.url,
                            &req.headers,
                            req.cookies.as_deref(),
                            req.allow_loopback,
                            MAX_SEGMENT_BYTES,
                            &enc_path,
                            &limiter,
                            &cancel,
                        )
                        .await?;
                        let key = fetch_aes_key(
                            &client,
                            key_url,
                            &req,
                            &cancel,
                            &key_cache,
                        )
                        .await?;
                        let iv = seg.aes_iv.unwrap_or_else(|| {
                            let mut arr = [0u8; 16];
                            arr[8..16].copy_from_slice(&seg.media_sequence.to_be_bytes());
                            arr
                        });
                        let dec_res = decrypt_aes_128_cbc_file(&key, &iv, &enc_path, &seg_path);
                        let _ = std::fs::remove_file(&enc_path);
                        dec_res
                    } else {
                        download_to_file_checked(
                            &client,
                            &seg.url,
                            &req.headers,
                            req.cookies.as_deref(),
                            req.allow_loopback,
                            MAX_SEGMENT_BYTES,
                            &seg_path,
                            &limiter,
                            &cancel,
                        )
                        .await
                    }
                }
                .await;

                match res {
                    Ok(sz) => {
                        let d = done_segments.fetch_add(1, Ordering::Relaxed) + 1;
                        let total_b = downloaded_bytes.fetch_add(sz, Ordering::Relaxed) + sz;
                        let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
                        let speed = (total_b as f64 / elapsed) as u64;
                        if let Some(ref cb) = on_progress {
                            cb("downloading_segments", d, total_segments, total_b, speed);
                        }
                        return Ok(());
                    }
                    Err(err) if err.code == ErrorCode::Interrupted => return Err(err),
                    Err(err)
                        if err.retryable
                            && attempt < SEGMENT_MAX_RETRIES.min(req.retry_backoff.len()) =>
                    {
                        let wait = req.retry_backoff[attempt];
                        attempt += 1;
                        tracing::warn!(
                            task_id = %req.task_id,
                            generation = req.generation,
                            phase = "stream_segment_retry",
                            seg_index = seg.index,
                            attempt,
                            error_code = err.code.code_str(),
                            "retrying transient stream segment error"
                        );
                        tokio::select! {
                            _ = cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            task_id = %req.task_id,
                            generation = req.generation,
                            phase = "stream_segment",
                            seg_index = seg.index,
                            error_code = err.code.code_str(),
                            retryable = err.retryable,
                            "stream segment failed"
                        );
                        cancel.cancel();
                        return Err(err);
                    }
                }
            }
        }));
    }

    let mut first_err = None;
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    worker_cancel.cancel();
                    first_err = Some(err);
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    worker_cancel.cancel();
                    first_err = Some(LoomiError::new(
                        ErrorCode::Interrupted,
                        "segment worker panicked",
                    ));
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }

    // Concatenate init + ordered segments into a single local file so FFmpeg receives a clean input.
    let joined_path = track_dir.join("joined.bin");
    let mut out = std::fs::File::create(&joined_path)?;
    if let Some(ref init_p) = init_path {
        let mut f = std::fs::File::open(init_p)?;
        std::io::copy(&mut f, &mut out)?;
    }
    for seg in &track.segments {
        let seg_path = track_dir.join(format!("seg_{:06}.bin", seg.index));
        let mut f = std::fs::File::open(&seg_path)?;
        std::io::copy(&mut f, &mut out)?;
    }
    out.sync_data()?;
    Ok(joined_path)
}

async fn fetch_aes_key(
    client: &reqwest::Client,
    key_url: &str,
    req: &StreamDownloadRequest,
    cancel: &CancellationToken,
    cache: &Arc<tokio::sync::Mutex<BTreeMap<String, [u8; 16]>>>,
) -> LoomiResult<[u8; 16]> {
    if let Some(k) = cache.lock().await.get(key_url).copied() {
        return Ok(k);
    }
    let (bytes, _) = fetch_bytes_checked(
        client,
        key_url,
        &req.headers,
        req.cookies.as_deref(),
        req.allow_loopback,
        1024,
        cancel,
    )
    .await?;
    if bytes.len() != 16 {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("expected 16-byte AES-128 key, got {} bytes", bytes.len()),
        ));
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes);
    cache.lock().await.insert(key_url.to_string(), key);
    Ok(key)
}

/// Streams AES-128-CBC decryption with PKCS#7 unpadding using a bounded 64 KiB buffer.
fn decrypt_aes_128_cbc_file(
    key: &[u8; 16],
    iv: &[u8; 16],
    enc_path: &Path,
    out_path: &Path,
) -> LoomiResult<u64> {
    let total_len = std::fs::metadata(enc_path)?.len();
    if total_len == 0 || total_len % 16 != 0 {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            "AES-128-CBC segment ciphertext is not block-aligned",
        ));
    }
    let tmp_path = out_path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut reader = std::fs::File::open(enc_path)?;
    let mut writer = std::fs::File::create(&tmp_path)?;
    let cipher = Aes128::new(key.into());
    let mut prev_ct = *iv;
    let mut read_buf = vec![0u8; STREAM_IO_CHUNK_BYTES];
    let mut remaining = total_len;
    let mut written = 0u64;
    let mut pending_plain: Option<[u8; 16]> = None;

    let res = (|| -> LoomiResult<u64> {
        while remaining > 0 {
            let want = (STREAM_IO_CHUNK_BYTES as u64).min(remaining) as usize;
            let mut filled = 0usize;
            while filled < want {
                let n = reader.read(&mut read_buf[filled..want])?;
                if n == 0 {
                    return Err(LoomiError::new(
                        ErrorCode::IntegrityCheckFailed,
                        "AES-128-CBC encrypted segment truncated",
                    ));
                }
                filled += n;
            }
            if filled % 16 != 0 {
                return Err(LoomiError::new(
                    ErrorCode::IntegrityCheckFailed,
                    "AES-128-CBC segment ciphertext is not block-aligned",
                ));
            }
            remaining -= filled as u64;

            for ct_chunk in read_buf[..filled].chunks_exact(16) {
                let mut ct_block = [0u8; 16];
                ct_block.copy_from_slice(ct_chunk);
                let mut plain = ct_block;
                cipher.decrypt_block((&mut plain).into());
                for i in 0..16 {
                    plain[i] ^= prev_ct[i];
                }
                prev_ct = ct_block;

                if let Some(prev_p) = pending_plain.replace(plain) {
                    writer.write_all(&prev_p)?;
                    written += 16;
                }
            }
        }
        let last = pending_plain.ok_or_else(|| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                "AES-128-CBC segment empty after decryption",
            )
        })?;
        let pad = last[15] as usize;
        if pad == 0 || pad > 16 || last[16 - pad..].iter().any(|b| *b as usize != pad) {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                "AES-128-CBC segment decryption failed (invalid PKCS#7 padding)",
            ));
        }
        let keep = 16 - pad;
        writer.write_all(&last[..keep])?;
        written += keep as u64;
        writer.sync_all()?;
        Ok(written)
    })();

    drop(writer);
    match res {
        Ok(sz) => {
            crate::fs_util::replace_file_atomic(&tmp_path, out_path)?;
            Ok(sz)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

async fn run_ffmpeg_mux(
    ffmpeg_bin: &Path,
    video_input: &Path,
    audio_input: Option<&Path>,
    output_path: &Path,
    ctrl: &StreamDownloadControl,
) -> LoomiResult<()> {
    let mut cmd = tokio::process::Command::new(ffmpeg_bin);
    configure_no_window(&mut cmd);
    cmd.arg("-y")
        .arg("-hide_banner")
        .arg("-loglevel")
        .arg("error")
        .arg("-i")
        .arg(video_input);
    if let Some(audio) = audio_input {
        cmd.arg("-i").arg(audio);
    }
    cmd.arg("-c").arg("copy").arg(output_path);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            LoomiError::new(ErrorCode::FfmpegMissing, "FFmpeg executable not found")
        } else {
            LoomiError::new(
                ErrorCode::FfmpegMuxFailed,
                format!("failed to spawn FFmpeg: {err}"),
            )
        }
    })?;

    let mux_guard = JobObjectGuard::new();
    if let Some(pid) = child.id() {
        if let Some(ref g) = mux_guard {
            g.assign_pid(pid);
        }
        if let Some(ref guard) = ctrl.job_guard {
            guard.assign_pid(pid);
        }
    }

    // Drain stderr concurrently into a bounded 16 KiB tail buffer to prevent pipe deadlocks.
    let stderr_task = child.stderr.take().map(|mut stderr| {
        tokio::spawn(async move {
            let mut tail = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                tail.extend_from_slice(&buf[..n]);
                if tail.len() > MAX_STDERR_TAIL_BYTES {
                    let drop_n = tail.len() - MAX_STDERR_TAIL_BYTES;
                    tail.drain(..drop_n);
                }
            }
            tail
        })
    });

    tokio::select! {
        _ = ctrl.cancel.cancelled() => {
            let _ = child.start_kill();
            drop(mux_guard);
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            if let Some(t) = stderr_task {
                t.abort();
            }
            Err(LoomiError::new(ErrorCode::Interrupted, "FFmpeg mux cancelled"))
        }
        status_res = child.wait() => {
            let status = status_res.map_err(|err| LoomiError::new(ErrorCode::FfmpegMuxFailed, format!("FFmpeg wait error: {err}")))?;
            let stderr_tail = match stderr_task {
                Some(t) => t.await.unwrap_or_default(),
                None => Vec::new(),
            };
            if !status.success() {
                let msg = String::from_utf8_lossy(&stderr_tail).trim().to_string();
                let detail = if msg.is_empty() {
                    format!("FFmpeg exited with status {:?}", status.code())
                } else {
                    format!(
                        "FFmpeg exited with status {:?}: {}",
                        status.code(),
                        crate::error::redact_url_secrets(&msg)
                    )
                };
                tracing::error!(phase = "ffmpeg_mux", status = ?status.code(), "FFmpeg mux failed");
                return Err(LoomiError::new(ErrorCode::FfmpegMuxFailed, detail));
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_to_file_checked(
    client: &reqwest::Client,
    url: &str,
    headers: &BTreeMap<String, String>,
    cookies: Option<&str>,
    allow_loopback: bool,
    max_bytes: usize,
    out_path: &Path,
    limiter: &Arc<SpeedLimiter>,
    cancel: &CancellationToken,
) -> LoomiResult<u64> {
    validate_url_and_dns(url, allow_loopback).await?;
    let mut header_map = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            header_map.insert(n, val);
        }
    }
    if let Some(c) = cookies
        && !c.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(c)
    {
        header_map.insert(COOKIE, val);
    }
    let dummy_req = HttpDownloadRequest {
        headers: headers.clone(),
        allow_loopback,
        ..Default::default()
    };
    let (resp, _) = send_with_manual_redirects(
        client,
        reqwest::Method::GET,
        url,
        header_map,
        &dummy_req,
        cancel,
    )
    .await?;
    if !resp.status().is_success() {
        return Err(map_stream_http_status(resp.status().as_u16()));
    }

    let is_identity = !resp
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("identity"));
    let expected_len = if is_identity {
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
    } else {
        None
    };

    let tmp_path = out_path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut file = std::fs::File::create(&tmp_path)?;
    let mut written = 0usize;
    let mut stream = resp.bytes_stream();
    let res = async {
        loop {
            let next = tokio::select! {
                _ = cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
                item = tokio::time::timeout(HTTP_STALL_TIMEOUT, stream.next()) => {
                    match item {
                        Ok(opt) => opt,
                        Err(_) => return Err(LoomiError::new(ErrorCode::NetworkErrorOrTimeout, "stream read timed out")),
                    }
                }
            };
            let Some(chunk_res) = next else {
                break;
            };
            let chunk = chunk_res.map_err(|err| {
                LoomiError::new(
                    ErrorCode::NetworkErrorOrTimeout,
                    format!("stream read error: {}", err.without_url()),
                )
            })?;
            if chunk.is_empty() {
                continue;
            }
            for slice in chunk.chunks(STREAM_IO_CHUNK_BYTES) {
                if written.saturating_add(slice.len()) > max_bytes {
                    return Err(
                        LoomiError::new(
                            ErrorCode::UpstreamHttpError,
                            format!("stream payload exceeds {max_bytes} byte limit"),
                        )
                        .with_retryable(false),
                    );
                }
                if !limiter.acquire(slice.len() as u64, cancel).await {
                    return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled"));
                }
                file.write_all(slice)?;
                written += slice.len();
            }
        }
        if let Some(exp) = expected_len
            && (written as u64) != exp
        {
            return Err(LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("incomplete stream segment: expected {exp} bytes, got {written}"),
            ));
        }
        file.sync_all()?;
        Ok(written as u64)
    }
    .await;

    drop(file);
    match res {
        Ok(sz) => {
            crate::fs_util::replace_file_atomic(&tmp_path, out_path)?;
            Ok(sz)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

async fn fetch_bytes_checked(
    client: &reqwest::Client,
    url: &str,
    headers: &BTreeMap<String, String>,
    cookies: Option<&str>,
    allow_loopback: bool,
    max_bytes: usize,
    cancel: &CancellationToken,
) -> LoomiResult<(Vec<u8>, String)> {
    validate_url_and_dns(url, allow_loopback).await?;
    let mut header_map = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            header_map.insert(n, val);
        }
    }
    if let Some(c) = cookies
        && !c.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(c)
    {
        header_map.insert(COOKIE, val);
    }
    let dummy_req = HttpDownloadRequest {
        headers: headers.clone(),
        allow_loopback,
        ..Default::default()
    };
    let (resp, final_url) = send_with_manual_redirects(
        client,
        reqwest::Method::GET,
        url,
        header_map,
        &dummy_req,
        cancel,
    )
    .await?;
    if !resp.status().is_success() {
        return Err(map_stream_http_status(resp.status().as_u16()));
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => return Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")),
            item = tokio::time::timeout(HTTP_STALL_TIMEOUT, stream.next()) => {
                match item {
                    Ok(opt) => opt,
                    Err(_) => return Err(LoomiError::new(ErrorCode::NetworkErrorOrTimeout, "stream read timed out")),
                }
            }
        };
        let Some(chunk_res) = next else {
            break;
        };
        let chunk = chunk_res.map_err(|err| {
            LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("stream read error: {}", err.without_url()),
            )
        })?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(LoomiError::new(
                ErrorCode::UpstreamHttpError,
                format!("stream payload exceeds {max_bytes} byte limit"),
            )
            .with_retryable(false));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, final_url))
}

fn map_stream_http_status(code: u16) -> LoomiError {
    let error_code = if code == 401 {
        ErrorCode::AuthExpired
    } else {
        ErrorCode::UpstreamHttpError
    };
    let retryable = matches!(code, 429 | 500..=599);
    LoomiError::new(error_code, format!("stream request returned HTTP {code}"))
        .with_retryable(retryable)
        .with_detail("httpStatus", serde_json::json!(code))
}

fn validate_hls_aes128_key(
    base_url: &Url,
    key_uri: Option<&str>,
    key_format: Option<&str>,
) -> LoomiResult<String> {
    if let Some(fmt) = key_format.map(str::trim).filter(|s| !s.is_empty())
        && !fmt.eq_ignore_ascii_case("identity")
    {
        return Err(LoomiError::new(
            ErrorCode::DrmProtected,
            format!("unsupported HLS AES-128 KEYFORMAT '{fmt}'"),
        ));
    }
    let uri = key_uri
        .ok_or_else(|| LoomiError::new(ErrorCode::DrmProtected, "AES-128 key missing URI"))?;
    let resolved = resolve_relative_url(base_url, uri)?;
    let parsed = Url::parse(&resolved)
        .map_err(|_| LoomiError::new(ErrorCode::DrmProtected, "invalid HLS AES-128 key URI"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(LoomiError::new(
            ErrorCode::DrmProtected,
            format!(
                "unsupported HLS AES-128 key URI scheme '{}'",
                parsed.scheme()
            ),
        ));
    }
    Ok(resolved)
}

fn resolve_relative_url(base: &Url, raw: &str) -> LoomiResult<String> {
    if let Ok(abs) = Url::parse(raw) {
        return Ok(abs.to_string());
    }
    base.join(raw)
        .map(|u| u.to_string())
        .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "invalid relative stream URL"))
}

fn parse_hex_iv_16(raw: &str) -> LoomiResult<[u8; 16]> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    let decoded = hex::decode(trimmed)
        .map_err(|_| LoomiError::new(ErrorCode::UpstreamHttpError, "invalid AES-128 IV hex"))?;
    if decoded.len() > 16 {
        return Err(LoomiError::new(
            ErrorCode::UpstreamHttpError,
            "AES-128 IV exceeds 16 bytes",
        ));
    }
    let mut arr = [0u8; 16];
    let offset = 16 - decoded.len();
    arr[offset..].copy_from_slice(&decoded);
    Ok(arr)
}

fn is_mkv_preferred(video_codecs: Option<&str>, audio_codecs: Option<&str>) -> bool {
    let check = |s: &str| {
        let lower = s.to_ascii_lowercase();
        lower.contains("vp9") || lower.contains("vp09") || lower.contains("opus")
    };
    video_codecs.is_some_and(check) || audio_codecs.is_some_and(check)
}

fn sanitize_key(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ffmpeg_stderr_large_output_no_deadlock_and_midrun_cancel() {
        let dir = tempfile::TempDir::new().unwrap();
        let dummy_in = dir.path().join("in.bin");
        std::fs::write(&dummy_in, b"x").unwrap();
        let dummy_out = dir.path().join("out.mp4");

        // 1. Emit >128 KiB to stderr then exit 1 -> must drain without deadlocking and include tail.
        #[cfg(windows)]
        let script = {
            let p = dir.path().join("spam_fail.cmd");
            std::fs::write(
                &p,
                "@echo off\r\npowershell -NoProfile -Command \"[Console]::Error.Write('E' * 131072 + 'TAIL_MARKER'); exit 7\"\r\n",
            )
            .unwrap();
            p
        };
        #[cfg(not(windows))]
        let script = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.path().join("spam_fail.sh");
            std::fs::write(&p, "#!/bin/sh\npython3 -c 'import sys; sys.stderr.write(\"E\"*131072+\"TAIL_MARKER\"); sys.exit(7)'\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let err = tokio::time::timeout(
            Duration::from_secs(10),
            run_ffmpeg_mux(
                &script,
                &dummy_in,
                None,
                &dummy_out,
                &StreamDownloadControl {
                    cancel: CancellationToken::new(),
                    limiter: Arc::new(SpeedLimiter::new(0)),
                    job_guard: JobObjectGuard::new().map(Arc::new),
                    on_progress: None,
                },
            ),
        )
        .await
        .expect("run_ffmpeg_mux deadlocked on large stderr")
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::FfmpegMuxFailed);
        assert!(err.message.contains("TAIL_MARKER"), "msg={}", err.message);

        // 2. Long-running child cancelled mid-run must exit cleanly in <2s.
        #[cfg(windows)]
        let sleep_script = {
            let p = dir.path().join("sleep_long.cmd");
            std::fs::write(
                &p,
                "@echo off\r\npowershell -NoProfile -Command \"Start-Sleep -Seconds 30\"\r\n",
            )
            .unwrap();
            p
        };
        #[cfg(not(windows))]
        let sleep_script = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.path().join("sleep_long.sh");
            std::fs::write(&p, "#!/bin/sh\nsleep 30\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            cancel_bg.cancel();
        });
        let started = Instant::now();
        let cancel_err = run_ffmpeg_mux(
            &sleep_script,
            &dummy_in,
            None,
            &dummy_out,
            &StreamDownloadControl {
                cancel,
                limiter: Arc::new(SpeedLimiter::new(0)),
                job_guard: JobObjectGuard::new().map(Arc::new),
                on_progress: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Interrupted);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "mid-run cancel took {:?}",
            started.elapsed()
        );
    }
}
