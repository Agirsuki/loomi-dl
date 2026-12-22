use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use futures_util::StreamExt;
use regex::Regex;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION, RANGE};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::http_engine::is_same_registrable_domain;
use crate::models::{DetectKind, PluginRuntimeBridge, PluginView, ProxyConfig, ProxyMode};
use crate::ssrf::validate_url_and_dns_with_timeout;

const PROBE_CONCURRENCY: usize = 8;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_PREFIX_BYTES: usize = 2048;
const MAX_PROBE_REDIRECTS: usize = 5;
const MAX_TRAILING_WINDOW_BYTES: usize = 160;
const MAX_TRAILING_NEWLINES: usize = 2;

const GENERIC_CODE_STOPWORDS: &[&str] = &[
    "http", "https", "link", "file", "open", "here", "from", "this", "with", "none", "null",
    "free", "size", "name", "only", "pass", "code", "text", "html",
];

const KNOWN_SHARE_HOST_PATTERNS: &[&str] = &[
    "pan.baidu.com",
    "yun.baidu.com",
    "pan.quark.cn",
    "123pan.com",
    "123pan.cn",
    "123684.com",
    "123865.com",
    "123912.com",
    "123952.com",
    "123866.com",
    "api.123278.com",
    "mega.nz",
    "mega.co.nz",
    "mega.io",
    "mypikpak.com",
    "mypikpak.net",
    "alipan.com",
    "aliyundrive.com",
    "pan.xunlei.com",
    "gofile.io",
    "pixeldrain.com",
    "mediafire.com",
    "drive.uc.cn",
    "fast.uc.cn",
    "pixeldrain.net",
    "pixeldrain.dev",
    "pixeldra.in",
    "buzzheavier.com",
    "bzzhr.co",
    "bzzhr.to",
    "fuckingfast.net",
    "lanzn.com",
    "lanzo.com",
    "woozooo.com",
    "lanzou.com",
    "lanzoua.com",
    "lanzoub.com",
    "lanzouc.com",
    "lanzoud.com",
    "lanzoue.com",
    "lanzouf.com",
    "lanzoug.com",
    "lanzouh.com",
    "lanzoui.com",
    "lanzouj.com",
    "lanzouk.com",
    "lanzoul.com",
    "lanzoum.com",
    "lanzoun.com",
    "lanzouo.com",
    "lanzoup.com",
    "lanzouq.com",
    "lanzour.com",
    "lanzous.com",
    "lanzout.com",
    "lanzouu.com",
    "lanzouv.com",
    "lanzouw.com",
    "lanzoux.com",
    "lanzouy.com",
    "lanzouz.com",
];

// Matches magnet URIs, explicit-scheme URLs, and scheme-less known netdisk share links while
// stopping cleanly before whitespace, delimiters, and CJK text/punctuation so tight suffixes like
// `https://www.123pan.com/s/abc.html提取码:8888` split cleanly.
static URL_EXTRACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    let hosts = KNOWN_SHARE_HOST_PATTERNS
        .iter()
        .copied()
        .chain(["ilanzou.com"])
        .map(regex::escape)
        .collect::<Vec<_>>()
        .join("|");
    Regex::new(&
        r#"(?i)(?:magnet:\?[^\s"'<>`\u{4E00}-\u{9FFF}\u{3000}-\u{303F}\u{FF00}-\u{FFEF}]+|[a-z][a-z0-9+.\-]*://[^\s"'<>`\u{4E00}-\u{9FFF}\u{3000}-\u{303F}\u{FF00}-\u{FFEF}]+|\b(?:[a-z0-9-]+\.)*(?:@HOSTS@)/[^\s"'<>`\u{4E00}-\u{9FFF}\u{3000}-\u{303F}\u{FF00}-\u{FFEF}]+)"#.replace("@HOSTS@",&hosts),
    )
    .unwrap()
});

// Masks archive extraction password phrases in-place without truncating subsequent share codes.
static ARCHIVE_PWD_PHRASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:解压密码|压缩包密码|解压码|unzip\s*pass(?:word)?|archive\s*pass(?:word)?|rar\s*pass(?:word)?|7z\s*pass(?:word)?|zip\s*pass(?:word)?)[`*"'”’】」』》\])）]{0,3}\s*[:：=是为]?\s*[^\s，,。；;）)\n\u{4E00}-\u{9FFF}]{1,48}"#,
    )
    .unwrap()
});

// High-confidence explicit share access code labels; allows lightweight inline wrappers
// (without newlines) so Markdown like `**提取码**：\`B2CD\`` and `（提取码：\`VHSC\`）` match cleanly.
static EXPLICIT_ACCESS_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:提取码|访问码|取件码|提取|extraction\s*code|extract\s*code|access\s*code|passcode|\bpwd\b)[`*"'”’】」』》\])）]{0,3}\s*[:：=是为]?\s*(?:[`*"'“‘【「『《\[（(]+[ \t]*){0,4}([A-Za-z0-9]{4,8})"#,
    )
    .unwrap()
});

// Generic password/code labels requiring an explicit separator and known share host context.
static GENERIC_ACCESS_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:密码|口令|\bpass\b|\bpw\b|\bcode\b)[`*"'”’】」』》\])）]{0,3}\s*[:：=是为]\s*(?:[`*"'“‘【「『《\[（(]+[ \t]*){0,4}([A-Za-z0-9]{4,8})"#,
    )
    .unwrap()
});

/// Netdisk hosts with no built-in provider.
const UNSUPPORTED_HOST_SUFFIXES: &[(&str, &str)] = &[
    ("ilanzou.com", "unsupported_provider_ilanzou"),
    ("115.com", "unsupported_provider_115"),
    ("115cdn.com", "unsupported_provider_115"),
    ("cloud.189.cn", "unsupported_provider_tianyi"),
    ("drive.google.com", "unsupported_provider_gdrive"),
    ("onedrive.live.com", "unsupported_provider_onedrive"),
    ("1drv.ms", "unsupported_provider_onedrive"),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DetectRequest {
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub access_code: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: Option<String>,
    #[serde(default)]
    pub probe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DetectItem {
    pub url: String,
    pub kind: DetectKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DetectInvalidItem {
    pub raw: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DetectResult {
    pub items: Vec<DetectItem>,
    pub invalid: Vec<DetectInvalidItem>,
}

/// Offline-default URL classifier with optional bounded HTTP `HEAD`/2 KiB probe.
pub struct UrlDetector {
    plugins: Option<Arc<dyn PluginRuntimeBridge>>,
    allow_loopback: bool,
    proxy: ProxyConfig,
}

impl UrlDetector {
    pub fn new(
        plugins: Option<Arc<dyn PluginRuntimeBridge>>,
        allow_loopback: bool,
        proxy: ProxyConfig,
    ) -> Self {
        Self {
            plugins,
            allow_loopback,
            proxy,
        }
    }

    pub async fn detect(&self, req: &DetectRequest) -> LoomiResult<DetectResult> {
        let has_text = req.text.as_deref().is_some_and(|t| !t.trim().is_empty());
        let has_urls = req.urls.iter().any(|u| !u.trim().is_empty());
        if !has_text && !has_urls {
            return Err(LoomiError::new(
                ErrorCode::EmptyInput,
                "detect requires non-empty text or urls",
            ));
        }

        let mut candidates: Vec<(String, Option<String>)> = Vec::new();
        let mut invalid: Vec<DetectInvalidItem> = Vec::new();

        if let Some(ref text) = req.text {
            for (raw_url, nearby_code) in extract_candidates_from_text(text) {
                let code = req.access_code.clone().or(nearby_code);
                candidates.push((raw_url, code));
            }
        }
        for raw in &req.urls {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let code = req
                .access_code
                .clone()
                .or_else(|| extract_pwd_from_query(&trim_trailing_punctuation(trimmed)));
            candidates.push((trimmed.to_string(), code));
        }

        let plugin_list = match &self.plugins {
            Some(bridge) => bridge.list_plugins().await?,
            None => Vec::new(),
        };

        // Only bundled matchers are known to restrict their inputs to declared hosts.
        // Overrides and third-party plugins may recognize a URL without making an HTTP call.
        let mut builtin_hosts = std::collections::BTreeSet::new();
        let mut unrestricted = false;
        for plugin in plugin_list.iter().filter(|p| p.enabled) {
            if plugin.source != crate::models::PluginSource::Builtin {
                unrestricted = true;
                break;
            }
            builtin_hosts.extend(
                plugin
                    .allowed_domains
                    .iter()
                    .map(|d| d.to_ascii_lowercase()),
            );
        }
        let mut items: Vec<DetectItem> = Vec::with_capacity(candidates.len());
        let mut probe_indices: Vec<usize> = Vec::new();

        for (raw_url, code) in candidates {
            let cleaned = trim_trailing_punctuation(&raw_url);
            if cleaned.is_empty() {
                invalid.push(DetectInvalidItem {
                    raw: raw_url,
                    reason: "empty_url".to_string(),
                });
                continue;
            }

            if cleaned.to_ascii_lowercase().starts_with("magnet:") {
                if cleaned.to_ascii_lowercase().contains("xt=urn:btih:")
                    || cleaned.to_ascii_lowercase().contains("xt=urn:btmh:")
                {
                    items.push(DetectItem {
                        url: cleaned,
                        kind: DetectKind::Bt,
                        provider_id: None,
                        access_code: None,
                        reason: Some("magnet_uri".to_string()),
                    });
                } else {
                    invalid.push(DetectInvalidItem {
                        raw: cleaned,
                        reason: "invalid_magnet_uri".to_string(),
                    });
                }
                continue;
            }

            let parsed = match url::Url::parse(&cleaned) {
                Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
                Ok(u) => {
                    invalid.push(DetectInvalidItem {
                        raw: cleaned,
                        reason: format!("unsupported_scheme:{}", u.scheme()),
                    });
                    continue;
                }
                Err(_) => {
                    invalid.push(DetectInvalidItem {
                        raw: cleaned,
                        reason: "malformed_url".to_string(),
                    });
                    continue;
                }
            };

            let host_reason = match_unsupported_host(&parsed);
            if host_reason == Some("unsupported_provider_ilanzou") {
                items.push(DetectItem {
                    url: cleaned,
                    kind: DetectKind::UnsupportedHost,
                    provider_id: None,
                    access_code: code,
                    reason: Some("unsupported_provider_ilanzou".into()),
                });
                continue;
            }
            // 1. Check enabled JS plugins via match_url; disabled plugins are surfaced as unsupported_host.
            let mut suffix = parsed.host_str().unwrap_or_default().trim_end_matches('.');
            let candidate = loop {
                if unrestricted || builtin_hosts.contains(suffix) {
                    break true;
                }
                let Some((_, parent)) = suffix.split_once('.') else {
                    break false;
                };
                suffix = parent;
            };
            if candidate
                && !is_download_url(&parsed)
                && let Some(ref bridge) = self.plugins
            {
                match bridge.match_url(&cleaned).await {
                    Ok(Some(matched)) => {
                        let plugin_meta = plugin_list.iter().find(|p| p.id == matched.provider_id);
                        let is_enabled = plugin_meta.map(|p| p.enabled).unwrap_or(true);
                        if is_enabled {
                            items.push(DetectItem {
                                url: cleaned,
                                kind: DetectKind::Plugin,
                                provider_id: Some(matched.provider_id),
                                access_code: code.or(matched.access_code_hint),
                                reason: None,
                            });
                        } else {
                            items.push(DetectItem {
                                url: cleaned,
                                kind: DetectKind::UnsupportedHost,
                                provider_id: Some(matched.provider_id),
                                access_code: code,
                                reason: Some("plugin_disabled".to_string()),
                            });
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            error_code = err.code.code_str(),
                            "plugin match_url failed during detect"
                        );
                    }
                }
            }

            // If plugin match_url didn't match (e.g. disabled plugin skipped in manager), detect disabled host match.
            if let Some(disabled_id) = match_disabled_plugin_host(&parsed, &plugin_list) {
                items.push(DetectItem {
                    url: cleaned,
                    kind: DetectKind::UnsupportedHost,
                    provider_id: Some(disabled_id),
                    access_code: code,
                    reason: Some("plugin_disabled".to_string()),
                });
                continue;
            }

            // 2. File-extension rules for BT / HLS / DASH.
            let path_lower = parsed.path().to_ascii_lowercase();
            if path_lower.ends_with(".torrent") {
                items.push(DetectItem {
                    url: cleaned,
                    kind: DetectKind::Bt,
                    provider_id: None,
                    access_code: None,
                    reason: Some("torrent_url".to_string()),
                });
                continue;
            }
            if path_lower.ends_with(".m3u8") {
                items.push(DetectItem {
                    url: cleaned,
                    kind: DetectKind::Hls,
                    provider_id: None,
                    access_code: None,
                    reason: Some("m3u8_extension".to_string()),
                });
                continue;
            }
            if path_lower.ends_with(".mpd") {
                items.push(DetectItem {
                    url: cleaned,
                    kind: DetectKind::Dash,
                    provider_id: None,
                    access_code: None,
                    reason: Some("mpd_extension".to_string()),
                });
                continue;
            }

            // 3. Built-in unsupported netdisk host rules.
            if let Some(host_reason) = host_reason {
                let reason = if host_reason == "builtin_provider_pattern"
                    && !plugin_list.iter().any(|plugin| {
                        plugin.enabled
                            && crate::http_engine::host_in_allowlist(
                                parsed.host_str().unwrap_or_default().trim_end_matches('.'),
                                &plugin.allowed_domains,
                            )
                    }) {
                    "plugin_disabled".to_string()
                } else {
                    host_reason.to_string()
                };
                items.push(DetectItem {
                    url: cleaned,
                    kind: DetectKind::UnsupportedHost,
                    provider_id: None,
                    access_code: code,
                    reason: Some(reason),
                });
                continue;
            }

            let idx = items.len();
            items.push(DetectItem {
                url: cleaned,
                kind: DetectKind::Http,
                provider_id: None,
                access_code: None,
                reason: None,
            });
            if req.probe {
                probe_indices.push(idx);
            }
        }

        if req.probe && !probe_indices.is_empty() {
            self.run_bounded_probes(req, &mut items, &mut invalid, probe_indices)
                .await;
        }

        Ok(DetectResult { items, invalid })
    }

    async fn run_bounded_probes(
        &self,
        req: &DetectRequest,
        items: &mut Vec<DetectItem>,
        invalid: &mut Vec<DetectInvalidItem>,
        indices: Vec<usize>,
    ) {
        let client = match build_probe_client(&self.proxy) {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(
                    error_code = err.code.code_str(),
                    "failed to build probe client"
                );
                return;
            }
        };
        let extra_headers = build_extra_headers(&req.headers, req.cookies.as_deref());
        let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let allow_loopback = self.allow_loopback;

        let mut tasks = Vec::with_capacity(indices.len());
        for idx in indices {
            let url = items[idx].url.clone();
            let client = client.clone();
            let headers = extra_headers.clone();
            let sem = sem.clone();
            tasks.push(async move {
                let _permit = sem.acquire_owned().await.ok();
                let outcome = probe_single_url(&client, &url, headers, allow_loopback).await;
                (idx, outcome)
            });
        }

        let results = futures_util::stream::iter(tasks)
            .buffer_unordered(PROBE_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        let mut drop_indices = Vec::new();
        for (idx, outcome) in results {
            match outcome {
                ProbeOutcome::Hls(reason) => {
                    items[idx].kind = DetectKind::Hls;
                    items[idx].reason = Some(reason);
                }
                ProbeOutcome::Dash(reason) => {
                    items[idx].kind = DetectKind::Dash;
                    items[idx].reason = Some(reason);
                }
                ProbeOutcome::UnsupportedHtml => {
                    items[idx].kind = DetectKind::UnsupportedHost;
                    items[idx].reason = Some("html_landing_page".to_string());
                }
                ProbeOutcome::Http => {}
                ProbeOutcome::SsrfBlocked(reason) => {
                    drop_indices.push(idx);
                    invalid.push(DetectInvalidItem {
                        raw: items[idx].url.clone(),
                        reason,
                    });
                }
                ProbeOutcome::ProbeFailed(reason) => {
                    items[idx].reason = Some(reason);
                }
            }
        }
        // Remove SSRF-blocked entries from `items` so they appear strictly in `invalid[]`.
        if !drop_indices.is_empty() {
            drop_indices.sort_unstable();
            for idx in drop_indices.into_iter().rev() {
                items.remove(idx);
            }
        }
    }
}

enum ProbeOutcome {
    Http,
    Hls(String),
    Dash(String),
    UnsupportedHtml,
    SsrfBlocked(String),
    ProbeFailed(String),
}

async fn probe_single_url(
    client: &reqwest::Client,
    url: &str,
    headers: HeaderMap,
    allow_loopback: bool,
) -> ProbeOutcome {
    let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
    match tokio::time::timeout(
        PROBE_TIMEOUT,
        probe_single_url_inner(client, url, headers, allow_loopback, deadline),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => ProbeOutcome::ProbeFailed("probe_timeout".to_string()),
    }
}

async fn send_probe_following_redirects(
    client: &reqwest::Client,
    method: reqwest::Method,
    start_url: &str,
    mut headers: HeaderMap,
    allow_loopback: bool,
    deadline: tokio::time::Instant,
) -> Result<(reqwest::Response, String, HeaderMap), ProbeOutcome> {
    let mut current_url = start_url.to_string();
    let origin_host = url::Url::parse(&current_url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_default();
    let mut cur_method = method;

    for _hop in 0..=MAX_PROBE_REDIRECTS {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ProbeOutcome::ProbeFailed("probe_timeout".to_string()));
        }
        let parsed = match validate_url_and_dns_with_timeout(
            &current_url,
            allow_loopback,
            remaining,
        )
        .await
        {
            Ok(u) => u,
            Err(err) if err.code == ErrorCode::InvalidUrl => {
                return Err(ProbeOutcome::SsrfBlocked("ssrf_blocked".to_string()));
            }
            Err(_) => {
                return Err(ProbeOutcome::ProbeFailed("probe_dns_failed".to_string()));
            }
        };

        let resp = match client
            .request(cur_method.clone(), parsed.clone())
            .headers(headers.clone())
            .timeout(remaining)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(error = %err.without_url(), "detect probe request failed");
                return Err(ProbeOutcome::ProbeFailed(
                    "probe_request_failed".to_string(),
                ));
            }
        };

        let status = resp.status();
        if status.is_redirection()
            && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        {
            let next_url = match parsed.join(loc) {
                Ok(u) => u,
                Err(_) => {
                    return Err(ProbeOutcome::ProbeFailed(
                        "probe_invalid_redirect".to_string(),
                    ));
                }
            };
            let next_host = next_url.host_str().unwrap_or_default();
            if !is_same_registrable_domain(&origin_host, next_host)
                || (parsed.scheme() == "https" && next_url.scheme() == "http")
            {
                headers.retain(|name, _| crate::http_engine::is_safe_redirect_header(name));
            }
            if status.as_u16() == 303 {
                cur_method = reqwest::Method::GET;
            }
            current_url = next_url.to_string();
            continue;
        }
        return Ok((resp, current_url, headers));
    }
    Err(ProbeOutcome::ProbeFailed(
        "probe_too_many_redirects".to_string(),
    ))
}

async fn probe_single_url_inner(
    client: &reqwest::Client,
    url: &str,
    mut headers: HeaderMap,
    allow_loopback: bool,
    deadline: tokio::time::Instant,
) -> ProbeOutcome {
    // 1. Bounded HEAD following up to MAX_PROBE_REDIRECTS with SSRF checks on every hop.
    let mut target_url = url.to_string();
    match send_probe_following_redirects(
        client,
        reqwest::Method::HEAD,
        &target_url,
        headers.clone(),
        allow_loopback,
        deadline,
    )
    .await
    {
        Ok((resp, final_url, final_headers)) => {
            target_url = final_url;
            // Reuse the redirect-sanitized headers so a follow-up GET never re-sends stripped
            // Cookie/Authorization headers to a cross-domain or downgraded redirect target.
            headers = final_headers;
            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                if let Some(ct) = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_ascii_lowercase())
                    && let Some(kind) = classify_content_type(&ct)
                {
                    return kind;
                }
            } else if matches!(status, 405 | 501 | 403) {
                // Fall back to bounded GET when server rejects HEAD.
            } else {
                return ProbeOutcome::ProbeFailed(format!("probe_http_{status}"));
            }
        }
        Err(ProbeOutcome::SsrfBlocked(r)) => return ProbeOutcome::SsrfBlocked(r),
        Err(ProbeOutcome::ProbeFailed(r)) if r == "probe_timeout" || r == "probe_dns_failed" => {
            return ProbeOutcome::ProbeFailed(r);
        }
        Err(_) => {
            // Network/method failure on HEAD -> try bounded GET.
        }
    }

    // 2. Bounded GET first 2 KiB via Range (prefix-capped even if server ignores Range and returns 200).
    let mut range_headers = headers;
    range_headers.insert(RANGE, HeaderValue::from_static("bytes=0-2047"));
    let (resp, _, _) = match send_probe_following_redirects(
        client,
        reqwest::Method::GET,
        &target_url,
        range_headers,
        allow_loopback,
        deadline,
    )
    .await
    {
        Ok(triple) => triple,
        Err(outcome) => return outcome,
    };

    let get_status = resp.status().as_u16();
    if !(200..300).contains(&get_status) {
        return ProbeOutcome::ProbeFailed(format!("probe_http_{get_status}"));
    }

    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase());
    if let Some(ref ct_str) = ct
        && let Some(kind) = classify_content_type(ct_str)
    {
        return kind;
    }

    let mut prefix = Vec::with_capacity(PROBE_PREFIX_BYTES);
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!(error = %err.without_url(), "detect probe body read failed");
                return ProbeOutcome::ProbeFailed("probe_body_read_failed".to_string());
            }
        };
        let remaining = PROBE_PREFIX_BYTES.saturating_sub(prefix.len());
        let take = remaining.min(chunk.len());
        prefix.extend_from_slice(&chunk[..take]);
        if prefix.len() >= PROBE_PREFIX_BYTES {
            break;
        }
    }

    let text = String::from_utf8_lossy(&prefix);
    let trimmed = text.trim_start();
    if trimmed.starts_with("#EXTM3U") {
        return ProbeOutcome::Hls("probe_extm3u".to_string());
    }
    if trimmed.starts_with("<MPD") || (trimmed.starts_with("<?xml") && trimmed.contains("<MPD")) {
        return ProbeOutcome::Dash("probe_mpd_xml".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return ProbeOutcome::UnsupportedHtml;
    }
    ProbeOutcome::Http
}

fn classify_content_type(ct: &str) -> Option<ProbeOutcome> {
    if ct.contains("application/vnd.apple.mpegurl")
        || ct.contains("application/x-mpegurl")
        || ct.contains("audio/mpegurl")
    {
        Some(ProbeOutcome::Hls("probe_content_type_hls".to_string()))
    } else if ct.contains("application/dash+xml") {
        Some(ProbeOutcome::Dash("probe_content_type_dash".to_string()))
    } else if ct.contains("text/html") || ct.contains("application/xhtml+xml") {
        Some(ProbeOutcome::UnsupportedHtml)
    } else {
        None
    }
}

fn build_probe_client(proxy: &ProxyConfig) -> LoomiResult<reqwest::Client> {
    crate::init_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PROBE_TIMEOUT)
        .timeout(PROBE_TIMEOUT);
    match proxy.mode {
        ProxyMode::System => {}
        ProxyMode::Direct => builder = builder.no_proxy(),
        ProxyMode::Custom => {
            if let Some(ref url) = proxy.url {
                let p = reqwest::Proxy::all(url).map_err(|err| {
                    LoomiError::new(ErrorCode::InvalidConfig, format!("invalid proxy: {err}"))
                })?;
                builder = builder.proxy(p);
            }
        }
    }
    builder.build().map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot build probe client: {err}"),
        )
    })
}

fn build_extra_headers(headers: &BTreeMap<String, String>, cookies: Option<&str>) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            map.insert(name, val);
        }
    }
    if let Some(c) = cookies
        && !c.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(c)
    {
        map.insert(reqwest::header::COOKIE, val);
    }
    map
}

struct TextUrlCandidate {
    start: usize,
    end: usize,
    normalized_url: String,
    is_known_share_host: bool,
}

fn extract_candidates_from_text(text: &str) -> Vec<(String, Option<String>)> {
    let mut candidates: Vec<TextUrlCandidate> = Vec::new();
    for m in URL_EXTRACT_RE.find_iter(text) {
        let raw = m.as_str();
        let has_scheme = raw.to_ascii_lowercase().starts_with("magnet:") || raw.contains("://");
        if !has_scheme {
            // Reject substrings embedded inside another host, path, email, or schemed URL.
            if let Some(prev) = text[..m.start()].chars().next_back()
                && (prev.is_ascii_alphanumeric() || matches!(prev, '.' | '_' | '-' | '/' | '@'))
            {
                continue;
            }
            if text[..m.start()].ends_with("://") {
                continue;
            }
        }
        let trimmed = trim_trailing_punctuation(raw);
        if trimmed.is_empty() {
            continue;
        }
        let end = m.start() + trimmed.len();
        let normalized_url = if has_scheme {
            trimmed
        } else {
            format!("https://{trimmed}")
        };
        let is_known_share_host = is_known_share_url(&normalized_url);
        candidates.push(TextUrlCandidate {
            start: m.start(),
            end,
            normalized_url,
            is_known_share_host,
        });
    }

    let mut used_code_spans: Vec<(usize, usize)> = Vec::new();
    let mut out = Vec::with_capacity(candidates.len());
    for (i, cand) in candidates.iter().enumerate() {
        // Priority 1: URL query `?pwd=` / `&pwd=` always wins over surrounding body text.
        if let Some(query_code) = extract_pwd_from_query(&cand.normalized_url) {
            out.push((cand.normalized_url.clone(), Some(query_code)));
            continue;
        }
        let hard_end = candidates.get(i + 1).map(|n| n.start).unwrap_or(text.len());
        let win_end = compute_trailing_window_end(text, cand.end, hard_end);
        let code = if win_end > cand.end {
            extract_code_from_window(
                &text[cand.end..win_end],
                cand.end,
                cand.is_known_share_host,
                &mut used_code_spans,
            )
        } else {
            None
        };
        out.push((cand.normalized_url.clone(), code));
    }
    out
}

fn compute_trailing_window_end(text: &str, start: usize, hard_end: usize) -> usize {
    let slice = &text[start..hard_end];
    let mut newlines = 0usize;
    let mut end_rel = slice.len();
    for (idx, ch) in slice.char_indices() {
        if idx >= MAX_TRAILING_WINDOW_BYTES {
            end_rel = idx;
            break;
        }
        if ch == '\n' {
            newlines += 1;
            if newlines > MAX_TRAILING_NEWLINES {
                end_rel = idx;
                break;
            }
        }
    }
    start + end_rel
}

fn extract_code_from_window(
    snippet: &str,
    abs_offset: usize,
    is_known_share_host: bool,
    used_code_spans: &mut Vec<(usize, usize)>,
) -> Option<String> {
    // Mask archive password phrases and previously consumed code spans in-place with ASCII spaces
    // so byte indices stay aligned and trailing share codes are never truncated.
    let mut masked = snippet.to_string().into_bytes();
    for m in ARCHIVE_PWD_PHRASE_RE.find_iter(snippet) {
        masked[m.start()..m.end()].fill(b' ');
    }
    for &(used_start, used_end) in used_code_spans.iter() {
        let rel_start = used_start.saturating_sub(abs_offset);
        let rel_end = used_end.saturating_sub(abs_offset).min(masked.len());
        if used_end > abs_offset && rel_start < rel_end {
            masked[rel_start..rel_end].fill(b' ');
        }
    }
    let masked_str = String::from_utf8(masked).unwrap_or_default();

    for caps in EXPLICIT_ACCESS_CODE_RE.captures_iter(&masked_str) {
        let (Some(full), Some(val)) = (caps.get(0), caps.get(1)) else {
            continue;
        };
        if !is_valid_code_boundary(&masked_str, val.end()) {
            continue;
        }
        used_code_spans.push((abs_offset + full.start(), abs_offset + full.end()));
        return Some(val.as_str().to_string());
    }

    if is_known_share_host {
        for caps in GENERIC_ACCESS_CODE_RE.captures_iter(&masked_str) {
            let (Some(full), Some(val)) = (caps.get(0), caps.get(1)) else {
                continue;
            };
            if !is_valid_code_boundary(&masked_str, val.end()) {
                continue;
            }
            let lower = val.as_str().to_ascii_lowercase();
            if GENERIC_CODE_STOPWORDS.contains(&lower.as_str()) {
                continue;
            }
            used_code_spans.push((abs_offset + full.start(), abs_offset + full.end()));
            return Some(val.as_str().to_string());
        }
    }

    None
}

fn is_valid_code_boundary(text: &str, end: usize) -> bool {
    let tail = &text[end..];
    // Reject scheme prefixes and truncated prefixes of longer alphanumeric tokens.
    !tail.starts_with("://")
        && !tail
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
}

/// Match the concrete HTTP download routes emitted by the built-in plugins.
/// Disabled providers are still rejected before falling back to raw HTTP.
pub(crate) fn is_download_url(url: &url::Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    let path = url.path();
    match host.strip_prefix("www.").unwrap_or(host) {
        "pixeldrain.com" | "pixeldrain.net" | "pixeldrain.dev" | "pixeldra.in" => {
            path.strip_prefix("/api/file/")
                .is_some_and(|id| !id.is_empty() && !id.contains('/'))
                || path.starts_with("/api/filesystem/")
                    && url.query_pairs().any(|(key, _)| key == "attach")
        }
        h if h.ends_with(".mediafire.com") => {
            h.strip_suffix(".mediafire.com")
                .and_then(|s| s.strip_prefix("download"))
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
                && path.len() > 1
        }
        h if h == "gofile.io" || h.ends_with(".gofile.io") => path.starts_with("/download/"),
        "buzzheavier.com" | "bzzhr.co" | "bzzhr.to" | "fuckingfast.net" => path
            .strip_suffix("/download")
            .is_some_and(|prefix| prefix.len() > 1 && !prefix[1..].contains('/')),
        _ => false,
    }
}

fn is_known_share_url(url_str: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url_str) else {
        return false;
    };
    let Some(host) = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    else {
        return false;
    };
    !is_download_url(&parsed)
        && KNOWN_SHARE_HOST_PATTERNS
            .iter()
            .any(|pat| host == *pat || host.ends_with(&format!(".{pat}")))
}

fn extract_pwd_from_query(raw_url: &str) -> Option<String> {
    let parsed = url::Url::parse(raw_url).ok()?;
    if let Some(pwd) = find_pwd_param(parsed.query_pairs()) {
        return Some(pwd);
    }
    if let Some((_, frag_query)) = parsed.fragment().and_then(|frag| frag.split_once('?')) {
        return find_pwd_param(url::form_urlencoded::parse(frag_query.as_bytes()));
    }
    None
}

fn find_pwd_param<'a>(
    pairs: impl IntoIterator<Item = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)>,
) -> Option<String> {
    for (k, v) in pairs {
        if k.eq_ignore_ascii_case("pwd") && !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn trim_trailing_punctuation(raw: &str) -> String {
    let mut s = raw;
    loop {
        let before = s;
        s = s.trim_end_matches([
            ',', ';', '.', '?', '!', '。', '，', '；', '！', '？', '、', '”', '’', '"', '\'', '>',
            '》', '】', '」', '』', '：', ':', '`', '*',
        ]);
        if let Some(last) = s.chars().next_back() {
            let unmatched = match last {
                ')' => s.matches(')').count() > s.matches('(').count(),
                ']' => s.matches(']').count() > s.matches('[').count(),
                '}' => s.matches('}').count() > s.matches('{').count(),
                _ => false,
            };
            if unmatched {
                s = &s[..s.len() - last.len_utf8()];
            }
        }
        if s.len() == before.len() {
            break;
        }
    }
    s.to_string()
}

fn match_disabled_plugin_host(parsed: &url::Url, plugins: &[PluginView]) -> Option<String> {
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    for plugin in plugins {
        if plugin.enabled {
            continue;
        }
        for domain in &plugin.allowed_domains {
            let d = domain.to_ascii_lowercase();
            if host == d || host.ends_with(&format!(".{d}")) {
                return Some(plugin.id.clone());
            }
        }
    }
    None
}

fn match_unsupported_host(parsed: &url::Url) -> Option<&'static str> {
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    for (pattern, reason) in UNSUPPORTED_HOST_SUFFIXES {
        if host == *pattern || host.ends_with(&format!(".{pattern}")) {
            return Some(reason);
        }
    }
    is_known_share_url(parsed.as_str()).then_some("builtin_provider_pattern")
}
