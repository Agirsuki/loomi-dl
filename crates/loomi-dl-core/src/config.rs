use std::env;
use std::path::{Path, PathBuf};

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::models::{
    DEFAULT_CONNECTIONS, DEFAULT_MAX_CONCURRENT, MAX_CONCURRENT_LIMIT, MAX_CONNECTIONS_LIMIT,
    ProxyConfig, SettingsView,
};

pub const DEFAULT_PLUGIN_REGISTRY_URLS: &[&str] = &[
    "https://updates.loomistudio.dev/loomi-dl/plugins/registry.json",
    "https://agirsuki.github.io/loomi-dl/loomi-dl/plugins/registry.json",
];
pub const MAX_PLUGIN_REGISTRY_URLS: usize = 8;
pub const MAX_REGISTRY_URL_BYTES: usize = 2048;

/// Validates plugin registry mirror URLs, allowing `http://127.0.0.1` / `http://[::1]` only when
/// `allow_loopback` is explicitly enabled. Strips `#fragment` from returned normalized URLs.
pub fn validate_registry_urls(urls: &[String], allow_loopback: bool) -> LoomiResult<Vec<String>> {
    if urls.is_empty() || urls.len() > MAX_PLUGIN_REGISTRY_URLS {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("pluginRegistryUrls count must be 1..={MAX_PLUGIN_REGISTRY_URLS}"),
        ));
    }
    let mut normalized = Vec::with_capacity(urls.len());
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidUrl,
                "plugin registry URL must not be empty",
            ));
        }
        if trimmed.len() > MAX_REGISTRY_URL_BYTES {
            return Err(LoomiError::new(
                ErrorCode::InvalidUrl,
                format!("plugin registry URL exceeds {MAX_REGISTRY_URL_BYTES} bytes"),
            ));
        }
        let mut parsed = url::Url::parse(trimmed)
            .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "malformed plugin registry URL"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(LoomiError::new(
                ErrorCode::InvalidUrl,
                "plugin registry URL must not contain userinfo credentials",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(LoomiError::new(
                ErrorCode::InvalidUrl,
                "plugin registry URL missing host",
            ));
        }
        let is_allowed_scheme = match parsed.scheme() {
            "https" => true,
            "http" if allow_loopback => {
                matches!(
                    parsed.host(),
                    Some(url::Host::Ipv4(ip)) if ip == std::net::Ipv4Addr::LOCALHOST
                ) || matches!(
                    parsed.host(),
                    Some(url::Host::Ipv6(ip)) if ip == std::net::Ipv6Addr::LOCALHOST
                )
            }
            _ => false,
        };
        if !is_allowed_scheme {
            return Err(LoomiError::new(
                ErrorCode::InvalidUrl,
                "plugin registry URL must use https:// (or loopback http:// when explicitly enabled)",
            ));
        }
        parsed.set_fragment(None);
        normalized.push(parsed.to_string());
    }
    Ok(normalized)
}

/// Resolves plugin registry URLs in priority order:
/// `CLI/request > LOOMI_DL_PLUGIN_REGISTRY_URLS > SQLite settings > DEFAULT_PLUGIN_REGISTRY_URLS`.
pub fn resolve_plugin_registry_urls(
    cli_or_req: Option<&[String]>,
    stored: Option<&[String]>,
    allow_loopback: bool,
) -> LoomiResult<Vec<String>> {
    if let Some(urls) = cli_or_req
        && !urls.is_empty()
    {
        return validate_registry_urls(urls, allow_loopback);
    }
    if let Ok(env_urls) = env::var("LOOMI_DL_PLUGIN_REGISTRY_URLS") {
        let segments: Vec<String> = env_urls
            .split(',')
            .map(|seg| seg.trim().to_string())
            .collect();
        if segments.iter().any(|seg| !seg.is_empty()) {
            return validate_registry_urls(&segments, allow_loopback);
        }
    }
    if let Some(urls) = stored
        && !urls.is_empty()
    {
        return validate_registry_urls(urls, allow_loopback);
    }
    Ok(DEFAULT_PLUGIN_REGISTRY_URLS
        .iter()
        .map(|s| (*s).to_string())
        .collect())
}

/// Persisted subset of settings stored in SQLite `settings` table.
#[derive(Debug, Clone, Default)]
pub struct StoredSettings {
    pub download_dir: Option<String>,
    pub max_concurrent: Option<u32>,
    pub default_connections: Option<u32>,
    pub speed_limit_bps: Option<u64>,
    pub proxy: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub plugin_registry_urls: Option<Vec<String>>,
}

/// Explicit CLI-level overrides (highest priority in `CLI > Env > SQLite > OS default`).
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    pub data_dir: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    /// Single-invocation override for `fetch --save-dir`, takes precedence over `--download-dir`.
    pub save_dir: Option<PathBuf>,
    pub ffmpeg_path: Option<PathBuf>,
    pub proxy: Option<String>,
    pub plugin_registry_urls: Option<Vec<String>>,
    pub allow_loopback_downloads: bool,
}

/// Fully resolved engine configuration produced from the 4-tier priority chain.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub data_dir: PathBuf,
    pub download_dir: PathBuf,
    pub ffmpeg_path: Option<PathBuf>,
    pub proxy: ProxyConfig,
    pub max_concurrent: u32,
    pub default_connections: u32,
    pub speed_limit_bps: u64,
    pub plugin_registry_urls: Vec<String>,
    pub allow_loopback_downloads: bool,
}

impl ResolvedConfig {
    pub fn to_settings_view(&self) -> SettingsView {
        SettingsView {
            download_dir: self.download_dir.to_string_lossy().to_string(),
            max_concurrent: self.max_concurrent,
            default_connections: self.default_connections,
            speed_limit_bps: self.speed_limit_bps,
            proxy: self.proxy.to_wire_string(),
            ffmpeg_path: self
                .ffmpeg_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            plugin_registry_urls: self.plugin_registry_urls.clone(),
        }
    }
}

/// Resolves `--data-dir` following `CLI > LOOMI_DL_DATA_DIR > OS local data dir / loomi-dl`.
pub fn resolve_data_dir(cli_override: Option<&Path>) -> LoomiResult<PathBuf> {
    if let Some(p) = cli_override {
        return Ok(p.to_path_buf());
    }
    if let Ok(env_dir) = env::var("LOOMI_DL_DATA_DIR")
        && !env_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(env_dir.trim()));
    }
    dirs::data_local_dir()
        .map(|d| d.join("loomi-dl"))
        .ok_or_else(|| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                "cannot determine OS local data directory; pass --data-dir explicitly",
            )
        })
}

/// Resolves full config following `CLI > Env > SQLite settings > OS dynamic defaults`.
pub fn resolve_config(
    overrides: &ConfigOverrides,
    stored: &StoredSettings,
) -> LoomiResult<ResolvedConfig> {
    let data_dir = resolve_data_dir(overrides.data_dir.as_deref())?;

    let download_dir = if let Some(ref p) = overrides.save_dir {
        p.clone()
    } else if let Some(ref p) = overrides.download_dir {
        p.clone()
    } else if let Ok(env_dir) = env::var("LOOMI_DL_DOWNLOAD_DIR")
        && !env_dir.trim().is_empty()
    {
        PathBuf::from(env_dir.trim())
    } else if let Some(ref db_dir) = stored.download_dir
        && !db_dir.trim().is_empty()
    {
        PathBuf::from(db_dir.trim())
    } else {
        dirs::download_dir().unwrap_or_else(|| data_dir.join("downloads"))
    };

    let ffmpeg_path = resolve_ffmpeg_path(
        overrides.ffmpeg_path.as_deref(),
        stored.ffmpeg_path.as_deref(),
    );

    let proxy = if let Some(ref p) = overrides.proxy {
        ProxyConfig::parse(p)?
    } else if let Ok(env_proxy) = env::var("LOOMI_DL_PROXY")
        && !env_proxy.trim().is_empty()
    {
        ProxyConfig::parse(&env_proxy)?
    } else if let Some(ref db_proxy) = stored.proxy
        && !db_proxy.trim().is_empty()
    {
        ProxyConfig::parse(db_proxy)?
    } else {
        ProxyConfig::default()
    };

    let max_concurrent = stored
        .max_concurrent
        .unwrap_or(DEFAULT_MAX_CONCURRENT)
        .clamp(1, MAX_CONCURRENT_LIMIT);
    let default_connections = stored
        .default_connections
        .unwrap_or(DEFAULT_CONNECTIONS)
        .clamp(1, MAX_CONNECTIONS_LIMIT);
    let speed_limit_bps = stored.speed_limit_bps.unwrap_or(0);
    let plugin_registry_urls = resolve_plugin_registry_urls(
        overrides.plugin_registry_urls.as_deref(),
        stored.plugin_registry_urls.as_deref(),
        overrides.allow_loopback_downloads,
    )?;

    Ok(ResolvedConfig {
        data_dir,
        download_dir,
        ffmpeg_path,
        proxy,
        max_concurrent,
        default_connections,
        speed_limit_bps,
        plugin_registry_urls,
        allow_loopback_downloads: overrides.allow_loopback_downloads,
    })
}

/// Probes FFmpeg location: `CLI > LOOMI_DL_FFMPEG > SQLite > PATH > exe_dir/bin/ffmpeg`.
pub fn resolve_ffmpeg_path(
    cli_override: Option<&Path>,
    db_setting: Option<&str>,
) -> Option<PathBuf> {
    if let Some(p) = cli_override {
        return Some(p.to_path_buf());
    }
    if let Ok(env_path) = env::var("LOOMI_DL_FFMPEG")
        && !env_path.trim().is_empty()
    {
        return Some(PathBuf::from(env_path.trim()));
    }
    if let Some(db_path) = db_setting
        && !db_path.trim().is_empty()
    {
        return Some(PathBuf::from(db_path.trim()));
    }
    let exe_name = if cfg!(windows) {
        "ffmpeg.exe"
    } else {
        "ffmpeg"
    };
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(current_exe) = env::current_exe()
        && let Some(parent) = current_exe.parent()
    {
        let sibling = parent.join("bin").join(exe_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

/// Ensures `data_dir` exists and is writable by creating and removing a probe file.
pub fn ensure_writable_data_dir(dir: &Path) -> LoomiResult<()> {
    std::fs::create_dir_all(dir).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("data dir is not creatable or writable: {err}"),
        )
    })?;
    let probe = dir.join(format!(".loomi-write-probe-{}", uuid::Uuid::new_v4()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(err) => Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("data dir is not writable: {err}"),
        )),
    }
}
