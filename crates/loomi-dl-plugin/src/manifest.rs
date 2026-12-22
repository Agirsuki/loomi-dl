use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use loomi_dl_core::models::{API_VERSION, AuthMethod, CredentialBinding, CredentialBindingMode};
use loomi_dl_core::{ErrorCode, LoomiError, LoomiResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_PLUGIN_ZIP_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_PLUGIN_UNPACKED_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_PLUGIN_ZIP_ENTRIES: usize = 64;

static PLUGIN_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{1,31}$").unwrap());
use loomi_dl_core::ssrf::validate_domain_entry;
/// Validated `manifest.json` for a hot-updatable JS netdisk plugin (`apiVersion: 1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowed_auth_domains: Vec<String>,
    pub auth_methods: Vec<AuthMethod>,
    #[serde(default)]
    pub credential_binding: CredentialBinding,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub sha256: String,
}

impl PluginManifest {
    /// Parses and validates `manifest.json` bytes plus the exact SHA-256 of `plugin.js`.
    /// Rejects all private, reserved, and loopback IP literals in domain allowlists.
    pub fn parse_and_validate(manifest_json: &str, plugin_js: &[u8]) -> LoomiResult<Self> {
        Self::parse_and_validate_with_loopback(manifest_json, plugin_js, false)
    }

    /// Parses and validates `manifest.json`, optionally allowing literal loopback IPs when
    /// the host explicitly runs with `--allow-loopback-downloads` (local contract testing).
    pub fn parse_and_validate_with_loopback(
        manifest_json: &str,
        plugin_js: &[u8],
        allow_loopback: bool,
    ) -> LoomiResult<Self> {
        let manifest: Self = serde_json::from_str(manifest_json).map_err(|err| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("invalid manifest.json: {err}"),
            )
        })?;
        manifest.validate_fields_with_loopback(allow_loopback)?;
        manifest.verify_script_sha256(plugin_js)?;
        Ok(manifest)
    }

    pub fn validate_fields(&self) -> LoomiResult<()> {
        self.validate_fields_with_loopback(false)
    }

    pub fn validate_fields_with_loopback(&self, allow_loopback: bool) -> LoomiResult<()> {
        if !PLUGIN_ID_RE.is_match(&self.id) {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("invalid plugin id '{}'", self.id),
            ));
        }
        if self.name.trim().is_empty() {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin name must not be empty",
            ));
        }
        if self.version.contains('/')
            || self.version.contains('\\')
            || self.version.contains("..")
            || semver::Version::parse(&self.version).is_err()
        {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("invalid plugin SemVer '{}'", self.version),
            ));
        }
        if self.api_version != API_VERSION {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!(
                    "unsupported apiVersion {}; expected {API_VERSION}",
                    self.api_version
                ),
            ));
        }
        if self.auth_methods.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "authMethods must not be empty",
            ));
        }

        let mut allowed_set = BTreeSet::new();
        for d in &self.allowed_domains {
            let norm = validate_domain_entry(d, allow_loopback)?;
            allowed_set.insert(norm);
        }
        for d in &self.allowed_auth_domains {
            let norm = validate_domain_entry(d, allow_loopback)?;
            if !allowed_set.contains(&norm) {
                return Err(LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("allowedAuthDomains entry '{d}' is not declared in allowedDomains"),
                ));
            }
        }

        match self.credential_binding.mode {
            CredentialBindingMode::CustomHeader => {
                if self
                    .credential_binding
                    .header_name
                    .as_deref()
                    .is_none_or(|h| h.trim().is_empty())
                {
                    return Err(LoomiError::new(
                        ErrorCode::PluginManifestInvalid,
                        "custom_header credentialBinding requires headerName",
                    ));
                }
            }
            CredentialBindingMode::QueryToken => {
                if self
                    .credential_binding
                    .query_param
                    .as_deref()
                    .is_none_or(|q| q.trim().is_empty())
                {
                    return Err(LoomiError::new(
                        ErrorCode::PluginManifestInvalid,
                        "query_token credentialBinding requires queryParam",
                    ));
                }
            }
            _ => {}
        }

        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "manifest sha256 must be 64 lowercase hex characters",
            ));
        }

        Ok(())
    }

    pub fn verify_script_sha256(&self, plugin_js: &[u8]) -> LoomiResult<()> {
        let actual = hex::encode(Sha256::digest(plugin_js));
        if actual != self.sha256 {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!(
                    "plugin.js sha256 mismatch: expected {}, got {actual}",
                    self.sha256
                ),
            ));
        }
        Ok(())
    }

    /// Returns whether `host` is explicitly listed (or a subdomain of an entry) in `allowed_domains`.
    pub fn is_domain_allowed(&self, host: &str) -> bool {
        match_domain_list(host, &self.allowed_domains)
    }

    /// Returns whether `host` is eligible for managed credential injection.
    pub fn is_auth_domain_allowed(&self, host: &str) -> bool {
        match_domain_list(host, &self.allowed_auth_domains)
    }
}

fn match_domain_list(host: &str, domains: &[String]) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    domains.iter().any(|entry| {
        let e = entry.trim().to_ascii_lowercase();
        if e.is_empty() {
            return false;
        }
        if e.parse::<std::net::IpAddr>().is_ok() {
            return h == e;
        }
        h == e || h.ends_with(&format!(".{e}"))
    })
}

/// Extracts a plugin `.zip` archive safely into `dest_dir`, rejecting archives over `5 MiB`,
/// unpacked totals over `10 MiB`, more than `64` entries, Zip Slip paths, and symlinks.
pub fn extract_plugin_zip_safe(zip_path: &Path, dest_dir: &Path) -> LoomiResult<()> {
    let meta = std::fs::symlink_metadata(zip_path).map_err(|err| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("cannot stat plugin zip: {err}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin source path must be a regular non-symlink file",
        ));
    }
    if meta.len() > MAX_PLUGIN_ZIP_BYTES {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("plugin zip exceeds {MAX_PLUGIN_ZIP_BYTES} byte limit"),
        ));
    }
    let file = std::fs::File::open(zip_path).map_err(|err| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("cannot open plugin zip: {err}"),
        )
    })?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("corrupted plugin zip archive: {err}"),
        )
    })?;
    if archive.len() > MAX_PLUGIN_ZIP_ENTRIES {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("plugin zip exceeds {MAX_PLUGIN_ZIP_ENTRIES} entries limit"),
        ));
    }
    std::fs::create_dir_all(dest_dir)?;

    let mut total_unpacked: u64 = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|err| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("failed reading zip entry {i}: {err}"),
            )
        })?;
        // Reject POSIX symlinks stored in unix_mode bits (0o120000).
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "symlink entries are forbidden in plugin zip",
            ));
        }
        let raw_name = entry
            .name()
            .map_err(|err| {
                LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("invalid zip entry name encoding: {err}"),
                )
            })?
            .to_string();
        if raw_name.contains("..")
            || raw_name.starts_with('/')
            || raw_name.starts_with('\\')
            || raw_name.contains('\\')
            || raw_name.contains(':')
        {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("Zip Slip path rejected: {raw_name}"),
            ));
        }
        if entry.size() > MAX_PLUGIN_UNPACKED_BYTES {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("plugin zip entry exceeds {MAX_PLUGIN_UNPACKED_BYTES} byte limit"),
            ));
        }
        let Some(rel) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("unsafe zip entry rejected: {raw_name}"),
            ));
        };

        let out_path = dest_dir.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out_path)?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut buf = Vec::new();
        let mut limited = (&mut entry).take(MAX_PLUGIN_UNPACKED_BYTES - total_unpacked + 1);
        limited.read_to_end(&mut buf).map_err(|err| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("failed extracting zip entry {raw_name}: {err}"),
            )
        })?;
        total_unpacked = total_unpacked.saturating_add(buf.len() as u64);
        if total_unpacked > MAX_PLUGIN_UNPACKED_BYTES {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("unpacked plugin exceeds {MAX_PLUGIN_UNPACKED_BYTES} byte limit"),
            ));
        }
        std::fs::write(&out_path, &buf)?;
    }

    Ok(())
}

/// Copies a local plugin directory safely into `dest_dir`, rejecting symlinks and enforcing size bounds before reading.
pub fn copy_plugin_dir_safe(src_dir: &Path, dest_dir: &Path) -> LoomiResult<()> {
    let dir_meta = std::fs::symlink_metadata(src_dir).map_err(|err| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("cannot stat plugin directory: {err}"),
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin source directory must be a real non-symlink directory",
        ));
    }
    let mut stack = vec![src_dir.to_path_buf()];
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    while let Some(cur) = stack.pop() {
        let entries = std::fs::read_dir(&cur).map_err(|err| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("cannot scan plugin directory: {err}"),
            )
        })?;
        for ent in entries {
            let ent = ent.map_err(|err| {
                LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("cannot read plugin directory entry: {err}"),
                )
            })?;
            entry_count += 1;
            if entry_count > MAX_PLUGIN_ZIP_ENTRIES {
                return Err(LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("plugin directory exceeds {MAX_PLUGIN_ZIP_ENTRIES} entries limit"),
                ));
            }
            let p = ent.path();
            let meta = std::fs::symlink_metadata(&p).map_err(|err| {
                LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("cannot stat plugin entry: {err}"),
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    "symlinks are forbidden inside plugin directory",
                ));
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                if total_bytes > MAX_PLUGIN_UNPACKED_BYTES {
                    return Err(LoomiError::new(
                        ErrorCode::PluginManifestInvalid,
                        "plugin directory exceeds unpacked size limit",
                    ));
                }
            }
        }
    }
    let manifest = src_dir.join("manifest.json");
    let script = src_dir.join("plugin.js");
    let m_meta = std::fs::symlink_metadata(&manifest).map_err(|_| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin directory missing manifest.json",
        )
    })?;
    let s_meta = std::fs::symlink_metadata(&script).map_err(|_| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin directory missing plugin.js",
        )
    })?;
    if m_meta.file_type().is_symlink()
        || s_meta.file_type().is_symlink()
        || !m_meta.is_file()
        || !s_meta.is_file()
    {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin manifest.json and plugin.js must be regular non-symlink files",
        ));
    }
    if m_meta.len().saturating_add(s_meta.len()) > MAX_PLUGIN_UNPACKED_BYTES {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin files exceed unpacked size limit",
        ));
    }
    std::fs::create_dir_all(dest_dir)?;
    let manifest_bytes = std::fs::read(&manifest)?;
    let script_bytes = std::fs::read(&script)?;
    if (manifest_bytes.len() as u64).saturating_add(script_bytes.len() as u64)
        > MAX_PLUGIN_UNPACKED_BYTES
    {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "plugin files exceed unpacked size limit",
        ));
    }
    std::fs::write(dest_dir.join("manifest.json"), manifest_bytes)?;
    std::fs::write(dest_dir.join("plugin.js"), script_bytes)?;
    Ok(())
}
