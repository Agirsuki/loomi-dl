use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{Duration, SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand};
use loomi_dl_core::config::validate_registry_urls;
use loomi_dl_core::{ErrorCode, LoomiError, LoomiResult, atomic_write_file};
use loomi_dl_plugin::manifest::{MAX_PLUGIN_UNPACKED_BYTES, MAX_PLUGIN_ZIP_BYTES};
use loomi_dl_plugin::{
    MAX_REGISTRY_JSON_BYTES, MAX_REGISTRY_SIG_BYTES, PluginManifest, RegistryPluginEntry,
    SignedRegistry, compute_key_id, extract_plugin_zip_safe, format_detached_sig,
    parse_pubkey_entries, resolve_trusted_public_keys, validate_path_prefix, verify_registry_bytes,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;

const DEFAULT_PLUGINS_DIR: &str = "plugins";
const DEFAULT_PATH_PREFIX: &str = "loomi-dl/plugins";
const DEFAULT_TTL_DAYS: u32 = 180;
const MIN_TTL_DAYS: u32 = 1;
const MAX_TTL_DAYS: u32 = 3650;
const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 16 * 1024;
const REGISTRY_SCHEMA_VERSION: u32 = 1;
const ZIP_UNIX_MODE_FILE: u32 = 0o644;

#[derive(Debug, Parser)]
#[command(
    name = "loomi-dl-pack",
    version,
    about = "Offline maintainer tool for generating Ed25519 keys, packing official plugins, and verifying signed bundles"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate an offline Ed25519 signing keypair outside any Cargo repository tree.
    Keygen(KeygenArgs),
    /// Deterministically package official plugins, sign registry.json, and emit a static site bundle.
    Build(BuildArgs),
    /// Verify a signed plugin bundle or static site root (read-only against the target directory).
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Destination path for the Base64-encoded PKCS#8 private key (must be outside repo).
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// Allow overwriting an existing private key file atomically.
    #[arg(long, default_value_t = false)]
    force: bool,
}

#[derive(Debug, Args)]
struct BuildArgs {
    /// Directory containing official plugin subdirectories.
    #[arg(long, default_value = DEFAULT_PLUGINS_DIR, value_name = "DIR")]
    plugins_dir: PathBuf,
    /// Static site output root directory (receives `_headers` and `<path-prefix>/*`).
    #[arg(long, value_name = "OUT")]
    out_dir: PathBuf,
    /// Path to the offline Base64-encoded PKCS#8 Ed25519 private key.
    #[arg(long, value_name = "KEY_PATH")]
    private_key: PathBuf,
    /// Monotonically increasing registry revision number (`>= 1`).
    #[arg(long, value_name = "N")]
    revision: u64,
    /// Repeatable primary/fallback base URLs for flat `<id>-<version>.zip` downloads.
    #[arg(long = "base-url", value_name = "URL")]
    base_urls: Vec<String>,
    /// Minimum compatible `loomi-dl` core SemVer (defaults to workspace package version).
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"), value_name = "VER")]
    min_core_version: String,
    /// Signature expiry window in days (`1..=3650`).
    #[arg(long, default_value_t = DEFAULT_TTL_DAYS, value_name = "DAYS")]
    ttl_days: u32,
    /// Relative site path prefix under `--out-dir`.
    #[arg(long, default_value = DEFAULT_PATH_PREFIX, value_name = "PREFIX")]
    path_prefix: String,
    /// Allow `http://127.0.0.1` / `http://[::1]` base URLs for local isolated tests only.
    #[arg(long, default_value_t = false)]
    allow_loopback: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Bundle directory (containing `registry.json`) or static site root directory.
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    /// Relative site path prefix used when `--dir` is a static site root.
    #[arg(long, default_value = DEFAULT_PATH_PREFIX, value_name = "PREFIX")]
    path_prefix: String,
    /// Optional trusted public keys (`<keyId>:<base64>`), repeatable.
    #[arg(long = "pubkey", value_name = "KEY_ID:BASE64")]
    pubkeys: Vec<String>,
    /// Allow `http://127.0.0.1` / `http://[::1]` plugin URLs when verifying local test bundles.
    #[arg(long, default_value_t = false)]
    allow_loopback: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KeygenOutput {
    key_id: String,
    public_key_base64: String,
    private_key_path: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BuildOutput {
    revision: u64,
    key_id: String,
    plugin_count: usize,
    out_dir: String,
    bundle_dir: String,
    registry_path: String,
    registry_sha256: String,
    signature_path: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyOutput {
    ok: bool,
    revision: u64,
    key_id: String,
    verified_plugins: usize,
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take()
            && p.exists()
            && let Err(err) = std::fs::remove_dir_all(&p)
        {
            eprintln!(
                "warning: failed removing temporary directory {}: {err}",
                p.display()
            );
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            if err.use_stderr() {
                let loomi_err = LoomiError::new(
                    ErrorCode::InvalidArgument,
                    err.to_string().trim().to_string(),
                );
                emit_error(&loomi_err);
                return ExitCode::from(ErrorCode::InvalidArgument.exit_code());
            }
            let _ = err.print();
            return ExitCode::from(0);
        }
    };

    let res = match cli.command {
        Command::Keygen(args) => run_keygen(&args).and_then(print_json),
        Command::Build(args) => run_build(&args).and_then(print_json),
        Command::Verify(args) => run_verify(&args).and_then(print_json),
    };

    match res {
        Ok(()) => ExitCode::from(0),
        Err(err) => {
            emit_error(&err);
            ExitCode::from(err.code.exit_code())
        }
    }
}

fn print_json<T: Serialize>(value: T) -> LoomiResult<()> {
    let line = serde_json::to_string(&value)?;
    println!("{line}");
    Ok(())
}

fn emit_error(err: &LoomiError) {
    let detail = err.to_detail();
    eprintln!(
        "{}",
        serde_json::to_string(&detail).unwrap_or_else(|_| err.to_string())
    );
}

fn run_keygen(args: &KeygenArgs) -> LoomiResult<KeygenOutput> {
    if args.out.as_os_str().is_empty() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "--out must specify a private key path outside the repository",
        ));
    }

    let resolved_out = resolve_normalized_path(&args.out)?;
    let cwd = std::env::current_dir().map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("cannot determine current working directory: {err}"),
        )
    })?;
    let resolved_cwd = resolve_normalized_path(&cwd)?;
    if path_is_within(&resolved_out, &resolved_cwd) {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "refusing to write signing private key inside current working directory; choose a path outside the repository",
        ));
    }
    if has_cargo_toml_ancestor(&resolved_out) {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "refusing to write signing private key inside a directory tree containing Cargo.toml; choose a path outside the repository",
        ));
    }

    if let Ok(meta) = std::fs::symlink_metadata(&resolved_out) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "--out path must refer to a regular non-symlink file",
            ));
        }
        if !args.force {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "private key file already exists at {}; pass --force to overwrite",
                    resolved_out.display()
                ),
            ));
        }
    }

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "failed generating Ed25519 PKCS#8 signing keypair",
        )
    })?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "generated Ed25519 PKCS#8 keypair failed validation",
        )
    })?;
    let pub_bytes = kp.public_key().as_ref();
    let key_id = compute_key_id(pub_bytes);
    let pub_b64 = BASE64_STANDARD.encode(pub_bytes);

    let encoded_key = format!("{}\n", BASE64_STANDARD.encode(pkcs8.as_ref()));
    atomic_write_file(&resolved_out, encoded_key.as_bytes())?;

    // Read back the persisted key immediately to confirm round-trip integrity.
    let verified_kp = load_ed25519_keypair(&resolved_out)?;
    if compute_key_id(verified_kp.public_key().as_ref()) != key_id {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            "persisted signing private key failed round-trip verification",
        )
        .with_retryable(false));
    }

    Ok(KeygenOutput {
        key_id,
        public_key_base64: pub_b64,
        private_key_path: resolved_out.to_string_lossy().to_string(),
    })
}

fn run_build(args: &BuildArgs) -> LoomiResult<BuildOutput> {
    if args.revision < 1 {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "--revision must be >= 1",
        ));
    }
    if !(MIN_TTL_DAYS..=MAX_TTL_DAYS).contains(&args.ttl_days) {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("--ttl-days must be in {MIN_TTL_DAYS}..={MAX_TTL_DAYS}"),
        ));
    }
    let path_prefix = validate_path_prefix(&args.path_prefix)?;
    validate_semver_arg(&args.min_core_version, "--min-core-version")?;

    let normalized_base_urls = validate_registry_urls(&args.base_urls, args.allow_loopback)?;
    for base in &normalized_base_urls {
        let parsed = url::Url::parse(base)
            .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "malformed --base-url"))?;
        if parsed.query().is_some() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "--base-url must not include query parameters",
            ));
        }
    }

    let kp = load_ed25519_keypair(&args.private_key)?;
    let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "signing key did not produce a 32-byte Ed25519 public key",
        )
    })?;
    let key_id = compute_key_id(&pub_bytes);

    let plugins_dir_meta = std::fs::symlink_metadata(&args.plugins_dir).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "cannot access --plugins-dir {}: {err}",
                args.plugins_dir.display()
            ),
        )
    })?;
    if plugins_dir_meta.file_type().is_symlink() || !plugins_dir_meta.is_dir() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "--plugins-dir must be a real non-symlink directory",
        ));
    }

    let resolved_plugins_dir = resolve_normalized_path(&args.plugins_dir)?;
    let resolved_out_dir = resolve_normalized_path(&args.out_dir)?;
    if path_is_within(&resolved_out_dir, &resolved_plugins_dir) {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "--out-dir must not be inside --plugins-dir",
        ));
    }

    let plugin_dirs = list_plugin_subdirs(&resolved_plugins_dir)?;
    if plugin_dirs.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "no plugin subdirectories found in {}",
                resolved_plugins_dir.display()
            ),
        ));
    }

    let bundle_dir = resolved_out_dir.join(&path_prefix);
    if let Ok(meta) = std::fs::symlink_metadata(&bundle_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "bundle destination {} exists and is not a regular directory",
                bundle_dir.display()
            ),
        ));
    }
    let bundle_parent = bundle_dir.parent().ok_or_else(|| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "computed bundle directory has no parent",
        )
    })?;
    std::fs::create_dir_all(bundle_parent).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!(
                "cannot create output directory {}: {err}",
                bundle_parent.display()
            ),
        )
    })?;

    // Stage everything beside `bundle_dir` so final replacement is a same-directory rename.
    let staging_path = bundle_parent.join(format!(".pack-staging-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&staging_path).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!(
                "cannot create staging directory {}: {err}",
                staging_path.display()
            ),
        )
    })?;
    let mut staging_guard = TempDirGuard::new(staging_path);

    let mut entries = Vec::with_capacity(plugin_dirs.len());
    let mut seen_ids = BTreeSet::new();
    let mut checksum_lines = Vec::with_capacity(plugin_dirs.len() + 2);

    for (dir_name, dir_path) in plugin_dirs {
        let (manifest, manifest_bytes, js_bytes) =
            read_and_validate_plugin_dir(&dir_name, &dir_path)?;
        if !seen_ids.insert(manifest.id.clone()) {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("duplicate plugin id '{}'", manifest.id),
            )
            .with_retryable(false));
        }

        let zip_name = format!("{}-{}.zip", manifest.id, manifest.version);
        let zip_bytes = build_deterministic_plugin_zip(&manifest_bytes, &js_bytes)?;
        let zip_sha256 = sha256_hex(&zip_bytes);
        let zip_size_bytes = zip_bytes.len() as u64;
        write_and_sync_file(&staging_guard.path().join(&zip_name), &zip_bytes)?;

        let urls = normalized_base_urls
            .iter()
            .map(|base| format!("{}/{zip_name}", base.trim_end_matches('/')))
            .collect();

        eprintln!(
            "packed {} {} ({} bytes)",
            manifest.id, manifest.version, zip_size_bytes
        );

        checksum_lines.push(format!("{zip_sha256}  {zip_name}"));
        entries.push(RegistryPluginEntry {
            id: manifest.id,
            name: manifest.name,
            version: manifest.version,
            api_version: manifest.api_version,
            min_core_version: args.min_core_version.clone(),
            plugin_js_sha256: manifest.sha256,
            zip_sha256,
            zip_size_bytes,
            urls,
        });
    }

    entries.sort_by(|a, b| a.id.cmp(&b.id));

    let now = Utc::now();
    let generated_at = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let expires_at =
        (now + Duration::days(i64::from(args.ttl_days))).to_rfc3339_opts(SecondsFormat::Secs, true);

    let registry = SignedRegistry {
        schema_version: REGISTRY_SCHEMA_VERSION,
        revision: args.revision,
        generated_at,
        expires_at,
        key_id: key_id.clone(),
        plugins: entries,
    };

    let mut registry_json = serde_json::to_string_pretty(&registry)?;
    registry_json.push('\n');
    if registry_json.len() > MAX_REGISTRY_JSON_BYTES {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("generated registry.json exceeds {MAX_REGISTRY_JSON_BYTES} byte limit"),
        )
        .with_retryable(false));
    }

    let staging_registry_path = staging_guard.path().join("registry.json");
    write_and_sync_file(&staging_registry_path, registry_json.as_bytes())?;

    // Sign the exact bytes written to disk so wire verification never depends on JSON formatting.
    let persisted_registry_bytes = read_bounded_file(
        &staging_registry_path,
        MAX_REGISTRY_JSON_BYTES as u64,
        ErrorCode::IntegrityCheckFailed,
    )?;
    let registry_sha256 = sha256_hex(&persisted_registry_bytes);

    let sig = kp.sign(&persisted_registry_bytes);
    let sig_text = format_detached_sig(&key_id, sig.as_ref());
    if sig_text.len() > MAX_REGISTRY_SIG_BYTES {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("generated registry.json.sig exceeds {MAX_REGISTRY_SIG_BYTES} byte limit"),
        )
        .with_retryable(false));
    }
    let sig_sha256 = sha256_hex(sig_text.as_bytes());
    let staging_sig_path = staging_guard.path().join("registry.json.sig");
    write_and_sync_file(&staging_sig_path, sig_text.as_bytes())?;

    let mut all_sums = Vec::with_capacity(checksum_lines.len() + 2);
    all_sums.push(format!("{registry_sha256}  registry.json"));
    all_sums.push(format!("{sig_sha256}  registry.json.sig"));
    all_sums.extend(checksum_lines);
    let mut sums_text = all_sums.join("\n");
    sums_text.push('\n');
    write_and_sync_file(
        &staging_guard.path().join("SHA256SUMS.txt"),
        sums_text.as_bytes(),
    )?;

    // Self-verify the complete staged bundle before swapping it into place.
    let trusted = [(key_id.clone(), pub_bytes)];
    let verified = verify_bundle_dir(staging_guard.path(), &trusted, args.allow_loopback)?;

    swap_directory_atomic(staging_guard.path(), &bundle_dir)?;
    staging_guard.defuse();

    let headers_text = format!(
        "/{path_prefix}/registry.json\n  Cache-Control: public, max-age=60, must-revalidate\n\n\
         /{path_prefix}/registry.json.sig\n  Cache-Control: public, max-age=60, must-revalidate\n\n\
         /{path_prefix}/*.zip\n  Cache-Control: public, max-age=31536000, immutable\n"
    );
    atomic_write_file(&resolved_out_dir.join("_headers"), headers_text.as_bytes())?;

    let registry_path = bundle_dir.join("registry.json");
    let signature_path = bundle_dir.join("registry.json.sig");
    eprintln!(
        "built and verified revision {} ({} plugins) in {}",
        verified.revision,
        verified.verified_plugins,
        bundle_dir.display()
    );

    Ok(BuildOutput {
        revision: verified.revision,
        key_id,
        plugin_count: verified.verified_plugins,
        out_dir: resolved_out_dir.to_string_lossy().to_string(),
        bundle_dir: bundle_dir.to_string_lossy().to_string(),
        registry_path: registry_path.to_string_lossy().to_string(),
        registry_sha256,
        signature_path: signature_path.to_string_lossy().to_string(),
    })
}

fn run_verify(args: &VerifyArgs) -> LoomiResult<VerifyOutput> {
    let bundle_dir = if std::fs::symlink_metadata(args.dir.join("registry.json")).is_ok()
        || std::fs::symlink_metadata(args.dir.join("registry.json.sig")).is_ok()
    {
        args.dir.clone()
    } else {
        let prefix = validate_path_prefix(&args.path_prefix)?;
        args.dir.join(prefix)
    };

    let trusted_keys = if !args.pubkeys.is_empty() {
        let mut pairs = Vec::with_capacity(args.pubkeys.len());
        for raw in &args.pubkeys {
            let (id, b64) = raw.split_once(':').ok_or_else(|| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    "invalid --pubkey format; expected <keyId>:<base64>",
                )
            })?;
            pairs.push((id.trim(), b64.trim()));
        }
        parse_pubkey_entries(&pairs)?
    } else {
        resolve_trusted_public_keys()?
    };

    verify_bundle_dir(&bundle_dir, &trusted_keys, args.allow_loopback)
}

fn verify_bundle_dir(
    bundle_dir: &Path,
    trusted_keys: &[(String, [u8; 32])],
    allow_loopback: bool,
) -> LoomiResult<VerifyOutput> {
    let reg_path = bundle_dir.join("registry.json");
    let sig_path = bundle_dir.join("registry.json.sig");

    ensure_regular_bundle_file(&reg_path, "registry.json")?;
    ensure_regular_bundle_file(&sig_path, "registry.json.sig")?;

    let reg_bytes = read_bounded_file(
        &reg_path,
        MAX_REGISTRY_JSON_BYTES as u64,
        ErrorCode::IntegrityCheckFailed,
    )?;
    let sig_bytes = read_bounded_file(
        &sig_path,
        MAX_REGISTRY_SIG_BYTES as u64,
        ErrorCode::IntegrityCheckFailed,
    )?;
    let sig_text = std::str::from_utf8(&sig_bytes).map_err(|_| {
        LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            "registry.json.sig is not valid UTF-8",
        )
        .with_retryable(false)
    })?;

    let registry = verify_registry_bytes(
        &reg_bytes,
        sig_text,
        trusted_keys,
        Utc::now(),
        allow_loopback,
    )?;

    for entry in &registry.plugins {
        let zip_name = format!("{}-{}.zip", entry.id, entry.version);
        let zip_path = bundle_dir.join(&zip_name);
        let meta = std::fs::symlink_metadata(&zip_path).map_err(|err| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("missing or unreadable plugin archive '{zip_name}': {err}"),
            )
            .with_retryable(false)
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("plugin archive '{zip_name}' must be a regular non-symlink file"),
            )
            .with_retryable(false));
        }
        if meta.len() != entry.zip_size_bytes {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "plugin '{}' archive '{zip_name}' size mismatch: expected {}, got {}",
                    entry.id,
                    entry.zip_size_bytes,
                    meta.len()
                ),
            )
            .with_retryable(false));
        }
        let zip_bytes = read_bounded_file(
            &zip_path,
            MAX_PLUGIN_ZIP_BYTES,
            ErrorCode::IntegrityCheckFailed,
        )?;
        let actual_zip_sha = sha256_hex(&zip_bytes);
        if actual_zip_sha != entry.zip_sha256 {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "plugin '{}' archive '{zip_name}' sha256 mismatch: expected {}, got {actual_zip_sha}",
                    entry.id, entry.zip_sha256
                ),
            )
            .with_retryable(false));
        }

        // Extract into an isolated OS temp directory so `bundle_dir` stays strictly read-only.
        let extract_dir =
            std::env::temp_dir().join(format!("loomi-dl-pack-verify-{}", uuid::Uuid::new_v4()));
        let _extract_guard = TempDirGuard::new(extract_dir.clone());
        extract_plugin_zip_safe(&zip_path, &extract_dir)?;

        let (manifest, _, _) = read_and_validate_plugin_dir(&entry.id, &extract_dir)?;
        if manifest.version != entry.version {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "plugin '{}' version mismatch inside '{zip_name}': expected {}, got {}",
                    entry.id, entry.version, manifest.version
                ),
            )
            .with_retryable(false));
        }
        if manifest.api_version != entry.api_version {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "plugin '{}' apiVersion mismatch inside '{zip_name}': expected {}, got {}",
                    entry.id, entry.api_version, manifest.api_version
                ),
            )
            .with_retryable(false));
        }
        if manifest.sha256 != entry.plugin_js_sha256 {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "plugin '{}' plugin.js sha256 mismatch inside '{zip_name}': expected {}, got {}",
                    entry.id, entry.plugin_js_sha256, manifest.sha256
                ),
            )
            .with_retryable(false));
        }
    }

    Ok(VerifyOutput {
        ok: true,
        revision: registry.revision,
        key_id: registry.key_id,
        verified_plugins: registry.plugins.len(),
    })
}

fn ensure_regular_bundle_file(path: &Path, label: &str) -> LoomiResult<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!(
                    "missing required bundle file '{label}' at {}",
                    path.display()
                ),
            )
            .with_retryable(false)
        } else {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("cannot stat bundle file '{label}': {err}"),
            )
            .with_retryable(false)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("bundle file '{label}' must be a regular non-symlink file"),
        )
        .with_retryable(false));
    }
    Ok(())
}

fn load_ed25519_keypair(path: &Path) -> LoomiResult<Ed25519KeyPair> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "signing private key file not found or inaccessible: {}",
                path.display()
            ),
        )
        .with_retryable(false)
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            "signing private key path must be a regular non-symlink file",
        )
        .with_retryable(false));
    }
    let raw = read_bounded_file(path, MAX_PRIVATE_KEY_FILE_BYTES, ErrorCode::InvalidArgument)?;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "signing private key file must be valid UTF-8 base64 text",
        )
        .with_retryable(false)
    })?;
    let der = BASE64_STANDARD.decode(text.trim()).map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "signing private key file is not valid base64",
        )
        .with_retryable(false)
    })?;
    Ed25519KeyPair::from_pkcs8(&der).map_err(|_| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            "signing private key is not a valid Ed25519 PKCS#8 key",
        )
        .with_retryable(false)
    })
}

fn list_plugin_subdirs(plugins_dir: &Path) -> LoomiResult<Vec<(String, PathBuf)>> {
    let mut dirs = Vec::new();
    let entries = std::fs::read_dir(plugins_dir).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("cannot read --plugins-dir {}: {err}", plugins_dir.display()),
        )
    })?;
    for ent in entries {
        let ent = ent.map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("failed reading plugin directory entry: {err}"),
            )
        })?;
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = ent.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|err| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("cannot stat plugin entry '{name}': {err}"),
            )
            .with_retryable(false)
        })?;
        if meta.file_type().is_symlink() {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("symlink plugin directory '{name}' is forbidden"),
            )
            .with_retryable(false));
        }
        if meta.is_dir() {
            dirs.push((name, path));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(dirs)
}

fn read_and_validate_plugin_dir(
    expected_id: &str,
    dir: &Path,
) -> LoomiResult<(PluginManifest, Vec<u8>, Vec<u8>)> {
    let manifest_path = dir.join("manifest.json");
    let script_path = dir.join("plugin.js");
    for (label, p) in [
        ("manifest.json", &manifest_path),
        ("plugin.js", &script_path),
    ] {
        let meta = std::fs::symlink_metadata(p).map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("plugin '{expected_id}' missing required file '{label}'"),
            )
            .with_retryable(false)
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("plugin '{expected_id}' file '{label}' must be a regular non-symlink file"),
            )
            .with_retryable(false));
        }
    }
    let manifest_bytes = read_bounded_file(
        &manifest_path,
        MAX_PLUGIN_UNPACKED_BYTES,
        ErrorCode::PluginManifestInvalid,
    )?;
    let js_bytes = read_bounded_file(
        &script_path,
        MAX_PLUGIN_UNPACKED_BYTES,
        ErrorCode::PluginManifestInvalid,
    )?;
    if (manifest_bytes.len() as u64).saturating_add(js_bytes.len() as u64)
        > MAX_PLUGIN_UNPACKED_BYTES
    {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!(
                "plugin '{expected_id}' exceeds {MAX_PLUGIN_UNPACKED_BYTES} byte unpacked limit"
            ),
        )
        .with_retryable(false));
    }
    let manifest_str = std::str::from_utf8(&manifest_bytes).map_err(|_| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("plugin '{expected_id}' manifest.json must be valid UTF-8"),
        )
        .with_retryable(false)
    })?;
    let manifest = PluginManifest::parse_and_validate(manifest_str, &js_bytes)?;
    if manifest.id != expected_id {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!(
                "plugin directory '{expected_id}' does not match manifest id '{}'",
                manifest.id
            ),
        )
        .with_retryable(false));
    }
    Ok((manifest, manifest_bytes, js_bytes))
}

fn build_deterministic_plugin_zip(manifest_bytes: &[u8], js_bytes: &[u8]) -> LoomiResult<Vec<u8>> {
    let fixed_epoch = zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).map_err(|err| {
        LoomiError::new(
            ErrorCode::IntegrityCheckFailed,
            format!("failed initializing ZIP epoch timestamp: {err}"),
        )
        .with_retryable(false)
    })?;
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(fixed_epoch)
        .unix_permissions(ZIP_UNIX_MODE_FILE);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        writer.start_file("manifest.json", options).map_err(|err| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("failed starting manifest.json in plugin zip: {err}"),
            )
            .with_retryable(false)
        })?;
        writer.write_all(manifest_bytes).map_err(|err| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("failed writing manifest.json to plugin zip: {err}"),
            )
            .with_retryable(false)
        })?;
        writer.start_file("plugin.js", options).map_err(|err| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("failed starting plugin.js in plugin zip: {err}"),
            )
            .with_retryable(false)
        })?;
        writer.write_all(js_bytes).map_err(|err| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("failed writing plugin.js to plugin zip: {err}"),
            )
            .with_retryable(false)
        })?;
        writer.finish().map_err(|err| {
            LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!("failed finalizing plugin zip: {err}"),
            )
            .with_retryable(false)
        })?;
    }
    let bytes = cursor.into_inner();
    if bytes.len() as u64 > MAX_PLUGIN_ZIP_BYTES {
        return Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("packed plugin zip exceeds {MAX_PLUGIN_ZIP_BYTES} byte limit"),
        )
        .with_retryable(false));
    }
    Ok(bytes)
}

fn read_bounded_file(path: &Path, max_bytes: u64, err_code: ErrorCode) -> LoomiResult<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|err| {
        LoomiError::new(err_code, format!("cannot open {}: {err}", path.display()))
            .with_retryable(false)
    })?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            LoomiError::new(err_code, format!("cannot read {}: {err}", path.display()))
                .with_retryable(false)
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(LoomiError::new(
            err_code,
            format!("file {} exceeds {max_bytes} byte limit", path.display()),
        )
        .with_retryable(false));
    }
    Ok(buf)
}

fn write_and_sync_file(path: &Path, bytes: &[u8]) -> LoomiResult<()> {
    let mut file = std::fs::File::create(path).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("cannot create {}: {err}", path.display()),
        )
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| {
            LoomiError::new(
                ErrorCode::SaveDirUnwritableOrInvalid,
                format!("cannot write {}: {err}", path.display()),
            )
        })?;
    Ok(())
}

fn swap_directory_atomic(staging: &Path, dest: &Path) -> LoomiResult<()> {
    if !dest.exists() {
        std::fs::rename(staging, dest).map_err(|err| {
            LoomiError::new(
                ErrorCode::SaveDirUnwritableOrInvalid,
                format!(
                    "failed activating bundle directory {}: {err}",
                    dest.display()
                ),
            )
        })?;
        return Ok(());
    }
    let parent = dest.parent().ok_or_else(|| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            "bundle directory has no parent",
        )
    })?;
    let backup = parent.join(format!(".old-{}", uuid::Uuid::new_v4()));
    std::fs::rename(dest, &backup).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("failed moving previous bundle directory aside: {err}"),
        )
    })?;
    if let Err(err) = std::fs::rename(staging, dest) {
        if let Err(restore_err) = std::fs::rename(&backup, dest) {
            eprintln!(
                "warning: failed restoring previous bundle directory from {}: {restore_err}",
                backup.display()
            );
        }
        return Err(LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!(
                "failed swapping staged bundle into {}: {err}",
                dest.display()
            ),
        ));
    }
    if let Err(err) = std::fs::remove_dir_all(&backup) {
        eprintln!(
            "warning: failed cleaning previous bundle backup {}: {err}",
            backup.display()
        );
    }
    Ok(())
}

fn validate_semver_arg(ver: &str, flag: &str) -> LoomiResult<()> {
    if ver.contains('/')
        || ver.contains('\\')
        || ver.contains("..")
        || semver::Version::parse(ver).is_err()
    {
        return Err(LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} must be a valid SemVer string, got '{ver}'"),
        ));
    }
    Ok(())
}

fn resolve_normalized_path(path: &Path) -> LoomiResult<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("cannot resolve relative path: {err}"),
                )
            })?
            .join(path)
    };

    // Canonicalize the deepest existing ancestor so non-existent output paths still catch
    // symlinked repo parents before key generation or bundle writes.
    let mut missing = Vec::new();
    let mut probe = abs.as_path();
    let base = loop {
        if probe.exists() {
            break std::fs::canonicalize(probe).map_err(|err| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("cannot canonicalize {}: {err}", probe.display()),
                )
            })?;
        }
        let Some(name) = probe.file_name() else {
            break abs.clone();
        };
        missing.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            break abs.clone();
        };
        probe = parent;
    };

    let mut rebuilt = strip_verbatim_prefix(&base);
    for seg in missing.into_iter().rev() {
        rebuilt.push(seg);
    }
    Ok(normalize_lexical(&rebuilt))
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut c_iter = candidate.components();
        let mut r_iter = root.components();
        loop {
            match (r_iter.next(), c_iter.next()) {
                (None, _) => return true,
                (Some(_), None) => return false,
                (Some(rc), Some(cc)) => {
                    let rs = rc.as_os_str().to_string_lossy().to_ascii_lowercase();
                    let cs = cc.as_os_str().to_string_lossy().to_ascii_lowercase();
                    if rs != cs {
                        return false;
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
}

fn has_cargo_toml_ancestor(path: &Path) -> bool {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
