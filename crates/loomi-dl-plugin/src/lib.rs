pub mod host_api;
pub mod manager;
pub mod manifest;
pub mod sandbox;
pub mod updater;

pub use manager::PluginManager;
pub use manifest::{PluginManifest, extract_plugin_zip_safe};
pub use sandbox::{PLUGIN_CALL_TIMEOUT, PLUGIN_MEMORY_LIMIT_BYTES, PluginSandbox};
pub use updater::{
    DetachedSignature, EXPIRY_CLOCK_SKEW_SECS, MAX_REGISTRY_JSON_BYTES, MAX_REGISTRY_SIG_BYTES,
    OFFICIAL_PLUGIN_PUBLIC_KEYS, PLUGIN_ZIP_DOWNLOAD_TIMEOUT_SECS, REGISTRY_FETCH_TIMEOUT_SECS,
    REGISTRY_STATE_FILENAME, RegistryPluginEntry, RegistryStateFile, SignedRegistry,
    compute_key_id, derive_sig_url, format_detached_sig, parse_detached_sig, parse_pubkey_entries,
    read_registry_state, resolve_trusted_public_keys, validate_path_prefix, verify_registry_bytes,
    write_registry_state_atomic,
};

/// Embedded official plugin bundle assembled by `loomi-dl-cli/build.rs`.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinPluginBundle {
    pub id: &'static str,
    pub manifest_json: &'static str,
    pub plugin_js: &'static str,
}
