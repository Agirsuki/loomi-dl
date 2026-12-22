use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use loomi_dl_core::db::PluginStateRow;
use loomi_dl_core::models::{
    API_VERSION, HostPrimitives, PluginFailureItem, PluginHookRequest, PluginMatchOutcome,
    PluginReloadResult, PluginRuntimeBridge, PluginSource, PluginUninstallResult,
    PluginUpdateApplyResult, PluginUpdateCheckResult, PluginUpdateItem, PluginUpdateRequest,
    PluginUpdateStatus, PluginView,
};
use loomi_dl_core::{ErrorCode, LoomiError, LoomiResult, StateDb};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::BuiltinPluginBundle;
use crate::manifest::{PluginManifest, copy_plugin_dir_safe, extract_plugin_zip_safe};
use crate::sandbox::{PLUGIN_CALL_TIMEOUT, PluginSandbox};
use crate::updater::{
    RegistryPluginEntry, RegistryStateFile, download_verified_plugin_zip, fetch_signed_registry,
    write_registry_state_atomic,
};

#[derive(Clone)]
struct LoadedPlugin {
    manifest: Arc<PluginManifest>,
    sandbox: Arc<PluginSandbox>,
    source: PluginSource,
    enabled: bool,
    prev_backup_target: Option<String>,
    builtin_version: Option<String>,
    last_error: Option<String>,
}

impl LoadedPlugin {
    fn to_view(&self) -> PluginView {
        PluginView {
            id: self.manifest.id.clone(),
            name: self.manifest.name.clone(),
            version: self.manifest.version.clone(),
            api_version: self.manifest.api_version,
            source: self.source,
            enabled: self.enabled,
            can_rollback: self.prev_backup_target.is_some(),
            prev_version: self.prev_backup_target.clone(),
            auth_methods: self.manifest.auth_methods.clone(),
            allowed_domains: self.manifest.allowed_domains.clone(),
            allowed_auth_domains: self.manifest.allowed_auth_domains.clone(),
            credential_binding: self.manifest.credential_binding.clone(),
            capabilities: self.manifest.capabilities.clone(),
            sha256: self.manifest.sha256.clone(),
            builtin_version: self.builtin_version.clone(),
            last_error: self.last_error.clone(),
        }
    }
}

struct TempDirGuard(Option<PathBuf>);

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take()
            && dir.exists()
            && let Err(err) = std::fs::remove_dir_all(&dir)
        {
            tracing::warn!(path = %dir.display(), error = %err, "failed removing temporary plugin directory");
        }
    }
}

pub(crate) fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (2..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Manages builtin and user-installed hot-updatable JS plugins with atomic swap,
/// backup-pointer rollback, third-party uninstall, and isolated failure reporting.
pub struct PluginManager {
    plugins_dir: PathBuf,
    backups_dir: PathBuf,
    db: Arc<StateDb>,
    primitives: Arc<dyn HostPrimitives>,
    builtins: BTreeMap<String, BuiltinPluginBundle>,
    builtin_versions: BTreeMap<String, String>,
    mutation_lock: Mutex<()>,
    loaded: RwLock<BTreeMap<String, LoadedPlugin>>,
    failed_plugins: RwLock<BTreeMap<String, PluginView>>,
    call_timeout: Duration,
}

impl PluginManager {
    pub async fn new(
        data_dir: &Path,
        db: Arc<StateDb>,
        primitives: Arc<dyn HostPrimitives>,
        builtins: &[BuiltinPluginBundle],
    ) -> LoomiResult<Arc<Self>> {
        Self::with_timeout(data_dir, db, primitives, builtins, PLUGIN_CALL_TIMEOUT).await
    }

    pub async fn with_timeout(
        data_dir: &Path,
        db: Arc<StateDb>,
        primitives: Arc<dyn HostPrimitives>,
        builtins: &[BuiltinPluginBundle],
        call_timeout: Duration,
    ) -> LoomiResult<Arc<Self>> {
        let plugins_dir = data_dir.join("plugins");
        let backups_dir = plugins_dir.join(".backups");
        let mut builtin_map = BTreeMap::new();
        let mut builtin_versions = BTreeMap::new();
        for b in builtins {
            builtin_map.insert(b.id.to_string(), *b);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(b.manifest_json)
                && let Some(ver) = val.get("version").and_then(|v| v.as_str())
                && semver::Version::parse(ver).is_ok()
            {
                builtin_versions.insert(b.id.to_string(), ver.to_string());
            }
        }

        let manager = Arc::new(Self {
            plugins_dir,
            backups_dir,
            db,
            primitives,
            builtins: builtin_map,
            builtin_versions,
            loaded: RwLock::new(BTreeMap::new()),
            failed_plugins: RwLock::new(BTreeMap::new()),
            mutation_lock: Mutex::new(()),
            call_timeout,
        });

        manager.load_initial().await;
        Ok(manager)
    }

    /// Loads plugins cleanly in read-only mode (for `detect` / `plugins list` without taking locks).
    pub async fn load_readonly(
        data_dir: &Path,
        db: Arc<StateDb>,
        primitives: Arc<dyn HostPrimitives>,
        builtins: &[BuiltinPluginBundle],
    ) -> LoomiResult<Arc<Self>> {
        Self::new(data_dir, db, primitives, builtins).await
    }

    async fn load_initial(&self) {
        let persisted = self.db.load_plugins_state().unwrap_or_default();
        let mut map = BTreeMap::new();

        // 1. Load builtin bundles first.
        for (id, bundle) in &self.builtins {
            let saved = persisted.get(id);
            let enabled = saved.map(|s| s.enabled).unwrap_or(true);
            match self
                .instantiate_from_strs(bundle.manifest_json, bundle.plugin_js)
                .await
            {
                Ok((manifest, sandbox)) => {
                    let b_ver = manifest.version.clone();
                    map.insert(
                        id.clone(),
                        LoadedPlugin {
                            manifest,
                            sandbox,
                            source: PluginSource::Builtin,
                            enabled,
                            prev_backup_target: None,
                            builtin_version: Some(b_ver),
                            last_error: None,
                        },
                    );
                }
                Err(err) => {
                    tracing::error!(plugin_id = id, error = %err.message, "failed loading builtin plugin");
                }
            }
        }

        // 2. Overlay user plugins from `<data_dir>/plugins/<id>/`.
        let mut failed_map = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(&self.plugins_dir) {
            for ent in entries.flatten() {
                let path = ent.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    if meta.file_type().is_symlink() {
                        tracing::warn!(path = %path.display(), "skipping symlinked plugin directory");
                    }
                    continue;
                }
                let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if dir_name.starts_with('.') {
                    continue;
                }
                let saved = persisted.get(dir_name);
                let enabled = saved.map(|s| s.enabled).unwrap_or(true);
                let source = if self.builtins.contains_key(dir_name) {
                    PluginSource::UserOverride
                } else {
                    PluginSource::UserThirdParty
                };
                match self.instantiate_from_dir(&path).await {
                    Ok((manifest, sandbox)) => {
                        let id = manifest.id.clone();
                        if id != dir_name {
                            let msg = format!(
                                "user plugin directory '{dir_name}' does not match manifest id '{id}'"
                            );
                            tracing::warn!(plugin_id = dir_name, manifest_id = %id, "{msg}");
                            if let Some(existing) = map.get_mut(dir_name) {
                                existing.last_error = Some(msg);
                            } else {
                                failed_map.insert(
                                    dir_name.to_string(),
                                    failed_plugin_view(
                                        dir_name,
                                        source,
                                        msg,
                                        self.builtin_versions.get(dir_name).cloned(),
                                    ),
                                );
                            }
                            continue;
                        }
                        if self.builtins.contains_key(&id)
                            && let Some(builtin_loaded) = map.get_mut(&id)
                            && let (Ok(override_ver), Ok(builtin_ver)) = (
                                semver::Version::parse(&manifest.version),
                                semver::Version::parse(&builtin_loaded.manifest.version),
                            )
                            && override_ver < builtin_ver
                        {
                            builtin_loaded.prev_backup_target = None;
                            builtin_loaded.last_error = None;
                            tracing::info!(
                                plugin_id = %id,
                                builtin_version = %builtin_loaded.manifest.version,
                                stale_override_version = %manifest.version,
                                "stale user override ignored in favor of newer builtin plugin"
                            );
                            continue;
                        }
                        let prev = saved.and_then(|s| s.prev_backup_target.clone());
                        let builtin_version = self.builtin_versions.get(&id).cloned();
                        map.insert(
                            id,
                            LoadedPlugin {
                                manifest,
                                sandbox,
                                source,
                                enabled,
                                prev_backup_target: prev,
                                builtin_version,
                                last_error: None,
                            },
                        );
                    }
                    Err(err) => {
                        if let Some(existing) = map.get_mut(dir_name) {
                            existing.last_error = Some(err.message.clone());
                        } else {
                            failed_map.insert(
                                dir_name.to_string(),
                                failed_plugin_view(
                                    dir_name,
                                    source,
                                    err.message.clone(),
                                    self.builtin_versions.get(dir_name).cloned(),
                                ),
                            );
                        }
                        tracing::warn!(plugin_id = dir_name, error = %err.message, "user plugin failed to load");
                    }
                }
            }
        }

        *self.loaded.write().await = map;
        *self.failed_plugins.write().await = failed_map;
    }

    async fn instantiate_from_strs(
        &self,
        manifest_json: &str,
        plugin_js: &str,
    ) -> LoomiResult<(Arc<PluginManifest>, Arc<PluginSandbox>)> {
        let allow_loopback = self.primitives.allow_loopback_downloads();
        let manifest = Arc::new(PluginManifest::parse_and_validate_with_loopback(
            manifest_json,
            plugin_js.as_bytes(),
            allow_loopback,
        )?);
        let sandbox = Arc::new(PluginSandbox::with_timeout(
            manifest.clone(),
            plugin_js.to_string(),
            self.primitives.clone(),
            self.call_timeout,
        ));
        sandbox.warmup().await?;
        Ok((manifest, sandbox))
    }

    async fn instantiate_from_dir(
        &self,
        dir: &Path,
    ) -> LoomiResult<(Arc<PluginManifest>, Arc<PluginSandbox>)> {
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|err| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("cannot stat plugin directory: {err}"),
            )
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin directory must be a real non-symlink directory",
            ));
        }
        let m_path = dir.join("manifest.json");
        let js_path = dir.join("plugin.js");
        let m_meta = std::fs::symlink_metadata(&m_path).map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin directory missing manifest.json",
            )
        })?;
        let js_meta = std::fs::symlink_metadata(&js_path).map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin directory missing plugin.js",
            )
        })?;
        if m_meta.file_type().is_symlink()
            || js_meta.file_type().is_symlink()
            || !m_meta.is_file()
            || !js_meta.is_file()
        {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin manifest.json and plugin.js must be regular non-symlink files",
            ));
        }
        if m_meta.len().saturating_add(js_meta.len()) > crate::manifest::MAX_PLUGIN_UNPACKED_BYTES {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin files exceed unpacked size limit",
            ));
        }
        let manifest_json = std::fs::read_to_string(&m_path)?;
        let plugin_js = std::fs::read_to_string(&js_path)?;
        self.instantiate_from_strs(&manifest_json, &plugin_js).await
    }

    fn persist_state(&self, p: &LoadedPlugin) -> LoomiResult<()> {
        if self.db.is_readonly() {
            return Ok(());
        }
        self.db.upsert_plugin_state(&PluginStateRow {
            plugin_id: p.manifest.id.clone(),
            enabled: p.enabled,
            active_source: p.source,
            active_version: p.manifest.version.clone(),
            prev_backup_target: p.prev_backup_target.clone(),
            last_error: p.last_error.clone(),
        })
    }

    async fn install_plugin_locked(&self, source_path: &Path) -> LoomiResult<PluginView> {
        let src_meta = match std::fs::symlink_metadata(source_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    format!("plugin package not found: {}", source_path.display()),
                ));
            }
            Err(err) => {
                return Err(LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("cannot stat plugin package: {err}"),
                ));
            }
        };
        if src_meta.file_type().is_symlink() {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "symlink plugin packages are forbidden",
            ));
        }
        std::fs::create_dir_all(&self.plugins_dir)?;
        let mut staging_guard = TempDirGuard::new(
            self.plugins_dir
                .join(format!(".staging-{}", uuid::Uuid::new_v4())),
        );

        if src_meta.is_dir() {
            copy_plugin_dir_safe(source_path, staging_guard.path())?;
        } else {
            extract_plugin_zip_safe(source_path, staging_guard.path())?;
        }

        // Validate manifest, SHA-256, and pre-initialize JS runtime before touching active plugin.
        let (manifest, sandbox) = self.instantiate_from_dir(staging_guard.path()).await?;

        let id = manifest.id.clone();
        let active_dir = self.plugins_dir.join(&id);
        let mut guard = self.loaded.write().await;

        let (source_kind, prev_backup_target, enabled) = if let Some(prev) = guard.get(&id) {
            let prev_target = match prev.source {
                PluginSource::Builtin => Some("builtin".to_string()),
                PluginSource::UserOverride | PluginSource::UserThirdParty => {
                    // Same-version reinstall must preserve the prior rollback pointer (e.g. "builtin")
                    // rather than overwriting the backup slot with the same version.
                    if prev.manifest.version == manifest.version {
                        prev.prev_backup_target.clone()
                    } else {
                        let bdir = self.backups_dir.join(&id).join(&prev.manifest.version);
                        if active_dir.is_dir() {
                            std::fs::create_dir_all(self.backups_dir.join(&id))?;
                            let mut backup_tmp_guard = TempDirGuard::new(
                                self.backups_dir
                                    .join(&id)
                                    .join(format!(".staging-{}", uuid::Uuid::new_v4())),
                            );
                            copy_plugin_dir_safe(&active_dir, backup_tmp_guard.path())?;
                            let backup_old = self
                                .backups_dir
                                .join(&id)
                                .join(format!(".old-{}", uuid::Uuid::new_v4()));
                            if bdir.exists() {
                                std::fs::rename(&bdir, &backup_old)?;
                            }
                            if let Err(err) = std::fs::rename(backup_tmp_guard.path(), &bdir) {
                                if backup_old.exists() {
                                    if let Err(restore_err) = std::fs::rename(&backup_old, &bdir) {
                                        tracing::warn!(path = %bdir.display(), error = %restore_err, "failed restoring previous backup directory");
                                    }
                                }
                                return Err(err.into());
                            }
                            backup_tmp_guard.disarm();
                            if backup_old.exists()
                                && let Err(rm_err) = std::fs::remove_dir_all(&backup_old)
                            {
                                tracing::warn!(path = %backup_old.display(), error = %rm_err, "failed cleaning superseded backup directory");
                            }
                            Some(prev.manifest.version.clone())
                        } else {
                            prev.prev_backup_target.clone()
                        }
                    }
                }
            };
            let src = if self.builtins.contains_key(&id) {
                PluginSource::UserOverride
            } else {
                PluginSource::UserThirdParty
            };
            (src, prev_target, prev.enabled)
        } else {
            (PluginSource::UserThirdParty, None, true)
        };

        // Atomically replace active directory via sibling temp swap.
        let old_tmp = self
            .plugins_dir
            .join(format!(".old-{}-{}", id, uuid::Uuid::new_v4()));
        if active_dir.exists() {
            std::fs::rename(&active_dir, &old_tmp)?;
        }
        if let Err(err) = std::fs::rename(staging_guard.path(), &active_dir) {
            if old_tmp.exists()
                && let Err(restore_err) = std::fs::rename(&old_tmp, &active_dir)
            {
                tracing::warn!(path = %active_dir.display(), error = %restore_err, "failed restoring active plugin directory");
            }
            return Err(err.into());
        }
        staging_guard.disarm();
        let entry = LoadedPlugin {
            manifest,
            sandbox,
            source: source_kind,
            enabled,
            prev_backup_target,
            builtin_version: self.builtin_versions.get(&id).cloned(),
            last_error: None,
        };
        let view = entry.to_view();
        if let Err(err) = self.persist_state(&entry) {
            if let Err(rm_err) = std::fs::remove_dir_all(&active_dir) {
                tracing::warn!(path = %active_dir.display(), error = %rm_err, "failed cleaning active plugin dir after DB error");
            }
            if old_tmp.exists()
                && let Err(restore_err) = std::fs::rename(&old_tmp, &active_dir)
            {
                tracing::warn!(path = %active_dir.display(), error = %restore_err, "failed restoring active plugin dir after DB error");
            }
            return Err(err);
        }
        if old_tmp.exists()
            && let Err(rm_err) = std::fs::remove_dir_all(&old_tmp)
        {
            tracing::warn!(path = %old_tmp.display(), error = %rm_err, "failed removing replaced plugin directory");
        }
        guard.insert(id.clone(), entry);
        drop(guard);
        self.failed_plugins.write().await.remove(&id);
        Ok(view)
    }

    fn verify_downloaded_zip_manifest(
        zip_path: &Path,
        plugins_dir: &Path,
        entry: &RegistryPluginEntry,
        allow_loopback: bool,
    ) -> LoomiResult<()> {
        let verify_guard = TempDirGuard::new(
            plugins_dir.join(format!(".staging-verify-{}", uuid::Uuid::new_v4())),
        );
        extract_plugin_zip_safe(zip_path, verify_guard.path())?;
        let manifest_path = verify_guard.path().join("manifest.json");
        let script_path = verify_guard.path().join("plugin.js");
        let manifest_json = std::fs::read_to_string(&manifest_path).map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("plugin '{}' archive missing manifest.json", entry.id),
            )
            .with_retryable(false)
        })?;
        let plugin_js = std::fs::read(&script_path).map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("plugin '{}' archive missing plugin.js", entry.id),
            )
            .with_retryable(false)
        })?;
        let manifest = PluginManifest::parse_and_validate_with_loopback(
            &manifest_json,
            &plugin_js,
            allow_loopback,
        )?;
        if manifest.id != entry.id || manifest.version != entry.version {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!(
                    "plugin '{}' archive manifest mismatch: expected {}@{}, got {}@{}",
                    entry.id, entry.id, entry.version, manifest.id, manifest.version
                ),
            )
            .with_retryable(false));
        }
        if manifest.sha256 != entry.plugin_js_sha256 {
            return Err(LoomiError::new(
                ErrorCode::IntegrityCheckFailed,
                format!(
                    "plugin '{}' script sha256 mismatch against signed registry",
                    entry.id
                ),
            )
            .with_retryable(false));
        }
        Ok(())
    }
}

#[async_trait]
impl PluginRuntimeBridge for PluginManager {
    async fn list_plugins(&self) -> LoomiResult<Vec<PluginView>> {
        let mut out: Vec<PluginView> = self
            .loaded
            .read()
            .await
            .values()
            .map(LoadedPlugin::to_view)
            .collect();
        let failed = self.failed_plugins.read().await;
        for (id, view) in failed.iter() {
            if !out.iter().any(|p| p.id == *id) {
                out.push(view.clone());
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn get_plugin(&self, id: &str) -> LoomiResult<Option<PluginView>> {
        if let Some(view) = self.loaded.read().await.get(id).map(LoadedPlugin::to_view) {
            return Ok(Some(view));
        }
        Ok(self.failed_plugins.read().await.get(id).cloned())
    }

    async fn install_plugin(&self, source_path: &Path) -> LoomiResult<PluginView> {
        let _mut_guard = self.mutation_lock.lock().await;
        self.install_plugin_locked(source_path).await
    }

    async fn reload_plugins(&self, id: Option<&str>) -> LoomiResult<PluginReloadResult> {
        let _mut_guard = self.mutation_lock.lock().await;
        if let Some(single) = id
            && !is_valid_plugin_id(single)
        {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "invalid plugin id",
            ));
        }
        let mut reloaded = Vec::new();
        let mut failed = Vec::new();

        let targets: Vec<String> = match id {
            Some(single) => vec![single.to_string()],
            None => {
                let mut ids = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&self.plugins_dir) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            continue;
                        }
                        if let Some(name) = p.file_name().and_then(|n| n.to_str())
                            && !name.starts_with('.')
                        {
                            ids.push(name.to_string());
                        }
                    }
                }
                ids
            }
        };

        for target_id in targets {
            let dir = self.plugins_dir.join(&target_id);
            match std::fs::symlink_metadata(&dir) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    failed.push(PluginFailureItem {
                        id: target_id,
                        code: ErrorCode::PluginManifestInvalid.code_str().to_string(),
                        message: "plugin directory must not be a symlink".to_string(),
                    });
                    continue;
                }
                Ok(meta) if meta.is_dir() => {}
                _ => {
                    if id.is_some() {
                        failed.push(PluginFailureItem {
                            id: target_id,
                            code: ErrorCode::ResourceNotFound.code_str().to_string(),
                            message: "plugin directory not found for reload".to_string(),
                        });
                    }
                    continue;
                }
            }
            match self.instantiate_from_dir(&dir).await {
                Ok((manifest, sandbox)) => {
                    if manifest.id != target_id {
                        failed.push(PluginFailureItem {
                            id: target_id,
                            code: ErrorCode::PluginManifestInvalid.code_str().to_string(),
                            message: "plugin directory name does not match manifest id".to_string(),
                        });
                        continue;
                    }
                    if let Some(bundle) = self.builtins.get(&target_id).copied()
                        && let Some(b_ver_str) = self.builtin_versions.get(&target_id)
                        && let (Ok(override_ver), Ok(builtin_ver)) = (
                            semver::Version::parse(&manifest.version),
                            semver::Version::parse(b_ver_str),
                        )
                        && override_ver < builtin_ver
                    {
                        tracing::info!(
                            plugin_id = %target_id,
                            builtin_version = %b_ver_str,
                            stale_override_version = %manifest.version,
                            "stale user override superseded by newer builtin plugin during reload"
                        );
                        let existing_builtin = {
                            let guard = self.loaded.read().await;
                            guard.get(&target_id).cloned()
                        };
                        let enabled = existing_builtin.as_ref().map(|p| p.enabled).unwrap_or(true);
                        let builtin_entry =
                            match existing_builtin.filter(|p| p.source == PluginSource::Builtin) {
                                Some(mut kept) => {
                                    kept.prev_backup_target = None;
                                    kept.builtin_version = Some(kept.manifest.version.clone());
                                    kept.last_error = None;
                                    kept
                                }
                                None => match self
                                    .instantiate_from_strs(bundle.manifest_json, bundle.plugin_js)
                                    .await
                                {
                                    Ok((b_manifest, b_sandbox)) => {
                                        let b_ver = b_manifest.version.clone();
                                        LoadedPlugin {
                                            manifest: b_manifest,
                                            sandbox: b_sandbox,
                                            source: PluginSource::Builtin,
                                            enabled,
                                            prev_backup_target: None,
                                            builtin_version: Some(b_ver),
                                            last_error: None,
                                        }
                                    }
                                    Err(err) => {
                                        failed.push(PluginFailureItem {
                                            id: target_id,
                                            code: err.code.code_str().to_string(),
                                            message: err.message,
                                        });
                                        continue;
                                    }
                                },
                            };
                        let view = builtin_entry.to_view();
                        if let Err(err) = self.persist_state(&builtin_entry) {
                            failed.push(PluginFailureItem {
                                id: target_id,
                                code: err.code.code_str().to_string(),
                                message: err.message,
                            });
                            continue;
                        }
                        self.loaded
                            .write()
                            .await
                            .insert(target_id.clone(), builtin_entry);
                        self.failed_plugins.write().await.remove(&target_id);
                        reloaded.push(view);
                        continue;
                    }
                    let mut guard = self.loaded.write().await;
                    let is_builtin = self.builtins.contains_key(&target_id);
                    let (source, enabled, prev_backup) = match guard.get(&target_id) {
                        Some(prev) => {
                            let src = if is_builtin {
                                PluginSource::UserOverride
                            } else {
                                prev.source
                            };
                            let prev_target = if is_builtin && prev.source == PluginSource::Builtin
                            {
                                Some("builtin".to_string())
                            } else {
                                prev.prev_backup_target.clone()
                            };
                            (src, prev.enabled, prev_target)
                        }
                        None => (
                            if is_builtin {
                                PluginSource::UserOverride
                            } else {
                                PluginSource::UserThirdParty
                            },
                            true,
                            None,
                        ),
                    };
                    let entry = LoadedPlugin {
                        manifest,
                        sandbox,
                        source,
                        enabled,
                        prev_backup_target: prev_backup,
                        builtin_version: self.builtin_versions.get(&target_id).cloned(),
                        last_error: None,
                    };
                    let view = entry.to_view();
                    if let Err(err) = self.persist_state(&entry) {
                        failed.push(PluginFailureItem {
                            id: target_id,
                            code: err.code.code_str().to_string(),
                            message: err.message,
                        });
                        continue;
                    }
                    guard.insert(target_id.clone(), entry);
                    drop(guard);
                    self.failed_plugins.write().await.remove(&target_id);
                    reloaded.push(view);
                }
                Err(err) => {
                    let mut guard = self.loaded.write().await;
                    if let Some(existing) = guard.get(&target_id) {
                        let mut updated = existing.clone();
                        updated.last_error = Some(err.message.clone());
                        self.persist_state(&updated)?;
                        guard.insert(target_id.clone(), updated);
                    } else {
                        let src = if self.builtins.contains_key(&target_id) {
                            PluginSource::UserOverride
                        } else {
                            PluginSource::UserThirdParty
                        };
                        self.failed_plugins.write().await.insert(
                            target_id.clone(),
                            failed_plugin_view(
                                &target_id,
                                src,
                                err.message.clone(),
                                self.builtin_versions.get(&target_id).cloned(),
                            ),
                        );
                    }
                    failed.push(PluginFailureItem {
                        id: target_id,
                        code: err.code.code_str().to_string(),
                        message: err.message,
                    });
                }
            }
        }

        Ok(PluginReloadResult { reloaded, failed })
    }

    async fn set_enabled(&self, id: &str, enabled: bool) -> LoomiResult<PluginView> {
        let mut guard = self.loaded.write().await;
        let Some(entry) = guard.get_mut(id) else {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("plugin '{id}' not found"),
            ));
        };
        let mut updated = entry.clone();
        updated.enabled = enabled;
        let view = updated.to_view();
        self.persist_state(&updated)?;
        *entry = updated;
        Ok(view)
    }

    async fn rollback_plugin(&self, id: &str) -> LoomiResult<PluginView> {
        if !is_valid_plugin_id(id) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "invalid plugin id",
            ));
        }
        let _mut_guard = self.mutation_lock.lock().await;
        // Snapshot target metadata under `mutation_lock` so disk prep, instantiation, swap, and DB commit are serialized.
        let (target, enabled) = {
            let guard = self.loaded.read().await;
            let Some(current) = guard.get(id) else {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    format!("plugin '{id}' not found"),
                ));
            };
            let Some(target) = current.prev_backup_target.clone() else {
                return Err(LoomiError::new(
                    ErrorCode::PluginNoRollbackTarget,
                    format!("plugin '{id}' has no backup target to roll back"),
                ));
            };
            (target, current.enabled)
        };
        let active_dir = self.plugins_dir.join(id);

        if target == "builtin" {
            let bundle = self.builtins.get(id).copied().ok_or_else(|| {
                LoomiError::new(
                    ErrorCode::PluginNoRollbackTarget,
                    format!("builtin bundle for '{id}' unavailable"),
                )
            })?;
            let (manifest, sandbox) = self
                .instantiate_from_strs(bundle.manifest_json, bundle.plugin_js)
                .await?;
            if manifest.id != id {
                return Err(LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    "rollback builtin manifest id does not match requested id",
                ));
            }
            let mut guard = self.loaded.write().await;
            if guard.get(id).and_then(|p| p.prev_backup_target.as_deref()) != Some("builtin") {
                return Err(LoomiError::new(
                    ErrorCode::PluginNoRollbackTarget,
                    format!("rollback target 'builtin' changed concurrently for plugin '{id}'"),
                ));
            }
            let old_tmp = self
                .plugins_dir
                .join(format!(".old-{}-{}", id, uuid::Uuid::new_v4()));
            if active_dir.exists() {
                std::fs::rename(&active_dir, &old_tmp)?;
            }
            let b_ver = manifest.version.clone();
            let entry = LoadedPlugin {
                manifest,
                sandbox,
                source: PluginSource::Builtin,
                enabled: guard.get(id).map(|p| p.enabled).unwrap_or(enabled),
                prev_backup_target: None,
                builtin_version: Some(b_ver),
                last_error: None,
            };
            let view = entry.to_view();
            if let Err(err) = self.persist_state(&entry) {
                if old_tmp.exists()
                    && let Err(restore_err) = std::fs::rename(&old_tmp, &active_dir)
                {
                    tracing::warn!(path = %active_dir.display(), error = %restore_err, "failed restoring active dir after rollback DB error");
                }
                return Err(err);
            }
            if old_tmp.exists()
                && let Err(rm_err) = std::fs::remove_dir_all(&old_tmp)
            {
                tracing::warn!(path = %old_tmp.display(), error = %rm_err, "failed removing replaced dir after rollback");
            }
            guard.insert(id.to_string(), entry);
            return Ok(view);
        }

        let backup_dir = self.backups_dir.join(id).join(&target);
        let backup_ok = std::fs::symlink_metadata(&backup_dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
        if !backup_ok {
            return Err(LoomiError::new(
                ErrorCode::PluginNoRollbackTarget,
                format!("backup version '{target}' missing for plugin '{id}'"),
            ));
        }
        let (manifest, sandbox) = self.instantiate_from_dir(&backup_dir).await?;
        if manifest.id != id {
            return Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "rollback manifest id does not match requested id",
            ));
        }
        let mut guard = self.loaded.write().await;
        if guard.get(id).and_then(|p| p.prev_backup_target.as_deref()) != Some(target.as_str()) {
            return Err(LoomiError::new(
                ErrorCode::PluginNoRollbackTarget,
                format!("rollback target '{target}' changed concurrently for plugin '{id}'"),
            ));
        }
        let mut staging_guard = TempDirGuard::new(
            self.plugins_dir
                .join(format!(".rollback-{}", uuid::Uuid::new_v4())),
        );
        copy_plugin_dir_safe(&backup_dir, staging_guard.path())?;
        let old_tmp = self
            .plugins_dir
            .join(format!(".old-{}-{}", id, uuid::Uuid::new_v4()));
        if active_dir.exists() {
            std::fs::rename(&active_dir, &old_tmp)?;
        }
        if let Err(err) = std::fs::rename(staging_guard.path(), &active_dir) {
            if old_tmp.exists()
                && let Err(restore_err) = std::fs::rename(&old_tmp, &active_dir)
            {
                tracing::warn!(path = %active_dir.display(), error = %restore_err, "failed restoring active dir after rollback rename error");
            }
            return Err(err.into());
        }
        staging_guard.disarm();
        let src = if self.builtins.contains_key(id) {
            PluginSource::UserOverride
        } else {
            PluginSource::UserThirdParty
        };
        let next_prev = if self.builtins.contains_key(id) {
            Some("builtin".to_string())
        } else {
            None
        };
        let entry = LoadedPlugin {
            manifest,
            sandbox,
            source: src,
            enabled: guard.get(id).map(|p| p.enabled).unwrap_or(enabled),
            prev_backup_target: next_prev,
            builtin_version: self.builtin_versions.get(id).cloned(),
            last_error: None,
        };
        let view = entry.to_view();
        if let Err(err) = self.persist_state(&entry) {
            if let Err(rm_err) = std::fs::remove_dir_all(&active_dir) {
                tracing::warn!(path = %active_dir.display(), error = %rm_err, "failed cleaning active dir after rollback DB error");
            }
            if old_tmp.exists()
                && let Err(restore_err) = std::fs::rename(&old_tmp, &active_dir)
            {
                tracing::warn!(path = %active_dir.display(), error = %restore_err, "failed restoring active dir after rollback DB error");
            }
            return Err(err);
        }
        if old_tmp.exists()
            && let Err(rm_err) = std::fs::remove_dir_all(&old_tmp)
        {
            tracing::warn!(path = %old_tmp.display(), error = %rm_err, "failed removing replaced dir after rollback");
        }
        if backup_dir.exists()
            && let Err(rm_err) = std::fs::remove_dir_all(&backup_dir)
        {
            tracing::warn!(path = %backup_dir.display(), error = %rm_err, "failed removing consumed backup dir after rollback");
        }
        guard.insert(id.to_string(), entry);
        Ok(view)
    }

    async fn uninstall_plugin(&self, id: &str) -> LoomiResult<PluginUninstallResult> {
        if !is_valid_plugin_id(id) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "invalid plugin id",
            ));
        }
        let _mut_guard = self.mutation_lock.lock().await;
        let mut guard = self.loaded.write().await;
        let is_broken_third_party = !guard.contains_key(id)
            && !self.builtins.contains_key(id)
            && self.failed_plugins.read().await.contains_key(id);
        let entry_opt = guard.get(id).cloned();
        if entry_opt.is_none() && !is_broken_third_party {
            return Err(LoomiError::new(
                ErrorCode::ResourceNotFound,
                format!("plugin '{id}' not found"),
            ));
        }
        if self.builtins.contains_key(id)
            || entry_opt
                .as_ref()
                .is_some_and(|e| e.source == PluginSource::Builtin)
        {
            return Err(LoomiError::new(
                ErrorCode::PluginBuiltinProtected,
                format!("builtin plugin '{id}' cannot be uninstalled; disable or rollback instead"),
            ));
        }

        let active_dir = self.plugins_dir.join(id);
        let active_tmp =
            self.plugins_dir
                .join(format!(".uninstall-{}-{}", id, uuid::Uuid::new_v4()));
        let backup_dir = self.backups_dir.join(id);
        let backup_tmp =
            self.backups_dir
                .join(format!(".uninstall-{}-{}", id, uuid::Uuid::new_v4()));
        let active_moved = if std::fs::symlink_metadata(&active_dir).is_ok() {
            std::fs::rename(&active_dir, &active_tmp)?;
            true
        } else {
            false
        };
        let backup_moved = if std::fs::symlink_metadata(&backup_dir).is_ok() {
            if let Err(err) = std::fs::rename(&backup_dir, &backup_tmp) {
                if active_moved {
                    if let Err(restore_err) = std::fs::rename(&active_tmp, &active_dir) {
                        return Err(restore_err.into());
                    }
                }
                return Err(err.into());
            }
            true
        } else {
            false
        };
        let restore_filesystem = || -> LoomiResult<()> {
            if backup_moved && backup_tmp.exists() {
                std::fs::rename(&backup_tmp, &backup_dir)?;
            }
            if active_moved && active_tmp.exists() {
                std::fs::rename(&active_tmp, &active_dir)?;
            }
            Ok(())
        };
        if !self.db.is_readonly() {
            if let Err(err) = self.db.delete_plugin_state(id) {
                return match restore_filesystem() {
                    Ok(()) => Err(err),
                    Err(restore_err) => Err(restore_err),
                };
            }
        }
        let remove_entry = |p: &Path| -> std::io::Result<()> {
            match std::fs::symlink_metadata(p) {
                Ok(m) if m.file_type().is_symlink() || !m.is_dir() => std::fs::remove_file(p),
                Ok(_) => std::fs::remove_dir_all(p),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        };
        if backup_moved {
            if let Err(err) = remove_entry(&backup_tmp) {
                if let Err(restore_err) = restore_filesystem() {
                    return Err(restore_err);
                }
                if !self.db.is_readonly()
                    && let Some(ref entry) = entry_opt
                {
                    self.persist_state(entry)?;
                }
                return Err(err.into());
            }
        }
        if active_moved {
            if let Err(err) = remove_entry(&active_tmp) {
                if let Err(restore_err) = restore_filesystem() {
                    return Err(restore_err);
                }
                if !self.db.is_readonly()
                    && let Some(ref entry) = entry_opt
                {
                    self.persist_state(entry)?;
                }
                return Err(err.into());
            }
        }
        guard.remove(id);
        drop(guard);
        self.failed_plugins.write().await.remove(id);
        Ok(PluginUninstallResult {
            uninstalled_id: id.to_string(),
        })
    }

    async fn match_url(&self, url: &str) -> LoomiResult<Option<PluginMatchOutcome>> {
        let candidates: Vec<Arc<PluginSandbox>> = {
            let guard = self.loaded.read().await;
            guard
                .values()
                .filter(|p| p.enabled)
                .map(|p| p.sandbox.clone())
                .collect()
        };
        for sandbox in candidates {
            let res = sandbox
                .invoke(
                    "match",
                    serde_json::json!({ "url": url }),
                    None,
                    false,
                    false,
                )
                .await;
            if let Ok(val) = res
                && !val.is_null()
                && let Ok(outcome) = serde_json::from_value::<PluginMatchOutcome>(val)
            {
                return Ok(Some(outcome));
            }
        }
        Ok(None)
    }

    async fn invoke_hook(&self, req: PluginHookRequest) -> LoomiResult<serde_json::Value> {
        // Clone the Arc handle before releasing the read lock so in-flight calls never block hot-updates.
        let sandbox = {
            let guard = self.loaded.read().await;
            let Some(plugin) = guard.get(&req.provider_id) else {
                return Err(LoomiError::new(
                    ErrorCode::UnsupportedHost,
                    format!("plugin '{}' not installed", req.provider_id),
                )
                .with_detail("reason", serde_json::json!("plugin_uninstalled")));
            };
            if !plugin.enabled {
                return Err(LoomiError::new(
                    ErrorCode::UnsupportedHost,
                    format!("plugin '{}' is disabled", req.provider_id),
                )
                .with_detail("reason", serde_json::json!("plugin_disabled")));
            }
            plugin.sandbox.clone()
        };
        sandbox
            .invoke(
                &req.hook,
                req.payload,
                req.account_id,
                req.is_auth_hook,
                req.allow_refresh_token_inject,
            )
            .await
    }

    async fn check_plugin_updates(
        &self,
        registry_urls: &[String],
        core_version: &str,
        cancel: CancellationToken,
    ) -> LoomiResult<PluginUpdateCheckResult> {
        let current_core = semver::Version::parse(core_version).map_err(|_| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("invalid current core SemVer '{core_version}'"),
            )
            .with_retryable(false)
        })?;
        let fetched = fetch_signed_registry(
            &self.plugins_dir,
            registry_urls,
            &self.primitives.proxy_config(),
            self.primitives.allow_loopback_downloads(),
            &cancel,
        )
        .await?;
        let installed: BTreeMap<String, (String, PluginSource)> = self
            .loaded
            .read()
            .await
            .iter()
            .map(|(id, p)| (id.clone(), (p.manifest.version.clone(), p.source)))
            .collect();

        let mut items = Vec::with_capacity(fetched.registry.plugins.len());
        let mut available_count = 0usize;
        for entry in &fetched.registry.plugins {
            let item = classify_update_entry(entry, installed.get(&entry.id), &current_core)?;
            if matches!(
                item.status,
                PluginUpdateStatus::UpdateAvailable | PluginUpdateStatus::NewOfficialAvailable
            ) {
                available_count += 1;
            }
            items.push(item);
        }

        Ok(PluginUpdateCheckResult {
            registry_url: fetched.registry_url,
            revision: fetched.registry.revision,
            generated_at: fetched.registry.generated_at,
            expires_at: fetched.registry.expires_at,
            current_core_version: core_version.to_string(),
            last_seen_revision: fetched.last_seen_revision,
            available_count,
            items,
        })
    }

    async fn update_plugins(
        &self,
        req: &PluginUpdateRequest,
        registry_urls: &[String],
        core_version: &str,
        cancel: CancellationToken,
    ) -> LoomiResult<PluginUpdateApplyResult> {
        if (req.all && !req.plugin_ids.is_empty()) || (!req.all && req.plugin_ids.is_empty()) {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "specify either pluginIds or all=true (mutually exclusive)",
            )
            .with_retryable(false));
        }
        let mut deduped_ids = Vec::with_capacity(req.plugin_ids.len());
        for raw_id in &req.plugin_ids {
            if !is_valid_plugin_id(raw_id) {
                return Err(LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid plugin id '{raw_id}'"),
                )
                .with_retryable(false));
            }
            if !deduped_ids.contains(raw_id) {
                deduped_ids.push(raw_id.clone());
            }
        }
        let current_core = semver::Version::parse(core_version).map_err(|_| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("invalid current core SemVer '{core_version}'"),
            )
            .with_retryable(false)
        })?;
        if cancel.is_cancelled() {
            return Err(LoomiError::new(
                ErrorCode::Interrupted,
                "plugin update cancelled",
            ));
        }

        let _mut_guard = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(LoomiError::new(ErrorCode::Interrupted, "plugin update cancelled"));
            }
            g = self.mutation_lock.lock() => g,
        };

        let proxy = self.primitives.proxy_config();
        let allow_loopback = self.primitives.allow_loopback_downloads();
        let fetched = fetch_signed_registry(
            &self.plugins_dir,
            registry_urls,
            &proxy,
            allow_loopback,
            &cancel,
        )
        .await?;
        let installed: BTreeMap<String, (String, PluginSource)> = self
            .loaded
            .read()
            .await
            .iter()
            .map(|(id, p)| (id.clone(), (p.manifest.version.clone(), p.source)))
            .collect();

        let by_id: BTreeMap<&str, &RegistryPluginEntry> = fetched
            .registry
            .plugins
            .iter()
            .map(|e| (e.id.as_str(), e))
            .collect();

        let mut updated = Vec::new();
        let mut skipped = Vec::new();
        let mut failed = Vec::new();
        let mut to_install: Vec<&RegistryPluginEntry> = Vec::new();

        if req.all {
            for entry in &fetched.registry.plugins {
                let Some(current) = installed.get(&entry.id) else {
                    continue;
                };
                let item = classify_update_entry(entry, Some(current), &current_core)?;
                match item.status {
                    PluginUpdateStatus::UpToDate => skipped.push(entry.id.clone()),
                    PluginUpdateStatus::CoreUpgradeRequired => failed.push(PluginFailureItem {
                        id: entry.id.clone(),
                        code: ErrorCode::PluginManifestInvalid.code_str().to_string(),
                        message: item
                            .reason
                            .unwrap_or_else(|| "plugin requires newer loomi-dl".to_string()),
                    }),
                    PluginUpdateStatus::UpdateAvailable => to_install.push(entry),
                    PluginUpdateStatus::NewOfficialAvailable => {}
                }
            }
        } else {
            for id in deduped_ids {
                let Some(entry) = by_id.get(id.as_str()).copied() else {
                    failed.push(PluginFailureItem {
                        id,
                        code: ErrorCode::ResourceNotFound.code_str().to_string(),
                        message: "official plugin not found in signed registry".to_string(),
                    });
                    continue;
                };
                let item = classify_update_entry(entry, installed.get(&id), &current_core)?;
                match item.status {
                    PluginUpdateStatus::UpToDate => skipped.push(id),
                    PluginUpdateStatus::CoreUpgradeRequired => failed.push(PluginFailureItem {
                        id,
                        code: ErrorCode::PluginManifestInvalid.code_str().to_string(),
                        message: item
                            .reason
                            .unwrap_or_else(|| "plugin requires newer loomi-dl".to_string()),
                    }),
                    PluginUpdateStatus::UpdateAvailable
                    | PluginUpdateStatus::NewOfficialAvailable => to_install.push(entry),
                }
            }
        }

        if !to_install.is_empty() {
            let client = loomi_dl_core::http_engine::build_http_client(&proxy)?;
            std::fs::create_dir_all(&self.plugins_dir)?;
            for entry in to_install {
                if cancel.is_cancelled() {
                    return Err(LoomiError::new(
                        ErrorCode::Interrupted,
                        "plugin update cancelled",
                    ));
                }
                let zip_guard = match download_verified_plugin_zip(
                    &client,
                    entry,
                    &self.plugins_dir,
                    allow_loopback,
                    &cancel,
                )
                .await
                {
                    Ok(g) => g,
                    Err(err) if err.code == ErrorCode::Interrupted => return Err(err),
                    Err(err) => {
                        failed.push(PluginFailureItem {
                            id: entry.id.clone(),
                            code: err.code.code_str().to_string(),
                            message: err.message,
                        });
                        continue;
                    }
                };
                if let Err(err) = Self::verify_downloaded_zip_manifest(
                    zip_guard.path(),
                    &self.plugins_dir,
                    entry,
                    allow_loopback,
                ) {
                    failed.push(PluginFailureItem {
                        id: entry.id.clone(),
                        code: err.code.code_str().to_string(),
                        message: err.message,
                    });
                    continue;
                }
                match self.install_plugin_locked(zip_guard.path()).await {
                    Ok(view) => updated.push(view),
                    Err(err) => failed.push(PluginFailureItem {
                        id: entry.id.clone(),
                        code: err.code.code_str().to_string(),
                        message: err.message,
                    }),
                }
                drop(zip_guard);
            }
        }

        // Persist the anti-rollback watermark after processing all targets unless cancelled.
        if !cancel.is_cancelled()
            && fetched
                .last_seen_revision
                .is_none_or(|old_rev| fetched.registry.revision > old_rev)
        {
            write_registry_state_atomic(
                &self.plugins_dir,
                &RegistryStateFile {
                    schema_version: 1,
                    last_seen_revision: fetched.registry.revision,
                    last_checked_at: loomi_dl_core::models::now_rfc3339(),
                    last_registry_url: fetched.registry_url.clone(),
                },
            )?;
        }

        Ok(PluginUpdateApplyResult {
            registry_url: fetched.registry_url,
            revision: fetched.registry.revision,
            updated,
            skipped,
            failed,
        })
    }
}

fn classify_update_entry(
    entry: &RegistryPluginEntry,
    current: Option<&(String, PluginSource)>,
    current_core: &semver::Version,
) -> LoomiResult<PluginUpdateItem> {
    let min_core = semver::Version::parse(&entry.min_core_version).map_err(|_| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!(
                "invalid minCoreVersion '{}' for plugin '{}'",
                entry.min_core_version, entry.id
            ),
        )
        .with_retryable(false)
    })?;
    let remote_ver = semver::Version::parse(&entry.version).map_err(|_| {
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!(
                "invalid version '{}' for plugin '{}'",
                entry.version, entry.id
            ),
        )
        .with_retryable(false)
    })?;

    let (status, reason) = if entry.api_version != API_VERSION || min_core > *current_core {
        (
            PluginUpdateStatus::CoreUpgradeRequired,
            Some(format!(
                "requires loomi-dl >= {} (apiVersion {})",
                entry.min_core_version, entry.api_version
            )),
        )
    } else if let Some((cur_ver, _)) = current {
        let cur_semver = semver::Version::parse(cur_ver).map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!(
                    "invalid local version '{cur_ver}' for plugin '{}'",
                    entry.id
                ),
            )
            .with_retryable(false)
        })?;
        if remote_ver > cur_semver {
            (PluginUpdateStatus::UpdateAvailable, None)
        } else {
            (PluginUpdateStatus::UpToDate, None)
        }
    } else {
        (PluginUpdateStatus::NewOfficialAvailable, None)
    };

    Ok(PluginUpdateItem {
        id: entry.id.clone(),
        name: entry.name.clone(),
        status,
        current_version: current.map(|(v, _)| v.clone()),
        current_source: current.map(|(_, s)| *s),
        remote_version: entry.version.clone(),
        api_version: entry.api_version,
        min_core_version: entry.min_core_version.clone(),
        zip_size_bytes: entry.zip_size_bytes,
        zip_sha256: entry.zip_sha256.clone(),
        plugin_js_sha256: entry.plugin_js_sha256.clone(),
        reason,
    })
}

fn failed_plugin_view(
    id: &str,
    source: PluginSource,
    err_msg: String,
    builtin_version: Option<String>,
) -> PluginView {
    PluginView {
        id: id.to_string(),
        name: id.to_string(),
        version: "0.0.0".to_string(),
        api_version: API_VERSION,
        source,
        enabled: false,
        can_rollback: false,
        prev_version: None,
        auth_methods: Vec::new(),
        allowed_domains: Vec::new(),
        allowed_auth_domains: Vec::new(),
        credential_binding: Default::default(),
        capabilities: Vec::new(),
        sha256: String::new(),
        builtin_version,
        last_error: Some(err_msg),
    }
}
