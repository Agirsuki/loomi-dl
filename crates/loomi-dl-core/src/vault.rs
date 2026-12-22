use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::db::StateDb;
use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::fs_util::atomic_write_file;
use crate::models::{
    AccountCredentials, HostPrimitives, MAX_KV_BYTES, PluginAccountContext, ProxyConfig,
};

const VAULT_MAGIC: &[u8; 5] = b"LDLV1";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const MASTER_KEY_DERIVE_CONTEXT: &str = "loomi-dl vault master key v1";
const VAULT_FILE_NAME: &str = "accounts.vault";
const DPAPI_KEY_FILE_NAME: &str = "vault.key.dpapi";

/// Wrapper around the 32-byte vault master key that zeroes memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct MasterKey([u8; KEY_LEN]);

/// Selects how the vault obtains its 32-byte master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultMasterKeySource {
    /// Checks `LOOMI_DL_MASTER_KEY` first, then falls back to OS hardware protector.
    Auto,
    /// Requires `LOOMI_DL_MASTER_KEY`; fails closed with `VAULT_UNAVAILABLE_OR_CORRUPT(15)` if unset.
    EnvOnly,
    /// Simulates an environment with neither hardware vault nor master key (always fails closed with 15).
    DisabledForTest,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultAccountEntry {
    credentials: Option<AccountCredentials>,
    #[serde(default)]
    kv: BTreeMap<String, String>,
}

impl Zeroize for VaultAccountEntry {
    fn zeroize(&mut self) {
        self.credentials.zeroize();
        for (mut k, mut v) in std::mem::take(&mut self.kv) {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl Drop for VaultAccountEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultData {
    /// Keyed by `"{provider_id}:{account_id}"`.
    entries: BTreeMap<String, VaultAccountEntry>,
}

impl Zeroize for VaultData {
    fn zeroize(&mut self) {
        for (mut k, mut v) in std::mem::take(&mut self.entries) {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl Drop for VaultData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Hardware-encrypted multi-account credential and KV vault (`<data_dir>/accounts.vault`).
/// Fails closed with `VAULT_UNAVAILABLE_OR_CORRUPT(15)` when no protector or master key exists
/// or when ciphertext integrity verification fails.
pub struct AccountVault {
    path: PathBuf,
    master_key: MasterKey,
    data: Mutex<VaultData>,
}

impl AccountVault {
    pub fn open(data_dir: &Path) -> LoomiResult<Self> {
        Self::open_with_source(data_dir, VaultMasterKeySource::Auto)
    }

    pub fn open_with_source(data_dir: &Path, source: VaultMasterKeySource) -> LoomiResult<Self> {
        let master_key = resolve_master_key(data_dir, source)?;
        let path = data_dir.join(VAULT_FILE_NAME);
        let data = if path.exists() {
            let raw = std::fs::read(&path).map_err(|err| {
                LoomiError::new(
                    ErrorCode::VaultUnavailableOrCorrupt,
                    format!("cannot read accounts.vault: {err}"),
                )
            })?;
            let mut plaintext = decrypt_blob(&master_key, &raw)?;
            let parsed = serde_json::from_slice::<VaultData>(&plaintext).map_err(|err| {
                plaintext.zeroize();
                LoomiError::new(
                    ErrorCode::VaultUnavailableOrCorrupt,
                    format!("accounts.vault payload corrupt: {err}"),
                )
            })?;
            plaintext.zeroize();
            parsed
        } else {
            VaultData::default()
        };

        Ok(Self {
            path,
            master_key,
            data: Mutex::new(data),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_credentials(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<Option<AccountCredentials>> {
        let guard = self.lock_data()?;
        Ok(guard
            .entries
            .get(&entry_key(provider_id, account_id))
            .and_then(|e| e.credentials.clone()))
    }

    pub fn set_credentials(
        &self,
        provider_id: &str,
        account_id: &str,
        creds: AccountCredentials,
    ) -> LoomiResult<()> {
        self.store_credentials(provider_id, account_id, None, creds)
            .map(|_| ())
    }

    /// With an expected snapshot, a missing or rotated account is never recreated
    /// or overwritten. Comparison, persistence and rollback share the same lock.
    pub(crate) fn store_credentials(
        &self,
        provider_id: &str,
        account_id: &str,
        expected: Option<&AccountCredentials>,
        creds: AccountCredentials,
    ) -> LoomiResult<bool> {
        let mut guard = self.lock_data()?;
        let key = entry_key(provider_id, account_id);
        if expected.is_some()
            && guard
                .entries
                .get(&key)
                .and_then(|entry| entry.credentials.as_ref())
                != expected
        {
            return Ok(false);
        }
        let existed = guard.entries.contains_key(&key);
        let slot = guard.entries.entry(key.clone()).or_default();
        let mut prev = slot.credentials.replace(creds);
        if let Err(err) = self.persist_locked(&guard) {
            if let Some(s) = guard.entries.get_mut(&key) {
                s.credentials = prev;
                if !existed && s.credentials.is_none() && s.kv.is_empty() {
                    guard.entries.remove(&key);
                }
            }
            return Err(err);
        }
        prev.zeroize();
        Ok(true)
    }

    pub fn remove_account(&self, provider_id: &str, account_id: &str) -> LoomiResult<()> {
        let mut guard = self.lock_data()?;
        let key = entry_key(provider_id, account_id);
        let mut removed = guard.entries.remove(&key);
        if let Err(err) = self.persist_locked(&guard) {
            if let Some(entry) = removed.take() {
                guard.entries.insert(key, entry);
            }
            return Err(err);
        }
        removed.zeroize();
        Ok(())
    }

    pub fn kv_get(
        &self,
        provider_id: &str,
        account_id: &str,
        key: &str,
    ) -> LoomiResult<Option<String>> {
        let guard = self.lock_data()?;
        Ok(guard
            .entries
            .get(&entry_key(provider_id, account_id))
            .and_then(|e| e.kv.get(key).cloned()))
    }

    /// Writes a per-account encrypted KV entry, enforcing the `64 KiB` per-account total limit.
    pub fn kv_set(
        &self,
        provider_id: &str,
        account_id: &str,
        key: &str,
        val: &str,
    ) -> LoomiResult<()> {
        if key.is_empty() {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                "vault kv key must not be empty",
            ));
        }
        // Fast-reject obviously oversized inputs before locking or serializing.
        if key.len().saturating_add(val.len()).saturating_add(4) > MAX_KV_BYTES {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("account kv store exceeds {MAX_KV_BYTES} byte limit"),
            ));
        }
        let mut guard = self.lock_data()?;
        let key_id = entry_key(provider_id, account_id);
        let existed = guard.entries.contains_key(&key_id);
        let current_bytes: usize = guard
            .entries
            .get(&key_id)
            .map(|slot| {
                slot.kv
                    .iter()
                    .filter(|(k, _)| k.as_str() != key)
                    .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(6))
                    .sum()
            })
            .unwrap_or(0);
        if current_bytes
            .saturating_add(key.len())
            .saturating_add(val.len())
            .saturating_add(6)
            > MAX_KV_BYTES
        {
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("account kv store exceeds {MAX_KV_BYTES} byte limit"),
            ));
        }
        let slot = guard.entries.entry(key_id.clone()).or_default();
        let mut prev = slot.kv.insert(key.to_string(), val.to_string());
        let serialized_len = serde_json::to_vec(&slot.kv)
            .map(|b| b.len())
            .unwrap_or(MAX_KV_BYTES + 1);
        if serialized_len > MAX_KV_BYTES {
            // Roll back the oversized mutation so stored state remains valid.
            if let Some(old_val) = prev.take() {
                slot.kv.insert(key.to_string(), old_val);
            } else {
                slot.kv.remove(key);
            }
            if !existed && slot.credentials.is_none() && slot.kv.is_empty() {
                guard.entries.remove(&key_id);
            }
            return Err(LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("account kv store exceeds {MAX_KV_BYTES} byte limit"),
            ));
        }
        if let Err(err) = self.persist_locked(&guard) {
            if let Some(s) = guard.entries.get_mut(&key_id) {
                if let Some(old_val) = prev.take() {
                    s.kv.insert(key.to_string(), old_val);
                } else {
                    s.kv.remove(key);
                }
                if !existed && s.credentials.is_none() && s.kv.is_empty() {
                    guard.entries.remove(&key_id);
                }
            }
            return Err(err);
        }
        prev.zeroize();
        Ok(())
    }

    /// Atomically moves non-conflicting `{provider_id}:__default__` KV entries into
    /// `{provider_id}:{account_id}` and clears `{provider_id}:__default__` KV (removing
    /// the slot if it holds no credentials) so subsequent accounts never inherit stale state.
    pub fn migrate_kv_default_to_account(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<usize> {
        if account_id.is_empty() || account_id == "__default__" {
            return Ok(0);
        }
        let mut guard = self.lock_data()?;
        let src_key = entry_key(provider_id, "__default__");
        let Some(mut src_kv_snapshot) = guard
            .entries
            .get(&src_key)
            .filter(|e| !e.kv.is_empty())
            .map(|e| e.kv.clone())
        else {
            return Ok(0);
        };

        let dst_key = entry_key(provider_id, account_id);
        let dst_existed = guard.entries.contains_key(&dst_key);
        let mut prev_dst_kv = guard.entries.get(&dst_key).map(|e| e.kv.clone());
        let mut copied = 0usize;
        {
            let dst = guard.entries.entry(dst_key.clone()).or_default();
            for (k, v) in &src_kv_snapshot {
                if !dst.kv.contains_key(k) {
                    dst.kv.insert(k.clone(), v.clone());
                    copied += 1;
                }
            }
            if copied > 0 {
                let serialized_len = serde_json::to_vec(&dst.kv)
                    .map(|b| b.len())
                    .unwrap_or(MAX_KV_BYTES + 1);
                if serialized_len > MAX_KV_BYTES {
                    if let Some(old) = prev_dst_kv.take() {
                        dst.kv = old;
                    } else {
                        dst.kv.clear();
                    }
                    if !dst_existed && dst.credentials.is_none() && dst.kv.is_empty() {
                        guard.entries.remove(&dst_key);
                    }
                    zeroize_kv_map(&mut src_kv_snapshot);
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        format!("account kv store exceeds {MAX_KV_BYTES} byte limit"),
                    ));
                }
            } else if !dst_existed && dst.credentials.is_none() && dst.kv.is_empty() {
                guard.entries.remove(&dst_key);
            }
        }

        // Clear src KV (or drop the entry when it holds no credentials) in the same persist commit.
        let src_had_creds = guard
            .entries
            .get(&src_key)
            .is_some_and(|e| e.credentials.is_some());
        let mut removed_src_entry = None;
        if src_had_creds {
            if let Some(src) = guard.entries.get_mut(&src_key) {
                zeroize_kv_map(&mut src.kv);
            }
        } else {
            removed_src_entry = guard.entries.remove(&src_key);
        }

        if let Err(err) = self.persist_locked(&guard) {
            if let Some(dst) = guard.entries.get_mut(&dst_key) {
                if let Some(old) = prev_dst_kv.take() {
                    dst.kv = old;
                } else {
                    dst.kv.clear();
                }
                if !dst_existed && dst.credentials.is_none() && dst.kv.is_empty() {
                    guard.entries.remove(&dst_key);
                }
            }
            if src_had_creds {
                if let Some(src) = guard.entries.get_mut(&src_key) {
                    src.kv = src_kv_snapshot;
                }
            } else if let Some(entry) = removed_src_entry {
                guard.entries.insert(src_key, entry);
                zeroize_kv_map(&mut src_kv_snapshot);
            } else {
                zeroize_kv_map(&mut src_kv_snapshot);
            }
            return Err(err);
        }
        if let Some(ref mut old) = prev_dst_kv {
            zeroize_kv_map(old);
        }
        if let Some(mut entry) = removed_src_entry {
            entry.zeroize();
        }
        zeroize_kv_map(&mut src_kv_snapshot);
        Ok(copied)
    }

    /// Encrypts an arbitrary secret string (e.g. task `accessCode` or `request_headers`) for SQLite BLOB storage.
    pub fn encrypt_secret(&self, plaintext: &str) -> LoomiResult<Vec<u8>> {
        encrypt_blob(&self.master_key, plaintext.as_bytes())
    }

    /// Decrypts a secret BLOB previously created with `encrypt_secret`.
    pub fn decrypt_secret(&self, blob: &[u8]) -> LoomiResult<String> {
        let mut bytes = decrypt_blob(&self.master_key, blob)?;
        let text = String::from_utf8(bytes.clone()).map_err(|_| {
            bytes.zeroize();
            LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                "decrypted secret is not valid UTF-8",
            )
        })?;
        bytes.zeroize();
        Ok(text)
    }

    fn lock_data(&self) -> LoomiResult<std::sync::MutexGuard<'_, VaultData>> {
        self.data.lock().map_err(|_| {
            LoomiError::new(ErrorCode::VaultUnavailableOrCorrupt, "vault mutex poisoned")
        })
    }

    fn persist_locked(&self, data: &VaultData) -> LoomiResult<()> {
        let mut json = serde_json::to_vec(data).map_err(|err| {
            LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                format!("vault serialization failed: {err}"),
            )
        })?;
        let blob = encrypt_blob(&self.master_key, &json)?;
        json.zeroize();
        atomic_write_file(&self.path, &blob)
    }
}

fn entry_key(provider_id: &str, account_id: &str) -> String {
    format!("{provider_id}:{account_id}")
}

fn zeroize_kv_map(map: &mut BTreeMap<String, String>) {
    for (mut k, mut v) in std::mem::take(map) {
        k.zeroize();
        v.zeroize();
    }
}

fn encrypt_blob(master_key: &MasterKey, plaintext: &[u8]) -> LoomiResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(&master_key.0).map_err(|_| {
        LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "invalid AES-256-GCM key length",
        )
    })?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&nonce, b"", buffer.as_mut_slice().into())
        .map_err(|_| {
            buffer.zeroize();
            LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                "AES-256-GCM encryption failed",
            )
        })?;
    let mut out = Vec::with_capacity(VAULT_MAGIC.len() + NONCE_LEN + buffer.len() + tag.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&buffer);
    out.extend_from_slice(&tag);
    buffer.zeroize();
    Ok(out)
}

fn decrypt_blob(master_key: &MasterKey, blob: &[u8]) -> LoomiResult<Vec<u8>> {
    const TAG_LEN: usize = 16;
    if blob.len() < VAULT_MAGIC.len() + NONCE_LEN + TAG_LEN
        || &blob[..VAULT_MAGIC.len()] != VAULT_MAGIC
    {
        return Err(LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "invalid or corrupted vault envelope",
        ));
    }
    let nonce_start = VAULT_MAGIC.len();
    let ct_start = nonce_start + NONCE_LEN;
    let tag_start = blob.len() - TAG_LEN;

    let cipher = Aes256Gcm::new_from_slice(&master_key.0).map_err(|_| {
        LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "invalid AES-256-GCM key length",
        )
    })?;
    let nonce_arr: [u8; NONCE_LEN] = blob[nonce_start..ct_start].try_into().map_err(|_| {
        LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "invalid vault nonce length",
        )
    })?;
    let tag_arr: [u8; TAG_LEN] = blob[tag_start..].try_into().map_err(|_| {
        LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "invalid vault tag length",
        )
    })?;
    let nonce = Nonce::from(nonce_arr);
    let tag = aes_gcm::Tag::from(tag_arr);
    let mut buf = blob[ct_start..tag_start].to_vec();
    if cipher
        .decrypt_inout_detached(&nonce, b"", buf.as_mut_slice().into(), &tag)
        .is_err()
    {
        buf.zeroize();
        return Err(LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "vault decryption failed (wrong key or tampered ciphertext)",
        ));
    }
    Ok(buf)
}

fn resolve_master_key(data_dir: &Path, source: VaultMasterKeySource) -> LoomiResult<MasterKey> {
    if matches!(source, VaultMasterKeySource::DisabledForTest) {
        return Err(LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "no OS hardware keyring or LOOMI_DL_MASTER_KEY configured; plaintext fallback disabled",
        ));
    }
    if let Ok(env_key) = std::env::var("LOOMI_DL_MASTER_KEY")
        && !env_key.is_empty()
    {
        let mut derived = blake3::derive_key(MASTER_KEY_DERIVE_CONTEXT, env_key.as_bytes());
        let key = MasterKey(derived);
        derived.zeroize();
        return Ok(key);
    }
    if matches!(source, VaultMasterKeySource::EnvOnly) {
        return Err(LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "LOOMI_DL_MASTER_KEY is required in EnvOnly mode",
        ));
    }
    load_or_create_platform_key(data_dir)
}

#[cfg(windows)]
fn load_or_create_platform_key(data_dir: &Path) -> LoomiResult<MasterKey> {
    let key_path = data_dir.join(DPAPI_KEY_FILE_NAME);
    if key_path.exists() {
        let encrypted = std::fs::read(&key_path).map_err(|err| {
            LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                format!("cannot read DPAPI key file: {err}"),
            )
        })?;
        let mut raw = dpapi_unprotect(&encrypted)?;
        if raw.len() != KEY_LEN {
            raw.zeroize();
            return Err(LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                "unprotected DPAPI master key has invalid length",
            ));
        }
        let mut arr = [0u8; KEY_LEN];
        arr.copy_from_slice(&raw);
        raw.zeroize();
        return Ok(MasterKey(arr));
    }

    // Never silently replace a missing DPAPI key when an encrypted vault already exists.
    if data_dir.join(VAULT_FILE_NAME).exists() {
        return Err(LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "vault.key.dpapi is missing while accounts.vault exists; refusing to overwrite key",
        ));
    }

    let mut arr = [0u8; KEY_LEN];
    rand::rng().fill(&mut arr);
    let protected = dpapi_protect(&arr)?;
    atomic_write_file(&key_path, &protected).map_err(|err| {
        arr.zeroize();
        LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            format!("cannot persist DPAPI key file: {}", err.message),
        )
    })?;
    Ok(MasterKey(arr))
}

#[cfg(windows)]
fn dpapi_protect(plaintext: &[u8]) -> LoomiResult<Vec<u8>> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        let ok = CryptProtectData(
            &input,
            windows::core::PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok.is_err() {
            return Err(LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                "Windows DPAPI CryptProtectData failed",
            ));
        }
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let bytes = slice.to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(bytes)
    }
}

#[cfg(windows)]
fn dpapi_unprotect(ciphertext: &[u8]) -> LoomiResult<Vec<u8>> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| {
            LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                "Windows DPAPI CryptUnprotectData failed",
            )
        })?;
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let bytes = slice.to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(bytes)
    }
}

#[cfg(not(windows))]
fn load_or_create_platform_key(data_dir: &Path) -> LoomiResult<MasterKey> {
    use base64::Engine;
    let dir_hash = blake3::hash(data_dir.to_string_lossy().as_bytes());
    // Use the full 256-bit BLAKE3 hex digest to avoid cross-directory collisions.
    let user = format!("vault-key-{}", dir_hash.to_hex());
    let vault_exists = data_dir.join(VAULT_FILE_NAME).exists();
    // Run blocking OS keyring IPC on a dedicated OS thread so async runtimes never stall.
    std::thread::spawn(move || {
        let entry = keyring::Entry::new("loomi-dl", &user).map_err(|err| {
            LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                format!("OS keyring unavailable: {err}"),
            )
        })?;
        match entry.get_password() {
            Ok(b64) => {
                let mut raw = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| {
                        LoomiError::new(
                            ErrorCode::VaultUnavailableOrCorrupt,
                            "OS keyring master key corrupted",
                        )
                    })?;
                if raw.len() != KEY_LEN {
                    raw.zeroize();
                    return Err(LoomiError::new(
                        ErrorCode::VaultUnavailableOrCorrupt,
                        "OS keyring master key invalid length",
                    ));
                }
                let mut arr = [0u8; KEY_LEN];
                arr.copy_from_slice(&raw);
                raw.zeroize();
                Ok(MasterKey(arr))
            }
            Err(keyring::Error::NoEntry) => {
                if vault_exists {
                    return Err(LoomiError::new(
                        ErrorCode::VaultUnavailableOrCorrupt,
                        "OS keyring master key missing while accounts.vault exists; refusing to overwrite key",
                    ));
                }
                let mut arr = [0u8; KEY_LEN];
                rand::rng().fill(&mut arr);
                let b64 = base64::engine::general_purpose::STANDARD.encode(arr);
                entry.set_password(&b64).map_err(|err| {
                    arr.zeroize();
                    LoomiError::new(
                        ErrorCode::VaultUnavailableOrCorrupt,
                        format!("cannot store master key in OS keyring: {err}"),
                    )
                })?;
                Ok(MasterKey(arr))
            }
            Err(err) => Err(LoomiError::new(
                ErrorCode::VaultUnavailableOrCorrupt,
                format!("OS keyring read failed: {err}"),
            )),
        }
    })
    .join()
    .map_err(|_| {
        LoomiError::new(
            ErrorCode::VaultUnavailableOrCorrupt,
            "OS keyring worker thread panicked",
        )
    })?
}

/// Concrete `HostPrimitives` implementation bridging plugin sandboxes to `AccountVault`,
/// `StateDb`, SSRF loopback flag, and the live shared `ProxyConfig`.
pub struct CoreHostPrimitives {
    vault: Arc<AccountVault>,
    db: Arc<StateDb>,
    allow_loopback_downloads: bool,
    proxy: Arc<RwLock<ProxyConfig>>,
}

impl CoreHostPrimitives {
    pub fn new(
        vault: Arc<AccountVault>,
        db: Arc<StateDb>,
        allow_loopback_downloads: bool,
        proxy: Arc<RwLock<ProxyConfig>>,
    ) -> Self {
        Self {
            vault,
            db,
            allow_loopback_downloads,
            proxy,
        }
    }
}

#[async_trait]
impl HostPrimitives for CoreHostPrimitives {
    async fn get_account_credentials(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<Option<AccountCredentials>> {
        if let Some(record) = self.db.get_account(account_id)?
            && record.provider_id != provider_id
        {
            return Ok(None);
        }
        self.vault.get_credentials(provider_id, account_id)
    }

    fn rotate_account_cookies(
        &self,
        provider_id: &str,
        account_id: &str,
        expected: &AccountCredentials,
        mut cookies: zeroize::Zeroizing<String>,
    ) -> LoomiResult<()> {
        let mut updated = expected.clone();
        let Some(old) = updated.cookies.as_mut() else {
            return Ok(());
        };
        std::mem::swap(old, &mut *cookies);
        self.vault
            .store_credentials(provider_id, account_id, Some(expected), updated)?;
        Ok(())
    }

    async fn get_account_context(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> LoomiResult<PluginAccountContext> {
        if account_id.is_empty() {
            return Ok(PluginAccountContext {
                account_id: None,
                provider_id: provider_id.to_string(),
                has_credentials: false,
                expires_at: None,
                public_meta: serde_json::json!({}),
            });
        }
        let record = self
            .db
            .get_account(account_id)?
            .filter(|r| r.provider_id == provider_id);
        let Some(record) = record else {
            return Ok(PluginAccountContext {
                account_id: Some(account_id.to_string()),
                provider_id: provider_id.to_string(),
                has_credentials: false,
                expires_at: None,
                public_meta: serde_json::json!({}),
            });
        };
        let creds = self.vault.get_credentials(provider_id, account_id)?;
        let public_meta = match record.profile {
            Some(profile) => serde_json::json!({
                "uid": profile.uid,
                "vipSummary": profile.vip_summary,
                "isVip": profile.is_vip,
                "spaceFreeBytes": profile.space_free_bytes,
                "spaceTotalBytes": profile.space_total_bytes,
            }),
            None => serde_json::json!({}),
        };
        Ok(PluginAccountContext {
            account_id: Some(account_id.to_string()),
            provider_id: provider_id.to_string(),
            has_credentials: creds.is_some(),
            expires_at: creds.as_ref().and_then(|c| c.expires_at),
            public_meta,
        })
    }

    async fn kv_get(
        &self,
        provider_id: &str,
        account_id: &str,
        key: &str,
    ) -> LoomiResult<Option<String>> {
        self.vault.kv_get(provider_id, account_id, key)
    }

    async fn kv_set(
        &self,
        provider_id: &str,
        account_id: &str,
        key: &str,
        val: &str,
    ) -> LoomiResult<()> {
        self.vault.kv_set(provider_id, account_id, key, val)
    }

    fn allow_loopback_downloads(&self) -> bool {
        self.allow_loopback_downloads
    }

    fn proxy_config(&self) -> ProxyConfig {
        self.proxy.read().map(|g| g.clone()).unwrap_or_default()
    }
}
