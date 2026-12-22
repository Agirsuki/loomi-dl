use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::{Aes128, Aes256};
use base64::Engine;
use cbc::{Decryptor as CbcDec, Encryptor as CbcEnc};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
pub use loomi_dl_core::http_engine::merge_cookies_managed_priority;
use loomi_dl_core::models::{
    AccountCredentials, CredentialBindingMode, HostPrimitives, ProxyConfig, ProxyMode,
};
use loomi_dl_core::ssrf::validate_url_and_dns_with_timeout;
use loomi_dl_core::{ErrorCode, LoomiError, LoomiResult};
use md5::{Digest as Md5Digest, Md5};
use reqwest::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue, LOCATION, SET_COOKIE,
};
use rquickjs::function::Async;
use rquickjs::{Ctx, Function, Object, Persistent};
use sha1::Sha1;
use sha2::Sha256;
use url::Url;

use crate::manifest::PluginManifest;

const MAX_PLUGIN_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_PLUGIN_REDIRECTS: usize = 10;
const HTTP_DEADLINE_RESERVE: Duration = Duration::from_millis(50);
const MAX_HOST_SLEEP_MS: u64 = 15_000;
const MAX_RANDOM_HEX_BYTES: usize = 64;

fn base64_decode_utf8_or_gb18030(b64: &str) -> String {
    let mut normalized: String = b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if normalized.is_empty() || normalized.len() % 4 == 1 {
        return String::new();
    }
    let pad = (4 - normalized.len() % 4) % 4;
    if pad > 0 {
        normalized.push_str(&"=".repeat(pad));
    }
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(normalized.as_bytes()) else {
        return String::new();
    };
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            // Alipan QR login returns GB18030-encoded JSON in bizExt for non-ASCII nicknames.
            // Reject lossy decodes rather than fabricating replacement characters.
            let raw_bytes = err.into_bytes();
            let (decoded, had_errors) =
                encoding_rs::GB18030.decode_without_bom_handling(&raw_bytes);
            if had_errors {
                String::new()
            } else {
                decoded.into_owned()
            }
        }
    }
}

/// Per-invocation execution context shared with `host.*` JS functions.
#[derive(Clone, Debug)]
pub struct HostCallError {
    pub code: ErrorCode,
    pub message: String,
    pub host_http_timeout: bool,
}

/// Token-keyed registry storing real Rust-side host errors for the active hook invocation.
#[derive(Default)]
pub struct HostErrorRegistry {
    next_id: u64,
    entries: HashMap<u64, HostCallError>,
}

impl HostErrorRegistry {
    pub fn record(&mut self, err: HostCallError) -> u64 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.entries.insert(id, err);
        id
    }

    pub fn take(&mut self, id: u64) -> Option<HostCallError> {
        self.entries.remove(&id)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Side channel for trusted HTTP headers only. It never crosses the JS boundary.
#[derive(Clone, Default)]
pub struct CookieRotation(
    Arc<std::sync::Mutex<Option<(AccountCredentials, zeroize::Zeroizing<String>)>>>,
);

impl CookieRotation {
    fn observe(&self, credentials: &AccountCredentials, raw: &str) {
        let Some(old) = credentials.cookies.as_deref() else {
            return;
        };
        let Some((name, value)) = raw
            .split(';')
            .next()
            .and_then(|pair| pair.trim().split_once('='))
        else {
            return;
        };
        if value.trim().is_empty()
            || !old.split(';').any(|pair| {
                pair.trim()
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name.trim()))
            })
        {
            return;
        }
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (snapshot, updates) = guard
            .get_or_insert_with(|| (credentials.clone(), zeroize::Zeroizing::new(old.to_owned())));
        if snapshot == credentials {
            *updates = zeroize::Zeroizing::new(merge_cookies_managed_priority(
                raw.split(';').next().unwrap_or_default(),
                Some(updates),
            ));
        }
    }

    pub fn take_if_valid(
        &self,
        result: &LoomiResult<serde_json::Value>,
    ) -> Option<(AccountCredentials, zeroize::Zeroizing<String>)> {
        if !result.as_ref().is_ok_and(|v| v["valid"] == true) {
            return None;
        }
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

#[derive(Clone)]
pub struct HookCallContext {
    pub manifest: Arc<PluginManifest>,
    pub primitives: Arc<dyn HostPrimitives>,
    pub account_id: Option<String>,
    pub hook_name: String,
    pub is_auth_hook: bool,
    pub allow_refresh_token_inject: bool,
    pub deadline: Instant,
    pub host_errors: Arc<tokio::sync::Mutex<HostErrorRegistry>>,
    pub call_seq: u64,
    pub caller_cancelled: Arc<std::sync::atomic::AtomicBool>,
    pub cookie_rotation: Option<CookieRotation>,
    pub bound_access_token: Option<zeroize::Zeroizing<String>>,
    pub cancel_rx: tokio::sync::watch::Receiver<bool>,
}

fn signing_key(raw: String) -> Option<k256::ecdsa::SigningKey> {
    let raw = zeroize::Zeroizing::new(raw);
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(raw.trim().as_bytes(), &mut *bytes).ok()?;
    k256::ecdsa::SigningKey::from_slice(&*bytes).ok()
}

// The child runtime never receives any outer JS value, host function or module loader.
fn eval_pure(
    script: &str,
    expr: &str,
    globals_json: &str,
    call: &HookCallContext,
) -> Result<String, &'static str> {
    use std::sync::atomic::AtomicBool;
    const MAX_SCRIPT: usize = 256 * 1024;
    // Keep serialized globals within one script's budget before allocating a JSON tree.
    const MAX_GLOBALS: usize = MAX_SCRIPT;
    const MAX_EXPRESSION: usize = 4096;
    const MAX_HEAP: usize = 4 * 1024 * 1024;
    const MAX_DURATION: Duration = Duration::from_secs(2);
    const INVALID: &str = "INVALID_ARGUMENT";
    fn valid_depth(value: &serde_json::Value, depth: usize) -> bool {
        match value {
            serde_json::Value::Array(a) => {
                depth <= 16 && a.iter().all(|v| valid_depth(v, depth + 1))
            }
            serde_json::Value::Object(o) => {
                depth <= 16 && o.values().all(|v| valid_depth(v, depth + 1))
            }
            _ => true,
        }
    }
    const MAX_INPUT: usize = MAX_SCRIPT + MAX_EXPRESSION + MAX_GLOBALS;
    if script.len() + expr.len() + globals_json.len() > MAX_INPUT
        || globals_json.len() > MAX_GLOBALS
        || script.len() > MAX_SCRIPT
        || script.trim().is_empty()
        || expr.len() > MAX_EXPRESSION
        || expr.trim().is_empty()
    {
        return Err(INVALID);
    }
    let globals: serde_json::Value = serde_json::from_str(globals_json).map_err(|_| INVALID)?;
    if !globals.is_object() || !valid_depth(&globals, 1) {
        return Err(INVALID);
    }
    let oom = Arc::new(AtomicBool::new(false));
    let deadline = call.deadline.min(Instant::now() + MAX_DURATION);
    let cancel = call.caller_cancelled.clone();
    let runtime = rquickjs::Runtime::new_with_alloc(crate::sandbox::TrackedAllocator::new(
        MAX_HEAP,
        oom.clone(),
    ))
    .map_err(|_| "PLUGIN_OOM")?;
    runtime.set_interrupt_handler(Some(Box::new(move || {
        cancel.load(Ordering::Acquire) || Instant::now() >= deadline
    })));
    let result = rquickjs::Context::full(&runtime).and_then(|context| {
        context.with(|ctx| {
            if let serde_json::Value::Object(map) = &globals {
                for (key, value) in map {
                    ctx.globals()
                        .set(key.as_str(), ctx.json_parse(value.to_string())?)?;
                }
            }
            ctx.eval::<(), _>(script)?;
            let value = ctx.eval::<rquickjs::Value, _>(format!("({expr}\n)"))?;
            Ok(ctx
                .json_stringify(value)?
                .map(|s| s.to_string())
                .transpose()?
                .unwrap_or_else(|| "null".into()))
        })
    });
    if Instant::now() >= deadline || call.caller_cancelled.load(Ordering::Acquire) {
        Err("PLUGIN_TIMEOUT")
    } else if oom.load(Ordering::Acquire) {
        Err("PLUGIN_OOM")
    } else {
        result.map_err(|_| "EVAL_ERROR")
    }
}

/// Installs `globalThis.host = { http, crypto, account, kv }` into the QuickJS context.
/// Each async host binding captures `HookCallContext` synchronously from `current_call`
/// when JS invokes it and validates `active_call_seq` + `cancel_rx` across awaits so
/// residual microtasks or Futures can never access a subsequent invocation's context.
pub fn install_host_global<'js>(
    ctx: &Ctx<'js>,
    current_call: Arc<std::sync::Mutex<Option<HookCallContext>>>,
    active_call_seq: Arc<AtomicU64>,
) -> rquickjs::Result<Persistent<Function<'static>>> {
    let globals = ctx.globals();
    let host_obj = Object::new(ctx.clone())?;

    // host.http(req) -> Promise<{ status, url, headers, setCookies, bodyText?, bodyBase64? }>
    let http_slot = current_call.clone();
    let http_seq = active_call_seq.clone();
    let http_fn = Function::new(
        ctx.clone(),
        Async(move |req_json: String| {
            // Capture synchronously on the JS call frame before entering `async move`.
            let captured_call = capture_call(&http_slot);
            let seq = http_seq.clone();
            async move {
                let Some(call_ctx) = captured_call else {
                    return stale_call_err_envelope_http();
                };
                if !is_call_active(&seq, &call_ctx) {
                    return stale_call_err_envelope_http();
                }
                let mut cancel_rx = call_ctx.cancel_rx.clone();
                let outcome = tokio::select! {
                    biased;
                    _ = wait_call_cancelled(&mut cancel_rx) => return stale_call_err_envelope_http(),
                    res = execute_host_http(&call_ctx, &seq, &req_json) => res,
                };
                match outcome {
                    Ok(json) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope_http();
                        }
                        json
                    }
                    Err(err) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope_http();
                        }
                        let timeout = err.code == ErrorCode::PluginTimeout;
                        let Some(err_id) = record_host_error_if_active(
                            &call_ctx.host_errors,
                            &seq,
                            &call_ctx,
                            err.code,
                            &err.message,
                            timeout,
                        )
                        .await
                        else {
                            return stale_call_err_envelope_http();
                        };
                        err_envelope_http(err_id, err.code, &err.message, timeout)
                    }
                }
            }
        }),
    )?;
    // Expose thin JS wrapper so plugins call `host.http(object)` and receive parsed object / throw Error.
    host_obj.set("__httpRaw", http_fn)?;

    // host.sleep(ms) -> Promise<void> (clamped to 0..=15s and bounded by call deadline/cancel)
    let sleep_slot = current_call.clone();
    let sleep_seq = active_call_seq.clone();
    let sleep_fn = Function::new(
        ctx.clone(),
        Async(move |ms: f64| {
            let captured_call = capture_call(&sleep_slot);
            let seq = sleep_seq.clone();
            async move {
                let Some(call_ctx) = captured_call else {
                    return stale_call_err_envelope();
                };
                if !is_call_active(&seq, &call_ctx) {
                    return stale_call_err_envelope();
                }
                let capped_ms = if !ms.is_finite() || ms <= 0.0 {
                    0u64
                } else {
                    ms.min(MAX_HOST_SLEEP_MS as f64) as u64
                };
                let requested = Duration::from_millis(capped_ms);
                let remaining = call_ctx.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let Some(err_id) = record_host_error_if_active(
                        &call_ctx.host_errors,
                        &seq,
                        &call_ctx,
                        ErrorCode::PluginTimeout,
                        "plugin hook execution deadline exceeded during host.sleep",
                        false,
                    )
                    .await
                    else {
                        return stale_call_err_envelope();
                    };
                    return err_envelope(
                        err_id,
                        ErrorCode::PluginTimeout,
                        "plugin hook execution deadline exceeded during host.sleep",
                    );
                }
                let exceeds_deadline = requested > remaining;
                let wait_dur = requested.min(remaining);
                let mut cancel_rx = call_ctx.cancel_rx.clone();
                let outcome = tokio::select! {
                    biased;
                    _ = wait_call_cancelled(&mut cancel_rx) => return stale_call_err_envelope(),
                    _ = tokio::time::sleep(wait_dur) => if exceeds_deadline { Err(()) } else { Ok(()) },
                };
                if !is_call_active(&seq, &call_ctx) {
                    return stale_call_err_envelope();
                }
                if outcome.is_err() || Instant::now() >= call_ctx.deadline {
                    let Some(err_id) = record_host_error_if_active(
                        &call_ctx.host_errors,
                        &seq,
                        &call_ctx,
                        ErrorCode::PluginTimeout,
                        "plugin hook execution deadline exceeded during host.sleep",
                        false,
                    )
                    .await
                    else {
                        return stale_call_err_envelope();
                    };
                    return err_envelope(
                        err_id,
                        ErrorCode::PluginTimeout,
                        "plugin hook execution deadline exceeded during host.sleep",
                    );
                }
                serde_json::json!({ "ok": true }).to_string()
            }
        }),
    )?;
    host_obj.set("__sleepRaw", sleep_fn)?;

    // host.crypto.*
    let crypto_obj = Object::new(ctx.clone())?;
    crypto_obj.set(
        "md5",
        Function::new(ctx.clone(), |s: String| -> String {
            hex::encode(Md5::digest(s.as_bytes()))
        })?,
    )?;
    crypto_obj.set(
        "sha1",
        Function::new(ctx.clone(), |s: String| -> String {
            hex::encode(Sha1::digest(s.as_bytes()))
        })?,
    )?;
    crypto_obj.set(
        "sha256",
        Function::new(ctx.clone(), |s: String| -> String {
            hex::encode(Sha256::digest(s.as_bytes()))
        })?,
    )?;
    crypto_obj.set(
        "hmacSha256",
        Function::new(ctx.clone(), |key: String, data: String| -> String {
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key.as_bytes()) else {
                return String::new();
            };
            mac.update(data.as_bytes());
            hex::encode(mac.finalize().into_bytes())
        })?,
    )?;
    crypto_obj.set(
        "aesEncrypt",
        Function::new(
            ctx.clone(),
            |key_hex: String, iv_hex: String, data_hex: String| -> String {
                aes_cbc_encrypt_hex(&key_hex, &iv_hex, &data_hex).unwrap_or_default()
            },
        )?,
    )?;
    crypto_obj.set(
        "aesDecrypt",
        Function::new(
            ctx.clone(),
            |key_hex: String, iv_hex: String, data_hex: String| -> String {
                aes_cbc_decrypt_hex(&key_hex, &iv_hex, &data_hex).unwrap_or_default()
            },
        )?,
    )?;
    crypto_obj.set(
        "aes128EcbDecrypt",
        Function::new(ctx.clone(), |key_hex: String, data_hex: String| -> String {
            aes128_ecb_decrypt_hex(&key_hex, &data_hex).unwrap_or_default()
        })?,
    )?;
    crypto_obj.set(
        "base64",
        Function::new(ctx.clone(), |s: String| -> String {
            base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
        })?,
    )?;
    crypto_obj.set(
        "base64Decode",
        Function::new(ctx.clone(), |b64: String| -> String {
            base64_decode_utf8_or_gb18030(&b64)
        })?,
    )?;
    crypto_obj.set(
        "base64DecodeUrlToHex",
        Function::new(ctx.clone(), |b64: String| -> String {
            let normalized = b64.trim().replace('-', "+").replace('_', "/");
            let pad = (4 - normalized.len() % 4) % 4;
            let padded = format!("{normalized}{}", "=".repeat(pad));
            base64::engine::general_purpose::STANDARD
                .decode(padded.as_bytes())
                .map(hex::encode)
                .unwrap_or_default()
        })?,
    )?;
    crypto_obj.set(
        "hexToUtf8",
        Function::new(ctx.clone(), |hex_str: String| -> String {
            hex::decode(hex_str.trim())
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .unwrap_or_default()
        })?,
    )?;
    crypto_obj.set(
        "randomHex",
        Function::new(ctx.clone(), |byte_len: f64| -> String {
            let count = if !byte_len.is_finite() || byte_len < 1.0 {
                1usize
            } else if byte_len > MAX_RANDOM_HEX_BYTES as f64 {
                MAX_RANDOM_HEX_BYTES
            } else {
                byte_len as usize
            };
            // Hash pairs of UUIDv4 CSPRNG values so output bytes have no fixed version/variant bits.
            let mut out = Vec::with_capacity(count);
            while out.len() < count {
                let u1 = uuid::Uuid::new_v4();
                let u2 = uuid::Uuid::new_v4();
                let mut hasher = Sha256::new();
                hasher.update(u1.as_bytes());
                hasher.update(u2.as_bytes());
                out.extend_from_slice(&hasher.finalize());
            }
            out.truncate(count);
            hex::encode(out)
        })?,
    )?;
    crypto_obj.set(
        "__sign",
        Function::new(ctx.clone(), |key: String, message: String| {
            let Some(key) = signing_key(key) else {
                return String::new();
            };
            let (sig, id) = key.sign_prehash_recoverable(&Sha256::digest(message.as_bytes()));
            format!("{}{:02x}", hex::encode(sig.to_bytes()), id.to_byte())
        })?,
    )?;
    crypto_obj.set(
        "__publicKey",
        Function::new(ctx.clone(), |key: String| {
            signing_key(key)
                .map(|k| hex::encode(k.verifying_key().to_sec1_point(false).as_bytes()))
                .unwrap_or_default()
        })?,
    )?;
    let hash_slot = current_call.clone();
    crypto_obj.set(
        "__template",
        Function::new(ctx.clone(), move |template: String| {
            const TOKEN: &str = "${HOST_ACCESS_TOKEN}";
            let template = zeroize::Zeroizing::new(template);
            if !template.contains(TOKEN) {
                return String::new();
            }
            let Some(slot) = hash_slot.lock().ok() else {
                return String::new();
            };
            let Some(token) = slot
                .as_ref()
                .and_then(|c| c.bound_access_token.as_ref())
                .filter(|t| !t.is_empty())
            else {
                return String::new();
            };
            // Stream substitutions to avoid allocating an expanded string containing the secret.
            let mut hash = Sha256::new();
            for (index, part) in template.split(TOKEN).enumerate() {
                if index > 0 {
                    hash.update(token.as_bytes());
                }
                hash.update(part.as_bytes());
            }
            hex::encode(hash.finalize())
        })?,
    )?;
    let eval_slot = current_call.clone();
    host_obj.set(
        "__evalPureRaw",
        Function::new(
            ctx.clone(),
            move |script: String, expression: String, globals: String| {
                let result = capture_call(&eval_slot)
                    .ok_or("INVALID_ARGUMENT")
                    .and_then(|call| eval_pure(&script, &expression, &globals, &call));
                match result {
                    Ok(value) => serde_json::json!({"ok":true,"valueJson":value}),
                    Err(code) => {
                        let message = match code {
                            "INVALID_ARGUMENT" => "invalid evaluation input or size limit exceeded",
                            "PLUGIN_TIMEOUT" => "evaluation cancelled or deadline exceeded",
                            "PLUGIN_OOM" => "evaluation exceeded its memory limit",
                            _ => "script or expression failed to evaluate",
                        };
                        serde_json::json!({"ok":false,"code":code,"error":message})
                    }
                }
                .to_string()
            },
        )?,
    )?;
    host_obj.set("crypto", crypto_obj)?;

    // host.account.getContext()
    let acct_slot = current_call.clone();
    let acct_seq = active_call_seq.clone();
    let get_ctx_fn = Function::new(
        ctx.clone(),
        Async(move || {
            let captured_call = capture_call(&acct_slot);
            let seq = acct_seq.clone();
            async move {
                let Some(call_ctx) = captured_call else {
                    return stale_call_err_envelope();
                };
                if !is_call_active(&seq, &call_ctx) {
                    return stale_call_err_envelope();
                }
                let aid = call_ctx.account_id.as_deref().unwrap_or("");
                let mut cancel_rx = call_ctx.cancel_rx.clone();
                let outcome = tokio::select! {
                    biased;
                    _ = wait_call_cancelled(&mut cancel_rx) => return stale_call_err_envelope(),
                    res = call_ctx.primitives.get_account_context(&call_ctx.manifest.id, aid) => res,
                };
                match outcome {
                    Ok(info) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope();
                        }
                        serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_string())
                    }
                    Err(err) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope();
                        }
                        let Some(err_id) = record_host_error_if_active(
                            &call_ctx.host_errors,
                            &seq,
                            &call_ctx,
                            err.code,
                            &err.message,
                            false,
                        )
                        .await
                        else {
                            return stale_call_err_envelope();
                        };
                        err_envelope(err_id, err.code, &err.message)
                    }
                }
            }
        }),
    )?;
    host_obj.set("__accountCtxRaw", get_ctx_fn)?;

    // host.kv.get(key) / host.kv.set(key, val)
    let kv_get_slot = current_call.clone();
    let kv_get_seq = active_call_seq.clone();
    let kv_get_fn = Function::new(
        ctx.clone(),
        Async(move |key: String| {
            let captured_call = capture_call(&kv_get_slot);
            let seq = kv_get_seq.clone();
            async move {
                let Some(call_ctx) = captured_call else {
                    return stale_call_err_envelope();
                };
                if !is_call_active(&seq, &call_ctx) {
                    return stale_call_err_envelope();
                }
                let aid = call_ctx.account_id.as_deref().unwrap_or("__default__");
                let mut cancel_rx = call_ctx.cancel_rx.clone();
                let outcome = tokio::select! {
                    biased;
                    _ = wait_call_cancelled(&mut cancel_rx) => return stale_call_err_envelope(),
                    res = call_ctx.primitives.kv_get(&call_ctx.manifest.id, aid, &key) => res,
                };
                match outcome {
                    Ok(val) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope();
                        }
                        serde_json::json!({ "value": val }).to_string()
                    }
                    Err(err) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope();
                        }
                        let Some(err_id) = record_host_error_if_active(
                            &call_ctx.host_errors,
                            &seq,
                            &call_ctx,
                            err.code,
                            &err.message,
                            false,
                        )
                        .await
                        else {
                            return stale_call_err_envelope();
                        };
                        err_envelope(err_id, err.code, &err.message)
                    }
                }
            }
        }),
    )?;
    let kv_set_slot = current_call;
    let kv_set_seq = active_call_seq;
    let kv_set_fn = Function::new(
        ctx.clone(),
        Async(move |key: String, val: String| {
            let captured_call = capture_call(&kv_set_slot);
            let seq = kv_set_seq.clone();
            async move {
                let Some(call_ctx) = captured_call else {
                    return stale_call_err_envelope();
                };
                if !is_call_active(&seq, &call_ctx) {
                    return stale_call_err_envelope();
                }
                let aid = call_ctx.account_id.as_deref().unwrap_or("__default__");
                let mut cancel_rx = call_ctx.cancel_rx.clone();
                let outcome = tokio::select! {
                    biased;
                    _ = wait_call_cancelled(&mut cancel_rx) => return stale_call_err_envelope(),
                    res = call_ctx.primitives.kv_set(&call_ctx.manifest.id, aid, &key, &val) => res,
                };
                match outcome {
                    Ok(()) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope();
                        }
                        serde_json::json!({ "ok": true }).to_string()
                    }
                    Err(err) => {
                        if !is_call_active(&seq, &call_ctx) {
                            return stale_call_err_envelope();
                        }
                        let Some(err_id) = record_host_error_if_active(
                            &call_ctx.host_errors,
                            &seq,
                            &call_ctx,
                            err.code,
                            &err.message,
                            false,
                        )
                        .await
                        else {
                            return stale_call_err_envelope();
                        };
                        err_envelope(err_id, err.code, &err.message)
                    }
                }
            }
        }),
    )?;
    host_obj.set("__kvGetRaw", kv_get_fn)?;
    host_obj.set("__kvSetRaw", kv_set_fn)?;

    globals.set("host", host_obj)?;

    // Capture intrinsic references before plugin code executes so prototype pollution or
    // global tampering cannot spoof host error envelopes or forge WeakMap tokens.
    // Native OOM detection is handled exclusively by the Rust-side allocator latch.
    let extractor: Function<'js> = ctx.eval(
        r#"
        (() => {
          const httpRaw = host.__httpRaw;
          const sleepRaw = host.__sleepRaw;
          const accountCtxRaw = host.__accountCtxRaw;
          const kvGetRaw = host.__kvGetRaw;
          const kvSetRaw = host.__kvSetRaw;
          delete host.__httpRaw;
          delete host.__sleepRaw;
          delete host.__accountCtxRaw;
          delete host.__kvGetRaw;
          delete host.__kvSetRaw;

          const origCall = Function.prototype.call;
          const origBind = Function.prototype.bind;
          const bindMethod = (fn) => origBind.call(origCall, fn);
          const hasOwn = Object.hasOwn
            ? origBind.call(Object.hasOwn, Object)
            : bindMethod(Object.prototype.hasOwnProperty);
          const getOwnDesc = origBind.call(Object.getOwnPropertyDescriptor, Object);
          const defineProp = origBind.call(Object.defineProperty, Object);
          const objCreate = origBind.call(Object.create, Object);
          const jsonParse = JSON.parse;
          const jsonStringify = JSON.stringify;
          const {__sign, __publicKey, __template} = host.crypto;
          const evalPureRaw = host.__evalPureRaw;
          delete host.__evalPureRaw;
          delete host.crypto.__sign;
          delete host.crypto.__publicKey;
          delete host.crypto.__template;
          host.crypto.secp256k1Sign = (k,m) => typeof k === "string" && typeof m === "string" ? __sign(k,m) : "";
          host.crypto.secp256k1PublicKey = k => typeof k === "string" ? __publicKey(k) : "";
          host.crypto.sha256Template = t => typeof t === "string" && t ? __template(t) : "";
          const includes = bindMethod(Array.prototype.includes);
          const NativeTypeError = TypeError;
          const maxScript = 256 * 1024, maxGlobals = maxScript, maxExpression = 4 * 1024;
          host.evalPure = req => {
            try {
              const {script, expression, globals} = req;
              if (typeof script !== "string" || typeof expression !== "string" ||
                  script.length > maxScript || expression.length > maxExpression) throw new NativeTypeError();
              const raw = globals === undefined ? "{}" : jsonStringify(globals, (_,v) => {
                if (includes(["undefined","function","symbol"], typeof v) ||
                    (typeof v === "number" && !isFiniteNum(v))) throw new NativeTypeError();
                return v;
              });
              // Bound the JS-to-Rust copy too. Rust checks the actual UTF-8 byte counts.
              if (raw.length > maxGlobals) throw new NativeTypeError();
              return jsonParse(evalPureRaw(script, expression, raw));
            } catch {
              return {ok:false,code:"INVALID_ARGUMENT",error:"invalid JSON input"};
            }
          };
          const origString = String;
          const origNumber = Number;
          const isFiniteNum = origBind.call(origNumber.isFinite, origNumber);
          const NativeError = Error;
          const NativeWeakMap = WeakMap;
          const wmGet = bindMethod(WeakMap.prototype.get);
          const wmSet = bindMethod(WeakMap.prototype.set);
          const hostErrTokens = new NativeWeakMap();

          function readOwnValue(obj, key) {
            const desc = getOwnDesc(obj, key);
            if (desc && hasOwn(desc, "value")) return desc.value;
            return undefined;
          }

          function unwrapHost(raw) {
            const parsed = jsonParse(raw);
            if (
              parsed &&
              typeof parsed === "object" &&
              hasOwn(parsed, "__loomiHostError") &&
              readOwnValue(parsed, "__loomiHostError") === true
            ) {
              const code = readOwnValue(parsed, "code");
              const message = readOwnValue(parsed, "message");
              const errId = readOwnValue(parsed, "errId");
              const msg = message || code || "host error";
              const err = new NativeError(msg);
              if (typeof errId === "number" && errId >= 1) {
                wmSet(hostErrTokens, err, errId);
              }
              const desc = objCreate(null);
              desc.value = code;
              desc.writable = false;
              desc.enumerable = false;
              desc.configurable = true;
              defineProp(err, "loomiCode", desc);
              throw err;
            }
            return parsed;
          }

          host.http = async (req) => unwrapHost(await httpRaw(jsonStringify(req || {})));
          host.sleep = async (ms) => {
            const n = origNumber(ms);
            const safeMs = isFiniteNum(n) && n > 0 ? n : 0;
            unwrapHost(await sleepRaw(safeMs));
          };
          host.account = {
            getContext: async () => unwrapHost(await accountCtxRaw()),
          };
          host.kv = {
            get: async (key) => {
              const res = unwrapHost(await kvGetRaw(origString(key || "")));
              return res && typeof res === "object" ? readOwnValue(res, "value") : undefined;
            },
            set: async (key, val) => {
              unwrapHost(await kvSetRaw(origString(key || ""), origString(val ?? "")));
            },
          };

          return (err) => {
            if (!err || (typeof err !== "object" && typeof err !== "function")) return null;
            const errId = wmGet(hostErrTokens, err);
            let ownMsg = null;
            let ownCode = null;
            let ownStack = null;
            try {
              const msgVal = readOwnValue(err, "message");
              if (typeof msgVal === "string") ownMsg = msgVal;
              const codeVal = readOwnValue(err, "loomiCode");
              if (typeof codeVal === "string") ownCode = codeVal;
              const stackVal = readOwnValue(err, "stack");
              if (typeof stackVal === "string") ownStack = stackVal;
            } catch (_) {
              // Ignore hostile proxy traps while still returning unforgeable WeakMap token.
            }
            return {
              hostErrId: typeof errId === "number" ? errId : null,
              message: ownMsg,
              loomiCode: ownCode,
              stack: ownStack,
            };
          };
        })()
        "#,
    )?;
    Ok(Persistent::save(ctx, extractor))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostHttpReq {
    #[serde(default = "default_get")]
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    json_body: Option<serde_json::Value>,
    #[serde(default)]
    form_body: Option<BTreeMap<String, String>>,
    #[serde(default)]
    auth_mode: Option<String>,
    #[serde(default = "default_true")]
    follow_redirects: bool,
}

fn default_get() -> String {
    "GET".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct HostHttpResp {
    status: u16,
    url: String,
    headers: BTreeMap<String, String>,
    set_cookies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_base64: Option<String>,
}

async fn await_dns(
    remaining: Duration,
    lookup: impl std::future::Future<Output = LoomiResult<Url>>,
) -> LoomiResult<Url> {
    tokio::time::timeout(remaining, lookup)
        .await
        .map_err(|_| {
            LoomiError::new(
                ErrorCode::PluginTimeout,
                "plugin host.http DNS lookup timed out",
            )
        })?
        .map_err(|err| {
            let is_timeout = err.code == ErrorCode::PluginTimeout
                || (err.code == ErrorCode::NetworkErrorOrTimeout && {
                    let msg = err.message.to_ascii_lowercase();
                    msg.contains("timed out") || msg.contains("deadline exceeded")
                });
            if is_timeout {
                LoomiError::new(
                    ErrorCode::PluginTimeout,
                    "plugin host.http DNS lookup timed out",
                )
            } else {
                err
            }
        })
}

async fn execute_host_http(
    call: &HookCallContext,
    active_call_seq: &AtomicU64,
    req_json: &str,
) -> LoomiResult<String> {
    ensure_call_active(active_call_seq, call)?;
    let req: HostHttpReq = serde_json::from_str(req_json).map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid host.http request: {err}"),
        )
    })?;
    let auth_mode = req.auth_mode.as_deref().unwrap_or("none");
    let allow_loopback = call.primitives.allow_loopback_downloads();

    let is_refresh_inject = auth_mode == "refresh_token_inject";
    if is_refresh_inject && (!call.allow_refresh_token_inject || call.hook_name != "refreshAuth") {
        return Err(LoomiError::new(
            ErrorCode::PluginDomainDenied,
            "refresh_token_inject is only permitted inside refreshAuth hook",
        ));
    }

    ensure_call_active(active_call_seq, call)?;
    let creds = match (auth_mode, &call.account_id) {
        ("account_default" | "refresh_token_inject", Some(aid)) => {
            call.primitives
                .get_account_credentials(&call.manifest.id, aid)
                .await?
        }
        _ => None,
    };

    let mut cur_method =
        reqwest::Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "invalid HTTP method"))?;

    let client = build_plugin_http_client(&call.primitives.proxy_config())?;
    let mut current_url = req.url.clone();

    // Prepare mutable body and headers (never leaking tokens back to JS).
    let (mut json_body_val, mut body_str, content_type_hint, mut form_pairs) =
        if let Some(ref json_val) = req.json_body {
            (Some(json_val.clone()), None, Some("application/json"), None)
        } else if let Some(ref form) = req.form_body {
            (
                None,
                None,
                Some("application/x-www-form-urlencoded"),
                Some(form.clone()),
            )
        } else {
            (None, req.body.clone(), None, None)
        };

    let mut cur_headers = req.headers.clone();
    // Latch scheme downgrade across the full redirect chain so credentials are never re-injected
    // even if a later hop redirects back to `https://`.
    let mut auth_downgraded = false;
    // Reserve a small buffer before the outer sandbox deadline so slow host.http timeouts
    // resolve cleanly without poisoning the healthy plugin worker thread.
    let raw_rem = call.deadline.saturating_duration_since(Instant::now());
    let http_deadline = if raw_rem > HTTP_DEADLINE_RESERVE * 2 {
        call.deadline
            .checked_sub(HTTP_DEADLINE_RESERVE)
            .unwrap_or(call.deadline)
    } else {
        call.deadline
    };

    for hop in 0..=MAX_PLUGIN_REDIRECTS {
        let remaining = http_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::PluginTimeout,
                "plugin hook execution deadline exceeded",
            ));
        }

        // Check manifest domain allowlist BEFORE DNS resolution so unauthorized hosts trigger
        // zero network/DNS traffic and deterministically return PLUGIN_DOMAIN_DENIED(41).
        let syntax_parsed = Url::parse(current_url.trim())
            .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "malformed URL"))?;
        if !matches!(syntax_parsed.scheme(), "http" | "https") {
            return Err(LoomiError::new(
                ErrorCode::InvalidUrl,
                format!("unsupported URL scheme: {}", syntax_parsed.scheme()),
            ));
        }
        let syntax_host = syntax_parsed
            .host_str()
            .ok_or_else(|| LoomiError::new(ErrorCode::InvalidUrl, "URL missing host"))?;
        if !call.manifest.is_domain_allowed(syntax_host) {
            return Err(LoomiError::new(
                ErrorCode::PluginDomainDenied,
                format!(
                    "plugin '{}' denied access to domain '{syntax_host}'",
                    call.manifest.id
                ),
            ));
        }

        ensure_call_active(active_call_seq, call)?;
        // Count DNS lookup time against the shared hook deadline without exceeding `remaining`.
        // Preserve SSRF (`InvalidUrl`) and non-timeout resolver errors even near the deadline tail.
        let parsed = await_dns(
            remaining,
            validate_url_and_dns_with_timeout(&current_url, allow_loopback, remaining),
        )
        .await?;
        let host = parsed.host_str().unwrap_or_default().to_string();

        let mut target_url = parsed;
        let mut header_map = build_header_map(&cur_headers)?;
        if let Some(ct) = content_type_hint
            && (json_body_val.is_some() || form_pairs.is_some())
            && !header_map.contains_key(reqwest::header::CONTENT_TYPE)
        {
            header_map.insert(reqwest::header::CONTENT_TYPE, HeaderValue::from_static(ct));
        }

        let effective_body = if let Some(ref json_val) = json_body_val {
            let mut val = json_val.clone();
            if hop == 0 && is_refresh_inject && call.manifest.is_auth_domain_allowed(&host) {
                if let Some(ref c) = creds {
                    replace_json_placeholders(
                        &mut val,
                        c.refresh_token.as_deref().unwrap_or(""),
                        c.access_token.as_deref().unwrap_or(""),
                    );
                }
            }
            Some(serde_json::to_string(&val)?)
        } else if let Some(ref form) = form_pairs {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in form {
                if hop == 0 && is_refresh_inject && call.manifest.is_auth_domain_allowed(&host) {
                    if let Some(ref c) = creds {
                        let replaced = v
                            .replace(
                                "${HOST_REFRESH_TOKEN}",
                                c.refresh_token.as_deref().unwrap_or(""),
                            )
                            .replace(
                                "${HOST_ACCESS_TOKEN}",
                                c.access_token.as_deref().unwrap_or(""),
                            );
                        ser.append_pair(k, &replaced);
                    } else {
                        ser.append_pair(k, v);
                    }
                } else {
                    ser.append_pair(k, v);
                }
            }
            Some(ser.finish())
        } else {
            body_str.clone()
        };

        // For `account_default`, retain managed credentials across redirects that stay inside
        // `allowedAuthDomains` without any `https -> http` downgrade. `refresh_token_inject`
        // remains strictly confined to `hop == 0`.
        if should_inject_account_default_on_hop(auth_mode, auth_downgraded, &call.manifest, &host) {
            if let Some(ref c) = creds {
                apply_credential_binding(&call.manifest, c, &mut target_url, &mut header_map)?;
            }
        } else if hop == 0 && is_refresh_inject {
            if call.manifest.is_auth_domain_allowed(&host) {
                let Some(ref c) = creds else {
                    return Err(LoomiError::new(
                        ErrorCode::AuthExpired,
                        "no stored credentials available for refreshAuth injection",
                    ));
                };
                let body_is_raw_string = json_body_val.is_none() && form_pairs.is_none();
                if body_is_raw_string
                    && effective_body.as_deref().is_some_and(|b| {
                        b.contains("${HOST_REFRESH_TOKEN}") || b.contains("${HOST_ACCESS_TOKEN}")
                    })
                {
                    return Err(LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "refresh_token_inject forbids token placeholders in raw body; use jsonBody or formBody",
                    ));
                }
                inject_refresh_placeholders(c, &mut header_map)?;
            } else {
                return Err(LoomiError::new(
                    ErrorCode::PluginDomainDenied,
                    format!("refresh_token_inject denied for non-auth domain '{host}'"),
                ));
            }
        }

        let remaining_send = http_deadline.saturating_duration_since(Instant::now());
        if remaining_send.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::PluginTimeout,
                "plugin hook execution deadline exceeded",
            ));
        }

        let mut builder = client
            .request(cur_method.clone(), target_url.clone())
            .headers(header_map)
            .timeout(remaining_send);
        if let Some(b) = effective_body {
            builder = builder.body(b);
        }

        ensure_call_active(active_call_seq, call)?;
        let resp = builder.send().await.map_err(|err| {
            // A connect timeout may leave enough of the shared hook budget to try a mirror.
            if Instant::now() >= http_deadline || (err.is_timeout() && !err.is_connect()) {
                LoomiError::new(ErrorCode::PluginTimeout, "host.http timed out")
            } else {
                LoomiError::new(
                    ErrorCode::NetworkErrorOrTimeout,
                    format!("host.http failed: {}", err.without_url()),
                )
            }
        })?;

        let status = resp.status();
        if status.is_redirection()
            && req.follow_redirects
            && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        {
            let next_url = target_url
                .join(loc)
                .map_err(|_| LoomiError::new(ErrorCode::InvalidUrl, "invalid redirect location"))?;
            let next_host = next_url.host_str().unwrap_or_default();
            if !call.manifest.is_domain_allowed(next_host) {
                return Err(LoomiError::new(
                    ErrorCode::PluginDomainDenied,
                    format!(
                        "plugin '{}' denied redirect to domain '{next_host}'",
                        call.manifest.id
                    ),
                ));
            }
            let code = status.as_u16();
            if code == 303
                || (matches!(code, 301 | 302)
                    && !matches!(cur_method, reqwest::Method::GET | reqwest::Method::HEAD))
            {
                cur_method = reqwest::Method::GET;
                json_body_val = None;
                body_str = None;
                form_pairs = None;
                cur_headers.retain(|k, _| {
                    !k.eq_ignore_ascii_case("content-type")
                        && !k.eq_ignore_ascii_case("content-length")
                });
            }
            let scheme_downgrade = target_url.scheme() == "https" && next_url.scheme() == "http";
            if scheme_downgrade {
                auth_downgraded = true;
            }
            // Strip raw plugin Cookie/Authorization/custom headers across downgrade or non-auth domains.
            if scheme_downgrade || !call.manifest.is_auth_domain_allowed(next_host) {
                cur_headers.retain(|k, _| {
                    !k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("authorization")
                        && !k.eq_ignore_ascii_case("proxy-authorization")
                        && call
                            .manifest
                            .credential_binding
                            .header_name
                            .as_deref()
                            .is_none_or(|hn| !k.eq_ignore_ascii_case(hn))
                });
            }
            current_url = next_url.to_string();
            continue;
        }

        let mut out_headers = BTreeMap::new();
        let mut set_cookies = Vec::new();
        for (name, val) in resp.headers() {
            if name == SET_COOKIE {
                if let Ok(raw) = val.to_str() {
                    if call.is_auth_hook
                        || !is_protected_cookie(
                            raw,
                            &call.manifest.credential_binding.protected_cookie_names,
                        )
                    {
                        set_cookies.push(raw.to_string());
                    } else if let (Some(rotation), Some(credentials)) =
                        (&call.cookie_rotation, &creds)
                        && resp.status().is_success()
                        && target_url.scheme() == "https"
                        && should_inject_account_default_on_hop(
                            auth_mode,
                            auth_downgraded,
                            &call.manifest,
                            &host,
                        )
                    {
                        rotation.observe(credentials, raw);
                    }
                }
            } else if let Ok(s) = val.to_str() {
                out_headers.insert(name.as_str().to_ascii_lowercase(), s.to_string());
            }
        }

        let ct_lower = out_headers
            .get("content-type")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let final_url = redact_response_url(resp.url(), &call.manifest);
        let raw_bytes = read_bounded_body(resp, MAX_PLUGIN_HTTP_BODY_BYTES, http_deadline).await?;

        let is_binary = ct_lower.starts_with("image/")
            || ct_lower.starts_with("application/octet-stream")
            || std::str::from_utf8(&raw_bytes).is_err();

        let (body_text, body_base64) = if is_binary {
            (
                None,
                Some(base64::engine::general_purpose::STANDARD.encode(&raw_bytes)),
            )
        } else {
            (Some(String::from_utf8_lossy(&raw_bytes).to_string()), None)
        };

        let result = HostHttpResp {
            status: status.as_u16(),
            url: final_url,
            headers: out_headers,
            set_cookies,
            body_text,
            body_base64,
        };
        return Ok(serde_json::to_string(&result)?);
    }

    Err(LoomiError::new(
        ErrorCode::UpstreamHttpError,
        "plugin host.http exceeded redirect limit",
    ))
}

fn apply_credential_binding(
    manifest: &PluginManifest,
    creds: &AccountCredentials,
    target_url: &mut Url,
    headers: &mut HeaderMap,
) -> LoomiResult<()> {
    match manifest.credential_binding.mode {
        CredentialBindingMode::None => Ok(()),
        CredentialBindingMode::Cookie | CredentialBindingMode::Bearer => {
            if let Some(managed) = creds.cookies.as_ref().filter(|s| !s.trim().is_empty()) {
                let plugin_cookie = headers
                    .get(COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let merged = merge_cookies_managed_priority(managed, plugin_cookie.as_deref());
                let hv = HeaderValue::from_str(&merged).map_err(|_| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "managed cookie contains invalid HTTP header characters",
                    )
                })?;
                headers.insert(COOKIE, hv);
            }
            if matches!(
                manifest.credential_binding.mode,
                CredentialBindingMode::Bearer
            ) && let Some(ref token) = creds.access_token
            {
                let hv = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        "managed bearer token contains invalid HTTP header characters",
                    )
                })?;
                headers.insert(AUTHORIZATION, hv);
            }
            Ok(())
        }
        CredentialBindingMode::QueryToken => {
            if let (Some(param), Some(token)) = (
                manifest.credential_binding.query_param.as_deref(),
                creds.access_token.as_deref(),
            ) {
                let already_present = target_url
                    .query_pairs()
                    .any(|(k, _)| k.eq_ignore_ascii_case(param));
                if !already_present {
                    target_url.query_pairs_mut().append_pair(param, token);
                }
            }
            Ok(())
        }
        CredentialBindingMode::CustomHeader => {
            if let (Some(name), Some(token)) = (
                manifest.credential_binding.header_name.as_deref(),
                creds.access_token.as_deref(),
            ) {
                let hn = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    LoomiError::new(
                        ErrorCode::PluginManifestInvalid,
                        format!("invalid credentialBinding headerName '{name}'"),
                    )
                })?;
                let hv = HeaderValue::from_str(token).map_err(|_| {
                    LoomiError::new(
                        ErrorCode::InvalidArgument,
                        format!("managed credential value invalid for header '{name}'"),
                    )
                })?;
                headers.insert(hn, hv);
            }
            Ok(())
        }
    }
}

fn should_inject_account_default_on_hop(
    auth_mode: &str,
    auth_downgraded: bool,
    manifest: &PluginManifest,
    host: &str,
) -> bool {
    auth_mode == "account_default" && !auth_downgraded && manifest.is_auth_domain_allowed(host)
}

fn is_protected_cookie(set_cookie_hdr: &str, protected_names: &[String]) -> bool {
    let first = set_cookie_hdr.split(';').next().unwrap_or("");
    let name = first.split('=').next().unwrap_or("").trim();
    protected_names.iter().any(|p| p.eq_ignore_ascii_case(name))
}

fn inject_refresh_placeholders(
    creds: &AccountCredentials,
    headers: &mut HeaderMap,
) -> LoomiResult<()> {
    let refresh = creds.refresh_token.as_deref().unwrap_or("");
    let access = creds.access_token.as_deref().unwrap_or("");

    let keys: Vec<HeaderName> = headers.keys().cloned().collect();
    for key in keys {
        if let Some(val_str) = headers
            .get(&key)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            && (val_str.contains("${HOST_REFRESH_TOKEN}")
                || val_str.contains("${HOST_ACCESS_TOKEN}"))
        {
            let replaced = val_str
                .replace("${HOST_REFRESH_TOKEN}", refresh)
                .replace("${HOST_ACCESS_TOKEN}", access);
            let hv = HeaderValue::from_str(&replaced).map_err(|_| {
                LoomiError::new(
                    ErrorCode::InvalidArgument,
                    format!("injected credential invalid for header '{key}'"),
                )
            })?;
            headers.insert(key, hv);
        }
    }
    Ok(())
}

async fn read_bounded_body(
    resp: reqwest::Response,
    max_bytes: usize,
    deadline: Instant,
) -> LoomiResult<Vec<u8>> {
    use futures_util::StreamExt;
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(LoomiError::new(
                ErrorCode::PluginTimeout,
                "plugin response body read timed out",
            ));
        }
        let next = tokio::time::timeout(remaining, stream.next())
            .await
            .map_err(|_| LoomiError::new(ErrorCode::PluginTimeout, "plugin HTTP body timeout"))?;
        let Some(chunk_res) = next else {
            break;
        };
        let chunk = chunk_res.map_err(|err| {
            LoomiError::new(
                ErrorCode::NetworkErrorOrTimeout,
                format!("plugin HTTP body read error: {}", err.without_url()),
            )
        })?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(LoomiError::new(
                ErrorCode::UpstreamHttpError,
                "plugin HTTP response exceeded 8 MiB bound",
            )
            .with_detail("reason", serde_json::json!("plugin_http_body_too_large")));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn build_plugin_http_client(proxy: &ProxyConfig) -> LoomiResult<reqwest::Client> {
    loomi_dl_core::init_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15));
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
            format!("cannot build plugin HTTP client: {err}"),
        )
    })
}

fn build_header_map(headers: &BTreeMap<String, String>) -> LoomiResult<HeaderMap> {
    let mut map = HeaderMap::new();
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid header name '{k}'"),
            )
        })?;
        let val = HeaderValue::from_str(v).map_err(|_| {
            LoomiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid header value for '{k}'"),
            )
        })?;
        map.insert(name, val);
    }
    Ok(map)
}

fn aes_cbc_encrypt_hex(key_hex: &str, iv_hex: &str, data_hex: &str) -> Option<String> {
    let key = hex::decode(key_hex.trim()).ok()?;
    let iv = hex::decode(iv_hex.trim()).ok()?;
    let data = hex::decode(data_hex.trim()).ok()?;
    if iv.len() != 16 {
        return None;
    }
    let iv_arr: [u8; 16] = iv.try_into().ok()?;
    match key.len() {
        16 => {
            let k: [u8; 16] = key.try_into().ok()?;
            Some(hex::encode(
                CbcEnc::<Aes128>::new(&k.into(), &iv_arr.into()).encrypt_padded_vec::<Pkcs7>(&data),
            ))
        }
        32 => {
            let k: [u8; 32] = key.try_into().ok()?;
            Some(hex::encode(
                CbcEnc::<Aes256>::new(&k.into(), &iv_arr.into()).encrypt_padded_vec::<Pkcs7>(&data),
            ))
        }
        _ => None,
    }
}

fn aes_cbc_decrypt_hex(key_hex: &str, iv_hex: &str, data_hex: &str) -> Option<String> {
    let key = hex::decode(key_hex.trim()).ok()?;
    let iv = hex::decode(iv_hex.trim()).ok()?;
    let data = hex::decode(data_hex.trim()).ok()?;
    if iv.len() != 16 || data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let iv_arr: [u8; 16] = iv.try_into().ok()?;
    match key.len() {
        16 => {
            let k: [u8; 16] = key.try_into().ok()?;
            CbcDec::<Aes128>::new(&k.into(), &iv_arr.into())
                .decrypt_padded_vec::<Pkcs7>(&data)
                .ok()
                .map(hex::encode)
        }
        32 => {
            let k: [u8; 32] = key.try_into().ok()?;
            CbcDec::<Aes256>::new(&k.into(), &iv_arr.into())
                .decrypt_padded_vec::<Pkcs7>(&data)
                .ok()
                .map(hex::encode)
        }
        _ => None,
    }
}

fn replace_json_placeholders(val: &mut serde_json::Value, refresh: &str, access: &str) {
    match val {
        serde_json::Value::String(s) => {
            if s.contains("${HOST_REFRESH_TOKEN}") || s.contains("${HOST_ACCESS_TOKEN}") {
                *s = s
                    .replace("${HOST_REFRESH_TOKEN}", refresh)
                    .replace("${HOST_ACCESS_TOKEN}", access);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                replace_json_placeholders(item, refresh, access);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                replace_json_placeholders(v, refresh, access);
            }
        }
        _ => {}
    }
}

fn redact_response_url(url: &Url, manifest: &PluginManifest) -> String {
    let mut cleaned = url.clone();
    if let Some(ref qp) = manifest.credential_binding.query_param {
        let pairs: Vec<(String, String)> = cleaned
            .query_pairs()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case(qp) {
                    (k.into_owned(), "REDACTED".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        if !pairs.is_empty() {
            cleaned.query_pairs_mut().clear().extend_pairs(pairs);
        }
    }
    loomi_dl_core::error::redact_url(cleaned.as_str())
}

fn aes128_ecb_decrypt_hex(key_hex: &str, data_hex: &str) -> Option<String> {
    let key = hex::decode(key_hex.trim()).ok()?;
    let data = hex::decode(data_hex.trim()).ok()?;
    if key.len() != 16 || data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let k: [u8; 16] = key.try_into().ok()?;
    let cipher = Aes128::new(&k.into());
    let mut out = data;
    for chunk in out.chunks_exact_mut(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        cipher.decrypt_block((&mut block).into());
        chunk.copy_from_slice(&block);
    }
    Some(hex::encode(out))
}

fn capture_call(slot: &std::sync::Mutex<Option<HookCallContext>>) -> Option<HookCallContext> {
    // Fail closed if the slot mutex is poisoned so inactive calls never gain host access.
    slot.lock().ok().and_then(|g| g.clone())
}

fn is_call_active(active_call_seq: &AtomicU64, call_ctx: &HookCallContext) -> bool {
    call_ctx.call_seq != 0
        && active_call_seq.load(Ordering::Acquire) == call_ctx.call_seq
        && !*call_ctx.cancel_rx.borrow()
}

fn ensure_call_active(active_call_seq: &AtomicU64, call_ctx: &HookCallContext) -> LoomiResult<()> {
    if is_call_active(active_call_seq, call_ctx) {
        Ok(())
    } else {
        Err(LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            "stale host call from inactive hook",
        ))
    }
}

async fn wait_call_cancelled(cancel_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel_rx.borrow_and_update() {
        return;
    }
    loop {
        if cancel_rx.changed().await.is_err() || *cancel_rx.borrow_and_update() {
            return;
        }
    }
}

async fn record_host_error_if_active(
    slot: &Arc<tokio::sync::Mutex<HostErrorRegistry>>,
    active_call_seq: &AtomicU64,
    call_ctx: &HookCallContext,
    code: ErrorCode,
    message: &str,
    host_http_timeout: bool,
) -> Option<u64> {
    let mut guard = slot.lock().await;
    if !is_call_active(active_call_seq, call_ctx) {
        return None;
    }
    Some(guard.record(HostCallError {
        code,
        message: message.to_string(),
        host_http_timeout,
    }))
}

fn stale_call_err_envelope() -> String {
    err_envelope(
        0,
        ErrorCode::PluginManifestInvalid,
        "stale host call from inactive hook",
    )
}

fn stale_call_err_envelope_http() -> String {
    err_envelope_http(
        0,
        ErrorCode::PluginManifestInvalid,
        "stale host call from inactive hook",
        false,
    )
}

fn err_envelope(err_id: u64, code: ErrorCode, msg: &str) -> String {
    err_envelope_http(err_id, code, msg, false)
}

fn err_envelope_http(err_id: u64, code: ErrorCode, msg: &str, host_http_timeout: bool) -> String {
    serde_json::json!({
        "__loomiHostError": true,
        "errId": err_id,
        "code": code.code_str(),
        "message": msg,
        "hostHttpTimeout": host_http_timeout,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use loomi_dl_core::models::{AuthMethod, CredentialBinding};

    #[tokio::test]
    async fn dns_timeout_is_distinct_from_resolver_failure() {
        let budget = Duration::from_millis(45);
        let err = await_dns(budget, std::future::pending()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginTimeout);
        assert_eq!(err.code.exit_code(), 42);
        for (message, expected) in [
            ("DNS resolution timed out", ErrorCode::PluginTimeout),
            (
                "DNS returned no addresses",
                ErrorCode::NetworkErrorOrTimeout,
            ),
        ] {
            let err = await_dns(budget, async {
                Err(LoomiError::new(ErrorCode::NetworkErrorOrTimeout, message))
            })
            .await
            .unwrap_err();
            assert_eq!(err.code, expected);
        }
    }

    #[test]
    fn only_trusted_cookie_observations_survive_a_successful_check() {
        let valid = Ok(serde_json::json!({"valid":true,"cookies":"__puus=forged"}));
        let mut credentials = AccountCredentials::default();
        credentials.cookies = Some("__pus=one; __PUUS=old".into());
        let slot = CookieRotation::default();
        assert!(slot.take_if_valid(&valid).is_none());
        slot.observe(&credentials, "extraneous=new");
        slot.observe(&credentials, "__puus=; Max-Age=0");
        assert!(slot.take_if_valid(&valid).is_none());
        slot.observe(&credentials, "__puus=fresh; HttpOnly");
        assert!(
            slot.take_if_valid(&Ok(serde_json::json!({"valid":false})))
                .is_none()
        );
        assert!(
            slot.take_if_valid(&Err(LoomiError::new(ErrorCode::Interrupted, "cancelled")))
                .is_none()
        );
        let (_, cookies) = slot.take_if_valid(&valid).unwrap();
        assert_eq!(cookies.as_str(), "__puus=fresh; __pus=one");
    }

    #[test]
    fn redirect_account_default_strips_on_scheme_downgrade_or_non_auth_domain() {
        let mut manifest = PluginManifest {
            id: "test_redir".to_string(),
            name: "test".to_string(),
            version: "1.0.0".to_string(),
            api_version: 1,
            allowed_domains: vec![
                "auth.example.com".to_string(),
                "cdn.example.com".to_string(),
            ],
            allowed_auth_domains: vec!["auth.example.com".to_string()],
            auth_methods: vec![AuthMethod::Token],
            credential_binding: CredentialBinding::default(),
            capabilities: vec![],
            sha256: "0".repeat(64),
        };
        manifest.credential_binding.mode = CredentialBindingMode::Bearer;
        let mut credentials = AccountCredentials::default();
        credentials.cookies = Some("  ".into());
        let mut headers = HeaderMap::new();
        apply_credential_binding(
            &manifest,
            &credentials,
            &mut Url::parse("https://auth.example.com/").unwrap(),
            &mut headers,
        )
        .unwrap();
        assert!(!headers.contains_key(COOKIE));
        assert!(should_inject_account_default_on_hop(
            "account_default",
            false,
            &manifest,
            "auth.example.com"
        ));
        assert!(!should_inject_account_default_on_hop(
            "account_default",
            true,
            &manifest,
            "auth.example.com"
        ));
        assert!(!should_inject_account_default_on_hop(
            "account_default",
            false,
            &manifest,
            "cdn.example.com"
        ));
        assert!(!should_inject_account_default_on_hop(
            "refresh_token_inject",
            false,
            &manifest,
            "auth.example.com"
        ));
    }
}
