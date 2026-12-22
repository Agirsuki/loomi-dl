use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use loomi_dl_core::models::HostPrimitives;
use loomi_dl_core::{ErrorCode, LoomiError, LoomiResult};
use rquickjs::allocator::{Allocator, RustAllocator};
use rquickjs::{AsyncContext, AsyncRuntime, Function, Module, Object, Persistent, Promise};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::host_api::{CookieRotation, HookCallContext, HostErrorRegistry, install_host_global};
use crate::manifest::PluginManifest;

pub const PLUGIN_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const PLUGIN_CALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const PLUGIN_LONG_HOOK_TIMEOUT: Duration = Duration::from_secs(60);

/// Extends long-polling / async staging hooks to `60s` only when using the default production
/// timeout (`30s`), keeping custom caller timeouts (e.g. short test timeouts) intact.
pub fn effective_hook_timeout(base_timeout: Duration, hook: &str) -> Duration {
    if base_timeout == PLUGIN_CALL_TIMEOUT && matches!(hook, "loginQrPoll" | "executeStaging") {
        PLUGIN_LONG_HOOK_TIMEOUT
    } else {
        base_timeout
    }
}

fn provider_hook_timeout(provider: &str, hook: &str, base: Duration) -> Duration {
    if provider == "uc" && hook == "executeStaging" && base == PLUGIN_CALL_TIMEOUT {
        // UC may sleep for 60 seconds in total. Leave the ordinary hook budget for I/O.
        PLUGIN_LONG_HOOK_TIMEOUT + PLUGIN_CALL_TIMEOUT
    } else {
        effective_hook_timeout(base, hook)
    }
}

#[test]
fn uc_staging_deadline_reserves_io_without_extending_other_calls() {
    let custom = Duration::from_millis(50);
    assert_eq!(
        provider_hook_timeout("uc", "executeStaging", PLUGIN_CALL_TIMEOUT),
        Duration::from_secs(90)
    );
    assert_eq!(
        provider_hook_timeout("uc", "executeStaging", custom),
        custom
    );
    assert_eq!(
        provider_hook_timeout("uc", "resolveSource", PLUGIN_CALL_TIMEOUT),
        PLUGIN_CALL_TIMEOUT
    );
    assert_eq!(
        provider_hook_timeout("other", "executeStaging", PLUGIN_CALL_TIMEOUT),
        PLUGIN_LONG_HOOK_TIMEOUT
    );
}

const ALLOC_ALIGN: usize = std::mem::align_of::<u64>();
// rquickjs 0.15 sets dump flags before checking JS_NewRuntime2 for null.
// Reserve bootstrap space before entering it. The startup test bounds this
// allowance for a complete runtime and context on the target platform.
const RUNTIME_BOOTSTRAP_BYTES: usize = 256 * 1024;
const ALLOC_HEADER_SIZE: usize = if std::mem::size_of::<usize>() < ALLOC_ALIGN {
    ALLOC_ALIGN
} else {
    std::mem::size_of::<usize>()
};

fn round_alloc_size(size: usize) -> Option<usize> {
    let rem = size % ALLOC_ALIGN;
    if rem == 0 {
        Some(size)
    } else {
        size.checked_add(ALLOC_ALIGN - rem)
    }
}

/// Custom allocator wrapping `RustAllocator` so the `32 MiB` cap and OOM latch are enforced
/// in pure Rust before QuickJS discards allocation failure context (which otherwise throws a
/// plain `InternalError("out of memory")` or `null` when the JS heap is completely exhausted).
pub(crate) struct TrackedAllocator {
    inner: RustAllocator,
    used: Arc<AtomicUsize>,
    prepaid: usize,
    limit: usize,
    oom_hit: Arc<AtomicBool>,
}

impl TrackedAllocator {
    pub(crate) fn new(limit: usize, oom_hit: Arc<AtomicBool>) -> Self {
        Self::with_budget(limit, oom_hit, Arc::default())
    }

    fn with_budget(limit: usize, oom_hit: Arc<AtomicBool>, used: Arc<AtomicUsize>) -> Self {
        Self {
            inner: RustAllocator,
            used,
            prepaid: 0,
            limit,
            oom_hit,
        }
    }

    fn try_reserve(&mut self, delta: usize) -> bool {
        // Both runtimes must reserve from the same plugin budget before allocating.
        if self.prepaid >= delta {
            self.prepaid -= delta;
            return true;
        }
        if self
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(delta - self.prepaid)
                    .filter(|&next| next <= self.limit)
            })
            .is_ok()
        {
            self.prepaid = 0;
            return true;
        }
        self.oom_hit.store(true, Ordering::Release);
        false
    }
}

impl Drop for TrackedAllocator {
    fn drop(&mut self) {
        self.used.fetch_sub(self.prepaid, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn runtime_and_context_fit_in_bootstrap_budget() {
    let oom = Arc::new(AtomicBool::new(false));
    let allocator = TrackedAllocator::new(RUNTIME_BOOTSTRAP_BYTES, oom.clone());
    let runtime = AsyncRuntime::new_with_alloc(allocator).unwrap();
    let _context = AsyncContext::full(&runtime).await.unwrap();
    assert!(!oom.load(Ordering::Acquire));
}

unsafe impl Allocator for TrackedAllocator {
    fn alloc(&mut self, size: usize) -> *mut u8 {
        let Some(total) = round_alloc_size(size).and_then(|r| r.checked_add(ALLOC_HEADER_SIZE))
        else {
            self.oom_hit.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        if !self.try_reserve(total) {
            return std::ptr::null_mut();
        }
        let ptr = self.inner.alloc(size);
        if ptr.is_null() {
            self.used.fetch_sub(total, Ordering::Relaxed);
            self.oom_hit.store(true, Ordering::Release);
        }
        ptr
    }

    fn calloc(&mut self, count: usize, size: usize) -> *mut u8 {
        if count == 0 || size == 0 {
            return std::ptr::null_mut();
        }
        let Some(total) = count
            .checked_mul(size)
            .and_then(round_alloc_size)
            .and_then(|r| r.checked_add(ALLOC_HEADER_SIZE))
        else {
            self.oom_hit.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        if !self.try_reserve(total) {
            return std::ptr::null_mut();
        }
        let ptr = self.inner.calloc(count, size);
        if ptr.is_null() {
            self.used.fetch_sub(total, Ordering::Relaxed);
            self.oom_hit.store(true, Ordering::Release);
        }
        ptr
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let charged = unsafe { RustAllocator::usable_size(ptr) }.saturating_add(ALLOC_HEADER_SIZE);
        unsafe { self.inner.dealloc(ptr) };
        self.used.fetch_sub(charged, Ordering::Relaxed);
    }

    unsafe fn realloc(&mut self, ptr: *mut u8, new_size: usize) -> *mut u8 {
        if ptr.is_null() {
            return self.alloc(new_size);
        }
        if new_size == 0 {
            unsafe { self.dealloc(ptr) };
            return std::ptr::null_mut();
        }
        let old_usable = unsafe { RustAllocator::usable_size(ptr) };
        let Some(new_rounded) = round_alloc_size(new_size) else {
            self.oom_hit.store(true, Ordering::Release);
            return std::ptr::null_mut();
        };
        if new_rounded.checked_add(ALLOC_HEADER_SIZE).is_none() {
            self.oom_hit.store(true, Ordering::Release);
            return std::ptr::null_mut();
        }
        let growth = new_rounded.saturating_sub(old_usable);
        if growth > 0 && !self.try_reserve(growth) {
            return std::ptr::null_mut();
        }
        let new_ptr = unsafe { self.inner.realloc(ptr, new_size) };
        if new_ptr.is_null() {
            self.used.fetch_sub(growth, Ordering::Relaxed);
            self.oom_hit.store(true, Ordering::Release);
        } else if new_rounded < old_usable {
            self.used
                .fetch_sub(old_usable - new_rounded, Ordering::Relaxed);
        }
        new_ptr
    }

    unsafe fn usable_size(ptr: *mut u8) -> usize
    where
        Self: Sized,
    {
        unsafe { RustAllocator::usable_size(ptr) }
    }
}

// A dropped invoke future must interrupt both CPU-bound JS and suspended host calls.
#[derive(Clone)]
struct CallCancel {
    flag: Arc<AtomicBool>,
    tx: tokio::sync::watch::Sender<bool>,
}

struct CancelOnDrop(CallCancel);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.flag.store(true, Ordering::Release);
        self.0.tx.send_replace(true);
    }
}

struct InvokeMsg {
    started: Arc<AtomicBool>,
    cookie_rotation: Option<CookieRotation>,
    cancel: CallCancel,
    hook: String,
    payload_json: String,
    account_id: Option<String>,
    is_auth_hook: bool,
    allow_refresh_token_inject: bool,
    deadline: Instant,
    reply: oneshot::Sender<(LoomiResult<serde_json::Value>, bool)>,
}

struct WorkerHandle {
    worker_id: u64,
    tx: mpsc::Sender<InvokeMsg>,
    poisoned: Arc<AtomicBool>,
}

/// Isolated single-threaded QuickJS-NG runtimes for offline matching and other plugin hooks.
/// Enforces a `32 MiB` memory limit (`rust-alloc` disabled) and dual sync+async `30s`
/// timeout protection; poisoned threads are abandoned and cleanly recreated on next call.
pub struct PluginSandbox {
    manifest: Arc<PluginManifest>,
    source: Arc<String>,
    primitives: Arc<dyn HostPrimitives>,
    call_timeout: Duration,
    worker: Mutex<Option<WorkerHandle>>,
    match_worker: Mutex<Option<WorkerHandle>>,
    heap_used: Arc<AtomicUsize>,
    next_worker_id: AtomicU64,
    start_instant: Instant,
}

impl PluginSandbox {
    pub fn new(
        manifest: Arc<PluginManifest>,
        source: String,
        primitives: Arc<dyn HostPrimitives>,
    ) -> Self {
        Self::with_timeout(manifest, source, primitives, PLUGIN_CALL_TIMEOUT)
    }

    pub fn with_timeout(
        manifest: Arc<PluginManifest>,
        source: String,
        primitives: Arc<dyn HostPrimitives>,
        call_timeout: Duration,
    ) -> Self {
        Self {
            manifest,
            source: Arc::new(source),
            primitives,
            call_timeout,
            worker: Mutex::new(None),
            match_worker: Mutex::new(None),
            heap_used: Arc::default(),
            next_worker_id: AtomicU64::new(1),
            start_instant: Instant::now(),
        }
    }

    pub fn manifest(&self) -> &Arc<PluginManifest> {
        &self.manifest
    }

    /// Pre-initializes the sandbox thread and evaluates `plugin.js` so broken scripts fail fast
    /// before atomic hot-swap replaces a healthy running version.
    pub async fn warmup(&self) -> LoomiResult<()> {
        let mut guard = self.worker.lock().await;
        if guard.is_none() {
            *guard = Some(self.spawn_worker().await?);
        }
        Ok(())
    }

    /// Invokes an exported async JS hook function with JSON payload and dual sync/async timeout.
    pub async fn invoke(
        &self,
        hook: &str,
        payload: serde_json::Value,
        account_id: Option<String>,
        is_auth_hook: bool,
        allow_refresh_token_inject: bool,
    ) -> LoomiResult<serde_json::Value> {
        // Offline matching cannot queue behind a long-running login or staging hook.
        // The lazy matcher belongs to this exact plugin version, like the primary worker.
        let worker = if hook == "match" {
            &self.match_worker
        } else {
            &self.worker
        };
        let (worker_id, tx, poisoned) = {
            let mut guard = worker.lock().await;
            let need_spawn = match guard.as_ref() {
                None => true,
                Some(w) => w.poisoned.load(Ordering::Acquire) || w.tx.is_closed(),
            };
            if need_spawn {
                *guard = Some(self.spawn_worker().await?);
            }
            let Some(w) = guard.as_ref() else {
                return Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    "plugin sandbox worker unavailable",
                ));
            };
            (w.worker_id, w.tx.clone(), w.poisoned.clone())
        };
        let hook_timeout = provider_hook_timeout(&self.manifest.id, hook, self.call_timeout);
        let deadline = Instant::now() + hook_timeout;
        let started = Arc::new(AtomicBool::new(false));

        let (reply_tx, reply_rx) = oneshot::channel();
        let guard = CancelOnDrop(CallCancel {
            flag: Arc::new(AtomicBool::new(false)),
            tx: tokio::sync::watch::channel(false).0,
        });
        let cookie_rotation = (hook == "checkAccount"
            && !is_auth_hook
            && account_id.is_some()
            && matches!(
                self.manifest.credential_binding.mode,
                loomi_dl_core::models::CredentialBindingMode::Cookie
            ))
        .then(CookieRotation::default);
        let msg = InvokeMsg {
            started: started.clone(),
            cookie_rotation: cookie_rotation.clone(),
            cancel: guard.0.clone(),
            hook: hook.to_string(),
            payload_json: serde_json::to_string(&payload)?,
            account_id: account_id.clone(),
            is_auth_hook,
            allow_refresh_token_inject,
            deadline,
            reply: reply_tx,
        };
        let sent = tokio::time::timeout_at(deadline.into(), tx.send(msg))
            .await
            .map_err(|_| LoomiError::new(ErrorCode::PluginTimeout, "plugin queue is full"))?;
        if sent.is_err() {
            poisoned.store(true, Ordering::Release);
            let mut guard = worker.lock().await;
            if guard.as_ref().is_some_and(|w| w.worker_id == worker_id) {
                *guard = None;
            }
            return Err(LoomiError::new(
                ErrorCode::PluginTimeout,
                "plugin sandbox worker terminated unexpectedly",
            ));
        }

        let (res, should_poison) = match tokio::time::timeout_at(deadline.into(), reply_rx).await {
            Ok(Ok((inner, poison))) => (inner, poison),
            Ok(Err(_)) => (
                Err(LoomiError::new(
                    ErrorCode::PluginOom,
                    "plugin sandbox worker aborted during execution",
                )),
                true,
            ),
            Err(_) if !started.load(Ordering::Acquire) => (
                Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    "plugin hook deadline expired while queued",
                )),
                false,
            ),
            Err(_) => (
                // Hard async timeout covers hung Promises (e.g. `await new Promise(() => {})`).
                Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    format!(
                        "plugin '{}' hook '{hook}' exceeded {hook_timeout:?} hard timeout",
                        self.manifest.id
                    ),
                )),
                true,
            ),
        };

        // Rebuild cleanly on next call only if this exact worker was explicitly poisoned.
        if should_poison || poisoned.load(Ordering::Acquire) {
            poisoned.store(true, Ordering::Release);
            let mut guard = worker.lock().await;
            if guard.as_ref().is_some_and(|w| w.worker_id == worker_id) {
                *guard = None;
            }
        }

        // Only the waiting caller may commit. Cancellation drops this future and its observations.
        if let (Some(rotation), Some(id)) = (cookie_rotation, account_id)
            && let Some((snapshot, cookies)) = rotation.take_if_valid(&res)
        {
            self.primitives
                .rotate_account_cookies(&self.manifest.id, &id, &snapshot, cookies)?;
        }
        res
    }

    async fn spawn_worker(&self) -> LoomiResult<WorkerHandle> {
        let worker_id = self.next_worker_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<InvokeMsg>(16);
        let (init_tx, init_rx) = oneshot::channel::<LoomiResult<()>>();
        let manifest = self.manifest.clone();
        let source = self.source.clone();
        let heap_used = self.heap_used.clone();
        let primitives = self.primitives.clone();
        let deadline_epoch_ms = Arc::new(AtomicU64::new(0));
        let interrupted_by_deadline = Arc::new(AtomicBool::new(false));
        let poisoned = Arc::new(AtomicBool::new(false));
        let thread_deadline = deadline_epoch_ms.clone();
        let thread_interrupted = interrupted_by_deadline.clone();
        let thread_poisoned = poisoned.clone();
        let origin = self.start_instant;
        let init_deadline = Instant::now() + self.call_timeout;
        let thread_name = format!("loomi-plugin-{}-{worker_id}", manifest.id);

        std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(err) => {
                        let _ = init_tx.send(Err(LoomiError::new(
                            ErrorCode::PluginManifestInvalid,
                            format!("cannot start plugin runtime: {err}"),
                        )));
                        return;
                    }
                };
                rt.block_on(run_sandbox_thread(
                    manifest,
                    source,
                    heap_used,
                    primitives,
                    rx,
                    init_tx,
                    thread_deadline,
                    thread_interrupted,
                    thread_poisoned,
                    origin,
                    init_deadline,
                ));
            })
            .map_err(|err| {
                LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("cannot spawn plugin thread: {err}"),
                )
            })?;

        match tokio::time::timeout(self.call_timeout, init_rx).await {
            Ok(Ok(Ok(()))) => Ok(WorkerHandle {
                worker_id,
                tx,
                poisoned,
            }),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                "plugin sandbox failed during initialization",
            )),
            Err(_) => {
                poisoned.store(true, Ordering::Release);
                Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    "plugin initialization timed out",
                ))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_sandbox_thread(
    manifest: Arc<PluginManifest>,
    source: Arc<String>,
    heap_used: Arc<AtomicUsize>,
    primitives: Arc<dyn HostPrimitives>,
    mut rx: mpsc::Receiver<InvokeMsg>,
    init_tx: oneshot::Sender<LoomiResult<()>>,
    deadline_epoch_ms: Arc<AtomicU64>,
    interrupted_by_deadline: Arc<AtomicBool>,
    poisoned: Arc<AtomicBool>,
    origin: Instant,
    init_deadline: Instant,
) {
    let oom_hit = Arc::new(AtomicBool::new(false));
    // Leave QuickJS's own `set_memory_limit` at 0 (unlimited) so every allocation passes through
    // `TrackedAllocator`, keeping a single authoritative 32 MiB cap and unforgeable `oom_hit` flag.
    let mut allocator =
        TrackedAllocator::with_budget(PLUGIN_MEMORY_LIMIT_BYTES, oom_hit.clone(), heap_used);
    if !allocator.try_reserve(RUNTIME_BOOTSTRAP_BYTES) {
        let _ = init_tx.send(Err(LoomiError::new(
            ErrorCode::PluginOom,
            "insufficient plugin memory for runtime initialization",
        )));
        return;
    }
    allocator.prepaid = RUNTIME_BOOTSTRAP_BYTES;
    let runtime = match AsyncRuntime::new_with_alloc(allocator) {
        Ok(r) => r,
        Err(err) => {
            let _ = init_tx.send(Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("QuickJS runtime init failed: {err}"),
            )));
            return;
        }
    };

    let dl_clone = deadline_epoch_ms.clone();
    let intr_clone = interrupted_by_deadline.clone();
    let poison_clone = poisoned.clone();
    let caller = Arc::new(std::sync::Mutex::new(None::<Arc<AtomicBool>>));
    let interrupt_caller = caller.clone();
    runtime
        .set_interrupt_handler(Some(Box::new(move || {
            if interrupt_caller
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Acquire))
            {
                // Only this caller was cancelled. The worker and queued requests are still live.
                return true;
            }
            if poison_clone.load(Ordering::Relaxed) {
                intr_clone.store(true, Ordering::Release);
                return true;
            }
            let limit = dl_clone.load(Ordering::Relaxed);
            if limit == 0 {
                return false;
            }
            if (origin.elapsed().as_millis() as u64) >= limit {
                intr_clone.store(true, Ordering::Release);
                return true;
            }
            false
        })))
        .await;

    let context = match AsyncContext::full(&runtime).await {
        Ok(c) => c,
        Err(err) => {
            let _ = init_tx.send(Err(LoomiError::new(
                ErrorCode::PluginManifestInvalid,
                format!("QuickJS context init failed: {err}"),
            )));
            return;
        }
    };

    let current_call: Arc<std::sync::Mutex<Option<HookCallContext>>> =
        Arc::new(std::sync::Mutex::new(None));
    let active_call_seq = Arc::new(AtomicU64::new(0));
    let mut next_call_seq: u64 = 0;
    let host_errors: Arc<tokio::sync::Mutex<HostErrorRegistry>> =
        Arc::new(tokio::sync::Mutex::new(HostErrorRegistry::default()));

    interrupted_by_deadline.store(false, Ordering::Release);
    oom_hit.store(false, Ordering::Release);
    let init_rem_ms = init_deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    let init_limit_ms = (origin.elapsed().as_millis() as u64)
        .saturating_add(init_rem_ms)
        .max(1);
    deadline_epoch_ms.store(init_limit_ms, Ordering::Release);
    // Declared after `context` so it is always dropped before the QuickJS context/runtime.
    let init_res = context
        .async_with(async |ctx| -> LoomiResult<Persistent<Function<'static>>> {
            let extractor =
                install_host_global(&ctx, current_call.clone(), active_call_seq.clone()).map_err(
                    |e| {
                        map_js_error(
                            &ctx,
                            e,
                            "install_host",
                            &interrupted_by_deadline,
                            &oom_hit,
                            None,
                            Some(&host_errors),
                        )
                        .0
                    },
                )?;
            let (module, eval_promise) = Module::evaluate_def_or_source(&ctx, source.as_str())
                .map_err(|e| {
                    map_js_error(
                        &ctx,
                        e,
                        "module_eval",
                        &interrupted_by_deadline,
                        &oom_hit,
                        Some(&extractor),
                        Some(&host_errors),
                    )
                    .0
                })?;
            eval_promise.into_future::<()>().await.map_err(|e| {
                map_js_error(
                    &ctx,
                    e,
                    "module_init",
                    &interrupted_by_deadline,
                    &oom_hit,
                    Some(&extractor),
                    Some(&host_errors),
                )
                .0
            })?;
            // Without top-level `await`, `eval_promise` is already fulfilled and `PromiseFuture`
            // short-circuits before `async_with` drains queued microtasks; drain them here so
            // top-level `queueMicrotask` OOM/errors surface during init instead of the first hook.
            ctx.drain_jobs().map_err(|e| {
                if interrupted_by_deadline.load(Ordering::Acquire) {
                    LoomiError::new(ErrorCode::PluginTimeout, "plugin interrupted during init")
                } else if oom_hit.load(Ordering::Acquire) {
                    LoomiError::new(
                        ErrorCode::PluginOom,
                        "plugin exceeded 32 MiB memory limit during init",
                    )
                } else {
                    LoomiError::new(
                        ErrorCode::PluginManifestInvalid,
                        format!("plugin init job error: {e}"),
                    )
                }
            })?;
            let ns = module.namespace().map_err(|e| {
                map_js_error(
                    &ctx,
                    e,
                    "module_namespace",
                    &interrupted_by_deadline,
                    &oom_hit,
                    Some(&extractor),
                    Some(&host_errors),
                )
                .0
            })?;
            ctx.globals().set("__loomiExports", ns).map_err(|e| {
                map_js_error(
                    &ctx,
                    e,
                    "store_exports",
                    &interrupted_by_deadline,
                    &oom_hit,
                    Some(&extractor),
                    Some(&host_errors),
                )
                .0
            })?;
            Ok(extractor)
        })
        .await;

    active_call_seq.store(0, Ordering::Release);
    *current_call.lock().unwrap_or_else(|e| e.into_inner()) = None;
    drain_sandbox_after_call(&runtime, init_deadline, &interrupted_by_deadline, &oom_hit).await;
    deadline_epoch_ms.store(0, Ordering::Release);
    host_errors.lock().await.clear();

    let init_timed_out = interrupted_by_deadline.load(Ordering::Acquire);
    let init_oom = oom_hit.load(Ordering::Acquire);
    let host_err_extractor = if init_timed_out {
        let _ = init_tx.send(Err(LoomiError::new(
            ErrorCode::PluginTimeout,
            "plugin interrupted during init",
        )));
        return;
    } else if init_oom {
        let _ = init_tx.send(Err(LoomiError::new(
            ErrorCode::PluginOom,
            "plugin exceeded 32 MiB memory limit during init",
        )));
        return;
    } else {
        match init_res {
            Ok(Ok(extractor)) => {
                let _ = init_tx.send(Ok(()));
                extractor
            }
            Ok(Err(err)) => {
                let _ = init_tx.send(Err(err));
                return;
            }
            Err(err) => {
                let _ = init_tx.send(Err(LoomiError::new(
                    ErrorCode::PluginManifestInvalid,
                    format!("plugin init job error: {err}"),
                )));
                return;
            }
        }
    };

    while let Some(mut msg) = rx.recv().await {
        if poisoned.load(Ordering::Acquire) {
            let _ = msg.reply.send((
                Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    "plugin runtime poisoned",
                )),
                true,
            ));
            break;
        }
        if msg.reply.is_closed() {
            continue;
        }
        // Set per-message interrupt deadline strictly inside the worker loop to prevent cross-caller races.
        let now = Instant::now();
        if msg.deadline <= now {
            let _ = msg.reply.send((
                Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    "plugin hook deadline expired while queued",
                )),
                false,
            ));
            continue;
        }
        msg.started.store(true, Ordering::Release);
        interrupted_by_deadline.store(false, Ordering::Release);
        oom_hit.store(false, Ordering::Release);
        let rem_ms = msg.deadline.saturating_duration_since(now).as_millis() as u64;
        let limit_ms = (origin.elapsed().as_millis() as u64)
            .saturating_add(rem_ms)
            .max(1);
        deadline_epoch_ms.store(limit_ms, Ordering::Release);

        next_call_seq = next_call_seq.wrapping_add(1).max(1);
        let call_seq = next_call_seq;
        let cancel_tx = msg.cancel.tx;
        let mut cancel_rx = cancel_tx.subscribe();
        if *cancel_rx.borrow() {
            continue;
        }
        let bound_access_token = if let Some(id) = &msg.account_id {
            tokio::select! {
                _ = cancel_rx.changed() => continue,
                result = primitives.get_account_credentials(&manifest.id, id) => match result {
                    Ok(Some(mut credentials)) => credentials.access_token.take().map(zeroize::Zeroizing::new),
                    Ok(None) => None,
                    Err(e) => { let _ = msg.reply.send((Err(e), false)); continue; }
                }
            }
        } else {
            None
        };
        *caller.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.cancel.flag.clone());
        *current_call.lock().unwrap_or_else(|e| e.into_inner()) = Some(HookCallContext {
            manifest: manifest.clone(),
            primitives: primitives.clone(),
            cookie_rotation: msg.cookie_rotation,
            account_id: msg.account_id,
            caller_cancelled: msg.cancel.flag,
            bound_access_token,
            hook_name: msg.hook.clone(),
            is_auth_hook: msg.is_auth_hook,
            allow_refresh_token_inject: msg.allow_refresh_token_inject,
            deadline: msg.deadline,
            host_errors: host_errors.clone(),
            call_seq,
            cancel_rx,
        });
        active_call_seq.store(call_seq, Ordering::Release);

        host_errors.lock().await.clear();

        let hook_name = msg.hook.clone();
        let payload_json = msg.payload_json;
        let ext_ref = &host_err_extractor;
        let call = context.async_with(
            async |ctx| -> Result<serde_json::Value, (LoomiError, bool)> {
                let ns: Object = ctx.globals().get("__loomiExports").map_err(|e| {
                    map_js_error(
                        &ctx,
                        e,
                        "load_exports",
                        &interrupted_by_deadline,
                        &oom_hit,
                        Some(ext_ref),
                        Some(&host_errors),
                    )
                })?;
                let func: Function = ns.get(hook_name.as_str()).map_err(|e| {
                    if oom_hit.load(Ordering::Acquire) {
                        return map_js_error(
                            &ctx,
                            e,
                            "load_hook",
                            &interrupted_by_deadline,
                            &oom_hit,
                            Some(ext_ref),
                            Some(&host_errors),
                        );
                    }
                    (
                        LoomiError::new(
                            ErrorCode::PluginManifestInvalid,
                            format!(
                                "plugin '{}' missing exported hook '{hook_name}'",
                                manifest.id
                            ),
                        ),
                        false,
                    )
                })?;
                let arg_val = ctx.json_parse(payload_json.as_str()).map_err(|e| {
                    map_js_error(
                        &ctx,
                        e,
                        "json_parse",
                        &interrupted_by_deadline,
                        &oom_hit,
                        Some(ext_ref),
                        Some(&host_errors),
                    )
                })?;
                let raw_ret: rquickjs::Value = func.call((arg_val,)).map_err(|e| {
                    map_js_error(
                        &ctx,
                        e,
                        &hook_name,
                        &interrupted_by_deadline,
                        &oom_hit,
                        Some(ext_ref),
                        Some(&host_errors),
                    )
                })?;
                let final_val = if raw_ret.is_promise() {
                    let promise: Promise = raw_ret.into_promise().ok_or_else(|| {
                        (
                            LoomiError::new(ErrorCode::PluginManifestInvalid, "bad promise"),
                            false,
                        )
                    })?;
                    promise
                        .into_future::<rquickjs::Value>()
                        .await
                        .map_err(|e| {
                            map_js_error(
                                &ctx,
                                e,
                                &hook_name,
                                &interrupted_by_deadline,
                                &oom_hit,
                                Some(ext_ref),
                                Some(&host_errors),
                            )
                        })?
                } else {
                    raw_ret
                };
                if final_val.is_undefined() || final_val.is_null() {
                    return Ok(serde_json::Value::Null);
                }
                let json_str = ctx
                    .json_stringify(final_val)
                    .map_err(|e| {
                        map_js_error(
                            &ctx,
                            e,
                            &hook_name,
                            &interrupted_by_deadline,
                            &oom_hit,
                            Some(ext_ref),
                            Some(&host_errors),
                        )
                    })?
                    .map(|s| s.to_string())
                    .transpose()
                    .map_err(|e| {
                        map_js_error(
                            &ctx,
                            e,
                            &hook_name,
                            &interrupted_by_deadline,
                            &oom_hit,
                            Some(ext_ref),
                            Some(&host_errors),
                        )
                    })?
                    .unwrap_or_else(|| "null".to_string());
                let parsed: serde_json::Value =
                    serde_json::from_str(&json_str).map_err(|e| (LoomiError::from(e), false))?;
                // Convert structured `{ __loomiError: true, code, message }` returns into LoomiError,
                // enforcing the business-error whitelist so plugins cannot forge host/system codes.
                if parsed
                    .get("__loomiError")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    let code_str = parsed
                        .get("code")
                        .and_then(|v| v.as_str())
                        .unwrap_or("PROVIDER_UPSTREAM_CHANGED");
                    let err_msg = parsed
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("plugin error");
                    let code = ErrorCode::from_code_str(code_str)
                        .filter(|c| is_allowed_plugin_return_code(*c))
                        .unwrap_or(ErrorCode::ProviderUpstreamChanged);
                    return Err((LoomiError::new(code, err_msg), false));
                }
                Ok(parsed)
            },
        );
        // A Promise with no host futures would otherwise keep this worker occupied.
        let call_res = tokio::select! {
            result = call => Some(result),
            _ = msg.reply.closed() => None,
        };

        // Revoke host access and cancel in-flight Futures before draining so no residual
        // microtask or un-polled Future can execute with this or a subsequent call's context.
        active_call_seq.store(0, Ordering::Release);
        let _ = cancel_tx.send(true);
        *current_call.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // Cancel only the interrupted invocation. Cleanup runs without host access,
        // and must not repeatedly see that caller's cancellation as a JS exception.
        *caller.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let mut drain_deadline = msg.deadline;
        if msg.reply.is_closed() {
            // Leave half of the 500 ms cancellation budget for the queued caller.
            const CANCEL_DRAIN_LIMIT: Duration = Duration::from_millis(250);
            drain_deadline = drain_deadline.min(Instant::now() + CANCEL_DRAIN_LIMIT);
            deadline_epoch_ms.store(
                drain_deadline.saturating_duration_since(origin).as_millis() as u64,
                Ordering::Release,
            );
        }
        drain_sandbox_after_call(&runtime, drain_deadline, &interrupted_by_deadline, &oom_hit)
            .await;
        deadline_epoch_ms.store(0, Ordering::Release);
        host_errors.lock().await.clear();

        let timed_out = interrupted_by_deadline.load(Ordering::Acquire);
        let hit_oom = oom_hit.load(Ordering::Acquire);
        let (out, is_host_http_timeout, runtime_fault) = if timed_out {
            (
                Err(LoomiError::new(
                    ErrorCode::PluginTimeout,
                    format!("plugin interrupted during {}", msg.hook),
                )),
                false,
                true,
            )
        } else if hit_oom {
            (
                Err(LoomiError::new(
                    ErrorCode::PluginOom,
                    format!("plugin exceeded 32 MiB memory limit during {}", msg.hook),
                )),
                false,
                true,
            )
        } else {
            let Some(call_res) = call_res else {
                continue;
            };
            match call_res {
                Ok(Ok(val)) => (Ok(val), false, false),
                Ok(Err((err, host_http_to))) => (Err(err), host_http_to, false),
                Err(job_err) => (
                    Err(LoomiError::new(
                        ErrorCode::PluginManifestInvalid,
                        format!("plugin microtask error in {}: {job_err}", msg.hook),
                    )),
                    false,
                    false,
                ),
            }
        };
        let err_code = out.as_ref().err().map(|e| e.code);
        let should_poison = runtime_fault
            || timed_out
            || hit_oom
            || matches!(err_code, Some(ErrorCode::PluginOom))
            || (matches!(err_code, Some(ErrorCode::PluginTimeout)) && !is_host_http_timeout);
        if should_poison {
            // A replacement must be able to claim the exhausted worker's heap immediately.
            drop((host_err_extractor, context, runtime));
            poisoned.store(true, Ordering::Release);
            let _ = msg.reply.send((out, true));
            break;
        }
        let _ = msg.reply.send((out, false));
    }
}

/// Unconditionally drains queued JS microtasks and cancelled/stale Rust Futures on the
/// QuickJS scheduler under the active deadline so nothing spills into the next hook call.
async fn drain_sandbox_after_call(
    runtime: &AsyncRuntime,
    deadline: Instant,
    interrupted_by_deadline: &AtomicBool,
    oom_hit: &AtomicBool,
) {
    if interrupted_by_deadline.load(Ordering::Acquire) || oom_hit.load(Ordering::Acquire) {
        return;
    }
    if !runtime.is_job_pending().await {
        return;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        interrupted_by_deadline.store(true, Ordering::Release);
        return;
    }
    let drain_fut = async {
        // idle() consumes the failed job. Retry only if there are more jobs, and
        // yield so a stream of rejected jobs cannot starve the async timer.
        while !interrupted_by_deadline.load(Ordering::Acquire)
            && !oom_hit.load(Ordering::Acquire)
            && runtime.is_job_pending().await
        {
            if runtime.idle().await.is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    if tokio::time::timeout(remaining, drain_fut).await.is_err() {
        interrupted_by_deadline.store(true, Ordering::Release);
    }
}

trait ModuleEvalHelper<'js> {
    fn evaluate_def_or_source(
        ctx: &rquickjs::Ctx<'js>,
        source: &str,
    ) -> rquickjs::Result<(Module<'js, rquickjs::module::Evaluated>, Promise<'js>)>;
}

impl<'js> ModuleEvalHelper<'js> for Module<'js, rquickjs::module::Declared> {
    fn evaluate_def_or_source(
        ctx: &rquickjs::Ctx<'js>,
        source: &str,
    ) -> rquickjs::Result<(Module<'js, rquickjs::module::Evaluated>, Promise<'js>)> {
        let declared = Module::declare(ctx.clone(), "plugin.js", source)?;
        declared.eval()
    }
}

fn is_allowed_plugin_return_code(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::InvalidUrl
            | ErrorCode::InvalidArgument
            | ErrorCode::AuthExpired
            | ErrorCode::ProviderUpstreamChanged
            | ErrorCode::ShareExpiredOrInvalid
            | ErrorCode::BadAccessCode
            | ErrorCode::QuotaExceeded
            | ErrorCode::CloudSpaceInsufficient
            | ErrorCode::UpstreamHttpError
            | ErrorCode::NetworkErrorOrTimeout
            | ErrorCode::CaptchaRequired
            | ErrorCode::CaptchaExpired
    )
}

fn map_js_error<'js>(
    ctx: &rquickjs::Ctx<'js>,
    err: rquickjs::Error,
    stage: &str,
    interrupted_by_deadline: &AtomicBool,
    oom_hit: &AtomicBool,
    host_err_extractor: Option<&Persistent<Function<'static>>>,
    host_errors: Option<&Arc<tokio::sync::Mutex<HostErrorRegistry>>>,
) -> (LoomiError, bool) {
    // 1. Deadline interrupt always wins as PluginTimeout(42) and poisons the worker.
    if interrupted_by_deadline.load(Ordering::Acquire) {
        let _ = ctx.catch();
        return (
            LoomiError::new(
                ErrorCode::PluginTimeout,
                format!("plugin interrupted during {stage}"),
            ),
            false,
        );
    }
    // 2. Allocator-recorded OOM is unforgeable and executes zero JS heap allocations.
    if oom_hit.load(Ordering::Acquire) || matches!(err, rquickjs::Error::Allocation) {
        let _ = ctx.catch();
        return (
            LoomiError::new(
                ErrorCode::PluginOom,
                format!("plugin exceeded 32 MiB memory limit during {stage}"),
            ),
            false,
        );
    }
    let caught = ctx.catch();
    let mut own_msg: Option<String> = None;
    let mut own_code: Option<String> = None;
    let mut own_stack: Option<String> = None;
    // 3. Extract unforgeable WeakMap classification using bootstrap-captured intrinsics.
    if let Some(ext) = host_err_extractor
        && !caught.is_undefined()
        && !caught.is_null()
    {
        match ext.clone().restore(ctx) {
            Ok(func) => match func.call::<_, rquickjs::Value>((caught.clone(),)) {
                Ok(info) => {
                    if oom_hit.load(Ordering::Acquire) {
                        return (
                            LoomiError::new(
                                ErrorCode::PluginOom,
                                format!("plugin exceeded 32 MiB memory limit during {stage}"),
                            ),
                            false,
                        );
                    }
                    if let Some(obj) = info.as_object() {
                        let host_err_id: Option<f64> = obj.get("hostErrId").ok().flatten();
                        own_msg = obj.get("message").ok().flatten();
                        own_code = obj.get("loomiCode").ok().flatten();
                        own_stack = obj.get("stack").ok().flatten();
                        if oom_hit.load(Ordering::Acquire) {
                            return (
                                LoomiError::new(
                                    ErrorCode::PluginOom,
                                    format!("plugin exceeded 32 MiB memory limit during {stage}"),
                                ),
                                false,
                            );
                        }

                        if let Some(id_num) = host_err_id
                            && id_num.is_finite()
                            && id_num >= 1.0
                            && let Some(registry) = host_errors
                            && let Ok(mut guard) = registry.try_lock()
                            && let Some(recorded) = guard.take(id_num as u64)
                        {
                            return (
                                LoomiError::new(recorded.code, recorded.message),
                                recorded.host_http_timeout,
                            );
                        }
                    }
                }
                Err(ext_err) => {
                    let _ = ctx.catch();
                    if oom_hit.load(Ordering::Acquire)
                        || matches!(ext_err, rquickjs::Error::Allocation)
                    {
                        return (
                            LoomiError::new(
                                ErrorCode::PluginOom,
                                format!("plugin exceeded 32 MiB memory limit during {stage}"),
                            ),
                            false,
                        );
                    }
                }
            },
            Err(restore_err) => {
                let _ = ctx.catch();
                if oom_hit.load(Ordering::Acquire)
                    || matches!(restore_err, rquickjs::Error::Allocation)
                {
                    return (
                        LoomiError::new(
                            ErrorCode::PluginOom,
                            format!("plugin exceeded 32 MiB memory limit during {stage}"),
                        ),
                        false,
                    );
                }
            }
        }
    }

    let detail = if !caught.is_undefined() && !caught.is_null() {
        if let Some(code_str) = own_code
            && let Some(code) = ErrorCode::from_code_str(&code_str)
            && is_allowed_plugin_return_code(code)
        {
            return (
                LoomiError::new(code, own_msg.unwrap_or_else(|| code_str.clone())),
                false,
            );
        }
        let msg = own_msg.unwrap_or_else(|| err.to_string());
        let stack = own_stack.unwrap_or_default();
        if stack.is_empty() {
            msg
        } else {
            format!("{msg} ({stack})")
        }
    } else {
        err.to_string()
    };

    (
        LoomiError::new(
            ErrorCode::PluginManifestInvalid,
            format!("JS error in {stage}: {detail}"),
        ),
        false,
    )
}
