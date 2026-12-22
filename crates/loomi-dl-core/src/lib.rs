pub mod accounts;
pub mod bt_engine;
pub mod captcha;
pub mod config;
pub mod db;
pub mod detect;
pub mod engine;
pub mod error;
pub mod events;
pub mod fs_util;
pub mod http_engine;
pub mod lock;
pub mod mega_crypto;
pub mod models;
pub mod oauth_loopback;
pub mod process_guard;
pub mod share_session;
pub mod ssrf;
pub mod staging;
pub mod stream_engine;
pub mod vault;

use std::sync::Once;

pub use accounts::AccountService;
pub use captcha::CaptchaStore;
pub use config::{
    ConfigOverrides, ResolvedConfig, StoredSettings, ensure_writable_data_dir, resolve_config,
    resolve_data_dir, resolve_ffmpeg_path,
};
pub use db::{MigrationHook, StateDb, TaskRow};
pub use detect::{DetectInvalidItem, DetectItem, DetectRequest, DetectResult, UrlDetector};
pub use engine::{CreateTaskRequest, CreateTaskResponse, EngineCore, TaskListView};
pub use error::{ErrorCode, ErrorDetail, LoomiError, LoomiResult, redact_url, redact_url_secrets};
pub use events::{EngineEvent, EventBroadcaster};
pub use fs_util::{
    atomic_write_file, check_disk_space_available, ensure_path_within, ensure_unique_target_path,
    ensure_writable_save_dir, sanitize_filename_segment, sanitize_relative_path,
};
pub use lock::DataDirLock;
pub use process_guard::JobObjectGuard;
pub use share_session::ShareSessionManager;
pub use staging::StagingCoordinator;
pub use vault::{AccountVault, CoreHostPrimitives, VaultMasterKeySource};

static CRYPTO_INIT: Once = Once::new();

/// Installs the `rustls` ring crypto provider idempotently before any TLS client is constructed.
/// Required because `reqwest` is compiled with `rustls-no-provider` to avoid `aws-lc-sys`
/// on Windows MSVC hosts without NASM/CMake.
#[allow(deprecated)]
pub fn init_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
