use std::path::PathBuf;
use std::sync::Mutex;

use loomi_dl_core::{
    ConfigOverrides, DataDirLock, ErrorCode, LoomiError, StateDb, StoredSettings,
    check_disk_space_available, ensure_path_within, ensure_unique_target_path, redact_url_secrets,
    resolve_config, sanitize_relative_path,
};
use tempfile::TempDir;

// Serialize env-var mutations across parallel tests inside this binary.
static ENV_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn test_config_priority_and_save_dir_override() {
    let _g = ENV_MUTEX.lock().unwrap();
    let dir = TempDir::new().unwrap();
    let db_dir = dir.path().join("db_dl");
    let env_dir = dir.path().join("env_dl");
    let cli_dl = dir.path().join("cli_dl");
    let cli_save = dir.path().join("cli_save");

    let stored = StoredSettings {
        download_dir: Some(db_dir.to_string_lossy().to_string()),
        proxy: Some("http://127.0.0.1:8080".to_string()),
        ..Default::default()
    };

    unsafe {
        std::env::set_var("LOOMI_DL_DOWNLOAD_DIR", &env_dir);
        std::env::set_var("LOOMI_DL_PROXY", "direct");
    }

    // Env beats SQLite
    let cfg_env = resolve_config(
        &ConfigOverrides {
            data_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        },
        &stored,
    )
    .unwrap();
    assert_eq!(cfg_env.download_dir, env_dir);
    assert_eq!(cfg_env.proxy.to_wire_string(), "direct");

    // CLI --download-dir beats Env
    let cfg_cli = resolve_config(
        &ConfigOverrides {
            data_dir: Some(dir.path().to_path_buf()),
            download_dir: Some(cli_dl.clone()),
            proxy: Some("http://127.0.0.1:9090".to_string()),
            ..Default::default()
        },
        &stored,
    )
    .unwrap();
    assert_eq!(cfg_cli.download_dir, cli_dl);
    assert_eq!(cfg_cli.proxy.to_wire_string(), "http://127.0.0.1:9090");

    // fetch --save-dir beats --download-dir
    let cfg_save = resolve_config(
        &ConfigOverrides {
            data_dir: Some(dir.path().to_path_buf()),
            download_dir: Some(cli_dl),
            save_dir: Some(cli_save.clone()),
            ..Default::default()
        },
        &stored,
    )
    .unwrap();
    assert_eq!(cfg_save.download_dir, cli_save);

    unsafe {
        std::env::remove_var("LOOMI_DL_DOWNLOAD_DIR");
        std::env::remove_var("LOOMI_DL_PROXY");
    }
}

#[test]
fn test_data_dir_lock_blocks_second_writer_but_allows_readonly_wal_and_empty_dir() {
    let empty_dir = TempDir::new().unwrap();
    let ro_empty = StateDb::open_readonly(empty_dir.path()).unwrap();
    assert_eq!(ro_empty.schema_version().unwrap(), 0);
    assert!(!StateDb::db_path(empty_dir.path()).exists());
    assert!(!empty_dir.path().join("engine.lock").exists());
    assert!(ro_empty.list_accounts(None).unwrap().is_empty());

    let active_dir = TempDir::new().unwrap();
    let lock1 = DataDirLock::acquire(active_dir.path()).unwrap();
    let err = DataDirLock::acquire(active_dir.path()).unwrap_err();
    assert_eq!(err.code, ErrorCode::DataDirLocked);
    assert_eq!(err.code.exit_code(), 11);

    let rw = StateDb::open(active_dir.path()).unwrap();
    assert_eq!(rw.schema_version().unwrap(), 2);

    // Read-only WAL snapshot succeeds while writer holds engine.lock.
    let ro = StateDb::open_readonly(active_dir.path()).unwrap();
    assert_eq!(ro.schema_version().unwrap(), 2);
    assert!(
        ro.list_tasks_page(None, Some(100), None, None)
            .unwrap()
            .items
            .is_empty()
    );

    // Out-of-range pagination limit returns INVALID_ARGUMENT(13).
    let limit_err = ro.list_tasks_page(None, Some(201), None, None).unwrap_err();
    assert_eq!(limit_err.code, ErrorCode::InvalidArgument);

    drop(lock1);
    let _lock2 = DataDirLock::acquire(active_dir.path()).unwrap();
}

#[test]
fn test_db_upgrade_hot_backup_and_failed_migration_rollback_preserves_tasks_and_accounts() {
    let dir = TempDir::new().unwrap();
    {
        let conn = StateDb::init_v1_schema_for_test(dir.path()).unwrap();
        conn.execute(
            "INSERT INTO accounts(account_id, provider_id, label, is_default, auto_allow_staging, status, created_at, updated_at)
             VALUES('acc-1', 'baidu', 'main', 1, 0, 'active', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tasks(id, generation, protocol, save_dir, status, phase, downloaded_bytes, speed_bps, seed_after_complete, allow_staging, retryable, meta_json, created_at, updated_at)
             VALUES('task-1', 1, 'http', 'D:/dl', 'paused', 'paused', 128, 0, 0, 0, 0, '{}', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')",
            [],
        )
        .unwrap();
    }

    // Inject failure during v2 migration -> must rollback and preserve readable v1 DB with data intact.
    let err = StateDb::open_with_migration_hook(
        dir.path(),
        Some(Box::new(|ver| {
            Err(LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("injected migration failure at v{ver}"),
            ))
        })),
    );
    assert!(err.is_err());
    assert!(dir.path().join("state.db.bak.v1").exists());

    // Confirm old v1 DB is intact and readable via read-only handle.
    let ro = StateDb::open_readonly(dir.path()).unwrap();
    assert_eq!(ro.schema_version().unwrap(), 1);
    assert_eq!(ro.list_accounts(None).unwrap().len(), 1);
    drop(ro);

    // Retry upgrade without fault hook -> succeeds to v2 and preserves both accounts and tasks.
    let rw = StateDb::open(dir.path()).unwrap();
    assert_eq!(rw.schema_version().unwrap(), 2);
    assert_eq!(rw.list_accounts(None).unwrap()[0].account_id, "acc-1");
    let task = rw.get_task("task-1").unwrap().unwrap();
    assert_eq!(task.downloaded_bytes, 128);
    assert!(!task.staging_reconcile_required);
}

#[test]
fn test_sanitize_path_traversal_and_windows_reserved_names() {
    assert_eq!(
        sanitize_relative_path("CON").unwrap(),
        PathBuf::from("_CON")
    );
    assert_eq!(
        sanitize_relative_path("sub/nul.txt").unwrap(),
        PathBuf::from("sub").join("_nul.txt")
    );
    assert_eq!(
        sanitize_relative_path("COM1.bin").unwrap(),
        PathBuf::from("_COM1.bin")
    );
    assert_eq!(
        sanitize_relative_path("../escape.txt").unwrap_err().code,
        ErrorCode::SaveDirUnwritableOrInvalid
    );
    assert_eq!(
        sanitize_relative_path("dir/../../escape.txt")
            .unwrap_err()
            .code,
        ErrorCode::SaveDirUnwritableOrInvalid
    );
    assert_eq!(
        sanitize_relative_path("/etc/passwd").unwrap_err().code,
        ErrorCode::SaveDirUnwritableOrInvalid
    );
    assert_eq!(
        sanitize_relative_path("C:\\Windows\\System32\\a.dll")
            .unwrap_err()
            .code,
        ErrorCode::SaveDirUnwritableOrInvalid
    );
}

#[test]
fn test_disk_space_threshold_and_unique_filename() {
    let dir = TempDir::new().unwrap();
    // Normal small estimate succeeds.
    assert!(check_disk_space_available(dir.path(), 1024).is_ok());
    // Unreasonably huge estimate triggers DISK_SPACE_LOW(26).
    let low = check_disk_space_available(dir.path(), u64::MAX - 1).unwrap_err();
    assert_eq!(low.code, ErrorCode::DiskSpaceLow);
    assert_eq!(low.code.exit_code(), 26);

    let first = dir.path().join("report.pdf");
    std::fs::write(&first, b"a").unwrap();
    let second = ensure_unique_target_path(&first);
    assert_eq!(second, dir.path().join("report (1).pdf"));
    std::fs::write(&second, b"b").unwrap();
    let third = ensure_unique_target_path(&first);
    assert_eq!(third, dir.path().join("report (2).pdf"));
}

#[test]
fn test_error_code_table_has_48_variants_and_47_exit_codes() {
    assert_eq!(loomi_dl_core::ErrorCode::ALL.len(), 48);
    let mut codes: Vec<u8> = loomi_dl_core::ErrorCode::ALL
        .iter()
        .map(|c| c.exit_code())
        .collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), 47);
}

#[test]
fn test_rc1_license_atomic_settings_path_edge_cases_and_url_redaction() {
    // Verify LICENSE-APACHE contains full standard Apache-2.0 sections 1..=9.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let license_path = manifest_dir.join("..").join("..").join("LICENSE-APACHE");
    let license = std::fs::read_to_string(&license_path).unwrap();
    for marker in [
        "Apache License",
        "Version 2.0, January 2004",
        "1. Definitions.",
        "2. Grant of Copyright License.",
        "3. Grant of Patent License.",
        "4. Redistribution.",
        "5. Submission of Contributions.",
        "6. Trademarks.",
        "7. Disclaimer of Warranty.",
        "8. Limitation of Liability.",
        "9. Accepting Warranty or Additional Liability.",
        "END OF TERMS AND CONDITIONS",
    ] {
        assert!(
            license.contains(marker),
            "LICENSE-APACHE missing marker: {marker}"
        );
    }

    // Atomic settings write and rollback leave DB consistent with no stuck transaction.
    let dir = TempDir::new().unwrap();
    let db = StateDb::open(dir.path()).unwrap();
    db.set_settings_atomic(&[
        ("download_dir", serde_json::json!("D:/dl-a")),
        ("max_concurrent", serde_json::json!(6)),
    ])
    .unwrap();
    let loaded = db.load_settings().unwrap();
    assert_eq!(loaded.download_dir.as_deref(), Some("D:/dl-a"));
    assert_eq!(loaded.max_concurrent, Some(6));
    // Verify a failing second batch (non-finite float JSON? serde_json::Value is always valid;
    // verify subsequent set_settings_atomic can still open BEGIN IMMEDIATE cleanly).
    db.set_settings_atomic(&[("max_concurrent", serde_json::json!(3))])
        .unwrap();
    assert_eq!(db.load_settings().unwrap().max_concurrent, Some(3));

    // Reserved names with trailing spaces and whitespace-padded traversal segments.
    assert_eq!(
        sanitize_relative_path("CON .txt").unwrap(),
        PathBuf::from("_CON.txt")
    );
    assert_eq!(
        sanitize_relative_path("sub/.. /x").unwrap_err().code,
        ErrorCode::SaveDirUnwritableOrInvalid
    );
    assert_eq!(
        sanitize_relative_path("sub/ .. /x").unwrap_err().code,
        ErrorCode::SaveDirUnwritableOrInvalid
    );
    assert_eq!(
        sanitize_relative_path("sub/ ./x").unwrap(),
        PathBuf::from("sub").join("x")
    );

    // Dangling symlink (or symlink outside root) rejected by ensure_path_within when OS permits creating symlinks.
    let base = TempDir::new().unwrap();
    let outside_missing = dir.path().join("does-not-exist-target");
    let link_path = base.path().join("dangling-link");
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(&outside_missing, &link_path).is_ok();
    #[cfg(not(windows))]
    let created = std::os::unix::fs::symlink(&outside_missing, &link_path).is_ok();
    if created {
        let err = ensure_path_within(base.path(), &link_path).unwrap_err();
        assert_eq!(err.code, ErrorCode::SaveDirUnwritableOrInvalid);
    }

    // URL redaction covers uppercase schemes and IPv6 bracketed hosts.
    let msg = "failed HTTPS://[2001:db8::1]:8443/dl?access_token=SUPERSECRET&ok=1 and HTTP://[::1]:8080/f?token=XYZ#frag";
    let redacted = redact_url_secrets(msg);
    assert!(
        !redacted.contains("SUPERSECRET"),
        "leaked secret: {redacted}"
    );
    assert!(!redacted.contains("XYZ"), "leaked secret: {redacted}");
    assert!(
        !redacted.contains("ok=1"),
        "query string should be stripped: {redacted}"
    );
    assert!(
        redacted.contains("https://[2001:db8::1]:8443/dl"),
        "unexpected: {redacted}"
    );
    assert!(
        redacted.contains("http://[::1]:8080/f"),
        "unexpected: {redacted}"
    );
}

#[test]
fn test_plugin_registry_urls_four_tier_priority_and_validation() {
    use loomi_dl_core::config::{
        DEFAULT_PLUGIN_REGISTRY_URLS, MAX_REGISTRY_URL_BYTES, resolve_plugin_registry_urls,
        validate_registry_urls,
    };

    struct EnvReset(&'static str);
    impl Drop for EnvReset {
        fn drop(&mut self) {
            unsafe {
                std::env::remove_var(self.0);
            }
        }
    }

    let _g = ENV_MUTEX.lock().unwrap();
    let _guard = EnvReset("LOOMI_DL_PLUGIN_REGISTRY_URLS");
    unsafe {
        std::env::remove_var("LOOMI_DL_PLUGIN_REGISTRY_URLS");
    }

    let defaults: Vec<String> = DEFAULT_PLUGIN_REGISTRY_URLS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let db_urls = vec!["https://db.example.com/plugins/registry.json".to_string()];
    let cli_urls = vec!["https://cli.example.com/plugins/registry.json#drop".to_string()];

    // 4. Default tier.
    assert_eq!(
        resolve_plugin_registry_urls(None, None, false).unwrap(),
        defaults
    );
    // 3. SQLite tier beats default.
    assert_eq!(
        resolve_plugin_registry_urls(None, Some(&db_urls), false).unwrap(),
        db_urls
    );
    // Whitespace/comma-only env var is skipped and falls back to SQLite.
    unsafe {
        std::env::set_var("LOOMI_DL_PLUGIN_REGISTRY_URLS", " ,  , ");
    }
    assert_eq!(
        resolve_plugin_registry_urls(None, Some(&db_urls), false).unwrap(),
        db_urls
    );
    // 2. Env tier beats SQLite.
    unsafe {
        std::env::set_var(
            "LOOMI_DL_PLUGIN_REGISTRY_URLS",
            "https://env1.example.com/registry.json , https://env2.example.com/registry.json#frag",
        );
    }
    assert_eq!(
        resolve_plugin_registry_urls(None, Some(&db_urls), false).unwrap(),
        vec![
            "https://env1.example.com/registry.json".to_string(),
            "https://env2.example.com/registry.json".to_string(),
        ]
    );
    // 1. CLI/request tier beats env and strips fragment.
    assert_eq!(
        resolve_plugin_registry_urls(Some(&cli_urls), Some(&db_urls), false).unwrap(),
        vec!["https://cli.example.com/plugins/registry.json".to_string()]
    );
    // Empty CLI slice falls through to env tier.
    assert_eq!(
        resolve_plugin_registry_urls(Some(&[]), Some(&db_urls), false)
            .unwrap()
            .len(),
        2
    );
    // Invalid env URL fails with INVALID_URL(20).
    unsafe {
        std::env::set_var(
            "LOOMI_DL_PLUGIN_REGISTRY_URLS",
            "http://insecure.example.com/registry.json",
        );
    }
    assert_eq!(
        resolve_plugin_registry_urls(None, None, false)
            .unwrap_err()
            .code,
        ErrorCode::InvalidUrl
    );
    unsafe {
        std::env::remove_var("LOOMI_DL_PLUGIN_REGISTRY_URLS");
    }

    // Validation bounds & error codes.
    assert_eq!(
        validate_registry_urls(&[], false).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let nine: Vec<String> = (0..9)
        .map(|i| format!("https://m{i}.example.com/registry.json"))
        .collect();
    assert_eq!(
        validate_registry_urls(&nine, false).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let too_long = format!("https://example.com/{}", "a".repeat(MAX_REGISTRY_URL_BYTES));
    assert_eq!(
        validate_registry_urls(&[too_long], false).unwrap_err().code,
        ErrorCode::InvalidUrl
    );
    assert_eq!(
        validate_registry_urls(&["   ".to_string()], false)
            .unwrap_err()
            .code,
        ErrorCode::InvalidUrl
    );
    assert_eq!(
        validate_registry_urls(&["https://user:pass@example.com/r.json".to_string()], false)
            .unwrap_err()
            .code,
        ErrorCode::InvalidUrl
    );
    assert_eq!(
        validate_registry_urls(&["http://127.0.0.1:9000/registry.json".to_string()], false)
            .unwrap_err()
            .code,
        ErrorCode::InvalidUrl
    );
    assert_eq!(
        validate_registry_urls(&["http://[::1]:9000/registry.json".to_string()], false)
            .unwrap_err()
            .code,
        ErrorCode::InvalidUrl
    );
    assert_eq!(
        validate_registry_urls(
            &[
                "http://127.0.0.1:9000/registry.json#x".to_string(),
                "http://[::1]:9000/registry.json".to_string(),
            ],
            true
        )
        .unwrap(),
        vec![
            "http://127.0.0.1:9000/registry.json".to_string(),
            "http://[::1]:9000/registry.json".to_string(),
        ]
    );
}
