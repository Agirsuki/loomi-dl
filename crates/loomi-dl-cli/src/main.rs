mod cli;
mod cmd_fetch;
mod cmd_manage;
mod openapi;
mod pipe;
mod serve;

include!(concat!(env!("OUT_DIR"), "/builtin_plugins.rs"));

use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use clap::Parser;
use loomi_dl_core::{
    AccountVault, ConfigOverrides, CoreHostPrimitives, DataDirLock, EngineCore, LoomiError,
    LoomiResult, StateDb, ensure_writable_data_dir, init_crypto_provider, resolve_config,
    resolve_data_dir,
};
use loomi_dl_plugin::PluginManager;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Command, EMPTY_USAGE_GUIDE};

/// Shared engine assembler used by `fetch`, `pipe`, `serve`, and mutating management commands.
pub async fn build_engine(
    overrides: &ConfigOverrides,
) -> LoomiResult<(DataDirLock, Arc<EngineCore>)> {
    init_crypto_provider();
    let data_dir = resolve_data_dir(overrides.data_dir.as_deref())?;
    ensure_writable_data_dir(&data_dir)?;
    let lock = DataDirLock::acquire(&data_dir)?;
    let db = Arc::new(StateDb::open(&data_dir)?);
    let stored = db.load_settings()?;
    let cfg = resolve_config(overrides, &stored)?;
    let vault = Arc::new(AccountVault::open(&data_dir)?);
    let proxy = Arc::new(RwLock::new(cfg.proxy.clone()));
    let primitives = Arc::new(CoreHostPrimitives::new(
        vault.clone(),
        db.clone(),
        cfg.allow_loopback_downloads,
        proxy.clone(),
    ));
    let plugins = PluginManager::new(&data_dir, db.clone(), primitives, BUILTIN_PLUGINS).await?;
    let engine = EngineCore::new(cfg, db, vault, plugins, proxy).await?;

    // Hook global Ctrl+C (and SIGTERM on Unix) to cancel and flush gracefully within 5s.
    let cancel_sig = engine.root_cancel().clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => { cancel_sig.cancel(); }
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => { cancel_sig.cancel(); }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            cancel_sig.cancel();
        }
    });

    Ok((lock, engine))
}

#[tokio::main]
async fn main() -> ExitCode {
    init_crypto_provider();

    // Force ALL diagnostic logs strictly to stderr so stdout carries pure JSON/NDJSON/help.
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();

    // Zero arguments print bilingual guide and exit 0 (`spec.md` §4.1).
    if std::env::args_os().len() <= 1 {
        print!("{EMPTY_USAGE_GUIDE}");
        return ExitCode::from(0);
    }

    // Internal helper flag for refreshing `docs/protocol/openapi.json` deterministically.
    if std::env::args().nth(1).as_deref() == Some("--print-openapi") {
        let doc = openapi::build_openapi_doc();
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        return ExitCode::from(0);
    }

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            // Let `--help` / `--version` exit 0 cleanly to stdout; errors go to stderr.
            let exit_code = if err.use_stderr() { 12 } else { 0 };
            let _ = err.print();
            return ExitCode::from(exit_code);
        }
    };

    let Some(ref cmd) = cli.command else {
        print!("{EMPTY_USAGE_GUIDE}");
        return ExitCode::from(0);
    };

    let res: Result<u8, LoomiError> = match cmd {
        Command::Fetch(args) => cmd_fetch::run_fetch(&cli.global, args).await,
        Command::Pipe(args) => pipe::run_pipe(&cli.global, args).await,
        Command::Serve(args) => serve::run_serve(&cli.global, args).await,
        Command::Detect(args) => cmd_manage::run_detect(&cli.global, args).await,
        Command::Plugins(args) => cmd_manage::run_plugins(&cli.global, args).await,
        Command::Accounts(args) => cmd_manage::run_accounts(&cli.global, args).await,
    };

    match res {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let detail = err.to_detail();
            eprintln!(
                "{}",
                serde_json::to_string(&detail).unwrap_or_else(|_| err.to_string())
            );
            ExitCode::from(err.code.exit_code())
        }
    }
}
