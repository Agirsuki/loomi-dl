use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use loomi_dl_core::ConfigOverrides;

/// Exact bilingual zero-argument guide matching `spec.md` §4.1.
pub const EMPTY_USAGE_GUIDE: &str = "\
loomi-dl — 独立可插拔多协议与网盘下载引擎（HTTP / HLS·DASH / BT / 可热更新 JS 网盘插件）
常用示例:
  loomi-dl fetch \"https://example.com/file.zip\" --save-dir \"D:\\Downloads\"
  loomi-dl detect \"粘贴分享文案或链接\"
  loomi-dl pipe --data-dir \"D:\\LoomiDL\"
  loomi-dl serve --port 0
  loomi-dl plugins list
  loomi-dl accounts list
  loomi-dl --help
";

#[derive(Debug, Parser)]
#[command(
    name = "loomi-dl",
    version,
    about = "Independent pluggable multi-protocol & netdisk download engine"
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Args)]
pub struct GlobalArgs {
    #[arg(long, global = true, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    #[arg(long, global = true, value_name = "DIR")]
    pub download_dir: Option<PathBuf>,

    #[arg(long, global = true, value_name = "PATH")]
    pub ffmpeg_path: Option<PathBuf>,

    #[arg(long, global = true, value_name = "URL|system|direct")]
    pub proxy: Option<String>,

    #[arg(long, global = true, default_value_t = false)]
    pub verbose: bool,
}

impl GlobalArgs {
    pub fn to_overrides(&self, save_dir: Option<PathBuf>, allow_loopback: bool) -> ConfigOverrides {
        ConfigOverrides {
            data_dir: self.data_dir.clone(),
            download_dir: self.download_dir.clone(),
            save_dir,
            ffmpeg_path: self.ffmpeg_path.clone(),
            proxy: self.proxy.clone(),
            plugin_registry_urls: None,
            allow_loopback_downloads: allow_loopback,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Download one or more URLs, magnet links, or local `.torrent` paths once and exit.
    Fetch(FetchArgs),
    /// Run headless stdin/stdout NDJSON IPC daemon mode.
    Pipe(PipeArgs),
    /// Run local loopback HTTP REST + SSE + OpenAPI 3 daemon mode.
    Serve(ServeArgs),
    /// Classify links/text offline (or with `--probe` bounded HTTP sniffing).
    Detect(DetectArgs),
    /// Manage hot-updatable JS netdisk plugins.
    Plugins(PluginsArgs),
    /// Manage per-provider encrypted accounts.
    Accounts(AccountsArgs),
}

#[derive(Debug, Clone, Args)]
pub struct FetchArgs {
    #[arg(long, value_name = "COOKIE")]
    pub cookie: Option<String>,
    #[arg(long = "header", value_name = "KEY:VALUE")]
    pub headers: Vec<String>,
    #[arg(value_name = "SOURCE")]
    pub sources: Vec<String>,

    #[arg(long, value_name = "DIR")]
    pub save_dir: Option<PathBuf>,

    #[arg(long, value_name = "ALG:HEX")]
    pub checksum: Option<String>,

    #[arg(long, value_name = "CODE")]
    pub access_code: Option<String>,

    #[arg(long, value_name = "ACCOUNT_ID")]
    pub account_id: Option<String>,

    #[arg(long, default_value_t = false)]
    pub allow_staging: bool,

    #[arg(long, default_value_t = false)]
    pub allow_loopback_downloads: bool,
}

#[derive(Debug, Clone, Args)]
pub struct PipeArgs {
    #[arg(long, default_value_t = false)]
    pub allow_loopback_downloads: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,

    #[arg(long, default_value_t = 0)]
    pub port: u16,

    #[arg(long, env = "LOOMI_DL_TOKEN")]
    pub token: Option<String>,

    #[arg(long, default_value_t = false)]
    pub allow_loopback_downloads: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DetectArgs {
    #[arg(value_name = "TEXT")]
    pub text: Option<String>,

    #[arg(long, default_value_t = false)]
    pub probe: bool,
}

#[derive(Debug, Clone, Args)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub action: PluginAction,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PluginAction {
    List,
    Install {
        #[arg(value_name = "PATH")]
        path: PathBuf,
    },
    Reload {
        #[arg(value_name = "ID")]
        id: Option<String>,
    },
    Enable {
        #[arg(value_name = "ID")]
        id: String,
    },
    Disable {
        #[arg(value_name = "ID")]
        id: String,
    },
    Rollback {
        #[arg(value_name = "ID")]
        id: String,
    },
    Uninstall {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Check official signed plugin registry for updates without modifying disk state.
    CheckUpdates {
        #[arg(long = "registry-url", value_name = "URL")]
        registry_urls: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_loopback_downloads: bool,
    },
    /// Download, verify, and atomically apply official plugin updates.
    Update {
        #[arg(value_name = "ID")]
        ids: Vec<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long = "registry-url", value_name = "URL")]
        registry_urls: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_loopback_downloads: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct AccountsArgs {
    #[command(subcommand)]
    pub action: AccountAction,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliLoginMethod {
    Token,
    Qr,
    Oauth,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AccountAction {
    List,
    Login {
        #[arg(value_name = "PROVIDER")]
        provider: String,

        #[arg(long, value_enum)]
        method: CliLoginMethod,

        #[arg(long, value_name = "ID")]
        account_id: Option<String>,

        #[arg(long, value_name = "LABEL")]
        label: Option<String>,

        #[arg(long, value_name = "TOKEN")]
        token: Option<String>,

        #[arg(long, default_value_t = false)]
        non_tty_wait: bool,
    },
    Check {
        #[arg(value_name = "ID")]
        id: String,
    },
    SetDefault {
        #[arg(value_name = "ID")]
        id: String,
    },
    SetStagingPolicy {
        #[arg(value_name = "ID")]
        id: String,

        #[arg(long, action = clap::ArgAction::Set)]
        auto: bool,
    },
    Remove {
        #[arg(value_name = "ID")]
        id: String,
    },
}
