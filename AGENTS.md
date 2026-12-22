# AGENTS.md — loomi-dl Engineering Baseline

## 1. Architecture & Workspace Layout
- **Standalone Rust Workspace (Edition 2024, `MIT OR Apache-2.0`)**, physically decoupled from `Loomibase` with zero reverse dependencies.
- `crates/loomi-dl-core/`: pure Rust core library — error table (48 `ErrorCode` variants / 47 exit codes), domain models & cross-crate traits (`HostPrimitives`, `PluginRuntimeBridge`), 4-tier config resolution, `std::fs::File::try_lock` directory lock, SQLite WAL 9-table ledger (`rusqlite 0.44` with `Backup` hot-backup & rollback), DPAPI/`keyring`/`LOOMI_DL_MASTER_KEY` + `AES-256-GCM` vault, SSRF guard, offline/`--probe` detector, HTTP multi-connection Range engine, Mega `AES-128-CTR`/`CBC-MAC`, HLS/DASH + controlled `FFmpeg` (`CREATE_NO_WINDOW` + `JobObjectGuard`), `librqbit 9.1.0` BT adapter, OAuth loopback callback, staging/captcha/share-session coordinators, and `EngineCore`.
- `crates/loomi-dl-plugin/`: `rquickjs 0.15.0` single-threaded async sandbox (`32 MiB` memory limit, dual sync+async `30 s` timeout), strict `semver 1.0.28` + 64-char lowercase SHA-256 `manifest.json` & safe `.zip` validator, `host.{http,crypto,account,kv}` gateway, isolated `host.evalPure`, `sha256Template`, `secp256k1` signing, `updater` (Ed25519 detached `.sig` verification over raw `registry.json` bytes via `ring 0.17.14`, multi-`keyId` rotation, monotonic `.registry-state.json` anti-rollback, bounded primary/fallback fetches), and atomic hot-update/rollback/uninstall `PluginManager` (built-in SemVer supersedes stale lower-version overrides).
- `crates/loomi-dl-cli/`: single user executable `loomi-dl` (`fetch`, `pipe` NDJSON 48 methods, `serve` HTTP+SSE+OpenAPI 3 48 routes, `detect`, `plugins` including `check-updates`/`update`, `accounts`), embedding official `plugins/` via `build.rs` SHA-256 verification; plus standalone maintainer binary `loomi-dl-pack` (`src/bin/loomi_dl_pack.rs`: `keygen`, `build`, `verify`) keeping Ed25519 key generation and signing outside `loomi-dl.exe`.
- `plugins/{baidu,quark,pan123,mega,pikpak,pixeldrain,gofile,mediafire,buzzheavier,uc,lanzou,alipan,xunlei}/`: clean-room `apiVersion: 1` hot-updatable JS netdisk plugins.
- `docs/protocol/`: `pipe-ndjson-schema.json`, `plugin-api-v1.md`, `openapi.json`.

## 2. Key Build & Dependency Guardrails
- **Zero `aws-lc-sys` / NASM / CMake**: `reqwest` uses `rustls-no-provider` + `rustls/ring` (`init_crypto_provider()`); `librqbit` uses `default-features = false` with `sha1-crypto-hash` (no `rust-tls` / `disable-upload`).
- Use pure Rust `k256 0.14.0`, `to_sec1_point(false)` for uncompressed keys and the tuple returned by `sign_prehash_recoverable`. Keep `browser_handoff` responses and resolved sources in memory only.
- **DO NOT enable `rquickjs/rust-alloc`** (disables `set_memory_limit`) and never introduce `aws-lc-sys` or `nasm` into `Cargo.lock`.
- Production `v*` releases require `cargo test --locked -p loomi-dl-plugin test_release_requires_non_empty_official_public_keys -- --ignored --exact` (`1 passed; 0 failed`) plus `test_release_binary_ignores_test_registry_pubkey_env`.
- **Build & Test**:
  - `cargo check --workspace --tests`
  - `cargo test -p loomi-dl-core --tests`
  - `cargo test -p loomi-dl-plugin --tests`
  - `cargo test -p loomi-dl-cli --tests`

## 3. Security & Clean-Room Rules
- Clean-room implementation only; NEVER copy GPL/AGPL upstream source code.
- NEVER bind non-loopback `serve --host` without a non-empty Bearer token (`INVALID_CONFIG(12)`).
- NEVER fall back to plaintext credential storage when hardware vault and `LOOMI_DL_MASTER_KEY` are unavailable (`15`).
- Check plugin `allowedDomains` BEFORE DNS resolution (`41`).
- Keep `stdout` strictly for JSON/NDJSON/help/handshake; send all logs, `--verbose` progress, and CLI QR/OAuth prompts to `stderr`.
- NEVER store plugin Ed25519 private signing keys in Git or CI workflows/secrets, and NEVER expose any flag or env var that bypasses signature or SHA-256 verification in `--release` builds.
- NEVER delete sibling or user files sharing a `saveDir` during `tasks.remove(deleteFiles=true)`.
