# Changelog

All notable changes to `loomi-dl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-22

### Added

- **Single binary with three interfaces (`loomi-dl`)**:
  - `fetch`: one-shot CLI downloads with structured exit codes (`0` ok, `1` partial success, `21`/`22`/`23` non-interactive login/staging/captcha exit).
  - `pipe`: headless `stdin`/`stdout` NDJSON IPC daemon (48 methods, serialized lines, 7 event types).
  - `serve`: local loopback HTTP REST + SSE + OpenAPI 3 daemon (48 routes, 256-bit random Bearer token by default; rejects non-loopback `--host` without `--token` / `LOOMI_DL_TOKEN`).
- **Multi-protocol native Rust transport core (`loomi-dl-core`)**:
  - HTTP multi-connection Range resume with manual `psl` redirect header isolation, fake-HTML double check, and MD5/SHA-256 verification.
  - Mega `AES-128-CTR` random-access decryption and `CBC-MAC` verification.
  - HLS/DASH parsing with controlled `FFmpeg` lossless muxing (`CREATE_NO_WINDOW` + `JobObjectGuard`).
  - Pure-Rust BitTorrent/magnet downloads via `librqbit 9.1.0`.
  - SQLite WAL 9-table state ledger (`rusqlite 0.44`, schema version 2) with hot backup, rollback, and `std::fs::File::try_lock` directory locking.
  - Hardware-encrypted multi-account vault (Windows DPAPI / OS Keyring / `LOOMI_DL_MASTER_KEY` + `AES-256-GCM`) failing closed (`15`) with zero plaintext fallback.
  - SSRF guard with pre-DNS domain checks, offline/`--probe` link detection, and staging/captcha/share-session coordinators.
- **Sandboxed JS plugin runtime and 13 official clean-room plugins (`loomi-dl-plugin`)**:
  - `rquickjs 0.15.0` (QuickJS-NG) single-threaded async sandbox (`32 MiB` memory limit, `30 s` dual sync+async timeout, domain allowlist checked before DNS resolution, `${HOST_REFRESH_TOKEN}` in-memory injection, isolated `host.evalPure`, `sha256Template`, pure-Rust `secp256k1` signing, and Zip Slip protection).
  - Embedded `apiVersion: 1` plugins verified via `build.rs` SHA-256: `alipan`, `baidu`, `buzzheavier`, `gofile`, `lanzou`, `mediafire`, `mega`, `pan123`, `pikpak`, `pixeldrain`, `quark`, `uc`, and `xunlei`.
  - Strict `semver::Version::parse` and 64-character lowercase hex SHA-256 manifest validation; built-in plugins automatically supersede stale lower-version user overrides on load and reload while clearing stale rollback pointers; `PluginView` exposes `sha256` and `builtinVersion`.
- **Signed official plugin online updates and offline maintainer toolchain**:
  - Explicit-only `plugins check-updates` / `plugins update` (symmetric across CLI, `pipe`, and REST) with zero background polling and zero disk writes during `check-updates`.
  - Detached Ed25519 signature verification over raw `registry.json` UTF-8 bytes reusing `ring 0.17.14`, multi-`keyId` rotation support, `sig.keyId == registry.keyId` verification, expiry check (300 s clock skew allowance), monotonic `revision` anti-rollback ledger (`.registry-state.json`, atomic write, fail-closed `12` on corruption), primary/fallback mirror URLs with query-string `.sig` derivation and redaction, bounded downloads (`1 MiB` registry, `4 KiB` signature, `5 MiB` `.zip`), atomic hot-swap with rollback, and cancellation cleanup.
  - 4-tier plugin registry URL configuration (`--registry-url` / request > `LOOMI_DL_PLUGIN_REGISTRY_URLS` > SQLite `settings.plugin_registry_urls` > built-in Cloudflare Pages primary and GitHub Pages fallback).
  - Standalone maintainer binary `loomi-dl-pack` (`keygen`, `build`, `verify`) keeping Ed25519 key generation and signing strictly out of user-facing `loomi-dl.exe`, emitting deterministic flat `.zip` archives, `registry.json`, `registry.json.sig`, `SHA256SUMS.txt`, and root `_headers`.
- **Release engineering & CI/CD**:
  - `[profile.release]` configuration (`opt-level = 3`, `lto = "thin"`, `codegen-units = 4`, `debug = "line-tables-only"`, `strip = "none"`) with standalone `.pdb` symbols.
  - Dynamic `env!("CARGO_PKG_VERSION")` OpenAPI `info.version` matching `--version` and `/v1/health`.
  - SHA-pinned GitHub Actions CI (`.github/workflows/ci.yml`) and immutable draft-first release workflow (`.github/workflows/release.yml`) with non-empty official public key gate, zero-backdoor release test, `SHA256SUMS.txt`, and build provenance attestation.
  - Dual-licensed under `MIT OR Apache-2.0`.

### Security

- Production `--release` builds omit the debug-only `LOOMI_DL_TEST_REGISTRY_PUBKEY` test hook and expose no flag or environment variable to bypass signature or SHA-256 verification.
- Zero `aws-lc-sys`, NASM, CMake, or `rquickjs/rust-alloc` dependencies.
- Signing keys are generated and stored offline outside any repository tree and are never committed to Git or referenced by CI workflows.
