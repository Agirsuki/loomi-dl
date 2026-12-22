# loomi-dl

Independent, clean-room, pluggable multi-protocol & netdisk download engine written in Rust (`MIT OR Apache-2.0`).

Repository & releases: <https://github.com/Agirsuki/loomi-dl>

## Capabilities

- **Single binary, three interfaces**:
  - `fetch`: one-shot CLI downloads (`0` ok, `1` partial success, `21`/`22`/`23` non-interactive login/staging/captcha exit)
  - `pipe`: headless `stdin`/`stdout` NDJSON IPC daemon (48 methods, no port conflicts, serialized lines, 7 event types)
  - `serve`: local loopback HTTP REST + SSE + OpenAPI 3 daemon (48 routes, 256-bit random Bearer token by default; rejects non-loopback `--host` without `--token` / `LOOMI_DL_TOKEN`)
- **Native Rust transport core**: HTTP multi-connection Range resume with manual `psl` redirect header isolation, fake-HTML double check, MD5/SHA-256 verification, Mega `AES-128-CTR` random-access decryption & `CBC-MAC`, HLS/DASH parsing with controlled `FFmpeg` lossless muxing (`CREATE_NO_WINDOW` + `JobObjectGuard`), and pure-Rust BitTorrent/magnet via `librqbit 9.1.0`.
- **Sandboxed, signed hot-updatable JS plugins**: isolated `rquickjs 0.15.0` (QuickJS-NG) sandbox (`32 MiB` RAM cap, `30 s` dual sync+async timeout, pre-DNS domain allowlist, `${HOST_REFRESH_TOKEN}` in-memory refresh injection, Zip Slip protection). Supports explicit-only Ed25519-signed updates with anti-rollback tracking (`plugins check-updates` / `plugins update` / `plugins rollback`). Built-in plugins automatically supersede older local overrides on startup and reload.
- **Hardware-encrypted multi-account vault**: Windows DPAPI / OS Keyring / `LOOMI_DL_MASTER_KEY` + `AES-256-GCM`, failing closed (`15`) with zero plaintext fallback.

## Official Built-in Plugins (13)

All 13 clean-room `apiVersion: 1` plugins are embedded via `build.rs` with strict SemVer and lowercase SHA-256 verification:

| Plugin ID | Version | Notes |
| :--- | :--- | :--- |
| `alipan` | `1.0.0` | Alipan share & download plugin |
| `baidu` | `1.0.0` | Baidu Netdisk share & download plugin |
| `buzzheavier` | `1.0.0` | Buzzheavier direct link plugin |
| `gofile` | `1.0.0` | Gofile share & download plugin |
| `lanzou` | `1.0.0` | Lanzou share & download plugin |
| `mediafire` | `1.0.0` | MediaFire share & download plugin |
| `mega` | `1.0.0` | Mega link & `AES-128-CTR`/`CBC-MAC` plugin |
| `pan123` | `1.0.0` | 123Pan share & download plugin |
| `pikpak` | `1.0.0` | PikPak share & download plugin |
| `pixeldrain` | `1.0.0` | Pixeldrain direct link plugin |
| `quark` | `1.0.0` | Quark Netdisk share & download plugin |
| `uc` | `1.0.0` | UC Netdisk share & download plugin |
| `xunlei` | `1.0.0` | Xunlei Netdisk share & download plugin |

## Quick Start

```powershell
# Print bilingual guide
loomi-dl

# Download one or more URLs
loomi-dl fetch "https://example.com/file.zip" --save-dir "D:\Downloads"

# Offline link detection (pass --probe for bounded HTTP sniffing)
loomi-dl detect "https://pan.baidu.com/s/1abc 提取码: ab12"

# Headless NDJSON pipe mode
loomi-dl pipe --data-dir "D:\LoomiDL"

# Loopback HTTP + SSE + OpenAPI 3 server (random Bearer token by default)
loomi-dl serve --port 0

# Non-loopback bind requires a non-empty Bearer token (via --token or LOOMI_DL_TOKEN)
$env:LOOMI_DL_TOKEN = "your-strong-random-token"
loomi-dl serve --host 0.0.0.0 --port 8765

# List plugins and encrypted accounts
loomi-dl plugins list
loomi-dl accounts list

# Explicitly check, apply, and roll back official signed plugin updates (zero background polling)
loomi-dl plugins check-updates
loomi-dl plugins update --all
loomi-dl plugins update baidu quark
loomi-dl plugins rollback baidu
```

Note: `plugins update` requires either `--all` (upgrades installed official plugins only and preserves disabled state) or explicit plugin IDs (also installs `new_official_available` plugins), never both together. `plugins check-updates` is strictly read-only and performs zero disk writes.

## Configuration & Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `LOOMI_DL_DATA_DIR` | Override engine data directory (config, SQLite `state.db`, vault, plugin overrides) |
| `LOOMI_DL_MASTER_KEY` | Optional master key fallback when OS hardware vault / keyring is unavailable (never falls back to plaintext) |
| `LOOMI_DL_TOKEN` | Bearer token for `loomi-dl serve` (required when binding a non-loopback `--host`) |
| `LOOMI_DL_PLUGIN_REGISTRY_URLS` | Comma-separated plugin registry mirror URLs (`https://`, max 8 entries, `<= 2048` bytes each) |

Plugin registry URL resolution precedence (highest to lowest):

1. Per-command / per-request `--registry-url` (repeatable) or `registryUrls`
2. `LOOMI_DL_PLUGIN_REGISTRY_URLS`
3. SQLite `settings.plugin_registry_urls` (persisted via `pipe` `settings.update` or `PATCH /v1/settings`; pass `[]` to reset)
4. Built-in defaults:
   - Primary: `https://updates.loomistudio.dev/loomi-dl/plugins/registry.json`
   - Fallback: `https://agirsuki.github.io/loomi-dl/loomi-dl/plugins/registry.json`

Release builds (`--release`) always verify Ed25519 signatures over raw `registry.json` bytes using compiled-in `OFFICIAL_PLUGIN_PUBLIC_KEYS` and provide no flag or environment variable to disable verification.

## Verifying Release Downloads (`SHA256SUMS.txt`)

Download the release `.zip` archive, optional `-pdb.zip` symbol package, and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Agirsuki/loomi-dl/releases), then verify integrity before running:

```powershell
# Inspect expected hash in SHA256SUMS.txt
Get-Content .\SHA256SUMS.txt

# Compare actual lowercase SHA-256 of the downloaded archive
$zip = "loomi-dl-v0.1.0-x86_64-pc-windows-msvc.zip"
$actual = (Get-FileHash -Algorithm SHA256 .\$zip).Hash.ToLowerInvariant()
$expected = (Select-String -Path .\SHA256SUMS.txt -Pattern "\s\s$([regex]::Escape($zip))$").Line.Split(" ")[0]
if ($actual -ceq $expected) { "OK: $zip" } else { throw "SHA-256 mismatch: expected $expected, got $actual" }
```

GitHub Releases also publishes native SHA-256 asset digests and Sigstore build provenance attestations (`gh attestation verify .\$zip --repo Agirsuki/loomi-dl`).

### Windows SmartScreen Notice

`v0.1.0` binaries are **not** commercially code-signed. Because Microsoft removed instant SmartScreen reputation bypasses from EV certificates in August 2024, Windows Defender SmartScreen may display an "Unknown publisher" prompt when downloading `loomi-dl.exe` through a browser. Always verify the archive against `SHA256SUMS.txt`, GitHub's native asset digest, or the build provenance attestation before running.

## Build & Test

```powershell
cargo fmt --all -- --check
cargo check --workspace --tests --locked
cargo test -p loomi-dl-core --tests --locked
cargo test -p loomi-dl-plugin --tests --locked
cargo test -p loomi-dl-cli --tests --locked

# Build optimized release binary with standalone PDB symbols
cargo build --release --locked -p loomi-dl-cli --bin loomi-dl
# Outputs: target/release/loomi-dl.exe and target/release/loomi_dl.pdb
```

## Maintainer Offline Plugin Packing (`loomi-dl-pack`)

Ed25519 key generation and signing live exclusively in the standalone maintainer binary `loomi-dl-pack` (never embedded in `loomi-dl.exe`). Keep signing keys offline outside the repository tree; never commit them or place them in CI secrets.

```powershell
# Build maintainer tool
cargo build --locked -p loomi-dl-cli --bin loomi-dl-pack

# 1. Generate an offline Ed25519 keypair outside the repo (stdout prints keyId & publicKeyBase64 only)
.\target\debug\loomi-dl-pack.exe keygen --out "$env:USERPROFILE\.loomi-dl-keys\official.pkcs8"

# 2. Build deterministic flat ZIPs, signed registry.json / registry.json.sig, SHA256SUMS.txt, and root _headers
.\target\debug\loomi-dl-pack.exe build `
  --plugins-dir plugins `
  --out-dir .\dist\plugin-site `
  --private-key "$env:USERPROFILE\.loomi-dl-keys\official.pkcs8" `
  --revision 1 `
  --base-url "https://updates.loomistudio.dev/loomi-dl/plugins" `
  --base-url "https://github.com/Agirsuki/loomi-dl/releases/download/plugins-r1"

# 3. Verify the static site bundle offline (read-only)
.\target\debug\loomi-dl-pack.exe verify --dir .\dist\plugin-site
```

Before tagging a production `v*` release, populate `OFFICIAL_PLUGIN_PUBLIC_KEYS` in `crates/loomi-dl-plugin/src/updater.rs` with the generated `(keyId, publicKeyBase64)`. `.github/workflows/release.yml` enforces `test_release_requires_non_empty_official_public_keys` and blocks publishing until it passes.

## License

Dual-licensed under `MIT OR Apache-2.0`. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
