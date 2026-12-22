# loomi-dl JS Plugin API Specification (`apiVersion: 1`)

Each plugin package contains two required files:

- `manifest.json`
- `plugin.js` (ES2023+ module executed in an isolated single-threaded QuickJS-NG sandbox with `32 MiB` RAM cap and `30 s` default hard call timeout; `loginQrPoll` and `executeStaging` extend to `60 s` under the default production timeout, with 90 s for UC staging to accommodate 60 one-second polling intervals and network I/O)

## 1. `manifest.json` Fields

- `id`: `^[a-z0-9][a-z0-9_-]{1,31}$` (no path separators)
- `name`: non-empty display name
- `version`: strict SemVer 2.0.0 (`semver::Version::parse`; no `/`, `\`, or `..` path characters)
- `apiVersion`: must be `1`
- `allowedDomains`: explicit host allowlist (wildcards `*`, ports, and paths forbidden)
- `allowedAuthDomains`: subset of `allowedDomains` permitted for host-injected credentials
- `authMethods`: non-empty subset of `["qr", "token", "oauth_loopback", "oauth_manual", "none"]`
- `credentialBinding`: `{ mode: "none" | "cookie" | "bearer" | "query_token" | "custom_header", headerName?, queryParam?, protectedCookieNames?: string[] }`
- `capabilities`: declarative capability labels
- `sha256`: 64-hex lowercase SHA-256 of `plugin.js` (strict lowercase hex, exact case-sensitive match)

Package `.zip` bounds: compressed `<= 5 MiB`, unpacked `<= 10 MiB`, entries `<= 64`, zero symlinks, zero Zip Slip traversal paths.

## 2. Sandbox `host` Primitives

- `host.http({ method, url, headers?, body?, jsonBody?, formBody?, authMode?: "none"|"account_default"|"refresh_token_inject", followRedirects?: true })`
  - Returns `{ status, url, headers, setCookies, bodyText?, bodyBase64? }`.
  - Every initial URL and 3xx redirect target is verified against SSRF rules and `manifest.allowedDomains` (`PLUGIN_DOMAIN_DENIED(41)`).
  - `account_default` injects credentials solely on `allowedAuthDomains` (managed account cookies take priority over same-named plugin cookies). On 302/303/307/308 redirects, credentials are retained only when the next hop remains in `allowedAuthDomains` and no `https -> http` scheme downgrade has occurred on the redirect chain (avoiding duplicate `queryParam` injection in `query_token` mode); leaving `allowedAuthDomains` or downgrading strips all credentials and sensitive headers.
  - `refresh_token_inject` is allowed only inside `refreshAuth` on `allowedAuthDomains` strictly on the initial hop (`hop == 0`, never on redirects); `"${HOST_REFRESH_TOKEN}"` and `"${HOST_ACCESS_TOKEN}"` are substituted in memory before TLS transmit.
  - Non-auth hooks strip `protectedCookieNames` from returned `setCookies`. During `checkAccount` with Cookie binding, Rust can rotate an existing managed cookie from a successful HTTPS response on an authorized domain. The hook must return `valid: true` and the vault must still hold the original account credentials. Scripts cannot read or replace those protected values.
- `host.sleep(ms)` — async bounded delay (`Promise<void>`), clamped to `0..=15000` ms and strictly bounded by the active hook deadline and cancellation signal (`PLUGIN_TIMEOUT(42)` if sleeping past the deadline).
- `host.crypto.{md5, sha1, sha256, hmacSha256, aesEncrypt, aesDecrypt, aes128EcbDecrypt, base64, base64Decode, base64DecodeUrlToHex, hexToUtf8, randomHex}`
  - `aes128EcbDecrypt(keyHex, dataHex)` accepts two hexadecimal strings. `keyHex` must decode to exactly 16 bytes and `dataHex` must decode to a non-empty byte sequence whose length is a multiple of 16. It decrypts each block with AES-128-ECB without padding and returns the plaintext as lowercase hexadecimal. Leading and trailing whitespace in either argument is ignored.
  - If either argument is not valid hexadecimal, the key length is not 16 bytes, or the data is empty or not block-aligned, the function returns an empty string. It does not throw a JavaScript exception for these failures.
  - `base64Decode(b64)` strips all ASCII whitespace (` `, `\t`, `\r`, `\n`), normalizes URL-safe `-`/`_` to `+`/`/`, rejects lengths with `len % 4 == 1`, and pads missing `=` before Base64 decoding. Decoded bytes are interpreted as strict UTF-8 first; only if UTF-8 fails are they decoded via GB18030 without BOM handling and accepted only when `had_errors == false`. Invalid Base64, bad padding, or bytes invalid in both encodings return `""` without throwing or emitting `\u{FFFD}`.
  - `hexToUtf8(hexStr)` trims whitespace, decodes hex bytes, and performs strict UTF-8 decoding (returning `""` on invalid hex or invalid UTF-8).
  - `randomHex(byteLen)` clamps `byteLen` to `1..=64` and returns a lowercase CSPRNG-derived hex string of length `byteLen * 2`.
- `host.account.getContext()` — non-sensitive account metadata only (zero plaintext credentials).
- `host.kv.get(key)` / `host.kv.set(key, val)` — encrypted per-`(providerId, accountId)` KV store (`<= 64 KiB` total).

## 3. Exported Async Hooks

- `match({ url })`
- `openShare(req)` / `listDir(req)` — `listDir` may optionally return `shareMetaPatch` (an object merged one level deep into `shareMeta` across pages/subdirectories so maps such as `fileMeta`, `dirPaths`, and `directUrls` accumulate without overwriting earlier keys).
- `planDownload(req)` / `executeStaging(req)` / `queryStaging(req)` / `cleanupStaging(req)` — `queryStaging` receives `{ stagingBatchKey, entryIds, entries, handoff, shareId, shareMeta }`, where each item in `entries` contains `{ entryId, name, relPath, sizeBytes }` for child-file name reconciliation.
- `resolveSource(req)` / `refreshCaptcha(req)`
- `loginQrStart(req)` / `loginQrPoll(req)` / `loginToken(req)`
- `loginOAuthStart(req)` / `loginOAuthFinish(req)` / `refreshAuth(req)` / `checkAccount(req)`

Structured business errors return `{ __loomiError: true, code: "<ERROR_CODE>", message: "..." }`.
Plugins can submit credentials for storage only through the structured return value of `loginQrPoll` (when `status === "completed"`), `loginToken`, `loginOAuthFinish`, and `refreshAuth`. Rust may also rotate an existing managed cookie during `checkAccount` under the conditions described in `host.http` above.

## Extended v1 hooks

- `host.crypto.secp256k1PublicKey(privKeyHex)` returns an uncompressed SEC1 public key. `host.crypto.secp256k1Sign(privKeyHex, msgUtf8)` signs SHA-256 of UTF-8 input using deterministic ECDSA. Both return 130 lowercase hex characters (public key or `r || s || recoveryId`) or the empty string for invalid keys.
- `host.crypto.sha256Template(template)` substitutes `${HOST_ACCESS_TOKEN}` in Rust and returns a SHA-256 hex digest. Missing credentials or a template without the placeholder yield the empty string. Bearer binding merges managed cookies ahead of plugin cookies on authorized domains only.
- `host.evalPure({script, globals?, expression})` evaluates in a fresh runtime without host APIs. Both script and expression must be nonempty. Their limits are 256 KiB and 4 KiB. Omitted or undefined globals default to an empty object. JSON globals allow at most 16 levels and 256 KiB. All inputs together allow 516 KiB. The heap limit is 4 MiB and the deadline is 2 seconds or the remaining hook time. Cancellation interrupts evaluation and `host.sleep`. Success returns `{ok:true,valueJson}` with undefined encoded as `"null"`. Failure returns `{ok:false,code,error}` with `INVALID_ARGUMENT`, `PLUGIN_TIMEOUT`, `PLUGIN_OOM` or `EVAL_ERROR`.
- `planDownload` can lower the connection count with `recommendedMaxConnections` from 1 through 8. Anonymous downloads with `allowAnonymous` and VIP accounts allow up to 8 connections. Other signed-in accounts allow 2. `resolveSource.redirectHeaderAllowlist` is an optional array of domains without wildcards, ports or paths. HTTPS downgrade protection still applies. `resolveSource.hashSha256` is an optional 64-character hex SHA-256 digest (accepted on initial resolution, browser handoff, or automatic refresh); when valid, the host persists it per task entry and verifies downloaded output unless an explicit user `--checksum` / `expectedChecksum` overrides it.
- Automatic expansion permits up to 2,000 files and 30 list calls. For larger selections, use `share.open` followed by `share.list_dir`.

## Browser verification

`openShare`, `listDir`, `resolveSource`, `executeStaging`, `queryStaging`, `loginToken`, `checkAccount` and `refreshAuth` may return the following object to request manual browser verification.

```json
{"status":"captcha_required","challengeType":"browser_handoff","captchaId":"gate","challengeUrl":"https://example.org/verify","acceptedHandoffModes":["direct_url","cookies"],"hint":"Complete verification in a browser."}
```

Task challenges last 300 seconds. Submit `challengeId` and an accepted `directUrl`, `cookies` or `creditKey` using `captcha.submit`. A direct URL may include cookies, user agent and extra headers even when only `direct_url` is offered. These values apply only to the submitted link. Verification pages require manual completion in a browser. The original image-code flow accepts `code` for 120 seconds. A repeated challenge returns `retry`. Cancellation pauses the task. Browser credentials remain in memory and `req.handoff` is available to subsequent share, directory, staging, reconciliation and source calls. `req.accessCode` carries the current share password into directory and source requests, including refresh. On refresh, `resolveSource` receives `refresh: true` and an optional `downloadError` containing at most 8 KiB of JSON from an HTTP 403 response. A refreshed `redirectHeaderAllowlist` replaces the previous provider list. A single-file source may set `preferServerFilename: true` to use the response filename before the page name. An explicit user filename still wins.

Stateless share or login requests return `CAPTCHA_REQUIRED` (23) with challenge details. Retry `share.open` with `handoff`, or include `creditKey` in the login JSON when requested. CLI users can repeat `fetch` with `--cookie` and repeated `--header KEY:VALUE` arguments or provide the verified direct URL. Never include secrets in challenge hints, share metadata, or errors.
