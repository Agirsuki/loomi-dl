// Official clean-room xunlei plugin, apiVersion 1.

const changed = "PROVIDER_UPSTREAM_CHANGED",
  expired = "SHARE_EXPIRED_OR_INVALID",
  quota = "QUOTA_EXCEEDED",
  auth = "AUTH_EXPIRED",
  password = "BAD_ACCESS_CODE";
function fail(code = changed, message = code) {
  return { __loomiError: true, code, message };
}
function json(response) {
  try {
    return JSON.parse(response.bodyText);
  } catch {
    return null;
  }
}
function browser(
  challengeUrl,
  acceptedHandoffModes = ["direct_url", "cookies"],
) {
  return {
    status: "captcha_required",
    challengeType: "browser_handoff",
    captchaId: host.crypto.randomHex(12),
    challengeUrl,
    acceptedHandoffModes,
    hint: "Complete verification in your browser, then retry.",
  };
}
function headers(req) {
  const h = req.handoff;
  return {
    ...h?.extraHeaders,
    ...(h?.cookies ? { Cookie: h.cookies } : {}),
    ...(h?.userAgent ? { "User-Agent": h.userAgent } : {}),
  };
}
function entry(id, name, parentId = "", parentPath = "", isDir = false, size) {
  return {
    entryId: String(id),
    name,
    parentId,
    relPath: parentPath ? parentPath + "/" + name : name,
    isDir,
    ...(Number.isSafeInteger(size) && size >= 0 ? { sizeBytes: size } : {}),
  };
}

const ownerKey = "staging_owners",
  ownerTTL = 24 * 3600 * 1000,
  // The host accounts for all keys after serializing the encrypted KV map.
  accountKvBytes = 64 * 1024,
  batchLimit = 100,
  restoreScanAttempts = 3,
  restoreScanPollMs = 300;
const enc = encodeURIComponent;
function issue(data) {
  return data?.__loomiError || data?.challengeType;
}
async function owners() {
  const raw = await host.kv.get(ownerKey);
  const active = raw ? JSON.parse(raw) : {};
  for (const [key, item] of Object.entries(active))
    if (Date.now() - item.createdAt > ownerTTL) delete active[key];
  return active;
}
export async function planDownload(req) {
  return {
    needsStaging: true,
    cleanupMode: "move_to_trash",
    fileCount: req.entries?.length || 0,
    totalBytes:
      req.entries?.reduce((sum, e) => sum + (e.sizeBytes || 0), 0) || 0,
  };
}
function requestOrder(req) {
  return host.crypto.sha256(JSON.stringify([req.shareId, req.entryIds]));
}
// With a fixed, nonempty key, INVALID_ARGUMENT from kv.set means the
// serialized account map would exceed the vault quota. Other failures are fatal.
async function storeIfFits(key, value) {
  try {
    await host.kv.set(key, value);
    return true;
  } catch (error) {
    if (error.loomiCode !== "INVALID_ARGUMENT") throw error;
    return false;
  }
}
async function saveOwners(map, name) {
  const ledger = JSON.stringify(map);
  if (await storeIfFits(ownerKey, ledger)) return;
  // A cloud write must keep its recovery checkpoint ahead of disposable tokens.
  const cached = await host.kv.get(cacheKey);
  if (cached && cached !== "[]") {
    await host.kv.set(cacheKey, "[]");
    if (await storeIfFits(ownerKey, ledger)) return;
  }
  return incomplete(name, fail("INVALID_ARGUMENT", "Staging ledger exceeds account KV capacity"));
}
async function remember(req, ref, stagedFileIds = []) {
  const { accountId } = await host.account.getContext(),
    batch = req.stagingBatchKey;
  if (!accountId || !batch || !ref) return fail();
  const map = await owners(),
    cloudDirName = "loomi-" + batch;
  map[batch] = {
    stagingRef: ref,
    cloudDirName,
    accountId,
    createdAt: Date.now(),
    requestOrder: requestOrder(req),
    stagedFileIds,
  };
  const error = await saveOwners(map, cloudDirName);
  if (error) return error;
  const stagedFids = Object.create(null);
  stagedFileIds.forEach((id, i) => (stagedFids[req.entryIds[i]] = id));
  return {
    exists: true,
    stagingRef: ref,
    stagedFids,
    cloudDirName,
    ownerAccountId: accountId,
    stagingBatchKey: batch,
    cleanupMode: "move_to_trash",
  };
}
// A failed batch may already own files. Keep the account-scoped record for
// reconciliation and never claim a folder by name alone.
function incomplete(name, error = fail()) {
  return fail(error.code, error.message + ". Check staging directory " + name + " before retrying.");
}
export async function executeStaging(req) {
  const ids = req.entryIds;
  if (!req.stagingBatchKey || !Array.isArray(ids) || !ids.length ||
      ids.some((id) => typeof id !== "string" || !id) ||
      new Set(ids).size !== ids.length)
    return fail("INVALID_ARGUMENT");
  const name = "loomi-" + req.stagingBatchKey;
  const map = await owners();
  if (map[req.stagingBatchKey]) return queryStaging(req);
  // Estimate the full ordered result with source IDs before creating a folder.
  // The vault remains authoritative for actual returned IDs and other keys.
  const estimate = { ...map, [req.stagingBatchKey]: { stagedFileIds: ids } };
  if (JSON.stringify({ [ownerKey]: JSON.stringify(estimate) }).length > accountKvBytes)
    return fail("INVALID_ARGUMENT", "Staging request exceeds account KV capacity");
  const folder = await mkdir(name, req.handoff?.creditKey);
  if (issue(folder)) return folder;
  const folderId = folder.file?.id || folder.id;
  if (!folderId) return fail();
  const ref = String(folderId);
  const recorded = await remember(req, ref);
  if (issue(recorded)) return recorded;
  return finishBatches(req, ref, []);
}

async function finishBatches(req, ref, staged) {
  const ids = req.entryIds, name = "loomi-" + req.stagingBatchKey;
  const seen = new Set(staged);
  for (let start = staged.length; start < ids.length; start += batchLimit) {
    const batch = ids.slice(start, start + batchLimit);
    const result = await copy(req, batch, ref, seen);
    if (result?.__loomiError)
      return result.code === "INVALID_ARGUMENT" ? result : incomplete(name, result);
    if (result?.challengeType) return result;
    if (
      !Array.isArray(result) ||
      result.length !== batch.length ||
      result.some((v) => !v || seen.has(String(v)))
    )
      return incomplete(name);
    for (const id of result) {
      seen.add(String(id));
      staged.push(String(id));
    }
    const saved = await remember(req, ref, staged);
    if (issue(saved) || start + batch.length === ids.length) return saved;
  }
  return incomplete(name);
}
// Reconciliation must never alias a different directory or ambiguous duplicate filenames.
export async function queryStaging(req) {
  const name = "loomi-" + req.stagingBatchKey;
  const stored = (await owners())[req.stagingBatchKey];
  const root = await scan(null, req.handoff?.creditKey);
  if (issue(root)) return root;
  const found = root.filter((item) => item.dir && item.name === name);
  if (!found.length && !stored) return { exists: false };
  const { accountId } = await host.account.getContext();
  if (found.length !== 1 || !found[0].id || stored?.accountId !== accountId ||
      stored.cloudDirName !== name || stored.stagingRef !== String(found[0].id))
    return incomplete(name);
  const ref = stored.stagingRef;
  const ids = req.entryIds || [];
  const savedIds = stored.stagedFileIds;
  if (!savedIds || !Array.isArray(ids) || new Set(ids).size !== ids.length)
    return incomplete(name);
  const offset = Object.keys(savedIds).length;
  if (offset > ids.length) return incomplete(name);
  // Older ledgers keyed every staged ID by source. Only migrate a verified
  // prefix. The compact representation binds the complete request order.
  const compact = Array.isArray(savedIds);
  if (compact ? stored.requestOrder !== requestOrder(req)
      : !ids.slice(0, offset).every((id) => Object.hasOwn(savedIds, id)))
    return incomplete(name);
  const staged = compact ? savedIds : ids.slice(0, offset).map((id) => savedIds[id]);
  const pending = stored.pending;
  if (!compact && pending && (!Array.isArray(pending.sources) ||
      pending.sources.length !== Math.min(ids.length - offset, batchLimit) ||
      pending.sources.some((id, i) => ids[offset + i] !== id)))
    return incomplete(name);
  const files = await scan(ref, req.handoff?.creditKey);
  if (issue(files)) return files;
  if (pending?.moving && files.length > offset) {
    // The move may have committed just before the previous invocation timed out.
    const batch = ids.slice(offset, offset + batchLimit);
    if (batch.length !== pending.moving.length) return incomplete(name);
    const merged = staged.concat(pending.moving.map(String));
    if (!ownsFiles(files, merged)) return incomplete(name);
    const saved = await remember(req, ref, merged);
    if (issue(saved) || files.length === ids.length) return saved;
    return finishBatches(req, ref, merged);
  }
  if (pending?.directRef && files.length > offset) {
    // Files restored straight into ref may have committed before saving the checkpoint.
    const batch = ids.slice(offset, offset + batchLimit);
    const matched = matchRestoredFiles(
      files,
      batch,
      req,
      new Set(staged.map(String)),
    );
    if (!matched) return incomplete(name);
    const merged = staged.concat(matched);
    if (!ownsFiles(files, merged)) return incomplete(name);
    const saved = await remember(req, ref, merged);
    if (issue(saved) || files.length === ids.length) return saved;
    return finishBatches(req, ref, merged);
  }
  if (!ownsFiles(files, staged)) return incomplete(name);
  if (offset === ids.length) return remember(req, ref, staged);
  // A known task can be polled. Only explicit rejections can be submitted
  // again after checking all previously moved IDs in their original order.
  if (
    !stored.restoreFailed &&
    (!pending ||
      (!pending.task &&
        !pending.syncComplete &&
        !pending.badAccessCode &&
        !pending.captchaPending &&
        !req.handoff?.creditKey))
  )
    return incomplete(name);
  if (!compact) {
    const map = await owners();
    map[req.stagingBatchKey] = { ...stored, stagedFileIds: staged, requestOrder: requestOrder(req) };
    if (pending) delete pending.sources;
    const error = await saveOwners(map, name);
    if (error) return error;
  }
  return finishBatches(req, ref, staged);
}

function ownsFiles(files, staged) {
  if (!staged || !Array.isArray(files)) return false;
  const expected = new Set(Object.values(staged));
  return expected.size === Object.keys(staged).length &&
    files.length === expected.size &&
    files.every((file) => !file.dir && file.id && expected.delete(String(file.id)));
}

export async function cleanupStaging(req) {
  const { accountId } = await host.account.getContext(),
    key = req.stagingBatchKey,
    ref = req.stagingRef;
  const map = await owners(),
    record = map[key];
  const retained = {
    status: "retained_manual",
    deleted: false,
    reason: "ownership_verification_failed",
  };
  if (
    !key ||
    key !== req.expectedBatchKey ||
    !ref ||
    ref !== req.expectedStagingRef ||
    !accountId ||
    accountId !== req.expectedAccountId ||
    record?.stagingRef !== ref ||
    record.accountId !== accountId ||
    record.cloudDirName !== "loomi-" + key
  )
    return retained;
  const dirs = await scan(null);
  if (issue(dirs)) return retained;
  const matching = dirs.filter((d) => d.dir && d.name === record.cloudDirName);
  if (matching.length !== 1 || String(matching[0].id) !== ref)
    return retained;
  const children = await scan(ref);
  const pendingSafe =
    !record.pending ||
    (record.pending.captchaPending === true &&
      !record.pending.task &&
      !record.pending.syncComplete &&
      !record.pending.moving &&
      !record.pending.directRef);
  if (issue(children) || !pendingSafe || !ownsFiles(children, record.stagedFileIds))
    return retained;
  const result = await trash(ref);
  if (issue(result)) return result;
  delete map[key];
  await host.kv.set(ownerKey, JSON.stringify(map));
  return { status: "trashed", deleted: true };
}

const api = "https://api-pan.xunlei.com/drive/v1",
  user = "https://xluser-ssl.xunlei.com/v1",
  webReferer = "https://pan.xunlei.com/";
const defaultClient = "Xqp0kJBXWhwaTpB6",
  defaultClientVersion = "1.93.53",
  packageName = "pan.xunlei.com",
  webSalts = [
    "yTP3WC",
    "5GS1SSNCRObOc7",
    "atqEtdbML",
    "4bZLdTk4gM/3EfnvrvEoI4X7Wc1kB9",
    "3+14s9a",
    "w/UlY/dGNHm9rGQyXV1Co7",
    "PO7YhjkWCuNQvUz",
    "HMUQU//0/H9",
    "lMZdYAwM7XV4LWKHh/CQutSM6i",
    "UdCArKGY2405k+2V6ZRKx",
    "8btgR",
    "jm5q/Q3hR3XTMPxB2oGTVhWBs",
    "0l+U5Z",
    "mEnUV9xgNE84QuEJ1OX+eljUDIX",
    "YUivl+m5coDiNXOrboAAcTYH5",
  ],
  cacheKey = "captcha_tokens",
  cacheLimit = 16;
async function resolveClientVersion() {
  const raw = await host.kv.get("client_version_override");
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length >= 1 && trimmed.length <= 64) return trimmed;
  }
  return defaultClientVersion;
}
async function resolveCaptchaSalts() {
  const raw = await host.kv.get("captcha_salts_override");
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (
        Array.isArray(parsed) &&
        parsed.length >= 1 &&
        parsed.length <= 32 &&
        parsed.every((item) => typeof item === "string")
      ) {
        return parsed;
      }
    } catch {
      // Invalid override safely falls back to the built-in web salts.
    }
  }
  return webSalts;
}
function calcCaptchaSign(clientId, clientVersion, deviceId, salts) {
  const timestamp = String(Date.now());
  let acc = clientId + clientVersion + packageName + deviceId + timestamp;
  for (let i = 0; i < salts.length; i++) {
    acc = host.crypto.md5(acc + salts[i]);
  }
  return { timestamp, captchaSign: "1." + acc };
}
async function saveUserIdIfChanged(uid) {
  if (uid === undefined || uid === null || String(uid) === "") return;
  const next = String(uid);
  const cur = await host.kv.get("user_id");
  if (cur !== next) await host.kv.set("user_id", next);
}
async function saveCaptchaTokens(cache) {
  cache.length = Math.min(cache.length, cacheLimit);
  // Evict oldest actions first. Even if nothing fits, drive can use its
  // current token in memory and request another on the next call.
  while (!(await storeIfFits(cacheKey, JSON.stringify(cache)))) {
    if (!cache.length) return;
    cache.pop();
  }
}
export async function match(req) {
  const raw = String(req?.url || req || "");
  const m = /^https?:\/\/pan\.xunlei\.com\/s\/([\w-]+)/i.exec(raw);
  if (!m) return null;
  const pwdMatch = raw.match(/[?&](?:pwd|pass_code)=([^&#]+)/i);
  let accessCodeHint = null;
  if (pwdMatch) {
    try {
      accessCodeHint = decodeURIComponent(pwdMatch[1]);
    } catch {
      accessCodeHint = pwdMatch[1];
    }
  }
  return { providerId: "xunlei", shareId: m[1], accessCodeHint };
}
function checked(response) {
  const data = json(response);
  if (!data) return fail();
  const review = data.reviewurl || data.review_url || data.data?.reviewurl;
  if (review) return browser(review, ["credit_key"]);
  const code = data.error || data.error_description || data.error_code;
  if ([data.share_status, data.error, data.error_description, data.error_code]
      .some((field) => /PASS_CODE_EMPTY|PASS_CODE_ERROR/i.test(field))) return fail(password);
  if (
    (data.share_status && data.share_status !== "OK") ||
    response.status === 404
  )
    return fail(expired);
  if (response.status === 401 || /unauthenticated|token_expired/i.test(code))
    return fail(auth);
  if (/space_not_enough/i.test(code)) return fail("CLOUD_SPACE_INSUFFICIENT");
  if (data.error_code === 9 || code === "captcha_invalid")
    return fail("CAPTCHA_REQUIRED");
  if (response.status >= 400 || code) return fail();
  return data;
}
async function identity(options = {}) {
  const stored = await host.kv.get("device_id");
  let device = options.deviceId || stored;
  if (!device) device = host.crypto.randomHex(16);
  if (!/^[0-9a-f]{32}$/i.test(device)) return fail("INVALID_ARGUMENT");
  const client =
    options.clientId || (await host.kv.get("client_id")) || defaultClient;
  const clientVersion = await resolveClientVersion();
  if (device !== stored) await host.kv.set("device_id", device);
  if (options.clientId) await host.kv.set("client_id", client);
  return {
    "X-Device-Id": device,
    "X-Client-Id": client,
    "X-Client-Version": clientVersion,
    Referer: webReferer,
  };
}
async function login(options, refresh = false) {
  const h = await identity(options);
  if (issue(h)) return h;
  const credentials = options.refreshToken
    ? { grant_type: "refresh_token", refresh_token: options.refreshToken }
    : {
        username: String(options.username || "").replace(/^\+86/, ""),
        password: options.password,
      };
  if (!options.refreshToken && (!credentials.username || !credentials.password))
    return fail("INVALID_ARGUMENT");
  if (options.creditKey) h["X-Captcha-Token"] = options.creditKey;
  const response = await host.http({
    method: "POST",
    url: user + "/auth/" + (options.refreshToken ? "token" : "signin"),
    authMode: refresh ? "refresh_token_inject" : "none",
    headers: h,
    jsonBody: {
      ...credentials,
      client_id: h["X-Client-Id"],
      device_id: h["X-Device-Id"],
    },
  });
  const data = checked(response);
  if (issue(data)) return data;
  if (!data.access_token || !data.refresh_token) return fail();
  await saveUserIdIfChanged(data.user_id);
  return {
    credentials: {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      expiresAt: data.expires_in
        ? Math.floor(Date.now() / 1000) + Number(data.expires_in)
        : undefined,
    },
    profile: { uid: data.user_id },
  };
}
export async function loginToken(req) {
  const raw = req.tokenInput?.trim();
  if (!raw) return fail("INVALID_ARGUMENT");
  if (raw.startsWith("{")) {
    let options;
    try {
      options = JSON.parse(raw);
    } catch {
      return fail("INVALID_ARGUMENT");
    }
    return login(options);
  }
  return login({ refreshToken: raw.replace(/^rt:/, "") });
}
export async function refreshAuth(req) {
  return login({
    refreshToken: "$" + "{HOST_REFRESH_TOKEN}",
    creditKey: req.handoff?.creditKey,
  }, true);
}
async function drive(route, body, creditKey, methodOverride) {
  const h = await identity();
  if (issue(h)) return h;
  const method = methodOverride || (body ? "POST" : "GET"),
    action = method + ":/drive/v1" + route.split("?")[0];
  let cache = [];
  try {
    const parsed = JSON.parse((await host.kv.get(cacheKey)) || "[]");
    if (Array.isArray(parsed)) {
      cache = parsed.filter((item) => item && item.expiry > Date.now());
    }
  } catch {
    cache = [];
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    let token =
      (!attempt && creditKey) ||
      cache.find((item) => item.action === action)?.token;
    if (!token) {
      const salts = await resolveCaptchaSalts();
      const userId = (await host.kv.get("user_id")) || "0";
      const { timestamp, captchaSign } = calcCaptchaSign(
        h["X-Client-Id"],
        h["X-Client-Version"],
        h["X-Device-Id"],
        salts,
      );
      const data = checked(
        await host.http({
          method: "POST",
          url: user + "/shield/captcha/init",
          headers: h,
          authMode: "none",
          jsonBody: {
            client_id: h["X-Client-Id"],
            device_id: h["X-Device-Id"],
            action,
            meta: {
              package_name: packageName,
              client_version: h["X-Client-Version"],
              timestamp,
              captcha_sign: captchaSign,
              user_id: userId,
            },
          },
        }),
      );
      if (issue(data)) {
        if (data.code === "CAPTCHA_REQUIRED" || data.code === changed) {
          return fail(
            data.code,
            `${data.message}. Update the Xunlei plugin with: loomi-dl plugins install <plugin.zip>`,
          );
        }
        return data;
      }
      // Official web shield-captcha marks interactive reviews via `data.url` even
      // when an unverified placeholder `captcha_token` is present in the same payload.
      if (typeof data.url === "string" && data.url.trim()) {
        return browser(data.url.trim(), ["credit_key"]);
      }
      token = data.captcha_token;
      if (!token) return fail();
      cache.unshift({
        action,
        token,
        expiry: Date.now() + Number(data.expires_in || 300) * 1000,
      });
      await saveCaptchaTokens(cache);
    }
    const data = checked(
      await host.http({
        url: api + route,
        method,
        jsonBody: body,
        headers: { ...h, "X-Captcha-Token": token },
        authMode: "account_default",
      }),
    );
    if (data.code !== "CAPTCHA_REQUIRED") return data;
    const index = cache.findIndex((item) => item.action === action);
    if (index >= 0) cache.splice(index, 1);
    await saveCaptchaTokens(cache);
  }
  return fail("CAPTCHA_REQUIRED");
}
export async function checkAccount() {
  const about = await drive("/about");
  if (issue(about)) return about;
  let uid = about.user_id;
  if (!uid) {
    const me = checked(
      await host.http({
        url: user + "/user/me",
        authMode: "account_default",
        headers: await identity(),
      }),
    );
    if (issue(me)) return me;
    uid = me.user_id || me.sub;
  }
  if (!uid) return fail();
  await saveUserIdIfChanged(uid);
  const space = about.quota || about,
    limit = Number(space.limit),
    used = Number(space.usage);
  return {
    valid: true,
    profile: {
      uid: String(uid),
      isVip: !!about.is_vip,
      vipSummary: about.vip_type,
      spaceTotalBytes: Number.isSafeInteger(limit) ? limit : undefined,
      spaceFreeBytes: Number.isSafeInteger(limit - used)
        ? Math.max(0, limit - used)
        : undefined,
    },
  };
}
async function browse(req, endpoint, id, access) {
  const parent = req.parentId || "";
  const data = await drive(
    endpoint +
      "?share_id=" +
      enc(id) +
      access +
      "&parent_id=" +
      enc(parent) +
      "&limit=100&page_token=" +
      enc(req.cursor || ""),
    null,
    req.handoff?.creditKey,
  );
  if (issue(data)) return data;
  if (!Array.isArray(data.files) || data.files.some((f) => !f.id || !f.name))
    return fail();
  const entries = data.files.map((f) =>
    entry(
      f.id,
      f.name,
      parent,
      req.parentPath,
      f.kind === "drive#folder",
      Number(f.size),
    ),
  );
  const shareMetaPatch = data.pass_code_token
    ? { passCodeToken: data.pass_code_token }
    : {};
  return {
    entries,
    hasMore: !!data.next_page_token,
    nextCursor: data.next_page_token || null,
    shareMetaPatch,
  };
}
export async function openShare(req) {
  const m = await match(req);
  if (!m) return fail("INVALID_URL");
  const result = await browse(
    req,
    "/share",
    m.shareId,
    "&pass_code=" + enc(req.accessCode || ""),
  );
  if (issue(result)) return result;
  return { ...result, shareId: m.shareId, shareMeta: result.shareMetaPatch };
}
export async function listDir(req) {
  return browse(
    req,
    "/share/detail",
    req.shareId,
    "&pass_code_token=" + enc(req.shareMeta?.passCodeToken || ""),
  );
}
async function mkdir(name, credit) {
  return drive(
    "/files",
    { kind: "drive#folder", name, parent_id: "", space: "" },
    credit,
  );
}
function parseIdList(restored) {
  return typeof restored === "string"
    ? restored
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : restored;
}
function validateUniqueNewIds(files, expectedLen, seen) {
  if (
    !Array.isArray(files) ||
    files.length !== expectedLen ||
    files.some((id) => !id)
  )
    return null;
  const normalized = files.map(String);
  if (new Set(normalized).size !== expectedLen) return null;
  if (normalized.some((id) => seen && seen.has(id))) return null;
  return normalized;
}
function isEchoedSourceIds(rawList, expectedLen, sourceIds) {
  return (
    Array.isArray(rawList) &&
    rawList.length === expectedLen &&
    rawList.every((id) => sourceIds.has(String(id)))
  );
}
function matchRestoredFiles(rows, batchIds, req, seen) {
  if (!Array.isArray(rows) || !Array.isArray(batchIds) || !batchIds.length)
    return null;
  const fresh = rows.filter(
    (f) => !f.dir && f.id && !(seen && seen.has(String(f.id))),
  );
  if (
    fresh.length !== batchIds.length ||
    new Set(fresh.map((f) => String(f.id))).size !== batchIds.length
  )
    return null;
  const entryNames = new Map();
  const ambiguousEntryIds = new Set();
  if (Array.isArray(req?.entries)) {
    for (const item of req.entries) {
      if (
        item &&
        item.entryId !== undefined &&
        item.entryId !== null &&
        typeof item.name === "string" &&
        item.name.trim()
      ) {
        const key = String(item.entryId);
        if (entryNames.has(key) && entryNames.get(key) !== item.name) {
          ambiguousEntryIds.add(key);
        } else {
          entryNames.set(key, item.name);
        }
      }
    }
  }
  if (batchIds.length === 1) {
    const id = String(batchIds[0]);
    if (ambiguousEntryIds.has(id)) return null;
    const expectedName = entryNames.get(id);
    if (expectedName !== undefined && fresh[0].name !== expectedName)
      return null;
    return [String(fresh[0].id)];
  }
  const expectedNames = [];
  const expectedSet = new Set();
  for (const rawId of batchIds) {
    const id = String(rawId);
    if (ambiguousEntryIds.has(id)) return null;
    const expectedName = entryNames.get(id);
    if (!expectedName || expectedSet.has(expectedName)) return null;
    expectedSet.add(expectedName);
    expectedNames.push(expectedName);
  }
  const byName = new Map();
  for (const file of fresh) {
    if (
      typeof file.name !== "string" ||
      !file.name.trim() ||
      byName.has(file.name)
    )
      return null;
    byName.set(file.name, String(file.id));
  }
  const matched = [];
  for (const expectedName of expectedNames) {
    const id = byName.get(expectedName);
    if (!id) return null;
    matched.push(id);
  }
  return matched;
}
async function scanRestoredIds(ref, batchIds, req, seen, credit) {
  for (let attempt = 0; attempt < restoreScanAttempts; attempt++) {
    const rows = await scan(ref, credit);
    if (issue(rows)) return rows;
    const matched = matchRestoredFiles(rows, batchIds, req, seen);
    if (matched) return matched;
    const freshCount = rows.filter(
      (f) => !f.dir && f.id && !(seen && seen.has(String(f.id))),
    ).length;
    if (freshCount >= batchIds.length || attempt + 1 >= restoreScanAttempts)
      return fail();
    await host.sleep(restoreScanPollMs);
  }
  return fail();
}
async function copy(req, ids, ref, seen) {
  const map = await owners(), owner = map[req.stagingBatchKey], credit = req.handoff?.creditKey;
  if (!owner || owner.stagingRef !== ref) return fail();
  const sourceIds = new Set(ids.map(String));
  let task = owner.pending?.task;
  if (owner.pending?.syncComplete) {
    return scanRestoredIds(ref, ids, req, seen, credit);
  }
  if (!task) {
    // Clear a previous explicit rejection before the next write, so an
    // interrupted retry cannot be mistaken for another safe rejection.
    if (owner.pending || owner.restoreFailed) {
      delete owner.restoreFailed;
      delete owner.pending;
      const error = await saveOwners(map, owner.cloudDirName);
      if (error) return error;
    }
    const result = await drive("/share/restore", {
      share_id: req.shareId,
      pass_code_token: req.shareMeta?.passCodeToken,
      file_ids: ids,
      parent_id: ref,
      specify_parent_id: true,
      ancestor_ids: [],
      params: { trace_file_ids: ids.join(",") },
    }, credit);
    if (result.__loomiError) {
      if (result.code !== password) return result;
      owner.pending = { badAccessCode: true };
      return (await saveOwners(map, owner.cloudDirName)) || result;
    }
    task = result.task_id || result.task?.id || result.restore_task_id;
    const syncComplete = result.restore_status === "RESTORE_COMPLETE";
    if (!task && !syncComplete && !result.challengeType) return fail();
    if (result.challengeType && !task && !syncComplete) {
      owner.pending = { captchaPending: true };
      const error = await saveOwners(map, owner.cloudDirName);
      return error || result;
    }
    owner.pending = {
      ...(task ? { task } : {}),
      ...(syncComplete ? { syncComplete: true } : {}),
      directRef: true,
      ...(result.file_ids ? { files: result.file_ids } : {}),
      ...(result.restore_task_id ? { restoreTask: true } : {}),
    };
    const error = await saveOwners(map, owner.cloudDirName);
    if (error) return error;
    if (result.challengeType) return result;
    if (syncComplete) {
      const rawList = parseIdList(result.file_ids);
      if (
        !rawList ||
        (Array.isArray(rawList) && !rawList.length) ||
        isEchoedSourceIds(rawList, ids.length, sourceIds)
      )
        return scanRestoredIds(ref, ids, req, seen, credit);
      return validateUniqueNewIds(rawList, ids.length, seen) || fail();
    }
  }
  for (let attempt = 0; attempt < 45; attempt++) {
    const state = await drive("/tasks/" + enc(task), null, credit);
    if (issue(state)) return state;
    if (state.phase === "PHASE_TYPE_ERROR") {
      delete owner.pending;
      // A terminal failure is safe to retry only after ownership reconciliation.
      owner.restoreFailed = true;
      return (await saveOwners(map, owner.cloudDirName)) || fail(changed, state.message || "Restore task failed");
    }
    if (state.phase === "PHASE_TYPE_COMPLETE") {
      const traceList = parseIdList(state.params?.trace_file_ids);
      if (
        Array.isArray(traceList) &&
        traceList.length &&
        isEchoedSourceIds(traceList, ids.length, sourceIds)
      ) {
        return scanRestoredIds(ref, ids, req, seen, credit);
      }
      const restored =
        state.params?.trace_file_ids ||
        state.params?.file_ids ||
        state.file_ids ||
        owner.pending.files || owner.pending.moving;
      const rawList = parseIdList(restored);
      if (!rawList || (Array.isArray(rawList) && !rawList.length))
        return scanRestoredIds(ref, ids, req, seen, credit);
      if (
        owner.pending.restoreTask &&
        isEchoedSourceIds(rawList, ids.length, sourceIds)
      ) {
        return scanRestoredIds(ref, ids, req, seen, credit);
      }
      const files = validateUniqueNewIds(rawList, ids.length, seen);
      if (!files) return fail();
      owner.pending = { task, moving: files };
      const error = await saveOwners(map, owner.cloudDirName);
      if (error) return error;
      const moved = await drive("/files:batchMove", {
        ids: files,
        to: { parent_id: ref },
      }, credit);
      return issue(moved) ? moved : files;
    }
    await host.sleep(1000);
  }
  return fail("NETWORK_ERROR_OR_TIMEOUT", "Restore task timed out");
}
async function scan(parent, credit) {
  const rows = [];
  let cursor = "";
  for (let i = 0; i < 30; i++) {
    const data = await drive(
      "/files?parent_id=" +
        enc(parent || "") +
        "&limit=100&page_token=" +
        enc(cursor),
      null, credit,
    );
    if (issue(data)) return data;
    if (!Array.isArray(data.files)) return fail();
    rows.push(
      ...data.files.map((f) => ({
        id: f.id,
        name: f.name,
        dir: f.kind === "drive#folder",
      })),
    );
    if (!data.next_page_token) return rows;
    cursor = data.next_page_token;
  }
  return fail(changed, "Directory scan exceeded 30 pages");
}
async function trash(ref) {
  const res = await drive("/files:batchTrash", { ids: [ref] });
  if (res?.__loomiError && (res.code === changed || res.code === expired)) {
    return drive("/files/" + enc(ref) + "/trash", {}, undefined, "PATCH");
  }
  return res;
}
export async function resolveSource(req) {
  if (!req.stagedFid) return fail();
  for (let attempt = 0; attempt <= 3; attempt++) {
    const file = await drive(
      "/files/" + enc(req.stagedFid),
      null,
      req.handoff?.creditKey,
    );
    if (issue(file)) return file;
    const pixels = (m) =>
      Number(m.video?.width || m.width || 0) *
      Number(m.video?.height || m.height || 0);
    const url =
      file.web_content_link?.trim() ||
      file.medias
        ?.filter((m) => m.link?.url)
        .sort((a, b) => pixels(b) - pixels(a))[0]?.link.url;
    if (url) return { status: "ready", url };
    if (attempt < 3) await host.sleep(1000);
  }
  return fail();
}
