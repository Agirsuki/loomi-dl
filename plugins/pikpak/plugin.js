// Official clean-room PikPak plugin (apiVersion: 1).
// Implements 2026 public client headers, 15-round MD5 captcha_sign (matching MIT rclone),
// cached x-captcha-token, username/password & refreshToken loginToken modes, real
// mkdir + share/restore(parent_id) staging, and triple-verified batchTrash cleanup.

const API_BASE = "https://api-drive.mypikpak.com";
const USER_BASE = "https://user.mypikpak.com";
const REFERER_ORIGIN = "https://mypikpak.com/";
const CLIENT_ID = "YUMx5nI8ZU8Ap8pm";
const CLIENT_SECRET = "dbw2OtmVEeuUvIptb1Coyg";
const CLIENT_VERSION = "2.0.0";
const PACKAGE_NAME = "mypikpak.com";
const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) Gecko/20100101 Firefox/129.0";

const MD5_SALTS = [
  "C9qPpZLN8ucRTaTiUMWYS9cQvWOE",
  "+r6CQVxjzJV6LCV",
  "F",
  "pFJRC",
  "9WXYIDGrwTCz2OiVlgZa90qpECPD6olt",
  "/750aCr4lm/Sly/c",
  "RB+DT/gZCrbV",
  "",
  "CyLsf7hdkIRxRm215hl",
  "7xHvLi2tOYP0Y92b",
  "ZGTXXxu8E/MIWaEDB+Sm/",
  "1UI3",
  "E7fP5Pfijd+7K+t6Tg/NhuLq0eEUVChpJSkrKxpO",
  "ihtqpG6FMt65+Xk+tWUH2",
  "NhXXU9rg4XXdzo7u5o",
];

const SHARE_RE =
  /^https?:\/\/(?:www\.)?mypikpak\.(?:com|net)\/s\/([A-Za-z0-9_\-]+)(?:\/([A-Za-z0-9_\-]+))?/i;
const PUBLIC_MEDIA_EXT_RE = /\.(?:jpe?g|png|gif|webp|mp3|wav|m4a)$/i;
const STAGING_OWNERS_KEY = "staging_owners";
const DEVICE_ID_KEY = "device_id";
const USER_ID_KEY = "user_id";
const CAPTCHA_CACHE_KEY = "captcha_token_cache";
const MAX_CAPTCHA_CACHE_ENTRIES = 16;
const ROOT_SCAN_MAX_PAGES = 10;
const STAGING_OWNER_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const CAPTCHA_EXPIRY_LEEWAY_MS = 10 * 1000;
const DEFAULT_CAPTCHA_TTL_SECS = 300;
const RESTORE_TASK_POLL_ROUNDS = 18;
const RESTORE_TASK_POLL_INTERVAL_MS = 1000;
const RESTORE_LIST_POLL_ROUNDS = 6;
const RESTORE_LIST_POLL_INTERVAL_MS = 500;
const RESOLVE_SOURCE_RETRY_MAX = 3;
const RESOLVE_SOURCE_RETRY_INTERVAL_MS = 1000;
const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 200;

function makeError(code, message) {
  return { __loomiError: true, code, message };
}

function isIssue(res) {
  return Boolean(res && (res.__loomiError || res.challengeType));
}

async function saveUserIdIfChanged(uid) {
  if (uid === undefined || uid === null || String(uid) === "") return;
  const next = String(uid);
  const cur = await host.kv.get(USER_ID_KEY);
  if (cur !== next) await host.kv.set(USER_ID_KEY, next);
}

async function saveDeviceIdIfChanged(deviceId) {
  const next = normalizeDeviceId(deviceId);
  if (!next) return;
  const cur = await host.kv.get(DEVICE_ID_KEY);
  if (cur !== next) await host.kv.set(DEVICE_ID_KEY, next);
}

function parseJsonSafe(resp) {
  if (!resp || !resp.bodyText) return null;
  try {
    return JSON.parse(resp.bodyText);
  } catch {
    return null;
  }
}

function isCaptchaInvalid(data) {
  return Boolean(
    data &&
      (data.error_code === 9 || data.error_code === 4002 || data.error === "captcha_invalid")
  );
}

function mapStatus(status, data) {
  const code = data && data.error_code;
  if (status === 401 || code === 16) return makeError("AUTH_EXPIRED", "pikpak auth expired");
  if (status === 404 || code === 5) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "pikpak share expired or missing");
  }
  if (status === 429) {
    return makeError("QUOTA_EXCEEDED", "pikpak free quota exceeded");
  }
  if (isCaptchaInvalid(data)) {
    return makeError(
      "CAPTCHA_REQUIRED",
      (data && data.error_description) || "pikpak captcha token invalid or rejected"
    );
  }
  if (status === 507 || /space/i.test(String((data && data.error_description) || ""))) {
    return makeError("CLOUD_SPACE_INSUFFICIENT", "pikpak cloud space insufficient");
  }
  return makeError(
    "PROVIDER_UPSTREAM_CHANGED",
    (data && data.error_description) || `pikpak HTTP ${status}`
  );
}

function checkShareStatus(data) {
  const status = data && data.share_status ? String(data.share_status) : "";
  if (!status || status === "OK") return null;
  if (status === "PASS_CODE_EMPTY" || status === "PASS_CODE_ERROR") {
    return makeError(
      "BAD_ACCESS_CODE",
      data.share_status_text || "pikpak share pass code missing or invalid"
    );
  }
  return makeError(
    "SHARE_EXPIRED_OR_INVALID",
    data.share_status_text || "pikpak share unavailable"
  );
}

function extractTraceFileIds(traceRaw, reqEntryIds) {
  const mapped = {};
  if (!traceRaw) return mapped;
  let traceObj = traceRaw;
  if (typeof traceRaw === "string") {
    try {
      traceObj = JSON.parse(traceRaw);
    } catch {
      return mapped;
    }
  }
  if (!traceObj || typeof traceObj !== "object" || Array.isArray(traceObj)) {
    return mapped;
  }
  const reqIds = Array.isArray(reqEntryIds) ? reqEntryIds : [];
  for (const eidRaw of reqIds) {
    const eid = String(eidRaw);
    const newId = traceObj[eid];
    if (newId !== undefined && newId !== null && String(newId) !== "" && String(newId) !== eid) {
      mapped[eid] = String(newId);
    }
  }
  return mapped;
}

function extractDirectMediaUrl(fileObj) {
  if (!fileObj || typeof fileObj !== "object") return "";
  const streamUrl =
    fileObj.links &&
    fileObj.links["application/octet-stream"] &&
    fileObj.links["application/octet-stream"].url;
  const mediaUrl =
    Array.isArray(fileObj.medias) &&
    fileObj.medias[0] &&
    fileObj.medias[0].link &&
    fileObj.medias[0].link.url;
  // Prefer octet-stream link over web_content_link and transcoded medias (matching MIT rozx/pikpak-dl-cli).
  const url = streamUrl || fileObj.web_content_link || mediaUrl || "";
  return url ? String(url) : "";
}

async function readStagingOwners() {
  const raw = await host.kv.get(STAGING_OWNERS_KEY);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const cutoff = Date.now() - STAGING_OWNER_MAX_AGE_MS;
    const owners = {};
    for (const [key, value] of Object.entries(parsed)) {
      if (value && typeof value === "object" && Number(value.createdAt || 0) >= cutoff) {
        owners[String(key)] = value;
      }
    }
    return owners;
  } catch {
    return {};
  }
}

async function writeStagingOwners(owners) {
  await host.kv.set(STAGING_OWNERS_KEY, JSON.stringify(owners));
}

async function ensureDeviceId() {
  const existing = await host.kv.get(DEVICE_ID_KEY);
  if (existing) {
    const normalized = normalizeDeviceId(existing);
    if (normalized) {
      if (normalized !== existing) await host.kv.set(DEVICE_ID_KEY, normalized);
      return normalized;
    }
  }
  const id = host.crypto.randomHex(16);
  await host.kv.set(DEVICE_ID_KEY, id);
  return id;
}

function calcCaptchaSign(deviceId) {
  const timestamp = String(Date.now());
  let str = `${CLIENT_ID}${CLIENT_VERSION}${PACKAGE_NAME}${deviceId}${timestamp}`;
  for (let i = 0; i < MD5_SALTS.length; i += 1) {
    str = host.crypto.md5(str + MD5_SALTS[i]);
  }
  return { timestamp, captchaSign: `1.${str}` };
}

function baseClientHeaders(deviceId, extra) {
  return Object.assign(
    {
      "User-Agent": USER_AGENT,
      Referer: REFERER_ORIGIN,
      "X-Client-ID": CLIENT_ID,
      "X-Client-Version": CLIENT_VERSION,
      "X-Device-Id": deviceId,
    },
    extra || {}
  );
}

async function readCaptchaCacheMap() {
  const raw = await host.kv.get(CAPTCHA_CACHE_KEY);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    // Ignore legacy single-slot `{ token, expiresAt }` objects cleanly.
    if (typeof parsed.token === "string" && typeof parsed.expiresAt === "number") return {};
    return parsed;
  } catch {
    return {};
  }
}

async function writeCaptchaCacheMap(map) {
  const now = Date.now();
  const valid = [];
  for (const [k, v] of Object.entries(map)) {
    if (v && typeof v === "object" && v.token && Number(v.expiresAt || 0) > now) {
      valid.push([String(k), { token: String(v.token), expiresAt: Number(v.expiresAt) }]);
    }
  }
  valid.sort((a, b) => a[1].expiresAt - b[1].expiresAt);
  const start = Math.max(valid.length - MAX_CAPTCHA_CACHE_ENTRIES, 0);
  const pruned = {};
  for (let i = start; i < valid.length; i += 1) {
    pruned[valid[i][0]] = valid[i][1];
  }
  await host.kv.set(CAPTCHA_CACHE_KEY, JSON.stringify(pruned));
}

async function clearCaptchaTokenForAction(action) {
  const map = await readCaptchaCacheMap();
  if (action in map) {
    delete map[action];
    await writeCaptchaCacheMap(map);
  }
}

async function ensureCaptchaToken(action, username, userId, forceRefresh) {
  const deviceId = await ensureDeviceId();
  const isSignin = action === "POST:/v1/auth/signin";
  let oldToken = "";

  if (!isSignin) {
    const cacheMap = await readCaptchaCacheMap();
    const cached = cacheMap[action];
    if (cached && cached.token) {
      if (forceRefresh) {
        delete cacheMap[action];
        await writeCaptchaCacheMap(cacheMap);
      } else {
        oldToken = String(cached.token);
        if (Number(cached.expiresAt || 0) - Date.now() > CAPTCHA_EXPIRY_LEEWAY_MS) {
          return { ok: true, token: oldToken, deviceId };
        }
      }
    }
  }

  let meta;
  if (isSignin) {
    meta = { username: String(username || "") };
  } else {
    const signed = calcCaptchaSign(deviceId);
    meta = {
      captcha_sign: signed.captchaSign,
      client_version: CLIENT_VERSION,
      package_name: PACKAGE_NAME,
      timestamp: signed.timestamp,
      user_id: String(userId || ""),
    };
  }

  const resp = await host.http({
    method: "POST",
    url: `${USER_BASE}/v1/shield/captcha/init`,
    headers: baseClientHeaders(deviceId),
    jsonBody: {
      action,
      captcha_token: oldToken,
      client_id: CLIENT_ID,
      device_id: deviceId,
      meta,
    },
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (!data) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak captcha init returned non-JSON");
  }
  if (resp.status >= 400 || data.error_code) {
    return mapStatus(resp.status, data);
  }
  if (typeof data.url === "string" && data.url.trim()) {
    return {
      status: "captcha_required",
      challengeType: "browser_handoff",
      captchaId: host.crypto.randomHex(12),
      challengeUrl: data.url.trim(),
      acceptedHandoffModes: ["credit_key"],
      hint: "Complete PikPak verification in your browser and submit the captcha token.",
    };
  }
  if (data.captcha_token) {
    const token = String(data.captcha_token);
    if (!isSignin) {
      const ttlSecs = Number(data.expires_in || DEFAULT_CAPTCHA_TTL_SECS);
      const cacheMap = await readCaptchaCacheMap();
      cacheMap[action] = { token, expiresAt: Date.now() + ttlSecs * 1000 };
      await writeCaptchaCacheMap(cacheMap);
    }
    return { ok: true, token, deviceId };
  }
  return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak captcha init missing captcha_token");
}

async function pikpakDriveHttp(action, httpOpts, creditKey) {
  const userId = (await host.kv.get(USER_ID_KEY)) || "";
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let token = "";
    let deviceId = "";
    if (attempt === 0 && creditKey) {
      token = String(creditKey);
      deviceId = await ensureDeviceId();
    } else {
      const cap = await ensureCaptchaToken(action, "", userId, attempt > 0);
      if (isIssue(cap)) return cap;
      token = cap.token;
      deviceId = cap.deviceId;
    }
    const headers = baseClientHeaders(
      deviceId,
      Object.assign({}, httpOpts.headers || {}, { "X-Captcha-Token": token })
    );
    const resp = await host.http(Object.assign({}, httpOpts, { headers }));
    const data = parseJsonSafe(resp);
    if (attempt === 0 && isCaptchaInvalid(data)) {
      if (!creditKey) await clearCaptchaTokenForAction(action);
      continue;
    }
    return { ok: true, resp, data };
  }
}

function normalizeDeviceId(raw) {
  if (raw === undefined || raw === null) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  // Align with mypikpak.com module 22550: keep the trailing dot segment capped at 32 chars (handles wdi10.*, div101.*, and multi-segment prefixes).
  const tail = (trimmed.includes(".") ? trimmed.split(".").pop() : trimmed).trim();
  const normalized = tail.slice(0, 32);
  return normalized || null;
}

function parseExpiryTimestamp(value) {
  if (value === undefined || value === null || value === "") return null;
  if (
    typeof value === "number" ||
    (typeof value === "string" && /^-?\d+(?:\.\d+)?$/.test(value.trim()))
  ) {
    const num = Number(value);
    if (!Number.isFinite(num) || num <= 0) return null;
    return num >= 1e12 ? Math.floor(num / 1000) : Math.floor(num);
  }
  if (typeof value === "string") {
    const ms = Date.parse(value.trim());
    if (Number.isFinite(ms) && ms > 0) return Math.floor(ms / 1000);
  }
  return null;
}

function parseTokenLoginInput(raw) {
  if (raw.startsWith("{")) {
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch {
      return { kind: "error", message: "pikpak login JSON is invalid" };
    }
    if (obj && typeof obj === "object") {
      const deviceId = normalizeDeviceId(obj.device_id) || normalizeDeviceId(obj.deviceId);
      if (obj.username && obj.password) {
        return {
          kind: "password",
          username: String(obj.username).trim(),
          password: String(obj.password),
          creditKey: obj.creditKey ? String(obj.creditKey).trim() : null,
          deviceId,
        };
      }
      const refresh = obj.refreshToken || obj.refresh_token;
      const access = obj.accessToken || obj.access_token;
      if (refresh && !access) {
        return { kind: "refresh", refreshToken: String(refresh).trim(), deviceId };
      }
      if (access) {
        let expiresAt = parseExpiryTimestamp(obj.expiresAt);
        if (expiresAt === null) expiresAt = parseExpiryTimestamp(obj.expires_at);
        if (expiresAt === null && obj.expires_in !== undefined && obj.expires_in !== null) {
          const secs = Number(obj.expires_in);
          if (Number.isFinite(secs) && secs > 0) {
            expiresAt = Math.floor(Date.now() / 1000) + Math.floor(secs);
          }
        }
        const rawUid = obj.sub || obj.user_id;
        return {
          kind: "access",
          accessToken: String(access).trim(),
          refreshToken: refresh ? String(refresh).trim() : null,
          expiresAt,
          userId: rawUid ? String(rawUid).trim() : null,
          deviceId,
        };
      }
    }
    return {
      kind: "error",
      message: "pikpak login JSON must include username/password, refreshToken, or accessToken",
    };
  }
  if (raw.startsWith("rt:")) {
    const rt = raw.slice(3).trim();
    return rt
      ? { kind: "refresh", refreshToken: rt }
      : { kind: "error", message: "pikpak refresh token after 'rt:' is empty" };
  }
  const nlIdx = raw.indexOf("\n");
  if (nlIdx > 0) {
    const u = raw.slice(0, nlIdx).trim();
    const p = raw.slice(nlIdx + 1).replace(/\r?\n$/, "");
    if (u && p) return { kind: "password", username: u, password: p };
  }
  const colonIdx = raw.indexOf(":");
  if (colonIdx > 0) {
    const u = raw.slice(0, colonIdx).trim();
    const p = raw.slice(colonIdx + 1);
    if (p && (u.includes("@") || /^\+?\d{7,15}$/.test(u))) {
      return { kind: "password", username: u, password: p };
    }
  }
  if (/\s/.test(raw)) {
    return { kind: "error", message: "pikpak bare access token must not contain whitespace" };
  }
  return { kind: "access", accessToken: raw, refreshToken: null, expiresAt: null };
}

function extractPikPakStagedFids(dataObj, reqEntryIds) {
  const stagedFids = {};
  if (!dataObj) return stagedFids;
  const mapObj = dataObj.stagedFids || dataObj.staged_fids;
  if (mapObj && typeof mapObj === "object" && !Array.isArray(mapObj)) {
    for (const [k, v] of Object.entries(mapObj)) {
      if (v !== undefined && v !== null) stagedFids[String(k)] = String(v);
    }
  }
  const reqIds = Array.isArray(reqEntryIds) ? reqEntryIds : [];
  const fids = Array.isArray(dataObj.staged_fids)
    ? dataObj.staged_fids
    : Array.isArray(dataObj.file_ids)
      ? dataObj.file_ids
      : [];
  if (fids.length === reqIds.length) {
    for (let i = 0; i < reqIds.length; i += 1) {
      if (fids[i]) stagedFids[String(reqIds[i])] = String(fids[i]);
    }
  }
  return stagedFids;
}

function formatAuthCommit(data) {
  return {
    credentials: {
      accessToken: String(data.access_token),
      refreshToken: data.refresh_token ? String(data.refresh_token) : null,
      expiresAt: Math.floor(Date.now() / 1000) + Number(data.expires_in || 7200),
    },
    profile: data.sub ? { uid: String(data.sub) } : null,
  };
}

export async function match(input) {
  const rawUrl = String(typeof input === "string" ? input : input.url || "").trim();
  const m = rawUrl.match(SHARE_RE);
  if (!m) return null;
  const pwdMatch = rawUrl.match(/[?&]pwd=([A-Za-z0-9_\-]{1,16})/i);
  return {
    providerId: "pikpak",
    shareId: m[1],
    accessCodeHint: pwdMatch ? pwdMatch[1] : null,
  };
}

export async function openShare(req) {
  const m = String(req.url || "").match(SHARE_RE);
  const shareId = (m && m[1]) || req.shareId;
  const initialParentId = (m && m[2]) || "";
  if (!shareId) return makeError("INVALID_URL", "invalid pikpak share URL");
  const res = await pikpakDriveHttp(
    "GET:/drive/v1/share",
    {
      method: "GET",
      url: `${API_BASE}/drive/v1/share?share_id=${encodeURIComponent(shareId)}&pass_code=${encodeURIComponent(req.accessCode || "")}&parent_id=${encodeURIComponent(initialParentId)}&limit=${DEFAULT_PAGE_LIMIT}`,
      authMode: "none",
    },
    req && req.handoff && req.handoff.creditKey
  );
  if (isIssue(res)) return res;
  const { resp, data } = res;
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak share returned non-JSON");
  if (resp.status >= 400 || data.error_code) {
    if (data.error_code === 3 || /pass_code/i.test(String(data.error || ""))) {
      return makeError("BAD_ACCESS_CODE", "pikpak share pass code invalid");
    }
    return mapStatus(resp.status, data);
  }
  const shareStatusErr = checkShareStatus(data);
  if (shareStatusErr) return shareStatusErr;
  const files = Array.isArray(data.files) ? data.files : [];
  const directUrls = {};
  const entries = files.map((f) => {
    const id = String(f.id);
    const isDir = f.kind === "drive#folder";
    if (!isDir) {
      const direct = extractDirectMediaUrl(f);
      if (direct) directUrls[id] = direct;
    }
    return {
      entryId: id,
      parentId: initialParentId,
      name: String(f.name || f.id),
      relPath: String(f.name || f.id),
      isDir,
      sizeBytes: isDir ? null : Number(f.size || 0),
      fsId: id,
    };
  });
  return {
    shareId,
    shareMeta: { passCodeToken: data.pass_code_token || "", directUrls },
    entries,
    hasMore: Boolean(data.next_page_token),
    nextCursor: data.next_page_token || null,
  };
}

export async function listDir(req) {
  const meta = req.shareMeta || {};
  const limit = Math.min(Math.max(Number(req.limit || DEFAULT_PAGE_LIMIT), 1), MAX_PAGE_LIMIT);
  const res = await pikpakDriveHttp(
    "GET:/drive/v1/share/detail",
    {
      method: "GET",
      url: `${API_BASE}/drive/v1/share/detail?share_id=${encodeURIComponent(req.shareId || "")}&parent_id=${encodeURIComponent(req.parentId || "")}&pass_code_token=${encodeURIComponent(meta.passCodeToken || "")}&limit=${limit}&page_token=${encodeURIComponent(req.cursor || "")}`,
      authMode: "none",
    },
    req && req.handoff && req.handoff.creditKey
  );
  if (isIssue(res)) return res;
  const { resp, data } = res;
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak listDir non-JSON");
  if (resp.status >= 400 || data.error_code) return mapStatus(resp.status, data);
  const shareStatusErr = checkShareStatus(data);
  if (shareStatusErr) return shareStatusErr;
  const files = Array.isArray(data.files) ? data.files : [];
  const directUrls = {};
  const entries = files.map((f) => {
    const id = String(f.id);
    const isDir = f.kind === "drive#folder";
    if (!isDir) {
      const direct = extractDirectMediaUrl(f);
      if (direct) directUrls[id] = direct;
    }
    return {
      entryId: id,
      parentId: req.parentId || "",
      name: String(f.name || f.id),
      relPath: req.parentPath
        ? `${String(req.parentPath).replace(/\/+$/, "")}/${f.name}`
        : String(f.name || f.id),
      isDir,
      sizeBytes: isDir ? null : Number(f.size || 0),
      fsId: id,
    };
  });
  return {
    entries,
    hasMore: Boolean(data.next_page_token),
    nextCursor: data.next_page_token || null,
    shareMetaPatch: { directUrls },
  };
}

export async function planDownload(req) {
  const acct = await host.account.getContext();
  const meta = req.shareMeta || {};
  const directUrls = meta.directUrls && typeof meta.directUrls === "object" ? meta.directUrls : {};
  const entries = Array.isArray(req.entries) ? req.entries : [];
  const totalBytes = entries.reduce((sum, e) => sum + Number(e.sizeBytes || 0), 0);
  // Only allow anonymous direct download when every selected small media entry carries a real share direct URL.
  const allPublicSmallMedia =
    entries.length > 0 &&
    entries.every(
      (e) =>
        PUBLIC_MEDIA_EXT_RE.test(String(e.name || "")) &&
        Number(e.sizeBytes || 0) <= 20 * 1024 * 1024 &&
        Boolean(directUrls[String(e.entryId || "")])
    );
  if (allPublicSmallMedia && !acct.hasCredentials && req.forceStaging !== true) {
    return {
      needsStaging: false,
      allowAnonymous: true,
      cleanupMode: "move_to_trash",
      fileCount: entries.length,
      totalBytes,
    };
  }
  const needsStaging = req.forceStaging === true ? true : !allPublicSmallMedia;
  return {
    needsStaging,
    cleanupMode: "move_to_trash",
    fileCount: entries.length,
    totalBytes,
    spaceFreeBytes: acct.publicMeta ? acct.publicMeta.spaceFreeBytes ?? null : null,
    reason: needsStaging ? "pikpak_restore_to_drive" : "public_media_direct",
  };
}

export async function executeStaging(req) {
  const meta = req.shareMeta || {};
  const cloudDirName = `loomi-${req.stagingBatchKey}`;
  const reqEntryIds = Array.isArray(req.entryIds) ? req.entryIds.map(String) : [];

  const creditKey = req && req.handoff && req.handoff.creditKey;

  const mkdirRes = await pikpakDriveHttp(
    "POST:/drive/v1/files",
    {
      method: "POST",
      url: `${API_BASE}/drive/v1/files`,
      jsonBody: { kind: "drive#folder", name: cloudDirName, parent_id: "" },
      authMode: "account_default",
    },
    creditKey
  );
  if (isIssue(mkdirRes)) return mkdirRes;
  const { resp: mkdirResp, data: mkdirData } = mkdirRes;
  if (!mkdirData) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak mkdir non-JSON");
  if (mkdirResp.status >= 400 || mkdirData.error_code) {
    return mapStatus(mkdirResp.status, mkdirData);
  }
  const folderId =
    (mkdirData.file && mkdirData.file.id && String(mkdirData.file.id)) ||
    (mkdirData.id && String(mkdirData.id)) ||
    "";
  if (!folderId) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak mkdir response missing folder id");
  }

  const restoreRes = await pikpakDriveHttp(
    "POST:/drive/v1/share/restore",
    {
      method: "POST",
      url: `${API_BASE}/drive/v1/share/restore`,
      jsonBody: {
        share_id: req.shareId,
        pass_code_token: meta.passCodeToken || "",
        file_ids: reqEntryIds,
        parent_id: folderId,
        params: { trace_file_ids: reqEntryIds.join(",") },
      },
      authMode: "account_default",
    },
    creditKey
  );
  if (isIssue(restoreRes)) return restoreRes;
  const { resp, data } = restoreRes;
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak restore non-JSON");
  if (resp.status >= 400 || data.error_code) return mapStatus(resp.status, data);

  const stagedFids = extractPikPakStagedFids(data, reqEntryIds);
  const tracedIdSet = new Set();
  const restoreTaskId = data.restore_task_id ? String(data.restore_task_id) : "";
  if (restoreTaskId) {
    for (let round = 0; round < RESTORE_TASK_POLL_ROUNDS; round += 1) {
      const taskRes = await pikpakDriveHttp(
        `GET:/drive/v1/tasks/${restoreTaskId}`,
        {
          method: "GET",
          url: `${API_BASE}/drive/v1/tasks/${encodeURIComponent(restoreTaskId)}`,
          authMode: "account_default",
        },
        creditKey
      );
      if (isIssue(taskRes)) {
        if (
          taskRes.challengeType ||
          taskRes.code === "AUTH_EXPIRED" ||
          taskRes.code === "QUOTA_EXCEEDED" ||
          taskRes.code === "CAPTCHA_REQUIRED"
        ) {
          return taskRes;
        }
        break;
      }
      const { resp: taskResp, data: taskData } = taskRes;
      // Gracefully fall back to folder polling when upstream/mock lacks the task endpoint.
      if (taskResp.status === 404 || !taskData) break;
      if (taskResp.status >= 400 || taskData.error_code) {
        const mappedErr = mapStatus(taskResp.status, taskData);
        if (mappedErr.code === "SHARE_EXPIRED_OR_INVALID") break;
        return mappedErr;
      }
      const task = (taskData && taskData.task) || taskData;
      if (!task || typeof task !== "object") break;
      if (task.phase === "PHASE_TYPE_ERROR") {
        return makeError(
          "PROVIDER_UPSTREAM_CHANGED",
          task.message || task.error_description || "pikpak restore task failed"
        );
      }
      const traced = extractTraceFileIds(task.params && task.params.trace_file_ids, reqEntryIds);
      for (const [eid, newId] of Object.entries(traced)) {
        stagedFids[eid] = newId;
        tracedIdSet.add(newId);
      }
      if (task.phase === "PHASE_TYPE_COMPLETE") break;
      if (round + 1 < RESTORE_TASK_POLL_ROUNDS) {
        await host.sleep(RESTORE_TASK_POLL_INTERVAL_MS);
      }
    }
  }

  const tracedIds = Array.from(tracedIdSet);
  if (tracedIds.length > 0) {
    try {
      const moveRes = await pikpakDriveHttp(
        "POST:/drive/v1/files:batchMove",
        {
          method: "POST",
          url: `${API_BASE}/drive/v1/files:batchMove`,
          jsonBody: { ids: tracedIds, to: { parent_id: folderId } },
          authMode: "account_default",
        },
        creditKey
      );
      if (isIssue(moveRes) && moveRes.challengeType) return moveRes;
    } catch {
      // Best-effort move into the isolated folder; cleanupStaging still trashes stagedFileIds.
    }
  }

  const nameToEntryId = {};
  if (Array.isArray(req.entries)) {
    for (const e of req.entries) {
      if (e && e.name && e.entryId) nameToEntryId[String(e.name)] = String(e.entryId);
    }
  }

  const needsDirPoll = reqEntryIds.length > 0 && reqEntryIds.some((eid) => !stagedFids[eid]);
  if (needsDirPoll) {
    for (let round = 0; round < RESTORE_LIST_POLL_ROUNDS; round += 1) {
      const listRes = await pikpakDriveHttp(
        "GET:/drive/v1/files",
        {
          method: "GET",
          url: `${API_BASE}/drive/v1/files?parent_id=${encodeURIComponent(folderId)}&limit=${DEFAULT_PAGE_LIMIT}`,
          authMode: "account_default",
        },
        creditKey
      );
      if (isIssue(listRes)) {
        if (listRes.challengeType) return listRes;
        break;
      }
      const listData = listRes.data;
      const children = listData && Array.isArray(listData.files) ? listData.files : [];
      if (children.length > 0) {
        let matched = 0;
        for (const ch of children) {
          if (!ch || !ch.id) continue;
          const eid = ch.name ? nameToEntryId[String(ch.name)] : null;
          if (eid) {
            stagedFids[eid] = String(ch.id);
            matched += 1;
          }
        }
        if (matched === 0 && children.length === reqEntryIds.length) {
          for (let i = 0; i < reqEntryIds.length; i += 1) {
            if (!stagedFids[reqEntryIds[i]]) {
              stagedFids[reqEntryIds[i]] = String(children[i].id);
            }
          }
        }
        break;
      }
      if (round + 1 < RESTORE_LIST_POLL_ROUNDS) {
        await host.sleep(RESTORE_LIST_POLL_INTERVAL_MS);
      }
    }
  }

  const stagedFileIds = Array.from(new Set(Object.values(stagedFids).map(String).filter(Boolean)));
  const acct = await host.account.getContext();
  if (req.stagingBatchKey && acct.accountId) {
    const owners = await readStagingOwners();
    owners[String(req.stagingBatchKey)] = {
      stagingRef: folderId,
      accountId: acct.accountId,
      cloudDirName,
      taskId: req.taskId || null,
      stagedFileIds,
      createdAt: Date.now(),
    };
    await writeStagingOwners(owners);
  }
  return {
    stagingRef: folderId,
    cloudDirName,
    cleanupMode: "move_to_trash",
    fileCount: reqEntryIds.length,
    totalBytes: Number(req.totalBytes || 0),
    stagedFids,
  };
}

export async function queryStaging(req) {
  const creditKey = req && req.handoff && req.handoff.creditKey;
  const targetName = `loomi-${req.stagingBatchKey}`;
  let hit = null;
  let pageToken = "";
  for (let page = 0; page < ROOT_SCAN_MAX_PAGES; page += 1) {
    const res = await pikpakDriveHttp(
      "GET:/drive/v1/files",
      {
        method: "GET",
        url: `${API_BASE}/drive/v1/files?parent_id=&limit=${DEFAULT_PAGE_LIMIT}&page_token=${encodeURIComponent(pageToken)}`,
        authMode: "account_default",
      },
      creditKey
    );
    if (isIssue(res)) return res;
    const { resp, data } = res;
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak queryStaging non-JSON");
    if (resp.status >= 400 || data.error_code) return mapStatus(resp.status, data);
    const files = Array.isArray(data.files) ? data.files : [];
    hit = files.find((f) => f && f.name === targetName) || null;
    if (hit) break;
    const nextToken = data.next_page_token ? String(data.next_page_token) : "";
    if (!nextToken || nextToken === pageToken) break;
    pageToken = nextToken;
  }

  const stagedFids = hit ? extractPikPakStagedFids(hit, req.entryIds) : {};
  if (hit && hit.id) {
    const children = [];
    let childToken = "";
    for (let page = 0; page < ROOT_SCAN_MAX_PAGES; page += 1) {
      const chRes = await pikpakDriveHttp(
        "GET:/drive/v1/files",
        {
          method: "GET",
          url: `${API_BASE}/drive/v1/files?parent_id=${encodeURIComponent(String(hit.id))}&limit=${DEFAULT_PAGE_LIMIT}&page_token=${encodeURIComponent(childToken)}`,
          authMode: "account_default",
        },
        creditKey
      );
      if (isIssue(chRes)) return chRes;
      if (!chRes.data || chRes.resp.status >= 400 || chRes.data.error_code) {
        break;
      }
      const list = Array.isArray(chRes.data.files) ? chRes.data.files : [];
      for (const ch of list) children.push(ch);
      const nextToken = chRes.data.next_page_token ? String(chRes.data.next_page_token) : "";
      if (!nextToken || nextToken === childToken) break;
      childToken = nextToken;
    }
    const reqEntries = Array.isArray(req.entries) ? req.entries : [];
    const reqIds = Array.isArray(req.entryIds)
      ? req.entryIds.map(String)
      : reqEntries.map((e) => String((e && e.entryId) || "")).filter(Boolean);
    const nameToEntryId = {};
    for (const e of reqEntries) {
      if (e && e.name && e.entryId !== undefined) {
        nameToEntryId[String(e.name)] = String(e.entryId);
      }
    }
    const filesOnly = children.filter((ch) => ch && ch.id && ch.kind !== "drive#folder");
    let matched = 0;
    for (const ch of filesOnly) {
      const eid = ch.name ? nameToEntryId[String(ch.name)] : null;
      if (eid) {
        stagedFids[eid] = String(ch.id);
        matched += 1;
      }
    }
    if (
      matched === 0 &&
      Object.keys(stagedFids).length === 0 &&
      filesOnly.length > 0 &&
      filesOnly.length === reqIds.length
    ) {
      for (let i = 0; i < reqIds.length; i += 1) {
        stagedFids[reqIds[i]] = String(filesOnly[i].id);
      }
    }
  }

  if (hit && req.stagingBatchKey) {
    const acct = await host.account.getContext();
    if (acct.accountId) {
      const owners = await readStagingOwners();
      const prevOwner = owners[String(req.stagingBatchKey)];
      const prevFileIds =
        prevOwner && Array.isArray(prevOwner.stagedFileIds) ? prevOwner.stagedFileIds : [];
      const childFileIds = Object.values(stagedFids).map(String).filter(Boolean);
      owners[String(req.stagingBatchKey)] = {
        stagingRef: String(hit.id),
        accountId: acct.accountId,
        cloudDirName: targetName,
        taskId: req.taskId || null,
        stagedFileIds: Array.from(new Set([...prevFileIds, ...childFileIds])),
        createdAt: Date.now(),
      };
      await writeStagingOwners(owners);
    }
  }
  return {
    exists: Boolean(hit),
    stagingRef: hit ? String(hit.id) : null,
    cloudDirName: targetName,
    items: hit ? [hit] : [],
    stagedFids,
  };
}

export async function resolveSource(req) {
  const meta = req.shareMeta || {};
  const directUrls = meta.directUrls && typeof meta.directUrls === "object" ? meta.directUrls : {};
  const cachedDirect = directUrls[String(req.entryId || "")];
  if (!req.stagedFid && cachedDirect) {
    return {
      status: "ready",
      url: String(cachedDirect),
      headers: { "User-Agent": USER_AGENT, Referer: REFERER_ORIGIN },
    };
  }
  const isAnon = Boolean(req.allowAnonymous);
  // Never hit personal-drive /drive/v1/files/{shareEntryId} anonymously without a real share direct URL.
  if (!req.stagedFid && isAnon) {
    return makeError(
      "AUTH_EXPIRED",
      "pikpak share entry has no direct media URL; login and staging are required"
    );
  }
  const fileId = String(req.stagedFid || req.entryId || "");
  let url = "";
  for (let attempt = 0; attempt <= RESOLVE_SOURCE_RETRY_MAX; attempt += 1) {
    const res = await pikpakDriveHttp(
      `GET:/drive/v1/files/${fileId}`,
      {
        method: "GET",
        url: `${API_BASE}/drive/v1/files/${encodeURIComponent(fileId)}`,
        authMode: isAnon ? "none" : "account_default",
      },
      req && req.handoff && req.handoff.creditKey
    );
    if (isIssue(res)) return res;
    const { resp, data } = res;
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak file info non-JSON");
    if (resp.status >= 400 || data.error_code) return mapStatus(resp.status, data);
    const fileObj = (data && data.file) || data;
    url = extractDirectMediaUrl(fileObj);
    if (url) break;
    if (resp.status !== 200 || attempt >= RESOLVE_SOURCE_RETRY_MAX) break;
    await host.sleep(RESOLVE_SOURCE_RETRY_INTERVAL_MS);
  }
  if (!url) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak download URL missing");
  return {
    status: "ready",
    url,
    headers: { "User-Agent": USER_AGENT, Referer: REFERER_ORIGIN },
  };
}

export async function refreshCaptcha() {
  return makeError("INVALID_ARGUMENT", "pikpak does not use image captcha refresh");
}

export async function cleanupStaging(req) {
  const acct = await host.account.getContext();
  const idMatch = Boolean(
    req && req.stagingRef && req.expectedStagingRef && req.stagingRef === req.expectedStagingRef
  );
  const acctMatch = Boolean(
    acct.accountId && req && req.expectedAccountId && acct.accountId === req.expectedAccountId
  );
  const batchMatch = Boolean(
    req && req.stagingBatchKey && req.expectedBatchKey && req.stagingBatchKey === req.expectedBatchKey
  );
  if (!idMatch || !acctMatch || !batchMatch) {
    return { status: "retained_manual", deleted: false, reason: "ownership_verification_failed" };
  }
  const owners = await readStagingOwners();
  const owner = owners[String(req.stagingBatchKey)];
  if (!owner) {
    return { status: "retained_manual", deleted: false, reason: "ownership_kv_missing" };
  }
  if (
    owner.stagingRef !== req.stagingRef ||
    owner.accountId !== acct.accountId ||
    owner.cloudDirName !== `loomi-${req.expectedBatchKey}`
  ) {
    return { status: "retained_manual", deleted: false, reason: "ownership_kv_mismatch" };
  }
  const trashIds = Array.from(
    new Set(
      [
        String(req.stagingRef),
        ...(Array.isArray(owner.stagedFileIds) ? owner.stagedFileIds : []),
      ]
        .map(String)
        .filter(Boolean)
    )
  );
  const trashRes = await pikpakDriveHttp("POST:/drive/v1/files:batchTrash", {
    method: "POST",
    url: `${API_BASE}/drive/v1/files:batchTrash`,
    jsonBody: { ids: trashIds },
    authMode: "account_default",
  });
  if (isIssue(trashRes)) {
    return { status: "retained_manual", deleted: false, reason: "trash_captcha_failed" };
  }
  const { resp, data } = trashRes;
  if (resp.status >= 400 || (data && data.error_code)) {
    return { status: "retained_manual", deleted: false, reason: "trash_failed" };
  }
  delete owners[String(req.stagingBatchKey)];
  await writeStagingOwners(owners);
  return { status: "trashed", deleted: true };
}

export async function loginQrStart() {
  return makeError("INVALID_ARGUMENT", "pikpak plugin does not support QR login");
}

export async function loginQrPoll() {
  return makeError("INVALID_ARGUMENT", "pikpak plugin does not support QR login");
}

export async function loginToken(req) {
  const raw = String(req.tokenInput || "").trim();
  if (!raw) return makeError("INVALID_ARGUMENT", "pikpak login input must not be empty");
  const parsed = parseTokenLoginInput(raw);
  if (parsed.kind === "error") {
    return makeError("INVALID_ARGUMENT", parsed.message);
  }
  if (parsed.kind === "access") {
    await saveDeviceIdIfChanged(parsed.deviceId);
    await saveUserIdIfChanged(parsed.userId);
    return {
      credentials: {
        accessToken: parsed.accessToken,
        refreshToken: parsed.refreshToken,
        expiresAt: parsed.expiresAt,
      },
      profile: parsed.userId ? { uid: parsed.userId } : null,
    };
  }
  if (parsed.kind === "refresh") {
    if (parsed.deviceId) await saveDeviceIdIfChanged(parsed.deviceId);
    const deviceId = parsed.deviceId || (await ensureDeviceId());
    const resp = await host.http({
      method: "POST",
      url: `${USER_BASE}/v1/auth/token?client_id=${encodeURIComponent(CLIENT_ID)}`,
      headers: baseClientHeaders(deviceId),
      jsonBody: {
        grant_type: "refresh_token",
        refresh_token: parsed.refreshToken,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
      },
      authMode: "none",
    });
    const data = parseJsonSafe(resp);
    if (!data || resp.status >= 400 || !data.access_token) {
      return makeError("AUTH_EXPIRED", "pikpak refresh token exchange failed");
    }
    await saveUserIdIfChanged(data.sub);
    return formatAuthCommit(data);
  }

  if (parsed.deviceId) await saveDeviceIdIfChanged(parsed.deviceId);
  let resp = null;
  let data = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let token = "";
    let deviceId = "";
    if (attempt === 0 && parsed.creditKey) {
      token = String(parsed.creditKey);
      deviceId = parsed.deviceId || (await ensureDeviceId());
    } else {
      const cap = await ensureCaptchaToken("POST:/v1/auth/signin", parsed.username, "", attempt > 0);
      if (isIssue(cap)) return cap;
      token = cap.token;
      deviceId = cap.deviceId;
    }
    resp = await host.http({
      method: "POST",
      url: `${USER_BASE}/v1/auth/signin?client_id=${encodeURIComponent(CLIENT_ID)}`,
      headers: baseClientHeaders(deviceId, { "X-Captcha-Token": token }),
      jsonBody: {
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        username: parsed.username,
        password: parsed.password,
        captcha_token: token,
      },
      authMode: "none",
    });
    data = parseJsonSafe(resp);
    if (attempt === 0 && isCaptchaInvalid(data)) {
      continue;
    }
    break;
  }
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak signin returned non-JSON");
  if (resp.status >= 400 || data.error_code || !data.access_token) {
    if (resp.status === 401 || data.error_code === 16 || data.error_code === 4121) {
      return makeError("AUTH_EXPIRED", data.error_description || "pikpak credentials rejected");
    }
    return mapStatus(resp.status, data);
  }
  await saveUserIdIfChanged(data.sub);
  return formatAuthCommit(data);
}

export async function loginOAuthStart(req) {
  const deviceId = await ensureDeviceId();
  const redirectUri = encodeURIComponent(req.redirectUri || "http://127.0.0.1/callback");
  const state = encodeURIComponent(req.state || "");
  return {
    authorizeUrl: `${USER_BASE}/v1/oauth/authorize?client_id=${CLIENT_ID}&device_id=${encodeURIComponent(deviceId)}&redirect_uri=${redirectUri}&state=${state}`,
  };
}

export async function loginOAuthFinish(req) {
  const deviceId = await ensureDeviceId();
  const code = String(req.code || req.codeOrRedirectUrl || "").trim();
  if (!code) return makeError("INVALID_ARGUMENT", "missing oauth authorization code");
  const resp = await host.http({
    method: "POST",
    url: `${USER_BASE}/v1/auth/token?client_id=${encodeURIComponent(CLIENT_ID)}`,
    headers: baseClientHeaders(deviceId),
    jsonBody: {
      grant_type: "authorization_code",
      code,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
    },
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (!data || !data.access_token) {
    return makeError("AUTH_EXPIRED", "pikpak oauth token exchange failed");
  }
  await saveUserIdIfChanged(data.sub);
  return formatAuthCommit(data);
}

export async function refreshAuth() {
  const deviceId = await ensureDeviceId();
  const resp = await host.http({
    method: "POST",
    url: `${USER_BASE}/v1/auth/token?client_id=${encodeURIComponent(CLIENT_ID)}`,
    headers: baseClientHeaders(deviceId),
    jsonBody: {
      grant_type: "refresh_token",
      refresh_token: "${HOST_REFRESH_TOKEN}",
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
    },
    authMode: "refresh_token_inject",
  });
  const data = parseJsonSafe(resp);
  if (!data || resp.status >= 400 || !data.access_token) {
    return makeError("AUTH_EXPIRED", "pikpak token refresh failed");
  }
  await saveUserIdIfChanged(data.sub);
  return formatAuthCommit(data);
}

export async function checkAccount() {
  const aboutRes = await pikpakDriveHttp("GET:/drive/v1/about", {
    method: "GET",
    url: `${API_BASE}/drive/v1/about`,
    authMode: "account_default",
  });
  if (isIssue(aboutRes)) return aboutRes;
  const { resp, data } = aboutRes;
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "pikpak about non-JSON");
  if (resp.status >= 400 || data.error_code) return mapStatus(resp.status, data);
  await saveUserIdIfChanged(data.user_id);
  const quota = data.quota || {};
  const total = Number(quota.limit || 0);
  const used = Number(quota.usage || 0) + Number(quota.usage_in_trash || 0);
  let isVip = Boolean(
    data.is_vip || (quota.limit && Number(quota.limit) > 10 * 1024 * 1024 * 1024)
  );
  let vipSummary = String(data.vip_type || "Standard");

  try {
    const vipRes = await pikpakDriveHttp("GET:/drive/v1/privilege/vip", {
      method: "GET",
      url: `${API_BASE}/drive/v1/privilege/vip`,
      authMode: "account_default",
    });
    if (!isIssue(vipRes)) {
      const { resp: vipResp, data: vipData } = vipRes;
      if (vipResp.status < 400 && vipData && !vipData.error_code && vipData.data) {
        if (vipData.data.status !== undefined) {
          isVip = String(vipData.data.status) === "ok";
        }
        if (vipData.data.type !== undefined) {
          vipSummary = String(vipData.data.type);
        }
      }
    }
  } catch {
    // Best-effort VIP enrichment; /drive/v1/about quota remains authoritative.
  }

  return {
    valid: true,
    profile: {
      uid: data.user_id ? String(data.user_id) : null,
      isVip,
      vipSummary,
      spaceTotalBytes: total,
      spaceFreeBytes: Math.max(total - used, 0),
    },
  };
}
