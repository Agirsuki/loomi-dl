// Official clean-room 123 Cloud Drive plugin (apiVersion: 1).
// Implements 2026 web headers (Platform: web, App-Version: 3) and IEEE CRC32 Beijing-minute
// request signing (independent implementation matching MIT go-123pan oracle vectors).

const API_BASE = "https://api.123278.com";
const FALLBACK_API_BASE = "https://www.123pan.com";
const LOGIN_API_BASE = "https://login.123pan.com";
const WEB_ORIGIN = "https://yun.123pan.cn";
const HOST_RE =
  /^https?:\/\/(?:(?:www|yun)\.)?(?:123pan\.com|123pan\.cn|123684\.com|123865\.com|123912\.com|123952\.com|123866\.com)\/s\/([A-Za-z0-9_\-]+?)(?:\.html)?(?=[/?#]|$)/i;
const WEB_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const ANDROID_UA = "123pan/v2.4.7 (Android_13;Xiaomi)";
const WEB_PLATFORM = "web";
const WEB_APP_VERSION = "3";
const ANDROID_PLATFORM = "android";
const ANDROID_APP_VERSION = "69";
const ANDROID_X_APP_VERSION = "2.4.7";

const DIGIT_MAP = "adefghlmyi";
const UTC8_OFFSET_MS = 8 * 60 * 60 * 1000;
const NONCE_MOD = 10000001;
const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 200;
const ROOT_SCAN_MAX_PAGES = 10;
const STAGING_LIST_POLL_ROUNDS = 5;
const STAGING_LIST_POLL_INTERVAL_MS = 500;
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const COPY_SAVE_MAX_ATTEMPTS = 2;

function toIntId(id) {
  const s = String(id ?? "");
  return /^\d+$/.test(s) ? Number(s) : s;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function utf8Bytes(str) {
  const out = [];
  for (let i = 0; i < str.length; i += 1) {
    let code = str.charCodeAt(i);
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      code = 0x10000 + (((code & 0x3ff) << 10) | (next & 0x3ff));
      i += 1;
      out.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f)
      );
    } else {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return out;
}

function crc32Ieee(str) {
  const bytes = utf8Bytes(str);
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function formatBeijingMinute(seconds) {
  const d = new Date(seconds * 1000 + UTC8_OFFSET_MS);
  const yyyy = String(d.getUTCFullYear()).padStart(4, "0");
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  return `${yyyy}${mm}${dd}${hh}${min}`;
}

function webSignature(path, platform = WEB_PLATFORM, appVersion = WEB_APP_VERSION) {
  const seconds = Math.round(Date.now() / 1000);
  const nonceHex = host.crypto.randomHex(4);
  const nonce = parseInt(nonceHex, 16) % NONCE_MOD;
  const minute = formatBeijingMinute(seconds);
  let mapped = "";
  for (let i = 0; i < minute.length; i += 1) {
    mapped += DIGIT_MAP[minute.charCodeAt(i) - 48];
  }
  const key = String(crc32Ieee(mapped));
  const payload = [String(seconds), String(nonce), path, platform, appVersion, key].join("|");
  const checksum = String(crc32Ieee(payload));
  return { key, value: `${seconds}-${nonce}-${checksum}` };
}

function signedQuery(path, extraParams, platform = WEB_PLATFORM, appVersion = WEB_APP_VERSION) {
  const sig = webSignature(path, platform, appVersion);
  const head = `${encodeURIComponent(sig.key)}=${encodeURIComponent(sig.value)}`;
  return extraParams ? `${head}&${extraParams}` : head;
}

function webHeaders(extra) {
  return Object.assign(
    {
      "User-Agent": WEB_UA,
      Platform: WEB_PLATFORM,
      "App-Version": WEB_APP_VERSION,
      Origin: WEB_ORIGIN,
      Referer: `${WEB_ORIGIN}/`,
    },
    extra || {}
  );
}

function androidHeaders(extra) {
  return Object.assign(
    {
      "User-Agent": ANDROID_UA,
      Platform: ANDROID_PLATFORM,
      "App-Version": ANDROID_APP_VERSION,
      "x-app-version": ANDROID_X_APP_VERSION,
    },
    extra || {}
  );
}

function makeError(code, message) {
  return { __loomiError: true, code, message };
}

function parseJsonSafe(resp) {
  if (!resp || !resp.bodyText) return null;
  try {
    return JSON.parse(resp.bodyText);
  } catch {
    return null;
  }
}

const TRAFFIC_QUOTA_RE = /quota|traffic|流量/i;

function isTrafficQuotaError(code, message) {
  return (
    code === 429 ||
    code === 5112 ||
    code === 5113 ||
    code === 5120 ||
    TRAFFIC_QUOTA_RE.test(String(message || ""))
  );
}

function mapCode(code, message) {
  const msg = String(message || "").trim();
  if (code === 401) return makeError("AUTH_EXPIRED", "123pan token expired");
  if (code === 5103) {
    return makeError(
      "BAD_ACCESS_CODE",
      msg ? `123pan (${code}): ${msg}` : "123pan share access code invalid"
    );
  }
  if (code === 5104 || code === 404) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "123pan share expired or removed");
  }
  // 123pan uses 5112/5113/5120 for share traffic quota exhaustion; only 5103 is an invalid access code.
  if (isTrafficQuotaError(code, msg)) {
    return makeError(
      "QUOTA_EXCEEDED",
      msg ? `123pan (${code}): ${msg}` : "123pan free traffic quota exceeded"
    );
  }
  if (code === 400 && /ShareKey|分享/i.test(msg)) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "123pan share expired or removed");
  }
  if (code === 507) {
    return makeError("CLOUD_SPACE_INSUFFICIENT", "123pan cloud storage insufficient");
  }
  return makeError("PROVIDER_UPSTREAM_CHANGED", msg || `unexpected 123pan code: ${code}`);
}

function isTrafficQuotaHit(resp, data) {
  if (resp.status === 429) return true;
  if (!data || Number(data.code) === 0) return false;
  return isTrafficQuotaError(data.code, data.message);
}

async function fetchUserInfoWithFallback() {
  const apiPath = "/b/api/user/info";
  try {
    const resp = await host.http({
      method: "GET",
      url: `${API_BASE}${apiPath}?${signedQuery(apiPath, "")}`,
      headers: webHeaders(),
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (resp.status === 401 || (data && data.code === 401)) {
      return { resp, data };
    }
    if (resp.status < 500 && data) {
      return { resp, data };
    }
  } catch {
    // Fallback to www.123pan.com when api.123278.com is unreachable.
  }
  const fallbackResp = await host.http({
    method: "GET",
    url: `${FALLBACK_API_BASE}${apiPath}?${signedQuery(apiPath, "")}`,
    headers: webHeaders(),
    authMode: "account_default",
  });
  return { resp: fallbackResp, data: parseJsonSafe(fallbackResp) };
}

function extractPan123StagedFids(dataObj, reqEntryIds) {
  const stagedFids = {};
  if (!dataObj) return stagedFids;
  if (dataObj.stagedFids && typeof dataObj.stagedFids === "object") {
    for (const [k, v] of Object.entries(dataObj.stagedFids)) {
      if (v !== undefined && v !== null) stagedFids[String(k)] = String(v);
    }
  }
  const reqIds = Array.isArray(reqEntryIds) ? reqEntryIds : [];
  if (Array.isArray(dataObj.fileList)) {
    for (let i = 0; i < dataObj.fileList.length; i += 1) {
      const it = dataObj.fileList[i];
      if (it && it.fromFileId !== undefined && it.fileId !== undefined) {
        stagedFids[String(it.fromFileId)] = String(it.fileId);
      } else if (it && it.FileId !== undefined && i < reqIds.length) {
        stagedFids[String(reqIds[i])] = String(it.FileId);
      }
    }
  }
  return stagedFids;
}

function decodeUtf8Bytes(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; ) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf && i + 1 < bytes.length) {
      const b1 = bytes[i + 1];
      if ((b1 & 0xc0) !== 0x80) return null;
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef && i + 2 < bytes.length) {
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return null;
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) return null;
      out += String.fromCharCode(cp);
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4 && i + 3 < bytes.length) {
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      const b3 = bytes[i + 3];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return null;
      let cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) return null;
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      i += 4;
    } else {
      return null;
    }
  }
  return out;
}

// QuickJS sandbox lacks built-in base64 and URL globals, so unwrap ?params=<base64> in pure ES2020.
function unwrapPan123DownloadUrl(rawUrl) {
  const s = String(rawUrl || "");
  const m = s.match(/[?&]params=([^&#]+)/);
  if (!m) return s;
  let encoded;
  try {
    encoded = decodeURIComponent(m[1]);
  } catch {
    return s;
  }
  let normalized = encoded.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const rem = normalized.length % 4;
  if (rem === 1) return s;
  if (rem === 2) normalized += "==";
  else if (rem === 3) normalized += "=";
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) return s;
  const bytes = [];
  for (let i = 0; i < normalized.length; i += 4) {
    const c0 = BASE64_ALPHABET.indexOf(normalized.charAt(i));
    const c1 = BASE64_ALPHABET.indexOf(normalized.charAt(i + 1));
    const ch2 = normalized.charAt(i + 2);
    const ch3 = normalized.charAt(i + 3);
    const c2 = ch2 === "=" ? 0 : BASE64_ALPHABET.indexOf(ch2);
    const c3 = ch3 === "=" ? 0 : BASE64_ALPHABET.indexOf(ch3);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return s;
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    bytes.push((triple >> 16) & 0xff);
    if (ch2 !== "=") bytes.push((triple >> 8) & 0xff);
    if (ch3 !== "=") bytes.push(triple & 0xff);
  }
  const decoded = decodeUtf8Bytes(bytes);
  if (decoded && (decoded.startsWith("https://") || decoded.startsWith("http://"))) {
    return decoded;
  }
  return s;
}

function extractPan123ChildMeta(ch) {
  return {
    fileId: String(ch.FileId),
    fileName: ch.FileName ? String(ch.FileName) : "",
    etag: ch.Etag ? String(ch.Etag) : "",
    s3KeyFlag: ch.S3KeyFlag ? String(ch.S3KeyFlag) : "",
    size: Number(ch.Size || 0),
    driveId: Number(ch.DriveId || 0),
  };
}

function matchPan123ChildrenToEntries(children, reqEntries, reqEntryIds) {
  const stagedFids = {};
  const stagedFileMeta = {};
  const nameToEntryId = {};
  const entries = Array.isArray(reqEntries) ? reqEntries : [];
  const entryIds = Array.isArray(reqEntryIds)
    ? reqEntryIds.map(String)
    : entries.map((e) => String((e && e.entryId) || "")).filter(Boolean);
  for (const e of entries) {
    if (e && e.name && e.entryId !== undefined) {
      nameToEntryId[String(e.name)] = String(e.entryId);
    }
  }
  let matched = 0;
  for (const ch of children) {
    if (!ch || ch.FileId === undefined || Number(ch.Type) === 1) continue;
    const eid = ch.FileName ? nameToEntryId[String(ch.FileName)] : null;
    if (eid) {
      stagedFids[eid] = String(ch.FileId);
      stagedFileMeta[eid] = extractPan123ChildMeta(ch);
      matched += 1;
    }
  }
  const filesOnly = children.filter((ch) => ch && ch.FileId !== undefined && Number(ch.Type) !== 1);
  if (matched === 0 && filesOnly.length > 0 && filesOnly.length === entryIds.length) {
    for (let i = 0; i < entryIds.length; i += 1) {
      stagedFids[entryIds[i]] = String(filesOnly[i].FileId);
      stagedFileMeta[entryIds[i]] = extractPan123ChildMeta(filesOnly[i]);
    }
  }
  return { stagedFids, stagedFileMeta };
}

function buildPersonalListQuery(parentFileId, page) {
  return `driveId=0&limit=${DEFAULT_PAGE_LIMIT}&next=0&orderBy=file_id&orderDirection=desc&parentFileId=${encodeURIComponent(String(parentFileId))}&trashed=false&SearchData=&Page=${page}&OnlyLookAbnormalFile=0&event=homeListFile&operateType=4&inDirectSpace=false`;
}

function isLastPersonalListPage(data, list) {
  return (
    list.length === 0 ||
    String(data.data && data.data.Next) === "-1" ||
    list.length < DEFAULT_PAGE_LIMIT
  );
}

async function listPersonalFolder(parentFileId) {
  const apiPath = "/b/api/file/list/new";
  const all = [];
  for (let page = 1; page <= ROOT_SCAN_MAX_PAGES; page += 1) {
    const qs = buildPersonalListQuery(parentFileId, page);
    const resp = await host.http({
      method: "GET",
      url: `${API_BASE}${apiPath}?${signedQuery(apiPath, qs)}`,
      headers: webHeaders(),
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan list non-JSON");
    if (data.code !== 0) return mapCode(data.code, data.message);
    const list = data.data && Array.isArray(data.data.InfoList) ? data.data.InfoList : [];
    for (const item of list) all.push(item);
    if (isLastPersonalListPage(data, list)) break;
  }
  return { ok: true, list: all };
}

function isSignInOkCode(code) {
  return code === 0 || code === 200;
}

async function signInWithPassword(passport, password) {
  const body = passport.includes("@")
    ? { mail: passport, password, remember: true, type: 2 }
    : { passport, password, remember: true, type: 1 };
  let resp = null;
  let data = null;
  try {
    const loginPath = "/api/user/sign_in";
    resp = await host.http({
      method: "POST",
      url: `${LOGIN_API_BASE}${loginPath}?${signedQuery(loginPath, "")}`,
      headers: webHeaders(),
      jsonBody: body,
      authMode: "none",
    });
    data = parseJsonSafe(resp);
  } catch {
    // Fallback to api.123278.com when login.123pan.com is unreachable.
  }
  if (!resp || resp.status >= 500 || !data) {
    const fallbackPath = "/b/api/user/sign_in";
    resp = await host.http({
      method: "POST",
      url: `${API_BASE}${fallbackPath}?${signedQuery(fallbackPath, "")}`,
      headers: webHeaders(),
      jsonBody: body,
      authMode: "none",
    });
    data = parseJsonSafe(resp);
  }
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan sign_in returned non-JSON");
  if (resp.status === 401 || data.code === 401 || data.code === 403) {
    return makeError("AUTH_EXPIRED", data.message || "123pan credentials rejected");
  }
  if (resp.status >= 400 || !isSignInOkCode(data.code)) {
    return mapCode(data.code || resp.status, data.message);
  }
  const token = data.data && data.data.token;
  if (!token) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan sign_in missing token");
  return {
    credentials: { accessToken: String(token) },
    profile: data.data.profile || null,
  };
}

async function fetchShareList(req) {
  const page = Math.max(Number(req.cursor || 1), 1);
  const limit = Math.min(Math.max(Number(req.limit || DEFAULT_PAGE_LIMIT), 1), MAX_PAGE_LIMIT);
  const meta = req.shareMeta || {};
  const pwd = encodeURIComponent(req.accessCode || meta.accessCode || "");
  const apiPath = "/b/api/share/get";
  const qs = `limit=${limit}&next=0&orderBy=file_id&orderDirection=desc&shareKey=${encodeURIComponent(req.shareId || "")}&SharePwd=${pwd}&ParentFileId=${encodeURIComponent(req.parentId || "0")}&Page=${page}`;
  const resp = await host.http({
    method: "GET",
    url: `${API_BASE}${apiPath}?${signedQuery(apiPath, qs)}`,
    headers: webHeaders(),
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan share/get non-JSON");
  if (data.code !== 0) return mapCode(data.code, data.message);
  if (data.data && data.data.Expired === true) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "123pan share expired");
  }

  const list = data.data && Array.isArray(data.data.InfoList) ? data.data.InfoList : [];
  const fileMeta = {};
  const entries = list.map((item) => {
    const id = String(item.FileId);
    const isDir = Number(item.Type) === 1;
    fileMeta[id] = {
      etag: item.Etag ? String(item.Etag) : "",
      s3KeyFlag: item.S3KeyFlag ? String(item.S3KeyFlag) : "",
      size: Number(item.Size || 0),
      type: Number(item.Type || 0),
      parentFileId: Number(item.ParentFileId || req.parentId || 0),
      fileName: String(item.FileName || id),
      driveId: Number(item.DriveId || 0),
    };
    return {
      entryId: id,
      parentId: req.parentId || "0",
      name: String(item.FileName || id),
      relPath: req.parentPath
        ? `${String(req.parentPath).replace(/\/+$/, "")}/${item.FileName}`
        : String(item.FileName || id),
      isDir,
      sizeBytes: isDir ? null : Number(item.Size || 0),
      fsId: String(item.S3KeyFlag || id),
    };
  });
  return {
    entries,
    fileMeta,
    hasMore: list.length >= limit,
    nextCursor: list.length >= limit ? String(page + 1) : null,
  };
}

export async function match(input) {
  const rawUrl = typeof input === "string" ? input : input.url;
  const s = String(rawUrl || "").trim();
  const m = s.match(HOST_RE);
  if (!m) return null;
  const pwdMatch = s.match(/[?&]pwd=([A-Za-z0-9]{1,16})/i);
  return {
    providerId: "pan123",
    shareId: m[1],
    accessCodeHint: pwdMatch ? pwdMatch[1] : null,
  };
}

export async function openShare(req) {
  const m = String(req.url || "").match(HOST_RE);
  const shareId = (m && m[1]) || req.shareId;
  if (!shareId) return makeError("INVALID_URL", "invalid 123pan share URL");
  const detail = await fetchShareList({
    shareId,
    parentId: "0",
    cursor: "1",
    limit: DEFAULT_PAGE_LIMIT,
    accessCode: req.accessCode || "",
  });
  if (detail.__loomiError) return detail;
  return {
    shareId,
    shareMeta: {
      accessCode: req.accessCode || "",
      fileMeta: detail.fileMeta,
    },
    entries: detail.entries,
    hasMore: detail.hasMore,
    nextCursor: detail.nextCursor,
  };
}

export async function listDir(req) {
  const detail = await fetchShareList(req);
  if (detail.__loomiError) return detail;
  return {
    entries: detail.entries,
    hasMore: detail.hasMore,
    nextCursor: detail.nextCursor,
    shareMetaPatch: { fileMeta: detail.fileMeta },
  };
}

export async function planDownload(req) {
  const acct = await host.account.getContext();
  const meta = req.shareMeta || {};
  const fileMetaMap = meta.fileMeta || {};
  const entries = Array.isArray(req.entries) ? req.entries : [];
  const totalBytes = entries.reduce((sum, e) => sum + Number(e.sizeBytes || 0), 0);
  let needsStaging = Boolean(req.trafficExhausted || req.forceStaging);
  let spaceFreeBytes = acct.publicMeta ? acct.publicMeta.spaceFreeBytes ?? null : null;

  if (
    !needsStaging &&
    acct.hasCredentials &&
    req.shareId &&
    entries.length > 0 &&
    req.directUrlAvailable !== true
  ) {
    if (spaceFreeBytes === null) {
      const { resp: infoResp, data: infoData } = await fetchUserInfoWithFallback();
      if (infoResp.status === 401 || (infoData && infoData.code === 401)) {
        return mapCode(401, infoData && infoData.message);
      }
      if (infoData && infoData.code === 0 && infoData.data) {
        const total =
          Number(infoData.data.SpacePermanent || 0) + Number(infoData.data.SpaceTemp || 0);
        const used = Number(infoData.data.SpaceUsed || 0);
        spaceFreeBytes = Math.max(total - used, 0);
      }
    }
    const first = entries[0];
    const fm = fileMetaMap[String(first.entryId || "")] || {};
    const dlPath = "/b/api/share/download/info";
    const probeResp = await host.http({
      method: "POST",
      url: `${API_BASE}${dlPath}?${signedQuery(dlPath, "")}`,
      headers: webHeaders(),
      jsonBody: {
        Etag: fm.etag || "",
        FileID: toIntId(first.entryId),
        S3keyFlag: fm.s3KeyFlag || first.fsId || "",
        ShareKey: req.shareId,
        Size: Number(fm.size || first.sizeBytes || 0),
      },
      authMode: "account_default",
    });
    const probeData = parseJsonSafe(probeResp);
    if (probeResp.status === 401 || (probeData && probeData.code === 401)) {
      return mapCode(401, probeData && probeData.message);
    }
    if (isTrafficQuotaHit(probeResp, probeData)) {
      needsStaging = true;
    }
  }
  return {
    needsStaging,
    cleanupMode: "retained_manual",
    fileCount: entries.length,
    totalBytes,
    spaceFreeBytes,
    reason: needsStaging ? "pan123_share_traffic_exhausted" : "direct_download",
  };
}

export async function executeStaging(req) {
  const meta = req.shareMeta || {};
  const fileMetaMap = meta.fileMeta || {};
  const cloudDirName = `loomi-${req.stagingBatchKey}`;
  const reqEntries = Array.isArray(req.entries) ? req.entries : [];
  const entryIds = Array.isArray(req.entryIds) ? req.entryIds.map(String) : [];

  // Create an isolated personal-drive folder before copy/save so staged files never mix into root.
  const mkdirPath = "/b/api/file/upload_request";
  const mkdirResp = await host.http({
    method: "POST",
    url: `${API_BASE}${mkdirPath}?${signedQuery(mkdirPath, "")}`,
    headers: webHeaders(),
    jsonBody: {
      driveId: 0,
      parentFileId: 0,
      fileName: cloudDirName,
      size: 0,
      type: 1,
      duplicate: 1,
      etag: "",
    },
    authMode: "account_default",
  });
  const mkdirData = parseJsonSafe(mkdirResp);
  if (!mkdirData) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan upload_request mkdir non-JSON");
  }
  if (mkdirResp.status >= 400 || mkdirData.code !== 0) {
    return mapCode(mkdirData.code || mkdirResp.status, mkdirData.message);
  }
  const md = mkdirData.data || {};
  const folderId = (md.Info && md.Info.FileId) ?? md.FileId ?? md.fileId;
  if (folderId === undefined || folderId === null || String(folderId) === "") {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan upload_request mkdir missing FileId");
  }
  const folderIdInt = toIntId(folderId);

  const entryById = {};
  for (const e of reqEntries) {
    if (e && e.entryId !== undefined) entryById[String(e.entryId)] = e;
  }
  const fileList = entryIds.map((id) => {
    const fm = fileMetaMap[id] || {};
    const entry = entryById[id] || {};
    return {
      fileID: toIntId(id),
      fileName: fm.fileName || entry.name || id,
      type: Number(fm.type || 0),
      size: Number(fm.size || entry.sizeBytes || 0),
      etag: fm.etag || "",
      s3KeyFlag: fm.s3KeyFlag || entry.fsId || "",
      driveID: Number(fm.driveId || 0),
      parentFileID: folderIdInt,
    };
  });

  const sharePwd = (meta.accessCode || req.accessCode || "") || null;
  let currentLevel = folderIdInt > 0 ? 1 : 0;
  const apiPath = "/b/api/restful/goapi/v1/file/copy/save";
  let resp = null;
  let data = null;
  for (let attempt = 0; attempt < COPY_SAVE_MAX_ATTEMPTS; attempt += 1) {
    resp = await host.http({
      method: "POST",
      url: `${API_BASE}${apiPath}?${signedQuery(apiPath, "")}`,
      headers: webHeaders(),
      jsonBody: {
        fileList,
        shareKey: req.shareId,
        sharePwd,
        currentLevel,
        superAdmin: null,
      },
      authMode: "account_default",
    });
    data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan copy/save returned non-JSON");
    // 123pan returns "转存ID无效" when currentLevel disagrees with the target directory depth.
    if (
      attempt === 0 &&
      data.code !== 0 &&
      String(data.message || "").includes("转存ID无效")
    ) {
      currentLevel = currentLevel === 1 ? 0 : 1;
      continue;
    }
    break;
  }
  if (resp.status >= 400 || data.code !== 0) {
    return mapCode(data.code || resp.status, data.message);
  }
  const stagedFids = extractPan123StagedFids(data.data, entryIds);
  const stagedFileMeta = {};
  if (entryIds.length > 0 && Object.keys(stagedFids).length < entryIds.length) {
    for (let round = 0; round < STAGING_LIST_POLL_ROUNDS; round += 1) {
      const listed = await listPersonalFolder(folderId);
      if (listed.__loomiError) break;
      const matched = matchPan123ChildrenToEntries(listed.list, reqEntries, entryIds);
      Object.assign(stagedFids, matched.stagedFids);
      Object.assign(stagedFileMeta, matched.stagedFileMeta);
      if (Object.keys(stagedFids).length >= entryIds.length) break;
      if (round + 1 < STAGING_LIST_POLL_ROUNDS) {
        await host.sleep(STAGING_LIST_POLL_INTERVAL_MS);
      }
    }
  }
  return {
    stagingRef: String(folderId),
    cloudDirName,
    cleanupMode: "retained_manual",
    fileCount: entryIds.length,
    totalBytes: Number(req.totalBytes || 0),
    stagedFids,
    stagedFileMeta,
  };
}

export async function queryStaging(req) {
  const targetName = `loomi-${req.stagingBatchKey}`;
  const apiPath = "/b/api/file/list/new";
  let hit = null;
  for (let page = 1; page <= ROOT_SCAN_MAX_PAGES; page += 1) {
    const qs = buildPersonalListQuery(0, page);
    const resp = await host.http({
      method: "GET",
      url: `${API_BASE}${apiPath}?${signedQuery(apiPath, qs)}`,
      headers: webHeaders(),
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan list non-JSON");
    if (data.code !== 0) return mapCode(data.code, data.message);
    const list = data.data && Array.isArray(data.data.InfoList) ? data.data.InfoList : [];
    hit = list.find((item) => item && item.FileName === targetName) || null;
    if (hit || isLastPersonalListPage(data, list)) break;
  }
  const stagedFids = hit ? extractPan123StagedFids(hit, req.entryIds) : {};
  if (hit && hit.FileId !== undefined) {
    const childrenRes = await listPersonalFolder(hit.FileId);
    if (!childrenRes.__loomiError) {
      const matched = matchPan123ChildrenToEntries(
        childrenRes.list,
        req.entries,
        req.entryIds
      );
      Object.assign(stagedFids, matched.stagedFids);
    }
  }
  return {
    exists: Boolean(hit),
    stagingRef: hit ? String(hit.FileId) : null,
    cloudDirName: targetName,
    items: hit ? [hit] : [],
    stagedFids,
  };
}

export async function resolveSource(req) {
  const meta = req.shareMeta || {};
  const eid = String(req.entryId || "");
  const fm = (meta.fileMeta && meta.fileMeta[eid]) || {};
  const sm = (req.stagedFileMeta && req.stagedFileMeta[eid]) || {};
  if (req.stagedFid) {
    let targetFileId = req.stagedFid;
    let targetMeta = {
      driveId: sm.driveId ?? fm.driveId ?? 0,
      etag: sm.etag || fm.etag || "",
      s3KeyFlag: sm.s3KeyFlag || fm.s3KeyFlag || req.fsId || "",
      fileName: sm.fileName || fm.fileName || req.entryName || "",
      size: sm.size ?? fm.size ?? req.sizeBytes ?? 0,
    };
    const hasStagingRef =
      req.stagingRef !== undefined && req.stagingRef !== null && String(req.stagingRef) !== "";
    const isFolderFallback = hasStagingRef && String(req.stagedFid) === String(req.stagingRef);
    // Recover real child FileId and metadata when core fell back to stagingRef or share metadata is incomplete.
    if (hasStagingRef && (isFolderFallback || !targetMeta.etag || !targetMeta.s3KeyFlag)) {
      const listed = await listPersonalFolder(req.stagingRef);
      if (listed.__loomiError) {
        if (isFolderFallback || listed.code === "AUTH_EXPIRED") return listed;
      } else {
        const childByFid = listed.list.find(
          (ch) =>
            ch &&
            ch.FileId !== undefined &&
            Number(ch.Type) !== 1 &&
            String(ch.FileId) === String(req.stagedFid)
        );
        const matched = matchPan123ChildrenToEntries(
          listed.list,
          eid ? [{ entryId: eid, name: targetMeta.fileName }] : [],
          eid ? [eid] : []
        );
        const childMeta = childByFid
          ? extractPan123ChildMeta(childByFid)
          : matched.stagedFileMeta[eid];
        if (childMeta) {
          targetFileId = childMeta.fileId;
          targetMeta = {
            driveId: childMeta.driveId || targetMeta.driveId,
            etag: childMeta.etag || targetMeta.etag,
            s3KeyFlag: childMeta.s3KeyFlag || targetMeta.s3KeyFlag,
            fileName: childMeta.fileName || targetMeta.fileName,
            size: childMeta.size || targetMeta.size,
          };
        } else if (isFolderFallback) {
          return makeError(
            "PROVIDER_UPSTREAM_CHANGED",
            "123pan staging folder contains no staged file"
          );
        }
      }
    }
    const apiPath = "/b/api/file/download_info";
    const jsonBody = {
      fileId: toIntId(targetFileId),
      driveId: Number(targetMeta.driveId || 0),
      etag: targetMeta.etag || "",
      s3keyFlag: targetMeta.s3KeyFlag || "",
      type: 0,
      fileName: targetMeta.fileName || "",
      size: Number(targetMeta.size || 0),
    };
    let usedAndroid = false;
    let resp = await host.http({
      method: "POST",
      url: `${API_BASE}${apiPath}?${signedQuery(apiPath, "", WEB_PLATFORM, WEB_APP_VERSION)}`,
      headers: webHeaders(),
      jsonBody,
      authMode: "account_default",
    });
    let data = parseJsonSafe(resp);
    const isWebAuthErr = resp.status === 401 || (data && data.code === 401);
    // Free accounts can hit Web-only flow limits on personal download_info; retry once as Android.
    if (!isWebAuthErr && (resp.status >= 400 || (data && data.code !== 0))) {
      usedAndroid = true;
      resp = await host.http({
        method: "POST",
        url: `${API_BASE}${apiPath}?${signedQuery(apiPath, "", ANDROID_PLATFORM, ANDROID_APP_VERSION)}`,
        headers: androidHeaders(),
        jsonBody,
        authMode: "account_default",
      });
      data = parseJsonSafe(resp);
    }
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan file download_info non-JSON");
    if (resp.status >= 400 || data.code !== 0) {
      return mapCode(data.code || resp.status, data.message);
    }
    const url = data.data && (data.data.DownloadUrl || data.data.DownloadURL);
    if (!url) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan DownloadUrl missing");
    return {
      status: "ready",
      url: unwrapPan123DownloadUrl(url),
      headers: { "User-Agent": usedAndroid ? ANDROID_UA : WEB_UA },
    };
  }

  const apiPath = "/b/api/share/download/info";
  const resp = await host.http({
    method: "POST",
    url: `${API_BASE}${apiPath}?${signedQuery(apiPath, "")}`,
    headers: webHeaders(),
    jsonBody: {
      Etag: fm.etag || "",
      FileID: toIntId(req.entryId),
      S3keyFlag: fm.s3KeyFlag || req.fsId || "",
      ShareKey: req.shareId,
      Size: Number(fm.size || req.sizeBytes || 0),
    },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan share download info non-JSON");
  if (resp.status >= 400 || data.code !== 0) {
    return mapCode(data.code || resp.status, data.message);
  }
  const url = data.data && (data.data.DownloadURL || data.data.DownloadUrl);
  if (!url) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan DownloadURL missing");
  return {
    status: "ready",
    url: unwrapPan123DownloadUrl(url),
    headers: { "User-Agent": WEB_UA },
  };
}

export async function refreshCaptcha() {
  return makeError("INVALID_ARGUMENT", "123pan does not support captcha refresh");
}

export async function cleanupStaging() {
  // 123pan enforces retained_manual policy and never deletes user cloud files automatically.
  return { status: "retained_manual", deleted: false };
}

export async function loginQrStart() {
  const apiPath = "/api/user/qr-code/wx_code";
  const resp = await host.http({
    method: "POST",
    url: `${LOGIN_API_BASE}${apiPath}?${signedQuery(apiPath, "")}`,
    headers: webHeaders(),
    jsonBody: {},
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  const d = (data && data.data) || {};
  const qrId = d.qrId || d.code || d.uuid || d.wechatCode || d.wxCode;
  if (!qrId) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan wx_code QR create failed");
  }
  const qrUrl =
    d.qrUrl || d.url || d.qrCodeUrl || `https://www.123pan.com/qr/${encodeURIComponent(String(qrId))}`;
  return {
    sessionToken: String(qrId),
    qrContent: String(qrUrl),
    hint: "Scan with 123pan or WeChat mobile app",
  };
}

export async function loginQrPoll(req) {
  const apiPath = "/api/user/qr-code/wx_code";
  const resp = await host.http({
    method: "GET",
    url: `${LOGIN_API_BASE}${apiPath}?${signedQuery(apiPath, `qrId=${encodeURIComponent(req.sessionToken || "")}`)}`,
    headers: webHeaders(),
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (!data || !data.data) return { status: "waiting" };
  const d = data.data;
  if (d.status === "waiting") return { status: "waiting" };
  if (d.status === "scanned") return { status: "scanned" };
  if (d.token) {
    return {
      status: "completed",
      credentials: { accessToken: String(d.token) },
      profile: d.profile || null,
    };
  }
  const wechatCode = d.wechatCode || d.wxCode;
  if (wechatCode) {
    const signPath = "/api/user/sign_in";
    const signResp = await host.http({
      method: "POST",
      url: `${LOGIN_API_BASE}${signPath}?${signedQuery(signPath, "")}`,
      headers: webHeaders(),
      jsonBody: { type: 4, wechatCode: String(wechatCode) },
      authMode: "none",
    });
    const signData = parseJsonSafe(signResp);
    if (!signData) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan QR sign_in returned non-JSON");
    }
    if (
      signResp.status >= 400 ||
      !isSignInOkCode(signData.code) ||
      !signData.data ||
      !signData.data.token
    ) {
      return mapCode(signData.code || signResp.status, signData.message);
    }
    return {
      status: "completed",
      credentials: { accessToken: String(signData.data.token) },
      profile: signData.data.profile || d.profile || null,
    };
  }
  return { status: "expired" };
}

export async function loginToken(req) {
  const raw = String(req.tokenInput || "").trim();
  if (!raw) return makeError("INVALID_ARGUMENT", "123pan login input must not be empty");
  let token = raw;
  if (raw.startsWith("{")) {
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch {
      return makeError("INVALID_ARGUMENT", "123pan token JSON is invalid");
    }
    const account = obj && (obj.passport || obj.username || obj.mail);
    if (account && obj.password) {
      return await signInWithPassword(String(account).trim(), String(obj.password));
    }
    token = String((obj && (obj.token || obj.accessToken)) || "").trim();
  } else if (!/^Bearer\s+/i.test(raw)) {
    const colonIdx = raw.indexOf(":");
    if (colonIdx > 0) {
      const passport = raw.slice(0, colonIdx).trim();
      const password = raw.slice(colonIdx + 1);
      if (passport && password && !passport.includes(" ")) {
        return await signInWithPassword(passport, password);
      }
    }
  }
  token = token.replace(/^Bearer\s+/i, "").trim();
  if (!token) return makeError("INVALID_ARGUMENT", "123pan bearer token must not be empty");
  return { credentials: { accessToken: token }, profile: null };
}

export async function loginOAuthStart() {
  return makeError("INVALID_ARGUMENT", "123pan plugin does not support oauth login");
}

export async function loginOAuthFinish() {
  return makeError("INVALID_ARGUMENT", "123pan plugin does not support oauth login");
}

export async function refreshAuth() {
  return makeError("AUTH_EXPIRED", "123pan token auth requires re-login");
}

export async function checkAccount() {
  const { resp, data } = await fetchUserInfoWithFallback();
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "123pan user/info non-JSON");
  if (resp.status >= 400 || data.code !== 0) {
    return mapCode(data.code || resp.status, data.message);
  }
  const d = data.data || {};
  const total = Number(d.SpacePermanent || 0) + Number(d.SpaceTemp || 0);
  const used = Number(d.SpaceUsed || 0);
  const vipInfo = d.VipInfo && typeof d.VipInfo === "object" ? d.VipInfo : null;
  const isVip = Boolean(d.vip || (vipInfo && Number(vipInfo.vipStatus || 0) > 0));
  const vipSummary =
    vipInfo && vipInfo.vipName ? String(vipInfo.vipName) : isVip ? "VIP" : "Free";
  return {
    valid: true,
    profile: {
      uid: d.UID ? String(d.UID) : null,
      isVip,
      vipSummary,
      spaceTotalBytes: total,
      spaceFreeBytes: Math.max(total - used, 0),
    },
  };
}
