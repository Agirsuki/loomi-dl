// Official clean-room Baidu Netdisk plugin (apiVersion: 1).
// Uses real 2026 passport 3-step QR login, /api/shorturlinfo + Referer-checked BDCLND,
// personal-drive transfer staging (/api/create + /share/transfer + /share/taskquery),
// and /api/filemetas?dlink=1 with Netdisk P2SP UA. Enforces retained_manual cleanup.

const WEB_BASE = "https://pan.baidu.com";
const PASSPORT_BASE = "https://passport.baidu.com";
const WAPPASS_QR_BASE = "https://wappass.baidu.com";
const APP_ID = "250528";
const WEB_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
// Required on dlink downloads to avoid HTTP 403 / errno 31326 / 31362 client rejections.
const NETDISK_UA =
  "netdisk;P2SP;3.0.0.8;netdisk;11.12.3;ANG-AN00;android-android;10.0;JSbridge4.4.0;jointBridge;1.1.0;";

const TASK_POLL_MAX_ROUNDS = 40;
const TASK_POLL_INTERVAL_MS = 1000;
const MAX_CHUNK_BYTES = 4 * 1024 * 1024;
const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 200;
const ROOT_SCAN_MAX_PAGES = 10;

function makeError(code, message) {
  return { __loomiError: true, code, message };
}

function parseShareId(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (/^https?:\/\/(?:www\.)?(?:pan|yun)\.baidu\.com\/(?:apaas|netdisk)\/share/i.test(s)) {
    return null;
  }
  const sMatch = s.match(/^https?:\/\/(?:www\.)?(?:pan|yun)\.baidu\.com\/(?:p\/)?s\/([A-Za-z0-9_\-]+)/i);
  if (sMatch) return sMatch[1];
  const initMatch = s.match(
    /^https?:\/\/(?:www\.)?(?:pan|yun)\.baidu\.com\/(?:share|wap)\/init\?.*?\bsurl=([A-Za-z0-9_\-]+)/i
  );
  if (initMatch) {
    return initMatch[1].startsWith("1") ? initMatch[1] : `1${initMatch[1]}`;
  }
  return null;
}

function normalizeShareKeys(shareId) {
  const raw = String(shareId || "").trim();
  if (!raw) return { shortKey: "", surlNo1: "" };
  const shortKey = raw.startsWith("1") ? raw : `1${raw}`;
  const surlNo1 = raw.startsWith("1") ? raw.slice(1) : raw;
  return { shortKey, surlNo1 };
}

function parseJsonSafe(resp) {
  if (!resp || !resp.bodyText) return null;
  try {
    return JSON.parse(resp.bodyText);
  } catch {
    return null;
  }
}

function mapErrno(errno, fallbackMsg) {
  if (errno === -6 || errno === 110) {
    return makeError("AUTH_EXPIRED", "baidu login session expired");
  }
  if (errno === -62) {
    return makeError("BAD_ACCESS_CODE", "baidu share access code invalid or missing");
  }
  if (errno === -7 || errno === -9 || errno === 117 || errno === 105) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "baidu share expired or deleted");
  }
  if (errno === -12 || errno === -19 || errno === 111) {
    return makeError("QUOTA_EXCEEDED", "baidu transfer or download quota exceeded");
  }
  if (errno === -10) {
    return makeError("CLOUD_SPACE_INSUFFICIENT", "baidu cloud storage insufficient");
  }
  return makeError("PROVIDER_UPSTREAM_CHANGED", fallbackMsg || `unexpected baidu errno: ${errno}`);
}

function extractCookiesFromResp(resp) {
  const map = {};
  const order = [];
  const list = resp && Array.isArray(resp.setCookies) ? resp.setCookies : [];
  for (const raw of list) {
    const first = String(raw || "").split(";")[0].trim();
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const val = first.slice(eq + 1).trim();
    if (!name || !val) continue;
    if (!(name in map)) order.push(name);
    map[name] = val;
  }
  return { map, order };
}

function extractQrCredentials(resp) {
  const { map, order } = extractCookiesFromResp(resp);
  const body = String((resp && resp.bodyText) || "").replace(/&quot;/g, '"');
  const bdussMatch =
    body.match(/"bduss"\s*:\s*"([^"]+)"/i) || body.match(/'bduss'\s*:\s*'([^']+)'/i);
  const stokenNetdiskMatch = body.match(/netdisk#([0-9a-fA-F]{64})/i);
  const stokenFieldMatch =
    body.match(/"stoken"\s*:\s*"([^"]+)"/i) || body.match(/'stoken'\s*:\s*'([^']+)'/i);

  const bduss = (bdussMatch && bdussMatch[1]) || map.BDUSS || "";
  const stoken =
    (stokenNetdiskMatch && stokenNetdiskMatch[1]) ||
    (stokenFieldMatch && stokenFieldMatch[1]) ||
    map.STOKEN ||
    "";

  if (!bduss) return null;
  const parts = [`BDUSS=${bduss}`];
  if (stoken) parts.push(`STOKEN=${stoken}`);
  for (const name of order) {
    if (name.toUpperCase() === "BDUSS" || name.toUpperCase() === "STOKEN") continue;
    parts.push(`${name}=${map[name]}`);
  }
  const uidMatch = body.match(/"uid"\s*:\s*"?(\d+)"?/i);
  const vipMatch = body.match(/"is_vip"\s*:\s*(true|1)/i);
  return {
    cookies: parts.join("; "),
    profile:
      uidMatch || vipMatch
        ? {
            uid: uidMatch ? uidMatch[1] : null,
            isVip: Boolean(vipMatch),
          }
        : null,
  };
}

function buildBdclndCookie(randsk, setCookies) {
  if (randsk) {
    const raw = String(randsk);
    const encoded = raw.includes("%") ? raw : encodeURIComponent(raw);
    return `BDCLND=${encoded}`;
  }
  const hit = (Array.isArray(setCookies) ? setCookies : []).find((c) => /^BDCLND=/i.test(c));
  return hit ? hit.split(";")[0] : "";
}

function collectTransferItems(dataObj) {
  if (!dataObj) return [];
  if (dataObj.extra && Array.isArray(dataObj.extra.list)) return dataObj.extra.list;
  if (Array.isArray(dataObj.list)) return dataObj.list;
  return [];
}

function mapTransferFids(items, dataObj) {
  const stagedFids = {};
  if (dataObj && dataObj.stagedFids && typeof dataObj.stagedFids === "object") {
    for (const [k, v] of Object.entries(dataObj.stagedFids)) {
      if (v !== undefined && v !== null) stagedFids[String(k)] = String(v);
    }
  }
  for (const item of items) {
    if (item && item.from_fs_id !== undefined && item.to_fs_id !== undefined) {
      stagedFids[String(item.from_fs_id)] = String(item.to_fs_id);
    }
  }
  return stagedFids;
}

async function fetchBdstoken() {
  const resp = await host.http({
    method: "GET",
    url: `${WEB_BASE}/api/gettemplatevariable?clienttype=0&app_id=${APP_ID}&web=1&fields=%5B%22bdstoken%22%5D`,
    headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu bdstoken returned non-JSON");
  if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);
  return {
    ok: true,
    bdstoken: data.result && data.result.bdstoken ? String(data.result.bdstoken) : "",
  };
}

async function pollTransferTask(taskId, shareid, uk, bdstoken) {
  for (let round = 0; round < TASK_POLL_MAX_ROUNDS; round += 1) {
    const resp = await host.http({
      method: "GET",
      url: `${WEB_BASE}/share/taskquery?taskid=${encodeURIComponent(taskId)}&shareid=${encodeURIComponent(shareid)}&from=${encodeURIComponent(uk)}&bdstoken=${encodeURIComponent(bdstoken)}&app_id=${APP_ID}&channel=chunlei&clienttype=0&web=1`,
      headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu taskquery returned non-JSON");
    if (data.errno !== undefined && data.errno !== 0) {
      return mapErrno(data.errno, data.errmsg);
    }
    if (data.status === "success") {
      return { ok: true, items: collectTransferItems(data), data };
    }
    if (data.status === "failed") {
      return makeError("PROVIDER_UPSTREAM_CHANGED", data.errmsg || "baidu transfer task failed");
    }
    if (round + 1 < TASK_POLL_MAX_ROUNDS) {
      await host.sleep(TASK_POLL_INTERVAL_MS);
    }
  }
  return makeError("NETWORK_ERROR_OR_TIMEOUT", "baidu transfer task polling timed out");
}

async function backfillStagedFidsFromDir(cloudDirName, transferredItems, req) {
  const resp = await host.http({
    method: "GET",
    url: `${WEB_BASE}/api/list?dir=${encodeURIComponent(cloudDirName)}&page=1&num=${MAX_PAGE_LIMIT}&web=1&app_id=${APP_ID}&channel=chunlei&clienttype=0`,
    headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data || data.errno !== 0 || !Array.isArray(data.list)) return {};
  const byPath = {};
  const byName = {};
  for (const row of data.list) {
    if (!row || row.fs_id === undefined) continue;
    if (row.path) byPath[String(row.path)] = String(row.fs_id);
    if (row.server_filename) byName[String(row.server_filename)] = String(row.fs_id);
  }
  const stagedFids = {};
  for (const item of transferredItems) {
    if (item && item.from_fs_id !== undefined && item.to && byPath[String(item.to)]) {
      stagedFids[String(item.from_fs_id)] = byPath[String(item.to)];
    }
  }
  if (Object.keys(stagedFids).length === 0 && Array.isArray(req.entries)) {
    for (const e of req.entries) {
      if (e && e.entryId && e.name && byName[String(e.name)]) {
        stagedFids[String(e.entryId)] = byName[String(e.name)];
      }
    }
  }
  return stagedFids;
}

export async function match(input) {
  const rawUrl = typeof input === "string" ? input : input.url;
  const shareId = parseShareId(rawUrl);
  if (!shareId) return null;
  const pwdMatch = String(rawUrl || "").match(/[?&]pwd=([A-Za-z0-9]{4,8})/i);
  return {
    providerId: "baidu",
    shareId,
    accessCodeHint: pwdMatch ? pwdMatch[1] : null,
  };
}

export async function openShare(req) {
  const shareId = parseShareId(req.url) || req.shareId;
  if (!shareId) return makeError("INVALID_URL", "invalid baidu share URL");
  const { shortKey, surlNo1 } = normalizeShareKeys(shareId);
  const referer = `${WEB_BASE}/s/${shortKey}`;

  let shareCookies = "";
  if (req.accessCode) {
    const verifyResp = await host.http({
      method: "POST",
      url: `${WEB_BASE}/share/verify?surl=${encodeURIComponent(surlNo1)}&t=${Date.now()}&channel=chunlei&web=1&clienttype=0&app_id=${APP_ID}`,
      headers: { "User-Agent": WEB_UA, Referer: referer },
      formBody: { pwd: String(req.accessCode), vcode: "", vcode_str: "" },
      authMode: "account_default",
    });
    const verifyJson = parseJsonSafe(verifyResp);
    if (!verifyJson) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu verify returned non-JSON");
    if (verifyJson.errno !== 0) {
      if (verifyJson.errno === -9 || verifyJson.errno === -12 || verifyJson.errno === -62) {
        return makeError(
          "BAD_ACCESS_CODE",
          verifyJson.errmsg || "baidu share access code invalid"
        );
      }
      return mapErrno(verifyJson.errno, verifyJson.errmsg);
    }
    shareCookies = buildBdclndCookie(verifyJson.randsk, verifyResp.setCookies);
  }

  let infoShareId = "";
  let infoUk = "";
  let infoSign = "";
  let infoTimestamp = "";
  let infoSekey = "";
  // shorturlinfo supplies shareid/uk/sign/timestamp even when errno is non-zero; read fields by presence.
  try {
    const infoResp = await host.http({
      method: "GET",
      url: `${WEB_BASE}/api/shorturlinfo?shorturl=${encodeURIComponent(shortKey)}&web=1&app_id=${APP_ID}&channel=chunlei&clienttype=0`,
      headers: {
        "User-Agent": WEB_UA,
        Referer: referer,
        ...(shareCookies ? { Cookie: shareCookies } : {}),
      },
      authMode: "account_default",
    });
    const infoData = parseJsonSafe(infoResp);
    if (infoData) {
      if (infoData.shareid !== undefined && infoData.shareid !== null) {
        infoShareId = String(infoData.shareid);
      }
      if (infoData.uk !== undefined && infoData.uk !== null) {
        infoUk = String(infoData.uk);
      }
      if (infoData.sign) infoSign = String(infoData.sign);
      if (infoData.timestamp !== undefined && infoData.timestamp !== null) {
        infoTimestamp = String(infoData.timestamp);
      }
      if (infoData.sekey) infoSekey = String(infoData.sekey);
    }
  } catch {
    // Non-fatal: /share/list also returns shareid and uk on standard public shares.
  }

  const listResp = await host.http({
    method: "GET",
    url: `${WEB_BASE}/share/list?shorturl=${encodeURIComponent(surlNo1)}&root=1&order=time&desc=1&showempty=0&web=1&page=1&num=${DEFAULT_PAGE_LIMIT}&view_mode=1&channel=chunlei&app_id=${APP_ID}&clienttype=0`,
    headers: {
      "User-Agent": WEB_UA,
      Referer: referer,
      ...(shareCookies ? { Cookie: shareCookies } : {}),
    },
    authMode: "account_default",
  });
  const data = parseJsonSafe(listResp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu share list returned non-JSON");
  if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);

  const list = Array.isArray(data.list) ? data.list : [];
  const dirPaths = {};
  const entries = list.map((item) => {
    const id = String(item.fs_id);
    const name = String(item.server_filename || item.path || item.fs_id);
    const remotePath = item.path ? String(item.path) : `/${name.replace(/^\/+/, "")}`;
    dirPaths[id] = remotePath;
    return {
      entryId: id,
      parentId: "",
      name,
      relPath: name.replace(/^\/+/, ""),
      isDir: Number(item.isdir) === 1,
      sizeBytes: Number(item.isdir) === 1 ? null : Number(item.size || 0),
      fsId: id,
    };
  });

  return {
    shareId: shortKey,
    shareMeta: {
      shareCookies,
      shortKey,
      uk: data.uk ? String(data.uk) : infoUk,
      shareid: data.shareid ? String(data.shareid) : infoShareId,
      rootTitle: data.title ? String(data.title) : "",
      sign: data.sign ? String(data.sign) : infoSign,
      timestamp:
        data.timestamp !== undefined && data.timestamp !== null
          ? String(data.timestamp)
          : infoTimestamp,
      sekey: data.sekey ? String(data.sekey) : infoSekey,
      dirPaths,
    },
    entries,
    hasMore: list.length >= DEFAULT_PAGE_LIMIT,
    nextCursor: list.length >= DEFAULT_PAGE_LIMIT ? "2" : null,
  };
}

export async function listDir(req) {
  const page = Math.max(Number(req.cursor || 1), 1);
  const limit = Math.min(Math.max(Number(req.limit || DEFAULT_PAGE_LIMIT), 1), MAX_PAGE_LIMIT);
  const meta = req.shareMeta || {};
  const dirPathsMeta = meta.dirPaths && typeof meta.dirPaths === "object" ? meta.dirPaths : {};
  const { shortKey, surlNo1 } = normalizeShareKeys(meta.shortKey || req.shareId || "");
  const mappedDir = req.parentId ? dirPathsMeta[String(req.parentId)] : "";
  const fallbackDir = req.parentPath
    ? String(req.parentPath).startsWith("/")
      ? String(req.parentPath)
      : `/${req.parentPath}`
    : "";
  const remoteDir = mappedDir || fallbackDir;
  const query = remoteDir
    ? `uk=${encodeURIComponent(meta.uk || "")}&shareid=${encodeURIComponent(meta.shareid || "")}&dir=${encodeURIComponent(remoteDir)}&order=name&desc=0&showempty=0&web=1&page=${page}&num=${limit}&view_mode=1&channel=chunlei&app_id=${APP_ID}&clienttype=0`
    : `shorturl=${encodeURIComponent(surlNo1)}&root=1&order=time&desc=1&showempty=0&web=1&page=${page}&num=${limit}&view_mode=1&channel=chunlei&app_id=${APP_ID}&clienttype=0`;

  const resp = await host.http({
    method: "GET",
    url: `${WEB_BASE}/share/list?${query}`,
    headers: {
      "User-Agent": WEB_UA,
      Referer: `${WEB_BASE}/s/${shortKey}`,
      ...(meta.shareCookies ? { Cookie: meta.shareCookies } : {}),
    },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu listDir returned non-JSON");
  if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);

  const list = Array.isArray(data.list) ? data.list : [];
  const baseRel = req.parentPath ? String(req.parentPath).replace(/^\/+|\/+$/g, "") : "";
  const dirPathsPatch = {};
  const entries = list.map((item) => {
    const id = String(item.fs_id);
    const name = String(item.server_filename || item.fs_id);
    const relPath = baseRel ? `${baseRel}/${name}` : name;
    dirPathsPatch[id] = item.path ? String(item.path) : `/${relPath}`;
    return {
      entryId: id,
      parentId: req.parentId || "",
      name,
      relPath,
      isDir: Number(item.isdir) === 1,
      sizeBytes: Number(item.isdir) === 1 ? null : Number(item.size || 0),
      fsId: id,
    };
  });
  const shareMetaPatch = { dirPaths: dirPathsPatch };
  if (data.sign) shareMetaPatch.sign = String(data.sign);
  if (data.timestamp !== undefined && data.timestamp !== null) {
    shareMetaPatch.timestamp = String(data.timestamp);
  }
  if (data.sekey) shareMetaPatch.sekey = String(data.sekey);
  return {
    entries,
    hasMore: list.length >= limit,
    nextCursor: list.length >= limit ? String(page + 1) : null,
    shareMetaPatch,
  };
}

export async function planDownload(req) {
  const acct = await host.account.getContext();
  const entries = Array.isArray(req.entries) ? req.entries : [];
  const totalBytes = entries.reduce((sum, e) => sum + Number(e.sizeBytes || 0), 0);
  const hasDirect =
    req.directUrlAvailable === true ||
    (entries.length > 0 && entries.every((e) => Boolean(e.directUrl)));
  // Default to staging because un-staged /api/sharedownload frequently blocks >50MB or triggers captchas.
  const needsStaging =
    req.forceStaging === true ? true : req.needsStaging === false || hasDirect ? false : true;
  return {
    needsStaging,
    cleanupMode: "retained_manual",
    recommendedMaxConnections: 4,
    fileCount: entries.length,
    totalBytes,
    spaceFreeBytes: acct.publicMeta ? acct.publicMeta.spaceFreeBytes ?? null : null,
    reason: needsStaging ? "baidu_recommended_personal_drive_transfer" : "direct_download",
  };
}

export async function executeStaging(req) {
  const meta = req.shareMeta || {};
  const { shortKey } = normalizeShareKeys(meta.shortKey || req.shareId || "");
  const cloudDirName = `/loomi-staging/${req.stagingBatchKey}`;

  const tokenRes = await fetchBdstoken();
  if (tokenRes.__loomiError) return tokenRes;
  const bdstoken = tokenRes.bdstoken;

  const createResp = await host.http({
    method: "POST",
    url: `${WEB_BASE}/api/create?a=commit&clienttype=0&app_id=${APP_ID}&web=1&bdstoken=${encodeURIComponent(bdstoken)}`,
    headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
    formBody: { path: cloudDirName, isdir: "1", block_list: "[]" },
    authMode: "account_default",
  });
  const createData = parseJsonSafe(createResp);
  if (!createData) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu create dir returned non-JSON");
  if (createData.errno !== 0 && createData.errno !== -8) {
    return mapErrno(createData.errno, createData.errmsg);
  }

  const fsIdNums = (req.entryIds || []).map((x) => (/^\d+$/.test(String(x)) ? Number(x) : String(x)));
  const transferResp = await host.http({
    method: "POST",
    url: `${WEB_BASE}/share/transfer?shareid=${encodeURIComponent(meta.shareid || "")}&from=${encodeURIComponent(meta.uk || "")}&bdstoken=${encodeURIComponent(bdstoken)}&app_id=${APP_ID}&channel=chunlei&clienttype=0&web=1&ondup=newcopy`,
    headers: {
      "User-Agent": WEB_UA,
      Referer: `${WEB_BASE}/s/${shortKey}`,
      ...(meta.shareCookies ? { Cookie: meta.shareCookies } : {}),
    },
    formBody: { fsidlist: JSON.stringify(fsIdNums), path: cloudDirName },
    authMode: "account_default",
  });
  const transferData = parseJsonSafe(transferResp);
  if (!transferData) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu transfer returned non-JSON");
  if (transferData.errno !== 0) return mapErrno(transferData.errno, transferData.errmsg);

  let transferredItems = collectTransferItems(transferData);
  const taskIdStr =
    transferData.task_id !== undefined && transferData.task_id !== null
      ? String(transferData.task_id)
      : "";
  if (transferredItems.length === 0 && taskIdStr && taskIdStr !== "0") {
    const polled = await pollTransferTask(taskIdStr, meta.shareid || "", meta.uk || "", bdstoken);
    if (polled.__loomiError) return polled;
    transferredItems = polled.items;
  }

  let stagedFids = mapTransferFids(transferredItems, transferData);
  if (Object.keys(stagedFids).length === 0) {
    stagedFids = await backfillStagedFidsFromDir(cloudDirName, transferredItems, req);
  }

  return {
    stagingRef: taskIdStr && taskIdStr !== "0" ? taskIdStr : String(req.stagingBatchKey),
    cloudDirName,
    cleanupMode: "retained_manual",
    fileCount: (req.entryIds || []).length,
    totalBytes: Number(req.totalBytes || 0),
    transferredItems,
    stagedFids,
  };
}

export async function queryStaging(req) {
  const cloudDirName = `/loomi-staging/${req.stagingBatchKey}`;
  const items = [];
  const stagedFids = {};
  for (let page = 1; page <= ROOT_SCAN_MAX_PAGES; page += 1) {
    const resp = await host.http({
      method: "GET",
      url: `${WEB_BASE}/api/list?dir=${encodeURIComponent(cloudDirName)}&page=${page}&num=${DEFAULT_PAGE_LIMIT}&web=1&app_id=${APP_ID}&channel=chunlei&clienttype=0`,
      headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu queryStaging returned non-JSON");
    if (data.errno === -9) {
      if (page === 1) return { exists: false, cloudDirName, items: [], stagedFids: {} };
      break;
    }
    if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);
    if (data.stagedFids && typeof data.stagedFids === "object") {
      for (const [k, v] of Object.entries(data.stagedFids)) {
        if (v !== undefined && v !== null) stagedFids[String(k)] = String(v);
      }
    }
    const pageList = Array.isArray(data.list) ? data.list : [];
    for (const item of pageList) {
      items.push(item);
      if (item && item.from_fs_id !== undefined && item.fs_id !== undefined) {
        stagedFids[String(item.from_fs_id)] = String(item.fs_id);
      }
    }
    if (pageList.length < DEFAULT_PAGE_LIMIT) break;
  }

  const byName = {};
  for (const item of items) {
    if (item && item.fs_id !== undefined && item.server_filename) {
      byName[String(item.server_filename)] = String(item.fs_id);
    }
  }
  if (Array.isArray(req.entries)) {
    for (const e of req.entries) {
      if (e && e.entryId !== undefined && e.name && !stagedFids[String(e.entryId)]) {
        const fid = byName[String(e.name)];
        if (fid) stagedFids[String(e.entryId)] = fid;
      }
    }
  }
  const reqIds = Array.isArray(req.entryIds) ? req.entryIds.map(String) : [];
  if (Object.keys(stagedFids).length === 0 && items.length === 1 && reqIds.length === 1 && items[0].fs_id !== undefined) {
    stagedFids[reqIds[0]] = String(items[0].fs_id);
  }
  return {
    exists: items.length > 0,
    stagingRef: req.stagingBatchKey,
    cloudDirName,
    items,
    stagedFids,
  };
}

export async function resolveSource(req) {
  const meta = req.shareMeta || {};
  if (req.stagedFid || req.cloudDirName) {
    let query;
    if (req.stagedFid && /^\d+$/.test(String(req.stagedFid))) {
      query = `dlink=1&fsids=${encodeURIComponent(`[${String(req.stagedFid)}]`)}&web=1`;
    } else if (req.cloudDirName && (req.entryName || req.relPath)) {
      const leaf = req.entryName || String(req.relPath).split("/").pop();
      const targetPath = `${String(req.cloudDirName).replace(/\/+$/, "")}/${leaf}`;
      query = `dlink=1&target=${encodeURIComponent(JSON.stringify([targetPath]))}&web=1`;
    } else {
      query = `dlink=1&fsids=${encodeURIComponent(JSON.stringify([req.stagedFid || req.entryId || ""]))}&web=1`;
    }
    const resp = await host.http({
      method: "GET",
      url: `${WEB_BASE}/api/filemetas?${query}`,
      headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu filemetas returned non-JSON");
    if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);
    const dlink = data.info && data.info[0] && data.info[0].dlink;
    if (!dlink) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu filemetas missing dlink");
    return {
      status: "ready",
      url: String(dlink),
      headers: { "User-Agent": NETDISK_UA },
      maxChunkBytes: MAX_CHUNK_BYTES,
    };
  }

  const { shortKey } = normalizeShareKeys(meta.shortKey || req.shareId || "");
  const targetId = String(req.entryId || "");
  const sign = meta.sign ? String(meta.sign) : "";
  const timestamp = meta.timestamp ? String(meta.timestamp) : "";
  const formBody = {
    encrypt: "0",
    product: "share",
    uk: String(meta.uk || ""),
    primaryid: String(meta.shareid || ""),
    fid_list: JSON.stringify([/^\d+$/.test(targetId) ? Number(targetId) : targetId]),
  };
  let sekey = meta.sekey ? String(meta.sekey) : "";
  if (!sekey && meta.shareCookies) {
    const bdclnd = String(meta.shareCookies).match(/(?:^|;\s*)BDCLND=([^;]+)/i);
    if (bdclnd) {
      try {
        sekey = decodeURIComponent(bdclnd[1]);
      } catch {
        sekey = bdclnd[1];
      }
    }
  }
  if (sekey) formBody.extra = JSON.stringify({ sekey });
  if (req.captchaCode) formBody.vcode_input = String(req.captchaCode);
  if (req.captchaId) formBody.vcode_str = String(req.captchaId);
  const qs = `sign=${encodeURIComponent(sign)}&timestamp=${encodeURIComponent(timestamp)}&web=1&app_id=${APP_ID}&channel=chunlei&clienttype=0`;
  const resp = await host.http({
    method: "POST",
    url: `${WEB_BASE}/api/sharedownload?${qs}`,
    headers: {
      "User-Agent": WEB_UA,
      Referer: `${WEB_BASE}/s/${shortKey}`,
      ...(meta.shareCookies ? { Cookie: meta.shareCookies } : {}),
    },
    formBody,
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu resolveSource returned non-JSON");
  if (data.errno === -20) {
    if (!data.vcode) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu captcha challenge missing vcode");
    }
    const captchaUrl = String(data.img || `${WEB_BASE}/api/getcaptcha`);
    const imgResp = await host.http({
      method: "GET",
      url: captchaUrl,
      headers: { "User-Agent": WEB_UA },
      authMode: "account_default",
    });
    if (imgResp.status >= 400 || !imgResp.bodyBase64) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu captcha image fetch failed");
    }
    return {
      status: "captcha_required",
      captchaId: String(data.vcode),
      imageBase64: imgResp.bodyBase64,
      hint: "Please enter the Baidu verification code",
    };
  }
  if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);
  const dlink = data.list && data.list[0] && data.list[0].dlink;
  if (!dlink) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu response missing dlink");
  return {
    status: "ready",
    url: String(dlink),
    headers: { "User-Agent": NETDISK_UA },
    maxChunkBytes: MAX_CHUNK_BYTES,
  };
}

export async function refreshCaptcha(req) {
  const resp = await host.http({
    method: "GET",
    url: `${WEB_BASE}/api/getcaptcha?prod=share`,
    headers: { "User-Agent": WEB_UA },
    authMode: "account_default",
  });
  if (resp.status >= 400) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", `baidu captcha refresh HTTP ${resp.status}`);
  }
  const data = parseJsonSafe(resp);
  if (!data || !data.vcode || !data.img) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu captcha refresh missing vcode or img URL");
  }
  const imgResp = await host.http({
    method: "GET",
    url: String(data.img),
    headers: { "User-Agent": WEB_UA },
    authMode: "account_default",
  });
  if (imgResp.status >= 400 || !imgResp.bodyBase64) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu captcha image fetch failed");
  }
  return {
    captchaId: String(data.vcode),
    imageBase64: imgResp.bodyBase64,
    prevCaptchaId: req && req.captchaId ? String(req.captchaId) : null,
  };
}

export async function cleanupStaging() {
  // Baidu enforces retained_manual because path-based deletion risks destroying user files.
  return { status: "retained_manual", deleted: false };
}

export async function loginQrStart() {
  const resp = await host.http({
    method: "GET",
    url: `${PASSPORT_BASE}/v2/api/getqrcode?lp=pc&qrloginfrom=pc&qrcode=1&apiver=v3&tt=${Date.now()}&tpl=netdisk`,
    headers: { "User-Agent": WEB_UA },
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (!data || !data.sign) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu QR init failed");
  let imgUrl = data.imgurl ? String(data.imgurl) : "";
  if (imgUrl && !/^https?:\/\//i.test(imgUrl)) {
    imgUrl = imgUrl.startsWith("//") ? `https:${imgUrl}` : `https://${imgUrl}`;
  }
  const sign = String(data.sign);
  return {
    sessionToken: sign,
    qrContent: `${WAPPASS_QR_BASE}/wp/?qrlogin=&sign=${encodeURIComponent(sign)}&lp=pc&tpl=netdisk`,
    hint: imgUrl
      ? `Scan with Baidu Netdisk mobile app (${imgUrl})`
      : "Scan with Baidu Netdisk mobile app",
  };
}

export async function loginQrPoll(req) {
  const resp = await host.http({
    method: "GET",
    url: `${PASSPORT_BASE}/channel/unicast?channel_id=${encodeURIComponent(req.sessionToken || "")}&tpl=netdisk&apiver=v3&tt=${Date.now()}`,
    headers: { "User-Agent": WEB_UA },
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (!data || data.errno === 1) return { status: "waiting" };
  if (data.errno !== 0) return { status: "expired" };

  let cv = null;
  if (typeof data.channel_v === "string") {
    try {
      cv = JSON.parse(data.channel_v);
    } catch {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu unicast channel_v invalid JSON");
    }
  } else if (data.channel_v && typeof data.channel_v === "object") {
    cv = data.channel_v;
  }
  if (!cv) return { status: "waiting" };
  if (cv.status === 1) return { status: "scanned" };
  if (cv.status === -1 || cv.status === -2) return { status: "expired" };
  if (cv.status === 0 && cv.v) {
    const loginResp = await host.http({
      method: "GET",
      url: `${PASSPORT_BASE}/v3/login/main/qrbdusslogin?bduss=${encodeURIComponent(String(cv.v))}&u=https%3A%2F%2Fpan.baidu.com%2Fdisk%2Fmain&qrcode=1&tpl=netdisk&apiver=v3&tt=${Date.now()}`,
      headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/` },
      authMode: "none",
    });
    if (loginResp.status >= 400) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", `baidu qrbdusslogin HTTP ${loginResp.status}`);
    }
    const creds = extractQrCredentials(loginResp);
    if (!creds) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu qrbdusslogin missing BDUSS");
    }
    return {
      status: "completed",
      credentials: { cookies: creds.cookies },
      profile: creds.profile,
    };
  }
  return { status: "waiting" };
}

export async function loginToken(req) {
  const raw = String(req.tokenInput || "").trim();
  if (!raw) return makeError("INVALID_ARGUMENT", "baidu cookie token must not be empty");
  const cookies = raw.includes("=") ? raw : `BDUSS=${raw}`;
  return { credentials: { cookies }, profile: null };
}

export async function loginOAuthStart() {
  return makeError("INVALID_ARGUMENT", "baidu plugin does not support oauth login");
}

export async function loginOAuthFinish() {
  return makeError("INVALID_ARGUMENT", "baidu plugin does not support oauth login");
}

export async function refreshAuth() {
  return makeError("AUTH_EXPIRED", "baidu cookie auth requires manual re-login");
}

export async function checkAccount() {
  const resp = await host.http({
    method: "GET",
    url: `${WEB_BASE}/api/quota?checkfree=1&checkexpire=1`,
    headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "baidu quota response non-JSON");
  if (data.errno !== 0) return mapErrno(data.errno, data.errmsg);

  const total = Number(data.total || 0);
  const used = Number(data.used || 0);
  let uid = data.uid ? String(data.uid) : null;
  let isVip = Number(data.vip_type || 0) > 0;
  let vipSummary = Number(data.vip_type || 0) >= 2 ? "SVIP" : isVip ? "VIP" : "Free";

  try {
    const vipResp = await host.http({
      method: "GET",
      url: `${WEB_BASE}/rest/2.0/membership/user/info?method=query&clienttype=0&app_id=${APP_ID}&web=1`,
      headers: { "User-Agent": WEB_UA, Referer: `${WEB_BASE}/disk/main` },
      authMode: "account_default",
    });
    const vipData = parseJsonSafe(vipResp);
    if (vipResp.status < 400 && vipData && (vipData.error_code === 0 || vipData.errno === 0)) {
      const info = vipData.user_info || vipData;
      if (!uid && (info.uk || info.uid)) uid = String(info.uk || info.uid);
      if (info.is_svip) {
        isVip = true;
        vipSummary = "SVIP";
      } else if (info.is_vip) {
        isVip = true;
        vipSummary = "VIP";
      }
    }
  } catch {
    // Best-effort enrichment; quota response remains authoritative.
  }

  return {
    valid: true,
    profile: {
      uid,
      isVip,
      vipSummary,
      spaceTotalBytes: total,
      spaceFreeBytes: Math.max(total - used, 0),
    },
  };
}
