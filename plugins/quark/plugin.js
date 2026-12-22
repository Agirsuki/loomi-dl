// Official clean-room Quark Cloud Drive plugin (apiVersion: 1).
// Implements 2026 desktop client headers (avoids code 23018 for >100MB files),
// 5-step uop.quark.cn QR login with /auth/pc/flush __puus issuance, chunked staging
// with async /task polling, and triple-verified staging directory cleanup.

const SHARE_BASE = "https://pan.quark.cn";
const DRIVE_API = "https://drive-pc.quark.cn";
const UOP_BASE = "https://uop.quark.cn";
const QR_WEB_BASE = "https://su.quark.cn";
const COMMON_QUERY = "pr=ucpro&fr=pc&uc_param_str=";
const DESKTOP_CLIENT_VERSION = "2.5.56";
const QR_CLIENT_ID = "386";
// Desktop Electron UA is required so Quark serves full download URLs for files >100MB.
const DESKTOP_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.56 Chrome/100.0.4896.160 Electron/18.3.5.12-a038f7b798 Safari/537.36 Channel/pckk_other_ch";

const STAGING_OWNERS_KEY = "staging_owners";
const STAGING_OWNER_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const SAVE_BATCH_LIMIT = 100;
const TASK_POLL_MAX_ROUNDS = 40;
const TASK_POLL_INTERVAL_MS = 500;
const TASK_STATUS_SUCCESS = 2;
const TASK_STATUS_FAILED = 3;
const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 200;
const ROOT_SCAN_MAX_PAGES = 10;

function makeError(code, message) {
  return { __loomiError: true, code, message };
}

function baseHeaders(extra) {
  return Object.assign(
    {
      "User-Agent": DESKTOP_UA,
      Origin: SHARE_BASE,
      Referer: `${SHARE_BASE}/`,
    },
    extra || {}
  );
}

function mergeCookieStrings(existing, setCookieList) {
  const map = {};
  const order = [];
  const ingestPair = (pairStr) => {
    const first = String(pairStr || "").split(";")[0].trim();
    const eq = first.indexOf("=");
    if (eq <= 0) return;
    const name = first.slice(0, eq).trim();
    const val = first.slice(eq + 1).trim();
    if (!name) return;
    if (!(name in map)) order.push(name);
    map[name] = val;
  };
  if (existing) {
    for (const part of String(existing).split(";")) ingestPair(part);
  }
  if (Array.isArray(setCookieList)) {
    for (const raw of setCookieList) ingestPair(raw);
  }
  const out = [];
  for (const name of order) {
    if (map[name] !== "") out.push(`${name}=${map[name]}`);
  }
  return out.join("; ");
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

function parseShareId(rawUrl) {
  const m = String(rawUrl || "").match(/^https?:\/\/pan\.quark\.cn\/s\/([A-Za-z0-9]+)/i);
  return m ? m[1] : null;
}

function extractPwdHint(rawUrl) {
  const m = String(rawUrl || "").match(/[?&]pwd=([A-Za-z0-9]{4,8})/i);
  return m ? m[1] : null;
}

function parseJsonSafe(resp) {
  if (!resp || !resp.bodyText) return null;
  try {
    return JSON.parse(resp.bodyText);
  } catch {
    return null;
  }
}

function isApiOk(data) {
  return Boolean(data && (data.status === 200 || data.code === 0));
}

function mapApiCode(code, message) {
  const msg = String(message || "").trim();
  if (code === 401 || code === 31001) return makeError("AUTH_EXPIRED", "quark login expired");
  if (code === 41007 || code === 41008 || code === 41009) {
    return makeError("BAD_ACCESS_CODE", msg || "quark passcode invalid");
  }
  // 41010 indicates a violation-blocked share (non-recoverable), not an access code error.
  if (
    code === 41004 ||
    code === 41006 ||
    code === 41010 ||
    code === 41011 ||
    code === 41012
  ) {
    return makeError("SHARE_EXPIRED_OR_INVALID", msg || "quark share expired");
  }
  if (code === 429 || code === 41020) return makeError("QUOTA_EXCEEDED", "quark quota exceeded");
  if (code === 507 || code === 32003) {
    return makeError("CLOUD_SPACE_INSUFFICIENT", "quark cloud space insufficient");
  }
  if (code === 23018) {
    return makeError(
      "PROVIDER_UPSTREAM_CHANGED",
      message || "quark rejected download without desktop client UA (code 23018)"
    );
  }
  if (
    !/不存在|已?过期|已?取消|违规|已?删除|已?失效/.test(msg) &&
    /(?:需要|请输入|填写).{0,4}(?:提取码|访问码)|(?:提取码|访问码).{0,4}(?:错误|不正确|有误|为空|不能为空|invalid|required)/i.test(
      msg
    )
  ) {
    return makeError("BAD_ACCESS_CODE", msg);
  }
  if (code === 404) {
    return makeError("SHARE_EXPIRED_OR_INVALID", msg || "quark share expired");
  }
  return makeError("PROVIDER_UPSTREAM_CHANGED", message || `unexpected quark code: ${code}`);
}

function extractQuarkStagedFids(dataObj, reqEntryIds) {
  const stagedFids = {};
  if (!dataObj) return stagedFids;
  if (dataObj.stagedFids && typeof dataObj.stagedFids === "object") {
    for (const [k, v] of Object.entries(dataObj.stagedFids)) {
      if (v !== undefined && v !== null) stagedFids[String(k)] = String(v);
    }
  }
  const reqIds = Array.isArray(reqEntryIds) ? reqEntryIds : [];
  const respFids =
    dataObj.save_as_top_fids ||
    (dataObj.save_as && dataObj.save_as.save_as_top_fids) ||
    dataObj.staged_fids;
  if (Array.isArray(respFids) && respFids.length === reqIds.length) {
    for (let i = 0; i < reqIds.length; i += 1) {
      if (respFids[i]) stagedFids[String(reqIds[i])] = String(respFids[i]);
    }
  } else if (Array.isArray(dataObj.file_list)) {
    for (let i = 0; i < dataObj.file_list.length && i < reqIds.length; i += 1) {
      const item = dataObj.file_list[i];
      if (item && item.fid) stagedFids[String(reqIds[i])] = String(item.fid);
    }
  }
  return stagedFids;
}

async function pollQuarkTask(taskId) {
  for (let retryIndex = 0; retryIndex < TASK_POLL_MAX_ROUNDS; retryIndex += 1) {
    const resp = await host.http({
      method: "GET",
      url: `${DRIVE_API}/1/clouddrive/task?${COMMON_QUERY}&task_id=${encodeURIComponent(taskId)}&retry_index=${retryIndex}`,
      headers: baseHeaders(),
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark task poll returned non-JSON");
    if (resp.status >= 400 || !isApiOk(data)) {
      return mapApiCode(data.code || data.status || resp.status, data.message);
    }
    const taskData = data.data || {};
    const status = Number(taskData.status);
    if (status === TASK_STATUS_SUCCESS) return { ok: true, data: taskData };
    if (status === TASK_STATUS_FAILED) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", data.message || "quark async task failed");
    }
    if (retryIndex + 1 < TASK_POLL_MAX_ROUNDS) {
      await host.sleep(TASK_POLL_INTERVAL_MS);
    }
  }
  return makeError("NETWORK_ERROR_OR_TIMEOUT", "quark async task polling timed out");
}

async function fetchShareDetail(req) {
  const meta = req.shareMeta || {};
  const page = Math.max(Number(req.cursor || 1), 1);
  const limit = Math.min(Math.max(Number(req.limit || DEFAULT_PAGE_LIMIT), 1), MAX_PAGE_LIMIT);
  const resp = await host.http({
    method: "GET",
    url: `${DRIVE_API}/1/clouddrive/share/sharepage/detail?${COMMON_QUERY}&pwd_id=${encodeURIComponent(req.shareId || "")}&stoken=${encodeURIComponent(meta.stoken || "")}&pdir_fid=${encodeURIComponent(req.parentId || "0")}&force=0&_page=${page}&_size=${limit}&_sort=file_type%3Aasc%2Cupdated_at%3Adesc`,
    headers: baseHeaders(),
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark detail returned non-JSON");
  if (!isApiOk(data)) return mapApiCode(data.code || data.status, data.message);

  const list = data.data && Array.isArray(data.data.list) ? data.data.list : [];
  const entries = list.map((item) => ({
    entryId: String(item.fid),
    parentId: req.parentId || "0",
    name: String(item.file_name || item.fid),
    relPath: req.parentPath
      ? `${String(req.parentPath).replace(/\/+$/, "")}/${item.file_name}`
      : String(item.file_name || item.fid),
    isDir: Boolean(item.dir),
    sizeBytes: item.dir ? null : Number(item.size || 0),
    fsId: String(item.share_fid_token || item.fid),
  }));
  const totalRaw = data.metadata && data.metadata._total;
  const total = totalRaw !== undefined && totalRaw !== null ? Number(totalRaw) : NaN;
  const hasMore = Number.isFinite(total) && total >= 0 ? page * limit < total : list.length >= limit;
  const isOwner = Boolean(data.data && Number(data.data.is_owner) === 1);
  return {
    entries,
    hasMore,
    nextCursor: hasMore ? String(page + 1) : null,
    isOwner,
  };
}

export async function match(input) {
  const rawUrl = typeof input === "string" ? input : input.url;
  const shareId = parseShareId(rawUrl);
  if (!shareId) return null;
  return { providerId: "quark", shareId, accessCodeHint: extractPwdHint(rawUrl) };
}

export async function openShare(req) {
  const shareId = parseShareId(req.url) || req.shareId;
  if (!shareId) return makeError("INVALID_URL", "invalid quark share URL");

  const tokenResp = await host.http({
    method: "POST",
    url: `${DRIVE_API}/1/clouddrive/share/sharepage/token?${COMMON_QUERY}`,
    headers: baseHeaders(),
    jsonBody: {
      pwd_id: shareId,
      passcode: req.accessCode || "",
      support_visit_limit_private_share: true,
    },
    authMode: "account_default",
  });
  const tokenJson = parseJsonSafe(tokenResp);
  if (!tokenJson) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark token returned non-JSON");
  if (!isApiOk(tokenJson)) {
    return mapApiCode(tokenJson.code || tokenJson.status, tokenJson.message);
  }
  const stoken = tokenJson.data && tokenJson.data.stoken;
  if (!stoken) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark token missing stoken");

  const detail = await fetchShareDetail({
    shareId,
    parentId: "0",
    cursor: "1",
    limit: DEFAULT_PAGE_LIMIT,
    shareMeta: { stoken },
  });
  if (detail && detail.__loomiError) return detail;
  return {
    shareId,
    shareMeta: { stoken, isOwner: detail.isOwner },
    entries: detail.entries,
    hasMore: detail.hasMore,
    nextCursor: detail.nextCursor,
  };
}

export async function listDir(req) {
  const detail = await fetchShareDetail(req);
  if (detail && detail.__loomiError) return detail;
  return {
    entries: detail.entries,
    hasMore: detail.hasMore,
    nextCursor: detail.nextCursor,
  };
}

export async function planDownload(req) {
  const acct = await host.account.getContext();
  const meta = req.shareMeta || {};
  const entries = Array.isArray(req.entries) ? req.entries : [];
  const totalBytes = entries.reduce((sum, e) => sum + Number(e.sizeBytes || 0), 0);
  const hasDirect =
    req.directUrlAvailable === true ||
    meta.isOwner === true ||
    (entries.length > 0 && entries.every((e) => Boolean(e.directUrl)));
  let needsStaging =
    req.forceStaging === true ? true : req.needsStaging === false ? false : !hasDirect;

  if (
    !hasDirect &&
    req.needsStaging !== false &&
    req.forceStaging !== true &&
    entries.length > 0 &&
    acct.hasCredentials
  ) {
    const fids = entries.map((e) => String(e.entryId || "")).filter(Boolean);
    const probeResp = await host.http({
      method: "POST",
      url: `${DRIVE_API}/1/clouddrive/file/download?${COMMON_QUERY}&ve=${DESKTOP_CLIENT_VERSION}`,
      headers: baseHeaders(),
      jsonBody: { fids },
      authMode: "account_default",
    });
    const probeData = parseJsonSafe(probeResp);
    if (
      probeResp.status === 401 ||
      (probeData && (probeData.code === 31001 || probeData.status === 401))
    ) {
      return mapApiCode(401, probeData && probeData.message);
    }
    if (
      probeResp.status < 400 &&
      isApiOk(probeData) &&
      Array.isArray(probeData.data) &&
      probeData.data.length === entries.length &&
      probeData.data.every((item) => Boolean(item && item.download_url))
    ) {
      needsStaging = false;
    } else {
      needsStaging = true;
    }
  }
  return {
    needsStaging,
    cleanupMode: "auto_delete",
    fileCount: entries.length,
    totalBytes,
    spaceFreeBytes: acct.publicMeta ? acct.publicMeta.spaceFreeBytes ?? null : null,
    reason: needsStaging ? "quark_requires_personal_drive_staging" : "direct_download",
  };
}

export async function executeStaging(req) {
  const meta = req.shareMeta || {};
  const cloudDirName = `loomi-${req.stagingBatchKey}`;
  const allEntryIds = Array.isArray(req.entryIds) ? req.entryIds.map(String) : [];
  const allEntryTokens =
    Array.isArray(req.entryTokens) && req.entryTokens.length === allEntryIds.length
      ? req.entryTokens.map(String)
      : Array.isArray(req.entries)
        ? req.entries.map((e) => String(e.fsId || e.entryId || ""))
        : [];

  const mkdirResp = await host.http({
    method: "POST",
    url: `${DRIVE_API}/1/clouddrive/file?${COMMON_QUERY}`,
    headers: baseHeaders(),
    jsonBody: {
      pdir_fid: "0",
      file_name: cloudDirName,
      dir_init_lock: false,
      dir_path: "",
    },
    authMode: "account_default",
  });
  const mkdirData = parseJsonSafe(mkdirResp);
  if (!mkdirData) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark mkdir returned non-JSON");
  if (mkdirResp.status >= 400 || !isApiOk(mkdirData)) {
    return mapApiCode(mkdirData.code || mkdirData.status || mkdirResp.status, mkdirData.message);
  }
  const dirFid = mkdirData.data && mkdirData.data.fid ? String(mkdirData.data.fid) : "";
  if (!dirFid) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark mkdir response missing fid");

  const stagedFids = {};
  for (let start = 0; start < allEntryIds.length; start += SAVE_BATCH_LIMIT) {
    const batchIds = allEntryIds.slice(start, start + SAVE_BATCH_LIMIT);
    const batchTokens = allEntryTokens.slice(start, start + SAVE_BATCH_LIMIT);
    const saveResp = await host.http({
      method: "POST",
      url: `${DRIVE_API}/1/clouddrive/share/sharepage/save?${COMMON_QUERY}`,
      headers: baseHeaders(),
      jsonBody: {
        fid_list: batchIds,
        fid_token_list: batchTokens,
        to_pdir_fid: dirFid,
        pwd_id: req.shareId,
        stoken: meta.stoken || "",
        pdir_fid: "0",
        scene: "link",
      },
      authMode: "account_default",
    });
    const saveData = parseJsonSafe(saveResp);
    if (!saveData) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark save returned non-JSON");
    if (saveResp.status >= 400 || !isApiOk(saveData)) {
      return mapApiCode(saveData.code || saveData.status || saveResp.status, saveData.message);
    }
    const respBody = saveData.data || {};
    const directMap = extractQuarkStagedFids(respBody, batchIds);
    Object.assign(stagedFids, directMap);

    if (respBody.task_id && Object.keys(directMap).length < batchIds.length) {
      const polled = await pollQuarkTask(String(respBody.task_id));
      if (polled.__loomiError) return polled;
      Object.assign(stagedFids, extractQuarkStagedFids(polled.data, batchIds));
    }
  }

  const acct = await host.account.getContext();
  if (req.stagingBatchKey && acct.accountId) {
    const owners = await readStagingOwners();
    owners[String(req.stagingBatchKey)] = {
      stagingRef: dirFid,
      accountId: acct.accountId,
      cloudDirName,
      toPdirFid: dirFid,
      createdAt: Date.now(),
    };
    await writeStagingOwners(owners);
  }
  return {
    stagingRef: dirFid,
    cloudDirName,
    cleanupMode: "auto_delete",
    fileCount: allEntryIds.length,
    totalBytes: Number(req.totalBytes || 0),
    ownerAccountId: acct.accountId,
    stagingBatchKey: req.stagingBatchKey,
    stagedFids,
  };
}

async function findRootStagingFolder(targetName, expectedFid) {
  for (let page = 1; page <= ROOT_SCAN_MAX_PAGES; page += 1) {
    const resp = await host.http({
      method: "GET",
      url: `${DRIVE_API}/1/clouddrive/file/sort?${COMMON_QUERY}&pdir_fid=0&_page=${page}&_size=${DEFAULT_PAGE_LIMIT}&_sort=updated_at%3Adesc`,
      headers: baseHeaders(),
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data || resp.status >= 400 || !isApiOk(data)) {
      return { ok: false, resp, data };
    }
    const list = data.data && Array.isArray(data.data.list) ? data.data.list : [];
    const hit = list.find((item) => {
      if (!item || item.file_name !== targetName) return false;
      if (expectedFid !== undefined && expectedFid !== null) {
        return String(item.fid || "") === String(expectedFid);
      }
      return String(item.file_name || "").startsWith("loomi-");
    });
    if (hit) return { ok: true, hit };
    if (list.length < DEFAULT_PAGE_LIMIT) break;
  }
  return { ok: true, hit: null };
}

async function listFolderChildrenBounded(folderFid) {
  const children = [];
  for (let page = 1; page <= ROOT_SCAN_MAX_PAGES; page += 1) {
    const resp = await host.http({
      method: "GET",
      url: `${DRIVE_API}/1/clouddrive/file/sort?${COMMON_QUERY}&pdir_fid=${encodeURIComponent(String(folderFid))}&_page=${page}&_size=${DEFAULT_PAGE_LIMIT}&_sort=file_type%3Aasc%2Cupdated_at%3Adesc`,
      headers: baseHeaders(),
      authMode: "account_default",
    });
    const data = parseJsonSafe(resp);
    if (!data || resp.status >= 400 || !isApiOk(data)) {
      break;
    }
    const list = data.data && Array.isArray(data.data.list) ? data.data.list : [];
    for (const item of list) children.push(item);
    if (list.length < DEFAULT_PAGE_LIMIT) break;
  }
  return children;
}

export async function queryStaging(req) {
  const targetName = `loomi-${req.stagingBatchKey}`;
  const found = await findRootStagingFolder(targetName, null);
  if (!found.ok) {
    if (!found.data) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark queryStaging non-JSON");
    return mapApiCode(
      found.data.code || found.data.status || found.resp.status,
      found.data.message
    );
  }
  const hit = found.hit;
  const stagedFids = hit ? extractQuarkStagedFids(hit, req.entryIds) : {};
  if (hit && hit.fid) {
    const children = await listFolderChildrenBounded(hit.fid);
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
    const filesOnly = children.filter((item) => item && !item.dir && item.fid);
    let matchedByName = 0;
    for (const ch of filesOnly) {
      const eid = ch.file_name ? nameToEntryId[String(ch.file_name)] : null;
      if (eid) {
        stagedFids[eid] = String(ch.fid);
        matchedByName += 1;
      }
    }
    if (
      matchedByName === 0 &&
      Object.keys(stagedFids).length === 0 &&
      filesOnly.length > 0 &&
      filesOnly.length === reqIds.length
    ) {
      for (let i = 0; i < reqIds.length; i += 1) {
        stagedFids[reqIds[i]] = String(filesOnly[i].fid);
      }
    }
  }
  if (hit && req.stagingBatchKey) {
    const acct = await host.account.getContext();
    if (acct.accountId) {
      const owners = await readStagingOwners();
      owners[String(req.stagingBatchKey)] = {
        stagingRef: String(hit.fid),
        accountId: acct.accountId,
        cloudDirName: targetName,
        toPdirFid: String(hit.fid),
        createdAt: Date.now(),
      };
      await writeStagingOwners(owners);
    }
  }
  return {
    exists: Boolean(hit),
    stagingRef: hit ? String(hit.fid) : null,
    cloudDirName: targetName,
    items: hit ? [hit] : [],
    stagedFids,
  };
}

export async function resolveSource(req) {
  const resp = await host.http({
    method: "POST",
    url: `${DRIVE_API}/1/clouddrive/file/download?${COMMON_QUERY}&ve=${DESKTOP_CLIENT_VERSION}`,
    headers: baseHeaders(),
    jsonBody: { fids: [String(req.stagedFid || req.entryId || "")] },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark download returned non-JSON");
  if (resp.status >= 400 || !isApiOk(data)) {
    return mapApiCode(data.code || data.status || resp.status, data.message);
  }
  const url = data.data && data.data[0] && data.data[0].download_url;
  if (!url) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark download_url missing");
  return {
    status: "ready",
    url: String(url),
    headers: { "User-Agent": DESKTOP_UA, Referer: `${SHARE_BASE}/` },
  };
}

export async function refreshCaptcha() {
  return makeError("INVALID_ARGUMENT", "quark does not use image captcha refresh");
}

export async function cleanupStaging(req) {
  const acct = await host.account.getContext();
  // Triple ownership check: caller expectations, persisted KV owner record, and live directory fid+name.
  const idMatch = Boolean(
    req.stagingRef && req.expectedStagingRef && req.stagingRef === req.expectedStagingRef
  );
  const acctMatch = Boolean(
    acct.accountId && req.expectedAccountId && acct.accountId === req.expectedAccountId
  );
  const batchMatch = Boolean(
    req.stagingBatchKey && req.expectedBatchKey && req.stagingBatchKey === req.expectedBatchKey
  );
  if (!idMatch || !acctMatch || !batchMatch) {
    return { status: "retained_manual", deleted: false, reason: "ownership_verification_failed" };
  }
  const expectedDirName = `loomi-${req.expectedBatchKey}`;
  const owners = await readStagingOwners();
  const owner = owners[String(req.stagingBatchKey)];
  if (!owner) {
    return { status: "retained_manual", deleted: false, reason: "ownership_kv_missing" };
  }
  if (
    owner.stagingRef !== req.stagingRef ||
    owner.accountId !== acct.accountId ||
    owner.cloudDirName !== expectedDirName ||
    (req.to_pdir_fid && owner.toPdirFid && String(req.to_pdir_fid) !== String(owner.toPdirFid))
  ) {
    return { status: "retained_manual", deleted: false, reason: "ownership_kv_mismatch" };
  }

  const found = await findRootStagingFolder(expectedDirName, req.stagingRef);
  if (!found.ok) {
    return { status: "retained_manual", deleted: false, reason: "ownership_lookup_failed" };
  }
  if (!found.hit) {
    return { status: "retained_manual", deleted: false, reason: "remote_object_mismatch" };
  }

  const resp = await host.http({
    method: "POST",
    url: `${DRIVE_API}/1/clouddrive/file/delete?${COMMON_QUERY}`,
    headers: baseHeaders(),
    jsonBody: { action_type: 2, filelist: [req.stagingRef], exclude_fids: [] },
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (resp.status >= 400 || !isApiOk(data)) {
    return { status: "retained_manual", deleted: false, reason: "cleanup_request_failed" };
  }
  if (data.data && data.data.finish === false && data.data.task_id) {
    const polled = await pollQuarkTask(String(data.data.task_id));
    if (polled.__loomiError) {
      return { status: "retained_manual", deleted: false, reason: "cleanup_task_failed" };
    }
  }
  delete owners[String(req.stagingBatchKey)];
  await writeStagingOwners(owners);
  return { status: "cleaned", deleted: true };
}

export async function loginQrStart() {
  const reqId = host.crypto.randomHex(16);
  const resp = await host.http({
    method: "GET",
    url: `${UOP_BASE}/cas/ajax/getTokenForQrcodeLogin?pr=ucpro&fr=pc&sys=win32&client_id=${QR_CLIENT_ID}&v=1.2&uc_param_str=utprfr&request_id=${encodeURIComponent(reqId)}`,
    headers: baseHeaders(),
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  const token = data && data.data && data.data.members && data.data.members.token;
  if (!token) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "quark QR start missing token");
  }
  const qrContent = `${QR_WEB_BASE}/4_eMHBJ?token=${encodeURIComponent(String(token))}&client_id=${QR_CLIENT_ID}&sch=pckk@other_ch&sve=3.24.0&ssb=weblogin&uc_param_str=&uc_biz_str=S:custom|OPT:SAREA@0|OPT:IMMERSIVE@1|OPT:BACK_BTN_STYLE@0`;
  return {
    sessionToken: String(token),
    qrContent,
    hint: "Scan with Quark mobile app",
  };
}

export async function loginQrPoll(req) {
  const reqId = host.crypto.randomHex(16);
  const resp = await host.http({
    method: "GET",
    url: `${UOP_BASE}/cas/ajax/getServiceTicketByQrcodeToken?pr=ucpro&fr=pc&sys=win32&client_id=${QR_CLIENT_ID}&v=1.2&uc_param_str=utprfr&request_id=${encodeURIComponent(reqId)}&token=${encodeURIComponent(req.sessionToken || "")}`,
    headers: baseHeaders(),
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (!data) return { status: "waiting" };
  const statusCode = Number(data.status);
  if (statusCode === 50004001) return { status: "waiting" };
  if (statusCode === 50004002) return { status: "expired" };
  if (statusCode === 2000000) {
    const serviceTicket =
      data.data && data.data.members && data.data.members.service_ticket;
    if (!serviceTicket) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "quark QR login missing service_ticket");
    }
    const infoResp = await host.http({
      method: "GET",
      url: `${SHARE_BASE}/account/info?st=${encodeURIComponent(String(serviceTicket))}&lw=scan`,
      headers: baseHeaders(),
      authMode: "none",
    });
    if (infoResp.status >= 400) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", `quark account/info HTTP ${infoResp.status}`);
    }
    const infoData = parseJsonSafe(infoResp);
    let cookies = mergeCookieStrings("", infoResp.setCookies);

    // Must flush session via drive-pc so Quark issues the __puus cookie required for drive APIs.
    const flushResp = await host.http({
      method: "GET",
      url: `${DRIVE_API}/1/clouddrive/auth/pc/flush?pr=ucpro&fr=pc&sys=win32&uc_param_str=`,
      headers: baseHeaders(cookies ? { Cookie: cookies } : {}),
      authMode: "none",
    });
    cookies = mergeCookieStrings(cookies, flushResp.setCookies);
    if (!cookies) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "quark QR login returned no session cookies");
    }
    const infoObj = infoData && infoData.data ? infoData.data : null;
    const profile =
      infoObj && (infoObj.uid || infoObj.kps_id)
        ? { uid: String(infoObj.uid || infoObj.kps_id) }
        : null;
    return {
      status: "completed",
      credentials: { cookies },
      profile,
    };
  }
  return statusCode >= 50004000 ? { status: "expired" } : { status: "waiting" };
}

export async function loginToken(req) {
  const raw = String(req.tokenInput || "").trim();
  if (!raw) return makeError("INVALID_ARGUMENT", "quark cookie token must not be empty");
  let cookies = raw;
  if (!/(?:^|;\s*)__puus=/i.test(cookies)) {
    // Best-effort flush to complement missing __puus without failing offline or manual cookie input.
    try {
      const flushResp = await host.http({
        method: "GET",
        url: `${DRIVE_API}/1/clouddrive/auth/pc/flush?pr=ucpro&fr=pc&sys=win32&uc_param_str=`,
        headers: baseHeaders({ Cookie: cookies }),
        authMode: "none",
      });
      if (flushResp && flushResp.status < 400 && Array.isArray(flushResp.setCookies)) {
        const merged = mergeCookieStrings(cookies, flushResp.setCookies);
        if (merged) cookies = merged;
      }
    } catch {
      // Retain original caller-provided cookie when flush is unreachable.
    }
  }
  return { credentials: { cookies }, profile: null };
}

export async function loginOAuthStart() {
  return makeError("INVALID_ARGUMENT", "quark plugin does not support oauth login");
}

export async function loginOAuthFinish() {
  return makeError("INVALID_ARGUMENT", "quark plugin does not support oauth login");
}

export async function refreshAuth() {
  return makeError("AUTH_EXPIRED", "quark cookie auth requires manual re-login");
}

export async function checkAccount() {
  const resp = await host.http({
    method: "GET",
    url: `${DRIVE_API}/1/clouddrive/member?pr=ucpro&fr=pc&sys=win32&uc_param_str=&fetch_subscribe=true&_ch=home&fetch_identity=true`,
    headers: baseHeaders(),
    authMode: "account_default",
  });
  const data = parseJsonSafe(resp);
  if (!data) return makeError("PROVIDER_UPSTREAM_CHANGED", "quark member response non-JSON");
  if (!isApiOk(data)) return mapApiCode(data.code || data.status, data.message);
  const d = data.data || {};
  const total = Number(d.total_capacity || 0);
  const used = Number(d.use_capacity || 0);
  const memberType = d.member_type ? String(d.member_type) : "NORMAL";
  return {
    valid: true,
    profile: {
      uid: d.member_id ? String(d.member_id) : null,
      isVip: memberType !== "NORMAL",
      vipSummary: memberType,
      spaceTotalBytes: total,
      spaceFreeBytes: Math.max(total - used, 0),
    },
  };
}
