// Official clean-room uc plugin, apiVersion 1.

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
  batchLimit = 100;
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
async function remember(req, ref, stagedFids = {}) {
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
  };
  await host.kv.set(ownerKey, JSON.stringify(map));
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
      !Array.isArray(req.entryTokens) || req.entryTokens.length !== ids.length ||
      req.entryTokens.some((token) => typeof token !== "string" || !token.trim()))
    return fail("INVALID_ARGUMENT");
  const name = "loomi-" + req.stagingBatchKey;
  if ((await owners())[req.stagingBatchKey]) return queryStaging(req);
  const folder = await mkdir(name);
  if (issue(folder)) return folder;
  if (!folder.id) return fail();
  const ref = String(folder.id);
  const recorded = await remember(req, ref);
  if (issue(recorded)) return recorded;
  const stagedFids = Object.create(null);
  for (let start = 0; start < ids.length; start += batchLimit) {
    const batch = ids.slice(start, start + batchLimit);
    const result = await copy(req, batch, ref, start);
    if (result?.__loomiError) return incomplete(name, result);
    if (result?.challengeType) return result;
    if (
      !Array.isArray(result) ||
      result.length !== batch.length ||
      result.some((v) => !v)
    )
      return incomplete(name);
    batch.forEach((id, i) => (stagedFids[id] = String(result[i])));
  }
  return {
    ...recorded,
    stagedFids,
    fileCount: ids.length,
    totalBytes: req.totalBytes,
  };
}
// Reconciliation must never alias a different directory or ambiguous duplicate filenames.
export async function queryStaging(req) {
  const name = "loomi-" + req.stagingBatchKey;
  const stored = (await owners())[req.stagingBatchKey];
  const root = await scan(null);
  if (issue(root)) return root;
  const found = root.filter((item) => item.dir && item.name === name);
  if (!found.length && !stored) return { exists: false };
  const { accountId } = await host.account.getContext();
  if (found.length !== 1 || !found[0].id || stored?.accountId !== accountId ||
      stored.cloudDirName !== name || stored.stagingRef !== String(found[0].id))
    return incomplete(name);
  const ref = stored.stagingRef;
  const files = await scan(ref);
  if (issue(files)) return files;
  const byName = new Map();
  for (const f of files)
    if (!f.dir) byName.set(f.name, byName.has(f.name) ? null : f.id);
  const stagedFids = Object.create(null);
  for (const item of req.entries || []) {
    const id = byName.get(item.name);
    if (!id) return incomplete(name);
    stagedFids[item.entryId] = String(id);
    byName.delete(item.name);
  }
  return remember(req, ref, stagedFids);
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
  const result = await trash(ref);
  if (issue(result)) return result;
  delete map[key];
  await host.kv.set(ownerKey, JSON.stringify(map));
  return { status: "trashed", deleted: true };
}

const drive = "https://drive.uc.cn",
  api = "https://pc-api.uc.cn/1/clouddrive/",
  query = "pr=UCBrowser&fr=pc&uc_param_str=";
const baseHeaders = {
  Origin: drive,
  Referer: drive + "/",
  "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) uc-cloud-drive",
};
export async function match(req) {
  const m = /^https?:\/\/(?:drive|fast)\.uc\.cn\/s\/([a-z0-9]+)/i.exec(
    req?.url || req,
  );
  return m ? { providerId: "uc", shareId: m[1] } : null;
}
function error(code) {
  if ([41007, 41008, 41009].includes(code)) return fail(password);
  if ([41004, 41006, 41010, 41011, 41012, 404].includes(code))
    return fail(expired);
  if ([31001, 401].includes(code)) return fail(auth);
  if ([32003, 507].includes(code)) return fail("CLOUD_SPACE_INSUFFICIENT");
  if ([41020, 429].includes(code)) return fail(quota);
  return fail(
    changed,
    code === 23018 ? "UC desktop client required" : "Unexpected UC response",
  );
}
async function request(path, body, params = "", cookies) {
  const response = await host.http({
    url: api + path + "?" + query + params,
    method: body ? "POST" : "GET",
    jsonBody: body,
    headers: { ...baseHeaders, ...(cookies ? { Cookie: cookies } : {}) },
    authMode: cookies ? "none" : "account_default",
  });
  const data = json(response),
    code = Number(data?.code || data?.status || response.status);
  if (!data || response.status >= 400 || ![0, 200].includes(code))
    return error(code);
  return { ...data, received: response.setCookies };
}
function mergeCookies(original, updates) {
  const map = new Map();
  for (const field of [
    ...original.split(";"),
    ...updates.map((line) => line.split(";")[0]),
  ]) {
    const index = field.indexOf("=");
    if (index > 0 && field.slice(index + 1).trim())
      map.set(field.slice(0, index).trim(), field.slice(index + 1));
  }
  return [...map].map(([k, v]) => k + "=" + v).join("; ");
}
async function member(cookies) {
  const response = await request(
    "member",
    null,
    "&fetch_subscribe=true",
    cookies,
  );
  if (issue(response)) return response;
  const d = response.data,
    uid = d?.member_id || d?.uid;
  if (!uid) return fail();
  const profile = {
    uid: String(uid),
    isVip: !!d.member_type && d.member_type !== "NORMAL",
    vipSummary: d.member_type,
    spaceTotalBytes: d.total_capacity,
    spaceFreeBytes:
      d.total_capacity != null && d.use_capacity != null
        ? Math.max(0, d.total_capacity - d.use_capacity)
        : undefined,
  };
  return cookies
    ? {
        credentials: { cookies: mergeCookies(cookies, response.received) },
        profile,
      }
    : { valid: true, profile };
}
export async function loginToken(req) {
  const cookies = req.tokenInput?.trim();
  return cookies ? member(cookies) : fail(auth);
}
export async function checkAccount() {
  return member();
}
export async function refreshAuth() {
  return fail(auth);
}
async function cas(action, extra = {}) {
  const query = Object.entries({ client_id: "381", v: "1.2", request_id: String(Date.now()), ...extra })
    .map(([key, value]) => key + "=" + enc(value)).join("&");
  return json(
    await host.http({
      url: "https://api.open.uc.cn/cas/ajax/" + action + "?" + query,
      method: "GET",
      headers: baseHeaders,
    }),
  );
}
export async function loginQrStart() {
  const response = await cas("getTokenForQrcodeLogin"),
    members = response?.data?.members;
  if (!members?.token) return fail();
  return {
    sessionToken: members.token,
    qrContent:
      "https://su.uc.cn/1_n0ZCv?uc_param_str=dsdnfrpfbivesscpgimibtbmnijblauputogpintnwktprchmt&token=" +
      enc(members.token) +
      "&client_id=381&uc_biz_str=S%3Acustom%7CC%3Atitlebar_fix",
    hint: "Scan with UC",
  };
}
export async function loginQrPoll(req) {
  const response = await cas("getServiceTicketByQrcodeToken", {
    token: req.sessionToken,
  });
  if (response?.status === 50004001) return { status: "waiting" };
  if (response?.status === 50004002) return { status: "expired" };
  const ticket = response?.data?.members?.service_ticket;
  if (!ticket) return fail();
  const info = await host.http({
    url: drive + "/account/info?st=" + enc(ticket) + "&lw=scan",
    headers: baseHeaders,
  });
  const cookies = mergeCookies("", info.setCookies);
  if (!cookies) return fail(auth);
  const result = await member(cookies);
  return issue(result) ? result : { ...result, status: "completed" };
}
export async function openShare(req) {
  const m = await match(req);
  if (!m) return fail("INVALID_URL");
  const result = await request("share/sharepage/token", {
    pwd_id: m.shareId,
    passcode: req.accessCode || "",
    support_visit_limit_private_share: true,
  });
  if (issue(result)) return result;
  if (!result.data?.stoken) return fail();
  const shareMeta = { stoken: result.data.stoken };
  return {
    shareId: m.shareId,
    shareMeta,
    ...(await listDir({ ...req, ...m, shareMeta })),
  };
}
export async function listDir(req) {
  const parent = req.parentId || "0",
    [pageText, sizeText] = String(req.cursor || "1").split(":"),
    page = Number(pageText),
    limit = Number(sizeText || req.limit || 100);
  // UC offsets are (page - 1) * size. Retain the first page's size for this cursor.
  if (!Number.isSafeInteger(page) || page < 1 || !Number.isSafeInteger(limit) || limit < 1 || limit > 200)
    return fail("INVALID_ARGUMENT");
  const result = await request(
    "share/sharepage/detail",
    null,
    "&pwd_id=" +
      enc(req.shareId) +
      "&stoken=" +
      enc(req.shareMeta.stoken) +
      "&pdir_fid=" +
      enc(parent) +
      "&_page=" +
      page +
      "&_size=" +
      limit +
      "&force=0",
  );
  if (issue(result)) return result;
  const files = result.data?.list;
  if (!Array.isArray(files) || files.some((f) => !f.fid || !f.file_name))
    return fail();
  const entries = files.map((f) => ({
    ...entry(
      f.fid,
      f.file_name,
      req.parentId,
      req.parentPath,
      !!f.dir || f.file_type === 0,
      f.size,
    ),
    fsId: f.share_fid_token,
  }));
  const hasMore =
    result.metadata?._total != null
      ? page * limit < result.metadata._total
      : files.length === limit;
  return { entries, hasMore, nextCursor: hasMore ? (page + 1) + ":" + limit : null };
}
async function mkdir(name) {
  const result = await request("file", {
    pdir_fid: "0",
    file_name: name,
    dir_init_lock: false,
    dir_path: "",
  });
  return issue(result) ? result : { id: result.data?.fid };
}
async function copy(req, ids, ref, start) {
  let result = await request("share/sharepage/save", {
    fid_list: ids,
    fid_token_list: req.entryTokens.slice(start, start + ids.length),
    pwd_id: req.shareId,
    stoken: req.shareMeta.stoken,
    to_pdir_fid: ref,
    pdir_fid: "0",
    scene: "link",
  });
  const task = result.data?.task_id;
  const maxPolls = 60, intervalMs = 1000;
  for (let i = 0; task && i < maxPolls; i++) {
    result = await request(
      "task",
      null,
      "&task_id=" + enc(task) + "&retry_index=" + i,
    );
    if (issue(result) || result.data?.status === 2) break;
    if (result.data?.status === 3) return fail();
    await host.sleep(intervalMs);
  }
  if (issue(result)) return result;
  if (task && result.data?.status !== 2)
    return fail("NETWORK_ERROR_OR_TIMEOUT", "UC staging task timed out");
  const data = result.data;
  return (
    data?.save_as_top_fids ||
    data?.save_as?.save_as_top_fids ||
    data?.staged_fids
  );
}
async function scan(parent) {
  const rows = [];
  for (let page = 1; page <= 30; page++) {
    const result = await request(
      "file/sort",
      null,
      "&pdir_fid=" +
        enc(parent || "0") +
        "&_page=" +
        page +
        "&_size=100&_sort=updated_at:desc",
    );
    if (issue(result)) return result;
    const list = result.data?.list;
    if (!Array.isArray(list)) return fail();
    rows.push(
      ...list.map((f) => ({
        id: f.fid,
        name: f.file_name,
        dir: !!f.dir || f.file_type === 0,
      })),
    );
    if (list.length < 100) return rows;
  }
  return fail(changed, "UC directory scan exceeded 30 pages");
}
async function trash(ref) {
  return request("file/delete", {
    action_type: 2,
    filelist: [ref],
    exclude_fids: [],
  });
}
export async function resolveSource(req) {
  if (!req.stagedFid) return fail();
  const result = await request("file/download", { fids: [req.stagedFid] });
  if (issue(result)) return result;
  const url = result.data?.[0]?.download_url;
  return url ? { status: "ready", url, headers: baseHeaders, redirectHeaderAllowlist: ["uc.cn"] } : fail();
}
