// Official clean-room alipan plugin, apiVersion 1.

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
  if (!req.stagingBatchKey || !Array.isArray(ids) || !ids.length)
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

const api = "https://api.alipan.com",
  tokenUrl = "https://auth.alipan.com/v2/account/token",
  passport = "https://passport.aliyundrive.com/newlogin/qrcode/";
const origin = "https://www.alipan.com",
  referer = origin + "/",
  userAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  canary = "client=web,app=adrive,version=v6.8.12",
  defaultApp = "5dde4e1bdf9e4966b387ba58f4b3fdc3";
const share =
  /^https?:\/\/(?:www\.)?(?:alipan|aliyundrive)\.com\/s\/([a-z0-9]+)(?:\/folder\/([a-z0-9]+))?/i;
export async function match(input) {
  const m = share.exec(input?.url || input);
  return m ? { providerId: "alipan", shareId: m[1] } : null;
}
function checked(data, status) {
  if (!data) return fail();
  const code = data.code;
  if (["ShareLinkTokenInvalid", "InvalidParameter.SharePwd"].includes(code))
    return fail(password);
  if (
    (status === 404 && !code) ||
    [
      "NotFound.ShareLink",
      "ShareLink.Expired",
      "ShareLink.Cancelled",
      "NotFound.File",
      "NotFound.FileId",
    ].includes(code)
  )
    return fail(expired);
  if (status === 404 || code === "NotFound")
    return fail(
      changed,
      [code, data.message].filter(Boolean).join(": ") || changed,
    );
  if (
    status === 401 ||
    ["AccessTokenInvalid", "InvalidParameter.RefreshToken"].includes(code)
  )
    return fail(auth);
  if (code === "QuotaExhausted.Drive") return fail("CLOUD_SPACE_INSUFFICIENT");
  if (status === 429 || code === "TooManyRequests" || /^Forbidden/i.test(code))
    return fail(quota, data.message || code);
  if (code === "DeviceSessionSignatureInvalid") return fail(changed, code);
  if (status >= 400 || code) return fail();
  return data;
}
async function request(
  path,
  jsonBody,
  extra = {},
  authMode = "account_default",
) {
  const response = await host.http({
    method: "POST",
    url: path === tokenUrl ? path : api + path,
    jsonBody,
    authMode,
    headers: {
      Origin: origin,
      Referer: referer,
      "User-Agent": userAgent,
      "x-canary": canary,
      ...extra,
    },
  });
  if (response.status === 204) return {};
  return checked(json(response), response.status);
}
async function rememberUser(data) {
  const uid = data.user_id || data.userId,
    drive = data.default_drive_id || data.defaultDriveId;
  if (uid) await host.kv.set("user_id", String(uid));
  if (drive) await host.kv.set("default_drive_id", String(drive));
  if (data.app_id) await host.kv.set("app_id", String(data.app_id));
}
async function authResult(data) {
  if (issue(data)) return data;
  const accessToken = data.access_token || data.accessToken,
    refreshToken = data.refresh_token || data.refreshToken;
  if (!accessToken || !refreshToken) return fail(auth);
  if ((await host.account.getContext()).accountId) await rememberUser(data);
  return {
    credentials: {
      accessToken,
      refreshToken,
      expiresAt: data.expires_in
        ? Math.floor(Date.now() / 1000) + Number(data.expires_in)
        : undefined,
    },
    profile: { uid: data.user_id || data.userId },
  };
}
async function exchange(refresh_token, authMode) {
  return authResult(
    await request(
      tokenUrl,
      { grant_type: "refresh_token", refresh_token },
      {},
      authMode,
    ),
  );
}
export async function loginToken(req) {
  return req.tokenInput?.trim()
    ? exchange(req.tokenInput.trim(), "none")
    : fail(auth);
}
export async function refreshAuth() {
  return exchange("$" + "{HOST_REFRESH_TOKEN}", "refresh_token_inject");
}
export async function loginQrStart() {
  const response = json(
    await host.http({
      url: passport + "generate.do?appName=aliyun_drive&fromSite=52",
    }),
  );
  const data = response?.content?.data;
  if (!data?.codeContent || !data.ck || !data.t) return fail();
  return {
    sessionToken: JSON.stringify({ ck: data.ck, t: String(data.t) }),
    qrContent: data.codeContent,
    hint: "Scan with Alipan",
  };
}
export async function loginQrPoll(req) {
  let token;
  try {
    token = JSON.parse(req.sessionToken);
  } catch {
    return fail("INVALID_ARGUMENT", "invalid alipan QR sessionToken");
  }
  if (!token || typeof token !== "object" || !token.ck || !token.t)
    return fail("INVALID_ARGUMENT", "alipan QR sessionToken missing ck or t");
  const response = json(
    await host.http({
      method: "POST",
      url: passport + "query.do",
      formBody: { appName: "aliyun_drive", fromSite: "52", ...token },
    }),
  );
  const data = response?.content?.data;
  if (!data) return fail();
  if (data.qrCodeStatus !== "CONFIRMED")
    return {
      status:
        {
          NEW: "waiting",
          SCANED: "scanned",
          SCANNED: "scanned",
          EXPIRED: "expired",
          CANCELED: "rejected",
          CANCELLED: "rejected",
        }[data.qrCodeStatus] || "waiting",
    };
  let info;
  try {
    info = JSON.parse(host.crypto.base64Decode(data.bizExt));
  } catch {
    return fail();
  }
  const login = await authResult(info.pds_login_result || info);
  return issue(login) ? login : { ...login, status: "completed" };
}
export async function checkAccount() {
  const user = await request("/v2/user/get", {});
  if (issue(user)) return user;
  if (!user.user_id) return fail();
  await rememberUser(user);
  const info = await request("/v2/databox/get_personal_info", {});
  if (issue(info)) return info;
  const space = info.personal_space_info || info,
    level = info.personal_rights_info?.code || user.membership_identity;
  return {
    valid: true,
    profile: {
      uid: String(user.user_id),
      isVip: !!level && !/normal|free|basic/i.test(level),
      vipSummary: level,
      spaceTotalBytes: space.total_size,
      spaceFreeBytes:
        space.total_size != null && space.used_size != null
          ? Math.max(0, space.total_size - space.used_size)
          : undefined,
    },
  };
}
async function identity() {
  if (
    !(await host.kv.get("user_id")) ||
    !(await host.kv.get("default_drive_id"))
  ) {
    const user = await request("/v2/user/get", {});
    if (issue(user)) return user;
    await rememberUser(user);
  }
  const uid = await host.kv.get("user_id"),
    drive = await host.kv.get("default_drive_id");
  return uid && drive ? { uid, drive } : fail();
}
// Session state is local to this worker and bound to the current signing identity.
let activeSession;
async function signed(path, body, extra = {}, injectDriveId = true) {
  const user = await identity();
  if (issue(user)) return user;
  const storedDevice = await host.kv.get("device_id"),
    storedKey = await host.kv.get("sig_privkey"),
    device = storedDevice || host.crypto.randomHex(16),
    key = storedKey || host.crypto.randomHex(32);
  const publicKey = host.crypto.secp256k1PublicKey(key);
  if (!publicKey) return fail();
  if (!storedDevice) await host.kv.set("device_id", device);
  if (!storedKey) await host.kv.set("sig_privkey", key);
  const appId = (await host.kv.get("app_id")) || defaultApp;
  let nonce = Number((await host.kv.get("nonce")) || 0);
  for (let attempt = 0; attempt < 2; attempt++) {
    const signature = host.crypto.secp256k1Sign(
      key,
      [appId, device, user.uid, nonce].join(":"),
    );
    if (!signature) return fail();
    const h = { "x-device-id": device, "x-signature": signature, ...extra };
    const session = JSON.stringify([appId, device, user.uid, publicKey, nonce]);
    let result;
    if (activeSession !== session) {
      result = await request(
        "/users/v1/users/device/create_session",
        { deviceName: "Chrome浏览器", modelName: "Windows网页版", pubKey: publicKey, nonce },
        h,
      );
      if (!issue(result)) activeSession = session;
    }
    if (activeSession === session)
      result = await request(
        path,
        injectDriveId ? { ...body, drive_id: user.drive } : body,
        h,
      );
    if (result.message !== "DeviceSessionSignatureInvalid") return result;
    activeSession = undefined;
    if (attempt) return result;
    nonce++;
    await host.kv.set("nonce", String(nonce));
  }
}
export async function openShare(req) {
  const m = share.exec(req.url);
  if (!m) return fail("INVALID_URL");
  const info = await request(
    "/adrive/v3/share_link/get_share_by_anonymous",
    { share_id: m[1] },
    {},
    "none",
  );
  if (issue(info)) return info;
  const token = await request("/v2/share_link/get_share_token", {
    share_id: m[1],
    share_pwd: req.accessCode || "",
  });
  if (issue(token)) return token;
  if (!token.share_token) return fail();
  const shareMeta = { shareToken: token.share_token, root: m[2] || "root" };
  return {
    shareId: m[1],
    shareMeta,
    ...(await listDir({ ...req, shareId: m[1], shareMeta })),
  };
}
export async function listDir(req) {
  const data = await request(
    "/adrive/v2/file/list_by_share",
    {
      share_id: req.shareId,
      parent_file_id: req.parentId || req.shareMeta.root,
      limit: req.limit || 100,
      marker: req.cursor || "",
    },
    { "x-share-token": req.shareMeta.shareToken },
  );
  if (issue(data)) return data;
  if (
    !Array.isArray(data.items) ||
    data.items.some((f) => !f.file_id || !f.name)
  )
    return fail();
  const entries = data.items.map((f) =>
    entry(
      f.file_id,
      f.name,
      req.parentId,
      req.parentPath,
      f.type === "folder",
      f.size,
    ),
  );
  return {
    entries,
    hasMore: !!data.next_marker,
    nextCursor: data.next_marker || null,
  };
}
async function mkdir(name) {
  const data = await signed("/adrive/v2/file/createWithFolders", {
    parent_file_id: "root",
    name,
    type: "folder",
    check_name_mode: "refuse",
  });
  return issue(data) ? data : { id: data.file_id };
}
async function copy(req, ids, ref) {
  const user = await identity();
  if (issue(user)) return user;
  const requests = ids.map((id) => ({
    id,
    method: "POST",
    url: "/file/copy",
    headers: { "Content-Type": "application/json" },
    body: {
      file_id: id,
      share_id: req.shareId,
      to_parent_file_id: ref,
      to_drive_id: user.drive,
      auto_rename: false,
    },
  }));
  const data = await signed(
    "/adrive/v2/batch",
    { resource: "file", requests },
    { "x-share-token": req.shareMeta.shareToken },
    false,
  );
  if (issue(data)) return data;
  if (!Array.isArray(data.responses)) return fail();
  const map = new Map();
  for (const result of data.responses) {
    const file = checked(result.body, result.status);
    if (issue(file)) return file;
    map.set(result.id, file.file_id);
  }
  return ids.map((id) => map.get(id));
}
async function scan(parent) {
  const user = await identity();
  if (issue(user)) return user;
  const rows = [];
  let marker = "";
  for (let i = 0; i < 30; i++) {
    const data = await request("/adrive/v3/file/list", {
      drive_id: user.drive,
      parent_file_id: parent || "root",
      limit: 100,
      marker,
      order_by: "updated_at",
      order_direction: "DESC",
    });
    if (issue(data)) return data;
    if (!Array.isArray(data.items)) return fail();
    rows.push(
      ...data.items.map((f) => ({
        id: f.file_id,
        name: f.name,
        dir: f.type === "folder",
      })),
    );
    if (!data.next_marker) return rows;
    marker = data.next_marker;
  }
  return fail(changed, "Directory scan exceeded 30 pages");
}
async function trash(ref) {
  return signed("/v2/recyclebin/trash", { file_id: ref });
}
// OSS V4 presigned URLs bind `referer`; cycle official web origins on refresh retries.
const downloadReferers = [
  "https://www.alipan.com/",
  "https://www.aliyundrive.com/",
  "https://alipan.com/",
  "",
];
let downloadAttempt = { fid: "", idx: 0 };
export async function resolveSource(req) {
  if (!req.stagedFid) return fail();
  const data = await signed("/v2/file/get_download_url", {
    file_id: req.stagedFid,
    expire_sec: 14400,
  });
  if (issue(data)) return data;
  const url =
    (typeof data.url === "string" && data.url.trim()) ||
    (typeof data.cdn_url === "string" && data.cdn_url.trim()) ||
    "";
  if (!url) return fail();
  const fid = String(req.stagedFid);
  const idx =
    downloadAttempt.fid === fid && req.refresh
      ? (downloadAttempt.idx + 1) % downloadReferers.length
      : 0;
  downloadAttempt = { fid, idx };
  const dlReferer = downloadReferers[idx];
  return {
    url,
    status: "ready",
    headers: {
      ...(dlReferer ? { Referer: dlReferer } : {}),
      "User-Agent": userAgent,
    },
    redirectHeaderAllowlist: [
      "alipan.com",
      "aliyundrive.com",
      "aliyundrive.net",
      "aliyundrive.cloud",
      "alicloudccp.com",
      "aliyuncs.com",
      "aliyunpds.com",
      "alicdn.com",
    ],
  };
}
