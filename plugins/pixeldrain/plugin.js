// Official clean-room pixeldrain plugin, apiVersion 1.

const changed = "PROVIDER_UPSTREAM_CHANGED",
  expired = "SHARE_EXPIRED_OR_INVALID",
  quota = "QUOTA_EXCEEDED",
  auth = "AUTH_EXPIRED";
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
  const result = Object.create(null);
  for (const [key, value] of Object.entries(h?.extraHeaders || {})) {
    const lower = key.toLowerCase();
    if (lower === "cookie") result.Cookie = value;
    else if (lower === "user-agent") result["User-Agent"] = value;
    else result[key] = value;
  }
  if (h?.cookies) result.Cookie = h.cookies;
  if (h?.userAgent) result["User-Agent"] = h.userAgent;
  return result;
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

const origin = "https://pixeldrain.com",
  api = origin + "/api";
function parse(input) {
  return /^https?:\/\/(?:www\.)?(pixeldrain\.(?:com|net|dev)|pixeldra\.in)\/([uld])\/([\w-]+)(?:[/?#]|$)/i.exec(
    input?.url || input,
  );
}
export async function match(input) {
  const m = parse(input);
  return m ? { providerId: "pixeldrain", shareId: m[3] } : null;
}
function verification(kind, id) {
  return id ? browser(origin + "/" + kind + "/" + id) : fail(auth);
}
async function request(req, path, id, kind, token) {
  const response = await host.http({
    url: api + path,
    authMode: token ? "none" : "account_default",
    headers: token ? { Authorization: "Bearer " + token } : headers(req),
  });
  const data = json(response),
    code = data?.value || data?.error || data?.availability;
  if (response.status === 404 || code === "not_found") return fail(expired);
  if (response.status === 401 || code === "authentication_failed")
    return fail(auth);
  if (/_captcha_required$|hotlink_detected/.test(code))
    return verification(kind, id);
  if (
    response.status === 429 ||
    /transfer_limit_exceeded|download_limit_exceeded|max_concurrent_downloads/.test(
      code,
    )
  )
    return fail(quota);
  if (response.status >= 400 || !data || data.success === false) return fail();
  return data;
}
function directoryPath(input, root) {
  const parts = input.split(/[?#]/, 1)[0].split("/").slice(5);
  if (parts.at(-1) === "") parts.pop();
  try {
    const names = parts.map(decodeURIComponent);
    if (names.some((name) => !name || name === "." || name === ".." || /[\/\\\x00]/.test(name)))
      return null;
    return [root, ...names.map(encodeURIComponent)].join("/");
  } catch {
    return null;
  }
}
async function page(req, meta) {
  const parent = req.parentId || "",
    id = parent || meta.id;
  const path =
    meta.kind === "d"
      ? "/filesystem/" + id + "?stat"
      : meta.kind === "l"
        ? "/list/" + id
        : "/file/" + id + "/info";
  const offset = Number(req.cursor || 0),
    limit = req.limit ?? 100;
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(limit) || limit <= 0)
    return fail("INVALID_ARGUMENT");
  const result = await request(req, path, id, meta.kind);
  if (result.__loomiError || result.challengeType) return result;
  const files =
    meta.kind === "u"
      ? [result]
      : meta.kind === "l"
        ? result.files
        : result.children;
  if (!Array.isArray(files)) return fail();
  const entries = [],
    hashes = {};
  for (const f of files.slice(offset, offset + limit)) {
    if (typeof f?.name !== "string" || !f.name.trim() || (!f.id && meta.kind !== "d"))
      return fail();
    if (meta.kind === "d" && ([".", ".."].includes(f.name.trim()) || /[\/\\\x00]/.test(f.name)))
      return fail();
    const fid =
      meta.kind === "d" ? id + "/" + encodeURIComponent(f.name) : f.id;
    entries.push(
      entry(
        fid,
        f.name,
        parent,
        req.parentPath,
        f.type === "dir" || f.type === "directory",
        f.size,
      ),
    );
    if (f.hash_sha256) hashes[fid] = f.hash_sha256;
  }
  const next = offset + entries.length,
    hasMore = next < files.length;
  return {
    entries,
    hasMore,
    nextCursor: hasMore ? String(next) : null,
    shareMetaPatch: { hashes },
  };
}
export async function openShare(req) {
  const m = parse(req);
  if (!m) return fail("INVALID_URL");
  const kind = m[2].toLowerCase();
  const id = kind === "d" ? directoryPath(req.url, m[3]) : m[3];
  if (!id) return fail("INVALID_URL");
  const meta = { kind, id, host: m[1] };
  const result = await page(req, meta);
  if (result.__loomiError || result.challengeType) return result;
  return {
    ...result,
    shareId: meta.id,
    shareMeta: { ...meta, ...result.shareMetaPatch },
  };
}
export async function listDir(req) {
  return page(req, req.shareMeta);
}
export async function planDownload() {
  return {
    allowAnonymous: true,
    needsStaging: false,
    recommendedMaxConnections: (await host.account.getContext()).hasCredentials
      ? 8
      : 3,
  };
}
export async function resolveSource(req) {
  const id = req.entryId,
    kind = req.shareMeta?.kind || "u",
    fs = kind === "d",
    challengeId = kind === "l" ? req.shareMeta.id || req.shareId : id;
  const code = req.downloadError?.value || req.downloadError?.error;
  if (/_captcha_required$|hotlink_detected/.test(code))
    return verification(kind, challengeId);
  if (/transfer_limit_exceeded|download_limit_exceeded|max_concurrent_downloads/.test(code))
    return fail(quota);
  const file = await request(
    req,
    fs ? "/filesystem/" + id + "?stat" : "/file/" + id + "/info",
    challengeId,
    kind,
  );
  if (file.__loomiError || file.challengeType) return file;
  if (file.availability && !["available", "online"].includes(file.availability))
    return fail(expired);
  const base =
    req.shareMeta?.host && parse("https://" + req.shareMeta.host + "/u/x")
      ? "https://" + req.shareMeta.host + "/api"
      : api;
  return {
    status: "ready",
    url:
      base +
      (fs ? "/filesystem/" + id + "?attach" : "/file/" + id + "?download"),
    hashSha256: file.hash_sha256,
  };
}
async function account(token) {
  const data = await request({}, "/user", null, null, token);
  if (data.__loomiError || data.challengeType) return data;
  const u = data.user || data,
    uid = u.username || u.id;
  if (!uid) return fail();
  const plan = u.subscription?.name || u.subscription_name || u.plan;
  return {
    valid: true,
    profile: {
      uid: String(uid),
      isVip: !!plan && !/^free$/i.test(plan),
      vipSummary: plan,
      spaceTotalBytes: u.transfer_limit,
      spaceFreeBytes:
        u.transfer_limit != null && u.transfer_used != null
          ? Math.max(0, u.transfer_limit - u.transfer_used)
          : undefined,
    },
  };
}
export async function loginToken({ tokenInput }) {
  if (!tokenInput?.trim()) return fail(auth);
  const result = await account(tokenInput.trim());
  return result.valid
    ? {
        credentials: { accessToken: tokenInput.trim() },
        profile: result.profile,
      }
    : result;
}
export async function checkAccount() {
  return account();
}
export async function refreshAuth() {
  return fail(auth);
}
