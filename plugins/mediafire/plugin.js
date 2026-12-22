// Official clean-room mediafire plugin, apiVersion 1.

const changed = "PROVIDER_UPSTREAM_CHANGED",
  expired = "SHARE_EXPIRED_OR_INVALID",
  quota = "QUOTA_EXCEEDED",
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

const base = "https://www.mediafire.com",
  ua =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36";
function parse(input) {
  return /^https?:\/\/(?:www\.)?mediafire\.com\/(?:(file|file_premium|view|download|folder)\/([\w-]+)|\?([a-z0-9]{10,20}))(?:[/?#&]|$)/i.exec(
    input?.url || input,
  );
}
export async function match(input) {
  const m = parse(input);
  return m ? { providerId: "mediafire", shareId: m[2] || m[3] } : null;
}
function pageError(response, url, hasDownload = false) {
  const body = response.bodyText || "";
  if (
    response.status === 403 ||
    response.headers["cf-mitigated"] === "challenge" ||
    /data-security-token|challenges.cloudflare.com|Just a moment/i.test(body)
  )
    return browser(url);
  if (response.status === 404 || /Something appears to be missing/i.test(body))
    return fail(expired);
  if (response.status === 429) return fail(quota);
  if (response.status >= 400) return fail();
  if (
    !hasDownload && /password[-_ ]protected|type=["']password|enter (?:a |the )?password/i.test(
      body,
    )
  )
    return fail(
      password,
      "Anonymous API cannot unlock password protected files",
    );
}
async function api(req, method, query, url) {
  const response = await host.http({
    url: base + "/api/1.5/" + method + ".php?response_format=json&" + query,
    headers: { "User-Agent": ua, ...headers(req) },
  });
  const data = json(response)?.response;
  if (!data) return pageError(response, url) || fail();
  if ([110, 105, 111, 293].includes(Number(data.error))) return fail(expired);
  if (
    /password/i.test(data.message) ||
    data.file_info?.password_protected === "yes" ||
    data.folder_info?.password_protected === "yes"
  )
    return fail(password);
  if (response.status >= 400 || data.result === "Error") return fail();
  return data;
}
function unpack(files, parent, path) {
  const entries = [],
    fileMeta = {};
  for (const f of files) {
    const id = f.quickkey || f.quick_key || f.folderkey || f.folder_key,
      name = f.filename || f.name;
    if (!id || !name) return fail();
    const dir = !!(f.folderkey || f.folder_key);
    entries.push(entry(id, name, parent, path, dir, String(f.size ?? "").trim() ? Number(f.size) : undefined));
    if (!dir) fileMeta[id] = { hash: f.hash, md5: f.md5 };
  }
  return { entries, shareMetaPatch: { fileMeta } };
}
export async function openShare(req) {
  const m = parse(req);
  if (!m) return fail("INVALID_URL");
  const id = m[2] || m[3],
    folder = m[1]?.toLowerCase() === "folder",
    url = base + (folder ? "/folder/" : "/file/") + id;
  const info = await api(
    req,
    folder ? "folder/get_info" : "file/get_info",
    (folder ? "folder_key=" : "quick_key=") + id,
    url,
  );
  if (info.__loomiError || info.challengeType) return info;
  if ((folder && !info.folder_info) || (!folder && !info.file_info))
    return fail();
  const data = folder
    ? await listDir({ ...req, shareId: id })
    : unpack([info.file_info], "", "");
  if (data.__loomiError || data.challengeType) return data;
  return { ...data, shareId: id, shareMeta: data.shareMetaPatch || {} };
}
export async function listDir(req) {
  const parent = req.parentId || "",
    id = parent || req.shareId;
  const [kind, num] = (req.cursor || "folders:1").split(":"),
    chunk = Number(num);
  if (
    !["folders", "files"].includes(kind) ||
    !Number.isSafeInteger(chunk) ||
    chunk < 1
  )
    return fail("INVALID_ARGUMENT");
  const data = await api(
    req,
    "folder/get_content",
    "folder_key=" +
      encodeURIComponent(id) +
      "&content_type=" +
      kind +
      "&chunk_size=1000&chunk=" +
      chunk,
    base + "/folder/" + id,
  );
  if (data.__loomiError || data.challengeType) return data;
  const content = data.folder_content;
  if (!Array.isArray(content?.[kind])) return fail();
  const next =
    content.more_chunks === "yes"
      ? kind + ":" + (chunk + 1)
      : kind === "folders"
        ? "files:1"
        : null;
  const result = unpack(content[kind], parent, req.parentPath);
  if (result.__loomiError) return result;
  if (!result.entries.length && next === "files:1")
    return listDir({ ...req, cursor: next });
  return { ...result, hasMore: !!next, nextCursor: next };
}
export async function planDownload() {
  return {
    allowAnonymous: true,
    needsStaging: false,
    recommendedMaxConnections: 8,
  };
}
export async function resolveSource(req) {
  const page = base + "/file/" + encodeURIComponent(req.entryId);
  const response = await host.http({
    url: page,
    headers: { "User-Agent": ua, ...headers(req) },
  });
  const html = response.bodyText || "",
    tag =
      html.match(/<a\b[^>]*\bid\s*=\s*["']downloadButton["'][^>]*>/i)?.[0] ||
      "";
  const scrambled = tag.match(/\sdata-scrambled-url\s*=\s*["']([^"']+)/i)?.[1];
  const url = [
    scrambled && host.crypto.base64Decode(scrambled),
    tag.match(/\shref\s*=\s*["']([^"']+)/i)?.[1],
    html.match(/https:\/\/download\d+\.mediafire\.com\/[^"'\s<>]+/i)?.[0],
  ].find((u) => /^https?:\/\//i.test(u));
  const error = pageError(response, page, !!url);
  if (error) return error;
  return url
    ? {
        status: "ready",
        url: url.replace(/&amp;/g, "&"),
        headers: { Referer: page, "User-Agent": ua },
        redirectHeaderAllowlist: ["mediafire.com"],
      }
    : fail();
}
