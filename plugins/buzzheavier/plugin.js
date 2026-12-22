// Official clean-room buzzheavier plugin, apiVersion 1.

const changed = "PROVIDER_UPSTREAM_CHANGED",
  expired = "SHARE_EXPIRED_OR_INVALID",
  quota = "QUOTA_EXCEEDED";
function fail(code = changed, message = code) {
  return { __loomiError: true, code, message };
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

const reserved = new Set(
  "api developers login register faq terms privacy dmca account settings uploads".split(
    " ",
  ),
);
function parse(input) {
  const m =
    /^https?:\/\/(?:www\.)?(buzzheavier\.com|bzzhr\.co|bzzhr\.to|fuckingfast\.net)\/([\w-]{6,32})\/?(?:[?#]|$)/i.exec(
      input?.url || input,
    );
  return m && !reserved.has(m[2].toLowerCase()) ? m : null;
}
export async function match(input) {
  const m = parse(input);
  return m ? { providerId: "buzzheavier", shareId: m[2] } : null;
}
function error(response, page) {
  const body = response.bodyText || "";
  if (
    response.status === 403 ||
    response.headers["cf-mitigated"] === "challenge" ||
    (response.status === 503 &&
      /Just a moment|challenges\.cloudflare\.com/i.test(body))
  )
    return browser(page);
  if (response.status === 404 || /File not found/i.test(body))
    return fail(expired);
  if (response.status === 429) return fail(quota);
  if (response.status >= 400) return fail();
}
async function landing(req, page) {
  const response = await host.http({ url: page, headers: headers(req) }),
    problem = error(response, page);
  if (problem) return problem;
  const html = response.bodyText || "";
  if (/\bclass\s*=\s*["'](?:[^"']*\s)?(?:folder|directory|file-list)(?=["'\s])/i.test(html))
    return fail("INVALID_ARGUMENT", "Only single file links are supported");
  const name = (
    html.match(/class=["'][^"']*\bfile-name\b[^"']*["'][^>]*>([^<]+)/i)?.[1] ||
    html.match(/<title>([^<]+)/i)?.[1]
  )
    ?.trim()
    .replace(/\s*[-|]\s*Buzzheavier$/i, "");
  const paths = (
    html.match(/<[^>]*class=["'][^"']*\bdownload-btn\b[^"']*["'][^>]*>/gi) || []
  )
    .map((tag) => tag.match(/hx-get=["']([^"']+)/i)?.[1])
    .filter(Boolean);
  const path = paths.find((p) => !/[?&]alt=true/i.test(p)) || paths[0];
  if (!name || !path) return fail();
  return { name: decodeEntities(name), path: path.replace(/&amp;/g, "&") };
}
function decodeEntities(text) {
  const entities = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
  return text.replace(/&(amp|lt|gt|quot|apos|nbsp|#(?:x[\da-f]+|\d+));/gi, (raw, key) => {
    if (key[0] !== "#") return entities[key.toLowerCase()];
    const code = /^#x/i.test(key) ? parseInt(key.slice(2), 16) : Number(key.slice(1));
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : raw;
  });
}
export async function openShare(req) {
  const m = parse(req);
  if (!m) return fail("INVALID_URL");
  const page = "https://" + m[1] + "/" + m[2],
    data = await landing(req, page);
  if (!data.name) return data;
  return {
    shareId: m[2],
    entries: [entry(m[2], data.name)],
    shareMeta: { page },
    hasMore: false,
  };
}
export async function planDownload() {
  return {
    allowAnonymous: true,
    needsStaging: false,
    recommendedMaxConnections: 8,
  };
}
export async function resolveSource(req) {
  const page = req.shareMeta?.page || "https://buzzheavier.com/" + req.shareId;
  const data = await landing(req, page);
  if (!data.path) return data;
  const origin = page.match(/^https?:\/\/[^/]+/)[0];
  const target = data.path.startsWith("/") ? origin + data.path : data.path;
  if (!target.startsWith(origin + "/")) return fail();
  const response = await host.http({
    url: target,
    followRedirects: false,
    headers: {
      ...headers(req),
      "HX-Request": "true",
      "HX-Current-URL": page,
      Referer: page,
    },
  });
  const problem = error(response, page);
  if (problem) return problem;
  const url = response.headers["hx-redirect"] || response.headers.location;
  return /^https?:\/\//i.test(url)
    ? { status: "ready", url, preferServerFilename: true, headers: { Referer: page } }
    : fail();
}
