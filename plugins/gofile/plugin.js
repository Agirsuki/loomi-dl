// Official clean-room gofile plugin, apiVersion 1.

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

const api = "https://api.gofile.io",
  site = "https://gofile.io",
  ua =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36";
const saltTTL = 4 * 3600 * 1000,
  slotMs = 4 * 3600 * 1000;
export async function match(input) {
  const m = /^https?:\/\/(?:www\.)?gofile\.io\/d\/([a-z0-9]+)(?:[/?#]|$)/i.exec(
    input?.url || input,
  );
  return m ? { providerId: "gofile", shareId: m[1] } : null;
}
async function request(path, token, extra = {}, method = "GET") {
  const h = {
    "User-Agent": ua,
    "Accept-Language": "en-US",
    "X-BL": "en-US",
    Referer: site + "/",
    ...extra,
  };
  if (token) {
    h.Authorization = "Bearer " + token;
    h.Cookie = "accountToken=" + token;
  }
  for (let attempt = 0; ; attempt++) {
    const response = await host.http({
      url: api + path,
      method,
      headers: h,
      authMode: token || method === "POST" ? "none" : "account_default",
    });
    if (response.status === 429 && attempt < 2) {
      await host.sleep(1000 * (attempt + 1));
      continue;
    }
    const data = json(response);
    if (data?.status === "ok" && data.data && !data.data.isFrozen)
      return data.data;
    const status = data?.status;
    if (status === "error-notPremium") return fail(quota, status);
    if (
      response.status === 429 ||
      data?.data?.isFrozen ||
      ["error-rateLimit", "error-overloaded"].includes(status)
    )
      return fail(quota);
    if (response.status === 404 || status === "error-notFound")
      return fail(expired);
    if (["error-passwordRequired", "error-passwordWrong"].includes(status))
      return fail(password);
    if (response.status === 401 || status === "error-token") return fail(auth);
    return fail();
  }
}
async function guest() {
  const cached = await host.kv.get("guest_token");
  if (cached) return cached;
  const result = await request("/accounts", null, {}, "POST");
  if (!result.token) return result.__loomiError ? result : fail();
  await host.kv.set("guest_token", result.token);
  return result.token;
}
async function salt(refresh) {
  const override = await host.kv.get("wt_salt_override");
  if (override) return override;
  const cached = await host.kv.get("wt_salt"),
    time = Number(await host.kv.get("wt_salt_time"));
  if (!refresh && cached && Date.now() - time < saltTTL) return cached;
  let script = await host.http({
    url: site + "/js/wt.obf.js",
    headers: { "User-Agent": ua },
  });
  if (script.status === 404) {
    const page = await host.http({
      url: site + "/",
      headers: { "User-Agent": ua },
    });
    for (const [, src] of (page.bodyText || "").matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']*wt[^"']*\.js(?:\?[^"']*)?)["']/gi)) {
      const relative = src.startsWith(site + "/") ? src.slice(site.length + 1) : src.replace(/^(?:\.\/|\/)/, "");
      if (!relative || /^[\/\\]|^[a-z][\w+.-]*:/i.test(relative)) continue;
      script = await host.http({
        url: site + "/" + relative,
        headers: { "User-Agent": ua },
      });
      break;
    }
  }
  // Fail closed when live wt.obf.js cannot be fetched/parsed: Gofile warns stale salts trigger IP bans.
  if (script.status !== 200 || !script.bodyText) return null;
  // Capture the token input inside the isolated runtime, with no account or network capabilities.
  const result = host.evalPure({
    globals: { navigator: { userAgent: ua, language: "en-US" } },
    script:
      "var window=globalThis;var captured='';var __probeInput='';" +
      "var __origCharCodeAt=String.prototype.charCodeAt;" +
      "String.prototype.charCodeAt=function(i){if(!__probeInput&&typeof this==='string'&&this.indexOf('::__loomi_probe__::')!==-1){__probeInput=this;}return __origCharCodeAt.call(this,i);};" +
      "function sha256(v){captured=v;return v;} var CryptoJS={SHA256:sha256};\n" +
      script.bodyText,
    expression:
      "(function(){try{if(typeof generateWT==='function')generateWT('__loomi_probe__');}catch(_){}})(),typeof salt==='string'?salt:typeof wt_salt==='string'?wt_salt:typeof wtSalt==='string'?wtSalt:(__probeInput||captured).split('::').pop()",
  });
  const value = result.ok && JSON.parse(result.valueJson);
  if (typeof value !== "string" || !value) return null;
  await host.kv.set("wt_salt", value);
  await host.kv.set("wt_salt_time", String(Date.now()));
  return value;
}
// Keep at most four 100-file pages in this worker. A token change or new
// password creates a different key, even for the same account and share.
const links = new Map(), pageTTL = 60 * 1000, maxPages = 4;
function pageKey(account, token, share, meta, parent, page) {
  const identity = account.hasCredentials
    ? host.crypto.sha256Template("gofile::" + "$" + "{HOST_ACCESS_TOKEN}")
    : host.crypto.sha256(token);
  return JSON.stringify([account.accountId, identity, share, meta.password, parent, page]);
}
async function list(req, id, meta) {
  const page = Number(req.cursor || 1),
    parent = req.parentId || "",
    account = await host.account.getContext(),
    bound = account.hasCredentials;
  const path =
    "/contents/" +
    encodeURIComponent(parent || id) +
    "?page=" +
    page +
    "&pageSize=100" +
    (meta.password ? "&password=" + meta.password : "");
  let premiumRetry = 0,
    renewed = false;
  for (;;) {
    const token = bound ? null : await guest();
    if (token?.__loomiError) return token;
    const suffix = await salt(premiumRetry === 1);
    if (!suffix)
      return fail(
        changed,
        "Unable to extract live Gofile website token. Update the Gofile plugin with: loomi-dl plugins install <plugin.zip>",
      );
    const slot = Math.floor(Date.now() / slotMs) - (premiumRetry === 2 ? 1 : 0);
    const input = [
      ua,
      "en-US",
      token || "$" + "{HOST_ACCESS_TOKEN}",
      slot,
      suffix,
    ].join("::");
    const wt = bound
      ? host.crypto.sha256Template(input)
      : host.crypto.sha256(input);
    if (!wt) return fail(auth);
    const data = await request(path, token, { "X-Website-Token": wt });
    // A salt rotation can occur anywhere in the window. Try its current slot first.
    if (data.message === "error-notPremium" && premiumRetry < 2) {
      premiumRetry++;
      continue;
    }
    if (data.code === auth && !bound && !renewed) {
      await host.kv.set("guest_token", "");
      renewed = true;
      continue;
    }
    if (data.__loomiError) return data;
    if (data.passwordStatus && data.passwordStatus !== "passwordOk")
      return fail(password);
    if (!data.children || typeof data.children !== "object") return fail();
    const entries = [],
      fileMeta = {};
    for (const file of Object.values(data.children)) {
      if (file.isFrozen) continue;
      if (!file.id || !file.name) return fail();
      const dir = file.type === "folder";
      entries.push(
        entry(file.id, file.name, parent, req.parentPath, dir, file.size),
      );
      if (!dir) fileMeta[file.id] = { parent, page };
    }
    const key = pageKey(account, token, id, meta, parent, page);
    links.delete(key);
    const urls = new Map();
    for (const file of Object.values(data.children)) {
      if (file.isFrozen) continue;
      const url = file.link && file.link !== "overloaded" ? file.link : file.directLink;
      if (typeof url === "string" && url.length <= 4096 && urls.size < 100)
        urls.set(file.id, url);
    }
    if (links.size >= maxPages) links.delete(links.keys().next().value);
    links.set(key, { urls, expires: Date.now() + pageTTL });
    const hasMore =
      data.totalPage != null
        ? page < data.totalPage
        : data.totalCount != null
          ? page * 100 < data.totalCount
          : Object.keys(data.children).length === 100;
    return {
      entries,
      hasMore,
      nextCursor: hasMore ? String(page + 1) : null,
      shareMetaPatch: { fileMeta },
      children: data.children,
      activeToken: token,
    };
  }
}
export async function openShare(req) {
  const matched = await match(req);
  if (!matched) return fail("INVALID_URL");
  const meta = {
    password: req.accessCode ? host.crypto.sha256(req.accessCode) : undefined,
  };
  const { children, activeToken, ...result } = await list(req, matched.shareId, meta);
  if (result.__loomiError) return result;
  return {
    ...result,
    shareId: matched.shareId,
    shareMeta: { ...meta, ...result.shareMetaPatch },
  };
}
export async function listDir(req) {
  const { children, activeToken, ...result } = await list(req, req.shareId, req.shareMeta);
  return result;
}
export async function planDownload() {
  return {
    needsStaging: false,
    allowAnonymous: true,
    recommendedMaxConnections: 8,
  };
}
export async function resolveSource(req) {
  const index = req.shareMeta?.fileMeta?.[req.entryId];
  const account = await host.account.getContext();
  let activeToken = account.hasCredentials ? null : await guest();
  if (activeToken?.__loomiError) return activeToken;
  const meta = req.shareMeta || {};
  const key = pageKey(account, activeToken, req.shareId, meta, index?.parent || "", index?.page || 1);
  const cached = links.get(key);
  let url = !req.refresh && cached?.expires > Date.now() && cached.urls.get(req.entryId);
  if (!url) {
    links.delete(key);
    const result = await list(
      { ...req, parentId: index?.parent, cursor: index?.page },
      req.shareId,
      meta,
    );
    if (result.__loomiError) return result;
    activeToken = result.activeToken || activeToken;
    const file = Object.values(result.children).find((item) => item.id === req.entryId);
    if (file?.isFrozen) return fail(quota);
    url = file?.link && file.link !== "overloaded" ? file.link : file?.directLink;
    if (!url && file?.link === "overloaded") return fail(quota);
  }
  if (!/^https?:\/\/(?:[\w-]+\.)*gofile\.io\//i.test(url)) return fail();
  const h = { Referer: site + "/", "User-Agent": ua };
  if (!account.hasCredentials) {
    if (!activeToken) {
      activeToken = await guest();
      if (activeToken?.__loomiError) return activeToken;
    }
    h.Cookie = "accountToken=" + activeToken;
  }
  return {
    url,
    status: "ready",
    headers: h,
    redirectHeaderAllowlist: ["gofile.io"],
  };
}
async function account(token) {
  const data = await request("/accounts/getid", token);
  if (!data.id && !data.accountId) return data.__loomiError ? data : fail();
  const id = data.id || data.accountId,
    user = await request("/accounts/" + encodeURIComponent(id), token);
  if (user.__loomiError) return user;
  return {
    valid: true,
    profile: {
      uid: id,
      isVip: /premium|pro/i.test(user.tier || user.type),
      vipSummary: user.tier || user.type,
      spaceTotalBytes: user.storageLimit,
      spaceFreeBytes:
        user.storageLimit != null && user.storage != null
          ? Math.max(0, user.storageLimit - user.storage)
          : undefined,
    },
  };
}
export async function checkAccount() {
  return account();
}
export async function loginToken(req) {
  const token = req.tokenInput?.trim();
  if (!token) return fail(auth);
  const data = await account(token);
  return data.valid
    ? {
        credentials: { accessToken: token, cookies: "accountToken=" + token },
        profile: data.profile,
      }
    : data;
}
export async function refreshAuth() {
  return fail(auth);
}
