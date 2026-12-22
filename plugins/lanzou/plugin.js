// Official clean-room lanzou plugin, apiVersion 1.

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

const desktop =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36";
const mobile =
  "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Mobile Safari/537.36";
const share =
  /^https?:\/\/((?:[a-z0-9-]+\.)*(?:lanzou[a-z]?|lanzn|lanzo|woozooo)\.com)\/((?:s\/)?[\w-]+)\/?(?:[?#]|$)/i;
const mirrors = ["w1.lanzn.com", "www.lanzoux.com", "wwww.lanzoux.com"];
const confirmDelay = 2200,
  nextPageDelay = 1500,
  dirRetryDelay = 1500;
const DIR_FORM_KEYS = ["lx", "fid", "uid", "puid", "rep", "up", "t", "k"];
// Chainable no-op DOM/jQuery stub injected into script source (evalPure globals forbid functions).
const PROXY_STUB_PREFIX =
  'var __noop=new Proxy(function(){return __noop;},{get:function(_,k){return k===Symbol.toPrimitive?function(){return "";}:__noop;},set:function(){return true;}});var window=globalThis,document=__noop,location=__noop,navigator=__noop,$=__noop,jQuery=__noop;\n';
export async function match(input) {
  const url = input?.url || input,
    m = share.exec(url);
  return m
    ? {
        providerId: "lanzou",
        shareId: m[2],
        accessCodeHint: url.match(/[?&](?:p|pwd)=([\w-]+)/i)?.[1],
      }
    : null;
}
function issue(result) {
  return result?.__loomiError || result?.challengeType;
}
function pageHeaders(req, dir = false) {
  return {
    "User-Agent": dir ? mobile : desktop,
    "Accept-Language": "zh-CN,zh;q=0.9",
    ...headers(req),
  };
}
function check(response, original) {
  const body = response.bodyText || "";
  if (
    [405, 521].includes(response.status) ||
    /(?:var|let|const)\s+arg1\s*=|acw_sc__v2|滑动验证|滑块验证|请完成验证|nc-container|geetest|captcha\.aliyun|challenges.cloudflare.com/i.test(
      body,
    )
  )
    return browser(original);
  if (
    response.status === 404 ||
    /取消分享|文件不存在|文件已取消|文件已删除|分享已失效/.test(body)
  )
    return fail(expired);
  if (response.status === 429) return fail(quota);
  if (/密码不正确|密码错误|请输入正确的密码/.test(body)) return fail(password);
  if (response.status >= 400) return fail();
  return response;
}
async function request(options, original) {
  return check(await host.http(options), original);
}
function extractSetCookies(resp) {
  const parts = [];
  for (const raw of Array.isArray(resp?.setCookies) ? resp.setCookies : []) {
    const first = String(raw || "").split(";")[0].trim();
    const eq = first.indexOf("=");
    if (eq > 0 && first.slice(0, eq).trim()) parts.push(first);
  }
  return parts.join("; ");
}
function mergeCookieStrings(baseCookies, overrideCookies) {
  const order = [];
  const map = Object.create(null);
  for (const raw of [baseCookies, overrideCookies]) {
    for (const seg of String(raw || "").split(";")) {
      const pair = seg.trim();
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      if (!name) continue;
      const key = name.toLowerCase();
      if (!(key in map)) order.push(key);
      map[key] = pair;
    }
  }
  return order.map((k) => map[k]).join("; ");
}
async function landing(req, meta) {
  for (const domain of new Set([meta.domain, ...mirrors])) {
    const origin = "https://" + domain,
      url = origin + "/" + meta.path;
    let response;
    try {
      response = await request(
        { url, headers: pageHeaders(req, meta.dir) },
        meta.original,
      );
    } catch (error) {
      if (error.loomiCode === "NETWORK_ERROR_OR_TIMEOUT") continue;
      throw error;
    }
    if (response.code === changed) continue;
    if (issue(response)) return response;
    return {
      origin,
      url,
      html: response.bodyText || "",
      cookies: extractSetCookies(response),
    };
  }
  return fail();
}
function collectScriptBody(html) {
  const chunks = [];
  for (const m of html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] || "";
    if (/type\s*=\s*["']application\/ld\+json["']/i.test(attrs)) continue;
    const body = m[2] || "";
    if (body.includes("/savep.php") && !body.includes("filemoreajax.php")) continue;
    chunks.push(body);
  }
  return chunks.join("\n");
}
function evalIdentifiers(script, idents) {
  if (!idents.length) return {};
  const unique = Array.from(new Set(idents));
  const expression =
    "[" +
    unique
      .map((name) => `(typeof ${name}!=="undefined"?${name}:"")`)
      .join(",") +
    "]";
  const result = host.evalPure({
    script: PROXY_STUB_PREFIX + script,
    globals: {},
    expression,
  });
  if (!result.ok) return {};
  let values;
  try {
    values = JSON.parse(result.valueJson);
  } catch {
    return {};
  }
  const out = Object.create(null);
  unique.forEach((name, i) => {
    const v = values && values[i];
    if (v !== undefined && v !== null && v !== "") out[name] = String(v);
  });
  return out;
}
function parseDirForm(html) {
  const ajaxMatch = html.match(
    /url\s*:\s*['"](\/filemoreajax\.php(?:\?[^'"]*)?)['"][\s\S]*?data\s*:\s*\{([\s\S]*?)\}/i,
  );
  const rawPairs = Object.create(null);
  let endpoint = "/filemoreajax.php";
  if (ajaxMatch) {
    endpoint = ajaxMatch[1];
    for (const m of ajaxMatch[2].matchAll(
      /['"]?([A-Za-z_$][\w$]*)['"]?\s*:\s*(?:['"]([^'"]*)['"]|([A-Za-z_$][\w$]*|-?\d+(?:\.\d+)?))/g,
    )) {
      const k = m[1];
      if (k === "pg" || k === "pwd") continue;
      rawPairs[k] =
        m[2] !== undefined
          ? { literal: m[2] }
          : /^-?\d+(?:\.\d+)?$/.test(m[3])
            ? { literal: m[3] }
            : { ident: m[3] };
    }
  } else {
    const filteredHtml = html
      .replace(
        /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>[\s\S]*?<\/script>/gi,
        "",
      )
      .replace(
        /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*?\/savep\.php(?:(?!<\/script>)[\s\S])*?<\/script>/gi,
        "",
      );
    for (const key of DIR_FORM_KEYS) {
      const m = filteredHtml.match(
        new RegExp(
          "['\"]?\\b" +
            key +
            "['\"]?\\s*[:=]\\s*(?:['\"]([^'\"]*)['\"]|([A-Za-z_$][\\w$]*|\\d+))",
        ),
      );
      if (!m) continue;
      rawPairs[key] =
        m[1] !== undefined
          ? { literal: m[1] }
          : /^\d+$/.test(m[2])
            ? { literal: m[2] }
            : { ident: m[2] };
    }
  }
  const idents = [];
  for (const spec of Object.values(rawPairs)) {
    if (spec.ident) idents.push(spec.ident);
  }
  const resolved = idents.length
    ? evalIdentifiers(collectScriptBody(html), idents)
    : {};
  const formBase = {};
  for (const [k, spec] of Object.entries(rawPairs)) {
    formBase[k] =
      spec.literal !== undefined ? spec.literal : resolved[spec.ident] || "";
  }
  return { endpoint, formBase };
}
function field(html, key) {
  const match = html.match(
    new RegExp(
      "['\"]?\\b" + key + "['\"]?\\s*[:=]\\s*(?:['\"]([^'\"]*)['\"]|([\\w$]+))",
    ),
  );
  if (!match) return "";
  if (match[1] !== undefined) return match[1];
  if (/^\d+$/.test(match[2])) return match[2];
  const script = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)]
    .map((m) => m[1])
    .join("\n");
  const result = host.evalPure({ script, expression: match[2] });
  return result.ok ? String(JSON.parse(result.valueJson)) : "";
}
export async function openShare(req) {
  const m = share.exec(req.url);
  if (!m) return fail("INVALID_URL");
  const meta = {
    domain: m[1],
    path: m[2],
    original: "https://" + m[1] + "/" + m[2],
    dir: /^(?:b|s\/)/i.test(m[2]),
  };
  if (meta.dir) {
    const listed = await listDir({ ...req, shareMeta: meta });
    if (issue(listed)) return listed;
    return {
      ...listed,
      shareId: m[2],
      shareMeta: { ...meta, ...listed.shareMetaPatch },
    };
  }
  const page = await landing(req, meta);
  if (issue(page)) return page;
  if (/down_p|请输入密码/.test(page.html) && !req.accessCode)
    return fail(password);
  const name = (
    page.html.match(
      /(?:id=["']filename["']|class=["']filethetext["'])[^>]*>([^<]+)/i,
    )?.[1] || page.html.match(/<title>([^<]+)/i)?.[1]
  )
    ?.trim()
    .replace(/\s*[-|]\s*蓝奏云.*/, "");
  if (!name) return fail();
  return {
    shareId: m[2],
    shareMeta: meta,
    entries: [entry(m[2], name)],
    hasMore: false,
  };
}
function sizeBytes(value) {
  const match = String(value ?? "").trim().match(/^(\d+(?:\.\d+)?)\s*([KMGT]?)i?B?$/i);
  if (!match) return undefined;
  return Math.round(Number(match[1]) * 1024 ** ["", "K", "M", "G", "T"].indexOf(match[2].toUpperCase()));
}
export async function listDir(req) {
  const meta = req.shareMeta || {},
    page = Math.max(Number(req.cursor || 1), 1);
  if (page > 1) await host.sleep(nextPageDelay);
  let origin = meta.origin || "",
    url = meta.url || meta.original || "",
    endpoint = meta.endpoint || "/filemoreajax.php",
    formBase = meta.formBase || null,
    landingCookies = meta.landingCookies || "",
    refreshed = false;

  const refreshLanding = async () => {
    const source = await landing(req, meta);
    if (issue(source)) return source;
    const parsed = parseDirForm(source.html);
    if (!parsed.formBase.fid || !parsed.formBase.uid) return fail();
    origin = source.origin;
    url = source.url;
    endpoint = parsed.endpoint;
    formBase = parsed.formBase;
    landingCookies = source.cookies || "";
    refreshed = true;
    return null;
  };

  if (page === 1 || !formBase || !origin) {
    const err = await refreshLanding();
    if (err) return err;
  }

  for (let attempt = 0; attempt < 2; attempt++) {
    const formBody = {
      ...formBase,
      pg: String(page),
      pwd: req.accessCode || "",
    };
    const mergedCookie = mergeCookieStrings(
      landingCookies,
      req.handoff?.cookies,
    );
    const reqHeaders = {
      ...pageHeaders(req, true),
      Referer: url,
      Origin: origin,
      ...(mergedCookie ? { Cookie: mergedCookie } : {}),
    };
    const response = await request(
      {
        url: origin + endpoint,
        method: "POST",
        headers: reqHeaders,
        formBody,
      },
      meta.original,
    );
    if (issue(response)) return response;
    const data = json(response);
    const zt = Number(data?.zt);
    const shareMetaPatch = refreshed
      ? { origin, url, endpoint, formBase, landingCookies }
      : undefined;
    if (zt === 2) {
      return {
        entries: [],
        hasMore: false,
        nextCursor: null,
        ...(shareMetaPatch ? { shareMetaPatch } : {}),
      };
    }
    if (zt === 3) return fail(password);
    if (zt === 4) {
      if (attempt === 0) {
        await host.sleep(dirRetryDelay);
        const err = await refreshLanding();
        if (err) return err;
        continue;
      }
      const info = String(data?.info || "");
      return fail(
        /频繁|限流|过快/.test(info) ? quota : changed,
        info || "lanzou filemoreajax returned zt=4",
      );
    }
    if (!Array.isArray(data?.text)) return fail();
    const entries = data.text
      .filter((f) => String(f.id) !== "-1")
      .map((f) =>
        entry(
          f.id,
          f.name_all || f.name,
          req.parentId,
          req.parentPath,
          false,
          sizeBytes(f.size),
        ),
      );
    if (entries.some((e) => !e.name || !e.entryId)) return fail();
    const hasMore = data.text.length >= 50;
    return {
      entries,
      hasMore,
      nextCursor: hasMore ? String(page + 1) : null,
      ...(shareMetaPatch ? { shareMetaPatch } : {}),
    };
  }
}
export async function planDownload() {
  return {
    allowAnonymous: true,
    needsStaging: false,
    recommendedMaxConnections: 8,
  };
}
export async function resolveSource(req) {
  const meta = req.shareMeta;
  if (!meta || !share.test(meta.original)) return fail();
  const page = await landing(req, { ...meta, path: req.entryId, dir: false });
  if (issue(page)) return page;
  const h = pageHeaders(req),
    iframe = page.html.match(/<iframe[^>]+src=["'](\/fn[^"']*)/i)?.[1];
  let html = page.html,
    referer = page.url;
  if (iframe) {
    referer = page.origin + iframe;
    const sub = await request(
      { url: referer, headers: { ...h, Referer: page.url } },
      meta.original,
    );
    if (issue(sub)) return sub;
    html = sub.bodyText || "";
  }
  const pwd = req.accessCode || "";
  if (/down_p/.test(html) && !pwd) return fail(password);
  const endpoint =
    html.match(/ajax(?:files?|m)\.php(?:\?[\w=&-]+)?/i)?.[0] || "ajaxm.php";
  const formBody = { action: "downprocess", sign: field(html, "sign"), p: pwd };
  for (const k of ["ves", "websign", "websignkey", "kd"]) {
    const v = field(html, k);
    if (v) formBody[k] = v;
  }
  const response = await request(
    {
      url: page.origin + "/" + endpoint,
      method: "POST",
      headers: { ...h, Referer: referer },
      formBody,
    },
    meta.original,
  );
  if (issue(response)) return response;
  const data = json(response);
  if (Number(data?.zt) === 4) return fail(quota);
  if (Number(data?.zt) === 3 || /密码/.test(data?.inf)) return fail(password);
  if (
    !data?.dom ||
    !data.url ||
    data.url === "0" ||
    !/^https?:\/\/[\w.-]+$/i.test(data.dom)
  )
    return fail();
  const middle = data.dom + "/file/" + data.url;
  const transferHeaders = {
    ...h,
    Referer: referer,
    Cookie: [h.Cookie, "down_ip=1"].filter(Boolean).join("; "),
  };
  let result = await request(
    { url: middle, headers: transferHeaders, followRedirects: false },
    meta.original,
  );
  if (issue(result)) return result;
  if (/down_r/.test(result.bodyText)) {
    await host.sleep(confirmDelay);
    const formBody = {
      file: field(result.bodyText, "file"),
      sign: field(result.bodyText, "sign"),
    };
    result = await request(
      {
        url: data.dom + "/file/ajax.php",
        method: "POST",
        formBody,
        headers: { ...transferHeaders, Referer: middle },
        followRedirects: false,
      },
      meta.original,
    );
    if (issue(result)) return result;
  }
  const url = result.headers.location || json(result)?.url;
  return /^https?:\/\//.test(url) && !url.includes("SignError")
    ? {
        status: "ready",
        url,
        headers: { Referer: middle, "User-Agent": h["User-Agent"], "Accept-Language": h["Accept-Language"] },
        redirectHeaderAllowlist: ["lanrar.com", "baidupan.com"],
      }
    : fail();
}
