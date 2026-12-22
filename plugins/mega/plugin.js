// Official clean-room Mega plugin (apiVersion: 1, anonymous / no login required).
// Supports mega.nz / mega.co.nz / mega.io file, embed, folder, sub-target, and legacy
// links, decrypts zero-IV zero-padded AES-128-CBC attributes (at / n.a), resolves
// multi-segment n.k node keys, and delegates streaming AES-CTR/CBC-MAC to Rust.

const API_BASE = "https://g.api.mega.co.nz";
const AES_BLOCK_BYTES = 16;
const AES_BLOCK_HEX_LEN = AES_BLOCK_BYTES * 2;
const FILE_KEY_BYTES = 32;
const FOLDER_KEY_BYTES = 16;
const MEGA_ATTR_PREFIX = "MEGA{";
const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 200;

function makeError(code, message) {
  return { __loomiError: true, code, message };
}

function parseMegaLink(rawUrl) {
  const s = String(rawUrl || "").trim();
  const protectedMatch = s.match(
    /^https?:\/\/(?:www\.)?mega\.(?:co\.nz|nz|io)\/#P!([A-Za-z0-9_\-]+)/i
  );
  if (protectedMatch) {
    return {
      kind: "protected",
      id: protectedMatch[1],
      keyB64: "",
      targetKind: null,
      targetId: null,
    };
  }
  const newMatch = s.match(
    /^https?:\/\/(?:www\.)?mega\.(?:co\.nz|nz|io)\/(file|embed|folder)\/([A-Za-z0-9_\-]+)(?:#([A-Za-z0-9_\-]+)(?:\/(file|folder)\/([A-Za-z0-9_\-]+))?)?/i
  );
  if (newMatch) {
    const rawKind = newMatch[1].toLowerCase();
    const kind = rawKind === "embed" ? "file" : rawKind;
    const subKind = kind === "folder" && newMatch[4] ? newMatch[4].toLowerCase() : null;
    const subId = subKind && newMatch[5] ? newMatch[5] : null;
    return {
      kind,
      id: newMatch[2],
      keyB64: newMatch[3] || "",
      targetKind: subKind,
      targetId: subId,
    };
  }
  const oldMatch = s.match(
    /^https?:\/\/(?:www\.)?mega\.(?:co\.nz|nz|io)\/#(F)?!([A-Za-z0-9_\-]+)!([A-Za-z0-9_\-]+)/i
  );
  if (oldMatch) {
    return {
      kind: oldMatch[1] ? "folder" : "file",
      id: oldMatch[2],
      keyB64: oldMatch[3],
      targetKind: null,
      targetId: null,
    };
  }
  return null;
}

function parseJsonSafe(resp) {
  if (!resp || !resp.bodyText) return null;
  try {
    return JSON.parse(resp.bodyText);
  } catch {
    return null;
  }
}

function mapMegaError(val) {
  if (val === -9 || val === -16) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "mega link removed or expired");
  }
  if (val === -17) {
    return makeError("QUOTA_EXCEEDED", "mega bandwidth quota exceeded");
  }
  if (val === -6) {
    return makeError("SHARE_EXPIRED_OR_INVALID", "mega node not found");
  }
  return makeError("PROVIDER_UPSTREAM_CHANGED", `unexpected mega error code: ${val}`);
}

function hexToBytes(hexStr) {
  const out = [];
  for (let i = 0; i < hexStr.length; i += 2) {
    out.push(parseInt(hexStr.slice(i, i + 2), 16));
  }
  return out;
}

function bytesToHex(arr) {
  let out = "";
  for (let i = 0; i < arr.length; i += 1) {
    out += (arr[i] & 0xff).toString(16).padStart(2, "0");
  }
  return out;
}

function deriveFileKeyFrom32Bytes(raw) {
  if (!raw || raw.length !== FILE_KEY_BYTES) return null;
  const key = [];
  for (let i = 0; i < 16; i += 1) key.push(raw[i] ^ raw[i + 16]);
  return {
    keyHex: bytesToHex(key),
    ivHex: bytesToHex(raw.slice(16, 24)),
    metaMacHex: bytesToHex(raw.slice(24, 32)),
  };
}

function deriveMegaKeyMaterial(keyB64, kind) {
  const decodedHex = host.crypto.base64DecodeUrlToHex(keyB64 || "");
  if (!decodedHex) return null;
  const raw = hexToBytes(decodedHex);
  if (kind === "file") {
    return raw.length === FILE_KEY_BYTES ? deriveFileKeyFrom32Bytes(raw) : null;
  }
  if (raw.length === FOLDER_KEY_BYTES) {
    return { folderKeyHex: bytesToHex(raw) };
  }
  return null;
}

// Mega encrypts node attribute JSON with AES-128-CBC, zero IV, zero-byte padding, prefixed by "MEGA{".
function decryptMegaAttr(keyHex, attrB64) {
  if (!keyHex || !attrB64) return null;
  const encHex = host.crypto.base64DecodeUrlToHex(String(attrB64));
  if (!encHex || encHex.length % AES_BLOCK_HEX_LEN !== 0) return null;
  const ecbHex = host.crypto.aes128EcbDecrypt(keyHex, encHex);
  if (!ecbHex || ecbHex.length !== encHex.length) return null;

  const encBytes = hexToBytes(encHex);
  const ecbBytes = hexToBytes(ecbHex);
  const plainBytes = new Array(ecbBytes.length);
  for (let offset = 0; offset < ecbBytes.length; offset += AES_BLOCK_BYTES) {
    for (let i = 0; i < AES_BLOCK_BYTES; i += 1) {
      const prev = offset === 0 ? 0 : encBytes[offset - AES_BLOCK_BYTES + i];
      plainBytes[offset + i] = ecbBytes[offset + i] ^ prev;
    }
  }
  let end = plainBytes.length;
  while (end > 0 && plainBytes[end - 1] === 0) end -= 1;
  if (end < MEGA_ATTR_PREFIX.length) return null;

  const text = host.crypto.hexToUtf8(bytesToHex(plainBytes.slice(0, end)));
  if (!text || !text.startsWith(MEGA_ATTR_PREFIX)) return null;
  try {
    const obj = JSON.parse(text.slice(4));
    if (obj && typeof obj.n === "string" && obj.n.length > 0) {
      return obj.n;
    }
    return null;
  } catch {
    return null;
  }
}

function orderKeySegments(nodeKeyField, shareId) {
  const segs = String(nodeKeyField || "")
    .split("/")
    .map((s) => s.trim())
    .filter(Boolean);
  if (!shareId || segs.length <= 1) return segs;
  const preferred = [];
  const others = [];
  const targetOwner = String(shareId);
  for (const seg of segs) {
    const colonIdx = seg.indexOf(":");
    const owner = colonIdx >= 0 ? seg.slice(0, colonIdx) : "";
    if (owner === targetOwner) {
      preferred.push(seg);
    } else {
      others.push(seg);
    }
  }
  return preferred.concat(others);
}

function decryptFolderNode(folderKeyHex, node, shareId) {
  const isDir = Number(node.t) === 1;
  const expectedLen = isDir ? FOLDER_KEY_BYTES : FILE_KEY_BYTES;
  const segments = orderKeySegments(node.k, shareId);
  if (!folderKeyHex || segments.length === 0) return null;
  const attrB64 = node.a || node.at || "";

  for (const seg of segments) {
    const colonIdx = seg.indexOf(":");
    const encB64 = colonIdx >= 0 ? seg.slice(colonIdx + 1) : seg;
    if (!encB64) continue;
    const encHex = host.crypto.base64DecodeUrlToHex(encB64);
    if (!encHex || encHex.length !== expectedLen * 2) continue;
    const decHex = host.crypto.aes128EcbDecrypt(folderKeyHex, encHex);
    if (!decHex || decHex.length !== encHex.length) continue;
    const raw = hexToBytes(decHex);

    if (isDir) {
      const dirKeyHex = bytesToHex(raw);
      if (attrB64) {
        const name = decryptMegaAttr(dirKeyHex, attrB64);
        if (!name) continue;
        return { isDir: true, keyMat: null, name };
      }
      return { isDir: true, keyMat: null, name: String(node.name || node.h) };
    }

    const keyMat = deriveFileKeyFrom32Bytes(raw);
    if (!keyMat) continue;
    if (attrB64) {
      const name = decryptMegaAttr(keyMat.keyHex, attrB64);
      if (!name) continue;
      return { isDir: false, keyMat, name };
    }
    return { isDir: false, keyMat, name: String(node.name || node.h) };
  }
  return null;
}

function buildRelPath(entry, byId, stopAtId) {
  if (!entry.parentId && !byId[entry.entryId]) return entry.name;
  const parts = [entry.name];
  const seen = {};
  seen[entry.entryId] = true;
  let cur = entry.parentId;
  while (cur && byId[cur] && !seen[cur]) {
    if (stopAtId && cur === stopAtId) break;
    seen[cur] = true;
    const parent = byId[cur];
    if (parent.name) parts.push(parent.name);
    cur = parent.parentId;
  }
  parts.reverse();
  return parts.join("/");
}

function isDescendantOf(node, targetId, byId) {
  const seen = {};
  let cur = node.parentId;
  while (cur && !seen[cur]) {
    if (cur === targetId) return true;
    seen[cur] = true;
    const parent = byId[cur];
    if (!parent) return false;
    cur = parent.parentId;
  }
  return false;
}

export async function match(input) {
  const rawUrl = typeof input === "string" ? input : input.url;
  const parsed = parseMegaLink(rawUrl);
  if (!parsed) return null;
  return { providerId: "mega", shareId: parsed.id, accessCodeHint: null };
}

export async function openShare(req) {
  const parsed = parseMegaLink(req.url);
  if (!parsed) return makeError("INVALID_URL", "invalid mega share URL");
  if (parsed.kind === "protected") {
    return makeError(
      "BAD_ACCESS_CODE",
      "mega password-protected link (#P!) must be decrypted before opening"
    );
  }
  if (!parsed.keyB64) return makeError("BAD_ACCESS_CODE", "mega link missing decryption #KEY");

  const keyMat = deriveMegaKeyMaterial(parsed.keyB64, parsed.kind);
  if (!keyMat) return makeError("BAD_ACCESS_CODE", "mega decryption key invalid");

  if (parsed.kind === "file") {
    const resp = await host.http({
      method: "POST",
      url: `${API_BASE}/cs?id=1`,
      jsonBody: [{ a: "g", g: 1, p: parsed.id }],
      authMode: "none",
    });
    const data = parseJsonSafe(resp);
    if (typeof data === "number") return mapMegaError(data);
    if (!Array.isArray(data) || data.length === 0) {
      return makeError("PROVIDER_UPSTREAM_CHANGED", "mega API returned unexpected payload");
    }
    const item = data[0];
    if (typeof item === "number") return mapMegaError(item);

    const attrB64 = item.at || item.a || "";
    let name;
    if (attrB64) {
      name = decryptMegaAttr(keyMat.keyHex, attrB64);
      if (!name) {
        return makeError("BAD_ACCESS_CODE", "mega file attribute decryption failed");
      }
    } else {
      name = String(item.name || `${parsed.id}.bin`);
    }
    const sizeBytes = Number(item.s || 0);
    return {
      shareId: parsed.id,
      shareMeta: {
        kind: "file",
        keyB64: parsed.keyB64,
        megaCrypto: keyMat,
        directUrl: item.g || "",
      },
      entries: [
        {
          entryId: parsed.id,
          parentId: "",
          name,
          relPath: name,
          isDir: false,
          sizeBytes,
          fsId: parsed.id,
        },
      ],
      hasMore: false,
      nextCursor: null,
    };
  }

  const resp = await host.http({
    method: "POST",
    url: `${API_BASE}/cs?id=1&n=${encodeURIComponent(parsed.id)}`,
    jsonBody: [{ a: "f", c: 1, r: 1 }],
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (typeof data === "number") return mapMegaError(data);
  if (!Array.isArray(data) || data.length === 0) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "mega folder API returned unexpected payload");
  }
  if (typeof data[0] === "number") return mapMegaError(data[0]);

  const nodes = Array.isArray(data[0].f) ? data[0].f : [];
  const fileKeys = {};
  const allEntries = [];
  const byId = {};

  for (const n of nodes) {
    const nodeType = Number(n.t);
    if (nodeType !== 0 && nodeType !== 1) continue;
    const isDir = nodeType === 1;
    const decoded = decryptFolderNode(keyMat.folderKeyHex, n, parsed.id);
    if (!isDir) {
      if (!decoded || !decoded.keyMat) {
        return makeError("BAD_ACCESS_CODE", `mega folder node '${n.h}' key missing or invalid`);
      }
      fileKeys[String(n.h)] = decoded.keyMat;
    }
    const name = decoded ? decoded.name : String(n.name || n.h);
    const entry = {
      entryId: String(n.h),
      parentId: String(n.p || ""),
      name,
      rawPath: n.path ? String(n.path) : "",
      isDir,
      sizeBytes: isDir ? null : Number(n.s || 0),
      fsId: String(n.h),
    };
    byId[entry.entryId] = entry;
    allEntries.push(entry);
  }

  let selected = allEntries;
  let stopAtId = null;
  if (parsed.targetKind === "file" && parsed.targetId) {
    const target = byId[parsed.targetId];
    if (!target || target.isDir) {
      return makeError("SHARE_EXPIRED_OR_INVALID", `mega target file '${parsed.targetId}' not found`);
    }
    selected = [target];
    stopAtId = target.parentId;
  } else if (parsed.targetKind === "folder" && parsed.targetId) {
    const targetDir = byId[parsed.targetId];
    if (!targetDir || !targetDir.isDir) {
      return makeError("SHARE_EXPIRED_OR_INVALID", `mega target folder '${parsed.targetId}' not found`);
    }
    selected = allEntries.filter(
      (e) => e.entryId === parsed.targetId || isDescendantOf(e, parsed.targetId, byId)
    );
    stopAtId = targetDir.parentId;
  }

  const scopedFileKeys = {};
  const entries = selected.map((e) => {
    if (!e.isDir && fileKeys[e.entryId]) {
      scopedFileKeys[e.entryId] = fileKeys[e.entryId];
    }
    const relPath =
      parsed.targetKind === "file"
        ? e.name
        : e.rawPath && !byId[e.parentId]
          ? e.rawPath
          : buildRelPath(e, byId, stopAtId);
    return {
      entryId: e.entryId,
      parentId: e.parentId,
      name: e.name,
      relPath,
      isDir: e.isDir,
      sizeBytes: e.sizeBytes,
      fsId: e.fsId,
    };
  });

  return {
    shareId: parsed.id,
    shareMeta: {
      kind: "folder",
      keyB64: parsed.keyB64,
      fileKeys: scopedFileKeys,
      ...(parsed.targetKind && parsed.targetId
        ? { targetKind: parsed.targetKind, targetId: parsed.targetId }
        : {}),
    },
    entries,
    hasMore: false,
    nextCursor: null,
  };
}

export async function listDir(req) {
  const entries = Array.isArray(req.cachedEntries) ? req.cachedEntries : [];
  const parentId = req.parentId ? String(req.parentId) : "";
  let filtered;
  if (parentId) {
    filtered = entries.filter((e) => String((e && e.parentId) || "") === parentId);
  } else {
    const idSet = {};
    for (const e of entries) {
      if (e && e.entryId !== undefined) idSet[String(e.entryId)] = true;
    }
    filtered = entries.filter((e) => {
      const pid = String((e && e.parentId) || "");
      return !pid || !idSet[pid];
    });
  }
  const offset = Math.max(Number(req.cursor || 0), 0);
  const limit = Math.min(Math.max(Number(req.limit || DEFAULT_PAGE_LIMIT), 1), MAX_PAGE_LIMIT);
  const slice = filtered.slice(offset, offset + limit);
  const next = offset + limit < filtered.length ? String(offset + limit) : null;
  return { entries: slice, hasMore: next !== null, nextCursor: next };
}

export async function planDownload(req) {
  const entries = req && Array.isArray(req.entries) ? req.entries : [];
  const totalBytes = entries.reduce((sum, e) => sum + Number(e.sizeBytes || 0), 0);
  return {
    needsStaging: false,
    allowAnonymous: true,
    cleanupMode: "retained_manual",
    fileCount: entries.length,
    totalBytes,
  };
}

export async function executeStaging() {
  return makeError("INVALID_ARGUMENT", "mega downloads directly without staging");
}

export async function queryStaging() {
  return { exists: false, items: [] };
}

export async function resolveSource(req) {
  const meta = req.shareMeta || {};
  const payload =
    meta.kind === "folder"
      ? [{ a: "g", g: 1, n: req.entryId }]
      : [{ a: "g", g: 1, p: req.shareId || req.entryId }];
  const suffix = meta.kind === "folder" ? `&n=${encodeURIComponent(req.shareId || "")}` : "";
  const resp = await host.http({
    method: "POST",
    url: `${API_BASE}/cs?id=2${suffix}`,
    jsonBody: payload,
    authMode: "none",
  });
  const data = parseJsonSafe(resp);
  if (typeof data === "number") return mapMegaError(data);
  if (!Array.isArray(data) || data.length === 0) {
    return makeError("PROVIDER_UPSTREAM_CHANGED", "mega resolveSource unexpected response");
  }
  const item = data[0];
  if (typeof item === "number") return mapMegaError(item);
  if (!item.g) return makeError("PROVIDER_UPSTREAM_CHANGED", "mega response missing ciphertext URL");

  const folderKey = meta.fileKeys && meta.fileKeys[String(req.entryId || "")];
  const megaCrypto = item.megaCrypto || folderKey || meta.megaCrypto;
  if (!megaCrypto || !megaCrypto.keyHex || !megaCrypto.ivHex || !megaCrypto.metaMacHex) {
    return makeError("BAD_ACCESS_CODE", "mega file decryption parameters missing");
  }
  return {
    status: "ready",
    url: String(item.g),
    headers: {},
    megaCrypto,
  };
}

export async function refreshCaptcha() {
  return makeError("INVALID_ARGUMENT", "mega does not use image captcha");
}

export async function cleanupStaging() {
  return { status: "cleaned", deleted: false };
}

export async function loginQrStart() {
  return makeError("INVALID_ARGUMENT", "mega plugin requires no login");
}

export async function loginQrPoll() {
  return makeError("INVALID_ARGUMENT", "mega plugin requires no login");
}

export async function loginToken() {
  return makeError("INVALID_ARGUMENT", "mega plugin requires no login");
}

export async function loginOAuthStart() {
  return makeError("INVALID_ARGUMENT", "mega plugin requires no login");
}

export async function loginOAuthFinish() {
  return makeError("INVALID_ARGUMENT", "mega plugin requires no login");
}

export async function refreshAuth() {
  return makeError("INVALID_ARGUMENT", "mega plugin requires no login");
}

export async function checkAccount() {
  return { valid: true, profile: null };
}
