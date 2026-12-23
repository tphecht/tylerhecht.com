// Cloud backup API for the Muster Boards app (https://boards.tylerhecht.com).
// Every route requires the secret key (SYNC_TOKEN). Nothing is read or written
// before the key is checked, so strangers cannot use any storage or quota.

const DEFAULT_ORIGIN = "https://boards.tylerhecht.com";
const MAX_STATE = 2 * 1024 * 1024; // boards + card data, images excluded
const MAX_IMAGE = 10 * 1024 * 1024; // one image
const MAX_HASHES = 2000;
const SNAP_EVERY_MS = 60 * 60 * 1000; // keep at most one automatic snapshot per hour
const SNAP_KEEP = 24;
const HASH = /^[a-f0-9]{64}$/;

function corsHeaders(request, env) {
  const allowed = env.SYNC_ORIGIN || DEFAULT_ORIGIN;
  const h = { vary: "Origin" };
  if (request.headers.get("origin") === allowed) {
    h["access-control-allow-origin"] = allowed;
    h["access-control-allow-headers"] = "authorization, content-type";
    h["access-control-allow-methods"] = "GET, PUT, POST, OPTIONS";
    h["access-control-max-age"] = "86400";
  }
  return h;
}

function tokenMatches(request, expected) {
  if (!expected) return false;
  const given = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (given.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function listAll(kv, prefix) {
  const keys = [];
  let cursor;
  for (let i = 0; i < 20; i++) {
    const page = await kv.list({ prefix, cursor });
    for (const k of page.keys) keys.push(k.name);
    if (page.list_complete) break;
    cursor = page.cursor;
  }
  return keys;
}

const summarize = (s) => ({ updatedAt: s.updatedAt, boards: s.boards.length, cards: s.cards.length });

export async function handleSync(request, env, url) {
  const cors = corsHeaders(request, env);
  const reply = (data, status = 200, extra = {}) =>
    new Response(JSON.stringify(data), {
      status,
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...cors, ...extra },
    });

  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

  // 1. Key check comes first. A weak or missing key means the API stays closed.
  if (!env.SYNC_TOKEN || env.SYNC_TOKEN.length < 24) return reply({ error: "Cloud backup is not set up yet." }, 503);
  if (!tokenMatches(request, env.SYNC_TOKEN)) return reply({ error: "Not allowed." }, 401);
  if (!env.BACKUPS) return reply({ error: "Cloud backup storage is not connected yet." }, 503);
  const kv = env.BACKUPS;
  const path = url.pathname.replace(/^\/api\/sync/, "") || "/";

  // Latest saved state (or null)
  if (path === "/state" && request.method === "GET") {
    const snap = url.searchParams.get("snap");
    const raw = await kv.get(snap ? `snap:${snap}` : "state");
    if (!raw) return reply({ state: null });
    return reply({ state: JSON.parse(raw) });
  }

  // Save state. The client says which version it last saw ("base"); if the cloud copy
  // is different (another device saved, or this is a fresh device) we refuse unless "force".
  if (path === "/state" && request.method === "PUT") {
    const len = Number(request.headers.get("content-length") || 0);
    if (len > MAX_STATE) return reply({ error: "Too large." }, 413);
    const text = await request.text();
    if (text.length > MAX_STATE) return reply({ error: "Too large." }, 413);
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      return reply({ error: "Invalid data." }, 400);
    }
    if (!body || body.app !== "muster-boards" || !Array.isArray(body.boards) || !Array.isArray(body.cards))
      return reply({ error: "Invalid data." }, 400);
    if (body.boards.length > 500 || body.cards.length > 20000) return reply({ error: "Too many items." }, 413);
    for (const c of body.cards) {
      if (!c || c.id == null) return reply({ error: "Invalid card." }, 400);
      if (c.img != null && (typeof c.img.h !== "string" || !HASH.test(c.img.h))) return reply({ error: "Invalid image reference." }, 400);
    }
    const { base = null, force = false } = body;
    delete body.base;
    delete body.force;

    const prevRaw = await kv.get("state");
    const prev = prevRaw ? JSON.parse(prevRaw) : null;
    if (prev && !force && prev.updatedAt !== base) return reply({ error: "conflict", cloud: summarize(prev) }, 409);

    // Keep a snapshot of what we are about to replace (hourly, or always when overwriting).
    if (prev) {
      const keys = await listAll(kv, "snap:");
      const newest = keys.length ? keys[keys.length - 1].slice(5) : null;
      if (force || !newest || Date.parse(prev.updatedAt) - Date.parse(newest) >= SNAP_EVERY_MS) {
        if (!keys.includes(`snap:${prev.updatedAt}`)) {
          await kv.put(`snap:${prev.updatedAt}`, prevRaw);
          keys.push(`snap:${prev.updatedAt}`);
          keys.sort();
        }
        for (const k of keys.slice(0, Math.max(0, keys.length - SNAP_KEEP))) await kv.delete(k);
      }
    }

    body.updatedAt = new Date().toISOString();
    await kv.put("state", JSON.stringify(body));
    return reply({ ok: true, updatedAt: body.updatedAt });
  }

  // Older automatic snapshots (for rescue)
  if (path === "/snapshots" && request.method === "GET") {
    const keys = await listAll(kv, "snap:");
    return reply({ snapshots: keys.map((k) => k.slice(5)).reverse() });
  }

  // Which of these image hashes are not stored yet?
  if (path === "/check" && request.method === "POST") {
    let body;
    try {
      body = await request.json();
    } catch {
      return reply({ error: "Invalid data." }, 400);
    }
    const hashes = Array.isArray(body && body.hashes) ? body.hashes : null;
    if (!hashes || hashes.length > MAX_HASHES || !hashes.every((x) => typeof x === "string" && HASH.test(x)))
      return reply({ error: "Invalid data." }, 400);
    const have = new Set((await listAll(kv, "img:")).map((k) => k.slice(4)));
    return reply({ missing: [...new Set(hashes)].filter((x) => !have.has(x)) });
  }

  const img = path.match(/^\/image\/([a-f0-9]{64})$/);
  if (img && request.method === "PUT") {
    const type = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (!/^image\/[a-z0-9.+-]{1,40}$/.test(type)) return reply({ error: "Images only." }, 415);
    const len = Number(request.headers.get("content-length") || 0);
    if (len > MAX_IMAGE) return reply({ error: "Too large." }, 413);
    const buf = await request.arrayBuffer();
    if (buf.byteLength === 0 || buf.byteLength > MAX_IMAGE) return reply({ error: "Too large." }, 413);
    if ((await sha256Hex(buf)) !== img[1]) return reply({ error: "Checksum mismatch." }, 400);
    await kv.put(`img:${img[1]}`, buf, { metadata: { type } });
    return reply({ ok: true });
  }
  if (img && request.method === "GET") {
    const { value, metadata } = await kv.getWithMetadata(`img:${img[1]}`, "arrayBuffer");
    if (!value) return reply({ error: "Not found." }, 404);
    return new Response(value, {
      headers: { "content-type": (metadata && metadata.type) || "application/octet-stream", "cache-control": "private, no-store", ...cors },
    });
  }

  return reply({ error: "Not found." }, 404);
}
