// Cloud backup API for the Muster Boards app (https://boards.tylerhecht.com).
// A device signs in once with the password and gets its own long random token.
// Every other route needs that token, and is refused before any data is touched.
// Everything lives in one Durable Object, declared in wrangler.jsonc, so there is
// nothing to create by hand in the Cloudflare dashboard.

// http too: the boards site has no https certificate yet.
const DEFAULT_ORIGINS = "https://boards.tylerhecht.com,http://boards.tylerhecht.com";
const MAX_STATE = 2 * 1024 * 1024; // boards + card data, images excluded
const MAX_IMAGE = 10 * 1024 * 1024; // one image
const MAX_HASHES = 2000;
const SNAP_EVERY_MS = 60 * 60 * 1000; // keep at most one automatic snapshot per hour
const SNAP_KEEP = 24;
const HASH = /^[a-f0-9]{64}$/;
const CHUNK = 1024 * 1024; // SQLite rows are limited to 2 MB

// SHA-256 of the long random key that may set or change the password. The key itself is not in this repo.
const SETUP_KEY_HASH = "47e3b296ed90a36df5b003467836a3b4c6ead292e7820a6fac83100333258d41";
const TRIES_PER_IP = 8; // wrong passwords per address...
const TRIES_TOTAL = 60; // ...and in total...
const TRY_WINDOW_MS = 60 * 60 * 1000; // ...per hour. Devices already signed in are not affected.

function corsHeaders(request, env) {
  const origin = request.headers.get("origin");
  const h = { vary: "Origin" };
  if (origin && (env.SYNC_ORIGIN || DEFAULT_ORIGINS).split(",").includes(origin)) {
    h["access-control-allow-origin"] = origin;
    h["access-control-allow-headers"] = "authorization, content-type";
    h["access-control-allow-methods"] = "GET, PUT, POST, OPTIONS";
    h["access-control-max-age"] = "86400";
  }
  return h;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256Hex = async (data) =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const bearer = (request) => (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const params = { name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt), iterations: 20000 };
  return hex(await crypto.subtle.deriveBits(params, key, 256));
}

// A small key-value store on top of the Durable Object's SQLite database.
class Store {
  constructor(storage) {
    this.storage = storage;
    this.sql = storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS items (k TEXT PRIMARY KEY, type TEXT)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS chunks (k TEXT, i INTEGER, v BLOB, PRIMARY KEY (k, i))");
  }
  getBytes(k) {
    const item = this.sql.exec("SELECT type FROM items WHERE k = ?", k).toArray()[0];
    if (!item) return null;
    const parts = this.sql.exec("SELECT v FROM chunks WHERE k = ? ORDER BY i", k).toArray().map((r) => new Uint8Array(r.v));
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
      out.set(p, at);
      at += p.length;
    }
    return { bytes: out, type: item.type };
  }
  get(k) {
    const r = this.getBytes(k);
    return r && new TextDecoder().decode(r.bytes);
  }
  put(k, value, type = "") {
    const bytes = typeof value === "string" ? new TextEncoder().encode(value) : new Uint8Array(value);
    this.storage.transactionSync(() => {
      this.delete(k);
      this.sql.exec("INSERT INTO items (k, type) VALUES (?, ?)", k, type);
      for (let i = 0; i * CHUNK < bytes.length; i++)
        this.sql.exec("INSERT INTO chunks (k, i, v) VALUES (?, ?, ?)", k, i, bytes.slice(i * CHUNK, (i + 1) * CHUNK).buffer);
    });
  }
  delete(k) {
    this.sql.exec("DELETE FROM items WHERE k = ?", k);
    this.sql.exec("DELETE FROM chunks WHERE k = ?", k);
  }
  list(prefix) {
    return this.sql.exec("SELECT k FROM items WHERE substr(k, 1, ?) = ? ORDER BY k", prefix.length, prefix).toArray().map((r) => r.k);
  }
}

const summarize = (s) => ({ updatedAt: s.updatedAt, boards: s.boards.length, cards: s.cards.length });

async function handle(request, env, store) {
  const url = new URL(request.url);
  const cors = corsHeaders(request, env);
  const reply = (data, status = 200, extra = {}) =>
    new Response(JSON.stringify(data), {
      status,
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...cors, ...extra },
    });

  const kv = store;
  const path = url.pathname.replace(/^\/api\/sync/, "") || "/";

  // Set or change the password (needs the setup key). Signs every device out.
  if (path === "/setup" && request.method === "POST") {
    if ((await sha256Hex(bearer(request))) !== SETUP_KEY_HASH) return reply({ error: "Not allowed." }, 401);
    const { password } = await request.json().catch(() => ({}));
    if (typeof password !== "string" || password.length < 8 || password.length > 200) return reply({ error: "Invalid password." }, 400);
    const salt = randomHex(16);
    kv.put("auth:password", JSON.stringify({ salt, hash: await hashPassword(password, salt) }));
    for (const k of kv.list("session:")) kv.delete(k);
    kv.delete("auth:tries");
    return reply({ ok: true });
  }

  // Swap the password for a token that this device keeps.
  if (path === "/login" && request.method === "POST") {
    const saved = JSON.parse(kv.get("auth:password") || "null");
    if (!saved) return reply({ error: "Cloud backup is not set up yet." }, 503);
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const tries = () => JSON.parse(kv.get("auth:tries") || "[]").filter((t) => Date.now() - t.at < TRY_WINDOW_MS);
    const before = tries();
    if (before.length >= TRIES_TOTAL || before.filter((t) => t.ip === ip).length >= TRIES_PER_IP)
      return reply({ error: "Too many wrong passwords. Try again in an hour." }, 429);
    // Count the try before checking it, so a burst of requests cannot slip past the limit.
    const mine = randomHex(8);
    kv.put("auth:tries", JSON.stringify([...before, { ip, at: Date.now(), id: mine }]));
    const { password } = await request.json().catch(() => ({}));
    const ok = typeof password === "string" && password.length <= 200 && (await hashPassword(password, saved.salt)) === saved.hash;
    if (!ok) return reply({ error: "Wrong password." }, 401);
    kv.put("auth:tries", JSON.stringify(tries().filter((t) => t.id !== mine)));
    const token = randomHex(32);
    kv.put(`session:${await sha256Hex(token)}`, new Date().toISOString());
    return reply({ token });
  }

  const token = bearer(request);
  if (!HASH.test(token) || !kv.get(`session:${await sha256Hex(token)}`)) return reply({ error: "Not allowed." }, 401);

  // Sign this device out.
  if (path === "/logout" && request.method === "POST") {
    kv.delete(`session:${await sha256Hex(token)}`);
    return reply({ ok: true });
  }

  // Latest saved state (or null). "known" is the version the device has, to skip an unchanged download.
  if (path === "/state" && request.method === "GET") {
    const snap = url.searchParams.get("snap");
    const raw = kv.get(snap ? `snap:${snap}` : "state");
    if (!raw) return reply({ state: null });
    const state = JSON.parse(raw);
    if (!snap && state.updatedAt === url.searchParams.get("known")) return reply({ same: true });
    return reply({ state });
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

    const prevRaw = kv.get("state");
    const prev = prevRaw ? JSON.parse(prevRaw) : null;
    if (prev && !force && prev.updatedAt !== base) return reply({ error: "conflict", cloud: summarize(prev) }, 409);

    // Keep a snapshot of what we are about to replace (hourly, or always when overwriting).
    if (prev) {
      const keys = kv.list("snap:");
      const newest = keys.length ? keys[keys.length - 1].slice(5) : null;
      if (force || !newest || Date.parse(prev.updatedAt) - Date.parse(newest) >= SNAP_EVERY_MS) {
        if (!keys.includes(`snap:${prev.updatedAt}`)) {
          kv.put(`snap:${prev.updatedAt}`, prevRaw);
          keys.push(`snap:${prev.updatedAt}`);
          keys.sort();
        }
        for (const k of keys.slice(0, Math.max(0, keys.length - SNAP_KEEP))) kv.delete(k);
      }
    }

    body.updatedAt = new Date().toISOString();
    kv.put("state", JSON.stringify(body));
    return reply({ ok: true, updatedAt: body.updatedAt });
  }

  // Older automatic snapshots (for rescue)
  if (path === "/snapshots" && request.method === "GET") {
    const keys = kv.list("snap:");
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
    const have = new Set(kv.list("img:").map((k) => k.slice(4)));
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
    kv.put(`img:${img[1]}`, buf, type);
    return reply({ ok: true });
  }
  if (img && request.method === "GET") {
    const found = kv.getBytes(`img:${img[1]}`);
    if (!found) return reply({ error: "Not found." }, 404);
    return new Response(found.bytes, {
      headers: { "content-type": found.type || "application/octet-stream", "cache-control": "private, no-store", ...cors },
    });
  }

  return reply({ error: "Not found." }, 404);
}

export class BoardsBackup {
  constructor(state, env) {
    this.env = env;
    this.store = new Store(state.storage);
  }
  fetch(request) {
    return handle(request, this.env, this.store);
  }
}

export async function handleSync(request, env) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  return env.BOARDS.get(env.BOARDS.idFromName("boards")).fetch(request);
}
