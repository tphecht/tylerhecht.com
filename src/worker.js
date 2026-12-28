// API for tylerhecht.com. Static files are served by the assets binding.

import { handleSync } from "./sync.js";

export { BoardsBackup } from "./sync.js";

const NAME_MAX = 40;
const MESSAGE_MAX = 500;
const RATE_LIMIT = 3; // comments per IP...
const RATE_WINDOW_MIN = 10; // ...per this many minutes
const FEED_LIMIT = 200;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS comments (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     name TEXT NOT NULL,
     message TEXT NOT NULL,
     created_at TEXT NOT NULL,
     ip_hash TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS idx_comments_created ON comments (created_at DESC)`,
];

let schemaReady;
function ensureSchema(db) {
  schemaReady ??= db.batch(SCHEMA.map((s) => db.prepare(s))).catch((e) => {
    schemaReady = undefined;
    throw e;
  });
  return schemaReady;
}

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });

async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function tokenMatches(request, expected) {
  if (!expected) return false;
  const given = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (given.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

const clean = (s, max) =>
  String(s ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim()
    .slice(0, max);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);

    if (url.pathname.startsWith("/api/sync/")) {
      try {
        return await handleSync(request, env);
      } catch (err) {
        console.error(err);
        return new Response(JSON.stringify({ error: "Something went wrong on the server." }), {
          status: 500,
          headers: { "content-type": "application/json" },
        });
      }
    }

    try {
      await ensureSchema(env.DB);

      if (url.pathname === "/api/comments" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT id, name, message, created_at FROM comments ORDER BY id DESC LIMIT ?"
        )
          .bind(FEED_LIMIT)
          .all();
        return json({ comments: results });
      }

      if (url.pathname === "/api/comments" && request.method === "POST") {
        let body;
        try {
          body = await request.json();
        } catch {
          return json({ error: "Invalid request." }, 400);
        }
        // Honeypot: real people never fill the hidden "website" field.
        if (body.website) return json({ ok: true });

        const name = clean(body.name, NAME_MAX) || "Anonymous";
        const message = clean(body.message, MESSAGE_MAX);
        if (!message) return json({ error: "Please write a comment first." }, 400);

        const ip = request.headers.get("cf-connecting-ip") || "unknown";
        const ipHash = await sha256(`guestbook:${ip}`);
        const since = new Date(Date.now() - RATE_WINDOW_MIN * 60 * 1000).toISOString();
        const recent = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM comments WHERE ip_hash = ? AND created_at > ?"
        )
          .bind(ipHash, since)
          .first();
        if (recent && recent.n >= RATE_LIMIT) {
          return json({ error: "Easy there. Try again in a few minutes." }, 429);
        }

        const created_at = new Date().toISOString();
        const res = await env.DB.prepare(
          "INSERT INTO comments (name, message, created_at, ip_hash) VALUES (?, ?, ?, ?)"
        )
          .bind(name, message, created_at, ipHash)
          .run();
        return json({ ok: true, comment: { id: res.meta.last_row_id, name, message, created_at } }, 201);
      }

      const del = url.pathname.match(/^\/api\/comments\/(\d+)$/);
      if (del && request.method === "DELETE") {
        if (!tokenMatches(request, env.ADMIN_TOKEN)) return json({ error: "Not allowed." }, 401);
        await env.DB.prepare("DELETE FROM comments WHERE id = ?").bind(Number(del[1])).run();
        return json({ ok: true });
      }

      return json({ error: "Not found." }, 404);
    } catch (err) {
      console.error(err);
      return json({ error: "Something went wrong on the server." }, 500);
    }
  },
};
