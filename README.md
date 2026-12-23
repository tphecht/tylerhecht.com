# tylerhecht.com

Static site plus comments page API, served by a Cloudflare Worker.

- `public/` static files (the comments page page)
- `src/worker.js` API: `GET/POST /api/comments`, `DELETE /api/comments/:id` (admin token)
- `wrangler.jsonc` Worker config, with a D1 database bound as `DB`

The `comments` table is created automatically on first request.

## Setup (Cloudflare dashboard)
1. Storage & Databases > D1 > create a database named `comments page`; copy its Database ID into `wrangler.jsonc`.
2. Workers & Pages > Create > Import a repository > `tphecht/tylerhecht.com` (deploys on every push to `main`).
3. Worker > Settings > Variables and Secrets > add a secret `ADMIN_TOKEN` (any long random string).
4. Worker > Settings > Domains & Routes > add custom domain `tylerhecht.com`.

## Moderating
Open the site, click "admin" in the footer, paste the admin token, and Delete buttons appear on each comment.

## Cloud backup API (Muster Boards)
`src/sync.js` serves `/api/sync/*` for https://boards.tylerhecht.com. It needs:
- a KV namespace bound as `BACKUPS` (add it to `wrangler.jsonc`)
- a secret `SYNC_TOKEN` (24+ random characters). Every request must send it as `Authorization: Bearer <key>`;
  requests without it are rejected before any storage is touched.

Limits: 10 MB per image, 2 MB for board/card data, 24 hourly snapshots kept. CORS allows only the boards origin.
Saving from a device that has not seen the latest cloud version is refused (409) unless forced, and the replaced version is kept as a snapshot.
