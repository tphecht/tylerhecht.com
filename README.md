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
`src/sync.js` serves `/api/sync/*` for https://boards.tylerhecht.com. Everything is kept in a Durable Object that the deploy creates.

- `POST /login` swaps the password for a token that the device keeps. Wrong passwords are limited to 8 an hour per address and 60 in total.
- All other routes need that token and are refused before any data is touched.
- `POST /setup` sets or changes the password and signs every device out. It needs the setup key, which is not in this repo (only its hash is).

Limits: 10 MB per image, 2 MB for board/card data, 24 hourly snapshots kept. CORS allows only the boards origin.
Saving from a device that has not seen the latest version is refused (409), so the app merges first.
