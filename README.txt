OG Vault — EVERYTHING (Discord Login + Points + Redeems + Stripe)
====================================================================
Deploy (no coding):

1) GitHub → New repo → name: og-vault
2) Upload ALL files from this ZIP to repo root (not the ZIP/folder)
3) Deploy: https://render.com/deploy?repo=https://github.com/YOURNAME/og-vault  (replace YOURNAME)
4) After LIVE:
   - /health → {"ok": true}
   - / → branded dashboard
   - Login with Discord → earns a session cookie

Environment variables (Render → Settings → Environment):
- ADMIN_PASSWORD = set a strong value
- STRIPE_WEBHOOK_SECRET = whsec_... (Stripe → Developers → Webhooks → Add endpoint to https://<your-url>/webhook, event: checkout.session.completed)
- DISCORD_CLIENT_ID = from your Discord application
- DISCORD_CLIENT_SECRET = from your Discord application
- DISCORD_REDIRECT_URI = e.g. https://<your-url>/auth/callback  (set the same in Discord app settings)

APIs:
- GET  /api/me                       → { user|null }
- GET  /api/points/{discordId}       → { id, username, points }
- GET  /api/leaderboard              → [ {id, username, points}, ... ]
- POST /api/redeem                   → {item,cost} (login required) → deducts pts, queues redeem
- GET  /api/my-redeems               → my redeem history (login required)
- POST /admin/credit                 → header X-Admin-Pass + body {userId, amount}
- POST /admin/redeems/{id}/fulfill   → header X-Admin-Pass

Notes:
- Storage is simple JSON files in /data; Render's persistent disk on free tier is ephemeral.
  For production, add a real DB (e.g., Postgres). This package is meant for fast launch.


Stripe Checkout (Top-Ups)
------------------------
- Set Render env var: STRIPE_SECRET_KEY = sk_live_... (or sk_test_...)
- Top-up page: /topup.html — pick an amount → server creates Checkout Session.
- Webhook still credits points (amount_total/100) on checkout.session.completed.


Zero‑Settings Setup (no Render env vars)
---------------------------------------
1) Deploy as usual (GitHub → Render one-click).
2) Go to /admin/setup with header X-Admin-Pass: ADMIN_PASSWORD to paste your Stripe/Discord keys once.
   - Example using curl:
     curl -H "X-Admin-Pass: YOUR_ADMIN_PASSWORD" https://<your-url>/admin/setup
3) Save — the keys are stored securely on disk at data/config.json (note: for production, prefer Render env vars).


Web Setup (simplest)
--------------------
1) Deploy as usual.
2) Visit /admin/setup in your browser.
3) Enter your Admin Password plus Stripe + Discord keys, click Save.
4) Keys are stored locally in data/config.json.


Note: The Admin Password field on /admin/setup is pre-filled with your configured ADMIN_PASSWORD for convenience.
