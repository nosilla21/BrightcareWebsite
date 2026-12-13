# Brightcare Solar — Deployment Checklist

## Required Environment Variables
- `ADMIN_USER` — admin username (server refuses to start without it)
- `ADMIN_PASS` — admin password (server refuses to start without it)
- `NODE_ENV` — set to `production` for HSTS and secure cookies
- `MAIL_USER` / `MAIL_PASS` — Gmail credentials for inquiry email notifications (optional; inquiries still saved to DB)
- `DATA_DIR` — path to a mounted persistent volume (recommended; stores `inquiries.db` and `uploads/`)

## Files
- `server.js` — Express backend (entry point via `npm start`)
- `index.html` — public site
- `admin.html` — admin dashboard
- `package.json` — dependencies and start script

## Pre-Deploy Checklist
- [ ] Run `npm install` to install dependencies (cookie-parser, express, multer, nodemailer, sharp, sqlite3, express-rate-limit already included)
- [ ] Verify `.env` has all required keys (ADMIN_USER, ADMIN_PASS, MAIL_USER, MAIL_PASS, MAIL_TO, NODE_ENV, DATA_DIR)
- [ ] Mount a persistent volume for `DATA_DIR`; set the env var to its path (e.g. `/data`) to avoid data loss on ephemeral hosts like Railway
- [ ] Set `NODE_ENV=production` — this enables:
    - `strict-origin-when-cross-origin` Referrer-Policy
    - HSTS header (`max-age=31536000; includeSubDomains`)
    - `secure` flag on admin auth cookies
    - `Cache-Control: private, no-store` on `/login` and `/authenticate`
- [ ] Ensure Railway (or your host) terminates TLS at the edge; your app sits behind HTTPS and `trust proxy` is set
- [ ] Admin login is at `/login`; admin panel at `/admin.html` (auth-protected)
- [ ] Rate limiter is active on `/authenticate` (5 attempts / 15 min per IP)

## Post-Deploy
- Visit `/login`, sign in with your `ADMIN_USER`/`ADMIN_PASS`.
- Test contact form submission, project upload, and statistics tracking.
- Verify the admin dashboard loads over HTTPS and the login page has `Cache-Control: private, no-store` (open DevTools → Application → Cache Storage).
- Check that `curl -I https://your-domain/` returns `Strict-Transport-Security` and `X-Content-Type-Options: nosniff` headers.
- Review admin login rate-limit headers on repeated failed attempts (`RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`).