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

## Pre-Deploy Notes
- Run `npm install` to install dependencies (cookie-parser, express, multer, nodemailer, sharp, sqlite3).
- Database and uploads are stored locally; mount a volume and set `DATA_DIR` to avoid data loss on ephemeral hosts.
- The site tracks page views in SQLite; stats are viewable in the admin dashboard with monthly CSV export.
- Admin login is at `/login`; admin panel at `/admin.html` (auth-protected).

## Post-Deploy
- Visit `/login`, sign in with your `ADMIN_USER`/`ADMIN_PASS`.
- Test contact form submission, project upload, and statistics tracking.