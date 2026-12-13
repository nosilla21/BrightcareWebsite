require('dotenv').config();
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const nodemailer = require('nodemailer');
const path = require('path');
const multer = require('multer');
const sharp = require('sharp');
const fs = require('fs');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
// Persistent storage: on Railway, mount a Volume and set DATA_DIR to its mount path
// (e.g. /data). Locally, falls back to the project directory.
const DATA_DIR = process.env.DATA_DIR || __dirname;
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const DB_PATH = path.join(DATA_DIR, 'inquiries.db');

// --- Railway HTTPS / Proxy hardening ---
// Railway terminates TLS at the edge; the app sits behind an HTTP proxy.
// tell express to trust the proxy so req.ip is the real client IP (not X-Forwarded-For-spoofed).
app.set('trust proxy', 1);

// HTTP→HTTPS redirect — only when not already on HTTPS
// Railway edge will 301 to https; this is the app-level fallback if Railway is not in front.
function ensureHttps(req, res, next) {
    if (process.env.NODE_ENV !== 'production') return next();
    const forwardedProto = req.headers['x-forwarded-proto'];
    if (forwardedProto && forwardedProto.includes('https')) {
        return next();
    }
    // If directly accessed without Railway proxy, redirect
    return res.redirect(301, 'https://' + req.get('host') + req.url);
}

// Ensure uploads directory exists (before multer uses it)
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const db = new sqlite3.Database(DB_PATH);

// Admin credentials (fall back to defaults so local/dev login works)
const ADMIN_USER = process.env.ADMIN_USER;
const ADMIN_PASS = process.env.ADMIN_PASS;
if (!ADMIN_USER || !ADMIN_PASS) {
    console.error('FATAL: ADMIN_USER and ADMIN_PASS must be set. Refusing to start with default credentials.');
    process.exit(1);
}
const crypto = require('crypto');
const sessions = new Map();
const SESSION_TTL = 86400000;
function pruneSessions() {
    const now = Date.now();
    for (const [t, exp] of sessions) if (exp <= now) sessions.delete(t);
}
function addSession(token) { sessions.set(token, Date.now() + SESSION_TTL); }
function hasSession(token) { pruneSessions(); const exp = sessions.get(token); return !!exp && exp > Date.now(); }
function removeSession(token) { sessions.delete(token); }

app.use(express.urlencoded({ extended: false }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

// Security headers — move after ensureHttps so redirect happens first
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    // CSP as HTTP header (stronger than <meta> tag)
    res.setHeader('Content-Security-Policy',
        "default-src 'self'; " +
        "img-src 'self' data:; " +
        "font-src 'self' https://fonts.gstatic.com; " +
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
        "script-src 'self' 'unsafe-inline'; " +
        "frame-src https://www.google.com; " +
        "form-action 'self' https://formsubmit.co; " +
        "base-uri 'self'");
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    if (process.env.NODE_ENV === 'production') {
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    // No-cache on admin/auth so proxy doesn't serve stale login pages
    if (req.path.startsWith('/login') || req.path.startsWith('/authenticate') || req.path.startsWith('/admin.html')) {
        res.setHeader('Cache-Control', 'private, no-store, must-revalidate');
    }
    next();
});

// --- Static files: serve ONLY public assets ---
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/logo.png', (req, res) => res.sendFile(path.join(__dirname, 'logo.png')));
app.get('/banner.png', (req, res) => res.sendFile(path.join(__dirname, 'banner.png')));
app.get('/chatbot-icon.png', (req, res) => res.sendFile(path.join(__dirname, 'Cheerful AI Robot Tech Badge.png')));
app.use('/uploads', express.static(UPLOADS_DIR));

// --- Branded Login Page & Auth Middleware ---
app.get('/login', (req, res) => {
    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Login | Brightcare Solar</title>
<meta name="robots" content="noindex, nofollow">
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #eef3f9; color: #003366; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; }
.login-box { background: #fff; max-width: 420px; width: 100%; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,51,102,.15); padding: 2.5rem 2rem; text-align: center; animation: rise .45s ease both; }
@keyframes rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
.login-box h1 { font-size: 1.6rem; margin-bottom: .5rem; color: #003366; }
.login-box p { color: #4a6b8a; margin-bottom: 1.6rem; line-height: 1.5; font-size: 0.95rem; }
.logo { width: 64px; height: 64px; border-radius: 50%; border: 2px solid #1e9000; background: #fff; margin: 0 auto 1rem; display: block; object-fit: cover; }
.input-group { margin-bottom: 1.2rem; text-align: left; }
.label { display: block; font-size: .85rem; margin-bottom: .4rem; color: #003366; font-weight: 600; }
.input { width: 100%; padding: .8rem; border: 1px solid #ddd; border-radius: 6px; box-sizing: border-box; font-size: 1rem; }
.input:focus { outline: none; border-color: #0066cc; box-shadow: 0 0 0 3px rgba(0,102,204,.15); }
.btn { display: inline-block; width: 100%; padding: .85rem; background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; border: none; border-radius: 6px; font-size: 1rem; font-weight: 600; cursor: pointer; transition: transform .15s ease, box-shadow .15s ease; margin: .5rem 0; }
.btn:hover { transform: translateY(-2px); box-shadow: 0 6px 16px rgba(0,102,204,.35); }
.error { background: #f8d7da; color: #842029; padding: .8rem; border-radius: 6px; margin-bottom: 1rem; display: none; font-size: 0.9rem; text-align: left; }
footer { margin-top: 1.5rem; font-size: .75rem; color: #7d97b3; text-align: center; }
.spinner { display: inline-block; width: 18px; height: 18px; border: 3px solid rgba(255,255,255,.3); border-radius: 50%; border-top-color: #fff; animation: spin .8s ease infinite; vertical-align: middle; margin-right: 8px; }
@keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>
<div class="login-box">
  <img class="logo" src="/logo.png" alt="Brightcare Solar logo">
  <h1>Admin Sign In</h1>
  <p>Enter your credentials to manage projects and inquiries.</p>
  <div id="error" class="error" role="alert"></div>
  <form id="loginForm">
    <div class="input-group">
      <label class="label" for="username">Username</label>
      <input class="input" type="text" id="username" name="username" autocomplete="username" placeholder="Enter username" required>
    </div>
    <div class="input-group">
      <label class="label" for="password">Password</label>
      <input class="input" type="password" id="password" name="password" autocomplete="current-password" placeholder="Enter password" required>
    </div>
    <button class="btn" id="submitBtn" type="submit">Sign In</button>
  </form>
  <footer>Brightcare Solar Power &copy; 2025</footer>
</div>

<script>
const form = document.getElementById('loginForm');
const errorDiv = document.getElementById('error');
const submitBtn = document.getElementById('submitBtn');

form.addEventListener('submit', async e => {
    e.preventDefault();
    errorDiv.style.display = 'none';
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="spinner"></span> Signing in...';

    const formData = new URLSearchParams(new FormData(form));
    try {
        const res = await fetch('/authenticate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: formData
        });
        const data = await res.json();
        if (res.ok && data.success) {
            window.location.href = '/admin.html';
        } else {
            errorDiv.style.display = 'block';
            errorDiv.textContent = data.message || 'Invalid username or password';
            submitBtn.disabled = false;
            submitBtn.textContent = 'Sign In';
        }
    } catch (err) {
        errorDiv.style.display = 'block';
        errorDiv.textContent = 'Connection error. Please try again.';
        submitBtn.disabled = false;
        submitBtn.textContent = 'Sign In';
    }
});
</script>
</body>
</html>`);
});

// Simple in-memory rate limiter for /authenticate (per IP, 5 attempts / 15 min).
const loginAttempts = new Map();
function loginRateLimited(ip) {
    const now = Date.now();
    const entry = loginAttempts.get(ip);
    if (!entry || entry.reset <= now) {
        loginAttempts.set(ip, { count: 0, reset: now + 15 * 60 * 1000 });
        return false;
    }
    return entry.count >= 5;
}
function recordLoginAttempt(ip, ok) {
    const entry = loginAttempts.get(ip);
    if (!entry) return;
    if (ok) { loginAttempts.delete(ip); return; }
    entry.count += 1;
}

// Rate-limit /authenticate to 5 attempts / 15 min per IP
// Using pre-installed express-rate-limit (v8.7.6).
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // limit each IP to 5 login attempts per window
    standardHeaders: true, // Return rate-limit info in `RateLimit-*` headers
    legacyHeaders: false, // Disable the `X-RateLimit-*` headers
    message: { success: false, message: 'Too many attempts. Try again later.' }
});

app.post('/authenticate', loginLimiter, (req, res) => {
    // req.ip is now proxy-aware thanks to app.set('trust proxy', 1)
    const ip = req.ip || 'unknown';

    // Constant-time password comparison to prevent timing attacks
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string' ||
        username.length > 100 || password.length > 100) {
        return res.status(400).json({ success: false, message: 'Invalid username or password' });
    }

    // Compare with timingSafeEqual; convert to Buffer for comparison
    const a = Buffer.from(username, 'utf8');
    const b = Buffer.from(ADMIN_USER, 'utf8');
    const userMatch = crypto.timingSafeEqual(a, b);

    const c = Buffer.from(password, 'utf8');
    const d = Buffer.from(ADMIN_PASS, 'utf8');
    const passMatch = crypto.timingSafeEqual(c, d);

    if (userMatch && passMatch) {
        const token = crypto.randomBytes(32).toString('hex');
        addSession(token);
        res.cookie('admin_auth', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            maxAge: SESSION_TTL,
            sameSite: 'strict'
        });
        return res.json({ success: true });
    }
    return res.status(401).json({ success: false, message: 'Invalid username or password' });
});

// Optional logout
app.post('/logout', (req, res) => {
    const token = req.cookies && req.cookies.admin_auth;
    if (token) removeSession(token);
    res.clearCookie('admin_auth');
    res.json({ ok: true });
});

function requireAuth(req, res, next) {
    const token = req.cookies && req.cookies.admin_auth;
    if (token && hasSession(token)) {
        return next();
    }
    if (req.method === 'GET') {
        return res.redirect('/login');
    }
    return res.status(401).json({ error: 'Unauthorized. Please sign in.' });
}

// Protect the admin page and all admin API/upload routes
// --- Chatbot teachable API ---
app.get('/api/chatbot/qa', (req, res) => {
    db.all('SELECT * FROM chatbot_qa ORDER BY id DESC', [], (err, rows) => {
        if (err) return res.status(500).json({ error: "Internal server error" });
        res.json(rows || []);
    });
});
app.post('/api/chatbot/qa', requireAuth, (req, res) => {
    const { question, answer } = req.body || {};
    if (!question || !answer) return res.status(400).json({ error: 'question and answer required' });
    db.run('INSERT INTO chatbot_qa (question, answer) VALUES (?, ?)', [question, answer], function (err) {
        if (err) return res.status(500).json({ error: "Internal server error" });
        res.json({ id: this.lastID });
    });
});
app.delete('/api/chatbot/qa/:id', requireAuth, (req, res) => {
    db.run('DELETE FROM chatbot_qa WHERE id = ?', [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: "Internal server error" });
        res.json({ ok: true });
    });
});
app.get('/api/chatbot/unanswered', requireAuth, (req, res) => {
    db.all('SELECT * FROM chatbot_unanswered ORDER BY id DESC', [], (err, rows) => {
        if (err) return res.status(500).json({ error: "Internal server error" });
        res.json(rows || []);
    });
});
app.post('/api/chatbot/unanswered', (req, res) => {
    const { question } = req.body || {};
    if (!question) return res.status(400).json({ error: 'question required' });
    db.run('INSERT INTO chatbot_unanswered (question) VALUES (?)', [question], function (err) {
        if (err) return res.status(500).json({ error: "Internal server error" });
        res.json({ id: this.lastID });
    });
});
app.delete('/api/chatbot/unanswered/:id', requireAuth, (req, res) => {
    db.run('DELETE FROM chatbot_unanswered WHERE id = ?', [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: "Internal server error" });
        res.json({ ok: true });
    });
});

// Track page views (public)
app.post('/api/track', (req, res) => {
    const ip = req.ip || 'unknown';
    const vid = ip + '|' + (req.headers['user-agent'] || '');
    const path = (req.body && req.body.path) ? String(req.body.path).slice(0, 200) : '/';
    db.run('INSERT INTO page_views (visitor_id, path) VALUES (?, ?)', [vid, path], () => {});
    res.json({ ok: true });
});
// Admin stats
app.get('/api/stats', requireAuth, (req, res) => {
    const month = req.query.month || new Date().toISOString().slice(0, 7);
    const start = month + '-01';
    const end = month + '-31';
    db.all(`SELECT substr(created_at,1,10) AS day, COUNT(*) AS views, COUNT(DISTINCT visitor_id) AS unique_visitors FROM page_views WHERE created_at >= ? AND created_at <= ? GROUP BY day ORDER BY day`, [start, end + ' 23:59:59'], (err, rows) => {
        if (err) return res.status(500).json({ error: 'internal' });
        const totals = rows.reduce((a, r) => ({ views: a.views + r.views, unique: a.unique + r.unique_visitors }), { views: 0, unique: 0 });
        res.json({ month, days: rows, totals });
    });
});
app.get('/api/stats/export', requireAuth, (req, res) => {
    const month = req.query.month || new Date().toISOString().slice(0, 7);
    const start = month + '-01';
    db.all(`SELECT substr(created_at,1,10) AS day, COUNT(*) AS views, COUNT(DISTINCT visitor_id) AS unique_visitors FROM page_views WHERE created_at >= ? AND created_at <= ? GROUP BY day ORDER BY day`, [start, month + '-31 23:59:59'], (err, rows) => {
        if (err) return res.status(500).send('error');
        let csv = 'Date,Page Views,Unique Visitors\n';
        rows.forEach(r => { csv += `${r.day},${r.views},${r.unique_visitors}\n`; });
        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename="stats-${month}.csv"`);
        res.send(csv);
    });
});
app.get('/admin.html', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

// Create tables
db.run("CREATE TABLE IF NOT EXISTS inquiries (id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, message TEXT, location TEXT, service_type TEXT, monthly_bill TEXT, preferred_date TEXT, status TEXT DEFAULT 'New', created_at DATETIME DEFAULT CURRENT_TIMESTAMP)");
// Backfill columns for older databases
['location','service_type','monthly_bill','preferred_date','status','created_at'].forEach(col => {
    const def = col === 'status' ? "TEXT DEFAULT 'New'" : (col === 'created_at' ? 'DATETIME DEFAULT CURRENT_TIMESTAMP' : 'TEXT');
    db.run("ALTER TABLE inquiries ADD COLUMN " + col + " " + def, () => {});
});
db.run("CREATE TABLE IF NOT EXISTS projects (id INTEGER PRIMARY KEY, title TEXT, description TEXT, image_path TEXT)");
db.run("CREATE TABLE IF NOT EXISTS testimonials (id INTEGER PRIMARY KEY, quote TEXT, author TEXT, location TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)");
db.run("CREATE TABLE IF NOT EXISTS chatbot_qa (id INTEGER PRIMARY KEY, question TEXT, answer TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)");
db.run("CREATE TABLE IF NOT EXISTS page_views (id INTEGER PRIMARY KEY, visitor_id TEXT, path TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)");
db.run("CREATE INDEX IF NOT EXISTS idx_pv_created ON page_views(created_at)");

function escapeHtml(s) {
    return String(s == null ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;')
        .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function cleanup(filePath) {
    try {
        if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch (e) {
        console.error('Cleanup failed:', e);
    }
}

// Multer: images only, max 5 MB
const upload = multer({
    dest: UPLOADS_DIR,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (file.mimetype && file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed'));
        }
    }
});

// Admin Upload Route
app.post('/upload-project', requireAuth, (req, res) => {
    upload.single('projectImage')(req, res, async (uploadErr) => {
        if (uploadErr) {
            console.error('Upload error:', uploadErr);
            return res.status(400).send('Invalid upload: ' + uploadErr.message);
        }
        if (!req.file) {
            return res.status(400).send('No image file received.');
        }

        const { title, description } = req.body || {};
        const inputPath = req.file.path;
        const fileName = `resized-${req.file.filename}.jpg`;
        const outputPath = path.join(UPLOADS_DIR, fileName);
        const dbPath = `/uploads/${fileName}`;

        // Resize image (rotate() respects phone-photo orientation)
        try {
            await sharp(inputPath)
                .rotate()
                .resize({ width: 800, withoutEnlargement: true })
                .jpeg({ quality: 80 })
                .toFile(outputPath);
        } catch (err) {
            console.error(err);
            cleanup(inputPath);
            return res.status(500).send('Error processing image. Please upload a valid image.');
        }

        // Delete original temp upload
        cleanup(inputPath);

        // REVISION-aware: check if a project with this title AND description already exists
        db.get("SELECT * FROM projects WHERE title = ? AND description = ?",
            [title || '', description || ''], (err, existing) => {
            if (err) {
                console.error('DB error checking existing project:', err);
                cleanup(outputPath);
                return res.status(500).send('Database error.');
            }

            if (existing) {
                // --- UPDATE existing project (revision) ---
                const oldPath = existing.image_path;
                db.run("UPDATE projects SET title = ?, description = ?, image_path = ? WHERE id = ?",
                    [title || '', description || '', dbPath, existing.id], (updErr) => {
                        if (updErr) {
                            console.error('Failed to update project:', updErr);
                            cleanup(outputPath);
                            return res.status(500).send('Error updating project.');
                        }
                        // Remove the old image file
                        if (oldPath && oldPath.startsWith('/uploads/')) {
                            const oldFileName = path.basename(oldPath);
                            cleanup(path.join(UPLOADS_DIR, oldFileName));
                        }
                        // Professional confirmation page
                        const esc = (s) => String(s || '')
                            .replace(/&/g, '&amp;').replace(/</g, '&lt;')
                            .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
                        res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Project Updated | Brightcare Solar</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #eef3f9; color: #003366; min-height: 100vh; display: flex; flex-direction: column; }
  header { background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; padding: 0.9rem 1.5rem; display: flex; align-items: center; gap: 0.8rem; box-shadow: 0 2px 10px rgba(0,51,102,.25); }
  header img { height: 42px; width: 42px; border-radius: 50%; border: 2px solid #1e9000; background: #fff; object-fit: cover; }
  header .brand { font-size: 1.25rem; font-weight: 700; letter-spacing: .3px; }
  header .brand small { display: block; font-size: .7rem; font-weight: 400; opacity: .85; letter-spacing: 2px; text-transform: uppercase; }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 2.5rem 1rem; }
  .card { background: #fff; max-width: 520px; width: 100%; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,51,102,.15); padding: 2.5rem 2rem; text-align: center; animation: rise .45s ease both; }
  @keyframes rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
  .check-wrap { width: 84px; height: 84px; margin: 0 auto 1.2rem; }
  .check-wrap circle { stroke-dasharray: 290; stroke-dashoffset: 290; animation: draw .7s ease forwards; }
  .check-wrap path { stroke-dasharray: 60; stroke-dashoffset: 60; animation: draw .45s .55s ease forwards; }
  @keyframes draw { to { stroke-dashoffset: 0; } }
  h1 { font-size: 1.6rem; margin-bottom: .5rem; }
  .sub { color: #4a6b8a; margin-bottom: 1.6rem; line-height: 1.5; }
  .preview { border: 1px solid #dbe7f3; border-radius: 12px; overflow: hidden; text-align: left; margin-bottom: 1.8rem; }
  .preview img { width: 100%; height: 220px; object-fit: cover; display: block; }
  .preview .meta { padding: .9rem 1.1rem; }
  .preview .meta strong { display: block; font-size: 1.05rem; margin-bottom: .25rem; }
  .preview .meta p { color: #4a6b8a; font-size: .92rem; line-height: 1.45; }
  .badge { display: inline-block; background: #e8f6e3; color: #1e9000; font-size: .75rem; font-weight: 700; padding: .2rem .6rem; border-radius: 999px; margin-bottom: .5rem; text-transform: uppercase; letter-spacing: .5px; }
  .actions { display: flex; gap: .8rem; justify-content: center; flex-wrap: wrap; }
  .btn { text-decoration: none; font-weight: 600; padding: .8rem 1.6rem; border-radius: 999px; transition: transform .15s ease, box-shadow .15s ease; }
  .btn:hover { transform: translateY(-2px); }
  .btn-primary { background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; box-shadow: 0 6px 16px rgba(0,51,102,.35); }
  .btn-outline { color: #003366; border: 2px solid #0066cc; }
  footer { text-align: center; color: #7d97b3; font-size: .82rem; padding: 1.2rem; }
</style>
</head>
<body>
<header>
  <img src="/logo.png" alt="Brightcare Solar logo">
  <div class="brand">Brightcare Solar<small>Powering a brighter tomorrow</small></div>
</header>
<main>
  <div class="card">
    <div class="check-wrap">
      <svg viewBox="0 0 100 100" fill="none">
        <circle cx="50" cy="50" r="46" stroke="#1e9000" stroke-width="5"/>
        <path d="M32 51 L45 64 L69 38" stroke="#1e9000" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <h1>Project Updated Successfully!</h1>
    <p class="sub">Your project revision has been saved.</p>
    <div class="preview">
      <img src="${esc(dbPath)}" alt="Uploaded project photo">
      <div class="meta">
        <span class="badge">Now Live</span>
        <strong>${esc(title) || 'Untitled Project'}</strong>
        <p>${esc(description) || 'No description provided.'}</p>
      </div>
    </div>
    <div class="actions">
      <a class="btn btn-primary" href="/">View Website</a>
      <a class="btn btn-outline" href="/admin.html">Back to Admin</a>
    </div>
  </div>
</main>
<footer>&copy; 2025 Brightcare Solar Power. All rights reserved.</footer>
<script>try { localStorage.setItem('projects-updated', Date.now().toString()); } catch (e) {}</script>
</body>
</html>`);
                    });
            } else {
                // --- NEW project (no existing match) ---
                db.run("INSERT INTO projects (title, description, image_path) VALUES (?, ?, ?)",
                    [title || '', description || '', dbPath], (err) => {
                        if (err) {
                            console.error('Failed to save project:', err);
                            cleanup(outputPath);
                            return res.status(500).send('Error saving project.');
                        }
                        const esc = (s) => String(s || '')
                            .replace(/&/g, '&amp;').replace(/</g, '&lt;')
                            .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
                        res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Project Uploaded | Brightcare Solar</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #eef3f9; color: #003366; min-height: 100vh; display: flex; flex-direction: column; }
  header { background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; padding: 0.9rem 1.5rem; display: flex; align-items: center; gap: 0.8rem; box-shadow: 0 2px 10px rgba(0,51,102,.25); }
  header img { height: 42px; width: 42px; border-radius: 50%; border: 2px solid #1e9000; background: #fff; object-fit: cover; }
  header .brand { font-size: 1.25rem; font-weight: 700; letter-spacing: .3px; }
  header .brand small { display: block; font-size: .7rem; font-weight: 400; opacity: .85; letter-spacing: 2px; text-transform: uppercase; }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 2.5rem 1rem; }
  .card { background: #fff; max-width: 520px; width: 100%; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,51,102,.15); padding: 2.5rem 2rem; text-align: center; animation: rise .45s ease both; }
  @keyframes rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
  .check-wrap { width: 84px; height: 84px; margin: 0 auto 1.2rem; }
  .check-wrap circle { stroke-dasharray: 290; stroke-dashoffset: 290; animation: draw .7s ease forwards; }
  .check-wrap path { stroke-dasharray: 60; stroke-dashoffset: 60; animation: draw .45s .55s ease forwards; }
  @keyframes draw { to { stroke-dashoffset: 0; } }
  h1 { font-size: 1.6rem; margin-bottom: .5rem; }
  .sub { color: #4a6b8a; margin-bottom: 1.6rem; line-height: 1.5; }
  .preview { border: 1px solid #dbe7f3; border-radius: 12px; overflow: hidden; text-align: left; margin-bottom: 1.8rem; }
  .preview img { width: 100%; height: 220px; object-fit: cover; display: block; }
  .preview .meta { padding: .9rem 1.1rem; }
  .preview .meta strong { display: block; font-size: 1.05rem; margin-bottom: .25rem; }
  .preview .meta p { color: #4a6b8a; font-size: .92rem; line-height: 1.45; }
  .badge { display: inline-block; background: #e8f6e3; color: #1e9000; font-size: .75rem; font-weight: 700; padding: .2rem .6rem; border-radius: 999px; margin-bottom: .5rem; text-transform: uppercase; letter-spacing: .5px; }
  .actions { display: flex; gap: .8rem; justify-content: center; flex-wrap: wrap; }
  .btn { text-decoration: none; font-weight: 600; padding: .8rem 1.6rem; border-radius: 999px; transition: transform .15s ease, box-shadow .15s ease; }
  .btn:hover { transform: translateY(-2px); }
  .btn-primary { background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; box-shadow: 0 6px 16px rgba(0,51,102,.35); }
  .btn-outline { color: #003366; border: 2px solid #0066cc; }
  footer { text-align: center; color: #7d97b3; font-size: .82rem; padding: 1.2rem; }
</style>
</head>
<body>
<header>
  <img src="/logo.png" alt="Brightcare Solar logo">
  <div class="brand">Brightcare Solar<small>Powering a brighter tomorrow</small></div>
</header>
<main>
  <div class="card">
    <div class="check-wrap">
      <svg viewBox="0 0 100 100" fill="none">
        <circle cx="50" cy="50" r="46" stroke="#1e9000" stroke-width="5"/>
        <path d="M32 51 L45 64 L69 38" stroke="#1e9000" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <h1>Project Uploaded Successfully!</h1>
    <p class="sub">Your project is now live in the gallery on the Brightcare Solar website.</p>
    <div class="preview">
      <img src="${esc(dbPath)}" alt="Uploaded project photo">
      <div class="meta">
        <span class="badge">Now Live</span>
        <strong>${esc(title) || 'Untitled Project'}</strong>
        <p>${esc(description) || 'No description provided.'}</p>
      </div>
    </div>
    <div class="actions">
      <a class="btn btn-primary" href="/">View Website</a>
      <a class="btn btn-outline" href="/admin.html">Back to Admin</a>
    </div>
  </div>
</main>
<footer>&copy; 2025 Brightcare Solar Power. All rights reserved.</footer>
<script>try { localStorage.setItem('projects-updated', Date.now().toString()); } catch (e) {}</script>
</body>
</html>`);
                    });
            }
        });
    });
});

// Route to get projects for homepage (newest first)
app.get('/projects', (req, res) => {
    db.all("SELECT * FROM projects ORDER BY id DESC", [], (err, rows) => {
        if (err) return res.status(500).send("Internal server error.");
        res.json(rows);
    });
});

// Admin only: list all contact-form inquiries (newest first)
app.get('/api/inquiries', requireAuth, (req, res) => {
    db.all("SELECT * FROM inquiries ORDER BY id DESC", [], (err, rows) => {
        if (err) return res.status(500).json({ error: "Internal server error." });
        res.json(rows);
    });
});

// Admin only: delete a project (and its image file)
app.delete('/projects/:id', requireAuth, (req, res) => {
    const id = req.params.id;
    db.get("SELECT image_path FROM projects WHERE id = ?", [id], (err, row) => {
        if (err) return res.status(500).json({ error: "Internal server error." });
        if (!row) return res.status(404).json({ error: 'Project not found' });

        db.run("DELETE FROM projects WHERE id = ?", [id], (delErr) => {
            if (delErr) return res.status(500).json({ error: delErr.message });

            // Remove the image file from disk (/uploads/<file>)
            if (row.image_path && row.image_path.startsWith('/uploads/')) {
                const fileName = path.basename(row.image_path);
                cleanup(path.join(UPLOADS_DIR, fileName));
            }
            res.json({ ok: true });
        });
    });
});

// Admin only: update project title/description and optionally replace the photo
app.put('/projects/:id', requireAuth, (req, res) => {
    upload.single('projectImage')(req, res, async (uploadErr) => {
        if (uploadErr) {
            console.error('Upload error:', uploadErr);
            return res.status(400).send('Invalid upload: ' + uploadErr.message);
        }

        const { title, description } = req.body || {};
        db.get("SELECT image_path FROM projects WHERE id = ?", [req.params.id], (err, row) => {
            if (err) return res.status(500).json({ error: "Internal server error." });
            if (!row) return res.status(404).json({ error: 'Project not found' });

            const oldPath = row.image_path;
            let newDbPath = null;
            let newOutputPath = null;

            (async () => {
                if (req.file) {
                    const inputPath = req.file.path;
                    const fileName = `resized-${req.file.filename}.jpg`;
                    newOutputPath = path.join(UPLOADS_DIR, fileName);
                    newDbPath = `/uploads/${fileName}`;
                    try {
                        await sharp(inputPath)
                            .rotate()
                            .resize({ width: 800, withoutEnlargement: true })
                            .jpeg({ quality: 80 })
                            .toFile(newOutputPath);
                    } catch (e) {
                        console.error(e);
                        cleanup(inputPath);
                        cleanup(newOutputPath);
                        return res.status(500).send('Error processing image. Please upload a valid image.');
                    }
                    cleanup(inputPath);
                }

                db.run("UPDATE projects SET title = ?, description = ?, image_path = COALESCE(?, image_path) WHERE id = ?",
                    [title || '', description || '', newDbPath, req.params.id], function (updErr) {
                        if (updErr) {
                            console.error('Failed to update project:', updErr);
                            if (newOutputPath) cleanup(newOutputPath);
                            return res.status(500).json({ error: updErr.message });
                        }
                        if (this.changes === 0) {
                            if (newOutputPath) cleanup(newOutputPath);
                            return res.status(404).json({ error: 'Project not found' });
                        }
                        // remove the old image file if a new one replaced it
                        if (newDbPath && oldPath && oldPath.startsWith('/uploads/')) {
                            cleanup(path.join(UPLOADS_DIR, path.basename(oldPath)));
                        }
                        res.json({ ok: true });
                    });
            })();
        });
    });
});

// Admin only: update an inquiry
app.put('/inquiries/:id', requireAuth, (req, res) => {
    const { name, email, phone, message, location, service_type, preferred_date, status } = req.body || {};
    db.run("UPDATE inquiries SET name = ?, email = ?, phone = ?, message = ?, location = ?, service_type = ?, preferred_date = ?, status = ? WHERE id = ?",
        [name || '', email || '', phone || '', message || '', location || '', service_type || '', preferred_date || '', status || 'New', req.params.id], function (err) {
            if (err) return res.status(500).json({ error: "Internal server error." });
            if (this.changes === 0) return res.status(404).json({ error: 'Inquiry not found' });
            res.json({ ok: true });
        });
});

// Admin only: CSV export of inquiries
app.get('/api/inquiries/export', requireAuth, (req, res) => {
    db.all("SELECT * FROM inquiries ORDER BY id DESC", [], (err, rows) => {
        if (err) return res.status(500).send("Internal server error.");
        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', 'attachment; filename="inquiries.csv"');
        const header = ['id','name','email','phone','message','location','service_type','preferred_date','status','created_at'];
        let csv = header.join(',') + '\n';
        (rows || []).forEach(r => {
            csv += header.map(h => {
                const val = r[h] == null ? '' : String(r[h]);
                return '"' + val.replace(/"/g, '""') + '"';
            }).join(',') + '\n';
        });
        res.send(csv);
    });
});

// --- Testimonials API ---
// Public: list testimonials (newest first)
app.get('/api/testimonials', (req, res) => {
    db.all("SELECT * FROM testimonials ORDER BY id DESC", [], (err, rows) => {
        if (err) return res.status(500).json({ error: "Internal server error." });
        res.json(rows || []);
    });
});

// Admin: create testimonial
app.post('/api/testimonials', requireAuth, (req, res) => {
    const { quote, author, location } = req.body || {};
    if (!quote || !quote.trim()) return res.status(400).json({ error: 'Quote is required' });
    db.run("INSERT INTO testimonials (quote, author, location) VALUES (?, ?, ?)",
        [quote.trim(), (author || '').trim(), (location || '').trim()], function (err) {
            if (err) return res.status(500).json({ error: "Internal server error." });
            res.json({ id: this.lastID, ok: true });
        });
});

// Admin: update testimonial
app.put('/api/testimonials/:id', requireAuth, (req, res) => {
    const { quote, author, location } = req.body || {};
    if (!quote || !quote.trim()) return res.status(400).json({ error: 'Quote is required' });
    db.run("UPDATE testimonials SET quote = ?, author = ?, location = ? WHERE id = ?",
        [quote.trim(), (author || '').trim(), (location || '').trim(), req.params.id], function (err) {
            if (err) return res.status(500).json({ error: "Internal server error." });
            if (this.changes === 0) return res.status(404).json({ error: 'Not found' });
            res.json({ ok: true });
        });
});

// Admin: delete testimonial
app.delete('/api/testimonials/:id', requireAuth, (req, res) => {
    db.run("DELETE FROM testimonials WHERE id = ?", [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: "Internal server error." });
        if (this.changes === 0) return res.status(404).json({ error: 'Not found' });
        res.json({ ok: true });
    });
});

// Admin only: delete an inquiry
app.delete('/inquiries/:id', requireAuth, (req, res) => {
    db.run("DELETE FROM inquiries WHERE id = ?", [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: "Internal server error." });
        if (this.changes === 0) return res.status(404).json({ error: 'Inquiry not found' });
        res.json({ ok: true });
    });
});

// Configure Nodemailer — OPTIONAL.
// Set MAIL_USER and MAIL_PASS (a Gmail App Password) in environment variables.
// Previously these were hardcoded placeholders ("YOUR_EMAIL@gmail.com"), so
// every contact-form email failed and the visitor saw an error even though
// the inquiry had been saved. Now: if mail isn't configured, the inquiry is
// still saved to the database and the visitor sees the success message.
const MAIL_USER = process.env.MAIL_USER || process.env.GMAIL_USER;
const MAIL_PASS = process.env.MAIL_PASS || process.env.GMAIL_PASS;
const MAIL_TO = process.env.MAIL_TO || 'brightcaresolarpower@gmail.com';

let transporter = null;
if (MAIL_USER && MAIL_PASS) {
    transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: {
            user: MAIL_USER,
            pass: MAIL_PASS
        }
    });
} else {
    console.warn('Email not configured (set MAIL_USER and MAIL_PASS) — inquiries will be saved to the database only.');
}

app.post('/submit-form', (req, res) => {
    const { name, email, phone, message, location, service_type, preferred_date } = req.body || {};

    if (!name || !email || !phone || !message) {
        return res.status(400).send('All fields are required.');
    }

    db.run("INSERT INTO inquiries (name, email, phone, message, location, service_type, preferred_date) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [name, email, phone, message, location || '', service_type || '', preferred_date || ''], (err) => {
        if (err) {
            console.error(err);
            return res.status(500).send("Error saving to database.");
        }

        const successHtml = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Message Received | Brightcare Solar</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #eef3f9; color: #003366; min-height: 100vh; display: flex; flex-direction: column; }
  header { background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; padding: 0.9rem 1.5rem; display: flex; align-items: center; gap: 0.8rem; box-shadow: 0 2px 10px rgba(0,51,102,.25); }
  header img { height: 42px; width: 42px; border-radius: 50%; border: 2px solid #1e9000; background: #fff; object-fit: cover; }
  header .brand { font-size: 1.25rem; font-weight: 700; letter-spacing: .3px; }
  header .brand small { display: block; font-size: .7rem; font-weight: 400; opacity: .85; letter-spacing: 2px; text-transform: uppercase; }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 2.5rem 1rem; }
  .card { background: #fff; max-width: 520px; width: 100%; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,51,102,.15); padding: 2.5rem 2rem; text-align: center; animation: rise .45s ease both; }
  @keyframes rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
  .check-wrap { width: 84px; height: 84px; margin: 0 auto 1.2rem; }
  .check-wrap circle { stroke-dasharray: 290; stroke-dashoffset: 290; animation: draw .7s ease forwards; }
  .check-wrap path { stroke-dasharray: 60; stroke-dashoffset: 60; animation: draw .45s .55s ease forwards; }
  @keyframes draw { to { stroke-dashoffset: 0; } }
  h1 { font-size: 1.6rem; margin-bottom: .5rem; }
  .sub { color: #4a6b8a; margin-bottom: 1.6rem; line-height: 1.5; }
  .summary { border: 1px solid #dbe7f3; border-radius: 12px; padding: 1rem 1.2rem; text-align: left; margin-bottom: 1.8rem; background: #f7fafd; }
  .summary .row { display: flex; gap: .6rem; margin-bottom: .55rem; }
  .summary .row:last-child { margin-bottom: 0; }
  .summary .label { color: #7d97b3; font-size: .82rem; font-weight: 600; text-transform: uppercase; letter-spacing: .4px; min-width: 72px; }
  .summary .value { color: #003366; font-size: .95rem; word-break: break-word; }
  .badge { display: inline-block; background: #e8f6e3; color: #1e9000; font-size: .75rem; font-weight: 700; padding: .2rem .6rem; border-radius: 999px; margin-bottom: .9rem; text-transform: uppercase; letter-spacing: .5px; }
  .actions { display: flex; gap: .8rem; justify-content: center; flex-wrap: wrap; }
  .btn { text-decoration: none; font-weight: 600; padding: .8rem 1.6rem; border-radius: 999px; transition: transform .15s ease, box-shadow .15s ease; }
  .btn:hover { transform: translateY(-2px); }
  .btn-primary { background: linear-gradient(135deg, #003366 0%, #0066cc 100%); color: #fff; box-shadow: 0 6px 16px rgba(0,102,204,.35); }
  .btn-outline { color: #003366; border: 2px solid #0066cc; }
  footer { text-align: center; color: #7d97b3; font-size: .82rem; padding: 1.2rem; }
</style>
</head>
<body>
<header>
  <img src="/logo.png" alt="Brightcare Solar logo">
  <div class="brand">Brightcare Solar<small>Powering a brighter tomorrow</small></div>
</header>
<main>
  <div class="card">
    <div class="check-wrap">
      <svg viewBox="0 0 100 100" fill="none">
        <circle cx="50" cy="50" r="46" stroke="#1e9000" stroke-width="5"/>
        <path d="M32 51 L45 64 L69 38" stroke="#1e9000" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <span class="badge">Message Received</span>
    <h1>Thank You, ${escapeHtml(name)}!</h1>
    <p class="sub">We've received your inquiry and our team will get back to you within 24 hours.</p>
    <div class="summary">
      <div class="row"><span class="label">Name</span><span class="value">${escapeHtml(name)}</span></div>
      <div class="row"><span class="label">Email</span><span class="value">${escapeHtml(email)}</span></div>
      <div class="row"><span class="label">Phone</span><span class="value">${escapeHtml(phone)}</span></div>
      <div class="row"><span class="label">Message</span><span class="value">${escapeHtml(message)}</span></div>
    </div>
    <div class="actions">
      <a class="btn btn-primary" href="/">Back to Home</a>
      <a class="btn btn-outline" href="/#services">View Services</a>
    </div>
  </div>
</main>
<footer>&copy; 2025 Brightcare Solar Power. All rights reserved.</footer>
</body>
</html>`;

        // Inquiry is already saved — respond immediately, send email in background
        res.send(successHtml);
        if (transporter) {
            const mailOptions = {
                from: MAIL_USER,
                to: MAIL_TO,
                subject: 'New Brightcare Solar Inquiry',
                text: `Name: ${name.replace(/[\r\n]/g, ' ')}\nEmail: ${email.replace(/[\r\n]/g, ' ')}\nPhone: ${phone.replace(/[\r\n]/g, ' ')}\nLocation: ${(location || '').replace(/[\r\n]/g, ' ')}\nService Needed: ${(service_type || '').replace(/[\r\n]/g, ' ')}\nPreferred Date: ${(preferred_date || '').replace(/[\r\n]/g, ' ')}\nMessage: ${(message || '').replace(/[\r\n]/g, ' ')}`
            };
            // Header-injection guard: sanitize mail body fields
        const safe = (s) => String(s || '').replace(/[\r\n]/g, ' ');

        transporter.sendMail(mailOptions, (error) => {
                if (error) console.error('Email FAILED (inquiry already saved to DB):', error.code || error.message || error);
            });
        }
    });
});

app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));
