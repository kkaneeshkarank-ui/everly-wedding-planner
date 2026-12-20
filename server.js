const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const app = express();
const port = Number(process.env.PORT || 3000);
const dataDir = path.join(__dirname, 'data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(path.join(dataDir, 'accounts.sqlite'));
db.exec(`PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, sess TEXT NOT NULL, expire INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_expire_idx ON sessions(expire);`);

class SQLiteSessionStore extends session.Store {
  get(sid, cb) { try { const row = db.prepare('SELECT sess, expire FROM sessions WHERE sid=?').get(sid); if (!row || row.expire <= Date.now()) { if (row) this.destroy(sid, () => {}); return cb(null, null); } cb(null, JSON.parse(row.sess)); } catch (e) { cb(e); } }
  set(sid, sess, cb = () => {}) { try { const expires = sess.cookie?.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + 86400000; db.prepare('INSERT INTO sessions VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess, expire=excluded.expire').run(sid, JSON.stringify(sess), expires); cb(null); } catch (e) { cb(e); } }
  destroy(sid, cb = () => {}) { try { db.prepare('DELETE FROM sessions WHERE sid=?').run(sid); cb(null); } catch (e) { cb(e); } }
  touch(sid, sess, cb = () => {}) { this.set(sid, sess, cb); }
}
const users = {
  byId: id => db.prepare('SELECT id,name,email FROM users WHERE id=?').get(id),
  byEmail: email => db.prepare('SELECT id,name,email,password_hash FROM users WHERE email=?').get(email),
  create: (name,email,hash) => db.prepare('INSERT INTO users (name,email,password_hash) VALUES (?,?,?)').run(name,email,hash)
};
const secretPath = path.join(dataDir, 'session-secret');
const sessionSecret = process.env.SESSION_SECRET || (() => { if (fs.existsSync(secretPath)) return fs.readFileSync(secretPath, 'utf8'); const s = crypto.randomBytes(48).toString('hex'); fs.writeFileSync(secretPath, s, { mode: 0o600, flag: 'wx' }); return s; })();
app.disable('x-powered-by');
app.use(express.json({ limit: '12kb' }));
app.use(session({ name: 'everly.sid', secret: sessionSecret, resave: false, saveUninitialized: false, store: new SQLiteSessionStore(), cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 14 * 86400000 } }));
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Please wait a little and try again.' } });
const emailOf = value => String(value || '').trim().toLowerCase();
const validEmail = email => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
const userView = user => ({ id: user.id, name: user.name, email: user.email });

app.get('/api/auth/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ authenticated: false });
  const user = users.byId(req.session.userId);
  if (!user) { req.session.destroy(() => {}); return res.status(401).json({ authenticated: false }); }
  res.json({ authenticated: true, user: userView(user) });
});
app.post('/api/auth/register', limiter, async (req, res) => {
  const name = String(req.body.name || '').trim(), email = emailOf(req.body.email), password = String(req.body.password || '');
  if (!name || name.length > 80) return res.status(400).json({ error: 'Enter a name up to 80 characters.' });
  if (!validEmail(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error: 'Use a password between 10 and 128 characters.' });
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = users.create(name, email, hash), id = Number(result.lastInsertRowid);
    req.session.regenerate(err => { if (err) return res.status(500).json({ error: 'Could not start your session.' }); req.session.userId = id; req.session.save(saveErr => saveErr ? res.status(500).json({ error: 'Could not start your session.' }) : res.status(201).json({ user: { id, name, email } })); });
  } catch (err) { if (String(err.code).includes('CONSTRAINT')) return res.status(409).json({ error: 'An account with that email already exists.' }); res.status(500).json({ error: 'Could not create your account.' }); }
});
app.post('/api/auth/login', limiter, async (req, res) => {
  const email = emailOf(req.body.email), password = String(req.body.password || '');
  try {
    const user = users.byEmail(email), matches = user && password.length <= 128 && await bcrypt.compare(password, user.password_hash);
    if (!matches) return res.status(401).json({ error: 'Email or password didn’t match.' });
    req.session.regenerate(err => { if (err) return res.status(500).json({ error: 'Could not start your session.' }); req.session.userId = user.id; req.session.save(saveErr => saveErr ? res.status(500).json({ error: 'Could not start your session.' }) : res.json({ user: userView(user) })); });
  } catch { res.status(500).json({ error: 'Could not sign in right now.' }); }
});
app.post('/api/auth/logout', (req, res) => req.session.destroy(err => { res.clearCookie('everly.sid', { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' }); res.status(err ? 500 : 204).end(); }));
app.use(express.static(__dirname, { index: 'index.html' }));
app.listen(port, () => console.log(`Everly is ready at http://localhost:${port}`));
