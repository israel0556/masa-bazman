'use strict';
/* מסע בזמן — שרת: מוזיאון היסטורי אינטראקטיבי בעברית.
   תקופות נשמרות במסד (טבלאות mz_), ניהול מוגן בסיסמה שהמנהל קובע בכניסה ראשונה. */
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const now = () => new Date().toISOString();
const clean = (v, max = 20000) => String(v == null ? '' : v).slice(0, max);

/* ---------- סיסמת מנהל + טוקן ---------- */
async function getSetting(key) {
  const r = await db.one('SELECT value FROM mz_settings WHERE key=?', [key]);
  return r ? r.value : null;
}
async function setSetting(key, value) {
  const exists = await db.one('SELECT key FROM mz_settings WHERE key=?', [key]);
  if (exists) await db.q('UPDATE mz_settings SET value=?, updated_at=? WHERE key=?', [value, now(), key]);
  else await db.q('INSERT INTO mz_settings (key,value,updated_at) VALUES (?,?,?)', [key, value, now()]);
}
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
async function authSecret() {
  if (process.env.AUTH_SECRET) return process.env.AUTH_SECRET;
  let s = await getSetting('auth_secret');
  if (!s) { s = crypto.randomBytes(32).toString('hex'); await setSetting('auth_secret', s); }
  return s;
}
async function makeToken() {
  const secret = await authSecret();
  const payload = Buffer.from(JSON.stringify({ role: 'admin', exp: Date.now() + 12 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return payload + '.' + sig;
}
async function checkToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return false;
  const [payload, sig] = token.split('.');
  const secret = await authSecret();
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.role === 'admin' && data.exp > Date.now();
  } catch { return false; }
}
async function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'] || '';
  if (!(await checkToken(token))) return res.status(403).json({ ok: false, error: 'נדרשת פתיחת ניהול בסיסמה' });
  next();
}
// הגבלת ניסיונות פתיחה
const attempts = new Map();
function tooManyAttempts(ip) {
  const a = attempts.get(ip);
  return a && a.count >= 8 && Date.now() - a.first < 15 * 60 * 1000;
}
function noteAttempt(ip, ok) {
  if (ok) { attempts.delete(ip); return; }
  const a = attempts.get(ip);
  if (!a || Date.now() - a.first > 15 * 60 * 1000) attempts.set(ip, { count: 1, first: Date.now() });
  else a.count++;
}

/* ---------- תקופות ---------- */
function sanitizeEra(input, fallbackId) {
  const arr = (v, fn) => (Array.isArray(v) ? v.slice(0, 60).map(fn).filter(Boolean) : []);
  const era = {
    id: clean(input.id || fallbackId, 80).replace(/[^\w\-]/g, '-') || fallbackId,
    slug: clean(input.slug || input.id || fallbackId, 80),
    title: clean(input.title, 200),
    years: clean(input.years, 200),
    kind: clean(input.kind, 60) || 'היסטוריה',
    color: /^#[0-9a-fA-F]{6}$/.test(input.color || '') ? input.color : '#d4af37',
    motif: clean(input.motif, 40) || 'star',
    story: clean(input.story, 8000),
    discover: clean(input.discover, 8000),
    cultures: arr(input.cultures, v => clean(v, 200) || null),
    sources: arr(input.sources, v => clean(v, 300) || null),
    events: arr(input.events, e => e && e.title ? { year: clean(e.year, 120), title: clean(e.title, 200), desc: clean(e.desc, 1000) } : null),
    figures: arr(input.figures, f => f && f.name ? { name: clean(f.name, 200), desc: clean(f.desc, 1000) } : null),
    wars: arr(input.wars, w => w && w.title ? { title: clean(w.title, 200), desc: clean(w.desc, 1000) } : null),
    places: arr(input.places, p => p && p.name ? { name: clean(p.name, 200), lat: Number(p.lat) || 0, lon: Number(p.lon) || 0 } : null),
    media: arr(input.media, m => m && m.url ? { type: m.type === 'video' ? 'video' : 'image', url: clean(m.url, 2000), caption: clean(m.caption, 300) } : null),
  };
  return era;
}
async function listEras() {
  const rows = await db.q('SELECT id,sort,data FROM mz_eras ORDER BY sort ASC');
  return rows.map((r, i) => {
    const era = JSON.parse(r.data);
    era.id = r.id;
    era.sortOrder = i + 1;
    return era;
  });
}

app.get('/api/health', async (req, res) => {
  try {
    const row = await db.one('SELECT COUNT(*) AS c FROM mz_eras');
    res.json({ ok: true, db: true, mode: db.mode, eras: Number(row.c) });
  } catch (e) { res.status(500).json({ ok: false, db: false, error: String(e.message) }); }
});
app.get('/api/eras', async (req, res) => {
  try { res.json({ ok: true, eras: await listEras() }); }
  catch (e) { res.status(500).json({ ok: false, error: String(e.message) }); }
});

/* ---------- ניהול ---------- */
app.get('/api/admin/status', async (req, res) => {
  const pass = await getSetting('admin_pass');
  res.json({ ok: true, hasPassword: !!pass });
});
app.post('/api/admin/setup', async (req, res) => {
  const existing = await getSetting('admin_pass');
  if (existing) return res.status(409).json({ ok: false, error: 'סיסמת מנהל כבר נקבעה' });
  const password = String(req.body.password || '');
  if (password.length < 6) return res.status(400).json({ ok: false, error: 'הסיסמה חייבת להיות לפחות 6 תווים' });
  const salt = crypto.randomBytes(16).toString('hex');
  await setSetting('admin_pass', salt + ':' + hashPassword(password, salt));
  res.json({ ok: true, token: await makeToken() });
});
app.post('/api/admin/unlock', async (req, res) => {
  const ip = req.ip || 'unknown';
  if (tooManyAttempts(ip)) return res.status(429).json({ ok: false, error: 'יותר מדי ניסיונות. נסו שוב בעוד 15 דקות' });
  const stored = await getSetting('admin_pass');
  if (!stored) return res.status(409).json({ ok: false, error: 'עדיין לא נקבעה סיסמת מנהל' });
  const [salt, hash] = stored.split(':');
  const given = hashPassword(String(req.body.password || ''), salt);
  const ok = given.length === hash.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(hash));
  noteAttempt(ip, ok);
  if (!ok) return res.status(401).json({ ok: false, error: 'סיסמה שגויה' });
  res.json({ ok: true, token: await makeToken() });
});
app.post('/api/admin/password', requireAdmin, async (req, res) => {
  const stored = await getSetting('admin_pass');
  const [salt, hash] = stored.split(':');
  const given = hashPassword(String(req.body.current || ''), salt);
  if (!(given.length === hash.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(hash))))
    return res.status(401).json({ ok: false, error: 'הסיסמה הנוכחית שגויה' });
  const next = String(req.body.next || '');
  if (next.length < 6) return res.status(400).json({ ok: false, error: 'הסיסמה החדשה חייבת להיות לפחות 6 תווים' });
  const newSalt = crypto.randomBytes(16).toString('hex');
  await setSetting('admin_pass', newSalt + ':' + hashPassword(next, newSalt));
  res.json({ ok: true });
});

app.post('/api/admin/eras', requireAdmin, async (req, res) => {
  const era = sanitizeEra(req.body || {}, 'era-' + crypto.randomBytes(4).toString('hex'));
  if (!era.title) return res.status(400).json({ ok: false, error: 'חסר שם תקופה' });
  const exists = await db.one('SELECT id FROM mz_eras WHERE id=?', [era.id]);
  if (exists) era.id = era.id + '-' + crypto.randomBytes(2).toString('hex');
  const row = await db.one('SELECT COALESCE(MAX(sort),0) AS m FROM mz_eras');
  await db.q('INSERT INTO mz_eras (id,sort,data,updated_at) VALUES (?,?,?,?)',
    [era.id, Number(row.m) + 1, JSON.stringify(era), now()]);
  res.json({ ok: true, era, eras: await listEras() });
});
app.put('/api/admin/eras/:id', requireAdmin, async (req, res) => {
  const existing = await db.one('SELECT id FROM mz_eras WHERE id=?', [req.params.id]);
  if (!existing) return res.status(404).json({ ok: false, error: 'התקופה לא נמצאה' });
  const era = sanitizeEra({ ...(req.body || {}), id: req.params.id }, req.params.id);
  if (!era.title) return res.status(400).json({ ok: false, error: 'חסר שם תקופה' });
  await db.q('UPDATE mz_eras SET data=?, updated_at=? WHERE id=?', [JSON.stringify(era), now(), req.params.id]);
  res.json({ ok: true, era, eras: await listEras() });
});
app.delete('/api/admin/eras/:id', requireAdmin, async (req, res) => {
  const existing = await db.one('SELECT id FROM mz_eras WHERE id=?', [req.params.id]);
  if (!existing) return res.status(404).json({ ok: false, error: 'התקופה לא נמצאה' });
  await db.q('DELETE FROM mz_eras WHERE id=?', [req.params.id]);
  res.json({ ok: true, eras: await listEras() });
});
app.post('/api/admin/reorder', requireAdmin, async (req, res) => {
  const ids = Array.isArray(req.body.ids) ? req.body.ids.map(String) : [];
  const rows = await db.q('SELECT id FROM mz_eras ORDER BY sort ASC');
  const known = new Set(rows.map(r => r.id));
  const ordered = ids.filter(id => known.has(id));
  for (const r of rows) if (!ordered.includes(r.id)) ordered.push(r.id);
  for (let i = 0; i < ordered.length; i++)
    await db.q('UPDATE mz_eras SET sort=? WHERE id=?', [i + 1, ordered[i]]);
  res.json({ ok: true, eras: await listEras() });
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ ok: false, error: 'לא נמצא' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
db.init().then(() => {
  app.listen(PORT, () => console.log('מסע בזמן חי על פורט ' + PORT + ' (' + db.mode + ')'));
}).catch(e => { console.error('שגיאת מסד:', e); process.exit(1); });
