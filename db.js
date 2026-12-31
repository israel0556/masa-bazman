'use strict';
/* מסע בזמן — שכבת מסד: Postgres (DATABASE_URL, למשל Neon) או SQLite מקומי לבדיקות.
   כל הטבלאות בקידומת mz_ בלבד. */
const fs = require('fs');
const path = require('path');
let mode, pool = null, sqlite = null;
if (process.env.DATABASE_URL) {
  mode = 'postgres';
  const { Pool } = require('pg');
  const url = process.env.DATABASE_URL;
  pool = new Pool({ connectionString: url, ssl: /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } });
} else {
  mode = 'sqlite';
  const { DatabaseSync } = require('node:sqlite');
  const file = process.env.DATABASE_PATH || path.join(__dirname, 'data', 'masa-bazman.db');
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  sqlite = new DatabaseSync(file);
  sqlite.exec('PRAGMA journal_mode=WAL;');
}
async function q(sql, params = []) {
  if (mode === 'postgres') {
    let i = 0;
    const res = await pool.query(sql.replace(/\?/g, () => '$' + (++i)), params);
    return res.rows;
  }
  const stmt = sqlite.prepare(sql);
  if (/^\s*(select|pragma)/i.test(sql)) return stmt.all(...params);
  stmt.run(...params);
  return [];
}
async function one(sql, params = []) { const r = await q(sql, params); return r[0] || null; }

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS mz_eras (
     id TEXT PRIMARY KEY, sort INTEGER NOT NULL DEFAULT 0,
     data TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT '')`,
  `CREATE TABLE IF NOT EXISTS mz_settings (
     key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')`,
];
async function init() {
  for (const s of SCHEMA) await q(s);
  // זריעת 29 התקופות מ-seed.json אם הטבלה ריקה
  const row = await one('SELECT COUNT(*) AS c FROM mz_eras');
  if (!row || Number(row.c) === 0) {
    const seedPath = path.join(__dirname, 'seed.json');
    if (fs.existsSync(seedPath)) {
      const eras = JSON.parse(fs.readFileSync(seedPath, 'utf8'));
      for (let i = 0; i < eras.length; i++) {
        const era = eras[i];
        const id = String(era.slug || era.id || ('era-' + (i + 1)));
        era.id = id;
        era.sortOrder = i + 1;
        await q('INSERT INTO mz_eras (id,sort,data,updated_at) VALUES (?,?,?,?)',
          [id, i + 1, JSON.stringify(era), new Date().toISOString()]);
      }
    }
  }
}
module.exports = { q, one, init, mode };
