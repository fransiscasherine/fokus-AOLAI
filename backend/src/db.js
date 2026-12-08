const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

const filename = path.resolve(process.env.DATABASE_FILE || './data/fokus.sqlite');
fs.mkdirSync(path.dirname(filename), { recursive: true });
const db = new Database(filename);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  camera_check_enabled INTEGER NOT NULL DEFAULT 0,
  distraction_alerts_enabled INTEGER NOT NULL DEFAULT 1,
  break_interval INTEGER NOT NULL DEFAULT 25,
  face_calibration TEXT
);
CREATE TABLE IF NOT EXISTS revoked_tokens (jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subject TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('timer','stopwatch')),
  status TEXT NOT NULL DEFAULT 'running' CHECK(status IN ('running','paused','completed','cancelled')),
  started_at TEXT NOT NULL, ended_at TEXT, paused_at TEXT,
  duration_target INTEGER, elapsed_seconds INTEGER NOT NULL DEFAULT 0,
  focused_seconds INTEGER NOT NULL DEFAULT 0, distraction_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS sessions_user_date ON sessions(user_id, started_at);
CREATE TABLE IF NOT EXISTS session_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  type TEXT NOT NULL, note TEXT, occurred_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS journals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id INTEGER REFERENCES sessions(id) ON DELETE SET NULL, title TEXT NOT NULL,
  what_learned TEXT NOT NULL DEFAULT '', mood TEXT, difficulty TEXT, tags TEXT NOT NULL DEFAULT '[]',
  reflection TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS journals_user_date ON journals(user_id, created_at);
`);
module.exports = db;
