import fs from 'fs';
import path from 'path';
import Database from 'better-sqlite3';

const DATA_DIR = path.join(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'auth.db');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = new Database(DB_PATH);

db.pragma('journal_mode = DELETE');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    pin_hash TEXT,
    pin_salt TEXT,
    pin_iterations INTEGER,
    failed_attempts INTEGER DEFAULT 0,
    locked_until INTEGER,
    reset_token_hash TEXT,
    reset_expires_at INTEGER,
    created_at INTEGER DEFAULT (strftime('%s','now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s','now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    event_type TEXT NOT NULL,
    metadata TEXT,
    created_at INTEGER DEFAULT (strftime('%s','now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS pin_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    pin_hash TEXT NOT NULL,
    pin_salt TEXT NOT NULL,
    pin_iterations INTEGER NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s','now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

function getUserColumns() {
  return db.prepare(`PRAGMA table_info(users)`).all();
}

// Migration: add username if missing (older schema)
const columns = getUserColumns();
const hasUsername = columns.some((c) => c.name === 'username');
if (!hasUsername) {
  db.exec(`ALTER TABLE users ADD COLUMN username TEXT`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS users_username_unique ON users(username)`);
}

const columnsAfterUsername = getUserColumns();
const hasPinHash = columnsAfterUsername.some((c) => c.name === 'pin_hash');
const hasPinSalt = columnsAfterUsername.some((c) => c.name === 'pin_salt');
const hasPinIterations = columnsAfterUsername.some((c) => c.name === 'pin_iterations');

if (!hasPinHash) {
  db.exec(`ALTER TABLE users ADD COLUMN pin_hash TEXT`);
}
if (!hasPinSalt) {
  db.exec(`ALTER TABLE users ADD COLUMN pin_salt TEXT`);
}
if (!hasPinIterations) {
  db.exec(`ALTER TABLE users ADD COLUMN pin_iterations INTEGER`);
}

const queries = {
  insertUser: db.prepare(`
    INSERT INTO users (email, username, password_hash, salt, iterations, pin_hash, pin_salt, pin_iterations)
    VALUES (@email, @username, @password_hash, @salt, @iterations, @pin_hash, @pin_salt, @pin_iterations)
  `),
  findUserByEmail: db.prepare(`SELECT * FROM users WHERE email = ? COLLATE NOCASE`),
  findUserByUsername: db.prepare(`SELECT * FROM users WHERE username = ? COLLATE NOCASE`),
  findUserById: db.prepare(`SELECT id, email, username FROM users WHERE id = ?`),
  findUserByResetToken: db.prepare(`
    SELECT * FROM users WHERE reset_token_hash = ? AND reset_expires_at IS NOT NULL
  `),
  findPinHistoryByUserId: db.prepare(`
    SELECT pin_hash, pin_salt, pin_iterations
    FROM pin_history
    WHERE user_id = ?
    ORDER BY id DESC
  `),
  updateFailures: db.prepare(`
    UPDATE users
      SET failed_attempts = @failed_attempts,
          locked_until = @locked_until
    WHERE id = @id
  `),
  resetFailures: db.prepare(`
    UPDATE users
      SET failed_attempts = 0,
          locked_until = NULL
    WHERE id = @id
  `),
  updatePassword: db.prepare(`
    UPDATE users
      SET password_hash = @password_hash,
          salt = @salt,
          iterations = @iterations,
          pin_hash = NULL,
          pin_salt = NULL,
          pin_iterations = NULL,
          reset_token_hash = NULL,
          reset_expires_at = NULL,
          failed_attempts = 0,
          locked_until = NULL
    WHERE id = @id
  `),
  updatePin: db.prepare(`
    UPDATE users
      SET pin_hash = @pin_hash,
          pin_salt = @pin_salt,
          pin_iterations = @pin_iterations
    WHERE id = @id
  `),
  setResetToken: db.prepare(`
    UPDATE users
      SET reset_token_hash = @reset_token_hash,
          reset_expires_at = @reset_expires_at
    WHERE id = @id
  `),
  insertSession: db.prepare(`
    INSERT INTO sessions (user_id, token_hash, expires_at)
    VALUES (@user_id, @token_hash, @expires_at)
  `),
  findSessionByTokenHash: db.prepare(`
    SELECT s.id AS session_id, s.expires_at, u.id, u.email, u.username, u.pin_hash, u.pin_salt, u.pin_iterations
    FROM sessions s
    INNER JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `),
  deleteSessionByTokenHash: db.prepare(`DELETE FROM sessions WHERE token_hash = ?`),
  deleteSessionsForUser: db.prepare(`DELETE FROM sessions WHERE user_id = ?`),
  deleteExpiredSessions: db.prepare(`DELETE FROM sessions WHERE expires_at < ?`),
  insertSecurityEvent: db.prepare(`
    INSERT INTO security_events (user_id, event_type, metadata)
    VALUES (@user_id, @event_type, @metadata)
  `),
  insertPinHistory: db.prepare(`
    INSERT INTO pin_history (user_id, pin_hash, pin_salt, pin_iterations, reason)
    VALUES (@user_id, @pin_hash, @pin_salt, @pin_iterations, @reason)
  `)
};

export function createUser(user) {
  return queries.insertUser.run(user);
}

export function getUserByEmail(email) {
  return queries.findUserByEmail.get(email);
}

export function getUserByUsername(username) {
  return queries.findUserByUsername.get(username);
}

export function getUserById(id) {
  return queries.findUserById.get(id);
}

export function getUserByResetTokenHash(hash) {
  return queries.findUserByResetToken.get(hash);
}

export function getPinHistoryByUserId(userId) {
  return queries.findPinHistoryByUserId.all(userId);
}

export function setLockState(id, failedAttempts, lockedUntil = null) {
  queries.updateFailures.run({
    id,
    failed_attempts: failedAttempts,
    locked_until: lockedUntil
  });
}

export function clearFailures(id) {
  queries.resetFailures.run({ id });
}

export const updatePasswordRecord = db.transaction((id, password_hash, salt, iterations, reason = 'password_changed') => {
  const user = queries.findUserById.get(id);
  const fullUser = user ? db.prepare(`SELECT * FROM users WHERE id = ?`).get(id) : null;

  if (fullUser?.pin_hash && fullUser?.pin_salt && fullUser?.pin_iterations) {
    queries.insertPinHistory.run({
      user_id: id,
      pin_hash: fullUser.pin_hash,
      pin_salt: fullUser.pin_salt,
      pin_iterations: fullUser.pin_iterations,
      reason
    });
  }

  queries.updatePassword.run({ id, password_hash, salt, iterations });
  queries.deleteSessionsForUser.run(id);
});

export function updatePinRecord(id, pin_hash, pin_salt, pin_iterations) {
  queries.updatePin.run({ id, pin_hash, pin_salt, pin_iterations });
}

export function setResetToken(id, reset_token_hash, reset_expires_at) {
  queries.setResetToken.run({ id, reset_token_hash, reset_expires_at });
}

export function createSession(userId, tokenHash, expiresAt) {
  purgeExpiredSessions();
  return queries.insertSession.run({
    user_id: userId,
    token_hash: tokenHash,
    expires_at: expiresAt
  });
}

export function getSessionByTokenHash(tokenHash) {
  purgeExpiredSessions();
  return queries.findSessionByTokenHash.get(tokenHash);
}

export function deleteSessionByTokenHash(tokenHash) {
  return queries.deleteSessionByTokenHash.run(tokenHash);
}

export function purgeExpiredSessions() {
  queries.deleteExpiredSessions.run(Date.now());
}

export function logSecurityEvent(userId, eventType, metadata = null) {
  queries.insertSecurityEvent.run({
    user_id: userId ?? null,
    event_type: eventType,
    metadata: metadata ? JSON.stringify(metadata) : null
  });
}

export default db;
