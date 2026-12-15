#!/usr/bin/env node

/**
 * Render/Neon persistence bridge for FreeLLMAPI's SQLite database.
 *
 * Important details:
 * - FreeLLMAPI uses WAL mode. Copying only freeapi.db while the server is
 *   running can omit committed transactions that still live in freeapi.db-wal.
 * - This bridge uses better-sqlite3's SQLite online-backup API to create a
 *   transactionally consistent standalone snapshot.
 * - Neon stores the snapshot as PostgreSQL BYTEA. The database itself remains
 *   SQLite; this bridge does not migrate FreeLLMAPI's schema to PostgreSQL.
 * - On SIGTERM/SIGINT, the bridge asks the app to shut down first. After the
 *   app closes SQLite, it performs a final forced snapshot upload before exit.
 * - Node's `exit` event cannot await network I/O. Therefore, asynchronous final
 *   persistence is completed before this wrapper process exits, not inside an
 *   `exit` callback. SIGKILL/power loss cannot be intercepted by any process.
 */

import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync, gunzipSync } from 'node:zlib';
import { Pool } from 'pg';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DATABASE_URL = process.env.DATABASE_URL?.trim();
const DEFAULT_SYNC_INTERVAL_MS = 60_000;
const SHUTDOWN_TIMEOUT_MS = 22_000;
const SNAPSHOT_TABLE = 'freellmapi_sqlite_snapshot';
const SNAPSHOT_MAGIC = Buffer.from('FAPINPG1\0');

if (!DATABASE_URL) {
  console.error('[neon-bridge] DATABASE_URL is required. Configure your Neon PostgreSQL connection string in Render Environment.');
  process.exit(1);
}

const ENCRYPTION_KEY_HEX = process.env.ENCRYPTION_KEY?.trim() ?? '';
if (!/^[0-9a-fA-F]{64}$/.test(ENCRYPTION_KEY_HEX)) {
  console.error('[neon-bridge] ENCRYPTION_KEY must be exactly 64 hexadecimal characters; generate it with Node crypto.randomBytes(32).toString("hex").');
  process.exit(1);
}

// Derive a bridge-specific key so snapshot encryption is cryptographically
// separated from FreeLLMAPI's own provider-secret encryption. Keep the same
// ENCRYPTION_KEY across restarts and deployments to retain restore access.
const SNAPSHOT_KEY = Buffer.from(hkdfSync(
  'sha256',
  Buffer.from(ENCRYPTION_KEY_HEX, 'hex'),
  Buffer.alloc(0),
  Buffer.from('freellmapi/neon-sqlite-snapshot/v1'),
  32
));

function normalizeDatabaseUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('DATABASE_URL is not a valid PostgreSQL connection URL.');
  }

  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use the postgres:// or postgresql:// scheme.');
  }

  // Neon supports verify-full. Force TLS, CA validation, and hostname
  // verification even if the copied connection string says sslmode=require.
  // Do not pass a separate `ssl` object to pg: pg-connection-string parses the
  // sslmode query parameter and an explicit ssl object can be overwritten.
  url.searchParams.set('sslmode', 'verify-full');
  return url.toString();
}

const pgPool = new Pool({
  connectionString: normalizeDatabaseUrl(DATABASE_URL),
  max: 1,
  connectionTimeoutMillis: 15_000,
  idleTimeoutMillis: 30_000,
  keepAlive: true
});

pgPool.on('error', (error) => {
  console.error(`[neon-bridge] idle PostgreSQL connection error: ${error.message}`);
});

const configuredDbPath = process.env.FREEAPI_DB_PATH?.trim();
if (configuredDbPath === ':memory:') {
  console.error('[neon-bridge] FREEAPI_DB_PATH=:memory: is incompatible with persistent Neon snapshots.');
  process.exit(1);
}
const DB_PATH = configuredDbPath
  ? path.resolve(ROOT_DIR, configuredDbPath)
  : path.resolve(ROOT_DIR, 'server', 'data', 'freeapi.db');

function getSyncIntervalMs() {
  const value = Number(process.env.NEON_SYNC_INTERVAL_MS ?? DEFAULT_SYNC_INTERVAL_MS);
  if (!Number.isFinite(value) || value < 15_000) {
    return DEFAULT_SYNC_INTERVAL_MS;
  }
  return Math.floor(value);
}

const SYNC_INTERVAL_MS = getSyncIntervalMs();
const serverRequire = createRequire(path.join(ROOT_DIR, 'server', 'package.json'));
let BetterSqlite3;

function getSqliteConstructor() {
  if (!BetterSqlite3) {
    try {
      BetterSqlite3 = serverRequire('better-sqlite3');
    } catch (error) {
      throw new Error(
        'better-sqlite3 could not be loaded. Ensure the server workspace optional dependency is installed and its native install script ran.',
        { cause: error }
      );
    }
  }
  return BetterSqlite3;
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function encryptSnapshot(plainBytes) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', SNAPSHOT_KEY, iv);
  const compressed = gzipSync(plainBytes, { level: 6 });
  const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
  return Buffer.concat([SNAPSHOT_MAGIC, iv, cipher.getAuthTag(), encrypted]);
}

function decryptSnapshot(payload) {
  const headerLength = SNAPSHOT_MAGIC.length + 12 + 16;
  if (payload.length < headerLength || !payload.subarray(0, SNAPSHOT_MAGIC.length).equals(SNAPSHOT_MAGIC)) {
    throw new Error('The Neon snapshot has an unsupported encrypted format.');
  }
  const ivStart = SNAPSHOT_MAGIC.length;
  const tagStart = ivStart + 12;
  const bodyStart = tagStart + 16;
  const decipher = createDecipheriv('aes-256-gcm', SNAPSHOT_KEY, payload.subarray(ivStart, tagStart));
  decipher.setAuthTag(payload.subarray(tagStart, bodyStart));
  const compressed = Buffer.concat([decipher.update(payload.subarray(bodyStart)), decipher.final()]);
  return gunzipSync(compressed);
}

function removeSqliteSidecars(databasePath) {
  for (const suffix of ['-wal', '-shm', '-journal']) {
    fs.rmSync(`${databasePath}${suffix}`, { force: true });
  }
}

function hasDatabaseFile(databasePath) {
  try {
    return fs.statSync(databasePath).isFile() && fs.statSync(databasePath).size > 0;
  } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw error;
  }
}

function checkSqliteDatabase(databasePath) {
  const Database = getSqliteConstructor();
  let db;
  try {
    db = new Database(databasePath, {
      readonly: true,
      fileMustExist: true,
      timeout: 10_000
    });
    const result = db.pragma('quick_check', { simple: true });
    return result === 'ok';
  } catch {
    return false;
  } finally {
    try { db?.close(); } catch { /* best-effort close */ }
  }
}

async function ensureSnapshotTable() {
  await pgPool.query(`
    CREATE TABLE IF NOT EXISTS ${SNAPSHOT_TABLE} (
      singleton_id SMALLINT PRIMARY KEY CHECK (singleton_id = 1),
      sqlite_bytes BYTEA NOT NULL,
      sha256 CHAR(64) NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

async function readRemoteSnapshot() {
  const result = await pgPool.query(
    `SELECT sqlite_bytes, sha256, updated_at FROM ${SNAPSHOT_TABLE} WHERE singleton_id = 1`
  );
  if (result.rowCount === 0) return null;

  const row = result.rows[0];
  const encryptedBytes = Buffer.isBuffer(row.sqlite_bytes)
    ? row.sqlite_bytes
    : Buffer.from(row.sqlite_bytes);
  const expectedHash = String(row.sha256).trim();

  let bytes;
  try {
    bytes = decryptSnapshot(encryptedBytes);
  } catch (error) {
    throw new Error('Could not decrypt the Neon snapshot. Check that ENCRYPTION_KEY is the original key for this database.', { cause: error });
  }

  // Hash the plaintext snapshot, not the randomized AES-GCM envelope. That
  // makes unchanged database content compare equal across separate encryptions
  // while GCM's authentication tag protects the compressed/encrypted snapshot.
  const actualHash = sha256(bytes);
  if (actualHash !== expectedHash) {
    throw new Error('The SQLite snapshot stored in Neon failed its SHA-256 integrity check. Refusing to restore it.');
  }

  return {
    bytes,
    sha256: actualHash,
    updatedAt: row.updated_at
  };
}

function writeSnapshotAtomically(bytes) {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true, mode: 0o700 });

  const tempPath = `${DB_PATH}.restore-${process.pid}-${randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tempPath, bytes, { mode: 0o600, flag: 'wx' });

    if (!checkSqliteDatabase(tempPath)) {
      throw new Error('The SQLite snapshot from Neon failed PRAGMA quick_check.');
    }

    // The app has not started yet, so sidecars are stale remnants from an
    // earlier local process and can safely be removed before replacing the DB.
    removeSqliteSidecars(DB_PATH);
    fs.rmSync(DB_PATH, { force: true });
    fs.renameSync(tempPath, DB_PATH);
    try { fs.chmodSync(DB_PATH, 0o600); } catch { /* Render filesystem may ignore chmod */ }
  } finally {
    fs.rmSync(tempPath, { force: true });
    removeSqliteSidecars(tempPath);
  }
}

async function restoreFromNeonBeforeAppStarts() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true, mode: 0o700 });
  const remote = await readRemoteSnapshot();

  if (hasDatabaseFile(DB_PATH) && checkSqliteDatabase(DB_PATH)) {
    console.log('[neon-bridge] A valid local SQLite database already exists; leaving it in place.');
    return remote?.sha256 ?? null;
  }

  if (!remote) {
    if (fs.existsSync(DB_PATH)) {
      // A zero-byte database has no useful contents. A non-empty corrupt DB is
      // not discarded unless there is a verified Neon snapshot to replace it.
      if (hasDatabaseFile(DB_PATH)) {
        throw new Error('The local SQLite database is corrupt and Neon has no saved snapshot to restore.');
      }
      fs.rmSync(DB_PATH, { force: true });
      removeSqliteSidecars(DB_PATH);
    }
    console.log('[neon-bridge] No saved Neon snapshot exists yet; FreeLLMAPI will initialize a new SQLite database.');
    return null;
  }

  writeSnapshotAtomically(remote.bytes);
  console.log(`[neon-bridge] Restored ${remote.bytes.length} SQLite bytes from Neon (snapshot updated ${remote.updatedAt}).`);
  return remote.sha256;
}

function fileStamp(filePath) {
  try {
    const stat = fs.statSync(filePath, { bigint: true });
    return `${stat.size}:${stat.mtimeNs}`;
  } catch (error) {
    if (error?.code === 'ENOENT') return '-';
    throw error;
  }
}

function databaseFingerprint() {
  // In WAL mode, committed writes can live in -wal while the main .db file is
  // unchanged. Include both files; -shm is coordination state, not DB content.
  return `${fileStamp(DB_PATH)}|${fileStamp(`${DB_PATH}-wal`)}`;
}

async function createConsistentSqliteSnapshot() {
  const Database = getSqliteConstructor();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'freellmapi-neon-'));
  const snapshotPath = path.join(tempDir, 'freeapi.snapshot.db');
  let sourceDb;
  let verifyDb;

  try {
    sourceDb = new Database(DB_PATH, {
      readonly: true,
      fileMustExist: true,
      timeout: 10_000
    });

    // SQLite online backup API produces a coherent database image and safely
    // includes committed WAL transactions. It is safer than fs.readFile(db).
    await sourceDb.backup(snapshotPath);
    sourceDb.close();
    sourceDb = null;

    verifyDb = new Database(snapshotPath, {
      readonly: true,
      fileMustExist: true,
      timeout: 10_000
    });
    const check = verifyDb.pragma('quick_check', { simple: true });
    if (check !== 'ok') {
      throw new Error(`SQLite snapshot quick_check failed: ${String(check)}`);
    }
    verifyDb.close();
    verifyDb = null;

    return fs.readFileSync(snapshotPath);
  } finally {
    try { sourceDb?.close(); } catch { /* best-effort close */ }
    try { verifyDb?.close(); } catch { /* best-effort close */ }
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

let lastStoredHash = null;
let lastDiskFingerprint = null;
let flushQueue = Promise.resolve();

async function doSnapshotFlush(force) {
  if (!hasDatabaseFile(DB_PATH)) {
    return { saved: false, reason: 'SQLite database is not present yet' };
  }

  const beforeFingerprint = databaseFingerprint();
  if (!force && beforeFingerprint === lastDiskFingerprint) {
    return { saved: false, reason: 'no SQLite file changes detected' };
  }

  const plainBytes = await createConsistentSqliteSnapshot();
  const encryptedBytes = encryptSnapshot(plainBytes);
  // Stable across compression/encryption nonces for unchanged SQLite bytes.
  const digest = sha256(plainBytes);

  let uploaded = false;
  if (digest !== lastStoredHash) {
    await pgPool.query(
      `
        INSERT INTO ${SNAPSHOT_TABLE} (singleton_id, sqlite_bytes, sha256, updated_at)
        VALUES (1, $1, $2, NOW())
        ON CONFLICT (singleton_id) DO UPDATE SET
          sqlite_bytes = EXCLUDED.sqlite_bytes,
          sha256 = EXCLUDED.sha256,
          updated_at = NOW()
        WHERE ${SNAPSHOT_TABLE}.sha256 IS DISTINCT FROM EXCLUDED.sha256
      `,
      [encryptedBytes, digest]
    );
    lastStoredHash = digest;
    uploaded = true;
    console.log(`[neon-bridge] Saved an encrypted ${plainBytes.length}-byte SQLite snapshot to Neon (sha256 ${digest.slice(0, 12)}…).`);
  }

  const afterFingerprint = databaseFingerprint();
  // If writes occurred during the online backup, leave the fingerprint dirty
  // so the next cycle takes another snapshot. This avoids marking a possibly
  // stale snapshot as current.
  lastDiskFingerprint = beforeFingerprint === afterFingerprint ? afterFingerprint : null;
  return { saved: uploaded, sha256: digest };
}

function flushSnapshot(force = false) {
  const task = flushQueue.then(() => doSnapshotFlush(force));
  flushQueue = task.catch((error) => {
    console.error(`[neon-bridge] Snapshot upload failed: ${error instanceof Error ? error.message : String(error)}`);
  });
  return task;
}

let appProcess = null;
let ready = false;
let syncTimer = null;
let shutdownTimer = null;
let shutdownRequested = false;
let finalizing = false;
let exitCode = 0;
let stdoutBuffer = '';

function startPeriodicSync() {
  if (syncTimer || shutdownRequested) return;
  ready = true;
  console.log(`[neon-bridge] FreeLLMAPI is listening; Neon snapshots are checked every ${SYNC_INTERVAL_MS} ms.`);
  void flushSnapshot(true).catch(() => { /* logged by flushSnapshot queue */ });
  syncTimer = setInterval(() => {
    void flushSnapshot(false).catch(() => { /* logged by flushSnapshot queue */ });
  }, SYNC_INTERVAL_MS);
  syncTimer.unref();
}

async function finishAndExit(code) {
  if (finalizing) return;
  finalizing = true;
  exitCode = Number.isInteger(code) ? code : 1;

  if (syncTimer) clearInterval(syncTimer);
  if (shutdownTimer) clearTimeout(shutdownTimer);

  if (ready) {
    try {
      await flushSnapshot(true);
      // The flush queue can have one earlier periodic operation followed by
      // this forced write. Await the queue as well before closing PostgreSQL.
      await flushQueue;
      console.log('[neon-bridge] Final Neon snapshot flush completed.');
    } catch (error) {
      console.error(`[neon-bridge] Final Neon snapshot flush failed: ${error instanceof Error ? error.message : String(error)}`);
      exitCode = 1;
    }
  } else {
    console.warn('[neon-bridge] The app never reached its listening state; skipping a snapshot of an unverified startup database.');
  }

  try {
    await pgPool.end();
  } catch (error) {
    console.error(`[neon-bridge] PostgreSQL pool shutdown failed: ${error instanceof Error ? error.message : String(error)}`);
    exitCode = 1;
  }

  process.exitCode = exitCode;
}

function requestShutdown(signal) {
  if (shutdownRequested) return;
  shutdownRequested = true;
  console.log(`[neon-bridge] ${signal} received; asking FreeLLMAPI to close SQLite before the final Neon flush.`);

  if (syncTimer) {
    clearInterval(syncTimer);
    syncTimer = null;
  }

  if (!appProcess || appProcess.exitCode !== null || appProcess.signalCode !== null) {
    void finishAndExit(0);
    return;
  }

  appProcess.kill(signal);
  shutdownTimer = setTimeout(() => {
    console.error('[neon-bridge] App did not stop within the shutdown window; sending SIGKILL before the final recovery snapshot.');
    appProcess?.kill('SIGKILL');
  }, SHUTDOWN_TIMEOUT_MS);
  shutdownTimer.unref();
}

function forwardStdout(chunk) {
  process.stdout.write(chunk);
  stdoutBuffer += chunk.toString('utf8');
  if (stdoutBuffer.includes('Server running on http://')) {
    stdoutBuffer = '';
    startPeriodicSync();
  } else if (stdoutBuffer.length > 8_192) {
    stdoutBuffer = stdoutBuffer.slice(-2_048);
  }
}

async function main() {
  if (process.env.NODE_ENV !== 'production') {
    console.warn('[neon-bridge] NODE_ENV is not production. Render should set NODE_ENV=production.');
  }

  console.log(`[neon-bridge] Connecting to Neon and preparing SQLite path: ${DB_PATH}`);
  await pgPool.query('SELECT 1');
  await ensureSnapshotTable();
  lastStoredHash = await restoreFromNeonBeforeAppStarts();
  if (shutdownRequested || finalizing) return;

  appProcess = spawn(process.execPath, [path.join(ROOT_DIR, 'server', 'dist', 'index.js')], {
    cwd: ROOT_DIR,
    env: process.env,
    stdio: ['inherit', 'pipe', 'pipe']
  });

  appProcess.stdout.on('data', forwardStdout);
  appProcess.stderr.on('data', (chunk) => process.stderr.write(chunk));

  appProcess.once('error', (error) => {
    console.error(`[neon-bridge] Could not start FreeLLMAPI: ${error.message}`);
    void finishAndExit(1);
  });

  appProcess.once('close', (code, signal) => {
    if (!shutdownRequested) {
      console.error(`[neon-bridge] FreeLLMAPI exited unexpectedly (code=${code}, signal=${signal}).`);
    }
    void finishAndExit(code ?? (signal ? 1 : 0));
  });
}

process.once('SIGTERM', () => requestShutdown('SIGTERM'));
process.once('SIGINT', () => requestShutdown('SIGINT'));

main().catch(async (error) => {
  console.error(`[neon-bridge] Startup failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}`);
  try { await pgPool.end(); } catch { /* preserve startup failure */ }
  process.exitCode = 1;
});
