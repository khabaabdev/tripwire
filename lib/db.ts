import mysql, { type Pool, type RowDataPacket } from 'mysql2/promise';
import type { AuthUser } from './auth';
import type { ScanReport } from './types';

let pool: Pool | undefined;
let schemaReady: Promise<void> | undefined;

type SavedReportRow = RowDataPacket & {
  saved_id: string;
  source_label: string;
  verdict: ScanReport['verdict'];
  score: number;
  report_json: string;
  created_at: Date | string;
};

function getPool() {
  if (pool) return pool;
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) throw new Error('Managed database is not available in this runtime.');
  const parsed = new URL(databaseUrl);
  pool = mysql.createPool({
    host: parsed.hostname,
    port: Number(parsed.port || 3306),
    user: decodeURIComponent(parsed.username),
    password: decodeURIComponent(parsed.password),
    database: decodeURIComponent(parsed.pathname.replace(/^\//, '')),
    waitForConnections: true,
    connectionLimit: 10,
    maxIdle: 5,
    idleTimeout: 240000,
    enableKeepAlive: true,
    ssl: { rejectUnauthorized: true },
  });
  return pool;
}

async function ensureSchema() {
  if (!schemaReady) {
    schemaReady = (async () => {
      const db = getPool();
      await db.query(`CREATE TABLE IF NOT EXISTS tripwire_users (
        open_id VARCHAR(255) PRIMARY KEY,
        email VARCHAR(320) NULL,
        display_name VARCHAR(255) NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
      )`);
      await db.query(`CREATE TABLE IF NOT EXISTS tripwire_saved_reports (
        saved_id CHAR(36) PRIMARY KEY,
        open_id VARCHAR(255) NOT NULL,
        source_label VARCHAR(255) NOT NULL,
        verdict VARCHAR(32) NOT NULL,
        score TINYINT UNSIGNED NOT NULL,
        report_json LONGTEXT NOT NULL,
        created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        INDEX idx_tripwire_saved_reports_user (open_id, created_at),
        CONSTRAINT fk_tripwire_saved_reports_user FOREIGN KEY (open_id) REFERENCES tripwire_users(open_id) ON DELETE CASCADE
      )`);
    })().catch((error) => {
      schemaReady = undefined;
      throw error;
    });
  }
  await schemaReady;
}

export async function upsertUser(user: AuthUser) {
  await ensureSchema();
  await getPool().execute(
    `INSERT INTO tripwire_users (open_id, email, display_name) VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE email = VALUES(email), display_name = VALUES(display_name), updated_at = CURRENT_TIMESTAMP(3)`,
    [user.openId, user.email ?? null, user.name ?? null],
  );
}

export async function saveReport(user: AuthUser, report: ScanReport) {
  await upsertUser(user);
  const savedId = crypto.randomUUID();
  await getPool().execute(
    `INSERT INTO tripwire_saved_reports (saved_id, open_id, source_label, verdict, score, report_json) VALUES (?, ?, ?, ?, ?, ?)`,
    [savedId, user.openId, report.sourceLabel.slice(0, 255), report.verdict, report.score, JSON.stringify(report)],
  );
  return savedId;
}

export async function listReports(user: AuthUser) {
  await ensureSchema();
  const [rows] = await getPool().execute<SavedReportRow[]>(
    `SELECT saved_id, source_label, verdict, score, report_json, created_at
     FROM tripwire_saved_reports WHERE open_id = ? ORDER BY created_at DESC LIMIT 50`,
    [user.openId],
  );
  return rows.map((row) => ({
    id: row.saved_id,
    sourceLabel: row.source_label,
    verdict: row.verdict,
    score: row.score,
    createdAt: new Date(row.created_at).toISOString(),
    report: JSON.parse(row.report_json) as ScanReport,
  }));
}

export async function deleteReport(user: AuthUser, savedId: string) {
  await ensureSchema();
  await getPool().execute(`DELETE FROM tripwire_saved_reports WHERE saved_id = ? AND open_id = ?`, [savedId, user.openId]);
}
