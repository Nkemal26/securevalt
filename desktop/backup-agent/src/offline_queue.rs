//! Persistent SQLite Offline Backup Queue for Interrupted / Disconnected Transfers.

use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedBackupItem {
    pub id: i64,
    pub file_path: String,
    pub status: String,
    pub attempts: i32,
    pub last_error: Option<String>,
    pub queued_at: String,
}

pub struct OfflineQueue {
    conn: Connection,
}

impl OfflineQueue {
    pub fn open<P: AsRef<Path>>(db_path: P) -> rusqlite::Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS backup_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                queued_at TEXT NOT NULL
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn enqueue(&self, file_path: &str) -> rusqlite::Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO backup_queue (file_path, status, attempts, queued_at)
             VALUES (?1, 'pending', 0, ?2)
             ON CONFLICT(file_path) DO UPDATE SET status='pending', queued_at=excluded.queued_at",
            params![file_path, now],
        )?;
        Ok(())
    }

    pub fn next_pending(&self, limit: usize) -> rusqlite::Result<Vec<QueuedBackupItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, file_path, status, attempts, last_error, queued_at
             FROM backup_queue
             WHERE status IN ('pending', 'retry') AND attempts < 5
             ORDER BY queued_at ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(QueuedBackupItem {
                id: r.get(0)?,
                file_path: r.get(1)?,
                status: r.get(2)?,
                attempts: r.get(3)?,
                last_error: r.get(4)?,
                queued_at: r.get(5)?,
            })
        })?;
        rows.collect()
    }

    pub fn mark_completed(&self, id: i64) -> rusqlite::Result<()> {
        self.conn.execute("DELETE FROM backup_queue WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn mark_failed(&self, id: i64, error: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE backup_queue SET status='retry', attempts=attempts+1, last_error=?2 WHERE id=?1",
            params![id, error],
        )?;
        Ok(())
    }

    pub fn pending_count(&self) -> rusqlite::Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM backup_queue WHERE status IN ('pending', 'retry')",
            [],
            |r| r.get(0),
        )?;
        Ok(count as usize)
    }
}
