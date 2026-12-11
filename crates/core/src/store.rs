use crate::model::QueryKind;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::Serialize;
use std::path::{Path, PathBuf};

pub struct Store {
    conn: Connection,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub kind: QueryKind,
    pub value: String,
    pub created_at: DateTime<Utc>,
    pub result_count: usize,
}

impl Store {
    /// Shared database location used by both the CLI and the desktop app.
    pub fn default_path() -> PathBuf {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("openlens/openlens.db")
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("could not create {}", parent.display()))?;
        }

        // Preserve existing users' history/settings when upgrading from the
        // old application name.
        migrate_legacy_db(path);

        let conn = Connection::open(path)
            .with_context(|| format!("could not open {}", path.display()))?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                result_count INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )
        .context("could not create tables")?;

        Ok(Self { conn })
    }

    pub fn record_search(&self, kind: &QueryKind, value: &str, result_count: usize) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO history (kind, value, created_at, result_count) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![kind_name(kind), value, Utc::now().to_rfc3339(), result_count as i64],
            )
            .context("could not record search")?;
        Ok(())
    }

    pub fn history(&self) -> Result<Vec<HistoryEntry>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, kind, value, created_at, result_count FROM history ORDER BY id DESC")
            .context("could not read history")?;

        let rows = stmt
            .query_map([], |row| {
                let kind: String = row.get(1)?;
                let created: String = row.get(3)?;
                Ok(HistoryEntry {
                    id: row.get(0)?,
                    kind: kind_from(&kind),
                    value: row.get(2)?,
                    created_at: DateTime::parse_from_rfc3339(&created)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    result_count: row.get::<_, i64>(4)? as usize,
                })
            })
            .context("could not read history")?;

        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn delete_history(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM history WHERE id = ?1", [id])
            .context("could not delete history entry")?;
        Ok(())
    }

    pub fn clear_history(&self) -> Result<()> {
        self.conn
            .execute("DELETE FROM history", [])
            .context("could not clear history")?;
        Ok(())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![key, value],
            )
            .context("could not save setting")?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM settings WHERE key = ?1")
            .context("could not read setting")?;
        let mut rows = stmt.query_map([key], |row| row.get::<_, String>(0))?;
        Ok(rows.next().transpose()?)
    }
}

/// Copy the old `gumshoe/gumshoe.db` database forward once, if present.
fn migrate_legacy_db(path: &Path) {
    if path.exists() || path != Store::default_path() {
        return;
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let legacy = base.join("gumshoe/gumshoe.db");
    if legacy.exists() {
        let _ = std::fs::copy(&legacy, path);
    }
}

fn kind_name(kind: &QueryKind) -> &'static str {
    kind.as_str()
}

fn kind_from(name: &str) -> QueryKind {
    QueryKind::from_name(name).unwrap_or(QueryKind::Username)
}
