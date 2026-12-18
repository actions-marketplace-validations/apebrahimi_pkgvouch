use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::output::redact_url_credentials;
use crate::parser::Ecosystem;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedPackageMeta {
    pub exists: bool,
    pub age_hours: Option<u64>,
    pub latest_version: Option<String>,
    pub provenance_verified: bool,
    pub provenance_repo: Option<String>,
    pub install_script_risk: String,
    pub advisory_ids: Vec<String>,
    pub etag: Option<String>,
    pub fetched_at_epoch: u64,
    pub ttl_secs: u64,
}

impl CachedPackageMeta {
    pub fn is_fresh(&self, now_epoch: u64) -> bool {
        now_epoch.saturating_sub(self.fetched_at_epoch) < self.ttl_secs
    }

    /// Computes a tiered TTL based on package maturity:
    /// - >= 180 days old: 24 hours
    /// - >= 7 days old: 6 hours
    /// - < 7 days old or missing: 15 minutes
    pub fn recommended_ttl(exists: bool, age_hours: Option<u64>) -> u64 {
        if !exists {
            return 15 * 60;
        }
        match age_hours {
            Some(h) if h >= 180 * 24 => 24 * 3600,
            Some(h) if h >= 7 * 24 => 6 * 3600,
            _ => 15 * 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub db_path: String,
    pub entries: u64,
    pub corpus_override_path: String,
    pub corpus_override_present: bool,
}

pub struct MetadataCache {
    db_path: PathBuf,
    conn: Connection,
}

impl MetadataCache {
    pub fn default_cache_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("PKGVOUCH_CACHE_DIR") {
            if !dir.trim().is_empty() {
                return PathBuf::from(dir);
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("pkgvouch");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".cache").join("pkgvouch");
            }
        }
        std::env::temp_dir().join("pkgvouch-cache")
    }

    pub fn open_default() -> Result<Self, String> {
        let dir = Self::default_cache_dir();
        Self::open_in_dir(&dir)
    }

    pub fn open_in_dir(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("create cache dir failed: {e}"))?;
        restrict_dir_permissions(dir);

        let db_path = dir.join("cache.db");
        let conn =
            Connection::open(&db_path).map_err(|e| format!("open sqlite cache failed: {e}"))?;
        restrict_file_permissions(&db_path);

        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=1500;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS package_meta (
                 ecosystem TEXT NOT NULL,
                 name TEXT NOT NULL,
                 version_spec TEXT NOT NULL,
                 registry TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL,
                 ttl_secs INTEGER NOT NULL,
                 PRIMARY KEY (ecosystem, name, version_spec, registry)
             );",
        )
        .map_err(|e| format!("init sqlite schema failed: {e}"))?;

        Ok(Self { db_path, conn })
    }

    pub fn get(
        &self,
        eco: Ecosystem,
        normalized_name: &str,
        version_spec: &str,
        registry: &str,
        allow_stale: bool,
    ) -> Option<CachedPackageMeta> {
        let safe_reg = redact_url_credentials(registry);
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM package_meta
                 WHERE ecosystem = ?1 AND name = ?2 AND version_spec = ?3 AND registry = ?4",
                params![eco.as_str(), normalized_name, version_spec, safe_reg],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();

        let json = row?;
        let meta: CachedPackageMeta = serde_json::from_str(&json).ok()?;
        let now = now_epoch_secs();
        if allow_stale || meta.is_fresh(now) {
            Some(meta)
        } else {
            None
        }
    }

    pub fn put(
        &self,
        eco: Ecosystem,
        normalized_name: &str,
        version_spec: &str,
        registry: &str,
        meta: &CachedPackageMeta,
    ) -> Result<(), String> {
        let safe_reg = redact_url_credentials(registry);
        let payload = serde_json::to_string(meta).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO package_meta (ecosystem, name, version_spec, registry, payload_json, fetched_at, ttl_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(ecosystem, name, version_spec, registry) DO UPDATE SET
                     payload_json = excluded.payload_json,
                     fetched_at = excluded.fetched_at,
                     ttl_secs = excluded.ttl_secs",
                params![
                    eco.as_str(),
                    normalized_name,
                    version_spec,
                    safe_reg,
                    payload,
                    meta.fetched_at_epoch as i64,
                    meta.ttl_secs as i64
                ],
            )
            .map_err(|e| format!("sqlite cache write failed: {e}"))?;
        Ok(())
    }

    pub fn stats(&self) -> CacheStats {
        let entries: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM package_meta", [], |r| r.get(0))
            .unwrap_or(0);
        let corpus_override = self
            .db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("corpus.bin");
        CacheStats {
            db_path: self.db_path.display().to_string(),
            entries: entries.max(0) as u64,
            corpus_override_present: corpus_override.is_file(),
            corpus_override_path: corpus_override.display().to_string(),
        }
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) {}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_reads_wal_cache_without_leaking_creds() {
        let tmp = std::env::temp_dir().join(format!("pkgvouch-cache-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let cache = MetadataCache::open_in_dir(&tmp).expect("open cache");
        let now = now_epoch_secs();
        let meta = CachedPackageMeta {
            exists: true,
            age_hours: Some(5000),
            latest_version: Some("2.32.3".to_string()),
            provenance_verified: true,
            provenance_repo: Some("https://github.com/psf/requests".to_string()),
            install_script_risk: "none".to_string(),
            advisory_ids: Vec::new(),
            etag: Some("\"abc\"".to_string()),
            fetched_at_epoch: now,
            ttl_secs: 3600,
        };

        cache
            .put(
                Ecosystem::Pypi,
                "requests",
                "*",
                "https://token:secret@pypi.internal.example/simple",
                &meta,
            )
            .expect("put");

        let hit = cache
            .get(
                Ecosystem::Pypi,
                "requests",
                "*",
                "https://other:diff@pypi.internal.example/simple",
                false,
            )
            .expect("hit via redacted url");
        assert_eq!(hit.latest_version.as_deref(), Some("2.32.3"));
        assert!(cache.stats().entries >= 1);

        let _ = fs::remove_dir_all(&tmp);
    }
}
