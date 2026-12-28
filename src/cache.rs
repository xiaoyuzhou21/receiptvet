//! Content-addressed result cache.
//!
//! key = SHA-256("receiptvet/cache/v1\0" || tool@version || "\0" ||
//! canonical key-args), where file args are replaced by the SHA-256 of
//! file *content*: same content at a different path hits, changed content
//! misses automatically. No mtime, no manual invalidation.
//!
//! A hit skips tool execution but never skips the ledger: callers still
//! record the call and its receipt, marked cached. Entries are verified
//! on read (key + output hash); a corrupt entry is a miss that self-heals
//! by recompute, never a wrong answer. Writes are tmp+rename atomic and
//! failures are reported to the caller, never silently swallowed.

use crate::json::Value;
use crate::sha256::sha256_hex;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct Cache {
    dir: Option<PathBuf>, // None = disabled
}

#[derive(Debug, Default, Clone)]
pub struct CacheStats {
    pub entries: u64,
    pub bytes: u64,
    pub corrupt: u64,
}

impl Cache {
    pub fn new(dir: Option<PathBuf>) -> Cache {
        Cache { dir }
    }
    pub fn enabled(&self) -> bool {
        self.dir.is_some()
    }
    fn path_for(&self, key: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(format!("{key}.json")))
    }

    pub fn get(&self, key: &str) -> Option<Value> {
        let path = self.path_for(key)?;
        let text = std::fs::read_to_string(path).ok()?;
        let entry = crate::json::parse(&text).ok()?;
        if entry.get("key")?.as_str()? != key {
            return None;
        }
        let output = entry.get("output")?.clone();
        let expect = sha256_hex(output.to_canonical().as_bytes());
        if entry.get("output_hash")?.as_str()? != expect {
            return None;
        }
        Some(output)
    }

    /// Persist an entry. Err is returned (not swallowed) so the caller can
    /// register the failure in the receipt instead of faking a warm cache.
    pub fn put(&self, key: &str, tool: &str, output: &Value) -> Result<(), String> {
        let Some(path) = self.path_for(key) else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let entry = Value::obj(vec![
            ("key", Value::s(key)),
            ("tool", Value::s(tool)),
            (
                "output_hash",
                Value::s(&sha256_hex(output.to_canonical().as_bytes())),
            ),
            ("output", output.clone()),
        ]);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp{}-{}", std::process::id(), seq));
        let result =
            std::fs::write(&tmp, entry.to_canonical()).and_then(|_| std::fs::rename(&tmp, &path));
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        Ok(())
    }

    pub fn stats(&self) -> CacheStats {
        let mut stats = CacheStats::default();
        let Some(dir) = &self.dir else {
            return stats;
        };
        let Ok(rd) = std::fs::read_dir(dir) else {
            return stats;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            stats.entries += 1;
            stats.bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
            let key = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if self.get(key).is_none() {
                stats.corrupt += 1;
            }
        }
        stats
    }

    /// Evict least-recently-modified entries beyond `max_entries`.
    /// Returns how many were removed. Ledger references are never touched;
    /// an evicted result simply recomputes next time.
    pub fn prune(&self, max_entries: u64) -> Result<u64, String> {
        let Some(dir) = &self.dir else {
            return Ok(0);
        };
        let mut entries: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(0),
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            entries.push((mtime, path));
        }
        entries.sort_by_key(|(t, _)| *t);
        let excess = entries.len().saturating_sub(max_entries as usize);
        let mut removed = 0u64;
        for (_, path) in entries.into_iter().take(excess) {
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            removed += 1;
        }
        Ok(removed)
    }
}

/// Cache key for one tool call. `key_args` must already have file paths
/// replaced by content hashes (see tools::key_args).
pub fn cache_key(tool: &str, tool_version: &str, key_args: &Value) -> String {
    let mut material = Vec::new();
    material.extend_from_slice(b"receiptvet/cache/v1\0");
    material.extend_from_slice(tool.as_bytes());
    material.push(b'@');
    material.extend_from_slice(tool_version.as_bytes());
    material.push(0);
    material.extend_from_slice(key_args.to_canonical().as_bytes());
    sha256_hex(&material)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache(tag: &str) -> (Cache, PathBuf) {
        let dir = std::env::current_dir().unwrap().join(format!(
            "target/receiptvet-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        (Cache::new(Some(dir.clone())), dir)
    }

    #[test]
    fn roundtrip_corruption_self_heals_and_prune() {
        let (cache, dir) = temp_cache("cache");
        let output = Value::obj(vec![("sum", Value::i(42))]);
        assert!(cache.get("deadbeef").is_none());
        cache.put("deadbeef", "sum", &output).unwrap();
        assert_eq!(cache.get("deadbeef"), Some(output.clone()));
        // Tamper: hash check must reject, caller recomputes.
        let path = dir.join("deadbeef.json");
        let tampered = std::fs::read_to_string(&path).unwrap().replace("42", "43");
        std::fs::write(&path, tampered).unwrap();
        assert!(cache.get("deadbeef").is_none());
        assert_eq!(cache.stats().corrupt, 1);
        cache.put("deadbeef", "sum", &output).unwrap();
        cache.put("cafef00d", "sum", &output).unwrap();
        assert_eq!(cache.prune(1).unwrap(), 1);
        assert_eq!(cache.stats().entries, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_binds_tool_version_and_args() {
        let args = crate::json::parse(r#"{"text":"hi"}"#).unwrap();
        let a = cache_key("echo", "1", &args);
        assert_ne!(a, cache_key("echo", "2", &args));
        assert_ne!(a, cache_key("upper", "1", &args));
        // Key order in args does not matter.
        let x = crate::json::parse(r#"{"a":1,"b":2}"#).unwrap();
        let y = crate::json::parse(r#"{"b":2,"a":1}"#).unwrap();
        assert_eq!(cache_key("t", "1", &x), cache_key("t", "1", &y));
    }
}
