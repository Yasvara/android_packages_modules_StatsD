//! Persistent storage management and disk guardrails for Android 17 `statsd`.
//!
//! Manages atomic, crash-consistent persistence of `StatsdConfig` payloads,
//! serialized `ConfigMetricsReport` dumps, metadata, and active-metric state
//! under `/data/misc/stats-*` while enforcing strict size, file-count, and
//! retention-age ceilings so telemetry storage can never exhaust `/data`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::simd::{crc32c_hw, FastMap};
use crate::types::ConfigKey;

/// Saved `StatsdConfig` files (`/data/misc/stats-service`).
pub const STATS_SERVICE_DIR: &str = "/data/misc/stats-service";
/// Saved `ConfigMetricsReport` files (`/data/misc/stats-data`).
pub const STATS_DATA_DIR: &str = "/data/misc/stats-data";
/// Saved `StatsdStatsReport` metadata files (`/data/misc/stats-metadata`).
pub const STATS_METADATA_DIR: &str = "/data/misc/stats-metadata";
/// Saved active-metric state files (`/data/misc/stats-active-metric`).
pub const STATS_ACTIVE_METRIC_DIR: &str = "/data/misc/stats-active-metric";

/// Maximum number of saved configurations loaded from disk.
pub const MAX_SAVED_CONFIGS: usize = 128;
/// Maximum allowed size of a single saved configuration file (2 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum allowed size of a single saved report file (10 MiB).
pub const MAX_REPORT_FILE_BYTES: usize = 10 * 1024 * 1024;

/// Default disk budget per storage directory (50 MiB).
pub const DEFAULT_MAX_STORAGE_BYTES: usize = 50 * 1024 * 1024;
/// Default maximum file count per storage directory.
pub const DEFAULT_MAX_STORAGE_FILES: usize = 500;
/// Default maximum file retention age (7 days).
pub const DEFAULT_MAX_STORAGE_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum filename length on Linux/Android filesystems (ext4/f2fs `NAME_MAX`).
const MAX_FILENAME_LEN: usize = 255;

/// `O_CLOEXEC` flag for Linux and Android targets.
#[cfg(unix)]
const O_CLOEXEC_FLAG: i32 = libc::O_CLOEXEC;

/// `O_NOFOLLOW` flag to prevent symlink TOCTOU races on reads.
#[cfg(unix)]
const O_NOFOLLOW_FLAG: i32 = libc::O_NOFOLLOW;

/// Monotonic counter to guarantee unique temporary filenames under concurrent writes.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persistent storage manager for `statsd` configs, reports, and metadata.
#[derive(Debug, Default, Clone, Copy)]
pub struct StorageManager;

impl StorageManager {
    /// Creates a new `StorageManager` handle.
    #[inline]
    pub fn new() -> Self {
        Self
    }

    /// Atomically writes `data` to `dir/filename`.
    pub fn write_file_atomic(dir: &str, filename: &str, data: &[u8]) -> Result<(), String> {
        validate_filename(filename)?;

        let dir_path = Path::new(dir);
        fs::create_dir_all(dir_path)
            .map_err(|e| format!("failed to ensure storage dir '{}': {}", dir, e))?;

        let crc = crc32c_hw(0, data);
        let pid = std::process::id();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{}.tmp.{}.{}.{:08x}", filename, pid, seq, crc);
        let tmp_path = dir_path.join(&tmp_name);
        let final_path = dir_path.join(filename);

        let write_result = (|| -> Result<(), String> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
                if O_CLOEXEC_FLAG != 0 {
                    opts.custom_flags(O_CLOEXEC_FLAG);
                }
            }

            let mut file = opts
                .open(&tmp_path)
                .map_err(|e| format!("failed to create temp file '{}': {}", tmp_name, e))?;

            file.write_all(data)
                .map_err(|e| format!("failed to write temp file '{}': {}", tmp_name, e))?;

            file.sync_all()
                .map_err(|e| format!("failed to fsync temp file '{}': {}", tmp_name, e))?;

            drop(file);

            fs::rename(&tmp_path, &final_path).map_err(|e| {
                format!(
                    "failed to atomically rename '{}' -> '{}': {}",
                    tmp_name, filename, e
                )
            })?;

            // Best-effort parent directory fsync to persist the rename entry.
            if let Ok(dir_handle) = File::open(dir_path) {
                let _ = dir_handle.sync_all();
            }

            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_result
    }

    /// Persists a `StatsdConfig` payload under [`STATS_SERVICE_DIR`].
    pub fn save_config(&self, key: ConfigKey, config_bytes: &[u8]) -> Result<(), String> {
        Self::save_config_in_dir(STATS_SERVICE_DIR, key, config_bytes)
    }

    /// Removes a persisted `StatsdConfig` from [`STATS_SERVICE_DIR`].
    #[inline]
    pub fn remove_config(&self, key: ConfigKey) {
        Self::delete_config(key);
    }

    /// Deletes a persisted `StatsdConfig` from [`STATS_SERVICE_DIR`].
    pub fn delete_config(key: ConfigKey) {
        Self::delete_config_in_dir(STATS_SERVICE_DIR, key);
    }

    /// Instance-method alias for [`Self::load_saved_configs`] used by `StatsService`.
    #[inline]
    pub fn load_all_configs(&self) -> Vec<(ConfigKey, Vec<u8>)> {
        Self::load_saved_configs()
    }

    /// Loads up to [`MAX_SAVED_CONFIGS`] valid saved configs from [`STATS_SERVICE_DIR`],
    /// skipping any file exceeding [`MAX_CONFIG_FILE_BYTES`].
    pub fn load_saved_configs() -> Vec<(ConfigKey, Vec<u8>)> {
        Self::load_saved_configs_from_dir(STATS_SERVICE_DIR)
    }

    /// Enforces storage guardrails and fsyncs all standard `statsd` storage directories.
    /// Returns the number of existing directories successfully synced.
    pub fn flush_all(&self) -> Result<usize, String> {
        Self::trim_all_default_dirs();
        let mut synced = 0usize;
        for dir in [
            STATS_SERVICE_DIR,
            STATS_DATA_DIR,
            STATS_METADATA_DIR,
            STATS_ACTIVE_METRIC_DIR,
        ] {
            if let Ok(dir_handle) = File::open(dir) {
                if dir_handle.sync_all().is_ok() {
                    synced += 1;
                }
            }
        }
        Ok(synced)
    }

    /// Persists a serialized `ConfigMetricsReport` under [`STATS_DATA_DIR`] and
    /// immediately enforces the 50 MiB / 500 files / 7-day storage guardrail.
    pub fn save_report(
        key: ConfigKey,
        timestamp_sec: i64,
        report_bytes: &[u8],
    ) -> Result<(), String> {
        Self::save_report_in_dir(STATS_DATA_DIR, key, timestamp_sec, report_bytes)
    }

    /// Loads all persisted reports for `key` from [`STATS_DATA_DIR`] in chronological
    /// order and removes each read report file from disk.
    pub fn load_and_delete_reports(key: ConfigKey) -> Vec<Vec<u8>> {
        Self::load_and_delete_reports_in_dir(STATS_DATA_DIR, key)
    }

    /// Enforces retention age, file count, and total byte caps on `dir`.
    pub fn trim_storage(dir: &str, max_bytes: usize, max_files: usize, max_age_secs: u64) {
        let dir_path = Path::new(dir);
        let entries = match fs::read_dir(dir_path) {
            Ok(rd) => rd,
            Err(_) => return,
        };

        let now = SystemTime::now();
        let max_age = Duration::from_secs(max_age_secs);
        let stale_tmp_age = Duration::from_secs(60);

        struct FileEntry {
            path: PathBuf,
            name: String,
            size: usize,
            mtime: SystemTime,
        }

        let mut kept: Vec<FileEntry> = Vec::new();
        let mut total_bytes: usize = 0;

        for entry in entries.flatten() {
            let path = entry.path();
            let file_name = match entry.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue,
            };

            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };

            if !meta.file_type().is_file() {
                continue;
            }

            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            let age = now.duration_since(mtime).unwrap_or(Duration::ZERO);

            // Clean up orphaned atomic-write temp files left behind by crashes.
            if file_name.starts_with('.') && file_name.contains(".tmp.") {
                if age >= stale_tmp_age {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }

            // Skip other dotfiles.
            if file_name.starts_with('.') {
                continue;
            }

            // Phase 1: age-based retention eviction.
            if max_age_secs > 0 && age > max_age {
                let _ = fs::remove_file(&path);
                continue;
            }

            let size = usize::try_from(meta.len()).unwrap_or(usize::MAX);
            total_bytes = total_bytes.saturating_add(size);
            kept.push(FileEntry {
                path,
                name: file_name,
                size,
                mtime,
            });
        }

        if kept.len() <= max_files && total_bytes <= max_bytes {
            return;
        }

        // Phase 2: oldest-first eviction for file count and total byte budgets.
        kept.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.name.cmp(&b.name)));

        let mut remaining_files = kept.len();
        for item in kept {
            if remaining_files <= max_files && total_bytes <= max_bytes {
                break;
            }
            if fs::remove_file(&item.path).is_ok() {
                remaining_files = remaining_files.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(item.size);
            }
        }
    }

    /// Runs default storage guardrails across all standard `statsd` data/metadata directories.
    pub fn trim_all_default_dirs() {
        for dir in [STATS_DATA_DIR, STATS_METADATA_DIR, STATS_ACTIVE_METRIC_DIR] {
            Self::trim_storage(
                dir,
                DEFAULT_MAX_STORAGE_BYTES,
                DEFAULT_MAX_STORAGE_FILES,
                DEFAULT_MAX_STORAGE_AGE_SECS,
            );
        }
    }

    /// Computes hardware-accelerated CRC32C checksum for storage payload verification.
    #[inline]
    pub fn payload_crc32c(data: &[u8]) -> u32 {
        crc32c_hw(0, data)
    }

    pub(crate) fn save_config_in_dir(
        dir: &str,
        key: ConfigKey,
        config_bytes: &[u8],
    ) -> Result<(), String> {
        if config_bytes.len() > MAX_CONFIG_FILE_BYTES {
            return Err(format!(
                "config payload too large ({} bytes > max {} bytes)",
                config_bytes.len(),
                MAX_CONFIG_FILE_BYTES
            ));
        }

        let filename = format!("{}_{}", key.uid, key.id);
        Self::write_file_atomic(dir, &filename, config_bytes)
    }

    pub(crate) fn delete_config_in_dir(dir: &str, key: ConfigKey) {
        let filename = format!("{}_{}", key.uid, key.id);
        if validate_filename(&filename).is_err() {
            return;
        }
        let path = Path::new(dir).join(filename);
        let _ = fs::remove_file(path);
    }

    pub(crate) fn load_saved_configs_from_dir(dir: &str) -> Vec<(ConfigKey, Vec<u8>)> {
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Vec::new(),
        };

        let mut loaded: FastMap<ConfigKey, Vec<u8>> = FastMap::default();
        let mut candidates: Vec<(String, PathBuf, ConfigKey)> = Vec::new();

        for entry in entries.flatten() {
            let file_name = match entry.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if file_name.starts_with('.') {
                continue;
            }
            let Some(key) = parse_config_filename(&file_name) else {
                continue;
            };
            candidates.push((file_name, entry.path(), key));
        }

        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        for (_name, path, key) in candidates {
            if loaded.len() >= MAX_SAVED_CONFIGS {
                break;
            }
            if let Ok(bytes) = read_regular_file_bounded(&path, MAX_CONFIG_FILE_BYTES) {
                loaded.insert(key, bytes);
            }
        }

        let mut out: Vec<(ConfigKey, Vec<u8>)> = loaded.into_iter().collect();
        out.sort_by_key(|(k, _)| (k.uid, k.id));
        out
    }

    pub(crate) fn save_report_in_dir(
        dir: &str,
        key: ConfigKey,
        timestamp_sec: i64,
        report_bytes: &[u8],
    ) -> Result<(), String> {
        if report_bytes.len() > MAX_REPORT_FILE_BYTES {
            return Err(format!(
                "report payload too large ({} bytes > max {} bytes)",
                report_bytes.len(),
                MAX_REPORT_FILE_BYTES
            ));
        }

        let crc = crc32c_hw(0, report_bytes);
        let filename = format!("{}_{}_{}_{:08x}", timestamp_sec, key.uid, key.id, crc);
        Self::write_file_atomic(dir, &filename, report_bytes)?;
        Self::trim_storage(
            dir,
            DEFAULT_MAX_STORAGE_BYTES,
            DEFAULT_MAX_STORAGE_FILES,
            DEFAULT_MAX_STORAGE_AGE_SECS,
        );
        Ok(())
    }

    pub(crate) fn load_and_delete_reports_in_dir(dir: &str, key: ConfigKey) -> Vec<Vec<u8>> {
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Vec::new(),
        };

        let mut matched: Vec<(i64, String, PathBuf, Option<u32>)> = Vec::new();
        for entry in entries.flatten() {
            let file_name = match entry.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if file_name.starts_with('.') {
                continue;
            }
            if let Some((ts, file_key, expected_crc)) = parse_report_filename(&file_name) {
                if file_key == key {
                    matched.push((ts, file_name, entry.path(), expected_crc));
                }
            }
        }

        matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut reports = Vec::with_capacity(matched.len());
        for (_ts, _name, path, expected_crc) in matched {
            let read_res = read_regular_file_bounded(&path, MAX_REPORT_FILE_BYTES);
            let _ = fs::remove_file(&path);
            if let Ok(bytes) = read_res {
                if let Some(crc) = expected_crc {
                    if crc32c_hw(0, &bytes) != crc {
                        continue;
                    }
                }
                reports.push(bytes);
            }
        }

        reports
    }
}

fn validate_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty() {
        return Err("filename cannot be empty".to_string());
    }
    if filename.len() > MAX_FILENAME_LEN {
        return Err(format!("filename exceeds {} bytes", MAX_FILENAME_LEN));
    }
    if filename == "." || filename == ".." {
        return Err(format!("invalid filename '{}'", filename));
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.contains("..")
    {
        return Err(format!(
            "filename '{}' contains forbidden path characters",
            filename
        ));
    }
    Ok(())
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat '{}': {}", path.display(), e))?;
    if !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if file_len > max_bytes {
        return Err(format!(
            "'{}' exceeds max size ({} > {} bytes)",
            path.display(),
            file_len,
            max_bytes
        ));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    open_opts.custom_flags(O_CLOEXEC_FLAG | O_NOFOLLOW_FLAG);
    let file = open_opts
        .open(path)
        .map_err(|e| format!("failed to open '{}': {}", path.display(), e))?;
    let mut buf = Vec::with_capacity(file_len);
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;

    if buf.len() > max_bytes {
        return Err(format!(
            "'{}' grew beyond max size ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn parse_config_filename(name: &str) -> Option<ConfigKey> {
    let (uid_str, id_str) = name.split_once('_')?;
    if id_str.contains('_') {
        return None;
    }
    let uid = uid_str.parse::<i32>().ok()?;
    let id = id_str.parse::<i64>().ok()?;
    Some(ConfigKey { uid, id })
}

fn parse_report_filename(name: &str) -> Option<(i64, ConfigKey, Option<u32>)> {
    let mut parts = name.split('_');
    let ts_str = parts.next()?;
    let uid_str = parts.next()?;
    let id_str = parts.next()?;
    let optional_crc = match parts.next() {
        Some(hex) if hex.len() == 8 => Some(u32::from_str_radix(hex, 16).ok()?),
        Some(_) => return None,
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    let ts = ts_str.parse::<i64>().ok()?;
    let uid = uid_str.parse::<i32>().ok()?;
    let id = id_str.parse::<i64>().ok()?;
    Some((ts, ConfigKey { uid, id }, optional_crc))
}
