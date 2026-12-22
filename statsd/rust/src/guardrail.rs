//! Guardrail telemetry and internal metadata reporting (`StatsdStats`) for Android 17 `statsd`.
//!
//! Tracks lock-free hot-path counters alongside bounded per-atom, per-config,
//! and pulled-atom telemetry maps, serializes `StatsdStatsReport` for
//! `IStatsd::getMetadata()`, and formats human-readable `dumpsys stats` output.

use std::fmt::Write as FmtWrite;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::proto_wire::ProtoWriter;
use crate::simd::FastMap;
use crate::types::ConfigKey;

/// Maximum distinct atom IDs tracked in `StatsdStats` to bound telemetry memory.
pub const MAX_ATOM_STATS: usize = 2048;
/// Maximum distinct `ConfigKey` entries tracked in `StatsdStats`.
pub const MAX_CONFIG_STATS: usize = 256;
/// Maximum distinct pulled atom IDs tracked in `StatsdStats`.
pub const MAX_PULLED_ATOM_STATS: usize = 512;
/// Maximum timestamp entries retained per config event list (matches AOSP `kMaxTimestampCount`).
pub const MAX_TIMESTAMPS_PER_CONFIG: usize = 20;
/// Maximum recent anomaly declarations retained for `dumpsys stats`.
pub const MAX_ANOMALY_RECORDS: usize = 256;

/// Per-atom logging statistics.
#[derive(Debug, Clone, Default)]
struct AtomStat {
    count: u64,
    last_timestamp_sec: i64,
}

/// Per-configuration lifecycle and guardrail statistics.
#[derive(Debug, Clone, Default)]
struct ConfigStat {
    creation_time_sec: i32,
    deletion_time_sec: i32,
    is_valid: bool,
    broadcast_sent_times: Vec<i32>,
    data_drop_times: Vec<i32>,
    anomaly_count: u64,
}

/// Per-pulled-atom latency and reliability statistics.
#[derive(Debug, Clone, Default)]
struct PulledAtomStat {
    total_pull: u64,
    pull_failed: u64,
    total_latency_ns: u128,
    max_latency_ns: i64,
}

/// Recorded anomaly declaration entry.
#[derive(Debug, Clone)]
struct AnomalyRecord {
    key: ConfigKey,
    alert_id: i64,
    timestamp_sec: i32,
}

/// Mutex-protected telemetry state.
#[derive(Debug)]
struct StatsInner {
    stats_begin_time_sec: i32,
    atom_stats: FastMap<i32, AtomStat>,
    overflow_atom_events: u64,
    config_stats: FastMap<ConfigKey, ConfigStat>,
    pulled_atom_stats: FastMap<i32, PulledAtomStat>,
    anomalies: Vec<AnomalyRecord>,
}

impl StatsInner {
    fn new(now_sec: i32) -> Self {
        Self {
            stats_begin_time_sec: now_sec,
            atom_stats: FastMap::default(),
            overflow_atom_events: 0,
            config_stats: FastMap::default(),
            pulled_atom_stats: FastMap::default(),
            anomalies: Vec::new(),
        }
    }
}

/// Thread-safe internal telemetry collector matching Android `statsd`'s `StatsdStats`.
pub struct StatsdStats {
    total_atoms_logged: AtomicU64,
    atoms_dropped: AtomicU64,
    parse_errors: AtomicU64,
    total_broadcasts_sent: AtomicU64,
    total_data_dropped: AtomicU64,
    total_anomalies_declared: AtomicU64,
    current_memory_bytes: AtomicUsize,
    peak_memory_bytes: AtomicUsize,
    inner: Mutex<StatsInner>,
}

impl Default for StatsdStats {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsdStats {
    /// Creates a new `StatsdStats` instance anchored at the current wall-clock time.
    pub fn new() -> Self {
        Self {
            total_atoms_logged: AtomicU64::new(0),
            atoms_dropped: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
            total_broadcasts_sent: AtomicU64::new(0),
            total_data_dropped: AtomicU64::new(0),
            total_anomalies_declared: AtomicU64::new(0),
            current_memory_bytes: AtomicUsize::new(0),
            peak_memory_bytes: AtomicUsize::new(0),
            inner: Mutex::new(StatsInner::new(now_unix_sec())),
        }
    }

    /// Records a logged atom event using the current wall-clock timestamp,
    /// bounded to [`MAX_ATOM_STATS`] distinct atom IDs.
    pub fn note_atom_logged(&self, atom_id: i32) {
        self.note_atom_logged_at(atom_id, now_unix_sec() as i64);
    }

    /// Records a logged atom event with an explicit timestamp, bounded to
    /// [`MAX_ATOM_STATS`] distinct atom IDs.
    pub fn note_atom_logged_at(&self, atom_id: i32, timestamp_sec: i64) {
        self.total_atoms_logged.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.lock_inner();
        if let Some(entry) = inner.atom_stats.get_mut(&atom_id) {
            entry.count = entry.count.saturating_add(1);
            entry.last_timestamp_sec = timestamp_sec;
        } else if inner.atom_stats.len() < MAX_ATOM_STATS {
            inner.atom_stats.insert(
                atom_id,
                AtomStat {
                    count: 1,
                    last_timestamp_sec: timestamp_sec,
                },
            );
        } else {
            inner.overflow_atom_events = inner.overflow_atom_events.saturating_add(1);
        }
    }

    /// Records a single dropped event (e.g., bounded socket queue overflow).
    #[inline]
    pub fn note_event_dropped(&self) {
        self.note_atom_dropped(1);
    }

    /// Records `count` dropped atom events (e.g., socket buffer or queue overflow).
    pub fn note_atom_dropped(&self, count: u64) {
        self.atoms_dropped.fetch_add(count, Ordering::Relaxed);
    }

    /// Records a malformed or unparseable log event.
    pub fn note_parse_error(&self) {
        self.parse_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Records receipt of a valid `StatsdConfig`.
    pub fn note_config_received(&self, key: ConfigKey) {
        self.note_config_received_with_validity(key, true);
    }

    /// Records receipt of a `StatsdConfig` and whether validation succeeded.
    pub fn note_config_received_with_validity(&self, key: ConfigKey, valid: bool) {
        let now = now_unix_sec();
        let mut inner = self.lock_inner();
        if let Some(stat) = inner.config_stats.get_mut(&key) {
            stat.creation_time_sec = now;
            stat.deletion_time_sec = 0;
            stat.is_valid = valid;
        } else if inner.config_stats.len() < MAX_CONFIG_STATS {
            inner.config_stats.insert(
                key,
                ConfigStat {
                    creation_time_sec: now,
                    deletion_time_sec: 0,
                    is_valid: valid,
                    broadcast_sent_times: Vec::new(),
                    data_drop_times: Vec::new(),
                    anomaly_count: 0,
                },
            );
        }
    }

    /// Records removal of a `StatsdConfig`.
    pub fn note_config_removed(&self, key: ConfigKey) {
        let now = now_unix_sec();
        let mut inner = self.lock_inner();
        if let Some(stat) = inner.config_stats.get_mut(&key) {
            stat.deletion_time_sec = now;
        } else if inner.config_stats.len() < MAX_CONFIG_STATS {
            inner.config_stats.insert(
                key,
                ConfigStat {
                    creation_time_sec: 0,
                    deletion_time_sec: now,
                    is_valid: false,
                    broadcast_sent_times: Vec::new(),
                    data_drop_times: Vec::new(),
                    anomaly_count: 0,
                },
            );
        }
    }

    /// Records a guardrail data drop for `key`.
    pub fn note_data_dropped(&self, key: ConfigKey) {
        self.total_data_dropped.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_sec();
        let mut inner = self.lock_inner();
        if let Some(stat) = get_or_insert_config(&mut inner.config_stats, key) {
            push_bounded_ts(&mut stat.data_drop_times, now);
        }
    }

    /// Records a report-available broadcast sent for `key`.
    pub fn note_broadcast_sent(&self, key: ConfigKey) {
        self.total_broadcasts_sent.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_sec();
        let mut inner = self.lock_inner();
        if let Some(stat) = get_or_insert_config(&mut inner.config_stats, key) {
            push_bounded_ts(&mut stat.broadcast_sent_times, now);
        }
    }

    /// Records an anomaly declaration for `key` and `alert_id`.
    pub fn note_anomaly_declared(&self, key: ConfigKey, alert_id: i64) {
        self.total_anomalies_declared.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_sec();
        let mut inner = self.lock_inner();
        if let Some(stat) = get_or_insert_config(&mut inner.config_stats, key) {
            stat.anomaly_count = stat.anomaly_count.saturating_add(1);
        }
        if inner.anomalies.len() >= MAX_ANOMALY_RECORDS {
            inner.anomalies.remove(0);
        }
        inner.anomalies.push(AnomalyRecord {
            key,
            alert_id,
            timestamp_sec: now,
        });
    }

    /// Records a pulled-atom invocation, its latency in nanoseconds, and success/failure.
    pub fn note_pull(&self, atom_id: i32, latency_ns: i64, success: bool) {
        let clamped_latency = latency_ns.max(0);
        let mut inner = self.lock_inner();
        let stat = if let Some(existing) = inner.pulled_atom_stats.get_mut(&atom_id) {
            existing
        } else if inner.pulled_atom_stats.len() < MAX_PULLED_ATOM_STATS {
            inner
                .pulled_atom_stats
                .entry(atom_id)
                .or_insert_with(PulledAtomStat::default)
        } else {
            return;
        };

        stat.total_pull = stat.total_pull.saturating_add(1);
        if !success {
            stat.pull_failed = stat.pull_failed.saturating_add(1);
        }
        stat.total_latency_ns = stat.total_latency_ns.saturating_add(clamped_latency as u128);
        if clamped_latency > stat.max_latency_ns {
            stat.max_latency_ns = clamped_latency;
        }
    }

    /// Updates current estimated `statsd` memory usage and high-water mark.
    pub fn note_memory_bytes(&self, bytes: usize) {
        self.current_memory_bytes.store(bytes, Ordering::Relaxed);
        self.peak_memory_bytes.fetch_max(bytes, Ordering::Relaxed);
    }

    /// Alias for [`Self::write_metadata_proto`] used by `StatsService::collect_metadata_bytes`.
    #[inline]
    pub fn write_metadata(&self, writer: &mut ProtoWriter) {
        self.write_metadata_proto(writer);
    }

    /// Encodes `StatsdStatsReport` protobuf wire bytes for `IStatsd::getMetadata()`.
    ///
    /// Wire field numbers match AOSP `StatsdStats.cpp`:
    /// - 1: `begin_time_sec` (int32)
    /// - 2: `end_time_sec` (int32)
    /// - 3: repeated `ConfigStats` (1=uid, 2=id, 3=creation, 4=deletion, 9=valid, 10=broadcast, 11=data_drop_time)
    /// - 7: repeated `AtomStats` (1=tag, 2=count)
    /// - 10: repeated `PulledAtomStats` (1=atom_id, 2=total_pull, 5=avg_ns, 6=max_ns, 12=pull_failed)
    /// - 16: repeated `LogLossStats` (1=time, 2=count, 3=last_error)
    /// - 18: `EventQueueOverflow` (1=count)
    pub fn write_metadata_proto(&self, writer: &mut ProtoWriter) {
        let now = now_unix_sec();
        let atoms_dropped = self.atoms_dropped.load(Ordering::Relaxed);
        let parse_errors = self.parse_errors.load(Ordering::Relaxed);

        let inner = self.lock_inner();

        writer.write_i32(1, inner.stats_begin_time_sec);
        writer.write_i32(2, now);

        // Field 3: repeated ConfigStats (FIELD_ID_CONFIG_STATS = 3)
        let mut config_keys: Vec<ConfigKey> = inner.config_stats.keys().copied().collect();
        config_keys.sort_by_key(|k| (k.uid, k.id));
        for key in config_keys {
            if let Some(cfg) = inner.config_stats.get(&key) {
                let mut sub = ProtoWriter::new();
                sub.write_i32(1, key.uid);
                sub.write_i64(2, key.id);
                sub.write_i32(3, cfg.creation_time_sec);
                if cfg.deletion_time_sec != 0 {
                    sub.write_i32(4, cfg.deletion_time_sec);
                }
                sub.write_bool(9, cfg.is_valid);
                for &ts in &cfg.broadcast_sent_times {
                    sub.write_i32(10, ts);
                }
                for &ts in &cfg.data_drop_times {
                    sub.write_i32(11, ts);
                }
                writer.write_bytes(3, sub.as_slice());
            }
        }

        // Field 7: repeated AtomStats (FIELD_ID_ATOM_STATS = 7)
        let mut atom_ids: Vec<i32> = inner.atom_stats.keys().copied().collect();
        atom_ids.sort_unstable();
        for atom_id in atom_ids {
            if let Some(stat) = inner.atom_stats.get(&atom_id) {
                let mut sub = ProtoWriter::new();
                sub.write_i32(1, atom_id);
                sub.write_i32(2, i32::try_from(stat.count).unwrap_or(i32::MAX));
                writer.write_bytes(7, sub.as_slice());
            }
        }

        // Field 10: repeated PulledAtomStats (FIELD_ID_PULLED_ATOM_STATS = 10)
        let mut pulled_ids: Vec<i32> = inner.pulled_atom_stats.keys().copied().collect();
        pulled_ids.sort_unstable();
        for atom_id in pulled_ids {
            if let Some(p) = inner.pulled_atom_stats.get(&atom_id) {
                let avg_ns = if p.total_pull > 0 {
                    i64::try_from(p.total_latency_ns / (p.total_pull as u128)).unwrap_or(i64::MAX)
                } else {
                    0
                };
                let mut sub = ProtoWriter::new();
                sub.write_i32(1, atom_id);
                sub.write_i64(2, i64::try_from(p.total_pull).unwrap_or(i64::MAX));
                sub.write_i64(5, avg_ns);
                sub.write_i64(6, p.max_latency_ns);
                sub.write_i64(12, i64::try_from(p.pull_failed).unwrap_or(i64::MAX));
                writer.write_bytes(10, sub.as_slice());
            }
        }

        // Field 16: repeated LogLossStats (FIELD_ID_LOGGER_ERROR_STATS = 16)
        if atoms_dropped > 0 || parse_errors > 0 {
            let mut sub = ProtoWriter::new();
            sub.write_i32(1, now);
            let total_loss = atoms_dropped.saturating_add(parse_errors);
            sub.write_i32(2, i32::try_from(total_loss).unwrap_or(i32::MAX));
            if parse_errors > 0 {
                sub.write_i32(3, i32::try_from(parse_errors).unwrap_or(i32::MAX));
            }
            writer.write_bytes(16, sub.as_slice());
        }

        // Field 18: EventQueueOverflow (FIELD_ID_OVERFLOW = 18)
        if atoms_dropped > 0 {
            let mut sub = ProtoWriter::new();
            sub.write_i32(1, i32::try_from(atoms_dropped).unwrap_or(i32::MAX));
            writer.write_bytes(18, sub.as_slice());
        }
    }

    /// Formats a concise telemetry summary for `StatsService::on_dump` (`dumpsys stats`).
    pub fn dump_summary(&self) -> String {
        let tracked_mem = self.current_memory_bytes.load(Ordering::Relaxed);
        let active_configs = {
            let inner = self.lock_inner();
            inner
                .config_stats
                .values()
                .filter(|c| c.is_valid && c.deletion_time_sec == 0)
                .count()
        };
        self.dump_text(active_configs, 0, tracked_mem)
    }

    /// Formats a human-readable telemetry summary for `dumpsys stats`.
    pub fn dump_text(
        &self,
        active_configs: usize,
        uid_count: usize,
        total_mem_bytes: usize,
    ) -> String {
        let now = now_unix_sec();
        let total_logged = self.total_atoms_logged.load(Ordering::Relaxed);
        let dropped = self.atoms_dropped.load(Ordering::Relaxed);
        let parse_errors = self.parse_errors.load(Ordering::Relaxed);
        let broadcasts = self.total_broadcasts_sent.load(Ordering::Relaxed);
        let data_drops = self.total_data_dropped.load(Ordering::Relaxed);
        let anomalies_total = self.total_anomalies_declared.load(Ordering::Relaxed);
        let tracked_mem = self.current_memory_bytes.load(Ordering::Relaxed);
        let peak_mem = self
            .peak_memory_bytes
            .load(Ordering::Relaxed)
            .max(total_mem_bytes);

        let inner = self.lock_inner();
        let mut out = String::with_capacity(2048);

        let _ = writeln!(out, "=== statsd (Rust) StatsdStats ===");
        let _ = writeln!(
            out,
            "Stats collection window: {} .. {} ({}s)",
            inner.stats_begin_time_sec,
            now,
            now.saturating_sub(inner.stats_begin_time_sec)
        );
        let _ = writeln!(
            out,
            "Active configs: {} | UID map entries: {}",
            active_configs, uid_count
        );
        let _ = writeln!(
            out,
            "Memory: total={} B ({:.2} KiB) | tracked={} B | peak={} B ({:.2} KiB)",
            total_mem_bytes,
            total_mem_bytes as f64 / 1024.0,
            tracked_mem,
            peak_mem,
            peak_mem as f64 / 1024.0
        );
        let _ = writeln!(
            out,
            "Atoms: logged={} | distinct={}/{} | overflow={} | dropped={} | parse_errors={}",
            total_logged,
            inner.atom_stats.len(),
            MAX_ATOM_STATS,
            inner.overflow_atom_events,
            dropped,
            parse_errors
        );
        let _ = writeln!(
            out,
            "Guardrails: broadcasts_sent={} | data_dropped={} | anomalies_declared={}",
            broadcasts, data_drops, anomalies_total
        );

        if !inner.config_stats.is_empty() {
            let _ = writeln!(out, "\nConfig Stats ({}):", inner.config_stats.len());
            let mut keys: Vec<ConfigKey> = inner.config_stats.keys().copied().collect();
            keys.sort_by_key(|k| (k.uid, k.id));
            for key in keys {
                if let Some(cfg) = inner.config_stats.get(&key) {
                    let _ = writeln!(
                        out,
                        "  ConfigKey({}, {}): valid={} created={} deleted={} broadcasts={} drops={} anomalies={}",
                        key.uid,
                        key.id,
                        cfg.is_valid,
                        cfg.creation_time_sec,
                        cfg.deletion_time_sec,
                        cfg.broadcast_sent_times.len(),
                        cfg.data_drop_times.len(),
                        cfg.anomaly_count
                    );
                }
            }
        }

        if !inner.atom_stats.is_empty() {
            let mut atoms: Vec<(i32, u64, i64)> = inner
                .atom_stats
                .iter()
                .map(|(&id, s)| (id, s.count, s.last_timestamp_sec))
                .collect();
            atoms.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            let top_n = atoms.len().min(32);
            let _ = writeln!(
                out,
                "\nTop Atom Stats (showing {}/{}):",
                top_n,
                atoms.len()
            );
            for (atom_id, count, last_ts) in atoms.into_iter().take(top_n) {
                let _ = writeln!(
                    out,
                    "  atom {}: count={} last_ts={}",
                    atom_id, count, last_ts
                );
            }
        }

        if !inner.pulled_atom_stats.is_empty() {
            let _ = writeln!(
                out,
                "\nPulled Atom Stats ({}):",
                inner.pulled_atom_stats.len()
            );
            let mut pulled: Vec<i32> = inner.pulled_atom_stats.keys().copied().collect();
            pulled.sort_unstable();
            for atom_id in pulled {
                if let Some(p) = inner.pulled_atom_stats.get(&atom_id) {
                    let avg_ns = if p.total_pull > 0 {
                        p.total_latency_ns / (p.total_pull as u128)
                    } else {
                        0
                    };
                    let _ = writeln!(
                        out,
                        "  pulled atom {}: total={} failed={} avg_ns={} max_ns={}",
                        atom_id, p.total_pull, p.pull_failed, avg_ns, p.max_latency_ns
                    );
                }
            }
        }

        if !inner.anomalies.is_empty() {
            let _ = writeln!(out, "\nRecent Anomalies ({}):", inner.anomalies.len());
            for rec in inner.anomalies.iter().rev().take(16) {
                let _ = writeln!(
                    out,
                    "  ts={} ConfigKey({}, {}) alert_id={}",
                    rec.timestamp_sec, rec.key.uid, rec.key.id, rec.alert_id
                );
            }
        }

        out
    }

    /// Resets all counters and bounded telemetry maps and restarts the collection window.
    pub fn reset(&self) {
        self.total_atoms_logged.store(0, Ordering::Relaxed);
        self.atoms_dropped.store(0, Ordering::Relaxed);
        self.parse_errors.store(0, Ordering::Relaxed);
        self.total_broadcasts_sent.store(0, Ordering::Relaxed);
        self.total_data_dropped.store(0, Ordering::Relaxed);
        self.total_anomalies_declared.store(0, Ordering::Relaxed);
        self.current_memory_bytes.store(0, Ordering::Relaxed);
        self.peak_memory_bytes.store(0, Ordering::Relaxed);

        let mut inner = self.lock_inner();
        *inner = StatsInner::new(now_unix_sec());
    }

    #[inline]
    fn lock_inner(&self) -> std::sync::MutexGuard<'_, StatsInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn get_or_insert_config(
    map: &mut FastMap<ConfigKey, ConfigStat>,
    key: ConfigKey,
) -> Option<&mut ConfigStat> {
    if map.contains_key(&key) {
        return map.get_mut(&key);
    }
    if map.len() >= MAX_CONFIG_STATS {
        return None;
    }
    Some(map.entry(key).or_insert_with(ConfigStat::default))
}

fn push_bounded_ts(vec: &mut Vec<i32>, ts: i32) {
    if vec.len() >= MAX_TIMESTAMPS_PER_CONFIG {
        vec.remove(0);
    }
    vec.push(ts);
}

#[inline]
fn now_unix_sec() -> i32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    i32::try_from(secs).unwrap_or(i32::MAX)
}
