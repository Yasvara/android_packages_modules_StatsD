//! Puller callback registry, cooldown cache, and pull telemetry for Android 17 `statsd`.
//!
//! Manages `(uid, atom_id)` puller registrations with strict memory bounds
//! (`MAX_PULLERS = 512`, `MAX_CACHED_EVENTS_PER_PULLER = 2048`), thread-safe
//! interior mutability (mirroring C++ `StatsPullerManager::mLock` + per-puller
//! `StatsPuller::mLock`), cooldown-based response caching, and latency/failure
//! statistics.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::simd::FastMap;
use crate::types::*;

/// Maximum number of concurrently registered `(uid, atom_id)` pullers.
pub const MAX_PULLERS: usize = 512;

/// Maximum number of cached [`LogEvent`]s retained per puller.
pub const MAX_CACHED_EVENTS_PER_PULLER: usize = 2048;

/// Maximum number of additive field indices stored per puller registration.
pub const MAX_ADDITIVE_FIELDS: usize = 64;

/// Nanoseconds per millisecond.
const NS_PER_MS: i64 = 1_000_000;

/// Minimum allowed cooldown (1 second, matching C++ `StatsPullerManager::kMinCoolDownNs`).
pub const MIN_COOL_DOWN_NS: i64 = 1_000_000_000;

/// Default cooldown (1 second) applied when a caller specifies a non-positive value.
pub const DEFAULT_COOL_DOWN_NS: i64 = MIN_COOL_DOWN_NS;

/// Default pull timeout (2 seconds) applied when a caller specifies a non-positive value.
pub const DEFAULT_TIMEOUT_NS: i64 = 2_000_000_000;

/// Maximum allowed pull timeout (10 seconds, matching C++ `StatsPullerManager::kMaxTimeoutNs`).
pub const MAX_TIMEOUT_NS: i64 = 10_000_000_000;

/// Errors returned by [`StatsPullerManager`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PullError {
    /// Maximum puller registration cap ([`MAX_PULLERS`]) has been reached.
    MaxPullersReached,
    /// No puller is registered for the requested `(uid, atom_id)` or `atom_id`.
    NotRegistered,
    /// Puller invocation exceeded its configured `timeout_ns`.
    Timeout,
    /// Remote Binder process died (`STATUS_DEAD_OBJECT`); puller was evicted.
    DeadObject,
    /// Underlying Binder / handler returned a failure status or message.
    HandlerFailed(String),
}

impl fmt::Display for PullError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxPullersReached => {
                write!(f, "maximum puller count ({MAX_PULLERS}) reached")
            }
            Self::NotRegistered => write!(f, "no puller registered for atom"),
            Self::Timeout => write!(f, "pull atom callback timed out"),
            Self::DeadObject => write!(f, "pull atom callback remote process died"),
            Self::HandlerFailed(msg) => write!(f, "pull atom handler failed: {msg}"),
        }
    }
}

impl std::error::Error for PullError {}

/// Callback trait implemented by native/Binder or internal Rust atom pullers.
pub trait PullAtomHandler: Send + Sync + fmt::Debug {
    /// Pulls fresh [`LogEvent`]s for `atom_id` within `timeout_ns`.
    fn pull(&self, atom_id: i32, timeout_ns: i64) -> Result<Vec<LogEvent>, PullError>;
}

/// Per-puller latency, cache, and failure telemetry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PullerStats {
    pub total_requests: u64,
    pub cache_hits: u64,
    pub live_pulls: u64,
    pub success_count: u64,
    pub failure_count: u64,
    pub timeout_count: u64,
    pub last_pull_latency_ns: u64,
    pub max_pull_latency_ns: u64,
    pub total_pull_latency_ns: u64,
    pub truncated_event_count: u64,
}

impl PullerStats {
    /// Returns mean live pull latency in nanoseconds, or `0` if no live pulls occurred.
    #[inline]
    pub fn avg_pull_latency_ns(&self) -> u64 {
        if self.live_pulls == 0 {
            0
        } else {
            self.total_pull_latency_ns / self.live_pulls
        }
    }

    fn merge(&mut self, other: &Self) {
        self.total_requests = self.total_requests.saturating_add(other.total_requests);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.live_pulls = self.live_pulls.saturating_add(other.live_pulls);
        self.success_count = self.success_count.saturating_add(other.success_count);
        self.failure_count = self.failure_count.saturating_add(other.failure_count);
        self.timeout_count = self.timeout_count.saturating_add(other.timeout_count);
        self.last_pull_latency_ns = other.last_pull_latency_ns;
        self.max_pull_latency_ns = self.max_pull_latency_ns.max(other.max_pull_latency_ns);
        self.total_pull_latency_ns = self
            .total_pull_latency_ns
            .saturating_add(other.total_pull_latency_ns);
        self.truncated_event_count = self
            .truncated_event_count
            .saturating_add(other.truncated_event_count);
    }
}

/// Metadata, cooldown cache, and optional handler for a single `(uid, atom_id)` puller.
#[derive(Debug)]
pub struct PullerEntry {
    pub uid: i32,
    pub atom_id: i32,
    pub cool_down_ns: i64,
    pub timeout_ns: i64,
    pub additive_fields: Vec<i32>,
    pub handler: Option<Arc<dyn PullAtomHandler>>,
    last_pull_time_ns: Option<i64>,
    has_good_data: bool,
    cached_events: Vec<LogEvent>,
    pub stats: PullerStats,
}

impl PullerEntry {
    #[inline]
    fn is_within_cooldown(&self, now_ns: i64) -> bool {
        match self.last_pull_time_ns {
            Some(last_ns) => {
                now_ns >= last_ns && now_ns.saturating_sub(last_ns) < self.cool_down_ns
            }
            None => false,
        }
    }

    fn store_cache(&mut self, now_ns: i64, mut events: Vec<LogEvent>) {
        if events.len() > MAX_CACHED_EVENTS_PER_PULLER {
            let dropped = (events.len() - MAX_CACHED_EVENTS_PER_PULLER) as u64;
            events.truncate(MAX_CACHED_EVENTS_PER_PULLER);
            events.shrink_to_fit();
            self.stats.truncated_event_count =
                self.stats.truncated_event_count.saturating_add(dropped);
        }
        self.last_pull_time_ns = Some(now_ns);
        self.has_good_data = true;
        self.cached_events = events;
    }

    fn clear_cache_inner(&mut self) -> usize {
        let cleared = self.cached_events.len();
        self.cached_events.clear();
        self.cached_events.shrink_to_fit();
        self.last_pull_time_ns = None;
        self.has_good_data = false;
        cleared
    }
}

/// Normalizes a cooldown duration in nanoseconds using C++ `StatsPullerManager` bounds.
#[inline]
fn normalize_cool_down_ns(cool_down_ns: i64) -> i64 {
    if cool_down_ns <= 0 {
        DEFAULT_COOL_DOWN_NS
    } else {
        cool_down_ns.max(MIN_COOL_DOWN_NS)
    }
}

/// Normalizes a pull timeout duration in nanoseconds using C++ `StatsPullerManager` bounds.
#[inline]
fn normalize_timeout_ns(timeout_ns: i64) -> i64 {
    if timeout_ns <= 0 {
        DEFAULT_TIMEOUT_NS
    } else {
        timeout_ns.min(MAX_TIMEOUT_NS)
    }
}

/// Manages registered atom pullers, cooldown caching, boot-registration state,
/// and per-puller latency/failure statistics.
///
/// Uses a two-level locking scheme (`pullers` map mutex + per-puller entry mutex)
/// matching C++ `StatsPullerManager::mLock` and `StatsPuller::mLock`, so callers
/// holding `Arc<StatsPullerManager>` never block unrelated pullers during a live pull.
#[derive(Debug)]
pub struct StatsPullerManager {
    pullers: Mutex<FastMap<(i32, i32), Arc<Mutex<PullerEntry>>>>,
    /// Indicates whether `system_server` has finished registering all boot-time pullers.
    pub all_pullers_from_boot_registered: AtomicBool,
}

impl Default for StatsPullerManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsPullerManager {
    /// Creates an empty [`StatsPullerManager`].
    pub fn new() -> Self {
        Self {
            pullers: Mutex::new(FastMap::default()),
            all_pullers_from_boot_registered: AtomicBool::new(false),
        }
    }

    /// Registers or replaces a puller callback metadata entry for `(uid, atom_id)`
    /// from `IStatsd.aidl` (`cool_down_millis` and `timeout_millis` in milliseconds).
    ///
    /// Enforces [`MAX_PULLERS`] for new keys while allowing in-place updates of
    /// already-registered `(uid, atom_id)` entries.
    pub fn register_pull_atom_callback(
        &self,
        uid: i32,
        atom_id: i32,
        cool_down_millis: i64,
        timeout_millis: i64,
        additive_fields: Vec<i32>,
    ) -> Result<(), PullError> {
        let cool_down_ns = if cool_down_millis > 0 {
            cool_down_millis.saturating_mul(NS_PER_MS)
        } else {
            0
        };
        let timeout_ns = if timeout_millis > 0 {
            timeout_millis.saturating_mul(NS_PER_MS)
        } else {
            0
        };
        self.register_entry(
            uid,
            atom_id,
            normalize_cool_down_ns(cool_down_ns),
            normalize_timeout_ns(timeout_ns),
            additive_fields,
            None,
        )
    }

    /// Registers or replaces a puller callback with an explicit Rust/Binder
    /// [`PullAtomHandler`] (`cool_down_ns` and `timeout_ns` in nanoseconds).
    ///
    /// Enforces [`MAX_PULLERS`] for new keys while allowing in-place updates of
    /// already-registered `(uid, atom_id)` entries.
    pub fn register_pull_atom_callback_with_handler(
        &self,
        uid: i32,
        atom_id: i32,
        cool_down_ns: i64,
        timeout_ns: i64,
        additive_fields: Vec<i32>,
        handler: Arc<dyn PullAtomHandler>,
    ) -> Result<(), PullError> {
        self.register_entry(
            uid,
            atom_id,
            normalize_cool_down_ns(cool_down_ns),
            normalize_timeout_ns(timeout_ns),
            additive_fields,
            Some(handler),
        )
    }

    fn register_entry(
        &self,
        uid: i32,
        atom_id: i32,
        cool_down_ns: i64,
        timeout_ns: i64,
        mut additive_fields: Vec<i32>,
        handler: Option<Arc<dyn PullAtomHandler>>,
    ) -> Result<(), PullError> {
        if additive_fields.len() > MAX_ADDITIVE_FIELDS {
            additive_fields.truncate(MAX_ADDITIVE_FIELDS);
            additive_fields.shrink_to_fit();
        }

        let key = (uid, atom_id);
        let mut map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&key) && map.len() >= MAX_PULLERS {
            return Err(PullError::MaxPullersReached);
        }

        map.insert(
            key,
            Arc::new(Mutex::new(PullerEntry {
                uid,
                atom_id,
                cool_down_ns,
                timeout_ns,
                additive_fields,
                handler,
                last_pull_time_ns: None,
                has_good_data: false,
                cached_events: Vec::new(),
                stats: PullerStats::default(),
            })),
        );
        Ok(())
    }

    /// Unregisters the puller callback for `(uid, atom_id)`, releasing its handler and cache.
    pub fn unregister_pull_atom_callback(&self, uid: i32, atom_id: i32) -> bool {
        let mut map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&(uid, atom_id)).is_some()
    }

    /// Marks that all boot-time pullers have been registered.
    #[inline]
    pub fn note_all_pullers_from_boot_registered(&self) {
        self.all_pullers_from_boot_registered
            .store(true, Ordering::Release);
    }

    /// Returns whether all boot-time pullers have been registered.
    #[inline]
    pub fn are_all_pullers_from_boot_registered(&self) -> bool {
        self.all_pullers_from_boot_registered
            .load(Ordering::Acquire)
    }

    /// Returns the number of registered pullers.
    #[inline]
    pub fn puller_count(&self) -> usize {
        self.pullers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns whether a puller is registered for `(uid, atom_id)`.
    #[inline]
    pub fn has_puller(&self, uid: i32, atom_id: i32) -> bool {
        self.pullers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(uid, atom_id))
    }

    /// Returns a cloned copy of the registered `additive_fields` for `(uid, atom_id)`.
    pub fn additive_fields(&self, uid: i32, atom_id: i32) -> Option<Vec<i32>> {
        let entry_arc = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&(uid, atom_id)).cloned()
        }?;
        let entry = entry_arc.lock().unwrap_or_else(|e| e.into_inner());
        Some(entry.additive_fields.clone())
    }

    /// Pulls `atom_id` from the puller registered under `uid`, honoring its
    /// cooldown cache.
    ///
    /// Mirrors C++ `StatsPuller::Pull`:
    /// - If `now_ns - last_pull_time_ns < cool_down_ns`, serves cached events (or
    ///   fails fast if the last pull failed/timed out within cooldown).
    /// - Otherwise invokes the handler, records latency/failure telemetry, discards
    ///   data and returns [`PullError::Timeout`] if elapsed time exceeds `timeout_ns`,
    ///   enforces [`MAX_CACHED_EVENTS_PER_PULLER`], and evicts the puller automatically
    ///   on [`PullError::DeadObject`].
    pub fn pull_for_uid(
        &self,
        uid: i32,
        atom_id: i32,
        now_ns: i64,
    ) -> Result<Vec<LogEvent>, PullError> {
        let entry_arc = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&(uid, atom_id)).cloned()
        }
        .ok_or(PullError::NotRegistered)?;

        let mut dead_object = false;
        let outcome = {
            let mut entry = entry_arc.lock().unwrap_or_else(|e| e.into_inner());
            entry.stats.total_requests = entry.stats.total_requests.saturating_add(1);

            if entry.is_within_cooldown(now_ns) {
                if entry.has_good_data {
                    entry.stats.cache_hits = entry.stats.cache_hits.saturating_add(1);
                    return Ok(entry.cached_events.clone());
                }
                return Err(PullError::HandlerFailed(
                    "previous pull failed within cooldown".to_string(),
                ));
            }

            let Some(handler) = entry.handler.clone() else {
                entry.stats.failure_count = entry.stats.failure_count.saturating_add(1);
                entry.last_pull_time_ns = Some(now_ns);
                entry.has_good_data = false;
                entry.cached_events.clear();
                return Err(PullError::HandlerFailed(
                    "no callback handler registered".to_string(),
                ));
            };

            let timeout_ns = entry.timeout_ns;
            let start = Instant::now();
            let result = handler.pull(atom_id, timeout_ns);
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;

            entry.stats.live_pulls = entry.stats.live_pulls.saturating_add(1);
            entry.stats.last_pull_latency_ns = elapsed_ns;
            entry.stats.max_pull_latency_ns = entry.stats.max_pull_latency_ns.max(elapsed_ns);
            entry.stats.total_pull_latency_ns = entry
                .stats
                .total_pull_latency_ns
                .saturating_add(elapsed_ns);

            match result {
                Ok(events) => {
                    if elapsed_ns > timeout_ns as u64 {
                        // Mirror C++ StatsPuller::Pull: discard timed-out data and fail.
                        entry.stats.timeout_count = entry.stats.timeout_count.saturating_add(1);
                        entry.stats.failure_count = entry.stats.failure_count.saturating_add(1);
                        entry.cached_events.clear();
                        entry.cached_events.shrink_to_fit();
                        entry.last_pull_time_ns = Some(now_ns);
                        entry.has_good_data = false;
                        Err(PullError::Timeout)
                    } else {
                        entry.stats.success_count = entry.stats.success_count.saturating_add(1);
                        entry.store_cache(now_ns, events);
                        Ok(entry.cached_events.clone())
                    }
                }
                Err(err) => {
                    entry.stats.failure_count = entry.stats.failure_count.saturating_add(1);
                    if matches!(err, PullError::Timeout) {
                        entry.stats.timeout_count = entry.stats.timeout_count.saturating_add(1);
                    }
                    if matches!(err, PullError::DeadObject) {
                        dead_object = true;
                    }
                    entry.cached_events.clear();
                    entry.cached_events.shrink_to_fit();
                    entry.last_pull_time_ns = Some(now_ns);
                    entry.has_good_data = false;
                    Err(err)
                }
            }
        };

        if dead_object {
            // Mirror C++ StatsPullerManager::PullLocked: remove dead client puller.
            let mut map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            if map
                .get(&(uid, atom_id))
                .is_some_and(|cur| Arc::ptr_eq(cur, &entry_arc))
            {
                map.remove(&(uid, atom_id));
            }
        }

        outcome
    }

    /// Pulls `atom_id` across all registered UIDs that handle `atom_id`, returning
    /// the combined events (each UID's cooldown cache is honored independently).
    ///
    /// Returns [`PullError::NotRegistered`] if no puller is registered for `atom_id`.
    pub fn pull(&self, atom_id: i32, now_ns: i64) -> Result<Vec<LogEvent>, PullError> {
        let uids: Vec<i32> = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.keys()
                .filter_map(|&(uid, aid)| if aid == atom_id { Some(uid) } else { None })
                .collect()
        };

        if uids.is_empty() {
            return Err(PullError::NotRegistered);
        }

        let mut combined = Vec::new();
        let mut last_err = None;
        let mut any_success = false;

        for uid in uids {
            match self.pull_for_uid(uid, atom_id, now_ns) {
                Ok(mut events) => {
                    any_success = true;
                    combined.append(&mut events);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        if any_success {
            Ok(combined)
        } else {
            Err(last_err.unwrap_or(PullError::NotRegistered))
        }
    }

    /// Invalidates the cooldown cache for `(uid, atom_id)` and returns the number
    /// of cached events cleared.
    pub fn force_clear_cache(&self, uid: i32, atom_id: i32) -> usize {
        let entry_arc = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&(uid, atom_id)).cloned()
        };
        match entry_arc {
            Some(arc) => arc
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear_cache_inner(),
            None => 0,
        }
    }

    /// Invalidates cooldown caches across all registered pullers (matching C++
    /// `StatsPullerManager::ForceClearPullerCache` and `service.rs` `clear-puller-cache`).
    ///
    /// Returns the total number of cached [`LogEvent`]s cleared.
    pub fn clear_cache(&self) -> usize {
        let entries: Vec<Arc<Mutex<PullerEntry>>> = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        let mut total_cleared = 0usize;
        for entry_arc in entries {
            let mut entry = entry_arc.lock().unwrap_or_else(|e| e.into_inner());
            total_cleared = total_cleared.saturating_add(entry.clear_cache_inner());
        }
        total_cleared
    }

    /// Alias for [`Self::clear_cache`].
    #[inline]
    pub fn clear_all_caches(&self) -> usize {
        self.clear_cache()
    }

    /// Proactively clears cached events for pullers whose cooldown window has expired
    /// at `now_ns` (mirrors C++ `StatsPullerManager::ClearPullerCacheIfNecessary`).
    ///
    /// Returns the total number of stale cached [`LogEvent`]s cleared.
    pub fn clear_cache_if_necessary(&self, now_ns: i64) -> usize {
        let entries: Vec<Arc<Mutex<PullerEntry>>> = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        let mut total_cleared = 0usize;
        for entry_arc in entries {
            let mut entry = entry_arc.lock().unwrap_or_else(|e| e.into_inner());
            if entry.last_pull_time_ns.is_some() && !entry.is_within_cooldown(now_ns) {
                total_cleared = total_cleared.saturating_add(entry.clear_cache_inner());
            }
        }
        total_cleared
    }

    /// Returns telemetry statistics for a specific `(uid, atom_id)` puller.
    pub fn stats(&self, uid: i32, atom_id: i32) -> Option<PullerStats> {
        let entry_arc = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&(uid, atom_id)).cloned()
        }?;
        let entry = entry_arc.lock().unwrap_or_else(|e| e.into_inner());
        Some(entry.stats.clone())
    }

    /// Aggregates latency, cache, and failure telemetry across all registered pullers.
    pub fn aggregate_stats(&self) -> PullerStats {
        let entries: Vec<Arc<Mutex<PullerEntry>>> = {
            let map = self.pullers.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        let mut agg = PullerStats::default();
        for entry_arc in entries {
            let entry = entry_arc.lock().unwrap_or_else(|e| e.into_inner());
            agg.merge(&entry.stats);
        }
        agg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Debug)]
    struct MockHandler {
        calls: AtomicUsize,
        count: usize,
        fail: Option<PullError>,
    }

    impl PullAtomHandler for MockHandler {
        fn pull(&self, atom_id: i32, _timeout_ns: i64) -> Result<Vec<LogEvent>, PullError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if let Some(err) = &self.fail {
                return Err(err.clone());
            }
            Ok((0..self.count)
                .map(|_| LogEvent {
                    atom_id,
                    elapsed_timestamp_ns: 0,
                    wall_clock_timestamp_ns: 0,
                    log_uid: 1000,
                    log_pid: 1,
                    values: Vec::new(),
                    annotations: Vec::new(),
                    is_valid: true,
                    state_nested: false,
                    reset_state: None,
                    default_state: None,
                    truncate_timestamp: false,
                })
                .collect())
        }
    }

    #[test]
    fn service_api_and_max_pullers_cap() {
        let mgr = Arc::new(StatsPullerManager::new());
        for i in 0..MAX_PULLERS as i32 {
            assert!(mgr
                .register_pull_atom_callback(1000, 10_000 + i, 1000, 2000, vec![1, 2])
                .is_ok());
        }
        assert_eq!(
            mgr.register_pull_atom_callback(1000, 99_999, 1000, 2000, vec![]),
            Err(PullError::MaxPullersReached)
        );
        // In-place update still succeeds at cap.
        assert!(mgr
            .register_pull_atom_callback(1000, 10_000, 1500, 3000, vec![])
            .is_ok());
        assert!(mgr.unregister_pull_atom_callback(1000, 10_000));
        assert_eq!(mgr.puller_count(), MAX_PULLERS - 1);
    }

    #[test]
    fn cooldown_cache_and_event_cap_and_clear_cache() {
        let mgr = Arc::new(StatsPullerManager::new());
        let handler = Arc::new(MockHandler {
            calls: AtomicUsize::new(0),
            count: MAX_CACHED_EVENTS_PER_PULLER + 50,
            fail: None,
        });
        mgr.register_pull_atom_callback_with_handler(
            1000,
            10_001,
            2_000_000_000,
            2_000_000_000,
            vec![],
            handler.clone(),
        )
        .unwrap();

        let first = mgr.pull_for_uid(1000, 10_001, 10_000_000_000).unwrap();
        assert_eq!(first.len(), MAX_CACHED_EVENTS_PER_PULLER);
        assert_eq!(handler.calls.load(Ordering::Relaxed), 1);

        // Within 2s cooldown -> cache hit.
        let second = mgr.pull_for_uid(1000, 10_001, 11_000_000_000).unwrap();
        assert_eq!(second.len(), MAX_CACHED_EVENTS_PER_PULLER);
        assert_eq!(handler.calls.load(Ordering::Relaxed), 1);

        let cleared = mgr.clear_cache();
        assert_eq!(cleared, MAX_CACHED_EVENTS_PER_PULLER);

        // After clear_cache -> live pull again.
        let _ = mgr.pull_for_uid(1000, 10_001, 11_500_000_000).unwrap();
        assert_eq!(handler.calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn dead_object_auto_evicts_puller() {
        let mgr = Arc::new(StatsPullerManager::new());
        let handler = Arc::new(MockHandler {
            calls: AtomicUsize::new(0),
            count: 0,
            fail: Some(PullError::DeadObject),
        });
        mgr.register_pull_atom_callback_with_handler(
            1000,
            10_002,
            1_000_000_000,
            2_000_000_000,
            vec![],
            handler,
        )
        .unwrap();
        assert_eq!(
            mgr.pull_for_uid(1000, 10_002, 10_000_000_000),
            Err(PullError::DeadObject)
        );
        assert!(!mgr.has_puller(1000, 10_002));
    }
}
