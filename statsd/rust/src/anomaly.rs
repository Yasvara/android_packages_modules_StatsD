//! Sliding-window anomaly detection and periodic alarm tracking for Android 17 `statsd`.
//!
//! Implements:
//! - [`AnomalyTracker`]: Per-[`AlertConfig`] sliding-window threshold detector with
//!   bounded refractory-period tracking (`MAX_REFRACTORY_KEYS = 1024`) and bounded
//!   dimension/bucket history (`MAX_TRACKED_DIMENSION_KEYS = 1024`,
//!   `MAX_PAST_BUCKETS_PER_KEY = 1024`).
//! - [`AlarmTracker`]: Per-[`AlarmConfig`] periodic alarm scheduler that advances
//!   cleanly across elapsed intervals without wake-up storms.

use std::collections::VecDeque;

use crate::config_model::{AlarmConfig, AlertConfig};
use crate::simd::FastMap;
use crate::types::*;

/// Maximum number of dimension keys tracked in `refractory_ending_sec` per alert.
pub const MAX_REFRACTORY_KEYS: usize = 1024;

/// Maximum number of dimension keys tracked in sliding-window bucket history per alert.
pub const MAX_TRACKED_DIMENSION_KEYS: usize = 1024;

/// Maximum number of past buckets retained per dimension key to guard against
/// hostile `AlertConfig::num_buckets` values.
pub const MAX_PAST_BUCKETS_PER_KEY: usize = 1024;

/// Nanoseconds per second.
const NS_PER_SEC: i64 = 1_000_000_000;

/// Nanoseconds per millisecond.
const NS_PER_MS: i64 = 1_000_000;

/// A declared anomaly event emitted when a dimension key's sliding-window sum
/// exceeds `AlertConfig::trigger_if_sum_gt` outside its refractory period.
#[derive(Clone, Debug, PartialEq)]
pub struct AnomalyEvent {
    pub alert_id: i64,
    pub metric_id: i64,
    pub dimension_key: MetricDimensionKey,
    pub timestamp_ns: i64,
    pub observed_value: f64,
    pub threshold: f64,
    pub refractory_ending_sec: i64,
}

/// A single past bucket measurement stored in a dimension key's sliding window.
#[derive(Clone, Copy, Debug, PartialEq)]
struct BucketSample {
    bucket_num: i64,
    value: f64,
}

/// Rounds a nanosecond timestamp up to whole seconds, matching C++ `AnomalyTracker::declareAnomaly`
/// `((timestampNs + NS_PER_SEC - 1) / NS_PER_SEC)`.
#[inline]
fn ns_to_sec_ceil(timestamp_ns: i64) -> i64 {
    if timestamp_ns <= 0 {
        return timestamp_ns / NS_PER_SEC;
    }
    timestamp_ns.saturating_add(NS_PER_SEC - 1) / NS_PER_SEC
}

/// Per-[`AlertConfig`] sliding-window anomaly detector.
///
/// Tracks past bucket values per [`MetricDimensionKey`] and enforces a per-key
/// refractory period after each declared anomaly. Both `refractory_ending_sec`
/// and `past_buckets` are strictly bounded to prevent unbounded memory growth
/// under high-cardinality dimensions.
#[derive(Debug)]
pub struct AnomalyTracker {
    config: AlertConfig,
    /// Maps each dimension key to the elapsed timestamp (in seconds) when its
    /// refractory period expires. Strictly bounded at [`MAX_REFRACTORY_KEYS`].
    pub refractory_ending_sec: FastMap<MetricDimensionKey, i64>,
    /// Sliding window of recent bucket values per dimension key.
    past_buckets: FastMap<MetricDimensionKey, VecDeque<BucketSample>>,
    /// Total number of anomalies declared over the lifetime of this tracker.
    declared_count: u64,
    /// Total number of refractory evictions due to key cap enforcement.
    refractory_evictions: u64,
}

impl Default for AnomalyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyTracker {
    /// Creates a default [`AnomalyTracker`] (used by `StatsService` initialization).
    pub fn new() -> Self {
        Self::with_config(AlertConfig::default())
    }

    /// Creates a new [`AnomalyTracker`] for the given [`AlertConfig`].
    pub fn with_config(config: AlertConfig) -> Self {
        Self {
            config,
            refractory_ending_sec: FastMap::default(),
            past_buckets: FastMap::default(),
            declared_count: 0,
            refractory_evictions: 0,
        }
    }

    /// Returns the alert ID from the underlying [`AlertConfig`].
    #[inline]
    pub fn alert_id(&self) -> i64 {
        self.config.id
    }

    /// Returns the metric ID monitored by this alert.
    #[inline]
    pub fn metric_id(&self) -> i64 {
        self.config.metric_id
    }

    /// Returns a reference to the underlying [`AlertConfig`].
    #[inline]
    pub fn config(&self) -> &AlertConfig {
        &self.config
    }

    /// Returns the configured sliding window width in buckets (clamped to
    /// `[1, MAX_PAST_BUCKETS_PER_KEY + 1]`).
    #[inline]
    pub fn num_buckets(&self) -> usize {
        (self.config.num_buckets.max(1) as usize).min(MAX_PAST_BUCKETS_PER_KEY + 1)
    }

    /// Returns total anomalies declared so far.
    #[inline]
    pub fn declared_count(&self) -> u64 {
        self.declared_count
    }

    /// Returns total refractory map evictions triggered by the 1024-key cap.
    #[inline]
    pub fn refractory_evictions(&self) -> u64 {
        self.refractory_evictions
    }

    /// Periodic maintenance hook invoked by `StatsService` on bucket flushes and
    /// `informAnomalyAlarmFired` to reclaim expired refractory entries.
    ///
    /// Returns the number of expired refractory entries removed.
    pub fn check_expired(&mut self, now_ns: i64) -> usize {
        self.prune_expired_refractory_ns(now_ns)
    }

    /// Records a finalized past bucket value for `key` at `bucket_num`.
    ///
    /// Mirrors C++ `AnomalyTracker::addPastBucket`: rejects negative `bucket_num`,
    /// maintains at most `num_buckets - 1` past buckets per key (capped at
    /// [`MAX_PAST_BUCKETS_PER_KEY`]), and bounds total tracked keys to
    /// [`MAX_TRACKED_DIMENSION_KEYS`].
    pub fn add_past_bucket(&mut self, key: MetricDimensionKey, bucket_num: i64, value: f64) {
        let max_past = self.num_buckets().saturating_sub(1);
        if max_past == 0 || bucket_num < 0 || !value.is_finite() {
            return;
        }

        if !self.past_buckets.contains_key(&key)
            && self.past_buckets.len() >= MAX_TRACKED_DIMENSION_KEYS
        {
            self.evict_oldest_bucket_history();
        }

        let window = self
            .past_buckets
            .entry(key)
            .or_insert_with(|| VecDeque::with_capacity(max_past.min(32)));

        if let Some(existing) = window.iter_mut().find(|s| s.bucket_num == bucket_num) {
            existing.value = value;
        } else if window.back().map_or(true, |b| bucket_num > b.bucket_num) {
            window.push_back(BucketSample { bucket_num, value });
        } else {
            // Out-of-order past bucket: ignore if already outside newest bucket's window,
            // otherwise insert in ascending `bucket_num` order.
            let newest = window.back().map_or(bucket_num, |b| b.bucket_num);
            let min_keep = newest.saturating_sub((max_past as i64).saturating_sub(1));
            if bucket_num < min_keep {
                return;
            }
            let pos = window
                .iter()
                .position(|s| s.bucket_num > bucket_num)
                .unwrap_or(window.len());
            window.insert(pos, BucketSample { bucket_num, value });
        }

        let newest = window.back().map_or(bucket_num, |b| b.bucket_num);
        let min_bucket = newest.saturating_sub((max_past as i64).saturating_sub(1));
        while let Some(front) = window.front() {
            if front.bucket_num < min_bucket || window.len() > max_past {
                window.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns the sum of stored past buckets for `key` that fall within the
    /// sliding window `[current_bucket_num - (num_buckets - 1), current_bucket_num - 1]`.
    pub fn past_window_sum(&self, key: &MetricDimensionKey, current_bucket_num: i64) -> f64 {
        let window_size = self.num_buckets() as i64;
        if window_size <= 1 || current_bucket_num <= 0 {
            return 0.0;
        }
        let min_past_bucket = current_bucket_num.saturating_sub(window_size - 1);
        match self.past_buckets.get(key) {
            Some(samples) => samples
                .iter()
                .filter(|s| s.bucket_num >= min_past_bucket && s.bucket_num < current_bucket_num)
                .map(|s| s.value)
                .sum(),
            None => 0.0,
        }
    }

    /// Returns `true` if `key` is currently suppressed by an active refractory period
    /// at `timestamp_ns` (matches C++ `timestampNs < endingSec * NS_PER_SEC`).
    pub fn is_in_refractory_period(&self, timestamp_ns: i64, key: &MetricDimensionKey) -> bool {
        self.refractory_ending_sec
            .get(key)
            .is_some_and(|&ending_sec| timestamp_ns < ending_sec.saturating_mul(NS_PER_SEC))
    }

    /// Evaluates a single dimension key's current bucket value against the sliding
    /// window and threshold.
    ///
    /// If `past_sum + current_bucket_value > config.trigger_if_sum_gt` and `key` is
    /// not in its refractory period, declares an [`AnomalyEvent`] and arms the
    /// refractory period for `config.refractory_period_secs` (rounded up to whole
    /// seconds, matching C++ `AnomalyTracker::declareAnomaly`).
    pub fn detect_and_declare_anomaly(
        &mut self,
        timestamp_ns: i64,
        current_bucket_num: i64,
        key: &MetricDimensionKey,
        current_bucket_value: f64,
    ) -> Option<AnomalyEvent> {
        let total = self.past_window_sum(key, current_bucket_num) + current_bucket_value;
        if !total.is_finite() || total <= self.config.trigger_if_sum_gt {
            return None;
        }

        if self.is_in_refractory_period(timestamp_ns, key) {
            return None;
        }

        let refractory_secs = i64::from(self.config.refractory_period_secs.max(0));
        let ending_sec = if refractory_secs > 0 {
            let ending = ns_to_sec_ceil(timestamp_ns).saturating_add(refractory_secs);
            self.record_refractory(key.clone(), timestamp_ns, ending);
            ending
        } else {
            self.refractory_ending_sec.remove(key);
            timestamp_ns / NS_PER_SEC
        };
        self.declared_count = self.declared_count.saturating_add(1);

        Some(AnomalyEvent {
            alert_id: self.config.id,
            metric_id: self.config.metric_id,
            dimension_key: key.clone(),
            timestamp_ns,
            observed_value: total,
            threshold: self.config.trigger_if_sum_gt,
            refractory_ending_sec: ending_sec,
        })
    }

    /// Evaluates a batch of `(MetricDimensionKey, current_bucket_value)` readings
    /// and returns all newly triggered [`AnomalyEvent`]s.
    pub fn detect_anomalies(
        &mut self,
        timestamp_ns: i64,
        current_bucket_num: i64,
        readings: &[(MetricDimensionKey, f64)],
    ) -> Vec<AnomalyEvent> {
        let mut events = Vec::new();
        for (key, value) in readings {
            if let Some(ev) =
                self.detect_and_declare_anomaly(timestamp_ns, current_bucket_num, key, *value)
            {
                events.push(ev);
            }
        }
        events
    }

    /// Removes all refractory entries that have already expired at `now_sec`.
    /// Returns the number of entries removed.
    pub fn prune_expired_refractory(&mut self, now_sec: i64) -> usize {
        let before = self.refractory_ending_sec.len();
        self.refractory_ending_sec
            .retain(|_, &mut ending_sec| ending_sec > now_sec);
        let removed = before.saturating_sub(self.refractory_ending_sec.len());
        if self.refractory_ending_sec.is_empty() && self.refractory_ending_sec.capacity() > 64 {
            self.refractory_ending_sec.shrink_to_fit();
        }
        removed
    }

    /// Removes all refractory entries that have already expired at `now_ns`.
    fn prune_expired_refractory_ns(&mut self, now_ns: i64) -> usize {
        let before = self.refractory_ending_sec.len();
        self.refractory_ending_sec
            .retain(|_, &mut ending_sec| now_ns < ending_sec.saturating_mul(NS_PER_SEC));
        let removed = before.saturating_sub(self.refractory_ending_sec.len());
        if self.refractory_ending_sec.is_empty() && self.refractory_ending_sec.capacity() > 64 {
            self.refractory_ending_sec.shrink_to_fit();
        }
        removed
    }

    /// Clears all sliding-window bucket history while preserving refractory state.
    pub fn reset_bucket_history(&mut self) {
        self.past_buckets.clear();
        self.past_buckets.shrink_to_fit();
    }

    /// Clears both sliding-window history and refractory state.
    pub fn reset_all(&mut self) {
        self.past_buckets.clear();
        self.past_buckets.shrink_to_fit();
        self.refractory_ending_sec.clear();
        self.refractory_ending_sec.shrink_to_fit();
    }

    fn record_refractory(&mut self, key: MetricDimensionKey, now_ns: i64, ending_sec: i64) {
        if self.refractory_ending_sec.contains_key(&key) {
            self.refractory_ending_sec.insert(key, ending_sec);
            return;
        }

        if self.refractory_ending_sec.len() >= MAX_REFRACTORY_KEYS {
            // First reclaim expired entries without losing active suppressions.
            self.prune_expired_refractory_ns(now_ns);
        }

        if self.refractory_ending_sec.len() >= MAX_REFRACTORY_KEYS {
            // Still at capacity: evict the entry whose refractory period ends soonest.
            if let Some(soonest_key) = self
                .refractory_ending_sec
                .iter()
                .min_by_key(|(_, &end)| end)
                .map(|(k, _)| k.clone())
            {
                self.refractory_ending_sec.remove(&soonest_key);
                self.refractory_evictions = self.refractory_evictions.saturating_add(1);
            }
        }

        self.refractory_ending_sec.insert(key, ending_sec);
    }

    fn evict_oldest_bucket_history(&mut self) {
        if let Some(oldest_key) = self
            .past_buckets
            .iter()
            .min_by_key(|(_, q)| q.back().map_or(i64::MIN, |s| s.bucket_num))
            .map(|(k, _)| k.clone())
        {
            self.past_buckets.remove(&oldest_key);
        }
    }
}

/// An event emitted when a periodic [`AlarmTracker`] fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlarmEvent {
    pub alarm_id: i64,
    pub scheduled_time_ns: i64,
    pub fired_time_ns: i64,
    pub next_alarm_time_ns: i64,
    /// Number of additional intervals skipped if the device slept past multiple periods.
    pub missed_periods: u64,
}

/// Periodic alarm tracker per [`AlarmConfig`].
///
/// Tracks `next_alarm_time_ns` and fires an [`AlarmEvent`] whenever `now_ns` reaches
/// or passes the scheduled fire timestamp, advancing cleanly to the next future period
/// without wake-up storms.
#[derive(Clone, Debug)]
pub struct AlarmTracker {
    config: AlarmConfig,
    start_time_ns: i64,
    period_ns: i64,
    next_alarm_time_ns: i64,
    fire_count: u64,
}

impl Default for AlarmTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AlarmTracker {
    /// Creates an inactive/unconfigured [`AlarmTracker`] (used by `StatsService`
    /// initialization). Calling [`Self::check_expired`] on an unconfigured tracker
    /// safely returns an empty `Vec`.
    pub fn new() -> Self {
        Self {
            config: AlarmConfig::default(),
            start_time_ns: 0,
            period_ns: 0,
            next_alarm_time_ns: i64::MAX,
            fire_count: 0,
        }
    }

    /// Creates a new configured [`AlarmTracker`] anchored at `start_time_ns`.
    ///
    /// `offset_millis` is clamped to `>= 0` and `period_millis` is clamped to `>= 1` ms
    /// to prevent zero/negative-period infinite loops.
    pub fn with_config(start_time_ns: i64, config: AlarmConfig) -> Self {
        let offset_ns = config.offset_millis.max(0).saturating_mul(NS_PER_MS);
        let period_ns = config.period_millis.max(1).saturating_mul(NS_PER_MS);
        let next_alarm_time_ns = start_time_ns.saturating_add(offset_ns);
        Self {
            config,
            start_time_ns,
            period_ns,
            next_alarm_time_ns,
            fire_count: 0,
        }
    }

    /// Returns the alarm ID.
    #[inline]
    pub fn alarm_id(&self) -> i64 {
        self.config.id
    }

    /// Returns the underlying [`AlarmConfig`].
    #[inline]
    pub fn config(&self) -> &AlarmConfig {
        &self.config
    }

    /// Returns the anchor start timestamp in nanoseconds.
    #[inline]
    pub fn start_time_ns(&self) -> i64 {
        self.start_time_ns
    }

    /// Returns the next scheduled fire timestamp in nanoseconds (`i64::MAX` if inactive).
    #[inline]
    pub fn next_alarm_time_ns(&self) -> i64 {
        self.next_alarm_time_ns
    }

    /// Returns the total number of times this alarm has fired.
    #[inline]
    pub fn fire_count(&self) -> u64 {
        self.fire_count
    }

    /// Periodic maintenance hook invoked by `StatsService` on bucket flushes and
    /// `informAlarmForSubscriberTriggeringFired`.
    #[inline]
    pub fn check_expired(&mut self, now_ns: i64) -> Vec<AlarmEvent> {
        self.inform_alarm_fired(now_ns)
    }

    /// Evaluates whether this alarm has fired at `now_ns`.
    ///
    /// If `now_ns >= self.next_alarm_time_ns`, advances `next_alarm_time_ns` strictly
    /// past `now_ns` by an integer multiple of `period_ns` and returns the fired
    /// [`AlarmEvent`] in a `Vec`. Returns an empty `Vec` if inactive or not yet due.
    pub fn inform_alarm_fired(&mut self, now_ns: i64) -> Vec<AlarmEvent> {
        if self.period_ns <= 0 || self.next_alarm_time_ns == i64::MAX {
            return Vec::new();
        }
        if now_ns < self.next_alarm_time_ns {
            return Vec::new();
        }

        let scheduled_time_ns = self.next_alarm_time_ns;
        let elapsed_since_due = now_ns.saturating_sub(scheduled_time_ns);
        let skipped_periods = (elapsed_since_due / self.period_ns) as u64;
        let periods_to_advance = (elapsed_since_due / self.period_ns).saturating_add(1);

        self.next_alarm_time_ns =
            scheduled_time_ns.saturating_add(periods_to_advance.saturating_mul(self.period_ns));
        self.fire_count = self.fire_count.saturating_add(1);

        vec![AlarmEvent {
            alarm_id: self.config.id,
            scheduled_time_ns,
            fired_time_ns: now_ns,
            next_alarm_time_ns: self.next_alarm_time_ns,
            missed_periods: skipped_periods,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dim_key(id: i32) -> MetricDimensionKey {
        MetricDimensionKey {
            dim_what: HashableDimensionKey {
                values: vec![(1, HashableValue::Int(id))],
            },
            dim_state: HashableDimensionKey::default(),
        }
    }

    #[test]
    fn default_trackers_are_safe_on_check_expired() {
        let mut anomaly = AnomalyTracker::new();
        assert_eq!(anomaly.check_expired(10 * NS_PER_SEC), 0);

        let mut alarm = AlarmTracker::new();
        assert!(alarm.check_expired(10 * NS_PER_SEC).is_empty());
        assert_eq!(alarm.fire_count(), 0);
    }

    #[test]
    fn refractory_rounding_and_cap_enforced() {
        let cfg = AlertConfig {
            id: 42,
            metric_id: 7,
            num_buckets: 3,
            refractory_period_secs: 10,
            trigger_if_sum_gt: 5.0,
        };
        let mut tracker = AnomalyTracker::with_config(cfg);

        // Trigger at 1.5s -> ceil(1.5) + 10 = 12s refractory end.
        let k0 = dim_key(0);
        let ev = tracker
            .detect_and_declare_anomaly(1_500_000_000, 1, &k0, 6.0)
            .expect("should trigger");
        assert_eq!(ev.refractory_ending_sec, 12);
        assert!(tracker.is_in_refractory_period(11_999_999_999, &k0));
        assert!(!tracker.is_in_refractory_period(12_000_000_000, &k0));

        // Exceed MAX_REFRACTORY_KEYS to verify strict bound.
        for i in 1..=(MAX_REFRACTORY_KEYS as i32 + 50) {
            let k = dim_key(i);
            let _ = tracker.detect_and_declare_anomaly(2_000_000_000, 1, &k, 10.0);
        }
        assert!(tracker.refractory_ending_sec.len() <= MAX_REFRACTORY_KEYS);
        assert!(tracker.refractory_evictions() >= 50);

        // Reclaim all once expired.
        let pruned = tracker.check_expired(20 * NS_PER_SEC);
        assert_eq!(pruned, MAX_REFRACTORY_KEYS);
        assert!(tracker.refractory_ending_sec.is_empty());
    }

    #[test]
    fn alarm_advances_cleanly_across_sleep() {
        let cfg = AlarmConfig {
            id: 9,
            offset_millis: 1000,
            period_millis: 5000,
        };
        let mut alarm = AlarmTracker::with_config(0, cfg);
        assert!(alarm.check_expired(999 * NS_PER_MS).is_empty());

        // Device slept past 3 full periods (1s + 3*5s = 16s; check at 17.5s).
        let events = alarm.check_expired(17_500 * NS_PER_MS);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].missed_periods, 3);
        assert_eq!(events[0].next_alarm_time_ns, 21_000 * NS_PER_MS);
        assert_eq!(alarm.fire_count(), 1);
    }
}
