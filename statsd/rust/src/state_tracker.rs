//! Exclusive atom state tracker for Android 17 `statsd` (Pure Rust rewrite).
//!
//! Tracks exclusive atom states sliced by primary fields, supports `StateMap` value groupings,
//! nested-state reference counting (`event.state_nested`), reset-all transitions
//! (`event.reset_state`), unknown-state eviction, and strict per-tracker key bounds.

use crate::config_model::StateConfig;
use crate::simd::FastMap;
use crate::types::{FieldValue, HashableDimensionKey, LogEvent};

/// Strict upper bound on tracked primary keys per state tracker to prevent memory leaks.
pub const MAX_STATE_KEYS: usize = 4096;

/// Sentinel state value matching C++ `statsd` `kStateUnknown`.
pub const STATE_UNKNOWN: i32 = -1;

#[inline]
fn is_unknown_state(val: &FieldValue) -> bool {
    val.as_i64() == Some(STATE_UNKNOWN as i64)
}

/// Extracts the primary-field `HashableDimensionKey` from `event` using `is_primary` annotations.
fn extract_primary_key(event: &LogEvent) -> HashableDimensionKey {
    let mut values = Vec::new();
    for entry in &event.values {
        if entry.is_primary {
            values.push((entry.field.field_num, entry.value.to_hashable()));
        }
    }
    HashableDimensionKey { values }
}

/// Extracts a fallback UID-field `HashableDimensionKey` from `event` using `is_uid` annotations.
fn extract_uid_key(event: &LogEvent) -> HashableDimensionKey {
    let mut values = Vec::new();
    for entry in &event.values {
        if entry.is_uid {
            values.push((entry.field.field_num, entry.value.to_hashable()));
        }
    }
    HashableDimensionKey { values }
}

#[derive(Clone, Debug)]
struct StateEntry {
    value: FieldValue,
    count: u32,
}

#[derive(Debug)]
struct StateTracker {
    id: i64,
    atom_id: i32,
    /// Optional mapping from raw integer state value -> grouped state value (`group_id`).
    value_map: FastMap<i64, i64>,
    /// Primary key -> current state entry (strictly bounded by `MAX_STATE_KEYS`).
    states: FastMap<HashableDimensionKey, StateEntry>,
}

impl StateTracker {
    fn from_config(config: &StateConfig) -> Self {
        let mut value_map: FastMap<i64, i64> = FastMap::default();
        if let Some(ref map) = config.map {
            for group in &map.groups {
                for &raw_val in &group.values {
                    value_map.insert(raw_val as i64, group.group_id);
                }
            }
        }

        Self {
            id: config.id,
            atom_id: config.atom_id,
            value_map,
            states: FastMap::default(),
        }
    }

    /// Maps a raw `FieldValue` through `value_map` if a `StateGroupConfig` grouping exists.
    fn map_state_value(&self, raw: FieldValue) -> FieldValue {
        if self.value_map.is_empty() {
            return raw;
        }
        if let Some(code) = raw.as_i64() {
            if let Some(&group_id) = self.value_map.get(&code) {
                return FieldValue::Long(group_id);
            }
        }
        raw
    }

    /// Extracts and maps the exclusive state `FieldValue` from `event` via `is_exclusive_state`.
    fn extract_state_value(&self, event: &LogEvent) -> Option<FieldValue> {
        let entry = event.values.iter().find(|e| e.is_exclusive_state)?;
        // Mirror C++ StateTracker: exclusive state field must be an integer/enum (or bool).
        let _ = entry.value.as_i64()?;
        Some(self.map_state_value(entry.value.clone()))
    }

    /// Handles `event.reset_state` by resetting all currently tracked primary keys to `reset_val`.
    fn handle_reset_all(
        &mut self,
        reset_val: i32,
        out_changes: &mut Vec<(i64, HashableDimensionKey, FieldValue)>,
    ) {
        let mapped_reset = self.map_state_value(FieldValue::Int(reset_val));
        if is_unknown_state(&mapped_reset) {
            for (primary_key, entry) in self.states.drain() {
                if !is_unknown_state(&entry.value) {
                    out_changes.push((self.id, primary_key, FieldValue::Int(STATE_UNKNOWN)));
                }
            }
            return;
        }

        for (primary_key, entry) in self.states.iter_mut() {
            if entry.value != mapped_reset {
                entry.value = mapped_reset.clone();
                entry.count = 1;
                out_changes.push((self.id, primary_key.clone(), mapped_reset.clone()));
            }
        }
    }

    /// Updates state for a single `LogEvent` and appends any `(state_id, primary_key, new_value)` changes.
    fn on_log_event(
        &mut self,
        event: &LogEvent,
        out_changes: &mut Vec<(i64, HashableDimensionKey, FieldValue)>,
    ) {
        // 1. Handle reset-all signal when `event.reset_state` is set.
        if let Some(reset_val) = event.reset_state {
            self.handle_reset_all(reset_val, out_changes);
            return;
        }

        let primary_key = extract_primary_key(event);

        // 2. Extract exclusive state value; if missing/invalid, clear state for this primary key
        //    (mirrors C++ `StateTracker::clearStateForPrimaryKeyLocked`).
        let new_value = match self.extract_state_value(event) {
            Some(v) => v,
            None => {
                if let Some(old) = self.states.remove(&primary_key) {
                    if !is_unknown_state(&old.value) {
                        out_changes.push((self.id, primary_key, FieldValue::Int(STATE_UNKNOWN)));
                    }
                }
                return;
            }
        };

        // 3. Transitioning to `STATE_UNKNOWN` erases the entry to prevent unbounded map growth.
        if is_unknown_state(&new_value) {
            if let Some(old) = self.states.remove(&primary_key) {
                if !is_unknown_state(&old.value) {
                    out_changes.push((self.id, primary_key, FieldValue::Int(STATE_UNKNOWN)));
                }
            }
            return;
        }

        // 4. Nested-state counting mode (`event.state_nested`), matching C++ `StateTracker.cpp`.
        if event.state_nested {
            if let Some(entry) = self.states.get_mut(&primary_key) {
                if entry.value == new_value {
                    entry.count = entry.count.saturating_add(1);
                } else {
                    entry.count = entry.count.saturating_sub(1);
                    if entry.count == 0 {
                        entry.value = new_value.clone();
                        entry.count = 1;
                        out_changes.push((self.id, primary_key, new_value));
                    }
                }
            } else if self.states.len() < MAX_STATE_KEYS {
                self.states.insert(
                    primary_key.clone(),
                    StateEntry {
                        value: new_value.clone(),
                        count: 1,
                    },
                );
                out_changes.push((self.id, primary_key, new_value));
            }
            return;
        }

        // 5. Standard (non-nested) exclusive state transition.
        if let Some(entry) = self.states.get_mut(&primary_key) {
            entry.count = 1;
            if entry.value != new_value {
                entry.value = new_value.clone();
                out_changes.push((self.id, primary_key, new_value));
            }
        } else if self.states.len() < MAX_STATE_KEYS {
            self.states.insert(
                primary_key.clone(),
                StateEntry {
                    value: new_value.clone(),
                    count: 1,
                },
            );
            out_changes.push((self.id, primary_key, new_value));
        }
    }

    #[inline]
    fn get_state(&self, primary_key: &HashableDimensionKey) -> Option<&FieldValue> {
        self.states.get(primary_key).map(|e| &e.value)
    }

    /// Resolves the current `(atom_id, state_value_i32)` for `event` when slicing a metric by state.
    fn current_state_for_event(&self, event: &LogEvent) -> (i32, i32) {
        let primary_key = extract_primary_key(event);
        let found = if !primary_key.values.is_empty() {
            self.get_state(&primary_key)
                .or_else(|| self.get_state(&HashableDimensionKey::default()))
        } else {
            self.get_state(&HashableDimensionKey::default()).or_else(|| {
                let uid_key = extract_uid_key(event);
                if uid_key.values.is_empty() {
                    None
                } else {
                    self.get_state(&uid_key)
                }
            })
        };

        let val = found
            .and_then(FieldValue::as_i64)
            .map(|v| v as i32)
            .unwrap_or(STATE_UNKNOWN);
        (self.atom_id, val)
    }
}

/// Manages all exclusive-state atom trackers for a `statsd` configuration.
#[derive(Debug, Default)]
pub struct StateManager {
    trackers: FastMap<i64, StateTracker>,
    /// Fast dispatch index: `atom_id` -> list of `state_id`s tracking that atom.
    atom_to_states: FastMap<i32, Vec<i64>>,
}

impl StateManager {
    /// Initializes a `StateManager` from the configured `StateConfig` slice.
    pub fn new(states: &[StateConfig]) -> Self {
        let mut trackers: FastMap<i64, StateTracker> = FastMap::default();
        let mut atom_to_states: FastMap<i32, Vec<i64>> = FastMap::default();

        for config in states {
            let tracker = StateTracker::from_config(config);
            let atom_id = tracker.atom_id;
            let state_id = tracker.id;

            trackers.insert(state_id, tracker);
            let list = atom_to_states.entry(atom_id).or_default();
            if !list.contains(&state_id) {
                list.push(state_id);
            }
        }

        Self {
            trackers,
            atom_to_states,
        }
    }

    /// Processes an incoming `LogEvent` across all state trackers matching `event.atom_id`.
    ///
    /// Returns a list of `(state_id, primary_key, new_state_value)` transitions.
    pub fn on_log_event(
        &mut self,
        event: &LogEvent,
    ) -> Vec<(i64, HashableDimensionKey, FieldValue)> {
        let state_ids = match self.atom_to_states.get(&event.atom_id) {
            Some(ids) if !ids.is_empty() => ids.clone(),
            _ => return Vec::new(),
        };

        let mut changes = Vec::new();
        for state_id in state_ids {
            if let Some(tracker) = self.trackers.get_mut(&state_id) {
                tracker.on_log_event(event, &mut changes);
            }
        }
        changes
    }

    /// Looks up the current tracked `FieldValue` for `(state_id, primary_key)`.
    #[inline]
    pub fn get_state(
        &self,
        state_id: i64,
        primary_key: &HashableDimensionKey,
    ) -> Option<&FieldValue> {
        self.trackers
            .get(&state_id)
            .and_then(|t| t.get_state(primary_key))
    }

    /// Returns `Some((atom_id, current_state_value))` for `state_id` evaluated against `event`,
    /// or `None` if `state_id` is not registered in this `StateManager`.
    #[inline]
    pub fn current_state_value(&self, state_id: i64, event: &LogEvent) -> Option<(i32, i32)> {
        self.trackers
            .get(&state_id)
            .map(|tracker| tracker.current_state_for_event(event))
    }
}
