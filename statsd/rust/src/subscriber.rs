//! Subscriber, PendingIntent callback, and Perfetto `traced_probes` atom subscription
//! management for Android 17 `statsd`.
//!
//! Guarantees zero Binder refcount leaks via RAII [`BinderToken`] (with injected FFI
//! release hook) or trait-object [`CallbackHandle`].

use std::collections::VecDeque;
use std::ffi::c_void;
use std::fmt;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::thread;

use crate::config_model::SubscriptionConfig;
use crate::proto_wire::ProtoWriter;
use crate::simd::FastMap;
use crate::types::*;

/// Maximum concurrent Perfetto / shell atom subscriptions.
pub const MAX_SUBSCRIPTIONS: usize = 64;

/// Maximum buffered atom events per subscription before oldest-event eviction.
pub const MAX_SUBSCRIPTION_EVENTS: usize = 2048;

/// Wire field numbers for `SubscriptionResults` protobuf encoding.
mod wire {
    pub const SUBSCRIPTION_ID: u32 = 1;
    pub const FLUSH_REASON: u32 = 2;
    pub const FLUSH_TIMESTAMP_NS: u32 = 3;
    pub const DROPPED_EVENTS_COUNT: u32 = 4;
    pub const ATOM_EVENT: u32 = 5;

    // Nested AtomEventRecord fields inside `SubscriptionResults.atom_event`
    pub const EVENT_TIMESTAMP_NS: u32 = 1;
    pub const EVENT_ATOM_ID: u32 = 2;
    pub const EVENT_PAYLOAD: u32 = 3;
}

/// Errors returned by [`SubscriberReporter`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriberError {
    /// No callback is registered for the requested key.
    NotFound,
    /// Active subscription limit ([`MAX_SUBSCRIPTIONS`]) has been reached.
    MaxSubscriptionsReached,
    /// A subscription with the same ID already exists.
    DuplicateSubscription(u64),
    /// The underlying Binder or callback invocation failed.
    InvocationFailed(String),
}

impl fmt::Display for SubscriberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "subscriber callback not found"),
            Self::MaxSubscriptionsReached => {
                write!(f, "maximum subscription limit ({MAX_SUBSCRIPTIONS}) reached")
            }
            Self::DuplicateSubscription(id) => {
                write!(f, "subscription id {id} already registered")
            }
            Self::InvocationFailed(msg) => write!(f, "subscriber invocation failed: {msg}"),
        }
    }
}

impl std::error::Error for SubscriberError {}

/// Reason a Perfetto / shell atom subscription was flushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum FlushReason {
    /// Explicitly triggered by `flushSubscription`.
    ExplicitFlush = 1,
    /// Triggered because the subscription is being removed (`removeSubscription`).
    SubscriptionRemoved = 2,
    /// Triggered because the event buffer reached [`MAX_SUBSCRIPTION_EVENTS`].
    BufferFull = 3,
    /// Triggered by a periodic pull/flush timer.
    Periodic = 4,
}

/// Trait abstracting an owned Binder / IPC callback handle with deterministic cleanup.
pub trait CallbackHandle: Send + Sync + fmt::Debug {
    /// Returns the raw opaque handle pointer (may be null for pure-Rust test doubles).
    fn as_raw(&self) -> *mut c_void;
}

/// RAII wrapper around an opaque native Binder callback pointer (`*mut c_void`).
///
/// Calls the injected `release_fn` exactly once in [`Drop`] if `ptr` is non-null,
/// ensuring zero Binder refcount leaks across removals, overwrites, and panics.
pub struct BinderToken {
    ptr: *mut c_void,
    release_fn: Option<unsafe extern "C" fn(*mut c_void)>,
}

// SAFETY: Android Binder IBinder / AIBinder strong references are thread-safe
// reference-counted handles that may be transferred and released from any thread.
unsafe impl Send for BinderToken {}
unsafe impl Sync for BinderToken {}

impl BinderToken {
    /// Wraps a raw Binder token pointer along with its FFI release function
    /// (e.g., `AIBinder_decStrong` or a C++ `sp<IBinder>` deleter trampoline).
    ///
    /// # Safety
    /// - `ptr` must either be null or a valid retained Binder handle owned by this token.
    /// - `release_fn` must be safe to call once with `ptr` from any thread when dropped.
    pub unsafe fn from_raw(
        ptr: *mut c_void,
        release_fn: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> Self {
        Self { ptr, release_fn }
    }

    /// Returns the underlying raw pointer without transferring ownership.
    #[inline]
    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }

    /// Returns `true` if the wrapped pointer is null.
    #[inline]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }
}

impl Drop for BinderToken {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if let Some(release) = self.release_fn {
                // SAFETY: Contract of `BinderToken::from_raw` guarantees `release`
                // safely decrements/frees `self.ptr` exactly once.
                unsafe {
                    release(self.ptr);
                }
            }
            self.ptr = core::ptr::null_mut();
        }
    }
}

impl fmt::Debug for BinderToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BinderToken")
            .field("ptr", &self.ptr)
            .field("has_release_fn", &self.release_fn.is_some())
            .finish()
    }
}

impl CallbackHandle for BinderToken {
    #[inline]
    fn as_raw(&self) -> *mut c_void {
        self.ptr
    }
}

/// Callback interface for Android `PendingIntent` / Binder subscriber notifications.
pub trait PendingIntentCallback: Send + Sync + fmt::Debug {
    /// Invokes the subscriber with an opaque payload (e.g., serialized intent extras
    /// or `ActiveConfigList` / `SubscriptionResults` proto bytes).
    fn invoke(&self, payload: &[u8]) -> Result<(), SubscriberError>;

    /// Optional access to the underlying [`CallbackHandle`] for FFI inspection.
    fn handle(&self) -> Option<&dyn CallbackHandle> {
        None
    }
}

/// FFI-backed [`PendingIntentCallback`] owning a [`BinderToken`] (or any
/// [`CallbackHandle`]) and a native invocation trampoline.
pub struct BinderPendingIntentCallback {
    handle: Arc<dyn CallbackHandle + Send + Sync>,
    invoke_fn: unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32,
}

impl BinderPendingIntentCallback {
    /// Creates a new Binder-backed callback.
    ///
    /// `invoke_fn` receives `(raw_token, payload_ptr, payload_len)` and returns `0`
    /// on success or a non-zero Binder status code on failure.
    pub fn new(
        handle: Arc<dyn CallbackHandle + Send + Sync>,
        invoke_fn: unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32,
    ) -> Self {
        Self { handle, invoke_fn }
    }
}

impl fmt::Debug for BinderPendingIntentCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BinderPendingIntentCallback")
            .field("handle", &self.handle)
            .finish()
    }
}

impl PendingIntentCallback for BinderPendingIntentCallback {
    fn invoke(&self, payload: &[u8]) -> Result<(), SubscriberError> {
        let raw = self.handle.as_raw();
        let status = unsafe { (self.invoke_fn)(raw, payload.as_ptr(), payload.len()) };
        if status == 0 {
            Ok(())
        } else {
            Err(SubscriberError::InvocationFailed(format!(
                "binder status {status}"
            )))
        }
    }

    fn handle(&self) -> Option<&dyn CallbackHandle> {
        Some(self.handle.as_ref())
    }
}

/// Callback invoked when a Perfetto `traced_probes` atom subscription flushes.
pub trait SubscriptionCallback: Send + Sync + fmt::Debug {
    /// Receives encoded `SubscriptionResults` proto bytes for `subscription_id`.
    fn on_subscription_data(
        &self,
        subscription_id: u64,
        reason: FlushReason,
        encoded_results: &[u8],
    ) -> Result<(), SubscriberError>;
}

/// Buffered atom event captured by an [`AtomSubscription`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionAtomRecord {
    pub elapsed_timestamp_ns: i64,
    pub atom_id: i32,
    pub encoded_atom: Vec<u8>,
}

/// Active Perfetto `traced_probes` / shell atom subscription.
///
/// Buffers up to [`MAX_SUBSCRIPTION_EVENTS`] events in a bounded ring (`VecDeque`)
/// and serializes them into a `SubscriptionResults` protobuf message via [`ProtoWriter`].
#[derive(Debug)]
pub struct AtomSubscription {
    pub subscription_id: u64,
    pub config: SubscriptionConfig,
    pub callback: Arc<dyn SubscriptionCallback>,
    events: VecDeque<SubscriptionAtomRecord>,
    dropped_events: u64,
}

impl AtomSubscription {
    /// Creates a new [`AtomSubscription`] with bounded event storage.
    pub fn new(
        subscription_id: u64,
        config: SubscriptionConfig,
        callback: Arc<dyn SubscriptionCallback>,
    ) -> Self {
        Self {
            subscription_id,
            config,
            callback,
            events: VecDeque::new(),
            dropped_events: 0,
        }
    }

    /// Returns the number of currently buffered events.
    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.events.len()
    }

    /// Returns the number of events dropped due to [`MAX_SUBSCRIPTION_EVENTS`] overflow
    /// since the last flush.
    #[inline]
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// Appends an atom record, evicting the oldest record if the buffer is at
    /// [`MAX_SUBSCRIPTION_EVENTS`]. Returns `true` if the buffer is now full.
    pub fn push_event(&mut self, record: SubscriptionAtomRecord) -> bool {
        if self.events.len() >= MAX_SUBSCRIPTION_EVENTS {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(record);
        self.events.len() >= MAX_SUBSCRIPTION_EVENTS
    }

    /// Drains all buffered events and encodes a `SubscriptionResults` protobuf payload
    /// using [`ProtoWriter`].
    pub fn drain_and_encode_results(
        &mut self,
        reason: FlushReason,
        flush_timestamp_ns: i64,
    ) -> Vec<u8> {
        let mut writer = ProtoWriter::new();
        writer.write_u64(wire::SUBSCRIPTION_ID, self.subscription_id);
        writer.write_i32(wire::FLUSH_REASON, reason as i32);
        writer.write_i64(wire::FLUSH_TIMESTAMP_NS, flush_timestamp_ns);
        if self.dropped_events > 0 {
            writer.write_u64(wire::DROPPED_EVENTS_COUNT, self.dropped_events);
        }

        while let Some(ev) = self.events.pop_front() {
            let mut ev_writer = ProtoWriter::new();
            ev_writer.write_i64(wire::EVENT_TIMESTAMP_NS, ev.elapsed_timestamp_ns);
            ev_writer.write_i32(wire::EVENT_ATOM_ID, ev.atom_id);
            if !ev.encoded_atom.is_empty() {
                ev_writer.write_bytes(wire::EVENT_PAYLOAD, &ev.encoded_atom);
            }
            let encoded_ev = ev_writer.into_bytes();
            writer.write_bytes(wire::ATOM_EVENT, &encoded_ev);
        }

        self.dropped_events = 0;
        writer.into_bytes()
    }
}

#[derive(Debug, Default)]
struct SubscriberReporterInner {
    /// Data fetch PendingIntent callbacks keyed by [`ConfigKey`].
    data_fetch_ops: FastMap<ConfigKey, Arc<dyn PendingIntentCallback>>,
    /// Active-config-changed PendingIntent callbacks keyed by caller UID.
    active_configs_ops: FastMap<i32, Arc<dyn PendingIntentCallback>>,
    /// Alert/alarm broadcast subscribers keyed by `(ConfigKey, subscriber_id)`.
    /// Value is `None` when the Binder ref is owned externally by `StatsService`
    /// and tracked here by `(ConfigKey, subscriber_id)`.
    broadcast_subscribers: FastMap<(ConfigKey, i64), Option<Arc<dyn PendingIntentCallback>>>,
    /// Restricted metrics changed callbacks keyed by `(config_id, config_package)`.
    restricted_metrics_ops: FastMap<(i64, String), Arc<dyn PendingIntentCallback>>,
    /// Active Perfetto `traced_probes` / shell atom subscriptions (capped at [`MAX_SUBSCRIPTIONS`]).
    atom_subscriptions: FastMap<u64, AtomSubscription>,
}

/// Central thread-safe manager for all `statsd` subscriber callbacks and Perfetto atom
/// subscriptions (mirrors C++ `SubscriberReporter` internal lock discipline).
#[derive(Debug, Default)]
pub struct SubscriberReporter {
    inner: RwLock<SubscriberReporterInner>,
}

impl SubscriberReporter {
    /// Creates an empty [`SubscriberReporter`].
    pub fn new() -> Self {
        Self::default()
    }

    // -------------------------------------------------------------------------
    // Data fetch operations
    // -------------------------------------------------------------------------

    /// Registers or replaces the data-fetch callback for `config_key`.
    pub fn set_data_fetch_operation(
        &self,
        config_key: ConfigKey,
        callback: Arc<dyn PendingIntentCallback>,
    ) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.data_fetch_ops.insert(config_key, callback);
    }

    /// Removes the data-fetch callback for `config_key`, dropping its Binder token.
    pub fn unset_data_fetch_operation(&self, config_key: &ConfigKey) -> bool {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.data_fetch_ops.remove(config_key).is_some()
    }

    /// Notifies the registered data-fetch subscriber for `config_key`.
    pub fn notify_data_fetch(
        &self,
        config_key: &ConfigKey,
        payload: &[u8],
    ) -> Result<(), SubscriberError> {
        let cb = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner
                .data_fetch_ops
                .get(config_key)
                .cloned()
                .ok_or(SubscriberError::NotFound)?
        };
        cb.invoke(payload)
    }

    // -------------------------------------------------------------------------
    // Active configs changed operations
    // -------------------------------------------------------------------------

    /// Registers or replaces the active-configs-changed callback for `uid`.
    pub fn set_active_configs_changed_operation(
        &self,
        uid: i32,
        callback: Arc<dyn PendingIntentCallback>,
    ) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.active_configs_ops.insert(uid, callback);
    }

    /// Removes the active-configs-changed callback for `uid`.
    pub fn unset_active_configs_changed_operation(&self, uid: i32) -> bool {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.active_configs_ops.remove(&uid).is_some()
    }

    /// Notifies `uid` that its active config set has changed.
    pub fn notify_active_configs_changed(
        &self,
        uid: i32,
        encoded_active_config_ids: &[u8],
    ) -> Result<(), SubscriberError> {
        let cb = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner
                .active_configs_ops
                .get(&uid)
                .cloned()
                .ok_or(SubscriberError::NotFound)?
        };
        cb.invoke(encoded_active_config_ids)
    }

    // -------------------------------------------------------------------------
    // Broadcast subscribers (alerts & alarms)
    // -------------------------------------------------------------------------

    /// Registers a broadcast subscriber key `(config_key, subscriber_id)` whose
    /// Binder handle is owned by `StatsService`.
    pub fn set_broadcast_subscriber(&self, config_key: ConfigKey, subscriber_id: i64) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner
            .broadcast_subscribers
            .entry((config_key, subscriber_id))
            .or_insert(None);
    }

    /// Registers or replaces a callback-backed broadcast subscriber for
    /// `(config_key, subscriber_id)`.
    pub fn set_broadcast_subscriber_callback(
        &self,
        config_key: ConfigKey,
        subscriber_id: i64,
        callback: Arc<dyn PendingIntentCallback>,
    ) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner
            .broadcast_subscribers
            .insert((config_key, subscriber_id), Some(callback));
    }

    /// Removes a broadcast subscriber for `(config_key, subscriber_id)`,
    /// deterministically dropping any owned [`BinderToken`].
    pub fn unset_broadcast_subscriber(&self, config_key: ConfigKey, subscriber_id: i64) -> bool {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner
            .broadcast_subscribers
            .remove(&(config_key, subscriber_id))
            .is_some()
    }

    /// Returns `true` if a broadcast subscriber is registered for `(config_key, subscriber_id)`.
    pub fn has_broadcast_subscriber(&self, config_key: ConfigKey, subscriber_id: i64) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .broadcast_subscribers
            .contains_key(&(config_key, subscriber_id))
    }

    /// Removes all broadcast subscribers associated with `config_key`.
    pub fn remove_broadcast_subscribers_for_config(&self, config_key: &ConfigKey) -> usize {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let before = inner.broadcast_subscribers.len();
        inner
            .broadcast_subscribers
            .retain(|(k, _), _| k != config_key);
        before - inner.broadcast_subscribers.len()
    }

    /// Notifies a broadcast subscriber with the given payload (e.g., anomaly or alarm broadcast).
    pub fn notify_broadcast_subscriber(
        &self,
        config_key: &ConfigKey,
        subscriber_id: i64,
        payload: &[u8],
    ) -> Result<(), SubscriberError> {
        let cb = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner
                .broadcast_subscribers
                .get(&(*config_key, subscriber_id))
                .and_then(|opt| opt.as_ref().cloned())
                .ok_or(SubscriberError::NotFound)?
        };
        cb.invoke(payload)
    }

    /// Death-recipient handler mirroring C++ `SubscriberReporter::broadcastSubscriberDied`:
    /// evicts any callback whose raw [`CallbackHandle`] pointer matches `raw_binder`.
    pub fn on_binder_died(&self, raw_binder: *mut c_void) -> usize {
        if raw_binder.is_null() {
            return 0;
        }
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut removed = 0usize;

        let before = inner.broadcast_subscribers.len();
        inner.broadcast_subscribers.retain(|_, opt_cb| {
            opt_cb
                .as_ref()
                .and_then(|cb| cb.handle())
                .map(|h| h.as_raw() != raw_binder)
                .unwrap_or(true)
        });
        removed += before - inner.broadcast_subscribers.len();

        let before = inner.data_fetch_ops.len();
        inner.data_fetch_ops.retain(|_, cb| {
            cb.handle()
                .map(|h| h.as_raw() != raw_binder)
                .unwrap_or(true)
        });
        removed += before - inner.data_fetch_ops.len();

        let before = inner.active_configs_ops.len();
        inner.active_configs_ops.retain(|_, cb| {
            cb.handle()
                .map(|h| h.as_raw() != raw_binder)
                .unwrap_or(true)
        });
        removed += before - inner.active_configs_ops.len();

        let before = inner.restricted_metrics_ops.len();
        inner.restricted_metrics_ops.retain(|_, cb| {
            cb.handle()
                .map(|h| h.as_raw() != raw_binder)
                .unwrap_or(true)
        });
        removed += before - inner.restricted_metrics_ops.len();

        removed
    }

    // -------------------------------------------------------------------------
    // Restricted metrics changed operations
    // -------------------------------------------------------------------------

    /// Registers or replaces a restricted-metrics callback for `(config_id, config_package)`.
    pub fn set_restricted_metrics_changed_operation(
        &self,
        config_id: i64,
        config_package: String,
        callback: Arc<dyn PendingIntentCallback>,
    ) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner
            .restricted_metrics_ops
            .insert((config_id, config_package), callback);
    }

    /// Removes a restricted-metrics callback for `(config_id, config_package)`.
    pub fn unset_restricted_metrics_changed_operation(
        &self,
        config_id: i64,
        config_package: &str,
    ) -> bool {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner
            .restricted_metrics_ops
            .remove(&(config_id, config_package.to_owned()))
            .is_some()
    }

    /// Notifies a restricted-metrics subscriber.
    pub fn notify_restricted_metrics_changed(
        &self,
        config_id: i64,
        config_package: &str,
        payload: &[u8],
    ) -> Result<(), SubscriberError> {
        let cb = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner
                .restricted_metrics_ops
                .get(&(config_id, config_package.to_owned()))
                .cloned()
                .ok_or(SubscriberError::NotFound)?
        };
        cb.invoke(payload)
    }

    // -------------------------------------------------------------------------
    // Perfetto `traced_probes` / shell atom subscriptions
    // -------------------------------------------------------------------------

    /// Registers a new atom subscription (`addSubscription`), bounded at [`MAX_SUBSCRIPTIONS`].
    pub fn add_subscription(
        &self,
        subscription_id: u64,
        config: SubscriptionConfig,
        callback: Arc<dyn SubscriptionCallback>,
    ) -> Result<(), SubscriberError> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.atom_subscriptions.contains_key(&subscription_id) {
            return Err(SubscriberError::DuplicateSubscription(subscription_id));
        }
        if inner.atom_subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(SubscriberError::MaxSubscriptionsReached);
        }
        inner.atom_subscriptions.insert(
            subscription_id,
            AtomSubscription::new(subscription_id, config, callback),
        );
        Ok(())
    }

    /// Flushes remaining buffered data and removes the subscription (`removeSubscription`).
    ///
    /// Returns the final encoded `SubscriptionResults` payload if the subscription existed.
    pub fn remove_subscription(
        &self,
        subscription_id: u64,
        now_ns: i64,
    ) -> Result<Vec<u8>, SubscriberError> {
        let mut sub = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner
                .atom_subscriptions
                .remove(&subscription_id)
                .ok_or(SubscriberError::NotFound)?
        };
        let encoded = sub.drain_and_encode_results(FlushReason::SubscriptionRemoved, now_ns);
        let _ = sub.callback.on_subscription_data(
            subscription_id,
            FlushReason::SubscriptionRemoved,
            &encoded,
        );
        Ok(encoded)
    }

    /// Records a matched atom event into a specific subscription.
    ///
    /// Automatically flushes and delivers `SubscriptionResults` if the buffer reaches
    /// [`MAX_SUBSCRIPTION_EVENTS`].
    pub fn record_subscription_event(
        &self,
        subscription_id: u64,
        record: SubscriptionAtomRecord,
        now_ns: i64,
    ) -> Result<(), SubscriberError> {
        let flush_payload = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let sub = inner
                .atom_subscriptions
                .get_mut(&subscription_id)
                .ok_or(SubscriberError::NotFound)?;
            if sub.push_event(record) {
                let encoded = sub.drain_and_encode_results(FlushReason::BufferFull, now_ns);
                Some((Arc::clone(&sub.callback), encoded))
            } else {
                None
            }
        };
        if let Some((callback, encoded)) = flush_payload {
            callback.on_subscription_data(subscription_id, FlushReason::BufferFull, &encoded)?;
        }
        Ok(())
    }

    /// Flushes a single subscription (`flushSubscription`), encoding `SubscriptionResults`
    /// and delivering it to the subscription's callback.
    pub fn flush_subscription(
        &self,
        subscription_id: u64,
        reason: FlushReason,
        now_ns: i64,
    ) -> Result<Vec<u8>, SubscriberError> {
        let (callback, encoded) = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let sub = inner
                .atom_subscriptions
                .get_mut(&subscription_id)
                .ok_or(SubscriberError::NotFound)?;
            let encoded = sub.drain_and_encode_results(reason, now_ns);
            (Arc::clone(&sub.callback), encoded)
        };
        callback.on_subscription_data(subscription_id, reason, &encoded)?;
        Ok(encoded)
    }

    /// Flushes all active atom subscriptions, returning `(subscription_id, Result)` pairs.
    pub fn flush_all_subscriptions(
        &self,
        reason: FlushReason,
        now_ns: i64,
    ) -> Vec<(u64, Result<Vec<u8>, SubscriberError>)> {
        let ids: Vec<u64> = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner.atom_subscriptions.keys().copied().collect()
        };
        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            let res = self.flush_subscription(id, reason, now_ns);
            results.push((id, res));
        }
        results
    }

    /// Removes all callbacks (data fetch + broadcast subscribers) for `config_key`
    /// when a configuration is deleted.
    pub fn remove_config(&self, config_key: &ConfigKey) {
        self.unset_data_fetch_operation(config_key);
        self.remove_broadcast_subscribers_for_config(config_key);
    }

    /// Returns the number of active Perfetto / shell atom subscriptions.
    #[inline]
    pub fn subscription_count(&self) -> usize {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.atom_subscriptions.len()
    }
}

/// Spawns `/system/bin/perfetto --background --config - --dropbox perfetto ...` on a
/// detached background thread, mirroring C++ `CollectPerfettoTraceAndUploadToDropbox`
/// in `src/external/Perfetto.cpp`.
pub fn collect_perfetto_trace_and_upload_to_dropbox(
    trace_config: &[u8],
    subscription_id: i64,
    alert_id: i64,
    config_key: ConfigKey,
) -> Result<(), SubscriberError> {
    if trace_config.is_empty() {
        return Err(SubscriberError::InvocationFailed(
            "perfetto trace config is empty".to_owned(),
        ));
    }

    let cfg = trace_config.to_vec();
    let sub_id = subscription_id.to_string();
    let al_id = alert_id.to_string();
    let cfg_id = config_key.id.to_string();
    let cfg_uid = config_key.uid.to_string();

    thread::Builder::new()
        .name("statsd-perfetto".to_owned())
        .spawn(move || {
            let mut child = match Command::new("/system/bin/perfetto")
                .args([
                    "--background",
                    "--config",
                    "-",
                    "--dropbox",
                    "perfetto",
                    "--alert-id",
                    &al_id,
                    "--config-id",
                    &cfg_id,
                    "--config-uid",
                    &cfg_uid,
                    "--subscription-id",
                    &sub_id,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(_) => return,
            };

            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&cfg);
            }
            let _ = child.wait();
        })
        .map_err(|e| SubscriberError::InvocationFailed(format!("perfetto thread spawn: {e}")))?;

    Ok(())
}
