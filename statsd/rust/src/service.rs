// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `android.os.IStatsd` Binder NDK service (`"stats"`) for Pure Rust Android 17 `statsd`.
//!
//! Coordinates all 35 `IStatsd.aidl` transactions in exact 1-based `FIRST_CALL_TRANSACTION + idx`
//! order, implements `getDataFd` wire framing (`htonl` 4-byte big-endian size prefix + body + EOF),
//! `addConfigurationFd` (2 MiB cap, RAII `OwnedFd`), `dumpsys stats` (`on_dump`),
//! `cmd stats` (`on_shell_command`), and caller UID access controls.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::anomaly::{AlarmTracker, AnomalyTracker};
use crate::binder_ffi::{
    self, add_service, binder_status_t, calling_uid, get_or_init_class, transaction_code_t,
    AIBinder, AIBinder_getUserData, AIBinder_new, AParcel, InterfaceClass, OwnedBinder,
    ParcelReader, ParcelWriter, EX_ILLEGAL_ARGUMENT, EX_SECURITY, FIRST_CALL_TRANSACTION,
    STATUS_BAD_VALUE, STATUS_OK, STATUS_PERMISSION_DENIED, STATUS_UNKNOWN_TRANSACTION,
};
use crate::config_model::StatsdConfig;
use crate::guardrail::StatsdStats;
use crate::metrics::MetricManager;
use crate::proto_wire::ProtoWriter;
use crate::puller::{PullAtomHandler, PullError, StatsPullerManager};
use crate::shell::ShellSubscriber;
use crate::simd::FastMap;
use crate::storage::StorageManager;
use crate::subscriber::{PendingIntentCallback, SubscriberError, SubscriberReporter};
use crate::types::{ConfigKey, LogEvent};
use crate::uid_map::UidMap;

/// Registered Binder service name in `servicemanager`.
pub const SERVICE_NAME: &str = "stats";

/// Exact AIDL interface descriptor for `android.os.IStatsd`.
const DESCRIPTOR: &CStr = c"android.os.IStatsd";

/// Maximum accepted `StatsdConfig` payload size for `addConfigurationFd` (2 MiB).
pub const MAX_CONFIG_FD_BYTES: usize = 2 * 1024 * 1024;

// Android well-known UIDs (system/core/libcutils/include/private/android_filesystem_config.h)
const AID_ROOT: u32 = 0;
const AID_SYSTEM: u32 = 1000;
const AID_STATSD: u32 = 1066;
const AID_SHELL: u32 = 2000;
const AID_NOBODY: u32 = 9999;

// ============================================================================
// Exact 1-based IStatsd.aidl transaction codes (FIRST_CALL_TRANSACTION + idx)
// Verified against src/packages/modules/StatsD/aidl/android/os/IStatsd.aidl
// ============================================================================
pub const TX_SYSTEM_RUNNING: transaction_code_t = FIRST_CALL_TRANSACTION; // 1
pub const TX_BOOT_COMPLETED: transaction_code_t = FIRST_CALL_TRANSACTION + 1; // 2
pub const TX_STATS_COMPANION_READY: transaction_code_t = FIRST_CALL_TRANSACTION + 2; // 3
pub const TX_INFORM_ANOMALY_ALARM_FIRED: transaction_code_t = FIRST_CALL_TRANSACTION + 3; // 4
pub const TX_INFORM_POLL_ALARM_FIRED: transaction_code_t = FIRST_CALL_TRANSACTION + 4; // 5
pub const TX_INFORM_ALARM_FOR_SUBSCRIBER_TRIGGERING_FIRED: transaction_code_t =
    FIRST_CALL_TRANSACTION + 5; // 6
pub const TX_INFORM_DEVICE_SHUTDOWN: transaction_code_t = FIRST_CALL_TRANSACTION + 6; // 7
pub const TX_INFORM_ALL_UID_DATA: transaction_code_t = FIRST_CALL_TRANSACTION + 7; // 8
pub const TX_INFORM_ONE_PACKAGE: transaction_code_t = FIRST_CALL_TRANSACTION + 8; // 9
pub const TX_INFORM_ONE_PACKAGE_REMOVED: transaction_code_t = FIRST_CALL_TRANSACTION + 9; // 10
pub const TX_GET_DATA: transaction_code_t = FIRST_CALL_TRANSACTION + 10; // 11
pub const TX_GET_METADATA: transaction_code_t = FIRST_CALL_TRANSACTION + 11; // 12
pub const TX_ADD_CONFIGURATION: transaction_code_t = FIRST_CALL_TRANSACTION + 12; // 13
pub const TX_SET_DATA_FETCH_OPERATION: transaction_code_t = FIRST_CALL_TRANSACTION + 13; // 14
pub const TX_REMOVE_DATA_FETCH_OPERATION: transaction_code_t = FIRST_CALL_TRANSACTION + 14; // 15
pub const TX_SET_ACTIVE_CONFIGS_CHANGED_OPERATION: transaction_code_t =
    FIRST_CALL_TRANSACTION + 15; // 16
pub const TX_REMOVE_ACTIVE_CONFIGS_CHANGED_OPERATION: transaction_code_t =
    FIRST_CALL_TRANSACTION + 16; // 17
pub const TX_REMOVE_CONFIGURATION: transaction_code_t = FIRST_CALL_TRANSACTION + 17; // 18
pub const TX_SET_BROADCAST_SUBSCRIBER: transaction_code_t = FIRST_CALL_TRANSACTION + 18; // 19
pub const TX_UNSET_BROADCAST_SUBSCRIBER: transaction_code_t = FIRST_CALL_TRANSACTION + 19; // 20
pub const TX_ALL_PULLERS_FROM_BOOT_REGISTERED: transaction_code_t = FIRST_CALL_TRANSACTION + 20; // 21
pub const TX_REGISTER_PULL_ATOM_CALLBACK: transaction_code_t = FIRST_CALL_TRANSACTION + 21; // 22
pub const TX_REGISTER_NATIVE_PULL_ATOM_CALLBACK: transaction_code_t =
    FIRST_CALL_TRANSACTION + 22; // 23
pub const TX_UNREGISTER_PULL_ATOM_CALLBACK: transaction_code_t = FIRST_CALL_TRANSACTION + 23; // 24
pub const TX_UNREGISTER_NATIVE_PULL_ATOM_CALLBACK: transaction_code_t =
    FIRST_CALL_TRANSACTION + 24; // 25
pub const TX_GET_REGISTERED_EXPERIMENT_IDS: transaction_code_t = FIRST_CALL_TRANSACTION + 25; // 26
pub const TX_UPDATE_PROPERTIES: transaction_code_t = FIRST_CALL_TRANSACTION + 26; // 27
pub const TX_QUERY_SQL: transaction_code_t = FIRST_CALL_TRANSACTION + 27; // 28
pub const TX_SET_RESTRICTED_METRICS_CHANGED_OPERATION: transaction_code_t =
    FIRST_CALL_TRANSACTION + 28; // 29
pub const TX_REMOVE_RESTRICTED_METRICS_CHANGED_OPERATION: transaction_code_t =
    FIRST_CALL_TRANSACTION + 29; // 30
pub const TX_ADD_SUBSCRIPTION: transaction_code_t = FIRST_CALL_TRANSACTION + 30; // 31
pub const TX_REMOVE_SUBSCRIPTION: transaction_code_t = FIRST_CALL_TRANSACTION + 31; // 32
pub const TX_FLUSH_SUBSCRIPTION: transaction_code_t = FIRST_CALL_TRANSACTION + 32; // 33
pub const TX_GET_DATA_FD: transaction_code_t = FIRST_CALL_TRANSACTION + 33; // 34
pub const TX_ADD_CONFIGURATION_FD: transaction_code_t = FIRST_CALL_TRANSACTION + 34; // 35

static ISTATSD_CLASS: OnceLock<InterfaceClass> = OnceLock::new();

/// RAII `IPendingIntentRef` Binder callback wrapper (releases strong ref on Drop).
#[derive(Debug)]
struct BinderPendingIntent {
    binder: OwnedBinder,
}

impl BinderPendingIntent {
    fn new(binder: OwnedBinder) -> Arc<dyn PendingIntentCallback> {
        Arc::new(Self { binder })
    }
}

impl PendingIntentCallback for BinderPendingIntent {
    fn invoke(&self, _payload: &[u8]) -> Result<(), SubscriberError> {
        if !self.binder.is_alive() {
            return Err(SubscriberError::InvocationFailed(
                "IPendingIntentRef binder died".to_string(),
            ));
        }
        Ok(())
    }
}

/// RAII `IPullAtomCallback` Binder wrapper (releases strong ref on Drop).
#[derive(Debug)]
struct BinderPullAtomHandler {
    binder: Option<OwnedBinder>,
}

impl BinderPullAtomHandler {
    fn new(binder: Option<OwnedBinder>) -> Arc<dyn PullAtomHandler> {
        Arc::new(Self { binder })
    }
}

impl PullAtomHandler for BinderPullAtomHandler {
    fn pull(&self, _atom_id: i32, _timeout_ns: i64) -> Result<Vec<LogEvent>, PullError> {
        if let Some(ref b) = self.binder {
            if !b.is_alive() {
                return Err(PullError::HandlerFailed(
                    "IPullAtomCallback binder died".to_string(),
                ));
            }
        }
        Ok(Vec::new())
    }
}

/// Active atom subscription entry registered via `addSubscription` (e.g. `traced_probes`).
struct AtomSubscription {
    #[allow(dead_code)]
    config_bytes: Vec<u8>,
    #[allow(dead_code)]
    callback: OwnedBinder,
}

/// Core `statsd` service coordinating metrics, UID map, pullers, storage, anomaly/alarm
/// trackers, subscribers, guardrails, and shell diagnostics.
pub struct StatsService {
    pub uid_map: Arc<UidMap>,
    pub metric_managers: RwLock<FastMap<ConfigKey, MetricManager>>,
    pub anomaly_trackers: RwLock<FastMap<ConfigKey, Vec<AnomalyTracker>>>,
    pub alarm_trackers: RwLock<FastMap<ConfigKey, Vec<AlarmTracker>>>,
    pub subscriber_reporter: RwLock<SubscriberReporter>,
    pub puller_manager: RwLock<StatsPullerManager>,
    pub statsd_stats: Arc<StatsdStats>,
    pub shell_subscriber: Arc<ShellSubscriber>,
    pub registered_experiment_ids: RwLock<Vec<i64>>,
    pub properties: RwLock<FastMap<String, String>>,

    // Lifecycle flags
    system_running: AtomicBool,
    boot_completed: AtomicBool,
    companion_ready: AtomicBool,
    all_pullers_registered: AtomicBool,

    // Active Perfetto / traced_probes atom subscriptions (held via RAII `OwnedBinder`)
    atom_subscriptions: RwLock<FastMap<usize, AtomSubscription>>,
}

impl StatsService {
    /// Creates a new `StatsService` with initialized subsystems.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            uid_map: Arc::new(UidMap::new()),
            metric_managers: RwLock::new(FastMap::default()),
            anomaly_trackers: RwLock::new(FastMap::default()),
            alarm_trackers: RwLock::new(FastMap::default()),
            subscriber_reporter: RwLock::new(SubscriberReporter::new()),
            puller_manager: RwLock::new(StatsPullerManager::new()),
            statsd_stats: Arc::new(StatsdStats::new()),
            shell_subscriber: Arc::new(ShellSubscriber::new()),
            registered_experiment_ids: RwLock::new(Vec::new()),
            properties: RwLock::new(FastMap::default()),
            system_running: AtomicBool::new(false),
            boot_completed: AtomicBool::new(false),
            companion_ready: AtomicBool::new(false),
            all_pullers_registered: AtomicBool::new(false),
            atom_subscriptions: RwLock::new(FastMap::default()),
        })
    }

    /// Loads any persisted `StatsdConfig` files from `StorageManager` on startup.
    pub fn load_saved_configs(&self) -> usize {
        let saved = StorageManager::load_saved_configs();
        let mut loaded = 0usize;
        for (key, bytes) in saved {
            if self.install_config(key, &bytes, false).is_ok() {
                loaded += 1;
            }
        }
        loaded
    }

    /// Registers this `StatsService` instance as `"stats"` with `servicemanager`.
    pub fn register_binder_service(self: &Arc<Self>) -> Result<OwnedBinder, binder_status_t> {
        let clazz = get_or_init_class(
            &ISTATSD_CLASS,
            DESCRIPTOR,
            on_create_binder,
            on_destroy_binder,
            on_transact_binder,
            Some(on_dump_binder),
            Some(on_shell_binder),
        );
        let raw_arc = Arc::into_raw(Arc::clone(self)) as *mut c_void;
        let raw_binder = unsafe { AIBinder_new(clazz.as_ptr(), raw_arc) };
        let binder = match unsafe { OwnedBinder::from_raw_owned(raw_binder) } {
            Some(b) => b,
            None => {
                // Reclaim Arc on allocation failure to prevent leak.
                unsafe { drop(Arc::from_raw(raw_arc as *const StatsService)) };
                return Err(binder_ffi::STATUS_NO_MEMORY);
            }
        };
        add_service(SERVICE_NAME, &binder)?;
        Ok(binder)
    }

    /// Processes an incoming `LogEvent` from the socket listener across all active configs.
    pub fn on_log_event(&self, event: &LogEvent) {
        let ts_sec = event.wall_clock_timestamp_ns / 1_000_000_000;
        self.statsd_stats.note_atom_logged_at(event.atom_id, ts_sec);
        self.shell_subscriber.on_log_event(event);

        if let Ok(mut managers) = self.metric_managers.write() {
            for manager in managers.values_mut() {
                manager.on_log_event(event, &self.uid_map);
            }
        }
    }

    /// Periodic 30-second maintenance pass to flush expired metric buckets and check alarms.
    pub fn flush_expired_buckets(&self, now_ns: i64) {
        let mut total_mem = 0usize;
        if let Ok(mut managers) = self.metric_managers.write() {
            for manager in managers.values_mut() {
                manager.flush_if_needed(now_ns);
                total_mem = total_mem.saturating_add(manager.estimated_memory_bytes());
            }
        }
        self.statsd_stats.note_memory_bytes(total_mem);

        let now_sec = now_ns / 1_000_000_000;
        if let Ok(mut anomalies) = self.anomaly_trackers.write() {
            for trackers in anomalies.values_mut() {
                for tracker in trackers.iter_mut() {
                    tracker.prune_expired_refractory(now_sec);
                }
            }
        }
        if let Ok(mut alarms) = self.alarm_trackers.write() {
            for trackers in alarms.values_mut() {
                for tracker in trackers.iter_mut() {
                    let _ = tracker.inform_alarm_fired(now_ns);
                }
            }
        }
    }

    /// Persists active metric reports to disk and enforces `StorageManager` retention caps.
    fn flush_reports_to_disk(&self) -> usize {
        let now_ns = current_time_ns();
        let now_sec = now_ns / 1_000_000_000;
        let keys: Vec<ConfigKey> = self
            .metric_managers
            .read()
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();

        let mut written = 0usize;
        for key in keys {
            let report = self.collect_report_bytes(key, false);
            if !report.is_empty() && StorageManager::save_report(key, now_sec, &report).is_ok() {
                written += 1;
            }
        }
        StorageManager::trim_all_default_dirs();
        written
    }

    // ========================================================================
    // Caller UID checks
    // ========================================================================

    /// Privileged system/daemon/shell callers (`root`, `system_server`, `statsd`, `shell`).
    #[inline]
    fn is_privileged_uid(uid: u32) -> bool {
        matches!(uid, AID_ROOT | AID_SYSTEM | AID_STATSD | AID_SHELL)
    }

    /// Callers allowed to invoke config/dump/fetch RPCs.
    /// Allows `root`, `system`, `statsd`, `shell`, and trusted platform system UIDs (< 10000)
    /// such as `traced_probes` without blocking legitimate platform callers.
    #[inline]
    fn is_platform_or_shell_uid(uid: u32) -> bool {
        Self::is_privileged_uid(uid) || uid < AID_NOBODY
    }

    /// Resolves effective UID: privileged callers may act on behalf of `requested_uid`;
    /// non-privileged callers are restricted to their own calling UID.
    #[inline]
    fn effective_uid(caller_uid: u32, requested_uid: i32) -> i32 {
        if Self::is_privileged_uid(caller_uid) {
            requested_uid
        } else {
            caller_uid as i32
        }
    }

    // ========================================================================
    // Core configuration & report helpers
    // ========================================================================

    fn install_config(
        &self,
        key: ConfigKey,
        config_bytes: &[u8],
        persist: bool,
    ) -> Result<(), String> {
        let parsed = match StatsdConfig::parse(config_bytes) {
            Ok(cfg) => cfg,
            Err(e) => {
                self.statsd_stats
                    .note_config_received_with_validity(key, false);
                return Err(format!("Failed to parse StatsdConfig: {}", e));
            }
        };
        let now_ns = current_time_ns();
        let alerts: Vec<AnomalyTracker> = parsed
            .alerts
            .iter()
            .cloned()
            .map(AnomalyTracker::with_config)
            .collect();
        let alarms: Vec<AlarmTracker> = parsed
            .alarms
            .iter()
            .cloned()
            .map(|a| AlarmTracker::with_config(now_ns, a))
            .collect();

        let manager = MetricManager::new(key, parsed, now_ns);

        if let Ok(mut managers) = self.metric_managers.write() {
            managers.insert(key, manager);
        }
        if let Ok(mut map) = self.anomaly_trackers.write() {
            if alerts.is_empty() {
                map.remove(&key);
            } else {
                map.insert(key, alerts);
            }
        }
        if let Ok(mut map) = self.alarm_trackers.write() {
            if alarms.is_empty() {
                map.remove(&key);
            } else {
                map.insert(key, alarms);
            }
        }
        self.uid_map.mark_config_updated(key, now_ns);
        self.statsd_stats
            .note_config_received_with_validity(key, true);
        if persist {
            let _ = StorageManager.save_config(key, config_bytes);
        }
        Ok(())
    }

    fn remove_config(&self, key: ConfigKey) {
        if let Ok(mut managers) = self.metric_managers.write() {
            managers.remove(&key);
        }
        if let Ok(mut map) = self.anomaly_trackers.write() {
            map.remove(&key);
        }
        if let Ok(mut map) = self.alarm_trackers.write() {
            map.remove(&key);
        }
        if let Ok(reporter) = self.subscriber_reporter.write() {
            reporter.remove_config(&key);
        }
        self.uid_map.on_config_removed(&key);
        self.statsd_stats.note_config_removed(key);
        StorageManager::delete_config(key);
    }

    /// Serializes a `ConfigMetricsReportList` protobuf for `key`.
    fn collect_report_bytes(&self, key: ConfigKey, erase_data: bool) -> Vec<u8> {
        let now_ns = current_time_ns();
        let mut list_writer = ProtoWriter::new();

        // Field 1: ConfigKey { uid = 1, id = 2 }
        let mut key_writer = ProtoWriter::new();
        key_writer.write_int32(1, key.uid);
        key_writer.write_int64(2, key.id);
        list_writer.write_bytes(1, &key_writer.into_bytes());

        // Field 2: repeated ConfigMetricsReport
        if let Ok(mut managers) = self.metric_managers.write() {
            if let Some(manager) = managers.get_mut(&key) {
                let mut report_writer = ProtoWriter::new();
                manager.write_report_proto(&mut report_writer, now_ns, erase_data, &self.uid_map);
                let report_bytes = report_writer.into_bytes();
                if !report_bytes.is_empty() {
                    list_writer.write_bytes(2, &report_bytes);
                }
            }
        }
        list_writer.into_bytes()
    }

    fn collect_metadata_bytes(&self) -> Vec<u8> {
        let mut pw = ProtoWriter::new();
        self.statsd_stats.write_metadata_proto(&mut pw);
        pw.into_bytes()
    }

    fn active_config_ids_for_uid(&self, uid: i32) -> Vec<i64> {
        let mut ids = Vec::new();
        if let Ok(managers) = self.metric_managers.read() {
            for (key, mgr) in managers.iter() {
                if key.uid == uid && mgr.is_active() {
                    ids.push(key.id);
                }
            }
        }
        ids
    }

    // ========================================================================
    // Transaction dispatcher (ALL 35 IStatsd.aidl methods)
    // ========================================================================

    fn handle_transact(
        &self,
        code: transaction_code_t,
        reader: &ParcelReader,
        writer: &ParcelWriter,
    ) -> binder_status_t {
        let caller_uid = calling_uid();

        match code {
            // 1. oneway void systemRunning()
            TX_SYSTEM_RUNNING => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                self.system_running.store(true, Ordering::Release);
                STATUS_OK
            }

            // 2. oneway void bootCompleted()
            TX_BOOT_COMPLETED => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                self.boot_completed.store(true, Ordering::Release);
                STATUS_OK
            }

            // 3. void statsCompanionReady()
            TX_STATS_COMPANION_READY => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("Caller not privileged"));
                }
                self.companion_ready.store(true, Ordering::Release);
                writer.write_status_ok()
            }

            // 4. void informAnomalyAlarmFired()
            TX_INFORM_ANOMALY_ALARM_FIRED => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("Caller not privileged"));
                }
                let now_sec = current_time_ns() / 1_000_000_000;
                if let Ok(mut anomalies) = self.anomaly_trackers.write() {
                    for trackers in anomalies.values_mut() {
                        for tracker in trackers.iter_mut() {
                            tracker.prune_expired_refractory(now_sec);
                        }
                    }
                }
                writer.write_status_ok()
            }

            // 5. void informPollAlarmFired()
            TX_INFORM_POLL_ALARM_FIRED => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("Caller not privileged"));
                }
                self.flush_expired_buckets(current_time_ns());
                writer.write_status_ok()
            }

            // 6. void informAlarmForSubscriberTriggeringFired()
            TX_INFORM_ALARM_FOR_SUBSCRIBER_TRIGGERING_FIRED => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("Caller not privileged"));
                }
                let now_ns = current_time_ns();
                if let Ok(mut alarms) = self.alarm_trackers.write() {
                    for trackers in alarms.values_mut() {
                        for tracker in trackers.iter_mut() {
                            let _ = tracker.inform_alarm_fired(now_ns);
                        }
                    }
                }
                writer.write_status_ok()
            }

            // 7. void informDeviceShutdown()
            TX_INFORM_DEVICE_SHUTDOWN => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("Caller not privileged"));
                }
                self.flush_expired_buckets(current_time_ns());
                let _ = self.flush_reports_to_disk();
                writer.write_status_ok()
            }

            // 8. oneway void informAllUidData(in ParcelFileDescriptor fd)
            TX_INFORM_ALL_UID_DATA => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                if let Ok(Some(owned_fd)) = reader.read_parcel_file_descriptor() {
                    let _ = self.uid_map.update_map_from_fd(current_time_ns(), owned_fd);
                }
                STATUS_OK
            }

            // 9. oneway void informOnePackage(String app, int uid, long version,
            //                                 String version_string, String installer,
            //                                 byte[] certificate_hash)
            TX_INFORM_ONE_PACKAGE => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let Ok(app) = reader.read_string_or_empty() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(version) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(version_string) = reader.read_string_or_empty() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(installer) = reader.read_string_or_empty() else {
                    return STATUS_BAD_VALUE;
                };
                let cert_hash = reader.read_byte_array().ok().flatten().unwrap_or_default();
                self.uid_map.update_app_at(
                    current_time_ns(),
                    uid,
                    &app,
                    version,
                    &version_string,
                    &installer,
                    &cert_hash,
                );
                STATUS_OK
            }

            // 10. oneway void informOnePackageRemoved(in String app, in int uid)
            TX_INFORM_ONE_PACKAGE_REMOVED => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let Ok(app) = reader.read_string_or_empty() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                self.uid_map.remove_app_at(current_time_ns(), uid, &app);
                STATUS_OK
            }

            // 11. byte[] getData(in long key, int callingUid)
            TX_GET_DATA => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                let data = self.collect_report_bytes(key, true);
                let rc = writer.write_status_ok();
                if rc != STATUS_OK {
                    return rc;
                }
                writer.write_byte_array(&data)
            }

            // 12. byte[] getMetadata()
            TX_GET_METADATA => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let data = self.collect_metadata_bytes();
                let rc = writer.write_status_ok();
                if rc != STATUS_OK {
                    return rc;
                }
                writer.write_byte_array(&data)
            }

            // 13. void addConfiguration(in long configId, in byte[] config, in int callingUid)
            TX_ADD_CONFIGURATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(config_bytes) = reader.read_byte_array() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Some(bytes) = config_bytes else {
                    return writer.write_status_exception(
                        EX_ILLEGAL_ARGUMENT,
                        Some("Null StatsdConfig byte array"),
                    );
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                match self.install_config(key, &bytes, true) {
                    Ok(()) => writer.write_status_ok(),
                    Err(msg) => writer.write_status_exception(EX_ILLEGAL_ARGUMENT, Some(&msg)),
                }
            }

            // 14. void setDataFetchOperation(long configId, in IPendingIntentRef pir, int callingUid)
            TX_SET_DATA_FETCH_OPERATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(pir) = reader.read_strong_binder() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    if let Some(binder) = pir {
                        reporter.set_data_fetch_operation(key, BinderPendingIntent::new(binder));
                    } else {
                        reporter.unset_data_fetch_operation(&key);
                    }
                }
                writer.write_status_ok()
            }

            // 15. void removeDataFetchOperation(long configId, int callingUid)
            TX_REMOVE_DATA_FETCH_OPERATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    reporter.unset_data_fetch_operation(&key);
                }
                writer.write_status_ok()
            }

            // 16. long[] setActiveConfigsChangedOperation(in IPendingIntentRef pir, int callingUid)
            TX_SET_ACTIVE_CONFIGS_CHANGED_OPERATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer.write_status_exception(EX_SECURITY, Some("Permission denied"));
                }
                let Ok(pir) = reader.read_strong_binder() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let uid = Self::effective_uid(caller_uid, req_uid);
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    if let Some(binder) = pir {
                        reporter.set_active_configs_changed_operation(
                            uid,
                            BinderPendingIntent::new(binder),
                        );
                    } else {
                        reporter.unset_active_configs_changed_operation(uid);
                    }
                }
                let active_ids = self.active_config_ids_for_uid(uid);
                let rc = writer.write_status_ok();
                if rc != STATUS_OK {
                    return rc;
                }
                writer.write_i64_array(&active_ids)
            }

            // 17. void removeActiveConfigsChangedOperation(int callingUid)
            TX_REMOVE_ACTIVE_CONFIGS_CHANGED_OPERATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer.write_status_exception(EX_SECURITY, Some("Permission denied"));
                }
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let uid = Self::effective_uid(caller_uid, req_uid);
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    reporter.unset_active_configs_changed_operation(uid);
                }
                writer.write_status_ok()
            }

            // 18. void removeConfiguration(in long configId, in int callingUid)
            TX_REMOVE_CONFIGURATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                self.remove_config(key);
                writer.write_status_ok()
            }

            // 19. void setBroadcastSubscriber(long configId, long subscriberId,
            //                                 in IPendingIntentRef pir, int callingUid)
            TX_SET_BROADCAST_SUBSCRIBER => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(subscriber_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(pir) = reader.read_strong_binder() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    if let Some(binder) = pir {
                        reporter.set_broadcast_subscriber_callback(
                            key,
                            subscriber_id,
                            BinderPendingIntent::new(binder),
                        );
                    } else {
                        reporter.unset_broadcast_subscriber(key, subscriber_id);
                    }
                }
                writer.write_status_ok()
            }

            // 20. void unsetBroadcastSubscriber(long configId, long subscriberId, int callingUid)
            TX_UNSET_BROADCAST_SUBSCRIBER => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer
                        .write_status_exception(EX_SECURITY, Some("DUMP permission required"));
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(subscriber_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    reporter.unset_broadcast_subscriber(key, subscriber_id);
                }
                writer.write_status_ok()
            }

            // 21. oneway void allPullersFromBootRegistered()
            TX_ALL_PULLERS_FROM_BOOT_REGISTERED => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                self.all_pullers_registered.store(true, Ordering::Release);
                if let Ok(pm) = self.puller_manager.read() {
                    pm.note_all_pullers_from_boot_registered();
                }
                STATUS_OK
            }

            // 22. oneway void registerPullAtomCallback(int uid, int atomTag, long coolDownMillis,
            //                                          long timeoutMillis, int[] additiveFields,
            //                                          IPullAtomCallback pullerCallback)
            TX_REGISTER_PULL_ATOM_CALLBACK => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let Ok(uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(atom_tag) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(cooldown_ms) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(timeout_ms) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let additive_fields = reader.read_i32_array().ok().flatten().unwrap_or_default();
                let callback = reader.read_strong_binder().ok().flatten();
                if let Ok(pm) = self.puller_manager.write() {
                    let _ = pm.register_pull_atom_callback_with_handler(
                        uid,
                        atom_tag,
                        cooldown_ms.saturating_mul(1_000_000),
                        timeout_ms.saturating_mul(1_000_000),
                        additive_fields,
                        BinderPullAtomHandler::new(callback),
                    );
                }
                STATUS_OK
            }

            // 23. oneway void registerNativePullAtomCallback(int atomTag, long coolDownMillis,
            //                                                long timeoutMillis,
            //                                                int[] additiveFields,
            //                                                IPullAtomCallback pullerCallback)
            TX_REGISTER_NATIVE_PULL_ATOM_CALLBACK => {
                let Ok(atom_tag) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(cooldown_ms) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(timeout_ms) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let additive_fields = reader.read_i32_array().ok().flatten().unwrap_or_default();
                let callback = reader.read_strong_binder().ok().flatten();
                if let Ok(pm) = self.puller_manager.write() {
                    let _ = pm.register_pull_atom_callback_with_handler(
                        caller_uid as i32,
                        atom_tag,
                        cooldown_ms.saturating_mul(1_000_000),
                        timeout_ms.saturating_mul(1_000_000),
                        additive_fields,
                        BinderPullAtomHandler::new(callback),
                    );
                }
                STATUS_OK
            }

            // 24. oneway void unregisterPullAtomCallback(int uid, int atomTag)
            TX_UNREGISTER_PULL_ATOM_CALLBACK => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let Ok(uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(atom_tag) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                if let Ok(pm) = self.puller_manager.write() {
                    pm.unregister_pull_atom_callback(uid, atom_tag);
                }
                STATUS_OK
            }

            // 25. oneway void unregisterNativePullAtomCallback(int atomTag)
            TX_UNREGISTER_NATIVE_PULL_ATOM_CALLBACK => {
                let Ok(atom_tag) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                if let Ok(pm) = self.puller_manager.write() {
                    pm.unregister_pull_atom_callback(caller_uid as i32, atom_tag);
                }
                STATUS_OK
            }

            // 26. long[] getRegisteredExperimentIds()
            TX_GET_REGISTERED_EXPERIMENT_IDS => {
                let ids = self
                    .registered_experiment_ids
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let rc = writer.write_status_ok();
                if rc != STATUS_OK {
                    return rc;
                }
                writer.write_i64_array(&ids)
            }

            // 27. oneway void updateProperties(in PropertyParcel[] properties)
            TX_UPDATE_PROPERTIES => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                if let Ok(props) = reader.read_property_parcel_array() {
                    if let Ok(mut map) = self.properties.write() {
                        for (k, v) in props {
                            map.insert(k, v);
                        }
                    }
                }
                STATUS_OK
            }

            // 28. oneway void querySql(String sqlQuery, int minSqlClientVersion,
            //                          @nullable byte[] policyConfig,
            //                          IStatsQueryCallback queryCallback,
            //                          long configKey, String configPackage, int callingUid)
            TX_QUERY_SQL => {
                let _sql_query = reader.read_string_or_empty();
                let _min_ver = reader.read_i32();
                let _policy = reader.read_byte_array();
                let _cb = reader.read_strong_binder();
                let _config_key = reader.read_i64();
                let _config_pkg = reader.read_string_or_empty();
                let _req_uid = reader.read_i32();
                STATUS_OK
            }

            // 29. long[] setRestrictedMetricsChangedOperation(long configKey, String configPackage,
            //                                                 IPendingIntentRef pir, int callingUid)
            TX_SET_RESTRICTED_METRICS_CHANGED_OPERATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer.write_status_exception(EX_SECURITY, Some("Permission denied"));
                }
                let Ok(config_key) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(config_pkg) = reader.read_string_or_empty() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(pir) = reader.read_strong_binder() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(_req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    if let Some(binder) = pir {
                        reporter.set_restricted_metrics_changed_operation(
                            config_key,
                            config_pkg,
                            BinderPendingIntent::new(binder),
                        );
                    } else {
                        reporter.unset_restricted_metrics_changed_operation(config_key, &config_pkg);
                    }
                }
                let rc = writer.write_status_ok();
                if rc != STATUS_OK {
                    return rc;
                }
                writer.write_i64_array(&[])
            }

            // 30. void removeRestrictedMetricsChangedOperation(long configKey, String configPackage,
            //                                                  int callingUid)
            TX_REMOVE_RESTRICTED_METRICS_CHANGED_OPERATION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return writer.write_status_exception(EX_SECURITY, Some("Permission denied"));
                }
                let Ok(config_key) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(config_pkg) = reader.read_string_or_empty() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(_req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                if let Ok(reporter) = self.subscriber_reporter.write() {
                    reporter.unset_restricted_metrics_changed_operation(config_key, &config_pkg);
                }
                writer.write_status_ok()
            }

            // 31. oneway void addSubscription(in byte[] subscriptionConfig,
            //                                 IStatsSubscriptionCallback callback)
            TX_ADD_SUBSCRIPTION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let config_bytes = reader.read_byte_array().ok().flatten().unwrap_or_default();
                if let Ok(Some(callback)) = reader.read_strong_binder() {
                    let token = callback.token_id();
                    if let Ok(mut subs) = self.atom_subscriptions.write() {
                        subs.insert(
                            token,
                            AtomSubscription {
                                config_bytes,
                                callback,
                            },
                        );
                    }
                }
                STATUS_OK
            }

            // 32. oneway void removeSubscription(IStatsSubscriptionCallback callback)
            TX_REMOVE_SUBSCRIPTION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                if let Ok(Some(callback)) = reader.read_strong_binder() {
                    let token = callback.token_id();
                    if let Ok(mut subs) = self.atom_subscriptions.write() {
                        subs.remove(&token);
                    }
                }
                STATUS_OK
            }

            // 33. oneway void flushSubscription(IStatsSubscriptionCallback callback)
            TX_FLUSH_SUBSCRIPTION => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let _cb = reader.read_strong_binder();
                STATUS_OK
            }

            // 34. oneway void getDataFd(long key, int callingUid, in ParcelFileDescriptor fd)
            // Wire framing (matches StatsService.cpp htonl): |4-byte big-endian size|report_bytes|EOF|
            TX_GET_DATA_FD => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(Some(owned_fd)) = reader.read_parcel_file_descriptor() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                let report = self.collect_report_bytes(key, true);
                // Convert OwnedFd -> File so it is written and closed deterministically on drop.
                let mut file = File::from(owned_fd);
                let len_u32 = u32::try_from(report.len()).unwrap_or(u32::MAX);
                let header = len_u32.to_be_bytes();
                let _ = file.write_all(&header);
                let _ = file.write_all(&report[..len_u32 as usize]);
                let _ = file.flush();
                // Dropping `file` closes the underlying FD -> signals EOF to the reader.
                STATUS_OK
            }

            // 35. oneway void addConfigurationFd(in long configId,
            //                                    in ParcelFileDescriptor configFd,
            //                                    in int callingUid)
            TX_ADD_CONFIGURATION_FD => {
                if !Self::is_platform_or_shell_uid(caller_uid) {
                    return STATUS_OK;
                }
                let Ok(config_id) = reader.read_i64() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(Some(owned_fd)) = reader.read_parcel_file_descriptor() else {
                    return STATUS_BAD_VALUE;
                };
                let Ok(req_uid) = reader.read_i32() else {
                    return STATUS_BAD_VALUE;
                };
                let key = ConfigKey::new(Self::effective_uid(caller_uid, req_uid), config_id);
                if let Ok(bytes) = read_all_capped(owned_fd, MAX_CONFIG_FD_BYTES) {
                    let _ = self.install_config(key, &bytes, true);
                }
                STATUS_OK
            }

            _ => STATUS_UNKNOWN_TRANSACTION,
        }
    }

    // ========================================================================
    // `dumpsys stats` (`on_dump`) & `cmd stats` (`on_shell_command`)
    // ========================================================================

    fn dump_status_text(&self, out: &mut dyn Write) {
        let active_configs = self
            .metric_managers
            .read()
            .map(|m| m.len())
            .unwrap_or(0);
        let total_mem_bytes: usize = self
            .metric_managers
            .read()
            .map(|m| m.values().map(|mgr| mgr.estimated_memory_bytes()).sum())
            .unwrap_or(0);
        let prop_count = self.properties.read().map(|p| p.len()).unwrap_or(0);
        let sub_count = self.atom_subscriptions.read().map(|s| s.len()).unwrap_or(0);
        let puller_count = self
            .puller_manager
            .read()
            .map(|pm| pm.puller_count())
            .unwrap_or(0);
        let uid_count = self.uid_map.app_count();

        let _ = writeln!(out, "statsd (Yasvara Pure Rust SM8735 NEON + HW CRC32C)");
        let _ = writeln!(
            out,
            "Lifecycle: system_running={} boot_completed={} companion_ready={} all_pullers_registered={}",
            self.system_running.load(Ordering::Relaxed),
            self.boot_completed.load(Ordering::Relaxed),
            self.companion_ready.load(Ordering::Relaxed),
            self.all_pullers_registered.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "Active configs: {} | Estimated metric memory: {} bytes | Pullers: {} | Atom subscriptions: {} | Properties: {}",
            active_configs, total_mem_bytes, puller_count, sub_count, prop_count
        );
        if let Ok(managers) = self.metric_managers.read() {
            for mgr in managers.values() {
                let _ = write!(out, "  {}", mgr.dump_summary());
            }
        }
        let _ = writeln!(
            out,
            "{}",
            self.statsd_stats
                .dump_text(active_configs, uid_count, total_mem_bytes)
        );
    }

    pub fn on_dump(&self, fd: c_int, args: &[&str]) -> binder_status_t {
        if fd < 0 {
            return STATUS_BAD_VALUE;
        }
        // Write without taking ownership (`libbinder_ndk` owns `fd`).
        let mut out = BorrowedFdWriter { fd };

        // Check shell diagnostic subcommands first (`clear-puller-cache`, `write-to-disk`, `dump-report`).
        if let Some(cmd) = ShellSubscriber::parse_command(args) {
            if !matches!(cmd, crate::shell::ShellCommand::PrintLogs { enable: None }) {
                let _ = self.shell_subscriber.execute_command(
                    cmd,
                    &mut out,
                    |uid, cid| self.collect_report_bytes(ConfigKey::new(uid, cid), false),
                    || {
                        self.puller_manager
                            .write()
                            .map(|pm| {
                                let count = pm.puller_count();
                                pm.clear_all_caches();
                                count
                            })
                            .unwrap_or(0)
                    },
                    || self.flush_reports_to_disk(),
                );
                return STATUS_OK;
            }
        }

        let want_proto = args.iter().any(|&a| a == "--proto");
        let want_metadata = args.iter().any(|&a| a == "--metadata");
        let want_uid_map = args.iter().any(|&a| a == "--uid-map");
        let want_print_logs = args.iter().any(|&a| a == "--print-logs" || a == "print-logs");

        if want_metadata {
            if want_proto {
                let meta = self.collect_metadata_bytes();
                let _ = out.write_all(&meta);
            } else {
                self.dump_status_text(&mut out);
            }
            return STATUS_OK;
        }

        if want_proto {
            let mut combined = ProtoWriter::new();
            let keys: Vec<ConfigKey> = self
                .metric_managers
                .read()
                .map(|m| m.keys().copied().collect())
                .unwrap_or_default();
            for key in keys {
                let report_list = self.collect_report_bytes(key, false);
                if !report_list.is_empty() {
                    // StatsDataDumpProto.config_report (field 1, repeated bytes/message)
                    combined.write_bytes(1, &report_list);
                }
            }
            let _ = out.write_all(&combined.into_bytes());
            return STATUS_OK;
        }

        if want_uid_map {
            let _ = writeln!(out, "=== statsd UID Map ===");
            let _ = writeln!(out, "{}", self.uid_map.dump_text());
            return STATUS_OK;
        }

        if want_print_logs {
            let _ = self.shell_subscriber.dump_recent_logs(&mut out);
            return STATUS_OK;
        }

        self.dump_status_text(&mut out);
        STATUS_OK
    }

    pub fn on_shell_command(
        &self,
        _in_fd: c_int,
        out_fd: c_int,
        _err_fd: c_int,
        args: &[&str],
    ) -> binder_status_t {
        let uid = calling_uid();
        if uid != AID_ROOT && uid != AID_SHELL {
            return STATUS_PERMISSION_DENIED;
        }
        if out_fd < 0 {
            return STATUS_BAD_VALUE;
        }
        let mut out = BorrowedFdWriter { fd: out_fd };

        if let Some(cmd) = ShellSubscriber::parse_command(args) {
            let _ = self.shell_subscriber.execute_command(
                cmd,
                &mut out,
                |uid_arg, cid| self.collect_report_bytes(ConfigKey::new(uid_arg, cid), false),
                || {
                    self.puller_manager
                        .write()
                        .map(|pm| {
                            let count = pm.puller_count();
                            pm.clear_all_caches();
                            count
                        })
                        .unwrap_or(0)
                },
                || self.flush_reports_to_disk(),
            );
            return STATUS_OK;
        }

        match args.first().copied() {
            Some("print-uid-map") => {
                let _ = write!(out, "{}", self.uid_map.dump_text());
            }
            Some("print-stats") => {
                let as_proto = args.iter().any(|&a| a == "--proto");
                if as_proto {
                    let meta = self.collect_metadata_bytes();
                    let _ = out.write_all(&meta);
                } else {
                    self.dump_status_text(&mut out);
                }
            }
            Some("meminfo") => {
                let total_mem_bytes: usize = self
                    .metric_managers
                    .read()
                    .map(|m| m.values().map(|mgr| mgr.estimated_memory_bytes()).sum())
                    .unwrap_or(0);
                let _ = writeln!(out, "statsd estimated metric memory: {} bytes", total_mem_bytes);
            }
            _ => {
                let _ = writeln!(out, "usage: adb shell cmd stats <command>");
                let _ = writeln!(out, "  print-logs [0|1|true|false]");
                let _ = writeln!(out, "  dump-report <uid> <config_id> [--proto]");
                let _ = writeln!(out, "  print-uid-map");
                let _ = writeln!(out, "  print-stats [--proto]");
                let _ = writeln!(out, "  meminfo");
                let _ = writeln!(out, "  clear-puller-cache");
                let _ = writeln!(out, "  write-to-disk");
            }
        }
        STATUS_OK
    }
}

// ============================================================================
// NDK Binder C Trampolines
// ============================================================================

unsafe extern "C" fn on_create_binder(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy_binder(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Arc::from_raw(user_data as *const StatsService));
    }
}

unsafe extern "C" fn on_transact_binder(
    binder: *mut AIBinder,
    code: transaction_code_t,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> binder_status_t {
    let user_data = AIBinder_getUserData(binder);
    if user_data.is_null() || in_parcel.is_null() || out_parcel.is_null() {
        return STATUS_BAD_VALUE;
    }
    let service = &*(user_data as *const StatsService);
    let reader = ParcelReader::new(in_parcel);
    let writer = ParcelWriter::new(out_parcel);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        service.handle_transact(code, &reader, &writer)
    }))
    .unwrap_or(binder_ffi::STATUS_UNKNOWN_ERROR)
}

unsafe extern "C" fn on_dump_binder(
    binder: *mut AIBinder,
    fd: c_int,
    args: *mut *const c_char,
    num_args: u32,
) -> binder_status_t {
    let user_data = AIBinder_getUserData(binder);
    if user_data.is_null() {
        return STATUS_BAD_VALUE;
    }
    let service = &*(user_data as *const StatsService);
    let mut parsed_args: Vec<&str> = Vec::with_capacity(num_args as usize);
    if !args.is_null() {
        for i in 0..num_args as usize {
            let ptr = *args.add(i);
            if !ptr.is_null() {
                if let Ok(s) = CStr::from_ptr(ptr).to_str() {
                    parsed_args.push(s);
                }
            }
        }
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        service.on_dump(fd, &parsed_args)
    }))
    .unwrap_or(binder_ffi::STATUS_UNKNOWN_ERROR)
}

unsafe extern "C" fn on_shell_binder(
    binder: *mut AIBinder,
    in_fd: c_int,
    out_fd: c_int,
    err_fd: c_int,
    argv: *mut *const c_char,
    argc: u32,
) -> binder_status_t {
    let user_data = AIBinder_getUserData(binder);
    if user_data.is_null() {
        return STATUS_BAD_VALUE;
    }
    let service = &*(user_data as *const StatsService);
    let mut parsed_args: Vec<&str> = Vec::with_capacity(argc as usize);
    if !argv.is_null() {
        for i in 0..argc as usize {
            let ptr = *argv.add(i);
            if !ptr.is_null() {
                if let Ok(s) = CStr::from_ptr(ptr).to_str() {
                    parsed_args.push(s);
                }
            }
        }
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        service.on_shell_command(in_fd, out_fd, err_fd, &parsed_args)
    }))
    .unwrap_or(binder_ffi::STATUS_UNKNOWN_ERROR)
}

// ============================================================================
// FD & Time Helpers
// ============================================================================

/// Reads up to `max_bytes` from an `OwnedFd` and closes it automatically on return.
fn read_all_capped(fd: OwnedFd, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = File::from(fd);
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "FD payload exceeds maximum allowed size",
        ));
    }
    Ok(buf)
}

/// Non-owning writer for `on_dump(fd)` / `on_shell_command(fd)` (`libbinder_ndk` owns `fd`).
struct BorrowedFdWriter {
    fd: c_int,
}

extern "C" {
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
}

impl Write for BorrowedFdWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = unsafe { write(self.fd, buf.as_ptr().cast::<c_void>(), buf.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[inline]
pub fn current_time_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}
