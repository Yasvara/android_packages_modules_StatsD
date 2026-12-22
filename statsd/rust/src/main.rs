// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Entrypoint for the Pure Rust Android 17 `statsd` daemon.
//!
//! Startup sequence:
//! 1. Ignore `SIGPIPE` so closed `dumpsys`/`cmd stats`/`getDataFd` pipes return `EPIPE`.
//! 2. Initialize `StatsService` and restore saved configurations from `StorageManager`.
//! 3. Start the batched `recvmmsg` `SocketListener` feeding a bounded `StatsEventQueue`,
//!    an event-processing dispatch thread, and a periodic 30-second bucket-flush thread.
//! 4. Register `"stats"` via `AServiceManager_addService`.
//! 5. Configure the Binder thread pool (max 4 threads) and join it indefinitely.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use statsd_rust::binder_ffi::run_binder_thread_pool;
use statsd_rust::service::{current_time_ns, StatsService, SERVICE_NAME};
use statsd_rust::socket_listener::{SocketListener, StatsEventQueue};
use statsd_rust::types::LogEvent;

/// Maximum Binder worker threads for `statsd`.
const BINDER_THREAD_POOL_MAX: u32 = 4;

/// Maximum events drained per dispatch batch from `StatsEventQueue`.
const DISPATCH_BATCH_SIZE: usize = 64;

/// Poll timeout for the event dispatch loop.
const DISPATCH_POLL_TIMEOUT: Duration = Duration::from_millis(250);

/// Periodic bucket-flush interval.
const BUCKET_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

fn main() {
    // Ignore SIGPIPE so closed client FDs (dumpsys, cmd stats, getDataFd) return EPIPE
    // instead of terminating statsd (matches AOSP main.cpp).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let service = StatsService::new();

    // 1. Load persisted configurations from StorageManager.
    let loaded_configs = service.load_saved_configs();
    eprintln!(
        "statsd (Yasvara Pure Rust SM8735): loaded {} persisted configs",
        loaded_configs
    );

    // 2. Bounded queue bridging batched recvmmsg socket ingress and metric dispatch.
    let shutdown = Arc::new(AtomicBool::new(false));
    let event_queue = Arc::new(StatsEventQueue::new());

    // 2a. Start SocketListener thread reading incoming /dev/socket/statsdw packets.
    let _socket_thread = match SocketListener::start(
        Arc::clone(&shutdown),
        Arc::clone(&event_queue),
    ) {
        Ok(handle) => Some(handle),
        Err(err) => {
            eprintln!("statsd: SocketListener::start failed (continuing Binder-only): {err}");
            None
        }
    };

    // 2b. Event-processing dispatch thread draining LogEvents into StatsService.
    let svc_for_dispatch = Arc::clone(&service);
    let queue_for_dispatch = Arc::clone(&event_queue);
    let shutdown_for_dispatch = Arc::clone(&shutdown);
    let _dispatch_thread = thread::Builder::new()
        .name("statsd.dispatch".into())
        .spawn(move || {
            let mut batch: Vec<LogEvent> = Vec::with_capacity(DISPATCH_BATCH_SIZE);
            let mut last_dropped: u64 = 0;
            let mut last_parse_errors: u64 = 0;

            while !shutdown_for_dispatch.load(Ordering::Acquire) {
                if let Some(first) = queue_for_dispatch.pop_timeout(DISPATCH_POLL_TIMEOUT) {
                    svc_for_dispatch.on_log_event(&first);
                    batch.clear();
                    queue_for_dispatch.drain_batch(DISPATCH_BATCH_SIZE, &mut batch);
                    for event in batch.drain(..) {
                        svc_for_dispatch.on_log_event(&event);
                    }
                }

                // Sync socket/queue drop and parse-error deltas into StatsdStats.
                let dropped_now = queue_for_dispatch.events_dropped.load(Ordering::Relaxed);
                if dropped_now > last_dropped {
                    svc_for_dispatch
                        .statsd_stats
                        .note_atom_dropped(dropped_now - last_dropped);
                    last_dropped = dropped_now;
                }
                let parse_now = queue_for_dispatch.parse_errors.load(Ordering::Relaxed);
                while last_parse_errors < parse_now {
                    svc_for_dispatch.statsd_stats.note_parse_error();
                    last_parse_errors += 1;
                }
            }
        })
        .expect("failed to spawn statsd.dispatch thread");

    // 2c. Periodic bucket-flush & alarm-check thread (30s interval).
    let svc_for_flush = Arc::clone(&service);
    let shutdown_for_flush = Arc::clone(&shutdown);
    let _flush_thread = thread::Builder::new()
        .name("statsd.flush".into())
        .spawn(move || {
            while !shutdown_for_flush.load(Ordering::Acquire) {
                thread::sleep(BUCKET_FLUSH_INTERVAL);
                svc_for_flush.flush_expired_buckets(current_time_ns());
            }
        })
        .expect("failed to spawn statsd.flush thread");

    // 3. Register "stats" Binder service with servicemanager.
    let _service_binder = service
        .register_binder_service()
        .unwrap_or_else(|rc| panic!("AServiceManager_addService(\"{}\") failed: {}", SERVICE_NAME, rc));

    eprintln!(
        "statsd: registered \"{}\" service; joining Binder thread pool (max={})",
        SERVICE_NAME, BINDER_THREAD_POOL_MAX
    );

    // 4. Configure thread pool max to 4, start pool, and join forever.
    run_binder_thread_pool(BINDER_THREAD_POOL_MAX);
}
