// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! High-throughput batched Unix datagram socket ingress for `statsdw`.
//!
//! Uses `libc::recvmmsg` (up to 64 datagrams per syscall) with `SO_PASSCRED` /
//! `SCM_CREDENTIALS` extraction and a bounded [`StatsEventQueue`] so backpressure
//! never leaks memory.

use std::collections::VecDeque;
use std::env;
use std::ffi::CString;
use std::io;
use std::mem::{self, MaybeUninit};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::log_event::parse_stats_event;
use crate::types::{realtime_now_ns, LogEvent};

// ---------------------------------------------------------------------------
// Socket & Framing Constants (sync with BaseStatsSocketListener.cpp)
// ---------------------------------------------------------------------------

/// Init-inherited environment variable for `/dev/socket/statsdw`.
pub const ANDROID_SOCKET_ENV: &str = "ANDROID_SOCKET_statsdw";
/// Fallback socket path when `ANDROID_SOCKET_statsdw` is unset (e.g., standalone tests).
pub const DEFAULT_STATSDW_SOCKET_PATH: &str = "/dev/socket/statsdw";
/// Target kernel socket receive buffer size (2 MiB).
pub const SOCKET_RCVBUF_BYTES: libc::c_int = 2 * 1024 * 1024;
/// Maximum datagrams received per `recvmmsg` syscall.
pub const RECVMMSG_BATCH_SIZE: usize = 64;
/// Per-slot datagram buffer size (covers `android_log_header_t` + `LOGGER_ENTRY_MAX_PAYLOAD`).
pub const MAX_DATAGRAM_BYTES: usize = 4096;
/// Maximum events buffered in [`StatsEventQueue`] before dropping under backpressure.
pub const MAX_QUEUE_EVENTS: usize = 8192;

/// `sizeof(android_log_header_t)` = `id (u8) + tid (u16) + tv_sec (u32) + tv_nsec (u32)` = 11 bytes.
const ANDROID_LOG_HEADER_LEN: usize = 11;
/// 4-byte `kStatsEventTag` = 1937006964 (`0x73746174` LE, `'stat'`).
pub const STATS_EVENT_TAG: u32 = 1_937_006_964;
/// `sizeof(android_log_event_long_t)` = `header.tag (4) + payload.type (1) + payload.data (8)` = 13 bytes.
const DROPPED_LOG_EVENT_LEN: usize = 13;
/// `EVENT_TYPE_LONG` in `android_log_event_long_t`.
const EVENT_TYPE_LONG: u8 = 1;
/// Fallback UID matching `DEFAULT_OVERFLOWUID` in `StatsSocketListener.cpp`.
const DEFAULT_OVERFLOW_UID: u32 = 65534;
/// `recvmmsg` timeout so the ingress thread wakes promptly to observe `shutdown`.
const RECV_POLL_TIMEOUT_MS: i64 = 250;

// ---------------------------------------------------------------------------
// RAII OwnedFd
// ---------------------------------------------------------------------------

/// RAII wrapper around a Unix file descriptor that closes on `Drop`.
#[derive(Debug)]
pub struct OwnedFd {
    fd: RawFd,
}

impl OwnedFd {
    /// Wraps an already-open file descriptor. Returns `Err` if `fd < 0`.
    pub fn from_raw_fd(fd: RawFd) -> Result<Self, String> {
        if fd < 0 {
            return Err(format!("invalid negative file descriptor: {fd}"));
        }
        Ok(Self { fd })
    }

    /// Acquires the `statsdw` socket from `ANDROID_SOCKET_statsdw`, falling back to
    /// creating and binding `/dev/socket/statsdw` when the env var is unset.
    pub fn open_statsdw_socket() -> Result<Self, String> {
        let owned = match env::var(ANDROID_SOCKET_ENV) {
            Ok(val) if !val.trim().is_empty() => {
                let fd: RawFd = val
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid {ANDROID_SOCKET_ENV}='{val}': {e}"))?;
                Self::from_raw_fd(fd)?
            }
            _ => Self::bind_unix_dgram(Path::new(DEFAULT_STATSDW_SOCKET_PATH))?,
        };
        owned.configure_statsdw_options()?;
        Ok(owned)
    }

    /// Creates and binds a `SOCK_DGRAM | SOCK_CLOEXEC` Unix domain socket at `path`.
    pub fn bind_unix_dgram(path: &Path) -> Result<Self, String> {
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(format!(
                "socket(AF_UNIX, SOCK_DGRAM) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let owned = Self { fd };

        let path_bytes = path.as_os_str().as_bytes();
        let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;

        if path_bytes.is_empty() || path_bytes.len() >= addr.sun_path.len() {
            return Err(format!(
                "unix socket path '{}' exceeds sun_path capacity ({})",
                path.display(),
                addr.sun_path.len()
            ));
        }

        // Remove stale socket node if present (ignore ENOENT).
        if let Ok(c_path) = CString::new(path_bytes) {
            unsafe {
                libc::unlink(c_path.as_ptr());
            }
        }

        for (i, &b) in path_bytes.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }

        let addr_len = (mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
            as libc::socklen_t;

        let rc = unsafe {
            libc::bind(
                owned.fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc < 0 {
            return Err(format!(
                "bind('{}') failed: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }

        Ok(owned)
    }

    /// Enables `SO_PASSCRED` (1), sets `SO_RCVBUF` to 2 MiB, and sets a 250ms receive timeout
    /// so `recvmmsg` checks the shutdown signal cleanly.
    pub fn configure_statsdw_options(&self) -> Result<(), String> {
        let passcred: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&passcred as *const libc::c_int).cast::<libc::c_void>(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!(
                "setsockopt(SO_PASSCRED) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let rcvbuf: libc::c_int = SOCKET_RCVBUF_BYTES;
        let rc_buf = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&rcvbuf as *const libc::c_int).cast::<libc::c_void>(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc_buf < 0 {
            return Err(format!(
                "setsockopt(SO_RCVBUF, {SOCKET_RCVBUF_BYTES}) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: (RECV_POLL_TIMEOUT_MS * 1000) as libc::suseconds_t,
        };
        let _ = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast::<libc::c_void>(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };

        Ok(())
    }
}

impl AsRawFd for OwnedFd {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded StatsEventQueue
// ---------------------------------------------------------------------------

/// Snapshot of [`StatsEventQueue`] ingress counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub events_received: u64,
    pub events_dropped: u64,
    pub parse_errors: u64,
    pub queued: usize,
}

/// Bounded thread-safe queue bridging socket ingress and the `StatsLogProcessor` consumer.
///
/// Enforces [`MAX_QUEUE_EVENTS`] (8192) so bursty logging or slow consumers never cause
/// unbounded heap growth.
pub struct StatsEventQueue {
    inner: Mutex<VecDeque<LogEvent>>,
    not_empty: Condvar,
    pub events_received: AtomicU64,
    pub events_dropped: AtomicU64,
    pub parse_errors: AtomicU64,
}

impl StatsEventQueue {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(MAX_QUEUE_EVENTS.min(1024))),
            not_empty: Condvar::new(),
            events_received: AtomicU64::new(0),
            events_dropped: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
        }
    }

    /// Pushes a decoded event into the queue, dropping it if the queue is at capacity.
    ///
    /// Returns `true` if enqueued, `false` if dropped due to backpressure.
    pub fn push(&self, event: LogEvent) -> bool {
        self.events_received.fetch_add(1, Ordering::Relaxed);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_QUEUE_EVENTS {
            self.events_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        guard.push_back(event);
        self.not_empty.notify_one();
        true
    }

    /// Pops the next event, waiting up to `timeout` if the queue is currently empty.
    pub fn pop_timeout(&self, timeout: Duration) -> Option<LogEvent> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ev) = guard.pop_front() {
            return Some(ev);
        }
        let (mut guard, _) = self
            .not_empty
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pop_front()
    }

    /// Drains up to `max` events in a single lock acquisition for batched processing.
    pub fn drain_batch(&self, max: usize, out: &mut Vec<LogEvent>) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = guard.len().min(max);
        out.reserve(count);
        for _ in 0..count {
            if let Some(ev) = guard.pop_front() {
                out.push(ev);
            }
        }
        count
    }

    /// Wakes all waiting consumers (e.g., on daemon shutdown).
    pub fn notify_all(&self) {
        self.not_empty.notify_all();
    }

    /// Current number of buffered events.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Returns `true` if no events are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a point-in-time snapshot of queue counters.
    pub fn stats(&self) -> QueueStats {
        QueueStats {
            events_received: self.events_received.load(Ordering::Relaxed),
            events_dropped: self.events_dropped.load(Ordering::Relaxed),
            parse_errors: self.parse_errors.load(Ordering::Relaxed),
            queued: self.len(),
        }
    }
}

impl Default for StatsEventQueue {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// SocketListener (Batched recvmmsg Ingress)
// ---------------------------------------------------------------------------

/// Properly aligned `CMSG` control buffer sized for one `SCM_CREDENTIALS` (`ucred`).
#[repr(C, align(8))]
struct CmsgBuf {
    bytes: [u8; 64],
}

impl CmsgBuf {
    const fn new() -> Self {
        Self { bytes: [0u8; 64] }
    }
}

/// Batched Unix datagram listener for `statsdw`.
pub struct SocketListener {
    shutdown: Arc<AtomicBool>,
    parse_errors: AtomicU64,
    events_dropped: AtomicU64,
}

impl SocketListener {
    /// Creates a new `SocketListener` instance for callback-driven `run()` usage.
    pub fn new() -> Self {
        Self {
            shutdown: Arc::new(AtomicBool::new(false)),
            parse_errors: AtomicU64::new(0),
            events_dropped: AtomicU64::new(0),
        }
    }

    /// Signals a running [`SocketListener::run`] loop to terminate cleanly.
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    /// Opens `ANDROID_SOCKET_statsdw` (or creates `/dev/socket/statsdw` if unset) and runs
    /// the batched `recvmmsg` receive loop on the current thread, invoking `on_event` for
    /// each decoded [`LogEvent`].
    pub fn run<F>(&mut self, mut on_event: F)
    where
        F: FnMut(LogEvent),
    {
        set_linux_thread_name("statsd.writer");
        let fd = match OwnedFd::open_statsdw_socket() {
            Ok(fd) => fd,
            Err(e) => {
                eprintln!("statsd: failed to open statsdw socket: {e}");
                return;
            }
        };
        run_recv_loop_with_sink(
            fd,
            Arc::clone(&self.shutdown),
            &self.parse_errors,
            &self.events_dropped,
            &mut on_event,
        );
    }

    /// Opens `ANDROID_SOCKET_statsdw` (or creates `/dev/socket/statsdw` if unset) and spawns
    /// the `"statsd.writer"` batched `recvmmsg` ingress thread.
    pub fn start(
        shutdown: Arc<AtomicBool>,
        queue: Arc<StatsEventQueue>,
    ) -> Result<JoinHandle<()>, String> {
        let fd = OwnedFd::open_statsdw_socket()?;
        Self::start_with_fd(fd, shutdown, queue)
    }

    /// Spawns the ingress thread on an already-configured [`OwnedFd`] (useful for tests).
    pub fn start_with_fd(
        fd: OwnedFd,
        shutdown: Arc<AtomicBool>,
        queue: Arc<StatsEventQueue>,
    ) -> Result<JoinHandle<()>, String> {
        thread::Builder::new()
            .name("statsd.writer".to_string())
            .spawn(move || {
                set_linux_thread_name("statsd.writer");
                run_recv_loop(fd, shutdown, queue);
            })
            .map_err(|e| format!("failed to spawn statsd.writer thread: {e}"))
    }
}

impl Default for SocketListener {
    fn default() -> Self {
        Self::new()
    }
}

/// Sets the Linux kernel thread name via `prctl(PR_SET_NAME)` (matching `StatsSocketListener.cpp`).
fn set_linux_thread_name(name: &str) {
    if let Ok(c_name) = CString::new(name) {
        unsafe {
            libc::prctl(libc::PR_SET_NAME, c_name.as_ptr(), 0, 0, 0);
        }
    }
}

/// Extracts `(uid, pid)` from `SCM_CREDENTIALS` ancillary data in `msghdr`.
///
/// Falls back to `(DEFAULT_OVERFLOW_UID, 0)` when credentials are absent.
unsafe fn extract_ucred(hdr: &libc::msghdr) -> (u32, u32) {
    let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
    while !cmsg.is_null() {
        if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS {
            let data_ptr = libc::CMSG_DATA(cmsg);
            if !data_ptr.is_null() {
                let mut cred = MaybeUninit::<libc::ucred>::uninit();
                std::ptr::copy_nonoverlapping(
                    data_ptr,
                    cred.as_mut_ptr().cast::<u8>(),
                    mem::size_of::<libc::ucred>(),
                );
                let cred = cred.assume_init();
                return (cred.uid, cred.pid as u32);
            }
        }
        cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
    }
    (DEFAULT_OVERFLOW_UID, 0)
}

/// Processes a single raw datagram received from `/dev/socket/statsdw`.
///
/// Matches `BaseStatsSocketListener::processSocketMessage`:
/// 1. Strips the 11-byte `android_log_header_t`.
/// 2. Detects 13-byte `android_log_event_long_t` client-side dropped-event reports.
/// 3. Validates and strips the 4-byte `STATS_EVENT_TAG` (`1937006964`).
/// 4. Decodes the `StatsEvent` payload and enqueues it into `queue`.
pub fn process_socket_datagram(
    datagram: &[u8],
    uid: u32,
    pid: u32,
    recv_ts_ns: i64,
    queue: &StatsEventQueue,
) {
    process_socket_datagram_with_sink(
        datagram,
        uid,
        pid,
        recv_ts_ns,
        &queue.parse_errors,
        &queue.events_dropped,
        &mut |event| {
            let _ = queue.push(event);
        },
    );
}

fn process_socket_datagram_with_sink<F>(
    datagram: &[u8],
    uid: u32,
    pid: u32,
    recv_ts_ns: i64,
    parse_errors: &AtomicU64,
    events_dropped: &AtomicU64,
    on_event: &mut F,
) where
    F: FnMut(LogEvent),
{
    if datagram.len() <= ANDROID_LOG_HEADER_LEN + mem::size_of::<u32>() {
        parse_errors.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let payload = &datagram[ANDROID_LOG_HEADER_LEN..];

    // Special client-side dropped-events notification (`android_log_event_long_t`).
    if payload.len() == DROPPED_LOG_EVENT_LEN && payload[4] == EVENT_TYPE_LONG {
        handle_dropped_log_packet(payload, events_dropped);
        return;
    }

    // Validate 4-byte little-endian `kStatsEventTag`.
    let tag = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if tag != STATS_EVENT_TAG {
        parse_errors.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let stats_event_buf = &payload[4..];
    match parse_stats_event(stats_event_buf, uid, pid, recv_ts_ns) {
        Ok(event) => on_event(event),
        Err(_) => {
            parse_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn handle_dropped_log_packet(payload: &[u8], events_dropped: &AtomicU64) {
    if payload.len() == DROPPED_LOG_EVENT_LEN && payload[4] == EVENT_TYPE_LONG {
        let composed = i64::from_le_bytes([
            payload[5], payload[6], payload[7], payload[8], payload[9], payload[10], payload[11],
            payload[12],
        ]);
        let dropped_count = (composed as u64) & 0xFFFF_FFFF;
        if dropped_count > 0 {
            events_dropped.fetch_add(dropped_count, Ordering::Relaxed);
        }
    }
}

/// Core batched `libc::recvmmsg` receive loop pushing into a bounded [`StatsEventQueue`].
fn run_recv_loop(fd: OwnedFd, shutdown: Arc<AtomicBool>, queue: Arc<StatsEventQueue>) {
    run_recv_loop_with_sink(
        fd,
        shutdown,
        &queue.parse_errors,
        &queue.events_dropped,
        &mut |event| {
            let _ = queue.push(event);
        },
    );
    queue.notify_all();
}

/// Shared batched `libc::recvmmsg` receive loop forwarding decoded events to `on_event`.
fn run_recv_loop_with_sink<F>(
    fd: OwnedFd,
    shutdown: Arc<AtomicBool>,
    parse_errors: &AtomicU64,
    events_dropped: &AtomicU64,
    on_event: &mut F,
) where
    F: FnMut(LogEvent),
{
    // Heap-allocate per-slot receive & control buffers once (64 * 4096 = 256 KiB).
    let mut data_bufs: Vec<[u8; MAX_DATAGRAM_BYTES]> =
        vec![[0u8; MAX_DATAGRAM_BYTES]; RECVMMSG_BATCH_SIZE];
    let mut cmsg_bufs: Vec<CmsgBuf> = (0..RECVMMSG_BATCH_SIZE).map(|_| CmsgBuf::new()).collect();
    let mut iovecs: [libc::iovec; RECVMMSG_BATCH_SIZE] = unsafe { mem::zeroed() };
    let mut msgs: [libc::mmsghdr; RECVMMSG_BATCH_SIZE] = unsafe { mem::zeroed() };

    let cmsg_cap = mem::size_of::<CmsgBuf>();
    let needed_cmsg = unsafe { libc::CMSG_SPACE(mem::size_of::<libc::ucred>() as u32) as usize };
    debug_assert!(cmsg_cap >= needed_cmsg);

    for i in 0..RECVMMSG_BATCH_SIZE {
        iovecs[i].iov_base = data_bufs[i].as_mut_ptr().cast::<libc::c_void>();
        iovecs[i].iov_len = MAX_DATAGRAM_BYTES;
        msgs[i].msg_hdr.msg_iov = &mut iovecs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_control = cmsg_bufs[i].bytes.as_mut_ptr().cast::<libc::c_void>();
        msgs[i].msg_hdr.msg_controllen = cmsg_cap as _;
    }

    let raw_fd = fd.as_raw_fd();

    while !shutdown.load(Ordering::Acquire) {
        let mut timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: RECV_POLL_TIMEOUT_MS * 1_000_000,
        };

        let received = unsafe {
            libc::recvmmsg(
                raw_fd,
                msgs.as_mut_ptr(),
                RECVMMSG_BATCH_SIZE as libc::c_uint,
                libc::MSG_WAITFORONE,
                &mut timeout,
            )
        };

        if received < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => continue,
                _ => {
                    // Transient error or closed socket; re-check shutdown before retrying.
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
            }
        }

        let count = (received as usize).min(RECVMMSG_BATCH_SIZE);
        let recv_ts_ns = realtime_now_ns();

        for i in 0..count {
            let msg_len = (msgs[i].msg_len as usize).min(MAX_DATAGRAM_BYTES);
            let (uid, pid) = unsafe { extract_ucred(&msgs[i].msg_hdr) };

            if msg_len > 0 {
                process_socket_datagram_with_sink(
                    &data_bufs[i][..msg_len],
                    uid,
                    pid,
                    recv_ts_ns,
                    parse_errors,
                    events_dropped,
                    on_event,
                );
            }

            // Reset per-message control length and flags before the next recvmmsg batch.
            msgs[i].msg_hdr.msg_controllen = cmsg_cap as _;
            msgs[i].msg_hdr.msg_flags = 0;
            msgs[i].msg_len = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_event::{INT_TYPE, LONG_TYPE, OBJECT_TYPE};

    fn make_framed_datagram(atom_id: i32, ts_ns: i64, field1: i32) -> Vec<u8> {
        let mut pkt = vec![0u8; ANDROID_LOG_HEADER_LEN];
        pkt.extend_from_slice(&STATS_EVENT_TAG.to_le_bytes());
        pkt.push(OBJECT_TYPE);
        pkt.push(3); // timestamp + atom_id + 1 int field
        pkt.push(LONG_TYPE);
        pkt.extend_from_slice(&ts_ns.to_le_bytes());
        pkt.push(INT_TYPE);
        pkt.extend_from_slice(&atom_id.to_le_bytes());
        pkt.push(INT_TYPE);
        pkt.extend_from_slice(&field1.to_le_bytes());
        pkt
    }

    #[test]
    fn socketpair_recvmmsg_and_shutdown() {
        let mut fds = [-1i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);

        let rx = OwnedFd::from_raw_fd(fds[0]).unwrap();
        rx.configure_statsdw_options().unwrap();
        let tx = OwnedFd::from_raw_fd(fds[1]).unwrap();

        let shutdown = Arc::new(AtomicBool::new(false));
        let queue = Arc::new(StatsEventQueue::new());
        let handle = SocketListener::start_with_fd(rx, Arc::clone(&shutdown), Arc::clone(&queue))
            .expect("spawn listener");

        let pkt = make_framed_datagram(99, 777_000, 1234);
        let sent = unsafe {
            libc::send(
                tx.as_raw_fd(),
                pkt.as_ptr().cast::<libc::c_void>(),
                pkt.len(),
                0,
            )
        };
        assert_eq!(sent as usize, pkt.len());

        let ev = queue
            .pop_timeout(Duration::from_secs(2))
            .expect("received event");
        assert_eq!(ev.atom_id, 99);
        assert_eq!(ev.elapsed_timestamp_ns, 777_000);
        assert_eq!(ev.log_pid, std::process::id());

        shutdown.store(true, Ordering::Release);
        handle.join().expect("clean thread shutdown");
    }

    #[test]
    fn dropped_log_packet_updates_counter() {
        let queue = StatsEventQueue::new();
        let mut pkt = vec![0u8; ANDROID_LOG_HEADER_LEN];
        pkt.extend_from_slice(&0i32.to_le_bytes()); // header.tag (error code)
        pkt.push(EVENT_TYPE_LONG);
        let composed: i64 = (42i64 << 32) | 7i64; // last_tag=42, dropped_count=7
        pkt.extend_from_slice(&composed.to_le_bytes());

        process_socket_datagram(&pkt, 1000, 123, 0, &queue);
        let stats = queue.stats();
        assert_eq!(stats.events_dropped, 7);
        assert_eq!(stats.parse_errors, 0);
        assert_eq!(stats.queued, 0);
    }
}
