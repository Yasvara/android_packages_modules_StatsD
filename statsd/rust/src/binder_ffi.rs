// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean, leak-free `extern "C"` bindings and RAII wrappers for Android's `libbinder_ndk.so`.
//!
//! Designed for Pure Rust `statsd` on SM8735 (ARM64 Android 17) with zero external crate
//! dependencies beyond `std`. All `AIBinder*`, `AStatus*`, `OwnedFd`, and parcel allocator
//! buffers follow strict RAII ownership to prevent native reference or file-descriptor leaks.

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::OnceLock;

/// Opaque NDK Binder handle (`struct AIBinder`).
#[repr(C)]
pub struct AIBinder {
    _private: [u8; 0],
}

/// Opaque NDK Binder class descriptor (`struct AIBinder_Class`).
#[repr(C)]
pub struct AIBinder_Class {
    _private: [u8; 0],
}

/// Opaque NDK Binder parcel (`struct AParcel`).
#[repr(C)]
pub struct AParcel {
    _private: [u8; 0],
}

/// Opaque NDK Binder status (`struct AStatus`).
#[repr(C)]
pub struct AStatus {
    _private: [u8; 0],
}

pub type binder_status_t = i32;
pub type binder_exception_t = i32;
pub type transaction_code_t = u32;
pub type binder_flags_t = u32;

// Standard Android binder_status_t constants (from <android/binder_status.h>)
pub const STATUS_OK: binder_status_t = 0;
pub const STATUS_UNKNOWN_ERROR: binder_status_t = i32::MIN;
pub const STATUS_NO_MEMORY: binder_status_t = -12;
pub const STATUS_INVALID_OPERATION: binder_status_t = -38;
pub const STATUS_BAD_VALUE: binder_status_t = -22;
pub const STATUS_BAD_TYPE: binder_status_t = i32::MIN + 1;
pub const STATUS_NAME_NOT_FOUND: binder_status_t = -2;
pub const STATUS_PERMISSION_DENIED: binder_status_t = -1;
pub const STATUS_NO_INIT: binder_status_t = -19;
pub const STATUS_ALREADY_EXISTS: binder_status_t = -17;
pub const STATUS_DEAD_OBJECT: binder_status_t = -32;
pub const STATUS_FAILED_TRANSACTION: binder_status_t = i32::MIN + 2;
pub const STATUS_BAD_INDEX: binder_status_t = -75;
pub const STATUS_NOT_ENOUGH_DATA: binder_status_t = -61;
pub const STATUS_WOULD_BLOCK: binder_status_t = -11;
pub const STATUS_TIMED_OUT: binder_status_t = -110;
pub const STATUS_UNKNOWN_TRANSACTION: binder_status_t = -74;
pub const STATUS_UNEXPECTED_NULL: binder_status_t = i32::MIN + 8;

// Standard Android binder_exception_t constants (from <android/binder_status.h>)
pub const EX_NONE: binder_exception_t = 0;
pub const EX_SECURITY: binder_exception_t = -1;
pub const EX_BAD_PARCELABLE: binder_exception_t = -2;
pub const EX_ILLEGAL_ARGUMENT: binder_exception_t = -3;
pub const EX_NULL_POINTER: binder_exception_t = -4;
pub const EX_ILLEGAL_STATE: binder_exception_t = -5;
pub const EX_NETWORK_MAIN_THREAD: binder_exception_t = -6;
pub const EX_UNSUPPORTED_OPERATION: binder_exception_t = -7;
pub const EX_SERVICE_SPECIFIC: binder_exception_t = -8;
pub const EX_PARCELABLE: binder_exception_t = -9;
pub const EX_TRANSACTION_FAILED: binder_exception_t = -129;

/// First user-defined Binder transaction code (`IBinder::FIRST_CALL_TRANSACTION`).
pub const FIRST_CALL_TRANSACTION: transaction_code_t = 0x0000_0001;

/// Binder transaction flag for asynchronous (`oneway`) calls.
pub const FLAG_ONEWAY: binder_flags_t = 0x01;

/// Safety cap for parcel byte/int arrays to guard against malformed huge allocations (16 MiB).
const MAX_PARCEL_ARRAY_LEN: usize = 16 * 1024 * 1024;

// Callback signatures required by `AIBinder_Class_define` and `AIBinder_Class_setOnDump`.
pub type AIBinder_Class_onCreate = unsafe extern "C" fn(args: *mut c_void) -> *mut c_void;
pub type AIBinder_Class_onDestroy = unsafe extern "C" fn(user_data: *mut c_void);
pub type AIBinder_Class_onTransact = unsafe extern "C" fn(
    binder: *mut AIBinder,
    code: transaction_code_t,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> binder_status_t;
pub type AIBinder_onDump = unsafe extern "C" fn(
    binder: *mut AIBinder,
    fd: c_int,
    args: *mut *const c_char,
    num_args: u32,
) -> binder_status_t;
pub type AIBinder_handleShellCommand = unsafe extern "C" fn(
    binder: *mut AIBinder,
    in_fd: c_int,
    out_fd: c_int,
    err_fd: c_int,
    argv: *mut *const c_char,
    argc: u32,
) -> binder_status_t;

// Allocator callback signatures for `AParcel_read*`
pub type AParcel_stringAllocator = unsafe extern "C" fn(
    string_data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool;
pub type AParcel_byteArrayAllocator = unsafe extern "C" fn(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i8,
) -> bool;
pub type AParcel_int32ArrayAllocator = unsafe extern "C" fn(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i32,
) -> bool;

#[link(name = "binder_ndk")]
extern "C" {
    // Class & Binder lifecycle
    pub fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: AIBinder_Class_onCreate,
        on_destroy: AIBinder_Class_onDestroy,
        on_transact: AIBinder_Class_onTransact,
    ) -> *mut AIBinder_Class;
    pub fn AIBinder_Class_setOnDump(clazz: *mut AIBinder_Class, on_dump: AIBinder_onDump);
    pub fn AIBinder_Class_setHandleShellCommand(
        clazz: *mut AIBinder_Class,
        handle_shell_command: AIBinder_handleShellCommand,
    );
    pub fn AIBinder_new(clazz: *const AIBinder_Class, args: *mut c_void) -> *mut AIBinder;
    pub fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void;
    pub fn AIBinder_incStrong(binder: *mut AIBinder);
    pub fn AIBinder_decStrong(binder: *mut AIBinder);
    pub fn AIBinder_isAlive(binder: *const AIBinder) -> bool;
    pub fn AIBinder_ping(binder: *mut AIBinder) -> binder_status_t;

    // Calling identity
    pub fn AIBinder_getCallingUid() -> u32;
    pub fn AIBinder_getCallingPid() -> i32;

    // Outgoing transactions (e.g. invoking callbacks)
    pub fn AIBinder_prepareTransaction(
        binder: *mut AIBinder,
        in_parcel: *mut *mut AParcel,
    ) -> binder_status_t;
    pub fn AIBinder_transact(
        binder: *mut AIBinder,
        code: transaction_code_t,
        in_parcel: *mut *mut AParcel,
        out_parcel: *mut *mut AParcel,
        flags: binder_flags_t,
    ) -> binder_status_t;

    // ServiceManager & thread pool
    pub fn AServiceManager_addService(
        binder: *mut AIBinder,
        instance: *const c_char,
    ) -> binder_status_t;
    pub fn AServiceManager_checkService(instance: *const c_char) -> *mut AIBinder;
    pub fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    pub fn ABinderProcess_startThreadPool();
    pub fn ABinderProcess_joinThreadPool();

    // AParcel reads
    pub fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    pub fn AParcel_setDataPosition(parcel: *const AParcel, position: i32) -> binder_status_t;
    pub fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> binder_status_t;
    pub fn AParcel_readUint32(parcel: *const AParcel, value: *mut u32) -> binder_status_t;
    pub fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> binder_status_t;
    pub fn AParcel_readBool(parcel: *const AParcel, value: *mut bool) -> binder_status_t;
    pub fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: AParcel_stringAllocator,
    ) -> binder_status_t;
    pub fn AParcel_readByteArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_byteArrayAllocator,
    ) -> binder_status_t;
    pub fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcel_int32ArrayAllocator,
    ) -> binder_status_t;
    pub fn AParcel_readParcelFileDescriptor(
        parcel: *const AParcel,
        fd: *mut c_int,
    ) -> binder_status_t;
    pub fn AParcel_readStrongBinder(
        parcel: *const AParcel,
        binder: *mut *mut AIBinder,
    ) -> binder_status_t;

    // AParcel writes
    pub fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> binder_status_t;
    pub fn AParcel_writeUint32(parcel: *mut AParcel, value: u32) -> binder_status_t;
    pub fn AParcel_writeInt64(parcel: *mut AParcel, value: i64) -> binder_status_t;
    pub fn AParcel_writeBool(parcel: *mut AParcel, value: bool) -> binder_status_t;
    pub fn AParcel_writeString(
        parcel: *mut AParcel,
        string: *const c_char,
        length: i32,
    ) -> binder_status_t;
    pub fn AParcel_writeByteArray(
        parcel: *mut AParcel,
        array_data: *const i8,
        length: i32,
    ) -> binder_status_t;
    pub fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> binder_status_t;
    pub fn AParcel_writeInt64Array(
        parcel: *mut AParcel,
        array_data: *const i64,
        length: i32,
    ) -> binder_status_t;
    pub fn AParcel_writeParcelFileDescriptor(parcel: *mut AParcel, fd: c_int) -> binder_status_t;
    pub fn AParcel_writeStrongBinder(
        parcel: *mut AParcel,
        binder: *mut AIBinder,
    ) -> binder_status_t;
    pub fn AParcel_writeStatusHeader(
        parcel: *mut AParcel,
        status: *const AStatus,
    ) -> binder_status_t;
    pub fn AParcel_delete(parcel: *mut AParcel);

    // AStatus helpers
    pub fn AStatus_newOk() -> *mut AStatus;
    pub fn AStatus_fromExceptionCode(exception: binder_exception_t) -> *mut AStatus;
    pub fn AStatus_fromExceptionCodeWithMessage(
        exception: binder_exception_t,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificError(service_specific: i32) -> *mut AStatus;
    pub fn AStatus_fromStatus(status: binder_status_t) -> *mut AStatus;
    pub fn AStatus_delete(status: *mut AStatus);
    pub fn AStatus_isOk(status: *const AStatus) -> bool;
    pub fn AStatus_getStatus(status: *const AStatus) -> binder_status_t;
}

/// Process-global `AIBinder_Class` holder compatible with `OnceLock<InterfaceClass>`.
///
/// `AIBinder_Class` is immutable and lives for the entire process lifetime once defined.
pub struct InterfaceClass(*mut AIBinder_Class);

unsafe impl Send for InterfaceClass {}
unsafe impl Sync for InterfaceClass {}

impl InterfaceClass {
    /// Defines a new `AIBinder_Class` with optional `on_dump` and `handle_shell_command` callbacks.
    ///
    /// # Safety
    /// Callbacks must uphold `libbinder_ndk` FFI invariants and never unwind across FFI.
    pub unsafe fn define(
        descriptor: &CStr,
        on_create: AIBinder_Class_onCreate,
        on_destroy: AIBinder_Class_onDestroy,
        on_transact: AIBinder_Class_onTransact,
        on_dump: Option<AIBinder_onDump>,
        on_shell: Option<AIBinder_handleShellCommand>,
    ) -> Option<Self> {
        let clazz = AIBinder_Class_define(
            descriptor.as_ptr(),
            on_create,
            on_destroy,
            on_transact,
        );
        if clazz.is_null() {
            return None;
        }
        if let Some(dump_fn) = on_dump {
            AIBinder_Class_setOnDump(clazz, dump_fn);
        }
        if let Some(shell_fn) = on_shell {
            AIBinder_Class_setHandleShellCommand(clazz, shell_fn);
        }
        Some(Self(clazz))
    }

    #[inline]
    pub fn as_ptr(&self) -> *const AIBinder_Class {
        self.0 as *const AIBinder_Class
    }
}

/// RAII strong-reference wrapper around `*mut AIBinder`.
///
/// Calls `AIBinder_decStrong` automatically on `Drop`, and `AIBinder_incStrong` on `Clone`.
pub struct OwnedBinder {
    ptr: *mut AIBinder,
}

unsafe impl Send for OwnedBinder {}
unsafe impl Sync for OwnedBinder {}

impl OwnedBinder {
    /// Takes ownership of an already strong-referenced `*mut AIBinder` (e.g. returned by
    /// `AIBinder_new`, `AParcel_readStrongBinder`, or `AServiceManager_checkService`).
    ///
    /// # Safety
    /// Caller transfers one strong reference count to `OwnedBinder`.
    #[inline]
    pub unsafe fn from_raw_owned(ptr: *mut AIBinder) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    /// Borrows a non-null `*mut AIBinder` by incrementing its strong reference count.
    ///
    /// # Safety
    /// `ptr` must be null or point to a valid live `AIBinder`.
    #[inline]
    pub unsafe fn from_raw_borrowed(ptr: *mut AIBinder) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            AIBinder_incStrong(ptr);
            Some(Self { ptr })
        }
    }

    #[inline]
    pub fn as_raw(&self) -> *mut AIBinder {
        self.ptr
    }

    /// Stable opaque pointer identity usable as a map key for callback tokens.
    #[inline]
    pub fn token_id(&self) -> usize {
        self.ptr as usize
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        unsafe { AIBinder_isAlive(self.ptr) }
    }
}

impl Clone for OwnedBinder {
    #[inline]
    fn clone(&self) -> Self {
        unsafe { AIBinder_incStrong(self.ptr) };
        Self { ptr: self.ptr }
    }
}

impl Drop for OwnedBinder {
    #[inline]
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { AIBinder_decStrong(self.ptr) };
        }
    }
}

impl std::fmt::Debug for OwnedBinder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnedBinder({:p})", self.ptr)
    }
}

/// RAII guard for `*mut AStatus` that guarantees `AStatus_delete` on drop.
pub struct StatusGuard(*mut AStatus);

impl StatusGuard {
    #[inline]
    pub fn ok() -> Self {
        Self(unsafe { AStatus_newOk() })
    }

    #[inline]
    pub fn exception(code: binder_exception_t, message: Option<&str>) -> Self {
        let raw = match message.and_then(|m| CString::new(m).ok()) {
            Some(cmsg) => unsafe { AStatus_fromExceptionCodeWithMessage(code, cmsg.as_ptr()) },
            None => unsafe { AStatus_fromExceptionCode(code) },
        };
        Self(raw)
    }

    #[inline]
    pub fn service_specific(err: i32) -> Self {
        Self(unsafe { AStatus_fromServiceSpecificError(err) })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const AStatus {
        self.0 as *const AStatus
    }
}

impl Drop for StatusGuard {
    #[inline]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { AStatus_delete(self.0) };
        }
    }
}

/// Returns the calling UID of the current incoming Binder transaction.
#[inline]
pub fn calling_uid() -> u32 {
    unsafe { AIBinder_getCallingUid() }
}

/// Returns the calling PID of the current incoming Binder transaction.
#[inline]
pub fn calling_pid() -> i32 {
    unsafe { AIBinder_getCallingPid() }
}

/// Registers a service binder with `servicemanager`.
pub fn add_service(name: &str, binder: &OwnedBinder) -> Result<(), binder_status_t> {
    let cname = CString::new(name).map_err(|_| STATUS_BAD_VALUE)?;
    let status = unsafe { AServiceManager_addService(binder.as_raw(), cname.as_ptr()) };
    if status == STATUS_OK {
        Ok(())
    } else {
        Err(status)
    }
}

/// Configures the Binder thread pool maximum count, starts it, and joins the current thread.
pub fn run_binder_thread_pool(max_threads: u32) {
    unsafe {
        ABinderProcess_setThreadPoolMaxThreadCount(max_threads);
        ABinderProcess_startThreadPool();
        ABinderProcess_joinThreadPool();
    }
}

/// Helper to lazily initialize a singleton `InterfaceClass`.
pub fn get_or_init_class(
    cell: &OnceLock<InterfaceClass>,
    descriptor: &CStr,
    on_create: AIBinder_Class_onCreate,
    on_destroy: AIBinder_Class_onDestroy,
    on_transact: AIBinder_Class_onTransact,
    on_dump: Option<AIBinder_onDump>,
    on_shell: Option<AIBinder_handleShellCommand>,
) -> &'static InterfaceClass
where
    // `cell` is expected to be a `'static` OnceLock
{
    // Safe because callers pass a static `OnceLock`.
    let static_cell: &'static OnceLock<InterfaceClass> =
        unsafe { &*(cell as *const OnceLock<InterfaceClass>) };
    static_cell.get_or_init(|| {
        unsafe {
            InterfaceClass::define(
                descriptor,
                on_create,
                on_destroy,
                on_transact,
                on_dump,
                on_shell,
            )
        }
        .expect("AIBinder_Class_define failed")
    })
}

// ============================================================================
// Safe, leak-free AParcel reader & writer wrappers
// ============================================================================

/// Safe reader wrapper around `*const AParcel`.
pub struct ParcelReader {
    raw: *const AParcel,
}

impl ParcelReader {
    /// # Safety
    /// `raw` must be a valid non-null `*const AParcel` for the lifetime of this reader.
    #[inline]
    pub unsafe fn new(raw: *const AParcel) -> Self {
        Self { raw }
    }

    #[inline]
    pub fn read_i32(&self) -> Result<i32, binder_status_t> {
        let mut val: i32 = 0;
        let rc = unsafe { AParcel_readInt32(self.raw, &mut val) };
        if rc == STATUS_OK { Ok(val) } else { Err(rc) }
    }

    #[inline]
    pub fn read_i64(&self) -> Result<i64, binder_status_t> {
        let mut val: i64 = 0;
        let rc = unsafe { AParcel_readInt64(self.raw, &mut val) };
        if rc == STATUS_OK { Ok(val) } else { Err(rc) }
    }

    #[inline]
    pub fn read_bool(&self) -> Result<bool, binder_status_t> {
        let mut val = false;
        let rc = unsafe { AParcel_readBool(self.raw, &mut val) };
        if rc == STATUS_OK { Ok(val) } else { Err(rc) }
    }

    /// Reads a UTF-8 string via `AParcel_readString`.
    ///
    /// Properly handles null (`length < 0`) and empty (`length == 0`) strings with zero leaks.
    pub fn read_string(&self) -> Result<Option<String>, binder_status_t> {
        let mut slot: Option<Vec<u8>> = None;
        let rc = unsafe {
            AParcel_readString(
                self.raw,
                (&mut slot as *mut Option<Vec<u8>>).cast::<c_void>(),
                string_allocator,
            )
        };
        if rc != STATUS_OK {
            return Err(rc);
        }
        Ok(slot.map(|mut buf| {
            // `AParcel_readString` includes a trailing NUL byte when length > 0.
            if buf.last() == Some(&0) {
                buf.pop();
            }
            String::from_utf8(buf)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        }))
    }

    /// Convenience wrapper that returns `""` for null strings.
    #[inline]
    pub fn read_string_or_empty(&self) -> Result<String, binder_status_t> {
        Ok(self.read_string()?.unwrap_or_default())
    }

    /// Reads a `byte[]` via `AParcel_readByteArray`.
    ///
    /// Properly handles null (`length < 0`) and empty (`length == 0`) arrays without leaking.
    pub fn read_byte_array(&self) -> Result<Option<Vec<u8>>, binder_status_t> {
        let mut slot: Option<Vec<u8>> = None;
        let rc = unsafe {
            AParcel_readByteArray(
                self.raw,
                (&mut slot as *mut Option<Vec<u8>>).cast::<c_void>(),
                byte_array_allocator,
            )
        };
        if rc != STATUS_OK {
            return Err(rc);
        }
        Ok(slot)
    }

    /// Reads an `int[]` via `AParcel_readInt32Array`.
    pub fn read_i32_array(&self) -> Result<Option<Vec<i32>>, binder_status_t> {
        let mut slot: Option<Vec<i32>> = None;
        let rc = unsafe {
            AParcel_readInt32Array(
                self.raw,
                (&mut slot as *mut Option<Vec<i32>>).cast::<c_void>(),
                int32_array_allocator,
            )
        };
        if rc != STATUS_OK {
            return Err(rc);
        }
        Ok(slot)
    }

    /// Reads an `android.os.ParcelFileDescriptor` parcelable into a leak-free RAII `OwnedFd`.
    ///
    /// `AParcel_readParcelFileDescriptor` in `libbinder_ndk` reads the full AIDL
    /// `ParcelFileDescriptor` parcelable (nullability marker, comm-channel flag, and FD)
    /// and sets `raw_fd = -1` when null.
    pub fn read_parcel_file_descriptor(&self) -> Result<Option<OwnedFd>, binder_status_t> {
        let mut raw_fd: c_int = -1;
        let rc = unsafe { AParcel_readParcelFileDescriptor(self.raw, &mut raw_fd) };
        if rc != STATUS_OK {
            return Err(rc);
        }
        if raw_fd >= 0 {
            Ok(Some(unsafe { OwnedFd::from_raw_fd(raw_fd) }))
        } else {
            Ok(None)
        }
    }

    /// Reads a strong binder reference into a leak-free RAII `OwnedBinder`.
    pub fn read_strong_binder(&self) -> Result<Option<OwnedBinder>, binder_status_t> {
        let mut raw: *mut AIBinder = ptr::null_mut();
        let rc = unsafe { AParcel_readStrongBinder(self.raw, &mut raw) };
        if rc != STATUS_OK {
            return Err(rc);
        }
        Ok(unsafe { OwnedBinder::from_raw_owned(raw) })
    }

    /// Reads an `android.util.PropertyParcel[]` array (used by `IStatsd.updateProperties`).
    ///
    /// Each `PropertyParcel` is a standard AIDL parcelable containing `(property: String, value: String)`.
    pub fn read_property_parcel_array(&self) -> Result<Vec<(String, String)>, binder_status_t> {
        let count = self.read_i32()?;
        if count <= 0 {
            return Ok(Vec::new());
        }
        let count = (count as usize).min(4096);
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let non_null = self.read_i32()?;
            if non_null == 0 {
                continue;
            }
            let start_pos = unsafe { AParcel_getDataPosition(self.raw) };
            let parcelable_size = self.read_i32()?;
            if parcelable_size < 4 {
                return Err(STATUS_BAD_VALUE);
            }
            let end_pos = start_pos.saturating_add(parcelable_size);
            let cur = unsafe { AParcel_getDataPosition(self.raw) };
            let prop = if cur < end_pos {
                self.read_string_or_empty()?
            } else {
                String::new()
            };
            let cur = unsafe { AParcel_getDataPosition(self.raw) };
            let val = if cur < end_pos {
                self.read_string_or_empty()?
            } else {
                String::new()
            };
            let seek_rc = unsafe { AParcel_setDataPosition(self.raw, end_pos) };
            if seek_rc != STATUS_OK {
                return Err(seek_rc);
            }
            if !prop.is_empty() {
                out.push((prop, val));
            }
        }
        Ok(out)
    }
}

/// Safe writer wrapper around `*mut AParcel`.
pub struct ParcelWriter {
    raw: *mut AParcel,
}

impl ParcelWriter {
    /// # Safety
    /// `raw` must be a valid non-null `*mut AParcel` for the lifetime of this writer.
    #[inline]
    pub unsafe fn new(raw: *mut AParcel) -> Self {
        Self { raw }
    }

    #[inline]
    pub fn write_status_ok(&self) -> binder_status_t {
        let st = StatusGuard::ok();
        unsafe { AParcel_writeStatusHeader(self.raw, st.as_ptr()) }
    }

    #[inline]
    pub fn write_status_exception(
        &self,
        code: binder_exception_t,
        msg: Option<&str>,
    ) -> binder_status_t {
        let st = StatusGuard::exception(code, msg);
        unsafe { AParcel_writeStatusHeader(self.raw, st.as_ptr()) }
    }

    #[inline]
    pub fn write_i32(&self, val: i32) -> binder_status_t {
        unsafe { AParcel_writeInt32(self.raw, val) }
    }

    #[inline]
    pub fn write_i64(&self, val: i64) -> binder_status_t {
        unsafe { AParcel_writeInt64(self.raw, val) }
    }

    #[inline]
    pub fn write_byte_array(&self, data: &[u8]) -> binder_status_t {
        if data.len() > i32::MAX as usize {
            return STATUS_BAD_VALUE;
        }
        let ptr = if data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr() as *const i8
        };
        unsafe { AParcel_writeByteArray(self.raw, ptr, data.len() as i32) }
    }

    #[inline]
    pub fn write_i64_array(&self, data: &[i64]) -> binder_status_t {
        if data.len() > i32::MAX as usize {
            return STATUS_BAD_VALUE;
        }
        let ptr = if data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr()
        };
        unsafe { AParcel_writeInt64Array(self.raw, ptr, data.len() as i32) }
    }

    #[inline]
    pub fn write_fd(&self, fd: &OwnedFd) -> binder_status_t {
        unsafe { AParcel_writeParcelFileDescriptor(self.raw, fd.as_raw_fd()) }
    }
}

// ============================================================================
// Leak-free C allocator callbacks for `AParcel_readString` / `read*Array`
// ============================================================================

unsafe extern "C" fn string_allocator(
    string_data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool {
    if string_data.is_null() || buffer.is_null() {
        return false;
    }
    let slot = &mut *(string_data as *mut Option<Vec<u8>>);
    if length < 0 {
        *slot = None;
        *buffer = ptr::null_mut();
        return true;
    }
    let len = length as usize;
    if len > MAX_PARCEL_ARRAY_LEN {
        *slot = None;
        *buffer = ptr::null_mut();
        return false;
    }
    if len == 0 {
        *slot = Some(Vec::new());
        *buffer = ptr::null_mut();
        return true;
    }
    let mut vec = vec![0u8; len];
    *buffer = vec.as_mut_ptr() as *mut c_char;
    *slot = Some(vec);
    true
}

unsafe extern "C" fn byte_array_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i8,
) -> bool {
    if array_data.is_null() || out_buffer.is_null() {
        return false;
    }
    let slot = &mut *(array_data as *mut Option<Vec<u8>>);
    if length < 0 {
        *slot = None;
        *out_buffer = ptr::null_mut();
        return true;
    }
    let len = length as usize;
    if len > MAX_PARCEL_ARRAY_LEN {
        *slot = None;
        *out_buffer = ptr::null_mut();
        return false;
    }
    if len == 0 {
        *slot = Some(Vec::new());
        *out_buffer = ptr::null_mut();
        return true;
    }
    let mut vec = vec![0u8; len];
    *out_buffer = vec.as_mut_ptr() as *mut i8;
    *slot = Some(vec);
    true
}

unsafe extern "C" fn int32_array_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i32,
) -> bool {
    if array_data.is_null() || out_buffer.is_null() {
        return false;
    }
    let slot = &mut *(array_data as *mut Option<Vec<i32>>);
    if length < 0 {
        *slot = None;
        *out_buffer = ptr::null_mut();
        return true;
    }
    let len = length as usize;
    if len > MAX_PARCEL_ARRAY_LEN / std::mem::size_of::<i32>() {
        *slot = None;
        *out_buffer = ptr::null_mut();
        return false;
    }
    if len == 0 {
        *slot = Some(Vec::new());
        *out_buffer = ptr::null_mut();
        return true;
    }
    let mut vec = vec![0i32; len];
    *out_buffer = vec.as_mut_ptr();
    *slot = Some(vec);
    true
}
