// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust Android 17 `statsd` (`android.os.IStatsd`, service name `"stats"`).
//!
//! Optimized for Yasvara OS on SM8735 (ARMv9.2 Cortex-A720 NEON + ARMv8.1 HW CRC32C).

pub mod anomaly;
pub mod binder_ffi;
pub mod condition;
pub mod config_model;
pub mod guardrail;
pub mod log_event;
pub mod matcher;
pub mod metrics;
pub mod proto_wire;
pub mod puller;
pub mod service;
pub mod shell;
pub mod simd;
pub mod socket_listener;
pub mod state_tracker;
pub mod storage;
pub mod subscriber;
pub mod types;
pub mod uid_map;

pub use service::{StatsService, SERVICE_NAME};
