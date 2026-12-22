// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Shell diagnostic subscriber (`cmd stats` / `dumpsys stats` helpers).
//!
//! Supports `print-logs`, `dump-report`, `clear-puller-cache`, and `write-to-disk`
//! diagnostics as well as bounded recent-event capture for interactive debugging.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::types::LogEvent;

/// Maximum number of recent formatted log lines retained for `print-logs` diagnostics.
const MAX_RECENT_LOG_LINES: usize = 512;

/// Diagnostic command parsed from `dumpsys stats` / `cmd stats` shell arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellCommand {
    /// Toggle or inspect live atom log printing (`print-logs [0|1|true|false]`).
    PrintLogs { enable: Option<bool> },
    /// Dump report bytes or human summary for a config (`dump-report <uid> <config_id> [--proto]`).
    DumpReport {
        uid: i32,
        config_id: i64,
        as_proto: bool,
    },
    /// Clear all cached pulled atom entries (`clear-puller-cache`).
    ClearPullerCache,
    /// Flush in-memory metrics and configs to persistent storage (`write-to-disk`).
    WriteToDisk,
}

/// Manages interactive shell subscriptions and diagnostic operations for `statsd`.
pub struct ShellSubscriber {
    print_logs_enabled: AtomicBool,
    events_observed: AtomicU64,
    recent_logs: Mutex<VecDeque<String>>,
}

impl Default for ShellSubscriber {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellSubscriber {
    pub fn new() -> Self {
        Self {
            print_logs_enabled: AtomicBool::new(false),
            events_observed: AtomicU64::new(0),
            recent_logs: Mutex::new(VecDeque::with_capacity(64)),
        }
    }

    /// Returns whether `--print-logs` / `print-logs` live logging is enabled.
    #[inline]
    pub fn is_print_logs_enabled(&self) -> bool {
        self.print_logs_enabled.load(Ordering::Relaxed)
    }

    /// Enables or disables live atom log capture.
    pub fn set_print_logs(&self, enabled: bool) {
        self.print_logs_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Total events observed while `print-logs` was active.
    #[inline]
    pub fn events_observed(&self) -> u64 {
        self.events_observed.load(Ordering::Relaxed)
    }

    /// Called on the hot event-processing path. Zero-cost atomic check when disabled.
    #[inline]
    pub fn on_log_event(&self, event: &LogEvent) {
        if !self.print_logs_enabled.load(Ordering::Relaxed) {
            return;
        }
        self.record_event_slow(event);
    }

    #[cold]
    fn record_event_slow(&self, event: &LogEvent) {
        self.events_observed.fetch_add(1, Ordering::Relaxed);
        let line = format!(
            "[ts={}ns uid={} pid={}] atom={} values={:?}",
            event.elapsed_timestamp_ns, event.log_uid, event.log_pid, event.atom_id, event.values
        );
        if let Ok(mut guard) = self.recent_logs.lock() {
            if guard.len() >= MAX_RECENT_LOG_LINES {
                guard.pop_front();
            }
            guard.push_back(line);
        }
    }

    /// Writes the buffered recent atom logs to `out` (used by `dumpsys stats --print-logs`).
    pub fn dump_recent_logs(&self, out: &mut dyn Write) -> std::io::Result<()> {
        let enabled = self.is_print_logs_enabled();
        let count = self.events_observed();
        writeln!(
            out,
            "ShellSubscriber print-logs: enabled={} observed_events={}",
            enabled, count
        )?;
        if let Ok(guard) = self.recent_logs.lock() {
            if guard.is_empty() {
                writeln!(out, "  (no buffered atom events)")?;
            } else {
                for line in guard.iter() {
                    writeln!(out, "  {}", line)?;
                }
            }
        }
        Ok(())
    }

    /// Parses a shell subcommand (`print-logs`, `dump-report`, `clear-puller-cache`, `write-to-disk`).
    pub fn parse_command(args: &[&str]) -> Option<ShellCommand> {
        let cmd = *args.first()?;
        match cmd {
            "print-logs" | "--print-logs" => {
                let enable = args.get(1).and_then(|v| match *v {
                    "1" | "true" | "on" | "enable" => Some(true),
                    "0" | "false" | "off" | "disable" => Some(false),
                    _ => None,
                });
                Some(ShellCommand::PrintLogs { enable })
            }
            "dump-report" => {
                let uid = args.get(1)?.parse::<i32>().ok()?;
                let config_id = args.get(2)?.parse::<i64>().ok()?;
                let as_proto = args.iter().any(|&a| a == "--proto");
                Some(ShellCommand::DumpReport {
                    uid,
                    config_id,
                    as_proto,
                })
            }
            "clear-puller-cache" => Some(ShellCommand::ClearPullerCache),
            "write-to-disk" => Some(ShellCommand::WriteToDisk),
            _ => None,
        }
    }

    /// Executes a parsed shell diagnostic command with callbacks into `StatsService`.
    pub fn execute_command<FDump, FClear, FWrite>(
        &self,
        cmd: ShellCommand,
        out: &mut dyn Write,
        mut dump_report_fn: FDump,
        mut clear_puller_cache_fn: FClear,
        mut write_to_disk_fn: FWrite,
    ) -> std::io::Result<()>
    where
        FDump: FnMut(i32, i64) -> Vec<u8>,
        FClear: FnMut() -> usize,
        FWrite: FnMut() -> usize,
    {
        match cmd {
            ShellCommand::PrintLogs { enable } => {
                if let Some(flag) = enable {
                    self.set_print_logs(flag);
                    writeln!(out, "statsd print-logs set to {}", flag)?;
                } else {
                    self.dump_recent_logs(out)?;
                }
            }
            ShellCommand::DumpReport {
                uid,
                config_id,
                as_proto,
            } => {
                let bytes = dump_report_fn(uid, config_id);
                if as_proto {
                    out.write_all(&bytes)?;
                } else {
                    writeln!(
                        out,
                        "dump-report uid={} config_id={} bytes={}",
                        uid,
                        config_id,
                        bytes.len()
                    )?;
                }
            }
            ShellCommand::ClearPullerCache => {
                let cleared = clear_puller_cache_fn();
                writeln!(out, "Cleared puller cache ({} entries)", cleared)?;
            }
            ShellCommand::WriteToDisk => {
                let written = write_to_disk_fn();
                writeln!(out, "Flushed {} active configs/reports to disk", written)?;
            }
        }
        Ok(())
    }
}
