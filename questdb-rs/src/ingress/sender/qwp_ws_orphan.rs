/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2026 QuestDB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

//! QWP/WebSocket Store-and-Forward orphan-slot discovery and draining.

#[cfg(feature = "sync-sender-qwp-ws")]
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(feature = "sync-sender-qwp-ws")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "sync-sender-qwp-ws")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "sync-sender-qwp-ws")]
use std::thread;
#[cfg(feature = "sync-sender-qwp-ws")]
use std::time::{Duration, Instant};

#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ErrorCode;
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::discovery::abort::LookupAbortHandle;
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::discovery::types::{DiscoveryWarnEvent, warn_discovery_throttled};
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ingress::buffer::SymbolGlobalDict;
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ingress::conf::QwpWsConfig;
use crate::ingress::conf::QwpWsManagedSlotExclusion;
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ingress::tls::TlsSettings;

#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws::{
    ManagedQwpWsInputs, QwpWsConnectKind, TrafficGate, connect_managed_write_round,
    try_dup_recovered,
};
#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws_auth_rejection::{OrphanAuthRideOut, is_upgrade_auth_rejection};
#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws_driver::{
    BlockingQwpWsTransport, CloseStepOutcome, DEFAULT_EVENT_CAPACITY, DriverError,
    ManagedTransportContext, PublicationLog, QwpWsPublicationStore, QwpWsSendCore, ReconnectPolicy,
};
#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws_managed_fencer::ManagedConnectFencer;
#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws_sfa_queue::{SfaQueueError, SfaQueueOptions};
#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws_sfa_slot::SfaSlotQueue;

pub(crate) const FAILED_SENTINEL_NAME: &str = ".failed";
#[cfg(feature = "sync-sender-qwp-ws")]
const LAST_ERROR_NAME: &str = ".last_error";
const MAX_ORPHAN_DIAGNOSTIC_BYTES: usize = 1_024;
#[cfg(feature = "sync-sender-qwp-ws")]
const TERMINAL_PRESERVED_PREFIX: &str = "[terminal, preserved] ";
#[cfg(feature = "sync-sender-qwp-ws")]
const RETRY_LATER_PREFIX: &str = "[retry_later] ";
#[cfg(feature = "sync-sender-qwp-ws")]
const ORPHAN_IDLE_PARK: Duration = Duration::from_millis(50);
#[cfg(feature = "sync-sender-qwp-ws")]
const ORPHAN_POOL_GRACEFUL_DRAIN: Duration = Duration::from_millis(2500);
#[cfg(feature = "sync-sender-qwp-ws")]
const ORPHAN_POOL_STOP_GRACE: Duration = Duration::from_millis(500);
#[cfg(feature = "sync-sender-qwp-ws")]
const ORPHAN_POOL_CLOSE_POLL: Duration = Duration::from_millis(10);
#[cfg(feature = "sync-sender-qwp-ws")]
const ORPHAN_POOL_FAST_YIELDS: usize = 8;

pub(crate) fn scan_orphan_slots(
    sf_dir: &Path,
    own_sender_id: &str,
    managed_exclusions: &[QwpWsManagedSlotExclusion],
) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(sf_dir) else {
        return Vec::new();
    };
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let slot_path = entry.path();
        if !slot_path.is_dir() {
            continue;
        }
        if entry.file_name().to_str() == Some(own_sender_id) {
            continue;
        }
        if entry.file_name().to_str().is_some_and(|name| {
            managed_exclusions
                .iter()
                .any(|exclusion| exclusion.matches(name))
        }) {
            continue;
        }
        if !is_candidate_orphan(&slot_path) {
            continue;
        }
        orphans.push(slot_path);
    }
    orphans
}

pub(crate) fn is_candidate_orphan(slot_dir: &Path) -> bool {
    !has_failed_sentinel(slot_dir) && has_any_sfa_file(slot_dir)
}

pub(crate) fn has_failed_sentinel(slot_dir: &Path) -> bool {
    fs::symlink_metadata(slot_dir.join(FAILED_SENTINEL_NAME))
        .is_ok_and(|meta| meta.file_type().is_file())
}

pub(crate) fn mark_failed(slot_dir: &Path, reason: &str) -> io::Result<()> {
    let sanitized = sanitize_orphan_diagnostic_text(reason);
    write_hardened_slot_file(slot_dir, FAILED_SENTINEL_NAME, &sanitized)
}

/// Sanitizes an orphan `.last_error` or `.failed` message to printable ASCII
/// (`0x20..=0x7E`), capped at `1,024` bytes. Replaces ASCII line/tab whitespace
/// with single spaces and drops all other control bytes and non-ASCII text.
fn sanitize_orphan_diagnostic_text(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_ORPHAN_DIAGNOSTIC_BYTES));
    let mut prev_space = false;
    for ch in reason.chars() {
        if out.len() >= MAX_ORPHAN_DIAGNOSTIC_BYTES {
            break;
        }
        match ch {
            '\r' | '\n' | '\t' => {
                if !out.is_empty() && !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
            ' '..='~' => {
                prev_space = ch == ' ';
                out.push(ch);
            }
            _ => {}
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Sanitizes a static-mode orphan `.last_error` message to `<= 1,024` bytes,
/// stripping ASCII/Unicode control and BiDi override characters while preserving
/// printable UTF-8 identifiers (such as non-ASCII `owned_by` values).
#[cfg(feature = "sync-sender-qwp-ws")]
fn sanitize_static_orphan_diagnostic_text(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_ORPHAN_DIAGNOSTIC_BYTES));
    let mut prev_space = false;
    for ch in reason.chars() {
        match ch {
            '\r' | '\n' | '\t' => {
                if !out.is_empty() && !prev_space && out.len() < MAX_ORPHAN_DIAGNOSTIC_BYTES {
                    out.push(' ');
                    prev_space = true;
                }
            }
            c if c.is_control()
                || matches!(
                    c,
                    '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                ) => {}
            c => {
                if out.len() + c.len_utf8() > MAX_ORPHAN_DIAGNOSTIC_BYTES {
                    break;
                }
                prev_space = c == ' ';
                out.push(c);
            }
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn is_windows_device_path(raw: &str) -> bool {
    let normalized: String = raw
        .chars()
        .map(|c| {
            if c == '/' {
                '\\'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    normalized == r"\\."
        || normalized.starts_with(r"\\.\")
        || normalized == r"\\?\pipe"
        || normalized.starts_with(r"\\?\pipe\")
        || normalized == r"\\?\globalroot"
        || normalized.starts_with(r"\\?\globalroot\")
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    let stem = trimmed
        .split(['.', ':'])
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_hardened_file_name(file_name: &str) -> io::Result<()> {
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\', '\0', ':'])
        || file_name.ends_with(['.', ' '])
        || is_windows_reserved_device_name(file_name)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid orphan diagnostic file name",
        ));
    }
    Ok(())
}

/// Writes already-sanitized `content` (`<= 1,024 B`) to `slot_dir/file_name`,
/// refusing symlinks, FIFOs, devices, and non-regular files, and enforcing
/// `0o600` owner-only permissions on Unix.
fn write_hardened_slot_file(slot_dir: &Path, file_name: &str, content: &str) -> io::Result<()> {
    validate_hardened_file_name(file_name)?;
    if slot_dir.to_str().is_some_and(is_windows_device_path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write orphan diagnostic file under device path",
        ));
    }
    let path = slot_dir.join(file_name);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // Open without O_TRUNC and with O_NOFOLLOW | O_NONBLOCK so symlinks fail
        // immediately (ELOOP) and FIFOs never block open(2) or get truncated before
        // fstat confirms a regular disk file.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;

        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write non-regular orphan diagnostic file",
            ));
        }
        // Tighten permissions via fchmod on the open fd for pre-existing files too.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.set_len(0)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_TYPE_DISK, GetFileType,
        };

        // Open without truncating and with FILE_FLAG_OPEN_REPARSE_POINT so a
        // symlink or junction is inspected directly instead of followed.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;

        // SAFETY: `file` owns a valid Win32 file handle for the duration of this call.
        let file_type = unsafe { GetFileType(file.as_raw_handle() as _) };
        if file_type != FILE_TYPE_DISK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write non-disk orphan diagnostic file",
            ));
        }
        let meta = file.metadata()?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write symlink or non-regular orphan diagnostic file",
            ));
        }
        file.set_len(0)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        if let Ok(meta) = fs::symlink_metadata(&path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write symlink or non-regular orphan diagnostic file",
            ));
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .open(&path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write non-regular orphan diagnostic file",
            ));
        }
        file.set_len(0)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        Ok(())
    }
}

pub(crate) fn has_any_sfa_file(slot_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(slot_dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.path().file_name().is_some_and(is_sfa_file_name))
}

fn is_sfa_file_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|name| name.ends_with(".sfa"))
}

#[cfg(feature = "sync-sender-qwp-ws")]
#[derive(Clone)]
pub(crate) struct OrphanDrainerConfig {
    host: String,
    port: String,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: QwpWsConfig,
    auth_header: Option<zeroize::Zeroizing<String>>,
    managed: Option<ManagedQwpWsInputs>,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl OrphanDrainerConfig {
    pub(crate) fn new(
        host: &str,
        port: &str,
        use_tls: bool,
        tls_settings: Option<TlsSettings>,
        qwp_ws: &QwpWsConfig,
        auth_header: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        Self {
            host: host.to_owned(),
            port: port.to_owned(),
            use_tls,
            tls_settings,
            qwp_ws: qwp_ws.clone(),
            auth_header,
            managed: None,
        }
    }

    pub(crate) fn new_managed(
        inputs: ManagedQwpWsInputs,
        qwp_ws: &QwpWsConfig,
        auth_header: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        Self {
            host: String::new(),
            port: String::new(),
            use_tls: true,
            tls_settings: None,
            qwp_ws: qwp_ws.clone(),
            auth_header,
            managed: Some(inputs),
        }
    }

    /// A fresh ride-out of credential rejections for `slot_dir`: a rotating
    /// credential is one a token provider supplies.
    fn auth_ride_out(&self, slot_dir: &Path) -> OrphanAuthRideOut {
        let slot_label = slot_label_for_log(slot_dir);
        OrphanAuthRideOut::new(
            slot_label,
            self.qwp_ws.token_provider.is_some(),
            *self.qwp_ws.reconnect_max_duration,
        )
    }

    fn queue_options(&self, slot_dir: PathBuf) -> Result<SfaQueueOptions, String> {
        let max_bytes = usize::try_from(self.qwp_ws.sf_max_total_bytes())
            .map_err(|_| "sf_max_total_bytes value is too large for this platform".to_owned())?;
        Ok(SfaQueueOptions {
            slot_dir,
            segment_size_bytes: *self.qwp_ws.sf_max_segment_bytes,
            max_bytes,
            periodic_sync_interval: self.qwp_ws.periodic_sync_interval(),
        })
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn slot_label_for_log(slot_dir: &Path) -> String {
    let raw = slot_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("orphan");
    let sanitized = sanitize_orphan_diagnostic_text(raw);
    if sanitized.is_empty() {
        "orphan".to_owned()
    } else {
        sanitized
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) struct OrphanDrainerPool {
    stop: Arc<AtomicBool>,
    root_abort: LookupAbortHandle,
    threads: Vec<(thread::JoinHandle<()>, Arc<TrafficGate>)>,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl OrphanDrainerPool {
    pub(crate) fn start(
        candidates: Vec<PathBuf>,
        max_background_drainers: usize,
        config: OrphanDrainerConfig,
    ) -> Option<Self> {
        if candidates.is_empty() || max_background_drainers == 0 {
            return None;
        }
        let pending = Arc::new(Mutex::new(VecDeque::from(candidates)));
        let stop = Arc::new(AtomicBool::new(false));
        let root_abort = LookupAbortHandle::new();
        let candidate_count = pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let worker_count = max_background_drainers.min(candidate_count);
        let mut threads = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let pending = Arc::clone(&pending);
            let stop = Arc::clone(&stop);
            let worker_abort = root_abort.clone();
            let config = config.clone();
            let traffic_gate = Arc::new(TrafficGate::default());
            let worker_gate = Arc::clone(&traffic_gate);
            match thread::Builder::new()
                .name("qwp-orphan-drain".to_owned())
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) && !worker_abort.is_aborted() {
                        let Some(slot_dir) = pop_pending_orphan(&pending) else {
                            break;
                        };
                        drain_orphan_to_completion(
                            slot_dir,
                            &config,
                            &stop,
                            &worker_abort,
                            &worker_gate,
                        );
                    }
                }) {
                Ok(worker) => threads.push((worker, traffic_gate)),
                Err(err) => {
                    warn_discovery_throttled(
                        DiscoveryWarnEvent::ThreadSpawnDegraded,
                        &format!(
                            "orphan drainer worker thread spawn failed ({}); leaving remaining slots on disk",
                            err.kind()
                        ),
                    );
                    break;
                }
            }
        }
        if threads.is_empty() {
            return None;
        }
        Some(Self {
            stop,
            root_abort,
            threads,
        })
    }

    pub(crate) fn close(&mut self) {
        self.close_with_timeouts(ORPHAN_POOL_GRACEFUL_DRAIN, ORPHAN_POOL_STOP_GRACE);
    }

    /// Waits for active orphan drainers up to `deadline`, then trips `stop`,
    /// `root_abort` (waking blocked managed dials in `< 50 ms`), and traffic
    /// gates before joining within a bounded stop grace.
    pub(crate) fn close_by_deadline(&mut self, deadline: Instant) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.close_with_timeouts(Duration::ZERO, ORPHAN_POOL_STOP_GRACE);
            return;
        }
        // Reserve stop grace inside the caller's deadline when the budget is
        // large enough so stalled workers cannot push total teardown past it.
        let stop_reserve = if remaining >= ORPHAN_POOL_STOP_GRACE.saturating_mul(2) {
            ORPHAN_POOL_STOP_GRACE
        } else {
            Duration::ZERO
        };
        let graceful_drain = remaining.saturating_sub(stop_reserve);
        self.close_with_timeouts(graceful_drain, ORPHAN_POOL_STOP_GRACE);
    }

    fn close_with_timeouts(&mut self, graceful_drain: Duration, stop_grace: Duration) {
        self.join_finished_threads();
        if self.threads.is_empty() {
            self.stop.store(true, Ordering::Release);
            self.root_abort.abort();
            return;
        }
        self.wait_for_finished_threads(graceful_drain);
        self.stop.store(true, Ordering::Release);
        self.root_abort.abort();
        self.join_finished_threads();
        for (_, traffic_gate) in &self.threads {
            if let Err(err) = traffic_gate.shutdown() {
                log::warn!("could not shut down QWP/WebSocket orphan drainer traffic: {err}");
            }
        }
        self.wait_for_finished_threads(stop_grace);
        if !self.threads.is_empty() {
            log::error!(
                "{} QWP/WebSocket orphan drainer worker(s) did not stop within {:?}; \
                 detaching them while their active slot locks remain retained",
                self.threads.len(),
                stop_grace
            );
        }
        self.threads.clear();
    }

    fn wait_for_finished_threads(&mut self, timeout: Duration) {
        if self.threads.is_empty() || timeout.is_zero() {
            return;
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return;
        };
        for _ in 0..ORPHAN_POOL_FAST_YIELDS {
            self.join_finished_threads();
            if self.threads.is_empty() || Instant::now() >= deadline {
                return;
            }
            thread::yield_now();
        }
        while !self.threads.is_empty() {
            self.join_finished_threads();
            if self.threads.is_empty() {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            thread::sleep(remaining.min(ORPHAN_POOL_CLOSE_POLL));
        }
    }

    fn join_finished_threads(&mut self) {
        let mut running = Vec::with_capacity(self.threads.len());
        for (thread, traffic_gate) in self.threads.drain(..) {
            if thread.is_finished() {
                let _ = thread.join();
            } else {
                running.push((thread, traffic_gate));
            }
        }
        self.threads = running;
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl Drop for OrphanDrainerPool {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) struct ManualOrphanDrainers {
    pending: VecDeque<PendingOrphanSlot>,
    active: Vec<ActiveOrphanDrainer>,
    next_active: usize,
    max_active: usize,
    config: OrphanDrainerConfig,
}

/// A slot awaiting (re)adoption. `not_before` gates the next connect attempt
/// so an unreachable endpoint cannot turn the caller's park loop into a
/// connect storm; `backoff` is the gate applied to the next failure, walking
/// the same capped-doubling ladder as the background drainer. `ride_out`
/// carries the credential rejections met so far into the drainer.
#[cfg(feature = "sync-sender-qwp-ws")]
struct PendingOrphanSlot {
    slot_dir: PathBuf,
    not_before: Option<Instant>,
    backoff: Duration,
    ride_out: OrphanAuthRideOut,
}

/// An adopted slot. While `gated_until` is in the future the drainer is
/// retained but not driven: the slot flock stays held through the backoff,
/// matching the background loop's ownership model.
#[cfg(feature = "sync-sender-qwp-ws")]
struct ActiveOrphanDrainer {
    drainer: OrphanDrainer,
    gated_until: Option<Instant>,
    backoff: Duration,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl ManualOrphanDrainers {
    pub(crate) fn new(
        candidates: Vec<PathBuf>,
        max_active: usize,
        config: OrphanDrainerConfig,
    ) -> Option<Self> {
        if candidates.is_empty() || max_active == 0 {
            return None;
        }
        let initial_backoff = *config.qwp_ws.reconnect_initial_backoff;
        Some(Self {
            pending: candidates
                .into_iter()
                .map(|slot_dir| PendingOrphanSlot {
                    ride_out: config.auth_ride_out(&slot_dir),
                    slot_dir,
                    not_before: None,
                    backoff: initial_backoff,
                })
                .collect(),
            active: Vec::new(),
            next_active: 0,
            max_active,
            config,
        })
    }

    /// Returns `true` only when a unit of work ran (an adoption attempt, a
    /// drive step, or a slot retiring). All-gated or all-idle returns `false`
    /// so the `Sender::drive_once` contract lets the caller park instead of
    /// spinning.
    pub(crate) fn drive_once(&mut self) -> bool {
        if self.active.len() < self.max_active && self.activate_one() {
            return true;
        }
        self.drive_active_once()
    }

    fn initial_backoff(&self) -> Duration {
        *self.config.qwp_ws.reconnect_initial_backoff
    }

    fn max_backoff(&self) -> Duration {
        *self.config.qwp_ws.reconnect_max_backoff
    }

    fn activate_one(&mut self) -> bool {
        let now = Instant::now();
        for _ in 0..self.pending.len() {
            let Some(slot) = self.pending.pop_front() else {
                return false;
            };
            if slot.not_before.is_some_and(|not_before| now < not_before) {
                self.pending.push_back(slot);
                continue;
            }
            return self.open_pending(slot);
        }
        false
    }

    fn open_pending(&mut self, mut slot: PendingOrphanSlot) -> bool {
        if has_failed_sentinel(&slot.slot_dir) {
            return true;
        }
        match OrphanDrainer::open(slot.slot_dir.clone(), &self.config, &mut slot.ride_out) {
            OrphanOpenOutcome::Drainer(drainer) => {
                self.active.push(ActiveOrphanDrainer {
                    drainer: *drainer,
                    gated_until: None,
                    backoff: self.initial_backoff(),
                });
                true
            }
            OrphanOpenOutcome::AlreadyDrained
            | OrphanOpenOutcome::FailedSentinel
            | OrphanOpenOutcome::Locked
            | OrphanOpenOutcome::Stopped => true,
            OrphanOpenOutcome::RetryLater(reason) => {
                let _ = record_last_error(&slot.slot_dir, &reason, self.config.managed.is_some());
                self.requeue(slot);
                true
            }
            OrphanOpenOutcome::Terminal(reason) => {
                // Not requeued: retired for this session, kept on disk.
                let _ = record_last_error(&slot.slot_dir, &reason, self.config.managed.is_some());
                true
            }
            OrphanOpenOutcome::Unrecoverable(reason) => {
                let _ = mark_failed(&slot.slot_dir, &reason);
                true
            }
        }
    }

    fn requeue(&mut self, slot: PendingOrphanSlot) {
        self.pending.push_back(PendingOrphanSlot {
            not_before: Instant::now().checked_add(slot.backoff),
            backoff: next_orphan_retry_backoff(slot.backoff, self.max_backoff()),
            ..slot
        });
    }

    fn drive_active_once(&mut self) -> bool {
        if self.active.is_empty() {
            return false;
        }
        let initial_backoff = self.initial_backoff();
        let max_backoff = self.max_backoff();
        let active_count = self.active.len();
        for _ in 0..active_count {
            let index = self.next_active % self.active.len();
            self.next_active = (index + 1) % self.active.len();
            let now = Instant::now();
            if let Some(gated_until) = self.active[index].gated_until {
                if now < gated_until {
                    continue;
                }
                self.active[index].gated_until = None;
            }
            match self.active[index].drainer.drive_once(None) {
                OrphanDriveOutcome::Idle => {
                    self.active[index].backoff = initial_backoff;
                }
                OrphanDriveOutcome::Progress => {
                    self.active[index].backoff = initial_backoff;
                    return true;
                }
                OrphanDriveOutcome::Waiting {
                    sleep_for,
                    deadline,
                } => {
                    let until = now.checked_add(sleep_for);
                    self.active[index].gated_until = match (until, deadline) {
                        (Some(until), Some(deadline)) => Some(until.min(deadline)),
                        (Some(until), None) => Some(until),
                        (None, deadline) => deadline,
                    };
                    return true;
                }
                OrphanDriveOutcome::Drained => {
                    let entry = self.active.remove(index);
                    entry.drainer.clear_last_error();
                    self.normalize_next_active();
                    return true;
                }
                OrphanDriveOutcome::RetryLater(reason) => {
                    let entry = &mut self.active[index];
                    entry.drainer.record_last_error(&reason);
                    entry.gated_until = now.checked_add(entry.backoff);
                    entry.backoff = next_orphan_retry_backoff(entry.backoff, max_backoff);
                    return true;
                }
                OrphanDriveOutcome::Terminal(reason) => {
                    // Sticky terminal: retire the slot for this session,
                    // leaving it on disk for the next one.
                    let entry = self.active.remove(index);
                    entry.drainer.record_last_error(&reason);
                    self.normalize_next_active();
                    return true;
                }
                OrphanDriveOutcome::Unrecoverable(reason) => {
                    let entry = self.active.remove(index);
                    let _ = mark_failed(&entry.drainer.slot_dir, &reason);
                    self.normalize_next_active();
                    return true;
                }
                OrphanDriveOutcome::Stopped => {
                    // Unreachable with `stop = None`; retire defensively.
                    self.active.remove(index);
                    self.normalize_next_active();
                    return true;
                }
            }
        }
        false
    }

    fn normalize_next_active(&mut self) {
        if self.active.is_empty() {
            self.next_active = 0;
        } else {
            self.next_active %= self.active.len();
        }
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
struct OrphanDrainer {
    slot_dir: PathBuf,
    store: QwpWsPublicationStore<SfaSlotQueue>,
    send_core: QwpWsSendCore<BlockingQwpWsTransport>,
    root_abort: Option<LookupAbortHandle>,
}

#[cfg(feature = "sync-sender-qwp-ws")]
enum OrphanOpenOutcome {
    Drainer(Box<OrphanDrainer>),
    AlreadyDrained,
    FailedSentinel,
    Locked,
    RetryLater(String),
    /// The token provider is closed or misconfigured, or the server/discovery
    /// refused the upgrade and the rejection policy gave up. The slot itself is
    /// intact. Retire it for this session and leave it on disk
    /// for the next one, exactly as a drive-phase
    /// [`OrphanDriveOutcome::Terminal`] does.
    Terminal(String),
    Stopped,
    Unrecoverable(String),
}

#[cfg(all(feature = "sync-sender-qwp-ws", test))]
impl OrphanOpenOutcome {
    fn describe(&self) -> String {
        match self {
            Self::Drainer(_) => "Drainer".to_owned(),
            Self::AlreadyDrained => "AlreadyDrained".to_owned(),
            Self::FailedSentinel => "FailedSentinel".to_owned(),
            Self::Locked => "Locked".to_owned(),
            Self::RetryLater(reason) => format!("RetryLater({reason:?})"),
            Self::Terminal(reason) => format!("Terminal({reason:?})"),
            Self::Stopped => "Stopped".to_owned(),
            Self::Unrecoverable(reason) => format!("Unrecoverable({reason:?})"),
        }
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
enum OrphanDriveOutcome {
    Idle,
    Progress,
    Drained,
    Stopped,
    /// The driver wants a pause (reconnect pacing) before its next step. The
    /// scheduler owns the wait: the background loop sleeps, the manual path
    /// gates the entry instead of blocking the caller's thread.
    Waiting {
        sleep_for: Duration,
        deadline: Option<Instant>,
    },
    /// A non-terminal drive failure that may make progress on the same store.
    RetryLater(String),
    /// A sticky terminal: release this drainer and defer the slot.
    Terminal(String),
    /// Proven-local durable state that cannot succeed on a fresh session.
    Unrecoverable(String),
}

#[cfg(all(feature = "sync-sender-qwp-ws", test))]
impl OrphanDriveOutcome {
    fn describe(&self) -> String {
        match self {
            Self::Idle => "Idle".to_owned(),
            Self::Progress => "Progress".to_owned(),
            Self::Drained => "Drained".to_owned(),
            Self::Stopped => "Stopped".to_owned(),
            Self::Waiting { sleep_for, .. } => format!("Waiting({sleep_for:?})"),
            Self::RetryLater(reason) => format!("RetryLater({reason:?})"),
            Self::Terminal(reason) => format!("Terminal({reason:?})"),
            Self::Unrecoverable(reason) => format!("Unrecoverable({reason:?})"),
        }
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl OrphanDrainer {
    fn open(
        slot_dir: PathBuf,
        config: &OrphanDrainerConfig,
        ride_out: &mut OrphanAuthRideOut,
    ) -> OrphanOpenOutcome {
        Self::open_inner(slot_dir, config, None, None, None, ride_out)
    }

    fn open_with_stop(
        slot_dir: PathBuf,
        config: &OrphanDrainerConfig,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        traffic_gate: &Arc<TrafficGate>,
        ride_out: &mut OrphanAuthRideOut,
    ) -> OrphanOpenOutcome {
        Self::open_inner(
            slot_dir,
            config,
            Some(stop),
            Some(root_abort),
            Some(traffic_gate),
            ride_out,
        )
    }

    /// Adopt `slot_dir`. An HTTP 401 or 403 on the upgrade counts toward
    /// `ride_out`, which the drainer then takes over for its mid-drain
    /// reconnects.
    fn open_inner(
        slot_dir: PathBuf,
        config: &OrphanDrainerConfig,
        stop: Option<&AtomicBool>,
        root_abort: Option<&LookupAbortHandle>,
        traffic_gate: Option<&Arc<TrafficGate>>,
        ride_out: &mut OrphanAuthRideOut,
    ) -> OrphanOpenOutcome {
        if orphan_stop_requested(stop, root_abort) {
            return OrphanOpenOutcome::Stopped;
        }
        if has_failed_sentinel(&slot_dir) {
            return OrphanOpenOutcome::FailedSentinel;
        }
        let options = match config.queue_options(slot_dir.clone()) {
            Ok(options) => options,
            Err(err) => {
                return retry_open_later(format_retry_later(&err), stop, root_abort);
            }
        };
        let mut queue = match SfaSlotQueue::open_replay_only_existing(options) {
            Ok(queue) => queue,
            Err(SfaQueueError::SlotInUse { .. }) => return OrphanOpenOutcome::Locked,
            Err(SfaQueueError::SanitizedResidue { .. }) => {
                // Retry internally because this path is unattended and must
                // not quarantine replayable data.
                let retry_options = match config.queue_options(slot_dir.clone()) {
                    Ok(options) => options,
                    Err(err) => {
                        return retry_open_later(format_retry_later(&err), stop, root_abort);
                    }
                };
                match SfaSlotQueue::open_replay_only_existing(retry_options) {
                    Ok(queue) => queue,
                    Err(SfaQueueError::SlotInUse { .. }) => {
                        return OrphanOpenOutcome::Locked;
                    }
                    Err(
                        err @ (SfaQueueError::SanitizedResidue { .. }
                        | SfaQueueError::Recovery { .. }
                        | SfaQueueError::CorruptSegments { .. }),
                    ) => {
                        return OrphanOpenOutcome::Unrecoverable(sfa_queue_error_reason(&err));
                    }
                    Err(err) => {
                        return retry_open_later(
                            format_retry_later(&sfa_queue_error_reason(&err)),
                            stop,
                            root_abort,
                        );
                    }
                }
            }
            Err(err @ (SfaQueueError::Recovery { .. } | SfaQueueError::CorruptSegments { .. })) => {
                return OrphanOpenOutcome::Unrecoverable(sfa_queue_error_reason(&err));
            }
            Err(err) => {
                return retry_open_later(
                    format_retry_later(&sfa_queue_error_reason(&err)),
                    stop,
                    root_abort,
                );
            }
        };
        if orphan_stop_requested(stop, root_abort) {
            return OrphanOpenOutcome::Stopped;
        }
        if has_failed_sentinel(&slot_dir) {
            return OrphanOpenOutcome::FailedSentinel;
        }
        if orphan_queue_drained(&queue) {
            if let Err(err) = queue.close() {
                return retry_open_later(
                    format_retry_later(&sfa_queue_error_reason(&err)),
                    stop,
                    root_abort,
                );
            }
            let _ = clear_last_error(&slot_dir);
            return OrphanOpenOutcome::AlreadyDrained;
        }
        // A delta-encoded slot's stored frames are not self-sufficient, so before
        // replaying them to the fresh server the drainer must re-register the whole
        // dictionary via a catch-up frame -- exactly as the foreground does on
        // reconnect. Seed the mirror from the slot's persisted side-file (read-only
        // here: draining only replays stored frames, so there is no write-ahead).
        // A dense (memory-mode) slot reports delta disabled and needs none of this.
        let delta_dict_enabled = queue.is_delta_dict_enabled();
        // Adoption is transactional: a delta slot is replayable only after its
        // recovered dictionary has been copied, validated, and installed in the
        // catch-up mirror. Allocation failure is transient and leaves the durable
        // side-file intact, so retry the whole adoption instead of disabling the
        // mirror next to already-persisted `delta_start > 0` frames.
        let recovered_dict_count = queue.recovered_symbol_dict_count();
        let recovered_dict = if delta_dict_enabled {
            let entries = match try_dup_recovered(queue.recovered_symbol_dict_entries()) {
                Ok(entries) => entries,
                Err(err) => {
                    let reason = format!("recovered symbol dictionary allocation failed: {err}");
                    log::warn!(
                        "QWP/WebSocket orphan slot {}: {reason}; retrying adoption later",
                        slot_label_for_log(&slot_dir)
                    );
                    return retry_open_later(format_retry_later(&reason), stop, root_abort);
                }
            };
            // The orphan replay path builds no producer `SymbolGlobalDict`, so --
            // unlike the foreground recovery paths (`new_store_and_forward` /
            // `QwpWsReplayEncoder::seed_global_dict`, which seed one and propagate
            // its error) -- it would otherwise arm the mirror without ever running
            // `SymbolGlobalDict::seed`'s duplicate/torn-tail rejection. A host/power
            // crash can zero-extend the persisted side-file into a run of empty
            // `[len=0]` entries that inflate `recovered_dict_count`; seeding the
            // driver mirror with that inflated count slackens the torn-dict guard
            // (`delta_start > mirror.count()`) and lets a stored delta frame replay
            // against a desynced dictionary -- resolving ids to the wrong / empty
            // symbols on the fresh server (silent corruption). Validate the
            // recovered region with the exact same check the foreground uses (the
            // shared `SymbolGlobalDict::seed`, so the two paths cannot diverge):
            // only seed the mirror FROM THE SIDE-FILE if a throwaway seed rebuilds
            // a well-formed (unique-entry) dictionary.
            //
            // On failure, discard those entries but still arm the mirror EMPTY --
            // do NOT leave it disabled. The hazard the validation exists for is an
            // INFLATED count, which slackens `guard_dict_not_torn`'s
            // `delta_start > mirror.count()` test; an empty mirror is the exact
            // opposite, the strictest state there is. Only a `delta_start == 0`
            // frame passes it, `SentDictMirror::accumulate` then folds that frame's
            // own delta section in, and the frames behind it resolve against what
            // their predecessors registered. The drain bootstraps itself from the
            // frames and needs nothing from the rejected side-file.
            //
            // Leaving it disabled instead is what `open_replay_only` stopped doing
            // when it began arming delta unconditionally, and for the same reason:
            // dense does not merely replay less efficiently here, it LOSES the
            // slot. With the mirror disabled the `delta_start == 0` frame replays
            // and commits, the `delta_start > 0` frame behind it is terminally
            // rejected, and `StoreResendRequired` is classified proven-local
            // unrecoverable (`terminal_error_is_proven_local_unrecoverable`) -- so
            // the drain writes `.failed` and every later scan skips the slot until
            // an operator clears the sentinel. Recoverable frames abandoned for a
            // side-file this client merely could not hold.
            //
            // Replay-only is what makes arming empty safe: no producer, no
            // write-ahead, and `qwp_ws_orphan::open` drops the side-file handle
            // outright, so nothing can refill the discarded ids with different
            // symbols underneath the stored frames.
            //
            // Report the rejection verbatim rather than asserting a cause: `seed`
            // fails `SymbolDictFull` on a well-formed side-file that is merely
            // larger than this client's cap (one written by a higher-capped
            // client), and calling that "corrupt" sends an operator hunting for
            // disk damage that is not there.
            match SymbolGlobalDict::new().seed(&entries, recovered_dict_count) {
                Ok(()) => Some((entries, recovered_dict_count)),
                Err(err) => {
                    log::warn!(
                        "QWP/WebSocket orphan slot {}: persisted symbol dictionary was \
                         rejected ({err}); draining with the dictionary the stored \
                         frames carry instead -- a frame that needs an id they cannot \
                         supply is rejected as resend-required, but the rest still \
                         drain.",
                        slot_label_for_log(&slot_dir)
                    );
                    Some((Vec::new(), 0))
                }
            }
        } else {
            None
        };

        // Do not open a network session until all fallible local adoption setup has
        // succeeded. A retryable allocation failure then consumes no connection and
        // the next attempt starts from the same intact slot.
        if orphan_stop_requested(stop, root_abort) {
            return OrphanOpenOutcome::Stopped;
        }
        // The copied entries now own everything replay needs. Release the side-file's
        // loaded region and descriptor before a potentially blocking connect so a
        // large dictionary is not held twice across the network wait. This does not
        // alter the on-disk side-file; a failed attempt reopens it on the next scan.
        drop(queue.take_persisted_symbol_dict());

        let orphan_root_abort = config.managed.as_ref().map(|_| {
            root_abort
                .map(LookupAbortHandle::child)
                .unwrap_or_else(LookupAbortHandle::new)
        });
        let (effective_qwp_ws, transport_result) = if let Some(inputs) = config.managed.as_ref() {
            let normalized = match config.qwp_ws.normalized_for_discovery() {
                Ok(normalized) => normalized,
                Err(err) => {
                    return OrphanOpenOutcome::Terminal(format_terminal_preserved(
                        &err.to_string(),
                    ));
                }
            };
            let slot_abort = orphan_root_abort
                .clone()
                .unwrap_or_else(LookupAbortHandle::new);
            let mut managed = ManagedTransportContext {
                client: Arc::clone(&inputs.client),
                fencer: ManagedConnectFencer::new(),
                roots: Arc::clone(&inputs.roots),
                attach_delay: inputs.attach_delay,
                attempt_abort_slot: Arc::new(Mutex::new(None)),
                root_abort: slot_abort,
                addr_offset: 0,
            };
            let res = connect_managed_write_round(
                &managed.client,
                &managed.fencer,
                &managed.roots,
                managed.attach_delay,
                &managed.attempt_abort_slot,
                &mut managed.addr_offset,
                // Orphan connects always use background policy, even when manual
                // progress executes them cooperatively on the caller thread.
                QwpWsConnectKind::BackgroundDrainer,
                &normalized,
                config.auth_header.as_deref().map(String::as_str),
                normalized.conn_events.as_deref(),
                traffic_gate.map(Arc::as_ref),
                &managed.root_abort,
                None,
            )
            .map(|connected| {
                BlockingQwpWsTransport::from_connected_managed(
                    managed,
                    QwpWsConnectKind::BackgroundDrainer,
                    normalized.clone(),
                    config.auth_header.clone(),
                    Arc::new(AtomicUsize::new(0)),
                    traffic_gate.cloned(),
                    connected,
                )
            });
            (Some(normalized), res)
        } else {
            let res = BlockingQwpWsTransport::connect(
                config.host.clone(),
                config.port.clone(),
                config.use_tls,
                config.tls_settings.clone(),
                // Orphan connects always use background policy, even when manual
                // progress executes them cooperatively on the caller thread.
                QwpWsConnectKind::BackgroundDrainer,
                config.qwp_ws.clone(),
                config.auth_header.clone(),
                Arc::new(AtomicUsize::new(0)),
                traffic_gate.cloned(),
            );
            (None, res)
        };

        let transport = match transport_result {
            Ok(transport) => transport,
            Err(err) => return classify_orphan_open_error(err, stop, root_abort, ride_out),
        };
        if orphan_stop_requested(stop, root_abort) {
            return OrphanOpenOutcome::Stopped;
        }
        let effective_qwp_ws = effective_qwp_ws.as_ref().unwrap_or(&config.qwp_ws);
        let store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new_with_durable_ack_and_rejection_limit(
            transport,
            ReconnectPolicy::bounded(
                *effective_qwp_ws.reconnect_max_duration,
                *effective_qwp_ws.reconnect_initial_backoff,
                *effective_qwp_ws.reconnect_max_backoff,
            ),
            // Honour the connect string's request_durable_ack, exactly like the
            // foreground sender. When durable-ack was requested the orphan slot
            // must be trimmed only on durable ACKs, not ordinary OKs -- otherwise
            // an OK'd-but-not-yet-durable orphan frame is dropped on a plain OK
            // and is lost when the primary fails over before the WAL upload,
            // instead of surviving in the slot and replaying to the successor.
            *effective_qwp_ws.request_durable_ack,
            *effective_qwp_ws.max_frame_rejections,
            *effective_qwp_ws.poison_min_escalation_window,
        );
        if let Some((recovered_dict_entries, recovered_dict_count)) = recovered_dict {
            send_core.enable_delta_dict_owned(recovered_dict_entries, recovered_dict_count);
        }
        send_core.set_orphan_auth_ride_out(ride_out.clone());
        OrphanOpenOutcome::Drainer(Box::new(Self {
            slot_dir,
            store,
            send_core,
            root_abort: orphan_root_abort,
        }))
    }

    fn drive_once(&mut self, stop: Option<&AtomicBool>) -> OrphanDriveOutcome {
        if orphan_stop_requested(stop, self.root_abort.as_ref()) {
            return OrphanDriveOutcome::Stopped;
        }
        match self.send_core.close_drain_ready_step(&mut self.store) {
            Ok(CloseStepOutcome::Drained) => OrphanDriveOutcome::Drained,
            Ok(CloseStepOutcome::Terminal) => self.terminal_outcome(),
            Ok(CloseStepOutcome::Waiting {
                sleep_for,
                deadline,
            }) => {
                if orphan_stop_requested(stop, self.root_abort.as_ref()) {
                    return OrphanDriveOutcome::Stopped;
                }
                if let Some(err) = self.store.reconnect_failure()
                    && err.code() != ErrorCode::Cancelled
                {
                    let reason = format_retry_later(&err.to_string());
                    self.record_last_error(&reason);
                }
                OrphanDriveOutcome::Waiting {
                    sleep_for,
                    deadline,
                }
            }
            Ok(CloseStepOutcome::Progress) => OrphanDriveOutcome::Progress,
            Ok(CloseStepOutcome::Idle) => OrphanDriveOutcome::Idle,
            Err(DriverError::Transport(err)) if err.code() == ErrorCode::Cancelled => {
                OrphanDriveOutcome::Stopped
            }
            Err(err) => {
                OrphanDriveOutcome::RetryLater(format_retry_later(&driver_error_message(err)))
            }
        }
    }

    fn record_last_error(&self, reason: &str) {
        let _ = record_last_error(&self.slot_dir, reason, self.root_abort.is_some());
    }

    fn clear_last_error(&self) {
        let _ = clear_last_error(&self.slot_dir);
    }

    fn terminal_outcome(&self) -> OrphanDriveOutcome {
        classify_orphan_terminal_outcome(
            self.store.terminal_error(),
            self.store.terminal_sender_error(),
        )
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn format_terminal_preserved(reason: &str) -> String {
    if reason.starts_with(TERMINAL_PRESERVED_PREFIX) {
        reason.to_owned()
    } else {
        format!("{TERMINAL_PRESERVED_PREFIX}{reason}")
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn format_retry_later(reason: &str) -> String {
    if reason.starts_with(RETRY_LATER_PREFIX) {
        reason.to_owned()
    } else {
        format!("{RETRY_LATER_PREFIX}{reason}")
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn sfa_queue_error_reason(err: &SfaQueueError) -> String {
    match err {
        SfaQueueError::SanitizedResidue { .. } => {
            "sanitized residue persisted across replay retry".to_owned()
        }
        SfaQueueError::CorruptSegments { reason } => format!("corrupt segments: {reason}"),
        SfaQueueError::Recovery { reason } => format!("slot recovery failed: {reason}"),
        SfaQueueError::Io(io_err) => format!("slot I/O error: {}", io_err.kind()),
        SfaQueueError::InvalidSfDir => "invalid sf_dir".to_owned(),
        SfaQueueError::InvalidSenderId { .. } => "invalid sender_id".to_owned(),
        SfaQueueError::SlotInUse { .. } => "slot in use".to_owned(),
        SfaQueueError::SlotLockUnsupported => "slot lock unsupported".to_owned(),
        SfaQueueError::StorageMaintenanceInFlight => "storage maintenance in flight".to_owned(),
        SfaQueueError::Closed => "slot queue closed".to_owned(),
        SfaQueueError::Queue(queue_err) => format!("slot queue error: {queue_err:?}"),
        SfaQueueError::Segment(seg_err) => format!("slot segment error: {seg_err:?}"),
        SfaQueueError::Durability(dur_err) => format!("slot durability error: {dur_err:?}"),
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn orphan_open_error_is_terminal_preserved(err: &crate::Error) -> bool {
    match err.code() {
        ErrorCode::ConfigError | ErrorCode::DiscoveryRefused => true,
        ErrorCode::ManagedHandshakeRefused => !err
            .managed_handshake_refusal()
            .is_some_and(|refusal| refusal.is_retriable()),
        ErrorCode::ProtocolError => err.is_discovery_protocol_error() || err.is_raft_history_fork(),
        _ => false,
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn classify_orphan_open_error(
    err: crate::Error,
    stop: Option<&AtomicBool>,
    root_abort: Option<&LookupAbortHandle>,
    ride_out: &mut OrphanAuthRideOut,
) -> OrphanOpenOutcome {
    if err.code() == ErrorCode::Cancelled || orphan_stop_requested(stop, root_abort) {
        return OrphanOpenOutcome::Stopped;
    }
    // A closed or misconfigured OIDC provider, or a provider that returned
    // `InvalidApiCall`, fails every later pull identically. The foreground
    // stops on it (`reconnect_error_is_terminal`), and
    // `questdb_oidc_auth_close` promises every attached reconnect loop does;
    // retrying here would poll the dead provider and rewrite `.last_error` on
    // every backoff tick until the sender closed.
    if crate::token_provider::is_terminal_provider_error(&err) {
        return OrphanOpenOutcome::Terminal(format_terminal_preserved(&err.to_string()));
    }
    // Only a rotating token provider gets time to recover from a 401/403 before
    // retirement (design/qwp-token-provider-spec.md §8.3).
    if is_upgrade_auth_rejection(&err) {
        return match ride_out.on_rejection(&err, Instant::now()) {
            None => retry_open_later(format_retry_later(&err.to_string()), stop, root_abort),
            Some(_) if orphan_stop_requested(stop, root_abort) => OrphanOpenOutcome::Stopped,
            Some(give_up) => {
                OrphanOpenOutcome::Terminal(format_terminal_preserved(&give_up.to_string()))
            }
        };
    }
    ride_out.on_other_failure();
    if orphan_open_error_is_terminal_preserved(&err) {
        return OrphanOpenOutcome::Terminal(format_terminal_preserved(&err.to_string()));
    }
    // `DiscoveryUnavailable`, retriable `ManagedHandshakeRefused`, transient
    // data-plane `SocketError`/`ConnectTimeout`, and coordinator or data-plane
    // `TlsError` retry with backoff (and cert/CA reload on `TlsError`) without
    // writing `.failed`.
    retry_open_later(format_retry_later(&err.to_string()), stop, root_abort)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn classify_orphan_terminal_outcome(
    terminal_error: Option<&crate::Error>,
    terminal_sender_error: Option<&crate::ingress::QwpWsSenderError>,
) -> OrphanDriveOutcome {
    if let Some(err) = terminal_error {
        if err.code() == ErrorCode::Cancelled {
            return OrphanDriveOutcome::Stopped;
        }
        let reason = err.to_string();
        if terminal_error_is_proven_local_unrecoverable(Some(err)) {
            return OrphanDriveOutcome::Unrecoverable(reason);
        }
        return OrphanDriveOutcome::Terminal(format_terminal_preserved(&reason));
    }
    let reason = if let Some(err) = terminal_sender_error {
        format!("{err:?}")
    } else {
        "orphan drainer reached terminal state".to_owned()
    };
    OrphanDriveOutcome::Terminal(format_terminal_preserved(&reason))
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn terminal_error_is_proven_local_unrecoverable(error: Option<&crate::Error>) -> bool {
    error.is_some_and(|err| {
        // StoreResendRequired is only produced for proven-local durable state
        // (a torn / unreconstructable symbol dictionary): no fresh session or
        // other endpoint can replay it. Role/writability rejects never
        // terminalize -- they recycle in place inside the send core.
        err.code() == ErrorCode::StoreResendRequired
    })
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn orphan_reconnect_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn sleep_before_orphan_reconnect(
    deadline: Option<Instant>,
    backoff: Duration,
    stop: Option<&AtomicBool>,
    root_abort: Option<&LookupAbortHandle>,
) -> bool {
    if orphan_stop_requested(stop, root_abort) {
        return false;
    }
    if backoff.is_zero() {
        return !orphan_stop_requested(stop, root_abort)
            && !orphan_reconnect_deadline_expired(deadline);
    }

    let sleep_for = match deadline {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            backoff.min(remaining)
        }
        None => backoff,
    };
    let sleep_start = Instant::now();
    while !orphan_stop_requested(stop, root_abort) {
        let remaining = sleep_for.saturating_sub(sleep_start.elapsed());
        if remaining.is_zero() {
            break;
        }
        let step = remaining.min(Duration::from_millis(50));
        if let Some(abort) = root_abort {
            if let Some(step_deadline) = Instant::now().checked_add(step) {
                if abort.sleep_until(step_deadline) {
                    return false;
                }
            } else {
                break;
            }
        } else {
            thread::sleep(step);
        }
    }
    !orphan_stop_requested(stop, root_abort) && !orphan_reconnect_deadline_expired(deadline)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn next_orphan_retry_backoff(current: Duration, max: Duration) -> Duration {
    current.checked_mul(2).unwrap_or(Duration::MAX).min(max)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn drain_orphan_to_completion(
    slot_dir: PathBuf,
    config: &OrphanDrainerConfig,
    stop: &AtomicBool,
    root_abort: &LookupAbortHandle,
    traffic_gate: &Arc<TrafficGate>,
) {
    let initial_backoff = *config.qwp_ws.reconnect_initial_backoff;
    let max_backoff = *config.qwp_ws.reconnect_max_backoff;
    let is_managed = config.managed.is_some();
    let mut retry_backoff = initial_backoff;
    let mut ride_out = config.auth_ride_out(&slot_dir);
    let mut drainer = loop {
        match OrphanDrainer::open_with_stop(
            slot_dir.clone(),
            config,
            stop,
            root_abort,
            traffic_gate,
            &mut ride_out,
        ) {
            OrphanOpenOutcome::Drainer(drainer) => break drainer,
            OrphanOpenOutcome::AlreadyDrained
            | OrphanOpenOutcome::FailedSentinel
            | OrphanOpenOutcome::Locked
            | OrphanOpenOutcome::Stopped => return,
            OrphanOpenOutcome::RetryLater(reason) => {
                record_last_error_unless_stopped(&slot_dir, &reason, is_managed, stop, root_abort);
                if !sleep_before_orphan_reconnect(None, retry_backoff, Some(stop), Some(root_abort))
                {
                    return;
                }
                retry_backoff = next_orphan_retry_backoff(retry_backoff, max_backoff);
            }
            OrphanOpenOutcome::Terminal(reason) => {
                record_last_error_unless_stopped(&slot_dir, &reason, is_managed, stop, root_abort);
                return;
            }
            OrphanOpenOutcome::Unrecoverable(reason) => {
                mark_orphan_failed_unless_stopped(&slot_dir, &reason, stop, root_abort);
                return;
            }
        }
    };
    retry_backoff = initial_backoff;
    while !orphan_stop_requested(Some(stop), Some(root_abort)) {
        match drainer.drive_once(Some(stop)) {
            OrphanDriveOutcome::Drained => {
                drainer.clear_last_error();
                return;
            }
            OrphanDriveOutcome::Waiting {
                sleep_for,
                deadline,
            } => {
                if !sleep_before_orphan_reconnect(deadline, sleep_for, Some(stop), Some(root_abort))
                    && orphan_stop_requested(Some(stop), Some(root_abort))
                {
                    return;
                }
                retry_backoff = initial_backoff;
            }
            OrphanDriveOutcome::RetryLater(reason) => {
                record_last_error_unless_stopped(&slot_dir, &reason, is_managed, stop, root_abort);
                if !sleep_before_orphan_reconnect(None, retry_backoff, Some(stop), Some(root_abort))
                {
                    return;
                }
                retry_backoff = next_orphan_retry_backoff(retry_backoff, max_backoff);
            }
            OrphanDriveOutcome::Terminal(reason) => {
                record_last_error_unless_stopped(&slot_dir, &reason, is_managed, stop, root_abort);
                return;
            }
            OrphanDriveOutcome::Unrecoverable(reason) => {
                mark_orphan_failed_unless_stopped(&slot_dir, &reason, stop, root_abort);
                return;
            }
            OrphanDriveOutcome::Stopped => return,
            OrphanDriveOutcome::Progress => {
                retry_backoff = initial_backoff;
            }
            OrphanDriveOutcome::Idle => {
                retry_backoff = initial_backoff;
                if let Some(park_deadline) = Instant::now().checked_add(ORPHAN_IDLE_PARK) {
                    if root_abort.sleep_until(park_deadline) {
                        return;
                    }
                } else {
                    thread::sleep(ORPHAN_IDLE_PARK);
                }
            }
        }
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn pop_pending_orphan(pending: &Mutex<VecDeque<PathBuf>>) -> Option<PathBuf> {
    pending.lock().ok()?.pop_front()
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn mark_orphan_failed_unless_stopped(
    slot_dir: &Path,
    reason: &str,
    stop: &AtomicBool,
    root_abort: &LookupAbortHandle,
) {
    if !orphan_stop_requested(Some(stop), Some(root_abort)) {
        let _ = mark_failed(slot_dir, reason);
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn record_last_error(slot_dir: &Path, reason: &str, ascii_only: bool) -> io::Result<()> {
    let sanitized = if ascii_only {
        sanitize_orphan_diagnostic_text(reason)
    } else {
        sanitize_static_orphan_diagnostic_text(reason)
    };
    write_hardened_slot_file(slot_dir, LAST_ERROR_NAME, &sanitized)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn clear_last_error(slot_dir: &Path) -> io::Result<()> {
    let path = slot_dir.join(LAST_ERROR_NAME);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to remove non-regular orphan diagnostic file",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn record_last_error_unless_stopped(
    slot_dir: &Path,
    reason: &str,
    ascii_only: bool,
    stop: &AtomicBool,
    root_abort: &LookupAbortHandle,
) {
    if !orphan_stop_requested(Some(stop), Some(root_abort)) {
        let _ = record_last_error(slot_dir, reason, ascii_only);
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn retry_open_later(
    reason: String,
    stop: Option<&AtomicBool>,
    root_abort: Option<&LookupAbortHandle>,
) -> OrphanOpenOutcome {
    if orphan_stop_requested(stop, root_abort) {
        OrphanOpenOutcome::Stopped
    } else {
        OrphanOpenOutcome::RetryLater(reason)
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn orphan_stop_requested(
    stop: Option<&AtomicBool>,
    root_abort: Option<&LookupAbortHandle>,
) -> bool {
    stop.is_some_and(|stop| stop.load(Ordering::Acquire))
        || root_abort.is_some_and(LookupAbortHandle::is_aborted)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn orphan_queue_drained(queue: &SfaSlotQueue) -> bool {
    match PublicationLog::published_fsn(queue) {
        None => true,
        Some(published) => {
            PublicationLog::completed_fsn(queue).is_some_and(|completed| completed >= published)
        }
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn driver_error_message(err: DriverError) -> String {
    format!("{err:?}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(feature = "sync-sender-qwp-ws")]
    use crate::ingress::conf::{ConfigSetting, QwpWsConfig};
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    use crate::ingress::sender::qwp_ws_sfa_manifest::{SfManifest, SfaAckWatermark};
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    use crate::ingress::sender::qwp_ws_sfa_queue::SfaStorageStep;
    #[cfg(all(feature = "sync-sender-qwp-ws", unix))]
    use crate::ingress::sender::qwp_ws_sfa_segment::initial_segment_path;
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    use crate::ingress::sender::qwp_ws_sfa_segment::{SfaSegment, scan_file, spare_segment_path};
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    use crate::ingress::sender::qwp_ws_sfa_slot::SfaSlotOptions;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use crate::ingress::{QwpWsErrorCategory, QwpWsErrorPolicy, QwpWsSenderError};
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    use std::io::{Read, Write};
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    use std::net::TcpListener;

    #[test]
    fn scan_returns_no_orphans_for_missing_root() {
        let temp = TempDir::new().unwrap();

        assert!(scan_orphan_slots(&temp.path().join("missing"), "default", &[]).is_empty());
    }

    #[test]
    fn scan_filters_own_slot_failed_slots_and_empty_dirs() {
        let temp = TempDir::new().unwrap();
        let own = temp.path().join("default");
        let failed = temp.path().join("failed");
        let empty = temp.path().join("empty");
        let orphan = temp.path().join("orphan");
        fs::create_dir(&own).unwrap();
        fs::create_dir(&failed).unwrap();
        fs::create_dir(&empty).unwrap();
        fs::create_dir(&orphan).unwrap();
        fs::write(own.join("sf-initial.sfa"), b"own").unwrap();
        fs::write(failed.join("sf-initial.sfa"), b"failed").unwrap();
        mark_failed(&failed, "previous drainer failed").unwrap();
        fs::write(orphan.join("sf-initial.sfa"), b"orphan").unwrap();
        fs::write(temp.path().join("top-level.sfa"), b"not a slot").unwrap();

        assert_eq!(scan_orphan_slots(temp.path(), "default", &[]), vec![orphan]);
    }

    #[test]
    fn scan_filters_canonical_managed_slot_ranges_only() {
        let temp = TempDir::new().unwrap();
        for name in [
            "default-ingest-0",
            "default-ingest-1",
            "default-ingest-2",
            "default-ingest-02",
            "default-ingest-x",
            "unmanaged-1",
            "default",
        ] {
            let slot = temp.path().join(name);
            fs::create_dir(&slot).unwrap();
            fs::write(slot.join("sf-initial.sfa"), b"queued").unwrap();
        }

        let exclusions = vec![QwpWsManagedSlotExclusion::new(
            "default-ingest-".to_owned(),
            2,
        )];
        let mut actual = scan_orphan_slots(temp.path(), "unmanaged-1", &exclusions);
        actual.sort();

        assert_eq!(
            actual,
            vec![
                temp.path().join("default"),
                temp.path().join("default-ingest-02"),
                temp.path().join("default-ingest-2"),
                temp.path().join("default-ingest-x"),
            ]
        );
    }

    #[test]
    fn failed_sentinel_is_written_with_reason() {
        let temp = TempDir::new().unwrap();

        mark_failed(temp.path(), "connect failed").unwrap();

        assert!(has_failed_sentinel(temp.path()));
        assert_eq!(
            fs::read_to_string(temp.path().join(FAILED_SENTINEL_NAME)).unwrap(),
            "connect failed"
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn test_config() -> OrphanDrainerConfig {
        let qwp_ws = QwpWsConfig {
            sf_max_segment_bytes: ConfigSetting::new_default(256),
            sf_max_total_bytes: ConfigSetting::new_default(Some(1024)),
            ..QwpWsConfig::default()
        };
        OrphanDrainerConfig::new("127.0.0.1", "1", false, None, &qwp_ws, None)
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn background_pool_close_allows_graceful_finish_before_stop() {
        let stop = Arc::new(AtomicBool::new(false));
        let observed_stop = Arc::new(AtomicBool::new(true));
        let (ran_tx, ran_rx) = std::sync::mpsc::channel();
        let worker_stop = Arc::clone(&stop);
        let worker_observed_stop = Arc::clone(&observed_stop);
        let worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            worker_observed_stop.store(worker_stop.load(Ordering::Acquire), Ordering::Release);
            ran_tx.send(()).unwrap();
        });
        let mut pool = OrphanDrainerPool {
            stop,
            root_abort: LookupAbortHandle::new(),
            threads: vec![(worker, Arc::new(TrafficGate::default()))],
        };

        pool.close_with_timeouts(Duration::from_secs(1), Duration::from_millis(10));

        ran_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(!observed_stop.load(Ordering::Acquire));
        assert!(pool.stop.load(Ordering::Acquire));
        assert!(pool.threads.is_empty());
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn background_pool_close_detaches_worker_after_stop_grace() {
        let stop = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (stop_seen_tx, stop_seen_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            entered_tx.send(()).unwrap();
            while !worker_stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
            stop_seen_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(1));
        });
        entered_rx.recv_timeout(Duration::from_millis(500)).unwrap();
        let mut pool = OrphanDrainerPool {
            stop,
            root_abort: LookupAbortHandle::new(),
            threads: vec![(worker, Arc::new(TrafficGate::default()))],
        };

        let started = Instant::now();
        pool.close_with_timeouts(Duration::from_millis(10), Duration::from_millis(10));
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(500),
            "orphan pool close took {elapsed:?}"
        );
        assert!(pool.stop.load(Ordering::Acquire));
        assert!(pool.threads.is_empty());
        stop_seen_rx
            .recv_timeout(Duration::from_millis(500))
            .unwrap();
        release_tx.send(()).unwrap();
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn detached_background_worker_retains_slot_until_exit() {
        let temp = TempDir::new().unwrap();
        let options = SfaSlotOptions {
            sf_dir: temp.path().to_path_buf(),
            sender_id: "orphan".to_owned(),
            segment_size_bytes: 256,
            max_bytes: 1024,
            periodic_sync_interval: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (exited_tx, exited_rx) = std::sync::mpsc::channel();
        let worker_stop = Arc::clone(&stop);
        let worker_options = options.clone();
        let worker = thread::spawn(move || {
            let queue = SfaSlotQueue::open(worker_options).unwrap();
            entered_tx.send(()).unwrap();
            while !worker_stop.load(Ordering::Acquire) {
                thread::yield_now();
            }
            release_rx.recv().unwrap();
            drop(queue);
            exited_tx.send(()).unwrap();
        });
        // Liveness gates only (slot open/teardown do real file I/O, which is
        // slow on loaded CI runners); the bounded-close behavior under test is
        // asserted via close_with_timeouts below.
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let mut pool = OrphanDrainerPool {
            stop,
            root_abort: LookupAbortHandle::new(),
            threads: vec![(worker, Arc::new(TrafficGate::default()))],
        };

        pool.close_with_timeouts(Duration::from_millis(10), Duration::from_millis(10));

        assert!(matches!(
            SfaSlotQueue::open(options.clone()),
            Err(SfaQueueError::SlotInUse { .. })
        ));
        release_tx.send(()).unwrap();
        exited_rx.recv_timeout(Duration::from_secs(10)).unwrap();

        let mut reopened = SfaSlotQueue::open(options).unwrap();
        reopened.close().unwrap();
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn orphan_reconnect_sleep_observes_stop_request() {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            worker_stop.store(true, Ordering::Release);
        });

        let started = Instant::now();
        assert!(!sleep_before_orphan_reconnect(
            None,
            Duration::from_secs(5),
            Some(&stop),
            None
        ));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "orphan reconnect sleep ignored stop request"
        );
        stopper.join().unwrap();
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn orphan_retry_backoff_doubles_and_caps() {
        let max = Duration::from_millis(500);
        let mut backoff = Duration::from_millis(100);

        backoff = next_orphan_retry_backoff(backoff, max);
        assert_eq!(backoff, Duration::from_millis(200));
        backoff = next_orphan_retry_backoff(backoff, max);
        assert_eq!(backoff, Duration::from_millis(400));
        backoff = next_orphan_retry_backoff(backoff, max);
        assert_eq!(backoff, max);
        assert_eq!(next_orphan_retry_backoff(backoff, max), max);
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn orphan_terminal_classification_marks_only_local_resend_required_unrecoverable() {
        let local = crate::Error::new(ErrorCode::StoreResendRequired, "torn dictionary");
        assert!(terminal_error_is_proven_local_unrecoverable(Some(&local)));

        let parse_rejection = QwpWsSenderError {
            category: QwpWsErrorCategory::ParseError,
            applied_policy: QwpWsErrorPolicy::Terminal,
            status: Some(0x05),
            message: Some("bad frame".to_owned()),
            message_sequence: Some(0),
            from_fsn: 0,
            to_fsn: 0,
        };
        let parse = crate::Error::new(ErrorCode::ServerRejection, "bad frame")
            .with_qwp_ws_rejection(parse_rejection);
        assert!(!terminal_error_is_proven_local_unrecoverable(Some(&parse)));
        assert!(!terminal_error_is_proven_local_unrecoverable(None));
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    fn slot_options(sf_dir: &Path, sender_id: &str) -> SfaSlotOptions {
        SfaSlotOptions {
            sf_dir: sf_dir.to_path_buf(),
            sender_id: sender_id.to_owned(),
            segment_size_bytes: 256,
            max_bytes: 1024,
            periodic_sync_interval: None,
        }
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    fn create_queued_orphan(sf_dir: &Path, sender_id: &str) -> PathBuf {
        let slot_dir = sf_dir.join(sender_id);
        let mut queue = SfaSlotQueue::open(slot_options(sf_dir, sender_id)).unwrap();
        PublicationLog::try_publish(&mut queue, b"orphaned frame").unwrap();
        queue.close().unwrap();
        slot_dir
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn manual_drainer_consumes_already_drained_slot_without_network() {
        let temp = TempDir::new().unwrap();
        let slot_dir = temp.path().join("orphan");
        fs::create_dir(&slot_dir).unwrap();
        let mut drainers =
            ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, test_config()).unwrap();

        assert!(drainers.drive_once());
        assert!(!has_failed_sentinel(&slot_dir));
        assert!(!drainers.drive_once());
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn orphan_adoption_inherits_periodic_sync_interval_from_config() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = sf_dir.join("orphan");
        {
            let mut queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
            PublicationLog::try_publish(&mut queue, b"orphaned").unwrap();
            queue.close().unwrap();
        }

        let builder = crate::ingress::SenderBuilder::from_conf(format!(
            "ws::addr=127.0.0.1:1;sf_dir={};sender_id=primary;drain_orphans=on;\
             sf_max_segment_bytes=256;sf_max_total_bytes=1024;\
             sf_durability=periodic;sf_sync_interval_millis=123;",
            sf_dir.display()
        ))
        .unwrap();
        let qwp_ws = builder.qwp_ws.as_ref().unwrap();
        let config = OrphanDrainerConfig::new("127.0.0.1", "1", false, None, qwp_ws, None);
        let queue_options = config.queue_options(slot_dir).unwrap();
        assert_eq!(
            queue_options.periodic_sync_interval,
            Some(Duration::from_millis(123))
        );

        // Exercise the same options and replay-only open used by adoption,
        // without adding a network or timer race to the test.
        let mut adopted = SfaSlotQueue::open_replay_only_existing(queue_options).unwrap();
        let sync_step = PublicationLog::take_storage_maintenance_step(&mut adopted, false)
            .unwrap()
            .expect("adopted periodic queue must schedule a sync step");
        assert!(matches!(sync_step, SfaStorageStep::SyncPublished(_)));
        let sync_result = sync_step.perform().unwrap();
        PublicationLog::finish_storage_maintenance(&mut adopted, sync_result, false).unwrap();
        PublicationLog::complete_storage_maintenance(&mut adopted).unwrap();
        adopted.close().unwrap();
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn manual_drainer_honors_failed_sentinel_created_after_scan() {
        let temp = TempDir::new().unwrap();
        let slot_dir = temp.path().join("orphan");
        fs::create_dir(&slot_dir).unwrap();
        let mut drainers =
            ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, test_config()).unwrap();
        mark_failed(&slot_dir, "created after scan").unwrap();

        assert!(drainers.drive_once());
        assert!(!drainers.drive_once());
        assert_eq!(
            fs::read_to_string(slot_dir.join(FAILED_SENTINEL_NAME)).unwrap(),
            "created after scan"
        );
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_skips_locked_slot_without_failed_sentinel() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = sf_dir.join("locked");
        let _held = SfaSlotQueue::open(slot_options(&sf_dir, "locked")).unwrap();
        let config = test_config();
        let mut ride_out = config.auth_ride_out(&slot_dir);
        assert!(
            matches!(
                OrphanDrainer::open(slot_dir.clone(), &config, &mut ride_out),
                OrphanOpenOutcome::Locked
            ),
            "held slot must surface as Locked before already-drained handling"
        );
        let mut drainers =
            ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, test_config()).unwrap();

        assert!(drainers.drive_once());
        assert!(!has_failed_sentinel(&slot_dir));
        assert!(!drainers.drive_once());
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_does_not_poison_orphan_after_connect_failure() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = sf_dir.join("orphan");
        {
            let mut queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
            PublicationLog::try_publish(&mut queue, b"orphaned frame").unwrap();
            queue.close().unwrap();
        }
        assert_eq!(
            scan_orphan_slots(&sf_dir, "primary", &[]),
            vec![slot_dir.clone()]
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = test_config();
        config.port = port.to_string();
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(drainers.drive_once());

        assert!(
            !has_failed_sentinel(&slot_dir),
            "transient connect failure must leave orphan slot recoverable"
        );
        assert!(slot_dir.join(LAST_ERROR_NAME).exists());
        assert_eq!(scan_orphan_slots(&sf_dir, "primary", &[]), vec![slot_dir]);
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_gates_connect_retries_so_caller_can_park() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = test_config();
        config.port = port.to_string();
        config.qwp_ws.reconnect_initial_backoff =
            ConfigSetting::new_default(Duration::from_secs(3600));
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(
            drainers.drive_once(),
            "the first connect attempt is a unit of work"
        );
        for _ in 0..8 {
            assert!(
                !drainers.drive_once(),
                "a gated slot must let the caller park instead of connect-storming"
            );
        }
        assert!(!has_failed_sentinel(&slot_dir));
        assert!(slot_dir.join(LAST_ERROR_NAME).exists());
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_retries_connect_after_backoff_elapses() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = test_config();
        config.port = port.to_string();
        config.qwp_ws.reconnect_initial_backoff =
            ConfigSetting::new_default(Duration::from_millis(10));
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir], 1, config).unwrap();

        assert!(drainers.drive_once());
        thread::sleep(Duration::from_millis(50));
        assert!(
            drainers.drive_once(),
            "an expired backoff gate must allow the next connect attempt"
        );
    }

    /// Regression: an orphan drainer that had not opened its session kept
    /// polling a closed OIDC provider and rewriting `.last_error` on every
    /// backoff tick until the sender closed, although closing the provider is
    /// documented as stopping every attached reconnect loop.
    #[cfg(all(feature = "sync-sender-qwp-ws", feature = "_oidc", any(unix, windows)))]
    #[test]
    fn manual_drainer_retires_slot_on_a_closed_oidc_provider() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let mut config = test_config();
        config.qwp_ws.reconnect_initial_backoff =
            ConfigSetting::new_default(Duration::from_millis(1));
        config.qwp_ws.token_provider = Some(crate::token_provider::TokenProvider::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            Err::<String, _>(crate::oidc::OidcError::cancelled(
                "The OIDC authentication provider is closed.",
            ))
        }));
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(drainers.drive_once());
        thread::sleep(Duration::from_millis(20));
        assert!(
            !drainers.drive_once(),
            "a slot retired on a closed provider must not be retried"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            !has_failed_sentinel(&slot_dir),
            "the slot stays recoverable"
        );
        let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
        assert!(last_error.contains("closed"), "{last_error}");

        // The queued frame is still there for the next session.
        let queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
        assert!(!orphan_queue_drained(&queue));
    }

    /// Regression: a provider that returns `InvalidApiCall` signals a failure
    /// retrying can never clear. The foreground stops on it; an orphan drainer
    /// must retire the slot for the session too instead of polling forever.
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_retires_slot_on_an_invalid_api_call_provider() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let mut config = test_config();
        config.qwp_ws.reconnect_initial_backoff =
            ConfigSetting::new_default(Duration::from_millis(1));
        config.qwp_ws.token_provider = Some(crate::token_provider::TokenProvider::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            Err::<String, _>(crate::Error::new(
                ErrorCode::InvalidApiCall,
                "provider permanently broken",
            ))
        }));
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(drainers.drive_once());
        thread::sleep(Duration::from_millis(20));
        assert!(
            !drainers.drive_once(),
            "a slot retired on a permanently failed provider must not be retried"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            !has_failed_sentinel(&slot_dir),
            "the slot stays recoverable"
        );
        let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
        assert!(last_error.contains("permanently broken"), "{last_error}");

        let queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
        assert!(!orphan_queue_drained(&queue));
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_retires_slot_on_provider_failure_after_upgrade_401() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("orphan did not connect to the 401 fixture: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                assert_ne!(n, 0, "upgrade request ended before its headers");
                request.extend_from_slice(&chunk[..n]);
            }
            assert!(
                String::from_utf8(request)
                    .unwrap()
                    .to_ascii_lowercase()
                    .contains("authorization: bearer stale"),
                "orphan must have presented the stale credential"
            );
            stream
                .write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let mut config = test_config();
        config.port = port.to_string();
        config.qwp_ws.reconnect_initial_backoff =
            ConfigSetting::new_default(Duration::from_millis(1));
        config.qwp_ws.token_provider = Some(crate::token_provider::TokenProvider::new(move || {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok("stale".to_string())
            } else {
                Err(crate::Error::new(
                    ErrorCode::InvalidApiCall,
                    "provider permanently broken",
                ))
            }
        }));
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(drainers.drive_once());
        server.join().unwrap();
        let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
        assert!(last_error.contains("HTTP 401"), "{last_error}");
        assert!(
            last_error.contains("provider permanently broken"),
            "{last_error}"
        );
        thread::sleep(Duration::from_millis(20));
        assert!(
            !drainers.drive_once(),
            "the provider contract failure must retire this orphan slot"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(!has_failed_sentinel(&slot_dir));
        let queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
        assert!(
            !orphan_queue_drained(&queue),
            "queued frames must remain recoverable"
        );
    }

    /// Answers every WebSocket upgrade with `status`, counting each rejection
    /// before it answers, until dropped.
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    struct RejectingServer {
        port: u16,
        rejections: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    impl RejectingServer {
        fn spawn(status: &'static str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let rejections = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let handle = thread::spawn({
                let rejections = Arc::clone(&rejections);
                let stop = Arc::clone(&stop);
                move || {
                    while !stop.load(Ordering::Acquire) {
                        let mut stream = match listener.accept() {
                            Ok((stream, _)) => stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(1));
                                continue;
                            }
                            Err(e) => panic!("rejecting server failed: {e}"),
                        };
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut chunk = [0u8; 1024];
                        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => request.extend_from_slice(&chunk[..n]),
                            }
                        }
                        rejections.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(
                            format!(
                                "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\
                                 Connection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        );
                    }
                }
            });
            Self {
                port,
                rejections,
                stop,
                handle: Some(handle),
            }
        }

        fn rejections(&self) -> usize {
            self.rejections.load(Ordering::SeqCst)
        }
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    impl Drop for RejectingServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    fn rejected_credential_config(server: &RejectingServer, rotating: bool) -> OrphanDrainerConfig {
        let mut config = test_config();
        config.port = server.port.to_string();
        config.qwp_ws.reconnect_initial_backoff =
            ConfigSetting::new_default(Duration::from_millis(1));
        config.qwp_ws.reconnect_max_backoff = ConfigSetting::new_default(Duration::from_millis(5));
        config.qwp_ws.reconnect_max_duration =
            ConfigSetting::new_default(Duration::from_millis(300));
        if rotating {
            config.qwp_ws.token_provider = Some(crate::token_provider::TokenProvider::new(|| {
                Ok::<_, crate::Error>("rotating".to_string())
            }));
        } else {
            config.auth_header = Some(zeroize::Zeroizing::new("Bearer static".to_string()));
        }
        config
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    fn assert_retired_on_disk(slot_dir: &Path, sf_dir: &Path, reason: &str) {
        let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
        assert!(
            last_error.contains("given up for this session"),
            "{last_error}"
        );
        assert!(last_error.contains(reason), "{last_error}");
        assert!(
            !has_failed_sentinel(slot_dir),
            "a retired slot stays recoverable"
        );
        let queue = SfaSlotQueue::open(slot_options(sf_dir, "orphan")).unwrap();
        assert!(
            !orphan_queue_drained(&queue),
            "queued frames must remain for the next session"
        );
    }

    /// Spec §8.3: a static credential is rejected the same way every
    /// time, so the first rejection retires the slot -- for this session
    /// only, keeping it on disk. Adoption used to retry it forever.
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_retires_slot_when_the_server_rejects_a_static_credential() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let server = RejectingServer::spawn("403 Forbidden");
        let config = rejected_credential_config(&server, false);
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(drainers.drive_once());
        thread::sleep(Duration::from_millis(20));
        assert!(
            !drainers.drive_once(),
            "a slot whose static credential was rejected must not be retried"
        );
        assert_eq!(server.rejections(), 1);
        assert_retired_on_disk(&slot_dir, &sf_dir, "HTTP status 403");
    }

    /// Spec §8.3: a rotating credential is ridden out -- at least six
    /// rejections that persist for min(reconnect_max_duration, 5 min) --
    /// before the slot is retired.
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_rides_out_rejections_of_a_rotating_credential() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let server = RejectingServer::spawn("401 Unauthorized");
        let config = rejected_credential_config(&server, true);
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        let started = Instant::now();
        while !(drainers.pending.is_empty() && drainers.active.is_empty()) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the slot was never retired after {} rejections",
                server.rejections()
            );
            if !drainers.drive_once() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(
            server.rejections() >= OrphanAuthRideOut::MIN_REJECTIONS as usize,
            "retired after only {} rejections",
            server.rejections()
        );
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "retired before the rejections persisted for the dwell"
        );
        assert_retired_on_disk(&slot_dir, &sf_dir, "HTTP status 401");
    }

    /// The background pool applies the same rule as the manual drainers.
    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn background_drainer_retires_slot_after_the_rejection_rule() {
        for rotating in [false, true] {
            let temp = TempDir::new().unwrap();
            let sf_dir = temp.path().join("sf-root");
            let slot_dir = create_queued_orphan(&sf_dir, "orphan");
            let server = RejectingServer::spawn("401 Unauthorized");
            let config = rejected_credential_config(&server, rotating);
            let mut pool = OrphanDrainerPool::start(vec![slot_dir.clone()], 1, config).unwrap();

            let deadline = Instant::now() + Duration::from_secs(10);
            while !pool.threads.iter().all(|(thread, _)| thread.is_finished()) {
                assert!(Instant::now() < deadline, "the slot was never retired");
                thread::sleep(Duration::from_millis(5));
            }
            pool.close();
            if rotating {
                assert!(server.rejections() >= OrphanAuthRideOut::MIN_REJECTIONS as usize);
            } else {
                assert_eq!(server.rejections(), 1);
            }
            assert_retired_on_disk(&slot_dir, &sf_dir, "HTTP status 401");
        }
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_connect_is_invisible_to_foreground_events() {
        let temp = TempDir::new().unwrap();
        let sf_dir = temp.path().join("sf-root");
        let slot_dir = create_queued_orphan(&sf_dir, "orphan");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let source = Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
        let mut config = test_config();
        config.port = port.to_string();
        config.qwp_ws.conn_events = Some(Arc::clone(&source));
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir], 1, config).unwrap();

        assert!(drainers.drive_once());

        assert_eq!(
            source.next_attempt(),
            1,
            "manual orphan connects must not consume foreground attempt numbers"
        );
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", any(unix, windows)))]
    #[test]
    fn manual_drainer_retries_once_after_sanitizing_sealed_residue() {
        let temp = TempDir::new().unwrap();
        let slot_dir = temp.path().join("orphan");
        fs::create_dir(&slot_dir).unwrap();
        let sealed_path = spare_segment_path(&slot_dir, 0);
        let active_path = spare_segment_path(&slot_dir, 1);
        let mut sealed = SfaSegment::create_new_manifested(&sealed_path, 0, 256, 0).unwrap();
        sealed.try_append(b"orphaned").unwrap();
        drop(sealed);
        let append_offset = scan_file(&sealed_path).unwrap().append_offset as usize;
        let mut bytes = fs::read(&sealed_path).unwrap();
        bytes[append_offset] = 0xa5;
        fs::write(&sealed_path, bytes).unwrap();
        drop(SfaSegment::create_new_manifested(&active_path, 1, 256, 0).unwrap());
        drop(SfManifest::create(&slot_dir, 0, 1).unwrap());
        let mut watermark = SfaAckWatermark::open(&slot_dir).unwrap();
        watermark.write(-1).unwrap();
        watermark.sync_data().unwrap();
        drop(watermark);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = test_config();
        config.port = port.to_string();
        let mut drainers = ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

        assert!(drainers.drive_once());

        assert_eq!(scan_file(&sealed_path).unwrap().torn_tail_bytes, 0);
        assert!(
            !has_failed_sentinel(&slot_dir),
            "the first sanitized-residue incident must be retried, not poisoned"
        );
        assert!(slot_dir.join(LAST_ERROR_NAME).exists());
    }

    #[cfg(all(feature = "sync-sender-qwp-ws", unix))]
    #[test]
    fn manual_drainer_marks_recovery_failure_failed_without_network() {
        let temp = TempDir::new().unwrap();
        let slot_dir = temp.path().join("orphan");
        fs::create_dir(&slot_dir).unwrap();
        let segment_path = initial_segment_path(&slot_dir);
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        fs::write(&segment_path, bytes).unwrap();
        let mut drainers =
            ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, test_config()).unwrap();

        assert!(drainers.drive_once());
        assert!(has_failed_sentinel(&slot_dir));
        assert!(
            !segment_path.exists(),
            "manifest-less corruption must leave the .sfa scan"
        );
        assert!(
            segment_path.with_extension("sfa.corrupt").exists(),
            "quarantine must preserve the corrupt bytes for diagnosis"
        );
        assert!(!drainers.drive_once());
    }

    #[test]
    fn sanitize_orphan_diagnostic_text_enforces_printable_ascii_and_1024_byte_cap() {
        let hostile = format!(
            "  \x00prefix\r\n\t\x1b[31mred\x1b[0m\u{00E9}\u{202E}\x7f {}",
            "A".repeat(2_048)
        );
        let sanitized = sanitize_orphan_diagnostic_text(&hostile);
        assert!(
            sanitized.len() <= MAX_ORPHAN_DIAGNOSTIC_BYTES,
            "sanitized len {} exceeded {}",
            sanitized.len(),
            MAX_ORPHAN_DIAGNOSTIC_BYTES
        );
        assert_eq!(sanitized.len(), MAX_ORPHAN_DIAGNOSTIC_BYTES);
        assert!(
            sanitized.bytes().all(|b| (0x20..=0x7E).contains(&b)),
            "sanitized text contained non-printable or non-ASCII bytes: {sanitized:?}"
        );
        assert!(sanitized.starts_with("  prefix [31mred[0m AAAA"));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\t'));
        assert!(!sanitized.contains('\0'));
        assert!(!sanitized.contains('\x1b'));
    }

    #[test]
    fn hardened_file_name_and_device_path_validation_blocks_windows_devices() {
        for blocked in [
            "",
            ".",
            "..",
            "CON",
            "con",
            "con.txt",
            "NUL",
            "PRN.log",
            "AUX",
            "COM1",
            "com9.dat",
            "LPT1",
            "lpt9",
            "foo:stream",
            "a/b",
            r"a\b",
            "bad\0name",
            "trailing.",
            "trailing ",
        ] {
            let err = validate_hardened_file_name(blocked)
                .expect_err(&format!("must reject unsafe file name {blocked:?}"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        for allowed in [FAILED_SENTINEL_NAME, ".last_error", "ordinary.txt"] {
            assert!(
                validate_hardened_file_name(allowed).is_ok(),
                "must accept safe file name {allowed:?}"
            );
        }

        for blocked_dir in [
            r"\\.\pipe\orphan",
            r"\\.\NUL",
            r"//./pipe/orphan",
            r"\\?\pipe\orphan",
            r"\\?\GLOBALROOT\Device\Null",
        ] {
            assert!(
                is_windows_device_path(blocked_dir),
                "must reject Windows device path {blocked_dir:?}"
            );
        }
        assert!(!is_windows_device_path("/tmp/sf/slot"));
        assert!(!is_windows_device_path(r"C:\sf\slot"));
    }

    #[cfg(unix)]
    #[test]
    fn hardened_diagnostic_writes_reject_symlinks_fifos_and_enforce_0600() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = TempDir::new().unwrap();
        let slot_dir = temp.path().join("slot");
        fs::create_dir(&slot_dir).unwrap();
        let decoy = temp.path().join("decoy.txt");
        fs::write(&decoy, "untouched").unwrap();

        // Pre-planted symlinks for `.failed` and `.last_error` must be refused.
        let failed_link = slot_dir.join(FAILED_SENTINEL_NAME);
        symlink(&decoy, &failed_link).unwrap();
        let err = mark_failed(&slot_dir, "should not follow symlink").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");
        assert!(
            !has_failed_sentinel(&slot_dir),
            "symlinked .failed must not be treated as a regular failed sentinel"
        );
        fs::remove_file(&failed_link).unwrap();

        #[cfg(feature = "sync-sender-qwp-ws")]
        {
            let last_error_link = slot_dir.join(LAST_ERROR_NAME);
            symlink(&decoy, &last_error_link).unwrap();
            let err = record_last_error(&slot_dir, "should not follow symlink", true).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
            assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");
            fs::remove_file(&last_error_link).unwrap();

            // Pre-planted FIFO must fail immediately without blocking.
            let fifo_path = slot_dir.join(LAST_ERROR_NAME);
            let c_path = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `c_path` is a valid NUL-terminated path string.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            let err = record_last_error(&slot_dir, "fifo must be rejected", true).unwrap_err();
            assert!(
                err.raw_os_error() == Some(libc::ENXIO)
                    || err.kind() == io::ErrorKind::InvalidInput,
                "unexpected FIFO rejection error: {err:?}"
            );
            fs::remove_file(&fifo_path).unwrap();

            // Pre-existing loose regular file (0o644) must be tightened to 0o600.
            let regular = slot_dir.join(LAST_ERROR_NAME);
            fs::write(&regular, "old").unwrap();
            fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();
            record_last_error(
                &slot_dir,
                "[terminal, preserved] secret\r\nline\u{00E9}",
                true,
            )
            .unwrap();
            let mode = fs::symlink_metadata(&regular).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            assert_eq!(
                fs::read_to_string(&regular).unwrap(),
                "[terminal, preserved] secret line"
            );
        }

        // Newly created `.failed` must have 0o600 permissions and sanitized text.
        mark_failed(&slot_dir, "corrupt\x00\nsegment").unwrap();
        let failed_path = slot_dir.join(FAILED_SENTINEL_NAME);
        let mode = fs::symlink_metadata(&failed_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&failed_path).unwrap(), "corrupt segment");
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    mod managed_orphan_tests {
        use super::*;
        use crate::discovery::seam::{DiscoveryClient, WatchHandle, WatchListener};
        use crate::discovery::tls::TlsRootsReloader;
        use crate::discovery::types::{
            Binding, Cursor, DiscoveryOutcome, DiscoverySnapshot, GrantRef, Incarnation, IntentRef,
            ObservedScopePins, ParsedQwpOrigin, PrimaryProjection, ReasonCode, Scope, TlsPeerName,
        };
        use crate::error::ManagedHandshakeRefusal;
        use crate::ingress::CertificateAuthority;
        use crate::ingress::conf::DurableAckTiers;
        use std::num::NonZeroU64;
        use std::sync::Condvar;

        struct ScriptedOrphanDiscoveryClient {
            outcomes: Mutex<VecDeque<DiscoveryOutcome>>,
            lookups: AtomicUsize,
            block_lookup_until_abort: AtomicBool,
            lookup_parked: (Mutex<bool>, Condvar),
        }

        impl ScriptedOrphanDiscoveryClient {
            fn new(outcomes: Vec<DiscoveryOutcome>) -> Self {
                Self {
                    outcomes: Mutex::new(VecDeque::from(outcomes)),
                    lookups: AtomicUsize::new(0),
                    block_lookup_until_abort: AtomicBool::new(false),
                    lookup_parked: (Mutex::new(false), Condvar::new()),
                }
            }

            fn wait_until_lookup_parked(&self, timeout: Duration) {
                let deadline = Instant::now() + timeout;
                let (lock, cv) = &self.lookup_parked;
                let mut parked = lock.lock().unwrap();
                while !*parked {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for lookup_fresh to park");
                    let (guard, _) = cv.wait_timeout(parked, rem).unwrap();
                    parked = guard;
                }
            }
        }

        impl DiscoveryClient for ScriptedOrphanDiscoveryClient {
            fn lookup_fresh(
                &self,
                timeout: Duration,
                abort: &LookupAbortHandle,
            ) -> DiscoveryOutcome {
                self.lookups.fetch_add(1, Ordering::Relaxed);
                if self.block_lookup_until_abort.load(Ordering::Acquire) {
                    {
                        let (lock, cv) = &self.lookup_parked;
                        let mut parked = lock.lock().unwrap();
                        *parked = true;
                        cv.notify_all();
                    }
                    let deadline = Instant::now()
                        .checked_add(timeout)
                        .unwrap_or_else(Instant::now);
                    if abort.sleep_until(deadline) {
                        return DiscoveryOutcome::Cancelled(crate::Error::new(
                            ErrorCode::Cancelled,
                            "orphan lookup aborted",
                        ));
                    }
                }
                self.outcomes
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::BootPending,
                        quorum_unavailable: false,
                        detail: "no active primary".to_owned(),
                    })
            }

            fn watch(
                &self,
                _after_cursor: Option<Cursor>,
                _attach_delay: Duration,
                _listener: Arc<dyn WatchListener>,
                _parent_stop: Option<LookupAbortHandle>,
            ) -> crate::Result<WatchHandle> {
                Ok(WatchHandle::noop())
            }

            fn pinned_scope(&self) -> ObservedScopePins {
                ObservedScopePins::default()
            }

            fn close(&self) {}
        }

        fn test_roots(roots_path: Option<PathBuf>) -> Arc<TlsRootsReloader> {
            #[cfg(feature = "tls-webpki-certs")]
            let ca = CertificateAuthority::WebpkiRoots;
            #[cfg(all(not(feature = "tls-webpki-certs"), feature = "tls-native-certs"))]
            let ca = CertificateAuthority::OsRoots;
            Arc::new(TlsRootsReloader::new(roots_path, None, ca).unwrap())
        }

        fn test_cursor(index: u64) -> Cursor {
            Cursor {
                authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                database_id: Some("22222222-2222-4222-8222-222222222222".to_owned()),
                term: NonZeroU64::new(1).unwrap(),
                leader_id: 1,
                index: NonZeroU64::new(index).unwrap(),
            }
        }

        fn active_snapshot(port: u16, index: u64) -> Arc<DiscoverySnapshot> {
            let origin =
                ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{port}/api/v4/write")).unwrap();
            let tls_identity = TlsPeerName::parse("localhost").unwrap();
            let binding = Box::new(Binding {
                scope: Scope {
                    authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                    cluster: "test-cluster".to_owned(),
                    storage_namespace: format!("sha256:{}", "a".repeat(64)),
                },
                database_id: "22222222-2222-4222-8222-222222222222".to_owned(),
                active_intent: IntentRef {
                    operation_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                    intent_digest: "b".repeat(64),
                },
                epoch: NonZeroU64::new(1).unwrap(),
                grant: GrantRef {
                    operation_id: "44444444-4444-4444-8444-444444444444".to_owned(),
                    order: NonZeroU64::new(1).unwrap(),
                    owner: Incarnation {
                        node_id: "55555555-5555-4555-8555-555555555555".to_owned(),
                        generation: NonZeroU64::new(1).unwrap(),
                    },
                },
                endpoint_revision: NonZeroU64::new(1).unwrap(),
                qwp_origin: origin,
                tls_identity,
            });
            Arc::new(DiscoverySnapshot {
                cursor: test_cursor(index),
                primary: PrimaryProjection::Active { binding },
                servers: Vec::new(),
            })
        }

        fn managed_orphan_config(
            client: Arc<dyn DiscoveryClient>,
            roots: Arc<TlsRootsReloader>,
            connect_timeout: Duration,
        ) -> OrphanDrainerConfig {
            let qwp_ws = QwpWsConfig {
                sf_max_segment_bytes: ConfigSetting::new_default(256),
                sf_max_total_bytes: ConfigSetting::new_default(Some(1024)),
                connect_timeout: ConfigSetting::new_specified(Some(connect_timeout)),
                request_durable_ack: ConfigSetting::new_specified(
                    DurableAckTiers::LegacyReplicated,
                ),
                reconnect_initial_backoff: ConfigSetting::new_default(Duration::from_millis(10)),
                reconnect_max_backoff: ConfigSetting::new_default(Duration::from_millis(20)),
                ..QwpWsConfig::default()
            };
            OrphanDrainerConfig::new_managed(
                ManagedQwpWsInputs {
                    client,
                    roots,
                    attach_delay: Duration::from_millis(1_000),
                },
                &qwp_ws,
                None,
            )
        }

        fn tls_fixture_bytes(name: &str) -> Vec<u8> {
            let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            path.pop();
            path.push("tls_certs");
            path.push(name);
            fs::read(path).unwrap()
        }

        fn graceful_tls_shutdown(
            conn: &mut rustls::ServerConnection,
            tcp: &mut std::net::TcpStream,
        ) {
            conn.send_close_notify();
            while conn.wants_write() {
                match conn.write_tls(tcp) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tcp.flush();
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(200)));
            let deadline = Instant::now() + Duration::from_millis(200);
            let mut drain = [0u8; 256];
            while Instant::now() < deadline {
                match tcp.read(&mut drain) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        fn spawn_tls_http_responder(responses: Vec<&'static str>) -> (u16, thread::JoinHandle<()>) {
            use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
            let cert_pem = tls_fixture_bytes("server.crt");
            let key_pem = tls_fixture_bytes("server.key");
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
            let server_cfg = Arc::new(
                crate::tls_crypto::server_config_builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                for response in responses {
                    let (mut tcp, _) = listener.accept().unwrap();
                    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    let mut handshake_ok = true;
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf) {
                            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Ok(0) | Err(_) => {
                                handshake_ok = false;
                                break;
                            }
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    if handshake_ok {
                        let _ = tls.write_all(response.as_bytes());
                        let _ = tls.flush();
                        graceful_tls_shutdown(&mut conn, &mut tcp);
                    }
                }
            });
            (port, handle)
        }

        #[test]
        fn orphan_terminal_outcome_classifies_cancelled_preserved_and_local_unrecoverable() {
            let cancelled = crate::Error::new(ErrorCode::Cancelled, "hub closed");
            assert!(matches!(
                classify_orphan_terminal_outcome(Some(&cancelled), None),
                OrphanDriveOutcome::Stopped
            ));

            let local = crate::Error::new(ErrorCode::StoreResendRequired, "torn dict");
            assert!(matches!(
                classify_orphan_terminal_outcome(Some(&local), None),
                OrphanDriveOutcome::Unrecoverable(reason) if reason.contains("torn dict")
            ));

            let refused = crate::Error::new(ErrorCode::DiscoveryRefused, "identity conflict");
            let non_retriable_mhr = crate::Error::new(
                ErrorCode::ManagedHandshakeRefused,
                "HTTP 503 unsupported_configuration",
            )
            .with_managed_handshake_refusal(ManagedHandshakeRefusal::new(
                false,
                Some(503),
                Some("unsupported_configuration".to_owned()),
                None,
            ));
            let discovery_proto =
                crate::Error::new(ErrorCode::ProtocolError, "malformed mc/1 frame")
                    .with_discovery_protocol_error();
            let raft_fork = crate::Error::new(ErrorCode::ProtocolError, "raft history fork")
                .with_raft_history_fork();

            for err in [refused, non_retriable_mhr, discovery_proto, raft_fork] {
                match classify_orphan_terminal_outcome(Some(&err), None) {
                    OrphanDriveOutcome::Terminal(reason) => {
                        assert!(
                            reason.starts_with(TERMINAL_PRESERVED_PREFIX),
                            "expected [terminal, preserved] prefix, got {reason:?}"
                        );
                    }
                    other => panic!(
                        "expected Terminal for {:?}, got {}",
                        err.code(),
                        other.describe()
                    ),
                }
            }
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_open_terminal_errors_preserve_slot_without_failed_sentinel() {
            let refused_snap = Arc::new(DiscoverySnapshot {
                cursor: test_cursor(5),
                primary: PrimaryProjection::BindingRefused {
                    reason: ReasonCode::IdentityConflict,
                },
                servers: Vec::new(),
            });
            let cases: Vec<(&str, DiscoveryOutcome)> = vec![
                ("binding_refused", DiscoveryOutcome::Ok(refused_snap)),
                (
                    "discovery_refused",
                    DiscoveryOutcome::Refused {
                        error_code: None,
                        reason: ReasonCode::IdentityConflict,
                        http_status: Some(403),
                        detail: "wrong authority".to_owned(),
                    },
                ),
                (
                    "discovery_protocol",
                    DiscoveryOutcome::Protocol(
                        crate::Error::new(ErrorCode::ProtocolError, "bad discovery envelope")
                            .with_discovery_protocol_error(),
                    ),
                ),
                (
                    "raft_fork",
                    DiscoveryOutcome::Protocol(
                        crate::Error::new(ErrorCode::ProtocolError, "raft fork detected")
                            .with_raft_history_fork(),
                    ),
                ),
            ];

            for (label, outcome) in cases {
                let temp = TempDir::new().unwrap();
                let sf_dir = temp.path().join("sf");
                let slot_dir = create_queued_orphan(&sf_dir, "orphan");
                let client = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![outcome]));
                let config =
                    managed_orphan_config(client, test_roots(None), Duration::from_millis(200));
                let mut drainers =
                    ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

                assert!(drainers.drive_once(), "{label}: open must run");
                assert!(
                    !drainers.drive_once(),
                    "{label}: terminal orphan must retire without requeue"
                );
                assert!(
                    !has_failed_sentinel(&slot_dir),
                    "{label}: terminal discovery error must not write .failed"
                );
                let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
                assert!(
                    last_error.starts_with(TERMINAL_PRESERVED_PREFIX),
                    "{label}: expected [terminal, preserved], got {last_error:?}"
                );
                let queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
                assert!(
                    !orphan_queue_drained(&queue),
                    "{label}: queued .sfa rows must remain preserved on disk"
                );
            }
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_open_cancelled_exits_stopped_without_last_error_or_failed() {
            let temp = TempDir::new().unwrap();
            let sf_dir = temp.path().join("sf");
            let slot_dir = create_queued_orphan(&sf_dir, "orphan");
            let client = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![
                DiscoveryOutcome::Cancelled(crate::Error::new(
                    ErrorCode::Cancelled,
                    "shared hub shutdown",
                )),
            ]));
            let config =
                managed_orphan_config(client, test_roots(None), Duration::from_millis(200));
            let mut drainers =
                ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

            assert!(drainers.drive_once());
            assert!(!drainers.drive_once());
            assert!(
                !slot_dir.join(LAST_ERROR_NAME).exists(),
                "Cancelled must exit Stopped without writing .last_error"
            );
            assert!(
                !has_failed_sentinel(&slot_dir),
                "Cancelled must not write .failed"
            );
            let queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
            assert!(!orphan_queue_drained(&queue));
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_open_retries_unavailable_socket_and_coord_tls_without_failed() {
            let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let dead_port = dead_listener.local_addr().unwrap().port();
            drop(dead_listener);

            let cases: Vec<(&str, DiscoveryOutcome)> = vec![
                (
                    "discovery_unavailable",
                    DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::AuthorityUnavailable,
                        quorum_unavailable: true,
                        detail: "quorum lost".to_owned(),
                    },
                ),
                (
                    "coord_tls_error",
                    DiscoveryOutcome::Tls(
                        crate::Error::new(ErrorCode::TlsError, "coordinator cert expired")
                            .with_coordinator_tls_error(),
                    ),
                ),
                (
                    "transient_data_plane_socket_error",
                    DiscoveryOutcome::Ok(active_snapshot(dead_port, 3)),
                ),
            ];

            for (label, outcome) in cases {
                let temp = TempDir::new().unwrap();
                let sf_dir = temp.path().join("sf");
                let slot_dir = create_queued_orphan(&sf_dir, "orphan");
                let client = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![outcome]));
                let mut config =
                    managed_orphan_config(client, test_roots(None), Duration::from_millis(80));
                config.qwp_ws.reconnect_initial_backoff =
                    ConfigSetting::new_default(Duration::from_secs(3600));
                let mut drainers =
                    ManualOrphanDrainers::new(vec![slot_dir.clone()], 1, config).unwrap();

                assert!(drainers.drive_once(), "{label}: first attempt must run");
                assert!(
                    !drainers.drive_once(),
                    "{label}: RetryLater slot must be requeued behind backoff gate"
                );
                assert!(
                    !drainers.pending.is_empty(),
                    "{label}: RetryLater slot must remain pending for retry"
                );
                assert!(
                    !has_failed_sentinel(&slot_dir),
                    "{label}: RetryLater must not write .failed"
                );
                let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
                assert!(
                    last_error.starts_with(RETRY_LATER_PREFIX),
                    "{label}: expected [retry_later], got {last_error:?}"
                );
            }
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_data_plane_tls_error_reloads_ca_and_non_retriable_refusal_is_terminal() {
            // Connection 1 fails TLS handshake against the expired CA -> data-plane TlsError
            // -> RetryLater (zero .failed). After rotating the CA file on disk, Connection 2
            // reloads the valid CA via TlsRootsReloader and receives 503 unsupported_configuration
            // -> Terminal with [terminal, preserved] (zero .failed).
            let (port, server) = spawn_tls_http_responder(vec![
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 503 Service Unavailable\r\nX-QuestDB-Error-Code: unsupported_configuration\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ]);

            let temp = TempDir::new().unwrap();
            let sf_dir = temp.path().join("sf");
            let slot_dir = create_queued_orphan(&sf_dir, "orphan");
            let ca_path = temp.path().join("ca.pem");
            // Seed with the non-CA leaf cert so TlsRootsReloader initializes,
            // while the TLS handshake fails with UnknownIssuer (data-plane TlsError).
            fs::write(&ca_path, tls_fixture_bytes("server.crt")).unwrap();

            let roots = test_roots(Some(ca_path.clone()));
            let client = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(active_snapshot(port, 1)),
                DiscoveryOutcome::Ok(active_snapshot(port, 2)),
            ]));
            let config = managed_orphan_config(client, roots, Duration::from_secs(5));
            let mut ride_out = config.auth_ride_out(&slot_dir);

            // Attempt 1: expired CA triggers data-plane TlsError -> RetryLater.
            match OrphanDrainer::open(slot_dir.clone(), &config, &mut ride_out) {
                OrphanOpenOutcome::RetryLater(reason) => {
                    assert!(
                        reason.starts_with(RETRY_LATER_PREFIX),
                        "expected [retry_later], got {reason:?}"
                    );
                }
                other => panic!(
                    "expected RetryLater on data-plane TlsError, got {}",
                    other.describe()
                ),
            }
            assert!(!has_failed_sentinel(&slot_dir));

            // Rotate CA file on disk to the server's real root CA.
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();

            // Attempt 2: TlsRootsReloader reloads valid CA; server returns non-retriable 503 -> Terminal.
            match OrphanDrainer::open(slot_dir.clone(), &config, &mut ride_out) {
                OrphanOpenOutcome::Terminal(reason) => {
                    assert!(
                        reason.starts_with(TERMINAL_PRESERVED_PREFIX),
                        "expected [terminal, preserved], got {reason:?}"
                    );
                    assert!(
                        reason.contains("unsupported_configuration"),
                        "expected unsupported_configuration detail: {reason:?}"
                    );
                    record_last_error(&slot_dir, &reason, true).unwrap();
                }
                other => panic!(
                    "expected Terminal on 503 unsupported_configuration, got {}",
                    other.describe()
                ),
            }
            assert!(!has_failed_sentinel(&slot_dir));
            let recorded = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
            assert!(recorded.starts_with(TERMINAL_PRESERVED_PREFIX));

            server.join().unwrap();
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_retriable_429_refusal_classifies_retry_later_without_failed() {
            use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
            let cert_pem = tls_fixture_bytes("server.crt");
            let key_pem = tls_fixture_bytes("server.key");
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
            let server_cfg = Arc::new(
                crate::tls_crypto::server_config_builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let stop_server = Arc::new(AtomicBool::new(false));
            let server_stop = Arc::clone(&stop_server);
            let responses_sent = Arc::new(AtomicUsize::new(0));
            let server_responses_sent = Arc::clone(&responses_sent);
            let server = thread::spawn(move || {
                while !server_stop.load(Ordering::Acquire) {
                    let mut tcp = match listener.accept() {
                        Ok((tcp, _)) => tcp,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        Err(_) => break,
                    };
                    tcp.set_nonblocking(false).unwrap();
                    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    let mut ok = true;
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf) {
                            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Ok(0) | Err(_) => {
                                ok = false;
                                break;
                            }
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    if ok {
                        let write_res = tls
                            .write_all(
                                b"HTTP/1.1 429 Too Many Requests\r\n\
                                  X-QuestDB-Error-Code: overloaded\r\n\
                                  Content-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .and_then(|()| tls.flush());
                        if write_res.is_ok() {
                            server_responses_sent.fetch_add(1, Ordering::Release);
                        }
                        graceful_tls_shutdown(&mut conn, &mut tcp);
                    }
                }
            });

            let temp = TempDir::new().unwrap();
            let sf_dir = temp.path().join("sf");
            let slot_dir = create_queued_orphan(&sf_dir, "orphan");
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();

            let roots = test_roots(Some(ca_path));
            let client = Arc::new(ScriptedOrphanDiscoveryClient::new(
                (1..=32)
                    .map(|idx| DiscoveryOutcome::Ok(active_snapshot(port, idx)))
                    .collect(),
            ));
            let config = managed_orphan_config(client, roots, Duration::from_millis(2_000));
            let mut ride_out = config.auth_ride_out(&slot_dir);

            match OrphanDrainer::open(slot_dir.clone(), &config, &mut ride_out) {
                OrphanOpenOutcome::RetryLater(reason) => {
                    assert!(
                        reason.starts_with(RETRY_LATER_PREFIX),
                        "expected [retry_later] on 429, got {reason:?}"
                    );
                }
                other => panic!(
                    "expected RetryLater on retriable 429, got {}",
                    other.describe()
                ),
            }
            assert!(
                responses_sent.load(Ordering::Acquire) >= 1,
                "expected at least one TLS HTTP 429 response to be observed and retried"
            );
            assert!(!has_failed_sentinel(&slot_dir));

            // Directly verify retriable ManagedHandshakeRefused(429) preserves the 429 detail.
            let retriable_429 =
                crate::Error::new(ErrorCode::ManagedHandshakeRefused, "HTTP 429 overloaded")
                    .with_managed_handshake_refusal(ManagedHandshakeRefusal::new(
                        true,
                        Some(429),
                        Some("overloaded".to_owned()),
                        None,
                    ));
            let mut direct_ride_out = config.auth_ride_out(&slot_dir);
            match classify_orphan_open_error(retriable_429, None, None, &mut direct_ride_out) {
                OrphanOpenOutcome::RetryLater(reason) => {
                    assert!(
                        reason.starts_with(RETRY_LATER_PREFIX) && reason.contains("429"),
                        "expected [retry_later] with 429 detail, got {reason:?}"
                    );
                }
                other => panic!(
                    "expected RetryLater on direct retriable 429, got {}",
                    other.describe()
                ),
            }

            stop_server.store(true, Ordering::Release);
            server.join().unwrap();
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn pool_close_by_deadline_aborts_blocked_managed_dial_without_writing_last_error() {
            let temp = TempDir::new().unwrap();
            let sf_dir = temp.path().join("sf");
            let slot_dir = create_queued_orphan(&sf_dir, "orphan");

            let client = Arc::new(ScriptedOrphanDiscoveryClient::new(Vec::new()));
            client
                .block_lookup_until_abort
                .store(true, Ordering::Release);
            let config =
                managed_orphan_config(client.clone(), test_roots(None), Duration::from_secs(15));
            let mut pool = OrphanDrainerPool::start(vec![slot_dir.clone()], 1, config).unwrap();

            // Prove the managed orphan worker is parked inside lookup_fresh before closing.
            client.wait_until_lookup_parked(Duration::from_secs(5));

            let started = Instant::now();
            pool.close_by_deadline(Instant::now());
            let elapsed = started.elapsed();

            assert!(
                elapsed < Duration::from_secs(3),
                "close_by_deadline must wake blocked managed dial via root_abort, took {elapsed:?}"
            );
            assert!(pool.threads.is_empty());
            assert!(
                !slot_dir.join(LAST_ERROR_NAME).exists(),
                "aborted close must not write .last_error"
            );
            assert!(
                !has_failed_sentinel(&slot_dir),
                "aborted close must not write .failed"
            );
            let queue = SfaSlotQueue::open(slot_options(&sf_dir, "orphan")).unwrap();
            assert!(!orphan_queue_drained(&queue));
        }

        #[test]
        fn pool_close_by_deadline_allows_graceful_finish_before_abort() {
            let stop = Arc::new(AtomicBool::new(false));
            let root_abort = LookupAbortHandle::new();
            let observed_stopped = Arc::new(AtomicBool::new(true));
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let w_stop = Arc::clone(&stop);
            let w_abort = root_abort.clone();
            let w_obs = Arc::clone(&observed_stopped);
            let worker = thread::spawn(move || {
                thread::sleep(Duration::from_millis(30));
                w_obs.store(
                    w_stop.load(Ordering::Acquire) || w_abort.is_aborted(),
                    Ordering::Release,
                );
                done_tx.send(()).unwrap();
            });
            let mut pool = OrphanDrainerPool {
                stop,
                root_abort,
                threads: vec![(worker, Arc::new(TrafficGate::default()))],
            };

            pool.close_by_deadline(Instant::now() + Duration::from_secs(5));

            done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(!observed_stopped.load(Ordering::Acquire));
            assert!(pool.root_abort.is_aborted());
            assert!(pool.threads.is_empty());
        }

        #[test]
        fn sanitize_static_orphan_diagnostic_text_strips_bidi_controls_and_caps_utf8_boundary() {
            let dirty = "\r\nowner_\u{202E}日本語\u{2066}_é\x00\x1b\t\nline2\u{200F}\u{202A}  ";
            let cleaned = sanitize_static_orphan_diagnostic_text(dirty);
            assert_eq!(cleaned, "owner_日本語_é line2");

            // 1023 ASCII bytes followed by a 3-byte UTF-8 character ('€') must
            // stop at 1023 bytes without splitting a multi-byte character.
            let mut straddling = "a".repeat(MAX_ORPHAN_DIAGNOSTIC_BYTES - 1);
            straddling.push('€');
            straddling.push_str("tail");
            let capped = sanitize_static_orphan_diagnostic_text(&straddling);
            assert_eq!(capped.len(), MAX_ORPHAN_DIAGNOSTIC_BYTES - 1);
            assert!(capped.bytes().all(|b| b == b'a'));

            // Pure 3-byte characters cap at 1023 bytes (341 * 3 = 1023 <= 1024).
            let euro_run = "€".repeat(400);
            let euro_capped = sanitize_static_orphan_diagnostic_text(&euro_run);
            assert_eq!(euro_capped.len(), 341 * 3);
            assert!(euro_capped.len() <= MAX_ORPHAN_DIAGNOSTIC_BYTES);
            assert_eq!(euro_capped.chars().count(), 341);
        }

        fn spawn_tls_101_then_drop_server(
            accept_count: usize,
        ) -> (u16, std::sync::mpsc::Sender<()>, thread::JoinHandle<()>) {
            use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
            let cert_pem = tls_fixture_bytes("server.crt");
            let key_pem = tls_fixture_bytes("server.key");
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
            let server_cfg = Arc::new(
                crate::tls_crypto::server_config_builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let handle = thread::spawn(move || {
                for _ in 0..accept_count {
                    let (mut tcp, _) = loop {
                        match listener.accept() {
                            Ok(accepted) => break accepted,
                            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(err) => panic!("test TLS listener accept failed: {err}"),
                        }
                    };
                    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut req = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf) {
                            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let req_text = String::from_utf8_lossy(&req);
                    let mut ws_key = None;
                    let mut binding_hdr = None;
                    for line in req_text.split("\r\n") {
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("Sec-WebSocket-Key") {
                                ws_key = Some(value.trim().to_owned());
                            } else if name.eq_ignore_ascii_case("X-QWP-Managed-Binding") {
                                binding_hdr = Some(value.trim().to_owned());
                            }
                        }
                    }
                    let accept = crate::ws::crypto::compute_accept(
                        ws_key.as_deref().expect("Sec-WebSocket-Key present"),
                    );
                    let binding = binding_hdr.expect("X-QWP-Managed-Binding present");
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         X-QWP-Managed-Format: mc/1\r\n\
                         X-QWP-Durable-Ack: enabled\r\n\
                         X-QWP-Managed-Binding: {binding}\r\n\
                         X-QWP-Version: 1\r\n\r\n"
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                    // Hold the socket open until the caller confirms 101 completed,
                    // then send TLS close_notify and drop the stream so mid-drain
                    // reconnect sees a deterministic post-101 disconnect.
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    graceful_tls_shutdown(&mut conn, &mut tcp);
                }
            });
            (port, release_tx, handle)
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_open_normalizes_default_config_and_rejects_invalid_discovery_config() {
            let temp = TempDir::new().unwrap();
            let sf_dir = temp.path().join("sf");
            let slot_dir = create_queued_orphan(&sf_dir, "orphan-invalid");

            // Invalid discovery config (zero auth_timeout) must return
            // Terminal([terminal, preserved]) before dialing.
            let client = Arc::new(ScriptedOrphanDiscoveryClient::new(Vec::new()));
            let bad_qwp_ws = QwpWsConfig {
                sf_max_segment_bytes: ConfigSetting::new_default(256),
                sf_max_total_bytes: ConfigSetting::new_default(Some(1024)),
                auth_timeout: ConfigSetting::new_specified(Duration::ZERO),
                ..Default::default()
            };
            let bad_config = OrphanDrainerConfig::new_managed(
                ManagedQwpWsInputs {
                    client: client.clone(),
                    roots: test_roots(None),
                    attach_delay: Duration::from_millis(1_000),
                },
                &bad_qwp_ws,
                None,
            );
            let mut ride_out = bad_config.auth_ride_out(&slot_dir);
            match OrphanDrainer::open(slot_dir.clone(), &bad_config, &mut ride_out) {
                OrphanOpenOutcome::Terminal(reason) => {
                    assert!(
                        reason.starts_with(TERMINAL_PRESERVED_PREFIX),
                        "expected [terminal, preserved], got {reason:?}"
                    );
                }
                other => panic!(
                    "expected Terminal on zero auth_timeout, got {}",
                    other.describe()
                ),
            }
            assert!(!has_failed_sentinel(&slot_dir));

            // Default QwpWsConfig (request_durable_ack = Default(Off)) must be
            // normalized to LegacyReplicated inside OrphanDrainer::open_inner so
            // QwpWsSendCore tracks durable ACKs instead of pruning on 0x00.
            let (port, release_drop, server) = spawn_tls_101_then_drop_server(1);
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let slot_ok = create_queued_orphan(&sf_dir, "orphan-default");
            let client_ok = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(active_snapshot(port, 1)),
            ]));
            let default_qwp_ws = QwpWsConfig {
                sf_max_segment_bytes: ConfigSetting::new_default(256),
                sf_max_total_bytes: ConfigSetting::new_default(Some(1024)),
                ..Default::default()
            };
            assert_eq!(*default_qwp_ws.request_durable_ack, DurableAckTiers::Off);
            let ok_config = OrphanDrainerConfig::new_managed(
                ManagedQwpWsInputs {
                    client: client_ok,
                    roots: test_roots(Some(ca_path)),
                    attach_delay: Duration::from_millis(1_000),
                },
                &default_qwp_ws,
                None,
            );
            let mut ride_out_ok = ok_config.auth_ride_out(&slot_ok);
            let drainer = match OrphanDrainer::open(slot_ok, &ok_config, &mut ride_out_ok) {
                OrphanOpenOutcome::Drainer(drainer) => drainer,
                other => panic!(
                    "expected Drainer with default QwpWsConfig normalized, got {}",
                    other.describe()
                ),
            };
            assert!(
                drainer.send_core.durable_ack_replicated_only(),
                "managed OrphanDrainer must normalize default request_durable_ack to replicated"
            );
            drop(release_drop);
            drop(drainer);
            server.join().unwrap();
        }

        #[cfg(any(unix, windows))]
        #[test]
        fn managed_orphan_mid_drain_reconnect_records_retry_later_terminal_preserved_and_stopped() {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();

            // Case 1: Mid-drain reconnect hits DiscoveryUnavailable -> Waiting + [retry_later],
            // then tripping root_abort causes drive_once to return Stopped.
            {
                let (port, release_drop, server) = spawn_tls_101_then_drop_server(1);
                let sf_dir = temp.path().join("sf-wait-stop");
                let slot_dir = create_queued_orphan(&sf_dir, "orphan");
                let client = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![
                    DiscoveryOutcome::Ok(active_snapshot(port, 1)),
                    DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::AuthorityUnavailable,
                        quorum_unavailable: true,
                        detail: "quorum lost mid-drain".to_owned(),
                    },
                ]));
                let mut config = managed_orphan_config(
                    client,
                    test_roots(Some(ca_path.clone())),
                    Duration::from_secs(1),
                );
                config.qwp_ws.reconnect_max_duration =
                    ConfigSetting::new_specified(Duration::from_secs(10));
                config.qwp_ws.reconnect_initial_backoff =
                    ConfigSetting::new_specified(Duration::from_secs(60));
                config.qwp_ws.reconnect_max_backoff =
                    ConfigSetting::new_specified(Duration::from_secs(60));
                let mut ride_out = config.auth_ride_out(&slot_dir);
                let root_abort = LookupAbortHandle::new();
                let mut drainer = match OrphanDrainer::open_inner(
                    slot_dir.clone(),
                    &config,
                    None,
                    Some(&root_abort),
                    None,
                    &mut ride_out,
                ) {
                    OrphanOpenOutcome::Drainer(drainer) => drainer,
                    other => panic!("expected Drainer on initial 101, got {}", other.describe()),
                };

                // Release the server to send close_notify and drop the socket only
                // after open_inner completed 101.
                drop(release_drop);
                server.join().unwrap();

                let mut saw_waiting = false;
                let drive_deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < drive_deadline {
                    match drainer.drive_once(None) {
                        OrphanDriveOutcome::Waiting { .. } => {
                            saw_waiting = true;
                            break;
                        }
                        OrphanDriveOutcome::Progress => continue,
                        OrphanDriveOutcome::Idle => thread::sleep(Duration::from_millis(5)),
                        other => panic!(
                            "expected Waiting on mid-drain unavailable reconnect, got {}",
                            other.describe()
                        ),
                    }
                }
                assert!(saw_waiting, "mid-drain reconnect should yield Waiting");
                let last_error = fs::read_to_string(slot_dir.join(LAST_ERROR_NAME)).unwrap();
                assert!(
                    last_error.starts_with(RETRY_LATER_PREFIX),
                    "expected [retry_later] on mid-drain Waiting, got {last_error:?}"
                );
                assert!(!has_failed_sentinel(&slot_dir));

                // Tripping root_abort cancels mid-drain waiting cleanly as Stopped.
                root_abort.abort();
                assert!(matches!(
                    drainer.drive_once(None),
                    OrphanDriveOutcome::Stopped
                ));
                assert!(!has_failed_sentinel(&slot_dir));
                drop(drainer);
            }

            // Case 2: Mid-drain reconnect hits DiscoveryRefused -> Terminal([terminal, preserved]).
            {
                let (port, release_drop, server) = spawn_tls_101_then_drop_server(1);
                let sf_dir = temp.path().join("sf-terminal");
                let slot_dir = create_queued_orphan(&sf_dir, "orphan");
                let client = Arc::new(ScriptedOrphanDiscoveryClient::new(vec![
                    DiscoveryOutcome::Ok(active_snapshot(port, 1)),
                    DiscoveryOutcome::Refused {
                        error_code: None,
                        reason: ReasonCode::IdentityConflict,
                        http_status: Some(403),
                        detail: "cluster identity mismatch".to_owned(),
                    },
                ]));
                let config = managed_orphan_config(
                    client,
                    test_roots(Some(ca_path)),
                    Duration::from_secs(5),
                );
                let mut ride_out = config.auth_ride_out(&slot_dir);
                let mut drainer =
                    match OrphanDrainer::open(slot_dir.clone(), &config, &mut ride_out) {
                        OrphanOpenOutcome::Drainer(drainer) => drainer,
                        other => {
                            panic!("expected Drainer on initial 101, got {}", other.describe())
                        }
                    };

                // Release the server to send close_notify and drop the socket only
                // after open completed 101.
                drop(release_drop);
                server.join().unwrap();

                let mut terminal_reason = None;
                let drive_deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < drive_deadline {
                    match drainer.drive_once(None) {
                        OrphanDriveOutcome::Terminal(reason) => {
                            terminal_reason = Some(reason);
                            break;
                        }
                        OrphanDriveOutcome::Progress => continue,
                        OrphanDriveOutcome::Idle => thread::sleep(Duration::from_millis(5)),
                        other => panic!(
                            "expected Terminal on mid-drain DiscoveryRefused, got {}",
                            other.describe()
                        ),
                    }
                }
                let reason = terminal_reason.expect("expected Terminal outcome");
                assert!(
                    reason.starts_with(TERMINAL_PRESERVED_PREFIX),
                    "expected [terminal, preserved], got {reason:?}"
                );
                assert!(!has_failed_sentinel(&slot_dir));
                drop(drainer);
            }
        }
    }
}
