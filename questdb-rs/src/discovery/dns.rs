/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2025 QuestDB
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

//! Bounded on-demand dual-stack DNS resolution, IP-literal bypass, family-interleaved
//! multi-IP candidate ordering, linear dial budgeting, and [`dial_qwp_origin`].

use crate::discovery::abort::{AbortWaitOutcome, LookupAbortHandle};
use crate::discovery::os_wait::{connect_tcp_abortable, non_zero_socket_timeout};
use crate::discovery::seam::{DialTarget, DialedSocket};
use crate::error::{Error, ErrorCode, Result};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum concurrent on-demand DNS workers for coordinator (`:9093`) resolution.
pub(crate) const MAX_COORDINATOR_DNS_WORKERS: usize = 16;
/// Maximum concurrent on-demand DNS workers for QuestDB data-plane (`qwp_origin`) resolution.
pub(crate) const MAX_DATA_PLANE_DNS_WORKERS: usize = 16;
/// Hard ceiling on raw `getaddrinfo` answers scanned per resolution.
pub(crate) const MAX_RAW_DNS_ANSWERS: usize = 1_024;
/// Maximum deduplicated addresses collected per IP family (IPv6 / IPv4).
pub(crate) const MAX_FAMILY_ADDRS: usize = 64;
/// Maximum interleaved dual-stack candidate addresses returned per dial.
pub(crate) const MAX_INTERLEAVED_CANDIDATES: usize = 64;

const MIN_ATTEMPT_BUDGET: Duration = Duration::from_millis(250);
const MAX_ATTEMPT_BUDGET: Duration = Duration::from_millis(5_000);

/// Isolates coordinator DNS concurrency from data-plane `qwp_origin` DNS concurrency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum DnsPlane {
    Coordinator,
    DataPlane,
}

struct DnsPlaneGate {
    max_workers: usize,
    active: AtomicUsize,
    lock: Mutex<()>,
    cv: Arc<Condvar>,
    #[cfg(test)]
    gate_wait_entries: AtomicUsize,
    #[cfg(test)]
    slot_wait_entries: AtomicUsize,
    #[cfg(test)]
    last_slot: Mutex<Option<Arc<DnsResultSlot>>>,
}

impl DnsPlaneGate {
    fn new(max_workers: usize) -> Arc<Self> {
        Arc::new(Self {
            max_workers,
            active: AtomicUsize::new(0),
            lock: Mutex::new(()),
            cv: Arc::new(Condvar::new()),
            #[cfg(test)]
            gate_wait_entries: AtomicUsize::new(0),
            #[cfg(test)]
            slot_wait_entries: AtomicUsize::new(0),
            #[cfg(test)]
            last_slot: Mutex::new(None),
        })
    }

    fn acquire(
        self: &Arc<Self>,
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> Result<DnsWorkerPermit> {
        if abort.is_aborted() {
            return Err(Error::new(ErrorCode::Cancelled, "DNS resolution aborted"));
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                ErrorCode::ConnectTimeout,
                "DNS resolution deadline exceeded",
            ));
        }

        let (_guard, outcome) = abort.wait_condvar_until(&self.lock, &self.cv, deadline, |_| {
            let saturated = self.active.load(Ordering::Acquire) >= self.max_workers;
            #[cfg(test)]
            if saturated {
                self.gate_wait_entries.fetch_add(1, Ordering::Release);
            }
            saturated
        });

        match outcome {
            AbortWaitOutcome::Ready => {
                self.active.fetch_add(1, Ordering::AcqRel);
                Ok(DnsWorkerPermit {
                    gate: Arc::clone(self),
                })
            }
            AbortWaitOutcome::Aborted => {
                Err(Error::new(ErrorCode::Cancelled, "DNS resolution aborted"))
            }
            AbortWaitOutcome::TimedOut => Err(Error::new(
                ErrorCode::ConnectTimeout,
                "DNS worker pool saturated before deadline",
            )),
        }
    }

    #[cfg(test)]
    fn active_workers(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn wait_until_gate_waiter_parked(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        while self.gate_wait_entries.load(Ordering::Acquire) < 2 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for caller to enter DnsPlaneGate::acquire wait_condvar_until"
            );
            if spins < 16 {
                spins += 1;
                thread::yield_now();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
        // Acquiring and dropping `self.lock` after the second predicate check proves the
        // waiter has registered its condvar and released the lock inside `wait_timeout`.
        drop(
            self.lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
    }

    #[cfg(test)]
    fn wait_until_slot_waiter_parked(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        while self.slot_wait_entries.load(Ordering::Acquire) < 2 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for caller to enter resolve_with_gate wait_condvar_until"
            );
            if spins < 16 {
                spins += 1;
                thread::yield_now();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let slot = self
            .last_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .expect("slot must be recorded before wait_condvar_until runs");
        // Acquiring and dropping the slot mutex after the second predicate check proves the
        // caller has registered its condvar and released the lock inside `wait_timeout`.
        drop(
            slot.0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
    }
}

/// Owned worker slot held by the spawned on-demand DNS thread until `getaddrinfo` returns.
///
/// Even when the caller times out or aborts, the worker keeps counting against the plane's
/// 16-worker cap until OS resolution finishes, preventing unbounded thread growth.
#[cfg(test)]
pub(crate) struct DnsWorkerPermit {
    gate: Arc<DnsPlaneGate>,
}

#[cfg(not(test))]
struct DnsWorkerPermit {
    gate: Arc<DnsPlaneGate>,
}

impl Drop for DnsWorkerPermit {
    fn drop(&mut self) {
        let _guard = self
            .gate
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.gate.active.fetch_sub(1, Ordering::AcqRel);
        self.gate.cv.notify_one();
    }
}

fn gate_for(plane: DnsPlane) -> &'static Arc<DnsPlaneGate> {
    static COORDINATOR_DNS_GATE: OnceLock<Arc<DnsPlaneGate>> = OnceLock::new();
    static DATA_PLANE_DNS_GATE: OnceLock<Arc<DnsPlaneGate>> = OnceLock::new();
    match plane {
        DnsPlane::Coordinator => {
            COORDINATOR_DNS_GATE.get_or_init(|| DnsPlaneGate::new(MAX_COORDINATOR_DNS_WORKERS))
        }
        DnsPlane::DataPlane => {
            DATA_PLANE_DNS_GATE.get_or_init(|| DnsPlaneGate::new(MAX_DATA_PLANE_DNS_WORKERS))
        }
    }
}

#[cfg(test)]
pub(crate) fn acquire_production_dns_permits_for_test(
    plane: DnsPlane,
    count: usize,
) -> Vec<DnsWorkerPermit> {
    let gate = gate_for(plane);
    let abort = LookupAbortHandle::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut permits = Vec::with_capacity(count);
    for _ in 0..count {
        permits.push(
            gate.acquire(deadline, &abort)
                .expect("acquire production DNS worker permit"),
        );
    }
    permits
}

#[cfg(test)]
pub(crate) fn production_dns_active_workers_for_test(plane: DnsPlane) -> usize {
    gate_for(plane).active_workers()
}

/// Splits remaining monotonic budget linearly across `remaining_count` candidates:
/// `clamp(rem / n, min(rem, 250 ms), 5,000 ms)` with an explicit `>= 1 ms` floor
/// whenever `remaining > Duration::ZERO`.
pub(crate) fn split_linear_budget(remaining: Duration, remaining_count: usize) -> Duration {
    if remaining.is_zero() {
        return Duration::ZERO;
    }
    let n = u32::try_from(remaining_count.max(1)).unwrap_or(u32::MAX);
    let share = remaining / n;
    let low = remaining.min(MIN_ATTEMPT_BUDGET);
    let high = remaining.min(MAX_ATTEMPT_BUDGET);
    non_zero_socket_timeout(share.clamp(low, high))
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    host.parse::<IpAddr>().ok()
}

/// Scans at most `1,024` raw DNS answers, collects up to `64` deduplicated IPv6 and
/// `64` deduplicated IPv4 addresses separately, rotates both non-empty families using
/// one wrapping `addr_offset`, interleaves `[v6[0], v4[0], ...]`, and truncates to `64`.
pub(crate) fn order_dns_answers<I>(raw_addrs: I, addr_offset: &mut usize) -> Result<Vec<SocketAddr>>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut seen_v6 = HashSet::new();
    let mut seen_v4 = HashSet::new();
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();

    for addr in raw_addrs.into_iter().take(MAX_RAW_DNS_ANSWERS) {
        match addr {
            SocketAddr::V6(_) => {
                if v6.len() < MAX_FAMILY_ADDRS && seen_v6.insert(addr) {
                    v6.push(addr);
                }
            }
            SocketAddr::V4(_) => {
                if v4.len() < MAX_FAMILY_ADDRS && seen_v4.insert(addr) {
                    v4.push(addr);
                }
            }
        }
        if v6.len() == MAX_FAMILY_ADDRS && v4.len() == MAX_FAMILY_ADDRS {
            break;
        }
    }

    if v6.is_empty() && v4.is_empty() {
        return Err(Error::new(
            ErrorCode::CouldNotResolveAddr,
            "DNS resolution returned zero addresses",
        ));
    }

    let offset = *addr_offset;
    *addr_offset = addr_offset.wrapping_add(1);

    if !v6.is_empty() {
        let shift = offset % v6.len();
        v6.rotate_left(shift);
    }
    if !v4.is_empty() {
        let shift = offset % v4.len();
        v4.rotate_left(shift);
    }

    let total = v6
        .len()
        .saturating_add(v4.len())
        .min(MAX_INTERLEAVED_CANDIDATES);
    let mut interleaved = Vec::with_capacity(total);
    let mut i6 = 0usize;
    let mut i4 = 0usize;
    while interleaved.len() < total && (i6 < v6.len() || i4 < v4.len()) {
        if i6 < v6.len() {
            interleaved.push(v6[i6]);
            i6 += 1;
            if interleaved.len() >= total {
                break;
            }
        }
        if i4 < v4.len() {
            interleaved.push(v4[i4]);
            i4 += 1;
        }
    }

    Ok(interleaved)
}

/// Resolves `(host, port)` with IP-literal bypass and plane-isolated on-demand dual-stack
/// DNS workers. Zero persistent background threads exist when idle.
#[allow(dead_code)]
pub(crate) fn resolve_host_port(
    plane: DnsPlane,
    host: &str,
    port: u16,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<Vec<SocketAddr>> {
    resolve_with_gate(
        gate_for(plane),
        host,
        port,
        addr_offset,
        deadline,
        abort,
        |h, p| {
            let iter = (h.as_str(), p).to_socket_addrs()?;
            Ok(iter.take(MAX_RAW_DNS_ANSWERS).collect())
        },
    )
}

type DnsResultSlot = (Mutex<Option<io::Result<Vec<SocketAddr>>>>, Arc<Condvar>);

fn resolve_with_gate<F>(
    gate: &Arc<DnsPlaneGate>,
    host: &str,
    port: u16,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &LookupAbortHandle,
    resolver: F,
) -> Result<Vec<SocketAddr>>
where
    F: FnOnce(String, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    if abort.is_aborted() {
        return Err(Error::new(ErrorCode::Cancelled, "DNS resolution aborted"));
    }
    if Instant::now() >= deadline {
        return Err(Error::new(
            ErrorCode::ConnectTimeout,
            "DNS resolution deadline exceeded",
        ));
    }

    // IPv4 and IPv6 literals bypass OS DNS and worker caps immediately.
    if let Some(ip) = parse_ip_literal(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let permit = gate.acquire(deadline, abort)?;

    let slot: Arc<DnsResultSlot> = Arc::new((Mutex::new(None), Arc::new(Condvar::new())));
    #[cfg(test)]
    {
        *gate
            .last_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&slot));
    }
    let slot_worker = Arc::clone(&slot);
    let host_owned = host.to_owned();

    let spawn_res = thread::Builder::new()
        .name("qdb-dns".to_string())
        .spawn(move || {
            let resolved = resolver(host_owned, port);
            // Release the worker slot once OS resolution returns and before waking the
            // caller so caller return strictly happens-after `active_workers` decrements,
            // while still retaining the permit for the full duration of a hung lookup.
            drop(permit);
            let (lock, cv) = &*slot_worker;
            {
                let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = Some(resolved);
            }
            cv.notify_all();
        });

    if let Err(err) = spawn_res {
        // `permit` was not moved into a running thread and has already dropped above.
        return Err(Error::new(
            ErrorCode::CouldNotResolveAddr,
            format!("failed to spawn DNS worker thread: {err}"),
        ));
    }

    let (lock, cv) = &*slot;
    let (mut guard, outcome) = abort.wait_condvar_until(lock, cv, deadline, |state| {
        let pending = state.is_none();
        #[cfg(test)]
        if pending {
            gate.slot_wait_entries.fetch_add(1, Ordering::Release);
        }
        pending
    });

    match outcome {
        AbortWaitOutcome::Aborted => {
            Err(Error::new(ErrorCode::Cancelled, "DNS resolution aborted"))
        }
        AbortWaitOutcome::TimedOut => Err(Error::new(
            ErrorCode::ConnectTimeout,
            "DNS resolution timed out",
        )),
        AbortWaitOutcome::Ready => {
            let io_res = guard.take().ok_or_else(|| {
                Error::new(
                    ErrorCode::CouldNotResolveAddr,
                    "DNS worker completed without result",
                )
            })?;
            let raw_addrs = io_res.map_err(|e| {
                Error::new(
                    ErrorCode::CouldNotResolveAddr,
                    format!("could not resolve host: {e}"),
                )
            })?;
            order_dns_answers(raw_addrs, addr_offset)
        }
    }
}

/// Dials a host and port on the given DNS plane with family-interleaved candidate
/// rotation, linear per-IP timeout splitting, monotonic `deadline`, and `< 50 ms` `abort`.
pub(crate) fn dial_host_port(
    plane: DnsPlane,
    host: &str,
    port: u16,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<DialedSocket> {
    let addrs = resolve_host_port(plane, host, port, addr_offset, deadline, abort)?;
    dial_candidates(&addrs, deadline, abort)
}

fn dial_candidates(
    addrs: &[SocketAddr],
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<DialedSocket> {
    if addrs.is_empty() {
        return Err(Error::new(
            ErrorCode::CouldNotResolveAddr,
            "no candidate addresses to dial",
        ));
    }

    let mut last_err: Option<Error> = None;

    for (idx, &addr) in addrs.iter().enumerate() {
        if abort.is_aborted() {
            return Err(Error::new(ErrorCode::Cancelled, "TCP dial aborted"));
        }
        let now = Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            break;
        }
        let remaining_addrs = addrs.len() - idx;
        let attempt_budget = split_linear_budget(rem, remaining_addrs);
        let attempt_deadline = now
            .checked_add(attempt_budget)
            .map_or(deadline, |d| d.min(deadline));

        match connect_tcp_abortable(addr, attempt_deadline, abort) {
            Ok(tcp) => {
                return Ok(DialedSocket {
                    tcp,
                    peer_addr: addr,
                });
            }
            Err(err) if err.code() == ErrorCode::Cancelled => return Err(err),
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if abort.is_aborted() {
        return Err(Error::new(ErrorCode::Cancelled, "TCP dial aborted"));
    }

    if let Some(err) = last_err {
        return Err(err);
    }

    Err(Error::new(
        ErrorCode::ConnectTimeout,
        "TCP dial deadline exceeded",
    ))
}

/// Resolves and dials a coordinator `:9093` endpoint on the coordinator DNS plane.
#[allow(dead_code)]
pub(crate) fn dial_coordinator(
    host: &str,
    port: u16,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<DialedSocket> {
    dial_host_port(
        DnsPlane::Coordinator,
        host,
        port,
        addr_offset,
        deadline,
        abort,
    )
}

/// Frozen Seam 2 data-plane dialer for discovered `qwp_origin` targets.
///
/// Resolves `target.origin` via the bounded 16-worker data-plane DNS cap (bypassing DNS
/// for IP literals), scans up to `1,024` answers (`<= 64` IPv6 + `<= 64` IPv4), rotates
/// both families with one wrapping `addr_offset`, interleaves up to `64` candidates,
/// and dials with linear timeout split `clamp(rem / n, min(rem, 250 ms), 5,000 ms)`,
/// explicit `>= 1 ms` floor, monotonic `deadline`, and `< 50 ms` `abort` wakeup.
#[allow(dead_code)]
pub(crate) fn dial_qwp_origin(
    target: DialTarget<'_>,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<DialedSocket> {
    dial_host_port(
        DnsPlane::DataPlane,
        &target.origin.host,
        target.origin.port,
        addr_offset,
        deadline,
        abort,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::seam::TestRendezvous;
    use crate::discovery::types::{ParsedQwpOrigin, TlsPeerName};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    struct ReleaseGuard(Arc<(Mutex<bool>, Condvar)>);

    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
            cv.notify_all();
        }
    }

    fn ipv6_addr(n: u16) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)),
            9093,
        )
    }

    fn ipv4_addr(n: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 9093)
    }

    #[test]
    fn order_dns_answers_handles_skewed_dual_stack_rotation_dedup_and_caps() {
        // 70 IPv6 + duplicate IPv6 + 2 IPv4 addresses.
        let mut raw = Vec::new();
        for i in 1..=70u16 {
            raw.push(ipv6_addr(i));
        }
        raw.push(ipv6_addr(1)); // duplicate
        raw.push(ipv4_addr(1));
        raw.push(ipv4_addr(1)); // duplicate
        raw.push(ipv4_addr(2));

        // Across 10 rotations, IPv4 must ALWAYS be candidate #2 (index 1) and total <= 64.
        let mut offset = 0usize;
        for step in 0..10usize {
            let ordered = order_dns_answers(raw.clone(), &mut offset).expect("ordered");
            assert_eq!(offset, step + 1);
            assert_eq!(ordered.len(), MAX_INTERLEAVED_CANDIDATES);
            assert_eq!(ordered[0], ipv6_addr((step % 64) as u16 + 1));
            assert_eq!(ordered[1], ipv4_addr((step % 2) as u8 + 1));
            assert_eq!(ordered[2], ipv6_addr(((step + 1) % 64) as u16 + 1));
            assert_eq!(ordered[3], ipv4_addr(((step + 1) % 2) as u8 + 1));
        }

        // Wrapping offset at usize::MAX must wrap cleanly without panic.
        let mut wrap_offset = usize::MAX;
        let ordered = order_dns_answers(vec![ipv4_addr(1), ipv4_addr(2)], &mut wrap_offset)
            .expect("wrap offset");
        assert_eq!(wrap_offset, 0);
        assert_eq!(ordered.len(), 2);

        // Scans at most 1,024 raw answers: an IPv4 placed after 1,024 IPv6 entries is not seen.
        let mut huge: Vec<SocketAddr> = (0..1_024u16).map(ipv6_addr).collect();
        huge.push(ipv4_addr(99));
        let mut off = 0usize;
        let bounded = order_dns_answers(huge, &mut off).expect("bounded");
        assert_eq!(bounded.len(), 64);
        assert!(bounded.iter().all(SocketAddr::is_ipv6));

        // Zero addresses returns CouldNotResolveAddr.
        let err = order_dns_answers(Vec::<SocketAddr>::new(), &mut off).unwrap_err();
        assert_eq!(err.code(), ErrorCode::CouldNotResolveAddr);
    }

    #[test]
    fn split_linear_budget_enforces_clamp_and_non_zero_floor() {
        assert_eq!(split_linear_budget(Duration::ZERO, 1), Duration::ZERO);
        assert_eq!(
            split_linear_budget(Duration::from_secs(15), 1),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            split_linear_budget(Duration::from_secs(15), 3),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            split_linear_budget(Duration::from_millis(2_000), 5),
            Duration::from_millis(400)
        );
        assert_eq!(
            split_linear_budget(Duration::from_millis(2_000), 64),
            Duration::from_millis(250)
        );
        assert_eq!(
            split_linear_budget(Duration::from_millis(100), 5),
            Duration::from_millis(100)
        );
        assert_eq!(
            split_linear_budget(Duration::from_micros(200), 1),
            Duration::from_millis(1)
        );
        assert_eq!(
            split_linear_budget(Duration::MAX, 1),
            Duration::from_millis(5_000)
        );
        // Zero remaining_count never divides by zero.
        assert_eq!(
            split_linear_budget(Duration::from_secs(5), 0),
            Duration::from_millis(5_000)
        );
    }

    #[test]
    fn ip_literals_bypass_dns_even_when_worker_gate_is_saturated() {
        let gate = DnsPlaneGate::new(1);
        // Permanently occupy the single worker slot in this test gate.
        let abort = LookupAbortHandle::new();
        let _occupied = gate
            .acquire(Instant::now() + Duration::from_secs(1), &abort)
            .expect("occupy slot");
        assert_eq!(gate.active_workers(), 1);

        let mut offset = 0usize;
        let v4 = resolve_with_gate(
            &gate,
            "127.0.0.1",
            9093,
            &mut offset,
            Instant::now() + Duration::from_secs(1),
            &abort,
            |_, _| panic!("IPv4 literal must never invoke OS DNS"),
        )
        .expect("ipv4 bypass");
        assert_eq!(v4, vec!["127.0.0.1:9093".parse().unwrap()]);

        let v6 = resolve_with_gate(
            &gate,
            "[::1]",
            9093,
            &mut offset,
            Instant::now() + Duration::from_secs(1),
            &abort,
            |_, _| panic!("IPv6 literal must never invoke OS DNS"),
        )
        .expect("ipv6 bypass");
        assert_eq!(v6, vec!["[::1]:9093".parse().unwrap()]);
    }

    #[test]
    fn blocking_dns_wakes_promptly_on_abort_and_isolates_planes() {
        let data_gate = DnsPlaneGate::new(MAX_DATA_PLANE_DNS_WORKERS);
        let coord_gate = DnsPlaneGate::new(MAX_COORDINATOR_DNS_WORKERS);

        // Fill all 16 data-plane workers with hanging DNS lookups synchronized by a rendezvous.
        let entered = TestRendezvous::new(MAX_DATA_PLANE_DNS_WORKERS + 1);
        let _entered_guard = entered.abort_guard();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let _release_guard = ReleaseGuard(Arc::clone(&release));
        let mut blockers = Vec::new();

        for i in 0..MAX_DATA_PLANE_DNS_WORKERS {
            let gate = Arc::clone(&data_gate);
            let entered_w = Arc::clone(&entered);
            let release_w = Arc::clone(&release);
            blockers.push(thread::spawn(move || {
                let _worker_guard = entered_w.abort_guard();
                let abort = LookupAbortHandle::new();
                let mut off = 0usize;
                let _ = resolve_with_gate(
                    &gate,
                    &format!("hang-{i}.example.invalid"),
                    9009,
                    &mut off,
                    Instant::now() + Duration::from_secs(10),
                    &abort,
                    move |_, _| {
                        let _dns_guard = entered_w.abort_guard();
                        entered_w.wait();
                        let (lock, cv) = &*release_w;
                        let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
                        while !*done {
                            done = cv.wait(done).unwrap_or_else(|p| p.into_inner());
                        }
                        Ok(vec![ipv4_addr(1)])
                    },
                );
            }));
        }

        // Wait until all 16 data-plane DNS workers are active inside the resolver.
        entered.wait();
        assert_eq!(data_gate.active_workers(), MAX_DATA_PLANE_DNS_WORKERS);

        // Coordinator DNS plane stays completely unblocked while all 16 data-plane slots hang.
        let coord_abort = LookupAbortHandle::new();
        let mut coord_off = 0usize;
        let coord_addrs = resolve_with_gate(
            &coord_gate,
            "coord.internal",
            9093,
            &mut coord_off,
            Instant::now() + Duration::from_secs(2),
            &coord_abort,
            |_, _| Ok(vec![ipv4_addr(7)]),
        )
        .expect("coordinator plane must not starve");
        assert_eq!(coord_addrs, vec![ipv4_addr(7)]);

        // A 17th data-plane caller waiting on the saturated gate wakes promptly on abort.
        let waiter_abort = LookupAbortHandle::new();
        let waiter_abort_t = waiter_abort.clone();
        let data_gate_t = Arc::clone(&data_gate);
        let waiter = thread::spawn(move || {
            let mut off = 0usize;
            resolve_with_gate(
                &data_gate_t,
                "overflow.example.invalid",
                9009,
                &mut off,
                Instant::now() + Duration::from_secs(10),
                &waiter_abort_t,
                |_, _| Ok(vec![ipv4_addr(9)]),
            )
        });
        data_gate.wait_until_gate_waiter_parked(Duration::from_secs(2));
        let t0 = Instant::now();
        waiter_abort.abort();
        let waiter_err = waiter.join().expect("join waiter").unwrap_err();
        assert_eq!(waiter_err.code(), ErrorCode::Cancelled);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "expected prompt abort on saturated DNS gate, got {:?}",
            t0.elapsed()
        );

        // Release all 16 hanging workers and confirm active count returns to 0.
        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        for h in blockers {
            h.join().expect("join blocker");
        }
        assert_eq!(data_gate.active_workers(), 0);
        assert_eq!(coord_gate.active_workers(), 0);
    }

    #[test]
    fn in_flight_blocking_dns_wakes_promptly_on_abort_and_retains_permit_until_return() {
        let gate = DnsPlaneGate::new(2);
        let entered = TestRendezvous::new(2);
        let _entered_guard = entered.abort_guard();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let _release_guard = ReleaseGuard(Arc::clone(&release));
        let abort = LookupAbortHandle::new();

        let gate_w = Arc::clone(&gate);
        let entered_w = Arc::clone(&entered);
        let release_w = Arc::clone(&release);
        let abort_w = abort.clone();
        let caller = thread::spawn(move || {
            let _caller_guard = entered_w.abort_guard();
            let mut off = 0usize;
            resolve_with_gate(
                &gate_w,
                "slow-dns.example.invalid",
                9093,
                &mut off,
                Instant::now() + Duration::from_secs(10),
                &abort_w,
                move |_, _| {
                    let _dns_guard = entered_w.abort_guard();
                    entered_w.wait();
                    let (lock, cv) = &*release_w;
                    let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
                    while !*done {
                        done = cv.wait(done).unwrap_or_else(|p| p.into_inner());
                    }
                    Ok(vec![ipv4_addr(5)])
                },
            )
        });

        entered.wait();
        gate.wait_until_slot_waiter_parked(Duration::from_secs(2));
        let t0 = Instant::now();
        abort.abort();
        let err = caller.join().expect("join caller").unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "expected prompt abort on blocked DNS lookup, got {:?}",
            t0.elapsed()
        );
        // The hung DNS worker still holds its permit until getaddrinfo returns.
        assert_eq!(gate.active_workers(), 1);

        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        let release_deadline = Instant::now() + Duration::from_secs(5);
        while gate.active_workers() != 0 {
            assert!(
                Instant::now() < release_deadline,
                "timed out waiting for released DNS worker permit"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn dial_qwp_origin_connects_over_loopback_ip_literal() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let accept_handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).expect("read");
            assert_eq!(&buf, b"qwp!");
            sock.write_all(b"ack!").expect("write");
        });

        let origin = ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/read/v1", addr.port()))
            .expect("parse origin");
        let tls_identity = TlsPeerName::parse("127.0.0.1").expect("parse tls identity");
        let abort = LookupAbortHandle::new();
        let mut offset = 0usize;

        let mut dialed = dial_qwp_origin(
            DialTarget {
                origin: &origin,
                tls_identity: &tls_identity,
            },
            &mut offset,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .expect("dial_qwp_origin");
        assert_eq!(dialed.peer_addr, addr);

        dialed.tcp.write_all(b"qwp!").expect("client write");
        let mut resp = [0u8; 4];
        dialed.tcp.read_exact(&mut resp).expect("client read");
        assert_eq!(&resp, b"ack!");
        accept_handle.join().expect("join accept");
    }

    #[test]
    fn dial_candidates_falls_through_from_refused_to_reachable_addr() {
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed");
        let closed_addr = closed_listener.local_addr().expect("closed addr");
        drop(closed_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").expect("bind live");
        let live_addr = live_listener.local_addr().expect("live addr");
        let accept_handle = thread::spawn(move || {
            let (_sock, _) = live_listener.accept().expect("accept");
        });

        let abort = LookupAbortHandle::new();
        let dialed = dial_candidates(
            &[closed_addr, live_addr],
            Instant::now() + Duration::from_secs(10),
            &abort,
        )
        .expect("fallback to second candidate");
        assert_eq!(dialed.peer_addr, live_addr);
        accept_handle.join().expect("join accept");
    }
}
