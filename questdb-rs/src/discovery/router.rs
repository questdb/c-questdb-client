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

//! Dynamic read router for coordinator-discovered QWP servers.
//!
//! Tracks per-server health keyed by `(node_id, generation, endpoint_revision)`,
//! ranks eligible candidates using a 6-level lattice with a per-snapshot CSPRNG
//! permutation, expires penalties after 60 s, and validates open connections
//! lazily before query execution without thrashing a sole non-ready server.

// Partial Cargo feature subsets (such as sender-only builds without egress) leave the
// read router unused; keep full `dead_code` checks active under `#[cfg(test)]`.
#![cfg_attr(not(test), allow(dead_code))]

use crate::discovery::types::{
    DiscoveryServer, DiscoveryServerRole, DiscoverySnapshot, ServerKey, ZonePolicy,
};
use crate::egress::config::Target;
use crate::egress::tracker::{HostState, ZoneTier};
use crate::error::{Error, ErrorCode, Result};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Duration after which `TransientReject`, `TransportError`, and `TopologyReject`
/// penalties expire back to `HostState::Unknown`.
pub(crate) const PENALTY_EXPIRY: Duration = Duration::from_secs(60);

const MAX_AVAILABLE_ZONES: usize = 16;
const MAX_AVAILABLE_ZONES_BYTES: usize = 256;
const MAX_OBSERVED_ZONE_CHARS: usize = 256;
const ZONE_SEPARATOR: &str = ", ";
const TRUNCATION_SUFFIX: &str = ", ...";

/// Six-level lexicographic ranking key (lower tuple sorts first).
type LatticeRankKey = (u8, u8, u8, u8, u8, usize);

/// Per-server local health and topology metadata tracked across snapshots.
#[derive(Debug, Clone)]
struct ServerHealthEntry {
    role: DiscoveryServerRole,
    zone: Option<String>,
    read_ready: bool,
    state: HostState,
    penalized_at: Option<Instant>,
    observed_zone: Option<String>,
    worker_rank: usize,
}

/// Per-reader dynamic endpoint router driven by coordinator topology snapshots.
#[derive(Debug, Clone)]
pub(crate) struct TopologyEndpointRouter {
    target: Target,
    client_zone: Option<String>,
    zone_policy: ZonePolicy,
    snapshot: Option<Arc<DiscoverySnapshot>>,
    entries: HashMap<ServerKey, ServerHealthEntry>,
}

// `Reader` is statically asserted `Send + Sync`; pin the same bound here so a
// future non-Send/Sync field cannot break `Reader` compilation.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TopologyEndpointRouter>();
};

impl TopologyEndpointRouter {
    /// Creates an empty router for the configured read target and zone policy.
    ///
    /// Trims `client_zone` and treats empty or whitespace-only values as unset.
    pub(crate) fn new(target: Target, client_zone: Option<&str>, zone_policy: ZonePolicy) -> Self {
        let normalized_zone = client_zone
            .map(str::trim)
            .filter(|z| !z.is_empty())
            .map(str::to_string);
        Self {
            target,
            client_zone: normalized_zone,
            zone_policy,
            snapshot: None,
            entries: HashMap::new(),
        }
    }

    /// Returns the most recently installed topology snapshot, if any.
    pub(crate) fn snapshot(&self) -> Option<&Arc<DiscoverySnapshot>> {
        self.snapshot.as_ref()
    }

    /// Installs a new topology snapshot, skipping redundant updates that share
    /// the same `Arc` allocation.
    ///
    /// For each surviving `ServerKey`, compares the new `(role, zone, read_ready)`
    /// directly against the stored entry:
    /// - `read_ready == false` demotes `Healthy` to `Unknown`.
    /// - A change in `(role, zone)` clears `TopologyReject` to `Unknown`.
    ///
    /// Prunes keys absent from the new snapshot and assigns a fresh CSPRNG
    /// Fisher-Yates `worker_rank` permutation across the snapshot's servers.
    /// Returns `true` when the snapshot was applied and `false` when skipped.
    pub(crate) fn update_snapshot(&mut self, snapshot: Arc<DiscoverySnapshot>) -> bool {
        let mut fallback_seed = snapshot.cursor.index.get()
            ^ snapshot.cursor.term.get().rotate_left(17)
            ^ (snapshot.servers.len() as u64).rotate_left(33);
        self.update_snapshot_with_rng(snapshot, || csprng_u64(&mut fallback_seed))
    }

    fn update_snapshot_with_rng(
        &mut self,
        snapshot: Arc<DiscoverySnapshot>,
        next_u64: impl FnMut() -> u64,
    ) -> bool {
        if self
            .snapshot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &snapshot))
        {
            return false;
        }

        let ranks = fisher_yates_ranks(snapshot.servers.len(), next_u64);
        let mut next_entries = HashMap::with_capacity(snapshot.servers.len());

        for (server, rank) in snapshot.servers.iter().zip(ranks) {
            let key = server.server_key();
            if next_entries.contains_key(&key) {
                continue;
            }
            let entry = if let Some(mut existing) = self.entries.remove(&key) {
                if !server.read_ready && existing.state == HostState::Healthy {
                    existing.state = HostState::Unknown;
                    existing.penalized_at = None;
                }
                if (existing.role != server.role || existing.zone != server.zone)
                    && existing.state == HostState::TopologyReject
                {
                    existing.state = HostState::Unknown;
                    existing.penalized_at = None;
                }
                existing.role = server.role;
                existing.zone = server.zone.clone();
                existing.read_ready = server.read_ready;
                existing.worker_rank = rank;
                existing
            } else {
                ServerHealthEntry {
                    role: server.role,
                    zone: server.zone.clone(),
                    read_ready: server.read_ready,
                    state: HostState::Unknown,
                    penalized_at: None,
                    observed_zone: None,
                    worker_rank: rank,
                }
            };
            next_entries.insert(key, entry);
        }

        self.entries = next_entries;
        self.snapshot = Some(snapshot);
        true
    }

    /// Expires penalties older than or equal to [`PENALTY_EXPIRY`] back to
    /// `HostState::Unknown`.
    pub(crate) fn expire_penalties(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            if is_penalized_state(entry.state)
                && entry
                    .penalized_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= PENALTY_EXPIRY)
            {
                entry.state = HostState::Unknown;
                entry.penalized_at = None;
            }
        }
    }

    /// Returns eligible discovered servers ordered by the 6-level ranking lattice.
    ///
    /// Returns [`ErrorCode::RoleMismatch`] when the snapshot contains servers and
    /// only `target` eliminates all candidates. Returns [`ErrorCode::NoEligibleServer`]
    /// when no snapshot is loaded, the server list is empty, or `zone_policy=strict`
    /// eliminates all candidates.
    pub(crate) fn ranked_candidates(&mut self, now: Instant) -> Result<Vec<DiscoveryServer>> {
        self.expire_penalties(now);

        let Some(snapshot) = self.snapshot.as_ref() else {
            return Err(self.no_eligible_server_error(&[]));
        };

        let servers = &snapshot.servers;
        if servers.is_empty() {
            return Err(self.no_eligible_server_error(servers));
        }

        let mut any_match_target = false;
        let mut any_match_zone = false;
        let mut eligible: Vec<(&DiscoveryServer, LatticeRankKey)> =
            Vec::with_capacity(servers.len());

        for (idx, server) in servers.iter().enumerate() {
            let key = server.server_key();
            let entry = self.entries.get(&key);

            let matches_target = target_matches(self.target, server.role);
            let matches_zone = self.zone_policy_allows(server, entry);
            any_match_target |= matches_target;
            any_match_zone |= matches_zone;

            if matches_target && matches_zone {
                let rank_key = self.ranking_key(server, entry, idx, now);
                eligible.push((server, rank_key));
            }
        }

        if eligible.is_empty() {
            if !any_match_target && any_match_zone {
                return Err(self.role_mismatch_error(servers.len()));
            }
            return Err(self.no_eligible_server_error(servers));
        }

        eligible.sort_unstable_by_key(|&(_, rank_key)| rank_key);
        Ok(eligible
            .into_iter()
            .map(|(server, _)| server.clone())
            .collect())
    }

    /// Marks a server `Healthy` after a successful connect and handshake.
    pub(crate) fn record_success(&mut self, key: &ServerKey) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.state = HostState::Healthy;
            entry.penalized_at = None;
        }
    }

    /// Records a `421` role rejection or `SERVER_INFO` role/strict-zone mismatch.
    ///
    /// Pass `transient = true` for `ROLE_PRIMARY_CATCHUP` and `false` for
    /// topological mismatches.
    pub(crate) fn record_role_reject(&mut self, key: &ServerKey, transient: bool, now: Instant) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.state = if transient {
                HostState::TransientReject
            } else {
                HostState::TopologyReject
            };
            entry.penalized_at = Some(now);
        }
    }

    /// Records a dial, TLS, handshake, or transport connect failure.
    pub(crate) fn record_transport_error(&mut self, key: &ServerKey, now: Instant) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.state = HostState::TransportError;
            entry.penalized_at = Some(now);
        }
    }

    /// Demotes a non-penalized server to `TransportError` after a mid-stream failure.
    ///
    /// Preserves existing `TransientReject` and `TopologyReject` classifications.
    pub(crate) fn record_mid_stream_failure(&mut self, key: &ServerKey, now: Instant) {
        if let Some(entry) = self.entries.get_mut(key)
            && matches!(
                effective_state(entry, now),
                HostState::Healthy | HostState::Unknown
            )
        {
            entry.state = HostState::TransportError;
            entry.penalized_at = Some(now);
        }
    }

    /// Records a server-advertised zone from `SERVER_INFO` or a `421` header.
    ///
    /// Ignores `None`, empty, and whitespace-only values so an existing
    /// observation is not erased. Coordinator `server.zone` always takes
    /// precedence over `observed_zone` when present.
    pub(crate) fn record_observed_zone(&mut self, key: &ServerKey, zone: Option<&str>) {
        let Some(trimmed) = zone.map(str::trim).filter(|z| !z.is_empty()) else {
            return;
        };
        if let Some(entry) = self.entries.get_mut(key) {
            let bounded: String = trimmed.chars().take(MAX_OBSERVED_ZONE_CHARS).collect();
            entry.observed_zone = Some(bounded);
        }
    }

    /// Lazily validates whether an already-open connection to `connected` should
    /// stay open before executing the next query or during pool idle reaping.
    ///
    /// Returns `false` when:
    /// - no snapshot is installed,
    /// - the server's identity/endpoint tuple (`node_id`, `generation`,
    ///   `endpoint_revision`, `qwp_origin`, `tls_identity`) is no longer present,
    /// - the server's current `role` no longer matches `target`,
    /// - the server no longer satisfies `zone_policy=strict`, or
    /// - the server's `read_ready` is `false` AND at least one other eligible,
    ///   non-penalized (accounting for 60 s expiry) `read_ready=true` server exists.
    ///
    /// Keeps a sole (or last viable) `read_ready=false` server open so readers
    /// never thrash when no ready replacement is available.
    pub(crate) fn is_connected_valid(&self, connected: &DiscoveryServer, now: Instant) -> bool {
        let Some(snapshot) = self.snapshot.as_ref() else {
            return false;
        };

        let Some(current) = snapshot.servers.iter().find(|s| {
            s.node_id == connected.node_id
                && s.generation == connected.generation
                && s.endpoint_revision == connected.endpoint_revision
                && s.qwp_origin.raw == connected.qwp_origin.raw
                && s.tls_identity == connected.tls_identity
        }) else {
            return false;
        };

        let current_key = current.server_key();
        let current_entry = self.entries.get(&current_key);

        if !target_matches(self.target, current.role) {
            return false;
        }
        if !self.zone_policy_allows(current, current_entry) {
            return false;
        }
        if current.read_ready {
            return true;
        }

        // Only drop a non-ready connection when another eligible, non-penalized
        // `read_ready=true` server can replace it.
        let has_ready_replacement = snapshot.servers.iter().any(|other| {
            let other_key = other.server_key();
            if other_key == current_key || !other.read_ready {
                return false;
            }
            let other_entry = self.entries.get(&other_key);
            if !target_matches(self.target, other.role)
                || !self.zone_policy_allows(other, other_entry)
            {
                return false;
            }
            let other_state = other_entry.map_or(HostState::Unknown, |e| effective_state(e, now));
            !is_penalized_state(other_state)
        });

        !has_ready_replacement
    }

    fn zone_tier(&self, server: &DiscoveryServer, entry: Option<&ServerHealthEntry>) -> ZoneTier {
        let Some(client_zone) = self.client_zone.as_deref() else {
            return ZoneTier::Same;
        };
        if matches!(self.target, Target::Primary) && self.zone_policy == ZonePolicy::Prefer {
            return ZoneTier::Same;
        }
        match effective_zone(server, entry) {
            Some(server_zone) if server_zone.trim().eq_ignore_ascii_case(client_zone) => {
                ZoneTier::Same
            }
            Some(_) => ZoneTier::Other,
            None => ZoneTier::Unknown,
        }
    }

    fn zone_policy_allows(
        &self,
        server: &DiscoveryServer,
        entry: Option<&ServerHealthEntry>,
    ) -> bool {
        match self.zone_policy {
            ZonePolicy::Prefer => true,
            ZonePolicy::Strict => {
                let Some(client_zone) = self.client_zone.as_deref() else {
                    // Fail closed if strict policy is ever constructed without a zone.
                    return false;
                };
                effective_zone(server, entry)
                    .is_some_and(|z| z.trim().eq_ignore_ascii_case(client_zone))
            }
        }
    }

    fn ranking_key(
        &self,
        server: &DiscoveryServer,
        entry: Option<&ServerHealthEntry>,
        fallback_rank: usize,
        now: Instant,
    ) -> LatticeRankKey {
        let state = entry.map_or(HostState::Unknown, |e| effective_state(e, now));
        let worker_rank = entry.map_or(fallback_rank, |e| e.worker_rank);

        let ready_rank = if server.read_ready { 0u8 } else { 1u8 };

        // Levels 1..=3:
        // - Non-penalized (0): read_ready (true > false), then Healthy > Unknown.
        // - Penalized (1): TransientReject > TransportError > TopologyReject, then read_ready.
        let (tier1, tier2, tier3) = match state {
            HostState::Healthy => (0u8, ready_rank, 0u8),
            HostState::Unknown => (0u8, ready_rank, 1u8),
            HostState::TransientReject => (1u8, 0u8, ready_rank),
            HostState::TransportError => (1u8, 1u8, ready_rank),
            HostState::TopologyReject => (1u8, 2u8, ready_rank),
        };

        // Level 4: ZoneTier (Same > Unknown > Other).
        let tier4 = match self.zone_tier(server, entry) {
            ZoneTier::Same => 0u8,
            ZoneTier::Unknown => 1u8,
            ZoneTier::Other => 2u8,
        };

        // Level 5: Replica > Primary for target=any; equal for target=primary|replica.
        let tier5 = match self.target {
            Target::Any => match server.role {
                DiscoveryServerRole::Replica => 0u8,
                DiscoveryServerRole::Primary => 1u8,
            },
            Target::Primary | Target::Replica => 0u8,
        };

        // Level 6: Per-worker CSPRNG permutation rebuilt on each snapshot update.
        (tier1, tier2, tier3, tier4, tier5, worker_rank)
    }

    fn role_mismatch_error(&self, total_servers: usize) -> Error {
        Error::new(
            ErrorCode::RoleMismatch,
            format!(
                "no discovered server matches target={} (total_servers={total_servers})",
                target_label(self.target)
            ),
        )
    }

    fn no_eligible_server_error(&self, servers: &[DiscoveryServer]) -> Error {
        let mut unique_zones = BTreeSet::new();
        for server in servers {
            let key = server.server_key();
            let entry = self.entries.get(&key);
            if let Some(zone) = effective_zone(server, entry) {
                let sanitized = sanitize_ascii_token(zone.trim());
                if !sanitized.is_empty() {
                    unique_zones.insert(sanitized);
                }
            }
        }

        let available_zones = format_available_zones(
            &unique_zones,
            MAX_AVAILABLE_ZONES,
            MAX_AVAILABLE_ZONES_BYTES,
        );
        let client_zone_display = self
            .client_zone
            .as_deref()
            .map(sanitize_ascii_token)
            .unwrap_or_else(|| "none".to_string());

        Error::new(
            ErrorCode::NoEligibleServer,
            format!(
                "no eligible server: target={}, client_zone={}, zone_policy={}, total_servers={}, available_zones=[{}]",
                target_label(self.target),
                client_zone_display,
                zone_policy_label(self.zone_policy),
                servers.len(),
                available_zones,
            ),
        )
    }
}

fn is_penalized_state(state: HostState) -> bool {
    matches!(
        state,
        HostState::TransientReject | HostState::TransportError | HostState::TopologyReject
    )
}

fn effective_state(entry: &ServerHealthEntry, now: Instant) -> HostState {
    if is_penalized_state(entry.state)
        && entry
            .penalized_at
            .is_some_and(|at| now.saturating_duration_since(at) >= PENALTY_EXPIRY)
    {
        HostState::Unknown
    } else {
        entry.state
    }
}

fn effective_zone<'a>(
    server: &'a DiscoveryServer,
    entry: Option<&'a ServerHealthEntry>,
) -> Option<&'a str> {
    server
        .zone
        .as_deref()
        .filter(|z| !z.trim().is_empty())
        .or_else(|| {
            entry
                .and_then(|e| e.observed_zone.as_deref())
                .filter(|z| !z.trim().is_empty())
        })
}

fn target_matches(target: Target, role: DiscoveryServerRole) -> bool {
    match target {
        Target::Any => true,
        Target::Primary => role == DiscoveryServerRole::Primary,
        Target::Replica => role == DiscoveryServerRole::Replica,
    }
}

fn target_label(target: Target) -> &'static str {
    match target {
        Target::Any => "any",
        Target::Primary => "primary",
        Target::Replica => "replica",
    }
}

fn zone_policy_label(policy: ZonePolicy) -> &'static str {
    match policy {
        ZonePolicy::Prefer => "prefer",
        ZonePolicy::Strict => "strict",
    }
}

fn sanitize_ascii_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_AVAILABLE_ZONES_BYTES));
    for ch in raw.chars() {
        if out.len() >= MAX_AVAILABLE_ZONES_BYTES {
            break;
        }
        if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u8)) {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

/// Formats up to `max_zones` sorted unique zones within `max_bytes`, appending
/// `", ..."` whenever either cap truncates the list.
fn format_available_zones(zones: &BTreeSet<String>, max_zones: usize, max_bytes: usize) -> String {
    if zones.is_empty() || max_zones == 0 || max_bytes == 0 {
        return String::new();
    }

    let total = zones.len();
    if total <= max_zones {
        let total_bytes = zones
            .iter()
            .fold(0usize, |acc, z| acc.saturating_add(z.len()))
            .saturating_add(ZONE_SEPARATOR.len().saturating_mul(total.saturating_sub(1)));
        if total_bytes <= max_bytes {
            let mut out = String::with_capacity(total_bytes);
            for (idx, zone) in zones.iter().enumerate() {
                if idx > 0 {
                    out.push_str(ZONE_SEPARATOR);
                }
                out.push_str(zone);
            }
            return out;
        }
    }

    // At least one cap (`max_zones` or `max_bytes`) is exceeded, so truncation
    // will occur; reserve space for `TRUNCATION_SUFFIX` on every added zone.
    let mut out = String::new();

    for (idx, zone) in zones.iter().enumerate() {
        if idx >= max_zones {
            if !out.is_empty() && out.len().saturating_add(TRUNCATION_SUFFIX.len()) <= max_bytes {
                out.push_str(TRUNCATION_SUFFIX);
            }
            break;
        }

        let sep_len = if out.is_empty() {
            0
        } else {
            ZONE_SEPARATOR.len()
        };
        let needed = out
            .len()
            .saturating_add(sep_len)
            .saturating_add(zone.len())
            .saturating_add(TRUNCATION_SUFFIX.len());

        if needed <= max_bytes {
            if !out.is_empty() {
                out.push_str(ZONE_SEPARATOR);
            }
            out.push_str(zone);
        } else {
            if !out.is_empty() {
                if out.len().saturating_add(TRUNCATION_SUFFIX.len()) <= max_bytes {
                    out.push_str(TRUNCATION_SUFFIX);
                }
            } else if max_bytes >= TRUNCATION_SUFFIX.len() {
                let prefix_cap = max_bytes - TRUNCATION_SUFFIX.len();
                out.push_str(truncate_utf8_bytes(zone, prefix_cap));
                out.push_str(TRUNCATION_SUFFIX);
            } else {
                out.push_str(truncate_utf8_bytes(zone, max_bytes));
            }
            break;
        }
    }

    out
}

fn csprng_u64(fallback_state: &mut u64) -> u64 {
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_ok() {
        u64::from_le_bytes(buf)
    } else {
        *fallback_state = fallback_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *fallback_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn uniform_usize(bound: usize, next_u64: &mut impl FnMut() -> u64) -> usize {
    if bound <= 1 {
        return 0;
    }
    let b = bound as u64;
    let threshold = b.wrapping_neg() % b;
    for _ in 0..64 {
        let r = next_u64();
        if r >= threshold {
            return (r % b) as usize;
        }
    }
    (next_u64() % b) as usize
}

fn fisher_yates_ranks(len: usize, mut next_u64: impl FnMut() -> u64) -> Vec<usize> {
    let mut ranks: Vec<usize> = (0..len).collect();
    if len <= 1 {
        return ranks;
    }
    for i in (1..len).rev() {
        let j = uniform_usize(i + 1, &mut next_u64);
        ranks.swap(i, j);
    }
    ranks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::types::{
        Cursor, ParsedQwpOrigin, PrimaryProjection, ReasonCode, TlsPeerName,
    };
    use std::collections::HashSet;
    use std::num::NonZeroU64;

    const AUTH_UUID: &str = "11111111-2222-4333-8444-555555555555";
    const DB_UUID: &str = "22222222-3333-4444-8555-666666666666";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).expect("test value must be non-zero")
    }

    fn node_uuid(id: u32) -> String {
        format!("00000000-0000-4000-8000-{id:012x}")
    }

    fn make_server(
        id: u32,
        role: DiscoveryServerRole,
        zone: Option<&str>,
        read_ready: bool,
    ) -> DiscoveryServer {
        make_server_full(id, 1, 1, role, zone, read_ready)
    }

    fn make_server_full(
        id: u32,
        generation: u64,
        endpoint_revision: u64,
        role: DiscoveryServerRole,
        zone: Option<&str>,
        read_ready: bool,
    ) -> DiscoveryServer {
        let host = format!("node-{id}.example.com");
        let port = 9000u16.saturating_add((id % 1000) as u16);
        DiscoveryServer {
            node_id: node_uuid(id),
            generation: nz(generation),
            endpoint_revision: nz(endpoint_revision),
            role,
            qwp_origin: ParsedQwpOrigin::parse(&format!("wss://{host}:{port}/")).unwrap(),
            tls_identity: TlsPeerName::parse(&host).unwrap(),
            zone: zone.map(str::to_string),
            read_ready,
        }
    }

    fn make_snapshot(index: u64, servers: Vec<DiscoveryServer>) -> Arc<DiscoverySnapshot> {
        Arc::new(DiscoverySnapshot {
            cursor: Cursor {
                authority_id: AUTH_UUID.to_string(),
                database_id: Some(DB_UUID.to_string()),
                term: nz(1),
                leader_id: 1,
                index: nz(index),
            },
            primary: PrimaryProjection::NoActive {
                reason: ReasonCode::None,
            },
            servers,
        })
    }

    /// Deterministic SplitMix64 generator for reproducible permutation tests.
    fn seeded_rng(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    /// Installs `snapshot` and assigns deterministic `worker_rank = idx` in
    /// snapshot order so lattice tests can assert tie-free ordering.
    fn install_with_identity_ranks(
        router: &mut TopologyEndpointRouter,
        snapshot: Arc<DiscoverySnapshot>,
    ) -> bool {
        // Ranks are overwritten below; pass a trivial deterministic RNG.
        let updated = router.update_snapshot_with_rng(snapshot.clone(), || 0);
        if updated {
            for (idx, server) in snapshot.servers.iter().enumerate() {
                if let Some(entry) = router.entries.get_mut(&server.server_key()) {
                    entry.worker_rank = idx;
                }
            }
        }
        updated
    }

    fn ranked_ids(router: &mut TopologyEndpointRouter, now: Instant) -> Vec<String> {
        router
            .ranked_candidates(now)
            .expect("expected eligible candidates")
            .into_iter()
            .map(|s| s.node_id)
            .collect()
    }

    #[test]
    fn lattice_orders_all_ten_state_and_read_ready_buckets_strictly() {
        // Independent oracle for levels 1..=3 across all 10 combinations of
        // (HostState x read_ready), with zone and role held identical so only
        // levels 1..=3 distinguish candidates.
        //
        // Expected strict order:
        //   0: Healthy,         read_ready = true
        //   1: Unknown,         read_ready = true
        //   2: Healthy,         read_ready = false
        //   3: Unknown,         read_ready = false
        //   4: TransientReject, read_ready = true
        //   5: TransientReject, read_ready = false
        //   6: TransportError,  read_ready = true
        //   7: TransportError,  read_ready = false
        //   8: TopologyReject,  read_ready = true
        //   9: TopologyReject,  read_ready = false
        let now = Instant::now();
        let servers = vec![
            make_server(9, DiscoveryServerRole::Replica, Some("az-1"), false),
            make_server(8, DiscoveryServerRole::Replica, Some("az-1"), true),
            make_server(7, DiscoveryServerRole::Replica, Some("az-1"), false),
            make_server(6, DiscoveryServerRole::Replica, Some("az-1"), true),
            make_server(5, DiscoveryServerRole::Replica, Some("az-1"), false),
            make_server(4, DiscoveryServerRole::Replica, Some("az-1"), true),
            make_server(3, DiscoveryServerRole::Replica, Some("az-1"), false),
            make_server(2, DiscoveryServerRole::Replica, Some("az-1"), false),
            make_server(1, DiscoveryServerRole::Replica, Some("az-1"), true),
            make_server(0, DiscoveryServerRole::Replica, Some("az-1"), true),
        ];
        let snap = make_snapshot(1, servers);
        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        assert!(install_with_identity_ranks(&mut router, snap.clone()));

        let key = |id: u32| {
            make_server(id, DiscoveryServerRole::Replica, Some("az-1"), true).server_key()
        };
        router.record_success(&key(0));
        // 1 stays Unknown
        router.record_success(&key(2)); // Healthy on read_ready=false (connected while non-ready)
        // 3 stays Unknown
        router.record_role_reject(&key(4), true, now);
        router.record_role_reject(&key(5), true, now);
        router.record_transport_error(&key(6), now);
        router.record_transport_error(&key(7), now);
        router.record_role_reject(&key(8), false, now);
        router.record_role_reject(&key(9), false, now);

        let actual = ranked_ids(&mut router, now);
        let expected: Vec<String> = (0..10).map(node_uuid).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn lattice_level2_read_ready_outranks_level3_healthy_and_level4_zone() {
        let now = Instant::now();
        // Server 1: Healthy, read_ready=false, Same zone
        // Server 2: Unknown, read_ready=true, Other zone
        // Level 2 (read_ready) must outrank both Level 3 (Healthy) and Level 4 (Same zone).
        let s1 = make_server(1, DiscoveryServerRole::Replica, Some("az-1"), false);
        let s2 = make_server(2, DiscoveryServerRole::Replica, Some("az-2"), true);
        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        install_with_identity_ranks(&mut router, make_snapshot(1, vec![s1.clone(), s2.clone()]));
        router.record_success(&s1.server_key());

        assert_eq!(ranked_ids(&mut router, now), vec![s2.node_id, s1.node_id]);
    }

    #[test]
    fn lattice_level3_healthy_outranks_level4_same_zone() {
        let now = Instant::now();
        // Server 1: Unknown, read_ready=true, Same zone
        // Server 2: Healthy, read_ready=true, Other zone
        // Level 3 (Healthy > Unknown) must outrank Level 4 (Same > Other).
        let s1 = make_server(1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s2 = make_server(2, DiscoveryServerRole::Replica, Some("az-2"), true);
        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        install_with_identity_ranks(&mut router, make_snapshot(1, vec![s1.clone(), s2.clone()]));
        router.record_success(&s2.server_key());

        assert_eq!(ranked_ids(&mut router, now), vec![s2.node_id, s1.node_id]);
    }

    #[test]
    fn lattice_level4_zone_tiers_and_coordinator_zone_precedence() {
        let now = Instant::now();
        // Client zone: "AZ-1" (case-insensitive)
        // s1: coordinator zone = Some("az-2"), observed_zone = Some("az-1") -> Other (coordinator wins)
        // s2: coordinator zone = None, observed_zone = None -> Unknown
        // s3: coordinator zone = None, observed_zone = Some("az-1") -> Same (observed fallback)
        // s4: coordinator zone = Some("az-1"), observed_zone = Some("az-2") -> Same (coordinator wins)
        let s1 = make_server(1, DiscoveryServerRole::Replica, Some("az-2"), true);
        let s2 = make_server(2, DiscoveryServerRole::Replica, None, true);
        let s3 = make_server(3, DiscoveryServerRole::Replica, None, true);
        let s4 = make_server(4, DiscoveryServerRole::Replica, Some("az-1"), true);

        let mut router =
            TopologyEndpointRouter::new(Target::Any, Some("  AZ-1  "), ZonePolicy::Prefer);
        install_with_identity_ranks(
            &mut router,
            make_snapshot(1, vec![s1.clone(), s2.clone(), s3.clone(), s4.clone()]),
        );
        router.record_observed_zone(&s1.server_key(), Some("az-1"));
        router.record_observed_zone(&s3.server_key(), Some("AZ-1"));
        router.record_observed_zone(&s4.server_key(), Some("az-2"));

        // Expected: Same (s3 rank 2, s4 rank 3) > Unknown (s2) > Other (s1)
        assert_eq!(
            ranked_ids(&mut router, now),
            vec![s3.node_id, s4.node_id, s2.node_id, s1.node_id]
        );
    }

    #[test]
    fn lattice_level4_zone_collapse_when_unset_or_primary_prefer() {
        let now = Instant::now();
        // When client_zone is None, zone collapses to Same so Level 5 (Replica > Primary)
        // and Level 6 (worker_rank) decide.
        let s_other_replica = make_server(1, DiscoveryServerRole::Replica, Some("az-2"), true);
        let s_same_primary = make_server(2, DiscoveryServerRole::Primary, Some("az-1"), true);
        let mut router_no_zone = TopologyEndpointRouter::new(Target::Any, None, ZonePolicy::Prefer);
        install_with_identity_ranks(
            &mut router_no_zone,
            make_snapshot(1, vec![s_same_primary.clone(), s_other_replica.clone()]),
        );
        assert_eq!(
            ranked_ids(&mut router_no_zone, now),
            vec![s_other_replica.node_id, s_same_primary.node_id]
        );

        // When target=Primary and zone_policy=Prefer, zone collapses to Same even if
        // client_zone is set; worker_rank breaks ties between primary candidates.
        let p_other = make_server(10, DiscoveryServerRole::Primary, Some("az-2"), true);
        let p_same = make_server(11, DiscoveryServerRole::Primary, Some("az-1"), true);
        let mut router_primary_prefer =
            TopologyEndpointRouter::new(Target::Primary, Some("az-1"), ZonePolicy::Prefer);
        install_with_identity_ranks(
            &mut router_primary_prefer,
            make_snapshot(1, vec![p_other.clone(), p_same.clone()]),
        );
        // p_other has worker_rank 0 < p_same worker_rank 1; because zone collapsed to
        // Same, p_other stays first.
        assert_eq!(
            ranked_ids(&mut router_primary_prefer, now),
            vec![p_other.node_id.clone(), p_same.node_id.clone()]
        );

        // Contrast: target=Primary with zone_policy=Strict does NOT collapse zone.
        let mut router_primary_strict =
            TopologyEndpointRouter::new(Target::Primary, Some("az-1"), ZonePolicy::Strict);
        install_with_identity_ranks(
            &mut router_primary_strict,
            make_snapshot(1, vec![p_other, p_same.clone()]),
        );
        assert_eq!(
            ranked_ids(&mut router_primary_strict, now),
            vec![p_same.node_id]
        );

        // Contrast: target=Replica with zone_policy=Prefer does NOT collapse zone
        // and filters out primaries. Put Other before Unknown before Same so
        // worker_rank would invert the order if zone tiers collapsed.
        let r_other = make_server(20, DiscoveryServerRole::Replica, Some("az-2"), true);
        let r_unknown = make_server(21, DiscoveryServerRole::Replica, None, true);
        let r_same = make_server(22, DiscoveryServerRole::Replica, Some("az-1"), true);
        let p_ignored = make_server(23, DiscoveryServerRole::Primary, Some("az-1"), true);
        let mut router_replica_prefer =
            TopologyEndpointRouter::new(Target::Replica, Some("az-1"), ZonePolicy::Prefer);
        install_with_identity_ranks(
            &mut router_replica_prefer,
            make_snapshot(
                1,
                vec![
                    r_other.clone(),
                    r_unknown.clone(),
                    r_same.clone(),
                    p_ignored,
                ],
            ),
        );
        assert_eq!(
            ranked_ids(&mut router_replica_prefer, now),
            vec![r_same.node_id, r_unknown.node_id, r_other.node_id]
        );
    }

    #[test]
    fn lattice_level5_prefers_replica_over_primary_for_target_any_within_same_zone() {
        let now = Instant::now();
        // Same state, read_ready, and zone: Primary has lower worker_rank (0) than
        // Replica (1), yet Level 5 must put Replica ahead of Primary for target=Any.
        let primary = make_server(1, DiscoveryServerRole::Primary, Some("az-1"), true);
        let replica = make_server(2, DiscoveryServerRole::Replica, Some("az-1"), true);
        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        install_with_identity_ranks(
            &mut router,
            make_snapshot(1, vec![primary.clone(), replica.clone()]),
        );

        assert_eq!(
            ranked_ids(&mut router, now),
            vec![replica.node_id, primary.node_id.clone()]
        );

        // Level 4 (ZoneTier) still outranks Level 5 (Role): a Same-zone Primary must
        // outrank an Other-zone Replica.
        let other_replica = make_server(3, DiscoveryServerRole::Replica, Some("az-2"), true);
        install_with_identity_ranks(
            &mut router,
            make_snapshot(2, vec![other_replica.clone(), primary.clone()]),
        );
        assert_eq!(
            ranked_ids(&mut router, now),
            vec![primary.node_id, other_replica.node_id]
        );
    }

    #[test]
    fn lattice_level6_seeded_and_csprng_permutations_are_valid_bijections() {
        let now = Instant::now();
        let servers: Vec<DiscoveryServer> = (0..8)
            .map(|id| make_server(id, DiscoveryServerRole::Replica, Some("az-1"), true))
            .collect();

        // Seeded deterministic permutation test (seed printed for reproducibility).
        let seed_a = 0x5EED_CAFE_0000_0001u64;
        let seed_b = 0x5EED_CAFE_0000_0002u64;
        let mut router_a =
            TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        let mut router_b =
            TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        let snap = make_snapshot(1, servers.clone());
        router_a.update_snapshot_with_rng(snap.clone(), seeded_rng(seed_a));
        router_b.update_snapshot_with_rng(snap.clone(), seeded_rng(seed_b));

        let order_a = ranked_ids(&mut router_a, now);
        let order_b = ranked_ids(&mut router_b, now);
        assert_eq!(order_a.len(), 8);
        assert_eq!(order_a.iter().collect::<HashSet<_>>().len(), 8);
        assert_ne!(
            order_a, order_b,
            "distinct seeds ({seed_a:#x}, {seed_b:#x}) should yield distinct permutations"
        );

        // Real CSPRNG (`getrandom`) path via `update_snapshot`: verify every update
        // assigns a complete bijection 0..8 and varies across updates.
        let mut router_csprng =
            TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        let mut observed_orders = HashSet::new();
        for idx in 1..=32u64 {
            let s = make_snapshot(idx, servers.clone());
            assert!(router_csprng.update_snapshot(s));
            let ranks: HashSet<usize> = router_csprng
                .entries
                .values()
                .map(|e| e.worker_rank)
                .collect();
            assert_eq!(ranks, (0..8).collect::<HashSet<_>>());
            observed_orders.insert(ranked_ids(&mut router_csprng, now));
        }
        assert!(
            observed_orders.len() >= 2,
            "CSPRNG permutation across 32 snapshots of 8 servers should vary"
        );
    }

    #[test]
    fn snapshot_update_skips_redundant_arc_ptr_eq() {
        let s1 = make_server(1, DiscoveryServerRole::Replica, Some("az-1"), false);
        let s2 = make_server(2, DiscoveryServerRole::Replica, Some("az-1"), false);
        let snap = make_snapshot(1, vec![s1.clone(), s2.clone()]);

        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        assert!(router.update_snapshot(Arc::clone(&snap)));
        router.record_success(&s1.server_key());
        let rank1_before = router.entries[&s1.server_key()].worker_rank;
        let rank2_before = router.entries[&s2.server_key()].worker_rank;

        // Same Arc must be skipped: Healthy on read_ready=false stays untouched and
        // worker_rank is not re-shuffled.
        assert!(!router.update_snapshot(Arc::clone(&snap)));
        assert_eq!(router.entries[&s1.server_key()].state, HostState::Healthy);
        assert_eq!(router.entries[&s1.server_key()].worker_rank, rank1_before);
        assert_eq!(router.entries[&s2.server_key()].worker_rank, rank2_before);
        assert!(Arc::ptr_eq(router.snapshot().unwrap(), &snap));

        // Distinct Arc triggers full update and demotes Healthy on read_ready=false.
        let cloned_snap = Arc::new((*snap).clone());
        assert!(router.update_snapshot(cloned_snap));
        assert_eq!(router.entries[&s1.server_key()].state, HostState::Unknown);
    }

    #[test]
    fn snapshot_update_applies_direct_role_zone_read_ready_transitions_and_pruning() {
        let now = Instant::now();
        let s_healthy_drains = make_server(1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_topo_role_changes = make_server(2, DiscoveryServerRole::Primary, Some("az-1"), true);
        let s_topo_zone_changes = make_server(3, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_topo_unchanged = make_server(4, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_transport_survives = make_server(5, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_removed = make_server(6, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_gen_bumped_v1 =
            make_server_full(7, 1, 1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_healthy_stays_ready =
            make_server(8, DiscoveryServerRole::Replica, Some("az-1"), true);

        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        assert!(router.update_snapshot(make_snapshot(
            1,
            vec![
                s_healthy_drains.clone(),
                s_topo_role_changes.clone(),
                s_topo_zone_changes.clone(),
                s_topo_unchanged.clone(),
                s_transport_survives.clone(),
                s_removed.clone(),
                s_gen_bumped_v1.clone(),
                s_healthy_stays_ready.clone(),
            ],
        )));

        router.record_success(&s_healthy_drains.server_key());
        router.record_observed_zone(&s_healthy_drains.server_key(), Some("obs-z1"));
        router.record_role_reject(&s_topo_role_changes.server_key(), false, now);
        router.record_role_reject(&s_topo_zone_changes.server_key(), false, now);
        router.record_role_reject(&s_topo_unchanged.server_key(), false, now);
        router.record_transport_error(&s_transport_survives.server_key(), now);
        router.record_role_reject(&s_gen_bumped_v1.server_key(), false, now);
        router.record_observed_zone(&s_gen_bumped_v1.server_key(), Some("old-obs"));
        router.record_success(&s_healthy_stays_ready.server_key());

        let s_gen_bumped_v2 =
            make_server_full(7, 2, 1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let snap2 = make_snapshot(
            2,
            vec![
                make_server(1, DiscoveryServerRole::Replica, Some("az-1"), false),
                make_server(2, DiscoveryServerRole::Replica, Some("az-1"), true),
                make_server(3, DiscoveryServerRole::Replica, Some("az-2"), true),
                make_server(4, DiscoveryServerRole::Replica, Some("az-1"), true),
                make_server(5, DiscoveryServerRole::Primary, Some("az-2"), false),
                s_gen_bumped_v2.clone(),
                make_server(8, DiscoveryServerRole::Replica, Some("az-1"), true),
            ],
        );
        assert!(router.update_snapshot(snap2));

        // 1: Healthy -> Unknown on read_ready=false, observed_zone preserved.
        let e1 = &router.entries[&s_healthy_drains.server_key()];
        assert_eq!(e1.state, HostState::Unknown);
        assert_eq!(e1.penalized_at, None);
        assert!(!e1.read_ready);
        assert_eq!(e1.observed_zone.as_deref(), Some("obs-z1"));

        // 2: role changed -> TopologyReject cleared to Unknown.
        let e2 = &router.entries[&s_topo_role_changes.server_key()];
        assert_eq!(e2.state, HostState::Unknown);
        assert_eq!(e2.penalized_at, None);
        assert_eq!(e2.role, DiscoveryServerRole::Replica);

        // 3: zone changed -> TopologyReject cleared to Unknown.
        let e3 = &router.entries[&s_topo_zone_changes.server_key()];
        assert_eq!(e3.state, HostState::Unknown);
        assert_eq!(e3.penalized_at, None);
        assert_eq!(e3.zone.as_deref(), Some("az-2"));

        // 4: (role, zone) unchanged -> TopologyReject preserved with original timestamp.
        let e4 = &router.entries[&s_topo_unchanged.server_key()];
        assert_eq!(e4.state, HostState::TopologyReject);
        assert_eq!(e4.penalized_at, Some(now));

        // 5: TransportError is NOT cleared by (role, zone) or read_ready changes.
        let e5 = &router.entries[&s_transport_survives.server_key()];
        assert_eq!(e5.state, HostState::TransportError);
        assert_eq!(e5.penalized_at, Some(now));
        assert!(!e5.read_ready);

        // 6: absent from snapshot -> pruned.
        assert!(!router.entries.contains_key(&s_removed.server_key()));

        // 7: generation bumped -> old key pruned, new key starts fresh Unknown without old observed_zone.
        assert!(!router.entries.contains_key(&s_gen_bumped_v1.server_key()));
        let e7 = &router.entries[&s_gen_bumped_v2.server_key()];
        assert_eq!(e7.state, HostState::Unknown);
        assert_eq!(e7.penalized_at, None);
        assert_eq!(e7.observed_zone, None);

        // 8: Healthy with read_ready=true stays Healthy across distinct-Arc snapshot
        // updates and retains sticky preference ahead of Unknown ready servers.
        let e8 = &router.entries[&s_healthy_stays_ready.server_key()];
        assert_eq!(e8.state, HostState::Healthy);
        assert_eq!(e8.penalized_at, None);
        assert!(e8.read_ready);
        assert_eq!(
            ranked_ids(&mut router, now)[0],
            s_healthy_stays_ready.node_id
        );
    }

    #[test]
    fn penalty_expiry_boundaries_and_clock_regression_safety() {
        let base = Instant::now();
        let s_transient = make_server(1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_transport = make_server(2, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_topology = make_server(3, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_unpenalized = make_server(4, DiscoveryServerRole::Replica, Some("az-1"), false);

        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        install_with_identity_ranks(
            &mut router,
            make_snapshot(
                1,
                vec![
                    s_transient.clone(),
                    s_transport.clone(),
                    s_topology.clone(),
                    s_unpenalized.clone(),
                ],
            ),
        );

        let t_penalized = base + Duration::from_secs(10);
        router.record_role_reject(&s_transient.server_key(), true, t_penalized);
        router.record_transport_error(&s_transport.server_key(), t_penalized);
        router.record_role_reject(&s_topology.server_key(), false, t_penalized);

        // Clock regression (`base < t_penalized`): saturating_duration_since yields 0,
        // no panic, all three remain penalized behind s_unpenalized.
        assert_eq!(ranked_ids(&mut router, base)[0], s_unpenalized.node_id);

        // Just before 60 s (59.999 s): still penalized.
        let just_before = t_penalized + Duration::from_millis(59_999);
        let order_before = ranked_ids(&mut router, just_before);
        assert_eq!(
            order_before,
            vec![
                s_unpenalized.node_id.clone(),
                s_transient.node_id.clone(),
                s_transport.node_id.clone(),
                s_topology.node_id.clone(),
            ]
        );

        // Exact 60.000 s boundary: all three penalties expire to Unknown, so all three
        // (read_ready=true) now outrank s_unpenalized (read_ready=false).
        let exact_expiry = t_penalized + PENALTY_EXPIRY;
        let order_after = ranked_ids(&mut router, exact_expiry);
        assert_eq!(
            order_after,
            vec![
                s_transient.node_id.clone(),
                s_transport.node_id.clone(),
                s_topology.node_id.clone(),
                s_unpenalized.node_id.clone(),
            ]
        );
        for s in [&s_transient, &s_transport, &s_topology] {
            let entry = &router.entries[&s.server_key()];
            assert_eq!(entry.state, HostState::Unknown);
            assert_eq!(entry.penalized_at, None);
        }
    }

    #[test]
    fn role_mismatch_vs_no_eligible_server_classification() {
        let now = Instant::now();

        // 1. No snapshot loaded -> NoEligibleServer with total_servers=0.
        let mut router =
            TopologyEndpointRouter::new(Target::Primary, Some("az-1"), ZonePolicy::Prefer);
        let err = router
            .ranked_candidates(now)
            .expect_err("no snapshot must fail");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("target=primary"));
        assert!(err.msg().contains("client_zone=az-1"));
        assert!(err.msg().contains("zone_policy=prefer"));
        assert!(err.msg().contains("total_servers=0"));
        assert!(err.msg().contains("available_zones=[]"));

        // 2. Empty server list -> NoEligibleServer.
        router.update_snapshot(make_snapshot(1, vec![]));
        let err = router
            .ranked_candidates(now)
            .expect_err("empty server list must fail");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("total_servers=0"));

        // 3. Non-empty servers filtered out ONLY by target (Prefer) -> RoleMismatch.
        let replica_az2 = make_server(1, DiscoveryServerRole::Replica, Some("az-2"), true);
        router.update_snapshot(make_snapshot(2, vec![replica_az2.clone()]));
        let err = router
            .ranked_candidates(now)
            .expect_err("only replicas for target=primary must fail");
        assert_eq!(err.code(), ErrorCode::RoleMismatch);
        assert!(err.msg().contains("target=primary"));
        assert!(err.msg().contains("total_servers=1"));

        // 4. Strict policy with an in-zone server filtered out ONLY by target -> RoleMismatch.
        let mut strict_primary =
            TopologyEndpointRouter::new(Target::Primary, Some("az-1"), ZonePolicy::Strict);
        let replica_az1 = make_server(2, DiscoveryServerRole::Replica, Some("az-1"), true);
        strict_primary.update_snapshot(make_snapshot(3, vec![replica_az1]));
        let err = strict_primary
            .ranked_candidates(now)
            .expect_err("in-zone replica for strict primary must fail with RoleMismatch");
        assert_eq!(err.code(), ErrorCode::RoleMismatch);

        // 5. Strict policy where target matches a server in another zone -> NoEligibleServer.
        let primary_az2 = make_server(3, DiscoveryServerRole::Primary, Some("az-2"), true);
        strict_primary.update_snapshot(make_snapshot(4, vec![primary_az2, replica_az2.clone()]));
        let err = strict_primary
            .ranked_candidates(now)
            .expect_err("cross-zone primary under strict policy must fail");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("target=primary"));
        assert!(err.msg().contains("client_zone=az-1"));
        assert!(err.msg().contains("zone_policy=strict"));
        assert!(err.msg().contains("total_servers=2"));
        assert!(err.msg().contains("available_zones=[az-2]"));

        // 6. Strict policy where no server is in client_zone AND none match target -> NoEligibleServer.
        strict_primary.update_snapshot(make_snapshot(5, vec![replica_az2]));
        let err = strict_primary
            .ranked_candidates(now)
            .expect_err("wrong-zone wrong-role under strict policy must fail");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("available_zones=[az-2]"));

        // 7. Strict policy with unknown-zone server -> NoEligibleServer.
        let primary_no_zone = make_server(4, DiscoveryServerRole::Primary, None, true);
        strict_primary.update_snapshot(make_snapshot(6, vec![primary_no_zone]));
        let err = strict_primary
            .ranked_candidates(now)
            .expect_err("unknown zone under strict policy must fail");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("available_zones=[]"));

        // 8. Defensive: Strict policy constructed with None client_zone fails closed.
        let mut bad_strict = TopologyEndpointRouter::new(Target::Any, None, ZonePolicy::Strict);
        let replica_az1_again = make_server(5, DiscoveryServerRole::Replica, Some("az-1"), true);
        bad_strict.update_snapshot(make_snapshot(7, vec![replica_az1_again]));
        let err = bad_strict
            .ranked_candidates(now)
            .expect_err("strict policy without client_zone must fail closed");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("client_zone=none"));

        // 9. Target::Replica RoleMismatch and strict NoEligibleServer report `target=replica`.
        let mut strict_replica =
            TopologyEndpointRouter::new(Target::Replica, Some("az-1"), ZonePolicy::Strict);
        let primary_az1 = make_server(6, DiscoveryServerRole::Primary, Some("az-1"), true);
        strict_replica.update_snapshot(make_snapshot(8, vec![primary_az1]));
        let err = strict_replica
            .ranked_candidates(now)
            .expect_err("in-zone primary for target=replica must fail with RoleMismatch");
        assert_eq!(err.code(), ErrorCode::RoleMismatch);
        assert!(err.msg().contains("target=replica"));
        assert!(err.msg().contains("total_servers=1"));

        let replica_other = make_server(7, DiscoveryServerRole::Replica, Some("az-2"), true);
        strict_replica.update_snapshot(make_snapshot(9, vec![replica_other]));
        let err = strict_replica
            .ranked_candidates(now)
            .expect_err("cross-zone replica under strict policy must fail");
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(err.msg().contains("target=replica"));
        assert!(err.msg().contains("available_zones=[az-2]"));
    }

    #[test]
    fn available_zones_deduplicates_sorts_caps_at_16_and_256_bytes_and_sanitizes() {
        let now = Instant::now();

        // 16 unique zones: exact fit, sorted, deduplicated, no ", ...".
        let mut servers_16: Vec<DiscoveryServer> = (1..=16u32)
            .rev()
            .map(|i| {
                make_server(
                    i,
                    DiscoveryServerRole::Replica,
                    Some(&format!("z-{i:02}")),
                    true,
                )
            })
            .collect();
        // Add a duplicate zone entry to prove deduplication.
        servers_16.push(make_server(
            99,
            DiscoveryServerRole::Replica,
            Some("z-01"),
            true,
        ));
        let mut router =
            TopologyEndpointRouter::new(Target::Any, Some("target-z"), ZonePolicy::Strict);
        router.update_snapshot(make_snapshot(1, servers_16));
        let err = router.ranked_candidates(now).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        let expected_16 = (1..=16)
            .map(|i| format!("z-{i:02}"))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            err.msg()
                .contains(&format!("available_zones=[{expected_16}]")),
            "unexpected msg: {}",
            err.msg()
        );
        assert!(!err.msg().contains(", ..."));

        // 17 unique zones: capped at 16 entries plus ", ...".
        let servers_17: Vec<DiscoveryServer> = (1..=17u32)
            .map(|i| {
                make_server(
                    i,
                    DiscoveryServerRole::Replica,
                    Some(&format!("z-{i:02}")),
                    true,
                )
            })
            .collect();
        router.update_snapshot(make_snapshot(2, servers_17));
        let err = router.ranked_candidates(now).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(
            err.msg()
                .contains(&format!("available_zones=[{expected_16}, ...]")),
            "unexpected msg: {}",
            err.msg()
        );
        assert!(!err.msg().contains("z-17"));

        // 10 long (40-byte) zones: capped by 256-byte limit with ", ...".
        let servers_long: Vec<DiscoveryServer> = (0..10u32)
            .map(|i| {
                let z = format!("zone-{i:02}-{}", "a".repeat(32));
                assert_eq!(z.len(), 40);
                make_server(i, DiscoveryServerRole::Replica, Some(&z), true)
            })
            .collect();
        router.update_snapshot(make_snapshot(3, servers_long));
        let err = router.ranked_candidates(now).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        let start = err.msg().find("available_zones=[").unwrap() + "available_zones=[".len();
        let end = err.msg().rfind(']').unwrap();
        let zones_slice = &err.msg()[start..end];
        assert!(
            zones_slice.len() <= MAX_AVAILABLE_ZONES_BYTES,
            "available_zones exceeded 256 bytes: {}",
            zones_slice.len()
        );
        assert!(
            zones_slice.ends_with(", ..."),
            "truncated available_zones must end with ', ...': {zones_slice}"
        );
        // 6 zones * 40 + 5 * 2 + 5 = 255 bytes.
        assert_eq!(zones_slice.len(), 255);

        // Direct boundary tests on `format_available_zones`: exact 255/256-byte fit
        // vs 257-byte truncation, including short final zones that previously triggered
        // premature truncation when reserving `", ..."` unconditionally.
        let mut exact_256 = BTreeSet::new();
        exact_256.insert(format!("a{}", "x".repeat(126))); // 127 B
        exact_256.insert(format!("b{}", "y".repeat(126))); // 127 B -> 127 + 2 + 127 = 256 B
        let formatted_exact = format_available_zones(&exact_256, 16, 256);
        assert_eq!(formatted_exact.len(), 256);
        assert!(!formatted_exact.ends_with(", ..."));

        let mut over_256 = BTreeSet::new();
        over_256.insert(format!("a{}", "x".repeat(127))); // 128 B
        over_256.insert(format!("b{}", "y".repeat(126))); // 127 B -> 257 B > 256 B
        let formatted_over = format_available_zones(&over_256, 16, 256);
        assert_eq!(formatted_over.len(), 133); // 128 + 5
        assert!(formatted_over.ends_with(", ..."));

        // 5 wire-valid zones (64, 64, 64, 54, 1) -> 255 B exact fit through full router error path.
        let wire_5_255 = [
            format!("a{}", "0".repeat(63)),
            format!("b{}", "0".repeat(63)),
            format!("c{}", "0".repeat(63)),
            format!("d{}", "0".repeat(53)),
            "z".to_string(),
        ];
        let expected_wire_255 = wire_5_255.join(", ");
        assert_eq!(expected_wire_255.len(), 255);
        let servers_wire_255: Vec<DiscoveryServer> = wire_5_255
            .iter()
            .enumerate()
            .map(|(i, z)| make_server(i as u32 + 1, DiscoveryServerRole::Replica, Some(z), true))
            .collect();
        router.update_snapshot(make_snapshot(4, servers_wire_255));
        let err = router.ranked_candidates(now).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(
            err.msg()
                .contains(&format!("available_zones=[{expected_wire_255}]")),
            "255 B wire-valid zone list must not truncate: {}",
            err.msg()
        );
        assert!(!err.msg().contains(", ..."));

        // 5 wire-valid zones (64, 64, 64, 55, 1) -> 256 B exact fit, (64, 64, 64, 56, 1) -> 257 B truncates.
        let wire_5_256: BTreeSet<String> = [
            format!("a{}", "0".repeat(63)),
            format!("b{}", "0".repeat(63)),
            format!("c{}", "0".repeat(63)),
            format!("d{}", "0".repeat(54)),
            "z".to_string(),
        ]
        .into_iter()
        .collect();
        let formatted_5_256 = format_available_zones(&wire_5_256, 16, 256);
        assert_eq!(formatted_5_256.len(), 256);
        assert!(!formatted_5_256.ends_with(", ..."));
        assert!(formatted_5_256.ends_with(", z"));

        let wire_5_257: BTreeSet<String> = [
            format!("a{}", "0".repeat(63)),
            format!("b{}", "0".repeat(63)),
            format!("c{}", "0".repeat(63)),
            format!("d{}", "0".repeat(55)),
            "z".to_string(),
        ]
        .into_iter()
        .collect();
        let formatted_5_257 = format_available_zones(&wire_5_257, 16, 256);
        assert!(formatted_5_257.len() <= 256);
        assert!(formatted_5_257.ends_with(", ..."));

        // 16 zones: 15x 15 B + 1 B = 256 B exact fit (with "z" sorted last);
        // 15x 15 B + 2 B = 257 B truncates.
        let mut sixteen_256: BTreeSet<String> = (0..15)
            .map(|i| format!("a{i:02}-{}", "x".repeat(11)))
            .collect();
        sixteen_256.insert("z".to_string());
        let formatted_16_256 = format_available_zones(&sixteen_256, 16, 256);
        assert_eq!(formatted_16_256.len(), 256);
        assert!(!formatted_16_256.ends_with(", ..."));
        assert!(formatted_16_256.ends_with(", z"));

        let mut sixteen_257: BTreeSet<String> = (0..15)
            .map(|i| format!("a{i:02}-{}", "x".repeat(11)))
            .collect();
        sixteen_257.insert("zz".to_string());
        let formatted_16_257 = format_available_zones(&sixteen_257, 16, 256);
        assert!(formatted_16_257.len() <= 256);
        assert!(formatted_16_257.ends_with(", ..."));

        // 2 zones: (252 B, 1 B) = 255 B exact fit; (253 B, 1 B) = 256 B exact fit;
        // (254 B, 1 B) = 257 B truncates cleanly within 256 B.
        let pair_255: BTreeSet<String> = [format!("a{}", "x".repeat(251)), "z".to_string()]
            .into_iter()
            .collect();
        let formatted_pair_255 = format_available_zones(&pair_255, 16, 256);
        assert_eq!(formatted_pair_255.len(), 255);
        assert!(!formatted_pair_255.ends_with(", ..."));
        assert!(formatted_pair_255.ends_with(", z"));

        let pair_256: BTreeSet<String> = [format!("a{}", "x".repeat(252)), "z".to_string()]
            .into_iter()
            .collect();
        let formatted_pair_256 = format_available_zones(&pair_256, 16, 256);
        assert_eq!(formatted_pair_256.len(), 256);
        assert!(!formatted_pair_256.ends_with(", ..."));
        assert!(formatted_pair_256.ends_with(", z"));

        let pair_257: BTreeSet<String> = [format!("a{}", "x".repeat(253)), "z".to_string()]
            .into_iter()
            .collect();
        let formatted_pair_257 = format_available_zones(&pair_257, 16, 256);
        assert_eq!(formatted_pair_257.len(), 256);
        assert!(formatted_pair_257.ends_with(", ..."));

        // Oversized single multi-byte UTF-8 zone truncates safely on a char boundary.
        let mut oversized_utf8 = BTreeSet::new();
        oversized_utf8.insert("é".repeat(200)); // 400 bytes
        let formatted_utf8 = format_available_zones(&oversized_utf8, 16, 256);
        assert!(formatted_utf8.len() <= 256);
        assert!(formatted_utf8.ends_with(", ..."));
        let formatted_tiny = format_available_zones(&oversized_utf8, 16, 3);
        assert!(formatted_tiny.len() <= 3);

        // Sanitization of control characters / non-ASCII in observed_zone & client_zone.
        let mut dirty_router =
            TopologyEndpointRouter::new(Target::Any, Some("bad\nzone\u{00e9}"), ZonePolicy::Strict);
        let s_obs = make_server(1, DiscoveryServerRole::Replica, None, true);
        dirty_router.update_snapshot(make_snapshot(1, vec![s_obs.clone()]));
        dirty_router.record_observed_zone(&s_obs.server_key(), Some("obs\r\n\x00z"));
        let err = dirty_router.ranked_candidates(now).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoEligibleServer);
        assert!(
            err.msg().bytes().all(|b| (0x20..=0x7E).contains(&b)),
            "error message must be strictly printable ASCII: {:?}",
            err.msg()
        );
        assert!(err.msg().contains("client_zone=bad?zone?"));
        assert!(err.msg().contains("available_zones=[obs???z]"));
    }

    #[test]
    fn is_connected_valid_checks_identity_target_zone_and_avoids_sole_non_ready_thrash() {
        let now = Instant::now();
        let s1 = make_server_full(1, 1, 1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s2 = make_server_full(2, 1, 1, DiscoveryServerRole::Replica, Some("az-2"), true);

        let mut router =
            TopologyEndpointRouter::new(Target::Replica, Some("az-1"), ZonePolicy::Prefer);

        // No snapshot -> invalid.
        assert!(!router.is_connected_valid(&s1, now));

        // Healthy matching connection stays open (even cross-zone under Prefer).
        router.update_snapshot(make_snapshot(1, vec![s1.clone(), s2.clone()]));
        assert!(router.is_connected_valid(&s1, now));
        assert!(router.is_connected_valid(&s2, now));

        // Removed server -> invalid.
        router.update_snapshot(make_snapshot(2, vec![s2.clone()]));
        assert!(!router.is_connected_valid(&s1, now));

        // Changed generation -> invalid.
        let s1_gen2 = make_server_full(1, 2, 1, DiscoveryServerRole::Replica, Some("az-1"), true);
        router.update_snapshot(make_snapshot(3, vec![s1_gen2]));
        assert!(!router.is_connected_valid(&s1, now));

        // Changed endpoint_revision -> invalid.
        let s1_rev2 = make_server_full(1, 1, 2, DiscoveryServerRole::Replica, Some("az-1"), true);
        router.update_snapshot(make_snapshot(4, vec![s1_rev2]));
        assert!(!router.is_connected_valid(&s1, now));

        // Changed qwp_origin or tls_identity with same key -> invalid.
        let mut s1_new_origin = s1.clone();
        s1_new_origin.qwp_origin = ParsedQwpOrigin::parse("wss://other.example.com:9001/").unwrap();
        router.update_snapshot(make_snapshot(5, vec![s1_new_origin]));
        assert!(!router.is_connected_valid(&s1, now));

        let mut s1_new_san = s1.clone();
        s1_new_san.tls_identity = TlsPeerName::parse("other-san.example.com").unwrap();
        router.update_snapshot(make_snapshot(6, vec![s1_new_san]));
        assert!(!router.is_connected_valid(&s1, now));

        // Role changed from Replica -> Primary while target=Replica -> invalid.
        let s1_promoted =
            make_server_full(1, 1, 1, DiscoveryServerRole::Primary, Some("az-1"), true);
        router.update_snapshot(make_snapshot(7, vec![s1_promoted]));
        assert!(!router.is_connected_valid(&s1, now));

        // Sole read_ready=false server -> stays valid (no thrash).
        let s1_draining =
            make_server_full(1, 1, 1, DiscoveryServerRole::Replica, Some("az-1"), false);
        router.update_snapshot(make_snapshot(8, vec![s1_draining.clone()]));
        assert!(router.is_connected_valid(&s1, now));

        // Another server exists, but is also read_ready=false -> stays valid.
        let s2_draining =
            make_server_full(2, 1, 1, DiscoveryServerRole::Replica, Some("az-2"), false);
        router.update_snapshot(make_snapshot(9, vec![s1_draining.clone(), s2_draining]));
        assert!(router.is_connected_valid(&s1, now));

        // Another read_ready=true server exists, but wrong target (Primary for Target::Replica) -> stays valid.
        let p_ready = make_server_full(3, 1, 1, DiscoveryServerRole::Primary, Some("az-1"), true);
        router.update_snapshot(make_snapshot(10, vec![s1_draining.clone(), p_ready]));
        assert!(router.is_connected_valid(&s1, now));

        // Another eligible read_ready=true server exists, but is penalized -> stays valid
        // until 60 s expiry across all three penalized states.
        router.update_snapshot(make_snapshot(11, vec![s1_draining.clone(), s2.clone()]));
        for kind in ["transport", "transient", "topology"] {
            match kind {
                "transport" => router.record_transport_error(&s2.server_key(), now),
                "transient" => router.record_role_reject(&s2.server_key(), true, now),
                "topology" => router.record_role_reject(&s2.server_key(), false, now),
                _ => unreachable!(),
            }
            assert!(
                router.is_connected_valid(&s1, now + Duration::from_secs(59)),
                "penalized ({kind}) replacement must not force draining sole unpenalized server"
            );
            assert!(
                !router.is_connected_valid(&s1, now + PENALTY_EXPIRY),
                "once {kind} penalty expires at 60 s, draining server must become invalid"
            );
        }

        // Strict zone policy: cross-zone read_ready=true server is NOT eligible, so
        // sole in-zone draining server stays valid; changing connected server's zone
        // out of strict client_zone invalidates it immediately.
        let mut strict_router =
            TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Strict);
        strict_router.update_snapshot(make_snapshot(11, vec![s1_draining.clone(), s2.clone()]));
        assert!(
            strict_router.is_connected_valid(&s1, now),
            "cross-zone server cannot replace in-zone draining server under zone_policy=strict"
        );
        let s1_wrong_zone =
            make_server_full(1, 1, 1, DiscoveryServerRole::Replica, Some("az-2"), true);
        strict_router.update_snapshot(make_snapshot(12, vec![s1_wrong_zone]));
        assert!(!strict_router.is_connected_valid(&s1, now));
    }

    #[test]
    fn record_helpers_handle_mid_stream_and_unknown_keys_safely() {
        let now = Instant::now();
        let s_healthy = make_server(1, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_unknown = make_server(2, DiscoveryServerRole::Replica, Some("az-1"), false);
        let s_transient = make_server(3, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_topo = make_server(4, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_transport = make_server(5, DiscoveryServerRole::Replica, Some("az-1"), true);
        let s_absent = make_server(99, DiscoveryServerRole::Replica, Some("az-1"), true);

        let mut router = TopologyEndpointRouter::new(Target::Any, Some("az-1"), ZonePolicy::Prefer);
        router.update_snapshot(make_snapshot(
            1,
            vec![
                s_healthy.clone(),
                s_unknown.clone(),
                s_transient.clone(),
                s_topo.clone(),
                s_transport.clone(),
            ],
        ));

        router.record_success(&s_healthy.server_key());
        router.record_role_reject(&s_transient.server_key(), true, now);
        router.record_role_reject(&s_topo.server_key(), false, now);
        router.record_transport_error(&s_transport.server_key(), now);

        // Mid-stream failure demotes Healthy and Unknown to TransportError, while
        // preserving active TransientReject, TopologyReject, and TransportError
        // classifications along with their original `penalized_at` timestamps.
        let t1 = now + Duration::from_secs(5);
        router.record_mid_stream_failure(&s_healthy.server_key(), t1);
        router.record_mid_stream_failure(&s_unknown.server_key(), t1);
        router.record_mid_stream_failure(&s_transient.server_key(), t1);
        router.record_mid_stream_failure(&s_topo.server_key(), t1);
        router.record_mid_stream_failure(&s_transport.server_key(), t1);

        assert_eq!(
            router.entries[&s_healthy.server_key()].state,
            HostState::TransportError
        );
        assert_eq!(
            router.entries[&s_healthy.server_key()].penalized_at,
            Some(t1)
        );
        assert_eq!(
            router.entries[&s_unknown.server_key()].state,
            HostState::TransportError
        );
        assert_eq!(
            router.entries[&s_transient.server_key()].state,
            HostState::TransientReject
        );
        assert_eq!(
            router.entries[&s_transient.server_key()].penalized_at,
            Some(now)
        );
        assert_eq!(
            router.entries[&s_topo.server_key()].state,
            HostState::TopologyReject
        );
        assert_eq!(router.entries[&s_topo.server_key()].penalized_at, Some(now));
        assert_eq!(
            router.entries[&s_transport.server_key()].state,
            HostState::TransportError
        );
        assert_eq!(
            router.entries[&s_transport.server_key()].penalized_at,
            Some(now)
        );

        // Once penalties expire at `now + PENALTY_EXPIRY`, `record_mid_stream_failure`
        // evaluates `effective_state` as Unknown and transitions each entry to a fresh
        // `TransportError` stamped with `t_expired`.
        let t_expired = now + PENALTY_EXPIRY;
        router.record_mid_stream_failure(&s_transient.server_key(), t_expired);
        router.record_mid_stream_failure(&s_topo.server_key(), t_expired);
        router.record_mid_stream_failure(&s_transport.server_key(), t_expired);
        for s in [&s_transient, &s_topo, &s_transport] {
            let entry = &router.entries[&s.server_key()];
            assert_eq!(entry.state, HostState::TransportError);
            assert_eq!(entry.penalized_at, Some(t_expired));
        }

        // Unknown key operations are safe no-ops.
        router.record_success(&s_absent.server_key());
        router.record_role_reject(&s_absent.server_key(), true, t1);
        router.record_transport_error(&s_absent.server_key(), t1);
        router.record_mid_stream_failure(&s_absent.server_key(), t1);
        router.record_observed_zone(&s_absent.server_key(), Some("az-9"));
        assert!(!router.entries.contains_key(&s_absent.server_key()));

        // Observed zone ignores None and whitespace-only strings and bounds huge inputs.
        router.record_observed_zone(&s_healthy.server_key(), Some("obs-a"));
        router.record_observed_zone(&s_healthy.server_key(), None);
        router.record_observed_zone(&s_healthy.server_key(), Some("   "));
        assert_eq!(
            router.entries[&s_healthy.server_key()]
                .observed_zone
                .as_deref(),
            Some("obs-a")
        );

        let huge = "é".repeat(500);
        router.record_observed_zone(&s_healthy.server_key(), Some(&huge));
        assert_eq!(
            router.entries[&s_healthy.server_key()]
                .observed_zone
                .as_deref()
                .unwrap()
                .chars()
                .count(),
            MAX_OBSERVED_ZONE_CHARS
        );
    }
}
