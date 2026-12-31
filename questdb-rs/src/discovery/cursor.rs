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

//! Atomic TOFU cluster scope pinning and monotonic Raft high-water cursor serialization.

use crate::discovery::types::{
    Cursor, CursorRelation, DiscoveryConfig, DiscoverySnapshot, ObservedScopePins,
    PrimaryProjection, ScopePins, is_valid_lowercase_uuid, validate_cursor_progression,
    validate_historical_prefix,
};
use crate::error::{Error, ErrorCode, Result};
use std::cmp::Ordering;
use std::sync::{Arc, Mutex};

const RESTART_ADVICE: &str = "restart client after a DR rebuild or intentional cluster replacement";

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

fn raft_fork_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_raft_history_fork()
}

/// How a validated incoming snapshot relates to the client's committed high-water snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum HighWaterDisposition {
    /// Incoming snapshot established the initial high-water or strictly advanced `high_water.index`.
    Advanced,
    /// Incoming snapshot matched `high_water.cursor` and canonical topology equality.
    Equal,
    /// Incoming snapshot had `index < high_water.index` and passed reverse historical-prefix checks.
    HistoricalPrefix,
}

/// Result of atomically validating and committing a verified snapshot against [`ClusterPinState`].
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct CommitOutcome {
    pub snapshot: Arc<DiscoverySnapshot>,
    pub disposition: HighWaterDisposition,
}

#[derive(Debug, Default)]
struct PinAndHighWaterInner {
    authority_id: Option<String>,
    cluster: Option<String>,
    database_id: Option<String>,
    storage_namespace: Option<String>,
    high_water: Option<Arc<DiscoverySnapshot>>,
}

/// Atomic TOFU cluster pin set and monotonic high-water cursor state.
///
/// Serializes concurrent lookups and watch frames under one mutex so at most one authority
/// (and observed cluster, database, and storage namespace) can ever be pinned, and no partial
/// pin mutation escapes on any validation failure.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct ClusterPinState {
    inner: Mutex<PinAndHighWaterInner>,
}

impl ClusterPinState {
    /// Creates a pin state initialized from optional upfront config pins and programmatic
    /// [`ScopePins`].
    #[allow(dead_code)]
    pub(crate) fn new(
        authority_id: Option<String>,
        cluster: Option<String>,
        scope_pins: &ScopePins,
    ) -> Self {
        Self {
            inner: Mutex::new(PinAndHighWaterInner {
                authority_id,
                cluster,
                database_id: scope_pins.managed_database_id.clone(),
                storage_namespace: scope_pins.managed_storage_namespace.clone(),
                high_water: None,
            }),
        }
    }

    /// Creates a pin state initialized from a validated [`DiscoveryConfig`].
    #[allow(dead_code)]
    pub(crate) fn from_config(config: &DiscoveryConfig) -> Self {
        Self::new(
            config.authority_id.clone(),
            config.cluster.clone(),
            &config.scope_pins,
        )
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, PinAndHighWaterInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns a read-only snapshot of all upfront and TOFU-observed immutable cluster pins.
    #[allow(dead_code)]
    pub(crate) fn observed_pins(&self) -> ObservedScopePins {
        let guard = self.lock_inner();
        ObservedScopePins {
            authority_id: guard.authority_id.clone(),
            cluster: guard.cluster.clone(),
            database_id: guard.database_id.clone(),
            storage_namespace: guard.storage_namespace.clone(),
        }
    }

    /// Returns the currently pinned `authority_id` (upfront or TOFU-learned), if any.
    #[allow(dead_code)]
    pub(crate) fn pinned_authority_id(&self) -> Option<String> {
        self.lock_inner().authority_id.clone()
    }

    /// Returns the currently pinned `database_id` (upfront or TOFU-learned), if any.
    #[allow(dead_code)]
    pub(crate) fn pinned_database_id(&self) -> Option<String> {
        self.lock_inner().database_id.clone()
    }

    /// Returns the latest committed high-water snapshot, if any.
    #[allow(dead_code)]
    pub(crate) fn high_water_snapshot(&self) -> Option<Arc<DiscoverySnapshot>> {
        self.lock_inner().high_water.clone()
    }

    /// Returns the latest committed high-water cursor, if any.
    #[allow(dead_code)]
    pub(crate) fn high_water_cursor(&self) -> Option<Cursor> {
        self.lock_inner()
            .high_water
            .as_ref()
            .map(|snap| snap.cursor.clone())
    }

    /// Validates an echoed HTTP `101` `X-QuestDB-Authority` header against the currently pinned
    /// `authority_id`, if any.
    ///
    /// Does not TOFU-pin from `101` alone; TOFU pinning occurs atomically on the first verified
    /// `mc/1` reply/snapshot after confirming `echoed == cursor.authority_id`.
    #[allow(dead_code)]
    pub(crate) fn verify_upgrade_authority(
        &self,
        echoed_101_authority: Option<&str>,
    ) -> Result<()> {
        let Some(echoed) = echoed_101_authority else {
            return Ok(());
        };
        if !is_valid_lowercase_uuid(echoed) {
            return Err(protocol_err(
                "HTTP 101 X-QuestDB-Authority header is not a valid 36-character lowercase UUID",
            ));
        }
        let guard = self.lock_inner();
        if let Some(ref pinned) = guard.authority_id
            && pinned != echoed
        {
            return Err(raft_fork_err(format!(
                "coordinator Raft history fork: HTTP 101 X-QuestDB-Authority mismatch (pinned authority_id={pinned}, observed={echoed}); {RESTART_ADVICE}"
            )));
        }
        Ok(())
    }

    /// Atomically validates `snapshot` (and optional echoed HTTP `101` `X-QuestDB-Authority`)
    /// against all immutable cluster pins and `high_water`, then commits any newly observed TOFU
    /// pins and advances `high_water` if `snapshot.cursor.index > high_water.index`.
    #[allow(dead_code)]
    pub(crate) fn validate_and_commit_snapshot(
        &self,
        snapshot: DiscoverySnapshot,
        echoed_101_authority: Option<&str>,
    ) -> Result<CommitOutcome> {
        self.validate_and_commit_watch_snapshot(None, snapshot, echoed_101_authority)
    }

    /// Atomically validates an initial watch `Snapshot` frame against immutable pins first, then
    /// optional resumed-attach `resumed_after` progression, then `high_water`, committing TOFU
    /// pins and `high_water` only after every check passes.
    #[allow(dead_code)]
    pub(crate) fn validate_and_commit_watch_snapshot(
        &self,
        resumed_after: Option<&Cursor>,
        snapshot: DiscoverySnapshot,
        echoed_101_authority: Option<&str>,
    ) -> Result<CommitOutcome> {
        let mut guard = self.lock_inner();
        let disposition =
            validate_snapshot_locked(&guard, resumed_after, &snapshot, echoed_101_authority)?;
        Ok(commit_snapshot_locked(&mut guard, snapshot, disposition))
    }

    /// Executes mandatory Step 1 watch-event validation without mutating pins or `high_water`.
    ///
    /// Checks `echoed_101_authority`, pinned `authority_id` and `database_id` on both
    /// `previous_cursor` and `snapshot.cursor`, pinned `cluster` and `storage_namespace` on any
    /// `Active` binding, strict forward progression `previous_cursor -> snapshot.cursor`,
    /// cursor-only `previous_cursor` consistency against `high_water`, and full cursor +
    /// canonical topology consistency of `snapshot` against `high_water`.
    #[allow(dead_code)]
    pub(crate) fn validate_watch_event_step1(
        &self,
        previous_cursor: &Cursor,
        snapshot: &DiscoverySnapshot,
        echoed_101_authority: Option<&str>,
    ) -> Result<()> {
        let guard = self.lock_inner();
        let _ =
            validate_watch_event_locked(&guard, previous_cursor, snapshot, echoed_101_authority)?;
        Ok(())
    }

    /// Atomically re-validates Step 1 invariants and commits an accepted watch event snapshot
    /// under one lock acquisition so concurrent lookups cannot race between Step 1 and commit.
    #[allow(dead_code)]
    pub(crate) fn validate_and_commit_watch_event(
        &self,
        previous_cursor: &Cursor,
        snapshot: DiscoverySnapshot,
        echoed_101_authority: Option<&str>,
    ) -> Result<CommitOutcome> {
        let mut guard = self.lock_inner();
        let disposition =
            validate_watch_event_locked(&guard, previous_cursor, &snapshot, echoed_101_authority)?;
        Ok(commit_snapshot_locked(&mut guard, snapshot, disposition))
    }
}

fn validate_echoed_authority(
    pinned_authority: Option<&str>,
    observed_authority: &str,
    echoed_101_authority: Option<&str>,
) -> Result<()> {
    let Some(echoed) = echoed_101_authority else {
        return Ok(());
    };
    if !is_valid_lowercase_uuid(echoed) {
        return Err(protocol_err(
            "HTTP 101 X-QuestDB-Authority header is not a valid 36-character lowercase UUID",
        ));
    }
    if let Some(pinned) = pinned_authority
        && pinned != echoed
    {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: HTTP 101 X-QuestDB-Authority mismatch (pinned authority_id={pinned}, observed={echoed}); {RESTART_ADVICE}"
        )));
    }
    if echoed != observed_authority {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: HTTP 101 X-QuestDB-Authority={echoed} does not match cursor authority_id={observed_authority}; {RESTART_ADVICE}"
        )));
    }
    Ok(())
}

fn validate_cursor_pins(inner: &PinAndHighWaterInner, cursor: &Cursor, label: &str) -> Result<()> {
    if let Some(ref pinned_auth) = inner.authority_id
        && pinned_auth != &cursor.authority_id
    {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: {label} authority_id mismatch (pinned={pinned_auth}, observed={}); {RESTART_ADVICE}",
            cursor.authority_id
        )));
    }
    if let (Some(pinned_db), Some(observed_db)) = (&inner.database_id, &cursor.database_id)
        && pinned_db != observed_db
    {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: {label} database_id mismatch (pinned={pinned_db}, observed={observed_db}); {RESTART_ADVICE}"
        )));
    }
    Ok(())
}

pub(crate) fn ensure_restart_advice(err: Error) -> Error {
    if !err.is_raft_history_fork() || err.msg().contains("restart client") {
        return err;
    }
    raft_fork_err(format!("{}; {RESTART_ADVICE}", err.msg()))
}

fn validate_cursor_against_high_water(
    hw: &Cursor,
    cursor: &Cursor,
) -> Result<HighWaterDisposition> {
    if hw.authority_id != cursor.authority_id {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: authority_id changed (pinned={}, observed={}); {RESTART_ADVICE}",
            hw.authority_id, cursor.authority_id
        )));
    }
    match cursor.index.cmp(&hw.index) {
        Ordering::Greater => {
            let _ = validate_cursor_progression(hw, cursor).map_err(ensure_restart_advice)?;
            Ok(HighWaterDisposition::Advanced)
        }
        Ordering::Equal => {
            let _ = validate_cursor_progression(hw, cursor).map_err(ensure_restart_advice)?;
            Ok(HighWaterDisposition::Equal)
        }
        Ordering::Less => {
            validate_historical_prefix(cursor, hw).map_err(ensure_restart_advice)?;
            Ok(HighWaterDisposition::HistoricalPrefix)
        }
    }
}

fn validate_snapshot_pins_locked(
    inner: &PinAndHighWaterInner,
    snapshot: &DiscoverySnapshot,
    echoed_101_authority: Option<&str>,
) -> Result<()> {
    validate_echoed_authority(
        inner.authority_id.as_deref(),
        &snapshot.cursor.authority_id,
        echoed_101_authority,
    )?;
    validate_cursor_pins(inner, &snapshot.cursor, "cursor")?;

    if let PrimaryProjection::Active { ref binding } = snapshot.primary {
        if binding.scope.authority_id != snapshot.cursor.authority_id {
            return Err(protocol_err(
                "discovery active binding authority_id does not match cursor authority_id",
            ));
        }
        if snapshot.cursor.database_id.as_deref() != Some(binding.database_id.as_str()) {
            return Err(protocol_err(
                "discovery active binding database_id does not match cursor database_id",
            ));
        }
        if let Some(ref pinned_cluster) = inner.cluster
            && pinned_cluster != &binding.scope.cluster
        {
            return Err(raft_fork_err(format!(
                "coordinator Raft history fork: cluster mismatch (pinned={pinned_cluster}, observed={}); {RESTART_ADVICE}",
                binding.scope.cluster
            )));
        }
        if let Some(ref pinned_ns) = inner.storage_namespace
            && pinned_ns != &binding.scope.storage_namespace
        {
            return Err(raft_fork_err(format!(
                "coordinator Raft history fork: storage_namespace mismatch (pinned={pinned_ns}, observed={}); {RESTART_ADVICE}",
                binding.scope.storage_namespace
            )));
        }
    }

    Ok(())
}

fn validate_snapshot_high_water_locked(
    inner: &PinAndHighWaterInner,
    snapshot: &DiscoverySnapshot,
) -> Result<HighWaterDisposition> {
    let Some(ref hw) = inner.high_water else {
        return Ok(HighWaterDisposition::Advanced);
    };

    let disposition = validate_cursor_against_high_water(&hw.cursor, &snapshot.cursor)?;
    if disposition == HighWaterDisposition::Equal && !hw.canonically_equal(snapshot) {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: conflicting topology at identical cursor index {}; {RESTART_ADVICE}",
            snapshot.cursor.index
        )));
    }
    Ok(disposition)
}

fn validate_snapshot_locked(
    inner: &PinAndHighWaterInner,
    resumed_after: Option<&Cursor>,
    snapshot: &DiscoverySnapshot,
    echoed_101_authority: Option<&str>,
) -> Result<HighWaterDisposition> {
    validate_snapshot_pins_locked(inner, snapshot, echoed_101_authority)?;

    if let Some(after) = resumed_after {
        let _ =
            validate_cursor_progression(after, &snapshot.cursor).map_err(ensure_restart_advice)?;
    }

    validate_snapshot_high_water_locked(inner, snapshot)
}

fn validate_watch_event_locked(
    inner: &PinAndHighWaterInner,
    previous_cursor: &Cursor,
    snapshot: &DiscoverySnapshot,
    echoed_101_authority: Option<&str>,
) -> Result<HighWaterDisposition> {
    validate_echoed_authority(
        inner.authority_id.as_deref(),
        &previous_cursor.authority_id,
        echoed_101_authority,
    )?;
    validate_cursor_pins(inner, previous_cursor, "previous_cursor")?;
    validate_snapshot_pins_locked(inner, snapshot, echoed_101_authority)?;

    // Watch events must strictly advance previous_cursor -> cursor.
    match validate_cursor_progression(previous_cursor, &snapshot.cursor)
        .map_err(ensure_restart_advice)?
    {
        CursorRelation::Newer => {}
        CursorRelation::Duplicate => {
            return Err(raft_fork_err(format!(
                "coordinator Raft history fork: watch event cursor did not advance past previous_cursor at index {}; {RESTART_ADVICE}",
                snapshot.cursor.index
            )));
        }
    }

    if let Some(ref hw) = inner.high_water {
        let _ = validate_cursor_against_high_water(&hw.cursor, previous_cursor)?;
    }

    validate_snapshot_high_water_locked(inner, snapshot)
}

fn commit_snapshot_locked(
    inner: &mut PinAndHighWaterInner,
    snapshot: DiscoverySnapshot,
    disposition: HighWaterDisposition,
) -> CommitOutcome {
    if inner.authority_id.is_none() {
        inner.authority_id = Some(snapshot.cursor.authority_id.clone());
    }
    if inner.database_id.is_none()
        && let Some(ref db_id) = snapshot.cursor.database_id
    {
        inner.database_id = Some(db_id.clone());
    }
    if let PrimaryProjection::Active { ref binding } = snapshot.primary {
        if inner.cluster.is_none() {
            inner.cluster = Some(binding.scope.cluster.clone());
        }
        if inner.storage_namespace.is_none() {
            inner.storage_namespace = Some(binding.scope.storage_namespace.clone());
        }
    }

    match disposition {
        HighWaterDisposition::Advanced => {
            let arc = Arc::new(snapshot);
            inner.high_water = Some(Arc::clone(&arc));
            CommitOutcome {
                snapshot: arc,
                disposition,
            }
        }
        HighWaterDisposition::Equal => {
            let arc = inner
                .high_water
                .as_ref()
                .map(Arc::clone)
                .unwrap_or_else(|| Arc::new(snapshot));
            CommitOutcome {
                snapshot: arc,
                disposition,
            }
        }
        HighWaterDisposition::HistoricalPrefix => CommitOutcome {
            snapshot: Arc::new(snapshot),
            disposition,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::seam::TestRendezvous;
    use crate::discovery::types::{
        Binding, DiscoveryServer, DiscoveryServerRole, GrantRef, Incarnation, IntentRef,
        ParsedQwpOrigin, ReasonCode, Scope, TlsPeerName,
    };
    use std::num::NonZeroU64;
    use std::thread;

    const AUTH_1: &str = "11111111-2222-4333-8444-555555555555";
    const AUTH_2: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const DB_1: &str = "22222222-3333-4444-8555-666666666666";
    const DB_2: &str = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    const NODE_1: &str = "33333333-4444-4555-8666-777777777777";
    const NODE_2: &str = "44444444-5555-4666-8777-888888888888";
    const DIGEST_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NS_1: &str = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const NS_2: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn make_cursor(auth: &str, db: Option<&str>, term: u64, leader: u64, index: u64) -> Cursor {
        Cursor {
            authority_id: auth.to_string(),
            database_id: db.map(str::to_string),
            term: nz(term),
            leader_id: leader,
            index: nz(index),
        }
    }

    fn make_active_snapshot(
        auth: &str,
        cluster: &str,
        db: &str,
        ns: &str,
        term: u64,
        leader: u64,
        index: u64,
    ) -> DiscoverySnapshot {
        let origin = ParsedQwpOrigin::parse("wss://primary.example.com:9000/").unwrap();
        let tls_id = TlsPeerName::parse("primary.example.com").unwrap();
        let binding = Binding {
            scope: Scope {
                authority_id: auth.to_string(),
                cluster: cluster.to_string(),
                storage_namespace: ns.to_string(),
            },
            database_id: db.to_string(),
            active_intent: IntentRef {
                operation_id: "op-1".to_string(),
                intent_digest: DIGEST_64.to_string(),
            },
            epoch: nz(1),
            grant: GrantRef {
                operation_id: "grant-1".to_string(),
                order: nz(1),
                owner: Incarnation {
                    node_id: NODE_1.to_string(),
                    generation: nz(1),
                },
            },
            endpoint_revision: nz(1),
            qwp_origin: origin.clone(),
            tls_identity: tls_id.clone(),
        };
        let primary_srv = DiscoveryServer {
            node_id: NODE_1.to_string(),
            generation: nz(1),
            endpoint_revision: nz(1),
            role: DiscoveryServerRole::Primary,
            qwp_origin: origin,
            tls_identity: tls_id,
            zone: Some("eu-west-1a".to_string()),
            read_ready: true,
        };
        let replica_srv = DiscoveryServer {
            node_id: NODE_2.to_string(),
            generation: nz(1),
            endpoint_revision: nz(1),
            role: DiscoveryServerRole::Replica,
            qwp_origin: ParsedQwpOrigin::parse("https://replica.example.com:9000/").unwrap(),
            tls_identity: TlsPeerName::parse("replica.example.com").unwrap(),
            zone: Some("eu-west-1b".to_string()),
            read_ready: true,
        };
        DiscoverySnapshot {
            cursor: make_cursor(auth, Some(db), term, leader, index),
            primary: PrimaryProjection::Active {
                binding: Box::new(binding),
            },
            servers: vec![primary_srv, replica_srv],
        }
    }

    fn make_pre_bind_snapshot(auth: &str, term: u64, leader: u64, index: u64) -> DiscoverySnapshot {
        DiscoverySnapshot {
            cursor: make_cursor(auth, None, term, leader, index),
            primary: PrimaryProjection::NoActive {
                reason: ReasonCode::BootPending,
            },
            servers: vec![],
        }
    }

    fn assert_raft_fork<T: std::fmt::Debug>(res: Result<T>, expected_substrings: &[&str]) {
        let err = res.expect_err("expected Raft-fork ProtocolError");
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(err.is_raft_history_fork());
        assert!(
            err.msg().contains("restart client"),
            "expected restart advice in error message, got: {}",
            err.msg()
        );
        for sub in expected_substrings {
            assert!(
                err.msg().contains(sub),
                "expected '{sub}' in error message, got: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn tofu_pins_progressively_from_pre_bind_to_bound_and_rejects_mismatches() {
        let state = ClusterPinState::new(None, None, &ScopePins::default());
        assert_eq!(state.observed_pins(), ObservedScopePins::default());

        // 1. Pre-bind reply pins authority_id only (with matching 101 header).
        let pre = make_pre_bind_snapshot(AUTH_1, 1, 1, 1);
        let c1 = state
            .validate_and_commit_snapshot(pre, Some(AUTH_1))
            .unwrap();
        assert_eq!(c1.disposition, HighWaterDisposition::Advanced);
        assert_eq!(
            state.observed_pins(),
            ObservedScopePins {
                authority_id: Some(AUTH_1.to_string()),
                cluster: None,
                database_id: None,
                storage_namespace: None,
            }
        );

        // 2. Benign null -> bound transition pins database_id, cluster, and storage_namespace.
        let bound = make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_1, 1, 1, 2);
        let c2 = state
            .validate_and_commit_snapshot(bound.clone(), Some(AUTH_1))
            .unwrap();
        assert_eq!(c2.disposition, HighWaterDisposition::Advanced);
        assert_eq!(
            state.observed_pins(),
            ObservedScopePins {
                authority_id: Some(AUTH_1.to_string()),
                cluster: Some("prod-eu".to_string()),
                database_id: Some(DB_1.to_string()),
                storage_namespace: Some(NS_1.to_string()),
            }
        );

        // 3. Equal-index delivery with shuffled server order is accepted cleanly as Equal.
        let mut shuffled = bound.clone();
        shuffled.servers.reverse();
        assert_ne!(shuffled, bound);
        let c3 = state.validate_and_commit_snapshot(shuffled, None).unwrap();
        assert_eq!(c3.disposition, HighWaterDisposition::Equal);

        // 4. Equal-index delivery with divergent topology fails closed as Raft fork.
        let mut divergent = bound.clone();
        divergent.servers[1].read_ready = false;
        assert_raft_fork(
            state.validate_and_commit_snapshot(divergent, None),
            &["index 2"],
        );

        // 5. Historical pre-bind prefix (index 1 < high_water index 2) succeeds without regressing high_water.
        let old_pre = make_pre_bind_snapshot(AUTH_1, 1, 1, 1);
        let c4 = state.validate_and_commit_snapshot(old_pre, None).unwrap();
        assert_eq!(c4.disposition, HighWaterDisposition::HistoricalPrefix);
        assert_eq!(state.high_water_cursor().unwrap().index, nz(2));

        // 6. Historical prefix with conflicting leader in same term fails as Raft fork.
        let forked_old = make_pre_bind_snapshot(AUTH_1, 1, 99, 1);
        assert_raft_fork(state.validate_and_commit_snapshot(forked_old, None), &[]);

        // 7. Subsequent mismatches on authority, cluster, database_id, and storage_namespace fail as Raft forks.
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_2, "prod-eu", DB_1, NS_1, 1, 1, 3),
                None,
            ),
            &[AUTH_1, AUTH_2],
        );
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_1, "prod-us", DB_1, NS_1, 1, 1, 3),
                None,
            ),
            &["prod-eu", "prod-us"],
        );
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_1, "prod-eu", DB_2, NS_1, 1, 1, 3),
                None,
            ),
            &[DB_1, DB_2],
        );
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_2, 1, 1, 3),
                None,
            ),
            &[NS_1, NS_2],
        );
        // Bound -> null regression at advancing index fails as Raft fork.
        assert_raft_fork(
            state.validate_and_commit_snapshot(make_pre_bind_snapshot(AUTH_1, 1, 1, 3), None),
            &[],
        );
    }

    #[test]
    fn enforces_upfront_pins_scope_pins_and_101_authority_verification() {
        let state = ClusterPinState::new(
            Some(AUTH_1.to_string()),
            Some("prod-eu".to_string()),
            &ScopePins {
                managed_database_id: Some(DB_1.to_string()),
                managed_storage_namespace: Some(NS_1.to_string()),
            },
        );

        // 101 header verification rejects mismatched UUID as Raft fork and invalid syntax as non-fork.
        assert!(state.verify_upgrade_authority(None).is_ok());
        assert!(state.verify_upgrade_authority(Some(AUTH_1)).is_ok());
        assert_raft_fork(
            state.verify_upgrade_authority(Some(AUTH_2)),
            &[AUTH_1, AUTH_2],
        );
        let bad_syntax = state
            .verify_upgrade_authority(Some("NOT-A-UUID"))
            .unwrap_err();
        assert_eq!(bad_syntax.code(), ErrorCode::ProtocolError);
        assert!(bad_syntax.is_discovery_protocol_error());
        assert!(!bad_syntax.is_raft_history_fork());

        // Pre-bind NoActive reply stays retryable even when upfront ScopePins are configured.
        let pre = make_pre_bind_snapshot(AUTH_1, 1, 1, 1);
        let ok_pre = state
            .validate_and_commit_snapshot(pre, Some(AUTH_1))
            .unwrap();
        assert_eq!(ok_pre.disposition, HighWaterDisposition::Advanced);

        // Mismatch on upfront cluster, database_id, or storage_namespace fails closed with Raft fork.
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_1, "wrong-cluster", DB_1, NS_1, 1, 1, 2),
                Some(AUTH_1),
            ),
            &["prod-eu", "wrong-cluster"],
        );
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_1, "prod-eu", DB_2, NS_1, 1, 1, 2),
                Some(AUTH_1),
            ),
            &[DB_1, DB_2],
        );
        assert_raft_fork(
            state.validate_and_commit_snapshot(
                make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_2, 1, 1, 2),
                Some(AUTH_1),
            ),
            &[NS_1, NS_2],
        );
        // High-water must remain untouched at index 1 after rejected forks.
        assert_eq!(state.high_water_cursor().unwrap().index, nz(1));

        // Unpinned TOFU client must still reject a 101 X-QuestDB-Authority that mismatches
        // cursor.authority_id on the very first reply without mutating any pin.
        let tofu = ClusterPinState::new(None, None, &ScopePins::default());
        assert!(tofu.verify_upgrade_authority(Some(AUTH_2)).is_ok());
        assert_raft_fork(
            tofu.validate_and_commit_snapshot(
                make_pre_bind_snapshot(AUTH_1, 1, 1, 1),
                Some(AUTH_2),
            ),
            &[AUTH_2, AUTH_1],
        );
        assert_eq!(tofu.observed_pins(), ObservedScopePins::default());
        assert!(tofu.high_water_snapshot().is_none());
    }

    #[test]
    fn concurrent_tofu_pins_exactly_one_authority_and_rejects_other_as_raft_fork() {
        let state = Arc::new(ClusterPinState::new(None, None, &ScopePins::default()));
        let barrier = TestRendezvous::new(2);

        let s1 = Arc::clone(&state);
        let b1 = Arc::clone(&barrier);
        let t1 = thread::spawn(move || {
            let _guard = b1.abort_guard();
            let snap = make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_1, 1, 1, 10);
            b1.wait();
            s1.validate_and_commit_snapshot(snap, Some(AUTH_1))
        });

        let s2 = Arc::clone(&state);
        let b2 = Arc::clone(&barrier);
        let t2 = thread::spawn(move || {
            let _guard = b2.abort_guard();
            let snap = make_active_snapshot(AUTH_2, "prod-eu", DB_1, NS_1, 1, 1, 10);
            b2.wait();
            s2.validate_and_commit_snapshot(snap, Some(AUTH_2))
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        match (r1, r2) {
            (Ok(ok), Err(err)) => {
                assert_eq!(ok.disposition, HighWaterDisposition::Advanced);
                assert_eq!(state.pinned_authority_id().as_deref(), Some(AUTH_1));
                assert_eq!(err.code(), ErrorCode::ProtocolError);
                assert!(err.is_raft_history_fork());
            }
            (Err(err), Ok(ok)) => {
                assert_eq!(ok.disposition, HighWaterDisposition::Advanced);
                assert_eq!(state.pinned_authority_id().as_deref(), Some(AUTH_2));
                assert_eq!(err.code(), ErrorCode::ProtocolError);
                assert!(err.is_raft_history_fork());
            }
            (a, b) => {
                panic!("expected exactly one TOFU winner and one Raft fork, got {a:?} and {b:?}")
            }
        }
    }

    #[test]
    fn watch_event_step1_rejects_non_advancing_event_and_does_not_mutate_state() {
        let state = ClusterPinState::new(None, None, &ScopePins::default());
        let snap10 = make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_1, 2, 1, 10);
        state
            .validate_and_commit_snapshot(snap10.clone(), None)
            .unwrap();

        // Duplicate previous_cursor == cursor fails strict forward progression as Raft fork.
        assert_raft_fork(
            state.validate_watch_event_step1(&snap10.cursor, &snap10, None),
            &["index 10"],
        );

        // Valid forward event passes Step 1 without mutating high_water.
        let snap11 = make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_1, 2, 1, 11);
        state
            .validate_watch_event_step1(&snap10.cursor, &snap11, None)
            .unwrap();
        assert_eq!(state.high_water_cursor().unwrap().index, nz(10));

        // Commit atomically advances high_water to 11.
        let committed = state
            .validate_and_commit_watch_event(&snap10.cursor, snap11, None)
            .unwrap();
        assert_eq!(committed.disposition, HighWaterDisposition::Advanced);
        assert_eq!(state.high_water_cursor().unwrap().index, nz(11));
    }

    #[test]
    fn watch_snapshot_checks_pins_before_resumed_progression_and_commits_atomically() {
        let state = ClusterPinState::new(None, None, &ScopePins::default());
        let snap10 = make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_1, 2, 2, 10);
        state
            .validate_and_commit_snapshot(snap10.clone(), None)
            .unwrap();

        // Mismatched database_id on resumed attach at <, ==, and > after.index must report both
        // pinned and observed database_id UUIDs plus restart advice without mutating high_water.
        for idx in [9, 10, 11] {
            assert_raft_fork(
                state.validate_and_commit_watch_snapshot(
                    Some(&snap10.cursor),
                    make_active_snapshot(AUTH_1, "prod-eu", DB_2, NS_1, 2, 2, idx),
                    None,
                ),
                &[DB_1, DB_2],
            );
        }
        assert_eq!(state.high_water_cursor().unwrap().index, nz(10));

        // Regression below resumed_after fails atomically without committing TOFU pins or high_water.
        let fresh = ClusterPinState::new(None, None, &ScopePins::default());
        assert_raft_fork(
            fresh.validate_and_commit_watch_snapshot(
                Some(&snap10.cursor),
                make_active_snapshot(AUTH_1, "prod-eu", DB_1, NS_1, 2, 2, 9),
                None,
            ),
            &["regressed"],
        );
        assert_eq!(fresh.observed_pins(), ObservedScopePins::default());
        assert!(fresh.high_water_snapshot().is_none());
    }
}
