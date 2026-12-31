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

//! Coordinator discovery client implementing multi-voter `mc/1` lookups and event-driven watches.

// Partial Cargo feature subsets (such as sender-only builds without egress) leave some
// client helpers unused; keep full `dead_code` checks active under `#[cfg(test)]`.
#![cfg_attr(not(test), allow(dead_code))]

use crate::discovery::abort::LookupAbortHandle;
use crate::discovery::cursor::ClusterPinState;
use crate::discovery::dns::split_linear_budget;
use crate::discovery::seam::{DiscoveryClient, WatchHandle, WatchListener, WatchNotification};
use crate::discovery::tls::CoordinatorTlsReloader;
use crate::discovery::types::{
    Cursor, DiscoveryConfig, DiscoveryOutcome, DiscoveryWarnEvent, ObservedScopePins, ReasonCode,
    WireErrorCode, warn_discovery_throttled,
};
use crate::discovery::watch_state::{WatchAction, WatchCloseReason, WatchStateMachine};
use crate::discovery::wire::{
    LookupResponse, TopologyLookupRequest, TopologyWatchSubscribeRequest, WatchFrame,
    WatchInboundFrame, decode_http_error_reply_best_effort, decode_lookup_response,
    decode_watch_frame, decode_watch_inbound_frame, encode_topology_lookup_request,
    encode_topology_watch_subscribe_request, generate_uuid_v4,
};
use crate::discovery::ws_transport::{
    DiscoveryWsConnection, WsCloseFrame, WsConnectError, WsInbound, WsRecvError,
    connect_discovery_ws,
};
use crate::error::{Error, ErrorCode, Result};
use crate::ws::handshake::{Headers, HttpReject};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const LOOKUP_BACKOFF_MIN_MS: u64 = 50;
const LOOKUP_BACKOFF_MAX_MS: u64 = 500;
const DEFAULT_WATCH_PING_INTERVAL: Duration = Duration::from_secs(15);

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

fn cancelled_err(msg: &str) -> Error {
    Error::new(ErrorCode::Cancelled, msg)
}

fn random_u64(fallback_seed: u64) -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        fallback_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }
}

fn random_start_index(len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    (random_u64(0) % (len as u64)) as usize
}

fn generate_distinct_request_id(upgrade_request_id: &str) -> Result<String> {
    let mut rid = generate_uuid_v4()?;
    if rid == upgrade_request_id {
        rid = generate_uuid_v4()?;
    }
    Ok(rid)
}

/// Parses an HTTP delta-seconds `Retry-After` header into milliseconds with saturating arithmetic.
///
/// Ignores HTTP-date values and malformed inputs per the `mc/1` wire contract.
pub(crate) fn parse_retry_after_header_ms(headers: &Headers) -> Option<u64> {
    let raw = headers.find_ci("Retry-After")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = trimmed.parse::<u64>().unwrap_or(u64::MAX);
    Some(secs.saturating_mul(1_000))
}

/// Computes jittered `50..=500 ms` exponential backoff between multi-voter lookup rounds.
pub(crate) fn lookup_backoff_ms(round_idx: u32, rand_u64: u64) -> u64 {
    let shift = round_idx.saturating_add(1).min(16);
    let ceil_ms = LOOKUP_BACKOFF_MIN_MS
        .saturating_mul(1u64 << shift)
        .min(LOOKUP_BACKOFF_MAX_MS);
    let floor_ms = (ceil_ms / 2).max(LOOKUP_BACKOFF_MIN_MS);
    let span = ceil_ms.saturating_sub(floor_ms).saturating_add(1);
    floor_ms.saturating_add(rand_u64 % span)
}

fn reason_from_wire_error(code: WireErrorCode) -> ReasonCode {
    match code {
        WireErrorCode::AuthorityUnavailable => ReasonCode::AuthorityUnavailable,
        WireErrorCode::CapacityExhausted => ReasonCode::CapacityExhausted,
        WireErrorCode::PersistenceUncertain => ReasonCode::PersistenceUncertain,
        WireErrorCode::PersistenceFailed => ReasonCode::PersistenceFailed,
        WireErrorCode::StaleIncarnation => ReasonCode::StaleIncarnation,
        WireErrorCode::Superseded => ReasonCode::Superseded,
        WireErrorCode::StorageConflict => ReasonCode::StorageConflict,
        WireErrorCode::IdentityConflict => ReasonCode::IdentityConflict,
        WireErrorCode::HistoryMissing => ReasonCode::HistoryMissing,
        WireErrorCode::UnsupportedConfiguration => ReasonCode::UnsupportedConfiguration,
        _ => ReasonCode::None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpRejectClassification {
    Unavailable {
        reason: ReasonCode,
        quorum_unavailable: bool,
        retry_after_ms: Option<u64>,
        detail: String,
    },
    Refused {
        error_code: Option<WireErrorCode>,
        reason: ReasonCode,
        http_status: u16,
        retry_after_ms: Option<u64>,
        detail: String,
    },
}

/// Classifies a well-formed non-`101` HTTP `400..=599` coordinator response.
///
/// Decodes `WireErrorReply` JSON best-effort and falls back cleanly to HTTP status plus
/// delta-seconds `Retry-After` on non-JSON reverse-proxy error bodies.
fn classify_http_reject(
    reject: &HttpReject,
    upgrade_request_id: Option<&str>,
) -> HttpRejectClassification {
    let header_retry_ms = parse_retry_after_header_ms(&reject.headers);
    let decoded = decode_http_error_reply_best_effort(&reject.body, upgrade_request_id);
    let retry_after_ms = decoded
        .as_ref()
        .and_then(|r| r.error.retry_after_ms.map(u64::from))
        .or(header_retry_ms);
    let error_code = decoded.as_ref().map(|r| r.error.code);
    let reason = error_code.map_or(ReasonCode::None, reason_from_wire_error);

    if reject.status == 429 || (500..=599).contains(&reject.status) {
        let effective_reason = if reason != ReasonCode::None {
            reason
        } else if reject.status == 429 {
            ReasonCode::CapacityExhausted
        } else if reject.status == 503 {
            ReasonCode::AuthorityUnavailable
        } else {
            ReasonCode::None
        };
        let quorum_unavailable = reject.status == 503
            || error_code == Some(WireErrorCode::AuthorityUnavailable)
            || effective_reason == ReasonCode::AuthorityUnavailable;
        let detail = match error_code {
            Some(code) => format!(
                "coordinator discovery unavailable (HTTP {}; code={code}; reason={effective_reason})",
                reject.status
            ),
            None => format!(
                "coordinator discovery unavailable (HTTP {}; reason={effective_reason})",
                reject.status
            ),
        };
        return HttpRejectClassification::Unavailable {
            reason: effective_reason,
            quorum_unavailable,
            retry_after_ms,
            detail,
        };
    }

    let summary = match (reject.status, error_code) {
        (409, Some(WireErrorCode::AuthorityMismatch)) | (409, None) => {
            "HTTP 409 authority mismatch"
        }
        (409, Some(_)) => "HTTP 409 conflict",
        (401, _) => "HTTP 401 unauthenticated",
        (403, _) => "HTTP 403 not authorized",
        _ => "HTTP client refusal",
    };
    let detail = match error_code {
        Some(code) => format!(
            "coordinator refused discovery request ({summary}, status={}; code={code}; reason={reason})",
            reject.status
        ),
        None => format!(
            "coordinator refused discovery request ({summary}, status={}; reason={reason})",
            reject.status
        ),
    };
    HttpRejectClassification::Refused {
        error_code,
        reason,
        http_status: reject.status,
        retry_after_ms,
        detail,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CloseCodeClassification {
    GracefulRetryable,
    Refused,
    NonForkProtocolError(Error),
}

fn classify_ws_close(close: &WsCloseFrame) -> CloseCodeClassification {
    match close.code {
        None | Some(1001 | 1012 | 1013) => CloseCodeClassification::GracefulRetryable,
        Some(1008) => CloseCodeClassification::Refused,
        Some(code) => CloseCodeClassification::NonForkProtocolError(protocol_err(format!(
            "coordinator closed discovery WebSocket with non-retryable status code {code}"
        ))),
    }
}

fn sync_addr_offset(shared: &AtomicUsize, start: usize, end: usize) {
    let delta = end.wrapping_sub(start);
    if delta != 0 {
        shared.fetch_add(delta, Ordering::Relaxed);
    }
}

fn link_abort_handles(
    root: &LookupAbortHandle,
    extra: Option<&LookupAbortHandle>,
) -> (
    LookupAbortHandle,
    Option<crate::discovery::abort::WakeRegistration>,
) {
    let child = root.child();
    let reg = extra.map(|parent| {
        let child_for_cb = child.clone();
        let registration = parent.register_wake_callback(Arc::new(move || {
            child_for_cb.abort();
        }));
        if parent.is_aborted() {
            child.abort();
        }
        registration
    });
    (child, reg)
}

/// Synchronous multi-voter coordinator discovery client (`WSS /v1/discovery`, `mc/1`).
pub(crate) struct CoordinatorDiscoveryClient {
    config: DiscoveryConfig,
    tls_reloader: Arc<CoordinatorTlsReloader>,
    pin_state: Arc<ClusterPinState>,
    next_voter_idx: Arc<AtomicUsize>,
    addr_offset: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    root_stop: LookupAbortHandle,
    watch_ping_interval: Duration,
}

impl CoordinatorDiscoveryClient {
    /// Validates `config`, performs initial coordinator TLS 1.3 bundle validation, and picks
    /// a cryptographically random starting coordinator endpoint.
    pub(crate) fn new(config: DiscoveryConfig) -> Result<Self> {
        config.validate()?;
        let tls_reloader = Arc::new(CoordinatorTlsReloader::new(
            config.tls.clone(),
            config.fallback_ca,
        )?);
        let pin_state = Arc::new(ClusterPinState::from_config(&config));
        let start_idx = random_start_index(config.coordinators.len());
        Ok(Self {
            config,
            tls_reloader,
            pin_state,
            next_voter_idx: Arc::new(AtomicUsize::new(start_idx)),
            addr_offset: Arc::new(AtomicUsize::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
            root_stop: LookupAbortHandle::new(),
            watch_ping_interval: DEFAULT_WATCH_PING_INTERVAL,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_watch_ping_interval(mut self, interval: Duration) -> Self {
        self.watch_ping_interval = interval;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_start_voter_index(self, idx: usize) -> Self {
        let normalized = idx % self.config.coordinators.len();
        self.next_voter_idx.store(normalized, Ordering::Relaxed);
        self
    }

    #[cfg(test)]
    pub(crate) fn start_voter_index(&self) -> usize {
        self.next_voter_idx.load(Ordering::Relaxed) % self.config.coordinators.len()
    }

    fn lookup_single_endpoint(
        &self,
        ep_idx: usize,
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> SingleLookupOutcome {
        if abort.is_aborted() {
            return SingleLookupOutcome::Cancelled;
        }

        let tls_bundle = match self.tls_reloader.refresh(deadline, abort) {
            Ok(bundle) => bundle,
            Err(err) if err.code() == ErrorCode::Cancelled => {
                return SingleLookupOutcome::Cancelled;
            }
            Err(err) => return SingleLookupOutcome::TlsFailed(err),
        };

        let endpoint = &self.config.coordinators[ep_idx];
        let pinned_authority = self.pin_state.pinned_authority_id();
        let start_off = self.addr_offset.load(Ordering::Relaxed);
        let mut local_off = start_off;

        let conn_res = connect_discovery_ws(
            endpoint,
            &tls_bundle,
            pinned_authority.as_deref(),
            &mut local_off,
            deadline,
            abort,
        );
        sync_addr_offset(&self.addr_offset, start_off, local_off);

        let mut conn = match conn_res {
            Ok(c) => c,
            Err(WsConnectError::Cancelled) => return SingleLookupOutcome::Cancelled,
            Err(WsConnectError::Config(err)) => return SingleLookupOutcome::ProtocolAbort(err),
            Err(WsConnectError::Protocol(err)) => return SingleLookupOutcome::ProtocolAbort(err),
            Err(WsConnectError::Tls(err)) => return SingleLookupOutcome::TlsFailed(err),
            Err(WsConnectError::PreResponseEof) => {
                return SingleLookupOutcome::Retryable {
                    server_reason: None,
                    fallback_reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: false,
                    retry_after_ms: None,
                    detail: "coordinator closed connection before HTTP response".to_string(),
                };
            }
            Err(WsConnectError::TimedOut(msg)) => {
                return SingleLookupOutcome::Retryable {
                    server_reason: None,
                    fallback_reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    retry_after_ms: None,
                    detail: msg,
                };
            }
            Err(WsConnectError::Transport(err)) => {
                return SingleLookupOutcome::Retryable {
                    server_reason: None,
                    fallback_reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: false,
                    retry_after_ms: None,
                    detail: err.msg().to_string(),
                };
            }
            Err(WsConnectError::HttpStatus {
                reject,
                upgrade_request_id,
            }) => {
                return match classify_http_reject(&reject, Some(&upgrade_request_id)) {
                    HttpRejectClassification::Unavailable {
                        reason,
                        quorum_unavailable,
                        retry_after_ms,
                        detail,
                    } => SingleLookupOutcome::Retryable {
                        server_reason: (reason != ReasonCode::None).then_some(reason),
                        fallback_reason: if reason != ReasonCode::None {
                            reason
                        } else {
                            ReasonCode::AuthorityUnavailable
                        },
                        quorum_unavailable,
                        retry_after_ms,
                        detail,
                    },
                    HttpRejectClassification::Refused {
                        error_code,
                        reason,
                        http_status,
                        detail,
                        ..
                    } => SingleLookupOutcome::Refused {
                        error_code,
                        reason,
                        http_status: Some(http_status),
                        detail,
                    },
                };
            }
        };

        // Verify echoed HTTP 101 X-QuestDB-Authority against upfront/TOFU pins immediately.
        if let Err(err) = self
            .pin_state
            .verify_upgrade_authority(conn.echoed_authority())
        {
            conn.send_close_best_effort(Some(1002));
            return SingleLookupOutcome::ProtocolAbort(err);
        }

        let payload_req_id = match generate_distinct_request_id(conn.upgrade_request_id()) {
            Ok(id) => id,
            Err(err) => {
                return SingleLookupOutcome::Retryable {
                    server_reason: None,
                    fallback_reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: false,
                    retry_after_ms: None,
                    detail: err.msg().to_string(),
                };
            }
        };

        let pins = self.pin_state.observed_pins();
        let lookup_req = TopologyLookupRequest {
            authority_id: pins.authority_id,
            cluster: pins.cluster,
            database_id: pins.database_id,
            storage_namespace: pins.storage_namespace,
        };
        let encoded = match encode_topology_lookup_request(&payload_req_id, &lookup_req) {
            Ok(json) => json,
            Err(err) => return SingleLookupOutcome::ProtocolAbort(err),
        };

        conn.set_deadline(deadline);
        if let Err(err) = conn.send_text(&encoded) {
            return map_lookup_ws_err(err);
        }

        // Wait for the lookup reply Text frame (ignoring unsolicited Pong frames within deadline).
        loop {
            conn.set_deadline(deadline);
            match conn.recv_event() {
                Ok(WsInbound::Text(text)) => {
                    let decoded = match decode_lookup_response(text.as_bytes(), &payload_req_id) {
                        Ok(r) => r,
                        Err(err) => {
                            conn.send_close_best_effort(Some(1002));
                            return SingleLookupOutcome::ProtocolAbort(err);
                        }
                    };
                    return match decoded {
                        LookupResponse::Ok(snapshot) => {
                            match self
                                .pin_state
                                .validate_and_commit_snapshot(snapshot, conn.echoed_authority())
                            {
                                Ok(commit) => {
                                    conn.send_close_best_effort(Some(1000));
                                    SingleLookupOutcome::Ok(commit.snapshot)
                                }
                                Err(err) => {
                                    conn.send_close_best_effort(Some(1002));
                                    SingleLookupOutcome::ProtocolAbort(err)
                                }
                            }
                        }
                        LookupResponse::Unavailable { reason } => {
                            conn.send_close_best_effort(Some(1000));
                            SingleLookupOutcome::Retryable {
                                server_reason: (reason != ReasonCode::None).then_some(reason),
                                fallback_reason: if reason != ReasonCode::None {
                                    reason
                                } else {
                                    ReasonCode::AuthorityUnavailable
                                },
                                quorum_unavailable: reason == ReasonCode::AuthorityUnavailable,
                                retry_after_ms: None,
                                detail: format!(
                                    "coordinator discovery lookup returned unavailable (reason={reason})"
                                ),
                            }
                        }
                        LookupResponse::Refused { reason } => {
                            conn.send_close_best_effort(Some(1000));
                            SingleLookupOutcome::Refused {
                                error_code: None,
                                reason,
                                http_status: None,
                                detail: format!(
                                    "coordinator discovery lookup refused (reason={reason})"
                                ),
                            }
                        }
                        LookupResponse::ErrorReply(reply) => {
                            conn.send_close_best_effort(Some(1000));
                            let code = reply.error.code;
                            let reason = reason_from_wire_error(code);
                            if code.is_retryable_ws() {
                                SingleLookupOutcome::Retryable {
                                    server_reason: (reason != ReasonCode::None).then_some(reason),
                                    fallback_reason: if reason != ReasonCode::None {
                                        reason
                                    } else {
                                        ReasonCode::AuthorityUnavailable
                                    },
                                    quorum_unavailable: code == WireErrorCode::AuthorityUnavailable,
                                    retry_after_ms: reply.error.retry_after_ms.map(u64::from),
                                    detail: format!(
                                        "coordinator discovery lookup unavailable (code={code}; reason={reason})"
                                    ),
                                }
                            } else {
                                let detail = if code == WireErrorCode::AuthorityMismatch {
                                    format!(
                                        "coordinator refused discovery lookup (authority mismatch; code={code}; reason={reason})"
                                    )
                                } else {
                                    format!(
                                        "coordinator refused discovery lookup (code={code}; reason={reason})"
                                    )
                                };
                                SingleLookupOutcome::Refused {
                                    error_code: Some(code),
                                    reason,
                                    http_status: None,
                                    detail,
                                }
                            }
                        }
                    };
                }
                Ok(WsInbound::Pong(_)) => {
                    if Instant::now() >= deadline {
                        return SingleLookupOutcome::Retryable {
                            server_reason: None,
                            fallback_reason: ReasonCode::RequestTimeout,
                            quorum_unavailable: false,
                            retry_after_ms: None,
                            detail: "coordinator discovery lookup timed out".to_string(),
                        };
                    }
                }
                Ok(WsInbound::Close(close)) => {
                    return match classify_ws_close(&close) {
                        CloseCodeClassification::GracefulRetryable => {
                            SingleLookupOutcome::Retryable {
                                server_reason: None,
                                fallback_reason: ReasonCode::AuthorityUnavailable,
                                quorum_unavailable: false,
                                retry_after_ms: None,
                                detail: "coordinator closed discovery WebSocket gracefully"
                                    .to_string(),
                            }
                        }
                        CloseCodeClassification::Refused => SingleLookupOutcome::Refused {
                            error_code: None,
                            reason: ReasonCode::None,
                            http_status: None,
                            detail: "coordinator refused discovery WebSocket (WS Close 1008)"
                                .to_string(),
                        },
                        CloseCodeClassification::NonForkProtocolError(err) => {
                            SingleLookupOutcome::ProtocolAbort(err)
                        }
                    };
                }
                Ok(WsInbound::Eof) => {
                    return SingleLookupOutcome::Retryable {
                        server_reason: None,
                        fallback_reason: ReasonCode::AuthorityUnavailable,
                        quorum_unavailable: false,
                        retry_after_ms: None,
                        detail: "coordinator closed discovery WebSocket before replying"
                            .to_string(),
                    };
                }
                Err(err) => return map_lookup_ws_err(err),
            }
        }
    }
}

enum SingleLookupOutcome {
    Ok(Arc<crate::discovery::types::DiscoverySnapshot>),
    Retryable {
        server_reason: Option<ReasonCode>,
        fallback_reason: ReasonCode,
        quorum_unavailable: bool,
        retry_after_ms: Option<u64>,
        detail: String,
    },
    Refused {
        error_code: Option<WireErrorCode>,
        reason: ReasonCode,
        http_status: Option<u16>,
        detail: String,
    },
    TlsFailed(Error),
    ProtocolAbort(Error),
    Cancelled,
}

fn map_lookup_ws_err(err: WsRecvError) -> SingleLookupOutcome {
    match err {
        WsRecvError::Aborted => SingleLookupOutcome::Cancelled,
        WsRecvError::Protocol(e) => SingleLookupOutcome::ProtocolAbort(e),
        WsRecvError::Tls(e) => SingleLookupOutcome::TlsFailed(e),
        WsRecvError::TimedOut => SingleLookupOutcome::Retryable {
            server_reason: None,
            fallback_reason: ReasonCode::RequestTimeout,
            quorum_unavailable: false,
            retry_after_ms: None,
            detail: "coordinator discovery lookup timed out".to_string(),
        },
        WsRecvError::UnexpectedEof => SingleLookupOutcome::Retryable {
            server_reason: None,
            fallback_reason: ReasonCode::AuthorityUnavailable,
            quorum_unavailable: false,
            retry_after_ms: None,
            detail: "coordinator discovery WebSocket disconnected unexpectedly".to_string(),
        },
        WsRecvError::Io(e) => SingleLookupOutcome::Retryable {
            server_reason: None,
            fallback_reason: ReasonCode::AuthorityUnavailable,
            quorum_unavailable: false,
            retry_after_ms: None,
            detail: format!("coordinator discovery WebSocket I/O error: {e}"),
        },
    }
}

enum EndpointLookupState {
    Retryable,
    Refused {
        error_code: Option<WireErrorCode>,
        reason: ReasonCode,
        http_status: Option<u16>,
        detail: String,
    },
    TlsFailed(Error),
}

fn spawn_watch_thread_with<F>(
    attach_delay: Duration,
    watch_stop: LookupAbortHandle,
    spawn_fn: F,
) -> Result<WatchHandle>
where
    F: FnOnce() -> std::io::Result<thread::JoinHandle<()>>,
{
    match spawn_fn() {
        Ok(join) => Ok(WatchHandle::from_parts(watch_stop, Some(join))),
        Err(err) => {
            if !attach_delay.is_zero() {
                warn_discovery_throttled(
                    DiscoveryWarnEvent::ThreadSpawnDegraded,
                    "failed to spawn delayed discovery watch thread; continuing without background watch",
                );
                Ok(WatchHandle::noop())
            } else {
                Err(Error::new(
                    ErrorCode::SocketError,
                    format!("failed to spawn discovery watch thread: {err}"),
                ))
            }
        }
    }
}

impl DiscoveryClient for CoordinatorDiscoveryClient {
    fn lookup_fresh(&self, timeout: Duration, abort: &LookupAbortHandle) -> DiscoveryOutcome {
        if self.closed.load(Ordering::Acquire) || self.root_stop.is_aborted() || abort.is_aborted()
        {
            return DiscoveryOutcome::Cancelled(cancelled_err("discovery lookup cancelled"));
        }

        let effective_timeout = timeout.min(self.config.lookup_timeout);
        if effective_timeout.is_zero() {
            return DiscoveryOutcome::Unavailable {
                reason: ReasonCode::RequestTimeout,
                quorum_unavailable: false,
                detail: "discovery lookup deadline is zero".to_string(),
            };
        }

        let (effective_abort, _caller_link) = link_abort_handles(&self.root_stop, Some(abort));
        if self.closed.load(Ordering::Acquire) || effective_abort.is_aborted() {
            return DiscoveryOutcome::Cancelled(cancelled_err("discovery lookup cancelled"));
        }

        let now = Instant::now();
        let deadline = now
            .checked_add(effective_timeout)
            .unwrap_or_else(|| now + self.config.lookup_timeout);

        let n = self.config.coordinators.len();
        let mut endpoint_states: Vec<EndpointLookupState> =
            (0..n).map(|_| EndpointLookupState::Retryable).collect();

        let mut last_server_reason: Option<ReasonCode> = None;
        let mut fallback_reason = ReasonCode::RequestTimeout;
        let mut any_quorum_unavailable = false;
        let mut last_unavailable_detail =
            "all coordinator endpoints unavailable before lookup deadline".to_string();
        let mut round_idx: u32 = 0;

        loop {
            if effective_abort.is_aborted() {
                return DiscoveryOutcome::Cancelled(cancelled_err("discovery lookup cancelled"));
            }
            if Instant::now() >= deadline {
                break;
            }

            let round_start = self.next_voter_idx.fetch_add(1, Ordering::Relaxed) % n;
            let retryable_order: Vec<usize> = (0..n)
                .map(|offset| (round_start + offset) % n)
                .filter(|&idx| matches!(endpoint_states[idx], EndpointLookupState::Retryable))
                .collect();

            if retryable_order.is_empty() {
                break;
            }

            let mut round_retryable_attempts: usize = 0;
            let mut round_hints_count: usize = 0;
            let mut round_min_hint_ms: Option<u64> = None;

            for (pos, &ep_idx) in retryable_order.iter().enumerate() {
                if effective_abort.is_aborted() {
                    return DiscoveryOutcome::Cancelled(cancelled_err(
                        "discovery lookup cancelled",
                    ));
                }
                let attempt_now = Instant::now();
                let rem = deadline.saturating_duration_since(attempt_now);
                if rem.is_zero() {
                    break;
                }
                if pos > 0 {
                    self.next_voter_idx.fetch_add(1, Ordering::Relaxed);
                }

                let remaining_in_round = retryable_order.len() - pos;
                let ep_budget = split_linear_budget(rem, remaining_in_round);
                let ep_deadline = attempt_now
                    .checked_add(ep_budget)
                    .map_or(deadline, |d| d.min(deadline));

                match self.lookup_single_endpoint(ep_idx, ep_deadline, &effective_abort) {
                    SingleLookupOutcome::Ok(snapshot) => {
                        return DiscoveryOutcome::Ok(snapshot);
                    }
                    SingleLookupOutcome::Cancelled => {
                        return DiscoveryOutcome::Cancelled(cancelled_err(
                            "discovery lookup cancelled",
                        ));
                    }
                    SingleLookupOutcome::ProtocolAbort(err) => {
                        return DiscoveryOutcome::Protocol(err);
                    }
                    SingleLookupOutcome::Refused {
                        error_code,
                        reason,
                        http_status,
                        detail,
                    } => {
                        endpoint_states[ep_idx] = EndpointLookupState::Refused {
                            error_code,
                            reason,
                            http_status,
                            detail,
                        };
                    }
                    SingleLookupOutcome::TlsFailed(err) => {
                        endpoint_states[ep_idx] = EndpointLookupState::TlsFailed(err);
                    }
                    SingleLookupOutcome::Retryable {
                        server_reason,
                        fallback_reason: ep_fallback,
                        quorum_unavailable,
                        retry_after_ms,
                        detail,
                    } => {
                        round_retryable_attempts += 1;
                        if let Some(reason) = server_reason {
                            last_server_reason = Some(reason);
                        }
                        fallback_reason = ep_fallback;
                        any_quorum_unavailable |= quorum_unavailable;
                        last_unavailable_detail = detail;
                        if let Some(ms) = retry_after_ms {
                            round_hints_count += 1;
                            round_min_hint_ms =
                                Some(round_min_hint_ms.map_or(ms, |cur| cur.min(ms)));
                        }
                    }
                }
            }

            let any_retryable_left = endpoint_states
                .iter()
                .any(|s| matches!(s, EndpointLookupState::Retryable));
            if !any_retryable_left {
                break;
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }

            let delay =
                if round_retryable_attempts > 0 && round_hints_count == round_retryable_attempts {
                    Duration::from_millis(round_min_hint_ms.unwrap_or(0))
                } else {
                    Duration::from_millis(lookup_backoff_ms(
                        round_idx,
                        random_u64(u64::from(round_idx)),
                    ))
                };
            round_idx = round_idx.saturating_add(1);

            // Stop immediately without sleeping when remaining budget cannot cover the backoff delay.
            if remaining <= delay {
                break;
            }

            if !delay.is_zero() {
                let wake_at = Instant::now()
                    .checked_add(delay)
                    .map_or(deadline, |d| d.min(deadline));
                if effective_abort.sleep_until(wake_at) {
                    return DiscoveryOutcome::Cancelled(cancelled_err(
                        "discovery lookup cancelled",
                    ));
                }
            }
        }

        if effective_abort.is_aborted() {
            return DiscoveryOutcome::Cancelled(cancelled_err("discovery lookup cancelled"));
        }

        // Exhaustion ranking: Unavailable > Refused > TlsError.
        if endpoint_states
            .iter()
            .any(|s| matches!(s, EndpointLookupState::Retryable))
        {
            return DiscoveryOutcome::Unavailable {
                reason: last_server_reason.unwrap_or(fallback_reason),
                quorum_unavailable: any_quorum_unavailable,
                detail: last_unavailable_detail,
            };
        }

        let mut last_tls: Option<Error> = None;
        for state in endpoint_states {
            match state {
                EndpointLookupState::Refused {
                    error_code,
                    reason,
                    http_status,
                    detail,
                } => {
                    return DiscoveryOutcome::Refused {
                        error_code,
                        reason,
                        http_status,
                        detail,
                    };
                }
                EndpointLookupState::TlsFailed(err) => {
                    last_tls = Some(err);
                }
                EndpointLookupState::Retryable => {}
            }
        }

        if let Some(tls_err) = last_tls {
            return DiscoveryOutcome::Tls(tls_err);
        }

        DiscoveryOutcome::Unavailable {
            reason: last_server_reason.unwrap_or(fallback_reason),
            quorum_unavailable: any_quorum_unavailable,
            detail: last_unavailable_detail,
        }
    }

    fn watch(
        &self,
        after_cursor: Option<Cursor>,
        attach_delay: Duration,
        listener: Arc<dyn WatchListener>,
        parent_stop: Option<LookupAbortHandle>,
    ) -> Result<WatchHandle> {
        // Validate local config and closed/cancelled state eagerly before spawning.
        self.config.validate()?;
        if self.closed.load(Ordering::Acquire) || self.root_stop.is_aborted() {
            return Err(cancelled_err("discovery client is closed"));
        }
        if parent_stop
            .as_ref()
            .is_some_and(LookupAbortHandle::is_aborted)
        {
            return Err(cancelled_err("discovery watch cancelled"));
        }

        let (watch_stop, parent_link) = link_abort_handles(&self.root_stop, parent_stop.as_ref());
        let worker_stop = watch_stop.clone();

        let worker = WatchWorker {
            config: self.config.clone(),
            tls_reloader: Arc::clone(&self.tls_reloader),
            pin_state: Arc::clone(&self.pin_state),
            next_voter_idx: Arc::clone(&self.next_voter_idx),
            addr_offset: Arc::clone(&self.addr_offset),
            watch_ping_interval: self.watch_ping_interval,
        };

        spawn_watch_thread_with(attach_delay, watch_stop, move || {
            thread::Builder::new()
                .name("qdb-disc-watch".to_string())
                .spawn(move || {
                    let _parent_link = parent_link;
                    worker.run(after_cursor, attach_delay, listener, worker_stop);
                })
        })
    }

    fn pinned_scope(&self) -> ObservedScopePins {
        self.pin_state.observed_pins()
    }

    fn lookup_timeout(&self) -> Duration {
        self.config.lookup_timeout
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.root_stop.abort();
    }
}

struct WatchWorker {
    config: DiscoveryConfig,
    tls_reloader: Arc<CoordinatorTlsReloader>,
    pin_state: Arc<ClusterPinState>,
    next_voter_idx: Arc<AtomicUsize>,
    addr_offset: Arc<AtomicUsize>,
    watch_ping_interval: Duration,
}

#[derive(Default)]
struct ConnectivityTracker {
    last: Option<(bool, bool)>,
}

impl ConnectivityTracker {
    fn emit(&mut self, listener: &Arc<dyn WatchListener>, connected: bool, resnapshotting: bool) {
        let next = (connected, resnapshotting);
        if self.last != Some(next) {
            self.last = Some(next);
            listener.on_notification(WatchNotification::ConnectivityChanged {
                connected,
                resnapshotting,
            });
        }
    }
}

enum AttachAttemptOutcome<'a> {
    Attached(Box<DiscoveryWsConnection<'a>>),
    FatalRaftFork,
    NonForkProtocolError,
    ResnapshotRequired,
    Retryable { retry_after_ms: Option<u32> },
    Refused { retry_after_ms: Option<u32> },
    TlsError,
    Aborted,
}

enum ActiveStreamEnd {
    Aborted,
    FatalRaftFork,
    Closed(WatchCloseReason),
}

impl WatchWorker {
    fn run(
        self,
        after_cursor: Option<Cursor>,
        attach_delay: Duration,
        listener: Arc<dyn WatchListener>,
        stop: LookupAbortHandle,
    ) {
        if !attach_delay.is_zero() {
            let now = Instant::now();
            let wake_at = now
                .checked_add(attach_delay)
                .unwrap_or_else(|| now + Duration::from_secs(3_600));
            if stop.sleep_until(wake_at) {
                return;
            }
        }

        let mut sm = WatchStateMachine::new();
        let mut resume_after =
            WatchStateMachine::sanitize_resume_after(after_cursor, &self.pin_state);
        // Preserve caller-supplied resume_after if the initial connect fails before HTTP 101.
        sm.on_open(resume_after.clone(), None);

        let mut connectivity = ConnectivityTracker::default();
        let n = self.config.coordinators.len();

        while !stop.is_aborted() {
            resume_after = WatchStateMachine::sanitize_resume_after(resume_after, &self.pin_state);
            let round_now = Instant::now();
            let round_deadline = round_now
                .checked_add(self.config.watch_attach_timeout)
                .unwrap_or_else(|| round_now + Duration::from_secs(2));
            let round_start = self.next_voter_idx.fetch_add(1, Ordering::Relaxed) % n;

            let mut round_close_reason: Option<WatchCloseReason> = None;
            let mut round_retry_after: Option<u32> = None;

            for step in 0..n {
                if stop.is_aborted() {
                    return;
                }
                let attempt_now = Instant::now();
                let rem = round_deadline.saturating_duration_since(attempt_now);
                if rem.is_zero() {
                    break;
                }
                if step > 0 {
                    self.next_voter_idx.fetch_add(1, Ordering::Relaxed);
                }

                let ep_idx = (round_start + step) % n;
                let remaining_voters = n - step;
                let ep_budget = split_linear_budget(rem, remaining_voters);
                let ep_deadline = attempt_now
                    .checked_add(ep_budget)
                    .map_or(round_deadline, |d| d.min(round_deadline));

                match self.try_attach_endpoint(
                    ep_idx,
                    &resume_after,
                    ep_deadline,
                    &mut sm,
                    &mut connectivity,
                    &listener,
                    &stop,
                ) {
                    AttachAttemptOutcome::Attached(conn) => {
                        connectivity.emit(&listener, true, false);
                        match self.run_active_stream(
                            *conn,
                            &mut sm,
                            &mut connectivity,
                            &listener,
                            &stop,
                        ) {
                            ActiveStreamEnd::Aborted | ActiveStreamEnd::FatalRaftFork => return,
                            ActiveStreamEnd::Closed(reason) => {
                                round_close_reason = Some(reason);
                                break;
                            }
                        }
                    }
                    AttachAttemptOutcome::Aborted | AttachAttemptOutcome::FatalRaftFork => return,
                    AttachAttemptOutcome::NonForkProtocolError => {
                        round_close_reason = Some(WatchCloseReason::NonForkProtocolError);
                        break;
                    }
                    AttachAttemptOutcome::ResnapshotRequired => {
                        round_close_reason = Some(WatchCloseReason::ResnapshotRequired);
                        break;
                    }
                    AttachAttemptOutcome::Retryable { retry_after_ms } => {
                        if let Some(ms) = retry_after_ms {
                            round_retry_after =
                                Some(round_retry_after.map_or(ms, |cur| cur.min(ms)));
                        }
                    }
                    AttachAttemptOutcome::Refused { retry_after_ms } => {
                        warn_discovery_throttled(
                            DiscoveryWarnEvent::WatchAuthRefused,
                            "coordinator refused discovery watch attach; rotating voters and retrying",
                        );
                        if let Some(ms) = retry_after_ms {
                            round_retry_after =
                                Some(round_retry_after.map_or(ms, |cur| cur.min(ms)));
                        }
                    }
                    AttachAttemptOutcome::TlsError => {}
                }
            }

            if stop.is_aborted() {
                return;
            }

            let close_reason = round_close_reason.unwrap_or(WatchCloseReason::Error {
                retry_after_ms: round_retry_after,
            });
            let resnapshotting = matches!(close_reason, WatchCloseReason::ResnapshotRequired);
            connectivity.emit(&listener, false, resnapshotting);

            let plan = sm.on_close(close_reason, &self.pin_state);
            resume_after = plan.resume_after;

            if !plan.delay.is_zero() {
                let sleep_until = Instant::now()
                    .checked_add(plan.delay)
                    .unwrap_or_else(Instant::now);
                if stop.sleep_until(sleep_until) {
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_attach_endpoint<'a>(
        &self,
        ep_idx: usize,
        resume_after: &Option<Cursor>,
        deadline: Instant,
        sm: &mut WatchStateMachine,
        connectivity: &mut ConnectivityTracker,
        listener: &Arc<dyn WatchListener>,
        stop: &'a LookupAbortHandle,
    ) -> AttachAttemptOutcome<'a> {
        if stop.is_aborted() {
            return AttachAttemptOutcome::Aborted;
        }

        let tls_bundle = match self.tls_reloader.refresh(deadline, stop) {
            Ok(b) => b,
            Err(err) if err.code() == ErrorCode::Cancelled => return AttachAttemptOutcome::Aborted,
            Err(_) => return AttachAttemptOutcome::TlsError,
        };

        let endpoint = &self.config.coordinators[ep_idx];
        let pinned_authority = self.pin_state.pinned_authority_id();
        let start_off = self.addr_offset.load(Ordering::Relaxed);
        let mut local_off = start_off;

        let conn_res = connect_discovery_ws(
            endpoint,
            &tls_bundle,
            pinned_authority.as_deref(),
            &mut local_off,
            deadline,
            stop,
        );
        sync_addr_offset(&self.addr_offset, start_off, local_off);

        let mut conn = match conn_res {
            Ok(c) => c,
            Err(WsConnectError::Cancelled) => return AttachAttemptOutcome::Aborted,
            Err(WsConnectError::Config(err)) | Err(WsConnectError::Protocol(err)) => {
                listener.on_notification(WatchNotification::NonForkProtocolError(err));
                return AttachAttemptOutcome::NonForkProtocolError;
            }
            Err(WsConnectError::Tls(_)) => return AttachAttemptOutcome::TlsError,
            Err(WsConnectError::PreResponseEof)
            | Err(WsConnectError::TimedOut(_))
            | Err(WsConnectError::Transport(_)) => {
                return AttachAttemptOutcome::Retryable {
                    retry_after_ms: None,
                };
            }
            Err(WsConnectError::HttpStatus {
                reject,
                upgrade_request_id,
            }) => {
                return match classify_http_reject(&reject, Some(&upgrade_request_id)) {
                    HttpRejectClassification::Unavailable { retry_after_ms, .. } => {
                        AttachAttemptOutcome::Retryable {
                            retry_after_ms: retry_after_ms
                                .map(|ms| ms.min(u64::from(u32::MAX)) as u32),
                        }
                    }
                    HttpRejectClassification::Refused { retry_after_ms, .. } => {
                        AttachAttemptOutcome::Refused {
                            retry_after_ms: retry_after_ms
                                .map(|ms| ms.min(u64::from(u32::MAX)) as u32),
                        }
                    }
                };
            }
        };

        if let Err(err) = self
            .pin_state
            .verify_upgrade_authority(conn.echoed_authority())
        {
            if err.is_raft_history_fork() {
                connectivity.emit(listener, false, false);
                listener.on_notification(WatchNotification::RaftFork(err));
                conn.send_close_best_effort(Some(1002));
                return AttachAttemptOutcome::FatalRaftFork;
            }
            listener.on_notification(WatchNotification::NonForkProtocolError(err));
            conn.send_close_best_effort(Some(1002));
            return AttachAttemptOutcome::NonForkProtocolError;
        }

        let subscribe_req_id = match generate_distinct_request_id(conn.upgrade_request_id()) {
            Ok(id) => id,
            Err(_) => {
                return AttachAttemptOutcome::Retryable {
                    retry_after_ms: None,
                };
            }
        };

        let pins = self.pin_state.observed_pins();
        let sub_req = TopologyWatchSubscribeRequest {
            authority_id: pins.authority_id,
            cluster: pins.cluster,
            database_id: pins.database_id,
            storage_namespace: pins.storage_namespace,
            resume_after: resume_after.clone(),
        };
        let encoded = match encode_topology_watch_subscribe_request(&subscribe_req_id, &sub_req) {
            Ok(json) => json,
            Err(err) => {
                listener.on_notification(WatchNotification::NonForkProtocolError(err));
                return AttachAttemptOutcome::NonForkProtocolError;
            }
        };

        sm.on_open(
            resume_after.clone(),
            conn.echoed_authority().map(str::to_string),
        );

        conn.set_deadline(deadline);
        if let Err(err) = conn.send_text(&encoded) {
            return map_attach_ws_err(err, listener);
        }

        // Wait for the initial watch attach frame within `watch_attach_timeout`.
        loop {
            conn.set_deadline(deadline);
            match conn.recv_event() {
                Ok(WsInbound::Text(text)) => {
                    let inbound =
                        match decode_watch_inbound_frame(text.as_bytes(), &subscribe_req_id) {
                            Ok(frame) => frame,
                            Err(err) => {
                                listener
                                    .on_notification(WatchNotification::NonForkProtocolError(err));
                                conn.send_close_best_effort(Some(1002));
                                return AttachAttemptOutcome::NonForkProtocolError;
                            }
                        };
                    let action = match inbound {
                        WatchInboundFrame::Attach(attach) => {
                            sm.on_attach_response(attach, &self.pin_state)
                        }
                        WatchInboundFrame::Event(event) => sm.on_event(*event, &self.pin_state),
                    };
                    return match action {
                        WatchAction::EmitSnapshot { snapshot, .. } => {
                            listener.on_notification(WatchNotification::Snapshot(snapshot));
                            AttachAttemptOutcome::Attached(Box::new(conn))
                        }
                        WatchAction::Resnapshot { .. } => {
                            conn.send_close_best_effort(Some(1000));
                            AttachAttemptOutcome::ResnapshotRequired
                        }
                        WatchAction::AttachUnavailable { retry_after_ms, .. } => {
                            conn.send_close_best_effort(Some(1000));
                            AttachAttemptOutcome::Retryable { retry_after_ms }
                        }
                        WatchAction::AttachRefused { retry_after_ms, .. } => {
                            conn.send_close_best_effort(Some(1000));
                            AttachAttemptOutcome::Refused { retry_after_ms }
                        }
                        WatchAction::NonForkProtocolError(err) => {
                            listener.on_notification(WatchNotification::NonForkProtocolError(err));
                            conn.send_close_best_effort(Some(1002));
                            AttachAttemptOutcome::NonForkProtocolError
                        }
                        WatchAction::FatalRaftFork(err) => {
                            connectivity.emit(listener, false, false);
                            listener.on_notification(WatchNotification::RaftFork(err));
                            conn.send_close_best_effort(Some(1002));
                            AttachAttemptOutcome::FatalRaftFork
                        }
                        WatchAction::IgnoreDuplicate => {
                            listener.on_notification(WatchNotification::NonForkProtocolError(
                                protocol_err(
                                    "unexpected duplicate event before watch attach snapshot",
                                ),
                            ));
                            conn.send_close_best_effort(Some(1002));
                            AttachAttemptOutcome::NonForkProtocolError
                        }
                    };
                }
                Ok(WsInbound::Pong(_)) => {
                    if Instant::now() >= deadline {
                        return AttachAttemptOutcome::Retryable {
                            retry_after_ms: None,
                        };
                    }
                }
                Ok(WsInbound::Close(close)) => {
                    return match classify_ws_close(&close) {
                        CloseCodeClassification::GracefulRetryable => {
                            AttachAttemptOutcome::Retryable {
                                retry_after_ms: None,
                            }
                        }
                        CloseCodeClassification::Refused => AttachAttemptOutcome::Refused {
                            retry_after_ms: None,
                        },
                        CloseCodeClassification::NonForkProtocolError(err) => {
                            listener.on_notification(WatchNotification::NonForkProtocolError(err));
                            AttachAttemptOutcome::NonForkProtocolError
                        }
                    };
                }
                Ok(WsInbound::Eof) => {
                    return AttachAttemptOutcome::Retryable {
                        retry_after_ms: None,
                    };
                }
                Err(err) => return map_attach_ws_err(err, listener),
            }
        }
    }

    fn run_active_stream(
        &self,
        mut conn: DiscoveryWsConnection<'_>,
        sm: &mut WatchStateMachine,
        connectivity: &mut ConnectivityTracker,
        listener: &Arc<dyn WatchListener>,
        stop: &LookupAbortHandle,
    ) -> ActiveStreamEnd {
        let mut ping_counter: u64 = 0;
        let mut pending_ping: Option<([u8; 8], Instant)> = None;
        let mut next_idle_ping_at = Instant::now()
            .checked_add(self.watch_ping_interval)
            .unwrap_or_else(Instant::now);

        loop {
            if stop.is_aborted() {
                conn.send_close_best_effort(Some(1000));
                return ActiveStreamEnd::Aborted;
            }

            // Check deadlines before reading so a continuous flood of buffered unsolicited
            // Pongs cannot delay idle Ping transmission or mask a Pong timeout.
            let now = Instant::now();
            if let Some((_, pong_deadline)) = pending_ping {
                if now >= pong_deadline {
                    conn.send_close_best_effort(Some(1001));
                    return ActiveStreamEnd::Closed(WatchCloseReason::PingTimeout);
                }
            } else if now >= next_idle_ping_at {
                ping_counter = ping_counter.wrapping_add(1);
                let payload = ping_counter.to_be_bytes();
                let pong_deadline = now
                    .checked_add(self.config.watch_pong_timeout)
                    .unwrap_or(now);
                conn.set_deadline(pong_deadline);
                match conn.send_ping(&payload) {
                    Ok(()) => {
                        pending_ping = Some((payload, pong_deadline));
                    }
                    Err(WsRecvError::Aborted) => return ActiveStreamEnd::Aborted,
                    Err(_) => {
                        return ActiveStreamEnd::Closed(WatchCloseReason::PingTimeout);
                    }
                }
            }

            let read_deadline = match pending_ping {
                Some((_, pong_deadline)) => pong_deadline,
                None => next_idle_ping_at,
            };
            conn.set_deadline(read_deadline);

            match conn.recv_event() {
                Ok(WsInbound::Text(text)) => {
                    let frame = match decode_watch_frame(text.as_bytes()) {
                        Ok(f) => f,
                        Err(err) => {
                            listener.on_notification(WatchNotification::NonForkProtocolError(err));
                            conn.send_close_best_effort(Some(1002));
                            return ActiveStreamEnd::Closed(WatchCloseReason::NonForkProtocolError);
                        }
                    };

                    // Any valid mc/1 watch frame satisfies an in-flight Ping and resets idle timer.
                    pending_ping = None;
                    next_idle_ping_at = Instant::now()
                        .checked_add(self.watch_ping_interval)
                        .unwrap_or_else(Instant::now);

                    match frame {
                        WatchFrame::ResnapshotRequired { .. } => {
                            conn.send_close_best_effort(Some(1000));
                            return ActiveStreamEnd::Closed(WatchCloseReason::ResnapshotRequired);
                        }
                        WatchFrame::Event(event) => match sm.on_event(*event, &self.pin_state) {
                            WatchAction::EmitSnapshot { snapshot, .. } => {
                                listener.on_notification(WatchNotification::Snapshot(snapshot));
                            }
                            WatchAction::IgnoreDuplicate => {}
                            WatchAction::Resnapshot { .. } => {
                                conn.send_close_best_effort(Some(1000));
                                return ActiveStreamEnd::Closed(
                                    WatchCloseReason::ResnapshotRequired,
                                );
                            }
                            WatchAction::NonForkProtocolError(err) => {
                                listener
                                    .on_notification(WatchNotification::NonForkProtocolError(err));
                                conn.send_close_best_effort(Some(1002));
                                return ActiveStreamEnd::Closed(
                                    WatchCloseReason::NonForkProtocolError,
                                );
                            }
                            WatchAction::FatalRaftFork(err) => {
                                connectivity.emit(listener, false, false);
                                listener.on_notification(WatchNotification::RaftFork(err));
                                conn.send_close_best_effort(Some(1002));
                                return ActiveStreamEnd::FatalRaftFork;
                            }
                            WatchAction::AttachUnavailable { retry_after_ms, .. }
                            | WatchAction::AttachRefused { retry_after_ms, .. } => {
                                conn.send_close_best_effort(Some(1000));
                                return ActiveStreamEnd::Closed(WatchCloseReason::Error {
                                    retry_after_ms,
                                });
                            }
                        },
                    }
                }
                Ok(WsInbound::Pong(payload)) => {
                    // Accept only a Pong whose payload matches the outstanding monotonic Ping;
                    // ignore unsolicited or mismatched Pongs without clearing `pending_ping` or
                    // advancing quorum freshness.
                    if let Some((expected, _)) = pending_ping
                        && payload.as_slice() == expected.as_slice()
                    {
                        pending_ping = None;
                        next_idle_ping_at = Instant::now()
                            .checked_add(self.watch_ping_interval)
                            .unwrap_or_else(Instant::now);
                    }
                }
                Ok(WsInbound::Close(close)) => {
                    return match classify_ws_close(&close) {
                        CloseCodeClassification::GracefulRetryable => {
                            ActiveStreamEnd::Closed(WatchCloseReason::GracefulClose)
                        }
                        CloseCodeClassification::Refused => {
                            warn_discovery_throttled(
                                DiscoveryWarnEvent::WatchAuthRefused,
                                "coordinator closed discovery watch with policy refusal (WS 1008)",
                            );
                            ActiveStreamEnd::Closed(WatchCloseReason::Error {
                                retry_after_ms: None,
                            })
                        }
                        CloseCodeClassification::NonForkProtocolError(err) => {
                            listener.on_notification(WatchNotification::NonForkProtocolError(err));
                            ActiveStreamEnd::Closed(WatchCloseReason::NonForkProtocolError)
                        }
                    };
                }
                Ok(WsInbound::Eof) => {
                    return ActiveStreamEnd::Closed(WatchCloseReason::GracefulClose);
                }
                Err(WsRecvError::TimedOut) => {
                    if pending_ping.is_some() {
                        conn.send_close_best_effort(Some(1001));
                        return ActiveStreamEnd::Closed(WatchCloseReason::PingTimeout);
                    }

                    ping_counter = ping_counter.wrapping_add(1);
                    let payload = ping_counter.to_be_bytes();
                    let pong_deadline = Instant::now()
                        .checked_add(self.config.watch_pong_timeout)
                        .unwrap_or_else(Instant::now);
                    conn.set_deadline(pong_deadline);
                    match conn.send_ping(&payload) {
                        Ok(()) => {
                            pending_ping = Some((payload, pong_deadline));
                        }
                        Err(WsRecvError::Aborted) => return ActiveStreamEnd::Aborted,
                        Err(_) => {
                            return ActiveStreamEnd::Closed(WatchCloseReason::PingTimeout);
                        }
                    }
                }
                Err(WsRecvError::Aborted) => {
                    conn.send_close_best_effort(Some(1000));
                    return ActiveStreamEnd::Aborted;
                }
                Err(WsRecvError::Protocol(err)) => {
                    listener.on_notification(WatchNotification::NonForkProtocolError(err));
                    conn.send_close_best_effort(Some(1002));
                    return ActiveStreamEnd::Closed(WatchCloseReason::NonForkProtocolError);
                }
                Err(WsRecvError::Tls(_))
                | Err(WsRecvError::Io(_))
                | Err(WsRecvError::UnexpectedEof) => {
                    return ActiveStreamEnd::Closed(WatchCloseReason::Error {
                        retry_after_ms: None,
                    });
                }
            }
        }
    }
}

fn map_attach_ws_err<'a>(
    err: WsRecvError,
    listener: &Arc<dyn WatchListener>,
) -> AttachAttemptOutcome<'a> {
    match err {
        WsRecvError::Aborted => AttachAttemptOutcome::Aborted,
        WsRecvError::Protocol(e) => {
            listener.on_notification(WatchNotification::NonForkProtocolError(e));
            AttachAttemptOutcome::NonForkProtocolError
        }
        WsRecvError::Tls(_) => AttachAttemptOutcome::TlsError,
        WsRecvError::TimedOut | WsRecvError::UnexpectedEof | WsRecvError::Io(_) => {
            AttachAttemptOutcome::Retryable {
                retry_after_ms: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::types::{
        CoordinatorEndpoint, DEFAULT_DISCOVERY_LOOKUP_TIMEOUT, DEFAULT_DISCOVERY_STALE_AFTER,
        DEFAULT_WATCH_ATTACH_TIMEOUT, DEFAULT_WATCH_PONG_TIMEOUT, DiscoveryTlsPaths, ScopePins,
        ZonePolicy, default_fallback_ca,
    };

    struct NoopListener;
    impl WatchListener for NoopListener {
        fn on_notification(&self, _event: WatchNotification) {}
    }

    fn minimal_config() -> DiscoveryConfig {
        DiscoveryConfig {
            coordinators: vec![CoordinatorEndpoint::parse("127.0.0.1:9093").unwrap()],
            cluster: Some("prod".to_string()),
            authority_id: Some("11111111-2222-4333-8444-555555555555".to_string()),
            scope_pins: ScopePins::default(),
            tls: DiscoveryTlsPaths::default(),
            fallback_ca: default_fallback_ca(),
            stale_after: DEFAULT_DISCOVERY_STALE_AFTER,
            lookup_timeout: DEFAULT_DISCOVERY_LOOKUP_TIMEOUT,
            watch_attach_timeout: DEFAULT_WATCH_ATTACH_TIMEOUT,
            watch_pong_timeout: DEFAULT_WATCH_PONG_TIMEOUT,
            zone: None,
            zone_policy: ZonePolicy::Prefer,
        }
    }

    #[test]
    fn parse_retry_after_handles_delta_seconds_saturation_and_ignores_http_date() {
        assert_eq!(parse_retry_after_header_ms(&Headers::default()), None);
        assert_eq!(
            parse_retry_after_header_ms(&Headers::from_pairs([("Retry-After", "0")])),
            Some(0)
        );
        assert_eq!(
            parse_retry_after_header_ms(&Headers::from_pairs([("retry-after", " 12 ")])),
            Some(12_000)
        );
        assert_eq!(
            parse_retry_after_header_ms(&Headers::from_pairs([(
                "Retry-After",
                "999999999999999999999999999999"
            )])),
            Some(u64::MAX)
        );
        // HTTP-date and invalid strings must be ignored cleanly.
        assert_eq!(
            parse_retry_after_header_ms(&Headers::from_pairs([(
                "Retry-After",
                "Wed, 21 Oct 2026 07:28:00 GMT"
            )])),
            None
        );
        assert_eq!(
            parse_retry_after_header_ms(&Headers::from_pairs([("Retry-After", "-5")])),
            None
        );
    }

    #[test]
    fn lookup_backoff_is_bounded_50_to_500_ms_and_overflow_safe() {
        for round in [0u32, 1, 2, 3, 10, u32::MAX] {
            for rand in [0u64, 1, 17, 999, u64::MAX] {
                let ms = lookup_backoff_ms(round, rand);
                assert!(
                    (LOOKUP_BACKOFF_MIN_MS..=LOOKUP_BACKOFF_MAX_MS).contains(&ms),
                    "round={round} rand={rand} produced out-of-range {ms} ms"
                );
            }
        }
    }

    #[test]
    fn classify_http_reject_handles_json_html_fallback_and_refusal_diagnostics() {
        let req_id = "01234567-89ab-4cde-8f01-23456789abcd";

        // 503 with valid WireErrorReply prefers JSON retry_after_ms over Retry-After header.
        let json_503 = HttpReject {
            status: 503,
            headers: Headers::from_pairs([("Retry-After", "9")]),
            body: format!(
                r#"{{"error":{{"code":"authority_unavailable","operation_id":null,"retry_after_ms":250}},"format":"mc/1","request_id":"{req_id}"}}"#
            )
            .into_bytes(),
        };
        assert_eq!(
            classify_http_reject(&json_503, Some(req_id)),
            HttpRejectClassification::Unavailable {
                reason: ReasonCode::AuthorityUnavailable,
                quorum_unavailable: true,
                retry_after_ms: Some(250),
                detail: "coordinator discovery unavailable (HTTP 503; code=authority_unavailable; reason=authority_unavailable)".to_string(),
            }
        );

        // 503 HTML proxy page falls back cleanly to HTTP status + delta-seconds Retry-After.
        let html_503 = HttpReject {
            status: 503,
            headers: Headers::from_pairs([("Retry-After", "2")]),
            body: b"<html><body>503 Service Unavailable</body></html>".to_vec(),
        };
        assert_eq!(
            classify_http_reject(&html_503, Some(req_id)),
            HttpRejectClassification::Unavailable {
                reason: ReasonCode::AuthorityUnavailable,
                quorum_unavailable: true,
                retry_after_ms: Some(2_000),
                detail:
                    "coordinator discovery unavailable (HTTP 503; reason=authority_unavailable)"
                        .to_string(),
            }
        );

        // HTTP 500 with persistence_failed is retryable on HTTP (unlike WS WireErrorReply).
        let http_500 = HttpReject {
            status: 500,
            headers: Headers::default(),
            body: br#"{"error":{"code":"persistence_failed","operation_id":null,"retry_after_ms":null},"format":"mc/1","request_id":null}"#.to_vec(),
        };
        assert!(matches!(
            classify_http_reject(&http_500, Some(req_id)),
            HttpRejectClassification::Unavailable {
                reason: ReasonCode::PersistenceFailed,
                quorum_unavailable: false,
                ..
            }
        ));

        // 429 is retryable CapacityExhausted.
        let http_429 = HttpReject {
            status: 429,
            headers: Headers::from_pairs([("Retry-After", "1")]),
            body: Vec::new(),
        };
        assert!(matches!(
            classify_http_reject(&http_429, Some(req_id)),
            HttpRejectClassification::Unavailable {
                reason: ReasonCode::CapacityExhausted,
                quorum_unavailable: false,
                retry_after_ms: Some(1_000),
                ..
            }
        ));

        // 409 authority_mismatch vs 401/403 produce distinct refusal diagnostics.
        let http_409 = HttpReject {
            status: 409,
            headers: Headers::default(),
            body: br#"{"error":{"code":"authority_mismatch","operation_id":null,"retry_after_ms":null},"format":"mc/1","request_id":null}"#.to_vec(),
        };
        match classify_http_reject(&http_409, Some(req_id)) {
            HttpRejectClassification::Refused {
                error_code,
                http_status,
                detail,
                ..
            } => {
                assert_eq!(error_code, Some(WireErrorCode::AuthorityMismatch));
                assert_eq!(http_status, 409);
                assert!(detail.contains("409 authority mismatch"), "detail={detail}");
            }
            other => panic!("expected Refused, got {other:?}"),
        }

        let http_401 = HttpReject {
            status: 401,
            headers: Headers::default(),
            body: Vec::new(),
        };
        match classify_http_reject(&http_401, Some(req_id)) {
            HttpRejectClassification::Refused {
                http_status,
                detail,
                ..
            } => {
                assert_eq!(http_status, 401);
                assert!(detail.contains("401 unauthenticated"), "detail={detail}");
            }
            other => panic!("expected Refused, got {other:?}"),
        }

        let http_403 = HttpReject {
            status: 403,
            headers: Headers::default(),
            body: Vec::new(),
        };
        match classify_http_reject(&http_403, Some(req_id)) {
            HttpRejectClassification::Refused {
                http_status,
                detail,
                ..
            } => {
                assert_eq!(http_status, 403);
                assert!(detail.contains("403 not authorized"), "detail={detail}");
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }

    #[test]
    fn classify_ws_close_matches_wire_contract() {
        for retryable in [None, Some(1001), Some(1012), Some(1013)] {
            assert_eq!(
                classify_ws_close(&WsCloseFrame {
                    code: retryable,
                    reason: String::new(),
                }),
                CloseCodeClassification::GracefulRetryable
            );
        }

        assert_eq!(
            classify_ws_close(&WsCloseFrame {
                code: Some(1008),
                reason: "policy".to_string(),
            }),
            CloseCodeClassification::Refused
        );

        for fatal in [
            1000u16, 1002, 1003, 1007, 1009, 1010, 1011, 1014, 3000, 4999,
        ] {
            match classify_ws_close(&WsCloseFrame {
                code: Some(fatal),
                reason: String::new(),
            }) {
                CloseCodeClassification::NonForkProtocolError(err) => {
                    assert_eq!(err.code(), ErrorCode::ProtocolError);
                    assert!(err.is_discovery_protocol_error());
                    assert!(!err.is_raft_history_fork());
                }
                other => panic!("expected NonForkProtocolError for {fatal}, got {other:?}"),
            }
        }
    }

    #[test]
    fn spawn_watch_thread_degrades_delayed_watch_on_eagain_and_fails_immediate_watch() {
        let stop = LookupAbortHandle::new();
        let delayed = spawn_watch_thread_with(Duration::from_millis(1_000), stop.clone(), || {
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "EAGAIN simulated",
            ))
        });
        assert!(
            delayed.is_ok(),
            "delayed watch should degrade cleanly on EAGAIN"
        );

        let immediate = spawn_watch_thread_with(Duration::ZERO, stop, || {
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "EAGAIN simulated",
            ))
        });
        let err = immediate.unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);
    }

    #[test]
    fn client_pinned_scope_eager_watch_cancellation_and_fast_delayed_watch_join() {
        let client = CoordinatorDiscoveryClient::new(minimal_config()).expect("construct client");
        assert_eq!(
            client.pinned_scope(),
            ObservedScopePins {
                authority_id: Some("11111111-2222-4333-8444-555555555555".to_string()),
                cluster: Some("prod".to_string()),
                database_id: None,
                storage_namespace: None,
            }
        );

        // Delayed watch cancelled before attach_delay wakes and joins promptly with zero dials.
        let mut handle = client
            .watch(None, Duration::from_secs(10), Arc::new(NoopListener), None)
            .expect("start delayed watch");
        let t0 = Instant::now();
        handle.stop_and_join(Duration::from_millis(250));
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "expected prompt delayed watch teardown, got {:?}",
            t0.elapsed()
        );

        // Aborted parent_stop rejects watch start eagerly without spawning.
        let aborted_parent = LookupAbortHandle::new();
        aborted_parent.abort();
        let err = client
            .watch(
                None,
                Duration::ZERO,
                Arc::new(NoopListener),
                Some(aborted_parent),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);

        // Closed client rejects both watch and lookup_fresh with Cancelled.
        client.close();
        let watch_err = client
            .watch(None, Duration::ZERO, Arc::new(NoopListener), None)
            .unwrap_err();
        assert_eq!(watch_err.code(), ErrorCode::Cancelled);

        let abort = LookupAbortHandle::new();
        match client.lookup_fresh(Duration::from_secs(1), &abort) {
            DiscoveryOutcome::Cancelled(err) => assert_eq!(err.code(), ErrorCode::Cancelled),
            other => panic!("expected Cancelled on closed client, got {other:?}"),
        }
    }
}
