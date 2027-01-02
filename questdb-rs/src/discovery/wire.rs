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

//! Wave-T `mc/1` discovery wire codecs, 4-way watch-attach dispatch, and topology coherence.

use crate::discovery::json::{
    JsonValue, encode_canonical_json_bounded, get_array, get_bool, get_object, get_opt_object,
    get_opt_str, get_opt_u32, get_str, parse_json_bytes, require_exact_keys,
};
use crate::discovery::types::{
    Binding, Cursor, DiscoveryServer, DiscoveryServerRole, DiscoverySnapshot,
    MAX_DISCOVERY_REPLY_BYTES, MAX_DISCOVERY_SERVERS, MAX_DISCOVERY_TOPOLOGY_JSON_BYTES,
    MAX_WIRE_JSON_BYTES, ParsedQwpOrigin, PrimaryProjection, ReasonCode, TlsPeerName,
    UNBOUND_STORAGE_NAMESPACE, WireErrorCode, parse_wire_nonzero_u64, parse_wire_u64,
    validate_cluster_name, validate_database_id, validate_operation_or_stream_id,
    validate_storage_namespace, validate_uuid, validate_wire_zone,
};
use crate::error::{Error, ErrorCode, Result};
use std::collections::{BTreeMap, HashSet};

/// Wire format identifier for coordinator discovery envelopes.
pub(crate) const MC1_FORMAT: &str = "mc/1";

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

/// Generates a random lowercase hyphenated UUID v4 using the OS CSPRNG.
#[allow(dead_code)]
pub(crate) fn generate_uuid_v4() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| {
        Error::new(
            ErrorCode::SocketError,
            "failed to generate random UUID v4 for discovery request",
        )
    })?;
    // RFC 4122 §4.4: set version 4 and variant 10xx.
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Outgoing client request DTOs and encoders
// ---------------------------------------------------------------------------

/// Outgoing `mc/1` topology lookup payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(dead_code)]
pub(crate) struct TopologyLookupRequest {
    pub authority_id: Option<String>,
    pub cluster: Option<String>,
    pub database_id: Option<String>,
    pub storage_namespace: Option<String>,
}

/// Outgoing `mc/1` topology watch subscribe payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(dead_code)]
pub(crate) struct TopologyWatchSubscribeRequest {
    pub authority_id: Option<String>,
    pub cluster: Option<String>,
    pub database_id: Option<String>,
    pub storage_namespace: Option<String>,
    pub resume_after: Option<Cursor>,
}

fn opt_str_json(value: Option<&str>) -> JsonValue {
    match value {
        Some(s) => JsonValue::String(s.to_string()),
        None => JsonValue::Null,
    }
}

fn validate_scope_request_fields(
    authority_id: Option<&str>,
    cluster: Option<&str>,
    database_id: Option<&str>,
    storage_namespace: Option<&str>,
) -> Result<()> {
    if let Some(id) = authority_id {
        validate_uuid("authority_id", id)?;
    }
    if let Some(c) = cluster {
        validate_cluster_name(c)?;
    }
    if let Some(db) = database_id {
        validate_database_id(db)?;
    }
    if let Some(ns) = storage_namespace {
        validate_storage_namespace(ns)?;
    }
    Ok(())
}

fn cursor_to_json(cursor: &Cursor) -> Result<JsonValue> {
    validate_uuid("cursor.authority_id", &cursor.authority_id)?;
    if let Some(ref db_id) = cursor.database_id {
        validate_database_id(db_id)?;
    }

    let mut map = BTreeMap::new();
    map.insert(
        "authority_id".to_string(),
        JsonValue::String(cursor.authority_id.clone()),
    );
    map.insert(
        "database_id".to_string(),
        opt_str_json(cursor.database_id.as_deref()),
    );
    map.insert(
        "index".to_string(),
        JsonValue::String(cursor.index.get().to_string()),
    );
    map.insert(
        "leader_id".to_string(),
        JsonValue::String(cursor.leader_id.to_string()),
    );
    map.insert(
        "term".to_string(),
        JsonValue::String(cursor.term.get().to_string()),
    );
    Ok(JsonValue::Object(map))
}

fn encode_request_envelope(request_id: &str, payload: JsonValue) -> Result<String> {
    validate_uuid("request_id", request_id)?;
    let mut env = BTreeMap::new();
    env.insert(
        "format".to_string(),
        JsonValue::String(MC1_FORMAT.to_string()),
    );
    env.insert("payload".to_string(), payload);
    env.insert(
        "request_id".to_string(),
        JsonValue::String(request_id.to_string()),
    );
    encode_canonical_json_bounded(&JsonValue::Object(env), MAX_WIRE_JSON_BYTES)
}

/// Encodes a canonical `mc/1` `TopologyLookupRequest` envelope (`<= 16,384` B).
#[allow(dead_code)]
pub(crate) fn encode_topology_lookup_request(
    request_id: &str,
    req: &TopologyLookupRequest,
) -> Result<String> {
    validate_scope_request_fields(
        req.authority_id.as_deref(),
        req.cluster.as_deref(),
        req.database_id.as_deref(),
        req.storage_namespace.as_deref(),
    )?;

    let mut payload = BTreeMap::new();
    payload.insert(
        "authority_id".to_string(),
        opt_str_json(req.authority_id.as_deref()),
    );
    payload.insert("cluster".to_string(), opt_str_json(req.cluster.as_deref()));
    payload.insert(
        "database_id".to_string(),
        opt_str_json(req.database_id.as_deref()),
    );
    payload.insert(
        "storage_namespace".to_string(),
        opt_str_json(req.storage_namespace.as_deref()),
    );
    encode_request_envelope(request_id, JsonValue::Object(payload))
}

/// Encodes a canonical `mc/1` `TopologyWatchSubscribeRequest` envelope (`<= 16,384` B).
#[allow(dead_code)]
pub(crate) fn encode_topology_watch_subscribe_request(
    request_id: &str,
    req: &TopologyWatchSubscribeRequest,
) -> Result<String> {
    validate_scope_request_fields(
        req.authority_id.as_deref(),
        req.cluster.as_deref(),
        req.database_id.as_deref(),
        req.storage_namespace.as_deref(),
    )?;

    let resume_after = match &req.resume_after {
        Some(cursor) => cursor_to_json(cursor)?,
        None => JsonValue::Null,
    };

    let mut payload = BTreeMap::new();
    payload.insert(
        "authority_id".to_string(),
        opt_str_json(req.authority_id.as_deref()),
    );
    payload.insert("cluster".to_string(), opt_str_json(req.cluster.as_deref()));
    payload.insert(
        "database_id".to_string(),
        opt_str_json(req.database_id.as_deref()),
    );
    payload.insert("resume_after".to_string(), resume_after);
    payload.insert(
        "storage_namespace".to_string(),
        opt_str_json(req.storage_namespace.as_deref()),
    );
    encode_request_envelope(request_id, JsonValue::Object(payload))
}

// ---------------------------------------------------------------------------
// Inbound server envelope DTOs
// ---------------------------------------------------------------------------

/// Decoded `error` object inside a `WireErrorReply`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct WireErrorDetail {
    pub code: WireErrorCode,
    pub operation_id: Option<String>,
    pub retry_after_ms: Option<u32>,
}

/// Decoded `mc/1` `WireErrorReply` (from an HTTP `4xx`/`5xx` body or WebSocket frame).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct WireErrorReply {
    pub request_id: Option<String>,
    pub error: WireErrorDetail,
}

/// Decoded WebSocket response to a `TopologyLookupRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum LookupResponse {
    Ok(DiscoverySnapshot),
    Unavailable { reason: ReasonCode },
    Refused { reason: ReasonCode },
    ErrorReply(WireErrorReply),
}

/// Valid non-`ok` lookup reply outcomes on watch attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WatchAttachLookupOutcome {
    Unavailable,
    Refused,
}

/// 4-way watch-attach response dispatch matching the `mc/1` protocol contract.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WatchAttachResponse {
    Snapshot(DiscoverySnapshot),
    ResnapshotRequired {
        reason: ReasonCode,
    },
    ErrorReply(WireErrorReply),
    LookupStatus {
        outcome: WatchAttachLookupOutcome,
        reason: ReasonCode,
    },
}

/// Decoded `WatchFrame::Event` payload with verified topology coherence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct WatchEvent {
    pub stream_id: String,
    pub previous_cursor: Cursor,
    pub snapshot: DiscoverySnapshot,
}

/// Decoded streamed `WatchFrame` (after initial watch attach).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WatchFrame {
    Event(Box<WatchEvent>),
    ResnapshotRequired { reason: ReasonCode },
}

/// Decoded pre-snapshot watch frame allowing Step 1 fork checks and consecutive pre-snapshot
/// event escalation alongside the 4 valid watch-attach shapes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WatchInboundFrame {
    Attach(WatchAttachResponse),
    Event(Box<WatchEvent>),
}

// ---------------------------------------------------------------------------
// Inbound decoders and topology coherence validators
// ---------------------------------------------------------------------------

fn check_reply_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_DISCOVERY_REPLY_BYTES {
        return Err(protocol_err(format!(
            "discovery reply exceeds {MAX_DISCOVERY_REPLY_BYTES}-byte cap"
        )));
    }
    Ok(())
}

fn require_mc1_format(obj: &BTreeMap<String, JsonValue>) -> Result<()> {
    let format = get_str(obj, "format")?;
    if format != MC1_FORMAT {
        return Err(protocol_err("unsupported discovery wire format"));
    }
    Ok(())
}

fn require_matching_request_id(
    obj: &BTreeMap<String, JsonValue>,
    expected_request_id: &str,
) -> Result<String> {
    let rid = get_str(obj, "request_id")?;
    validate_uuid("request_id", rid)?;
    if rid != expected_request_id {
        return Err(protocol_err(
            "discovery reply request_id does not match pending request",
        ));
    }
    Ok(rid.to_string())
}

fn decode_cursor_obj(obj: &BTreeMap<String, JsonValue>) -> Result<Cursor> {
    require_exact_keys(
        obj,
        &["authority_id", "database_id", "index", "leader_id", "term"],
    )?;

    let authority_id = get_str(obj, "authority_id")?;
    validate_uuid("cursor.authority_id", authority_id)?;

    let database_id = match get_opt_str(obj, "database_id")? {
        Some(db) => {
            validate_database_id(db)?;
            Some(db.to_string())
        }
        None => None,
    };

    let term = parse_wire_nonzero_u64("cursor.term", get_str(obj, "term")?)?;
    let leader_id = parse_wire_u64("cursor.leader_id", get_str(obj, "leader_id")?)?;
    let index = parse_wire_nonzero_u64("cursor.index", get_str(obj, "index")?)?;

    Ok(Cursor {
        authority_id: authority_id.to_string(),
        database_id,
        term,
        leader_id,
        index,
    })
}

fn decode_primary_projection(obj: &BTreeMap<String, JsonValue>) -> Result<PrimaryProjection> {
    let outcome = get_str(obj, "outcome")?;
    match outcome {
        "active" => {
            require_exact_keys(obj, &["binding", "outcome"])?;
            let binding_val = obj
                .get("binding")
                .ok_or_else(|| protocol_err("missing required discovery JSON field 'binding'"))?;
            let binding = Binding::from_json_value(binding_val)?;
            // Enforce canonical JSON size cap (<= 4,096 B) at decode time.
            let _ = binding.to_canonical_json()?;
            Ok(PrimaryProjection::Active {
                binding: Box::new(binding),
            })
        }
        "no_active" => {
            require_exact_keys(obj, &["outcome", "reason"])?;
            let reason = ReasonCode::parse_wire(get_str(obj, "reason")?)?;
            Ok(PrimaryProjection::NoActive { reason })
        }
        "binding_refused" => {
            require_exact_keys(obj, &["outcome", "reason"])?;
            let reason = ReasonCode::parse_wire(get_str(obj, "reason")?)?;
            Ok(PrimaryProjection::BindingRefused { reason })
        }
        _ => Err(protocol_err("unknown discovery primary projection outcome")),
    }
}

fn decode_discovery_server(val: &JsonValue) -> Result<DiscoveryServer> {
    let JsonValue::Object(obj) = val else {
        return Err(protocol_err("discovery server entry must be a JSON object"));
    };
    require_exact_keys(
        obj,
        &[
            "endpoint_revision",
            "generation",
            "node_id",
            "qwp_origin",
            "read_ready",
            "role",
            "tls_identity",
            "zone",
        ],
    )?;

    let node_id = get_str(obj, "node_id")?;
    validate_uuid("server.node_id", node_id)?;
    let generation = parse_wire_nonzero_u64("server.generation", get_str(obj, "generation")?)?;
    let endpoint_revision = parse_wire_nonzero_u64(
        "server.endpoint_revision",
        get_str(obj, "endpoint_revision")?,
    )?;
    let role = match get_str(obj, "role")? {
        "primary" => DiscoveryServerRole::Primary,
        "replica" => DiscoveryServerRole::Replica,
        _ => return Err(protocol_err("unknown discovery server role")),
    };
    let qwp_origin = ParsedQwpOrigin::parse(get_str(obj, "qwp_origin")?)?;
    let tls_identity = TlsPeerName::parse(get_str(obj, "tls_identity")?)?;
    let zone = match get_opt_str(obj, "zone")? {
        Some(z) => {
            validate_wire_zone(z)?;
            Some(z.to_string())
        }
        None => None,
    };
    let read_ready = get_bool(obj, "read_ready")?;

    Ok(DiscoveryServer {
        node_id: node_id.to_string(),
        generation,
        endpoint_revision,
        role,
        qwp_origin,
        tls_identity,
        zone,
        read_ready,
    })
}

fn decode_topology_object(
    topo_val: &JsonValue,
) -> Result<(PrimaryProjection, Vec<DiscoveryServer>)> {
    let JsonValue::Object(obj) = topo_val else {
        return Err(protocol_err("discovery topology must be a JSON object"));
    };
    require_exact_keys(obj, &["primary", "servers"])?;

    // Enforce the 63 KiB topology JSON size cap before decoding nested entries.
    let _ = encode_canonical_json_bounded(topo_val, MAX_DISCOVERY_TOPOLOGY_JSON_BYTES)?;

    let primary = decode_primary_projection(get_object(obj, "primary")?)?;
    let servers_arr = get_array(obj, "servers")?;
    if servers_arr.len() > MAX_DISCOVERY_SERVERS {
        return Err(protocol_err(format!(
            "discovery servers list exceeds maximum of {MAX_DISCOVERY_SERVERS} entries"
        )));
    }
    let mut servers = Vec::with_capacity(servers_arr.len());
    for entry in servers_arr {
        servers.push(decode_discovery_server(entry)?);
    }
    Ok((primary, servers))
}

/// Validates topology coherence invariants 3-6 for any decoded `DiscoverySnapshot`.
fn validate_snapshot_coherence(
    cursor: &Cursor,
    primary: &PrimaryProjection,
    servers: &[DiscoveryServer],
) -> Result<()> {
    // Invariant 3: <= 128 servers with zero duplicate node_id values.
    if servers.len() > MAX_DISCOVERY_SERVERS {
        return Err(protocol_err(format!(
            "discovery servers list exceeds maximum of {MAX_DISCOVERY_SERVERS} entries"
        )));
    }
    let mut seen_nodes = HashSet::with_capacity(servers.len());
    let mut primary_server: Option<&DiscoveryServer> = None;
    for srv in servers {
        if !seen_nodes.insert(srv.node_id.as_str()) {
            return Err(protocol_err(
                "discovery topology contains duplicate server node_id",
            ));
        }
        if srv.role == DiscoveryServerRole::Primary {
            if primary_server.is_some() {
                return Err(protocol_err(
                    "discovery topology contains multiple primary server entries",
                ));
            }
            primary_server = Some(srv);
        }
    }

    // Invariant 4: cursor.database_id == null requires empty servers and non-Active primary.
    if cursor.database_id.is_none() {
        if !servers.is_empty() {
            return Err(protocol_err(
                "discovery topology with null database_id must have an empty servers list",
            ));
        }
        if matches!(primary, PrimaryProjection::Active { .. }) {
            return Err(protocol_err(
                "discovery topology with null database_id must not have an active primary binding",
            ));
        }
    }

    // Invariant 5 & 6: Active binding scope coherence and exact primary server tuple match.
    match (primary, primary_server) {
        (PrimaryProjection::Active { binding }, Some(srv)) => {
            if binding.scope.authority_id != cursor.authority_id {
                return Err(protocol_err(
                    "discovery active binding authority_id does not match cursor authority_id",
                ));
            }
            if cursor.database_id.as_deref() != Some(binding.database_id.as_str()) {
                return Err(protocol_err(
                    "discovery active binding database_id does not match cursor database_id",
                ));
            }
            if binding.scope.storage_namespace == UNBOUND_STORAGE_NAMESPACE {
                return Err(protocol_err(
                    "discovery active binding storage_namespace must not be unbound all-zero sentinel",
                ));
            }
            if srv.node_id != binding.grant.owner.node_id
                || srv.generation != binding.grant.owner.generation
                || srv.endpoint_revision != binding.endpoint_revision
                || srv.qwp_origin != binding.qwp_origin
                || srv.tls_identity != binding.tls_identity
            {
                return Err(protocol_err(
                    "discovery primary server entry does not match active binding tuple",
                ));
            }
        }
        (PrimaryProjection::Active { .. }, None) => {
            return Err(protocol_err(
                "discovery active primary binding is missing its matching primary server entry",
            ));
        }
        (
            PrimaryProjection::NoActive { .. } | PrimaryProjection::BindingRefused { .. },
            Some(_),
        ) => {
            return Err(protocol_err(
                "discovery topology has a primary server entry while primary projection is not active",
            ));
        }
        (PrimaryProjection::NoActive { .. } | PrimaryProjection::BindingRefused { .. }, None) => {}
    }

    Ok(())
}

fn build_verified_snapshot(
    cursor: Cursor,
    primary: PrimaryProjection,
    servers: Vec<DiscoveryServer>,
) -> Result<DiscoverySnapshot> {
    validate_snapshot_coherence(&cursor, &primary, &servers)?;
    Ok(DiscoverySnapshot {
        cursor,
        primary,
        servers,
    })
}

fn decode_wire_error_reply_obj(
    obj: &BTreeMap<String, JsonValue>,
    expected_request_id: Option<&str>,
) -> Result<WireErrorReply> {
    require_exact_keys(obj, &["error", "format", "request_id"])?;
    require_mc1_format(obj)?;

    let request_id = match get_opt_str(obj, "request_id")? {
        Some(rid) => {
            validate_uuid("request_id", rid)?;
            if let Some(expected) = expected_request_id
                && rid != expected
            {
                return Err(protocol_err(
                    "discovery error reply request_id does not match pending request",
                ));
            }
            Some(rid.to_string())
        }
        None => None,
    };

    let err_obj = require_exact_keys(
        get_object(obj, "error")?,
        &["code", "operation_id", "retry_after_ms"],
    )?;
    let code = WireErrorCode::parse_wire(get_str(err_obj, "code")?)?;
    let operation_id = match get_opt_str(err_obj, "operation_id")? {
        Some(op) => {
            validate_operation_or_stream_id("error.operation_id", op)?;
            Some(op.to_string())
        }
        None => None,
    };
    let retry_after_ms = get_opt_u32(err_obj, "retry_after_ms")?;

    Ok(WireErrorReply {
        request_id,
        error: WireErrorDetail {
            code,
            operation_id,
            retry_after_ms,
        },
    })
}

fn decode_lookup_reply_obj(
    obj: &BTreeMap<String, JsonValue>,
    expected_request_id: &str,
) -> Result<LookupResponse> {
    require_exact_keys(
        obj,
        &[
            "cursor",
            "format",
            "outcome",
            "projection",
            "reason",
            "request_id",
        ],
    )?;
    require_mc1_format(obj)?;
    let _ = require_matching_request_id(obj, expected_request_id)?;

    let outcome = get_str(obj, "outcome")?;
    let reason = ReasonCode::parse_wire(get_str(obj, "reason")?)?;
    let cursor_opt = get_opt_object(obj, "cursor")?;
    let projection_val = obj
        .get("projection")
        .ok_or_else(|| protocol_err("missing required discovery JSON field 'projection'"))?;

    match outcome {
        "ok" => {
            // Invariant 1: outcome == "ok" requires non-null cursor, non-null projection, reason == "none".
            if reason != ReasonCode::None {
                return Err(protocol_err(
                    "discovery lookup reply with outcome 'ok' must have reason 'none'",
                ));
            }
            let cursor_obj = cursor_opt.ok_or_else(|| {
                protocol_err("discovery lookup reply with outcome 'ok' must have non-null cursor")
            })?;
            if matches!(projection_val, JsonValue::Null) {
                return Err(protocol_err(
                    "discovery lookup reply with outcome 'ok' must have non-null projection",
                ));
            }
            let cursor = decode_cursor_obj(cursor_obj)?;
            let (primary, servers) = decode_topology_object(projection_val)?;
            let snapshot = build_verified_snapshot(cursor, primary, servers)?;
            Ok(LookupResponse::Ok(snapshot))
        }
        "unavailable" => {
            // Invariant 2: unavailable/refused requires null cursor and null projection.
            if cursor_opt.is_some() || !matches!(projection_val, JsonValue::Null) {
                return Err(protocol_err(
                    "discovery lookup reply with outcome 'unavailable' must have null cursor and projection",
                ));
            }
            Ok(LookupResponse::Unavailable { reason })
        }
        "refused" => {
            if cursor_opt.is_some() || !matches!(projection_val, JsonValue::Null) {
                return Err(protocol_err(
                    "discovery lookup reply with outcome 'refused' must have null cursor and projection",
                ));
            }
            Ok(LookupResponse::Refused { reason })
        }
        _ => Err(protocol_err("unknown discovery lookup reply outcome")),
    }
}

fn decode_watch_snapshot_obj(
    obj: &BTreeMap<String, JsonValue>,
    expected_request_id: &str,
) -> Result<DiscoverySnapshot> {
    require_exact_keys(
        obj,
        &["cursor", "format", "kind", "projection", "request_id"],
    )?;
    require_mc1_format(obj)?;
    let _ = require_matching_request_id(obj, expected_request_id)?;
    if get_str(obj, "kind")? != "snapshot" {
        return Err(protocol_err(
            "watch snapshot frame must have kind 'snapshot'",
        ));
    }

    let cursor = decode_cursor_obj(get_object(obj, "cursor")?)?;
    let projection_val = obj
        .get("projection")
        .ok_or_else(|| protocol_err("missing required discovery JSON field 'projection'"))?;
    let (primary, servers) = decode_topology_object(projection_val)?;
    build_verified_snapshot(cursor, primary, servers)
}

fn decode_resnapshot_required_obj(obj: &BTreeMap<String, JsonValue>) -> Result<ReasonCode> {
    // Bare WatchFrame::ResnapshotRequired carries no "format" field.
    require_exact_keys(obj, &["kind", "reason"])?;
    if get_str(obj, "kind")? != "resnapshot_required" {
        return Err(protocol_err(
            "resnapshot frame must have kind 'resnapshot_required'",
        ));
    }
    ReasonCode::parse_wire(get_str(obj, "reason")?)
}

fn decode_watch_event_obj(obj: &BTreeMap<String, JsonValue>) -> Result<WatchEvent> {
    require_exact_keys(
        obj,
        &["cursor", "kind", "payload", "previous_cursor", "stream_id"],
    )?;
    if get_str(obj, "kind")? != "event" {
        return Err(protocol_err("watch event frame must have kind 'event'"));
    }
    let stream_id = get_str(obj, "stream_id")?;
    validate_operation_or_stream_id("stream_id", stream_id)?;

    let previous_cursor = decode_cursor_obj(get_object(obj, "previous_cursor")?)?;
    let cursor = decode_cursor_obj(get_object(obj, "cursor")?)?;
    let payload_val = obj
        .get("payload")
        .ok_or_else(|| protocol_err("missing required discovery JSON field 'payload'"))?;
    let (primary, servers) = decode_topology_object(payload_val)?;
    let snapshot = build_verified_snapshot(cursor, primary, servers)?;

    Ok(WatchEvent {
        stream_id: stream_id.to_string(),
        previous_cursor,
        snapshot,
    })
}

fn decode_watch_attach_response_obj(
    obj: &BTreeMap<String, JsonValue>,
    expected_request_id: &str,
) -> Result<WatchAttachResponse> {
    if obj.contains_key("error") {
        let reply = decode_wire_error_reply_obj(obj, Some(expected_request_id))?;
        return Ok(WatchAttachResponse::ErrorReply(reply));
    }
    if obj.contains_key("outcome") {
        let lookup = decode_lookup_reply_obj(obj, expected_request_id)?;
        return match lookup {
            LookupResponse::Unavailable { reason } => Ok(WatchAttachResponse::LookupStatus {
                outcome: WatchAttachLookupOutcome::Unavailable,
                reason,
            }),
            LookupResponse::Refused { reason } => Ok(WatchAttachResponse::LookupStatus {
                outcome: WatchAttachLookupOutcome::Refused,
                reason,
            }),
            LookupResponse::Ok(_) => Err(protocol_err(
                "lookup reply with outcome 'ok' is not valid on watch attach",
            )),
            LookupResponse::ErrorReply(_) => Err(protocol_err(
                "unexpected error reply shape during watch attach dispatch",
            )),
        };
    }
    if obj.contains_key("kind") {
        return match get_str(obj, "kind")? {
            "snapshot" => {
                let snapshot = decode_watch_snapshot_obj(obj, expected_request_id)?;
                Ok(WatchAttachResponse::Snapshot(snapshot))
            }
            "resnapshot_required" => {
                let reason = decode_resnapshot_required_obj(obj)?;
                Ok(WatchAttachResponse::ResnapshotRequired { reason })
            }
            _ => Err(protocol_err("unexpected frame kind on watch attach")),
        };
    }
    Err(protocol_err(
        "unrecognized JSON frame shape on watch attach response",
    ))
}

/// Decodes a strict `mc/1` `WireErrorReply` frame or HTTP error body.
#[allow(dead_code)]
pub(crate) fn decode_wire_error_reply(
    bytes: &[u8],
    expected_request_id: Option<&str>,
) -> Result<WireErrorReply> {
    check_reply_size(bytes)?;
    let value = parse_json_bytes(bytes)?;
    let JsonValue::Object(obj) = value else {
        return Err(protocol_err("discovery error reply must be a JSON object"));
    };
    decode_wire_error_reply_obj(&obj, expected_request_id)
}

/// Best-effort `WireErrorReply` decoder for non-`101` HTTP `400..=599` bodies.
///
/// Returns `None` on non-JSON reverse-proxy bodies (such as HTML `503` pages) so the caller can
/// fall back cleanly to HTTP status + `Retry-After`.
#[allow(dead_code)]
pub(crate) fn decode_http_error_reply_best_effort(
    bytes: &[u8],
    expected_request_id: Option<&str>,
) -> Option<WireErrorReply> {
    decode_wire_error_reply(bytes, expected_request_id).ok()
}

/// Decodes a WebSocket response to a `TopologyLookupRequest` (`TopologyDiscoveryLookupReply` or
/// `WireErrorReply`).
#[allow(dead_code)]
pub(crate) fn decode_lookup_response(
    bytes: &[u8],
    expected_request_id: &str,
) -> Result<LookupResponse> {
    check_reply_size(bytes)?;
    let value = parse_json_bytes(bytes)?;
    let JsonValue::Object(obj) = value else {
        return Err(protocol_err("discovery lookup reply must be a JSON object"));
    };
    if obj.contains_key("error") {
        let reply = decode_wire_error_reply_obj(&obj, Some(expected_request_id))?;
        Ok(LookupResponse::ErrorReply(reply))
    } else if obj.contains_key("outcome") {
        decode_lookup_reply_obj(&obj, expected_request_id)
    } else {
        Err(protocol_err("unrecognized discovery lookup response shape"))
    }
}

/// Decodes a 4-way `WatchAttachResponse` frame (`Snapshot`, bare `ResnapshotRequired`,
/// `WireErrorReply`, or `LookupStatus` with `unavailable`/`refused`).
///
/// Rejects `outcome: "ok"`, `kind: "event"`, and any other shape as a non-fork discovery
/// `ProtocolError`.
#[allow(dead_code)]
pub(crate) fn decode_watch_attach_response(
    bytes: &[u8],
    expected_request_id: &str,
) -> Result<WatchAttachResponse> {
    check_reply_size(bytes)?;
    let value = parse_json_bytes(bytes)?;
    let JsonValue::Object(obj) = value else {
        return Err(protocol_err(
            "discovery watch attach response must be a JSON object",
        ));
    };
    decode_watch_attach_response_obj(&obj, expected_request_id)
}

/// Decodes an inbound pre-snapshot watch frame, handling both the 4 valid watch-attach shapes and
/// an out-of-order `WatchFrame::Event` so the watch state machine can run Step 1 fork checks
/// before Step 2 pre-snapshot resnapshot/escalation.
#[allow(dead_code)]
pub(crate) fn decode_watch_inbound_frame(
    bytes: &[u8],
    expected_request_id: &str,
) -> Result<WatchInboundFrame> {
    check_reply_size(bytes)?;
    let value = parse_json_bytes(bytes)?;
    let JsonValue::Object(obj) = value else {
        return Err(protocol_err("discovery watch frame must be a JSON object"));
    };
    if obj.get("kind").and_then(|v| match v {
        JsonValue::String(s) => Some(s.as_str()),
        _ => None,
    }) == Some("event")
    {
        let event = decode_watch_event_obj(&obj)?;
        return Ok(WatchInboundFrame::Event(Box::new(event)));
    }
    let attach = decode_watch_attach_response_obj(&obj, expected_request_id)?;
    Ok(WatchInboundFrame::Attach(attach))
}

/// Decodes a streamed `WatchFrame` (`Event` or bare `ResnapshotRequired`).
#[allow(dead_code)]
pub(crate) fn decode_watch_frame(bytes: &[u8]) -> Result<WatchFrame> {
    check_reply_size(bytes)?;
    let value = parse_json_bytes(bytes)?;
    let JsonValue::Object(obj) = value else {
        return Err(protocol_err("discovery watch frame must be a JSON object"));
    };
    match get_str(&obj, "kind")? {
        "event" => decode_watch_event_obj(&obj).map(|ev| WatchFrame::Event(Box::new(ev))),
        "resnapshot_required" => {
            let reason = decode_resnapshot_required_obj(&obj)?;
            Ok(WatchFrame::ResnapshotRequired { reason })
        }
        _ => Err(protocol_err("unknown discovery watch frame kind")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::types::{
        GrantRef, Incarnation, IntentRef, QUESTDB_LONG_NULL_UUID, Scope, is_valid_lowercase_uuid,
    };
    use std::num::NonZeroU64;

    const REQ_ID: &str = "01234567-89ab-4cde-8f01-23456789abcd";
    const OTHER_REQ_ID: &str = "99999999-8888-4777-8666-555555555555";
    const AUTH_ID: &str = "11111111-2222-4333-8444-555555555555";
    const AUTH_ID_2: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const DB_ID: &str = "22222222-3333-4444-8555-666666666666";
    const DB_ID_2: &str = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    const NODE_1: &str = "33333333-4444-4555-8666-777777777777";
    const NODE_2: &str = "44444444-5555-4666-8777-888888888888";
    const DIGEST_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const STORAGE_NS: &str =
        "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn assert_non_fork_protocol_err<T: std::fmt::Debug>(res: Result<T>) {
        let err = res.expect_err("expected non-fork discovery ProtocolError");
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
    }

    fn cursor_json(
        authority_id: &str,
        database_id: Option<&str>,
        term: &str,
        leader_id: &str,
        index: &str,
    ) -> String {
        let db = match database_id {
            Some(id) => format!(r#""{id}""#),
            None => "null".to_string(),
        };
        format!(
            r#"{{"authority_id":"{authority_id}","database_id":{db},"index":"{index}","leader_id":"{leader_id}","term":"{term}"}}"#
        )
    }

    fn active_binding_json(
        authority_id: &str,
        database_id: &str,
        storage_ns: &str,
        intent_digest: &str,
        node_id: &str,
        qwp_origin: &str,
        tls_identity: &str,
    ) -> String {
        format!(
            concat!(
                r#"{{"active_intent":{{"intent_digest":"{digest}","operation_id":"op-1"}},"#,
                r#""database_id":"{db}","endpoint_revision":"19","epoch":"7","#,
                r#""grant":{{"operation_id":"grant-1","order":"3","owner":{{"generation":"11","node_id":"{node}"}}}},"#,
                r#""qwp_origin":"{origin}","scope":{{"authority_id":"{auth}","cluster":"prod-eu","storage_namespace":"{ns}"}},"#,
                r#""tls_identity":"{tls}"}}"#
            ),
            digest = intent_digest,
            db = database_id,
            node = node_id,
            origin = qwp_origin,
            auth = authority_id,
            ns = storage_ns,
            tls = tls_identity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn server_json(
        node_id: &str,
        generation: &str,
        endpoint_revision: &str,
        role: &str,
        qwp_origin: &str,
        tls_identity: &str,
        zone: Option<&str>,
        read_ready: bool,
    ) -> String {
        let zone_val = match zone {
            Some(z) => format!(r#""{z}""#),
            None => "null".to_string(),
        };
        format!(
            concat!(
                r#"{{"endpoint_revision":"{rev}","generation":"{gen}","node_id":"{node}","#,
                r#""qwp_origin":"{origin}","read_ready":{ready},"role":"{role}","#,
                r#""tls_identity":"{tls}","zone":{zone}}}"#
            ),
            rev = endpoint_revision,
            gen = generation,
            node = node_id,
            origin = qwp_origin,
            ready = read_ready,
            role = role,
            tls = tls_identity,
            zone = zone_val,
        )
    }

    fn active_topology_json() -> String {
        let binding = active_binding_json(
            AUTH_ID,
            DB_ID,
            STORAGE_NS,
            DIGEST_64,
            NODE_1,
            "wss://primary.example.com:9000/",
            "primary.example.com",
        );
        let primary_srv = server_json(
            NODE_1,
            "11",
            "19",
            "primary",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            Some("eu-west-1a"),
            true,
        );
        let replica_srv = server_json(
            NODE_2,
            "5",
            "8",
            "replica",
            "https://[2001:db8::2]/read/custom",
            "[2001:0db8::2]",
            None,
            false,
        );
        format!(
            r#"{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{primary_srv},{replica_srv}]}}"#
        )
    }

    #[test]
    fn generates_valid_lowercase_uuid_v4() {
        let u1 = generate_uuid_v4().unwrap();
        let u2 = generate_uuid_v4().unwrap();
        assert!(is_valid_lowercase_uuid(&u1));
        assert!(is_valid_lowercase_uuid(&u2));
        assert_ne!(u1, u2);
        // Check version 4 and RFC 4122 variant nibbles.
        assert_eq!(u1.as_bytes()[14], b'4');
        assert!(matches!(u1.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }

    #[test]
    fn encodes_golden_outgoing_lookup_and_watch_subscribe_envelopes() {
        // All-null lookup request must serialize explicit nulls in ASCII-sorted key order.
        let lookup_nulls =
            encode_topology_lookup_request(REQ_ID, &TopologyLookupRequest::default()).unwrap();
        assert_eq!(
            lookup_nulls,
            format!(
                r#"{{"format":"mc/1","payload":{{"authority_id":null,"cluster":null,"database_id":null,"storage_namespace":null}},"request_id":"{REQ_ID}"}}"#
            )
        );

        let lookup_full = encode_topology_lookup_request(
            REQ_ID,
            &TopologyLookupRequest {
                authority_id: Some(AUTH_ID.to_string()),
                cluster: Some("prod-eu".to_string()),
                database_id: Some(DB_ID.to_string()),
                storage_namespace: Some(STORAGE_NS.to_string()),
            },
        )
        .unwrap();
        assert_eq!(
            lookup_full,
            format!(
                r#"{{"format":"mc/1","payload":{{"authority_id":"{AUTH_ID}","cluster":"prod-eu","database_id":"{DB_ID}","storage_namespace":"{STORAGE_NS}"}},"request_id":"{REQ_ID}"}}"#
            )
        );

        // Fresh watch subscribe (`resume_after: null`).
        let watch_fresh = encode_topology_watch_subscribe_request(
            REQ_ID,
            &TopologyWatchSubscribeRequest {
                authority_id: Some(AUTH_ID.to_string()),
                cluster: None,
                database_id: None,
                storage_namespace: None,
                resume_after: None,
            },
        )
        .unwrap();
        assert_eq!(
            watch_fresh,
            format!(
                r#"{{"format":"mc/1","payload":{{"authority_id":"{AUTH_ID}","cluster":null,"database_id":null,"resume_after":null,"storage_namespace":null}},"request_id":"{REQ_ID}"}}"#
            )
        );

        // Resumed watch subscribe with Cursor carrying leader_id = 0 and u64::MAX index.
        let watch_resumed = encode_topology_watch_subscribe_request(
            REQ_ID,
            &TopologyWatchSubscribeRequest {
                authority_id: Some(AUTH_ID.to_string()),
                cluster: Some("prod-eu".to_string()),
                database_id: Some(DB_ID.to_string()),
                storage_namespace: Some(STORAGE_NS.to_string()),
                resume_after: Some(Cursor {
                    authority_id: AUTH_ID.to_string(),
                    database_id: Some(DB_ID.to_string()),
                    term: nz(2),
                    leader_id: 0,
                    index: nz(u64::MAX),
                }),
            },
        )
        .unwrap();
        assert_eq!(
            watch_resumed,
            format!(
                r#"{{"format":"mc/1","payload":{{"authority_id":"{AUTH_ID}","cluster":"prod-eu","database_id":"{DB_ID}","resume_after":{{"authority_id":"{AUTH_ID}","database_id":"{DB_ID}","index":"18446744073709551615","leader_id":"0","term":"2"}},"storage_namespace":"{STORAGE_NS}"}},"request_id":"{REQ_ID}"}}"#
            )
        );

        // Reject invalid outgoing request_id, LONG_NULL database_id, and unbound storage_namespace.
        assert_non_fork_protocol_err(encode_topology_lookup_request(
            "NOT-A-UUID",
            &TopologyLookupRequest::default(),
        ));
        assert_non_fork_protocol_err(encode_topology_lookup_request(
            REQ_ID,
            &TopologyLookupRequest {
                database_id: Some(QUESTDB_LONG_NULL_UUID.to_string()),
                ..Default::default()
            },
        ));
        assert_non_fork_protocol_err(encode_topology_lookup_request(
            REQ_ID,
            &TopologyLookupRequest {
                storage_namespace: Some(UNBOUND_STORAGE_NAMESPACE.to_string()),
                ..Default::default()
            },
        ));
    }

    #[test]
    fn decodes_golden_lookup_responses_including_qwp_origin_normalization_and_error_reply() {
        let cursor = cursor_json(AUTH_ID, Some(DB_ID), "4", "0", "42");
        let topo = active_topology_json();
        let ok_json = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{topo},"reason":"none"}}"#
        );
        let LookupResponse::Ok(snap) = decode_lookup_response(ok_json.as_bytes(), REQ_ID).unwrap()
        else {
            panic!("expected LookupResponse::Ok");
        };
        assert_eq!(snap.cursor.authority_id, AUTH_ID);
        assert_eq!(snap.cursor.database_id.as_deref(), Some(DB_ID));
        assert_eq!(snap.cursor.term, nz(4));
        assert_eq!(snap.cursor.leader_id, 0);
        assert_eq!(snap.cursor.index, nz(42));
        assert_eq!(snap.servers.len(), 2);
        // Bare root "/" normalizes to None while preserving raw string verbatim.
        assert_eq!(
            snap.servers[0].qwp_origin.raw,
            "wss://primary.example.com:9000/"
        );
        assert_eq!(snap.servers[0].qwp_origin.path, None);
        assert_eq!(snap.servers[0].qwp_origin.port, 9000);
        assert_eq!(snap.servers[0].zone.as_deref(), Some("eu-west-1a"));
        assert!(snap.servers[0].read_ready);
        // Default port 443, non-root path preserved verbatim, IPv6 tls_identity normalized.
        assert_eq!(snap.servers[1].qwp_origin.host, "2001:db8::2");
        assert_eq!(snap.servers[1].qwp_origin.port, 443);
        assert_eq!(
            snap.servers[1].qwp_origin.path.as_deref(),
            Some("/read/custom")
        );
        assert_eq!(snap.servers[1].tls_identity.as_str(), "2001:db8::2");
        assert_eq!(snap.servers[1].zone, None);
        assert!(!snap.servers[1].read_ready);

        // Unavailable and refused lookup replies with null cursor and projection.
        let unavail = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"unavailable","cursor":null,"projection":null,"reason":"authority_unavailable"}}"#
        );
        assert_eq!(
            decode_lookup_response(unavail.as_bytes(), REQ_ID).unwrap(),
            LookupResponse::Unavailable {
                reason: ReasonCode::AuthorityUnavailable
            }
        );

        let refused = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"refused","cursor":null,"projection":null,"reason":"identity_conflict"}}"#
        );
        assert_eq!(
            decode_lookup_response(refused.as_bytes(), REQ_ID).unwrap(),
            LookupResponse::Refused {
                reason: ReasonCode::IdentityConflict
            }
        );

        // Pre-bind ok reply (`database_id: null`, `no_active`, empty servers) is valid.
        let pre_bind_cursor = cursor_json(AUTH_ID, None, "1", "1", "1");
        let pre_bind = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{pre_bind_cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[]}},"reason":"none"}}"#
        );
        let LookupResponse::Ok(pre_snap) =
            decode_lookup_response(pre_bind.as_bytes(), REQ_ID).unwrap()
        else {
            panic!("expected pre-bind LookupResponse::Ok");
        };
        assert_eq!(pre_snap.cursor.database_id, None);
        assert_eq!(
            pre_snap.primary,
            PrimaryProjection::NoActive {
                reason: ReasonCode::BootPending
            }
        );
        assert!(pre_snap.servers.is_empty());

        // WireErrorReply with request_id: null is valid even when a request is pending.
        let ws_err_null_rid = r#"{"format":"mc/1","request_id":null,"error":{"code":"authority_unavailable","operation_id":null,"retry_after_ms":250}}"#;
        assert_eq!(
            decode_lookup_response(ws_err_null_rid.as_bytes(), REQ_ID).unwrap(),
            LookupResponse::ErrorReply(WireErrorReply {
                request_id: None,
                error: WireErrorDetail {
                    code: WireErrorCode::AuthorityUnavailable,
                    operation_id: None,
                    retry_after_ms: Some(250),
                },
            })
        );

        // Best-effort HTTP error decoder returns None on reverse-proxy HTML 503.
        assert_eq!(
            decode_http_error_reply_best_effort(
                b"<html>503 Service Unavailable</html>",
                Some(REQ_ID)
            ),
            None
        );
        assert_eq!(
            decode_http_error_reply_best_effort(ws_err_null_rid.as_bytes(), Some(REQ_ID))
                .unwrap()
                .error
                .retry_after_ms,
            Some(250)
        );
    }

    #[test]
    fn dispatches_all_4_watch_attach_shapes_and_rejects_outcome_ok_and_invalid_shapes() {
        let cursor = cursor_json(AUTH_ID, Some(DB_ID), "4", "1", "42");
        let topo = active_topology_json();

        // Shape 1: TopologyWatchSnapshotFrame (no stream_id).
        let snap_frame = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","kind":"snapshot","cursor":{cursor},"projection":{topo}}}"#
        );
        assert!(matches!(
            decode_watch_attach_response(snap_frame.as_bytes(), REQ_ID).unwrap(),
            WatchAttachResponse::Snapshot(_)
        ));

        // Reject TopologyWatchSnapshotFrame carrying unexpected stream_id.
        let snap_with_sid = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","kind":"snapshot","stream_id":"s-1","cursor":{cursor},"projection":{topo}}}"#
        );
        assert_non_fork_protocol_err(decode_watch_attach_response(
            snap_with_sid.as_bytes(),
            REQ_ID,
        ));

        // Shape 2: Bare WatchFrame::ResnapshotRequired (NO format field).
        let resnap = r#"{"kind":"resnapshot_required","reason":"history_missing"}"#;
        assert_eq!(
            decode_watch_attach_response(resnap.as_bytes(), REQ_ID).unwrap(),
            WatchAttachResponse::ResnapshotRequired {
                reason: ReasonCode::HistoryMissing
            }
        );

        // Reject ResnapshotRequired carrying a "format" field.
        let resnap_with_fmt =
            r#"{"format":"mc/1","kind":"resnapshot_required","reason":"history_missing"}"#;
        assert_non_fork_protocol_err(decode_watch_attach_response(
            resnap_with_fmt.as_bytes(),
            REQ_ID,
        ));

        // Shape 3: WireErrorReply (matching request_id and null request_id).
        let err_matching = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","error":{{"code":"authority_mismatch","operation_id":"op-9","retry_after_ms":0}}}}"#
        );
        assert_eq!(
            decode_watch_attach_response(err_matching.as_bytes(), REQ_ID).unwrap(),
            WatchAttachResponse::ErrorReply(WireErrorReply {
                request_id: Some(REQ_ID.to_string()),
                error: WireErrorDetail {
                    code: WireErrorCode::AuthorityMismatch,
                    operation_id: Some("op-9".to_string()),
                    retry_after_ms: Some(0),
                },
            })
        );

        let err_max_retry = r#"{"format":"mc/1","request_id":null,"error":{"code":"capacity_exhausted","operation_id":null,"retry_after_ms":4294967295}}"#;
        assert_eq!(
            decode_watch_attach_response(err_max_retry.as_bytes(), REQ_ID).unwrap(),
            WatchAttachResponse::ErrorReply(WireErrorReply {
                request_id: None,
                error: WireErrorDetail {
                    code: WireErrorCode::CapacityExhausted,
                    operation_id: None,
                    retry_after_ms: Some(u32::MAX),
                },
            })
        );

        // Shape 4: TopologyDiscoveryLookupReply unavailable / refused ONLY.
        let lookup_unavail = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"unavailable","cursor":null,"projection":null,"reason":"authority_unavailable"}}"#
        );
        assert_eq!(
            decode_watch_attach_response(lookup_unavail.as_bytes(), REQ_ID).unwrap(),
            WatchAttachResponse::LookupStatus {
                outcome: WatchAttachLookupOutcome::Unavailable,
                reason: ReasonCode::AuthorityUnavailable,
            }
        );

        let lookup_refused = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"refused","cursor":null,"projection":null,"reason":"storage_conflict"}}"#
        );
        assert_eq!(
            decode_watch_attach_response(lookup_refused.as_bytes(), REQ_ID).unwrap(),
            WatchAttachResponse::LookupStatus {
                outcome: WatchAttachLookupOutcome::Refused,
                reason: ReasonCode::StorageConflict,
            }
        );

        // outcome: "ok" MUST be rejected on watch attach as non-fork discovery ProtocolError.
        let lookup_ok = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{topo},"reason":"none"}}"#
        );
        assert_non_fork_protocol_err(decode_watch_attach_response(lookup_ok.as_bytes(), REQ_ID));

        // WatchFrame::Event is rejected by strict 4-way decode_watch_attach_response,
        // but accepted by decode_watch_inbound_frame for Step 1 fork checks.
        let prev = cursor_json(AUTH_ID, Some(DB_ID), "4", "1", "41");
        let event_json = format!(
            r#"{{"kind":"event","stream_id":"stream-1","previous_cursor":{prev},"cursor":{cursor},"payload":{topo}}}"#
        );
        assert_non_fork_protocol_err(decode_watch_attach_response(event_json.as_bytes(), REQ_ID));
        assert!(matches!(
            decode_watch_inbound_frame(event_json.as_bytes(), REQ_ID).unwrap(),
            WatchInboundFrame::Event(_)
        ));
        // decode_watch_inbound_frame delegates all valid attach shapes and rejects outcome: "ok".
        assert!(matches!(
            decode_watch_inbound_frame(snap_frame.as_bytes(), REQ_ID).unwrap(),
            WatchInboundFrame::Attach(WatchAttachResponse::Snapshot(_))
        ));
        assert_eq!(
            decode_watch_inbound_frame(resnap.as_bytes(), REQ_ID).unwrap(),
            WatchInboundFrame::Attach(WatchAttachResponse::ResnapshotRequired {
                reason: ReasonCode::HistoryMissing,
            })
        );
        assert_non_fork_protocol_err(decode_watch_inbound_frame(lookup_ok.as_bytes(), REQ_ID));

        assert!(matches!(
            decode_watch_frame(event_json.as_bytes()).unwrap(),
            WatchFrame::Event(_)
        ));
        assert_eq!(
            decode_watch_frame(resnap.as_bytes()).unwrap(),
            WatchFrame::ResnapshotRequired {
                reason: ReasonCode::HistoryMissing
            }
        );
        // Mid-stream decode_watch_frame rejects kind: "snapshot" and any unknown kind.
        assert_non_fork_protocol_err(decode_watch_frame(snap_frame.as_bytes()));
        assert_non_fork_protocol_err(decode_watch_frame(br#"{"kind":"unknown_kind"}"#));
    }

    #[test]
    fn enforces_all_6_topology_coherence_invariants() {
        let cursor = cursor_json(AUTH_ID, Some(DB_ID), "1", "1", "10");
        let topo = active_topology_json();

        // Invariant 1: outcome == "ok" with non-"none" reason, null cursor, or null projection.
        let inv1_bad_reason = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{topo},"reason":"boot_pending"}}"#
        );
        let inv1_null_cursor = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":null,"projection":{topo},"reason":"none"}}"#
        );
        let inv1_null_proj = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":null,"reason":"none"}}"#
        );
        for bad in [inv1_bad_reason, inv1_null_cursor, inv1_null_proj] {
            assert_non_fork_protocol_err(decode_lookup_response(bad.as_bytes(), REQ_ID));
        }

        // Invariant 2: unavailable/refused with non-null cursor or non-null projection.
        let inv2_unavail_cursor = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"unavailable","cursor":{cursor},"projection":null,"reason":"authority_unavailable"}}"#
        );
        let inv2_refused_proj = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"refused","cursor":null,"projection":{topo},"reason":"identity_conflict"}}"#
        );
        for bad in [inv2_unavail_cursor, inv2_refused_proj] {
            assert_non_fork_protocol_err(decode_lookup_response(bad.as_bytes(), REQ_ID));
        }

        // Invariant 3: duplicate node_id and > 128 servers.
        let binding = active_binding_json(
            AUTH_ID,
            DB_ID,
            STORAGE_NS,
            DIGEST_64,
            NODE_1,
            "wss://primary.example.com:9000/",
            "primary.example.com",
        );
        let p_srv = server_json(
            NODE_1,
            "11",
            "19",
            "primary",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            None,
            true,
        );
        let dup_replica = server_json(
            NODE_1,
            "11",
            "19",
            "replica",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            None,
            true,
        );
        let inv3_dup = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{p_srv},{dup_replica}]}},"reason":"none"}}"#
        );
        assert_non_fork_protocol_err(decode_lookup_response(inv3_dup.as_bytes(), REQ_ID));

        let mut many_servers = Vec::with_capacity(129);
        for i in 0..129usize {
            let nid = format!("00000000-0000-4000-8000-{i:012x}");
            many_servers.push(server_json(
                &nid,
                "1",
                "1",
                "replica",
                "https://r.example.com",
                "r.example.com",
                None,
                true,
            ));
        }
        let inv3_129 = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{}]}},"reason":"none"}}"#,
            many_servers.join(",")
        );
        assert_non_fork_protocol_err(decode_lookup_response(inv3_129.as_bytes(), REQ_ID));

        // Invariant 4: cursor.database_id == null with non-empty servers or Active primary.
        let null_db_cursor = cursor_json(AUTH_ID, None, "1", "1", "10");
        let rep_only = server_json(
            NODE_2,
            "1",
            "1",
            "replica",
            "https://r.example.com",
            "r.example.com",
            None,
            true,
        );
        let inv4_non_empty_servers = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{null_db_cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{rep_only}]}},"reason":"none"}}"#
        );
        let inv4_active_primary = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{null_db_cursor},"projection":{topo},"reason":"none"}}"#
        );
        for bad in [inv4_non_empty_servers, inv4_active_primary] {
            assert_non_fork_protocol_err(decode_lookup_response(bad.as_bytes(), REQ_ID));
        }

        // Invariant 5: Active binding authority_id != cursor.authority_id, database_id != cursor.database_id,
        // or all-zero storage_namespace.
        let wrong_auth_binding = active_binding_json(
            AUTH_ID_2,
            DB_ID,
            STORAGE_NS,
            DIGEST_64,
            NODE_1,
            "wss://primary.example.com:9000/",
            "primary.example.com",
        );
        let wrong_db_binding = active_binding_json(
            AUTH_ID,
            DB_ID_2,
            STORAGE_NS,
            DIGEST_64,
            NODE_1,
            "wss://primary.example.com:9000/",
            "primary.example.com",
        );
        let zero_ns_binding = active_binding_json(
            AUTH_ID,
            DB_ID,
            UNBOUND_STORAGE_NAMESPACE,
            DIGEST_64,
            NODE_1,
            "wss://primary.example.com:9000/",
            "primary.example.com",
        );
        for bad_b in [wrong_auth_binding, wrong_db_binding, zero_ns_binding] {
            let frame = format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"binding":{bad_b},"outcome":"active"}},"servers":[{p_srv}]}},"reason":"none"}}"#
            );
            assert_non_fork_protocol_err(decode_lookup_response(frame.as_bytes(), REQ_ID));
        }

        // Invariant 6:
        // (a) Active binding with no primary server entry.
        let inv6_missing_primary = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{rep_only}]}},"reason":"none"}}"#
        );
        // (b) NoActive / BindingRefused with a primary server entry.
        let inv6_extra_primary_no_active = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{p_srv}]}},"reason":"none"}}"#
        );
        let inv6_extra_primary_refused = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"binding_refused","reason":"binding_unverified"}},"servers":[{p_srv}]}},"reason":"none"}}"#
        );
        // (c) Two primary server entries.
        let p_srv_2 = server_json(
            NODE_2,
            "11",
            "19",
            "primary",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            None,
            true,
        );
        let inv6_two_primaries = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{p_srv},{p_srv_2}]}},"reason":"none"}}"#
        );
        // (d) Primary server tuple mismatches on each of the 5 required fields.
        let mismatch_node = server_json(
            NODE_2,
            "11",
            "19",
            "primary",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            None,
            true,
        );
        let mismatch_gen = server_json(
            NODE_1,
            "12",
            "19",
            "primary",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            None,
            true,
        );
        let mismatch_rev = server_json(
            NODE_1,
            "11",
            "20",
            "primary",
            "wss://primary.example.com:9000/",
            "primary.example.com",
            None,
            true,
        );
        let mismatch_origin = server_json(
            NODE_1,
            "11",
            "19",
            "primary",
            "wss://primary.example.com:9000",
            "primary.example.com",
            None,
            true,
        );
        let mismatch_tls = server_json(
            NODE_1,
            "11",
            "19",
            "primary",
            "wss://primary.example.com:9000/",
            "other.example.com",
            None,
            true,
        );

        for bad_srv in [
            mismatch_node,
            mismatch_gen,
            mismatch_rev,
            mismatch_origin,
            mismatch_tls,
        ] {
            let frame = format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{bad_srv}]}},"reason":"none"}}"#
            );
            assert_non_fork_protocol_err(decode_lookup_response(frame.as_bytes(), REQ_ID));
        }

        for bad in [
            inv6_missing_primary,
            inv6_extra_primary_no_active,
            inv6_extra_primary_refused,
            inv6_two_primaries,
        ] {
            assert_non_fork_protocol_err(decode_lookup_response(bad.as_bytes(), REQ_ID));
        }

        // Valid: BindingRefused with bound cursor.database_id and replica servers only.
        let valid_refused_with_replicas = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"binding_refused","reason":"binding_unverified"}},"servers":[{rep_only}]}},"reason":"none"}}"#
        );
        assert!(matches!(
            decode_lookup_response(valid_refused_with_replicas.as_bytes(), REQ_ID).unwrap(),
            LookupResponse::Ok(_)
        ));
    }

    #[test]
    fn rejects_hostile_field_grammars_correlation_and_wire_size_caps() {
        let cursor = cursor_json(AUTH_ID, Some(DB_ID), "1", "1", "10");
        let topo = active_topology_json();

        // Wrong format, null request_id on lookup/snapshot, mismatched request_id, invalid UUID.
        for bad in [
            format!(
                r#"{{"format":"mc/2","request_id":"{REQ_ID}","outcome":"unavailable","cursor":null,"projection":null,"reason":"boot_pending"}}"#
            ),
            r#"{"format":"mc/1","request_id":null,"outcome":"unavailable","cursor":null,"projection":null,"reason":"boot_pending"}"#.to_string(),
            format!(
                r#"{{"format":"mc/1","request_id":"{OTHER_REQ_ID}","outcome":"unavailable","cursor":null,"projection":null,"reason":"boot_pending"}}"#
            ),
            r#"{"format":"mc/1","request_id":"UPPERCASE-UUID-NOT-ALLOWED-000000000","outcome":"unavailable","cursor":null,"projection":null,"reason":"boot_pending"}"#.to_string(),
            // Error reply omitting request_id key.
            r#"{"format":"mc/1","error":{"code":"invalid_message","operation_id":null,"retry_after_ms":null}}"#.to_string(),
            // Error reply with mismatched non-null request_id.
            format!(
                r#"{{"format":"mc/1","request_id":"{OTHER_REQ_ID}","error":{{"code":"invalid_message","operation_id":null,"retry_after_ms":null}}}}"#
            ),
            // Error reply with string retry_after_ms or > u32::MAX.
            r#"{"format":"mc/1","request_id":null,"error":{"code":"capacity_exhausted","operation_id":null,"retry_after_ms":"100"}}"#.to_string(),
            r#"{"format":"mc/1","request_id":null,"error":{"code":"capacity_exhausted","operation_id":null,"retry_after_ms":4294967296}}"#.to_string(),
            // Unknown wire error code or reason code.
            r#"{"format":"mc/1","request_id":null,"error":{"code":"made_up_error","operation_id":null,"retry_after_ms":null}}"#.to_string(),
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"unavailable","cursor":null,"projection":null,"reason":"made_up_reason"}}"#
            ),
            // LONG_NULL database_id in cursor.
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[]}},"reason":"none"}}"#,
                cursor_json(AUTH_ID, Some(QUESTDB_LONG_NULL_UUID), "1", "1", "10")
            ),
            // Zero term / zero index / leading zero leader_id.
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[]}},"reason":"none"}}"#,
                cursor_json(AUTH_ID, None, "0", "0", "10")
            ),
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[]}},"reason":"none"}}"#,
                cursor_json(AUTH_ID, None, "1", "01", "10")
            ),
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[]}},"reason":"none"}}"#,
                cursor_json(AUTH_ID, None, "1", "0", "0")
            ),
            // intent_digest with forbidden "sha256:" prefix.
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"binding":{},"outcome":"active"}},"servers":[{}]}},"reason":"none"}}"#,
                active_binding_json(
                    AUTH_ID,
                    DB_ID,
                    STORAGE_NS,
                    &format!("sha256:{DIGEST_64}"),
                    NODE_1,
                    "wss://primary.example.com:9000/",
                    "primary.example.com",
                ),
                server_json(
                    NODE_1,
                    "11",
                    "19",
                    "primary",
                    "wss://primary.example.com:9000/",
                    "primary.example.com",
                    None,
                    true,
                )
            ),
            // Unsafe qwp_origin path traversal / percent-encoding / uppercase zone.
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{}]}},"reason":"none"}}"#,
                server_json(
                    NODE_2,
                    "1",
                    "1",
                    "replica",
                    "https://r.example.com/a/../b",
                    "r.example.com",
                    None,
                    true,
                )
            ),
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{}]}},"reason":"none"}}"#,
                server_json(
                    NODE_2,
                    "1",
                    "1",
                    "replica",
                    "https://r.example.com/%2e%2e",
                    "r.example.com",
                    None,
                    true,
                )
            ),
            format!(
                r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{}]}},"reason":"none"}}"#,
                server_json(
                    NODE_2,
                    "1",
                    "1",
                    "replica",
                    "https://r.example.com/",
                    "r.example.com",
                    Some("US-EAST-1"),
                    true,
                )
            ),
        ] {
            assert_non_fork_protocol_err(decode_lookup_response(bad.as_bytes(), REQ_ID));
        }

        // Watch snapshot with null request_id or wrong request_id rejected.
        let snap_null_rid = format!(
            r#"{{"format":"mc/1","request_id":null,"kind":"snapshot","cursor":{cursor},"projection":{topo}}}"#
        );
        let snap_wrong_rid = format!(
            r#"{{"format":"mc/1","request_id":"{OTHER_REQ_ID}","kind":"snapshot","cursor":{cursor},"projection":{topo}}}"#
        );
        assert_non_fork_protocol_err(decode_watch_attach_response(
            snap_null_rid.as_bytes(),
            REQ_ID,
        ));
        assert_non_fork_protocol_err(decode_watch_attach_response(
            snap_wrong_rid.as_bytes(),
            REQ_ID,
        ));

        // Inbound reply cap (> 65,536 B) rejected immediately before JSON parsing.
        let oversized_reply = vec![b' '; MAX_DISCOVERY_REPLY_BYTES + 1];
        assert_non_fork_protocol_err(decode_lookup_response(&oversized_reply, REQ_ID));
        assert_non_fork_protocol_err(decode_watch_attach_response(&oversized_reply, REQ_ID));
        assert_non_fork_protocol_err(decode_watch_frame(&oversized_reply));
        assert_non_fork_protocol_err(decode_wire_error_reply(&oversized_reply, Some(REQ_ID)));

        // Boundary: exactly 128 servers (within 63 KiB topology cap) must succeed.
        let mut max_servers = Vec::with_capacity(MAX_DISCOVERY_SERVERS);
        for i in 0..MAX_DISCOVERY_SERVERS {
            let nid = format!("00000000-0000-4000-8000-{i:012x}");
            max_servers.push(server_json(
                &nid,
                "1",
                "1",
                "replica",
                "https://r.example.com",
                "r.example.com",
                None,
                true,
            ));
        }
        let ok_128 = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{}]}},"reason":"none"}}"#,
            max_servers.join(",")
        );
        let LookupResponse::Ok(snap_128) =
            decode_lookup_response(ok_128.as_bytes(), REQ_ID).unwrap()
        else {
            panic!("expected 128 servers to decode cleanly");
        };
        assert_eq!(snap_128.servers.len(), MAX_DISCOVERY_SERVERS);

        // Topology JSON cap (> 64,512 B) inside a <= 65,536 B reply frame must be rejected.
        let long_path = format!("https://r.example.com/{}", "a".repeat(1_005));
        let mut big_servers = Vec::new();
        for i in 0..53usize {
            let nid = format!("00000000-0000-4000-8000-{i:012x}");
            big_servers.push(server_json(
                &nid,
                "1",
                "1",
                "replica",
                &long_path,
                "r.example.com",
                Some("eu-west-1a"),
                true,
            ));
        }
        let big_topo = format!(
            r#"{{"primary":{{"outcome":"no_active","reason":"boot_pending"}},"servers":[{}]}}"#,
            big_servers.join(",")
        );
        assert!(
            big_topo.len() > MAX_DISCOVERY_TOPOLOGY_JSON_BYTES,
            "expected topology > {MAX_DISCOVERY_TOPOLOGY_JSON_BYTES}, got {}",
            big_topo.len()
        );
        let frame_within_64k = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","outcome":"ok","cursor":{cursor},"projection":{big_topo},"reason":"none"}}"#
        );
        assert!(
            frame_within_64k.len() <= MAX_DISCOVERY_REPLY_BYTES,
            "expected frame <= {MAX_DISCOVERY_REPLY_BYTES}, got {}",
            frame_within_64k.len()
        );
        assert_non_fork_protocol_err(decode_lookup_response(frame_within_64k.as_bytes(), REQ_ID));

        // Watch event with empty or >128 B stream_id rejected.
        let prev = cursor_json(AUTH_ID, Some(DB_ID), "1", "1", "9");
        let empty_sid = format!(
            r#"{{"kind":"event","stream_id":"","previous_cursor":{prev},"cursor":{cursor},"payload":{topo}}}"#
        );
        let long_sid = format!(
            r#"{{"kind":"event","stream_id":"{}","previous_cursor":{prev},"cursor":{cursor},"payload":{topo}}}"#,
            "s".repeat(129)
        );
        assert_non_fork_protocol_err(decode_watch_frame(empty_sid.as_bytes()));
        assert_non_fork_protocol_err(decode_watch_frame(long_sid.as_bytes()));

        // Verify Binding struct matches decoded binding fields verbatim.
        let expected_binding = Binding {
            scope: Scope {
                authority_id: AUTH_ID.to_string(),
                cluster: "prod-eu".to_string(),
                storage_namespace: STORAGE_NS.to_string(),
            },
            database_id: DB_ID.to_string(),
            active_intent: IntentRef {
                operation_id: "op-1".to_string(),
                intent_digest: DIGEST_64.to_string(),
            },
            epoch: nz(7),
            grant: GrantRef {
                operation_id: "grant-1".to_string(),
                order: nz(3),
                owner: Incarnation {
                    node_id: NODE_1.to_string(),
                    generation: nz(11),
                },
            },
            endpoint_revision: nz(19),
            qwp_origin: ParsedQwpOrigin::parse("wss://primary.example.com:9000/").unwrap(),
            tls_identity: TlsPeerName::parse("primary.example.com").unwrap(),
        };
        let valid_snap_frame = format!(
            r#"{{"format":"mc/1","request_id":"{REQ_ID}","kind":"snapshot","cursor":{cursor},"projection":{topo}}}"#
        );
        let WatchAttachResponse::Snapshot(snap) =
            decode_watch_attach_response(valid_snap_frame.as_bytes(), REQ_ID).unwrap()
        else {
            panic!("expected Snapshot");
        };
        assert_eq!(
            snap.primary,
            PrimaryProjection::Active {
                binding: Box::new(expected_binding)
            }
        );
    }
}
