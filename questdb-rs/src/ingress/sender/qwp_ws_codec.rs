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

//! Pure-bytes WebSocket + QWP-response codec shared by the sync and async
//! QWP/WebSocket transports. Nothing in this file performs I/O — it's all
//! buffer-in / buffer-out, so the same routines drive both transports without
//! coupling them to a particular runtime.

use std::borrow::Cow;

use crate::error;
use crate::ingress::QwpWsRoleReject;
use crate::ingress::conf::DurableAckTiers;
use crate::token_provider::redaction::sanitize_error_text;
use crate::ws::frame::{self, Opcode};

pub(super) const WS_PATH: &str = "/api/v4/write";

pub(super) const WS_STATUS_OK: u8 = 0x00;
pub(super) const WS_STATUS_DURABLE_ACK: u8 = 0x02;
pub(super) const WS_STATUS_LOCAL_DURABLE_ACK: u8 = 0x0E;
pub(super) const WS_STATUS_SCHEMA_MISMATCH: u8 = 0x03;
pub(super) const WS_STATUS_PARSE_ERROR: u8 = 0x05;
pub(super) const WS_STATUS_INTERNAL_ERROR: u8 = 0x06;
pub(super) const WS_STATUS_SECURITY_ERROR: u8 = 0x08;
pub(super) const WS_STATUS_WRITE_ERROR: u8 = 0x09;
pub(super) const WS_STATUS_NOT_WRITABLE: u8 = 0x0C;

/// 256 MiB cap on a single inbound frame -- well above QWP's 16 MB batch limit
/// but small enough to refuse obviously bogus declared lengths early.
pub(super) const MAX_INBOUND_FRAME_BYTES: u64 = 256 * 1024 * 1024;

// ---------- frame builder (pure bytes) ----------

/// Format a complete WebSocket client frame into `out`. Thin wrapper over
/// [`crate::ws::frame::encode_client_frame`]; the shared encoder always
/// sets FIN=1 and ingress never sends fragmented frames, so there is no
/// `fin` parameter to get wrong. `opcode` is a typed [`Opcode`], so
/// invalid values cannot be expressed at the call site.
pub(super) fn write_frame_to_buf(out: &mut Vec<u8>, opcode: Opcode, payload: &[u8], mask: [u8; 4]) {
    out.clear();
    frame::encode_client_frame(out, opcode, mask, payload);
}

// ---------- HTTP upgrade request: extra QWP-specific headers ----------

/// X-QWP-* + Authorization headers the ingress sender appends to the RFC
/// 6455 baseline. Pass the result as `extra_headers` to
/// [`crate::ws::handshake::upgrade`].
pub(super) fn qwp_extra_headers(
    auth_header: Option<&str>,
    max_version: u32,
    client_id: Option<&str>,
    request_durable_ack: DurableAckTiers,
    owned_by: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut extras = Vec::with_capacity(5);
    extras.push(("X-QWP-Max-Version", max_version.to_string()));
    if let Some(cid) = client_id {
        extras.push(("X-QWP-Client-Id", cid.to_owned()));
    }
    if let Some(value) = request_durable_ack.request_header_value() {
        extras.push(("X-QWP-Request-Durable-Ack", value.to_owned()));
    }
    if let Some(owner) = owned_by {
        extras.push((OWNED_BY_HEADER, encode_owned_by(owner)));
    }
    if let Some(auth) = auth_header {
        extras.push(("Authorization", auth.to_owned()));
    }
    extras
}

/// Names the owner of the tables and columns a connection auto-creates, in
/// the request, and confirms it in the 101 response.
const OWNED_BY_HEADER: &str = "X-QWP-Owned-By";

/// The `X-QWP-Owned-By` encoding of an owner name: its UTF-8 bytes, the RFC
/// 3986 unreserved characters as they are and every other byte as `%XX`, in
/// upper-case hex. That keeps a name outside ASCII intact through proxies,
/// and it is the canonical form the server echoes an accepted owner in, so the
/// echo can be compared with what was sent.
fn encode_owned_by(owner: &str) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(owner.len());
    for byte in owner.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0xF)]));
        }
    }
    encoded
}

/// Fail a 101 response that does not confirm the owner the request named in
/// `X-QWP-Owned-By`. A server that predates the header ignores it, and the
/// tables it auto-created would not get the owner, so the missing echo is a
/// capability gap like a missing durable-ACK echo, and is classified the same
/// way. `host` and `port` name the endpoint, since a client walking several
/// may meet the gap on any of them.
pub(super) fn validate_owned_by_echo(
    headers: &crate::ws::handshake::Headers,
    owned_by: Option<&str>,
    host: &str,
    port: &str,
) -> crate::Result<()> {
    let Some(owner) = owned_by else {
        return Ok(());
    };
    // Every value, joined: a response that repeats the header confirms no
    // single owner.
    let echo = headers.join_all_ci(OWNED_BY_HEADER);
    if echo.as_deref() == Some(encode_owned_by(owner).as_str()) {
        return Ok(());
    }
    Err(error::fmt!(
        ProtocolVersionError,
        "WebSocket upgrade failed: server did not confirm owned_by, it cannot set the owner \
         of auto-created tables and columns [host={}, port={}, owned_by={}, echoed={}]",
        host,
        port,
        owner,
        echo.as_deref().map_or_else(
            || "<no X-QWP-Owned-By header>".to_owned(),
            sanitize_error_text
        )
    ))
}

// ---------- HTTP response validation (post-shared-handshake) ----------

/// Validated QWP handshake result extracted from the server's 101 response.
#[derive(Debug)]
pub(crate) struct QwpWsHandshakeResult {
    /// Negotiated protocol version.
    pub(super) version: u8,
    /// Server's effective per-message payload cap in bytes, from
    /// `X-QWP-Max-Batch-Size`. `0` when the server did not advertise the
    /// header (older builds); callers fall back to their locally configured
    /// byte budget.
    pub(super) server_max_batch_size: usize,
}

/// QWP-specific post-validation on a successful 101 response. Returns the
/// negotiated protocol version (defaults to 1 when the server omits
/// X-QWP-Version, matching the spec) and the server-advertised max batch
/// size. Errors when the server returns an out-of-range version or, when the
/// client requested durable ACKs, does not echo the requested set's
/// confirmation token in `X-QWP-Durable-Ack`.
pub(super) fn validate_qwp_handshake_headers(
    headers: &crate::ws::handshake::Headers,
    max_version: u32,
    request_durable_ack: DurableAckTiers,
) -> crate::Result<QwpWsHandshakeResult> {
    let version: u8 = match headers.find_ci("x-qwp-version") {
        Some(v) => v.parse().map_err(|_| {
            error::fmt!(
                SocketError,
                "Server returned invalid X-QWP-Version: {:?}",
                v
            )
        })?,
        None => 1,
    };
    if version == 0 {
        return Err(error::fmt!(
            SocketError,
            "Server returned invalid X-QWP-Version: 0"
        ));
    }
    if u32::from(version) > max_version {
        return Err(error::fmt!(
            SocketError,
            "Server returned unsupported X-QWP-Version: {} [max_supported={}]",
            version,
            max_version
        ));
    }
    if let Some(expected) = request_durable_ack.confirmation_value() {
        // The server grants the whole requested set or nothing: anything but
        // the expected token is a denial, never a weaker grant to accept.
        let echo = headers.find_ci("x-qwp-durable-ack");
        if !echo.is_some_and(|v| v.eq_ignore_ascii_case(expected)) {
            return Err(error::fmt!(
                ProtocolVersionError,
                "WebSocket upgrade failed: server did not enable durable ACK [requested={}, echoed={}]",
                request_durable_ack.config_value(),
                echo.unwrap_or("<no X-QWP-Durable-Ack header>")
            ));
        }
    }

    let server_max_batch_size = extract_server_max_batch_size(headers);

    Ok(QwpWsHandshakeResult {
        version,
        server_max_batch_size,
    })
}

/// Parse `X-QWP-Max-Batch-Size` from the 101 upgrade response. Returns 0
/// when the header is absent, malformed, or negative (older servers, or a
/// server bug). Mirrors the Java reference implementation's
/// `extractMaxBatchSize`.
fn extract_server_max_batch_size(headers: &crate::ws::handshake::Headers) -> usize {
    headers
        .find_ci("x-qwp-max-batch-size")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

/// Cap, in bytes, on the text of a rejected upgrade's body read for its
/// reason, before the reason itself is capped for display.
const MAX_REJECT_REASON_BYTES: usize = 4096;

/// What [`redact_credential`] leaves in place of a credential.
const REDACTED_CREDENTIAL: &str = "[redacted credential]";

/// The credential of an `Authorization` header value: what follows its
/// scheme, such as the token of `Bearer <token>`.
fn authorization_credential(header: &str) -> &str {
    header
        .split_once(' ')
        .map_or(header, |(_, credential)| credential)
        .trim()
}

/// `text` with every occurrence of `credential` replaced by
/// [`REDACTED_CREDENTIAL`].
fn redact_credential<'a>(text: &'a str, credential: &str) -> Cow<'a, str> {
    if credential.is_empty() || !text.contains(credential) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.replace(credential, REDACTED_CREDENTIAL))
}

/// The plain-text body of a rejected upgrade, sanitized for display, or `None`
/// when the response carried none. QuestDB explains some refusals there: a
/// 403 for an `owned_by` the principal may not name, for instance, which would
/// otherwise read like a rejected credential. Only a `text/plain` body that
/// arrived whole, as its `Content-Length` declares it, counts.
///
/// A server or a proxy may echo the request in that body, so the credential of
/// `auth_header`, the `Authorization` value the request carried, is redacted
/// from it: the reason reaches errors, connection events, logs and an orphan
/// slot's `.last_error`, none of which may show a secret.
fn upgrade_reject_reason(
    reject: &crate::ws::handshake::HttpReject,
    auth_header: Option<&str>,
) -> Option<String> {
    let content_type = reject.headers.find_ci("content-type")?;
    let media_type = content_type.split(';').next()?.trim_matches([' ', '\t']);
    if !media_type.eq_ignore_ascii_case("text/plain") {
        return None;
    }
    let length = reject
        .headers
        .find_ci("content-length")?
        .parse::<usize>()
        .ok()?;
    let body = String::from_utf8_lossy(reject.body.get(..length)?);
    // Redact before either cap: a cap that cuts the credential keeps a part of
    // it, which no longer matches.
    let body = redact_credential(&body, auth_header.map_or("", authorization_credential));
    let body = &body[..body.floor_char_boundary(MAX_REJECT_REASON_BYTES)];
    let reason = sanitize_error_text(body.trim());
    let reason = reason.trim();
    (!reason.is_empty()).then(|| reason.to_owned())
}

/// The ` [reason=...]` suffix of a rejected upgrade's error, empty when the
/// response carried no reason, see [`upgrade_reject_reason`].
fn upgrade_reject_reason_detail(
    reject: &crate::ws::handshake::HttpReject,
    auth_header: Option<&str>,
) -> String {
    upgrade_reject_reason(reject, auth_header)
        .map_or_else(String::new, |reason| format!(" [reason={reason}]"))
}

/// Map a non-101 HTTP response (from
/// [`crate::ws::handshake::HandshakeError::HttpStatus`]) to the matching
/// ingress error code. Handles QWP-specific 421 role rejection (carries
/// X-QuestDB-Role / X-QuestDB-Zone hints), 401/403 auth failure, and
/// falls back to a generic SocketError for everything else. The two latter
/// name the server's reason when the response carried one, without the
/// credential of `auth_header`, the `Authorization` value the request carried.
pub(super) fn classify_qwp_handshake_reject(
    reject: crate::ws::handshake::HttpReject,
    auth_header: Option<&str>,
) -> crate::Error {
    if reject.status == 401 || reject.status == 403 {
        // A Bearer challenge's `error` decides whether the 401 is worth a
        // token refresh (RFC 6750 §3.1).
        let bearer_error = crate::token_provider::bearer_challenge::sanitized_bearer_error(
            reject.headers.join_all_ci("www-authenticate").as_deref(),
        );
        let detail = bearer_error
            .as_deref()
            .map_or_else(String::new, |error| format!(" [error={error}]"));
        return error::fmt!(
            AuthError,
            "WebSocket upgrade authentication failed: HTTP status {}{}{}",
            reject.status,
            detail,
            upgrade_reject_reason_detail(&reject, auth_header)
        )
        .with_ws_http_status(reject.status)
        .with_bearer_challenge_error(bearer_error);
    }
    if reject.status == 421
        && let Some(role) = reject
            .headers
            .find_ci("x-questdb-role")
            .filter(|v| !v.is_empty())
    {
        let zone = reject
            .headers
            .find_ci("x-questdb-zone")
            .filter(|v| !v.is_empty());
        let role_reject = QwpWsRoleReject::new(role, zone);
        let err = match zone {
            Some(zone) => error::fmt!(
                RoleMismatch,
                "QWP/WebSocket upgrade rejected by role={} zone={}",
                role,
                zone
            ),
            None => error::fmt!(
                RoleMismatch,
                "QWP/WebSocket upgrade rejected by role={}",
                role
            ),
        };
        return err.with_qwp_ws_role_reject(role_reject);
    }
    error::fmt!(
        SocketError,
        "WebSocket upgrade failed: HTTP status {}{}",
        reject.status,
        upgrade_reject_reason_detail(&reject, auth_header)
    )
    .with_ws_http_status(reject.status)
}

/// Map a [`crate::ws::handshake::HandshakeError`] from the shared handshake
/// module to the matching ingress error. `auth_header` is the `Authorization`
/// value the upgrade request carried, see [`classify_qwp_handshake_reject`].
pub(super) fn handshake_error_to_ingress(
    e: crate::ws::handshake::HandshakeError,
    auth_header: Option<&str>,
) -> crate::Error {
    use crate::ws::handshake::HandshakeError;
    match e {
        HandshakeError::Io(io) => {
            // macOS reports SO_RCVTIMEO expiry as `WouldBlock` (EAGAIN, os
            // error 35), Linux/Windows report `TimedOut`. Surface both as
            // the same explicit timeout error so the failure mode does not
            // look platform-specific to the caller.
            if matches!(
                io.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                error::fmt!(SocketError, "WebSocket upgrade response read timed out")
            } else {
                error::fmt!(SocketError, "WebSocket upgrade IO failed: {}", io)
            }
        }
        HandshakeError::Protocol(msg) => {
            error::fmt!(SocketError, "WebSocket upgrade failed: {}", msg)
        }
        HandshakeError::HttpStatus(reject) => classify_qwp_handshake_reject(reject, auth_header),
        HandshakeError::BadAccept => error::fmt!(
            SocketError,
            "WebSocket upgrade failed: invalid Sec-WebSocket-Accept"
        ),
    }
}

/// Parse a CLOSE frame payload per RFC 6455 §5.5.1 and §7.4.
///
/// Returns Ok((code, reason)) for well-formed payloads. Returns Err with a
/// human-readable message when the payload is malformed: reserved or
/// out-of-range close code, or non-UTF-8 reason bytes. Callers translate the
/// Err into a WsMessageError::ProtocolViolation, which routes through the
/// driver as a terminal protocol violation.
///
/// A zero-byte payload is valid (no code, empty reason). A 1-byte payload is
/// already rejected upstream by validate_control_frame_header, but is
/// rejected here defensively for callers that bypass that check.
pub(super) fn parse_ws_close_payload(payload: &[u8]) -> Result<(Option<u16>, String), String> {
    if payload.is_empty() {
        return Ok((None, String::new()));
    }
    if payload.len() < 2 {
        return Err(
            "WebSocket close frame payload length must be 0 or at least 2 bytes".to_string(),
        );
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    if !is_valid_wire_ws_close_code(code) {
        return Err(format!(
            "WebSocket close frame uses reserved or out-of-range close code: {code}"
        ));
    }
    let reason = std::str::from_utf8(&payload[2..])
        .map_err(|_| "WebSocket close frame reason is not valid UTF-8".to_string())?;
    Ok((Some(code), reason.to_string()))
}

// Codes 1004, 1005, 1006, 1015 are reserved sentinels that must not appear on
// the wire. 1016–2999 are reserved for future protocol-level extensions.
// 3000–3999 are framework-registered; 4000–4999 are private-use.
fn is_valid_wire_ws_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

// ---------- QWP response decoding ----------

/// Parse a QWP/WebSocket response and return the sequence so callers can
/// dispatch the result to the matching in-flight request.
pub(super) struct PipelinedError {
    pub(super) sequence: u64,
    pub(super) status: u8,
    pub(super) message: String,
    pub(super) err: crate::Error,
}

pub(super) enum PipelinedResponse {
    Ok { sequence: u64 },
    DurableAck { local: bool },
    Error(PipelinedError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipelinedTableEntryKind {
    Ok,
    DurableAck,
}

pub(super) fn parse_pipelined_response(payload: &[u8]) -> crate::Result<PipelinedResponse> {
    parse_pipelined_response_with_table_handler(payload, None)
}

type PipelinedTableEntryHandler<'a> =
    &'a mut dyn FnMut(PipelinedTableEntryKind, &str, i64) -> crate::Result<()>;

pub(super) fn parse_pipelined_response_with_table_handler(
    payload: &[u8],
    on_table_entry: Option<PipelinedTableEntryHandler<'_>>,
) -> crate::Result<PipelinedResponse> {
    if payload.is_empty() {
        return Err(error::fmt!(SocketError, "Empty QWP response frame"));
    }
    let status = payload[0];
    match status {
        WS_STATUS_OK => {
            if payload.len() < 1 + 8 + 2 {
                return Err(error::fmt!(SocketError, "QWP OK response truncated"));
            }
            let seq = u64::from_le_bytes(payload[1..9].try_into().unwrap());
            handle_table_seq_txn_entries(
                payload,
                9,
                "QWP OK response",
                PipelinedTableEntryKind::Ok,
                on_table_entry,
            )?;
            Ok(PipelinedResponse::Ok { sequence: seq })
        }
        WS_STATUS_DURABLE_ACK | WS_STATUS_LOCAL_DURABLE_ACK => {
            let local = status == WS_STATUS_LOCAL_DURABLE_ACK;
            let context = if local {
                "QWP local durable ACK response"
            } else {
                "QWP durable ACK response"
            };
            handle_table_seq_txn_entries(
                payload,
                1,
                context,
                PipelinedTableEntryKind::DurableAck,
                on_table_entry,
            )?;
            Ok(PipelinedResponse::DurableAck { local })
        }
        _ => {
            let (sequence, msg) = parse_error_body(payload)?;
            let err = map_error_status(status, &msg);
            Ok(PipelinedResponse::Error(PipelinedError {
                sequence,
                status,
                message: msg,
                err,
            }))
        }
    }
}

fn handle_table_seq_txn_entries(
    payload: &[u8],
    table_count_offset: usize,
    context: &str,
    kind: PipelinedTableEntryKind,
    on_entry: Option<PipelinedTableEntryHandler<'_>>,
) -> crate::Result<()> {
    validate_table_seq_txn_entries(payload, table_count_offset, context)?;
    if let Some(on_entry) = on_entry {
        visit_table_seq_txn_entries(
            payload,
            table_count_offset,
            context,
            &mut |table, seq_txn| on_entry(kind, table, seq_txn),
        )?;
    }
    Ok(())
}

fn validate_table_seq_txn_entries(
    payload: &[u8],
    table_count_offset: usize,
    context: &str,
) -> crate::Result<()> {
    visit_table_seq_txn_entries(payload, table_count_offset, context, &mut |_, _| Ok(()))
}

fn visit_table_seq_txn_entries(
    payload: &[u8],
    table_count_offset: usize,
    context: &str,
    on_entry: &mut impl FnMut(&str, i64) -> crate::Result<()>,
) -> crate::Result<()> {
    let table_count_end = table_count_offset
        .checked_add(2)
        .ok_or_else(|| error::fmt!(SocketError, "{context} table count offset overflow"))?;
    if payload.len() < table_count_end {
        return Err(error::fmt!(SocketError, "{context} truncated"));
    }

    let table_count = u16::from_le_bytes(
        payload[table_count_offset..table_count_end]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut pos = table_count_end;
    for _ in 0..table_count {
        let name_len_end = pos
            .checked_add(2)
            .ok_or_else(|| error::fmt!(SocketError, "{context} table entry offset overflow"))?;
        if payload.len() < name_len_end {
            return Err(error::fmt!(SocketError, "{context} table entry truncated"));
        }
        let name_len = u16::from_le_bytes(payload[pos..name_len_end].try_into().unwrap()) as usize;
        pos = name_len_end;
        if name_len == 0 {
            return Err(error::fmt!(SocketError, "{context} table name is empty"));
        }

        let name_end = pos
            .checked_add(name_len)
            .ok_or_else(|| error::fmt!(SocketError, "{context} table name length overflow"))?;
        let seq_txn_end = name_end
            .checked_add(8)
            .ok_or_else(|| error::fmt!(SocketError, "{context} table entry length overflow"))?;
        if payload.len() < seq_txn_end {
            return Err(error::fmt!(SocketError, "{context} table entry truncated"));
        }

        let table = std::str::from_utf8(&payload[pos..name_end])
            .map_err(|_| error::fmt!(SocketError, "{context} table name is not UTF-8"))?;
        let seq_txn = i64::from_le_bytes(payload[name_end..seq_txn_end].try_into().unwrap());
        on_entry(table, seq_txn)?;
        pos = seq_txn_end;
    }

    if pos != payload.len() {
        return Err(error::fmt!(
            SocketError,
            "{context} has trailing bytes after table entries"
        ));
    }

    Ok(())
}

fn parse_error_body(payload: &[u8]) -> crate::Result<(u64, String)> {
    if payload.len() < 1 + 8 + 2 {
        return Err(error::fmt!(SocketError, "QWP error response truncated"));
    }
    let seq = u64::from_le_bytes(payload[1..9].try_into().unwrap());
    let msg_len = u16::from_le_bytes(payload[9..11].try_into().unwrap()) as usize;
    if msg_len > 1024 {
        return Err(error::fmt!(
            SocketError,
            "QWP error response message too long (declared {} bytes, max 1024)",
            msg_len
        ));
    }
    let msg_end = 11usize
        .checked_add(msg_len)
        .ok_or_else(|| error::fmt!(SocketError, "QWP error response message length overflow"))?;
    if payload.len() < msg_end {
        return Err(error::fmt!(
            SocketError,
            "QWP error response truncated (declared {} bytes)",
            msg_len
        ));
    }
    if payload.len() != msg_end {
        return Err(error::fmt!(
            SocketError,
            "QWP error response has trailing bytes after message"
        ));
    }
    let msg = std::str::from_utf8(&payload[11..msg_end])
        .map_err(|_| error::fmt!(SocketError, "QWP error message is not UTF-8"))?
        .to_string();
    Ok((seq, msg))
}

fn map_error_status(status: u8, msg: &str) -> crate::Error {
    match status {
        WS_STATUS_SCHEMA_MISMATCH => error::fmt!(InvalidApiCall, "QWP schema mismatch: {}", msg),
        WS_STATUS_PARSE_ERROR => error::fmt!(InvalidApiCall, "QWP parse error: {}", msg),
        WS_STATUS_INTERNAL_ERROR => {
            error::fmt!(ServerFlushError, "QWP server internal error: {}", msg)
        }
        WS_STATUS_SECURITY_ERROR => error::fmt!(AuthError, "QWP authorization failure: {}", msg),
        WS_STATUS_WRITE_ERROR => error::fmt!(ServerFlushError, "QWP write error: {}", msg),
        other => error::fmt!(
            ServerFlushError,
            "QWP error (status 0x{:02x}): {}",
            other,
            msg
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::ws::handshake::{Headers, HttpReject};

    #[test]
    fn qwp_extra_headers_includes_durable_ack_when_requested() {
        let extras = qwp_extra_headers(None, 1, None, DurableAckTiers::LegacyReplicated, None);
        assert!(
            extras
                .iter()
                .any(|(name, value)| *name == "X-QWP-Request-Durable-Ack" && value == "true"),
            "{:?}",
            extras
        );
    }

    #[test]
    fn qwp_extra_headers_encode_explicit_tiers_canonically() {
        for (tiers, expected) in [
            (DurableAckTiers::Local, "local"),
            (DurableAckTiers::Replicated, "replicated"),
            (DurableAckTiers::LocalAndReplicated, "local,replicated"),
        ] {
            let extras = qwp_extra_headers(None, 1, None, tiers, None);
            assert!(extras.iter().any(|(name, value)| {
                *name == "X-QWP-Request-Durable-Ack" && value == expected
            }));
        }
    }

    #[test]
    fn qwp_extra_headers_omits_durable_ack_by_default() {
        let extras = qwp_extra_headers(None, 1, None, DurableAckTiers::Off, None);
        assert!(
            !extras
                .iter()
                .any(|(name, _)| *name == "X-QWP-Request-Durable-Ack"),
            "{:?}",
            extras
        );
    }

    #[test]
    fn qwp_extra_headers_includes_authorization_when_provided() {
        let extras = qwp_extra_headers(
            Some("Basic dXNlcjpwYXNz"),
            1,
            None,
            DurableAckTiers::Off,
            None,
        );
        assert!(
            extras
                .iter()
                .any(|(name, value)| *name == "Authorization" && value == "Basic dXNlcjpwYXNz"),
            "{:?}",
            extras
        );
    }

    const OWNER: &str = "caf\u{e9} team";
    const OWNER_ENCODED: &str = "caf%C3%A9%20team";
    const NO_OWNED_BY_ECHO: &str = "<no X-QWP-Owned-By header>";

    #[test]
    fn encode_owned_by_keeps_unreserved_characters_and_percent_encodes_the_rest() {
        assert_eq!(encode_owned_by(OWNER), OWNER_ENCODED);
        // RFC 3986 unreserved characters stay as they are.
        assert_eq!(encode_owned_by("Team-A_1.x~"), "Team-A_1.x~");
        // Everything else is percent-encoded UTF-8 with upper-case hex digits,
        // '%' and '+' included.
        assert_eq!(
            encode_owned_by("a b+c%d/\u{e9}\u{8868}"),
            "a%20b%2Bc%25d%2F%C3%A9%E8%A1%A8"
        );
        // The server re-encodes the owner it echoes, so both sides must draw
        // the line at the same characters: the ends of the unreserved ranges
        // stay, the characters just outside them do not.
        assert_eq!(encode_owned_by("AZaz09"), "AZaz09");
        assert_eq!(encode_owned_by("@[`{/:"), "%40%5B%60%7B%2F%3A");
        assert_eq!(encode_owned_by("\u{7f}\u{80}"), "%7F%C2%80");
    }

    #[test]
    fn qwp_extra_headers_include_the_encoded_owner() {
        let extras = qwp_extra_headers(
            Some("Bearer t"),
            1,
            None,
            DurableAckTiers::Local,
            Some(OWNER),
        );
        let names: Vec<&str> = extras.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "X-QWP-Max-Version",
                "X-QWP-Request-Durable-Ack",
                "X-QWP-Owned-By",
                "Authorization"
            ]
        );
        assert!(
            extras
                .iter()
                .any(|(name, value)| *name == "X-QWP-Owned-By" && value == OWNER_ENCODED),
            "{extras:?}"
        );

        let extras = qwp_extra_headers(None, 1, None, DurableAckTiers::Off, None);
        assert!(
            !extras.iter().any(|(name, _)| *name == "X-QWP-Owned-By"),
            "{extras:?}"
        );
    }

    #[test]
    fn validate_owned_by_echo_accepts_the_canonical_echo() {
        let headers =
            Headers::from_pairs([("X-QWP-Version", "1"), ("x-qwp-owned-by", OWNER_ENCODED)]);
        validate_owned_by_echo(&headers, Some(OWNER), "h", "9000").unwrap();
        // Without an owner nothing is checked, whatever the server sent.
        validate_owned_by_echo(&Headers::default(), None, "h", "9000").unwrap();
        validate_owned_by_echo(&headers, None, "h", "9000").unwrap();
    }

    fn unconfirmed_owner_message(echo: &str) -> String {
        format!(
            "WebSocket upgrade failed: server did not confirm owned_by, it cannot set the owner \
             of auto-created tables and columns [host=h, port=9000, owned_by={OWNER}, \
             echoed={echo}]"
        )
    }

    #[test]
    fn validate_owned_by_echo_fails_without_the_echo() {
        // A server that predates the header ignores it and leaves the echo out.
        let headers = Headers::from_pairs([("X-QWP-Version", "1")]);
        let err = validate_owned_by_echo(&headers, Some(OWNER), "h", "9000").unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ProtocolVersionError);
        assert_eq!(err.msg(), unconfirmed_owner_message(NO_OWNED_BY_ECHO));
        assert_eq!(err.ws_http_status(), None);
        assert!(err.qwp_ws_role_reject().is_none());
    }

    #[test]
    fn validate_owned_by_echo_fails_on_another_owner() {
        for echo in [
            "other",
            // The raw name, or lower-case hex digits, is not the canonical
            // encoding the server echoes an owner it accepted in.
            OWNER,
            "caf%c3%a9%20team",
            "",
        ] {
            let headers = Headers::from_pairs([("X-QWP-Owned-By", echo)]);
            let err = validate_owned_by_echo(&headers, Some(OWNER), "h", "9000").unwrap_err();
            assert_eq!(
                err.code(),
                crate::ErrorCode::ProtocolVersionError,
                "{echo:?}"
            );
            assert_eq!(err.msg(), unconfirmed_owner_message(echo), "{echo:?}");
        }
        // A repeated header confirms no single owner, even when it repeats the
        // right one.
        let headers = Headers::from_pairs([
            ("X-QWP-Owned-By", OWNER_ENCODED),
            ("X-QWP-Owned-By", OWNER_ENCODED),
        ]);
        let err = validate_owned_by_echo(&headers, Some(OWNER), "h", "9000").unwrap_err();
        assert_eq!(
            err.msg(),
            unconfirmed_owner_message(&format!("{OWNER_ENCODED}, {OWNER_ENCODED}"))
        );
    }

    #[test]
    fn validate_owned_by_echo_sanitizes_the_echo_it_reports() {
        let headers = Headers::from_pairs([("X-QWP-Owned-By", "ev\u{7}il\u{202e}")]);
        let err = validate_owned_by_echo(&headers, Some(OWNER), "h", "9000").unwrap_err();
        assert_eq!(err.msg(), unconfirmed_owner_message("evil"));
    }

    fn rejected_upgrade(status: u16, headers: &[(&str, &str)], body: &[u8]) -> crate::Error {
        classify_qwp_handshake_reject(
            HttpReject {
                status,
                headers: Headers::from_pairs(headers.iter().copied()),
                body: body.to_vec(),
            },
            None,
        )
    }

    /// A rejection whose body is the plain-text `reason`, described by its own
    /// headers.
    fn reject_with_reason(status: u16, reason: &str) -> HttpReject {
        let length = reason.len().to_string();
        HttpReject {
            status,
            headers: Headers::from_pairs([
                ("Content-Type", "text/plain"),
                ("Content-Length", length.as_str()),
            ]),
            body: reason.as_bytes().to_vec(),
        }
    }

    fn rejected_upgrade_with_reason(status: u16, reason: &str) -> crate::Error {
        classify_qwp_handshake_reject(reject_with_reason(status, reason), None)
    }

    #[test]
    fn classify_qwp_handshake_reject_names_the_reason_of_a_refused_owner() {
        // The server refuses an owner the principal may not name with a 403
        // and the reason, which tells it apart from a rejected credential.
        let err = rejected_upgrade_with_reason(403, "owned_by refused: bob is not in group team");
        assert_eq!(err.code(), crate::ErrorCode::AuthError);
        assert_eq!(err.ws_http_status(), Some(403));
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 403 \
             [reason=owned_by refused: bob is not in group team]"
        );

        // A malformed owner is answered with 400.
        let err = rejected_upgrade_with_reason(
            400,
            "Invalid X-QWP-Owned-By (must be a non-empty, percent-encoded UTF-8 name)",
        );
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert_eq!(err.ws_http_status(), Some(400));
        assert_eq!(
            err.msg(),
            "WebSocket upgrade failed: HTTP status 400 [reason=Invalid X-QWP-Owned-By \
             (must be a non-empty, percent-encoded UTF-8 name)]"
        );
    }

    #[test]
    fn classify_qwp_handshake_reject_names_the_reason_after_the_bearer_error() {
        let err = rejected_upgrade(
            401,
            &[
                ("WWW-Authenticate", "Bearer error=\"invalid_token\""),
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", "13"),
            ],
            b"token expired",
        );
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 401 \
             [error=invalid_token] [reason=token expired]"
        );
        assert!(err.upgrade_401_allows_token_refresh());
    }

    /// The headers of a rejected upgrade, and the body that follows them.
    type RejectResponse = (&'static [(&'static str, &'static str)], &'static [u8]);

    #[test]
    fn classify_qwp_handshake_reject_reads_only_a_whole_plain_text_body() {
        let cases: [RejectResponse; 10] = [
            // No body at all.
            (&[("Content-Length", "0")], b""),
            // Another content type, or none.
            (
                &[("Content-Type", "text/html"), ("Content-Length", "8")],
                b"<p>x</p>",
            ),
            (
                &[
                    ("Content-Type", "text/plain-custom"),
                    ("Content-Length", "8"),
                ],
                b"refused!",
            ),
            (&[("Content-Length", "8")], b"refused!"),
            // No usable Content-Length.
            (&[("Content-Type", "text/plain")], b"refused!"),
            (
                &[("Content-Type", "text/plain"), ("Content-Length", "x")],
                b"refused!",
            ),
            (
                &[("Content-Type", "text/plain"), ("Content-Length", "-1")],
                b"refused!",
            ),
            // A body cut short of its Content-Length.
            (
                &[("Content-Type", "text/plain"), ("Content-Length", "9")],
                b"refused!",
            ),
            // Nothing to display.
            (
                &[("Content-Type", "text/plain"), ("Content-Length", "5")],
                b" \r\n\t ",
            ),
            (
                &[("Content-Type", "text/plain"), ("Content-Length", "2")],
                b"\x07\x1b",
            ),
        ];
        for (headers, body) in cases {
            let err = rejected_upgrade(403, headers, body);
            assert_eq!(
                err.msg(),
                "WebSocket upgrade authentication failed: HTTP status 403",
                "{headers:?}"
            );
        }
        // Bytes past the Content-Length are not part of the reason.
        let err = rejected_upgrade(
            503,
            &[
                ("Content-Type", "TEXT/PLAIN \t; charset=UTF-8"),
                ("Content-Length", "4"),
            ],
            b"busyHTTP/1.1",
        );
        assert_eq!(
            err.msg(),
            "WebSocket upgrade failed: HTTP status 503 [reason=busy]"
        );
    }

    #[test]
    fn classify_qwp_handshake_reject_sanitizes_and_caps_the_reason() {
        // Whatever answers the upgrade, a proxy included, writes the reason,
        // so it reaches errors and logs only as display-safe text.
        let err = rejected_upgrade_with_reason(
            403,
            "owned_by refused:\r\n\u{7}bob\u{202e} is\u{200b} not in group caf\u{e9}",
        );
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 403 \
             [reason=owned_by refused:bob is not in group caf\u{e9}]"
        );

        let long = "x".repeat(5000);
        let err = rejected_upgrade_with_reason(400, &long);
        assert_eq!(
            err.msg(),
            format!(
                "WebSocket upgrade failed: HTTP status 400 [reason={}...]",
                "x".repeat(253)
            )
        );
    }

    #[test]
    fn classify_qwp_handshake_reject_cuts_a_long_reason_on_a_char_boundary() {
        // Byte 4096 of each body falls inside a character: a two-byte \u{e9}, or
        // the three-byte U+FFFD that replaces an invalid byte. Cutting there
        // must not panic, which through the C API would abort the host.
        let prefix = "x".repeat(MAX_REJECT_REASON_BYTES - 1);
        let tails: [&[u8]; 2] = ["\u{e9} tail".as_bytes(), b"\xff tail"];
        for tail in tails {
            let body = [prefix.as_bytes(), tail].concat();
            let length = body.len().to_string();
            let err = rejected_upgrade(
                403,
                &[
                    ("Content-Type", "text/plain"),
                    ("Content-Length", length.as_str()),
                ],
                &body,
            );
            assert_eq!(
                err.msg(),
                format!(
                    "WebSocket upgrade authentication failed: HTTP status 403 [reason={}...]",
                    "x".repeat(253)
                ),
                "{tail:?}"
            );
        }
    }

    /// A token long enough to tell apart from the text around it.
    const TOKEN: &str = "sentinel-secret-token";

    #[test]
    fn classify_qwp_handshake_reject_redacts_the_credential_from_the_reason() {
        // A server or a proxy may echo the request in its rejection, the
        // credential included, whatever the status.
        let bearer = format!("Bearer {TOKEN}");
        let reason = format!("token {TOKEN} refused [Authorization: {bearer}]");
        let redacted =
            "token [redacted credential] refused [Authorization: Bearer [redacted credential]]";
        for (status, message) in [
            (
                401,
                "WebSocket upgrade authentication failed: HTTP status 401",
            ),
            (
                403,
                "WebSocket upgrade authentication failed: HTTP status 403",
            ),
            (400, "WebSocket upgrade failed: HTTP status 400"),
        ] {
            let err =
                classify_qwp_handshake_reject(reject_with_reason(status, &reason), Some(&bearer));
            assert_eq!(err.msg(), format!("{message} [reason={redacted}]"));
        }

        // The encoded pair of Basic authentication, too.
        let err = classify_qwp_handshake_reject(
            reject_with_reason(403, "refused [Authorization: Basic dXNlcjpwYXNz]"),
            Some("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 403 \
             [reason=refused [Authorization: Basic [redacted credential]]]"
        );

        // A reason without the credential is kept whole.
        let err = classify_qwp_handshake_reject(
            reject_with_reason(403, "owned_by refused: bob is not in group team"),
            Some(&bearer),
        );
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 403 \
             [reason=owned_by refused: bob is not in group team]"
        );
    }

    #[test]
    fn classify_qwp_handshake_reject_redacts_the_credential_before_capping_the_reason() {
        // Either cap would cut the token after its first 8 characters,
        // "sentinel", and keep them: the 256 characters displayed, and the
        // 4096 bytes of the body read for the reason, shown here because
        // nothing before the token is displayable.
        let bearer = format!("Bearer {TOKEN}");
        for padding in ["x".repeat(245), "\u{7}".repeat(4088)] {
            let err = classify_qwp_handshake_reject(
                reject_with_reason(401, &format!("{padding}{TOKEN}")),
                Some(&bearer),
            );
            assert!(err.msg().contains("[reason="), "{}", err.msg());
            assert!(!err.msg().contains("sentinel"), "{}", err.msg());
        }
    }

    #[test]
    fn classify_qwp_handshake_reject_keeps_the_role_reject_message() {
        let err = rejected_upgrade(
            421,
            &[
                ("X-QuestDB-Role", "REPLICA"),
                ("Content-Type", "text/plain"),
                ("Content-Length", "7"),
            ],
            b"replica",
        );
        assert_eq!(err.code(), crate::ErrorCode::RoleMismatch);
        assert_eq!(err.msg(), "QWP/WebSocket upgrade rejected by role=REPLICA");
    }

    #[test]
    fn validate_qwp_handshake_headers_negotiates_version() {
        let headers = Headers::from_pairs([("X-QWP-Version", "1")]);
        assert_eq!(
            validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off)
                .unwrap()
                .version,
            1
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_rejects_version_above_max() {
        let headers = Headers::from_pairs([("X-QWP-Version", "2")]);
        let err = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("unsupported X-QWP-Version"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_rejects_zero_version() {
        let headers = Headers::from_pairs([("X-QWP-Version", "0")]);
        let err = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("invalid X-QWP-Version"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_rejects_invalid_version_string() {
        let headers = Headers::from_pairs([("X-QWP-Version", "not-a-version")]);
        let err = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("invalid X-QWP-Version"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_defaults_to_v1_when_missing() {
        let headers = Headers::default();
        assert_eq!(
            validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off)
                .unwrap()
                .version,
            1
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_requires_durable_ack_echo_when_requested() {
        let headers = Headers::from_pairs([("X-QWP-Version", "1")]);
        let err = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::LegacyReplicated)
            .unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ProtocolVersionError);
        assert_eq!(
            err.msg(),
            "WebSocket upgrade failed: server did not enable durable ACK \
             [requested=on, echoed=<no X-QWP-Durable-Ack header>]"
        );

        let headers =
            Headers::from_pairs([("X-QWP-Version", "1"), ("X-QWP-Durable-Ack", "enabled")]);
        assert_eq!(
            validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::LegacyReplicated)
                .unwrap()
                .version,
            1
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_requires_exact_tier_grant() {
        let granted = Headers::from_pairs([
            ("X-QWP-Version", "1"),
            ("X-QWP-Durable-Ack", "local,replicated"),
        ]);
        validate_qwp_handshake_headers(&granted, 1, DurableAckTiers::LocalAndReplicated).unwrap();

        for value in [None, Some("local"), Some("replicated"), Some("enabled")] {
            let headers = match value {
                Some(value) => {
                    Headers::from_pairs([("X-QWP-Version", "1"), ("X-QWP-Durable-Ack", value)])
                }
                None => Headers::from_pairs([("X-QWP-Version", "1")]),
            };
            assert!(
                validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::LocalAndReplicated)
                    .is_err(),
                "partial/missing grant {value:?} must fail"
            );
        }

        let partial =
            Headers::from_pairs([("X-QWP-Version", "1"), ("X-QWP-Durable-Ack", " local ")]);
        let err = validate_qwp_handshake_headers(&partial, 1, DurableAckTiers::LocalAndReplicated)
            .unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ProtocolVersionError);
        assert_eq!(
            err.msg(),
            "WebSocket upgrade failed: server did not enable durable ACK \
             [requested=local,replicated, echoed=local]"
        );
    }

    #[test]
    fn validate_qwp_handshake_headers_allows_missing_durable_ack_by_default() {
        let headers = Headers::from_pairs([("X-QWP-Version", "1")]);
        assert_eq!(
            validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off)
                .unwrap()
                .version,
            1
        );
    }

    #[test]
    fn extract_server_max_batch_size_absent_returns_zero() {
        let headers = Headers::from_pairs([("X-QWP-Version", "1")]);
        let result = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap();
        assert_eq!(result.server_max_batch_size, 0);
    }

    #[test]
    fn extract_server_max_batch_size_parses_valid_value() {
        let headers =
            Headers::from_pairs([("X-QWP-Version", "1"), ("X-QWP-Max-Batch-Size", "16777202")]);
        let result = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap();
        assert_eq!(result.server_max_batch_size, 16_777_202);
    }

    #[test]
    fn extract_server_max_batch_size_malformed_returns_zero() {
        let headers = Headers::from_pairs([
            ("X-QWP-Version", "1"),
            ("X-QWP-Max-Batch-Size", "not-a-number"),
        ]);
        let result = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap();
        assert_eq!(result.server_max_batch_size, 0);
    }

    #[test]
    fn extract_server_max_batch_size_negative_returns_zero() {
        let headers =
            Headers::from_pairs([("X-QWP-Version", "1"), ("X-QWP-Max-Batch-Size", "-100")]);
        let result = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap();
        assert_eq!(result.server_max_batch_size, 0);
    }

    #[test]
    fn extract_server_max_batch_size_trims_whitespace() {
        let headers = Headers::from_pairs([
            ("X-QWP-Version", "1"),
            ("X-QWP-Max-Batch-Size", " 2097138 "),
        ]);
        let result = validate_qwp_handshake_headers(&headers, 1, DurableAckTiers::Off).unwrap();
        assert_eq!(result.server_max_batch_size, 2_097_138);
    }

    #[test]
    fn classify_qwp_handshake_reject_extracts_role_with_zone_hint_for_421() {
        let reject = HttpReject {
            status: 421,
            headers: Headers::from_pairs([
                ("X-QuestDB-Role", "PRIMARY_CATCHUP"),
                ("X-QuestDB-Zone", "az-a"),
            ]),
            body: vec![],
        };
        let err = classify_qwp_handshake_reject(reject, None);
        assert_eq!(err.code(), crate::ErrorCode::RoleMismatch);
        assert!(err.msg().contains("role=PRIMARY_CATCHUP"));
        assert!(err.msg().contains("zone=az-a"));
        let role_reject = err.qwp_ws_role_reject().unwrap();
        assert_eq!(role_reject.role, "PRIMARY_CATCHUP");
        assert_eq!(role_reject.zone.as_deref(), Some("az-a"));
        assert!(role_reject.is_transient());
    }

    #[test]
    fn classify_qwp_handshake_reject_extracts_role_without_zone_for_421() {
        let reject = HttpReject {
            status: 421,
            headers: Headers::from_pairs([("X-QuestDB-Role", "PRIMARY_CATCHUP")]),
            body: vec![],
        };
        let err = classify_qwp_handshake_reject(reject, None);
        assert_eq!(err.code(), crate::ErrorCode::RoleMismatch);
        assert!(err.msg().contains("role=PRIMARY_CATCHUP"));
        assert!(!err.msg().contains("zone="));
        let role_reject = err.qwp_ws_role_reject().unwrap();
        assert_eq!(role_reject.role, "PRIMARY_CATCHUP");
        assert!(role_reject.zone.is_none());
    }

    #[test]
    fn classify_qwp_handshake_reject_returns_auth_error_for_401_403() {
        for status in [401u16, 403u16] {
            let reject = HttpReject {
                status,
                headers: Headers::default(),
                body: vec![],
            };
            let err = classify_qwp_handshake_reject(reject, None);
            assert_eq!(err.code(), crate::ErrorCode::AuthError);
            assert_eq!(err.ws_http_status(), Some(status));
            assert!(
                err.msg().contains(&format!("HTTP status {status}")),
                "got: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn classify_qwp_handshake_reject_returns_socket_error_for_other_status() {
        // 421 without an X-QuestDB-Role hint must NOT be classified as a
        // role reject; it falls through to the generic socket-error path.
        for status in [421u16, 500u16, 503u16] {
            let reject = HttpReject {
                status,
                headers: Headers::default(),
                body: vec![],
            };
            let err = classify_qwp_handshake_reject(reject, None);
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert_eq!(err.ws_http_status(), Some(status));
            assert!(err.qwp_ws_role_reject().is_none());
            assert!(
                err.msg().contains(&format!("HTTP status {status}")),
                "got: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn frame_short_payload_round_trip() {
        let mut out = Vec::new();
        let mask = [0x12, 0x34, 0x56, 0x78];
        let payload = b"hello";
        write_frame_to_buf(&mut out, Opcode::Binary, payload, mask);
        assert_eq!(out[0], 0x82); // FIN | binary
        assert_eq!(out[1] & 0x80, 0x80);
        assert_eq!(out[1] & 0x7F, 5);
        let mut decoded = vec![0u8; payload.len()];
        for (i, b) in out[6..].iter().enumerate() {
            decoded[i] = b ^ mask[i & 3];
        }
        assert_eq!(decoded, payload);
    }

    #[test]
    fn frame_extended_lengths() {
        let mut out = Vec::new();
        let mask = [0; 4];
        write_frame_to_buf(&mut out, Opcode::Binary, &[0u8; 200], mask);
        assert_eq!(out[1] & 0x7F, 126);

        let mut out = Vec::new();
        let big = vec![0u8; 70_000];
        write_frame_to_buf(&mut out, Opcode::Binary, &big, mask);
        assert_eq!(out[1] & 0x7F, 127);
    }

    #[test]
    fn ok_response_requires_table_count() {
        let mut payload = vec![WS_STATUS_OK];
        payload.extend_from_slice(&7u64.to_le_bytes());

        assert!(parse_pipelined_response(&payload).is_err());
    }

    #[test]
    fn ok_response_parses_table_entries() {
        let mut payload = vec![WS_STATUS_OK];
        payload.extend_from_slice(&7u64.to_le_bytes());
        append_table_entries(&mut payload, &[("table_a", 42), ("table_b", -7)]);

        let mut table_seq_txns = Vec::new();
        let mut handler = |kind, table: &str, seq_txn| {
            table_seq_txns.push((kind, table.to_string(), seq_txn));
            Ok(())
        };
        match parse_pipelined_response_with_table_handler(&payload, Some(&mut handler)).unwrap() {
            PipelinedResponse::Ok { sequence } => {
                assert_eq!(sequence, 7);
                assert_eq!(
                    table_seq_txns,
                    vec![
                        (PipelinedTableEntryKind::Ok, "table_a".to_string(), 42),
                        (PipelinedTableEntryKind::Ok, "table_b".to_string(), -7),
                    ]
                );
            }
            _ => panic!("expected OK response"),
        }
    }

    #[test]
    fn non_durable_ok_response_validates_without_returning_table_entries() {
        let mut payload = vec![WS_STATUS_OK];
        payload.extend_from_slice(&7u64.to_le_bytes());
        append_table_entries(&mut payload, &[("table_a", 42), ("table_b", -7)]);

        match parse_pipelined_response(&payload).unwrap() {
            PipelinedResponse::Ok { sequence } => assert_eq!(sequence, 7),
            _ => panic!("expected OK response"),
        }
    }

    #[test]
    fn durable_ack_response_requires_table_count() {
        assert!(parse_pipelined_response(&[WS_STATUS_DURABLE_ACK]).is_err());
    }

    #[test]
    fn durable_ack_response_parses_table_entries() {
        let mut payload = vec![WS_STATUS_DURABLE_ACK];
        append_table_entries(&mut payload, &[("wal_table", 123)]);

        let mut table_seq_txns = Vec::new();
        let mut handler = |kind, table: &str, seq_txn| {
            table_seq_txns.push((kind, table.to_string(), seq_txn));
            Ok(())
        };
        match parse_pipelined_response_with_table_handler(&payload, Some(&mut handler)).unwrap() {
            PipelinedResponse::DurableAck { local: false } => {
                assert_eq!(
                    table_seq_txns,
                    vec![(
                        PipelinedTableEntryKind::DurableAck,
                        "wal_table".to_string(),
                        123
                    )]
                );
            }
            _ => panic!("expected durable ACK response"),
        }
    }

    #[test]
    fn local_durable_ack_response_uses_durable_payload_layout() {
        let mut payload = vec![WS_STATUS_LOCAL_DURABLE_ACK];
        append_table_entries(&mut payload, &[("wal_table", 321)]);

        let mut table_seq_txns = Vec::new();
        let mut handler = |kind, table: &str, seq_txn| {
            table_seq_txns.push((kind, table.to_string(), seq_txn));
            Ok(())
        };
        assert!(matches!(
            parse_pipelined_response_with_table_handler(&payload, Some(&mut handler)).unwrap(),
            PipelinedResponse::DurableAck { local: true }
        ));
        assert_eq!(
            table_seq_txns,
            vec![(
                PipelinedTableEntryKind::DurableAck,
                "wal_table".to_string(),
                321
            )]
        );
        assert!(parse_pipelined_response(&[WS_STATUS_LOCAL_DURABLE_ACK]).is_err());
    }

    #[test]
    fn table_entries_reject_trailing_bytes() {
        let mut payload = vec![WS_STATUS_DURABLE_ACK];
        append_table_entries(&mut payload, &[]);
        payload.push(0);

        assert!(parse_pipelined_response(&payload).is_err());
    }

    #[test]
    fn table_entry_handler_is_not_called_for_structurally_invalid_payload() {
        let mut payload = vec![WS_STATUS_DURABLE_ACK];
        append_table_entries(&mut payload, &[("wal_table", 123)]);
        payload.push(0);

        let mut calls = 0;
        let mut handler = |_, _: &str, _| {
            calls += 1;
            Ok(())
        };
        assert!(parse_pipelined_response_with_table_handler(&payload, Some(&mut handler)).is_err());
        assert_eq!(calls, 0);
    }

    #[test]
    fn table_entries_reject_non_utf8_names() {
        let mut payload = vec![WS_STATUS_DURABLE_ACK];
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.push(0xff);
        payload.extend_from_slice(&1i64.to_le_bytes());

        assert!(parse_pipelined_response(&payload).is_err());
    }

    #[test]
    fn table_entries_reject_empty_names() {
        let mut payload = vec![WS_STATUS_DURABLE_ACK];
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&1i64.to_le_bytes());

        assert!(parse_pipelined_response(&payload).is_err());
    }

    #[test]
    fn error_response_rejects_messages_over_1024_bytes() {
        let mut payload = vec![WS_STATUS_INTERNAL_ERROR];
        payload.extend_from_slice(&7u64.to_le_bytes());
        payload.extend_from_slice(&1025u16.to_le_bytes());
        payload.extend(std::iter::repeat_n(b'x', 1025));

        assert!(parse_pipelined_response(&payload).is_err());
    }

    #[test]
    fn error_response_accepts_1024_byte_message() {
        let mut payload = vec![WS_STATUS_INTERNAL_ERROR];
        payload.extend_from_slice(&7u64.to_le_bytes());
        payload.extend_from_slice(&1024u16.to_le_bytes());
        payload.extend(std::iter::repeat_n(b'x', 1024));

        match parse_pipelined_response(&payload).unwrap() {
            PipelinedResponse::Error(error) => {
                assert_eq!(error.sequence, 7);
                assert_eq!(error.message.len(), 1024);
            }
            _ => panic!("expected error response"),
        }
    }

    #[test]
    fn error_response_rejects_trailing_bytes() {
        let mut payload = vec![WS_STATUS_INTERNAL_ERROR];
        payload.extend_from_slice(&7u64.to_le_bytes());
        payload.extend_from_slice(&3u16.to_le_bytes());
        payload.extend_from_slice(b"bad");
        payload.push(0);

        assert!(parse_pipelined_response(&payload).is_err());
    }

    fn append_table_entries(payload: &mut Vec<u8>, entries: &[(&str, i64)]) {
        payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (table, seq_txn) in entries {
            payload.extend_from_slice(&(table.len() as u16).to_le_bytes());
            payload.extend_from_slice(table.as_bytes());
            payload.extend_from_slice(&seq_txn.to_le_bytes());
        }
    }
}
