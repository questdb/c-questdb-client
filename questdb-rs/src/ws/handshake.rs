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

//! RFC 6455 §4 client-side handshake over a caller-provided `Read + Write`
//! stream.
//!
//! Builds an HTTP/1.1 GET with the WS Upgrade headers (Sec-WebSocket-Key
//! / Version / Upgrade / Connection / Host), writes it as raw ASCII,
//! reads back the response with a bounded prefix scan (defends against
//! slow-loris / malicious servers that dribble headers forever), then
//! validates the response: status MUST be 101, `Upgrade` MUST contain
//! `websocket`, `Connection` MUST contain `Upgrade`, and
//! `Sec-WebSocket-Accept` MUST equal `base64(SHA1(client_key +
//! WS_MAGIC_GUID))` (see [`super::crypto`]).
//!
//! Non-101 responses are surfaced as `HttpStatus { status, headers,
//! body }` so the caller can preserve any transport-specific
//! diagnostics (the egress reader uses this for 421 role-mismatch
//! failover; the ingress sender uses it for `X-QuestDB-Role`
//! classification).

use std::io::{self, Read, Write};
#[cfg(feature = "_discovery")]
use std::time::Instant;

use super::crypto::{b64_encode, compute_accept};
use super::mask::MaskKeySource;
#[cfg(feature = "_discovery")]
use crate::discovery::{
    validate_outbound_http_header, validate_outbound_http_host, validate_outbound_http_path,
};

/// Cap on the bytes we read while looking for `\r\n\r\n`. Slow-loris
/// defence: a server that dribbles a single byte at a time would
/// otherwise hold the upgrade socket open until our read timeout fires
/// — and on a fresh TCP connection we typically don't have a read
/// timeout set yet, so without this cap a hostile peer could stall
/// the calling thread indefinitely. 32 KiB is generous for any real
/// HTTP response (we've never seen one exceed ~2 KiB) but small enough
/// that a hostile slow-trickle can't exhaust client memory before any
/// reasonable handshake timeout fires.
pub(crate) const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;

/// Maximum length of one header line. Matches Apache / nginx defaults
/// (8 KiB) so any header value the WebSocket server emits in practice
/// fits comfortably.
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Maximum error-body bytes buffered for a non-101 response.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Maximum chunk size read per iteration for strict error-body reads.
/// Keeps slowloris memory bounded to `<= 4 KiB` when fewer than 4 KiB arrive
/// before the monotonic deadline expires.
#[cfg(feature = "_discovery")]
const STRICT_ERROR_BODY_CHUNK_BYTES: usize = 4 * 1024;

/// One parsed HTTP response header. Stored as owned strings because
/// the response prefix is consumed via a moving cursor — the underlying
/// byte buffer doesn't outlive parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub name: String,
    pub value: String,
}

/// Trims RFC 9110 optional whitespace (OWS: SP / HTAB only, never Unicode whitespace).
#[allow(dead_code)]
fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Case-insensitive multi-value header collection. The handshake
/// validation logic and the upgrade-reject parser both reach for
/// `find_ci` and `header_has_token`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Headers(Vec<Header>);

impl Headers {
    /// Returns the parsed HTTP response headers in wire order, preserving
    /// original header-name casing and duplicate entries for strict validation.
    #[allow(dead_code)]
    pub(crate) fn as_slice(&self) -> &[Header] {
        &self.0
    }

    /// First value whose name matches `name` case-insensitively, trimmed.
    pub(crate) fn find_ci(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.trim())
    }

    /// Every value whose name matches `name` case-insensitively, trimmed and
    /// joined with `", "`, as a repeated field combines (RFC 9110 §5.3).
    /// `None` when there is no such header.
    pub(crate) fn join_all_ci(&self, name: &str) -> Option<String> {
        let mut values = self
            .0
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.trim());
        let first = values.next()?;
        Some(values.fold(first.to_string(), |mut joined, value| {
            joined.push_str(", ");
            joined.push_str(value);
            joined
        }))
    }

    /// Construct from an explicit list of `(name, value)` pairs.
    /// Convenience for tests that need to forge a `Headers` for the
    /// content-encoding / role-rejection validators.
    #[cfg(test)]
    pub(crate) fn from_pairs<I, S1, S2>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (S1, S2)>,
        S1: Into<String>,
        S2: Into<String>,
    {
        Self(
            pairs
                .into_iter()
                .map(|(name, value)| Header {
                    name: name.into(),
                    value: value.into(),
                })
                .collect(),
        )
    }

    /// Number of headers whose name matches `name` ASCII case-insensitively.
    #[allow(dead_code)]
    pub(crate) fn count_ci(&self, name: &str) -> usize {
        self.0
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .count()
    }

    /// Returns `Ok(None)` when `name` is absent, `Ok(Some(value))` when exactly
    /// one header matches `name` ASCII case-insensitively (trimmed of HTTP OWS),
    /// or `Err(count)` when `name` appears more than once.
    #[allow(dead_code)]
    pub(crate) fn find_unique_ci(&self, name: &str) -> std::result::Result<Option<&str>, usize> {
        let mut found: Option<&str> = None;
        let mut count: usize = 0;
        for h in &self.0 {
            if h.name.eq_ignore_ascii_case(name) {
                count += 1;
                if count == 1 {
                    found = Some(trim_http_ows(&h.value));
                }
            }
        }
        if count > 1 { Err(count) } else { Ok(found) }
    }

    /// True iff any header matching `name` ASCII case-insensitively contains
    /// `token` as a comma-separated HTTP-OWS-trimmed token (case-insensitive).
    #[allow(dead_code)]
    pub(crate) fn header_has_token_any(&self, name: &str, token: &str) -> bool {
        self.0
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .any(|h| {
                h.value
                    .split(',')
                    .any(|t| trim_http_ows(t).eq_ignore_ascii_case(token))
            })
    }

    /// True iff the value of `name` (case-insensitive) contains `token`
    /// as a comma-separated token (case-insensitive, whitespace-trimmed).
    /// Used to inspect comma-separated fields like `Connection: keep-alive,
    /// Upgrade`.
    pub(crate) fn header_has_token(&self, name: &str, token: &str) -> bool {
        match self.find_ci(name) {
            Some(value) => value
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token)),
            None => false,
        }
    }
}

/// Server response to a non-101 handshake (4xx, 5xx, or anything else).
/// Carries status, headers, and the raw body bytes the server sent
/// before closing or stalling. The caller decides how to surface this —
/// e.g., 421 carries `X-QuestDB-Role` for the role-mismatch failover
/// path; 401 / 403 surface as auth errors.
#[derive(Debug, Clone)]
pub(crate) struct HttpReject {
    pub status: u16,
    pub headers: Headers,
    /// Response body when `Content-Length` was honoured. The ingress sender
    /// reports a plain-text one as the reason of the rejection; the egress
    /// reader does not read it, so an egress-only build would warn.
    #[allow(dead_code)]
    pub body: Vec<u8>,
}

/// Successful 101 handshake outcome.
#[derive(Debug, Clone)]
pub(crate) struct Handshake {
    /// Validated server response headers — accessible for negotiated
    /// values (X-QWP-Version, X-QWP-Content-Encoding, etc.).
    pub headers: Headers,
    /// Bytes the server sent after the `\r\n\r\n` header terminator but
    /// before we drained the buffer. Typically empty (RFC 6455 servers
    /// don't send WS frames before the client's first frame), but we
    /// preserve any prefetched bytes so the caller can prepend them to
    /// its recv buffer.
    pub leftover: Vec<u8>,
}

/// Error path for [`upgrade`]. Callers convert each variant into their
/// transport's native error type.
#[derive(Debug)]
pub(crate) enum HandshakeError {
    /// IO failure during request write or response read.
    Io(std::io::Error),
    /// Response was malformed (bad status line, header too long,
    /// missing terminator, etc.) or the entropy source needed for the
    /// Sec-WebSocket-Key was unavailable.
    Protocol(String),
    /// Response was a well-formed non-101 — caller decides classification.
    HttpStatus(HttpReject),
    /// Sec-WebSocket-Accept check failed (server is not speaking WS or
    /// signed with the wrong key).
    BadAccept,
}

impl From<std::io::Error> for HandshakeError {
    fn from(e: std::io::Error) -> Self {
        HandshakeError::Io(e)
    }
}

/// Error path for [`upgrade_strict`].
#[cfg(feature = "_discovery")]
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum StrictHandshakeError {
    /// Outbound path, `Host`, or header failed validation before writing any byte.
    Config(crate::Error),
    /// Peer closed the connection with 0 bytes before any HTTP response byte arrived.
    PreResponseEof,
    /// I/O, deadline timeout, or abort failure during request write or response read.
    Io(io::Error),
    /// Malformed HTTP/1.1 framing, `3xx` redirect, invalid/forbidden/duplicate `101`
    /// header, bad `Sec-WebSocket-Accept`, conflicting `Content-Length`, or chunked
    /// error body.
    Protocol(String),
    /// Well-formed HTTP `400..=599` response with bounded incremental error body.
    HttpStatus(HttpReject),
}

#[cfg(feature = "_discovery")]
impl From<io::Error> for StrictHandshakeError {
    fn from(e: io::Error) -> Self {
        StrictHandshakeError::Io(e)
    }
}

/// Sends a validated strict HTTP/1.1 WebSocket upgrade request and parses the
/// response header block under `deadline`.
#[cfg(feature = "_discovery")]
fn send_strict_request_and_parse_response<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    deadline: Instant,
) -> std::result::Result<(ParsedResponse, Vec<u8>, String), StrictHandshakeError> {
    validate_outbound_http_path(path).map_err(StrictHandshakeError::Config)?;
    validate_outbound_http_host(host_header).map_err(StrictHandshakeError::Config)?;
    for &(name, value) in extra_headers {
        validate_outbound_http_header(name, value).map_err(StrictHandshakeError::Config)?;
    }

    if Instant::now() >= deadline {
        return Err(StrictHandshakeError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP upgrade deadline exceeded before request write",
        )));
    }

    let key = generate_client_key().map_err(|e| StrictHandshakeError::Protocol(e.0))?;
    let expected_accept = compute_accept(&key);

    let request = build_upgrade_request(path, host_header, &key, extra_headers)
        .map_err(StrictHandshakeError::Protocol)?;

    stream.write_all(&request)?;
    stream.flush()?;

    let (header_bytes, leftover) = read_response_prefix_strict(stream, deadline)?;
    let response = parse_response_strict(&header_bytes)
        .map_err(|reason| StrictHandshakeError::Protocol(reason.to_string()))?;

    Ok((response, leftover, expected_accept))
}

/// Validates RFC 6455 and strict HTTP/1.1 `101 Switching Protocols` invariants.
#[cfg(feature = "_discovery")]
fn validate_strict_101_response(
    response: ParsedResponse,
    leftover: Vec<u8>,
    expected_accept: &str,
) -> std::result::Result<Handshake, StrictHandshakeError> {
    // Reject any presence (including empty values) of forbidden 101 headers.
    for forbidden in [
        "Sec-WebSocket-Extensions",
        "Content-Length",
        "Transfer-Encoding",
    ] {
        if response.headers.count_ci(forbidden) > 0 {
            return Err(StrictHandshakeError::Protocol(format!(
                "forbidden header '{forbidden}' present on HTTP 101 response"
            )));
        }
    }

    // Require Upgrade token across one or more Connection headers.
    if !response
        .headers
        .header_has_token_any("Connection", "Upgrade")
    {
        return Err(StrictHandshakeError::Protocol(
            "missing/invalid Connection header on HTTP 101 response".into(),
        ));
    }

    // Require unique Upgrade: websocket (case-insensitive).
    let upgrade_val = response
        .headers
        .find_unique_ci("Upgrade")
        .map_err(|_| StrictHandshakeError::Protocol("duplicate Upgrade header on HTTP 101".into()))?
        .ok_or_else(|| {
            StrictHandshakeError::Protocol("missing Upgrade header on HTTP 101".into())
        })?;
    if !upgrade_val.eq_ignore_ascii_case("websocket") {
        return Err(StrictHandshakeError::Protocol(
            "invalid Upgrade header value on HTTP 101".into(),
        ));
    }

    // Require unique exact Sec-WebSocket-Accept.
    let accept = response
        .headers
        .find_unique_ci("Sec-WebSocket-Accept")
        .map_err(|_| {
            StrictHandshakeError::Protocol(
                "duplicate Sec-WebSocket-Accept header on HTTP 101".into(),
            )
        })?
        .ok_or_else(|| {
            StrictHandshakeError::Protocol("missing Sec-WebSocket-Accept header on HTTP 101".into())
        })?;
    if accept != expected_accept {
        return Err(StrictHandshakeError::Protocol(
            "Sec-WebSocket-Accept mismatch on HTTP 101".into(),
        ));
    }

    Ok(Handshake {
        headers: response.headers,
        leftover,
    })
}

/// Strict HTTP/1.1 WebSocket upgrade validator for coordinator discovery
/// handshakes.
///
/// Validates outbound `path`, `host_header`, and `extra_headers` before writing
/// any byte, enforces strict HTTP/1.1 `101` framing (rejecting `3xx`, bare CR/LF,
/// empty lines, invalid header names/control bytes, duplicate `Upgrade` or
/// `Sec-WebSocket-Accept`, and any `Sec-WebSocket-Extensions`, `Content-Length`,
/// or `Transfer-Encoding` on `101`), and reads `400..=599` error bodies
/// incrementally in `<= 4 KiB` chunks under `deadline`.
#[cfg(feature = "_discovery")]
#[allow(dead_code)]
pub(crate) fn upgrade_strict<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    deadline: Instant,
) -> std::result::Result<Handshake, StrictHandshakeError> {
    let (response, leftover, expected_accept) =
        send_strict_request_and_parse_response(stream, host_header, path, extra_headers, deadline)?;

    if (300..=399).contains(&response.status) {
        return Err(StrictHandshakeError::Protocol(format!(
            "HTTP redirect {} is not allowed during WebSocket upgrade",
            response.status
        )));
    }

    if (400..=599).contains(&response.status) {
        if response.headers.count_ci("Transfer-Encoding") > 0 {
            return Err(StrictHandshakeError::Protocol(
                "Transfer-Encoding on HTTP error response is not supported".into(),
            ));
        }
        let declared_len = parse_strict_content_length(&response.headers)
            .map_err(|reason| StrictHandshakeError::Protocol(reason.to_string()))?;
        let body = read_error_body_best_effort(stream, declared_len, leftover, deadline)?;
        return Err(StrictHandshakeError::HttpStatus(HttpReject {
            status: response.status,
            headers: response.headers,
            body,
        }));
    }

    if response.status != 101 {
        return Err(StrictHandshakeError::Protocol(format!(
            "unexpected HTTP status {} during WebSocket upgrade",
            response.status
        )));
    }

    validate_strict_101_response(response, leftover, &expected_accept)
}

/// Strict HTTP/1.1 WebSocket upgrade validator for managed `/api/v4/write`
/// data-plane handshakes.
///
/// Shares the exact outbound validation, strict HTTP/1.1 header parser, and
/// strict `101` header validator with [`upgrade_strict`], while preserving
/// HTTP status codes and headers via [`StrictHandshakeError::HttpStatus`] for
/// `3xx`, unexpected `1xx`/`2xx`, and chunked `4xx`/`5xx` responses (skipping
/// chunked body decoding). [`StrictHandshakeError::Protocol`] is reserved
/// strictly for HTTP framing violations and `101` header/accept failures.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)] // Used by managed QWP/WebSocket write connect in qwp_ws.rs.
pub(crate) fn upgrade_strict_managed_write<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    deadline: Instant,
) -> std::result::Result<Handshake, StrictHandshakeError> {
    let (response, leftover, expected_accept) =
        send_strict_request_and_parse_response(stream, host_header, path, extra_headers, deadline)?;

    if response.status != 101 {
        let body = if (400..=599).contains(&response.status)
            && response.headers.count_ci("Transfer-Encoding") == 0
        {
            match parse_strict_content_length(&response.headers) {
                Ok(Some(len)) => {
                    read_error_body_best_effort(stream, Some(len), leftover, deadline)?
                }
                Ok(None) | Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        return Err(StrictHandshakeError::HttpStatus(HttpReject {
            status: response.status,
            headers: response.headers,
            body,
        }));
    }

    validate_strict_101_response(response, leftover, &expected_accept)
}

/// Run the RFC 6455 §4 client handshake on `stream`.
///
/// `host_header` is the literal `Host:` value (e.g. `"example.com:9000"`
/// or `"[::1]:9000"`); the caller is responsible for picking the right
/// form for IPv6 literals.
/// `path` is the request-target (e.g. `"/read/v1"`).
/// `extra_headers` carries the transport-specific headers (X-QWP-*,
/// Authorization) the caller wants emitted between the mandatory WS
/// headers and the terminating CRLF.
///
/// On success, returns the validated [`Handshake`] including any
/// pre-fetched bytes after `\r\n\r\n`.
#[allow(dead_code)]
pub(crate) fn upgrade<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    extra_headers: &[(&'static str, String)],
) -> std::result::Result<Handshake, HandshakeError> {
    let borrowed: Vec<(&str, &str)> = extra_headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    upgrade_borrowed(stream, host_header, path, &borrowed)
}

pub(crate) fn upgrade_borrowed<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> std::result::Result<Handshake, HandshakeError> {
    // Generate 16 random bytes for Sec-WebSocket-Key. Reuses the
    // crypto provider that mask.rs seeds from — same entropy source,
    // same cfg-gating story.
    let key = generate_client_key().map_err(|e| HandshakeError::Protocol(e.0))?;
    let expected_accept = compute_accept(&key);

    let request = build_upgrade_request(path, host_header, &key, extra_headers)
        .map_err(HandshakeError::Protocol)?;

    // One write_all: the request fits in a single packet on every real
    // host (we cap the assembled bytes well under MTU * 16). A short
    // write here is the kernel telling us the peer just RST'd — that's
    // a transport failure, surface as `Io`.
    stream.write_all(&request)?;
    stream.flush()?;

    // Read response prefix until \r\n\r\n. Bounded read defends
    // against slow-loris servers; an honest 101 response is < 2 KiB.
    let (header_bytes, leftover) = read_response_prefix(stream)?;
    let response = parse_response(&header_bytes)
        .map_err(|reason| HandshakeError::Protocol(reason.to_string()))?;

    if response.status != 101 {
        let body = read_response_body(stream, &response.headers, leftover)?;
        return Err(HandshakeError::HttpStatus(HttpReject {
            status: response.status,
            headers: response.headers,
            body,
        }));
    }

    // Validate the three structural WS handshake invariants:
    //   1. Upgrade: must contain "websocket" (case-insensitive token).
    //   2. Connection: must contain "Upgrade" (case-insensitive token).
    //   3. Sec-WebSocket-Accept: must equal expected_accept exactly
    //      (base64 is case-sensitive — the bytes are the bytes).
    if !response.headers.header_has_token("Upgrade", "websocket") {
        return Err(HandshakeError::Protocol(
            "missing/invalid Upgrade header".into(),
        ));
    }
    if !response.headers.header_has_token("Connection", "Upgrade") {
        return Err(HandshakeError::Protocol(
            "missing/invalid Connection header".into(),
        ));
    }
    let accept = response
        .headers
        .find_ci("Sec-WebSocket-Accept")
        .ok_or_else(|| HandshakeError::Protocol("missing Sec-WebSocket-Accept".into()))?;
    if accept != expected_accept {
        return Err(HandshakeError::BadAccept);
    }

    Ok(Handshake {
        headers: response.headers,
        leftover,
    })
}

/// Sec-WebSocket-Key is "a randomly selected 16-byte value that has
/// been base64-encoded" (RFC §4.1). We pull 16 bytes from the OS
/// CSPRNG in a single fill, then base64-encode for the on-wire value.
/// The 16-byte raw form is never used after that.
fn generate_client_key() -> Result<String, super::mask::EntropyUnavailable> {
    // Reuse the entropy source of mask.rs, so the mask keys and the
    // Sec-WebSocket-Key draw from one place.
    let rng = MaskKeySource::new()?;
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)?;
    Ok(b64_encode(&bytes))
}

fn mandatory_upgrade_headers<'a>(
    host_header: &'a str,
    sec_key: &'a str,
) -> [(&'a str, &'a str); 5] {
    [
        ("Host", host_header),
        ("Connection", "Upgrade"),
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", sec_key),
    ]
}

fn encoded_header_len(name_len: usize, value_len: usize) -> Option<usize> {
    name_len
        .checked_add(b": ".len())?
        .checked_add(value_len)?
        .checked_add(b"\r\n".len())
}

/// Computes the exact serialized byte length of an HTTP/1.1 WebSocket upgrade
/// request, returning `None` on arithmetic overflow.
pub(crate) fn request_encoded_len(
    path: &str,
    host_header: &str,
    sec_key: &str,
    extra_headers: &[(&str, &str)],
) -> Option<usize> {
    let mut len = b"GET "
        .len()
        .checked_add(path.len())?
        .checked_add(b" HTTP/1.1\r\n".len())?;

    for (name, value) in mandatory_upgrade_headers(host_header, sec_key) {
        len = len.checked_add(encoded_header_len(name.len(), value.len())?)?;
    }

    for &(name, value) in extra_headers {
        len = len.checked_add(encoded_header_len(name.len(), value.len())?)?;
    }

    len.checked_add(b"\r\n".len())
}

/// Builds the serialized HTTP/1.1 WebSocket upgrade request into a single
/// exact-capacity `Zeroizing<Vec<u8>>` so `Authorization` bytes are never
/// copied into a freed buffer during `Vec` reallocation.
pub(crate) fn build_upgrade_request(
    path: &str,
    host_header: &str,
    sec_key: &str,
    extra_headers: &[(&str, &str)],
) -> std::result::Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let exact_len = request_encoded_len(path, host_header, sec_key, extra_headers)
        .ok_or_else(|| "handshake request length overflow".to_string())?;
    let mut request = zeroize::Zeroizing::new(Vec::new());
    request
        .try_reserve_exact(exact_len)
        .map_err(|e| format!("handshake request buffer allocation failed: {e}"))?;
    write_request_borrowed(&mut request, path, host_header, sec_key, extra_headers);
    Ok(request)
}

/// Construct the HTTP/1.1 GET request bytes. Header order matches the
/// existing tungstenite emit order (and the Java reference client) to
/// keep handshake captures interchangeable across implementations.
fn write_request_borrowed(
    out: &mut Vec<u8>,
    path: &str,
    host_header: &str,
    sec_key: &str,
    extra_headers: &[(&str, &str)],
) {
    out.extend_from_slice(b"GET ");
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    for (name, value) in mandatory_upgrade_headers(host_header, sec_key) {
        push_header(out, name, value);
    }

    for &(name, value) in extra_headers {
        push_header(out, name, value);
    }

    out.extend_from_slice(b"\r\n");
}

fn push_header(out: &mut Vec<u8>, name: &str, value: &str) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value.as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// Read up to `\r\n\r\n` from `stream`, returning the header bytes
/// (including the terminator) and any post-terminator bytes already
/// buffered.
fn read_response_prefix<S: Read>(
    stream: &mut S,
) -> std::result::Result<(Vec<u8>, Vec<u8>), HandshakeError> {
    // Pull bytes in modest chunks (4 KiB) so a misbehaving peer can't
    // force us into one giant allocation before we even see the first
    // CRLF. Real responses fit comfortably in the first chunk; this
    // only matters for adversarial peers.
    let mut buf = Vec::new();
    // `try_reserve` returns an error on allocator OOM rather than
    // aborting the host process — meaningful here because this Vec
    // can grow to MAX_RESPONSE_HEADER_BYTES (32 KiB) under a
    // slow-trickle peer.
    buf.try_reserve(4096).map_err(|e| {
        HandshakeError::Protocol(format!("handshake recv buffer allocation failed: {e}"))
    })?;
    let mut chunk = [0u8; 4096];
    let mut search_from: usize = 0;
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(HandshakeError::Protocol(format!(
                "server closed during handshake response read (got {} bytes, no `\\r\\n\\r\\n`)",
                buf.len()
            )));
        }
        // Reserve before the copy so the OOM surfaces as Protocol,
        // not as an abort inside `extend_from_slice`.
        buf.try_reserve(n).map_err(|e| {
            HandshakeError::Protocol(format!("handshake recv buffer growth failed: {e}"))
        })?;
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(HandshakeError::Protocol(format!(
                "handshake response exceeded {} bytes without `\\r\\n\\r\\n` terminator",
                MAX_RESPONSE_HEADER_BYTES
            )));
        }
        // Search for "\r\n\r\n" starting a little before the previous
        // tail, so the terminator can straddle a read boundary. 3 covers
        // the worst case (the last byte of one chunk being `\r`).
        let scan_from = search_from.saturating_sub(3);
        if let Some(idx) = find_crlf_crlf(&buf[scan_from..]) {
            let term_end = scan_from + idx + 4;
            let leftover = buf.split_off(term_end);
            return Ok((buf, leftover));
        }
        search_from = buf.len();
    }
}

fn find_crlf_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(4).position(|w| w == b"\r\n\r\n")
}

#[derive(Debug)]
struct ParsedResponse {
    status: u16,
    headers: Headers,
}

fn parse_response(bytes: &[u8]) -> std::result::Result<ParsedResponse, &'static str> {
    // Strip the terminator (4 bytes).
    let body_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing \\r\\n\\r\\n terminator")?;
    let header_block = &bytes[..body_end];

    let mut lines = split_crlf(header_block);
    let status_line = lines.next().ok_or("response has no status line")?;
    let status = parse_status_line(status_line)?;

    let mut headers = Headers::default();
    for line in lines {
        if line.is_empty() {
            // Trailing empty line before the terminator. Tolerated —
            // the actual end-of-headers is the `\r\n\r\n` itself.
            continue;
        }
        if line.len() > MAX_HEADER_LINE_BYTES {
            return Err("header line exceeds 8 KiB");
        }
        // Folded headers (continuation lines starting with space/tab)
        // are deprecated by RFC 7230 §3.2.4 and rejected — the WS
        // handshake won't legitimately use them.
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            return Err("folded header continuation is not supported");
        }
        let (name, value) = split_header_line(line)?;
        headers.0.push(Header { name, value });
    }
    Ok(ParsedResponse { status, headers })
}

fn split_crlf(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|&b| b == b'\n').map(|line| {
        if let [body @ .., b'\r'] = line {
            body
        } else {
            line
        }
    })
}

fn parse_status_line(line: &[u8]) -> std::result::Result<u16, &'static str> {
    // RFC 7230: status-line = HTTP-version SP status-code SP reason-phrase.
    // We tolerate any version prefix ("HTTP/1.1" / "HTTP/1.0") and only
    // care about the status code field.
    let s = std::str::from_utf8(line).map_err(|_| "status line is not UTF-8")?;
    let mut parts = s.splitn(3, ' ');
    let version = parts.next().ok_or("status line missing version")?;
    if !version.starts_with("HTTP/1.") {
        return Err("status line has non-HTTP/1.x version");
    }
    let code = parts.next().ok_or("status line missing status code")?;
    code.parse::<u16>().map_err(|_| "status code is not a u16")
}

fn split_header_line(line: &[u8]) -> std::result::Result<(String, String), &'static str> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or("header line missing `:`")?;
    let name = std::str::from_utf8(&line[..colon]).map_err(|_| "header name is not UTF-8")?;
    let value = std::str::from_utf8(&line[colon + 1..]).map_err(|_| "header value is not UTF-8")?;
    if name.is_empty() || name.chars().any(|c| c.is_ascii_whitespace()) {
        return Err("header name has whitespace");
    }
    Ok((name.to_string(), value.trim().to_string()))
}

#[cfg(feature = "_discovery")]
fn read_response_prefix_strict<S: Read>(
    stream: &mut S,
    deadline: Instant,
) -> std::result::Result<(Vec<u8>, Vec<u8>), StrictHandshakeError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; STRICT_ERROR_BODY_CHUNK_BYTES];
    let mut search_from: usize = 0;

    loop {
        if Instant::now() >= deadline {
            return Err(StrictHandshakeError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP upgrade header read deadline exceeded",
            )));
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StrictHandshakeError::Io(e)),
        };
        if n == 0 {
            if buf.is_empty() {
                return Err(StrictHandshakeError::PreResponseEof);
            }
            return Err(StrictHandshakeError::Protocol(format!(
                "server closed during HTTP header read (got {} bytes without terminator)",
                buf.len()
            )));
        }
        buf.try_reserve(n).map_err(|e| {
            StrictHandshakeError::Protocol(format!("handshake recv buffer growth failed: {e}"))
        })?;
        buf.extend_from_slice(&chunk[..n]);

        let scan_from = search_from.saturating_sub(3);
        if let Some(idx) = find_crlf_crlf(&buf[scan_from..]) {
            let term_end = scan_from + idx + 4;
            if term_end > MAX_RESPONSE_HEADER_BYTES {
                return Err(StrictHandshakeError::Protocol(format!(
                    "handshake response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
                )));
            }
            let leftover = buf.split_off(term_end);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(StrictHandshakeError::Protocol(format!(
                "handshake response exceeded {MAX_RESPONSE_HEADER_BYTES} bytes without terminator"
            )));
        }
        search_from = buf.len();
    }
}

#[cfg(feature = "_discovery")]
fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(feature = "_discovery")]
fn has_forbidden_header_ctl(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b <= 0x08 || (0x0A..=0x1F).contains(&b) || b == 0x7F)
}

#[cfg(feature = "_discovery")]
fn parse_status_line_strict(line: &[u8]) -> std::result::Result<u16, &'static str> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .ok_or("status line must start with 'HTTP/1.1 '")?;
    if rest.len() < 3 {
        return Err("status line missing 3-digit HTTP status code");
    }
    let digits = &rest[..3];
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err("status code must be exactly 3 ASCII digits");
    }
    let tail = &rest[3..];
    if !tail.is_empty() {
        let Some(reason) = tail.strip_prefix(b" ") else {
            return Err("status code must be followed by space or end of line");
        };
        if has_forbidden_header_ctl(reason) {
            return Err("status line reason phrase contains control bytes");
        }
        if std::str::from_utf8(reason).is_err() {
            return Err("status line reason phrase is not valid UTF-8");
        }
    }
    let code = u16::from(digits[0] - b'0') * 100
        + u16::from(digits[1] - b'0') * 10
        + u16::from(digits[2] - b'0');
    Ok(code)
}

#[cfg(feature = "_discovery")]
fn parse_response_strict(bytes: &[u8]) -> std::result::Result<ParsedResponse, &'static str> {
    let body_end = find_crlf_crlf(bytes).ok_or("missing \\r\\n\\r\\n terminator")?;
    let header_block = &bytes[..body_end];
    if header_block.is_empty() {
        return Err("response has empty header block");
    }

    // Split strictly on CRLF; reject empty lines and any bare CR or LF inside a line.
    let mut lines = Vec::new();
    let mut start = 0;
    while start <= header_block.len() {
        let rel = header_block[start..].windows(2).position(|w| w == b"\r\n");
        let end = match rel {
            Some(pos) => start + pos,
            None => header_block.len(),
        };
        let line = &header_block[start..end];
        if line.is_empty() {
            return Err("empty line inside HTTP response headers");
        }
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return Err("bare CR or LF inside HTTP response headers");
        }
        lines.push(line);
        match rel {
            Some(_) => start = end + 2,
            None => break,
        }
    }

    let mut iter = lines.into_iter();
    let status_line = iter.next().ok_or("response has no status line")?;
    if status_line.len() > MAX_HEADER_LINE_BYTES {
        return Err("status line exceeds 8 KiB");
    }
    let status = parse_status_line_strict(status_line)?;

    let mut headers = Headers::default();
    for line in iter {
        if line.len() > MAX_HEADER_LINE_BYTES {
            return Err("header line exceeds 8 KiB");
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            return Err("folded header continuation is not supported");
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or("header line missing ':'")?;
        let name_bytes = &line[..colon];
        if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_rfc9110_tchar) {
            return Err("invalid HTTP header name");
        }
        let value_bytes = &line[colon + 1..];
        if has_forbidden_header_ctl(value_bytes) {
            return Err("HTTP header value contains forbidden control bytes");
        }
        let name = std::str::from_utf8(name_bytes).map_err(|_| "header name is not UTF-8")?;
        let value = std::str::from_utf8(value_bytes).map_err(|_| "header value is not UTF-8")?;
        let trimmed = trim_http_ows(value);
        headers.0.push(Header {
            name: name.to_string(),
            value: trimmed.to_string(),
        });
    }

    Ok(ParsedResponse { status, headers })
}

/// Validates all `Content-Length` headers on a non-101 response.
/// Rejects malformed values and conflicting duplicates; returns `Ok(Some(len))`
/// when present and consistent, or `Ok(None)` when absent.
#[cfg(feature = "_discovery")]
fn parse_strict_content_length(
    headers: &Headers,
) -> std::result::Result<Option<u64>, &'static str> {
    let mut parsed: Option<u64> = None;
    for h in &headers.0 {
        if !h.name.eq_ignore_ascii_case("Content-Length") {
            continue;
        }
        for part in h.value.split(',') {
            let trimmed = trim_http_ows(part);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length header");
            }
            let len = trimmed
                .parse::<u64>()
                .map_err(|_| "Content-Length header overflows u64")?;
            match parsed {
                Some(prev) if prev != len => return Err("conflicting Content-Length headers"),
                None => parsed = Some(len),
                Some(_) => {}
            }
        }
    }
    Ok(parsed)
}

#[cfg(feature = "_discovery")]
fn read_error_body_best_effort<S: Read>(
    stream: &mut S,
    declared_len: Option<u64>,
    mut buf: Vec<u8>,
    deadline: Instant,
) -> std::result::Result<Vec<u8>, StrictHandshakeError> {
    match read_error_body_into(stream, declared_len, &mut buf, deadline) {
        Ok(()) => Ok(buf),
        Err(StrictHandshakeError::Io(err)) => {
            if crate::discovery::os_wait::is_abort_io_error(&err) {
                return Err(StrictHandshakeError::Io(err));
            }
            // After a valid HTTP rejection header, treat diagnostic-body
            // timeout or transport failure as best-effort so callers retain
            // the HTTP status and response headers (e.g. 401 + WWW-Authenticate).
            Ok(buf)
        }
        Err(other) => Err(other),
    }
}

/// Incremental `<= 4 KiB`-chunk error-body reader bounded by `MAX_BODY_BYTES`
/// and `deadline`. Separated from `read_error_body_incremental` so unit tests
/// can directly assert `buf.capacity() <= 4 KiB` on slowloris timeout paths.
#[cfg(feature = "_discovery")]
fn read_error_body_into<S: Read>(
    stream: &mut S,
    declared_len: Option<u64>,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> std::result::Result<(), StrictHandshakeError> {
    let target = match declared_len {
        Some(len) => usize::try_from(len)
            .unwrap_or(MAX_BODY_BYTES)
            .min(MAX_BODY_BYTES),
        None => MAX_BODY_BYTES,
    };

    if buf.len() > target {
        buf.truncate(target);
    }
    if buf.len() >= target {
        return Ok(());
    }

    let mut chunk = [0u8; STRICT_ERROR_BODY_CHUNK_BYTES];
    while buf.len() < target {
        if Instant::now() >= deadline {
            return Err(StrictHandshakeError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP error body read deadline exceeded",
            )));
        }
        let want = (target - buf.len()).min(STRICT_ERROR_BODY_CHUNK_BYTES);
        let n = match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StrictHandshakeError::Io(e)),
        };

        let needed = buf.len().checked_add(n).ok_or_else(|| {
            StrictHandshakeError::Protocol("HTTP error body length overflow".into())
        })?;
        if needed > buf.capacity() {
            // Grow in <= 4 KiB steps capped at `target` so slowloris peers that
            // deliver < 4 KiB before deadline never allocate > 4 KiB.
            let step = STRICT_ERROR_BODY_CHUNK_BYTES;
            let rounded = needed.div_ceil(step).saturating_mul(step).min(target);
            let add = rounded.saturating_sub(buf.len());
            buf.try_reserve_exact(add).map_err(|e| {
                StrictHandshakeError::Protocol(format!("error body buffer allocation failed: {e}"))
            })?;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    Ok(())
}

/// Best-effort body read for a non-101 response. We honour
/// `Content-Length` if present (up to a sane cap) so callers like the
/// 421-role parser can preserve any structured payload. Without
/// `Content-Length` we return what's already in `leftover` and stop —
/// HTTP/1.1 chunked-encoding parsing is out of scope; the upgrade
/// reject diagnostic doesn't depend on the body.
fn read_response_body<S: Read>(
    stream: &mut S,
    headers: &Headers,
    leftover: Vec<u8>,
) -> std::result::Result<Vec<u8>, HandshakeError> {
    let declared_len = headers
        .find_ci("Content-Length")
        .and_then(|v| v.parse::<usize>().ok());

    let Some(content_length) = declared_len else {
        return Ok(leftover);
    };
    if content_length > MAX_BODY_BYTES {
        // Don't pull a multi-MB error body into memory. Truncate.
        let mut buf = leftover;
        let target = MAX_BODY_BYTES.min(content_length);
        if buf.len() < target {
            // Read up to the cap, then stop. The body byte count we
            // return is best-effort: enough for diagnostics, capped to
            // avoid amplification on a misbehaving server.
            let mut tail = try_alloc_zeroed(target - buf.len())?;
            let n = read_to_fill(stream, &mut tail)?;
            buf.extend_from_slice(&tail[..n]);
        }
        return Ok(buf);
    }
    if leftover.len() >= content_length {
        return Ok(leftover);
    }
    let mut buf = leftover;
    let want = content_length - buf.len();
    let mut tail = try_alloc_zeroed(want)?;
    let n = read_to_fill(stream, &mut tail)?;
    buf.extend_from_slice(&tail[..n]);
    Ok(buf)
}

/// Allocate `n` zeroed bytes via `try_reserve_exact` so an allocator
/// OOM surfaces as a `HandshakeError::Protocol` rather than aborting
/// the host process. `Vec::resize` does not reallocate after the
/// successful `try_reserve_exact`, so the `0` fill stays cheap.
fn try_alloc_zeroed(n: usize) -> std::result::Result<Vec<u8>, HandshakeError> {
    let mut v: Vec<u8> = Vec::new();
    v.try_reserve_exact(n).map_err(|e| {
        HandshakeError::Protocol(format!("handshake body buffer allocation failed: {e}"))
    })?;
    v.resize(n, 0u8);
    Ok(v)
}

/// Read repeatedly into `buf` until full or EOF. Returns the number of
/// bytes actually filled (≤ `buf.len()`).
fn read_to_fill<S: Read>(
    stream: &mut S,
    buf: &mut [u8],
) -> std::result::Result<usize, HandshakeError> {
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trivial in-memory stream: reads pre-loaded bytes, writes into a
    /// Vec. Used to drive `upgrade` without a real socket.
    struct MemStream {
        to_read: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl MemStream {
        fn new(server_bytes: Vec<u8>) -> Self {
            Self {
                to_read: std::io::Cursor::new(server_bytes),
                written: Vec::new(),
            }
        }
    }

    impl Read for MemStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.to_read.read(buf)
        }
    }

    impl Write for MemStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Read the client request from `stream.written` and extract its
    /// Sec-WebSocket-Key so the simulated server can sign the response
    /// with the matching Accept value.
    fn extract_sec_key(req: &[u8]) -> String {
        let s = std::str::from_utf8(req).unwrap();
        for line in s.split("\r\n") {
            if let Some(v) = line.strip_prefix("Sec-WebSocket-Key: ") {
                return v.to_string();
            }
        }
        panic!("Sec-WebSocket-Key not in request:\n{s}");
    }

    #[test]
    fn upgrade_signs_with_runtime_key() {
        // End-to-end: drive `upgrade` against a server that reads the
        // request, derives the expected Accept for the client's
        // freshly-generated key, then replies. Confirms the
        // SHA1+base64 plumbing matches the spec exactly.
        let mut server = MockServer::default();
        let result = upgrade(
            &mut server,
            "host:1234",
            "/path",
            &[("X-Extra", "abc".into())],
        );
        assert!(result.is_ok(), "{:?}", result.err());

        // Confirm the extra header made it onto the wire.
        let req = std::str::from_utf8(&server.written).unwrap();
        assert!(req.contains("X-Extra: abc\r\n"), "{req}");
    }

    #[test]
    fn rejects_when_accept_mismatch() {
        // Server signs with the wrong key — handshake must fail.
        let resp = b"\
HTTP/1.1 101 Switching Protocols\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Accept: bogus=\r\n\r\n";
        let mut server = MemStream::new(resp.to_vec());
        let err = upgrade(&mut server, "host:1", "/", &[]).unwrap_err();
        assert!(matches!(err, HandshakeError::BadAccept), "{err:?}");
    }

    #[test]
    fn surfaces_4xx_as_http_status() {
        let resp = b"\
HTTP/1.1 401 Unauthorized\r\n\
WWW-Authenticate: Basic\r\n\
Content-Length: 11\r\n\r\nhello world";
        let mut server = MemStream::new(resp.to_vec());
        let err = upgrade(&mut server, "host:1", "/", &[]).unwrap_err();
        match err {
            HandshakeError::HttpStatus(reject) => {
                assert_eq!(reject.status, 401);
                assert_eq!(reject.body, b"hello world");
                assert_eq!(reject.headers.find_ci("WWW-Authenticate"), Some("Basic"));
            }
            other => panic!("expected HttpStatus, got {other:?}"),
        }
    }

    #[test]
    fn rejects_when_missing_upgrade_header() {
        let mut server = MockServer::without_header("Upgrade");
        let err = upgrade(&mut server, "host:1", "/", &[]).unwrap_err();
        assert!(matches!(err, HandshakeError::Protocol(_)), "{err:?}");
    }

    #[test]
    fn rejects_when_missing_connection_header() {
        let mut server = MockServer::without_header("Connection");
        let err = upgrade(&mut server, "host:1", "/", &[]).unwrap_err();
        assert!(matches!(err, HandshakeError::Protocol(_)), "{err:?}");
    }

    #[test]
    fn parse_status_line_minimal() {
        assert_eq!(
            parse_status_line(b"HTTP/1.1 101 Switching Protocols").unwrap(),
            101
        );
        assert_eq!(parse_status_line(b"HTTP/1.0 200 OK").unwrap(), 200);
        assert_eq!(
            parse_status_line(b"HTTP/1.1 421 Misdirected Request").unwrap(),
            421
        );
    }

    #[test]
    fn parse_status_line_rejects_garbage() {
        assert!(parse_status_line(b"GARBAGE").is_err());
        assert!(parse_status_line(b"HTTP/2.0 200 OK").is_err());
        assert!(parse_status_line(b"HTTP/1.1 abc OK").is_err());
    }

    #[test]
    fn slow_loris_cap() {
        // 33 KiB of garbage without \r\n\r\n must trip the cap.
        let garbage = vec![b'A'; 33 * 1024];
        let mut server = MemStream::new(garbage);
        let err = upgrade(&mut server, "host:1", "/", &[]).unwrap_err();
        assert!(
            matches!(&err, HandshakeError::Protocol(m) if m.contains("exceeded")),
            "{err:?}"
        );
    }

    #[test]
    fn terminator_straddles_read_boundary() {
        // We can't easily run upgrade() against a 1-byte-at-a-time
        // stream because the response needs to be signed against the
        // request's runtime-random Sec-WebSocket-Key. Instead, assert
        // that the crlf-straddle search window covers the boundary by
        // directly exercising `find_crlf_crlf` with the worst-case
        // offset (terminator split across a read boundary).
        let mut buf = b"HTTP/1.1 101 OK\r\nA: 1\r".to_vec();
        assert!(find_crlf_crlf(&buf).is_none());
        buf.extend_from_slice(b"\n\r\n");
        let idx = find_crlf_crlf(&buf).expect("must find terminator across boundary");
        assert_eq!(idx, buf.len() - 4);
    }

    // ----- Mock server -------------------------------------------------

    /// In-memory stream that, on the first read, signs the response
    /// against the request bytes the test client wrote. Mirrors what a
    /// real WS server does at the handshake-acceptance step.
    struct MockServer {
        written: Vec<u8>,
        to_send: std::io::Cursor<Vec<u8>>,
        prepared: bool,
        omit_header: Option<&'static str>,
    }

    impl MockServer {
        fn without_header(name: &'static str) -> Self {
            Self {
                written: Vec::new(),
                to_send: std::io::Cursor::new(Vec::new()),
                prepared: false,
                omit_header: Some(name),
            }
        }

        fn prepare_response(&mut self) {
            let key = extract_sec_key(&self.written);
            let omit = self.omit_header;
            let extras = &[];
            let resp = build_response(&key, omit, extras);
            self.to_send = std::io::Cursor::new(resp);
            self.prepared = true;
        }
    }

    impl Default for MockServer {
        fn default() -> Self {
            Self {
                written: Vec::new(),
                to_send: std::io::Cursor::new(Vec::new()),
                prepared: false,
                omit_header: None,
            }
        }
    }

    fn build_response(client_key: &str, omit: Option<&str>, extras: &[(&str, &str)]) -> Vec<u8> {
        let accept = compute_accept(client_key);
        let mut resp = String::new();
        resp.push_str("HTTP/1.1 101 Switching Protocols\r\n");
        if omit != Some("Upgrade") {
            resp.push_str("Upgrade: websocket\r\n");
        }
        if omit != Some("Connection") {
            resp.push_str("Connection: Upgrade\r\n");
        }
        resp.push_str(&format!("Sec-WebSocket-Accept: {accept}\r\n"));
        for (k, v) in extras {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        resp.into_bytes()
    }

    impl Read for MockServer {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.prepared {
                self.prepare_response();
            }
            self.to_send.read(buf)
        }
    }

    impl Write for MockServer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn build_upgrade_request_preallocates_exact_length_without_reallocation() {
        let key = "dGhlIHNhbXBsZSBub25jZQ=="; // gitleaks:allow
        let jwt_auth = format!("Bearer {}", "a".repeat(1200));
        let binding = "b".repeat(700);
        // Exact 512 / 513 B serialized requests for `/read/v1` + `reader.example:9000` (189 + N).
        let boundary_512_auth = format!("Bearer {}", "c".repeat(323));
        let boundary_513_auth = format!("Bearer {}", "c".repeat(324));
        // Exact 1024 / 1025 B serialized requests for `/api/v4/write` + `primary.example:9000`
        // + 700 B `X-QWP-Managed-Binding` (920 + N).
        let boundary_1024_auth = format!("Bearer {}", "d".repeat(104));
        let boundary_1025_auth = format!("Bearer {}", "d".repeat(105));

        let cases = [
            (
                "/api/v4/write",
                "primary.example:9000",
                vec![
                    ("X-QWP-Managed-Binding", binding.as_str()),
                    ("Authorization", jwt_auth.as_str()),
                ],
                2120usize,
            ),
            (
                "/read/v1",
                "reader.example:9000",
                vec![("Authorization", boundary_512_auth.as_str())],
                512usize,
            ),
            (
                "/read/v1",
                "reader.example:9000",
                vec![("Authorization", boundary_513_auth.as_str())],
                513usize,
            ),
            (
                "/api/v4/write",
                "primary.example:9000",
                vec![
                    ("X-QWP-Managed-Binding", binding.as_str()),
                    ("Authorization", boundary_1024_auth.as_str()),
                ],
                1024usize,
            ),
            (
                "/api/v4/write",
                "primary.example:9000",
                vec![
                    ("X-QWP-Managed-Binding", binding.as_str()),
                    ("Authorization", boundary_1025_auth.as_str()),
                ],
                1025usize,
            ),
        ];

        for (path, host, headers, expected_len) in cases {
            let exact_len = request_encoded_len(path, host, key, &headers)
                .expect("request length must not overflow");
            assert_eq!(exact_len, expected_len);

            // Verify write_request_borrowed performs zero reallocations on exact preallocation.
            let mut buf = Vec::new();
            buf.try_reserve_exact(exact_len).unwrap();
            let cap_before = buf.capacity();
            let ptr_before = buf.as_ptr();
            write_request_borrowed(&mut buf, path, host, key, &headers);
            assert_eq!(buf.len(), expected_len);
            assert_eq!(buf.capacity(), cap_before);
            assert_eq!(buf.as_ptr(), ptr_before);

            // Verify build_upgrade_request produces identical bytes with exact capacity.
            let req = build_upgrade_request(path, host, key, &headers).unwrap();
            assert_eq!(req.len(), expected_len);
            assert_eq!(req.capacity(), expected_len);
            assert_eq!(req.as_slice(), buf.as_slice());
        }

        // Verify overflow checks fail closed without wrapping or panicking.
        assert_eq!(encoded_header_len(usize::MAX, 1), None);
        assert_eq!(encoded_header_len(1, usize::MAX - 2), None);
    }

    #[cfg(feature = "_discovery")]
    mod strict_tests {
        use super::*;
        use crate::ErrorCode;
        use std::time::Duration;

        type ResponseBuilder = Box<dyn Fn(&str) -> Vec<u8>>;
        type OutboundCase<'a> = (&'a str, &'a str, Vec<(&'a str, &'a str)>);

        struct CustomMockServer {
            written: Vec<u8>,
            response_fn: ResponseBuilder,
            to_send: std::io::Cursor<Vec<u8>>,
            prepared: bool,
        }

        impl CustomMockServer {
            fn new<F>(f: F) -> Self
            where
                F: Fn(&str) -> Vec<u8> + 'static,
            {
                Self {
                    written: Vec::new(),
                    response_fn: Box::new(f),
                    to_send: std::io::Cursor::new(Vec::new()),
                    prepared: false,
                }
            }
        }

        impl Read for CustomMockServer {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.prepared {
                    let key = extract_sec_key(&self.written);
                    let resp = (self.response_fn)(&key);
                    self.to_send = std::io::Cursor::new(resp);
                    self.prepared = true;
                }
                self.to_send.read(buf)
            }
        }

        impl Write for CustomMockServer {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct SlowlorisBodyStream {
            chunks: Vec<io::Result<Vec<u8>>>,
            idx: usize,
        }

        impl Read for SlowlorisBodyStream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                let item = std::mem::replace(&mut self.chunks[self.idx], Ok(Vec::new()));
                self.idx += 1;
                match item {
                    Ok(bytes) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Err(e) => Err(e),
                }
            }
        }

        impl Write for SlowlorisBodyStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        #[test]
        fn headers_count_unique_and_multi_connection_tokens() {
            let headers = Headers::from_pairs([
                ("Connection", "keep-alive"),
                ("connection", "other, Upgrade"),
                (
                    "X-QuestDB-Authority",
                    " 11111111-1111-1111-1111-111111111111 ",
                ),
                ("Upgrade", "websocket"),
                ("Upgrade", "websocket"),
            ]);

            assert_eq!(headers.count_ci("Connection"), 2);
            assert_eq!(headers.count_ci("x-questdb-authority"), 1);
            assert_eq!(headers.count_ci("missing"), 0);

            assert_eq!(
                headers.find_unique_ci("x-questdb-authority"),
                Ok(Some("11111111-1111-1111-1111-111111111111"))
            );
            assert_eq!(headers.find_unique_ci("missing"), Ok(None));
            assert_eq!(headers.find_unique_ci("Upgrade"), Err(2));

            assert!(headers.header_has_token_any("Connection", "Upgrade"));
            assert!(!headers.header_has_token("Connection", "Upgrade"));

            // Strict OWS helpers trim only SP/HTAB and must preserve non-OWS Unicode whitespace.
            let unicode_ws = Headers::from_pairs([
                ("Connection", "\u{00A0}Upgrade\u{00A0}"),
                ("X-Nel", "\u{0085}value\u{0085}"),
                ("X-Ows", " \tvalue\t "),
            ]);
            assert!(!unicode_ws.header_has_token_any("Connection", "Upgrade"));
            assert_eq!(
                unicode_ws.find_unique_ci("X-Nel"),
                Ok(Some("\u{0085}value\u{0085}"))
            );
            assert_eq!(unicode_ws.find_unique_ci("X-Ows"), Ok(Some("value")));
        }

        #[test]
        fn headers_as_slice_exposes_wire_order_and_duplicates_for_managed_upgrade() {
            // Empty collection returns an empty slice and response header cap >= 16 KiB.
            assert!(Headers::default().as_slice().is_empty());
            const {
                assert!(MAX_RESPONSE_HEADER_BYTES >= 16_384);
            }

            // Direct construction preserves wire order, casing, and duplicate fields.
            let direct = Headers::from_pairs([
                ("X-QWP-Managed-Format", "mc/1"),
                ("x-qwp-managed-format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
            ]);
            let direct_pairs: Vec<(&str, &str)> = direct
                .as_slice()
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str()))
                .collect();
            assert_eq!(
                direct_pairs,
                vec![
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("x-qwp-managed-format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                ]
            );

            // End-to-end 101 strict upgrade exposes managed headers and duplicates via as_slice().
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut server_101 = CustomMockServer::new(|key| {
                let accept = compute_accept(key);
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     X-QWP-Managed-Format: \tmc/1 \r\n\
                     X-QWP-Durable-Ack: enabled\r\n\
                     X-QWP-Managed-Binding: eyJ0ZXN0IjoxfQ\r\n\
                     x-qwp-managed-binding: ZHVwbGljYXRl\r\n\
                     X-QWP-Owned-By: owner%20one\r\n\r\n"
                )
                .into_bytes()
            });
            let handshake = upgrade_strict(
                &mut server_101,
                "primary.example:9000",
                "/api/v4/write",
                &[],
                deadline,
            )
            .expect("valid 101 handshake succeeds");
            let pairs_101: Vec<(&str, &str)> = handshake
                .headers
                .as_slice()
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str()))
                .collect();
            assert_eq!(pairs_101.len(), 8);
            assert_eq!(
                &pairs_101[3..],
                &[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", "eyJ0ZXN0IjoxfQ"),
                    ("x-qwp-managed-binding", "ZHVwbGljYXRl"),
                    ("X-QWP-Owned-By", "owner%20one"),
                ]
            );

            // Non-101 HttpStatus also exposes all error headers in wire order via as_slice().
            let mut server_503 = MemStream::new(
                b"HTTP/1.1 503 Service Unavailable\r\n\
                  X-QuestDB-Error-Code:    \r\n\
                  x-questdb-error-code: unsupported_configuration\r\n\
                  Content-Length: 0\r\n\r\n"
                    .to_vec(),
            );
            match upgrade_strict(
                &mut server_503,
                "primary.example:9000",
                "/api/v4/write",
                &[],
                deadline,
            )
            .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 503);
                    let pairs_503: Vec<(&str, &str)> = reject
                        .headers
                        .as_slice()
                        .iter()
                        .map(|h| (h.name.as_str(), h.value.as_str()))
                        .collect();
                    assert_eq!(
                        pairs_503,
                        vec![
                            ("X-QuestDB-Error-Code", ""),
                            ("x-questdb-error-code", "unsupported_configuration"),
                            ("Content-Length", "0"),
                        ]
                    );
                }
                other => panic!("expected HttpStatus(503), got {other:?}"),
            }
        }

        #[test]
        fn upgrade_strict_rejects_invalid_outbound_inputs_before_writing() {
            let deadline = Instant::now() + Duration::from_secs(5);
            let bad_cases: [OutboundCase<'_>; 6] = [
                ("host:9093", "v1/discovery", vec![]),
                ("host:9093", "/v1/discovery\r\nX-Inject: 1", vec![]),
                ("host:9093", "/v1/discovery bad", vec![]),
                ("host:9093\r\nEvil: 1", "/v1/discovery", vec![]),
                ("host:9093", "/v1/discovery", vec![("Bad Name", "ok")]),
                (
                    "host:9093",
                    "/v1/discovery",
                    vec![("X-Test", "bad\r\nInject: 1")],
                ),
            ];

            for (host, path, headers) in bad_cases {
                let mut stream = MemStream::new(Vec::new());
                let err = upgrade_strict(&mut stream, host, path, &headers, deadline).unwrap_err();
                match err {
                    StrictHandshakeError::Config(e) => assert_eq!(e.code(), ErrorCode::ConfigError),
                    other => {
                        panic!("expected Config error for ({host:?}, {path:?}), got {other:?}")
                    }
                }
                assert!(
                    stream.written.is_empty(),
                    "must write 0 bytes on outbound ConfigError"
                );
            }
        }

        #[test]
        fn upgrade_strict_accepts_multi_connection_headers_and_preserves_leftover() {
            let mut server = CustomMockServer::new(|key| {
                let accept = compute_accept(key);
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: keep-alive\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: WebSocket\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     X-QuestDB-Authority: 11111111-1111-1111-1111-111111111111\r\n\r\n\
                     LEFTOVER"
                )
                .into_bytes()
            });
            let hs = upgrade_strict(
                &mut server,
                "coord.internal:9093",
                "/v1/discovery",
                &[("X-Request-ID", "22222222-2222-4222-8222-222222222222")],
                Instant::now() + Duration::from_secs(5),
            )
            .expect("valid strict 101");
            assert_eq!(hs.leftover, b"LEFTOVER");
            assert_eq!(
                hs.headers.find_unique_ci("X-QuestDB-Authority"),
                Ok(Some("11111111-1111-1111-1111-111111111111"))
            );
        }

        #[test]
        fn upgrade_strict_distinguishes_pre_response_eof_from_partial_eof() {
            let deadline = Instant::now() + Duration::from_secs(5);

            let mut eof_stream = MemStream::new(Vec::new());
            let err = upgrade_strict(&mut eof_stream, "host:9093", "/v1/discovery", &[], deadline)
                .unwrap_err();
            assert!(
                matches!(err, StrictHandshakeError::PreResponseEof),
                "{err:?}"
            );

            let mut partial = MemStream::new(b"HTTP/1.1 101".to_vec());
            let err = upgrade_strict(&mut partial, "host:9093", "/v1/discovery", &[], deadline)
                .unwrap_err();
            assert!(matches!(err, StrictHandshakeError::Protocol(_)), "{err:?}");
        }

        #[test]
        fn upgrade_strict_rejects_redirects_and_unexpected_statuses() {
            let deadline = Instant::now() + Duration::from_secs(5);
            for raw in [
                &b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://evil/\r\n\r\n"[..],
                &b"HTTP/1.1 302 Found\r\n\r\n"[..],
                &b"HTTP/1.1 307 Temporary Redirect\r\n\r\n"[..],
                &b"HTTP/1.1 200 OK\r\n\r\n"[..],
                &b"HTTP/1.1 100 Continue\r\n\r\n"[..],
            ] {
                let mut stream = MemStream::new(raw.to_vec());
                let err = upgrade_strict(&mut stream, "host:9093", "/v1/discovery", &[], deadline)
                    .unwrap_err();
                assert!(matches!(err, StrictHandshakeError::Protocol(_)), "{err:?}");
            }
        }

        #[test]
        fn upgrade_strict_rejects_malformed_framing_and_forbidden_or_duplicate_101_headers() {
            let deadline = Instant::now() + Duration::from_secs(5);
            let bad_builders: Vec<ResponseBuilder> = vec![
                // HTTP/1.0 instead of HTTP/1.1.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.0 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // 4-digit status code.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 1010 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Bare LF inside headers.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Bare CR inside headers.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\rConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Leading empty line before status line.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "\r\nHTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Invalid header name (space before colon).
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade : websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Control byte 0x7F in header value.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         X-Bad: a\x7fb\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Duplicate Upgrade header.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Non-unique Upgrade token list.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket, h2c\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Duplicate Sec-WebSocket-Accept header.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Wrong Sec-WebSocket-Accept.
                Box::new(|_| {
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Upgrade: websocket\r\nConnection: Upgrade\r\n\
                      Sec-WebSocket-Accept: wrong=\r\n\r\n"
                        .to_vec()
                }),
                // Empty forbidden Sec-WebSocket-Extensions on 101.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         Sec-WebSocket-Extensions:\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Empty forbidden Content-Length on 101.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         Content-Length: 0\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Forbidden Transfer-Encoding on 101.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         Transfer-Encoding:\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Non-OWS Unicode NBSP padding on Connection token must not be stripped.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: \u{00A0}Upgrade\u{00A0}\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Non-OWS Unicode NEL (U+0085) padding on Upgrade value must not be stripped.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: \u{0085}websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
                // Non-OWS Unicode NBSP padding on Sec-WebSocket-Accept must not be stripped.
                Box::new(|key| {
                    let accept = compute_accept(key);
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: \u{00A0}{accept}\r\n\r\n"
                    )
                    .into_bytes()
                }),
            ];

            for (idx, builder) in bad_builders.into_iter().enumerate() {
                let mut server = CustomMockServer::new(move |k| builder(k));
                let err = upgrade_strict(&mut server, "host:9093", "/v1/discovery", &[], deadline)
                    .unwrap_err();
                assert!(
                    matches!(err, StrictHandshakeError::Protocol(_)),
                    "case {idx}: expected Protocol error, got {err:?}"
                );
            }
        }

        #[test]
        fn upgrade_strict_validates_error_bodies_content_length_and_chunked() {
            let deadline = Instant::now() + Duration::from_secs(5);

            // Truncates leftover bytes to Content-Length.
            let mut trunc = MemStream::new(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\n\r\nhelloEXTRA".to_vec(),
            );
            match upgrade_strict(&mut trunc, "host:9093", "/v1/discovery", &[], deadline)
                .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 503);
                    assert_eq!(reject.body, b"hello");
                }
                other => panic!("expected HttpStatus, got {other:?}"),
            }

            // Identical duplicate Content-Length is accepted.
            let mut dup_same = MemStream::new(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ndeny"
                    .to_vec(),
            );
            match upgrade_strict(&mut dup_same, "host:9093", "/v1/discovery", &[], deadline)
                .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 403);
                    assert_eq!(reject.body, b"deny");
                }
                other => panic!("expected HttpStatus, got {other:?}"),
            }

            // Conflicting duplicate Content-Length is rejected.
            for raw in [
                &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello"[..],
                &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5, 6\r\n\r\nhello"[..],
                &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: nope\r\n\r\n"[..],
                &b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"[..],
            ] {
                let mut stream = MemStream::new(raw.to_vec());
                let err = upgrade_strict(&mut stream, "host:9093", "/v1/discovery", &[], deadline)
                    .unwrap_err();
                assert!(matches!(err, StrictHandshakeError::Protocol(_)), "{err:?}");
            }
        }

        #[test]
        fn error_body_reader_limits_slowloris_memory_to_4_kib_and_caps_total_at_64_kib() {
            // Slowloris: Content-Length 65536, only 12 bytes arrive before TimedOut.
            let mut slow = SlowlorisBodyStream {
                chunks: vec![
                    Ok(b"hello ".to_vec()),
                    Ok(b"world!".to_vec()),
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "slowloris deadline",
                    )),
                ],
                idx: 0,
            };
            let mut buf = Vec::new();
            let err = read_error_body_into(
                &mut slow,
                Some(65_536),
                &mut buf,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert!(
                matches!(err, StrictHandshakeError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut),
                "{err:?}"
            );
            assert_eq!(buf, b"hello world!");
            assert!(
                buf.capacity() <= STRICT_ERROR_BODY_CHUNK_BYTES,
                "slowloris buffer capacity {} exceeded 4 KiB",
                buf.capacity()
            );

            // Large body (> 64 KiB) is read incrementally and capped at 64 KiB.
            let big = vec![b'x'; MAX_BODY_BYTES + 10_000];
            let mut cursor = io::Cursor::new(big);
            let mut capped = Vec::new();
            read_error_body_into(
                &mut cursor,
                Some((MAX_BODY_BYTES + 10_000) as u64),
                &mut capped,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("capped read succeeds");
            assert_eq!(capped.len(), MAX_BODY_BYTES);
        }

        #[cfg(feature = "_sender-qwp-ws")]
        #[test]
        fn upgrade_strict_managed_write_preserves_3xx_unexpected_200_and_chunked_errors() {
            let deadline = Instant::now() + Duration::from_secs(5);

            // 3xx redirects return structured HttpStatus with preserved status and headers.
            for status in [301u16, 302, 307, 308] {
                let raw = format!(
                    "HTTP/1.1 {status} Redirect\r\n\
                     Location: https://other.example:9000/api/v4/write\r\n\
                     X-QuestDB-Error-Code: moved_primary\r\n\r\n"
                );
                let mut stream = MemStream::new(raw.into_bytes());
                match upgrade_strict_managed_write(
                    &mut stream,
                    "primary.example:9000",
                    "/api/v4/write",
                    &[],
                    deadline,
                )
                .unwrap_err()
                {
                    StrictHandshakeError::HttpStatus(reject) => {
                        assert_eq!(reject.status, status);
                        assert_eq!(
                            reject.headers.find_ci("Location"),
                            Some("https://other.example:9000/api/v4/write")
                        );
                        assert_eq!(
                            reject.headers.find_ci("X-QuestDB-Error-Code"),
                            Some("moved_primary")
                        );
                        assert!(reject.body.is_empty());
                    }
                    other => panic!("expected HttpStatus for {status}, got {other:?}"),
                }
            }

            // Unexpected 1xx/2xx statuses return structured HttpStatus with preserved headers.
            for (status, reason) in [(100u16, "Continue"), (200u16, "OK")] {
                let raw = format!(
                    "HTTP/1.1 {status} {reason}\r\n\
                     X-QuestDB-Error-Code: proxy_unexpected\r\n\r\n"
                );
                let mut stream = MemStream::new(raw.into_bytes());
                match upgrade_strict_managed_write(
                    &mut stream,
                    "primary.example:9000",
                    "/api/v4/write",
                    &[],
                    deadline,
                )
                .unwrap_err()
                {
                    StrictHandshakeError::HttpStatus(reject) => {
                        assert_eq!(reject.status, status);
                        assert_eq!(
                            reject.headers.find_ci("X-QuestDB-Error-Code"),
                            Some("proxy_unexpected")
                        );
                        assert!(reject.body.is_empty());
                    }
                    other => panic!("expected HttpStatus for {status}, got {other:?}"),
                }
            }

            // Chunked 503 preserves status and X-QuestDB-Error-Code without decoding chunked body.
            let chunked_503 = b"HTTP/1.1 503 Service Unavailable\r\n\
                Transfer-Encoding: chunked\r\n\
                X-QuestDB-Error-Code: unsupported_configuration\r\n\r\n\
                5\r\nhello\r\n0\r\n\r\n";
            let mut stream = MemStream::new(chunked_503.to_vec());
            match upgrade_strict_managed_write(
                &mut stream,
                "primary.example:9000",
                "/api/v4/write",
                &[],
                deadline,
            )
            .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 503);
                    assert_eq!(
                        reject.headers.find_ci("X-QuestDB-Error-Code"),
                        Some("unsupported_configuration")
                    );
                    assert!(reject.body.is_empty());
                }
                other => panic!("expected HttpStatus for chunked 503, got {other:?}"),
            }

            // Chunked 401 preserves status and WWW-Authenticate without decoding chunked body.
            let chunked_401 = b"HTTP/1.1 401 Unauthorized\r\n\
                Transfer-Encoding: chunked\r\n\
                WWW-Authenticate: Bearer error=\"invalid_token\"\r\n\r\n\
                4\r\ndeny\r\n0\r\n\r\n";
            let mut stream = MemStream::new(chunked_401.to_vec());
            match upgrade_strict_managed_write(
                &mut stream,
                "primary.example:9000",
                "/api/v4/write",
                &[],
                deadline,
            )
            .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 401);
                    assert_eq!(
                        reject.headers.find_ci("WWW-Authenticate"),
                        Some("Bearer error=\"invalid_token\"")
                    );
                    assert!(reject.body.is_empty());
                }
                other => panic!("expected HttpStatus for chunked 401, got {other:?}"),
            }

            // Content-Length 401 still reads its plain-text body incrementally.
            let cl_401 = b"HTTP/1.1 401 Unauthorized\r\n\
                Content-Type: text/plain\r\n\
                Content-Length: 13\r\n\r\n\
                token expired";
            let mut stream = MemStream::new(cl_401.to_vec());
            match upgrade_strict_managed_write(
                &mut stream,
                "primary.example:9000",
                "/api/v4/write",
                &[],
                deadline,
            )
            .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 401);
                    assert_eq!(reject.body, b"token expired");
                }
                other => panic!("expected HttpStatus for 401 with Content-Length, got {other:?}"),
            }
        }

        #[cfg(feature = "_sender-qwp-ws")]
        #[test]
        fn upgrade_strict_managed_write_keeps_protocol_for_framing_and_101_violations() {
            let deadline = Instant::now() + Duration::from_secs(5);

            // HTTP/1.0 101 and forbidden 101 headers remain Protocol errors.
            for raw in [
                &b"HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n"[..],
                &b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\nContent-Length: 0\r\n\r\n"[..],
            ] {
                let mut stream = MemStream::new(raw.to_vec());
                let err = upgrade_strict_managed_write(
                    &mut stream,
                    "primary.example:9000",
                    "/api/v4/write",
                    &[],
                    deadline,
                )
                .unwrap_err();
                assert!(matches!(err, StrictHandshakeError::Protocol(_)), "{err:?}");
            }

            // Valid 101 succeeds and preserves leftover bytes.
            let mut server = CustomMockServer::new(|key| {
                let accept = compute_accept(key);
                let mut resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     X-QWP-Managed-Format: mc/1\r\n\
                     X-QWP-Durable-Ack: enabled\r\n\r\n"
                )
                .into_bytes();
                resp.extend_from_slice(b"tail");
                resp
            });
            let hs = upgrade_strict_managed_write(
                &mut server,
                "primary.example:9000",
                "/api/v4/write",
                &[("X-QWP-Managed-Format", "mc/1")],
                deadline,
            )
            .expect("valid 101 succeeds");
            assert_eq!(hs.headers.find_ci("X-QWP-Managed-Format"), Some("mc/1"));
            assert_eq!(hs.leftover, b"tail");
        }

        #[test]
        fn upgrade_strict_preserves_http_rejection_when_body_stalls_but_honors_abort() {
            let deadline = Instant::now() + Duration::from_secs(5);
            let hdr_401 = b"HTTP/1.1 401 Unauthorized\r\n\
                 WWW-Authenticate: Bearer error=\"invalid_token\"\r\n\
                 Content-Length: 16\r\n\r\n"
                .to_vec();

            // Timeout reading diagnostic body preserves HttpStatus(401) and WWW-Authenticate.
            let mut timed_out = SlowlorisBodyStream {
                chunks: vec![
                    Ok(hdr_401.clone()),
                    Err(io::Error::new(io::ErrorKind::TimedOut, "body stalled")),
                ],
                idx: 0,
            };
            match upgrade_strict(&mut timed_out, "host:9093", "/v1/discovery", &[], deadline)
                .unwrap_err()
            {
                StrictHandshakeError::HttpStatus(reject) => {
                    assert_eq!(reject.status, 401);
                    assert_eq!(
                        reject.headers.find_ci("WWW-Authenticate"),
                        Some("Bearer error=\"invalid_token\"")
                    );
                }
                other => panic!("expected HttpStatus(401) on body timeout, got {other:?}"),
            }

            // Explicit abort during body read still returns Io(abort).
            let mut aborted = SlowlorisBodyStream {
                chunks: vec![
                    Ok(hdr_401.clone()),
                    Err(crate::discovery::os_wait::abort_io_error()),
                ],
                idx: 0,
            };
            match upgrade_strict(&mut aborted, "host:9093", "/v1/discovery", &[], deadline)
                .unwrap_err()
            {
                StrictHandshakeError::Io(ref err)
                    if crate::discovery::os_wait::is_abort_io_error(err) => {}
                other => panic!("expected abort Io error, got {other:?}"),
            }

            #[cfg(feature = "_sender-qwp-ws")]
            {
                let mut managed_timed_out = SlowlorisBodyStream {
                    chunks: vec![
                        Ok(hdr_401.clone()),
                        Err(io::Error::new(io::ErrorKind::TimedOut, "body stalled")),
                    ],
                    idx: 0,
                };
                match upgrade_strict_managed_write(
                    &mut managed_timed_out,
                    "primary.example:9000",
                    "/api/v4/write",
                    &[],
                    deadline,
                )
                .unwrap_err()
                {
                    StrictHandshakeError::HttpStatus(reject) => {
                        assert_eq!(reject.status, 401);
                        assert_eq!(
                            reject.headers.find_ci("WWW-Authenticate"),
                            Some("Bearer error=\"invalid_token\"")
                        );
                    }
                    other => {
                        panic!("expected managed HttpStatus(401) on body timeout, got {other:?}")
                    }
                }

                let mut managed_aborted = SlowlorisBodyStream {
                    chunks: vec![
                        Ok(hdr_401),
                        Err(crate::discovery::os_wait::abort_io_error()),
                    ],
                    idx: 0,
                };
                match upgrade_strict_managed_write(
                    &mut managed_aborted,
                    "primary.example:9000",
                    "/api/v4/write",
                    &[],
                    deadline,
                )
                .unwrap_err()
                {
                    StrictHandshakeError::Io(ref err)
                        if crate::discovery::os_wait::is_abort_io_error(err) => {}
                    other => panic!("expected managed abort Io error, got {other:?}"),
                }
            }
        }
    }
}
