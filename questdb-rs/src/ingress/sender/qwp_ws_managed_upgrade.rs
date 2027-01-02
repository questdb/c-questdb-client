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

//! Pure zero-I/O managed QWP/WebSocket HTTP upgrade builder, `101` header validator,
//! and non-`101` response classifier.

use std::borrow::Cow;
use std::fmt::{Debug, Formatter, Write as _};
use std::sync::Arc;

use zeroize::Zeroize;

use crate::discovery::types::{
    Binding, MAX_BINDING_CANONICAL_JSON_BYTES as DISCOVERY_MAX_BINDING_JSON_BYTES,
    MAX_BINDING_HEADER_BYTES as DISCOVERY_MAX_BINDING_HEADER_BYTES, TlsPeerName,
    validate_outbound_http_header, validate_outbound_http_host, validate_outbound_http_path,
};
use crate::display_text::sanitize_display_text;
use crate::error::{self, Error, ErrorCode, ManagedHandshakeRefusal, Result};
use crate::token_provider::bearer_challenge::{
    allows_token_refresh, sanitized_bearer_error, sanitized_bearer_error_redacted,
};
use crate::token_provider::redaction::sanitize_error_text;

#[allow(dead_code)]
pub(crate) const MIN_HTTP_HEADER_CAPACITY_BYTES: usize = 16_384;
#[allow(dead_code)]
pub(crate) const MAX_BINDING_CANONICAL_JSON_BYTES: usize = 4_096;
#[allow(dead_code)]
pub(crate) const MAX_BINDING_HEADER_BYTES: usize = 5_462;
#[allow(dead_code)]
pub(crate) const MAX_ERROR_CODE_BYTES: usize = 128;
#[allow(dead_code)]
pub(crate) const MANAGED_FORMAT_MC1: &str = "mc/1";
#[allow(dead_code)]
pub(crate) const DEFAULT_WRITE_PATH: &str = "/api/v4/write";

const _: () = {
    assert!(MAX_BINDING_CANONICAL_JSON_BYTES == DISCOVERY_MAX_BINDING_JSON_BYTES);
    assert!(MAX_BINDING_HEADER_BYTES == DISCOVERY_MAX_BINDING_HEADER_BYTES);
};

const HEADER_MANAGED_FORMAT: &str = "X-QWP-Managed-Format";
const HEADER_MANAGED_BINDING: &str = "X-QWP-Managed-Binding";
const HEADER_REQUEST_DURABLE_ACK: &str = "X-QWP-Request-Durable-Ack";
const HEADER_DURABLE_ACK: &str = "X-QWP-Durable-Ack";
const HEADER_MAX_VERSION: &str = "X-QWP-Max-Version";
const HEADER_CLIENT_ID: &str = "X-QWP-Client-Id";
const HEADER_OWNED_BY: &str = "X-QWP-Owned-By";
const HEADER_AUTHORIZATION: &str = "Authorization";
const HEADER_QWP_VERSION: &str = "X-QWP-Version";
const HEADER_MAX_BATCH_SIZE: &str = "X-QWP-Max-Batch-Size";
const HEADER_QUESTDB_ERROR_CODE: &str = "X-QuestDB-Error-Code";
const HEADER_QUESTDB_IDENTITY: &str = "X-QuestDB-Identity";
const HEADER_QUESTDB_AUTHORITY: &str = "X-QuestDB-Authority";

const MAX_REJECT_REASON_BYTES: usize = 4_096;
const REDACTED_CREDENTIAL: &str = "[redacted credential]";

/// Validated outbound managed QWP/WebSocket HTTP/1.1 upgrade request and
/// `101` response expectations.
#[allow(dead_code)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ManagedQwpUpgradeRequest {
    target_path: String,
    host_header: String,
    encoded_binding: String,
    binding: Arc<Binding>,
    extra_headers: Vec<(&'static str, String)>,
    expected_owned_by: Option<String>,
    max_version: u32,
}

impl Debug for ManagedQwpUpgradeRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        // Redact Authorization so raw credentials never appear in debug logs.
        let redacted_headers: Vec<(&'static str, &str)> = self
            .extra_headers
            .iter()
            .map(|(name, value)| {
                if name.eq_ignore_ascii_case(HEADER_AUTHORIZATION) {
                    (*name, "<redacted>")
                } else {
                    (*name, value.as_str())
                }
            })
            .collect();
        f.debug_struct("ManagedQwpUpgradeRequest")
            .field("target_path", &self.target_path)
            .field("host_header", &self.host_header)
            .field("encoded_binding_len", &self.encoded_binding.len())
            .field("extra_headers", &redacted_headers)
            .field("expected_owned_by", &self.expected_owned_by)
            .field("max_version", &self.max_version)
            .finish()
    }
}

impl Drop for ManagedQwpUpgradeRequest {
    fn drop(&mut self) {
        for (name, value) in &mut self.extra_headers {
            if name.eq_ignore_ascii_case(HEADER_AUTHORIZATION) {
                value.zeroize();
            }
        }
    }
}

/// Validated parameters extracted from a managed HTTP `101` upgrade response.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ManagedUpgradeAccepted {
    pub(crate) negotiated_version: u8,
    pub(crate) server_max_batch_size: usize,
}

impl ManagedQwpUpgradeRequest {
    /// Builds and validates a managed QWP write HTTP upgrade request before dialing.
    ///
    /// Enforces pre-dial header buffer capacity and binding size caps as non-retriable
    /// `ManagedHandshakeRefused` (`status_code = None`), then validates outbound path,
    /// `Host`, and header bytes (forbidding coordinator `:9093` headers) as `ConfigError`.
    #[allow(dead_code)]
    pub(crate) fn build(
        binding: Arc<Binding>,
        header_buffer_capacity: usize,
        max_version: u32,
        client_id: Option<&str>,
        owned_by: Option<&str>,
        auth_header: Option<&str>,
    ) -> Result<Self> {
        if header_buffer_capacity < MIN_HTTP_HEADER_CAPACITY_BYTES {
            return Err(managed_handshake_refused_error(
                false,
                None,
                Some("header_capacity_too_small".to_owned()),
                None,
                &format!(
                    "HTTP header buffer capacity {header_buffer_capacity} is below required minimum {MIN_HTTP_HEADER_CAPACITY_BYTES} bytes"
                ),
            ));
        }

        let encoded_binding = binding.to_managed_header_value().map_err(|_| {
            managed_handshake_refused_error(
                false,
                None,
                Some("binding_too_large".to_owned()),
                None,
                &format!(
                    "managed binding exceeds {MAX_BINDING_CANONICAL_JSON_BYTES}-byte canonical JSON or {MAX_BINDING_HEADER_BYTES}-byte header cap"
                ),
            )
        })?;
        if encoded_binding.is_empty()
            || encoded_binding.len() > MAX_BINDING_HEADER_BYTES
            || !encoded_binding.bytes().all(is_unpadded_base64url_byte)
        {
            return Err(managed_handshake_refused_error(
                false,
                None,
                Some("binding_too_large".to_owned()),
                None,
                &format!(
                    "encoded managed binding header must be 1..={MAX_BINDING_HEADER_BYTES} bytes of unpadded base64url"
                ),
            ));
        }

        if max_version == 0 {
            return Err(error::fmt!(
                ConfigError,
                "outbound X-QWP-Max-Version must be at least 1"
            ));
        }

        let target_path = match binding.qwp_origin.path.as_deref() {
            None | Some("/") => DEFAULT_WRITE_PATH.to_owned(),
            Some(path) => path.to_owned(),
        };
        validate_outbound_http_path(&target_path)?;

        let host_header =
            TlsPeerName::format_http_host(&binding.qwp_origin.host, binding.qwp_origin.port);
        validate_outbound_http_host(&host_header)?;

        let expected_owned_by = match owned_by {
            Some(owner) => {
                if owner.trim().is_empty() {
                    return Err(error::fmt!(
                        ConfigError,
                        "outbound X-QWP-Owned-By must not be empty or blank"
                    ));
                }
                if owner.bytes().any(|b| b <= 0x1F || b == 0x7F) {
                    return Err(error::fmt!(
                        ConfigError,
                        "outbound X-QWP-Owned-By contains forbidden control bytes"
                    ));
                }
                Some(encode_owned_by(owner))
            }
            None => None,
        };

        let mut extra_headers = Vec::with_capacity(7);
        extra_headers.push((HEADER_MANAGED_FORMAT, MANAGED_FORMAT_MC1.to_owned()));
        extra_headers.push((HEADER_MANAGED_BINDING, encoded_binding.clone()));
        extra_headers.push((HEADER_REQUEST_DURABLE_ACK, "true".to_owned()));
        extra_headers.push((HEADER_MAX_VERSION, max_version.to_string()));
        if let Some(cid) = client_id {
            extra_headers.push((HEADER_CLIENT_ID, cid.to_owned()));
        }
        if let Some(ref encoded_owner) = expected_owned_by {
            extra_headers.push((HEADER_OWNED_BY, encoded_owner.clone()));
        }
        if let Some(auth) = auth_header {
            extra_headers.push((HEADER_AUTHORIZATION, auth.to_owned()));
        }

        for (name, value) in &extra_headers {
            validate_managed_outbound_header(name, value)?;
        }

        Ok(Self {
            target_path,
            host_header,
            encoded_binding,
            binding,
            extra_headers,
            expected_owned_by,
            max_version,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn target_path(&self) -> &str {
        &self.target_path
    }

    #[allow(dead_code)]
    pub(crate) fn host_header(&self) -> &str {
        &self.host_header
    }

    #[allow(dead_code)]
    pub(crate) fn encoded_binding(&self) -> &str {
        &self.encoded_binding
    }

    #[allow(dead_code)]
    pub(crate) fn binding(&self) -> &Arc<Binding> {
        &self.binding
    }

    #[allow(dead_code)]
    pub(crate) fn extra_headers(&self) -> &[(&'static str, String)] {
        &self.extra_headers
    }

    #[allow(dead_code)]
    pub(crate) fn expected_owned_by(&self) -> Option<&str> {
        self.expected_owned_by.as_deref()
    }

    #[allow(dead_code)]
    pub(crate) fn max_version(&self) -> u32 {
        self.max_version
    }

    /// Validates managed response headers on an HTTP `101 Switching Protocols` reply.
    ///
    /// Requires unique `X-QWP-Managed-Format: mc/1`, unique `X-QWP-Durable-Ack: enabled`,
    /// unique verbatim unpadded `X-QWP-Managed-Binding` (reporting the first mismatched
    /// field in 11-field order on mismatch), and unique matching `X-QWP-Owned-By` when
    /// `owned_by` was configured (ignoring it when unset). Uses single-header parsing for
    /// optional `X-QWP-Version` and `X-QWP-Max-Batch-Size`.
    #[allow(dead_code)]
    pub(crate) fn validate_101_headers(
        &self,
        headers: &[(&str, &str)],
    ) -> Result<ManagedUpgradeAccepted> {
        match find_unique_header_ci(headers, HEADER_MANAGED_FORMAT) {
            UniqueHeader::Missing => {
                return Err(managed_refused_101(
                    "missing_managed_format",
                    None,
                    "HTTP 101 missing required X-QWP-Managed-Format header",
                ));
            }
            UniqueHeader::Duplicate => {
                return Err(managed_refused_101(
                    "duplicate_managed_format",
                    None,
                    "HTTP 101 contained duplicate X-QWP-Managed-Format headers",
                ));
            }
            UniqueHeader::One(value) => {
                if value != MANAGED_FORMAT_MC1 {
                    return Err(managed_refused_101(
                        "unsupported_format",
                        None,
                        "HTTP 101 X-QWP-Managed-Format did not match required mc/1",
                    ));
                }
            }
        }

        match find_unique_header_ci(headers, HEADER_DURABLE_ACK) {
            UniqueHeader::Missing => {
                return Err(managed_refused_101(
                    "durable_ack_not_enabled",
                    None,
                    "HTTP 101 missing required X-QWP-Durable-Ack header",
                ));
            }
            UniqueHeader::Duplicate => {
                return Err(managed_refused_101(
                    "durable_ack_not_enabled",
                    None,
                    "HTTP 101 contained duplicate X-QWP-Durable-Ack headers",
                ));
            }
            UniqueHeader::One(value) => {
                if !value.eq_ignore_ascii_case("enabled") {
                    return Err(managed_refused_101(
                        "durable_ack_not_enabled",
                        None,
                        "HTTP 101 X-QWP-Durable-Ack did not confirm enabled",
                    ));
                }
            }
        }

        match find_unique_header_ci(headers, HEADER_MANAGED_BINDING) {
            UniqueHeader::Missing => {
                return Err(managed_refused_101(
                    "missing_managed_binding",
                    None,
                    "HTTP 101 missing required X-QWP-Managed-Binding header",
                ));
            }
            UniqueHeader::Duplicate => {
                return Err(managed_refused_101(
                    "duplicate_managed_binding",
                    None,
                    "HTTP 101 contained duplicate X-QWP-Managed-Binding headers",
                ));
            }
            UniqueHeader::One(echoed) => {
                if echoed != self.encoded_binding {
                    let mismatch_field = self
                        .binding
                        .first_mismatch_field_from_header(echoed)
                        .map(str::to_owned);
                    return Err(managed_refused_101(
                        "binding_mismatch",
                        mismatch_field,
                        "HTTP 101 X-QWP-Managed-Binding did not match outbound binding",
                    ));
                }
            }
        }

        if let Some(expected_owner) = self.expected_owned_by.as_deref() {
            match find_unique_header_ci(headers, HEADER_OWNED_BY) {
                UniqueHeader::Missing => {
                    return Err(managed_refused_101(
                        "owned_by_mismatch",
                        None,
                        "HTTP 101 missing required X-QWP-Owned-By header",
                    ));
                }
                UniqueHeader::Duplicate => {
                    return Err(managed_refused_101(
                        "owned_by_mismatch",
                        None,
                        "HTTP 101 contained duplicate X-QWP-Owned-By headers",
                    ));
                }
                UniqueHeader::One(echoed) => {
                    if echoed != expected_owner {
                        return Err(managed_refused_101(
                            "owned_by_mismatch",
                            None,
                            "HTTP 101 X-QWP-Owned-By did not match configured owner",
                        ));
                    }
                }
            }
        }

        let negotiated_version = match find_first_header_ci(headers, HEADER_QWP_VERSION) {
            None => 1,
            Some(raw) => {
                let parsed = parse_ascii_digits_u8(raw).ok_or_else(|| {
                    managed_refused_101(
                        "invalid_qwp_version",
                        None,
                        "HTTP 101 returned invalid X-QWP-Version header",
                    )
                })?;
                if parsed == 0 || u32::from(parsed) > self.max_version {
                    return Err(managed_refused_101(
                        "invalid_qwp_version",
                        None,
                        "HTTP 101 returned unsupported X-QWP-Version header",
                    ));
                }
                parsed
            }
        };

        let server_max_batch_size = match find_first_header_ci(headers, HEADER_MAX_BATCH_SIZE) {
            None => 0,
            Some(raw) => parse_ascii_digits_usize(raw).ok_or_else(|| {
                managed_refused_101(
                    "invalid_max_batch_size",
                    None,
                    "HTTP 101 returned invalid X-QWP-Max-Batch-Size header",
                )
            })?,
        };

        Ok(ManagedUpgradeAccepted {
            negotiated_version,
            server_max_batch_size,
        })
    }

    /// Classifies a strict HTTP/1.1 `101` framing violation as a retriable
    /// `ManagedHandshakeRefused` with `status_code = Some(101)`.
    #[allow(dead_code)]
    pub(crate) fn classify_101_framing_error(detail: &str) -> Error {
        let clean = sanitize_ascii_detail(detail);
        let reason = if clean.is_empty() {
            "HTTP 101 framing validation failed".to_owned()
        } else {
            format!("HTTP 101 framing validation failed: {clean}")
        };
        managed_handshake_refused_error(true, Some(101), None, None, &reason)
            .with_ws_http_status(101)
    }

    /// Classifies a non-`101` HTTP upgrade response for managed QWP writes.
    ///
    /// - `401` / `403` -> `ErrorCode::AuthError` (preserving `WWW-Authenticate` Bearer
    ///   error for token refresh and redacting credentials from any `text/plain` body).
    /// - `300..=399` -> non-retriable `ErrorCode::ManagedHandshakeRefused`.
    /// - All other statuses -> `ErrorCode::ManagedHandshakeRefused` with
    ///   `retriable = error_code != Some("unsupported_configuration")
    ///   && (status in {409, 421, 429} || 500..=599)`.
    #[allow(dead_code)]
    pub(crate) fn classify_non_101(
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
        auth_header: Option<&str>,
    ) -> Error {
        let credential = auth_header.map_or("", authorization_credential);
        if status == 401 || status == 403 {
            let www_authenticate = join_all_headers_ci(headers, "www-authenticate");
            let raw_bearer_error = sanitized_bearer_error(www_authenticate.as_deref());
            let allows_refresh = allows_token_refresh(raw_bearer_error.as_deref());
            let bearer_error =
                sanitized_bearer_error_redacted(www_authenticate.as_deref(), credential);
            let detail = bearer_error
                .as_deref()
                .map_or_else(String::new, |error| format!(" [error={error}]"));
            let reason_detail = reject_reason_detail(headers, body, auth_header);
            return error::fmt!(
                AuthError,
                "WebSocket upgrade authentication failed: HTTP status {status}{detail}{reason_detail}"
            )
            .with_ws_http_status(status)
            .with_bearer_challenge_error(bearer_error)
            .with_bearer_challenge_allows_refresh(allows_refresh);
        }

        let raw_error_code = sanitize_error_code(headers);
        let error_code = sanitize_error_code_redacted(headers, credential);
        if (300..=399).contains(&status) {
            return managed_handshake_refused_error(
                false,
                Some(status),
                error_code,
                None,
                "HTTP redirect response is forbidden for managed QWP upgrades",
            )
            .with_ws_http_status(status);
        }

        let retriable = raw_error_code.as_deref() != Some("unsupported_configuration")
            && (status == 409 || status == 421 || status == 429 || (500..=599).contains(&status));

        managed_handshake_refused_error(
            retriable,
            Some(status),
            error_code,
            None,
            "server rejected managed QWP upgrade",
        )
        .with_ws_http_status(status)
    }
}

/// Extracts and sanitizes `X-QuestDB-Error-Code` from response headers:
/// takes the first non-empty trimmed value, keeps only printable ASCII `0x20..=0x7E`,
/// caps at `MAX_ERROR_CODE_BYTES` (128 bytes), and trims leading/trailing ASCII spaces.
#[allow(dead_code)]
pub(crate) fn sanitize_error_code(headers: &[(&str, &str)]) -> Option<String> {
    sanitize_error_code_redacted(headers, "")
}

/// Like [`sanitize_error_code`], while redacting `credential` both before and
/// after control-byte stripping and strictly before truncation so an echoed
/// credential cannot leak into `Error` messages or structured refusal fields.
fn sanitize_error_code_redacted(headers: &[(&str, &str)], credential: &str) -> Option<String> {
    let raw = headers
        .iter()
        .filter(|&&(name, _)| name.eq_ignore_ascii_case(HEADER_QUESTDB_ERROR_CODE))
        .map(|&(_, value)| value.trim())
        .find(|value| !value.is_empty())?;
    let pre = redact_credential(raw, credential);
    let filtered: String = pre
        .bytes()
        .filter(|b| (0x20..=0x7E).contains(b))
        .map(char::from)
        .collect();
    let post = redact_credential(&filtered, credential);
    let bounded = &post[..post.floor_char_boundary(MAX_ERROR_CODE_BYTES)];
    let trimmed = bounded.trim_matches(' ');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Validates outbound managed write headers, rejecting invalid RFC 9110 names,
/// control bytes, and coordinator-only `:9093` headers (`X-QuestDB-Identity`,
/// `X-QuestDB-Authority`).
#[allow(dead_code)]
pub(crate) fn validate_managed_outbound_headers(headers: &[(&str, &str)]) -> Result<()> {
    for &(name, value) in headers {
        validate_managed_outbound_header(name, value)?;
    }
    Ok(())
}

fn validate_managed_outbound_header(name: &str, value: &str) -> Result<()> {
    if name.eq_ignore_ascii_case(HEADER_QUESTDB_IDENTITY)
        || name.eq_ignore_ascii_case(HEADER_QUESTDB_AUTHORITY)
    {
        return Err(error::fmt!(
            ConfigError,
            "coordinator header '{name}' is forbidden on managed QWP write upgrades"
        ));
    }
    validate_outbound_http_header(name, value)
}

fn is_unpadded_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Percent-encodes `owner` per RFC 3986 unreserved rules (uppercase hex `%XX`),
/// matching the canonical `X-QWP-Owned-By` wire form echoed by QuestDB.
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

enum UniqueHeader<'a> {
    Missing,
    One(&'a str),
    Duplicate,
}

fn trim_http_ows(value: &str) -> &str {
    // Strip only RFC 9110 OWS (SP / HTAB) so control bytes like CR/LF fail matching.
    value.trim_matches([' ', '\t'])
}

fn find_unique_header_ci<'a>(headers: &[(&'a str, &'a str)], name: &str) -> UniqueHeader<'a> {
    let mut found: Option<&'a str> = None;
    for &(header_name, header_value) in headers {
        if header_name.eq_ignore_ascii_case(name) {
            if found.is_some() {
                return UniqueHeader::Duplicate;
            }
            found = Some(trim_http_ows(header_value));
        }
    }
    match found {
        Some(value) => UniqueHeader::One(value),
        None => UniqueHeader::Missing,
    }
}

fn find_first_header_ci<'a>(headers: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|&&(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|&(_, header_value)| trim_http_ows(header_value))
}

fn join_all_headers_ci(headers: &[(&str, &str)], name: &str) -> Option<String> {
    let mut values = headers
        .iter()
        .filter(|&&(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|&(_, value)| value.trim());
    let first = values.next()?;
    Some(values.fold(first.to_owned(), |mut joined, value| {
        joined.push_str(", ");
        joined.push_str(value);
        joined
    }))
}

fn parse_ascii_digits_u8(raw: &str) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u8>().ok()
}

fn parse_ascii_digits_usize(raw: &str) -> Option<usize> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<usize>().ok()
}

fn sanitize_ascii_detail(raw: &str) -> String {
    let filtered: String = raw
        .bytes()
        .filter(|b| (0x20..=0x7E).contains(b))
        .take(256)
        .map(char::from)
        .collect();
    filtered.trim_matches(' ').to_owned()
}

fn managed_refused_101(error_code: &str, mismatch_field: Option<String>, reason: &str) -> Error {
    managed_handshake_refused_error(
        true,
        Some(101),
        Some(error_code.to_owned()),
        mismatch_field,
        reason,
    )
    .with_ws_http_status(101)
}

fn managed_handshake_refused_error(
    retriable: bool,
    status_code: Option<u16>,
    error_code: Option<String>,
    mismatch_field: Option<String>,
    reason: &str,
) -> Error {
    let refusal = ManagedHandshakeRefusal::new(retriable, status_code, error_code, mismatch_field);
    let msg = format_refusal_message(reason, &refusal);
    Error::new(ErrorCode::ManagedHandshakeRefused, msg).with_managed_handshake_refusal(refusal)
}

fn format_refusal_message(reason: &str, refusal: &ManagedHandshakeRefusal) -> String {
    let mut msg = format!("Managed QWP handshake refused: {reason} [");
    let mut need_sep = false;
    if let Some(status) = refusal.status_code() {
        let _ = write!(msg, "status={status}");
        need_sep = true;
    }
    if need_sep {
        msg.push_str(", ");
    }
    let _ = write!(msg, "retriable={}", refusal.is_retriable());
    if let Some(code) = refusal.error_code() {
        let _ = write!(msg, ", error_code={code}");
    }
    if let Some(field) = refusal.mismatch_field() {
        let _ = write!(msg, ", mismatch_field={field}");
    }
    msg.push(']');
    msg
}

fn authorization_credential(header: &str) -> &str {
    header
        .split_once(' ')
        .map_or(header, |(_, credential)| credential)
        .trim()
}

fn redact_credential<'a>(text: &'a str, credential: &str) -> Cow<'a, str> {
    if credential.is_empty() || !text.contains(credential) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.replace(credential, REDACTED_CREDENTIAL))
}

fn reject_reason_detail(
    headers: &[(&str, &str)],
    body: &[u8],
    auth_header: Option<&str>,
) -> String {
    let Some(content_type) = find_first_header_ci(headers, "content-type") else {
        return String::new();
    };
    let Some(media_type) = content_type.split(';').next() else {
        return String::new();
    };
    if !media_type
        .trim_matches([' ', '\t'])
        .eq_ignore_ascii_case("text/plain")
    {
        return String::new();
    }
    let Some(length) =
        find_first_header_ci(headers, "content-length").and_then(parse_ascii_digits_usize)
    else {
        return String::new();
    };
    let Some(body_slice) = body.get(..length) else {
        return String::new();
    };
    let raw_body = String::from_utf8_lossy(body_slice);
    let credential = auth_header.map_or("", authorization_credential);
    // Redact before AND after control-byte stripping (so inserted control bytes
    // like BEL cannot split a credential and evade redaction), and strictly
    // before truncating so a boundary cut never leaves a partial credential.
    let pre_redacted = redact_credential(&raw_body, credential);
    let normalized = sanitize_display_text(&pre_redacted);
    let post_redacted = redact_credential(&normalized, credential);
    let bounded = &post_redacted[..post_redacted.floor_char_boundary(MAX_REJECT_REASON_BYTES)];
    let clean = sanitize_error_text(bounded.trim());
    let clean = clean.trim();
    if clean.is_empty() {
        String::new()
    } else {
        format!(" [reason={clean}]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::num::NonZeroU64;

    use base64ct::{Base64, Base64UrlUnpadded, Encoding};

    use crate::discovery::types::{GrantRef, Incarnation, IntentRef, ParsedQwpOrigin, Scope};

    const AUTH_ID_1: &str = "11111111-1111-1111-1111-111111111111";
    const AUTH_ID_2: &str = "22222222-2222-2222-2222-222222222222";
    const DB_ID_1: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const DB_ID_2: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const NODE_ID_1: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    const NODE_ID_2: &str = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    const NS_1: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NS_2: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const DIGEST_1: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const DIGEST_2: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn golden_binding() -> Binding {
        Binding {
            scope: Scope {
                authority_id: AUTH_ID_1.to_owned(),
                cluster: "prod-eu".to_owned(),
                storage_namespace: NS_1.to_owned(),
            },
            database_id: DB_ID_1.to_owned(),
            active_intent: IntentRef {
                operation_id: "op-intent-1".to_owned(),
                intent_digest: DIGEST_1.to_owned(),
            },
            epoch: nz(7),
            grant: GrantRef {
                operation_id: "op-grant-1".to_owned(),
                order: nz(42),
                owner: Incarnation {
                    node_id: NODE_ID_1.to_owned(),
                    generation: nz(3),
                },
            },
            endpoint_revision: nz(9),
            qwp_origin: ParsedQwpOrigin::parse("wss://primary.example:9000").unwrap(),
            tls_identity: TlsPeerName::parse("primary.example").unwrap(),
        }
    }

    fn golden_canonical_json() -> String {
        format!(
            concat!(
                "{{\"active_intent\":{{\"intent_digest\":\"{digest}\",\"operation_id\":\"op-intent-1\"}},",
                "\"database_id\":\"{db}\",",
                "\"endpoint_revision\":\"9\",",
                "\"epoch\":\"7\",",
                "\"grant\":{{\"operation_id\":\"op-grant-1\",\"order\":\"42\",",
                "\"owner\":{{\"generation\":\"3\",\"node_id\":\"{node}\"}}}},",
                "\"qwp_origin\":\"wss://primary.example:9000\",",
                "\"scope\":{{\"authority_id\":\"{auth}\",\"cluster\":\"prod-eu\",",
                "\"storage_namespace\":\"{ns}\"}},",
                "\"tls_identity\":\"primary.example\"}}"
            ),
            digest = DIGEST_1,
            db = DB_ID_1,
            node = NODE_ID_1,
            auth = AUTH_ID_1,
            ns = NS_1,
        )
    }

    fn assert_ascii_refusal(
        err: &Error,
        expected_retriable: bool,
        expected_status: Option<u16>,
        expected_error_code: Option<&str>,
        expected_mismatch_field: Option<&str>,
    ) {
        assert_eq!(err.code(), ErrorCode::ManagedHandshakeRefused, "{err}");
        let refusal = err
            .managed_handshake_refusal()
            .expect("ManagedHandshakeRefused must carry structured refusal");
        assert_eq!(refusal.is_retriable(), expected_retriable, "{err}");
        assert_eq!(refusal.status_code(), expected_status, "{err}");
        assert_eq!(refusal.error_code(), expected_error_code, "{err}");
        assert_eq!(refusal.mismatch_field(), expected_mismatch_field, "{err}");

        let msg = err.msg();
        assert!(
            msg.bytes().all(|b| (0x20..=0x7E).contains(&b)),
            "error message must be printable ASCII: {msg:?}"
        );
        assert!(
            msg.contains(&format!("retriable={expected_retriable}")),
            "missing retriable flag in {msg:?}"
        );
        if let Some(status) = expected_status {
            assert!(
                msg.contains(&format!("status={status}")),
                "missing status in {msg:?}"
            );
        } else {
            assert!(!msg.contains("status="), "unexpected status in {msg:?}");
        }
        if let Some(code) = expected_error_code {
            assert!(
                msg.contains(&format!("error_code={code}")),
                "missing error_code in {msg:?}"
            );
        }
        if let Some(field) = expected_mismatch_field {
            assert!(
                msg.contains(&format!("mismatch_field={field}")),
                "missing mismatch_field in {msg:?}"
            );
        }
    }

    #[test]
    fn types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ManagedQwpUpgradeRequest>();
        assert_send_sync::<ManagedUpgradeAccepted>();
    }

    #[test]
    fn build_golden_vector_headers_and_redacted_debug() {
        let binding = Arc::new(golden_binding());
        let expected_json = golden_canonical_json();
        let expected_b64 = Base64UrlUnpadded::encode_string(expected_json.as_bytes());
        assert!(!expected_b64.contains('='));

        let secret_token = "Bearer super-secret-oidc-token-xyz";
        let req = ManagedQwpUpgradeRequest::build(
            Arc::clone(&binding),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            2,
            Some("client-42"),
            Some("caf\u{e9} team"),
            Some(secret_token),
        )
        .expect("golden build must succeed");

        assert_eq!(req.target_path(), "/api/v4/write");
        assert_eq!(req.host_header(), "primary.example:9000");
        assert_eq!(req.encoded_binding(), expected_b64);
        assert_eq!(req.binding(), &binding);
        assert_eq!(req.expected_owned_by(), Some("caf%C3%A9%20team"));
        assert_eq!(req.max_version(), 2);

        let headers = req.extra_headers();
        assert_eq!(
            headers,
            &[
                ("X-QWP-Managed-Format", "mc/1".to_owned()),
                ("X-QWP-Managed-Binding", expected_b64),
                ("X-QWP-Request-Durable-Ack", "true".to_owned()),
                ("X-QWP-Max-Version", "2".to_owned()),
                ("X-QWP-Client-Id", "client-42".to_owned()),
                ("X-QWP-Owned-By", "caf%C3%A9%20team".to_owned()),
                ("Authorization", secret_token.to_owned()),
            ]
        );
        assert!(
            !headers.iter().any(|(name, _)| {
                name.eq_ignore_ascii_case("X-QuestDB-Identity")
                    || name.eq_ignore_ascii_case("X-QuestDB-Authority")
            }),
            "data-plane headers must never contain coordinator identity/authority"
        );

        let dbg = format!("{req:?}");
        assert!(
            !dbg.contains("super-secret-oidc-token-xyz"),
            "Debug output must redact Authorization secret: {dbg}"
        );
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn build_normalizes_paths_and_formats_ipv6_hosts() {
        let mut bare_root = golden_binding();
        bare_root.qwp_origin = ParsedQwpOrigin::parse("https://primary.example/").unwrap();
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(bare_root),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(req.target_path(), "/api/v4/write");
        assert_eq!(req.host_header(), "primary.example:443");

        let mut custom_path_ipv6 = golden_binding();
        custom_path_ipv6.qwp_origin =
            ParsedQwpOrigin::parse("wss://[2001:db8::1]:9443/tenant/v4/write").unwrap();
        custom_path_ipv6.tls_identity = TlsPeerName::parse("2001:db8::1").unwrap();
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(custom_path_ipv6),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(req.target_path(), "/tenant/v4/write");
        assert_eq!(req.host_header(), "[2001:db8::1]:9443");
    }

    #[test]
    fn build_rejects_header_capacity_below_16_kib_before_dial() {
        for cap in [0, 1, 8_192, MIN_HTTP_HEADER_CAPACITY_BYTES - 1] {
            let err = ManagedQwpUpgradeRequest::build(
                Arc::new(golden_binding()),
                cap,
                1,
                None,
                None,
                None,
            )
            .expect_err("undersized capacity must fail");
            assert_ascii_refusal(&err, false, None, Some("header_capacity_too_small"), None);
        }
    }

    #[test]
    fn build_enforces_exact_binding_size_boundary_before_dial() {
        // Construct a binding whose canonical JSON is exactly 4,096 bytes (5,462 base64url bytes).
        let base = golden_binding();
        let base_json_len = base.to_canonical_json().unwrap().len();
        let exact_extra = MAX_BINDING_CANONICAL_JSON_BYTES - base_json_len;
        let exact_path = format!("/{}", "a".repeat(exact_extra - 1));
        let mut at_limit = base.clone();
        at_limit.qwp_origin = ParsedQwpOrigin {
            raw: format!("wss://primary.example:9000{exact_path}"),
            host: "primary.example".to_owned(),
            port: 9000,
            path: Some(exact_path),
        };
        assert_eq!(
            at_limit.to_canonical_json().unwrap().len(),
            MAX_BINDING_CANONICAL_JSON_BYTES
        );
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(at_limit),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .expect("exact 4,096-byte canonical JSON (5,462-byte header) must succeed");
        assert_eq!(req.encoded_binding().len(), MAX_BINDING_HEADER_BYTES);

        // One byte over the 4,096-byte canonical JSON cap fails closed before dialing.
        let over_path = format!("/{}", "a".repeat(exact_extra));
        let mut oversized = base;
        oversized.qwp_origin = ParsedQwpOrigin {
            raw: format!("wss://primary.example:9000{over_path}"),
            host: "primary.example".to_owned(),
            port: 9000,
            path: Some(over_path),
        };
        assert!(oversized.to_canonical_json().is_err());

        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(oversized),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .expect_err("oversized binding must fail");
        assert_ascii_refusal(&err, false, None, Some("binding_too_large"), None);
    }

    #[test]
    fn build_enforces_capacity_cap_before_binding_and_path_validation() {
        let mut bad = golden_binding();
        bad.qwp_origin.path = Some("/bad\r\npath".to_owned());
        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(bad),
            MIN_HTTP_HEADER_CAPACITY_BYTES - 1,
            1,
            None,
            None,
            None,
        )
        .expect_err("capacity check must run first");
        assert_ascii_refusal(&err, false, None, Some("header_capacity_too_small"), None);
    }

    #[test]
    fn build_rejects_invalid_outbound_path_host_and_headers_with_config_error() {
        let mut bad_path = golden_binding();
        bad_path.qwp_origin.path = Some("/api/v4/write\r\nInjected: 1".to_owned());
        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(bad_path),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .expect_err("CR/LF path must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError);

        let mut no_slash_path = golden_binding();
        no_slash_path.qwp_origin.path = Some("api/v4/write".to_owned());
        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(no_slash_path),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .expect_err("relative path must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError);

        let mut bad_host = golden_binding();
        bad_host.qwp_origin.host = "primary.example\r\nEvil: 1".to_owned();
        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(bad_host),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .expect_err("CR/LF host must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError);

        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            Some("bad\r\nclient"),
            None,
            None,
        )
        .expect_err("CR/LF client_id must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError);

        let secret_with_ctrl = "Bearer top-secret-value\x00";
        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            Some(secret_with_ctrl),
        )
        .expect_err("NUL auth header must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            !err.msg().contains("top-secret-value"),
            "ConfigError must not echo raw Authorization secret: {err}"
        );

        for bad_owner in ["", "   ", "team\na", "team\x7fa", "team\x00a"] {
            let err = ManagedQwpUpgradeRequest::build(
                Arc::new(golden_binding()),
                MIN_HTTP_HEADER_CAPACITY_BYTES,
                1,
                None,
                Some(bad_owner),
                None,
            )
            .expect_err("invalid owned_by must fail");
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }

        let err = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            0,
            None,
            None,
            None,
        )
        .expect_err("max_version=0 must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn outbound_validator_forbids_coordinator_headers() {
        for forbidden in [
            ("X-QuestDB-Identity", "client-a"),
            ("x-questdb-identity", "client-a"),
            ("X-QuestDB-Authority", AUTH_ID_1),
            ("x-questdb-authority", AUTH_ID_1),
        ] {
            let err = validate_managed_outbound_headers(&[forbidden])
                .expect_err("coordinator headers must be forbidden");
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }

        validate_managed_outbound_headers(&[
            ("X-QWP-Managed-Format", "mc/1"),
            ("X-QWP-Request-Durable-Ack", "true"),
        ])
        .expect("valid data-plane headers must pass");
    }

    #[test]
    fn validate_101_accepts_minimal_and_full_valid_headers() {
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            2,
            None,
            None,
            None,
        )
        .unwrap();

        // Minimal required headers: optional version/batch-size default to (1, 0),
        // and X-QWP-Owned-By is ignored when unset (even if repeated).
        let accepted = req
            .validate_101_headers(&[
                ("x-qwp-managed-format", " mc/1 \t"),
                ("X-QWP-Durable-Ack", "ENABLED"),
                ("X-QWP-Managed-Binding", req.encoded_binding()),
                ("X-QWP-Owned-By", "ignored-1"),
                ("X-QWP-Owned-By", "ignored-2"),
            ])
            .expect("minimal valid 101 must succeed");
        assert_eq!(
            accepted,
            ManagedUpgradeAccepted {
                negotiated_version: 1,
                server_max_batch_size: 0,
            }
        );

        // Full headers with configured owned_by, explicit version, and max batch size.
        let req_owned = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            2,
            None,
            Some("caf\u{e9} team"),
            None,
        )
        .unwrap();
        let accepted = req_owned
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", req_owned.encoded_binding()),
                ("x-qwp-owned-by", "caf%C3%A9%20team"),
                ("X-QWP-Version", "2"),
                ("X-QWP-Max-Batch-Size", "1048576"),
            ])
            .expect("full valid 101 must succeed");
        assert_eq!(
            accepted,
            ManagedUpgradeAccepted {
                negotiated_version: 2,
                server_max_batch_size: 1_048_576,
            }
        );
    }

    #[test]
    fn validate_101_enforces_required_format_and_durable_ack_uniqueness() {
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .unwrap();
        let b = req.encoded_binding();

        // Missing X-QWP-Managed-Format
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("missing_managed_format"), None);

        // Duplicate X-QWP-Managed-Format
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("x-qwp-managed-format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
            ])
            .unwrap_err();
        assert_ascii_refusal(
            &err,
            true,
            Some(101),
            Some("duplicate_managed_format"),
            None,
        );

        // Wrong X-QWP-Managed-Format (case-sensitive and rejects trailing CR/LF)
        for bad_fmt in ["MC/1", "mc/2", "", "mc/1\r\n"] {
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", bad_fmt),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", b),
                ])
                .unwrap_err();
            assert_ascii_refusal(&err, true, Some(101), Some("unsupported_format"), None);
        }

        // Missing X-QWP-Durable-Ack
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Managed-Binding", b),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("durable_ack_not_enabled"), None);

        // Duplicate X-QWP-Durable-Ack
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("x-qwp-durable-ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("durable_ack_not_enabled"), None);

        // Disallowed X-QWP-Durable-Ack values
        for bad_ack in [
            "local",
            "local,replicated",
            "replicated",
            "true",
            "",
            "enabled\n",
        ] {
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", bad_ack),
                    ("X-QWP-Managed-Binding", b),
                ])
                .unwrap_err();
            assert_ascii_refusal(&err, true, Some(101), Some("durable_ack_not_enabled"), None);
        }
    }

    #[test]
    fn validate_101_enforces_binding_uniqueness_unpadded_and_11_field_mismatch_order() {
        let base = golden_binding();
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(base.clone()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .unwrap();
        let b = req.encoded_binding();

        // Missing binding
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("missing_managed_binding"), None);

        // Duplicate binding
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
                ("x-qwp-managed-binding", b),
            ])
            .unwrap_err();
        assert_ascii_refusal(
            &err,
            true,
            Some(101),
            Some("duplicate_managed_binding"),
            None,
        );

        // Padded base64url / standard base64 with '=' or '+'/'/' / invalid base64url / non-canonical JSON.
        let canonical = base.to_canonical_json().unwrap();
        let padded = format!("{b}=");
        let spaced_json = format!(" {canonical} ");
        let non_canonical = Base64UrlUnpadded::encode_string(spaced_json.as_bytes());
        for bad_echo in [padded.as_str(), non_canonical.as_str(), "!!!"] {
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", bad_echo),
                ])
                .unwrap_err();
            assert_ascii_refusal(&err, true, Some(101), Some("binding_mismatch"), None);
        }

        // Standard Base64 (with '=' padding and '+'/'/') for a binding whose JSON length % 3 != 0.
        let mut pad_binding = base.clone();
        pad_binding.scope.cluster = "prod-eu~1".to_owned();
        let pad_req = ManagedQwpUpgradeRequest::build(
            Arc::new(pad_binding.clone()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            1,
            None,
            None,
            None,
        )
        .unwrap();
        let pad_canonical = pad_binding.to_canonical_json().unwrap();
        let std_b64 = Base64::encode_string(pad_canonical.as_bytes());
        assert_ne!(std_b64, pad_req.encoded_binding());
        assert!(std_b64.contains('='));
        let err = pad_req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", &std_b64),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("binding_mismatch"), None);

        // Exact 11-field mismatch reporting order.
        let mut cases: Vec<(&'static str, Binding)> = Vec::new();
        {
            let mut m = base.clone();
            m.scope.authority_id = AUTH_ID_2.to_owned();
            cases.push(("scope", m));
        }
        {
            let mut m = base.clone();
            m.scope.cluster = "other-cluster".to_owned();
            cases.push(("scope", m));
        }
        {
            let mut m = base.clone();
            m.scope.storage_namespace = NS_2.to_owned();
            cases.push(("scope", m));
        }
        {
            let mut m = base.clone();
            m.database_id = DB_ID_2.to_owned();
            cases.push(("database_id", m));
        }
        {
            let mut m = base.clone();
            m.active_intent.operation_id = "op-intent-2".to_owned();
            cases.push(("active_intent", m));
        }
        {
            let mut m = base.clone();
            m.active_intent.intent_digest = DIGEST_2.to_owned();
            cases.push(("active_intent", m));
        }
        {
            let mut m = base.clone();
            m.epoch = nz(8);
            cases.push(("epoch", m));
        }
        {
            let mut m = base.clone();
            m.grant.operation_id = "op-grant-2".to_owned();
            cases.push(("grant.operation_id", m));
        }
        {
            let mut m = base.clone();
            m.grant.order = nz(43);
            cases.push(("grant.order", m));
        }
        {
            let mut m = base.clone();
            m.grant.owner.node_id = NODE_ID_2.to_owned();
            cases.push(("grant.owner.node_id", m));
        }
        {
            let mut m = base.clone();
            m.grant.owner.generation = nz(4);
            cases.push(("grant.owner.generation", m));
        }
        {
            let mut m = base.clone();
            m.endpoint_revision = nz(10);
            cases.push(("endpoint_revision", m));
        }
        {
            let mut m = base.clone();
            m.qwp_origin = ParsedQwpOrigin::parse("wss://other.example:9000").unwrap();
            cases.push(("qwp_origin", m));
        }
        {
            let mut m = base.clone();
            m.tls_identity = TlsPeerName::parse("other.example").unwrap();
            cases.push(("tls_identity", m));
        }

        for (expected_field, mutated) in cases {
            let echoed = mutated.to_managed_header_value().unwrap();
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", &echoed),
                ])
                .unwrap_err();
            assert_ascii_refusal(
                &err,
                true,
                Some(101),
                Some("binding_mismatch"),
                Some(expected_field),
            );
        }

        // Multiple differing fields must report the earliest field in 11-field order.
        let mut multi = base;
        multi.epoch = nz(99);
        multi.endpoint_revision = nz(99);
        multi.tls_identity = TlsPeerName::parse("other.example").unwrap();
        let echoed = multi.to_managed_header_value().unwrap();
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", &echoed),
            ])
            .unwrap_err();
        assert_ascii_refusal(
            &err,
            true,
            Some(101),
            Some("binding_mismatch"),
            Some("epoch"),
        );
    }

    #[test]
    fn validate_101_enforces_configured_owned_by_and_optional_numeric_headers() {
        let req = ManagedQwpUpgradeRequest::build(
            Arc::new(golden_binding()),
            MIN_HTTP_HEADER_CAPACITY_BYTES,
            2,
            None,
            Some("caf\u{e9} team"),
            None,
        )
        .unwrap();
        let b = req.encoded_binding();

        // Missing configured X-QWP-Owned-By
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("owned_by_mismatch"), None);

        // Duplicate configured X-QWP-Owned-By
        let err = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
                ("X-QWP-Owned-By", "caf%C3%A9%20team"),
                ("x-qwp-owned-by", "caf%C3%A9%20team"),
            ])
            .unwrap_err();
        assert_ascii_refusal(&err, true, Some(101), Some("owned_by_mismatch"), None);

        // Mismatched configured X-QWP-Owned-By (including lowercase hex)
        for bad_owner in ["other", "caf%c3%a9%20team", "caf\u{e9} team"] {
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", b),
                    ("X-QWP-Owned-By", bad_owner),
                ])
                .unwrap_err();
            assert_ascii_refusal(&err, true, Some(101), Some("owned_by_mismatch"), None);
        }

        // Invalid X-QWP-Version
        for bad_ver in ["", "0", "3", "+1", "-1", "256", "abc", "1\r\n"] {
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", b),
                    ("X-QWP-Owned-By", "caf%C3%A9%20team"),
                    ("X-QWP-Version", bad_ver),
                ])
                .unwrap_err();
            assert_ascii_refusal(&err, true, Some(101), Some("invalid_qwp_version"), None);
        }

        // Invalid X-QWP-Max-Batch-Size
        for bad_batch in [
            "",
            "-1",
            "+100",
            "abc",
            "99999999999999999999999999999999999999",
            "1024\n",
        ] {
            let err = req
                .validate_101_headers(&[
                    ("X-QWP-Managed-Format", "mc/1"),
                    ("X-QWP-Durable-Ack", "enabled"),
                    ("X-QWP-Managed-Binding", b),
                    ("X-QWP-Owned-By", "caf%C3%A9%20team"),
                    ("X-QWP-Max-Batch-Size", bad_batch),
                ])
                .unwrap_err();
            assert_ascii_refusal(&err, true, Some(101), Some("invalid_max_batch_size"), None);
        }

        // Zero X-QWP-Max-Batch-Size is valid (represents no positive cap).
        let accepted = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
                ("X-QWP-Owned-By", "caf%C3%A9%20team"),
                ("X-QWP-Max-Batch-Size", "0"),
            ])
            .unwrap();
        assert_eq!(accepted.server_max_batch_size, 0);

        // Duplicate optional numeric headers follow standard first-header matching.
        let accepted = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
                ("X-QWP-Owned-By", "caf%C3%A9%20team"),
                ("X-QWP-Version", "2"),
                ("x-qwp-version", "1"),
                ("X-QWP-Max-Batch-Size", "4096"),
                ("x-qwp-max-batch-size", "8192"),
            ])
            .unwrap();
        assert_eq!(
            accepted,
            ManagedUpgradeAccepted {
                negotiated_version: 2,
                server_max_batch_size: 4096,
            }
        );

        // Even if a trailing duplicate would fail parsing/range checks, the first match wins.
        let accepted = req
            .validate_101_headers(&[
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", b),
                ("X-QWP-Owned-By", "caf%C3%A9%20team"),
                ("X-QWP-Version", "1"),
                ("x-qwp-version", "99"),
                ("X-QWP-Max-Batch-Size", "2048"),
                ("x-qwp-max-batch-size", "not-a-number"),
            ])
            .unwrap();
        assert_eq!(
            accepted,
            ManagedUpgradeAccepted {
                negotiated_version: 1,
                server_max_batch_size: 2048,
            }
        );
    }

    #[test]
    fn sanitize_error_code_filters_printable_ascii_and_caps_at_128_bytes() {
        assert_eq!(sanitize_error_code(&[]), None);
        assert_eq!(
            sanitize_error_code(&[("X-QuestDB-Error-Code", "   \t\r\n  ")]),
            None
        );

        // First non-empty trimmed header wins.
        assert_eq!(
            sanitize_error_code(&[
                ("X-QuestDB-Error-Code", "   "),
                ("x-questdb-error-code", "  superseded  "),
                ("X-QuestDB-Error-Code", "ignored_second"),
            ]),
            Some("superseded".to_owned())
        );

        // Strips NUL, CR, LF, ESC, DEL, and non-ASCII UTF-8; keeps internal ASCII spaces.
        assert_eq!(
            sanitize_error_code(&[(
                "X-QuestDB-Error-Code",
                " \x00stale\r\n \x1b[31mincarnation\u{00E9}\u{202E}\x7f "
            )]),
            Some("stale [31mincarnation".to_owned())
        );

        // Only non-printable/non-ASCII yields None.
        assert_eq!(
            sanitize_error_code(&[("X-QuestDB-Error-Code", "\x00\x01\u{00E9}\x7f")]),
            None
        );

        // Exact 128-byte cap.
        let exact = "a".repeat(MAX_ERROR_CODE_BYTES);
        assert_eq!(
            sanitize_error_code(&[("X-QuestDB-Error-Code", &exact)]),
            Some(exact)
        );
        let over = format!("{}Z", "b".repeat(MAX_ERROR_CODE_BYTES));
        assert_eq!(
            sanitize_error_code(&[("X-QuestDB-Error-Code", &over)]),
            Some("b".repeat(MAX_ERROR_CODE_BYTES))
        );
    }

    #[test]
    fn classify_non_101_handles_auth_redirects_and_verified_retriable_formula() {
        // 401 with invalid_token allows token refresh.
        let err_401_refresh = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[(
                "WWW-Authenticate",
                "Bearer realm=\"questdb\", error=\"invalid_token\"",
            )],
            b"",
            Some("Bearer expired-token"),
        );
        assert_eq!(err_401_refresh.code(), ErrorCode::AuthError);
        assert_eq!(err_401_refresh.ws_http_status(), Some(401));
        assert!(err_401_refresh.managed_handshake_refusal().is_none());
        assert!(err_401_refresh.upgrade_401_allows_token_refresh());

        // 401 with insufficient_scope does not allow token refresh.
        let err_401_scope = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[("WWW-Authenticate", "Bearer error=\"insufficient_scope\"")],
            b"",
            Some("Bearer scoped-token"),
        );
        assert_eq!(err_401_scope.code(), ErrorCode::AuthError);
        assert!(!err_401_scope.upgrade_401_allows_token_refresh());

        // 403 redacts credential echoed in text/plain body.
        let secret = "sentinel-secret-token";
        let body = format!("owned_by refused [Authorization: Bearer {secret}]");
        let len_str = body.len().to_string();
        let err_403 = ManagedQwpUpgradeRequest::classify_non_101(
            403,
            &[
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", &len_str),
            ],
            body.as_bytes(),
            Some(&format!("Bearer {secret}")),
        );
        assert_eq!(err_403.code(), ErrorCode::AuthError);
        assert_eq!(err_403.ws_http_status(), Some(403));
        assert!(!err_403.msg().contains(secret), "{err_403}");
        assert!(
            err_403.msg().contains(
                "[reason=owned_by refused [Authorization: Bearer [redacted credential]]]"
            ),
            "{err_403}"
        );

        // Non-text/plain or truncated 403 bodies are ignored without panicking.
        let err_403_json = ManagedQwpUpgradeRequest::classify_non_101(
            403,
            &[
                ("Content-Type", "application/json"),
                ("Content-Length", "16"),
            ],
            br#"{"err":"secret"}"#,
            Some("Bearer secret"),
        );
        assert_eq!(err_403_json.code(), ErrorCode::AuthError);
        assert!(!err_403_json.msg().contains("[reason="));

        let err_403_truncated = ManagedQwpUpgradeRequest::classify_non_101(
            403,
            &[("Content-Type", "text/plain"), ("Content-Length", "9999")],
            b"short",
            None,
        );
        assert_eq!(err_403_truncated.code(), ErrorCode::AuthError);
        assert!(!err_403_truncated.msg().contains("[reason="));

        // 3xx redirects are strictly non-retriable.
        for status in [300, 301, 302, 307, 308, 399] {
            let err = ManagedQwpUpgradeRequest::classify_non_101(
                status,
                &[("Location", "https://evil.example/write")],
                b"",
                None,
            );
            assert_ascii_refusal(&err, false, Some(status), None, None);
        }

        // 409 / 421 / 429 / 5xx without unsupported_configuration -> retriable = true.
        for (status, code) in [
            (409, Some("superseded")),
            (409, Some("identity_conflict")),
            (409, Some("authority_mismatch")),
            (409, Some("stale_incarnation")),
            (409, Some("intent_conflict")),
            (409, Some("revision_conflict")),
            (421, None),
            (429, None),
            (429, Some("capacity_exhausted")),
            (500, None),
            (502, None),
            (503, Some("authority_unavailable")),
            (504, None),
            (599, None),
        ] {
            let headers: Vec<(&str, &str)> = code
                .map(|c| vec![("X-QuestDB-Error-Code", c)])
                .unwrap_or_default();
            let err = ManagedQwpUpgradeRequest::classify_non_101(status, &headers, b"", None);
            assert_ascii_refusal(&err, true, Some(status), code, None);
        }

        // 500, 503, 409, 421, 429 with unsupported_configuration -> retriable = false.
        for status in [409, 421, 429, 500, 503] {
            let err = ManagedQwpUpgradeRequest::classify_non_101(
                status,
                &[("X-QuestDB-Error-Code", "unsupported_configuration")],
                b"",
                None,
            );
            assert_ascii_refusal(
                &err,
                false,
                Some(status),
                Some("unsupported_configuration"),
                None,
            );
        }

        // Other 4xx statuses -> retriable = false.
        for (status, code) in [
            (400, Some("invalid_message")),
            (400, Some("unsupported_format")),
            (404, None),
            (405, None),
            (413, None),
            (415, None),
            (422, None),
            (426, None),
        ] {
            let headers: Vec<(&str, &str)> = code
                .map(|c| vec![("X-QuestDB-Error-Code", c)])
                .unwrap_or_default();
            let err = ManagedQwpUpgradeRequest::classify_non_101(status, &headers, b"", None);
            assert_ascii_refusal(&err, false, Some(status), code, None);
        }
    }

    #[test]
    fn classify_non_101_joins_multiple_www_authenticate_headers_and_caps_auth_bodies() {
        // Multiple WWW-Authenticate headers are joined in order so Bearer challenge after Basic is parsed.
        let err_401_multi_refresh = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[
                ("WWW-Authenticate", "Basic realm=\"qdb\""),
                ("www-authenticate", "Bearer error=\"invalid_token\""),
            ],
            b"",
            Some("Bearer expired-token"),
        );
        assert_eq!(err_401_multi_refresh.code(), ErrorCode::AuthError);
        assert_eq!(err_401_multi_refresh.ws_http_status(), Some(401));
        assert!(err_401_multi_refresh.upgrade_401_allows_token_refresh());
        assert!(
            err_401_multi_refresh
                .msg()
                .contains("[error=invalid_token]"),
            "{err_401_multi_refresh}"
        );

        let err_401_multi_scope = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[
                ("WWW-Authenticate", "Basic realm=\"qdb\""),
                ("www-authenticate", "Bearer error=\"insufficient_scope\""),
            ],
            b"",
            Some("Bearer scoped-token"),
        );
        assert_eq!(err_401_multi_scope.code(), ErrorCode::AuthError);
        assert!(!err_401_multi_scope.upgrade_401_allows_token_refresh());
        assert!(
            err_401_multi_scope
                .msg()
                .contains("[error=insufficient_scope]"),
            "{err_401_multi_scope}"
        );

        // Credential straddling the 4,096-byte body cap (or 256-char display cap) is redacted before truncation.
        let secret = "sentinel-secret-token";
        let auth = format!("Bearer {secret}");
        for (status, padding) in [
            (403, "\u{7}".repeat(4_088)),
            (401, " ".repeat(4_088)),
            (403, "x".repeat(245)),
        ] {
            let body = format!("{padding}{secret}");
            let len_str = body.len().to_string();
            let err = ManagedQwpUpgradeRequest::classify_non_101(
                status,
                &[
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Content-Length", &len_str),
                ],
                body.as_bytes(),
                Some(&auth),
            );
            assert_eq!(err.code(), ErrorCode::AuthError);
            assert_eq!(err.ws_http_status(), Some(status));
            assert!(err.msg().contains("[reason="), "{err}");
            assert!(!err.msg().contains("sentinel"), "{err}");
            assert!(!err.msg().contains("secret"), "{err}");
            assert!(!err.msg().contains("token"), "{err}");
            if padding.starts_with(' ') {
                assert!(
                    err.msg().contains("[reason=[redacte]"),
                    "expected truncated redaction marker, got: {err}"
                );
            } else if padding.starts_with('\u{7}') {
                assert!(
                    err.msg().contains("[reason=[redacted credential]]"),
                    "control-byte padding stripped before truncation keeps full redaction marker, got: {err}"
                );
            }
        }

        // Multi-byte UTF-8 character (valid 2-byte and invalid byte -> 3-byte U+FFFD) straddling byte 4,096
        // must truncate on a valid char boundary without panicking.
        let prefix = "x".repeat(4_095);
        let tails: [&[u8]; 2] = ["\u{00E9} tail".as_bytes(), b"\xff tail"];
        for tail in tails {
            let body = [prefix.as_bytes(), tail].concat();
            let len_str = body.len().to_string();
            let err = ManagedQwpUpgradeRequest::classify_non_101(
                403,
                &[("Content-Type", "text/plain"), ("Content-Length", &len_str)],
                &body,
                None,
            );
            assert_eq!(err.code(), ErrorCode::AuthError);
            assert_eq!(
                err.msg(),
                format!(
                    "WebSocket upgrade authentication failed: HTTP status 403 [reason={}...]",
                    "x".repeat(253)
                )
            );
        }

        // Leading whitespace trimmed after the 4,096-byte char-boundary cut proves truncation occurs right before '\u{00E9}'.
        let boundary_body = format!("{}ab\u{00E9} tail", " ".repeat(4_093));
        assert_eq!(boundary_body.as_bytes()[4_095], 0xC3);
        let len_str = boundary_body.len().to_string();
        let err = ManagedQwpUpgradeRequest::classify_non_101(
            403,
            &[("Content-Type", "text/plain"), ("Content-Length", &len_str)],
            boundary_body.as_bytes(),
            None,
        );
        assert_eq!(err.code(), ErrorCode::AuthError);
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 403 [reason=ab]"
        );
    }

    #[test]
    fn classify_101_framing_error_returns_retriable_101_with_sanitized_ascii() {
        let err =
            ManagedQwpUpgradeRequest::classify_101_framing_error("bad\r\nheader\u{00E9}\x00frame");
        assert_ascii_refusal(&err, true, Some(101), None, None);
        assert_eq!(err.ws_http_status(), Some(101));
        assert_eq!(
            err.msg(),
            "Managed QWP handshake refused: HTTP 101 framing validation failed: badheaderframe [status=101, retriable=true]"
        );

        // Empty, whitespace-only, or non-printable-only details omit the ": " separator.
        for empty_detail in ["", "   ", "\r\n\u{00E9}\x00", " \x00\x7f "] {
            let err = ManagedQwpUpgradeRequest::classify_101_framing_error(empty_detail);
            assert_ascii_refusal(&err, true, Some(101), None, None);
            assert_eq!(err.ws_http_status(), Some(101));
            assert_eq!(
                err.msg(),
                "Managed QWP handshake refused: HTTP 101 framing validation failed [status=101, retriable=true]"
            );
        }

        // Exact 256-byte printable ASCII detail is kept intact; longer details are capped at 256 bytes.
        let exact = "y".repeat(256);
        let err_exact = ManagedQwpUpgradeRequest::classify_101_framing_error(&exact);
        assert_ascii_refusal(&err_exact, true, Some(101), None, None);
        assert_eq!(err_exact.ws_http_status(), Some(101));
        assert_eq!(
            err_exact.msg(),
            format!(
                "Managed QWP handshake refused: HTTP 101 framing validation failed: {exact} [status=101, retriable=true]"
            )
        );

        let over = format!("{}TAIL", "x".repeat(256));
        let err_over = ManagedQwpUpgradeRequest::classify_101_framing_error(&over);
        assert_ascii_refusal(&err_over, true, Some(101), None, None);
        assert_eq!(err_over.ws_http_status(), Some(101));
        assert!(!err_over.msg().contains("TAIL"), "{err_over}");
        assert_eq!(
            err_over.msg(),
            format!(
                "Managed QWP handshake refused: HTTP 101 framing validation failed: {} [status=101, retriable=true]",
                "x".repeat(256)
            )
        );
    }

    #[test]
    fn classify_non_101_redacts_credentials_in_headers_and_across_control_bytes() {
        let secret = "SUPER_SECRET_TOKEN_987654";
        let auth = format!("Bearer {secret}");

        // 1. Echoed credential in WWW-Authenticate Bearer error (both direct and BEL-split).
        for echoed in [
            format!("Bearer error=\"{secret}\""),
            "Bearer error=\"SUPER_SECRET_\x07TOKEN_987654\"".to_owned(),
        ] {
            let err = ManagedQwpUpgradeRequest::classify_non_101(
                401,
                &[("WWW-Authenticate", echoed.as_str())],
                b"",
                Some(&auth),
            );
            assert_eq!(err.code(), ErrorCode::AuthError);
            assert!(!err.msg().contains(secret), "leaked in msg: {}", err.msg());
            assert_eq!(err.bearer_challenge_error(), Some("[redacted credential]"));
        }

        // 2. Echoed credential in X-QuestDB-Error-Code (direct and BEL-split, before truncation).
        for echoed in [
            format!("err_{secret}_tail"),
            "err_SUPER_SECRET_\x07TOKEN_987654_tail".to_owned(),
        ] {
            let err = ManagedQwpUpgradeRequest::classify_non_101(
                409,
                &[("X-QuestDB-Error-Code", echoed.as_str())],
                b"",
                Some(&auth),
            );
            assert_eq!(err.code(), ErrorCode::ManagedHandshakeRefused);
            assert!(!err.msg().contains(secret), "leaked in msg: {}", err.msg());
            let code = err
                .managed_handshake_refusal()
                .and_then(|r| r.error_code())
                .expect("error_code present");
            assert!(!code.contains(secret), "leaked in error_code: {code}");
            assert!(
                code.contains("[redacted credential]"),
                "expected redaction: {code}"
            );
        }

        // 3. BEL-split credential in text/plain rejection body cannot evade redaction.
        let body = b"bad token SUPER_SECRET_\x07TOKEN_987654 rejected";
        let len_str = body.len().to_string();
        let err = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[("Content-Type", "text/plain"), ("Content-Length", &len_str)],
            body,
            Some(&auth),
        );
        assert_eq!(err.code(), ErrorCode::AuthError);
        assert!(!err.msg().contains(secret), "leaked in body: {}", err.msg());
        assert!(
            err.msg()
                .contains("[reason=bad token [redacted credential] rejected]"),
            "unexpected body diagnostic: {}",
            err.msg()
        );
    }

    #[test]
    fn classify_non_101_decides_refresh_and_retriability_before_redaction() {
        // 1. Opaque token "token" overlaps with "invalid_token": diagnostic is redacted,
        //    yet 401 token refresh remains permitted.
        let err_401_refresh = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[("WWW-Authenticate", "Bearer error=\"invalid_token\"")],
            b"",
            Some("Bearer token"),
        );
        assert_eq!(err_401_refresh.code(), ErrorCode::AuthError);
        assert!(
            err_401_refresh.upgrade_401_allows_token_refresh(),
            "401 invalid_token must still allow refresh when credential overlaps token text"
        );
        assert_eq!(
            err_401_refresh.bearer_challenge_error(),
            Some("invalid_[redacted credential]")
        );
        assert!(!err_401_refresh.msg().contains("invalid_token"));

        // 2. Opaque token "scope" overlaps with "insufficient_scope": refresh remains denied.
        let err_401_scope = ManagedQwpUpgradeRequest::classify_non_101(
            401,
            &[("WWW-Authenticate", "Bearer error=\"insufficient_scope\"")],
            b"",
            Some("Bearer scope"),
        );
        assert!(!err_401_scope.upgrade_401_allows_token_refresh());
        assert_eq!(
            err_401_scope.bearer_challenge_error(),
            Some("insufficient_[redacted credential]")
        );

        // 3. Opaque token "configuration" overlaps with "unsupported_configuration":
        //    refusal stays terminal (non-retriable) while diagnostic remains redacted.
        let err_500_terminal = ManagedQwpUpgradeRequest::classify_non_101(
            500,
            &[("X-QuestDB-Error-Code", "unsupported_configuration")],
            b"",
            Some("Bearer configuration"),
        );
        assert_eq!(err_500_terminal.code(), ErrorCode::ManagedHandshakeRefused);
        let refusal = err_500_terminal
            .managed_handshake_refusal()
            .expect("structured refusal");
        assert!(
            !refusal.is_retriable(),
            "unsupported_configuration must remain non-retriable when credential overlaps code text"
        );
        assert_eq!(
            refusal.error_code(),
            Some("unsupported_[redacted credential]")
        );
        assert!(!err_500_terminal.msg().contains("unsupported_configuration"));
    }
}
