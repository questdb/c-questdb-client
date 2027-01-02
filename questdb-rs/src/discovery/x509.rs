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

//! Leaf-only X.509 DER `id-ce-subjectAltName` (`2.5.29.17`) parser and
//! `X-QuestDB-Identity` selector for coordinator mTLS certificates.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::discovery::types::MAX_SAN_LEN;
use crate::error::{Error, ErrorCode, Result};

/// DER-encoded OID bytes for `id-ce-subjectAltName` (`2.5.29.17`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

// TBSCertificate context-specific tags.
const TAG_TBS_VERSION: u8 = 0xA0;
const TAG_TBS_ISSUER_UNIQUE_ID: u8 = 0x81;
const TAG_TBS_SUBJECT_UNIQUE_ID: u8 = 0x82;
const TAG_TBS_EXTENSIONS: u8 = 0xA3;

// GeneralName context-specific tags (RFC 5280 section 4.2.1.6).
const TAG_GN_OTHER_NAME: u8 = 0xA0;
const TAG_GN_RFC822_NAME: u8 = 0x81;
const TAG_GN_DNS_NAME: u8 = 0x82;
const TAG_GN_X400_ADDRESS: u8 = 0xA3;
const TAG_GN_DIRECTORY_NAME: u8 = 0xA4;
const TAG_GN_EDI_PARTY_NAME: u8 = 0xA5;
const TAG_GN_URI: u8 = 0x86;
const TAG_GN_IP_ADDRESS: u8 = 0x87;
const TAG_GN_REGISTERED_ID: u8 = 0x88;

// Constructed encodings of supported primitive SAN tags (rejected).
const TAG_GN_DNS_NAME_CONSTRUCTED: u8 = 0xA2;
const TAG_GN_URI_CONSTRUCTED: u8 = 0xA6;
const TAG_GN_IP_ADDRESS_CONSTRUCTED: u8 = 0xA7;

fn coord_tls_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::TlsError, msg).with_coordinator_tls_error()
}

fn is_printable_non_ws_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (0x21..=0x7E).contains(&b))
}

/// Extracted supported Subject Alternative Name entries from a leaf certificate.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LeafSans {
    pub dns_names: Vec<String>,
    pub uris: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
}

struct DerReader<'a> {
    bytes: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.bytes.first().copied()
    }

    fn expect_eof(&self, context: &str) -> Result<()> {
        if !self.bytes.is_empty() {
            return Err(coord_tls_err(format!(
                "invalid leaf certificate DER: trailing bytes after {context}"
            )));
        }
        Ok(())
    }

    /// Reads one canonical DER TLV, rejecting high-tag-number tags, indefinite lengths,
    /// non-minimal definite lengths, and truncated bodies.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        if self.bytes.len() < 2 {
            return Err(coord_tls_err(
                "invalid leaf certificate DER: truncated TLV header",
            ));
        }
        let tag = self.bytes[0];
        if (tag & 0x1F) == 0x1F {
            return Err(coord_tls_err(
                "invalid leaf certificate DER: high-tag-number encoding is not supported",
            ));
        }

        let len_byte = self.bytes[1];
        let (header_len, value_len) = if len_byte < 0x80 {
            (2usize, len_byte as usize)
        } else if len_byte == 0x80 {
            return Err(coord_tls_err(
                "invalid leaf certificate DER: indefinite length encoding is not allowed",
            ));
        } else {
            let num_octets = (len_byte & 0x7F) as usize;
            // Certificates are capped at 1 MiB, so 4 length octets already exceed any valid input
            // while remaining safe on 32-bit platforms.
            if num_octets == 0 || num_octets > 4 {
                return Err(coord_tls_err(
                    "invalid leaf certificate DER: length octet count out of range",
                ));
            }
            let header_len = 2usize.checked_add(num_octets).ok_or_else(|| {
                coord_tls_err("invalid leaf certificate DER: TLV header length overflow")
            })?;
            if self.bytes.len() < header_len {
                return Err(coord_tls_err(
                    "invalid leaf certificate DER: truncated long-form length",
                ));
            }
            if self.bytes[2] == 0x00 {
                return Err(coord_tls_err(
                    "invalid leaf certificate DER: non-minimal leading zero in length",
                ));
            }
            let mut len_u32 = 0u32;
            for &b in &self.bytes[2..header_len] {
                len_u32 = (len_u32 << 8) | u32::from(b);
            }
            if len_u32 < 0x80 {
                return Err(coord_tls_err(
                    "invalid leaf certificate DER: non-minimal long-form length under 128",
                ));
            }
            let value_len = usize::try_from(len_u32).map_err(|_| {
                coord_tls_err("invalid leaf certificate DER: length exceeds platform address space")
            })?;
            (header_len, value_len)
        };

        let end = header_len
            .checked_add(value_len)
            .ok_or_else(|| coord_tls_err("invalid leaf certificate DER: TLV size overflow"))?;
        if end > self.bytes.len() {
            return Err(coord_tls_err(
                "invalid leaf certificate DER: TLV length exceeds remaining bytes",
            ));
        }
        let value = &self.bytes[header_len..end];
        self.bytes = &self.bytes[end..];
        Ok((tag, value))
    }

    fn expect_tag(&mut self, expected: u8, context: &str) -> Result<&'a [u8]> {
        let (tag, value) = self.read_tlv()?;
        if tag != expected {
            return Err(coord_tls_err(format!(
                "invalid leaf certificate DER: unexpected tag 0x{tag:02x} in {context}"
            )));
        }
        Ok(value)
    }
}

/// Parses `id-ce-subjectAltName` (`2.5.29.17`) strictly from one leaf X.509 DER certificate.
pub(crate) fn parse_leaf_sans(cert_der: &[u8]) -> Result<LeafSans> {
    let mut root = DerReader::new(cert_der);
    let cert_body = root.expect_tag(TAG_SEQUENCE, "Certificate")?;
    root.expect_eof("Certificate")?;

    let mut cert = DerReader::new(cert_body);
    let tbs_body = cert.expect_tag(TAG_SEQUENCE, "TBSCertificate")?;
    let _sig_alg = cert.expect_tag(TAG_SEQUENCE, "Certificate.signatureAlgorithm")?;
    let _sig_val = cert.expect_tag(TAG_BIT_STRING, "Certificate.signatureValue")?;
    cert.expect_eof("Certificate body")?;

    let mut tbs = DerReader::new(tbs_body);

    // Optional version [0] EXPLICIT INTEGER.
    if tbs.peek_tag() == Some(TAG_TBS_VERSION) {
        let version_explicit = tbs.expect_tag(TAG_TBS_VERSION, "TBSCertificate.version")?;
        let mut version_reader = DerReader::new(version_explicit);
        let _version_int = version_reader.expect_tag(TAG_INTEGER, "TBSCertificate.version")?;
        version_reader.expect_eof("TBSCertificate.version")?;
    }

    let _serial = tbs.expect_tag(TAG_INTEGER, "TBSCertificate.serialNumber")?;
    let _tbs_sig = tbs.expect_tag(TAG_SEQUENCE, "TBSCertificate.signature")?;
    let _issuer = tbs.expect_tag(TAG_SEQUENCE, "TBSCertificate.issuer")?;
    let _validity = tbs.expect_tag(TAG_SEQUENCE, "TBSCertificate.validity")?;
    let _subject = tbs.expect_tag(TAG_SEQUENCE, "TBSCertificate.subject")?;
    let _spki = tbs.expect_tag(TAG_SEQUENCE, "TBSCertificate.subjectPublicKeyInfo")?;

    // Optional trailing fields must appear at most once and in strict tag order:
    // issuerUniqueID (0x81) < subjectUniqueID (0x82) < extensions (0xA3).
    let mut opt_stage: u8 = 0;
    let mut extensions_explicit: Option<&[u8]> = None;

    while !tbs.is_empty() {
        let (tag, value) = tbs.read_tlv()?;
        match tag {
            TAG_TBS_ISSUER_UNIQUE_ID => {
                if opt_stage >= 1 {
                    return Err(coord_tls_err(
                        "invalid leaf certificate DER: duplicate or out-of-order issuerUniqueID",
                    ));
                }
                opt_stage = 1;
            }
            TAG_TBS_SUBJECT_UNIQUE_ID => {
                if opt_stage >= 2 {
                    return Err(coord_tls_err(
                        "invalid leaf certificate DER: duplicate or out-of-order subjectUniqueID",
                    ));
                }
                opt_stage = 2;
            }
            TAG_TBS_EXTENSIONS => {
                if opt_stage >= 3 {
                    return Err(coord_tls_err(
                        "invalid leaf certificate DER: duplicate extensions field",
                    ));
                }
                opt_stage = 3;
                extensions_explicit = Some(value);
            }
            _ => {
                return Err(coord_tls_err(format!(
                    "invalid leaf certificate DER: unexpected optional TBSCertificate tag 0x{tag:02x}"
                )));
            }
        }
    }

    let Some(ext_wrapper) = extensions_explicit else {
        return Ok(LeafSans::default());
    };

    let mut ext_wrapper_reader = DerReader::new(ext_wrapper);
    let extensions_body = ext_wrapper_reader.expect_tag(TAG_SEQUENCE, "Extensions")?;
    ext_wrapper_reader.expect_eof("Extensions wrapper")?;

    let mut extensions = DerReader::new(extensions_body);
    if extensions.is_empty() {
        return Err(coord_tls_err(
            "invalid leaf certificate DER: empty Extensions SEQUENCE",
        ));
    }

    let mut san_extn_value: Option<&[u8]> = None;
    while !extensions.is_empty() {
        let ext_body = extensions.expect_tag(TAG_SEQUENCE, "Extension")?;
        let mut ext = DerReader::new(ext_body);
        let oid = ext.expect_tag(TAG_OID, "Extension.extnID")?;

        if ext.peek_tag() == Some(TAG_BOOLEAN) {
            let bool_bytes = ext.expect_tag(TAG_BOOLEAN, "Extension.critical")?;
            if bool_bytes.len() != 1 || (bool_bytes[0] != 0x00 && bool_bytes[0] != 0xFF) {
                return Err(coord_tls_err(
                    "invalid leaf certificate DER: Extension.critical BOOLEAN must be 1 byte 0x00 or 0xFF",
                ));
            }
        }

        let extn_value = ext.expect_tag(TAG_OCTET_STRING, "Extension.extnValue")?;
        ext.expect_eof("Extension")?;

        if oid == OID_SUBJECT_ALT_NAME {
            if san_extn_value.is_some() {
                return Err(coord_tls_err(
                    "invalid leaf certificate DER: duplicate id-ce-subjectAltName extension",
                ));
            }
            san_extn_value = Some(extn_value);
        }
    }

    let Some(san_octets) = san_extn_value else {
        return Ok(LeafSans::default());
    };

    parse_general_names(san_octets)
}

fn parse_general_names(san_octets: &[u8]) -> Result<LeafSans> {
    let mut outer = DerReader::new(san_octets);
    let gn_body = outer.expect_tag(TAG_SEQUENCE, "SubjectAltName")?;
    outer.expect_eof("SubjectAltName")?;

    let mut gn_seq = DerReader::new(gn_body);
    if gn_seq.is_empty() {
        return Err(coord_tls_err(
            "invalid leaf certificate DER: empty SubjectAltName SEQUENCE",
        ));
    }

    let mut sans = LeafSans::default();
    while !gn_seq.is_empty() {
        let (tag, value) = gn_seq.read_tlv()?;
        match tag {
            TAG_GN_DNS_NAME => {
                let dns = validate_dns_san(value)?;
                sans.dns_names.push(dns);
            }
            TAG_GN_URI => {
                let uri = validate_uri_san(value)?;
                sans.uris.push(uri);
            }
            TAG_GN_IP_ADDRESS => {
                let ip = validate_ip_san(value)?;
                sans.ip_addresses.push(ip);
            }
            TAG_GN_DNS_NAME_CONSTRUCTED
            | TAG_GN_URI_CONSTRUCTED
            | TAG_GN_IP_ADDRESS_CONSTRUCTED => {
                return Err(coord_tls_err(format!(
                    "invalid leaf certificate SAN: constructed encoding 0x{tag:02x} for primitive SAN tag"
                )));
            }
            // Valid RFC 5280 GeneralName tags skipped after structural TLV length validation.
            TAG_GN_OTHER_NAME
            | TAG_GN_RFC822_NAME
            | TAG_GN_X400_ADDRESS
            | TAG_GN_DIRECTORY_NAME
            | TAG_GN_EDI_PARTY_NAME
            | TAG_GN_REGISTERED_ID => {}
            _ => {
                return Err(coord_tls_err(format!(
                    "invalid leaf certificate SAN: unsupported GeneralName tag 0x{tag:02x}"
                )));
            }
        }
    }

    Ok(sans)
}

fn validate_dns_san(raw: &[u8]) -> Result<String> {
    if raw.is_empty() || raw.len() > MAX_SAN_LEN || !is_printable_non_ws_ascii(raw) {
        return Err(coord_tls_err(format!(
            "invalid leaf certificate dNSName SAN: must be 1..={MAX_SAN_LEN} bytes of printable non-whitespace ASCII"
        )));
    }
    let s = std::str::from_utf8(raw)
        .map_err(|_| coord_tls_err("invalid leaf certificate dNSName SAN: non-ASCII bytes"))?;
    if s.contains('*') {
        return Err(coord_tls_err(
            "invalid leaf certificate dNSName SAN: wildcard names are not allowed",
        ));
    }
    if s.bytes().all(|b| b == b'.') {
        return Err(coord_tls_err(
            "invalid leaf certificate dNSName SAN: bare dot is not allowed",
        ));
    }
    if s.contains(':') || s.contains('[') || s.contains(']') {
        return Err(coord_tls_err(
            "invalid leaf certificate dNSName SAN: URI or IPv6 syntax mistagged as DNS",
        ));
    }
    // Reject IP literals (including trailing-dot IP literals such as "127.0.0.1.") mistagged as DNS.
    let without_trailing_dots = s.trim_end_matches('.');
    if s.parse::<IpAddr>().is_ok() || without_trailing_dots.parse::<IpAddr>().is_ok() {
        return Err(coord_tls_err(
            "invalid leaf certificate dNSName SAN: IP literal mistagged as DNS",
        ));
    }
    Ok(s.to_string())
}

fn validate_uri_san(raw: &[u8]) -> Result<String> {
    if raw.is_empty() || raw.len() > MAX_SAN_LEN || !is_printable_non_ws_ascii(raw) {
        return Err(coord_tls_err(format!(
            "invalid leaf certificate URI SAN: must be 1..={MAX_SAN_LEN} bytes of printable non-whitespace ASCII"
        )));
    }
    let s = std::str::from_utf8(raw)
        .map_err(|_| coord_tls_err("invalid leaf certificate URI SAN: non-ASCII bytes"))?;
    if !s.contains(':') {
        return Err(coord_tls_err(
            "invalid leaf certificate URI SAN: must contain ':' scheme separator",
        ));
    }
    if s.contains('*') {
        return Err(coord_tls_err(
            "invalid leaf certificate URI SAN: wildcards are not allowed",
        ));
    }
    if s.parse::<IpAddr>().is_ok()
        || s.strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
            .is_some()
    {
        return Err(coord_tls_err(
            "invalid leaf certificate URI SAN: IP literal mistagged as URI",
        ));
    }
    Ok(s.to_string())
}

fn validate_ip_san(raw: &[u8]) -> Result<IpAddr> {
    match raw.len() {
        4 => {
            let octets: [u8; 4] = raw
                .try_into()
                .map_err(|_| coord_tls_err("invalid leaf certificate IPv4 SAN length"))?;
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let octets: [u8; 16] = raw
                .try_into()
                .map_err(|_| coord_tls_err("invalid leaf certificate IPv6 SAN length"))?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(coord_tls_err(
            "invalid leaf certificate iPAddress SAN: must be strictly 4 or 16 bytes",
        )),
    }
}

/// Resolves the `X-QuestDB-Identity` header value strictly from `leaf_cert_der` (`certs[0]`).
///
/// - With explicit `configured_identity`: matches canonical IP, exact URI, or ASCII
///   case-insensitive DNS SAN (returning the certificate's exact leaf DNS SAN spelling and
///   rejecting ambiguous case-only duplicate DNS SANs).
/// - With omitted `configured_identity`: auto-extracts iff `dns_names.len() + uris.len() == 1`
///   (ignoring `iPAddress` and skipped RFC 5280 SAN types).
pub(crate) fn select_x_questdb_identity(
    leaf_cert_der: &[u8],
    configured_identity: Option<&str>,
) -> Result<String> {
    let sans = parse_leaf_sans(leaf_cert_der)?;

    if let Some(identity) = configured_identity {
        if identity.is_empty()
            || identity.len() > MAX_SAN_LEN
            || !is_printable_non_ws_ascii(identity.as_bytes())
        {
            return Err(coord_tls_err(format!(
                "discovery_identity must be 1..={MAX_SAN_LEN} bytes of printable non-whitespace ASCII"
            )));
        }
        if identity.contains('*') {
            return Err(coord_tls_err(
                "discovery_identity must not contain wildcards",
            ));
        }

        if let Ok(ip) = identity.parse::<IpAddr>() {
            if sans.ip_addresses.contains(&ip) {
                return Ok(ip.to_string());
            }
            return Err(coord_tls_err(
                "discovery_identity IP address does not match any iPAddress SAN on the leaf certificate",
            ));
        }

        if identity.contains(':') {
            if sans.uris.iter().any(|u| u == identity) {
                return Ok(identity.to_string());
            }
            return Err(coord_tls_err(
                "discovery_identity URI does not match any URI SAN on the leaf certificate",
            ));
        }

        let mut matched: Option<&str> = None;
        for dns in &sans.dns_names {
            if dns.eq_ignore_ascii_case(identity) {
                match matched {
                    None => matched = Some(dns.as_str()),
                    Some(prev) if prev != dns.as_str() => {
                        return Err(coord_tls_err(
                            "leaf certificate contains ambiguous DNS SANs differing only in letter case",
                        ));
                    }
                    Some(_) => {}
                }
            }
        }
        return matched.map(str::to_string).ok_or_else(|| {
            coord_tls_err(
                "discovery_identity DNS name does not match any dNSName SAN on the leaf certificate",
            )
        });
    }

    let candidate_count = sans.dns_names.len().saturating_add(sans.uris.len());
    if candidate_count == 0 {
        return Err(coord_tls_err(
            "leaf certificate has no DNS or URI SAN for automatic X-QuestDB-Identity extraction; configure discovery_identity explicitly",
        ));
    }
    if candidate_count > 1 {
        return Err(coord_tls_err(
            "leaf certificate has multiple DNS or URI SANs; configure discovery_identity explicitly to select one",
        ));
    }

    if let Some(dns) = sans.dns_names.into_iter().next() {
        Ok(dns)
    } else if let Some(uri) = sans.uris.into_iter().next() {
        Ok(uri)
    } else {
        Err(coord_tls_err(
            "leaf certificate has no DNS or URI SAN for automatic X-QuestDB-Identity extraction",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() + 6);
        out.push(tag);
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xFFFF {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        } else {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn build_extension(oid: &[u8], critical: Option<&[u8]>, extn_value: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&der_tlv(TAG_OID, oid));
        if let Some(c) = critical {
            body.extend_from_slice(&der_tlv(TAG_BOOLEAN, c));
        }
        body.extend_from_slice(&der_tlv(TAG_OCTET_STRING, extn_value));
        der_tlv(TAG_SEQUENCE, &body)
    }

    fn build_san_extension(general_names: &[Vec<u8>], critical: Option<&[u8]>) -> Vec<u8> {
        let mut gn_body = Vec::new();
        for gn in general_names {
            gn_body.extend_from_slice(gn);
        }
        let gn_seq = der_tlv(TAG_SEQUENCE, &gn_body);
        build_extension(OID_SUBJECT_ALT_NAME, critical, &gn_seq)
    }

    fn build_cert_with_extensions(extensions: Option<&[Vec<u8>]>) -> Vec<u8> {
        build_cert_with_tbs_tail(|tbs| {
            if let Some(exts) = extensions {
                let mut exts_body = Vec::new();
                for ext in exts {
                    exts_body.extend_from_slice(ext);
                }
                let exts_seq = der_tlv(TAG_SEQUENCE, &exts_body);
                tbs.extend_from_slice(&der_tlv(TAG_TBS_EXTENSIONS, &exts_seq));
            }
        })
    }

    fn build_cert_with_tbs_tail(append_tail: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut tbs = Vec::new();
        // version [0] EXPLICIT INTEGER v3 (2)
        tbs.extend_from_slice(&der_tlv(TAG_TBS_VERSION, &der_tlv(TAG_INTEGER, &[0x02])));
        // serialNumber
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        // signature, issuer, validity, subject, subjectPublicKeyInfo
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        append_tail(&mut tbs);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &tbs));
        cert_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        cert_body.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00]));
        der_tlv(TAG_SEQUENCE, &cert_body)
    }

    fn assert_coord_tls_err(res: Result<impl std::fmt::Debug>) {
        let err = res.expect_err("expected coordinator TlsError");
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(
            err.is_coordinator_tls_error(),
            "error must carry coordinator TLS provenance: {err}"
        );
    }

    #[test]
    fn parses_real_repo_fixture_server_crt() {
        let mut cert_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        cert_path.pop();
        cert_path.push("tls_certs");
        cert_path.push("server.crt");
        let pem = std::fs::read(&cert_path).unwrap();
        let leaf = CertificateDer::pem_slice_iter(&pem)
            .next()
            .unwrap()
            .unwrap();

        let sans = parse_leaf_sans(leaf.as_ref()).unwrap();
        assert_eq!(sans.dns_names, vec!["localhost"]);
        assert!(sans.uris.is_empty());
        assert!(sans.ip_addresses.is_empty());

        let auto = select_x_questdb_identity(leaf.as_ref(), None).unwrap();
        assert_eq!(auto, "localhost");
        let explicit = select_x_questdb_identity(leaf.as_ref(), Some("LOCALHOST")).unwrap();
        assert_eq!(explicit, "localhost");
    }

    #[test]
    fn skips_valid_unsupported_rfc5280_general_names_and_extracts_exact_dns_uri_ip() {
        let spiffe = format!("spiffe://cluster.local/{}", "a".repeat(MAX_SAN_LEN - 23));
        assert_eq!(spiffe.len(), MAX_SAN_LEN);

        let san_ext = build_san_extension(
            &[
                der_tlv(TAG_GN_OTHER_NAME, b"opaque-other-name"),
                der_tlv(TAG_GN_RFC822_NAME, b"ops@example.com"),
                der_tlv(TAG_GN_X400_ADDRESS, b"x400"),
                der_tlv(TAG_GN_DIRECTORY_NAME, &der_tlv(TAG_SEQUENCE, &[])),
                der_tlv(TAG_GN_EDI_PARTY_NAME, b"edi"),
                der_tlv(TAG_GN_REGISTERED_ID, &[0x2A, 0x03]),
                der_tlv(TAG_GN_DNS_NAME, b"Client-One.Internal"),
                der_tlv(TAG_GN_URI, spiffe.as_bytes()),
                der_tlv(TAG_GN_IP_ADDRESS, &[10, 0, 0, 7]),
                der_tlv(
                    TAG_GN_IP_ADDRESS,
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ),
            ],
            Some(&[0xFF]),
        );
        let cert = build_cert_with_extensions(Some(&[san_ext]));
        let sans = parse_leaf_sans(&cert).unwrap();
        assert_eq!(sans.dns_names, vec!["Client-One.Internal"]);
        assert_eq!(sans.uris, vec![spiffe.clone()]);
        assert_eq!(
            sans.ip_addresses,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
                IpAddr::V6("2001:db8::1".parse().unwrap())
            ]
        );

        // Omitted discovery_identity fails when DNS + URI count == 2.
        assert_coord_tls_err(select_x_questdb_identity(&cert, None));

        // Explicit DNS matches ASCII case-insensitively and preserves leaf wire spelling.
        assert_eq!(
            select_x_questdb_identity(&cert, Some("client-one.internal")).unwrap(),
            "Client-One.Internal"
        );
        // Explicit URI matches exact bytes (case-sensitive).
        assert_eq!(
            select_x_questdb_identity(&cert, Some(&spiffe)).unwrap(),
            spiffe
        );
        assert_coord_tls_err(select_x_questdb_identity(
            &cert,
            Some(&spiffe.to_ascii_uppercase()),
        ));
        // Explicit IPv4 / non-canonical IPv6 matches canonical IP.
        assert_eq!(
            select_x_questdb_identity(&cert, Some("10.0.0.7")).unwrap(),
            "10.0.0.7"
        );
        assert_eq!(
            select_x_questdb_identity(&cert, Some("2001:0db8:0000:0000:0000:0000:0000:0001"))
                .unwrap(),
            "2001:db8::1"
        );
        // Non-matching explicit identities fail closed.
        assert_coord_tls_err(select_x_questdb_identity(&cert, Some("10.0.0.8")));
        assert_coord_tls_err(select_x_questdb_identity(&cert, Some("other.internal")));
    }

    #[test]
    fn omitted_identity_ignores_ip_and_skipped_san_types() {
        let san_ext = build_san_extension(
            &[
                der_tlv(TAG_GN_RFC822_NAME, b"ops@example.com"),
                der_tlv(TAG_GN_IP_ADDRESS, &[127, 0, 0, 1]),
                der_tlv(TAG_GN_URI, b"spiffe://prod/workload-a"),
            ],
            Some(&[0x00]),
        );
        let cert = build_cert_with_extensions(Some(&[san_ext]));
        assert_eq!(
            select_x_questdb_identity(&cert, None).unwrap(),
            "spiffe://prod/workload-a"
        );

        // IP-only cert cannot auto-extract when discovery_identity is omitted.
        let ip_only = build_cert_with_extensions(Some(&[build_san_extension(
            &[der_tlv(TAG_GN_IP_ADDRESS, &[127, 0, 0, 1])],
            None,
        )]));
        assert_coord_tls_err(select_x_questdb_identity(&ip_only, None));
        assert_eq!(
            select_x_questdb_identity(&ip_only, Some("127.0.0.1")).unwrap(),
            "127.0.0.1"
        );

        // Cert with no extensions at all fails closed.
        let no_ext = build_cert_with_extensions(None);
        assert_coord_tls_err(select_x_questdb_identity(&no_ext, None));
    }

    #[test]
    fn rejects_ambiguous_case_duplicate_dns_sans() {
        let san_ext = build_san_extension(
            &[
                der_tlv(TAG_GN_DNS_NAME, b"Worker.Example.Com"),
                der_tlv(TAG_GN_DNS_NAME, b"worker.example.com"),
            ],
            None,
        );
        let cert = build_cert_with_extensions(Some(&[san_ext]));
        assert_coord_tls_err(select_x_questdb_identity(&cert, Some("worker.example.com")));
        assert_coord_tls_err(select_x_questdb_identity(&cert, Some("Worker.Example.Com")));
        assert_coord_tls_err(select_x_questdb_identity(&cert, None));
    }

    #[test]
    fn rejects_hostile_der_structures_lengths_booleans_and_duplicate_extensions() {
        let valid_san = build_san_extension(&[der_tlv(TAG_GN_DNS_NAME, b"client.local")], None);

        // Trailing bytes after outer Certificate.
        let mut trailing_cert = build_cert_with_extensions(Some(std::slice::from_ref(&valid_san)));
        trailing_cert.push(0x00);
        assert_coord_tls_err(parse_leaf_sans(&trailing_cert));

        // Indefinite DER length (0x80).
        assert_coord_tls_err(parse_leaf_sans(&[0x30, 0x80, 0x00, 0x00]));

        // Non-minimal definite length (0x81 0x05 for 5 bytes).
        assert_coord_tls_err(parse_leaf_sans(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]));

        // Non-minimal leading zero in multi-byte length (0x82 0x00 0x80).
        let mut leading_zero = vec![0x30, 0x82, 0x00, 0x80];
        leading_zero.resize(4 + 0x80, 0);
        assert_coord_tls_err(parse_leaf_sans(&leading_zero));

        // High-tag-number encoding ((tag & 0x1F) == 0x1F) at certificate boundary.
        assert_coord_tls_err(parse_leaf_sans(&[0x3F, 0x01, 0x00]));

        // High-tag-number encoding inside GeneralNames.
        let high_tag_san = build_san_extension(&[vec![0x9F, 0x01, b'a']], None);
        assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
            high_tag_san,
        ]))));

        // Duplicate OID 2.5.29.17 extensions.
        let dup_san_cert = build_cert_with_extensions(Some(&[valid_san.clone(), valid_san]));
        assert_coord_tls_err(parse_leaf_sans(&dup_san_cert));

        // Non-canonical BOOLEAN critical values: 0x01, empty, 2-byte.
        for bad_bool in [&[0x01u8][..], &[][..], &[0xFF, 0xFF][..]] {
            let bad_ext =
                build_san_extension(&[der_tlv(TAG_GN_DNS_NAME, b"client.local")], Some(bad_bool));
            assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
                bad_ext,
            ]))));
        }

        // Duplicate or out-of-order optional TBSCertificate tags (0x81, 0x82, 0xA3).
        let out_of_order = build_cert_with_tbs_tail(|tbs| {
            tbs.extend_from_slice(&der_tlv(TAG_TBS_SUBJECT_UNIQUE_ID, &[0x00]));
            tbs.extend_from_slice(&der_tlv(TAG_TBS_ISSUER_UNIQUE_ID, &[0x00]));
        });
        assert_coord_tls_err(parse_leaf_sans(&out_of_order));

        let duplicate_uid = build_cert_with_tbs_tail(|tbs| {
            tbs.extend_from_slice(&der_tlv(TAG_TBS_ISSUER_UNIQUE_ID, &[0x00]));
            tbs.extend_from_slice(&der_tlv(TAG_TBS_ISSUER_UNIQUE_ID, &[0x00]));
        });
        assert_coord_tls_err(parse_leaf_sans(&duplicate_uid));

        let duplicate_exts = build_cert_with_tbs_tail(|tbs| {
            let exts = der_tlv(
                TAG_SEQUENCE,
                &build_san_extension(&[der_tlv(TAG_GN_DNS_NAME, b"a.local")], None),
            );
            tbs.extend_from_slice(&der_tlv(TAG_TBS_EXTENSIONS, &exts));
            tbs.extend_from_slice(&der_tlv(TAG_TBS_EXTENSIONS, &exts));
        });
        assert_coord_tls_err(parse_leaf_sans(&duplicate_exts));

        // Constructed encodings of primitive SAN tags (0xA2, 0xA6, 0xA7).
        for constructed_tag in [
            TAG_GN_DNS_NAME_CONSTRUCTED,
            TAG_GN_URI_CONSTRUCTED,
            TAG_GN_IP_ADDRESS_CONSTRUCTED,
        ] {
            let bad_gn = build_san_extension(&[der_tlv(constructed_tag, b"1234")], None);
            assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
                bad_gn,
            ]))));
        }
    }

    #[test]
    fn rejects_invalid_san_values_wildcards_mistagged_ips_and_length_overruns() {
        let too_long_dns = "a".repeat(MAX_SAN_LEN + 1);
        let too_long_uri = format!("spiffe://x/{}", "b".repeat(MAX_SAN_LEN));
        let hostile_gns: Vec<Vec<u8>> = vec![
            // dNSName violations
            der_tlv(TAG_GN_DNS_NAME, b""),
            der_tlv(TAG_GN_DNS_NAME, b"*.example.com"),
            der_tlv(TAG_GN_DNS_NAME, b"."),
            der_tlv(TAG_GN_DNS_NAME, b"bad name.local"),
            der_tlv(TAG_GN_DNS_NAME, b"spiffe://mistagged"),
            der_tlv(TAG_GN_DNS_NAME, b"127.0.0.1"),
            der_tlv(TAG_GN_DNS_NAME, b"127.0.0.1."),
            der_tlv(TAG_GN_DNS_NAME, b"::1"),
            der_tlv(TAG_GN_DNS_NAME, too_long_dns.as_bytes()),
            // URI violations
            der_tlv(TAG_GN_URI, b""),
            der_tlv(TAG_GN_URI, b"no-scheme-separator"),
            der_tlv(TAG_GN_URI, b"spiffe://cluster/*"),
            der_tlv(TAG_GN_URI, b"2001:db8::1"),
            der_tlv(TAG_GN_URI, b"[2001:db8::1]"),
            der_tlv(TAG_GN_URI, b"spiffe://has space"),
            der_tlv(TAG_GN_URI, too_long_uri.as_bytes()),
            // iPAddress invalid lengths (not 4 or 16)
            der_tlv(TAG_GN_IP_ADDRESS, &[]),
            der_tlv(TAG_GN_IP_ADDRESS, &[127, 0, 0]),
            der_tlv(TAG_GN_IP_ADDRESS, &[127, 0, 0, 1, 0]),
            der_tlv(TAG_GN_IP_ADDRESS, &[0u8; 8]),
            der_tlv(TAG_GN_IP_ADDRESS, &[0u8; 17]),
        ];

        for gn in hostile_gns {
            let ext = build_san_extension(&[gn], None);
            assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[ext]))));
        }
    }

    #[test]
    fn rejects_truncated_der_inner_trailing_bytes_empty_sequences_and_unknown_gn_tag() {
        // Truncated DER TLV slices and out-of-range length octet counts must fail cleanly
        // without slicing panics.
        for truncated in [
            &[][..],
            &[0x30][..],
            &[0x30, 0x82, 0x01][..],
            &[0x30, 0x05, 0x01][..],
            &[0x30, 0x85, 1, 2, 3, 4, 5][..],
        ] {
            assert_coord_tls_err(parse_leaf_sans(truncated));
        }

        // Trailing bytes inside Certificate body after signatureValue.
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_tlv(TAG_TBS_VERSION, &der_tlv(TAG_INTEGER, &[0x02])));
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        for _ in 0..5 {
            tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        }
        let mut cert_body_trailing = Vec::new();
        cert_body_trailing.extend_from_slice(&der_tlv(TAG_SEQUENCE, &tbs));
        cert_body_trailing.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        cert_body_trailing.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00]));
        cert_body_trailing.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x00]));
        assert_coord_tls_err(parse_leaf_sans(&der_tlv(TAG_SEQUENCE, &cert_body_trailing)));

        // Trailing bytes inside TBSCertificate.version [0] EXPLICIT wrapper.
        let mut bad_version_inner = der_tlv(TAG_INTEGER, &[0x02]);
        bad_version_inner.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x00]));
        let mut bad_version_tbs = der_tlv(TAG_TBS_VERSION, &bad_version_inner);
        bad_version_tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        for _ in 0..5 {
            bad_version_tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        }
        let mut bad_version_cert = Vec::new();
        bad_version_cert.extend_from_slice(&der_tlv(TAG_SEQUENCE, &bad_version_tbs));
        bad_version_cert.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        bad_version_cert.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00]));
        assert_coord_tls_err(parse_leaf_sans(&der_tlv(TAG_SEQUENCE, &bad_version_cert)));

        // Trailing bytes inside Extensions [3] EXPLICIT wrapper.
        let valid_san = build_san_extension(&[der_tlv(TAG_GN_DNS_NAME, b"client.local")], None);
        let trailing_ext_wrapper = build_cert_with_tbs_tail(|tbs_buf| {
            let mut wrapper_body = der_tlv(TAG_SEQUENCE, &valid_san);
            wrapper_body.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x00]));
            tbs_buf.extend_from_slice(&der_tlv(TAG_TBS_EXTENSIONS, &wrapper_body));
        });
        assert_coord_tls_err(parse_leaf_sans(&trailing_ext_wrapper));

        // Empty Extensions SEQUENCE.
        let empty_extensions = build_cert_with_extensions(Some(&[]));
        assert_coord_tls_err(parse_leaf_sans(&empty_extensions));

        // Trailing bytes inside an Extension SEQUENCE after extnValue.
        let mut trailing_ext_body = Vec::new();
        trailing_ext_body.extend_from_slice(&der_tlv(TAG_OID, OID_SUBJECT_ALT_NAME));
        trailing_ext_body.extend_from_slice(&der_tlv(
            TAG_OCTET_STRING,
            &der_tlv(TAG_SEQUENCE, &der_tlv(TAG_GN_DNS_NAME, b"client.local")),
        ));
        trailing_ext_body.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x00]));
        let trailing_ext = der_tlv(TAG_SEQUENCE, &trailing_ext_body);
        assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
            trailing_ext,
        ]))));

        // Trailing bytes inside SubjectAltName extnValue after GeneralNames SEQUENCE.
        let mut trailing_san_octets =
            der_tlv(TAG_SEQUENCE, &der_tlv(TAG_GN_DNS_NAME, b"client.local"));
        trailing_san_octets.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x00]));
        let trailing_san_ext = build_extension(OID_SUBJECT_ALT_NAME, None, &trailing_san_octets);
        assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
            trailing_san_ext,
        ]))));

        // Empty SubjectAltName SEQUENCE.
        let empty_san = build_san_extension(&[], None);
        assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
            empty_san,
        ]))));

        // Unknown GeneralName tag (0x89).
        let unknown_gn = build_san_extension(&[der_tlv(0x89, b"unknown")], None);
        assert_coord_tls_err(parse_leaf_sans(&build_cert_with_extensions(Some(&[
            unknown_gn,
        ]))));
    }
}
