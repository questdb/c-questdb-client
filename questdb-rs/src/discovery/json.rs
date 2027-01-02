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

//! Dependency-free strict `mc/1` JSON decoder and canonical ASCII-sorted JSON encoder.

use crate::error::{Error, ErrorCode, Result};
use std::collections::BTreeMap;

/// Maximum permitted container nesting depth for `mc/1` JSON values.
pub(crate) const MAX_JSON_DEPTH: usize = 16;

/// Parsed strict `mc/1` JSON value.
///
/// Object entries live in a `BTreeMap` so keys are deduplicated after `\uXXXX`
/// unescaping and iterate in lexicographical ASCII byte order for canonical encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

/// Parses UTF-8 bytes as a strict `mc/1` JSON value.
#[allow(dead_code)]
pub(crate) fn parse_json_bytes(bytes: &[u8]) -> Result<JsonValue> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| protocol_err("discovery JSON payload is not valid UTF-8"))?;
    parse_json(text)
}

/// Parses a UTF-8 string as a strict `mc/1` JSON value.
///
/// Rejects trailing bytes, duplicate object keys (checked after `\uXXXX` unescaping),
/// nesting deeper than [`MAX_JSON_DEPTH`], floating-point or negative numbers,
/// unpaired UTF-16 surrogates, and unescaped or decoded control bytes (`0x00..=0x1F`, `0x7F`).
#[allow(dead_code)]
pub(crate) fn parse_json(input: &str) -> Result<JsonValue> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(protocol_err(
            "unexpected trailing bytes after discovery JSON value",
        ));
    }
    Ok(value)
}

/// Encodes `value` as canonical ASCII-sorted JSON with zero whitespace.
#[allow(dead_code)]
pub(crate) fn encode_canonical_json(value: &JsonValue) -> Result<String> {
    let mut out = String::new();
    encode_value(value, 0, None, &mut out)?;
    Ok(out)
}

/// Encodes `value` as canonical ASCII-sorted JSON while enforcing `max_bytes`.
#[allow(dead_code)]
pub(crate) fn encode_canonical_json_bounded(value: &JsonValue, max_bytes: usize) -> Result<String> {
    let mut out = String::new();
    encode_value(value, 0, Some(max_bytes), &mut out)?;
    Ok(out)
}

/// Verifies that `obj` has the exact set of keys in `expected` (no missing or unknown fields).
#[allow(dead_code)]
pub(crate) fn require_exact_keys<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    expected: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>> {
    for &key in expected {
        if !obj.contains_key(key) {
            return Err(protocol_err(format!(
                "missing required discovery JSON field '{key}'"
            )));
        }
    }
    if obj.len() != expected.len() {
        for key in obj.keys() {
            if !expected.contains(&key.as_str()) {
                return Err(protocol_err("unexpected field in discovery JSON object"));
            }
        }
        return Err(protocol_err(
            "discovery JSON object key count does not match schema",
        ));
    }
    Ok(obj)
}

#[allow(dead_code)]
pub(crate) fn get_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str> {
    match obj.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be a string"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

#[allow(dead_code)]
pub(crate) fn get_opt_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<&'a str>> {
    match obj.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be a string or null"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

#[allow(dead_code)]
pub(crate) fn get_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<bool> {
    match obj.get(key) {
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be a boolean"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

#[allow(dead_code)]
pub(crate) fn get_opt_u32(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<u32>> {
    match obj.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::U64(v)) => u32::try_from(*v)
            .map(Some)
            .map_err(|_| protocol_err(format!("discovery JSON field '{key}' exceeds u32 maximum"))),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be an unsigned integer or null"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

#[allow(dead_code)]
pub(crate) fn get_object<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a BTreeMap<String, JsonValue>> {
    match obj.get(key) {
        Some(JsonValue::Object(map)) => Ok(map),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be an object"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

#[allow(dead_code)]
pub(crate) fn get_opt_object<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<&'a BTreeMap<String, JsonValue>>> {
    match obj.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Object(map)) => Ok(Some(map)),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be an object or null"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

#[allow(dead_code)]
pub(crate) fn get_array<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a [JsonValue]> {
    match obj.get(key) {
        Some(JsonValue::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(protocol_err(format!(
            "discovery JSON field '{key}' must be an array"
        ))),
        None => Err(protocol_err(format!(
            "missing required discovery JSON field '{key}'"
        ))),
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue> {
        let Some(b) = self.peek() else {
            return Err(protocol_err("unexpected end of discovery JSON input"));
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'0'..=b'9' => self.parse_u64().map(JsonValue::U64),
            b'-' => Err(protocol_err(
                "negative numbers are not allowed in discovery JSON",
            )),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            _ => Err(protocol_err("unexpected token in discovery JSON")),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue> {
        let end = self
            .pos
            .checked_add(expected.len())
            .ok_or_else(|| protocol_err("discovery JSON input overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| protocol_err("truncated literal in discovery JSON"))?;
        if slice != expected {
            return Err(protocol_err("invalid literal in discovery JSON"));
        }
        self.pos = end;
        Ok(value)
    }

    fn parse_u64(&mut self) -> Result<u64> {
        let first = self
            .peek()
            .ok_or_else(|| protocol_err("unexpected end of number in discovery JSON"))?;
        let mut value: u64 = 0;
        if first == b'0' {
            self.pos += 1;
            if let Some(next) = self.peek() {
                if next.is_ascii_digit() {
                    return Err(protocol_err(
                        "leading zeros are not allowed in discovery JSON",
                    ));
                }
                if matches!(next, b'.' | b'e' | b'E') {
                    return Err(protocol_err(
                        "floating-point numbers are not allowed in discovery JSON",
                    ));
                }
            }
            return Ok(0);
        }

        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                let digit = u64::from(b - b'0');
                value = value
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(digit))
                    .ok_or_else(|| protocol_err("integer overflow in discovery JSON number"))?;
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(protocol_err(
                    "floating-point numbers are not allowed in discovery JSON",
                ));
            } else {
                break;
            }
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String> {
        if self.peek() != Some(b'"') {
            return Err(protocol_err("expected string in discovery JSON"));
        }
        self.pos += 1;

        let mut out = String::new();
        let mut chunk_start = self.pos;

        while let Some(b) = self.peek() {
            if b == b'"' {
                self.append_utf8_chunk(&mut out, chunk_start, self.pos)?;
                self.pos += 1;
                return Ok(out);
            }
            if b <= 0x1F || b == 0x7F {
                return Err(protocol_err(
                    "unescaped control byte in discovery JSON string",
                ));
            }
            if b == b'\\' {
                self.append_utf8_chunk(&mut out, chunk_start, self.pos)?;
                self.pos += 1;
                let ch = self.parse_escape()?;
                out.push(ch);
                chunk_start = self.pos;
            } else {
                self.pos += 1;
            }
        }

        Err(protocol_err("unterminated string in discovery JSON"))
    }

    fn append_utf8_chunk(&self, out: &mut String, start: usize, end: usize) -> Result<()> {
        if start < end {
            let slice = self
                .bytes
                .get(start..end)
                .ok_or_else(|| protocol_err("invalid string slice in discovery JSON"))?;
            let text = std::str::from_utf8(slice)
                .map_err(|_| protocol_err("invalid UTF-8 sequence in discovery JSON string"))?;
            out.push_str(text);
        }
        Ok(())
    }

    fn parse_escape(&mut self) -> Result<char> {
        let Some(esc) = self.peek() else {
            return Err(protocol_err("unterminated escape in discovery JSON string"));
        };
        self.pos += 1;
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' | b'f' | b'n' | b'r' | b't' => Err(protocol_err(
                "control character escape is not allowed in discovery JSON string",
            )),
            b'u' => self.parse_unicode_escape(),
            _ => Err(protocol_err(
                "invalid escape sequence in discovery JSON string",
            )),
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char> {
        let code_unit = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code_unit) {
            // RFC 8259 §7: a high surrogate must be immediately followed by a low surrogate.
            let next_two = self
                .bytes
                .get(self.pos..self.pos.saturating_add(2))
                .ok_or_else(|| {
                    protocol_err("unpaired UTF-16 high surrogate in discovery JSON string")
                })?;
            if next_two != b"\\u" {
                return Err(protocol_err(
                    "unpaired UTF-16 high surrogate in discovery JSON string",
                ));
            }
            self.pos += 2;
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(protocol_err(
                    "invalid UTF-16 low surrogate in discovery JSON string",
                ));
            }
            let high_bits = u32::from(code_unit - 0xD800);
            let low_bits = u32::from(low - 0xDC00);
            let scalar = 0x10000 + ((high_bits << 10) | low_bits);
            char::from_u32(scalar)
                .ok_or_else(|| protocol_err("invalid Unicode scalar in discovery JSON string"))
        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
            Err(protocol_err(
                "unpaired UTF-16 low surrogate in discovery JSON string",
            ))
        } else {
            if code_unit <= 0x001F || code_unit == 0x007F {
                return Err(protocol_err(
                    "decoded control byte is not allowed in discovery JSON string",
                ));
            }
            char::from_u32(u32::from(code_unit))
                .ok_or_else(|| protocol_err("invalid Unicode scalar in discovery JSON string"))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| protocol_err("truncated \\uXXXX escape in discovery JSON string"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| protocol_err("truncated \\uXXXX escape in discovery JSON string"))?;
        let mut value: u16 = 0;
        for &b in slice {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(protocol_err(
                        "invalid hex digit in \\uXXXX escape in discovery JSON string",
                    ));
                }
            };
            value = (value << 4) | nibble;
        }
        self.pos = end;
        Ok(value)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(protocol_err(
                "discovery JSON nesting depth exceeds maximum of 16",
            ));
        }
        self.pos += 1; // consume '['
        self.skip_ws();

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            let item = self.parse_value(next_depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(protocol_err("expected ',' or ']' in discovery JSON array"));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(protocol_err(
                "discovery JSON nesting depth exceeds maximum of 16",
            ));
        }
        self.pos += 1; // consume '{'
        self.skip_ws();

        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }

        loop {
            if self.peek() != Some(b'"') {
                return Err(protocol_err("expected string key in discovery JSON object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(protocol_err(
                    "expected ':' after key in discovery JSON object",
                ));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value(next_depth)?;
            if map.insert(key, value).is_some() {
                return Err(protocol_err("duplicate key in discovery JSON object"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(protocol_err("expected ',' or '}' in discovery JSON object"));
                }
            }
        }
    }
}

fn push_bounded_str(out: &mut String, s: &str, max_bytes: Option<usize>) -> Result<()> {
    if let Some(limit) = max_bytes {
        let new_len = out
            .len()
            .checked_add(s.len())
            .ok_or_else(|| protocol_err("canonical discovery JSON size overflow"))?;
        if new_len > limit {
            return Err(protocol_err(format!(
                "canonical discovery JSON exceeds {limit}-byte cap"
            )));
        }
    }
    out.push_str(s);
    Ok(())
}

fn encode_canonical_ascii_str(s: &str, max_bytes: Option<usize>, out: &mut String) -> Result<()> {
    push_bounded_str(out, "\"", max_bytes)?;
    for b in s.bytes() {
        if !(0x20..=0x7E).contains(&b) {
            return Err(protocol_err(
                "canonical discovery JSON allows only printable ASCII strings",
            ));
        }
        match b {
            b'"' => push_bounded_str(out, "\\\"", max_bytes)?,
            b'\\' => push_bounded_str(out, "\\\\", max_bytes)?,
            _ => {
                if let Some(limit) = max_bytes
                    && out.len() >= limit
                {
                    return Err(protocol_err(format!(
                        "canonical discovery JSON exceeds {limit}-byte cap"
                    )));
                }
                out.push(b as char);
            }
        }
    }
    push_bounded_str(out, "\"", max_bytes)
}

fn encode_value(
    value: &JsonValue,
    depth: usize,
    max_bytes: Option<usize>,
    out: &mut String,
) -> Result<()> {
    match value {
        JsonValue::Null => push_bounded_str(out, "null", max_bytes),
        JsonValue::Bool(true) => push_bounded_str(out, "true", max_bytes),
        JsonValue::Bool(false) => push_bounded_str(out, "false", max_bytes),
        JsonValue::U64(n) => {
            let mut buf = itoa::Buffer::new();
            push_bounded_str(out, buf.format(*n), max_bytes)
        }
        JsonValue::String(s) => encode_canonical_ascii_str(s, max_bytes, out),
        JsonValue::Array(items) => {
            let next_depth = depth + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(protocol_err(
                    "canonical discovery JSON nesting depth exceeds maximum of 16",
                ));
            }
            push_bounded_str(out, "[", max_bytes)?;
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    push_bounded_str(out, ",", max_bytes)?;
                }
                encode_value(item, next_depth, max_bytes, out)?;
            }
            push_bounded_str(out, "]", max_bytes)
        }
        JsonValue::Object(map) => {
            let next_depth = depth + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(protocol_err(
                    "canonical discovery JSON nesting depth exceeds maximum of 16",
                ));
            }
            push_bounded_str(out, "{", max_bytes)?;
            for (idx, (key, val)) in map.iter().enumerate() {
                if idx > 0 {
                    push_bounded_str(out, ",", max_bytes)?;
                }
                encode_canonical_ascii_str(key, max_bytes, out)?;
                push_bounded_str(out, ":", max_bytes)?;
                encode_value(val, next_depth, max_bytes, out)?;
            }
            push_bounded_str(out, "}", max_bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_non_fork_protocol_err<T: std::fmt::Debug>(res: Result<T>) {
        let err = res.expect_err("expected non-fork discovery ProtocolError");
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
    }

    #[test]
    fn parses_valid_primitives_and_containers() {
        assert_eq!(parse_json("null").unwrap(), JsonValue::Null);
        assert_eq!(parse_json("true").unwrap(), JsonValue::Bool(true));
        assert_eq!(parse_json("false").unwrap(), JsonValue::Bool(false));
        assert_eq!(parse_json("0").unwrap(), JsonValue::U64(0));
        assert_eq!(
            parse_json("18446744073709551615").unwrap(),
            JsonValue::U64(u64::MAX)
        );
        assert_eq!(
            parse_json(r#""hello \"world\" \\ \/ \u0041""#).unwrap(),
            JsonValue::String("hello \"world\" \\ / A".to_string())
        );
        // Valid RFC 8259 UTF-16 surrogate pair (U+1F600).
        assert_eq!(
            parse_json(r#""\uD83D\uDE00""#).unwrap(),
            JsonValue::String("\u{1F600}".to_string())
        );
        // Lowercase and mixed-case hex digits in surrogate pairs.
        assert_eq!(
            parse_json(r#""\ud83d\ude80""#).unwrap(),
            JsonValue::String("\u{1F680}".to_string())
        );
        // Structural RFC 8259 whitespace outside strings.
        let val =
            parse_json(" \t\r\n{ \"b\" : [ 1 , null , false ] , \"a\" : \"ok\" } \n ").unwrap();
        let canonical = encode_canonical_json(&val).unwrap();
        assert_eq!(canonical, r#"{"a":"ok","b":[1,null,false]}"#);
    }

    #[test]
    fn rejects_duplicate_keys_before_and_after_unescaping() {
        assert_non_fork_protocol_err(parse_json(r#"{"a":1,"a":2}"#));
        assert_non_fork_protocol_err(parse_json(r#"{"a":1,"\u0061":2}"#));
        assert_non_fork_protocol_err(parse_json(r#"{"\u0061":1,"\u0061":2}"#));
        assert_non_fork_protocol_err(parse_json(r#"{"\u0041":1,"A":2}"#));
        // Same key in separate nested objects is allowed.
        let ok = parse_json(r#"{"a":1,"nested":{"a":2}}"#).unwrap();
        assert_eq!(
            encode_canonical_json(&ok).unwrap(),
            r#"{"a":1,"nested":{"a":2}}"#
        );
    }

    #[test]
    fn enforces_max_json_depth_16() {
        let depth_16_arr = format!("{}{}", "[".repeat(16), "]".repeat(16));
        assert!(parse_json(&depth_16_arr).is_ok());

        let depth_17_arr = format!("{}{}", "[".repeat(17), "]".repeat(17));
        assert_non_fork_protocol_err(parse_json(&depth_17_arr));

        let mut depth_16_obj = String::new();
        for _ in 0..16 {
            depth_16_obj.push_str(r#"{"a":"#);
        }
        depth_16_obj.push_str("null");
        for _ in 0..16 {
            depth_16_obj.push('}');
        }
        assert!(parse_json(&depth_16_obj).is_ok());

        let mut depth_17_obj = String::new();
        for _ in 0..17 {
            depth_17_obj.push_str(r#"{"a":"#);
        }
        depth_17_obj.push_str("null");
        for _ in 0..17 {
            depth_17_obj.push('}');
        }
        assert_non_fork_protocol_err(parse_json(&depth_17_obj));

        // Hostile deep nesting must fail cleanly without stack overflow.
        let deep = "[".repeat(10_000);
        assert_non_fork_protocol_err(parse_json(&deep));
    }

    #[test]
    fn rejects_floats_negatives_leading_zeros_and_overflow() {
        for bad in [
            "-0",
            "-1",
            "+1",
            "00",
            "01",
            "1.0",
            "0.5",
            "1.",
            ".5",
            "1e0",
            "1E0",
            "1e+5",
            "1e-5",
            "0e0",
            "0.0",
            "18446744073709551616",
            "999999999999999999999999999999",
            "NaN",
            "Infinity",
        ] {
            assert_non_fork_protocol_err(parse_json(bad));
        }
    }

    #[test]
    fn rejects_control_bytes_and_invalid_escapes_and_surrogates() {
        // Unescaped control bytes 0x00..=0x1F and 0x7F inside strings.
        for b in (0x00u8..=0x1F).chain(std::iter::once(0x7F)) {
            let payload = vec![b'"', b, b'"'];
            assert_non_fork_protocol_err(parse_json_bytes(&payload));
        }
        // Decoded control-byte escapes.
        for esc in [
            r#""\b""#,
            r#""\f""#,
            r#""\n""#,
            r#""\r""#,
            r#""\t""#,
            r#""\u0000""#,
            r#""\u0008""#,
            r#""\u0009""#,
            r#""\u000a""#,
            r#""\u000d""#,
            r#""\u001f""#,
            r#""\u007f""#,
        ] {
            assert_non_fork_protocol_err(parse_json(esc));
        }
        // Unpaired surrogates and malformed escapes.
        for bad in [
            r#""\uD800""#,
            r#""\uDBFF""#,
            r#""\uDC00""#,
            r#""\uDFFF""#,
            r#""\uD800a""#,
            r#""\uD800\u0041""#,
            r#""\uD800\uD800""#,
            r#""\uD800\n""#,
            r#""\u123""#,
            r#""\u123G""#,
            r#""\a""#,
            r#""\x20""#,
            r#""\""#,
            r#""\"#,
        ] {
            assert_non_fork_protocol_err(parse_json(bad));
        }
    }

    #[test]
    fn rejects_trailing_bytes_truncation_bom_and_bad_utf8() {
        for bad in [
            "",
            "   ",
            "null null",
            "{}[]",
            "123abc",
            "truefalse",
            "[1,]",
            "[,]",
            "[1,,2]",
            r#"{"a":1,}"#,
            r#"{,"a":1}"#,
            r#"{"a":}"#,
            r#"{"a" 1}"#,
            "{",
            "[",
            "tru",
            "nul",
            "fals",
            "\u{FEFF}{}",
        ] {
            assert_non_fork_protocol_err(parse_json(bad));
        }
        // Invalid UTF-8 bytes.
        assert_non_fork_protocol_err(parse_json_bytes(&[b'"', 0xFF, 0xFE, b'"']));
        assert_non_fork_protocol_err(parse_json_bytes(&[0xC0, 0xAF]));
    }

    #[test]
    fn canonical_encoder_sorts_ascii_keys_and_enforces_caps() {
        let mut obj = BTreeMap::new();
        obj.insert("z".to_string(), JsonValue::Null);
        obj.insert("a".to_string(), JsonValue::String("x\"\\y".to_string()));
        obj.insert("Z".to_string(), JsonValue::Bool(true));
        obj.insert("0".to_string(), JsonValue::U64(42));
        let val = JsonValue::Object(obj);

        // ASCII order: '0' (0x30) < 'Z' (0x5A) < 'a' (0x61) < 'z' (0x7A).
        let encoded = encode_canonical_json(&val).unwrap();
        assert_eq!(encoded, r#"{"0":42,"Z":true,"a":"x\"\\y","z":null}"#);

        // Exact cap passes; cap - 1 fails.
        assert_eq!(
            encode_canonical_json_bounded(&val, encoded.len()).unwrap(),
            encoded
        );
        assert_non_fork_protocol_err(encode_canonical_json_bounded(&val, encoded.len() - 1));

        // Canonical encoder rejects non-ASCII and control characters.
        assert_non_fork_protocol_err(encode_canonical_json(&JsonValue::String(
            "\u{00E9}".to_string(),
        )));
        assert_non_fork_protocol_err(encode_canonical_json(&JsonValue::String("\n".to_string())));
        assert_non_fork_protocol_err(encode_canonical_json(&JsonValue::String(
            "\x7F".to_string(),
        )));

        // Canonical encoder enforces MAX_JSON_DEPTH (16 passes, 17 fails).
        let mut depth_16_arr = JsonValue::Null;
        for _ in 0..MAX_JSON_DEPTH {
            depth_16_arr = JsonValue::Array(vec![depth_16_arr]);
        }
        assert!(encode_canonical_json(&depth_16_arr).is_ok());
        let depth_17_arr = JsonValue::Array(vec![depth_16_arr]);
        assert_non_fork_protocol_err(encode_canonical_json(&depth_17_arr));

        let mut depth_16_obj = JsonValue::Null;
        for _ in 0..MAX_JSON_DEPTH {
            let mut m = BTreeMap::new();
            m.insert("a".to_string(), depth_16_obj);
            depth_16_obj = JsonValue::Object(m);
        }
        assert!(encode_canonical_json(&depth_16_obj).is_ok());
        let mut depth_17_map = BTreeMap::new();
        depth_17_map.insert("a".to_string(), depth_16_obj);
        assert_non_fork_protocol_err(encode_canonical_json(&JsonValue::Object(depth_17_map)));
    }

    #[test]
    fn require_exact_keys_enforces_closed_objects_and_explicit_nulls() {
        let parsed =
            parse_json(r#"{"a":"v","b":null,"c":true,"d":500,"e":{"k":"v"},"f":[1,2]}"#).unwrap();
        let JsonValue::Object(obj) = parsed else {
            panic!("expected object");
        };
        assert!(require_exact_keys(&obj, &["a", "b", "c", "d", "e", "f"]).is_ok());
        assert_eq!(get_str(&obj, "a").unwrap(), "v");
        assert_eq!(get_opt_str(&obj, "b").unwrap(), None);
        assert_eq!(get_opt_str(&obj, "a").unwrap(), Some("v"));
        assert!(get_bool(&obj, "c").unwrap());
        assert_eq!(get_opt_u32(&obj, "d").unwrap(), Some(500));
        assert_eq!(get_opt_u32(&obj, "b").unwrap(), None);
        assert_eq!(
            get_str(get_opt_object(&obj, "e").unwrap().unwrap(), "k").unwrap(),
            "v"
        );
        assert_eq!(get_opt_object(&obj, "b").unwrap(), None);
        assert_non_fork_protocol_err(get_opt_object(&obj, "a"));
        assert_non_fork_protocol_err(get_opt_object(&obj, "missing"));
        assert_eq!(
            get_array(&obj, "f").unwrap(),
            &[JsonValue::U64(1), JsonValue::U64(2)]
        );
        assert_non_fork_protocol_err(get_array(&obj, "e"));
        assert_non_fork_protocol_err(get_array(&obj, "b"));
        assert_non_fork_protocol_err(get_array(&obj, "missing"));

        // Missing required key (e.g. omitted nullable field) rejected.
        assert_non_fork_protocol_err(require_exact_keys(
            &obj,
            &["a", "b", "c", "d", "e", "f", "g"],
        ));
        // Extra unknown key rejected.
        assert_non_fork_protocol_err(require_exact_keys(&obj, &["a", "b", "c"]));
        // u32 overflow in get_opt_u32 rejected.
        let big = parse_json(r#"{"d":4294967296}"#).unwrap();
        let JsonValue::Object(big_obj) = big else {
            panic!("expected object");
        };
        assert_non_fork_protocol_err(get_opt_u32(&big_obj, "d"));
    }
}
