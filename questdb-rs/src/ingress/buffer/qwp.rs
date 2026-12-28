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

// Shared QWP encoding primitives — used by qwp-udp's flat
// row-encoding path and by qwp-ws's columnar buffer. When only
// qwp-ws is enabled, the udp-only helpers naturally go dead.
// Suppress only in that exact configuration so future drift on a
// build that DOES enable qwp-udp still surfaces.
#![cfg_attr(not(feature = "_sender-qwp-udp"), allow(dead_code))]

use crate::Error;
#[cfg(test)]
use crate::ErrorCode;
use crate::error;
use crate::ingress::decimal::DecimalView;
use crate::ingress::ndarr::{self, ArrayElementSealed};
use crate::ingress::{ArrayElement, MAX_ARRAY_DIMS, NdArrayView, Timestamp};
use std::collections::hash_map::RandomState;
use std::fmt::Debug;
#[cfg(feature = "_sender-qwp-ws")]
use std::hash::BuildHasherDefault;
use std::hash::{BuildHasher, Hash, Hasher};
#[cfg(feature = "_sender-qwp-ws")]
use std::ops::Range;
#[cfg(feature = "_sender-qwp-ws")]
use std::sync::Mutex;

use super::op_state::{Op, OpState};
use super::{Bookmark, BufferBookmarkMeta, ColumnName, StoredBookmark, TableName};

/// Wire layout of a QWP datagram header.
///
/// ```text
/// [0..4]   magic        "QWP1"
/// [4]      version      protocol version (currently 1)
/// [5]      flags        reserved
/// [6..8]   table_count  little-endian u16
/// [8..12]  payload_len  little-endian u32
/// ```
#[repr(C, packed)]
pub(crate) struct QwpMessageHeader {
    pub(crate) magic: [u8; 4],
    pub(crate) version: u8,
    pub(crate) flags: u8,
    pub(crate) table_count: u16,
    pub(crate) payload_len: u32,
}

impl QwpMessageHeader {
    /// Serialize the header into the first [`QWP_MESSAGE_HEADER_SIZE`] bytes of `out`.
    fn write_to(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.table_count.to_le_bytes());
        out[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
    }
}

pub(crate) const QWP_MESSAGE_HEADER_SIZE: usize = std::mem::size_of::<QwpMessageHeader>();

// Compile-time guarantee that the header is exactly 12 bytes.
const _: () = assert!(QWP_MESSAGE_HEADER_SIZE == 12);
const _: () = assert!(MAX_ARRAY_DIMS <= u8::MAX as usize);

pub(crate) const QWP_TYPE_BOOLEAN: u8 = 0x01;
pub(crate) const QWP_TYPE_BYTE: u8 = 0x02;
pub(crate) const QWP_TYPE_SHORT: u8 = 0x03;
pub(crate) const QWP_TYPE_INT: u8 = 0x04;
pub(crate) const QWP_TYPE_LONG: u8 = 0x05;
pub(crate) const QWP_TYPE_FLOAT: u8 = 0x06;
pub(crate) const QWP_TYPE_DOUBLE: u8 = 0x07;
pub(crate) const QWP_TYPE_SYMBOL: u8 = 0x09;
pub(crate) const QWP_TYPE_TIMESTAMP: u8 = 0x0A;
pub(crate) const QWP_TYPE_DATE: u8 = 0x0B;
pub(crate) const QWP_TYPE_UUID: u8 = 0x0C;
pub(crate) const QWP_TYPE_LONG256: u8 = 0x0D;
pub(crate) const QWP_TYPE_GEOHASH: u8 = 0x0E;
pub(crate) const QWP_TYPE_VARCHAR: u8 = 0x0F;
pub(crate) const QWP_TYPE_TIMESTAMP_NANOS: u8 = 0x10;
pub(crate) const QWP_TYPE_DOUBLE_ARRAY: u8 = 0x11;
pub(crate) const QWP_TYPE_LONG_ARRAY: u8 = 0x12;
pub(crate) const QWP_TYPE_DECIMAL64: u8 = 0x13;
pub(crate) const QWP_TYPE_DECIMAL128: u8 = 0x14;
pub(crate) const QWP_TYPE_DECIMAL256: u8 = 0x15;
pub(crate) const QWP_TYPE_CHAR: u8 = 0x16;
pub(crate) const QWP_TYPE_BINARY: u8 = 0x17;
pub(crate) const QWP_TYPE_IPV4: u8 = 0x18;
const QWP_LONG256_BYTES: usize = 32;
pub(crate) const QWP_VERSION_1: u8 = 1;
pub(crate) const QWP_DECIMAL_MAX_SCALE: u8 = 76;
/// DECIMAL64 precision: a scale above this cannot be represented.
const QWP_DECIMAL64_MAX_SCALE: u8 = 18;
/// DECIMAL128 precision: a scale above this cannot be represented.
const QWP_DECIMAL128_MAX_SCALE: u8 = 38;
const QWP_DECIMAL_SCALE_UNSET: u8 = u8::MAX;
const QWP_DECIMAL_MAG_LIMBS: usize = 4;
const QWP_DECIMAL_MAG_BYTES: usize = QWP_DECIMAL_MAG_LIMBS * 8;
const QWP_DECIMAL_SIGN_BIT: u64 = 1u64 << 63;

fn checked_qwp_u32(value: usize, what: &'static str) -> crate::Result<u32> {
    if value > u32::MAX as usize {
        return Err(error::fmt!(
            InvalidApiCall,
            "QWP/UDP {} exceeds maximum of {}",
            what,
            u32::MAX
        ));
    }
    Ok(value as u32)
}

fn checked_qwp_push_index(len: usize, what: &'static str) -> crate::Result<u32> {
    if len >= u32::MAX as usize {
        return Err(error::fmt!(
            InvalidApiCall,
            "QWP/UDP {} exceeds maximum of {}",
            what,
            u32::MAX
        ));
    }
    Ok(len as u32)
}

fn checked_qwp_usize_add(
    current: usize,
    additional: usize,
    what: &'static str,
) -> crate::Result<usize> {
    current.checked_add(additional).ok_or_else(|| {
        error::fmt!(
            InvalidApiCall,
            "QWP/UDP {} exceeds maximum of {}",
            what,
            usize::MAX
        )
    })
}

fn checked_qwp_usize_mul(a: usize, b: usize, what: &'static str) -> crate::Result<usize> {
    a.checked_mul(b).ok_or_else(|| {
        error::fmt!(
            InvalidApiCall,
            "QWP/UDP {} exceeds maximum of {}",
            what,
            usize::MAX
        )
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredQwpDecimal {
    scale: u8,
    negative: bool,
    magnitude: [u64; QWP_DECIMAL_MAG_LIMBS],
}

impl StoredQwpDecimal {
    fn from_decimal_view(value: DecimalView<'_>) -> crate::Result<Option<Self>> {
        match value {
            DecimalView::String { value } => parse_decimal_text(value),
            DecimalView::Scaled { scale, value } => {
                if scale > QWP_DECIMAL_MAX_SCALE {
                    return Err(invalid_decimal_error(format!(
                        "QuestDB decimal scale cannot exceed {}, got {}",
                        QWP_DECIMAL_MAX_SCALE, scale
                    )));
                }
                let (magnitude, negative) = sign_mag_from_signed_be(value.as_ref())?;
                Ok(Some(Self {
                    scale,
                    negative,
                    magnitude,
                }))
            }
        }
    }

    fn wire_bytes_with_scale(
        &self,
        target_scale: u8,
    ) -> crate::Result<[u8; QWP_DECIMAL_MAG_BYTES]> {
        if target_scale < self.scale {
            return Err(error::fmt!(
                InvalidApiCall,
                "cannot rescale decimal from scale {} to {} without precision loss",
                self.scale,
                target_scale
            ));
        }

        let mut magnitude = self.magnitude;
        for _ in 0..u32::from(target_scale - self.scale) {
            mul_mag_small(
                &mut magnitude,
                10,
                "QWP decimal rescale exceeds DECIMAL256 range",
            )?;
        }
        let signed_range_err = if target_scale == self.scale {
            "QWP decimal value exceeds signed DECIMAL256 range"
        } else {
            "QWP decimal rescale exceeds signed DECIMAL256 range"
        };
        sign_mag_to_twos_le_bytes(
            self.negative && !mag_is_zero(&magnitude),
            &magnitude,
            signed_range_err,
        )
    }

    /// Whether the value, brought to `target_scale`, fits a signed integer of
    /// `width` bytes, from the bit lengths of its magnitude and of the power
    /// of ten that the rescale multiplies it by: what
    /// [`Self::wire_bytes_with_scale`] and, for a width below DECIMAL256,
    /// [`narrow_decimal_le_fits`] say of it. `None` when the bit lengths do
    /// not decide, which happens only for a value next to the limit, and for
    /// a value of `target_scale`, which the rescale does not multiply.
    ///
    /// A magnitude `m` of `b` bits and `10^d` of `p` bits give
    /// `2^(b + p - 2) < m * 10^d < 2^(b + p)` for `m > 0` and `d > 0`: the
    /// lower bound is strict because `10^d` is no power of two. So a value
    /// with `b + p` at most `width * 8 - 1` fits either sign, and one with
    /// `b + p` above `width * 8` is too large for both, also for a negative
    /// value, whose limit is `2^(width * 8 - 1)`.
    #[cfg(feature = "_sender-qwp-ws")]
    fn fits_with_scale_by_bit_length(&self, target_scale: u8, width: usize) -> Option<bool> {
        if target_scale < self.scale {
            return Some(false);
        }
        if target_scale == self.scale {
            return None;
        }
        let magnitude_bits = mag_bit_len(&self.magnitude);
        if magnitude_bits == 0 {
            return Some(true);
        }
        // A power of ten above the largest scale is above 2^255.
        let Some(&power_bits) = POW10_BIT_LEN.get(usize::from(target_scale - self.scale)) else {
            return Some(false);
        };
        let product_bits = magnitude_bits + power_bits;
        let positive_bits = width as u32 * 8 - 1;
        if product_bits <= positive_bits {
            Some(true)
        } else if product_bits > positive_bits + 1 {
            Some(false)
        } else {
            None
        }
    }

    fn write_magnitude_to(&self, out: &mut Vec<u8>) {
        for limb in self.magnitude {
            out.extend_from_slice(&limb.to_le_bytes());
        }
    }
}

fn invalid_decimal_error(msg: impl Into<String>) -> crate::Error {
    error::fmt!(InvalidDecimal, "{}", msg.into())
}

fn mag_is_zero(magnitude: &[u64; QWP_DECIMAL_MAG_LIMBS]) -> bool {
    magnitude.iter().all(|&limb| limb == 0)
}

/// The number of bits of `magnitude` below and with its highest set bit; 0
/// for zero.
#[cfg(feature = "_sender-qwp-ws")]
const fn mag_bit_len(magnitude: &[u64; QWP_DECIMAL_MAG_LIMBS]) -> u32 {
    let mut idx = QWP_DECIMAL_MAG_LIMBS;
    while idx > 0 {
        idx -= 1;
        if magnitude[idx] != 0 {
            return idx as u32 * 64 + 64 - magnitude[idx].leading_zeros();
        }
    }
    0
}

/// `POW10_BIT_LEN[d]` is the bit length of `10^d`, for every scale
/// difference up to [`QWP_DECIMAL_MAX_SCALE`].
#[cfg(feature = "_sender-qwp-ws")]
const POW10_BIT_LEN: [u32; QWP_DECIMAL_MAX_SCALE as usize + 1] = {
    let mut bit_lens = [0; QWP_DECIMAL_MAX_SCALE as usize + 1];
    let mut power = [0u64; QWP_DECIMAL_MAG_LIMBS];
    power[0] = 1;
    let mut exponent = 0;
    while exponent < bit_lens.len() {
        bit_lens[exponent] = mag_bit_len(&power);
        let mut carry = 0u128;
        let mut idx = 0;
        while idx < QWP_DECIMAL_MAG_LIMBS {
            let product = power[idx] as u128 * 10 + carry;
            power[idx] = product as u64;
            carry = product >> 64;
            idx += 1;
        }
        // Up to 10^77, the product after the last, every power fits.
        assert!(carry == 0);
        exponent += 1;
    }
    bit_lens
};

fn add_mag_small(
    magnitude: &mut [u64; QWP_DECIMAL_MAG_LIMBS],
    addend: u32,
    err_msg: &'static str,
) -> crate::Result<()> {
    let mut carry = u128::from(addend);
    for limb in magnitude.iter_mut() {
        let sum = u128::from(*limb) + carry;
        *limb = sum as u64;
        carry = sum >> 64;
        if carry == 0 {
            return Ok(());
        }
    }
    Err(invalid_decimal_error(err_msg))
}

fn mul_mag_small(
    magnitude: &mut [u64; QWP_DECIMAL_MAG_LIMBS],
    factor: u32,
    err_msg: &'static str,
) -> crate::Result<()> {
    let mut carry = 0u128;
    for limb in magnitude.iter_mut() {
        let product = u128::from(*limb) * u128::from(factor) + carry;
        *limb = product as u64;
        carry = product >> 64;
    }
    if carry != 0 {
        return Err(invalid_decimal_error(err_msg));
    }
    Ok(())
}

fn negate_twos_complement_be(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = !*byte;
    }
    let mut carry = 1u16;
    for byte in bytes.iter_mut().rev() {
        let sum = u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
        if carry == 0 {
            break;
        }
    }
}

fn sign_mag_from_signed_be(bytes: &[u8]) -> crate::Result<([u64; QWP_DECIMAL_MAG_LIMBS], bool)> {
    if bytes.len() > QWP_DECIMAL_MAG_BYTES {
        return Err(invalid_decimal_error(format!(
            "QWP/UDP decimal mantissa exceeds {} bytes",
            QWP_DECIMAL_MAG_BYTES
        )));
    }
    if bytes.is_empty() {
        return Ok(([0; QWP_DECIMAL_MAG_LIMBS], false));
    }

    let negative = bytes[0] & 0x80 != 0;
    let mut extended = [if negative { 0xFF } else { 0x00 }; QWP_DECIMAL_MAG_BYTES];
    extended[QWP_DECIMAL_MAG_BYTES - bytes.len()..].copy_from_slice(bytes);
    if negative {
        negate_twos_complement_be(&mut extended);
    }

    let mut magnitude = [0u64; QWP_DECIMAL_MAG_LIMBS];
    for (idx, limb) in magnitude.iter_mut().enumerate() {
        let start = QWP_DECIMAL_MAG_BYTES - (idx + 1) * 8;
        let end = start + 8;
        let raw: [u8; 8] = extended[start..end]
            .try_into()
            .expect("fixed-width decimal slice");
        *limb = u64::from_be_bytes(raw);
    }
    let negative = negative && !mag_is_zero(&magnitude);
    Ok((magnitude, negative))
}

fn sign_mag_to_twos_le_bytes(
    negative: bool,
    magnitude: &[u64; QWP_DECIMAL_MAG_LIMBS],
    err_msg: &'static str,
) -> crate::Result<[u8; QWP_DECIMAL_MAG_BYTES]> {
    ensure_signed_decimal256_fits(negative, magnitude, err_msg)?;
    let mut out = [0u8; QWP_DECIMAL_MAG_BYTES];
    for (idx, limb) in magnitude.iter().enumerate() {
        let start = idx * 8;
        out[start..start + 8].copy_from_slice(&limb.to_le_bytes());
    }
    if negative && !mag_is_zero(magnitude) {
        for byte in &mut out {
            *byte = !*byte;
        }
        let mut carry = 1u16;
        for byte in &mut out {
            let sum = u16::from(*byte) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
            if carry == 0 {
                break;
            }
        }
    }
    Ok(out)
}

fn ensure_signed_decimal256_fits(
    negative: bool,
    magnitude: &[u64; QWP_DECIMAL_MAG_LIMBS],
    err_msg: &'static str,
) -> crate::Result<()> {
    let high = magnitude[QWP_DECIMAL_MAG_LIMBS - 1];
    let lower_non_zero = magnitude[..QWP_DECIMAL_MAG_LIMBS - 1]
        .iter()
        .any(|&limb| limb != 0);

    let fits = if negative {
        high < QWP_DECIMAL_SIGN_BIT || (high == QWP_DECIMAL_SIGN_BIT && !lower_non_zero)
    } else {
        high < QWP_DECIMAL_SIGN_BIT
    };

    if fits {
        Ok(())
    } else {
        Err(invalid_decimal_error(err_msg))
    }
}

fn parse_decimal_text(value: &str) -> crate::Result<Option<StoredQwpDecimal>> {
    if value.is_empty() {
        return Err(invalid_decimal_error("empty decimal value"));
    }

    let (negative, body) = match value.as_bytes()[0] {
        b'+' => (false, &value[1..]),
        b'-' => (true, &value[1..]),
        _ => (false, value),
    };
    if body.eq_ignore_ascii_case("nan") || body.eq_ignore_ascii_case("infinity") {
        return Ok(None);
    }
    if body.is_empty() {
        return Err(invalid_decimal_error("missing decimal digits"));
    }

    let mut magnitude = [0u64; QWP_DECIMAL_MAG_LIMBS];
    let mut seen_digit = false;
    let mut seen_point = false;
    let mut seen_exp = false;
    let mut seen_exp_sign = false;
    let mut seen_exp_digit = false;
    let mut exp_negative = false;
    let mut frac_digits = 0u32;
    let mut exponent = 0u32;

    for byte in body.bytes() {
        match byte {
            b'0'..=b'9' if !seen_exp => {
                seen_digit = true;
                mul_mag_small(
                    &mut magnitude,
                    10,
                    "QWP/UDP decimal value exceeds DECIMAL256 range",
                )?;
                add_mag_small(
                    &mut magnitude,
                    u32::from(byte - b'0'),
                    "QWP/UDP decimal value exceeds DECIMAL256 range",
                )?;
                if seen_point {
                    frac_digits = frac_digits.checked_add(1).ok_or_else(|| {
                        invalid_decimal_error("decimal scale exceeds supported range")
                    })?;
                }
            }
            b'0'..=b'9' => {
                seen_exp_digit = true;
                exponent = exponent
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(u32::from(byte - b'0')))
                    .ok_or_else(|| invalid_decimal_error("decimal exponent is too large"))?;
            }
            b'.' if !seen_point && !seen_exp => seen_point = true,
            b'e' | b'E' if !seen_exp && seen_digit => seen_exp = true,
            b'+' | b'-' if seen_exp && !seen_exp_sign && !seen_exp_digit => {
                seen_exp_sign = true;
                exp_negative = byte == b'-';
            }
            _ => {
                return Err(invalid_decimal_error(format!(
                    "invalid decimal value {:?}",
                    value
                )));
            }
        }
    }

    if !seen_digit {
        return Err(invalid_decimal_error(format!(
            "invalid decimal value {:?}",
            value
        )));
    }
    if seen_exp && !seen_exp_digit {
        return Err(invalid_decimal_error(format!(
            "invalid decimal exponent in {:?}",
            value
        )));
    }

    let exponent = if exp_negative {
        -(i64::from(exponent))
    } else {
        i64::from(exponent)
    };
    let mut scale = i64::from(frac_digits) - exponent;
    if scale < 0 {
        let delta = (-scale) as u32;
        if mag_is_zero(&magnitude) {
            scale = 0;
        } else {
            // `10^77` still fits in 256 unsigned bits, so allow that much
            // multiplication here and rely on the final signed DECIMAL256
            // range check during wire encoding.
            if delta > 77 {
                return Err(invalid_decimal_error(
                    "QWP/UDP decimal rescale exceeds DECIMAL256 range",
                ));
            }
            for _ in 0..delta {
                mul_mag_small(
                    &mut magnitude,
                    10,
                    "QWP/UDP decimal rescale exceeds DECIMAL256 range",
                )?;
            }
            scale = 0;
        }
    }
    if scale > i64::from(QWP_DECIMAL_MAX_SCALE) {
        return Err(invalid_decimal_error(format!(
            "QuestDB decimal scale cannot exceed {}, got {}",
            QWP_DECIMAL_MAX_SCALE, scale
        )));
    }

    Ok(Some(StoredQwpDecimal {
        scale: scale as u8,
        negative: negative && !mag_is_zero(&magnitude),
        magnitude,
    }))
}

// --- Arena slice types ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ByteSlice {
    offset: u32,
    len: u32,
}

impl ByteSlice {
    fn as_range(&self) -> std::ops::Range<usize> {
        self.offset as usize..(self.offset as usize + self.len as usize)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NameSlice(ByteSlice);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValueSlice(ByteSlice);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DecimalValue {
    magnitude: ValueSlice,
    scale: u8,
    negative: bool,
}

impl DecimalValue {
    fn load_magnitude(self, value_bytes: &[u8]) -> crate::Result<[u64; QWP_DECIMAL_MAG_LIMBS]> {
        let bytes = &value_bytes[self.magnitude.0.as_range()];
        if bytes.len() != QWP_DECIMAL_MAG_BYTES {
            return Err(error::fmt!(
                InvalidApiCall,
                "internal QWP decimal magnitude length mismatch: expected {}, got {}",
                QWP_DECIMAL_MAG_BYTES,
                bytes.len()
            ));
        }

        let mut magnitude = [0u64; QWP_DECIMAL_MAG_LIMBS];
        for (idx, limb) in magnitude.iter_mut().enumerate() {
            let start = idx * 8;
            let end = start + 8;
            let raw: [u8; 8] = bytes[start..end]
                .try_into()
                .expect("slice length is validated above");
            *limb = u64::from_le_bytes(raw);
        }
        Ok(magnitude)
    }

    fn wire_bytes_with_scale(
        self,
        value_bytes: &[u8],
        target_scale: u8,
    ) -> crate::Result<[u8; QWP_DECIMAL_MAG_BYTES]> {
        StoredQwpDecimal {
            scale: self.scale,
            negative: self.negative,
            magnitude: self.load_magnitude(value_bytes)?,
        }
        .wire_bytes_with_scale(target_scale)
    }
}

// --- Column kind ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ColumnKind {
    Bool,
    Symbol,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    String,
    Decimal64,
    Decimal128,
    Decimal,
    DoubleArray,
    TimestampMicros,
    TimestampNanos,
    Uuid,
    Long256,
    Ipv4,
    Date,
    Char,
    Binary,
    Geohash,
    LongArray,
}

// --- Designated timestamp ---

#[derive(Clone, Copy, Debug)]
enum DesignatedTs {
    Micros(i64),
    Nanos(i64),
}

// --- Value reference into arenas ---

#[derive(Clone, Copy, Debug)]
enum ValueRef {
    Bool(bool),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    TimestampMicros(i64),
    TimestampNanos(i64),
    Symbol(ValueSlice),
    String(ValueSlice),
    DecimalNull,
    Decimal(DecimalValue),
    Decimal64Null,
    Decimal64(DecimalValue),
    Decimal128Null,
    Decimal128(DecimalValue),
    DoubleArray(ValueSlice),
    Uuid(ValueSlice),
    Long256(ValueSlice),
    Ipv4(u32),
    DateMillis(i64),
    Char(u16),
    Binary(ValueSlice),
    Geohash { bits: u64, precision_bits: u8 },
    LongArray(ValueSlice),
}

impl ValueRef {
    fn kind(&self) -> ColumnKind {
        match self {
            ValueRef::Bool(_) => ColumnKind::Bool,
            ValueRef::I8(_) => ColumnKind::I8,
            ValueRef::I16(_) => ColumnKind::I16,
            ValueRef::I32(_) => ColumnKind::I32,
            ValueRef::I64(_) => ColumnKind::I64,
            ValueRef::F32(_) => ColumnKind::F32,
            ValueRef::F64(_) => ColumnKind::F64,
            ValueRef::TimestampMicros(_) => ColumnKind::TimestampMicros,
            ValueRef::TimestampNanos(_) => ColumnKind::TimestampNanos,
            ValueRef::Symbol(_) => ColumnKind::Symbol,
            ValueRef::String(_) => ColumnKind::String,
            ValueRef::DecimalNull | ValueRef::Decimal(_) => ColumnKind::Decimal,
            ValueRef::Decimal64Null | ValueRef::Decimal64(_) => ColumnKind::Decimal64,
            ValueRef::Decimal128Null | ValueRef::Decimal128(_) => ColumnKind::Decimal128,
            ValueRef::DoubleArray(_) => ColumnKind::DoubleArray,
            ValueRef::Uuid(_) => ColumnKind::Uuid,
            ValueRef::Long256(_) => ColumnKind::Long256,
            ValueRef::Ipv4(_) => ColumnKind::Ipv4,
            ValueRef::DateMillis(_) => ColumnKind::Date,
            ValueRef::Char(_) => ColumnKind::Char,
            ValueRef::Binary(_) => ColumnKind::Binary,
            ValueRef::Geohash { .. } => ColumnKind::Geohash,
            ValueRef::LongArray(_) => ColumnKind::LongArray,
        }
    }
}

// --- Cell reference (planner scratch) ---

const CELL_END: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct CellRef {
    row_idx: u32,
    /// Pre-computed symbol dictionary index; unused for non-symbol columns.
    symbol_dict_idx: u32,
    next: u32,
    value: ValueRef,
}

// --- Row and entry metadata ---

#[derive(Clone, Copy, Debug)]
struct RowMeta {
    table: NameSlice,
    entry_start: u32,
    entry_count: u32,
    designated_ts: Option<DesignatedTs>,
}

#[derive(Clone, Copy, Debug)]
struct EntryMeta {
    name: NameSlice,
    value: ValueRef,
}

// --- Segment metadata ---

#[derive(Clone, Copy, Debug)]
struct SegmentMeta {
    table: NameSlice,
    row_start: u32,
    row_count: u32,
}

// --- Pending row state ---

#[derive(Clone, Copy, Debug)]
struct PendingRowState {
    table: Option<NameSlice>,
    entry_start: u32,
    name_bytes_start: u32,
    value_bytes_start: u32,
    saved_state: BufferState,
}

impl PendingRowState {
    fn empty() -> Self {
        Self {
            table: None,
            entry_start: 0,
            name_bytes_start: 0,
            value_bytes_start: 0,
            saved_state: BufferState::new(),
        }
    }
}

// --- Buffer state ---

#[derive(Clone, Copy, Debug)]
struct BufferState {
    op_state: OpState,
    row_count: usize,
}

impl BufferState {
    fn new() -> Self {
        Self {
            op_state: OpState::new(),
            row_count: 0,
        }
    }
}

// --- Size hint ---

#[derive(Clone, Debug)]
struct QwpSizeHint {
    committed_len: usize,
    planner: RowGroupPlanner,
    scratch: RowGroupPlanner,
    group_table: Option<NameSlice>,
    completed: Vec<RowGroupPlanner>,
    completed_count: usize,
}

impl QwpSizeHint {
    fn new() -> Self {
        Self {
            committed_len: 0,
            planner: RowGroupPlanner::new(),
            scratch: RowGroupPlanner::new(),
            group_table: None,
            completed: Vec::new(),
            completed_count: 0,
        }
    }

    fn clear(&mut self) {
        self.committed_len = 0;
        self.planner.clear();
        for p in &mut self.completed[..self.completed_count] {
            p.clear();
        }
        // Ensure scratch retains capacity for the next cycle by swapping
        // with a planner that was used (and thus has capacity). Without
        // this, scratch can be left zero-capacity after a pool-growth
        // cycle and would allocate on first use in the next cycle.
        if self.completed_count > 0 {
            std::mem::swap(
                &mut self.scratch,
                &mut self.completed[self.completed_count - 1],
            );
        } else {
            std::mem::swap(&mut self.scratch, &mut self.planner);
        }
        self.scratch.clear();
        self.completed_count = 0;
        self.group_table = None;
    }

    fn reserve(&mut self, additional: usize, max_segments: usize) {
        self.planner.reserve_for_encoded_bytes(additional);
        self.scratch.reserve_for_encoded_bytes(additional);
        self.completed.reserve(max_segments);
    }

    fn len(&self) -> usize {
        self.committed_len
    }

    fn segment_planner(&self, seg_idx: usize) -> crate::Result<&RowGroupPlanner> {
        if seg_idx < self.completed_count {
            Ok(&self.completed[seg_idx])
        } else if seg_idx == self.completed_count {
            Ok(&self.planner)
        } else {
            Err(error::fmt!(
                InvalidApiCall,
                "internal error: missing cached planner for segment {}",
                seg_idx
            ))
        }
    }

    fn add_committed_row(
        &mut self,
        row: &RowMeta,
        entries: &[EntryMeta],
        name_bytes: &[u8],
        value_bytes: &[u8],
        last_segment_table: Option<NameSlice>,
    ) -> crate::Result<()> {
        let table_name = &name_bytes[row.table.0.as_range()];
        let same_group = if let Some(group_table) = self.group_table {
            if let Some(seg_table) = last_segment_table {
                &name_bytes[group_table.0.as_range()] == table_name
                    && &name_bytes[seg_table.0.as_range()] == table_name
            } else {
                false
            }
        } else {
            false
        };

        let row_entries =
            &entries[row.entry_start as usize..(row.entry_start + row.entry_count) as usize];

        if same_group {
            let previous_len = self.planner.current_len;
            let cp = self.planner.checkpoint();
            if let Err(err) =
                self.planner
                    .add_row(row, row_entries, name_bytes, value_bytes, table_name.len())
            {
                self.planner.rollback(cp);
                return Err(err);
            }
            let new_len = self.planner.current_len;
            self.committed_len = self.committed_len - previous_len + new_len;
            return Ok(());
        }

        self.scratch.clear();
        self.scratch
            .add_row(row, row_entries, name_bytes, value_bytes, table_name.len())?;
        self.committed_len += self.scratch.current_len;

        if self.group_table.is_some() {
            if self.completed_count < self.completed.len() {
                std::mem::swap(&mut self.planner, &mut self.completed[self.completed_count]);
            } else {
                let saved = std::mem::replace(&mut self.planner, RowGroupPlanner::new());
                self.completed.push(saved);
            }
            self.completed_count += 1;
            std::mem::swap(&mut self.planner, &mut self.scratch);
        } else {
            std::mem::swap(&mut self.planner, &mut self.scratch);
        }
        self.group_table = Some(row.table);
        Ok(())
    }
}

// --- Stored rewind state ---
// We intentionally avoid snapshotting QwpSizeHint here because that would clone
// planner Vecs on every capture. Instead we store only scalar arena lengths and
// recompute the size hint from committed rows on rewind. The O(rows) replay
// cost is acceptable because rewind is not a steady-state hot path.

#[derive(Clone, Copy, Debug)]
struct QwpMarker {
    rows_len: u32,
    entries_len: u32,
    segments_len: u32,
    tail_segment_row_count: Option<u32>,
    name_bytes_len: u32,
    value_bytes_len: u32,
    state: BufferState,
}

// --- QwpBuffer ---

#[derive(Debug)]
pub(crate) struct QwpBuffer {
    name_bytes: Vec<u8>,
    value_bytes: Vec<u8>,
    rows: Vec<RowMeta>,
    entries: Vec<EntryMeta>,
    segments: Vec<SegmentMeta>,
    pending: PendingRowState,
    state: BufferState,
    size_hint: QwpSizeHint,
    bookmark_meta: BufferBookmarkMeta,
    bookmark: StoredBookmark<QwpMarker>,
    max_name_len: usize,
}

impl Clone for QwpBuffer {
    fn clone(&self) -> Self {
        // Copy only live data, not spare capacity
        let name_bytes = self.name_bytes[..].to_vec();
        let value_bytes = self.value_bytes[..].to_vec();
        let rows = self.rows[..].to_vec();
        let entries = self.entries[..].to_vec();
        let segments = self.segments[..].to_vec();
        Self {
            name_bytes,
            value_bytes,
            rows,
            entries,
            segments,
            pending: self.pending,
            state: self.state,
            size_hint: self.size_hint.clone(),
            // Preserve the stored rewind payload so marker-based rewind on the
            // clone matches historical behavior, but assign a fresh origin so
            // explicit bookmarks from the source buffer still fail on the
            // clone.
            bookmark_meta: BufferBookmarkMeta::new(),
            bookmark: self.bookmark,
            max_name_len: self.max_name_len,
        }
    }
}

impl QwpBuffer {
    pub(crate) fn new(max_name_len: usize) -> Self {
        Self {
            name_bytes: Vec::new(),
            value_bytes: Vec::new(),
            rows: Vec::new(),
            entries: Vec::new(),
            segments: Vec::new(),
            pending: PendingRowState::empty(),
            state: BufferState::new(),
            size_hint: QwpSizeHint::new(),
            bookmark_meta: BufferBookmarkMeta::new(),
            bookmark: StoredBookmark::new(),
            max_name_len,
        }
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        // Heuristic prewarm: use the minimum encoded schema contribution per
        // entry (~3 bytes) to size the primary arenas and active planners.
        // Dense shapes such as packed booleans can still outgrow this initial
        // estimate and rely on first-use warmup to settle at steady-state
        // capacity.
        let max_entries = additional / 3;
        let max_rows = max_entries;
        let max_segments = (max_rows / 4).max(1);
        self.name_bytes.reserve(additional);
        self.value_bytes.reserve(additional);
        self.rows.reserve(max_rows.max(1));
        self.entries.reserve(max_entries.max(1));
        self.segments.reserve(max_segments);
        self.size_hint.reserve(additional, max_segments);
    }

    pub(crate) fn len(&self) -> usize {
        self.size_hint.len() + self.pending_size_hint()
    }

    pub(crate) fn row_count(&self) -> usize {
        self.state.row_count
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pending.table.is_none() && self.rows.is_empty()
    }

    pub(crate) fn capacity(&self) -> usize {
        self.name_bytes.capacity()
            + self.value_bytes.capacity()
            + self.rows.capacity() * std::mem::size_of::<RowMeta>()
            + self.entries.capacity() * std::mem::size_of::<EntryMeta>()
            + self.segments.capacity() * std::mem::size_of::<SegmentMeta>()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &[]
    }

    fn snapshot_bookmark_state(&self) -> crate::Result<QwpMarker> {
        Ok(QwpMarker {
            rows_len: checked_qwp_u32(self.rows.len(), "row metadata length")?,
            entries_len: checked_qwp_u32(self.entries.len(), "entry metadata length")?,
            segments_len: checked_qwp_u32(self.segments.len(), "segment metadata length")?,
            tail_segment_row_count: self.segments.last().map(|s| s.row_count),
            name_bytes_len: checked_qwp_u32(self.name_bytes.len(), "name_bytes length")?,
            value_bytes_len: checked_qwp_u32(self.value_bytes.len(), "value_bytes length")?,
            state: self.state,
        })
    }

    fn rewind_to_state(&mut self, marker: QwpMarker) -> crate::Result<()> {
        let size_hint = self.build_size_hint_for_target(
            marker.segments_len as usize,
            marker.tail_segment_row_count,
        )?;

        self.rows.truncate(marker.rows_len as usize);
        self.entries.truncate(marker.entries_len as usize);
        self.name_bytes.truncate(marker.name_bytes_len as usize);
        self.value_bytes.truncate(marker.value_bytes_len as usize);
        self.segments.truncate(marker.segments_len as usize);
        if let Some(tail_row_count) = marker.tail_segment_row_count
            && let Some(last_seg) = self.segments.last_mut()
        {
            last_seg.row_count = tail_row_count;
        }
        self.pending = PendingRowState::empty();
        self.state = marker.state;
        self.size_hint = size_hint;
        self.bookmark.clear();
        Ok(())
    }

    pub(crate) fn set_marker(&mut self) -> crate::Result<()> {
        self.state.op_state.ensure_marker_can_be_set()?;
        let marker = self.snapshot_bookmark_state()?;
        self.bookmark.capture(self.bookmark_meta.origin(), marker);
        Ok(())
    }

    pub(crate) fn bookmark(&mut self) -> crate::Result<Bookmark> {
        self.state.op_state.ensure_bookmark_can_be_set()?;
        let marker = self.snapshot_bookmark_state()?;
        Ok(self.bookmark.capture(self.bookmark_meta.origin(), marker))
    }

    pub(crate) fn rewind_to_bookmark(&mut self, bookmark: Bookmark) -> crate::Result<()> {
        let marker = self
            .bookmark
            .restore(self.bookmark_meta.origin(), bookmark)?;
        self.rewind_to_state(marker)
    }

    pub(crate) fn clear_bookmark(&mut self, bookmark: Bookmark) {
        self.bookmark
            .clear_if_matches(self.bookmark_meta.origin(), bookmark);
    }

    pub(crate) fn rewind_to_marker(&mut self) -> crate::Result<()> {
        let marker = self
            .bookmark
            .current()
            .ok_or_else(OpState::missing_marker_error)?;
        self.rewind_to_state(marker)
    }

    pub(crate) fn clear_marker(&mut self) {
        self.bookmark.clear();
    }

    pub(crate) fn clear(&mut self) {
        self.name_bytes.clear();
        self.value_bytes.clear();
        self.rows.clear();
        self.entries.clear();
        self.segments.clear();
        self.pending = PendingRowState::empty();
        self.state = BufferState::new();
        self.size_hint.clear();
        self.bookmark.clear();
    }

    fn build_size_hint_for_target(
        &self,
        segments_len: usize,
        tail_segment_row_count: Option<u32>,
    ) -> crate::Result<QwpSizeHint> {
        let mut size_hint = QwpSizeHint::new();
        let mut prev_seg_table: Option<NameSlice> = None;
        for seg_idx in 0..segments_len {
            let segment = self.segments[seg_idx];
            let row_count = if seg_idx + 1 == segments_len {
                tail_segment_row_count.unwrap_or(segment.row_count)
            } else {
                segment.row_count
            };
            let start = segment.row_start as usize;
            for i in 0..row_count as usize {
                let row = &self.rows[start + i];
                let last_seg_table = if i == 0 {
                    prev_seg_table
                } else {
                    Some(segment.table)
                };
                size_hint.add_committed_row(
                    row,
                    &self.entries,
                    &self.name_bytes,
                    &self.value_bytes,
                    last_seg_table,
                )?;
            }
            if row_count > 0 {
                prev_seg_table = Some(segment.table);
            }
        }
        Ok(size_hint)
    }

    pub(crate) fn check_can_flush(&self) -> crate::Result<()> {
        self.check_op(Op::Flush)
    }

    #[inline(always)]
    fn check_op(&self, op: Op) -> crate::Result<()> {
        self.state.op_state.check_unordered(op)
    }

    fn validate_max_name_len(&self, name: &str) -> crate::Result<()> {
        if name.len() > self.max_name_len {
            return Err(error::fmt!(
                InvalidName,
                "Bad name: {:?}: Too long (max {} characters)",
                name,
                self.max_name_len
            ));
        }
        Ok(())
    }

    fn checked_arena_offset(
        arena_len: usize,
        append_len: usize,
        arena_name: &'static str,
    ) -> crate::Result<u32> {
        let end = arena_len.checked_add(append_len).ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "QWP/UDP {} arena exceeds maximum of {} bytes",
                arena_name,
                u32::MAX
            )
        })?;
        if end > u32::MAX as usize {
            return Err(error::fmt!(
                InvalidApiCall,
                "QWP/UDP {} arena exceeds maximum of {} bytes",
                arena_name,
                u32::MAX
            ));
        }
        Ok(arena_len as u32)
    }

    fn append_name(&mut self, name: &str) -> crate::Result<NameSlice> {
        let offset = Self::checked_arena_offset(self.name_bytes.len(), name.len(), "name_bytes")?;
        let len = checked_qwp_u32(name.len(), "name length")?;
        self.name_bytes.extend_from_slice(name.as_bytes());
        Ok(NameSlice(ByteSlice { offset, len }))
    }

    fn append_value_str(&mut self, value: &str) -> crate::Result<ValueSlice> {
        let offset =
            Self::checked_arena_offset(self.value_bytes.len(), value.len(), "value_bytes")?;
        let len = checked_qwp_u32(value.len(), "value length")?;
        self.value_bytes.extend_from_slice(value.as_bytes());
        Ok(ValueSlice(ByteSlice { offset, len }))
    }

    fn append_value_long256(
        &mut self,
        value: &[u8; QWP_LONG256_BYTES],
    ) -> crate::Result<ValueSlice> {
        let offset =
            Self::checked_arena_offset(self.value_bytes.len(), QWP_LONG256_BYTES, "value_bytes")?;
        self.value_bytes.extend_from_slice(value);
        Ok(ValueSlice(ByteSlice {
            offset,
            len: checked_qwp_u32(QWP_LONG256_BYTES, "long256 length")?,
        }))
    }

    fn append_value_uuid(&mut self, lo: u64, hi: u64) -> crate::Result<ValueSlice> {
        let offset = Self::checked_arena_offset(self.value_bytes.len(), 16, "value_bytes")?;
        self.value_bytes.extend_from_slice(&lo.to_le_bytes());
        self.value_bytes.extend_from_slice(&hi.to_le_bytes());
        Ok(ValueSlice(ByteSlice {
            offset,
            len: checked_qwp_u32(16, "uuid length")?,
        }))
    }

    fn append_value_decimal(
        &mut self,
        value: DecimalView<'_>,
    ) -> crate::Result<Option<DecimalValue>> {
        let Some(decimal) = StoredQwpDecimal::from_decimal_view(value)? else {
            return Ok(None);
        };
        let offset = Self::checked_arena_offset(
            self.value_bytes.len(),
            QWP_DECIMAL_MAG_BYTES,
            "value_bytes",
        )?;
        decimal.write_magnitude_to(&mut self.value_bytes);
        Ok(Some(DecimalValue {
            magnitude: ValueSlice(ByteSlice {
                offset,
                len: checked_qwp_u32(QWP_DECIMAL_MAG_BYTES, "decimal magnitude length")?,
            }),
            scale: decimal.scale,
            negative: decimal.negative,
        }))
    }

    fn append_value_array<T, D>(&mut self, view: &T) -> crate::Result<ValueSlice>
    where
        T: NdArrayView<D>,
        D: ArrayElement + ArrayElementSealed,
    {
        let ndim = view.ndim();
        if ndim == 0 {
            return Err(error::fmt!(
                ArrayError,
                "Zero-dimensional arrays are not supported",
            ));
        }
        if ndim > MAX_ARRAY_DIMS {
            return Err(error::fmt!(
                ArrayError,
                "Array dimension mismatch: expected at most {} dimensions, but got {}",
                MAX_ARRAY_DIMS,
                ndim
            ));
        }

        let array_buf_size = ndarr::check_and_get_array_bytes_size(view)?;
        let shape_header_size = checked_qwp_usize_mul(ndim, 4, "array shape header size")?;
        let payload_len = checked_qwp_usize_add(1, shape_header_size, "array payload size")?;
        let payload_len = checked_qwp_usize_add(payload_len, array_buf_size, "array payload size")?;

        let offset =
            Self::checked_arena_offset(self.value_bytes.len(), payload_len, "value_bytes")?;
        let len = checked_qwp_u32(payload_len, "array value length")?;

        let ndim_u8 = u8::try_from(ndim).map_err(|_| {
            error::fmt!(
                ArrayError,
                "Array dimension rank exceeds maximum encodable size of {}",
                u8::MAX
            )
        })?;

        let start = self.value_bytes.len();
        self.value_bytes.push(ndim_u8);
        for i in 0..ndim {
            let dim = view.dim(i)?;
            // This should already hold because `check_and_get_array_bytes_size()`
            // enforces `MAX_ARRAY_DIM_LEN`, but keep the narrowing explicit so
            // any future limit changes still fail with a precise error here.
            let dim = u32::try_from(dim).map_err(|_| {
                error::fmt!(
                    ArrayError,
                    "Array dimension {} exceeds maximum encodable size of {}",
                    i,
                    u32::MAX
                )
            })?;
            self.value_bytes.extend_from_slice(&dim.to_le_bytes());
        }
        let data_start = self.value_bytes.len();
        self.value_bytes.resize(data_start + array_buf_size, 0);
        if let Err(err) = ndarr::write_array_data(
            view,
            &mut self.value_bytes[data_start..data_start + array_buf_size],
            array_buf_size,
        ) {
            self.value_bytes.truncate(start);
            return Err(err);
        }

        Ok(ValueSlice(ByteSlice { offset, len }))
    }

    #[cfg(test)]
    fn name_str(&self, ns: NameSlice) -> &str {
        std::str::from_utf8(&self.name_bytes[ns.0.as_range()]).expect("name must be valid UTF-8")
    }

    fn rollback_pending(&mut self) {
        let saved_state = self.pending.saved_state;
        self.entries.truncate(self.pending.entry_start as usize);
        self.name_bytes
            .truncate(self.pending.name_bytes_start as usize);
        self.value_bytes
            .truncate(self.pending.value_bytes_start as usize);
        self.state = saved_state;
        self.pending = PendingRowState::empty();
    }

    fn push_entry(&mut self, entry: EntryMeta) -> crate::Result<()> {
        checked_qwp_push_index(self.entries.len(), "entry metadata length")?;
        self.entries.push(entry);
        Ok(())
    }

    fn mark_pending_entry_name(&self, name: &str) -> crate::Result<()> {
        // Linear scan over current row's entries for duplicate detection
        let start = self.pending.entry_start as usize;
        let name_bytes = name.as_bytes();
        for entry in &self.entries[start..] {
            let entry_name = &self.name_bytes[entry.name.0.as_range()];
            if entry_name == name_bytes {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "column '{}' already set for current row",
                    name
                ));
            }
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn table<'a, N>(&mut self, name: N) -> crate::Result<&mut Self>
    where
        N: TryInto<TableName<'a>>,
        Error: From<N::Error>,
    {
        let name: TableName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Table)?;

        // Record rollback points
        self.pending = PendingRowState {
            table: None, // set below
            entry_start: checked_qwp_u32(self.entries.len(), "entry metadata length")?,
            name_bytes_start: checked_qwp_u32(self.name_bytes.len(), "name_bytes length")?,
            value_bytes_start: checked_qwp_u32(self.value_bytes.len(), "value_bytes length")?,
            saved_state: self.state,
        };

        let table_ns = self.append_name(name.as_ref())?;
        self.pending.table = Some(table_ns);
        self.state.op_state.record_table();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn symbol<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        S: AsRef<str>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Symbol)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_vs = self.append_value_str(value.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Symbol(value_vs),
        })?;
        self.state.op_state.record_symbol();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_bool<'a, N>(&mut self, name: N, value: bool) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Bool(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i8<'a, N>(&mut self, name: N, value: i8) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::I8(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i16<'a, N>(&mut self, name: N, value: i16) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::I16(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i32<'a, N>(&mut self, name: N, value: i32) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::I32(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i64<'a, N>(&mut self, name: N, value: i64) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::I64(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_f32<'a, N>(&mut self, name: N, value: f32) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::F32(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_f64<'a, N>(&mut self, name: N, value: f64) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::F64(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_str<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        S: AsRef<str>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_vs = self.append_value_str(value.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::String(value_vs),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_dec<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        S: TryInto<DecimalView<'a>>,
        Error: From<N::Error>,
        Error: From<S::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        let value: DecimalView<'a> = value.try_into()?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_ref = match self.append_value_decimal(value)? {
            Some(value_ref) => ValueRef::Decimal(value_ref),
            None => ValueRef::DecimalNull,
        };
        self.push_entry(EntryMeta {
            name: name_ns,
            value: value_ref,
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_dec64<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        S: TryInto<DecimalView<'a>>,
        Error: From<N::Error>,
        Error: From<S::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        let value: DecimalView<'a> = value.try_into()?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_ref = match self.append_value_decimal(value)? {
            Some(decimal_value) => {
                check_decimal_scale(64, QWP_DECIMAL64_MAX_SCALE, decimal_value.scale)?;
                let bytes =
                    decimal_value.wire_bytes_with_scale(&self.value_bytes, decimal_value.scale)?;
                narrow_decimal_le_fits(&bytes, 8).ok_or_else(|| decimal_fit_error(64))?;
                ValueRef::Decimal64(decimal_value)
            }
            None => ValueRef::Decimal64Null,
        };
        self.push_entry(EntryMeta {
            name: name_ns,
            value: value_ref,
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_dec128<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        S: TryInto<DecimalView<'a>>,
        Error: From<N::Error>,
        Error: From<S::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        let value: DecimalView<'a> = value.try_into()?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_ref = match self.append_value_decimal(value)? {
            Some(decimal_value) => {
                check_decimal_scale(128, QWP_DECIMAL128_MAX_SCALE, decimal_value.scale)?;
                let bytes =
                    decimal_value.wire_bytes_with_scale(&self.value_bytes, decimal_value.scale)?;
                narrow_decimal_le_fits(&bytes, 16).ok_or_else(|| decimal_fit_error(128))?;
                ValueRef::Decimal128(decimal_value)
            }
            None => ValueRef::Decimal128Null,
        };
        self.push_entry(EntryMeta {
            name: name_ns,
            value: value_ref,
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_uuid<'a, N>(
        &mut self,
        name: N,
        lo: u64,
        hi: u64,
    ) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_vs = self.append_value_uuid(lo, hi)?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Uuid(value_vs),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_long256<'a, N>(
        &mut self,
        name: N,
        value: &[u8; QWP_LONG256_BYTES],
    ) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_vs = self.append_value_long256(value)?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Long256(value_vs),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_ipv4<'a, N>(&mut self, name: N, value: u32) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Ipv4(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_date<'a, N>(&mut self, name: N, millis: i64) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::DateMillis(millis),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_char<'a, N>(&mut self, name: N, value: u16) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Char(value),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_binary<'a, N>(&mut self, name: N, value: &[u8]) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let offset =
            Self::checked_arena_offset(self.value_bytes.len(), value.len(), "value_bytes")?;
        let len = checked_qwp_u32(value.len(), "binary length")?;
        self.value_bytes.extend_from_slice(value);
        let value_vs = ValueSlice(ByteSlice { offset, len });
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Binary(value_vs),
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_geohash<'a, N>(
        &mut self,
        name: N,
        bits: u64,
        precision_bits: u8,
    ) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        if !(1..=60).contains(&precision_bits) {
            return Err(error::fmt!(
                InvalidApiCall,
                "GEOHASH precision must be in 1..=60, got {}",
                precision_bits
            ));
        }
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        self.push_entry(EntryMeta {
            name: name_ns,
            value: ValueRef::Geohash {
                bits,
                precision_bits,
            },
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[allow(private_bounds)]
    pub(crate) fn column_arr<'a, N, T, D>(&mut self, name: N, view: &T) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        T: NdArrayView<D>,
        D: ArrayElement + ArrayElementSealed,
        Error: From<N::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_vs = self.append_value_array(view)?;
        let value = match D::type_tag() {
            tag if tag == <f64 as ArrayElementSealed>::type_tag() => {
                ValueRef::DoubleArray(value_vs)
            }
            tag if tag == <i64 as ArrayElementSealed>::type_tag() => ValueRef::LongArray(value_vs),
            other => {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "Unsupported array element type tag {}",
                    other
                ));
            }
        };
        self.push_entry(EntryMeta {
            name: name_ns,
            value,
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_ts<'a, N, T>(&mut self, name: N, value: T) -> crate::Result<&mut Self>
    where
        N: TryInto<ColumnName<'a>>,
        T: TryInto<Timestamp>,
        Error: From<N::Error>,
        Error: From<T::Error>,
    {
        let name: ColumnName<'a> = name.try_into()?;
        self.validate_max_name_len(name.as_ref())?;
        self.check_op(Op::Column)?;
        self.mark_pending_entry_name(name.as_ref())?;
        let ts: Timestamp = value.try_into()?;
        let name_ns = self.append_name(name.as_ref())?;
        let value_ref = match ts {
            Timestamp::Micros(v) => ValueRef::TimestampMicros(v.as_i64()),
            Timestamp::Nanos(v) => ValueRef::TimestampNanos(v.as_i64()),
        };
        self.push_entry(EntryMeta {
            name: name_ns,
            value: value_ref,
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn at<T>(&mut self, timestamp: T) -> crate::Result<()>
    where
        T: TryInto<Timestamp>,
        Error: From<T::Error>,
    {
        self.check_op(Op::At)?;
        let timestamp: Timestamp = timestamp.try_into()?;
        let number = match timestamp {
            Timestamp::Micros(ts) => ts.as_i64(),
            Timestamp::Nanos(ts) => ts.as_i64(),
        };
        if number < 0 {
            return Err(error::fmt!(
                InvalidTimestamp,
                "Timestamp {} is negative. It must be >= 0.",
                number
            ));
        }
        self.commit_current_row(Some(to_designated_ts(timestamp)))
    }

    #[inline(always)]
    pub(crate) fn at_now(&mut self) -> crate::Result<()> {
        self.check_op(Op::At)?;
        self.commit_current_row(None)
    }

    fn commit_current_row(&mut self, designated_ts: Option<DesignatedTs>) -> crate::Result<()> {
        let table_ns = match self.pending.table {
            Some(ns) => ns,
            None => {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "table() must be called before adding columns"
                ));
            }
        };

        let entry_start = self.pending.entry_start;
        let last_seg_table = self.segments.last().map(|s| s.table);

        // If the new row belongs to the same table as the last segment,
        // we extend that segment instead of pushing a new one.
        // Carry the segment index and precomputed new row count together
        // so the later commit has no unwrap() calls.
        let seg_extend: Option<usize> = if let (Some(last_table), Some(last_idx)) =
            (last_seg_table, self.segments.len().checked_sub(1))
        {
            if self.name_bytes[last_table.0.as_range()] == self.name_bytes[table_ns.0.as_range()] {
                Some(last_idx)
            } else {
                None
            }
        } else {
            None
        };

        // seg_update: either extend an existing segment (with its index and
        // precomputed new row count) or push a new one. Preflighting here
        // avoids unwrap() calls in the infallible commit section below.
        enum SegUpdate {
            Extend { idx: usize, new_row_count: u32 },
            PushNew,
        }

        let (entry_count, row_start, seg_update) = match (|| -> crate::Result<_> {
            let entries_len = checked_qwp_u32(self.entries.len(), "entry metadata length")?;
            let entry_count = entries_len.checked_sub(entry_start).ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "internal error: pending entry_start exceeds entry metadata length"
                )
            })?;

            if entry_count == 0 {
                return Err(error::fmt!(InvalidApiCall, "no columns were provided"));
            }

            let row_start = checked_qwp_push_index(self.rows.len(), "row metadata length")?;
            let seg_update = if let Some(seg_idx) = seg_extend {
                let new_row_count =
                    self.segments[seg_idx]
                        .row_count
                        .checked_add(1)
                        .ok_or_else(|| {
                            error::fmt!(
                                InvalidApiCall,
                                "QWP/UDP segment row count exceeds maximum of {}",
                                u32::MAX
                            )
                        })?;
                SegUpdate::Extend {
                    idx: seg_idx,
                    new_row_count,
                }
            } else {
                checked_qwp_push_index(self.segments.len(), "segment metadata length")?;
                SegUpdate::PushNew
            };
            Ok((entry_count, row_start, seg_update))
        })() {
            Ok(values) => values,
            Err(err) => {
                self.rollback_pending();
                return Err(err);
            }
        };

        let row = RowMeta {
            table: table_ns,
            entry_start,
            entry_count,
            designated_ts,
        };

        // Update size hint before segments (fallible, must not leave partial state)
        if let Err(err) = self.size_hint.add_committed_row(
            &row,
            &self.entries,
            &self.name_bytes,
            &self.value_bytes,
            last_seg_table,
        ) {
            self.rollback_pending();
            return Err(err);
        }

        // Remaining updates are infallible because the last fallible checks
        // were preflighted above.
        match seg_update {
            SegUpdate::Extend { idx, new_row_count } => {
                self.segments[idx].row_count = new_row_count;
            }
            SegUpdate::PushNew => {
                self.segments.push(SegmentMeta {
                    table: table_ns,
                    row_start,
                    row_count: 1,
                });
            }
        }

        self.rows.push(row);
        self.state.row_count += 1;
        self.state.op_state.finish_row();
        self.pending = PendingRowState::empty();
        Ok(())
    }

    /// Rough estimate for the uncommitted row; replaced by the accurate
    /// `RowGroupPlanner` value once the row is committed via `at()`/`at_now()`.
    fn pending_size_hint(&self) -> usize {
        let Some(table_ns) = self.pending.table else {
            return 0;
        };
        let mut size = table_ns.0.len as usize;
        for entry in &self.entries[self.pending.entry_start as usize..] {
            size += entry.name.0.len as usize;
            size += match &entry.value {
                ValueRef::Bool(_) | ValueRef::I8(_) => 1,
                ValueRef::I16(_) | ValueRef::Char(_) => 2,
                ValueRef::I32(_) | ValueRef::Ipv4(_) | ValueRef::F32(_) => 4,
                ValueRef::Symbol(vs) => vs.0.len as usize + 3,
                ValueRef::I64(_) | ValueRef::F64(_) | ValueRef::DateMillis(_) => 8,
                ValueRef::Uuid(_) => 16,
                ValueRef::Long256(_) => QWP_LONG256_BYTES,
                ValueRef::String(vs) => vs.0.len as usize + 9,
                ValueRef::Binary(vs) => vs.0.len as usize + 9,
                ValueRef::DecimalNull | ValueRef::Decimal64Null | ValueRef::Decimal128Null => 1,
                ValueRef::Decimal(_) => QWP_DECIMAL_MAG_BYTES + 4,
                ValueRef::Decimal64(_) => 8 + 4,
                ValueRef::Decimal128(_) => 16 + 4,
                ValueRef::DoubleArray(vs) | ValueRef::LongArray(vs) => vs.0.len as usize + 5,
                ValueRef::TimestampMicros(_) | ValueRef::TimestampNanos(_) => 9,
                ValueRef::Geohash { .. } => 9,
            };
        }
        size + 1
    }

    fn rows_for_segment(&self, segment: &SegmentMeta) -> &[RowMeta] {
        let start = segment.row_start as usize;
        let end = start + segment.row_count as usize;
        &self.rows[start..end]
    }

    fn entries_for_row(&self, row: &RowMeta) -> &[EntryMeta] {
        let start = row.entry_start as usize;
        let end = start + row.entry_count as usize;
        &self.entries[start..end]
    }

    fn encode_planner_to_scratch_and_send(
        &self,
        planner: &RowGroupPlanner,
        table_name: &[u8],
        datagram: &mut Vec<u8>,
        send: &mut dyn FnMut(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<()> {
        datagram.clear();
        encode_row_group_from_scratch(
            planner,
            &self.name_bytes,
            &self.value_bytes,
            table_name,
            datagram,
        )?;
        send(datagram)
    }

    /// Encode datagrams for the current buffer contents.
    /// Test-only helper that collects datagrams into a Vec.
    #[cfg(test)]
    fn encode_datagrams(&self, max_datagram_size: usize) -> crate::Result<Vec<Vec<u8>>> {
        if self.pending.table.is_some() {
            return Err(error::fmt!(
                InvalidApiCall,
                "Cannot flush with an incomplete row. \
                 Call `at` or `at_now` to complete the pending row."
            ));
        }
        let mut datagrams = Vec::new();
        let mut planner = RowGroupPlanner::new();
        let mut datagram_buf = Vec::new();

        for segment in &self.segments {
            let rows = self.rows_for_segment(segment);
            let table_name = &self.name_bytes[segment.table.0.as_range()];

            planner.clear();

            for row in rows {
                let row_entries = self.entries_for_row(row);

                let cp = planner.checkpoint();
                planner.add_row(
                    row,
                    row_entries,
                    &self.name_bytes,
                    &self.value_bytes,
                    table_name.len(),
                )?;

                if cp.row_count > 0 && planner.current_len > max_datagram_size {
                    planner.rollback(cp);

                    encode_row_group_from_scratch(
                        &planner,
                        &self.name_bytes,
                        &self.value_bytes,
                        table_name,
                        &mut datagram_buf,
                    )?;
                    datagrams.push(datagram_buf.clone());
                    datagram_buf.clear();

                    planner.clear();

                    planner.add_row(
                        row,
                        row_entries,
                        &self.name_bytes,
                        &self.value_bytes,
                        table_name.len(),
                    )?;
                    if planner.current_len > max_datagram_size {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "single row exceeds maximum datagram size ({} bytes), estimated {} bytes",
                            max_datagram_size,
                            planner.current_len
                        ));
                    }
                } else if planner.current_len > max_datagram_size {
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "single row exceeds maximum datagram size ({} bytes), estimated {} bytes",
                        max_datagram_size,
                        planner.current_len
                    ));
                }
            }

            if planner.row_count() > 0 {
                encode_row_group_from_scratch(
                    &planner,
                    &self.name_bytes,
                    &self.value_bytes,
                    table_name,
                    &mut datagram_buf,
                )?;
                datagrams.push(datagram_buf.clone());
                datagram_buf.clear();
            }
        }

        Ok(datagrams)
    }

    /// Streaming flush: encode and send datagrams directly to the socket.
    /// Uses sender-owned scratch to avoid allocations.
    pub(crate) fn flush_to_socket(
        &self,
        scratch: &mut QwpSendScratch,
        max_datagram_size: usize,
        send: &mut dyn FnMut(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<()> {
        if self.pending.table.is_some() {
            return Err(error::fmt!(
                InvalidApiCall,
                "Cannot flush with an incomplete row. \
                 Call `at` or `at_now` to complete the pending row."
            ));
        }
        for (seg_idx, segment) in self.segments.iter().enumerate() {
            let table_name = &self.name_bytes[segment.table.0.as_range()];
            let cached = self.size_hint.segment_planner(seg_idx)?;

            // Fast path: segment fits in one datagram, encode from cached planner.
            if cached.current_len <= max_datagram_size {
                self.encode_planner_to_scratch_and_send(
                    cached,
                    table_name,
                    &mut scratch.datagram,
                    send,
                )?;
                continue;
            }

            // Slow path: row-by-row replay for datagram splitting.
            let rows = self.rows_for_segment(segment);

            scratch.planner.clear();

            for row in rows {
                let row_entries = self.entries_for_row(row);

                let cp = scratch.planner.checkpoint();
                scratch.planner.add_row(
                    row,
                    row_entries,
                    &self.name_bytes,
                    &self.value_bytes,
                    table_name.len(),
                )?;

                if cp.row_count > 0 && scratch.planner.current_len > max_datagram_size {
                    scratch.planner.rollback(cp);

                    let planner = &scratch.planner;
                    let datagram = &mut scratch.datagram;
                    self.encode_planner_to_scratch_and_send(planner, table_name, datagram, send)?;

                    scratch.planner.clear();

                    scratch.planner.add_row(
                        row,
                        row_entries,
                        &self.name_bytes,
                        &self.value_bytes,
                        table_name.len(),
                    )?;
                    if scratch.planner.current_len > max_datagram_size {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "single row exceeds maximum datagram size ({} bytes), estimated {} bytes",
                            max_datagram_size,
                            scratch.planner.current_len
                        ));
                    }
                } else if scratch.planner.current_len > max_datagram_size {
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "single row exceeds maximum datagram size ({} bytes), estimated {} bytes",
                        max_datagram_size,
                        scratch.planner.current_len
                    ));
                }
            }

            if scratch.planner.row_count() > 0 {
                let planner = &scratch.planner;
                let datagram = &mut scratch.datagram;
                self.encode_planner_to_scratch_and_send(planner, table_name, datagram, send)?;
            }
        }
        Ok(())
    }
}

// --- Sender scratch ---

pub(crate) struct QwpSendScratch {
    pub(crate) planner: RowGroupPlanner,
    pub(crate) datagram: Vec<u8>,
}

impl QwpSendScratch {
    pub(crate) fn new(max_datagram_size: usize) -> Self {
        let mut planner = RowGroupPlanner::new();
        planner.reserve_for_encoded_bytes(max_datagram_size);
        Self {
            planner,
            datagram: Vec::with_capacity(max_datagram_size),
        }
    }
}

// --- WebSocket columnar buffer ---

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug)]
struct QwpWsMarker;

#[cfg(feature = "_sender-qwp-ws")]
type QwpWsSymbolHashMap<V> =
    std::collections::HashMap<std::sync::Arc<[u8]>, V, BuildHasherDefault<QwpWsSymbolHasher>>;

#[cfg(feature = "_sender-qwp-ws")]
const QWP_WS_SYMBOL_HASH_OFFSET: u64 = 0xcbf29ce484222325;

#[cfg(feature = "_sender-qwp-ws")]
const QWP_WS_SYMBOL_HASH_PRIME: u64 = 0x100000001b3;

#[cfg(feature = "_sender-qwp-ws")]
fn qwp_ws_symbol_hash(bytes: &[u8]) -> u64 {
    qwp_ws_symbol_hash_with_seed(QWP_WS_SYMBOL_HASH_OFFSET, bytes)
}

#[cfg(feature = "_sender-qwp-ws")]
fn qwp_ws_symbol_hash_with_seed(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(QWP_WS_SYMBOL_HASH_PRIME);
    }
    hash
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
pub(crate) struct QwpWsSymbolHasher(u64);

#[cfg(feature = "_sender-qwp-ws")]
impl Default for QwpWsSymbolHasher {
    fn default() -> Self {
        Self(QWP_WS_SYMBOL_HASH_OFFSET)
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl Hasher for QwpWsSymbolHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0 = qwp_ws_symbol_hash_with_seed(self.0, bytes);
    }
}

#[cfg(feature = "_sender-qwp-ws")]
type QwpWsLocalSymbolHashMap =
    std::collections::HashMap<u64, QwpWsLocalSymbolBucket, BuildHasherDefault<QwpWsU64Hasher>>;

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug, Default)]
struct QwpWsU64Hasher(u64);

#[cfg(feature = "_sender-qwp-ws")]
impl Hasher for QwpWsU64Hasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut value = 0u64;
        for (shift, &byte) in bytes.iter().take(8).enumerate() {
            value |= u64::from(byte) << (shift * 8);
        }
        self.0 = value;
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
enum QwpWsLocalSymbolBucket {
    One(u32),
    Many(Vec<u32>),
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug, Default)]
struct QwpWsLocalSymbolLookup {
    buckets: QwpWsLocalSymbolHashMap,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsLocalSymbolLookup {
    fn reserve(&mut self, additional: usize) {
        self.buckets.reserve(additional);
    }

    fn clear(&mut self) {
        self.buckets.clear();
    }

    fn get(&self, hash: u64, bytes: &[u8], dict: &[QwpWsSymbolEntry], data: &[u8]) -> Option<u32> {
        match self.buckets.get(&hash)? {
            QwpWsLocalSymbolBucket::One(local_id) => symbol_entry_bytes(dict, data, *local_id)
                .filter(|stored| *stored == bytes)
                .map(|_| *local_id),
            QwpWsLocalSymbolBucket::Many(local_ids) => {
                local_ids.iter().copied().find(|&local_id| {
                    symbol_entry_bytes(dict, data, local_id).is_some_and(|stored| stored == bytes)
                })
            }
        }
    }

    fn insert(&mut self, hash: u64, local_id: u32) {
        use std::collections::hash_map::Entry;

        match self.buckets.entry(hash) {
            Entry::Vacant(entry) => {
                entry.insert(QwpWsLocalSymbolBucket::One(local_id));
            }
            Entry::Occupied(mut entry) => match entry.get_mut() {
                QwpWsLocalSymbolBucket::One(existing) => {
                    let existing = *existing;
                    *entry.get_mut() = QwpWsLocalSymbolBucket::Many(vec![existing, local_id]);
                }
                QwpWsLocalSymbolBucket::Many(local_ids) => local_ids.push(local_id),
            },
        }
    }

    fn remove(&mut self, hash: u64, local_id: u32) {
        use std::collections::hash_map::Entry;

        let Entry::Occupied(mut entry) = self.buckets.entry(hash) else {
            return;
        };
        let now_empty = match entry.get_mut() {
            QwpWsLocalSymbolBucket::One(existing) => *existing == local_id,
            QwpWsLocalSymbolBucket::Many(local_ids) => {
                if let Some(pos) = local_ids.iter().rposition(|id| *id == local_id) {
                    local_ids.remove(pos);
                }
                local_ids.is_empty()
            }
        };
        if now_empty {
            entry.remove();
        }
    }
}

/// Lengths a rewind truncates back to; nothing is copied.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
struct QwpWsSnapshot {
    tables_len: usize,
    table_marks: Vec<QwpWsTableRollbackMark>,
    current_table_idx: Option<usize>,
    state: BufferState,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
struct QwpWsRowRollbackMark {
    tables_len: usize,
    current_table_idx: Option<usize>,
    state: BufferState,
    table_mark: QwpWsTableRollbackMark,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
struct QwpWsTableRollbackMark {
    row_count: u32,
    in_progress: bool,
    in_progress_column_count: usize,
    column_access_cursor: usize,
    columns_len: usize,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
struct QwpWsTableBuffer {
    table_name: Vec<u8>,
    packed_table_name: u64,
    row_count: u32,
    in_progress: bool,
    in_progress_column_count: usize,
    column_access_cursor: usize,
    columns: Vec<QwpWsColumnBuffer>,
    encoded_column_schema: Vec<u8>,
    column_lookup: std::collections::HashMap<Box<[u8]>, usize>,
    row_mark: Option<QwpWsRowRollbackMark>,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
struct QwpWsColumnBuffer {
    name: Vec<u8>,
    lower_name: Vec<u8>,
    packed_lower_ascii_name: u64,
    name_is_ascii: bool,
    kind: ColumnKind,
    last_written_row: Option<u32>,
    non_null_count: u32,
    symbol_cells_encoded_len: usize,
    symbol_dict_encoded_len: usize,
    /// The widest length prefix of a symbol that the column has held since
    /// it was last cleared, in bytes: 1 while every symbol was shorter than
    /// 128 bytes. A rollback does not narrow it.
    symbol_len_prefix_max: u8,
    values: QwpWsColumnValues,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug, Default)]
struct QwpWsTableSizeHint {
    encoded_table_len: usize,
    symbol_dict_count: usize,
    symbol_dict_bytes: usize,
    dirty: bool,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsTableSizeHint {
    fn from_table(table: &QwpWsTableBuffer) -> Self {
        if table.row_count == 0 {
            return Self::default();
        }

        let mut encoded_table_len = qwp_string_byte_len(table.table_name.len())
            + qwp_varint_size(table.row_count as u64)
            + qwp_varint_size(table.columns.len() as u64);
        let mut symbol_dict_count = 0usize;
        let mut symbol_dict_bytes = 0usize;
        for column in &table.columns {
            encoded_table_len += qwp_string_byte_len(column.name.len()) + 1;
            encoded_table_len += column.estimated_payload_len(table.row_count as usize);
            if let QwpWsColumnValues::Symbol { dict, .. } = &column.values {
                symbol_dict_count += dict.len();
                symbol_dict_bytes += column.symbol_dict_encoded_len;
            }
        }
        Self {
            encoded_table_len,
            symbol_dict_count,
            symbol_dict_bytes,
            dirty: false,
        }
    }
}

/// Lazily maintained size estimate for a QWP/WebSocket row buffer.
///
/// Row construction only dirties the table being edited. A size query then
/// recomputes that table from per-column O(1) counters and folds the delta into
/// the buffer total, avoiding walks over buffered rows and unrelated tables.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug, Default)]
struct QwpWsSizeHint {
    tables: Vec<QwpWsTableSizeHint>,
    dirty_tables: Vec<usize>,
    encoded_tables_len: usize,
    symbol_dict_count: usize,
    symbol_dict_bytes: usize,
    #[cfg(test)]
    recomputed_tables: usize,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsSizeHint {
    #[inline(always)]
    fn mark_dirty(&mut self, table_idx: usize) {
        if self.tables.get(table_idx).is_some_and(|table| table.dirty) {
            return;
        }
        self.mark_dirty_slow(table_idx);
    }

    #[inline(never)]
    fn mark_dirty_slow(&mut self, table_idx: usize) {
        if self.tables.len() <= table_idx {
            self.tables
                .resize(table_idx + 1, QwpWsTableSizeHint::default());
        }
        self.tables[table_idx].dirty = true;
        self.dirty_tables.push(table_idx);
    }

    fn truncate(&mut self, table_count: usize) {
        for old in &self.tables[table_count.min(self.tables.len())..] {
            self.encoded_tables_len -= old.encoded_table_len;
            self.symbol_dict_count -= old.symbol_dict_count;
            self.symbol_dict_bytes -= old.symbol_dict_bytes;
        }
        self.tables.truncate(table_count);
        self.dirty_tables.retain(|idx| *idx < table_count);
    }

    fn clear_rows(&mut self, table_count: usize) {
        self.tables.clear();
        self.tables
            .resize(table_count, QwpWsTableSizeHint::default());
        self.dirty_tables.clear();
        self.encoded_tables_len = 0;
        self.symbol_dict_count = 0;
        self.symbol_dict_bytes = 0;
    }

    fn len(&mut self, tables: &[QwpWsTableBuffer]) -> usize {
        for table_idx in self.dirty_tables.drain(..) {
            if table_idx >= tables.len() || table_idx >= self.tables.len() {
                continue;
            }
            let old = self.tables[table_idx];
            let new = QwpWsTableSizeHint::from_table(&tables[table_idx]);
            self.encoded_tables_len -= old.encoded_table_len;
            self.symbol_dict_count -= old.symbol_dict_count;
            self.symbol_dict_bytes -= old.symbol_dict_bytes;
            self.encoded_tables_len += new.encoded_table_len;
            self.symbol_dict_count += new.symbol_dict_count;
            self.symbol_dict_bytes += new.symbol_dict_bytes;
            self.tables[table_idx] = new;
            #[cfg(test)]
            {
                self.recomputed_tables += 1;
            }
        }

        QWP_MESSAGE_HEADER_SIZE
            + self.encoded_tables_len
            + QWP_WS_SYMBOL_ID_MAX_LEN
            + qwp_varint_size(self.symbol_dict_count as u64)
            + self.symbol_dict_bytes
    }
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
enum QwpWsColumnValues {
    Bool {
        cells: Vec<QwpWsCell<bool>>,
    },
    I8 {
        cells: Vec<QwpWsCell<i8>>,
    },
    I16 {
        cells: Vec<QwpWsCell<i16>>,
    },
    I32 {
        cells: Vec<QwpWsCell<i32>>,
    },
    I64 {
        cells: Vec<QwpWsCell<i64>>,
    },
    F32 {
        cells: Vec<QwpWsCell<f32>>,
    },
    F64 {
        cells: Vec<QwpWsCell<f64>>,
    },
    TimestampMicros {
        cells: Vec<QwpWsCell<i64>>,
    },
    TimestampNanos {
        cells: Vec<QwpWsCell<i64>>,
    },
    String {
        cells: Vec<QwpWsSliceCell>,
        data: Vec<u8>,
    },
    Symbol {
        cells: Vec<QwpWsSymbolCell>,
        dict: Vec<QwpWsSymbolEntry>,
        lookup: QwpWsLocalSymbolLookup,
        data: Vec<u8>,
    },
    Decimal {
        cells: Vec<QwpWsDecimalCell>,
        decimal_scale: u8,
    },
    Decimal64 {
        cells: Vec<QwpWsDecimalCell>,
        decimal_scale: u8,
    },
    Decimal128 {
        cells: Vec<QwpWsDecimalCell>,
        decimal_scale: u8,
    },
    DoubleArray {
        cells: Vec<QwpWsSliceCell>,
        data: Vec<u8>,
    },
    Uuid {
        cells: Vec<QwpWsCell<(u64, u64)>>,
    },
    Long256 {
        cells: Vec<QwpWsSliceCell>,
        data: Vec<u8>,
    },
    Ipv4 {
        cells: Vec<QwpWsCell<u32>>,
    },
    Date {
        cells: Vec<QwpWsCell<i64>>,
    },
    Char {
        cells: Vec<QwpWsCell<u16>>,
    },
    Binary {
        cells: Vec<QwpWsSliceCell>,
        data: Vec<u8>,
    },
    Geohash {
        cells: Vec<QwpWsCell<u64>>,
        precision_bits: u8,
        /// The precision `precision_bits` displaced when the current batch
        /// pinned it, restored if a rollback empties the column again.
        ///
        /// Invariant: while `cells` is empty this equals `precision_bits`, so
        /// restoring it on an empty column is a no-op.
        displaced_precision_bits: u8,
    },
    LongArray {
        cells: Vec<QwpWsSliceCell>,
        data: Vec<u8>,
    },
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug)]
struct QwpWsCell<T: Copy> {
    row_idx: u32,
    value: T,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug)]
struct QwpWsSliceCell {
    row_idx: u32,
    offset: u32,
    len: u32,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug)]
struct QwpWsSymbolCell {
    row_idx: u32,
    local_id: u32,
    /// How many symbols the column's dictionary held before this cell: its
    /// `local_id` when the cell brought its symbol, and more when the
    /// symbol was there.
    symbols_before: u32,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsSymbolCell {
    /// Whether the cell brought its symbol into the column's dictionary.
    fn is_new(&self) -> bool {
        self.local_id == self.symbols_before
    }
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Debug)]
struct QwpWsSymbolEntry {
    offset: u32,
    len: u32,
}

#[cfg(feature = "_sender-qwp-ws")]
fn symbol_entry_bytes<'a>(
    dict: &[QwpWsSymbolEntry],
    data: &'a [u8],
    local_id: u32,
) -> Option<&'a [u8]> {
    let entry = dict.get(local_id as usize)?;
    let start = entry.offset as usize;
    let end = entry.offset.checked_add(entry.len)? as usize;
    data.get(start..end)
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug)]
struct QwpWsDecimalCell {
    row_idx: u32,
    value: Option<StoredQwpDecimal>,
}

/// The bytes of the column's data that the cells of a row range cover. A
/// cell's bytes start where the previous cell's end, so they are one span.
#[cfg(feature = "_sender-qwp-ws")]
fn slice_cells_data_len(cells: &[QwpWsSliceCell]) -> usize {
    match (cells.first(), cells.last()) {
        (Some(first), Some(last)) => (last.offset + last.len - first.offset) as usize,
        _ => 0,
    }
}

/// An upper bound of what the symbols that the cells `cell_range` of a symbol
/// column bring take in the dictionary section of their frame. Each is
/// counted as new to the connection, and its length prefix as `len_prefix`
/// bytes, the widest of the column. So the bound is exact when the connection
/// knows none of them and the column has held no symbol of 128 bytes or more
/// since it was cleared.
///
/// A cell knows how many symbols the column held before it, so the symbols of
/// the cells are one run of the dictionary, and their bytes one span of its
/// data.
#[cfg(feature = "_sender-qwp-ws")]
fn symbols_brought_bound(
    cells: &[QwpWsSymbolCell],
    dict: &[QwpWsSymbolEntry],
    cell_range: &Range<usize>,
    len_prefix: usize,
) -> usize {
    let symbols_before = |cell: usize| {
        cells
            .get(cell)
            .map_or(dict.len(), |cell| cell.symbols_before as usize)
    };
    let brought = &dict[symbols_before(cell_range.start)..symbols_before(cell_range.end)];
    match (brought.first(), brought.last()) {
        (Some(first), Some(last)) => {
            brought.len() * len_prefix + (last.offset + last.len - first.offset) as usize
        }
        _ => 0,
    }
}

/// Index range of the cells of rows `[rows.start, rows.end)`. Cells are
/// stored in row order, and a row that wrote nothing has no cell.
#[cfg(feature = "_sender-qwp-ws")]
fn cells_in_rows<C>(cells: &[C], rows: &Range<u32>, row_idx: impl Fn(&C) -> u32) -> Range<usize> {
    let start = cells.partition_point(|cell| row_idx(cell) < rows.start);
    let end = start + cells[start..].partition_point(|cell| row_idx(cell) < rows.end);
    start..end
}

/// The cells an encoder walks: every cell when the block is the whole table
/// (`WHOLE`), else those in `cell_range`.
///
/// Takes the `Vec` because `Vec::len` tells the compiler how large a length
/// can be, which a slice of unknown origin does not. Without it the string
/// and binary encoders of a whole table gain overflow checks.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(clippy::ptr_arg)]
#[inline(always)]
fn block_cells<'a, const WHOLE: bool, C>(cells: &'a Vec<C>, cell_range: &Range<usize>) -> &'a [C] {
    let cell_range = if WHOLE {
        0..cells.len()
    } else {
        cell_range.clone()
    };
    &cells[cell_range]
}

#[cfg(feature = "_sender-qwp-ws")]
fn pop_value_cell_from<T: Copy>(cells: &mut Vec<QwpWsCell<T>>, from: u32) -> Option<bool> {
    cells.pop_if(|cell| cell.row_idx >= from).map(|_| true)
}

/// Drops every fixed-width cell at row `from` or later.
///
/// Cells are stored in row order, and a row that wrote nothing has no cell,
/// so the discarded tail starts at the first cell whose row number is at or
/// past `from`. One discarded cell is popped. A longer tail is cut off in
/// one step. Every such cell is a non-null value.
#[cfg(feature = "_sender-qwp-ws")]
fn discard_fixed_width_suffix<T: Copy>(cells: &mut Vec<QwpWsCell<T>>, from: u32) -> u32 {
    let len = cells.len();
    if len == 0 || cells[len - 1].row_idx < from {
        return 0;
    }
    if len == 1 || cells[len - 2].row_idx < from {
        pop_value_cell_from(cells, from);
        return 1;
    }
    let keep = cells.partition_point(|cell| cell.row_idx < from);
    debug_assert!(keep < len);
    debug_assert!(keep == 0 || cells[keep - 1].row_idx < from);
    debug_assert!(cells[keep].row_idx >= from);
    let removed = len - keep;
    cells.truncate(keep);
    u32::try_from(removed).expect("a column holds at most u32::MAX fixed-width cells")
}

/// Emptying the column unpins the precision this batch set, putting back
/// the one it displaced. A rollback can only empty a column that was empty
/// at the mark, so the displaced value is exactly the precision the column
/// carried then. A column that is already empty holds a displaced value equal
/// to its precision, so calling this without removing a cell changes nothing.
#[cfg(feature = "_sender-qwp-ws")]
fn restore_displaced_geohash_precision(
    cells_empty: bool,
    precision_bits: &mut u8,
    displaced_precision_bits: u8,
) {
    if cells_empty {
        *precision_bits = displaced_precision_bits;
    }
}

/// The most table blocks a frame holds: its header counts them in 16 bits.
#[cfg(feature = "_sender-qwp-ws")]
const QWP_WS_MAX_FRAME_BLOCKS: usize = u16::MAX as usize;

/// One table block of a planned frame: rows `rows` of the buffer's table
/// `table_idx`.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct QwpWsFrameBlock {
    table_idx: usize,
    rows: Range<u32>,
}

/// A row buffer cut into the frames of one flush. A frame holds blocks, and
/// the frames together hold every row of the buffer once, in buffer order.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Default)]
pub(crate) struct QwpWsFramePlan {
    /// The blocks of all frames, in sending order.
    blocks: Vec<QwpWsFrameBlock>,
    /// Per frame, the index in `blocks` one past its last block.
    frame_ends: Vec<usize>,
    /// Per frame, the size the planner counted for it.
    frame_sizes: Vec<usize>,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsFramePlan {
    /// The blocks of each frame, in sending order.
    pub(crate) fn frames(&self) -> impl Iterator<Item = &[QwpWsFrameBlock]> {
        let mut start = 0;
        self.frame_ends.iter().map(move |&end| {
            let frame = &self.blocks[start..end];
            start = end;
            frame
        })
    }

    /// Per frame, in sending order, an upper bound of its encoded size. The
    /// encoded frame is up to two bytes shorter: the bound counts three bytes
    /// for where the dictionary section starts, and a small id takes one.
    pub(crate) fn frame_sizes(&self) -> &[usize] {
        &self.frame_sizes
    }
}

/// Why a row buffer cannot be cut into frames.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum QwpWsNoFramePlan {
    /// The buffer holds no rows.
    NoRows,
    /// A table holds a value that cannot be sent: a decimal that the encoder
    /// refuses, or a symbol that a connection does not take.
    UnsendableValue,
    /// Row `row` of table `table_idx` fits no frame: by its size bound, a
    /// frame that holds this row alone takes `frame_size` bytes, which is
    /// above the cap. Of several such rows it is the first in buffer order.
    RowAboveCap {
        table_idx: usize,
        row: u32,
        frame_size: usize,
    },
    /// A column has no size bound for its rows. No column kind is without
    /// one, so no buffer gives this.
    NoSizeBound,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug)]
pub(crate) struct QwpWsColumnarBuffer {
    tables: Vec<QwpWsTableBuffer>,
    table_lookup: std::collections::HashMap<Vec<u8>, usize>,
    current_table_idx: Option<usize>,
    state: BufferState,
    size_hint: Mutex<QwpWsSizeHint>,
    bookmark_meta: BufferBookmarkMeta,
    bookmark: StoredBookmark<QwpWsMarker>,
    snapshot: Option<QwpWsSnapshot>,
    max_name_len: usize,
}

#[cfg(feature = "_sender-qwp-ws")]
impl Clone for QwpWsColumnarBuffer {
    fn clone(&self) -> Self {
        let size_hint = self
            .size_hint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        Self {
            tables: self.tables.clone(),
            table_lookup: self.table_lookup.clone(),
            current_table_idx: self.current_table_idx,
            state: self.state,
            size_hint: Mutex::new(size_hint),
            // Preserve the stored rewind payload so marker-based rewind on the
            // clone matches the source, but assign a fresh origin so explicit
            // bookmarks from the source buffer fail on the clone.
            bookmark_meta: BufferBookmarkMeta::new(),
            bookmark: self.bookmark,
            snapshot: self.snapshot.clone(),
            max_name_len: self.max_name_len,
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsColumnarBuffer {
    pub(crate) fn new(max_name_len: usize) -> Self {
        Self {
            tables: Vec::new(),
            table_lookup: std::collections::HashMap::new(),
            current_table_idx: None,
            state: BufferState::new(),
            size_hint: Mutex::new(QwpWsSizeHint::default()),
            bookmark_meta: BufferBookmarkMeta::new(),
            bookmark: StoredBookmark::new(),
            snapshot: None,
            max_name_len,
        }
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        let estimated_columns = (additional / 16).max(1);
        self.tables.reserve(1);
        self.table_lookup.reserve(1);
        for table in &mut self.tables {
            table.columns.reserve(estimated_columns);
            table.column_lookup.reserve(estimated_columns);
            for column in &mut table.columns {
                column.reserve_for_rows(estimated_columns);
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.size_hint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(&self.tables)
    }

    /// At most the size of the one frame of the buffer, on a connection whose
    /// symbols take at most `known_symbols_len` bytes in a frame: see
    /// [`SymbolGlobalDict::max_encoded_len`].
    ///
    /// [`Self::len`] charges three bytes for each symbol cell and for the id
    /// that the frame's symbols start at, where the frame writes one at
    /// least; the count of all symbols of the buffer, where the frame writes
    /// that of the new ones; and the text of each symbol once for each column
    /// that holds it. The frame brings once each symbol that the connection
    /// does not hold: at least the text of the column with the most of it,
    /// less what the connection holds.
    pub(crate) fn one_frame_min_len(&self, known_symbols_len: usize) -> usize {
        let mut symbol_cells = 0usize;
        let mut symbol_count = 0usize;
        let mut symbols_len = 0usize;
        let mut column_symbols_max_len = 0usize;
        for table in self.tables.iter().filter(|table| table.row_count > 0) {
            for column in &table.columns {
                if let QwpWsColumnValues::Symbol { dict, .. } = &column.values {
                    symbol_cells += column.symbol_cells_encoded_len / QWP_WS_SYMBOL_ID_MAX_LEN;
                    symbol_count += dict.len();
                    symbols_len += column.symbol_dict_encoded_len;
                    column_symbols_max_len =
                        column_symbols_max_len.max(column.symbol_dict_encoded_len);
                }
            }
        }
        let new_symbols_min_len = column_symbols_max_len.saturating_sub(known_symbols_len);
        self.len().saturating_sub(
            symbol_cells * (QWP_WS_SYMBOL_ID_MAX_LEN - 1)
                + (QWP_WS_SYMBOL_ID_MAX_LEN - 1)
                + (qwp_varint_size(symbol_count as u64) - 1)
                + (symbols_len - new_symbols_min_len),
        )
    }

    #[cfg(test)]
    fn recompute_len_slow(&self) -> usize {
        let mut total = QWP_MESSAGE_HEADER_SIZE;
        let mut symbol_dict_count = 0usize;
        let mut symbol_dict_bytes = 0usize;
        for table in self.tables.iter().filter(|table| table.row_count > 0) {
            total += qwp_string_byte_len(table.table_name.len());
            total += qwp_varint_size(table.row_count as u64);
            total += qwp_varint_size(table.columns.len() as u64);
            for column in &table.columns {
                total += qwp_string_byte_len(column.name.len()) + 1;
                let bitmap = if column.uses_null_bitmap(table.row_count as usize) {
                    bitmap_bytes(table.row_count as usize)
                } else {
                    0
                };
                total += 1 + bitmap + column.values.estimated_data_len(table.row_count as usize);
                if let QwpWsColumnValues::Symbol { dict, .. } = &column.values {
                    symbol_dict_count += dict.len();
                    for entry in dict {
                        symbol_dict_bytes += qwp_string_byte_len(entry.len as usize);
                    }
                }
            }
        }
        total
            + QWP_WS_SYMBOL_ID_MAX_LEN
            + qwp_varint_size(symbol_dict_count as u64)
            + symbol_dict_bytes
    }

    #[cfg(test)]
    fn size_hint_recomputed_tables(&self) -> usize {
        self.size_hint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recomputed_tables
    }

    #[cfg(test)]
    fn size_hint_dirty_capacity(&self) -> usize {
        self.size_hint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .dirty_tables
            .capacity()
    }

    pub(crate) fn row_count(&self) -> usize {
        self.state.row_count
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.tables.iter().any(|table| {
            table.in_progress || table.row_count > 0 || table.in_progress_column_count > 0
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        let mut cap = self.tables.capacity() * std::mem::size_of::<QwpWsTableBuffer>();
        for table in &self.tables {
            cap += table.table_name.capacity();
            cap += table.columns.capacity() * std::mem::size_of::<QwpWsColumnBuffer>();
            cap += table.encoded_column_schema.capacity();
            for column in &table.columns {
                cap += column.name.capacity() + column.lower_name.capacity() + column.capacity();
            }
        }
        cap
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &[]
    }

    pub(crate) fn check_can_flush(&self) -> crate::Result<()> {
        self.check_op(Op::Flush)
    }

    pub(crate) fn set_marker(&mut self) -> crate::Result<()> {
        self.state.op_state.ensure_marker_can_be_set()?;
        let marker = self.capture_snapshot()?;
        self.bookmark.capture(self.bookmark_meta.origin(), marker);
        Ok(())
    }

    pub(crate) fn bookmark(&mut self) -> crate::Result<Bookmark> {
        self.state.op_state.ensure_bookmark_can_be_set()?;
        let marker = self.capture_snapshot()?;
        Ok(self.bookmark.capture(self.bookmark_meta.origin(), marker))
    }

    pub(crate) fn rewind_to_bookmark(&mut self, bookmark: Bookmark) -> crate::Result<()> {
        let marker = self
            .bookmark
            .restore(self.bookmark_meta.origin(), bookmark)?;
        self.restore_snapshot(marker)
    }

    pub(crate) fn clear_bookmark(&mut self, bookmark: Bookmark) {
        if self
            .bookmark
            .clear_if_matches(self.bookmark_meta.origin(), bookmark)
        {
            self.snapshot = None;
        }
    }

    pub(crate) fn rewind_to_marker(&mut self) -> crate::Result<()> {
        let marker = self
            .bookmark
            .current()
            .ok_or_else(OpState::missing_marker_error)?;
        self.restore_snapshot(marker)
    }

    pub(crate) fn clear_marker(&mut self) {
        self.bookmark.clear();
        self.snapshot = None;
    }

    pub(crate) fn clear(&mut self) {
        for table in &mut self.tables {
            table.clear_rows();
        }
        self.current_table_idx = None;
        self.state = BufferState::new();
        self.size_hint
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_rows(self.tables.len());
        self.bookmark.clear();
        self.snapshot = None;
    }

    fn capture_snapshot(&mut self) -> crate::Result<QwpWsMarker> {
        let mut table_marks = self
            .snapshot
            .take()
            .map(|snapshot| snapshot.table_marks)
            .unwrap_or_default();
        table_marks.clear();
        table_marks.extend(self.tables.iter().map(|t| t.rollback_mark()));
        self.snapshot = Some(QwpWsSnapshot {
            tables_len: self.tables.len(),
            table_marks,
            current_table_idx: self.current_table_idx,
            state: self.state,
        });
        Ok(QwpWsMarker)
    }

    fn restore_snapshot(&mut self, _marker: QwpWsMarker) -> crate::Result<()> {
        let snapshot = self
            .snapshot
            .take()
            .ok_or_else(|| error::fmt!(InvalidApiCall, "Can't rewind to stale QWP/WS marker."))?;
        // The snapshot carries no per-column state: the one thing truncation
        // cannot recover, a repinned geohash precision, lives on the column.
        self.truncate_tables(snapshot.tables_len);
        let table_count = self.tables.len();
        let size_hint = self
            .size_hint
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        size_hint.truncate(table_count);
        let restored = self.tables.iter_mut().zip(snapshot.table_marks);
        for (idx, (table, mark)) in restored.enumerate() {
            if table.restore(mark) {
                size_hint.mark_dirty(idx);
            }
        }
        self.current_table_idx = snapshot.current_table_idx;
        self.state = snapshot.state;
        self.bookmark.clear();
        Ok(())
    }

    #[inline(always)]
    fn check_op(&self, op: Op) -> crate::Result<()> {
        self.state.op_state.check_unordered(op)
    }

    fn validate_max_name_len(&self, name: &str) -> crate::Result<()> {
        if name.len() > self.max_name_len {
            return Err(error::fmt!(
                InvalidName,
                "Bad name: {:?}: Too long (max {} characters)",
                name,
                self.max_name_len
            ));
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn table<'a, N>(&mut self, name: N) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<TableName<'a>>,
        Error: From<N::Error>,
    {
        self.check_op(Op::Table)?;

        let table_bytes = name.as_ref().as_bytes();
        let tables_len_before = self.tables.len();
        let current_table_idx_before = self.current_table_idx;
        let state_before = self.state;
        // clear() retains validated schema; a one-table buffer can reuse it
        // without revalidating and hashing the same name after every flush.
        let cached_table_idx = self
            .current_table_idx
            .or_else(|| (self.tables.len() == 1).then_some(0));
        let idx = match cached_table_idx {
            Some(current_idx)
                if names_equal_packed(
                    &self.tables[current_idx].table_name,
                    self.tables[current_idx].packed_table_name,
                    table_bytes,
                ) =>
            {
                current_idx
            }
            _ => {
                let name = match name.try_into() {
                    Ok(name) => name,
                    Err(err) => {
                        self.rollback_current_row();
                        return Err(err.into());
                    }
                };
                if let Err(err) = self.validate_max_name_len(name.as_ref()) {
                    self.rollback_current_row();
                    return Err(err);
                }
                self.lookup_or_create_table(name.as_ref().as_bytes())?
            }
        };
        self.current_table_idx = Some(idx);

        let table_mark = self.tables[idx].rollback_mark();
        self.tables[idx].in_progress = true;
        self.tables[idx].in_progress_column_count = 0;
        self.tables[idx].column_access_cursor = 0;
        self.tables[idx].row_mark = Some(QwpWsRowRollbackMark {
            tables_len: tables_len_before,
            current_table_idx: current_table_idx_before,
            state: state_before,
            table_mark,
        });
        self.size_hint
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .mark_dirty(idx);
        self.state.op_state.record_table();
        Ok(self)
    }

    fn lookup_or_create_table(&mut self, table_name: &[u8]) -> crate::Result<usize> {
        if let Some(&idx) = self.table_lookup.get(table_name) {
            return Ok(idx);
        }
        checked_qwp_push_index(self.tables.len(), "QWP/WS table count")?;
        let idx = self.tables.len();
        self.tables.push(QwpWsTableBuffer::new(table_name));
        self.table_lookup.insert(table_name.to_vec(), idx);
        Ok(idx)
    }

    #[inline(always)]
    pub(crate) fn symbol<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        S: AsRef<str>,
        Error: From<N::Error>,
    {
        let value = value.as_ref();
        self.append_named_value(name, ColumnKind::Symbol, |column, row_idx| {
            column.append_symbol(row_idx, value)
        })?;
        self.state.op_state.record_symbol();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_bool<'a, N>(&mut self, name: N, value: bool) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Bool, |column, row_idx| {
            column.append_bool(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i8<'a, N>(&mut self, name: N, value: i8) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::I8, |column, row_idx| {
            column.append_i8(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i16<'a, N>(&mut self, name: N, value: i16) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::I16, |column, row_idx| {
            column.append_i16(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i32<'a, N>(&mut self, name: N, value: i32) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::I32, |column, row_idx| {
            column.append_i32(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_i64<'a, N>(&mut self, name: N, value: i64) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::I64, |column, row_idx| {
            column.append_i64(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_f32<'a, N>(&mut self, name: N, value: f32) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::F32, |column, row_idx| {
            column.append_f32(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_f64<'a, N>(&mut self, name: N, value: f64) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::F64, |column, row_idx| {
            column.append_f64(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_str<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        S: AsRef<str>,
        Error: From<N::Error>,
    {
        let value = value.as_ref();
        self.append_named_value(name, ColumnKind::String, |column, row_idx| {
            column.append_string(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_dec<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        S: TryInto<DecimalView<'a>>,
        Error: From<N::Error>,
        Error: From<S::Error>,
    {
        self.check_op(Op::Column)?;
        let value: DecimalView<'a> = match value.try_into() {
            Ok(value) => value,
            Err(err) => {
                self.rollback_current_row();
                return Err(err.into());
            }
        };
        let decimal = match StoredQwpDecimal::from_decimal_view(value) {
            Ok(decimal) => decimal,
            Err(err) => {
                self.rollback_current_row();
                return Err(err);
            }
        };
        self.append_named_value(name, ColumnKind::Decimal, |column, row_idx| {
            column.append_decimal(row_idx, decimal)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_dec64<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        S: TryInto<DecimalView<'a>>,
        Error: From<N::Error>,
        Error: From<S::Error>,
    {
        self.check_op(Op::Column)?;
        let value: DecimalView<'a> = match value.try_into() {
            Ok(value) => value,
            Err(err) => {
                self.rollback_current_row();
                return Err(err.into());
            }
        };
        let decimal = match StoredQwpDecimal::from_decimal_view(value) {
            Ok(decimal) => decimal,
            Err(err) => {
                self.rollback_current_row();
                return Err(err);
            }
        };
        self.append_named_value(name, ColumnKind::Decimal64, |column, row_idx| {
            column.append_decimal64(row_idx, decimal)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_dec128<'a, N, S>(&mut self, name: N, value: S) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        S: TryInto<DecimalView<'a>>,
        Error: From<N::Error>,
        Error: From<S::Error>,
    {
        self.check_op(Op::Column)?;
        let value: DecimalView<'a> = match value.try_into() {
            Ok(value) => value,
            Err(err) => {
                self.rollback_current_row();
                return Err(err.into());
            }
        };
        let decimal = match StoredQwpDecimal::from_decimal_view(value) {
            Ok(decimal) => decimal,
            Err(err) => {
                self.rollback_current_row();
                return Err(err);
            }
        };
        self.append_named_value(name, ColumnKind::Decimal128, |column, row_idx| {
            column.append_decimal128(row_idx, decimal)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_uuid<'a, N>(
        &mut self,
        name: N,
        lo: u64,
        hi: u64,
    ) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Uuid, |column, row_idx| {
            column.append_uuid(row_idx, lo, hi)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_long256<'a, N>(
        &mut self,
        name: N,
        value: &[u8; QWP_LONG256_BYTES],
    ) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Long256, |column, row_idx| {
            column.append_long256(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_ipv4<'a, N>(&mut self, name: N, value: u32) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Ipv4, |column, row_idx| {
            column.append_ipv4(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_date<'a, N>(&mut self, name: N, millis: i64) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Date, |column, row_idx| {
            column.append_date(row_idx, millis)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_char<'a, N>(&mut self, name: N, value: u16) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Char, |column, row_idx| {
            column.append_char(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    pub(crate) fn column_binary<'a, N>(&mut self, name: N, value: &[u8]) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Binary, |column, row_idx| {
            column.append_binary(row_idx, value)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_geohash<'a, N>(
        &mut self,
        name: N,
        bits: u64,
        precision_bits: u8,
    ) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
    {
        self.append_named_value(name, ColumnKind::Geohash, |column, row_idx| {
            column.append_geohash(row_idx, bits, precision_bits)
        })?;
        self.state.op_state.record_column();
        Ok(self)
    }

    #[allow(private_bounds)]
    pub(crate) fn column_arr<'a, N, T, D>(&mut self, name: N, view: &T) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        T: NdArrayView<D>,
        D: ArrayElement + ArrayElementSealed,
        Error: From<N::Error>,
    {
        self.check_op(Op::Column)?;
        let payload = match Self::encode_array_value(view) {
            Ok(payload) => payload,
            Err(err) => {
                self.rollback_current_row();
                return Err(err);
            }
        };
        let tag = D::type_tag();
        let f64_tag = <f64 as ArrayElementSealed>::type_tag();
        let i64_tag = <i64 as ArrayElementSealed>::type_tag();
        if tag == f64_tag {
            self.append_named_value(name, ColumnKind::DoubleArray, |column, row_idx| {
                column.append_double_array(row_idx, &payload)
            })?;
        } else if tag == i64_tag {
            self.append_named_value(name, ColumnKind::LongArray, |column, row_idx| {
                column.append_long_array(row_idx, &payload)
            })?;
        } else {
            self.rollback_current_row();
            return Err(error::fmt!(
                InvalidApiCall,
                "Unsupported array element type tag {}",
                tag
            ));
        }
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn column_ts<'a, N, T>(&mut self, name: N, value: T) -> crate::Result<&mut Self>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        T: TryInto<Timestamp>,
        Error: From<N::Error>,
        Error: From<T::Error>,
    {
        self.check_op(Op::Column)?;
        let ts: Timestamp = match value.try_into() {
            Ok(ts) => ts,
            Err(err) => {
                self.rollback_current_row();
                return Err(err.into());
            }
        };
        match ts {
            Timestamp::Micros(v) => {
                let value = v.as_i64();
                self.append_named_value(name, ColumnKind::TimestampMicros, |column, row_idx| {
                    column.append_timestamp_micros(row_idx, value)
                })?;
            }
            Timestamp::Nanos(v) => {
                let value = v.as_i64();
                self.append_named_value(name, ColumnKind::TimestampNanos, |column, row_idx| {
                    column.append_timestamp_nanos(row_idx, value)
                })?;
            }
        }
        self.state.op_state.record_column();
        Ok(self)
    }

    #[inline(always)]
    pub(crate) fn at<T>(&mut self, timestamp: T) -> crate::Result<()>
    where
        T: TryInto<Timestamp>,
        Error: From<T::Error>,
    {
        self.check_op(Op::At)?;
        let timestamp: Timestamp = timestamp.try_into()?;
        let number = match timestamp {
            Timestamp::Micros(ts) => ts.as_i64(),
            Timestamp::Nanos(ts) => ts.as_i64(),
        };
        if number < 0 {
            return Err(error::fmt!(
                InvalidTimestamp,
                "Timestamp {} is negative. It must be >= 0.",
                number
            ));
        }
        if let Err(err) = self.append_designated_ts(to_designated_ts(timestamp)) {
            self.rollback_current_row();
            return Err(err);
        }
        self.commit_current_row()
    }

    #[inline(always)]
    pub(crate) fn at_now(&mut self) -> crate::Result<()> {
        self.check_op(Op::At)?;
        self.commit_current_row()
    }

    #[inline(always)]
    fn append_named_value<'a, N, F>(
        &mut self,
        name: N,
        kind: ColumnKind,
        append: F,
    ) -> crate::Result<()>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
        F: FnOnce(&mut QwpWsColumnBuffer, u32) -> crate::Result<()>,
    {
        let op = if kind == ColumnKind::Symbol {
            Op::Symbol
        } else {
            Op::Column
        };
        self.check_op(op)?;
        self.append_column_value(name, kind, append)
    }

    #[inline(always)]
    fn append_designated_ts(&mut self, ts: DesignatedTs) -> crate::Result<()> {
        match ts {
            DesignatedTs::Micros(value) => self.append_column_value(
                ColumnName::new_unchecked(""),
                ColumnKind::TimestampMicros,
                |column, row_idx| column.append_timestamp_micros(row_idx, value),
            ),
            DesignatedTs::Nanos(value) => self.append_column_value(
                ColumnName::new_unchecked(""),
                ColumnKind::TimestampNanos,
                |column, row_idx| column.append_timestamp_nanos(row_idx, value),
            ),
        }
    }

    #[inline(always)]
    fn append_column_value<'a, N, F>(
        &mut self,
        name: N,
        kind: ColumnKind,
        append: F,
    ) -> crate::Result<()>
    where
        N: AsRef<str> + TryInto<ColumnName<'a>>,
        Error: From<N::Error>,
        F: FnOnce(&mut QwpWsColumnBuffer, u32) -> crate::Result<()>,
    {
        let Some(table_idx) = self.current_table_idx else {
            return Err(error::fmt!(
                InvalidApiCall,
                "table() must be called before adding columns"
            ));
        };
        match self.tables[table_idx].lookup_column(name.as_ref().as_bytes()) {
            Ok(Some(idx)) => {
                self.append_resolved_column_value(
                    table_idx,
                    idx,
                    name.as_ref().as_bytes(),
                    kind,
                    append,
                )?;
            }
            Ok(None) => {
                let name: ColumnName<'a> = match name.try_into() {
                    Ok(name) => name,
                    Err(err) => {
                        self.rollback_current_row();
                        return Err(err.into());
                    }
                };
                if let Err(err) = self.validate_max_name_len(name.as_ref()) {
                    self.rollback_current_row();
                    return Err(err);
                }
                match self.tables[table_idx].create_column(name.as_ref().as_bytes(), kind) {
                    Ok(idx) => {
                        self.append_resolved_column_value(
                            table_idx,
                            idx,
                            name.as_ref().as_bytes(),
                            kind,
                            append,
                        )?;
                    }
                    Err(err) => {
                        self.rollback_current_row();
                        return Err(err);
                    }
                }
            }
            Err(err) => {
                self.rollback_current_row();
                return Err(err);
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn append_resolved_column_value<F>(
        &mut self,
        table_idx: usize,
        col_idx: usize,
        type_mismatch_name: &[u8],
        kind: ColumnKind,
        append: F,
    ) -> crate::Result<()>
    where
        F: FnOnce(&mut QwpWsColumnBuffer, u32) -> crate::Result<()>,
    {
        let table = &mut self.tables[table_idx];
        let row_idx = table.row_count;
        if table.columns[col_idx].kind != kind {
            let err = batched_type_change_error_ws(type_mismatch_name);
            self.rollback_current_row();
            return Err(err);
        }
        let duplicate = table.columns[col_idx].last_written_row == Some(row_idx);
        if duplicate {
            return Ok(());
        }
        if let Err(err) = append(&mut table.columns[col_idx], row_idx) {
            self.rollback_current_row();
            return Err(err);
        }
        table.columns[col_idx].last_written_row = Some(row_idx);
        table.in_progress_column_count += 1;
        table.column_access_cursor = col_idx + 1;
        self.size_hint
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .mark_dirty(table_idx);
        Ok(())
    }

    #[inline(always)]
    fn commit_current_row(&mut self) -> crate::Result<()> {
        let Some(table_idx) = self.current_table_idx else {
            return Err(error::fmt!(
                InvalidApiCall,
                "table() must be called before adding columns"
            ));
        };
        if self.tables[table_idx].in_progress_column_count == 0 {
            self.rollback_current_row();
            return Err(error::fmt!(InvalidApiCall, "no columns were provided"));
        }
        let row_count = match self.tables[table_idx].row_count.checked_add(1) {
            Some(row_count) => row_count,
            None => {
                self.rollback_current_row();
                return Err(error::fmt!(
                    InvalidApiCall,
                    "QWP/WebSocket table row count exceeds maximum of {}",
                    u32::MAX
                ));
            }
        };
        self.tables[table_idx].row_count = row_count;
        self.tables[table_idx].in_progress = false;
        self.tables[table_idx].in_progress_column_count = 0;
        self.tables[table_idx].column_access_cursor = 0;
        self.tables[table_idx].row_mark = None;
        self.state.row_count += 1;
        self.state.op_state.finish_row();
        self.size_hint
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .mark_dirty(table_idx);
        Ok(())
    }

    fn rollback_current_row(&mut self) {
        let Some(table_idx) = self.current_table_idx else {
            return;
        };
        let Some(row_mark) = self.tables[table_idx].row_mark.take() else {
            return;
        };
        self.tables[table_idx].restore(row_mark.table_mark);
        self.truncate_tables(row_mark.tables_len);
        self.current_table_idx = row_mark.current_table_idx;
        self.state = row_mark.state;
        let table_count = self.tables.len();
        let size_hint = self
            .size_hint
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        size_hint.truncate(table_count);
        if table_idx < table_count {
            size_hint.mark_dirty(table_idx);
        }
    }

    fn truncate_tables(&mut self, tables_len: usize) {
        if self.tables.len() > tables_len {
            self.tables.truncate(tables_len);
            self.rebuild_table_lookup();
        }
    }

    fn rebuild_table_lookup(&mut self) {
        self.table_lookup.clear();
        for (idx, table) in self.tables.iter().enumerate() {
            self.table_lookup.insert(table.table_name.clone(), idx);
        }
    }

    #[allow(private_bounds)]
    fn encode_array_value<T, D>(view: &T) -> crate::Result<Vec<u8>>
    where
        T: NdArrayView<D>,
        D: ArrayElement + ArrayElementSealed,
    {
        let ndim = view.ndim();
        if ndim == 0 {
            return Err(error::fmt!(
                ArrayError,
                "Zero-dimensional arrays are not supported",
            ));
        }
        if ndim > MAX_ARRAY_DIMS {
            return Err(error::fmt!(
                ArrayError,
                "Array dimension mismatch: expected at most {} dimensions, but got {}",
                MAX_ARRAY_DIMS,
                ndim
            ));
        }

        let array_buf_size = ndarr::check_and_get_array_bytes_size(view)?;
        let shape_header_size = checked_qwp_usize_mul(ndim, 4, "array shape header size")?;
        let payload_len = checked_qwp_usize_add(1, shape_header_size, "array payload size")?;
        let payload_len = checked_qwp_usize_add(payload_len, array_buf_size, "array payload size")?;
        let mut out = Vec::with_capacity(payload_len);

        let ndim_u8 = u8::try_from(ndim).map_err(|_| {
            error::fmt!(
                ArrayError,
                "Array dimension rank exceeds maximum encodable size of {}",
                u8::MAX
            )
        })?;
        out.push(ndim_u8);
        for i in 0..ndim {
            let dim = view.dim(i)?;
            let dim = u32::try_from(dim).map_err(|_| {
                error::fmt!(
                    ArrayError,
                    "Array dimension {} exceeds maximum encodable size of {}",
                    i,
                    u32::MAX
                )
            })?;
            out.extend_from_slice(&dim.to_le_bytes());
        }
        let data_start = out.len();
        out.resize(data_start + array_buf_size, 0);
        ndarr::write_array_data(
            view,
            &mut out[data_start..data_start + array_buf_size],
            array_buf_size,
        )?;
        Ok(out)
    }

    /// Test-only convenience for the common non-deferred, full-dict replay
    /// shape. Production code (`qwp_ws_publisher`) calls
    /// [`Self::encode_ws_replay_message_with_defer`] directly to pass the
    /// defer-commit / delta-dict flags.
    #[cfg(test)]
    pub(crate) fn encode_ws_replay_message(
        &self,
        scratch: &mut QwpWsEncodeScratch,
        global_dict: &mut SymbolGlobalDict,
        version: u8,
    ) -> crate::Result<()> {
        let mut message = std::mem::take(&mut scratch.message);
        let result = self.encode_ws_replay_message_with_defer(
            &mut message,
            scratch,
            global_dict,
            version,
            false,
            false,
        );
        scratch.message = message;
        result
    }

    pub(crate) fn encode_ws_replay_message_with_defer(
        &self,
        out: &mut Vec<u8>,
        scratch: &mut QwpWsEncodeScratch,
        global_dict: &mut SymbolGlobalDict,
        version: u8,
        defer_commit: bool,
        delta_dict: bool,
    ) -> crate::Result<()> {
        self.check_can_flush()?;
        out.clear();

        let header_start = out.len();
        out.extend_from_slice(&[0u8; QWP_MESSAGE_HEADER_SIZE]);
        let payload_start = out.len();

        // Delta mode ships only the ids new since the connection dict last grew;
        // the driver re-registers the whole dictionary via a catch-up frame on
        // reconnect. Dense mode (delta_dict = false) re-ships every id from 0 so
        // each frame is self-sufficient. Capture the watermark before interning.
        let delta_start = if delta_dict { global_dict.next_id() } else { 0 };

        while scratch.per_segment_symbol_globals.len() < self.tables.len() {
            scratch.per_segment_symbol_globals.push(Vec::new());
        }
        let mut highest_referenced_symbol_id: Option<u64> = None;
        for (table_idx, table) in self.tables.iter().enumerate() {
            let per_col = &mut scratch.per_segment_symbol_globals[table_idx];
            while per_col.len() < table.columns.len() {
                per_col.push(Vec::new());
            }
            for (col_idx, column) in table.columns.iter().enumerate() {
                let globals = &mut per_col[col_idx];
                globals.clear();
                if let QwpWsColumnValues::Symbol { dict, data, .. } = &column.values {
                    globals.reserve(dict.len());
                    for entry in dict {
                        let bytes =
                            &data[entry.offset as usize..(entry.offset + entry.len) as usize];
                        let (gid, _) = global_dict.intern(bytes)?;
                        highest_referenced_symbol_id = Some(
                            highest_referenced_symbol_id.map_or(gid, |highest| highest.max(gid)),
                        );
                        globals.push(gid);
                    }
                }
            }
        }

        // `delta_start` is the watermark captured above (0 in dense mode); the
        // new entries are `[delta_start, dict_end)`. In dense mode `dict_end` is
        // the dense prefix length (highest referenced id + 1); in delta mode it is
        // the dict's post-intern length, so only this frame's new symbols ship.
        write_qwp_varint(out, delta_start);
        let dict_end = if delta_dict {
            global_dict.next_id()
        } else {
            highest_referenced_symbol_id.map_or(0, |highest| highest + 1)
        };
        write_qwp_varint(out, dict_end - delta_start);
        for id in delta_start..dict_end {
            let bytes = global_dict.entry(id).ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "internal QWP/WS replay encoder error: missing global symbol id {}",
                    id
                )
            })?;
            write_qwp_bytes(out, bytes);
        }

        let table_count = checked_qwp_u16(
            self.tables
                .iter()
                .filter(|table| table.row_count > 0)
                .count(),
            "WS message table count",
        )?;
        for (table_idx, table) in self.tables.iter().enumerate() {
            if table.row_count == 0 {
                continue;
            }
            table.encode_block::<true>(
                0..table.row_count,
                &scratch.per_segment_symbol_globals[table_idx],
                out,
            )?;
        }

        let header = QwpMessageHeader {
            magic: *b"QWP1",
            version,
            flags: if defer_commit {
                QWP_FLAG_DELTA_SYMBOL_DICT | QWP_FLAG_DEFER_COMMIT
            } else {
                QWP_FLAG_DELTA_SYMBOL_DICT
            },
            table_count,
            payload_len: checked_qwp_u32(
                out.len() - payload_start,
                "WS replay message payload length",
            )?,
        };
        header.write_to(&mut out[header_start..header_start + QWP_MESSAGE_HEADER_SIZE]);
        Ok(())
    }

    /// Cuts the buffer into frames for a flush that does not fit one frame.
    /// The tables go in buffer order, and each frame takes the most rows
    /// that keep it within `target` bytes: it goes on where the frame before
    /// stopped, and from one table to the next. So a frame holds one block
    /// of a table at most, and at most [`QWP_WS_MAX_FRAME_BLOCKS`] blocks. A
    /// single row above `target` gets a frame of its own, which may be up to
    /// `cap` bytes. Frame sizes are taken from the size bound of their
    /// blocks, so an encoded frame is never larger.
    ///
    /// An error when the buffer cannot be cut, which says why. Of several
    /// things in the way it names the first: the tables are taken in buffer
    /// order, and each is looked through for a value that cannot be sent
    /// before its rows are cut.
    pub(crate) fn plan_frames(
        &self,
        target: usize,
        cap: usize,
    ) -> Result<QwpWsFramePlan, QwpWsNoFramePlan> {
        debug_assert!(target <= cap);
        // A frame without new symbols: the header, the dictionary start and
        // a zero symbol count.
        let frame_overhead =
            QWP_MESSAGE_HEADER_SIZE + QWP_WS_SYMBOL_ID_MAX_LEN + qwp_varint_size(0);
        let block_cap = cap.saturating_sub(frame_overhead);
        // A frame that brings symbols counts them in up to this many bytes
        // more: no frame brings more symbols than a connection can hold.
        let symbol_count_room = qwp_varint_size(MAX_CONN_SYMBOL_DICT_SIZE as u64) - 1;

        let mut plan = QwpWsFramePlan::default();
        // The frame being filled: its first block, its size so far, and
        // whether that has the room to count symbols.
        let mut frame_start = 0;
        let mut frame_size = frame_overhead;
        let mut frame_counts_symbols = false;
        for (table_idx, table) in self.tables.iter().enumerate() {
            // The frames of a plan are published one by one. A value that
            // cannot be sent must be found before the first of them.
            // The blocks of a table with a symbol column may bring symbols.
            let brings_symbols = table
                .has_symbol_column_if_sendable()
                .ok_or(QwpWsNoFramePlan::UnsendableValue)?;
            let mut lo = 0;
            let mut like_rows = None;
            while lo < table.row_count {
                let frame_is_empty = plan.blocks.len() == frame_start;
                let count_room = if brings_symbols && !frame_counts_symbols {
                    symbol_count_room
                } else {
                    0
                };
                let room = target.saturating_sub(frame_size + count_room);
                let (mut hi, mut block_size) = table
                    .fitting_rows_end(lo, room, like_rows)
                    .ok_or(QwpWsNoFramePlan::NoSizeBound)?;
                if hi == lo && frame_is_empty {
                    // Not even one row fits the target: the row travels alone.
                    hi = lo + 1;
                    block_size = table
                        .encoded_rows_bound(lo..hi)
                        .ok_or(QwpWsNoFramePlan::NoSizeBound)?;
                    if count_room + block_size > block_cap {
                        return Err(QwpWsNoFramePlan::RowAboveCap {
                            table_idx,
                            row: lo,
                            frame_size: frame_overhead + count_room + block_size,
                        });
                    }
                }
                if hi > lo {
                    plan.blocks.push(QwpWsFrameBlock {
                        table_idx,
                        rows: lo..hi,
                    });
                    frame_size += count_room + block_size;
                    frame_counts_symbols |= brings_symbols;
                    // Rows next to each other are the most alike: the search
                    // for the next frame starts from the size of this one,
                    // when the block had the frame to itself.
                    like_rows = frame_is_empty.then_some(hi - lo);
                    lo = hi;
                }
                // The frame is full when the next row of the table did not
                // fit, and when it holds as many blocks as a frame can count.
                if lo < table.row_count
                    || plan.blocks.len() - frame_start == QWP_WS_MAX_FRAME_BLOCKS
                {
                    plan.frame_ends.push(plan.blocks.len());
                    plan.frame_sizes.push(frame_size);
                    frame_start = plan.blocks.len();
                    frame_size = frame_overhead;
                    frame_counts_symbols = false;
                }
            }
        }
        if plan.blocks.len() > frame_start {
            plan.frame_ends.push(plan.blocks.len());
            plan.frame_sizes.push(frame_size);
        }
        if plan.blocks.is_empty() {
            return Err(QwpWsNoFramePlan::NoRows);
        }
        Ok(plan)
    }

    /// The name of the table that [`QwpWsNoFramePlan::RowAboveCap`] numbers
    /// `table_idx`.
    pub(crate) fn table_name(&self, table_idx: usize) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.tables[table_idx].table_name)
    }

    /// Encodes one frame of a plan: the message
    /// [`Self::encode_ws_replay_message_with_defer`] writes in delta mode,
    /// with `blocks` in place of every table whole.
    ///
    /// The frame brings the symbols that its blocks use and no frame of the
    /// flush has used before, block by block and column by column: it
    /// interns them into `global_dict`, and its dictionary section holds
    /// those that were new to the connection. When the frame is not sent,
    /// the caller takes them out of `global_dict` again.
    ///
    /// The frames of a flush are encoded in the order of the plan, with one
    /// `scratch`. It keeps, for each symbol column, the connection id of
    /// every symbol that the frames so far have used, and a block that
    /// starts at the first row of its table starts that anew.
    pub(crate) fn encode_ws_frame(
        &self,
        blocks: &[QwpWsFrameBlock],
        out: &mut Vec<u8>,
        scratch: &mut QwpWsEncodeScratch,
        global_dict: &mut SymbolGlobalDict,
        version: u8,
        defer_commit: bool,
    ) -> crate::Result<()> {
        out.clear();
        out.extend_from_slice(&[0u8; QWP_MESSAGE_HEADER_SIZE]);

        let dict_start = global_dict.next_id();
        for block in blocks {
            let table = &self.tables[block.table_idx];
            // The block encoder takes a symbol id map per column, used or not.
            while scratch.per_segment_symbol_globals.len() <= block.table_idx {
                scratch.per_segment_symbol_globals.push(Vec::new());
            }
            let symbol_globals = &mut scratch.per_segment_symbol_globals[block.table_idx];
            while symbol_globals.len() < table.columns.len() {
                symbol_globals.push(Vec::new());
            }
            for (column, globals) in table.columns.iter().zip(symbol_globals) {
                column
                    .values
                    .intern_symbols_up_to(block.rows.clone(), globals, global_dict)?;
            }
        }
        write_qwp_varint(out, dict_start);
        let dict_end = global_dict.next_id();
        write_qwp_varint(out, dict_end - dict_start);
        for id in dict_start..dict_end {
            let bytes = global_dict.entry(id).ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "internal QWP/WS frame encoder error: missing global symbol id {}",
                    id
                )
            })?;
            write_qwp_bytes(out, bytes);
        }

        let table_count = checked_qwp_u16(blocks.len(), "WS message table count")?;
        for block in blocks {
            self.tables[block.table_idx].encode_rows(
                block.rows.clone(),
                &scratch.per_segment_symbol_globals[block.table_idx],
                out,
            )?;
        }

        let header = QwpMessageHeader {
            magic: *b"QWP1",
            version,
            flags: if defer_commit {
                QWP_FLAG_DELTA_SYMBOL_DICT | QWP_FLAG_DEFER_COMMIT
            } else {
                QWP_FLAG_DELTA_SYMBOL_DICT
            },
            table_count,
            payload_len: checked_qwp_u32(
                out.len() - QWP_MESSAGE_HEADER_SIZE,
                "WS replay message payload length",
            )?,
        };
        header.write_to(&mut out[..QWP_MESSAGE_HEADER_SIZE]);
        Ok(())
    }
}

/// The largest `end` in `lo + 1..over` that fits, or `lo` when none does.
/// `fits` must say yes to every end up to some point and no to every end
/// after it, and `over` must be an end that does not fit. `None` as soon as
/// `fits` has no answer.
///
/// The search probes `guess` first, then ends ever further from it, 1, 2, 4
/// and so on apart, until it has seen an end that fits and one that does
/// not. It bisects between those two. A guess that is right or one off
/// takes two to four probes. The worst guess takes twice the probes of a
/// bisection of the whole range.
#[cfg(feature = "_sender-qwp-ws")]
fn largest_fitting_end(
    lo: u32,
    mut over: u32,
    guess: u32,
    mut fits: impl FnMut(u32) -> Option<bool>,
) -> Option<u32> {
    let mut fitting = lo;
    let mut probe = guess;
    let mut step = 1u32;
    let (mut seen_fit, mut seen_over) = (false, false);
    while over - fitting > 1 {
        let end = if seen_fit && seen_over {
            fitting + (over - fitting) / 2
        } else {
            probe.clamp(fitting + 1, over - 1)
        };
        if fits(end)? {
            fitting = end;
            seen_fit = true;
            probe = end.saturating_add(step);
        } else {
            over = end;
            seen_over = true;
            probe = end.saturating_sub(step);
        }
        step = step.saturating_mul(2);
    }
    Some(fitting)
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsTableBuffer {
    fn new(table_name: &[u8]) -> Self {
        Self {
            table_name: table_name.to_vec(),
            packed_table_name: packed_name(table_name),
            row_count: 0,
            in_progress: false,
            in_progress_column_count: 0,
            column_access_cursor: 0,
            columns: Vec::new(),
            encoded_column_schema: Vec::new(),
            column_lookup: std::collections::HashMap::new(),
            row_mark: None,
        }
    }

    fn clear_rows(&mut self) {
        self.row_count = 0;
        self.in_progress = false;
        self.in_progress_column_count = 0;
        self.column_access_cursor = 0;
        self.row_mark = None;
        for column in &mut self.columns {
            column.clear_rows();
        }
    }

    /// Encodes rows `[rows.start, rows.end)` as one table block.
    /// `symbol_globals` holds, per column, the connection id of each
    /// column-local symbol id.
    fn encode_rows(
        &self,
        rows: Range<u32>,
        symbol_globals: &[Vec<u64>],
        out: &mut Vec<u8>,
    ) -> crate::Result<()> {
        if rows.start == 0 && rows.end == self.row_count {
            self.encode_block::<true>(rows, symbol_globals, out)
        } else {
            self.encode_block::<false>(rows, symbol_globals, out)
        }
    }

    /// [`Self::encode_rows`] with `WHOLE` saying that `rows` is the whole
    /// table, as for [`QwpWsColumnBuffer::encode`]. The flush of one frame
    /// calls the whole-table copy by itself: sharing one compiled function
    /// with the copy for a range of rows slowed some column kinds down by a
    /// tenth.
    fn encode_block<const WHOLE: bool>(
        &self,
        rows: Range<u32>,
        symbol_globals: &[Vec<u64>],
        out: &mut Vec<u8>,
    ) -> crate::Result<()> {
        write_qwp_bytes(out, &self.table_name);
        write_qwp_varint(out, u64::from(rows.end - rows.start));
        write_qwp_varint(out, self.columns.len() as u64);
        // Columns always travel inline: name + wire-type per column, right
        // after col_count. No schema-mode byte, no schema id.
        out.extend_from_slice(&self.encoded_column_schema);

        for (col_idx, column) in self.columns.iter().enumerate() {
            column.encode::<WHOLE>(rows.clone(), &symbol_globals[col_idx], out)?;
        }
        Ok(())
    }

    /// An upper bound of what `rows` add to a frame, without encoding them:
    /// the block `encode_rows` writes and, outside the block, the symbols
    /// that the rows bring. It is the exact size of the block, but for a
    /// symbol column and for a decimal column that holds a null: see
    /// [`QwpWsColumnBuffer::encoded_rows_bound`]. Every column kind has a
    /// bound, so this is never `None`.
    fn encoded_rows_bound(&self, rows: Range<u32>) -> Option<usize> {
        let mut bound = qwp_string_byte_len(self.table_name.len())
            + qwp_varint_size(rows.len() as u64)
            + qwp_varint_size(self.columns.len() as u64)
            + self.encoded_column_schema.len();
        for column in &self.columns {
            bound += column.encoded_rows_bound(&rows)?;
        }
        Some(bound)
    }

    /// Looks through the table for a value that cannot be sent: a decimal
    /// that the encoder refuses, or a symbol that a connection does not
    /// take. `None` when the table holds one. Otherwise whether it has a
    /// symbol column.
    fn has_symbol_column_if_sendable(&self) -> Option<bool> {
        let mut has_symbol_column = false;
        for column in &self.columns {
            if matches!(column.values, QwpWsColumnValues::Symbol { .. }) {
                has_symbol_column = true;
                if !column.symbols_can_be_interned() {
                    return None;
                }
            } else if !column.values.decimals_can_be_encoded() {
                return None;
            }
        }
        Some(has_symbol_column)
    }

    /// The largest `hi` for which the size bound of rows `[lo, hi)` is at
    /// most `max_len`, with that bound, or `lo` when not even one row fits.
    /// `None` when [`Self::encoded_rows_bound`] is.
    ///
    /// `like_rows` is the row count of a block of similar rows, when the
    /// caller has one: the search starts from a block of that many rows.
    fn fitting_rows_end(
        &self,
        lo: u32,
        max_len: usize,
        like_rows: Option<u32>,
    ) -> Option<(u32, usize)> {
        let rest = self.encoded_rows_bound(lo..self.row_count)?;
        if rest <= max_len {
            return Some((self.row_count, rest));
        }
        let guess = match like_rows {
            Some(rows) => lo.saturating_add(rows),
            // Where the block would end if every row had the average size
            // of the rest of the table.
            None => {
                let rows_left = u128::from(self.row_count - lo);
                lo + (rows_left * max_len as u128 / rest as u128) as u32
            }
        };
        // The bound never shrinks when a row is added, so the ends that fit
        // come before those that do not.
        // The search returns the last end it saw fit, so this is its bound.
        let mut fitting_bound = 0;
        let hi = largest_fitting_end(lo, self.row_count, guess, |end| {
            let bound = self.encoded_rows_bound(lo..end)?;
            if bound <= max_len {
                fitting_bound = bound;
            }
            Some(bound <= max_len)
        })?;
        Some((hi, fitting_bound))
    }

    fn rollback_mark(&self) -> QwpWsTableRollbackMark {
        QwpWsTableRollbackMark {
            row_count: self.row_count,
            in_progress: self.in_progress,
            in_progress_column_count: self.in_progress_column_count,
            column_access_cursor: self.column_access_cursor,
            columns_len: self.columns.len(),
        }
    }

    /// Returns whether anything past the mark was discarded. Marks are taken
    /// on row boundaries, so equal row and column counts with no open row
    /// mean no cell was appended since.
    fn restore(&mut self, mark: QwpWsTableRollbackMark) -> bool {
        debug_assert!(!mark.in_progress);
        let changed = self.row_count != mark.row_count
            || self.columns.len() != mark.columns_len
            || self.in_progress != mark.in_progress;
        if !changed {
            return false;
        }
        for column in &mut self.columns[..mark.columns_len] {
            column.rollback_rows_from(mark.row_count);
        }
        if self.columns.len() > mark.columns_len {
            self.columns.truncate(mark.columns_len);
            self.rebuild_column_metadata();
        }
        self.row_count = mark.row_count;
        self.in_progress = mark.in_progress;
        self.in_progress_column_count = mark.in_progress_column_count;
        self.column_access_cursor = mark.column_access_cursor;
        self.row_mark = None;
        true
    }

    #[inline(always)]
    fn lookup_column(&mut self, name: &[u8]) -> crate::Result<Option<usize>> {
        let name_is_ascii = name.is_ascii();
        if name_is_ascii
            && self.column_access_cursor < self.columns.len()
            && self.columns[self.column_access_cursor].name_is_ascii
            && names_equal_lower_ascii(
                &self.columns[self.column_access_cursor].lower_name,
                self.columns[self.column_access_cursor].packed_lower_ascii_name,
                name,
            )
        {
            return Ok(Some(self.column_access_cursor));
        }

        if name_is_ascii {
            let mut stack: [u8; 128] = [0; 128];
            if name.len() <= stack.len() {
                for (dst, src) in stack[..name.len()].iter_mut().zip(name.iter()) {
                    *dst = src.to_ascii_lowercase();
                }
                if let Some(&idx) = self.column_lookup.get(&stack[..name.len()]) {
                    return Ok(Some(idx));
                }
                return Ok(None);
            }
        }
        let lookup_key = column_lookup_key(name)?;
        if let Some(&idx) = self.column_lookup.get(&lookup_key[..]) {
            return Ok(Some(idx));
        }
        Ok(None)
    }

    fn create_column(&mut self, name: &[u8], kind: ColumnKind) -> crate::Result<usize> {
        checked_qwp_push_index(self.columns.len(), "QWP/WS column count")?;
        let lookup_key = column_lookup_key(name)?;
        let idx = self.columns.len();
        self.columns.push(QwpWsColumnBuffer::new(name, kind));
        self.column_lookup.insert(lookup_key, idx);
        write_qwp_bytes(&mut self.encoded_column_schema, name);
        self.encoded_column_schema.push(wire_type_byte(kind, false));
        Ok(idx)
    }

    fn rebuild_column_metadata(&mut self) {
        self.column_lookup.clear();
        self.encoded_column_schema.clear();
        for (idx, column) in self.columns.iter().enumerate() {
            if let Ok(key) = column_lookup_key(&column.name) {
                self.column_lookup.insert(key, idx);
            }
            write_qwp_bytes(&mut self.encoded_column_schema, &column.name);
            self.encoded_column_schema
                .push(wire_type_byte(column.kind, false));
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsColumnBuffer {
    fn new(name: &[u8], kind: ColumnKind) -> Self {
        let name_is_ascii = name.is_ascii();
        Self {
            name: name.to_vec(),
            lower_name: lowercase_name_bytes(name, name_is_ascii),
            packed_lower_ascii_name: if name_is_ascii {
                packed_lower_ascii_name(name)
            } else {
                0
            },
            name_is_ascii,
            kind,
            last_written_row: None,
            non_null_count: 0,
            symbol_cells_encoded_len: 0,
            symbol_dict_encoded_len: 0,
            symbol_len_prefix_max: 0,
            values: QwpWsColumnValues::new(kind),
        }
    }

    fn reserve_for_rows(&mut self, rows: usize) {
        match &mut self.values {
            QwpWsColumnValues::Bool { cells } => cells.reserve(rows),
            QwpWsColumnValues::I8 { cells } => cells.reserve(rows),
            QwpWsColumnValues::I16 { cells } => cells.reserve(rows),
            QwpWsColumnValues::I32 { cells } => cells.reserve(rows),
            QwpWsColumnValues::I64 { cells } => cells.reserve(rows),
            QwpWsColumnValues::F32 { cells } => cells.reserve(rows),
            QwpWsColumnValues::F64 { cells } => cells.reserve(rows),
            QwpWsColumnValues::TimestampMicros { cells } => cells.reserve(rows),
            QwpWsColumnValues::TimestampNanos { cells } => cells.reserve(rows),
            QwpWsColumnValues::String { cells, data } => {
                cells.reserve(rows);
                data.reserve(rows * 8);
            }
            QwpWsColumnValues::Symbol {
                cells,
                dict,
                lookup,
                data,
                ..
            } => {
                cells.reserve(rows);
                dict.reserve(rows);
                lookup.reserve(rows);
                data.reserve(rows * 8);
            }
            QwpWsColumnValues::Decimal { cells, .. } => cells.reserve(rows),
            QwpWsColumnValues::Decimal64 { cells, .. } => cells.reserve(rows),
            QwpWsColumnValues::Decimal128 { cells, .. } => cells.reserve(rows),
            QwpWsColumnValues::DoubleArray { cells, data } => {
                cells.reserve(rows);
                data.reserve(rows * 16);
            }
            QwpWsColumnValues::Uuid { cells } => cells.reserve(rows),
            QwpWsColumnValues::Long256 { cells, data } => {
                cells.reserve(rows);
                data.reserve(rows * QWP_LONG256_BYTES);
            }
            QwpWsColumnValues::Ipv4 { cells } => cells.reserve(rows),
            QwpWsColumnValues::Date { cells } => cells.reserve(rows),
            QwpWsColumnValues::Char { cells } => cells.reserve(rows),
            QwpWsColumnValues::Binary { cells, data } => {
                cells.reserve(rows);
                data.reserve(rows * 8);
            }
            QwpWsColumnValues::Geohash { cells, .. } => cells.reserve(rows),
            QwpWsColumnValues::LongArray { cells, data } => {
                cells.reserve(rows);
                data.reserve(rows * 16);
            }
        }
    }

    fn clear_rows(&mut self) {
        self.last_written_row = None;
        self.non_null_count = 0;
        self.symbol_cells_encoded_len = 0;
        self.symbol_dict_encoded_len = 0;
        self.symbol_len_prefix_max = 0;
        self.values.clear_rows();
    }

    fn capacity(&self) -> usize {
        self.values.capacity()
    }

    fn rollback_rows_from(&mut self, from: u32) {
        if let QwpWsColumnValues::Symbol { cells, dict, .. } = &self.values {
            for cell in cells.iter().rev().take_while(|cell| cell.row_idx >= from) {
                self.symbol_cells_encoded_len -= QWP_WS_SYMBOL_ID_MAX_LEN;
                if cell.is_new() {
                    let entry = &dict[cell.local_id as usize];
                    self.symbol_dict_encoded_len -= qwp_string_byte_len(entry.len as usize);
                }
            }
        }
        if let Some(removed) = self.values.discard_fixed_width_from(from) {
            self.non_null_count -= removed;
        } else {
            while let Some(non_null) = self.values.pop_cell_from(from) {
                if non_null {
                    self.non_null_count -= 1;
                }
            }
        }
        // The scale is pinned by the first non-null value, so it only unpins
        // once none remain.
        if let QwpWsColumnValues::Decimal { decimal_scale, .. }
        | QwpWsColumnValues::Decimal64 { decimal_scale, .. }
        | QwpWsColumnValues::Decimal128 { decimal_scale, .. } = &mut self.values
            && self.non_null_count == 0
        {
            *decimal_scale = QWP_DECIMAL_SCALE_UNSET;
        }
        if self.last_written_row.is_some_and(|row| row >= from) {
            self.last_written_row = None;
        }
    }

    fn uses_null_bitmap(&self, row_count: usize) -> bool {
        self.rows_use_null_bitmap(row_count, self.non_null_count as usize)
    }

    /// Whether a block of `row_count` rows that holds `non_null_count` values
    /// of this column carries a null bitmap.
    fn rows_use_null_bitmap(&self, row_count: usize, non_null_count: usize) -> bool {
        (kind_supports_sparse_nulls(self.kind) && non_null_count < row_count)
            || matches!(
                &self.values,
                QwpWsColumnValues::Geohash { precision_bits, .. }
                    if geohash_precision_needs_bitmap(*precision_bits)
            )
    }

    fn estimated_payload_len(&self, row_count: usize) -> usize {
        let bitmap = if self.uses_null_bitmap(row_count) {
            bitmap_bytes(row_count)
        } else {
            0
        };
        let data_len = match &self.values {
            QwpWsColumnValues::Symbol { .. } => self.symbol_cells_encoded_len,
            QwpWsColumnValues::Decimal { .. } => {
                1 + (self.non_null_count as usize).saturating_mul(QWP_DECIMAL_MAG_BYTES)
            }
            QwpWsColumnValues::Decimal64 { .. } => {
                1 + (self.non_null_count as usize).saturating_mul(8)
            }
            QwpWsColumnValues::Decimal128 { .. } => {
                1 + (self.non_null_count as usize).saturating_mul(16)
            }
            _ => self.values.estimated_data_len(row_count),
        };
        1 + bitmap + data_len
    }

    fn append_bool(&mut self, row_idx: u32, value: bool) -> crate::Result<()> {
        let QwpWsColumnValues::Bool { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_i8(&mut self, row_idx: u32, value: i8) -> crate::Result<()> {
        let QwpWsColumnValues::I8 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_i16(&mut self, row_idx: u32, value: i16) -> crate::Result<()> {
        let QwpWsColumnValues::I16 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_i32(&mut self, row_idx: u32, value: i32) -> crate::Result<()> {
        let QwpWsColumnValues::I32 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_i64(&mut self, row_idx: u32, value: i64) -> crate::Result<()> {
        let QwpWsColumnValues::I64 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_f32(&mut self, row_idx: u32, value: f32) -> crate::Result<()> {
        let QwpWsColumnValues::F32 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_f64(&mut self, row_idx: u32, value: f64) -> crate::Result<()> {
        let QwpWsColumnValues::F64 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_timestamp_micros(&mut self, row_idx: u32, value: i64) -> crate::Result<()> {
        let QwpWsColumnValues::TimestampMicros { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_timestamp_nanos(&mut self, row_idx: u32, value: i64) -> crate::Result<()> {
        let QwpWsColumnValues::TimestampNanos { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_string(&mut self, row_idx: u32, value: &str) -> crate::Result<()> {
        let QwpWsColumnValues::String { cells, data } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        let offset = QwpBuffer::checked_arena_offset(data.len(), value.len(), "QWP/WS string")?;
        let len = checked_qwp_u32(value.len(), "QWP/WS string length")?;
        data.extend_from_slice(value.as_bytes());
        cells.push(QwpWsSliceCell {
            row_idx,
            offset,
            len,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_symbol(&mut self, row_idx: u32, value: &str) -> crate::Result<()> {
        let QwpWsColumnValues::Symbol {
            cells,
            dict,
            lookup,
            data,
        } = &mut self.values
        else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        let bytes = value.as_bytes();
        // A one-symbol batch needs no hash table. Build the index only when a
        // second distinct symbol arrives, retaining the same dictionary IDs.
        let (existing, hash) = match dict.len() {
            0 => (None, None),
            1 => (
                symbol_entry_bytes(dict, data, 0)
                    .filter(|stored| *stored == bytes)
                    .map(|_| 0),
                None,
            ),
            _ => {
                let hash = qwp_ws_symbol_hash(bytes);
                (lookup.get(hash, bytes, dict, data), Some(hash))
            }
        };
        let (local_id, is_new) = if let Some(local_id) = existing {
            (local_id, false)
        } else {
            let local_id = checked_qwp_push_index(dict.len(), "QWP/WS symbol dictionary length")?;
            let offset = QwpBuffer::checked_arena_offset(data.len(), bytes.len(), "QWP/WS symbol")?;
            let len = checked_qwp_u32(bytes.len(), "QWP/WS symbol length")?;
            data.extend_from_slice(bytes);
            dict.push(QwpWsSymbolEntry { offset, len });
            if local_id == 1 && lookup.buckets.is_empty() {
                let first = symbol_entry_bytes(dict, data, 0).expect("first symbol exists");
                lookup.insert(qwp_ws_symbol_hash(first), 0);
            }
            if local_id != 0 {
                lookup.insert(hash.unwrap_or_else(|| qwp_ws_symbol_hash(bytes)), local_id);
            }
            (local_id, true)
        };
        cells.push(QwpWsSymbolCell {
            row_idx,
            local_id,
            // The id of a new symbol is the number of symbols before it. An
            // id fits `u32`, so the length of the dictionary does.
            symbols_before: if is_new { local_id } else { dict.len() as u32 },
        });
        self.increment_non_null()?;
        self.symbol_cells_encoded_len += QWP_WS_SYMBOL_ID_MAX_LEN;
        if is_new {
            let len_prefix = qwp_varint_size(bytes.len() as u64);
            self.symbol_dict_encoded_len += len_prefix + bytes.len();
            self.symbol_len_prefix_max = self.symbol_len_prefix_max.max(len_prefix as u8);
        }
        Ok(())
    }

    fn append_decimal(
        &mut self,
        row_idx: u32,
        value: Option<StoredQwpDecimal>,
    ) -> crate::Result<()> {
        let QwpWsColumnValues::Decimal {
            cells,
            decimal_scale,
        } = &mut self.values
        else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        if let Some(value) = value {
            if *decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                *decimal_scale = value.scale;
            }
            cells.push(QwpWsDecimalCell {
                row_idx,
                value: Some(value),
            });
            self.increment_non_null()?;
        } else {
            cells.push(QwpWsDecimalCell {
                row_idx,
                value: None,
            });
        }
        Ok(())
    }

    fn append_decimal64(
        &mut self,
        row_idx: u32,
        value: Option<StoredQwpDecimal>,
    ) -> crate::Result<()> {
        let QwpWsColumnValues::Decimal64 {
            cells,
            decimal_scale,
        } = &mut self.values
        else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        if let Some(value) = value {
            check_decimal_scale(64, QWP_DECIMAL64_MAX_SCALE, value.scale)?;
            let bytes = value.wire_bytes_with_scale(value.scale)?;
            narrow_decimal_le_fits(&bytes, 8).ok_or_else(|| decimal_fit_error(64))?;
            if *decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                *decimal_scale = value.scale;
            }
            cells.push(QwpWsDecimalCell {
                row_idx,
                value: Some(value),
            });
            self.increment_non_null()?;
        } else {
            cells.push(QwpWsDecimalCell {
                row_idx,
                value: None,
            });
        }
        Ok(())
    }

    fn append_decimal128(
        &mut self,
        row_idx: u32,
        value: Option<StoredQwpDecimal>,
    ) -> crate::Result<()> {
        let QwpWsColumnValues::Decimal128 {
            cells,
            decimal_scale,
        } = &mut self.values
        else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        if let Some(value) = value {
            check_decimal_scale(128, QWP_DECIMAL128_MAX_SCALE, value.scale)?;
            let bytes = value.wire_bytes_with_scale(value.scale)?;
            narrow_decimal_le_fits(&bytes, 16).ok_or_else(|| decimal_fit_error(128))?;
            if *decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                *decimal_scale = value.scale;
            }
            cells.push(QwpWsDecimalCell {
                row_idx,
                value: Some(value),
            });
            self.increment_non_null()?;
        } else {
            cells.push(QwpWsDecimalCell {
                row_idx,
                value: None,
            });
        }
        Ok(())
    }

    fn append_double_array(&mut self, row_idx: u32, payload: &[u8]) -> crate::Result<()> {
        let QwpWsColumnValues::DoubleArray { cells, data } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        let offset = QwpBuffer::checked_arena_offset(data.len(), payload.len(), "QWP/WS array")?;
        let len = checked_qwp_u32(payload.len(), "QWP/WS array length")?;
        data.extend_from_slice(payload);
        cells.push(QwpWsSliceCell {
            row_idx,
            offset,
            len,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_uuid(&mut self, row_idx: u32, lo: u64, hi: u64) -> crate::Result<()> {
        let QwpWsColumnValues::Uuid { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell {
            row_idx,
            value: (lo, hi),
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_long256(
        &mut self,
        row_idx: u32,
        value: &[u8; QWP_LONG256_BYTES],
    ) -> crate::Result<()> {
        let QwpWsColumnValues::Long256 { cells, data } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        let offset =
            QwpBuffer::checked_arena_offset(data.len(), QWP_LONG256_BYTES, "QWP/WS long256")?;
        let len = checked_qwp_u32(QWP_LONG256_BYTES, "QWP/WS long256 length")?;
        data.extend_from_slice(value);
        cells.push(QwpWsSliceCell {
            row_idx,
            offset,
            len,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_ipv4(&mut self, row_idx: u32, value: u32) -> crate::Result<()> {
        let QwpWsColumnValues::Ipv4 { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_date(&mut self, row_idx: u32, millis: i64) -> crate::Result<()> {
        let QwpWsColumnValues::Date { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell {
            row_idx,
            value: millis,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_char(&mut self, row_idx: u32, value: u16) -> crate::Result<()> {
        let QwpWsColumnValues::Char { cells } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        cells.push(QwpWsCell { row_idx, value });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_binary(&mut self, row_idx: u32, value: &[u8]) -> crate::Result<()> {
        let QwpWsColumnValues::Binary { cells, data } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        let offset = QwpBuffer::checked_arena_offset(data.len(), value.len(), "QWP/WS binary")?;
        let len = checked_qwp_u32(value.len(), "QWP/WS binary length")?;
        data.extend_from_slice(value);
        cells.push(QwpWsSliceCell {
            row_idx,
            offset,
            len,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_long_array(&mut self, row_idx: u32, payload: &[u8]) -> crate::Result<()> {
        let QwpWsColumnValues::LongArray { cells, data } = &mut self.values else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        let offset =
            QwpBuffer::checked_arena_offset(data.len(), payload.len(), "QWP/WS long array")?;
        let len = checked_qwp_u32(payload.len(), "QWP/WS long array length")?;
        data.extend_from_slice(payload);
        cells.push(QwpWsSliceCell {
            row_idx,
            offset,
            len,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn append_geohash(&mut self, row_idx: u32, bits: u64, precision_bits: u8) -> crate::Result<()> {
        let QwpWsColumnValues::Geohash {
            cells,
            precision_bits: col_precision,
            displaced_precision_bits,
        } = &mut self.values
        else {
            return Err(type_mismatch_error_ws(&self.name));
        };
        if !(1..=60).contains(&precision_bits) {
            return Err(error::fmt!(
                InvalidApiCall,
                "GEOHASH precision must be in 1..=60, got {}",
                precision_bits
            ));
        }
        // The first value of a batch (re)pins the column precision. The
        // column structure is retained across flushes (`clear_rows` keeps it
        // but empties `cells`), so `cells.is_empty()` — not `*col_precision
        // == 0` — marks the start of a fresh batch. Keying off the sentinel
        // `0` instead would leave a reused, fully-omitted geohash column
        // encoding precision 0, which the server rejects with
        // "invalid GeoHash precision: 0".
        if cells.is_empty() {
            *displaced_precision_bits = *col_precision;
            *col_precision = precision_bits;
        } else if *col_precision != precision_bits {
            return Err(error::fmt!(
                InvalidApiCall,
                "GEOHASH precision mismatch within column: pinned at {} bits, got {}",
                *col_precision,
                precision_bits
            ));
        }
        cells.push(QwpWsCell {
            row_idx,
            value: bits,
        });
        self.increment_non_null()?;
        Ok(())
    }

    fn increment_non_null(&mut self) -> crate::Result<()> {
        self.non_null_count = self.non_null_count.checked_add(1).ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "QWP/WebSocket non-null value count exceeds maximum of {}",
                u32::MAX
            )
        })?;
        Ok(())
    }

    /// Encodes rows `[rows.start, rows.end)` of this column.
    ///
    /// `WHOLE` says that `rows` is the whole table. It is a constant so that
    /// the single-frame flush is compiled without the row-range arithmetic:
    /// sharing one compiled encoder slowed it down by 10 to 40 percent.
    fn encode<const WHOLE: bool>(
        &self,
        rows: Range<u32>,
        globals: &[u64],
        out: &mut Vec<u8>,
    ) -> crate::Result<()> {
        let (rows, cell_range, non_null_count) = if WHOLE {
            (0..rows.end, 0..0, self.non_null_count as usize)
        } else {
            let cell_range = self.values.cell_range(&rows);
            let non_null_count = self.values.non_null_count(&cell_range);
            (rows, cell_range, non_null_count)
        };
        let row_count = rows.len();
        let uses_null_bitmap = self.rows_use_null_bitmap(row_count, non_null_count);
        out.push(u8::from(uses_null_bitmap));
        if uses_null_bitmap && non_null_count == row_count {
            // Dense GEOHASH still needs a bitmap to distinguish maxima from null.
            // All bits are zero.
            let end =
                checked_qwp_usize_add(out.len(), bitmap_bytes(row_count), "null bitmap size")?;
            out.resize(end, 0);
        } else if uses_null_bitmap {
            self.values
                .encode_null_bitmap::<WHOLE>(rows.clone(), cell_range.start, out);
        }
        self.values.encode::<WHOLE>(rows, cell_range, globals, out)
    }

    /// Whether a cell of the column holds a null, which only a decimal cell
    /// can.
    fn holds_null_cell(&self) -> bool {
        match &self.values {
            QwpWsColumnValues::Decimal { cells, .. }
            | QwpWsColumnValues::Decimal64 { cells, .. }
            | QwpWsColumnValues::Decimal128 { cells, .. } => {
                cells.len() > self.non_null_count as usize
            }
            _ => false,
        }
    }

    /// Whether a connection takes every symbol of the column: it refuses one
    /// longer than [`MAX_PERSISTED_SYMBOL_ENTRY_LEN`] when a frame brings it
    /// ([`SymbolGlobalDict::intern`]), which the column took.
    ///
    /// The length of such a symbol takes three bytes or more. So only a
    /// column that has held a symbol of 16,384 bytes or more since it was
    /// cleared is looked through.
    fn symbols_can_be_interned(&self) -> bool {
        if usize::from(self.symbol_len_prefix_max)
            < qwp_varint_size(MAX_PERSISTED_SYMBOL_ENTRY_LEN + 1)
        {
            return true;
        }
        match &self.values {
            QwpWsColumnValues::Symbol { dict, .. } => dict
                .iter()
                .all(|entry| u64::from(entry.len) <= MAX_PERSISTED_SYMBOL_ENTRY_LEN),
            _ => true,
        }
    }

    /// An upper bound of what `rows` of the column add to a frame: what
    /// `encode` writes for them, which is the flag byte, the null bitmap and
    /// the values, and for a symbol column also the symbols that the rows
    /// bring ([`symbols_brought_bound`]).
    ///
    /// It is the exact size, but for a symbol column and for a decimal
    /// column that holds a null. Telling how many cells of a range are
    /// nulls would walk them, so such a column counts each cell of the
    /// range as a value, and the bitmap that a null brings for every range.
    fn encoded_rows_bound(&self, rows: &Range<u32>) -> Option<usize> {
        let row_count = rows.len();
        // A kind without a null bitmap writes every row, with a zero where
        // the row has no value. Its size depends on the row count alone, so
        // its cells are not searched.
        let cell_range = if kind_supports_sparse_nulls(self.kind) {
            self.values.cell_range(rows)
        } else {
            0..0
        };
        let data_bound = self.values.rows_data_bound(
            row_count,
            &cell_range,
            usize::from(self.symbol_len_prefix_max),
        )?;
        let bitmap =
            if self.holds_null_cell() || self.rows_use_null_bitmap(row_count, cell_range.len()) {
                bitmap_bytes(row_count)
            } else {
                0
            };
        Some(1 + bitmap + data_bound)
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsColumnValues {
    fn new(kind: ColumnKind) -> Self {
        match kind {
            ColumnKind::Bool => Self::Bool { cells: Vec::new() },
            ColumnKind::I8 => Self::I8 { cells: Vec::new() },
            ColumnKind::I16 => Self::I16 { cells: Vec::new() },
            ColumnKind::I32 => Self::I32 { cells: Vec::new() },
            ColumnKind::I64 => Self::I64 { cells: Vec::new() },
            ColumnKind::F32 => Self::F32 { cells: Vec::new() },
            ColumnKind::F64 => Self::F64 { cells: Vec::new() },
            ColumnKind::TimestampMicros => Self::TimestampMicros { cells: Vec::new() },
            ColumnKind::TimestampNanos => Self::TimestampNanos { cells: Vec::new() },
            ColumnKind::String => Self::String {
                cells: Vec::new(),
                data: Vec::new(),
            },
            ColumnKind::Symbol => Self::Symbol {
                cells: Vec::new(),
                dict: Vec::new(),
                lookup: QwpWsLocalSymbolLookup::default(),
                data: Vec::new(),
            },
            ColumnKind::Decimal => Self::Decimal {
                cells: Vec::new(),
                decimal_scale: QWP_DECIMAL_SCALE_UNSET,
            },
            ColumnKind::Decimal64 => Self::Decimal64 {
                cells: Vec::new(),
                decimal_scale: QWP_DECIMAL_SCALE_UNSET,
            },
            ColumnKind::Decimal128 => Self::Decimal128 {
                cells: Vec::new(),
                decimal_scale: QWP_DECIMAL_SCALE_UNSET,
            },
            ColumnKind::DoubleArray => Self::DoubleArray {
                cells: Vec::new(),
                data: Vec::new(),
            },
            ColumnKind::Uuid => Self::Uuid { cells: Vec::new() },
            ColumnKind::Long256 => Self::Long256 {
                cells: Vec::new(),
                data: Vec::new(),
            },
            ColumnKind::Ipv4 => Self::Ipv4 { cells: Vec::new() },
            ColumnKind::Date => Self::Date { cells: Vec::new() },
            ColumnKind::Char => Self::Char { cells: Vec::new() },
            ColumnKind::Binary => Self::Binary {
                cells: Vec::new(),
                data: Vec::new(),
            },
            ColumnKind::Geohash => Self::Geohash {
                cells: Vec::new(),
                precision_bits: 0,
                displaced_precision_bits: 0,
            },
            ColumnKind::LongArray => Self::LongArray {
                cells: Vec::new(),
                data: Vec::new(),
            },
        }
    }

    fn clear_rows(&mut self) {
        match self {
            Self::Bool { cells } => cells.clear(),
            Self::I8 { cells } => cells.clear(),
            Self::I16 { cells } => cells.clear(),
            Self::I32 { cells } => cells.clear(),
            Self::I64 { cells } => cells.clear(),
            Self::F32 { cells } => cells.clear(),
            Self::F64 { cells } => cells.clear(),
            Self::TimestampMicros { cells } => cells.clear(),
            Self::TimestampNanos { cells } => cells.clear(),
            Self::String { cells, data }
            | Self::DoubleArray { cells, data }
            | Self::Long256 { cells, data }
            | Self::Binary { cells, data }
            | Self::LongArray { cells, data } => {
                cells.clear();
                data.clear();
            }
            Self::Uuid { cells } => cells.clear(),
            Self::Ipv4 { cells } => cells.clear(),
            Self::Date { cells } => cells.clear(),
            Self::Char { cells } => cells.clear(),
            Self::Geohash {
                cells,
                precision_bits,
                displaced_precision_bits,
            } => {
                // Keep the pinned precision across clears. The next batch's
                // first value re-pins it (see `append_geohash`); if the reused
                // column is omitted entirely, the retained precision keeps the
                // all-null column's wire encoding valid (precision 0 is
                // rejected by the server).
                cells.clear();
                // An empty column displaces nothing: sync the displaced value
                // so a rollback that empties it can never restore a precision
                // left over from an earlier batch.
                *displaced_precision_bits = *precision_bits;
            }
            Self::Symbol {
                cells,
                dict,
                lookup,
                data,
            } => {
                cells.clear();
                dict.clear();
                lookup.clear();
                data.clear();
            }
            Self::Decimal {
                cells,
                decimal_scale,
            }
            | Self::Decimal64 {
                cells,
                decimal_scale,
            }
            | Self::Decimal128 {
                cells,
                decimal_scale,
            } => {
                cells.clear();
                *decimal_scale = QWP_DECIMAL_SCALE_UNSET;
            }
        }
    }

    fn capacity(&self) -> usize {
        match self {
            Self::Bool { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<bool>>(),
            Self::I8 { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<i8>>(),
            Self::I16 { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<i16>>(),
            Self::I32 { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<i32>>(),
            Self::I64 { cells }
            | Self::TimestampMicros { cells }
            | Self::TimestampNanos { cells } => {
                cells.capacity() * std::mem::size_of::<QwpWsCell<i64>>()
            }
            Self::F32 { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<f32>>(),
            Self::F64 { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<f64>>(),
            Self::String { cells, data }
            | Self::DoubleArray { cells, data }
            | Self::Long256 { cells, data } => {
                cells.capacity() * std::mem::size_of::<QwpWsSliceCell>() + data.capacity()
            }
            Self::Uuid { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<(u64, u64)>>(),
            Self::Ipv4 { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<u32>>(),
            Self::Date { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<i64>>(),
            Self::Char { cells } => cells.capacity() * std::mem::size_of::<QwpWsCell<u16>>(),
            Self::Binary { cells, data } => {
                cells.capacity() * std::mem::size_of::<QwpWsSliceCell>() + data.capacity()
            }
            Self::Geohash { cells, .. } => cells.capacity() * std::mem::size_of::<QwpWsCell<u64>>(),
            Self::LongArray { cells, data } => {
                cells.capacity() * std::mem::size_of::<QwpWsSliceCell>() + data.capacity()
            }
            Self::Symbol {
                cells, dict, data, ..
            } => {
                cells.capacity() * std::mem::size_of::<QwpWsSymbolCell>()
                    + dict.capacity() * std::mem::size_of::<QwpWsSymbolEntry>()
                    + data.capacity()
            }
            Self::Decimal { cells, .. }
            | Self::Decimal64 { cells, .. }
            | Self::Decimal128 { cells, .. } => {
                cells.capacity() * std::mem::size_of::<QwpWsDecimalCell>()
            }
        }
    }

    /// Drops fixed-width cells at row `from` or later.
    ///
    /// `None` means the column stores variable-width cells, which the caller
    /// pops one by one. The count is the number of non-null values removed.
    fn discard_fixed_width_from(&mut self, from: u32) -> Option<u32> {
        let removed = match self {
            Self::Bool { cells } => discard_fixed_width_suffix(cells, from),
            Self::I8 { cells } => discard_fixed_width_suffix(cells, from),
            Self::I16 { cells } => discard_fixed_width_suffix(cells, from),
            Self::I32 { cells } => discard_fixed_width_suffix(cells, from),
            Self::I64 { cells } => discard_fixed_width_suffix(cells, from),
            Self::F32 { cells } => discard_fixed_width_suffix(cells, from),
            Self::F64 { cells } => discard_fixed_width_suffix(cells, from),
            Self::TimestampMicros { cells } => discard_fixed_width_suffix(cells, from),
            Self::TimestampNanos { cells } => discard_fixed_width_suffix(cells, from),
            Self::Uuid { cells } => discard_fixed_width_suffix(cells, from),
            Self::Ipv4 { cells } => discard_fixed_width_suffix(cells, from),
            Self::Date { cells } => discard_fixed_width_suffix(cells, from),
            Self::Char { cells } => discard_fixed_width_suffix(cells, from),
            Self::Geohash {
                cells,
                precision_bits,
                displaced_precision_bits,
            } => {
                let removed = discard_fixed_width_suffix(cells, from);
                if removed > 0 {
                    restore_displaced_geohash_precision(
                        cells.is_empty(),
                        precision_bits,
                        *displaced_precision_bits,
                    );
                }
                removed
            }
            _ => return None,
        };
        Some(removed)
    }

    /// Pops the tail cell if it belongs to row `from` or a later one, reporting
    /// whether it was non-null. `None` means no cell was popped.
    fn pop_cell_from(&mut self, from: u32) -> Option<bool> {
        match self {
            // Fixed-width columns are rolled back by `discard_fixed_width_from`;
            // `rollback_rows_from` never calls this for them.
            Self::Bool { .. }
            | Self::I8 { .. }
            | Self::I16 { .. }
            | Self::I32 { .. }
            | Self::I64 { .. }
            | Self::F32 { .. }
            | Self::F64 { .. }
            | Self::TimestampMicros { .. }
            | Self::TimestampNanos { .. }
            | Self::Uuid { .. }
            | Self::Ipv4 { .. }
            | Self::Date { .. }
            | Self::Char { .. }
            | Self::Geohash { .. } => None,
            Self::String { cells, data }
            | Self::DoubleArray { cells, data }
            | Self::Long256 { cells, data }
            | Self::Binary { cells, data }
            | Self::LongArray { cells, data } => {
                let cell = cells.pop_if(|cell| cell.row_idx >= from)?;
                data.truncate(cell.offset as usize);
                Some(true)
            }
            Self::Symbol {
                cells,
                dict,
                lookup,
                data,
            } => {
                let cell = cells.pop_if(|cell| cell.row_idx >= from)?;
                if cell.is_new()
                    && let Some(entry) = dict.pop()
                {
                    debug_assert_eq!(cell.local_id as usize, dict.len());
                    let bytes = &data[entry.offset as usize..][..entry.len as usize];
                    lookup.remove(qwp_ws_symbol_hash(bytes), cell.local_id);
                    data.truncate(entry.offset as usize);
                }
                Some(true)
            }
            Self::Decimal { cells, .. }
            | Self::Decimal64 { cells, .. }
            | Self::Decimal128 { cells, .. } => {
                let cell = cells.pop_if(|cell| cell.row_idx >= from)?;
                Some(cell.value.is_some())
            }
        }
    }

    fn estimated_data_len(&self, row_count: usize) -> usize {
        match self {
            Self::Bool { .. } => packed_bytes(row_count),
            Self::I8 { .. } => row_count,
            Self::I16 { .. } => row_count.saturating_mul(2),
            Self::I32 { .. } => row_count.saturating_mul(4),
            Self::I64 { .. } | Self::F64 { .. } => row_count.saturating_mul(8),
            Self::F32 { .. } => row_count.saturating_mul(4),
            Self::TimestampMicros { cells } | Self::TimestampNanos { cells } => {
                cells.len().saturating_mul(8)
            }
            Self::String { cells, data } => (cells.len() + 1).saturating_mul(4) + data.len(),
            Self::Symbol { cells, .. } => cells.len().saturating_mul(QWP_WS_SYMBOL_ID_MAX_LEN),
            Self::Decimal { cells, .. } => {
                1 + cells
                    .iter()
                    .filter(|cell| cell.value.is_some())
                    .count()
                    .saturating_mul(QWP_DECIMAL_MAG_BYTES)
            }
            Self::Decimal64 { cells, .. } => {
                1 + cells
                    .iter()
                    .filter(|cell| cell.value.is_some())
                    .count()
                    .saturating_mul(8)
            }
            Self::Decimal128 { cells, .. } => {
                1 + cells
                    .iter()
                    .filter(|cell| cell.value.is_some())
                    .count()
                    .saturating_mul(16)
            }
            Self::DoubleArray { data, .. } => data.len(),
            Self::Uuid { cells } => cells.len().saturating_mul(16),
            Self::Long256 { data, .. } => data.len(),
            Self::Ipv4 { cells } => cells.len().saturating_mul(4),
            Self::Date { cells } => cells.len().saturating_mul(8),
            Self::Char { .. } => row_count.saturating_mul(2),
            Self::Binary { cells, data } => (cells.len() + 1).saturating_mul(4) + data.len(),
            Self::Geohash {
                cells,
                precision_bits,
                ..
            } => {
                1 + cells
                    .len()
                    .saturating_mul(geohash_bytes_per_value(*precision_bits))
            }
            Self::LongArray { data, .. } => data.len(),
        }
    }

    /// Index range of the cells of rows `[rows.start, rows.end)`.
    // The row-range encoder and the size bound both call this; with two
    // callers the compiler no longer inlines it into the encoder by itself.
    #[inline(always)]
    fn cell_range(&self, rows: &Range<u32>) -> Range<usize> {
        match self {
            Self::Bool { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::I8 { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::I16 { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::I32 { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::I64 { cells }
            | Self::TimestampMicros { cells }
            | Self::TimestampNanos { cells }
            | Self::Date { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::F32 { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::F64 { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::String { cells, .. }
            | Self::DoubleArray { cells, .. }
            | Self::Long256 { cells, .. }
            | Self::Binary { cells, .. }
            | Self::LongArray { cells, .. } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::Symbol { cells, .. } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::Decimal { cells, .. }
            | Self::Decimal64 { cells, .. }
            | Self::Decimal128 { cells, .. } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::Uuid { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::Ipv4 { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::Char { cells } => cells_in_rows(cells, rows, |cell| cell.row_idx),
            Self::Geohash { cells, .. } => cells_in_rows(cells, rows, |cell| cell.row_idx),
        }
    }

    /// Whether `encode` takes every value of the column. Of all kinds only a
    /// decimal can be refused: one that cannot be brought to the scale of
    /// its column, which the first value sets, without losing digits, or
    /// that is too large for the width of the column at that scale. A value
    /// is not checked for that when it is added. Bit lengths decide for
    /// nearly every value that the encoder rescales; only one next to the
    /// limit of the width is rescaled here.
    fn decimals_can_be_encoded(&self) -> bool {
        let (cells, scale, width) = match self {
            Self::Decimal {
                cells,
                decimal_scale,
            } => (cells, *decimal_scale, QWP_DECIMAL_MAG_BYTES),
            Self::Decimal64 {
                cells,
                decimal_scale,
            } => (cells, *decimal_scale, 8),
            Self::Decimal128 {
                cells,
                decimal_scale,
            } => (cells, *decimal_scale, 16),
            _ => return true,
        };
        cells
            .iter()
            .filter_map(|cell| cell.value.as_ref())
            .all(|value| {
                if value.scale == scale {
                    // A value of the column's scale is not rescaled. A
                    // narrow one was checked for its width when it was
                    // added, which leaves the range of the widest.
                    return width != QWP_DECIMAL_MAG_BYTES
                        || ensure_signed_decimal256_fits(
                            value.negative && !mag_is_zero(&value.magnitude),
                            &value.magnitude,
                            "QWP decimal value exceeds signed DECIMAL256 range",
                        )
                        .is_ok();
                }
                if let Some(fits) = value.fits_with_scale_by_bit_length(scale, width) {
                    return fits;
                }
                value.wire_bytes_with_scale(scale).is_ok_and(|bytes| {
                    width == QWP_DECIMAL_MAG_BYTES
                        || narrow_decimal_le_fits(&bytes, width).is_some()
                })
            })
    }

    /// For a symbol column, makes `globals` hold the connection id of every
    /// symbol that the rows before `rows.end` use, in the order of the
    /// column's own ids: the symbols it does not hold yet are interned into
    /// `global_dict`. When the blocks of a column come in row order, those
    /// are the symbols that `rows` bring. A block that starts at the first
    /// row starts `globals` anew. Does nothing for a column of another kind.
    fn intern_symbols_up_to(
        &self,
        rows: Range<u32>,
        globals: &mut Vec<u64>,
        global_dict: &mut SymbolGlobalDict,
    ) -> crate::Result<()> {
        let Self::Symbol {
            cells, dict, data, ..
        } = self
        else {
            return Ok(());
        };
        // How many symbols the rows before `row` use: the first cell at or
        // behind `row` knows how many the column held before it. Without
        // such a cell they are all that the column has.
        let symbols_before_row = |row: u32| {
            if cells.last().is_some_and(|last| last.row_idx >= row) {
                let cell = cells.partition_point(|cell| cell.row_idx < row);
                cells[cell].symbols_before as usize
            } else {
                dict.len()
            }
        };
        if rows.start == 0 {
            globals.clear();
        }
        debug_assert_eq!(
            globals.len(),
            symbols_before_row(rows.start),
            "the blocks of a table are encoded in the order of its rows"
        );
        let symbols_end = symbols_before_row(rows.end);
        let Some(brought) = dict.get(globals.len()..symbols_end) else {
            return Ok(());
        };
        globals.reserve(brought.len());
        for entry in brought {
            let bytes = &data[entry.offset as usize..(entry.offset + entry.len) as usize];
            globals.push(global_dict.intern(bytes)?.0);
        }
        Ok(())
    }

    /// Non-null values among the cells in `cell_range`. Only a decimal cell
    /// can hold a null.
    fn non_null_count(&self, cell_range: &Range<usize>) -> usize {
        match self {
            Self::Decimal { cells, .. }
            | Self::Decimal64 { cells, .. }
            | Self::Decimal128 { cells, .. } => cells[cell_range.clone()]
                .iter()
                .filter(|cell| cell.value.is_some())
                .count(),
            _ => cell_range.len(),
        }
    }

    /// An upper bound of the size of the values `encode` writes for
    /// `row_count` rows whose cells are `cell_range`, with the arithmetic of
    /// `estimated_data_len`. A kind that writes every row does not read
    /// `cell_range`. A decimal column counts each cell as a value, also one
    /// that holds a null. A symbol column counts each cell as the widest id
    /// of a connection, and the symbols that the cells bring, which travel
    /// outside the block ([`symbols_brought_bound`]): `symbol_len_prefix` is
    /// the widest length prefix of its symbols, which no other kind reads.
    /// Every kind has a bound, so this is never `None`.
    fn rows_data_bound(
        &self,
        row_count: usize,
        cell_range: &Range<usize>,
        symbol_len_prefix: usize,
    ) -> Option<usize> {
        let cell_count = cell_range.len();
        let bound = match self {
            Self::Bool { .. } => packed_bytes(row_count),
            Self::I8 { .. } => row_count,
            Self::I16 { .. } | Self::Char { .. } => row_count.saturating_mul(2),
            Self::I32 { .. } | Self::F32 { .. } => row_count.saturating_mul(4),
            Self::I64 { .. } | Self::F64 { .. } => row_count.saturating_mul(8),
            Self::TimestampMicros { .. } | Self::TimestampNanos { .. } | Self::Date { .. } => {
                cell_count.saturating_mul(8)
            }
            Self::Ipv4 { .. } => cell_count.saturating_mul(4),
            Self::Uuid { .. } => cell_count.saturating_mul(16),
            Self::String { cells, .. } | Self::Binary { cells, .. } => {
                (cell_count + 1).saturating_mul(4)
                    + slice_cells_data_len(&cells[cell_range.clone()])
            }
            Self::DoubleArray { cells, .. }
            | Self::Long256 { cells, .. }
            | Self::LongArray { cells, .. } => slice_cells_data_len(&cells[cell_range.clone()]),
            Self::Decimal { .. } => 1 + cell_count.saturating_mul(QWP_DECIMAL_MAG_BYTES),
            Self::Decimal64 { .. } => 1 + cell_count.saturating_mul(8),
            Self::Decimal128 { .. } => 1 + cell_count.saturating_mul(16),
            Self::Geohash { precision_bits, .. } => {
                1 + cell_count.saturating_mul(geohash_bytes_per_value(*precision_bits))
            }
            Self::Symbol { cells, dict, .. } => {
                cell_count.saturating_mul(QWP_WS_SYMBOL_ID_MAX_LEN)
                    + symbols_brought_bound(cells, dict, cell_range, symbol_len_prefix)
            }
        };
        Some(bound)
    }

    /// Writes the null bitmap of `rows`. `first_cell` is the first cell at or
    /// past `rows.start`. `WHOLE` is not read: it gives the whole-table
    /// encoder and the row-range encoder each a copy of this loop.
    fn encode_null_bitmap<const WHOLE: bool>(
        &self,
        rows: Range<u32>,
        first_cell: usize,
        out: &mut Vec<u8>,
    ) {
        let mut packed = 0u8;
        let mut bit_idx = 0u8;
        let mut cursor = first_cell;
        for row_idx in rows {
            let present = if let Some(cell_row) = self.row_at_cursor(cursor) {
                if cell_row == row_idx {
                    let is_non_null = !self.value_at_cursor_is_null(cursor);
                    cursor += 1;
                    is_non_null
                } else {
                    false
                }
            } else {
                false
            };
            if !present {
                packed |= 1 << bit_idx;
            }
            bit_idx += 1;
            if bit_idx == 8 {
                out.push(packed);
                packed = 0;
                bit_idx = 0;
            }
        }
        if bit_idx != 0 {
            out.push(packed);
        }
    }

    /// Encodes the values of `rows`. Their cells are `cell_range`, or every
    /// cell when the block is the whole table (`WHOLE`).
    fn encode<const WHOLE: bool>(
        &self,
        rows: Range<u32>,
        cell_range: Range<usize>,
        globals: &[u64],
        out: &mut Vec<u8>,
    ) -> crate::Result<()> {
        match self {
            Self::Bool { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                let mut packed = 0u8;
                let mut bit_idx = 0u8;
                for row_idx in rows {
                    let value = cells.get(cursor).is_some_and(|cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            false
                        }
                    });
                    if value {
                        packed |= 1 << bit_idx;
                    }
                    bit_idx += 1;
                    if bit_idx == 8 {
                        out.push(packed);
                        packed = 0;
                        bit_idx = 0;
                    }
                }
                if bit_idx != 0 {
                    out.push(packed);
                }
                Ok(())
            }
            Self::I8 { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(0i8, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            0
                        }
                    });
                    out.push(value as u8);
                }
                Ok(())
            }
            Self::I16 { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(0i16, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            0
                        }
                    });
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Ok(())
            }
            Self::I32 { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(i32::MIN, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            i32::MIN
                        }
                    });
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Ok(())
            }
            Self::I64 { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(i64::MIN, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            i64::MIN
                        }
                    });
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Ok(())
            }
            Self::F32 { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(f32::NAN, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            f32::NAN
                        }
                    });
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Ok(())
            }
            Self::F64 { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(f64::NAN, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            f64::NAN
                        }
                    });
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Ok(())
            }
            Self::TimestampMicros { cells } | Self::TimestampNanos { cells } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    out.extend_from_slice(&cell.value.to_le_bytes());
                }
                Ok(())
            }
            Self::String { cells, data } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let offsets_start = out.len();
                let offset_count = checked_qwp_usize_add(cells.len(), 1, "string offset count")?;
                let offset_table_len =
                    checked_qwp_usize_mul(offset_count, 4, "string offset table")?;
                let offsets_end =
                    checked_qwp_usize_add(offsets_start, offset_table_len, "string offset table")?;
                out.resize(offsets_end, 0);
                out[offsets_start..offsets_start + 4].copy_from_slice(&0u32.to_le_bytes());
                let mut cumulative: usize = 0;
                for (idx, cell) in cells.iter().enumerate() {
                    let range = cell.offset as usize..(cell.offset + cell.len) as usize;
                    out.extend_from_slice(&data[range]);
                    cumulative = checked_qwp_usize_add(
                        cumulative,
                        cell.len as usize,
                        "string column bytes",
                    )?;
                    let offset_u32 = checked_qwp_u32(cumulative, "string column offset")?;
                    let pos = offsets_start + (idx + 1) * 4;
                    out[pos..pos + 4].copy_from_slice(&offset_u32.to_le_bytes());
                }
                Ok(())
            }
            Self::Symbol { cells, .. } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    let gid = globals.get(cell.local_id as usize).copied().ok_or_else(|| {
                        error::fmt!(
                            InvalidApiCall,
                            "internal QWP/WS encoder error: missing global symbol id for column-local index {}",
                            cell.local_id
                        )
                    })?;
                    write_qwp_varint(out, gid);
                }
                Ok(())
            }
            Self::Decimal {
                cells,
                decimal_scale,
            } => {
                let scale_byte = if *decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                    0
                } else {
                    *decimal_scale
                };
                out.push(scale_byte);
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    if let Some(value) = cell.value {
                        out.extend_from_slice(&value.wire_bytes_with_scale(*decimal_scale)?);
                    }
                }
                Ok(())
            }
            Self::Decimal64 {
                cells,
                decimal_scale,
            } => {
                let scale_byte = if *decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                    0
                } else {
                    *decimal_scale
                };
                out.push(scale_byte);
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    if let Some(value) = cell.value {
                        let bytes = value.wire_bytes_with_scale(*decimal_scale)?;
                        let low = narrow_decimal_le_fits(&bytes, 8)
                            .ok_or_else(|| decimal_fit_error(64))?;
                        out.extend_from_slice(low);
                    }
                }
                Ok(())
            }
            Self::Decimal128 {
                cells,
                decimal_scale,
            } => {
                let scale_byte = if *decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                    0
                } else {
                    *decimal_scale
                };
                out.push(scale_byte);
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    if let Some(value) = cell.value {
                        let bytes = value.wire_bytes_with_scale(*decimal_scale)?;
                        let low = narrow_decimal_le_fits(&bytes, 16)
                            .ok_or_else(|| decimal_fit_error(128))?;
                        out.extend_from_slice(low);
                    }
                }
                Ok(())
            }
            Self::DoubleArray { cells, data } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    let range = cell.offset as usize..(cell.offset + cell.len) as usize;
                    out.extend_from_slice(&data[range]);
                }
                Ok(())
            }
            Self::Uuid { cells } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    out.extend_from_slice(&cell.value.0.to_le_bytes());
                    out.extend_from_slice(&cell.value.1.to_le_bytes());
                }
                Ok(())
            }
            Self::Long256 { cells, data } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    let range = cell.offset as usize..(cell.offset + cell.len) as usize;
                    out.extend_from_slice(&data[range]);
                }
                Ok(())
            }
            Self::Ipv4 { cells } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    out.extend_from_slice(&cell.value.to_le_bytes());
                }
                Ok(())
            }
            Self::Date { cells } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    out.extend_from_slice(&cell.value.to_le_bytes());
                }
                Ok(())
            }
            Self::Char { cells } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let mut cursor = 0usize;
                for row_idx in rows {
                    let value = cells.get(cursor).map_or(0u16, |cell| {
                        if cell.row_idx == row_idx {
                            cursor += 1;
                            cell.value
                        } else {
                            0
                        }
                    });
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Ok(())
            }
            Self::Binary { cells, data } => {
                let cells = block_cells::<WHOLE, _>(cells, &cell_range);
                let offsets_start = out.len();
                let offset_count = checked_qwp_usize_add(cells.len(), 1, "binary offset count")?;
                let offset_table_len =
                    checked_qwp_usize_mul(offset_count, 4, "binary offset table")?;
                let offsets_end =
                    checked_qwp_usize_add(offsets_start, offset_table_len, "binary offset table")?;
                out.resize(offsets_end, 0);
                out[offsets_start..offsets_start + 4].copy_from_slice(&0u32.to_le_bytes());
                let mut cumulative: usize = 0;
                for (idx, cell) in cells.iter().enumerate() {
                    let range = cell.offset as usize..(cell.offset + cell.len) as usize;
                    out.extend_from_slice(&data[range]);
                    cumulative = checked_qwp_usize_add(
                        cumulative,
                        cell.len as usize,
                        "binary column bytes",
                    )?;
                    let offset_u32 = checked_qwp_u32(cumulative, "binary column offset")?;
                    let pos = offsets_start + (idx + 1) * 4;
                    out[pos..pos + 4].copy_from_slice(&offset_u32.to_le_bytes());
                }
                Ok(())
            }
            Self::Geohash {
                cells,
                precision_bits,
                ..
            } => {
                write_qwp_varint(out, *precision_bits as u64);
                let bytes_per_value = geohash_bytes_per_value(*precision_bits);
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    let le = cell.value.to_le_bytes();
                    out.extend_from_slice(&le[..bytes_per_value]);
                }
                Ok(())
            }
            Self::LongArray { cells, data } => {
                for cell in block_cells::<WHOLE, _>(cells, &cell_range) {
                    let range = cell.offset as usize..(cell.offset + cell.len) as usize;
                    out.extend_from_slice(&data[range]);
                }
                Ok(())
            }
        }
    }

    // The null-bitmap loop calls this once per row and is compiled twice;
    // with two callers the compiler no longer inlines it by itself.
    #[inline(always)]
    fn row_at_cursor(&self, cursor: usize) -> Option<u32> {
        match self {
            Self::Bool { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::I8 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::I16 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::I32 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::I64 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::F32 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::F64 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::TimestampMicros { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::TimestampNanos { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::String { cells, .. } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Symbol { cells, .. } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Decimal { cells, .. }
            | Self::Decimal64 { cells, .. }
            | Self::Decimal128 { cells, .. } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::DoubleArray { cells, .. } | Self::Long256 { cells, .. } => {
                cells.get(cursor).map(|cell| cell.row_idx)
            }
            Self::Uuid { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Ipv4 { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Date { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Char { cells } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Binary { cells, .. } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::Geohash { cells, .. } => cells.get(cursor).map(|cell| cell.row_idx),
            Self::LongArray { cells, .. } => cells.get(cursor).map(|cell| cell.row_idx),
        }
    }

    fn value_at_cursor_is_null(&self, cursor: usize) -> bool {
        match self {
            Self::Decimal { cells, .. }
            | Self::Decimal64 { cells, .. }
            | Self::Decimal128 { cells, .. } => {
                cells.get(cursor).is_some_and(|cell| cell.value.is_none())
            }
            _ => false,
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
fn lowercase_name_bytes(name: &[u8], is_ascii: bool) -> Vec<u8> {
    if is_ascii {
        return name.iter().map(|b| b.to_ascii_lowercase()).collect();
    }
    match std::str::from_utf8(name) {
        Ok(s) => s.to_lowercase().into_bytes(),
        Err(_) => name.iter().map(|b| b.to_ascii_lowercase()).collect(),
    }
}

#[cfg(feature = "_sender-qwp-ws")]
#[inline(always)]
fn packed_name(name: &[u8]) -> u64 {
    if name.len() > 8 {
        return 0;
    }
    let mut packed = 0u64;
    for (index, byte) in name.iter().enumerate() {
        packed |= u64::from(*byte) << (index * 8);
    }
    packed
}

#[cfg(feature = "_sender-qwp-ws")]
#[inline(always)]
fn packed_lower_ascii_name(name: &[u8]) -> u64 {
    if name.len() > 8 {
        return 0;
    }
    let mut packed = 0u64;
    for (index, byte) in name.iter().enumerate() {
        packed |= u64::from(byte.to_ascii_lowercase()) << (index * 8);
    }
    packed
}

#[cfg(feature = "_sender-qwp-ws")]
#[inline(always)]
fn names_equal_packed(left: &[u8], packed_left: u64, right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    if right.len() <= 8 {
        return packed_left == packed_name(right);
    }
    left == right
}

#[cfg(feature = "_sender-qwp-ws")]
#[inline(always)]
fn names_equal_lower_ascii(left_lower: &[u8], packed_left_lower: u64, right: &[u8]) -> bool {
    if left_lower.len() != right.len() {
        return false;
    }
    if right.len() <= 8 {
        return packed_left_lower == packed_lower_ascii_name(right);
    }
    left_lower
        .iter()
        .zip(right)
        .all(|(&left, &right)| left == right.to_ascii_lowercase())
}

#[cfg(feature = "_sender-qwp-ws")]
fn column_lookup_key(name: &[u8]) -> crate::Result<Box<[u8]>> {
    Ok(lowercase_name_bytes(name, name.is_ascii()).into_boxed_slice())
}

#[cfg(feature = "_sender-qwp-ws")]
fn batched_type_change_error_ws(entry_name: &[u8]) -> crate::Error {
    if entry_name.is_empty() {
        error::fmt!(
            InvalidApiCall,
            "QWP/WebSocket designated timestamp changes type within a batched table"
        )
    } else {
        error::fmt!(
            InvalidApiCall,
            "QWP/WebSocket column {:?} changes type within a batched table",
            std::str::from_utf8(entry_name).unwrap_or("<invalid>")
        )
    }
}

#[cfg(feature = "_sender-qwp-ws")]
fn type_mismatch_error_ws(entry_name: &[u8]) -> crate::Error {
    batched_type_change_error_ws(entry_name)
}

// --- WebSocket (delta-symbol-dict) encoder ---

#[cfg(feature = "_sender-qwp-ws")]
const QWP_FLAG_DELTA_SYMBOL_DICT: u8 = 0x08;
#[cfg(feature = "_sender-qwp-ws")]
const QWP_FLAG_DEFER_COMMIT: u8 = 0x01;

/// Connection-scoped global symbol dictionary used by the QWP/WebSocket
/// transport's delta-symbol-dict mode.
///
/// The dictionary is owned by the sender and lives for the duration of the
/// WebSocket connection. New symbols added during a flush are recorded in the
/// per-message delta section so the server can rebuild the same global
/// dictionary.
///
/// A reconnect does **not** reset either side. This dictionary belongs to the
/// sender, not to the socket, and nothing on the reconnect path clears it:
/// `finish_reconnect_success` instead arms the catch-up that re-registers the
/// whole of it on the fresh server (from the I/O thread's `SentDictMirror`, see
/// `super::super::sender::qwp_ws_sfa_catchup`), and in dense mode every frame
/// re-ships the dictionary anyway. Only discarding the owning connection resets
/// it.
///
/// Capped at [`MAX_CONN_SYMBOL_DICT_SIZE`] to mirror the server's
/// connection-scoped dictionary ceiling and the Java reference client.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug)]
pub(crate) struct SymbolGlobalDict {
    map: QwpWsSymbolHashMap<u64>,
    entries: Vec<std::sync::Arc<[u8]>>,
    next_id: u64,
    cap: usize,
    /// Running total of the UTF-8 bytes held across every entry, so
    /// [`intern`](Self::intern) can enforce the connection heap cap in O(1)
    /// instead of summing `entries` on each call. Advanced in lockstep with
    /// `entries`/`next_id`, snapshotted by [`mark`](Self::mark), and restored by
    /// [`rollback`](Self::rollback).
    heap_bytes: usize,
    /// Aggregate heap-byte ceiling, defaulting to
    /// [`MAX_CONN_SYMBOL_DICT_HEAP_BYTES`]; a field (like `cap`) so tests can
    /// shrink it without interning 256 MiB.
    heap_cap: usize,
    #[cfg(feature = "arrow-ingress")]
    arrow_dict_memo: Vec<ArrowDictSlotMemo>,
}

/// Memoised `local dict slot -> global id` table for one Arrow dictionary
/// (categorical) values array. Keyed by the array's buffer pointers+lengths:
/// every batch sliced from the same chunk shares those buffers, so the costly
/// per-string `intern` runs once per chunk instead of once per batch. The
/// buffer pointers are a sufficient key because arrow's typed `to_data()`
/// bakes any logical array offset into the buffer pointer (a different-offset
/// window yields a different pointer, never the same pointer with a different
/// `offset()`), so two distinct windows can never collide on this key. The
/// stored ids are only valid against the current dict contents, so
/// [`SymbolGlobalDict::rollback`] drops the whole memo.
#[cfg(feature = "arrow-ingress")]
#[derive(Debug)]
struct ArrowDictSlotMemo {
    identity: Vec<(usize, usize)>,
    /// Pins the values buffers so their addresses (the `identity` key) cannot be
    /// freed and reused by a different dictionary between flushes (ABA).
    _pin: arrow::array::ArrayData,
    slot_to_gid: Vec<u64>,
}

#[cfg(feature = "_sender-qwp-ws")]
impl Default for SymbolGlobalDict {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-connection cap on the QWP/WS global symbol dictionary a sender ships to
/// the server. Matches the server's ingress dictionary ceiling
/// (`MAX_SYMBOL_DICTIONARY_SIZE`, `2_000_000`); the Java reference client is being
/// aligned to the same value in its own change. So the client refuses a symbol
/// the server would reject the delta for, rather than only discovering it on the
/// wire. When the cap is reached [`intern`](SymbolGlobalDict::intern) returns
/// [`SymbolDictFull`](crate::ErrorCode::SymbolDictFull) -- a distinct code so a
/// caller can recognise a full dictionary without matching on the message text.
///
/// Reconnecting does NOT clear it, so it is not the remedy: the dictionary
/// outlives the socket and a reconnect re-registers the whole of it on the fresh
/// server (see the note on [`SymbolGlobalDict`]). Only discarding the connection
/// that owns it resets it -- which a full dictionary now does automatically on
/// return, so a pooled sender is dropped rather than recycled and the next borrow
/// gets a fresh one. What each API requires (and how to keep frames flushed
/// earlier from being lost) is documented on
/// [`SymbolDictFull`](crate::ErrorCode::SymbolDictFull). (The egress/query-result
/// reader has its own, independent ceiling; see `egress/symbol_dict.rs`.)
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const MAX_CONN_SYMBOL_DICT_SIZE: usize = 2_000_000;

/// Bytes the QWP/WS size hint charges for each connection-wide symbol id a
/// frame carries: every symbol cell, and the delta dictionary's start id.
/// The buffer cannot see those ids until the flush interns its symbols, so
/// it charges the widest varint an id can take. Ids stay below
/// [`MAX_CONN_SYMBOL_DICT_SIZE`] and the start id reaches it at most, which
/// keeps the hint at or above the encoded frame.
#[cfg(feature = "_sender-qwp-ws")]
const QWP_WS_SYMBOL_ID_MAX_LEN: usize = qwp_varint_size(MAX_CONN_SYMBOL_DICT_SIZE as u64);

/// Per-connection cap on the cumulative UTF-8 heap (in bytes) the QWP/WS global
/// symbol dictionary holds. Matches `MAX_CONN_DICT_HEAP_BYTES` in the egress
/// reader (`egress/symbol_dict.rs`) and the Java reference client. The entry
/// count ([`MAX_CONN_SYMBOL_DICT_SIZE`]) and per-entry length
/// ([`MAX_PERSISTED_SYMBOL_ENTRY_LEN`]) caps do NOT bound the aggregate heap
/// (2M entries * 1 MiB ~= 2 TiB), so without this cap a high-cardinality /
/// large-symbol connection could (a) build a dictionary the server rejects with
/// no ingestion-side error, and (b) grow the persisted side-file past
/// `MAX_FILE_LEN` (~2 GiB), which recovery then discards as over-cap -- stranding
/// the slot's queued delta frames at the torn-dict guard. Enforcing the same
/// 256 MiB bound the reader/server use keeps writer and reader in lockstep and a
/// legitimate side-file well under `MAX_FILE_LEN`.
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const MAX_CONN_SYMBOL_DICT_HEAP_BYTES: usize = 256 * 1024 * 1024;

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct SymbolGlobalDictMark {
    entries_len: usize,
    next_id: u64,
    heap_bytes: usize,
}

#[cfg(all(test, feature = "_sender-qwp-ws"))]
thread_local! {
    /// Entry cap applied to every [`SymbolGlobalDict::new`] on this thread; see
    /// [`TestDictCapGuard`].
    static TEST_DICT_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Test-only: shrink the connection dictionary's entry cap for every
/// [`SymbolGlobalDict`] constructed on this thread while the guard lives.
///
/// [`with_cap`](SymbolGlobalDict::with_cap) can only reach a dictionary a test
/// builds itself, so it cannot exercise the cap through a real `Sender` --
/// every production path builds its dictionary internally via
/// [`new`](SymbolGlobalDict::new), and reaching the real cap would mean
/// interning a million symbols. That left every promise the `SymbolDictFull`
/// docs make about the *flush* path (nothing reaches the wire, the buffer and
/// side-file roll back, already-interned symbols keep flushing, a pool return
/// recycles the dictionary) untestable, and so untested.
///
/// Thread-local rather than global precisely because the test harness runs
/// tests in parallel: all three production constructors
/// (`DirectSenderCore::from_builder`, `Db::pick_replacement_sender`,
/// `column_sender::sender`'s store-and-forward foreground) run on the borrowing
/// thread, so the override reaches them without leaking into a concurrent test
/// that happens to build a sender at the same moment. Restores the previous
/// value on drop, so guards nest.
#[cfg(all(test, feature = "_sender-qwp-ws"))]
pub(crate) struct TestDictCapGuard(Option<usize>);

#[cfg(all(test, feature = "_sender-qwp-ws"))]
impl TestDictCapGuard {
    pub(crate) fn new(cap: usize) -> Self {
        Self(TEST_DICT_CAP.with(|c| c.replace(Some(cap))))
    }
}

#[cfg(all(test, feature = "_sender-qwp-ws"))]
impl Drop for TestDictCapGuard {
    fn drop(&mut self) {
        TEST_DICT_CAP.with(|c| c.set(self.0));
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl SymbolGlobalDict {
    pub(crate) fn new() -> Self {
        #[allow(unused_mut)]
        let mut dict = Self {
            map: QwpWsSymbolHashMap::default(),
            entries: Vec::new(),
            next_id: 0,
            cap: MAX_CONN_SYMBOL_DICT_SIZE,
            heap_bytes: 0,
            heap_cap: MAX_CONN_SYMBOL_DICT_HEAP_BYTES,
            #[cfg(feature = "arrow-ingress")]
            arrow_dict_memo: Vec::new(),
        };
        // Test-only: let a guard on this thread shrink the cap so the flush-path
        // rejection can be driven through a real sender. No effect in any
        // non-test build -- the whole hook compiles out.
        #[cfg(test)]
        if let Some(cap) = TEST_DICT_CAP.with(|c| c.get()) {
            dict.cap = cap;
        }
        dict
    }

    /// Same as [`new`](Self::new) but with a smaller entry cap so the
    /// cap-rejection path can be exercised without interning millions of
    /// symbols.
    #[cfg(test)]
    pub(crate) fn with_cap(cap: usize) -> Self {
        Self { cap, ..Self::new() }
    }

    /// Same as [`new`](Self::new) but with a smaller heap-byte cap so the
    /// heap-cap-rejection path can be exercised without interning 256 MiB of
    /// symbols.
    #[cfg(test)]
    pub(crate) fn with_heap_cap(heap_cap: usize) -> Self {
        Self {
            heap_cap,
            ..Self::new()
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> u64 {
        self.next_id
    }

    /// Number of global ids assigned so far. The column-sender encoder
    /// uses this as the `delta_start` field of the delta-symbol-dict
    /// prefix.
    pub(crate) fn next_id(&self) -> u64 {
        self.next_id
    }

    /// At least what the symbols of the dictionary take in a frame, each
    /// with its length prefix: no symbol is longer than all of them together.
    pub(crate) fn max_encoded_len(&self) -> usize {
        self.heap_bytes + self.entries.len() * qwp_varint_size(self.heap_bytes as u64)
    }

    pub(crate) fn mark(&self) -> SymbolGlobalDictMark {
        SymbolGlobalDictMark {
            entries_len: self.entries.len(),
            next_id: self.next_id,
            heap_bytes: self.heap_bytes,
        }
    }

    pub(crate) fn rollback(&mut self, mark: SymbolGlobalDictMark) {
        for entry in self.entries.drain(mark.entries_len..) {
            self.map.remove(entry.as_ref());
        }
        self.next_id = mark.next_id;
        self.heap_bytes = mark.heap_bytes;
        #[cfg(feature = "arrow-ingress")]
        self.arrow_dict_memo.clear();
    }

    /// Borrow out the memoised `slot -> global id` table for an Arrow
    /// dictionary values array with the given buffer `identity` and length.
    /// An identity or length not seen since the last [`rollback`](Self::rollback)
    /// yields a fresh `u64::MAX`-filled table. The caller fills any `u64::MAX`
    /// slot via [`intern`](Self::intern) and must hand the table back with
    /// [`restore_arrow_dict_memo`](Self::restore_arrow_dict_memo).
    /// Fallibly (re)size a `slot -> global id` table to `dict_len`, filled with the
    /// `u64::MAX` "unmapped" sentinel. `dict_len` is the caller-supplied Arrow
    /// dictionary length, unbounded at this point (unlike the row path's
    /// `chunk::push_symbol`), so the allocation must surface an error rather than
    /// abort the FFI crate (`panic = "abort"`) on an infallible OOM.
    #[cfg(feature = "arrow-ingress")]
    fn try_resize_gid_table(table: &mut Vec<u64>, dict_len: usize) -> crate::Result<()> {
        table.clear();
        table.try_reserve(dict_len).map_err(|_| {
            crate::error::fmt!(
                InvalidApiCall,
                "Arrow symbol dictionary too large to encode ({dict_len} entries)"
            )
        })?;
        table.resize(dict_len, u64::MAX);
        Ok(())
    }

    #[cfg(feature = "arrow-ingress")]
    pub(crate) fn take_arrow_dict_memo(
        &mut self,
        identity: &[(usize, usize)],
        values_data: &arrow::array::ArrayData,
        dict_len: usize,
    ) -> crate::Result<(usize, Vec<u64>)> {
        const MEMO_CAP: usize = 32;
        if let Some(idx) = self
            .arrow_dict_memo
            .iter()
            .position(|m| m.identity == identity)
        {
            let mut slot_to_gid = std::mem::take(&mut self.arrow_dict_memo[idx].slot_to_gid);
            if slot_to_gid.len() != dict_len {
                Self::try_resize_gid_table(&mut slot_to_gid, dict_len)?;
            }
            return Ok((idx, slot_to_gid));
        }
        if self.arrow_dict_memo.len() >= MEMO_CAP {
            self.arrow_dict_memo.clear();
        }
        let mut slot_to_gid = Vec::new();
        Self::try_resize_gid_table(&mut slot_to_gid, dict_len)?;
        self.arrow_dict_memo.push(ArrowDictSlotMemo {
            identity: identity.to_vec(),
            _pin: values_data.clone(),
            slot_to_gid: Vec::new(),
        });
        Ok((self.arrow_dict_memo.len() - 1, slot_to_gid))
    }

    #[cfg(feature = "arrow-ingress")]
    pub(crate) fn restore_arrow_dict_memo(&mut self, idx: usize, slot_to_gid: Vec<u64>) {
        if let Some(memo) = self.arrow_dict_memo.get_mut(idx) {
            memo.slot_to_gid = slot_to_gid;
        }
    }

    pub(crate) fn entry(&self, id: u64) -> Option<&[u8]> {
        let index = usize::try_from(id).ok()?;
        self.entries.get(index).map(|a| a.as_ref())
    }

    pub(crate) fn entries_from(&self, from_id: u64) -> Option<impl Iterator<Item = &[u8]>> {
        let index = usize::try_from(from_id).ok()?;
        Some(
            self.entries
                .get(index..)?
                .iter()
                .map(|entry| entry.as_ref()),
        )
    }

    /// Returns `(global_id, is_new)`. Errors with `InvalidApiCall` if the symbol
    /// exceeds [`MAX_PERSISTED_SYMBOL_ENTRY_LEN`], and with
    /// [`SymbolDictFull`](crate::ErrorCode::SymbolDictFull) if interning it would
    /// push the dictionary past its entry-count cap
    /// ([`MAX_CONN_SYMBOL_DICT_SIZE`]) or its cumulative heap cap
    /// ([`MAX_CONN_SYMBOL_DICT_HEAP_BYTES`]) -- a distinct code so callers can
    /// recognise a full dictionary (retire the connection) without matching on
    /// the message text.
    pub(crate) fn intern(&mut self, bytes: &[u8]) -> crate::Result<(u64, bool)> {
        // A symbol larger than the persisted side-file's per-entry cap would be
        // interned, used in a frame and ACKed, then rejected as torn by the
        // side-file reader on recovery (`open_existing` and `SymbolGlobalDict::seed`
        // both cap entries at MAX_PERSISTED_SYMBOL_ENTRY_LEN), leaving a dependent
        // queued frame unreplayable. Enforce the reader's bound here, at the single
        // ingestion choke point, so an oversized symbol never gets an id or is
        // written ahead -- writer and reader stay in lockstep.
        if bytes.len() as u64 > MAX_PERSISTED_SYMBOL_ENTRY_LEN {
            return Err(crate::error::fmt!(
                InvalidApiCall,
                "QWP/WS symbol value is {} bytes, exceeding the {}-byte per-symbol \
                 maximum",
                bytes.len(),
                MAX_PERSISTED_SYMBOL_ENTRY_LEN
            ));
        }
        if let Some(&id) = self.map.get(bytes) {
            return Ok((id, false));
        }
        if self.entries.len() >= self.cap {
            return Err(crate::error::fmt!(
                SymbolDictFull,
                "QWP/WS connection-scoped symbol dictionary reached its \
                 {}-entry cap; retire this connection and continue on a fresh \
                 one (returning it to a pool recycles its dictionary)",
                self.cap
            ));
        }
        // Aggregate heap cap: the entry-count and per-entry caps above do NOT
        // bound the total bytes (2M entries * 1 MiB ~= 2 TiB). Enforce the same
        // 256 MiB connection heap the egress reader / Java client use -- the
        // server bounds its ingress dictionary by entry count alone, so this one
        // is client-side -- at this single ingestion choke point, so an oversized
        // *aggregate* never gets an id or is written ahead. Otherwise the
        // persisted side-file could grow past `MAX_FILE_LEN` and be discarded on
        // recovery, stranding queued frames. `checked_add` is defensive: `bytes.len()` is already
        // <= 1 MiB and `heap_bytes` <= the cap, so it cannot actually overflow.
        let new_heap = self
            .heap_bytes
            .checked_add(bytes.len())
            .filter(|&h| h <= self.heap_cap)
            .ok_or_else(|| {
                crate::error::fmt!(
                    SymbolDictFull,
                    "QWP/WS connection-scoped symbol dictionary reached its \
                     {}-byte heap cap; retire this connection and continue on a \
                     fresh one (returning it to a pool recycles its dictionary)",
                    self.heap_cap
                )
            })?;
        self.entries
            .try_reserve(1)
            .map_err(|_| crate::error::fmt!(InvalidApiCall, "symbol dict allocation failed"))?;
        self.map
            .try_reserve(1)
            .map_err(|_| crate::error::fmt!(InvalidApiCall, "symbol dict allocation failed"))?;
        let owned: std::sync::Arc<[u8]> = std::sync::Arc::from(bytes);
        let id = self.next_id;
        self.entries.push(std::sync::Arc::clone(&owned));
        self.map.insert(owned, id);
        self.next_id += 1;
        self.heap_bytes = new_heap;
        Ok((id, true))
    }

    /// Seeds the dictionary from a recovered persisted side-file's entry region
    /// (`[len varint][utf8]...` in ascending id order, `count` entries), interning
    /// each so the recovered ids (`0..count`) match the stored frames' references.
    /// Called once at connection setup on file-mode recovery / orphan-drain, on a
    /// fresh (empty) dictionary.
    ///
    /// # Failure modes
    ///
    /// A malformed region fails [`StoreResendRequired`](crate::ErrorCode::StoreResendRequired)
    /// (truncated / over-long varint, over-cap entry length, buffer overrun,
    /// duplicate entry). Because it re-interns through [`intern`](Self::intern),
    /// it can ALSO fail [`SymbolDictFull`](crate::ErrorCode::SymbolDictFull) on a
    /// region that is perfectly well-formed but holds more entries (or more
    /// bytes) than this connection's caps: the side-file was written by a client
    /// whose cap was higher, or it sits exactly on the boundary. Either way the
    /// dictionary is left PARTIALLY seeded -- entries before the failure keep
    /// their ids -- so a caller must never continue with it.
    ///
    /// # Why the two recovery callers diverge on that failure
    ///
    /// Deliberate, and it turns on one question: *is there a producer that will
    /// mint new ids?*
    ///
    /// Foreground recovery (`qwp_ws::connect_qwp_ws` /
    /// `connect_sfa_background` / the manual handler, and
    /// `PooledSenderCore::new_store_and_forward`) `?`-propagates it and fails
    /// construction. It has a producer, and a half-seeded (or empty) dictionary
    /// would hand the next interned symbol an id the stored frames already use.
    /// Degrading to dense instead would not even contain that: the driver's
    /// catch-up mirror is armed off the same flag, so the slot's
    /// `delta_start == 0` frame would replay and COMMIT before the guard rejected
    /// the one behind it, turning a clean nothing-has-connected-yet failure into
    /// `StoreResendRequired` on top of a committed prefix -- which a compliant
    /// resend duplicates. Failing here happens before the runner is spawned, so
    /// the slot is left untouched on disk for a client that can hold it.
    ///
    /// The orphan drainer (`qwp_ws_orphan::open_inner`) logs, discards the
    /// rejected entries, and arms the catch-up mirror **empty** -- it does NOT
    /// degrade to dense. It is replay-only: no producer, no write-ahead, and the
    /// side-file handle is dropped outright, so there is no id to collide with
    /// and nothing a partial seed could corrupt.
    ///
    /// Arming empty is the strictest guard state, not a slackened one: the hazard
    /// the validation exists for is an *inflated* count, and count 0 admits only a
    /// `delta_start == 0` frame. `SentDictMirror::accumulate` then folds that
    /// frame's own delta section in, and the frames behind it resolve against what
    /// their predecessors registered -- so the drain bootstraps from the stored
    /// frames and needs nothing from the rejected side-file.
    ///
    /// Dense would cost the slot outright. It leaves the mirror *disabled*, so the
    /// `delta_start == 0` frame replays and COMMITS, the frame behind it is
    /// terminally rejected, and `StoreResendRequired` is classified proven-local
    /// unrecoverable (`terminal_error_is_proven_local_unrecoverable`) -- the drain
    /// writes `.failed` and every later scan skips the slot until an operator
    /// clears the sentinel. Recoverable frames abandoned over a side-file this
    /// client merely could not hold.
    ///
    /// See `symbol_dict_seed_fills_to_the_cap_and_rejects_the_entry_past_it` for
    /// the boundary, and the two paired tests named in those call sites.
    pub(crate) fn seed(&mut self, entries: &[u8], count: u32) -> crate::Result<()> {
        let mut pos = 0usize;
        for i in 0..count {
            // Shared LEB128 decoder (with the >=10-byte-overflow guard) so this
            // reader cannot silently diverge from the store-and-forward side-file /
            // catch-up readers; see `decode_qwp_varint`.
            let (len, after_len) = decode_qwp_varint(entries, pos).ok_or_else(|| {
                crate::error::fmt!(
                    StoreResendRequired,
                    "corrupt persisted symbol dictionary: length varint truncated or too long"
                )
            })?;
            // Cap the entry length exactly as the persisted side-file reader does
            // (`qwp_ws_sfa_symbol_dict::open_existing`): a longer length is corrupt.
            if len > MAX_PERSISTED_SYMBOL_ENTRY_LEN {
                return Err(crate::error::fmt!(
                    StoreResendRequired,
                    "corrupt persisted symbol dictionary: entry length {} exceeds the maximum",
                    len
                ));
            }
            // `checked_add` so a hostile/torn length cannot wrap past the bound
            // check into a reversed slice (a panic -> process abort under FFI).
            let end = match after_len.checked_add(len as usize) {
                Some(end) if end <= entries.len() => end,
                _ => {
                    return Err(crate::error::fmt!(
                        StoreResendRequired,
                        "corrupt persisted symbol dictionary: entry overruns buffer"
                    ));
                }
            };
            let (_, is_new) = self.intern(&entries[after_len..end])?;
            // A well-formed persisted dictionary holds strictly unique symbols in
            // ascending id order -- the producer interns each once before writing
            // it ahead -- so every recovered entry must intern to a *fresh* id. A
            // duplicate means the region is corrupt, most commonly a host/power
            // crash that left the append-only file zero-extended so its tail
            // parses as a run of empty ([len=0]) entries. Silently deduping it
            // would leave this producer dictionary shorter than the driver's
            // catch-up mirror (which takes `count` verbatim), desyncing the two so
            // a later delta frame resolves ids to the wrong symbols on the server.
            // Fail loud instead -- the slot's data is resent, not corrupted.
            if !is_new {
                return Err(crate::error::fmt!(
                    StoreResendRequired,
                    "corrupt persisted symbol dictionary: duplicate entry at index \
                     {} (a torn or zero-extended tail); the affected data must be \
                     resent",
                    i
                ));
            }
            pos = end;
        }
        Ok(())
    }
}

/// Reusable scratch buffers for encoding a single QWP/WebSocket message.
#[cfg(feature = "_sender-qwp-ws")]
#[derive(Default)]
pub(crate) struct QwpWsEncodeScratch {
    /// Test-only retained output for the convenience encoders in this module.
    /// Production publishers own their payload separately and pass it into the
    /// encoder, so the pooled path never allocates or copies through scratch.
    #[cfg(test)]
    pub(crate) message: Vec<u8>,
    /// Per-segment, per-column-local-index mapping to global symbol IDs.
    /// Populated during the pre-pass of `encode_ws_message` and consumed by
    /// the symbol-column writer.
    per_segment_symbol_globals: Vec<Vec<Vec<u64>>>,
    /// Reusable buffer holding the on-the-wire bytes of one table's column
    /// definitions: `(varint name_len, name, type_code)*`, spliced inline into
    /// the message right after `col_count` (avoiding a second pass over the
    /// columns).
    #[cfg(test)]
    schema_signature: Vec<u8>,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsEncodeScratch {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(test)]
            message: Vec::with_capacity(16 * 1024),
            per_segment_symbol_globals: Vec::new(),
            #[cfg(test)]
            schema_signature: Vec::new(),
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpBuffer {
    /// Encode all currently-buffered table blocks into a single QWP/WebSocket
    /// message using delta-symbol-dict mode (FLAG_DELTA_SYMBOL_DICT).
    ///
    /// New symbols discovered while encoding are added to `global_dict` and
    /// recorded in the message's delta section so the server can mirror the
    /// dictionary state. The encoded payload lands in `scratch.message`.
    #[cfg(test)]
    pub(crate) fn encode_ws_message(
        &self,
        scratch: &mut QwpWsEncodeScratch,
        global_dict: &mut SymbolGlobalDict,
        version: u8,
    ) -> crate::Result<()> {
        if self.pending.table.is_some() {
            return Err(error::fmt!(
                InvalidApiCall,
                "Cannot flush with an incomplete row. \
                 Call `at` or `at_now` to complete the pending row."
            ));
        }

        let out = &mut scratch.message;
        out.clear();

        // Header placeholder (filled at the end).
        let header_start = out.len();
        out.extend_from_slice(&[0u8; QWP_MESSAGE_HEADER_SIZE]);
        let payload_start = out.len();

        // ---- Pass 1: build per-segment symbol-id mapping & collect new entries ----
        scratch.per_segment_symbol_globals.clear();
        scratch
            .per_segment_symbol_globals
            .reserve(self.segments.len());
        let delta_start = global_dict.len();
        // Collect new symbol byte ranges (referencing self.value_bytes) in the
        // order they receive global IDs.
        let mut new_symbol_ranges: Vec<std::ops::Range<usize>> = Vec::new();

        for (seg_idx, _) in self.segments.iter().enumerate() {
            let planner = self.size_hint.segment_planner(seg_idx)?;
            let mut per_col: Vec<Vec<u64>> = Vec::with_capacity(planner.columns.len());
            for col in &planner.columns {
                let mut globals_for_col: Vec<u64> = Vec::new();
                if matches!(col.kind, ColumnKind::Symbol) {
                    globals_for_col.reserve(col.dict_count as usize);
                    let mut cursor = col.dict_head;
                    while cursor != CELL_END {
                        let entry = &planner.symbol_dict[cursor as usize];
                        let range = entry.value.0.as_range();
                        let bytes = &self.value_bytes[range.clone()];
                        let (gid, is_new) = global_dict.intern(bytes)?;
                        globals_for_col.push(gid);
                        if is_new {
                            new_symbol_ranges.push(range);
                        }
                        cursor = entry.next;
                    }
                }
                per_col.push(globals_for_col);
            }
            scratch.per_segment_symbol_globals.push(per_col);
        }

        // ---- Delta dictionary section ----
        write_qwp_varint(out, delta_start);
        write_qwp_varint(out, new_symbol_ranges.len() as u64);
        for range in &new_symbol_ranges {
            let bytes = &self.value_bytes[range.clone()];
            write_qwp_bytes(out, bytes);
        }

        // ---- Table blocks ----
        let table_count: u16 = checked_qwp_u16(self.segments.len(), "WS message table count")?;
        for (seg_idx, segment) in self.segments.iter().enumerate() {
            let planner = self.size_hint.segment_planner(seg_idx)?;
            let table_name = &self.name_bytes[segment.table.0.as_range()];
            let row_count = planner.row_count;

            // Table header
            write_qwp_bytes(out, table_name);
            write_qwp_varint(out, row_count as u64);
            write_qwp_varint(out, planner.columns.len() as u64);

            // Columns always travel inline: name + wire-type per column, right
            // after col_count. No schema-mode byte, no schema id.
            scratch.schema_signature.clear();
            for col in &planner.columns {
                write_qwp_bytes(
                    &mut scratch.schema_signature,
                    &self.name_bytes[col.name.0.as_range()],
                );
                scratch
                    .schema_signature
                    .push(wire_type_byte(col.kind, col.uses_null_bitmap(row_count)));
            }
            out.extend_from_slice(&scratch.schema_signature);

            // Column payloads
            for (col_idx, col) in planner.columns.iter().enumerate() {
                if matches!(col.kind, ColumnKind::Symbol) {
                    let globals = &scratch.per_segment_symbol_globals[seg_idx][col_idx];
                    encode_symbol_column_delta_dict(col, row_count, &planner.cells, globals, out)?;
                } else {
                    encode_column_from_cells(
                        col,
                        row_count,
                        &planner.cells,
                        &planner.symbol_dict,
                        &self.value_bytes,
                        out,
                    )?;
                }
            }
        }

        // Fill header
        let header = QwpMessageHeader {
            magic: *b"QWP1",
            version,
            flags: QWP_FLAG_DELTA_SYMBOL_DICT,
            table_count,
            payload_len: checked_qwp_u32(out.len() - payload_start, "WS message payload length")?,
        };
        header.write_to(&mut out[header_start..header_start + QWP_MESSAGE_HEADER_SIZE]);

        Ok(())
    }

    /// Encode all currently-buffered table blocks into one self-sufficient
    /// QWP/WebSocket message for replayable Store-and-Forward storage.
    ///
    /// This is the Java-style v1 replay shape: every frame carries the dense
    /// global symbol dictionary prefix from id 0 through the highest symbol id
    /// referenced by this frame, and every table block carries its full schema.
    #[cfg(test)]
    pub(crate) fn encode_ws_replay_message(
        &self,
        scratch: &mut QwpWsEncodeScratch,
        global_dict: &mut SymbolGlobalDict,
        version: u8,
    ) -> crate::Result<()> {
        if self.pending.table.is_some() {
            return Err(error::fmt!(
                InvalidApiCall,
                "Cannot flush with an incomplete row. \
                 Call `at` or `at_now` to complete the pending row."
            ));
        }

        let out = &mut scratch.message;
        out.clear();

        // Header placeholder (filled at the end).
        let header_start = out.len();
        out.extend_from_slice(&[0u8; QWP_MESSAGE_HEADER_SIZE]);
        let payload_start = out.len();

        // ---- Pass 1: map frame-local symbol ids to connection-global ids ----
        while scratch.per_segment_symbol_globals.len() < self.segments.len() {
            scratch.per_segment_symbol_globals.push(Vec::new());
        }
        let mut highest_referenced_symbol_id: Option<u64> = None;

        for (seg_idx, _) in self.segments.iter().enumerate() {
            let planner = self.size_hint.segment_planner(seg_idx)?;
            let per_col = &mut scratch.per_segment_symbol_globals[seg_idx];
            while per_col.len() < planner.columns.len() {
                per_col.push(Vec::new());
            }
            for (col_idx, col) in planner.columns.iter().enumerate() {
                let globals_for_col = &mut per_col[col_idx];
                globals_for_col.clear();
                if matches!(col.kind, ColumnKind::Symbol) {
                    globals_for_col.reserve(col.dict_count as usize);
                    let mut cursor = col.dict_head;
                    while cursor != CELL_END {
                        let entry = &planner.symbol_dict[cursor as usize];
                        let range = entry.value.0.as_range();
                        let bytes = &self.value_bytes[range];
                        let (gid, _) = global_dict.intern(bytes)?;
                        highest_referenced_symbol_id = Some(
                            highest_referenced_symbol_id.map_or(gid, |highest| highest.max(gid)),
                        );
                        globals_for_col.push(gid);
                        cursor = entry.next;
                    }
                }
            }
        }

        // ---- Dense dictionary prefix section ----
        write_qwp_varint(out, 0);
        let dense_count = highest_referenced_symbol_id.map_or(0, |highest| highest + 1);
        write_qwp_varint(out, dense_count);
        for id in 0..dense_count {
            let bytes = global_dict.entry(id).ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "internal QWP/WS replay encoder error: missing global symbol id {}",
                    id
                )
            })?;
            write_qwp_bytes(out, bytes);
        }

        // ---- Table blocks ----
        let table_count: u16 = checked_qwp_u16(self.segments.len(), "WS message table count")?;
        for (seg_idx, segment) in self.segments.iter().enumerate() {
            let planner = self.size_hint.segment_planner(seg_idx)?;
            let table_name = &self.name_bytes[segment.table.0.as_range()];
            let row_count = planner.row_count;

            // Table header
            write_qwp_bytes(out, table_name);
            write_qwp_varint(out, row_count as u64);
            write_qwp_varint(out, planner.columns.len() as u64);

            // Columns always travel inline: name + wire-type per column, right
            // after col_count. No schema-mode byte, no schema id.
            scratch.schema_signature.clear();
            for col in &planner.columns {
                write_qwp_bytes(
                    &mut scratch.schema_signature,
                    &self.name_bytes[col.name.0.as_range()],
                );
                scratch
                    .schema_signature
                    .push(wire_type_byte(col.kind, col.uses_null_bitmap(row_count)));
            }
            out.extend_from_slice(&scratch.schema_signature);

            // Column payloads
            for (col_idx, col) in planner.columns.iter().enumerate() {
                if matches!(col.kind, ColumnKind::Symbol) {
                    let globals = &scratch.per_segment_symbol_globals[seg_idx][col_idx];
                    encode_symbol_column_delta_dict(col, row_count, &planner.cells, globals, out)?;
                } else {
                    encode_column_from_cells(
                        col,
                        row_count,
                        &planner.cells,
                        &planner.symbol_dict,
                        &self.value_bytes,
                        out,
                    )?;
                }
            }
        }

        // Fill header
        let header = QwpMessageHeader {
            magic: *b"QWP1",
            version,
            flags: QWP_FLAG_DELTA_SYMBOL_DICT,
            table_count,
            payload_len: checked_qwp_u32(
                out.len() - payload_start,
                "WS replay message payload length",
            )?,
        };
        header.write_to(&mut out[header_start..header_start + QWP_MESSAGE_HEADER_SIZE]);

        Ok(())
    }
}

#[cfg(feature = "_sender-qwp-ws")]
fn checked_qwp_u16(value: usize, what: &'static str) -> crate::Result<u16> {
    if value > u16::MAX as usize {
        return Err(error::fmt!(
            InvalidApiCall,
            "QWP {} exceeds maximum of {}",
            what,
            u16::MAX
        ));
    }
    Ok(value as u16)
}

#[cfg(all(test, feature = "_sender-qwp-ws"))]
fn encode_symbol_column_delta_dict(
    col: &ColumnStats,
    row_count: usize,
    cells: &[CellRef],
    globals: &[u64],
    out: &mut Vec<u8>,
) -> crate::Result<()> {
    let uses_null_bitmap = col.uses_null_bitmap(row_count);
    out.push(u8::from(uses_null_bitmap));

    if uses_null_bitmap {
        let mut packed = 0u8;
        let mut bit_idx = 0u8;
        for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
            if maybe_cell.is_none_or(|cell| cell_value_is_null(cell.value)) {
                packed |= 1 << bit_idx;
            }
            bit_idx += 1;
            if bit_idx == 8 {
                out.push(packed);
                packed = 0;
                bit_idx = 0;
            }
        }
        if bit_idx != 0 {
            out.push(packed);
        }
    }

    // Varint global IDs for each non-null row, in row order.
    for cell in CellIter::new(cells, col.cell_head) {
        let local_idx = cell.symbol_dict_idx as usize;
        let gid = globals.get(local_idx).copied().ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "internal QWP/WS encoder error: missing global symbol id for column-local index {}",
                local_idx
            )
        })?;
        write_qwp_varint(out, gid);
    }
    Ok(())
}

/// Synthetic designated-timestamp entry used when iterating row specs.
/// The empty column name is represented as a zero-length NameSlice.
const DESIGNATED_TS_NAME: NameSlice = NameSlice(ByteSlice { offset: 0, len: 0 });

fn designated_ts_entry(ts: DesignatedTs) -> EntryMeta {
    EntryMeta {
        name: DESIGNATED_TS_NAME,
        value: match ts {
            DesignatedTs::Micros(v) => ValueRef::TimestampMicros(v),
            DesignatedTs::Nanos(v) => ValueRef::TimestampNanos(v),
        },
    }
}

fn batched_type_change_error(entry_name: &[u8]) -> crate::Error {
    if entry_name.is_empty() {
        error::fmt!(
            InvalidApiCall,
            "QWP/UDP designated timestamp changes type within a batched table"
        )
    } else {
        error::fmt!(
            InvalidApiCall,
            "QWP/UDP column {:?} changes type within a batched table",
            std::str::from_utf8(entry_name).unwrap_or("<invalid>")
        )
    }
}

// --- Symbol dictionary entry (flat arena, linked per column) ---

#[derive(Clone, Copy, Debug)]
struct SymbolEntry {
    value: ValueSlice,
    next: u32,
    bucket_next: u32,
    hash: u64,
    col_idx: u16,
    dict_idx: u32,
}

// --- Column stats (all scalar, no nested Vecs) ---

#[derive(Clone, Copy, Debug)]
struct ColumnStats {
    name: NameSlice,
    non_null_count: u32,
    variable_data_len: usize,
    symbol_dict_bytes: usize,
    symbol_row_index_bytes: usize,
    decimal_scale: u8,
    geohash_precision_bits: u8,
    dict_head: u32,
    dict_tail: u32,
    cell_head: u32,
    cell_tail: u32,
    dict_count: u32,
    cached_schema_len: usize,
    kind: ColumnKind,
    supports_sparse_nulls: bool,
}

impl ColumnStats {
    #[allow(clippy::too_many_arguments)]
    fn payload_len_parts(
        kind: ColumnKind,
        supports_sparse_nulls: bool,
        geohash_precision_bits: u8,
        row_count: usize,
        non_null_count: u32,
        variable_data_len: usize,
        symbol_dict_bytes: usize,
        symbol_row_index_bytes: usize,
        dict_count: u32,
    ) -> crate::Result<usize> {
        let uses_null_bitmap = uses_null_bitmap(supports_sparse_nulls, row_count, non_null_count)
            || (kind == ColumnKind::Geohash
                && geohash_precision_needs_bitmap(geohash_precision_bits));
        let bitmap = if uses_null_bitmap {
            bitmap_bytes(row_count)
        } else {
            0
        };

        let data_len = match kind {
            ColumnKind::Bool => packed_bytes(row_count),
            ColumnKind::I8 => row_count,
            ColumnKind::I16 => checked_qwp_usize_mul(row_count, 2, "column data size")?,
            ColumnKind::I32 => checked_qwp_usize_mul(row_count, 4, "column data size")?,
            ColumnKind::I64 | ColumnKind::F64 => {
                checked_qwp_usize_mul(row_count, 8, "column data size")?
            }
            ColumnKind::F32 => checked_qwp_usize_mul(row_count, 4, "column data size")?,
            ColumnKind::Decimal64 => checked_qwp_usize_add(
                1,
                checked_qwp_usize_mul(non_null_count as usize, 8, "decimal64 column size")?,
                "decimal64 column size",
            )?,
            ColumnKind::Decimal128 => checked_qwp_usize_add(
                1,
                checked_qwp_usize_mul(non_null_count as usize, 16, "decimal128 column size")?,
                "decimal128 column size",
            )?,
            ColumnKind::Decimal => checked_qwp_usize_add(
                1,
                checked_qwp_usize_mul(
                    non_null_count as usize,
                    QWP_DECIMAL_MAG_BYTES,
                    "decimal column size",
                )?,
                "decimal column size",
            )?,
            ColumnKind::TimestampMicros | ColumnKind::TimestampNanos => {
                checked_qwp_usize_mul(non_null_count as usize, 8, "column data size")?
            }
            ColumnKind::Uuid => {
                checked_qwp_usize_mul(non_null_count as usize, 16, "uuid column size")?
            }
            ColumnKind::Long256 => checked_qwp_usize_mul(
                non_null_count as usize,
                QWP_LONG256_BYTES,
                "long256 column size",
            )?,
            ColumnKind::Ipv4 => {
                checked_qwp_usize_mul(non_null_count as usize, 4, "ipv4 column size")?
            }
            ColumnKind::Date => {
                checked_qwp_usize_mul(non_null_count as usize, 8, "date column size")?
            }
            ColumnKind::Char => checked_qwp_usize_mul(row_count, 2, "char column size")?,
            ColumnKind::Binary => {
                let offset_count =
                    checked_qwp_usize_add(non_null_count as usize, 1, "binary offset count")?;
                let offsets = checked_qwp_usize_mul(offset_count, 4, "binary offset table")?;
                checked_qwp_usize_add(offsets, variable_data_len, "binary column size")?
            }
            ColumnKind::Geohash => {
                checked_qwp_usize_add(1, variable_data_len, "geohash column size")?
            }
            ColumnKind::String => {
                let offset_count =
                    checked_qwp_usize_add(non_null_count as usize, 1, "string offset count")?;
                let offsets = checked_qwp_usize_mul(offset_count, 4, "string offset table")?;
                checked_qwp_usize_add(offsets, variable_data_len, "string column size")?
            }
            ColumnKind::DoubleArray | ColumnKind::LongArray => variable_data_len,
            ColumnKind::Symbol => {
                let base = checked_qwp_usize_add(
                    qwp_varint_size(dict_count as u64),
                    symbol_dict_bytes,
                    "symbol column size",
                )?;
                checked_qwp_usize_add(base, symbol_row_index_bytes, "symbol column size")?
            }
        };
        let with_bitmap = checked_qwp_usize_add(1, bitmap, "column header size")?;
        checked_qwp_usize_add(with_bitmap, data_len, "column payload size")
    }

    fn new(entry: &EntryMeta) -> Self {
        let kind = entry.value.kind();
        let name_len = entry.name.0.len as usize;
        let cached_schema_len = qwp_varint_size(name_len as u64) + name_len + 1;
        Self {
            name: entry.name,
            non_null_count: 0,
            variable_data_len: 0,
            symbol_dict_bytes: 0,
            symbol_row_index_bytes: 0,
            decimal_scale: QWP_DECIMAL_SCALE_UNSET,
            geohash_precision_bits: 0,
            dict_head: CELL_END,
            dict_tail: CELL_END,
            cell_head: CELL_END,
            cell_tail: CELL_END,
            dict_count: 0,
            cached_schema_len,
            kind,
            supports_sparse_nulls: kind_supports_sparse_nulls(kind),
        }
    }

    fn payload_len(&self, row_count: usize) -> crate::Result<usize> {
        Self::payload_len_parts(
            self.kind,
            self.supports_sparse_nulls,
            self.geohash_precision_bits,
            row_count,
            self.non_null_count,
            self.variable_data_len,
            self.symbol_dict_bytes,
            self.symbol_row_index_bytes,
            self.dict_count,
        )
    }

    fn add_non_symbol_value(&mut self, value: &ValueRef) -> crate::Result<()> {
        let new_non_null_count = self.non_null_count.checked_add(1).ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "QWP/UDP non-null value count exceeds maximum of {}",
                u32::MAX
            )
        })?;
        match self.kind {
            ColumnKind::Bool => match value {
                ValueRef::Bool(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for boolean column"
                )),
            },
            ColumnKind::I8 => match value {
                ValueRef::I8(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for byte column"
                )),
            },
            ColumnKind::I16 => match value {
                ValueRef::I16(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for short column"
                )),
            },
            ColumnKind::I32 => match value {
                ValueRef::I32(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for int column"
                )),
            },
            ColumnKind::I64 => match value {
                ValueRef::I64(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for long column"
                )),
            },
            ColumnKind::F64 => match value {
                ValueRef::F64(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for double column"
                )),
            },
            ColumnKind::F32 => match value {
                ValueRef::F32(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for float column"
                )),
            },
            ColumnKind::Decimal => match value {
                ValueRef::DecimalNull => Ok(()),
                ValueRef::Decimal(decimal_value) => {
                    if self.non_null_count == 0 {
                        self.decimal_scale = decimal_value.scale;
                    }
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for decimal column"
                )),
            },
            ColumnKind::Decimal64 => match value {
                ValueRef::Decimal64Null => Ok(()),
                ValueRef::Decimal64(decimal_value) => {
                    if self.non_null_count == 0 {
                        self.decimal_scale = decimal_value.scale;
                    }
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for decimal64 column"
                )),
            },
            ColumnKind::Decimal128 => match value {
                ValueRef::Decimal128Null => Ok(()),
                ValueRef::Decimal128(decimal_value) => {
                    if self.non_null_count == 0 {
                        self.decimal_scale = decimal_value.scale;
                    }
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for decimal128 column"
                )),
            },
            ColumnKind::TimestampMicros | ColumnKind::TimestampNanos => match value {
                ValueRef::TimestampMicros(_) | ValueRef::TimestampNanos(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for timestamp column"
                )),
            },
            ColumnKind::Uuid => match value {
                ValueRef::Uuid(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for uuid column"
                )),
            },
            ColumnKind::Long256 => match value {
                ValueRef::Long256(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for long256 column"
                )),
            },
            ColumnKind::Ipv4 => match value {
                ValueRef::Ipv4(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for ipv4 column"
                )),
            },
            ColumnKind::Date => match value {
                ValueRef::DateMillis(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for date column"
                )),
            },
            ColumnKind::Char => match value {
                ValueRef::Char(_) => {
                    self.non_null_count = new_non_null_count;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for char column"
                )),
            },
            ColumnKind::Binary => match value {
                ValueRef::Binary(vs) => {
                    let new_variable_data_len = checked_qwp_usize_add(
                        self.variable_data_len,
                        vs.0.len as usize,
                        "binary payload bytes",
                    )?;
                    self.non_null_count = new_non_null_count;
                    self.variable_data_len = new_variable_data_len;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for binary column"
                )),
            },
            ColumnKind::Geohash => match value {
                ValueRef::Geohash { precision_bits, .. } => {
                    if !(1..=60).contains(precision_bits) {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "GEOHASH precision must be in 1..=60, got {}",
                            precision_bits
                        ));
                    }
                    if self.non_null_count == 0 {
                        self.geohash_precision_bits = *precision_bits;
                    } else if self.geohash_precision_bits != *precision_bits {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "GEOHASH precision mismatch within column: pinned at {} bits, got {}",
                            self.geohash_precision_bits,
                            precision_bits
                        ));
                    }
                    let bytes = geohash_bytes_per_value(*precision_bits);
                    let new_variable_data_len = checked_qwp_usize_add(
                        self.variable_data_len,
                        bytes,
                        "geohash payload bytes",
                    )?;
                    self.non_null_count = new_non_null_count;
                    self.variable_data_len = new_variable_data_len;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for geohash column"
                )),
            },
            ColumnKind::String => match value {
                ValueRef::String(vs) => {
                    let new_variable_data_len = checked_qwp_usize_add(
                        self.variable_data_len,
                        vs.0.len as usize,
                        "string payload bytes",
                    )?;
                    self.non_null_count = new_non_null_count;
                    self.variable_data_len = new_variable_data_len;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for string column"
                )),
            },
            ColumnKind::DoubleArray => match value {
                ValueRef::DoubleArray(vs) => {
                    let new_variable_data_len = checked_qwp_usize_add(
                        self.variable_data_len,
                        vs.0.len as usize,
                        "array payload bytes",
                    )?;
                    self.non_null_count = new_non_null_count;
                    self.variable_data_len = new_variable_data_len;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for double array column"
                )),
            },
            ColumnKind::LongArray => match value {
                ValueRef::LongArray(vs) => {
                    let new_variable_data_len = checked_qwp_usize_add(
                        self.variable_data_len,
                        vs.0.len as usize,
                        "array payload bytes",
                    )?;
                    self.non_null_count = new_non_null_count;
                    self.variable_data_len = new_variable_data_len;
                    Ok(())
                }
                _ => Err(error::fmt!(
                    InvalidApiCall,
                    "internal QWP type mismatch for long array column"
                )),
            },
            ColumnKind::Symbol => {
                // Symbol accounting handled by RowGroupPlanner
                Ok(())
            }
        }
    }

    fn uses_null_bitmap(&self, row_count: usize) -> bool {
        uses_null_bitmap(self.supports_sparse_nulls, row_count, self.non_null_count)
            || (self.kind == ColumnKind::Geohash
                && geohash_precision_needs_bitmap(self.geohash_precision_bits))
    }
}

// --- Checkpoint types ---

#[derive(Clone, Debug)]
struct ColumnUndo {
    non_null_count: u32,
    variable_data_len: usize,
    symbol_dict_bytes: usize,
    symbol_row_index_bytes: usize,
    decimal_scale: u8,
    geohash_precision_bits: u8,
    dict_tail: u32,
    cell_tail: u32,
    col_idx: u16,
    dict_count: u32,
}

#[derive(Clone, Copy, Debug)]
struct SymbolLookupUndo {
    bucket_idx: usize,
    previous_head: u32,
}

#[derive(Clone, Copy, Debug)]
struct Checkpoint {
    columns_len: usize,
    cells_len: usize,
    symbol_dict_len: usize,
    symbol_lookup_undo_len: usize,
    row_count: usize,
    current_len: usize,
    total_schema_len: usize,
    bool_column_count: usize,
    fixed1_column_count: usize,
    fixed2_column_count: usize,
    fixed4_column_count: usize,
    fixed8_column_count: usize,
    sparse_column_count: usize,
    active_bitmap_column_count: usize,
    symbol_hash_resize_epoch: u64,
}

// --- Row group planner (unified estimator + flush scratch) ---

pub(crate) struct RowGroupPlanner {
    columns: Vec<ColumnStats>,
    cells: Vec<CellRef>,
    symbol_dict: Vec<SymbolEntry>,
    symbol_hash_buckets: Vec<u32>,
    undo_stack: Vec<ColumnUndo>,
    symbol_lookup_undo: Vec<SymbolLookupUndo>,
    row_count: usize,
    current_len: usize,
    total_schema_len: usize,
    bool_column_count: usize,
    fixed1_column_count: usize,
    fixed2_column_count: usize,
    fixed4_column_count: usize,
    fixed8_column_count: usize,
    sparse_column_count: usize,
    active_bitmap_column_count: usize,
    symbol_hash_resize_epoch: u64,
    symbol_hasher: RandomState,
}

impl Clone for RowGroupPlanner {
    fn clone(&self) -> Self {
        Self {
            columns: self.columns.clone(),
            cells: self.cells.clone(),
            symbol_dict: self.symbol_dict.clone(),
            symbol_hash_buckets: self.symbol_hash_buckets.clone(),
            undo_stack: Vec::new(),
            symbol_lookup_undo: Vec::new(),
            row_count: self.row_count,
            current_len: self.current_len,
            total_schema_len: self.total_schema_len,
            bool_column_count: self.bool_column_count,
            fixed1_column_count: self.fixed1_column_count,
            fixed2_column_count: self.fixed2_column_count,
            fixed4_column_count: self.fixed4_column_count,
            fixed8_column_count: self.fixed8_column_count,
            sparse_column_count: self.sparse_column_count,
            active_bitmap_column_count: self.active_bitmap_column_count,
            symbol_hash_resize_epoch: self.symbol_hash_resize_epoch,
            symbol_hasher: self.symbol_hasher.clone(),
        }
    }
}

impl std::fmt::Debug for RowGroupPlanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowGroupPlanner")
            .field("columns", &self.columns)
            .field("cells_len", &self.cells.len())
            .field("row_count", &self.row_count)
            .field("current_len", &self.current_len)
            .finish()
    }
}

impl RowGroupPlanner {
    fn checked_u16(value: usize, what: &'static str) -> crate::Result<u16> {
        if value > u16::MAX as usize {
            return Err(error::fmt!(
                InvalidApiCall,
                "QWP/UDP {} exceeds maximum of {}",
                what,
                u16::MAX
            ));
        }
        Ok(value as u16)
    }

    fn checked_u32(value: usize, what: &'static str) -> crate::Result<u32> {
        checked_qwp_u32(value, what)
    }

    fn new() -> Self {
        Self {
            columns: Vec::new(),
            cells: Vec::new(),
            symbol_dict: Vec::new(),
            symbol_hash_buckets: Vec::new(),
            undo_stack: Vec::new(),
            symbol_lookup_undo: Vec::new(),
            row_count: 0,
            current_len: 0,
            total_schema_len: 0,
            bool_column_count: 0,
            fixed1_column_count: 0,
            fixed2_column_count: 0,
            fixed4_column_count: 0,
            fixed8_column_count: 0,
            sparse_column_count: 0,
            active_bitmap_column_count: 0,
            symbol_hash_resize_epoch: 0,
            symbol_hasher: RandomState::new(),
        }
    }

    fn clear(&mut self) {
        self.columns.clear();
        self.cells.clear();
        self.symbol_dict.clear();
        self.symbol_hash_buckets.fill(CELL_END);
        self.undo_stack.clear();
        self.symbol_lookup_undo.clear();
        self.row_count = 0;
        self.current_len = 0;
        self.total_schema_len = 0;
        self.bool_column_count = 0;
        self.fixed1_column_count = 0;
        self.fixed2_column_count = 0;
        self.fixed4_column_count = 0;
        self.fixed8_column_count = 0;
        self.sparse_column_count = 0;
        self.active_bitmap_column_count = 0;
        self.symbol_hash_resize_epoch = 0;
    }

    fn reserve_for_encoded_bytes(&mut self, encoded_bytes: usize) {
        let max_entries = (encoded_bytes / 3).max(1);
        self.columns.reserve(max_entries);
        self.cells.reserve(max_entries);
        self.symbol_dict.reserve(max_entries);
        self.undo_stack.reserve(max_entries);
        self.symbol_lookup_undo.reserve(max_entries);
        self.ensure_symbol_hash_capacity(max_entries);
    }

    fn row_count(&self) -> usize {
        self.row_count
    }

    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            columns_len: self.columns.len(),
            cells_len: self.cells.len(),
            symbol_dict_len: self.symbol_dict.len(),
            symbol_lookup_undo_len: self.symbol_lookup_undo.len(),
            row_count: self.row_count,
            current_len: self.current_len,
            total_schema_len: self.total_schema_len,
            bool_column_count: self.bool_column_count,
            fixed1_column_count: self.fixed1_column_count,
            fixed2_column_count: self.fixed2_column_count,
            fixed4_column_count: self.fixed4_column_count,
            fixed8_column_count: self.fixed8_column_count,
            sparse_column_count: self.sparse_column_count,
            active_bitmap_column_count: self.active_bitmap_column_count,
            symbol_hash_resize_epoch: self.symbol_hash_resize_epoch,
        }
    }

    fn rollback(&mut self, cp: Checkpoint) {
        for undo in self.undo_stack.drain(..).rev() {
            let col = &mut self.columns[undo.col_idx as usize];
            col.non_null_count = undo.non_null_count;
            col.variable_data_len = undo.variable_data_len;
            col.symbol_dict_bytes = undo.symbol_dict_bytes;
            col.symbol_row_index_bytes = undo.symbol_row_index_bytes;
            col.decimal_scale = undo.decimal_scale;
            col.geohash_precision_bits = undo.geohash_precision_bits;
            col.dict_tail = undo.dict_tail;
            col.dict_count = undo.dict_count;
            if col.dict_tail != CELL_END {
                self.symbol_dict[col.dict_tail as usize].next = CELL_END;
            } else {
                col.dict_head = CELL_END;
            }
            col.cell_tail = undo.cell_tail;
            if col.cell_tail != CELL_END {
                self.cells[col.cell_tail as usize].next = CELL_END;
            } else {
                col.cell_head = CELL_END;
            }
        }
        if self.symbol_hash_resize_epoch == cp.symbol_hash_resize_epoch {
            for undo in self
                .symbol_lookup_undo
                .drain(cp.symbol_lookup_undo_len..)
                .rev()
            {
                self.symbol_hash_buckets[undo.bucket_idx] = undo.previous_head;
            }
        } else {
            self.symbol_lookup_undo.truncate(cp.symbol_lookup_undo_len);
        }
        self.columns.truncate(cp.columns_len);
        self.cells.truncate(cp.cells_len);
        self.symbol_dict.truncate(cp.symbol_dict_len);
        if self.symbol_hash_resize_epoch != cp.symbol_hash_resize_epoch {
            self.rebuild_symbol_hash();
        }
        self.row_count = cp.row_count;
        self.current_len = cp.current_len;
        self.total_schema_len = cp.total_schema_len;
        self.bool_column_count = cp.bool_column_count;
        self.fixed1_column_count = cp.fixed1_column_count;
        self.fixed2_column_count = cp.fixed2_column_count;
        self.fixed4_column_count = cp.fixed4_column_count;
        self.fixed8_column_count = cp.fixed8_column_count;
        self.sparse_column_count = cp.sparse_column_count;
        self.active_bitmap_column_count = cp.active_bitmap_column_count;
    }

    fn add_row(
        &mut self,
        row: &RowMeta,
        row_entries: &[EntryMeta],
        name_bytes: &[u8],
        value_bytes: &[u8],
        table_name_len: usize,
    ) -> crate::Result<()> {
        let old_row_count = self.row_count;
        let old_column_count = self.columns.len();
        let old_total_schema_len = self.total_schema_len;
        let old_bool_column_count = self.bool_column_count;
        let old_fixed1_column_count = self.fixed1_column_count;
        let old_fixed2_column_count = self.fixed2_column_count;
        let old_fixed4_column_count = self.fixed4_column_count;
        let old_fixed8_column_count = self.fixed8_column_count;
        let old_sparse_column_count = self.sparse_column_count;
        let old_active_bitmap_column_count = self.active_bitmap_column_count;
        self.undo_stack.clear();
        let ts_entry = row.designated_ts.map(designated_ts_entry);
        let extra = ts_entry.as_slice();
        let row_idx = Self::checked_u32(self.row_count, "row group row count")?;

        for entry in row_entries.iter().chain(extra.iter()) {
            let entry_name = &name_bytes[entry.name.0.as_range()];
            if let Some(idx) = self.find_column(entry_name, name_bytes) {
                let undo_col_idx = Self::checked_u16(idx, "column count")?;
                let col = &mut self.columns[idx];
                if col.kind != entry.value.kind() {
                    return Err(batched_type_change_error(entry_name));
                }
                self.undo_stack.push(ColumnUndo {
                    non_null_count: col.non_null_count,
                    variable_data_len: col.variable_data_len,
                    symbol_dict_bytes: col.symbol_dict_bytes,
                    symbol_row_index_bytes: col.symbol_row_index_bytes,
                    decimal_scale: col.decimal_scale,
                    geohash_precision_bits: col.geohash_precision_bits,
                    dict_tail: col.dict_tail,
                    cell_tail: col.cell_tail,
                    col_idx: undo_col_idx,
                    dict_count: col.dict_count,
                });
                let cell_idx = checked_qwp_push_index(self.cells.len(), "planner cell count")?;
                self.cells.push(CellRef {
                    row_idx,
                    symbol_dict_idx: 0,
                    next: CELL_END,
                    value: entry.value,
                });
                if col.cell_tail != CELL_END {
                    self.cells[col.cell_tail as usize].next = cell_idx;
                } else {
                    col.cell_head = cell_idx;
                }
                col.cell_tail = cell_idx;
                if col.kind == ColumnKind::Symbol {
                    self.add_symbol_value(idx, cell_idx, &entry.value, value_bytes)?;
                } else {
                    col.add_non_symbol_value(&entry.value)?;
                }
            } else {
                self.push_new_column(entry, value_bytes, row_idx)?;
            }
        }

        let new_row_count = old_row_count.checked_add(1).ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "QWP/UDP row group row count exceeds maximum"
            )
        })?;
        if old_row_count == 0 {
            let mut total = base_datagram_len(table_name_len, new_row_count, self.columns.len());
            total += self.total_schema_len;
            let mut active_bitmap_column_count = 0usize;
            for col in &self.columns {
                total += col.payload_len(new_row_count)?;
                if col.uses_null_bitmap(new_row_count) {
                    active_bitmap_column_count += 1;
                }
            }
            self.row_count = new_row_count;
            self.current_len = total;
            self.active_bitmap_column_count = active_bitmap_column_count;
            return Ok(());
        }

        let packed_delta = packed_bytes(new_row_count) - packed_bytes(old_row_count);
        let bitmap_delta = bitmap_bytes(new_row_count) - bitmap_bytes(old_row_count);

        let mut touched_bool_column_count = 0usize;
        let mut touched_fixed1_column_count = 0usize;
        let mut touched_fixed2_column_count = 0usize;
        let mut touched_fixed4_column_count = 0usize;
        let mut touched_fixed8_column_count = 0usize;
        let mut touched_sparse_column_count = 0usize;
        let mut touched_old_active_bitmap_column_count = 0usize;
        let mut touched_new_active_bitmap_column_count = 0usize;
        let mut delta =
            qwp_varint_size(new_row_count as u64) - qwp_varint_size(old_row_count as u64);

        for undo in &self.undo_stack {
            let col = &self.columns[undo.col_idx as usize];
            match col.kind {
                ColumnKind::Bool => touched_bool_column_count += 1,
                ColumnKind::I8 => touched_fixed1_column_count += 1,
                ColumnKind::I16 | ColumnKind::Char => touched_fixed2_column_count += 1,
                ColumnKind::I32 | ColumnKind::F32 => touched_fixed4_column_count += 1,
                ColumnKind::I64 | ColumnKind::F64 => touched_fixed8_column_count += 1,
                ColumnKind::Symbol
                | ColumnKind::String
                | ColumnKind::Decimal64
                | ColumnKind::Decimal128
                | ColumnKind::Decimal
                | ColumnKind::DoubleArray
                | ColumnKind::TimestampMicros
                | ColumnKind::TimestampNanos
                | ColumnKind::Uuid
                | ColumnKind::Long256
                | ColumnKind::Ipv4
                | ColumnKind::Date
                | ColumnKind::Binary
                | ColumnKind::Geohash
                | ColumnKind::LongArray => {
                    touched_sparse_column_count += 1;
                    if uses_null_bitmap(
                        col.supports_sparse_nulls,
                        old_row_count,
                        undo.non_null_count,
                    ) || (col.kind == ColumnKind::Geohash
                        && geohash_precision_needs_bitmap(undo.geohash_precision_bits))
                    {
                        touched_old_active_bitmap_column_count += 1;
                    }
                    if col.uses_null_bitmap(new_row_count) {
                        touched_new_active_bitmap_column_count += 1;
                    }
                }
            }
            delta += col.payload_len(new_row_count)?
                - ColumnStats::payload_len_parts(
                    col.kind,
                    col.supports_sparse_nulls,
                    undo.geohash_precision_bits,
                    old_row_count,
                    undo.non_null_count,
                    undo.variable_data_len,
                    undo.symbol_dict_bytes,
                    undo.symbol_row_index_bytes,
                    undo.dict_count,
                )?;
        }

        debug_assert!(touched_bool_column_count <= old_bool_column_count);
        debug_assert!(touched_fixed1_column_count <= old_fixed1_column_count);
        debug_assert!(touched_fixed2_column_count <= old_fixed2_column_count);
        debug_assert!(touched_fixed4_column_count <= old_fixed4_column_count);
        debug_assert!(touched_fixed8_column_count <= old_fixed8_column_count);
        debug_assert!(touched_sparse_column_count <= old_sparse_column_count);
        debug_assert!(touched_old_active_bitmap_column_count <= old_active_bitmap_column_count);

        delta += (old_bool_column_count - touched_bool_column_count) * packed_delta;
        delta += old_fixed1_column_count - touched_fixed1_column_count;
        delta += (old_fixed2_column_count - touched_fixed2_column_count) * 2;
        delta += (old_fixed4_column_count - touched_fixed4_column_count) * 4;
        delta += (old_fixed8_column_count - touched_fixed8_column_count) * 8;
        let old_dense_sparse_column_count =
            old_sparse_column_count - old_active_bitmap_column_count;
        let touched_old_dense_sparse_column_count =
            touched_sparse_column_count - touched_old_active_bitmap_column_count;
        debug_assert!(touched_old_dense_sparse_column_count <= old_dense_sparse_column_count);
        delta += (old_active_bitmap_column_count - touched_old_active_bitmap_column_count)
            * bitmap_delta;
        delta += (old_dense_sparse_column_count - touched_old_dense_sparse_column_count)
            * bitmap_bytes(new_row_count);

        let mut new_bitmap_column_count = 0usize;
        if self.columns.len() > old_column_count {
            delta += qwp_varint_size(self.columns.len() as u64)
                - qwp_varint_size(old_column_count as u64);
            delta += self.total_schema_len - old_total_schema_len;
            for col in &self.columns[old_column_count..] {
                delta += col.payload_len(new_row_count)?;
                if col.uses_null_bitmap(new_row_count) {
                    new_bitmap_column_count += 1;
                }
            }
        }

        self.row_count = new_row_count;
        self.current_len += delta;
        self.active_bitmap_column_count = (old_sparse_column_count - touched_sparse_column_count)
            + touched_new_active_bitmap_column_count
            + new_bitmap_column_count;
        debug_assert!(self.active_bitmap_column_count <= self.sparse_column_count);
        Ok(())
    }

    fn add_symbol_value(
        &mut self,
        col_idx: usize,
        cell_idx: u32,
        value: &ValueRef,
        value_bytes: &[u8],
    ) -> crate::Result<()> {
        let ValueRef::Symbol(vs) = value else {
            return Ok(());
        };
        let symbol_bytes = &value_bytes[vs.0.as_range()];
        let col_idx_u16 = Self::checked_u16(col_idx, "column count")?;
        let hash = self.hash_symbol_key(col_idx_u16, symbol_bytes);
        self.ensure_symbol_hash_capacity(self.symbol_dict.len() + 1);
        let bucket_idx = self.symbol_hash_bucket_idx(hash);
        let mut cursor = self.symbol_hash_buckets[bucket_idx];
        let mut found_idx = None;
        while cursor != CELL_END {
            let de = &self.symbol_dict[cursor as usize];
            if de.hash == hash
                && de.col_idx == col_idx_u16
                && &value_bytes[de.value.0.as_range()] == symbol_bytes
            {
                found_idx = Some(de.dict_idx as usize);
                break;
            }
            cursor = de.bucket_next;
        }
        let sym_idx = if let Some(idx) = found_idx {
            idx
        } else {
            self.columns[col_idx].dict_count as usize
        };
        let symbol_dict_idx = Self::checked_u32(sym_idx, "symbol dictionary index")?;

        let col = &self.columns[col_idx];
        let new_non_null_count = col.non_null_count.checked_add(1).ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "QWP/UDP non-null value count exceeds maximum of {}",
                u32::MAX
            )
        })?;
        let new_symbol_row_index_bytes = checked_qwp_usize_add(
            col.symbol_row_index_bytes,
            qwp_varint_size(sym_idx as u64),
            "symbol row-index bytes",
        )?;
        let new_symbol_dict_bytes = if found_idx.is_none() {
            checked_qwp_usize_add(
                col.symbol_dict_bytes,
                qwp_string_byte_len(symbol_bytes.len()),
                "symbol dictionary bytes",
            )?
        } else {
            col.symbol_dict_bytes
        };
        let new_dict_count = if found_idx.is_none() {
            col.dict_count.checked_add(1).ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "QWP/UDP symbol dictionary count exceeds maximum of {}",
                    u32::MAX
                )
            })?
        } else {
            col.dict_count
        };

        let col = &mut self.columns[col_idx];
        col.non_null_count = new_non_null_count;
        col.symbol_row_index_bytes = new_symbol_row_index_bytes;
        if found_idx.is_none() {
            col.symbol_dict_bytes = new_symbol_dict_bytes;
            // Use push-index semantics: reject len >= u32::MAX so that
            // valid indices are always < CELL_END (u32::MAX sentinel).
            let dict_idx =
                checked_qwp_push_index(self.symbol_dict.len(), "symbol dictionary length")?;
            let previous_head = self.symbol_hash_buckets[bucket_idx];
            self.symbol_lookup_undo.push(SymbolLookupUndo {
                bucket_idx,
                previous_head,
            });
            self.symbol_dict.push(SymbolEntry {
                value: *vs,
                next: CELL_END,
                bucket_next: previous_head,
                hash,
                col_idx: col_idx_u16,
                dict_idx: col.dict_count,
            });
            self.symbol_hash_buckets[bucket_idx] = dict_idx;
            if col.dict_tail != CELL_END {
                self.symbol_dict[col.dict_tail as usize].next = dict_idx;
            } else {
                col.dict_head = dict_idx;
            }
            col.dict_tail = dict_idx;
            col.dict_count = new_dict_count;
        }
        // Store pre-computed index so encoding is O(1) per cell.
        // The caller passes the index of the cell it pushed immediately
        // before invoking this helper.
        self.cells[cell_idx as usize].symbol_dict_idx = symbol_dict_idx;
        Ok(())
    }

    fn hash_symbol_key(&self, col_idx: u16, symbol_bytes: &[u8]) -> u64 {
        let mut hasher = self.symbol_hasher.build_hasher();
        col_idx.hash(&mut hasher);
        symbol_bytes.hash(&mut hasher);
        hasher.finish()
    }

    fn symbol_hash_bucket_idx(&self, hash: u64) -> usize {
        debug_assert!(!self.symbol_hash_buckets.is_empty());
        hash as usize & (self.symbol_hash_buckets.len() - 1)
    }

    fn ensure_symbol_hash_capacity(&mut self, required_entries: usize) {
        let min_buckets = (required_entries.saturating_mul(2))
            .next_power_of_two()
            .max(16);
        if self.symbol_hash_buckets.len() >= min_buckets {
            return;
        }
        self.symbol_hash_buckets.resize(min_buckets, CELL_END);
        self.symbol_hash_resize_epoch += 1;
        self.rebuild_symbol_hash();
    }

    fn rebuild_symbol_hash(&mut self) {
        if self.symbol_hash_buckets.is_empty() {
            return;
        }
        // All dict indices are < CELL_END because add_symbol_value uses
        // checked_qwp_push_index, which rejects len >= u32::MAX.
        debug_assert!(self.symbol_dict.len() <= u32::MAX as usize);
        self.symbol_hash_buckets.fill(CELL_END);
        for (dict_idx, entry) in self.symbol_dict.iter_mut().enumerate() {
            let bucket_idx = entry.hash as usize & (self.symbol_hash_buckets.len() - 1);
            entry.bucket_next = self.symbol_hash_buckets[bucket_idx];
            self.symbol_hash_buckets[bucket_idx] = dict_idx as u32;
        }
    }

    fn push_new_column(
        &mut self,
        entry: &EntryMeta,
        value_bytes: &[u8],
        row_idx: u32,
    ) -> crate::Result<()> {
        let col = ColumnStats::new(entry);
        match col.kind {
            ColumnKind::Bool => self.bool_column_count += 1,
            ColumnKind::I8 => self.fixed1_column_count += 1,
            ColumnKind::I16 | ColumnKind::Char => self.fixed2_column_count += 1,
            ColumnKind::I32 | ColumnKind::F32 => self.fixed4_column_count += 1,
            ColumnKind::I64 | ColumnKind::F64 => self.fixed8_column_count += 1,
            ColumnKind::Symbol
            | ColumnKind::String
            | ColumnKind::Decimal64
            | ColumnKind::Decimal128
            | ColumnKind::Decimal
            | ColumnKind::DoubleArray
            | ColumnKind::TimestampMicros
            | ColumnKind::TimestampNanos
            | ColumnKind::Uuid
            | ColumnKind::Long256
            | ColumnKind::Ipv4
            | ColumnKind::Date
            | ColumnKind::Binary
            | ColumnKind::Geohash
            | ColumnKind::LongArray => self.sparse_column_count += 1,
        }
        self.total_schema_len += col.cached_schema_len;
        self.columns.push(col);
        let col_idx = self.columns.len() - 1;

        let cell_idx = checked_qwp_push_index(self.cells.len(), "planner cell count")?;
        self.cells.push(CellRef {
            row_idx,
            symbol_dict_idx: 0,
            next: CELL_END,
            value: entry.value,
        });
        let col = &mut self.columns[col_idx];
        col.cell_head = cell_idx;
        col.cell_tail = cell_idx;

        if entry.value.kind() == ColumnKind::Symbol {
            self.add_symbol_value(col_idx, cell_idx, &entry.value, value_bytes)?;
        } else {
            self.columns[col_idx].add_non_symbol_value(&entry.value)?;
        }
        Ok(())
    }

    fn find_column(&self, name: &[u8], name_bytes: &[u8]) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| &name_bytes[c.name.0.as_range()] == name)
    }
}

// --- Encoding functions ---

fn base_datagram_len(table_name_len: usize, row_count: usize, column_count: usize) -> usize {
    QWP_MESSAGE_HEADER_SIZE
        + qwp_string_byte_len(table_name_len)
        + qwp_varint_size(row_count as u64)
        + qwp_varint_size(column_count as u64)
}

fn qwp_string_byte_len(byte_len: usize) -> usize {
    qwp_varint_size(byte_len as u64) + byte_len
}

const fn qwp_varint_size(mut value: u64) -> usize {
    let mut size = 1usize;
    while value > 0x7F {
        value >>= 7;
        size += 1;
    }
    size
}

fn packed_bytes(value_count: usize) -> usize {
    value_count.div_ceil(8)
}

fn bitmap_bytes(value_count: usize) -> usize {
    value_count.div_ceil(8)
}

fn uses_null_bitmap(supports_sparse_nulls: bool, row_count: usize, non_null_count: u32) -> bool {
    supports_sparse_nulls && (non_null_count as usize) < row_count
}

/// Byte-aligned GEOHASH values need an explicit validity bitmap even when
/// every row is present. Without it, the maximum valid value is identical to
/// QWP's all-ones sentinel for a null value of the same storage width.
pub(crate) fn geohash_precision_needs_bitmap(precision_bits: u8) -> bool {
    precision_bits.is_multiple_of(8)
}

fn kind_supports_sparse_nulls(kind: ColumnKind) -> bool {
    // QuestDB BOOLEAN is non-nullable, so sparse/missing bool values are
    // encoded via the packed payload as `false` rather than through a null
    // bitmap. Only the types below preserve sparse nulls explicitly.
    matches!(
        kind,
        ColumnKind::Symbol
            | ColumnKind::String
            | ColumnKind::Decimal64
            | ColumnKind::Decimal128
            | ColumnKind::Decimal
            | ColumnKind::DoubleArray
            | ColumnKind::TimestampMicros
            | ColumnKind::TimestampNanos
            | ColumnKind::Uuid
            | ColumnKind::Long256
            | ColumnKind::Ipv4
            | ColumnKind::Date
            | ColumnKind::Binary
            | ColumnKind::Geohash
            | ColumnKind::LongArray
    )
}

fn narrow_decimal_le_fits(bytes: &[u8; QWP_DECIMAL_MAG_BYTES], width: usize) -> Option<&[u8]> {
    debug_assert!(width == 8 || width == 16);
    let (low, high) = bytes.split_at(width);
    let sign_byte = if (low[width - 1] & 0x80) != 0 {
        0xFF
    } else {
        0x00
    };
    if high.iter().all(|&b| b == sign_byte) {
        Some(low)
    } else {
        None
    }
}

fn decimal_fit_error(width: u32) -> crate::Error {
    error::fmt!(
        InvalidApiCall,
        "decimal value does not fit DECIMAL{width} wire width"
    )
}

/// Rejects a scale above the precision of `DECIMAL{width}` at the call
/// site, like [`decimal_fit_error`] rejects a value too wide for it.
/// Without this, a small value with a large scale (e.g. `1.23E-26` as
/// DECIMAL64) fits the wire width but pins a scale the type cannot
/// represent, creating an invalid column on the server.
fn check_decimal_scale(width: u32, max_scale: u8, scale: u8) -> crate::Result<()> {
    if scale > max_scale {
        return Err(error::fmt!(
            InvalidApiCall,
            "decimal scale {scale} exceeds DECIMAL{width} precision {max_scale}"
        ));
    }
    Ok(())
}

fn write_qwp_varint(out: &mut Vec<u8>, mut value: u64) {
    while value > 0x7F {
        out.push(((value & 0x7F) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes an unsigned LEB128 varint from `buf[pos..]`. Returns `(value, new_pos)`,
/// or `None` if it is truncated (runs off the end) or implausibly long (a `>= 10`
/// byte varint drives `shift >= 64` and would overflow the `<< shift`). The single
/// shared decoder for every QWP delta-symbol-dictionary reader — [`SymbolGlobalDict::seed`],
/// the store-and-forward catch-up mirror, and the persisted side-file — so their
/// varint bounds cannot silently diverge.
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) fn decode_qwp_varint(buf: &[u8], pos: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    let mut cur = pos;
    while cur < buf.len() {
        let b = buf[cur];
        cur += 1;
        // The 10th byte sits at shift 63, so only its low bit fits in the u64; any
        // higher payload bit overflows. Reject that BEFORE shifting -- a shift would
        // silently drop the overflowing bits and accept a wrong value (e.g. nine
        // 0x80 bytes then 0x02 would decode to 0) -- matching the server's varint
        // decoder, which rejects it too.
        if shift == 63 && b & 0x7F > 1 {
            return None;
        }
        value |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Some((value, cur));
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
    None
}

/// Cap on a single symbol entry's length, shared by ingestion
/// ([`SymbolGlobalDict::intern`]), recovery validation ([`SymbolGlobalDict::seed`]),
/// and the persisted side-file reader/writer (`qwp_ws_sfa_symbol_dict`) so all
/// three enforce one bound and cannot diverge (a symbol the writer accepts but the
/// reader rejects would leave a queued frame unreplayable). Mirrors the Java
/// client's `MAX_ENTRY_LEN`; a longer symbol is rejected at ingestion.
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const MAX_PERSISTED_SYMBOL_ENTRY_LEN: u64 = 1 << 20;

fn write_qwp_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_qwp_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn cell_value_is_null(value: ValueRef) -> bool {
    matches!(
        value,
        ValueRef::DecimalNull | ValueRef::Decimal64Null | ValueRef::Decimal128Null
    )
}

fn wire_type_byte(kind: ColumnKind, nullable: bool) -> u8 {
    let _ = nullable;
    match kind {
        ColumnKind::Bool => QWP_TYPE_BOOLEAN,
        ColumnKind::I8 => QWP_TYPE_BYTE,
        ColumnKind::I16 => QWP_TYPE_SHORT,
        ColumnKind::I32 => QWP_TYPE_INT,
        ColumnKind::I64 => QWP_TYPE_LONG,
        ColumnKind::F32 => QWP_TYPE_FLOAT,
        ColumnKind::F64 => QWP_TYPE_DOUBLE,
        ColumnKind::Symbol => QWP_TYPE_SYMBOL,
        ColumnKind::String => QWP_TYPE_VARCHAR,
        ColumnKind::Decimal64 => QWP_TYPE_DECIMAL64,
        ColumnKind::Decimal128 => QWP_TYPE_DECIMAL128,
        ColumnKind::Decimal => QWP_TYPE_DECIMAL256,
        ColumnKind::DoubleArray => QWP_TYPE_DOUBLE_ARRAY,
        ColumnKind::TimestampMicros => QWP_TYPE_TIMESTAMP,
        ColumnKind::TimestampNanos => QWP_TYPE_TIMESTAMP_NANOS,
        ColumnKind::Uuid => QWP_TYPE_UUID,
        ColumnKind::Long256 => QWP_TYPE_LONG256,
        ColumnKind::Ipv4 => QWP_TYPE_IPV4,
        ColumnKind::Date => QWP_TYPE_DATE,
        ColumnKind::Char => QWP_TYPE_CHAR,
        ColumnKind::Binary => QWP_TYPE_BINARY,
        ColumnKind::Geohash => QWP_TYPE_GEOHASH,
        ColumnKind::LongArray => QWP_TYPE_LONG_ARRAY,
    }
}

fn geohash_bytes_per_value(precision_bits: u8) -> usize {
    (precision_bits as usize).div_ceil(8)
}

/// Encode a row group directly from the planner's pre-indexed cells.
/// No intermediate dense matrices or entry scanning - writes directly to `out`.
fn encode_row_group_from_scratch(
    planner: &RowGroupPlanner,
    name_bytes: &[u8],
    value_bytes: &[u8],
    table_name: &[u8],
    out: &mut Vec<u8>,
) -> crate::Result<()> {
    let row_count = planner.row_count;

    // Write header placeholder
    let header_start = out.len();
    out.extend_from_slice(&[0u8; QWP_MESSAGE_HEADER_SIZE]);
    let payload_start = out.len();

    // Payload: table name, row count, column count, then inline columns.
    write_qwp_bytes(out, table_name);
    write_qwp_varint(out, row_count as u64);
    write_qwp_varint(out, planner.columns.len() as u64);

    // Schema: columns always travel inline (no schema-mode byte, no schema id).
    for col in &planner.columns {
        write_qwp_bytes(out, &name_bytes[col.name.0.as_range()]);
        out.push(wire_type_byte(col.kind, col.uses_null_bitmap(row_count)));
    }

    // Column payloads
    for col in &planner.columns {
        encode_column_from_cells(
            col,
            row_count,
            &planner.cells,
            &planner.symbol_dict,
            value_bytes,
            out,
        )?;
    }

    // Fill header
    let header = QwpMessageHeader {
        magic: *b"QWP1",
        version: QWP_VERSION_1,
        flags: 0,
        table_count: 1,
        payload_len: checked_qwp_u32(out.len() - payload_start, "datagram payload length")?,
    };
    header.write_to(&mut out[header_start..header_start + QWP_MESSAGE_HEADER_SIZE]);

    Ok(())
}

// --- Cell iteration helpers ---

/// Iterates non-null cells for a column via linked list.
struct CellIter<'a> {
    cells: &'a [CellRef],
    cursor: u32,
}

impl<'a> CellIter<'a> {
    fn new(cells: &'a [CellRef], head: u32) -> Self {
        Self {
            cells,
            cursor: head,
        }
    }
}

impl<'a> Iterator for CellIter<'a> {
    type Item = &'a CellRef;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor == CELL_END {
            return None;
        }
        let cell = &self.cells[self.cursor as usize];
        self.cursor = cell.next;
        Some(cell)
    }
}

/// Iterates all rows 0..row_count, yielding `Some(&CellRef)` for non-null
/// rows and `None` for gaps. Used for null bitmaps and non-nullable gap-filling.
struct GapFillIter<'a> {
    cells: &'a [CellRef],
    cursor: u32,
    next_non_null: u32,
    row: u32,
    row_count: u32,
}

impl<'a> GapFillIter<'a> {
    fn new(cells: &'a [CellRef], head: u32, row_count: usize) -> crate::Result<Self> {
        let next_non_null = if head != CELL_END {
            cells[head as usize].row_idx
        } else {
            u32::MAX
        };
        Ok(Self {
            cells,
            cursor: head,
            next_non_null,
            row: 0,
            row_count: checked_qwp_u32(row_count, "row group row count")?,
        })
    }
}

impl<'a> Iterator for GapFillIter<'a> {
    type Item = Option<&'a CellRef>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.row >= self.row_count {
            return None;
        }
        let result = if self.row == self.next_non_null {
            let cell = &self.cells[self.cursor as usize];
            self.cursor = cell.next;
            self.next_non_null = if self.cursor != CELL_END {
                self.cells[self.cursor as usize].row_idx
            } else {
                u32::MAX
            };
            Some(cell)
        } else {
            None
        };
        self.row += 1;
        Some(result)
    }
}

/// Encode a single column's payload by following the pre-indexed cell linked list.
/// O(cells_for_column) instead of O(rows * entries_per_row) name comparisons.
fn encode_column_from_cells(
    col: &ColumnStats,
    row_count: usize,
    cells: &[CellRef],
    symbol_dict: &[SymbolEntry],
    value_bytes: &[u8],
    out: &mut Vec<u8>,
) -> crate::Result<()> {
    let uses_null_bitmap = col.uses_null_bitmap(row_count);

    out.push(u8::from(uses_null_bitmap));

    // Dense GEOHASH needs the bitmap even for maxima, but every null bit is
    // known to be zero. Equality with the u32 count also proves GapFillIter's
    // row-count bound without traversing the cells.
    if uses_null_bitmap && col.non_null_count as usize == row_count {
        let end = checked_qwp_usize_add(out.len(), bitmap_bytes(row_count), "null bitmap size")?;
        out.resize(end, 0);
    } else if uses_null_bitmap {
        let mut packed = 0u8;
        let mut bit_idx = 0u8;
        for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
            if maybe_cell.is_none_or(|cell| cell_value_is_null(cell.value)) {
                packed |= 1 << bit_idx;
            }
            bit_idx += 1;
            if bit_idx == 8 {
                out.push(packed);
                packed = 0;
                bit_idx = 0;
            }
        }
        if bit_idx != 0 {
            out.push(packed);
        }
    }

    match col.kind {
        // Bool, I64 and F64 never use null bitmaps in QWP. Gaps are filled
        // with sentinels (false / i64::MIN / NaN) matching QuestDB's internal
        // storage, so no null bitmap is needed.
        ColumnKind::Bool => {
            debug_assert!(
                !uses_null_bitmap,
                "Bool columns must not use null bitmaps in QWP"
            );
            let mut packed = 0u8;
            let mut bit_idx = 0u8;
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                if maybe_cell.is_some_and(|c| matches!(c.value, ValueRef::Bool(true))) {
                    packed |= 1 << bit_idx;
                }
                bit_idx += 1;
                if bit_idx == 8 {
                    out.push(packed);
                    packed = 0;
                    bit_idx = 0;
                }
            }
            if bit_idx != 0 {
                out.push(packed);
            }
        }

        ColumnKind::I8 => {
            debug_assert!(
                !uses_null_bitmap,
                "I8 columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::I8(v)) => v,
                    _ => 0,
                };
                out.push(v as u8);
            }
        }

        ColumnKind::I16 => {
            debug_assert!(
                !uses_null_bitmap,
                "I16 columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::I16(v)) => v,
                    _ => 0,
                };
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        ColumnKind::I32 => {
            debug_assert!(
                !uses_null_bitmap,
                "I32 columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::I32(v)) => v,
                    _ => i32::MIN,
                };
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        ColumnKind::I64 => {
            debug_assert!(
                !uses_null_bitmap,
                "I64 columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::I64(v)) => v,
                    _ => i64::MIN,
                };
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        ColumnKind::F64 => {
            debug_assert!(
                !uses_null_bitmap,
                "F64 columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::F64(v)) => v,
                    _ => f64::NAN,
                };
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        ColumnKind::F32 => {
            debug_assert!(
                !uses_null_bitmap,
                "F32 columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::F32(v)) => v,
                    _ => f32::NAN,
                };
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        ColumnKind::TimestampMicros | ColumnKind::TimestampNanos => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::TimestampMicros(v) | ValueRef::TimestampNanos(v) = cell.value {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }

        ColumnKind::String => {
            let non_null_count = col.non_null_count as usize;
            let offsets_start = out.len();
            debug_assert!(
                non_null_count
                    .checked_add(1)
                    .and_then(|n| n.checked_mul(4))
                    .is_some()
            );
            let offset_count = checked_qwp_usize_add(non_null_count, 1, "string offset count")?;
            let offset_table_len = checked_qwp_usize_mul(offset_count, 4, "string offset table")?;
            let offsets_end =
                checked_qwp_usize_add(offsets_start, offset_table_len, "string offset table")?;
            out.resize(offsets_end, 0);
            out[offsets_start..offsets_start + 4].copy_from_slice(&0u32.to_le_bytes());

            let mut cumulative: usize = 0;
            let mut offset_idx = 1usize;
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::String(vs) = cell.value {
                    let text = &value_bytes[vs.0.as_range()];
                    out.extend_from_slice(text);
                    cumulative =
                        checked_qwp_usize_add(cumulative, text.len(), "string column bytes")?;
                    let offset_u32 = checked_qwp_u32(cumulative, "string column offset")?;
                    let pos = offsets_start + offset_idx * 4;
                    out[pos..pos + 4].copy_from_slice(&offset_u32.to_le_bytes());
                    offset_idx += 1;
                }
            }
        }

        ColumnKind::Decimal => {
            out.push(if col.decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                0
            } else {
                col.decimal_scale
            });
            for cell in CellIter::new(cells, col.cell_head) {
                match cell.value {
                    ValueRef::DecimalNull => {}
                    ValueRef::Decimal(decimal_value) => {
                        out.extend_from_slice(
                            &decimal_value.wire_bytes_with_scale(value_bytes, col.decimal_scale)?,
                        );
                    }
                    _ => {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "internal QWP type mismatch for decimal column"
                        ));
                    }
                }
            }
        }

        ColumnKind::Decimal64 => {
            out.push(if col.decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                0
            } else {
                col.decimal_scale
            });
            for cell in CellIter::new(cells, col.cell_head) {
                match cell.value {
                    ValueRef::Decimal64Null => {}
                    ValueRef::Decimal64(decimal_value) => {
                        let bytes =
                            decimal_value.wire_bytes_with_scale(value_bytes, col.decimal_scale)?;
                        let low = narrow_decimal_le_fits(&bytes, 8)
                            .ok_or_else(|| decimal_fit_error(64))?;
                        out.extend_from_slice(low);
                    }
                    _ => {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "internal QWP type mismatch for decimal64 column"
                        ));
                    }
                }
            }
        }

        ColumnKind::Decimal128 => {
            out.push(if col.decimal_scale == QWP_DECIMAL_SCALE_UNSET {
                0
            } else {
                col.decimal_scale
            });
            for cell in CellIter::new(cells, col.cell_head) {
                match cell.value {
                    ValueRef::Decimal128Null => {}
                    ValueRef::Decimal128(decimal_value) => {
                        let bytes =
                            decimal_value.wire_bytes_with_scale(value_bytes, col.decimal_scale)?;
                        let low = narrow_decimal_le_fits(&bytes, 16)
                            .ok_or_else(|| decimal_fit_error(128))?;
                        out.extend_from_slice(low);
                    }
                    _ => {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "internal QWP type mismatch for decimal128 column"
                        ));
                    }
                }
            }
        }

        ColumnKind::DoubleArray => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::DoubleArray(vs) = cell.value {
                    out.extend_from_slice(&value_bytes[vs.0.as_range()]);
                }
            }
        }

        ColumnKind::LongArray => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::LongArray(vs) = cell.value {
                    out.extend_from_slice(&value_bytes[vs.0.as_range()]);
                }
            }
        }

        ColumnKind::Uuid => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::Uuid(vs) = cell.value {
                    out.extend_from_slice(&value_bytes[vs.0.as_range()]);
                }
            }
        }

        ColumnKind::Long256 => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::Long256(vs) = cell.value {
                    out.extend_from_slice(&value_bytes[vs.0.as_range()]);
                }
            }
        }

        ColumnKind::Ipv4 => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::Ipv4(v) = cell.value {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }

        ColumnKind::Date => {
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::DateMillis(v) = cell.value {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }

        ColumnKind::Char => {
            debug_assert!(
                !uses_null_bitmap,
                "Char columns must not use null bitmaps in QWP"
            );
            for maybe_cell in GapFillIter::new(cells, col.cell_head, row_count)? {
                let v = match maybe_cell.map(|c| c.value) {
                    Some(ValueRef::Char(v)) => v,
                    _ => 0u16,
                };
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        ColumnKind::Binary => {
            let non_null_count = col.non_null_count as usize;
            let offsets_start = out.len();
            let offset_count = checked_qwp_usize_add(non_null_count, 1, "binary offset count")?;
            let offset_table_len = checked_qwp_usize_mul(offset_count, 4, "binary offset table")?;
            let offsets_end =
                checked_qwp_usize_add(offsets_start, offset_table_len, "binary offset table")?;
            out.resize(offsets_end, 0);
            out[offsets_start..offsets_start + 4].copy_from_slice(&0u32.to_le_bytes());

            let mut cumulative: usize = 0;
            let mut offset_idx = 1usize;
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::Binary(vs) = cell.value {
                    let payload = &value_bytes[vs.0.as_range()];
                    out.extend_from_slice(payload);
                    cumulative =
                        checked_qwp_usize_add(cumulative, payload.len(), "binary column bytes")?;
                    let offset_u32 = checked_qwp_u32(cumulative, "binary column offset")?;
                    let pos = offsets_start + offset_idx * 4;
                    out[pos..pos + 4].copy_from_slice(&offset_u32.to_le_bytes());
                    offset_idx += 1;
                }
            }
        }

        ColumnKind::Geohash => {
            write_qwp_varint(out, col.geohash_precision_bits as u64);
            let bytes_per_value = geohash_bytes_per_value(col.geohash_precision_bits);
            for cell in CellIter::new(cells, col.cell_head) {
                if let ValueRef::Geohash { bits, .. } = cell.value {
                    let le = bits.to_le_bytes();
                    out.extend_from_slice(&le[..bytes_per_value]);
                }
            }
        }

        ColumnKind::Symbol => {
            // Dictionary via linked list
            write_qwp_varint(out, col.dict_count as u64);
            let mut dict_cursor = col.dict_head;
            while dict_cursor != CELL_END {
                let de = &symbol_dict[dict_cursor as usize];
                write_qwp_bytes(out, &value_bytes[de.value.0.as_range()]);
                dict_cursor = de.next;
            }
            // Row indexes from pre-computed cell indexes (O(1) per cell)
            for cell in CellIter::new(cells, col.cell_head) {
                write_qwp_varint(out, cell.symbol_dict_idx as u64);
            }
        }
    }

    Ok(())
}

fn to_designated_ts(timestamp: Timestamp) -> DesignatedTs {
    match timestamp {
        Timestamp::Micros(ts) => DesignatedTs::Micros(ts.as_i64()),
        Timestamp::Nanos(ts) => DesignatedTs::Nanos(ts.as_i64()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress::{TimestampMicros, TimestampNanos};
    #[cfg(feature = "_sender-qwp-ws")]
    use crate::tests::qwp_decode::decode_ws_table_block;
    use crate::tests::qwp_decode::{DecodedDatagram, DecodedValue, decode_datagram};
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    fn exact_planner_len(planner: &RowGroupPlanner, table_name_len: usize) -> usize {
        if planner.row_count == 0 {
            return 0;
        }
        let mut total = base_datagram_len(table_name_len, planner.row_count, planner.columns.len());
        total += planner.total_schema_len;
        for col in &planner.columns {
            total += col.payload_len(planner.row_count).unwrap();
        }
        total
    }

    fn encoded_planner_len(
        planner: &RowGroupPlanner,
        name_bytes: &[u8],
        value_bytes: &[u8],
        table_name: &str,
    ) -> usize {
        let mut datagram = Vec::new();
        encode_row_group_from_scratch(
            planner,
            name_bytes,
            value_bytes,
            table_name.as_bytes(),
            &mut datagram,
        )
        .unwrap();
        datagram.len()
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn read_test_varint(bytes: &[u8], pos: &mut usize) -> u64 {
        let mut shift = 0;
        let mut value = 0u64;
        loop {
            let b = bytes[*pos];
            *pos += 1;
            value |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return value;
            }
            shift += 7;
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn read_test_bytes(bytes: &[u8], pos: &mut usize) -> Vec<u8> {
        let len = read_test_varint(bytes, pos) as usize;
        let out = bytes[*pos..*pos + len].to_vec();
        *pos += len;
        out
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn ws_delta_entries(message: &[u8]) -> (u64, Vec<Vec<u8>>, usize) {
        assert_eq!(&message[0..4], b"QWP1");
        assert_eq!(message[4], QWP_VERSION_1);
        assert_eq!(
            message[5] & QWP_FLAG_DELTA_SYMBOL_DICT,
            QWP_FLAG_DELTA_SYMBOL_DICT
        );
        assert_eq!(
            u32::from_le_bytes([message[8], message[9], message[10], message[11]]) as usize,
            message.len() - QWP_MESSAGE_HEADER_SIZE
        );

        let mut pos = QWP_MESSAGE_HEADER_SIZE;
        let delta_start = read_test_varint(message, &mut pos);
        let delta_count = read_test_varint(message, &mut pos);
        let mut entries = Vec::new();
        for _ in 0..delta_count {
            entries.push(read_test_bytes(message, &mut pos));
        }
        (delta_start, entries, pos)
    }

    /// Decoded cell of a single-row QWP/WS replay message, for the wire types
    /// exercised by the column-ordering test.
    #[cfg(feature = "_sender-qwp-ws")]
    #[derive(Debug, PartialEq)]
    enum WsTestCell {
        Bool(bool),
        I64(i64),
        Symbol(String),
    }

    /// Parses a single-table, single-row WS replay message and returns each
    /// column's name, wire type, and value in wire order.
    #[cfg(feature = "_sender-qwp-ws")]
    fn ws_single_row_columns(message: &[u8]) -> (String, Vec<(String, u8, WsTestCell)>) {
        let (delta_start, dict, mut pos) = ws_delta_entries(message);
        assert_eq!(delta_start, 0, "helper expects a full dictionary prefix");
        let table_count = u16::from_le_bytes([message[6], message[7]]) as usize;
        assert_eq!(table_count, 1, "helper expects exactly one table");

        let table_name = String::from_utf8(read_test_bytes(message, &mut pos)).unwrap();
        let row_count = read_test_varint(message, &mut pos);
        assert_eq!(row_count, 1, "helper expects exactly one row");
        let column_count = read_test_varint(message, &mut pos) as usize;

        let mut schema = Vec::with_capacity(column_count);
        for _ in 0..column_count {
            let name = String::from_utf8(read_test_bytes(message, &mut pos)).unwrap();
            let type_byte = message[pos];
            pos += 1;
            schema.push((name, type_byte));
        }

        let mut columns = Vec::with_capacity(column_count);
        for (name, type_byte) in schema {
            let uses_null_bitmap = message[pos];
            pos += 1;
            assert_eq!(
                uses_null_bitmap, 0,
                "helper expects a dense column for {name:?}"
            );
            let value = match type_byte {
                QWP_TYPE_BOOLEAN => {
                    let packed = message[pos];
                    pos += 1;
                    WsTestCell::Bool(packed & 1 == 1)
                }
                QWP_TYPE_LONG => {
                    let raw: [u8; 8] = message[pos..pos + 8].try_into().unwrap();
                    pos += 8;
                    WsTestCell::I64(i64::from_le_bytes(raw))
                }
                QWP_TYPE_SYMBOL => {
                    let id = read_test_varint(message, &mut pos) as usize;
                    WsTestCell::Symbol(String::from_utf8(dict[id].clone()).unwrap())
                }
                other => panic!("helper does not decode wire type {other:#04x}"),
            };
            columns.push((name, type_byte, value));
        }
        assert_eq!(pos, message.len());
        (table_name, columns)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_local_symbol_lookup_handles_hash_collisions() {
        let mut lookup = QwpWsLocalSymbolLookup::default();
        let mut dict = Vec::new();
        let mut data = Vec::new();
        let forced_hash = 7;

        let alpha_offset = data.len() as u32;
        data.extend_from_slice(b"alpha");
        dict.push(QwpWsSymbolEntry {
            offset: alpha_offset,
            len: 5,
        });
        lookup.insert(forced_hash, 0);

        let beta_offset = data.len() as u32;
        data.extend_from_slice(b"beta");
        dict.push(QwpWsSymbolEntry {
            offset: beta_offset,
            len: 4,
        });
        lookup.insert(forced_hash, 1);

        assert_eq!(lookup.get(forced_hash, b"alpha", &dict, &data), Some(0));
        assert_eq!(lookup.get(forced_hash, b"beta", &dict, &data), Some(1));
        assert_eq!(lookup.get(forced_hash, b"gamma", &dict, &data), None);

        lookup.remove(forced_hash, 1);

        assert_eq!(lookup.get(forced_hash, b"alpha", &dict, &data), Some(0));
        assert_eq!(lookup.get(forced_hash, b"beta", &dict, &data), None);

        lookup.remove(forced_hash, 0);

        assert_eq!(lookup.get(forced_hash, b"alpha", &dict, &data), None);
        assert!(lookup.buckets.is_empty());
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn decode_single_i64_column_ws_replay(message: &[u8]) -> Vec<(String, String, Vec<i64>)> {
        let (_, _, mut pos) = ws_delta_entries(message);
        let table_count = u16::from_le_bytes([message[6], message[7]]) as usize;
        let mut tables = Vec::with_capacity(table_count);
        for _ in 0..table_count {
            let table_name = String::from_utf8(read_test_bytes(message, &mut pos)).unwrap();
            let row_count = read_test_varint(message, &mut pos) as usize;
            let column_count = read_test_varint(message, &mut pos);
            assert_eq!(column_count, 1);
            let column_name = String::from_utf8(read_test_bytes(message, &mut pos)).unwrap();
            assert_eq!(message[pos], QWP_TYPE_LONG);
            pos += 1;
            assert_eq!(message[pos], 0, "test helper expects dense long column");
            pos += 1;

            let mut values = Vec::with_capacity(row_count);
            for _ in 0..row_count {
                let raw: [u8; 8] = message[pos..pos + 8].try_into().unwrap();
                pos += 8;
                values.push(i64::from_le_bytes(raw));
            }
            tables.push((table_name, column_name, values));
        }
        assert_eq!(pos, message.len());
        tables
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[derive(Clone, Copy)]
    struct PanicTableName(&'static str);

    #[cfg(feature = "_sender-qwp-ws")]
    impl AsRef<str> for PanicTableName {
        fn as_ref(&self) -> &str {
            self.0
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    impl<'a> TryFrom<PanicTableName> for TableName<'a> {
        type Error = crate::Error;

        fn try_from(_: PanicTableName) -> crate::Result<Self> {
            panic!("existing QWP/WS table names must not be revalidated")
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[derive(Clone, Copy)]
    struct PanicColumnName(&'static str);

    #[cfg(feature = "_sender-qwp-ws")]
    impl AsRef<str> for PanicColumnName {
        fn as_ref(&self) -> &str {
            self.0
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    impl<'a> TryFrom<PanicColumnName> for ColumnName<'a> {
        type Error = crate::Error;

        fn try_from(_: PanicColumnName) -> crate::Result<Self> {
            panic!("existing QWP/WS column names must not be revalidated")
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn add_trade_row(buf: &mut QwpBuffer, sym: &str, qty: i64) {
        buf.table("trades")
            .unwrap()
            .symbol("sym", sym)
            .unwrap()
            .column_i64("qty", qty)
            .unwrap()
            .at_now()
            .unwrap();
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PropTable {
        Trades,
        Quotes,
        Metrics,
        Audit,
    }

    impl PropTable {
        fn as_str(self) -> &'static str {
            match self {
                Self::Trades => "trades",
                Self::Quotes => "quotes",
                Self::Metrics => "metrics",
                Self::Audit => "audit",
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PropTsKind {
        Micros,
        Nanos,
    }

    #[derive(Clone, Debug)]
    struct PropSegmentConfig {
        table: PropTable,
        has_symbol: bool,
        has_bool: bool,
        has_i64: bool,
        has_f64: bool,
        has_string: bool,
        has_decimal: bool,
        decimal_scale: Option<u8>,
        has_array: bool,
        ts_kind: Option<PropTsKind>,
        designated_ts_kind: Option<PropTsKind>,
    }

    #[derive(Clone, Debug)]
    struct PropRow {
        symbol: Option<String>,
        bool_value: Option<bool>,
        i64_value: Option<i64>,
        f64_value: Option<f64>,
        string_value: Option<String>,
        decimal_value: Option<String>,
        array_values: Option<Vec<f64>>,
        ts_value: Option<i64>,
        designated_ts: Option<i64>,
        /// Number of non-symbol columns emitted before the symbol. Values past
        /// the number of present columns place the symbol last.
        symbol_offset: usize,
    }

    /// Maximum number of non-symbol columns emitted by [`apply_row`].
    const PROP_ROW_MAX_SYMBOL_OFFSET: usize = 7;

    #[derive(Clone, Debug)]
    struct PropSegment {
        config: PropSegmentConfig,
        rows: Vec<PropRow>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SemanticRow {
        table: String,
        fields: BTreeMap<String, SemanticValue>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum SemanticValue {
        Bool(bool),
        I64(i64),
        F64(u64),
        String(String),
        Decimal { scale: u8, unscaled_be: Vec<u8> },
        F64Array { shape: Vec<usize>, values: Vec<u64> },
        TimestampMicros(i64),
        TimestampNanos(i64),
        Null,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SemanticKind {
        Bool,
        I64,
        F64,
        String,
        Decimal,
        F64Array,
        TimestampMicros,
        TimestampNanos,
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct ActiveSegmentSchema {
        symbol: bool,
        bool_col: bool,
        i64_col: bool,
        f64_col: bool,
        string_col: bool,
        decimal_col: bool,
        decimal_scale: u8,
        array_col: bool,
        ts_col: Option<PropTsKind>,
        designated_ts: Option<PropTsKind>,
    }

    fn prop_table_strategy() -> BoxedStrategy<PropTable> {
        prop_oneof![
            Just(PropTable::Trades),
            Just(PropTable::Quotes),
            Just(PropTable::Metrics),
            Just(PropTable::Audit),
        ]
        .boxed()
    }

    fn prop_ts_kind_strategy() -> BoxedStrategy<PropTsKind> {
        prop_oneof![Just(PropTsKind::Micros), Just(PropTsKind::Nanos)].boxed()
    }

    fn prop_small_text(max_len: usize) -> BoxedStrategy<String> {
        proptest::string::string_regex(&format!("[a-z0-9_-]{{0,{max_len}}}"))
            .unwrap()
            .boxed()
    }

    fn prop_f64_strategy() -> BoxedStrategy<f64> {
        ((-500i32..=500), (0u8..=3))
            .prop_map(|(whole, frac)| f64::from(whole) + f64::from(frac) / 4.0)
            .boxed()
    }

    fn prop_decimal_scale_strategy() -> BoxedStrategy<u8> {
        (0u8..=3u8).boxed()
    }

    fn format_decimal_string(unscaled: i64, scale: u8) -> String {
        if scale == 0 {
            return unscaled.to_string();
        }

        let negative = unscaled < 0;
        let digits = unscaled.abs().to_string();
        let scale_usize = scale as usize;
        let mut out = String::new();
        if negative {
            out.push('-');
        }
        if digits.len() <= scale_usize {
            out.push_str("0.");
            for _ in 0..(scale_usize - digits.len()) {
                out.push('0');
            }
            out.push_str(&digits);
        } else {
            let split = digits.len() - scale_usize;
            out.push_str(&digits[..split]);
            out.push('.');
            out.push_str(&digits[split..]);
        }
        out
    }

    fn prop_decimal_string_with_scale(scale: u8) -> BoxedStrategy<String> {
        (-50_000i64..=50_000i64)
            .prop_map(move |unscaled| format_decimal_string(unscaled, scale))
            .boxed()
    }

    fn prop_row_count_strategy() -> BoxedStrategy<usize> {
        prop_oneof![
            8 => 1usize..=4usize,
            2 => 5usize..=8usize,
            1 => Just(15usize),
            1 => Just(16usize),
            1 => Just(17usize),
        ]
        .boxed()
    }

    fn prop_segment_config_strategy() -> BoxedStrategy<PropSegmentConfig> {
        (
            prop_table_strategy(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            prop_oneof![2 => Just(None), 1 => prop_ts_kind_strategy().prop_map(Some)],
            prop_oneof![2 => Just(None), 1 => prop_ts_kind_strategy().prop_map(Some)],
            prop_decimal_scale_strategy(),
        )
            .prop_map(
                |(
                    table,
                    has_symbol,
                    has_bool,
                    has_i64,
                    has_f64,
                    has_string,
                    has_decimal,
                    has_array,
                    ts_kind,
                    designated_ts_kind,
                    decimal_scale,
                )| PropSegmentConfig {
                    table,
                    has_symbol,
                    has_bool,
                    has_i64,
                    has_f64,
                    has_string,
                    has_decimal,
                    decimal_scale: has_decimal.then_some(decimal_scale),
                    has_array,
                    ts_kind,
                    designated_ts_kind,
                },
            )
            .prop_filter("segment must expose at least one actual field", |cfg| {
                cfg.has_symbol
                    || cfg.has_bool
                    || cfg.has_i64
                    || cfg.has_f64
                    || cfg.has_string
                    || cfg.has_decimal
                    || cfg.has_array
                    || cfg.ts_kind.is_some()
            })
            .boxed()
    }

    fn prop_row_strategy(cfg: PropSegmentConfig) -> BoxedStrategy<PropRow> {
        let symbol = if cfg.has_symbol {
            prop_oneof![
                1 => Just(None::<String>),
                3 => prop_small_text(8).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<String>).boxed()
        };
        let bool_value = if cfg.has_bool {
            prop_oneof![
                1 => Just(None::<bool>),
                3 => any::<bool>().prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<bool>).boxed()
        };
        let i64_value = if cfg.has_i64 {
            prop_oneof![
                1 => Just(None::<i64>),
                3 => (-2_000i64..=2_000).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<i64>).boxed()
        };
        let f64_value = if cfg.has_f64 {
            prop_oneof![
                1 => Just(None::<f64>),
                3 => prop_f64_strategy().prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<f64>).boxed()
        };
        let string_value = if cfg.has_string {
            prop_oneof![
                1 => Just(None::<String>),
                3 => prop_small_text(12).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<String>).boxed()
        };
        let decimal_value = if let Some(scale) = cfg.decimal_scale {
            prop_oneof![
                1 => Just(None::<String>),
                3 => prop_decimal_string_with_scale(scale).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<String>).boxed()
        };
        let array_values = if cfg.has_array {
            prop_oneof![
                1 => Just(None::<Vec<f64>>),
                3 => prop::collection::vec(prop_f64_strategy(), 0..=4).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<Vec<f64>>).boxed()
        };
        let ts_value = if cfg.ts_kind.is_some() {
            prop_oneof![
                1 => Just(None::<i64>),
                3 => (-2_000i64..=2_000).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<i64>).boxed()
        };
        let designated_ts = if cfg.designated_ts_kind.is_some() {
            prop_oneof![
                1 => Just(None::<i64>),
                3 => (0i64..=2_000).prop_map(Some),
            ]
            .boxed()
        } else {
            Just(None::<i64>).boxed()
        };

        (
            (
                symbol,
                bool_value,
                i64_value,
                f64_value,
                string_value,
                decimal_value,
                array_values,
                ts_value,
                designated_ts,
            ),
            0usize..=PROP_ROW_MAX_SYMBOL_OFFSET,
        )
            .prop_map(
                |(
                    (
                        symbol,
                        bool_value,
                        i64_value,
                        f64_value,
                        string_value,
                        decimal_value,
                        array_values,
                        ts_value,
                        designated_ts,
                    ),
                    symbol_offset,
                )| PropRow {
                    symbol,
                    bool_value,
                    i64_value,
                    f64_value,
                    string_value,
                    decimal_value,
                    array_values,
                    ts_value,
                    designated_ts,
                    symbol_offset,
                },
            )
            .prop_filter("row must commit at least one field", |row| {
                row.symbol.is_some()
                    || row.bool_value.is_some()
                    || row.i64_value.is_some()
                    || row.f64_value.is_some()
                    || row.string_value.is_some()
                    || row.decimal_value.is_some()
                    || row.array_values.is_some()
                    || row.ts_value.is_some()
            })
            .boxed()
    }

    fn prop_segment_strategy() -> BoxedStrategy<PropSegment> {
        prop_segment_config_strategy()
            .prop_flat_map(|cfg| {
                let row_strategy = prop_row_strategy(cfg.clone());
                let cfg_for_rows = cfg.clone();
                prop_row_count_strategy().prop_flat_map(move |row_count| {
                    let cfg_for_segment = cfg_for_rows.clone();
                    prop::collection::vec(row_strategy.clone(), row_count..=row_count).prop_map(
                        move |rows| PropSegment {
                            config: cfg_for_segment.clone(),
                            rows,
                        },
                    )
                })
            })
            .boxed()
    }

    fn prop_scenario_strategy(
        min_segments: usize,
        max_segments: usize,
    ) -> BoxedStrategy<Vec<PropSegment>> {
        prop::collection::vec(prop_segment_strategy(), min_segments..=max_segments)
            .prop_filter(
                "adjacent segments must not target the same table",
                |segments| {
                    !segments
                        .windows(2)
                        .any(|pair| pair[0].config.table == pair[1].config.table)
                },
            )
            .boxed()
    }

    fn prop_dense_nullable_row_strategy(cfg: PropSegmentConfig) -> BoxedStrategy<PropRow> {
        let symbol = if cfg.has_symbol {
            prop_small_text(8).prop_map(Some).boxed()
        } else {
            Just(None::<String>).boxed()
        };
        let string_value = if cfg.has_string {
            prop_small_text(12).prop_map(Some).boxed()
        } else {
            Just(None::<String>).boxed()
        };
        let decimal_value = if let Some(scale) = cfg.decimal_scale {
            prop_decimal_string_with_scale(scale).prop_map(Some).boxed()
        } else {
            Just(None::<String>).boxed()
        };
        let array_values = if cfg.has_array {
            prop::collection::vec(prop_f64_strategy(), 0..=4)
                .prop_map(Some)
                .boxed()
        } else {
            Just(None::<Vec<f64>>).boxed()
        };
        let ts_value = if cfg.ts_kind.is_some() {
            (0i64..=2_000).prop_map(Some).boxed()
        } else {
            Just(None::<i64>).boxed()
        };
        let designated_ts = if cfg.designated_ts_kind.is_some() {
            (0i64..=2_000).prop_map(Some).boxed()
        } else {
            Just(None::<i64>).boxed()
        };

        (
            symbol,
            string_value,
            decimal_value,
            array_values,
            ts_value,
            designated_ts,
            0usize..=PROP_ROW_MAX_SYMBOL_OFFSET,
        )
            .prop_map(
                |(
                    symbol,
                    string_value,
                    decimal_value,
                    array_values,
                    ts_value,
                    designated_ts,
                    symbol_offset,
                )| {
                    PropRow {
                        symbol,
                        bool_value: None,
                        i64_value: None,
                        f64_value: None,
                        string_value,
                        decimal_value,
                        array_values,
                        ts_value,
                        designated_ts,
                        symbol_offset,
                    }
                },
            )
            .boxed()
    }

    fn prop_dense_nullable_segment_strategy() -> BoxedStrategy<PropSegment> {
        (
            prop_table_strategy(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            prop_oneof![Just(None), prop_ts_kind_strategy().prop_map(Some)],
            prop_oneof![Just(None), prop_ts_kind_strategy().prop_map(Some)],
            prop_decimal_scale_strategy(),
        )
            .prop_map(
                |(
                    table,
                    has_symbol,
                    has_string,
                    has_decimal,
                    has_array,
                    ts_kind,
                    designated_ts_kind,
                    decimal_scale,
                )| PropSegmentConfig {
                    table,
                    has_symbol,
                    has_bool: false,
                    has_i64: false,
                    has_f64: false,
                    has_string,
                    has_decimal,
                    decimal_scale: has_decimal.then_some(decimal_scale),
                    has_array,
                    ts_kind,
                    designated_ts_kind,
                },
            )
            .prop_filter(
                "segment must include at least one Java-nullable column value",
                |cfg| {
                    cfg.has_symbol
                        || cfg.has_string
                        || cfg.has_decimal
                        || cfg.has_array
                        || cfg.ts_kind.is_some()
                },
            )
            .prop_flat_map(|cfg| {
                let row_strategy = prop_dense_nullable_row_strategy(cfg.clone());
                let cfg_for_rows = cfg.clone();
                prop_row_count_strategy().prop_flat_map(move |row_count| {
                    let cfg_for_segment = cfg_for_rows.clone();
                    prop::collection::vec(row_strategy.clone(), row_count..=row_count).prop_map(
                        move |rows| PropSegment {
                            config: cfg_for_segment.clone(),
                            rows,
                        },
                    )
                })
            })
            .boxed()
    }

    fn prop_decimal_scale_widening_pair_strategy() -> BoxedStrategy<(String, String)> {
        (
            0u8..=2u8,
            -5_000i64..=5_000i64,
            any::<bool>(),
            0i64..=5_000i64,
            1u8..=2u8,
            1u8..=9u8,
        )
            .prop_map(
                |(first_scale, first_unscaled, negative, base, extra_scale, tail_digit)| {
                    let first = format_decimal_string(first_unscaled, first_scale);
                    let later_scale = first_scale + extra_scale;
                    let mut later_unscaled =
                        base * 10i64.pow(u32::from(extra_scale)) + i64::from(tail_digit);
                    if negative {
                        later_unscaled = -later_unscaled;
                    }
                    let later = format_decimal_string(later_unscaled, later_scale);
                    (first, later)
                },
            )
            .boxed()
    }

    fn active_schema(segment: &PropSegment) -> ActiveSegmentSchema {
        let mut schema = ActiveSegmentSchema::default();
        for row in &segment.rows {
            schema.symbol |= row.symbol.is_some();
            schema.bool_col |= row.bool_value.is_some();
            schema.i64_col |= row.i64_value.is_some();
            schema.f64_col |= row.f64_value.is_some();
            schema.string_col |= row.string_value.is_some();
            if row.decimal_value.is_some() {
                schema.decimal_col = true;
                schema.decimal_scale = segment.config.decimal_scale.unwrap_or(0);
            }
            schema.array_col |= row.array_values.is_some();
            if row.ts_value.is_some() {
                schema.ts_col = segment.config.ts_kind;
            }
            if row.designated_ts.is_some() {
                schema.designated_ts = segment.config.designated_ts_kind;
            }
        }
        schema
    }

    fn apply_segments(buf: &mut QwpBuffer, segments: &[PropSegment]) {
        for segment in segments {
            for row in &segment.rows {
                apply_row(buf, segment, row);
            }
        }
    }

    fn apply_row(buf: &mut QwpBuffer, segment: &PropSegment, row: &PropRow) {
        buf.table(segment.config.table.as_str()).unwrap();

        fn emit_symbol_when_due(
            buf: &mut QwpBuffer,
            symbol: &mut Option<&str>,
            offset: usize,
            emitted: usize,
        ) {
            if emitted >= offset
                && let Some(value) = symbol.take()
            {
                buf.symbol("sym", value).unwrap();
            }
        }

        let mut symbol = row.symbol.as_deref();
        let mut emitted = 0usize;
        macro_rules! emit_column {
            ($call:expr) => {{
                $call;
                emitted += 1;
                emit_symbol_when_due(buf, &mut symbol, row.symbol_offset, emitted);
            }};
        }

        emit_symbol_when_due(buf, &mut symbol, row.symbol_offset, emitted);
        if let Some(value) = row.bool_value {
            emit_column!(buf.column_bool("flag", value).unwrap());
        }
        if let Some(value) = row.i64_value {
            emit_column!(buf.column_i64("qty", value).unwrap());
        }
        if let Some(value) = row.f64_value {
            emit_column!(buf.column_f64("px", value).unwrap());
        }
        if let Some(value) = row.string_value.as_deref() {
            emit_column!(buf.column_str("note", value).unwrap());
        }
        if let Some(value) = row.decimal_value.as_deref() {
            emit_column!(buf.column_dec("price", value).unwrap());
        }
        if let Some(values) = row.array_values.as_ref() {
            emit_column!(buf.column_arr("samples", values).unwrap());
        }
        if let Some(value) = row.ts_value {
            emit_column!(
                match segment.config.ts_kind.expect("ts value requires ts kind") {
                    PropTsKind::Micros => {
                        buf.column_ts("event_ts", TimestampMicros::new(value))
                            .unwrap();
                    }
                    PropTsKind::Nanos => {
                        buf.column_ts("event_ts", TimestampNanos::new(value))
                            .unwrap();
                    }
                }
            );
        }
        emit_symbol_when_due(buf, &mut symbol, row.symbol_offset, usize::MAX);

        if let Some(value) = row.designated_ts {
            match segment
                .config
                .designated_ts_kind
                .expect("designated ts value requires ts kind")
            {
                PropTsKind::Micros => buf.at(TimestampMicros::new(value)).unwrap(),
                PropTsKind::Nanos => buf.at(TimestampNanos::new(value)).unwrap(),
            }
        } else {
            buf.at_now().unwrap();
        }
    }

    fn semantic_rows_from_segments(segments: &[PropSegment]) -> Vec<SemanticRow> {
        let mut rows = Vec::new();
        for segment in segments {
            let schema = active_schema(segment);
            for row in &segment.rows {
                let mut fields = BTreeMap::new();
                if schema.symbol {
                    fields.insert(
                        "sym".to_owned(),
                        match &row.symbol {
                            Some(value) => SemanticValue::String(value.clone()),
                            None => SemanticValue::Null,
                        },
                    );
                }
                if schema.bool_col {
                    fields.insert(
                        "flag".to_owned(),
                        SemanticValue::Bool(row.bool_value.unwrap_or(false)),
                    );
                }
                if schema.i64_col {
                    fields.insert(
                        "qty".to_owned(),
                        SemanticValue::I64(row.i64_value.unwrap_or(i64::MIN)),
                    );
                }
                if schema.f64_col {
                    fields.insert(
                        "px".to_owned(),
                        SemanticValue::F64(row.f64_value.unwrap_or(f64::NAN).to_bits()),
                    );
                }
                if schema.string_col {
                    fields.insert(
                        "note".to_owned(),
                        match &row.string_value {
                            Some(value) => SemanticValue::String(value.clone()),
                            None => SemanticValue::Null,
                        },
                    );
                }
                if schema.decimal_col {
                    fields.insert(
                        "price".to_owned(),
                        match row.decimal_value.as_deref() {
                            Some(value) => semantic_decimal_from_text(value),
                            None => SemanticValue::Null,
                        },
                    );
                }
                if schema.array_col {
                    fields.insert(
                        "samples".to_owned(),
                        match row.array_values.as_ref() {
                            Some(values) => semantic_f64_array(values),
                            None => SemanticValue::Null,
                        },
                    );
                }
                if let Some(kind) = schema.ts_col {
                    fields.insert(
                        "event_ts".to_owned(),
                        match row.ts_value {
                            Some(value) => semantic_ts(kind, value),
                            None => SemanticValue::Null,
                        },
                    );
                }
                if let Some(kind) = schema.designated_ts {
                    fields.insert(
                        String::new(),
                        match row.designated_ts {
                            Some(value) => semantic_ts(kind, value),
                            None => SemanticValue::Null,
                        },
                    );
                }
                rows.push(SemanticRow {
                    table: segment.config.table.as_str().to_owned(),
                    fields,
                });
            }
        }
        rows
    }

    fn semantic_ts(kind: PropTsKind, value: i64) -> SemanticValue {
        match kind {
            PropTsKind::Micros => SemanticValue::TimestampMicros(value),
            PropTsKind::Nanos => SemanticValue::TimestampNanos(value),
        }
    }

    fn trim_signed_be(bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return vec![0];
        }
        let negative = bytes[0] & 0x80 != 0;
        let mut keep_from = 0usize;
        while keep_from < bytes.len() - 1 {
            let current = bytes[keep_from];
            let next = bytes[keep_from + 1];
            let should_trim = if negative {
                current == 0xFF && (next & 0x80) == 0x80
            } else {
                current == 0x00 && (next & 0x80) == 0x00
            };
            if should_trim {
                keep_from += 1;
            } else {
                break;
            }
        }
        bytes[keep_from..].to_vec()
    }

    fn semantic_decimal_from_text(value: &str) -> SemanticValue {
        let decimal = parse_decimal_text(value)
            .unwrap()
            .expect("finite generated decimal must parse");
        let mut be = decimal
            .wire_bytes_with_scale(decimal.scale)
            .unwrap()
            .to_vec();
        be.reverse();
        SemanticValue::Decimal {
            scale: decimal.scale,
            unscaled_be: trim_signed_be(&be),
        }
    }

    fn decoded_decimal_from_text_with_scale(value: &str, target_scale: u8) -> DecodedValue {
        let decimal = parse_decimal_text(value)
            .unwrap()
            .expect("finite generated decimal must parse");
        let mut be = decimal
            .wire_bytes_with_scale(target_scale)
            .unwrap()
            .to_vec();
        be.reverse();
        DecodedValue::Decimal {
            scale: target_scale,
            unscaled_be: trim_signed_be(&be),
        }
    }

    fn semantic_f64_array(values: &[f64]) -> SemanticValue {
        SemanticValue::F64Array {
            shape: vec![values.len()],
            values: values.iter().map(|value| value.to_bits()).collect(),
        }
    }

    fn semantic_rows_from_datagrams(datagrams: &[Vec<u8>]) -> Vec<SemanticRow> {
        let decoded = datagrams
            .iter()
            .map(|datagram| decode_datagram(datagram).unwrap())
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        let mut group_start = 0usize;
        while group_start < decoded.len() {
            let table_name = decoded[group_start].table.name.clone();
            let mut group_end = group_start + 1;
            while group_end < decoded.len() && decoded[group_end].table.name == table_name {
                group_end += 1;
            }
            let schema = semantic_group_schema(&decoded[group_start..group_end]);
            for datagram in &decoded[group_start..group_end] {
                let columns = &datagram.table.columns;
                for decoded_row in &datagram.table.rows {
                    let mut fields = BTreeMap::new();
                    for (column, value) in columns.iter().zip(decoded_row.iter().cloned()) {
                        fields.insert(column.name.clone(), semantic_value_from_decoded(value));
                    }
                    for (name, kind) in &schema {
                        fields
                            .entry(name.clone())
                            .or_insert_with(|| default_semantic_value(*kind));
                    }
                    rows.push(SemanticRow {
                        table: table_name.clone(),
                        fields,
                    });
                }
            }
            group_start = group_end;
        }
        rows
    }

    fn semantic_group_schema(
        decoded: &[crate::tests::qwp_decode::DecodedDatagram],
    ) -> BTreeMap<String, SemanticKind> {
        let mut schema = BTreeMap::new();
        for datagram in decoded {
            for (col_idx, column) in datagram.table.columns.iter().enumerate() {
                schema
                    .entry(column.name.clone())
                    .or_insert_with(|| infer_semantic_kind(datagram, col_idx));
            }
        }
        schema
    }

    fn infer_semantic_kind(
        datagram: &crate::tests::qwp_decode::DecodedDatagram,
        col_idx: usize,
    ) -> SemanticKind {
        for row in &datagram.table.rows {
            match &row[col_idx] {
                DecodedValue::Bool(_) => return SemanticKind::Bool,
                DecodedValue::I64(_) => return SemanticKind::I64,
                DecodedValue::F64(_) => return SemanticKind::F64,
                DecodedValue::Symbol(_) | DecodedValue::String(_) => return SemanticKind::String,
                DecodedValue::Decimal { .. } => return SemanticKind::Decimal,
                DecodedValue::F64Array { .. } => return SemanticKind::F64Array,
                DecodedValue::TimestampMicros(_) => return SemanticKind::TimestampMicros,
                DecodedValue::TimestampNanos(_) => return SemanticKind::TimestampNanos,
                DecodedValue::I8(_) | DecodedValue::I16(_) | DecodedValue::I32(_) => panic!(
                    "narrow integer columns are not exercised by qwp_prop tests; \
                     extend PropSegmentConfig if a narrow int column should be inferred"
                ),
                DecodedValue::Uuid { .. } | DecodedValue::Long256(_) | DecodedValue::Ipv4(_) => {
                    panic!("UUID/LONG256/IPv4 columns are not exercised by qwp_prop tests")
                }
                DecodedValue::DateMillis(_) | DecodedValue::Char(_) | DecodedValue::Binary(_) => {
                    panic!("DATE/CHAR/BINARY columns are not exercised by qwp_prop tests")
                }
                DecodedValue::Geohash { .. } => {
                    panic!("GEOHASH columns are not exercised by qwp_prop tests")
                }
                DecodedValue::I64Array { .. } => {
                    panic!("LONG_ARRAY columns are not exercised by qwp_prop tests")
                }
                DecodedValue::F32(_) => {
                    panic!("FLOAT columns are not exercised by qwp_prop tests")
                }
                DecodedValue::Null => {}
            }
        }
        panic!(
            "property schema inference saw all-null column {:?} in decoded datagram",
            datagram.table.columns[col_idx].name
        );
    }

    fn default_semantic_value(kind: SemanticKind) -> SemanticValue {
        match kind {
            SemanticKind::Bool => SemanticValue::Bool(false),
            SemanticKind::I64 => SemanticValue::I64(i64::MIN),
            SemanticKind::F64 => SemanticValue::F64(f64::NAN.to_bits()),
            SemanticKind::String => SemanticValue::Null,
            SemanticKind::Decimal => SemanticValue::Null,
            SemanticKind::F64Array => SemanticValue::Null,
            SemanticKind::TimestampMicros => SemanticValue::Null,
            SemanticKind::TimestampNanos => SemanticValue::Null,
        }
    }

    fn semantic_value_from_decoded(value: DecodedValue) -> SemanticValue {
        match value {
            DecodedValue::Bool(value) => SemanticValue::Bool(value),
            DecodedValue::Symbol(value) | DecodedValue::String(value) => {
                SemanticValue::String(value)
            }
            DecodedValue::I64(value) => SemanticValue::I64(value),
            DecodedValue::F64(value) => SemanticValue::F64(value.to_bits()),
            DecodedValue::Decimal { scale, unscaled_be } => {
                SemanticValue::Decimal { scale, unscaled_be }
            }
            DecodedValue::F64Array { shape, values } => SemanticValue::F64Array {
                shape,
                values: values.into_iter().map(f64::to_bits).collect(),
            },
            DecodedValue::TimestampMicros(value) => SemanticValue::TimestampMicros(value),
            DecodedValue::TimestampNanos(value) => SemanticValue::TimestampNanos(value),
            DecodedValue::I8(_) | DecodedValue::I16(_) | DecodedValue::I32(_) => {
                panic!("narrow integer columns are not exercised by qwp_prop tests")
            }
            DecodedValue::Uuid { .. } | DecodedValue::Long256(_) | DecodedValue::Ipv4(_) => {
                panic!("UUID/LONG256/IPv4 columns are not exercised by qwp_prop tests")
            }
            DecodedValue::DateMillis(_) | DecodedValue::Char(_) | DecodedValue::Binary(_) => {
                panic!("DATE/CHAR/BINARY columns are not exercised by qwp_prop tests")
            }
            DecodedValue::Geohash { .. } => {
                panic!("GEOHASH columns are not exercised by qwp_prop tests")
            }
            DecodedValue::I64Array { .. } => {
                panic!("LONG_ARRAY columns are not exercised by qwp_prop tests")
            }
            DecodedValue::F32(_) => {
                panic!("FLOAT columns are not exercised by qwp_prop tests")
            }
            DecodedValue::Null => SemanticValue::Null,
        }
    }

    fn java_dense_nullable_column_names(cfg: &PropSegmentConfig) -> Vec<&'static str> {
        let mut names = Vec::new();
        if cfg.has_symbol {
            names.push("sym");
        }
        if cfg.has_string {
            names.push("note");
        }
        if cfg.has_decimal {
            names.push("price");
        }
        if cfg.has_array {
            names.push("samples");
        }
        if cfg.ts_kind.is_some() {
            names.push("event_ts");
        }
        if cfg.designated_ts_kind.is_some() {
            names.push("");
        }
        names
    }

    fn encode_unsplit_single_segment(segment: &PropSegment) -> DecodedDatagram {
        let mut buf = QwpBuffer::new(512);
        apply_segments(&mut buf, std::slice::from_ref(segment));
        let datagrams = buf.encode_datagrams(usize::MAX).unwrap();
        assert_eq!(datagrams.len(), 1, "single segment should stay unsplit");
        decode_datagram(&datagrams[0]).unwrap()
    }

    fn total_rows(segments: &[PropSegment]) -> usize {
        segments.iter().map(|segment| segment.rows.len()).sum()
    }

    fn max_single_row_datagram_len(segments: &[PropSegment]) -> usize {
        let mut max_len = 0;
        for segment in segments {
            for row in &segment.rows {
                let one_row = PropSegment {
                    config: segment.config.clone(),
                    rows: vec![row.clone()],
                };
                let mut buf = QwpBuffer::new(127);
                apply_segments(&mut buf, &[one_row]);
                let datagram = buf.encode_datagrams(usize::MAX).unwrap();
                max_len = max_len.max(datagram[0].len());
            }
        }
        max_len
    }

    #[test]
    fn qwp_struct_sizes() {
        use std::mem::size_of;
        assert_eq!(size_of::<ValueRef>(), 16);
        assert_eq!(size_of::<CellRef>(), 32);
        assert_eq!(size_of::<EntryMeta>(), 24);
        assert_eq!(size_of::<RowMeta>(), 32);
        assert_eq!(size_of::<SymbolEntry>(), 32);
        assert_eq!(size_of::<ColumnStats>(), 72);
        assert_eq!(size_of::<ColumnUndo>(), 48);
        assert_eq!(size_of::<SymbolLookupUndo>(), 16);
        assert_eq!(size_of::<Option<DesignatedTs>>(), size_of::<DesignatedTs>());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            .. ProptestConfig::default()
        })]

        #[test]
        fn qwp_prop_encode_decode_roundtrip(
            segments in prop_scenario_strategy(1, 4),
        ) {
            let expected = semantic_rows_from_segments(&segments);
            let mut buf = QwpBuffer::new(127);
            apply_segments(&mut buf, &segments);

            prop_assert_eq!(buf.row_count(), total_rows(&segments));

            let datagrams = buf.encode_datagrams(usize::MAX).unwrap();
            let actual = semantic_rows_from_datagrams(&datagrams);
            prop_assert_eq!(actual, expected);

            let encoded_len: usize = datagrams.iter().map(Vec::len).sum();
            prop_assert_eq!(buf.len(), encoded_len);
        }

        #[test]
        fn qwp_prop_split_preserves_semantics(
            segments in prop_scenario_strategy(1, 4),
            extra in 0usize..64usize,
        ) {
            let mut buf = QwpBuffer::new(127);
            apply_segments(&mut buf, &segments);

            let unsplit = buf.encode_datagrams(usize::MAX).unwrap();
            let max_datagram_size = max_single_row_datagram_len(&segments) + extra;
            let split = buf.encode_datagrams(max_datagram_size).unwrap();

            prop_assert_eq!(
                semantic_rows_from_datagrams(&split),
                semantic_rows_from_datagrams(&unsplit),
            );

            let unsplit_len: usize = unsplit.iter().map(Vec::len).sum();
            prop_assert_eq!(buf.len(), unsplit_len);
        }

        #[test]
        fn qwp_prop_marker_rewind_restores_exact_datagrams(
            prefix in prop_scenario_strategy(0, 3),
            suffix in prop_scenario_strategy(1, 3),
        ) {
            prop_assume!(
                prefix.is_empty()
                    || suffix.is_empty()
                    || prefix.last().unwrap().config.table != suffix.first().unwrap().config.table
            );

            let prefix_expected = semantic_rows_from_segments(&prefix);
            let mut buf = QwpBuffer::new(127);
            apply_segments(&mut buf, &prefix);
            let before = buf.encode_datagrams(usize::MAX).unwrap();

            buf.set_marker().unwrap();
            apply_segments(&mut buf, &suffix);
            buf.rewind_to_marker().unwrap();

            let after = buf.encode_datagrams(usize::MAX).unwrap();
            prop_assert_eq!(&after, &before);
            prop_assert_eq!(semantic_rows_from_datagrams(&after), prefix_expected);

            let rewound_len: usize = after.iter().map(Vec::len).sum();
            prop_assert_eq!(buf.len(), rewound_len);
        }

        #[test]
        fn qwp_prop_java_dense_nullable_columns_skip_null_bitmaps(
            segment in prop_dense_nullable_segment_strategy(),
        ) {
            let decoded = encode_unsplit_single_segment(&segment);
            for name in java_dense_nullable_column_names(&segment.config) {
                let column = decoded
                    .table
                    .columns
                    .iter()
                    .find(|column| column.name == name)
                    .unwrap_or_else(|| panic!("missing expected column {name:?} in decoded datagram"));
                prop_assert!(
                    !column.nullable,
                    "Java QWP writer uses null_flag=0 when nullCount==0, but Rust emitted a bitmap for column {:?}",
                    name
                );
            }
        }

        #[test]
        fn qwp_prop_decimal_upscale_preserves_values(
            (small_scale, large_scale) in prop_decimal_scale_widening_pair_strategy(),
        ) {
            // The strategy yields (smaller-scale, larger-scale). Java parity
            // pins the column to the FIRST value's scale and rescales
            // subsequent values UP losslessly. So feed the LARGER-scale
            // value first (pins the column to that scale), then the smaller-
            // scale value which upscales without precision loss.
            let pinned_decimal = parse_decimal_text(large_scale.as_str())
                .unwrap()
                .expect("finite generated decimal must parse");

            let mut buf = QwpBuffer::new(512);
            buf.table("trades")
                .unwrap()
                .column_dec("price", large_scale.as_str())
                .unwrap()
                .at_now()
                .unwrap();

            buf.table("trades")
                .unwrap()
                .column_dec("price", small_scale.as_str())
                .unwrap()
                .at_now()
                .unwrap();

            let datagrams = buf.encode_datagrams(usize::MAX).unwrap();
            prop_assert_eq!(datagrams.len(), 1);

            let decoded = decode_datagram(&datagrams[0]).expect("datagram should decode");
            prop_assert_eq!(
                decoded.table.rows,
                vec![
                    vec![decoded_decimal_from_text_with_scale(large_scale.as_str(), pinned_decimal.scale)],
                    vec![decoded_decimal_from_text_with_scale(small_scale.as_str(), pinned_decimal.scale)],
                ],
            );
        }
    }

    #[test]
    fn qwp_checked_arena_offset_rejects_overflow() {
        let err = QwpBuffer::checked_arena_offset(u32::MAX as usize, 1, "name_bytes").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP name_bytes arena exceeds maximum")
        );

        let err =
            QwpBuffer::checked_arena_offset(u32::MAX as usize - 1, 2, "value_bytes").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP value_bytes arena exceeds maximum")
        );
    }

    #[test]
    fn qwp_decimal_failed_commit_restores_decimal_value_bytes_len() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.2")
            .unwrap();
        assert_eq!(buf.value_bytes.len(), QWP_DECIMAL_MAG_BYTES);
        let value_bytes_cap_before = buf.value_bytes.capacity();
        let price_name = buf.entries.last().unwrap().name;
        buf.entries.push(EntryMeta {
            name: price_name,
            value: ValueRef::Bool(true),
        });

        let err = buf.at_now().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/UDP column "price" changes type within a batched table"#
        );
        assert!(buf.pending.table.is_none());
        assert!(buf.is_empty());
        assert_eq!(buf.value_bytes.len(), 0);
        assert_eq!(buf.value_bytes.capacity(), value_bytes_cap_before);
    }

    #[test]
    fn qwp_decimal_marker_rewind_truncates_decimal_value_bytes() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.20")
            .unwrap();
        buf.at_now().unwrap();
        assert_eq!(buf.value_bytes.len(), QWP_DECIMAL_MAG_BYTES);

        buf.set_marker().unwrap();
        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.50")
            .unwrap();
        buf.at_now().unwrap();
        assert_eq!(buf.value_bytes.len(), QWP_DECIMAL_MAG_BYTES * 2);

        buf.rewind_to_marker().unwrap();
        assert_eq!(buf.row_count(), 1);
        assert_eq!(buf.value_bytes.len(), QWP_DECIMAL_MAG_BYTES);
    }

    #[test]
    fn qwp_decimal_clear_resets_value_bytes_but_retains_capacity() {
        let mut buf = QwpBuffer::new(127);

        for _ in 0..10 {
            buf.table("trades")
                .unwrap()
                .column_dec("price", "1.25")
                .unwrap()
                .at_now()
                .unwrap();
        }

        let value_bytes_cap_before = buf.value_bytes.capacity();
        assert!(value_bytes_cap_before > 0);
        assert_eq!(buf.value_bytes.len(), QWP_DECIMAL_MAG_BYTES * 10);

        buf.clear();
        assert_eq!(buf.value_bytes.len(), 0);
        assert_eq!(buf.value_bytes.capacity(), value_bytes_cap_before);
    }

    #[test]
    fn qwp_planner_checked_u16_rejects_overflow() {
        let err = RowGroupPlanner::checked_u16(u16::MAX as usize + 1, "column count").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("QWP/UDP column count exceeds maximum"));
    }

    #[test]
    fn qwp_checked_u32_helpers_reject_overflow() {
        let err = checked_qwp_u32(u32::MAX as usize + 1, "row metadata length").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP row metadata length exceeds maximum")
        );

        let err = checked_qwp_push_index(u32::MAX as usize, "planner cell count").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP planner cell count exceeds maximum")
        );
    }

    #[test]
    fn qwp_push_index_rejects_cell_end_collision() {
        let err =
            checked_qwp_push_index(CELL_END as usize, "symbol dictionary length").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP symbol dictionary length exceeds maximum")
        );
    }

    #[test]
    fn qwp_gap_fill_iter_rejects_row_count_overflow() {
        let err = match GapFillIter::new(&[], CELL_END, u32::MAX as usize + 1) {
            Ok(_) => panic!("expected row_count overflow to fail"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP row group row count exceeds maximum")
        );
    }

    #[test]
    fn qwp_string_payload_counter_rejects_overflow() {
        let string_value = ValueRef::String(ValueSlice(ByteSlice { offset: 0, len: 1 }));
        let mut col = ColumnStats::new(&EntryMeta {
            name: NameSlice(ByteSlice { offset: 0, len: 1 }),
            value: string_value,
        });
        col.variable_data_len = usize::MAX;

        let err = col.add_non_symbol_value(&string_value).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP string payload bytes exceeds maximum")
        );
    }

    #[test]
    fn qwp_symbol_payload_counters_reject_overflow() {
        let symbol_value = ValueRef::Symbol(ValueSlice(ByteSlice { offset: 0, len: 1 }));
        let mut planner = RowGroupPlanner::new();
        planner.columns.push(ColumnStats::new(&EntryMeta {
            name: NameSlice(ByteSlice { offset: 0, len: 1 }),
            value: symbol_value,
        }));
        planner.cells.push(CellRef {
            row_idx: 0,
            symbol_dict_idx: 0,
            next: CELL_END,
            value: symbol_value,
        });
        planner.columns[0].symbol_row_index_bytes = usize::MAX;

        let err = planner
            .add_symbol_value(0, 0, &symbol_value, b"a")
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP symbol row-index bytes exceeds maximum")
        );
    }

    #[test]
    fn qwp_symbol_dictionary_supports_more_than_u16_max_entries_per_segment() {
        let symbol_value = ValueRef::Symbol(ValueSlice(ByteSlice { offset: 0, len: 1 }));
        let mut planner = RowGroupPlanner::new();
        planner.columns.push(ColumnStats::new(&EntryMeta {
            name: NameSlice(ByteSlice { offset: 0, len: 1 }),
            value: symbol_value,
        }));
        planner.columns[0].dict_count = u16::MAX as u32;
        planner.cells.push(CellRef {
            row_idx: 0,
            symbol_dict_idx: 0,
            next: CELL_END,
            value: symbol_value,
        });

        planner.add_symbol_value(0, 0, &symbol_value, b"a").unwrap();

        assert_eq!(planner.columns[0].dict_count, u16::MAX as u32 + 1);
        assert_eq!(planner.columns[0].non_null_count, 1);
        assert_eq!(planner.symbol_dict.len(), 1);
        assert_eq!(
            planner.cells.last().unwrap().symbol_dict_idx,
            u16::MAX as u32
        );
    }

    #[test]
    fn qwp_long_column_names_do_not_undercount_datagram_size() {
        let long_name = "c".repeat(u16::MAX as usize + 1);
        let mut buf = QwpBuffer::new(long_name.len());
        buf.table("t")
            .unwrap()
            .column_i64(long_name.as_str(), 1)
            .unwrap();
        buf.at_now().unwrap();

        assert!(buf.len() > 1400);

        let err = buf.encode_datagrams(1400).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("single row exceeds maximum datagram size")
        );
    }

    #[test]
    fn qwp_flushes_segment_with_more_than_u16_max_distinct_symbols() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        for i in 0..=u16::MAX {
            buf.table("trades")
                .unwrap()
                .symbol("sym", i.to_string())
                .unwrap();
            buf.at_now().unwrap();
        }

        let mut datagram_count = 0usize;
        buf.flush_to_socket(&mut scratch, 1400, &mut |datagram| {
            datagram_count += 1;
            assert!(datagram.len() <= 1400);
            Ok(())
        })
        .unwrap();

        assert_eq!(buf.row_count(), u16::MAX as usize + 1);
        assert!(datagram_count > 1);
    }

    #[test]
    fn qwp_flushes_segment_with_exactly_u16_max_distinct_symbols() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        for i in 0..u16::MAX {
            buf.table("trades")
                .unwrap()
                .symbol("sym", i.to_string())
                .unwrap();
            buf.at_now().unwrap();
        }

        let mut datagram_count = 0usize;
        buf.flush_to_socket(&mut scratch, 1400, &mut |datagram| {
            datagram_count += 1;
            assert!(datagram.len() <= 1400);
            Ok(())
        })
        .unwrap();

        assert_eq!(buf.row_count(), u16::MAX as usize);
        assert!(datagram_count > 0);
    }

    #[test]
    fn qwp_size_hint_segment_planner_rejects_out_of_range_index() {
        let size_hint = QwpSizeHint::new();

        let err = size_hint.segment_planner(1).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            "internal error: missing cached planner for segment 1"
        );
    }

    #[test]
    fn qwp_planner_rollback_restores_symbol_hash_after_resize() {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        for i in 0..7 {
            buf.table("t")
                .unwrap()
                .symbol("s1", format!("v{i}"))
                .unwrap()
                .column_i64("x", i)
                .unwrap();
            buf.at_now().unwrap();
        }

        buf.table("t")
            .unwrap()
            .symbol("s1", "v7")
            .unwrap()
            .symbol("s2", "w0")
            .unwrap()
            .column_i64("x", 7)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("t")
            .unwrap()
            .symbol("s1", "v3")
            .unwrap()
            .symbol("s2", "w0")
            .unwrap()
            .column_i64("x", 8)
            .unwrap();
        buf.at_now().unwrap();

        for row in &buf.rows[..7] {
            planner
                .add_row(
                    row,
                    buf.entries_for_row(row),
                    &buf.name_bytes,
                    &buf.value_bytes,
                    "t".len(),
                )
                .unwrap();
        }

        let cp = planner.checkpoint();
        let resize_row = &buf.rows[7];
        planner
            .add_row(
                resize_row,
                buf.entries_for_row(resize_row),
                &buf.name_bytes,
                &buf.value_bytes,
                "t".len(),
            )
            .unwrap();
        assert_eq!(
            planner.current_len,
            encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "t",)
        );

        planner.rollback(cp);
        assert_eq!(
            planner.current_len,
            encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "t",)
        );

        let post_rollback_row = &buf.rows[8];
        planner
            .add_row(
                post_rollback_row,
                buf.entries_for_row(post_rollback_row),
                &buf.name_bytes,
                &buf.value_bytes,
                "t".len(),
            )
            .unwrap();
        assert_eq!(
            planner.current_len,
            encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "t",)
        );
    }

    #[test]
    fn qwp_single_row_with_designated_timestamp_encodes_header() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 4)
            .unwrap();
        buf.at(TimestampNanos::new(42)).unwrap();

        let datagrams = buf.encode_datagrams(1400).unwrap();
        assert_eq!(datagrams.len(), 1);
        let datagram = &datagrams[0];
        assert_eq!(&datagram[0..4], b"QWP1");
        assert_eq!(datagram[4], QWP_VERSION_1);
        assert_eq!(u16::from_le_bytes([datagram[6], datagram[7]]), 1);
        assert_eq!(
            u32::from_le_bytes([datagram[8], datagram[9], datagram[10], datagram[11]]) as usize,
            datagram.len() - QWP_MESSAGE_HEADER_SIZE
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_replay_reemits_dense_symbol_prefix_on_later_frame() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        add_trade_row(&mut buf, "BTC-USD", 1);
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        let first = scratch.message.clone();
        let (delta_start, entries, _) = ws_delta_entries(&first);
        assert_eq!(delta_start, 0);
        assert_eq!(entries, vec![b"BTC-USD".to_vec()]);

        buf.clear();
        add_trade_row(&mut buf, "BTC-USD", 2);
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        let second = scratch.message.clone();
        let (delta_start, entries, _) = ws_delta_entries(&second);
        assert_eq!(delta_start, 0);
        assert_eq!(
            entries,
            vec![b"BTC-USD".to_vec()],
            "replay frames must re-emit already-known symbols"
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_enforces_entry_cap() {
        let mut dict = SymbolGlobalDict::with_cap(3);
        assert!(dict.intern(b"a").unwrap().1);
        assert!(dict.intern(b"b").unwrap().1);
        assert!(dict.intern(b"c").unwrap().1);
        assert_eq!(dict.len(), 3);

        // A fourth distinct symbol is rejected once the cap is reached, with a
        // code distinct from `InvalidApiCall` so a caller can recognise a full
        // dictionary (retire the connection) without matching on the message.
        let err = dict.intern(b"d").unwrap_err();
        assert_eq!(err.code(), ErrorCode::SymbolDictFull);
        assert!(err.msg().contains("cap"), "{}", err.msg());

        // An already-interned symbol still resolves at the cap.
        let (id_a, is_new) = dict.intern(b"a").unwrap();
        assert!(!is_new);
        assert_eq!(id_a, 0);
        assert_eq!(dict.len(), 3);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_intern_rejects_symbols_above_the_persisted_entry_cap() {
        // A symbol larger than the persisted side-file's per-entry cap must be
        // rejected at ingestion (writer == reader), so it never gets an id, is
        // written ahead, or is ACKed -- otherwise the side-file reader would reject
        // it as torn on recovery and strand a dependent queued frame.
        let mut dict = SymbolGlobalDict::new();
        let max = MAX_PERSISTED_SYMBOL_ENTRY_LEN as usize;

        // Exactly at the cap is accepted (writer and reader both allow `==`).
        let at_cap = vec![b'a'; max];
        assert!(dict.intern(&at_cap).unwrap().1);

        // One byte over is rejected with InvalidApiCall.
        let over = vec![b'b'; max + 1];
        let err = dict.intern(&over).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("exceeding"), "{}", err.msg());
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_enforces_heap_byte_cap_independently_of_entry_and_per_entry_caps() {
        // The entry-count and per-entry caps do not bound the aggregate heap, so
        // intern enforces the connection heap cap separately. A small heap cap
        // exercises the path without interning 256 MiB; every entry here is well
        // under the per-entry cap and the count under the entry cap, so only the
        // heap cap can reject.
        let mut dict = SymbolGlobalDict::with_heap_cap(10);
        assert!(dict.intern(b"aaaaa").unwrap().1); // heap 5/10
        assert!(dict.intern(b"bbbbb").unwrap().1); // heap 10/10 -- exactly at the cap is accepted
        assert_eq!(dict.len(), 2);

        // A distinct symbol that would push the heap past the cap is rejected, and
        // gets no id.
        let err = dict.intern(b"c").unwrap_err();
        assert_eq!(err.code(), ErrorCode::SymbolDictFull);
        assert!(err.msg().contains("heap"), "{}", err.msg());
        assert_eq!(dict.len(), 2);

        // A duplicate does not grow the heap (it resolves before the cap check), so
        // it still interns at the cap.
        let (id, is_new) = dict.intern(b"aaaaa").unwrap();
        assert!(!is_new);
        assert_eq!(id, 0);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_rollback_restores_the_heap_counter() {
        // mark/rollback must restore heap_bytes in lockstep with entries/next_id --
        // a frame write-aheads its symbols, then on a publish failure rolls them
        // back and reuses the ids AND the freed heap budget for the next frame. If
        // the counter were not restored, the freed bytes would leak and a later
        // intern be wrongly rejected.
        let mut dict = SymbolGlobalDict::with_heap_cap(10);
        assert!(dict.intern(b"aaaaa").unwrap().1); // heap 5/10, id 0
        let mark = dict.mark();
        assert!(dict.intern(b"bbbbb").unwrap().1); // heap 10/10, id 1

        dict.rollback(mark); // discard "bbbbb": frees its id AND its 5 heap bytes
        assert_eq!(dict.len(), 1);

        // The freed 5 bytes are reusable: a fresh 5-byte symbol fits again at id 1.
        // (Were the counter stuck at 10, this would be wrongly rejected.)
        let (id, is_new) = dict.intern(b"ccccc").unwrap();
        assert!(is_new);
        assert_eq!(id, 1);

        // The cap is still enforced against the restored counter.
        let err = dict.intern(b"d").unwrap_err();
        assert_eq!(err.code(), ErrorCode::SymbolDictFull);
        assert!(err.msg().contains("heap"), "{}", err.msg());
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn decode_qwp_varint_rejects_overflowing_ten_byte_encodings() {
        // Boundary values round-trip through the writer + decoder unchanged.
        for v in [0u64, 1, 127, 128, u32::MAX as u64, u64::MAX - 1, u64::MAX] {
            let mut buf = Vec::new();
            write_qwp_varint(&mut buf, v);
            assert_eq!(
                decode_qwp_varint(&buf, 0),
                Some((v, buf.len())),
                "value {v}"
            );
        }

        // u64::MAX is a valid 10-byte encoding whose 10th byte's payload is 0x01
        // (only the low bit fits at shift 63).
        assert_eq!(
            decode_qwp_varint(
                &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],
                0
            ),
            Some((u64::MAX, 10))
        );

        // A 10th-byte payload > 1 overflows u64: reject, don't silently truncate to
        // a wrong value. Pre-fix this returned Some((0, 10)); the server rejects it.
        assert_eq!(
            decode_qwp_varint(
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
                0
            ),
            None
        );
        // Any higher payload bit on the 10th byte overflows too.
        assert_eq!(
            decode_qwp_varint(
                &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
                0
            ),
            None
        );
        // An 11th continuation byte is rejected regardless.
        assert_eq!(decode_qwp_varint(&[0x80; 11], 0), None);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_rollback_restores_below_cap() {
        let mut dict = SymbolGlobalDict::with_cap(2);
        assert!(dict.intern(b"a").unwrap().1);
        let mark = dict.mark();
        assert!(dict.intern(b"b").unwrap().1);
        // At the cap now; a new symbol is rejected.
        assert!(dict.intern(b"c").is_err());
        // Rolling back the second insert frees a slot.
        dict.rollback(mark);
        assert_eq!(dict.len(), 1);
        let (_, is_new) = dict.intern(b"c").unwrap();
        assert!(is_new);
        assert_eq!(dict.len(), 2);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_seed_recovers_entries_and_continues_ids() {
        // Producer-side recovery: seeding the dictionary from a persisted
        // side-file's `[len][utf8]...` region reproduces the recovered ids
        // (0..count) and continues above them, so a delta frame encoded after
        // recovery bases its `delta_start` on the recovered count -- not id 0.
        let mut dict = SymbolGlobalDict::new();
        // Two recovered entries: [len=1]"a", [len=2]"bb".
        dict.seed(&[1, b'a', 2, b'b', b'b'], 2).unwrap();
        assert_eq!(dict.next_id(), 2, "ids continue above the recovered count");
        assert_eq!(dict.entry(0), Some(&b"a"[..]));
        assert_eq!(dict.entry(1), Some(&b"bb"[..]));

        // A recovered symbol re-interns to its existing id (not a fresh one)...
        assert_eq!(dict.intern(b"a").unwrap(), (0, false));
        // ...and a genuinely new symbol continues at the recovered watermark.
        assert_eq!(dict.intern(b"c").unwrap(), (2, true));
        assert_eq!(dict.next_id(), 3);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_seed_rejects_corrupt_region_without_panicking() {
        // A torn / corrupt recovered side-file must surface as a recoverable
        // StoreResendRequired error, never a panic (which is a process abort
        // under the FFI `panic = "abort"` profile).

        // A length that overruns the buffer.
        let mut overrun = SymbolGlobalDict::new();
        let err = overrun.seed(&[9, b'x'], 1).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::StoreResendRequired);
        assert!(err.msg().contains("overruns buffer"), "msg: {}", err.msg());

        // A truncated length varint (continuation bit set, no further bytes).
        let mut truncated = SymbolGlobalDict::new();
        assert_eq!(
            truncated.seed(&[0x80], 1).unwrap_err().code(),
            crate::ErrorCode::StoreResendRequired
        );

        // An over-long (>= 10-byte) length varint would overflow the decode
        // shift; the guard must turn it into an error rather than a `<<` panic.
        let mut overlong = SymbolGlobalDict::new();
        assert_eq!(
            overlong.seed(&[0x80u8; 11], 1).unwrap_err().code(),
            crate::ErrorCode::StoreResendRequired
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_seed_rejects_an_over_cap_entry_length() {
        // Defence in depth: `intern` caps a symbol at MAX_PERSISTED_SYMBOL_ENTRY_LEN
        // before it is written, and the persisted side-file reader
        // (`qwp_ws_sfa_symbol_dict::open_existing`) caps it on recovery. `seed` must
        // enforce the same bound on the region it re-interns, so a corrupt / hostile
        // on-disk length claiming more than the cap becomes a recoverable
        // StoreResendRequired rather than a huge slice or a mis-registered symbol. The
        // cap is checked right after the length varint decodes, before the body is
        // indexed, so no oversized body is needed to exercise it.
        let mut entries = Vec::new();
        write_qwp_varint(&mut entries, MAX_PERSISTED_SYMBOL_ENTRY_LEN + 1);
        let mut dict = SymbolGlobalDict::new();
        let err = dict.seed(&entries, 1).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::StoreResendRequired);
        assert!(
            err.msg().contains("exceeds the maximum"),
            "msg: {}",
            err.msg()
        );
        assert_eq!(dict.next_id(), 0, "a rejected entry must not be interned");

        // A length exactly AT the cap clears the `> MAX` check (proving the boundary
        // is exclusive) and then fails on the buffer-overrun check because no body
        // follows -- still a clean StoreResendRequired, never a panic.
        let mut at_cap = Vec::new();
        write_qwp_varint(&mut at_cap, MAX_PERSISTED_SYMBOL_ENTRY_LEN);
        let mut dict2 = SymbolGlobalDict::new();
        let err2 = dict2.seed(&at_cap, 1).unwrap_err();
        assert_eq!(err2.code(), crate::ErrorCode::StoreResendRequired);
        assert!(
            err2.msg().contains("overruns buffer"),
            "msg: {}",
            err2.msg()
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_seed_rejects_duplicate_entries_from_a_torn_tail() {
        // A host/power-crash zero-extended tail parses as a run of empty
        // ([len=0]) entries. Deduping them silently would leave this producer
        // dict shorter than the driver's catch-up mirror (which trusts `count`),
        // desyncing the two so a later delta frame resolves ids to the wrong
        // symbols on the server. `seed` must reject the duplicate loudly instead.
        let mut torn = SymbolGlobalDict::new();
        // [len=1]"a" then TWO empty entries == a 2-byte zero tail after one real
        // symbol; `count` claims 3.
        let err = torn.seed(&[1, b'a', 0, 0], 3).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::StoreResendRequired);
        assert!(err.msg().contains("duplicate entry"), "msg: {}", err.msg());

        // A single legitimate empty symbol is still fine (it interns once, so the
        // producer count stays in step with the mirror).
        let mut ok = SymbolGlobalDict::new();
        ok.seed(&[1, b'a', 0], 2).unwrap();
        assert_eq!(ok.next_id(), 2);
        assert_eq!(ok.entry(1), Some(&b""[..]));
    }

    #[cfg(all(feature = "_sender-qwp-ws", feature = "arrow-ingress"))]
    #[test]
    fn arrow_dict_memo_reuses_table_and_clears_on_rollback() {
        let mut dict = SymbolGlobalDict::new();
        let mark = dict.mark();
        let identity = [(0x1000usize, 8usize), (0x2000usize, 24usize)];
        // The memo pins the values `ArrayData`; this test exercises only the
        // take/restore/rollback bookkeeping, so a placeholder array suffices.
        let pin = arrow::array::ArrayData::new_empty(&arrow::datatypes::DataType::Null);

        let (idx, mut table) = dict.take_arrow_dict_memo(&identity, &pin, 3).unwrap();
        assert_eq!(table, vec![u64::MAX; 3]);
        table[0] = 5;
        table[2] = 7;
        dict.restore_arrow_dict_memo(idx, table);

        // Same identity → cache hit: the stored table comes back verbatim.
        let (idx2, table2) = dict.take_arrow_dict_memo(&identity, &pin, 3).unwrap();
        assert_eq!(idx2, idx);
        assert_eq!(table2, vec![5, u64::MAX, 7]);
        dict.restore_arrow_dict_memo(idx2, table2);

        // A different values array → miss → fresh table.
        let other = [(0x9000usize, 8usize), (0x2000usize, 24usize)];
        let (_, fresh) = dict.take_arrow_dict_memo(&other, &pin, 2).unwrap();
        assert_eq!(fresh, vec![u64::MAX; 2]);

        // Rollback drops every memoised id.
        dict.rollback(mark);
        let (_, after_rollback) = dict.take_arrow_dict_memo(&identity, &pin, 3).unwrap();
        assert_eq!(after_rollback, vec![u64::MAX; 3]);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_seed_fills_to_the_cap_and_rejects_the_entry_past_it() {
        // `seed` re-interns every recovered entry, so the connection's entry cap
        // applies to RECOVERY exactly as it does to ingestion -- a fact with no
        // coverage until now, even though it decides whether a slot can be
        // reopened at all. A region holding exactly `cap` entries seeds cleanly;
        // the `cap + 1`-th is refused.
        //
        // The code is `SymbolDictFull`, NOT one of `seed`'s `StoreResendRequired`
        // corruption codes, and the distinction is the point: such a side-file is
        // perfectly well-formed, just bigger than this client will hold (written
        // by a higher-capped client, or sitting on the boundary). The two
        // recovery callers then diverge on it deliberately -- foreground fails
        // construction, the orphan drainer discards the rejected entries and arms
        // its mirror empty -- as argued in `seed`'s docs and pinned by the paired
        // tests it names.
        //
        // `symbol_dict_cap_matches_server_ceiling` pins the real cap at
        // 2_000_000; `with_cap` walks the same boundary without interning two
        // million symbols.
        fn region(count: usize) -> Vec<u8> {
            let mut region = Vec::new();
            for i in 0..count {
                let symbol = format!("s{i}");
                write_qwp_varint(&mut region, symbol.len() as u64);
                region.extend_from_slice(symbol.as_bytes());
            }
            region
        }

        const CAP: usize = 64;

        // Exactly at the cap: every recovered id is reproduced and ingestion
        // continues above them.
        let mut at_cap = SymbolGlobalDict::with_cap(CAP);
        at_cap.seed(&region(CAP), CAP as u32).unwrap();
        assert_eq!(at_cap.next_id(), CAP as u64);
        assert_eq!(at_cap.entry(0), Some(&b"s0"[..]));
        assert_eq!(at_cap.entry(CAP as u64 - 1), Some(b"s63".as_slice()));
        // ...and the dictionary is now full, so the first NEW symbol is refused
        // with the same code (the cap is on the dictionary, not on seeding).
        assert_eq!(
            at_cap.intern(b"fresh").unwrap_err().code(),
            crate::ErrorCode::SymbolDictFull
        );

        // One past the cap.
        let mut past_cap = SymbolGlobalDict::with_cap(CAP);
        let err = past_cap
            .seed(&region(CAP + 1), (CAP + 1) as u32)
            .unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::SymbolDictFull,
            "{}",
            err.msg()
        );
        assert!(err.msg().contains("entry cap"), "msg: {}", err.msg());
        assert_eq!(
            past_cap.next_id(),
            CAP as u64,
            "seed fails PART-WAY, leaving the entries before the cap interned -- \
             which is why a caller must never continue with the dictionary it \
             failed on: the next symbol it interned would take an id the stored \
             frames already reference"
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn symbol_dict_cap_matches_server_ceiling() {
        // Mirrors the server's ingress dictionary ceiling (2_000_000; the Java
        // reference client is being aligned to the same value in its own change);
        // a drift here would silently change the reconnect threshold and let the
        // client ship deltas the server rejects.
        assert_eq!(MAX_CONN_SYMBOL_DICT_SIZE, 2_000_000);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_replay_dense_prefix_includes_lower_symbol_ids() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        add_trade_row(&mut buf, "A", 1);
        add_trade_row(&mut buf, "B", 2);
        add_trade_row(&mut buf, "C", 3);
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        buf.clear();
        add_trade_row(&mut buf, "C", 4);
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        let replay = scratch.message.clone();
        let (delta_start, entries, _) = ws_delta_entries(&replay);
        assert_eq!(delta_start, 0);
        assert_eq!(
            entries,
            vec![b"A".to_vec(), b"B".to_vec(), b"C".to_vec()],
            "a frame referencing id 2 must carry the dense 0..=2 prefix"
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_allows_symbols_after_non_symbol_columns() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 4)
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_bool("active", true)
            .unwrap()
            .symbol("venue", "XNAS")
            .unwrap()
            .at_now()
            .unwrap();

        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        let (_, entries, _) = ws_delta_entries(&scratch.message);
        assert_eq!(entries, vec![b"ETH-USD".to_vec(), b"XNAS".to_vec()]);

        let (table_name, columns) = ws_single_row_columns(&scratch.message);
        assert_eq!(table_name, "trades");
        assert_eq!(
            columns,
            vec![
                ("qty".to_owned(), QWP_TYPE_LONG, WsTestCell::I64(4)),
                (
                    "sym".to_owned(),
                    QWP_TYPE_SYMBOL,
                    WsTestCell::Symbol("ETH-USD".to_owned()),
                ),
                (
                    "active".to_owned(),
                    QWP_TYPE_BOOLEAN,
                    WsTestCell::Bool(true),
                ),
                (
                    "venue".to_owned(),
                    QWP_TYPE_SYMBOL,
                    WsTestCell::Symbol("XNAS".to_owned()),
                ),
            ]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_replacing_rewind_point_drops_previous_snapshot() {
        let mut buf = QwpWsColumnarBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        buf.set_marker().unwrap();
        assert!(buf.snapshot.is_some());

        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        buf.set_marker().unwrap();
        assert!(
            buf.snapshot.is_some(),
            "capturing a new rewind point must keep exactly one active QWP/WS snapshot"
        );

        buf.table("trades")
            .unwrap()
            .symbol("sym", "SOL-USD")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();
        buf.rewind_to_marker().unwrap();
        assert_eq!(
            buf.row_count(),
            2,
            "rewind must restore the replacement marker, not the older snapshot"
        );
        assert!(
            buf.snapshot.is_none(),
            "successful rewind must release the consumed QWP/WS snapshot"
        );

        buf.set_marker().unwrap();
        assert!(buf.snapshot.is_some());
        buf.clear_marker();
        assert!(
            buf.snapshot.is_none(),
            "clearing the rewind point must release the QWP/WS snapshot"
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_cached_size_hint_matches_full_recompute_across_state_changes() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        assert_eq!(buf.len(), buf.recompute_len_slow());

        for i in 0..140 {
            let price = if i % 3 == 0 { "NaN" } else { "1.25" };
            buf.table("trades")
                .unwrap()
                .symbol("venue", format!("venue-{i}").as_str())
                .unwrap()
                .column_i64("qty", i)
                .unwrap()
                .column_dec("price", price)
                .unwrap()
                .at_now()
                .unwrap();
        }
        buf.table("quotes")
            .unwrap()
            .column_str("note", "first")
            .unwrap()
            .at_now()
            .unwrap();
        assert_eq!(buf.len(), buf.recompute_len_slow());

        let before_failed_row = buf.len();
        let err = buf
            .table("trades")
            .unwrap()
            .symbol("venue", "rolled-back")
            .unwrap()
            .column_str("qty", "wrong type")
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(buf.len(), before_failed_row);
        assert_eq!(buf.len(), buf.recompute_len_slow());

        buf.set_marker().unwrap();
        buf.table("trades")
            .unwrap()
            .symbol("venue", "after-marker")
            .unwrap()
            .column_i64("qty", 999)
            .unwrap()
            .column_dec("price", "2.50")
            .unwrap()
            .at_now()
            .unwrap();
        assert_eq!(buf.len(), buf.recompute_len_slow());
        buf.rewind_to_marker().unwrap();
        assert_eq!(buf.len(), before_failed_row);
        assert_eq!(buf.len(), buf.recompute_len_slow());

        let cloned = buf.clone();
        assert_eq!(cloned.len(), cloned.recompute_len_slow());
        buf.clear();
        assert_eq!(buf.len(), buf.recompute_len_slow());
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_size_hint_covers_encoded_frame_when_symbol_ids_widen() {
        // A frame carries each symbol cell as its connection-wide id. The
        // 500-value column comes first, so the other columns' ids start past
        // its own, and the connection may have interned symbols before.
        fn add_rows(buf: &mut QwpWsColumnarBuffer, rows: std::ops::Range<i64>) {
            for i in rows {
                let row = buf.table("trades").unwrap();
                row.symbol("ticker", format!("T{:03}", (i * 7919) % 500).as_str())
                    .unwrap();
                row.symbol(
                    "exchange",
                    ["NYSE", "NASDAQ", "ARCA", "BATS"][(i % 4) as usize],
                )
                .unwrap();
                row.symbol("side", ["buy", "sell"][((i / 3) % 2) as usize])
                    .unwrap();
                row.symbol("ccy", ["USD", "EUR", "GBP"][((i / 5) % 3) as usize])
                    .unwrap();
                if i % 3 != 0 {
                    row.symbol("venue", format!("V{}", (i / 7) % 8).as_str())
                        .unwrap();
                }
                row.column_f64("price", i as f64 * 0.5).unwrap();
                row.at_now().unwrap();
            }
        }

        fn assert_covers(
            buf: &QwpWsColumnarBuffer,
            global_dict: &mut SymbolGlobalDict,
            warm: usize,
            what: &str,
        ) {
            let mut scratch = QwpWsEncodeScratch::new();
            let mut out = Vec::new();
            buf.encode_ws_replay_message_with_defer(
                &mut out,
                &mut scratch,
                global_dict,
                QWP_VERSION_1,
                false,
                true,
            )
            .unwrap();
            assert!(
                out.len() <= buf.len(),
                "{what} after {warm} interned symbols: encoded {} bytes, size hint {}",
                out.len(),
                buf.len()
            );
        }

        for warm in [0usize, 127, 128, 16_383, 16_384] {
            let mut global_dict = SymbolGlobalDict::new();
            for i in 0..warm {
                global_dict.intern(format!("w{i:05}").as_bytes()).unwrap();
            }
            let mut buf = QwpWsColumnarBuffer::new(127);

            add_rows(&mut buf, 0..600);
            assert_covers(&buf, &mut global_dict, warm, "new symbols");

            buf.clear();
            add_rows(&mut buf, 600..1200);
            assert_covers(&buf, &mut global_dict, warm, "known symbols");

            let before_marker = buf.len();
            buf.set_marker().unwrap();
            add_rows(&mut buf, 1200..1201);
            buf.rewind_to_marker().unwrap();
            assert_eq!(buf.len(), before_marker);
            assert_covers(&buf, &mut global_dict, warm, "after a rewind");
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_one_frame_min_len_is_at_most_the_frame_on_a_new_and_a_known_connection() {
        // Rows of `columns` symbol columns, whose cell `column` of row `row`
        // holds `symbol(row, column)`, a double and a timestamp.
        fn rows(
            rows: usize,
            columns: usize,
            symbol: impl Fn(usize, usize) -> String,
        ) -> QwpWsColumnarBuffer {
            let mut buf = QwpWsColumnarBuffer::new(127);
            for row in 0..rows {
                buf.table("t").unwrap();
                for column in 0..columns {
                    buf.symbol(format!("s{column}").as_str(), symbol(row, column).as_str())
                        .unwrap();
                }
                buf.column_f64("price", row as f64 * 1.5).unwrap();
                buf.at(TimestampNanos::new(1_700_000_000_000_000_000 + row as i64))
                    .unwrap();
            }
            buf
        }

        fn frame_len(buf: &QwpWsColumnarBuffer, global_dict: &mut SymbolGlobalDict) -> usize {
            let mut out = Vec::new();
            buf.encode_ws_replay_message_with_defer(
                &mut out,
                &mut QwpWsEncodeScratch::new(),
                global_dict,
                QWP_VERSION_1,
                false,
                true,
            )
            .unwrap();
            out.len()
        }

        // Each buffer, and whether its symbols take ids below 128, which a
        // frame writes in one byte as the bound counts them.
        let buffers = [
            ("no symbols", rows(10_000, 0, |_, _| String::new()), true),
            (
                "10 symbols",
                rows(10_000, 1, |row, _| format!("S{}", row % 10)),
                true,
            ),
            (
                "5,000 symbols",
                rows(10_000, 1, |row, _| format!("S{}", row % 5_000)),
                false,
            ),
            (
                "8 columns of one symbol",
                rows(100, 8, |_, _| "a".into()),
                true,
            ),
            (
                "a symbol of 600 bytes",
                rows(100, 1, |_, _| "x".repeat(600)),
                true,
            ),
            (
                "10,000 symbols of 50 bytes",
                rows(10_000, 1, |row, _| format!("{row:050}")),
                false,
            ),
            (
                "4 columns of 1,000 symbols",
                rows(10_000, 4, |row, column| {
                    format!("{:020}", (row * 7 + column) % 1_000)
                }),
                false,
            ),
        ];
        for (what, buf, one_byte_ids) in &buffers {
            let mut global_dict = SymbolGlobalDict::new();
            for connection in ["a new connection", "a connection that knows the symbols"] {
                let min_len = buf.one_frame_min_len(global_dict.max_encoded_len());
                let frame_len = frame_len(buf, &mut global_dict);
                assert!(
                    min_len <= frame_len,
                    "{what} on {connection}: {min_len} above the frame of {frame_len}"
                );
                if *one_byte_ids {
                    assert_eq!(min_len, frame_len, "{what} on {connection}");
                }
            }
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_cached_size_hint_recomputes_only_dirty_tables() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for table in ["a", "b", "c"] {
            buf.table(table)
                .unwrap()
                .column_i64("value", 1)
                .unwrap()
                .at_now()
                .unwrap();
        }

        let expected = buf.recompute_len_slow();
        assert_eq!(buf.len(), expected);
        let recomputed = buf.size_hint_recomputed_tables();
        assert_eq!(recomputed, 3);
        assert_eq!(buf.len(), expected);
        assert_eq!(buf.size_hint_recomputed_tables(), recomputed);

        buf.table("b")
            .unwrap()
            .column_i64("value", 2)
            .unwrap()
            .at_now()
            .unwrap();
        assert_eq!(buf.len(), buf.recompute_len_slow());
        assert_eq!(buf.size_hint_recomputed_tables(), recomputed + 1);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_size_hint_stays_current_between_fields() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for cycle in 0..2 {
            for table in ["trades", "quotes"] {
                buf.table(table)
                    .unwrap()
                    .symbol("sym", "alpha")
                    .unwrap()
                    .column_i64("value", 1)
                    .unwrap()
                    .at_now()
                    .unwrap();
                assert_eq!(buf.len(), buf.recompute_len_slow());

                buf.table(table).unwrap();
                assert_eq!(buf.len(), buf.recompute_len_slow());
                buf.symbol("sym", "bravo").unwrap();
                assert_eq!(buf.len(), buf.recompute_len_slow());
                buf.column_i64("value", 2).unwrap();
                assert_eq!(buf.len(), buf.recompute_len_slow());
                buf.column_str("note", "new field").unwrap();
                assert_eq!(buf.len(), buf.recompute_len_slow());
                buf.at_now().unwrap();
                assert_eq!(buf.len(), buf.recompute_len_slow(), "cycle {cycle}");
            }
            buf.clear();
            assert_eq!(buf.len(), buf.recompute_len_slow());
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_cached_size_hint_retains_dirty_index_capacity() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        buf.table("trades")
            .unwrap()
            .column_i64("value", 1)
            .unwrap()
            .at_now()
            .unwrap();
        assert_eq!(buf.len(), buf.recompute_len_slow());
        let capacity = buf.size_hint_dirty_capacity();
        assert!(capacity >= 1);

        for value in 2..=10 {
            buf.clear();
            buf.table("trades")
                .unwrap()
                .column_i64("value", value)
                .unwrap()
                .at_now()
                .unwrap();
            assert_eq!(buf.len(), buf.recompute_len_slow());
            assert_eq!(buf.size_hint_dirty_capacity(), capacity);
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_clear_reuses_schema_without_keeping_row_state() {
        for table in ["trades", "quotes"] {
            let mut buf = QwpWsColumnarBuffer::new(6);
            buf.table("trades")
                .unwrap()
                .column_i64("v", 1)
                .unwrap()
                .at_now()
                .unwrap();
            buf.clear();
            assert!(buf.column_i64("v", 2).is_err());
            assert!(buf.table("").is_err());
            assert!(buf.table("too_long").is_err());
            assert!(buf.is_empty());
            buf.table(table)
                .unwrap()
                .column_i64("v", 2)
                .unwrap()
                .at_now()
                .unwrap();

            let mut expected = QwpWsColumnarBuffer::new(6);
            expected
                .table(table)
                .unwrap()
                .column_i64("v", 2)
                .unwrap()
                .at_now()
                .unwrap();
            assert_eq!(ws_replay_bytes(&mut buf), ws_replay_bytes(&mut expected));
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_schema_replaces_rolled_back_column_type() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let mut expected = buf.clone();

        buf.table("trades")
            .unwrap()
            .column_str("discarded", "value")
            .unwrap();
        assert!(buf.column_bool("qty", true).is_err());
        assert_eq!(ws_replay_bytes(&mut buf), ws_replay_bytes(&mut expected));

        for buffer in [&mut buf, &mut expected] {
            buffer
                .table("trades")
                .unwrap()
                .column_bool("discarded", false)
                .unwrap()
                .column_i64("qty", 2)
                .unwrap()
                .at_now()
                .unwrap();
        }
        assert_eq!(ws_replay_bytes(&mut buf), ws_replay_bytes(&mut expected));
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_clear_drops_the_rewind_point() {
        for api in ["marker", "bookmark"] {
            let mut buf = QwpWsColumnarBuffer::new(127);
            buf.table("t")
                .unwrap()
                .column_i64("v", 1)
                .unwrap()
                .at_now()
                .unwrap();
            let bookmark = if api == "marker" {
                buf.set_marker().unwrap();
                None
            } else {
                Some(buf.bookmark().unwrap())
            };
            buf.table("t")
                .unwrap()
                .column_i64("v", 2)
                .unwrap()
                .at_now()
                .unwrap();
            buf.clear();

            // The marker is simply gone; a bookmark handle outlives the clear
            // and is rejected by generation.
            let (err, expected) = match bookmark {
                Some(bookmark) => (
                    buf.rewind_to_bookmark(bookmark).unwrap_err(),
                    "Bookmark is stale",
                ),
                None => (buf.rewind_to_marker().unwrap_err(), "No marker set"),
            };
            assert_eq!(err.code(), ErrorCode::InvalidApiCall, "{api}");
            assert!(
                err.msg().contains(expected),
                "{api}: a cleared buffer has no rewind point: {err}"
            );
            assert_eq!(buf.row_count(), 0, "{api}: the clear stands");
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_clear_bookmark_drops_only_current_snapshot() {
        let mut buf = QwpWsColumnarBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let stale = buf.bookmark().unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        let current = buf.bookmark().unwrap();

        buf.clear_bookmark(stale);
        assert!(
            buf.snapshot.is_some(),
            "clearing a stale bookmark must not release the current QWP/WS snapshot"
        );

        buf.clear_bookmark(current);
        assert!(
            buf.snapshot.is_none(),
            "clearing the current bookmark must release the QWP/WS snapshot"
        );
    }

    /// Encodes `buf` as a WS replay frame against a fresh connection symbol
    /// dictionary, so two buffers holding the same rows encode identically,
    /// symbol delta section included.
    #[cfg(feature = "_sender-qwp-ws")]
    fn ws_replay_bytes(buf: &mut QwpWsColumnarBuffer) -> Vec<u8> {
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        scratch.message.clone()
    }

    /// A rewind must unwind every row appended after the mark, not only the
    /// last one.
    ///
    /// `row_count()` alone cannot see a partial rewind: it is a table-level
    /// counter that the restore assigns directly, so it reads correct even
    /// when the column buffers still hold the discarded cells. The decisive
    /// check is the encoded frame -- a rewound buffer must serialise
    /// byte-for-byte like one that only ever held the surviving rows.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_unwinds_every_row_after_the_mark() {
        // Written before the mark: must survive untouched.
        fn write_kept_rows(buf: &mut QwpWsColumnarBuffer) {
            buf.table("trades")
                .unwrap()
                .symbol("sym", "ETH-USD")
                .unwrap()
                .at(TimestampNanos::new(1_700_000_000_000_000_000))
                .unwrap();
            buf.table("quotes")
                .unwrap()
                .column_i64("bid", 10)
                .unwrap()
                .at(TimestampNanos::new(1_700_000_000_000_000_001))
                .unwrap();
        }

        // Written after it: several rows per table, so the rewind spans more
        // than one row of each; a column that did not exist at the mark; a
        // table that did not exist at all; and new symbol values, which must
        // not survive in the column dictionary either.
        fn write_discarded_rows(buf: &mut QwpWsColumnarBuffer) {
            for i in 0..3i64 {
                buf.table("trades")
                    .unwrap()
                    .symbol("sym", format!("BTC-USD-{i}").as_str())
                    .unwrap()
                    .column_str("note", "added after the mark")
                    .unwrap()
                    .at(TimestampNanos::new(1_700_000_001_000_000_000 + i))
                    .unwrap();
                buf.table("quotes")
                    .unwrap()
                    .column_i64("bid", 200 + i)
                    .unwrap()
                    .at(TimestampNanos::new(1_700_000_002_000_000_000 + i))
                    .unwrap();
                buf.table("late_table")
                    .unwrap()
                    .column_i64("v", i)
                    .unwrap()
                    .at(TimestampNanos::new(1_700_000_003_000_000_000 + i))
                    .unwrap();
            }
        }

        let mut reference = QwpWsColumnarBuffer::new(127);
        write_kept_rows(&mut reference);
        let expected = ws_replay_bytes(&mut reference);

        // Both rewind surfaces share one capture/restore path.
        for api in ["marker", "bookmark"] {
            let mut buf = QwpWsColumnarBuffer::new(127);
            write_kept_rows(&mut buf);

            let bookmark = if api == "marker" {
                buf.set_marker().unwrap();
                None
            } else {
                Some(buf.bookmark().unwrap())
            };

            write_discarded_rows(&mut buf);
            assert_eq!(buf.row_count(), 11, "{api}: rows before the rewind");

            match bookmark {
                Some(bookmark) => buf.rewind_to_bookmark(bookmark).unwrap(),
                None => buf.rewind_to_marker().unwrap(),
            }

            assert_eq!(buf.row_count(), 2, "{api}: only the pre-mark rows survive");
            assert_eq!(
                ws_replay_bytes(&mut buf),
                expected,
                "{api}: a rewound buffer must encode exactly the pre-mark rows; \
                 discarded cells, symbols and columns must not reach the wire"
            );
        }
    }

    /// A rewind must leave the buffer exactly as if the discarded rows had
    /// never been appended -- for every column kind, at every mark position.
    ///
    /// Column state is spread across a per-kind cell vector, a slice arena, a
    /// symbol dictionary with its lookup, and the counters the size hint
    /// reads. Unwinding all of them is what makes a rewound buffer
    /// indistinguishable from one that only ever held the surviving rows, so
    /// that is what this asserts: same encoded bytes, same size hint, both
    /// right after the rewind and after appending past it.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_matches_a_buffer_without_the_discarded_rows() {
        // Each row writes a different subset of the columns, so columns end up
        // with sparse nulls and differing non-null counts, and the symbol
        // column mixes repeated values with fresh dictionary entries.
        fn write_row(buf: &mut QwpWsColumnarBuffer, table: &str, i: i64) {
            let samples = vec![1.0_f64, i as f64];
            let counts = vec![1_i64, i];
            let row = buf.table(table).unwrap();
            row.symbol("sym", format!("sym-{}", i % 3).as_str())
                .unwrap();
            if i % 2 == 0 {
                row.column_bool("flag", i % 4 == 0).unwrap();
                row.column_i8("i8", i as i8).unwrap();
                row.column_i16("i16", i as i16).unwrap();
                row.column_i64("qty", i).unwrap();
                row.column_str("note", format!("note-{i}").as_str())
                    .unwrap();
                row.column_binary("blob", &[i as u8, 0xff]).unwrap();
                row.column_long256("hash", &[i as u8; 32]).unwrap();
            }
            if i % 3 == 0 {
                row.column_f32("f32", i as f32 + 0.25).unwrap();
                row.column_f64("px", i as f64 + 0.5).unwrap();
                row.column_dec("price", format!("{i}.25").as_str()).unwrap();
                row.column_dec64("fee", format!("{i}.5").as_str()).unwrap();
                row.column_dec128("notional", format!("{i}.75").as_str())
                    .unwrap();
                row.column_uuid("id", i as u64, 7).unwrap();
                row.column_arr("samples", &samples).unwrap();
            }
            if i % 5 != 0 {
                row.column_i32("i32", i as i32).unwrap();
                row.column_char("ch", u16::from(b'q')).unwrap();
                row.column_ipv4("ip", i as u32).unwrap();
                row.column_date("day", i).unwrap();
                row.column_geohash("g", 7, 5).unwrap();
                row.column_arr("counts", &counts).unwrap();
                row.column_ts("event_ts", TimestampMicros::new(i)).unwrap();
            }
            row.at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                .unwrap();
        }

        // A cleared buffer keeps its schema, so the kept rows land in columns
        // the batch before already shaped. Most column state is reset by the
        // clear; the geohash precision is not, and a rewind has to restore it
        // too. Only row 0 skips the geohash column, so the restore is
        // exercised by the `kept 1` cases.
        fn prime_then_clear(buf: &mut QwpWsColumnarBuffer) {
            for table in ["trades", "quotes"] {
                buf.table(table)
                    .unwrap()
                    .symbol("sym", "primed")
                    .unwrap()
                    .column_geohash("g", 7, 25)
                    .unwrap()
                    .column_dec("price", "9.125")
                    .unwrap()
                    .at(TimestampNanos::new(1_600_000_000_000_000_000))
                    .unwrap();
            }
            buf.clear();
        }

        for kept_rows in 1..=3i64 {
            for discarded_rows in [1i64, 2, 4] {
                for start in ["fresh", "cleared"] {
                    for api in ["marker", "bookmark"] {
                        let mut reference = QwpWsColumnarBuffer::new(127);
                        if start == "cleared" {
                            prime_then_clear(&mut reference);
                        }
                        for i in 0..kept_rows {
                            write_row(&mut reference, "trades", i);
                            write_row(&mut reference, "quotes", i);
                        }
                        let expected = ws_replay_bytes(&mut reference);
                        let expected_len = reference.len();

                        let mut buf = QwpWsColumnarBuffer::new(127);
                        if start == "cleared" {
                            prime_then_clear(&mut buf);
                        }
                        for i in 0..kept_rows {
                            write_row(&mut buf, "trades", i);
                            write_row(&mut buf, "quotes", i);
                        }

                        let bookmark = if api == "marker" {
                            buf.set_marker().unwrap();
                            None
                        } else {
                            Some(buf.bookmark().unwrap())
                        };

                        for i in kept_rows..kept_rows + discarded_rows {
                            write_row(&mut buf, "trades", i);
                            write_row(&mut buf, "quotes", i);
                            // A table that did not exist at the mark at all.
                            write_row(&mut buf, "late_table", i);
                        }
                        // Fold the size hint now, so the rewind has to refresh
                        // it rather than inherit the appends' dirty marks.
                        assert!(
                            buf.len() > expected_len,
                            "{api}: the discarded rows must grow the size hint"
                        );

                        match bookmark {
                            Some(bookmark) => buf.rewind_to_bookmark(bookmark).unwrap(),
                            None => buf.rewind_to_marker().unwrap(),
                        }

                        let case = format!(
                            "{api}, {start} start, kept {kept_rows}, discarded {discarded_rows}"
                        );
                        assert_eq!(
                            buf.row_count(),
                            reference.row_count(),
                            "{case}: row count after the rewind"
                        );
                        assert_eq!(
                            buf.len(),
                            buf.recompute_len_slow(),
                            "{case}: the cached size hint must match a full recompute"
                        );
                        assert_eq!(
                            buf.len(),
                            expected_len,
                            "{case}: size hint after the rewind"
                        );
                        assert_eq!(
                            ws_replay_bytes(&mut buf),
                            expected,
                            "{case}: a rewound buffer must encode exactly the surviving rows"
                        );

                        // Fixed-width kinds encode by walking row indexes, so a
                        // leftover cell past the row count is invisible above. It
                        // only shows once a new row lands on its index, so write
                        // one more row per table with values no discarded row
                        // held, and re-create the table the rewind removed.
                        let next = 100 + kept_rows;
                        for table in ["trades", "quotes", "late_table"] {
                            write_row(&mut reference, table, next);
                            write_row(&mut buf, table, next);
                        }
                        assert_eq!(
                            buf.len(),
                            buf.recompute_len_slow(),
                            "{case}: size hint after appending past the rewind"
                        );
                        assert_eq!(
                            buf.len(),
                            reference.len(),
                            "{case}: size hint after appending past the rewind"
                        );
                        assert_eq!(
                            ws_replay_bytes(&mut buf),
                            ws_replay_bytes(&mut reference),
                            "{case}: rows appended after a rewind must land on \
                         clean row indexes in every column"
                        );
                    }
                }
            }
        }
    }

    /// A rewind may run while a row is open: nothing gates it on the row
    /// boundary, and a caller that hits an error mid-row is exactly who
    /// reaches for it. The open row's cells must go with the committed ones,
    /// whether the row sits in a table the mark knew or in one created after
    /// it, and the buffer must come back on a row boundary.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_discards_an_open_row() {
        fn write_committed(buf: &mut QwpWsColumnarBuffer, i: i64) {
            buf.table("trades")
                .unwrap()
                .symbol("sym", format!("sym-{i}").as_str())
                .unwrap()
                .column_i64("qty", i)
                .unwrap()
                .at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                .unwrap();
        }

        for api in ["marker", "bookmark"] {
            for open_table in ["trades", "late_table"] {
                let mut reference = QwpWsColumnarBuffer::new(127);
                write_committed(&mut reference, 0);
                write_committed(&mut reference, 1);

                let mut buf = QwpWsColumnarBuffer::new(127);
                write_committed(&mut buf, 0);
                let bookmark = if api == "marker" {
                    buf.set_marker().unwrap();
                    None
                } else {
                    Some(buf.bookmark().unwrap())
                };

                // A committed row past the mark, then a row left open with a
                // new symbol and a column the mark never saw.
                write_committed(&mut buf, 5);
                buf.table(open_table)
                    .unwrap()
                    .symbol("sym", "open")
                    .unwrap()
                    .column_str("note", "never committed")
                    .unwrap();
                let case = format!("{api}, open row in {open_table}");
                assert_eq!(buf.row_count(), 2, "{case}: an open row is not counted");

                match bookmark {
                    Some(bookmark) => buf.rewind_to_bookmark(bookmark).unwrap(),
                    None => buf.rewind_to_marker().unwrap(),
                }

                assert_eq!(buf.row_count(), 1, "{case}: only the pre-mark row survives");
                let err = buf.column_i64("qty", 9).unwrap_err();
                assert_eq!(
                    err.code(),
                    ErrorCode::InvalidApiCall,
                    "{case}: the rewound buffer is back on a row boundary"
                );

                write_committed(&mut buf, 1);
                assert_eq!(
                    buf.len(),
                    buf.recompute_len_slow(),
                    "{case}: the cached size hint must match a full recompute"
                );
                assert_eq!(buf.len(), reference.len(), "{case}: size hint");
                assert_eq!(
                    ws_replay_bytes(&mut buf),
                    ws_replay_bytes(&mut reference),
                    "{case}: the open row must leave nothing behind"
                );
            }
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_recomputes_only_the_tables_it_unwound() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for table in ["a", "b", "c"] {
            buf.table(table)
                .unwrap()
                .column_i64("value", 1)
                .unwrap()
                .at_now()
                .unwrap();
        }
        assert_eq!(buf.len(), buf.recompute_len_slow());
        let recomputed = buf.size_hint_recomputed_tables();

        buf.set_marker().unwrap();
        buf.rewind_to_marker().unwrap();
        assert_eq!(buf.len(), buf.recompute_len_slow());
        assert_eq!(
            buf.size_hint_recomputed_tables(),
            recomputed,
            "a rewind that discards nothing leaves every table valid"
        );

        buf.set_marker().unwrap();
        for i in 0..3 {
            buf.table("b")
                .unwrap()
                .column_i64("value", i)
                .unwrap()
                .at_now()
                .unwrap();
        }
        buf.rewind_to_marker().unwrap();
        assert_eq!(buf.len(), buf.recompute_len_slow());
        assert_eq!(
            buf.size_hint_recomputed_tables(),
            recomputed + 1,
            "only the table the rewind unwound is recomputed"
        );
    }

    /// The decimal scale is pinned by the first non-null value a column sees.
    /// A rewind that discards that value must unpin it, and one that keeps it
    /// must not, so that the next value encodes against the right scale.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_keeps_decimal_scale_pinned_by_surviving_rows() {
        fn write_dec(buf: &mut QwpWsColumnarBuffer, value: &str) {
            buf.table("trades")
                .unwrap()
                .column_dec("price", value)
                .unwrap()
                .at_now()
                .unwrap();
        }

        // Every non-null value is discarded: the scale unpins, and "1.23"
        // pins scale 2 afresh.
        let mut reference = QwpWsColumnarBuffer::new(127);
        write_dec(&mut reference, "NaN");
        write_dec(&mut reference, "1.23");

        let mut buf = QwpWsColumnarBuffer::new(127);
        write_dec(&mut buf, "NaN");
        buf.set_marker().unwrap();
        write_dec(&mut buf, "1.2");
        write_dec(&mut buf, "3.4");
        buf.rewind_to_marker().unwrap();
        write_dec(&mut buf, "1.23");
        assert_eq!(ws_replay_bytes(&mut buf), ws_replay_bytes(&mut reference));

        // The pinning value survives: scale 2 stays pinned and "5.6" is
        // rescaled to it, exactly as if the discarded rows had never been
        // written. An unpinned column would let "5.6" pin scale 1 instead,
        // which "1.25" cannot be encoded at.
        let mut reference = QwpWsColumnarBuffer::new(127);
        write_dec(&mut reference, "1.25");
        write_dec(&mut reference, "5.6");

        let mut buf = QwpWsColumnarBuffer::new(127);
        write_dec(&mut buf, "1.25");
        buf.set_marker().unwrap();
        write_dec(&mut buf, "3.4");
        write_dec(&mut buf, "NaN");
        buf.rewind_to_marker().unwrap();
        write_dec(&mut buf, "5.6");
        assert_eq!(ws_replay_bytes(&mut buf), ws_replay_bytes(&mut reference));
    }

    /// A geohash column keeps its precision across a clear, so a reused
    /// column that no row writes still encodes the precision the server's
    /// column has. The first value of the next batch repins it -- and a rewind
    /// that discards that value must put back the precision it displaced,
    /// otherwise the surviving all-null column advertises a precision no row
    /// ever asked for and the server rejects the batch.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_restores_the_precision_a_discarded_row_repinned() {
        fn write_geohash(buf: &mut QwpWsColumnarBuffer, precision_bits: u8) {
            buf.table("trades")
                .unwrap()
                .column_geohash("g", 7, precision_bits)
                .unwrap()
                .at_now()
                .unwrap();
        }

        fn write_without_geohash(buf: &mut QwpWsColumnarBuffer) {
            buf.table("trades")
                .unwrap()
                .column_i64("n", 1)
                .unwrap()
                .at_now()
                .unwrap();
        }

        for api in ["marker", "bookmark"] {
            let mut reference = QwpWsColumnarBuffer::new(127);
            write_geohash(&mut reference, 25);
            reference.clear();
            write_without_geohash(&mut reference);

            let mut buf = QwpWsColumnarBuffer::new(127);
            write_geohash(&mut buf, 25);
            buf.clear();
            write_without_geohash(&mut buf);

            let bookmark = if api == "marker" {
                buf.set_marker().unwrap();
                None
            } else {
                Some(buf.bookmark().unwrap())
            };
            write_geohash(&mut buf, 5);
            match bookmark {
                Some(bookmark) => buf.rewind_to_bookmark(bookmark).unwrap(),
                None => buf.rewind_to_marker().unwrap(),
            }

            assert_eq!(
                ws_replay_bytes(&mut buf),
                ws_replay_bytes(&mut reference),
                "{api}: a rewound all-null geohash column must keep the \
                 precision it carried at the mark"
            );

            // The repin is undone, not disabled: the next batch still sets its
            // own precision.
            write_geohash(&mut buf, 5);
            write_geohash(&mut reference, 5);
            assert_eq!(
                ws_replay_bytes(&mut buf),
                ws_replay_bytes(&mut reference),
                "{api}: a row appended after the rewind must repin the precision"
            );
        }
    }

    /// A rewind that discards only rows without a geohash value must leave a
    /// reused column's retained precision alone. Nothing repinned it in this
    /// batch, so there is nothing to restore: resetting it to the value it
    /// held before its first-ever batch would encode precision 0, which the
    /// server rejects.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rewind_without_geohash_rows_keeps_retained_precision() {
        fn write_without_geohash(buf: &mut QwpWsColumnarBuffer) {
            buf.table("trades")
                .unwrap()
                .column_i64("n", 1)
                .unwrap()
                .at_now()
                .unwrap();
        }

        for api in ["marker", "bookmark"] {
            let mut buf = QwpWsColumnarBuffer::new(127);
            buf.table("trades")
                .unwrap()
                .column_geohash("g", 7, 25)
                .unwrap()
                .at_now()
                .unwrap();
            buf.clear();
            write_without_geohash(&mut buf);

            let bookmark = if api == "marker" {
                buf.set_marker().unwrap();
                None
            } else {
                Some(buf.bookmark().unwrap())
            };
            write_without_geohash(&mut buf);
            match bookmark {
                Some(bookmark) => buf.rewind_to_bookmark(bookmark).unwrap(),
                None => buf.rewind_to_marker().unwrap(),
            }

            let (row_count, _, precision) = ws_first_geohash_header(&ws_replay_bytes(&mut buf));
            assert_eq!(row_count, 1, "{api}: the rewind must keep the first row");
            assert_eq!(
                precision, 25,
                "{api}: a rewind that discards no geohash value must keep the \
                 retained precision"
            );
        }
    }

    /// The mid-row error rollback reaches the same column unwind as a rewind,
    /// through the mark `table()` took at the start of the row. A row that
    /// repins a reused geohash column and then fails must leave the retained
    /// precision in place, or the next batch's all-null column encodes the
    /// precision the failed row asked for.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_failed_row_restores_the_precision_it_repinned() {
        fn write_geohash(buf: &mut QwpWsColumnarBuffer, precision_bits: u8) {
            buf.table("pos")
                .unwrap()
                .column_geohash("g", 7, precision_bits)
                .unwrap()
                .at_now()
                .unwrap();
        }

        fn write_without_geohash(buf: &mut QwpWsColumnarBuffer) {
            buf.table("pos")
                .unwrap()
                .column_i64("n", 1)
                .unwrap()
                .at_now()
                .unwrap();
        }

        let mut reference = QwpWsColumnarBuffer::new(127);
        write_geohash(&mut reference, 25);
        reference.clear();
        write_without_geohash(&mut reference);

        let mut buf = QwpWsColumnarBuffer::new(127);
        write_geohash(&mut buf, 25);
        buf.clear();
        buf.table("pos").unwrap().column_geohash("g", 7, 5).unwrap();
        let err = buf.column_i64("g", 1).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        write_without_geohash(&mut buf);

        let bytes = ws_replay_bytes(&mut buf);
        let (_, _, precision) = ws_first_geohash_header(&bytes);
        assert_eq!(
            precision, 25,
            "a failed row's repin must not outlive its rollback"
        );
        assert_eq!(bytes, ws_replay_bytes(&mut reference));
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_clear_resets_decimal_scale_for_reused_column() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.2")
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        buf.clear();

        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.23")
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .expect("clear() must let the next batch repin the decimal scale");
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rollback_last_decimal_resets_scale_for_reused_column() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_dec("price", "NaN")
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.2")
            .unwrap();
        let err = buf.column_i64("price", 1).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);

        buf.table("trades")
            .unwrap()
            .column_dec("price", "1.23")
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .expect("rollback must let the next value repin the decimal scale");
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_clear_resets_geohash_precision_for_reused_column() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("pos")
            .unwrap()
            .column_geohash("g", 7, 5)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        buf.clear();

        buf.table("pos")
            .unwrap()
            .column_geohash("g", 7, 6)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .expect("clear() must let the next batch repin the geohash precision");
    }

    /// Parse a single-table WS replay message whose first column is a GEOHASH
    /// and return `(row_count, uses_null_bitmap, precision_bits)` read straight
    /// off the wire.
    #[cfg(feature = "_sender-qwp-ws")]
    fn ws_first_geohash_header(message: &[u8]) -> (u64, bool, u64) {
        let (_, _, mut pos) = ws_delta_entries(message);
        let table_count = u16::from_le_bytes([message[6], message[7]]) as usize;
        assert_eq!(table_count, 1, "helper expects exactly one table");
        let _table_name = read_test_bytes(message, &mut pos);
        let row_count = read_test_varint(message, &mut pos);
        let column_count = read_test_varint(message, &mut pos);
        assert!(column_count >= 1);
        // Inline schema: (name, wire-type byte) per column, all up front.
        let mut types = Vec::with_capacity(column_count as usize);
        for _ in 0..column_count {
            let _name = read_test_bytes(message, &mut pos);
            types.push(message[pos]);
            pos += 1;
        }
        assert_eq!(types[0], QWP_TYPE_GEOHASH, "first column must be a geohash");
        // Data section, column 0: null-flag, optional bitmap, precision varint.
        let uses_null_bitmap = message[pos];
        pos += 1;
        if uses_null_bitmap == 1 {
            pos += row_count.div_ceil(8) as usize;
        }
        let precision = read_test_varint(message, &mut pos);
        (row_count, uses_null_bitmap == 1, precision)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_byte_aligned_geohash_uses_bitmap_and_wide_values_are_accepted() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("pos")
            .unwrap()
            .column_geohash("g", 0xff, 8)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        assert_eq!(ws_first_geohash_header(&scratch.message), (1, true, 8));

        buf.clear();
        buf.table("pos").unwrap();
        buf.column_geohash("g", 32, 5).unwrap().at_now().unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        assert_eq!(ws_first_geohash_header(&scratch.message), (1, false, 5));
    }

    /// Regression for the QWP/WS fuzz failure "invalid GeoHash precision: 0".
    ///
    /// The column-major buffer retains columns across flushes. A geohash
    /// column pinned in one batch and then omitted from a later batch (reused
    /// buffer) must still encode a *valid* precision for its all-null rows —
    /// resetting the pinned precision to the sentinel `0` made the server
    /// reject the frame.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_reused_geohash_omitted_in_next_batch_keeps_valid_precision() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        // Batch 1: pin the geohash precision (25) on table "pos".
        buf.table("pos")
            .unwrap()
            .column_geohash("g", 0x1AB_CDEF, 25)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        // Reuse the buffer: clear() retains the geohash column but empties rows.
        buf.clear();

        // Batch 2: same table, geohash omitted (only an i64 column is set). The
        // retained, all-null geohash column is still serialized.
        buf.table("pos")
            .unwrap()
            .column_i64("n", 7)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        let (row_count, _, precision) = ws_first_geohash_header(&scratch.message);
        assert_eq!(row_count, 1);
        assert_eq!(
            precision, 25,
            "retained all-null geohash column must keep a valid precision, not reset to 0"
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rollback_last_geohash_resets_precision_for_reused_column() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("pos").unwrap().column_geohash("g", 7, 5).unwrap();
        let err = buf.column_i64("g", 1).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);

        buf.table("pos")
            .unwrap()
            .column_geohash("g", 7, 6)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .expect("rollback must let the next value repin the geohash precision");
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_bookmark_rejects_cross_buffer_use_after_clone() {
        let mut original = QwpWsColumnarBuffer::new(127);

        original
            .table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let original_bookmark = original.bookmark().unwrap();

        let mut cloned = original.clone();
        cloned
            .table("trades")
            .unwrap()
            .symbol("sym", "SOL-USD")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .column_bool("discarded", true)
            .unwrap()
            .at_now()
            .unwrap();

        let err = cloned.rewind_to_bookmark(original_bookmark).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            "Can't rewind to the bookmark: Bookmark does not belong to this buffer."
        );

        cloned.rewind_to_marker().unwrap();
        assert_eq!(cloned.row_count(), 1);
        assert_eq!(ws_replay_bytes(&mut cloned), ws_replay_bytes(&mut original));

        original
            .table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        original.rewind_to_bookmark(original_bookmark).unwrap();
        assert_eq!(original.row_count(), 1);

        let clone_bookmark = cloned.bookmark().unwrap();
        cloned
            .table("trades")
            .unwrap()
            .symbol("sym", "ADA-USD")
            .unwrap()
            .column_i64("qty", 4)
            .unwrap()
            .at_now()
            .unwrap();
        cloned.rewind_to_bookmark(clone_bookmark).unwrap();
        assert_eq!(cloned.row_count(), 1);
        assert_eq!(ws_replay_bytes(&mut cloned), ws_replay_bytes(&mut original));
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_existing_names_skip_validation() {
        let mut buf = QwpWsColumnarBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .column_i64("a", 1)
            .unwrap()
            .column_i64("b", 2)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table(PanicTableName("trades"))
            .unwrap()
            .column_i64(PanicColumnName("b"), 3)
            .unwrap()
            .column_i64(PanicColumnName("a"), 4)
            .unwrap()
            .at_now()
            .unwrap();

        assert_eq!(buf.row_count(), 2);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_new_names_still_validate_and_rollback() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        let err = buf.table("bad?").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidName);

        buf.table("trades").unwrap();
        let err = buf.column_i64("bad?", 1).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidName);

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![("trades".to_owned(), "qty".to_owned(), vec![3])]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_duplicate_column_with_different_type_errors() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();
        let err = buf.column_bool("QTY", true).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/WebSocket column "QTY" changes type within a batched table"#
        );

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![("trades".to_owned(), "qty".to_owned(), vec![3])]
        );
    }

    /// Symbol lookup for `table.column`. The column must be a symbol.
    #[cfg(feature = "_sender-qwp-ws")]
    fn symbol_lookup<'a>(
        buf: &'a QwpWsColumnarBuffer,
        table: &str,
        column: &str,
    ) -> &'a QwpWsLocalSymbolLookup {
        let table_buf = buf
            .tables
            .iter()
            .find(|candidate| candidate.table_name == table.as_bytes())
            .unwrap_or_else(|| panic!("missing table {table}"));
        let column_buf = table_buf
            .columns
            .iter()
            .find(|candidate| candidate.name == column.as_bytes())
            .unwrap_or_else(|| panic!("missing column {column}"));
        match &column_buf.values {
            QwpWsColumnValues::Symbol { lookup, .. } => lookup,
            _ => panic!("column {column} is not a symbol"),
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_single_symbol_promotes_index_and_survives_rollback_and_clear() {
        fn values(column: &QwpWsColumnBuffer) -> Vec<Vec<u8>> {
            let QwpWsColumnValues::Symbol {
                cells, dict, data, ..
            } = &column.values
            else {
                unreachable!()
            };
            cells
                .iter()
                .map(|cell| {
                    symbol_entry_bytes(dict, data, cell.local_id)
                        .unwrap()
                        .to_vec()
                })
                .collect()
        }
        let mut column = QwpWsColumnBuffer::new(b"sym", ColumnKind::Symbol);
        column.append_symbol(0, "alpha").unwrap();
        column.append_symbol(1, "alpha").unwrap();
        let mut cloned = column.clone();
        column.append_symbol(2, "beta").unwrap();
        column.append_symbol(3, "alpha").unwrap();
        assert_eq!(
            values(&column),
            [
                b"alpha".to_vec(),
                b"alpha".to_vec(),
                b"beta".to_vec(),
                b"alpha".to_vec()
            ]
        );

        column.rollback_rows_from(2);
        column.append_symbol(2, "gamma").unwrap();
        column.append_symbol(3, "beta").unwrap();
        column.append_symbol(4, "beta").unwrap();
        column.append_symbol(5, "alpha").unwrap();
        column.append_symbol(6, "gamma").unwrap();
        assert_eq!(
            values(&column),
            [
                b"alpha".to_vec(),
                b"alpha".to_vec(),
                b"gamma".to_vec(),
                b"beta".to_vec(),
                b"beta".to_vec(),
                b"alpha".to_vec(),
                b"gamma".to_vec()
            ]
        );
        cloned.append_symbol(2, "gamma").unwrap();
        assert_eq!(
            values(&cloned),
            [b"alpha".to_vec(), b"alpha".to_vec(), b"gamma".to_vec()]
        );

        column.clear_rows();
        column.append_symbol(0, "beta").unwrap();
        column.rollback_rows_from(0);
        column.append_symbol(0, "gamma").unwrap();
        column.append_symbol(1, "alpha").unwrap();
        column.append_symbol(2, "gamma").unwrap();
        assert_eq!(
            values(&column),
            [b"gamma".to_vec(), b"alpha".to_vec(), b"gamma".to_vec()]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rollback_removes_new_symbol_from_current_row() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        // A singleton dictionary does not need an index yet.
        let buckets = &symbol_lookup(&buf, "trades", "sym").buckets;
        assert!(buckets.is_empty());

        // Each rejected symbol is new, so it occupies its own singleton
        // bucket. After the row is rejected only the committed symbol's
        // bucket remains.
        for i in 0..8 {
            let symbol = format!("rejected-{i}");
            buf.table("trades").unwrap().symbol("sym", &symbol).unwrap();
            let err = buf.column_bool("qty", true).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidApiCall);
            let buckets = &symbol_lookup(&buf, "trades", "sym").buckets;
            assert_eq!(
                buckets.len(),
                1,
                "rejected symbol {symbol} left a lookup bucket behind"
            );
            assert!(matches!(
                buckets.values().next(),
                Some(QwpWsLocalSymbolBucket::One(_))
            ));
        }

        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        assert_eq!(symbol_lookup(&buf, "trades", "sym").buckets.len(), 2);

        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        let (_, entries, _) = ws_delta_entries(&scratch.message);
        assert_eq!(entries, vec![b"ETH-USD".to_vec(), b"BTC-USD".to_vec()]);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_duplicate_column_is_first_value_wins() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .column_i64("QTY", 2)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![("trades".to_owned(), "qty".to_owned(), vec![1])]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_column_identity_is_case_insensitive() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_i64("Qty", 7)
            .unwrap()
            .at_now()
            .unwrap();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 8)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![("trades".to_owned(), "Qty".to_owned(), vec![7, 8])]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_column_identity_is_case_insensitive_unicode() {
        // Uppercase É (U+00C9) and lowercase é (U+00E9) are non-ASCII, so the
        // lookup must Unicode-case-fold rather than byte-level ASCII-fold to
        // resolve both spellings to the same column.
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_i64("CAFÉ", 7)
            .unwrap()
            .at_now()
            .unwrap();
        buf.table("trades")
            .unwrap()
            .column_i64("café", 8)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![("trades".to_owned(), "CAFÉ".to_owned(), vec![7, 8])]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_type_mismatch_rolls_back_partial_row() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("trades").unwrap().column_i64("other", 2).unwrap();
        let err = buf.column_bool("QTY", true).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/WebSocket column "QTY" changes type within a batched table"#
        );

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![("trades".to_owned(), "qty".to_owned(), vec![1, 3])]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_interleaved_tables_are_grouped_by_table() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        buf.table("quotes")
            .unwrap()
            .column_i64("qty", 10)
            .unwrap()
            .at_now()
            .unwrap();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(
            decode_single_i64_column_ws_replay(&scratch.message),
            vec![
                ("trades".to_owned(), "qty".to_owned(), vec![1, 2]),
                ("quotes".to_owned(), "qty".to_owned(), vec![10]),
            ]
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_replay_matches_row_log_for_all_value_kinds_and_schema_growth() {
        let mut row_log = QwpBuffer::new(127);
        let mut columnar = QwpWsColumnarBuffer::new(127);
        let samples = vec![1.0_f64, 2.0];

        row_log
            .table("audit")
            .unwrap()
            .symbol("sym", "A")
            .unwrap()
            .column_bool("active", true)
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .column_f64("px", 1.5)
            .unwrap()
            .column_str("note", "first")
            .unwrap()
            .column_dec("price", "12.3400")
            .unwrap()
            .column_arr("samples", &samples)
            .unwrap()
            .column_ts("event_ts", TimestampMicros::new(7))
            .unwrap()
            .at(TimestampNanos::new(9))
            .unwrap();
        columnar
            .table("audit")
            .unwrap()
            .symbol("sym", "A")
            .unwrap()
            .column_bool("active", true)
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .column_f64("px", 1.5)
            .unwrap()
            .column_str("note", "first")
            .unwrap()
            .column_dec("price", "12.3400")
            .unwrap()
            .column_arr("samples", &samples)
            .unwrap()
            .column_ts("event_ts", TimestampMicros::new(7))
            .unwrap()
            .at(TimestampNanos::new(9))
            .unwrap();

        row_log
            .table("audit")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        columnar
            .table("audit")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();

        row_log
            .table("audit")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .column_i64("late", 99)
            .unwrap()
            .at_now()
            .unwrap();
        columnar
            .table("audit")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .column_i64("late", 99)
            .unwrap()
            .at_now()
            .unwrap();

        let mut row_log_scratch = QwpWsEncodeScratch::new();
        let mut row_log_dict = SymbolGlobalDict::new();
        row_log
            .encode_ws_replay_message(&mut row_log_scratch, &mut row_log_dict, QWP_VERSION_1)
            .unwrap();

        let mut columnar_scratch = QwpWsEncodeScratch::new();
        let mut columnar_dict = SymbolGlobalDict::new();
        columnar
            .encode_ws_replay_message(&mut columnar_scratch, &mut columnar_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(columnar_scratch.message, row_log_scratch.message);
    }

    /// Writes row `$i` of a table that has every column kind. Each column is
    /// left out of some rows, so columns hold nulls and gaps at different
    /// rows. `late` first appears at row 12, and every fourth row has no
    /// designated timestamp. A row's values depend on `$i` alone. A macro,
    /// so that it also fills the row-log reference buffer.
    #[cfg(feature = "_sender-qwp-ws")]
    macro_rules! write_row_of_every_kind {
        ($buf:expr, $i:expr, $decimals:expr) => {{
            let i: i64 = $i;
            let doubles = vec![0.5_f64, i as f64];
            let longs = vec![i, -i, 7];
            let row = $buf.table("every_kind").unwrap();
            if i % 7 != 3 {
                row.symbol("sym", format!("sym-{}", i % 5).as_str())
                    .unwrap();
            }
            if i % 4 != 1 {
                row.column_bool("flag", i % 3 == 0).unwrap();
            }
            if i % 5 != 2 {
                row.column_i8("i8", (i - 9) as i8).unwrap();
            }
            if i % 6 != 4 {
                row.column_i16("i16", (i * 301) as i16).unwrap();
            }
            row.column_i32("i32", (i * 70_001) as i32).unwrap();
            if i % 2 == 0 {
                row.column_i64("i64", i * 5_000_000_007).unwrap();
            }
            if i % 3 != 2 {
                row.column_f32("f32", i as f32 + 0.25).unwrap();
            }
            row.column_f64("f64", i as f64 + 0.5).unwrap();
            if i % 3 != 1 {
                row.column_str("str", "x".repeat((i % 4) as usize).as_str())
                    .unwrap();
            }
            if i % 4 != 3 {
                row.column_binary("bin", &[i as u8; 2][..(i % 3) as usize])
                    .unwrap();
            }
            if $decimals && i % 4 != 2 {
                let dec = if i % 5 == 0 {
                    "NaN".to_owned()
                } else {
                    format!("{i}.25")
                };
                row.column_dec("dec", dec.as_str()).unwrap();
                row.column_dec64("dec64", format!("-{i}.5").as_str())
                    .unwrap();
            }
            if $decimals {
                let dec128 = if i % 6 == 5 {
                    "NaN".to_owned()
                } else {
                    format!("{i}.125")
                };
                row.column_dec128("dec128", dec128.as_str()).unwrap();
            }
            if i % 5 != 4 {
                row.column_uuid("uuid", i as u64, 7).unwrap();
                row.column_long256("l256", &[i as u8; 32]).unwrap();
            }
            if i % 3 != 0 {
                row.column_ipv4("ip", 0x0a00_0000 + i as u32).unwrap();
                row.column_date("day", 86_400_000 * i).unwrap();
                row.column_char("ch", u16::from(b'a') + i as u16).unwrap();
            }
            if i % 4 != 0 {
                row.column_geohash("geo", i as u64, 20).unwrap();
                row.column_arr("doubles", &doubles).unwrap();
            }
            row.column_geohash("geo16", 0xffff - i as u64, 16).unwrap();
            if i % 5 != 1 {
                row.column_arr("longs", &longs).unwrap();
                row.column_ts("micros", TimestampMicros::new(i)).unwrap();
            }
            if i % 2 == 1 {
                row.column_ts("nanos", TimestampNanos::new(i * 1_000))
                    .unwrap();
            }
            if i >= 12 {
                row.column_i64("late", -i).unwrap();
            }
            if i % 4 == 3 {
                row.at_now().unwrap();
            } else {
                row.at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                    .unwrap();
            }
        }};
    }

    /// The whole-table encoder keeps today's bytes for every column kind:
    /// the same rows through the row-log reference encoder give the same
    /// message.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_replay_matches_row_log_for_every_column_kind() {
        let mut row_log = QwpBuffer::new(127);
        let mut columnar = QwpWsColumnarBuffer::new(127);
        for i in 0..24 {
            write_row_of_every_kind!(row_log, i, true);
            write_row_of_every_kind!(columnar, i, true);
        }

        let mut row_log_scratch = QwpWsEncodeScratch::new();
        let mut row_log_dict = SymbolGlobalDict::new();
        row_log
            .encode_ws_replay_message(&mut row_log_scratch, &mut row_log_dict, QWP_VERSION_1)
            .unwrap();

        let mut columnar_scratch = QwpWsEncodeScratch::new();
        let mut columnar_dict = SymbolGlobalDict::new();
        columnar
            .encode_ws_replay_message(&mut columnar_scratch, &mut columnar_dict, QWP_VERSION_1)
            .unwrap();

        assert_eq!(columnar_scratch.message, row_log_scratch.message);
    }

    /// A block of rows `[lo, hi)` must be the bytes a table holding only those
    /// rows encodes to, for every column kind and every `lo < hi`.
    ///
    /// The reference buffer is filled with every row and cleared, which keeps
    /// the columns, and then gets rows `lo..hi` alone. Both sides resolve
    /// symbols through one connection dictionary. Decimals are in
    /// `qwp_ws_columnar_decimal_row_ranges_decode_to_the_same_rows`: a block
    /// without a decimal value carries the column's scale, a fresh table 0.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_row_range_encodes_like_a_table_of_only_those_rows() {
        const ROWS: u32 = 24;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..ROWS {
            write_row_of_every_kind!(buf, i64::from(i), false);
        }
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();
        // No frame below adds a symbol: header, dictionary start, zero count.
        let block_start =
            QWP_MESSAGE_HEADER_SIZE + qwp_varint_size(global_dict.next_id()) + qwp_varint_size(0);

        let mut reference = QwpWsColumnarBuffer::new(127);
        for i in 0..ROWS {
            write_row_of_every_kind!(reference, i64::from(i), false);
        }
        reference.clear();
        let mut reference_scratch = QwpWsEncodeScratch::new();
        let mut expected = Vec::new();
        let mut block = Vec::new();
        for lo in 0..ROWS {
            for hi in lo + 1..=ROWS {
                for i in lo..hi {
                    write_row_of_every_kind!(reference, i64::from(i), false);
                }
                reference
                    .encode_ws_replay_message_with_defer(
                        &mut expected,
                        &mut reference_scratch,
                        &mut global_dict,
                        QWP_VERSION_1,
                        false,
                        true,
                    )
                    .unwrap();
                reference.clear();

                block.clear();
                buf.tables[0]
                    .encode_rows(lo..hi, &scratch.per_segment_symbol_globals[0], &mut block)
                    .unwrap();
                assert_eq!(block, expected[block_start..], "rows {lo}..{hi}");
            }
        }
    }

    /// Decimal columns, with values, explicit nulls and rows that left the
    /// column out: every block of rows `[lo, hi)` decodes to rows `lo..hi` of
    /// the whole table.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_decimal_row_ranges_decode_to_the_same_rows() {
        const ROWS: u32 = 24;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            let row = buf.table("decimals").unwrap();
            row.column_i64("qty", i).unwrap();
            if i % 3 != 1 {
                let dec = if i % 5 == 0 {
                    "NaN".to_owned()
                } else {
                    format!("{i}.25")
                };
                row.column_dec("dec", dec.as_str()).unwrap();
            }
            if i % 4 != 2 {
                let dec64 = if i % 7 == 3 {
                    "NaN".to_owned()
                } else {
                    format!("-{i}.5")
                };
                row.column_dec64("dec64", dec64.as_str()).unwrap();
            }
            let dec128 = if i % 6 == 5 {
                "NaN".to_owned()
            } else {
                format!("{i}.125")
            };
            row.column_dec128("dec128", dec128.as_str()).unwrap();
            row.column_dec128("dense128", format!("{i}.5").as_str())
                .unwrap();
            row.at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                .unwrap();
        }
        let table = &buf.tables[0];
        let no_symbols = vec![Vec::new(); table.columns.len()];

        let mut block = Vec::new();
        table.encode_rows(0..ROWS, &no_symbols, &mut block).unwrap();
        let whole = decode_ws_table_block(&block);
        assert_eq!(whole.rows.len(), ROWS as usize);

        for lo in 0..ROWS {
            for hi in lo + 1..=ROWS {
                block.clear();
                table.encode_rows(lo..hi, &no_symbols, &mut block).unwrap();
                let part = decode_ws_table_block(&block);
                assert_eq!(part.name, whole.name, "rows {lo}..{hi}");
                assert_eq!(part.columns.len(), whole.columns.len(), "rows {lo}..{hi}");
                assert_eq!(
                    part.rows,
                    whole.rows[lo as usize..hi as usize],
                    "rows {lo}..{hi}"
                );
            }
        }
    }

    /// Writes row `i` of a table whose column kinds all have a size bound:
    /// the fixed-width kinds, strings and binary. Each column is left out of
    /// some rows, `late` first appears at row 12, and every fourth row has no
    /// designated timestamp. A row's values depend on `i` alone.
    #[cfg(feature = "_sender-qwp-ws")]
    fn write_row_of_sized_kinds(buf: &mut QwpWsColumnarBuffer, table: &str, i: i64) {
        let row = buf.table(table).unwrap();
        if i % 4 != 1 {
            row.column_bool("flag", i % 3 == 0).unwrap();
        }
        if i % 5 != 2 {
            row.column_i8("i8", (i - 9) as i8).unwrap();
        }
        if i % 6 != 4 {
            row.column_i16("i16", (i * 301) as i16).unwrap();
        }
        row.column_i32("i32", (i * 70_001) as i32).unwrap();
        if i % 2 == 0 {
            row.column_i64("i64", i * 5_000_000_007).unwrap();
        }
        if i % 3 != 2 {
            row.column_f32("f32", i as f32 + 0.25).unwrap();
        }
        row.column_f64("f64", i as f64 + 0.5).unwrap();
        if i % 3 != 1 {
            row.column_str("str", "x".repeat((i % 4) as usize).as_str())
                .unwrap();
        }
        if i % 4 != 3 {
            row.column_binary("bin", &[i as u8; 2][..(i % 3) as usize])
                .unwrap();
        }
        if i % 5 != 4 {
            row.column_uuid("uuid", i as u64, 7).unwrap();
        }
        if i % 3 != 0 {
            row.column_ipv4("ip", 0x0a00_0000 + i as u32).unwrap();
            row.column_date("day", 86_400_000 * i).unwrap();
            row.column_char("ch", u16::from(b'a') + i as u16).unwrap();
        }
        if i % 5 != 1 {
            row.column_ts("micros", TimestampMicros::new(i)).unwrap();
        }
        if i % 2 == 1 {
            row.column_ts("nanos", TimestampNanos::new(i * 1_000))
                .unwrap();
        }
        if i >= 12 {
            row.column_i64("late", -i).unwrap();
        }
        if i % 4 == 3 {
            row.at_now().unwrap();
        } else {
            row.at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                .unwrap();
        }
    }

    /// Says of a row, by its number, whether a rule holds for it.
    #[cfg(feature = "_sender-qwp-ws")]
    type RowRule = fn(i64) -> bool;

    /// The decimal columns of [`write_row_of_decimals_arrays_and_hashes`]
    /// that can hold an explicit null: the bytes of a value, the rows that
    /// write the column, and those of them that write a null.
    #[cfg(feature = "_sender-qwp-ws")]
    const NULLABLE_DECIMALS: [(&str, usize, RowRule, RowRule); 3] = [
        ("dec", 32, |i| i % 3 != 1, |i| i % 5 == 0),
        ("dec64", 8, |i| i % 4 != 2, |i| i % 7 == 3),
        ("dec128", 16, |i| i % 7 != 6, |i| i % 6 == 5),
    ];

    /// Writes row `i` of a table of the kinds that
    /// [`write_row_of_sized_kinds`] leaves out, but for symbols: decimals of
    /// the three widths, arrays of doubles and of longs, LONG256 and
    /// geohashes. Each column is left out of some rows, but for `dense128`
    /// and `geo16`. `late` first appears at row 12, and every
    /// fourth row has no designated timestamp. A geohash of 16 or 8 bits has
    /// a null bitmap in every block, one of 20 bits only where a row left it
    /// out. With `decimal_nulls`, some values of [`NULLABLE_DECIMALS`] are
    /// explicit nulls, which a cell holds; without, every decimal cell holds
    /// a value. A row's values depend on `i` alone.
    #[cfg(feature = "_sender-qwp-ws")]
    fn write_row_of_decimals_arrays_and_hashes(
        buf: &mut QwpWsColumnarBuffer,
        table: &str,
        i: i64,
        decimal_nulls: bool,
    ) {
        let row = buf.table(table).unwrap();
        for (column, (name, _, writes, is_null)) in NULLABLE_DECIMALS.into_iter().enumerate() {
            if !writes(i) {
                continue;
            }
            let value = match column {
                _ if decimal_nulls && is_null(i) => "NaN".to_owned(),
                0 => format!("{i}.25"),
                1 => format!("-{i}.5"),
                _ => format!("{i}.125"),
            };
            match column {
                0 => row.column_dec(name, value.as_str()),
                1 => row.column_dec64(name, value.as_str()),
                _ => row.column_dec128(name, value.as_str()),
            }
            .unwrap();
        }
        row.column_dec128("dense128", format!("{i}.5").as_str())
            .unwrap();
        if i % 4 != 0 {
            row.column_arr("doubles", &vec![0.5_f64, i as f64]).unwrap();
            row.column_geohash("geo", i as u64, 20).unwrap();
        }
        if i % 5 != 1 {
            // One to three longs: the arrays of a column differ in size.
            row.column_arr("longs", &vec![i; (i % 3) as usize + 1])
                .unwrap();
        }
        if i % 5 != 4 {
            row.column_long256("l256", &[i as u8; 32]).unwrap();
        }
        row.column_geohash("geo16", 0xffff - i as u64, 16).unwrap();
        if i % 3 != 2 {
            row.column_geohash("geo8", i as u64 & 0xff, 8).unwrap();
        }
        if i >= 12 {
            row.column_dec64("late", format!("{i}.5").as_str()).unwrap();
        }
        if i % 4 == 3 {
            row.at_now().unwrap();
        } else {
            row.at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                .unwrap();
        }
    }

    /// Checks the bound of every row range of `table`, the empty ones
    /// included, against the length of the encoded block. The table must
    /// hold no symbol column.
    #[cfg(feature = "_sender-qwp-ws")]
    fn assert_rows_bound_is_the_encoded_length(table: &QwpWsTableBuffer) {
        let no_symbols = vec![Vec::new(); table.columns.len()];
        let mut block = Vec::new();
        for lo in 0..=table.row_count {
            for hi in lo..=table.row_count {
                block.clear();
                table.encode_rows(lo..hi, &no_symbols, &mut block).unwrap();
                assert_eq!(
                    table.encoded_rows_bound(lo..hi),
                    Some(block.len()),
                    "rows {lo}..{hi}"
                );
            }
        }
    }

    /// The size of a block is known without encoding it: for every row range
    /// of a table of the kinds sized so far, the bound is the length of the
    /// encoded block. The table has 130 rows, so that the row count of a
    /// block takes one byte in some ranges and two in others.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_is_the_encoded_length_of_every_row_range() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..130 {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        assert_rows_bound_is_the_encoded_length(&buf.tables[0]);
    }

    /// The same for the kinds that `write_row_of_sized_kinds` leaves out, but
    /// for symbols: decimals whose cells all hold a value, arrays, LONG256
    /// and geohashes.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_is_the_encoded_length_for_decimals_arrays_and_hashes() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..130 {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "others", i, false);
        }
        assert_rows_bound_is_the_encoded_length(&buf.tables[0]);
    }

    /// A decimal cell can hold a null, and the bound does not tell the nulls
    /// of a range from its values. A column that holds a null counts each
    /// of its cells as a value, and a null bitmap for every range. So the
    /// bound is never below the encoded block. It is above it by the bytes
    /// that the nulls of the range would take as values, and by the bitmap
    /// where the range has a value in every row.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_counts_a_decimal_null_as_a_value() {
        const ROWS: u32 = 130;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "nulls", i, true);
        }
        let table = &buf.tables[0];
        let no_symbols = vec![Vec::new(); table.columns.len()];
        let mut block = Vec::new();
        let (mut with_nulls, mut with_a_bitmap_not_written) = (0, 0);
        for lo in 0..=ROWS {
            for hi in lo..=ROWS {
                let rows = || i64::from(lo)..i64::from(hi);
                let mut above = 0;
                for (_, value_len, writes, is_null) in NULLABLE_DECIMALS {
                    let nulls = rows().filter(|i| writes(*i) && is_null(*i)).count();
                    let values = rows().filter(|i| writes(*i) && !is_null(*i)).count();
                    above += nulls * value_len;
                    with_nulls += usize::from(nulls > 0);
                    if values == rows().count() {
                        above += bitmap_bytes(values);
                        with_a_bitmap_not_written += usize::from(values > 0);
                    }
                }
                block.clear();
                table.encode_rows(lo..hi, &no_symbols, &mut block).unwrap();
                assert_eq!(
                    table.encoded_rows_bound(lo..hi),
                    Some(block.len() + above),
                    "rows {lo}..{hi}"
                );
            }
        }
        // The ranges did reach both cases.
        assert!(with_nulls > 1000, "{with_nulls}");
        assert!(
            with_a_bitmap_not_written > 100,
            "{with_a_bitmap_not_written}"
        );
    }

    /// The bounds of whole tables add up to `len()`, the number callers size
    /// a flush from: `len()` is the frame overhead plus every table.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bounds_of_whole_tables_add_up_to_len() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..130 {
            write_row_of_sized_kinds(&mut buf, "first", i);
        }
        for i in 0..7 {
            write_row_of_sized_kinds(&mut buf, "second", i);
        }
        // Decimal cells that all hold a value: `len()` counts the values.
        for i in 0..40 {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "third", i, false);
        }
        // No symbols: the header, the dictionary start, a zero symbol count.
        let frame_overhead =
            QWP_MESSAGE_HEADER_SIZE + QWP_WS_SYMBOL_ID_MAX_LEN + qwp_varint_size(0);
        let tables: usize = buf
            .tables
            .iter()
            .map(|table| table.encoded_rows_bound(0..table.row_count).unwrap())
            .sum();
        assert_eq!(buf.len(), frame_overhead + tables);
    }

    /// A string or binary column counts the bytes of a row range as one span
    /// of the column's data, from the first cell's bytes to the end of the
    /// last cell's. Rows taken back by a rewind must leave no bytes in it.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_is_the_encoded_length_after_a_rewind() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..8 {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        buf.set_marker().unwrap();
        for i in 50..60 {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        buf.rewind_to_marker().unwrap();
        for i in 8..20 {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        assert_eq!(buf.tables[0].row_count, 20);
        assert_rows_bound_is_the_encoded_length(&buf.tables[0]);
    }

    /// A rewind must leave nothing of the rows it takes back in the bound of
    /// these kinds either: no bytes of an array or a LONG256 in the span of
    /// their column, and no null in a decimal column. The rows taken back
    /// hold the only decimal nulls of the table, so that the bound is the
    /// encoded length again.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_of_decimals_arrays_and_hashes_after_a_rewind() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..8 {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "others", i, false);
        }
        buf.set_marker().unwrap();
        for i in 50..60 {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "others", i, true);
        }
        // With the nulls of these rows the bound is above the encoded length.
        let table = &buf.tables[0];
        let no_symbols = vec![Vec::new(); table.columns.len()];
        let mut block = Vec::new();
        table.encode_rows(0..18, &no_symbols, &mut block).unwrap();
        assert!(table.encoded_rows_bound(0..18).unwrap() > block.len());

        buf.rewind_to_marker().unwrap();
        for i in 8..20 {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "others", i, false);
        }
        assert_eq!(buf.tables[0].row_count, 20);
        assert_rows_bound_is_the_encoded_length(&buf.tables[0]);
    }

    /// Writes row `i` of a table of symbol columns and a long. Each column
    /// is left out of some rows, `late` first appears at row 12, and every
    /// fourth row has no designated timestamp. `few` has four symbols, every
    /// cell of `fresh` brings a new one, and `mixed` brings some and finds
    /// others, in no order. No two columns share a symbol. With
    /// `long_symbols` some symbols of `mixed` are 130 bytes long, so that
    /// their length takes two bytes; without, every symbol is shorter than
    /// 128 bytes. A row's values depend on `i` alone.
    #[cfg(feature = "_sender-qwp-ws")]
    fn write_row_of_symbols(
        buf: &mut QwpWsColumnarBuffer,
        table: &str,
        i: i64,
        long_symbols: bool,
    ) {
        let row = buf.table(table).unwrap();
        if i % 5 != 3 {
            row.symbol("few", format!("f{}", i % 4).as_str()).unwrap();
        }
        if i % 3 != 1 {
            row.symbol("fresh", format!("n{i}").as_str()).unwrap();
        }
        if i % 4 != 2 {
            let pick = i * i % 37;
            let tail = if long_symbols && pick % 5 == 0 {
                128
            } else {
                0
            };
            row.symbol("mixed", format!("m{pick}{}", "-".repeat(tail)).as_str())
                .unwrap();
        }
        if i % 2 == 1 {
            row.column_i64("qty", i).unwrap();
        }
        if i >= 12 {
            row.symbol("late", format!("l{}", i % 9).as_str()).unwrap();
        }
        if i % 4 == 3 {
            row.at_now().unwrap();
        } else {
            row.at(TimestampNanos::new(1_700_000_000_000_000_000 + i))
                .unwrap();
        }
    }

    /// A connection that knows `others` symbols, none of which a test table
    /// uses. With 16,384 of them every later id takes three bytes.
    #[cfg(feature = "_sender-qwp-ws")]
    fn connection_with_symbols(others: usize) -> SymbolGlobalDict {
        let mut conn = SymbolGlobalDict::new();
        for i in 0..others {
            conn.intern(format!("c{i}").as_bytes()).unwrap();
        }
        conn
    }

    /// How many symbols of a column the rows before `row` use. The ids of a
    /// column are given in the order of first use, so these symbols are the
    /// ids below this number.
    #[cfg(feature = "_sender-qwp-ws")]
    fn symbols_used_before(cells: &[QwpWsSymbolCell], row: u32) -> usize {
        cells
            .iter()
            .filter(|cell| cell.row_idx < row)
            .map(|cell| cell.local_id as usize + 1)
            .max()
            .unwrap_or(0)
    }

    /// What the bound of a row range counts above the frame of the range.
    #[cfg(feature = "_sender-qwp-ws")]
    #[derive(Debug, Default, PartialEq)]
    struct SymbolSlack {
        /// The three bytes of a cell's id, above what the id takes.
        ids: usize,
        /// The dictionary entries of the symbols that the connection knew.
        known: usize,
        /// The widest length prefix of the column, above the symbol's own.
        prefixes: usize,
    }

    /// Makes the frame that brings rows `rows` of `table` to `conn`, as a
    /// flush in frames would: the frames before it brought the symbols of
    /// the rows before `rows`, and this one brings the symbols that `rows`
    /// use first and the connection does not know. Returns the length of
    /// the frame's table block and dictionary entries, and what the bound
    /// counts above them. `conn` is left as it was.
    ///
    /// The symbols that rows use first are taken from the ids in the cells,
    /// not from what a cell says of the symbols before it.
    #[cfg(feature = "_sender-qwp-ws")]
    fn frame_of_symbol_rows(
        table: &QwpWsTableBuffer,
        rows: Range<u32>,
        conn: &mut SymbolGlobalDict,
    ) -> (usize, SymbolSlack) {
        let mark = conn.mark();
        let mut globals: Vec<Vec<u64>> = vec![Vec::new(); table.columns.len()];
        let symbol_columns = || {
            table
                .columns
                .iter()
                .enumerate()
                .filter_map(|(idx, column)| match &column.values {
                    QwpWsColumnValues::Symbol {
                        cells, dict, data, ..
                    } => Some((idx, cells, dict, data)),
                    _ => None,
                })
        };
        for (idx, cells, dict, data) in symbol_columns() {
            for id in 0..symbols_used_before(cells, rows.start) {
                let text = symbol_entry_bytes(dict, data, id as u32).unwrap();
                globals[idx].push(conn.intern(text).unwrap().0);
            }
        }
        let frame_start = conn.next_id();
        let mut slack = SymbolSlack::default();
        for (idx, cells, dict, data) in symbol_columns() {
            let widest_prefix = dict
                .iter()
                .map(|entry| qwp_varint_size(u64::from(entry.len)))
                .max()
                .unwrap_or(0);
            for id in symbols_used_before(cells, rows.start)..symbols_used_before(cells, rows.end) {
                let text = symbol_entry_bytes(dict, data, id as u32).unwrap();
                let (global_id, is_new) = conn.intern(text).unwrap();
                globals[idx].push(global_id);
                if is_new {
                    slack.prefixes += widest_prefix - qwp_varint_size(text.len() as u64);
                } else {
                    slack.known += widest_prefix + text.len();
                }
            }
            for cell in cells.iter().filter(|cell| rows.contains(&cell.row_idx)) {
                let global_id = globals[idx][cell.local_id as usize];
                slack.ids += QWP_WS_SYMBOL_ID_MAX_LEN - qwp_varint_size(global_id);
            }
        }
        let mut len: usize = (frame_start..conn.next_id())
            .map(|id| qwp_string_byte_len(conn.entry(id).unwrap().len()))
            .sum();
        let mut block = Vec::new();
        table.encode_rows(rows, &globals, &mut block).unwrap();
        len += block.len();
        conn.rollback(mark);
        (len, slack)
    }

    /// Checks the bound of every row range of `table`, the empty ones
    /// included, against the frame of the range on `conn`: the bound is the
    /// length of the frame's block and dictionary entries, and the slack of
    /// the range. Checks also that every symbol cell counts the symbols
    /// before it. Returns the slack of all ranges together.
    #[cfg(feature = "_sender-qwp-ws")]
    fn assert_rows_bound_is_the_frame_and_its_slack(
        table: &QwpWsTableBuffer,
        conn: &mut SymbolGlobalDict,
    ) -> SymbolSlack {
        for column in &table.columns {
            if let QwpWsColumnValues::Symbol { cells, .. } = &column.values {
                for cell in cells {
                    assert_eq!(
                        cell.symbols_before as usize,
                        symbols_used_before(cells, cell.row_idx),
                        "row {}",
                        cell.row_idx
                    );
                }
            }
        }
        let mut total = SymbolSlack::default();
        for lo in 0..=table.row_count {
            for hi in lo..=table.row_count {
                let (len, slack) = frame_of_symbol_rows(table, lo..hi, conn);
                assert_eq!(
                    table.encoded_rows_bound(lo..hi),
                    Some(len + slack.ids + slack.known + slack.prefixes),
                    "rows {lo}..{hi}: {slack:?}"
                );
                total.ids += slack.ids;
                total.known += slack.known;
                total.prefixes += slack.prefixes;
            }
        }
        total
    }

    /// The symbols that rows bring are sized without encoding the rows. For
    /// every row range of a table of symbol columns the bound is what the
    /// frame of the range takes, its block and its dictionary entries, when
    /// the connection knows none of the symbols, its ids take three bytes
    /// and every symbol is shorter than 128 bytes.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_of_symbols_is_the_frame_when_all_are_new() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..100 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        let mut conn = connection_with_symbols(16_384);
        assert_eq!(
            assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn),
            SymbolSlack::default()
        );
    }

    /// The id of a symbol cell is counted as three bytes, the most an id of
    /// a connection takes. On a connection of few symbols an id takes one
    /// byte or two, and the bound is above the frame by the rest.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_of_symbols_counts_an_id_at_its_widest() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..100 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        for others in [0, 100] {
            let mut conn = connection_with_symbols(others);
            let slack = assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn);
            assert!(slack.ids > 0, "{others}");
            assert_eq!((slack.known, slack.prefixes), (0, 0), "{others}");
        }
    }

    /// A symbol that rows use first is counted as new to the connection. A
    /// frame does not bring one that the connection knows, so the bound is
    /// above the frame by its dictionary entry. The connection knows a
    /// symbol from an earlier flush, and also from another column of the
    /// frame that holds the same symbol.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_of_symbols_counts_one_the_connection_knows() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..100 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        let mut conn = connection_with_symbols(16_384);
        for i in 0..4 {
            conn.intern(format!("f{i}").as_bytes()).unwrap();
        }
        for i in (0..100).step_by(2) {
            conn.intern(format!("n{i}").as_bytes()).unwrap();
        }
        let slack = assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn);
        assert!(slack.known > 0);
        assert_eq!((slack.ids, slack.prefixes), (0, 0));

        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..40 {
            let row = buf.table("shared").unwrap();
            row.symbol("a", format!("s{}", i % 7).as_str()).unwrap();
            if i % 3 != 0 {
                row.symbol("b", format!("s{}", (i + 3) % 7).as_str())
                    .unwrap();
            }
            row.at_now().unwrap();
        }
        let mut conn = connection_with_symbols(16_384);
        let slack = assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn);
        assert!(slack.known > 0);
        assert_eq!((slack.ids, slack.prefixes), (0, 0));
    }

    /// The length prefix of a symbol is counted at the widest of its
    /// column. In a column whose longest symbol has 128 bytes or more, the
    /// bound is above the frame by a byte for each shorter symbol that the
    /// rows bring. `len()` is not: it adds up the lengths as they are.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_of_symbols_counts_a_length_at_the_widest_of_its_column() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..100 {
            write_row_of_symbols(&mut buf, "symbols", i, true);
        }
        let mut conn = connection_with_symbols(16_384);
        let slack = assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn);
        assert!(slack.prefixes > 0);
        assert_eq!((slack.ids, slack.known), (0, 0));
        // `len()` counts the length of each symbol as it is.
        assert_eq!(buf.len(), buf.recompute_len_slow());
    }

    /// Rows that are taken back take their symbols with them: after a
    /// rewind, and after a row that failed half way, the cells that stay
    /// count the symbols before them as if those rows had never been, and
    /// the bound is the frame again.
    ///
    /// The widest length prefix of a column is not narrowed when its
    /// longest symbol is taken back: until the buffer is cleared, the bound
    /// counts a byte more for each symbol that the column brings.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_of_symbols_after_rows_are_taken_back() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut conn = connection_with_symbols(16_384);
        for i in 0..8 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        buf.set_marker().unwrap();
        for i in 50..60 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        buf.rewind_to_marker().unwrap();
        // `qty` holds longs: the row is taken back, with its new symbol.
        let row = buf.table("symbols").unwrap();
        row.symbol("fresh", "taken-back").unwrap();
        row.column_bool("qty", true).unwrap_err();
        for i in 8..20 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        assert_eq!(buf.tables[0].row_count, 20);
        assert_eq!(
            assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn),
            SymbolSlack::default()
        );

        buf.set_marker().unwrap();
        let row = buf.table("symbols").unwrap();
        row.symbol("mixed", "m".repeat(130).as_str()).unwrap();
        row.at_now().unwrap();
        buf.rewind_to_marker().unwrap();
        let table = &buf.tables[0];
        let mixed = table
            .columns
            .iter()
            .find(|column| column.name == b"mixed")
            .unwrap();
        let QwpWsColumnValues::Symbol { dict, .. } = &mixed.values else {
            panic!("not a symbol column");
        };
        assert!(!dict.is_empty());
        let (len, slack) = frame_of_symbol_rows(table, 0..20, &mut conn);
        assert_eq!(slack, SymbolSlack::default());
        assert_eq!(table.encoded_rows_bound(0..20), Some(len + dict.len()));

        buf.clear();
        for i in 0..20 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        assert_eq!(
            assert_rows_bound_is_the_frame_and_its_slack(&buf.tables[0], &mut conn),
            SymbolSlack::default()
        );
    }

    /// With symbols too, the bounds of whole tables add up to `len()`: the
    /// frame overhead then holds the number of symbols, which here takes
    /// two bytes.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bounds_of_whole_tables_with_symbols_add_up_to_len() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..100 {
            write_row_of_symbols(&mut buf, "symbols", i, false);
        }
        for i in 0..7 {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        for i in 0..30 {
            write_row_of_symbols(&mut buf, "more", i, false);
        }
        let symbols: usize = buf
            .tables
            .iter()
            .flat_map(|table| &table.columns)
            .map(|column| match &column.values {
                QwpWsColumnValues::Symbol { dict, .. } => dict.len(),
                _ => 0,
            })
            .sum();
        assert!(symbols > 127);
        let frame_overhead =
            QWP_MESSAGE_HEADER_SIZE + QWP_WS_SYMBOL_ID_MAX_LEN + qwp_varint_size(symbols as u64);
        let tables: usize = buf
            .tables
            .iter()
            .map(|table| table.encoded_rows_bound(0..table.row_count).unwrap())
            .sum();
        assert_eq!(buf.len(), frame_overhead + tables);
    }

    /// Every column kind has a bound, each in a table of its own. For a
    /// symbol column it is the block and the symbol the row brings, here on
    /// a connection whose ids take three bytes.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_is_known_for_every_kind_alone() {
        let doubles = vec![0.5_f64, 1.5];
        let longs = vec![1_i64, 2];
        let mut buf = QwpWsColumnarBuffer::new(127);
        let row = buf.table("symbol").unwrap();
        row.symbol("v", "a").unwrap().at_now().unwrap();
        let row = buf.table("decimal").unwrap();
        row.column_dec("v", "1.25").unwrap().at_now().unwrap();
        let row = buf.table("decimal64").unwrap();
        row.column_dec64("v", "1.5").unwrap().at_now().unwrap();
        let row = buf.table("decimal128").unwrap();
        row.column_dec128("v", "1.125").unwrap().at_now().unwrap();
        let row = buf.table("double_array").unwrap();
        row.column_arr("v", &doubles).unwrap().at_now().unwrap();
        let row = buf.table("long_array").unwrap();
        row.column_arr("v", &longs).unwrap().at_now().unwrap();
        let row = buf.table("long256").unwrap();
        row.column_long256("v", &[7; 32]).unwrap().at_now().unwrap();
        let row = buf.table("geohash").unwrap();
        row.column_geohash("v", 5, 20).unwrap().at_now().unwrap();

        assert_eq!(buf.tables.len(), 8);
        for table in &buf.tables {
            let name = String::from_utf8_lossy(&table.table_name);
            assert_eq!(table.columns.len(), 1, "{name}");
            let bound = table.encoded_rows_bound(0..1);
            let mut block = Vec::new();
            if name == "symbol" {
                table
                    .encode_rows(0..1, &[vec![16_384]], &mut block)
                    .unwrap();
                // The symbol `a` in the dictionary of the frame: its length
                // and its byte.
                assert_eq!(bound, Some(block.len() + 2));
            } else {
                table.encode_rows(0..1, &[Vec::new()], &mut block).unwrap();
                assert_eq!(bound, Some(block.len()), "{name}");
            }
        }
    }

    /// The planner searches the last row of a frame by bisection, which
    /// needs a bound that never shrinks when a row is added to a block.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_rows_bound_never_shrinks_when_a_row_is_added() {
        const ROWS: u32 = 130;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            write_row_of_sized_kinds(&mut buf, "sized", i);
            write_row_of_decimals_arrays_and_hashes(&mut buf, "others", i, false);
            write_row_of_decimals_arrays_and_hashes(&mut buf, "nulls", i, true);
            write_row_of_symbols(&mut buf, "symbols", i, true);
        }
        assert_eq!(buf.tables.len(), 4);
        for table in &buf.tables {
            let name = String::from_utf8_lossy(&table.table_name);
            for lo in 0..ROWS {
                let mut shorter = table.encoded_rows_bound(lo..lo).unwrap();
                for hi in lo + 1..=ROWS {
                    let bound = table.encoded_rows_bound(lo..hi).unwrap();
                    assert!(bound >= shorter, "{name} rows {lo}..{hi}");
                    shorter = bound;
                }
            }
        }
    }

    /// The largest frame without new symbols that holds rows `rows` of
    /// `table`: 12 bytes of header, at most 3 of dictionary start, 1 of
    /// symbol count, and the encoded block.
    #[cfg(feature = "_sender-qwp-ws")]
    fn encoded_frame_len(table: &QwpWsTableBuffer, rows: Range<u32>) -> usize {
        let no_symbols = vec![Vec::new(); table.columns.len()];
        let mut block = Vec::new();
        table.encode_rows(rows, &no_symbols, &mut block).unwrap();
        12 + 3 + 1 + block.len()
    }

    /// Plans `buf`, which holds one table, for each target and checks every
    /// plan: the blocks hold the rows in order with no gap and no overlap,
    /// every frame is within the target, and every frame but the last is
    /// full, so that one more row would not fit. Frame sizes are taken from
    /// encoded blocks, not from the bound.
    ///
    /// Returns how many frames were exactly as large as their target, and
    /// the frame counts of the plans.
    #[cfg(feature = "_sender-qwp-ws")]
    fn assert_frame_plans_are_full(
        buf: &QwpWsColumnarBuffer,
        targets: impl IntoIterator<Item = usize>,
    ) -> (usize, std::collections::BTreeSet<usize>) {
        let table = &buf.tables[0];
        let mut exact_frames = 0;
        let mut frame_counts = std::collections::BTreeSet::new();
        for target in targets {
            let plan = buf.plan_frames(target, target).unwrap();
            let mut next_row = 0;
            let mut frame_lens = Vec::new();
            for frame in plan.frames() {
                assert_eq!(frame.len(), 1, "target {target}");
                let QwpWsFrameBlock { table_idx, rows } = &frame[0];
                assert_eq!(*table_idx, 0, "target {target}");
                assert_eq!(rows.start, next_row, "target {target}");
                assert!(rows.end > rows.start, "target {target}");
                let len = encoded_frame_len(table, rows.clone());
                assert!(len <= target, "target {target} rows {rows:?}");
                if rows.end < table.row_count {
                    let one_more = encoded_frame_len(table, rows.start..rows.end + 1);
                    assert!(one_more > target, "target {target} rows {rows:?}");
                }
                exact_frames += usize::from(len == target);
                next_row = rows.end;
                frame_lens.push(len);
            }
            assert_eq!(next_row, table.row_count, "target {target}");
            assert_eq!(plan.frame_sizes(), frame_lens, "target {target}");
            frame_counts.insert(plan.frames().count());
        }
        (exact_frames, frame_counts)
    }

    /// One table is cut into frames that hold its rows in order, stay within
    /// the target and are full.
    ///
    /// The targets go one byte at a time from the largest single row, where
    /// a frame holds a row or two, to a dozen rows a frame, so that many
    /// frames are exactly as large as their target. Then come targets around
    /// a half of the table and around all of it.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_cuts_one_table_into_full_frames() {
        const ROWS: u32 = 130;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        let table = &buf.tables[0];
        let largest_row = (0..ROWS)
            .map(|row| encoded_frame_len(table, row..row + 1))
            .max()
            .unwrap();
        let whole = encoded_frame_len(table, 0..ROWS);
        let targets = (largest_row..largest_row + 600)
            .chain(whole / 2 - 2..=whole / 2 + 2)
            .chain(whole - 2..=whole + 2);

        let (exact_frames, frame_counts) = assert_frame_plans_are_full(&buf, targets);
        // The targets did reach the cases they are there for.
        assert!(exact_frames > 100, "{exact_frames}");
        assert!(frame_counts.contains(&1) && frame_counts.contains(&2));
        assert!(
            frame_counts
                .last()
                .is_some_and(|most| *most > ROWS as usize / 2)
        );
    }

    /// Rows of very uneven size, where the average row says little about
    /// where a frame ends: a hundred short rows and then a hundred long
    /// ones, and the other way round. The search for the last row of a frame
    /// starts from that average, and the frames must be full all the same.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_cuts_rows_of_uneven_size_into_full_frames() {
        const ROWS: u32 = 200;
        for long_first in [false, true] {
            let mut buf = QwpWsColumnarBuffer::new(127);
            for i in 0..ROWS {
                let len = if (i < ROWS / 2) == long_first { 300 } else { 1 };
                buf.table("uneven")
                    .unwrap()
                    .column_str("s", "x".repeat(len).as_str())
                    .unwrap()
                    .at(TimestampNanos::new(i64::from(i)))
                    .unwrap();
            }
            let table = &buf.tables[0];
            let largest_row = (0..ROWS)
                .map(|row| encoded_frame_len(table, row..row + 1))
                .max()
                .unwrap();
            let whole = encoded_frame_len(table, 0..ROWS);
            let targets = (largest_row..largest_row + 300)
                .chain((largest_row + 300..whole).step_by(251))
                .chain(whole - 1..=whole + 1);

            let (_, frame_counts) = assert_frame_plans_are_full(&buf, targets);
            assert!(frame_counts.contains(&1) && frame_counts.contains(&2));
            assert!(frame_counts.last().is_some_and(|most| *most > 50));
        }
    }

    /// Plans `buf`, which holds one table, for each target, encodes the
    /// blocks of every plan and reads them back: they must give the rows of
    /// the table, as a block of the whole table gives them. Returns the rows
    /// at which a frame began in some plan.
    #[cfg(feature = "_sender-qwp-ws")]
    fn assert_frames_give_the_rows_back(
        buf: &QwpWsColumnarBuffer,
        targets: impl IntoIterator<Item = usize>,
    ) -> std::collections::BTreeSet<u32> {
        let table = &buf.tables[0];
        let no_symbols = vec![Vec::new(); table.columns.len()];
        let mut block = Vec::new();
        table
            .encode_rows(0..table.row_count, &no_symbols, &mut block)
            .unwrap();
        let whole = decode_ws_table_block(&block);
        assert_eq!(whole.rows.len(), table.row_count as usize);

        let mut frame_starts = std::collections::BTreeSet::new();
        for target in targets {
            let plan = buf.plan_frames(target, target).unwrap();
            let mut rows = Vec::new();
            for frame in plan.frames() {
                for frame_block in frame {
                    frame_starts.insert(frame_block.rows.start);
                    block.clear();
                    table
                        .encode_rows(frame_block.rows.clone(), &no_symbols, &mut block)
                        .unwrap();
                    rows.extend(decode_ws_table_block(&block).rows);
                }
            }
            assert_eq!(rows, whole.rows, "target {target}");
        }
        frame_starts
    }

    /// A table of decimals, arrays, LONG256 and geohashes is cut like any
    /// other: into frames that hold its rows in order, stay within the
    /// target and are full. Its decimal cells all hold a value, so its bound
    /// is its encoded size. The frames of every plan give the rows back, and
    /// over the plans a frame begins at every row.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_cuts_decimals_arrays_and_hashes_into_full_frames() {
        const ROWS: u32 = 130;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "others", i, false);
        }
        let table = &buf.tables[0];
        let largest_row = (0..ROWS)
            .map(|row| encoded_frame_len(table, row..row + 1))
            .max()
            .unwrap();
        let whole = encoded_frame_len(table, 0..ROWS);
        let targets = || {
            (largest_row..largest_row + 600)
                .chain(whole / 2 - 2..=whole / 2 + 2)
                .chain(whole - 2..=whole + 2)
        };

        let (exact_frames, frame_counts) = assert_frame_plans_are_full(&buf, targets());
        // The targets did reach the cases they are there for.
        assert!(exact_frames > 100, "{exact_frames}");
        assert!(frame_counts.contains(&1) && frame_counts.contains(&2));
        assert!(
            frame_counts
                .last()
                .is_some_and(|most| *most > ROWS as usize / 2)
        );

        let frame_starts = assert_frames_give_the_rows_back(&buf, targets());
        assert_eq!(frame_starts.len(), ROWS as usize, "{frame_starts:?}");
    }

    /// A decimal column that holds explicit nulls makes the bound of its
    /// table larger than the encoded block, so the frames of the table are
    /// full by the bound: the next row would not fit by it. No frame is
    /// larger than the plan says, the plan says no more than the target, and
    /// the frames give the rows back.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_cuts_decimals_with_nulls_by_their_bound() {
        const ROWS: u32 = 130;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            write_row_of_decimals_arrays_and_hashes(&mut buf, "nulls", i, true);
        }
        let table = &buf.tables[0];
        // The frame of a block by its bound: 16 bytes around the block.
        let frame_bound = |rows: Range<u32>| 12 + 3 + 1 + table.encoded_rows_bound(rows).unwrap();
        let largest_row = (0..ROWS)
            .map(|row| frame_bound(row..row + 1))
            .max()
            .unwrap();
        let whole = frame_bound(0..ROWS);
        let targets = || {
            (largest_row..largest_row + 600)
                .chain(whole / 2 - 2..=whole / 2 + 2)
                .chain(whole - 2..=whole + 2)
        };

        let mut smaller_than_planned = 0;
        for target in targets() {
            let plan = buf.plan_frames(target, target).unwrap();
            let mut next_row = 0;
            for (frame, planned_len) in plan.frames().zip(plan.frame_sizes()) {
                assert_eq!(frame.len(), 1, "target {target}");
                let rows = frame[0].rows.clone();
                let case = format!("target {target} rows {rows:?}");
                assert_eq!(rows.start, next_row, "{case}");
                assert!(rows.end > rows.start, "{case}");
                assert_eq!(*planned_len, frame_bound(rows.clone()), "{case}");
                assert!(*planned_len <= target, "{case}");
                if rows.end < ROWS {
                    assert!(frame_bound(rows.start..rows.end + 1) > target, "{case}");
                }
                let encoded_len = encoded_frame_len(table, rows.clone());
                assert!(encoded_len <= *planned_len, "{case}");
                smaller_than_planned += usize::from(encoded_len < *planned_len);
                next_row = rows.end;
            }
            assert_eq!(next_row, ROWS, "target {target}");
        }
        assert!(smaller_than_planned > 1000, "{smaller_than_planned}");
        assert_frames_give_the_rows_back(&buf, targets());
    }

    /// The search for the last row of a frame, on its own. For every range
    /// of up to 66 ends, every answer and every guess it finds the answer,
    /// probing only ends inside the range. It takes no more than twice the
    /// probes of a bisection of the range, and no more than two to four
    /// when the guess is right or one off.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_largest_fitting_end_finds_every_answer_within_its_probe_bounds() {
        let log2_ceil = |n: u32| n.next_power_of_two().trailing_zeros();
        for lo in [0, 1_000, u32::MAX - 70] {
            for len in 0..=66 {
                let over = lo + len;
                // `over` never fits, so the answers are `lo..over`, and `lo`
                // alone for a range without an end to probe.
                for answer in lo..over.max(lo + 1) {
                    for guess in lo.saturating_sub(2)..=over + 2 {
                        let mut probes = 0;
                        let found = largest_fitting_end(lo, over, guess, |end| {
                            probes += 1;
                            assert!(lo < end && end < over, "probe {end} of {lo}..{over}");
                            Some(end <= answer)
                        });
                        let case = format!("{lo}..{over} answer {answer} guess {guess}");
                        assert_eq!(found, Some(answer), "{case}");
                        assert!(probes <= 2 * log2_ceil(len.max(1)), "{case}: {probes}");
                        let first_probe = guess.clamp(lo + 1, over.saturating_sub(1).max(lo + 1));
                        let off = first_probe.abs_diff(answer);
                        assert!(probes <= 2 * log2_ceil(off + 2), "{case}: {probes}");
                    }
                }
            }
        }

        // A table without a size bound: the first probe ends the search.
        let mut probes = 0;
        let found = largest_fitting_end(0, 100, 40, |_| {
            probes += 1;
            None
        });
        assert_eq!((found, probes), (None, 1));
    }

    /// A row whose frame is above the target travels in a frame of its own,
    /// as long as that frame is within the cap. With one row above the cap
    /// the buffer cannot be cut, and the planner names that row.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_gives_a_row_above_the_target_a_frame_of_its_own() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for (i, len) in [10, 10, 500, 10, 10, 10, 10].into_iter().enumerate() {
            buf.table("t")
                .unwrap()
                .column_str("s", "x".repeat(len).as_str())
                .unwrap()
                .at(TimestampNanos::new(i as i64))
                .unwrap();
        }
        let table = &buf.tables[0];
        // Three short rows fit the target, four do not, nor does the long row.
        let target = 100;
        assert!(encoded_frame_len(table, 3..6) <= target);
        assert!(encoded_frame_len(table, 3..7) > target);
        let long_row = encoded_frame_len(table, 2..3);
        assert!(long_row > target);

        let plan = buf.plan_frames(target, long_row).unwrap();
        let frames: Vec<&[QwpWsFrameBlock]> = plan.frames().collect();
        let block = |rows| QwpWsFrameBlock { table_idx: 0, rows };
        assert_eq!(
            frames,
            [
                &[block(0..2)],
                &[block(2..3)],
                &[block(3..6)],
                &[block(6..7)]
            ]
        );

        let frame_lens = [0..2, 2..3, 3..6, 6..7].map(|rows| encoded_frame_len(table, rows));
        assert_eq!(plan.frame_sizes(), frame_lens);
        assert_eq!(frame_lens[1], long_row);

        assert_eq!(
            buf.plan_frames(target, long_row - 1).unwrap_err(),
            QwpWsNoFramePlan::RowAboveCap {
                table_idx: 0,
                row: 2,
                frame_size: long_row,
            }
        );
    }

    /// What the frames looked like that
    /// [`assert_frame_plan_of_tables_is_full`] has checked, for a test to
    /// tell that its targets reached the cases they are there for.
    #[cfg(feature = "_sender-qwp-ws")]
    #[derive(Debug, Default)]
    struct FramePlanShapes {
        /// Frames that hold blocks of three tables or more: a whole table
        /// lies between the last rows of one and the first rows of another.
        of_three_tables: usize,
        /// Frames that end where a table ends, because the first row of the
        /// next table did not fit.
        ending_with_a_table: usize,
        /// Frames that end inside a table.
        ending_inside_a_table: usize,
        /// Frames exactly as large as their target.
        exact: usize,
        /// The frame counts of the plans.
        frame_counts: std::collections::BTreeSet<usize>,
    }

    /// The largest frame without new symbols that holds `blocks`, each a
    /// table of `buf` and a range of its rows: 12 bytes of header, at most 3
    /// of dictionary start, 1 of symbol count, and the encoded blocks.
    #[cfg(feature = "_sender-qwp-ws")]
    fn encoded_frame_len_of_blocks(
        buf: &QwpWsColumnarBuffer,
        blocks: &[(usize, Range<u32>)],
    ) -> usize {
        let mut encoded = Vec::new();
        for (table_idx, rows) in blocks {
            let table = &buf.tables[*table_idx];
            let no_symbols = vec![Vec::new(); table.columns.len()];
            table
                .encode_rows(rows.clone(), &no_symbols, &mut encoded)
                .unwrap();
        }
        12 + 3 + 1 + encoded.len()
    }

    /// Plans `buf`, which may hold several tables, and checks the plan. The
    /// blocks hold every row once, the tables in buffer order and the rows
    /// of a table in order. A frame holds one block of a table at most.
    /// Every frame is within the target, and every frame but the last is
    /// full: the row that comes next would not fit, as one more row of the
    /// frame's last block or, when it is of another table, as a block of its
    /// own. Frame sizes are taken from encoded blocks, not from the bound.
    #[cfg(feature = "_sender-qwp-ws")]
    fn assert_frame_plan_of_tables_is_full(
        buf: &QwpWsColumnarBuffer,
        target: usize,
        shapes: &mut FramePlanShapes,
    ) {
        let plan = buf.plan_frames(target, target).unwrap();
        let frames: Vec<Vec<(usize, Range<u32>)>> = plan
            .frames()
            .map(|frame| {
                frame
                    .iter()
                    .map(|block| (block.table_idx, block.rows.clone()))
                    .collect()
            })
            .collect();

        let planned_rows: Vec<(usize, u32)> = frames
            .iter()
            .flatten()
            .flat_map(|(table_idx, rows)| rows.clone().map(move |row| (*table_idx, row)))
            .collect();
        let buffer_rows: Vec<(usize, u32)> = buf
            .tables
            .iter()
            .enumerate()
            .flat_map(|(table_idx, table)| (0..table.row_count).map(move |row| (table_idx, row)))
            .collect();
        assert_eq!(planned_rows, buffer_rows, "target {target}");

        let mut frame_lens = Vec::new();
        for (frame_idx, frame) in frames.iter().enumerate() {
            let case = format!("target {target} frame {frame_idx} {frame:?}");
            assert!(
                frame.iter().all(|(_, rows)| rows.start < rows.end),
                "{case}"
            );
            assert!(frame.windows(2).all(|pair| pair[0].0 < pair[1].0), "{case}");
            let len = encoded_frame_len_of_blocks(buf, frame);
            assert!(len <= target, "{case}");
            if let Some(next_frame) = frames.get(frame_idx + 1) {
                let (next_table, next_rows) = &next_frame[0];
                let mut one_more = frame.clone();
                let last = one_more.last_mut().unwrap();
                if last.0 == *next_table {
                    last.1.end += 1;
                    shapes.ending_inside_a_table += 1;
                } else {
                    one_more.push((*next_table, next_rows.start..next_rows.start + 1));
                    shapes.ending_with_a_table += 1;
                }
                assert!(
                    encoded_frame_len_of_blocks(buf, &one_more) > target,
                    "{case}"
                );
            }
            shapes.of_three_tables += usize::from(frame.len() >= 3);
            shapes.exact += usize::from(len == target);
            frame_lens.push(len);
        }
        assert_eq!(plan.frame_sizes(), frame_lens, "target {target}");
        shapes.frame_counts.insert(frames.len());
    }

    /// A buffer of several tables is cut into frames that take the tables in
    /// buffer order, hold one block of a table at most, stay within the
    /// target and are full.
    ///
    /// The tables: a wide one, a narrow one whose rows fit a frame many at a
    /// time, one of a single row, one without rows, and a wide one again.
    /// The targets go one byte at a time from the largest single row, as for
    /// one table, then around a half of the buffer and around all of it.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_cuts_several_tables_into_full_frames() {
        let narrow_row = |buf: &mut QwpWsColumnarBuffer, i: i64| {
            let row = buf.table("narrow").unwrap();
            row.column_i64("v", i).unwrap().at_now().unwrap();
        };
        let mut buf = QwpWsColumnarBuffer::new(127);
        // `clear` keeps the tables, so `no_rows` stays between the others.
        write_row_of_sized_kinds(&mut buf, "wide", 0);
        narrow_row(&mut buf, 0);
        write_row_of_sized_kinds(&mut buf, "one_row", 0);
        write_row_of_sized_kinds(&mut buf, "no_rows", 0);
        write_row_of_sized_kinds(&mut buf, "wide_too", 0);
        buf.clear();
        for i in 0..40 {
            write_row_of_sized_kinds(&mut buf, "wide", i);
        }
        for i in 0..9 {
            narrow_row(&mut buf, i);
        }
        write_row_of_sized_kinds(&mut buf, "one_row", 5);
        for i in 0..75 {
            write_row_of_sized_kinds(&mut buf, "wide_too", i);
        }
        let row_counts: Vec<u32> = buf.tables.iter().map(|table| table.row_count).collect();
        assert_eq!(row_counts, [40, 9, 1, 0, 75]);

        let whole_tables: Vec<(usize, Range<u32>)> = row_counts
            .iter()
            .enumerate()
            .filter(|(_, row_count)| **row_count > 0)
            .map(|(table_idx, row_count)| (table_idx, 0..*row_count))
            .collect();
        let largest_row = whole_tables
            .iter()
            .flat_map(|(table_idx, rows)| rows.clone().map(move |row| (*table_idx, row..row + 1)))
            .map(|row| encoded_frame_len_of_blocks(&buf, &[row]))
            .max()
            .unwrap();
        let whole = encoded_frame_len_of_blocks(&buf, &whole_tables);
        let targets = (largest_row..largest_row + 600)
            .chain(whole / 2 - 2..=whole / 2 + 2)
            .chain(whole - 2..=whole + 2);

        let mut shapes = FramePlanShapes::default();
        for target in targets {
            assert_frame_plan_of_tables_is_full(&buf, target, &mut shapes);
        }
        // The targets did reach the cases they are there for.
        assert!(shapes.of_three_tables > 100, "{shapes:?}");
        assert!(shapes.ending_with_a_table > 100, "{shapes:?}");
        assert!(shapes.ending_inside_a_table > 1000, "{shapes:?}");
        assert!(shapes.exact > 100, "{shapes:?}");
        let frame_counts = &shapes.frame_counts;
        assert!(frame_counts.contains(&1) && frame_counts.contains(&2));
        assert!(frame_counts.last().is_some_and(|most| *most > 50));
    }

    /// In a buffer of several tables too, a row whose frame is above the
    /// target travels in a frame of its own: the frame before it ends, and
    /// the rows after it, of its table or of the next one, go into the frame
    /// after it. With one row above the cap, in a table that is not the
    /// first, the buffer cannot be cut, and the planner names that row. With
    /// two such rows it names the first, although the second is the longer.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_of_several_tables_gives_a_row_above_the_target_a_frame_of_its_own()
     {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut ts = 0;
        for (table, lens) in [
            ("a", &[10, 10][..]),
            ("b", &[10, 500, 10]),
            ("c", &[10, 501]),
            ("d", &[10, 10]),
        ] {
            for len in lens {
                buf.table(table)
                    .unwrap()
                    .column_str("s", "x".repeat(*len).as_str())
                    .unwrap()
                    .at(TimestampNanos::new(ts))
                    .unwrap();
                ts += 1;
            }
        }
        // Two short rows of a table leave no room for a short row of the
        // next table, and one short row leaves room for just one.
        let target = 100;
        let frame_len = |blocks: &[(usize, Range<u32>)]| encoded_frame_len_of_blocks(&buf, blocks);
        assert!(frame_len(&[(0, 0..2), (1, 0..1)]) > target);
        assert!(frame_len(&[(1, 2..3), (2, 0..1)]) <= target);
        let long_row = frame_len(&[(1, 1..2)]);
        let longest_row = frame_len(&[(2, 1..2)]);
        assert!(long_row > target);
        assert_eq!(longest_row, long_row + 1);

        let plan = buf.plan_frames(target, longest_row).unwrap();
        let frames: Vec<Vec<(usize, Range<u32>)>> = plan
            .frames()
            .map(|frame| {
                frame
                    .iter()
                    .map(|block| (block.table_idx, block.rows.clone()))
                    .collect()
            })
            .collect();
        let expected = [
            vec![(0, 0..2)],
            vec![(1, 0..1)],
            vec![(1, 1..2)],
            vec![(1, 2..3), (2, 0..1)],
            vec![(2, 1..2)],
            vec![(3, 0..2)],
        ];
        assert_eq!(frames, expected);
        let frame_lens: Vec<usize> = expected.iter().map(|frame| frame_len(frame)).collect();
        assert_eq!(plan.frame_sizes(), frame_lens);
        assert_eq!((frame_lens[2], frame_lens[4]), (long_row, longest_row));

        // The cap takes the long row of the second table, not the longer
        // one of the third.
        assert_eq!(
            buf.plan_frames(target, long_row).unwrap_err(),
            QwpWsNoFramePlan::RowAboveCap {
                table_idx: 2,
                row: 1,
                frame_size: longest_row,
            }
        );
        // One byte less, and it takes neither.
        assert_eq!(
            buf.plan_frames(target, long_row - 1).unwrap_err(),
            QwpWsNoFramePlan::RowAboveCap {
                table_idx: 1,
                row: 1,
                frame_size: long_row,
            }
        );
    }

    /// A row that fits no frame is named, wherever it is: its table, its
    /// number and the size of the frame that would hold it alone. In a table
    /// with a symbol column that size has the two bytes more in which a
    /// frame counts its symbols. A cap of that size takes the row, and so
    /// does the cap below it once the row is a byte shorter. Of two such
    /// rows the planner names the one that comes first in the buffer, also
    /// when the other is the longer.
    ///
    /// Three tables, the second with a symbol column. Every row in turn is
    /// the long one, and every two rows. The target lets a frame hold one
    /// short row, or as many rows as the cap takes, so that the planner
    /// comes to the long row at the start of a frame and inside one.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_names_the_first_row_above_the_cap() {
        const ROWS: [u32; 3] = [3, 2, 3];
        const WITH_SYMBOLS: usize = 1;
        // The rows hold a string of 10 bytes, but for those of `long`: a
        // table, a row of it and the length of its string.
        let buffer_with = |long: &[(usize, u32, usize)]| {
            let mut buf = QwpWsColumnarBuffer::new(127);
            for (table_idx, rows) in ROWS.into_iter().enumerate() {
                for row in 0..rows {
                    let len = long
                        .iter()
                        .find(|long| (long.0, long.1) == (table_idx, row))
                        .map_or(10, |long| long.2);
                    let table = buf.table(format!("t{table_idx}").as_str()).unwrap();
                    if table_idx == WITH_SYMBOLS {
                        table.symbol("sym", "a").unwrap();
                    }
                    table
                        .column_str("s", "x".repeat(len).as_str())
                        .unwrap()
                        .at(TimestampNanos::new(i64::from(row)))
                        .unwrap();
                }
            }
            buf
        };
        // The frame that holds one row alone, by the bound of the row.
        let frame_of = |buf: &QwpWsColumnarBuffer, (table_idx, row): (usize, u32)| {
            let block = buf.tables[table_idx]
                .encoded_rows_bound(row..row + 1)
                .unwrap();
            12 + 3 + 1 + if table_idx == WITH_SYMBOLS { 2 } else { 0 } + block
        };
        let above_the_cap =
            |(table_idx, row): (usize, u32), frame_size: usize| QwpWsNoFramePlan::RowAboveCap {
                table_idx,
                row,
                frame_size,
            };
        let all_rows: Vec<(usize, u32)> = ROWS
            .into_iter()
            .enumerate()
            .flat_map(|(table_idx, rows)| (0..rows).map(move |row| (table_idx, row)))
            .collect();

        for &long in &all_rows {
            let buf = buffer_with(&[(long.0, long.1, 500)]);
            let size = frame_of(&buf, long);
            if long.0 != WITH_SYMBOLS {
                // The bound of a row without symbols is its encoded size.
                let block = (long.0, long.1..long.1 + 1);
                assert_eq!(size, encoded_frame_len_of_blocks(&buf, &[block]));
            }
            let a_byte_shorter = buffer_with(&[(long.0, long.1, 499)]);
            assert_eq!(frame_of(&a_byte_shorter, long), size - 1);
            for target in [64, size - 1] {
                let case = format!("row {long:?} target {target}");
                assert_eq!(
                    buf.plan_frames(target, size - 1).unwrap_err(),
                    above_the_cap(long, size),
                    "{case}"
                );
                let plan = a_byte_shorter.plan_frames(target, size - 1).unwrap();
                assert!(plan.frame_sizes().contains(&(size - 1)), "{case}");
                let plan = buf.plan_frames(target, size).unwrap();
                assert!(plan.frame_sizes().contains(&size), "{case}");
            }
        }

        for (first_idx, &first) in all_rows.iter().enumerate() {
            for &second in &all_rows[first_idx + 1..] {
                let buf = buffer_with(&[(first.0, first.1, 500), (second.0, second.1, 600)]);
                let (first_size, second_size) = (frame_of(&buf, first), frame_of(&buf, second));
                assert!(first_size < second_size);
                // A cap that takes neither row, and one that takes the first.
                for (cap, named) in [
                    (first_size - 1, above_the_cap(first, first_size)),
                    (second_size - 1, above_the_cap(second, second_size)),
                ] {
                    for target in [64, cap] {
                        assert_eq!(
                            buf.plan_frames(target, cap).unwrap_err(),
                            named,
                            "rows {first:?} and {second:?} target {target} cap {cap}"
                        );
                    }
                }
            }
        }
    }

    /// A frame counts its blocks in 16 bits. A buffer of more tables than
    /// that is cut there, however large the target is, and the frame of
    /// 65,535 blocks is a message that the encoder takes. A buffer of
    /// exactly that many tables is one frame.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_ends_a_frame_at_the_most_blocks_a_frame_counts() {
        const MOST_BLOCKS: usize = 65_535;
        let add_table = |buf: &mut QwpWsColumnarBuffer, table_idx: usize| {
            let row = buf.table(format!("t{table_idx}").as_str()).unwrap();
            row.column_i64("v", table_idx as i64)
                .unwrap()
                .at_now()
                .unwrap();
        };
        let mut buf = QwpWsColumnarBuffer::new(127);
        for table_idx in 0..MOST_BLOCKS {
            add_table(&mut buf, table_idx);
        }
        let plan = buf.plan_frames(usize::MAX, usize::MAX).unwrap();
        let blocks_per_frame: Vec<usize> = plan.frames().map(|frame| frame.len()).collect();
        assert_eq!(blocks_per_frame, [MOST_BLOCKS]);
        assert_eq!(plan.frame_sizes().len(), 1);

        for table_idx in MOST_BLOCKS..MOST_BLOCKS + 3 {
            add_table(&mut buf, table_idx);
        }
        let plan = buf.plan_frames(usize::MAX, usize::MAX).unwrap();
        let frames: Vec<&[QwpWsFrameBlock]> = plan.frames().collect();
        let blocks_per_frame: Vec<usize> = frames.iter().map(|frame| frame.len()).collect();
        assert_eq!(blocks_per_frame, [MOST_BLOCKS, 3]);
        for (table_idx, block) in frames.iter().copied().flatten().enumerate() {
            assert_eq!((block.table_idx, block.rows.clone()), (table_idx, 0..1));
        }

        let mut scratch = QwpWsEncodeScratch::new();
        let mut dict = SymbolGlobalDict::new();
        let mut frame = Vec::new();
        buf.encode_ws_frame(
            frames[0],
            &mut frame,
            &mut scratch,
            &mut dict,
            QWP_VERSION_1,
            true,
        )
        .unwrap();
        assert_eq!(u16::from_le_bytes([frame[6], frame[7]]), u16::MAX);
        // The dictionary start of a connection without symbols takes one
        // byte of the three that the planner counts.
        assert_eq!(plan.frame_sizes()[0], frame.len() + 2);

        // One block more is not a frame.
        let one_too_many: Vec<QwpWsFrameBlock> = (0..MOST_BLOCKS + 1)
            .map(|table_idx| QwpWsFrameBlock {
                table_idx,
                rows: 0..1,
            })
            .collect();
        let err = buf
            .encode_ws_frame(
                &one_too_many,
                &mut frame,
                &mut scratch,
                &mut dict,
                QWP_VERSION_1,
                true,
            )
            .unwrap_err();
        assert!(err.msg().contains("table count exceeds"), "{}", err.msg());
    }

    /// The planner does not cut a buffer without rows, and says that this is
    /// why. A table that holds no rows, which `clear` leaves behind, is not
    /// in the way. A table with a symbol column is cut like any other.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_does_not_cut_a_buffer_without_rows() {
        let target = 1024 * 1024;
        let block = |table_idx, rows| QwpWsFrameBlock { table_idx, rows };
        let mut buf = QwpWsColumnarBuffer::new(127);
        assert_eq!(
            buf.plan_frames(target, target).unwrap_err(),
            QwpWsNoFramePlan::NoRows
        );

        write_row_of_sized_kinds(&mut buf, "first", 0);
        write_row_of_sized_kinds(&mut buf, "second", 0);
        let plan = buf.plan_frames(target, target).unwrap();
        let frames: Vec<&[QwpWsFrameBlock]> = plan.frames().collect();
        assert_eq!(frames, [&[block(0, 0..1), block(1, 0..1)]]);

        buf.clear();
        assert_eq!(buf.tables.len(), 2);
        assert_eq!(
            buf.plan_frames(target, target).unwrap_err(),
            QwpWsNoFramePlan::NoRows
        );
        write_row_of_sized_kinds(&mut buf, "second", 0);
        write_row_of_sized_kinds(&mut buf, "second", 1);
        let plan = buf.plan_frames(target, target).unwrap();
        let frames: Vec<&[QwpWsFrameBlock]> = plan.frames().collect();
        assert_eq!(frames, [&[block(1, 0..2)]]);

        let row = buf.table("first").unwrap();
        row.symbol("sym", "a").unwrap().at_now().unwrap();
        let plan = buf.plan_frames(target, target).unwrap();
        let frames: Vec<&[QwpWsFrameBlock]> = plan.frames().collect();
        assert_eq!(frames, [&[block(0, 0..1), block(1, 0..2)]]);
    }

    /// A frame counts the symbols that it brings in one to three bytes. The
    /// planner counts three for a frame that holds rows of a table with a
    /// symbol column, and one for any other frame: two bytes more, once a
    /// frame. With them a frame is within the target and full, and the
    /// frame of a single row within the cap.
    ///
    /// The tables: one without symbols, two with, and one without again, so
    /// that frames hold blocks of both kinds and of both tables with
    /// symbols, and a frame without symbols follows one with.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_counts_the_symbols_of_a_frame_in_three_bytes() {
        const SYMBOLS: [usize; 2] = [1, 2];
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..12 {
            write_row_of_sized_kinds(&mut buf, "plain", i);
        }
        for i in 0..40 {
            write_row_of_symbols(&mut buf, "symbols", i, true);
        }
        for i in 0..15 {
            write_row_of_symbols(&mut buf, "symbols_too", i, false);
        }
        for i in 0..12 {
            write_row_of_sized_kinds(&mut buf, "more", i);
        }
        // The frame of `blocks`, by the bounds of the blocks.
        let frame_bound = |blocks: &[(usize, Range<u32>)]| {
            let with_symbols = blocks
                .iter()
                .any(|(table_idx, _)| SYMBOLS.contains(table_idx));
            let rows: usize = blocks
                .iter()
                .map(|(table_idx, rows)| buf.tables[*table_idx].encoded_rows_bound(rows.clone()))
                .map(Option::unwrap)
                .sum();
            12 + 3 + 1 + if with_symbols { 2 } else { 0 } + rows
        };
        let largest_row = buf
            .tables
            .iter()
            .enumerate()
            .flat_map(|(table_idx, table)| {
                (0..table.row_count).map(move |row| (table_idx, row..row + 1))
            })
            .map(|row| frame_bound(&[row]))
            .max()
            .unwrap();

        let (mut of_both, mut of_two_with_symbols, mut plain_after_symbols) = (0, 0, 0);
        for target in (largest_row..largest_row + 500).chain([usize::MAX]) {
            let plan = buf.plan_frames(target, target).unwrap();
            let frames: Vec<Vec<(usize, Range<u32>)>> = plan
                .frames()
                .map(|frame| {
                    let blocks = frame.iter();
                    blocks.map(|b| (b.table_idx, b.rows.clone())).collect()
                })
                .collect();
            let mut sizes = Vec::new();
            for (frame_idx, frame) in frames.iter().enumerate() {
                let case = format!("target {target} frame {frame_idx} {frame:?}");
                let size = frame_bound(frame);
                assert!(size <= target, "{case}");
                if let Some(next_frame) = frames.get(frame_idx + 1) {
                    let (next_table, next_rows) = &next_frame[0];
                    let mut one_more = frame.clone();
                    let last = one_more.last_mut().unwrap();
                    if last.0 == *next_table {
                        last.1.end += 1;
                    } else {
                        one_more.push((*next_table, next_rows.start..next_rows.start + 1));
                    }
                    assert!(frame_bound(&one_more) > target, "{case}");
                }
                let tables: Vec<usize> = frame.iter().map(|(table_idx, _)| *table_idx).collect();
                of_both += usize::from(tables.contains(&0) && tables.contains(&1));
                of_two_with_symbols += usize::from(tables.contains(&1) && tables.contains(&2));
                plain_after_symbols += usize::from(tables == [3]);
                sizes.push(size);
            }
            assert_eq!(plan.frame_sizes(), sizes, "target {target}");
        }
        assert!(
            of_both > 20 && of_two_with_symbols > 20 && plain_after_symbols > 20,
            "{of_both} {of_two_with_symbols} {plain_after_symbols}"
        );

        // A row of symbols alone in its frame, which is exactly the cap.
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..40 {
            write_row_of_symbols(&mut buf, "symbols", i, true);
        }
        let table = &buf.tables[0];
        let frame_of_row =
            |row: u32| 12 + 3 + 1 + 2 + table.encoded_rows_bound(row..row + 1).unwrap();
        let largest_row = (0..table.row_count).map(frame_of_row).max().unwrap();
        let plan = buf.plan_frames(largest_row, largest_row).unwrap();
        assert!(plan.frame_sizes().contains(&largest_row));
        // With a cap of one byte less the first row of that size fits no
        // frame, and the size that the planner names counts the two bytes.
        let first_largest = (0..table.row_count)
            .find(|row| frame_of_row(*row) == largest_row)
            .unwrap();
        assert!(first_largest > 0);
        let above_the_cap = QwpWsNoFramePlan::RowAboveCap {
            table_idx: 0,
            row: first_largest,
            frame_size: largest_row,
        };
        assert_eq!(
            buf.plan_frames(largest_row - 1, largest_row - 1)
                .unwrap_err(),
            above_the_cap
        );
        assert!(buf.plan_frames(64, largest_row).is_ok());
        assert_eq!(
            buf.plan_frames(64, largest_row - 1).unwrap_err(),
            above_the_cap
        );
    }

    /// The buffer takes a symbol of any length, and a connection refuses
    /// one longer than a mebibyte when a frame brings it. A buffer that
    /// holds such a symbol is not cut, so that no frame of a flush is
    /// published before the frame that fails: the planner says that it holds
    /// a value that cannot be sent. A flush of one frame reports the symbol.
    /// The longest symbol that a connection takes is cut, and so is the
    /// buffer once the row of the refused symbol is taken back.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_does_not_cut_a_symbol_that_a_connection_refuses() {
        const LONGEST: usize = MAX_PERSISTED_SYMBOL_ENTRY_LEN as usize;
        let cap = 8 * LONGEST;
        let add_symbol = |buf: &mut QwpWsColumnarBuffer, column: &str, len: usize| {
            let row = buf.table("symbols").unwrap();
            row.symbol("short", "a").unwrap();
            row.symbol(column, "x".repeat(len).as_str()).unwrap();
            row.at_now().unwrap();
        };
        let mut buf = QwpWsColumnarBuffer::new(127);
        write_row_of_sized_kinds(&mut buf, "first", 0);
        // A length of three bytes, and the longest that a connection takes.
        add_symbol(&mut buf, "long", 16_384);
        add_symbol(&mut buf, "long", LONGEST);
        add_symbol(&mut buf, "other", 5);
        write_row_of_sized_kinds(&mut buf, "last", 0);
        assert!(buf.plan_frames(cap, cap).is_ok());

        for column in ["long", "other"] {
            buf.set_marker().unwrap();
            add_symbol(&mut buf, column, LONGEST + 1);
            assert_eq!(
                buf.plan_frames(cap, cap).unwrap_err(),
                QwpWsNoFramePlan::UnsendableValue,
                "{column}"
            );
            let err = buf
                .encode_ws_replay_message(
                    &mut QwpWsEncodeScratch::new(),
                    &mut SymbolGlobalDict::new(),
                    QWP_VERSION_1,
                )
                .unwrap_err();
            assert_eq!(
                err.msg(),
                "QWP/WS symbol value is 1048577 bytes, exceeding the 1048576-byte per-symbol \
                 maximum",
                "{column}"
            );
            // The column keeps the mark of a long symbol, and holds none.
            buf.rewind_to_marker().unwrap();
            assert!(buf.plan_frames(cap, cap).is_ok(), "{column}");
        }
    }

    /// The largest DECIMAL256 and the smallest, and the numbers next to
    /// them, which are no DECIMAL256.
    #[cfg(feature = "_sender-qwp-ws")]
    const DECIMAL256_MAX: &str =
        "57896044618658097711785492504343953926634992332820282019728792003956564819967";
    #[cfg(feature = "_sender-qwp-ws")]
    const DECIMAL256_MIN: &str =
        "-57896044618658097711785492504343953926634992332820282019728792003956564819968";
    #[cfg(feature = "_sender-qwp-ws")]
    const ABOVE_DECIMAL256_MAX: &str =
        "57896044618658097711785492504343953926634992332820282019728792003956564819968";
    #[cfg(feature = "_sender-qwp-ws")]
    const BELOW_DECIMAL256_MIN: &str =
        "-57896044618658097711785492504343953926634992332820282019728792003956564819969";

    /// Adds a row whose one column `d` is a decimal of the width that `kind`
    /// names. An error is that of the column: the row is not added.
    #[cfg(feature = "_sender-qwp-ws")]
    fn add_decimal_row(
        buf: &mut QwpWsColumnarBuffer,
        table: &str,
        kind: &str,
        value: &str,
    ) -> crate::Result<()> {
        let row = buf.table(table)?;
        match kind {
            "dec" => row.column_dec("d", value),
            "dec64" => row.column_dec64("d", value),
            _ => row.column_dec128("d", value),
        }?;
        buf.at_now()
    }

    /// The buffer takes a decimal value that the encoder later refuses: a
    /// value is brought to the scale of its column, which the first value
    /// set, only when it is encoded. A buffer that holds such a value is not
    /// cut, in whichever of its tables the value is, so that no frame of a
    /// flush is published before the frame that fails: the planner says that
    /// it holds a value that cannot be sent. A flush of one frame reports
    /// the value. Without the row of that value the buffer is cut.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_does_not_cut_a_decimal_the_encoder_refuses() {
        const LOSES_DIGITS: &str =
            "cannot rescale decimal from scale 2 to 1 without precision loss";
        let target = 1024 * 1024;
        for (kind, first, refused, error) in [
            // More digits after the point than the scale of the column has.
            ("dec", "1.5", "1.25", LOSES_DIGITS),
            ("dec64", "1.5", "1.25", LOSES_DIGITS),
            ("dec128", "1.5", "1.25", LOSES_DIGITS),
            // Within the width at its own scale, too large at the column's.
            (
                "dec64",
                "1.000001",
                "9000000000000000000",
                "decimal value does not fit DECIMAL64 wire width",
            ),
            (
                "dec128",
                "1.000001",
                "170141183460469231731687303715884105727",
                "decimal value does not fit DECIMAL128 wire width",
            ),
            (
                "dec",
                "1.5",
                DECIMAL256_MAX,
                "QWP decimal rescale exceeds DECIMAL256 range",
            ),
            (
                "dec",
                "0.1",
                "5789604461865809771178549250434395392663499233282028201972879200395656481997",
                "QWP decimal rescale exceeds signed DECIMAL256 range",
            ),
            // Of the column's scale, and no DECIMAL256.
            (
                "dec",
                "1",
                ABOVE_DECIMAL256_MAX,
                "QWP decimal value exceeds signed DECIMAL256 range",
            ),
            (
                "dec",
                "1",
                BELOW_DECIMAL256_MIN,
                "QWP decimal value exceeds signed DECIMAL256 range",
            ),
        ] {
            let case = format!("{kind}: {first}, then {refused}");
            let mut buf = QwpWsColumnarBuffer::new(127);
            write_row_of_sized_kinds(&mut buf, "first", 0);
            add_decimal_row(&mut buf, "decimals", kind, first).unwrap();
            assert!(buf.plan_frames(target, target).is_ok(), "{case}");

            buf.set_marker().unwrap();
            add_decimal_row(&mut buf, "decimals", kind, refused).unwrap();
            write_row_of_sized_kinds(&mut buf, "last", 0);
            assert_eq!(
                buf.plan_frames(target, target).unwrap_err(),
                QwpWsNoFramePlan::UnsendableValue,
                "{case}"
            );
            let err = buf
                .encode_ws_replay_message(
                    &mut QwpWsEncodeScratch::new(),
                    &mut SymbolGlobalDict::new(),
                    QWP_VERSION_1,
                )
                .unwrap_err();
            assert_eq!(err.msg(), error, "{case}");

            buf.rewind_to_marker().unwrap();
            write_row_of_sized_kinds(&mut buf, "last", 0);
            let plan = buf.plan_frames(target, target).unwrap();
            assert_eq!(plan.frames().map(<[_]>::len).collect::<Vec<_>>(), [3]);
        }
    }

    /// Whether the encoder writes `value` in a column of `scale` whose values
    /// are `width` bytes wide.
    #[cfg(feature = "_sender-qwp-ws")]
    fn encoder_writes_decimal(value: &StoredQwpDecimal, scale: u8, width: usize) -> bool {
        value.wire_bytes_with_scale(scale).is_ok_and(|bytes| {
            width == QWP_DECIMAL_MAG_BYTES || narrow_decimal_le_fits(&bytes, width).is_some()
        })
    }

    /// A decimal column of `scale` whose values are `width` bytes wide: a
    /// null, then `value`.
    #[cfg(feature = "_sender-qwp-ws")]
    fn decimal_column_values(
        width: usize,
        scale: u8,
        value: StoredQwpDecimal,
    ) -> QwpWsColumnValues {
        let cells = vec![
            QwpWsDecimalCell {
                row_idx: 0,
                value: None,
            },
            QwpWsDecimalCell {
                row_idx: 1,
                value: Some(value),
            },
        ];
        match width {
            8 => QwpWsColumnValues::Decimal64 {
                cells,
                decimal_scale: scale,
            },
            16 => QwpWsColumnValues::Decimal128 {
                cells,
                decimal_scale: scale,
            },
            _ => QwpWsColumnValues::Decimal {
                cells,
                decimal_scale: scale,
            },
        }
    }

    /// A whole number in a decimal column of scale `d`, for every `d` that
    /// leaves it a digit: the largest that `10^d` takes to at most the limit
    /// of the width is written, the next one is not, of either sign (the
    /// limits of the two signs differ in the last digit, which the rescale
    /// makes 0), and neither is ten times the next one; 1 is written. Bit
    /// lengths decide some of these values; the others the check rescales.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_decimal_check_takes_a_rescaled_value_up_to_the_limit_of_its_width() {
        for (width, max) in [
            (8, "9223372036854775807"),
            (16, "170141183460469231731687303715884105727"),
            (QWP_DECIMAL_MAG_BYTES, DECIMAL256_MAX),
        ] {
            let mut bound_answers = std::collections::BTreeSet::new();
            for scale in 1..max.len() as u8 {
                let digits = &max[..max.len() - usize::from(scale)];
                let at = parse_decimal_text(digits).unwrap().unwrap();
                assert_eq!(at.scale, 0);
                let mut past = at;
                add_mag_small(&mut past.magnitude, 1, "").unwrap();
                let mut ten_times_past = past;
                mul_mag_small(&mut ten_times_past.magnitude, 10, "").unwrap();
                let one = parse_decimal_text("1").unwrap().unwrap();
                for negative in [false, true] {
                    for (value, writes) in [
                        (one, true),
                        (at, true),
                        (past, false),
                        (ten_times_past, false),
                    ] {
                        let value = StoredQwpDecimal { negative, ..value };
                        let case = format!("width {width}, scale {scale}: {value:?}");
                        assert_eq!(
                            encoder_writes_decimal(&value, scale, width),
                            writes,
                            "{case}"
                        );
                        assert_eq!(
                            decimal_column_values(width, scale, value).decimals_can_be_encoded(),
                            writes,
                            "{case}"
                        );
                        let bound = value.fits_with_scale_by_bit_length(scale, width);
                        assert!(bound.is_none_or(|fits| fits == writes), "{case}");
                        bound_answers.insert(bound);
                    }
                }
            }
            assert_eq!(
                bound_answers.into_iter().collect::<Vec<_>>(),
                [None, Some(false), Some(true)],
                "width {width}"
            );
        }
    }

    /// Where bit lengths decide whether a rescaled decimal fits its width,
    /// they say what the rescale says: for zero, the largest magnitude and
    /// those next to each power of two, of either sign, for every scale
    /// difference up to the largest scale, and for a value with more digits
    /// after the point than its column.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_decimal_bit_length_bound_agrees_with_the_rescale() {
        let mut magnitudes = vec![
            [0u64; QWP_DECIMAL_MAG_LIMBS],
            [u64::MAX; QWP_DECIMAL_MAG_LIMBS],
        ];
        for bit in 0..QWP_DECIMAL_MAG_BYTES * 8 {
            let mut power = [0u64; QWP_DECIMAL_MAG_LIMBS];
            power[bit / 64] = 1 << (bit % 64);
            let mut below = [0u64; QWP_DECIMAL_MAG_LIMBS];
            below[..bit / 64].fill(u64::MAX);
            below[bit / 64] = (1 << (bit % 64)) - 1;
            let mut above = power;
            add_mag_small(&mut above, 1, "").unwrap();
            magnitudes.extend([below, power, above]);
        }
        let (mut decided, mut undecided) = (0, 0);
        for magnitude in magnitudes {
            for negative in [false, true] {
                for (value_scale, scales) in [(0, 0..=QWP_DECIMAL_MAX_SCALE), (5, 0..=4)] {
                    let value = StoredQwpDecimal {
                        scale: value_scale,
                        negative,
                        magnitude,
                    };
                    for scale in scales {
                        for width in [8, 16, QWP_DECIMAL_MAG_BYTES] {
                            match value.fits_with_scale_by_bit_length(scale, width) {
                                Some(fits) => {
                                    decided += 1;
                                    assert_eq!(
                                        fits,
                                        encoder_writes_decimal(&value, scale, width),
                                        "width {width}, scale {scale}: {value:?}"
                                    );
                                }
                                None => undecided += 1,
                            }
                        }
                    }
                }
            }
        }
        assert!(decided > 0 && undecided > 0, "{decided} {undecided}");
    }

    /// Of a value that cannot be sent and a row above the cap, the planner
    /// names the one that it comes to first. It takes the tables in buffer
    /// order, and looks through a table for such a value before it cuts the
    /// rows of that table. So it names the row only when the table of the
    /// row comes before the table of the value.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_names_what_it_comes_to_first() {
        // Two tables of two rows, each row a string and a decimal. The
        // first row of a table sets the scale of its decimals to one digit,
        // so the encoder refuses the second row of `refused_table`. Row
        // `long` has the long string.
        let buffer_with = |long: (usize, u32), refused_table: usize| {
            let mut buf = QwpWsColumnarBuffer::new(127);
            for table_idx in 0..2 {
                for row in 0..2 {
                    let len = if (table_idx, row) == long { 500 } else { 10 };
                    let refused = table_idx == refused_table && row == 1;
                    buf.table(format!("t{table_idx}").as_str())
                        .unwrap()
                        .column_str("s", "x".repeat(len).as_str())
                        .unwrap()
                        .column_dec64("d", if refused { "1.25" } else { "1.5" })
                        .unwrap()
                        .at(TimestampNanos::new(i64::from(row)))
                        .unwrap();
                }
            }
            buf
        };
        for (long, refused_table, names_the_row) in [
            ((0, 0), 1, true),
            ((0, 1), 1, true),
            ((1, 0), 0, false),
            ((1, 1), 0, false),
            // One table holds both, the row before the value and with it.
            ((0, 0), 0, false),
            ((0, 1), 0, false),
            ((1, 0), 1, false),
            ((1, 1), 1, false),
        ] {
            let case = format!("long row {long:?}, refused value in table {refused_table}");
            let buf = buffer_with(long, refused_table);
            let (table_idx, row) = long;
            let frame_size = 12
                + 3
                + 1
                + buf.tables[table_idx]
                    .encoded_rows_bound(row..row + 1)
                    .unwrap();
            let named = if names_the_row {
                QwpWsNoFramePlan::RowAboveCap {
                    table_idx,
                    row,
                    frame_size,
                }
            } else {
                QwpWsNoFramePlan::UnsendableValue
            };
            assert_eq!(
                buf.plan_frames(64, frame_size - 1).unwrap_err(),
                named,
                "{case}"
            );
            // Once the cap takes the row, the value is what is in the way.
            assert_eq!(
                buf.plan_frames(64, frame_size).unwrap_err(),
                QwpWsNoFramePlan::UnsendableValue,
                "{case}"
            );
        }
    }

    /// The planner refuses the decimal values that the encoder refuses, as
    /// values that cannot be sent, and no others: for each width, every pair
    /// of the values below, the first of which sets the scale of the column.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_plan_takes_the_decimals_the_encoder_takes() {
        let values = [
            "1.5",
            "1.25",
            "-1.25",
            "0",
            "0.000",
            "NaN",
            "9223372036854775807",
            "-9223372036854775808",
            "9223372036854775808",
            "922337203685477580.7",
            "92233720368547758.08",
            "170141183460469231731687303715884105727",
            "-170141183460469231731687303715884105728",
            "17014118346046923173168730371588410572.7",
            DECIMAL256_MAX,
            DECIMAL256_MIN,
            ABOVE_DECIMAL256_MAX,
            BELOW_DECIMAL256_MIN,
            "1e70",
            "1e-70",
        ];
        let mut scratch = QwpWsEncodeScratch::new();
        for kind in ["dec", "dec64", "dec128"] {
            let (mut taken, mut refused) = (0, 0);
            for first in values {
                for second in values {
                    let mut buf = QwpWsColumnarBuffer::new(127);
                    // A value too large for the width at its own scale is
                    // refused when it is added.
                    let added = [first, second]
                        .into_iter()
                        .filter(|value| add_decimal_row(&mut buf, "t", kind, value).is_ok())
                        .count();
                    if added == 0 {
                        continue;
                    }
                    let encoded = buf
                        .encode_ws_replay_message(
                            &mut scratch,
                            &mut SymbolGlobalDict::new(),
                            QWP_VERSION_1,
                        )
                        .is_ok();
                    assert_eq!(
                        buf.plan_frames(usize::MAX, usize::MAX).err(),
                        (!encoded).then_some(QwpWsNoFramePlan::UnsendableValue),
                        "{kind}: {first}, then {second}"
                    );
                    taken += usize::from(encoded);
                    refused += usize::from(!encoded);
                }
            }
            assert!(taken > 100 && refused > 30, "{kind}: {taken} {refused}");
        }
    }

    /// A connection dictionary that earlier flushes left with `symbols`
    /// symbols. The dictionary start of a frame then takes one byte (up to
    /// 127 symbols), two (up to 16,383) or three.
    #[cfg(feature = "_sender-qwp-ws")]
    fn connection_dict_of(symbols: u32) -> SymbolGlobalDict {
        let mut dict = SymbolGlobalDict::new();
        for id in 0..symbols {
            dict.intern(format!("s{id}").as_bytes()).unwrap();
        }
        assert_eq!(dict.next_id(), u64::from(symbols));
        dict
    }

    /// A frame that holds a whole table is the message a flush sends today,
    /// byte for byte: as a commit frame and as a deferred one, whatever the
    /// connection dictionary holds.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_of_a_whole_table_is_the_replay_message() {
        // Not the protocol's version, so that a frame must take it as given.
        const VERSION: u8 = QWP_VERSION_1 + 1;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..130 {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        let plan = buf.plan_frames(usize::MAX, usize::MAX).unwrap();
        let frames: Vec<&[QwpWsFrameBlock]> = plan.frames().collect();
        assert_eq!(frames.len(), 1);

        for symbols in [0, 200, 20_000] {
            for defer_commit in [false, true] {
                let mut dict = connection_dict_of(symbols);
                let mut message = Vec::new();
                buf.encode_ws_replay_message_with_defer(
                    &mut message,
                    &mut QwpWsEncodeScratch::new(),
                    &mut dict,
                    VERSION,
                    defer_commit,
                    true,
                )
                .unwrap();

                // What an earlier frame left in the output must not stay.
                let mut frame = vec![0xAA; 3];
                buf.encode_ws_frame(
                    frames[0],
                    &mut frame,
                    &mut QwpWsEncodeScratch::new(),
                    &mut dict,
                    VERSION,
                    defer_commit,
                )
                .unwrap();
                assert_eq!(frame, message, "symbols {symbols} defer {defer_commit}");
            }
        }
    }

    /// The frames of a plan are messages that carry the table in order. Each
    /// has the header of a message with one table, the defer flag as asked,
    /// an empty dictionary section and a block that decodes to the rows of
    /// its range. A frame is never longer than the planner counted, so it is
    /// within the target, and exactly as long when the dictionary start
    /// takes its three bytes.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frames_of_a_plan_carry_the_table_in_order() {
        const ROWS: u32 = 130;
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..i64::from(ROWS) {
            write_row_of_sized_kinds(&mut buf, "sized", i);
        }
        let table = &buf.tables[0];
        let no_symbols = vec![Vec::new(); table.columns.len()];
        let mut block = Vec::new();
        table.encode_rows(0..ROWS, &no_symbols, &mut block).unwrap();
        let whole = decode_ws_table_block(&block);
        assert_eq!(whole.rows.len(), ROWS as usize);
        // Rows are compared as text: a float column left out of a row decodes
        // to NaN, which is not equal to itself.
        let as_text = |rows: &[Vec<DecodedValue>]| -> Vec<String> {
            rows.iter().map(|row| format!("{row:?}")).collect()
        };
        let whole_rows = as_text(&whole.rows);

        let largest_row = (0..ROWS)
            .map(|row| encoded_frame_len(table, row..row + 1))
            .max()
            .unwrap();
        let whole_len = encoded_frame_len(table, 0..ROWS);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut frame = Vec::new();
        for (symbols, start_len) in [(0, 1), (200, 2), (20_000, 3)] {
            let mut dict = connection_dict_of(symbols);
            let mut dict_start = Vec::new();
            write_qwp_varint(&mut dict_start, u64::from(symbols));
            assert_eq!(dict_start.len(), start_len);
            let block_start = QWP_MESSAGE_HEADER_SIZE + start_len + 1;

            let mut frame_counts = std::collections::BTreeSet::new();
            let targets = (largest_row..largest_row + 600)
                .step_by(7)
                .chain([whole_len * 2 / 3, whole_len]);
            for target in targets {
                let plan = buf.plan_frames(target, target).unwrap();
                let frame_count = plan.frames().count();
                let mut rows_seen = Vec::new();
                for (frame_idx, blocks) in plan.frames().enumerate() {
                    let defer_commit = frame_idx + 1 < frame_count;
                    buf.encode_ws_frame(
                        blocks,
                        &mut frame,
                        &mut scratch,
                        &mut dict,
                        QWP_VERSION_1,
                        defer_commit,
                    )
                    .unwrap();
                    let rows = blocks[0].rows.clone();
                    let case = format!("symbols {symbols} target {target} rows {rows:?}");

                    assert_eq!(&frame[..4], b"QWP1", "{case}");
                    assert_eq!(frame[4], QWP_VERSION_1, "{case}");
                    let flags = if defer_commit {
                        QWP_FLAG_DELTA_SYMBOL_DICT | QWP_FLAG_DEFER_COMMIT
                    } else {
                        QWP_FLAG_DELTA_SYMBOL_DICT
                    };
                    assert_eq!(frame[5], flags, "{case}");
                    assert_eq!(u16::from_le_bytes([frame[6], frame[7]]), 1, "{case}");
                    assert_eq!(
                        u32::from_le_bytes(frame[8..12].try_into().unwrap()) as usize,
                        frame.len() - QWP_MESSAGE_HEADER_SIZE,
                        "{case}"
                    );
                    assert_eq!(
                        frame[QWP_MESSAGE_HEADER_SIZE..block_start - 1],
                        dict_start,
                        "{case}"
                    );
                    assert_eq!(frame[block_start - 1], 0, "{case}");

                    let block = &frame[block_start..];
                    assert_eq!(
                        Some(block.len()),
                        table.encoded_rows_bound(rows.clone()),
                        "{case}"
                    );
                    assert!(frame.len() <= target, "{case}");
                    assert_eq!(
                        frame.len() == encoded_frame_len(table, rows.clone()),
                        start_len == 3,
                        "{case}"
                    );

                    let part = decode_ws_table_block(block);
                    assert_eq!(part.name, whole.name, "{case}");
                    assert_eq!(part.columns.len(), whole.columns.len(), "{case}");
                    let part_rows = as_text(&part.rows);
                    assert_eq!(
                        part_rows,
                        whole_rows[rows.start as usize..rows.end as usize],
                        "{case}"
                    );
                    rows_seen.extend(part_rows);
                }
                assert_eq!(rows_seen, whole_rows, "symbols {symbols} target {target}");
                frame_counts.insert(frame_count);
            }
            // The targets did give a single frame, two, and many small ones.
            assert!(frame_counts.contains(&1) && frame_counts.contains(&2));
            assert!(frame_counts.last().is_some_and(|most| *most > 60));
        }
    }

    /// A frame takes its blocks in the order they are listed, each from its
    /// own table and row range: after the dictionary section come the blocks
    /// back to back, and the header counts them. The blocks are written by
    /// hand, the second table first, which is not the order of a plan.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_columnar_frame_holds_its_blocks_back_to_back() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        for i in 0..6 {
            buf.table("narrow")
                .unwrap()
                .column_i64("v", i)
                .unwrap()
                .at(TimestampNanos::new(i))
                .unwrap();
        }
        for i in 0..14 {
            write_row_of_sized_kinds(&mut buf, "wide", i);
        }
        assert!(buf.tables[1].columns.len() > buf.tables[0].columns.len());
        let blocks = [
            QwpWsFrameBlock {
                table_idx: 1,
                rows: 2..14,
            },
            QwpWsFrameBlock {
                table_idx: 0,
                rows: 1..4,
            },
        ];
        let mut expected = Vec::new();
        for block in &blocks {
            let table = &buf.tables[block.table_idx];
            let no_symbols = vec![Vec::new(); table.columns.len()];
            table
                .encode_rows(block.rows.clone(), &no_symbols, &mut expected)
                .unwrap();
        }

        let mut frame = Vec::new();
        buf.encode_ws_frame(
            &blocks,
            &mut frame,
            &mut QwpWsEncodeScratch::new(),
            &mut SymbolGlobalDict::new(),
            QWP_VERSION_1,
            false,
        )
        .unwrap();
        assert_eq!(u16::from_le_bytes([frame[6], frame[7]]), 2);
        assert_eq!(
            u32::from_le_bytes(frame[8..12].try_into().unwrap()) as usize,
            frame.len() - QWP_MESSAGE_HEADER_SIZE
        );
        // An empty dictionary section: start 0, no symbols.
        assert_eq!(
            frame[QWP_MESSAGE_HEADER_SIZE..QWP_MESSAGE_HEADER_SIZE + 2],
            [0, 0]
        );
        assert_eq!(frame[QWP_MESSAGE_HEADER_SIZE + 2..], expected);
    }

    /// Times cutting one table of 1, 10 and 100 MiB into 2 MiB frames, next
    /// to encoding the blocks of the plan, alone and as frames. Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_columnar_frame_plan_benchmark --lib -- --ignored --nocapture --test-threads=1`
    /// Every column of a table has one kind (0, 3, 4 or 5 of
    /// `fill_qwp_ws_encode_shape`: long, string, timestamp, symbol). The
    /// last tables hold rows of very uneven size: string columns that are
    /// short in one half of the rows and a hundred times longer in the other
    /// half, so that the average row says little about where a frame ends.
    /// Then come buffers of 10 and 100 MiB whose rows are spread evenly over
    /// 1 to 100,000 tables of six columns (`kind=tables`). Before those come
    /// tables of the kinds 7 to 12 of `fill_qwp_ws_encode_shape`: decimals,
    /// arrays, LONG256 and geohashes. `check_us_min` is the time of looking
    /// at every decimal value for one that the encoder refuses, which the
    /// planner does and `plan_us` holds. `encoded_bytes` is what the frames
    /// of the plan take: next to `frames` it tells how full they are.
    ///
    /// Kind 5 gives every column the same four symbols. The tables after it
    /// have symbols that keep coming, evenly over the rows, in six symbol
    /// columns of 100,000 symbols each (`symbols_100k`), or one new symbol a
    /// row next to five longs (`symbols_fresh`: 1.7 million of them in 100
    /// MiB, near the most a connection holds), and buffers of many tables
    /// with one such column each (`symbol_tables`). `frame_us` is the frames
    /// on a connection that knows none of the symbols, `known_us` on one
    /// that knows them all, with `known_bytes` for what the frames take
    /// then. `whole_us` is the whole buffer as one message, which a buffer
    /// above the frame cap is not sent as; 0 when a message cannot hold it.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_columnar_frame_plan_benchmark() {
        use std::{hint::black_box, time::Instant};

        const TARGET: usize = 2 * 1024 * 1024;
        const SAMPLES: usize = 7;
        let time_plan = |shape: &str, cols: usize, mib: usize, buf: &QwpWsColumnarBuffer| {
            let mut plan_us = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                let started = Instant::now();
                let plan = buf.plan_frames(TARGET, TARGET).unwrap();
                plan_us.push(started.elapsed().as_secs_f64() * 1e6);
                black_box(plan.frame_ends.len());
            }
            plan_us.sort_by(f64::total_cmp);

            let mut check_us = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                let started = Instant::now();
                let can = buf
                    .tables
                    .iter()
                    .flat_map(|table| &table.columns)
                    .all(|column| column.values.decimals_can_be_encoded());
                check_us.push(started.elapsed().as_secs_f64() * 1e6);
                assert!(black_box(can));
            }
            check_us.sort_by(f64::total_cmp);

            // The look for a symbol that a connection does not take, as the
            // planner does it, and as a walk over every symbol.
            let mut symbol_check_us = Vec::with_capacity(SAMPLES);
            let mut symbol_walk_us = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                let started = Instant::now();
                let can = buf
                    .tables
                    .iter()
                    .flat_map(|table| &table.columns)
                    .all(|column| column.symbols_can_be_interned());
                symbol_check_us.push(started.elapsed().as_secs_f64() * 1e6);
                assert!(black_box(can));

                let started = Instant::now();
                let can = buf
                    .tables
                    .iter()
                    .flat_map(|table| &table.columns)
                    .all(|column| match &column.values {
                        QwpWsColumnValues::Symbol { dict, .. } => dict
                            .iter()
                            .all(|entry| u64::from(entry.len) <= MAX_PERSISTED_SYMBOL_ENTRY_LEN),
                        _ => true,
                    });
                symbol_walk_us.push(started.elapsed().as_secs_f64() * 1e6);
                assert!(black_box(can));
            }
            symbol_check_us.sort_by(f64::total_cmp);
            symbol_walk_us.sort_by(f64::total_cmp);

            let plan = buf.plan_frames(TARGET, TARGET).unwrap();
            let frame_count = plan.frames().count();
            let mut scratch = QwpWsEncodeScratch::new();
            let mut block = Vec::with_capacity(TARGET);
            // The frames of the plan for `dict`: the time and the bytes.
            let mut encode_frames = |dict: &mut SymbolGlobalDict| {
                let started = Instant::now();
                let mut bytes = 0;
                for (frame_idx, blocks) in plan.frames().enumerate() {
                    buf.encode_ws_frame(
                        blocks,
                        &mut block,
                        &mut scratch,
                        dict,
                        QWP_VERSION_1,
                        frame_idx + 1 < frame_count,
                    )
                    .unwrap();
                    bytes += black_box(block.len());
                }
                (started.elapsed().as_secs_f64() * 1e6, bytes)
            };
            let mut dict = SymbolGlobalDict::new();
            let mut frame_us = Vec::with_capacity(SAMPLES);
            let mut encoded_bytes = 0;
            for _ in 0..SAMPLES {
                dict = SymbolGlobalDict::new();
                let (us, bytes) = encode_frames(&mut dict);
                frame_us.push(us);
                encoded_bytes = bytes;
            }
            frame_us.sort_by(f64::total_cmp);
            let mut known_us = Vec::with_capacity(SAMPLES);
            let mut known_bytes = 0;
            for _ in 0..SAMPLES {
                let (us, bytes) = encode_frames(&mut dict);
                known_us.push(us);
                known_bytes = bytes;
            }
            known_us.sort_by(f64::total_cmp);

            // The blocks alone. The frames left the connection id of every
            // symbol in `scratch`.
            let mut encode_us = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                let started = Instant::now();
                for frame in plan.frames() {
                    block.clear();
                    for rows_of_table in frame {
                        buf.tables[rows_of_table.table_idx]
                            .encode_rows(
                                rows_of_table.rows.clone(),
                                &scratch.per_segment_symbol_globals[rows_of_table.table_idx],
                                &mut block,
                            )
                            .unwrap();
                    }
                    black_box(block.len());
                }
                encode_us.push(started.elapsed().as_secs_f64() * 1e6);
            }
            encode_us.sort_by(f64::total_cmp);

            let mut whole_us = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                dict = SymbolGlobalDict::new();
                let started = Instant::now();
                let encoded = buf.encode_ws_replay_message_with_defer(
                    &mut block,
                    &mut scratch,
                    &mut dict,
                    QWP_VERSION_1,
                    false,
                    true,
                );
                whole_us.push(started.elapsed().as_secs_f64() * 1e6);
                black_box(block.len());
                if encoded.is_err() {
                    // More tables than a message counts.
                    whole_us = vec![0.0];
                    break;
                }
            }
            whole_us.sort_by(f64::total_cmp);

            eprintln!(
                "frame_plan_bench kind={shape} cols={cols} mib={mib} tables={} rows={} bytes={} frames={frame_count} plan_us_min={:.0} plan_us_median={:.0} encode_us_min={:.0} encode_us_median={:.0} frame_us_min={:.0} frame_us_median={:.0} check_us_min={:.0} encoded_bytes={} symbols={} symbol_check_us_min={:.0} symbol_walk_us_min={:.0} known_us_min={:.0} known_bytes={} whole_us_min={:.0}",
                buf.tables.len(),
                buf.tables.iter().map(|table| table.row_count).sum::<u32>(),
                buf.len(),
                plan_us[0],
                plan_us[SAMPLES / 2],
                encode_us[0],
                encode_us[SAMPLES / 2],
                frame_us[0],
                frame_us[SAMPLES / 2],
                check_us[0],
                encoded_bytes,
                dict.next_id(),
                symbol_check_us[0],
                symbol_walk_us[0],
                known_us[0],
                known_bytes,
                whole_us[0],
            );
        };
        let names = |cols: usize| -> Vec<String> {
            (0..cols).map(|col_idx| format!("c{col_idx}")).collect()
        };

        for (kind, cols) in [
            (0, 6),
            (3, 6),
            (4, 6),
            (0, 100),
            (3, 100),
            (4, 100),
            (0, 1000),
        ] {
            let names = names(cols);
            let mut probe = QwpWsColumnarBuffer::new(127);
            fill_qwp_ws_encode_shape(&mut probe, &names, 100, Some(kind));
            for mib in [1, 10, 100] {
                let rows = mib * 1024 * 1024 * 100 / probe.len();
                let mut buf = QwpWsColumnarBuffer::new(127);
                fill_qwp_ws_encode_shape(&mut buf, &names, rows, Some(kind));
                time_plan(&kind.to_string(), cols, mib, &buf);
            }
        }

        // The kinds that hold decimals, arrays, LONG256 and geohashes.
        for (kind, cols) in [(7, 6), (8, 6), (9, 6), (10, 6), (11, 6), (12, 6), (7, 100)] {
            let names = names(cols);
            let mut probe = QwpWsColumnarBuffer::new(127);
            fill_qwp_ws_encode_shape(&mut probe, &names, 100, Some(kind));
            for mib in [10, 100] {
                let rows = mib * 1024 * 1024 * 100 / probe.len();
                let mut buf = QwpWsColumnarBuffer::new(127);
                fill_qwp_ws_encode_shape(&mut buf, &names, rows, Some(kind));
                time_plan(&kind.to_string(), cols, mib, &buf);
            }
        }

        let long = "x".repeat(200);
        for (shape, long_first, cols) in [
            ("short_then_long", false, 6),
            ("long_then_short", true, 6),
            ("long_then_short", true, 100),
        ] {
            let names = names(cols);
            for mib in [10, 100] {
                // A short row takes 6 bytes a column, a long one 204.
                let rows = mib * 1024 * 1024 / (cols * 105 + 8);
                let mut buf = QwpWsColumnarBuffer::new(127);
                for row_idx in 0..rows {
                    let value = if (row_idx < rows / 2) == long_first {
                        long.as_str()
                    } else {
                        "ab"
                    };
                    buf.table("uneven").unwrap();
                    for name in &names {
                        buf.column_str(name.as_str(), value).unwrap();
                    }
                    buf.at(TimestampNanos::new(row_idx as i64)).unwrap();
                }
                time_plan(shape, cols, mib, &buf);
            }
        }

        // Many tables: a long, a string and a timestamp column, twice over.
        let six_names = names(6);
        let fill_table = |buf: &mut QwpWsColumnarBuffer, table: &str, rows: usize| {
            for row_idx in 0..rows {
                let seq = row_idx as i64;
                buf.table(table).unwrap();
                for (col_idx, name) in six_names.iter().enumerate() {
                    match col_idx % 3 {
                        0 => buf.column_i64(name.as_str(), seq),
                        1 => buf.column_str(name.as_str(), "SYM000"),
                        _ => buf.column_ts(name.as_str(), TimestampMicros::new(seq)),
                    }
                    .unwrap();
                }
                buf.at(TimestampNanos::new(seq)).unwrap();
            }
        };
        let mut probe = QwpWsColumnarBuffer::new(127);
        fill_table(&mut probe, "t0", 100);
        for tables in [1, 10, 100, 1000, 10_000, 100_000] {
            for mib in [10, 100] {
                let rows = mib * 1024 * 1024 * 100 / probe.len() / tables;
                let mut buf = QwpWsColumnarBuffer::new(127);
                for table_idx in 0..tables {
                    fill_table(&mut buf, format!("t{table_idx}").as_str(), rows);
                }
                time_plan("tables", 6, mib, &buf);
            }
        }

        // Tables with symbols come last, so that the shapes above run as
        // they did before there were any. First the same four symbols in
        // every column.
        for cols in [6, 100] {
            let names = names(cols);
            let mut probe = QwpWsColumnarBuffer::new(127);
            fill_qwp_ws_encode_shape(&mut probe, &names, 100, Some(5));
            for mib in [1, 10, 100] {
                let rows = mib * 1024 * 1024 * 100 / probe.len();
                let mut buf = QwpWsColumnarBuffer::new(127);
                fill_qwp_ws_encode_shape(&mut buf, &names, rows, Some(5));
                time_plan("5", cols, mib, &buf);
            }
        }

        // Symbols that keep coming: `symbol_cols` symbol columns, then
        // longs. Column `c` goes through its symbols in order, each for as
        // many rows in a row as it takes to use `distinct` of them, or a new
        // one in every row when `distinct` is 0.
        let fill_symbols = |buf: &mut QwpWsColumnarBuffer,
                            table: &str,
                            names: &[String],
                            symbol_cols: usize,
                            rows: usize,
                            distinct: usize| {
            for row_idx in 0..rows {
                let pick = match distinct {
                    0 => row_idx,
                    _ => (row_idx as u128 * distinct as u128 / rows as u128) as usize,
                };
                buf.table(table).unwrap();
                for (col_idx, name) in names.iter().enumerate() {
                    if col_idx < symbol_cols {
                        buf.symbol(name.as_str(), format!("c{col_idx}s{pick:07}").as_str())
                    } else {
                        buf.column_i64(name.as_str(), row_idx as i64)
                    }
                    .unwrap();
                }
                buf.at(TimestampNanos::new(row_idx as i64)).unwrap();
            }
        };
        for mib in [10, 100] {
            // A row takes 3 bytes a symbol cell and 8 for its timestamp, and
            // a symbol 11 bytes once.
            let rows = (mib * 1024 * 1024 - 6 * 100_000 * 11) / (6 * 3 + 8);
            let mut buf = QwpWsColumnarBuffer::new(127);
            fill_symbols(&mut buf, "symbols", &six_names, 6, rows, 100_000);
            time_plan("symbols_100k", 6, mib, &buf);
        }
        for mib in [10, 100] {
            // A row takes its symbol cell and its symbol, five longs and
            // its timestamp.
            let rows = mib * 1024 * 1024 / (3 + 11 + 5 * 8 + 8);
            let mut buf = QwpWsColumnarBuffer::new(127);
            fill_symbols(&mut buf, "symbols", &six_names, 1, rows, 0);
            time_plan("symbols_fresh", 6, mib, &buf);
        }
        for tables in [1000, 10_000] {
            // A hundred symbols a table, each of which the next table has too.
            let rows = 100 * 1024 * 1024 / (3 + 5 * 8 + 8) / tables;
            let mut buf = QwpWsColumnarBuffer::new(127);
            for table_idx in 0..tables {
                let table = format!("t{table_idx}");
                fill_symbols(&mut buf, table.as_str(), &six_names, 1, rows, 100);
            }
            time_plan("symbol_tables", 6, 100, &buf);
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    const QWP_WS_COLUMNAR_BENCH_BATCH_SIZE: usize = 1000;

    #[cfg(feature = "_sender-qwp-ws")]
    fn qwp_ws_columnar_bench_rows() -> usize {
        std::env::var("QWP_WS_COLUMNAR_BENCH_ROWS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|rows| *rows > 0)
            .unwrap_or(20_000_000)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn fill_qwp_ws_columnar_benchmark_batch(
        buf: &mut QwpWsColumnarBuffer,
        batch_idx: usize,
        rows: usize,
    ) {
        let symbols = [
            "SYM000", "SYM001", "SYM002", "SYM003", "SYM004", "SYM005", "SYM006", "SYM007",
        ];
        let venues = ["ldn", "nyc", "ams", "fra", "sin", "hkg", "tyo", "sfo"];
        for row_idx in 0..rows {
            let seq = (batch_idx * QWP_WS_COLUMNAR_BENCH_BATCH_SIZE + row_idx) as i64;
            buf.table("trades")
                .unwrap()
                .symbol("sym", symbols[row_idx & 7])
                .unwrap()
                .column_i64("qty", seq)
                .unwrap()
                .column_f64("px", 100.0 + (seq & 1023) as f64)
                .unwrap()
                .column_str("venue", venues[row_idx & 7])
                .unwrap()
                .column_ts("event_ts", TimestampMicros::new(seq))
                .unwrap()
                .at(TimestampNanos::new(seq))
                .unwrap();
        }
    }

    /// Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_columnar_row_build_benchmark --lib -- --ignored --nocapture --test-threads=1`
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_columnar_row_build_benchmark() {
        let rows = qwp_ws_columnar_bench_rows();
        let batches = rows.div_ceil(QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
        let mut buf = QwpWsColumnarBuffer::new(127);

        fill_qwp_ws_columnar_benchmark_batch(&mut buf, 0, QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
        buf.clear();

        let started = std::time::Instant::now();
        let mut built_rows = 0usize;
        for batch_idx in 0..batches {
            let rows_in_batch = (rows - built_rows).min(QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
            fill_qwp_ws_columnar_benchmark_batch(&mut buf, batch_idx, rows_in_batch);
            std::hint::black_box(buf.len());
            buf.clear();
            built_rows += rows_in_batch;
        }
        let elapsed = started.elapsed();
        eprintln!(
            "qwp_ws_columnar_row_build_benchmark rows={} batch_size={} build_ms={} rows_per_sec={:.2}",
            rows,
            QWP_WS_COLUMNAR_BENCH_BATCH_SIZE,
            elapsed.as_millis(),
            rows as f64 / elapsed.as_secs_f64()
        );
    }

    /// Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_columnar_encode_benchmark --lib -- --ignored --nocapture --test-threads=1`
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_columnar_encode_benchmark() {
        let requested_rows = qwp_ws_columnar_bench_rows();
        let iterations = requested_rows.div_ceil(QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
        let measured_rows = iterations * QWP_WS_COLUMNAR_BENCH_BATCH_SIZE;
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();

        fill_qwp_ws_columnar_benchmark_batch(&mut buf, 0, QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
        buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
            .unwrap();

        let started = std::time::Instant::now();
        for _ in 0..iterations {
            buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
                .unwrap();
            std::hint::black_box(scratch.message.len());
        }
        let elapsed = started.elapsed();
        eprintln!(
            "qwp_ws_columnar_encode_benchmark rows={} batch_size={} encode_ms={} rows_per_sec={:.2}",
            measured_rows,
            QWP_WS_COLUMNAR_BENCH_BATCH_SIZE,
            elapsed.as_millis(),
            measured_rows as f64 / elapsed.as_secs_f64()
        );
    }

    /// One table of `rows` by `cols`. The columns cycle through dense and
    /// sparse kinds, or all have kind `only_kind`. Every fifth column is left
    /// out of odd rows, so the null bitmap and the gap fill are timed too.
    /// The mix takes kinds 0 to 6. A caller can also ask for 7 to 12:
    /// DECIMAL64, DECIMAL256, DECIMAL64 with an explicit null in one value
    /// of eight, an array of four doubles, LONG256 and a geohash of 20 bits.
    #[cfg(feature = "_sender-qwp-ws")]
    fn fill_qwp_ws_encode_shape(
        buf: &mut QwpWsColumnarBuffer,
        names: &[String],
        rows: usize,
        only_kind: Option<usize>,
    ) {
        let symbols = ["SYM000", "SYM001", "SYM002", "SYM003"];
        let decimals = ["1234.25", "-99.50", "100000.75", "0.01"];
        let doubles = vec![0.5_f64, 1.5, 2.5, 3.5];
        for row_idx in 0..rows {
            let seq = row_idx as i64;
            buf.table("shapes").unwrap();
            for (col_idx, name) in names.iter().enumerate() {
                if col_idx % 5 == 4 && row_idx % 2 == 1 {
                    continue;
                }
                let name = name.as_str();
                match only_kind.unwrap_or(col_idx % 7) {
                    0 => buf.column_i64(name, seq),
                    1 => buf.column_f64(name, 100.0 + (seq & 1023) as f64),
                    2 => buf.column_bool(name, row_idx % 3 == 0),
                    3 => buf.column_str(name, symbols[row_idx & 3]),
                    4 => buf.column_ts(name, TimestampMicros::new(seq)),
                    5 => buf.symbol(name, symbols[row_idx & 3]),
                    7 => buf.column_dec64(name, decimals[row_idx & 3]),
                    8 => buf.column_dec(name, decimals[row_idx & 3]),
                    // One value in eight is an explicit null.
                    9 if row_idx % 8 == 3 => buf.column_dec64(name, "NaN"),
                    9 => buf.column_dec64(name, decimals[row_idx & 3]),
                    10 => buf.column_arr(name, &doubles),
                    11 => buf.column_long256(name, &[row_idx as u8; 32]),
                    12 => buf.column_geohash(name, seq as u64 & 0xf_ffff, 20),
                    _ => buf.column_i32(name, row_idx as i32),
                }
                .unwrap();
            }
            buf.at(TimestampNanos::new(seq)).unwrap();
        }
    }

    /// Times one encode of a single-frame buffer, for shapes that grow by
    /// rows and by columns. Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_columnar_encode_shapes_benchmark --lib -- --ignored --nocapture --test-threads=1`
    /// QWP_WS_ENCODE_SHAPES_SAMPLES defaults to 9. QWP_WS_ENCODE_SHAPES_KIND
    /// (0 to 6: long, double, boolean, string, timestamp, symbol, int) gives
    /// every column that kind instead of the mix. Each shape of two rows or
    /// more is also timed as two blocks of half the rows (`halves_ns`), which
    /// go through the row-range encoder.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_columnar_encode_shapes_benchmark() {
        use std::{hint::black_box, time::Instant};

        let setting = |name: &str| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
        };
        let samples = setting("QWP_WS_ENCODE_SHAPES_SAMPLES")
            .filter(|samples| *samples > 0)
            .unwrap_or(9);
        let only_kind = setting("QWP_WS_ENCODE_SHAPES_KIND").filter(|kind| *kind < 7);
        for (rows, cols) in [
            (1, 10),
            (1, 100),
            (1, 1000),
            (100, 6),
            (1000, 6),
            (10_000, 6),
            (100, 100),
        ] {
            let names: Vec<String> = (0..cols).map(|col_idx| format!("c{col_idx}")).collect();
            let mut buf = QwpWsColumnarBuffer::new(127);
            fill_qwp_ws_encode_shape(&mut buf, &names, rows, only_kind);
            let mut scratch = QwpWsEncodeScratch::new();
            let mut global_dict = SymbolGlobalDict::new();
            buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
                .unwrap();
            let bytes = scratch.message.len();
            let iterations = (20_000_000 / (rows * (cols + 1))).max(1);
            for sample in 0..samples {
                let started = Instant::now();
                for _ in 0..iterations {
                    buf.encode_ws_replay_message(&mut scratch, &mut global_dict, QWP_VERSION_1)
                        .unwrap();
                    black_box(scratch.message.len());
                }
                let ns = started.elapsed().as_nanos() / iterations as u128;
                assert_eq!(scratch.message.len(), bytes);
                eprintln!(
                    "encode_shapes_bench rows={rows} cols={cols} sample={sample} iterations={iterations} ns_per_encode={ns} bytes={bytes}"
                );
            }
            if rows < 2 {
                continue;
            }
            let table = &buf.tables[0];
            let globals = &scratch.per_segment_symbol_globals[0];
            let half = (rows / 2) as u32;
            let mut blocks = Vec::with_capacity(bytes);
            for sample in 0..samples {
                let started = Instant::now();
                for _ in 0..iterations {
                    blocks.clear();
                    table.encode_rows(0..half, globals, &mut blocks).unwrap();
                    table
                        .encode_rows(half..rows as u32, globals, &mut blocks)
                        .unwrap();
                    black_box(blocks.len());
                }
                let ns = started.elapsed().as_nanos() / iterations as u128;
                eprintln!(
                    "encode_shapes_bench rows={rows} cols={cols} sample={sample} iterations={iterations} halves_ns={ns}"
                );
            }
        }
    }

    /// Actual batch size (default one million), not accumulated small batches.
    /// Run with `cargo test --release --manifest-path questdb-rs/Cargo.toml
    /// --features sync-sender-qwp-ws,sync-sender-qwp-udp --lib
    /// qwp_geohash_dense_bitmap_benchmark -- --ignored --nocapture --test-threads=1`.
    /// QWP_GEOHASH_BENCH_{ROWS,SAMPLES,ITERATIONS} default to 1000000, 9, 10;
    /// QWP_GEOHASH_BENCH_CASE optionally selects one case below.
    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_geohash_dense_bitmap_benchmark() {
        use std::{hint::black_box, time::Instant};

        fn setting(name: &str, default: usize) -> usize {
            let value = std::env::var(name)
                .map(|value| value.parse().expect("positive integer benchmark setting"))
                .unwrap_or(default);
            assert!(value > 0);
            value
        }

        fn measure(
            case: &str,
            phase: &str,
            rows: usize,
            samples: usize,
            iterations: usize,
            mut encode: impl FnMut() -> usize,
        ) {
            let expected_bytes = encode(); // Warm output/scratch capacity.
            for sample in 0..samples {
                let start = Instant::now();
                let mut bytes = 0;
                for _ in 0..iterations {
                    bytes = black_box(encode());
                }
                let ns = start.elapsed().as_nanos() / iterations as u128;
                assert_eq!(bytes, expected_bytes);
                let unit = if phase.ends_with("_build") {
                    "rows"
                } else {
                    "bytes"
                };
                eprintln!(
                    "geohash_bench case={case} phase={phase} rows={rows} sample={sample} iterations={iterations} ns={ns} output={bytes} unit={unit}"
                );
            }
        }

        let rows = setting("QWP_GEOHASH_BENCH_ROWS", 1_000_000);
        let samples = setting("QWP_GEOHASH_BENCH_SAMPLES", 9);
        let iterations = setting("QWP_GEOHASH_BENCH_ITERATIONS", 10);
        let filter = std::env::var("QWP_GEOHASH_BENCH_CASE").ok();
        for (case, bits, value, sparse) in [
            ("dense8", 8, 42, false),
            ("max8", 8, 255, false),
            ("dense16", 16, 65535, false),
            ("dense56", 56, (1_u64 << 56) - 1, false),
            ("sparse8", 8, 255, true),
            ("dense7", 7, 127, false),
        ] {
            if filter.as_ref().is_some_and(|filter| filter != case) {
                continue;
            }
            let mut ws = QwpWsColumnarBuffer::new(127);
            let mut buf = QwpBuffer::new(127);
            // Measure construction separately, with capacity reuse, so an
            // encoding improvement cannot conceal work moved to appending.
            measure(case, "ws_build", rows, samples, 1, || {
                ws.clear();
                for row in 0..rows {
                    ws.table("t").unwrap();
                    if sparse && row % 8 == 3 {
                        ws.column_i64("id", row as i64).unwrap();
                    } else {
                        ws.column_geohash("g", value, bits).unwrap();
                    }
                    ws.at_now().unwrap();
                }
                black_box(&ws);
                ws.row_count()
            });
            measure(case, "row_build", rows, samples, 1, || {
                buf.clear();
                for row in 0..rows {
                    buf.table("t").unwrap();
                    if sparse && row % 8 == 3 {
                        buf.column_i64("id", row as i64).unwrap();
                    } else {
                        buf.column_geohash("g", value, bits).unwrap();
                    }
                    buf.at_now().unwrap();
                }
                black_box(&buf);
                buf.row_count()
            });

            let mut scratch = QwpWsEncodeScratch::new();
            let mut dict = SymbolGlobalDict::new();
            measure(case, "ws_message", rows, samples, iterations, || {
                black_box(&ws)
                    .encode_ws_replay_message(&mut scratch, &mut dict, QWP_VERSION_1)
                    .unwrap();
                black_box(scratch.message.as_slice()).len()
            });

            // Isolate the second affected encoder from datagram replanning.
            // This is a column microbenchmark, NOT a million-row UDP packet.
            let planner = buf.size_hint.segment_planner(0).unwrap();
            let col = &planner.columns[0];
            assert_eq!(col.kind, ColumnKind::Geohash);
            let mut out = Vec::new();
            measure(case, "cells_column", rows, samples, iterations, || {
                out.clear();
                encode_column_from_cells(
                    black_box(col),
                    rows,
                    &planner.cells,
                    &planner.symbol_dict,
                    &buf.value_bytes,
                    &mut out,
                )
                .unwrap();
                black_box(out.as_slice()).len()
            });

            // Production cap/splitting path, including planner replay but no
            // network or collected datagram allocations. Sender scratch reused.
            let cap = 1400;
            let mut scratch = QwpSendScratch::new(cap);
            measure(case, "datagrams_1400", rows, samples, 1, || {
                let mut bytes = 0;
                buf.flush_to_socket(&mut scratch, cap, &mut |datagram| {
                    assert!(datagram.len() <= cap);
                    bytes += black_box(datagram).len();
                    Ok(())
                })
                .unwrap();
                bytes
            });
        }
    }

    #[test]
    fn qwp_single_row_without_designated_timestamp_omits_empty_column() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_f64("px", 42.5)
            .unwrap();
        buf.at_now().unwrap();

        let datagram = buf.encode_datagrams(1400).unwrap().pop().unwrap();
        assert!(!datagram.windows(2).any(|w| w == [0, QWP_TYPE_TIMESTAMP]));
        assert!(
            !datagram
                .windows(2)
                .any(|w| w == [0, QWP_TYPE_TIMESTAMP_NANOS])
        );
    }

    #[test]
    fn qwp_state_machine_matches_ilp_shape() {
        let mut buf = QwpBuffer::new(127);
        let err = buf.at_now().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("Bad call to `at`"));

        buf.table("trades").unwrap();
        let err = buf.at(TimestampMicros::new(1)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("should have called `symbol` or `column` instead")
        );
    }

    #[test]
    fn qwp_at_rejects_negative_designated_timestamps_without_losing_pending_row() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();

        let err = buf.at(TimestampMicros::new(-1)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidTimestamp);
        assert_eq!(err.msg(), "Timestamp -1 is negative. It must be >= 0.");
        assert_eq!(buf.row_count(), 0);

        buf.at(TimestampMicros::new(1)).unwrap();
        assert_eq!(buf.row_count(), 1);

        let mut nanos_buf = QwpBuffer::new(127);
        nanos_buf
            .table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap();

        let err = nanos_buf.at(TimestampNanos::new(-2)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidTimestamp);
        assert_eq!(err.msg(), "Timestamp -2 is negative. It must be >= 0.");
        assert_eq!(nanos_buf.row_count(), 0);

        nanos_buf.at(TimestampNanos::new(2)).unwrap();
        assert_eq!(nanos_buf.row_count(), 1);
    }

    #[test]
    fn qwp_size_hint_preserves_current_group_after_new_group_error() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();
        buf.at_now().unwrap();

        let len_before = buf.len();
        let planner_len_before = buf.size_hint.planner.current_len;
        let planner_rows_before = buf.size_hint.planner.row_count();
        let group_table_before = buf.size_hint.group_table;
        let last_seg_table = buf.segments.last().map(|segment| segment.table);

        let bad_table = buf.append_name("quotes").unwrap();
        let bad_name = buf.append_name("dup").unwrap();
        let entry_start = buf.entries.len() as u32;
        buf.entries.push(EntryMeta {
            name: bad_name,
            value: ValueRef::I64(1),
        });
        buf.entries.push(EntryMeta {
            name: bad_name,
            value: ValueRef::Bool(true),
        });
        let bad_row = RowMeta {
            table: bad_table,
            entry_start,
            entry_count: 2,
            designated_ts: None,
        };

        let err = buf
            .size_hint
            .add_committed_row(
                &bad_row,
                &buf.entries,
                &buf.name_bytes,
                &buf.value_bytes,
                last_seg_table,
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/UDP column "dup" changes type within a batched table"#
        );
        assert_eq!(buf.size_hint.committed_len, len_before);
        assert_eq!(buf.size_hint.planner.current_len, planner_len_before);
        assert_eq!(buf.size_hint.planner.row_count(), planner_rows_before);
        assert_eq!(buf.size_hint.group_table, group_table_before);

        buf.table("trades").unwrap().column_i64("qty", 2).unwrap();
        buf.at_now().unwrap();

        let actual: usize = buf
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(buf.len(), actual);
    }

    #[test]
    fn qwp_first_row_size_hint_error_resets_flush_state_to_init() {
        let mut buf = QwpBuffer::new(127);

        buf.table("longname").unwrap().column_i64("qty", 1).unwrap();
        let qty_name = buf.entries.last().unwrap().name;
        buf.entries.push(EntryMeta {
            name: qty_name,
            value: ValueRef::Bool(true),
        });

        let err = buf.at_now().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/UDP column "qty" changes type within a batched table"#
        );
        assert_eq!(buf.row_count(), 0);
        assert!(buf.is_empty());

        // After error rollback, buffer is empty — flush is a no-op.
        buf.check_can_flush().unwrap();

        buf.table("hi").unwrap().column_i64("qty", 2).unwrap();
        buf.at_now().unwrap();
        assert_eq!(buf.row_count(), 1);
    }

    #[test]
    fn qwp_later_size_hint_error_keeps_flushable_state() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();
        buf.at_now().unwrap();

        buf.table("trades")
            .unwrap()
            .column_bool("qty", true)
            .unwrap();

        let err = buf.at_now().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/UDP column "qty" changes type within a batched table"#
        );
        assert_eq!(buf.row_count(), 1);
        buf.check_can_flush().unwrap();
    }

    #[test]
    fn qwp_failed_commit_restores_saved_buffer_state() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();
        buf.at_now().unwrap();

        let len_before = buf.len();
        let state_before = buf.state;
        let entries_len_before = buf.entries.len();
        let name_bytes_len_before = buf.name_bytes.len();
        let value_bytes_len_before = buf.value_bytes.len();

        buf.table("quotes").unwrap().column_i64("qty", 2).unwrap();
        let qty_name = buf.entries.last().unwrap().name;
        buf.entries.push(EntryMeta {
            name: qty_name,
            value: ValueRef::Bool(true),
        });

        let err = buf.at_now().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/UDP column "qty" changes type within a batched table"#
        );
        assert_eq!(buf.len(), len_before);
        assert_eq!(buf.row_count(), 1);
        assert_eq!(buf.state.op_state, state_before.op_state);
        assert_eq!(buf.state.row_count, state_before.row_count);
        assert_eq!(buf.entries.len(), entries_len_before);
        assert_eq!(buf.name_bytes.len(), name_bytes_len_before);
        assert_eq!(buf.value_bytes.len(), value_bytes_len_before);
        assert!(buf.pending.table.is_none());
        buf.check_can_flush().unwrap();
    }

    #[test]
    fn qwp_late_commit_overflow_restores_pending_and_size_hint_state() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();
        buf.at_now().unwrap();

        let len_before = buf.len();
        let state_before = buf.state;
        let planner_len_before = buf.size_hint.planner.current_len;
        let planner_rows_before = buf.size_hint.planner.row_count();
        let entries_len_before = buf.entries.len();
        let name_bytes_len_before = buf.name_bytes.len();
        let value_bytes_len_before = buf.value_bytes.len();

        buf.table("trades").unwrap().column_i64("qty", 2).unwrap();
        buf.segments.last_mut().unwrap().row_count = u32::MAX;

        let err = buf.at_now().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(
            err.msg()
                .contains("QWP/UDP segment row count exceeds maximum")
        );
        assert_eq!(buf.len(), len_before);
        assert_eq!(buf.row_count(), 1);
        assert_eq!(buf.state.op_state, state_before.op_state);
        assert_eq!(buf.state.row_count, state_before.row_count);
        assert_eq!(buf.size_hint.planner.current_len, planner_len_before);
        assert_eq!(buf.size_hint.planner.row_count(), planner_rows_before);
        assert_eq!(buf.entries.len(), entries_len_before);
        assert_eq!(buf.name_bytes.len(), name_bytes_len_before);
        assert_eq!(buf.value_bytes.len(), value_bytes_len_before);
        assert!(buf.pending.table.is_none());
        buf.check_can_flush().unwrap();
    }

    #[test]
    fn qwp_rewind_to_marker_propagates_size_hint_replay_errors() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades").unwrap().column_i64("qty", 1).unwrap();
        buf.at_now().unwrap();
        buf.table("trades").unwrap().column_i64("qty", 2).unwrap();
        buf.at_now().unwrap();
        buf.set_marker().unwrap();
        let marker_before = buf.bookmark.current().expect("marker should be set");
        let len_before = buf.len();
        let row_count_before = buf.row_count();
        let rows_len_before = buf.rows.len();
        let segments_len_before = buf.segments.len();

        let second_row_entry_idx = buf.rows[1].entry_start as usize;
        buf.entries[second_row_entry_idx].value = ValueRef::Bool(true);

        let err = buf.rewind_to_marker().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert_eq!(
            err.msg(),
            r#"QWP/UDP column "qty" changes type within a batched table"#
        );
        assert_eq!(buf.len(), len_before);
        assert_eq!(buf.row_count(), row_count_before);
        assert_eq!(buf.rows.len(), rows_len_before);
        assert_eq!(buf.segments.len(), segments_len_before);
        let marker_after = buf
            .bookmark
            .current()
            .expect("marker should be preserved on failure");
        assert_eq!(marker_after.rows_len, marker_before.rows_len);
        assert_eq!(marker_after.entries_len, marker_before.entries_len);
        assert_eq!(marker_after.segments_len, marker_before.segments_len);
        assert_eq!(
            marker_after.tail_segment_row_count,
            marker_before.tail_segment_row_count
        );
    }

    #[test]
    fn qwp_estimator_matches_actual_for_supported_prefixes() {
        let mut buf = QwpBuffer::new(127);

        buf.table("audit")
            .unwrap()
            .symbol("sym", "stable")
            .unwrap()
            .column_bool("active", true)
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .column_f64("px", 11.5)
            .unwrap()
            .column_str("venue", "tokyo-1")
            .unwrap()
            .column_ts("event_ts", TimestampMicros::new(100))
            .unwrap()
            .at(TimestampMicros::new(1000))
            .unwrap();

        buf.table("audit")
            .unwrap()
            .symbol("sym", "stable")
            .unwrap()
            .column_bool("active", false)
            .unwrap()
            .column_f64("px", 12.5)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("audit")
            .unwrap()
            .symbol("sym", "tokyo-3")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .column_str("venue", "tokyo-3-xxxxxxxx")
            .unwrap()
            .at(TimestampMicros::new(3000))
            .unwrap();

        buf.table("audit")
            .unwrap()
            .symbol("sym", "tokyo-4")
            .unwrap()
            .column_bool("active", true)
            .unwrap()
            .column_ts("event_ts", TimestampMicros::new(444))
            .unwrap()
            .at_now()
            .unwrap();

        for prefix_len in 1..=buf.rows.len() {
            let rows = &buf.rows[..prefix_len];
            let table_name = buf.name_str(rows[0].table);
            let mut planner = RowGroupPlanner::new();
            for row in rows {
                let row_entries = buf.entries_for_row(row);
                planner
                    .add_row(
                        row,
                        row_entries,
                        &buf.name_bytes,
                        &buf.value_bytes,
                        table_name.len(),
                    )
                    .unwrap();
            }
            let estimated = planner.current_len;

            let mut datagram_buf = Vec::new();
            encode_row_group_from_scratch(
                &planner,
                &buf.name_bytes,
                &buf.value_bytes,
                table_name.as_bytes(),
                &mut datagram_buf,
            )
            .unwrap();
            let actual = datagram_buf.len();
            assert_eq!(estimated, actual, "prefix {prefix_len}");
        }
    }

    #[test]
    fn qwp_estimator_matches_actual_across_symbol_varint_boundary() {
        let mut buf = QwpBuffer::new(127);
        for i in 0..160 {
            buf.table("sym_audit")
                .unwrap()
                .symbol("sym", format!("sym-{i}"))
                .unwrap()
                .column_i64("x", i)
                .unwrap()
                .at_now()
                .unwrap();
        }

        for prefix_len in 1..=buf.rows.len() {
            let rows = &buf.rows[..prefix_len];
            let table_name = buf.name_str(rows[0].table);
            let mut planner = RowGroupPlanner::new();
            for row in rows {
                let row_entries = buf.entries_for_row(row);
                planner
                    .add_row(
                        row,
                        row_entries,
                        &buf.name_bytes,
                        &buf.value_bytes,
                        table_name.len(),
                    )
                    .unwrap();
            }
            let estimated = planner.current_len;

            let mut datagram_buf = Vec::new();
            encode_row_group_from_scratch(
                &planner,
                &buf.name_bytes,
                &buf.value_bytes,
                table_name.as_bytes(),
                &mut datagram_buf,
            )
            .unwrap();
            let actual = datagram_buf.len();
            assert_eq!(estimated, actual, "prefix {}", prefix_len);
        }
    }

    #[test]
    fn qwp_len_matches_unsplit_datagram_encoding_for_committed_groups() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 4)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_str("venue", "binance")
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("quotes")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_f64("px", 42.5)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "SOL-USD")
            .unwrap()
            .column_i64("qty", 9)
            .unwrap()
            .at_now()
            .unwrap();

        let actual: usize = buf
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(buf.len(), actual);
    }

    #[test]
    fn qwp_len_rewinds_with_marker_state() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();

        let before = buf.len();
        buf.set_marker().unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "SOL-USD")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("quotes")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_f64("px", 42.5)
            .unwrap()
            .at_now()
            .unwrap();

        assert!(buf.len() > before);
        buf.rewind_to_marker().unwrap();
        assert_eq!(buf.len(), before);

        let actual: usize = buf
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(buf.len(), actual);
    }

    #[test]
    fn qwp_len_resets_after_clear() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();

        assert!(!buf.is_empty());
        assert_eq!(buf.row_count(), 1);

        buf.clear();

        assert_eq!(buf.len(), 0);
        assert_eq!(buf.row_count(), 0);
        assert!(buf.is_empty());
    }

    #[test]
    fn qwp_len_clone_tracks_cached_state_independently() {
        let mut original = QwpBuffer::new(127);

        original
            .table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        original
            .table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();

        let mut cloned = original.clone();
        assert_eq!(original.len(), cloned.len());

        let original_actual: usize = original
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        let cloned_actual: usize = cloned
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(original.len(), original_actual);
        assert_eq!(cloned.len(), cloned_actual);

        cloned
            .table("quotes")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_f64("px", 42.5)
            .unwrap()
            .at_now()
            .unwrap();

        assert_ne!(original.len(), cloned.len());

        let original_after: usize = original
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        let cloned_after: usize = cloned
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(original.len(), original_after);
        assert_eq!(cloned.len(), cloned_after);
    }

    #[test]
    fn qwp_len_treats_non_contiguous_same_table_rows_as_distinct_groups() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        buf.table("quotes")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_f64("px", 42.5)
            .unwrap()
            .at_now()
            .unwrap();
        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();

        let before = buf.len();
        let actual_before: usize = buf
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(before, actual_before);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "SOL-USD")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();

        assert!(buf.len() > before);
        let actual_after: usize = buf
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(buf.len(), actual_after);
    }

    #[test]
    fn qwp_retained_capacity_after_clear() {
        let mut buf = QwpBuffer::new(127);

        for i in 0..10 {
            buf.table("trades")
                .unwrap()
                .symbol("sym", format!("SYM-{i}"))
                .unwrap()
                .column_i64("qty", i)
                .unwrap()
                .at_now()
                .unwrap();
        }

        let cap_before = buf.capacity();
        assert!(cap_before > 0);

        buf.clear();
        let cap_after = buf.capacity();
        assert_eq!(
            cap_before, cap_after,
            "capacity must not drop after clear()"
        );

        // Refill
        for i in 0..10 {
            buf.table("trades")
                .unwrap()
                .symbol("sym", format!("SYM-{i}"))
                .unwrap()
                .column_i64("qty", i)
                .unwrap()
                .at_now()
                .unwrap();
        }

        let cap_refilled = buf.capacity();
        assert_eq!(
            cap_before, cap_refilled,
            "capacity must not change after refill with same workload"
        );
    }

    #[test]
    fn qwp_reserve_prewarms_active_size_hint_planners() {
        let mut buf = QwpBuffer::new(127);

        buf.reserve(300);

        assert!(buf.size_hint.planner.columns.capacity() > 0);
        assert!(buf.size_hint.planner.cells.capacity() > 0);
        assert!(buf.size_hint.planner.symbol_dict.capacity() > 0);
        assert!(buf.size_hint.planner.undo_stack.capacity() > 0);
        assert!(buf.size_hint.planner.symbol_lookup_undo.capacity() > 0);
        assert!(buf.size_hint.planner.symbol_hash_buckets.len() >= 16);

        assert!(buf.size_hint.scratch.columns.capacity() > 0);
        assert!(buf.size_hint.scratch.cells.capacity() > 0);
        assert!(buf.size_hint.scratch.symbol_dict.capacity() > 0);
        assert!(buf.size_hint.scratch.undo_stack.capacity() > 0);
        assert!(buf.size_hint.scratch.symbol_lookup_undo.capacity() > 0);
        assert!(buf.size_hint.scratch.symbol_hash_buckets.len() >= 16);

        assert!(buf.size_hint.completed.capacity() > 0);
    }

    #[test]
    fn qwp_send_scratch_new_prewarms_planner_vectors() {
        let scratch = QwpSendScratch::new(1400);

        assert!(scratch.datagram.capacity() >= 1400);
        assert!(scratch.planner.columns.capacity() > 0);
        assert!(scratch.planner.cells.capacity() > 0);
        assert!(scratch.planner.symbol_dict.capacity() > 0);
        assert!(scratch.planner.undo_stack.capacity() > 0);
        assert!(scratch.planner.symbol_lookup_undo.capacity() > 0);
        assert!(scratch.planner.symbol_hash_buckets.len() >= 16);
    }

    #[test]
    fn qwp_marker_rewind_tail_segment() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();

        buf.set_marker().unwrap();

        // Add more rows to same table (same segment)
        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "SOL-USD")
            .unwrap()
            .column_i64("qty", 3)
            .unwrap()
            .at_now()
            .unwrap();

        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.segments[0].row_count, 3);

        buf.rewind_to_marker().unwrap();

        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.segments[0].row_count, 1);
        assert_eq!(buf.rows.len(), 1);

        // Can continue adding rows
        buf.table("trades")
            .unwrap()
            .symbol("sym", "DOGE-USD")
            .unwrap()
            .column_i64("qty", 4)
            .unwrap()
            .at_now()
            .unwrap();

        assert_eq!(buf.segments[0].row_count, 2);

        let datagrams = buf.encode_datagrams(1400).unwrap();
        assert_eq!(datagrams.len(), 1);
    }

    #[test]
    fn qwp_clone_while_pending() {
        let mut buf = QwpBuffer::new(127);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();

        // Start a new row but don't finish it
        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap();

        let mut cloned = buf.clone();

        // Finish in original
        buf.column_i64("qty", 2).unwrap();
        buf.at_now().unwrap();

        // Finish in clone with different data
        cloned.column_f64("px", 42.5).unwrap();
        cloned.at_now().unwrap();

        assert_eq!(buf.row_count(), 2);
        assert_eq!(cloned.row_count(), 2);

        // They should produce different datagrams
        let orig_dgrams = buf.encode_datagrams(1400).unwrap();
        let cloned_dgrams = cloned.encode_datagrams(1400).unwrap();
        assert_ne!(orig_dgrams, cloned_dgrams);
    }

    #[test]
    fn qwp_line_sender_protocol_behavior_after_close() {
        let mut buf = QwpBuffer::new(127);
        buf.table("test")
            .unwrap()
            .symbol("s", "v")
            .unwrap()
            .column_i64("x", 1)
            .unwrap();
        buf.at_now().unwrap();

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.row_count(), 0);
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn qwp_single_row_oversize_returns_error() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_str("venue", "a]]very-long-string-that-makes-the-row-big")
            .unwrap()
            .column_i64("qty", 42)
            .unwrap();
        buf.at_now().unwrap();

        // Use a very small max datagram size so one row can't fit
        let result = buf.encode_datagrams(30);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("single row exceeds"));
    }

    #[test]
    fn qwp_planner_checkpoint_rollback_restores_state() {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        buf.table("t")
            .unwrap()
            .symbol("s", "a")
            .unwrap()
            .column_i64("x", 1)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("t")
            .unwrap()
            .symbol("s", "b")
            .unwrap()
            .column_i64("x", 2)
            .unwrap();
        buf.at_now().unwrap();

        let row0 = &buf.rows[0];
        let row1 = &buf.rows[1];
        let entries0 = buf.entries_for_row(row0);
        let entries1 = buf.entries_for_row(row1);

        // Add first row
        planner
            .add_row(row0, entries0, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        let len_after_1 = planner.current_len;
        assert_eq!(planner.row_count(), 1);

        // Checkpoint, add second row, then rollback
        let cp = planner.checkpoint();
        planner
            .add_row(row1, entries1, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        assert_eq!(planner.row_count(), 2);
        assert!(planner.current_len > len_after_1);

        planner.rollback(cp);
        assert_eq!(planner.row_count(), 1);
        assert_eq!(planner.current_len, len_after_1);
        assert_eq!(planner.columns.len(), cp.columns_len);
    }

    #[test]
    fn qwp_planner_rollback_returns_new_columns_to_pool() {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        // Row 1: only "x"
        buf.table("t").unwrap().column_i64("x", 1).unwrap();
        buf.at_now().unwrap();

        // Row 2: "x" and "y" (introduces new column)
        buf.table("t")
            .unwrap()
            .column_i64("x", 2)
            .unwrap()
            .column_i64("y", 3)
            .unwrap();
        buf.at_now().unwrap();

        let row0 = &buf.rows[0];
        let row1 = &buf.rows[1];
        let entries0 = buf.entries_for_row(row0);
        let entries1 = buf.entries_for_row(row1);

        planner
            .add_row(row0, entries0, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        assert_eq!(planner.columns.len(), 1); // just "x"

        let cp = planner.checkpoint();
        planner
            .add_row(row1, entries1, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        assert_eq!(planner.columns.len(), 2); // "x" + "y"

        planner.rollback(cp);
        assert_eq!(planner.columns.len(), 1); // "y" removed by truncate
    }

    #[test]
    fn qwp_planner_incremental_len_stays_exact_across_rollback_and_reuse() {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        buf.table("t").unwrap().column_i64("x", 1).unwrap();
        buf.at_now().unwrap();

        buf.table("t")
            .unwrap()
            .column_i64("x", 2)
            .unwrap()
            .column_bool("flag", true)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("t")
            .unwrap()
            .column_i64("x", 3)
            .unwrap()
            .column_str("note", "hello")
            .unwrap();
        buf.at_now().unwrap();

        let row0 = &buf.rows[0];
        let row1 = &buf.rows[1];
        let row2 = &buf.rows[2];
        let entries0 = buf.entries_for_row(row0);
        let entries1 = buf.entries_for_row(row1);
        let entries2 = buf.entries_for_row(row2);

        planner
            .add_row(row0, entries0, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        assert_eq!(planner.current_len, exact_planner_len(&planner, "t".len()));

        let cp = planner.checkpoint();
        planner
            .add_row(row1, entries1, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        assert_eq!(planner.current_len, exact_planner_len(&planner, "t".len()));

        planner.rollback(cp);
        assert_eq!(planner.current_len, exact_planner_len(&planner, "t".len()));

        planner
            .add_row(row2, entries2, &buf.name_bytes, &buf.value_bytes, "t".len())
            .unwrap();
        assert_eq!(planner.current_len, exact_planner_len(&planner, "t".len()));
    }

    #[test]
    fn qwp_planner_incremental_len_matches_actual_across_untouched_column_boundaries() {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        buf.table("audit")
            .unwrap()
            .column_bool("active", true)
            .unwrap()
            .column_str("venue", "tokyo")
            .unwrap()
            .column_ts("event_ts", TimestampMicros::new(1))
            .unwrap()
            .column_i64("qty", 1)
            .unwrap();
        buf.at_now().unwrap();

        for i in 2..=17 {
            buf.table("audit").unwrap().column_i64("qty", i).unwrap();
            buf.at_now().unwrap();
        }

        for prefix_len in 1..=buf.rows.len() {
            let row = &buf.rows[prefix_len - 1];
            let row_entries = buf.entries_for_row(row);
            planner
                .add_row(
                    row,
                    row_entries,
                    &buf.name_bytes,
                    &buf.value_bytes,
                    "audit".len(),
                )
                .unwrap();
            let actual = encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "audit");
            assert_eq!(planner.current_len, actual, "prefix {}", prefix_len);
        }
    }

    #[test]
    fn qwp_planner_incremental_len_matches_actual_across_untouched_column_boundaries_dense_sparse_transition_emits_bitmap()
     {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        buf.table("audit")
            .unwrap()
            .column_str("venue", "tokyo")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap();
        buf.at_now().unwrap();

        let row0 = &buf.rows[0];
        let entries0 = buf.entries_for_row(row0);
        planner
            .add_row(
                row0,
                entries0,
                &buf.name_bytes,
                &buf.value_bytes,
                "audit".len(),
            )
            .unwrap();
        assert_eq!(
            planner.current_len,
            exact_planner_len(&planner, "audit".len())
        );
        assert_eq!(
            planner.current_len,
            encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "audit")
        );
        assert_eq!(planner.active_bitmap_column_count, 0);

        let mut datagram = Vec::new();
        encode_row_group_from_scratch(
            &planner,
            &buf.name_bytes,
            &buf.value_bytes,
            b"audit",
            &mut datagram,
        )
        .unwrap();
        let decoded = decode_datagram(&datagram).unwrap();
        let venue = decoded
            .table
            .columns
            .iter()
            .find(|column| column.name == "venue")
            .unwrap();
        assert!(!venue.nullable, "dense first row must skip null bitmap");
        assert_eq!(
            decoded.table.rows[0][0],
            DecodedValue::String("tokyo".to_owned())
        );

        buf.table("audit").unwrap().column_i64("qty", 2).unwrap();
        buf.at_now().unwrap();

        let row1 = &buf.rows[1];
        let entries1 = buf.entries_for_row(row1);
        planner
            .add_row(
                row1,
                entries1,
                &buf.name_bytes,
                &buf.value_bytes,
                "audit".len(),
            )
            .unwrap();
        assert_eq!(
            planner.current_len,
            exact_planner_len(&planner, "audit".len())
        );
        assert_eq!(
            planner.current_len,
            encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "audit")
        );
        assert_eq!(planner.active_bitmap_column_count, 1);

        datagram.clear();
        encode_row_group_from_scratch(
            &planner,
            &buf.name_bytes,
            &buf.value_bytes,
            b"audit",
            &mut datagram,
        )
        .unwrap();
        let decoded = decode_datagram(&datagram).unwrap();
        let venue = decoded
            .table
            .columns
            .iter()
            .find(|column| column.name == "venue")
            .unwrap();
        assert!(venue.nullable, "later omission must enable null bitmap");
        assert_eq!(
            decoded.table.rows[0][0],
            DecodedValue::String("tokyo".to_owned())
        );
        assert_eq!(decoded.table.rows[1][0], DecodedValue::Null);
    }

    #[test]
    fn qwp_planner_incremental_len_matches_actual_when_late_schema_growth_crosses_varint_boundary()
    {
        let mut planner = RowGroupPlanner::new();
        let mut buf = QwpBuffer::new(127);

        buf.table("wide").unwrap().column_i64("base", 1).unwrap();
        buf.at_now().unwrap();

        buf.table("wide").unwrap().column_i64("base", 2).unwrap();
        for idx in 0..127 {
            let name = format!("c{idx:03}");
            buf.column_i64(name.as_str(), idx as i64).unwrap();
        }
        buf.at_now().unwrap();

        let row0 = &buf.rows[0];
        let row1 = &buf.rows[1];
        let entries0 = buf.entries_for_row(row0);
        let entries1 = buf.entries_for_row(row1);

        planner
            .add_row(
                row0,
                entries0,
                &buf.name_bytes,
                &buf.value_bytes,
                "wide".len(),
            )
            .unwrap();
        planner
            .add_row(
                row1,
                entries1,
                &buf.name_bytes,
                &buf.value_bytes,
                "wide".len(),
            )
            .unwrap();

        assert_eq!(planner.columns.len(), 128);
        let actual = encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "wide");
        assert_eq!(planner.current_len, actual);
    }

    #[test]
    fn qwp_size_hint_matches_unsplit_len_across_same_group_bitmap_boundaries() {
        let mut buf = QwpBuffer::new(127);

        for i in 1..=17 {
            buf.table("audit").unwrap();
            if i == 1 {
                buf.column_bool("active", true)
                    .unwrap()
                    .column_str("venue", "tokyo")
                    .unwrap()
                    .column_ts("event_ts", TimestampMicros::new(1))
                    .unwrap();
            }
            buf.column_i64("qty", i).unwrap();
            buf.at_now().unwrap();

            let actual: usize = buf
                .encode_datagrams(usize::MAX)
                .unwrap()
                .iter()
                .map(Vec::len)
                .sum();
            assert_eq!(buf.len(), actual, "after row {}", i);
        }
    }

    #[test]
    fn qwp_long_lived_churn_retains_capacity_without_unbounded_growth() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        // Simulate many fill/flush/clear cycles with varying table names
        for cycle in 0..20 {
            for i in 0..5 {
                let tname = format!("table_{}", cycle % 3);
                buf.table(tname.as_str())
                    .unwrap()
                    .symbol("sym", format!("sym-{i}"))
                    .unwrap()
                    .column_i64("x", i)
                    .unwrap();
                buf.at_now().unwrap();
            }

            // Flush to a no-op sink
            buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
                .unwrap();
            buf.clear();
        }

        // After many cycles, capacity should be bounded, not growing unboundedly.
        // The pool should have reusable columns.
        let cap = buf.capacity();
        assert!(cap > 0);

        // Do one more cycle and verify capacity doesn't grow
        for i in 0..5 {
            buf.table("table_0")
                .unwrap()
                .symbol("sym", format!("sym-{i}"))
                .unwrap()
                .column_i64("x", i)
                .unwrap();
            buf.at_now().unwrap();
        }
        buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
            .unwrap();
        buf.clear();

        // Capacity should be stable
        assert!(
            buf.capacity() <= cap * 2,
            "capacity should not grow unboundedly"
        );
    }

    #[test]
    fn qwp_sparse_wide_rows_planner_stays_bounded() {
        // Test with rows that have very different column sets
        let mut buf = QwpBuffer::new(127);

        // Row 1: columns a, b, c
        buf.table("wide")
            .unwrap()
            .column_i64("a", 1)
            .unwrap()
            .column_i64("b", 2)
            .unwrap()
            .column_i64("c", 3)
            .unwrap();
        buf.at_now().unwrap();

        // Row 2: columns d, e, f (completely different)
        buf.table("wide")
            .unwrap()
            .column_i64("d", 4)
            .unwrap()
            .column_i64("e", 5)
            .unwrap()
            .column_i64("f", 6)
            .unwrap();
        buf.at_now().unwrap();

        // Row 3: columns a, d (mix)
        buf.table("wide")
            .unwrap()
            .column_i64("a", 7)
            .unwrap()
            .column_i64("d", 8)
            .unwrap();
        buf.at_now().unwrap();

        // Should produce valid datagrams
        let datagrams = buf.encode_datagrams(1400).unwrap();
        assert_eq!(datagrams.len(), 1);

        // Verify estimated len matches actual
        let estimated = buf.len();
        let actual: usize = datagrams.iter().map(Vec::len).sum();
        assert_eq!(estimated, actual);
    }

    #[test]
    fn qwp_split_near_varint_boundary() {
        // Create rows that push symbol dictionary size across varint boundary (128 symbols)
        let mut buf = QwpBuffer::new(127);
        for i in 0..140 {
            buf.table("syms")
                .unwrap()
                .symbol("s", format!("v{i}"))
                .unwrap()
                .column_i64("x", i)
                .unwrap();
            buf.at_now().unwrap();
        }

        // Use a size that forces splits around the varint boundary
        let datagrams = buf.encode_datagrams(400).unwrap();
        assert!(datagrams.len() > 1);

        // Verify each datagram is valid (starts with QWP1 header)
        for d in &datagrams {
            assert_eq!(&d[0..4], b"QWP1");
            let payload_len = u32::from_le_bytes([d[8], d[9], d[10], d[11]]) as usize;
            assert_eq!(payload_len, d.len() - QWP_MESSAGE_HEADER_SIZE);
        }

        // Verify total estimated len matches actual
        let estimated = buf.len();
        // The estimated len is for unsplit encoding, so it should match
        // a single-datagram encoding
        let unsplit: usize = buf
            .encode_datagrams(usize::MAX)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();
        assert_eq!(estimated, unsplit);
    }

    /// Run with: `cargo test --features sync-sender-qwp-udp -- qwp_zero_alloc --ignored --test-threads=1`
    #[test]
    #[ignore = "requires single-threaded execution: --test-threads=1"]
    fn qwp_zero_alloc_steady_state_after_prewarm() {
        use crate::alloc_counter;

        // Prewarm: fill buffer and scratch, flush, clear
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        // Use fixed-length strings to avoid format! allocations in the hot loop
        let symbols = ["AAA", "BBB", "CCC", "DDD", "EEE"];
        let venues = ["tokyo", "london", "newyork", "paris", "berlin"];

        // Warmup cycle: ensure all vecs have grown to needed capacity
        for i in 0..5 {
            buf.table("trades")
                .unwrap()
                .symbol("sym", symbols[i])
                .unwrap()
                .column_i64("qty", i as i64)
                .unwrap()
                .column_str("venue", venues[i])
                .unwrap();
            buf.at_now().unwrap();
        }
        buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
            .unwrap();
        buf.clear();

        // Second warmup to ensure planner pool is populated
        for i in 0..5 {
            buf.table("trades")
                .unwrap()
                .symbol("sym", symbols[i])
                .unwrap()
                .column_i64("qty", i as i64)
                .unwrap()
                .column_str("venue", venues[i])
                .unwrap();
            buf.at_now().unwrap();
        }
        buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
            .unwrap();
        buf.clear();

        // Now measure steady-state allocations
        alloc_counter::start_counting();

        for _cycle in 0..5 {
            for i in 0..5 {
                buf.table("trades")
                    .unwrap()
                    .symbol("sym", symbols[i])
                    .unwrap()
                    .column_i64("qty", i as i64)
                    .unwrap()
                    .column_str("venue", venues[i])
                    .unwrap();
                buf.at_now().unwrap();
            }
            buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
                .unwrap();
            buf.clear();
        }

        let alloc_count = alloc_counter::stop_counting();
        assert_eq!(
            alloc_count, 0,
            "Expected zero allocations in steady state after prewarm, got {alloc_count}"
        );
    }

    /// Run with: `cargo test --features sync-sender-qwp-udp -- qwp_zero_alloc_multi_table --ignored --test-threads=1`
    #[test]
    #[ignore = "requires single-threaded execution: --test-threads=1"]
    fn qwp_zero_alloc_multi_table_steady_state_after_prewarm() {
        use crate::alloc_counter;

        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        let tables = ["trades", "quotes", "orders"];
        let symbols = ["AAA", "BBB", "CCC"];

        // Warmup cycle 1
        for (i, table) in tables.iter().enumerate() {
            buf.table(*table)
                .unwrap()
                .symbol("sym", symbols[i])
                .unwrap()
                .column_i64("x", i as i64)
                .unwrap();
            buf.at_now().unwrap();
        }
        buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
            .unwrap();
        buf.clear();

        // Warmup cycle 2 (ensures planner pool is populated)
        for (i, table) in tables.iter().enumerate() {
            buf.table(*table)
                .unwrap()
                .symbol("sym", symbols[i])
                .unwrap()
                .column_i64("x", i as i64)
                .unwrap();
            buf.at_now().unwrap();
        }
        buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
            .unwrap();
        buf.clear();

        alloc_counter::start_counting();

        for _cycle in 0..5 {
            for (i, table) in tables.iter().enumerate() {
                buf.table(*table)
                    .unwrap()
                    .symbol("sym", symbols[i])
                    .unwrap()
                    .column_i64("x", i as i64)
                    .unwrap();
                buf.at_now().unwrap();
            }
            buf.flush_to_socket(&mut scratch, 1400, &mut |_| Ok(()))
                .unwrap();
            buf.clear();
        }

        let alloc_count = alloc_counter::stop_counting();
        assert_eq!(
            alloc_count, 0,
            "Expected zero allocations in multi-table steady state, got {alloc_count}"
        );
    }

    #[test]
    fn qwp_flush_to_socket_matches_encode_datagrams_single_table() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        for i in 0..10 {
            buf.table("trades")
                .unwrap()
                .symbol("sym", format!("SYM-{i}"))
                .unwrap()
                .column_i64("qty", i)
                .unwrap()
                .column_str("venue", format!("venue-{i}"))
                .unwrap();
            buf.at_now().unwrap();
        }

        let reference = buf.encode_datagrams(1400).unwrap();

        let mut socket_datagrams: Vec<Vec<u8>> = Vec::new();
        buf.flush_to_socket(&mut scratch, 1400, &mut |datagram| {
            socket_datagrams.push(datagram.to_vec());
            Ok(())
        })
        .unwrap();

        assert_eq!(reference, socket_datagrams);
    }

    #[test]
    fn qwp_flush_to_socket_matches_encode_datagrams_multi_table() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(1400);

        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 4)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("quotes")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_f64("px", 42.5)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("trades")
            .unwrap()
            .symbol("sym", "BTC-USD")
            .unwrap()
            .column_i64("qty", 9)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("orders")
            .unwrap()
            .column_str("id", "ord-123")
            .unwrap()
            .column_bool("filled", true)
            .unwrap();
        buf.at_now().unwrap();

        let reference = buf.encode_datagrams(1400).unwrap();

        let mut socket_datagrams: Vec<Vec<u8>> = Vec::new();
        buf.flush_to_socket(&mut scratch, 1400, &mut |datagram| {
            socket_datagrams.push(datagram.to_vec());
            Ok(())
        })
        .unwrap();

        assert_eq!(reference, socket_datagrams);
    }

    #[test]
    fn qwp_flush_to_socket_large_segment_falls_back_to_replay() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(200);

        // Add enough rows to a single table so the segment exceeds a small
        // max_datagram_size, forcing the slow path (datagram splitting).
        for i in 0..50 {
            buf.table("trades")
                .unwrap()
                .symbol("sym", format!("SYM-{i}"))
                .unwrap()
                .column_i64("qty", i)
                .unwrap();
            buf.at_now().unwrap();
        }

        let mut socket_datagrams: Vec<Vec<u8>> = Vec::new();
        buf.flush_to_socket(&mut scratch, 200, &mut |datagram| {
            socket_datagrams.push(datagram.to_vec());
            Ok(())
        })
        .unwrap();

        // Should have been split into multiple datagrams
        assert!(
            socket_datagrams.len() > 1,
            "expected multiple datagrams, got {}",
            socket_datagrams.len()
        );

        // Each datagram should be valid
        for d in &socket_datagrams {
            assert_eq!(&d[0..4], b"QWP1");
            let payload_len = u32::from_le_bytes([d[8], d[9], d[10], d[11]]) as usize;
            assert_eq!(payload_len, d.len() - QWP_MESSAGE_HEADER_SIZE);
            assert!(d.len() <= 200, "datagram {} > 200", d.len());
        }

        // Compare against encode_datagrams (the replay oracle)
        let reference = buf.encode_datagrams(200).unwrap();
        assert_eq!(reference, socket_datagrams);
    }

    #[test]
    fn qwp_flush_to_socket_mixed_fast_and_slow_paths() {
        let mut buf = QwpBuffer::new(127);
        let mut scratch = QwpSendScratch::new(300);

        // First segment: small (fast path)
        buf.table("meta").unwrap().column_i64("ver", 1).unwrap();
        buf.at_now().unwrap();

        // Second segment: large enough to need splitting (slow path)
        for i in 0..40 {
            buf.table("data")
                .unwrap()
                .symbol("key", format!("k-{i}"))
                .unwrap()
                .column_i64("val", i)
                .unwrap();
            buf.at_now().unwrap();
        }

        // Third segment: small again (fast path)
        buf.table("footer")
            .unwrap()
            .column_bool("done", true)
            .unwrap();
        buf.at_now().unwrap();

        let reference = buf.encode_datagrams(300).unwrap();

        let mut socket_datagrams: Vec<Vec<u8>> = Vec::new();
        buf.flush_to_socket(&mut scratch, 300, &mut |datagram| {
            socket_datagrams.push(datagram.to_vec());
            Ok(())
        })
        .unwrap();

        assert_eq!(reference, socket_datagrams);
    }

    fn first_table(decoded: &DecodedDatagram) -> &crate::tests::qwp_decode::DecodedTable {
        &decoded.table
    }

    #[test]
    fn qwp_column_i8_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        for v in [i8::MIN, -1, 0, 1, i8::MAX] {
            buf.table("metrics").unwrap().column_i8("v", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        assert_eq!(datagrams.len(), 1);
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        assert_eq!(table.columns[0].type_code, QWP_TYPE_BYTE);
        assert!(!table.columns[0].nullable);
        let got: Vec<_> = table.rows.iter().map(|row| row[0].clone()).collect();
        assert_eq!(
            got,
            vec![
                DecodedValue::I8(i8::MIN),
                DecodedValue::I8(-1),
                DecodedValue::I8(0),
                DecodedValue::I8(1),
                DecodedValue::I8(i8::MAX),
            ]
        );
    }

    #[test]
    fn qwp_column_i16_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        for v in [i16::MIN, -1, 0, 1, i16::MAX] {
            buf.table("metrics").unwrap().column_i16("v", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        assert_eq!(datagrams.len(), 1);
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        assert_eq!(table.columns[0].type_code, QWP_TYPE_SHORT);
        assert!(!table.columns[0].nullable);
        let got: Vec<_> = table.rows.iter().map(|row| row[0].clone()).collect();
        assert_eq!(
            got,
            vec![
                DecodedValue::I16(i16::MIN),
                DecodedValue::I16(-1),
                DecodedValue::I16(0),
                DecodedValue::I16(1),
                DecodedValue::I16(i16::MAX),
            ]
        );
    }

    #[test]
    fn qwp_column_i32_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        for v in [i32::MIN, -1, 0, 1, i32::MAX] {
            buf.table("metrics").unwrap().column_i32("v", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        assert_eq!(datagrams.len(), 1);
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        assert_eq!(table.columns[0].type_code, QWP_TYPE_INT);
        assert!(!table.columns[0].nullable);
        let got: Vec<_> = table.rows.iter().map(|row| row[0].clone()).collect();
        assert_eq!(
            got,
            vec![
                DecodedValue::I32(i32::MIN),
                DecodedValue::I32(-1),
                DecodedValue::I32(0),
                DecodedValue::I32(1),
                DecodedValue::I32(i32::MAX),
            ]
        );
    }

    #[test]
    fn qwp_narrow_int_sentinel_fills_missing_rows() {
        let mut buf = QwpBuffer::new(127);

        buf.table("metrics")
            .unwrap()
            .column_i8("b", 7)
            .unwrap()
            .column_i16("s", 1234)
            .unwrap()
            .column_i32("i", 99_999)
            .unwrap()
            .column_bool("flag", true)
            .unwrap();
        buf.at_now().unwrap();

        buf.table("metrics")
            .unwrap()
            .column_bool("flag", false)
            .unwrap();
        buf.at_now().unwrap();

        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        let by_name: std::collections::HashMap<_, _> = table
            .columns
            .iter()
            .enumerate()
            .map(|(idx, col)| (col.name.as_str(), idx))
            .collect();
        for col in &table.columns {
            assert!(
                !col.nullable,
                "narrow int / bool columns must use sentinel mode, not bitmap (column {})",
                col.name
            );
        }
        let b_idx = by_name["b"];
        let s_idx = by_name["s"];
        let i_idx = by_name["i"];
        // BYTE/SHORT sentinel = 0 per spec §11.1; INT sentinel = i32::MIN
        // so the server's Integer.MIN_VALUE null convention round-trips a
        // missing row as null rather than as the value 0.
        assert_eq!(table.rows[1][b_idx], DecodedValue::I8(0));
        assert_eq!(table.rows[1][s_idx], DecodedValue::I16(0));
        assert_eq!(table.rows[1][i_idx], DecodedValue::I32(i32::MIN));
    }

    #[test]
    fn qwp_narrow_int_method_pins_wire_type_regardless_of_value() {
        let mut buf = QwpBuffer::new(127);
        buf.table("metrics")
            .unwrap()
            .column_i8("b", 0)
            .unwrap()
            .column_i16("s", 0)
            .unwrap()
            .column_i32("i", 0)
            .unwrap()
            .column_i64("l", 0)
            .unwrap();
        buf.at_now().unwrap();

        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        let codes: Vec<u8> = table.columns.iter().map(|c| c.type_code).collect();
        assert_eq!(
            codes,
            vec![QWP_TYPE_BYTE, QWP_TYPE_SHORT, QWP_TYPE_INT, QWP_TYPE_LONG]
        );
    }

    #[test]
    fn qwp_column_dec64_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        for v in ["0.00", "1.25", "-1.25", "92233720368547.75"] {
            buf.table("trades")
                .unwrap()
                .column_dec64("price", v)
                .unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        assert_eq!(datagrams.len(), 1);
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        assert_eq!(table.columns[0].type_code, QWP_TYPE_DECIMAL64);
        let strs: Vec<String> = table
            .rows
            .iter()
            .map(|row| match &row[0] {
                DecodedValue::Decimal { scale, unscaled_be } => {
                    decimal_to_string(*scale, unscaled_be)
                }
                other => panic!("unexpected value {:?}", other),
            })
            .collect();
        assert_eq!(strs, vec!["0.00", "1.25", "-1.25", "92233720368547.75"]);
    }

    #[test]
    fn qwp_column_dec64_nan_roundtrip_preserves_following_column() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades")
            .unwrap()
            .column_dec64("price", "NaN")
            .unwrap()
            .column_i64("qty", 10)
            .unwrap();
        buf.at_now().unwrap();
        buf.table("trades")
            .unwrap()
            .column_dec64("price", "1.25")
            .unwrap()
            .column_i64("qty", 20)
            .unwrap();
        buf.at_now().unwrap();

        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        assert_eq!(datagrams.len(), 1);

        let decoded = decode_datagram(&datagrams[0])
            .expect("DECIMAL64 NaN followed by another column must produce a valid datagram");
        let table = first_table(&decoded);
        assert_eq!(table.columns[0].type_code, QWP_TYPE_DECIMAL64);
        assert!(table.columns[0].nullable);
        assert_eq!(table.rows[0][0], DecodedValue::Null);
        match &table.rows[1][0] {
            DecodedValue::Decimal { scale, unscaled_be } => {
                assert_eq!(decimal_to_string(*scale, unscaled_be), "1.25");
            }
            other => panic!("unexpected DECIMAL64 value {:?}", other),
        }
        assert_eq!(table.rows[0][1], DecodedValue::I64(10));
        assert_eq!(table.rows[1][1], DecodedValue::I64(20));
    }

    #[test]
    fn qwp_column_dec128_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        for v in [
            "0",
            "170141183460469231731687303715884105727",
            "-170141183460469231731687303715884105728",
        ] {
            buf.table("trades")
                .unwrap()
                .column_dec128("amt", v)
                .unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = first_table(&decoded);
        assert_eq!(table.columns[0].type_code, QWP_TYPE_DECIMAL128);
        let strs: Vec<String> = table
            .rows
            .iter()
            .map(|row| match &row[0] {
                DecodedValue::Decimal { scale, unscaled_be } => {
                    decimal_to_string(*scale, unscaled_be)
                }
                other => panic!("unexpected value {:?}", other),
            })
            .collect();
        assert_eq!(
            strs,
            vec![
                "0".to_string(),
                "170141183460469231731687303715884105727".to_string(),
                "-170141183460469231731687303715884105728".to_string(),
            ]
        );
    }

    #[test]
    fn qwp_column_dec64_rejects_overflow_at_call_site() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades").unwrap();
        let err = buf
            .column_dec64("v", "9223372036854775808")
            .expect_err("call should fail for value > i64::MAX");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(
            err.msg().contains("DECIMAL64"),
            "error should name DECIMAL64: {}",
            err.msg()
        );
    }

    #[test]
    fn qwp_column_dec128_rejects_overflow_at_call_site() {
        let mut buf = QwpBuffer::new(127);
        buf.table("trades").unwrap();
        let err = buf
            .column_dec128("v", "170141183460469231731687303715884105728")
            .expect_err("call should fail for value > i128::MAX");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("DECIMAL128"), "{}", err.msg());
    }

    #[test]
    fn qwp_column_dec64_rejects_scale_above_precision_at_call_site() {
        // Scale 18 is the DECIMAL64 precision limit and is accepted.
        let mut buf = QwpBuffer::new(127);
        buf.table("trades").unwrap();
        buf.column_dec64("v", "0.000000000000000001").unwrap();

        // Scale 19 exceeds the precision, and the value reported in
        // questdb/c-questdb-client#243 has scale 28: both must fail
        // at the call site instead of creating an invalid column.
        for value in ["0.0000000000000000001", "1.23E-26"] {
            let mut buf = QwpBuffer::new(127);
            buf.table("trades").unwrap();
            let err = buf
                .column_dec64("v", value)
                .expect_err("scale above DECIMAL64 precision should fail");
            assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
            assert!(err.msg().contains("DECIMAL64"), "{}", err.msg());
        }
    }

    #[test]
    fn qwp_column_dec128_rejects_scale_above_precision_at_call_site() {
        // Scale 38 is the DECIMAL128 precision limit and is accepted.
        let mut buf = QwpBuffer::new(127);
        buf.table("trades").unwrap();
        buf.column_dec128("v", "0.00000000000000000000000000000000000001")
            .unwrap();

        // Scale 39 exceeds the precision and must fail at the call site.
        let mut buf = QwpBuffer::new(127);
        buf.table("trades").unwrap();
        let err = buf
            .column_dec128("v", "0.000000000000000000000000000000000000001")
            .expect_err("scale above DECIMAL128 precision should fail");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("DECIMAL128"), "{}", err.msg());
    }

    #[test]
    fn qwp_column_dec64_upscales_subsequent_lossless() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_dec64("v", "1.25").unwrap();
        buf.at_now().unwrap();
        buf.table("t").unwrap().column_dec64("v", "1.1").unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_DECIMAL64);
        let strs: Vec<String> = table
            .rows
            .iter()
            .map(|row| match &row[0] {
                DecodedValue::Decimal { scale, unscaled_be } => {
                    decimal_to_string(*scale, unscaled_be)
                }
                other => panic!("unexpected value {:?}", other),
            })
            .collect();
        assert_eq!(strs, vec!["1.25".to_string(), "1.10".to_string()]);
    }

    #[test]
    fn qwp_column_dec64_downscale_precision_loss_rejects() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_dec64("v", "1.25").unwrap();
        buf.at_now().unwrap();
        buf.table("t").unwrap().column_dec64("v", "1.234").unwrap();
        buf.at_now().unwrap();
        let err = buf
            .encode_datagrams(64 * 1024)
            .expect_err("downscale must error on precision loss");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("precision loss"), "{}", err.msg());
    }

    #[test]
    fn qwp_column_dec128_upscales_subsequent_lossless() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_dec128("v", "1.25").unwrap();
        buf.at_now().unwrap();
        buf.table("t").unwrap().column_dec128("v", "1.1").unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let strs: Vec<String> = decoded
            .table
            .rows
            .iter()
            .map(|row| match &row[0] {
                DecodedValue::Decimal { scale, unscaled_be } => {
                    decimal_to_string(*scale, unscaled_be)
                }
                other => panic!("unexpected value {:?}", other),
            })
            .collect();
        assert_eq!(strs, vec!["1.25".to_string(), "1.10".to_string()]);
    }

    #[test]
    fn qwp_column_dec_upscales_subsequent_lossless() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_dec("v", "1.25").unwrap();
        buf.at_now().unwrap();
        buf.table("t").unwrap().column_dec("v", "1.1").unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let strs: Vec<String> = decoded
            .table
            .rows
            .iter()
            .map(|row| match &row[0] {
                DecodedValue::Decimal { scale, unscaled_be } => {
                    decimal_to_string(*scale, unscaled_be)
                }
                other => panic!("unexpected value {:?}", other),
            })
            .collect();
        assert_eq!(strs, vec!["1.25".to_string(), "1.10".to_string()]);
    }

    #[test]
    fn qwp_column_uuid_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let cases: &[(u64, u64)] = &[
            (0, 0),
            (1, 0),
            (0, 1),
            (0xDEAD_BEEF_DEAD_BEEFu64, 0xCAFE_BABE_CAFE_BABEu64),
            (u64::MAX, u64::MAX),
        ];
        for (lo, hi) in cases {
            buf.table("trades")
                .unwrap()
                .column_uuid("id", *lo, *hi)
                .unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_UUID);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        let expected: Vec<_> = cases
            .iter()
            .map(|&(lo, hi)| DecodedValue::Uuid { lo, hi })
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn qwp_column_long256_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let v0 = [0u8; 32];
        let mut v1 = [0u8; 32];
        for (i, b) in v1.iter_mut().enumerate() {
            *b = i as u8;
        }
        let v2 = [0xFFu8; 32];
        for v in [&v0, &v1, &v2] {
            buf.table("hashes").unwrap().column_long256("h", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_LONG256);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        assert_eq!(
            got,
            vec![
                DecodedValue::Long256(v0),
                DecodedValue::Long256(v1),
                DecodedValue::Long256(v2),
            ]
        );
    }

    #[test]
    fn qwp_column_ipv4_roundtrip() {
        use std::net::Ipv4Addr;
        let mut buf = QwpBuffer::new(127);
        let cases: &[Ipv4Addr] = &[
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        for v in cases {
            buf.table("conns")
                .unwrap()
                .column_ipv4("src", u32::from(*v))
                .unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_IPV4);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        let expected: Vec<_> = cases
            .iter()
            .map(|&v| DecodedValue::Ipv4(u32::from(v)))
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn qwp_uuid_long256_ipv4_use_bitmap_for_missing_rows() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t")
            .unwrap()
            .column_uuid("u", 1, 2)
            .unwrap()
            .column_long256("l", &[7u8; 32])
            .unwrap()
            .column_ipv4("ip", 0x0100007Fu32)
            .unwrap();
        buf.at_now().unwrap();
        buf.table("t")
            .unwrap()
            .column_ipv4("ip", 0x0200007Fu32)
            .unwrap();
        buf.at_now().unwrap();

        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        let by_name: std::collections::HashMap<_, _> = table
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.name.as_str(), i))
            .collect();
        assert!(table.columns[by_name["u"]].nullable);
        assert!(table.columns[by_name["l"]].nullable);
        assert_eq!(table.rows[1][by_name["u"]], DecodedValue::Null);
        assert_eq!(table.rows[1][by_name["l"]], DecodedValue::Null);
        assert_eq!(
            table.rows[1][by_name["ip"]],
            DecodedValue::Ipv4(0x0200007Fu32)
        );
    }

    #[test]
    fn qwp_column_date_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let cases: &[i64] = &[0, 1, -1, i64::MIN, i64::MAX, 1_700_000_000_000];
        for v in cases {
            buf.table("t").unwrap().column_date("d", *v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_DATE);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        let expected: Vec<_> = cases.iter().map(|&v| DecodedValue::DateMillis(v)).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn qwp_column_char_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let cases: &[u16] = &[0x0041, 0x4E2D, 0xFFFF, 0x0001];
        for v in cases {
            buf.table("t").unwrap().column_char("c", *v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_CHAR);
        assert!(!table.columns[0].nullable);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        let expected: Vec<_> = cases.iter().map(|&v| DecodedValue::Char(v)).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn qwp_column_binary_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let v0: &[u8] = b"";
        let v1: &[u8] = &[0xFF, 0xFE, 0xFD, 0x00, 0x01];
        let v2: &[u8] = &[0xAB; 64];
        for v in [v0, v1, v2] {
            buf.table("t").unwrap().column_binary("b", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_BINARY);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        assert_eq!(
            got,
            vec![
                DecodedValue::Binary(v0.to_vec()),
                DecodedValue::Binary(v1.to_vec()),
                DecodedValue::Binary(v2.to_vec()),
            ]
        );
    }

    #[test]
    fn qwp_column_geohash_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let precision_bits: u8 = 25;
        let mask = (1u64 << precision_bits) - 1;
        let cases: &[u64] = &[0, 0x1F, 0xABCDE, mask];
        for bits in cases {
            buf.table("t")
                .unwrap()
                .column_geohash("g", *bits, precision_bits)
                .unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_GEOHASH);
        let bytes_per_value = (precision_bits as usize).div_ceil(8);
        let byte_mask = if bytes_per_value == 8 {
            u64::MAX
        } else {
            (1u64 << (bytes_per_value * 8)) - 1
        };
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        let expected: Vec<_> = cases
            .iter()
            .map(|&bits| DecodedValue::Geohash {
                bits: bits & byte_mask,
                precision_bits,
            })
            .collect();
        assert_eq!(got, expected);
    }

    // Deliberately slow wire oracle: derive every null bit from the input rows,
    // not the encoders' density counts, bitmap predicates or presence iterators.
    fn reference_geohash_payload(bits: u8, values: &[Option<u64>]) -> Vec<u8> {
        let bitmap = bits.is_multiple_of(8) || values.iter().any(Option::is_none);
        let mut out = vec![u8::from(bitmap)];
        if bitmap {
            for rows in values.chunks(8) {
                let mut byte = 0;
                for (bit, value) in rows.iter().enumerate() {
                    if value.is_none() {
                        byte |= 1 << bit;
                    }
                }
                out.push(byte);
            }
        }
        out.push(bits); // All supported precisions fit in one varint byte.
        for value in values.iter().flatten() {
            for byte in 0..usize::from(bits).div_ceil(8) {
                out.push((value >> (byte * 8)) as u8);
            }
        }
        out
    }

    fn reset_geohash_output(out: &mut Vec<u8>) {
        // Poison previously used storage, including the final bitmap byte.
        out.fill(0xff);
        out.clear();
        out.extend_from_slice(b"prefix\xff");
    }

    fn assert_geohash_payload(out: &[u8], bits: u8, values: &[Option<u64>]) {
        let reference = reference_geohash_payload(bits, values);
        assert_eq!(&out[..7], b"prefix\xff");
        let payload = &out[7..];
        assert_eq!(payload, reference, "bits={bits}, values={values:?}");
        let bitmap = bits.is_multiple_of(8) || values.iter().any(Option::is_none);
        assert_eq!(payload[0], u8::from(bitmap));
        assert_eq!(
            payload.len(),
            2 + if bitmap { values.len().div_ceil(8) } else { 0 }
                + values.iter().flatten().count() * usize::from(bits).div_ceil(8)
        );
        if bitmap && !values.len().is_multiple_of(8) {
            assert_eq!(payload[values.len().div_ceil(8)] >> (values.len() % 8), 0);
        }

        // Wrap the actual payload in a single-column datagram to use the
        // existing independent decoder, which transcribes the wire bytes
        // without applying any sentinel interpretation of its own.
        let mut datagram = vec![0; QWP_MESSAGE_HEADER_SIZE];
        write_qwp_bytes(&mut datagram, b"t");
        write_qwp_varint(&mut datagram, values.len() as u64);
        write_qwp_varint(&mut datagram, 1);
        write_qwp_bytes(&mut datagram, b"g");
        datagram.push(QWP_TYPE_GEOHASH);
        datagram.extend_from_slice(payload);
        let header = QwpMessageHeader {
            magic: *b"QWP1",
            version: QWP_VERSION_1,
            flags: 0,
            table_count: 1,
            payload_len: (datagram.len() - QWP_MESSAGE_HEADER_SIZE) as u32,
        };
        header.write_to(&mut datagram[..QWP_MESSAGE_HEADER_SIZE]);
        let decoded = decode_datagram(&datagram).unwrap();
        assert_eq!(decoded.table.columns[0].nullable, bitmap);
        let expected: Vec<_> = values
            .iter()
            .map(|value| {
                vec![
                    value.map_or(DecodedValue::Null, |value| DecodedValue::Geohash {
                        bits: value,
                        precision_bits: bits,
                    }),
                ]
            })
            .collect();
        assert_eq!(decoded.table.rows, expected);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn assert_ws_geohash_payload(
        buf: &QwpWsColumnarBuffer,
        bits: u8,
        values: &[Option<u64>],
        out: &mut Vec<u8>,
    ) {
        let table = &buf.tables[0];
        let col = table
            .columns
            .iter()
            .find(|col| col.kind == ColumnKind::Geohash)
            .unwrap();
        assert_eq!(table.row_count as usize, values.len());
        assert_eq!(col.non_null_count as usize, values.iter().flatten().count());
        reset_geohash_output(out);
        col.encode::<true>(0..values.len() as u32, &[], out)
            .unwrap();
        assert_eq!(col.estimated_payload_len(values.len()), out.len() - 7);
        assert_geohash_payload(out, bits, values);
    }

    fn check_geohash_row_encoders(bits: u8, values: &[Option<u64>], out: &mut Vec<u8>) {
        // Both sets of internals are populated via real row producers. Omission
        // is the scalar GEOHASH null API; an id permits rows without a GEOHASH.
        let mut buf = QwpBuffer::new(127);
        #[cfg(feature = "_sender-qwp-ws")]
        let mut ws = QwpWsColumnarBuffer::new(127);
        for (row, value) in values.iter().enumerate() {
            buf.table("t")
                .unwrap()
                .column_i64("id", row as i64)
                .unwrap();
            if let Some(value) = value {
                buf.column_geohash("g", *value, bits).unwrap();
            }
            buf.at_now().unwrap();
            #[cfg(feature = "_sender-qwp-ws")]
            {
                ws.table("t").unwrap().column_i64("id", row as i64).unwrap();
                if let Some(value) = value {
                    ws.column_geohash("g", *value, bits).unwrap();
                }
                ws.at_now().unwrap();
            }
        }
        let mut planner = RowGroupPlanner::new();
        for row in &buf.rows {
            planner
                .add_row(
                    row,
                    buf.entries_for_row(row),
                    &buf.name_bytes,
                    &buf.value_bytes,
                    1,
                )
                .unwrap();
        }
        let col = planner
            .columns
            .iter()
            .find(|col| col.kind == ColumnKind::Geohash)
            .unwrap();
        assert_eq!(col.non_null_count as usize, values.iter().flatten().count());
        reset_geohash_output(out);
        encode_column_from_cells(
            col,
            values.len(),
            &planner.cells,
            &planner.symbol_dict,
            &buf.value_bytes,
            out,
        )
        .unwrap();
        assert_eq!(col.payload_len(values.len()).unwrap(), out.len() - 7);
        assert_geohash_payload(out, bits, values);
        #[cfg(feature = "_sender-qwp-ws")]
        assert_ws_geohash_payload(&ws, bits, values, out);
    }

    #[test]
    fn qwp_geohash_row_encoders_reference_precision_sweep() {
        let mut out = vec![0xff; 256];
        for bits in 1..=60 {
            let max = (1_u64 << bits) - 1;
            check_geohash_row_encoders(bits, &[Some(0), Some(max / 2), Some(max)], &mut out);
        }
    }

    #[test]
    fn qwp_geohash_row_encoders_reference_bitmap_boundaries() {
        let mut out = vec![0xff; 256];
        for bits in [8, 16, 24, 32, 40, 48, 56] {
            for rows in [1, 7, 8, 9, 15, 16, 17] {
                for pattern in 0..5 {
                    let values: Vec<_> = (0..rows)
                        .map(|row| {
                            let omitted = match pattern {
                                0 => false,
                                1 => row == 0,
                                2 => row == rows / 2,
                                3 => row == rows - 1,
                                _ => row % 2 == 1,
                            };
                            let max = (1_u64 << bits) - 1;
                            (!omitted).then_some(match row % 3 {
                                0 => 0,
                                1 => max / 2,
                                _ => max,
                            })
                        })
                        .collect();
                    // A fresh row buffer has no column at all if every row
                    // omits it. Retained all-null columns are tested via WS reuse.
                    if values.iter().any(Option::is_some) {
                        check_geohash_row_encoders(bits, &values, &mut out);
                    }
                }
            }
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn qwp_ws_geohash_reference_lifecycle_clear_repin_and_boundary_rollback() {
        let mut buf = QwpWsColumnarBuffer::new(127);
        let mut out = vec![0xff; 256];
        // Reuse the same retained column: dense -> sparse -> dense -> all-null
        // -> dense, repinning to a new precision after each clear.
        for (bits, sparse, all_null) in [
            (8, false, false),
            (16, true, false),
            (24, false, false),
            (24, false, true),
            (5, false, false),
        ] {
            buf.clear();
            let mut values = Vec::new();
            for row in 0..17 {
                if matches!(row, 7 | 8 | 15 | 16) {
                    // A type error cancels the pending row after its GEOHASH
                    // append. Re-add at the same row index, sometimes omitting g.
                    buf.table("t")
                        .unwrap()
                        .column_geohash("g", 1, bits)
                        .unwrap();
                    assert_eq!(
                        buf.column_i64("g", 1).unwrap_err().code(),
                        ErrorCode::InvalidApiCall
                    );
                    assert_ws_geohash_payload(&buf, bits, &values, &mut out);
                }
                buf.table("t").unwrap().column_i64("id", row).unwrap();
                let value = (!all_null && (!sparse || row % 2 == 0)).then_some((1_u64 << bits) - 1);
                if let Some(value) = value {
                    buf.column_geohash("g", value, bits).unwrap();
                }
                buf.at_now().unwrap();
                values.push(value);
                assert_ws_geohash_payload(&buf, bits, &values, &mut out);
            }
        }
        buf.clear();
        assert_eq!(buf.row_count(), 0);
        let mut scratch = QwpWsEncodeScratch::new();
        buf.encode_ws_replay_message(&mut scratch, &mut SymbolGlobalDict::new(), QWP_VERSION_1)
            .unwrap();
        assert_eq!(
            u16::from_le_bytes([scratch.message[6], scratch.message[7]]),
            0
        );
        // Empty row groups are not passed directly to either column encoder.
        let mut rows = QwpBuffer::new(127);
        rows.table("t")
            .unwrap()
            .column_geohash("g", 255, 8)
            .unwrap()
            .at_now()
            .unwrap();
        rows.clear();
        assert!(rows.encode_datagrams(1024).unwrap().is_empty());
    }

    #[test]
    fn qwp_geohash_planner_bitmap_boundaries_rollback_and_datagram_caps() {
        for bits in [8, 16, 24, 32, 40, 48, 56] {
            for sparse in [false, true] {
                let mut buf = QwpBuffer::new(127);
                for i in 0..17 {
                    buf.table("t").unwrap().column_i64("id", i).unwrap();
                    if !sparse || i % 3 != 1 {
                        buf.column_geohash("g", (1_u64 << bits) - 1, bits).unwrap();
                    }
                    buf.at_now().unwrap();
                }
                let mut planner = RowGroupPlanner::new();
                let mut first_row_len = 0;
                for (idx, row) in buf.rows.iter().enumerate() {
                    let checkpoint = planner.checkpoint();
                    let before = planner.current_len;
                    let entries = buf.entries_for_row(row);
                    planner
                        .add_row(row, entries, &buf.name_bytes, &buf.value_bytes, 1)
                        .unwrap();
                    let actual =
                        encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "t");
                    assert_eq!(
                        planner.current_len,
                        actual,
                        "bits={bits}, sparse={sparse}, rows={}",
                        idx + 1
                    );
                    // Roll back and re-add at every prefix, including 7/8/9
                    // and 16/17 rows where bitmap byte accounting changes.
                    planner.rollback(checkpoint);
                    assert_eq!(planner.current_len, before);
                    if idx != 0 {
                        assert_eq!(
                            before,
                            encoded_planner_len(&planner, &buf.name_bytes, &buf.value_bytes, "t",)
                        );
                    }
                    planner
                        .add_row(row, entries, &buf.name_bytes, &buf.value_bytes, 1)
                        .unwrap();
                    assert_eq!(planner.current_len, actual);
                    if idx == 0 {
                        first_row_len = actual;
                    }
                }
                if sparse {
                    let parent = planner
                        .columns
                        .iter()
                        .find(|col| col.kind == ColumnKind::Geohash)
                        .unwrap();
                    assert!(parent.non_null_count < planner.row_count as u32);
                    // Rows 2 and 3 are dense despite the omitted rows elsewhere
                    // in this parent batch. The splitter's planner rebases their
                    // cell indexes and counts to this encoded group.
                    let mut subgroup = RowGroupPlanner::new();
                    for row in &buf.rows[2..4] {
                        subgroup
                            .add_row(
                                row,
                                buf.entries_for_row(row),
                                &buf.name_bytes,
                                &buf.value_bytes,
                                1,
                            )
                            .unwrap();
                    }
                    let col = subgroup
                        .columns
                        .iter()
                        .find(|col| col.kind == ColumnKind::Geohash)
                        .unwrap();
                    assert_eq!(col.non_null_count as usize, subgroup.row_count);
                    let mut out = Vec::new();
                    reset_geohash_output(&mut out);
                    encode_column_from_cells(
                        col,
                        subgroup.row_count,
                        &subgroup.cells,
                        &subgroup.symbol_dict,
                        &buf.value_bytes,
                        &mut out,
                    )
                    .unwrap();
                    assert_geohash_payload(&out, bits, &[Some((1_u64 << bits) - 1); 2]);
                    assert_eq!(
                        subgroup.current_len,
                        encoded_planner_len(&subgroup, &buf.name_bytes, &buf.value_bytes, "t")
                    );
                }
                let whole = buf.encode_datagrams(64 * 1024).unwrap();
                assert_eq!(whole.len(), 1);
                let expected: Vec<_> = (0..17)
                    .map(|row| {
                        vec![
                            DecodedValue::I64(row),
                            if sparse && row % 3 == 1 {
                                DecodedValue::Null
                            } else {
                                DecodedValue::Geohash {
                                    bits: (1_u64 << bits) - 1,
                                    precision_bits: bits,
                                }
                            },
                        ]
                    })
                    .collect();
                assert_eq!(decode_datagram(&whole[0]).unwrap().table.rows, expected);
                for cap in [first_row_len, first_row_len + 1, first_row_len + 16] {
                    let datagrams = buf.encode_datagrams(cap).unwrap();
                    assert!(datagrams.len() > 1);
                    let mut rows = Vec::new();
                    for datagram in datagrams {
                        assert!(
                            datagram.len() <= cap,
                            "bits={bits}, sparse={sparse}, cap={cap}"
                        );
                        rows.extend(decode_datagram(&datagram).unwrap().table.rows);
                    }
                    // Sparse datagrams can omit the GEOHASH column altogether;
                    // the id column still proves every row survived in order.
                    assert_eq!(rows.len(), expected.len());
                    for (got, expected) in rows.iter().zip(&expected) {
                        assert_eq!(got[0], expected[0]);
                        if got.len() == expected.len() {
                            assert_eq!(got, expected);
                        } else {
                            assert!(sparse);
                            assert_eq!(expected[1], DecodedValue::Null);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn qwp_byte_aligned_geohash_max_value_is_not_null() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t")
            .unwrap()
            .column_geohash("g", 0xff, 8)
            .unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        // The bitmap flag is what distinguishes the maximum value from the
        // all-ones null sentinel on the wire. The decoder reports values
        // straight from the payload, so the flag is the assertion that
        // pins the fix; the decoded value alone looks the same either way.
        assert!(decoded.table.columns[0].nullable);
        assert_eq!(
            decoded.table.rows[0][0],
            DecodedValue::Geohash {
                bits: 0xff,
                precision_bits: 8,
            }
        );
    }

    #[test]
    fn qwp_column_geohash_value_out_of_range_is_forwarded() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_geohash("g", 32, 5).unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        assert_eq!(
            decoded.table.rows[0][0],
            DecodedValue::Geohash {
                bits: 32,
                precision_bits: 5,
            }
        );
    }

    #[test]
    fn qwp_column_geohash_precision_mismatch_rejects() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_geohash("g", 7, 5).unwrap();
        buf.at_now().unwrap();
        buf.table("t").unwrap().column_geohash("g", 7, 6).unwrap();
        let err = buf
            .at_now()
            .expect_err("row commit must reject precision mismatch");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(err.msg().contains("GEOHASH"), "{}", err.msg());
    }

    #[test]
    fn qwp_column_geohash_precision_out_of_range_rejects() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap();
        let err = buf
            .column_geohash("g", 0, 0)
            .expect_err("precision 0 must fail");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        let err = buf
            .column_geohash("g", 0, 61)
            .expect_err("precision 61 must fail");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
    }

    #[test]
    fn qwp_column_long_array_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let a1: Vec<i64> = vec![1, 2, 3, -1, -2];
        let a2: Vec<i64> = vec![i64::MAX, i64::MIN, 0];
        for v in [&a1, &a2] {
            buf.table("t").unwrap().column_arr("arr", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_LONG_ARRAY);
        let got: Vec<_> = table.rows.iter().map(|r| r[0].clone()).collect();
        assert_eq!(
            got,
            vec![
                DecodedValue::I64Array {
                    shape: vec![a1.len()],
                    values: a1,
                },
                DecodedValue::I64Array {
                    shape: vec![a2.len()],
                    values: a2,
                },
            ]
        );
    }

    #[test]
    fn qwp_column_long_array_ilp_buffer_rejects() {
        use crate::ingress::ProtocolVersion;
        use crate::ingress::buffer::Buffer;
        let mut buf = Buffer::new(ProtocolVersion::V2);
        let arr: Vec<i64> = vec![1, 2, 3];
        let err = buf
            .table("t")
            .unwrap()
            .column_arr("arr", &arr)
            .expect_err("LONG_ARRAY on ILP must be rejected");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
    }

    #[test]
    fn qwp_column_uuid_lo_first_then_hi_byte_order() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t")
            .unwrap()
            .column_uuid("id", 0x0102030405060708u64, 0x090A0B0C0D0E0F10u64)
            .unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_UUID);
        match table.rows[0][0] {
            DecodedValue::Uuid { lo, hi } => {
                assert_eq!(lo, 0x0102030405060708u64);
                assert_eq!(hi, 0x090A0B0C0D0E0F10u64);
            }
            ref other => panic!("expected UUID, got {:?}", other),
        }
    }

    #[test]
    fn qwp_column_long256_little_endian_byte_order() {
        let mut buf = QwpBuffer::new(127);
        let raw: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ];
        buf.table("t").unwrap().column_long256("v", &raw).unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_LONG256);
        match &table.rows[0][0] {
            DecodedValue::Long256(bytes) => assert_eq!(bytes.as_slice(), &raw),
            other => panic!("expected Long256, got {:?}", other),
        }
    }

    #[test]
    fn qwp_column_ipv4_big_endian_octet_order() {
        let mut buf = QwpBuffer::new(127);
        let addr: u32 = (192u32 << 24) | (168u32 << 16) | (1u32 << 8) | 42u32;
        buf.table("t").unwrap().column_ipv4("ip", addr).unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_IPV4);
        match table.rows[0][0] {
            DecodedValue::Ipv4(v) => assert_eq!(v, addr),
            ref other => panic!("expected Ipv4, got {:?}", other),
        }
    }

    #[test]
    fn qwp_column_date_millis_roundtrip_negative() {
        let mut buf = QwpBuffer::new(127);
        buf.table("t").unwrap().column_date("d", -1).unwrap();
        buf.at_now().unwrap();
        buf.table("t")
            .unwrap()
            .column_date("d", 1_700_000_000_000)
            .unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_DATE);
        match table.rows[0][0] {
            DecodedValue::DateMillis(v) => assert_eq!(v, -1),
            ref other => panic!("expected DateMillis, got {:?}", other),
        }
        match table.rows[1][0] {
            DecodedValue::DateMillis(v) => assert_eq!(v, 1_700_000_000_000),
            ref other => panic!("expected DateMillis, got {:?}", other),
        }
    }

    #[test]
    fn qwp_column_char_bmp_codepoint_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        for &v in &[b'A' as u16, 0xD7FFu16, 0xE000u16, 0xFFFDu16] {
            buf.table("t").unwrap().column_char("c", v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_CHAR);
        let got: Vec<u16> = table
            .rows
            .iter()
            .map(|r| match r[0] {
                DecodedValue::Char(v) => v,
                _ => panic!(),
            })
            .collect();
        assert_eq!(got, vec![b'A' as u16, 0xD7FFu16, 0xE000u16, 0xFFFDu16]);
    }

    #[test]
    fn qwp_column_binary_does_not_validate_utf8() {
        let mut buf = QwpBuffer::new(127);
        let non_utf8: &[u8] = &[0xFF, 0xFE, 0x00, 0x80, 0xC0];
        buf.table("t")
            .unwrap()
            .column_binary("b", non_utf8)
            .unwrap();
        buf.at_now().unwrap();
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        match &decoded.table.rows[0][0] {
            DecodedValue::Binary(bytes) => assert_eq!(bytes.as_slice(), non_utf8),
            other => panic!("expected Binary, got {:?}", other),
        }
    }

    #[test]
    fn qwp_column_f32_roundtrip() {
        let mut buf = QwpBuffer::new(127);
        let cases: &[f32] = &[0.0, 1.5, -1.5, f32::MIN, f32::MAX];
        for v in cases {
            buf.table("t").unwrap().column_f32("v", *v).unwrap();
            buf.at_now().unwrap();
        }
        let datagrams = buf.encode_datagrams(64 * 1024).unwrap();
        let decoded = decode_datagram(&datagrams[0]).unwrap();
        let table = &decoded.table;
        assert_eq!(table.columns[0].type_code, QWP_TYPE_FLOAT);
        assert!(!table.columns[0].nullable);
        let got: Vec<_> = table
            .rows
            .iter()
            .map(|r| match r[0] {
                DecodedValue::F32(v) => v,
                _ => panic!(),
            })
            .collect();
        for (g, e) in got.iter().zip(cases.iter()) {
            assert_eq!(g.to_bits(), e.to_bits());
        }
    }

    fn decimal_to_string(scale: u8, unscaled_be: &[u8]) -> String {
        let signed_value: i128 = {
            if unscaled_be.is_empty() {
                0
            } else {
                let mut buf = [0u8; 16];
                let sign_byte = if unscaled_be[0] & 0x80 != 0 {
                    0xFF
                } else {
                    0x00
                };
                assert!(
                    unscaled_be.len() <= 16,
                    "test helper supports magnitudes up to 16 bytes only"
                );
                buf.fill(sign_byte);
                buf[16 - unscaled_be.len()..].copy_from_slice(unscaled_be);
                i128::from_be_bytes(buf)
            }
        };
        if scale == 0 {
            return signed_value.to_string();
        }
        let negative = signed_value < 0;
        let abs = if negative {
            (0i128.wrapping_sub(signed_value)) as u128
        } else {
            signed_value as u128
        };
        let abs_str = abs.to_string();
        let scale = scale as usize;
        let (whole, frac) = if abs_str.len() > scale {
            let split = abs_str.len() - scale;
            (abs_str[..split].to_string(), abs_str[split..].to_string())
        } else {
            (
                "0".to_string(),
                format!("{:0>width$}", abs_str, width = scale),
            )
        };
        let sign = if negative { "-" } else { "" };
        format!("{sign}{whole}.{frac}")
    }
}
