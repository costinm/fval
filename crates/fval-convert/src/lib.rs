//! Schema-driven and untyped 2-way format bridges centered on Part 2 (`fval::flat`).
//!
//! Foreign formats (JSON, Protobuf binary wire, RFC 8949 CBOR, Serde) convert into a
//! common Part 2 aligned flat buffer (`fval::flat::Flat`), which can be inspected,
//! evaluated by CEL, or forwarded locally in place—and serialized to Part 1 (`fval::wire`)
//! only when crossing a framed wire transport (QUIC / encrypted streams).
//!
//! With `default-features = false, features = ["serde"]`, zero-copy Serde deserialization
//! (`from_flat_with_schema_view`, `from_wire_with_schema_view`, `from_flat_zero_copy`,
//! `from_wire_zero_copy`) and streaming wire serialization work in pure `#![no_std]` with
//! zero heap allocations.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "cbor")]
pub mod cbor;
#[cfg(feature = "json")]
pub mod json;
#[cfg(feature = "std")]
pub mod proto;
#[cfg(feature = "serde")]
pub mod serde_bridge;
#[cfg(feature = "serde")]
mod serde_zero;

#[cfg(feature = "std")]
use std::fmt;

pub use fval;

/// Conversion error across JSON, Protobuf, CBOR, Serde, and `fval`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvertError {
    Fval(fval::Error),
    Schema(String),
    Json(String),
    Proto(String),
    Cbor(String),
    Serde(String),
    Utf8,
    Base64,
}

#[cfg(feature = "std")]
pub type Result<T> = std::result::Result<T, ConvertError>;

#[cfg(feature = "std")]
impl From<fval::Error> for ConvertError {
    fn from(e: fval::Error) -> Self {
        Self::Fval(e)
    }
}

#[cfg(feature = "std")]
impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fval(e) => write!(f, "fval: {e}"),
            Self::Schema(s) => write!(f, "schema: {s}"),
            Self::Json(s) => write!(f, "json: {s}"),
            Self::Proto(s) => write!(f, "proto: {s}"),
            Self::Cbor(s) => write!(f, "cbor: {s}"),
            Self::Serde(s) => write!(f, "serde: {s}"),
            Self::Utf8 => f.write_str("invalid UTF-8"),
            Self::Base64 => f.write_str("invalid base64"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ConvertError {}

/// Standard RFC 4648 base64 encode (zero external dependencies).
#[cfg(feature = "std")]
pub fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Standard RFC 4648 base64 decode (accepts standard or URL-safe alphabet, padded or unpadded).
#[cfg(feature = "std")]
pub fn b64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut seen_pad = false;
    for &c in bytes {
        if c == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err(ConvertError::Base64);
        }
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(ConvertError::Base64),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bits >= 6 || (bits > 0 && (buf & ((1 << bits) - 1)) != 0) {
        return Err(ConvertError::Base64);
    }
    Ok(out)
}

/// Shared depth, node-visit, and materialized-byte expansion budget for `fval::flat` readers
/// (prevents O(N * K) DAG / shared-slice amplification DoS across JSON, CBOR, Proto, and Serde).
#[cfg(any(feature = "std", feature = "serde"))]
pub(crate) struct FlatBudgetCell {
    visited: core::cell::Cell<usize>,
    bytes: core::cell::Cell<usize>,
    max_items: usize,
    max_bytes: usize,
}

#[cfg(any(feature = "std", feature = "serde"))]
impl FlatBudgetCell {
    #[inline]
    pub(crate) fn for_val(val: fval::flat::Val<'_>) -> Self {
        Self {
            visited: core::cell::Cell::new(0),
            bytes: core::cell::Cell::new(0),
            max_items: fval::DEFAULT_MAX_ITEMS,
            max_bytes: val
                .flat_data_len()
                .saturating_mul(8)
                .saturating_add(64 * 1024),
        }
    }

    #[inline]
    pub(crate) fn charge_node(&self, depth: usize) -> core::result::Result<(), fval::Error> {
        if depth >= fval::DEFAULT_MAX_DEPTH {
            return Err(fval::Error::DepthLimit);
        }
        let next = self
            .visited
            .get()
            .checked_add(1)
            .ok_or(fval::Error::ItemLimit)?;
        if next > self.max_items {
            return Err(fval::Error::ItemLimit);
        }
        self.visited.set(next);
        self.charge_bytes(16)
    }

    #[inline]
    pub(crate) fn charge_bytes(&self, n: usize) -> core::result::Result<(), fval::Error> {
        let next = self
            .bytes
            .get()
            .checked_add(n)
            .ok_or(fval::Error::ItemLimit)?;
        if next > self.max_bytes {
            return Err(fval::Error::ItemLimit);
        }
        self.bytes.set(next);
        Ok(())
    }

    #[inline]
    pub(crate) fn check_capacity(&self, count: usize) -> core::result::Result<(), fval::Error> {
        if self.visited.get().saturating_add(count) > self.max_items {
            return Err(fval::Error::ItemLimit);
        }
        Ok(())
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn remaining_items(&self) -> usize {
        self.max_items.saturating_sub(self.visited.get())
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn remaining_bytes(&self) -> usize {
        self.max_bytes.saturating_sub(self.bytes.get())
    }
}

/// Byte stride for `PACKED` (`VEC`) scalar field types (pure `#![no_std]` helper).
#[cfg(any(feature = "std", feature = "serde"))]
pub(crate) fn packed_stride_nostd(
    ftype: fval::schema::FieldType,
    flags: fval::schema::FieldFlags,
) -> core::result::Result<u32, fval::Error> {
    use fval::schema::{FieldFlags, FieldType};
    match ftype {
        FieldType::Bool => Ok(1),
        FieldType::Int | FieldType::Sint | FieldType::Uint => {
            Ok(if flags.has(FieldFlags::BIT64) { 8 } else { 4 })
        }
        FieldType::Fixed32 | FieldType::Sfixed32 | FieldType::F32 | FieldType::Enum => Ok(4),
        FieldType::Fixed64 | FieldType::Sfixed64 | FieldType::F64 => Ok(8),
        _ => Err(fval::Error::Unsupported),
    }
}

/// Look up a [`fval::schema::TypeDef`] by index in `schema`.
#[cfg(feature = "std")]
pub(crate) fn get_type(schema: &fval::schema::Schema, idx: u32) -> Result<&fval::schema::TypeDef> {
    schema
        .types
        .get(idx as usize)
        .ok_or_else(|| ConvertError::Schema(format!("type index {idx} out of range")))
}

/// Byte stride for `PACKED` (`VEC`) scalar field types.
#[cfg(feature = "std")]
pub(crate) fn packed_stride(ftype: fval::schema::FieldType, flags: fval::schema::FieldFlags) -> Result<u32> {
    packed_stride_nostd(ftype, flags)
        .map_err(|_| ConvertError::Schema(format!("field type {ftype:?} cannot be PACKED")))
}
