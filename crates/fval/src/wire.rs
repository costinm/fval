//! Part 1: Compact framed LE wire codec (`128 / 80 / 16` + 32 extensions).
//!
//! - `0x00..0x7F` (128): inline unsigned int `0..127` (`b < 0x80`, single sign-bit check)
//! - `0x80..0xCF` (80):  inline raw bytes `0..79 B` (`len = b & 0x7F`; fits 64 B Ed25519 signatures)
//! - `0xD0..0xDF` (16):  inline negative int `-1..-16` (`-1 - (b & 0x0F)`; covers small error codes)
//! - `0xE0..0xEB`: multi-byte primitive headers (`UINT_1/2/4/8`, `NEG_1/2/4/8`, `BYTES_1/2/4`, `BYTES_CHUNKED`)
//! - `0xEC..0xEF`: reserved (4 codes)
//! - `0xF0..0xFF`: structural extensions (`NONE`, `LIST`, `SET`, `MAP`, `TAGGED`, `VEC`, `F32`, `F64`, `FALSE`, `TRUE`, `EOM`, `BREAK`)

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::{DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, Error, MAX_TAG, Result};

/// Extension opcodes (`0xE0..0xFF`).
pub mod op {
    pub const UINT_1: u8 = 0xE0;
    pub const UINT_2: u8 = 0xE1;
    pub const UINT_4: u8 = 0xE2;
    pub const UINT_8: u8 = 0xE3;
    pub const NEG_1: u8 = 0xE4;
    pub const NEG_2: u8 = 0xE5;
    pub const NEG_4: u8 = 0xE6;
    pub const NEG_8: u8 = 0xE7;
    pub const BYTES_1: u8 = 0xE8;
    pub const BYTES_2: u8 = 0xE9;
    pub const BYTES_4: u8 = 0xEA;
    pub const BYTES_CHUNKED: u8 = 0xEB;
    pub const NONE: u8 = 0xF0;
    pub const LIST: u8 = 0xF1;
    pub const SET: u8 = 0xF2;
    pub const MAP: u8 = 0xF3;
    pub const TAGGED: u8 = 0xF4;
    pub const VEC: u8 = 0xF5;
    pub const F32: u8 = 0xF7;
    pub const F64: u8 = 0xF8;
    pub const FALSE: u8 = 0xF9;
    pub const TRUE: u8 = 0xFA;
    pub const EOM: u8 = 0xFE;
    pub const BREAK: u8 = 0xFF;
}

/// Canonical quiet NaN bit patterns for `F32` / `F64`.
pub const CANONICAL_F32_NAN: u32 = 0x7FC0_0000;
pub const CANONICAL_F64_NAN: u64 = 0x7FF8_0000_0000_0000;

/// Byte sink for [`Encoder`]. Implemented for [`SliceSink`], [`SizeCounter`], and `Vec<u8>` (`alloc`).
pub trait Sink {
    fn write_byte(&mut self, b: u8) -> Result<()>;
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Fixed-capacity caller-owned slice sink (zero allocation).
pub struct SliceSink<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceSink<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    pub fn written(&self) -> &[u8] {
        &self.out[..self.pos]
    }

    pub fn into_written(self) -> &'a [u8] {
        &self.out[..self.pos]
    }

    pub fn remaining(&self) -> usize {
        self.out.len() - self.pos
    }
}

impl Sink for SliceSink<'_> {
    #[inline]
    fn write_byte(&mut self, b: u8) -> Result<()> {
        let slot = self.out.get_mut(self.pos).ok_or(Error::BufFull)?;
        *slot = b;
        self.pos += 1;
        Ok(())
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self.pos.checked_add(bytes.len()).ok_or(Error::BufFull)?;
        let dst = self.out.get_mut(self.pos..end).ok_or(Error::BufFull)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn len(&self) -> usize {
        self.pos
    }
}

/// Byte-counting sink that measures exact encoded length without storing bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct SizeCounter {
    pos: usize,
}

impl SizeCounter {
    pub const fn new() -> Self {
        Self { pos: 0 }
    }
}

impl Sink for SizeCounter {
    #[inline]
    fn write_byte(&mut self, _b: u8) -> Result<()> {
        self.pos = self.pos.checked_add(1).ok_or(Error::BufFull)?;
        Ok(())
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.pos = self.pos.checked_add(bytes.len()).ok_or(Error::BufFull)?;
        Ok(())
    }

    #[inline]
    fn len(&self) -> usize {
        self.pos
    }
}

#[cfg(feature = "alloc")]
impl Sink for Vec<u8> {
    #[inline]
    fn write_byte(&mut self, b: u8) -> Result<()> {
        self.push(b);
        Ok(())
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }

    #[inline]
    fn len(&self) -> usize {
        Vec::len(self)
    }
}

#[cfg(feature = "alloc")]
impl Sink for &mut Vec<u8> {
    #[inline]
    fn write_byte(&mut self, b: u8) -> Result<()> {
        self.push(b);
        Ok(())
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }

    #[inline]
    fn len(&self) -> usize {
        Vec::len(self)
    }
}

/// Encoded byte length of a canonical unsigned integer (`0..127` inline, `0xE0..0xE3` multi-byte).
#[inline]
pub const fn uint_encoded_len(v: u64) -> usize {
    if v <= 127 {
        1
    } else if v <= u8::MAX as u64 {
        2
    } else if v <= u16::MAX as u64 {
        3
    } else if v <= u32::MAX as u64 {
        5
    } else {
        9
    }
}

/// Part 1 wire encoder over any [`Sink`].
pub struct Encoder<S> {
    sink: S,
}

impl<'a> Encoder<SliceSink<'a>> {
    pub fn from_slice(buf: &'a mut [u8]) -> Self {
        Self {
            sink: SliceSink::new(buf),
        }
    }

    pub fn finish_slice(self) -> &'a [u8] {
        self.sink.into_written()
    }
}

#[cfg(feature = "alloc")]
impl Encoder<Vec<u8>> {
    pub fn to_vec() -> Self {
        Self { sink: Vec::new() }
    }

    pub fn finish_vec(self) -> Vec<u8> {
        self.sink
    }
}

impl<S: Sink> Encoder<S> {
    pub fn new(sink: S) -> Self {
        Self { sink }
    }

    pub fn len(&self) -> usize {
        self.sink.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sink.is_empty()
    }

    pub fn into_inner(self) -> S {
        self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    #[inline]
    fn write_ext(&mut self, base: u8, arg: u64) -> Result<()> {
        if arg <= u8::MAX as u64 {
            self.sink.write_bytes(&[base, arg as u8])
        } else if arg <= u16::MAX as u64 {
            let b = (arg as u16).to_le_bytes();
            self.sink.write_bytes(&[base | 1, b[0], b[1]])
        } else if arg <= u32::MAX as u64 {
            let b = (arg as u32).to_le_bytes();
            self.sink.write_bytes(&[base | 2, b[0], b[1], b[2], b[3]])
        } else {
            let b = arg.to_le_bytes();
            self.sink
                .write_bytes(&[base | 3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    }

    /// Encode an unsigned integer (`0..127` inline, `0xE0..0xE3` LE canonical minimal width).
    #[inline]
    pub fn u64(&mut self, value: u64) -> Result<()> {
        if value <= 127 {
            self.sink.write_byte(value as u8)
        } else {
            self.write_ext(op::UINT_1, value)
        }
    }

    /// Alias for [`Encoder::u64`].
    #[inline]
    pub fn uint(&mut self, value: u64) -> Result<()> {
        self.u64(value)
    }

    /// Encode a signed integer (`0..127` / `UINT_*` for `>= 0`, `0xD0..0xDF` `-1..-16` / `NEG_*` for `< 0`).
    #[inline]
    pub fn i64(&mut self, value: i64) -> Result<()> {
        if value >= 0 {
            self.u64(value as u64)
        } else {
            // `(-1i64).wrapping_sub(value) as u64` handles `i64::MIN` without overflow.
            let arg = (-1i64).wrapping_sub(value) as u64;
            if arg <= 15 {
                self.sink.write_byte(0xD0 | arg as u8)
            } else {
                self.write_ext(op::NEG_1, arg)
            }
        }
    }

    /// Alias for [`Encoder::i64`].
    #[inline]
    pub fn int(&mut self, value: i64) -> Result<()> {
        self.i64(value)
    }

    /// Encode an IEEE-754 binary32 float (`0xF7` + 4 B LE). NaN is normalized to canonical quiet NaN.
    #[inline]
    pub fn f32(&mut self, value: f32) -> Result<()> {
        let bits = if value.is_nan() {
            CANONICAL_F32_NAN
        } else {
            value.to_bits()
        };
        let b = bits.to_le_bytes();
        self.sink.write_bytes(&[op::F32, b[0], b[1], b[2], b[3]])
    }

    /// Encode an IEEE-754 binary64 double (`0xF8` + 8 B LE). NaN is normalized to canonical quiet NaN.
    #[inline]
    pub fn f64(&mut self, value: f64) -> Result<()> {
        let bits = if value.is_nan() {
            CANONICAL_F64_NAN
        } else {
            value.to_bits()
        };
        let b = bits.to_le_bytes();
        self.sink
            .write_bytes(&[op::F64, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    /// Encode a raw byte slice (`0..79 B` inline `0x80..0xCF`, else `0xE8..0xEA` definite LE len).
    #[inline]
    pub fn bytes(&mut self, data: &[u8]) -> Result<()> {
        let len = u32::try_from(data.len()).map_err(|_| Error::Bounds)?;
        if len <= 79 {
            self.sink.write_byte(0x80 | len as u8)?;
        } else {
            self.write_ext(op::BYTES_1, len as u64)?;
        }
        self.sink.write_bytes(data)
    }

    /// Begin a streaming chunked byte sequence (`0xEB`). Each chunk must be written via [`Encoder::bytes`],
    /// closed with [`Encoder::end`].
    #[inline]
    pub fn begin_chunked_bytes(&mut self) -> Result<()> {
        self.sink.write_byte(op::BYTES_CHUNKED)
    }

    /// Encode `NONE` (`0xF0`, absent optional field placeholder).
    #[inline]
    pub fn none(&mut self) -> Result<()> {
        self.sink.write_byte(op::NONE)
    }

    /// Encode a boolean (`FALSE` `0xF9` or `TRUE` `0xFA`).
    #[inline]
    pub fn bool(&mut self, value: bool) -> Result<()> {
        self.sink
            .write_byte(if value { op::TRUE } else { op::FALSE })
    }

    /// Begin a `LIST` (or dense `TAGGED` tuple) container (`0xF1`). Close with [`Encoder::end`] or [`Encoder::eom`].
    #[inline]
    pub fn begin_list(&mut self) -> Result<()> {
        self.sink.write_byte(op::LIST)
    }

    /// Begin a `SET` container (`0xF2`). Close with [`Encoder::end`] or [`Encoder::eom`].
    #[inline]
    pub fn begin_set(&mut self) -> Result<()> {
        self.sink.write_byte(op::SET)
    }

    /// Begin a `MAP` container (`0xF3`). Close with [`Encoder::end`] or [`Encoder::eom`].
    #[inline]
    pub fn begin_map(&mut self) -> Result<()> {
        self.sink.write_byte(op::MAP)
    }

    /// Begin a `TAGGED` container (`0xF4`). Keys are uints in `1..=MAX_TAG` (unsorted by default;
    /// canonical/signed messages use strictly ascending order).
    #[inline]
    pub fn begin_tagged(&mut self) -> Result<()> {
        self.sink.write_byte(op::TAGGED)
    }

    /// Close the innermost container or chunked byte sequence (`0xFF` `BREAK`).
    #[inline]
    pub fn end(&mut self) -> Result<()> {
        self.sink.write_byte(op::BREAK)
    }

    /// End of Message (`0xFE` `EOM`): closes all open containers.
    #[inline]
    pub fn eom(&mut self) -> Result<()> {
        self.sink.write_byte(op::EOM)
    }

    /// Begin a homogeneous fixed-stride array `VEC` (`0xF5`, `stride > 0`, `count`)
    /// so callers can stream `stride * count` raw LE payload bytes directly into the sink.
    pub fn begin_vec(&mut self, stride: u32, count: u32) -> Result<()> {
        if stride == 0 {
            return Err(Error::Invalid);
        }
        let _ = (stride as usize)
            .checked_mul(count as usize)
            .ok_or(Error::Bounds)?;
        self.sink.write_byte(op::VEC)?;
        self.u64(stride as u64)?;
        self.u64(count as u64)
    }

    /// Encode a homogeneous fixed-stride array `VEC` (`0xF5`, `stride > 0`, `count`, raw LE bytes).
    pub fn vec(&mut self, stride: u32, count: u32, raw: &[u8]) -> Result<()> {
        if stride == 0 {
            return Err(Error::Invalid);
        }
        let expected = (stride as usize)
            .checked_mul(count as usize)
            .ok_or(Error::Bounds)?;
        if raw.len() != expected {
            return Err(Error::Bounds);
        }
        self.begin_vec(stride, count)?;
        self.sink.write_bytes(raw)
    }

    /// Append one pre-encoded value after validating it is a single complete valid Part 1 value.
    pub fn encoded_value(&mut self, encoded: &[u8]) -> Result<()> {
        let mut d = Decoder::new(encoded);
        d.validate_value()?;
        if !d.is_finished() {
            return Err(Error::Invalid);
        }
        self.sink.write_bytes(encoded)
    }

    /// Append raw unvalidated bytes directly into the sink.
    pub fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.sink.write_bytes(bytes)
    }

    /// Scoped `LIST` helper that always emits the matching `BREAK`.
    pub fn list(&mut self, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.begin_list()?;
        f(self)?;
        self.end()
    }

    /// Scoped `SET` helper that always emits the matching `BREAK`.
    pub fn set(&mut self, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.begin_set()?;
        f(self)?;
        self.end()
    }

    /// Scoped `MAP` helper that always emits the matching `BREAK`.
    pub fn map(&mut self, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.begin_map()?;
        f(self)?;
        self.end()
    }

    /// Scoped `TAGGED` helper that enforces `1 <= tag <= MAX_TAG` (unsorted by default), then emits `BREAK`.
    pub fn tagged(&mut self, f: impl FnOnce(&mut TaggedWriter<'_, S>) -> Result<()>) -> Result<()> {
        self.begin_tagged()?;
        let mut tw = TaggedWriter {
            enc: self,
            prev_tag: 0,
            enforce_order: false,
        };
        f(&mut tw)?;
        self.end()
    }

    /// Scoped canonical `TAGGED` helper that enforces `1 <= tag <= MAX_TAG` and strictly ascending tag order,
    /// then emits `BREAK`.
    pub fn tagged_sorted(
        &mut self,
        f: impl FnOnce(&mut TaggedWriter<'_, S>) -> Result<()>,
    ) -> Result<()> {
        self.begin_tagged()?;
        let mut tw = TaggedWriter {
            enc: self,
            prev_tag: 0,
            enforce_order: true,
        };
        f(&mut tw)?;
        self.end()
    }
}

/// Scoped writer for `TAGGED` fields (`1 <= tag <= MAX_TAG`; strictly ascending when created via
/// [`Encoder::tagged_sorted`]).
pub struct TaggedWriter<'a, S: Sink> {
    enc: &'a mut Encoder<S>,
    prev_tag: u32,
    enforce_order: bool,
}

impl<S: Sink> TaggedWriter<'_, S> {
    fn write_tag(&mut self, tag: u32) -> Result<()> {
        if tag == 0 || tag > MAX_TAG || (self.enforce_order && tag <= self.prev_tag) {
            return Err(Error::TagOrder);
        }
        self.prev_tag = tag;
        self.enc.u64(tag as u64)
    }

    pub fn field_u64(&mut self, tag: u32, value: u64) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.u64(value)
    }

    pub fn field_i64(&mut self, tag: u32, value: i64) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.i64(value)
    }

    pub fn field_f32(&mut self, tag: u32, value: f32) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.f32(value)
    }

    pub fn field_f64(&mut self, tag: u32, value: f64) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.f64(value)
    }

    pub fn field_bytes(&mut self, tag: u32, data: &[u8]) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.bytes(data)
    }

    pub fn field_none(&mut self, tag: u32) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.none()
    }

    pub fn field_bool(&mut self, tag: u32, value: bool) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.bool(value)
    }

    pub fn field_vec(&mut self, tag: u32, stride: u32, count: u32, raw: &[u8]) -> Result<()> {
        self.write_tag(tag)?;
        self.enc.vec(stride, count, raw)
    }

    pub fn field(&mut self, tag: u32, f: impl FnOnce(&mut Encoder<S>) -> Result<()>) -> Result<()> {
        self.write_tag(tag)?;
        f(self.enc)
    }
}

/// Decoded Part 1 wire token. Container open tokens do not consume their children.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Token<'a> {
    Uint(u64),
    Neg(i64),
    F32(f32),
    F64(f64),
    Bytes(&'a [u8]),
    BeginChunkedBytes,
    None,
    Bool(bool),
    BeginList,
    BeginSet,
    BeginMap,
    BeginTagged,
    Vec {
        stride: u32,
        count: u32,
        data: &'a [u8],
    },
    Break,
    Eom,
}

/// Zero-copy borrowing Part 1 wire decoder.
#[derive(Clone, Copy, Debug)]
pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub const fn position(&self) -> usize {
        self.pos
    }

    pub fn set_position(&mut self, pos: usize) {
        self.pos = pos.min(self.data.len());
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub const fn is_finished(&self) -> bool {
        self.pos == self.data.len()
    }

    pub fn peek_byte(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    #[inline]
    fn take_byte(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or(Error::NeedMore)?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(Error::Bounds)?;
        let slice = self.data.get(self.pos..end).ok_or(Error::NeedMore)?;
        self.pos = end;
        Ok(slice)
    }

    /// Decode a canonical minimal-width multi-byte argument for width code `w` (`0..=3` = 1/2/4/8 B LE).
    #[inline]
    fn read_ext_arg(&mut self, w: u8, min_u8: u64) -> Result<u64> {
        match w {
            0 => {
                let v = self.take_byte()? as u64;
                if v < min_u8 {
                    return Err(Error::Invalid);
                }
                Ok(v)
            }
            1 => {
                let s = self.take(2)?;
                let v = u16::from_le_bytes([s[0], s[1]]) as u64;
                if v <= u8::MAX as u64 {
                    return Err(Error::Invalid);
                }
                Ok(v)
            }
            2 => {
                let s = self.take(4)?;
                let v = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64;
                if v <= u16::MAX as u64 {
                    return Err(Error::Invalid);
                }
                Ok(v)
            }
            3 => {
                let s = self.take(8)?;
                let v = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                if v <= u32::MAX as u64 {
                    return Err(Error::Invalid);
                }
                Ok(v)
            }
            _ => Err(Error::Invalid),
        }
    }

    #[inline]
    fn read_uint_head(&mut self) -> Result<u64> {
        let b = self.take_byte()?;
        if b < 0x80 {
            return Ok(b as u64);
        }
        if (op::UINT_1..=op::UINT_8).contains(&b) {
            return self.read_ext_arg(b & 3, 128);
        }
        if b == op::BREAK
            || b == op::EOM
            || (0xEC..=0xEF).contains(&b)
            || b == 0xF6
            || (0xFB..=0xFD).contains(&b)
        {
            return Err(Error::Invalid);
        }
        Err(Error::TypeMismatch)
    }

    /// Pull the next Part 1 token. Enforces minimal widths and negative range.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Token<'a>> {
        let b = self.take_byte()?;
        if b < 0x80 {
            return Ok(Token::Uint(b as u64));
        }
        if b < 0xD0 {
            return Ok(Token::Bytes(self.take((b & 0x7F) as usize)?));
        }
        if b < 0xE0 {
            return Ok(Token::Neg(-1i64 - (b & 0x0F) as i64));
        }
        match b {
            op::UINT_1..=op::UINT_8 => Ok(Token::Uint(self.read_ext_arg(b & 3, 128)?)),
            op::NEG_1..=op::NEG_8 => {
                let arg = self.read_ext_arg(b & 3, 16)?;
                if arg >= (1u64 << 63) {
                    return Err(Error::Invalid);
                }
                Ok(Token::Neg((-1i64).wrapping_sub(arg as i64)))
            }
            op::BYTES_1..=op::BYTES_4 => {
                let len = self.read_ext_arg(b & 3, 80)?;
                let len_usize = usize::try_from(len).map_err(|_| Error::Bounds)?;
                Ok(Token::Bytes(self.take(len_usize)?))
            }
            op::BYTES_CHUNKED => Ok(Token::BeginChunkedBytes),
            op::NONE => Ok(Token::None),
            op::LIST => Ok(Token::BeginList),
            op::SET => Ok(Token::BeginSet),
            op::MAP => Ok(Token::BeginMap),
            op::TAGGED => Ok(Token::BeginTagged),
            op::VEC => {
                let stride_u64 = self.read_uint_head()?;
                let count_u64 = self.read_uint_head()?;
                let stride = u32::try_from(stride_u64).map_err(|_| Error::Bounds)?;
                let count = u32::try_from(count_u64).map_err(|_| Error::Bounds)?;
                if stride == 0 {
                    return Err(Error::Invalid);
                }
                let total = (stride as usize)
                    .checked_mul(count as usize)
                    .ok_or(Error::Bounds)?;
                let data = self.take(total)?;
                Ok(Token::Vec {
                    stride,
                    count,
                    data,
                })
            }
            op::F32 => {
                let s = self.take(4)?;
                Ok(Token::F32(f32::from_le_bytes([s[0], s[1], s[2], s[3]])))
            }
            op::F64 => {
                let s = self.take(8)?;
                Ok(Token::F64(f64::from_le_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ])))
            }
            op::FALSE => Ok(Token::Bool(false)),
            op::TRUE => Ok(Token::Bool(true)),
            op::EOM => Ok(Token::Eom),
            op::BREAK => Ok(Token::Break),
            _ => Err(Error::Unsupported),
        }
    }

    /// Read the next definite-length chunk inside an open `0xEB` chunked byte sequence.
    /// Returns `Ok(None)` when `0xFF` `BREAK` is consumed. Rejects nested `0xEB` and non-bytes.
    pub fn next_chunk(&mut self) -> Result<Option<&'a [u8]>> {
        let b = self.take_byte()?;
        if b == op::BREAK {
            return Ok(None);
        }
        let len_usize = if (0x80..0xD0).contains(&b) {
            (b & 0x7F) as usize
        } else if (op::BYTES_1..=op::BYTES_4).contains(&b) {
            let len = self.read_ext_arg(b & 3, 80)?;
            usize::try_from(len).map_err(|_| Error::Bounds)?
        } else {
            return Err(Error::Invalid);
        };
        Ok(Some(self.take(len_usize)?))
    }

    /// Read an unsigned integer (`0x00..0x7F` inline or `0xE0..0xE3` multi-byte LE).
    #[inline]
    pub fn u64(&mut self) -> Result<u64> {
        match self.next()? {
            Token::Uint(v) => Ok(v),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Alias for [`Decoder::u64`].
    #[inline]
    pub fn uint(&mut self) -> Result<u64> {
        self.u64()
    }

    /// Read a signed integer (unsigned int fitting in `i64`, or `0xD0..0xDF` / `0xE4..0xE7` negative int).
    #[inline]
    pub fn i64(&mut self) -> Result<i64> {
        match self.next()? {
            Token::Uint(v) => i64::try_from(v).map_err(|_| Error::Bounds),
            Token::Neg(v) => Ok(v),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Alias for [`Decoder::i64`].
    #[inline]
    pub fn int(&mut self) -> Result<i64> {
        self.i64()
    }

    /// Read an `F32` (`0xF7`).
    #[inline]
    pub fn f32(&mut self) -> Result<f32> {
        match self.next()? {
            Token::F32(v) => Ok(v),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Read an `F64` (`0xF8`).
    #[inline]
    pub fn f64(&mut self) -> Result<f64> {
        match self.next()? {
            Token::F64(v) => Ok(v),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Read a definite-length byte slice (`0x80..0xCF` inline or `0xE8..0xEA` multi-byte length).
    #[inline]
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        match self.next()? {
            Token::Bytes(b) => Ok(b),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Read `NONE` (`0xF0`).
    #[inline]
    pub fn none(&mut self) -> Result<()> {
        match self.next()? {
            Token::None => Ok(()),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Read a boolean (`FALSE` `0xF9` or `TRUE` `0xFA`).
    #[inline]
    pub fn bool(&mut self) -> Result<bool> {
        match self.next()? {
            Token::Bool(b) => Ok(b),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Read `VEC` (`0xF5`).
    #[inline]
    pub fn vec(&mut self) -> Result<(u32, u32, &'a [u8])> {
        match self.next()? {
            Token::Vec {
                stride,
                count,
                data,
            } => Ok((stride, count, data)),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Expect and consume `LIST` (`0xF1`).
    #[inline]
    pub fn begin_list(&mut self) -> Result<()> {
        match self.next()? {
            Token::BeginList => Ok(()),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Expect and consume `SET` (`0xF2`).
    #[inline]
    pub fn begin_set(&mut self) -> Result<()> {
        match self.next()? {
            Token::BeginSet => Ok(()),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Expect and consume `MAP` (`0xF3`).
    #[inline]
    pub fn begin_map(&mut self) -> Result<()> {
        match self.next()? {
            Token::BeginMap => Ok(()),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Expect and consume `TAGGED` (`0xF4`).
    #[inline]
    pub fn begin_tagged(&mut self) -> Result<()> {
        match self.next()? {
            Token::BeginTagged => Ok(()),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Expect and consume `TAGGED` (`0xF4`, returning `Ok(true)`) or `MAP` (`0xF3`, returning `Ok(false)`).
    #[inline]
    pub fn begin_tagged_or_map(&mut self) -> Result<bool> {
        match self.next()? {
            Token::BeginTagged => Ok(true),
            Token::BeginMap => Ok(false),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Consume a `BREAK` (`0xFF`) if present at the current cursor.
    #[inline]
    pub fn consume_break(&mut self) -> bool {
        if self.peek_byte() == Some(op::BREAK) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Consume `BREAK` (`0xFF`) or `EOM` (`0xFE`). Does not consume `EOM` so outer containers also see it.
    #[inline]
    pub fn at_container_end(&mut self) -> bool {
        match self.peek_byte() {
            Some(op::BREAK) => {
                self.pos += 1;
                true
            }
            Some(op::EOM) => true,
            _ => false,
        }
    }

    /// Read the next field tag inside an open `TAGGED` container (unsorted by default).
    /// Returns `Ok(None)` on `BREAK` (consumed) or `EOM` (left for outer containers).
    /// Enforces `1 <= tag <= MAX_TAG`.
    #[inline]
    pub fn next_tag(&mut self) -> Result<Option<u32>> {
        let b = self.take_byte()?;
        let tag: u32 = if b < 0x80 {
            b as u32
        } else if b == op::BREAK {
            return Ok(None);
        } else if b == op::EOM {
            self.pos -= 1;
            return Ok(None);
        } else if (op::UINT_1..=op::UINT_8).contains(&b) {
            let raw = self.read_ext_arg(b & 3, 128)?;
            u32::try_from(raw).map_err(|_| Error::TagOrder)?
        } else {
            return Err(Error::InvalidKey);
        };
        if tag == 0 || tag > MAX_TAG {
            return Err(Error::TagOrder);
        }
        Ok(Some(tag))
    }

    /// Read the next field tag inside an open canonical `TAGGED` container, enforcing
    /// `1 <= tag <= MAX_TAG` and strictly ascending order (`tag > *prev_tag`).
    #[inline]
    pub fn next_tag_sorted(&mut self, prev_tag: &mut u32) -> Result<Option<u32>> {
        let Some(tag) = self.next_tag()? else {
            return Ok(None);
        };
        if tag <= *prev_tag {
            return Err(Error::TagOrder);
        }
        *prev_tag = tag;
        Ok(Some(tag))
    }

    /// Find the last occurrence of `target` inside an open `TAGGED` container (**last value wins**,
    /// cursor right after `0xF4`). Works on both unsorted and sorted `TAGGED` containers.
    /// On `Ok(true)`, the cursor sits at the last matching field's value.
    pub fn find_tag(&mut self, target: u32) -> Result<bool> {
        if target == 0 || target > MAX_TAG {
            return Err(Error::TagOrder);
        }
        let mut last_pos: Option<usize> = None;
        while let Some(tag) = self.next_tag()? {
            if tag == target {
                last_pos = Some(self.position());
            }
            self.skip()?;
        }
        if let Some(pos) = last_pos {
            self.set_position(pos);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Find `target` inside a canonical/sorted `TAGGED` container, validating strictly ascending tags
    /// and exiting early as soon as `tag > target`.
    pub fn find_tag_sorted(&mut self, target: u32) -> Result<bool> {
        if target == 0 || target > MAX_TAG {
            return Err(Error::TagOrder);
        }
        let mut prev = 0u32;
        while let Some(tag) = self.next_tag_sorted(&mut prev)? {
            if tag == target {
                return Ok(true);
            }
            if tag > target {
                return Ok(false);
            }
            self.skip()?;
        }
        Ok(false)
    }

    /// Skip one complete Part 1 value under the **Normal** profile (`O(N)`, validates wire syntax,
    /// canonical minimal primitive widths, key kinds, and parity; allows unsorted containers and chunked bytes).
    /// Inside an open container (`depth > 0`), `0xFE` (`EOM`) terminates the skipped value without
    /// consuming `0xFE` so outer containers also observe it.
    pub fn skip(&mut self) -> Result<()> {
        self.skip_inner(DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, true, false)
    }

    /// Validate one standalone complete Part 1 value under the **Normal** profile (rejects `0xFE`
    /// `EOM` so embedded/forwarded subtrees cannot smuggle premature termination; allows unsorted
    /// `TAGGED`/`MAP`/`SET` and skips duplicate tracking for speed).
    ///
    /// Security/auth/signing/gateway boundaries **MUST NOT** rely on this alone; use
    /// [`Decoder::validate_canonical`] instead.
    pub fn validate_value(&mut self) -> Result<()> {
        self.skip_inner(DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, false, false)
    }

    /// Validate one standalone Part 1 value under the **Distinguished (Strict)** profile (rejects
    /// `EOM`, chunked bytes `0xEB`, non-canonical `NaN` bit patterns, and non-ascending or duplicate
    /// keys in `TAGGED`, `MAP`, and `SET`).
    /// Security/auth/signing/gateway boundaries MUST use this (or `flat::sort_in_place` /
    /// `Flat::validate_canonical`) rather than the Normal fast path.
    pub fn validate_canonical(&mut self) -> Result<()> {
        self.skip_inner(DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, false, true)
    }

    /// Validate an implicit root `LIST` buffer under the **Normal** profile (items until EOF or a
    /// single trailing `0xFE` `EOM`).
    pub fn validate_root(&mut self) -> Result<()> {
        while !self.is_finished() {
            if self.peek_byte() == Some(op::EOM) {
                self.pos += 1;
                return if self.is_finished() {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                };
            }
            self.skip()?;
        }
        Ok(())
    }

    /// Iteratively skip and validate one standalone Part 1 value with explicit depth and item limits
    /// (rejects `EOM`).
    pub fn skip_with_limits(&mut self, max_depth: usize, max_items: usize) -> Result<()> {
        self.skip_inner(max_depth, max_items, false, false)
    }

    fn skip_inner(
        &mut self,
        max_depth: usize,
        max_items: usize,
        allow_eom: bool,
        canonical: bool,
    ) -> Result<()> {
        #[derive(Clone, Copy)]
        enum WireKey<'k> {
            Neg(i64),
            Uint(u64),
            Bytes(&'k [u8]),
            Bool(bool),
        }
        impl WireKey<'_> {
            fn cmp_key(self, other: Self) -> core::cmp::Ordering {
                use core::cmp::Ordering;
                match (self, other) {
                    (Self::Neg(a), Self::Neg(b)) => a.cmp(&b),
                    (Self::Neg(_), _) => Ordering::Less,
                    (Self::Uint(_), Self::Neg(_)) => Ordering::Greater,
                    (Self::Uint(a), Self::Uint(b)) => a.cmp(&b),
                    (Self::Uint(_), _) => Ordering::Less,
                    (Self::Bytes(_), Self::Neg(_) | Self::Uint(_)) => Ordering::Greater,
                    (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
                    (Self::Bytes(_), Self::Bool(_)) => Ordering::Less,
                    (Self::Bool(a), Self::Bool(b)) => a.cmp(&b),
                    (Self::Bool(_), _) => Ordering::Greater,
                }
            }
        }

        #[derive(Clone, Copy)]
        enum Frame<'k> {
            List,
            Set {
                prev_key: Option<WireKey<'k>>,
            },
            Map {
                prev_key: Option<WireKey<'k>>,
                expect_val: bool,
            },
            Tagged {
                prev_tag: u32,
                expect_val: bool,
            },
        }

        let cap = max_depth.min(DEFAULT_MAX_DEPTH);
        let mut stack: [Frame<'a>; DEFAULT_MAX_DEPTH] = [Frame::List; DEFAULT_MAX_DEPTH];
        let mut depth = 0usize;
        let mut work = 0usize;

        loop {
            if depth > 0 {
                match self.peek_byte() {
                    Some(op::BREAK) => {
                        match stack[depth - 1] {
                            Frame::Map {
                                expect_val: true, ..
                            }
                            | Frame::Tagged {
                                expect_val: true, ..
                            } => return Err(Error::Invalid),
                            _ => {}
                        }
                        self.pos += 1;
                        depth -= 1;
                        if depth == 0 {
                            return Ok(());
                        }
                        continue;
                    }
                    Some(op::EOM) => {
                        if !allow_eom {
                            return Err(Error::Invalid);
                        }
                        for f in &stack[..depth] {
                            if matches!(
                                f,
                                Frame::Map {
                                    expect_val: true, ..
                                } | Frame::Tagged {
                                    expect_val: true,
                                    ..
                                }
                            ) {
                                return Err(Error::Invalid);
                            }
                        }
                        // Leave `0xFE` unconsumed so outer containers / `validate_root` also see it.
                        return Ok(());
                    }
                    None => return Err(Error::NeedMore),
                    _ => {}
                }
            }

            work = work.checked_add(1).ok_or(Error::ItemLimit)?;
            if work > max_items {
                return Err(Error::ItemLimit);
            }

            let tok = self.next()?;

            // Container key checks when reading a key slot in TAGGED / MAP / SET.
            if depth > 0 {
                match &mut stack[depth - 1] {
                    Frame::Tagged {
                        prev_tag,
                        expect_val,
                    } if !*expect_val => {
                        let raw = match tok {
                            Token::Uint(v) => v,
                            _ => return Err(Error::InvalidKey),
                        };
                        let tag = u32::try_from(raw).map_err(|_| Error::TagOrder)?;
                        if tag == 0 || tag > MAX_TAG || (canonical && tag <= *prev_tag) {
                            return Err(Error::TagOrder);
                        }
                        *prev_tag = tag;
                        *expect_val = true;
                        continue;
                    }
                    Frame::Tagged { expect_val, .. } => {
                        *expect_val = false;
                    }
                    Frame::Map {
                        prev_key,
                        expect_val,
                    } if !*expect_val => {
                        if canonical {
                            let cur = match tok {
                                Token::Neg(v) => WireKey::Neg(v),
                                Token::Uint(v) => WireKey::Uint(v),
                                Token::Bytes(b) => WireKey::Bytes(b),
                                Token::Bool(b) => WireKey::Bool(b),
                                Token::BeginChunkedBytes => return Err(Error::Invalid),
                                _ => return Err(Error::InvalidKey),
                            };
                            if let Some(prev) = *prev_key {
                                match prev.cmp_key(cur) {
                                    core::cmp::Ordering::Less => {}
                                    core::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                                    core::cmp::Ordering::Greater => return Err(Error::Invalid),
                                }
                            }
                            *prev_key = Some(cur);
                        } else {
                            self.consume_map_or_set_key(tok, &mut work, max_items)?;
                        }
                        *expect_val = true;
                        continue;
                    }
                    Frame::Map { expect_val, .. } => {
                        *expect_val = false;
                    }
                    Frame::Set { prev_key } => {
                        if canonical {
                            let cur = match tok {
                                Token::Neg(v) => WireKey::Neg(v),
                                Token::Uint(v) => WireKey::Uint(v),
                                Token::Bytes(b) => WireKey::Bytes(b),
                                Token::Bool(b) => WireKey::Bool(b),
                                Token::BeginChunkedBytes => return Err(Error::Invalid),
                                _ => return Err(Error::InvalidKey),
                            };
                            if let Some(prev) = *prev_key {
                                match prev.cmp_key(cur) {
                                    core::cmp::Ordering::Less => {}
                                    core::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                                    core::cmp::Ordering::Greater => return Err(Error::Invalid),
                                }
                            }
                            *prev_key = Some(cur);
                        } else {
                            self.consume_map_or_set_key(tok, &mut work, max_items)?;
                        }
                        continue;
                    }
                    Frame::List => {}
                }
            }

            match tok {
                Token::F32(v) => {
                    if canonical && v.is_nan() && v.to_bits() != CANONICAL_F32_NAN {
                        return Err(Error::Invalid);
                    }
                    if depth == 0 {
                        return Ok(());
                    }
                }
                Token::F64(v) => {
                    if canonical && v.is_nan() && v.to_bits() != CANONICAL_F64_NAN {
                        return Err(Error::Invalid);
                    }
                    if depth == 0 {
                        return Ok(());
                    }
                }
                Token::Uint(_)
                | Token::Neg(_)
                | Token::Bytes(_)
                | Token::None
                | Token::Bool(_)
                | Token::Vec { .. } => {
                    if depth == 0 {
                        return Ok(());
                    }
                }
                Token::BeginChunkedBytes => {
                    if canonical {
                        return Err(Error::Invalid);
                    }
                    while self.next_chunk()?.is_some() {
                        work = work.checked_add(1).ok_or(Error::ItemLimit)?;
                        if work > max_items {
                            return Err(Error::ItemLimit);
                        }
                    }
                    if depth == 0 {
                        return Ok(());
                    }
                }
                Token::BeginList => {
                    if depth >= cap {
                        return Err(Error::DepthLimit);
                    }
                    stack[depth] = Frame::List;
                    depth += 1;
                }
                Token::BeginSet => {
                    if depth >= cap {
                        return Err(Error::DepthLimit);
                    }
                    stack[depth] = Frame::Set { prev_key: None };
                    depth += 1;
                }
                Token::BeginMap => {
                    if depth >= cap {
                        return Err(Error::DepthLimit);
                    }
                    stack[depth] = Frame::Map {
                        prev_key: None,
                        expect_val: false,
                    };
                    depth += 1;
                }
                Token::BeginTagged => {
                    if depth >= cap {
                        return Err(Error::DepthLimit);
                    }
                    stack[depth] = Frame::Tagged {
                        prev_tag: 0,
                        expect_val: false,
                    };
                    depth += 1;
                }
                Token::Break | Token::Eom => return Err(Error::Invalid),
            }
        }
    }

    fn consume_map_or_set_key(
        &mut self,
        tok: Token<'a>,
        work: &mut usize,
        max_items: usize,
    ) -> Result<()> {
        match tok {
            Token::Uint(_) | Token::Neg(_) | Token::Bytes(_) | Token::Bool(_) => Ok(()),
            Token::BeginChunkedBytes => {
                while self.next_chunk()?.is_some() {
                    *work = work.checked_add(1).ok_or(Error::ItemLimit)?;
                    if *work > max_items {
                        return Err(Error::ItemLimit);
                    }
                }
                Ok(())
            }
            _ => Err(Error::InvalidKey),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_uint_encoded_len_boundaries() {
        assert_eq!(uint_encoded_len(0), 1);
        assert_eq!(uint_encoded_len(127), 1);
        assert_eq!(uint_encoded_len(128), 2);
        assert_eq!(uint_encoded_len(255), 2);
        assert_eq!(uint_encoded_len(256), 3);
        assert_eq!(uint_encoded_len(65535), 3);
        assert_eq!(uint_encoded_len(65536), 5);
        assert_eq!(uint_encoded_len(u32::MAX as u64), 5);
        assert_eq!(uint_encoded_len(1u64 << 32), 9);
        assert_eq!(uint_encoded_len(u64::MAX), 9);
    }

    #[test]
    fn unit_skip_leaves_eom_for_outer_container() {
        let data = [op::TAGGED, 1, op::LIST, 7, op::EOM, 5, 42];
        let mut d = Decoder::new(&data);
        d.begin_tagged().unwrap();
        assert_eq!(d.next_tag(), Ok(Some(1)));
        d.skip().unwrap();
        assert_eq!(d.peek_byte(), Some(op::EOM));
        assert_eq!(d.next_tag(), Ok(None));
        assert_eq!(d.peek_byte(), Some(op::EOM));
    }

    #[test]
    fn unit_encoded_value_blocks_eom_smuggling() {
        let mut buf = [0u8; 16];
        let mut enc = Encoder::from_slice(&mut buf);
        assert_eq!(
            enc.encoded_value(&[op::LIST, 7, op::EOM]),
            Err(Error::Invalid)
        );
        assert_eq!(enc.encoded_value(&[op::LIST, 7, op::BREAK]), Ok(()));
    }
}
