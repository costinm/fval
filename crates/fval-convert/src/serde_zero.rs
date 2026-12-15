//! Pure `#![no_std]` zero-copy, zero-allocation Serde bridge over Part 2 (`fval::flat`)
//! and Part 1 (`fval::wire`), driven by immutable [`SchemaView`] buffers.
//!
//! Designed for tight firmware loops and high-throughput decoding over mmapped or pooled
//! buffers where allocating owned schema trees (`Vec`/`String`) or temporary struct-field
//! staging maps is undesirable:
//! - [`from_flat_with_schema_view`] / [`from_val_with_schema_view`]: deserializes structs, tuples,
//!   enums, packed scalar arrays, maps, and borrowed `&'de str` / `&'de [u8]` directly from a
//!   validated `Flat` buffer using an immutable `SchemaView<'s>` with zero heap allocations.
//! - [`from_wire_with_schema_view`] / [`from_wire_zero_copy`]: single-pass deserialization
//!   directly from Part 1 `wire` bytes without staging an intermediate `Flat` buffer.
//! - [`to_wire_with_schema_view`] / [`to_wire_slice_with_schema_view`]: streams `Serialize` values
//!   directly into any `fval::wire::Sink` (such as `SliceSink` or `PacketSink`) with zero heap
//!   allocations.

use core::fmt;
use core::str;

use fval::flat::{Flat, Kind, Val};
use fval::schema::{FieldDefView, FieldFlags, FieldType, SchemaView, TypeDefView, TypeKind};
use fval::wire::{Decoder, Encoder, Sink, Token, op};
use fval::{DEFAULT_MAX_DEPTH, Error as FvalError};
use serde::de::{self, Deserialize, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::ser::{
    self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};

use crate::{FlatBudgetCell, packed_stride_nostd};

/// Compact copyable error returned by pure `#![no_std]` zero-copy Serde operations.
///
/// Uses unit variants rather than heap-allocated `String` messages so firmware stacks remain
/// bounded and callers without `alloc` avoid formatting overhead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerdeError {
    /// Underlying `fval` structural, bounds, canonical, or depth error.
    Fval(FvalError),
    /// Byte slice passed where UTF-8 was required failed validation.
    Utf8,
    /// Schema definition, target type index, enum variant, or field metadata mismatch.
    Schema,
    /// Valid construct requires dynamic buffering unavailable in zero-alloc mode (e.g., chunked
    /// wire bytes, unsized packed `PACKED` sequences, or out-of-order `TypeKind::Tuple` fields).
    Unsupported,
    /// Error emitted via `serde::de::Error::custom` / `serde::ser::Error::custom`.
    Custom,
}

impl From<FvalError> for SerdeError {
    #[inline]
    fn from(e: FvalError) -> Self {
        Self::Fval(e)
    }
}

impl fmt::Display for SerdeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fval(e) => write!(f, "fval: {e}"),
            Self::Utf8 => f.write_str("invalid UTF-8"),
            Self::Schema => f.write_str("schema mismatch"),
            Self::Unsupported => f.write_str("unsupported in zero-alloc mode"),
            Self::Custom => f.write_str("serde error"),
        }
    }
}

impl core::error::Error for SerdeError {}

impl ser::Error for SerdeError {
    fn custom<T: fmt::Display>(_msg: T) -> Self {
        Self::Custom
    }
}

impl de::Error for SerdeError {
    fn custom<T: fmt::Display>(_msg: T) -> Self {
        Self::Custom
    }
}

// ============================================================================
// Public entry points (no_std, zero-alloc)
// ============================================================================

/// Deserialize a Rust value directly from a Part 2 [`Val`] handle without heap allocation.
///
/// Strings (`&'de str`) and byte slices (`&'de [u8]`) borrow straight out of the underlying
/// buffer. Unschemaed `TAGGED` fields match 1-based declaration order of the target Rust struct.
pub fn from_val_zero_copy<'de, T: Deserialize<'de>>(val: Val<'de>) -> Result<T, SerdeError> {
    let budget = FlatBudgetCell::for_val(val);
    T::deserialize(ValDe {
        val,
        schema: None,
        depth: 0,
        budget: &budget,
    })
}

/// Validate and deserialize a Rust value directly from Part 2 `Flat` bytes with zero allocation.
pub fn from_flat_zero_copy<'de, T: Deserialize<'de>>(flat_bytes: &'de [u8]) -> Result<T, SerdeError> {
    let flat = Flat::from_bytes_validated(flat_bytes)?;
    from_val_zero_copy(flat.root())
}

/// Deserialize a Rust value from a Part 2 [`Val`] guided by an immutable zero-copy
/// [`SchemaView`], allocating nothing for either the schema or the payload.
///
/// `'s` (schema buffer lifetime, e.g. mmapped flash/file or `'static`) and `'de` (payload buffer
/// lifetime) are decoupled so values can borrow `'de` slices even when driven by a shorter-lived
/// or longer-lived schema buffer.
pub fn from_val_with_schema_view<'de, 's, T: Deserialize<'de>>(
    schema: SchemaView<'s>,
    root_type: u32,
    val: Val<'de>,
) -> Result<T, SerdeError> {
    if (root_type as usize) >= schema.type_count()? {
        return Err(SerdeError::Schema);
    }
    let budget = FlatBudgetCell::for_val(val);
    T::deserialize(ValDe {
        val,
        schema: Some((schema, SchemaViewCtx::Type(root_type))),
        depth: 0,
        budget: &budget,
    })
}

/// Validate a Part 2 `Flat` payload and deserialize into `T` guided by an immutable zero-copy
/// [`SchemaView`] with zero heap allocations.
pub fn from_flat_with_schema_view<'de, 's, T: Deserialize<'de>>(
    schema: SchemaView<'s>,
    root_type: u32,
    flat_bytes: &'de [u8],
) -> Result<T, SerdeError> {
    let flat = Flat::from_bytes_validated(flat_bytes)?;
    from_val_with_schema_view(schema, root_type, flat.root())
}

/// Deserialize a Rust value directly from Part 1 `wire` bytes in a single pass with zero heap
/// allocations and no intermediate `Flat` buffer.
///
/// Single-pass zero-alloc wire struct decoding requires unique field tags/keys (Distinguished
/// `fval2` wire); duplicate struct fields will trigger `SerdeError::Custom` from Serde's struct
/// visitor. If an input may contain duplicate struct fields, decode via `from_wire` /
/// `from_wire_with_schema` or convert via `from_wire_into` + `from_flat_zero_copy`.
///
/// Returns `Err(SerdeError::Unsupported)` on non-contiguous `BYTES_CHUNKED` values (which require
/// converting via `Flat` first).
pub fn from_wire_zero_copy<'de, T: Deserialize<'de>>(wire_bytes: &'de [u8]) -> Result<T, SerdeError> {
    let mut dec = Decoder::new(wire_bytes);
    let value = T::deserialize(WireDe {
        dec: &mut dec,
        schema: None,
        depth: 0,
    })?;
    if !dec.is_finished() {
        return Err(SerdeError::Fval(FvalError::Invalid));
    }
    Ok(value)
}

/// Deserialize a Rust value directly from Part 1 `wire` bytes guided by an immutable zero-copy
/// [`SchemaView`] in one pass, with zero heap allocations.
///
/// Single-pass zero-alloc wire struct decoding requires unique field tags/keys (Distinguished
/// `fval2` wire); duplicate struct fields will trigger `SerdeError::Custom` from Serde's struct
/// visitor.
pub fn from_wire_with_schema_view<'de, 's, T: Deserialize<'de>>(
    schema: SchemaView<'s>,
    root_type: u32,
    wire_bytes: &'de [u8],
) -> Result<T, SerdeError> {
    if (root_type as usize) >= schema.type_count()? {
        return Err(SerdeError::Schema);
    }
    let mut dec = Decoder::new(wire_bytes);
    let value = T::deserialize(WireDe {
        dec: &mut dec,
        schema: Some((schema, SchemaViewCtx::Type(root_type))),
        depth: 0,
    })?;
    if !dec.is_finished() {
        return Err(SerdeError::Fval(FvalError::Invalid));
    }
    Ok(value)
}

/// Serialize a Rust value directly to any `fval::wire::Sink` as string-keyed `MAP`s without heap
/// allocation.
pub fn to_wire_into<T: Serialize + ?Sized, S: Sink>(
    value: &T,
    enc: &mut Encoder<S>,
) -> Result<(), SerdeError> {
    let mut ser = WireSer {
        enc,
        mode: WireSerMode::Map,
        depth: 0,
    };
    value.serialize(&mut ser)
}

/// Serialize a Rust value directly to any `fval::wire::Sink` using 1-based auto-tagged `TAGGED`
/// containers without heap allocation.
pub fn to_wire_tagged_into<T: Serialize + ?Sized, S: Sink>(
    value: &T,
    enc: &mut Encoder<S>,
) -> Result<(), SerdeError> {
    let mut ser = WireSer {
        enc,
        mode: WireSerMode::AutoTagged,
        depth: 0,
    };
    value.serialize(&mut ser)
}

/// Serialize a Rust value directly to any `fval::wire::Sink` guided by [`SchemaView`] without
/// heap allocation.
///
/// Requires `TypeKind::Tuple` structs and `FieldFlags::PACKED` sequences to report known lengths
/// and emit tuple fields in ascending tag order so no temporary staging buffer is needed.
pub fn to_wire_with_schema_view<T: Serialize + ?Sized, S: Sink>(
    schema: SchemaView<'_>,
    root_type: u32,
    value: &T,
    enc: &mut Encoder<S>,
) -> Result<(), SerdeError> {
    if (root_type as usize) >= schema.type_count()? {
        return Err(SerdeError::Schema);
    }
    let mut ser = WireSer {
        enc,
        mode: WireSerMode::Schema {
            schema,
            ctx: SchemaViewCtx::Type(root_type),
        },
        depth: 0,
    };
    value.serialize(&mut ser)
}

/// Serialize a Rust value directly into a fixed output slice guided by [`SchemaView`], returning
/// the written prefix without heap allocation.
pub fn to_wire_slice_with_schema_view<'a, T: Serialize + ?Sized>(
    schema: SchemaView<'_>,
    root_type: u32,
    value: &T,
    out: &'a mut [u8],
) -> Result<&'a [u8], SerdeError> {
    let mut enc = Encoder::from_slice(out);
    to_wire_with_schema_view(schema, root_type, value, &mut enc)?;
    Ok(enc.finish_slice())
}

// ============================================================================
// Shared #![no_std] schema navigation & zero-alloc helpers
// ============================================================================

#[derive(Clone, Copy)]
enum SchemaViewCtx<'s> {
    Type(u32),
    Field(FieldDefView<'s>),
    Elem(FieldDefView<'s>),
}

impl<'s> SchemaViewCtx<'s> {
    fn resolve_type(self, schema: SchemaView<'s>) -> Result<Option<TypeDefView<'s>>, SerdeError> {
        match self {
            Self::Type(ti) => {
                if (ti as usize) >= schema.type_count()? {
                    return Err(SerdeError::Schema);
                }
                Ok(Some(schema.type_at(ti as usize)?))
            }
            Self::Field(fd) | Self::Elem(fd) => match fd.ftype()? {
                FieldType::Tagged | FieldType::Enum => {
                    let ti = fd.target()?.ok_or(SerdeError::Schema)?;
                    if (ti as usize) >= schema.type_count()? {
                        return Err(SerdeError::Schema);
                    }
                    Ok(Some(schema.type_at(ti as usize)?))
                }
                _ => Ok(None),
            },
        }
    }

    fn resolve_record(
        self,
        schema: SchemaView<'s>,
    ) -> Result<Option<TypeDefView<'s>>, SerdeError> {
        match self.resolve_type(schema)? {
            Some(td) if matches!(td.kind()?, TypeKind::Tagged | TypeKind::Tuple) => Ok(Some(td)),
            _ => Ok(None),
        }
    }

    fn resolve_enum(self, schema: SchemaView<'s>) -> Result<Option<TypeDefView<'s>>, SerdeError> {
        match self.resolve_type(schema)? {
            Some(td) if td.kind()? == TypeKind::Enum => Ok(Some(td)),
            _ => Ok(None),
        }
    }

    fn child_elem(self, schema: SchemaView<'s>) -> Result<Option<SchemaViewCtx<'s>>, SerdeError> {
        match self {
            Self::Field(fd) => Ok(Some(Self::Elem(fd))),
            Self::Elem(fd) => match fd.target()? {
                Some(ti) if (ti as usize) < schema.type_count()? => Ok(Some(Self::Type(ti))),
                _ => Ok(None),
            },
            Self::Type(_) => Ok(None),
        }
    }
}

#[inline]
fn check_depth(depth: usize) -> Result<(), SerdeError> {
    if depth >= DEFAULT_MAX_DEPTH {
        Err(SerdeError::Fval(FvalError::DepthLimit))
    } else {
        Ok(())
    }
}

#[inline]
fn eq_ascii_norm(a: &str, b: &str) -> bool {
    let ia = a
        .bytes()
        .filter(|&x| x != b'_')
        .map(|x| x.to_ascii_lowercase());
    let ib = b
        .bytes()
        .filter(|&x| x != b'_')
        .map(|x| x.to_ascii_lowercase());
    ia.eq(ib)
}

fn find_variant_for_name(name: &str, variants: &'static [&'static str]) -> Option<&'static str> {
    if let Some(&exact) = variants.iter().find(|&&v| v == name) {
        return Some(exact);
    }
    let mut matched: Option<&'static str> = None;
    for &v in variants {
        if eq_ascii_norm(v, name) {
            if matched.is_some() {
                return None;
            }
            matched = Some(v);
        }
    }
    matched
}

fn resolve_schema_enum_variant(
    ed: TypeDefView<'_>,
    name: &str,
) -> Result<i32, SerdeError> {
    let n = ed.enum_value_count()?;
    for i in 0..n {
        let ev = ed.enum_value_at(i)?;
        if ev.name_str().map_err(|_| SerdeError::Utf8)? == name {
            return Ok(ev.number()?);
        }
    }
    for i in 0..n {
        let ev = ed.enum_value_at(i)?;
        if ev
            .name_str()
            .map_err(|_| SerdeError::Utf8)?
            .eq_ignore_ascii_case(name)
        {
            return Ok(ev.number()?);
        }
    }
    let mut matched: Option<i32> = None;
    for i in 0..n {
        let ev = ed.enum_value_at(i)?;
        if eq_ascii_norm(ev.name_str().map_err(|_| SerdeError::Utf8)?, name) {
            if matched.is_some() {
                return Err(SerdeError::Schema);
            }
            matched = Some(ev.number()?);
        }
    }
    matched.ok_or(SerdeError::Schema)
}

fn enum_num_to_variant(
    raw: i64,
    schema: Option<(SchemaView<'_>, SchemaViewCtx<'_>)>,
    variants: &'static [&'static str],
) -> Result<&'static str, SerdeError> {
    if let Some((s, ctx)) = schema
        && let Some(ed) = ctx.resolve_enum(s)?
    {
        let num = i32::try_from(raw).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
        let ev = ed.enum_value_by_number(num)?.ok_or(SerdeError::Schema)?;
        let ename = ev.name_str().map_err(|_| SerdeError::Utf8)?;
        return find_variant_for_name(ename, variants).ok_or(SerdeError::Schema);
    }
    if let Ok(idx) = usize::try_from(raw)
        && idx < variants.len()
    {
        return Ok(variants[idx]);
    }
    Err(SerdeError::Fval(FvalError::Bounds))
}

/// Fixed stack buffer formatting signed/unsigned 64-bit tags for Serde struct field matching
/// without heap allocation (`visit_str`, never `visit_u64`).
struct StackIntStr {
    buf: [u8; 21],
    start: usize,
}

impl StackIntStr {
    fn from_u64(mut v: u64) -> Self {
        let mut buf = [0u8; 21];
        let mut pos = buf.len();
        if v == 0 {
            pos -= 1;
            buf[pos] = b'0';
        } else {
            while v != 0 {
                pos -= 1;
                buf[pos] = b'0' + (v % 10) as u8;
                v /= 10;
            }
        }
        Self { buf, start: pos }
    }

    fn from_i64(v: i64) -> Self {
        if v >= 0 {
            return Self::from_u64(v as u64);
        }
        let mut s = Self::from_u64(v.unsigned_abs());
        s.start -= 1;
        s.buf[s.start] = b'-';
        s
    }

    #[inline]
    fn as_str(&self) -> &str {
        // SAFETY: only ASCII digits and optional leading '-' are ever written.
        unsafe { str::from_utf8_unchecked(&self.buf[self.start..]) }
    }
}

enum ResolvedKey<'de, 's> {
    BorrowedData(&'de str),
    BorrowedSchema(&'s str),
    StaticField(&'static str),
    IntTag(StackIntStr),
}

impl<'de, 's> ResolvedKey<'de, 's> {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::BorrowedData(s) => s,
            Self::BorrowedSchema(s) => s,
            Self::StaticField(s) => s,
            Self::IntTag(i) => i.as_str(),
        }
    }
}

struct ResolvedKeyDeserializer<'a, 'de, 's>(&'a ResolvedKey<'de, 's>);

impl<'a, 'de, 's> de::Deserializer<'de> for ResolvedKeyDeserializer<'a, 'de, 's> {
    type Error = SerdeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        match self.0 {
            ResolvedKey::BorrowedData(s) => visitor.visit_borrowed_str(s),
            ResolvedKey::BorrowedSchema(s) => visitor.visit_str(s),
            ResolvedKey::StaticField(s) => visitor.visit_str(s),
            ResolvedKey::IntTag(i) => visitor.visit_str(i.as_str()),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier
        ignored_any
    }
}

fn resolve_tag_field<'de, 's>(
    tag_u64: u64,
    fields: &'static [&'static str],
    schema_pair: Option<(SchemaView<'s>, TypeDefView<'s>)>,
) -> Result<(ResolvedKey<'de, 's>, Option<(SchemaView<'s>, SchemaViewCtx<'s>)>), SerdeError> {
    if let Some((schema, td)) = schema_pair
        && let Ok(tag) = u32::try_from(tag_u64)
        && let Some(fd) = td.field_by_tag(tag)?
    {
        let name = fd.name_str().map_err(|_| SerdeError::Utf8)?;
        return Ok((
            ResolvedKey::BorrowedSchema(name),
            Some((schema, SchemaViewCtx::Field(fd))),
        ));
    }
    if schema_pair.is_none()
        && let Ok(tag) = usize::try_from(tag_u64)
        && tag >= 1
        && tag <= fields.len()
    {
        return Ok((ResolvedKey::StaticField(fields[tag - 1]), None));
    }
    Ok((ResolvedKey::IntTag(StackIntStr::from_u64(tag_u64)), None))
}

// ============================================================================
// Packed VEC element deserializer (shared by Flat and Wire paths)
// ============================================================================

struct VecSeq<'de, 's> {
    data: &'de [u8],
    idx: usize,
    len: usize,
    stride: u32,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
}

impl<'de, 's> VecSeq<'de, 's> {
    fn from_raw(
        stride: u32,
        count: u32,
        data: &'de [u8],
        schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    ) -> Result<Self, SerdeError> {
        let expected = (stride as usize)
            .checked_mul(count as usize)
            .ok_or(SerdeError::Fval(FvalError::Bounds))?;
        if stride == 0 || data.len() < expected {
            return Err(SerdeError::Fval(FvalError::Bounds));
        }
        Ok(Self {
            data,
            idx: 0,
            len: count as usize,
            stride,
            schema,
        })
    }
}

impl<'de, 's> SeqAccess<'de> for VecSeq<'de, 's> {
    type Error = SerdeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, SerdeError> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let s = self.stride as usize;
        let off = self.idx * s;
        let raw = &self.data[off..off + s];
        self.idx += 1;
        seed.deserialize(VecElemDe {
            raw,
            stride: self.stride,
            schema: self.schema,
        })
        .map(Some)
    }
}

struct VecElemDe<'de, 's> {
    raw: &'de [u8],
    stride: u32,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
}

impl<'de, 's> VecElemDe<'de, 's> {
    fn as_i64(&self) -> Result<i64, SerdeError> {
        match self.stride {
            1 => Ok(self.raw[0] as i8 as i64),
            2 => Ok(i16::from_le_bytes([self.raw[0], self.raw[1]]) as i64),
            4 => Ok(i32::from_le_bytes([
                self.raw[0],
                self.raw[1],
                self.raw[2],
                self.raw[3],
            ]) as i64),
            8 => Ok(i64::from_le_bytes([
                self.raw[0],
                self.raw[1],
                self.raw[2],
                self.raw[3],
                self.raw[4],
                self.raw[5],
                self.raw[6],
                self.raw[7],
            ])),
            _ => Err(SerdeError::Unsupported),
        }
    }

    fn as_u64(&self) -> Result<u64, SerdeError> {
        match self.stride {
            1 => Ok(self.raw[0] as u64),
            2 => Ok(u16::from_le_bytes([self.raw[0], self.raw[1]]) as u64),
            4 => Ok(u32::from_le_bytes([
                self.raw[0],
                self.raw[1],
                self.raw[2],
                self.raw[3],
            ]) as u64),
            8 => Ok(u64::from_le_bytes([
                self.raw[0],
                self.raw[1],
                self.raw[2],
                self.raw[3],
                self.raw[4],
                self.raw[5],
                self.raw[6],
                self.raw[7],
            ])),
            _ => Err(SerdeError::Unsupported),
        }
    }
}

impl<'de, 's> de::Deserializer<'de> for VecElemDe<'de, 's> {
    type Error = SerdeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        if let Some((_, SchemaViewCtx::Elem(fd))) = self.schema {
            return match (fd.ftype()?, self.stride) {
                (FieldType::Bool, 1) => visitor.visit_bool(self.raw[0] != 0),
                (FieldType::F32, 4) => self.deserialize_f32(visitor),
                (FieldType::F64, 8) => self.deserialize_f64(visitor),
                (
                    FieldType::Int
                    | FieldType::Sint
                    | FieldType::Sfixed32
                    | FieldType::Sfixed64
                    | FieldType::Enum,
                    _,
                ) => visitor.visit_i64(self.as_i64()?),
                _ => visitor.visit_u64(self.as_u64()?),
            };
        }
        visitor.visit_u64(self.as_u64()?)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_bool(self.as_u64()? != 0)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i8(i8::try_from(self.as_i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i16(i16::try_from(self.as_i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i32(i32::try_from(self.as_i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i64(self.as_i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u8(u8::try_from(self.as_u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u16(u16::try_from(self.as_u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u32(u32::try_from(self.as_u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u64(self.as_u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        if self.stride != 4 {
            return Err(SerdeError::Fval(FvalError::TypeMismatch));
        }
        visitor.visit_f32(f32::from_le_bytes([
            self.raw[0],
            self.raw[1],
            self.raw[2],
            self.raw[3],
        ]))
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        if self.stride != 8 {
            return Err(SerdeError::Fval(FvalError::TypeMismatch));
        }
        visitor.visit_f64(f64::from_le_bytes([
            self.raw[0],
            self.raw[1],
            self.raw[2],
            self.raw[3],
            self.raw[4],
            self.raw[5],
            self.raw[6],
            self.raw[7],
        ]))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        let vname = enum_num_to_variant(self.as_i64()?, self.schema, variants)?;
        visitor.visit_enum(de::value::StrDeserializer::<SerdeError>::new(vname))
    }

    serde::forward_to_deserialize_any! {
        char str string bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

// ============================================================================
// Part 2 Flat / Val zero-copy, zero-alloc Deserializer
// ============================================================================

#[derive(Clone, Copy)]
struct ValDe<'de, 's, 'b> {
    val: Val<'de>,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 's, 'b> ValDe<'de, 's, 'b> {
    fn child_elem_schema(&self) -> Result<Option<(SchemaView<'s>, SchemaViewCtx<'s>)>, SerdeError> {
        match self.schema {
            Some((s, ctx)) => Ok(ctx.child_elem(s)?.map(|c| (s, c))),
            None => Ok(None),
        }
    }
}

impl<'de, 's, 'b> de::Deserializer<'de> for ValDe<'de, 's, 'b> {
    type Error = SerdeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        match self.val.kind()? {
            Kind::None => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_unit()
            }
            Kind::Bool => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_bool(self.val.as_bool()?)
            }
            Kind::Uint => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_u64(self.val.as_u64()?)
            }
            Kind::Neg => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_i64(self.val.as_i64()?)
            }
            Kind::F32 => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_f32(self.val.as_f32()?)
            }
            Kind::F64 => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_f64(self.val.as_f64()?)
            }
            Kind::Bytes => {
                self.budget.charge_node(self.depth)?;
                let b = self.val.as_bytes()?;
                self.budget.charge_bytes(b.len())?;
                if let Ok(s) = str::from_utf8(b) {
                    visitor.visit_borrowed_str(s)
                } else {
                    visitor.visit_borrowed_bytes(b)
                }
            }
            Kind::List | Kind::Set | Kind::Vec => self.deserialize_seq(visitor),
            Kind::Map | Kind::Tagged => self.deserialize_map(visitor),
            Kind::ExtRef => Err(SerdeError::Unsupported),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_unit()
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        let b = match self.val.kind()? {
            Kind::Bool => self.val.as_bool()?,
            _ => self.val.as_u64()? != 0,
        };
        visitor.visit_bool(b)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i8(i8::try_from(self.val.as_i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i16(i16::try_from(self.val.as_i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i32(i32::try_from(self.val.as_i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i64(self.val.as_i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u8(u8::try_from(self.val.as_u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u16(u16::try_from(self.val.as_u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u32(u32::try_from(self.val.as_u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u64(self.val.as_u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_f32(self.val.as_f32()?)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_f64(self.val.as_f64()?)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        let b = self.val.as_bytes()?;
        self.budget.charge_bytes(b.len())?;
        let s = str::from_utf8(b).map_err(|_| SerdeError::Utf8)?;
        visitor.visit_borrowed_str(s)
    }
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.deserialize_str(visitor)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        let b = self.val.as_bytes()?;
        self.budget.charge_bytes(b.len())?;
        visitor.visit_borrowed_bytes(b)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.deserialize_bytes(visitor)
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        if self.val.is_none() {
            self.budget.charge_node(self.depth)?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        let elem_schema = self.child_elem_schema()?;
        match self.val.kind()? {
            Kind::List | Kind::Set => {
                let len = self.val.len()?;
                self.budget.check_capacity(len)?;
                visitor.visit_seq(ValSeq {
                    val: self.val,
                    idx: 0,
                    len,
                    schema: elem_schema,
                    depth: self.depth + 1,
                    budget: self.budget,
                })
            }
            Kind::Vec => {
                let (stride, count, data) = self.val.as_vec()?;
                self.budget.charge_bytes(data.len())?;
                visitor.visit_seq(VecSeq::from_raw(stride, count, data, elem_schema)?)
            }
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        let kind = self.val.kind()?;
        if !matches!(kind, Kind::Map | Kind::Tagged) {
            return Err(SerdeError::Fval(FvalError::TypeMismatch));
        }
        let len = self.val.len()?;
        self.budget.check_capacity(len)?;
        let val_schema = self.child_elem_schema()?;
        visitor.visit_map(ValMapAccess {
            val: self.val,
            idx: 0,
            len,
            pending_val: None,
            val_schema,
            depth: self.depth + 1,
            budget: self.budget,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        let kind = self.val.kind()?;
        if !matches!(kind, Kind::Tagged | Kind::List | Kind::Map) {
            return Err(SerdeError::Fval(FvalError::TypeMismatch));
        }
        let len = self.val.len()?;
        self.budget.check_capacity(len)?;
        let schema_pair = match self.schema {
            Some((schema, ctx)) => ctx.resolve_record(schema)?.map(|td| (schema, td)),
            None => None,
        };
        let backward_dedup = kind == Kind::Map || (!self.val.is_sorted() && kind != Kind::List);
        visitor.visit_map(ValStructAccess {
            val: self.val,
            kind,
            fwd_idx: 0,
            rev_idx: len,
            len,
            backward_dedup,
            seen_fields: [0u64; 4],
            fields,
            schema_pair,
            pending: None,
            depth: self.depth + 1,
            budget: self.budget,
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        self.budget.charge_node(self.depth)?;
        match self.val.kind()? {
            Kind::Bytes => {
                let b = self.val.as_bytes()?;
                self.budget.charge_bytes(b.len())?;
                let s = str::from_utf8(b).map_err(|_| SerdeError::Utf8)?;
                if let Some((schema, ctx)) = self.schema
                    && let Some(ed) = ctx.resolve_enum(schema)?
                {
                    let n = ed.enum_value_count()?;
                    for i in 0..n {
                        let ev = ed.enum_value_at(i)?;
                        let ename = ev.name_str().map_err(|_| SerdeError::Utf8)?;
                        if (ename == s || ename.eq_ignore_ascii_case(s))
                            && let Some(v) = find_variant_for_name(ename, variants)
                        {
                            return visitor
                                .visit_enum(de::value::StrDeserializer::<SerdeError>::new(v));
                        }
                    }
                    if let Some(v) = find_variant_for_name(s, variants) {
                        return visitor
                            .visit_enum(de::value::StrDeserializer::<SerdeError>::new(v));
                    }
                }
                visitor.visit_enum(de::value::StrDeserializer::<SerdeError>::new(s))
            }
            Kind::Uint | Kind::Neg => {
                let vname = enum_num_to_variant(self.val.as_i64()?, self.schema, variants)?;
                visitor.visit_enum(de::value::StrDeserializer::<SerdeError>::new(vname))
            }
            Kind::Map => {
                if self.val.len()? != 1 {
                    return Err(SerdeError::Fval(FvalError::Invalid));
                }
                let (k, v) = self.val.pair_at(0)?;
                let resolved_name = match k.kind()? {
                    Kind::Uint | Kind::Neg => {
                        Some(enum_num_to_variant(k.as_i64()?, self.schema, variants)?)
                    }
                    _ => None,
                };
                visitor.visit_enum(ValEnum {
                    key: k,
                    resolved_name,
                    val: v,
                    schema: self.schema,
                    depth: self.depth + 1,
                    budget: self.budget,
                })
            }
            Kind::Tagged => {
                if self.val.len()? != 1 {
                    return Err(SerdeError::Fval(FvalError::Invalid));
                }
                let (k, v) = self.val.pair_at(0)?;
                let tag = k.as_u64()?;
                let resolved = if let Some((schema, ctx)) = self.schema
                    && let Some(td) = ctx.resolve_record(schema)?
                    && let Ok(t) = u32::try_from(tag)
                    && let Some(fd) = td.field_by_tag(t)?
                {
                    find_variant_for_name(fd.name_str().map_err(|_| SerdeError::Utf8)?, variants)
                } else if let Ok(t) = usize::try_from(tag)
                    && t >= 1
                    && t <= variants.len()
                {
                    Some(variants[t - 1])
                } else {
                    None
                };
                visitor.visit_enum(ValEnum {
                    key: k,
                    resolved_name: resolved,
                    val: v,
                    schema: self.schema,
                    depth: self.depth + 1,
                    budget: self.budget,
                })
            }
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        match self.val.kind()? {
            Kind::Uint => {
                self.budget.charge_node(self.depth)?;
                let s = StackIntStr::from_u64(self.val.as_u64()?);
                visitor.visit_str(s.as_str())
            }
            Kind::Neg => {
                self.budget.charge_node(self.depth)?;
                let s = StackIntStr::from_i64(self.val.as_i64()?);
                visitor.visit_str(s.as_str())
            }
            _ => self.deserialize_any(visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        char unit unit_struct tuple tuple_struct
    }
}

struct ValSeq<'de, 's, 'b> {
    val: Val<'de>,
    idx: usize,
    len: usize,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 's, 'b> SeqAccess<'de> for ValSeq<'de, 's, 'b> {
    type Error = SerdeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, SerdeError> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let elem = self.val.at(self.idx)?;
        self.idx += 1;
        seed.deserialize(ValDe {
            val: elem,
            schema: self.schema,
            depth: self.depth,
            budget: self.budget,
        })
        .map(Some)
    }
}

struct ValMapAccess<'de, 's, 'b> {
    val: Val<'de>,
    idx: usize,
    len: usize,
    pending_val: Option<Val<'de>>,
    val_schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 's, 'b> MapAccess<'de> for ValMapAccess<'de, 's, 'b> {
    type Error = SerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, SerdeError> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let i = self.idx;
        self.idx += 1;
        let (k, v) = self.val.pair_at(i)?;
        self.pending_val = Some(v);
        seed.deserialize(ValDe {
            val: k,
            schema: None,
            depth: self.depth,
            budget: self.budget,
        })
        .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, SerdeError> {
        let val = self
            .pending_val
            .take()
            .ok_or(SerdeError::Fval(FvalError::Invalid))?;
        seed.deserialize(ValDe {
            val,
            schema: self.val_schema,
            depth: self.depth,
            budget: self.budget,
        })
    }
}

struct ValStructAccess<'de, 's, 'b> {
    val: Val<'de>,
    kind: Kind,
    fwd_idx: usize,
    rev_idx: usize,
    len: usize,
    backward_dedup: bool,
    seen_fields: [u64; 4],
    fields: &'static [&'static str],
    schema_pair: Option<(SchemaView<'s>, TypeDefView<'s>)>,
    pending: Option<(Val<'de>, Option<(SchemaView<'s>, SchemaViewCtx<'s>)>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 's, 'b> ValStructAccess<'de, 's, 'b> {
    fn resolve_entry(
        &self,
        idx: usize,
        charge_key_bytes: bool,
    ) -> Result<Option<(ResolvedKey<'de, 's>, Val<'de>, Option<(SchemaView<'s>, SchemaViewCtx<'s>)>)>, SerdeError>
    {
        match self.kind {
            Kind::Tagged => {
                let (k, v) = self.val.pair_at(idx)?;
                let tag = k.as_u64()?;
                let (key, schema) = resolve_tag_field(tag, self.fields, self.schema_pair)?;
                Ok(Some((key, v, schema)))
            }
            Kind::List => {
                let v = self.val.at(idx)?;
                if v.is_none() {
                    return Ok(None);
                }
                let tag = (idx + 1) as u64;
                let (key, schema) = resolve_tag_field(tag, self.fields, self.schema_pair)?;
                Ok(Some((key, v, schema)))
            }
            Kind::Map => {
                let (k, v) = self.val.pair_at(idx)?;
                match k.kind()? {
                    Kind::Uint => {
                        let (key, schema) =
                            resolve_tag_field(k.as_u64()?, self.fields, self.schema_pair)?;
                        Ok(Some((key, v, schema)))
                    }
                    Kind::Bytes => {
                        let kb = k.as_bytes()?;
                        if charge_key_bytes {
                            self.budget.charge_bytes(kb.len())?;
                        }
                        let s = str::from_utf8(kb).map_err(|_| SerdeError::Utf8)?;
                        if let Some((schema, td)) = self.schema_pair
                            && let Some(fd) = td.field_by_name_or_json(s.as_bytes())?
                        {
                            let fname = fd.name_str().map_err(|_| SerdeError::Utf8)?;
                            Ok(Some((
                                ResolvedKey::BorrowedSchema(fname),
                                v,
                                Some((schema, SchemaViewCtx::Field(fd))),
                            )))
                        } else {
                            Ok(Some((ResolvedKey::BorrowedData(s), v, None)))
                        }
                    }
                    Kind::Neg => Ok(Some((
                        ResolvedKey::IntTag(StackIntStr::from_i64(k.as_i64()?)),
                        v,
                        None,
                    ))),
                    _ => Err(SerdeError::Fval(FvalError::InvalidKey)),
                }
            }
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }
}

impl<'de, 's, 'b> MapAccess<'de> for ValStructAccess<'de, 's, 'b> {
    type Error = SerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, SerdeError> {
        if !self.backward_dedup {
            while self.fwd_idx < self.len {
                let i = self.fwd_idx;
                self.fwd_idx += 1;
                let Some((key, val, schema)) = self.resolve_entry(i, true)? else {
                    continue;
                };
                self.pending = Some((val, schema));
                return seed.deserialize(ResolvedKeyDeserializer(&key)).map(Some);
            }
            return Ok(None);
        }

        while self.rev_idx > 0 {
            self.rev_idx -= 1;
            let i = self.rev_idx;
            let Some((key, val, schema)) = self.resolve_entry(i, true)? else {
                continue;
            };
            let key_s = key.as_str();
            if let Some(pos) = self.fields.iter().position(|&f| f == key_s) {
                if pos < 256 {
                    let word = pos / 64;
                    let bit = 1u64 << (pos % 64);
                    if (self.seen_fields[word] & bit) != 0 {
                        continue;
                    }
                    self.seen_fields[word] |= bit;
                } else {
                    let mut shadowed = false;
                    for j in (i + 1)..self.len {
                        if let Some((later, _, _)) = self.resolve_entry(j, false)?
                            && later.as_str() == key_s
                        {
                            shadowed = true;
                            break;
                        }
                    }
                    if shadowed {
                        continue;
                    }
                }
            }
            self.pending = Some((val, schema));
            return seed.deserialize(ResolvedKeyDeserializer(&key)).map(Some);
        }
        Ok(None)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, SerdeError> {
        let (val, schema) = self
            .pending
            .take()
            .ok_or(SerdeError::Fval(FvalError::Invalid))?;
        seed.deserialize(ValDe {
            val,
            schema,
            depth: self.depth,
            budget: self.budget,
        })
    }
}

struct ValEnum<'de, 's, 'b> {
    key: Val<'de>,
    resolved_name: Option<&'static str>,
    val: Val<'de>,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 's, 'b> EnumAccess<'de> for ValEnum<'de, 's, 'b> {
    type Error = SerdeError;
    type Variant = ValVariant<'de, 's, 'b>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), SerdeError> {
        let v = if let Some(name) = self.resolved_name {
            seed.deserialize(de::value::StrDeserializer::<SerdeError>::new(name))?
        } else {
            seed.deserialize(ValDe {
                val: self.key,
                schema: None,
                depth: self.depth,
                budget: self.budget,
            })?
        };
        Ok((
            v,
            ValVariant {
                val: self.val,
                schema: self.schema,
                depth: self.depth,
                budget: self.budget,
            },
        ))
    }
}

struct ValVariant<'de, 's, 'b> {
    val: Val<'de>,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 's, 'b> VariantAccess<'de> for ValVariant<'de, 's, 'b> {
    type Error = SerdeError;

    fn unit_variant(self) -> Result<(), SerdeError> {
        Ok(())
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, SerdeError> {
        seed.deserialize(ValDe {
            val: self.val,
            schema: self.schema,
            depth: self.depth,
            budget: self.budget,
        })
    }
    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        de::Deserializer::deserialize_seq(
            ValDe {
                val: self.val,
                schema: self.schema,
                depth: self.depth,
                budget: self.budget,
            },
            visitor,
        )
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        de::Deserializer::deserialize_struct(
            ValDe {
                val: self.val,
                schema: self.schema,
                depth: self.depth,
                budget: self.budget,
            },
            "",
            fields,
            visitor,
        )
    }
}

// ============================================================================
// Part 1 Wire single-pass zero-copy, zero-alloc Deserializer
// ============================================================================

#[inline]
fn at_wire_end(dec: &Decoder<'_>) -> bool {
    matches!(dec.peek_byte(), Some(op::BREAK) | Some(op::EOM))
}

#[inline]
fn consume_wire_end_if_present(dec: &mut Decoder<'_>) -> bool {
    match dec.peek_byte() {
        Some(op::BREAK) => dec.consume_break(),
        Some(op::EOM) => true,
        _ => false,
    }
}

#[inline]
fn finish_wire_container(dec: &mut Decoder<'_>, ended: bool) -> Result<(), SerdeError> {
    if ended {
        return Ok(());
    }
    if consume_wire_end_if_present(dec) {
        Ok(())
    } else {
        Err(SerdeError::Fval(FvalError::Invalid))
    }
}

struct WireDe<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
}

impl<'a, 'de, 's> WireDe<'a, 'de, 's> {
    fn child_elem_schema(&self) -> Result<Option<(SchemaView<'s>, SchemaViewCtx<'s>)>, SerdeError> {
        match self.schema {
            Some((s, ctx)) => Ok(ctx.child_elem(s)?.map(|c| (s, c))),
            None => Ok(None),
        }
    }

    fn visit_token<V: Visitor<'de>>(self, tok: Token<'de>, visitor: V) -> Result<V::Value, SerdeError> {
        match tok {
            Token::None => visitor.visit_unit(),
            Token::Bool(b) => visitor.visit_bool(b),
            Token::Uint(u) => visitor.visit_u64(u),
            Token::Neg(i) => visitor.visit_i64(i),
            Token::F32(f) => visitor.visit_f32(f),
            Token::F64(f) => visitor.visit_f64(f),
            Token::Bytes(b) => {
                if let Ok(s) = str::from_utf8(b) {
                    visitor.visit_borrowed_str(s)
                } else {
                    visitor.visit_borrowed_bytes(b)
                }
            }
            Token::Vec {
                stride,
                count,
                data,
            } => {
                let elem_schema = self.child_elem_schema()?;
                visitor.visit_seq(VecSeq::from_raw(stride, count, data, elem_schema)?)
            }
            Token::BeginList | Token::BeginSet => {
                let elem_schema = self.child_elem_schema()?;
                let mut ended = false;
                let out = visitor.visit_seq(WireSeq {
                    dec: self.dec,
                    elem_schema,
                    depth: self.depth + 1,
                    ended: &mut ended,
                })?;
                finish_wire_container(self.dec, ended)?;
                Ok(out)
            }
            Token::BeginMap => {
                let val_schema = self.child_elem_schema()?;
                let mut ended = false;
                let out = visitor.visit_map(WireMap {
                    dec: self.dec,
                    val_schema,
                    depth: self.depth + 1,
                    ended: &mut ended,
                })?;
                finish_wire_container(self.dec, ended)?;
                Ok(out)
            }
            Token::BeginTagged => {
                let mut ended = false;
                let out = visitor.visit_map(WireTagged {
                    dec: self.dec,
                    schema_pair: None,
                    fields: &[],
                    pending_schema: None,
                    depth: self.depth + 1,
                    ended: &mut ended,
                })?;
                finish_wire_container(self.dec, ended)?;
                Ok(out)
            }
            Token::BeginChunkedBytes => Err(SerdeError::Unsupported),
            Token::Break | Token::Eom => Err(SerdeError::Fval(FvalError::Invalid)),
        }
    }
}

impl<'a, 'de, 's> de::Deserializer<'de> for WireDe<'a, 'de, 's> {
    type Error = SerdeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        let tok = self.dec.next()?;
        self.visit_token(tok, visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.dec.skip()?;
        visitor.visit_unit()
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        let b = match self.dec.next()? {
            Token::Bool(v) => v,
            Token::Uint(v) => v != 0,
            _ => return Err(SerdeError::Fval(FvalError::TypeMismatch)),
        };
        visitor.visit_bool(b)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i8(i8::try_from(self.dec.i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i16(i16::try_from(self.dec.i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i32(i32::try_from(self.dec.i64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_i64(self.dec.i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u8(u8::try_from(self.dec.u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u16(u16::try_from(self.dec.u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u32(u32::try_from(self.dec.u64()?).map_err(|_| SerdeError::Fval(FvalError::Bounds))?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_u64(self.dec.u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_f32(self.dec.f32()?)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        visitor.visit_f64(self.dec.f64()?)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        match self.dec.next()? {
            Token::Bytes(b) => {
                let s = str::from_utf8(b).map_err(|_| SerdeError::Utf8)?;
                visitor.visit_borrowed_str(s)
            }
            Token::BeginChunkedBytes => Err(SerdeError::Unsupported),
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.deserialize_str(visitor)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        match self.dec.next()? {
            Token::Bytes(b) => visitor.visit_borrowed_bytes(b),
            Token::BeginChunkedBytes => Err(SerdeError::Unsupported),
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        self.deserialize_bytes(visitor)
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        if self.dec.peek_byte() == Some(op::NONE) {
            self.dec.none()?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        let elem_schema = self.child_elem_schema()?;
        match self.dec.next()? {
            Token::BeginList | Token::BeginSet => {
                let mut ended = false;
                let out = visitor.visit_seq(WireSeq {
                    dec: self.dec,
                    elem_schema,
                    depth: self.depth + 1,
                    ended: &mut ended,
                })?;
                finish_wire_container(self.dec, ended)?;
                Ok(out)
            }
            Token::Vec {
                stride,
                count,
                data,
            } => visitor.visit_seq(VecSeq::from_raw(stride, count, data, elem_schema)?),
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        match self.dec.next()? {
            Token::BeginMap | Token::BeginTagged => {
                let val_schema = self.child_elem_schema()?;
                let mut ended = false;
                let out = visitor.visit_map(WireMap {
                    dec: self.dec,
                    val_schema,
                    depth: self.depth + 1,
                    ended: &mut ended,
                })?;
                finish_wire_container(self.dec, ended)?;
                Ok(out)
            }
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        let schema_pair = match self.schema {
            Some((schema, ctx)) => ctx.resolve_record(schema)?.map(|td| (schema, td)),
            None => None,
        };
        let mut ended = false;
        let out = match self.dec.next()? {
            Token::BeginTagged => visitor.visit_map(WireTagged {
                dec: self.dec,
                schema_pair,
                fields,
                pending_schema: None,
                depth: self.depth + 1,
                ended: &mut ended,
            })?,
            Token::BeginList => visitor.visit_map(WireTuple {
                dec: self.dec,
                next_tag: 1,
                schema_pair,
                fields,
                pending_schema: None,
                depth: self.depth + 1,
                ended: &mut ended,
            })?,
            Token::BeginMap => visitor.visit_map(WireStructMap {
                dec: self.dec,
                schema_pair,
                fields,
                pending_schema: None,
                depth: self.depth + 1,
                ended: &mut ended,
            })?,
            _ => return Err(SerdeError::Fval(FvalError::TypeMismatch)),
        };
        finish_wire_container(self.dec, ended)?;
        Ok(out)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        match self.dec.next()? {
            Token::Bytes(b) => {
                let s = str::from_utf8(b).map_err(|_| SerdeError::Utf8)?;
                if let Some((schema, ctx)) = self.schema
                    && let Some(ed) = ctx.resolve_enum(schema)?
                {
                    let n = ed.enum_value_count()?;
                    for i in 0..n {
                        let ev = ed.enum_value_at(i)?;
                        let ename = ev.name_str().map_err(|_| SerdeError::Utf8)?;
                        if (ename == s || ename.eq_ignore_ascii_case(s))
                            && let Some(v) = find_variant_for_name(ename, variants)
                        {
                            return visitor
                                .visit_enum(de::value::StrDeserializer::<SerdeError>::new(v));
                        }
                    }
                    if let Some(v) = find_variant_for_name(s, variants) {
                        return visitor
                            .visit_enum(de::value::StrDeserializer::<SerdeError>::new(v));
                    }
                }
                visitor.visit_enum(de::value::StrDeserializer::<SerdeError>::new(s))
            }
            Token::Uint(u) => {
                let raw = i64::try_from(u).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                let vname = enum_num_to_variant(raw, self.schema, variants)?;
                visitor.visit_enum(de::value::StrDeserializer::<SerdeError>::new(vname))
            }
            Token::Neg(i) => {
                let vname = enum_num_to_variant(i, self.schema, variants)?;
                visitor.visit_enum(de::value::StrDeserializer::<SerdeError>::new(vname))
            }
            Token::BeginMap => {
                if at_wire_end(self.dec) {
                    return Err(SerdeError::Fval(FvalError::Invalid));
                }
                visitor.visit_enum(WireEnum {
                    dec: self.dec,
                    variants,
                    is_tagged: false,
                    schema: self.schema,
                    depth: self.depth + 1,
                })
            }
            Token::BeginTagged => {
                if at_wire_end(self.dec) {
                    return Err(SerdeError::Fval(FvalError::Invalid));
                }
                visitor.visit_enum(WireEnum {
                    dec: self.dec,
                    variants,
                    is_tagged: true,
                    schema: self.schema,
                    depth: self.depth + 1,
                })
            }
            Token::BeginChunkedBytes => Err(SerdeError::Unsupported),
            _ => Err(SerdeError::Fval(FvalError::TypeMismatch)),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerdeError> {
        check_depth(self.depth)?;
        let tok = self.dec.next()?;
        match tok {
            Token::Uint(u) => {
                let s = StackIntStr::from_u64(u);
                visitor.visit_str(s.as_str())
            }
            Token::Neg(i) => {
                let s = StackIntStr::from_i64(i);
                visitor.visit_str(s.as_str())
            }
            other => self.visit_token(other, visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        char unit unit_struct tuple tuple_struct
    }
}

struct WireSeq<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    elem_schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    ended: &'a mut bool,
}

impl<'a, 'de, 's> SeqAccess<'de> for WireSeq<'a, 'de, 's> {
    type Error = SerdeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, SerdeError> {
        if consume_wire_end_if_present(self.dec) {
            *self.ended = true;
            return Ok(None);
        }
        seed.deserialize(WireDe {
            dec: self.dec,
            schema: self.elem_schema,
            depth: self.depth,
        })
        .map(Some)
    }
}

struct WireMap<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    val_schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    ended: &'a mut bool,
}

impl<'a, 'de, 's> MapAccess<'de> for WireMap<'a, 'de, 's> {
    type Error = SerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, SerdeError> {
        if consume_wire_end_if_present(self.dec) {
            *self.ended = true;
            return Ok(None);
        }
        seed.deserialize(WireDe {
            dec: self.dec,
            schema: None,
            depth: self.depth,
        })
        .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, SerdeError> {
        seed.deserialize(WireDe {
            dec: self.dec,
            schema: self.val_schema,
            depth: self.depth,
        })
    }
}

struct WireTagged<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    schema_pair: Option<(SchemaView<'s>, TypeDefView<'s>)>,
    fields: &'static [&'static str],
    pending_schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    ended: &'a mut bool,
}

impl<'a, 'de, 's> MapAccess<'de> for WireTagged<'a, 'de, 's> {
    type Error = SerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, SerdeError> {
        let Some(tag) = self.dec.next_tag()? else {
            *self.ended = true;
            return Ok(None);
        };
        let (key, schema) = resolve_tag_field(tag as u64, self.fields, self.schema_pair)?;
        self.pending_schema = schema;
        seed.deserialize(ResolvedKeyDeserializer(&key)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, SerdeError> {
        let schema = self.pending_schema.take();
        seed.deserialize(WireDe {
            dec: self.dec,
            schema,
            depth: self.depth,
        })
    }
}

struct WireTuple<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    next_tag: u64,
    schema_pair: Option<(SchemaView<'s>, TypeDefView<'s>)>,
    fields: &'static [&'static str],
    pending_schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    ended: &'a mut bool,
}

impl<'a, 'de, 's> MapAccess<'de> for WireTuple<'a, 'de, 's> {
    type Error = SerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, SerdeError> {
        loop {
            if consume_wire_end_if_present(self.dec) {
                *self.ended = true;
                return Ok(None);
            }
            let tag = self.next_tag;
            self.next_tag += 1;
            if self.dec.peek_byte() == Some(op::NONE) {
                self.dec.none()?;
                continue;
            }
            let (key, schema) = resolve_tag_field(tag, self.fields, self.schema_pair)?;
            self.pending_schema = schema;
            return seed.deserialize(ResolvedKeyDeserializer(&key)).map(Some);
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, SerdeError> {
        let schema = self.pending_schema.take();
        seed.deserialize(WireDe {
            dec: self.dec,
            schema,
            depth: self.depth,
        })
    }
}

struct WireStructMap<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    schema_pair: Option<(SchemaView<'s>, TypeDefView<'s>)>,
    fields: &'static [&'static str],
    pending_schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
    ended: &'a mut bool,
}

impl<'a, 'de, 's> MapAccess<'de> for WireStructMap<'a, 'de, 's> {
    type Error = SerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, SerdeError> {
        if consume_wire_end_if_present(self.dec) {
            *self.ended = true;
            return Ok(None);
        }
        let (key, schema) = match self.dec.next()? {
            Token::Uint(tag) => resolve_tag_field(tag, self.fields, self.schema_pair)?,
            Token::Bytes(b) => {
                let s = str::from_utf8(b).map_err(|_| SerdeError::Utf8)?;
                if let Some((schema, td)) = self.schema_pair
                    && let Some(fd) = td.field_by_name_or_json(b)?
                {
                    let fname = fd.name_str().map_err(|_| SerdeError::Utf8)?;
                    (
                        ResolvedKey::BorrowedSchema(fname),
                        Some((schema, SchemaViewCtx::Field(fd))),
                    )
                } else {
                    (ResolvedKey::BorrowedData(s), None)
                }
            }
            Token::Neg(i) => (ResolvedKey::IntTag(StackIntStr::from_i64(i)), None),
            Token::BeginChunkedBytes => return Err(SerdeError::Unsupported),
            _ => return Err(SerdeError::Fval(FvalError::InvalidKey)),
        };
        self.pending_schema = schema;
        seed.deserialize(ResolvedKeyDeserializer(&key)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, SerdeError> {
        let schema = self.pending_schema.take();
        seed.deserialize(WireDe {
            dec: self.dec,
            schema,
            depth: self.depth,
        })
    }
}

struct WireEnum<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    variants: &'static [&'static str],
    is_tagged: bool,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
}

impl<'a, 'de, 's> EnumAccess<'de> for WireEnum<'a, 'de, 's> {
    type Error = SerdeError;
    type Variant = WireVariant<'a, 'de, 's>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), SerdeError> {
        let val = if self.is_tagged {
            let tag = self.dec.next_tag()?.ok_or(SerdeError::Fval(FvalError::Invalid))?;
            let resolved = if let Some((schema, ctx)) = self.schema
                && let Some(td) = ctx.resolve_record(schema)?
                && let Some(fd) = td.field_by_tag(tag)?
            {
                find_variant_for_name(
                    fd.name_str().map_err(|_| SerdeError::Utf8)?,
                    self.variants,
                )
            } else if (tag as usize) >= 1 && (tag as usize) <= self.variants.len() {
                Some(self.variants[(tag as usize) - 1])
            } else {
                None
            };
            if let Some(name) = resolved {
                seed.deserialize(de::value::StrDeserializer::<SerdeError>::new(name))?
            } else {
                let s = StackIntStr::from_u64(tag as u64);
                seed.deserialize(de::value::StrDeserializer::<SerdeError>::new(s.as_str()))?
            }
        } else {
            match self.dec.next()? {
                Token::Uint(u) => {
                    let raw =
                        i64::try_from(u).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                    let vname = enum_num_to_variant(raw, self.schema, self.variants)?;
                    seed.deserialize(de::value::StrDeserializer::<SerdeError>::new(vname))?
                }
                Token::Neg(i) => {
                    let vname = enum_num_to_variant(i, self.schema, self.variants)?;
                    seed.deserialize(de::value::StrDeserializer::<SerdeError>::new(vname))?
                }
                Token::Bytes(b) => {
                    let s = str::from_utf8(b).map_err(|_| SerdeError::Utf8)?;
                    seed.deserialize(de::value::BorrowedStrDeserializer::<SerdeError>::new(s))?
                }
                Token::BeginChunkedBytes => return Err(SerdeError::Unsupported),
                _ => return Err(SerdeError::Fval(FvalError::InvalidKey)),
            }
        };
        Ok((
            val,
            WireVariant {
                dec: self.dec,
                schema: self.schema,
                depth: self.depth,
            },
        ))
    }
}

struct WireVariant<'a, 'de, 's> {
    dec: &'a mut Decoder<'de>,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
    depth: usize,
}

impl<'a, 'de, 's> VariantAccess<'de> for WireVariant<'a, 'de, 's> {
    type Error = SerdeError;

    fn unit_variant(self) -> Result<(), SerdeError> {
        self.dec.skip()?;
        finish_wire_container(self.dec, false)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, SerdeError> {
        let out = seed.deserialize(WireDe {
            dec: self.dec,
            schema: self.schema,
            depth: self.depth,
        })?;
        finish_wire_container(self.dec, false)?;
        Ok(out)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        let out = de::Deserializer::deserialize_seq(
            WireDe {
                dec: self.dec,
                schema: self.schema,
                depth: self.depth,
            },
            visitor,
        )?;
        finish_wire_container(self.dec, false)?;
        Ok(out)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, SerdeError> {
        let out = de::Deserializer::deserialize_struct(
            WireDe {
                dec: self.dec,
                schema: self.schema,
                depth: self.depth,
            },
            "",
            fields,
            visitor,
        )?;
        finish_wire_container(self.dec, false)?;
        Ok(out)
    }
}

// ============================================================================
// Part 1 Wire zero-alloc Serializer (Serialize -> Sink)
// ============================================================================

#[derive(Clone, Copy)]
enum WireSerMode<'s> {
    Map,
    AutoTagged,
    Schema {
        schema: SchemaView<'s>,
        ctx: SchemaViewCtx<'s>,
    },
}

struct WireSer<'a, 's, S: Sink> {
    enc: &'a mut Encoder<S>,
    mode: WireSerMode<'s>,
    depth: usize,
}

enum WireCompoundKind<'s> {
    Standard {
        close: u8,
        saved_mode: WireSerMode<'s>,
    },
    AutoTagged {
        next_tag: u64,
        saved_mode: WireSerMode<'s>,
    },
    SchemaTagged {
        schema: SchemaView<'s>,
        td: TypeDefView<'s>,
        saved_mode: WireSerMode<'s>,
    },
    SchemaTuple {
        schema: SchemaView<'s>,
        td: TypeDefView<'s>,
        next_tag: u32,
        saved_mode: WireSerMode<'s>,
    },
    SchemaPacked {
        ftype: FieldType,
        stride: u32,
        expected: usize,
        written: usize,
        saved_mode: WireSerMode<'s>,
    },
}

struct WireCompound<'b, 'a, 's, S: Sink> {
    ser: &'b mut WireSer<'a, 's, S>,
    kind: WireCompoundKind<'s>,
}

impl<'b, 'a, 's, S: Sink> WireCompound<'b, 'a, 's, S> {
    fn finish(self) -> Result<(), SerdeError> {
        self.ser.depth -= 1;
        match self.kind {
            WireCompoundKind::Standard { close, saved_mode } => {
                for _ in 0..close {
                    self.ser.enc.end()?;
                }
                self.ser.mode = saved_mode;
                Ok(())
            }
            WireCompoundKind::AutoTagged { saved_mode, .. }
            | WireCompoundKind::SchemaTagged { saved_mode, .. }
            | WireCompoundKind::SchemaTuple { saved_mode, .. } => {
                self.ser.enc.end()?;
                self.ser.mode = saved_mode;
                Ok(())
            }
            WireCompoundKind::SchemaPacked {
                expected,
                written,
                saved_mode,
                ..
            } => {
                self.ser.mode = saved_mode;
                if written != expected {
                    return Err(SerdeError::Fval(FvalError::Invalid));
                }
                Ok(())
            }
        }
    }
}

impl<'b, 'a, 's, S: Sink> ser::Serializer for &'b mut WireSer<'a, 's, S> {
    type Ok = ();
    type Error = SerdeError;
    type SerializeSeq = WireCompound<'b, 'a, 's, S>;
    type SerializeTuple = WireCompound<'b, 'a, 's, S>;
    type SerializeTupleStruct = WireCompound<'b, 'a, 's, S>;
    type SerializeTupleVariant = WireCompound<'b, 'a, 's, S>;
    type SerializeMap = WireCompound<'b, 'a, 's, S>;
    type SerializeStruct = WireCompound<'b, 'a, 's, S>;
    type SerializeStructVariant = WireCompound<'b, 'a, 's, S>;

    fn serialize_bool(self, v: bool) -> Result<(), SerdeError> {
        Ok(self.enc.bool(v)?)
    }
    fn serialize_i8(self, v: i8) -> Result<(), SerdeError> {
        Ok(self.enc.i64(v as i64)?)
    }
    fn serialize_i16(self, v: i16) -> Result<(), SerdeError> {
        Ok(self.enc.i64(v as i64)?)
    }
    fn serialize_i32(self, v: i32) -> Result<(), SerdeError> {
        Ok(self.enc.i64(v as i64)?)
    }
    fn serialize_i64(self, v: i64) -> Result<(), SerdeError> {
        Ok(self.enc.i64(v)?)
    }
    fn serialize_u8(self, v: u8) -> Result<(), SerdeError> {
        Ok(self.enc.u64(v as u64)?)
    }
    fn serialize_u16(self, v: u16) -> Result<(), SerdeError> {
        Ok(self.enc.u64(v as u64)?)
    }
    fn serialize_u32(self, v: u32) -> Result<(), SerdeError> {
        Ok(self.enc.u64(v as u64)?)
    }
    fn serialize_u64(self, v: u64) -> Result<(), SerdeError> {
        Ok(self.enc.u64(v)?)
    }
    fn serialize_f32(self, v: f32) -> Result<(), SerdeError> {
        Ok(self.enc.f32(v)?)
    }
    fn serialize_f64(self, v: f64) -> Result<(), SerdeError> {
        Ok(self.enc.f64(v)?)
    }
    fn collect_str<T: ?Sized + fmt::Display>(self, value: &T) -> Result<(), SerdeError> {
        use core::fmt::Write;
        struct StackFmt {
            buf: [u8; 256],
            len: usize,
        }
        impl Write for StackFmt {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let next = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
                if next > self.buf.len() {
                    return Err(fmt::Error);
                }
                self.buf[self.len..next].copy_from_slice(bytes);
                self.len = next;
                Ok(())
            }
        }
        let mut out = StackFmt {
            buf: [0u8; 256],
            len: 0,
        };
        if write!(out, "{value}").is_err() {
            return Err(SerdeError::Unsupported);
        }
        Ok(self.enc.bytes(&out.buf[..out.len])?)
    }
    fn serialize_char(self, v: char) -> Result<(), SerdeError> {
        let mut buf = [0u8; 4];
        Ok(self.enc.bytes(v.encode_utf8(&mut buf).as_bytes())?)
    }
    fn serialize_str(self, v: &str) -> Result<(), SerdeError> {
        Ok(self.enc.bytes(v.as_bytes())?)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), SerdeError> {
        Ok(self.enc.bytes(v)?)
    }
    fn serialize_none(self) -> Result<(), SerdeError> {
        Ok(self.enc.none()?)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), SerdeError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), SerdeError> {
        Ok(self.enc.none()?)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), SerdeError> {
        Ok(self.enc.none()?)
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), SerdeError> {
        if let WireSerMode::Schema { schema, ctx } = self.mode
            && let Some(ed) = ctx.resolve_enum(schema)?
        {
            let num = resolve_schema_enum_variant(ed, variant)?;
            return Ok(self.enc.i64(num as i64)?);
        }
        Ok(self.enc.bytes(variant.as_bytes())?)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), SerdeError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), SerdeError> {
        check_depth(self.depth)?;
        self.depth += 1;
        self.enc.begin_map()?;
        self.enc.bytes(variant.as_bytes())?;
        let res = value.serialize(&mut *self);
        self.depth -= 1;
        res?;
        Ok(self.enc.end()?)
    }

    fn serialize_seq(
        self,
        len: Option<usize>,
    ) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        check_depth(self.depth)?;
        self.depth += 1;
        let saved_mode = self.mode;
        if let WireSerMode::Schema {
            schema,
            ctx: SchemaViewCtx::Field(fd),
        } = saved_mode
        {
            let flags = fd.flags()?;
            if flags.has(FieldFlags::PACKED) {
                let count = len.ok_or(SerdeError::Unsupported)?;
                let stride = packed_stride_nostd(fd.ftype()?, flags)?;
                let count_u32 =
                    u32::try_from(count).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                self.enc.begin_vec(stride, count_u32)?;
                return Ok(WireCompound {
                    ser: self,
                    kind: WireCompoundKind::SchemaPacked {
                        ftype: fd.ftype()?,
                        stride,
                        expected: count,
                        written: 0,
                        saved_mode,
                    },
                });
            }
            if flags.has(FieldFlags::SET) {
                self.enc.begin_set()?;
            } else {
                self.enc.begin_list()?;
            }
            self.mode = WireSerMode::Schema {
                schema,
                ctx: SchemaViewCtx::Elem(fd),
            };
            return Ok(WireCompound {
                ser: self,
                kind: WireCompoundKind::Standard {
                    close: 1,
                    saved_mode,
                },
            });
        }
        self.enc.begin_list()?;
        Ok(WireCompound {
            ser: self,
            kind: WireCompoundKind::Standard {
                close: 1,
                saved_mode,
            },
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        check_depth(self.depth)?;
        self.depth += 1;
        let saved_mode = self.mode;
        self.enc.begin_map()?;
        self.enc.bytes(variant.as_bytes())?;
        self.enc.begin_list()?;
        Ok(WireCompound {
            ser: self,
            kind: WireCompoundKind::Standard {
                close: 2,
                saved_mode,
            },
        })
    }

    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        check_depth(self.depth)?;
        self.depth += 1;
        let saved_mode = self.mode;
        self.enc.begin_map()?;
        if let WireSerMode::Schema {
            schema,
            ctx: SchemaViewCtx::Field(fd),
        } = saved_mode
        {
            self.mode = WireSerMode::Schema {
                schema,
                ctx: SchemaViewCtx::Elem(fd),
            };
        }
        Ok(WireCompound {
            ser: self,
            kind: WireCompoundKind::Standard {
                close: 1,
                saved_mode,
            },
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        check_depth(self.depth)?;
        self.depth += 1;
        let saved_mode = self.mode;
        match saved_mode {
            WireSerMode::Map => {
                self.enc.begin_map()?;
                Ok(WireCompound {
                    ser: self,
                    kind: WireCompoundKind::Standard {
                        close: 1,
                        saved_mode,
                    },
                })
            }
            WireSerMode::AutoTagged => {
                self.enc.begin_tagged()?;
                Ok(WireCompound {
                    ser: self,
                    kind: WireCompoundKind::AutoTagged {
                        next_tag: 1,
                        saved_mode,
                    },
                })
            }
            WireSerMode::Schema { schema, ctx } => {
                let td = ctx.resolve_record(schema)?.ok_or(SerdeError::Schema)?;
                match td.kind()? {
                    TypeKind::Tagged => {
                        self.enc.begin_tagged()?;
                        Ok(WireCompound {
                            ser: self,
                            kind: WireCompoundKind::SchemaTagged {
                                schema,
                                td,
                                saved_mode,
                            },
                        })
                    }
                    TypeKind::Tuple => {
                        self.enc.begin_list()?;
                        Ok(WireCompound {
                            ser: self,
                            kind: WireCompoundKind::SchemaTuple {
                                schema,
                                td,
                                next_tag: 1,
                                saved_mode,
                            },
                        })
                    }
                    TypeKind::Enum => Err(SerdeError::Schema),
                }
            }
        }
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<WireCompound<'b, 'a, 's, S>, SerdeError> {
        check_depth(self.depth)?;
        self.depth += 1;
        let saved_mode = self.mode;
        self.enc.begin_map()?;
        self.enc.bytes(variant.as_bytes())?;
        self.enc.begin_map()?;
        Ok(WireCompound {
            ser: self,
            kind: WireCompoundKind::Standard {
                close: 2,
                saved_mode,
            },
        })
    }
}

struct PackedWireElemSer<'b, 's, S: Sink> {
    ftype: FieldType,
    stride: u32,
    enc: &'b mut Encoder<S>,
    schema: Option<(SchemaView<'s>, SchemaViewCtx<'s>)>,
}

impl<S: Sink> PackedWireElemSer<'_, '_, S> {
    fn write_signed(&mut self, v: i64) -> Result<(), SerdeError> {
        match self.stride {
            1 => {
                let x = i8::try_from(v).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                Ok(self.enc.raw(&[x as u8])?)
            }
            4 => {
                let x = i32::try_from(v).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                Ok(self.enc.raw(&x.to_le_bytes())?)
            }
            8 => Ok(self.enc.raw(&v.to_le_bytes())?),
            _ => Err(SerdeError::Schema),
        }
    }

    fn write_unsigned(&mut self, v: u64) -> Result<(), SerdeError> {
        match self.stride {
            1 => {
                let x = u8::try_from(v).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                Ok(self.enc.raw(&[x])?)
            }
            4 => {
                let x = u32::try_from(v).map_err(|_| SerdeError::Fval(FvalError::Bounds))?;
                Ok(self.enc.raw(&x.to_le_bytes())?)
            }
            8 => Ok(self.enc.raw(&v.to_le_bytes())?),
            _ => Err(SerdeError::Schema),
        }
    }
}

impl<S: Sink> ser::Serializer for &mut PackedWireElemSer<'_, '_, S> {
    type Ok = ();
    type Error = SerdeError;
    type SerializeSeq = ser::Impossible<(), SerdeError>;
    type SerializeTuple = ser::Impossible<(), SerdeError>;
    type SerializeTupleStruct = ser::Impossible<(), SerdeError>;
    type SerializeTupleVariant = ser::Impossible<(), SerdeError>;
    type SerializeMap = ser::Impossible<(), SerdeError>;
    type SerializeStruct = ser::Impossible<(), SerdeError>;
    type SerializeStructVariant = ser::Impossible<(), SerdeError>;

    fn serialize_bool(self, v: bool) -> Result<(), SerdeError> {
        if self.stride != 1 {
            return Err(SerdeError::Schema);
        }
        Ok(self.enc.raw(&[v as u8])?)
    }
    fn serialize_i8(self, v: i8) -> Result<(), SerdeError> {
        self.write_signed(v as i64)
    }
    fn serialize_i16(self, v: i16) -> Result<(), SerdeError> {
        self.write_signed(v as i64)
    }
    fn serialize_i32(self, v: i32) -> Result<(), SerdeError> {
        self.write_signed(v as i64)
    }
    fn serialize_i64(self, v: i64) -> Result<(), SerdeError> {
        self.write_signed(v)
    }
    fn serialize_u8(self, v: u8) -> Result<(), SerdeError> {
        self.write_unsigned(v as u64)
    }
    fn serialize_u16(self, v: u16) -> Result<(), SerdeError> {
        self.write_unsigned(v as u64)
    }
    fn serialize_u32(self, v: u32) -> Result<(), SerdeError> {
        self.write_unsigned(v as u64)
    }
    fn serialize_u64(self, v: u64) -> Result<(), SerdeError> {
        self.write_unsigned(v)
    }
    fn serialize_f32(self, v: f32) -> Result<(), SerdeError> {
        if self.ftype != FieldType::F32 || self.stride != 4 {
            return Err(SerdeError::Schema);
        }
        Ok(self.enc.raw(&v.to_le_bytes())?)
    }
    fn serialize_f64(self, v: f64) -> Result<(), SerdeError> {
        if self.ftype != FieldType::F64 || self.stride != 8 {
            return Err(SerdeError::Schema);
        }
        Ok(self.enc.raw(&v.to_le_bytes())?)
    }
    fn collect_str<T: ?Sized + fmt::Display>(self, _value: &T) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_char(self, _v: char) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_str(self, _v: &str) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_none(self) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), SerdeError> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        variant: &'static str,
    ) -> Result<(), SerdeError> {
        let num = if let Some((s, ctx)) = self.schema
            && let Some(ed) = ctx.resolve_enum(s)?
        {
            resolve_schema_enum_variant(ed, variant)? as i64
        } else {
            variant_index as i64
        };
        self.write_signed(num)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        v: &T,
    ) -> Result<(), SerdeError> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _n: &'static str,
        _vi: u32,
        _v: &'static str,
        _val: &T,
    ) -> Result<(), SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_tuple(self, _len: usize) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_tuple_struct(
        self,
        _n: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_tuple_variant(
        self,
        _n: &'static str,
        _vi: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_struct(
        self,
        _n: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
    fn serialize_struct_variant(
        self,
        _n: &'static str,
        _vi: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), SerdeError>, SerdeError> {
        Err(SerdeError::Schema)
    }
}

impl<S: Sink> SerializeSeq for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerdeError> {
        if let WireCompoundKind::SchemaPacked {
            ftype,
            stride,
            written,
            saved_mode,
            ..
        } = &mut self.kind
        {
            let schema = match *saved_mode {
                WireSerMode::Schema { schema, ctx } => {
                    ctx.child_elem(schema)?.map(|c| (schema, c))
                }
                _ => None,
            };
            let mut elem = PackedWireElemSer {
                ftype: *ftype,
                stride: *stride,
                enc: self.ser.enc,
                schema,
            };
            value.serialize(&mut elem)?;
            *written += 1;
            return Ok(());
        }
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}

impl<S: Sink> SerializeTuple for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerdeError> {
        SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}

impl<S: Sink> SerializeTupleStruct for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerdeError> {
        SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}

impl<S: Sink> SerializeTupleVariant for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerdeError> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}

impl<S: Sink> SerializeMap for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), SerdeError> {
        let prev = self.ser.mode;
        self.ser.mode = WireSerMode::Map;
        let res = key.serialize(&mut *self.ser);
        self.ser.mode = prev;
        res
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerdeError> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}

impl<S: Sink> SerializeStruct for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), SerdeError> {
        match &mut self.kind {
            WireCompoundKind::Standard { .. } => {
                self.ser.enc.bytes(key.as_bytes())?;
                value.serialize(&mut *self.ser)
            }
            WireCompoundKind::AutoTagged { next_tag, .. } => {
                let tag = *next_tag;
                *next_tag += 1;
                self.ser.enc.u64(tag)?;
                value.serialize(&mut *self.ser)
            }
            WireCompoundKind::SchemaTagged { schema, td, .. } => {
                let fd = td
                    .field_by_name_or_json(key.as_bytes())?
                    .ok_or(SerdeError::Schema)?;
                self.ser.enc.u64(fd.tag()? as u64)?;
                let prev = self.ser.mode;
                self.ser.mode = WireSerMode::Schema {
                    schema: *schema,
                    ctx: SchemaViewCtx::Field(fd),
                };
                let res = value.serialize(&mut *self.ser);
                self.ser.mode = prev;
                res
            }
            WireCompoundKind::SchemaTuple {
                schema,
                td,
                next_tag,
                ..
            } => {
                let fd = td
                    .field_by_name_or_json(key.as_bytes())?
                    .ok_or(SerdeError::Schema)?;
                let tag = fd.tag()?;
                if tag < *next_tag {
                    return Err(SerdeError::Unsupported);
                }
                while *next_tag < tag {
                    self.ser.enc.none()?;
                    *next_tag += 1;
                }
                let prev = self.ser.mode;
                self.ser.mode = WireSerMode::Schema {
                    schema: *schema,
                    ctx: SchemaViewCtx::Field(fd),
                };
                let res = value.serialize(&mut *self.ser);
                self.ser.mode = prev;
                res?;
                *next_tag = tag + 1;
                Ok(())
            }
            WireCompoundKind::SchemaPacked { .. } => Err(SerdeError::Schema),
        }
    }

    fn skip_field(&mut self, _key: &'static str) -> Result<(), SerdeError> {
        if let WireCompoundKind::AutoTagged { next_tag, .. } = &mut self.kind {
            *next_tag += 1;
        }
        Ok(())
    }

    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}

impl<S: Sink> SerializeStructVariant for WireCompound<'_, '_, '_, S> {
    type Ok = ();
    type Error = SerdeError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), SerdeError> {
        self.ser.enc.bytes(key.as_bytes())?;
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<(), SerdeError> {
        self.finish()
    }
}
