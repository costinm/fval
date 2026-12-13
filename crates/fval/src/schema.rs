//! Minimal binary schema descriptors (matching `wire-framed.md §3` `proto3` definition).
//!
//! Self-encoded in `fval` (`wire` / `flat`) itself, requiring no second parser.
//! `no_std` callers inspect schemas zero-copy via [`SchemaView`] / [`TypeDefView`] / [`FieldDefView`]
//! over [`crate::flat::Val`]; `alloc` callers can also build/decode owned [`Schema`] trees.

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

use crate::flat::{Flat, Val};
#[cfg(feature = "alloc")]
use crate::wire::{Encoder, Sink};
use crate::{Error, MAX_TAG, Result};

/// Distinguished wire container kind for a [`TypeDef`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeKind {
    /// Sparse `TAGGED` struct (`0xF4` / `ckind 3`), strictly ascending tags `1..2^29-1`.
    Tagged = 0,
    /// Dense `TAGGED` tuple (`0xF1` / `ckind 0`), position `idx` = `tag - 1`.
    Tuple = 1,
    /// Enumerated integer values with symbolic names.
    Enum = 2,
}

impl TypeKind {
    pub fn from_u64(v: u64) -> Result<Self> {
        match v {
            0 => Ok(Self::Tagged),
            1 => Ok(Self::Tuple),
            2 => Ok(Self::Enum),
            _ => Err(Error::Invalid),
        }
    }
}

/// Scalar / reference field type (`FieldDef.ftype`, `0..=14`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    Bool = 0,
    Int = 1,
    Sint = 2,
    Uint = 3,
    Fixed32 = 4,
    Sfixed32 = 5,
    Fixed64 = 6,
    Sfixed64 = 7,
    F32 = 8,
    F64 = 9,
    String = 10,
    Bytes = 11,
    Tagged = 12,
    Enum = 13,
    Any = 14,
}

impl FieldType {
    pub fn from_u64(v: u64) -> Result<Self> {
        match v {
            0 => Ok(Self::Bool),
            1 => Ok(Self::Int),
            2 => Ok(Self::Sint),
            3 => Ok(Self::Uint),
            4 => Ok(Self::Fixed32),
            5 => Ok(Self::Sfixed32),
            6 => Ok(Self::Fixed64),
            7 => Ok(Self::Sfixed64),
            8 => Ok(Self::F32),
            9 => Ok(Self::F64),
            10 => Ok(Self::String),
            11 => Ok(Self::Bytes),
            12 => Ok(Self::Tagged),
            13 => Ok(Self::Enum),
            14 => Ok(Self::Any),
            _ => Err(Error::Invalid),
        }
    }
}

/// Bitmask flags for [`FieldDef`] (`FieldDef.flags`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FieldFlags(pub u32);

impl FieldFlags {
    pub const NONE: Self = Self(0);
    pub const REPEATED: u32 = 0x0001;
    pub const PACKED: u32 = 0x0002;
    pub const SET: u32 = 0x0004;
    pub const MAP: u32 = 0x0008;
    pub const REQUIRED: u32 = 0x0010;
    pub const BIT64: u32 = 0x0020;
    pub const JSON_NUM_ENUM: u32 = 0x0040;
    pub const KEY_FTYPE_SHIFT: u32 = 8;
    pub const KEY_FTYPE_MASK: u32 = 0x0F00;
    pub const KEY_BIT64: u32 = 0x1000;

    #[inline]
    pub const fn has(self, bit: u32) -> bool {
        (self.0 & bit) != 0
    }

    #[inline]
    pub const fn with(self, bit: u32) -> Self {
        Self(self.0 | bit)
    }

    #[inline]
    pub const fn with_map_key(self, key_ftype: FieldType) -> Self {
        Self(
            (self.0 & !Self::KEY_FTYPE_MASK)
                | Self::MAP
                | (((key_ftype as u32) << Self::KEY_FTYPE_SHIFT) & Self::KEY_FTYPE_MASK),
        )
    }

    #[inline]
    pub fn map_key_ftype(self) -> Result<Option<FieldType>> {
        if !self.has(Self::MAP) {
            return Ok(None);
        }
        let raw = ((self.0 & Self::KEY_FTYPE_MASK) >> Self::KEY_FTYPE_SHIFT) as u64;
        FieldType::from_u64(raw).map(Some)
    }
}

// ============================================================================
// Zero-copy no_std views over a Part 2 `Val<'a>` encoded Schema
// ============================================================================

/// Zero-copy view of a `Schema` encoded in Part 2 (`TAGGED` or dense `LIST`).
#[derive(Clone, Copy, Debug)]
pub struct SchemaView<'a>(Val<'a>);

impl<'a> SchemaView<'a> {
    pub const fn new(val: Val<'a>) -> Self {
        Self(val)
    }

    /// Construct a zero-copy schema view directly from a validated/parsed [`Flat`] handle.
    #[inline]
    pub fn from_flat(flat: Flat<'a>) -> Self {
        Self(flat.root())
    }

    /// Validate a flat FVal4 schema buffer (e.g., an mmapped file or untrusted blob) and
    /// return a zero-copy [`SchemaView`] without heap allocation.
    pub fn from_bytes_validated(bytes: &'a [u8]) -> Result<Self> {
        Ok(Self::from_flat(Flat::from_bytes_validated(bytes)?))
    }

    /// Return the underlying [`Val`] representing the root `Schema` container.
    #[inline]
    pub const fn as_val(&self) -> Val<'a> {
        self.0
    }

    pub fn type_count(&self) -> Result<usize> {
        match self.0.tag(1)? {
            Some(list) => list.len(),
            None => Ok(0),
        }
    }

    pub fn type_at(&self, idx: usize) -> Result<TypeDefView<'a>> {
        let list = self.0.tag(1)?.ok_or(Error::Bounds)?;
        Ok(TypeDefView(list.at(idx)?))
    }

    /// Look up a type definition by UTF-8 name, returning `(type_index, view)`.
    pub fn type_by_name(&self, name: &[u8]) -> Result<Option<(u32, TypeDefView<'a>)>> {
        let n = self.type_count()?;
        for i in 0..n {
            let td = self.type_at(i)?;
            if td.name()? == name {
                let idx = u32::try_from(i).map_err(|_| Error::Bounds)?;
                return Ok(Some((idx, td)));
            }
        }
        Ok(None)
    }

    pub fn root_type(&self) -> Result<Option<u32>> {
        match self.0.tag(2)? {
            Some(v) => Ok(Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?)),
            None => Ok(None),
        }
    }

    pub fn version(&self) -> Result<Option<u32>> {
        match self.0.tag(3)? {
            Some(v) => Ok(Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?)),
            None => Ok(None),
        }
    }
}

/// Zero-copy view of a `TypeDef` encoded in Part 2.
#[derive(Clone, Copy, Debug)]
pub struct TypeDefView<'a>(Val<'a>);

impl<'a> TypeDefView<'a> {
    pub fn name(&self) -> Result<&'a [u8]> {
        match self.0.tag(1)? {
            Some(v) => v.as_bytes(),
            None => Ok(&[]),
        }
    }

    pub fn name_str(&self) -> Result<&'a str> {
        core::str::from_utf8(self.name()?).map_err(|_| Error::Invalid)
    }

    pub fn kind(&self) -> Result<TypeKind> {
        match self.0.tag(2)? {
            Some(v) => TypeKind::from_u64(v.as_u64()?),
            None => Ok(TypeKind::Tagged),
        }
    }

    pub fn field_count(&self) -> Result<usize> {
        match self.0.tag(3)? {
            Some(list) => list.len(),
            None => Ok(0),
        }
    }

    pub fn field_at(&self, idx: usize) -> Result<FieldDefView<'a>> {
        let list = self.0.tag(3)?.ok_or(Error::Bounds)?;
        Ok(FieldDefView(list.at(idx)?))
    }

    /// Look up a field by UTF-8 name (for CEL / scripting / JSON key resolution).
    pub fn field_by_name(&self, name: &[u8]) -> Result<Option<FieldDefView<'a>>> {
        let n = self.field_count()?;
        for i in 0..n {
            let f = self.field_at(i)?;
            if f.name()? == name {
                return Ok(Some(f));
            }
        }
        Ok(None)
    }

    /// Look up a field matching either its canonical `name` or `FieldMeta.json_name`.
    pub fn field_by_name_or_json(&self, name: &[u8]) -> Result<Option<FieldDefView<'a>>> {
        let n = self.field_count()?;
        for i in 0..n {
            let f = self.field_at(i)?;
            if f.name()? == name {
                return Ok(Some(f));
            }
            if let Some(meta) = f.meta()?
                && meta.json_name()? == Some(name)
            {
                return Ok(Some(f));
            }
        }
        Ok(None)
    }

    /// Look up a field by 1-based tag (`1..=MAX_TAG`).
    pub fn field_by_tag(&self, tag: u32) -> Result<Option<FieldDefView<'a>>> {
        let n = self.field_count()?;
        for i in 0..n {
            let f = self.field_at(i)?;
            if f.tag()? == tag {
                return Ok(Some(f));
            }
        }
        Ok(None)
    }

    /// Number of declared enum values on an `Enum` type definition (tag 4 `LIST`).
    pub fn enum_value_count(&self) -> Result<usize> {
        match self.0.tag(4)? {
            Some(list) => list.len(),
            None => Ok(0),
        }
    }

    /// Zero-copy view of the enum value descriptor at `idx`.
    pub fn enum_value_at(&self, idx: usize) -> Result<EnumValView<'a>> {
        let list = self.0.tag(4)?.ok_or(Error::Bounds)?;
        Ok(EnumValView(list.at(idx)?))
    }

    /// Look up an enum value descriptor by numeric discriminant.
    pub fn enum_value_by_number(&self, number: i32) -> Result<Option<EnumValView<'a>>> {
        let n = self.enum_value_count()?;
        for i in 0..n {
            let ev = self.enum_value_at(i)?;
            if ev.number()? == number {
                return Ok(Some(ev));
            }
        }
        Ok(None)
    }

    /// Look up an enum value descriptor by symbolic name.
    pub fn enum_value_by_name(&self, name: &[u8]) -> Result<Option<EnumValView<'a>>> {
        let n = self.enum_value_count()?;
        for i in 0..n {
            let ev = self.enum_value_at(i)?;
            if ev.name()? == name {
                return Ok(Some(ev));
            }
        }
        Ok(None)
    }

    /// Number of `oneof` groups declared on this type (tag 5 `LIST`).
    pub fn oneof_count(&self) -> Result<usize> {
        match self.0.tag(5)? {
            Some(list) => list.len(),
            None => Ok(0),
        }
    }

    /// Borrow the `oneof` group name at `idx` without allocating.
    pub fn oneof_at(&self, idx: usize) -> Result<&'a [u8]> {
        let list = self.0.tag(5)?.ok_or(Error::Bounds)?;
        list.at(idx)?.as_bytes()
    }
}

/// Zero-copy view of an `EnumVal` encoded in Part 2.
#[derive(Clone, Copy, Debug)]
pub struct EnumValView<'a>(Val<'a>);

impl<'a> EnumValView<'a> {
    pub fn number(&self) -> Result<i32> {
        match self.0.tag(1)? {
            Some(v) => i32::try_from(v.as_i64()?).map_err(|_| Error::Bounds),
            None => Ok(0),
        }
    }

    pub fn name(&self) -> Result<&'a [u8]> {
        match self.0.tag(2)? {
            Some(v) => v.as_bytes(),
            None => Ok(&[]),
        }
    }

    pub fn name_str(&self) -> Result<&'a str> {
        core::str::from_utf8(self.name()?).map_err(|_| Error::Invalid)
    }
}

/// Zero-copy view of a `FieldDef` encoded in Part 2.
#[derive(Clone, Copy, Debug)]
pub struct FieldDefView<'a>(Val<'a>);

impl<'a> FieldDefView<'a> {
    pub fn tag(&self) -> Result<u32> {
        let raw = self.0.tag(1)?.ok_or(Error::Invalid)?.as_u64()?;
        let t = u32::try_from(raw).map_err(|_| Error::TagOrder)?;
        if t == 0 || t > MAX_TAG {
            return Err(Error::TagOrder);
        }
        Ok(t)
    }

    pub fn name(&self) -> Result<&'a [u8]> {
        match self.0.tag(2)? {
            Some(v) => v.as_bytes(),
            None => Ok(&[]),
        }
    }

    pub fn name_str(&self) -> Result<&'a str> {
        core::str::from_utf8(self.name()?).map_err(|_| Error::Invalid)
    }

    pub fn ftype(&self) -> Result<FieldType> {
        match self.0.tag(3)? {
            Some(v) => FieldType::from_u64(v.as_u64()?),
            None => Ok(FieldType::Bool),
        }
    }

    pub fn flags(&self) -> Result<FieldFlags> {
        match self.0.tag(4)? {
            Some(v) => Ok(FieldFlags(
                u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?,
            )),
            None => Ok(FieldFlags::NONE),
        }
    }

    pub fn target(&self) -> Result<Option<u32>> {
        match self.0.tag(5)? {
            Some(v) => Ok(Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?)),
            None => Ok(None),
        }
    }

    pub fn defval(&self) -> Result<Option<&'a [u8]>> {
        match self.0.tag(6)? {
            Some(v) => Ok(Some(v.as_bytes()?)),
            None => Ok(None),
        }
    }

    /// Optional extended metadata view (`FieldMeta`, tag 7).
    pub fn meta(&self) -> Result<Option<FieldMetaView<'a>>> {
        match self.0.tag(7)? {
            Some(v) => Ok(Some(FieldMetaView(v))),
            None => Ok(None),
        }
    }
}

/// Zero-copy view of [`FieldMeta`] encoded in Part 2.
#[derive(Clone, Copy, Debug)]
pub struct FieldMetaView<'a>(Val<'a>);

impl<'a> FieldMetaView<'a> {
    pub fn json_name(&self) -> Result<Option<&'a [u8]>> {
        match self.0.tag(1)? {
            Some(v) => Ok(Some(v.as_bytes()?)),
            None => Ok(None),
        }
    }

    pub fn json_name_str(&self) -> Result<Option<&'a str>> {
        match self.json_name()? {
            Some(b) => Ok(Some(core::str::from_utf8(b).map_err(|_| Error::Invalid)?)),
            None => Ok(None),
        }
    }

    pub fn cbor_tag(&self) -> Result<Option<u32>> {
        match self.0.tag(2)? {
            Some(v) => Ok(Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?)),
            None => Ok(None),
        }
    }

    pub fn oneof_idx(&self) -> Result<Option<u32>> {
        match self.0.tag(3)? {
            Some(v) => Ok(Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?)),
            None => Ok(None),
        }
    }
}

// ============================================================================
// Owned schema types + self-encoding (under `alloc`)
// ============================================================================

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Schema {
    pub types: Vec<TypeDef>,
    pub root_type: Option<u32>,
    pub version: Option<u32>,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeDef {
    pub name: String,
    pub kind: TypeKind,
    pub fields: Vec<FieldDef>,
    pub values: Vec<EnumVal>,
    pub oneofs: Vec<String>,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumVal {
    pub number: i32,
    pub name: String,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub tag: u32,
    pub name: String,
    pub ftype: FieldType,
    pub flags: FieldFlags,
    pub target: Option<u32>,
    pub defval: Option<Vec<u8>>,
    pub meta: Option<FieldMeta>,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldMeta {
    pub json_name: Option<String>,
    pub cbor_tag: Option<u32>,
    pub oneof_idx: Option<u32>,
}

#[cfg(feature = "alloc")]
struct DecodeBudget {
    rem_items: usize,
    rem_bytes: usize,
}

#[cfg(feature = "alloc")]
impl DecodeBudget {
    #[inline]
    fn charge_item(&mut self) -> Result<()> {
        self.rem_items = self.rem_items.checked_sub(1).ok_or(Error::ItemLimit)?;
        Ok(())
    }

    #[inline]
    fn charge_bytes(&mut self, len: usize) -> Result<()> {
        self.rem_bytes = self
            .rem_bytes
            .checked_sub(len.saturating_add(1))
            .ok_or(Error::Bounds)?;
        Ok(())
    }

    fn decode_str(&mut self, v: Val<'_>) -> Result<String> {
        let b = v.as_bytes()?;
        self.charge_bytes(b.len())?;
        Ok(core::str::from_utf8(b).map_err(|_| Error::Invalid)?.into())
    }
}

#[cfg(feature = "alloc")]
impl Schema {
    /// Encode this `Schema` as a canonical Part 1 `TAGGED` message.
    pub fn encode_wire<S: Sink>(&self, enc: &mut Encoder<S>) -> Result<()> {
        enc.tagged(|t| {
            if !self.types.is_empty() {
                t.field(1, |e| {
                    e.list(|e| {
                        for td in &self.types {
                            td.encode_wire(e)?;
                        }
                        Ok(())
                    })
                })?;
            }
            if let Some(root) = self.root_type {
                t.field_u64(2, root as u64)?;
            }
            if let Some(ver) = self.version {
                t.field_u64(3, ver as u64)?;
            }
            Ok(())
        })
    }

    /// Encode this `Schema` directly into a compact aligned Part 2 (`FVal4`) buffer.
    pub fn encode_flat(&self) -> Result<Vec<u8>> {
        let mut enc = Encoder::to_vec();
        self.encode_wire(&mut enc)?;
        crate::flat::from_wire_value(&enc.finish_vec())
    }

    /// Decode an owned `Schema` from a Part 2 `Val` (`TAGGED` or dense `LIST`).
    pub fn decode_flat(val: Val<'_>) -> Result<Self> {
        let mut budget = DecodeBudget {
            rem_items: crate::DEFAULT_MAX_ITEMS,
            rem_bytes: val.flat_data_len().saturating_mul(4).saturating_add(4096),
        };
        budget.charge_item()?;
        let mut types = Vec::new();
        if let Some(list) = val.tag(1)? {
            let n = list.len()?;
            for i in 0..n {
                types.push(TypeDef::decode_flat_budgeted(list.at(i)?, &mut budget)?);
            }
        }
        let root_type = match val.tag(2)? {
            Some(v) => Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?),
            None => None,
        };
        let version = match val.tag(3)? {
            Some(v) => Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?),
            None => None,
        };
        Ok(Self {
            types,
            root_type,
            version,
        })
    }
}

#[cfg(feature = "alloc")]
impl TypeDef {
    pub fn encode_wire<S: Sink>(&self, enc: &mut Encoder<S>) -> Result<()> {
        enc.tagged(|t| {
            if !self.name.is_empty() {
                t.field_bytes(1, self.name.as_bytes())?;
            }
            if self.kind != TypeKind::Tagged {
                t.field_u64(2, self.kind as u64)?;
            }
            if !self.fields.is_empty() {
                t.field(3, |e| {
                    e.list(|e| {
                        for f in &self.fields {
                            f.encode_wire(e)?;
                        }
                        Ok(())
                    })
                })?;
            }
            if !self.values.is_empty() {
                t.field(4, |e| {
                    e.list(|e| {
                        for v in &self.values {
                            e.tagged(|et| {
                                et.field_i64(1, v.number as i64)?;
                                et.field_bytes(2, v.name.as_bytes())
                            })?;
                        }
                        Ok(())
                    })
                })?;
            }
            if !self.oneofs.is_empty() {
                t.field(5, |e| {
                    e.list(|e| {
                        for o in &self.oneofs {
                            e.bytes(o.as_bytes())?;
                        }
                        Ok(())
                    })
                })?;
            }
            Ok(())
        })
    }

    pub fn decode_flat(val: Val<'_>) -> Result<Self> {
        let mut budget = DecodeBudget {
            rem_items: crate::DEFAULT_MAX_ITEMS,
            rem_bytes: val.flat_data_len().saturating_mul(4).saturating_add(4096),
        };
        Self::decode_flat_budgeted(val, &mut budget)
    }

    fn decode_flat_budgeted(val: Val<'_>, budget: &mut DecodeBudget) -> Result<Self> {
        budget.charge_item()?;
        let name = match val.tag(1)? {
            Some(v) => budget.decode_str(v)?,
            None => String::new(),
        };
        let kind = match val.tag(2)? {
            Some(v) => TypeKind::from_u64(v.as_u64()?)?,
            None => TypeKind::Tagged,
        };
        let mut fields = Vec::new();
        if let Some(list) = val.tag(3)? {
            let n = list.len()?;
            for i in 0..n {
                fields.push(FieldDef::decode_flat_budgeted(list.at(i)?, budget)?);
            }
        }
        let mut values = Vec::new();
        if let Some(list) = val.tag(4)? {
            let n = list.len()?;
            for i in 0..n {
                budget.charge_item()?;
                let ev = list.at(i)?;
                let number = match ev.tag(1)? {
                    Some(v) => i32::try_from(v.as_i64()?).map_err(|_| Error::Bounds)?,
                    None => 0,
                };
                let ename = match ev.tag(2)? {
                    Some(v) => budget.decode_str(v)?,
                    None => String::new(),
                };
                values.push(EnumVal {
                    number,
                    name: ename,
                });
            }
        }
        let mut oneofs = Vec::new();
        if let Some(list) = val.tag(5)? {
            let n = list.len()?;
            for i in 0..n {
                budget.charge_item()?;
                oneofs.push(budget.decode_str(list.at(i)?)?);
            }
        }
        Ok(Self {
            name,
            kind,
            fields,
            values,
            oneofs,
        })
    }
}

#[cfg(feature = "alloc")]
impl FieldDef {
    pub fn encode_wire<S: Sink>(&self, enc: &mut Encoder<S>) -> Result<()> {
        if self.tag == 0 || self.tag > MAX_TAG {
            return Err(Error::TagOrder);
        }
        enc.tagged(|t| {
            t.field_u64(1, self.tag as u64)?;
            if !self.name.is_empty() {
                t.field_bytes(2, self.name.as_bytes())?;
            }
            if self.ftype != FieldType::Bool {
                t.field_u64(3, self.ftype as u64)?;
            }
            if self.flags.0 != 0 {
                t.field_u64(4, self.flags.0 as u64)?;
            }
            if let Some(target) = self.target {
                t.field_u64(5, target as u64)?;
            }
            if let Some(ref defval) = self.defval {
                t.field_bytes(6, defval)?;
            }
            if let Some(ref meta) = self.meta {
                t.field(7, |e| meta.encode_wire(e))?;
            }
            Ok(())
        })
    }

    pub fn decode_flat(val: Val<'_>) -> Result<Self> {
        let mut budget = DecodeBudget {
            rem_items: crate::DEFAULT_MAX_ITEMS,
            rem_bytes: val.flat_data_len().saturating_mul(4).saturating_add(4096),
        };
        Self::decode_flat_budgeted(val, &mut budget)
    }

    fn decode_flat_budgeted(val: Val<'_>, budget: &mut DecodeBudget) -> Result<Self> {
        budget.charge_item()?;
        let raw_tag = val.tag(1)?.ok_or(Error::Invalid)?.as_u64()?;
        let tag = u32::try_from(raw_tag).map_err(|_| Error::TagOrder)?;
        if tag == 0 || tag > MAX_TAG {
            return Err(Error::TagOrder);
        }
        let name = match val.tag(2)? {
            Some(v) => budget.decode_str(v)?,
            None => String::new(),
        };
        let ftype = match val.tag(3)? {
            Some(v) => FieldType::from_u64(v.as_u64()?)?,
            None => FieldType::Bool,
        };
        let flags = match val.tag(4)? {
            Some(v) => FieldFlags(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?),
            None => FieldFlags::NONE,
        };
        let target = match val.tag(5)? {
            Some(v) => Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?),
            None => None,
        };
        let defval = match val.tag(6)? {
            Some(v) => {
                let b = v.as_bytes()?;
                budget.charge_bytes(b.len())?;
                Some(b.to_vec())
            }
            None => None,
        };
        let meta = match val.tag(7)? {
            Some(v) => Some(FieldMeta::decode_flat_budgeted(v, budget)?),
            None => None,
        };
        Ok(Self {
            tag,
            name,
            ftype,
            flags,
            target,
            defval,
            meta,
        })
    }
}

#[cfg(feature = "alloc")]
impl FieldMeta {
    pub fn encode_wire<S: Sink>(&self, enc: &mut Encoder<S>) -> Result<()> {
        enc.tagged(|t| {
            if let Some(ref jn) = self.json_name {
                t.field_bytes(1, jn.as_bytes())?;
            }
            if let Some(ct) = self.cbor_tag {
                t.field_u64(2, ct as u64)?;
            }
            if let Some(oi) = self.oneof_idx {
                t.field_u64(3, oi as u64)?;
            }
            Ok(())
        })
    }

    pub fn decode_flat(val: Val<'_>) -> Result<Self> {
        let mut budget = DecodeBudget {
            rem_items: crate::DEFAULT_MAX_ITEMS,
            rem_bytes: val.flat_data_len().saturating_mul(4).saturating_add(4096),
        };
        Self::decode_flat_budgeted(val, &mut budget)
    }

    fn decode_flat_budgeted(val: Val<'_>, budget: &mut DecodeBudget) -> Result<Self> {
        budget.charge_item()?;
        let json_name = match val.tag(1)? {
            Some(v) => Some(budget.decode_str(v)?),
            None => None,
        };
        let cbor_tag = match val.tag(2)? {
            Some(v) => Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?),
            None => None,
        };
        let oneof_idx = match val.tag(3)? {
            Some(v) => Some(u32::try_from(v.as_u64()?).map_err(|_| Error::Bounds)?),
            None => None,
        };
        Ok(Self {
            json_name,
            cbor_tag,
            oneof_idx,
        })
    }
}
