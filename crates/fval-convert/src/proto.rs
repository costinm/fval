//! Schema-driven 2-way Protobuf binary wire <-> Part 2 `fval::flat` converter (zero external deps).
//!
//! Supports all Protobuf wire types (`0` varint/zigzag, `1` 64-bit fixed/double,
//! `2` len-delimited string/bytes/message/packed/map-entry, `5` 32-bit fixed/float)
//! and respects `TypeDef.kind` (`TYPE_TAGGED` vs. `TYPE_TUPLE`) and `PACKED` (`VEC`).

use std::collections::BTreeMap;

use fval::flat::{Builder, Flat, Kind, Val};
use fval::schema::{FieldDef, FieldFlags, FieldType, Schema, TypeKind};

use crate::{ConvertError, Result, get_type, packed_stride};

const WT_VARINT: u32 = 0;
const WT_FIXED64: u32 = 1;
const WT_LEN: u32 = 2;
const WT_FIXED32: u32 = 5;

/// Convert Protobuf binary wire bytes into a Part 2 `Flat` buffer using `schema` and `type_idx`.
pub fn from_proto(schema: &Schema, type_idx: u32, proto_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut b = Builder::new_vec();
    decode_proto_msg(schema, type_idx, proto_bytes, &mut b, 0)?;
    Ok(b.finish_vec()?)
}

/// Convert a Part 2 `Flat` buffer into Protobuf binary wire bytes using `schema` and `type_idx`.
pub fn to_proto(schema: &Schema, type_idx: u32, flat_bytes: &[u8]) -> Result<Vec<u8>> {
    let flat = Flat::from_bytes(flat_bytes)?;
    let mut out = Vec::new();
    encode_proto_msg(schema, type_idx, flat.root(), &mut out, 0)?;
    Ok(out)
}

#[inline]
fn put_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

#[inline]
fn get_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *data
            .get(*pos)
            .ok_or_else(|| ConvertError::Proto("truncated varint".into()))?;
        *pos += 1;
        out |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
    Err(ConvertError::Proto("varint overflow".into()))
}

#[inline]
fn zigzag_enc(v: i64, bit64: bool) -> u64 {
    if bit64 {
        ((v << 1) ^ (v >> 63)) as u64
    } else {
        let v32 = v as i32;
        (((v32 << 1) ^ (v32 >> 31)) as u32) as u64
    }
}

#[inline]
fn zigzag_dec(v: u64, bit64: bool) -> i64 {
    if bit64 {
        ((v >> 1) as i64) ^ -((v & 1) as i64)
    } else {
        let v32 = v as u32;
        (((v32 >> 1) as i32) ^ -((v32 & 1) as i32)) as i64
    }
}

#[inline]
fn wire_type_for(ftype: FieldType) -> u32 {
    match ftype {
        FieldType::Bool
        | FieldType::Int
        | FieldType::Sint
        | FieldType::Uint
        | FieldType::Enum => WT_VARINT,
        FieldType::Fixed64 | FieldType::Sfixed64 | FieldType::F64 => WT_FIXED64,
        FieldType::Fixed32 | FieldType::Sfixed32 | FieldType::F32 => WT_FIXED32,
        FieldType::String | FieldType::Bytes | FieldType::Tagged | FieldType::Any => WT_LEN,
    }
}

#[derive(Clone, Copy)]
enum RawField<'a> {
    Varint(u64),
    Fixed32([u8; 4]),
    Fixed64([u8; 8]),
    Len(&'a [u8]),
}

fn parse_raw_fields<'a>(data: &'a [u8]) -> Result<BTreeMap<u32, Vec<RawField<'a>>>> {
    let mut map: BTreeMap<u32, Vec<RawField<'a>>> = BTreeMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let key = get_varint(data, &mut pos)?;
        let tag = u32::try_from(key >> 3)
            .map_err(|_| ConvertError::Proto("field number overflow".into()))?;
        if tag == 0 {
            return Err(ConvertError::Proto("field number 0".into()));
        }
        let wt = (key & 7) as u32;
        let val = match wt {
            WT_VARINT => RawField::Varint(get_varint(data, &mut pos)?),
            WT_FIXED64 => {
                let s = data
                    .get(pos..pos + 8)
                    .ok_or_else(|| ConvertError::Proto("truncated fixed64".into()))?;
                pos += 8;
                RawField::Fixed64(s.try_into().unwrap())
            }
            WT_LEN => {
                let len = usize::try_from(get_varint(data, &mut pos)?)
                    .map_err(|_| ConvertError::Proto("length overflow".into()))?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| ConvertError::Proto("length overflow".into()))?;
                let s = data
                    .get(pos..end)
                    .ok_or_else(|| ConvertError::Proto("truncated len-delimited".into()))?;
                pos = end;
                RawField::Len(s)
            }
            WT_FIXED32 => {
                let s = data
                    .get(pos..pos + 4)
                    .ok_or_else(|| ConvertError::Proto("truncated fixed32".into()))?;
                pos += 4;
                RawField::Fixed32(s.try_into().unwrap())
            }
            _ => return Err(ConvertError::Proto(format!("unsupported wire type {wt}"))),
        };
        map.entry(tag).or_default().push(val);
    }
    Ok(map)
}

fn decode_proto_msg(
    schema: &Schema,
    type_idx: u32,
    data: &[u8],
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    let td = get_type(schema, type_idx)?;
    let raw_map = parse_raw_fields(data)?;

    let mut present: BTreeMap<u32, (&FieldDef, &[RawField<'_>])> = BTreeMap::new();
    for f in &td.fields {
        if let Some(items) = raw_map.get(&f.tag) {
            present.insert(f.tag, (f, items.as_slice()));
        }
    }

    match td.kind {
        TypeKind::Tagged => {
            b.begin_tagged()?;
            for (tag, (f, items)) in present {
                b.u64(tag as u64)?;
                decode_proto_field(schema, f, items, b, depth)?;
            }
            Ok(b.end()?)
        }
        TypeKind::Tuple => {
            b.begin_list()?;
            if let Some(&max_tag) = present.keys().next_back() {
                for tag in 1..=max_tag {
                    if let Some((f, items)) = present.get(&tag) {
                        decode_proto_field(schema, f, items, b, depth)?;
                    } else {
                        b.none()?;
                    }
                }
            }
            Ok(b.end()?)
        }
        TypeKind::Enum => Err(ConvertError::Schema("enum cannot be root proto message".into())),
    }
}

fn decode_proto_field(
    schema: &Schema,
    f: &FieldDef,
    items: &[RawField<'_>],
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if f.flags.has(FieldFlags::MAP) {
        let key_ft = f
            .flags
            .map_key_ftype()?
            .ok_or_else(|| ConvertError::Schema("MAP flag missing key_ftype".into()))?;
        b.begin_map()?;
        for item in items {
            let RawField::Len(entry_bytes) = *item else {
                return Err(ConvertError::Proto("map entry must be len-delimited".into()));
            };
            let entry = parse_raw_fields(entry_bytes)?;
            let kf = FieldDef {
                tag: 1,
                name: String::new(),
                ftype: key_ft,
                flags: FieldFlags::NONE,
                target: None,
                defval: None,
                meta: None,
            };
            if let Some(kvals) = entry.get(&1) {
                decode_proto_scalar(schema, &kf, *kvals.last().unwrap(), b, depth + 1)?;
            } else {
                push_default_scalar(key_ft, b)?;
            }
            if let Some(vvals) = entry.get(&2) {
                decode_proto_scalar(schema, f, *vvals.last().unwrap(), b, depth + 1)?;
            } else {
                push_default_scalar(f.ftype, b)?;
            }
        }
        return Ok(b.end()?);
    }

    if f.flags.has(FieldFlags::PACKED) {
        let stride = packed_stride(f.ftype, f.flags)?;
        let mut raw = Vec::new();
        for item in items {
            match *item {
                RawField::Len(buf) => unpack_proto_packed(f, stride, buf, &mut raw)?,
                other => push_packed_raw_item(f, stride, other, &mut raw)?,
            }
        }
        let count = u32::try_from(raw.len() / stride as usize)
            .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
        return Ok(b.vec(stride, count, &raw)?);
    }

    if f.flags.has(FieldFlags::SET) || f.flags.has(FieldFlags::REPEATED) {
        if f.flags.has(FieldFlags::SET) {
            b.begin_set()?;
        } else {
            b.begin_list()?;
        }
        for item in items {
            // Also accept packed repeated scalar payloads on decode (proto3 standard).
            if let RawField::Len(buf) = *item
                && wire_type_for(f.ftype) != WT_LEN
            {
                decode_packed_into_list(f, buf, b)?;
            } else {
                decode_proto_scalar(schema, f, *item, b, depth + 1)?;
            }
        }
        return Ok(b.end()?);
    }

    // Singular field: Protobuf last-wins semantics.
    decode_proto_scalar(schema, f, *items.last().unwrap(), b, depth + 1)
}

fn push_default_scalar(
    ft: FieldType,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
) -> Result<()> {
    match ft {
        FieldType::Bool => Ok(b.bool(false)?),
        FieldType::String | FieldType::Bytes => Ok(b.bytes(&[])?),
        FieldType::F32 => Ok(b.f32(0.0)?),
        FieldType::F64 => Ok(b.f64(0.0)?),
        _ => Ok(b.u64(0)?),
    }
}

fn decode_packed_into_list(
    f: &FieldDef,
    buf: &[u8],
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
) -> Result<()> {
    let mut pos = 0usize;
    let bit64 = f.flags.has(FieldFlags::BIT64);
    while pos < buf.len() {
        match f.ftype {
            FieldType::Bool => b.bool(get_varint(buf, &mut pos)? != 0)?,
            FieldType::Int | FieldType::Enum => b.i64(get_varint(buf, &mut pos)? as i64)?,
            FieldType::Sint => b.i64(zigzag_dec(get_varint(buf, &mut pos)?, bit64))?,
            FieldType::Uint => b.u64(get_varint(buf, &mut pos)?)?,
            FieldType::Fixed32 => {
                let s = buf.get(pos..pos + 4).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 4;
                b.u64(u32::from_le_bytes(s.try_into().unwrap()) as u64)?;
            }
            FieldType::Sfixed32 => {
                let s = buf.get(pos..pos + 4).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 4;
                b.i64(i32::from_le_bytes(s.try_into().unwrap()) as i64)?;
            }
            FieldType::F32 => {
                let s = buf.get(pos..pos + 4).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 4;
                b.f32(f32::from_le_bytes(s.try_into().unwrap()))?;
            }
            FieldType::Fixed64 => {
                let s = buf.get(pos..pos + 8).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 8;
                b.u64(u64::from_le_bytes(s.try_into().unwrap()))?;
            }
            FieldType::Sfixed64 => {
                let s = buf.get(pos..pos + 8).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 8;
                b.i64(i64::from_le_bytes(s.try_into().unwrap()))?;
            }
            FieldType::F64 => {
                let s = buf.get(pos..pos + 8).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 8;
                b.f64(f64::from_le_bytes(s.try_into().unwrap()))?;
            }
            _ => return Err(ConvertError::Proto("non-scalar packed field".into())),
        }
    }
    Ok(())
}

fn unpack_proto_packed(f: &FieldDef, stride: u32, buf: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut pos = 0usize;
    let bit64 = f.flags.has(FieldFlags::BIT64);
    while pos < buf.len() {
        match (f.ftype, stride) {
            (FieldType::Bool, 1) => out.push(u8::from(get_varint(buf, &mut pos)? != 0)),
            (FieldType::Int | FieldType::Enum, 4) => {
                let v = get_varint(buf, &mut pos)? as i32;
                out.extend_from_slice(&v.to_le_bytes());
            }
            (FieldType::Int, 8) => {
                let v = get_varint(buf, &mut pos)? as i64;
                out.extend_from_slice(&v.to_le_bytes());
            }
            (FieldType::Sint, 4) => {
                let v = zigzag_dec(get_varint(buf, &mut pos)?, false) as i32;
                out.extend_from_slice(&v.to_le_bytes());
            }
            (FieldType::Sint, 8) => {
                let v = zigzag_dec(get_varint(buf, &mut pos)?, true);
                out.extend_from_slice(&v.to_le_bytes());
            }
            (FieldType::Uint, 4) => {
                let v = get_varint(buf, &mut pos)? as u32;
                out.extend_from_slice(&v.to_le_bytes());
            }
            (FieldType::Uint, 8) => {
                let v = get_varint(buf, &mut pos)?;
                out.extend_from_slice(&v.to_le_bytes());
            }
            (FieldType::Fixed32 | FieldType::Sfixed32 | FieldType::F32, 4) => {
                let s = buf.get(pos..pos + 4).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 4;
                out.extend_from_slice(s);
            }
            (FieldType::Fixed64 | FieldType::Sfixed64 | FieldType::F64, 8) => {
                let s = buf.get(pos..pos + 8).ok_or_else(|| ConvertError::Proto("trunc".into()))?;
                pos += 8;
                out.extend_from_slice(s);
            }
            _ => {
                let _ = bit64;
                return Err(ConvertError::Schema("invalid packed field".into()));
            }
        }
    }
    Ok(())
}

fn push_packed_raw_item(
    f: &FieldDef,
    stride: u32,
    raw: RawField<'_>,
    out: &mut Vec<u8>,
) -> Result<()> {
    match (f.ftype, stride, raw) {
        (FieldType::Bool, 1, RawField::Varint(v)) => out.push(u8::from(v != 0)),
        (FieldType::Int | FieldType::Enum, 4, RawField::Varint(v)) => {
            out.extend_from_slice(&(v as i32).to_le_bytes());
        }
        (FieldType::Int, 8, RawField::Varint(v)) => {
            out.extend_from_slice(&(v as i64).to_le_bytes());
        }
        (FieldType::Sint, 4, RawField::Varint(v)) => {
            out.extend_from_slice(&(zigzag_dec(v, false) as i32).to_le_bytes());
        }
        (FieldType::Sint, 8, RawField::Varint(v)) => {
            out.extend_from_slice(&zigzag_dec(v, true).to_le_bytes());
        }
        (FieldType::Uint, 4, RawField::Varint(v)) => {
            out.extend_from_slice(&(v as u32).to_le_bytes());
        }
        (FieldType::Uint, 8, RawField::Varint(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (FieldType::Fixed32 | FieldType::Sfixed32 | FieldType::F32, 4, RawField::Fixed32(b)) => {
            out.extend_from_slice(&b);
        }
        (FieldType::Fixed64 | FieldType::Sfixed64 | FieldType::F64, 8, RawField::Fixed64(b)) => {
            out.extend_from_slice(&b);
        }
        _ => return Err(ConvertError::Proto("wire type mismatch in packed field".into())),
    }
    Ok(())
}

fn decode_proto_scalar(
    schema: &Schema,
    f: &FieldDef,
    raw: RawField<'_>,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    depth: usize,
) -> Result<()> {
    let bit64 = f.flags.has(FieldFlags::BIT64);
    match (f.ftype, raw) {
        (FieldType::Bool, RawField::Varint(v)) => Ok(b.bool(v != 0)?),
        (FieldType::Int | FieldType::Enum, RawField::Varint(v)) => Ok(b.i64(v as i64)?),
        (FieldType::Sint, RawField::Varint(v)) => Ok(b.i64(zigzag_dec(v, bit64))?),
        (FieldType::Uint, RawField::Varint(v)) => Ok(b.u64(v)?),
        (FieldType::Fixed32, RawField::Fixed32(arr)) => Ok(b.u64(u32::from_le_bytes(arr) as u64)?),
        (FieldType::Sfixed32, RawField::Fixed32(arr)) => Ok(b.i64(i32::from_le_bytes(arr) as i64)?),
        (FieldType::Fixed64, RawField::Fixed64(arr)) => Ok(b.u64(u64::from_le_bytes(arr))?),
        (FieldType::Sfixed64, RawField::Fixed64(arr)) => Ok(b.i64(i64::from_le_bytes(arr))?),
        (FieldType::F32, RawField::Fixed32(arr)) => Ok(b.f32(f32::from_le_bytes(arr))?),
        (FieldType::F64, RawField::Fixed64(arr)) => Ok(b.f64(f64::from_le_bytes(arr))?),
        (FieldType::String, RawField::Len(s)) => {
            let _ = std::str::from_utf8(s).map_err(|_| ConvertError::Utf8)?;
            Ok(b.bytes(s)?)
        }
        (FieldType::Bytes | FieldType::Any, RawField::Len(s)) => Ok(b.bytes(s)?),
        (FieldType::Tagged, RawField::Len(s)) => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("field {} missing target", f.name)))?;
            decode_proto_msg(schema, target, s, b, depth)
        }
        _ => Err(ConvertError::Proto(format!(
            "wire type mismatch for field {} ({:?})",
            f.name, f.ftype
        ))),
    }
}

fn encode_proto_msg(
    schema: &Schema,
    type_idx: u32,
    val: Val<'_>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    let td = get_type(schema, type_idx)?;
    for f in &td.fields {
        if let Some(fv) = val.tag(f.tag)? {
            encode_proto_field(schema, f, fv, out, depth)?;
        }
    }
    Ok(())
}

fn encode_proto_field(
    schema: &Schema,
    f: &FieldDef,
    val: Val<'_>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<()> {
    if f.flags.has(FieldFlags::MAP) {
        let key_ft = f
            .flags
            .map_key_ftype()?
            .ok_or_else(|| ConvertError::Schema("MAP flag missing key_ftype".into()))?;
        let kf = FieldDef {
            tag: 1,
            name: String::new(),
            ftype: key_ft,
            flags: FieldFlags::NONE,
            target: None,
            defval: None,
            meta: None,
        };
        let vf = FieldDef {
            tag: 2,
            name: f.name.clone(),
            ftype: f.ftype,
            flags: FieldFlags(f.flags.0 & !(FieldFlags::MAP | FieldFlags::KEY_FTYPE_MASK)),
            target: f.target,
            defval: None,
            meta: None,
        };
        for i in 0..val.len()? {
            let (k, v) = val.pair_at(i)?;
            let mut entry = Vec::new();
            encode_proto_scalar(schema, &kf, k, &mut entry, depth + 1)?;
            encode_proto_scalar(schema, &vf, v, &mut entry, depth + 1)?;
            put_varint(((f.tag as u64) << 3) | WT_LEN as u64, out);
            put_varint(entry.len() as u64, out);
            out.extend_from_slice(&entry);
        }
        return Ok(());
    }

    if f.flags.has(FieldFlags::PACKED) && val.kind()? == Kind::Vec {
        let (stride, count, raw) = val.as_vec()?;
        if count == 0 {
            return Ok(());
        }
        let mut packed = Vec::new();
        for i in 0..count as usize {
            let off = i * stride as usize;
            let elem = &raw[off..off + stride as usize];
            encode_packed_elem_proto(f, stride, elem, &mut packed)?;
        }
        put_varint(((f.tag as u64) << 3) | WT_LEN as u64, out);
        put_varint(packed.len() as u64, out);
        out.extend_from_slice(&packed);
        return Ok(());
    }

    if f.flags.has(FieldFlags::REPEATED) || f.flags.has(FieldFlags::SET) || f.flags.has(FieldFlags::PACKED) {
        for i in 0..val.len()? {
            encode_proto_scalar(schema, f, val.at(i)?, out, depth + 1)?;
        }
        return Ok(());
    }

    encode_proto_scalar(schema, f, val, out, depth + 1)
}

fn encode_packed_elem_proto(
    f: &FieldDef,
    stride: u32,
    elem: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    match (f.ftype, stride) {
        (FieldType::Bool, 1) => put_varint(u64::from(elem[0] != 0), out),
        (FieldType::Int | FieldType::Enum, 4) => {
            let v = i32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]) as i64;
            put_varint(v as u64, out);
        }
        (FieldType::Int, 8) => {
            put_varint(i64::from_le_bytes(elem.try_into().unwrap()) as u64, out);
        }
        (FieldType::Sint, 4) => {
            let v = i32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]) as i64;
            put_varint(zigzag_enc(v, false), out);
        }
        (FieldType::Sint, 8) => {
            let v = i64::from_le_bytes(elem.try_into().unwrap());
            put_varint(zigzag_enc(v, true), out);
        }
        (FieldType::Uint, 4) => {
            put_varint(u32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]) as u64, out);
        }
        (FieldType::Uint, 8) => {
            put_varint(u64::from_le_bytes(elem.try_into().unwrap()), out);
        }
        (FieldType::Fixed32 | FieldType::Sfixed32 | FieldType::F32, 4)
        | (FieldType::Fixed64 | FieldType::Sfixed64 | FieldType::F64, 8) => {
            out.extend_from_slice(elem);
        }
        _ => return Err(ConvertError::Schema("invalid packed proto element".into())),
    }
    Ok(())
}

fn encode_proto_scalar(
    schema: &Schema,
    f: &FieldDef,
    val: Val<'_>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<()> {
    let bit64 = f.flags.has(FieldFlags::BIT64);
    let wt = wire_type_for(f.ftype);
    put_varint(((f.tag as u64) << 3) | wt as u64, out);
    match f.ftype {
        FieldType::Bool => {
            let b = match val.kind()? {
                Kind::Bool => val.as_bool()?,
                _ => val.as_u64()? != 0,
            };
            put_varint(u64::from(b), out);
        }
        FieldType::Int | FieldType::Enum => put_varint(val.as_i64()? as u64, out),
        FieldType::Sint => put_varint(zigzag_enc(val.as_i64()?, bit64), out),
        FieldType::Uint => put_varint(val.as_u64()?, out),
        FieldType::Fixed32 => {
            let v = u32::try_from(val.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        FieldType::Sfixed32 => {
            let v = i32::try_from(val.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        FieldType::Fixed64 => out.extend_from_slice(&val.as_u64()?.to_le_bytes()),
        FieldType::Sfixed64 => out.extend_from_slice(&val.as_i64()?.to_le_bytes()),
        FieldType::F32 => out.extend_from_slice(&val.as_f32()?.to_le_bytes()),
        FieldType::F64 => out.extend_from_slice(&val.as_f64()?.to_le_bytes()),
        FieldType::String | FieldType::Bytes => {
            let b = val.as_bytes()?;
            put_varint(b.len() as u64, out);
            out.extend_from_slice(b);
        }
        FieldType::Tagged => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("field {} missing target", f.name)))?;
            let mut sub = Vec::new();
            encode_proto_msg(schema, target, val, &mut sub, depth)?;
            put_varint(sub.len() as u64, out);
            out.extend_from_slice(&sub);
        }
        FieldType::Any => {
            let mut enc = fval::wire::Encoder::to_vec();
            val.to_wire(&mut enc)?;
            let raw = enc.finish_vec();
            put_varint(raw.len() as u64, out);
            out.extend_from_slice(&raw);
        }
    }
    Ok(())
}
