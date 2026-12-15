//! 2-way RFC 8949 CBOR <-> Part 2 `fval::flat` converter backed by `minicbor`.
//!
//! Supports both untyped CBOR <-> `flat` and schema-driven CBOR <-> `flat` (preserving
//! `major 3` text vs. `major 2` bytes, `major 7` bool/null/f32/f64, `TAGGED` <-> int-keyed
//! `major 5` maps, `PACKED` <-> `major 2` raw LE byte strings, and `FieldMeta.cbor_tag`).

use std::collections::BTreeMap;

use fval::flat::{Builder, Flat, Kind, StagedSlot, Val, VecStorage};
use fval::schema::{FieldDef, FieldFlags, FieldType, Schema, TypeKind};
use minicbor::data::{Tag, Type};
use minicbor::{Decoder, Encoder};

use crate::{ConvertError, FlatBudgetCell, Result, get_type, packed_stride};

fn map_cbor_err(e: impl std::fmt::Display) -> ConvertError {
    ConvertError::Cbor(e.to_string())
}

/// Convert arbitrary RFC 8949 CBOR bytes into a Part 2 `Flat` buffer (untyped).
pub fn from_cbor(cbor: &[u8]) -> Result<Vec<u8>> {
    let mut d = Decoder::new(cbor);
    let mut b = Builder::new_vec();
    read_untyped(&mut d, &mut b, 0)?;
    if d.position() != cbor.len() {
        return Err(ConvertError::Cbor("trailing CBOR bytes".into()));
    }
    Ok(b.finish_vec()?)
}

/// Convert a Part 2 `Val` into RFC 8949 CBOR bytes (untyped).
pub fn to_cbor(val: Val<'_>) -> Result<Vec<u8>> {
    let budget = FlatBudgetCell::for_val(val);
    let mut out = Vec::new();
    let mut enc = Encoder::new(&mut out);
    write_untyped_cbor(val, &mut enc, 0, &budget)?;
    Ok(out)
}

/// Convert RFC 8949 CBOR bytes into a Part 2 `Flat` buffer using `schema` and `type_idx`.
pub fn from_cbor_with_schema(schema: &Schema, type_idx: u32, cbor: &[u8]) -> Result<Vec<u8>> {
    let mut d = Decoder::new(cbor);
    let mut b = Builder::new_vec();
    read_schema_msg(&mut d, cbor, schema, type_idx, &mut b, 0)?;
    if d.position() != cbor.len() {
        return Err(ConvertError::Cbor("trailing CBOR bytes".into()));
    }
    Ok(b.finish_vec()?)
}

/// Convert a Part 2 `Flat` buffer into RFC 8949 CBOR bytes using `schema` and `type_idx`.
pub fn to_cbor_with_schema(schema: &Schema, type_idx: u32, flat_bytes: &[u8]) -> Result<Vec<u8>> {
    let flat = Flat::from_bytes(flat_bytes)?;
    flat.validate_all()?;
    let budget = FlatBudgetCell::for_val(flat.root());
    let mut out = Vec::new();
    let mut enc = Encoder::new(&mut out);
    write_schema_cbor_msg(schema, type_idx, flat.root(), &mut enc, 0, &budget)?;
    Ok(out)
}

fn read_bytes_or_text(d: &mut Decoder<'_>, is_text: bool) -> Result<Vec<u8>> {
    let ty = d.datatype().map_err(map_cbor_err)?;
    match (is_text, ty) {
        (false, Type::Bytes) => Ok(d.bytes().map_err(map_cbor_err)?.to_vec()),
        (false, Type::BytesIndef) => {
            let mut out = Vec::new();
            for chunk in d.bytes_iter().map_err(map_cbor_err)? {
                out.extend_from_slice(chunk.map_err(map_cbor_err)?);
            }
            Ok(out)
        }
        (true, Type::String) => Ok(d.str().map_err(map_cbor_err)?.as_bytes().to_vec()),
        (true, Type::StringIndef) => {
            let mut out = Vec::new();
            for chunk in d.str_iter().map_err(map_cbor_err)? {
                out.extend_from_slice(chunk.map_err(map_cbor_err)?.as_bytes());
            }
            Ok(out)
        }
        _ => Err(ConvertError::Cbor(format!("unexpected CBOR string/bytes type {ty:?}"))),
    }
}

fn read_untyped(
    d: &mut Decoder<'_>,
    b: &mut Builder<VecStorage, Vec<StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    let ty = d.datatype().map_err(map_cbor_err)?;
    match ty {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
            Ok(b.u64(d.u64().map_err(map_cbor_err)?)?)
        }
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
            let v = d.i64().map_err(map_cbor_err)?;
            Ok(b.i64(v)?)
        }
        Type::Bool => Ok(b.bool(d.bool().map_err(map_cbor_err)?)?),
        Type::Null => {
            d.null().map_err(map_cbor_err)?;
            Ok(b.none()?)
        }
        Type::Undefined => {
            d.undefined().map_err(map_cbor_err)?;
            Ok(b.none()?)
        }
        Type::F16 | Type::F32 => Ok(b.f32(d.f32().map_err(map_cbor_err)?)?),
        Type::F64 => Ok(b.f64(d.f64().map_err(map_cbor_err)?)?),
        Type::Bytes | Type::BytesIndef => {
            let raw = read_bytes_or_text(d, false)?;
            Ok(b.bytes(&raw)?)
        }
        Type::String | Type::StringIndef => {
            let raw = read_bytes_or_text(d, true)?;
            Ok(b.bytes(&raw)?)
        }
        Type::Array | Type::ArrayIndef => {
            let len_opt = d.array().map_err(map_cbor_err)?;
            b.begin_list()?;
            if let Some(n) = len_opt {
                for _ in 0..n {
                    read_untyped(d, b, depth + 1)?;
                }
            } else {
                while d.datatype().map_err(map_cbor_err)? != Type::Break {
                    read_untyped(d, b, depth + 1)?;
                }
                d.skip().map_err(map_cbor_err)?;
            }
            Ok(b.end()?)
        }
        Type::Map | Type::MapIndef => {
            let len_opt = d.map().map_err(map_cbor_err)?;
            b.begin_map()?;
            if let Some(n) = len_opt {
                for _ in 0..n {
                    read_untyped(d, b, depth + 1)?;
                    read_untyped(d, b, depth + 1)?;
                }
            } else {
                while d.datatype().map_err(map_cbor_err)? != Type::Break {
                    read_untyped(d, b, depth + 1)?;
                    read_untyped(d, b, depth + 1)?;
                }
                d.skip().map_err(map_cbor_err)?;
            }
            Ok(b.end()?)
        }
        Type::Tag => {
            let tag = d.tag().map_err(map_cbor_err)?;
            if tag.as_u64() == 258 {
                let len_opt = d.array().map_err(map_cbor_err)?;
                b.begin_set()?;
                if let Some(n) = len_opt {
                    for _ in 0..n {
                        read_untyped(d, b, depth + 1)?;
                    }
                } else {
                    while d.datatype().map_err(map_cbor_err)? != Type::Break {
                        read_untyped(d, b, depth + 1)?;
                    }
                    d.skip().map_err(map_cbor_err)?;
                }
                return Ok(b.end()?);
            }
            read_untyped(d, b, depth + 1)
        }
        other => Err(ConvertError::Cbor(format!("unsupported CBOR type {other:?}"))),
    }
}

fn read_schema_msg(
    d: &mut Decoder<'_>,
    full: &[u8],
    schema: &Schema,
    type_idx: u32,
    b: &mut Builder<VecStorage, Vec<StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    let td = get_type(schema, type_idx)?;
    if td.kind == TypeKind::Enum {
        return read_untyped(d, b, depth);
    }
    let ty = d.datatype().map_err(map_cbor_err)?;
    if matches!(ty, Type::Array | Type::ArrayIndef) {
        let len_opt = d.array().map_err(map_cbor_err)?;
        let mut raw_items: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
        let mut idx = 1u32;
        if let Some(n) = len_opt {
            for _ in 0..n {
                let s = d.position();
                d.skip().map_err(map_cbor_err)?;
                raw_items.insert(idx, (s, d.position()));
                idx += 1;
            }
        } else {
            while d.datatype().map_err(map_cbor_err)? != Type::Break {
                let s = d.position();
                d.skip().map_err(map_cbor_err)?;
                raw_items.insert(idx, (s, d.position()));
                idx += 1;
            }
            d.skip().map_err(map_cbor_err)?;
        }
        return emit_msg_from_spans(full, schema, td, &raw_items, b, depth);
    }
    if !matches!(ty, Type::Map | Type::MapIndef) {
        return Err(ConvertError::Cbor(format!(
            "expected CBOR map or array for {}, got {ty:?}",
            td.name
        )));
    }
    let len_opt = d.map().map_err(map_cbor_err)?;
    let mut by_tag: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    let mut parse_pair = |dec: &mut Decoder<'_>| -> Result<()> {
        let kty = dec.datatype().map_err(map_cbor_err)?;
        let tag = match kty {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                u32::try_from(dec.u64().map_err(map_cbor_err)?).ok()
            }
            Type::String | Type::StringIndef => {
                let name = read_bytes_or_text(dec, true)?;
                td.fields
                    .iter()
                    .find(|f| f.name.as_bytes() == name.as_slice())
                    .map(|f| f.tag)
            }
            _ => {
                dec.skip().map_err(map_cbor_err)?;
                dec.skip().map_err(map_cbor_err)?;
                return Ok(());
            }
        };
        let v_start = dec.position();
        dec.skip().map_err(map_cbor_err)?;
        if let Some(t) = tag {
            by_tag.insert(t, (v_start, dec.position()));
        }
        Ok(())
    };
    if let Some(n) = len_opt {
        for _ in 0..n {
            parse_pair(d)?;
        }
    } else {
        while d.datatype().map_err(map_cbor_err)? != Type::Break {
            parse_pair(d)?;
        }
        d.skip().map_err(map_cbor_err)?;
    }
    emit_msg_from_spans(full, schema, td, &by_tag, b, depth)
}

fn emit_msg_from_spans(
    full: &[u8],
    schema: &Schema,
    td: &fval::schema::TypeDef,
    by_tag: &BTreeMap<u32, (usize, usize)>,
    b: &mut Builder<VecStorage, Vec<StagedSlot>>,
    depth: usize,
) -> Result<()> {
    let mut present: BTreeMap<u32, (&FieldDef, (usize, usize))> = BTreeMap::new();
    for f in &td.fields {
        if let Some(&span) = by_tag.get(&f.tag) {
            if span.1 == span.0 + 1 && matches!(full[span.0], 0xF6 | 0xF7) {
                continue;
            }
            present.insert(f.tag, (f, span));
        }
    }
    match td.kind {
        TypeKind::Tagged => {
            b.begin_tagged()?;
            for (tag, (f, span)) in present {
                b.u64(tag as u64)?;
                let sub_slice = &full[span.0..span.1];
                let mut sub = Decoder::new(sub_slice);
                read_schema_field(&mut sub, sub_slice, schema, f, b, depth + 1)?;
            }
            Ok(b.end()?)
        }
        TypeKind::Tuple => {
            b.begin_list()?;
            if let Some(&max_tag) = present.keys().next_back() {
                for tag in 1..=max_tag {
                    if let Some((f, span)) = present.get(&tag) {
                        let sub_slice = &full[span.0..span.1];
                        let mut sub = Decoder::new(sub_slice);
                        read_schema_field(&mut sub, sub_slice, schema, f, b, depth + 1)?;
                    } else {
                        b.none()?;
                    }
                }
            }
            Ok(b.end()?)
        }
        TypeKind::Enum => unreachable!(),
    }
}

fn read_schema_field(
    d: &mut Decoder<'_>,
    full: &[u8],
    schema: &Schema,
    f: &FieldDef,
    b: &mut Builder<VecStorage, Vec<StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if d.datatype().map_err(map_cbor_err)? == Type::Tag {
        let _ = d.tag().map_err(map_cbor_err)?;
    }
    let ty = d.datatype().map_err(map_cbor_err)?;
    if f.flags.has(FieldFlags::PACKED) && matches!(ty, Type::Bytes | Type::BytesIndef) {
        let raw = read_bytes_or_text(d, false)?;
        let stride = packed_stride(f.ftype, f.flags)?;
        if !raw.len().is_multiple_of(stride as usize) {
            return Err(ConvertError::Cbor(
                "packed byte length not a multiple of stride".into(),
            ));
        }
        let count = u32::try_from(raw.len() / stride as usize)
            .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
        return Ok(b.vec(stride, count, &raw)?);
    }
    if f.flags.has(FieldFlags::MAP) {
        let key_ft = f
            .flags
            .map_key_ftype()?
            .ok_or_else(|| ConvertError::Schema("MAP flag missing key_ftype".into()))?;
        let kf = FieldDef {
            tag: 1,
            name: String::new(),
            ftype: key_ft,
            flags: if f.flags.has(FieldFlags::KEY_BIT64) {
                FieldFlags::NONE.with(FieldFlags::BIT64)
            } else {
                FieldFlags::NONE
            },
            target: None,
            defval: None,
            meta: None,
        };
        let len_opt = d.map().map_err(map_cbor_err)?;
        b.begin_map()?;
        if let Some(n) = len_opt {
            for _ in 0..n {
                read_schema_scalar(d, full, schema, &kf, b, depth + 1)?;
                read_schema_scalar(d, full, schema, f, b, depth + 1)?;
            }
        } else {
            while d.datatype().map_err(map_cbor_err)? != Type::Break {
                read_schema_scalar(d, full, schema, &kf, b, depth + 1)?;
                read_schema_scalar(d, full, schema, f, b, depth + 1)?;
            }
            d.skip().map_err(map_cbor_err)?;
        }
        return Ok(b.end()?);
    }
    if f.flags.has(FieldFlags::REPEATED) || f.flags.has(FieldFlags::SET) {
        let len_opt = d.array().map_err(map_cbor_err)?;
        if f.flags.has(FieldFlags::SET) {
            b.begin_set()?;
        } else {
            b.begin_list()?;
        }
        if let Some(n) = len_opt {
            for _ in 0..n {
                read_schema_scalar(d, full, schema, f, b, depth + 1)?;
            }
        } else {
            while d.datatype().map_err(map_cbor_err)? != Type::Break {
                read_schema_scalar(d, full, schema, f, b, depth + 1)?;
            }
            d.skip().map_err(map_cbor_err)?;
        }
        return Ok(b.end()?);
    }
    read_schema_scalar(d, full, schema, f, b, depth)
}

fn read_schema_scalar(
    d: &mut Decoder<'_>,
    full: &[u8],
    schema: &Schema,
    f: &FieldDef,
    b: &mut Builder<VecStorage, Vec<StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    let bit64 = f.flags.has(FieldFlags::BIT64);
    let ty = d.datatype().map_err(map_cbor_err)?;
    match f.ftype {
        FieldType::Bool => match ty {
            Type::Bool => Ok(b.bool(d.bool().map_err(map_cbor_err)?)?),
            _ => Err(ConvertError::Cbor(format!(
                "expected CBOR bool for {}, got {ty:?}",
                f.name
            ))),
        },
        FieldType::Int | FieldType::Sint | FieldType::Sfixed32 | FieldType::Sfixed64 | FieldType::Enum => {
            let v = match ty {
                Type::U8 | Type::U16 | Type::U32 | Type::U64 => i64::try_from(d.u64().map_err(map_cbor_err)?)
                    .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
                Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
                    d.i64().map_err(map_cbor_err)?
                }
                _ => {
                    return Err(ConvertError::Cbor(format!(
                        "expected CBOR integer for {}, got {ty:?}",
                        f.name
                    )));
                }
            };
            if !bit64 && f.ftype != FieldType::Sfixed64 && i32::try_from(v).is_err() {
                return Err(ConvertError::Fval(fval::Error::Bounds));
            }
            Ok(b.i64(v)?)
        }
        FieldType::Uint | FieldType::Fixed32 | FieldType::Fixed64 => {
            let v = match ty {
                Type::U8 | Type::U16 | Type::U32 | Type::U64 => d.u64().map_err(map_cbor_err)?,
                _ => {
                    return Err(ConvertError::Cbor(format!(
                        "expected CBOR uint for {}, got {ty:?}",
                        f.name
                    )));
                }
            };
            if !bit64 && f.ftype != FieldType::Fixed64 && u32::try_from(v).is_err() {
                return Err(ConvertError::Fval(fval::Error::Bounds));
            }
            Ok(b.u64(v)?)
        }
        FieldType::F32 => match ty {
            Type::F16 | Type::F32 => Ok(b.f32(d.f32().map_err(map_cbor_err)?)?),
            Type::F64 => Ok(b.f32(d.f64().map_err(map_cbor_err)? as f32)?),
            _ => Err(ConvertError::Cbor(format!(
                "expected CBOR float for {}, got {ty:?}",
                f.name
            ))),
        },
        FieldType::F64 => match ty {
            Type::F16 | Type::F32 => Ok(b.f64(d.f32().map_err(map_cbor_err)? as f64)?),
            Type::F64 => Ok(b.f64(d.f64().map_err(map_cbor_err)?)?),
            _ => Err(ConvertError::Cbor(format!(
                "expected CBOR double for {}, got {ty:?}",
                f.name
            ))),
        },
        FieldType::String => {
            let raw = read_bytes_or_text(d, true)?;
            Ok(b.bytes(&raw)?)
        }
        FieldType::Bytes => {
            let raw = read_bytes_or_text(d, false)?;
            Ok(b.bytes(&raw)?)
        }
        FieldType::Tagged => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("field {} missing target", f.name)))?;
            read_schema_msg(d, full, schema, target, b, depth)
        }
        FieldType::Any => read_untyped(d, b, depth),
    }
}

fn write_untyped_cbor(
    val: Val<'_>,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<()> {
    budget.charge_node(depth)?;
    match val.kind()? {
        Kind::Uint => {
            enc.u64(val.as_u64()?).map_err(map_cbor_err)?;
        }
        Kind::Neg => {
            enc.i64(val.as_i64()?).map_err(map_cbor_err)?;
        }
        Kind::Bool => {
            enc.bool(val.as_bool()?).map_err(map_cbor_err)?;
        }
        Kind::F32 => {
            enc.f32(val.as_f32()?).map_err(map_cbor_err)?;
        }
        Kind::F64 => {
            enc.f64(val.as_f64()?).map_err(map_cbor_err)?;
        }
        Kind::Bytes => {
            let b = val.as_bytes()?;
            budget.charge_bytes(b.len())?;
            enc.bytes(b).map_err(map_cbor_err)?;
        }
        Kind::None => {
            enc.null().map_err(map_cbor_err)?;
        }
        Kind::List => {
            let n = val.len()?;
            enc.array(n as u64).map_err(map_cbor_err)?;
            for i in 0..n {
                write_untyped_cbor(val.at(i)?, enc, depth + 1, budget)?;
            }
        }
        Kind::Set => {
            let n = val.len()?;
            enc.tag(Tag::new(258)).map_err(map_cbor_err)?;
            enc.array(n as u64).map_err(map_cbor_err)?;
            for i in 0..n {
                write_untyped_cbor(val.at(i)?, enc, depth + 1, budget)?;
            }
        }
        Kind::Map | Kind::Tagged => {
            let n = val.len()?;
            enc.map(n as u64).map_err(map_cbor_err)?;
            for i in 0..n {
                let (k, v) = val.pair_at(i)?;
                write_untyped_cbor(k, enc, depth + 1, budget)?;
                write_untyped_cbor(v, enc, depth + 1, budget)?;
            }
        }
        Kind::Vec => {
            let (_stride, _count, raw) = val.as_vec()?;
            budget.charge_bytes(raw.len())?;
            enc.bytes(raw).map_err(map_cbor_err)?;
        }
        Kind::ExtRef => return Err(ConvertError::Fval(fval::Error::Unsupported)),
    }
    Ok(())
}

fn write_schema_cbor_msg(
    schema: &Schema,
    type_idx: u32,
    val: Val<'_>,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<()> {
    budget.charge_node(depth)?;
    let td = get_type(schema, type_idx)?;
    if td.kind == TypeKind::Enum {
        enc.i64(val.as_i64()?).map_err(map_cbor_err)?;
        return Ok(());
    }
    let mut present = Vec::new();
    for f in &td.fields {
        if let Some(fv) = val.tag(f.tag)? {
            present.push((f, fv));
        }
    }
    enc.map(present.len() as u64).map_err(map_cbor_err)?;
    for (f, fv) in present {
        enc.u32(f.tag).map_err(map_cbor_err)?;
        write_schema_cbor_field(schema, f, fv, enc, depth + 1, budget)?;
    }
    Ok(())
}

fn write_schema_cbor_field(
    schema: &Schema,
    f: &FieldDef,
    val: Val<'_>,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    if let Some(tag) = f.meta.as_ref().and_then(|m| m.cbor_tag) {
        enc.tag(Tag::new(tag as u64)).map_err(map_cbor_err)?;
    }
    if f.flags.has(FieldFlags::MAP) {
        budget.charge_node(depth)?;
        let key_ft = f
            .flags
            .map_key_ftype()?
            .ok_or_else(|| ConvertError::Schema("MAP flag missing key_ftype".into()))?;
        let kf = FieldDef {
            tag: 1,
            name: String::new(),
            ftype: key_ft,
            flags: if f.flags.has(FieldFlags::KEY_BIT64) {
                FieldFlags::NONE.with(FieldFlags::BIT64)
            } else {
                FieldFlags::NONE
            },
            target: None,
            defval: None,
            meta: None,
        };
        let n = val.len()?;
        enc.map(n as u64).map_err(map_cbor_err)?;
        for i in 0..n {
            let (k, v) = val.pair_at(i)?;
            write_schema_cbor_scalar(schema, &kf, k, enc, depth + 1, budget)?;
            write_schema_cbor_scalar(schema, f, v, enc, depth + 1, budget)?;
        }
        return Ok(());
    }
    if f.flags.has(FieldFlags::PACKED) && val.kind()? == Kind::Vec {
        budget.charge_node(depth)?;
        let (_stride, _count, raw) = val.as_vec()?;
        budget.charge_bytes(raw.len())?;
        enc.bytes(raw).map_err(map_cbor_err)?;
        return Ok(());
    }
    if f.flags.has(FieldFlags::SET) {
        budget.charge_node(depth)?;
        let n = val.len()?;
        enc.tag(Tag::new(258)).map_err(map_cbor_err)?;
        enc.array(n as u64).map_err(map_cbor_err)?;
        for i in 0..n {
            write_schema_cbor_scalar(schema, f, val.at(i)?, enc, depth + 1, budget)?;
        }
        return Ok(());
    }
    if f.flags.has(FieldFlags::REPEATED) || f.flags.has(FieldFlags::PACKED) {
        budget.charge_node(depth)?;
        let n = val.len()?;
        enc.array(n as u64).map_err(map_cbor_err)?;
        for i in 0..n {
            write_schema_cbor_scalar(schema, f, val.at(i)?, enc, depth + 1, budget)?;
        }
        return Ok(());
    }
    write_schema_cbor_scalar(schema, f, val, enc, depth, budget)
}

fn write_schema_cbor_scalar(
    schema: &Schema,
    f: &FieldDef,
    val: Val<'_>,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<()> {
    match f.ftype {
        FieldType::Bool => {
            budget.charge_node(depth)?;
            let b = match val.kind()? {
                Kind::Bool => val.as_bool()?,
                _ => val.as_u64()? != 0,
            };
            enc.bool(b).map_err(map_cbor_err)?;
        }
        FieldType::Int
        | FieldType::Sint
        | FieldType::Sfixed32
        | FieldType::Sfixed64
        | FieldType::Enum => {
            budget.charge_node(depth)?;
            enc.i64(val.as_i64()?).map_err(map_cbor_err)?;
        }
        FieldType::Uint | FieldType::Fixed32 | FieldType::Fixed64 => {
            budget.charge_node(depth)?;
            enc.u64(val.as_u64()?).map_err(map_cbor_err)?;
        }
        FieldType::F32 => {
            budget.charge_node(depth)?;
            enc.f32(val.as_f32()?).map_err(map_cbor_err)?;
        }
        FieldType::F64 => {
            budget.charge_node(depth)?;
            enc.f64(val.as_f64()?).map_err(map_cbor_err)?;
        }
        FieldType::String => {
            budget.charge_node(depth)?;
            let b = val.as_bytes()?;
            budget.charge_bytes(b.len())?;
            let s = std::str::from_utf8(b).map_err(|_| ConvertError::Utf8)?;
            enc.str(s).map_err(map_cbor_err)?;
        }
        FieldType::Bytes => {
            budget.charge_node(depth)?;
            let b = val.as_bytes()?;
            budget.charge_bytes(b.len())?;
            enc.bytes(b).map_err(map_cbor_err)?;
        }
        FieldType::Tagged => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("field {} missing target", f.name)))?;
            write_schema_cbor_msg(schema, target, val, enc, depth, budget)?;
        }
        FieldType::Any => write_untyped_cbor(val, enc, depth, budget)?,
    }
    Ok(())
}
