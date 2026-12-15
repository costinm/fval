//! 2-way JSON (`serde_json::Value`) <-> Part 2 `fval::flat` converter (schema-driven & untyped).

use std::collections::BTreeMap;

use fval::flat::{Builder, Flat, Kind, Val};
use fval::schema::{FieldDef, FieldFlags, FieldType, Schema, TypeDef, TypeKind};
use serde_json::{Map, Number, Value};

use crate::{ConvertError, FlatBudgetCell, Result, b64_decode, b64_encode, get_type, packed_stride};

/// Convert an untyped JSON [`Value`] into a Part 2 `Flat` buffer.
pub fn from_json(value: &Value) -> Result<Vec<u8>> {
    let mut b = Builder::new_vec();
    push_untyped_json(&mut b, value, 0)?;
    Ok(b.finish_vec()?)
}

/// Convert a Part 2 `Val` into an untyped JSON [`Value`].
pub fn to_json(val: Val<'_>) -> Result<Value> {
    let budget = FlatBudgetCell::for_val(val);
    to_json_inner(val, 0, &budget)
}

fn to_json_inner(val: Val<'_>, depth: usize, budget: &FlatBudgetCell) -> Result<Value> {
    budget.charge_node(depth)?;
    match val.kind()? {
        Kind::None => Ok(Value::Null),
        Kind::Bool => Ok(Value::Bool(val.as_bool()?)),
        Kind::Uint => Ok(Value::Number(Number::from(val.as_u64()?))),
        Kind::Neg => Ok(Value::Number(Number::from(val.as_i64()?))),
        Kind::F32 => {
            let f = val.as_f32()? as f64;
            Ok(f64_to_json(f))
        }
        Kind::F64 => {
            let f = val.as_f64()?;
            Ok(f64_to_json(f))
        }
        Kind::Bytes => {
            let b = val.as_bytes()?;
            budget.charge_bytes(b.len())?;
            match std::str::from_utf8(b) {
                Ok(s) => Ok(Value::String(s.to_owned())),
                Err(_) => Ok(Value::String(format!("base64:{}", b64_encode(b)))),
            }
        }
        Kind::List | Kind::Set => {
            let n = val.len()?;
            budget.check_capacity(n)?;
            let mut arr = Vec::with_capacity(n);
            for i in 0..n {
                arr.push(to_json_inner(val.at(i)?, depth + 1, budget)?);
            }
            Ok(Value::Array(arr))
        }
        Kind::Vec => {
            let (stride, count, raw) = val.as_vec()?;
            budget.charge_bytes(raw.len().saturating_add((count as usize).saturating_mul(4)))?;
            let mut arr = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                let off = i * stride as usize;
                let elem = &raw[off..off + stride as usize];
                arr.push(match stride {
                    1 => Value::Number(Number::from(elem[0])),
                    2 => Value::Number(Number::from(u16::from_le_bytes([elem[0], elem[1]]))),
                    4 => Value::Number(Number::from(u32::from_le_bytes([
                        elem[0], elem[1], elem[2], elem[3],
                    ]))),
                    8 => Value::Number(Number::from(u64::from_le_bytes([
                        elem[0], elem[1], elem[2], elem[3], elem[4], elem[5], elem[6], elem[7],
                    ]))),
                    _ => Value::String(format!("base64:{}", b64_encode(elem))),
                });
            }
            Ok(Value::Array(arr))
        }
        Kind::Map => {
            let n = val.len()?;
            budget.check_capacity(n)?;
            let mut obj = Map::with_capacity(n);
            for i in 0..n {
                let (k, v) = val.pair_at(i)?;
                budget.charge_node(depth + 1)?;
                let key = match k.kind()? {
                    Kind::Bytes => {
                        let kb = k.as_bytes()?;
                        budget.charge_bytes(kb.len())?;
                        std::str::from_utf8(kb)
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|_| format!("base64:{}", b64_encode(kb)))
                    }
                    Kind::Uint => k.as_u64()?.to_string(),
                    Kind::Neg => k.as_i64()?.to_string(),
                    Kind::Bool => if k.as_bool()? { "true" } else { "false" }.to_owned(),
                    _ => return Err(ConvertError::Fval(fval::Error::InvalidKey)),
                };
                obj.insert(key, to_json_inner(v, depth + 1, budget)?);
            }
            Ok(Value::Object(obj))
        }
        Kind::Tagged => {
            let n = val.len()?;
            budget.check_capacity(n)?;
            let mut obj = Map::with_capacity(n);
            for i in 0..n {
                let (k, v) = val.pair_at(i)?;
                budget.charge_node(depth + 1)?;
                let tag = k.as_u64()?;
                obj.insert(format!("@{tag}"), to_json_inner(v, depth + 1, budget)?);
            }
            Ok(Value::Object(obj))
        }
        Kind::ExtRef => Err(ConvertError::Fval(fval::Error::Unsupported)),
    }
}

fn push_untyped_json(
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    value: &Value,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    match value {
        Value::Null => Ok(b.none()?),
        Value::Bool(v) => Ok(b.bool(*v)?),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(b.u64(u)?)
            } else if let Some(i) = n.as_i64() {
                Ok(b.i64(i)?)
            } else if let Some(f) = n.as_f64() {
                Ok(b.f64(f)?)
            } else {
                Err(ConvertError::Json(format!("unrepresentable number: {n}")))
            }
        }
        Value::String(s) => Ok(b.bytes(s.as_bytes())?),
        Value::Array(arr) => {
            b.begin_list()?;
            for item in arr {
                push_untyped_json(b, item, depth + 1)?;
            }
            Ok(b.end()?)
        }
        Value::Object(map) => {
            b.begin_map()?;
            for (k, v) in map {
                b.bytes(k.as_bytes())?;
                push_untyped_json(b, v, depth + 1)?;
            }
            Ok(b.end()?)
        }
    }
}

/// Convert a JSON object into a Part 2 `Flat` buffer using `schema` and `type_idx`,
/// emitting the distinguished container form (`TYPE_TAGGED` -> `TAGGED`, `TYPE_TUPLE` -> dense `LIST`).
pub fn from_json_with_schema(schema: &Schema, type_idx: u32, value: &Value) -> Result<Vec<u8>> {
    let mut b = Builder::new_vec();
    encode_message_json(schema, type_idx, value, &mut b, 0)?;
    Ok(b.finish_vec()?)
}

/// Convert a Part 2 `Flat` buffer into a JSON object using `schema` and `type_idx`.
pub fn to_json_with_schema(schema: &Schema, type_idx: u32, flat_bytes: &[u8]) -> Result<Value> {
    let flat = Flat::from_bytes(flat_bytes)?;
    flat.validate_all()?;
    let budget = FlatBudgetCell::for_val(flat.root());
    decode_message_json(schema, type_idx, flat.root(), 0, &budget)
}

fn json_field_name(f: &FieldDef) -> &str {
    f.meta
        .as_ref()
        .and_then(|m| m.json_name.as_deref())
        .unwrap_or(f.name.as_str())
}

fn encode_message_json(
    schema: &Schema,
    type_idx: u32,
    value: &Value,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    let td = get_type(schema, type_idx)?;
    if td.kind == TypeKind::Enum {
        return encode_enum_json(td, value, b);
    }
    let obj = value
        .as_object()
        .ok_or_else(|| ConvertError::Json(format!("expected JSON object for {}", td.name)))?;

    // Collect present fields keyed by ascending 1-based tag.
    let mut by_tag: BTreeMap<u32, (&FieldDef, &Value)> = BTreeMap::new();
    for f in &td.fields {
        let jname = json_field_name(f);
        let found = obj.get(jname).or_else(|| obj.get(&f.name));
        if let Some(v) = found {
            if !v.is_null() {
                by_tag.insert(f.tag, (f, v));
            }
        } else if f.flags.has(FieldFlags::REQUIRED) {
            return Err(ConvertError::Json(format!(
                "missing required field {}.{}",
                td.name, f.name
            )));
        }
    }

    match td.kind {
        TypeKind::Tagged => {
            b.begin_tagged()?;
            for (tag, (f, v)) in by_tag {
                b.u64(tag as u64)?;
                encode_field_json(schema, f, v, b, depth + 1)?;
            }
            Ok(b.end()?)
        }
        TypeKind::Tuple => {
            b.begin_list()?;
            if let Some(&max_tag) = by_tag.keys().next_back() {
                for tag in 1..=max_tag {
                    if let Some((f, v)) = by_tag.get(&tag) {
                        encode_field_json(schema, f, v, b, depth + 1)?;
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

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
enum ParsedMapKey {
    Bool(bool),
    I64(i64),
    U64(u64),
    Bytes(Vec<u8>),
}

fn encode_field_json(
    schema: &Schema,
    f: &FieldDef,
    value: &Value,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    depth: usize,
) -> Result<()> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    if f.flags.has(FieldFlags::MAP) {
        let key_ft = f
            .flags
            .map_key_ftype()?
            .ok_or_else(|| ConvertError::Schema("MAP flag missing key_ftype".into()))?;
        let key_bit64 = f.flags.has(FieldFlags::KEY_BIT64);
        let obj = value
            .as_object()
            .ok_or_else(|| ConvertError::Json(format!("expected object for map {}", f.name)))?;
        let mut dedup: Vec<(ParsedMapKey, &Value)> = Vec::with_capacity(obj.len());
        let mut key_pos: BTreeMap<ParsedMapKey, usize> = BTreeMap::new();
        for (k, v) in obj {
            let parsed = parse_map_key_str(key_ft, key_bit64, k)?;
            if let Some(&pos) = key_pos.get(&parsed) {
                dedup[pos].1 = v;
            } else {
                let pos = dedup.len();
                key_pos.insert(parsed.clone(), pos);
                dedup.push((parsed, v));
            }
        }
        b.begin_map()?;
        for (parsed, v) in dedup {
            push_parsed_map_key(&parsed, b)?;
            encode_scalar_json(schema, f, v, b, depth)?;
        }
        return Ok(b.end()?);
    }
    if f.flags.has(FieldFlags::PACKED) {
        let arr = value
            .as_array()
            .ok_or_else(|| ConvertError::Json(format!("expected array for packed {}", f.name)))?;
        let stride = packed_stride(f.ftype, f.flags)?;
        let mut raw = Vec::with_capacity(arr.len() * stride as usize);
        for item in arr {
            push_packed_elem_json(schema, f, stride, item, &mut raw)?;
        }
        let count = u32::try_from(arr.len()).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
        return Ok(b.vec(stride, count, &raw)?);
    }
    if f.flags.has(FieldFlags::SET) {
        let arr = value
            .as_array()
            .ok_or_else(|| ConvertError::Json(format!("expected array for set {}", f.name)))?;
        b.begin_set()?;
        for item in arr {
            encode_scalar_json(schema, f, item, b, depth)?;
        }
        return Ok(b.end()?);
    }
    if f.flags.has(FieldFlags::REPEATED) {
        let arr = value
            .as_array()
            .ok_or_else(|| ConvertError::Json(format!("expected array for repeated {}", f.name)))?;
        b.begin_list()?;
        for item in arr {
            encode_scalar_json(schema, f, item, b, depth)?;
        }
        return Ok(b.end()?);
    }
    encode_scalar_json(schema, f, value, b, depth)
}

fn parse_map_key_str(key_ft: FieldType, key_bit64: bool, k: &str) -> Result<ParsedMapKey> {
    match key_ft {
        FieldType::String => Ok(ParsedMapKey::Bytes(k.as_bytes().to_vec())),
        FieldType::Bytes => Ok(ParsedMapKey::Bytes(b64_decode(k)?)),
        FieldType::Int | FieldType::Sint | FieldType::Sfixed32 | FieldType::Sfixed64 => {
            let v: i64 = k
                .parse()
                .map_err(|_| ConvertError::Json(format!("invalid int map key: {k}")))?;
            if !key_bit64
                && matches!(key_ft, FieldType::Int | FieldType::Sint | FieldType::Sfixed32)
                && i32::try_from(v).is_err()
            {
                return Err(ConvertError::Fval(fval::Error::Bounds));
            }
            Ok(ParsedMapKey::I64(v))
        }
        FieldType::Uint | FieldType::Fixed32 | FieldType::Fixed64 => {
            let v: u64 = k
                .parse()
                .map_err(|_| ConvertError::Json(format!("invalid uint map key: {k}")))?;
            if !key_bit64
                && matches!(key_ft, FieldType::Uint | FieldType::Fixed32)
                && u32::try_from(v).is_err()
            {
                return Err(ConvertError::Fval(fval::Error::Bounds));
            }
            Ok(ParsedMapKey::U64(v))
        }
        FieldType::Bool => match k {
            "true" | "1" => Ok(ParsedMapKey::Bool(true)),
            "false" | "0" => Ok(ParsedMapKey::Bool(false)),
            _ => Err(ConvertError::Json(format!("invalid bool map key: {k}"))),
        },
        _ => Err(ConvertError::Schema(format!(
            "unsupported map key type {key_ft:?}"
        ))),
    }
}

fn push_parsed_map_key(
    key: &ParsedMapKey,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
) -> Result<()> {
    match key {
        ParsedMapKey::Bool(v) => Ok(b.bool(*v)?),
        ParsedMapKey::I64(v) => Ok(b.i64(*v)?),
        ParsedMapKey::U64(v) => Ok(b.u64(*v)?),
        ParsedMapKey::Bytes(v) => Ok(b.bytes(v)?),
    }
}

fn json_to_i64(v: &Value) -> Result<i64> {
    if let Some(i) = v.as_i64() {
        Ok(i)
    } else if let Some(s) = v.as_str() {
        s.parse::<i64>()
            .map_err(|_| ConvertError::Json(format!("invalid i64 string: {s}")))
    } else {
        Err(ConvertError::Json(format!("expected integer, got {v}")))
    }
}

fn json_to_u64(v: &Value) -> Result<u64> {
    if let Some(u) = v.as_u64() {
        Ok(u)
    } else if let Some(s) = v.as_str() {
        s.parse::<u64>()
            .map_err(|_| ConvertError::Json(format!("invalid u64 string: {s}")))
    } else {
        Err(ConvertError::Json(format!("expected unsigned integer, got {v}")))
    }
}

fn encode_scalar_json(
    schema: &Schema,
    f: &FieldDef,
    value: &Value,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    depth: usize,
) -> Result<()> {
    match f.ftype {
        FieldType::Bool => {
            let v = value
                .as_bool()
                .ok_or_else(|| ConvertError::Json(format!("expected bool for {}", f.name)))?;
            Ok(b.bool(v)?)
        }
        FieldType::Int | FieldType::Sint | FieldType::Sfixed32 => {
            let v = json_to_i64(value)?;
            if (matches!(f.ftype, FieldType::Sfixed32) || !f.flags.has(FieldFlags::BIT64))
                && i32::try_from(v).is_err()
            {
                return Err(ConvertError::Fval(fval::Error::Bounds));
            }
            Ok(b.i64(v)?)
        }
        FieldType::Uint | FieldType::Fixed32 => {
            let v = json_to_u64(value)?;
            if (matches!(f.ftype, FieldType::Fixed32) || !f.flags.has(FieldFlags::BIT64))
                && u32::try_from(v).is_err()
            {
                return Err(ConvertError::Fval(fval::Error::Bounds));
            }
            Ok(b.u64(v)?)
        }
        FieldType::Sfixed64 => Ok(b.i64(json_to_i64(value)?)?),
        FieldType::Fixed64 => Ok(b.u64(json_to_u64(value)?)?),
        FieldType::F32 => {
            let n = json_to_f64(value, &f.name)?;
            Ok(b.f32(n as f32)?)
        }
        FieldType::F64 => {
            let n = json_to_f64(value, &f.name)?;
            Ok(b.f64(n)?)
        }
        FieldType::String => {
            let s = value
                .as_str()
                .ok_or_else(|| ConvertError::Json(format!("expected string for {}", f.name)))?;
            Ok(b.bytes(s.as_bytes())?)
        }
        FieldType::Bytes => {
            let s = value
                .as_str()
                .ok_or_else(|| ConvertError::Json(format!("expected base64 string for {}", f.name)))?;
            let raw = b64_decode(s)?;
            Ok(b.bytes(&raw)?)
        }
        FieldType::Tagged => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("field {} missing target type", f.name)))?;
            encode_message_json(schema, target, value, b, depth)
        }
        FieldType::Enum => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("enum field {} missing target", f.name)))?;
            let td = get_type(schema, target)?;
            encode_enum_json(td, value, b)
        }
        FieldType::Any => push_untyped_json(b, value, depth),
    }
}

fn encode_enum_json(
    td: &TypeDef,
    value: &Value,
    b: &mut Builder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
) -> Result<()> {
    if let Some(s) = value.as_str() {
        let ev = td
            .values
            .iter()
            .find(|v| v.name == s)
            .ok_or_else(|| ConvertError::Json(format!("unknown enum value {s} for {}", td.name)))?;
        return Ok(b.i64(ev.number as i64)?);
    }
    let v = json_to_i64(value)?;
    if i32::try_from(v).is_err() {
        return Err(ConvertError::Fval(fval::Error::Bounds));
    }
    Ok(b.i64(v)?)
}

fn f64_to_json(v: f64) -> Value {
    if let Some(n) = Number::from_f64(v) {
        Value::Number(n)
    } else if v.is_nan() {
        Value::String("NaN".into())
    } else if v.is_sign_positive() {
        Value::String("Infinity".into())
    } else {
        Value::String("-Infinity".into())
    }
}

fn json_to_f64(value: &Value, field: &str) -> Result<f64> {
    if let Some(n) = value.as_f64() {
        return Ok(n);
    }
    if let Some(s) = value.as_str() {
        return match s {
            "NaN" => Ok(f64::NAN),
            "Infinity" => Ok(f64::INFINITY),
            "-Infinity" => Ok(f64::NEG_INFINITY),
            _ => Err(ConvertError::Json(format!("expected float for {field}"))),
        };
    }
    Err(ConvertError::Json(format!("expected float for {field}")))
}

fn push_packed_elem_json(
    schema: &Schema,
    f: &FieldDef,
    stride: u32,
    item: &Value,
    out: &mut Vec<u8>,
) -> Result<()> {
    match (f.ftype, stride) {
        (FieldType::Bool, 1) => {
            let v = item
                .as_bool()
                .ok_or_else(|| ConvertError::Json("expected bool in packed vec".into()))?;
            out.push(u8::from(v));
        }
        (FieldType::Int | FieldType::Sint | FieldType::Sfixed32, 4) => {
            let v = i32::try_from(json_to_i64(item)?)
                .map_err(|_| ConvertError::Json("i32 out of range".into()))?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        (FieldType::Int | FieldType::Sint | FieldType::Sfixed64, 8) => {
            out.extend_from_slice(&json_to_i64(item)?.to_le_bytes());
        }
        (FieldType::Uint | FieldType::Fixed32, 4) => {
            let v = u32::try_from(json_to_u64(item)?)
                .map_err(|_| ConvertError::Json("u32 out of range".into()))?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        (FieldType::Uint | FieldType::Fixed64, 8) => {
            out.extend_from_slice(&json_to_u64(item)?.to_le_bytes());
        }
        (FieldType::F32, 4) => {
            let v = json_to_f64(item, "f32")? as f32;
            out.extend_from_slice(&v.to_le_bytes());
        }
        (FieldType::F64, 8) => {
            let v = json_to_f64(item, "f64")?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        (FieldType::Enum, 4) => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema("enum field missing target".into()))?;
            let td = get_type(schema, target)?;
            let num = if let Some(s) = item.as_str() {
                td.values
                    .iter()
                    .find(|v| v.name == s)
                    .ok_or_else(|| ConvertError::Json(format!("unknown enum {s}")))?
                    .number
            } else {
                i32::try_from(json_to_i64(item)?)
                    .map_err(|_| ConvertError::Json("enum i32 out of range".into()))?
            };
            out.extend_from_slice(&num.to_le_bytes());
        }
        _ => return Err(ConvertError::Schema("unsupported packed element type".into())),
    }
    Ok(())
}

fn decode_message_json(
    schema: &Schema,
    type_idx: u32,
    val: Val<'_>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<Value> {
    budget.charge_node(depth)?;
    let td = get_type(schema, type_idx)?;
    if td.kind == TypeKind::Enum {
        return decode_enum_json(td, FieldFlags::NONE, val);
    }
    let mut obj = Map::new();
    for f in &td.fields {
        if let Some(fv) = val.tag(f.tag)? {
            let jv = decode_field_json(schema, f, fv, depth + 1, budget)?;
            obj.insert(json_field_name(f).to_owned(), jv);
        }
    }
    Ok(Value::Object(obj))
}

fn decode_field_json(
    schema: &Schema,
    f: &FieldDef,
    val: Val<'_>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<Value> {
    if depth >= fval::DEFAULT_MAX_DEPTH {
        return Err(ConvertError::Fval(fval::Error::DepthLimit));
    }
    if f.flags.has(FieldFlags::MAP) {
        budget.charge_node(depth)?;
        let key_ft = f
            .flags
            .map_key_ftype()?
            .ok_or_else(|| ConvertError::Schema("MAP flag missing key_ftype".into()))?;
        let n = val.len()?;
        budget.check_capacity(n)?;
        let mut obj = Map::with_capacity(n);
        for i in 0..n {
            let (k, v) = val.pair_at(i)?;
            budget.charge_node(depth)?;
            let ks = match key_ft {
                FieldType::String => {
                    let kb = k.as_bytes()?;
                    budget.charge_bytes(kb.len())?;
                    std::str::from_utf8(kb)
                        .map_err(|_| ConvertError::Utf8)?
                        .to_owned()
                }
                FieldType::Bytes => {
                    let kb = k.as_bytes()?;
                    budget.charge_bytes(kb.len())?;
                    b64_encode(kb)
                }
                FieldType::Int | FieldType::Sint | FieldType::Sfixed32 | FieldType::Sfixed64 => {
                    k.as_i64()?.to_string()
                }
                FieldType::Uint | FieldType::Fixed32 | FieldType::Fixed64 => {
                    k.as_u64()?.to_string()
                }
                FieldType::Bool => {
                    let b = match k.kind()? {
                        Kind::Bool => k.as_bool()?,
                        _ => k.as_u64()? != 0,
                    };
                    if b { "true" } else { "false" }.to_owned()
                }
                _ => return Err(ConvertError::Schema("unsupported map key type".into())),
            };
            obj.insert(ks, decode_scalar_json(schema, f, v, depth, budget)?);
        }
        return Ok(Value::Object(obj));
    }
    if f.flags.has(FieldFlags::PACKED) && val.kind()? == Kind::Vec {
        budget.charge_node(depth)?;
        let (stride, count, raw) = val.as_vec()?;
        budget.charge_bytes(raw.len().saturating_add((count as usize).saturating_mul(4)))?;
        let expected_stride = packed_stride(f.ftype, f.flags)?;
        if stride != expected_stride {
            return Err(ConvertError::Schema(format!(
                "packed stride mismatch: got {stride}, expected {expected_stride}"
            )));
        }
        let mut arr = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let off = i * stride as usize;
            let elem = &raw[off..off + stride as usize];
            arr.push(decode_packed_elem_json(schema, f, stride, elem)?);
        }
        return Ok(Value::Array(arr));
    }
    if f.flags.has(FieldFlags::REPEATED) || f.flags.has(FieldFlags::SET) || f.flags.has(FieldFlags::PACKED) {
        budget.charge_node(depth)?;
        let n = val.len()?;
        budget.check_capacity(n)?;
        let mut arr = Vec::with_capacity(n);
        for i in 0..n {
            arr.push(decode_scalar_json(schema, f, val.at(i)?, depth, budget)?);
        }
        return Ok(Value::Array(arr));
    }
    decode_scalar_json(schema, f, val, depth, budget)
}

fn int64_to_json(v: i64, bit64: bool) -> Value {
    const MAX_SAFE: i64 = (1i64 << 53) - 1;
    if bit64 && !(-MAX_SAFE..=MAX_SAFE).contains(&v) {
        Value::String(v.to_string())
    } else {
        Value::Number(Number::from(v))
    }
}

fn uint64_to_json(v: u64, bit64: bool) -> Value {
    const MAX_SAFE: u64 = (1u64 << 53) - 1;
    if bit64 && v > MAX_SAFE {
        Value::String(v.to_string())
    } else {
        Value::Number(Number::from(v))
    }
}

fn decode_scalar_json(
    schema: &Schema,
    f: &FieldDef,
    val: Val<'_>,
    depth: usize,
    budget: &FlatBudgetCell,
) -> Result<Value> {
    let bit64 = f.flags.has(FieldFlags::BIT64)
        || matches!(f.ftype, FieldType::Fixed64 | FieldType::Sfixed64);
    match f.ftype {
        FieldType::Bool => {
            budget.charge_node(depth)?;
            let b = match val.kind()? {
                Kind::Bool => val.as_bool()?,
                _ => val.as_u64()? != 0,
            };
            Ok(Value::Bool(b))
        }
        FieldType::Int | FieldType::Sint | FieldType::Sfixed32 | FieldType::Sfixed64 => {
            budget.charge_node(depth)?;
            Ok(int64_to_json(val.as_i64()?, bit64))
        }
        FieldType::Uint | FieldType::Fixed32 | FieldType::Fixed64 => {
            budget.charge_node(depth)?;
            Ok(uint64_to_json(val.as_u64()?, bit64))
        }
        FieldType::F32 => {
            budget.charge_node(depth)?;
            let n = val.as_f32()? as f64;
            Ok(f64_to_json(n))
        }
        FieldType::F64 => {
            budget.charge_node(depth)?;
            let n = val.as_f64()?;
            Ok(f64_to_json(n))
        }
        FieldType::String => {
            budget.charge_node(depth)?;
            let b = val.as_bytes()?;
            budget.charge_bytes(b.len())?;
            let s = std::str::from_utf8(b).map_err(|_| ConvertError::Utf8)?;
            Ok(Value::String(s.to_owned()))
        }
        FieldType::Bytes => {
            budget.charge_node(depth)?;
            let b = val.as_bytes()?;
            budget.charge_bytes(b.len())?;
            Ok(Value::String(b64_encode(b)))
        }
        FieldType::Tagged => {
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("field {} missing target", f.name)))?;
            decode_message_json(schema, target, val, depth, budget)
        }
        FieldType::Enum => {
            budget.charge_node(depth)?;
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema(format!("enum {} missing target", f.name)))?;
            let td = get_type(schema, target)?;
            decode_enum_json(td, f.flags, val)
        }
        FieldType::Any => to_json_inner(val, depth, budget),
    }
}

fn decode_enum_json(td: &TypeDef, flags: FieldFlags, val: Val<'_>) -> Result<Value> {
    let num = i32::try_from(val.as_i64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
    if !flags.has(FieldFlags::JSON_NUM_ENUM)
        && let Some(ev) = td.values.iter().find(|v| v.number == num)
    {
        return Ok(Value::String(ev.name.clone()));
    }
    Ok(Value::Number(Number::from(num)))
}

fn decode_packed_elem_json(
    schema: &Schema,
    f: &FieldDef,
    stride: u32,
    elem: &[u8],
) -> Result<Value> {
    match (f.ftype, stride) {
        (FieldType::Bool, 1) => Ok(Value::Bool(elem[0] != 0)),
        (FieldType::Int | FieldType::Sint | FieldType::Sfixed32, 4) => Ok(Value::Number(
            Number::from(i32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]])),
        )),
        (FieldType::Int | FieldType::Sint | FieldType::Sfixed64, 8) => Ok(int64_to_json(
            i64::from_le_bytes(elem.try_into().unwrap()),
            true,
        )),
        (FieldType::Uint | FieldType::Fixed32, 4) => Ok(Value::Number(Number::from(
            u32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]),
        ))),
        (FieldType::Uint | FieldType::Fixed64, 8) => Ok(uint64_to_json(
            u64::from_le_bytes(elem.try_into().unwrap()),
            true,
        )),
        (FieldType::F32, 4) => {
            let v = f32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]) as f64;
            Ok(f64_to_json(v))
        }
        (FieldType::F64, 8) => {
            let v = f64::from_le_bytes(elem.try_into().unwrap());
            Ok(f64_to_json(v))
        }
        (FieldType::Enum, 4) => {
            let num = i32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]);
            let target = f
                .target
                .ok_or_else(|| ConvertError::Schema("enum field missing target".into()))?;
            let td = get_type(schema, target)?;
            if !f.flags.has(FieldFlags::JSON_NUM_ENUM)
                && let Some(ev) = td.values.iter().find(|v| v.number == num)
            {
                return Ok(Value::String(ev.name.clone()));
            }
            Ok(Value::Number(Number::from(num)))
        }
        _ => Err(ConvertError::Schema("unsupported packed element".into())),
    }
}
