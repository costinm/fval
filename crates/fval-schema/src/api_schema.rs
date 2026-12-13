//! Integer-tagged `fval-schema/1` schema model and `fval`/JSON/tools codecs.
//!
//! `SchemaDoc` is the self-describing canonical schema format (`schema.fval`):
//!
//! - Binary `fval` encoding uses integer map keys (`1..=15`) matching the
//!   schema tables below.
//! - All format/domain metadata lives under `options` (tag `15`), projecting to
//!   `x-*` keys only when exported to `tools.json` or OpenAPI.
//! - `oneof` fields remain flat optional fields in the enclosing tagged record
//!   on the wire; translators do not wrap or validate them.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, anyhow, bail};
use fval::flat::{Flat, Kind as FlatKind, Val as FlatVal};
use fval::wire::Encoder;
use serde_json::{Map, Value, json};

fn b64_encode(input: &[u8]) -> String {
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

pub const SCHEMA_FORMAT: &str = "fval-schema/1";

const MAX_SCHEMA_DEPTH: usize = 32;
const MAX_EXPAND_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TypeKind {
    Record = 1,
    Row = 2,
    Enum = 3,
}

impl TypeKind {
    fn from_u64(v: u64) -> Result<Self> {
        match v {
            1 => Ok(Self::Record),
            2 => Ok(Self::Row),
            3 => Ok(Self::Enum),
            _ => bail!("invalid schema TypeKind {v}"),
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "record" => Ok(Self::Record),
            "row" => Ok(Self::Row),
            "enum" => Ok(Self::Enum),
            _ => bail!("invalid schema TypeKind {s:?}"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Row => "row",
            Self::Enum => "enum",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MapKeyKind {
    String = 1,
    Int = 2,
    Bool = 3,
}

impl MapKeyKind {
    fn from_u64(v: u64) -> Result<Self> {
        match v {
            1 => Ok(Self::String),
            2 => Ok(Self::Int),
            3 => Ok(Self::Bool),
            _ => bail!("invalid schema MapKeyKind {v}"),
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "string" => Ok(Self::String),
            "int" => Ok(Self::Int),
            "bool" => Ok(Self::Bool),
            _ => bail!("invalid schema MapKeyKind {s:?}"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Int => "int",
            Self::Bool => "bool",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SchemaDoc {
    pub format: String,
    pub package: Option<String>,
    pub version: Option<String>,
    pub imports: Vec<String>,
    pub components: Vec<ComponentDef>,
    pub types: Vec<TypeDef>,
    pub methods: Vec<MethodDef>,
    pub options: BTreeMap<String, Value>,
}

impl Default for SchemaDoc {
    fn default() -> Self {
        Self {
            format: SCHEMA_FORMAT.to_owned(),
            package: None,
            version: None,
            imports: Vec::new(),
            components: Vec::new(),
            types: Vec::new(),
            methods: Vec::new(),
            options: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ComponentDef {
    pub name: String,
    pub index: Option<u32>,
    pub doc: Option<String>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TypeDef {
    pub kind: TypeKind,
    pub name: String,
    pub doc: Option<String>,
    pub fields: Vec<FieldDef>,
    pub values: Vec<EnumValueDef>,
    pub reserved_tags: Vec<(u32, u32)>,
    pub reserved_names: Vec<String>,
    pub deprecated: bool,
    pub allow_alias: bool,
    pub options: BTreeMap<String, Value>,
}

impl Default for TypeDef {
    fn default() -> Self {
        Self {
            kind: TypeKind::Record,
            name: String::new(),
            doc: None,
            fields: Vec::new(),
            values: Vec::new(),
            reserved_tags: Vec::new(),
            reserved_names: Vec::new(),
            deprecated: false,
            allow_alias: false,
            options: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FieldDef {
    pub tag: u32,
    pub name: String,
    pub field_type: String,
    pub repeated: bool,
    pub map_key: Option<MapKeyKind>,
    pub required: bool,
    pub default: Option<Value>,
    pub oneof: Option<String>,
    pub description: Option<String>,
    pub max: Option<String>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EnumValueDef {
    pub value: i64,
    pub name: String,
    pub description: Option<String>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MethodDef {
    pub name: String,
    pub component: String,
    pub method: String,
    pub index: Option<u32>,
    pub component_index: Option<u32>,
    pub summary: String,
    pub doc: Option<String>,
    pub visibility: String,
    pub request: ShapeDef,
    pub response: ShapeDef,
    pub errors: Vec<ErrorDef>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

impl Default for MethodDef {
    fn default() -> Self {
        Self {
            name: String::new(),
            component: String::new(),
            method: String::new(),
            index: None,
            component_index: None,
            summary: String::new(),
            doc: None,
            visibility: "public".to_owned(),
            request: ShapeDef::default(),
            response: ShapeDef::default(),
            errors: Vec::new(),
            deprecated: false,
            options: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShapeDef {
    pub type_ref: Option<String>,
    pub fields: Vec<FieldDef>,
    pub max_encoded_size: Option<String>,
}

impl ShapeDef {
    pub fn is_empty(&self) -> bool {
        self.type_ref.is_none() && self.fields.is_empty() && self.max_encoded_size.is_none()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ErrorDef {
    pub name: String,
    pub description: String,
}

// ============================================================================
// Integer-Tagged CBOR Encoding & Decoding
// ============================================================================

fn map_wire_err(e: fval::Error) -> anyhow::Error {
    anyhow!("schema wire error: {e}")
}

fn flat_str<'a>(val: FlatVal<'a>) -> Result<&'a str> {
    let b = val.as_bytes().map_err(map_wire_err)?;
    std::str::from_utf8(b).context("schema flat string is not UTF-8")
}


pub fn encode_plain_json_value(encoder: &mut Encoder<Vec<u8>>, value: &Value) -> Result<()> {
    match value {
        Value::Null => encoder.none().map_err(map_wire_err)?,
        Value::Bool(value) => encoder.bool(*value).map_err(map_wire_err)?,
        Value::Number(value) => {
            if let Some(value) = value.as_u64() {
                encoder.u64(value).map_err(map_wire_err)?;
            } else if let Some(value) = value.as_i64() {
                encoder.i64(value).map_err(map_wire_err)?;
            } else {
                let f = value.as_f64().context("non-finite JSON number")?;
                encoder.f64(f).map_err(map_wire_err)?;
            }
        }
        Value::String(value) => encoder.bytes(value.as_bytes()).map_err(map_wire_err)?,
        Value::Array(values) => {
            encoder.begin_list().map_err(map_wire_err)?;
            for value in values {
                encode_plain_json_value(encoder, value)?;
            }
            encoder.end().map_err(map_wire_err)?;
        }
        Value::Object(values) => {
            encoder.begin_map().map_err(map_wire_err)?;
            for (key, value) in values {
                encoder.bytes(key.as_bytes()).map_err(map_wire_err)?;
                encode_plain_json_value(encoder, value)?;
            }
            encoder.end().map_err(map_wire_err)?;
        }
    }
    Ok(())
}

pub fn encode_plain_json_value_flat(value: &Value) -> Result<Vec<u8>> {
    let mut encoder = Encoder::to_vec();
    encode_plain_json_value(&mut encoder, value)?;
    fval::flat::from_wire_value(&encoder.finish_vec()).map_err(map_wire_err)
}

pub fn decode_flat_json_val(val: FlatVal<'_>) -> Result<Value> {
    use serde_json::Number;
    Ok(match val.kind().map_err(map_wire_err)? {
        FlatKind::None => Value::Null,
        FlatKind::Bool => Value::Bool(val.as_bool().map_err(map_wire_err)?),
        FlatKind::Uint => Value::Number(Number::from(val.as_u64().map_err(map_wire_err)?)),
        FlatKind::Neg => Value::Number(Number::from(val.as_i64().map_err(map_wire_err)?)),
        FlatKind::F32 => Number::from_f64(f64::from(val.as_f32().map_err(map_wire_err)?))
            .map(Value::Number)
            .ok_or_else(|| anyhow!("non-finite float"))?,
        FlatKind::F64 => Number::from_f64(val.as_f64().map_err(map_wire_err)?)
            .map(Value::Number)
            .ok_or_else(|| anyhow!("non-finite float"))?,
        FlatKind::Bytes => {
            let b = val.as_bytes().map_err(map_wire_err)?;
            let is_printable_text = !b
                .iter()
                .any(|&c| c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r'));
            if is_printable_text && let Ok(s) = std::str::from_utf8(b) {
                Value::String(s.to_owned())
            } else {
                Value::String(format!("base64:{}", b64_encode(b)))
            }
        }
        FlatKind::List | FlatKind::Set => {
            let count = val.len().map_err(map_wire_err)?;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                out.push(decode_flat_json_val(val.at(i).map_err(map_wire_err)?)?);
            }
            Value::Array(out)
        }
        FlatKind::Map | FlatKind::Tagged => {
            let count = val.len().map_err(map_wire_err)?;
            let mut out = Map::with_capacity(count);
            for i in 0..count {
                let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
                let key = match k.kind().map_err(map_wire_err)? {
                    FlatKind::Uint => u32::try_from(k.as_u64().map_err(map_wire_err)?)
                        .context("map key exceeds u32")?
                        .to_string(),
                    FlatKind::Bytes => std::str::from_utf8(k.as_bytes().map_err(map_wire_err)?)
                        .context("map key is not valid UTF-8")?
                        .to_owned(),
                    other => bail!("unsupported map key {other:?}"),
                };
                out.insert(key, decode_flat_json_val(v)?);
            }
            Value::Object(out)
        }
        FlatKind::Vec => {
            let (stride, count, data) = val.as_vec().map_err(map_wire_err)?;
            let mut arr = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                let off = i * stride as usize;
                let elem = &data[off..off + stride as usize];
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
            Value::Array(arr)
        }
        other => bail!("unsupported flat value kind {other:?}"),
    })
}

fn flat_map_len(val: FlatVal<'_>) -> Result<usize> {
    match val.kind().map_err(map_wire_err)? {
        FlatKind::Tagged | FlatKind::Map => val.len().map_err(map_wire_err),
        other => bail!("schema flat expected tagged/map container, got {other:?}"),
    }
}

impl SchemaDoc {
    /// Encode as canonical Part 1 (`fval::wire`) wire bytes (`fval-schema/1`).
    pub fn encode_fval_wire(&self) -> Result<Vec<u8>> {
        let mut encoder = Encoder::to_vec();
        encode_schema_doc(&mut encoder, self)?;
        Ok(encoder.finish_vec())
    }

    /// Encode as canonical integer-tagged `fval-schema/1` FVal4 (`fval::flat`, 4-byte aligned, `schema.fval`).
    pub fn encode_fval(&self) -> Result<Vec<u8>> {
        let wire = self.encode_fval_wire()?;
        fval::flat::from_wire_value(&wire).map_err(map_wire_err)
    }

    /// Compatibility alias for [`Self::encode_fval`].
    pub fn encode_cbor(&self) -> Result<Vec<u8>> {
        self.encode_fval()
    }

    /// Decode canonical integer-tagged `fval-schema/1` FVal4 (`schema.fval`) or Part 1 (`fval::wire`) bytes.
    pub fn decode_fval(bytes: &[u8]) -> Result<Self> {
        let owned;
        let flat_bytes = match Flat::from_bytes(bytes) {
            Ok(_) => bytes,
            Err(_) => {
                owned = fval::flat::from_wire_value(bytes)
                    .map_err(map_wire_err)
                    .context("invalid schema fval buffer")?;
                &owned
            }
        };
        let flat = Flat::from_bytes(flat_bytes)
            .map_err(map_wire_err)
            .context("invalid schema flat buffer")?;
        flat.validate_all()
            .map_err(map_wire_err)
            .context("invalid schema flat structure")?;
        let root = flat.root();
        let count = flat_map_len(root)?;
        if count == 0 {
            bail!("schema root map is empty");
        }
        let (first_key, _) = root.pair_at(0).map_err(map_wire_err)?;
        match first_key.kind().map_err(map_wire_err)? {
            FlatKind::Uint => {
                let doc = decode_schema_doc(root, 0)?;
                if doc.format != SCHEMA_FORMAT {
                    bail!("unsupported integer-tagged schema format {:?}", doc.format);
                }
                Ok(doc)
            }
            other => bail!("unsupported schema root key type {other:?}"),
        }
    }

    /// Compatibility alias for [`Self::decode_fval`].
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self> {
        Self::decode_fval(bytes)
    }

    /// Return a doc-stripped copy suitable for minimal/runtime catalogs (no comments, summaries,
    /// UI hints, or max-length documentation strings).
    pub fn strip_docs(&self) -> Self {
        let mut out = self.clone();
        out.options.clear();
        for c in &mut out.components {
            c.doc = None;
            c.options.clear();
        }
        for t in &mut out.types {
            t.doc = None;
            t.options.clear();
            for f in &mut t.fields {
                f.description = None;
                f.max = None;
                f.options.clear();
            }
            for ev in &mut t.values {
                ev.description = None;
                ev.options.clear();
            }
        }
        for m in &mut out.methods {
            m.summary.clear();
            m.doc = None;
            m.errors.clear();
            m.options.clear();
            for f in &mut m.request.fields {
                f.description = None;
                f.max = None;
                f.options.clear();
            }
            for f in &mut m.response.fields {
                f.description = None;
                f.max = None;
                f.options.clear();
            }
        }
        out
    }

    /// Project this [`SchemaDoc`] into a compact [`fval::schema::Schema`] for 2-way
    /// JSON / Protobuf / CBOR wire translation via `fval-convert`.
    pub fn to_fval_schema(&self, root_type: Option<&str>) -> Result<fval::schema::Schema> {
        self.project_fval_schema(root_type, false)
    }

    /// Project a stripped-down minimal [`fval::schema::Schema`] (tags -> atoms + wire/map/enum/oneof
    /// metadata only, zero docs/UI metadata, including any inline method request/response shapes).
    pub fn to_minimal_fval_schema(&self, root_type: Option<&str>) -> Result<fval::schema::Schema> {
        self.project_fval_schema(root_type, true)
    }

    fn project_fval_schema(
        &self,
        root_type: Option<&str>,
        include_inline_methods: bool,
    ) -> Result<fval::schema::Schema> {
        use fval::schema::{
            EnumVal as FvEnumVal, FieldDef as FvFieldDef, FieldFlags as FvFieldFlags,
            FieldMeta as FvFieldMeta, FieldType as FvFieldType, Schema as FvSchema,
            TypeDef as FvTypeDef, TypeKind as FvTypeKind,
        };

        let mut source_types: Vec<TypeDef> = self.types.clone();
        if include_inline_methods {
            let existing: HashSet<String> = source_types.iter().map(|t| t.name.clone()).collect();
            for m in &self.methods {
                let comp = pascal_comp(&m.component);
                let meth = pascal_comp(&m.method);
                if m.request.type_ref.is_none() && !m.request.fields.is_empty() {
                    let req_name = format!("{comp}{meth}Request");
                    if !existing.contains(&req_name)
                        && !source_types.iter().any(|t| t.name == req_name)
                    {
                        source_types.push(TypeDef {
                            kind: TypeKind::Record,
                            name: req_name,
                            fields: m.request.fields.clone(),
                            ..Default::default()
                        });
                    }
                }
                if m.response.type_ref.is_none() && !m.response.fields.is_empty() {
                    let resp_name = format!("{comp}{meth}Response");
                    if !existing.contains(&resp_name)
                        && !source_types.iter().any(|t| t.name == resp_name)
                    {
                        source_types.push(TypeDef {
                            kind: TypeKind::Record,
                            name: resp_name,
                            fields: m.response.fields.clone(),
                            ..Default::default()
                        });
                    }
                }
            }
        }

        let mut type_index: BTreeMap<&str, (u32, TypeKind)> = BTreeMap::new();
        for (i, ty) in source_types.iter().enumerate() {
            let idx = u32::try_from(i).context("schema type count exceeds u32")?;
            type_index.insert(ty.name.as_str(), (idx, ty.kind));
        }

        let mut out_types = Vec::with_capacity(source_types.len());
        for ty in &source_types {
            let kind = match ty.kind {
                TypeKind::Record => FvTypeKind::Tagged,
                TypeKind::Row => FvTypeKind::Tuple,
                TypeKind::Enum => FvTypeKind::Enum,
            };
            let mut oneofs: Vec<String> = Vec::new();
            let mut fields = Vec::with_capacity(ty.fields.len());
            for f in &ty.fields {
                let proto_opts = f.options.get("proto").and_then(Value::as_object);
                let (ftype, mut flags, target) =
                    map_field_to_fval(&ty.name, &f.name, &f.field_type, proto_opts, &type_index)?;
                if f.repeated {
                    flags = flags.with(FvFieldFlags::REPEATED);
                }
                if proto_opts.and_then(|o| o.get("packed")).and_then(Value::as_bool) == Some(true) {
                    flags = flags.with(FvFieldFlags::PACKED);
                }
                if f.required {
                    flags = flags.with(FvFieldFlags::REQUIRED);
                }
                if f.options.get("set").and_then(Value::as_bool) == Some(true) {
                    flags = flags.with(FvFieldFlags::SET);
                }
                if let Some(mk) = f.map_key {
                    let key_hint = proto_opts
                        .and_then(|o| o.get("map_key_type"))
                        .and_then(Value::as_str);
                    let (key_ft, key_bit64) = match key_hint {
                        Some("bool") => (FvFieldType::Bool, false),
                        Some("string") => (FvFieldType::String, false),
                        Some("int32") => (FvFieldType::Int, false),
                        Some("int64") => (FvFieldType::Int, true),
                        Some("sint32") => (FvFieldType::Sint, false),
                        Some("sint64") => (FvFieldType::Sint, true),
                        Some("uint32") => (FvFieldType::Uint, false),
                        Some("uint64") => (FvFieldType::Uint, true),
                        Some("fixed32") => (FvFieldType::Fixed32, false),
                        Some("fixed64") => (FvFieldType::Fixed64, true),
                        Some("sfixed32") => (FvFieldType::Sfixed32, false),
                        Some("sfixed64") => (FvFieldType::Sfixed64, true),
                        _ => match mk {
                            MapKeyKind::String => (FvFieldType::String, false),
                            MapKeyKind::Int => (FvFieldType::Int, true),
                            MapKeyKind::Bool => (FvFieldType::Bool, false),
                        },
                    };
                    flags = flags.with_map_key(key_ft);
                    if key_bit64 {
                        flags = flags.with(FvFieldFlags::KEY_BIT64);
                    }
                }

                let json_name = proto_opts
                    .and_then(|o| o.get("json_name"))
                    .and_then(Value::as_str)
                    .filter(|jn| *jn != f.name.as_str())
                    .map(str::to_owned);
                let cbor_tag = f
                    .options
                    .get("cbor")
                    .and_then(|v| v.get("tag"))
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let oneof_idx = f.oneof.as_ref().map(|g| {
                    if let Some(pos) = oneofs.iter().position(|o| o == g) {
                        pos as u32
                    } else {
                        let idx = oneofs.len() as u32;
                        oneofs.push(g.clone());
                        idx
                    }
                });
                let meta = if json_name.is_some() || cbor_tag.is_some() || oneof_idx.is_some() {
                    Some(FvFieldMeta {
                        json_name,
                        cbor_tag,
                        oneof_idx,
                    })
                } else {
                    None
                };
                fields.push(FvFieldDef {
                    tag: f.tag,
                    name: f.name.clone(),
                    ftype,
                    flags,
                    target,
                    defval: None,
                    meta,
                });
            }

            let mut values = Vec::with_capacity(ty.values.len());
            for ev in &ty.values {
                let number = i32::try_from(ev.value).with_context(|| {
                    format!(
                        "enum {}.{} value {} out of i32 range",
                        ty.name, ev.name, ev.value
                    )
                })?;
                values.push(FvEnumVal {
                    number,
                    name: ev.name.clone(),
                });
            }

            out_types.push(FvTypeDef {
                name: ty.name.clone(),
                kind,
                fields,
                values,
                oneofs,
            });
        }

        let root_idx = match root_type {
            Some(name) => Some(
                type_index
                    .get(name)
                    .map(|(idx, _)| *idx)
                    .ok_or_else(|| anyhow!("root type {name:?} not found in schema"))?,
            ),
            None => None,
        };
        let version = self.version.as_deref().and_then(|s| s.parse::<u32>().ok());
        Ok(FvSchema {
            types: out_types,
            root_type: root_idx,
            version,
        })
    }
}

fn pascal_comp(s: &str) -> String {
    let mut out = String::new();
    for part in s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    out
}

fn map_field_to_fval(
    type_name: &str,
    field_name: &str,
    field_type: &str,
    proto_opts: Option<&Map<String, Value>>,
    type_index: &BTreeMap<&str, (u32, TypeKind)>,
) -> Result<(fval::schema::FieldType, fval::schema::FieldFlags, Option<u32>)> {
    use fval::schema::{FieldFlags as FvFlags, FieldType as FvType};

    if let Some(hint) = proto_opts.and_then(|o| o.get("type")).and_then(Value::as_str) {
        match hint {
            "sint32" => return Ok((FvType::Sint, FvFlags::NONE, None)),
            "sint64" => return Ok((FvType::Sint, FvFlags::NONE.with(FvFlags::BIT64), None)),
            "fixed32" => return Ok((FvType::Fixed32, FvFlags::NONE, None)),
            "fixed64" => return Ok((FvType::Fixed64, FvFlags::NONE.with(FvFlags::BIT64), None)),
            "sfixed32" => return Ok((FvType::Sfixed32, FvFlags::NONE, None)),
            "sfixed64" => return Ok((FvType::Sfixed64, FvFlags::NONE.with(FvFlags::BIT64), None)),
            _ => {}
        }
    }
    Ok(match field_type {
        "bool" => (FvType::Bool, FvFlags::NONE, None),
        "i8" | "i16" | "i32" | "int" => (FvType::Int, FvFlags::NONE, None),
        "i64" => (FvType::Int, FvFlags::NONE.with(FvFlags::BIT64), None),
        "u8" | "u16" | "u32" | "uint" => (FvType::Uint, FvFlags::NONE, None),
        "u64" => (FvType::Uint, FvFlags::NONE.with(FvFlags::BIT64), None),
        "f32" | "float" => (FvType::F32, FvFlags::NONE, None),
        "f64" | "double" => (FvType::F64, FvFlags::NONE, None),
        "string" | "text" => (FvType::String, FvFlags::NONE, None),
        "bytes" | "encoded" => (FvType::Bytes, FvFlags::NONE, None),
        s if s.starts_with("bytes[") => (FvType::Bytes, FvFlags::NONE, None),
        "any" | "value" | "object" | "array" => (FvType::Any, FvFlags::NONE, None),
        other => {
            if let Some(&(idx, kind)) = type_index.get(other) {
                let ft = match kind {
                    TypeKind::Enum => FvType::Enum,
                    TypeKind::Record | TypeKind::Row => FvType::Tagged,
                };
                (ft, FvFlags::NONE, Some(idx))
            } else {
                bail!("unknown field type {other:?} on {type_name}.{field_name}");
            }
        }
    })
}

fn encode_options(encoder: &mut Encoder<Vec<u8>>, options: &BTreeMap<String, Value>) -> Result<()> {
    encoder.begin_map().map_err(map_wire_err)?;
    for (k, v) in options {
        encoder.bytes(k.as_bytes()).map_err(map_wire_err)?;
        encode_plain_json_value(encoder, v)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_schema_doc(encoder: &mut Encoder<Vec<u8>>, doc: &SchemaDoc) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.bytes(SCHEMA_FORMAT.as_bytes()).map_err(map_wire_err)?;
    if let Some(pkg) = doc.package.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(2).map_err(map_wire_err)?;
        encoder.bytes(pkg.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(ver) = doc.version.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(ver.as_bytes()).map_err(map_wire_err)?;
    }
    if !doc.imports.is_empty() {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for imp in &doc.imports {
            encoder.bytes(imp.as_bytes()).map_err(map_wire_err)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !doc.components.is_empty() {
        encoder.u64(5).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for c in &doc.components {
            encode_component(encoder, c)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !doc.types.is_empty() {
        encoder.u64(6).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for ty in &doc.types {
            encode_typedef(encoder, ty)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !doc.methods.is_empty() {
        encoder.u64(7).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for m in &doc.methods {
            encode_method(encoder, m)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !doc.options.is_empty() {
        encoder.u64(15).map_err(map_wire_err)?;
        encode_options(encoder, &doc.options)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_component(encoder: &mut Encoder<Vec<u8>>, c: &ComponentDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.bytes(c.name.as_bytes()).map_err(map_wire_err)?;
    if let Some(idx) = c.index {
        encoder.u64(2).map_err(map_wire_err)?;
        encoder.u64(u64::from(idx)).map_err(map_wire_err)?;
    }
    if let Some(doc) = c.doc.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(doc.as_bytes()).map_err(map_wire_err)?;
    }
    if c.deprecated {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if !c.options.is_empty() {
        encoder.u64(15).map_err(map_wire_err)?;
        encode_options(encoder, &c.options)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_typedef(encoder: &mut Encoder<Vec<u8>>, ty: &TypeDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.u64(u64::from(ty.kind as u8)).map_err(map_wire_err)?;
    encoder.u64(2).map_err(map_wire_err)?;
    encoder.bytes(ty.name.as_bytes()).map_err(map_wire_err)?;
    if let Some(doc) = ty.doc.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(doc.as_bytes()).map_err(map_wire_err)?;
    }
    if !ty.fields.is_empty() {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for f in &ty.fields {
            encode_field(encoder, f)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !ty.values.is_empty() {
        encoder.u64(5).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for v in &ty.values {
            encode_enum_value(encoder, v)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !ty.reserved_tags.is_empty() {
        encoder.u64(6).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for (start, end) in &ty.reserved_tags {
            encoder.begin_list().map_err(map_wire_err)?;
            encoder.u64(u64::from(*start)).map_err(map_wire_err)?;
            encoder.u64(u64::from(*end)).map_err(map_wire_err)?;
            encoder.end().map_err(map_wire_err)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !ty.reserved_names.is_empty() {
        encoder.u64(7).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for name in &ty.reserved_names {
            encoder.bytes(name.as_bytes()).map_err(map_wire_err)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if ty.deprecated {
        encoder.u64(8).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if ty.allow_alias {
        encoder.u64(9).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if !ty.options.is_empty() {
        encoder.u64(15).map_err(map_wire_err)?;
        encode_options(encoder, &ty.options)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_field(encoder: &mut Encoder<Vec<u8>>, f: &FieldDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.u64(u64::from(f.tag)).map_err(map_wire_err)?;
    encoder.u64(2).map_err(map_wire_err)?;
    encoder.bytes(f.name.as_bytes()).map_err(map_wire_err)?;
    if !f.field_type.is_empty() {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(f.field_type.as_bytes()).map_err(map_wire_err)?;
    }
    if f.repeated {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if let Some(mk) = f.map_key {
        encoder.u64(5).map_err(map_wire_err)?;
        encoder.u64(u64::from(mk as u8)).map_err(map_wire_err)?;
    }
    if f.required {
        encoder.u64(6).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if let Some(def) = &f.default {
        encoder.u64(7).map_err(map_wire_err)?;
        encode_plain_json_value(encoder, def)?;
    }
    if let Some(oneof) = f.oneof.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(8).map_err(map_wire_err)?;
        encoder.bytes(oneof.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(9).map_err(map_wire_err)?;
        encoder.bytes(desc.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(max) = f.max.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(10).map_err(map_wire_err)?;
        encoder.bytes(max.as_bytes()).map_err(map_wire_err)?;
    }
    if f.deprecated {
        encoder.u64(11).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if !f.options.is_empty() {
        encoder.u64(15).map_err(map_wire_err)?;
        encode_options(encoder, &f.options)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_enum_value(encoder: &mut Encoder<Vec<u8>>, v: &EnumValueDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.i64(v.value).map_err(map_wire_err)?;
    encoder.u64(2).map_err(map_wire_err)?;
    encoder.bytes(v.name.as_bytes()).map_err(map_wire_err)?;
    if let Some(desc) = v.description.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(desc.as_bytes()).map_err(map_wire_err)?;
    }
    if v.deprecated {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if !v.options.is_empty() {
        encoder.u64(15).map_err(map_wire_err)?;
        encode_options(encoder, &v.options)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_method(encoder: &mut Encoder<Vec<u8>>, m: &MethodDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.bytes(m.name.as_bytes()).map_err(map_wire_err)?;
    encoder.u64(2).map_err(map_wire_err)?;
    encoder.bytes(m.component.as_bytes()).map_err(map_wire_err)?;
    encoder.u64(3).map_err(map_wire_err)?;
    encoder.bytes(m.method.as_bytes()).map_err(map_wire_err)?;
    if let Some(idx) = m.index {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.u64(u64::from(idx)).map_err(map_wire_err)?;
    }
    if let Some(cidx) = m.component_index {
        encoder.u64(5).map_err(map_wire_err)?;
        encoder.u64(u64::from(cidx)).map_err(map_wire_err)?;
    }
    if !m.summary.is_empty() {
        encoder.u64(6).map_err(map_wire_err)?;
        encoder.bytes(m.summary.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(doc) = m.doc.as_deref().filter(|s| !s.is_empty()) {
        encoder.u64(7).map_err(map_wire_err)?;
        encoder.bytes(doc.as_bytes()).map_err(map_wire_err)?;
    }
    encoder.u64(8).map_err(map_wire_err)?;
    encoder.bytes(m.visibility.as_bytes()).map_err(map_wire_err)?;
    if !m.request.is_empty() {
        encoder.u64(9).map_err(map_wire_err)?;
        encode_shape(encoder, &m.request)?;
    }
    if !m.response.is_empty() {
        encoder.u64(10).map_err(map_wire_err)?;
        encode_shape(encoder, &m.response)?;
    }
    if !m.errors.is_empty() {
        encoder.u64(11).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for err in &m.errors {
            encode_error(encoder, err)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if m.deprecated {
        encoder.u64(12).map_err(map_wire_err)?;
        encoder.bool(true).map_err(map_wire_err)?;
    }
    if !m.options.is_empty() {
        encoder.u64(15).map_err(map_wire_err)?;
        encode_options(encoder, &m.options)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_shape(encoder: &mut Encoder<Vec<u8>>, s: &ShapeDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    if let Some(ty) = s.type_ref.as_deref().filter(|v| !v.is_empty()) {
        encoder.u64(1).map_err(map_wire_err)?;
        encoder.bytes(ty.as_bytes()).map_err(map_wire_err)?;
    }
    if !s.fields.is_empty() {
        encoder.u64(2).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for f in &s.fields {
            encode_field(encoder, f)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if let Some(max) = s.max_encoded_size.as_deref().filter(|v| !v.is_empty()) {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(max.as_bytes()).map_err(map_wire_err)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_error(encoder: &mut Encoder<Vec<u8>>, e: &ErrorDef) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    encoder.u64(1).map_err(map_wire_err)?;
    encoder.bytes(e.name.as_bytes()).map_err(map_wire_err)?;
    if !e.description.is_empty() {
        encoder.u64(2).map_err(map_wire_err)?;
        encoder.bytes(e.description.as_bytes()).map_err(map_wire_err)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn check_depth(depth: usize) -> Result<()> {
    if depth > MAX_SCHEMA_DEPTH {
        bail!("schema CBOR nesting exceeds {MAX_SCHEMA_DEPTH}");
    }
    Ok(())
}

fn decode_array_items<T, F>(val: FlatVal<'_>, depth: usize, mut f: F) -> Result<Vec<T>>
where
    F: FnMut(FlatVal<'_>, usize) -> Result<T>,
{
    check_depth(depth)?;
    if val.kind().map_err(map_wire_err)? != FlatKind::List {
        bail!("schema flat expected list");
    }
    let count = val.len().map_err(map_wire_err)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(f(val.at(i).map_err(map_wire_err)?, depth + 1)?);
    }
    Ok(out)
}

fn decode_options(val: FlatVal<'_>, depth: usize) -> Result<BTreeMap<String, Value>> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = BTreeMap::new();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        out.insert(flat_str(k)?.to_owned(), decode_flat_json_val(v)?);
    }
    Ok(out)
}

fn decode_schema_doc(val: FlatVal<'_>, depth: usize) -> Result<SchemaDoc> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut doc = SchemaDoc {
        format: String::new(),
        ..Default::default()
    };
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => doc.format = flat_str(v)?.to_owned(),
            2 => doc.package = Some(flat_str(v)?.to_owned()),
            3 => doc.version = Some(flat_str(v)?.to_owned()),
            4 => {
                doc.imports =
                    decode_array_items(v, depth + 1, |item, _| Ok(flat_str(item)?.to_owned()))?;
            }
            5 => {
                doc.components = decode_array_items(v, depth + 1, decode_component)?;
            }
            6 => {
                doc.types = decode_array_items(v, depth + 1, decode_typedef)?;
            }
            7 => {
                doc.methods = decode_array_items(v, depth + 1, decode_method)?;
            }
            15 => {
                doc.options = decode_options(v, depth + 1)?;
            }
            _ => {}
        }
    }
    Ok(doc)
}

fn decode_component(val: FlatVal<'_>, depth: usize) -> Result<ComponentDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = ComponentDef::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => out.name = flat_str(v)?.to_owned(),
            2 => out.index = Some(u32::try_from(v.as_u64().map_err(map_wire_err)?)?),
            3 => out.doc = Some(flat_str(v)?.to_owned()),
            4 => out.deprecated = v.as_bool().map_err(map_wire_err)?,
            15 => out.options = decode_options(v, depth + 1)?,
            _ => {}
        }
    }
    Ok(out)
}

fn decode_typedef(val: FlatVal<'_>, depth: usize) -> Result<TypeDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = TypeDef::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => {
                out.kind = match v.kind().map_err(map_wire_err)? {
                    FlatKind::Bytes => TypeKind::from_str(flat_str(v)?)?,
                    FlatKind::Uint => TypeKind::from_u64(v.as_u64().map_err(map_wire_err)?)?,
                    other => bail!("unexpected typedef kind {other:?}"),
                };
            }
            2 => out.name = flat_str(v)?.to_owned(),
            3 => out.doc = Some(flat_str(v)?.to_owned()),
            4 => out.fields = decode_array_items(v, depth + 1, decode_field)?,
            5 => out.values = decode_array_items(v, depth + 1, decode_enum_value)?,
            6 => {
                out.reserved_tags = decode_array_items(v, depth + 1, |item, _| {
                    if item.kind().map_err(map_wire_err)? != FlatKind::List
                        || item.len().map_err(map_wire_err)? != 2
                    {
                        bail!("reserved_tags range must have 2 elements");
                    }
                    let start = u32::try_from(item.at(0).map_err(map_wire_err)?.as_u64().map_err(map_wire_err)?)?;
                    let end = u32::try_from(item.at(1).map_err(map_wire_err)?.as_u64().map_err(map_wire_err)?)?;
                    Ok((start, end))
                })?;
            }
            7 => {
                out.reserved_names =
                    decode_array_items(v, depth + 1, |item, _| Ok(flat_str(item)?.to_owned()))?;
            }
            8 => out.deprecated = v.as_bool().map_err(map_wire_err)?,
            9 => out.allow_alias = v.as_bool().map_err(map_wire_err)?,
            15 => out.options = decode_options(v, depth + 1)?,
            _ => {}
        }
    }
    Ok(out)
}

fn decode_field(val: FlatVal<'_>, depth: usize) -> Result<FieldDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = FieldDef::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => out.tag = u32::try_from(v.as_u64().map_err(map_wire_err)?)?,
            2 => out.name = flat_str(v)?.to_owned(),
            3 => out.field_type = flat_str(v)?.to_owned(),
            4 => out.repeated = v.as_bool().map_err(map_wire_err)?,
            5 => {
                out.map_key = Some(match v.kind().map_err(map_wire_err)? {
                    FlatKind::Bytes => MapKeyKind::from_str(flat_str(v)?)?,
                    FlatKind::Uint => MapKeyKind::from_u64(v.as_u64().map_err(map_wire_err)?)?,
                    other => bail!("unexpected map_key {other:?}"),
                });
            }
            6 => out.required = v.as_bool().map_err(map_wire_err)?,
            7 => out.default = Some(decode_flat_json_val(v)?),
            8 => out.oneof = Some(flat_str(v)?.to_owned()),
            9 => out.description = Some(flat_str(v)?.to_owned()),
            10 => out.max = Some(flat_str(v)?.to_owned()),
            11 => out.deprecated = v.as_bool().map_err(map_wire_err)?,
            15 => out.options = decode_options(v, depth + 1)?,
            _ => {}
        }
    }
    Ok(out)
}

fn decode_enum_value(val: FlatVal<'_>, depth: usize) -> Result<EnumValueDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = EnumValueDef::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => out.value = v.as_i64().map_err(map_wire_err)?,
            2 => out.name = flat_str(v)?.to_owned(),
            3 => out.description = Some(flat_str(v)?.to_owned()),
            4 => out.deprecated = v.as_bool().map_err(map_wire_err)?,
            15 => out.options = decode_options(v, depth + 1)?,
            _ => {}
        }
    }
    Ok(out)
}

fn decode_method(val: FlatVal<'_>, depth: usize) -> Result<MethodDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = MethodDef::default();
    let mut saw_component = false;
    let mut saw_method = false;
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => out.name = flat_str(v)?.to_owned(),
            2 => {
                out.component = flat_str(v)?.to_owned();
                saw_component = true;
            }
            3 => {
                out.method = flat_str(v)?.to_owned();
                saw_method = true;
            }
            4 => out.index = Some(u32::try_from(v.as_u64().map_err(map_wire_err)?)?),
            5 => out.component_index = Some(u32::try_from(v.as_u64().map_err(map_wire_err)?)?),
            6 => out.summary = flat_str(v)?.to_owned(),
            7 => out.doc = Some(flat_str(v)?.to_owned()),
            8 => out.visibility = flat_str(v)?.to_owned(),
            9 => out.request = decode_shape(v, depth + 1)?,
            10 => out.response = decode_shape(v, depth + 1)?,
            11 => out.errors = decode_array_items(v, depth + 1, decode_error)?,
            12 => out.deprecated = v.as_bool().map_err(map_wire_err)?,
            15 => out.options = decode_options(v, depth + 1)?,
            _ => {}
        }
    }
    if !saw_component || !saw_method {
        let (comp, meth) = out.name.split_once('.').unwrap_or(("", out.name.as_str()));
        if !saw_component {
            out.component = comp.to_owned();
        }
        if !saw_method {
            out.method = meth.to_owned();
        }
    }
    Ok(out)
}

fn decode_shape(val: FlatVal<'_>, depth: usize) -> Result<ShapeDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = ShapeDef::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => out.type_ref = Some(flat_str(v)?.to_owned()),
            2 => out.fields = decode_array_items(v, depth + 1, decode_field)?,
            3 => out.max_encoded_size = Some(flat_str(v)?.to_owned()),
            _ => {}
        }
    }
    Ok(out)
}

fn decode_error(val: FlatVal<'_>, depth: usize) -> Result<ErrorDef> {
    check_depth(depth)?;
    let count = flat_map_len(val)?;
    let mut out = ErrorDef::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
        match k.as_u64().map_err(map_wire_err)? {
            1 => out.name = flat_str(v)?.to_owned(),
            2 => out.description = flat_str(v)?.to_owned(),
            _ => {}
        }
    }
    Ok(out)
}

// ============================================================================
// JSON Conversion (`fval-schema/1`)
// ============================================================================

impl SchemaDoc {
    /// Serialize as canonical `fval-schema/1` JSON.
    pub fn to_json_value(&self) -> Value {
        let mut root = Map::new();
        root.insert("format".to_owned(), Value::String(SCHEMA_FORMAT.to_owned()));
        if let Some(pkg) = self.package.as_deref().filter(|s| !s.is_empty()) {
            root.insert("package".to_owned(), Value::String(pkg.to_owned()));
        }
        if let Some(ver) = self.version.as_deref().filter(|s| !s.is_empty()) {
            root.insert("version".to_owned(), Value::String(ver.to_owned()));
        }
        if !self.imports.is_empty() {
            root.insert(
                "imports".to_owned(),
                Value::Array(self.imports.iter().cloned().map(Value::String).collect()),
            );
        }
        root.insert(
            "components".to_owned(),
            Value::Array(self.components.iter().map(component_to_json).collect()),
        );
        root.insert(
            "types".to_owned(),
            Value::Array(self.types.iter().map(typedef_to_json).collect()),
        );
        root.insert(
            "methods".to_owned(),
            Value::Array(self.methods.iter().map(method_to_json).collect()),
        );
        if !self.options.is_empty() {
            root.insert("options".to_owned(), options_to_json(&self.options));
        }
        Value::Object(root)
    }

    /// Parse a canonical `fval-schema/1` JSON document.
    pub fn from_json_value(value: &Value) -> Result<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| anyhow!("schema document must be a JSON object"))?;
        let format = obj
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("schema catalog missing format"))?;
        if format != SCHEMA_FORMAT {
            bail!("unsupported schema catalog format {format:?}");
        }

        let mut options = parse_options_map(obj.get("options"));
        lift_x_options(obj, &[], &mut options);

        let package = obj
            .get("package")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = obj
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let imports = obj
            .get("imports")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let components = obj
            .get("components")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(component_from_json).collect())
            .unwrap_or_default();

        let mut types = Vec::new();
        if let Some(arr) = obj.get("types").and_then(Value::as_array) {
            for ty in arr {
                if let Some(parsed) = typedef_from_json(ty)? {
                    types.push(parsed);
                }
            }
        }

        let methods_arr = obj
            .get("methods")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("api catalog missing methods array"))?;
        let mut methods = Vec::with_capacity(methods_arr.len());
        for m in methods_arr {
            if let Some(parsed) = method_from_json(m)? {
                methods.push(parsed);
            }
        }

        Ok(Self {
            format: SCHEMA_FORMAT.to_owned(),
            package,
            version,
            imports,
            components,
            types,
            methods,
            options,
        })
    }
}

fn options_to_json(options: &BTreeMap<String, Value>) -> Value {
    Value::Object(
        options
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

fn parse_options_map(value: Option<&Value>) -> BTreeMap<String, Value> {
    value
        .and_then(Value::as_object)
        .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

fn lift_x_options(
    obj: &Map<String, Value>,
    known_mappings: &[(&str, &str)],
    options: &mut BTreeMap<String, Value>,
) {
    for &(src, dst) in known_mappings {
        if let Some(v) = obj.get(src)
            && !v.is_null()
        {
            options.entry(dst.to_owned()).or_insert_with(|| v.clone());
        }
    }
    for (k, v) in obj {
        if let Some(stripped) = k.strip_prefix("x-")
            && !v.is_null()
            && !known_mappings.iter().any(|&(src, _)| src == k)
        {
            options
                .entry(stripped.to_owned())
                .or_insert_with(|| v.clone());
        }
    }
}

fn component_to_json(c: &ComponentDef) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(c.name.clone()));
    if let Some(idx) = c.index {
        obj.insert("index".to_owned(), Value::from(idx));
    }
    if let Some(doc) = c.doc.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("doc".to_owned(), Value::String(doc.to_owned()));
    }
    if c.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !c.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&c.options));
    }
    Value::Object(obj)
}

fn component_from_json(v: &Value) -> Option<ComponentDef> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_owned();
    let index = obj
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let doc = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(obj, &[("x-c", "c"), ("x-proto", "proto")], &mut options);
    Some(ComponentDef {
        name,
        index,
        doc,
        deprecated,
        options,
    })
}

fn typedef_to_json(ty: &TypeDef) -> Value {
    let mut obj = Map::new();
    obj.insert("kind".to_owned(), Value::String(ty.kind.as_str().to_owned()));
    obj.insert("name".to_owned(), Value::String(ty.name.clone()));
    if let Some(doc) = ty.doc.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("doc".to_owned(), Value::String(doc.to_owned()));
    }
    if !ty.fields.is_empty() || ty.kind != TypeKind::Enum {
        obj.insert(
            "fields".to_owned(),
            Value::Array(ty.fields.iter().map(field_to_json).collect()),
        );
    }
    if !ty.values.is_empty() || ty.kind == TypeKind::Enum {
        obj.insert(
            "values".to_owned(),
            Value::Array(ty.values.iter().map(enum_value_to_json).collect()),
        );
    }
    if !ty.reserved_tags.is_empty() {
        obj.insert(
            "reserved_tags".to_owned(),
            Value::Array(
                ty.reserved_tags
                    .iter()
                    .map(|(s, e)| json!([s, e]))
                    .collect(),
            ),
        );
    }
    if !ty.reserved_names.is_empty() {
        obj.insert(
            "reserved_names".to_owned(),
            Value::Array(
                ty.reserved_names
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    if ty.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if ty.allow_alias {
        obj.insert("allow_alias".to_owned(), Value::Bool(true));
    }
    if !ty.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&ty.options));
    }
    Value::Object(obj)
}

fn typedef_from_json(v: &Value) -> Result<Option<TypeDef>> {
    let Some(obj) = v.as_object() else {
        return Ok(None);
    };
    let Some(kind_val) = obj.get("kind") else {
        return Ok(None);
    };
    let kind = match kind_val {
        Value::String(s) => TypeKind::from_str(s)?,
        Value::Number(n) => TypeKind::from_u64(n.as_u64().context("invalid TypeKind")?)?,
        _ => return Ok(None),
    };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let doc = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let fields = obj
        .get("fields")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(field_from_json).collect())
        .unwrap_or_default();
    let values = obj
        .get("values")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(enum_value_from_json).collect())
        .unwrap_or_default();
    let reserved_tags = obj
        .get("reserved_tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let pair = item.as_array()?;
                    let start = u32::try_from(pair.first()?.as_u64()?).ok()?;
                    let end = u32::try_from(pair.get(1)?.as_u64()?).ok()?;
                    Some((start, end))
                })
                .collect()
        })
        .unwrap_or_default();
    let reserved_names = obj
        .get("reserved_names")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_alias = obj
        .get("allow_alias")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(obj, &[("x-c", "c"), ("x-proto", "proto")], &mut options);

    Ok(Some(TypeDef {
        kind,
        name: name.to_owned(),
        doc,
        fields,
        values,
        reserved_tags,
        reserved_names,
        deprecated,
        allow_alias,
        options,
    }))
}

fn field_to_json(f: &FieldDef) -> Value {
    let mut obj = Map::new();
    obj.insert("tag".to_owned(), Value::from(f.tag));
    obj.insert("name".to_owned(), Value::String(f.name.clone()));
    if !f.field_type.is_empty() {
        obj.insert("type".to_owned(), Value::String(f.field_type.clone()));
    }
    if f.repeated {
        obj.insert("repeated".to_owned(), Value::Bool(true));
    }
    if let Some(mk) = f.map_key {
        obj.insert("map_key".to_owned(), Value::String(mk.as_str().to_owned()));
    }
    if f.required {
        obj.insert("required".to_owned(), Value::Bool(true));
    }
    if let Some(def) = &f.default {
        obj.insert("default".to_owned(), def.clone());
    }
    if let Some(oneof) = f.oneof.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("oneof".to_owned(), Value::String(oneof.to_owned()));
    }
    if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if let Some(max) = f.max.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("max".to_owned(), Value::String(max.to_owned()));
    }
    if f.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !f.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&f.options));
    }
    Value::Object(obj)
}

fn parse_field_type_expr(
    raw_type: &str,
    explicit_repeated: Option<bool>,
    explicit_map_key: Option<MapKeyKind>,
) -> (String, bool, Option<MapKeyKind>) {
    if explicit_repeated.is_some() || explicit_map_key.is_some() {
        return (
            raw_type.to_owned(),
            explicit_repeated.unwrap_or(false),
            explicit_map_key,
        );
    }
    if let Some(elem) = raw_type.strip_suffix("[]") {
        let elem = if elem.is_empty() { "string" } else { elem };
        return (elem.to_owned(), true, None);
    }
    if let Some(inner) = raw_type
        .strip_prefix("map<")
        .and_then(|s| s.strip_suffix('>'))
        && let Some((k, v)) = inner.split_once(',')
    {
        let k = k.trim();
        let v = v.trim();
        let mk = match k {
            "bool" => Some(MapKeyKind::Bool),
            "string" => Some(MapKeyKind::String),
            "int" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32" | "u64" | "sint32"
            | "sint64" | "fixed32" | "fixed64" | "sfixed32" | "sfixed64" => Some(MapKeyKind::Int),
            _ => None,
        };
        if let Some(mk) = mk {
            let val_type = if v.is_empty() { "string" } else { v };
            return (val_type.to_owned(), false, Some(mk));
        }
    }
    (raw_type.to_owned(), false, None)
}

fn field_from_json(v: &Value) -> Option<FieldDef> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_owned();
    let tag = obj
        .get("tag")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())?;
    let raw_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let explicit_repeated = obj.get("repeated").and_then(Value::as_bool);
    let explicit_map_key = obj.get("map_key").and_then(|mk| match mk {
        Value::String(s) => MapKeyKind::from_str(s).ok(),
        Value::Number(n) => n.as_u64().and_then(|u| MapKeyKind::from_u64(u).ok()),
        _ => None,
    });
    let (field_type, repeated, map_key) =
        parse_field_type_expr(raw_type, explicit_repeated, explicit_map_key);
    let required = obj
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default = obj.get("default").cloned();
    let oneof = obj
        .get("oneof")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let max = obj
        .get("max")
        .and_then(|m| match m {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(
        obj,
        &[
            ("x-c", "c"),
            ("x-proto", "proto"),
            ("cbor_type", "cbor"),
            ("format", "format"),
            ("title", "title"),
        ],
        &mut options,
    );

    Some(FieldDef {
        tag,
        name,
        field_type,
        repeated,
        map_key,
        required,
        default,
        oneof,
        description,
        max,
        deprecated,
        options,
    })
}

fn enum_value_to_json(ev: &EnumValueDef) -> Value {
    let mut obj = Map::new();
    obj.insert("value".to_owned(), Value::from(ev.value));
    obj.insert("name".to_owned(), Value::String(ev.name.clone()));
    if let Some(desc) = ev.description.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if ev.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !ev.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&ev.options));
    }
    Value::Object(obj)
}

fn enum_value_from_json(v: &Value) -> Option<EnumValueDef> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_owned();
    let value = obj
        .get("value")
        .and_then(|val| val.as_i64().or_else(|| val.as_u64().and_then(|u| i64::try_from(u).ok())))?;
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(obj, &[], &mut options);
    Some(EnumValueDef {
        value,
        name,
        description,
        deprecated,
        options,
    })
}

fn method_to_json(m: &MethodDef) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(m.name.clone()));
    obj.insert("component".to_owned(), Value::String(m.component.clone()));
    obj.insert("method".to_owned(), Value::String(m.method.clone()));
    if let Some(idx) = m.index {
        obj.insert("index".to_owned(), Value::from(idx));
    }
    if let Some(cidx) = m.component_index {
        obj.insert("component_index".to_owned(), Value::from(cidx));
    }
    obj.insert("summary".to_owned(), Value::String(m.summary.clone()));
    if let Some(doc) = m.doc.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("doc".to_owned(), Value::String(doc.to_owned()));
    }
    obj.insert("visibility".to_owned(), Value::String(m.visibility.clone()));
    obj.insert("request".to_owned(), shape_to_json(&m.request));
    obj.insert("response".to_owned(), shape_to_json(&m.response));
    if !m.errors.is_empty() {
        obj.insert(
            "errors".to_owned(),
            Value::Array(
                m.errors
                    .iter()
                    .map(|e| json!({"name": e.name, "description": e.description}))
                    .collect(),
            ),
        );
    }
    if m.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !m.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&m.options));
    }
    Value::Object(obj)
}

fn method_from_json(v: &Value) -> Result<Option<MethodDef>> {
    let Some(obj) = v.as_object() else {
        return Ok(None);
    };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let (default_comp, default_meth) = name.split_once('.').unwrap_or(("", name));
    let component = obj
        .get("component")
        .and_then(Value::as_str)
        .unwrap_or(default_comp)
        .to_owned();
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or(default_meth)
        .to_owned();
    let index = obj
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let component_index = obj
        .get("component_index")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let doc = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let visibility = obj
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or("public")
        .to_owned();
    let request = shape_from_json(obj.get("request"));
    let response = shape_from_json(obj.get("response"));
    let errors = obj
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    let eobj = e.as_object()?;
                    Some(ErrorDef {
                        name: eobj.get("name")?.as_str()?.to_owned(),
                        description: eobj
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(
        obj,
        &[
            ("ui", "ui"),
            ("execution", "execution"),
            ("recommended_timeout", "timeout"),
            ("access", "access"),
            ("tier", "tier"),
            ("standard_errors", "standard_errors"),
            ("title", "title"),
            ("x-c", "c"),
            ("x-proto", "proto"),
        ],
        &mut options,
    );

    Ok(Some(MethodDef {
        name: name.to_owned(),
        component,
        method,
        index,
        component_index,
        summary,
        doc,
        visibility,
        request,
        response,
        errors,
        deprecated,
        options,
    }))
}

fn shape_to_json(s: &ShapeDef) -> Value {
    let mut obj = Map::new();
    if let Some(ty) = s.type_ref.as_deref().filter(|v| !v.is_empty()) {
        obj.insert("type".to_owned(), Value::String(ty.to_owned()));
    } else {
        obj.insert(
            "fields".to_owned(),
            Value::Array(s.fields.iter().map(field_to_json).collect()),
        );
    }
    if let Some(max) = s.max_encoded_size.as_deref().filter(|v| !v.is_empty()) {
        obj.insert(
            "max_encoded_size".to_owned(),
            Value::String(max.to_owned()),
        );
    }
    Value::Object(obj)
}

fn shape_from_json(v: Option<&Value>) -> ShapeDef {
    let Some(obj) = v.and_then(Value::as_object) else {
        return ShapeDef::default();
    };
    let type_ref = obj
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let fields = obj
        .get("fields")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(field_from_json).collect())
        .unwrap_or_default();
    let max_encoded_size = obj
        .get("max_encoded_size")
        .and_then(|m| match m {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    ShapeDef {
        type_ref,
        fields,
        max_encoded_size,
    }
}

// ============================================================================
// MCP / UI `tools.json` Conversion
// ============================================================================

impl SchemaDoc {
    /// Project this schema into the MCP/UI `tools.json` descriptor array.
    pub fn to_tools_json(&self) -> Vec<Value> {
        let mut comp_ids: BTreeMap<&str, u32> = BTreeMap::new();
        for c in &self.components {
            if let Some(idx) = c.index {
                comp_ids.insert(c.name.as_str(), idx);
            }
        }
        let mut types_by_name: BTreeMap<&str, &TypeDef> = BTreeMap::new();
        for ty in &self.types {
            types_by_name.insert(ty.name.as_str(), ty);
        }

        let mut tools = Vec::new();
        for m in &self.methods {
            if m.visibility != "public" {
                continue;
            }
            let (default_comp, default_meth) = m.name.split_once('.').unwrap_or(("", m.name.as_str()));
            let comp = m.component.as_str();
            let meth = m.method.as_str();

            let mut tool = Map::new();
            tool.insert("name".to_owned(), Value::String(m.name.clone()));
            tool.insert("description".to_owned(), Value::String(m.summary.clone()));
            if let Some(cidx) = m.component_index.or_else(|| comp_ids.get(comp).copied()) {
                tool.insert("x-component-index".to_owned(), Value::from(cidx));
            } else if comp != default_comp {
                tool.insert(
                    "x-component-index".to_owned(),
                    Value::String(comp.to_owned()),
                );
            }
            if let Some(midx) = m.index {
                tool.insert("x-method-index".to_owned(), Value::from(midx));
            } else if meth != default_meth {
                tool.insert("x-method-index".to_owned(), Value::String(meth.to_owned()));
            }
            if m.deprecated {
                tool.insert("deprecated".to_owned(), Value::Bool(true));
            }
            if !m.errors.is_empty() {
                tool.insert(
                    "x-errors".to_owned(),
                    Value::Array(
                        m.errors
                            .iter()
                            .map(|e| json!({"name": e.name, "description": e.description}))
                            .collect(),
                    ),
                );
            }
            project_method_options(&m.options, &mut tool);

            let mut visited = HashSet::new();
            tool.insert(
                "inputSchema".to_owned(),
                shape_to_tools_schema(&m.request, &types_by_name, &mut visited),
            );
            visited.clear();
            tool.insert(
                "outputSchema".to_owned(),
                shape_to_tools_schema(&m.response, &types_by_name, &mut visited),
            );
            tools.push(Value::Object(tool));
        }
        tools
    }

    /// Convert a `tools.json` tool array into a `SchemaDoc` (`fval-schema/1`).
    pub fn from_tools_json(component: &str, tools: &[Value]) -> Self {
        let parse_index_override = |value: Option<&Value>, fallback: &str| -> (String, Option<u32>) {
            match value {
                Some(Value::Number(num)) => num
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .map(|idx| (fallback.to_owned(), Some(idx)))
                    .unwrap_or_else(|| (fallback.to_owned(), None)),
                Some(Value::String(s)) => {
                    if let Some(idx) = s
                        .strip_prefix('@')
                        .and_then(|rest| rest.parse::<u32>().ok())
                    {
                        (fallback.to_owned(), Some(idx))
                    } else {
                        (s.clone(), None)
                    }
                }
                _ => (fallback.to_owned(), None),
            }
        };

        let mut comp_ids: BTreeMap<String, u32> = BTreeMap::new();
        let mut comp_conflicts: HashSet<String> = HashSet::new();
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let (default_comp, _) = name.split_once('.').unwrap_or(("", name));
            let (wire_comp, cidx) = parse_index_override(
                tool.get("x-component-index"),
                default_comp,
            );
            if wire_comp.is_empty() || comp_conflicts.contains(&wire_comp) {
                continue;
            }
            match (comp_ids.get(&wire_comp).copied(), cidx) {
                (None, Some(idx)) => {
                    comp_ids.insert(wire_comp, idx);
                }
                (Some(prev), Some(idx)) if prev == idx => {}
                (Some(_), _) => {
                    comp_ids.remove(&wire_comp);
                    comp_conflicts.insert(wire_comp);
                }
                (None, None) => {
                    comp_conflicts.insert(wire_comp);
                }
            }
        }

        let mut types: Vec<TypeDef> = Vec::new();
        let mut type_names: HashSet<String> = HashSet::new();
        let mut methods: Vec<MethodDef> = Vec::with_capacity(tools.len());

        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let (default_comp, default_meth) = name.split_once('.').unwrap_or(("", name));
            let (comp, cidx) = parse_index_override(
                tool.get("x-component-index"),
                default_comp,
            );
            let component_index = cidx.filter(|&id| {
                comp.is_empty() || comp_ids.get(&comp).copied() != Some(id)
            });
            let (meth, index) = parse_index_override(
                tool.get("x-method-index"),
                default_meth,
            );
            let summary = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let deprecated = tool
                .get("deprecated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let errors = tool
                .get("x-errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| {
                            let obj = e.as_object()?;
                            Some(ErrorDef {
                                name: obj.get("name")?.as_str()?.to_owned(),
                                description: obj
                                    .get("description")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let mut options = BTreeMap::new();
            if let Some(obj) = tool.as_object() {
                lift_x_options(
                    obj,
                    &[
                        ("x-ui-visibility", "ui"),
                        ("x-execution", "execution"),
                        ("x-recommended-timeout", "timeout"),
                        ("x-access", "access"),
                        ("x-tier", "tier"),
                        ("x-standard-errors", "standard_errors"),
                        ("title", "title"),
                        ("x-c", "c"),
                        ("x-proto", "proto"),
                    ],
                    &mut options,
                );
                options.remove("component-index");
                options.remove("method-index");
                options.remove("errors");
            }

            let request = shape_from_tools_schema(
                name,
                tool.get("inputSchema"),
                &mut types,
                &mut type_names,
            );
            let response = shape_from_tools_schema(
                &format!("{name}_response"),
                tool.get("outputSchema"),
                &mut types,
                &mut type_names,
            );

            methods.push(MethodDef {
                name: name.to_owned(),
                component: comp.to_owned(),
                method: meth.to_owned(),
                index,
                component_index,
                summary,
                doc: None,
                visibility: "public".to_owned(),
                request,
                response,
                errors,
                deprecated,
                options,
            });
        }

        let components = if comp_ids.is_empty() {
            vec![ComponentDef {
                name: component.to_owned(),
                ..Default::default()
            }]
        } else {
            comp_ids
                .into_iter()
                .map(|(name, index)| ComponentDef {
                    name,
                    index: Some(index),
                    ..Default::default()
                })
                .collect()
        };

        Self {
            format: SCHEMA_FORMAT.to_owned(),
            package: None,
            version: None,
            imports: Vec::new(),
            components,
            types,
            methods,
            options: BTreeMap::new(),
        }
    }
}

fn project_method_options(options: &BTreeMap<String, Value>, dst: &mut Map<String, Value>) {
    for (k, v) in options {
        let key = match k.as_str() {
            "ui" => "x-ui-visibility".to_owned(),
            "timeout" => "x-recommended-timeout".to_owned(),
            "tier" => "x-tier".to_owned(),
            "access" => "x-access".to_owned(),
            "execution" => "x-execution".to_owned(),
            "standard_errors" => "x-standard-errors".to_owned(),
            "title" => "title".to_owned(),
            other if other.starts_with("x-") => other.to_owned(),
            other => format!("x-{other}"),
        };
        dst.insert(key, v.clone());
    }
}

fn project_field_options(options: &BTreeMap<String, Value>, dst: &mut Map<String, Value>) {
    for (k, v) in options {
        let key = match k.as_str() {
            "fval-type" => "x-fval-type".to_owned(),
            "title" => "title".to_owned(),
            "format" => "format".to_owned(),
            other if other.starts_with("x-") => other.to_owned(),
            other => format!("x-{other}"),
        };
        dst.entry(key).or_insert_with(|| v.clone());
    }
}

fn shape_to_tools_schema(
    shape: &ShapeDef,
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Value {
    let fields = if let Some(tname) = shape.type_ref.as_deref().filter(|s| !s.is_empty()) {
        types
            .get(tname)
            .filter(|ty| ty.kind != TypeKind::Enum)
            .map(|ty| ty.fields.as_slice())
            .unwrap_or(&[])
    } else {
        shape.fields.as_slice()
    };
    let mut out = fields_to_tools_object(fields, types, visited);
    if let Some(max) = &shape.max_encoded_size {
        out["x-max-encoded-size"] = Value::String(max.clone());
    }
    out
}

fn fields_to_tools_object(
    fields: &[FieldDef],
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for f in fields {
        if f.required {
            required.push(Value::String(f.name.clone()));
        }
        properties.insert(
            f.name.clone(),
            field_to_tools_property(f, types, visited),
        );
    }
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

fn scalar_or_type_schema(
    ftype: &str,
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Map<String, Value> {
    let mut obj = Map::new();
    if let Some(ty) = types.get(ftype) {
        match ty.kind {
            TypeKind::Enum => {
                obj.insert("type".to_owned(), Value::String("string".to_owned()));
                obj.insert(
                    "enum".to_owned(),
                    Value::Array(ty.values.iter().map(|ev| Value::String(ev.name.clone())).collect()),
                );
                let mut val_map = Map::new();
                for ev in &ty.values {
                    val_map.insert(ev.name.clone(), Value::from(ev.value));
                }
                obj.insert(
                    "x-fval-type".to_owned(),
                    Value::String("enum".to_owned()),
                );
                obj.insert("x-enum-values".to_owned(), Value::Object(val_map));
            }
            TypeKind::Record | TypeKind::Row => {
                obj.insert("type".to_owned(), Value::String("object".to_owned()));
                if visited.len() < MAX_EXPAND_DEPTH && visited.insert(ty.name.clone()) {
                    let sub = fields_to_tools_object(&ty.fields, types, visited);
                    if let Some(props) = sub.get("properties") {
                        obj.insert("properties".to_owned(), props.clone());
                    }
                    if let Some(req) = sub.get("required") {
                        obj.insert("required".to_owned(), req.clone());
                    }
                    visited.remove(&ty.name);
                }
            }
        }
    } else {
        obj.insert(
            "type".to_owned(),
            Value::String(api_json_type(ftype).to_owned()),
        );
    }
    obj
}

fn field_to_tools_property(
    f: &FieldDef,
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Value {
    let ftype = if f.field_type.is_empty() {
        "string"
    } else {
        f.field_type.as_str()
    };
    let mut prop = Map::new();
    let proto_type = if let Some(mk) = f.map_key {
        let items = Value::Object(scalar_or_type_schema(ftype, types, visited));
        prop.insert("type".to_owned(), Value::String("object".to_owned()));
        prop.insert(
            "x-map-key".to_owned(),
            Value::String(mk.as_str().to_owned()),
        );
        prop.insert("additionalProperties".to_owned(), items);
        format!("map<{},{}>", mk.as_str(), ftype)
    } else if f.repeated {
        let items = Value::Object(scalar_or_type_schema(ftype, types, visited));
        prop.insert("type".to_owned(), Value::String("array".to_owned()));
        prop.insert("items".to_owned(), items);
        format!("{ftype}[]")
    } else {
        prop = scalar_or_type_schema(ftype, types, visited);
        ftype.to_owned()
    };

    prop.insert("x-protobuf-index".to_owned(), Value::from(f.tag));
    if !f.field_type.is_empty() || f.repeated || f.map_key.is_some() {
        prop.insert("x-protobuf-type".to_owned(), Value::String(proto_type));
    }
    if let Some(oneof) = f.oneof.as_deref().filter(|s| !s.is_empty()) {
        prop.insert("x-oneof".to_owned(), Value::String(oneof.to_owned()));
    }
    if f.deprecated {
        prop.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
        prop.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if let Some(def) = &f.default {
        prop.insert("default".to_owned(), def.clone());
    }
    if let Some(max) = f.max.as_deref().filter(|s| !s.is_empty()) {
        prop.insert("x-max".to_owned(), Value::String(max.to_owned()));
    }
    project_field_options(&f.options, &mut prop);
    Value::Object(prop)
}

fn shape_from_tools_schema(
    scope: &str,
    schema: Option<&Value>,
    types: &mut Vec<TypeDef>,
    type_names: &mut HashSet<String>,
) -> ShapeDef {
    let Some(shape) = schema.and_then(Value::as_object) else {
        return ShapeDef::default();
    };
    let fields = fields_from_tools_object(scope, shape, types, type_names);
    let max_encoded_size = shape
        .get("x-max-encoded-size")
        .and_then(|m| match m {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    ShapeDef {
        type_ref: None,
        fields,
        max_encoded_size,
    }
}

fn unique_type_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn fields_from_tools_object(
    scope: &str,
    shape: &Map<String, Value>,
    types: &mut Vec<TypeDef>,
    type_names: &mut HashSet<String>,
) -> Vec<FieldDef> {
    let required_set: HashSet<&str> = shape
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(props) = shape.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };

    let mut fields = Vec::new();
    for (fname, prop_val) in props {
        let Some(prop) = prop_val.as_object() else {
            continue;
        };
        let Some(tag) = prop
            .get("x-protobuf-index")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            continue;
        };

        let mut repeated = false;
        let mut map_key = None;
        let mut options = BTreeMap::new();
        lift_x_options(
            prop,
            &[
                ("x-c", "c"),
                ("x-proto", "proto"),
                ("x-fval-type", "fval-type"),
                ("format", "format"),
                ("title", "title"),
            ],
            &mut options,
        );
        for remove_key in [
            "protobuf-index",
            "protobuf-type",
            "enum-values",
            "max",
            "oneof",
            "map-key",
        ] {
            options.remove(remove_key);
        }

        let clean_scope = format!(
            "{}_{}",
            scope.replace(['.', '/'], "_"),
            fname.replace(['.', '/'], "_")
        );
        let field_type = if let Some(vals) = prop
            .get("x-enum-values")
            .and_then(Value::as_object)
        {
            options.remove("fval-type");
            let enum_name = unique_type_name(&clean_scope, type_names);
            let mut entries: Vec<EnumValueDef> = vals
                .iter()
                .filter_map(|(k, v)| {
                    v.as_i64()
                        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                        .map(|num| EnumValueDef {
                            value: num,
                            name: k.clone(),
                            ..Default::default()
                        })
                })
                .collect();
            entries.sort_by_key(|ev| ev.value);
            types.push(TypeDef {
                kind: TypeKind::Enum,
                name: enum_name.clone(),
                values: entries,
                ..Default::default()
            });
            enum_name
        } else if prop
            .get("additionalProperties")
            .and_then(Value::as_object)
            .is_some()
        {
            let mk = match prop.get("x-map-key").and_then(Value::as_str) {
                Some("int") => MapKeyKind::Int,
                Some("bool") => MapKeyKind::Bool,
                _ => MapKeyKind::String,
            };
            map_key = Some(mk);
            let add_obj = prop
                .get("additionalProperties")
                .and_then(Value::as_object)
                .expect("checked above");
            tools_subschema_type(&clean_scope, add_obj, types, type_names)
        } else if let Some(items_obj) = prop.get("items").and_then(Value::as_object) {
            repeated = true;
            tools_subschema_type(&clean_scope, items_obj, types, type_names)
        } else if prop
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|p| !p.is_empty())
        {
            let nested_name = unique_type_name(&clean_scope, type_names);
            let nested_fields = fields_from_tools_object(&nested_name, prop, types, type_names);
            types.push(TypeDef {
                kind: TypeKind::Record,
                name: nested_name.clone(),
                fields: nested_fields,
                ..Default::default()
            });
            nested_name
        } else if let Some(ptype) = prop.get("x-protobuf-type").and_then(Value::as_str) {
            let (base, rep, mk) = parse_field_type_expr(ptype, None, None);
            repeated = rep;
            map_key = mk;
            base
        } else if let Some(hint) = prop
            .get("x-fval-type")
            .and_then(Value::as_str)
        {
            match hint {
                "hex" => "bytes".to_owned(),
                "text" => "string".to_owned(),
                other => other.to_owned(),
            }
        } else {
            match prop.get("type").and_then(Value::as_str) {
                Some("boolean") => "bool".to_owned(),
                Some("integer") => "i64".to_owned(),
                Some("number") => "f64".to_owned(),
                Some("array") => {
                    repeated = true;
                    "string".to_owned()
                }
                Some("object") => "object".to_owned(),
                _ => "string".to_owned(),
            }
        };

        fields.push(FieldDef {
            tag,
            name: fname.clone(),
            field_type,
            repeated,
            map_key,
            required: required_set.contains(fname.as_str()),
            default: prop.get("default").cloned(),
            oneof: prop
                .get("x-oneof")
                .and_then(Value::as_str)
                .map(str::to_owned),
            description: prop
                .get("description")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            max: prop
                .get("x-max")
                .and_then(|m| match m {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty()),
            deprecated: prop
                .get("deprecated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            options,
        });
    }
    fields.sort_by_key(|f| f.tag);
    fields
}

fn tools_subschema_type(
    scope: &str,
    sub: &Map<String, Value>,
    types: &mut Vec<TypeDef>,
    type_names: &mut HashSet<String>,
) -> String {
    if let Some(vals) = sub
        .get("x-enum-values")
        .and_then(Value::as_object)
    {
        let enum_name = unique_type_name(scope, type_names);
        let mut entries: Vec<EnumValueDef> = vals
            .iter()
            .filter_map(|(k, v)| {
                v.as_i64()
                    .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                    .map(|num| EnumValueDef {
                        value: num,
                        name: k.clone(),
                        ..Default::default()
                    })
            })
            .collect();
        entries.sort_by_key(|ev| ev.value);
        types.push(TypeDef {
            kind: TypeKind::Enum,
            name: enum_name.clone(),
            values: entries,
            ..Default::default()
        });
        return enum_name;
    }
    if sub
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|p| !p.is_empty())
    {
        let rec_name = unique_type_name(scope, type_names);
        let fields = fields_from_tools_object(&rec_name, sub, types, type_names);
        types.push(TypeDef {
            kind: TypeKind::Record,
            name: rec_name.clone(),
            fields,
            ..Default::default()
        });
        return rec_name;
    }
    match sub.get("type").and_then(Value::as_str) {
        Some("boolean") => "bool".to_owned(),
        Some("integer") => "i64".to_owned(),
        Some("number") => "f64".to_owned(),
        Some("object") => "object".to_owned(),
        _ => "string".to_owned(),
    }
}

fn api_json_type(value_type: &str) -> &'static str {
    if value_type.ends_with("[]") || value_type == "array" {
        return "array";
    }
    if value_type.starts_with("map<") || matches!(value_type, "object" | "encoded") {
        return "object";
    }
    match value_type {
        "bool" => "boolean",
        "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" => "integer",
        "f32" | "f64" => "number",
        _ => "string",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_tagged_cbor_round_trips_superset_fields_with_integer_keys() {
        let doc = SchemaDoc {
            format: SCHEMA_FORMAT.to_owned(),
            package: Some("example.com/demo".to_owned()),
            version: Some("3".to_owned()),
            imports: vec!["google.protobuf.timestamp@1".to_owned()],
            components: vec![ComponentDef {
                name: "demo".to_owned(),
                index: Some(42),
                doc: Some("Demo service".to_owned()),
                deprecated: false,
                options: [("custom".to_owned(), json!(true))].into_iter().collect(),
            }],
            types: vec![
                TypeDef {
                    kind: TypeKind::Enum,
                    name: "Status".to_owned(),
                    allow_alias: true,
                    values: vec![
                        EnumValueDef {
                            value: -2,
                            name: "fatal".to_owned(),
                            deprecated: true,
                            ..Default::default()
                        },
                        EnumValueDef {
                            value: 0,
                            name: "ok".to_owned(),
                            ..Default::default()
                        },
                    ],
                    reserved_tags: vec![(10, 15)],
                    reserved_names: vec!["old_status".to_owned()],
                    ..Default::default()
                },
                TypeDef {
                    kind: TypeKind::Record,
                    name: "Nested".to_owned(),
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "label".to_owned(),
                            field_type: "string".to_owned(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "status".to_owned(),
                            field_type: "Status".to_owned(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            methods: vec![MethodDef {
                name: "demo.update".to_owned(),
                component: "demo".to_owned(),
                method: "update".to_owned(),
                index: Some(7),
                summary: "Update state".to_owned(),
                visibility: "public".to_owned(),
                request: ShapeDef {
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "items".to_owned(),
                            field_type: "Nested".to_owned(),
                            repeated: true,
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "attrs".to_owned(),
                            field_type: "Nested".to_owned(),
                            map_key: Some(MapKeyKind::String),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 3,
                            name: "ip".to_owned(),
                            field_type: "string".to_owned(),
                            oneof: Some("endpoint".to_owned()),
                            options: [(
                                "proto".to_owned(),
                                json!({"json_name": "ipAddr", "presence": "explicit"}),
                            )]
                            .into_iter()
                            .collect(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 4,
                            name: "port".to_owned(),
                            field_type: "i32".to_owned(),
                            oneof: Some("endpoint".to_owned()),
                            options: [("proto".to_owned(), json!({"wire": "sint32"}))]
                                .into_iter()
                                .collect(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                options: [
                    ("ui".to_owned(), json!("default")),
                    ("tier".to_owned(), json!("core")),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            }],
            options: [("proto".to_owned(), json!({"syntax": "proto3"}))]
                .into_iter()
                .collect(),
        };

        let cbor = doc.encode_cbor().unwrap();
        let json_len = serde_json::to_vec(&doc.to_json_value()).unwrap().len();
        assert!(cbor.len() < json_len);

        // Verify the FVal4 root container is a TAGGED map with integer tag 1 == SCHEMA_FORMAT.
        let flat = Flat::from_bytes(&cbor).unwrap();
        flat.validate_all().unwrap();
        assert_eq!(flat.root().kind().unwrap(), FlatKind::Tagged);
        assert_eq!(
            flat.root().tag(1).unwrap().unwrap().as_bytes().unwrap(),
            SCHEMA_FORMAT.as_bytes()
        );

        let decoded = SchemaDoc::decode_cbor(&cbor).unwrap();
        assert_eq!(decoded, doc);
    }

    #[test]
    fn round_trips_schema_fval_and_tools_json_and_rejects_legacy_formats() {
        let doc_json = json!({
            "format": SCHEMA_FORMAT,
            "components": [{"name": "demo", "index": 9}],
            "types": [
                {"kind": "enum", "name": "Code", "values": [{"name": "err", "value": -1}]},
                {
                    "kind": "record",
                    "name": "Item",
                    "x-c": {"size": 4},
                    "fields": [{"tag": 1, "name": "rows", "type": "Sub[]"}]
                },
                {
                    "kind": "row",
                    "name": "Sub",
                    "fields": [{"tag": 1, "name": "labels", "type": "map<string,string>"}]
                }
            ],
            "methods": [{
                "name": "demo.run",
                "component": "demo",
                "method": "run",
                "index": 1,
                "summary": "Run",
                "visibility": "public",
                "ui": "default",
                "recommended_timeout": "5s",
                "x-custom-flag": true,
                "request": {"type": "Item"},
                "response": {"fields": [{"tag": 1, "name": "code", "type": "Code"}]}
            }]
        });
        let doc = SchemaDoc::from_json_value(&doc_json).unwrap();
        assert_eq!(doc.types[0].values[0].value, -1);
        assert!(doc.types[1].fields[0].repeated);
        assert_eq!(doc.types[1].fields[0].field_type, "Sub");
        assert_eq!(doc.types[2].fields[0].map_key, Some(MapKeyKind::String));
        assert_eq!(doc.types[2].fields[0].field_type, "string");
        assert_eq!(doc.methods[0].options["ui"], json!("default"));
        assert_eq!(doc.methods[0].options["timeout"], json!("5s"));
        assert_eq!(doc.methods[0].options["custom-flag"], json!(true));

        let encoded = doc.encode_fval().unwrap();
        assert_eq!(SchemaDoc::decode_fval(&encoded).unwrap(), doc);

        let tools = doc.to_tools_json();
        assert_eq!(tools[0]["x-ui-visibility"], json!("default"));
        assert_eq!(tools[0]["x-recommended-timeout"], json!("5s"));
        assert_eq!(tools[0]["x-custom-flag"], json!(true));
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["rows"]["type"],
            json!("array")
        );
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["rows"]["items"]["properties"]["labels"]
                ["x-map-key"],
            json!("string")
        );
        assert_eq!(
            tools[0]["outputSchema"]["properties"]["code"]["x-enum-values"]["err"],
            json!(-1)
        );

        let from_tools = SchemaDoc::from_tools_json("demo", &tools);
        assert_eq!(from_tools.methods[0].options["custom-flag"], json!(true));
        assert_eq!(from_tools.methods[0].options["ui"], json!("default"));
        assert_eq!(from_tools.methods[0].options["timeout"], json!("5s"));

        // Legacy and string-keyed schema formats are rejected cleanly.
        for legacy_fmt in ["legacy-api/1", "legacy-api/2"] {
            let legacy = json!({
                "format": legacy_fmt,
                "components": [{"name": "demo"}],
                "methods": [],
            });
            assert!(SchemaDoc::from_json_value(&legacy).is_err());
            let flat_legacy = encode_plain_json_value_flat(&legacy).unwrap();
            assert!(SchemaDoc::decode_fval(&flat_legacy).is_err());
        }
    }


    #[test]
    fn fval_wire_and_flat_and_minimal_schema_round_trip() {
        let mut v = SchemaDoc::from_json_value(&json!({
            "format": SCHEMA_FORMAT,
            "package": "demo.pkg",
            "version": "1",
            "components": [{"name": "demo", "index": 9, "doc": "Demo doc"}],
            "types": [{
                "kind": "record",
                "name": "Req",
                "doc": "Request doc",
                "options": {"c": {"struct": true, "c": "demo_req", "size_field": true}},
                "fields": [
                    {"tag": 1, "name": "addr", "type": "bytes", "description": "MAC addr", "options": {"c": {"fixed_len": 6}}},
                    {"tag": 2, "name": "name", "type": "string", "max": "32 B", "options": {"c": {"max_len": 32}}}
                ]
            }],
            "methods": [{
                "name": "demo.ping",
                "component": "demo",
                "method": "ping",
                "index": 1,
                "summary": "Ping node",
                "visibility": "public",
                "request": {"type": "Req"},
                "response": {"fields": [{"tag": 1, "name": "ok", "type": "bool"}]},
                "errors": [{"name": "busy", "description": "Busy"}],
                "options": {"access": "authenticated", "tier": "core"}
            }]
        }))
        .unwrap();
        v.options.clear();

        let fval4 = v.encode_fval().unwrap();
        assert_eq!(SchemaDoc::decode_fval(&fval4).unwrap(), v);

        let fval2 = v.encode_fval_wire().unwrap();
        assert_eq!(SchemaDoc::decode_fval(&fval2).unwrap(), v);

        let stripped = v.strip_docs();
        assert!(stripped.components[0].doc.is_none());
        assert!(stripped.types[0].doc.is_none());
        assert!(stripped.types[0].fields[0].description.is_none());
        assert!(stripped.methods[0].summary.is_empty());
        assert!(stripped.methods[0].errors.is_empty());

        let min_schema = v.to_minimal_fval_schema(Some("Req")).unwrap();
        let min_flat = min_schema.encode_flat().unwrap();
        let rt_min = fval::schema::Schema::decode_flat(Flat::from_bytes(&min_flat).unwrap().root()).unwrap();
        assert_eq!(rt_min, min_schema);
        assert!(rt_min.types.iter().any(|t| t.name == "DemoPingResponse"));
    }

    #[test]
    fn to_fval_schema_validates_enum_bounds_unknown_types_and_bool_map_keys() {
        let bad_enum = SchemaDoc::from_json_value(&json!({
            "format": SCHEMA_FORMAT,
            "package": "demo.check",
            "methods": [],
            "types": [{
                "kind": "enum",
                "name": "HugeEnum",
                "values": [{"name": "TOO_BIG", "value": (i32::MAX as i64) + 1}]
            }]
        }))
        .unwrap();
        assert!(bad_enum.to_fval_schema(None).is_err());

        let unknown_ty = SchemaDoc::from_json_value(&json!({
            "format": SCHEMA_FORMAT,
            "package": "demo.check",
            "methods": [],
            "types": [{
                "kind": "record",
                "name": "Req",
                "fields": [{"tag": 1, "name": "x", "type": "no_such_type"}]
            }]
        }))
        .unwrap();
        assert!(unknown_ty.to_fval_schema(Some("Req")).is_err());

        let bool_map = SchemaDoc::from_json_value(&json!({
            "format": SCHEMA_FORMAT,
            "package": "demo.check",
            "methods": [],
            "types": [{
                "kind": "record",
                "name": "Flags",
                "fields": [{"tag": 1, "name": "labels", "type": "string", "map_key": "bool"}]
            }]
        }))
        .unwrap();
        let compiled = bool_map.to_fval_schema(Some("Flags")).unwrap();
        assert_eq!(
            compiled.types[0].fields[0].flags.map_key_ftype(),
            Ok(Some(fval::schema::FieldType::Bool))
        );
    }
}
