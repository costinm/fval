//! Zero-dependency Protobuf `FileDescriptorSet` (`.pb` / `.desc`) importer
//! converting binary protobuf descriptors into canonical [`SchemaDoc`].

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value};

use fval_schema::api_schema::{
    ComponentDef, EnumValueDef, ErrorDef, FieldDef, MapKeyKind, MethodDef, SCHEMA_FORMAT,
    SchemaDoc, ShapeDef, TypeDef, TypeKind,
};

const MAX_WIRE_DEPTH: usize = 32;

// Raw Protobuf descriptor structs (subset of google/protobuf/descriptor.proto)

#[derive(Clone, Debug)]
struct CustomOption {
    name: String,
    value: Value,
}

#[derive(Default)]
struct ProtoFile {
    name: String,
    package: String,
    dependency: Vec<String>,
    message_type: Vec<ProtoMessage>,
    enum_type: Vec<ProtoEnum>,
    service: Vec<ProtoService>,
    deprecated: bool,
    syntax: String,
    comments: BTreeMap<Vec<i32>, String>,
    custom_options: Vec<CustomOption>,
}

#[derive(Default)]
struct ProtoMessage {
    name: String,
    field: Vec<ProtoField>,
    nested_type: Vec<ProtoMessage>,
    enum_type: Vec<ProtoEnum>,
    deprecated: bool,
    map_entry: bool,
    oneof_decl: Vec<String>,
    reserved_range: Vec<(i32, i32)>,
    reserved_name: Vec<String>,
    custom_options: Vec<CustomOption>,
}

#[derive(Default)]
struct ProtoField {
    name: String,
    number: i32,
    label: i32,
    field_type: i32,
    type_name: String,
    default_value: String,
    has_default: bool,
    packed: Option<bool>,
    deprecated: bool,
    oneof_index: Option<i32>,
    json_name: String,
    proto3_optional: bool,
    custom_options: Vec<CustomOption>,
}

#[derive(Default)]
struct ProtoEnum {
    name: String,
    value: Vec<ProtoEnumValue>,
    allow_alias: bool,
    deprecated: bool,
    reserved_range: Vec<(i32, i32)>,
    reserved_name: Vec<String>,
    custom_options: Vec<CustomOption>,
}

#[derive(Default)]
struct ProtoEnumValue {
    name: String,
    number: i32,
    deprecated: bool,
    custom_options: Vec<CustomOption>,
}

#[derive(Default)]
struct ProtoService {
    name: String,
    method: Vec<ProtoMethod>,
    deprecated: bool,
    custom_options: Vec<CustomOption>,
}

#[derive(Default)]
struct ProtoMethod {
    name: String,
    input_type: String,
    output_type: String,
    deprecated: bool,
    idempotency_level: i32,
    client_streaming: bool,
    server_streaming: bool,
    custom_options: Vec<CustomOption>,
}

// Bounds-checked Protobuf wire reader

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            depth: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_byte(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| anyhow!("unexpected EOF in protobuf descriptor"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in 0..10 {
            let byte = self.read_byte()?;
            if shift == 9 && byte > 1 {
                bail!("protobuf varint overflow");
            }
            value |= u64::from(byte & 0x7f) << (shift * 7);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("protobuf varint exceeded 10 bytes")
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u8)>> {
        if self.is_eof() {
            return Ok(None);
        }
        let key = self.read_varint()?;
        if key == 0 {
            bail!("invalid protobuf field tag 0");
        }
        let wire_type = (key & 0x07) as u8;
        let field_num = u32::try_from(key >> 3).context("protobuf field number overflow")?;
        if field_num == 0 {
            bail!("invalid protobuf field number 0");
        }
        Ok(Some((field_num, wire_type)))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.read_varint()?).context("protobuf length overflow")?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("protobuf slice offset overflow"))?;
        if end > self.data.len() {
            bail!("truncated length-delimited field in protobuf descriptor");
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self) -> Result<String> {
        let bytes = self.read_bytes()?;
        Ok(std::str::from_utf8(bytes)
            .context("invalid UTF-8 string in protobuf descriptor")?
            .to_owned())
    }

    fn read_sub(&mut self) -> Result<WireReader<'a>> {
        if self.depth >= MAX_WIRE_DEPTH {
            bail!(
                "protobuf descriptor nesting depth exceeds limit {MAX_WIRE_DEPTH}"
            );
        }
        let bytes = self.read_bytes()?;
        Ok(WireReader {
            data: bytes,
            pos: 0,
            depth: self.depth + 1,
        })
    }

    fn read_packed_i32s(&mut self) -> Result<Vec<i32>> {
        let mut sub = self.read_sub()?;
        let mut out = Vec::new();
        while !sub.is_eof() {
            out.push(sub.read_varint()? as i32);
        }
        Ok(out)
    }

    fn read_fixed64(&mut self) -> Result<u64> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or_else(|| anyhow!("protobuf fixed64 offset overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| anyhow!("truncated fixed64 in protobuf descriptor"))?;
        self.pos = end;
        Ok(u64::from_le_bytes(slice.try_into().unwrap()))
    }

    fn skip_fixed(&mut self, n: usize) -> Result<()> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow!("protobuf fixed offset overflow"))?;
        if end > self.data.len() {
            bail!("truncated fixed-size field in protobuf descriptor");
        }
        self.pos = end;
        Ok(())
    }

    fn skip_field(&mut self, wire_type: u8, field_num: u32) -> Result<()> {
        match wire_type {
            0 => {
                self.read_varint()?;
                Ok(())
            }
            1 => self.skip_fixed(8),
            2 => {
                self.read_bytes()?;
                Ok(())
            }
            3 => {
                if self.depth >= MAX_WIRE_DEPTH {
                    bail!(
                        "protobuf group depth exceeds limit {MAX_WIRE_DEPTH}"
                    );
                }
                self.depth += 1;
                let res = loop {
                    match self.read_tag()? {
                        None => break Err(anyhow!("unterminated protobuf group {field_num}")),
                        Some((end_num, 4)) => {
                            if end_num == field_num {
                                break Ok(());
                            }
                            break Err(anyhow!(
                                "mismatched protobuf end-group {end_num} for start-group {field_num}"
                            ));
                        }
                        Some((num, wt)) => self.skip_field(wt, num)?,
                    }
                };
                self.depth -= 1;
                res
            }
            5 => self.skip_fixed(4),
            other => bail!("unsupported protobuf wire type {other} on field {field_num}"),
        }
    }
}

fn parse_file_descriptor_set(bytes: &[u8]) -> Result<Vec<ProtoFile>> {
    if bytes.len() > fval_schema::MAX_SCHEMA_FILE_BYTES {
        bail!(
            "protobuf descriptor set exceeds {} byte limit",
            fval_schema::MAX_SCHEMA_FILE_BYTES
        );
    }
    if bytes.is_empty() {
        bail!("empty protobuf FileDescriptorSet");
    }
    let mut reader = WireReader::new(bytes);
    let mut files = Vec::new();
    while let Some((field_num, wire_type)) = reader.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => {
                let mut sub = reader.read_sub()?;
                files.push(parse_file_descriptor_proto(&mut sub)?);
            }
            _ => reader.skip_field(wire_type, field_num)?,
        }
    }
    if files.is_empty() {
        bail!("protobuf FileDescriptorSet contains no FileDescriptorProto entries");
    }
    Ok(files)
}

fn parse_uninterpreted_option(r: &mut WireReader<'_>) -> Result<Option<CustomOption>> {
    let mut parts: Vec<String> = Vec::new();
    let mut value: Option<Value> = None;
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (2, 2) => {
                let mut sub = r.read_sub()?;
                let mut part = String::new();
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (1, 2) => part = sub.read_string()?,
                        _ => sub.skip_field(wt, f)?,
                    }
                }
                if !part.is_empty() {
                    parts.push(part);
                }
            }
            (3, 2) => {
                let ident = r.read_string()?;
                value = Some(match ident.as_str() {
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    _ => Value::String(ident),
                });
            }
            (4, 0) => value = Some(Value::from(r.read_varint()?)),
            (5, 0) => value = Some(Value::from(r.read_varint()? as i64)),
            (6, 1) => {
                let f = f64::from_bits(r.read_fixed64()?);
                value = serde_json::Number::from_f64(f).map(Value::Number);
            }
            (7, 2) => {
                let raw = r.read_bytes()?;
                if let Ok(s) = std::str::from_utf8(raw) {
                    value = Some(Value::String(s.to_owned()));
                }
            }
            (8, 2) => value = Some(Value::String(r.read_string()?)),
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    let name = parts.join(".");
    match (name.is_empty(), value) {
        (false, Some(v)) => Ok(Some(CustomOption { name, value: v })),
        _ => Ok(None),
    }
}

fn merge_json_map(dst: &mut Map<String, Value>, src: Map<String, Value>) {
    for (k, v) in src {
        match (dst.get_mut(&k), v) {
            (Some(Value::Object(existing)), Value::Object(incoming)) => {
                merge_json_map(existing, incoming);
            }
            (_, other) => {
                dst.insert(k, other);
            }
        }
    }
}

fn merge_options_json(target: &mut BTreeMap<String, Value>, raw: &Value) {
    if let Some(s) = raw.as_str()
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s)
    {
        for (k, v) in map {
            match (target.get_mut(&k), v) {
                (Some(Value::Object(existing)), Value::Object(incoming)) => {
                    merge_json_map(existing, incoming);
                }
                (_, other) => {
                    target.insert(k, other);
                }
            }
        }
    }
}

fn set_nested_opt(target: &mut BTreeMap<String, Value>, group: &str, key: &str, val: Value) {
    let entry = target
        .entry(group.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(map) = entry {
        map.insert(key.to_owned(), val);
    }
}

fn push_ext_str(out: &mut Vec<CustomOption>, r: &mut WireReader<'_>, name: &str) -> Result<()> {
    out.push(CustomOption {
        name: name.to_owned(),
        value: Value::String(r.read_string()?),
    });
    Ok(())
}

fn push_ext_bool(out: &mut Vec<CustomOption>, r: &mut WireReader<'_>, name: &str) -> Result<()> {
    out.push(CustomOption {
        name: name.to_owned(),
        value: Value::Bool(r.read_varint()? != 0),
    });
    Ok(())
}

fn push_ext_u32(out: &mut Vec<CustomOption>, r: &mut WireReader<'_>, name: &str) -> Result<()> {
    out.push(CustomOption {
        name: name.to_owned(),
        value: Value::from(r.read_varint()? as u32),
    });
    Ok(())
}

fn parse_file_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoFile> {
    let mut file = ProtoFile::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => file.name = r.read_string()?,
            (2, 2) => file.package = r.read_string()?,
            (3, 2) => file.dependency.push(r.read_string()?),
            (4, 2) => {
                let mut sub = r.read_sub()?;
                file.message_type.push(parse_descriptor_proto(&mut sub)?);
            }
            (5, 2) => {
                let mut sub = r.read_sub()?;
                file.enum_type.push(parse_enum_descriptor_proto(&mut sub)?);
            }
            (6, 2) => {
                let mut sub = r.read_sub()?;
                file.service.push(parse_service_descriptor_proto(&mut sub)?);
            }
            (8, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (23, 0) => file.deprecated = sub.read_varint()? != 0,
                        (51001, 2) => push_ext_str(&mut file.custom_options, &mut sub, "fval.package")?,
                        (51002, 2) => push_ext_str(&mut file.custom_options, &mut sub, "fval.version")?,
                        (51003, 2) => push_ext_str(&mut file.custom_options, &mut sub, "fval.c_prefix")?,
                        (51004, 2) => push_ext_str(&mut file.custom_options, &mut sub, "fval.file_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                if co.name == "deprecated" {
                                    if let Some(b) = co.value.as_bool() {
                                        file.deprecated = b;
                                    }
                                } else {
                                    file.custom_options.push(co);
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            (9, 2) => {
                let mut sub = r.read_sub()?;
                parse_source_code_info(&mut sub, &mut file.comments)?;
            }
            (12, 2) => file.syntax = r.read_string()?,
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(file)
}

fn parse_source_code_info(
    r: &mut WireReader<'_>,
    comments: &mut BTreeMap<Vec<i32>, String>,
) -> Result<()> {
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => {
                let mut loc = r.read_sub()?;
                let mut path = Vec::new();
                let mut leading = String::new();
                let mut trailing = String::new();
                while let Some((f, wt)) = loc.read_tag()? {
                    match (f, wt) {
                        (1, 2) => path.extend(loc.read_packed_i32s()?),
                        (1, 0) => path.push(loc.read_varint()? as i32),
                        (3, 2) => leading = loc.read_string()?,
                        (4, 2) => trailing = loc.read_string()?,
                        _ => loc.skip_field(wt, f)?,
                    }
                }
                let combined = merge_comments(&leading, &trailing);
                if !path.is_empty() && !combined.is_empty() {
                    comments.entry(path).or_insert(combined);
                }
            }
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(())
}

fn merge_comments(leading: &str, trailing: &str) -> String {
    match (leading.trim(), trailing.trim()) {
        ("", "") => String::new(),
        (a, "") => a.to_owned(),
        ("", b) => b.to_owned(),
        (a, b) => format!("{a}\n{b}"),
    }
}

fn parse_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoMessage> {
    let mut msg = ProtoMessage::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => msg.name = r.read_string()?,
            (2, 2) => {
                let mut sub = r.read_sub()?;
                msg.field.push(parse_field_descriptor_proto(&mut sub)?);
            }
            (3, 2) => {
                let mut sub = r.read_sub()?;
                msg.nested_type.push(parse_descriptor_proto(&mut sub)?);
            }
            (4, 2) => {
                let mut sub = r.read_sub()?;
                msg.enum_type.push(parse_enum_descriptor_proto(&mut sub)?);
            }
            (7, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (3, 0) => msg.deprecated = sub.read_varint()? != 0,
                        (7, 0) => msg.map_entry = sub.read_varint()? != 0,
                        (51010, 2) => push_ext_str(&mut msg.custom_options, &mut sub, "fval.repr")?,
                        (51011, 0) => push_ext_bool(&mut msg.custom_options, &mut sub, "fval.c_struct")?,
                        (51012, 2) => push_ext_str(&mut msg.custom_options, &mut sub, "fval.c_name")?,
                        (51013, 2) => push_ext_str(&mut msg.custom_options, &mut sub, "fval.rust_name")?,
                        (51014, 0) => push_ext_bool(&mut msg.custom_options, &mut sub, "fval.c_size_field")?,
                        (51015, 2) => push_ext_str(&mut msg.custom_options, &mut sub, "fval.max_encoded_size")?,
                        (51016, 2) => push_ext_str(&mut msg.custom_options, &mut sub, "fval.message_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                match co.name.as_str() {
                                    "deprecated" => {
                                        if let Some(b) = co.value.as_bool() {
                                            msg.deprecated = b;
                                        }
                                    }
                                    "map_entry" => {
                                        if let Some(b) = co.value.as_bool() {
                                            msg.map_entry = b;
                                        }
                                    }
                                    _ => msg.custom_options.push(co),
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            (8, 2) => {
                let mut sub = r.read_sub()?;
                let mut name = String::new();
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (1, 2) => name = sub.read_string()?,
                        _ => sub.skip_field(wt, f)?,
                    }
                }
                msg.oneof_decl.push(name);
            }
            (9, 2) => {
                let mut sub = r.read_sub()?;
                let mut start = 0i32;
                let mut end = 0i32;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (1, 0) => start = sub.read_varint()? as i32,
                        (2, 0) => end = sub.read_varint()? as i32,
                        _ => sub.skip_field(wt, f)?,
                    }
                }
                msg.reserved_range.push((start, end));
            }
            (10, 2) => msg.reserved_name.push(r.read_string()?),
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(msg)
}

fn parse_field_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoField> {
    let mut field = ProtoField::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => field.name = r.read_string()?,
            (3, 0) => field.number = r.read_varint()? as i32,
            (4, 0) => field.label = r.read_varint()? as i32,
            (5, 0) => field.field_type = r.read_varint()? as i32,
            (6, 2) => field.type_name = r.read_string()?,
            (7, 2) => {
                field.default_value = r.read_string()?;
                field.has_default = true;
            }
            (8, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (2, 0) => field.packed = Some(sub.read_varint()? != 0),
                        (3, 0) => field.deprecated = sub.read_varint()? != 0,
                        (51020, 2) => push_ext_str(&mut field.custom_options, &mut sub, "fval.type")?,
                        (51021, 0) => push_ext_bool(&mut field.custom_options, &mut sub, "fval.required")?,
                        (51022, 2) => push_ext_str(&mut field.custom_options, &mut sub, "fval.max")?,
                        (51023, 2) => push_ext_str(&mut field.custom_options, &mut sub, "fval.default")?,
                        (51024, 0) => push_ext_u32(&mut field.custom_options, &mut sub, "fval.fixed_len")?,
                        (51025, 0) => push_ext_u32(&mut field.custom_options, &mut sub, "fval.max_len")?,
                        (51026, 2) => push_ext_str(&mut field.custom_options, &mut sub, "fval.c_len_field")?,
                        (51027, 2) => push_ext_str(&mut field.custom_options, &mut sub, "fval.c_kind")?,
                        (51028, 0) => push_ext_bool(&mut field.custom_options, &mut sub, "fval.set")?,
                        (51029, 2) => push_ext_str(&mut field.custom_options, &mut sub, "fval.field_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                match co.name.as_str() {
                                    "packed" => {
                                        if let Some(b) = co.value.as_bool() {
                                            field.packed = Some(b);
                                        }
                                    }
                                    "deprecated" => {
                                        if let Some(b) = co.value.as_bool() {
                                            field.deprecated = b;
                                        }
                                    }
                                    "json_name" => {
                                        if let Some(s) = co.value.as_str() {
                                            field.json_name = s.to_owned();
                                        }
                                    }
                                    "default" => {
                                        field.default_value = match &co.value {
                                            Value::String(s) => s.clone(),
                                            other => other.to_string(),
                                        };
                                        field.has_default = true;
                                    }
                                    _ => field.custom_options.push(co),
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            (9, 0) => field.oneof_index = Some(r.read_varint()? as i32),
            (10, 2) => field.json_name = r.read_string()?,
            (17, 0) => field.proto3_optional = r.read_varint()? != 0,
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(field)
}

fn parse_enum_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoEnum> {
    let mut e = ProtoEnum::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => e.name = r.read_string()?,
            (2, 2) => {
                let mut sub = r.read_sub()?;
                e.value.push(parse_enum_value_descriptor_proto(&mut sub)?);
            }
            (3, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (2, 0) => e.allow_alias = sub.read_varint()? != 0,
                        (3, 0) => e.deprecated = sub.read_varint()? != 0,
                        (51030, 2) => push_ext_str(&mut e.custom_options, &mut sub, "fval.enum_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                match co.name.as_str() {
                                    "allow_alias" => {
                                        if let Some(b) = co.value.as_bool() {
                                            e.allow_alias = b;
                                        }
                                    }
                                    "deprecated" => {
                                        if let Some(b) = co.value.as_bool() {
                                            e.deprecated = b;
                                        }
                                    }
                                    _ => e.custom_options.push(co),
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            (4, 2) => {
                let mut sub = r.read_sub()?;
                let mut start = 0i32;
                let mut end = 0i32;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (1, 0) => start = sub.read_varint()? as i32,
                        (2, 0) => end = sub.read_varint()? as i32,
                        _ => sub.skip_field(wt, f)?,
                    }
                }
                e.reserved_range.push((start, end));
            }
            (5, 2) => e.reserved_name.push(r.read_string()?),
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(e)
}

fn parse_enum_value_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoEnumValue> {
    let mut ev = ProtoEnumValue::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => ev.name = r.read_string()?,
            (2, 0) => ev.number = r.read_varint()? as i32,
            (3, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (1, 0) => ev.deprecated = sub.read_varint()? != 0,
                        (51035, 2) => push_ext_str(&mut ev.custom_options, &mut sub, "fval.enum_value_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                if co.name == "deprecated" {
                                    if let Some(b) = co.value.as_bool() {
                                        ev.deprecated = b;
                                    }
                                } else {
                                    ev.custom_options.push(co);
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(ev)
}

fn parse_service_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoService> {
    let mut svc = ProtoService::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => svc.name = r.read_string()?,
            (2, 2) => {
                let mut sub = r.read_sub()?;
                svc.method.push(parse_method_descriptor_proto(&mut sub)?);
            }
            (3, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (33, 0) => svc.deprecated = sub.read_varint()? != 0,
                        (51040, 2) => push_ext_str(&mut svc.custom_options, &mut sub, "fval.component")?,
                        (51041, 0) => push_ext_u32(&mut svc.custom_options, &mut sub, "fval.component_id")?,
                        (51042, 2) => push_ext_str(&mut svc.custom_options, &mut sub, "fval.service_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                if co.name == "deprecated" {
                                    if let Some(b) = co.value.as_bool() {
                                        svc.deprecated = b;
                                    }
                                } else {
                                    svc.custom_options.push(co);
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(svc)
}

fn parse_method_descriptor_proto(r: &mut WireReader<'_>) -> Result<ProtoMethod> {
    let mut method = ProtoMethod::default();
    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => method.name = r.read_string()?,
            (2, 2) => method.input_type = r.read_string()?,
            (3, 2) => method.output_type = r.read_string()?,
            (4, 2) => {
                let mut sub = r.read_sub()?;
                while let Some((f, wt)) = sub.read_tag()? {
                    match (f, wt) {
                        (33, 0) => method.deprecated = sub.read_varint()? != 0,
                        (34, 0) => method.idempotency_level = sub.read_varint()? as i32,
                        (51050, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.method")?,
                        (51051, 0) => push_ext_u32(&mut method.custom_options, &mut sub, "fval.method_id")?,
                        (51052, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.visibility")?,
                        (51053, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.access")?,
                        (51054, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.tier")?,
                        (51055, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.ui")?,
                        (51056, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.execution")?,
                        (51057, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.timeout")?,
                        (51058, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.error")?,
                        (51059, 2) => push_ext_str(&mut method.custom_options, &mut sub, "fval.method_options")?,
                        (999, 2) => {
                            let mut opt = sub.read_sub()?;
                            if let Some(co) = parse_uninterpreted_option(&mut opt)? {
                                match co.name.as_str() {
                                    "deprecated" => {
                                        if let Some(b) = co.value.as_bool() {
                                            method.deprecated = b;
                                        }
                                    }
                                    "idempotency_level" => match co.value.as_str() {
                                        Some("NO_SIDE_EFFECTS") => method.idempotency_level = 1,
                                        Some("IDEMPOTENT") => method.idempotency_level = 2,
                                        _ => {}
                                    },
                                    _ => method.custom_options.push(co),
                                }
                            }
                        }
                        _ => sub.skip_field(wt, f)?,
                    }
                }
            }
            (5, 0) => method.client_streaming = r.read_varint()? != 0,
            (6, 0) => method.server_streaming = r.read_varint()? != 0,
            _ => r.skip_field(wire_type, field_num)?,
        }
    }
    Ok(method)
}

// Conversion from Proto AST to canonical SchemaDoc

fn collect_map_entries<'a>(
    prefix_fqn: &str,
    msg: &'a ProtoMessage,
    out: &mut BTreeMap<String, (&'a ProtoField, &'a ProtoField)>,
) -> Result<()> {
    let fqn = join_dotted(prefix_fqn, &msg.name);
    if msg.map_entry {
        let key_field = msg
            .field
            .iter()
            .find(|f| f.number == 1)
            .ok_or_else(|| anyhow!("protobuf map_entry {fqn} missing key field (tag 1)"))?;
        let val_field = msg
            .field
            .iter()
            .find(|f| f.number == 2)
            .ok_or_else(|| anyhow!("protobuf map_entry {fqn} missing value field (tag 2)"))?;
        out.insert(fqn.clone(), (key_field, val_field));
    }
    for nested in &msg.nested_type {
        collect_map_entries(&fqn, nested, out)?;
    }
    Ok(())
}

fn join_dotted(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

fn proto_scalar_info(proto_type: i32) -> Option<(&'static str, Option<&'static str>)> {
    match proto_type {
        1 => Some(("f64", None)),
        2 => Some(("f32", None)),
        3 => Some(("i64", None)),
        4 => Some(("u64", None)),
        5 => Some(("i32", None)),
        6 => Some(("u64", Some("fixed64"))),
        7 => Some(("u32", Some("fixed32"))),
        8 => Some(("bool", None)),
        9 => Some(("string", None)),
        12 => Some(("bytes", None)),
        13 => Some(("u32", None)),
        15 => Some(("i32", Some("sfixed32"))),
        16 => Some(("i64", Some("sfixed64"))),
        17 => Some(("i32", Some("sint32"))),
        18 => Some(("i64", Some("sint64"))),
        _ => None,
    }
}

fn proto_scalar_type_from_name(name: &str) -> Option<i32> {
    match name {
        "double" => Some(1),
        "float" => Some(2),
        "int64" => Some(3),
        "uint64" => Some(4),
        "int32" => Some(5),
        "fixed64" => Some(6),
        "fixed32" => Some(7),
        "bool" => Some(8),
        "string" => Some(9),
        "bytes" => Some(12),
        "uint32" => Some(13),
        "sfixed32" => Some(15),
        "sfixed64" => Some(16),
        "sint32" => Some(17),
        "sint64" => Some(18),
        _ => None,
    }
}

fn proto_type_label(proto_type: i32) -> &'static str {
    match proto_type {
        1 => "double",
        2 => "float",
        3 => "int64",
        4 => "uint64",
        5 => "int32",
        6 => "fixed64",
        7 => "fixed32",
        8 => "bool",
        9 => "string",
        10 => "group",
        11 => "message",
        12 => "bytes",
        13 => "uint32",
        14 => "enum",
        15 => "sfixed32",
        16 => "sfixed64",
        17 => "sint32",
        18 => "sint64",
        _ => "unknown",
    }
}

fn resolve_proto_type_ref(raw_type_name: &str, package: &str) -> String {
    let trimmed = raw_type_name.trim_start_matches('.');
    if !package.is_empty()
        && let Some(local) = trimmed
            .strip_prefix(package)
            .and_then(|rest| rest.strip_prefix('.'))
    {
        return local.to_owned();
    }
    trimmed.to_owned()
}

fn expected_lower_camel(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut capitalize_next = false;
    for ch in snake.chars() {
        if ch == '_' {
            capitalize_next = !out.is_empty();
        } else if capitalize_next {
            out.extend(ch.to_uppercase());
            capitalize_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_proto_default(raw: &str, field_type: &str) -> Value {
    match field_type {
        "bool" => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(raw.to_owned()),
        },
        "i8" | "i16" | "i32" | "i64" => raw
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(raw.to_owned())),
        "u8" | "u16" | "u32" | "u64" => raw
            .parse::<u64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(raw.to_owned())),
        "f32" | "f64" => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(raw.to_owned())),
        _ => Value::String(raw.to_owned()),
    }
}

fn field_from_proto(
    f: &ProtoField,
    enclosing_fqn: &str,
    oneof_decls: &[String],
    strip_package: &str,
    map_entries: &BTreeMap<String, (&ProtoField, &ProtoField)>,
    description: Option<String>,
) -> Result<FieldDef> {
    let tag = u32::try_from(f.number)
        .map_err(|_| anyhow!("protobuf field {} has negative number {}", f.name, f.number))?;
    if tag == 0 {
        bail!("protobuf field {} has invalid number 0", f.name);
    }

    let mut proto_opts = Map::new();
    let mut map_key = None;
    let mut repeated = f.label == 3;
    let required = f.label == 2;
    let mut field_type;

    if repeated && (f.field_type == 11 || f.field_type == 0) {
        let entry_fqn = f.type_name.trim_start_matches('.');
        let resolved_entry = map_entries
            .get(entry_fqn)
            .or_else(|| map_entries.get(&join_dotted(enclosing_fqn, entry_fqn)));
        if let Some(&(key_f, val_f)) = resolved_entry {
            repeated = false;
            let key_ft = if key_f.field_type == 0 {
                proto_scalar_type_from_name(&key_f.type_name).unwrap_or(0)
            } else {
                key_f.field_type
            };
            match key_ft {
                8 => map_key = Some(MapKeyKind::Bool),
                9 => map_key = Some(MapKeyKind::String),
                3 | 4 | 5 | 6 | 7 | 13 | 15 | 16 | 17 | 18 => {
                    map_key = Some(MapKeyKind::Int);
                    proto_opts.insert(
                        "map_key_type".to_owned(),
                        Value::String(proto_type_label(key_ft).to_owned()),
                    );
                }
                other => bail!(
                    "protobuf map field {}: unsupported map key type {}; only bool, string, and integer keys are supported",
                    f.name,
                    proto_type_label(other)
                ),
            }
            field_type = resolve_value_type(val_f, strip_package, &mut proto_opts);
        } else {
            field_type = resolve_value_type(f, strip_package, &mut proto_opts);
        }
    } else {
        field_type = resolve_value_type(f, strip_package, &mut proto_opts);
    }

    let oneof = if !f.proto3_optional {
        match f.oneof_index {
            Some(idx) => {
                let u = usize::try_from(idx).map_err(|_| {
                    anyhow!("protobuf field {} has invalid oneof_index {idx}", f.name)
                })?;
                let decl = oneof_decls.get(u).ok_or_else(|| {
                    anyhow!(
                        "protobuf field {} references missing oneof_index {idx}",
                        f.name
                    )
                })?;
                Some(decl.clone())
            }
            None => None,
        }
    } else {
        proto_opts.insert("presence".to_owned(), Value::String("explicit".to_owned()));
        None
    };

    if let Some(packed) = f.packed {
        proto_opts.insert("packed".to_owned(), Value::Bool(packed));
    }
    if !f.json_name.is_empty() && f.json_name != expected_lower_camel(&f.name) {
        proto_opts.insert("json_name".to_owned(), Value::String(f.json_name.clone()));
    }

    let mut default = if f.has_default && !f.default_value.is_empty() {
        Some(parse_proto_default(&f.default_value, &field_type))
    } else {
        None
    };

    let mut options = BTreeMap::new();
    if !proto_opts.is_empty() {
        options.insert("proto".to_owned(), Value::Object(proto_opts));
    }
    let mut required = required;
    let mut max = None;
    for co in &f.custom_options {
        match co.name.trim_start_matches('.') {
            "fval.required" => {
                if let Some(b) = co.value.as_bool() {
                    required = b;
                }
            }
            "fval.max" => {
                if let Some(s) = co.value.as_str() {
                    max = Some(s.to_owned());
                }
            }
            "fval.default" => {
                if let Some(s) = co.value.as_str() {
                    default = serde_json::from_str(s).ok().or_else(|| Some(co.value.clone()));
                } else {
                    default = Some(co.value.clone());
                }
            }
            "fval.type" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    field_type = s.to_owned();
                }
            }
            "fval.fixed_len" => {
                if let Some(n) = co.value.as_u64() {
                    set_nested_opt(&mut options, "c", "fixed_len", Value::from(n));
                }
            }
            "fval.max_len" => {
                if let Some(n) = co.value.as_u64() {
                    set_nested_opt(&mut options, "c", "max_len", Value::from(n));
                }
            }
            "fval.c_len_field" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    set_nested_opt(&mut options, "c", "len_field", Value::String(s.to_owned()));
                }
            }
            "fval.c_kind" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    set_nested_opt(&mut options, "c", "kind", Value::String(s.to_owned()));
                }
            }
            "fval.set" => {
                if let Some(b) = co.value.as_bool() {
                    options.insert("set".to_owned(), Value::Bool(b));
                }
            }
            "fval.field_options" | "fval.options" => {
                merge_options_json(&mut options, &co.value);
            }
            _ => {}
        }
    }

    Ok(FieldDef {
        tag,
        name: f.name.clone(),
        field_type,
        repeated,
        map_key,
        required,
        default,
        oneof,
        description,
        max,
        deprecated: f.deprecated,
        options,
    })
}

fn resolve_value_type(
    f: &ProtoField,
    package: &str,
    proto_opts: &mut Map<String, Value>,
) -> String {
    let eff_type = if f.field_type == 0 {
        proto_scalar_type_from_name(&f.type_name).unwrap_or(0)
    } else {
        f.field_type
    };
    if let Some((fval_type, wire_hint)) = proto_scalar_info(eff_type) {
        if let Some(hint) = wire_hint {
            proto_opts.insert("type".to_owned(), Value::String(hint.to_owned()));
        }
        return fval_type.to_owned();
    }
    if eff_type == 10 {
        proto_opts.insert("type".to_owned(), Value::String("group".to_owned()));
    }
    resolve_proto_type_ref(&f.type_name, package)
}

fn convert_enum(
    e: &ProtoEnum,
    local_prefix: &str,
    path: &[i32],
    comments: &BTreeMap<Vec<i32>, String>,
) -> TypeDef {
    let values = e
        .value
        .iter()
        .enumerate()
        .map(|(idx, ev)| {
            let mut val_path = path.to_vec();
            val_path.extend([2, idx as i32]);
            let mut ev_opts = BTreeMap::new();
            for co in &ev.custom_options {
                if matches!(
                    co.name.trim_start_matches('.'),
                    "fval.enum_value_options" | "fval.options"
                ) {
                    merge_options_json(&mut ev_opts, &co.value);
                }
            }
            EnumValueDef {
                value: i64::from(ev.number),
                name: ev.name.clone(),
                description: comments.get(&val_path).cloned(),
                deprecated: ev.deprecated,
                options: ev_opts,
            }
        })
        .collect();

    let reserved_tags = e
        .reserved_range
        .iter()
        .filter_map(|&(start, end)| {
            if start >= 0 && end >= start {
                Some((start as u32, end as u32))
            } else {
                None
            }
        })
        .collect();

    let mut enum_opts = BTreeMap::new();
    for co in &e.custom_options {
        if matches!(
            co.name.trim_start_matches('.'),
            "fval.enum_options" | "fval.options"
        ) {
            merge_options_json(&mut enum_opts, &co.value);
        }
    }

    TypeDef {
        kind: TypeKind::Enum,
        name: join_dotted(local_prefix, &e.name),
        doc: comments.get(path).cloned(),
        fields: Vec::new(),
        values,
        reserved_tags,
        reserved_names: e.reserved_name.clone(),
        deprecated: e.deprecated,
        allow_alias: e.allow_alias,
        options: enum_opts,
    }
}

fn convert_message(
    msg: &ProtoMessage,
    local_prefix: &str,
    pkg_prefix: &str,
    path: &[i32],
    strip_package: &str,
    map_entries: &BTreeMap<String, (&ProtoField, &ProtoField)>,
    comments: &BTreeMap<Vec<i32>, String>,
    types: &mut Vec<TypeDef>,
) -> Result<()> {
    if msg.map_entry {
        return Ok(());
    }
    let full_name = join_dotted(local_prefix, &msg.name);
    let enclosing_fqn = join_dotted(pkg_prefix, &msg.name);

    let mut fields = Vec::with_capacity(msg.field.len());
    for (idx, f) in msg.field.iter().enumerate() {
        let mut field_path = path.to_vec();
        field_path.extend([2, idx as i32]);
        fields.push(field_from_proto(
            f,
            &enclosing_fqn,
            &msg.oneof_decl,
            strip_package,
            map_entries,
            comments.get(&field_path).cloned(),
        )?);
    }

    // Protobuf DescriptorProto.ReservedRange.end is exclusive `[start, end)`.
    let reserved_tags = msg
        .reserved_range
        .iter()
        .filter_map(|&(start, end)| {
            if start >= 0 && end > start {
                Some((start as u32, (end - 1) as u32))
            } else {
                None
            }
        })
        .collect();

    let mut kind = TypeKind::Record;
    let mut msg_opts = BTreeMap::new();
    for co in &msg.custom_options {
        match co.name.trim_start_matches('.') {
            "fval.repr" => match co.value.as_str() {
                Some("row") => kind = TypeKind::Row,
                Some("tuple") => {
                    kind = TypeKind::Record;
                    msg_opts.insert("repr".to_owned(), Value::String("tuple".to_owned()));
                }
                _ => {}
            },
            "fval.c_struct" => {
                if let Some(b) = co.value.as_bool() {
                    set_nested_opt(&mut msg_opts, "c", "struct", Value::Bool(b));
                }
            }
            "fval.c_name" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    set_nested_opt(&mut msg_opts, "c", "c", Value::String(s.to_owned()));
                }
            }
            "fval.rust_name" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    set_nested_opt(&mut msg_opts, "c", "rust", Value::String(s.to_owned()));
                }
            }
            "fval.c_size_field" => {
                if let Some(b) = co.value.as_bool() {
                    set_nested_opt(&mut msg_opts, "c", "size_field", Value::Bool(b));
                }
            }
            "fval.max_encoded_size" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    msg_opts.insert("max_encoded_size".to_owned(), Value::String(s.to_owned()));
                }
            }
            "fval.message_options" | "fval.options" => {
                merge_options_json(&mut msg_opts, &co.value);
            }
            _ => {}
        }
    }

    types.push(TypeDef {
        kind,
        name: full_name.clone(),
        doc: comments.get(path).cloned(),
        fields,
        values: Vec::new(),
        reserved_tags,
        reserved_names: msg.reserved_name.clone(),
        deprecated: msg.deprecated,
        allow_alias: false,
        options: msg_opts,
    });

    for (idx, nested) in msg.nested_type.iter().enumerate() {
        let mut nested_path = path.to_vec();
        nested_path.extend([3, idx as i32]);
        convert_message(
            nested,
            &full_name,
            &enclosing_fqn,
            &nested_path,
            strip_package,
            map_entries,
            comments,
            types,
        )?;
    }

    for (idx, e) in msg.enum_type.iter().enumerate() {
        let mut enum_path = path.to_vec();
        enum_path.extend([4, idx as i32]);
        types.push(convert_enum(e, &full_name, &enum_path, comments));
    }

    Ok(())
}

fn convert_proto_file(
    file: &ProtoFile,
    strip_package: &str,
    type_prefix: &str,
) -> Result<SchemaDoc> {
    let mut map_entries = BTreeMap::new();
    for msg in &file.message_type {
        collect_map_entries(&file.package, msg, &mut map_entries)?;
    }

    let mut types = Vec::new();
    for (idx, msg) in file.message_type.iter().enumerate() {
        convert_message(
            msg,
            type_prefix,
            &file.package,
            &[4, idx as i32],
            strip_package,
            &map_entries,
            &file.comments,
            &mut types,
        )?;
    }
    for (idx, e) in file.enum_type.iter().enumerate() {
        types.push(convert_enum(e, type_prefix, &[5, idx as i32], &file.comments));
    }

    let mut components = Vec::new();
    let mut methods = Vec::new();
    for (s_idx, svc) in file.service.iter().enumerate() {
        let svc_path = vec![6, s_idx as i32];
        let mut comp_name = svc.name.clone();
        let mut comp_index = None;
        let mut comp_opts = BTreeMap::new();
        for co in &svc.custom_options {
            match co.name.trim_start_matches('.') {
                "fval.component" => {
                    if let Some(s) = co.value.as_str() {
                        comp_name = s.to_owned();
                    }
                }
                "fval.component_id" => {
                    comp_index = co.value.as_u64().and_then(|v| u32::try_from(v).ok());
                }
                "fval.service_options" | "fval.options" => {
                    merge_options_json(&mut comp_opts, &co.value);
                }
                _ => {}
            }
        }
        components.push(ComponentDef {
            name: comp_name.clone(),
            index: comp_index,
            doc: file.comments.get(&svc_path).cloned(),
            deprecated: svc.deprecated,
            options: comp_opts,
        });
        for (m_idx, m) in svc.method.iter().enumerate() {
            let m_path = vec![6, s_idx as i32, 2, m_idx as i32];
            let comment = file.comments.get(&m_path).cloned();
            let summary = comment
                .as_deref()
                .and_then(|c| c.lines().find(|l| !l.trim().is_empty()))
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            let doc = comment.filter(|c| !c.is_empty() && c.trim() != summary);

            let mut options = BTreeMap::new();
            match m.idempotency_level {
                1 => {
                    options.insert(
                        "idempotency".to_owned(),
                        Value::String("no_side_effects".to_owned()),
                    );
                }
                2 => {
                    options.insert(
                        "idempotency".to_owned(),
                        Value::String("idempotent".to_owned()),
                    );
                }
                _ => {}
            }
            if m.client_streaming || m.server_streaming {
                let mut proto_m = Map::new();
                if m.client_streaming {
                    proto_m.insert("client_streaming".to_owned(), Value::Bool(true));
                }
                if m.server_streaming {
                    proto_m.insert("server_streaming".to_owned(), Value::Bool(true));
                }
                options.insert("proto".to_owned(), Value::Object(proto_m));
            }

            let mut method_name = m.name.clone();
            let mut method_index = None;
            let mut visibility = "public".to_owned();
            let mut errors = Vec::new();
            for co in &m.custom_options {
                match co.name.trim_start_matches('.') {
                    "fval.method" => {
                        if let Some(s) = co.value.as_str() {
                            method_name = s.to_owned();
                        }
                    }
                    "fval.method_id" => {
                        method_index = co.value.as_u64().and_then(|v| u32::try_from(v).ok());
                    }
                    "fval.visibility" => {
                        if let Some(s) = co.value.as_str() {
                            visibility = s.to_owned();
                        }
                    }
                    "fval.access" => {
                        if let Some(s) = co.value.as_str() {
                            options.insert("access".to_owned(), Value::String(s.to_owned()));
                        }
                    }
                    "fval.tier" => {
                        if let Some(s) = co.value.as_str() {
                            options.insert("tier".to_owned(), Value::String(s.to_owned()));
                        }
                    }
                    "fval.ui" => {
                        if let Some(s) = co.value.as_str() {
                            options.insert("ui".to_owned(), Value::String(s.to_owned()));
                        }
                    }
                    "fval.execution" => {
                        if let Some(s) = co.value.as_str() {
                            options.insert("execution".to_owned(), Value::String(s.to_owned()));
                        }
                    }
                    "fval.timeout" => {
                        if let Some(s) = co.value.as_str() {
                            options.insert("timeout".to_owned(), Value::String(s.to_owned()));
                        }
                    }
                    "fval.error" => {
                        if let Some(s) = co.value.as_str() {
                            let (name, desc) = match s.split_once(':') {
                                Some((n, d)) => (n.trim(), d.trim()),
                                None => (s.trim(), ""),
                            };
                            if !name.is_empty() {
                                errors.push(ErrorDef {
                                    name: name.to_owned(),
                                    description: desc.to_owned(),
                                });
                            }
                        }
                    }
                    "fval.errors" => {
                        if let Some(s) = co.value.as_str()
                            && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(s)
                        {
                            for item in arr {
                                if let Some(name) = item.get("name").and_then(Value::as_str) {
                                    errors.push(ErrorDef {
                                        name: name.to_owned(),
                                        description: item
                                            .get("description")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_owned(),
                                    });
                                }
                            }
                        }
                    }
                    "fval.method_options" | "fval.options" => {
                        merge_options_json(&mut options, &co.value);
                    }
                    _ => {}
                }
            }

            let req_type = resolve_proto_type_ref(&m.input_type, strip_package);
            let resp_type = resolve_proto_type_ref(&m.output_type, strip_package);

            methods.push(MethodDef {
                name: format!("{comp_name}.{method_name}"),
                component: comp_name.clone(),
                method: method_name,
                index: method_index,
                component_index: comp_index,
                summary,
                doc,
                visibility,
                request: ShapeDef {
                    type_ref: (!req_type.is_empty()).then_some(req_type),
                    fields: Vec::new(),
                    max_encoded_size: None,
                },
                response: ShapeDef {
                    type_ref: (!resp_type.is_empty()).then_some(resp_type),
                    fields: Vec::new(),
                    max_encoded_size: None,
                },
                errors,
                deprecated: m.deprecated,
                options,
            });
        }
    }

    let mut root_opts = BTreeMap::new();
    let mut proto_root = Map::new();
    let syntax = if file.syntax.is_empty() {
        "proto2"
    } else {
        file.syntax.as_str()
    };
    proto_root.insert("syntax".to_owned(), Value::String(syntax.to_owned()));
    if !file.name.is_empty() {
        proto_root.insert("file".to_owned(), Value::String(file.name.clone()));
    }
    if file.deprecated {
        proto_root.insert("deprecated".to_owned(), Value::Bool(true));
    }
    root_opts.insert("proto".to_owned(), Value::Object(proto_root));
    let mut version = None;
    let mut package = if !file.package.is_empty() {
        Some(file.package.clone())
    } else {
        None
    };
    for co in &file.custom_options {
        match co.name.trim_start_matches('.') {
            "fval.package" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    package = Some(s.to_owned());
                }
            }
            "fval.version" => {
                if let Some(s) = co.value.as_str() {
                    version = Some(s.to_owned());
                }
            }
            "fval.c_prefix" => {
                if let Some(s) = co.value.as_str()
                    && !s.is_empty()
                {
                    set_nested_opt(&mut root_opts, "c", "prefix", Value::String(s.to_owned()));
                }
            }
            "fval.file_options" | "fval.options" => {
                merge_options_json(&mut root_opts, &co.value);
            }
            _ => {}
        }
    }

    strip_synthetic_empty(&mut types, &mut methods);

    Ok(SchemaDoc {
        format: SCHEMA_FORMAT.to_owned(),
        package,
        version,
        imports: file.dependency.clone(),
        components,
        types,
        methods,
        options: root_opts,
    })
}

fn strip_synthetic_empty(types: &mut Vec<TypeDef>, methods: &mut [MethodDef]) {
    let is_trivial_empty = |t: &TypeDef| {
        t.name == "Empty"
            && t.kind == TypeKind::Record
            && t.fields.is_empty()
            && t.values.is_empty()
            && t.doc.as_deref().is_none_or(|d| d.trim().is_empty())
            && t.reserved_tags.is_empty()
            && t.reserved_names.is_empty()
            && !t.deprecated
            && t.options.is_empty()
    };
    let Some(empty_idx) = types.iter().position(is_trivial_empty) else {
        return;
    };
    let referenced_in_fields = types
        .iter()
        .flat_map(|t| t.fields.iter())
        .any(|f| f.field_type == "Empty" || f.field_type == ".Empty");
    if referenced_in_fields {
        return;
    }
    let mut normalized = false;
    for m in methods.iter_mut() {
        if m.request.type_ref.as_deref() == Some("Empty") && m.request.fields.is_empty() {
            m.request.type_ref = None;
            normalized = true;
        }
        if m.response.type_ref.as_deref() == Some("Empty") && m.response.fields.is_empty() {
            m.response.type_ref = None;
            normalized = true;
        }
    }
    if normalized {
        types.remove(empty_idx);
    }
}

/// Parse a `.proto` text source file directly (pure Rust via `protox-parse`, no `protoc`)
/// into a canonical [`SchemaDoc`], preserving doc comments and `(fval.*)` custom options.
pub fn schema_doc_from_proto(
    file_name: &str,
    source: &str,
    component_override: Option<&str>,
) -> Result<SchemaDoc> {
    let fdp = protox_parse::parse(file_name, source)
        .map_err(|e| anyhow!("parse protobuf source {file_name}: {e}"))?;
    let bytes = prost::Message::encode_to_vec(&fdp);
    let mut doc = schema_doc_from_file_descriptor(&bytes)?;
    if doc.components.is_empty()
        && let Some(comp) = component_override.filter(|s| !s.is_empty())
    {
        doc.components.push(ComponentDef {
            name: comp.to_owned(),
            ..Default::default()
        });
    }
    Ok(doc)
}

/// Decode a single binary `google.protobuf.FileDescriptorProto` into a [`SchemaDoc`].
pub fn schema_doc_from_file_descriptor(bytes: &[u8]) -> Result<SchemaDoc> {
    if bytes.is_empty() {
        bail!("empty protobuf FileDescriptorProto");
    }
    let mut r = WireReader::new(bytes);
    let file = parse_file_descriptor_proto(&mut r)?;
    convert_proto_file(&file, &file.package, "")
}

/// Decode a binary `google.protobuf.FileDescriptorSet` into one [`SchemaDoc`]
/// per embedded `FileDescriptorProto`.
pub fn schema_docs_from_descriptor_set(bytes: &[u8]) -> Result<Vec<SchemaDoc>> {
    let files = parse_file_descriptor_set(bytes)?;
    files
        .iter()
        .map(|file| convert_proto_file(file, &file.package, ""))
        .collect()
}

/// Decode a binary `google.protobuf.FileDescriptorSet` and merge all embedded
/// descriptors into a single canonical [`SchemaDoc`].
pub fn schema_doc_from_descriptor_set(
    bytes: &[u8],
    component_override: Option<&str>,
) -> Result<SchemaDoc> {
    let files = parse_file_descriptor_set(bytes)?;
    let distinct_packages: BTreeSet<&str> = files.iter().map(|f| f.package.as_str()).collect();
    let qualify_types = distinct_packages.len() > 1;
    let docs: Vec<SchemaDoc> = files
        .iter()
        .map(|file| {
            if qualify_types {
                convert_proto_file(file, "", &file.package)
            } else {
                convert_proto_file(file, &file.package, "")
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let primary_idx = docs
        .iter()
        .rposition(|d| !d.methods.is_empty() || !d.components.is_empty())
        .unwrap_or(docs.len() - 1);

    let package = docs[primary_idx]
        .package
        .clone()
        .or_else(|| docs.iter().rev().find_map(|d| d.package.clone()));
    let version = docs[primary_idx]
        .version
        .clone()
        .or_else(|| docs.iter().rev().find_map(|d| d.version.clone()));
    let mut merged = SchemaDoc {
        format: SCHEMA_FORMAT.to_owned(),
        package,
        version,
        imports: Vec::new(),
        components: Vec::new(),
        types: Vec::new(),
        methods: Vec::new(),
        options: docs[primary_idx].options.clone(),
    };

    let mut seen_imports = BTreeSet::new();
    let mut seen_components = BTreeSet::new();
    let mut seen_types = BTreeSet::new();
    let mut seen_methods = BTreeSet::new();

    for doc in docs {
        for imp in doc.imports {
            if seen_imports.insert(imp.clone()) {
                merged.imports.push(imp);
            }
        }
        for comp in doc.components {
            if seen_components.insert(comp.name.clone()) {
                merged.components.push(comp);
            }
        }
        for ty in doc.types {
            if seen_types.insert(ty.name.clone()) {
                merged.types.push(ty);
            }
        }
        for m in doc.methods {
            if seen_methods.insert(m.name.clone()) {
                merged.methods.push(m);
            }
        }
    }

    if merged.components.is_empty()
        && let Some(comp) = component_override.filter(|s| !s.is_empty())
    {
        merged.components.push(ComponentDef {
            name: comp.to_owned(),
            ..Default::default()
        });
    }

    strip_synthetic_empty(&mut merged.types, &mut merged.methods);

    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tiny protobuf wire encoder for hermetic unit tests.
    fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }

    fn pb_key(out: &mut Vec<u8>, field: u32, wire_type: u8) {
        pb_varint(out, (u64::from(field) << 3) | u64::from(wire_type));
    }

    fn pb_u64(out: &mut Vec<u8>, field: u32, v: u64) {
        pb_key(out, field, 0);
        pb_varint(out, v);
    }

    fn pb_i32(out: &mut Vec<u8>, field: u32, v: i32) {
        pb_key(out, field, 0);
        pb_varint(out, (v as i64) as u64);
    }

    fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
        pb_key(out, field, 2);
        pb_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    fn pb_str(out: &mut Vec<u8>, field: u32, s: &str) {
        pb_bytes(out, field, s.as_bytes());
    }

    fn pb_msg(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut buf = Vec::new();
        f(&mut buf);
        buf
    }

    fn build_rich_descriptor_set() -> Vec<u8> {
        let enum_status = pb_msg(|e| {
            pb_str(e, 1, "OpStatus");
            pb_bytes(
                e,
                2,
                &pb_msg(|v| {
                    pb_str(v, 1, "OP_OK");
                    pb_i32(v, 2, 0);
                }),
            );
            pb_bytes(
                e,
                2,
                &pb_msg(|v| {
                    pb_str(v, 1, "OP_ERR_FAIL");
                    pb_i32(v, 2, -5);
                }),
            );
            pb_bytes(
                e,
                2,
                &pb_msg(|v| {
                    pb_str(v, 1, "OP_ALIAS");
                    pb_i32(v, 2, -5);
                }),
            );
            pb_bytes(
                e,
                2,
                &pb_msg(|v| {
                    pb_str(v, 1, "OP_ERR_TIMEOUT");
                    pb_i32(v, 2, -12);
                }),
            );
            pb_bytes(
                e,
                3,
                &pb_msg(|opts| {
                    pb_u64(opts, 2, 1); // allow_alias = true
                }),
            );
            // Inclusive enum reserved range: 10..=12
            pb_bytes(
                e,
                4,
                &pb_msg(|rr| {
                    pb_i32(rr, 1, 10);
                    pb_i32(rr, 2, 12);
                }),
            );
            pb_str(e, 5, "OLD_STATE");
        });

        let nested_inner = pb_msg(|m| {
            pb_str(m, 1, "Inner");
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "key");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 1); // optional
                    pb_i32(f, 5, 12); // bytes
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "delta");
                    pb_i32(f, 3, 2);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 17); // sint32
                }),
            );
        });

        let labels_entry = pb_msg(|m| {
            pb_str(m, 1, "LabelsEntry");
            pb_bytes(
                m,
                7,
                &pb_msg(|opts| {
                    pb_u64(opts, 7, 1); // map_entry = true
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "key");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 9); // string
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "value");
                    pb_i32(f, 3, 2);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 11); // message
                    pb_str(f, 6, ".example.test.Outer.Inner");
                }),
            );
        });

        let ports_entry = pb_msg(|m| {
            pb_str(m, 1, "PortsEntry");
            pb_bytes(
                m,
                7,
                &pb_msg(|opts| {
                    pb_u64(opts, 7, 1);
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "key");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 5); // int32
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "value");
                    pb_i32(f, 3, 2);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 13); // uint32
                }),
            );
        });

        let outer_msg = pb_msg(|m| {
            pb_str(m, 1, "Outer");
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "status");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 14); // enum
                    pb_str(f, 6, ".example.test.OpStatus");
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "labels");
                    pb_i32(f, 3, 2);
                    pb_i32(f, 4, 3); // repeated
                    pb_i32(f, 5, 11); // message
                    pb_str(f, 6, ".example.test.Outer.LabelsEntry");
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "ports");
                    pb_i32(f, 3, 3);
                    pb_i32(f, 4, 3);
                    pb_i32(f, 5, 11);
                    pb_str(f, 6, ".example.test.Outer.PortsEntry");
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "node_id");
                    pb_i32(f, 3, 4);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 9);
                    pb_i32(f, 9, 0); // real oneof index 0 ("target")
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "mac");
                    pb_i32(f, 3, 5);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 9);
                    pb_i32(f, 9, 0); // real oneof index 0 ("target")
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "opt_seq");
                    pb_i32(f, 3, 6);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 6); // fixed64
                    pb_i32(f, 9, 1); // synthetic oneof index 1
                    pb_u64(f, 17, 1); // proto3_optional = true
                }),
            );
            pb_bytes(m, 3, &nested_inner);
            pb_bytes(m, 3, &labels_entry);
            pb_bytes(m, 3, &ports_entry);
            pb_bytes(m, 8, &pb_msg(|o| pb_str(o, 1, "target")));
            pb_bytes(m, 8, &pb_msg(|o| pb_str(o, 1, "_opt_seq")));
            // Exclusive message reserved range: [90, 100) -> inclusive [90, 99]
            pb_bytes(
                m,
                9,
                &pb_msg(|rr| {
                    pb_i32(rr, 1, 90);
                    pb_i32(rr, 2, 100);
                }),
            );
            pb_str(m, 10, "legacy_field");
        });

        let service = pb_msg(|s| {
            pb_str(s, 1, "DemoSync");
            pb_bytes(
                s,
                2,
                &pb_msg(|m| {
                    pb_str(m, 1, "Push");
                    pb_str(m, 2, ".example.test.Outer");
                    pb_str(m, 3, ".example.test.Outer");
                    pb_bytes(
                        m,
                        4,
                        &pb_msg(|opts| {
                            pb_u64(opts, 34, 2); // IDEMPOTENT
                        }),
                    );
                    pb_u64(m, 5, 1); // client_streaming
                }),
            );
        });

        let sci = pb_msg(|sci| {
            // Comment on Outer message [4, 0]
            pb_bytes(
                sci,
                1,
                &pb_msg(|loc| {
                    pb_bytes(loc, 1, &[4, 0]);
                    pb_str(loc, 3, " Outer request payload ");
                }),
            );
            // Comment on Outer.status field [4, 0, 2, 0]
            pb_bytes(
                sci,
                1,
                &pb_msg(|loc| {
                    pb_bytes(loc, 1, &[4, 0, 2, 0]);
                    pb_str(loc, 3, "Operation status code");
                }),
            );
            // Comment on DemoSync.Push [6, 0, 2, 0]
            pb_bytes(
                sci,
                1,
                &pb_msg(|loc| {
                    pb_bytes(loc, 1, &[6, 0, 2, 0]);
                    pb_str(loc, 3, "Push sync state\nDetails here");
                }),
            );
        });

        let file = pb_msg(|f| {
            pb_str(f, 1, "example/test/sync.proto");
            pb_str(f, 2, "example.test");
            pb_str(f, 3, "google/protobuf/timestamp.proto");
            pb_bytes(f, 4, &outer_msg);
            pb_bytes(f, 5, &enum_status);
            pb_bytes(f, 6, &service);
            pb_bytes(f, 9, &sci);
            pb_str(f, 12, "proto3");
        });

        pb_msg(|fds| {
            pb_bytes(fds, 1, &file);
        })
    }

    #[test]
    fn imports_file_descriptor_set_with_maps_oneof_proto3_optional_signed_enums_and_comments() {
        let bytes = build_rich_descriptor_set();
        let doc = schema_doc_from_descriptor_set(&bytes, None).unwrap();

        assert_eq!(doc.format, SCHEMA_FORMAT);
        assert_eq!(doc.package.as_deref(), Some("example.test"));
        assert_eq!(doc.imports, vec!["google/protobuf/timestamp.proto"]);
        assert_eq!(doc.components[0].name, "DemoSync");

        // LabelsEntry / PortsEntry must not be emitted as standalone TypeDefs.
        let type_names: Vec<&str> = doc.types.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(type_names, vec!["Outer", "Outer.Inner", "OpStatus"]);

        let outer = doc.types.iter().find(|t| t.name == "Outer").unwrap();
        assert_eq!(outer.doc.as_deref(), Some("Outer request payload"));
        assert_eq!(outer.reserved_tags, vec![(90, 99)]);
        assert_eq!(outer.reserved_names, vec!["legacy_field"]);

        let status = outer.fields.iter().find(|f| f.name == "status").unwrap();
        assert_eq!(status.field_type, "OpStatus");
        assert_eq!(status.description.as_deref(), Some("Operation status code"));

        let labels = outer.fields.iter().find(|f| f.name == "labels").unwrap();
        assert!(!labels.repeated);
        assert_eq!(labels.map_key, Some(MapKeyKind::String));
        assert_eq!(labels.field_type, "Outer.Inner");

        let ports = outer.fields.iter().find(|f| f.name == "ports").unwrap();
        assert_eq!(ports.map_key, Some(MapKeyKind::Int));
        assert_eq!(ports.field_type, "u32");
        assert_eq!(ports.options["proto"]["map_key_type"], "int32");

        let node_id = outer.fields.iter().find(|f| f.name == "node_id").unwrap();
        assert_eq!(node_id.oneof.as_deref(), Some("target"));
        let mac = outer.fields.iter().find(|f| f.name == "mac").unwrap();
        assert_eq!(mac.oneof.as_deref(), Some("target"));

        let opt_seq = outer.fields.iter().find(|f| f.name == "opt_seq").unwrap();
        assert_eq!(opt_seq.oneof, None);
        assert_eq!(opt_seq.field_type, "u64");
        assert_eq!(opt_seq.options["proto"]["type"], "fixed64");
        assert_eq!(opt_seq.options["proto"]["presence"], "explicit");

        let inner = doc.types.iter().find(|t| t.name == "Outer.Inner").unwrap();
        let delta = inner.fields.iter().find(|f| f.name == "delta").unwrap();
        assert_eq!(delta.field_type, "i32");
        assert_eq!(delta.options["proto"]["type"], "sint32");

        let op_status = doc.types.iter().find(|t| t.name == "OpStatus").unwrap();
        assert!(op_status.allow_alias);
        assert_eq!(op_status.reserved_tags, vec![(10, 12)]);
        assert_eq!(op_status.values[1].value, -5);

        let method = &doc.methods[0];
        assert_eq!(method.name, "DemoSync.Push");
        assert_eq!(method.summary, "Push sync state");
        assert_eq!(method.doc.as_deref(), Some("Push sync state\nDetails here"));
        assert_eq!(method.request.type_ref.as_deref(), Some("Outer"));
        assert_eq!(method.options["idempotency"], "idempotent");
        assert_eq!(method.options["proto"]["client_streaming"], true);
    }

    #[test]
    fn rejects_unsupported_non_int_string_protobuf_map_keys() {
        let mut m = pb_msg(|m| {
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "raw_map");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 3);
                    pb_i32(f, 5, 11);
                    pb_str(f, 6, "RawMapEntry");
                }),
            );
        });
        let bad_entry = pb_msg(|m| {
            pb_str(m, 1, "RawMapEntry");
            pb_bytes(m, 7, &pb_msg(|opts| pb_u64(opts, 7, 1)));
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "key");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 12); // bytes map key -> unsupported in protobuf
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "value");
                    pb_i32(f, 3, 2);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 9);
                }),
            );
        });
        pb_bytes(&mut m, 3, &bad_entry);
        let fd = pb_msg(|f| {
            pb_str(f, 1, "test.proto");
            pb_str(f, 2, "demo");
            pb_bytes(f, 4, &m);
        });
        let fds = pb_msg(|s| pb_bytes(s, 1, &fd));
        assert!(schema_doc_from_descriptor_set(&fds, None).is_err());

        // map<bool, string> IS valid in Protobuf and imports cleanly.
        let mut bool_holder = pb_msg(|m| {
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "flags");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 3);
                    pb_i32(f, 5, 11);
                    pb_str(f, 6, "FlagsEntry");
                }),
            );
        });
        let bool_map_entry = pb_msg(|m| {
            pb_str(m, 1, "FlagsEntry");
            pb_bytes(m, 7, &pb_msg(|opts| pb_u64(opts, 7, 1)));
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "key");
                    pb_i32(f, 3, 1);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 8); // bool map key -> valid
                }),
            );
            pb_bytes(
                m,
                2,
                &pb_msg(|f| {
                    pb_str(f, 1, "value");
                    pb_i32(f, 3, 2);
                    pb_i32(f, 4, 1);
                    pb_i32(f, 5, 9);
                }),
            );
        });
        pb_bytes(&mut bool_holder, 3, &bool_map_entry);
        let fd2 = pb_msg(|f| {
            pb_str(f, 1, "test.proto");
            pb_str(f, 2, "demo");
            pb_bytes(f, 4, &bool_holder);
        });
        let fds2 = pb_msg(|s| pb_bytes(s, 1, &fd2));
        let imported = schema_doc_from_descriptor_set(&fds2, None).unwrap();
        assert_eq!(imported.types[0].fields[0].map_key, Some(MapKeyKind::Bool));
    }

    #[test]
    fn fval_options_proto_parses_with_protox() {
        let fdp = protox_parse::parse("fval.proto", crate::FVAL_OPTIONS_PROTO)
            .expect("fval.proto must parse cleanly as valid proto3");
        assert_eq!(fdp.package.as_deref(), Some("fval"));
    }
}
