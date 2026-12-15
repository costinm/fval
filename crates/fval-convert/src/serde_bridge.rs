//! Direct `serde::Serialize` <-> Part 2 `fval::flat` (and Part 1 `fval::wire`).
//!
//! Supports:
//! - Pure `#![no_std]` zero-copy & zero-allocation Serde deserialization and wire serialization
//!   over [`fval::schema::SchemaView`] (`from_flat_with_schema_view`, `from_val_with_schema_view`,
//!   `from_wire_with_schema_view`, `from_flat_zero_copy`, `from_val_zero_copy`,
//!   `from_wire_zero_copy`, `to_wire_with_schema_view`, `to_wire_slice_with_schema_view`,
//!   `to_wire_into`, `to_wire_tagged_into`).
//! - Under `std`: untyped serialization (`to_flat` / `to_wire`), auto-tagged serialization
//!   (`to_flat_tagged` / `to_wire_tagged`), owning `from_flat` / `from_wire` / `from_val`, and
//!   owned-`Schema` helpers (`to_flat_with_schema`, `from_flat_with_schema`, `to_wire_with_schema`,
//!   `from_wire_with_schema`, `from_val_with_schema`).

pub use crate::serde_zero::{
    SerdeError, from_flat_with_schema_view, from_flat_zero_copy, from_val_with_schema_view,
    from_val_zero_copy, from_wire_with_schema_view, from_wire_zero_copy, to_wire_into,
    to_wire_slice_with_schema_view, to_wire_tagged_into, to_wire_with_schema_view,
};

#[cfg(feature = "std")]
mod std_bridge {
    use std::collections::{BTreeMap, HashMap};
    use std::fmt;

    use fval::flat::{Builder, Flat, Kind, StagedSlot, Val, VecStorage};
    use fval::schema::{FieldDef, FieldFlags, FieldType, Schema, TypeDef, TypeKind};
    use fval::wire::{Decoder, Encoder};
    use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
    use serde::ser::{
        self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
        SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
    };

    use crate::{ConvertError, FlatBudgetCell, Result, get_type, packed_stride};

    impl From<crate::serde_zero::SerdeError> for ConvertError {
        fn from(e: crate::serde_zero::SerdeError) -> Self {
            match e {
                crate::serde_zero::SerdeError::Fval(fe) => Self::Fval(fe),
                crate::serde_zero::SerdeError::Utf8 => Self::Utf8,
                crate::serde_zero::SerdeError::Schema => Self::Schema("schema mismatch".into()),
                crate::serde_zero::SerdeError::Unsupported => {
                    Self::Serde("unsupported in zero-alloc mode".into())
                }
                crate::serde_zero::SerdeError::Custom => Self::Serde("serde error".into()),
            }
        }
    }

impl ser::Error for ConvertError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::Serde(msg.to_string())
    }
}

impl de::Error for ConvertError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::Serde(msg.to_string())
    }
}

// ============================================================================
// Public entry points
// ============================================================================

/// Serialize any `serde::Serialize` value directly into a Part 2 `Flat` buffer (string-keyed `MAP`s).
pub fn to_flat<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut ser = FlatSerializer {
        b: Builder::new_vec(),
        mode: SerMode::Map,
    };
    value.serialize(&mut ser)?;
    Ok(ser.b.finish_vec()?)
}

/// Deserialize any `serde::DeserializeOwned` value directly from a Part 2 `Flat` buffer.
///
/// Supports `MAP`, `TAGGED` (1-based auto-assigned field tags), and dense `LIST` tuples.
pub fn from_flat<T: DeserializeOwned>(flat_bytes: &[u8]) -> Result<T> {
    let flat = Flat::from_bytes(flat_bytes)?;
    flat.validate_all()?;
    from_val(flat.root())
}

/// Serialize any `serde::Serialize` value to Part 1 (`fval::wire`) bytes via Part 2 `Flat`.
pub fn to_wire<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let flat_bytes = to_flat(value)?;
    flat_to_wire(&flat_bytes)
}

/// Deserialize any `serde::DeserializeOwned` value from Part 1 (`fval::wire`) bytes via Part 2 `Flat`.
pub fn from_wire<T: DeserializeOwned>(wire_bytes: &[u8]) -> Result<T> {
    let flat_bytes = fval::flat::from_wire_value(wire_bytes)?;
    from_flat(&flat_bytes)
}

/// Deserialize from any Part 2 [`Val`] handle without an external schema.
pub fn from_val<'de, T: de::Deserialize<'de>>(val: Val<'de>) -> Result<T> {
    let budget = FlatBudgetCell::for_val(val);
    T::deserialize(ValDeserializer {
        val,
        schema: None,
        depth: 0,
        budget: &budget,
    })
}

/// Serialize any `serde::Serialize` value into Part 2 `Flat` using 1-based declaration-order `TAGGED` containers.
pub fn to_flat_tagged<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut ser = FlatSerializer {
        b: Builder::new_vec(),
        mode: SerMode::AutoTagged,
    };
    value.serialize(&mut ser)?;
    Ok(ser.b.finish_vec()?)
}

/// Serialize any `serde::Serialize` value into Part 1 `wire` using 1-based declaration-order `TAGGED` containers.
pub fn to_wire_tagged<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let flat_bytes = to_flat_tagged(value)?;
    flat_to_wire(&flat_bytes)
}

/// Serialize a `serde::Serialize` value into a Part 2 `Flat` buffer guided by `schema` and `root_type`.
pub fn to_flat_with_schema<T: Serialize + ?Sized>(
    schema: &Schema,
    root_type: u32,
    value: &T,
) -> Result<Vec<u8>> {
    let _ = get_type(schema, root_type)?;
    let mut ser = FlatSerializer {
        b: Builder::new_vec(),
        mode: SerMode::Schema {
            schema,
            ctx: SchemaCtx::Type(root_type),
        },
    };
    value.serialize(&mut ser)?;
    Ok(ser.b.finish_vec()?)
}

/// Serialize a `serde::Serialize` value into Part 1 `wire` bytes guided by `schema` and `root_type`.
pub fn to_wire_with_schema<T: Serialize + ?Sized>(
    schema: &Schema,
    root_type: u32,
    value: &T,
) -> Result<Vec<u8>> {
    let flat_bytes = to_flat_with_schema(schema, root_type, value)?;
    flat_to_wire(&flat_bytes)
}

/// Deserialize from Part 2 `Flat` bytes guided by `schema` and `root_type`.
pub fn from_flat_with_schema<T: DeserializeOwned>(
    schema: &Schema,
    root_type: u32,
    flat_bytes: &[u8],
) -> Result<T> {
    let _ = get_type(schema, root_type)?;
    let flat = Flat::from_bytes(flat_bytes)?;
    flat.validate_all()?;
    from_val_with_schema(schema, root_type, flat.root())
}

/// Deserialize from Part 1 `wire` bytes guided by `schema` and `root_type`.
pub fn from_wire_with_schema<T: DeserializeOwned>(
    schema: &Schema,
    root_type: u32,
    wire_bytes: &[u8],
) -> Result<T> {
    let flat_bytes = fval::flat::from_wire_value(wire_bytes)?;
    from_flat_with_schema(schema, root_type, &flat_bytes)
}

/// Deserialize from a Part 2 [`Val`] handle guided by `schema` and `root_type`.
pub fn from_val_with_schema<'de, T: de::Deserialize<'de>>(
    schema: &'de Schema,
    root_type: u32,
    val: Val<'de>,
) -> Result<T> {
    let _ = get_type(schema, root_type)?;
    let budget = FlatBudgetCell::for_val(val);
    T::deserialize(ValDeserializer {
        val,
        schema: Some((schema, SchemaCtx::Type(root_type))),
        depth: 0,
        budget: &budget,
    })
}

fn flat_to_wire(flat_bytes: &[u8]) -> Result<Vec<u8>> {
    let flat = Flat::from_bytes(flat_bytes)?;
    let mut enc = Encoder::to_vec();
    flat.to_wire(&mut enc)?;
    Ok(enc.finish_vec())
}

// ============================================================================
// Shared schema navigation helpers
// ============================================================================

#[derive(Clone, Copy)]
enum SchemaCtx<'a> {
    /// Whole named TypeDef (message, tuple, or enum).
    Type(u32),
    /// Struct field itself (inspects container flags MAP/SET/PACKED/REPEATED).
    Field(&'a FieldDef),
    /// Individual element or value of a container/scalar field.
    Elem(&'a FieldDef),
}

impl<'a> SchemaCtx<'a> {
    fn resolve_type(self, schema: &'a Schema) -> Result<Option<&'a TypeDef>> {
        match self {
            SchemaCtx::Type(ti) => Ok(Some(get_type(schema, ti)?)),
            SchemaCtx::Field(fd) | SchemaCtx::Elem(fd) => match fd.ftype {
                FieldType::Tagged | FieldType::Enum => {
                    let ti = fd.target.ok_or_else(|| {
                        ConvertError::Schema(format!("field {} missing target type", fd.name))
                    })?;
                    Ok(Some(get_type(schema, ti)?))
                }
                _ => Ok(None),
            },
        }
    }

    fn resolve_record(self, schema: &'a Schema) -> Result<Option<&'a TypeDef>> {
        match self.resolve_type(schema)? {
            Some(td) if matches!(td.kind, TypeKind::Tagged | TypeKind::Tuple) => Ok(Some(td)),
            _ => Ok(None),
        }
    }

    fn resolve_enum(self, schema: &'a Schema) -> Result<Option<&'a TypeDef>> {
        match self.resolve_type(schema)? {
            Some(td) if td.kind == TypeKind::Enum => Ok(Some(td)),
            _ => Ok(None),
        }
    }

    fn child_elem(self, schema: &'a Schema) -> Option<SchemaCtx<'a>> {
        match self {
            SchemaCtx::Field(fd) => Some(SchemaCtx::Elem(fd)),
            SchemaCtx::Elem(fd) => fd.target.and_then(|ti| {
                schema.types.get(ti as usize)?;
                Some(SchemaCtx::Type(ti))
            }),
            SchemaCtx::Type(_) => None,
        }
    }
}

fn find_schema_field<'a>(td: &'a TypeDef, key: &str) -> Option<&'a FieldDef> {
    td.fields.iter().find(|f| {
        f.name == key
            || f.meta
                .as_ref()
                .and_then(|m| m.json_name.as_deref())
                .is_some_and(|jn| jn == key)
    })
}

fn find_variant_for_name(name: &str, variants: &'static [&'static str]) -> Option<&'static str> {
    if let Some(&exact) = variants.iter().find(|&&v| v == name) {
        return Some(exact);
    }
    let norm = |s: &str| -> String {
        s.bytes()
            .filter(|b| *b != b'_')
            .map(|b| b.to_ascii_lowercase() as char)
            .collect()
    };
    let target = norm(name);
    let mut matched: Option<&'static str> = None;
    for &v in variants {
        if norm(v) == target {
            if matched.is_some() {
                return None;
            }
            matched = Some(v);
        }
    }
    matched
}

// ============================================================================
// Serializer
// ============================================================================

#[derive(Clone, Copy)]
enum SerMode<'a> {
    Map,
    AutoTagged,
    Schema {
        schema: &'a Schema,
        ctx: SchemaCtx<'a>,
    },
}

struct FlatSerializer<'a> {
    b: Builder<VecStorage, Vec<StagedSlot>>,
    mode: SerMode<'a>,
}

enum CompoundKind<'a> {
    Standard {
        close: u8,
        saved_mode: SerMode<'a>,
    },
    AutoTagged {
        next_tag: u64,
        saved_mode: SerMode<'a>,
    },
    SchemaTagged {
        schema: &'a Schema,
        td: &'a TypeDef,
        saved_mode: SerMode<'a>,
    },
    SchemaTuple {
        schema: &'a Schema,
        td: &'a TypeDef,
        slots: BTreeMap<u32, Vec<u8>>,
        saved_mode: SerMode<'a>,
    },
    SchemaPacked {
        ftype: FieldType,
        stride: u32,
        raw: Vec<u8>,
        saved_mode: SerMode<'a>,
    },
}

struct FlatCompound<'s, 'a> {
    ser: &'s mut FlatSerializer<'a>,
    kind: CompoundKind<'a>,
}

impl<'s, 'a> FlatCompound<'s, 'a> {
    fn finish(self) -> Result<()> {
        match self.kind {
            CompoundKind::Standard { close, saved_mode } => {
                for _ in 0..close {
                    self.ser.b.end()?;
                }
                self.ser.mode = saved_mode;
                Ok(())
            }
            CompoundKind::AutoTagged { saved_mode, .. }
            | CompoundKind::SchemaTagged { saved_mode, .. } => {
                self.ser.b.end()?;
                self.ser.mode = saved_mode;
                Ok(())
            }
            CompoundKind::SchemaTuple {
                slots, saved_mode, ..
            } => {
                self.ser.b.begin_list()?;
                if let Some(&max_tag) = slots.keys().next_back() {
                    for tag in 1..=max_tag {
                        if let Some(wire) = slots.get(&tag) {
                            let mut dec = Decoder::new(wire);
                            self.ser.b.push_from_wire(&mut dec)?;
                        } else {
                            self.ser.b.none()?;
                        }
                    }
                }
                self.ser.b.end()?;
                self.ser.mode = saved_mode;
                Ok(())
            }
            CompoundKind::SchemaPacked {
                stride,
                raw,
                saved_mode,
                ..
            } => {
                let count = u32::try_from(raw.len() / stride as usize)
                    .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
                self.ser.b.vec(stride, count, &raw)?;
                self.ser.mode = saved_mode;
                Ok(())
            }
        }
    }
}

impl<'s, 'a> ser::Serializer for &'s mut FlatSerializer<'a> {
    type Ok = ();
    type Error = ConvertError;
    type SerializeSeq = FlatCompound<'s, 'a>;
    type SerializeTuple = FlatCompound<'s, 'a>;
    type SerializeTupleStruct = FlatCompound<'s, 'a>;
    type SerializeTupleVariant = FlatCompound<'s, 'a>;
    type SerializeMap = FlatCompound<'s, 'a>;
    type SerializeStruct = FlatCompound<'s, 'a>;
    type SerializeStructVariant = FlatCompound<'s, 'a>;

    fn serialize_bool(self, v: bool) -> Result<()> {
        Ok(self.b.bool(v)?)
    }
    fn serialize_i8(self, v: i8) -> Result<()> {
        Ok(self.b.i64(v as i64)?)
    }
    fn serialize_i16(self, v: i16) -> Result<()> {
        Ok(self.b.i64(v as i64)?)
    }
    fn serialize_i32(self, v: i32) -> Result<()> {
        Ok(self.b.i64(v as i64)?)
    }
    fn serialize_i64(self, v: i64) -> Result<()> {
        Ok(self.b.i64(v)?)
    }
    fn serialize_u8(self, v: u8) -> Result<()> {
        Ok(self.b.u64(v as u64)?)
    }
    fn serialize_u16(self, v: u16) -> Result<()> {
        Ok(self.b.u64(v as u64)?)
    }
    fn serialize_u32(self, v: u32) -> Result<()> {
        Ok(self.b.u64(v as u64)?)
    }
    fn serialize_u64(self, v: u64) -> Result<()> {
        Ok(self.b.u64(v)?)
    }
    fn serialize_f32(self, v: f32) -> Result<()> {
        Ok(self.b.f32(v)?)
    }
    fn serialize_f64(self, v: f64) -> Result<()> {
        Ok(self.b.f64(v)?)
    }
    fn serialize_char(self, v: char) -> Result<()> {
        let mut buf = [0u8; 4];
        Ok(self.b.bytes(v.encode_utf8(&mut buf).as_bytes())?)
    }
    fn serialize_str(self, v: &str) -> Result<()> {
        Ok(self.b.bytes(v.as_bytes())?)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        Ok(self.b.bytes(v)?)
    }
    fn serialize_none(self) -> Result<()> {
        Ok(self.b.none()?)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<()> {
        Ok(self.b.none()?)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<()> {
        Ok(self.b.none()?)
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<()> {
        if let SerMode::Schema { schema, ctx } = self.mode
            && let Some(ed) = ctx.resolve_enum(schema)?
        {
            let norm = |s: &str| -> String {
                s.bytes()
                    .filter(|b| *b != b'_')
                    .map(|b| b.to_ascii_lowercase() as char)
                    .collect()
            };
            let found = ed
                .values
                .iter()
                .find(|ev| ev.name == variant)
                .or_else(|| {
                    ed.values
                        .iter()
                        .find(|ev| ev.name.eq_ignore_ascii_case(variant))
                })
                .or_else(|| {
                    let target = norm(variant);
                    let mut m = ed.values.iter().filter(|ev| norm(&ev.name) == target);
                    let first = m.next();
                    if m.next().is_some() { None } else { first }
                })
                .ok_or_else(|| {
                    ConvertError::Schema(format!("unknown enum variant {}.{}", ed.name, variant))
                })?;
            return Ok(self.b.i64(found.number as i64)?);
        }
        Ok(self.b.bytes(variant.as_bytes())?)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<()> {
        self.b.begin_map()?;
        self.b.bytes(variant.as_bytes())?;
        value.serialize(&mut *self)?;
        Ok(self.b.end()?)
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<FlatCompound<'s, 'a>> {
        let saved_mode = self.mode;
        if let SerMode::Schema {
            schema,
            ctx: SchemaCtx::Field(fd),
        } = saved_mode
        {
            if fd.flags.has(FieldFlags::PACKED) {
                let stride = packed_stride(fd.ftype, fd.flags)?;
                return Ok(FlatCompound {
                    ser: self,
                    kind: CompoundKind::SchemaPacked {
                        ftype: fd.ftype,
                        stride,
                        raw: Vec::new(),
                        saved_mode,
                    },
                });
            }
            if fd.flags.has(FieldFlags::SET) {
                self.b.begin_set()?;
            } else {
                self.b.begin_list()?;
            }
            self.mode = SerMode::Schema {
                schema,
                ctx: SchemaCtx::Elem(fd),
            };
            return Ok(FlatCompound {
                ser: self,
                kind: CompoundKind::Standard {
                    close: 1,
                    saved_mode,
                },
            });
        }
        self.b.begin_list()?;
        Ok(FlatCompound {
            ser: self,
            kind: CompoundKind::Standard {
                close: 1,
                saved_mode,
            },
        })
    }
    fn serialize_tuple(self, len: usize) -> Result<FlatCompound<'s, 'a>> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<FlatCompound<'s, 'a>> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<FlatCompound<'s, 'a>> {
        let saved_mode = self.mode;
        self.b.begin_map()?;
        self.b.bytes(variant.as_bytes())?;
        self.b.begin_list()?;
        Ok(FlatCompound {
            ser: self,
            kind: CompoundKind::Standard {
                close: 2,
                saved_mode,
            },
        })
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<FlatCompound<'s, 'a>> {
        let saved_mode = self.mode;
        self.b.begin_map()?;
        if let SerMode::Schema {
            schema,
            ctx: SchemaCtx::Field(fd),
        } = saved_mode
        {
            self.mode = SerMode::Schema {
                schema,
                ctx: SchemaCtx::Elem(fd),
            };
        }
        Ok(FlatCompound {
            ser: self,
            kind: CompoundKind::Standard {
                close: 1,
                saved_mode,
            },
        })
    }
    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<FlatCompound<'s, 'a>> {
        let saved_mode = self.mode;
        match saved_mode {
            SerMode::Map => {
                self.b.begin_map()?;
                Ok(FlatCompound {
                    ser: self,
                    kind: CompoundKind::Standard {
                        close: 1,
                        saved_mode,
                    },
                })
            }
            SerMode::AutoTagged => {
                self.b.begin_tagged()?;
                Ok(FlatCompound {
                    ser: self,
                    kind: CompoundKind::AutoTagged {
                        next_tag: 1,
                        saved_mode,
                    },
                })
            }
            SerMode::Schema { schema, ctx } => {
                let td = ctx.resolve_record(schema)?.ok_or_else(|| {
                    ConvertError::Schema("expected struct TypeDef in schema context".into())
                })?;
                match td.kind {
                    TypeKind::Tagged => {
                        self.b.begin_tagged()?;
                        Ok(FlatCompound {
                            ser: self,
                            kind: CompoundKind::SchemaTagged {
                                schema,
                                td,
                                saved_mode,
                            },
                        })
                    }
                    TypeKind::Tuple => Ok(FlatCompound {
                        ser: self,
                        kind: CompoundKind::SchemaTuple {
                            schema,
                            td,
                            slots: BTreeMap::new(),
                            saved_mode,
                        },
                    }),
                    TypeKind::Enum => Err(ConvertError::Schema(format!(
                        "type {} is Enum, expected struct",
                        td.name
                    ))),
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
    ) -> Result<FlatCompound<'s, 'a>> {
        let saved_mode = self.mode;
        self.b.begin_map()?;
        self.b.bytes(variant.as_bytes())?;
        self.b.begin_map()?;
        Ok(FlatCompound {
            ser: self,
            kind: CompoundKind::Standard {
                close: 2,
                saved_mode,
            },
        })
    }
}

struct PackedElemSerializer<'a> {
    ftype: FieldType,
    stride: u32,
    raw: &'a mut Vec<u8>,
}

impl PackedElemSerializer<'_> {
    fn push_signed(&mut self, v: i64) -> Result<()> {
        match self.stride {
            1 => {
                let x = i8::try_from(v).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
                self.raw.push(x as u8);
            }
            4 => {
                let x = i32::try_from(v).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
                self.raw.extend_from_slice(&x.to_le_bytes());
            }
            8 => self.raw.extend_from_slice(&v.to_le_bytes()),
            _ => return Err(ConvertError::Schema("invalid packed signed stride".into())),
        }
        Ok(())
    }

    fn push_unsigned(&mut self, v: u64) -> Result<()> {
        match self.stride {
            1 => {
                let x = u8::try_from(v).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
                self.raw.push(x);
            }
            4 => {
                let x = u32::try_from(v).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
                self.raw.extend_from_slice(&x.to_le_bytes());
            }
            8 => self.raw.extend_from_slice(&v.to_le_bytes()),
            _ => {
                return Err(ConvertError::Schema(
                    "invalid packed unsigned stride".into(),
                ));
            }
        }
        Ok(())
    }
}

impl ser::Serializer for &mut PackedElemSerializer<'_> {
    type Ok = ();
    type Error = ConvertError;
    type SerializeSeq = ser::Impossible<(), ConvertError>;
    type SerializeTuple = ser::Impossible<(), ConvertError>;
    type SerializeTupleStruct = ser::Impossible<(), ConvertError>;
    type SerializeTupleVariant = ser::Impossible<(), ConvertError>;
    type SerializeMap = ser::Impossible<(), ConvertError>;
    type SerializeStruct = ser::Impossible<(), ConvertError>;
    type SerializeStructVariant = ser::Impossible<(), ConvertError>;

    fn serialize_bool(self, v: bool) -> Result<()> {
        if self.ftype != FieldType::Bool {
            return Err(ConvertError::Schema(
                "bool passed to non-bool packed field".into(),
            ));
        }
        self.raw.push(u8::from(v));
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> Result<()> {
        self.push_signed(v as i64)
    }
    fn serialize_i16(self, v: i16) -> Result<()> {
        self.push_signed(v as i64)
    }
    fn serialize_i32(self, v: i32) -> Result<()> {
        self.push_signed(v as i64)
    }
    fn serialize_i64(self, v: i64) -> Result<()> {
        if matches!(
            self.ftype,
            FieldType::Uint | FieldType::Fixed32 | FieldType::Fixed64
        ) {
            let u = u64::try_from(v).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
            self.push_unsigned(u)
        } else {
            self.push_signed(v)
        }
    }
    fn serialize_u8(self, v: u8) -> Result<()> {
        self.serialize_u64(v as u64)
    }
    fn serialize_u16(self, v: u16) -> Result<()> {
        self.serialize_u64(v as u64)
    }
    fn serialize_u32(self, v: u32) -> Result<()> {
        self.serialize_u64(v as u64)
    }
    fn serialize_u64(self, v: u64) -> Result<()> {
        if matches!(
            self.ftype,
            FieldType::Int
                | FieldType::Sint
                | FieldType::Sfixed32
                | FieldType::Sfixed64
                | FieldType::Enum
        ) {
            let i = i64::try_from(v).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
            self.push_signed(i)
        } else {
            self.push_unsigned(v)
        }
    }
    fn serialize_f32(self, v: f32) -> Result<()> {
        if self.stride != 4 || self.ftype != FieldType::F32 {
            return Err(ConvertError::Schema(
                "f32 passed to non-f32 packed field".into(),
            ));
        }
        self.raw.extend_from_slice(&v.to_bits().to_le_bytes());
        Ok(())
    }
    fn serialize_f64(self, v: f64) -> Result<()> {
        if self.stride != 8 || self.ftype != FieldType::F64 {
            return Err(ConvertError::Schema(
                "f64 passed to non-f64 packed field".into(),
            ));
        }
        self.raw.extend_from_slice(&v.to_bits().to_le_bytes());
        Ok(())
    }
    fn serialize_char(self, _v: char) -> Result<()> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_str(self, _v: &str) -> Result<()> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<()> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_none(self) -> Result<()> {
        Err(ConvertError::Schema("null in packed array".into()))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<()> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<()> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<()> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> Result<()> {
        self.push_signed(variant_index as i64)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        v: &T,
    ) -> Result<()> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _vi: u32,
        _v: &'static str,
        _val: &T,
    ) -> Result<()> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("nested seq in packed array".into()))
    }
    fn serialize_tuple(self, _len: usize) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("nested tuple in packed array".into()))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("nested tuple in packed array".into()))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _vi: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("nested map in packed array".into()))
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("nested struct in packed array".into()))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _vi: u32,
        _v: &'static str,
        _len: usize,
    ) -> Result<ser::Impossible<(), ConvertError>> {
        Err(ConvertError::Schema("invalid packed scalar".into()))
    }
}

impl SerializeSeq for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        if let CompoundKind::SchemaPacked {
            ftype, stride, raw, ..
        } = &mut self.kind
        {
            let mut elem = PackedElemSerializer {
                ftype: *ftype,
                stride: *stride,
                raw,
            };
            return value.serialize(&mut elem);
        }
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeTuple for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeTupleStruct for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeTupleVariant for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeMap for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<()> {
        let prev = self.ser.mode;
        // Map keys serialize under scalar/map rules rather than inheriting value Target TypeDef.
        self.ser.mode = SerMode::Map;
        let res = key.serialize(&mut *self.ser);
        self.ser.mode = prev;
        res
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeStruct for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        match &mut self.kind {
            CompoundKind::Standard { .. } => {
                self.ser.b.bytes(key.as_bytes())?;
                value.serialize(&mut *self.ser)
            }
            CompoundKind::AutoTagged { next_tag, .. } => {
                let tag = *next_tag;
                *next_tag += 1;
                self.ser.b.u64(tag)?;
                value.serialize(&mut *self.ser)
            }
            CompoundKind::SchemaTagged { schema, td, .. } => {
                let fd = find_schema_field(td, key).ok_or_else(|| {
                    ConvertError::Schema(format!("unknown field {}.{}", td.name, key))
                })?;
                self.ser.b.u64(fd.tag as u64)?;
                let prev = self.ser.mode;
                self.ser.mode = SerMode::Schema {
                    schema,
                    ctx: SchemaCtx::Field(fd),
                };
                let res = value.serialize(&mut *self.ser);
                self.ser.mode = prev;
                res
            }
            CompoundKind::SchemaTuple {
                schema, td, slots, ..
            } => {
                let fd = find_schema_field(td, key).ok_or_else(|| {
                    ConvertError::Schema(format!("unknown field {}.{}", td.name, key))
                })?;
                let mut sub = FlatSerializer {
                    b: Builder::new_vec(),
                    mode: SerMode::Schema {
                        schema,
                        ctx: SchemaCtx::Field(fd),
                    },
                };
                value.serialize(&mut sub)?;
                let fb = sub.b.finish_vec()?;
                let wb = flat_to_wire(&fb)?;
                slots.insert(fd.tag, wb);
                Ok(())
            }
            CompoundKind::SchemaPacked { .. } => {
                Err(ConvertError::Schema("unexpected struct in packed field".into()))
            }
        }
    }

    fn skip_field(&mut self, _key: &'static str) -> Result<()> {
        if let CompoundKind::AutoTagged { next_tag, .. } = &mut self.kind {
            *next_tag += 1;
        }
        Ok(())
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeStructVariant for FlatCompound<'_, '_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        self.ser.b.bytes(key.as_bytes())?;
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

// ============================================================================
// Deserializer
// ============================================================================

#[derive(Clone, Copy)]
struct ValDeserializer<'de, 'b> {
    val: Val<'de>,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 'b> ValDeserializer<'de, 'b> {
    #[inline]
    fn check_depth(&self) -> Result<()> {
        if self.depth >= fval::DEFAULT_MAX_DEPTH {
            return Err(ConvertError::Fval(fval::Error::DepthLimit));
        }
        Ok(())
    }

    fn child_elem_schema(&self) -> Option<(&'de Schema, SchemaCtx<'de>)> {
        self.schema
            .and_then(|(s, ctx)| ctx.child_elem(s).map(|c| (s, c)))
    }
}

#[derive(Clone, Eq)]
enum StructKey<'de> {
    Borrowed(&'de str),
    Owned(String),
}

impl<'de> StructKey<'de> {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            StructKey::Borrowed(s) => s,
            StructKey::Owned(s) => s.as_str(),
        }
    }
}

impl PartialEq for StructKey<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl core::hash::Hash for StructKey<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl core::borrow::Borrow<str> for StructKey<'_> {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

struct StructEntry<'de> {
    key: StructKey<'de>,
    val: Val<'de>,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
}

fn push_struct_entry<'de>(
    entries: &mut Vec<StructEntry<'de>>,
    seen: &mut HashMap<StructKey<'de>, usize>,
    next: StructEntry<'de>,
) {
    if let Some(&idx) = seen.get(next.key.as_str()) {
        entries[idx].val = next.val;
        entries[idx].schema = next.schema;
    } else {
        let idx = entries.len();
        seen.insert(next.key.clone(), idx);
        entries.push(next);
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
enum BorrowedMapKey<'de> {
    Bool(bool),
    Uint(u64),
    Neg(i64),
    Bytes(&'de [u8]),
}

fn resolve_tag_entry<'de>(
    tag_u64: u64,
    fields: &'static [&'static str],
    schema_pair: Option<(&'de Schema, &'de TypeDef)>,
    val: Val<'de>,
) -> Result<StructEntry<'de>> {
    if let Some((schema, td)) = schema_pair
        && let Ok(tag) = u32::try_from(tag_u64)
        && let Some(fd) = td.fields.iter().find(|f| f.tag == tag)
    {
        return Ok(StructEntry {
            key: StructKey::Borrowed(fd.name.as_str()),
            val,
            schema: Some((schema, SchemaCtx::Field(fd))),
        });
    }
    if schema_pair.is_none()
        && let Ok(tag) = usize::try_from(tag_u64)
        && tag >= 1
        && tag <= fields.len()
    {
        return Ok(StructEntry {
            key: StructKey::Borrowed(fields[tag - 1]),
            val,
            schema: None,
        });
    }
    Ok(StructEntry {
        key: StructKey::Owned(tag_u64.to_string()),
        val,
        schema: None,
    })
}

impl<'de, 'b> de::Deserializer<'de> for ValDeserializer<'de, 'b> {
    type Error = ConvertError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.check_depth()?;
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
                if let Ok(s) = std::str::from_utf8(b) {
                    visitor.visit_borrowed_str(s)
                } else {
                    visitor.visit_borrowed_bytes(b)
                }
            }
            Kind::List | Kind::Set | Kind::Vec => self.deserialize_seq(visitor),
            Kind::Map | Kind::Tagged => self.deserialize_map(visitor),
            Kind::ExtRef => Err(ConvertError::Serde("unsupported ExtRef kind for serde".into())),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let b = match self.val.kind()? {
            Kind::Bool => self.val.as_bool()?,
            _ => self.val.as_u64()? != 0,
        };
        visitor.visit_bool(b)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i8(
            i8::try_from(self.val.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i16(
            i16::try_from(self.val.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i32(
            i32::try_from(self.val.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_i64(self.val.as_i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u8(
            u8::try_from(self.val.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u16(
            u16::try_from(self.val.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u32(
            u32::try_from(self.val.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_u64(self.val.as_u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_f32(self.val.as_f32()?)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        visitor.visit_f64(self.val.as_f64()?)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let b = self.val.as_bytes()?;
        self.budget.charge_bytes(b.len())?;
        let s = std::str::from_utf8(b).map_err(|_| ConvertError::Utf8)?;
        visitor.visit_borrowed_str(s)
    }
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_str(visitor)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let b = self.val.as_bytes()?;
        self.budget.charge_bytes(b.len())?;
        visitor.visit_borrowed_bytes(b)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let b = self.val.as_bytes()?;
        self.budget.charge_bytes(b.len())?;
        visitor.visit_byte_buf(b.to_vec())
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.check_depth()?;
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
    ) -> Result<V::Value> {
        self.check_depth()?;
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let elem_schema = self.child_elem_schema();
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
                let (stride, count, raw) = self.val.as_vec()?;
                self.budget.charge_bytes(raw.len())?;
                visitor.visit_seq(VecSeq {
                    val: self.val,
                    idx: 0,
                    len: count as usize,
                    stride,
                    schema: elem_schema,
                })
            }
            _ => Err(ConvertError::Serde("expected list, set, or vec".into())),
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let kind = self.val.kind()?;
        if !matches!(kind, Kind::Map | Kind::Tagged) {
            return Err(ConvertError::Serde("expected map or tagged container".into()));
        }
        let val_schema = self.child_elem_schema();
        let len = self.val.len()?;
        self.budget.check_capacity(len)?;
        let mut pairs: Vec<(Val<'de>, Val<'de>)> = Vec::with_capacity(len);
        if self.val.is_sorted() {
            for i in 0..len {
                pairs.push(self.val.pair_at(i)?);
            }
        } else {
            let mut seen: BTreeMap<BorrowedMapKey<'de>, usize> = BTreeMap::new();
            for i in 0..len {
                let (k, v) = self.val.pair_at(i)?;
                let bk = match k.kind()? {
                    Kind::Bool => BorrowedMapKey::Bool(k.as_bool()?),
                    Kind::Uint => BorrowedMapKey::Uint(k.as_u64()?),
                    Kind::Neg => BorrowedMapKey::Neg(k.as_i64()?),
                    Kind::Bytes => {
                        let kb = k.as_bytes()?;
                        self.budget.charge_bytes(kb.len())?;
                        BorrowedMapKey::Bytes(kb)
                    }
                    _ => return Err(ConvertError::Fval(fval::Error::InvalidKey)),
                };
                if let Some(&pos) = seen.get(&bk) {
                    pairs[pos] = (k, v);
                } else {
                    let pos = pairs.len();
                    seen.insert(bk, pos);
                    pairs.push((k, v));
                }
            }
        }
        visitor.visit_map(ValMap {
            pairs,
            idx: 0,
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
    ) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        let schema_pair = match self.schema {
            Some((schema, ctx)) => ctx.resolve_record(schema)?.map(|td| (schema, td)),
            None => None,
        };
        let n = self.val.len()?;
        self.budget.check_capacity(n)?;
        let mut entries: Vec<StructEntry<'de>> = Vec::with_capacity(n);
        match self.val.kind()? {
            Kind::Tagged => {
                if self.val.is_sorted() {
                    for i in 0..n {
                        let (k, v) = self.val.pair_at(i)?;
                        let tag = k.as_u64()?;
                        entries.push(resolve_tag_entry(tag, fields, schema_pair, v)?);
                    }
                } else {
                    let mut seen: HashMap<StructKey<'de>, usize> = HashMap::with_capacity(n);
                    for i in 0..n {
                        let (k, v) = self.val.pair_at(i)?;
                        let tag = k.as_u64()?;
                        let entry = resolve_tag_entry(tag, fields, schema_pair, v)?;
                        push_struct_entry(&mut entries, &mut seen, entry);
                    }
                }
            }
            Kind::List => {
                for idx in 0..n {
                    let v = self.val.at(idx)?;
                    if v.is_none() {
                        continue;
                    }
                    let tag = (idx + 1) as u64;
                    entries.push(resolve_tag_entry(tag, fields, schema_pair, v)?);
                }
            }
            Kind::Map => {
                let mut seen: HashMap<StructKey<'de>, usize> = HashMap::with_capacity(n);
                for i in 0..n {
                    let (k, v) = self.val.pair_at(i)?;
                    let entry = match k.kind()? {
                        Kind::Uint => resolve_tag_entry(k.as_u64()?, fields, schema_pair, v)?,
                        Kind::Bytes => {
                            let kb = k.as_bytes()?;
                            self.budget.charge_bytes(kb.len())?;
                            let s = std::str::from_utf8(kb).map_err(|_| ConvertError::Utf8)?;
                            if let Some((schema, td)) = schema_pair
                                && let Some(fd) = find_schema_field(td, s)
                            {
                                StructEntry {
                                    key: StructKey::Borrowed(fd.name.as_str()),
                                    val: v,
                                    schema: Some((schema, SchemaCtx::Field(fd))),
                                }
                            } else {
                                StructEntry {
                                    key: StructKey::Borrowed(s),
                                    val: v,
                                    schema: None,
                                }
                            }
                        }
                        Kind::Neg => StructEntry {
                            key: StructKey::Owned(k.as_i64()?.to_string()),
                            val: v,
                            schema: None,
                        },
                        _ => {
                            return Err(ConvertError::Serde(
                                "struct map key must be integer or string".into(),
                            ));
                        }
                    };
                    push_struct_entry(&mut entries, &mut seen, entry);
                }
            }
            _ => {
                return Err(ConvertError::Serde(
                    "expected TAGGED, LIST, or MAP for struct".into(),
                ));
            }
        }
        visitor.visit_map(StructMapAccess {
            entries,
            idx: 0,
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
    ) -> Result<V::Value> {
        self.budget.charge_node(self.depth)?;
        match self.val.kind()? {
            Kind::Bytes => {
                let b = self.val.as_bytes()?;
                self.budget.charge_bytes(b.len())?;
                let s = std::str::from_utf8(b).map_err(|_| ConvertError::Utf8)?;
                if let Some((schema, ctx)) = self.schema
                    && let Some(ed) = ctx.resolve_enum(schema)?
                {
                    let matched = ed
                        .values
                        .iter()
                        .find(|ev| ev.name == s || ev.name.eq_ignore_ascii_case(s))
                        .and_then(|ev| find_variant_for_name(&ev.name, variants))
                        .or_else(|| find_variant_for_name(s, variants));
                    if let Some(v) = matched {
                        return visitor.visit_enum(de::value::StrDeserializer::<ConvertError>::new(v));
                    }
                }
                visitor.visit_enum(de::value::StrDeserializer::<ConvertError>::new(s))
            }
            Kind::Uint | Kind::Neg => {
                let raw = self.val.as_i64()?;
                let vname = enum_num_to_variant(raw, self.schema, variants)?;
                visitor.visit_enum(de::value::StrDeserializer::<ConvertError>::new(vname))
            }
            Kind::Map => {
                if self.val.len()? != 1 {
                    return Err(ConvertError::Serde("enum map must have 1 entry".into()));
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
                    return Err(ConvertError::Serde("enum tagged must have 1 entry".into()));
                }
                let (k, v) = self.val.pair_at(0)?;
                let tag = k.as_u64()?;
                let resolved = if let Some((schema, ctx)) = self.schema
                    && let Some(td) = ctx.resolve_record(schema)?
                    && let Ok(t) = u32::try_from(tag)
                    && let Some(fd) = td.fields.iter().find(|f| f.tag == t)
                {
                    find_variant_for_name(&fd.name, variants)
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
            _ => Err(ConvertError::Serde(
                "expected string, integer, tagged, or map for enum".into(),
            )),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.check_depth()?;
        match self.val.kind()? {
            Kind::Uint => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_string(self.val.as_u64()?.to_string())
            }
            Kind::Neg => {
                self.budget.charge_node(self.depth)?;
                visitor.visit_string(self.val.as_i64()?.to_string())
            }
            _ => self.deserialize_any(visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        char unit unit_struct tuple tuple_struct ignored_any
    }
}

fn enum_num_to_variant(
    raw: i64,
    schema: Option<(&Schema, SchemaCtx<'_>)>,
    variants: &'static [&'static str],
) -> Result<&'static str> {
    if let Some((s, ctx)) = schema
        && let Some(ed) = ctx.resolve_enum(s)?
    {
        let num = i32::try_from(raw).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?;
        let ev = ed
            .values
            .iter()
            .find(|v| v.number == num)
            .ok_or_else(|| ConvertError::Schema(format!("unknown enum value {num} in {}", ed.name)))?;
        return find_variant_for_name(&ev.name, variants).ok_or_else(|| {
            ConvertError::Serde(format!("enum variant `{}` not present on Rust enum", ev.name))
        });
    }
    if let Ok(idx) = usize::try_from(raw)
        && idx < variants.len()
    {
        return Ok(variants[idx]);
    }
    Err(ConvertError::Serde(format!(
        "integer {raw} out of enum variant range"
    )))
}

struct ValSeq<'de, 'b> {
    val: Val<'de>,
    idx: usize,
    len: usize,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 'b> SeqAccess<'de> for ValSeq<'de, 'b> {
    type Error = ConvertError;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let elem = self.val.at(self.idx)?;
        self.idx += 1;
        seed.deserialize(ValDeserializer {
            val: elem,
            schema: self.schema,
            depth: self.depth,
            budget: self.budget,
        })
        .map(Some)
    }
}

struct VecSeq<'de> {
    val: Val<'de>,
    idx: usize,
    len: usize,
    stride: u32,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
}

impl<'de> SeqAccess<'de> for VecSeq<'de> {
    type Error = ConvertError;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let raw = self.val.vec_at(self.idx)?;
        self.idx += 1;
        seed.deserialize(VecElemDeserializer {
            raw,
            stride: self.stride,
            schema: self.schema,
        })
        .map(Some)
    }
}

struct VecElemDeserializer<'de> {
    raw: &'de [u8],
    stride: u32,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
}

impl<'de> VecElemDeserializer<'de> {
    fn as_i64(&self) -> Result<i64> {
        match self.stride {
            1 => Ok(self.raw[0] as i8 as i64),
            2 => Ok(i16::from_le_bytes([self.raw[0], self.raw[1]]) as i64),
            4 => Ok(i32::from_le_bytes(self.raw[..4].try_into().unwrap()) as i64),
            8 => Ok(i64::from_le_bytes(self.raw[..8].try_into().unwrap())),
            _ => Err(ConvertError::Serde("unsupported packed stride".into())),
        }
    }

    fn as_u64(&self) -> Result<u64> {
        match self.stride {
            1 => Ok(self.raw[0] as u64),
            2 => Ok(u16::from_le_bytes([self.raw[0], self.raw[1]]) as u64),
            4 => Ok(u32::from_le_bytes(self.raw[..4].try_into().unwrap()) as u64),
            8 => Ok(u64::from_le_bytes(self.raw[..8].try_into().unwrap())),
            _ => Err(ConvertError::Serde("unsupported packed stride".into())),
        }
    }
}

impl<'de> de::Deserializer<'de> for VecElemDeserializer<'de> {
    type Error = ConvertError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if let Some((_, SchemaCtx::Elem(fd))) = self.schema {
            return match (fd.ftype, self.stride) {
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

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_bool(self.as_u64()? != 0)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i8(
            i8::try_from(self.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i16(
            i16::try_from(self.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i32(
            i32::try_from(self.as_i64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i64(self.as_i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u8(
            u8::try_from(self.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u16(
            u16::try_from(self.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u32(
            u32::try_from(self.as_u64()?)
                .map_err(|_| ConvertError::Fval(fval::Error::Bounds))?,
        )
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u64(self.as_u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if self.stride != 4 {
            return Err(ConvertError::Serde("expected 4-byte float in VEC".into()));
        }
        visitor.visit_f32(f32::from_le_bytes(self.raw[..4].try_into().unwrap()))
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if self.stride != 8 {
            return Err(ConvertError::Serde("expected 8-byte double in VEC".into()));
        }
        visitor.visit_f64(f64::from_le_bytes(self.raw[..8].try_into().unwrap()))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        let vname = enum_num_to_variant(self.as_i64()?, self.schema, variants)?;
        visitor.visit_enum(de::value::StrDeserializer::<ConvertError>::new(vname))
    }

    serde::forward_to_deserialize_any! {
        char str string bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

struct ValMap<'de, 'b> {
    pairs: Vec<(Val<'de>, Val<'de>)>,
    idx: usize,
    pending_val: Option<Val<'de>>,
    val_schema: Option<(&'de Schema, SchemaCtx<'de>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 'b> MapAccess<'de> for ValMap<'de, 'b> {
    type Error = ConvertError;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>> {
        if self.idx >= self.pairs.len() {
            return Ok(None);
        }
        let (k, v) = self.pairs[self.idx];
        self.idx += 1;
        self.pending_val = Some(v);
        seed.deserialize(ValDeserializer {
            val: k,
            schema: None,
            depth: self.depth,
            budget: self.budget,
        })
        .map(Some)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        let v = self
            .pending_val
            .take()
            .ok_or_else(|| ConvertError::Serde("value without key".into()))?;
        seed.deserialize(ValDeserializer {
            val: v,
            schema: self.val_schema,
            depth: self.depth,
            budget: self.budget,
        })
    }
}

struct StructMapAccess<'de, 'b> {
    entries: Vec<StructEntry<'de>>,
    idx: usize,
    pending: Option<(Val<'de>, Option<(&'de Schema, SchemaCtx<'de>)>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 'b> MapAccess<'de> for StructMapAccess<'de, 'b> {
    type Error = ConvertError;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>> {
        if self.idx >= self.entries.len() {
            return Ok(None);
        }
        let entry = &self.entries[self.idx];
        self.idx += 1;
        self.pending = Some((entry.val, entry.schema));
        let key = match &entry.key {
            StructKey::Borrowed(s) => StructKeyDeserializer::Borrowed(s),
            StructKey::Owned(s) => StructKeyDeserializer::Owned(s.as_str()),
        };
        seed.deserialize(key).map(Some)
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        let (val, schema) = self
            .pending
            .take()
            .ok_or_else(|| ConvertError::Serde("value without key".into()))?;
        seed.deserialize(ValDeserializer {
            val,
            schema,
            depth: self.depth,
            budget: self.budget,
        })
    }
}

enum StructKeyDeserializer<'a, 'de> {
    Borrowed(&'de str),
    Owned(&'a str),
}

impl<'a, 'de> de::Deserializer<'de> for StructKeyDeserializer<'a, 'de> {
    type Error = ConvertError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self {
            StructKeyDeserializer::Borrowed(s) => visitor.visit_borrowed_str(s),
            StructKeyDeserializer::Owned(s) => visitor.visit_str(s),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier
        ignored_any
    }
}

struct ValEnum<'de, 'b> {
    key: Val<'de>,
    resolved_name: Option<&'static str>,
    val: Val<'de>,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 'b> de::EnumAccess<'de> for ValEnum<'de, 'b> {
    type Error = ConvertError;
    type Variant = ValVariant<'de, 'b>;
    fn variant_seed<V: de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant)> {
        let v = if let Some(name) = self.resolved_name {
            seed.deserialize(de::value::StrDeserializer::<ConvertError>::new(name))?
        } else {
            seed.deserialize(ValDeserializer {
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

struct ValVariant<'de, 'b> {
    val: Val<'de>,
    schema: Option<(&'de Schema, SchemaCtx<'de>)>,
    depth: usize,
    budget: &'b FlatBudgetCell,
}

impl<'de, 'b> de::VariantAccess<'de> for ValVariant<'de, 'b> {
    type Error = ConvertError;
    fn unit_variant(self) -> Result<()> {
        Ok(())
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        seed.deserialize(ValDeserializer {
            val: self.val,
            schema: self.schema,
            depth: self.depth,
            budget: self.budget,
        })
    }
    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_seq(
            ValDeserializer {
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
    ) -> Result<V::Value> {
        de::Deserializer::deserialize_struct(
            ValDeserializer {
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
}

#[cfg(feature = "std")]
pub use std_bridge::*;
