//! Direct `serde::Serialize` -> Part 2 `fval::flat` and Part 2 `fval::flat` -> `serde::Deserialize`.

use std::fmt;

use fval::flat::{Builder, Flat, Kind, StagedSlot, Val, VecStorage};
use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::ser::{
    self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};

use crate::{ConvertError, Result};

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

/// Serialize any `serde::Serialize` value directly into a Part 2 `Flat` buffer.
pub fn to_flat<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut ser = FlatSerializer {
        b: Builder::new_vec(),
    };
    value.serialize(&mut ser)?;
    Ok(ser.b.finish_vec()?)
}

/// Deserialize any `serde::DeserializeOwned` value directly from a Part 2 `Flat` buffer.
pub fn from_flat<T: DeserializeOwned>(flat_bytes: &[u8]) -> Result<T> {
    let flat = Flat::from_bytes(flat_bytes)?;
    from_val(flat.root())
}

/// Serialize any `serde::Serialize` value to Part 1 (`fval::wire`) bytes via Part 2 `Flat`.
pub fn to_wire<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let flat_bytes = to_flat(value)?;
    let flat = Flat::from_bytes(&flat_bytes)?;
    let mut enc = fval::wire::Encoder::to_vec();
    flat.to_wire(&mut enc)?;
    Ok(enc.finish_vec())
}

/// Deserialize any `serde::DeserializeOwned` value from Part 1 (`fval::wire`) bytes via Part 2 `Flat`.
pub fn from_wire<T: DeserializeOwned>(wire_bytes: &[u8]) -> Result<T> {
    let flat_bytes = fval::flat::from_wire_value(wire_bytes)?;
    from_flat(&flat_bytes)
}

/// Deserialize from any Part 2 [`Val`] handle.
pub fn from_val<'de, T: de::Deserialize<'de>>(val: Val<'de>) -> Result<T> {
    T::deserialize(ValDeserializer(val))
}

struct FlatSerializer {
    b: Builder<VecStorage, Vec<StagedSlot>>,
}

impl<'a> ser::Serializer for &'a mut FlatSerializer {
    type Ok = ();
    type Error = ConvertError;
    type SerializeSeq = FlatCompound<'a>;
    type SerializeTuple = FlatCompound<'a>;
    type SerializeTupleStruct = FlatCompound<'a>;
    type SerializeTupleVariant = FlatCompound<'a>;
    type SerializeMap = FlatCompound<'a>;
    type SerializeStruct = FlatCompound<'a>;
    type SerializeStructVariant = FlatCompound<'a>;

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
    fn serialize_seq(self, _len: Option<usize>) -> Result<FlatCompound<'a>> {
        self.b.begin_list()?;
        Ok(FlatCompound { ser: self, close: 1 })
    }
    fn serialize_tuple(self, _len: usize) -> Result<FlatCompound<'a>> {
        self.b.begin_list()?;
        Ok(FlatCompound { ser: self, close: 1 })
    }
    fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<FlatCompound<'a>> {
        self.b.begin_list()?;
        Ok(FlatCompound { ser: self, close: 1 })
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<FlatCompound<'a>> {
        self.b.begin_map()?;
        self.b.bytes(variant.as_bytes())?;
        self.b.begin_list()?;
        Ok(FlatCompound { ser: self, close: 2 })
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<FlatCompound<'a>> {
        self.b.begin_map()?;
        Ok(FlatCompound { ser: self, close: 1 })
    }
    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<FlatCompound<'a>> {
        self.b.begin_map()?;
        Ok(FlatCompound { ser: self, close: 1 })
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<FlatCompound<'a>> {
        self.b.begin_map()?;
        self.b.bytes(variant.as_bytes())?;
        self.b.begin_map()?;
        Ok(FlatCompound { ser: self, close: 2 })
    }
}

struct FlatCompound<'a> {
    ser: &'a mut FlatSerializer,
    close: u8,
}

impl FlatCompound<'_> {
    fn finish(self) -> Result<()> {
        for _ in 0..self.close {
            self.ser.b.end()?;
        }
        Ok(())
    }
}

impl SerializeSeq for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeTuple for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeTupleStruct for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeTupleVariant for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeMap for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<()> {
        key.serialize(&mut *self.ser)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeStruct for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<()> {
        self.ser.b.bytes(key.as_bytes())?;
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl SerializeStructVariant for FlatCompound<'_> {
    type Ok = ();
    type Error = ConvertError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, value: &T) -> Result<()> {
        self.ser.b.bytes(key.as_bytes())?;
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

struct ValDeserializer<'de>(Val<'de>);

impl<'de> de::Deserializer<'de> for ValDeserializer<'de> {
    type Error = ConvertError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self.0.kind()? {
            Kind::None => visitor.visit_unit(),
            Kind::Bool => visitor.visit_bool(self.0.as_bool()?),
            Kind::Uint => visitor.visit_u64(self.0.as_u64()?),
            Kind::Neg => visitor.visit_i64(self.0.as_i64()?),
            Kind::F32 => visitor.visit_f32(self.0.as_f32()?),
            Kind::F64 => visitor.visit_f64(self.0.as_f64()?),
            Kind::Bytes => {
                let b = self.0.as_bytes()?;
                if let Ok(s) = std::str::from_utf8(b) {
                    visitor.visit_borrowed_str(s)
                } else {
                    visitor.visit_borrowed_bytes(b)
                }
            }
            Kind::List | Kind::Set => visitor.visit_seq(ValSeq {
                val: self.0,
                idx: 0,
                len: self.0.len()?,
            }),
            Kind::Map | Kind::Tagged => visitor.visit_map(ValMap {
                val: self.0,
                idx: 0,
                len: self.0.len()?,
                pending_val: None,
            }),
            _ => Err(ConvertError::Serde("unsupported flat kind for serde".into())),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let b = match self.0.kind()? {
            Kind::Bool => self.0.as_bool()?,
            _ => self.0.as_u64()? != 0,
        };
        visitor.visit_bool(b)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i8(i8::try_from(self.0.as_i64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i16(i16::try_from(self.0.as_i64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i32(i32::try_from(self.0.as_i64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i64(self.0.as_i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u8(u8::try_from(self.0.as_u64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u16(u16::try_from(self.0.as_u64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u32(u32::try_from(self.0.as_u64()?).map_err(|_| ConvertError::Fval(fval::Error::Bounds))?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u64(self.0.as_u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_f32(self.0.as_f32()?)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_f64(self.0.as_f64()?)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let s = std::str::from_utf8(self.0.as_bytes()?).map_err(|_| ConvertError::Utf8)?;
        visitor.visit_borrowed_str(s)
    }
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_str(visitor)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_borrowed_bytes(self.0.as_bytes()?)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_byte_buf(self.0.as_bytes()?.to_vec())
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if self.0.is_none() {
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
        visitor.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        match self.0.kind()? {
            Kind::Bytes => {
                let s = std::str::from_utf8(self.0.as_bytes()?).map_err(|_| ConvertError::Utf8)?;
                visitor.visit_enum(de::value::StrDeserializer::<ConvertError>::new(s))
            }
            Kind::Map => {
                if self.0.len()? != 1 {
                    return Err(ConvertError::Serde("enum map must have 1 entry".into()));
                }
                let (k, v) = self.0.pair_at(0)?;
                visitor.visit_enum(ValEnum { key: k, val: v })
            }
            _ => Err(ConvertError::Serde("expected string or map for enum".into())),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self.0.kind()? {
            Kind::Uint => visitor.visit_string(self.0.as_u64()?.to_string()),
            Kind::Neg => visitor.visit_string(self.0.as_i64()?.to_string()),
            _ => self.deserialize_any(visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        char unit unit_struct seq tuple tuple_struct map struct ignored_any
    }
}

struct ValSeq<'de> {
    val: Val<'de>,
    idx: usize,
    len: usize,
}

impl<'de> SeqAccess<'de> for ValSeq<'de> {
    type Error = ConvertError;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let elem = self.val.at(self.idx)?;
        self.idx += 1;
        seed.deserialize(ValDeserializer(elem)).map(Some)
    }
}

struct ValMap<'de> {
    val: Val<'de>,
    idx: usize,
    len: usize,
    pending_val: Option<Val<'de>>,
}

impl<'de> MapAccess<'de> for ValMap<'de> {
    type Error = ConvertError;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        if self.idx >= self.len {
            return Ok(None);
        }
        let (k, v) = self.val.pair_at(self.idx)?;
        self.idx += 1;
        self.pending_val = Some(v);
        seed.deserialize(ValDeserializer(k)).map(Some)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        let v = self
            .pending_val
            .take()
            .ok_or_else(|| ConvertError::Serde("value without key".into()))?;
        seed.deserialize(ValDeserializer(v))
    }
}

struct ValEnum<'de> {
    key: Val<'de>,
    val: Val<'de>,
}

impl<'de> de::EnumAccess<'de> for ValEnum<'de> {
    type Error = ConvertError;
    type Variant = ValVariant<'de>;
    fn variant_seed<V: de::DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant)> {
        let v = seed.deserialize(ValDeserializer(self.key))?;
        Ok((v, ValVariant(self.val)))
    }
}

struct ValVariant<'de>(Val<'de>);

impl<'de> de::VariantAccess<'de> for ValVariant<'de> {
    type Error = ConvertError;
    fn unit_variant(self) -> Result<()> {
        Ok(())
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        seed.deserialize(ValDeserializer(self.0))
    }
    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_seq(ValDeserializer(self.0), visitor)
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        de::Deserializer::deserialize_map(ValDeserializer(self.0), visitor)
    }
}
