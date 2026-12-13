//! Compatibility wrappers preserving the ergonomic method names from `mesh_api::cbor`
//! and `mesh_api::fields` (`Writer`, `Reader`, `Item`, `get`, `get_uint`, `get_int`,
//! `get_bool`, `get_bytes`, plus `bool`/`str`/`null`/`array`/`map` aliases) backed directly
//! by [`crate::wire`].

use crate::wire::{Decoder, Encoder, SliceSink, Token};
use crate::{Error, MAX_TAG, Result};

/// Sticky-error fluent fixed-buffer Part 1 writer (drop-in style for `mesh_api::cbor::Writer`).
pub struct Writer<'a> {
    enc: Encoder<SliceSink<'a>>,
    err: Option<Error>,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            enc: Encoder::from_slice(buf),
            err: None,
        }
    }

    fn apply(&mut self, f: impl FnOnce(&mut Encoder<SliceSink<'a>>) -> Result<()>) -> &mut Self {
        if self.err.is_none()
            && let Err(e) = f(&mut self.enc)
        {
            self.err = Some(e);
        }
        self
    }

    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.apply(|e| e.u64(v))
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.uint(v)
    }

    pub fn int(&mut self, v: i64) -> &mut Self {
        self.apply(|e| e.i64(v))
    }

    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.int(v)
    }

    pub fn f32(&mut self, v: f32) -> &mut Self {
        self.apply(|e| e.f32(v))
    }

    pub fn f64(&mut self, v: f64) -> &mut Self {
        self.apply(|e| e.f64(v))
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.apply(|e| e.bytes(v))
    }

    /// Alias encoding UTF-8/raw text as Part 1 `BYTES`.
    pub fn text_raw(&mut self, v: &[u8]) -> &mut Self {
        self.bytes(v)
    }

    /// Alias encoding `&str` as Part 1 `BYTES`.
    pub fn text(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }

    /// `minicbor`-style alias for [`Writer::bytes`].
    pub fn str(&mut self, v: &[u8]) -> &mut Self {
        self.bytes(v)
    }

    /// Encode a boolean (`FALSE` `0xF9` / `TRUE` `0xFA`).
    pub fn boolean(&mut self, v: bool) -> &mut Self {
        self.apply(|e| e.bool(v))
    }

    /// `minicbor`-style alias for [`Writer::boolean`].
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.boolean(v)
    }

    /// Alias encoding `null` / absent as `NONE` (`0xF0`).
    pub fn null(&mut self) -> &mut Self {
        self.none()
    }

    pub fn none(&mut self) -> &mut Self {
        self.apply(|e| e.none())
    }

    pub fn begin_list(&mut self) -> &mut Self {
        self.apply(|e| e.begin_list())
    }

    /// Alias for [`Writer::begin_list`].
    pub fn array(&mut self) -> &mut Self {
        self.begin_list()
    }

    pub fn begin_set(&mut self) -> &mut Self {
        self.apply(|e| e.begin_set())
    }

    pub fn begin_map(&mut self) -> &mut Self {
        self.apply(|e| e.begin_map())
    }

    /// Alias for [`Writer::begin_map`].
    pub fn map(&mut self) -> &mut Self {
        self.begin_map()
    }

    pub fn begin_tagged(&mut self) -> &mut Self {
        self.apply(|e| e.begin_tagged())
    }

    pub fn end(&mut self) -> &mut Self {
        self.apply(|e| e.end())
    }

    pub fn eom(&mut self) -> &mut Self {
        self.apply(|e| e.eom())
    }

    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.apply(|e| e.raw(v))
    }

    pub fn flat_val(&mut self, v: crate::flat::Val<'_>) -> &mut Self {
        self.apply(|e| v.to_wire(e))
    }

    pub fn finish(self) -> Option<&'a [u8]> {
        self.finish_result().ok()
    }

    pub fn finish_result(self) -> Result<&'a [u8]> {
        if let Some(e) = self.err {
            Err(e)
        } else {
            Ok(self.enc.finish_slice())
        }
    }
}

/// Alias for [`crate::wire::Token`] with convenience accessors matching `mesh_api::cbor::Item`.
pub type Item<'a> = Token<'a>;

impl<'a> Item<'a> {
    pub fn as_uint(&self) -> Option<u64> {
        match *self {
            Self::Uint(n) => Some(n),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match *self {
            Self::Uint(n) => i64::try_from(n).ok(),
            Self::Neg(n) => Some(n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match *self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// Copyable borrowing Part 1 reader (compat style for `mesh_api::cbor::Reader`).
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    dec: Decoder<'a>,
}

impl<'a> Reader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            dec: Decoder::new(data),
        }
    }

    pub fn rest(&self) -> &'a [u8] {
        self.dec.remaining()
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Item<'a>> {
        let saved = self.dec.position();
        match self.dec.next() {
            Ok(tok) => Some(tok),
            Err(_) => {
                self.dec.set_position(saved);
                None
            }
        }
    }

    pub fn next_result(&mut self) -> Result<Item<'a>> {
        self.dec.next()
    }

    pub fn skip(&mut self) -> bool {
        let saved = self.dec.position();
        if self.dec.skip().is_ok() {
            true
        } else {
            self.dec.set_position(saved);
            false
        }
    }

    pub fn at_end(&mut self) -> bool {
        self.dec.at_container_end()
    }

    pub fn consume_break(&mut self) -> bool {
        self.dec.consume_break()
    }

    pub fn decoder_mut(&mut self) -> &mut Decoder<'a> {
        &mut self.dec
    }
}

/// Look up 1-based field `tag` (`1..=MAX_TAG`) in a Part 1 `TAGGED` (`0xF4`), `MAP` (`0xF3`),
/// or dense `LIST` (`0xF1`).
/// Returns a [`Reader`] positioned at the field's value, or `Ok(None)` if absent / `NONE`.
pub fn get(data: &[u8], tag: u32) -> Result<Option<Reader<'_>>> {
    if tag == 0 || tag > MAX_TAG {
        return Err(Error::TagOrder);
    }
    let mut dec = Decoder::new(data);
    match dec.next()? {
        Token::BeginTagged => {
            if dec.find_tag(tag)? {
                if dec.peek_byte() == Some(crate::wire::op::NONE) {
                    return Ok(None);
                }
                Ok(Some(Reader { dec }))
            } else {
                Ok(None)
            }
        }
        Token::BeginMap => {
            let mut last_pos: Option<usize> = None;
            while !dec.at_container_end() {
                match dec.next()? {
                    Token::Uint(u) if u == u64::from(tag) => {
                        last_pos = Some(dec.position());
                    }
                    Token::Uint(_) | Token::Neg(_) | Token::Bytes(_) | Token::Bool(_) => {}
                    Token::BeginChunkedBytes => {
                        while dec.next_chunk()?.is_some() {}
                    }
                    _ => return Err(Error::InvalidKey),
                }
                dec.skip()?;
            }
            if let Some(pos) = last_pos {
                dec.set_position(pos);
                if dec.peek_byte() == Some(crate::wire::op::NONE) {
                    return Ok(None);
                }
                return Ok(Some(Reader { dec }));
            }
            Ok(None)
        }
        Token::BeginList => {
            let target_idx = (tag - 1) as usize;
            let mut idx = 0usize;
            while !dec.at_container_end() {
                if idx == target_idx {
                    if dec.peek_byte() == Some(crate::wire::op::NONE) {
                        return Ok(None);
                    }
                    return Ok(Some(Reader { dec }));
                }
                dec.skip()?;
                idx += 1;
            }
            Ok(None)
        }
        _ => Err(Error::TypeMismatch),
    }
}

/// Read an unsigned integer field under `tag` in a Part 1 `TAGGED` or dense `LIST`.
pub fn get_uint(data: &[u8], tag: u32) -> Result<Option<u64>> {
    match get(data, tag)? {
        None => Ok(None),
        Some(mut r) => r.dec.u64().map(Some),
    }
}

/// Read a signed integer field under `tag` in a Part 1 `TAGGED` or dense `LIST`.
pub fn get_int(data: &[u8], tag: u32) -> Result<Option<i64>> {
    match get(data, tag)? {
        None => Ok(None),
        Some(mut r) => r.dec.i64().map(Some),
    }
}

/// Read a boolean (`FALSE` / `TRUE`, or `0` / `1` uint) field under `tag`.
pub fn get_bool(data: &[u8], tag: u32) -> Result<Option<bool>> {
    match get(data, tag)? {
        None => Ok(None),
        Some(mut r) => match r.dec.next()? {
            Token::Bool(b) => Ok(Some(b)),
            Token::Uint(0) => Ok(Some(false)),
            Token::Uint(1) => Ok(Some(true)),
            _ => Err(Error::TypeMismatch),
        },
    }
}

/// Read a borrowed byte/UTF-8 slice under `tag` in a Part 1 `TAGGED` or dense `LIST`.
pub fn get_bytes(data: &[u8], tag: u32) -> Result<Option<&[u8]>> {
    match get(data, tag)? {
        None => Ok(None),
        Some(mut r) => r.dec.bytes().map(Some),
    }
}

/// Alias for [`get_bytes`] (compat name for `mesh_api::cbor::get_text`).
pub fn get_text(data: &[u8], tag: u32) -> Result<Option<&[u8]>> {
    get_bytes(data, tag)
}
