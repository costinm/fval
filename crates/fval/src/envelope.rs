//! Borrowed, single-pass envelope codec shared across streams and packet transports.
//!
//! Each direction of a handler stream starts with one self-delimiting Part 1 (`fval::wire`)
//! container (`TAGGED` `0xF4` for numeric keys in ascending order, or `MAP` `0xF3` for
//! string/numeric keys), followed by optional raw body bytes and `FIN`.
//!
//! Map keys and identifier values support both string names (`"component"`, `"method"`,
//! `"id"`, `"fields"`, `"result"`, `"error"`, `"timeout"`, `"to"`, `"data"`, `"extensions"`)
//! and compact integer tags (`1..=11`).

use crate::wire::{Decoder as WireDecoder, Encoder as WireEncoder, SliceSink, Token, op};
use crate::{Error, MAX_TAG};

/// Largest envelope header accepted on a stream before a handler is selected.
pub const MAX_ENVELOPE_BYTES: usize = 4096;

/// A component, path, method, or destination identifier.
///
/// Supports string names (`Text`), compact integer IDs (`Tag`), and raw binary
/// node/MAC identifiers (`Bytes`) without copying or allocating.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Name<'a> {
    /// Numeric identifier (Part 1 `UINT`).
    Tag(u64),
    /// Valid UTF-8 / ASCII text identifier (Part 1 `BYTES`).
    Text(&'a [u8]),
    /// Non-UTF-8 binary node/MAC identifier (Part 1 `BYTES`).
    Bytes(&'a [u8]),
}

impl<'a> Name<'a> {
    /// Return the identifier as a UTF-8 `&str` if it is a valid UTF-8 `Text` variant.
    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            Self::Text(bytes) => core::str::from_utf8(bytes).ok(),
            _ => None,
        }
    }

    /// Return the numeric tag if this is `Name::Tag`.
    pub const fn as_tag(&self) -> Option<u64> {
        match self {
            Self::Tag(tag) => Some(*tag),
            _ => None,
        }
    }
}

/// Borrowed form of a request or response envelope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Record<'a> {
    /// Target component or service path (`key 1` or `"component"` / `"path"`).
    pub component: Option<Name<'a>>,
    /// Method name or numeric ID (`key 2` or `"method"`).
    pub method: Option<Name<'a>>,
    /// Correlation identifier (`key 3` or `"id"`).
    pub id: Option<u64>,
    /// Borrowed positional parameter array (`key 4` or `"params"`).
    pub params: Option<&'a [u8]>,
    /// Borrowed structured fields map (`key 5` or `"fields"`).
    pub fields: Option<&'a [u8]>,
    /// Borrowed successful result value (`key 6` or `"result"`).
    pub result: Option<&'a [u8]>,
    /// Borrowed error value (`key 7` or `"error"`).
    pub error: Option<&'a [u8]>,
    /// Request timeout in milliseconds (`key 8` or `"timeout"`).
    pub timeout: Option<u64>,
    /// Destination node or URI (`key 9` or `"to"`).
    pub to: Option<Name<'a>>,
    /// Opaque inline byte payload (`key 10` or `"data"`).
    pub data: Option<&'a [u8]>,
    /// Unsigned bearer-local extensions (`key 11` or `"extensions"`).
    pub extensions: Option<&'a [u8]>,
}

/// Type alias emphasizing the role of [`Record`] as a stream/message envelope.
pub type Envelope<'a> = Record<'a>;

/// Result of attempting to decode a self-delimiting envelope prefix at the start of a stream buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixDecode<'a> {
    /// Complete root envelope decoded in a single pass.
    /// `body_offset` is the exact byte index where the envelope ends and the raw stream body begins.
    Complete {
        record: Record<'a>,
        body_offset: usize,
    },
    /// Buffer contains a valid prefix so far, but more bytes are needed from the stream.
    Incomplete,
    /// Input is not a valid envelope or exceeds [`MAX_ENVELOPE_BYTES`].
    Invalid,
}

fn read_name<'a>(dec: &mut WireDecoder<'a>) -> crate::Result<Name<'a>> {
    match dec.next()? {
        Token::Uint(tag) => Ok(Name::Tag(tag)),
        Token::Bytes(slice) => {
            if slice.len() > MAX_ENVELOPE_BYTES {
                return Err(Error::Bounds);
            }
            if core::str::from_utf8(slice).is_ok() {
                Ok(Name::Text(slice))
            } else {
                Ok(Name::Bytes(slice))
            }
        }
        _ => Err(Error::TypeMismatch),
    }
}

fn read_key(dec: &mut WireDecoder<'_>, is_tagged: bool, prev_tag: &mut u64) -> crate::Result<u64> {
    if is_tagged {
        let k = dec.u64()?;
        if k == 0 || k > MAX_TAG as u64 || k <= *prev_tag {
            return Err(Error::TagOrder);
        }
        *prev_tag = k;
        return Ok(k);
    }
    match dec.next()? {
        Token::Uint(k) => Ok(k),
        Token::Bytes(key_bytes) => {
            if key_bytes.len() > MAX_ENVELOPE_BYTES {
                return Err(Error::Bounds);
            }
            let mapped = match key_bytes {
                b"component" | b"path" => 1,
                b"method" => 2,
                b"id" => 3,
                b"params" => 4,
                b"fields" => 5,
                b"result" => 6,
                b"error" => 7,
                b"timeout" => 8,
                b"to" => 9,
                b"data" => 10,
                b"extensions" => 11,
                _ => 0,
            };
            Ok(mapped)
        }
        _ => Err(Error::TypeMismatch),
    }
}

fn parse_record_map<'a>(data: &'a [u8], pos: &mut usize) -> crate::Result<Record<'a>> {
    let mut dec = WireDecoder::new(data);
    dec.set_position(*pos);
    let is_tagged = match dec.next()? {
        Token::BeginTagged => true,
        Token::BeginMap => false,
        _ => return Err(Error::TypeMismatch),
    };
    let mut prev_tag = 0u64;
    let mut record = Record::default();
    loop {
        match dec.peek_byte() {
            None => return Err(Error::NeedMore),
            Some(op::BREAK) => {
                dec.consume_break();
                break;
            }
            Some(op::EOM) => return Err(Error::Invalid),
            Some(_) => {}
        }
        let key = read_key(&mut dec, is_tagged, &mut prev_tag)?;
        match key {
            1 => record.component = Some(read_name(&mut dec)?),
            2 => record.method = Some(read_name(&mut dec)?),
            3 => record.id = Some(dec.u64()?),
            4 => {
                let start = dec.position();
                dec.skip()?;
                record.params = Some(&data[start..dec.position()]);
            }
            5 => {
                let start = dec.position();
                dec.skip()?;
                record.fields = Some(&data[start..dec.position()]);
            }
            6 => {
                let start = dec.position();
                dec.skip()?;
                record.result = Some(&data[start..dec.position()]);
            }
            7 => {
                let start = dec.position();
                dec.skip()?;
                record.error = Some(&data[start..dec.position()]);
            }
            8 => record.timeout = Some(dec.u64()?),
            9 => record.to = Some(read_name(&mut dec)?),
            10 => {
                let bytes = dec.bytes()?;
                if bytes.len() > MAX_ENVELOPE_BYTES {
                    return Err(Error::Bounds);
                }
                record.data = Some(bytes);
            }
            11 => {
                let start = dec.position();
                dec.skip()?;
                record.extensions = Some(&data[start..dec.position()]);
            }
            _ => dec.skip()?,
        }
        if dec.position() > MAX_ENVELOPE_BYTES {
            return Err(Error::Bounds);
        }
    }
    *pos = dec.position();
    Ok(record)
}

/// Borrowed form of a numeric-only device request or response envelope.
///
/// Designed for embedded/XIP modules (`< 64 KiB` flash, low RAM) where envelope keys
/// and component/method identifiers are always unsigned integers (`1..=11`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeviceRecord<'a> {
    /// Numeric component ID (`key 1`).
    pub component: Option<u64>,
    /// Numeric method ID (`key 2`).
    pub method: Option<u64>,
    /// Correlation identifier (`key 3`).
    pub id: Option<u64>,
    /// Borrowed positional parameter array (`key 4`).
    pub params: Option<&'a [u8]>,
    /// Borrowed structured fields map (`key 5`).
    pub fields: Option<&'a [u8]>,
    /// Borrowed successful result value (`key 6`).
    pub result: Option<&'a [u8]>,
    /// Borrowed error value (`key 7`).
    pub error: Option<&'a [u8]>,
    /// Request timeout in milliseconds (`key 8`).
    pub timeout: Option<u64>,
    /// Numeric destination token (`key 9`).
    pub to: Option<u64>,
    /// Opaque inline byte payload (`key 10`).
    pub data: Option<&'a [u8]>,
    /// Unsigned bearer-local extensions (`key 11`).
    pub extensions: Option<&'a [u8]>,
}

impl<'a> From<DeviceRecord<'a>> for Record<'a> {
    fn from(d: DeviceRecord<'a>) -> Self {
        Self {
            component: d.component.map(Name::Tag),
            method: d.method.map(Name::Tag),
            id: d.id,
            params: d.params,
            fields: d.fields,
            result: d.result,
            error: d.error,
            timeout: d.timeout,
            to: d.to.map(Name::Tag),
            data: d.data,
            extensions: d.extensions,
        }
    }
}

/// Result of attempting to decode a numeric-only device envelope prefix at the start of a stream buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DevicePrefixDecode<'a> {
    /// Complete root numeric envelope decoded in a single pass.
    /// `body_offset` is the exact byte index where the envelope ends and the raw stream body begins.
    Complete {
        record: DeviceRecord<'a>,
        body_offset: usize,
    },
    /// Buffer contains a valid prefix so far, but more bytes are needed from the stream.
    Incomplete,
    /// Input is not a valid numeric envelope or exceeds [`MAX_ENVELOPE_BYTES`].
    Invalid,
}

fn parse_device_record_map<'a>(
    data: &'a [u8],
    pos: &mut usize,
) -> crate::Result<DeviceRecord<'a>> {
    let mut dec = WireDecoder::new(data);
    dec.set_position(*pos);
    let is_tagged = match dec.next()? {
        Token::BeginTagged => true,
        Token::BeginMap => false,
        _ => return Err(Error::TypeMismatch),
    };
    let mut prev_tag = 0u64;
    let mut record = DeviceRecord::default();
    loop {
        match dec.peek_byte() {
            None => return Err(Error::NeedMore),
            Some(op::BREAK) => {
                dec.consume_break();
                break;
            }
            Some(op::EOM) => return Err(Error::Invalid),
            Some(_) => {}
        }
        let key = dec.u64()?;
        if is_tagged {
            if key == 0 || key > MAX_TAG as u64 || key <= prev_tag {
                return Err(Error::TagOrder);
            }
            prev_tag = key;
        }
        match key {
            1 => record.component = Some(dec.u64()?),
            2 => record.method = Some(dec.u64()?),
            3 => record.id = Some(dec.u64()?),
            4 => {
                let start = dec.position();
                dec.skip()?;
                record.params = Some(&data[start..dec.position()]);
            }
            5 => {
                let start = dec.position();
                dec.skip()?;
                record.fields = Some(&data[start..dec.position()]);
            }
            6 => {
                let start = dec.position();
                dec.skip()?;
                record.result = Some(&data[start..dec.position()]);
            }
            7 => {
                let start = dec.position();
                dec.skip()?;
                record.error = Some(&data[start..dec.position()]);
            }
            8 => record.timeout = Some(dec.u64()?),
            9 => record.to = Some(dec.u64()?),
            10 => {
                let bytes = dec.bytes()?;
                if bytes.len() > MAX_ENVELOPE_BYTES {
                    return Err(Error::Bounds);
                }
                record.data = Some(bytes);
            }
            11 => {
                let start = dec.position();
                dec.skip()?;
                record.extensions = Some(&data[start..dec.position()]);
            }
            _ => dec.skip()?,
        }
        if dec.position() > MAX_ENVELOPE_BYTES {
            return Err(Error::Bounds);
        }
    }
    *pos = dec.position();
    Ok(record)
}

/// Decoded numeric-only device request envelope (`{1: component, 2: method, 3: id, 5: fields}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceEnvelope<'a> {
    pub component: i32,
    pub method: i32,
    pub id: Option<u64>,
    /// Borrowed container under field 5, or empty `TAGGED` (`&[0xF4, 0xFF]`) when absent.
    pub fields: &'a [u8],
}

/// Result of attempting to decode a Part 1 numeric request envelope prefix at the start of a stream buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevicePrefix<'a> {
    /// Complete root envelope decoded in one pass; `body_offset` is the first byte of the raw stream body.
    Complete {
        envelope: DeviceEnvelope<'a>,
        body_offset: usize,
    },
    /// Valid prefix so far, but more bytes are needed from the stream.
    Incomplete,
    /// Malformed Part 1 wire data, non-container root, non-numeric key/component/method, or exceeds `max_bytes`.
    Invalid,
}

static EMPTY_TAGGED: [u8; 2] = [op::TAGGED, op::BREAK];

/// Decode a Part 1 numeric request envelope prefix (`{1: component, 2: method, 3: id, 5: fields}`)
/// at the start of `data` in a single pass, up to `max_bytes` (e.g. `512`).
pub fn decode_device_request_prefix(data: &[u8], max_bytes: usize) -> DevicePrefix<'_> {
    let mut dec = WireDecoder::new(data);
    let res = (|| -> crate::Result<DeviceEnvelope<'_>> {
        let is_tagged = match dec.next()? {
            Token::BeginTagged => true,
            Token::BeginMap => false,
            _ => return Err(Error::TypeMismatch),
        };
        let mut prev_tag = 0u64;
        let mut component: Option<i32> = None;
        let mut method: Option<i32> = None;
        let mut id: Option<u64> = None;
        let mut fields: &'_ [u8] = &EMPTY_TAGGED;
        loop {
            match dec.peek_byte() {
                None => return Err(Error::NeedMore),
                Some(op::BREAK) => {
                    dec.consume_break();
                    break;
                }
                Some(op::EOM) => return Err(Error::Invalid),
                Some(_) => {}
            }
            let key = dec.u64()?;
            if is_tagged {
                if key == 0 || key > MAX_TAG as u64 || key <= prev_tag {
                    return Err(Error::TagOrder);
                }
                prev_tag = key;
            }
            match key {
                1 => {
                    let v = dec.u64()?;
                    if v == 0 || v > i32::MAX as u64 {
                        return Err(Error::Bounds);
                    }
                    component = Some(v as i32);
                }
                2 => {
                    let v = dec.u64()?;
                    if v == 0 || v > i32::MAX as u64 {
                        return Err(Error::Bounds);
                    }
                    method = Some(v as i32);
                }
                3 => {
                    let v = dec.u64()?;
                    if v > i64::MAX as u64 {
                        return Err(Error::Bounds);
                    }
                    id = Some(v);
                }
                5 => {
                    let start = dec.position();
                    match dec.peek_byte() {
                        Some(op::TAGGED | op::MAP | op::LIST) => {}
                        None => return Err(Error::NeedMore),
                        _ => return Err(Error::TypeMismatch),
                    }
                    dec.skip()?;
                    fields = &data[start..dec.position()];
                }
                6 | 7 => {
                    // Response/error envelopes are not request envelopes.
                    return Err(Error::TypeMismatch);
                }
                _ => {
                    dec.skip()?;
                }
            }
            if dec.position() > max_bytes {
                return Err(Error::Bounds);
            }
        }
        let (Some(component), Some(method)) = (component, method) else {
            return Err(Error::Invalid);
        };
        Ok(DeviceEnvelope {
            component,
            method,
            id,
            fields,
        })
    })();
    match res {
        Ok(envelope) if dec.position() <= max_bytes => DevicePrefix::Complete {
            envelope,
            body_offset: dec.position(),
        },
        Ok(_) => DevicePrefix::Invalid,
        Err(Error::NeedMore) if data.len() < max_bytes => DevicePrefix::Incomplete,
        Err(_) => DevicePrefix::Invalid,
    }
}

/// Device variant of [`decode_envelope_prefix`]: decodes a numeric-only envelope
/// in a single pass with zero string-key or text-name branches.
pub fn decode_device_envelope_prefix(buf: &[u8]) -> DevicePrefixDecode<'_> {
    let mut pos = 0;
    match parse_device_record_map(buf, &mut pos) {
        Ok(record) if pos <= MAX_ENVELOPE_BYTES => DevicePrefixDecode::Complete {
            record,
            body_offset: pos,
        },
        Ok(_) => DevicePrefixDecode::Invalid,
        Err(Error::NeedMore) if buf.len() < MAX_ENVELOPE_BYTES => DevicePrefixDecode::Incomplete,
        Err(_) => DevicePrefixDecode::Invalid,
    }
}

/// Device variant of [`decode_prefix`]: decodes a numeric request envelope (`method.is_some()`)
/// at the start of `packet` and returns `(record, body_offset)`.
pub fn decode_device_prefix(packet: &[u8]) -> Option<(DeviceRecord<'_>, usize)> {
    match decode_device_envelope_prefix(packet) {
        DevicePrefixDecode::Complete {
            record,
            body_offset,
        } if record.method.is_some() => Some((record, body_offset)),
        _ => None,
    }
}

/// Device variant of [`decode`]: decodes a standalone numeric request packet (`body_offset == packet.len()`).
pub fn decode_device(packet: &[u8]) -> Option<DeviceRecord<'_>> {
    let (record, consumed) = decode_device_prefix(packet)?;
    (consumed == packet.len()).then_some(record)
}

/// Decode one self-delimiting envelope at the start of `buf` in a single pass,
/// distinguishing incomplete stream prefixes (`PrefixDecode::Incomplete`) from
/// malformed headers (`PrefixDecode::Invalid`).
pub fn decode_envelope_prefix(buf: &[u8]) -> PrefixDecode<'_> {
    let mut pos = 0;
    match parse_record_map(buf, &mut pos) {
        Ok(record) if pos <= MAX_ENVELOPE_BYTES => PrefixDecode::Complete {
            record,
            body_offset: pos,
        },
        Ok(_) => PrefixDecode::Invalid,
        Err(Error::NeedMore) if buf.len() < MAX_ENVELOPE_BYTES => PrefixDecode::Incomplete,
        Err(_) => PrefixDecode::Invalid,
    }
}

/// Decode one complete request envelope at the start of a stream buffer, returning
/// `(record, body_offset)` when a complete request map (with `method` present) is decoded.
pub fn decode_prefix(packet: &[u8]) -> Option<(Record<'_>, usize)> {
    match decode_envelope_prefix(packet) {
        PrefixDecode::Complete {
            record,
            body_offset,
        } if record.method.is_some() => Some((record, body_offset)),
        _ => None,
    }
}

/// Decode a standalone request packet that has no trailing stream body (`body_offset == packet.len()`).
pub fn decode(packet: &[u8]) -> Option<Record<'_>> {
    let (record, consumed) = decode_prefix(packet)?;
    (consumed == packet.len()).then_some(record)
}

/// Decode a standalone request or response envelope with no trailing stream body.
pub fn decode_any(packet: &[u8]) -> Option<Record<'_>> {
    match decode_envelope_prefix(packet) {
        PrefixDecode::Complete {
            record,
            body_offset,
        } if body_offset == packet.len() => Some(record),
        _ => None,
    }
}

/// Read only the optional destination (`key 9` or `"to"`) from a top-level envelope.
pub fn destination(packet: &[u8]) -> Result<Option<Name<'_>>, ()> {
    let mut pos = 0;
    let rec = parse_record_map(packet, &mut pos).map_err(|_| ())?;
    (pos == packet.len()).then_some(rec.to).ok_or(())
}

/// Encode a correlated successful response in the common Part 1 `TAGGED` envelope.
pub fn encode_numeric_response(
    component: u64,
    method: u64,
    id: u64,
    result: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut e = WireEncoder::new(SliceSink::new(out));
    e.begin_tagged().ok()?;
    e.u64(1).ok()?;
    e.u64(component).ok()?;
    e.u64(2).ok()?;
    e.u64(method).ok()?;
    e.u64(3).ok()?;
    e.u64(id).ok()?;
    e.u64(6).ok()?;
    e.encoded_value(result).ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode a size-limited byte/text diagnostic as a correlated result.
#[cfg(feature = "alloc")]
pub fn encode_numeric_data_response(
    component: u64,
    method: u64,
    id: u64,
    result: &[u8],
    _text: bool,
    out: &mut [u8],
) -> Option<usize> {
    let mut value = alloc::vec![0; result.len().checked_add(9)?];
    let mut e = WireEncoder::new(SliceSink::new(&mut value));
    e.bytes(result).ok()?;
    let value_len = e.len();
    encode_numeric_response(component, method, id, &value[..value_len], out)
}

/// Encode a numeric request with no parameters or fields.
pub fn encode_numeric_empty_request(
    component: u64,
    method: u64,
    id: u64,
    out: &mut [u8],
) -> Option<usize> {
    let mut e = WireEncoder::new(SliceSink::new(out));
    e.begin_tagged().ok()?;
    e.u64(1).ok()?;
    e.u64(component).ok()?;
    e.u64(2).ok()?;
    e.u64(method).ok()?;
    e.u64(3).ok()?;
    e.u64(id).ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode a correlated handler failure.
pub fn encode_numeric_error(
    component: u64,
    method: u64,
    id: u64,
    error: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut e = WireEncoder::new(SliceSink::new(out));
    e.begin_tagged().ok()?;
    e.u64(1).ok()?;
    e.u64(component).ok()?;
    e.u64(2).ok()?;
    e.u64(method).ok()?;
    e.u64(3).ok()?;
    e.u64(id).ok()?;
    e.u64(7).ok()?;
    e.bytes(error).ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode an error response header with optional correlation `id`.
#[cfg(feature = "alloc")]
pub fn encode_error_header(id: Option<u64>, message: &[u8]) -> alloc::vec::Vec<u8> {
    let mut e = WireEncoder::to_vec();
    let _ = (|| -> crate::Result<()> {
        e.begin_tagged()?;
        if let Some(id) = id {
            e.u64(3)?;
            e.u64(id)?;
        }
        e.u64(7)?;
        e.bytes(message)?;
        e.end()
    })();
    e.finish_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{Writer, get_int};
    use crate::wire::Encoder;

    #[test]
    fn single_pass_decode_prefix_finds_exact_body_offset_and_handles_partial_buffers() {
        let mut header = [0u8; 64];
        let mut e = Encoder::from_slice(&mut header);
        e.begin_tagged().unwrap();
        e.u64(1).unwrap();
        e.u64(8).unwrap();
        e.u64(2).unwrap();
        e.u64(2).unwrap();
        e.u64(3).unwrap();
        e.u64(42).unwrap();
        e.u64(5).unwrap();
        e.begin_tagged().unwrap();
        e.u64(1).unwrap();
        e.u64(1024).unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let header_len = e.len();

        let mut wire = header[..header_len].to_vec();
        wire.extend_from_slice(b"raw stream body \xff\xff");

        for prefix_len in 0..header_len {
            assert_eq!(
                decode_envelope_prefix(&wire[..prefix_len]),
                PrefixDecode::Incomplete,
                "prefix {prefix_len}"
            );
        }

        match decode_envelope_prefix(&wire) {
            PrefixDecode::Complete {
                record,
                body_offset,
            } => {
                assert_eq!(body_offset, header_len);
                assert_eq!(record.component, Some(Name::Tag(8)));
                assert_eq!(record.method, Some(Name::Tag(2)));
                assert_eq!(record.id, Some(42));
                assert_eq!(&wire[body_offset..], b"raw stream body \xff\xff");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn string_keys_and_string_identifiers_decode_in_single_pass() {
        let mut buf = [0u8; 128];
        let mut e = Encoder::from_slice(&mut buf);
        e.begin_map().unwrap();
        e.bytes(b"component").unwrap();
        e.bytes(b"probe").unwrap();
        e.bytes(b"method").unwrap();
        e.bytes(b"handler").unwrap();
        e.bytes(b"id").unwrap();
        e.u64(99).unwrap();
        e.bytes(b"fields").unwrap();
        e.begin_tagged().unwrap();
        e.u64(1).unwrap();
        e.u64(512).unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let header_len = e.len();

        let mut wire = buf[..header_len].to_vec();
        wire.extend_from_slice(b"payload-bytes");

        let (record, offset) = decode_prefix(&wire).unwrap();
        assert_eq!(offset, header_len);
        assert_eq!(record.component.unwrap().as_str(), Some("probe"));
        assert_eq!(record.method.unwrap().as_str(), Some("handler"));
        assert_eq!(record.id, Some(99));
        assert_eq!(&wire[offset..], b"payload-bytes");
    }

    #[test]
    fn malformed_and_non_map_headers_are_rejected_immediately() {
        assert_eq!(decode_envelope_prefix(&[0xff]), PrefixDecode::Invalid);
        assert_eq!(decode_envelope_prefix(&[0xfb]), PrefixDecode::Invalid);
        // Integer or byte string at root (not TAGGED/MAP) is rejected on the first byte.
        assert_eq!(decode_envelope_prefix(&[0x01]), PrefixDecode::Invalid);
        assert_eq!(
            decode_envelope_prefix(&[0x82, 0x01, 0x02]),
            PrefixDecode::Invalid
        );
    }

    #[test]
    fn destination_and_binary_payload_stay_borrowed() {
        let wire = [
            op::TAGGED,
            1,
            4,
            2,
            8,
            9,
            0x82,
            b'e',
            b'7',
            10,
            0x83,
            0,
            0xff,
            0x7e,
            op::BREAK,
        ];
        let record = decode(&wire).unwrap();
        assert_eq!(record.method, Some(Name::Tag(8)));
        assert_eq!(record.to, Some(Name::Text(b"e7")));
        assert_eq!(record.data, Some(&wire[11..14]));
    }

    #[test]
    fn device_numeric_envelope_decodes_numbers_and_rejects_string_keys() {
        let mut header = [0u8; 64];
        let mut e = Encoder::from_slice(&mut header);
        e.begin_tagged().unwrap();
        e.u64(1).unwrap();
        e.u64(8).unwrap();
        e.u64(2).unwrap();
        e.u64(2).unwrap();
        e.u64(3).unwrap();
        e.u64(42).unwrap();
        e.u64(5).unwrap();
        e.begin_tagged().unwrap();
        e.u64(1).unwrap();
        e.u64(1024).unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let header_len = e.len();

        let mut wire = header[..header_len].to_vec();
        wire.extend_from_slice(b"body");

        for prefix_len in 0..header_len {
            assert_eq!(
                decode_device_envelope_prefix(&wire[..prefix_len]),
                DevicePrefixDecode::Incomplete
            );
        }

        let (dev_rec, offset) = decode_device_prefix(&wire).unwrap();
        assert_eq!(offset, header_len);
        assert_eq!(dev_rec.component, Some(8));
        assert_eq!(dev_rec.method, Some(2));
        assert_eq!(dev_rec.id, Some(42));
        assert_eq!(&wire[offset..], b"body");

        // String keys are rejected by the numeric-only device variant:
        let mut str_buf = [0u8; 64];
        let mut se = Encoder::from_slice(&mut str_buf);
        se.begin_map().unwrap();
        se.bytes(b"component").unwrap();
        se.u64(8).unwrap();
        se.bytes(b"method").unwrap();
        se.u64(2).unwrap();
        se.end().unwrap();
        let str_len = se.len();
        assert_eq!(
            decode_device_envelope_prefix(&str_buf[..str_len]),
            DevicePrefixDecode::Invalid
        );
    }

    #[test]
    fn decode_device_request_prefix_single_pass_and_partial_stream() {
        let mut buf = [0u8; 48];
        let mut w = Writer::new(&mut buf);
        w.begin_tagged()
            .uint(1)
            .uint(44)
            .uint(2)
            .uint(4)
            .uint(3)
            .uint(19)
            .uint(5)
            .begin_tagged()
            .uint(2)
            .uint(1024)
            .end()
            .end();
        let h_len = w.finish().unwrap().len();
        buf[h_len..h_len + 4].copy_from_slice(b"body");
        let wire = &buf[..h_len + 4];

        for prefix in 0..h_len {
            assert_eq!(
                decode_device_request_prefix(&wire[..prefix], 512),
                DevicePrefix::Incomplete,
                "prefix {prefix}"
            );
        }
        match decode_device_request_prefix(wire, 512) {
            DevicePrefix::Complete {
                envelope,
                body_offset,
            } => {
                assert_eq!(body_offset, h_len);
                assert_eq!(envelope.component, 44);
                assert_eq!(envelope.method, 4);
                assert_eq!(envelope.id, Some(19));
                assert_eq!(get_int(envelope.fields, 2), Ok(Some(1024)));
                assert_eq!(&wire[body_offset..], b"body");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
