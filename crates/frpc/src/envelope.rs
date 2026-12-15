//! Borrowed, single-pass `fval` envelope codec shared across streams and packet transports.
//!
//! Each direction of a handler stream starts with one self-delimiting Part 1 (`fval::wire`)
//! container (`TAGGED` `0xF4` for ascending numeric keys, or `MAP` `0xF3` for numeric
//! keys), followed directly by optional raw stream body bytes and `FIN`.
//!
//! Envelope map keys use compact integer tags (`1..=11`); identifier values (`component`,
//! `method`, `to`) support string names, numeric tags, and raw binary identifiers. Decoding
//! borrows directly into the caller's slice with zero copies or allocations.

use fval::wire::{Decoder as WireDecoder, Encoder as WireEncoder, SliceSink, Token, op};
use fval::{Error, MAX_TAG};

use crate::pool::{PacketSink, PoolError, PoolPacket};

/// Largest envelope header accepted on a stream before a handler is selected.
pub const MAX_ENVELOPE_BYTES: usize = 4096;

/// Borrowed component, path, method, or destination identifier.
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
    /// Return the identifier as UTF-8 `&str` if this is `Name::Text`.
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

/// Borrowed form of a request or response envelope (numeric keys `1..=11`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Record<'a> {
    /// Target component or service path (`key 1`).
    pub component: Option<Name<'a>>,
    /// Method name or numeric ID (`key 2`).
    pub method: Option<Name<'a>>,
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
    /// Destination node or URI (`key 9`).
    pub to: Option<Name<'a>>,
    /// Opaque inline byte payload (`key 10`).
    pub data: Option<&'a [u8]>,
    /// Unsigned bearer-local extensions (`key 11`).
    pub extensions: Option<&'a [u8]>,
}

/// Type alias emphasizing the role of [`Record`] as a stream/message envelope.
pub type Envelope<'a> = Record<'a>;

/// Result of parsing a self-delimiting envelope prefix at the start of a stream buffer.
///
/// Distinguishes incomplete stream prefixes from malformed headers in a single pass so
/// callers never buffer entire bodies or re-scan partial frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixDecode<'a> {
    /// Complete root envelope decoded; `body_offset` marks the first raw body byte.
    Complete {
        /// Borrowed envelope view.
        record: Record<'a>,
        /// Byte offset immediately after the envelope header.
        body_offset: usize,
    },
    /// Buffer holds a valid prefix so far; read more bytes from the stream.
    Incomplete,
    /// Input is not a valid envelope or exceeds [`MAX_ENVELOPE_BYTES`].
    Invalid,
}

fn read_name<'a>(dec: &mut WireDecoder<'a>) -> fval::Result<Name<'a>> {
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

fn read_key(dec: &mut WireDecoder<'_>, is_tagged: bool) -> fval::Result<u64> {
    let k = match dec.next()? {
        Token::Uint(k) => k,
        _ => return Err(Error::TypeMismatch),
    };
    if is_tagged && (k == 0 || k > MAX_TAG as u64) {
        return Err(Error::TagOrder);
    }
    Ok(k)
}

fn parse_record_map<'a>(data: &'a [u8], pos: &mut usize) -> fval::Result<Record<'a>> {
    let mut dec = WireDecoder::new(data);
    dec.set_position(*pos);
    let is_tagged = match dec.next()? {
        Token::BeginTagged => true,
        Token::BeginMap => false,
        _ => return Err(Error::TypeMismatch),
    };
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
        let key = read_key(&mut dec, is_tagged)?;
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

/// Narrowed numeric-only device request envelope (`{1: component, 2: method, 3: id, 5: fields}`)
/// rejecting response/error (`6`, `7`) and unsupported forwarding/payload (`4`, `9`, `10`) keys at parse time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceEnvelope<'a> {
    /// Positive component ID (`1..=i32::MAX`).
    pub component: i32,
    /// Positive method ID (`1..=i32::MAX`).
    pub method: i32,
    /// Optional non-negative correlation token (`0..=i64::MAX`).
    pub id: Option<u64>,
    /// Borrowed container under field 5, or empty `TAGGED` (`&[0xF4, 0xFF]`) when absent.
    pub fields: &'a [u8],
}

/// Result of parsing a numeric request envelope prefix within an explicit `max_bytes` bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevicePrefix<'a> {
    /// Complete root request envelope decoded; `body_offset` marks the first raw body byte.
    Complete {
        /// Narrowed request envelope view.
        envelope: DeviceEnvelope<'a>,
        /// Byte offset immediately after the envelope header.
        body_offset: usize,
    },
    /// Valid prefix so far; read more bytes from the stream.
    Incomplete,
    /// Malformed Part 1 wire data, non-numeric key/component/method, response key, or over `max_bytes`.
    Invalid,
}

static EMPTY_TAGGED: [u8; 2] = [op::TAGGED, op::BREAK];

/// Decode a Part 1 numeric request envelope prefix (`{1: component, 2: method, 3: id, 5: fields}`)
/// at the start of `data` in a single pass, enforcing caller-selected header limit `max_bytes`.
///
/// Synchronous because envelope parsing is pure non-blocking inspection of already-buffered bytes.
pub fn decode_device_request_prefix(data: &[u8], max_bytes: usize) -> DevicePrefix<'_> {
    let mut dec = WireDecoder::new(data);
    let res = (|| -> fval::Result<DeviceEnvelope<'_>> {
        let is_tagged = match dec.next()? {
            Token::BeginTagged => true,
            Token::BeginMap => false,
            _ => return Err(Error::TypeMismatch),
        };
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
            if is_tagged && (key == 0 || key > MAX_TAG as u64) {
                return Err(Error::TagOrder);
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
                4 | 6 | 7 | 9 | 10 => {
                    // Reject response/error keys and unsupported request keys (`params`, `to`,
                    // `data`) rather than dropping them silently.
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

/// Inspect only the optional forwarding destination (`key 9`) of a standalone envelope.
pub fn destination(packet: &[u8]) -> Result<Option<Name<'_>>, ()> {
    let mut pos = 0;
    let rec = parse_record_map(packet, &mut pos).map_err(|_| ())?;
    (pos == packet.len()).then_some(rec.to).ok_or(())
}

/// Decode one self-delimiting envelope at the start of `buf` in a single pass,
/// distinguishing incomplete stream prefixes from malformed headers.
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

/// Decode one complete request envelope (`method.is_some()`) at the start of `packet`,
/// returning `(record, body_offset)`.
pub fn decode_prefix(packet: &[u8]) -> Option<(Record<'_>, usize)> {
    match decode_envelope_prefix(packet) {
        PrefixDecode::Complete {
            record,
            body_offset,
        } if record.method.is_some() => Some((record, body_offset)),
        _ => None,
    }
}

/// Decode a standalone request packet with no trailing stream body (`body_offset == packet.len()`).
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

/// Encode a correlated numeric response (`{1: component, 2: method, 3: id, 6: result}`)
/// into caller slice `out`, where `result` is already one valid Part 1 wire item.
pub fn encode_numeric_response(
    component: u64,
    method: u64,
    id: u64,
    result: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut e = WireEncoder::new(SliceSink::new(out));
    write_numeric_response_body(&mut e, component, method, id, result).ok()?;
    Some(e.len())
}

fn write_numeric_response_body<S: fval::wire::Sink>(
    e: &mut WireEncoder<S>,
    component: u64,
    method: u64,
    id: u64,
    result: &[u8],
) -> fval::Result<()> {
    e.begin_tagged()?;
    e.u64(1)?;
    e.u64(component)?;
    e.u64(2)?;
    e.u64(method)?;
    e.u64(3)?;
    e.u64(id)?;
    e.u64(6)?;
    e.encoded_value(result)?;
    e.end()
}

/// Encode a correlated failure response (`{1: component, 2: method, 3: id, 7: error_text}`) into `out`.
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

/// Encode a correlated failure response (`{1: component, 2: method, 3: id, 7: code}`) into `out`.
pub fn encode_numeric_error_code(
    component: u64,
    method: u64,
    id: u64,
    code: i32,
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
    e.i64(i64::from(code)).ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode a correlated numeric response directly into `pkt`'s tailroom without heap allocation.
pub fn encode_numeric_response_into<P: PoolPacket>(
    pkt: &mut P,
    component: u64,
    method: u64,
    id: u64,
    result: &[u8],
) -> Result<usize, PoolError> {
    let sink = PacketSink::new(pkt)?;
    let mut e = WireEncoder::new(sink);
    write_numeric_response_body(&mut e, component, method, id, result)
        .map_err(|_| PoolError::InvalidRange)?;
    e.into_inner().finish()
}

/// Encode a numeric request envelope with no parameters or fields into `out`.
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

/// Encode a stream error response header with optional correlation `id`.
///
/// Allocates a `Vec<u8>` for Tier-2 `AsyncWrite` stream responders that emit arbitrary-length
/// diagnostic strings; `#![no_std]` packet paths should use [`encode_numeric_error`] instead.
#[cfg(feature = "alloc")]
pub fn encode_error_header(id: Option<u64>, message: &[u8]) -> alloc::vec::Vec<u8> {
    let mut e = WireEncoder::to_vec();
    let _ = (|| -> fval::Result<()> {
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
    use crate::pool::{PacketPool, StaticPool};
    use fval::compat::{Writer, get_int};
    use fval::wire::Encoder;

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
    fn numeric_keys_and_string_identifiers_decode_and_string_keys_are_rejected() {
        let mut buf = [0u8; 128];
        let mut e = Encoder::from_slice(&mut buf);
        e.begin_map().unwrap();
        e.u64(1).unwrap();
        e.bytes(b"probe").unwrap();
        e.u64(2).unwrap();
        e.bytes(b"handler").unwrap();
        e.u64(3).unwrap();
        e.u64(99).unwrap();
        e.u64(5).unwrap();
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

        // String envelope keys are rejected completely.
        for bad_key in [
            &b"component"[..],
            &b"path"[..],
            &b"method"[..],
            &b"id"[..],
            &b"fields"[..],
        ] {
            let mut sbuf = [0u8; 64];
            let mut se = Encoder::from_slice(&mut sbuf);
            se.begin_map().unwrap();
            se.bytes(bad_key).unwrap();
            se.u64(1).unwrap();
            se.end().unwrap();
            let slen = se.len();
            assert_eq!(
                decode_envelope_prefix(&sbuf[..slen]),
                PrefixDecode::Invalid,
                "string key {bad_key:?} must be rejected"
            );
        }
    }

    #[test]
    fn malformed_and_non_map_headers_are_rejected_immediately() {
        assert_eq!(decode_envelope_prefix(&[0xff]), PrefixDecode::Invalid);
        assert_eq!(decode_envelope_prefix(&[0xfb]), PrefixDecode::Invalid);
        assert_eq!(decode_envelope_prefix(&[0x01]), PrefixDecode::Invalid);
        assert_eq!(
            decode_envelope_prefix(&[0x82, 0x01, 0x02]),
            PrefixDecode::Invalid
        );
    }

    #[test]
    fn envelope_last_wins_on_duplicate_numeric_keys_and_rejects_mixed_aliases() {
        let mut buf = [0u8; 128];
        let mut enc_dup = Encoder::from_slice(&mut buf);
        enc_dup.begin_map().unwrap();
        enc_dup.u64(1).unwrap();
        enc_dup.bytes(b"a").unwrap();
        enc_dup.u64(1).unwrap();
        enc_dup.bytes(b"b").unwrap();
        enc_dup.u64(2).unwrap();
        enc_dup.bytes(b"ping").unwrap();
        enc_dup.end().unwrap();
        let dup_len = enc_dup.len();
        let rec = match decode_envelope_prefix(&buf[..dup_len]) {
            PrefixDecode::Complete { record, .. } => record,
            other => panic!("expected complete, got {other:?}"),
        };
        assert_eq!(rec.component, Some(Name::Text(b"b")));
        assert_eq!(rec.method, Some(Name::Text(b"ping")));

        for alias in [&b"component"[..], &b"path"[..]] {
            let mut abuf = [0u8; 128];
            let mut enc_alias = Encoder::from_slice(&mut abuf);
            enc_alias.begin_map().unwrap();
            enc_alias.bytes(alias).unwrap();
            enc_alias.bytes(b"a").unwrap();
            enc_alias.u64(1).unwrap();
            enc_alias.bytes(b"b").unwrap();
            enc_alias.u64(2).unwrap();
            enc_alias.bytes(b"ping").unwrap();
            enc_alias.end().unwrap();
            let alen = enc_alias.len();
            assert_eq!(
                decode_envelope_prefix(&abuf[..alen]),
                PrefixDecode::Invalid,
                "mixed alias {alias:?} must be rejected"
            );
        }

        // Unsorted + duplicate tags in TAGGED also use last-wins in Normal mode.
        let mut tbuf = [0u8; 128];
        let mut tagged_dup = Encoder::from_slice(&mut tbuf);
        tagged_dup.begin_tagged().unwrap();
        tagged_dup.u64(2).unwrap();
        tagged_dup.bytes(b"old").unwrap();
        tagged_dup.u64(1).unwrap();
        tagged_dup.bytes(b"svc").unwrap();
        tagged_dup.u64(2).unwrap();
        tagged_dup.bytes(b"new").unwrap();
        tagged_dup.end().unwrap();
        let tlen = tagged_dup.len();
        let tagged_rec = decode_any(&tbuf[..tlen]).unwrap();
        assert_eq!(tagged_rec.component, Some(Name::Text(b"svc")));
        assert_eq!(tagged_rec.method, Some(Name::Text(b"new")));

        let mut dbuf = [0u8; 128];
        let mut dev_dup = Encoder::from_slice(&mut dbuf);
        dev_dup.begin_map().unwrap();
        dev_dup.u64(1).unwrap();
        dev_dup.u64(10).unwrap();
        dev_dup.u64(2).unwrap();
        dev_dup.u64(20).unwrap();
        dev_dup.u64(1).unwrap();
        dev_dup.u64(30).unwrap();
        dev_dup.end().unwrap();
        let dlen = dev_dup.len();
        let dev_wire = &dbuf[..dlen];
        match decode_device_request_prefix(dev_wire, 256) {
            DevicePrefix::Complete { envelope, .. } => {
                assert_eq!(envelope.component, 30);
                assert_eq!(envelope.method, 20);
            }
            other => panic!("expected complete, got {other:?}"),
        }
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
    fn decode_device_request_prefix_single_pass_and_rejects_unsupported_keys() {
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

        // `decode_device_request_prefix` rejects unsupported keys 4, 6, 7, 9, 10 and accepts 8.
        for unsupported_key in [4u64, 6, 7, 9, 10] {
            let mut ubuf = [0u8; 64];
            let mut uw = Encoder::from_slice(&mut ubuf);
            uw.begin_tagged().unwrap();
            uw.u64(1).unwrap();
            uw.u64(1).unwrap();
            uw.u64(2).unwrap();
            uw.u64(2).unwrap();
            uw.u64(unsupported_key).unwrap();
            uw.bytes(b"v").unwrap();
            uw.end().unwrap();
            let ulen = uw.len();
            assert_eq!(
                decode_device_request_prefix(&ubuf[..ulen], 256),
                DevicePrefix::Invalid,
                "key {unsupported_key} must be rejected"
            );
        }
        let mut tbuf = [0u8; 64];
        let mut tw = Encoder::from_slice(&mut tbuf);
        tw.begin_tagged().unwrap();
        tw.u64(1).unwrap();
        tw.u64(1).unwrap();
        tw.u64(2).unwrap();
        tw.u64(2).unwrap();
        tw.u64(8).unwrap();
        tw.u64(500).unwrap();
        tw.end().unwrap();
        let tlen = tw.len();
        assert!(matches!(
            decode_device_request_prefix(&tbuf[..tlen], 256),
            DevicePrefix::Complete { .. }
        ));
    }

    #[test]
    fn pool_packet_envelope_helpers_frame_zero_copy() {
        let pool = StaticPool::<2>::new();
        let mut resp = (&pool).alloc().unwrap();
        let used = encode_numeric_response_into(&mut resp, 8, 2, 77, &[0xf4, 0xff]).unwrap();
        assert_eq!(resp.len(), used);
        let r = decode_any(resp.bytes()).unwrap();
        assert_eq!(r.id, Some(77));
        assert_eq!(r.result, Some(&[0xf4, 0xff][..]));

        let mut ebuf = [0u8; 64];
        let elen = encode_numeric_error_code(8, 2, 77, -1, &mut ebuf).unwrap();
        let er = decode_any(&ebuf[..elen]).unwrap();
        assert_eq!(er.id, Some(77));
        assert!(er.error.is_some());
    }
}
