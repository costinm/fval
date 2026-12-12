//! CEL-specific Part 1 (`fval::wire`), detached-index Part 1 (`fval::wire_index`),
//! and Part 2 (`fval::flat`) value and expression helpers.
use crate::{Code, MAX_INPUT_BYTES, MAX_MAP_ENTRIES, MAX_VALUE_DEPTH};
use fval::compat::{Item, Reader, Writer};
use fval::flat::{Flat, Kind, Val as FlatVal};
use fval::wire::{Decoder as WireDecoder, Encoder, SizeCounter, Token, op};
use fval::wire_index::{IndexedWire, WireEntryIter, WireListIter, WireVal};

/// Compact backing storage reference for CEL `List` and `Map` values (`24 B`).
#[derive(Clone, Copy)]
pub(crate) enum Container<'a> {
    Wire(&'a [u8]),
    IndexedWire(&'a IndexedWire<'a>, usize),
    Flat(&'a Flat<'a>, u32, u32),
}

/// Skip one complete Part 1 wire item without a fixed container-depth stack
/// (Part 1 containers all close with `BREAK`, so a single depth counter suffices).
/// Rejects `EOM` and unbalanced `BREAK`, while letting `walk()` / `validate_value()`
/// enforce CEL's own AST and data depth limits.
fn skip_wire_item(dec: &mut WireDecoder<'_>) -> Result<(), Code> {
    let mut depth = 0usize;
    loop {
        match dec.next().map_err(|_| Code::Malformed)? {
            Token::BeginList | Token::BeginSet | Token::BeginMap | Token::BeginTagged => {
                depth = depth.checked_add(1).ok_or(Code::Depth)?;
            }
            Token::BeginChunkedBytes => {
                while dec.next_chunk().map_err(|_| Code::Malformed)?.is_some() {}
                if depth == 0 {
                    return Ok(());
                }
            }
            Token::Break => {
                if depth == 0 {
                    return Err(Code::Malformed);
                }
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            Token::Eom => return Err(Code::Malformed),
            Token::Uint(_)
            | Token::Neg(_)
            | Token::F32(_)
            | Token::F64(_)
            | Token::Bytes(_)
            | Token::None
            | Token::Bool(_)
            | Token::Vec { .. } => {
                if depth == 0 {
                    return Ok(());
                }
            }
        }
    }
}

// Skip one complete Part 1 item; floats (F32/F64) may be skipped here so
// constant decoding can report Unsupported.
pub(crate) fn take<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Code> {
    let start = r.rest();
    if start.is_empty() {
        return Err(Code::Malformed);
    }
    let mut dec = WireDecoder::new(start);
    skip_wire_item(&mut dec)?;
    let len = dec.position();
    *r = Reader::new(&start[len..]);
    Ok(&start[..len])
}

pub(crate) fn one(data: &[u8]) -> Result<Item<'_>, Code> {
    let mut r = Reader::new(data);
    let item = r.next().ok_or(Code::Malformed)?;
    let mut all = Reader::new(data);
    take(&mut all)?;
    if !all.rest().is_empty() {
        return Err(Code::Malformed);
    }
    Ok(item)
}

/// Count top-level items inside an already-opened container up to `op::BREAK` (`0xFF`),
/// returning `(count, inner_slice)` and verifying the container ends at `data.len()`.
pub(crate) fn container_body(data: &[u8]) -> Result<(usize, &[u8]), Code> {
    if data.len() < 2 || *data.last().unwrap() != op::BREAK {
        return Err(Code::Malformed);
    }
    let mut dec = WireDecoder::new(data);
    match dec.next().map_err(|_| Code::Malformed)? {
        Token::BeginList | Token::BeginMap | Token::BeginTagged => {}
        _ => return Err(Code::Malformed),
    }
    let body_start = dec.position();
    let mut count = 0usize;
    loop {
        match dec.peek_byte() {
            Some(op::BREAK) => {
                let body_end = dec.position();
                dec.consume_break();
                if !dec.is_finished() {
                    return Err(Code::Malformed);
                }
                return Ok((count, &data[body_start..body_end]));
            }
            Some(op::EOM) | None => return Err(Code::Malformed),
            Some(_) => {
                skip_wire_item(&mut dec)?;
                count = count.checked_add(1).ok_or(Code::Malformed)?;
            }
        }
    }
}

pub(crate) fn map_len(c: Container<'_>) -> Result<usize, Code> {
    match c {
        Container::Wire(data) => {
            let (items, _) = container_body(data)?;
            if items % 2 != 0 {
                return Err(Code::Malformed);
            }
            Ok(items / 2)
        }
        Container::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            if !matches!(
                wv.token().map_err(|_| Code::Malformed)?,
                Token::BeginMap | Token::BeginTagged
            ) {
                return Err(Code::Malformed);
            }
            wv.len().map_err(|_| Code::Malformed)
        }
        Container::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            if !matches!(
                fv.kind().map_err(|_| Code::Malformed)?,
                Kind::Map | Kind::Tagged
            ) {
                return Err(Code::Malformed);
            }
            fv.len().map_err(|_| Code::Malformed)
        }
    }
}

pub(crate) fn list_len(c: Container<'_>) -> Result<usize, Code> {
    match c {
        Container::Wire(data) => {
            let (items, _) = container_body(data)?;
            Ok(items)
        }
        Container::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            if !matches!(wv.token().map_err(|_| Code::Malformed)?, Token::BeginList) {
                return Err(Code::Malformed);
            }
            wv.len().map_err(|_| Code::Malformed)
        }
        Container::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            if !matches!(fv.kind().map_err(|_| Code::Malformed)?, Kind::List) {
                return Err(Code::Malformed);
            }
            fv.len().map_err(|_| Code::Malformed)
        }
    }
}

pub(crate) fn fields(data: &[u8]) -> Result<[Option<&[u8]>; 4], Code> {
    let mut dec = WireDecoder::new(data);
    match dec.next().map_err(|_| Code::Malformed)? {
        Token::BeginMap | Token::BeginTagged => {}
        _ => return Err(Code::Malformed),
    }
    let mut result = [None; 4];
    loop {
        match dec.peek_byte() {
            Some(op::BREAK) => {
                dec.consume_break();
                break;
            }
            Some(op::EOM) | None => return Err(Code::Malformed),
            Some(_) => {}
        }
        let k = match dec.next().map_err(|_| Code::Malformed)? {
            Token::Uint(k @ 1..=3) => k,
            _ => return Err(Code::Malformed),
        };
        let slot = &mut result[k as usize];
        if slot.is_some() {
            return Err(Code::Malformed);
        }
        let v_start = dec.position();
        skip_wire_item(&mut dec)?;
        *slot = Some(&data[v_start..dec.position()]);
    }
    if !dec.is_finished() {
        return Err(Code::Malformed);
    }
    Ok(result)
}

pub(crate) fn required<'a>(f: &[Option<&'a [u8]>; 4], k: usize) -> Result<&'a [u8], Code> {
    f[k].ok_or(Code::Malformed)
}

pub(crate) fn uint(data: &[u8]) -> Result<u64, Code> {
    match one(data)? {
        Item::Uint(n) => Ok(n),
        _ => Err(Code::Malformed),
    }
}

pub(crate) fn node(data: &[u8]) -> Result<(u64, &[u8]), Code> {
    let mut dec = WireDecoder::new(data);
    match dec.next().map_err(|_| Code::Malformed)? {
        Token::BeginMap | Token::BeginTagged => {}
        _ => return Err(Code::Malformed),
    }
    let k = match dec.next().map_err(|_| Code::Malformed)? {
        Token::Uint(k) => k,
        _ => return Err(Code::Malformed),
    };
    if k == 7 {
        return Err(Code::Unsupported);
    }
    if !(1..=6).contains(&k) {
        return Err(Code::Malformed);
    }
    let start = dec.position();
    skip_wire_item(&mut dec)?;
    let payload = &data[start..dec.position()];
    if !dec.consume_break() || !dec.is_finished() {
        return Err(Code::Malformed);
    }
    Ok((k, payload))
}

/// Validate a Part 1 `LIST` (`0xF1 ... 0xFF`) and return `(element_count, Reader)` over its
/// inner element bytes (excluding the trailing `0xFF` so callers iterate `0..n` cleanly).
pub(crate) fn array(data: &[u8]) -> Result<(usize, Reader<'_>), Code> {
    if data.first() != Some(&op::LIST) {
        return Err(Code::Malformed);
    }
    let (n, inner) = container_body(data)?;
    Ok((n, Reader::new(inner)))
}

#[derive(Clone, Copy)]
pub(crate) enum Val<'a> {
    Int(i32),
    Bool(bool),
    Null,
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    List(Container<'a>),
    Map(Container<'a>),
}

pub(crate) fn value(data: &[u8]) -> Result<Val<'_>, Code> {
    Ok(match one(data)? {
        Item::Uint(n) => Val::Int(i32::try_from(n).map_err(|_| Code::Malformed)?),
        Item::Neg(n) => Val::Int(i32::try_from(n).map_err(|_| Code::Malformed)?),
        Item::Bool(b) => Val::Bool(b),
        Item::None => Val::Null,
        Item::Bytes(s) => {
            if core::str::from_utf8(s).is_ok() {
                Val::Text(s)
            } else {
                Val::Bytes(s)
            }
        }
        Item::BeginList => Val::List(Container::Wire(data)),
        Item::BeginMap | Item::BeginTagged => Val::Map(Container::Wire(data)),
        _ => return Err(Code::Malformed),
    })
}

pub(crate) fn wire_val_to_cel<'a>(
    iw: &'a IndexedWire<'a>,
    wv: WireVal<'a>,
) -> Result<Val<'a>, Code> {
    Ok(match wv.token().map_err(|_| Code::Malformed)? {
        Token::Uint(n) => Val::Int(i32::try_from(n).map_err(|_| Code::Malformed)?),
        Token::Neg(n) => Val::Int(i32::try_from(n).map_err(|_| Code::Malformed)?),
        Token::Bool(b) => Val::Bool(b),
        Token::None => Val::Null,
        Token::Bytes(s) => {
            if core::str::from_utf8(s).is_ok() {
                Val::Text(s)
            } else {
                Val::Bytes(s)
            }
        }
        Token::BeginList => {
            let off = wv.wire_offset().ok_or(Code::Malformed)?;
            Val::List(Container::IndexedWire(iw, off))
        }
        Token::BeginMap | Token::BeginTagged => {
            let off = wv.wire_offset().ok_or(Code::Malformed)?;
            Val::Map(Container::IndexedWire(iw, off))
        }
        _ => return Err(Code::Malformed),
    })
}

pub(crate) fn flat_val_to_cel<'a>(
    f: &'a Flat<'a>,
    fv: FlatVal<'a>,
) -> Result<Val<'a>, Code> {
    Ok(match fv.kind().map_err(|_| Code::Malformed)? {
        Kind::Uint => {
            let n = fv.as_u64().map_err(|_| Code::Malformed)?;
            Val::Int(i32::try_from(n).map_err(|_| Code::Malformed)?)
        }
        Kind::Neg => {
            let n = fv.as_i64().map_err(|_| Code::Malformed)?;
            Val::Int(i32::try_from(n).map_err(|_| Code::Malformed)?)
        }
        Kind::Bool => Val::Bool(fv.as_bool().map_err(|_| Code::Malformed)?),
        Kind::None => Val::Null,
        Kind::Bytes => {
            let s = fv.as_bytes().map_err(|_| Code::Malformed)?;
            if core::str::from_utf8(s).is_ok() {
                Val::Text(s)
            } else {
                Val::Bytes(s)
            }
        }
        Kind::List => {
            let (bw, wi) = fv.val_pos();
            Val::List(Container::Flat(f, bw as u32, wi as u32))
        }
        Kind::Map | Kind::Tagged => {
            let (bw, wi) = fv.val_pos();
            Val::Map(Container::Flat(f, bw as u32, wi as u32))
        }
        Kind::F32 | Kind::F64 | Kind::Set | Kind::Vec | Kind::ExtRef => return Err(Code::Malformed),
    })
}

pub(crate) fn constant(data: &[u8]) -> Result<Val<'_>, Code> {
    let mut dec = WireDecoder::new(data);
    match dec.next().map_err(|_| Code::Malformed)? {
        Token::BeginMap | Token::BeginTagged => {}
        _ => return Err(Code::Malformed),
    }
    let k = match dec.next().map_err(|_| Code::Malformed)? {
        Token::Uint(k) => k,
        _ => return Err(Code::Malformed),
    };
    if k == 4 {
        return Err(Code::Unsupported);
    }
    let start = dec.position();
    skip_wire_item(&mut dec)?;
    let v = &data[start..dec.position()];
    if !dec.consume_break() || !dec.is_finished() {
        return Err(Code::Malformed);
    }
    let item = one(v)?;
    match (k, item) {
        (1, Item::Uint(_) | Item::Neg(_)) | (2, Item::Uint(_)) => value(v),
        (3, Item::Bool(b)) => Ok(Val::Bool(b)),
        (5, Item::Bytes(s)) => Ok(Val::Text(s)),
        (6, Item::Bytes(s)) => Ok(Val::Bytes(s)),
        (7, Item::None) if v == [op::NONE] => Ok(Val::Null),
        _ => Err(Code::Malformed),
    }
}

pub(crate) fn write_val<'a>(w: &mut Writer<'a>, v: Val<'_>) {
    match v {
        Val::Int(n) => {
            w.int(n.into());
        }
        Val::Bool(b) => {
            w.boolean(b);
        }
        Val::Null => {
            w.null();
        }
        Val::Bytes(s) => {
            w.bytes(s);
        }
        Val::Text(s) => {
            w.text_raw(s);
        }
        Val::List(c) | Val::Map(c) => match c {
            Container::Wire(s) => {
                w.raw(s);
            }
            Container::IndexedWire(iw, off) => {
                if let Ok(s) = iw.val_at(off).and_then(|wv| wv.raw_value_bytes()) {
                    w.raw(s);
                } else {
                    w.raw(&[op::BREAK]);
                }
            }
            Container::Flat(f, bw, wi) => {
                if let Ok(fv) = f.val_at(bw as usize, wi as usize) {
                    w.flat_val(fv);
                } else {
                    w.raw(&[op::BREAK]);
                }
            }
        },
    }
}

pub(crate) fn encoded_len(v: Val<'_>) -> Result<usize, Code> {
    let n = match v {
        Val::Int(_) => 9,
        Val::Bool(_) | Val::Null => 1,
        Val::Bytes(s) | Val::Text(s) => s.len().checked_add(9).ok_or(Code::Size)?,
        Val::List(c) | Val::Map(c) => match c {
            Container::Wire(s) => s.len(),
            Container::IndexedWire(iw, off) => iw
                .val_at(off)
                .and_then(|wv| wv.raw_value_bytes())
                .map_err(|_| Code::Malformed)?
                .len(),
            Container::Flat(f, bw, wi) => {
                let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
                let mut enc = Encoder::new(SizeCounter::new());
                fv.to_wire(&mut enc).map_err(|_| Code::Malformed)?;
                enc.len()
            }
        },
    };
    Ok(n)
}

pub(crate) fn lookup<'a>(c: Container<'a>, key: Val<'_>) -> Result<Val<'a>, Code> {
    match c {
        Container::Wire(data) => {
            let mut dec = WireDecoder::new(data);
            match dec.next().map_err(|_| Code::Malformed)? {
                Token::BeginMap | Token::BeginTagged => {
                    let (items, inner) = container_body(data)?;
                    if items % 2 != 0 {
                        return Err(Code::Malformed);
                    }
                    let mut r = Reader::new(inner);
                    for _ in 0..(items / 2) {
                        let k = take(&mut r)?;
                        let v = take(&mut r)?;
                        // Full-width schema keys are valid data but cannot match a CEL i32.
                        if matches!(one(k)?, Item::Uint(n) if n > i32::MAX as u64)
                            || matches!(one(k)?, Item::Neg(n) if n < i32::MIN as i64)
                        {
                            continue;
                        }
                        if matches!(equal(value(k)?, key), Ok(true)) {
                            return value(v);
                        }
                    }
                    Err(Code::NotFound)
                }
                Token::BeginList => {
                    let Val::Int(i) = key else {
                        return Err(Code::Type);
                    };
                    let i = usize::try_from(i).map_err(|_| Code::NotFound)?;
                    let (n, mut r) = array(data)?;
                    if i >= n {
                        return Err(Code::NotFound);
                    }
                    for _ in 0..i {
                        take(&mut r)?;
                    }
                    value(take(&mut r)?)
                }
                _ => Err(Code::Type),
            }
        }
        Container::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            match wv.token().map_err(|_| Code::Malformed)? {
                Token::BeginList => {
                    let Val::Int(i) = key else {
                        return Err(Code::Type);
                    };
                    if i < 0 {
                        return Err(Code::NotFound);
                    }
                    match wv.get_index(i).map_err(|_| Code::Malformed)? {
                        Some(v) => wire_val_to_cel(iw, v),
                        None => Err(Code::NotFound),
                    }
                }
                Token::BeginTagged => {
                    let Val::Int(i) = key else {
                        return Err(Code::NotFound);
                    };
                    if i < 1 || (i as u64) > fval::MAX_TAG as u64 {
                        return Err(Code::NotFound);
                    }
                    match wv.tag(i as u32).map_err(|_| Code::Malformed)? {
                        Some(v) => wire_val_to_cel(iw, v),
                        None => Err(Code::NotFound),
                    }
                }
                Token::BeginMap => {
                    let found = match key {
                        Val::Int(i) => wv.get_int(i.into()).map_err(|_| Code::Malformed)?,
                        Val::Text(s) | Val::Bytes(s) => {
                            wv.get_bytes(s).map_err(|_| Code::Malformed)?
                        }
                        Val::Bool(b) => wv.get_bool(b).map_err(|_| Code::Malformed)?,
                        Val::Null => {
                            if wv.is_indexed() {
                                None
                            } else {
                                return lookup(
                                    Container::Wire(
                                        wv.raw_value_bytes().map_err(|_| Code::Malformed)?,
                                    ),
                                    key,
                                );
                            }
                        }
                        Val::List(_) | Val::Map(_) => None,
                    };
                    match found {
                        Some(v) => wire_val_to_cel(iw, v),
                        None => Err(Code::NotFound),
                    }
                }
                _ => Err(Code::Type),
            }
        }
        Container::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            match fv.kind().map_err(|_| Code::Malformed)? {
                Kind::List => {
                    let Val::Int(i) = key else {
                        return Err(Code::Type);
                    };
                    let idx = usize::try_from(i).map_err(|_| Code::NotFound)?;
                    let n = fv.len().map_err(|_| Code::Malformed)?;
                    if idx >= n {
                        return Err(Code::NotFound);
                    }
                    flat_val_to_cel(f, fv.at(idx).map_err(|_| Code::Malformed)?)
                }
                Kind::Tagged => {
                    let Val::Int(i) = key else {
                        return Err(Code::NotFound);
                    };
                    if i < 1 || (i as u64) > fval::MAX_TAG as u64 {
                        return Err(Code::NotFound);
                    }
                    match fv.tag(i as u32).map_err(|_| Code::Malformed)? {
                        Some(v) => flat_val_to_cel(f, v),
                        None => Err(Code::NotFound),
                    }
                }
                Kind::Map => {
                    let found = match key {
                        Val::Int(i) => fv.get_int(i.into()).map_err(|_| Code::Malformed)?,
                        Val::Text(s) | Val::Bytes(s) => {
                            fv.get_bytes(s).map_err(|_| Code::Malformed)?
                        }
                        Val::Bool(b) => fv.get_bool(b).map_err(|_| Code::Malformed)?,
                        Val::Null | Val::List(_) | Val::Map(_) => None,
                    };
                    match found {
                        Some(v) => flat_val_to_cel(f, v),
                        None => Err(Code::NotFound),
                    }
                }
                _ => Err(Code::Type),
            }
        }
    }
}

pub(crate) fn lookup_tag(c: Container<'_>, tag: u64) -> Result<Val<'_>, Code> {
    match c {
        Container::Wire(data) => {
            if !matches!(data.first(), Some(&op::MAP | &op::TAGGED)) {
                return Err(Code::Type);
            }
            let (items, inner) = container_body(data)?;
            if items % 2 != 0 {
                return Err(Code::Malformed);
            }
            let mut r = Reader::new(inner);
            for _ in 0..(items / 2) {
                let k = take(&mut r)?;
                let v = take(&mut r)?;
                if matches!(one(k), Ok(Item::Uint(n)) if n == tag) {
                    return value(v);
                }
            }
            Err(Code::NotFound)
        }
        Container::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            match wv.token().map_err(|_| Code::Malformed)? {
                Token::BeginTagged => {
                    if tag == 0 || tag > fval::MAX_TAG as u64 {
                        return Err(Code::NotFound);
                    }
                    match wv.tag(tag as u32).map_err(|_| Code::Malformed)? {
                        Some(v) => wire_val_to_cel(iw, v),
                        None => Err(Code::NotFound),
                    }
                }
                Token::BeginMap => match wv.get_uint(tag).map_err(|_| Code::Malformed)? {
                    Some(v) => wire_val_to_cel(iw, v),
                    None => Err(Code::NotFound),
                },
                _ => Err(Code::Type),
            }
        }
        Container::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            match fv.kind().map_err(|_| Code::Malformed)? {
                Kind::Tagged => {
                    if tag == 0 || tag > fval::MAX_TAG as u64 {
                        return Err(Code::NotFound);
                    }
                    match fv.tag(tag as u32).map_err(|_| Code::Malformed)? {
                        Some(v) => flat_val_to_cel(f, v),
                        None => Err(Code::NotFound),
                    }
                }
                Kind::Map => match fv.get_uint(tag).map_err(|_| Code::Malformed)? {
                    Some(v) => flat_val_to_cel(f, v),
                    None => Err(Code::NotFound),
                },
                _ => Err(Code::Type),
            }
        }
    }
}

#[inline(never)]
pub(crate) fn list_contains(c: Container<'_>, needle: Val<'_>) -> Result<bool, Code> {
    match c {
        Container::Wire(s) => {
            let (n, mut r) = array(s)?;
            let mut found = false;
            for _ in 0..n {
                match equal(needle, value(take(&mut r)?)?) {
                    Ok(true) => found = true,
                    Ok(false) | Err(Code::Type) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(found)
        }
        Container::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            let mut found = false;
            for item in wv.list_iter().map_err(|_| Code::Malformed)? {
                let iv = item.map_err(|_| Code::Malformed)?;
                match equal(needle, wire_val_to_cel(iw, iv)?) {
                    Ok(true) => found = true,
                    Ok(false) | Err(Code::Type) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(found)
        }
        Container::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            let n = fv.len().map_err(|_| Code::Malformed)?;
            let mut found = false;
            for i in 0..n {
                let child = fv.at(i).map_err(|_| Code::Malformed)?;
                match equal(needle, flat_val_to_cel(f, child)?) {
                    Ok(true) => found = true,
                    Ok(false) | Err(Code::Type) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(found)
        }
    }
}

#[derive(Clone, Copy)]
enum ScalarKey<'a> {
    Uint(u64),
    Neg(i64),
    Bool(bool),
    Null,
    Bytes(&'a [u8]),
}

impl ScalarKey<'_> {
    fn eq_scalar(&self, other: &ScalarKey<'_>) -> bool {
        let (a, b): (ScalarKey<'_>, ScalarKey<'_>) = (*self, *other);
        match (a, b) {
            (ScalarKey::Uint(x), ScalarKey::Uint(y)) => x == y,
            (ScalarKey::Neg(x), ScalarKey::Neg(y)) => x == y,
            (ScalarKey::Bool(x), ScalarKey::Bool(y)) => x == y,
            (ScalarKey::Null, ScalarKey::Null) => true,
            (ScalarKey::Bytes(x), ScalarKey::Bytes(y)) => x == y,
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
enum AnyItem<'a> {
    Wire(&'a [u8]),
    IndexedWire(&'a IndexedWire<'a>, usize),
    Flat(&'a Flat<'a>, u32, u32),
}

enum InspectedItem<'a> {
    Scalar(ScalarKey<'a>),
    List(Container<'a>),
    Map(Container<'a>),
}

fn wire_scalar(item: Item<'_>) -> Option<ScalarKey<'_>> {
    match item {
        Item::Uint(u) => Some(ScalarKey::Uint(u)),
        Item::Neg(n) => Some(ScalarKey::Neg(n)),
        Item::Bool(b) => Some(ScalarKey::Bool(b)),
        Item::None => Some(ScalarKey::Null),
        Item::Bytes(b) => Some(ScalarKey::Bytes(b)),
        _ => None,
    }
}

fn flat_scalar(fv: FlatVal<'_>) -> Result<Option<ScalarKey<'_>>, Code> {
    Ok(match fv.kind().map_err(|_| Code::Malformed)? {
        Kind::Uint => Some(ScalarKey::Uint(fv.as_u64().map_err(|_| Code::Malformed)?)),
        Kind::Neg => Some(ScalarKey::Neg(fv.as_i64().map_err(|_| Code::Malformed)?)),
        Kind::Bool => Some(ScalarKey::Bool(fv.as_bool().map_err(|_| Code::Malformed)?)),
        Kind::None => Some(ScalarKey::Null),
        Kind::Bytes => Some(ScalarKey::Bytes(fv.as_bytes().map_err(|_| Code::Malformed)?)),
        _ => None,
    })
}

fn inspect_any<'a>(item: AnyItem<'a>) -> Result<Option<InspectedItem<'a>>, Code> {
    match item {
        AnyItem::Wire(s) => {
            let tok = one(s)?;
            if let Some(sk) = wire_scalar(tok) {
                return Ok(Some(InspectedItem::Scalar(sk)));
            }
            match tok {
                Item::BeginList => Ok(Some(InspectedItem::List(Container::Wire(s)))),
                Item::BeginMap | Item::BeginTagged => Ok(Some(InspectedItem::Map(Container::Wire(s)))),
                _ => Ok(None),
            }
        }
        AnyItem::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            match wv.token().map_err(|_| Code::Malformed)? {
                Token::Uint(u) => Ok(Some(InspectedItem::Scalar(ScalarKey::Uint(u)))),
                Token::Neg(n) => Ok(Some(InspectedItem::Scalar(ScalarKey::Neg(n)))),
                Token::Bool(b) => Ok(Some(InspectedItem::Scalar(ScalarKey::Bool(b)))),
                Token::None => Ok(Some(InspectedItem::Scalar(ScalarKey::Null))),
                Token::Bytes(_) => Ok(Some(InspectedItem::Scalar(ScalarKey::Bytes(
                    wv.as_bytes().map_err(|_| Code::Malformed)?,
                )))),
                Token::BeginList => Ok(Some(InspectedItem::List(Container::IndexedWire(iw, off)))),
                Token::BeginMap | Token::BeginTagged => {
                    Ok(Some(InspectedItem::Map(Container::IndexedWire(iw, off))))
                }
                _ => Ok(None),
            }
        }
        AnyItem::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            match fv.kind().map_err(|_| Code::Malformed)? {
                Kind::Uint | Kind::Neg | Kind::Bool | Kind::None | Kind::Bytes => {
                    Ok(flat_scalar(fv)?.map(InspectedItem::Scalar))
                }
                Kind::List => Ok(Some(InspectedItem::List(Container::Flat(f, bw, wi)))),
                Kind::Map | Kind::Tagged => Ok(Some(InspectedItem::Map(Container::Flat(f, bw, wi)))),
                Kind::F32 | Kind::F64 | Kind::Set | Kind::Vec | Kind::ExtRef => Ok(None),
            }
        }
    }
}

enum ListCursor<'a> {
    Wire(Reader<'a>, usize),
    IndexedWire(&'a IndexedWire<'a>, WireListIter<'a>),
    Flat {
        f: &'a Flat<'a>,
        bw: u32,
        wi: u32,
        idx: usize,
        len: usize,
    },
}

impl<'a> ListCursor<'a> {
    fn new(c: Container<'a>, expected_len: usize) -> Result<Self, Code> {
        match c {
            Container::Wire(s) => {
                let (_, inner) = container_body(s)?;
                Ok(Self::Wire(Reader::new(inner), expected_len))
            }
            Container::IndexedWire(iw, off) => {
                let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
                Ok(Self::IndexedWire(
                    iw,
                    wv.list_iter().map_err(|_| Code::Malformed)?,
                ))
            }
            Container::Flat(f, bw, wi) => Ok(Self::Flat {
                f,
                bw,
                wi,
                idx: 0,
                len: expected_len,
            }),
        }
    }

    fn next_item(&mut self) -> Result<AnyItem<'a>, Code> {
        match self {
            Self::Wire(r, rem) => {
                if *rem == 0 {
                    return Err(Code::Malformed);
                }
                *rem -= 1;
                Ok(AnyItem::Wire(take(r)?))
            }
            Self::IndexedWire(iw, iter) => {
                let wv = iter
                    .next()
                    .ok_or(Code::Malformed)?
                    .map_err(|_| Code::Malformed)?;
                let off = wv.wire_offset().ok_or(Code::Malformed)?;
                Ok(AnyItem::IndexedWire(*iw, off))
            }
            Self::Flat {
                f,
                bw,
                wi,
                idx,
                len,
            } => {
                if *idx >= *len {
                    return Err(Code::Malformed);
                }
                let fv = f.val_at(*bw as usize, *wi as usize).map_err(|_| Code::Malformed)?;
                let child = fv.at(*idx).map_err(|_| Code::Malformed)?;
                *idx += 1;
                let (cbw, cwi) = child.val_pos();
                Ok(AnyItem::Flat(*f, cbw as u32, cwi as u32))
            }
        }
    }
}

enum MapCursor<'a> {
    Wire(Reader<'a>, usize),
    IndexedWire(&'a IndexedWire<'a>, WireEntryIter<'a>),
    Flat {
        f: &'a Flat<'a>,
        bw: u32,
        wi: u32,
        idx: usize,
        len: usize,
    },
}

impl<'a> MapCursor<'a> {
    fn new(c: Container<'a>, expected_len: usize) -> Result<Self, Code> {
        match c {
            Container::Wire(s) => {
                let (_, inner) = container_body(s)?;
                Ok(Self::Wire(Reader::new(inner), expected_len))
            }
            Container::IndexedWire(iw, off) => {
                let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
                Ok(Self::IndexedWire(
                    iw,
                    wv.entry_iter().map_err(|_| Code::Malformed)?,
                ))
            }
            Container::Flat(f, bw, wi) => Ok(Self::Flat {
                f,
                bw,
                wi,
                idx: 0,
                len: expected_len,
            }),
        }
    }

    fn next_entry(&mut self) -> Result<(ScalarKey<'a>, AnyItem<'a>), Code> {
        match self {
            Self::Wire(r, rem) => {
                if *rem == 0 {
                    return Err(Code::Malformed);
                }
                *rem -= 1;
                let k = wire_scalar(one(take(r)?)?).ok_or(Code::Malformed)?;
                let v = take(r)?;
                Ok((k, AnyItem::Wire(v)))
            }
            Self::IndexedWire(iw, iter) => {
                let (kw, vw) = iter
                    .next()
                    .ok_or(Code::Malformed)?
                    .map_err(|_| Code::Malformed)?;
                let k_off = kw.wire_offset().ok_or(Code::Malformed)?;
                let v_off = vw.wire_offset().ok_or(Code::Malformed)?;
                let k = match inspect_any(AnyItem::IndexedWire(*iw, k_off))? {
                    Some(InspectedItem::Scalar(sk)) => sk,
                    _ => return Err(Code::Malformed),
                };
                Ok((k, AnyItem::IndexedWire(*iw, v_off)))
            }
            Self::Flat {
                f,
                bw,
                wi,
                idx,
                len,
            } => {
                if *idx >= *len {
                    return Err(Code::Malformed);
                }
                let fv = f.val_at(*bw as usize, *wi as usize).map_err(|_| Code::Malformed)?;
                let (kf, vf) = fv.pair_at(*idx).map_err(|_| Code::Malformed)?;
                *idx += 1;
                let k = flat_scalar(kf)?.ok_or(Code::Malformed)?;
                let (vbw, vwi) = vf.val_pos();
                Ok((k, AnyItem::Flat(*f, vbw as u32, vwi as u32)))
            }
        }
    }
}

fn map_find_scalar<'a>(c: Container<'a>, key: ScalarKey<'_>) -> Result<Option<AnyItem<'a>>, Code> {
    match c {
        Container::Wire(s) => {
            let (items, inner) = container_body(s)?;
            if items % 2 != 0 {
                return Err(Code::Malformed);
            }
            let mut scan = Reader::new(inner);
            for _ in 0..(items / 2) {
                let k_slice = take(&mut scan)?;
                let v_slice = take(&mut scan)?;
                if let Some(other) = wire_scalar(one(k_slice)?)
                    && key.eq_scalar(&other)
                {
                    return Ok(Some(AnyItem::Wire(v_slice)));
                }
            }
            Ok(None)
        }
        Container::IndexedWire(iw, off) => {
            let wv = iw.val_at(off).map_err(|_| Code::Malformed)?;
            let found = match wv.token().map_err(|_| Code::Malformed)? {
                Token::BeginTagged => match key {
                    ScalarKey::Uint(u) if u >= 1 && u <= fval::MAX_TAG as u64 => {
                        wv.tag(u as u32).map_err(|_| Code::Malformed)?
                    }
                    _ => None,
                },
                Token::BeginMap => match key {
                    ScalarKey::Uint(u) => wv.get_u64(u).map_err(|_| Code::Malformed)?,
                    ScalarKey::Neg(n) => wv.get_i64(n).map_err(|_| Code::Malformed)?,
                    ScalarKey::Bool(b) => wv.get_bool(b).map_err(|_| Code::Malformed)?,
                    ScalarKey::Bytes(bs) => wv.get_bytes(bs).map_err(|_| Code::Malformed)?,
                    ScalarKey::Null => {
                        if wv.is_indexed() {
                            None
                        } else {
                            return map_find_scalar(
                                Container::Wire(wv.raw_value_bytes().map_err(|_| Code::Malformed)?),
                                ScalarKey::Null,
                            );
                        }
                    }
                },
                _ => return Err(Code::Malformed),
            };
            Ok(match found {
                Some(v) => Some(AnyItem::IndexedWire(
                    iw,
                    v.wire_offset().ok_or(Code::Malformed)?,
                )),
                None => None,
            })
        }
        Container::Flat(f, bw, wi) => {
            let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
            let found = match fv.kind().map_err(|_| Code::Malformed)? {
                Kind::Tagged => match key {
                    ScalarKey::Uint(u) if u >= 1 && u <= fval::MAX_TAG as u64 => {
                        fv.tag(u as u32).map_err(|_| Code::Malformed)?
                    }
                    _ => None,
                },
                Kind::Map => match key {
                    ScalarKey::Uint(u) => fv.get_uint(u).map_err(|_| Code::Malformed)?,
                    ScalarKey::Neg(n) => fv.get_int(n).map_err(|_| Code::Malformed)?,
                    ScalarKey::Bool(b) => fv.get_bool(b).map_err(|_| Code::Malformed)?,
                    ScalarKey::Bytes(bs) => fv.get_bytes(bs).map_err(|_| Code::Malformed)?,
                    ScalarKey::Null => None,
                },
                _ => return Err(Code::Malformed),
            };
            Ok(found.map(|v| {
                let (vbw, vwi) = v.val_pos();
                AnyItem::Flat(f, vbw as u32, vwi as u32)
            }))
        }
    }
}

pub(crate) fn equal(a: Val<'_>, b: Val<'_>) -> Result<bool, Code> {
    Ok(match (a, b) {
        (Val::Null, Val::Null) => true,
        (Val::Null, _) | (_, Val::Null) => false,
        (Val::Int(a), Val::Int(b)) => a == b,
        (Val::Bool(a), Val::Bool(b)) => a == b,
        (Val::Text(a) | Val::Bytes(a), Val::Text(b) | Val::Bytes(b)) => a == b,
        (Val::List(a), Val::List(b)) => container_eq(a, b, 0)?,
        (Val::Map(a), Val::Map(b)) => container_eq(a, b, 0)?,
        _ => false,
    })
}

fn container_eq<'a>(a: Container<'a>, b: Container<'a>, depth: u32) -> Result<bool, Code> {
    if let (Container::Wire(sa), Container::Wire(sb)) = (a, b) {
        return val_eq(sa, sb, depth);
    }
    container_eq_heavy(
        match a {
            Container::Wire(s) => AnyItem::Wire(s),
            Container::IndexedWire(iw, off) => AnyItem::IndexedWire(iw, off),
            Container::Flat(f, bw, wi) => AnyItem::Flat(f, bw, wi),
        },
        match b {
            Container::Wire(s) => AnyItem::Wire(s),
            Container::IndexedWire(iw, off) => AnyItem::IndexedWire(iw, off),
            Container::Flat(f, bw, wi) => AnyItem::Flat(f, bw, wi),
        },
        depth,
    )
}

/// Iterative structural equality across mixed `Wire`, `IndexedWire`, and `Flat` containers.
#[inline(never)]
fn container_eq_heavy<'a>(
    a: AnyItem<'a>,
    b: AnyItem<'a>,
    depth: u32,
) -> Result<bool, Code> {
    enum Frame<'a> {
        Pair(AnyItem<'a>, AnyItem<'a>, u32),
        Array(ListCursor<'a>, ListCursor<'a>, usize, u32),
        Map(MapCursor<'a>, Container<'a>, usize, u32),
    }
    fn push<'a>(
        work: &mut [Option<Frame<'a>>],
        len: &mut usize,
        frame: Frame<'a>,
    ) -> Result<(), Code> {
        let slot = work.get_mut(*len).ok_or(Code::Depth)?;
        *slot = Some(frame);
        *len += 1;
        Ok(())
    }
    let mut work = [const { None }; MAX_VALUE_DEPTH as usize + 2];
    let mut len = 0;
    push(&mut work, &mut len, Frame::Pair(a, b, depth))?;
    while len != 0 {
        len -= 1;
        let frame = work[len].take().ok_or(Code::Malformed)?;
        match frame {
            Frame::Pair(a, b, d) => {
                if d > MAX_VALUE_DEPTH {
                    return Err(Code::Depth);
                }
                match (inspect_any(a)?, inspect_any(b)?) {
                    (Some(InspectedItem::List(ca)), Some(InspectedItem::List(cb))) => {
                        let n = list_len(ca)?;
                        let m = list_len(cb)?;
                        if n != m {
                            return Ok(false);
                        }
                        if n != 0 {
                            let la = ListCursor::new(ca, n)?;
                            let lb = ListCursor::new(cb, m)?;
                            push(&mut work, &mut len, Frame::Array(la, lb, n, d))?;
                        }
                    }
                    (Some(InspectedItem::Map(ca)), Some(InspectedItem::Map(cb))) => {
                        let n = map_len(ca)?;
                        let m = map_len(cb)?;
                        if n != m {
                            return Ok(false);
                        }
                        if n != 0 {
                            let ma = MapCursor::new(ca, n)?;
                            push(&mut work, &mut len, Frame::Map(ma, cb, n, d))?;
                        }
                    }
                    (Some(InspectedItem::Scalar(x)), Some(InspectedItem::Scalar(y))) => {
                        if !x.eq_scalar(&y) {
                            return Ok(false);
                        }
                    }
                    _ => return Ok(false),
                }
            }
            Frame::Array(mut a, mut b, n, d) => {
                if n != 0 {
                    let av = a.next_item()?;
                    let bv = b.next_item()?;
                    push(&mut work, &mut len, Frame::Array(a, b, n - 1, d))?;
                    push(&mut work, &mut len, Frame::Pair(av, bv, d + 1))?;
                }
            }
            Frame::Map(mut a, b, n, d) => {
                if n != 0 {
                    let (key, value) = a.next_entry()?;
                    let Some(other) = map_find_scalar(b, key)? else {
                        return Ok(false);
                    };
                    push(&mut work, &mut len, Frame::Map(a, b, n - 1, d))?;
                    push(&mut work, &mut len, Frame::Pair(value, other, d + 1))?;
                }
            }
        }
    }
    Ok(true)
}

/// Compact-stack iterative structural comparison over raw Part 1 slices (`Wire == Wire`).
#[inline(never)]
pub(crate) fn val_eq<'a>(a: &'a [u8], b: &'a [u8], depth: u32) -> Result<bool, Code> {
    enum WireFrame<'a> {
        Pair(&'a [u8], &'a [u8], u32),
        Array(Reader<'a>, Reader<'a>, usize, u32),
        Map(Reader<'a>, Reader<'a>, usize, usize, u32),
    }
    fn push<'a>(
        work: &mut [Option<WireFrame<'a>>],
        len: &mut usize,
        frame: WireFrame<'a>,
    ) -> Result<(), Code> {
        let slot = work.get_mut(*len).ok_or(Code::Depth)?;
        *slot = Some(frame);
        *len += 1;
        Ok(())
    }
    let mut work = [const { None }; MAX_VALUE_DEPTH as usize + 2];
    let mut len = 0;
    push(&mut work, &mut len, WireFrame::Pair(a, b, depth))?;
    while len != 0 {
        len -= 1;
        let frame = work[len].take().ok_or(Code::Malformed)?;
        match frame {
            WireFrame::Pair(a, b, d) => {
                if d > MAX_VALUE_DEPTH {
                    return Err(Code::Depth);
                }
                let x = one(a)?;
                let y = one(b)?;
                match (x, y) {
                    (Item::BeginList, Item::BeginList) => {
                        let (n, ar) = array(a)?;
                        let (m, br) = array(b)?;
                        if n != m {
                            return Ok(false);
                        }
                        push(&mut work, &mut len, WireFrame::Array(ar, br, n, d))?;
                    }
                    (
                        Item::BeginMap | Item::BeginTagged,
                        Item::BeginMap | Item::BeginTagged,
                    ) => {
                        let (na, ia) = container_body(a)?;
                        let (nb, ib) = container_body(b)?;
                        if na % 2 != 0 || nb % 2 != 0 {
                            return Err(Code::Malformed);
                        }
                        let (n, m) = (na / 2, nb / 2);
                        if n != m {
                            return Ok(false);
                        }
                        push(
                            &mut work,
                            &mut len,
                            WireFrame::Map(Reader::new(ia), Reader::new(ib), n, m, d),
                        )?;
                    }
                    _ => {
                        if let (Some(sx), Some(sy)) = (wire_scalar(x), wire_scalar(y)) {
                            if !sx.eq_scalar(&sy) {
                                return Ok(false);
                            }
                        } else {
                            return Ok(false);
                        }
                    }
                }
            }
            WireFrame::Array(mut a, mut b, n, d) => {
                if n != 0 {
                    let av = take(&mut a)?;
                    let bv = take(&mut b)?;
                    push(&mut work, &mut len, WireFrame::Array(a, b, n - 1, d))?;
                    push(&mut work, &mut len, WireFrame::Pair(av, bv, d + 1))?;
                }
            }
            WireFrame::Map(mut a, b, n, m, d) => {
                if n != 0 {
                    let key = wire_scalar(one(take(&mut a)?)?).ok_or(Code::Malformed)?;
                    let value = take(&mut a)?;
                    let mut scan = b;
                    let mut found = None;
                    for _ in 0..m {
                        let other_slice = take(&mut scan)?;
                        let v = take(&mut scan)?;
                        if let Some(other) = wire_scalar(one(other_slice)?)
                            && key.eq_scalar(&other)
                        {
                            found = Some(v);
                            break;
                        }
                    }
                    let Some(other) = found else {
                        return Ok(false);
                    };
                    push(&mut work, &mut len, WireFrame::Map(a, b, n - 1, m, d))?;
                    push(&mut work, &mut len, WireFrame::Pair(value, other, d + 1))?;
                }
            }
        }
    }
    Ok(true)
}

/// Validate one bounded CEL Part 1 value, including unique scalar map keys.
/// `max_depth` limits nested data independently of expression nesting.
pub fn validate_data(data: &[u8], max_depth: u32) -> Result<(), Code> {
    validate_value(
        data,
        MAX_VALUE_DEPTH.saturating_sub(max_depth.min(MAX_VALUE_DEPTH)),
    )
}

pub(crate) fn validate_value(data: &[u8], depth: u32) -> Result<(), Code> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    if depth > MAX_VALUE_DEPTH {
        return Err(Code::Depth);
    }
    // Validate whole wire structure first (rejects embedded EOM, trailing bytes, non-minimal ints).
    {
        let mut check_dec = WireDecoder::new(data);
        skip_wire_item(&mut check_dec)?;
        if !check_dec.is_finished() {
            return Err(Code::Malformed);
        }
    }
    enum Frame<'a> {
        List(Reader<'a>),
        Map {
            r: Reader<'a>,
            expect_val: bool,
        },
    }
    let mut stack: [Option<Frame<'_>>; MAX_VALUE_DEPTH as usize + 1] =
        [const { None }; MAX_VALUE_DEPTH as usize + 1];
    let mut level = depth as usize;
    let mut cur_slice: Option<&[u8]> = Some(data);

    loop {
        let (item_slice, key_position) = if let Some(s) = cur_slice.take() {
            (s, false)
        } else {
            if level == depth as usize {
                break;
            }
            let frame = stack[level].as_mut().ok_or(Code::Malformed)?;
            match frame {
                Frame::List(r) => {
                    if r.rest().is_empty() {
                        stack[level] = None;
                        level -= 1;
                        continue;
                    }
                    (take(r)?, false)
                }
                Frame::Map { r, expect_val } => {
                    if r.rest().is_empty() {
                        if *expect_val {
                            return Err(Code::Malformed);
                        }
                        stack[level] = None;
                        level -= 1;
                        continue;
                    }
                    let is_key = !*expect_val;
                    *expect_val = is_key;
                    (take(r)?, is_key)
                }
            }
        };

        let item = one(item_slice)?;
        match item {
            // Schema tags are u64 map keys, not CEL integer values.
            Item::Uint(n) if !key_position && n > i32::MAX as u64 => {
                return Err(Code::Malformed);
            }
            Item::Neg(n) if !key_position && n < i32::MIN as i64 => {
                return Err(Code::Malformed);
            }
            Item::Uint(_) | Item::Neg(_) | Item::Bool(_) | Item::None | Item::Bytes(_) => {}
            Item::BeginList => {
                let (_, inner) = container_body(item_slice)?;
                if !inner.is_empty() {
                    if level == MAX_VALUE_DEPTH as usize {
                        return Err(Code::Depth);
                    }
                    level += 1;
                    stack[level] = Some(Frame::List(Reader::new(inner)));
                }
            }
            Item::BeginMap | Item::BeginTagged => {
                let (items, inner) = container_body(item_slice)?;
                if items % 2 != 0 {
                    return Err(Code::Malformed);
                }
                let n = items / 2;
                if n > MAX_MAP_ENTRIES {
                    return Err(Code::Size);
                }
                let entries = Reader::new(inner);
                let mut scan = entries;
                for i in 0..n {
                    let key = take(&mut scan)?;
                    match one(key)? {
                        Item::Uint(_)
                        | Item::Neg(_)
                        | Item::Bool(_)
                        | Item::None
                        | Item::Bytes(_) => {}
                        _ => return Err(Code::Malformed),
                    }
                    take(&mut scan)?;
                    let mut prior = entries;
                    for _ in 0..i {
                        let other = take(&mut prior)?;
                        take(&mut prior)?;
                        if val_eq(key, other, 0)? {
                            return Err(Code::Malformed);
                        }
                    }
                }
                if n != 0 {
                    if level == MAX_VALUE_DEPTH as usize {
                        return Err(Code::Depth);
                    }
                    level += 1;
                    stack[level] = Some(Frame::Map {
                        r: Reader::new(inner),
                        expect_val: false,
                    });
                }
            }
            // Reject F32, F64, Set, Vec, ChunkedBytes, Break, Eom in CEL data values.
            _ => return Err(Code::Malformed),
        }
    }
    Ok(())
}

/// Validate a bounded [`IndexedWire`] Part 1 buffer for CEL evaluation, authenticating any
/// attached hash Index Block via [`IndexedWire::validate_all`] and skipping quadratic duplicate
/// scans on already-indexed containers.
pub fn validate_indexed_wire_data(vars: &IndexedWire<'_>, max_depth: u32) -> Result<(), Code> {
    validate_indexed_wire_value(
        vars,
        MAX_VALUE_DEPTH.saturating_sub(max_depth.min(MAX_VALUE_DEPTH)),
    )
}

pub(crate) fn validate_indexed_wire_value(vars: &IndexedWire<'_>, depth: u32) -> Result<(), Code> {
    if vars.wire().len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    if depth > MAX_VALUE_DEPTH {
        return Err(Code::Depth);
    }
    if vars.wire().last() == Some(&op::EOM) {
        return Err(Code::Malformed);
    }
    vars.validate_all().map_err(|e| {
        if e == fval::Error::DepthLimit {
            Code::Depth
        } else {
            Code::Malformed
        }
    })?;

    enum Frame<'a> {
        List(WireListIter<'a>),
        Map(WireEntryIter<'a>),
    }

    let mut stack: [Option<Frame<'_>>; MAX_VALUE_DEPTH as usize + 1] =
        [const { None }; MAX_VALUE_DEPTH as usize + 1];
    let mut level = depth as usize;
    let mut cur: Option<WireVal<'_>> = Some(vars.root().map_err(|_| Code::Malformed)?);

    loop {
        let wv = if let Some(v) = cur.take() {
            v
        } else {
            if level == depth as usize {
                break;
            }
            match stack[level].as_mut().ok_or(Code::Malformed)? {
                Frame::List(iter) => match iter.next() {
                    Some(res) => res.map_err(|_| Code::Malformed)?,
                    None => {
                        stack[level] = None;
                        level -= 1;
                        continue;
                    }
                },
                Frame::Map(iter) => match iter.next() {
                    Some(res) => {
                        let (_k, v) = res.map_err(|_| Code::Malformed)?;
                        v
                    }
                    None => {
                        stack[level] = None;
                        level -= 1;
                        continue;
                    }
                },
            }
        };

        match wv.token().map_err(|_| Code::Malformed)? {
            Token::Uint(n) if n > i32::MAX as u64 => return Err(Code::Malformed),
            Token::Neg(n) if n < i32::MIN as i64 => return Err(Code::Malformed),
            Token::Uint(_) | Token::Neg(_) | Token::Bool(_) | Token::None | Token::Bytes(_) => {}
            Token::BeginList => {
                let n = wv.len().map_err(|_| Code::Malformed)?;
                if n != 0 {
                    if level == MAX_VALUE_DEPTH as usize {
                        return Err(Code::Depth);
                    }
                    level += 1;
                    stack[level] = Some(Frame::List(wv.list_iter().map_err(|_| Code::Malformed)?));
                }
            }
            Token::BeginMap | Token::BeginTagged => {
                let n = wv.len().map_err(|_| Code::Malformed)?;
                if n > MAX_MAP_ENTRIES {
                    return Err(Code::Size);
                }
                // `validate_all` already guaranteed uniqueness & key validity on indexed containers.
                if !wv.is_indexed() && n > 1 {
                    let mut scan = wv.entry_iter().map_err(|_| Code::Malformed)?;
                    for i in 0..n {
                        let (k, _) = scan
                            .next()
                            .ok_or(Code::Malformed)?
                            .map_err(|_| Code::Malformed)?;
                        let k_off = k.wire_offset().ok_or(Code::Malformed)?;
                        let ks = match inspect_any(AnyItem::IndexedWire(vars, k_off))? {
                            Some(InspectedItem::Scalar(sk)) => sk,
                            _ => return Err(Code::Malformed),
                        };
                        let mut prior = wv.entry_iter().map_err(|_| Code::Malformed)?;
                        for _ in 0..i {
                            let (ok, _) = prior
                                .next()
                                .ok_or(Code::Malformed)?
                                .map_err(|_| Code::Malformed)?;
                            let ok_off = ok.wire_offset().ok_or(Code::Malformed)?;
                            let os = match inspect_any(AnyItem::IndexedWire(vars, ok_off))? {
                                Some(InspectedItem::Scalar(sk)) => sk,
                                _ => return Err(Code::Malformed),
                            };
                            if ks.eq_scalar(&os) {
                                return Err(Code::Malformed);
                            }
                        }
                    }
                }
                if n != 0 {
                    if level == MAX_VALUE_DEPTH as usize {
                        return Err(Code::Depth);
                    }
                    level += 1;
                    stack[level] = Some(Frame::Map(wv.entry_iter().map_err(|_| Code::Malformed)?));
                }
            }
            _ => return Err(Code::Malformed),
        }
    }
    Ok(())
}

/// Validate a bounded Part 2 (`Flat`) buffer for CEL evaluation, authenticating buffer and
/// attached index integrity via [`Flat::validate_all`] and skipping quadratic duplicate checks
/// on sorted (`ROOT_FLAG_SORTED`) or hash-indexed (`ROOT_FLAG_INDEXED`) containers.
pub fn validate_flat_data(vars: &Flat<'_>, max_depth: u32) -> Result<(), Code> {
    validate_flat_value(
        vars,
        MAX_VALUE_DEPTH.saturating_sub(max_depth.min(MAX_VALUE_DEPTH)),
    )
}

pub(crate) fn validate_flat_value(vars: &Flat<'_>, depth: u32) -> Result<(), Code> {
    if vars.data_bytes().len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    if depth > MAX_VALUE_DEPTH {
        return Err(Code::Depth);
    }
    vars.validate_all().map_err(|e| {
        if e == fval::Error::DepthLimit {
            Code::Depth
        } else {
            Code::Malformed
        }
    })?;

    enum Frame<'a> {
        List { fv: FlatVal<'a>, idx: usize, len: usize },
        Map { fv: FlatVal<'a>, idx: usize, len: usize },
    }

    let mut stack: [Option<Frame<'_>>; MAX_VALUE_DEPTH as usize + 1] =
        [const { None }; MAX_VALUE_DEPTH as usize + 1];
    let mut level = depth as usize;
    let mut cur: Option<FlatVal<'_>> = Some(vars.root());

    loop {
        let fv = if let Some(v) = cur.take() {
            v
        } else {
            if level == depth as usize {
                break;
            }
            match stack[level].as_mut().ok_or(Code::Malformed)? {
                Frame::List { fv, idx, len } => {
                    if *idx >= *len {
                        stack[level] = None;
                        level -= 1;
                        continue;
                    }
                    let child = fv.at(*idx).map_err(|_| Code::Malformed)?;
                    *idx += 1;
                    child
                }
                Frame::Map { fv, idx, len } => {
                    if *idx >= *len {
                        stack[level] = None;
                        level -= 1;
                        continue;
                    }
                    let (_k, v) = fv.pair_at(*idx).map_err(|_| Code::Malformed)?;
                    *idx += 1;
                    v
                }
            }
        };

        match fv.kind().map_err(|_| Code::Malformed)? {
            Kind::Uint => {
                let n = fv.as_u64().map_err(|_| Code::Malformed)?;
                if n > i32::MAX as u64 {
                    return Err(Code::Malformed);
                }
            }
            Kind::Neg => {
                let n = fv.as_i64().map_err(|_| Code::Malformed)?;
                if n < i32::MIN as i64 {
                    return Err(Code::Malformed);
                }
            }
            Kind::Bool | Kind::None | Kind::Bytes => {}
            Kind::List => {
                let n = fv.len().map_err(|_| Code::Malformed)?;
                if n != 0 {
                    if level == MAX_VALUE_DEPTH as usize {
                        return Err(Code::Depth);
                    }
                    level += 1;
                    stack[level] = Some(Frame::List { fv, idx: 0, len: n });
                }
            }
            Kind::Map | Kind::Tagged => {
                let n = fv.len().map_err(|_| Code::Malformed)?;
                if n > MAX_MAP_ENTRIES {
                    return Err(Code::Size);
                }
                let unique_guaranteed = vars.is_sorted() || fv.is_indexed();
                for i in 0..n {
                    let (kf, _) = fv.pair_at(i).map_err(|_| Code::Malformed)?;
                    let ks = flat_scalar(kf)?.ok_or(Code::Malformed)?;
                    if !unique_guaranteed {
                        for j in 0..i {
                            let (ok, _) = fv.pair_at(j).map_err(|_| Code::Malformed)?;
                            let os = flat_scalar(ok)?.ok_or(Code::Malformed)?;
                            if ks.eq_scalar(&os) {
                                return Err(Code::Malformed);
                            }
                        }
                    }
                }
                if n != 0 {
                    if level == MAX_VALUE_DEPTH as usize {
                        return Err(Code::Depth);
                    }
                    level += 1;
                    stack[level] = Some(Frame::Map { fv, idx: 0, len: n });
                }
            }
            Kind::F32 | Kind::F64 | Kind::Set | Kind::Vec | Kind::ExtRef => {
                return Err(Code::Malformed);
            }
        }
    }
    Ok(())
}

pub(crate) fn static_int(ast: &[u8]) -> Result<(), Code> {
    let (kind, p) = node(ast).map_err(|_| Code::Malformed)?;
    if kind != 1 {
        return Err(Code::Malformed);
    }
    match constant(p) {
        Ok(Val::Int(_)) => Ok(()),
        _ => Err(Code::Malformed),
    }
}
