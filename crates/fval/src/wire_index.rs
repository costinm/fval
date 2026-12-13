//! Detached O(1) Murmur3-32 hash index for unaligned Part 1 (`fval2`) wire buffers.
//!
//! Because `fval2` streams are variable-length and unaligned, this module stores the hash
//! index in a **separate 4-byte-aligned Index Block** (`WIRE_INDEX_FOOTER = 0xDE40_0000`) while
//! keeping the wire byte slice completely untouched and read-only.
//!
//! Hash bucket format (`2 B/bucket`, 2 buckets per 32-bit word):
//! - [`wire_index_kind::WIRE_HASH_U16`] (`index_kind = 0`): unsigned 16-bit relative byte offsets
//!   (`entry_off - container_off`, `1..=65535`; `0` = EMPTY), with a 1-byte canonical first-byte
//!   header pre-filter before key decoding. Containers whose last entry starts `> 65535 B` past
//!   `container_off` are skipped during index construction and transparently fall back to linear scans.

use crate::error::{Error, Result};
use crate::flat::{ckind, domain_seed, hash_algo, murmur3_32, ROOT_FLAG_INDEXED};
use crate::path::PathStep;
use crate::wire::{op, Decoder, Token};
use crate::{DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, MAX_TAG};

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Detached `fval2` wire Index Block trailer word (`0xDE00_0000 | ROOT_FLAG_INDEXED`).
///
/// Distinct from Part 2 (`fval4`) trailers (`0xDF...`) so cross-format attachment fails immediately.
pub const WIRE_INDEX_FOOTER: u32 = 0xDE00_0000 | ROOT_FLAG_INDEXED;

/// Wire hash index encoding kinds stored in each container directory entry.
pub mod wire_index_kind {
    /// Compact `2 B/bucket` table: `0` = EMPTY, `1..=65535` = relative byte offset from container start.
    pub const WIRE_HASH_U16: u32 = 0;
}

/// Configuration for building a detached `fval2` wire hash index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireIndexOptions {
    /// Minimum entries in a `SET`/`MAP`/`TAGGED` container to generate a hash table (default `4`).
    pub min_entries: usize,
    /// Whether to index `TAGGED` (`0xF4`) containers in addition to `SET`/`MAP` (default `true`).
    pub index_tagged: bool,
    /// Base seed for per-container Murmur3-32 hashing (default `0x9E37_79B9`).
    pub base_seed: u32,
}

impl Default for WireIndexOptions {
    fn default() -> Self {
        Self {
            min_entries: 4,
            index_tagged: true,
            base_seed: 0x9E37_79B9,
        }
    }
}

const TRAILER_WORDS: usize = 4;
const ENTRY_WORDS: usize = 5;
const MAX_REL_OFF_U16: usize = u16::MAX as usize;
const DEFAULT_SEED_MIX: u32 = 0x9E37_79B9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LookupKey<'a> {
    Neg(i64),
    Uint(u64),
    Bytes(&'a [u8]),
    Bool(bool),
}

#[derive(Clone, Copy, Debug)]
struct WireDirEntry {
    container_off: usize,
    table_word_off: usize,
    seed: u32,
    count: usize,
    ckind: u32,
    index_kind: u32,
    bucket_pow2: u32,
}

impl WireDirEntry {
    #[inline]
    fn bucket_count(&self) -> usize {
        1usize << self.bucket_pow2
    }

    #[inline]
    fn table_words(&self) -> usize {
        table_words_for(self.index_kind, self.bucket_count())
    }

    #[inline]
    fn encode_meta(ckind_v: u32, index_kind_v: u32, algo_v: u32, pow2_v: u32) -> u32 {
        (ckind_v << 30) | (index_kind_v << 26) | (algo_v << 22) | (pow2_v << 17)
    }

    fn write_to(&self, out: &mut [u8], word_off: usize) -> Result<()> {
        write_word(out, word_off, u32::try_from(self.container_off).map_err(|_| Error::Bounds)?)?;
        write_word(out, word_off + 1, u32::try_from(self.table_word_off).map_err(|_| Error::Bounds)?)?;
        write_word(out, word_off + 2, self.seed)?;
        write_word(out, word_off + 3, u32::try_from(self.count).map_err(|_| Error::Bounds)?)?;
        write_word(
            out,
            word_off + 4,
            Self::encode_meta(self.ckind, self.index_kind, hash_algo::MURMUR3_32, self.bucket_pow2),
        )
    }

    fn read_from(index: &[u8], word_off: usize) -> Result<Self> {
        let container_off = read_word(index, word_off)? as usize;
        let table_word_off = read_word(index, word_off + 1)? as usize;
        let seed = read_word(index, word_off + 2)?;
        let count = read_word(index, word_off + 3)? as usize;
        let meta = read_word(index, word_off + 4)?;

        let ckind_v = meta >> 30;
        let index_kind_v = (meta >> 26) & 0xF;
        let algo_v = (meta >> 22) & 0xF;
        let pow2_v = (meta >> 17) & 0x1F;
        let reserved = meta & 0x0001_FFFF;

        if reserved != 0 || algo_v != hash_algo::MURMUR3_32 {
            return Err(Error::Unsupported);
        }
        if !matches!(ckind_v, ckind::SET | ckind::MAP | ckind::TAGGED) {
            return Err(Error::Invalid);
        }
        if index_kind_v != wire_index_kind::WIRE_HASH_U16 {
            return Err(Error::Unsupported);
        }
        if pow2_v == 0 || pow2_v > 17 {
            return Err(Error::Invalid);
        }
        let b = 1usize << pow2_v;
        if count == 0 || (count as u64) * 4 > (b as u64) * 3 {
            return Err(Error::Invalid);
        }
        if count > MAX_REL_OFF_U16 {
            return Err(Error::Bounds);
        }

        Ok(Self {
            container_off,
            table_word_off,
            seed,
            count,
            ckind: ckind_v,
            index_kind: index_kind_v,
            bucket_pow2: pow2_v,
        })
    }
}

#[inline]
fn read_word(buf: &[u8], word_idx: usize) -> Result<u32> {
    let off = word_idx.checked_mul(4).ok_or(Error::Bounds)?;
    let end = off.checked_add(4).ok_or(Error::Bounds)?;
    let s = buf.get(off..end).ok_or(Error::Bounds)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn write_word(buf: &mut [u8], word_idx: usize, val: u32) -> Result<()> {
    let off = word_idx.checked_mul(4).ok_or(Error::Bounds)?;
    let end = off.checked_add(4).ok_or(Error::Bounds)?;
    let s = buf.get_mut(off..end).ok_or(Error::Bounds)?;
    s.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

#[inline]
const fn table_words_for(index_kind: u32, bucket_count: usize) -> usize {
    match index_kind {
        wire_index_kind::WIRE_HASH_U16 => bucket_count / 2,
        _ => 0,
    }
}

#[inline]
fn bucket_pow2_for(count: usize) -> Result<u32> {
    let mut pow2 = 1u32;
    let count64 = count as u64;
    loop {
        let b = 1u64 << pow2;
        if count64.saturating_mul(4) <= b.saturating_mul(3) {
            return Ok(pow2);
        }
        pow2 += 1;
        if pow2 > 17 {
            return Err(Error::Bounds);
        }
    }
}

#[inline]
fn lookup_key_from_i64<'a>(k: i64) -> LookupKey<'a> {
    if k < 0 {
        LookupKey::Neg(k)
    } else {
        LookupKey::Uint(k as u64)
    }
}

#[inline]
fn hash_lookup_key(k: LookupKey<'_>, seed: u32) -> u32 {
    match k {
        LookupKey::Neg(n) => murmur3_32(&n.to_le_bytes(), domain_seed(seed, 1)),
        LookupKey::Uint(u) => murmur3_32(&u.to_le_bytes(), domain_seed(seed, 2)),
        LookupKey::Bytes(b) => murmur3_32(b, domain_seed(seed, 3)),
        LookupKey::Bool(b) => murmur3_32(&[b as u8], domain_seed(seed, 4)),
    }
}

#[inline]
const fn expected_first_byte(k: &LookupKey<'_>) -> u8 {
    match *k {
        LookupKey::Neg(n) => {
            let arg = (-1i64).wrapping_sub(n) as u64;
            if arg < 16 {
                0xD0 | (arg as u8)
            } else if arg <= u8::MAX as u64 {
                op::NEG_1
            } else if arg <= u16::MAX as u64 {
                op::NEG_2
            } else if arg <= u32::MAX as u64 {
                op::NEG_4
            } else {
                op::NEG_8
            }
        }
        LookupKey::Uint(v) => {
            if v < 128 {
                v as u8
            } else if v <= u8::MAX as u64 {
                op::UINT_1
            } else if v <= u16::MAX as u64 {
                op::UINT_2
            } else if v <= u32::MAX as u64 {
                op::UINT_4
            } else {
                op::UINT_8
            }
        }
        LookupKey::Bytes(b) => {
            let len = b.len();
            if len < 80 {
                0x80 | (len as u8)
            } else if len <= u8::MAX as usize {
                op::BYTES_1
            } else if len <= u16::MAX as usize {
                op::BYTES_2
            } else {
                op::BYTES_4
            }
        }
        LookupKey::Bool(b) => {
            if b {
                op::TRUE
            } else {
                op::FALSE
            }
        }
    }
}

#[inline]
fn decode_wire_key<'a>(d: &mut Decoder<'a>) -> Result<LookupKey<'a>> {
    match d.next()? {
        Token::Uint(v) => Ok(LookupKey::Uint(v)),
        Token::Neg(v) => Ok(LookupKey::Neg(v)),
        Token::Bytes(b) => Ok(LookupKey::Bytes(b)),
        Token::Bool(b) => Ok(LookupKey::Bool(b)),
        Token::BeginChunkedBytes
        | Token::None
        | Token::F32(_)
        | Token::F64(_)
        | Token::Vec { .. }
        | Token::BeginList
        | Token::BeginSet
        | Token::BeginMap
        | Token::BeginTagged
        | Token::Break
        | Token::Eom => Err(Error::InvalidKey),
    }
}

#[inline]
fn decode_wire_tag(d: &mut Decoder<'_>) -> Result<u32> {
    match d.next()? {
        Token::Uint(v) if v >= 1 && v <= MAX_TAG as u64 => Ok(v as u32),
        Token::Uint(_) => Err(Error::TagOrder),
        Token::Break | Token::Eom => Err(Error::Invalid),
        _ => Err(Error::TagOrder),
    }
}

/// Check if `wire[entry_off..]` holds exact key `target`. Returns `Ok(Some(value_off))` on match.
#[inline]
fn match_wire_key_at(wire: &[u8], entry_off: usize, target: &LookupKey<'_>, exp_first: u8) -> Result<Option<usize>> {
    let b = *wire.get(entry_off).ok_or(Error::Bounds)?;
    if b != exp_first {
        return Ok(None);
    }
    match *target {
        LookupKey::Uint(v) if v < 128 => Ok(Some(entry_off + 1)),
        LookupKey::Neg(n) if n >= -16 => Ok(Some(entry_off + 1)),
        LookupKey::Bool(_) => Ok(Some(entry_off + 1)),
        LookupKey::Bytes(bytes) if bytes.len() < 80 => {
            let start = entry_off + 1;
            let end = start.checked_add(bytes.len()).ok_or(Error::Bounds)?;
            let slice = wire.get(start..end).ok_or(Error::Bounds)?;
            if slice == bytes {
                Ok(Some(end))
            } else {
                Ok(None)
            }
        }
        _ => {
            let mut d = Decoder::new(wire);
            d.set_position(entry_off);
            let got = decode_wire_key(&mut d)?;
            let matched = match (got, *target) {
                (LookupKey::Uint(a), LookupKey::Uint(b)) => a == b,
                (LookupKey::Neg(a), LookupKey::Neg(b)) => a == b,
                (LookupKey::Bytes(a), LookupKey::Bytes(b)) => a == b,
                (LookupKey::Bool(a), LookupKey::Bool(b)) => a == b,
                _ => false,
            };
            if matched {
                Ok(Some(d.position()))
            } else {
                Ok(None)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum WalkKind {
    List,
    Set,
    Map { expect_key: bool },
    Tagged { expect_tag: bool },
}

#[derive(Clone, Copy)]
struct WalkFrame {
    container_off: usize,
    ckind: u32,
    kind: WalkKind,
    count: usize,
    last_entry_off: usize,
    dir_idx: Option<usize>,
}

const EMPTY_FRAME: WalkFrame = WalkFrame {
    container_off: 0,
    ckind: ckind::LIST,
    kind: WalkKind::List,
    count: 0,
    last_entry_off: 0,
    dir_idx: None,
};

#[inline]
fn token_to_frame(tok: Token<'_>, container_off: usize) -> Option<WalkFrame> {
    match tok {
        Token::BeginList => Some(WalkFrame {
            container_off,
            ckind: ckind::LIST,
            kind: WalkKind::List,
            count: 0,
            last_entry_off: container_off,
            dir_idx: None,
        }),
        Token::BeginSet => Some(WalkFrame {
            container_off,
            ckind: ckind::SET,
            kind: WalkKind::Set,
            count: 0,
            last_entry_off: container_off,
            dir_idx: None,
        }),
        Token::BeginMap => Some(WalkFrame {
            container_off,
            ckind: ckind::MAP,
            kind: WalkKind::Map { expect_key: true },
            count: 0,
            last_entry_off: container_off,
            dir_idx: None,
        }),
        Token::BeginTagged => Some(WalkFrame {
            container_off,
            ckind: ckind::TAGGED,
            kind: WalkKind::Tagged { expect_tag: true },
            count: 0,
            last_entry_off: container_off,
            dir_idx: None,
        }),
        _ => None,
    }
}

#[inline]
fn consume_chunked_bytes(d: &mut Decoder<'_>, items: &mut usize) -> Result<()> {
    while d.next_chunk()?.is_some() {
        *items = items.saturating_add(1);
        if *items > DEFAULT_MAX_ITEMS {
            return Err(Error::ItemLimit);
        }
    }
    Ok(())
}

#[inline]
fn container_seed(base_seed: u32, container_off: usize) -> u32 {
    base_seed ^ (container_off as u32).wrapping_mul(DEFAULT_SEED_MIX)
}

#[inline]
fn read_bucket_u16(index: &[u8], table_word_off: usize, slot: usize) -> Result<u16> {
    let w = read_word(index, table_word_off + (slot >> 1))?;
    Ok(((w >> ((slot & 1) * 16)) & 0xFFFF) as u16)
}

#[inline]
fn write_bucket_u16(out: &mut [u8], table_word_off: usize, slot: usize, val: u16) -> Result<()> {
    let word_idx = table_word_off + (slot >> 1);
    let shift = (slot & 1) * 16;
    let mut w = read_word(out, word_idx)?;
    w = (w & !(0xFFFFu32 << shift)) | ((val as u32) << shift);
    write_word(out, word_idx, w)
}

const MAX_WIRE_PROBE: usize = 256;
const MAX_WIRE_SEED_ATTEMPTS: u32 = 8;

fn insert_bucket_entry(
    wire: &[u8],
    out: &mut [u8],
    entry: &WireDirEntry,
    key: &LookupKey<'_>,
    entry_off: usize,
) -> Result<bool> {
    let rel = entry_off.checked_sub(entry.container_off).ok_or(Error::Bounds)?;
    if rel == 0 {
        return Err(Error::Bounds);
    }
    let h = hash_lookup_key(*key, entry.seed);
    let mask = entry.bucket_count() - 1;
    let exp_first = expected_first_byte(key);
    let start = (h as usize) & mask;

    if entry.index_kind != wire_index_kind::WIRE_HASH_U16 {
        return Err(Error::Unsupported);
    }
    let rel_u16 = u16::try_from(rel).map_err(|_| Error::Bounds)?;
    let probe_limit = mask.min(MAX_WIRE_PROBE);
    for step in 0..=probe_limit {
        let slot = (start + step) & mask;
        let cur = read_bucket_u16(out, entry.table_word_off, slot)?;
        if cur == 0 {
            write_bucket_u16(out, entry.table_word_off, slot, rel_u16)?;
            return Ok(true);
        }
        let existing_off = entry.container_off + cur as usize;
        if match_wire_key_at(wire, existing_off, key, exp_first)?.is_some() {
            return Err(Error::DuplicateKey);
        }
    }
    if probe_limit < mask {
        Ok(false)
    } else {
        Err(Error::BufFull)
    }
}

/// Build a detached 4-byte-aligned hash Index Block for `wire` into caller-supplied `out`
/// with **zero heap allocations** (`#![no_std]`).
///
/// Returns the exact number of bytes written to `out` (always `>= 16` and a multiple of `4`).
/// Even if no containers meet `opts.min_entries`, writes a valid 16-byte `K = 0` header/trailer
/// Index Block so callers can uniformly wrap `(wire, &out[..len])` in [`IndexedWire::from_bytes`].
pub fn build_index_into_slice(wire: &[u8], out: &mut [u8], opts: WireIndexOptions) -> Result<usize> {
    if wire.is_empty() {
        return Err(Error::NeedMore);
    }
    let cap_words = out.len() / 4;
    if cap_words < TRAILER_WORDS {
        return Err(Error::BufFull);
    }

    let min_entries = opts.min_entries.max(1);
    let mut stack = [EMPTY_FRAME; DEFAULT_MAX_DEPTH];
    let mut items = 0usize;
    let mut d = Decoder::new(wire);

    let root_off = 0usize;
    let root_tok = d.next()?;
    items += 1;
    let mut depth = if let Some(root_frame) = token_to_frame(root_tok, root_off) {
        stack[0] = root_frame;
        1
    } else {
        match root_tok {
            Token::BeginChunkedBytes => consume_chunked_bytes(&mut d, &mut items)?,
            Token::Break | Token::Eom => return Err(Error::Invalid),
            Token::Uint(_)
            | Token::Neg(_)
            | Token::F32(_)
            | Token::F64(_)
            | Token::Bytes(_)
            | Token::None
            | Token::Bool(_)
            | Token::Vec { .. } => {}
            _ => unreachable!(),
        }
        if !d.is_finished() {
            return Err(Error::Invalid);
        }
        // Scalar root: 0 indexed containers -> 4-word trailer only.
        write_word(out, 0, u32::try_from(wire.len()).map_err(|_| Error::Bounds)?)?;
        write_word(out, 1, 0)?;
        write_word(out, 2, TRAILER_WORDS as u32)?;
        write_word(out, 3, WIRE_INDEX_FOOTER)?;
        return Ok(TRAILER_WORDS * 4);
    };

    // Pass 1: validate entire wire stream iteratively and record qualifying containers
    // at the top of `out` growing downward from `cap_words`.
    let mut dir_count = 0usize;
    let mut total_table_words = 0usize;

    let mut record_container = |frame: &WalkFrame| -> Result<()> {
        if frame.ckind == ckind::LIST {
            return Ok(());
        }
        if frame.ckind == ckind::TAGGED && !opts.index_tagged {
            return Ok(());
        }
        if frame.count < min_entries {
            return Ok(());
        }
        let max_rel = frame.last_entry_off.checked_sub(frame.container_off).ok_or(Error::Bounds)?;
        if max_rel > MAX_REL_OFF_U16 || frame.count > MAX_REL_OFF_U16 {
            // Skip containers whose entry offsets exceed 16 bits; lookups transparently fall back to linear scan.
            return Ok(());
        }
        let index_kind = wire_index_kind::WIRE_HASH_U16;
        let pow2 = bucket_pow2_for(frame.count)?;
        let b = 1usize << pow2;
        let t_words = table_words_for(index_kind, b);
        let new_table_words = total_table_words.checked_add(t_words).ok_or(Error::Bounds)?;
        let new_dir_count = dir_count + 1;
        let needed_words = new_table_words
            .checked_add(new_dir_count * ENTRY_WORDS + TRAILER_WORDS)
            .ok_or(Error::Bounds)?;
        if needed_words > cap_words {
            return Err(Error::BufFull);
        }

        let tmp_word_off = cap_words - new_dir_count * ENTRY_WORDS;
        let dir_entry = WireDirEntry {
            container_off: frame.container_off,
            table_word_off: 0,
            seed: container_seed(opts.base_seed, frame.container_off),
            count: frame.count,
            ckind: frame.ckind,
            index_kind,
            bucket_pow2: pow2,
        };
        dir_entry.write_to(out, tmp_word_off)?;
        total_table_words = new_table_words;
        dir_count = new_dir_count;
        Ok(())
    };

    while depth > 0 {
        let peek = d.peek_byte().ok_or(Error::NeedMore)?;
        if peek == op::BREAK {
            let top = stack[depth - 1];
            match top.kind {
                WalkKind::Map { expect_key: false } | WalkKind::Tagged { expect_tag: false } => {
                    return Err(Error::Invalid);
                }
                _ => {}
            }
            d.take(1)?;
            depth -= 1;
            record_container(&top)?;
            continue;
        }
        if peek == op::EOM {
            if d.position() + 1 != wire.len() {
                return Err(Error::Invalid);
            }
            for i in 0..depth {
                match stack[i].kind {
                    WalkKind::Map { expect_key: false } | WalkKind::Tagged { expect_tag: false } => {
                        return Err(Error::Invalid);
                    }
                    _ => {}
                }
            }
            d.take(1)?;
            while depth > 0 {
                depth -= 1;
                record_container(&stack[depth])?;
            }
            break;
        }

        let entry_off = d.position();
        items += 1;
        if items > DEFAULT_MAX_ITEMS {
            return Err(Error::ItemLimit);
        }

        let top_idx = depth - 1;
        match stack[top_idx].kind {
            WalkKind::Set => {
                let _ = decode_wire_key(&mut d)?;
                stack[top_idx].count += 1;
                stack[top_idx].last_entry_off = entry_off;
            }
            WalkKind::Map { expect_key: true } => {
                let _ = decode_wire_key(&mut d)?;
                stack[top_idx].count += 1;
                stack[top_idx].last_entry_off = entry_off;
                stack[top_idx].kind = WalkKind::Map { expect_key: false };
            }
            WalkKind::Tagged { expect_tag: true } => {
                let _ = decode_wire_tag(&mut d)?;
                stack[top_idx].count += 1;
                stack[top_idx].last_entry_off = entry_off;
                stack[top_idx].kind = WalkKind::Tagged { expect_tag: false };
            }
            WalkKind::List
            | WalkKind::Map { expect_key: false }
            | WalkKind::Tagged { expect_tag: false } => {
                if let WalkKind::Map { expect_key: false } = stack[top_idx].kind {
                    stack[top_idx].kind = WalkKind::Map { expect_key: true };
                } else if let WalkKind::Tagged { expect_tag: false } = stack[top_idx].kind {
                    stack[top_idx].kind = WalkKind::Tagged { expect_tag: true };
                }
                let tok = d.next()?;
                if let Some(child) = token_to_frame(tok, entry_off) {
                    if depth >= DEFAULT_MAX_DEPTH {
                        return Err(Error::DepthLimit);
                    }
                    stack[depth] = child;
                    depth += 1;
                } else if matches!(tok, Token::BeginChunkedBytes) {
                    consume_chunked_bytes(&mut d, &mut items)?;
                }
            }
        }
    }
    if !d.is_finished() {
        return Err(Error::Invalid);
    }

    let dir_words = dir_count * ENTRY_WORDS;
    let total_words = total_table_words + dir_words + TRAILER_WORDS;
    if total_words > cap_words {
        return Err(Error::BufFull);
    }

    if dir_count == 0 {
        write_word(out, 0, u32::try_from(wire.len()).map_err(|_| Error::Bounds)?)?;
        write_word(out, 1, 0)?;
        write_word(out, 2, TRAILER_WORDS as u32)?;
        write_word(out, 3, WIRE_INDEX_FOOTER)?;
        return Ok(TRAILER_WORDS * 4);
    }

    // Sort the temporary directory entries in `[cap_words - dir_words .. cap_words]` ascending
    // by `container_off` via in-place insertion sort, assign contiguous `table_word_off`s,
    // and relocate directory to `[total_table_words .. total_table_words + dir_words]`.
    let tmp_start_word = cap_words - dir_words;
    for i in 1..dir_count {
        let mut j = i;
        while j > 0 {
            let a_off = read_word(out, tmp_start_word + (j - 1) * ENTRY_WORDS)?;
            let b_off = read_word(out, tmp_start_word + j * ENTRY_WORDS)?;
            if a_off <= b_off {
                break;
            }
            for k in 0..ENTRY_WORDS {
                let aw = read_word(out, tmp_start_word + (j - 1) * ENTRY_WORDS + k)?;
                let bw = read_word(out, tmp_start_word + j * ENTRY_WORDS + k)?;
                write_word(out, tmp_start_word + (j - 1) * ENTRY_WORDS + k, bw)?;
                write_word(out, tmp_start_word + j * ENTRY_WORDS + k, aw)?;
            }
            j -= 1;
        }
    }

    let mut cur_table_word = 0usize;
    for i in 0..dir_count {
        let w_off = tmp_start_word + i * ENTRY_WORDS;
        let mut entry = WireDirEntry::read_from(out, w_off)?;
        entry.table_word_off = cur_table_word;
        cur_table_word += entry.table_words();
        entry.write_to(out, w_off)?;
    }

    let dir_start_word = total_table_words;
    out.copy_within(
        tmp_start_word * 4..(tmp_start_word + dir_words) * 4,
        dir_start_word * 4,
    );
    // Pass 2: walk wire stream in pre-order (matching sorted directory entries in lockstep)
    // and insert every top-level entry of each indexed container into its hash bucket table.
    // Retry with bumped per-container seeds if linear probing ever exceeds `MAX_WIRE_PROBE`.
    let mut attempt = 0u32;
    'seed_retry: loop {
        out[..total_table_words * 4].fill(0);
        if attempt > 0 {
            for i in 0..dir_count {
                let w_off = dir_start_word + i * ENTRY_WORDS;
                let mut entry = WireDirEntry::read_from(out, w_off)?;
                entry.seed = entry.seed.wrapping_add(1);
                entry.write_to(out, w_off)?;
            }
        }

        let mut d = Decoder::new(wire);
        let root_tok = d.next()?;
        let mut root_frame = token_to_frame(root_tok, 0).ok_or(Error::Invalid)?;
        let mut dir_cursor = 0usize;
        let first_dir_off = read_word(out, dir_start_word)? as usize;
        if first_dir_off == 0 {
            root_frame.dir_idx = Some(0);
            dir_cursor = 1;
        }
        stack[0] = root_frame;
        depth = 1;
        items = 1;

        while depth > 0 {
            let peek = d.peek_byte().ok_or(Error::NeedMore)?;
            if peek == op::BREAK {
                d.take(1)?;
                depth -= 1;
                continue;
            }
            if peek == op::EOM {
                d.take(1)?;
                break;
            }

            let entry_off = d.position();
            items += 1;
            let top_idx = depth - 1;
            let dir_idx = stack[top_idx].dir_idx;

            match stack[top_idx].kind {
                WalkKind::Set => {
                    let key = decode_wire_key(&mut d)?;
                    if let Some(di) = dir_idx {
                        let entry = WireDirEntry::read_from(out, dir_start_word + di * ENTRY_WORDS)?;
                        if !insert_bucket_entry(wire, out, &entry, &key, entry_off)? {
                            attempt += 1;
                            if attempt >= MAX_WIRE_SEED_ATTEMPTS {
                                return Err(Error::Invalid);
                            }
                            continue 'seed_retry;
                        }
                    }
                }
                WalkKind::Map { expect_key: true } => {
                    let key = decode_wire_key(&mut d)?;
                    if let Some(di) = dir_idx {
                        let entry = WireDirEntry::read_from(out, dir_start_word + di * ENTRY_WORDS)?;
                        if !insert_bucket_entry(wire, out, &entry, &key, entry_off)? {
                            attempt += 1;
                            if attempt >= MAX_WIRE_SEED_ATTEMPTS {
                                return Err(Error::Invalid);
                            }
                            continue 'seed_retry;
                        }
                    }
                    stack[top_idx].kind = WalkKind::Map { expect_key: false };
                }
                WalkKind::Tagged { expect_tag: true } => {
                    let tag = decode_wire_tag(&mut d)?;
                    if let Some(di) = dir_idx {
                        let entry = WireDirEntry::read_from(out, dir_start_word + di * ENTRY_WORDS)?;
                        if !insert_bucket_entry(
                            wire,
                            out,
                            &entry,
                            &LookupKey::Uint(tag as u64),
                            entry_off,
                        )? {
                            attempt += 1;
                            if attempt >= MAX_WIRE_SEED_ATTEMPTS {
                                return Err(Error::Invalid);
                            }
                            continue 'seed_retry;
                        }
                    }
                    stack[top_idx].kind = WalkKind::Tagged { expect_tag: false };
                }
                WalkKind::List
                | WalkKind::Map { expect_key: false }
                | WalkKind::Tagged { expect_tag: false } => {
                    if let WalkKind::Map { expect_key: false } = stack[top_idx].kind {
                        stack[top_idx].kind = WalkKind::Map { expect_key: true };
                    } else if let WalkKind::Tagged { expect_tag: false } = stack[top_idx].kind {
                        stack[top_idx].kind = WalkKind::Tagged { expect_tag: true };
                    }
                    let tok = d.next()?;
                    if let Some(mut child) = token_to_frame(tok, entry_off) {
                        if dir_cursor < dir_count {
                            let next_off = read_word(out, dir_start_word + dir_cursor * ENTRY_WORDS)? as usize;
                            if next_off == entry_off {
                                child.dir_idx = Some(dir_cursor);
                                dir_cursor += 1;
                            }
                        }
                        stack[depth] = child;
                        depth += 1;
                    } else if matches!(tok, Token::BeginChunkedBytes) {
                        consume_chunked_bytes(&mut d, &mut items)?;
                    }
                }
            }
        }

        if dir_cursor != dir_count {
            return Err(Error::Invalid);
        }
        break;
    }

    let trailer_word = dir_start_word + dir_words;
    write_word(out, trailer_word, u32::try_from(wire.len()).map_err(|_| Error::Bounds)?)?;
    write_word(out, trailer_word + 1, u32::try_from(dir_count).map_err(|_| Error::Bounds)?)?;
    write_word(out, trailer_word + 2, u32::try_from(total_words).map_err(|_| Error::Bounds)?)?;
    write_word(out, trailer_word + 3, WIRE_INDEX_FOOTER)?;
    Ok(total_words * 4)
}

/// Allocate and build a detached 4-byte-aligned hash Index Block for `wire`.
#[cfg(feature = "alloc")]
pub fn build_index(wire: &[u8], opts: WireIndexOptions) -> Result<Vec<u8>> {
    // Upper bound on worst-case index size: even with 2-byte entries (`SET` items of 1 byte + key),
    // each entry needs at most ~1 bucket (`<= 8 B`) + container directory (`20 B`), plus trailer (`16 B`).
    // Use dynamic retry on `BufFull` starting from a tight estimate so small wires allocate once.
    let mut cap_bytes = (wire.len().saturating_mul(8).max(64) + TRAILER_WORDS * 4 + 3) & !3;
    let max_cap = (wire.len().saturating_mul(32).max(1024) + 1024 + 3) & !3;
    loop {
        let mut out = vec![0u8; cap_bytes];
        match build_index_into_slice(wire, &mut out, opts) {
            Ok(written) => {
                out.truncate(written);
                return Ok(out);
            }
            Err(Error::BufFull) if cap_bytes < max_cap => {
                cap_bytes = (cap_bytes * 2).min(max_cap);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Paired read-only view over an untouched `fval2` wire buffer and its detached Index Block.
#[derive(Clone, Copy, Debug)]
pub struct IndexedWire<'a> {
    wire: &'a [u8],
    index: &'a [u8],
    dir_start_word: usize,
    dir_count: usize,
}

impl<'a> IndexedWire<'a> {
    /// Attach an untouched `wire` buffer and its detached `index` block in O(1).
    ///
    /// Checks trailer magic ([`WIRE_INDEX_FOOTER`]), word count, expected `wire.len()`, and
    /// directory bounds. Call [`IndexedWire::validate_all`] when authenticating untrusted buffers.
    pub fn from_bytes(wire: &'a [u8], index: &'a [u8]) -> Result<Self> {
        if wire.is_empty() {
            return Err(Error::NeedMore);
        }
        if index.len() < TRAILER_WORDS * 4 || (index.len() & 3) != 0 {
            return Err(Error::Invalid);
        }
        let total_words = index.len() / 4;
        let footer = read_word(index, total_words - 1)?;
        if footer != WIRE_INDEX_FOOTER {
            return Err(Error::Invalid);
        }
        let declared_words = read_word(index, total_words - 2)? as usize;
        if declared_words != total_words {
            return Err(Error::Invalid);
        }
        let dir_count = read_word(index, total_words - 3)? as usize;
        let expected_wire_len = read_word(index, total_words - 4)? as usize;
        if expected_wire_len != wire.len() {
            return Err(Error::Bounds);
        }
        let dir_words = dir_count.checked_mul(ENTRY_WORDS).ok_or(Error::Bounds)?;
        let needed_min = dir_words.checked_add(TRAILER_WORDS).ok_or(Error::Bounds)?;
        if total_words < needed_min {
            return Err(Error::Invalid);
        }
        let dir_start_word = total_words - TRAILER_WORDS - dir_words;
        Ok(Self {
            wire,
            index,
            dir_start_word,
            dir_count,
        })
    }

    /// Attach an untouched `wire` buffer with no index block; container lookups fall back to linear scan.
    pub fn unindexed(wire: &'a [u8]) -> Result<Self> {
        if wire.is_empty() {
            return Err(Error::NeedMore);
        }
        Ok(Self {
            wire,
            index: &[],
            dir_start_word: 0,
            dir_count: 0,
        })
    }

    /// Attach an untouched `wire` buffer and optional detached Index Block in O(1).
    pub fn from_bytes_opt(wire: &'a [u8], index: Option<&'a [u8]>) -> Result<Self> {
        match index {
            Some(idx) => Self::from_bytes(wire, idx),
            None => Self::unindexed(wire),
        }
    }

    /// Attach and run full [`IndexedWire::validate_all`] security verification.
    pub fn from_bytes_validated(wire: &'a [u8], index: &'a [u8]) -> Result<Self> {
        let this = Self::from_bytes(wire, index)?;
        this.validate_all()?;
        Ok(this)
    }

    #[inline]
    pub const fn wire(&self) -> &'a [u8] {
        self.wire
    }

    #[inline]
    pub const fn index_bytes(&self) -> &'a [u8] {
        self.index
    }

    #[inline]
    pub const fn indexed_container_count(&self) -> usize {
        self.dir_count
    }

    /// Return true when the container at `container_off` has an attached hash bucket table.
    #[inline]
    pub fn is_container_indexed(&self, container_off: usize) -> bool {
        self.find_dir(container_off).is_some()
    }

    /// Return the root value (`WireVal` at wire offset `0`).
    #[inline]
    pub fn root(&self) -> Result<WireVal<'a>> {
        if self.wire.is_empty() {
            return Err(Error::NeedMore);
        }
        Ok(WireVal {
            parent: *self,
            repr: WireValRepr::Offset(0),
        })
    }

    /// Borrow a [`WireVal`] at an exact byte offset within `wire`.
    #[inline]
    pub fn val_at(&self, off: usize) -> Result<WireVal<'a>> {
        if off >= self.wire.len() {
            return Err(Error::Bounds);
        }
        Ok(WireVal::at(*self, off))
    }

    fn find_dir(&self, container_off: usize) -> Option<WireDirEntry> {
        if self.dir_count == 0 {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.dir_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_off = read_word(self.index, self.dir_start_word + mid * ENTRY_WORDS).ok()? as usize;
            if mid_off < container_off {
                lo = mid + 1;
            } else if mid_off > container_off {
                hi = mid;
            } else {
                return WireDirEntry::read_from(self.index, self.dir_start_word + mid * ENTRY_WORDS).ok();
            }
        }
        None
    }

    /// Probe hash bucket table of `entry` for `key`.
    /// On match, returns `Ok(Some((entry_off, value_off)))`.
    fn probe_entry_table(
        &self,
        entry: &WireDirEntry,
        key: &LookupKey<'_>,
    ) -> Result<Option<(usize, usize)>> {
        let h = hash_lookup_key(*key, entry.seed);
        let mask = entry.bucket_count() - 1;
        let start = (h as usize) & mask;
        let exp_first = expected_first_byte(key);

        if entry.index_kind != wire_index_kind::WIRE_HASH_U16 {
            return Err(Error::Unsupported);
        }
        for step in 0..=mask.min(MAX_WIRE_PROBE) {
            let slot = (start + step) & mask;
            let rel = read_bucket_u16(self.index, entry.table_word_off, slot)?;
            if rel == 0 {
                return Ok(None);
            }
            let entry_off = entry
                .container_off
                .checked_add(rel as usize)
                .ok_or(Error::Bounds)?;
            if let Some(val_off) = match_wire_key_at(self.wire, entry_off, key, exp_first)? {
                return Ok(Some((entry_off, val_off)));
            }
        }
        Err(Error::Invalid)
    }

    /// Authenticate both `wire` and the attached `index` block against all tampering:
    /// - valid `fval2` wire encoding (canonical widths, valid container framing, valid keys/tags),
    /// - strict directory order, non-overlapping tables inside `index`,
    /// - lockstep parse-tree container matching (rejects orphan/forged container offsets),
    /// - entry probe injectivity + non-empty bucket count bijection (rejects duplicates,
    ///   missing entries, bogus/mid-entry offsets, bad fingerprints).
    pub fn validate_all(&self) -> Result<()> {
        let mut prev_container_off: Option<usize> = None;
        let mut prev_table_end_word = 0usize;
        for i in 0..self.dir_count {
            let entry = WireDirEntry::read_from(self.index, self.dir_start_word + i * ENTRY_WORDS)?;
            if let Some(prev) = prev_container_off {
                if entry.container_off <= prev {
                    return Err(Error::Invalid);
                }
            }
            prev_container_off = Some(entry.container_off);
            let op_byte = *self.wire.get(entry.container_off).ok_or(Error::Bounds)?;
            let expected_op = match entry.ckind {
                ckind::SET => op::SET,
                ckind::MAP => op::MAP,
                ckind::TAGGED => op::TAGGED,
                _ => return Err(Error::Invalid),
            };
            if op_byte != expected_op {
                return Err(Error::Invalid);
            }
            let table_end = entry
                .table_word_off
                .checked_add(entry.table_words())
                .ok_or(Error::Bounds)?;
            if entry.table_word_off < prev_table_end_word || table_end > self.dir_start_word {
                return Err(Error::Invalid);
            }
            prev_table_end_word = table_end;
        }

        // Single iterative walk over `wire`, checking every indexed container by lockstep cursor
        // and entry/bucket bijection.
        let mut stack = [EMPTY_FRAME; DEFAULT_MAX_DEPTH];
        let mut items = 1usize;
        let mut d = Decoder::new(self.wire);
        let root_tok = d.next()?;
        let mut dir_cursor = 0usize;

        let mut depth = if let Some(mut root_frame) = token_to_frame(root_tok, 0) {
            if dir_cursor < self.dir_count {
                let first = WireDirEntry::read_from(self.index, self.dir_start_word)?;
                if first.container_off == 0 {
                    root_frame.dir_idx = Some(0);
                    dir_cursor = 1;
                }
            }
            stack[0] = root_frame;
            1
        } else {
            match root_tok {
                Token::BeginChunkedBytes => consume_chunked_bytes(&mut d, &mut items)?,
                Token::Break | Token::Eom => return Err(Error::Invalid),
                _ => {}
            }
            if !d.is_finished() || self.dir_count != 0 {
                return Err(Error::Invalid);
            }
            return Ok(());
        };

        let verify_closed = |frame: &WalkFrame| -> Result<()> {
            let Some(di) = frame.dir_idx else {
                return Ok(());
            };
            let entry = WireDirEntry::read_from(self.index, self.dir_start_word + di * ENTRY_WORDS)?;
            if entry.count != frame.count {
                return Err(Error::Invalid);
            }
            let b = entry.bucket_count();
            let mut non_empty = 0usize;
            if entry.index_kind != wire_index_kind::WIRE_HASH_U16 {
                return Err(Error::Unsupported);
            }
            for slot in 0..b {
                if read_bucket_u16(self.index, entry.table_word_off, slot)? != 0 {
                    non_empty += 1;
                }
            }
            if non_empty != frame.count {
                return Err(Error::Invalid);
            }
            Ok(())
        };

        while depth > 0 {
            let peek = d.peek_byte().ok_or(Error::NeedMore)?;
            if peek == op::BREAK {
                let top = stack[depth - 1];
                match top.kind {
                    WalkKind::Map { expect_key: false } | WalkKind::Tagged { expect_tag: false } => {
                        return Err(Error::Invalid);
                    }
                    _ => {}
                }
                d.take(1)?;
                depth -= 1;
                verify_closed(&top)?;
                continue;
            }
            if peek == op::EOM {
                if d.position() + 1 != self.wire.len() {
                    return Err(Error::Invalid);
                }
                for i in 0..depth {
                    match stack[i].kind {
                        WalkKind::Map { expect_key: false }
                        | WalkKind::Tagged { expect_tag: false } => return Err(Error::Invalid),
                        _ => {}
                    }
                }
                d.take(1)?;
                while depth > 0 {
                    depth -= 1;
                    verify_closed(&stack[depth])?;
                }
                break;
            }

            let entry_off = d.position();
            items += 1;
            if items > DEFAULT_MAX_ITEMS {
                return Err(Error::ItemLimit);
            }

            let top_idx = depth - 1;
            let dir_idx = stack[top_idx].dir_idx;
            match stack[top_idx].kind {
                WalkKind::Set => {
                    let key = decode_wire_key(&mut d)?;
                    if let Some(di) = dir_idx {
                        let entry =
                            WireDirEntry::read_from(self.index, self.dir_start_word + di * ENTRY_WORDS)?;
                        match self.probe_entry_table(&entry, &key)? {
                            Some((found_off, _)) if found_off == entry_off => {}
                            Some(_) => return Err(Error::DuplicateKey),
                            None => return Err(Error::Invalid),
                        }
                    }
                    stack[top_idx].count += 1;
                }
                WalkKind::Map { expect_key: true } => {
                    let key = decode_wire_key(&mut d)?;
                    if let Some(di) = dir_idx {
                        let entry =
                            WireDirEntry::read_from(self.index, self.dir_start_word + di * ENTRY_WORDS)?;
                        match self.probe_entry_table(&entry, &key)? {
                            Some((found_off, _)) if found_off == entry_off => {}
                            Some(_) => return Err(Error::DuplicateKey),
                            None => return Err(Error::Invalid),
                        }
                    }
                    stack[top_idx].count += 1;
                    stack[top_idx].kind = WalkKind::Map { expect_key: false };
                }
                WalkKind::Tagged { expect_tag: true } => {
                    let tag = decode_wire_tag(&mut d)?;
                    if let Some(di) = dir_idx {
                        let entry =
                            WireDirEntry::read_from(self.index, self.dir_start_word + di * ENTRY_WORDS)?;
                        match self.probe_entry_table(&entry, &LookupKey::Uint(tag as u64))? {
                            Some((found_off, _)) if found_off == entry_off => {}
                            Some(_) => return Err(Error::DuplicateKey),
                            None => return Err(Error::Invalid),
                        }
                    }
                    stack[top_idx].count += 1;
                    stack[top_idx].kind = WalkKind::Tagged { expect_tag: false };
                }
                WalkKind::List
                | WalkKind::Map { expect_key: false }
                | WalkKind::Tagged { expect_tag: false } => {
                    if let WalkKind::Map { expect_key: false } = stack[top_idx].kind {
                        stack[top_idx].kind = WalkKind::Map { expect_key: true };
                    } else if let WalkKind::Tagged { expect_tag: false } = stack[top_idx].kind {
                        stack[top_idx].kind = WalkKind::Tagged { expect_tag: true };
                    }
                    let tok = d.next()?;
                    if let Some(mut child) = token_to_frame(tok, entry_off) {
                        if depth >= DEFAULT_MAX_DEPTH {
                            return Err(Error::DepthLimit);
                        }
                        if dir_cursor < self.dir_count {
                            let next_entry = WireDirEntry::read_from(
                                self.index,
                                self.dir_start_word + dir_cursor * ENTRY_WORDS,
                            )?;
                            if next_entry.container_off < entry_off {
                                return Err(Error::Invalid);
                            }
                            if next_entry.container_off == entry_off {
                                child.dir_idx = Some(dir_cursor);
                                dir_cursor += 1;
                            }
                        }
                        stack[depth] = child;
                        depth += 1;
                    } else if matches!(tok, Token::BeginChunkedBytes) {
                        consume_chunked_bytes(&mut d, &mut items)?;
                    }
                }
            }
        }

        if !d.is_finished() || dir_cursor != self.dir_count {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum WireValRepr {
    Offset(usize),
    SyntheticOne,
}

static SYNTHETIC_ONE_WIRE: [u8; 1] = [0x01];

/// Borrowed handle to a value inside an [`IndexedWire`].
///
/// Container lookups (`get_*`, `contains_*`, `eval_path`) automatically dispatch in O(1) when the
/// container has an entry in the detached Index Block, or fall back seamlessly to linear wire scans.
#[derive(Clone, Copy, Debug)]
pub struct WireVal<'a> {
    parent: IndexedWire<'a>,
    repr: WireValRepr,
}

impl<'a> WireVal<'a> {
    #[inline]
    fn at(parent: IndexedWire<'a>, off: usize) -> Self {
        Self {
            parent,
            repr: WireValRepr::Offset(off),
        }
    }

    #[inline]
    fn decoder(&self) -> Decoder<'a> {
        match self.repr {
            WireValRepr::Offset(off) => {
                let mut d = Decoder::new(self.parent.wire);
                d.set_position(off);
                d
            }
            WireValRepr::SyntheticOne => Decoder::new(&SYNTHETIC_ONE_WIRE),
        }
    }

    /// Byte offset in `wire` where this value begins, or `None` for synthetic `SET` membership `1`.
    #[inline]
    pub const fn wire_offset(&self) -> Option<usize> {
        match self.repr {
            WireValRepr::Offset(off) => Some(off),
            WireValRepr::SyntheticOne => None,
        }
    }

    /// Exact slice of `fval2` bytes encoding this value (recursive skip on containers).
    pub fn raw_value_bytes(&self) -> Result<&'a [u8]> {
        match self.repr {
            WireValRepr::Offset(off) => {
                let mut d = Decoder::new(self.parent.wire);
                d.set_position(off);
                d.skip()?;
                let end = d.position();
                Ok(&self.parent.wire[off..end])
            }
            WireValRepr::SyntheticOne => Ok(&SYNTHETIC_ONE_WIRE),
        }
    }

    /// True when this container has an attached O(1) hash table in the Index Block.
    pub fn is_indexed(&self) -> bool {
        match self.repr {
            WireValRepr::Offset(off) => self.parent.find_dir(off).is_some(),
            WireValRepr::SyntheticOne => false,
        }
    }

    #[inline]
    pub fn token(&self) -> Result<Token<'a>> {
        self.decoder().next()
    }

    #[inline]
    pub fn as_u64(&self) -> Result<u64> {
        self.decoder().u64()
    }

    #[inline]
    pub fn as_i64(&self) -> Result<i64> {
        self.decoder().i64()
    }

    #[inline]
    pub fn as_f32(&self) -> Result<f32> {
        self.decoder().f32()
    }

    #[inline]
    pub fn as_f64(&self) -> Result<f64> {
        self.decoder().f64()
    }

    #[inline]
    pub fn as_bool(&self) -> Result<bool> {
        self.decoder().bool()
    }

    #[inline]
    pub fn is_none(&self) -> Result<bool> {
        match self.decoder().next()? {
            Token::None => Ok(true),
            _ => Ok(false),
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> Result<&'a [u8]> {
        self.decoder().bytes()
    }

    #[inline]
    pub fn as_str(&self) -> Result<&'a str> {
        core::str::from_utf8(self.as_bytes()?).map_err(|_| Error::Invalid)
    }

    #[inline]
    pub fn as_vec(&self) -> Result<(u32, u32, &'a [u8])> {
        self.decoder().vec()
    }

    /// Zero-copy element slice for a packed `VEC` (`0xF5`).
    pub fn vec_at(&self, index: usize) -> Result<&'a [u8]> {
        let (stride, count, data) = self.as_vec()?;
        let stride_u = usize::try_from(stride).map_err(|_| Error::Bounds)?;
        let count_u = usize::try_from(count).map_err(|_| Error::Bounds)?;
        if index >= count_u {
            return Err(Error::Bounds);
        }
        let start = index.checked_mul(stride_u).ok_or(Error::Bounds)?;
        let end = start.checked_add(stride_u).ok_or(Error::Bounds)?;
        data.get(start..end).ok_or(Error::Bounds)
    }

    /// Number of elements/entries in a container (`LIST`, `SET`, `MAP`, `TAGGED`), or elements in `VEC`.
    pub fn len(&self) -> Result<usize> {
        let WireValRepr::Offset(off) = self.repr else {
            return Err(Error::TypeMismatch);
        };
        if let Some(dir) = self.parent.find_dir(off) {
            return Ok(dir.count);
        }
        let mut d = self.decoder();
        let tok = d.next()?;
        let mut count = 0usize;
        match tok {
            Token::BeginList | Token::BeginSet => {
                while !d.at_container_end() {
                    d.skip()?;
                    count += 1;
                }
                Ok(count)
            }
            Token::BeginMap => {
                while !d.at_container_end() {
                    let _ = decode_wire_key(&mut d)?;
                    d.skip()?;
                    count += 1;
                }
                Ok(count)
            }
            Token::BeginTagged => {
                while !d.at_container_end() {
                    let _ = decode_wire_tag(&mut d)?;
                    d.skip()?;
                    count += 1;
                }
                Ok(count)
            }
            Token::Vec { count, .. } => usize::try_from(count).map_err(|_| Error::Bounds),
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Positional lookup into `LIST` or `SET` (`index < 0` counts backwards from end).
    pub fn get_index(&self, index: i32) -> Result<Option<WireVal<'a>>> {
        let mut d = self.decoder();
        match d.next()? {
            Token::BeginList | Token::BeginSet => {}
            _ => return Err(Error::TypeMismatch),
        }
        let body_start = d.position();
        let target: usize = if index >= 0 {
            index as usize
        } else {
            let total = self.len()?;
            let back = index.unsigned_abs() as usize;
            if back > total {
                return Ok(None);
            }
            total - back
        };
        d.set_position(body_start);
        let mut cur = 0usize;
        while !d.at_container_end() {
            let elem_off = d.position();
            if cur == target {
                return Ok(Some(WireVal::at(self.parent, elem_off)));
            }
            d.skip()?;
            cur += 1;
        }
        Ok(None)
    }

    /// Lookup a 1-based field tag in a `TAGGED` (`0xF4`) container (`1..=MAX_TAG`).
    pub fn get_tag(&self, tag: u32) -> Result<Option<WireVal<'a>>> {
        if tag == 0 || tag > MAX_TAG {
            return Err(Error::TagOrder);
        }
        let WireValRepr::Offset(off) = self.repr else {
            return Err(Error::TypeMismatch);
        };
        let op_byte = *self.parent.wire.get(off).ok_or(Error::Bounds)?;
        if op_byte != op::TAGGED {
            return Err(Error::TypeMismatch);
        }
        if let Some(dir) = self.parent.find_dir(off) {
            if dir.ckind != ckind::TAGGED {
                return Err(Error::Invalid);
            }
            return Ok(self
                .parent
                .probe_entry_table(&dir, &LookupKey::Uint(tag as u64))?
                .map(|(_, val_off)| WireVal::at(self.parent, val_off)));
        }

        let mut d = self.decoder();
        d.begin_tagged()?;
        let mut last_val: Option<usize> = None;
        while !d.at_container_end() {
            let cur_tag = decode_wire_tag(&mut d)?;
            let val_off = d.position();
            if cur_tag == tag {
                last_val = Some(val_off);
            }
            d.skip()?;
        }
        Ok(last_val.map(|val_off| WireVal::at(self.parent, val_off)))
    }

    fn get_map_key(&self, key: LookupKey<'_>) -> Result<Option<WireVal<'a>>> {
        let WireValRepr::Offset(off) = self.repr else {
            return Err(Error::TypeMismatch);
        };
        let op_byte = *self.parent.wire.get(off).ok_or(Error::Bounds)?;
        if op_byte != op::MAP {
            return Err(Error::TypeMismatch);
        }
        if let Some(dir) = self.parent.find_dir(off) {
            if dir.ckind != ckind::MAP {
                return Err(Error::Invalid);
            }
            return Ok(self
                .parent
                .probe_entry_table(&dir, &key)?
                .map(|(_, val_off)| WireVal::at(self.parent, val_off)));
        }

        let exp_first = expected_first_byte(&key);
        let mut d = self.decoder();
        d.begin_map()?;
        let mut last_val: Option<usize> = None;
        while !d.at_container_end() {
            let key_off = d.position();
            if let Some(val_off) = match_wire_key_at(self.parent.wire, key_off, &key, exp_first)? {
                last_val = Some(val_off);
            }
            let _ = decode_wire_key(&mut d)?;
            d.skip()?;
        }
        Ok(last_val.map(|val_off| WireVal::at(self.parent, val_off)))
    }

    fn contains_set_key(&self, key: LookupKey<'_>) -> Result<bool> {
        let WireValRepr::Offset(off) = self.repr else {
            return Err(Error::TypeMismatch);
        };
        let op_byte = *self.parent.wire.get(off).ok_or(Error::Bounds)?;
        if op_byte != op::SET {
            return Err(Error::TypeMismatch);
        }
        if let Some(dir) = self.parent.find_dir(off) {
            if dir.ckind != ckind::SET {
                return Err(Error::Invalid);
            }
            return Ok(self.parent.probe_entry_table(&dir, &key)?.is_some());
        }

        let exp_first = expected_first_byte(&key);
        let mut d = self.decoder();
        d.begin_set()?;
        while !d.at_container_end() {
            let key_off = d.position();
            if match_wire_key_at(self.parent.wire, key_off, &key, exp_first)?.is_some() {
                return Ok(true);
            }
            let _ = decode_wire_key(&mut d)?;
        }
        Ok(false)
    }

    #[inline]
    pub fn tag(&self, tag: u32) -> Result<Option<WireVal<'a>>> {
        self.get_tag(tag)
    }

    #[inline]
    pub fn get_bytes(&self, key: &[u8]) -> Result<Option<WireVal<'a>>> {
        self.get_map_key(LookupKey::Bytes(key))
    }

    #[inline]
    pub fn get_str(&self, key: &str) -> Result<Option<WireVal<'a>>> {
        self.get_bytes(key.as_bytes())
    }

    #[inline]
    pub fn get_u64(&self, key: u64) -> Result<Option<WireVal<'a>>> {
        self.get_map_key(LookupKey::Uint(key))
    }

    #[inline]
    pub fn get_uint(&self, key: u64) -> Result<Option<WireVal<'a>>> {
        self.get_u64(key)
    }

    #[inline]
    pub fn get_i64(&self, key: i64) -> Result<Option<WireVal<'a>>> {
        self.get_map_key(lookup_key_from_i64(key))
    }

    #[inline]
    pub fn get_int(&self, key: i64) -> Result<Option<WireVal<'a>>> {
        self.get_i64(key)
    }

    #[inline]
    pub fn get_bool(&self, key: bool) -> Result<Option<WireVal<'a>>> {
        self.get_map_key(LookupKey::Bool(key))
    }

    #[inline]
    pub fn contains_bytes(&self, key: &[u8]) -> Result<bool> {
        self.contains_set_key(LookupKey::Bytes(key))
    }

    #[inline]
    pub fn contains_u64(&self, key: u64) -> Result<bool> {
        self.contains_set_key(LookupKey::Uint(key))
    }

    #[inline]
    pub fn contains_uint(&self, key: u64) -> Result<bool> {
        self.contains_u64(key)
    }

    #[inline]
    pub fn contains_i64(&self, key: i64) -> Result<bool> {
        self.contains_set_key(lookup_key_from_i64(key))
    }

    #[inline]
    pub fn contains_int(&self, key: i64) -> Result<bool> {
        self.contains_i64(key)
    }

    #[inline]
    pub fn contains_bool(&self, key: bool) -> Result<bool> {
        self.contains_set_key(LookupKey::Bool(key))
    }

    /// Execute a single [`PathStep`] navigation step from this value.
    pub fn step(&self, step: PathStep<'_>) -> Result<Option<WireVal<'a>>> {
        match step {
            PathStep::Index(i) => self.get_index(i),
            PathStep::Tag(tag) => self.get_tag(tag),
            PathStep::KeyInt(k) => self.get_i64(k),
            PathStep::KeyUint(k) => self.get_u64(k),
            PathStep::KeyBytes(k) => self.get_bytes(k),
            PathStep::HasInt(k) => Ok(if self.contains_i64(k)? {
                Some(WireVal {
                    parent: self.parent,
                    repr: WireValRepr::SyntheticOne,
                })
            } else {
                None
            }),
            PathStep::HasUint(k) => Ok(if self.contains_u64(k)? {
                Some(WireVal {
                    parent: self.parent,
                    repr: WireValRepr::SyntheticOne,
                })
            } else {
                None
            }),
            PathStep::HasBytes(k) => Ok(if self.contains_bytes(k)? {
                Some(WireVal {
                    parent: self.parent,
                    repr: WireValRepr::SyntheticOne,
                })
            } else {
                None
            }),
        }
    }

    /// Zero-copy sequential element iterator over `LIST` (`0xF1`) or `SET` (`0xF2`).
    pub fn list_iter(&self) -> Result<WireListIter<'a>> {
        let mut d = self.decoder();
        match d.next()? {
            Token::BeginList | Token::BeginSet => {}
            _ => return Err(Error::TypeMismatch),
        }
        Ok(WireListIter {
            parent: self.parent,
            pos: d.position(),
            done: false,
        })
    }

    /// Zero-copy sequential `(key, value)` iterator over `MAP` (`0xF3`) or `TAGGED` (`0xF4`).
    pub fn entry_iter(&self) -> Result<WireEntryIter<'a>> {
        let mut d = self.decoder();
        let is_tagged = match d.next()? {
            Token::BeginMap => false,
            Token::BeginTagged => true,
            _ => return Err(Error::TypeMismatch),
        };
        Ok(WireEntryIter {
            parent: self.parent,
            pos: d.position(),
            is_tagged,
            done: false,
        })
    }

    /// Evaluate a multi-step [`PathStep`] chain from this value.
    pub fn eval_path(&self, path: &[PathStep<'_>]) -> Result<Option<WireVal<'a>>> {
        let mut cur = *self;
        for &s in path {
            match cur.step(s)? {
                Some(next) => cur = next,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }
}

/// Sequential zero-copy iterator over `LIST` / `SET` elements in an [`IndexedWire`].
#[derive(Clone, Copy, Debug)]
pub struct WireListIter<'a> {
    parent: IndexedWire<'a>,
    pos: usize,
    done: bool,
}

impl<'a> Iterator for WireListIter<'a> {
    type Item = Result<WireVal<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut d = Decoder::new(self.parent.wire);
        d.set_position(self.pos);
        if d.at_container_end() {
            self.pos = d.position();
            self.done = true;
            return None;
        }
        let elem_off = d.position();
        if let Err(e) = d.skip() {
            self.done = true;
            return Some(Err(e));
        }
        self.pos = d.position();
        Some(Ok(WireVal::at(self.parent, elem_off)))
    }
}

/// Sequential zero-copy iterator over `(key, value)` pairs in a `MAP` / `TAGGED` [`IndexedWire`].
#[derive(Clone, Copy, Debug)]
pub struct WireEntryIter<'a> {
    parent: IndexedWire<'a>,
    pos: usize,
    is_tagged: bool,
    done: bool,
}

impl<'a> Iterator for WireEntryIter<'a> {
    type Item = Result<(WireVal<'a>, WireVal<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut d = Decoder::new(self.parent.wire);
        d.set_position(self.pos);
        if d.at_container_end() {
            self.pos = d.position();
            self.done = true;
            return None;
        }
        let key_off = d.position();
        let key_res = if self.is_tagged {
            decode_wire_tag(&mut d).map(|_| ())
        } else {
            decode_wire_key(&mut d).map(|_| ())
        };
        if let Err(e) = key_res {
            self.done = true;
            return Some(Err(e));
        }
        let val_off = d.position();
        if let Err(e) = d.skip() {
            self.done = true;
            return Some(Err(e));
        }
        self.pos = d.position();
        Some(Ok((
            WireVal::at(self.parent, key_off),
            WireVal::at(self.parent, val_off),
        )))
    }
}
