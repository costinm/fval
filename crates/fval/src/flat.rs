//! Part 2: Aligned inline-directory flat buffer (`u32` LE word slots, backward relative distances).
//!
//! Single self-contained, pointer-free, acyclic, relocatable buffer built in 1 pass bottom-up.
//! Preserves all four hardware primitives (`UINT`, `NEGINT`, `FLOAT`, `BYTES`), `NONE`,
//! and all five containers (`LIST`, `VEC`, `TAGGED`, `MAP`, `SET`), giving a
//! deterministic, schema-free 2-way bijection with [`crate::wire`].

use core::cmp::Ordering;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::path::PathStep;
use crate::wire::{self, CANONICAL_F32_NAN, CANONICAL_F64_NAN, Decoder, Encoder, Sink, Token};
use crate::{DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, Error, MAX_TAG, Result};

/// `CONTAINER DIR` 2-bit kind (`bits 27..26`).
pub mod ckind {
    pub const LIST: u32 = 0;
    pub const SET: u32 = 1;
    pub const MAP: u32 = 2;
    pub const TAGGED: u32 = 3;
}

/// `EXTENSION` 4-bit opcode (`bits 27..24` when `bits 31..28 == 0xD`).
pub mod ext {
    pub const INLINE_B0: u32 = 0x0;
    pub const INLINE_B1: u32 = 0x1;
    pub const INLINE_B2: u32 = 0x2;
    pub const INLINE_B3: u32 = 0x3;
    pub const EXT_REF: u32 = 0x4;
    pub const VEC: u32 = 0x5;
    pub const WIDE: u32 = 0x6;
    pub const NEG_SLICE: u32 = 0x8;
    pub const UINT_SLICE: u32 = 0x9;
    pub const FLOAT_SLICE: u32 = 0xA;
    pub const NONE: u32 = 0xB;
    pub const FALSE: u32 = 0xC;
    pub const TRUE: u32 = 0xD;
}

/// `WIDE` descriptor `kind_flags` (`xip_wide_t.kind_flags`).
pub mod wide_kind {
    pub const SLICE: u32 = 0;
    pub const LIST: u32 = 1;
    pub const SET: u32 = 2;
    pub const MAP: u32 = 3;
    pub const TAGGED: u32 = 4;
    pub const UINT_SLICE: u32 = 5;
    pub const NEG_SLICE: u32 = 6;
    pub const FLOAT_SLICE: u32 = 7;
    pub const VEC: u32 = 8;
}

/// `EXT_REF` `sub_flags` values.
pub mod ext_sub {
    pub const RAW_BYTES: u16 = 0;
    pub const ALIGNED_SUBBUF: u16 = 1;
    pub const PACKED_ELEMS: u16 = 2;
    pub const C_STRUCT: u16 = 3;
}

pub const SLOT_NONE: u32 = 0xDB00_0000;
pub const SLOT_FALSE: u32 = 0xDC00_0000;
pub const SLOT_TRUE: u32 = 0xDD00_0000;
pub const SLOT_EMPTY_BYTES: u32 = 0xD000_0000;

/// Bit 23 (`0x0080_0000`) of the 4-byte Root Footer at `words[n_words - 1]`:
/// `1` = message-level sorted & duplicate-free (`TAGGED`/`MAP`/`SET`), `0` = unsorted.
pub const ROOT_FLAG_SORTED: u32 = 1 << 23;
/// Bit 22 (`0x0040_0000`) of an `0xDF` Root Footer:
/// `1` = an appended Index Block follows the data buffer (`data_words`, `index_count`, `0xDF...` trailer).
pub const ROOT_FLAG_INDEXED: u32 = 1 << 22;
/// Special Root Footer tag (`bits 31..24 == 0xDF`) indicating a non-container / `WIDE`
/// root whose normal 32-bit slot sits at `words[n_words - 2]`, or (with `ROOT_FLAG_INDEXED`)
/// the trailing 4-byte footer of an appended Index Block.
pub const ROOT_SLOT_AT_PREV: u32 = 0xDF00_0000;
/// Reserved flag bits in a container root footer (`bits 25..24` and `22..20`).
const ROOT_CONTAINER_RESERVED_MASK: u32 = 0x0370_0000;
/// Reserved bits in an unindexed `SLOT_AT_PREV` root footer (`bits 22..0`).
const ROOT_PREV_RESERVED_MASK: u32 = 0x007F_FFFF;
/// Reserved bits in a `ROOT_FLAG_INDEXED` trailer footer (`bits 21..0`).
const ROOT_INDEXED_RESERVED_MASK: u32 = 0x003F_FFFF;
/// Maximum item/pair count in an inline container root footer (`20 bits = 1,048,575`).
const MAX_ROOT_DIR_COUNT: usize = 0x000F_FFFF;

/// `IndexEntry.meta` index format codes (`bits 29..26`).
pub mod index_kind {
    /// Compact 16-bit Robin Hood buckets (`2 B/bucket`, 2 per word): `[4-bit fp | 12-bit (dir_idx + 1)]`, `N <= 4095`.
    pub const HASH_IDX_U16: u32 = 0;
    /// General 32-bit Robin Hood buckets (`4 B/bucket`, 1 per word): `[8-bit fp | 24-bit (dir_idx + 1)]`, `N <= 16_777_215`.
    pub const HASH_IDX_U32: u32 = 1;
}

/// `IndexEntry.meta` hash algorithm codes (`bits 25..22`).
pub mod hash_algo {
    pub const NONE: u32 = 0;
    /// 32-bit word-based MurmurHash3 (`murmur3_32`), portable across MCU (RV32/Xtensa), GPU, and CPU.
    pub const MURMUR3_32: u32 = 1;
}

/// Hash index layout selection policy when building an Index Block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexMode {
    /// Emit `HASH_IDX_U16` (`2 B/bucket`) when `count <= 4095`, automatically promoting larger
    /// containers (`count > 4095`) to `HASH_IDX_U32` (`4 B/bucket`). Best default for constrained RAM/flash.
    CompactHash,
    /// Always emit `HASH_IDX_U32` (`4 B/bucket`, native 32-bit loads + 8-bit fingerprint). Best for GPU/CPU.
    Hash32,
}

/// Options controlling post-build O(1) Index Block generation (`build_index*`, `append_index*`, `sort_and_index`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexOptions {
    pub mode: IndexMode,
    /// Minimum container entry count to receive a hash index (default: `16`).
    pub min_entries: usize,
    /// Also build hash indexes for large `TAGGED` containers (`default: false`, since `TAGGED` binary
    /// search already operates on contiguous `u32` words).
    pub index_tagged: bool,
    /// Base 32-bit hash seed.
    pub seed: u32,
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            mode: IndexMode::CompactHash,
            min_entries: 16,
            index_tagged: false,
            seed: 0,
        }
    }
}

const INDEX_ENTRY_RESERVED_MASK: u32 = 0x0000_FF00;
const HASH_MAX_PSL: usize = 63;
const HASH_MAX_SEED_ATTEMPTS: u32 = 16;

const MAX_REL_WORDS: usize = 0x3FFF; // 14-bit: 16383 words = 65532 B
const MAX_WIDE_REL_WORDS: usize = 0x00FF_FFFF; // 24-bit: 16,777,215 words = 64 MiB
const MAX_SLICE_LEN: usize = 0xFFFC; // 65532 B
const MAX_DIR_COUNT: usize = 0x0FFF; // 12-bit: 4095

/// Logical value kind of a Part 2 slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Uint,
    Neg,
    F32,
    F64,
    Bytes,
    None,
    Bool,
    List,
    Set,
    Map,
    Tagged,
    Vec,
    ExtRef,
}

/// External buffer/segment table for resolving `EXT_REF` (`(buf_id, off, len)`),
/// including zero-copy references to live flat C structs in registered heap/page segments.
pub trait ExtTable {
    fn resolve(&self, buf_id: u32, off: u32, len: u32, sub_flags: u16) -> Option<&[u8]>;
}

/// Empty external buffer table (rejects `EXT_REF` resolution).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoExt;

impl ExtTable for NoExt {
    #[inline]
    fn resolve(&self, _buf_id: u32, _off: u32, _len: u32, _sub_flags: u16) -> Option<&[u8]> {
        None
    }
}

/// Simple slice-backed external buffer table indexed by `buf_id`.
#[derive(Clone, Copy, Debug)]
pub struct SliceExtTable<'a> {
    bufs: &'a [&'a [u8]],
}

impl<'a> SliceExtTable<'a> {
    pub const fn new(bufs: &'a [&'a [u8]]) -> Self {
        Self { bufs }
    }
}

impl ExtTable for SliceExtTable<'_> {
    fn resolve(&self, buf_id: u32, off: u32, len: u32, _sub_flags: u16) -> Option<&[u8]> {
        let buf = *self.bufs.get(buf_id as usize)?;
        let start = off as usize;
        let end = start.checked_add(len as usize)?;
        buf.get(start..end)
    }
}

/// Zero-copy read-only view of a Part 2 aligned inline-directory buffer, optionally paired
/// with an appended or detached O(1) hash Index Block (`ROOT_FLAG_INDEXED`).
#[derive(Clone, Copy, Debug)]
pub struct Flat<'a> {
    bytes: &'a [u8],
    n_words: usize,
    root_word_idx: usize,
    sorted: bool,
    index: &'a [u8],
    index_entries_word: usize,
    index_count: usize,
}

#[derive(Clone, Copy, Debug)]
struct IndexEntry {
    dir_word: usize,
    table_off: usize,
    ckind: u32,
    index_kind: u32,
    hash_algo: u32,
    max_psl: u32,
    log2_b: u32,
    seed: u32,
}

impl IndexEntry {
    fn from_meta_words(dir_word: u32, table_off: u32, meta: u32, seed: u32) -> Result<Self> {
        if (meta & INDEX_ENTRY_RESERVED_MASK) != 0 {
            return Err(Error::Invalid);
        }
        let ck = (meta >> 30) & 3;
        let index_kind = (meta >> 26) & 0xF;
        let hash_algo = (meta >> 22) & 0xF;
        let max_psl = (meta >> 16) & 0x3F;
        let log2_b = meta & 0xFF;
        Ok(Self {
            dir_word: dir_word as usize,
            table_off: table_off as usize,
            ckind: ck,
            index_kind,
            hash_algo,
            max_psl,
            log2_b,
            seed,
        })
    }

    #[inline]
    fn bucket_count(&self) -> Result<usize> {
        let max_log2 = match self.index_kind {
            index_kind::HASH_IDX_U16 => 13, // N <= 4095, ceil(4095/0.75)=5460 -> B <= 8192 (2^13)
            index_kind::HASH_IDX_U32 => 25,
            _ => return Err(Error::Unsupported),
        };
        if self.log2_b == 0 || self.log2_b > max_log2 {
            return Err(Error::Invalid);
        }
        Ok(1usize << self.log2_b)
    }

    #[inline]
    fn table_words(&self) -> Result<usize> {
        let b = self.bucket_count()?;
        match self.index_kind {
            index_kind::HASH_IDX_U16 => Ok(b / 2),
            index_kind::HASH_IDX_U32 => Ok(b),
            _ => Err(Error::Unsupported),
        }
    }
}

/// Small directories (`<= 8` entries) always use linear scan — faster on L1 cache
/// than binary search or hashing and valid for sorted, unsorted, and indexed buffers.
const LINEAR_SCAN_MAX: usize = 8;

impl<'a> Flat<'a> {
    fn from_data_only(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 4 || (bytes.len() & 3) != 0 {
            return Err(Error::Invalid);
        }
        let n_words = bytes.len() / 4;
        let off = (n_words - 1) * 4;
        let footer = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let root_word_idx = if (footer >> 28) == 0xC {
            if (footer & ROOT_CONTAINER_RESERVED_MASK) != 0 {
                return Err(Error::Invalid);
            }
            n_words - 1
        } else if (footer >> 24) == (ROOT_SLOT_AT_PREV >> 24) {
            if n_words < 2 || (footer & ROOT_PREV_RESERVED_MASK) != 0 {
                return Err(Error::Invalid);
            }
            n_words - 2
        } else {
            return Err(Error::Invalid);
        };
        let sorted = (footer & ROOT_FLAG_SORTED) != 0;
        Ok(Self {
            bytes,
            n_words,
            root_word_idx,
            sorted,
            index: &[],
            index_entries_word: 0,
            index_count: 0,
        })
    }

    /// Wrap a byte slice as a Part 2 buffer (must be non-empty and a multiple of 4 bytes),
    /// transparently recognizing both plain buffers and buffers with an appended Index Block
    /// (`ROOT_FLAG_INDEXED`).
    ///
    /// For untrusted inputs, call [`Flat::validate_all`] (or use [`Flat::from_bytes_validated`])
    /// before invoking lookup methods ([`Val::tag`], `Val::get_*`, `Val::contains_*`,
    /// [`Val::eval_path`]) — forged `ROOT_FLAG_SORTED` or `ROOT_FLAG_INDEXED` metadata on an
    /// untrusted buffer can cause lookups to miss present keys.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 4 || (bytes.len() & 3) != 0 {
            return Err(Error::Invalid);
        }
        let n_words = bytes.len() / 4;
        let footer = read_word_buf(bytes, n_words - 1);
        if (footer >> 24) == (ROOT_SLOT_AT_PREV >> 24) && (footer & ROOT_FLAG_INDEXED) != 0 {
            if n_words < 4 || (footer & ROOT_INDEXED_RESERVED_MASK) != 0 {
                return Err(Error::Invalid);
            }
            let data_words = read_word_buf(bytes, n_words - 3) as usize;
            if data_words == 0 || data_words > n_words - 3 {
                return Err(Error::Invalid);
            }
            let (data, index) = bytes.split_at(data_words * 4);
            return Self::from_bytes_with_index(data, index);
        }
        Self::from_data_only(bytes)
    }

    /// Wrap a read-only data buffer paired with an external (detached) Index Block slice.
    ///
    /// If `index` is empty, behaves like [`Flat::from_bytes`]. Rejects nested/double indexing
    /// and verifies the Index Block's `data_words` matches `data`.
    pub fn from_bytes_with_index(data: &'a [u8], index: &'a [u8]) -> Result<Self> {
        if index.is_empty() {
            return Self::from_bytes(data);
        }
        let mut flat = Self::from_data_only(data)?;
        if index.len() < 12 || (index.len() & 3) != 0 {
            return Err(Error::Invalid);
        }
        let idx_words = index.len() / 4;
        let idx_footer = read_word_buf(index, idx_words - 1);
        if (idx_footer >> 24) != (ROOT_SLOT_AT_PREV >> 24)
            || (idx_footer & ROOT_FLAG_INDEXED) == 0
            || (idx_footer & ROOT_INDEXED_RESERVED_MASK) != 0
        {
            return Err(Error::Invalid);
        }
        let idx_sorted = (idx_footer & ROOT_FLAG_SORTED) != 0;
        if idx_sorted != flat.sorted {
            return Err(Error::Invalid);
        }
        let data_words = read_word_buf(index, idx_words - 3) as usize;
        if data_words != flat.n_words {
            return Err(Error::Invalid);
        }
        let k = read_word_buf(index, idx_words - 2) as usize;
        let entry_words = k.checked_mul(4).ok_or(Error::Bounds)?;
        if entry_words > idx_words - 3 {
            return Err(Error::Invalid);
        }
        flat.index = index;
        flat.index_entries_word = (idx_words - 3) - entry_words;
        flat.index_count = k;
        Ok(flat)
    }

    /// Wrap an untrusted data buffer + detached Index Block and eagerly validate both.
    pub fn from_bytes_with_index_validated(data: &'a [u8], index: &'a [u8]) -> Result<Self> {
        let f = Self::from_bytes_with_index(data, index)?;
        f.validate_all()?;
        Ok(f)
    }

    /// Wrap a byte slice and eagerly validate structural integrity (and canonical sortedness
    /// / index consistency whenever `ROOT_FLAG_SORTED` / `ROOT_FLAG_INDEXED` is set).
    /// Recommended entry point for untrusted buffers before calling lookup or serialization methods.
    pub fn from_bytes_validated(bytes: &'a [u8]) -> Result<Self> {
        let f = Self::from_bytes(bytes)?;
        f.validate_all()?;
        Ok(f)
    }

    /// Wrap a byte slice known to be message-level sorted (canonical `fval4`),
    /// enabling O(log N) binary search on `TAGGED`/`MAP`/`SET` directories with `> 8` entries.
    /// Caller must ensure the buffer is validated and actually sorted; for untrusted buffers,
    /// call [`Flat::from_bytes`] followed by [`Flat::into_sorted`].
    pub fn from_sorted_bytes(bytes: &'a [u8]) -> Result<Self> {
        let mut f = Self::from_bytes(bytes)?;
        f.sorted = true;
        Ok(f)
    }

    /// Returns whether this view is marked message-level sorted (from `ROOT_FLAG_SORTED`
    /// in the root footer or via [`Flat::into_sorted`] / [`Flat::from_sorted_bytes`]).
    pub const fn is_sorted(&self) -> bool {
        self.sorted
    }

    /// Returns whether this view has an attached (appended or detached) O(1) Index Block.
    pub const fn has_index(&self) -> bool {
        !self.index.is_empty()
    }

    /// Number of indexed containers (`K`) in the attached Index Block (`0` if unindexed).
    pub const fn index_count(&self) -> usize {
        self.index_count
    }

    /// Raw 4-byte Root Footer word of the data buffer (`data_words[n_words - 1]`).
    #[inline]
    pub fn root_footer(&self) -> u32 {
        read_word_buf(self.bytes, self.n_words - 1)
    }

    /// Validate canonical sortedness + uniqueness of every `TAGGED`/`MAP`/`SET` directory
    /// and return a sorted view enabling O(log N) binary search.
    pub fn into_sorted(mut self) -> Result<Self> {
        self.validate_canonical()?;
        self.sorted = true;
        Ok(self)
    }

    /// Underlying FVal4 data slice (excluding any appended or detached Index Block).
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Underlying FVal4 data slice (alias for [`Flat::as_bytes`]).
    pub const fn data_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Attached Index Block slice (either trailing slice when appended or external slice when detached; empty if unindexed).
    pub const fn index_bytes(&self) -> &'a [u8] {
        self.index
    }

    pub const fn word_len(&self) -> usize {
        self.n_words
    }

    #[inline]
    pub fn word(&self, idx: usize) -> Result<u32> {
        let off = idx.checked_mul(4).ok_or(Error::Bounds)?;
        let end = off.checked_add(4).ok_or(Error::Bounds)?;
        let s = self.bytes.get(off..end).ok_or(Error::Bounds)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn index_word(&self, idx: usize) -> Result<u32> {
        let off = idx.checked_mul(4).ok_or(Error::Bounds)?;
        let end = off.checked_add(4).ok_or(Error::Bounds)?;
        let s = self.index.get(off..end).ok_or(Error::Bounds)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn index_u16(&self, byte_off: usize) -> Result<u16> {
        let end = byte_off.checked_add(2).ok_or(Error::Bounds)?;
        let s = self.index.get(byte_off..end).ok_or(Error::Bounds)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    fn read_index_entry(&self, i: usize) -> Result<IndexEntry> {
        let base = self.index_entries_word + i * 4;
        IndexEntry::from_meta_words(
            self.index_word(base)?,
            self.index_word(base + 1)?,
            self.index_word(base + 2)?,
            self.index_word(base + 3)?,
        )
    }

    #[inline]
    fn find_index_entry(&self, dir_word: usize, expected_ck: u32) -> Option<(usize, IndexEntry)> {
        if self.index_count == 0 {
            return None;
        }
        if self.index_count == 1 {
            let e = self.read_index_entry(0).ok()?;
            if e.dir_word == dir_word && e.ckind == expected_ck {
                return Some((0, e));
            }
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.index_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = self.index_entries_word + mid * 4;
            let dw = self.index_word(base).ok()? as usize;
            match dw.cmp(&dir_word) {
                Ordering::Equal => {
                    let e = self.read_index_entry(mid).ok()?;
                    return if e.ckind == expected_ck {
                        Some((mid, e))
                    } else {
                        None
                    };
                }
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Root value handle (`words[n_words - 1]` for container roots, `words[n_words - 2]` for `SLOT_AT_PREV`).
    #[inline]
    pub fn root(&self) -> Val<'a> {
        Val {
            flat: *self,
            base_word: self.root_word_idx,
            word_idx: self.root_word_idx,
        }
    }

    /// Reconstruct a [`Val`] handle from explicit `(base_word, word_idx)` coordinates.
    #[inline]
    pub fn val_at(&self, base_word: usize, word_idx: usize) -> Result<Val<'a>> {
        if base_word >= self.n_words || word_idx >= self.n_words {
            return Err(Error::Bounds);
        }
        Ok(Val {
            flat: *self,
            base_word,
            word_idx,
        })
    }

    /// Eagerly validate structural integrity of the entire reachable tree (and attached Index Block,
    /// if present) iteratively with zero recursion (**Normal** profile).
    /// If `ROOT_FLAG_SORTED` is set in the footer, also enforces **Distinguished** sorted/unique order.
    pub fn validate_all(&self) -> Result<()> {
        self.validate_with_limits_inner(DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, self.sorted)
    }

    /// Validate structural integrity AND **Distinguished (Strict)** canonical form across the
    /// reachable tree: strictly ascending, duplicate-free keys in every `TAGGED`/`MAP`/`SET`
    /// and canonical quiet `NaN` bit patterns.
    pub fn validate_canonical(&self) -> Result<()> {
        self.validate_with_limits_inner(DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, true)
    }

    /// Iteratively validate the entire reachable tree (zero recursion).
    pub fn validate_with_limits(&self, max_depth: usize, max_nodes: usize) -> Result<()> {
        self.validate_with_limits_inner(max_depth, max_nodes, self.sorted)
    }

    fn validate_index_header(&self) -> Result<()> {
        let mut prev_dir_word = 0usize;
        for i in 0..self.index_count {
            let e = self.read_index_entry(i)?;
            if i > 0 && e.dir_word <= prev_dir_word {
                return Err(Error::Invalid);
            }
            prev_dir_word = e.dir_word;
            if !matches!(e.ckind, ckind::SET | ckind::MAP | ckind::TAGGED) {
                return Err(Error::Invalid);
            }
            if e.hash_algo != hash_algo::MURMUR3_32 {
                return Err(Error::Unsupported);
            }
            let b = e.bucket_count()?;
            let tw = e.table_words()?;
            if (e.max_psl as usize) >= b {
                return Err(Error::Invalid);
            }
            let table_end = e.table_off.checked_add(tw).ok_or(Error::Bounds)?;
            if table_end > self.index_entries_word {
                return Err(Error::Bounds);
            }
        }
        Ok(())
    }

    fn validate_container_index(
        &self,
        dir_word: usize,
        count: usize,
        ck: u32,
        entry: &IndexEntry,
    ) -> Result<()> {
        if entry.ckind != ck {
            return Err(Error::Invalid);
        }
        let max_supported = match entry.index_kind {
            index_kind::HASH_IDX_U16 => MAX_DIR_COUNT,
            index_kind::HASH_IDX_U32 => 0x00FF_FFFF,
            _ => return Err(Error::Unsupported),
        };
        if count > max_supported {
            return Err(Error::Invalid);
        }
        let b = entry.bucket_count()?;
        if count == 0 || count > b || b > count.saturating_mul(8).max(4) {
            return Err(Error::Invalid);
        }
        let mut non_zero = 0usize;
        match entry.index_kind {
            index_kind::HASH_IDX_U16 => {
                let base_byte = entry.table_off.checked_mul(4).ok_or(Error::Bounds)?;
                for pos in 0..b {
                    let pos_byte = pos.checked_mul(2).and_then(|d| base_byte.checked_add(d)).ok_or(Error::Bounds)?;
                    let bucket = self.index_u16(pos_byte)?;
                    if bucket != 0 {
                        let (_fp, dir_idx) = unpack_bucket_checked(bucket as u32, true)?;
                        if dir_idx >= count {
                            return Err(Error::Bounds);
                        }
                        non_zero += 1;
                    }
                }
            }
            index_kind::HASH_IDX_U32 => {
                for pos in 0..b {
                    let word_idx = entry.table_off.checked_add(pos).ok_or(Error::Bounds)?;
                    let bucket = self.index_word(word_idx)?;
                    if bucket != 0 {
                        let (_fp, dir_idx) = unpack_bucket_checked(bucket, false)?;
                        if dir_idx >= count {
                            return Err(Error::Bounds);
                        }
                        non_zero += 1;
                    }
                }
            }
            _ => return Err(Error::Unsupported),
        }
        if non_zero != count {
            return Err(Error::Invalid);
        }

        let mask = b - 1;
        let stride = if ck == ckind::SET { 1 } else { 2 };
        let base_byte = entry.table_off.checked_mul(4).ok_or(Error::Bounds)?;
        for dir_idx in 0..count {
            let kw = dir_word + dir_idx * stride;
            let (h, key_tag) = if ck == ckind::TAGGED {
                let raw = self.word(kw)?;
                if (raw >> 31) != 0 || raw == 0 || raw > MAX_TAG {
                    return Err(Error::TagOrder);
                }
                (hash_lookup_key(LookupKey::Uint(raw as u64), entry.seed), Some(raw))
            } else {
                let kv = Val {
                    flat: *self,
                    base_word: dir_word,
                    word_idx: kw,
                };
                (hash_val_key(kv, entry.seed)?, None)
            };

            let start = (h as usize) & mask;
            let mut found = false;
            for step in 0..=(entry.max_psl as usize) {
                let pos = (start + step) & mask;
                let (fp_match, cand_idx) = match entry.index_kind {
                    index_kind::HASH_IDX_U16 => {
                        let pos_byte = pos.checked_mul(2).and_then(|d| base_byte.checked_add(d)).ok_or(Error::Bounds)?;
                        let bucket = self.index_u16(pos_byte)?;
                        if bucket == 0 {
                            break;
                        }
                        let (fp, cand_idx) = unpack_bucket_checked(bucket as u32, true)?;
                        let exp_fp = (h >> 28) & 0xF;
                        (fp == exp_fp, cand_idx)
                    }
                    index_kind::HASH_IDX_U32 => {
                        let word_idx = entry.table_off.checked_add(pos).ok_or(Error::Bounds)?;
                        let bucket = self.index_word(word_idx)?;
                        if bucket == 0 {
                            break;
                        }
                        let (fp, cand_idx) = unpack_bucket_checked(bucket, false)?;
                        let exp_fp = h >> 24;
                        (fp == exp_fp, cand_idx)
                    }
                    _ => return Err(Error::Unsupported),
                };
                if fp_match {
                    if cand_idx == dir_idx {
                        found = true;
                        break;
                    }
                    if let Some(tag) = key_tag {
                        if self.word(dir_word + cand_idx * 2)? == tag {
                            return Err(Error::TagOrder);
                        }
                    } else {
                        let kv = Val {
                            flat: *self,
                            base_word: dir_word,
                            word_idx: kw,
                        };
                        let cv = Val {
                            flat: *self,
                            base_word: dir_word,
                            word_idx: dir_word + cand_idx * stride,
                        };
                        if compare_keys(cv, kv)? == Ordering::Equal {
                            return Err(Error::DuplicateKey);
                        }
                    }
                }
            }
            if !found {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    fn validate_with_limits_inner(
        &self,
        max_depth: usize,
        max_nodes: usize,
        canonical: bool,
    ) -> Result<()> {
        if self.has_index() {
            self.validate_index_header()?;
        }

        #[derive(Clone, Copy)]
        enum FrameKind {
            List,
            Set,
            Map,
            Tagged,
        }
        #[derive(Clone, Copy)]
        struct Frame {
            kind: FrameKind,
            dir_word: usize,
            count: usize,
            idx: usize,
            prev_tag: u32,
        }

        let cap = max_depth.min(DEFAULT_MAX_DEPTH);
        let mut stack = [Frame {
            kind: FrameKind::List,
            dir_word: 0,
            count: 0,
            idx: 0,
            prev_tag: 0,
        }; DEFAULT_MAX_DEPTH];
        let mut depth = 0usize;
        let mut visited = 0usize;
        let mut pending = Some((self.root_word_idx, self.root_word_idx));
        let mut matched_first = [0u64; 16]; // tracks first 1024 IndexEntry matches in 128 B stack

        loop {
            let (base_word, word_idx) = if let Some(pair) = pending.take() {
                pair
            } else {
                if depth == 0 {
                    break;
                }
                let f = &mut stack[depth - 1];
                if f.idx >= f.count {
                    depth -= 1;
                    continue;
                }
                let i = f.idx;
                f.idx += 1;
                let bw = f.dir_word;
                match f.kind {
                    FrameKind::List => (bw, bw + i),
                    FrameKind::Set => {
                        let w = bw + i;
                        self.validate_key_slot(bw, w)?;
                        if canonical && i > 0 {
                            let prev = Val {
                                flat: *self,
                                base_word: bw,
                                word_idx: bw + i - 1,
                            };
                            let cur = Val {
                                flat: *self,
                                base_word: bw,
                                word_idx: w,
                            };
                            match compare_keys(prev, cur)? {
                                Ordering::Less => {}
                                Ordering::Equal => return Err(Error::DuplicateKey),
                                Ordering::Greater => return Err(Error::Invalid),
                            }
                        }
                        (bw, w)
                    }
                    FrameKind::Map => {
                        let kw = bw + 2 * i;
                        self.validate_key_slot(bw, kw)?;
                        self.validate_leaf_slot(bw, kw, canonical)?;
                        visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
                        if visited > max_nodes {
                            return Err(Error::ItemLimit);
                        }
                        if canonical && i > 0 {
                            let prev = Val {
                                flat: *self,
                                base_word: bw,
                                word_idx: bw + 2 * (i - 1),
                            };
                            let cur = Val {
                                flat: *self,
                                base_word: bw,
                                word_idx: kw,
                            };
                            match compare_keys(prev, cur)? {
                                Ordering::Less => {}
                                Ordering::Equal => return Err(Error::DuplicateKey),
                                Ordering::Greater => return Err(Error::Invalid),
                            }
                        }
                        (bw, kw + 1)
                    }
                    FrameKind::Tagged => {
                        let tw = bw + 2 * i;
                        let raw = self.word(tw)?;
                        if (raw >> 31) != 0
                            || raw == 0
                            || raw > MAX_TAG
                            || (canonical && raw <= f.prev_tag)
                        {
                            return Err(Error::TagOrder);
                        }
                        f.prev_tag = raw;
                        visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
                        if visited > max_nodes {
                            return Err(Error::ItemLimit);
                        }
                        (bw, tw + 1)
                    }
                }
            };

            visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
            if visited > max_nodes {
                return Err(Error::ItemLimit);
            }

            let val = Val {
                flat: *self,
                base_word,
                word_idx,
            };
            let slot = self.word(word_idx)?;
            if (slot >> 28) == 0xC {
                let ck = (slot >> 26) & 3;
                let (dir_word, count) = val.dir_bounds(ck)?;
                if count > 0 {
                    if self.index_count > 0
                        && ck != ckind::LIST
                        && let Some((eidx, entry)) = self.find_index_entry(dir_word, ck)
                    {
                        self.validate_container_index(dir_word, count, ck, &entry)?;
                        if eidx < 1024 {
                            matched_first[eidx / 64] |= 1u64 << (eidx % 64);
                        }
                    }
                    if depth >= cap {
                        return Err(Error::DepthLimit);
                    }
                    let kind = match ck {
                        ckind::LIST => FrameKind::List,
                        ckind::SET => FrameKind::Set,
                        ckind::MAP => FrameKind::Map,
                        ckind::TAGGED => FrameKind::Tagged,
                        _ => unreachable!(),
                    };
                    stack[depth] = Frame {
                        kind,
                        dir_word,
                        count,
                        idx: 0,
                        prev_tag: 0,
                    };
                    depth += 1;
                }
            } else if (slot >> 24) == (0xD0 | ext::WIDE) {
                let (wk, _, _, _) = val.wide_desc()?;
                match wk {
                    wide_kind::LIST | wide_kind::SET | wide_kind::MAP | wide_kind::TAGGED => {
                        let ck = wk - 1;
                        let (dir_word, count) = val.dir_bounds(ck)?;
                        if count > 0 {
                            if self.index_count > 0
                                && ck != ckind::LIST
                                && let Some((eidx, entry)) = self.find_index_entry(dir_word, ck)
                            {
                                self.validate_container_index(dir_word, count, ck, &entry)?;
                                if eidx < 1024 {
                                    matched_first[eidx / 64] |= 1u64 << (eidx % 64);
                                }
                            }
                            if depth >= cap {
                                return Err(Error::DepthLimit);
                            }
                            let kind = match ck {
                                ckind::LIST => FrameKind::List,
                                ckind::SET => FrameKind::Set,
                                ckind::MAP => FrameKind::Map,
                                ckind::TAGGED => FrameKind::Tagged,
                                _ => unreachable!(),
                            };
                            stack[depth] = Frame {
                                kind,
                                dir_word,
                                count,
                                idx: 0,
                                prev_tag: 0,
                            };
                            depth += 1;
                        }
                    }
                    _ => self.validate_leaf_slot(base_word, word_idx, canonical)?,
                }
            } else {
                self.validate_leaf_slot(base_word, word_idx, canonical)?;
            }
        }

        if self.index_count > 0 {
            let first_batch = self.index_count.min(1024);
            for i in 0..first_batch {
                if ((matched_first[i / 64] >> (i % 64)) & 1) == 0 {
                    return Err(Error::Invalid);
                }
            }
            if self.index_count > 1024 {
                self.verify_extra_index_entries_reachable(max_depth, max_nodes)?;
            }
        }
        Ok(())
    }

    fn verify_extra_index_entries_reachable(&self, max_depth: usize, max_nodes: usize) -> Result<()> {
        #[derive(Clone, Copy)]
        struct VFrame {
            ck: u32,
            dir_word: usize,
            count: usize,
            idx: usize,
        }
        let cap = max_depth.min(DEFAULT_MAX_DEPTH);
        let mut batch_start = 1024usize;
        while batch_start < self.index_count {
            let batch_len = (self.index_count - batch_start).min(1024);
            let mut matched = [0u64; 16];
            let mut stack = [VFrame {
                ck: 0,
                dir_word: 0,
                count: 0,
                idx: 0,
            }; DEFAULT_MAX_DEPTH];
            let mut depth = 0usize;
            let mut visited = 0usize;
            let mut pending = Some((self.root_word_idx, self.root_word_idx));

            loop {
                let (base_word, word_idx) = if let Some(pair) = pending.take() {
                    pair
                } else {
                    if depth == 0 {
                        break;
                    }
                    let f = &mut stack[depth - 1];
                    if f.idx >= f.count {
                        depth -= 1;
                        continue;
                    }
                    let i = f.idx;
                    f.idx += 1;
                    let bw = f.dir_word;
                    match f.ck {
                        ckind::LIST => (bw, bw + i),
                        ckind::SET => continue,
                        _ => (bw, bw + 2 * i + 1),
                    }
                };
                visited += 1;
                if visited > max_nodes {
                    return Err(Error::ItemLimit);
                }
                let val = Val {
                    flat: *self,
                    base_word,
                    word_idx,
                };
                let slot = self.word(word_idx)?;
                let container = if (slot >> 28) == 0xC {
                    let ck = (slot >> 26) & 3;
                    let (d, c) = val.dir_bounds(ck)?;
                    Some((ck, d, c))
                } else if (slot >> 24) == (0xD0 | ext::WIDE) {
                    let (wk, _, _, _) = val.wide_desc()?;
                    if matches!(
                        wk,
                        wide_kind::LIST | wide_kind::SET | wide_kind::MAP | wide_kind::TAGGED
                    ) {
                        let ck = wk - 1;
                        let (d, c) = val.dir_bounds(ck)?;
                        Some((ck, d, c))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((ck, dir_word, count)) = container
                    && count > 0
                {
                    if ck != ckind::LIST
                        && let Some((eidx, _)) = self.find_index_entry(dir_word, ck)
                        && eidx >= batch_start
                        && eidx < batch_start + batch_len
                    {
                        let rel = eidx - batch_start;
                        matched[rel / 64] |= 1u64 << (rel % 64);
                    }
                    if ck != ckind::SET {
                        if depth >= cap {
                            return Err(Error::DepthLimit);
                        }
                        stack[depth] = VFrame {
                            ck,
                            dir_word,
                            count,
                            idx: 0,
                        };
                        depth += 1;
                    }
                }
            }

            for i in 0..batch_len {
                if ((matched[i / 64] >> (i % 64)) & 1) == 0 {
                    return Err(Error::Invalid);
                }
            }
            batch_start += 1024;
        }
        Ok(())
    }

    fn validate_leaf_slot(&self, base_word: usize, word_idx: usize, canonical: bool) -> Result<()> {
        let val = Val {
            flat: *self,
            base_word,
            word_idx,
        };
        let slot = self.word(word_idx)?;
        if (slot >> 31) == 0 || (slot >> 29) == 7 {
            return Ok(());
        }
        if (slot >> 30) == 2 {
            let _ = val.as_bytes()?;
            return Ok(());
        }
        if (slot >> 28) != 0xD {
            return Err(Error::Invalid);
        }
        let op = (slot >> 24) & 0xF;
        match op {
            ext::INLINE_B0 | ext::INLINE_B1 | ext::INLINE_B2 | ext::INLINE_B3 => {
                let len = op as usize;
                if len < 3 && ((slot & 0x00FF_FFFF) >> (len * 8)) != 0 {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            ext::NONE => {
                if slot != SLOT_NONE {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            ext::FALSE => {
                if slot != SLOT_FALSE {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            ext::TRUE => {
                if slot != SLOT_TRUE {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            ext::UINT_SLICE => {
                let _ = val.as_u64()?;
                Ok(())
            }
            ext::NEG_SLICE => {
                let _ = val.as_i64()?;
                Ok(())
            }
            ext::FLOAT_SLICE => match (slot >> 14) & 0x3FF {
                4 => {
                    let v = val.as_f32()?;
                    if canonical && v.is_nan() && v.to_bits() != CANONICAL_F32_NAN {
                        return Err(Error::Invalid);
                    }
                    Ok(())
                }
                8 => {
                    let v = val.as_f64()?;
                    if canonical && v.is_nan() && v.to_bits() != CANONICAL_F64_NAN {
                        return Err(Error::Invalid);
                    }
                    Ok(())
                }
                _ => Err(Error::Invalid),
            },
            ext::EXT_REF => {
                let _ = val.as_ext_ref()?;
                Ok(())
            }
            ext::VEC => {
                let _ = val.as_vec()?;
                Ok(())
            }
            ext::WIDE => {
                let (wk, _, _, len_or_cnt) = val.wide_desc()?;
                match wk {
                    wide_kind::SLICE => {
                        let _ = val.as_bytes()?;
                        Ok(())
                    }
                    wide_kind::UINT_SLICE => {
                        let _ = val.as_u64()?;
                        Ok(())
                    }
                    wide_kind::NEG_SLICE => {
                        let _ = val.as_i64()?;
                        Ok(())
                    }
                    wide_kind::FLOAT_SLICE => match len_or_cnt {
                        4 => {
                            let v = val.as_f32()?;
                            if canonical && v.is_nan() && v.to_bits() != CANONICAL_F32_NAN {
                                return Err(Error::Invalid);
                            }
                            Ok(())
                        }
                        8 => {
                            let v = val.as_f64()?;
                            if canonical && v.is_nan() && v.to_bits() != CANONICAL_F64_NAN {
                                return Err(Error::Invalid);
                            }
                            Ok(())
                        }
                        _ => Err(Error::Invalid),
                    },
                    wide_kind::VEC => {
                        let _ = val.as_vec()?;
                        Ok(())
                    }
                    _ => Err(Error::Invalid),
                }
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn validate_key_slot(&self, base_word: usize, word_idx: usize) -> Result<()> {
        let v = Val {
            flat: *self,
            base_word,
            word_idx,
        };
        match v.kind()? {
            Kind::Uint | Kind::Neg | Kind::Bytes | Kind::Bool => Ok(()),
            _ => Err(Error::InvalidKey),
        }
    }

    /// Encode the entire Part 2 buffer back to Part 1 wire bytes (100% deterministic, schema-free),
    /// enforcing default depth (`DEFAULT_MAX_DEPTH`) and visited-node (`DEFAULT_MAX_ITEMS`) limits
    /// against DAG subtree amplification.
    pub fn to_wire<S: Sink>(&self, enc: &mut Encoder<S>) -> Result<()> {
        self.root().to_wire(enc)
    }

    /// Encode the entire Part 2 buffer back to Part 1 wire bytes with explicit depth and
    /// visited-node budgets.
    pub fn to_wire_with_limits<S: Sink>(
        &self,
        enc: &mut Encoder<S>,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<()> {
        let max_bytes = self.data_bytes().len().saturating_mul(4).saturating_add(4096);
        self.root()
            .to_wire_with_ext_budgets(enc, &NoExt, max_depth, max_nodes, max_bytes)
    }

    /// Encode a root `LIST` buffer as an implicit Part 1 root `LIST` (items without outer `0xF1`/`0xFF`),
    /// sharing one visited-node (`DEFAULT_MAX_ITEMS`) and byte budget across all root items.
    pub fn to_wire_root<S: Sink>(&self, enc: &mut Encoder<S>) -> Result<()> {
        let root = self.root();
        let count = root.len()?;
        if root.kind()? != Kind::List {
            return Err(Error::TypeMismatch);
        }
        let max_bytes = self.data_bytes().len().saturating_mul(4).saturating_add(4096);
        let start_len = enc.len();
        let mut visited = 1usize; // root LIST itself
        for i in 0..count {
            let rem_bytes = max_bytes.saturating_sub(enc.len().saturating_sub(start_len));
            root.at(i)?.to_wire_with_ext_inner(
                enc,
                &NoExt,
                DEFAULT_MAX_DEPTH,
                DEFAULT_MAX_ITEMS,
                rem_bytes,
                &mut visited,
            )?;
        }
        Ok(())
    }
}

/// Lightweight `Copy` handle to one value inside a [`Flat`] buffer.
///
/// `base_word` is the enclosing directory's start word (`dir_word`) — or `word_idx` for a
/// root `SLOT_AT_PREV` scalar — from which this slot's backward `rel_words` is resolved.
#[derive(Clone, Copy, Debug)]
pub struct Val<'a> {
    flat: Flat<'a>,
    base_word: usize,
    word_idx: usize,
}

/// Decoded external buffer reference descriptor (`EXT_REF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtRef {
    pub buf_id: u32,
    pub off: u32,
    pub len: u32,
    pub sub_flags: u16,
}

impl<'a> Val<'a> {
    #[inline]
    pub const fn word_index(&self) -> usize {
        self.word_idx
    }

    #[inline]
    pub const fn base_word(&self) -> usize {
        self.base_word
    }

    #[inline]
    pub const fn val_pos(&self) -> (usize, usize) {
        (self.base_word, self.word_idx)
    }

    /// True when the backing buffer is validated/marked as canonical sorted order.
    #[inline]
    pub const fn is_sorted(&self) -> bool {
        self.flat.sorted
    }

    /// Length in bytes of the backing Part 2 `Flat` buffer.
    #[inline]
    pub fn flat_data_len(&self) -> usize {
        self.flat.data_bytes().len()
    }

    #[inline]
    pub fn slot(&self) -> Result<u32> {
        self.flat.word(self.word_idx)
    }

    /// Determine the logical value kind of this slot.
    pub fn kind(&self) -> Result<Kind> {
        let s = self.slot()?;
        if (s >> 31) == 0 {
            return Ok(Kind::Uint);
        }
        if (s >> 29) == 7 {
            return Ok(Kind::Neg);
        }
        if (s >> 30) == 2 {
            return Ok(Kind::Bytes);
        }
        if (s >> 28) == 0xC {
            return match (s >> 26) & 3 {
                ckind::LIST => Ok(Kind::List),
                ckind::SET => Ok(Kind::Set),
                ckind::MAP => Ok(Kind::Map),
                ckind::TAGGED => Ok(Kind::Tagged),
                _ => unreachable!(),
            };
        }
        // EXTENSION (0xD)
        match (s >> 24) & 0xF {
            ext::INLINE_B0 | ext::INLINE_B1 | ext::INLINE_B2 | ext::INLINE_B3 => Ok(Kind::Bytes),
            ext::EXT_REF => Ok(Kind::ExtRef),
            ext::VEC => Ok(Kind::Vec),
            ext::NEG_SLICE => Ok(Kind::Neg),
            ext::UINT_SLICE => Ok(Kind::Uint),
            ext::FLOAT_SLICE => match (s >> 14) & 0x3FF {
                4 => Ok(Kind::F32),
                8 => Ok(Kind::F64),
                _ => Err(Error::Invalid),
            },
            ext::NONE => Ok(Kind::None),
            ext::FALSE | ext::TRUE => Ok(Kind::Bool),
            ext::WIDE => {
                let (wk, _, _, len_or_cnt) = self.wide_desc()?;
                match wk {
                    wide_kind::SLICE => Ok(Kind::Bytes),
                    wide_kind::LIST => Ok(Kind::List),
                    wide_kind::SET => Ok(Kind::Set),
                    wide_kind::MAP => Ok(Kind::Map),
                    wide_kind::TAGGED => Ok(Kind::Tagged),
                    wide_kind::UINT_SLICE => Ok(Kind::Uint),
                    wide_kind::NEG_SLICE => Ok(Kind::Neg),
                    wide_kind::FLOAT_SLICE => match len_or_cnt {
                        4 => Ok(Kind::F32),
                        8 => Ok(Kind::F64),
                        _ => Err(Error::Invalid),
                    },
                    wide_kind::VEC => Ok(Kind::Vec),
                    _ => Err(Error::Invalid),
                }
            }
            _ => Err(Error::Unsupported),
        }
    }

    #[inline]
    pub fn is_none(&self) -> bool {
        self.slot() == Ok(SLOT_NONE)
    }

    /// Read a boolean (`SLOT_FALSE` / `SLOT_TRUE`).
    #[inline]
    pub fn as_bool(&self) -> Result<bool> {
        match self.slot()? {
            SLOT_FALSE => Ok(false),
            SLOT_TRUE => Ok(true),
            _ => Err(Error::TypeMismatch),
        }
    }

    fn backward_slice(
        &self,
        base_word: usize,
        rel_words: usize,
        byte_len: usize,
    ) -> Result<&'a [u8]> {
        if rel_words == 0 || rel_words > base_word {
            return Err(Error::Bounds);
        }
        let target_word = base_word - rel_words;
        let start = target_word.checked_mul(4).ok_or(Error::Bounds)?;
        let limit = base_word.checked_mul(4).ok_or(Error::Bounds)?;
        let end = start.checked_add(byte_len).ok_or(Error::Bounds)?;
        if end > limit {
            return Err(Error::Bounds);
        }
        self.flat.bytes.get(start..end).ok_or(Error::Bounds)
    }

    fn wide_desc(&self) -> Result<(u32, usize, usize, u32)> {
        let s = self.slot()?;
        if (s >> 24) != (0xD0 | ext::WIDE) {
            return Err(Error::TypeMismatch);
        }
        let rel = (s & 0x00FF_FFFF) as usize;
        if rel == 0 || rel > self.base_word {
            return Err(Error::Bounds);
        }
        let desc_word = self.base_word - rel;
        if desc_word + 3 > self.base_word {
            return Err(Error::Bounds);
        }
        let wk = self.flat.word(desc_word)?;
        let target_rel = self.flat.word(desc_word + 1)? as usize;
        let len_or_cnt = self.flat.word(desc_word + 2)?;
        let target_word = if len_or_cnt == 0
            && matches!(
                wk,
                wide_kind::LIST | wide_kind::SET | wide_kind::MAP | wide_kind::TAGGED
            ) {
            if target_rel != 0 {
                return Err(Error::Invalid);
            }
            0
        } else {
            if target_rel == 0 || target_rel > desc_word {
                return Err(Error::Bounds);
            }
            desc_word - target_rel
        };
        Ok((wk, desc_word, target_word, len_or_cnt))
    }

    fn dir_bounds(&self, expected_ck: u32) -> Result<(usize, usize)> {
        let s = self.slot()?;
        if self.word_idx == self.flat.n_words - 1 {
            // Special container root footer: directory immediately precedes footer (no rel_words).
            if (s >> 28) != 0xC || (s & ROOT_CONTAINER_RESERVED_MASK) != 0 {
                return Err(Error::Invalid);
            }
            let ck = (s >> 26) & 3;
            if ck != expected_ck {
                return Err(Error::TypeMismatch);
            }
            let count = (s & 0x000F_FFFF) as usize;
            if count == 0 {
                return Ok((0, 0));
            }
            let dir_words = if ck == ckind::MAP || ck == ckind::TAGGED {
                count.checked_mul(2).ok_or(Error::Bounds)?
            } else {
                count
            };
            let dir_word = self.word_idx.checked_sub(dir_words).ok_or(Error::Bounds)?;
            return Ok((dir_word, count));
        }
        if (s >> 28) == 0xC {
            let ck = (s >> 26) & 3;
            if ck != expected_ck {
                return Err(Error::TypeMismatch);
            }
            let rel = ((s >> 12) & 0x3FFF) as usize;
            let count = (s & 0x0FFF) as usize;
            if count == 0 {
                if rel != 0 {
                    return Err(Error::Invalid);
                }
                return Ok((0, 0));
            }
            if rel == 0 || rel > self.base_word {
                return Err(Error::Bounds);
            }
            let dir_word = self.base_word - rel;
            let dir_words = if ck == ckind::MAP || ck == ckind::TAGGED {
                count.checked_mul(2).ok_or(Error::Bounds)?
            } else {
                count
            };
            if dir_word.checked_add(dir_words).ok_or(Error::Bounds)? > self.base_word {
                return Err(Error::Bounds);
            }
            return Ok((dir_word, count));
        }
        if (s >> 24) == (0xD0 | ext::WIDE) {
            let (wk, desc_word, dir_word, cnt) = self.wide_desc()?;
            if wk != expected_ck + 1 {
                return Err(Error::TypeMismatch);
            }
            let count = cnt as usize;
            let dir_words = if expected_ck == ckind::MAP || expected_ck == ckind::TAGGED {
                count.checked_mul(2).ok_or(Error::Bounds)?
            } else {
                count
            };
            if count > 0 && dir_word.checked_add(dir_words).ok_or(Error::Bounds)? > desc_word {
                return Err(Error::Bounds);
            }
            return Ok((dir_word, count));
        }
        Err(Error::TypeMismatch)
    }

    fn primitive_slice(&self, expected_op: u32, expected_wide: u32) -> Result<&'a [u8]> {
        let s = self.slot()?;
        if (s >> 24) == (0xD0 | expected_op) {
            let blen = ((s >> 14) & 0x3FF) as usize;
            let rel = (s & 0x3FFF) as usize;
            return self.backward_slice(self.base_word, rel, blen);
        }
        if (s >> 24) == (0xD0 | ext::WIDE) {
            let (wk, desc_word, target_word, blen) = self.wide_desc()?;
            if wk != expected_wide {
                return Err(Error::TypeMismatch);
            }
            return self.backward_slice(desc_word, desc_word - target_word, blen as usize);
        }
        Err(Error::TypeMismatch)
    }

    /// Read an unsigned integer (`INLINE UINT` or `UINT_SLICE`).
    pub fn as_u64(&self) -> Result<u64> {
        let s = self.slot()?;
        if (s >> 31) == 0 {
            return Ok(s as u64);
        }
        decode_uint_slice(self.primitive_slice(ext::UINT_SLICE, wide_kind::UINT_SLICE)?)
    }

    /// Read a signed integer (`INLINE UINT` fitting in `i64`, `UINT_SLICE` fitting in `i64`,
    /// `INLINE NEG`, or `NEG_SLICE`).
    pub fn as_i64(&self) -> Result<i64> {
        let s = self.slot()?;
        if (s >> 31) == 0 {
            return Ok(s as i64);
        }
        if (s >> 29) == 7 {
            return Ok((s as i32) as i64);
        }
        if let Ok(raw) = self.primitive_slice(ext::NEG_SLICE, wide_kind::NEG_SLICE) {
            return decode_neg_slice(raw);
        }
        let u = decode_uint_slice(self.primitive_slice(ext::UINT_SLICE, wide_kind::UINT_SLICE)?)?;
        i64::try_from(u).map_err(|_| Error::Bounds)
    }

    /// Read an `F32` (`FLOAT_SLICE` with `byte_len == 4`).
    pub fn as_f32(&self) -> Result<f32> {
        let raw = self.primitive_slice(ext::FLOAT_SLICE, wide_kind::FLOAT_SLICE)?;
        if raw.len() != 4 {
            return Err(Error::TypeMismatch);
        }
        Ok(f32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    /// Read an `F64` (`FLOAT_SLICE` with `byte_len == 8`).
    pub fn as_f64(&self) -> Result<f64> {
        let raw = self.primitive_slice(ext::FLOAT_SLICE, wide_kind::FLOAT_SLICE)?;
        if raw.len() != 8 {
            return Err(Error::TypeMismatch);
        }
        Ok(f64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    /// Zero-copy raw byte slice (`INLINE_B0..B3`, `SLICE`, or `WIDE` slice).
    pub fn as_bytes(&self) -> Result<&'a [u8]> {
        let s = self.slot()?;
        if (s >> 26) == 0x34 {
            // 1101_00xx -> ext_op 0..=3 (INLINE_B0..INLINE_B3)
            let len = ((s >> 24) & 3) as usize;
            let off = self.word_idx * 4;
            return self.flat.bytes.get(off..off + len).ok_or(Error::Bounds);
        }
        if (s >> 30) == 2 {
            let rel = ((s >> 16) & 0x3FFF) as usize;
            let len = (s & 0xFFFF) as usize;
            if len < 4 {
                return Err(Error::Invalid);
            }
            return self.backward_slice(self.base_word, rel, len);
        }
        if (s >> 24) == (0xD0 | ext::WIDE) {
            let (wk, desc_word, target_word, len) = self.wide_desc()?;
            if wk != wide_kind::SLICE {
                return Err(Error::TypeMismatch);
            }
            return self.backward_slice(desc_word, desc_word - target_word, len as usize);
        }
        Err(Error::TypeMismatch)
    }

    /// Read an `EXT_REF` descriptor (`buf_id`, `off`, `len`, `sub_flags`).
    pub fn as_ext_ref(&self) -> Result<ExtRef> {
        let s = self.slot()?;
        if (s >> 24) != (0xD0 | ext::EXT_REF) {
            return Err(Error::TypeMismatch);
        }
        let sub_flags = ((s >> 14) & 0x3FF) as u16;
        let rel = (s & 0x3FFF) as usize;
        if rel == 0 || rel > self.base_word {
            return Err(Error::Bounds);
        }
        let desc_word = self.base_word - rel;
        if desc_word + 3 > self.base_word {
            return Err(Error::Bounds);
        }
        Ok(ExtRef {
            buf_id: self.flat.word(desc_word)?,
            off: self.flat.word(desc_word + 1)?,
            len: self.flat.word(desc_word + 2)?,
            sub_flags,
        })
    }

    /// Resolve an `EXT_REF` through `ext` into a borrowed byte slice.
    pub fn resolve_ext<'b>(&self, ext_tbl: &'b impl ExtTable) -> Result<&'b [u8]> {
        let r = self.as_ext_ref()?;
        ext_tbl
            .resolve(r.buf_id, r.off, r.len, r.sub_flags)
            .ok_or(Error::Bounds)
    }

    /// Read a `VEC` descriptor (12 B = 3 words: `{ data_rel_words, count, stride }`)
    /// as `(stride, count, raw_bytes)`. Supports full `u32` `stride` and `count` (and `WIDE` reach).
    pub fn as_vec(&self) -> Result<(u32, u32, &'a [u8])> {
        let s = self.slot()?;
        let desc_word = if (s >> 24) == (0xD0 | ext::VEC) {
            let rel = (s & 0x3FFF) as usize;
            if rel == 0 || rel > self.base_word {
                return Err(Error::Bounds);
            }
            let d = self.base_word - rel;
            if d + 3 > self.base_word {
                return Err(Error::Bounds);
            }
            d
        } else if (s >> 24) == (0xD0 | ext::WIDE) {
            let (wk, wide_word, target_word, _) = self.wide_desc()?;
            if wk != wide_kind::VEC {
                return Err(Error::TypeMismatch);
            }
            if target_word + 3 > wide_word {
                return Err(Error::Bounds);
            }
            target_word
        } else {
            return Err(Error::TypeMismatch);
        };
        let data_rel = self.flat.word(desc_word)? as usize;
        let count = self.flat.word(desc_word + 1)?;
        let stride = self.flat.word(desc_word + 2)?;
        if stride == 0 {
            return Err(Error::Invalid);
        }
        let total = (stride as usize)
            .checked_mul(count as usize)
            .ok_or(Error::Bounds)?;
        if total == 0 {
            if data_rel != 0 {
                return Err(Error::Invalid);
            }
            return Ok((stride, count, &[]));
        }
        let raw = self.backward_slice(desc_word, data_rel, total)?;
        Ok((stride, count, raw))
    }

    /// Element count for `LIST`, `VEC`, `TAGGED`, `MAP`, or `SET`.
    pub fn len(&self) -> Result<usize> {
        match self.kind()? {
            Kind::List => Ok(self.dir_bounds(ckind::LIST)?.1),
            Kind::Set => Ok(self.dir_bounds(ckind::SET)?.1),
            Kind::Map => Ok(self.dir_bounds(ckind::MAP)?.1),
            Kind::Tagged => Ok(self.dir_bounds(ckind::TAGGED)?.1),
            Kind::Vec => Ok(self.as_vec()?.1 as usize),
            _ => Err(Error::TypeMismatch),
        }
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    /// O(1) positional access in `LIST` or `SET`.
    pub fn at(&self, idx: usize) -> Result<Val<'a>> {
        let (dir_word, count) = match self.kind()? {
            Kind::List => self.dir_bounds(ckind::LIST)?,
            Kind::Set => self.dir_bounds(ckind::SET)?,
            _ => return Err(Error::TypeMismatch),
        };
        if idx >= count {
            return Err(Error::Bounds);
        }
        Ok(Val {
            flat: self.flat,
            base_word: dir_word,
            word_idx: dir_word + idx,
        })
    }

    /// O(1) raw element slice inside `VEC`.
    pub fn vec_at(&self, idx: usize) -> Result<&'a [u8]> {
        let (stride, count, raw) = self.as_vec()?;
        if idx >= count as usize {
            return Err(Error::Bounds);
        }
        let start = idx * (stride as usize);
        Ok(&raw[start..start + stride as usize])
    }

    /// O(1) indexed pair access in `MAP` or `TAGGED` (returns `(key, val)`).
    pub fn pair_at(&self, idx: usize) -> Result<(Val<'a>, Val<'a>)> {
        let (dir_word, count) = match self.kind()? {
            Kind::Map => self.dir_bounds(ckind::MAP)?,
            Kind::Tagged => self.dir_bounds(ckind::TAGGED)?,
            _ => return Err(Error::TypeMismatch),
        };
        if idx >= count {
            return Err(Error::Bounds);
        }
        let kw = dir_word + 2 * idx;
        Ok((
            Val {
                flat: self.flat,
                base_word: dir_word,
                word_idx: kw,
            },
            Val {
                flat: self.flat,
                base_word: dir_word,
                word_idx: kw + 1,
            },
        ))
    }

    /// True when this container (`SET`/`MAP`/`TAGGED`) has an O(1) hash index entry.
    pub fn is_indexed(&self) -> bool {
        let Ok(kind) = self.kind() else {
            return false;
        };
        let ck = match kind {
            Kind::Set => ckind::SET,
            Kind::Map => ckind::MAP,
            Kind::Tagged => ckind::TAGGED,
            _ => return false,
        };
        let Ok((dir_word, count)) = self.dir_bounds(ck) else {
            return false;
        };
        count > 0 && self.flat.find_index_entry(dir_word, ck).is_some()
    }

    /// Field tag lookup (`1..=MAX_TAG`):
    /// - `TAGGED`: linear scan for `<= 8` entries or unsorted/unindexed buffers; O(1) hash when
    ///   indexed (`ROOT_FLAG_INDEXED`); O(log N) `u32` binary search when sorted (`ROOT_FLAG_SORTED`).
    /// - `LIST` (positional `TYPE_TUPLE` projection): O(1) at `idx = tag - 1` (`None` if out of range
    ///   or `SLOT_NONE`).
    ///
    /// **Untrusted buffers:** Call [`Flat::validate_all`] (or [`Flat::from_bytes_validated`])
    /// first; binary search and hash lookup trust footer metadata unless validated.
    pub fn tag(&self, tag: u32) -> Result<Option<Val<'a>>> {
        if tag == 0 || tag > MAX_TAG {
            return Err(Error::TagOrder);
        }
        match self.kind()? {
            Kind::List => {
                let (dir_word, count) = self.dir_bounds(ckind::LIST)?;
                let idx = (tag - 1) as usize;
                if idx >= count {
                    return Ok(None);
                }
                let v = Val {
                    flat: self.flat,
                    base_word: dir_word,
                    word_idx: dir_word + idx,
                };
                if v.is_none() { Ok(None) } else { Ok(Some(v)) }
            }
            Kind::Tagged => {
                let (dir_word, count) = self.dir_bounds(ckind::TAGGED)?;
                if count > LINEAR_SCAN_MAX {
                    if let Some((_, entry)) = self.flat.find_index_entry(dir_word, ckind::TAGGED) {
                        return self.hash_find_tag(&entry, dir_word, count, tag);
                    }
                    if self.flat.sorted {
                        let mut lo = 0usize;
                        let mut hi = count;
                        while lo < hi {
                            let mid = lo + (hi - lo) / 2;
                            let w = self.flat.word(dir_word + 2 * mid)?;
                            if (w >> 31) != 0 || w == 0 || w > MAX_TAG {
                                return Err(Error::TagOrder);
                            }
                            match w.cmp(&tag) {
                                Ordering::Equal => {
                                    return Ok(Some(Val {
                                        flat: self.flat,
                                        base_word: dir_word,
                                        word_idx: dir_word + 2 * mid + 1,
                                    }));
                                }
                                Ordering::Less => lo = mid + 1,
                                Ordering::Greater => hi = mid,
                            }
                        }
                        return Ok(None);
                    }
                }
                let mut found = None;
                for i in 0..count {
                    let w = self.flat.word(dir_word + 2 * i)?;
                    if (w >> 31) != 0 || w == 0 || w > MAX_TAG {
                        return Err(Error::TagOrder);
                    }
                    if w == tag {
                        found = Some(Val {
                            flat: self.flat,
                            base_word: dir_word,
                            word_idx: dir_word + 2 * i + 1,
                        });
                    }
                }
                Ok(found)
            }
            _ => Err(Error::TypeMismatch),
        }
    }

    /// Lookup by signed integer key in `MAP` (O(1) hash when indexed, binary search when `ROOT_FLAG_SORTED`).
    /// Validate untrusted buffers with [`Flat::validate_all`] first.
    pub fn get_int(&self, key: i64) -> Result<Option<Val<'a>>> {
        if key >= 0 {
            self.map_find(LookupKey::Uint(key as u64))
        } else {
            self.map_find(LookupKey::Neg(key))
        }
    }

    /// Lookup by unsigned integer key in `MAP` (O(1) hash when indexed, binary search when `ROOT_FLAG_SORTED`).
    /// Validate untrusted buffers with [`Flat::validate_all`] first.
    pub fn get_uint(&self, key: u64) -> Result<Option<Val<'a>>> {
        self.map_find(LookupKey::Uint(key))
    }

    /// Lookup by byte/UTF-8 key in `MAP` (O(1) hash when indexed, binary search when `ROOT_FLAG_SORTED`).
    /// Validate untrusted buffers with [`Flat::validate_all`] first.
    pub fn get_bytes(&self, key: &[u8]) -> Result<Option<Val<'a>>> {
        self.map_find(LookupKey::Bytes(key))
    }

    /// Lookup by boolean key in `MAP`.
    pub fn get_bool(&self, key: bool) -> Result<Option<Val<'a>>> {
        self.map_find(LookupKey::Bool(key))
    }

    /// Membership test in `SET` (O(1) hash when indexed, binary search when `ROOT_FLAG_SORTED`).
    /// Validate untrusted buffers with [`Flat::validate_all`] first.
    pub fn contains_int(&self, key: i64) -> Result<bool> {
        if key >= 0 {
            self.set_has(LookupKey::Uint(key as u64))
        } else {
            self.set_has(LookupKey::Neg(key))
        }
    }

    /// Membership test in `SET` (O(1) hash when indexed, binary search when `ROOT_FLAG_SORTED`).
    /// Validate untrusted buffers with [`Flat::validate_all`] first.
    pub fn contains_uint(&self, key: u64) -> Result<bool> {
        self.set_has(LookupKey::Uint(key))
    }

    /// Membership test in `SET` (O(1) hash when indexed, binary search when `ROOT_FLAG_SORTED`).
    /// Validate untrusted buffers with [`Flat::validate_all`] first.
    pub fn contains_bytes(&self, key: &[u8]) -> Result<bool> {
        self.set_has(LookupKey::Bytes(key))
    }

    /// Membership test by boolean element in `SET`.
    pub fn contains_bool(&self, key: bool) -> Result<bool> {
        self.set_has(LookupKey::Bool(key))
    }

    fn hash_find_tag(
        &self,
        entry: &IndexEntry,
        dir_word: usize,
        count: usize,
        tag: u32,
    ) -> Result<Option<Val<'a>>> {
        if entry.hash_algo != hash_algo::MURMUR3_32 {
            return Err(Error::Unsupported);
        }
        let b = entry.bucket_count()?;
        let mask = b - 1;
        let h = hash_lookup_key(LookupKey::Uint(tag as u64), entry.seed);
        let start = (h as usize) & mask;
        let max_psl = (entry.max_psl as usize).min(b - 1);
        let base_byte = entry.table_off.checked_mul(4).ok_or(Error::Bounds)?;
        for step in 0..=max_psl {
            let pos = (start + step) & mask;
            let (fp_match, dir_idx) = match entry.index_kind {
                index_kind::HASH_IDX_U16 => {
                    let pos_byte = pos.checked_mul(2).and_then(|d| base_byte.checked_add(d)).ok_or(Error::Bounds)?;
                    let bucket = self.flat.index_u16(pos_byte)?;
                    if bucket == 0 {
                        return Ok(None);
                    }
                    let (fp, dir_idx) = unpack_bucket_checked(bucket as u32, true)?;
                    let exp = (h >> 28) & 0xF;
                    (fp == exp, dir_idx)
                }
                index_kind::HASH_IDX_U32 => {
                    let word_idx = entry.table_off.checked_add(pos).ok_or(Error::Bounds)?;
                    let bucket = self.flat.index_word(word_idx)?;
                    if bucket == 0 {
                        return Ok(None);
                    }
                    let (fp, dir_idx) = unpack_bucket_checked(bucket, false)?;
                    let exp = h >> 24;
                    (fp == exp, dir_idx)
                }
                _ => return Err(Error::Unsupported),
            };
            if fp_match {
                if dir_idx >= count {
                    return Err(Error::Bounds);
                }
                let w = self.flat.word(dir_word + 2 * dir_idx)?;
                if (w >> 31) != 0 || w == 0 || w > MAX_TAG {
                    return Err(Error::TagOrder);
                }
                if w == tag {
                    return Ok(Some(Val {
                        flat: self.flat,
                        base_word: dir_word,
                        word_idx: dir_word + 2 * dir_idx + 1,
                    }));
                }
            }
        }
        Ok(None)
    }

    fn hash_find_slot(
        &self,
        entry: &IndexEntry,
        dir_word: usize,
        count: usize,
        stride: usize,
        key: LookupKey<'_>,
    ) -> Result<Option<usize>> {
        if entry.hash_algo != hash_algo::MURMUR3_32 {
            return Err(Error::Unsupported);
        }
        let b = entry.bucket_count()?;
        let mask = b - 1;
        let h = hash_lookup_key(key, entry.seed);
        let start = (h as usize) & mask;
        let max_psl = (entry.max_psl as usize).min(b - 1);
        let base_byte = entry.table_off.checked_mul(4).ok_or(Error::Bounds)?;
        for step in 0..=max_psl {
            let pos = (start + step) & mask;
            let (fp_match, dir_idx) = match entry.index_kind {
                index_kind::HASH_IDX_U16 => {
                    let pos_byte = pos.checked_mul(2).and_then(|d| base_byte.checked_add(d)).ok_or(Error::Bounds)?;
                    let bucket = self.flat.index_u16(pos_byte)?;
                    if bucket == 0 {
                        return Ok(None);
                    }
                    let (fp, dir_idx) = unpack_bucket_checked(bucket as u32, true)?;
                    let exp = (h >> 28) & 0xF;
                    (fp == exp, dir_idx)
                }
                index_kind::HASH_IDX_U32 => {
                    let word_idx = entry.table_off.checked_add(pos).ok_or(Error::Bounds)?;
                    let bucket = self.flat.index_word(word_idx)?;
                    if bucket == 0 {
                        return Ok(None);
                    }
                    let (fp, dir_idx) = unpack_bucket_checked(bucket, false)?;
                    let exp = h >> 24;
                    (fp == exp, dir_idx)
                }
                _ => return Err(Error::Unsupported),
            };
            if fp_match {
                if dir_idx >= count {
                    return Err(Error::Bounds);
                }
                let kv = Val {
                    flat: self.flat,
                    base_word: dir_word,
                    word_idx: dir_word + stride * dir_idx,
                };
                if compare_val_to_lookup(kv, key)? == Ordering::Equal {
                    return Ok(Some(dir_idx));
                }
            }
        }
        Ok(None)
    }

    fn map_find(&self, key: LookupKey<'_>) -> Result<Option<Val<'a>>> {
        let (dir_word, count) = self.dir_bounds(ckind::MAP)?;
        if count > LINEAR_SCAN_MAX {
            if let Some((_, entry)) = self.flat.find_index_entry(dir_word, ckind::MAP) {
                return Ok(
                    self.hash_find_slot(&entry, dir_word, count, 2, key)?
                        .map(|idx| Val {
                            flat: self.flat,
                            base_word: dir_word,
                            word_idx: dir_word + 2 * idx + 1,
                        }),
                );
            }
            if self.flat.sorted {
                let mut lo = 0usize;
                let mut hi = count;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let kv = Val {
                        flat: self.flat,
                        base_word: dir_word,
                        word_idx: dir_word + 2 * mid,
                    };
                    match compare_val_to_lookup(kv, key)? {
                        Ordering::Equal => {
                            return Ok(Some(Val {
                                flat: self.flat,
                                base_word: dir_word,
                                word_idx: dir_word + 2 * mid + 1,
                            }));
                        }
                        Ordering::Less => lo = mid + 1,
                        Ordering::Greater => hi = mid,
                    }
                }
                return Ok(None);
            }
        }
        let mut found = None;
        for i in 0..count {
            let kv = Val {
                flat: self.flat,
                base_word: dir_word,
                word_idx: dir_word + 2 * i,
            };
            if compare_val_to_lookup(kv, key)? == Ordering::Equal {
                found = Some(Val {
                    flat: self.flat,
                    base_word: dir_word,
                    word_idx: dir_word + 2 * i + 1,
                });
            }
        }
        Ok(found)
    }

    fn set_has(&self, key: LookupKey<'_>) -> Result<bool> {
        let (dir_word, count) = self.dir_bounds(ckind::SET)?;
        if count > LINEAR_SCAN_MAX {
            if let Some((_, entry)) = self.flat.find_index_entry(dir_word, ckind::SET) {
                return Ok(self
                    .hash_find_slot(&entry, dir_word, count, 1, key)?
                    .is_some());
            }
            if self.flat.sorted {
                let mut lo = 0usize;
                let mut hi = count;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let iv = Val {
                        flat: self.flat,
                        base_word: dir_word,
                        word_idx: dir_word + mid,
                    };
                    match compare_val_to_lookup(iv, key)? {
                        Ordering::Equal => return Ok(true),
                        Ordering::Less => lo = mid + 1,
                        Ordering::Greater => hi = mid,
                    }
                }
                return Ok(false);
            }
        }
        for i in 0..count {
            let iv = Val {
                flat: self.flat,
                base_word: dir_word,
                word_idx: dir_word + i,
            };
            if compare_val_to_lookup(iv, key)? == Ordering::Equal {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Evaluate a compiled XPath-style [`PathStep`] chain iteratively (zero recursion).
    /// Returns `Ok(None)` when an optional tag/key/set element or in-range index is absent.
    ///
    /// - [`PathStep::Index`] indexes slot-based sequences (`LIST` and `SET`). `VEC` arrays store
    ///   packed fixed-stride raw bytes without per-element slot words, so navigate to the `VEC`
    ///   value and call [`Val::vec_at`] to read element slices.
    /// - Validate untrusted buffers with [`Flat::validate_all`] first so `ROOT_FLAG_SORTED`
    ///   binary searches cannot return false-absent results.
    pub fn eval_path(&self, steps: &[PathStep<'_>]) -> Result<Option<Val<'a>>> {
        let mut cur = *self;
        for &step in steps {
            match step {
                PathStep::Index(i) => {
                    let (dir_word, count) = match cur.kind()? {
                        Kind::List => cur.dir_bounds(ckind::LIST)?,
                        Kind::Set => cur.dir_bounds(ckind::SET)?,
                        _ => return Err(Error::TypeMismatch),
                    };
                    let idx = if i < 0 {
                        let neg = i.unsigned_abs() as usize;
                        if neg > count {
                            return Ok(None);
                        }
                        count - neg
                    } else {
                        i as usize
                    };
                    if idx >= count {
                        return Ok(None);
                    }
                    cur = Val {
                        flat: cur.flat,
                        base_word: dir_word,
                        word_idx: dir_word + idx,
                    };
                }
                PathStep::Tag(t) => match cur.tag(t)? {
                    Some(v) => cur = v,
                    None => return Ok(None),
                },
                PathStep::KeyInt(k) => match cur.get_int(k)? {
                    Some(v) => cur = v,
                    None => return Ok(None),
                },
                PathStep::KeyUint(k) => match cur.get_uint(k)? {
                    Some(v) => cur = v,
                    None => return Ok(None),
                },
                PathStep::KeyBytes(k) => match cur.get_bytes(k)? {
                    Some(v) => cur = v,
                    None => return Ok(None),
                },
                PathStep::HasInt(k) => {
                    return if cur.contains_int(k)? {
                        Ok(Some(cur))
                    } else {
                        Ok(None)
                    };
                }
                PathStep::HasUint(k) => {
                    return if cur.contains_uint(k)? {
                        Ok(Some(cur))
                    } else {
                        Ok(None)
                    };
                }
                PathStep::HasBytes(k) => {
                    return if cur.contains_bytes(k)? {
                        Ok(Some(cur))
                    } else {
                        Ok(None)
                    };
                }
            }
        }
        Ok(Some(cur))
    }

    /// Encode this value (or subtree) back to Part 1 wire format iteratively (zero recursion,
    /// deterministic, schema-free).
    ///
    /// **Exception:** Local-only `EXT_REF` slots return [`Error::Unsupported`]; use
    /// [`Val::to_wire_with_ext`] to materialize raw `EXT_REF` slices from an [`ExtTable`].
    pub fn to_wire<S: Sink>(self, enc: &mut Encoder<S>) -> Result<()> {
        let max_bytes = self.flat_data_len().saturating_mul(4).saturating_add(4096);
        self.to_wire_with_ext_budgets(enc, &NoExt, DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, max_bytes)
    }

    /// Iterative Part 2 -> Part 1 encoder that materializes `EXT_REF` (`ext_sub::RAW_BYTES`)
    /// through `ext_tbl` (zero recursion), bounded by [`DEFAULT_MAX_DEPTH`],
    /// [`DEFAULT_MAX_ITEMS`] visited nodes, and an output byte ceiling against DAG amplification.
    pub fn to_wire_with_ext<S: Sink, E: ExtTable>(
        self,
        enc: &mut Encoder<S>,
        ext_tbl: &E,
    ) -> Result<()> {
        self.to_wire_with_ext_limits(enc, ext_tbl, DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS)
    }

    /// Iterative Part 2 -> Part 1 encoder with explicit `max_depth` and `max_nodes` budgets.
    pub fn to_wire_with_ext_limits<S: Sink, E: ExtTable>(
        self,
        enc: &mut Encoder<S>,
        ext_tbl: &E,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<()> {
        let max_bytes = self
            .flat_data_len()
            .saturating_mul(4)
            .saturating_add(16 * 1024 * 1024);
        self.to_wire_with_ext_budgets(enc, ext_tbl, max_depth, max_nodes, max_bytes)
    }

    /// Iterative Part 2 -> Part 1 encoder with explicit `max_depth`, `max_nodes`, and `max_bytes` budgets.
    pub fn to_wire_with_ext_budgets<S: Sink, E: ExtTable>(
        self,
        enc: &mut Encoder<S>,
        ext_tbl: &E,
        max_depth: usize,
        max_nodes: usize,
        max_bytes: usize,
    ) -> Result<()> {
        let mut visited = 0usize;
        self.to_wire_with_ext_inner(enc, ext_tbl, max_depth, max_nodes, max_bytes, &mut visited)
    }

    fn to_wire_with_ext_inner<S: Sink, E: ExtTable>(
        self,
        enc: &mut Encoder<S>,
        ext_tbl: &E,
        max_depth: usize,
        max_nodes: usize,
        max_bytes: usize,
        visited: &mut usize,
    ) -> Result<()> {
        #[derive(Clone, Copy)]
        enum WKind {
            List,
            Set,
            Map,
            Tagged,
        }
        #[derive(Clone, Copy)]
        struct WFrame {
            kind: WKind,
            dir_word: usize,
            count: usize,
            idx: usize,
            in_val: bool,
            prev_tag: u32,
        }

        let start_len = enc.len();
        let cap = max_depth.min(DEFAULT_MAX_DEPTH);
        let mut stack = [WFrame {
            kind: WKind::List,
            dir_word: 0,
            count: 0,
            idx: 0,
            in_val: false,
            prev_tag: 0,
        }; DEFAULT_MAX_DEPTH];
        let mut depth = 0usize;
        let mut pending = Some(self);

        loop {
            let cur = if let Some(v) = pending.take() {
                v
            } else {
                if depth == 0 {
                    return Ok(());
                }
                let f = &mut stack[depth - 1];
                if f.idx >= f.count {
                    if enc.len().saturating_sub(start_len).saturating_add(1) > max_bytes {
                        return Err(Error::ItemLimit);
                    }
                    enc.end()?;
                    depth -= 1;
                    continue;
                }
                match f.kind {
                    WKind::List | WKind::Set => {
                        let w = f.dir_word + f.idx;
                        f.idx += 1;
                        Val {
                            flat: self.flat,
                            base_word: f.dir_word,
                            word_idx: w,
                        }
                    }
                    WKind::Map => {
                        let kw = f.dir_word + 2 * f.idx;
                        if !f.in_val {
                            f.in_val = true;
                            Val {
                                flat: self.flat,
                                base_word: f.dir_word,
                                word_idx: kw,
                            }
                        } else {
                            f.in_val = false;
                            f.idx += 1;
                            Val {
                                flat: self.flat,
                                base_word: f.dir_word,
                                word_idx: kw + 1,
                            }
                        }
                    }
                    WKind::Tagged => {
                        let tw = f.dir_word + 2 * f.idx;
                        f.idx += 1;
                        let raw = self.flat.word(tw)?;
                        if (raw >> 31) != 0 || raw == 0 || raw > MAX_TAG {
                            return Err(Error::TagOrder);
                        }
                        *visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
                        if *visited > max_nodes {
                            return Err(Error::ItemLimit);
                        }
                        f.prev_tag = raw;
                        enc.u64(raw as u64)?;
                        if enc.len().saturating_sub(start_len) > max_bytes {
                            return Err(Error::ItemLimit);
                        }
                        Val {
                            flat: self.flat,
                            base_word: f.dir_word,
                            word_idx: tw + 1,
                        }
                    }
                }
            };

            *visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
            if *visited > max_nodes {
                return Err(Error::ItemLimit);
            }

            match cur.kind()? {
                Kind::Uint => enc.u64(cur.as_u64()?)?,
                Kind::Neg => enc.i64(cur.as_i64()?)?,
                Kind::F32 => enc.f32(cur.as_f32()?)?,
                Kind::F64 => enc.f64(cur.as_f64()?)?,
                Kind::Bytes => {
                    let b = cur.as_bytes()?;
                    if enc
                        .len()
                        .saturating_sub(start_len)
                        .saturating_add(5)
                        .saturating_add(b.len())
                        > max_bytes
                    {
                        return Err(Error::ItemLimit);
                    }
                    enc.bytes(b)?;
                }
                Kind::None => enc.none()?,
                Kind::Bool => enc.bool(cur.as_bool()?)?,
                Kind::Vec => {
                    let (stride, count, raw) = cur.as_vec()?;
                    if enc
                        .len()
                        .saturating_sub(start_len)
                        .saturating_add(11)
                        .saturating_add(raw.len())
                        > max_bytes
                    {
                        return Err(Error::ItemLimit);
                    }
                    enc.vec(stride, count, raw)?;
                }
                Kind::ExtRef => {
                    let r = cur.as_ext_ref()?;
                    if r.sub_flags != ext_sub::RAW_BYTES {
                        return Err(Error::Unsupported);
                    }
                    let raw = ext_tbl
                        .resolve(r.buf_id, r.off, r.len, r.sub_flags)
                        .ok_or(Error::Unsupported)?;
                    if enc
                        .len()
                        .saturating_sub(start_len)
                        .saturating_add(5)
                        .saturating_add(raw.len())
                        > max_bytes
                    {
                        return Err(Error::ItemLimit);
                    }
                    enc.bytes(raw)?;
                }
                Kind::List => {
                    let (dir_word, count) = cur.dir_bounds(ckind::LIST)?;
                    enc.begin_list()?;
                    if count == 0 {
                        enc.end()?;
                    } else {
                        if depth >= cap {
                            return Err(Error::DepthLimit);
                        }
                        stack[depth] = WFrame {
                            kind: WKind::List,
                            dir_word,
                            count,
                            idx: 0,
                            in_val: false,
                            prev_tag: 0,
                        };
                        depth += 1;
                    }
                }
                Kind::Set => {
                    let (dir_word, count) = cur.dir_bounds(ckind::SET)?;
                    enc.begin_set()?;
                    if count == 0 {
                        enc.end()?;
                    } else {
                        if depth >= cap {
                            return Err(Error::DepthLimit);
                        }
                        stack[depth] = WFrame {
                            kind: WKind::Set,
                            dir_word,
                            count,
                            idx: 0,
                            in_val: false,
                            prev_tag: 0,
                        };
                        depth += 1;
                    }
                }
                Kind::Map => {
                    let (dir_word, count) = cur.dir_bounds(ckind::MAP)?;
                    enc.begin_map()?;
                    if count == 0 {
                        enc.end()?;
                    } else {
                        if depth >= cap {
                            return Err(Error::DepthLimit);
                        }
                        stack[depth] = WFrame {
                            kind: WKind::Map,
                            dir_word,
                            count,
                            idx: 0,
                            in_val: false,
                            prev_tag: 0,
                        };
                        depth += 1;
                    }
                }
                Kind::Tagged => {
                    let (dir_word, count) = cur.dir_bounds(ckind::TAGGED)?;
                    enc.begin_tagged()?;
                    if count == 0 {
                        enc.end()?;
                    } else {
                        if depth >= cap {
                            return Err(Error::DepthLimit);
                        }
                        stack[depth] = WFrame {
                            kind: WKind::Tagged,
                            dir_word,
                            count,
                            idx: 0,
                            in_val: false,
                            prev_tag: 0,
                        };
                        depth += 1;
                    }
                }
            }
            if enc.len().saturating_sub(start_len) > max_bytes {
                return Err(Error::ItemLimit);
            }
        }
    }
}

fn decode_uint_slice(raw: &[u8]) -> Result<u64> {
    match raw.len() {
        4 => {
            let v = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
            if v < (1u64 << 31) {
                return Err(Error::Invalid);
            }
            Ok(v)
        }
        8 => {
            let v = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            if v <= u32::MAX as u64 {
                return Err(Error::Invalid);
            }
            Ok(v)
        }
        _ => Err(Error::Invalid),
    }
}

fn decode_neg_slice(raw: &[u8]) -> Result<i64> {
    match raw.len() {
        4 => {
            let v = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64;
            if v >= -(1i64 << 29) {
                return Err(Error::Invalid);
            }
            Ok(v)
        }
        8 => {
            let v = i64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            if v >= i32::MIN as i64 {
                return Err(Error::Invalid);
            }
            Ok(v)
        }
        _ => Err(Error::Invalid),
    }
}

/// Portable 32-bit word MurmurHash3 (`MurmurHash3_x86_32`, 32-bit ALU ops only).
///
/// Identical across RV32, Xtensa, GPU (SPIR-V/WGSL/CUDA), and x86_64/arm64.
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let mut i = 0usize;
    while i + 4 <= data.len() {
        let mut k = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
        i += 4;
    }
    let mut tail = 0u32;
    let rem = data.len() - i;
    if rem >= 3 {
        tail |= (data[i + 2] as u32) << 16;
    }
    if rem >= 2 {
        tail |= (data[i + 1] as u32) << 8;
    }
    if rem >= 1 {
        tail |= data[i] as u32;
        tail = tail.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= tail;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

#[derive(Clone, Copy)]
enum LookupKey<'a> {
    Neg(i64),
    Uint(u64),
    Bytes(&'a [u8]),
    Bool(bool),
}

#[inline]
pub(crate) fn domain_seed(seed: u32, kind_tag: u32) -> u32 {
    seed.wrapping_add(kind_tag.wrapping_mul(0x9e37_79b9))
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

fn hash_val_key(v: Val<'_>, seed: u32) -> Result<u32> {
    match v.kind()? {
        Kind::Neg => Ok(hash_lookup_key(LookupKey::Neg(v.as_i64()?), seed)),
        Kind::Uint => Ok(hash_lookup_key(LookupKey::Uint(v.as_u64()?), seed)),
        Kind::Bytes => Ok(hash_lookup_key(LookupKey::Bytes(v.as_bytes()?), seed)),
        Kind::Bool => Ok(hash_lookup_key(LookupKey::Bool(v.as_bool()?), seed)),
        _ => Err(Error::InvalidKey),
    }
}

fn compare_val_to_lookup(v: Val<'_>, k: LookupKey<'_>) -> Result<Ordering> {
    match (v.kind()?, k) {
        (Kind::Neg, LookupKey::Neg(b)) => Ok(v.as_i64()?.cmp(&b)),
        (Kind::Neg, LookupKey::Uint(_) | LookupKey::Bytes(_) | LookupKey::Bool(_)) => {
            Ok(Ordering::Less)
        }
        (Kind::Uint, LookupKey::Neg(_)) => Ok(Ordering::Greater),
        (Kind::Uint, LookupKey::Uint(b)) => Ok(v.as_u64()?.cmp(&b)),
        (Kind::Uint, LookupKey::Bytes(_) | LookupKey::Bool(_)) => Ok(Ordering::Less),
        (Kind::Bytes, LookupKey::Neg(_) | LookupKey::Uint(_)) => Ok(Ordering::Greater),
        (Kind::Bytes, LookupKey::Bytes(b)) => Ok(v.as_bytes()?.cmp(b)),
        (Kind::Bytes, LookupKey::Bool(_)) => Ok(Ordering::Less),
        (Kind::Bool, LookupKey::Neg(_) | LookupKey::Uint(_) | LookupKey::Bytes(_)) => {
            Ok(Ordering::Greater)
        }
        (Kind::Bool, LookupKey::Bool(b)) => Ok(v.as_bool()?.cmp(&b)),
        _ => Err(Error::InvalidKey),
    }
}

fn compare_keys(a: Val<'_>, b: Val<'_>) -> Result<Ordering> {
    match (a.kind()?, b.kind()?) {
        (Kind::Neg, Kind::Neg) => Ok(a.as_i64()?.cmp(&b.as_i64()?)),
        (Kind::Neg, Kind::Uint | Kind::Bytes | Kind::Bool) => Ok(Ordering::Less),
        (Kind::Uint, Kind::Neg) => Ok(Ordering::Greater),
        (Kind::Uint, Kind::Uint) => Ok(a.as_u64()?.cmp(&b.as_u64()?)),
        (Kind::Uint, Kind::Bytes | Kind::Bool) => Ok(Ordering::Less),
        (Kind::Bytes, Kind::Neg | Kind::Uint) => Ok(Ordering::Greater),
        (Kind::Bytes, Kind::Bytes) => Ok(a.as_bytes()?.cmp(b.as_bytes()?)),
        (Kind::Bytes, Kind::Bool) => Ok(Ordering::Less),
        (Kind::Bool, Kind::Neg | Kind::Uint | Kind::Bytes) => Ok(Ordering::Greater),
        (Kind::Bool, Kind::Bool) => Ok(a.as_bool()?.cmp(&b.as_bool()?)),
        _ => Err(Error::InvalidKey),
    }
}

// ============================================================================
// 1-Pass Bottom-Up Builder (no_std over caller buffers, or Vec<u8> under alloc)
// ============================================================================

/// Word storage backing a [`Builder`].
pub trait WordStorage {
    fn word_len(&self) -> usize;
    fn push_word(&mut self, w: u32) -> Result<usize>;
    fn push_padded_bytes(&mut self, bytes: &[u8]) -> Result<usize>;
    fn get_word(&self, idx: usize) -> u32;
    fn get_bytes(&self, start_word: usize, byte_len: usize) -> &[u8];
    fn truncate_words(&mut self, len: usize);
}

/// Fixed-capacity byte buffer backing a zero-alloc [`Builder`].
pub struct SliceStorage<'a> {
    buf: &'a mut [u8],
    words: usize,
}

impl<'a> SliceStorage<'a> {
    /// Wrap an arbitrary byte buffer (portable bytewise reads/writes; does not check base
    /// alignment).
    ///
    /// When the output buffer will be read directly via aligned C or GPU loads (`u64`/`i64`/`f64`),
    /// use [`SliceStorage::new_aligned`] to verify 8-byte base alignment.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, words: 0 }
    }

    /// Wrap an 8-byte-aligned byte buffer so internal 8-byte primitive placement (`u64`, `i64`,
    /// `f64`, and 8-byte-multiple payloads) lands on true 8-byte hardware addresses for direct C
    /// or GPU consumption. Returns [`Error::Invalid`] if `buf.as_ptr()` is not 8-byte aligned.
    pub fn new_aligned(buf: &'a mut [u8]) -> Result<Self> {
        if (buf.as_ptr() as usize) & 7 != 0 {
            return Err(Error::Invalid);
        }
        Ok(Self { buf, words: 0 })
    }

    pub fn into_written(self) -> &'a [u8] {
        &self.buf[..self.words * 4]
    }
}

impl WordStorage for SliceStorage<'_> {
    #[inline]
    fn word_len(&self) -> usize {
        self.words
    }

    #[inline]
    fn push_word(&mut self, w: u32) -> Result<usize> {
        let idx = self.words;
        let off = idx.checked_mul(4).ok_or(Error::BufFull)?;
        let dst = self.buf.get_mut(off..off + 4).ok_or(Error::BufFull)?;
        dst.copy_from_slice(&w.to_le_bytes());
        self.words += 1;
        Ok(idx)
    }

    fn push_padded_bytes(&mut self, bytes: &[u8]) -> Result<usize> {
        if !bytes.is_empty() && (bytes.len() & 7) == 0 && (self.words & 1) != 0 {
            self.push_word(0)?;
        }
        let start_word = self.words;
        let n_words = bytes.len().div_ceil(4);
        let start = start_word.checked_mul(4).ok_or(Error::BufFull)?;
        let padded_end = start
            .checked_add(n_words.checked_mul(4).ok_or(Error::BufFull)?)
            .ok_or(Error::BufFull)?;
        let dst = self.buf.get_mut(start..padded_end).ok_or(Error::BufFull)?;
        dst[..bytes.len()].copy_from_slice(bytes);
        dst[bytes.len()..].fill(0);
        self.words += n_words;
        Ok(start_word)
    }

    #[inline]
    fn get_word(&self, idx: usize) -> u32 {
        let off = idx * 4;
        u32::from_le_bytes([
            self.buf[off],
            self.buf[off + 1],
            self.buf[off + 2],
            self.buf[off + 3],
        ])
    }

    #[inline]
    fn get_bytes(&self, start_word: usize, byte_len: usize) -> &[u8] {
        let off = start_word * 4;
        &self.buf[off..off + byte_len]
    }

    #[inline]
    fn truncate_words(&mut self, len: usize) {
        self.words = len;
    }
}

/// `Vec<u8>`-backed word storage (under `alloc`).
#[cfg(feature = "alloc")]
#[derive(Default)]
pub struct VecStorage {
    buf: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl VecStorage {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(feature = "alloc")]
impl WordStorage for VecStorage {
    #[inline]
    fn word_len(&self) -> usize {
        self.buf.len() / 4
    }

    #[inline]
    fn push_word(&mut self, w: u32) -> Result<usize> {
        let idx = self.buf.len() / 4;
        self.buf.extend_from_slice(&w.to_le_bytes());
        Ok(idx)
    }

    fn push_padded_bytes(&mut self, bytes: &[u8]) -> Result<usize> {
        if !bytes.is_empty() && (bytes.len() & 7) == 0 && ((self.buf.len() / 4) & 1) != 0 {
            self.push_word(0)?;
        }
        let start_word = self.buf.len() / 4;
        self.buf.extend_from_slice(bytes);
        let rem = bytes.len() & 3;
        if rem != 0 {
            for _ in 0..(4 - rem) {
                self.buf.push(0);
            }
        }
        Ok(start_word)
    }

    #[inline]
    fn get_word(&self, idx: usize) -> u32 {
        let off = idx * 4;
        u32::from_le_bytes([
            self.buf[off],
            self.buf[off + 1],
            self.buf[off + 2],
            self.buf[off + 3],
        ])
    }

    #[inline]
    fn get_bytes(&self, start_word: usize, byte_len: usize) -> &[u8] {
        let off = start_word * 4;
        &self.buf[off..off + byte_len]
    }

    #[inline]
    fn truncate_words(&mut self, len: usize) {
        self.buf.truncate(len * 4);
    }
}

/// Staged build-time slot before its owning container closes and computes backward relative offsets.
#[derive(Clone, Copy, Debug)]
pub enum StagedSlot {
    Inline(u32),
    Slice {
        target_word: usize,
        len: usize,
    },
    UintSlice {
        target_word: usize,
        len: u8,
    },
    NegSlice {
        target_word: usize,
        len: u8,
    },
    FloatSlice {
        target_word: usize,
        len: u8,
    },
    Dir {
        ckind: u32,
        dir_word: usize,
        count: usize,
    },
    ExtDesc {
        op: u32,
        sub_flags: u16,
        desc_word: usize,
    },
}

/// Scratch storage for staged entries while containers are open.
pub trait StagedStack {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn push(&mut self, s: StagedSlot) -> Result<()>;
    fn slice_mut(&mut self, start: usize) -> &mut [StagedSlot];
    fn truncate(&mut self, len: usize);
}

pub struct SliceStaged<'a> {
    buf: &'a mut [StagedSlot],
    len: usize,
}

impl<'a> SliceStaged<'a> {
    pub fn new(buf: &'a mut [StagedSlot]) -> Self {
        Self { buf, len: 0 }
    }
}

impl StagedStack for SliceStaged<'_> {
    fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, s: StagedSlot) -> Result<()> {
        let slot = self.buf.get_mut(self.len).ok_or(Error::BufFull)?;
        *slot = s;
        self.len += 1;
        Ok(())
    }

    fn slice_mut(&mut self, start: usize) -> &mut [StagedSlot] {
        &mut self.buf[start..self.len]
    }

    fn truncate(&mut self, len: usize) {
        self.len = len;
    }
}

#[cfg(feature = "alloc")]
impl StagedStack for Vec<StagedSlot> {
    fn len(&self) -> usize {
        Vec::len(self)
    }

    fn push(&mut self, s: StagedSlot) -> Result<()> {
        Vec::push(self, s);
        Ok(())
    }

    fn slice_mut(&mut self, start: usize) -> &mut [StagedSlot] {
        &mut self[start..]
    }

    fn truncate(&mut self, len: usize) {
        Vec::truncate(self, len);
    }
}

#[derive(Clone, Copy)]
struct OpenContainer {
    ckind: u32,
    staged_start: usize,
    prev_tag: u32,
    expect_val: bool,
}

/// 1-pass bottom-up builder for Part 2 aligned inline-directory flat buffers.
/// Defaults to unsorted fast-build (`sorted = false`); call [`Builder::with_sorted`] (or
/// [`sort_in_place`] on the finished buffer) when canonical sorted order is needed.
pub struct Builder<W, S> {
    out: W,
    staged: S,
    frames: [OpenContainer; DEFAULT_MAX_DEPTH],
    depth: usize,
    root: Option<StagedSlot>,
    sorted: bool,
}

#[cfg(feature = "alloc")]
impl Builder<VecStorage, Vec<StagedSlot>> {
    pub fn new_vec() -> Self {
        Self::new(VecStorage::new(), Vec::new())
    }

    pub fn finish_vec(self) -> Result<Vec<u8>> {
        let storage = self.finish_storage()?;
        Ok(storage.into_vec())
    }
}

impl<'a, 'b> Builder<SliceStorage<'a>, SliceStaged<'b>> {
    pub fn from_slices(out_buf: &'a mut [u8], staged_buf: &'b mut [StagedSlot]) -> Self {
        Self::new(SliceStorage::new(out_buf), SliceStaged::new(staged_buf))
    }

    pub fn finish_slice(self) -> Result<&'a [u8]> {
        let storage = self.finish_storage()?;
        Ok(storage.into_written())
    }
}

impl<W: WordStorage, S: StagedStack> Builder<W, S> {
    pub fn new(out: W, staged: S) -> Self {
        Self {
            out,
            staged,
            frames: [OpenContainer {
                ckind: 0,
                staged_start: 0,
                prev_tag: 0,
                expect_val: false,
            }; DEFAULT_MAX_DEPTH],
            depth: 0,
            root: None,
            sorted: false,
        }
    }

    /// Enable or disable **Distinguished (Strict)** canonical sorting & duplicate-key rejection on
    /// `TAGGED`/`MAP`/`SET` during [`Builder::end`]. Default is `false` (**Normal** fast unsorted build).
    pub fn with_sorted(mut self, sorted: bool) -> Self {
        self.sorted = sorted;
        self
    }

    fn push_value(&mut self, slot: StagedSlot) -> Result<()> {
        if self.depth == 0 {
            if self.root.is_some() {
                return Err(Error::Invalid);
            }
            self.root = Some(slot);
            return Ok(());
        }
        let top = &mut self.frames[self.depth - 1];
        match top.ckind {
            ckind::TAGGED => {
                if !top.expect_val {
                    let StagedSlot::Inline(raw) = slot else {
                        return Err(Error::InvalidKey);
                    };
                    if (raw >> 31) != 0 || raw == 0 || raw > MAX_TAG {
                        return Err(Error::TagOrder);
                    }
                    top.prev_tag = raw;
                    top.expect_val = true;
                } else {
                    top.expect_val = false;
                }
            }
            ckind::MAP => {
                if !top.expect_val {
                    if !is_valid_staged_key(slot) {
                        return Err(Error::InvalidKey);
                    }
                    top.expect_val = true;
                } else {
                    top.expect_val = false;
                }
            }
            ckind::SET if !is_valid_staged_key(slot) => {
                return Err(Error::InvalidKey);
            }
            _ => {}
        }
        self.staged.push(slot)
    }

    /// Push an unsigned integer (`INLINE UINT` for `< 2^31`, `UINT_SLICE(4/8)` otherwise).
    pub fn u64(&mut self, value: u64) -> Result<()> {
        if value < (1u64 << 31) {
            self.push_value(StagedSlot::Inline(value as u32))
        } else if value <= u32::MAX as u64 {
            let w = self.out.push_padded_bytes(&(value as u32).to_le_bytes())?;
            self.push_value(StagedSlot::UintSlice {
                target_word: w,
                len: 4,
            })
        } else {
            let w = self.out.push_padded_bytes(&value.to_le_bytes())?;
            self.push_value(StagedSlot::UintSlice {
                target_word: w,
                len: 8,
            })
        }
    }

    /// Push a signed integer (`INLINE UINT`, `INLINE NEG`, `UINT_SLICE`, or `NEG_SLICE`).
    pub fn i64(&mut self, value: i64) -> Result<()> {
        if value >= 0 {
            self.u64(value as u64)
        } else if value >= -(1i64 << 29) {
            self.push_value(StagedSlot::Inline((value as i32) as u32))
        } else if value >= i32::MIN as i64 {
            let w = self.out.push_padded_bytes(&(value as i32).to_le_bytes())?;
            self.push_value(StagedSlot::NegSlice {
                target_word: w,
                len: 4,
            })
        } else {
            let w = self.out.push_padded_bytes(&value.to_le_bytes())?;
            self.push_value(StagedSlot::NegSlice {
                target_word: w,
                len: 8,
            })
        }
    }

    /// Push an `F32` (`FLOAT_SLICE(4)`, 4-byte aligned; canonicalizes NaN).
    pub fn f32(&mut self, value: f32) -> Result<()> {
        let bits = if value.is_nan() {
            CANONICAL_F32_NAN
        } else {
            value.to_bits()
        };
        let w = self.out.push_padded_bytes(&bits.to_le_bytes())?;
        self.push_value(StagedSlot::FloatSlice {
            target_word: w,
            len: 4,
        })
    }

    /// Push an `F64` (`FLOAT_SLICE(8)`, 8-byte aligned; canonicalizes NaN).
    pub fn f64(&mut self, value: f64) -> Result<()> {
        let bits = if value.is_nan() {
            CANONICAL_F64_NAN
        } else {
            value.to_bits()
        };
        let w = self.out.push_padded_bytes(&bits.to_le_bytes())?;
        self.push_value(StagedSlot::FloatSlice {
            target_word: w,
            len: 8,
        })
    }

    /// Push raw bytes (`INLINE_B0..B3` for `0..=3 B`, `SLICE`/`WIDE` for `>= 4 B`).
    pub fn bytes(&mut self, data: &[u8]) -> Result<()> {
        let slot = match data.len() {
            0 => StagedSlot::Inline(SLOT_EMPTY_BYTES),
            1 => StagedSlot::Inline(0xD100_0000 | (data[0] as u32)),
            2 => StagedSlot::Inline(0xD200_0000 | (data[0] as u32) | ((data[1] as u32) << 8)),
            3 => StagedSlot::Inline(
                0xD300_0000 | (data[0] as u32) | ((data[1] as u32) << 8) | ((data[2] as u32) << 16),
            ),
            len => {
                let w = self.out.push_padded_bytes(data)?;
                StagedSlot::Slice {
                    target_word: w,
                    len,
                }
            }
        };
        self.push_value(slot)
    }

    /// Push `NONE` (`0xDB00_0000`).
    pub fn none(&mut self) -> Result<()> {
        self.push_value(StagedSlot::Inline(SLOT_NONE))
    }

    /// Push a boolean (`SLOT_FALSE` `0xDC00_0000` or `SLOT_TRUE` `0xDD00_0000`).
    pub fn bool(&mut self, value: bool) -> Result<()> {
        self.push_value(StagedSlot::Inline(if value { SLOT_TRUE } else { SLOT_FALSE }))
    }

    /// Push an `EXT_REF` external buffer/C-struct reference (`12 B` descriptor).
    pub fn ext_ref(&mut self, buf_id: u32, off: u32, len: u32, sub_flags: u16) -> Result<()> {
        if sub_flags > 0x3FF {
            return Err(Error::Invalid);
        }
        let desc_word = self.out.push_word(buf_id)?;
        self.out.push_word(off)?;
        self.out.push_word(len)?;
        self.push_value(StagedSlot::ExtDesc {
            op: ext::EXT_REF,
            sub_flags,
            desc_word,
        })
    }

    /// Push a `VEC` homogeneous fixed-stride array (`stride > 0`, full `u32` range).
    pub fn vec(&mut self, stride: u32, count: u32, raw: &[u8]) -> Result<()> {
        if stride == 0 {
            return Err(Error::Invalid);
        }
        let expected = (stride as usize)
            .checked_mul(count as usize)
            .ok_or(Error::Bounds)?;
        if raw.len() != expected {
            return Err(Error::Bounds);
        }
        let data_word = if raw.is_empty() {
            0
        } else {
            self.out.push_padded_bytes(raw)?
        };
        let desc_word = self.out.word_len();
        let data_rel = if raw.is_empty() {
            0
        } else {
            u32::try_from(desc_word - data_word).map_err(|_| Error::Bounds)?
        };
        self.out.push_word(data_rel)?;
        self.out.push_word(count)?;
        self.out.push_word(stride)?;
        self.push_value(StagedSlot::ExtDesc {
            op: ext::VEC,
            sub_flags: 0,
            desc_word,
        })
    }

    fn begin_container(&mut self, ck: u32) -> Result<()> {
        if self.depth >= DEFAULT_MAX_DEPTH {
            return Err(Error::DepthLimit);
        }
        if self.depth > 0 {
            let parent = &self.frames[self.depth - 1];
            if matches!(parent.ckind, ckind::MAP | ckind::TAGGED) && !parent.expect_val {
                return Err(Error::InvalidKey);
            }
            if parent.ckind == ckind::SET {
                return Err(Error::InvalidKey);
            }
        }
        self.frames[self.depth] = OpenContainer {
            ckind: ck,
            staged_start: self.staged.len(),
            prev_tag: 0,
            expect_val: false,
        };
        self.depth += 1;
        Ok(())
    }

    pub fn begin_list(&mut self) -> Result<()> {
        self.begin_container(ckind::LIST)
    }

    pub fn begin_set(&mut self) -> Result<()> {
        self.begin_container(ckind::SET)
    }

    pub fn begin_map(&mut self) -> Result<()> {
        self.begin_container(ckind::MAP)
    }

    pub fn begin_tagged(&mut self) -> Result<()> {
        self.begin_container(ckind::TAGGED)
    }

    /// Close the innermost container, sorting `MAP`/`SET` dirs and emitting backward-relative slots.
    pub fn end(&mut self) -> Result<()> {
        if self.depth == 0 {
            return Err(Error::Invalid);
        }
        let frame = self.frames[self.depth - 1];
        if matches!(frame.ckind, ckind::MAP | ckind::TAGGED) && frame.expect_val {
            return Err(Error::Invalid);
        }
        self.depth -= 1;

        let total_staged = self.staged.len() - frame.staged_start;
        let count = if matches!(frame.ckind, ckind::MAP | ckind::TAGGED) {
            total_staged / 2
        } else {
            total_staged
        };

        if count == 0 {
            self.staged.truncate(frame.staged_start);
            return self.push_value(StagedSlot::Dir {
                ckind: frame.ckind,
                dir_word: 0,
                count: 0,
            });
        }

        // When canonical sorting is enabled, sort TAGGED/MAP (stride 2) or SET (stride 1)
        // entries in place via compact heapsort and reject duplicates.
        if self.sorted
            && matches!(frame.ckind, ckind::SET | ckind::MAP | ckind::TAGGED)
        {
            let stride = if frame.ckind == ckind::SET { 1 } else { 2 };
            let entries = self.staged.slice_mut(frame.staged_start);
            if !entries.len().is_multiple_of(stride) {
                return Err(Error::Invalid);
            }
            heapsort_staged(&self.out, entries, stride);
            let n = entries.len() / stride;
            for i in 1..n {
                if compare_staged_keys(&self.out, entries[(i - 1) * stride], entries[i * stride])
                    == Ordering::Equal
                {
                    return Err(Error::DuplicateKey);
                }
            }
        }

        // Pre-pass (fixed-point): emit WIDE descriptors before the dir for any entry that would
        // exceed 14-bit rel_words (relative to dir_word), 16-bit SLICE len, or 12-bit dir count.
        loop {
            let mut promoted = 0usize;
            let dir_est = self.out.word_len();
            for idx in 0..total_staged {
                let entry = self.staged.slice_mut(frame.staged_start)[idx];
                if !matches!(entry, StagedSlot::ExtDesc { op: ext::WIDE, .. })
                    && needs_wide(entry, dir_est + promoted * 3)
                {
                    let desc_word = emit_wide_desc(&mut self.out, entry)?;
                    self.staged.slice_mut(frame.staged_start)[idx] = StagedSlot::ExtDesc {
                        op: ext::WIDE,
                        sub_flags: 0,
                        desc_word,
                    };
                    promoted += 1;
                }
            }
            if promoted == 0 {
                break;
            }
        }

        // Emit contiguous directory words (all rel_words relative to dir_word).
        let dir_word = self.out.word_len();
        for idx in 0..total_staged {
            let entry = self.staged.slice_mut(frame.staged_start)[idx];
            let encoded = encode_staged_slot(entry, dir_word)?;
            self.out.push_word(encoded)?;
        }
        self.staged.truncate(frame.staged_start);

        self.push_value(StagedSlot::Dir {
            ckind: frame.ckind,
            dir_word,
            count,
        })
    }

    /// Close all open containers (equivalent to `EOM`).
    pub fn end_all(&mut self) -> Result<()> {
        while self.depth > 0 {
            self.end()?;
        }
        Ok(())
    }

    /// Finalize the special 4-byte Root Footer at `words[n_words - 1]` and return the storage.
    pub fn finish_storage(mut self) -> Result<W> {
        if self.depth != 0 {
            return Err(Error::Invalid);
        }
        let mut root = self.root.ok_or(Error::Invalid)?;
        let flags = if self.sorted { ROOT_FLAG_SORTED } else { 0 };
        if let StagedSlot::Dir {
            ckind,
            dir_word,
            count,
        } = root
        {
            let stride = if matches!(ckind, ckind::MAP | ckind::TAGGED) {
                2
            } else {
                1
            };
            if count <= MAX_ROOT_DIR_COUNT
                && (count == 0 || dir_word + count * stride == self.out.word_len())
            {
                let footer = 0xC000_0000 | (ckind << 26) | flags | (count as u32);
                self.out.push_word(footer)?;
                return Ok(self.out);
            }
        }
        let root_word_est = self.out.word_len();
        if needs_wide(root, root_word_est) {
            let desc_word = emit_wide_desc(&mut self.out, root)?;
            root = StagedSlot::ExtDesc {
                op: ext::WIDE,
                sub_flags: 0,
                desc_word,
            };
        }
        let root_slot_word = self.out.word_len();
        let root_slot = encode_staged_slot(root, root_slot_word)?;
        self.out.push_word(root_slot)?;
        self.out.push_word(ROOT_SLOT_AT_PREV | flags)?;
        Ok(self.out)
    }

    /// Ingest one standalone Part 1 wire value into this builder (rejects `0xFE` `EOM`).
    pub fn push_from_wire(&mut self, dec: &mut Decoder<'_>) -> Result<()> {
        self.push_from_wire_inner(dec, false)
    }

    /// Ingest one Part 1 wire value inside an outer message root: if a nested `0xFE` (`EOM`) is
    /// encountered, closes open containers down to the caller's depth and leaves `0xFE` unconsumed
    /// so the outer root loop observes and terminates at `0xFE`.
    pub fn push_from_wire_in_root(&mut self, dec: &mut Decoder<'_>) -> Result<()> {
        self.push_from_wire_inner(dec, true)
    }

    fn push_from_wire_inner(&mut self, dec: &mut Decoder<'_>, allow_eom: bool) -> Result<()> {
        let start_depth = self.depth;
        loop {
            if self.depth > start_depth {
                match dec.peek_byte() {
                    Some(wire::op::BREAK) => {
                        dec.set_position(dec.position() + 1);
                        self.end()?;
                        if self.depth == start_depth {
                            return Ok(());
                        }
                        continue;
                    }
                    Some(wire::op::EOM) => {
                        if !allow_eom {
                            return Err(Error::Invalid);
                        }
                        while self.depth > start_depth {
                            self.end()?;
                        }
                        // Leave `0xFE` unconsumed so outer containers / `from_wire_root` see it.
                        return Ok(());
                    }
                    None => return Err(Error::NeedMore),
                    _ => {}
                }
            }
            match dec.next()? {
                Token::Uint(v) => self.u64(v)?,
                Token::Neg(v) => self.i64(v)?,
                Token::F32(v) => self.f32(v)?,
                Token::F64(v) => self.f64(v)?,
                Token::Bytes(b) => self.bytes(b)?,
                Token::None => self.none()?,
                Token::Bool(v) => self.bool(v)?,
                Token::Vec {
                    stride,
                    count,
                    data,
                } => {
                    self.vec(stride, count, data)?;
                }
                Token::BeginChunkedBytes => {
                    self.push_chunked_bytes(dec)?;
                }
                Token::BeginList => {
                    self.begin_list()?;
                    continue;
                }
                Token::BeginSet => {
                    self.begin_set()?;
                    continue;
                }
                Token::BeginMap => {
                    self.begin_map()?;
                    continue;
                }
                Token::BeginTagged => {
                    self.begin_tagged()?;
                    continue;
                }
                Token::Break | Token::Eom => return Err(Error::Invalid),
            }
            if self.depth == start_depth {
                return Ok(());
            }
        }
    }

    fn push_chunked_bytes(&mut self, dec: &mut Decoder<'_>) -> Result<()> {
        // Measure total length first by scanning chunks (already borrowed in memory, zero alloc).
        let saved = dec.position();
        let mut total = 0usize;
        while let Some(chunk) = dec.next_chunk()? {
            total = total.checked_add(chunk.len()).ok_or(Error::Bounds)?;
        }
        let end_pos = dec.position();
        dec.set_position(saved);

        if total <= 3 {
            let mut tmp = [0u8; 3];
            let mut off = 0usize;
            while let Some(chunk) = dec.next_chunk()? {
                tmp[off..off + chunk.len()].copy_from_slice(chunk);
                off += chunk.len();
            }
            debug_assert_eq!(dec.position(), end_pos);
            return self.bytes(&tmp[..total]);
        }

        // >= 4 bytes: align to 8 bytes if total % 8 == 0, then copy chunk-by-chunk into words.
        if (total & 7) == 0 && (self.out.word_len() & 1) != 0 {
            self.out.push_word(0)?;
        }
        let start_word = self.out.word_len();
        let mut carry = [0u8; 4];
        let mut carry_len = 0usize;
        while let Some(chunk) = dec.next_chunk()? {
            let mut rest = chunk;
            if carry_len > 0 {
                let need = 4 - carry_len;
                let take = need.min(rest.len());
                carry[carry_len..carry_len + take].copy_from_slice(&rest[..take]);
                carry_len += take;
                rest = &rest[take..];
                if carry_len == 4 {
                    self.out.push_word(u32::from_le_bytes(carry))?;
                    carry_len = 0;
                }
            }
            while rest.len() >= 4 {
                self.out
                    .push_word(u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]))?;
                rest = &rest[4..];
            }
            if !rest.is_empty() {
                carry[..rest.len()].copy_from_slice(rest);
                carry_len = rest.len();
            }
        }
        if carry_len > 0 {
            carry[carry_len..].fill(0);
            self.out.push_word(u32::from_le_bytes(carry))?;
        }
        debug_assert_eq!(dec.position(), end_pos);
        self.push_value(StagedSlot::Slice {
            target_word: start_word,
            len: total,
        })
    }
}

/// Convert a single Part 1 wire value into a caller-provided Part 2 slice (zero allocation).
pub fn from_wire_into<'a>(
    wire_bytes: &[u8],
    out_buf: &'a mut [u8],
    staged_buf: &mut [StagedSlot],
) -> Result<&'a [u8]> {
    let mut dec = Decoder::new(wire_bytes);
    let mut b = Builder::from_slices(out_buf, staged_buf);
    b.push_from_wire(&mut dec)?;
    if !dec.is_finished() {
        return Err(Error::Invalid);
    }
    b.finish_slice()
}

/// Convert a single Part 1 wire value into a newly allocated Part 2 buffer (`alloc`, fast unsorted).
#[cfg(feature = "alloc")]
pub fn from_wire_value(wire_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut dec = Decoder::new(wire_bytes);
    let mut b = Builder::new_vec();
    b.push_from_wire(&mut dec)?;
    if !dec.is_finished() {
        return Err(Error::Invalid);
    }
    b.finish_vec()
}

/// Convert a single Part 1 wire value into a canonical sorted Part 2 buffer (`alloc`),
/// sorting every `TAGGED`/`MAP`/`SET` directory and rejecting duplicate keys.
#[cfg(feature = "alloc")]
pub fn from_wire_canonical(wire_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut dec = Decoder::new(wire_bytes);
    let mut b = Builder::new_vec().with_sorted(true);
    b.push_from_wire(&mut dec)?;
    if !dec.is_finished() {
        return Err(Error::Invalid);
    }
    b.finish_vec()
}

/// Sort an entire `fval4` buffer in place at the message level (every reachable `TAGGED`, `MAP`,
/// and `SET` directory is sorted canonically and checked for duplicate keys; payload bytes and
/// `dir_word`-relative backward offsets never move or require patching).
///
/// Returns a [`Flat`] marked `sorted = true` (enabling O(log N) binary search on directories with
/// `> 8` entries, and allowing [`Flat::to_wire`] to emit canonical Part 1 wire).
pub fn sort_in_place(buf: &mut [u8]) -> Result<Flat<'_>> {
    let (n_words, root_word_idx, already_marked_sorted) = {
        let f = Flat::from_bytes(buf)?;
        if f.has_index() {
            return Err(Error::Invalid);
        }
        f.validate_all()?;
        (f.n_words, f.root_word_idx, f.sorted)
    };
    if already_marked_sorted {
        return Flat::from_bytes(buf);
    }

    #[derive(Clone, Copy)]
    enum FrameKind {
        List,
        Set,
        Map,
        Tagged,
    }
    #[derive(Clone, Copy)]
    struct Frame {
        kind: FrameKind,
        dir_word: usize,
        count: usize,
        idx: usize,
    }

    let mut stack = [Frame {
        kind: FrameKind::List,
        dir_word: 0,
        count: 0,
        idx: 0,
    }; DEFAULT_MAX_DEPTH];
    let mut depth = 0usize;
    let mut visited = 0usize;
    let mut pending = Some((root_word_idx, root_word_idx));

    loop {
        let (base_word, word_idx) = if let Some(pair) = pending.take() {
            pair
        } else {
            if depth == 0 {
                break;
            }
            let f = &mut stack[depth - 1];
            if f.idx >= f.count {
                depth -= 1;
                continue;
            }
            let i = f.idx;
            f.idx += 1;
            let bw = f.dir_word;
            match f.kind {
                FrameKind::List => (bw, bw + i),
                FrameKind::Set => continue,
                FrameKind::Map | FrameKind::Tagged => (bw, bw + 2 * i + 1),
            }
        };

        visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
        if visited > DEFAULT_MAX_ITEMS {
            return Err(Error::ItemLimit);
        }

        let dir_info: Option<(FrameKind, usize, usize)> = {
            let flat = Flat::from_bytes(buf)?;
            let val = Val {
                flat,
                base_word,
                word_idx,
            };
            let slot = flat.word(word_idx)?;
            if (slot >> 28) == 0xC {
                let ck = (slot >> 26) & 3;
                let (dir_word, count) = val.dir_bounds(ck)?;
                let kind = match ck {
                    ckind::LIST => FrameKind::List,
                    ckind::SET => FrameKind::Set,
                    ckind::MAP => FrameKind::Map,
                    ckind::TAGGED => FrameKind::Tagged,
                    _ => unreachable!(),
                };
                Some((kind, dir_word, count))
            } else if (slot >> 28) == 0xD {
                match (slot >> 24) & 0xF {
                    ext::WIDE => {
                        let (wk, _, _, _) = val.wide_desc()?;
                        match wk {
                            wide_kind::LIST => {
                                let (d, c) = val.dir_bounds(ckind::LIST)?;
                                Some((FrameKind::List, d, c))
                            }
                            wide_kind::SET => {
                                let (d, c) = val.dir_bounds(ckind::SET)?;
                                Some((FrameKind::Set, d, c))
                            }
                            wide_kind::MAP => {
                                let (d, c) = val.dir_bounds(ckind::MAP)?;
                                Some((FrameKind::Map, d, c))
                            }
                            wide_kind::TAGGED => {
                                let (d, c) = val.dir_bounds(ckind::TAGGED)?;
                                Some((FrameKind::Tagged, d, c))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                }
            } else {
                None
            }
        };

        if let Some((kind, dir_word, count)) = dir_info {
            match kind {
                FrameKind::Set => sort_dir_in_place(buf, dir_word, count, 1)?,
                FrameKind::Map | FrameKind::Tagged => sort_dir_in_place(buf, dir_word, count, 2)?,
                FrameKind::List => {}
            }
            if count > 0 && !matches!(kind, FrameKind::Set) {
                if depth >= DEFAULT_MAX_DEPTH {
                    return Err(Error::DepthLimit);
                }
                stack[depth] = Frame {
                    kind,
                    dir_word,
                    count,
                    idx: 0,
                };
                depth += 1;
            }
        }
    }

    Flat::from_bytes(buf)?.validate_canonical()?;
    let footer = read_word_buf(buf, n_words - 1) | ROOT_FLAG_SORTED;
    write_word_buf(buf, n_words - 1, footer);
    Flat::from_bytes(buf)
}

#[inline]
fn read_word_buf(buf: &[u8], idx: usize) -> u32 {
    let off = idx * 4;
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn write_word_buf(buf: &mut [u8], idx: usize, w: u32) {
    let off = idx * 4;
    buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
}

/// Swap two directory entries directly — because all `rel_words` are relative to `dir_word`,
/// raw word swaps require zero offset patching and can never overflow 14-bit `rel_words`.
fn swap_dir_entries(buf: &mut [u8], dir_word: usize, i: usize, j: usize, stride: usize) {
    if i == j {
        return;
    }
    let wi = dir_word + i * stride;
    let wj = dir_word + j * stride;
    for k in 0..stride {
        let a = read_word_buf(buf, wi + k);
        let b = read_word_buf(buf, wj + k);
        write_word_buf(buf, wj + k, a);
        write_word_buf(buf, wi + k, b);
    }
}

fn compare_buf_keys(buf: &[u8], dir_word: usize, i: usize, j: usize, stride: usize) -> Result<Ordering> {
    let flat = Flat::from_bytes(buf)?;
    let a = Val {
        flat,
        base_word: dir_word,
        word_idx: dir_word + i * stride,
    };
    let b = Val {
        flat,
        base_word: dir_word,
        word_idx: dir_word + j * stride,
    };
    compare_keys(a, b)
}

/// In-place heapsort of one `TAGGED`/`MAP`/`SET` directory inside `buf`, rejecting duplicates.
fn sort_dir_in_place(buf: &mut [u8], dir_word: usize, count: usize, stride: usize) -> Result<()> {
    if count < 2 {
        return Ok(());
    }
    // Fast path: check if already strictly ascending (O(N), zero writes).
    let mut already_sorted = true;
    for i in 1..count {
        match compare_buf_keys(buf, dir_word, i - 1, i, stride)? {
            Ordering::Less => {}
            Ordering::Equal => return Err(Error::DuplicateKey),
            Ordering::Greater => {
                already_sorted = false;
                break;
            }
        }
    }
    if already_sorted {
        return Ok(());
    }

    fn sift_down(
        buf: &mut [u8],
        dir_word: usize,
        mut root: usize,
        end: usize,
        stride: usize,
    ) -> Result<()> {
        loop {
            let child = root * 2 + 1;
            if child >= end {
                break;
            }
            let mut swap_idx = root;
            if compare_buf_keys(buf, dir_word, swap_idx, child, stride)? == Ordering::Less {
                swap_idx = child;
            }
            if child + 1 < end
                && compare_buf_keys(buf, dir_word, swap_idx, child + 1, stride)? == Ordering::Less
            {
                swap_idx = child + 1;
            }
            if swap_idx == root {
                return Ok(());
            }
            swap_dir_entries(buf, dir_word, root, swap_idx, stride);
            root = swap_idx;
        }
        Ok(())
    }

    for start in (0..count / 2).rev() {
        sift_down(buf, dir_word, start, count, stride)?;
    }
    for end in (1..count).rev() {
        swap_dir_entries(buf, dir_word, 0, end, stride);
        sift_down(buf, dir_word, 0, end, stride)?;
    }
    for i in 1..count {
        if compare_buf_keys(buf, dir_word, i - 1, i, stride)? == Ordering::Equal {
            return Err(Error::DuplicateKey);
        }
    }
    Ok(())
}

/// Convert an implicit Part 1 root `LIST` buffer (items until EOF or a single trailing `0xFE` `EOM`)
/// into a newly allocated Part 2 buffer (`alloc`). Rejects any bytes after `EOM`.
#[cfg(feature = "alloc")]
pub fn from_wire_root(wire_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut dec = Decoder::new(wire_bytes);
    let mut b = Builder::new_vec();
    b.begin_list()?;
    while !dec.is_finished() {
        if dec.peek_byte() == Some(wire::op::EOM) {
            dec.set_position(dec.position() + 1);
            if !dec.is_finished() {
                return Err(Error::Invalid);
            }
            break;
        }
        b.push_from_wire_in_root(&mut dec)?;
    }
    b.end()?;
    b.finish_vec()
}

/// Compact O(N log N) in-place heapsort for `SET` (`stride = 1`) and `MAP` (`stride = 2`).
fn heapsort_staged<W: WordStorage>(out: &W, entries: &mut [StagedSlot], stride: usize) {
    let n = entries.len() / stride;
    if n < 2 {
        return;
    }
    let swap_item = |buf: &mut [StagedSlot], a: usize, b: usize| {
        if a != b {
            for k in 0..stride {
                buf.swap(a * stride + k, b * stride + k);
            }
        }
    };
    let sift = |buf: &mut [StagedSlot], mut root: usize, end: usize| {
        loop {
            let mut child = root * 2 + 1;
            if child >= end {
                break;
            }
            if child + 1 < end
                && compare_staged_keys(out, buf[child * stride], buf[(child + 1) * stride])
                    == Ordering::Less
            {
                child += 1;
            }
            if compare_staged_keys(out, buf[root * stride], buf[child * stride]) == Ordering::Less {
                swap_item(buf, root, child);
                root = child;
            } else {
                break;
            }
        }
    };
    let mut start = n / 2;
    while start > 0 {
        start -= 1;
        sift(entries, start, n);
    }
    let mut end = n;
    while end > 1 {
        end -= 1;
        swap_item(entries, 0, end);
        sift(entries, 0, end);
    }
}

fn is_valid_staged_key(s: StagedSlot) -> bool {
    match s {
        StagedSlot::Inline(w) => {
            (w >> 31) == 0
                || (w >> 29) == 7
                || (w >> 26) == 0x34
                || w == SLOT_FALSE
                || w == SLOT_TRUE
        }
        StagedSlot::Slice { .. } | StagedSlot::UintSlice { .. } | StagedSlot::NegSlice { .. } => {
            true
        }
        _ => false,
    }
}

fn staged_key_rank(s: StagedSlot) -> u8 {
    match s {
        StagedSlot::NegSlice { .. } => 0,
        StagedSlot::Inline(w) if (w >> 29) == 7 => 0,
        StagedSlot::Inline(w) if (w >> 31) == 0 => 1,
        StagedSlot::UintSlice { .. } => 1,
        StagedSlot::Inline(SLOT_FALSE | SLOT_TRUE) => 3,
        _ => 2,
    }
}

fn compare_staged_keys<W: WordStorage>(out: &W, a: StagedSlot, b: StagedSlot) -> Ordering {
    let ra = staged_key_rank(a);
    let rb = staged_key_rank(b);
    if ra != rb {
        return ra.cmp(&rb);
    }
    match ra {
        0 => staged_as_neg(out, a).cmp(&staged_as_neg(out, b)),
        1 => staged_as_uint(out, a).cmp(&staged_as_uint(out, b)),
        3 => {
            let ba = matches!(a, StagedSlot::Inline(SLOT_TRUE));
            let bb = matches!(b, StagedSlot::Inline(SLOT_TRUE));
            ba.cmp(&bb)
        }
        _ => {
            let mut ba = [0u8; 3];
            let mut bb = [0u8; 3];
            let sa = staged_as_bytes(out, a, &mut ba);
            let sb = staged_as_bytes(out, b, &mut bb);
            sa.cmp(sb)
        }
    }
}

fn staged_as_neg<W: WordStorage>(out: &W, s: StagedSlot) -> i64 {
    match s {
        StagedSlot::Inline(w) => (w as i32) as i64,
        StagedSlot::NegSlice { target_word, len } => {
            let raw = out.get_bytes(target_word, len as usize);
            if len == 4 {
                i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64
            } else {
                i64::from_le_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ])
            }
        }
        _ => unreachable!(),
    }
}

fn staged_as_uint<W: WordStorage>(out: &W, s: StagedSlot) -> u64 {
    match s {
        StagedSlot::Inline(w) => w as u64,
        StagedSlot::UintSlice { target_word, len } => {
            let raw = out.get_bytes(target_word, len as usize);
            if len == 4 {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64
            } else {
                u64::from_le_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ])
            }
        }
        _ => unreachable!(),
    }
}

fn staged_as_bytes<'a, W: WordStorage>(
    out: &'a W,
    s: StagedSlot,
    scratch: &'a mut [u8; 3],
) -> &'a [u8] {
    match s {
        StagedSlot::Inline(w) => {
            let len = ((w >> 24) & 3) as usize;
            let bytes = w.to_le_bytes();
            scratch[..len].copy_from_slice(&bytes[..len]);
            &scratch[..len]
        }
        StagedSlot::Slice { target_word, len } => out.get_bytes(target_word, len),
        _ => unreachable!(),
    }
}

fn needs_wide(entry: StagedSlot, est_slot_word: usize) -> bool {
    match entry {
        StagedSlot::Inline(_) => false,
        StagedSlot::Slice { target_word, len } => {
            len > MAX_SLICE_LEN || est_slot_word.saturating_sub(target_word) > MAX_REL_WORDS
        }
        StagedSlot::UintSlice { target_word, .. }
        | StagedSlot::NegSlice { target_word, .. }
        | StagedSlot::FloatSlice { target_word, .. } => {
            est_slot_word.saturating_sub(target_word) > MAX_REL_WORDS
        }
        StagedSlot::Dir {
            dir_word, count, ..
        } => {
            count > MAX_DIR_COUNT
                || (count > 0 && est_slot_word.saturating_sub(dir_word) > MAX_REL_WORDS)
        }
        StagedSlot::ExtDesc { op: ext::WIDE, .. } => false,
        StagedSlot::ExtDesc { desc_word, .. } => {
            est_slot_word.saturating_sub(desc_word) > MAX_REL_WORDS
        }
    }
}

fn emit_wide_desc<W: WordStorage>(out: &mut W, entry: StagedSlot) -> Result<usize> {
    let desc_word = out.word_len();
    let (wk, target_word, len_or_cnt) = match entry {
        StagedSlot::Slice { target_word, len } => (
            wide_kind::SLICE,
            target_word,
            u32::try_from(len).map_err(|_| Error::Bounds)?,
        ),
        StagedSlot::UintSlice { target_word, len } => {
            (wide_kind::UINT_SLICE, target_word, len as u32)
        }
        StagedSlot::NegSlice { target_word, len } => {
            (wide_kind::NEG_SLICE, target_word, len as u32)
        }
        StagedSlot::FloatSlice { target_word, len } => {
            (wide_kind::FLOAT_SLICE, target_word, len as u32)
        }
        StagedSlot::Dir {
            ckind,
            dir_word,
            count,
        } => (
            ckind + 1,
            dir_word,
            u32::try_from(count).map_err(|_| Error::Bounds)?,
        ),
        StagedSlot::ExtDesc {
            op: ext::VEC,
            desc_word: target,
            ..
        } => (wide_kind::VEC, target, 0),
        _ => return Err(Error::Bounds),
    };
    let rel = if len_or_cnt == 0
        && matches!(
            wk,
            wide_kind::LIST | wide_kind::SET | wide_kind::MAP | wide_kind::TAGGED
        ) {
        0u32
    } else {
        u32::try_from(desc_word.checked_sub(target_word).ok_or(Error::Bounds)?)
            .map_err(|_| Error::Bounds)?
    };
    out.push_word(wk)?;
    out.push_word(rel)?;
    out.push_word(len_or_cnt)?;
    Ok(desc_word)
}

fn encode_staged_slot(entry: StagedSlot, base_word: usize) -> Result<u32> {
    match entry {
        StagedSlot::Inline(w) => Ok(w),
        StagedSlot::Slice { target_word, len } => {
            let rel = base_word.checked_sub(target_word).ok_or(Error::Bounds)?;
            if rel == 0 || rel > MAX_REL_WORDS || !(4..=MAX_SLICE_LEN).contains(&len) {
                return Err(Error::Bounds);
            }
            Ok(0x8000_0000 | ((rel as u32) << 16) | (len as u32))
        }
        StagedSlot::UintSlice { target_word, len } => {
            let rel = base_word.checked_sub(target_word).ok_or(Error::Bounds)?;
            if rel == 0 || rel > MAX_REL_WORDS {
                return Err(Error::Bounds);
            }
            Ok(0xD000_0000 | (ext::UINT_SLICE << 24) | ((len as u32) << 14) | (rel as u32))
        }
        StagedSlot::NegSlice { target_word, len } => {
            let rel = base_word.checked_sub(target_word).ok_or(Error::Bounds)?;
            if rel == 0 || rel > MAX_REL_WORDS {
                return Err(Error::Bounds);
            }
            Ok(0xD000_0000 | (ext::NEG_SLICE << 24) | ((len as u32) << 14) | (rel as u32))
        }
        StagedSlot::FloatSlice { target_word, len } => {
            let rel = base_word.checked_sub(target_word).ok_or(Error::Bounds)?;
            if rel == 0 || rel > MAX_REL_WORDS {
                return Err(Error::Bounds);
            }
            Ok(0xD000_0000 | (ext::FLOAT_SLICE << 24) | ((len as u32) << 14) | (rel as u32))
        }
        StagedSlot::Dir {
            ckind,
            dir_word,
            count,
        } => {
            if count > MAX_DIR_COUNT {
                return Err(Error::Bounds);
            }
            let rel = if count == 0 {
                0
            } else {
                let r = base_word.checked_sub(dir_word).ok_or(Error::Bounds)?;
                if r == 0 || r > MAX_REL_WORDS {
                    return Err(Error::Bounds);
                }
                r
            };
            Ok(0xC000_0000 | (ckind << 26) | ((rel as u32) << 12) | (count as u32))
        }
        StagedSlot::ExtDesc {
            op,
            sub_flags,
            desc_word,
        } => {
            let rel = base_word.checked_sub(desc_word).ok_or(Error::Bounds)?;
            if op == ext::WIDE {
                if rel == 0 || rel > MAX_WIDE_REL_WORDS {
                    return Err(Error::Bounds);
                }
                Ok(0xD000_0000 | (ext::WIDE << 24) | (rel as u32))
            } else {
                if rel == 0 || rel > MAX_REL_WORDS {
                    return Err(Error::Bounds);
                }
                Ok(0xD000_0000 | (op << 24) | ((sub_flags as u32) << 14) | (rel as u32))
            }
        }
    }
}

#[inline]
fn extract_fp(h: u32, use_u16: bool) -> u32 {
    if use_u16 { (h >> 28) & 0xF } else { h >> 24 }
}

#[inline]
fn read_bucket_buf(buf: &[u8], table_byte_off: usize, pos: usize, use_u16: bool) -> u32 {
    if use_u16 {
        let off = table_byte_off + pos * 2;
        u16::from_le_bytes([buf[off], buf[off + 1]]) as u32
    } else {
        let off = table_byte_off + pos * 4;
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }
}

#[inline]
fn write_bucket_buf(buf: &mut [u8], table_byte_off: usize, pos: usize, val: u32, use_u16: bool) {
    if use_u16 {
        let off = table_byte_off + pos * 2;
        buf[off..off + 2].copy_from_slice(&(val as u16).to_le_bytes());
    } else {
        let off = table_byte_off + pos * 4;
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
}

#[inline]
fn pack_bucket(fp: u32, dir_idx: usize, use_u16: bool) -> u32 {
    if use_u16 {
        ((fp & 0xF) << 12) | ((dir_idx as u32) + 1)
    } else {
        ((fp & 0xFF) << 24) | ((dir_idx as u32) + 1)
    }
}

#[inline]
fn unpack_bucket_checked(bucket: u32, use_u16: bool) -> Result<(u32, usize)> {
    if use_u16 {
        let idx = ((bucket & 0x0FFF) as usize)
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        Ok((bucket >> 12, idx))
    } else {
        let idx = ((bucket & 0x00FF_FFFF) as usize)
            .checked_sub(1)
            .ok_or(Error::Invalid)?;
        Ok((bucket >> 24, idx))
    }
}

fn dir_hash_shape(
    count: usize,
    mode: IndexMode,
) -> Result<(bool, u32, usize, usize)> {
    let use_u16 = matches!(mode, IndexMode::CompactHash) && count <= MAX_DIR_COUNT;
    let max_supported = if use_u16 { MAX_DIR_COUNT } else { 0x00FF_FFFF };
    if count > max_supported {
        return Err(Error::Bounds);
    }
    let min_b = (count * 4).div_ceil(3).max(2);
    let b = min_b.next_power_of_two();
    let log2_b = b.trailing_zeros();
    let table_words = if use_u16 { b / 2 } else { b };
    Ok((use_u16, log2_b, b, table_words))
}

fn build_hash_table_in_slice(
    flat: Flat<'_>,
    dir_word: usize,
    count: usize,
    ck: u32,
    out_slice: &mut [u8],
    use_u16: bool,
    b: usize,
    base_seed: u32,
) -> Result<(u32, u32)> {
    let mask = b - 1;
    let stride = if ck == ckind::SET { 1 } else { 2 };

    for attempt in 0..HASH_MAX_SEED_ATTEMPTS {
        out_slice.fill(0);
        let seed = base_seed.wrapping_add(attempt);
        let mut cur_max_psl = 0usize;
        let mut need_rehash = false;

        for dir_idx in 0..count {
            let kw = dir_word + dir_idx * stride;
            let (h, opt_tag) = if ck == ckind::TAGGED {
                let raw = flat.word(kw)?;
                if (raw >> 31) != 0 || raw == 0 || raw > MAX_TAG {
                    return Err(Error::TagOrder);
                }
                (hash_lookup_key(LookupKey::Uint(raw as u64), seed), Some(raw))
            } else {
                let kv = Val {
                    flat,
                    base_word: dir_word,
                    word_idx: kw,
                };
                (hash_val_key(kv, seed)?, None)
            };

            let home = (h as usize) & mask;
            let exp_fp = extract_fp(h, use_u16);

            // Detect duplicate keys cleanly in O(cur_max_psl) before mutating any buckets.
            if dir_idx > 0 {
                for step in 0..=cur_max_psl {
                    let pos = (home + step) & mask;
                    let bucket = read_bucket_buf(out_slice, 0, pos, use_u16);
                    if bucket == 0 {
                        break;
                    }
                    let (bfp, cand_idx) = unpack_bucket_checked(bucket, use_u16)?;
                    if bfp == exp_fp {
                        if let Some(tag) = opt_tag {
                            if flat.word(dir_word + 2 * cand_idx)? == tag {
                                return Err(Error::DuplicateKey);
                            }
                        } else {
                            let kv = Val {
                                flat,
                                base_word: dir_word,
                                word_idx: kw,
                            };
                            let cv = Val {
                                flat,
                                base_word: dir_word,
                                word_idx: dir_word + stride * cand_idx,
                            };
                            if compare_keys(cv, kv)? == Ordering::Equal {
                                return Err(Error::DuplicateKey);
                            }
                        }
                    }
                }
            }

            let mut cur_idx = dir_idx;
            let mut cur_fp = exp_fp;
            let mut cur_dist = 0usize;
            let mut pos = home;
            loop {
                if cur_dist > HASH_MAX_PSL {
                    need_rehash = true;
                    break;
                }
                let bucket = read_bucket_buf(out_slice, 0, pos, use_u16);
                if bucket == 0 {
                    write_bucket_buf(out_slice, 0, pos, pack_bucket(cur_fp, cur_idx, use_u16), use_u16);
                    if cur_dist > cur_max_psl {
                        cur_max_psl = cur_dist;
                    }
                    break;
                }
                let (ex_fp, ex_idx) = unpack_bucket_checked(bucket, use_u16)?;
                let ex_h = if ck == ckind::TAGGED {
                    let tag = flat.word(dir_word + 2 * ex_idx)?;
                    hash_lookup_key(LookupKey::Uint(tag as u64), seed)
                } else {
                    let ev = Val {
                        flat,
                        base_word: dir_word,
                        word_idx: dir_word + stride * ex_idx,
                    };
                    hash_val_key(ev, seed)?
                };
                let ex_home = (ex_h as usize) & mask;
                let ex_dist = pos.wrapping_sub(ex_home) & mask;
                if cur_dist > ex_dist {
                    if cur_dist > cur_max_psl {
                        cur_max_psl = cur_dist;
                    }
                    write_bucket_buf(out_slice, 0, pos, pack_bucket(cur_fp, cur_idx, use_u16), use_u16);
                    cur_fp = ex_fp;
                    cur_idx = ex_idx;
                    cur_dist = ex_dist;
                }
                cur_dist += 1;
                pos = (pos + 1) & mask;
            }
            if need_rehash {
                break;
            }
        }

        if !need_rehash {
            return Ok((cur_max_psl as u32, seed));
        }
    }

    Err(Error::Invalid)
}

fn sort_index_entries_in_place(buf: &mut [u8], base_word: usize, k: usize) {
    if k < 2 {
        return;
    }
    fn sift_down_entries(buf: &mut [u8], base_word: usize, mut root: usize, end: usize) {
        loop {
            let child = root * 2 + 1;
            if child >= end {
                break;
            }
            let mut swap_idx = root;
            if read_word_buf(buf, base_word + swap_idx * 4) < read_word_buf(buf, base_word + child * 4) {
                swap_idx = child;
            }
            if child + 1 < end
                && read_word_buf(buf, base_word + swap_idx * 4)
                    < read_word_buf(buf, base_word + (child + 1) * 4)
            {
                swap_idx = child + 1;
            }
            if swap_idx == root {
                return;
            }
            swap_dir_entries(buf, base_word, root, swap_idx, 4);
            root = swap_idx;
        }
    }
    for start in (0..k / 2).rev() {
        sift_down_entries(buf, base_word, start, k);
    }
    for end in (1..k).rev() {
        swap_dir_entries(buf, base_word, 0, end, 4);
        sift_down_entries(buf, base_word, 0, end);
    }
}

/// Build an external (detached) `#![no_std]` zero-heap O(1) Index Block for `data` into `out`.
///
/// Validates `data`, hashes all eligible `MAP`/`SET` (and `TAGGED` if `opts.index_tagged`)
/// directories with `count >= opts.min_entries`, and rejects duplicate keys (`Error::DuplicateKey`).
/// Returns the exact byte length written to `out` (`0` if no container reached `opts.min_entries`).
pub fn build_index_into_slice(data: &[u8], out: &mut [u8], opts: IndexOptions) -> Result<usize> {
    build_index_into_slice_with_limit(data, out, opts, DEFAULT_MAX_ITEMS)
}

/// Like [`build_index_into_slice`] with an explicit visited-node budget `max_items`.
pub fn build_index_into_slice_with_limit(
    data: &[u8],
    out: &mut [u8],
    opts: IndexOptions,
    max_items: usize,
) -> Result<usize> {
    let flat = Flat::from_bytes(data)?;
    if flat.has_index() {
        return Err(Error::Invalid);
    }
    flat.validate_with_limits(DEFAULT_MAX_DEPTH, max_items)?;

    let data_words_u32 = u32::try_from(flat.n_words).map_err(|_| Error::Bounds)?;
    let max_words = out.len() / 4;
    let has_trailer_room = max_words >= 3;
    let entry_end = max_words.saturating_sub(3);
    let mut entry_cursor = entry_end;
    let mut table_cursor = 0usize;

    #[derive(Clone, Copy)]
    struct IFrame {
        ck: u32,
        dir_word: usize,
        count: usize,
        idx: usize,
    }
    let mut stack = [IFrame {
        ck: 0,
        dir_word: 0,
        count: 0,
        idx: 0,
    }; DEFAULT_MAX_DEPTH];
    let mut depth = 0usize;
    let mut visited = 0usize;
    let mut pending = Some((flat.root_word_idx, flat.root_word_idx));

    loop {
        let (base_word, word_idx) = if let Some(pair) = pending.take() {
            pair
        } else {
            if depth == 0 {
                break;
            }
            let f = &mut stack[depth - 1];
            if f.idx >= f.count {
                depth -= 1;
                continue;
            }
            let i = f.idx;
            f.idx += 1;
            let bw = f.dir_word;
            match f.ck {
                ckind::LIST => (bw, bw + i),
                ckind::SET => continue,
                _ => (bw, bw + 2 * i + 1),
            }
        };

        visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
        if visited > max_items {
            return Err(Error::ItemLimit);
        }

        let val = Val {
            flat,
            base_word,
            word_idx,
        };
        let slot = flat.word(word_idx)?;
        let container = if (slot >> 28) == 0xC {
            let ck = (slot >> 26) & 3;
            let (d, c) = val.dir_bounds(ck)?;
            Some((ck, d, c))
        } else if (slot >> 24) == (0xD0 | ext::WIDE) {
            let (wk, _, _, _) = val.wide_desc()?;
            if matches!(
                wk,
                wide_kind::LIST | wide_kind::SET | wide_kind::MAP | wide_kind::TAGGED
            ) {
                let ck = wk - 1;
                let (d, c) = val.dir_bounds(ck)?;
                Some((ck, d, c))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((ck, dir_word, count)) = container
            && count > 0
        {
            let eligible = count >= opts.min_entries
                && (matches!(ck, ckind::SET | ckind::MAP)
                    || (opts.index_tagged && ck == ckind::TAGGED));
            if eligible {
                // Skip if this exact `dir_word` was already indexed (DAG sharing).
                let mut seen = false;
                let mut scan = entry_cursor;
                while scan < entry_end {
                    if read_word_buf(out, scan) as usize == dir_word {
                        seen = true;
                        break;
                    }
                    scan += 4;
                }
                if !seen {
                    let (use_u16, log2_b, b, table_words) = dir_hash_shape(count, opts.mode)?;
                    if !has_trailer_room
                        || entry_cursor < 4
                        || table_cursor.checked_add(table_words).ok_or(Error::BufFull)?
                            > entry_cursor - 4
                    {
                        return Err(Error::BufFull);
                    }
                    let table_off = table_cursor;
                    let table_slice = &mut out[table_off * 4..(table_off + table_words) * 4];
                    let (max_psl, used_seed) = build_hash_table_in_slice(
                        flat, dir_word, count, ck, table_slice, use_u16, b, opts.seed,
                    )?;
                    let idx_kind = if use_u16 {
                        index_kind::HASH_IDX_U16
                    } else {
                        index_kind::HASH_IDX_U32
                    };
                    let meta = (ck << 30)
                        | (idx_kind << 26)
                        | (hash_algo::MURMUR3_32 << 22)
                        | ((max_psl & 0x3F) << 16)
                        | (log2_b & 0xFF);
                    entry_cursor -= 4;
                    write_word_buf(out, entry_cursor, dir_word as u32);
                    write_word_buf(out, entry_cursor + 1, table_off as u32);
                    write_word_buf(out, entry_cursor + 2, meta);
                    write_word_buf(out, entry_cursor + 3, used_seed);
                    table_cursor += table_words;
                }
            }
            if ck != ckind::SET {
                if depth >= DEFAULT_MAX_DEPTH {
                    return Err(Error::DepthLimit);
                }
                stack[depth] = IFrame {
                    ck,
                    dir_word,
                    count,
                    idx: 0,
                };
                depth += 1;
            }
        }
    }

    let k = (entry_end - entry_cursor) / 4;
    if k == 0 {
        return Ok(0);
    }
    if table_cursor != entry_cursor {
        out.copy_within(entry_cursor * 4..entry_end * 4, table_cursor * 4);
    }
    sort_index_entries_in_place(out, table_cursor, k);
    let trailer_word = table_cursor + k * 4;
    let flags = ROOT_FLAG_INDEXED | if flat.sorted { ROOT_FLAG_SORTED } else { 0 };
    write_word_buf(out, trailer_word, data_words_u32);
    write_word_buf(out, trailer_word + 1, k as u32);
    write_word_buf(out, trailer_word + 2, ROOT_SLOT_AT_PREV | flags);
    let total_bytes = (trailer_word + 3) * 4;
    Flat::from_bytes_with_index(data, &out[..total_bytes])?
        .validate_with_limits(DEFAULT_MAX_DEPTH, max_items)?;
    Ok(total_bytes)
}

/// Append a zero-heap `#![no_std]` Index Block directly after `buf[..used_len]`, returning the
/// new total byte length (`used_len` if no container reached `opts.min_entries`).
pub fn append_index_in_slice(
    buf: &mut [u8],
    used_len: usize,
    opts: IndexOptions,
) -> Result<usize> {
    if (used_len & 3) != 0 || used_len > buf.len() {
        return Err(Error::Invalid);
    }
    let (data, tail) = buf.split_at_mut(used_len);
    let idx_len = build_index_into_slice(data, tail, opts)?;
    Ok(used_len + idx_len)
}

/// Build a detached Index Block byte buffer (`Vec<u8>`) for read-only FVal4 data (e.g. `mmap`/flash).
/// Returns an empty `Vec` if no container reached `opts.min_entries`.
#[cfg(feature = "alloc")]
pub fn build_index(data: &[u8], opts: IndexOptions) -> Result<Vec<u8>> {
    build_index_with_limit(data, opts, DEFAULT_MAX_ITEMS)
}

/// Like [`build_index`] with an explicit visited-node budget `max_items`.
#[cfg(feature = "alloc")]
pub fn build_index_with_limit(
    data: &[u8],
    opts: IndexOptions,
    max_items: usize,
) -> Result<Vec<u8>> {
    let flat = Flat::from_bytes(data)?;
    if flat.has_index() {
        return Err(Error::Invalid);
    }
    flat.validate_with_limits(DEFAULT_MAX_DEPTH, max_items)?;

    #[derive(Clone, Copy)]
    struct SFrame {
        ck: u32,
        dir_word: usize,
        count: usize,
        idx: usize,
    }
    let mut stack = [SFrame {
        ck: 0,
        dir_word: 0,
        count: 0,
        idx: 0,
    }; DEFAULT_MAX_DEPTH];
    let mut depth = 0usize;
    let mut visited = 0usize;
    let mut pending = Some((flat.root_word_idx, flat.root_word_idx));
    let mut seen_dirs: Vec<usize> = Vec::new();
    let mut total_table_words = 0usize;

    loop {
        let (base_word, word_idx) = if let Some(pair) = pending.take() {
            pair
        } else {
            if depth == 0 {
                break;
            }
            let f = &mut stack[depth - 1];
            if f.idx >= f.count {
                depth -= 1;
                continue;
            }
            let i = f.idx;
            f.idx += 1;
            let bw = f.dir_word;
            match f.ck {
                ckind::LIST => (bw, bw + i),
                ckind::SET => continue,
                _ => (bw, bw + 2 * i + 1),
            }
        };
        visited = visited.checked_add(1).ok_or(Error::ItemLimit)?;
        if visited > max_items {
            return Err(Error::ItemLimit);
        }
        let val = Val {
            flat,
            base_word,
            word_idx,
        };
        let slot = flat.word(word_idx)?;
        let container = if (slot >> 28) == 0xC {
            let ck = (slot >> 26) & 3;
            let (d, c) = val.dir_bounds(ck)?;
            Some((ck, d, c))
        } else if (slot >> 24) == (0xD0 | ext::WIDE) {
            let (wk, _, _, _) = val.wide_desc()?;
            if matches!(
                wk,
                wide_kind::LIST | wide_kind::SET | wide_kind::MAP | wide_kind::TAGGED
            ) {
                let ck = wk - 1;
                let (d, c) = val.dir_bounds(ck)?;
                Some((ck, d, c))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((ck, dir_word, count)) = container
            && count > 0
        {
            let eligible = count >= opts.min_entries
                && (matches!(ck, ckind::SET | ckind::MAP)
                    || (opts.index_tagged && ck == ckind::TAGGED));
            if eligible && !seen_dirs.contains(&dir_word) {
                seen_dirs.push(dir_word);
                let (_, _, _, tw) = dir_hash_shape(count, opts.mode)?;
                total_table_words = total_table_words.checked_add(tw).ok_or(Error::Bounds)?;
            }
            if ck != ckind::SET {
                if depth >= DEFAULT_MAX_DEPTH {
                    return Err(Error::DepthLimit);
                }
                stack[depth] = SFrame {
                    ck,
                    dir_word,
                    count,
                    idx: 0,
                };
                depth += 1;
            }
        }
    }

    let k = seen_dirs.len();
    if k == 0 {
        return Ok(Vec::new());
    }
    let total_words = total_table_words
        .checked_add(k.checked_mul(4).ok_or(Error::Bounds)?)
        .and_then(|w| w.checked_add(3))
        .ok_or(Error::Bounds)?;
    let total_bytes = total_words.checked_mul(4).ok_or(Error::Bounds)?;
    let mut out = alloc::vec![0u8; total_bytes];
    let written = build_index_into_slice_with_limit(data, &mut out, opts, max_items)?;
    out.truncate(written);
    Ok(out)
}

/// Validate `buf`, append an O(1) Index Block trailer (replacing any prior trailer),
/// and return a [`Flat`] view ready for O(1) lookups without sorting existing directories.
#[cfg(feature = "alloc")]
pub fn append_index(buf: &mut Vec<u8>, opts: IndexOptions) -> Result<Flat<'_>> {
    append_index_with_limit(buf, opts, DEFAULT_MAX_ITEMS)
}

/// Like [`append_index`] with an explicit visited-node budget `max_items`.
#[cfg(feature = "alloc")]
pub fn append_index_with_limit(
    buf: &mut Vec<u8>,
    opts: IndexOptions,
    max_items: usize,
) -> Result<Flat<'_>> {
    let data_len = {
        let f = Flat::from_bytes(buf)?;
        f.data_bytes().len()
    };
    buf.truncate(data_len);
    let idx = build_index_with_limit(buf, opts, max_items)?;
    buf.extend_from_slice(&idx);
    Flat::from_bytes(buf)
}

/// Validate `buf`, sort all `TAGGED`/`MAP`/`SET` directories in place (`ROOT_FLAG_SORTED`),
/// and append an O(1) Index Block trailer (`ROOT_FLAG_INDEXED`).
#[cfg(feature = "alloc")]
pub fn sort_and_index(buf: &mut Vec<u8>, opts: IndexOptions) -> Result<Flat<'_>> {
    let data_len = {
        let f = Flat::from_bytes(buf)?;
        f.data_bytes().len()
    };
    buf.truncate(data_len);
    sort_in_place(buf)?;
    append_index(buf, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_heapsort_stride1_and_stride2() {
        let mut buf = [0u8; 64];
        let mut out = SliceStorage::new(&mut buf);
        let mut s1 = [
            StagedSlot::Inline(50),
            StagedSlot::Inline((-1i32) as u32),
            StagedSlot::Inline(2),
            StagedSlot::Inline(0xD100_0061),
            StagedSlot::Inline(10),
            StagedSlot::Inline((-100i32) as u32),
        ];
        heapsort_staged(&out, &mut s1, 1);
        for i in 1..s1.len() {
            assert_eq!(compare_staged_keys(&out, s1[i - 1], s1[i]), Ordering::Less);
        }

        let w_hi = out.push_padded_bytes(b"zulu").unwrap();
        let w_lo = out.push_padded_bytes(b"alfa").unwrap();
        let mut pairs = [
            StagedSlot::Slice {
                target_word: w_hi,
                len: 4,
            },
            StagedSlot::Inline(1),
            StagedSlot::Inline(99),
            StagedSlot::Inline(2),
            StagedSlot::Slice {
                target_word: w_lo,
                len: 4,
            },
            StagedSlot::Inline(3),
        ];
        heapsort_staged(&out, &mut pairs, 2);
        // Numeric 99 < "alfa" < "zulu", and values stay attached to their keys
        assert!(matches!(pairs[0], StagedSlot::Inline(99)));
        assert!(matches!(pairs[1], StagedSlot::Inline(2)));
        assert!(matches!(pairs[3], StagedSlot::Inline(3)));
        assert!(matches!(pairs[5], StagedSlot::Inline(1)));
    }

    #[test]
    fn unit_decode_int_slice_canonical_bounds() {
        assert!(decode_uint_slice(&0x7FFF_FFFFu32.to_le_bytes()).is_err());
        assert_eq!(
            decode_uint_slice(&0x8000_0000u32.to_le_bytes()),
            Ok(1u64 << 31)
        );
        assert!(decode_uint_slice(&(u32::MAX as u64).to_le_bytes()).is_err());
        assert_eq!(
            decode_uint_slice(&(1u64 << 32).to_le_bytes()),
            Ok(1u64 << 32)
        );

        assert!(decode_neg_slice(&(-(1i32 << 29)).to_le_bytes()).is_err());
        assert_eq!(
            decode_neg_slice(&(-(1i32 << 29) - 1).to_le_bytes()),
            Ok(-(1i64 << 29) - 1)
        );
        assert!(decode_neg_slice(&(i32::MIN as i64).to_le_bytes()).is_err());
        assert_eq!(decode_neg_slice(&i64::MIN.to_le_bytes()), Ok(i64::MIN));
    }
}
