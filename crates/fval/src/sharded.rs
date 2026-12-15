//! 256-way (power-of-two) sharded `MAP` container over standard `fval4` `LIST<MAP>`.
//!
//! Keeps each bucket compact and local (`< 64 KiB`) so compact `HASH_IDX_U16` (`2 B/bucket`)
//! applies up to ~1M entries with zero `WIDE` descriptors, while supporting `O(1)` two-step
//! byte-key lookups (`~60-80 ns`) on `#![no_std]` zero-copy [`Flat`] views.

#[cfg(feature = "alloc")]
use alloc::collections::BTreeMap;
#[cfg(feature = "alloc")]
use alloc::collections::btree_map::Entry;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::flat::{Flat, Kind, Val, murmur3_32};
#[cfg(feature = "alloc")]
use crate::flat::{Builder, IndexOptions, StagedSlot, StagedStack, VecStorage, WordStorage, append_index_with_limit};
#[cfg(feature = "alloc")]
use crate::DEFAULT_MAX_ITEMS;

/// Default shard fanout (`256` buckets), matching 2-hex-digit CAS fanout (`objects/xx/`).
pub const DEFAULT_SHARDS: usize = 256;

/// Maximum supported shard count (must be a power of 2 in `1..=256`).
pub const MAX_SHARDS: usize = 256;

/// Key-to-shard routing strategy for [`ShardedMap`] and [`ShardedMapBuilder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardMode {
    /// Route by `key.first().copied().unwrap_or(0) & (shards - 1)`.
    /// Ideal for uniformly distributed cryptographic keys (e.g. 32-byte fs-verity digests).
    FirstByte,
    /// Route by `murmur3_32(key, 0) & (shards - 1)`.
    /// Ideal for skewed-prefix keys (e.g. file paths or packed `(dev, ino)` pairs).
    Murmur3,
}

impl ShardMode {
    /// Compute the bucket index in `0..shards` (`shards` must be a power of 2).
    #[inline]
    pub fn shard_index(self, key: &[u8], shards: usize) -> usize {
        debug_assert!(shards.is_power_of_two() && shards <= MAX_SHARDS);
        let mask = shards - 1;
        match self {
            Self::FirstByte => (key.first().copied().unwrap_or(0) as usize) & mask,
            Self::Murmur3 => (murmur3_32(key, 0) as usize) & mask,
        }
    }
}

/// Zero-copy `#![no_std]` view over a sharded `LIST` of `MAP` buckets inside an `fval4` buffer.
#[derive(Clone, Copy, Debug)]
pub struct ShardedMap<'a> {
    root: Val<'a>,
    shards: usize,
    mode: ShardMode,
}

impl<'a> ShardedMap<'a> {
    /// Wrap a `LIST` [`Val`] whose elements are `MAP` shards (`1..=256`, power of two).
    pub fn from_val(root: Val<'a>, mode: ShardMode) -> Result<Self> {
        if root.kind()? != Kind::List {
            return Err(Error::TypeMismatch);
        }
        let shards = root.len()?;
        if shards == 0 || shards > MAX_SHARDS || !shards.is_power_of_two() {
            return Err(Error::Invalid);
        }
        Ok(Self { root, shards, mode })
    }

    /// Wrap the root value of a [`Flat`] buffer as a [`ShardedMap`].
    pub fn from_flat(flat: &'a Flat<'a>, mode: ShardMode) -> Result<Self> {
        Self::from_val(flat.root(), mode)
    }

    /// Number of buckets in this sharded map.
    #[inline]
    pub const fn shards(&self) -> usize {
        self.shards
    }

    /// Routing strategy used by this sharded map.
    #[inline]
    pub const fn mode(&self) -> ShardMode {
        self.mode
    }

    /// Borrow the underlying `LIST` value.
    #[inline]
    pub const fn as_val(&self) -> Val<'a> {
        self.root
    }

    /// Lookup a raw byte key in its assigned shard `MAP`.
    #[inline]
    pub fn get_bytes(&self, key: &[u8]) -> Result<Option<Val<'a>>> {
        let idx = self.mode.shard_index(key, self.shards);
        let bucket = self.root.at(idx)?;
        bucket.get_bytes(key)
    }

    /// Return the total number of entries summed across all shard `MAP`s.
    pub fn len(&self) -> Result<usize> {
        let mut total = 0usize;
        for i in 0..self.shards {
            let bucket = self.root.at(i)?;
            if bucket.kind()? != Kind::Map {
                return Err(Error::TypeMismatch);
            }
            total = total.checked_add(bucket.len()?).ok_or(Error::Bounds)?;
        }
        Ok(total)
    }

    /// Returns `true` when all shard `MAP`s are empty.
    pub fn is_empty(&self) -> Result<bool> {
        for i in 0..self.shards {
            let bucket = self.root.at(i)?;
            if bucket.kind()? != Kind::Map {
                return Err(Error::TypeMismatch);
            }
            if !bucket.is_empty()? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Visit every `(key_bytes, value)` across all shards in bucket order without heap allocation.
    pub fn for_each(&self, mut f: impl FnMut(&'a [u8], Val<'a>) -> Result<()>) -> Result<()> {
        for i in 0..self.shards {
            let bucket = self.root.at(i)?;
            if bucket.kind()? != Kind::Map {
                return Err(Error::TypeMismatch);
            }
            let n = bucket.len()?;
            for j in 0..n {
                let (k, v) = bucket.pair_at(j)?;
                f(k.as_bytes()?, v)?;
            }
        }
        Ok(())
    }
}

/// Alloc-backed builder for deduplicated, canonically ordered sharded `fval4` maps.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct ShardedMapBuilder<V> {
    shards: usize,
    mode: ShardMode,
    buckets: Vec<BTreeMap<Vec<u8>, V>>,
}

#[cfg(feature = "alloc")]
impl<V> ShardedMapBuilder<V> {
    /// Create a new builder with `DEFAULT_SHARDS` (`256`) buckets.
    pub fn new(mode: ShardMode) -> Self {
        Self::with_shards(DEFAULT_SHARDS, mode).expect("256 is a valid power-of-2 shard count")
    }

    /// Create a builder with an explicit power-of-two shard count in `1..=256`.
    pub fn with_shards(shards: usize, mode: ShardMode) -> Result<Self> {
        if shards == 0 || shards > MAX_SHARDS || !shards.is_power_of_two() {
            return Err(Error::Invalid);
        }
        let mut buckets = Vec::with_capacity(shards);
        buckets.resize_with(shards, BTreeMap::new);
        Ok(Self {
            shards,
            mode,
            buckets,
        })
    }

    /// Number of buckets in this builder.
    #[inline]
    pub fn shards(&self) -> usize {
        self.shards
    }

    /// Routing strategy of this builder.
    #[inline]
    pub fn mode(&self) -> ShardMode {
        self.mode
    }

    /// Insert or replace `key -> value` inside its target shard, returning any prior value.
    pub fn insert(&mut self, key: Vec<u8>, value: V) -> Option<V> {
        let idx = self.mode.shard_index(&key, self.shards);
        self.buckets[idx].insert(key, value)
    }

    /// Insert a new value or merge with an existing entry in the target shard.
    pub fn insert_or_update(&mut self, key: Vec<u8>, value: V, merge: impl FnOnce(&mut V, V)) {
        let idx = self.mode.shard_index(&key, self.shards);
        match self.buckets[idx].entry(key) {
            Entry::Vacant(e) => {
                e.insert(value);
            }
            Entry::Occupied(mut e) => merge(e.get_mut(), value),
        }
    }

    /// Get a `BTreeMap` entry handle in the target shard for in-place updates.
    pub fn entry(&mut self, key: Vec<u8>) -> Entry<'_, Vec<u8>, V> {
        let idx = self.mode.shard_index(&key, self.shards);
        self.buckets[idx].entry(key)
    }

    /// Total number of distinct keys across all buckets.
    pub fn len(&self) -> usize {
        self.buckets.iter().map(BTreeMap::len).sum()
    }

    /// Returns `true` if no keys have been inserted.
    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(BTreeMap::is_empty)
    }

    /// Emit this sharded map (`LIST` of `MAP`s) into an existing `fval4` [`Builder`].
    ///
    /// Keys and values for each bucket are emitted right before that bucket's `MAP` directory
    /// so entries remain compact and local without `WIDE` descriptors.
    pub fn write_into<W: WordStorage, S: StagedStack, F>(
        &self,
        builder: &mut Builder<W, S>,
        mut write_val: F,
    ) -> Result<()>
    where
        F: FnMut(&mut Builder<W, S>, &V) -> Result<()>,
    {
        builder.begin_list()?;
        for bucket in &self.buckets {
            builder.begin_map()?;
            for (k, v) in bucket {
                builder.bytes(k)?;
                write_val(builder, v)?;
            }
            builder.end()?;
        }
        builder.end()
    }

    /// Build a standalone sorted and O(1) hash-indexed `fval4` buffer.
    pub fn finish_indexed<F>(&self, opts: IndexOptions, write_val: F) -> Result<Vec<u8>>
    where
        F: FnMut(&mut Builder<VecStorage, Vec<StagedSlot>>, &V) -> Result<()>,
    {
        let mut b = Builder::new_vec().with_sorted(true);
        self.write_into(&mut b, write_val)?;
        let mut buf = b.finish_vec()?;
        let max_items = (buf.len() / 4).max(DEFAULT_MAX_ITEMS);
        append_index_with_limit(&mut buf, opts, max_items)?;
        Ok(buf)
    }
}
