//! Zero-copy packet pool traits, `fval::wire::Sink` adapter, and aligned pool implementations.
//!
//! `fval` wire (`fval2`) and flat (`fval4`) formats operate over single contiguous
//! byte regions instead of scattered heap allocations. [`PoolPacket`] and [`PacketPool`]
//! provide the matching ownership contract:
//! - leases are `Send` + `!Sync` and expose `&mut [u8]` only when uniquely owned (`refs == 1`),
//! - outbound wire data starts at [`DEFAULT_HEADROOM`] (`range().start`, `144` bytes by default)
//!   so link, crypto, and envelope layers can prepend headers and append trailers in-place,
//! - while uniquely owned (`is_unique()`), the unused headroom (`0..range().start`) and unused
//!   tailroom (`range().end..slot_len`) are free scratch memory for the current owner (e.g.,
//!   temporary framing, crypto scratch, or `fval` work buffers) because only `range()` is sent
//!   on the wire and downstream layers may freely overwrite bytes outside `range()`,
//! - [`StaticPool`] runs in pure `#![no_std]` without `alloc`, while [`LazyPool`] (`alloc`)
//!   warms/trims 16-byte-aligned buffers on demand.

#[cfg(feature = "alloc")]
use alloc::alloc::{Layout, alloc_zeroed, dealloc};
#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::sync::Arc;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::Range;
#[cfg(feature = "alloc")]
use core::ptr;
#[cfg(feature = "alloc")]
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
#[cfg(feature = "alloc")]
use core::sync::atomic::AtomicUsize;

use fval::wire::Sink;

/// Default bytes reserved before the payload window for link, QUIC, and envelope headers.
///
/// Outbound data to send on the wire starts at this offset (`range().start`). Chosen as a
/// multiple of 16 (`144` bytes) so payloads at `DEFAULT_HEADROOM` preserve 16-byte alignment
/// for DMA/AEAD and 4-byte alignment for `fval::flat`. While uniquely owned, bytes before
/// `range().start` are also free scratch for the current holder until downstream layers
/// prepend outer headers.
pub const DEFAULT_HEADROOM: usize = 144;
/// Default maximum payload window (`1500` bytes, standard Ethernet/radio MTU).
pub const DEFAULT_MAX_PAYLOAD: usize = 1500;
/// Default bytes reserved after the payload window for AEAD tags, FCS trailers, or temporary
/// tail scratch while uniquely owned (`range().end..slot_len`).
pub const DEFAULT_TAIL: usize = 60;
/// Total slot byte size matching [`PoolGeometry::DEFAULT`] (`144 + 1500 + 60 = 1704`).
pub const DEFAULT_SLOT_SIZE: usize = DEFAULT_HEADROOM + DEFAULT_MAX_PAYLOAD + DEFAULT_TAIL;

/// Alignment applied to static and heap-allocated pool slots so `fval::flat` (4/8-byte aligned)
/// and SIMD/DMA engines can operate directly in place without intermediate copies.
#[cfg(any(feature = "alloc", test))]
const SLOT_ALIGN: usize = 16;

/// Slot layout geometry separating headroom, payload MTU, and tailroom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolGeometry {
    /// Bytes reserved before the active wire payload (`range().start`) for in-place header
    /// prepending; usable as temporary scratch while uniquely owned (`is_unique()`).
    pub headroom: usize,
    /// Maximum active payload bytes expected in a single packet.
    pub max_payload: usize,
    /// Bytes reserved after the payload (`range().end..slot_len`) for in-place AEAD tags,
    /// trailers, or temporary scratch while uniquely owned (`is_unique()`).
    pub tail: usize,
}

impl PoolGeometry {
    /// Default geometry (`144` headroom, `1500` max payload, `60` tail).
    pub const DEFAULT: Self = Self {
        headroom: DEFAULT_HEADROOM,
        max_payload: DEFAULT_MAX_PAYLOAD,
        tail: DEFAULT_TAIL,
    };

    /// Total byte capacity required for each slot in the pool.
    #[inline]
    pub const fn slot_size(self) -> usize {
        self.headroom + self.max_payload + self.tail
    }
}

impl Default for PoolGeometry {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors returned by packet pool allocation and range-manipulation operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    /// Pool has no free slots or caller reached its reservation floor.
    Exhausted,
    /// Packet has multiple live clones (`refs > 1`) and cannot be mutated in-place.
    Shared,
    /// Requested byte range exceeds slot capacity or headroom/tailroom bounds.
    InvalidRange,
}

/// Owned or reference-counted contiguous buffer lease from a [`PacketPool`].
///
/// Leases are designed around zero-copy in-place framing: wire payloads start at
/// `range().start` (`headroom`, `144` bytes by default) and end at `range().end`, leaving
/// tailroom up to `slot_slice().len()`. When `is_unique()`, bytes outside `range()`—both the
/// `headroom` prefix (`0..range().start`) and `tailroom` suffix (`range().end..slot_len`)—are
/// free scratch memory for the current owner (via [`Self::slot_slice_mut`] / [`Self::tail_mut`]);
/// only `range()` is sent on the wire, and downstream owners may overwrite anything outside it.
pub trait PoolPacket: Sized {
    /// Full underlying slot buffer `[0 .. slot_capacity]`.
    fn slot_slice(&self) -> &[u8];

    /// Exclusive mutable access to the full slot buffer; fails with [`PoolError::Shared`]
    /// whenever clones exist so shared reads never alias a mutable borrow.
    ///
    /// When `is_unique()`, callers may freely use both `0..range().start` (headroom) and
    /// `range().end..slot_len` (tailroom) as scratch storage without affecting the wire payload
    /// in `range()`.
    fn slot_slice_mut(&mut self) -> Result<&mut [u8], PoolError>;

    /// Active payload range `[start .. end]` within `slot_slice()`.
    fn range(&self) -> Range<usize>;

    /// Update the active payload range `[start .. end]` to strip or prepend headers in-place.
    fn set_range(&mut self, range: Range<usize>) -> Result<(), PoolError>;

    /// Whether this lease is the sole live reference (`refs == 1`) and safe to mutate in-place.
    fn is_unique(&self) -> bool;

    /// Retain an additional reference without copying payload bytes (e.g., for retransmit queues).
    fn try_clone(&self) -> Result<Self, PoolError>;

    /// Borrow the active payload slice `&slot_slice()[range()]` without copying.
    #[inline]
    fn bytes(&self) -> &[u8] {
        &self.slot_slice()[self.range()]
    }

    /// Length of the active payload in bytes.
    #[inline]
    fn len(&self) -> usize {
        let r = self.range();
        r.end - r.start
    }

    /// Whether the active payload is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Mutable borrow of the active payload slice for in-place encryption or header patching.
    #[inline]
    fn bytes_mut(&mut self) -> Result<&mut [u8], PoolError> {
        let r = self.range();
        let slot = self.slot_slice_mut()?;
        slot.get_mut(r).ok_or(PoolError::InvalidRange)
    }

    /// Writable headroom bytes available before `range().start` (`0..range().start`).
    ///
    /// Wire data starts at `range().start`; when `is_unique()`, this leading region is free
    /// scratch for the current owner (via [`Self::slot_slice_mut`]) and for prepending outer
    /// headers in-place.
    #[inline]
    fn headroom(&self) -> usize {
        self.range().start
    }

    /// Writable tailroom bytes available after `range().end` (`range().end..slot_len`).
    ///
    /// When `is_unique()`, this trailing region is free scratch for the current owner as well
    /// as space for appending AEAD tags, FCS trailers, or streamed payload bytes in-place.
    #[inline]
    fn tailroom(&self) -> usize {
        self.slot_slice().len().saturating_sub(self.range().end)
    }

    /// Mutable slice covering remaining tailroom (`range().end .. slot_len`) for zero-copy
    /// writes directly from sockets, decoders, serializers, or temporary scratch; advance
    /// the active range afterward with [`Self::commit_tail`] for bytes meant for the wire.
    #[inline]
    fn tail_mut(&mut self) -> Result<&mut [u8], PoolError> {
        let end = self.range().end;
        let slot = self.slot_slice_mut()?;
        slot.get_mut(end..).ok_or(PoolError::InvalidRange)
    }

    /// Commit `n` bytes previously written into [`Self::tail_mut`] as active payload without copying.
    #[inline]
    fn commit_tail(&mut self, n: usize) -> Result<(), PoolError> {
        let r = self.range();
        let new_end = r.end.checked_add(n).ok_or(PoolError::InvalidRange)?;
        if new_end > self.slot_slice().len() {
            return Err(PoolError::InvalidRange);
        }
        self.set_range(r.start..new_end)
    }

    /// Advance `range().start` by `n` bytes to strip an outer header in-place without moving body bytes.
    #[inline]
    fn consume_prefix(&mut self, n: usize) -> Result<(), PoolError> {
        let r = self.range();
        let new_start = r.start.checked_add(n).ok_or(PoolError::InvalidRange)?;
        if new_start > r.end {
            return Err(PoolError::InvalidRange);
        }
        self.set_range(new_start..r.end)
    }

    /// Shrink the active payload to `len` bytes from `range().start` to strip trailers in-place.
    #[inline]
    fn truncate(&mut self, len: usize) -> Result<(), PoolError> {
        let r = self.range();
        let new_end = r.start.checked_add(len).ok_or(PoolError::InvalidRange)?;
        if new_end > r.end {
            return Err(PoolError::InvalidRange);
        }
        self.set_range(r.start..new_end)
    }

    /// Prepend `header` into headroom immediately before `range().start`.
    ///
    /// Copies `header` into the packet's pre-reserved headroom so the larger packet
    /// body stays untouched in-place (avoiding body relocation or extra scatter buffers).
    #[inline]
    fn prepend(&mut self, header: &[u8]) -> Result<(), PoolError> {
        let r = self.range();
        let new_start = r
            .start
            .checked_sub(header.len())
            .ok_or(PoolError::InvalidRange)?;
        let slot = self.slot_slice_mut()?;
        slot[new_start..r.start].copy_from_slice(header);
        self.set_range(new_start..r.end)
    }

    /// Append `payload` into tailroom immediately after `range().end`.
    ///
    /// Copies `payload` when callers already hold a finished slice; prefer
    /// [`Self::tail_mut`] + [`Self::commit_tail`] or [`PacketSink`] when producing
    /// data directly to eliminate the copy.
    #[inline]
    fn append(&mut self, payload: &[u8]) -> Result<(), PoolError> {
        let r = self.range();
        let new_end = r
            .end
            .checked_add(payload.len())
            .ok_or(PoolError::InvalidRange)?;
        let slot = self.slot_slice_mut()?;
        if new_end > slot.len() {
            return Err(PoolError::InvalidRange);
        }
        slot[r.end..new_end].copy_from_slice(payload);
        self.set_range(r.start..new_end)
    }

    /// Underlying runtime handle when backed by an external shared/DMA pool, or `None` for CPU pools.
    ///
    /// Exposed on `PoolPacket` so hardware crypto offloads can transform packets without
    /// requiring a separate trait bound across generic transport code.
    #[inline]
    fn native_packet_handle(&self) -> Option<u32> {
        None
    }

    /// Atomically replace this lease's native handle and active byte range after an
    /// out-of-place hardware/DMA transform without allocating a new wrapper lease.
    #[inline]
    fn swap_native_packet(&mut self, _handle: u32, _range: Range<usize>) -> Result<(), PoolError> {
        Err(PoolError::InvalidRange)
    }
}

/// Abstracted synchronous packet pool provider.
///
/// Allocation is synchronous and non-blocking (returning [`PoolError::Exhausted`] rather
/// than awaiting) because pool pressure is handled via backpressure and priority drops
/// inside packet schedulers and RX callbacks rather than stalling I/O tasks.
pub trait PacketPool {
    /// Contiguous packet lease type produced by this pool.
    type Packet: PoolPacket;

    /// Default payload start offset (`range.start` after `alloc`).
    fn headroom(&self) -> usize;

    /// Maximum active payload bytes after `headroom()`.
    fn max_payload(&self) -> usize;

    /// Allocate a uniquely owned packet positioned at `headroom()..headroom()`.
    fn alloc(&self) -> Result<Self::Packet, PoolError>;

    /// Allocate a uniquely owned packet positioned at custom `headroom..headroom` when a
    /// protocol needs extra or zero header reserve.
    fn alloc_with_headroom(&self, headroom: usize) -> Result<Self::Packet, PoolError> {
        let mut pkt = self.alloc()?;
        pkt.set_range(headroom..headroom)?;
        Ok(pkt)
    }

    /// Allocate a uniquely owned packet while keeping at least `reserved` slots free
    /// so high-priority control/ACK traffic cannot be starved by bulk sends.
    fn alloc_reserving(&self, reserved: usize) -> Result<Self::Packet, PoolError> {
        if self.available() <= reserved {
            return Err(PoolError::Exhausted);
        }
        self.alloc()
    }

    /// Remaining free slots currently available in the pool.
    fn available(&self) -> usize;
}

/// Zero-copy [`fval::wire::Sink`] writing serialized bytes directly into a [`PoolPacket`]'s tailroom.
///
/// Verifies unique ownership up front so `fval::wire::Encoder` streams straight into the
/// packet slot without intermediate heap buffers or `Vec` growth. Call [`Self::finish`] to
/// commit the appended byte count into the packet's active range.
pub struct PacketSink<'a, P: PoolPacket> {
    pkt: &'a mut P,
    base_start: usize,
    base_end: usize,
    written: usize,
}

impl<'a, P: PoolPacket> PacketSink<'a, P> {
    /// Start appending `fval::wire` bytes at `pkt.range().end`.
    ///
    /// Fails immediately with [`PoolError::Shared`] if `pkt` has other live clones.
    pub fn new(pkt: &'a mut P) -> Result<Self, PoolError> {
        let r = pkt.range();
        let _ = pkt.slot_slice_mut()?;
        Ok(Self {
            pkt,
            base_start: r.start,
            base_end: r.end,
            written: 0,
        })
    }

    /// Number of bytes written into the packet so far.
    #[inline]
    pub const fn written(&self) -> usize {
        self.written
    }

    /// Commit the bytes written through this sink into the packet's active range and return
    /// how many bytes were appended.
    pub fn finish(self) -> Result<usize, PoolError> {
        let written = self.written;
        self.pkt
            .set_range(self.base_start..self.base_end + written)?;
        Ok(written)
    }
}

impl<P: PoolPacket> Sink for PacketSink<'_, P> {
    #[inline]
    fn write_byte(&mut self, b: u8) -> fval::Result<()> {
        let pos = self.base_end + self.written;
        let slot = self.pkt.slot_slice_mut().map_err(|_| fval::Error::BufFull)?;
        let cell = slot.get_mut(pos).ok_or(fval::Error::BufFull)?;
        *cell = b;
        self.written += 1;
        Ok(())
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) -> fval::Result<()> {
        let pos = self.base_end + self.written;
        let end = pos.checked_add(bytes.len()).ok_or(fval::Error::BufFull)?;
        let slot = self.pkt.slot_slice_mut().map_err(|_| fval::Error::BufFull)?;
        let dst = slot.get_mut(pos..end).ok_or(fval::Error::BufFull)?;
        dst.copy_from_slice(bytes);
        self.written += bytes.len();
        Ok(())
    }

    #[inline]
    fn len(&self) -> usize {
        self.written
    }
}

// ============================================================================
// 1. StaticPool (unconditional #![no_std], 16-byte aligned inline slots)
// ============================================================================

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AlignedSlot<const MTU: usize>([u8; MTU]);

/// Fixed-capacity inline `[[u8; MTU]; SLOTS]` packet pool (`SLOTS <= 32`) requiring no allocator.
///
/// Uses an `AtomicU32` bitmap instead of `AtomicU64` so the pool compiles identically on
/// 32-bit embedded targets (`riscv32imac`, `xtensa`) that lack native 64-bit atomics.
pub struct StaticPool<const SLOTS: usize, const MTU: usize = DEFAULT_SLOT_SIZE> {
    free: AtomicU32,
    references: [AtomicU8; SLOTS],
    headroom: usize,
    max_payload: usize,
    packets: UnsafeCell<[AlignedSlot<MTU>; SLOTS]>,
}

// SAFETY: A slot is accessed mutably (`slot_slice_mut`) only when:
// 1. Its bit in `free` is 0 and `references[slot] == 1` (checked via `Acquire` load), AND
// 2. The caller holds `&'a mut StaticPacketLease`, and `StaticPacketLease` is `!Sync`
//    (`PhantomData<*const ()>`), so no other thread can concurrently call `try_clone(&self)`
//    or `slot_slice(&self)` on that sole lease instance while `&'a mut [u8]` is live.
// Whenever `references[slot] > 1`, `slot_slice_mut` returns `Err(PoolError::Shared)`,
// so all live leases only ever obtain shared `&[u8]` slices via `slot_slice(&self)`.
unsafe impl<const SLOTS: usize, const MTU: usize> Sync for StaticPool<SLOTS, MTU> {}
unsafe impl<const SLOTS: usize, const MTU: usize> Send for StaticPool<SLOTS, MTU> {}

const fn slot_mask(slots: usize) -> u32 {
    if slots == 32 {
        u32::MAX
    } else {
        (1u32 << slots) - 1
    }
}

impl<const SLOTS: usize, const MTU: usize> StaticPool<SLOTS, MTU> {
    /// Construct a fixed-capacity static pool with [`DEFAULT_HEADROOM`] and [`DEFAULT_TAIL`].
    pub const fn new() -> Self {
        Self::with_geometry(
            DEFAULT_HEADROOM,
            MTU.saturating_sub(DEFAULT_HEADROOM + DEFAULT_TAIL),
        )
    }

    /// Construct a fixed-capacity static pool with explicit `headroom` and `max_payload`.
    pub const fn with_geometry(headroom: usize, max_payload: usize) -> Self {
        assert!(SLOTS > 0 && SLOTS <= 32);
        assert!(headroom + max_payload <= MTU);
        Self {
            free: AtomicU32::new(slot_mask(SLOTS)),
            references: [const { AtomicU8::new(0) }; SLOTS],
            headroom,
            max_payload,
            packets: UnsafeCell::new([const { AlignedSlot([0; MTU]) }; SLOTS]),
        }
    }

    /// Total configured slots in this static pool.
    #[inline]
    pub const fn capacity(&self) -> usize {
        SLOTS
    }

    /// Number of slots currently free.
    #[inline]
    pub fn available(&self) -> usize {
        self.free.load(Ordering::Acquire).count_ones() as usize
    }

    /// Synchronously acquire one free slot while preserving at least `reserved` free slots.
    pub fn acquire_reserving(
        &self,
        reserved: usize,
    ) -> Result<StaticPacketLease<'_, SLOTS, MTU>, PoolError> {
        let mut current = self.free.load(Ordering::Acquire);
        loop {
            if (current.count_ones() as usize) <= reserved {
                return Err(PoolError::Exhausted);
            }
            let bit = current.trailing_zeros() as usize;
            let next = current & !(1u32 << bit);
            match self.free.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.references[bit].store(1, Ordering::Release);
                    return Ok(StaticPacketLease {
                        pool: self,
                        slot: bit as u8,
                        range: self.headroom..self.headroom,
                        _not_sync: PhantomData,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn release_slot(&self, slot: usize) {
        let bit = 1u32 << slot;
        self.free.fetch_or(bit, Ordering::AcqRel);
    }
}

impl<const SLOTS: usize, const MTU: usize> Default for StaticPool<SLOTS, MTU> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reference-counted lease into a [`StaticPool`].
///
/// Intentionally `Send` + `!Sync`: cross-thread sharing uses [`PoolPacket::try_clone`] rather than
/// `&StaticPacketLease`, guaranteeing that `&mut self` + `references[slot] == 1` provides
/// non-aliased exclusive mutable access without racing a concurrent `try_clone(&self)` or
/// `slot_slice(&self)` on another thread.
pub struct StaticPacketLease<'a, const SLOTS: usize, const MTU: usize = DEFAULT_SLOT_SIZE> {
    pool: &'a StaticPool<SLOTS, MTU>,
    slot: u8,
    range: Range<usize>,
    _not_sync: PhantomData<*const ()>,
}

// SAFETY: Moving ownership of a `StaticPacketLease` to another thread is safe because
// `StaticPool` is `Sync` and reference counting uses `AcqRel` atomics.
unsafe impl<const SLOTS: usize, const MTU: usize> Send for StaticPacketLease<'_, SLOTS, MTU> {}

impl<const SLOTS: usize, const MTU: usize> core::fmt::Debug for StaticPacketLease<'_, SLOTS, MTU> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticPacketLease")
            .field("slot", &self.slot)
            .field("range", &self.range)
            .finish()
    }
}

impl<const SLOTS: usize, const MTU: usize> PoolPacket for StaticPacketLease<'_, SLOTS, MTU> {
    fn slot_slice(&self) -> &[u8] {
        let idx = self.slot as usize;
        debug_assert!(self.pool.references[idx].load(Ordering::Acquire) >= 1);
        // SAFETY: While `self` exists, `references[idx] >= 1` and the slot cannot be reallocated.
        // Because `StaticPacketLease` is `!Sync`, either `references[idx] == 1` (so Rust's borrow
        // checker forbids concurrent `slot_slice_mut(&mut self)`) or `references[idx] > 1` (in which
        // case `slot_slice_mut` rejects all leases with `PoolError::Shared`).
        unsafe { &(*self.pool.packets.get())[idx].0 }
    }

    fn slot_slice_mut(&mut self) -> Result<&mut [u8], PoolError> {
        let idx = self.slot as usize;
        if self.pool.references[idx].load(Ordering::Acquire) != 1 {
            return Err(PoolError::Shared);
        }
        // SAFETY: `references[idx] == 1` proves `self` is the sole live lease for `idx`.
        // Because `StaticPacketLease` is `!Sync` and we hold `&'a mut self`, neither `try_clone(&self)`
        // nor `slot_slice(&self)` can run concurrently for the lifetime `'a` of the slice.
        Ok(unsafe { &mut (*self.pool.packets.get())[idx].0 })
    }

    fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    fn set_range(&mut self, range: Range<usize>) -> Result<(), PoolError> {
        if range.start > range.end || range.end > MTU {
            return Err(PoolError::InvalidRange);
        }
        self.range = range;
        Ok(())
    }

    fn is_unique(&self) -> bool {
        self.pool.references[self.slot as usize].load(Ordering::Acquire) == 1
    }

    fn try_clone(&self) -> Result<Self, PoolError> {
        let refs = &self.pool.references[self.slot as usize];
        let mut cur = refs.load(Ordering::Acquire);
        loop {
            if cur == 0 || cur == u8::MAX {
                return Err(PoolError::Exhausted);
            }
            match refs.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Self {
                        pool: self.pool,
                        slot: self.slot,
                        range: self.range.clone(),
                        _not_sync: PhantomData,
                    });
                }
                Err(observed) => cur = observed,
            }
        }
    }
}

impl<const SLOTS: usize, const MTU: usize> Drop for StaticPacketLease<'_, SLOTS, MTU> {
    fn drop(&mut self) {
        let idx = self.slot as usize;
        if self.pool.references[idx].fetch_sub(1, Ordering::AcqRel) == 1 {
            self.pool.release_slot(idx);
        }
    }
}

impl<'a, const SLOTS: usize, const MTU: usize> PacketPool for &'a StaticPool<SLOTS, MTU> {
    type Packet = StaticPacketLease<'a, SLOTS, MTU>;

    fn headroom(&self) -> usize {
        self.headroom
    }

    fn max_payload(&self) -> usize {
        self.max_payload
    }

    fn alloc(&self) -> Result<Self::Packet, PoolError> {
        self.acquire_reserving(0)
    }

    fn alloc_reserving(&self, reserved: usize) -> Result<Self::Packet, PoolError> {
        self.acquire_reserving(reserved)
    }

    fn available(&self) -> usize {
        StaticPool::available(self)
    }
}

// ============================================================================
// 2. LazyPool (`alloc`, 16-byte aligned lazy-allocated & cached slots)
// ============================================================================

#[cfg(feature = "alloc")]
mod lazy_pool {
    use super::*;

    fn aligned_layout(slot_size: usize) -> Layout {
        Layout::from_size_align(slot_size.max(1), SLOT_ALIGN).expect("valid packet slot layout")
    }

    fn alloc_slot_buf(slot_size: usize) -> *mut u8 {
        let layout = aligned_layout(slot_size);
        // SAFETY: `layout.size()` is non-zero (`slot_size.max(1)`).
        unsafe { alloc_zeroed(layout) }
    }

    unsafe fn free_slot_buf(ptr: *mut u8, slot_size: usize) {
        if !ptr.is_null() {
            let layout = aligned_layout(slot_size);
            // SAFETY: Every pointer stored in `LazyInner::mem` was allocated with `aligned_layout(slot_size)`.
            unsafe { dealloc(ptr, layout) };
        }
    }

    struct LazyInner {
        slots: usize,
        slot_size: usize,
        headroom: usize,
        max_payload: usize,
        keep: AtomicU32,
        free_count: AtomicU32,
        buffers: AtomicU32,
        next_hint: AtomicUsize,
        refs: Box<[AtomicU32]>,
        mem: Box<[AtomicPtr<u8>]>,
        free_heap: Option<fn() -> usize>,
        reserve_bytes: usize,
    }

    impl Drop for LazyInner {
        fn drop(&mut self) {
            for ptr_cell in self.mem.iter() {
                let p = ptr_cell.swap(ptr::null_mut(), Ordering::AcqRel);
                unsafe { free_slot_buf(p, self.slot_size) };
            }
        }
    }

    /// Thread-safe dynamically populated packet pool with a warm idle buffer cache.
    ///
    /// Slots start unallocated and acquire 16-byte-aligned backing storage on demand,
    /// keeping up to `keep` (default `2`) idle buffers cached so steady-state transfers
    /// avoid global allocator traffic while bursts above `keep` reclaim memory on normal
    /// [`LazyPacket`] drop.
    ///
    /// **Interrupt / ISR safety:** Normal `Drop for LazyPacket` may deallocate excess burst
    /// buffers or (if the [`LazyPool`] itself was dropped) free the backing `LazyInner` state.
    /// Hard interrupt handlers must use [`StaticPool`](super::StaticPool), or task-backed RX
    /// callbacks keeping `LazyPool` alive can pair [`LazyPool::acquire_cached`] with
    /// [`LazyPool::release_cached`] and call [`LazyPool::trim`] from task context.
    #[derive(Clone)]
    pub struct LazyPool {
        inner: Arc<LazyInner>,
    }

    /// Reference-counted 16-byte-aligned packet lease allocated from [`LazyPool`].
    ///
    /// Intentionally `Send` + `!Sync` (`PhantomData<*const ()>`): cross-thread sharing uses
    /// [`PoolPacket::try_clone`], ensuring `&mut self` + `refs == 1` guarantees non-aliased
    /// exclusive access to the underlying slot buffer.
    ///
    /// Dropping a [`LazyPacket`] may invoke the global allocator (`dealloc`) if `buffers >
    /// keep` or if it holds the final `Arc` reference to the pool; use
    /// [`LazyPool::release_cached`] when releasing without deallocation.
    pub struct LazyPacket {
        pool: Arc<LazyInner>,
        slot_idx: usize,
        range: Range<usize>,
        _not_sync: PhantomData<*const ()>,
    }

    // SAFETY: Moving `LazyPacket` across threads is safe because `LazyInner` synchronizes
    // slot ownership and buffer lifetime via `AcqRel` atomics.
    unsafe impl Send for LazyPacket {}

    impl LazyPool {
        /// Create a lazy pool with `capacity` slots of `(headroom, max_payload, tail)`
        /// and `keep = 2` warm idle slots.
        pub fn new(capacity: usize, headroom: usize, max_payload: usize, tail: usize) -> Self {
            let slots = capacity.clamp(1, u32::MAX as usize);
            let slot_size = headroom + max_payload + tail;
            let mut refs = Vec::with_capacity(slots);
            let mut mem = Vec::with_capacity(slots);
            for _ in 0..slots {
                refs.push(AtomicU32::new(0));
                mem.push(AtomicPtr::new(ptr::null_mut()));
            }
            Self {
                inner: Arc::new(LazyInner {
                    slots,
                    slot_size,
                    headroom,
                    max_payload,
                    keep: AtomicU32::new(2),
                    free_count: AtomicU32::new(slots as u32),
                    buffers: AtomicU32::new(0),
                    next_hint: AtomicUsize::new(0),
                    refs: refs.into_boxed_slice(),
                    mem: mem.into_boxed_slice(),
                    free_heap: None,
                    reserve_bytes: 0,
                }),
            }
        }

        /// Create a lazy pool with [`PoolGeometry::DEFAULT`].
        pub fn with_default_geometry(capacity: usize) -> Self {
            Self::new(
                capacity,
                DEFAULT_HEADROOM,
                DEFAULT_MAX_PAYLOAD,
                DEFAULT_TAIL,
            )
        }

        /// Create a lazy pool enforcing a heap-reserve floor (`free_heap() >= slot_size + reserve_bytes`)
        /// so packet bursts cannot exhaust critical system heap.
        pub fn with_heap_policy(
            capacity: usize,
            keep: u16,
            free_heap: fn() -> usize,
            reserve_bytes: usize,
        ) -> Self {
            let mut p = Self::with_default_geometry(capacity);
            if let Some(inner) = Arc::get_mut(&mut p.inner) {
                inner.keep.store(u32::from(keep), Ordering::Relaxed);
                inner.free_heap = Some(free_heap);
                inner.reserve_bytes = reserve_bytes;
            }
            p
        }

        /// Total slot capacity of the pool.
        #[inline]
        pub fn slots(&self) -> usize {
            self.inner.slots
        }

        /// Byte size of each backing slot.
        #[inline]
        pub fn slot_size(&self) -> usize {
            self.inner.slot_size
        }

        /// Set how many idle slots retain their heap buffer across release (`keep`, default `2`).
        #[inline]
        pub fn set_keep(&self, keep: u16) {
            self.inner.keep.store(u32::from(keep), Ordering::Release);
        }

        /// Current idle buffer retention target.
        #[inline]
        pub fn keep(&self) -> u16 {
            self.inner.keep.load(Ordering::Acquire) as u16
        }

        /// Number of slots currently holding backing storage (in use + warm idle).
        #[inline]
        pub fn allocated(&self) -> usize {
            self.inner.buffers.load(Ordering::Acquire) as usize
        }

        /// Number of idle slots that currently hold a pre-allocated buffer ready for
        /// allocation without invoking the global allocator.
        pub fn cached_available(&self) -> usize {
            let mut n = 0usize;
            for i in 0..self.inner.slots {
                if !self.inner.mem[i].load(Ordering::Acquire).is_null()
                    && self.inner.refs[i].load(Ordering::Acquire) == 0
                {
                    n += 1;
                }
            }
            n
        }

        /// Pre-allocate up to `target` warm idle buffers ahead of time so steady-state or
        /// real-time bursts avoid global allocator latency.
        pub fn prewarm(&self, target: usize) {
            let cap = target.min(self.inner.slots);
            let mut held = Vec::with_capacity(cap);
            for _ in 0..cap {
                let Some(slot) = self.acquire_slot(0, 2) else {
                    break;
                };
                held.push(slot);
            }
            for slot in held {
                self.release_slot(slot);
            }
        }

        /// Reclaim idle buffers above `keep`.
        ///
        /// Reserves a free slot count via `free_count` before locking `refs[i]: 0 -> 1`
        /// so concurrent `acquire_slot` callers never miscount a transiently-trimmed slot
        /// as occupied and spuriously fail with [`PoolError::Exhausted`].
        pub fn trim(&self) {
            let slots = self.inner.slots as u32;
            let mut cursor = 0usize;
            while cursor < self.inner.slots {
                let keep = self.inner.keep.load(Ordering::Acquire);
                let in_use = slots.saturating_sub(self.inner.free_count.load(Ordering::Acquire));
                if self.inner.buffers.load(Ordering::Acquire) <= keep.saturating_add(in_use) {
                    return;
                }
                // Reserve a free slot before inspecting/locking `refs[i]` so `free_count`
                // stays a conservative lower bound on `refs == 0` slots.
                let mut cur_free = self.inner.free_count.load(Ordering::Acquire);
                loop {
                    if cur_free == 0 {
                        return;
                    }
                    match self.inner.free_count.compare_exchange_weak(
                        cur_free,
                        cur_free - 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(obs) => cur_free = obs,
                    }
                }

                let mut trimmed = false;
                while cursor < self.inner.slots {
                    let i = cursor;
                    cursor += 1;
                    if self.inner.mem[i].load(Ordering::Acquire).is_null() {
                        continue;
                    }
                    if self.inner.refs[i]
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let old = self.inner.mem[i].swap(ptr::null_mut(), Ordering::AcqRel);
                        if !old.is_null() {
                            unsafe { free_slot_buf(old, self.inner.slot_size) };
                            self.inner.buffers.fetch_sub(1, Ordering::AcqRel);
                        }
                        self.inner.refs[i].store(0, Ordering::Release);
                        trimmed = true;
                        break;
                    }
                }
                self.inner.free_count.fetch_add(1, Ordering::AcqRel);
                if !trimmed {
                    return;
                }
            }
        }

        /// Synchronously acquire a slot only from already-cached warm buffers, never
        /// invoking the global allocator.
        ///
        /// Pair with [`LazyPool::release_cached`] (while `LazyPool` remains alive) to avoid
        /// allocator calls on both acquire and release, and use [`StaticPool`](super::StaticPool)
        /// if drops can outlive the pool or run inside hard interrupt handlers.
        pub fn acquire_cached(&self, reserve: usize) -> Result<LazyPacket, PoolError> {
            let slot = self.acquire_slot(reserve, 0).ok_or(PoolError::Exhausted)?;
            let h = self.inner.headroom;
            Ok(LazyPacket {
                pool: self.inner.clone(),
                slot_idx: slot,
                range: h..h,
                _not_sync: PhantomData,
            })
        }

        /// Synchronously return `pkt` to the warm slot pool without ever invoking `dealloc`.
        ///
        /// While `&self` is alive, `LazyInner`'s `Arc` count stays `>= 2` and excess burst
        /// buffers remain cached until [`LazyPool::trim`] runs in task context. Falls back
        /// to normal drop if `pkt` was allocated from a different pool.
        pub fn release_cached(&self, pkt: LazyPacket) {
            if !Arc::ptr_eq(&self.inner, &pkt.pool) {
                drop(pkt);
                return;
            }
            let mut pkt = core::mem::ManuallyDrop::new(pkt);
            release_lazy_inner(&self.inner, pkt.slot_idx, false);
            // SAFETY: `pkt` is `ManuallyDrop`, none of its remaining fields (`usize`, `Range`,
            // `PhantomData`) need destruction, and `&self` holds a live `Arc` clone so
            // decrementing `pkt.pool` cannot reach zero or deallocate `LazyInner`.
            unsafe { core::ptr::drop_in_place(&mut pkt.pool) };
        }

        fn claim_slot(&self, i: usize, allocate: u8) -> i8 {
            if self.inner.refs[i]
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return 0;
            }
            let existing = self.inner.mem[i].load(Ordering::Acquire);
            if allocate == 2 && !existing.is_null() {
                self.inner.refs[i].store(0, Ordering::Release);
                return 0;
            }
            if existing.is_null() {
                if allocate == 0 {
                    self.inner.refs[i].store(0, Ordering::Release);
                    return 0;
                }
                if let Some(free_heap) = self.inner.free_heap {
                    if free_heap()
                        < self
                            .inner
                            .slot_size
                            .saturating_add(self.inner.reserve_bytes)
                    {
                        self.inner.refs[i].store(0, Ordering::Release);
                        return -1;
                    }
                }
                let buf = alloc_slot_buf(self.inner.slot_size);
                if buf.is_null() {
                    self.inner.refs[i].store(0, Ordering::Release);
                    return -1;
                }
                self.inner.mem[i].store(buf, Ordering::Release);
                self.inner.buffers.fetch_add(1, Ordering::AcqRel);
            }
            1
        }

        fn acquire_slot(&self, reserve: usize, allocate: u8) -> Option<usize> {
            let mut n = self.inner.free_count.load(Ordering::Acquire);
            loop {
                if (n as usize) <= reserve {
                    return None;
                }
                match self.inner.free_count.compare_exchange_weak(
                    n,
                    n - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(obs) => n = obs,
                }
            }

            let slots = self.inner.slots;
            let start = self.inner.next_hint.fetch_add(1, Ordering::Relaxed) % slots;
            let start_pass = if allocate == 2 { 1 } else { 0 };
            for pass in start_pass..2 {
                // Retry the fallback pass briefly if a concurrent release or trim reserved
                // `free_count` and is mid-way through writing `refs[i] = 0`.
                let max_rounds = if pass == 1 && allocate != 2 { 8 } else { 1 };
                for round in 0..max_rounds {
                    for offset in 0..slots {
                        let i = (start + offset) % slots;
                        let has_mem = !self.inner.mem[i].load(Ordering::Acquire).is_null();
                        if pass == 0 && !has_mem {
                            continue;
                        }
                        if allocate == 2 && has_mem {
                            continue;
                        }
                        let c = self.claim_slot(i, allocate);
                        if c > 0 {
                            return Some(i);
                        }
                        if c < 0 {
                            self.inner.free_count.fetch_add(1, Ordering::AcqRel);
                            return None;
                        }
                    }
                    if round + 1 < max_rounds {
                        core::hint::spin_loop();
                    }
                }
            }
            self.inner.free_count.fetch_add(1, Ordering::AcqRel);
            None
        }

        fn release_slot(&self, slot: usize) {
            release_lazy_inner(&self.inner, slot, true);
        }
    }

    fn release_lazy_inner(inner: &LazyInner, slot: usize, reclaim_excess: bool) {
        if slot >= inner.slots {
            return;
        }
        let mut r = inner.refs[slot].load(Ordering::Acquire);
        loop {
            if r == 0 {
                return;
            }
            if r > 1 {
                match inner.refs[slot].compare_exchange_weak(
                    r,
                    r - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return,
                    Err(obs) => {
                        r = obs;
                        continue;
                    }
                }
            }
            // Last reference (`r == 1`): reclaim buffer immediately when allowed if
            // total cached+active buffers would exceed `in_use + keep`.
            if reclaim_excess {
                let in_use =
                    (inner.slots as u32).saturating_sub(inner.free_count.load(Ordering::Acquire));
                let buffers = inner.buffers.load(Ordering::Acquire);
                let keep = inner.keep.load(Ordering::Acquire);
                if buffers + 1 > in_use + keep {
                    let old = inner.mem[slot].swap(ptr::null_mut(), Ordering::AcqRel);
                    if !old.is_null() {
                        unsafe { free_slot_buf(old, inner.slot_size) };
                        inner.buffers.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
            inner.refs[slot].store(0, Ordering::Release);
            inner.free_count.fetch_add(1, Ordering::AcqRel);
            return;
        }
    }

    impl PacketPool for LazyPool {
        type Packet = LazyPacket;

        fn headroom(&self) -> usize {
            self.inner.headroom
        }

        fn max_payload(&self) -> usize {
            self.inner.max_payload
        }

        fn alloc(&self) -> Result<Self::Packet, PoolError> {
            self.alloc_reserving(0)
        }

        fn alloc_reserving(&self, reserved: usize) -> Result<Self::Packet, PoolError> {
            let slot = self.acquire_slot(reserved, 1).ok_or(PoolError::Exhausted)?;
            let h = self.inner.headroom;
            Ok(LazyPacket {
                pool: self.inner.clone(),
                slot_idx: slot,
                range: h..h,
                _not_sync: PhantomData,
            })
        }

        fn available(&self) -> usize {
            self.inner.free_count.load(Ordering::Acquire) as usize
        }
    }

    impl LazyPacket {
        /// Raw memory address of the start of the underlying slot (for zero-copy verification).
        pub fn slot_ptr(&self) -> *const u8 {
            self.slot_slice().as_ptr()
        }

        /// Raw memory address of the active payload start (for zero-copy verification).
        pub fn payload_ptr(&self) -> *const u8 {
            self.bytes().as_ptr()
        }

        /// Slot index within the pool (`0..slots`).
        pub const fn slot_index(&self) -> usize {
            self.slot_idx
        }
    }

    impl PoolPacket for LazyPacket {
        fn slot_slice(&self) -> &[u8] {
            debug_assert!(self.pool.refs[self.slot_idx].load(Ordering::Acquire) >= 1);
            let ptr = self.pool.mem[self.slot_idx].load(Ordering::Acquire);
            debug_assert!(!ptr.is_null());
            // SAFETY: `ptr` is non-null and valid for `slot_size` bytes while `refs >= 1`.
            // Because `LazyPacket` is `!Sync`, either `refs == 1` (borrow checker precludes
            // `slot_slice_mut`) or `refs > 1` (`slot_slice_mut` rejects with `PoolError::Shared`).
            unsafe { core::slice::from_raw_parts(ptr, self.pool.slot_size) }
        }

        fn slot_slice_mut(&mut self) -> Result<&mut [u8], PoolError> {
            if self.pool.refs[self.slot_idx].load(Ordering::Acquire) != 1 {
                return Err(PoolError::Shared);
            }
            let ptr = self.pool.mem[self.slot_idx].load(Ordering::Acquire);
            if ptr.is_null() {
                return Err(PoolError::InvalidRange);
            }
            // SAFETY: `refs == 1` + `&'a mut self` + `!Sync` guarantee exclusive access to
            // `mem[slot_idx]` with no concurrent `try_clone(&self)` or `slot_slice(&self)`.
            Ok(unsafe { core::slice::from_raw_parts_mut(ptr, self.pool.slot_size) })
        }

        fn range(&self) -> Range<usize> {
            self.range.clone()
        }

        fn set_range(&mut self, range: Range<usize>) -> Result<(), PoolError> {
            if range.start > range.end || range.end > self.pool.slot_size {
                return Err(PoolError::InvalidRange);
            }
            self.range = range;
            Ok(())
        }

        fn is_unique(&self) -> bool {
            self.pool.refs[self.slot_idx].load(Ordering::Acquire) == 1
        }

        fn try_clone(&self) -> Result<Self, PoolError> {
            let refs = &self.pool.refs[self.slot_idx];
            let mut cur = refs.load(Ordering::Acquire);
            loop {
                if cur == 0 || cur == u32::MAX {
                    return Err(PoolError::Exhausted);
                }
                match refs.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                {
                    Ok(_) => {
                        return Ok(Self {
                            pool: self.pool.clone(),
                            slot_idx: self.slot_idx,
                            range: self.range.clone(),
                            _not_sync: PhantomData,
                        });
                    }
                    Err(observed) => cur = observed,
                }
            }
        }
    }

    impl core::fmt::Debug for LazyPacket {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("LazyPacket")
                .field("slot_idx", &self.slot_idx)
                .field("range", &self.range)
                .finish()
        }
    }

    impl Drop for LazyPacket {
        fn drop(&mut self) {
            release_lazy_inner(&self.pool, self.slot_idx, true);
        }
    }
}

#[cfg(feature = "alloc")]
pub use lazy_pool::{LazyPacket, LazyPool};

#[cfg(test)]
mod tests {
    use super::*;
    use fval::flat::{Builder, Flat, SliceStaged, SliceStorage, StagedSlot};
    use fval::wire::Encoder;

    #[test]
    fn static_pool_zero_copy_framing_and_alignment() {
        let pool = StaticPool::<4>::new();
        let mut pkt = (&pool).alloc().unwrap();
        assert_eq!(pkt.slot_slice().as_ptr() as usize % SLOT_ALIGN, 0);
        assert_eq!(pkt.bytes().as_ptr() as usize % 4, 0);

        let tail = pkt.tail_mut().unwrap();
        tail[..5].copy_from_slice(b"hello");
        pkt.commit_tail(5).unwrap();
        assert_eq!(pkt.bytes(), b"hello");

        pkt.prepend(b"hdr:").unwrap();
        assert_eq!(pkt.bytes(), b"hdr:hello");
        pkt.bytes_mut().unwrap()[0] = b'H';
        assert_eq!(pkt.bytes(), b"Hdr:hello");
        pkt.consume_prefix(4).unwrap();
        assert_eq!(pkt.bytes(), b"hello");
        pkt.truncate(4).unwrap();
        assert_eq!(pkt.bytes(), b"hell");

        let cloned = pkt.try_clone().unwrap();
        assert!(!pkt.is_unique());
        assert_eq!(pkt.bytes_mut(), Err(PoolError::Shared));
        drop(cloned);
        assert!(pkt.is_unique());
    }

    #[test]
    fn packet_sink_encodes_wire_and_flat_aligns_in_place() {
        let pool = StaticPool::<2>::new();
        let mut pkt = (&pool).alloc().unwrap();
        {
            let sink = PacketSink::new(&mut pkt).unwrap();
            let mut enc = Encoder::new(sink);
            enc.begin_tagged().unwrap();
            enc.u64(1).unwrap();
            enc.u64(42).unwrap();
            enc.end().unwrap();
            enc.into_inner().finish().unwrap();
        }
        assert_eq!(pkt.bytes(), &[0xF4, 0x01, 42, 0xFF]);

        // Verify fval4 flat buffer placed at DEFAULT_HEADROOM works directly via new_aligned without copying.
        let mut fpkt = (&pool).alloc().unwrap();
        let mut staged = [StagedSlot::Inline(0); 8];
        let flat_len = {
            let storage = SliceStorage::new_aligned(fpkt.tail_mut().unwrap()).unwrap();
            let mut b = Builder::new(storage, SliceStaged::new(&mut staged));
            b.begin_tagged().unwrap();
            b.u64(1).unwrap();
            b.u64(99).unwrap();
            b.end().unwrap();
            b.finish_storage().unwrap().into_written().len()
        };
        fpkt.commit_tail(flat_len).unwrap();
        let flat = Flat::from_bytes_validated(fpkt.bytes()).unwrap();
        assert_eq!(
            flat.root().tag(1).unwrap().unwrap().as_u64().unwrap(),
            99
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn lazy_pool_alignment_trim_and_concurrent_alloc() {
        extern crate std;
        let pool = LazyPool::with_default_geometry(8);
        pool.set_keep(4);
        pool.prewarm(4);
        assert_eq!(pool.allocated(), 4);
        assert_eq!(pool.cached_available(), 4);

        let pkt = pool.acquire_cached(0).unwrap();
        assert_eq!(pkt.slot_slice().as_ptr() as usize % SLOT_ALIGN, 0);
        drop(pkt);
        pool.set_keep(2);

        // Concurrent trim and alloc stress: alloc must never spuriously fail while slots exist.
        let p1 = pool.clone();
        let p2 = pool.clone();
        let t1 = std::thread::spawn(move || {
            for _ in 0..200 {
                let pkt = p1.alloc().expect("slot always available");
                drop(pkt);
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..200 {
                p2.trim();
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();

        pool.set_keep(0);
        pool.trim();
        assert_eq!(pool.allocated(), 0);

        // `release_cached` retains buffers even when `keep == 0` (no dealloc) until `trim()`.
        let p1 = pool.alloc().unwrap();
        let p2 = pool.alloc().unwrap();
        assert_eq!(pool.allocated(), 2);
        pool.release_cached(p1);
        pool.release_cached(p2);
        assert_eq!(pool.allocated(), 2);
        assert_eq!(pool.cached_available(), 2);
        pool.trim();
        assert_eq!(pool.allocated(), 0);
    }
}
