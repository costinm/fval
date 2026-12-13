//! Zero-copy packet-borrow stream primitives shared across links, multiplexers, and embedded modules.
//!
//! Stream multiplexers distinguish single-stream packets (transferred directly as owned
//! [`PoolPacket`] leases) from small frames multiplexed in one packet (passed as borrowed
//! slices so one small frame never pins a full MTU slot).

use crate::pool::PoolPacket;

/// Flow-control disposition returned synchronously by a stream consumer upon receiving data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome<P> {
    /// Handler consumed `n` bytes synchronously (or forwarded the packet immediately) and
    /// releases receive credit for `n` bytes now.
    Consumed(usize),
    /// Handler consumed only `consumed` prefix bytes (`consumed < chunk.len()`) and returns
    /// ownership of `packet` so the multiplexer retains the unconsumed suffix in-place until resumed.
    Partial {
        /// Number of prefix bytes consumed now.
        consumed: usize,
        /// Returned packet lease holding the unconsumed suffix.
        packet: P,
    },
    /// Handler retained ownership of the chunk's `PoolPacket` (`RxStreamChunk::Packet(P)`) and
    /// will release receive credit once downstream forwarding completes.
    RetainedPendingCredit,
}

/// Zero-copy incoming stream chunk passed from a multiplexer to a stream consumer.
///
/// Using an enum enforces at compile time that a chunk is either an owned pool packet
/// (`Packet(P)`, for single-stream packets or `> 1/2 MTU` frames) or a borrowed slice
/// (`Bytes(&'a [u8])`, for small multi-frame payloads that must not pin a full MTU slot).
pub enum RxStreamChunk<'a, P: PoolPacket> {
    /// Owned pool packet lease; consumers may forward `P` directly to another link/stream
    /// with zero copies.
    Packet(P),
    /// Borrowed payload slice when multiple small stream frames share a packet or on slice bearers.
    Bytes(&'a [u8]),
}

impl<'a, P: PoolPacket> RxStreamChunk<'a, P> {
    /// Construct a chunk transferring ownership of `packet` with zero copies.
    #[inline]
    pub const fn from_packet(packet: P) -> Self {
        Self::Packet(packet)
    }

    /// Construct a chunk borrowing `slice` with zero copies.
    #[inline]
    pub const fn from_slice(slice: &'a [u8]) -> Self {
        Self::Bytes(slice)
    }

    /// Borrow the active payload slice regardless of backing variant.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Packet(pkt) => pkt.bytes(),
            Self::Bytes(slice) => slice,
        }
    }

    /// Alias for [`Self::bytes`].
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes()
    }

    /// Take ownership of the underlying `PoolPacket` (`Some(P)` for [`Self::Packet`]),
    /// leaving an empty slice behind so the packet lease moves out without copying.
    #[inline]
    pub fn take_packet(&mut self) -> Option<P> {
        match core::mem::replace(self, Self::Bytes(&[])) {
            Self::Packet(pkt) => Some(pkt),
            Self::Bytes(slice) => {
                *self = Self::Bytes(slice);
                None
            }
        }
    }

    /// Consume this chunk into either its owned `PoolPacket` or its borrowed slice.
    #[inline]
    pub fn into_packet(self) -> Result<P, &'a [u8]> {
        match self {
            Self::Packet(pkt) => Ok(pkt),
            Self::Bytes(slice) => Err(slice),
        }
    }

    /// Payload length in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.bytes().len()
    }

    /// Whether the payload is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Zero-copy outbound stream payload handed to a stream multiplexer or transport.
pub enum TxStreamData<'a, P: PoolPacket> {
    /// Pre-positioned pool packet (`range.start >= headroom`) allowing the multiplexer to
    /// prepend its stream/QUIC header in-place without relocating payload bytes.
    Packet(P),
    /// Borrowed caller bytes (small control headers or unpooled writes that the multiplexer
    /// copies into its own outbound packet pool).
    Bytes(&'a [u8]),
}

impl<P: PoolPacket> TxStreamData<'_, P> {
    /// Length of the outbound payload in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Packet(pkt) => pkt.bytes().len(),
            Self::Bytes(b) => b.len(),
        }
    }

    /// Whether the outbound payload is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
