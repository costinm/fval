//! Transport-neutral `#![no_std]` link-layer traits and metadata.
//!
//! Link bearers (UART/PPP, BLE CoC, raw Wi-Fi/NOW, UDP, relay circuits) implement
//! [`PacketLink`] against [`crate::pool::PoolPacket`] so transport multiplexers can
//! schedule across heterogeneous links without depending on sockets or QUIC internals.

use core::num::NonZeroU64;

use crate::pool::PoolPacket;

/// Opaque non-zero L2 peer identifier on a link (encoded IEEE 802 MAC or serial/session token).
///
/// Backed by [`NonZeroU64`] so `Option<PeerAddr>` stays 8 bytes via niche optimization
/// and zero cannot be confused with an initialized address.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerAddr(NonZeroU64);

const MAC_TAG_BIT: u64 = 1u64 << 48;

impl PeerAddr {
    /// Construct a [`PeerAddr`] from a non-zero raw token (`None` for `0`).
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Encode a 6-byte IEEE 802 MAC address into a non-zero [`PeerAddr`].
    ///
    /// Bit 48 is set so even an all-zero MAC maps to a valid non-zero address token and
    /// [`Self::to_mac`] can distinguish MAC-backed addresses from ordinal link tokens.
    #[inline]
    pub const fn from_mac(mac: [u8; 6]) -> Self {
        let mut raw = 0u64;
        let mut i = 0;
        while i < 6 {
            raw = (raw << 8) | (mac[i] as u64);
            i += 1;
        }
        // SAFETY: Setting `MAC_TAG_BIT` guarantees the argument is non-zero.
        Self(match NonZeroU64::new(raw | MAC_TAG_BIT) {
            Some(nz) => nz,
            None => unreachable!(),
        })
    }

    /// Decode the 6-byte IEEE 802 MAC address if this [`PeerAddr`] was built via [`Self::from_mac`].
    #[inline]
    pub const fn to_mac(self) -> Option<[u8; 6]> {
        let v = self.0.get();
        if (v & !((1u64 << 48) - 1)) != MAC_TAG_BIT {
            return None;
        }
        Some([
            ((v >> 40) & 0xff) as u8,
            ((v >> 32) & 0xff) as u8,
            ((v >> 24) & 0xff) as u8,
            ((v >> 16) & 0xff) as u8,
            ((v >> 8) & 0xff) as u8,
            (v & 0xff) as u8,
        ])
    }

    /// Raw non-zero numeric value of this peer address.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

const _: () = assert!(core::mem::size_of::<Option<PeerAddr>>() == core::mem::size_of::<u64>());

/// Short ASCII link-layer name (up to 16 bytes) stored inline to keep [`LinkInfo`] `Copy`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LinkName {
    bytes: [u8; 16],
    len: u8,
}

impl LinkName {
    /// Construct a [`LinkName`] from a non-empty ASCII string of at most 16 bytes.
    pub const fn new(name: &str) -> Option<Self> {
        let raw = name.as_bytes();
        if raw.is_empty() || raw.len() > 16 {
            return None;
        }
        let mut bytes = [0u8; 16];
        let mut i = 0;
        while i < raw.len() {
            if !raw[i].is_ascii() {
                return None;
            }
            bytes[i] = raw[i];
            i += 1;
        }
        Some(Self {
            bytes,
            len: raw.len() as u8,
        })
    }

    /// Borrow the link name as `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

/// Confidentiality and authentication guarantee provided by a bearer link.
///
/// Collapses the security posture into mutually exclusive variants so upper-layer
/// transports cannot observe contradictory "link encrypted AND packet encryption required" states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkSecurity {
    /// Link itself already provides confidentiality/authenticity (e.g., encrypted BLE CoC or local UART).
    LinkEncrypted,
    /// Link is unencrypted, and caller policy permits cleartext packets (e.g., local loopback/testing).
    CleartextAllowed,
    /// Link is unencrypted and upper layers must apply packet-level AEAD before sending.
    EncryptionRequired,
}

impl LinkSecurity {
    /// True when the bearer itself provides link-layer confidentiality and integrity.
    #[inline]
    pub const fn is_link_encrypted(self) -> bool {
        matches!(self, Self::LinkEncrypted)
    }

    /// True when upper layers must encrypt packets before handing them to this bearer.
    #[inline]
    pub const fn requires_packet_encryption(self) -> bool {
        matches!(self, Self::EncryptionRequired)
    }
}

/// Static capabilities and framing constraints reported by a [`PacketLink`] adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkInfo {
    /// Short link identifier (e.g., `"uart"`, `"ble-coc"`, `"espnow"`, `"udp"`).
    pub name: LinkName,
    /// Maximum payload bytes the link accepts per packet.
    pub max_packet_size: usize,
    /// Headroom bytes the bearer reserves before the payload slice.
    pub prefix_required: usize,
    /// Tailroom bytes the bearer reserves after the payload slice.
    pub suffix_required: usize,
    /// Security properties and upper-layer encryption requirement of the bearer.
    pub security: LinkSecurity,
    /// Nominal bitrate in bits per second (`0` if unknown), used by schedulers for pacing/selection.
    pub nominal_bitrate_bps: u64,
    /// Optional local 6-byte MAC address when the link is IEEE 802 / BLE addressed.
    pub local_mac: Option<[u8; 6]>,
}

/// Per-packet receive metadata produced by a link adapter alongside the owned packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkMeta {
    /// L2 source peer address.
    pub peer: PeerAddr,
    /// Monotonic receive timestamp in microseconds.
    pub received_at_us: u64,
    /// Optional signed RSSI in dBm.
    pub rssi_dbm: Option<i8>,
}

/// Outcome of submitting one packet to a [`PacketLink`] when packet ownership was consumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkTxOutcome {
    /// Frame was accepted by the bearer or handed to the physical medium.
    ///
    /// For connectionless radios or UDP, `Sent` means local transmission completed, not that the
    /// peer received the packet (end-to-end ACKs confirm peer receipt).
    Sent,
    /// Local transport definitely failed to transmit the packet before medium delivery.
    Failed,
    /// Ambiguous local outcome; the packet remains in flight until ACK or timeout resolves it.
    Indeterminate,
}

/// Non-blocking packet-link egress boundary implemented by L2 bearers.
///
/// Intentionally synchronous rather than `async` because L2 adapters are driven inside
/// `no_std` state machines and interrupt/poll loops without spawning futures; backpressure
/// returns `Err(packet)` so the caller retains the exact lease without copying or re-allocating.
pub trait PacketLink<P: PoolPacket> {
    /// Static capabilities and framing constraints of this bearer.
    fn info(&self) -> &LinkInfo;

    /// Synchronously submit one pooled packet toward `peer` without copying.
    ///
    /// Returns `Err(packet)` on transient TX queue full so the scheduler keeps the exact
    /// lease; `Ok(outcome)` consumes `packet`.
    fn send_packet(&mut self, peer: PeerAddr, packet: P) -> Result<LinkTxOutcome, P>;
}

/// Synchronous packet-link ingress sink implemented by transport consumers.
///
/// Intentionally synchronous because RX readers and hardware callbacks invoke it directly
/// upon frame arrival, transferring ownership of the pool-backed packet without copying.
pub trait LinkIngress<P: PoolPacket>: Send + Sync {
    /// Deliver one received pooled packet with its L2 metadata without copying.
    fn on_packet(&self, meta: LinkMeta, packet: P);

    /// Notify the consumer that a previously full TX path may accept packets again.
    fn on_tx_ready(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_addr_mac_roundtrip() {
        let zero = PeerAddr::from_mac([0; 6]);
        assert_eq!(zero.to_mac(), Some([0; 6]));
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let p = PeerAddr::from_mac(mac);
        assert_eq!(p.to_mac(), Some(mac));
        assert_eq!(PeerAddr::new(1).unwrap().to_mac(), None);
        assert!(PeerAddr::new(0).is_none());
    }
}
