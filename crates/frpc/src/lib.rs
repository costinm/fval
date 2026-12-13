//! Mesh-neutral RPC, zero-copy packet pool, and link/stream contracts built on `fval`.
//!
//! `frpc` intentionally stays `#![no_std]` with zero async executor, socket, QUIC, SSH,
//! or platform dependencies. Only [`status`] is exposed to `cbindgen` consumers; all other
//! modules carry `/// cbindgen:ignore`.

#![no_std]
#![warn(missing_docs)]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

/// Canonical RPC/event status codes and the portable 64-byte [`Event`] descriptor.
pub mod status;
pub use status::*;

/// Transport-independent component call correlation table and envelope validation.
/// cbindgen:ignore
#[cfg(feature = "alloc")]
pub mod call;

/// Borrowed, single-pass `fval` envelope codec shared across streams and packet transports.
/// cbindgen:ignore
pub mod envelope;

/// Thin `ERR_ARG`-mapped field readers for generated component dispatchers.
/// cbindgen:ignore
pub mod fields;

/// Portable async hook and trigger contract shared across host apps, `micro-cel`, and targets.
/// cbindgen:ignore
#[cfg(feature = "alloc")]
pub mod hook;

/// Transport-neutral link-layer traits and metadata (`PeerAddr`, `LinkInfo`, `PacketLink`).
/// cbindgen:ignore
pub mod link;

/// Zero-copy packet pool traits, `fval::wire::Sink` adapter, and aligned pool implementations.
/// cbindgen:ignore
pub mod pool;

/// Passive, compile-time component and method descriptors (`ComponentSpec`, `MethodSpec`).
/// cbindgen:ignore
pub mod spec;

/// Zero-copy packet-borrow stream primitives (`RxStreamChunk`, `RxOutcome`, `TxStreamData`).
/// cbindgen:ignore
pub mod stream;

pub use envelope::{
    DeviceEnvelope, DevicePrefix, DevicePrefixDecode, DeviceRecord, Envelope, MAX_ENVELOPE_BYTES,
    Name, PrefixDecode, Record, decode, decode_any, decode_device, decode_device_envelope_prefix,
    decode_device_prefix, decode_device_request_prefix, decode_envelope_prefix, decode_prefix,
    destination, encode_numeric_bytes_response, encode_numeric_empty_request, encode_numeric_error,
    encode_numeric_response, encode_numeric_response_into, prepend_numeric_header,
};
#[cfg(feature = "alloc")]
pub use envelope::encode_error_header;
#[cfg(feature = "alloc")]
pub use hook::{
    AsyncHook, AsyncHookFn, HookError, HookFuture, HookLimits, HookPolicy, HookPriority,
    HookResponse, HookVerdict, TriggerSpec, async_hook_fn, find_trigger,
};
pub use link::{
    LinkInfo, LinkIngress, LinkMeta, LinkName, LinkSecurity, LinkTxOutcome, PacketLink, PeerAddr,
};
pub use pool::{
    DEFAULT_HEADROOM, DEFAULT_MAX_PAYLOAD, DEFAULT_SLOT_SIZE, DEFAULT_TAIL, PacketPool,
    PacketSink, PoolError, PoolGeometry, PoolPacket, StaticPacketLease, StaticPool,
};
#[cfg(feature = "alloc")]
pub use pool::{LazyPacket, LazyPool};
pub use spec::{ComponentSpec, MethodExecution, MethodSpec, find_component, resolve_method};
pub use stream::{RxOutcome, RxStreamChunk, TxStreamData};
