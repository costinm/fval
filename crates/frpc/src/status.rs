//! Canonical RPC/event status codes and the portable 64-byte [`Event`] descriptor.
//!
//! This module intentionally stays dependency-free and `#[repr(C)]`-clean so
//! C hosts and `cbindgen` consumers can consume the wire/bus statuses without
//! pulling in target-specific ABI constants (such as XIP `ABI_VERSION` or
//! peripheral error codes).

/// Operation succeeded.
pub const OK: i32 = 0;
/// Invalid argument or malformed call/envelope payload.
pub const ERR_ARG: i32 = -1;
/// Component, method, or operation is not supported by the target.
pub const ERR_UNSUPPORTED: i32 = -2;
/// Underlying I/O or peripheral operation failed.
pub const ERR_IO: i32 = -3;
/// Caller-supplied or link deadline expired.
pub const ERR_TIMEOUT: i32 = -4;
/// Resource is temporarily busy or correlation table is full; caller may retry.
pub const ERR_BUSY: i32 = -5;
/// Memory or pool slot allocation failed.
pub const ERR_NOMEM: i32 = -6;
/// Named component, method, handle, or entry does not exist.
pub const ERR_NOTFOUND: i32 = -7;
/// Payload or encoded output exceeds buffer or slot bounds.
pub const ERR_SIZE: i32 = -8;
/// Non-blocking operation would block; retry after the next readiness signal.
pub const ERR_AGAIN: i32 = -10;
/// Signature, verifier, or authentication check failed.
pub const ERR_AUTH: i32 = -11;
/// Policy or authorization check rejected the request.
pub const ERR_DENIED: i32 = -12;
/// Malformed or unexpected framed wire (`fval`) payload.
pub const ERR_WIRE: i32 = -13;
/// Message exceeded the routing hop limit.
pub const ERR_HOPS: i32 = -14;
/// In-flight operation or context was canceled.
pub const ERR_CANCELED: i32 = -15;

/// Sentinel packet handle representing "no packet".
///
/// Using `0` allows zero-initialized [`Event`] descriptors to omit packet
/// ownership without requiring `Option<NonZeroU32>` across C ABI boundaries.
pub const PKT_NONE: u32 = 0;

/// Event flag: request expecting an `EV_REPLY` back to `src_component` with `correlation_id`.
pub const EV_REQUEST: u32 = 1 << 0;
/// Event flag: fire-and-forget notification requiring no reply.
pub const EV_ONEWAY: u32 = 1 << 1;
/// Event flag: reply correlated with an earlier `EV_REQUEST`.
pub const EV_REPLY: u32 = 1 << 2;
/// Event flag: topic publish fanned out to all matching subscribers.
pub const EV_PUBLISH: u32 = 1 << 3;
/// Event flag: cancel an in-flight `context_id` / request.
pub const EV_CANCEL: u32 = 1 << 4;

/// Fixed 64-byte portable event descriptor shared across CPU, MCU, WASM, and GPU runtimes.
///
/// Rather than embedding variable-length payloads on the heap or inside queues,
/// payloads stay in packet slot `pkt_id` at `[data_off .. data_off + data_len]`
/// so event rings stay fixed-stride, copy-cheap, and cache-line aligned.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Event {
    /// Caller-assigned correlation token echoed in replies.
    pub correlation_id: u64,
    /// Originating component identifier (`0` for host/main).
    pub src_component: u32,
    /// Target component or address identifier.
    pub dst_component: u32,
    /// Target method or notification identifier.
    pub method: u32,
    /// Delivery flags (`EV_REQUEST`, `EV_ONEWAY`, `EV_REPLY`, `EV_PUBLISH`, `EV_CANCEL`).
    pub flags: u32,
    /// Execution context slot for stateful or async handlers.
    pub context_id: u32,
    /// Context slot generation preventing stale replies/cancels from matching reused slots.
    pub generation: u32,
    /// Packet pool handle (`PKT_NONE` when payload is absent).
    pub pkt_id: u32,
    /// Byte offset of the payload within the packet slot.
    pub data_off: u16,
    /// Byte length of the payload within the packet slot.
    pub data_len: u16,
    /// Routing hop counter incremented by forwarders to detect loops.
    pub hop_count: u16,
    /// Compact negative status (`0` on success, `ERR_*` on failure).
    pub status: i16,
    /// Monotonic microsecond timestamp captured at ingress/emission.
    pub timestamp_us: u32,
    /// Transport- or runtime-specific auxiliary words.
    pub aux: [u32; 4],
}

const _: () = assert!(core::mem::size_of::<Event>() == 64);
