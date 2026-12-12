//! Framed values: compact LE wire framing (`wire`, `128/80/16` + 32 extensions) and aligned
//! inline-directory flat buffers (`flat`), plus minimal schema descriptors (`schema`) and
//! compatibility helpers (`compat`).
//!
//! `no_std` by default; enable `alloc` for `Vec`-backed sinks and builders.

#![no_std]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

#[cfg(feature = "alloc")]
pub mod call;
#[cfg(feature = "cbor")]
pub mod cbor;
pub mod compat;
pub mod envelope;
pub mod error;
pub mod flat;
pub mod path;
pub mod schema;
pub mod wire;
pub mod wire_index;

pub use error::{Error, Result};
pub use path::PathStep;

/// Maximum valid field tag in `TAGGED` (`2^29 - 1`, matching Protobuf's maximum field number).
pub const MAX_TAG: u32 = (1u32 << 29) - 1;

/// Default maximum container nesting depth for decoders, skippers, and validators.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Default maximum item/node budget for iterative skipping and full-buffer validation.
pub const DEFAULT_MAX_ITEMS: usize = 65_536;
