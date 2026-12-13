//! Portable statuses for RPC and platform-call callbacks.
//!
//! Re-exports canonical values from [`frpc::status`] so CEL codes stay aligned
//! with `frpc` and generated dispatchers; other callback error codes remain opaque.

pub use frpc::status::{ERR_ARG, ERR_BUSY, ERR_SIZE, ERR_UNSUPPORTED};
