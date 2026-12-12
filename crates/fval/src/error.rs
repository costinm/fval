//! Error type for `fval` wire and flat codecs.

use core::fmt;

/// Compact `Copy` error enum shared across `wire`, `flat`, and `schema`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Input ended before the current item or container completed (streaming/async refill).
    NeedMore = 1,
    /// Caller-provided output buffer or scratch stack ran out of space.
    BufFull = 2,
    /// Malformed wire/buffer encoding (non-minimal width, overflow, nested chunk, stray token).
    Invalid = 3,
    /// Value kind did not match the requested primitive or container type.
    TypeMismatch = 4,
    /// `TAGGED` key was `0`, `>= 2^29`, or not strictly greater than the previous tag.
    TagOrder = 5,
    /// Duplicate key/element in a `MAP` or `SET`.
    DuplicateKey = 6,
    /// Forbidden key/element kind (e.g. float, `NONE`, or container in `MAP`/`SET`).
    InvalidKey = 7,
    /// Container nesting exceeded the maximum depth.
    DepthLimit = 8,
    /// Visited item/node budget exceeded (protects against untrusted DAGs or giant skips).
    ItemLimit = 9,
    /// Relative offset, slice range, or `stride * count` out of bounds or overflowed.
    Bounds = 10,
    /// Reserved or unimplemented opcode / feature.
    Unsupported = 11,
}

pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NeedMore => "unexpected end of input",
            Self::BufFull => "output buffer full",
            Self::Invalid => "invalid encoding",
            Self::TypeMismatch => "type mismatch",
            Self::TagOrder => "invalid or non-ascending field tag",
            Self::DuplicateKey => "duplicate map or set key",
            Self::InvalidKey => "invalid map or set key type",
            Self::DepthLimit => "maximum nesting depth exceeded",
            Self::ItemLimit => "maximum item budget exceeded",
            Self::Bounds => "offset or length out of bounds",
            Self::Unsupported => "unsupported opcode or extension",
        };
        f.write_str(s)
    }
}

impl core::error::Error for Error {}
