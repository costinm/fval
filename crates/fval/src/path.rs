//! Compiled XPath-style navigation steps shared by `flat` and expression evaluators.

/// Single navigation step into a container (`LIST`, `SET`, `MAP`, `TAGGED`).
///
/// For packed raw arrays (`VEC`), navigate to the array slot and index individual
/// fixed-stride byte slices via `Val::vec_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathStep<'a> {
    /// Positional slot access in `LIST` or `SET` (`list[i]`; negative indexes count from the end).
    Index(i32),
    /// 1-based field tag access (`1..2^29-1`) on `TAGGED` (or positional `TYPE_TUPLE` `LIST`).
    Tag(u32),
    /// Signed integer key lookup in a `MAP`.
    KeyInt(i64),
    /// Unsigned integer key lookup in a `MAP`.
    KeyUint(u64),
    /// Raw byte/UTF-8 key lookup in a `MAP`.
    KeyBytes(&'a [u8]),
    /// Signed integer membership test in a `SET` (returns `uint(1)` if present, `None` if absent).
    HasInt(i64),
    /// Unsigned integer membership test in a `SET`.
    HasUint(u64),
    /// Raw byte/UTF-8 membership test in a `SET`.
    HasBytes(&'a [u8]),
}
