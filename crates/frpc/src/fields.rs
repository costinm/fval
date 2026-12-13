//! Thin [`crate::ERR_ARG`]-mapped field readers for generated component dispatchers.
//!
//! Wraps [`fval::compat`] so synchronous MCU/module handlers map absent fields to `Ok(None)`
//! and every decode or bounds error uniformly to `ERR_ARG`.

use crate::ERR_ARG;
use fval::compat;

fn tag_u32(tag: u64) -> Result<u32, i32> {
    u32::try_from(tag).map_err(|_| ERR_ARG)
}

/// Synchronously read an unsigned integer under `tag` from an already-buffered field container.
pub fn get_uint(fields: &[u8], tag: u64) -> Result<Option<u64>, i32> {
    compat::get_uint(fields, tag_u32(tag)?).map_err(|_| ERR_ARG)
}

/// Synchronously read a signed integer under `tag` from an already-buffered field container.
pub fn get_int(fields: &[u8], tag: u64) -> Result<Option<i64>, i32> {
    compat::get_int(fields, tag_u32(tag)?).map_err(|_| ERR_ARG)
}

/// Synchronously read a boolean (`FALSE`/`TRUE` or `0`/`1`) under `tag`.
pub fn get_bool(fields: &[u8], tag: u64) -> Result<Option<bool>, i32> {
    compat::get_bool(fields, tag_u32(tag)?).map_err(|_| ERR_ARG)
}

fn hex_decode(digits: &[u8], out: &mut [u8]) -> Option<usize> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    if !digits.len().is_multiple_of(2) || digits.len() / 2 > out.len() {
        return None;
    }
    for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(digits.len() / 2)
}

/// Read the byte slice under `tag` into fixed caller buffer `out` (`#[repr(C)]` struct field).
///
/// Copies into `out` rather than returning a borrowed `&[u8]` because C-ABI component structs
/// own fixed inline byte arrays and because `hex:`-prefixed ASCII inputs require in-place
/// decoding; callers wanting zero-copy borrows should call [`fval::compat::get_bytes`] directly.
pub fn get_bytes(fields: &[u8], tag: u64, out: &mut [u8]) -> Result<Option<usize>, i32> {
    match compat::get_bytes(fields, tag_u32(tag)?).map_err(|_| ERR_ARG)? {
        None => Ok(None),
        Some(b) => {
            if let Some(digits) = b.strip_prefix(b"hex:") {
                return hex_decode(digits, out).map(Some).ok_or(ERR_ARG);
            }
            if b.len() > out.len() {
                return Err(ERR_ARG);
            }
            out[..b.len()].copy_from_slice(b);
            Ok(Some(b.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fval::compat::Writer;

    #[test]
    fn fields_are_typed_and_bounded() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        w.begin_tagged()
            .uint(1)
            .uint(5)
            .uint(2)
            .boolean(true)
            .uint(3)
            .bytes(&[1, 2, 3])
            .uint(4)
            .text("hex:0aFf")
            .uint(5)
            .int(-1)
            .end();
        let m = w.finish().unwrap();
        assert_eq!(get_uint(m, 1), Ok(Some(5)));
        assert_eq!(get_uint(m, 9), Ok(None));
        assert_eq!(get_bool(m, 1), Err(ERR_ARG));
        assert_eq!(get_bool(m, 2), Ok(Some(true)));
        assert_eq!(get_int(m, 5), Ok(Some(-1)));
        let mut out = [0u8; 3];
        assert_eq!(get_bytes(m, 3, &mut out), Ok(Some(3)));
        assert_eq!(out, [1, 2, 3]);
        assert_eq!(get_bytes(m, 4, &mut out), Ok(Some(2)));
        assert_eq!(&out[..2], &[0x0a, 0xff]);
        assert_eq!(get_bytes(m, 3, &mut [0u8; 2]), Err(ERR_ARG));

        let mut bad_buf = [0u8; 32];
        let mut bw = Writer::new(&mut bad_buf);
        bw.begin_tagged().uint(3).text("hex:zz").end();
        assert_eq!(get_bytes(bw.finish().unwrap(), 3, &mut out), Err(ERR_ARG));
    }
}
