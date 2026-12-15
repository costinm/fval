//! Transport-independent component call correlation table.
//!
//! Portable `#![no_std]` + `alloc` correlation tracking for request/reply transports
//! that lack native stream multiplexing. Callers provide monotonic millisecond clocks
//! and encoded Part 1 (`fval::wire`) parameter items; the table allocates non-zero
//! tokens, verifies reply envelopes against active slots, and keeps retry ownership intact.

use alloc::vec;
use fval::compat::{Item, Reader, Writer};
use fval::wire::{Decoder as WireDecoder, Token, op};

pub use crate::status::{ERR_ARG, ERR_BUSY, ERR_SIZE};

/// Fast-path stack buffer size in [`PendingCalls::invoke`] so typical small requests
/// avoid heap allocation.
const STACK_ENVELOPE_CAP: usize = 256;

/// One in-flight component call correlation slot.
#[derive(Clone, Copy)]
pub struct Pending {
    token: u64,
    until: u64,
    component: i32,
    method: i32,
}

const TOKEN_MASK: u64 = (1u64 << 62) - 1;

/// Deterministic 64-bit SplitMix64 mixing step mapped into `[1, 2^62 - 1]`.
pub const fn mix_token_seed(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z = (z ^ (z >> 31)) & TOKEN_MASK;
    if z == 0 { 1 } else { z }
}

/// Transport-independent correlation table for bounded in-flight calls.
pub struct PendingCalls<const N: usize> {
    pending: [Option<Pending>; N],
    next: u64,
}

impl<const N: usize> PendingCalls<N> {
    /// Construct an empty [`PendingCalls`] correlation table with fixed capacity `N`.
    ///
    /// Note: tokens start at `1` when created with `new()`. Prefer [`Self::with_seed`] or
    /// call [`Self::reseed`] with platform entropy on boot so call tokens are unpredictable
    /// and stale pre-reboot replies do not collide with new requests.
    pub const fn new() -> Self {
        Self {
            pending: [None; N],
            next: 0,
        }
    }

    /// Construct an empty [`PendingCalls`] table with initial token state seeded from `seed`.
    pub const fn with_seed(seed: u64) -> Self {
        Self {
            pending: [None; N],
            next: mix_token_seed(seed),
        }
    }

    /// Re-seed the correlation token generator (for example, with fresh platform entropy on boot
    /// or after transport reset) while preserving live in-flight slots.
    pub fn reseed(&mut self, seed: u64) {
        self.next = mix_token_seed(seed);
    }

    /// Synchronously reserve a correlation token, encode one call envelope, and invoke `send`.
    ///
    /// Uses a 256-byte stack scratch buffer to avoid heap allocation for typical calls,
    /// falling back to a heap `Vec` only when `params` exceeds that threshold.
    /// Rolls back the reserved slot immediately if encoding or `send` fails.
    pub fn invoke(
        &mut self,
        now: u64,
        expiry_ms: u64,
        component: i32,
        method: i32,
        params: &[u8],
        mut send: impl FnMut(u64, &[u8]) -> i32,
    ) -> Result<(), i32> {
        validate_one_item(params)?;
        let capacity = params.len().checked_add(64).ok_or(ERR_SIZE)?;
        let token = reserve(
            &mut self.pending,
            &mut self.next,
            now,
            component,
            method,
            expiry_ms,
        )?;
        let rc = if capacity <= STACK_ENVELOPE_CAP {
            let mut stack_buf = [0u8; STACK_ENVELOPE_CAP];
            match envelope(&mut stack_buf, component, method, token, params) {
                Ok(data) => send(token, data),
                Err(rc) => rc,
            }
        } else {
            let mut heap_buf = vec![0; capacity];
            match envelope(&mut heap_buf, component, method, token, params) {
                Ok(data) => send(token, data),
                Err(rc) => rc,
            }
        };
        if rc < 0 {
            take(&mut self.pending, token, now);
            Err(rc)
        } else {
            Ok(())
        }
    }

    /// Synchronously validate a correlated reply `input` against slot `id` at `now`,
    /// re-encode the validated reply into `out`, and forward it via `send`.
    ///
    /// Preserves the pending slot when `send` returns a negative status so callers
    /// can retry delivery without losing correlation state.
    pub fn forward(
        &mut self,
        id: u64,
        now: u64,
        input: &[u8],
        out: &mut [u8],
        validate: impl Fn(&[u8]) -> Result<(), i32>,
        send: impl FnOnce(&[u8]) -> i32,
    ) -> i32 {
        let data = match prepare(&self.pending, id, now, input, out, validate) {
            Ok(data) => data,
            Err(rc) => return rc,
        };
        let rc = send(data);
        if rc >= 0 {
            take(&mut self.pending, id, now);
        }
        rc
    }
}

impl<const N: usize> Default for PendingCalls<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reserve an unused or expired slot in `pending`, returning a non-zero token (`1..2^62`)
/// below the CEL program-namespace bit.
pub fn reserve<const N: usize>(
    pending: &mut [Option<Pending>; N],
    next: &mut u64,
    now: u64,
    component: i32,
    method: i32,
    expiry: u64,
) -> Result<u64, i32> {
    let slot = pending
        .iter()
        .position(|p| p.is_none_or(|p| p.until <= now))
        .ok_or(ERR_BUSY)?;
    loop {
        *next = (next.wrapping_add(1) & ((1u64 << 62) - 1)).max(1);
        if !pending
            .iter()
            .flatten()
            .any(|p| p.token == *next && p.until > now)
        {
            break;
        }
    }
    pending[slot] = Some(Pending {
        token: *next,
        until: now.saturating_add(expiry),
        component,
        method,
    });
    Ok(*next)
}

/// Remove the slot matching `token`, returning `true` only if it existed and was unexpired at `now`.
pub fn take<const N: usize>(pending: &mut [Option<Pending>; N], token: u64, now: u64) -> bool {
    if let Some(slot) = pending
        .iter_mut()
        .find(|p| p.is_some_and(|p| p.token == token))
    {
        return slot.take().is_some_and(|p| p.until > now);
    }
    false
}

/// Encode one request envelope (`{1: component, 2: method, 3: token, 5: params}`) into `buf`,
/// rejecting malformed or multi-item `params` before emitting.
pub fn envelope<'a>(
    buf: &'a mut [u8],
    component: i32,
    method: i32,
    token: u64,
    params: &[u8],
) -> Result<&'a [u8], i32> {
    validate_one_item(params)?;
    let mut w = Writer::new(buf);
    w.begin_tagged()
        .uint(1)
        .int(component.into())
        .uint(2)
        .int(method.into())
        .uint(3)
        .uint(token)
        .uint(5)
        .raw(params)
        .end();
    w.finish().ok_or(ERR_SIZE)
}

fn validate_one_item(data: &[u8]) -> Result<(), i32> {
    let mut dec = WireDecoder::new(data);
    dec.validate_value().map_err(|_| ERR_ARG)?;
    if !dec.is_finished() {
        return Err(ERR_ARG);
    }
    Ok(())
}

/// Extract integer-keyed Part 1 `TAGGED`/`MAP` entries (`1..N`) from `data` as borrowed slices
/// without allocating or copying values. Repeated keys use last-value-wins.
pub fn fields<const N: usize>(data: &[u8]) -> Result<[Option<&[u8]>; N], i32> {
    let mut dec = WireDecoder::new(data);
    let is_tagged = match dec.next().map_err(|_| ERR_ARG)? {
        Token::BeginTagged => true,
        Token::BeginMap => false,
        _ => return Err(ERR_ARG),
    };
    let mut result = [None; N];
    loop {
        match dec.peek_byte() {
            Some(op::BREAK) => {
                dec.consume_break();
                break;
            }
            Some(op::EOM) | None => return Err(ERR_ARG),
            Some(_) => {}
        }
        let k = dec.u64().map_err(|_| ERR_ARG)?;
        if is_tagged && (k == 0 || k > fval::MAX_TAG as u64) {
            return Err(ERR_ARG);
        }
        let k = usize::try_from(k).map_err(|_| ERR_ARG)?;
        if k == 0 || k >= N {
            return Err(ERR_ARG);
        }
        let start = dec.position();
        dec.skip().map_err(|_| ERR_ARG)?;
        result[k] = Some(&data[start..dec.position()]);
    }
    if !dec.is_finished() {
        return Err(ERR_ARG);
    }
    Ok(result)
}

/// Validate a correlated response `input` against `pending` for token `id` at `now` and encode a
/// canonical response envelope (`{1: component, 2: method, 3: id, 6|7: result_or_err}`) into `out`.
///
/// Re-encodes into caller-owned `out` rather than mutating `input` in place so callers can verify
/// canonical ascending tag order and strip unexpected keys before forwarding to untrusted listeners.
pub fn prepare<'a, const N: usize>(
    pending: &[Option<Pending>; N],
    id: u64,
    now: u64,
    input: &[u8],
    out: &'a mut [u8],
    validate: impl Fn(&[u8]) -> Result<(), i32>,
) -> Result<&'a [u8], i32> {
    let expected = pending
        .iter()
        .flatten()
        .find(|p| p.token == id && p.until > now)
        .ok_or(ERR_ARG)?;
    let f = fields::<8>(input).map_err(|_| ERR_ARG)?;
    if f[4].is_some() || f[5].is_some() {
        return Err(ERR_ARG);
    }
    let (Some(component), Some(method), Some(token)) = (f[1], f[2], f[3]) else {
        return Err(ERR_ARG);
    };
    let int = |data| {
        let mut r = Reader::new(data);
        r.next().and_then(|v| v.as_int())
    };
    if int(component) != Some(i64::from(expected.component))
        || int(method) != Some(i64::from(expected.method))
    {
        return Err(ERR_ARG);
    }
    let mut r = Reader::new(token);
    if r.next() != Some(Item::Uint(id)) {
        return Err(ERR_ARG);
    }
    let (key, result) = match (f[6], f[7]) {
        (Some(v), None) => (6, v),
        (None, Some(v)) => (7, v),
        _ => return Err(ERR_ARG),
    };
    validate(result)?;
    let valid_err = if let Some(n) = int(result) {
        i32::try_from(n).is_ok()
    } else {
        let mut r = Reader::new(result);
        matches!(r.next(), Some(Item::Bytes(_))) && r.rest().is_empty()
    };
    if key == 7 && !valid_err {
        return Err(ERR_ARG);
    }
    let mut w = Writer::new(out);
    w.begin_tagged()
        .uint(1)
        .raw(component)
        .uint(2)
        .raw(method)
        .uint(3)
        .uint(id)
        .uint(key)
        .raw(result)
        .end();
    w.finish().ok_or(ERR_SIZE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    const EMPTY: &[u8] = &[op::TAGGED, op::BREAK];

    fn reply(id: u64, component: i32, method: i32, key: u64, body: &[u8]) -> Vec<u8> {
        let mut buf = [0; 256];
        let mut w = Writer::new(&mut buf);
        w.begin_tagged()
            .uint(1)
            .int(component.into())
            .uint(2)
            .int(method.into())
            .uint(3)
            .uint(id)
            .uint(key)
            .raw(body)
            .end();
        w.finish().unwrap().to_vec()
    }

    #[test]
    fn new_capacity_expiry_and_send_rollback() {
        let mut calls = PendingCalls::<1>::new();
        assert_eq!(calls.invoke(0, 10, 12, 3, EMPTY, |_, _| -9), Err(-9));
        let mut id = 0;
        calls
            .invoke(0, 10, 12, 3, EMPTY, |token, _| {
                id = token;
                0
            })
            .unwrap();
        assert!(id > 0 && id < (1 << 62));
        assert_eq!(
            calls.invoke(9, 10, 12, 3, EMPTY, |_, _| panic!()),
            Err(ERR_BUSY)
        );
        let mut out = [0; 128];
        assert_eq!(
            calls.forward(
                id,
                10,
                &reply(id, 12, 3, 6, &[0x01]),
                &mut out,
                |_| Ok(()),
                |_| panic!()
            ),
            ERR_ARG
        );
        calls
            .invoke(10, 10, 12, 3, EMPTY, |token, _| {
                assert_ne!(token, id);
                0
            })
            .unwrap();
        assert_eq!(
            PendingCalls::<0>::default().invoke(0, 1, 1, 1, EMPTY, |_, _| panic!()),
            Err(ERR_BUSY)
        );
    }

    #[test]
    fn invoke_and_envelope_reject_invalid_or_multi_item_params() {
        let mut calls = PendingCalls::<1>::new();
        let mut buf = [0u8; 64];
        for bad_params in [
            &[][..],
            &[0xff],
            &[op::TAGGED, 0x01],
            &[op::TAGGED, op::BREAK, op::TAGGED, op::BREAK],
        ] {
            assert_eq!(envelope(&mut buf, 1, 2, 3, bad_params), Err(ERR_ARG));
            assert_eq!(
                calls.invoke(0, 10, 1, 2, bad_params, |_, _| panic!()),
                Err(ERR_ARG)
            );
        }
        calls.invoke(0, 10, 1, 2, EMPTY, |_, _| 0).unwrap();
    }

    #[test]
    fn validation_retry_and_opaque_result() {
        let mut calls = PendingCalls::<1>::default();
        let mut id = 0;
        calls
            .invoke(0, 100, 12, 3, EMPTY, |token, _| {
                id = token;
                0
            })
            .unwrap();
        let mut out = [0; 128];
        for bad in [
            vec![0xff],
            reply(id, 13, 3, 6, &[0x01]),
            reply(id, 12, 4, 6, &[0x01]),
            reply(id + 1, 12, 3, 6, &[0x01]),
            reply(id, 12, 3, 7, &[op::NONE]),
            reply(id, 12, 3, 7, &[op::LIST, op::BREAK]),
            reply(id, 12, 3, 7, &[0xe4, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]), // i64 out of i32 range
        ] {
            assert_eq!(
                calls.forward(id, 1, &bad, &mut out, |_| Ok(()), |_| panic!()),
                -1
            );
        }
        let good = reply(
            id,
            12,
            3,
            6,
            &[op::MAP, 0x81, b'x', op::LIST, 0x01, op::NONE, op::BREAK, op::BREAK],
        );
        assert_eq!(
            calls.forward(id, 1, &good, &mut out, |_| Err(-7), |_| panic!()),
            -7
        );
        assert_eq!(
            calls.forward(
                id,
                1,
                &good,
                &mut out,
                |_| Ok(()),
                |event| {
                    assert_eq!(event, good);
                    -9
                }
            ),
            -9
        );
        assert_eq!(
            calls.forward(
                id,
                1,
                &good,
                &mut out,
                |_| Ok(()),
                |event| {
                    assert_eq!(event, good);
                    1
                }
            ),
            1
        );
        assert_eq!(
            calls.forward(id, 1, &good, &mut out, |_| Ok(()), |_| panic!()),
            -1
        );
        calls
            .invoke(2, 100, 12, 3, EMPTY, |token, _| {
                id = token;
                0
            })
            .unwrap();
        let mut err_val = [0u8; 8];
        let mut ew = Writer::new(&mut err_val);
        ew.int(-42);
        let err_bytes = ew.finish().unwrap();
        let error = reply(id, 12, 3, 7, err_bytes);
        assert_eq!(
            calls.forward(
                id,
                2,
                &error,
                &mut out,
                |body| {
                    assert_eq!(body, err_bytes);
                    Ok(())
                },
                |event| {
                    assert_eq!(event, error);
                    0
                }
            ),
            0
        );

        // Error replies produced by `encode_numeric_error` and `encode_numeric_error_code`
        // both correlate cleanly through `PendingCalls::forward`.
        let mut msg_err_buf = [0u8; 64];
        for use_code in [false, true] {
            calls
                .invoke(3, 100, 12, 3, EMPTY, |token, _| {
                    id = token;
                    0
                })
                .unwrap();
            let elen = if use_code {
                crate::envelope::encode_numeric_error_code(12, 3, id, -42, &mut msg_err_buf).unwrap()
            } else {
                crate::envelope::encode_numeric_error(12, 3, id, b"boom", &mut msg_err_buf).unwrap()
            };
            assert_eq!(
                calls.forward(id, 3, &msg_err_buf[..elen], &mut out, |_| Ok(()), |_| 0),
                0
            );
        }
    }

    #[test]
    fn seeded_calls_produce_distinct_tokens() {
        let mut c1 = PendingCalls::<2>::with_seed(0x1234_5678_9abc_def0);
        let mut c2 = PendingCalls::<2>::with_seed(0xfedc_ba98_7654_3210);
        let mut t1 = 0;
        let mut t2 = 0;
        c1.invoke(0, 10, 1, 1, EMPTY, |tok, _| {
            t1 = tok;
            0
        })
        .unwrap();
        c2.invoke(0, 10, 1, 1, EMPTY, |tok, _| {
            t2 = tok;
            0
        })
        .unwrap();
        assert!(t1 > 0 && t1 < (1 << 62));
        assert!(t2 > 0 && t2 < (1 << 62));
        assert_ne!(t1, t2);
        assert_ne!(t1, 1);

        c1.reseed(0xaaaa_bbbb_cccc_dddd);
        let mut t3 = 0;
        c1.invoke(0, 10, 1, 1, EMPTY, |tok, _| {
            t3 = tok;
            0
        })
        .unwrap();
        assert!(t3 > 0 && t3 < (1 << 62));
        assert_ne!(t3, t1 + 1);
    }
}
