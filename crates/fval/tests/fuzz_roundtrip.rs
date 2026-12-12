//! Deterministic seeded round-trip, truncation, bit-flip mutation, and raw-garbage fuzzer
//! exercising `fval::wire` and `fval::flat` invariants.

use fval::flat::{Flat, from_wire_root, from_wire_value};
use fval::wire::{Decoder, Encoder};
use fval::{Error, MAX_TAG};

/// Simple deterministic xorshift64* PRNG (zero external deps, reproducible).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }

    fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next() & 0xFF) as u8);
        }
        out
    }
}

fn gen_value(rng: &mut Rng, enc: &mut Encoder<Vec<u8>>, depth: usize) {
    let max_kind = if depth >= 4 { 7 } else { 12 };
    match rng.range(max_kind) {
        0 => {
            // Interesting uint boundaries + random values
            let v = match rng.range(12) {
                0 => 0,
                1 => 1,
                2 => 59,
                3 => 60,
                4 => 255,
                5 => 256,
                6 => 65535,
                7 => (1u64 << 31) - 1,
                8 => 1u64 << 31,
                9 => u32::MAX as u64,
                10 => 1u64 << 32,
                _ => rng.next(),
            };
            enc.u64(v).unwrap();
        }
        1 => {
            let v = match rng.range(10) {
                0 => -1,
                1 => -60,
                2 => -61,
                3 => -256,
                4 => -257,
                5 => -(1i64 << 29),
                6 => -(1i64 << 29) - 1,
                7 => i32::MIN as i64,
                8 => i64::MIN,
                _ => -(1 + (rng.next() & 0x7FFF_FFFF) as i64),
            };
            enc.i64(v).unwrap();
        }
        2 => {
            let v = match rng.range(5) {
                0 => 0.0f32,
                1 => -0.0f32,
                2 => f32::NAN,
                3 => f32::INFINITY,
                _ => f32::from_bits(rng.next() as u32),
            };
            enc.f32(v).unwrap();
        }
        3 => {
            let v = match rng.range(5) {
                0 => 0.0f64,
                1 => -0.0f64,
                2 => f64::NAN,
                3 => f64::NEG_INFINITY,
                _ => f64::from_bits(rng.next()),
            };
            enc.f64(v).unwrap();
        }
        4 => {
            let len = match rng.range(8) {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 4,
                5 => 8,
                6 => 59,
                _ => rng.range(80),
            };
            let b = rng.gen_bytes(len);
            enc.bytes(&b).unwrap();
        }
        5 => enc.none().unwrap(),
        6 => {
            let stride = [1u32, 2, 4, 8][rng.range(4)];
            let count = rng.range(12) as u32;
            let raw = rng.gen_bytes((stride * count) as usize);
            enc.vec(stride, count, &raw).unwrap();
        }
        7 => {
            let n = rng.range(6);
            enc.list(|e| {
                for _ in 0..n {
                    gen_value(rng, e, depth + 1);
                }
                Ok(())
            })
            .unwrap();
        }
        8 => {
            // TAGGED with strictly ascending random tags in 1..=MAX_TAG
            let n = rng.range(8);
            let mut tags = Vec::with_capacity(n);
            let mut cur = 0u32;
            for _ in 0..n {
                let step = match rng.range(4) {
                    0 => 1,
                    1 => 1 + (rng.next() as u32 % 16),
                    2 => 1 + (rng.next() as u32 % 500),
                    _ => 1 + (rng.next() as u32 % 100_000),
                };
                if cur.saturating_add(step) > MAX_TAG {
                    break;
                }
                cur += step;
                tags.push(cur);
            }
            enc.begin_tagged().unwrap();
            for t in tags {
                enc.u64(t as u64).unwrap();
                gen_value(rng, enc, depth + 1);
            }
            enc.end().unwrap();
        }
        9 => {
            // MAP with guaranteed unique keys (mix of neg, uint, bytes)
            let n = rng.range(6);
            enc.begin_map().unwrap();
            for i in 0..n {
                match i % 3 {
                    0 => enc.i64(-1 - (i as i64 * 17)).unwrap(),
                    1 => enc.u64((i as u64) * 1000 + 7).unwrap(),
                    _ => {
                        let k = [b'k', b'0' + (i as u8), (rng.next() & 0xFF) as u8];
                        enc.bytes(&k[..(1 + (i % 3))]).unwrap();
                    }
                }
                gen_value(rng, enc, depth + 1);
            }
            enc.end().unwrap();
        }
        10 => {
            // SET with guaranteed unique elements
            let n = rng.range(6);
            enc.begin_set().unwrap();
            for i in 0..n {
                match i % 2 {
                    0 => enc.u64(i as u64 * 31).unwrap(),
                    _ => {
                        let k = [b's', b'a' + (i as u8)];
                        enc.bytes(&k).unwrap();
                    }
                }
            }
            enc.end().unwrap();
        }
        _ => {
            // Chunked bytes
            let chunks = rng.range(4);
            enc.begin_chunked_bytes().unwrap();
            for _ in 0..chunks {
                let len = rng.range(10);
                let b = rng.gen_bytes(len);
                enc.bytes(&b).unwrap();
            }
            enc.end().unwrap();
        }
    }
}

#[test]
fn fuzz_random_roundtrip_and_idempotence() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_BABE);
    for _ in 0..1_500 {
        let mut enc = Encoder::to_vec();
        gen_value(&mut rng, &mut enc, 0);
        let wire1 = enc.finish_vec();

        // 1. Validate Part 1
        let mut d = Decoder::new(&wire1);
        d.validate_value().expect("generated Part 1 must validate");
        assert!(d.is_finished());

        // 2. Part 1 -> Part 2 -> validate_all
        let flat1_bytes = from_wire_value(&wire1).expect("Part 1 -> Part 2 must succeed");
        let flat1 = Flat::from_bytes(&flat1_bytes).unwrap();
        flat1.validate_all().expect("built Part 2 must validate");

        // 3. Part 2 -> Part 1 (canonicalizes MAP/SET sort order & chunked bytes)
        let mut enc2 = Encoder::to_vec();
        flat1
            .to_wire(&mut enc2)
            .expect("Part 2 -> Part 1 must succeed");
        let wire2 = enc2.finish_vec();

        // 4. Canonical round-trip (wire2 -> flat2 -> wire3 -> flat3) MUST be bit-for-bit idempotent!
        let flat2_bytes = from_wire_value(&wire2).unwrap();
        let flat2 = Flat::from_bytes(&flat2_bytes).unwrap();
        flat2.validate_all().unwrap();
        let mut enc3 = Encoder::to_vec();
        flat2.to_wire(&mut enc3).unwrap();
        let wire3 = enc3.finish_vec();
        assert_eq!(wire3, wire2, "Part 1 round-trip must be idempotent");
        let flat3_bytes = from_wire_value(&wire3).unwrap();
        assert_eq!(
            flat3_bytes, flat2_bytes,
            "Part 2 canonical round-trip must be idempotent"
        );

        // 5. Every strict truncation of wire2 must fail cleanly (never panic)
        for cut in 0..wire2.len().min(32) {
            let prefix = &wire2[..cut];
            let res = Decoder::new(prefix).validate_value();
            assert!(res.is_err(), "truncated prefix len={cut} must not validate");
            assert!(from_wire_value(prefix).is_err());
        }
    }
}

#[test]
fn fuzz_bitflip_mutations_never_panic() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    for _ in 0..600 {
        let mut enc = Encoder::to_vec();
        gen_value(&mut rng, &mut enc, 0);
        let wire = enc.finish_vec();
        let flat = from_wire_value(&wire).unwrap();

        // Mutate Part 1 wire bytes
        for _ in 0..4 {
            let mut m = wire.clone();
            let pos = rng.range(m.len());
            m[pos] ^= 1u8 << (rng.range(8));
            let _ = Decoder::new(&m).validate_value();
            let _ = Decoder::new(&m).validate_root();
            if let Ok(fb) = from_wire_value(&m) {
                let fl = Flat::from_bytes(&fb).unwrap();
                fl.validate_all()
                    .expect("accepted Part 1 must yield valid Part 2");
                let mut re = Encoder::to_vec();
                fl.to_wire(&mut re)
                    .expect("valid Part 2 must encode back to Part 1");
            }
            let _ = from_wire_root(&m);
        }

        // Mutate Part 2 flat bytes
        for _ in 0..4 {
            let mut m = flat.clone();
            let pos = rng.range(m.len());
            m[pos] ^= 1u8 << (rng.range(8));
            if let Ok(fl) = Flat::from_bytes(&m)
                && fl.validate_all().is_ok()
            {
                let mut re = Encoder::to_vec();
                let res = fl.to_wire(&mut re);
                assert!(
                    res.is_ok() || res == Err(Error::Unsupported),
                    "validated Part 2 must encode cleanly: {res:?}"
                );
            }
        }
    }
}

#[test]
fn fuzz_raw_garbage_never_panics() {
    let mut rng = Rng(0xCAFE_0123_4567_89AB);
    for _ in 0..10_000 {
        let len = rng.range(48);
        let raw = rng.gen_bytes(len);
        let _ = Decoder::new(&raw).validate_value();
        let _ = Decoder::new(&raw).validate_root();
        if let Ok(fb) = from_wire_value(&raw) {
            let fl = Flat::from_bytes(&fb).unwrap();
            fl.validate_all()
                .expect("from_wire_value output must validate");
        }
        if let Ok(fb) = from_wire_root(&raw) {
            let fl = Flat::from_bytes(&fb).unwrap();
            fl.validate_all()
                .expect("from_wire_root output must validate");
        }
        if let Ok(fl) = Flat::from_bytes(&raw)
            && fl.validate_all().is_ok()
        {
            let mut re = Encoder::to_vec();
            let _ = fl.to_wire(&mut re);
        }
    }
}
