#![cfg(feature = "cbor")]

use std::hint::black_box;
use std::time::Instant;

use fval::cbor;
use fval::flat::{self, Builder, Flat, StagedSlot};
use fval::wire::{Decoder as WireDecoder, Encoder as WireEncoder};

fn build_sample_cbor() -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut e = cbor::Encoder::new(&mut buf);
    e.map(5).unwrap();
    e.uint(1).unwrap();
    e.uint(47).unwrap();
    e.uint(2).unwrap();
    e.uint(5).unwrap();
    e.uint(3).unwrap();
    e.uint(123_456).unwrap();
    e.uint(5).unwrap();
    e.map(6).unwrap();
    e.uint(1).unwrap();
    e.bytes_value(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04])
        .unwrap();
    e.uint(2).unwrap();
    e.uint(987_654).unwrap();
    e.uint(5).unwrap();
    e.text_value(b"esp32c6-lab-01.mesh.local").unwrap();
    e.uint(8).unwrap();
    e.int(-73).unwrap();
    e.uint(12).unwrap();
    e.array(4).unwrap();
    for v in [10u64, 250, 4096, 100_000] {
        e.uint(v).unwrap();
    }
    e.uint(17).unwrap();
    e.boolean(true).unwrap();
    e.uint(8).unwrap();
    e.uint(5000).unwrap();
    e.finish().to_vec()
}

fn build_sample_wire() -> Vec<u8> {
    let mut e = WireEncoder::to_vec();
    e.begin_tagged().unwrap();
    e.u64(1).unwrap();
    e.u64(47).unwrap();
    e.u64(2).unwrap();
    e.u64(5).unwrap();
    e.u64(3).unwrap();
    e.u64(123_456).unwrap();
    e.u64(5).unwrap();
    e.begin_tagged().unwrap();
    e.u64(1).unwrap();
    e.bytes(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04])
        .unwrap();
    e.u64(2).unwrap();
    e.u64(987_654).unwrap();
    e.u64(5).unwrap();
    e.bytes(b"esp32c6-lab-01.mesh.local").unwrap();
    e.u64(8).unwrap();
    e.i64(-73).unwrap();
    e.u64(12).unwrap();
    e.begin_list().unwrap();
    for v in [10u64, 250, 4096, 100_000] {
        e.u64(v).unwrap();
    }
    e.end().unwrap();
    e.u64(17).unwrap();
    e.bool(true).unwrap();
    e.end().unwrap();
    e.u64(8).unwrap();
    e.u64(5000).unwrap();
    e.end().unwrap();
    e.finish_vec()
}

#[test]
fn cbor_subset_and_wire_produce_identical_part2_flat_bytes() {
    let cbor_bytes = build_sample_cbor();
    let wire_bytes = build_sample_wire();

    let flat_from_cbor = cbor::to_flat_vec(&cbor_bytes).unwrap();
    let flat_from_wire = flat::from_wire_value(&wire_bytes).unwrap();
    assert_eq!(flat_from_cbor, flat_from_wire);

    // Zero-alloc slice-backed conversion matches too.
    let mut out_buf = [0u8; 512];
    let mut staged = [StagedSlot::Inline(0); 64];
    let mut b = Builder::from_slices(&mut out_buf, &mut staged);
    let mut dec = cbor::Decoder::new(&cbor_bytes);
    cbor::push_to_flat(&mut dec, &mut b).unwrap();
    assert!(dec.is_finished());
    let flat_slice = b.finish_slice().unwrap();
    assert_eq!(flat_slice, flat_from_wire.as_slice());

    // Round-trip back to Part 1 wire matches byte-for-byte.
    let flat = Flat::from_bytes(&flat_from_cbor).unwrap();
    let mut enc = WireEncoder::to_vec();
    flat.to_wire(&mut enc).unwrap();
    assert_eq!(enc.finish_vec(), wire_bytes);
    assert_eq!(flat.root().tag(5).unwrap().unwrap().tag(8).unwrap().unwrap().as_i64().unwrap(), -73);
    assert_eq!(flat.root().tag(5).unwrap().unwrap().tag(17).unwrap().unwrap().as_bool().unwrap(), true);
}

#[test]
fn compare_wire_flat_and_preserved_cbor_speed() {
    let cbor_bytes = build_sample_cbor();
    let wire_bytes = build_sample_wire();
    let flat_bytes = flat::from_wire_value(&wire_bytes).unwrap();

    let iters = 20_000usize;

    // 1. Skip / validate full message
    let t0 = Instant::now();
    for _ in 0..iters {
        let mut d = cbor::Decoder::new(black_box(&cbor_bytes));
        black_box(d.skip().unwrap());
    }
    let cbor_skip = t0.elapsed();

    let t1 = Instant::now();
    for _ in 0..iters {
        let mut d = WireDecoder::new(black_box(&wire_bytes));
        black_box(d.skip().unwrap());
    }
    let wire_skip = t1.elapsed();

    // 2. Lookup nested field (root tag 5 -> inner tag 17)
    let t2 = Instant::now();
    for _ in 0..iters {
        let env = cbor::get(black_box(&cbor_bytes), 5).unwrap().unwrap();
        let inner = env.rest();
        let mut val = cbor::get(inner, 17).unwrap().unwrap();
        black_box(val.next().unwrap());
    }
    let cbor_lookup = t2.elapsed();

    let t3 = Instant::now();
    for _ in 0..iters {
        let mut d = WireDecoder::new(black_box(&wire_bytes));
        d.begin_tagged().unwrap();
        assert!(d.find_tag(5).unwrap());
        d.begin_tagged().unwrap();
        assert!(d.find_tag(17).unwrap());
        black_box(d.bool().unwrap());
    }
    let wire_lookup = t3.elapsed();

    let flat = Flat::from_bytes(&flat_bytes).unwrap();
    let t4 = Instant::now();
    for _ in 0..iters {
        let v = black_box(&flat)
            .root()
            .tag(5)
            .unwrap()
            .unwrap()
            .tag(17)
            .unwrap()
            .unwrap()
            .as_bool()
            .unwrap();
        black_box(v);
    }
    let flat_lookup = t4.elapsed();

    // 3. Encode full message into stack buffer
    let mut scratch = [0u8; 512];
    let t5 = Instant::now();
    for _ in 0..iters {
        let mut e = cbor::Encoder::new(&mut scratch);
        e.map(4).unwrap();
        e.uint(1).unwrap();
        e.uint(47).unwrap();
        e.uint(2).unwrap();
        e.uint(5).unwrap();
        e.uint(3).unwrap();
        e.uint(123_456).unwrap();
        e.uint(8).unwrap();
        e.uint(5000).unwrap();
        black_box(e.len());
    }
    let cbor_enc = t5.elapsed();

    let t6 = Instant::now();
    for _ in 0..iters {
        let mut e = WireEncoder::from_slice(&mut scratch);
        e.begin_tagged().unwrap();
        e.u64(1).unwrap();
        e.u64(47).unwrap();
        e.u64(2).unwrap();
        e.u64(5).unwrap();
        e.u64(3).unwrap();
        e.u64(123_456).unwrap();
        e.u64(8).unwrap();
        e.u64(5000).unwrap();
        e.end().unwrap();
        black_box(e.len());
    }
    let wire_enc = t6.elapsed();

    // 4. Convert to Part 2 Flat
    let t7 = Instant::now();
    for _ in 0..iters {
        let mut out_buf = [0u8; 512];
        let mut staged = [StagedSlot::Inline(0); 64];
        let mut b = Builder::from_slices(&mut out_buf, &mut staged);
        let mut d = cbor::Decoder::new(black_box(&cbor_bytes));
        cbor::push_to_flat(&mut d, &mut b).unwrap();
        black_box(b.finish_slice().unwrap().len());
    }
    let cbor_to_flat = t7.elapsed();

    let t8 = Instant::now();
    for _ in 0..iters {
        let mut out_buf = [0u8; 512];
        let mut staged = [StagedSlot::Inline(0); 64];
        let mut b = Builder::from_slices(&mut out_buf, &mut staged);
        let mut d = WireDecoder::new(black_box(&wire_bytes));
        b.push_from_wire(&mut d).unwrap();
        black_box(b.finish_slice().unwrap().len());
    }
    let wire_to_flat = t8.elapsed();

    eprintln!(
        "size: cbor={}B wire={}B flat={}B ({iters} iters)\n\
         skip:        cbor={:?}  wire={:?}\n\
         lookup 5->17: cbor={:?}  wire={:?}  flat={:?}\n\
         encode env:  cbor={:?}  wire={:?}\n\
         to_flat:     cbor={:?}  wire={:?}",
        cbor_bytes.len(),
        wire_bytes.len(),
        flat_bytes.len(),
        cbor_skip,
        wire_skip,
        cbor_lookup,
        wire_lookup,
        flat_lookup,
        cbor_enc,
        wire_enc,
        cbor_to_flat,
        wire_to_flat,
    );
}
