use core::hint::black_box;
use std::time::Instant;

use fval::flat::{self, Flat, IndexMode, IndexOptions};
use fval::wire::{op, Encoder};
use fval::wire_index::{
    build_index, build_index_into_slice, IndexedWire, WireIndexOptions, WIRE_INDEX_FOOTER,
};
use fval::{Error, PathStep};

fn build_string_map_wire(n: usize) -> Vec<u8> {
    let mut enc = Encoder::to_vec();
    enc.map(|m| {
        for i in 0..n {
            let key = format!("key_{i:05}");
            m.bytes(key.as_bytes())?;
            m.u64((i as u64) * 17 + 3)?;
        }
        Ok(())
    })
    .unwrap();
    enc.finish_vec()
}

fn build_string_map_flat(wire: &[u8]) -> Vec<u8> {
    flat::from_wire_value(wire).unwrap()
}

fn read_word(buf: &[u8], idx: usize) -> u32 {
    let o = idx * 4;
    u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]])
}

fn write_word(buf: &mut [u8], idx: usize, v: u32) {
    let o = idx * 4;
    buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn roundtrip_u16_and_unindexed_transparent_mixed_keys() {
    let mut enc = Encoder::to_vec();
    enc.map(|m| {
        // Distinct-domain key collisions: uint(1) vs bytes([1]) vs bool(true) vs neg(-1)
        m.u64(1)?;
        m.u64(101)?;
        m.bytes(&[1])?;
        m.u64(102)?;
        m.bool(true)?;
        m.u64(103)?;
        m.bool(false)?;
        m.u64(104)?;
        m.i64(-1)?;
        m.u64(105)?;

        // Boundary integers & strings
        m.u64(0)?;
        m.bytes(b"zero")?;
        m.u64(127)?;
        m.u64(127)?;
        m.u64(128)?;
        m.u64(128)?;
        m.u64(65536)?;
        m.u64(65536)?;
        m.u64(u64::MAX)?;
        m.bytes(b"max_u64")?;
        m.i64(-16)?;
        m.i64(-16)?;
        m.i64(-17)?;
        m.i64(-17)?;
        m.i64(i64::MIN)?;
        m.i64(i64::MIN)?;

        // Empty, short (<80), BYTES_1 (>=80), BYTES_2 (>=256)
        m.bytes(b"")?;
        m.bytes(b"empty")?;
        let s80 = vec![b'x'; 80];
        m.bytes(&s80)?;
        m.u64(80)?;
        let s300 = vec![b'y'; 300];
        m.bytes(&s300)?;
        m.u64(300)?;

        // Nested container with chunked-bytes value (allowed as value, though not as key)
        m.bytes(b"chunked_val")?;
        m.begin_chunked_bytes()?;
        m.bytes(b"hel")?;
        m.bytes(b"lo")?;
        m.end()?;
        Ok(())
    })
    .unwrap();
    let wire = enc.finish_vec();
    let wire_orig = wire.clone();

    let idx = build_index(
        &wire,
        WireIndexOptions {
            min_entries: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(wire, wire_orig, "wire buffer must stay untouched");

    // Verify indexed view AND transparent unindexed view (`unindexed`, `from_bytes_opt`) share exact semantics
    let iw_indexed = IndexedWire::from_bytes_validated(&wire, &idx).unwrap();
    let iw_opt_some = IndexedWire::from_bytes_opt(&wire, Some(&idx)).unwrap();
    let iw_unindexed = IndexedWire::unindexed(&wire).unwrap();
    iw_unindexed.validate_all().unwrap();
    let iw_opt_none = IndexedWire::from_bytes_opt(&wire, None).unwrap();

    assert_eq!(iw_indexed.indexed_container_count(), 1);
    assert_eq!(iw_unindexed.indexed_container_count(), 0);
    assert!(iw_indexed.root().unwrap().is_indexed());
    assert!(!iw_unindexed.root().unwrap().is_indexed());

    for iw in [iw_indexed, iw_opt_some, iw_unindexed, iw_opt_none] {
        let root = iw.root().unwrap();
        assert_eq!(root.len().unwrap(), 17);

        assert_eq!(root.get_u64(1).unwrap().unwrap().as_u64().unwrap(), 101);
        assert_eq!(root.get_uint(1).unwrap().unwrap().as_u64().unwrap(), 101);
        assert_eq!(root.get_bytes(&[1]).unwrap().unwrap().as_u64().unwrap(), 102);
        assert_eq!(root.get_bool(true).unwrap().unwrap().as_u64().unwrap(), 103);
        assert_eq!(root.get_bool(false).unwrap().unwrap().as_u64().unwrap(), 104);
        assert_eq!(root.get_i64(-1).unwrap().unwrap().as_u64().unwrap(), 105);
        assert_eq!(root.get_int(-1).unwrap().unwrap().as_u64().unwrap(), 105);
        assert_eq!(root.get_i64(1).unwrap().unwrap().as_u64().unwrap(), 101);

        assert_eq!(root.get_u64(0).unwrap().unwrap().as_str().unwrap(), "zero");
        assert_eq!(root.get_u64(127).unwrap().unwrap().as_u64().unwrap(), 127);
        assert_eq!(root.get_u64(128).unwrap().unwrap().as_u64().unwrap(), 128);
        assert_eq!(root.get_u64(65536).unwrap().unwrap().as_u64().unwrap(), 65536);
        assert_eq!(root.get_u64(u64::MAX).unwrap().unwrap().as_str().unwrap(), "max_u64");
        assert_eq!(root.get_i64(-16).unwrap().unwrap().as_i64().unwrap(), -16);
        assert_eq!(root.get_i64(-17).unwrap().unwrap().as_i64().unwrap(), -17);
        assert_eq!(root.get_i64(i64::MIN).unwrap().unwrap().as_i64().unwrap(), i64::MIN);

        assert_eq!(root.get_bytes(b"").unwrap().unwrap().as_str().unwrap(), "empty");
        let s80 = vec![b'x'; 80];
        let s300 = vec![b'y'; 300];
        assert_eq!(root.get_bytes(&s80).unwrap().unwrap().as_u64().unwrap(), 80);
        assert_eq!(root.get_bytes(&s300).unwrap().unwrap().as_u64().unwrap(), 300);

        let chunked = root.get_str("chunked_val").unwrap().unwrap();
        assert_eq!(chunked.raw_value_bytes().unwrap()[0], op::BYTES_CHUNKED);
        assert!(root.get_u64(999_999).unwrap().is_none());
        assert!(root.get_str("absent").unwrap().is_none());
    }
}

#[test]
fn set_tagged_list_vec_eval_path_and_eom() {
    // Include unsorted TAGGED, SET, LIST, VEC, primitives, closed by single EOM (0xFE)
    let mut enc = Encoder::to_vec();
    enc.begin_map().unwrap();
    enc.bytes(b"cfg").unwrap();
    enc.begin_tagged().unwrap();
    // Unsorted tags on the wire: 30, 5, 200
    enc.u64(30).unwrap();
    enc.vec(2, 3, &[10, 0, 20, 0, 30, 0]).unwrap();
    enc.u64(5).unwrap();
    enc.f32(1.5).unwrap();
    enc.u64(200).unwrap();
    enc.begin_set().unwrap();
    enc.bytes(b"alpha").unwrap();
    enc.i64(-9).unwrap();
    enc.u64(42).unwrap();
    enc.bytes(b"omega").unwrap();
    enc.end().unwrap();
    enc.end().unwrap(); // end tagged

    enc.bytes(b"arr").unwrap();
    enc.list(|l| {
        l.none()?;
        l.f64(3.25)?;
        l.u64(77)
    })
    .unwrap();

    // Another map to ensure multiple indexed containers + EOM
    enc.bytes(b"extra").unwrap();
    enc.begin_map().unwrap();
    enc.u64(1).unwrap();
    enc.u64(11).unwrap();
    enc.u64(2).unwrap();
    enc.u64(22).unwrap();
    enc.u64(3).unwrap();
    enc.u64(33).unwrap();
    enc.u64(4).unwrap();
    enc.u64(44).unwrap();
    enc.eom().unwrap();

    let wire = enc.finish_vec();
    let idx = build_index(
        &wire,
        WireIndexOptions {
            min_entries: 3,
            index_tagged: true,
            ..Default::default()
        },
    )
    .unwrap();
    let iw = IndexedWire::from_bytes_validated(&wire, &idx).unwrap();
    // outer map (3) + tagged (3) + set (4) + extra map (4) = 4 indexed containers
    assert_eq!(iw.indexed_container_count(), 4);

    let root = iw.root().unwrap();
    let vec_val = root
        .eval_path(&[PathStep::KeyBytes(b"cfg"), PathStep::Tag(30)])
        .unwrap()
        .unwrap();
    assert_eq!(vec_val.len().unwrap(), 3);
    assert_eq!(vec_val.vec_at(1).unwrap(), &[20, 0]);
    assert!(vec_val.vec_at(3).is_err());

    let f32_val = root
        .eval_path(&[PathStep::KeyBytes(b"cfg"), PathStep::Tag(5)])
        .unwrap()
        .unwrap();
    assert_eq!(f32_val.as_f32().unwrap(), 1.5);

    let has_alpha = root
        .eval_path(&[
            PathStep::KeyBytes(b"cfg"),
            PathStep::Tag(200),
            PathStep::HasBytes(b"alpha"),
        ])
        .unwrap()
        .unwrap();
    assert_eq!(has_alpha.as_u64().unwrap(), 1);
    assert_eq!(has_alpha.as_i64().unwrap(), 1);
    assert!(has_alpha.wire_offset().is_none());

    assert!(root
        .eval_path(&[
            PathStep::KeyBytes(b"cfg"),
            PathStep::Tag(200),
            PathStep::HasInt(-9),
        ])
        .unwrap()
        .is_some());
    assert!(root
        .eval_path(&[
            PathStep::KeyBytes(b"cfg"),
            PathStep::Tag(200),
            PathStep::HasUint(999),
        ])
        .unwrap()
        .is_none());

    assert!(root
        .eval_path(&[PathStep::KeyBytes(b"arr"), PathStep::Index(0)])
        .unwrap()
        .unwrap()
        .is_none()
        .unwrap());
    assert_eq!(
        root.eval_path(&[PathStep::KeyBytes(b"arr"), PathStep::Index(-1)])
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap(),
        77
    );
    assert_eq!(
        root.eval_path(&[PathStep::KeyBytes(b"arr"), PathStep::Index(-2)])
            .unwrap()
            .unwrap()
            .as_f64()
            .unwrap(),
        3.25
    );
    assert!(root
        .eval_path(&[PathStep::KeyBytes(b"arr"), PathStep::Index(-99)])
        .unwrap()
        .is_none());

    assert_eq!(
        root.eval_path(&[PathStep::KeyBytes(b"extra"), PathStep::KeyUint(4)])
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap(),
        44
    );

    // index_tagged = false skips TAGGED in Index Block while falling back cleanly on linear scan
    let idx_no_tagged = build_index(
        &wire,
        WireIndexOptions {
            min_entries: 3,
            index_tagged: false,
            ..Default::default()
        },
    )
    .unwrap();
    let iw_no_tagged = IndexedWire::from_bytes_validated(&wire, &idx_no_tagged).unwrap();
    assert_eq!(iw_no_tagged.indexed_container_count(), 3);
    let cfg = iw_no_tagged.root().unwrap().get_str("cfg").unwrap().unwrap();
    assert!(!cfg.is_indexed());
    assert_eq!(cfg.get_tag(5).unwrap().unwrap().as_f32().unwrap(), 1.5);
}

#[test]
fn k0_noop_and_zero_heap_into_slice() {
    let wire = build_string_map_wire(5);
    // min_entries = 10 -> K == 0 valid 16-byte header/trailer
    let idx_k0 = build_index(
        &wire,
        WireIndexOptions {
            min_entries: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(idx_k0.len(), 16);
    assert_eq!(read_word(&idx_k0, 1), 0);
    assert_eq!(read_word(&idx_k0, 2), 4);
    assert_eq!(read_word(&idx_k0, 3), WIRE_INDEX_FOOTER);

    let iw0 = IndexedWire::from_bytes_validated(&wire, &idx_k0).unwrap();
    assert_eq!(iw0.indexed_container_count(), 0);
    assert!(!iw0.root().unwrap().is_indexed());
    assert_eq!(
        iw0.root()
            .unwrap()
            .get_str("key_00004")
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap(),
        4 * 17 + 3
    );

    // Zero-heap build_index_into_slice at exact size vs too-small slice
    let exact = build_index(&wire, WireIndexOptions::default()).unwrap();
    let mut stack_buf = vec![0u8; exact.len()];
    let written = build_index_into_slice(&wire, &mut stack_buf, WireIndexOptions::default()).unwrap();
    assert_eq!(written, exact.len());
    assert_eq!(&stack_buf[..written], &exact[..]);

    let mut small = vec![0u8; exact.len() - 4];
    assert_eq!(
        build_index_into_slice(&wire, &mut small, WireIndexOptions::default()),
        Err(Error::BufFull)
    );

    // Scalar root wire -> K == 0 (16 bytes)
    let mut scalar_enc = Encoder::to_vec();
    scalar_enc.u64(12345).unwrap();
    let scalar_wire = scalar_enc.finish_vec();
    let mut scalar_out = [0u8; 16];
    let n = build_index_into_slice(&scalar_wire, &mut scalar_out, WireIndexOptions::default())
        .unwrap();
    assert_eq!(n, 16);
    let iw_scalar = IndexedWire::from_bytes_validated(&scalar_wire, &scalar_out).unwrap();
    assert_eq!(iw_scalar.root().unwrap().as_u64().unwrap(), 12345);
}

#[test]
fn skips_containers_above_64kb_and_falls_back_linearly() {
    // Outer MAP has a >70 KiB byte payload so `after_huge_*` entries start past 65535 B,
    // plus a smaller nested MAP inside. Only the nested MAP fits `WIRE_HASH_U16`.
    let big_payload = vec![0xABu8; 70_000];
    let mut enc = Encoder::to_vec();
    enc.map(|m| {
        m.bytes(b"inner")?;
        m.map(|inner| {
            for i in 0..6u64 {
                inner.bytes(format!("k{i}").as_bytes())?;
                inner.u64(i * 10)?;
            }
            Ok(())
        })?;
        m.bytes(b"huge")?;
        m.bytes(&big_payload)?;
        m.bytes(b"after_huge_1")?;
        m.u64(111)?;
        m.bytes(b"after_huge_2")?;
        m.u64(222)?;
        m.bytes(b"after_huge_3")?;
        m.u64(333)?;
        Ok(())
    })
    .unwrap();
    let wire = enc.finish_vec();
    assert!(wire.len() > 70_000);

    let idx = build_index(
        &wire,
        WireIndexOptions {
            min_entries: 4,
            ..Default::default()
        },
    )
    .unwrap();

    let iw = IndexedWire::from_bytes_validated(&wire, &idx).unwrap();
    assert_eq!(iw.indexed_container_count(), 1);

    let root = iw.root().unwrap();
    assert!(!root.is_indexed(), "outer >64 KiB container must be skipped");
    assert_eq!(
        root.get_str("huge").unwrap().unwrap().as_bytes().unwrap().len(),
        70_000
    );
    assert_eq!(
        root.get_str("after_huge_3").unwrap().unwrap().as_u64().unwrap(),
        333
    );

    let inner = root.get_str("inner").unwrap().unwrap();
    assert!(inner.is_indexed(), "nested <64 KiB container stays indexed");
    assert_eq!(inner.get_str("k5").unwrap().unwrap().as_u64().unwrap(), 50);
}

#[test]
fn rejects_duplicates_chunked_keys_tampering_and_cross_format() {
    // 1. Duplicate keys in MAP, SET, TAGGED
    let mut enc_dup_map = Encoder::to_vec();
    enc_dup_map
        .map(|m| {
            m.bytes(b"k")?;
            m.u64(1)?;
            m.bytes(b"x")?;
            m.u64(2)?;
            m.bytes(b"y")?;
            m.u64(3)?;
            m.bytes(b"k")?;
            m.u64(4)
        })
        .unwrap();
    assert_eq!(
        build_index(&enc_dup_map.finish_vec(), WireIndexOptions::default()),
        Err(Error::DuplicateKey)
    );

    let mut enc_dup_set = Encoder::to_vec();
    enc_dup_set
        .set(|s| {
            s.u64(1)?;
            s.u64(2)?;
            s.u64(3)?;
            s.u64(1)
        })
        .unwrap();
    assert_eq!(
        build_index(&enc_dup_set.finish_vec(), WireIndexOptions::default()),
        Err(Error::DuplicateKey)
    );

    let mut enc_dup_tagged = Encoder::to_vec();
    enc_dup_tagged
        .begin_tagged()
        .unwrap();
    enc_dup_tagged.u64(1).unwrap();
    enc_dup_tagged.u64(10).unwrap();
    enc_dup_tagged.u64(2).unwrap();
    enc_dup_tagged.u64(20).unwrap();
    enc_dup_tagged.u64(3).unwrap();
    enc_dup_tagged.u64(30).unwrap();
    enc_dup_tagged.u64(1).unwrap();
    enc_dup_tagged.u64(40).unwrap();
    enc_dup_tagged.end().unwrap();
    assert_eq!(
        build_index(&enc_dup_tagged.finish_vec(), WireIndexOptions::default()),
        Err(Error::DuplicateKey)
    );

    // 2. Chunked-byte key rejected cleanly
    let mut enc_chunked_key = Encoder::to_vec();
    enc_chunked_key
        .map(|m| {
            m.begin_chunked_bytes()?;
            m.bytes(b"ab")?;
            m.end()?;
            m.u64(1)
        })
        .unwrap();
    assert_eq!(
        build_index(&enc_chunked_key.finish_vec(), WireIndexOptions::default()),
        Err(Error::InvalidKey)
    );

    // 3. Cross-format trailer isolation (0xDF vs 0xDE)
    let wire = build_string_map_wire(16);
    let wire_idx = build_index(&wire, WireIndexOptions::default()).unwrap();
    let flat_buf = build_string_map_flat(&wire);
    let flat_idx = flat::build_index(&flat_buf, IndexOptions::default()).unwrap();

    assert!(IndexedWire::from_bytes(&wire, &flat_idx).is_err());
    assert!(Flat::from_bytes_with_index(&flat_buf, &wire_idx).is_err());

    // 4. Wrong wire_len rejected in from_bytes
    assert_eq!(
        IndexedWire::from_bytes(&wire[..wire.len() - 1], &wire_idx).unwrap_err(),
        Error::Bounds
    );

    // 5. Tamper attacks caught by validate_all:
    // (a) Altered bucket offset pointing mid-entry or wrong entry
    let mut idx_bad_off = wire_idx.clone();
    // Corrupt first non-zero u16 bucket
    for slot in 0..32 {
        let w = read_word(&idx_bad_off, slot);
        if w != 0 {
            let lo = (w & 0xFFFF) as u16;
            let hi = (w >> 16) as u16;
            let mutated = if lo != 0 {
                ((hi as u32) << 16) | ((lo + 1) as u32)
            } else {
                (((hi + 1) as u32) << 16) | (lo as u32)
            };
            write_word(&mut idx_bad_off, slot, mutated);
            break;
        }
    }
    assert!(IndexedWire::from_bytes_validated(&wire, &idx_bad_off).is_err());

    // (b) Reject unsupported index_kind != WIRE_HASH_U16 in directory meta
    let mut idx_bad_kind = wire_idx.clone();
    let tw = idx_bad_kind.len() / 4;
    let meta_word = read_word(&idx_bad_kind, tw - 4 - 1);
    write_word(&mut idx_bad_kind, tw - 4 - 1, meta_word | (1 << 26));
    assert_eq!(
        IndexedWire::from_bytes_validated(&wire, &idx_bad_kind).unwrap_err(),
        Error::Unsupported
    );

    // (c) Orphan container_off pointing into a Bytes payload containing 0xF3
    let mut enc_decoy = Encoder::to_vec();
    enc_decoy
        .list(|l| {
            // Byte at offset 2 will be 0xF3 inside a Bytes scalar!
            l.bytes(&[op::MAP, 0x01, 0x02, op::BREAK])?;
            l.u64(2)
        })
        .unwrap();
    let decoy_wire = enc_decoy.finish_vec();
    assert_eq!(decoy_wire[2], op::MAP);
    // Forge a 1-container Index Block claiming container_off = 2 is an indexed MAP
    let mut forged = vec![0u8; 44]; // 2 table words (8 B) + 5 dir words (20 B) + 4 trailer words (16 B) = 44 B
    write_word(&mut forged, 0, 1); // fake bucket pointing rel=1 -> inside decoy bytes
    write_word(&mut forged, 2, 2); // container_off = 2 (inside Bytes!)
    write_word(&mut forged, 3, 0); // table_word_off = 0
    write_word(&mut forged, 4, 0x1234_5678); // seed
    write_word(&mut forged, 5, 1); // count = 1
    write_word(&mut forged, 6, (2 << 30) | (1 << 22) | (1 << 17)); // MAP, U16, MURMUR3_32, pow2=1
    write_word(&mut forged, 7, decoy_wire.len() as u32);
    write_word(&mut forged, 8, 1); // K = 1
    write_word(&mut forged, 9, 11); // total_words
    write_word(&mut forged, 10, WIRE_INDEX_FOOTER);
    assert!(IndexedWire::from_bytes_validated(&decoy_wire, &forged).is_err());
}

#[test]
fn bench_wire_hash_index_vs_wire_linear_and_flat() {
    println!();
    println!("| N | wire B | u16 idx B | wire_lin ns | wire_u16 ns | flat_u16 ns | flat_u32 ns | u16 speedup |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|");

    for &n in &[16usize, 64, 256, 1024] {
        let wire = build_string_map_wire(n);
        let idx_u16 = build_index(
            &wire,
            WireIndexOptions {
                min_entries: 4,
                ..Default::default()
            },
        )
        .unwrap();

        let flat_buf = build_string_map_flat(&wire);
        let flat_idx_u16 = flat::build_index(
            &flat_buf,
            IndexOptions {
                mode: IndexMode::CompactHash,
                min_entries: 4,
                ..Default::default()
            },
        )
        .unwrap();
        let flat_idx_u32 = flat::build_index(
            &flat_buf,
            IndexOptions {
                mode: IndexMode::Hash32,
                min_entries: 4,
                ..Default::default()
            },
        )
        .unwrap();

        let iw_lin = IndexedWire::unindexed(&wire).unwrap();
        let iw_u16 = IndexedWire::from_bytes(&wire, &idx_u16).unwrap();
        let fl_u16 = Flat::from_bytes_with_index(&flat_buf, &flat_idx_u16).unwrap();
        let fl_u32 = Flat::from_bytes_with_index(&flat_buf, &flat_idx_u32).unwrap();

        let queries: Vec<String> = (0..n).map(|i| format!("key_{i:05}")).collect();
        let iters = 100_000usize;

        let t0 = Instant::now();
        let r_lin = iw_lin.root().unwrap();
        let mut acc = 0u64;
        for i in 0..iters {
            let k = &queries[(i * 131) % n];
            acc = acc.wrapping_add(
                black_box(r_lin.get_str(black_box(k.as_str())).unwrap().unwrap())
                    .as_u64()
                    .unwrap(),
            );
        }
        black_box(acc);
        let ns_lin = t0.elapsed().as_nanos() as f64 / iters as f64;

        let t1 = Instant::now();
        let r_u16 = iw_u16.root().unwrap();
        let mut acc = 0u64;
        for i in 0..iters {
            let k = &queries[(i * 131) % n];
            acc = acc.wrapping_add(
                black_box(r_u16.get_str(black_box(k.as_str())).unwrap().unwrap())
                    .as_u64()
                    .unwrap(),
            );
        }
        black_box(acc);
        let ns_u16 = t1.elapsed().as_nanos() as f64 / iters as f64;

        let t2 = Instant::now();
        let fr_u16 = fl_u16.root();
        let mut acc = 0u64;
        for i in 0..iters {
            let k = &queries[(i * 131) % n];
            acc = acc.wrapping_add(
                black_box(fr_u16.get_bytes(black_box(k.as_bytes())).unwrap().unwrap())
                    .as_u64()
                    .unwrap(),
            );
        }
        black_box(acc);
        let ns_flat_u16 = t2.elapsed().as_nanos() as f64 / iters as f64;

        let t3 = Instant::now();
        let fr_u32 = fl_u32.root();
        let mut acc = 0u64;
        for i in 0..iters {
            let k = &queries[(i * 131) % n];
            acc = acc.wrapping_add(
                black_box(fr_u32.get_bytes(black_box(k.as_bytes())).unwrap().unwrap())
                    .as_u64()
                    .unwrap(),
            );
        }
        black_box(acc);
        let ns_flat_u32 = t3.elapsed().as_nanos() as f64 / iters as f64;

        println!(
            "| {n} | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1}x |",
            wire.len(),
            idx_u16.len(),
            ns_lin,
            ns_u16,
            ns_flat_u16,
            ns_flat_u32,
            ns_lin / ns_u16,
        );
    }
}

#[test]
fn get_index_i32_min_no_panic() {
    let wire = [op::LIST, 0x01, 0x02, op::BREAK];
    let iw = IndexedWire::unindexed(&wire).unwrap();
    assert!(iw.root().unwrap().get_index(i32::MIN).unwrap().is_none());
}

#[test]
fn forged_pow2_17_probe_cap_terminates_quickly() {
    let wire = [op::MAP, 0x01, 0x02, op::BREAK];
    let table_words = 1usize << 16; // pow2 = 17 => 131072 u16 buckets
    let entry_words = 5usize;
    let trailer_words = 4usize;
    let total_words = table_words + entry_words + trailer_words;
    let mut index = vec![0u8; total_words * 4];
    for w in 0..table_words {
        // Every u16 bucket points to rel=1 (the single entry 0x01:0x02) != key 99.
        write_word(&mut index, w, 0x0001_0001);
    }
    let meta = (2u32 << 30) | (1u32 << 22) | (17u32 << 17); // MAP, MURMUR3_32, pow2=17
    write_word(&mut index, table_words, 0); // container_off
    write_word(&mut index, table_words + 1, 0); // table_word_off
    write_word(&mut index, table_words + 2, 0); // seed
    write_word(&mut index, table_words + 3, 1); // count = 1
    write_word(&mut index, table_words + 4, meta);
    write_word(&mut index, table_words + 5, wire.len() as u32);
    write_word(&mut index, table_words + 6, 1); // dir_count
    write_word(&mut index, table_words + 7, total_words as u32);
    write_word(&mut index, table_words + 8, WIRE_INDEX_FOOTER);

    let iw = IndexedWire::from_bytes(&wire, &index).unwrap();
    assert_eq!(iw.root().unwrap().get_uint(99).unwrap_err(), Error::Invalid);
    assert!(IndexedWire::from_bytes_validated(&wire, &index).is_err());
}
