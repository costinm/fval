use std::hint::black_box;
use std::time::Instant;

use fval::flat::{
    self, Builder, Flat, IndexMode, IndexOptions, ROOT_FLAG_INDEXED, ROOT_FLAG_SORTED,
    SliceStorage, StagedSlot,
};
use fval::wire::Encoder;
use fval::{Error, MAX_TAG, PathStep};

fn build_string_map(n: usize) -> Vec<u8> {
    let mut b = Builder::new_vec();
    b.begin_map().unwrap();
    for i in 0..n {
        // Unsorted insertion order (scrambled bit-rev/stride) so linear/hash/sort differ authentically.
        let k_idx = (i * 73 + 19) % n;
        let key = format!("key_{k_idx:05}_payload_tag");
        b.bytes(key.as_bytes()).unwrap();
        b.u64((k_idx as u64) * 3 + 7).unwrap();
    }
    b.end().unwrap();
    b.finish_vec().unwrap()
}

fn build_string_set(n: usize) -> Vec<u8> {
    let mut b = Builder::new_vec();
    b.begin_set().unwrap();
    for i in 0..n {
        let k_idx = (i * 37 + 5) % n;
        b.bytes(format!("member_{k_idx:04}").as_bytes()).unwrap();
    }
    b.end().unwrap();
    b.finish_vec().unwrap()
}

#[test]
fn murmur3_32_reference_vectors() {
    // Verified MurmurHash3_x86_32 vectors
    assert_eq!(flat::murmur3_32(b"", 0), 0x0000_0000);
    assert_eq!(flat::murmur3_32(b"", 1), 0x514e_28b7);
    assert_eq!(flat::murmur3_32(b"", 0xffff_ffff), 0x81f1_6f39);
    assert_eq!(flat::murmur3_32(b"a", 0), 0x3c25_69b2);
    assert_eq!(flat::murmur3_32(b"abc", 0), 0xb3dd_93fa);
    assert_eq!(flat::murmur3_32(b"hello", 0), 0x248b_fa47);
    assert_eq!(flat::murmur3_32(b"1234", 0), 0x721c_5dc3);
    assert_eq!(flat::murmur3_32(b"123456789", 0), 0xb4fe_f382);
    assert_eq!(
        flat::murmur3_32(b"The quick brown fox jumps over the lazy dog", 0),
        0x2e4f_f723
    );
    assert_eq!(
        flat::murmur3_32(b"The quick brown fox jumps over the lazy dog", 0x9747_b28c),
        0x2fa8_26cd
    );
}

#[test]
fn compact_u16_and_u32_appended_and_detached_map_set_tagged() {
    // Root MAP containing:
    // - "mixed": MAP (18 entries, mixed Neg inline+spilled, Uint inline+spilled, Bytes B0..B3+Slice, Bool)
    // - "set": SET (20 entries, zero-alloc inline + slice elements)
    // - "tagged": TAGGED (24 entries, tags 1..4096 with gaps)
    // - "tiny": MAP (3 entries, stays below min_entries=16 so remains unindexed)
    let mut b = Builder::new_vec();
    b.begin_map().unwrap();

    // 1. Mixed-key MAP (18 entries)
    b.bytes(b"mixed").unwrap();
    b.begin_map().unwrap();
    b.i64(-1).unwrap();
    b.bytes(b"neg1").unwrap();
    b.i64(i64::MIN).unwrap();
    b.bytes(b"imin").unwrap();
    b.u64(0).unwrap();
    b.bytes(b"zero").unwrap();
    b.u64(1).unwrap();
    b.bytes(b"int_one").unwrap();
    b.bytes(&[0x01]).unwrap();
    b.bytes(b"byte_one").unwrap();
    b.bool(true).unwrap();
    b.bytes(b"bool_true").unwrap();
    b.bool(false).unwrap();
    b.bytes(b"bool_false").unwrap();
    b.u64(1u64 << 31).unwrap();
    b.bytes(b"u31").unwrap();
    b.u64(u64::MAX).unwrap();
    b.bytes(b"umax").unwrap();
    b.bytes(b"").unwrap();
    b.u64(100).unwrap();
    b.bytes(b"a").unwrap();
    b.u64(101).unwrap();
    b.bytes(b"ab").unwrap();
    b.u64(102).unwrap();
    b.bytes(b"abc").unwrap();
    b.u64(103).unwrap();
    b.bytes(b"long_string_key_alpha").unwrap();
    b.u64(104).unwrap();
    b.bytes(b"long_string_key_beta").unwrap();
    b.u64(105).unwrap();
    b.i64(-(1i64 << 30)).unwrap();
    b.u64(106).unwrap();
    b.u64(42).unwrap();
    b.u64(107).unwrap();
    b.bytes(b"last").unwrap();
    b.u64(108).unwrap();
    b.end().unwrap();

    // 2. SET (20 entries)
    b.bytes(b"set").unwrap();
    b.begin_set().unwrap();
    for i in 0..20u64 {
        b.bytes(format!("elem_{i:02}").as_bytes()).unwrap();
    }
    b.end().unwrap();

    // 3. TAGGED (24 entries, non-ascending insert order)
    b.bytes(b"tagged").unwrap();
    b.begin_tagged().unwrap();
    for k in (1..=24u32).rev() {
        let tag = k * 10 + 1;
        b.u64(tag as u64).unwrap();
        b.u64((tag as u64) * 100).unwrap();
    }
    b.end().unwrap();

    // 4. Tiny MAP (3 entries < min_entries=16)
    b.bytes(b"tiny").unwrap();
    b.begin_map().unwrap();
    b.bytes(b"x").unwrap();
    b.u64(7).unwrap();
    b.bytes(b"y").unwrap();
    b.u64(8).unwrap();
    b.bytes(b"z").unwrap();
    b.u64(9).unwrap();
    b.end().unwrap();

    b.end().unwrap();
    let ro_data = b.finish_vec().unwrap();

    for (mode, tagged_flag, expected_k) in [
        (IndexMode::CompactHash, false, 2usize),
        (IndexMode::CompactHash, true, 3usize),
        (IndexMode::Hash32, true, 3usize),
    ] {
        let opts = IndexOptions {
            mode,
            min_entries: 16,
            index_tagged: tagged_flag,
            seed: 0x1234_5678,
        };

        // --- Detached over immutable `ro_data` ---
        let idx = flat::build_index(&ro_data, opts).unwrap();
        let f_det = Flat::from_bytes_with_index_validated(&ro_data, &idx).unwrap();
        assert!(f_det.has_index());
        assert!(!f_det.is_sorted());
        assert_eq!(f_det.index_count(), expected_k);
        assert_eq!(f_det.data_bytes(), ro_data.as_slice());
        assert_eq!(f_det.index_bytes(), idx.as_slice());

        // --- Appended unsorted (`append_index`) ---
        let mut appended = ro_data.clone();
        let _ = flat::append_index(&mut appended, opts).unwrap();
        assert_eq!(&appended[ro_data.len()..], idx.as_slice());
        let f_app = Flat::from_bytes_validated(&appended).unwrap();
        assert!(f_app.has_index());
        assert!(!f_app.is_sorted());
        assert_eq!(f_app.index_count(), expected_k);

        // --- Sorted + Appended (`sort_and_index`) ---
        let mut sorted_app = ro_data.clone();
        let f_si = flat::sort_and_index(&mut sorted_app, opts).unwrap();
        assert!(f_si.has_index());
        assert!(f_si.is_sorted());
        assert!((Flat::from_bytes(&sorted_app).unwrap().index_count()) == expected_k);
        Flat::from_bytes_validated(&sorted_app).unwrap();

        // Check all lookups on BOTH detached unsorted & appended sorted views:
        for view in [f_det, f_app, Flat::from_bytes(&sorted_app).unwrap()] {
            let root = view.root();
            let mixed = root.get_bytes(b"mixed").unwrap().unwrap();
            assert_eq!(mixed.get_int(-1).unwrap().unwrap().as_bytes().unwrap(), b"neg1");
            assert_eq!(mixed.get_int(i64::MIN).unwrap().unwrap().as_bytes().unwrap(), b"imin");
            assert_eq!(mixed.get_uint(0).unwrap().unwrap().as_bytes().unwrap(), b"zero");
            assert_eq!(mixed.get_uint(1).unwrap().unwrap().as_bytes().unwrap(), b"int_one");
            assert_eq!(mixed.get_bytes(&[0x01]).unwrap().unwrap().as_bytes().unwrap(), b"byte_one");
            assert_eq!(mixed.get_bool(true).unwrap().unwrap().as_bytes().unwrap(), b"bool_true");
            assert_eq!(mixed.get_bool(false).unwrap().unwrap().as_bytes().unwrap(), b"bool_false");
            assert_eq!(mixed.get_uint(1u64 << 31).unwrap().unwrap().as_bytes().unwrap(), b"u31");
            assert_eq!(mixed.get_uint(u64::MAX).unwrap().unwrap().as_bytes().unwrap(), b"umax");
            assert_eq!(mixed.get_bytes(b"").unwrap().unwrap().as_u64().unwrap(), 100);
            assert_eq!(mixed.get_bytes(b"a").unwrap().unwrap().as_u64().unwrap(), 101);
            assert_eq!(mixed.get_bytes(b"ab").unwrap().unwrap().as_u64().unwrap(), 102);
            assert_eq!(mixed.get_bytes(b"abc").unwrap().unwrap().as_u64().unwrap(), 103);
            assert_eq!(mixed.get_bytes(b"long_string_key_alpha").unwrap().unwrap().as_u64().unwrap(), 104);
            assert_eq!(mixed.get_bytes(b"long_string_key_beta").unwrap().unwrap().as_u64().unwrap(), 105);
            assert_eq!(mixed.get_int(-(1i64 << 30)).unwrap().unwrap().as_u64().unwrap(), 106);
            assert_eq!(mixed.get_uint(42).unwrap().unwrap().as_u64().unwrap(), 107);
            assert_eq!(mixed.get_bytes(b"last").unwrap().unwrap().as_u64().unwrap(), 108);
            assert!(mixed.get_bytes(b"missing_key").unwrap().is_none());
            assert!(mixed.get_int(-999999).unwrap().is_none());

            assert_eq!(
                root.eval_path(&[PathStep::KeyBytes(b"set"), PathStep::HasBytes(b"elem_17")])
                    .unwrap()
                    .is_some(),
                true
            );
            assert_eq!(
                root.eval_path(&[PathStep::KeyBytes(b"set"), PathStep::HasBytes(b"elem_99")])
                    .unwrap()
                    .is_some(),
                false
            );
            assert_eq!(
                root.eval_path(&[PathStep::KeyBytes(b"tagged"), PathStep::Tag(241)])
                    .unwrap()
                    .unwrap()
                    .as_u64()
                    .unwrap(),
                24100
            );
            assert!(root.eval_path(&[PathStep::KeyBytes(b"tagged"), PathStep::Tag(MAX_TAG)]).unwrap().is_none());
            assert_eq!(
                root.eval_path(&[PathStep::KeyBytes(b"tiny"), PathStep::KeyBytes(b"y")])
                    .unwrap()
                    .unwrap()
                    .as_u64()
                    .unwrap(),
                8
            );

            // `to_wire` ignores the trailer cleanly and preserves exact value semantics!
            let mut enc = Encoder::to_vec();
            view.to_wire(&mut enc).unwrap();
            let round = flat::from_wire_value(&enc.finish_vec()).unwrap();
            let f_round = Flat::from_bytes(&round).unwrap();
            assert!(!f_round.has_index());
            assert_eq!(
                f_round
                    .root()
                    .eval_path(&[PathStep::KeyBytes(b"mixed"), PathStep::KeyUint(u64::MAX)])
                    .unwrap()
                    .unwrap()
                    .as_bytes()
                    .unwrap(),
                b"umax"
            );
        }

        // Verify stripping an appended index recovers `ro_data` byte-for-byte.
        let orig_len = Flat::from_bytes(&appended).unwrap().data_bytes().len();
        appended.truncate(orig_len);
        assert_eq!(appended, ro_data);
    }
}

#[test]
fn no_std_slice_build_and_noop_and_dag_and_u32_promotion() {
    // 1. K == 0 returns 0 bytes even with an empty output slice.
    let small = build_string_map(4);
    assert_eq!(
        flat::build_index_into_slice(&small, &mut [], IndexOptions::default()).unwrap(),
        0
    );
    assert!(flat::build_index(&small, IndexOptions::default()).unwrap().is_empty());
    let mut small_clone = small.clone();
    assert!(!flat::append_index(&mut small_clone, IndexOptions::default()).unwrap().has_index());
    assert_eq!(small_clone, small);

    // 2. Fixed-buffer #![no_std] append_index_in_slice (no Vec involved!).
    let mut buf = [0u8; 4096];
    let mut staged = [StagedSlot::Inline(0); 128];
    let mut b = Builder::new(SliceStorage::new(&mut buf), flat::SliceStaged::new(&mut staged));
    b.begin_set().unwrap();
    for i in 0..25u64 {
        b.u64(i * 11).unwrap();
    }
    b.end().unwrap();
    let used_len = b.finish_storage().unwrap().into_written().len();
    assert!(flat::append_index_in_slice(&mut buf, used_len, IndexOptions { min_entries: 16, ..Default::default() }).is_ok());
    let total_len = flat::append_index_in_slice(&mut buf, used_len, IndexOptions::default()).unwrap();
    assert!(total_len > used_len);
    let f = Flat::from_bytes_validated(&buf[..total_len]).unwrap();
    assert!(f.has_index());
    assert_eq!(f.index_count(), 1);
    assert!(f.root().contains_uint(11 * 17).unwrap());
    assert!(!f.root().contains_uint(123).unwrap());

    // Exact BufFull when tail slice is 1 word too small.
    let idx_needed = total_len - used_len;
    assert_eq!(
        flat::build_index_into_slice(&buf[..used_len], &mut vec![0u8; idx_needed - 4], IndexOptions::default()),
        Err(Error::BufFull)
    );

    // 3. Verify auto-promotion to HASH_IDX_U32 above MAX_DIR_COUNT = 4095 under CompactHash.
    let large = build_string_map(4100);
    let idx = flat::build_index(&large, IndexOptions { mode: IndexMode::CompactHash, min_entries: 16, ..Default::default() }).unwrap();
    let fl = Flat::from_bytes_with_index_validated(&large, &idx).unwrap();
    assert_eq!(fl.index_count(), 1);
    assert_eq!(
        fl.root().get_bytes(b"key_04099_payload_tag").unwrap().unwrap().as_u64().unwrap(),
        4099 * 3 + 7
    );
    assert!(fl.root().get_bytes(b"key_04100_payload_tag").unwrap().is_none());
}

#[test]
fn rejects_duplicates_tampered_buckets_orphans_and_raw_sort_on_indexed() {
    // 1. Duplicate key in unsorted MAP or SET rejected by build_index.
    let mut b = Builder::new_vec();
    b.begin_map().unwrap();
    for i in 0..17u64 {
        b.bytes(if i == 12 { b"dup_key".as_slice() } else if i == 3 { b"dup_key".as_slice() } else { Box::leak(format!("k{i}").into_boxed_str()).as_bytes() }).unwrap();
        b.u64(i).unwrap();
    }
    b.end().unwrap();
    let dup_map = b.finish_vec().unwrap();
    assert_eq!(
        flat::build_index(&dup_map, IndexOptions::default()),
        Err(Error::DuplicateKey)
    );

    // 2. Valid indexed buffer: check error/tamper cases.
    let mut data = build_string_map(20);
    let idx = flat::build_index(&data, IndexOptions::default()).unwrap();

    // `sort_in_place` rejects an already-indexed buffer (caller must strip or use `sort_and_index`).
    let mut appended = data.clone();
    appended.extend_from_slice(&idx);
    assert_eq!(flat::sort_in_place(&mut appended).unwrap_err(), Error::Invalid);

    // `sort_and_index` works seamlessly on both unindexed and already-indexed buffers!
    let mut already = appended.clone();
    let f_re = flat::sort_and_index(&mut already, IndexOptions::default()).unwrap();
    assert!(f_re.has_index() && f_re.is_sorted());

    // Mismatched data buffer rejected by from_bytes_with_index.
    let diff_data = build_string_map(21);
    assert!(Flat::from_bytes_with_index(&diff_data, &idx).is_err());

    // Tamper: zero first non-zero bucket -> key hidden -> validate_all MUST reject!
    let mut hidden_idx = idx.clone();
    for off in (0..idx.len() - 7 * 4).step_by(2) {
        let v = u16::from_le_bytes([hidden_idx[off], hidden_idx[off + 1]]);
        if v != 0 {
            hidden_idx[off] = 0;
            hidden_idx[off + 1] = 0;
            break;
        }
    }
    assert!(Flat::from_bytes_with_index_validated(&data, &hidden_idx).is_err());

    // Tamper: OOB bucket idx (> count).
    let mut oob_idx = idx.clone();
    for off in (0..idx.len() - 7 * 4).step_by(2) {
        let v = u16::from_le_bytes([oob_idx[off], oob_idx[off + 1]]);
        if v != 0 {
            let bad = (v & 0xF000) | 999;
            oob_idx[off..off + 2].copy_from_slice(&bad.to_le_bytes());
            break;
        }
    }
    assert!(Flat::from_bytes_with_index_validated(&data, &oob_idx).is_err());

    // Tamper: forged reserved bits on trailer footer or index entry.
    let mut bad_footer = appended.clone();
    let len = bad_footer.len();
    bad_footer[len - 4] |= 1; // sets bit 0 in ROOT_INDEXED_RESERVED_MASK
    assert_eq!(Flat::from_bytes(&bad_footer).unwrap_err(), Error::Invalid);

    // Tamper: ROOT_FLAG_INDEXED on 2-word root footer without trailer.
    let tiny_bad = [0x0000_002Au32, flat::ROOT_SLOT_AT_PREV | ROOT_FLAG_INDEXED];
    let tiny_bytes: Vec<u8> = tiny_bad.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(Flat::from_bytes(&tiny_bytes).unwrap_err(), Error::Invalid);

    // Tamper: orphan IndexEntry (`dir_word` does not match any container).
    let mut orphan_idx = idx.clone();
    let eword = idx.len() - 7 * 4;
    orphan_idx[eword..eword + 4].copy_from_slice(&999u32.to_le_bytes());
    assert!(Flat::from_bytes_with_index_validated(&data, &orphan_idx).is_err());

    // Verify `ROOT_FLAG_SORTED` flag mismatch between data & index is rejected.
    flat::sort_in_place(&mut data).unwrap();
    assert!((Flat::from_bytes(&data).unwrap().root_footer() & ROOT_FLAG_SORTED) != 0);
    assert!(Flat::from_bytes_with_index(&data, &idx).is_err());
    let _ = diff_data.len();
}

#[test]
fn bench_hash_index_vs_binary_and_linear() {
    for &n in &[16usize, 64, 256, 1024] {
        let data = build_string_map(n);
        let mut sorted_buf = data.clone();
        flat::sort_in_place(&mut sorted_buf).unwrap();

        let idx_u16 = flat::build_index(
            &data,
            IndexOptions {
                mode: IndexMode::CompactHash,
                min_entries: 16,
                ..Default::default()
            },
        )
        .unwrap();
        let idx_u32 = flat::build_index(
            &data,
            IndexOptions {
                mode: IndexMode::Hash32,
                min_entries: 16,
                ..Default::default()
            },
        )
        .unwrap();

        let keys: Vec<Vec<u8>> = (0..n)
            .map(|i| format!("key_{i:05}_payload_tag").into_bytes())
            .collect();
        let misses: Vec<Vec<u8>> = (0..n)
            .map(|i| format!("miss_{i:05}_payload_tag").into_bytes())
            .collect();

        let f_lin = Flat::from_bytes(&data).unwrap();
        let f_bin = Flat::from_bytes(&sorted_buf).unwrap();
        let f_h16 = Flat::from_bytes_with_index(&data, &idx_u16).unwrap();
        let f_h32 = Flat::from_bytes_with_index(&data, &idx_u32).unwrap();

        // Sanity check all 4 agree on hits & misses.
        for i in [0, n / 2, n - 1] {
            let expected = (i as u64) * 3 + 7;
            assert_eq!(f_lin.root().get_bytes(&keys[i]).unwrap().unwrap().as_u64().unwrap(), expected);
            assert_eq!(f_bin.root().get_bytes(&keys[i]).unwrap().unwrap().as_u64().unwrap(), expected);
            assert_eq!(f_h16.root().get_bytes(&keys[i]).unwrap().unwrap().as_u64().unwrap(), expected);
            assert_eq!(f_h32.root().get_bytes(&keys[i]).unwrap().unwrap().as_u64().unwrap(), expected);
            assert!(f_h16.root().get_bytes(&misses[i]).unwrap().is_none());
            assert!(f_h32.root().get_bytes(&misses[i]).unwrap().is_none());
        }

        let rounds = (40_000usize / n).max(8);
        let total_ops = rounds * n;

        let measure = |f: Flat<'_>, qs: &[Vec<u8>]| -> f64 {
            let t0 = Instant::now();
            let root = f.root();
            let mut acc = 0usize;
            for _ in 0..rounds {
                for k in qs {
                    if root.get_bytes(black_box(k)).unwrap().is_some() {
                        acc += 1;
                    }
                }
            }
            black_box(acc);
            t0.elapsed().as_nanos() as f64 / total_ops as f64
        };

        let lin_hit = measure(f_lin, &keys);
        let bin_hit = measure(f_bin, &keys);
        let h16_hit = measure(f_h16, &keys);
        let h32_hit = measure(f_h32, &keys);

        let bin_miss = measure(f_bin, &misses);
        let h16_miss = measure(f_h16, &misses);
        let h32_miss = measure(f_h32, &misses);

        let t_b16 = Instant::now();
        for _ in 0..100 {
            let _ = black_box(flat::build_index(&data, IndexOptions { mode: IndexMode::CompactHash, min_entries: 16, ..Default::default() }).unwrap());
        }
        let build_u16_us = t_b16.elapsed().as_secs_f64() * 1e4;

        let t_sort = Instant::now();
        for _ in 0..100 {
            let mut copy = data.clone();
            let _ = black_box(flat::sort_in_place(&mut copy).unwrap());
        }
        let sort_us = t_sort.elapsed().as_secs_f64() * 1e4;

        println!(
            "N={n:4}: data={} B | idx_u16={} B ({:.1} B/entry) | idx_u32={} B | \
             HIT ns/op: lin={lin_hit:.1}, bin={bin_hit:.1}, u16={h16_hit:.1}, u32={h32_hit:.1} | \
             MISS ns/op: bin={bin_miss:.1}, u16={h16_miss:.1}, u32={h32_miss:.1} | \
             build_u16={build_u16_us:.1} us, sort={sort_us:.1} us",
            data.len(),
            idx_u16.len(),
            idx_u16.len() as f64 / n as f64,
            idx_u32.len(),
        );
    }
    let set_data = build_string_set(64);
    let set_idx = flat::build_index(&set_data, IndexOptions::default()).unwrap();
    let f_set = Flat::from_bytes_with_index_validated(&set_data, &set_idx).unwrap();
    assert!(f_set.root().contains_bytes(b"member_0063").unwrap());
}

#[test]
fn malformed_bucket_zero_idx_rejected_without_underflow() {
    let data = build_string_map(16);
    let mut idx = flat::build_index(&data, IndexOptions::default()).unwrap();
    // Corrupt every bucket of table 0 (32 u16 buckets -> 16 words at word 0..16) to 0x1000
    // (fingerprint 1, 1-based dir_idx = 0). Must return Err(Error::Invalid) in debug without panic.
    for w in 0..16 {
        let o = w * 4;
        idx[o..o + 4].copy_from_slice(&0x1000_1000u32.to_le_bytes());
    }
    assert!(Flat::from_bytes_with_index_validated(&data, &idx).is_err());
    let unvalidated = Flat::from_bytes_with_index(&data, &idx).unwrap();
    assert_eq!(
        unvalidated.root().get_bytes(b"key_00000_payload_tag").unwrap_err(),
        Error::Invalid
    );
}

#[test]
fn aliased_dir_word_with_differing_counts_rejected() {
    let mut words: Vec<u32> = Vec::with_capacity(35);
    for i in 0..16u32 {
        words.push(i);
        words.push(i + 100);
    }
    // Two MAP slots pointing to dir_word=0 (base_word=32, rel=32) with counts 16 and 10.
    words.push(0xC800_0000 | (32 << 12) | 16);
    words.push(0xC800_0000 | (32 << 12) | 10);
    words.push(0xC000_0002); // root LIST footer, count=2
    let mut forged_bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert!(Flat::from_bytes_validated(&forged_bytes).is_ok());

    // build_index itself rejects aliasing slots with different counts.
    assert!(matches!(
        flat::build_index(
            &forged_bytes,
            IndexOptions {
                min_entries: 16,
                ..Default::default()
            }
        ),
        Err(Error::Invalid | Error::Bounds)
    ));

    // Also verify attaching a valid index built for (16, 16) onto (16, 10) fails validate_all().
    let slot16 = (0xC800_0000u32 | (32 << 12) | 16).to_le_bytes();
    let mut uniform = forged_bytes.clone();
    uniform[33 * 4..34 * 4].copy_from_slice(&slot16);
    let idx = flat::build_index(
        &uniform,
        IndexOptions {
            min_entries: 16,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(Flat::from_bytes_with_index(&forged_bytes, &idx).unwrap().validate_all().is_err());
    // Sanity: uniform validates cleanly.
    assert!(Flat::from_bytes_with_index_validated(&uniform, &idx).is_ok());
    let _ = &mut forged_bytes;
}
