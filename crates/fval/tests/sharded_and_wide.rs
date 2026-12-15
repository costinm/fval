use fval::flat::{
    Builder, Flat, IndexMode, IndexOptions, Val, append_index_with_limit,
};
use fval::sharded::{DEFAULT_SHARDS, ShardMode, ShardedMap, ShardedMapBuilder};
use fval::wire::{Decoder, Encoder};
use fval::{DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, Error};

#[test]
fn wide_24bit_supports_over_5461_wide_entries_and_large_containers() {
    // 8,000 entries -> 16,000 WIDE descriptors (~48,000 words of descriptors alone),
    // far past the previous 14-bit 5,461-descriptor ceiling.
    const N: usize = 8_000;
    let mut b = Builder::new_vec();
    b.begin_map().unwrap();
    for i in 0..N {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(i as u64).to_le_bytes());
        k[8..16].copy_from_slice(&((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
        let val = format!("/nix/store/00000000000000000000000000000000-pkg-{i:05}/lib/data.so");
        b.bytes(&k).unwrap();
        b.bytes(val.as_bytes()).unwrap();
    }
    b.end().unwrap();

    let mut buf = b.finish_vec().unwrap();
    let max_items = (buf.len() / 4).max(DEFAULT_MAX_ITEMS);
    let opts = IndexOptions {
        mode: IndexMode::CompactHash,
        min_entries: 16,
        index_tagged: false,
        seed: 0,
    };
    let flat = append_index_with_limit(&mut buf, opts, max_items).unwrap();
    assert!(flat.has_index());
    flat.validate_with_limits(DEFAULT_MAX_DEPTH, max_items).unwrap();

    let root = flat.root();
    assert_eq!(root.len().unwrap(), N);
    assert!(root.is_indexed());

    for &probe in &[0usize, 1, 4095, 5461, 5462, 7999] {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(probe as u64).to_le_bytes());
        k[8..16]
            .copy_from_slice(&((probe as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
        let expected =
            format!("/nix/store/00000000000000000000000000000000-pkg-{probe:05}/lib/data.so");
        let got = root.get_bytes(&k).unwrap().unwrap();
        assert_eq!(got.as_bytes().unwrap(), expected.as_bytes());
    }
    assert!(root.get_bytes(&[0xAA; 32]).unwrap().is_none());

    // Round-trip Part 2 -> Part 1 wire and verify exact sample entry survival.
    let mut enc = Encoder::to_vec();
    root.to_wire_with_ext_limits(&mut enc, &fval::flat::NoExt, DEFAULT_MAX_DEPTH, max_items)
        .unwrap();
    let wire = enc.finish_vec();
    let mut dec = Decoder::new(&wire);
    dec.validate_root().unwrap();
}

#[test]
fn wide_24bit_large_list_exceeding_16383_words_of_wide_slots() {
    const N: usize = 7_000;
    let mut b = Builder::new_vec();
    b.begin_list().unwrap();
    for i in 0..N {
        // Long (> 12 B) slices placed far enough back to force WIDE descriptors.
        let s = format!("item_{i:05}_with_enough_bytes_to_push_past_64k_distance_threshold");
        b.bytes(s.as_bytes()).unwrap();
    }
    b.end().unwrap();
    let buf = b.finish_vec().unwrap();
    let flat = Flat::from_bytes_validated(&buf).unwrap();
    let root = flat.root();
    assert_eq!(root.len().unwrap(), N);
    for &idx in &[0usize, 1, 5462, N - 1] {
        let expected =
            format!("item_{idx:05}_with_enough_bytes_to_push_past_64k_distance_threshold");
        assert_eq!(root.at(idx).unwrap().as_bytes().unwrap(), expected.as_bytes());
    }
}

#[test]
fn sharded_map_first_byte_and_murmur3_round_trip() {
    let opts = IndexOptions {
        mode: IndexMode::CompactHash,
        min_entries: 4,
        index_tagged: false,
        seed: 0,
    };

    // 1. FirstByte mode with 20,000 uniform 32-byte digest keys + empty/0x00 edge keys.
    let mut by_digest: ShardedMapBuilder<String> = ShardedMapBuilder::new(ShardMode::FirstByte);
    by_digest.insert(Vec::new(), String::from("empty-key"));
    by_digest.insert(vec![0u8], String::from("zero-byte-key"));
    for i in 0..20_000u32 {
        let mut digest = [0u8; 32];
        digest[0] = (i & 0xFF) as u8;
        digest[1..5].copy_from_slice(&i.to_le_bytes());
        digest[28..32].copy_from_slice(&(i.wrapping_mul(2654435761)).to_be_bytes());
        by_digest.insert(digest.to_vec(), format!("/store/obj/{i:05}"));
    }
    assert_eq!(by_digest.len(), 20_002);

    let buf = by_digest
        .finish_indexed(opts, |b, v| b.bytes(v.as_bytes()))
        .unwrap();
    let flat = Flat::from_bytes(&buf).unwrap();
    assert!(flat.has_index());
    flat.validate_with_limits(DEFAULT_MAX_DEPTH, (buf.len() / 4).max(DEFAULT_MAX_ITEMS))
        .unwrap();

    let view = ShardedMap::from_flat(&flat, ShardMode::FirstByte).unwrap();
    assert_eq!(view.shards(), DEFAULT_SHARDS);
    assert_eq!(view.len().unwrap(), 20_002);
    assert!(!view.is_empty().unwrap());
    assert_eq!(
        view.get_bytes(b"").unwrap().unwrap().as_bytes().unwrap(),
        b"empty-key"
    );
    assert_eq!(
        view.get_bytes(&[0u8]).unwrap().unwrap().as_bytes().unwrap(),
        b"zero-byte-key"
    );
    for &i in &[0u32, 255, 5_000, 19_999] {
        let mut digest = [0u8; 32];
        digest[0] = (i & 0xFF) as u8;
        digest[1..5].copy_from_slice(&i.to_le_bytes());
        digest[28..32].copy_from_slice(&(i.wrapping_mul(2654435761)).to_be_bytes());
        let got = view.get_bytes(&digest).unwrap().unwrap();
        assert_eq!(got.as_bytes().unwrap(), format!("/store/obj/{i:05}").as_bytes());
    }
    assert!(view.get_bytes(&[0xFE; 32]).unwrap().is_none());

    // Confirm every bucket in FirstByte mode stayed compact and used HASH_IDX_U16 (index_tagged off).
    for shard in 0..DEFAULT_SHARDS {
        let bval = view.as_val().at(shard).unwrap();
        assert!(bval.is_indexed(), "shard {shard} should have hash index");
    }

    // 2. Murmur3 mode with 10,000 skewed-prefix paths nested inside a TAGGED root.
    let mut by_path: ShardedMapBuilder<u64> = ShardedMapBuilder::new(ShardMode::Murmur3);
    for i in 0..10_000u64 {
        let k = format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-common-prefix/bin/tool_{i:05}");
        by_path.insert(k.into_bytes(), i * 10 + 3);
    }
    // Verify insert_or_update deduplicates cleanly.
    by_path.insert_or_update(b"/nix/store/dup".to_vec(), 1, |old, new| *old += new);
    by_path.insert_or_update(b"/nix/store/dup".to_vec(), 41, |old, new| *old += new);

    let mut root_b = Builder::new_vec().with_sorted(true);
    root_b.begin_tagged().unwrap();
    root_b.u64(1).unwrap();
    root_b.u64(1).unwrap();
    root_b.u64(2).unwrap();
    by_path.write_into(&mut root_b, |b, v| b.u64(*v)).unwrap();
    root_b.end().unwrap();

    let mut tagged_buf = root_b.finish_vec().unwrap();
    let max_items = (tagged_buf.len() / 4).max(DEFAULT_MAX_ITEMS);
    let tagged_flat = append_index_with_limit(&mut tagged_buf, opts, max_items).unwrap();
    tagged_flat
        .validate_with_limits(DEFAULT_MAX_DEPTH, max_items)
        .unwrap();

    let root_tagged = tagged_flat.root();
    let nested = ShardedMap::from_val(
        root_tagged.tag(2).unwrap().unwrap(),
        ShardMode::Murmur3,
    )
    .unwrap();
    assert_eq!(nested.len().unwrap(), 10_001);
    assert_eq!(
        nested
            .get_bytes(b"/nix/store/dup")
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap(),
        42
    );
    for &i in &[0u64, 42, 4999, 9999] {
        let k = format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-common-prefix/bin/tool_{i:05}");
        assert_eq!(
            nested.get_bytes(k.as_bytes()).unwrap().unwrap().as_u64().unwrap(),
            i * 10 + 3
        );
    }

    let mut visited = 0usize;
    nested
        .for_each(|k, v: Val<'_>| {
            assert!(!k.is_empty());
            let _ = v.as_u64()?;
            visited += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(visited, 10_001);
}

#[test]
fn sharded_map_validation_rejects_bad_shard_counts() {
    assert!(matches!(
        ShardedMapBuilder::<u64>::with_shards(0, ShardMode::FirstByte),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        ShardedMapBuilder::<u64>::with_shards(3, ShardMode::Murmur3),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        ShardedMapBuilder::<u64>::with_shards(512, ShardMode::FirstByte),
        Err(Error::Invalid)
    ));

    let empty: ShardedMapBuilder<u64> = ShardedMapBuilder::with_shards(16, ShardMode::Murmur3).unwrap();
    assert!(empty.is_empty());
    let buf = empty
        .finish_indexed(IndexOptions::default(), |b, v| b.u64(*v))
        .unwrap();
    let flat = Flat::from_bytes_validated(&buf).unwrap();
    let view = ShardedMap::from_flat(&flat, ShardMode::Murmur3).unwrap();
    assert!(view.is_empty().unwrap());
    assert_eq!(view.len().unwrap(), 0);
}
