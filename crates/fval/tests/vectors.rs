//! Canonical valid and rejection test vectors matching `wire-framed.md §4`.

use fval::compat;
use fval::flat::{
    self, Builder, Flat, Kind, SLOT_EMPTY_BYTES, SLOT_NONE, SliceExtTable, StagedSlot, ext_sub,
    from_wire_root, from_wire_value,
};
use fval::schema::{
    EnumVal, FieldDef, FieldFlags, FieldMeta, FieldType, Schema, SchemaView, TypeDef, TypeKind,
};
use fval::wire::{Decoder, Encoder, SizeCounter, Token};
use fval::{Error, PathStep};

fn assert_wire_flat_roundtrip(wire_hex: &[u8]) -> Vec<u8> {
    // 1. Validate Part 1 wire bytes strictly.
    let mut dec = Decoder::new(wire_hex);
    dec.validate_value().expect("valid Part 1 vector");
    assert!(dec.is_finished(), "trailing bytes in vector");

    // 2. Convert Part 1 -> Part 2 and validate Part 2 strictly.
    let flat_bytes = from_wire_value(wire_hex).expect("Part 1 -> Part 2");
    let flat = Flat::from_bytes(&flat_bytes).expect("Flat::from_bytes");
    flat.validate_all().expect("Flat::validate_all");

    // 3. Convert Part 2 -> Part 1 and verify bit-for-bit equality (canonical bijection).
    let mut enc = Encoder::to_vec();
    flat.to_wire(&mut enc).expect("Part 2 -> Part 1");
    let rt = enc.finish_vec();
    assert_eq!(rt, wire_hex, "Part 1 -> Part 2 -> Part 1 mismatch");

    // 4. SizeCounter agrees with actual encoded length.
    let mut counter = Encoder::new(SizeCounter::new());
    flat.to_wire(&mut counter).unwrap();
    assert_eq!(counter.len(), wire_hex.len());

    flat_bytes
}

#[test]
fn valid_canonical_primitive_vectors() {
    // NONE, "", "\x00", "\x01", "a", "bb", "sys"
    let b = assert_wire_flat_roundtrip(&[0xF0]);
    let f = Flat::from_bytes(&b).unwrap();
    assert_eq!(f.root().slot().unwrap(), SLOT_NONE);
    assert!(f.root().is_none());

    let b = assert_wire_flat_roundtrip(&[0x80]);
    let f = Flat::from_bytes(&b).unwrap();
    assert_eq!(f.root().slot().unwrap(), SLOT_EMPTY_BYTES);
    assert_eq!(f.root().as_bytes().unwrap(), b"");

    let b = assert_wire_flat_roundtrip(&[0x81, 0x00]);
    let f = Flat::from_bytes(&b).unwrap();
    assert_eq!(f.root().slot().unwrap(), 0xD100_0000);
    assert_eq!(f.root().as_bytes().unwrap(), &[0x00]);

    let b = assert_wire_flat_roundtrip(&[0x81, 0x01]);
    let f = Flat::from_bytes(&b).unwrap();
    assert_eq!(f.root().slot().unwrap(), 0xD100_0001);
    assert_eq!(f.root().as_bytes().unwrap(), &[0x01]);

    for (hex, expected) in [
        (&[0x81, 0x61][..], &b"a"[..]),
        (&[0x82, 0x62, 0x62][..], &b"bb"[..]),
        (&[0x83, 0x73, 0x79, 0x73][..], &b"sys"[..]),
    ] {
        let b = assert_wire_flat_roundtrip(hex);
        assert_eq!(b.len(), 8, "0..3 byte scalar root fits in inline slot + 4 B SLOT_AT_PREV footer");
        let f = Flat::from_bytes(&b).unwrap();
        assert_eq!(f.root().as_bytes().unwrap(), expected);
    }

    // Unsigned boundaries: 0, 59, 60, 255, 256, 65535, 65536, 2^31-1, 2^31, u32::MAX, 2^32, u64::MAX
    let uint_cases: &[(u64, &[u8], bool)] = &[
        (0, &[0x00], true),
        (1, &[0x01], true),
        (127, &[0x7F], true),
        (128, &[0xE0, 0x80], true),
        (255, &[0xE0, 0xFF], true),
        (256, &[0xE1, 0x00, 0x01], true),
        (65535, &[0xE1, 0xFF, 0xFF], true),
        (65536, &[0xE2, 0x00, 0x00, 0x01, 0x00], true),
        ((1 << 31) - 1, &[0xE2, 0xFF, 0xFF, 0xFF, 0x7F], true),
        (1 << 31, &[0xE2, 0x00, 0x00, 0x00, 0x80], false),
        (u32::MAX as u64, &[0xE2, 0xFF, 0xFF, 0xFF, 0xFF], false),
        (
            1 << 32,
            &[0xE3, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
            false,
        ),
        (
            u64::MAX,
            &[0xE3, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            false,
        ),
    ];
    for &(val, hex, inline) in uint_cases {
        let mut enc = Encoder::to_vec();
        enc.u64(val).unwrap();
        assert_eq!(enc.finish_vec(), hex);

        let b = assert_wire_flat_roundtrip(hex);
        let f = Flat::from_bytes(&b).unwrap();
        assert_eq!(f.root().kind().unwrap(), Kind::Uint);
        assert_eq!(f.root().as_u64().unwrap(), val);
        assert_eq!(b.len() == 8, inline, "inline check for {val}");
    }

    // 0xFFFF_FFFF as BYTES vs UINT vs -1 are completely distinct
    let bytes_ff = assert_wire_flat_roundtrip(&[0x84, 0xFF, 0xFF, 0xFF, 0xFF]);
    let f_bytes = Flat::from_bytes(&bytes_ff).unwrap();
    assert_eq!(f_bytes.root().kind().unwrap(), Kind::Bytes);
    assert_eq!(f_bytes.root().as_bytes().unwrap(), &[0xFF; 4]);
    assert_eq!(f_bytes.root().as_u64(), Err(Error::TypeMismatch));

    // Negative boundaries: -1, -16, -17, -68, -256, -257, -2^29, -2^29-1, i32::MIN, i64::MIN
    let neg_cases: &[(i64, &[u8], bool)] = &[
        (-1, &[0xD0], true),
        (-16, &[0xDF], true),
        (-17, &[0xE4, 0x10], true),
        (-68, &[0xE4, 0x43], true),
        (-256, &[0xE4, 0xFF], true),
        (-257, &[0xE5, 0x00, 0x01], true),
        (-(1 << 29), &[0xE6, 0xFF, 0xFF, 0xFF, 0x1F], true),
        (-(1 << 29) - 1, &[0xE6, 0x00, 0x00, 0x00, 0x20], false),
        (i32::MIN as i64, &[0xE6, 0xFF, 0xFF, 0xFF, 0x7F], false),
        (
            i64::MIN,
            &[0xE7, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
            false,
        ),
    ];
    for &(val, hex, inline) in neg_cases {
        let mut enc = Encoder::to_vec();
        enc.i64(val).unwrap();
        assert_eq!(enc.finish_vec(), hex);

        let b = assert_wire_flat_roundtrip(hex);
        let f = Flat::from_bytes(&b).unwrap();
        assert_eq!(f.root().kind().unwrap(), Kind::Neg);
        assert_eq!(f.root().as_i64().unwrap(), val);
        assert_eq!(b.len() == 8, inline, "inline check for {val}");
        if val == -68 {
            assert_eq!(f.root().slot().unwrap(), 0xFFFF_FFBC);
        }
    }

    // Floats: 0.0f, 1.0f, -1.5 (f64)
    let b = assert_wire_flat_roundtrip(&[0xF7, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(
        Flat::from_bytes(&b).unwrap().root().as_f32().unwrap(),
        0.0f32
    );

    let b = assert_wire_flat_roundtrip(&[0xF7, 0x00, 0x00, 0x80, 0x3F]);
    assert_eq!(
        Flat::from_bytes(&b).unwrap().root().as_f32().unwrap(),
        1.0f32
    );

    let b = assert_wire_flat_roundtrip(&[0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0xBF]);
    assert_eq!(
        Flat::from_bytes(&b).unwrap().root().as_f64().unwrap(),
        -1.5f64
    );
}

#[test]
fn valid_container_vec_eom_and_chunked_vectors() {
    // Empty LIST
    let b = assert_wire_flat_roundtrip(&[0xF1, 0xFF]);
    assert_eq!(b.len(), 4);
    assert_eq!(Flat::from_bytes(&b).unwrap().root().len().unwrap(), 0);

    // Implicit root LIST (dense tuple [42, NONE, "hi"])
    let root_wire = [0x2A, 0xF0, 0x82, 0x68, 0x69];
    let mut dec = Decoder::new(&root_wire);
    dec.validate_root().unwrap();
    let flat_bytes = from_wire_root(&root_wire).unwrap();
    let f = Flat::from_bytes(&flat_bytes).unwrap();
    f.validate_all().unwrap();
    assert_eq!(f.root().tag(1).unwrap().unwrap().as_u64().unwrap(), 42);
    assert!(f.root().tag(2).unwrap().is_none());
    assert_eq!(f.root().tag(3).unwrap().unwrap().as_bytes().unwrap(), b"hi");
    let mut enc = Encoder::to_vec();
    f.to_wire_root(&mut enc).unwrap();
    assert_eq!(enc.finish_vec(), root_wire);

    // TAGGED { 1: 42, 5: -68 }
    let b = assert_wire_flat_roundtrip(&[0xF4, 0x01, 0x2A, 0x05, 0xE4, 0x43, 0xFF]);
    let f = Flat::from_bytes(&b).unwrap();
    assert_eq!(f.root().tag(1).unwrap().unwrap().as_u64().unwrap(), 42);
    assert!(f.root().tag(3).unwrap().is_none());
    assert_eq!(f.root().tag(5).unwrap().unwrap().as_i64().unwrap(), -68);

    // MAP { -1: 0, 1: "a", "x": 2 } — already in canonical sorted order
    let b =
        assert_wire_flat_roundtrip(&[0xF3, 0xD0, 0x00, 0x01, 0x81, 0x61, 0x81, 0x78, 0x02, 0xFF]);
    let f = Flat::from_bytes(&b).unwrap();
    assert_eq!(f.root().get_int(-1).unwrap().unwrap().as_u64().unwrap(), 0);
    assert_eq!(
        f.root().get_uint(1).unwrap().unwrap().as_bytes().unwrap(),
        b"a"
    );
    assert_eq!(
        f.root().get_bytes(b"x").unwrap().unwrap().as_u64().unwrap(),
        2
    );
    // Numeric vs bytes distinction in MAP: uint 1 and "\x01" do NOT collide!
    let mut enc = Encoder::to_vec();
    enc.map(|e| {
        e.bytes(&[0x01])?;
        e.u64(20)?;
        e.u64(257)?;
        e.u64(30)?;
        e.u64(2)?;
        e.u64(40)?;
        e.u64(1)?;
        e.u64(10)
    })
    .unwrap();
    let mut mb = from_wire_value(&enc.finish_vec()).unwrap();
    // Default fast build is unsorted; lookups still succeed via linear scan.
    let uf = Flat::from_bytes(&mb).unwrap();
    uf.validate_all().unwrap();
    assert!(!uf.is_sorted());
    assert_eq!(uf.root().get_uint(1).unwrap().unwrap().as_u64().unwrap(), 10);
    assert_eq!(uf.root().get_bytes(&[0x01]).unwrap().unwrap().as_u64().unwrap(), 20);
    // Message-level in-place sort canonicalizes the buffer and enables O(log N) search.
    let mf = flat::sort_in_place(&mut mb).unwrap();
    assert!(mf.is_sorted());
    mf.validate_canonical().unwrap();
    // Exact numeric order: 1 < 2 < 257 < "\x01"
    assert_eq!(mf.root().pair_at(0).unwrap().0.as_u64().unwrap(), 1);
    assert_eq!(mf.root().pair_at(1).unwrap().0.as_u64().unwrap(), 2);
    assert_eq!(mf.root().pair_at(2).unwrap().0.as_u64().unwrap(), 257);
    assert_eq!(mf.root().pair_at(3).unwrap().0.as_bytes().unwrap(), &[0x01]);
    assert_eq!(
        mf.root().get_uint(1).unwrap().unwrap().as_u64().unwrap(),
        10
    );
    assert_eq!(
        mf.root()
            .get_bytes(&[0x01])
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap(),
        20
    );

    // VEC i32[3] = [1, 2, 3]
    let vec_wire = [0xF5, 0x04, 0x03, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
    let vb = assert_wire_flat_roundtrip(&vec_wire);
    let vf = Flat::from_bytes(&vb).unwrap();
    assert_eq!(vf.root().vec_at(1).unwrap(), &[2, 0, 0, 0]);

    // Nested EOM closes all open containers at message root (rejected as standalone value)
    let eom_wire = [0xF4, 0x01, 0xF1, 0x02, 0x03, 0xFE];
    assert_eq!(
        Decoder::new(&eom_wire).validate_value(),
        Err(Error::Invalid)
    );
    assert_eq!(from_wire_value(&eom_wire), Err(Error::Invalid));
    assert!(Decoder::new(&eom_wire).validate_root().is_ok());
    let eb = from_wire_root(&eom_wire).unwrap();
    let ef = Flat::from_bytes(&eb).unwrap();
    ef.validate_all().unwrap();
    let mut enc = Encoder::to_vec();
    ef.to_wire_root(&mut enc).unwrap();
    assert_eq!(enc.finish_vec(), [0xF4, 0x01, 0xF1, 0x02, 0x03, 0xFF, 0xFF]);

    // Streaming chunked bytes -> canonical definite INLINE_B3("hi!") and SLICE(8)
    let chunked = [0xEB, 0x82, b'h', b'i', 0x81, b'!', 0xFF];
    let cb = from_wire_value(&chunked).unwrap();
    let cf = Flat::from_bytes(&cb).unwrap();
    assert_eq!(cf.root().as_bytes().unwrap(), b"hi!");
    let mut enc = Encoder::to_vec();
    cf.to_wire(&mut enc).unwrap();
    assert_eq!(enc.finish_vec(), [0x83, b'h', b'i', b'!']);

    let chunked8 = [
        0xEB, 0x83, b'a', b'b', b'c', 0x85, b'd', b'e', b'f', b'g', b'h', 0xFF,
    ];
    let cb8 = from_wire_value(&chunked8).unwrap();
    let cf8 = Flat::from_bytes(&cb8).unwrap();
    cf8.validate_all().unwrap();
    assert_eq!(cf8.root().as_bytes().unwrap(), b"abcdefgh");
}

#[test]
fn mandatory_rejection_vectors() {
    let bad_wire: &[(&str, &[u8])] = &[
        // Non-minimal uint
        ("u8_127", &[0xE0, 0x7F]),
        ("u16_255", &[0xE1, 0xFF, 0x00]),
        ("u32_65535", &[0xE2, 0xFF, 0xFF, 0x00, 0x00]),
        (
            "u64_u32max",
            &[0xE3, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00],
        ),
        // Non-minimal negint
        ("neg_u8_16", &[0xE4, 0x0F]),
        ("neg_u16_256", &[0xE5, 0xFF, 0x00]),
        // Non-minimal bytes len
        ("bytes_u8_79", &[0xE8, 0x4F]),
        ("bytes_u16_255", &[0xE9, 0xFF, 0x00]),
        // Negative int overflow (arg >= 2^63)
        (
            "neg_overflow",
            &[0xE7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        ),
        // Bad chunked bytes
        ("nested_chunk", &[0xEB, 0xEB, 0x81, 0x61, 0xFF, 0xFF]),
        ("chunk_non_bytes", &[0xEB, 0x01, 0xFF]),
        ("chunk_unterm", &[0xEB, 0x81, 0x61]),
        // Invalid TAGGED keys / odd (unsorted TAGGED is valid by default; canonical rejects it)
        ("tagged_zero", &[0xF4, 0x00, 0x01, 0xFF]),
        (
            "tagged_2p29",
            &[0xF4, 0xE2, 0x00, 0x00, 0x00, 0x20, 0x01, 0xFF],
        ),
        ("tagged_bytes_key", &[0xF4, 0x81, 0x61, 0x01, 0xFF]),
        ("tagged_odd", &[0xF4, 0x01, 0xFF]),
        // Invalid MAP / SET keys (type / parity / embedded EOM)
        (
            "map_float_key",
            &[0xF3, 0xF7, 0x00, 0x00, 0x80, 0x3F, 0x01, 0xFF],
        ),
        ("map_none_key", &[0xF3, 0xF0, 0x01, 0xFF]),
        ("map_list_key", &[0xF3, 0xF1, 0xFF, 0x01, 0xFF]),
        ("map_odd", &[0xF3, 0x01, 0xFF]),
        ("map_eom_odd", &[0xF3, 0x01, 0xFE]),
        ("embedded_eom", &[0xF1, 0x07, 0xFE]),
        // Invalid VEC / removed PAD
        ("vec_stride0", &[0xF5, 0x00, 0x03]),
        (
            "vec_overflow",
            &[
                0xF5, 0xE2, 0x00, 0x00, 0x01, 0x00, 0xE2, 0x00, 0x00, 0x01, 0x00,
            ],
        ),
        ("vec_trunc", &[0xF5, 0x04, 0x02, 0x01, 0x02, 0x03]),
        ("removed_pad", &[0xFD, 0x01]),
        ("removed_pad_vec", &[0xFD, 0xF5, 0x04, 0x01, 1, 2, 3, 4]),
        // Stray / reserved / truncated
        ("stray_break", &[0xFF]),
        ("reserved_ec", &[0xEC]),
        ("removed_extref", &[0xF6]),
        ("trunc_u16", &[0xE1, 0x01]),
        ("trunc_f32", &[0xF7, 0x00, 0x00]),
        ("unterm_tagged", &[0xF4, 0x01, 0x02]),
    ];

    for &(name, raw) in bad_wire {
        let mut d = Decoder::new(raw);
        assert!(
            d.validate_value().is_err(),
            "wire::Decoder::validate_value must reject {name}"
        );
        assert!(
            from_wire_value(raw).is_err(),
            "flat::from_wire_value must reject {name}"
        );
    }

    // Unsorted/duplicate TAGGED, MAP, SET are accepted by default fast paths,
    // and rejected by canonical validation / canonical build / sort_in_place.
    assert!(Decoder::new(&[0xF4, 0x02, 0x01, 0x01, 0x02, 0xFF]).validate_value().is_ok());
    assert!(Decoder::new(&[0xF4, 0x02, 0x01, 0x01, 0x02, 0xFF]).validate_canonical().is_err());
    assert!(Decoder::new(&[0xF4, 0x02, 0x01, 0x02, 0x02, 0xFF]).validate_canonical().is_err());
    assert_eq!(
        flat::from_wire_canonical(&[0xF4, 0x02, 0x01, 0x02, 0x02, 0xFF]),
        Err(Error::DuplicateKey)
    );
    assert_eq!(
        flat::from_wire_canonical(&[0xF3, 0x01, 0x02, 0x01, 0x03, 0xFF]),
        Err(Error::DuplicateKey)
    );
    assert_eq!(
        flat::from_wire_canonical(&[0xF2, 0x81, 0x61, 0x81, 0x61, 0xFF]),
        Err(Error::DuplicateKey)
    );

    // Malformed Part 2 root footers rejected immediately by Flat::from_bytes()
    let bad_root_footers: &[(&str, &[u32])] = &[
        ("raw_uint_footer", &[0x0000_002A]),
        ("reserved_container_flag", &[0xC100_0000]),
        ("slot_at_prev_no_slot", &[flat::ROOT_SLOT_AT_PREV]),
        ("slot_at_prev_reserved", &[0x0000_002A, flat::ROOT_SLOT_AT_PREV | 1]),
    ];
    for &(name, words) in bad_root_footers {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(
            Flat::from_bytes(&bytes).is_err(),
            "Flat::from_bytes must reject {name}"
        );
    }

    // Malformed Part 2 buffers rejected by Flat::validate_all() (structural)
    let malformed_flat: &[(&str, &[u32])] = &[
        ("root_cnt_underflow", &[0xC000_0001]),
        ("child_rel_underflow", &[0xC000_5001, 0xC000_0001]),
        ("slice_len_lt4", &[0x1122_3344, 0x8001_0003, flat::ROOT_SLOT_AT_PREV]),
        ("uint_slice_badlen", &[0x8000_0000, 0xD900_C001, flat::ROOT_SLOT_AT_PREV]), // len=3
        ("float_slice_badlen", &[0x0000_0000, 0xDA00_C001, flat::ROOT_SLOT_AT_PREV]), // len=3
        ("tagged_zero_key", &[0, 42, 0xCC00_0001]),
        ("bad_none_payload", &[0xDB00_0001, flat::ROOT_SLOT_AT_PREV]),
        ("falsely_marked_sorted_tagged", &[5, 1, 2, 2, 0xCC00_0002 | flat::ROOT_FLAG_SORTED]),
        ("falsely_marked_sorted_map_dup", &[2, 1, 2, 2, 0xC800_0002 | flat::ROOT_FLAG_SORTED]),
    ];
    for &(name, words) in malformed_flat {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let f = Flat::from_bytes(&bytes).unwrap();
        assert!(
            f.validate_all().is_err(),
            "Flat::validate_all must reject {name}"
        );
    }

    // Unsorted / duplicate Part 2 buffers (bit 23 = 0) pass structural validate_all() but fail validate_canonical()
    let non_canonical_flat: &[(&str, &[u32])] = &[
        ("tagged_non_asc", &[5, 1, 2, 2, 0xCC00_0002]),
        ("map_unsorted", &[5, 1, 2, 2, 0xC800_0002]),
        ("map_dup", &[2, 1, 2, 2, 0xC800_0002]),
    ];
    for &(name, words) in non_canonical_flat {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let f = Flat::from_bytes(&bytes).unwrap();
        assert!(!f.is_sorted());
        assert!(f.validate_all().is_ok(), "Flat::validate_all should allow {name}");
        assert!(
            f.validate_canonical().is_err(),
            "Flat::validate_canonical must reject {name}"
        );
    }
}

#[test]
fn worked_example_72b_path_and_relocation() {
    // §2.4: TAGGED { 1: 42, 2: ["a", "bb", 99], 5: {"host": "esp32c6", "port": 5227} }
    let mut b = Builder::new_vec();
    b.begin_tagged().unwrap();
    b.u64(1).unwrap();
    b.u64(42).unwrap();
    b.u64(2).unwrap();
    b.begin_list().unwrap();
    b.bytes(b"a").unwrap();
    b.bytes(b"bb").unwrap();
    b.u64(99).unwrap();
    b.end().unwrap();
    b.u64(5).unwrap();
    b.begin_map().unwrap();
    b.bytes(b"port").unwrap(); // intentionally unsorted on input
    b.u64(5227).unwrap();
    b.bytes(b"host").unwrap();
    b.bytes(b"esp32c6").unwrap();
    b.end().unwrap();
    b.end().unwrap();
    let buf = b.finish_vec().unwrap();

    assert_eq!(buf.len(), 72, "exact 72 B layout from §2.4");
    let flat = Flat::from_bytes(&buf).unwrap();
    flat.validate_all().unwrap();

    // PathStep navigation
    let host = flat
        .root()
        .eval_path(&[PathStep::Tag(5), PathStep::KeyBytes(b"host")])
        .unwrap()
        .unwrap();
    assert_eq!(host.as_bytes().unwrap(), b"esp32c6");

    let last = flat
        .root()
        .eval_path(&[PathStep::Tag(2), PathStep::Index(-1)])
        .unwrap()
        .unwrap();
    assert_eq!(last.as_u64().unwrap(), 99);

    // Subtree relocation: copy words 3..11 (32 B = {"host":"esp32c6","port":5227}) to offset 400 (word 100)
    let mut relocated = vec![0u8; 400];
    relocated.extend_from_slice(&buf[12..44]); // words 3..11 (8 words = 32 B)
    // Append a 4-byte container root footer (MAP, cnt=2 — dir immediately precedes footer)
    let footer = 0xC000_0000u32 | (flat::ckind::MAP << 26) | 2;
    relocated.extend_from_slice(&footer.to_le_bytes());

    let rf = Flat::from_bytes(&relocated).unwrap();
    rf.validate_all().unwrap();
    assert_eq!(
        rf.root()
            .get_bytes(b"host")
            .unwrap()
            .unwrap()
            .as_bytes()
            .unwrap(),
        b"esp32c6"
    );
    assert_eq!(
        rf.root()
            .get_bytes(b"port")
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap(),
        5227
    );
}

#[test]
fn eight_byte_alignment_and_vec_pad_and_ext_ref() {
    // 8-byte primitives must land on even word indices (8-byte offset)
    let mut b = Builder::new_vec();
    b.begin_list().unwrap();
    b.bytes(b"1234").unwrap(); // 1 word -> word 0; next word is odd (word 1)
    b.u64(1u64 << 40).unwrap(); // 8 B -> pads word 1, writes at words 2..4!
    b.bytes(b"5678").unwrap(); // word 4; next word is odd (word 5)
    b.f64(3.25).unwrap(); // 8 B -> pads word 5, writes at words 6..8!
    b.end().unwrap();
    let buf = b.finish_vec().unwrap();
    let f = Flat::from_bytes(&buf).unwrap();
    f.validate_all().unwrap();
    let s1 = f.root().at(1).unwrap();
    let rel1 = (s1.slot().unwrap() & 0x3FFF) as usize;
    assert_eq!(
        (s1.base_word() - rel1) & 1,
        0,
        "u64 payload must be 8-byte aligned"
    );
    let s3 = f.root().at(3).unwrap();
    let rel3 = (s3.slot().unwrap() & 0x3FFF) as usize;
    assert_eq!(
        (s3.base_word() - rel3) & 1,
        0,
        "f64 payload must be 8-byte aligned"
    );
    assert_eq!(s1.as_u64().unwrap(), 1u64 << 40);
    assert_eq!(s3.as_f64().unwrap(), 3.25);

    // VEC round-trip (no PAD opcode on Part 1 wire; alignment belongs in Part 2 fval4)
    let mut enc = Encoder::to_vec();
    enc.u64(1).unwrap();
    let raw = [1u32, 2, 3]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect::<Vec<_>>();
    enc.vec(4, 3, &raw).unwrap();
    let wire = enc.finish_vec();
    let mut dec = Decoder::new(&wire);
    assert_eq!(dec.u64().unwrap(), 1);
    assert_eq!(dec.vec().unwrap(), (4, 3, raw.as_slice()));

    // EXT_REF referencing a live flat C struct in a registered segment
    #[repr(C)]
    struct Sensor {
        rssi: i32,
        channel: u32,
    }
    let sensor = Sensor {
        rssi: -68,
        channel: 6,
    };
    let mut seg = Vec::new();
    seg.extend_from_slice(&[0u8; 16]); // offset 16 inside heap/arena segment
    seg.extend_from_slice(&sensor.rssi.to_le_bytes());
    seg.extend_from_slice(&sensor.channel.to_le_bytes());

    let mut b = Builder::new_vec();
    b.ext_ref(0, 16, 8, ext_sub::C_STRUCT).unwrap();
    let ebuf = b.finish_vec().unwrap();
    let ef = Flat::from_bytes(&ebuf).unwrap();
    ef.validate_all().unwrap();
    let segs = [seg.as_slice()];
    let tbl = SliceExtTable::new(&segs);
    let raw_struct = ef.root().resolve_ext(&tbl).unwrap();
    assert_eq!(
        i32::from_le_bytes(raw_struct[0..4].try_into().unwrap()),
        -68
    );
    assert_eq!(u32::from_le_bytes(raw_struct[4..8].try_into().unwrap()), 6);
}

#[test]
fn wide_large_slice_and_large_list() {
    // > 65532 B slice triggers WIDE automatically
    let big = vec![0xABu8; 70_000];
    let mut b = Builder::new_vec();
    b.bytes(&big).unwrap();
    let buf = b.finish_vec().unwrap();
    let f = Flat::from_bytes(&buf).unwrap();
    f.validate_all().unwrap();
    assert_eq!(f.root().as_bytes().unwrap(), big.as_slice());

    // > 4095 elements triggers WIDE container automatically
    let mut b = Builder::new_vec();
    b.begin_list().unwrap();
    for i in 0..5000u64 {
        b.u64(i).unwrap();
    }
    b.end().unwrap();
    let buf = b.finish_vec().unwrap();
    let f = Flat::from_bytes(&buf).unwrap();
    f.validate_all().unwrap();
    assert_eq!(f.root().len().unwrap(), 5000);
    assert_eq!(f.root().at(4999).unwrap().as_u64().unwrap(), 4999);

    let mut enc = Encoder::to_vec();
    f.to_wire(&mut enc).unwrap();
    let rt = from_wire_value(&enc.finish_vec()).unwrap();
    assert_eq!(
        Flat::from_bytes(&rt)
            .unwrap()
            .root()
            .at(1234)
            .unwrap()
            .as_u64()
            .unwrap(),
        1234
    );
}

#[test]
fn schema_self_encoding_and_zero_copy_view() {
    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![
            TypeDef {
                name: "WifiStatus".into(),
                kind: TypeKind::Tuple,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "rssi".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags(FieldFlags::REQUIRED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 2,
                        name: "samples".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags(FieldFlags::PACKED),
                        target: None,
                        defval: None,
                        meta: Some(FieldMeta {
                            json_name: Some("rssiSamples".into()),
                            cbor_tag: None,
                            oneof_idx: None,
                        }),
                    },
                    FieldDef {
                        tag: 3,
                        name: "labels".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags::NONE.with_map_key(FieldType::String),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                ],
                values: vec![],
                oneofs: vec![],
            },
            TypeDef {
                name: "State".into(),
                kind: TypeKind::Enum,
                fields: vec![],
                values: vec![
                    EnumVal {
                        number: 0,
                        name: "IDLE".into(),
                    },
                    EnumVal {
                        number: 1,
                        name: "ACTIVE".into(),
                    },
                ],
                oneofs: vec![],
            },
        ],
    };

    let mut enc = Encoder::to_vec();
    schema.encode_wire(&mut enc).unwrap();
    let wire = enc.finish_vec();
    let flat_bytes = from_wire_value(&wire).unwrap();
    let flat = Flat::from_bytes(&flat_bytes).unwrap();
    flat.validate_all().unwrap();

    // Owned round-trip
    let decoded = Schema::decode_flat(flat.root()).unwrap();
    assert_eq!(decoded, schema);

    // Zero-copy no_std SchemaView
    let view = SchemaView::from_bytes_validated(&flat_bytes).unwrap();
    assert_eq!(view.version().unwrap(), Some(1));
    assert_eq!(view.root_type().unwrap(), Some(0));
    let (found_idx, td) = view.type_by_name(b"WifiStatus").unwrap().unwrap();
    assert_eq!(found_idx, 0);
    assert_eq!(td.name_str().unwrap(), "WifiStatus");
    assert_eq!(td.kind().unwrap(), TypeKind::Tuple);
    assert_eq!(td.oneof_count().unwrap(), 0);
    let f2 = td.field_by_name_or_json(b"rssiSamples").unwrap().unwrap();
    assert_eq!(f2.tag().unwrap(), 2);
    assert_eq!(f2.name_str().unwrap(), "samples");
    assert!(f2.flags().unwrap().has(FieldFlags::PACKED));
    let meta = f2.meta().unwrap().unwrap();
    assert_eq!(meta.json_name_str().unwrap(), Some("rssiSamples"));
    let f3 = td.field_by_tag(3).unwrap().unwrap();
    assert_eq!(
        f3.flags().unwrap().map_key_ftype().unwrap(),
        Some(FieldType::String)
    );
    let enum_td = view.type_by_name(b"State").unwrap().unwrap().1;
    assert_eq!(enum_td.enum_value_count().unwrap(), 2);
    let ev = enum_td.enum_value_by_number(1).unwrap().unwrap();
    assert_eq!(ev.name_str().unwrap(), "ACTIVE");
    assert_eq!(
        enum_td
            .enum_value_by_name(b"IDLE")
            .unwrap()
            .unwrap()
            .number()
            .unwrap(),
        0
    );

    // Zero-alloc from_wire_into + oneof accessor check
    let mut flat_out = [0u8; 512];
    let mut staged = [StagedSlot::Inline(0); 64];
    let slice_flat = fval::flat::from_wire_into(&wire, &mut flat_out, &mut staged).unwrap();
    let view2 = SchemaView::from_bytes_validated(slice_flat).unwrap();
    assert_eq!(view2.type_count().unwrap(), 2);

    let oneof_schema = Schema {
        root_type: Some(0),
        version: None,
        types: vec![TypeDef {
            name: "OneofMsg".into(),
            kind: TypeKind::Tagged,
            fields: vec![],
            values: vec![],
            oneofs: vec!["choice".into()],
        }],
    };
    let oneof_flat = oneof_schema.encode_flat().unwrap();
    let oneof_view = SchemaView::from_bytes_validated(&oneof_flat).unwrap();
    let oneof_td = oneof_view.type_at(0).unwrap();
    assert_eq!(oneof_td.oneof_count().unwrap(), 1);
    assert_eq!(oneof_td.oneof_at(0).unwrap(), b"choice");
}

#[test]
fn zero_alloc_slice_builder_and_compat_layer() {
    // Fixed-slice compat::Writer + compat::get_* on TAGGED
    let mut buf = [0u8; 64];
    let mut w = compat::Writer::new(&mut buf);
    w.begin_tagged()
        .uint(1)
        .int(-68)
        .uint(2)
        .bool(true)
        .uint(5)
        .text("esp32c6")
        .end();
    let wire = w.finish().unwrap();

    assert_eq!(compat::get_int(wire, 1).unwrap(), Some(-68));
    assert_eq!(compat::get_bool(wire, 2).unwrap(), Some(true));
    assert_eq!(compat::get_uint(wire, 3).unwrap(), None);
    assert_eq!(compat::get_text(wire, 5).unwrap(), Some(&b"esp32c6"[..]));

    // Fixed-slice Part 2 Builder (zero alloc!)
    let mut out = [0u8; 128];
    let mut staged = [StagedSlot::Inline(0); 16];
    let mut b = Builder::from_slices(&mut out, &mut staged);
    let mut dec = Decoder::new(wire);
    b.push_from_wire(&mut dec).unwrap();
    let flat_slice = b.finish_slice().unwrap();
    let flat = Flat::from_bytes(flat_slice).unwrap();
    flat.validate_all().unwrap();
    assert_eq!(flat.root().tag(1).unwrap().unwrap().as_i64().unwrap(), -68);
    assert_eq!(
        flat.root().tag(5).unwrap().unwrap().as_bytes().unwrap(),
        b"esp32c6"
    );

    // Early exit / streaming NeedMore check
    assert_eq!(
        Decoder::new(&[0xE2, 0x01, 0x02]).next(),
        Err(Error::NeedMore)
    );
    assert_eq!(Decoder::new(&[0x85, 1, 2]).next(), Err(Error::NeedMore));
    assert_eq!(
        Decoder::new(&[0xF4, 0x01, 0x2A, 0x05, 0x01]).validate_value(),
        Err(Error::NeedMore)
    );
}

#[test]
fn tagged_writer_unsorted_default_and_sorted_canonical() {
    // Default tagged() allows unsorted tags (1..=MAX_TAG); tagged_sorted() enforces ascending order.
    let mut enc = Encoder::to_vec();
    assert!(enc
        .tagged(|t| {
            t.field_u64(10, 1)?;
            t.field_i64(5, -68)?;
            t.field_bytes(1, b"ok")
        })
        .is_ok());
    let unsorted_wire = enc.finish_vec();
    let mut dec = Decoder::new(&unsorted_wire);
    assert_eq!(dec.next().unwrap(), Token::BeginTagged);
    assert!(dec.find_tag(5).unwrap());
    assert_eq!(dec.i64().unwrap(), -68);

    let mut enc = Encoder::to_vec();
    let err = enc.tagged_sorted(|t| {
        t.field_u64(2, 10)?;
        t.field_u64(2, 20)
    });
    assert_eq!(err, Err(Error::TagOrder));

    let mut enc = Encoder::to_vec();
    assert_eq!(enc.tagged(|t| t.field_u64(0, 1)), Err(Error::TagOrder));

    // validate_canonical rejects unsorted and duplicate keys in TAGGED, MAP, and SET.
    assert_eq!(
        Decoder::new(&[0xF4, 0x01, 0x0A, 0x01, 0x0B, 0xFF]).validate_canonical(),
        Err(Error::TagOrder)
    );
    assert_eq!(
        Decoder::new(&[0xF3, 0x02, 0x00, 0x01, 0x00, 0xFF]).validate_canonical(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Decoder::new(&[0xF3, 0x81, b'a', 0x01, 0x81, b'a', 0x02, 0xFF]).validate_canonical(),
        Err(Error::DuplicateKey)
    );
    assert_eq!(
        Decoder::new(&[0xF3, 0x81, b'b', 0x01, 0x81, b'a', 0x02, 0xFF]).validate_canonical(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Decoder::new(&[0xF2, 0x02, 0x01, 0xFF]).validate_canonical(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Decoder::new(&[0xF2, 0x01, 0x01, 0xFF]).validate_canonical(),
        Err(Error::DuplicateKey)
    );
    // Chunked bytes key rejected in canonical MAP/SET.
    assert_eq!(
        Decoder::new(&[0xF3, 0xEB, 0x81, b'a', 0xFF, 0x01, 0xFF]).validate_canonical(),
        Err(Error::Invalid)
    );
    // Canonical mixed-type MAP (-1 < 1 < "a" < false < true) and SET pass validate_canonical.
    assert!(
        Decoder::new(&[0xF3, 0xD0, 0x00, 0x01, 0x01, 0x81, b'a', 0x02, 0xF9, 0x03, 0xFA, 0x04, 0xFF])
            .validate_canonical()
            .is_ok()
    );
    assert!(
        Decoder::new(&[0xF2, 0xD0, 0x00, 0x81, b'x', 0xFA, 0xFF])
            .validate_canonical()
            .is_ok()
    );

    // Message-level sort_in_place on an unsorted fval4 buffer with > 8 entries, slices, and nested maps.
    let mut b = Builder::new_vec();
    b.begin_tagged().unwrap();
    for tag in (1u32..=12).rev() {
        b.u64(tag as u64).unwrap();
        if tag == 7 {
            b.begin_map().unwrap();
            b.bytes(b"zebra_long_key").unwrap();
            b.bytes(b"value_longer_than_three_bytes").unwrap();
            b.bytes(b"alpha_long_key").unwrap();
            b.u64(1u64 << 40).unwrap();
            b.end().unwrap();
        } else {
            b.bytes(format!("payload-{tag:02}").as_bytes()).unwrap();
        }
    }
    b.end().unwrap();
    let mut flat_buf = b.finish_vec().unwrap();

    // Before sorting: linear scan finds every tag and nested map key accurately.
    let unsorted = Flat::from_bytes(&flat_buf).unwrap();
    assert!(!unsorted.is_sorted());
    unsorted.validate_all().unwrap();
    assert!(unsorted.validate_canonical().is_err());
    assert_eq!(unsorted.root().tag(1).unwrap().unwrap().as_bytes().unwrap(), b"payload-01");
    assert_eq!(unsorted.root().tag(12).unwrap().unwrap().as_bytes().unwrap(), b"payload-12");
    assert_eq!(
        unsorted.root().tag(7).unwrap().unwrap().get_bytes(b"alpha_long_key").unwrap().unwrap().as_u64().unwrap(),
        1u64 << 40
    );

    // Sort entire message in place -> sets ROOT_FLAG_SORTED in final 4 bytes, enables O(log N) binary search.
    {
        let sorted = flat::sort_in_place(&mut flat_buf).unwrap();
        assert!(sorted.is_sorted());
        assert_ne!(sorted.root_footer() & flat::ROOT_FLAG_SORTED, 0);
        sorted.validate_canonical().unwrap();
    }
    // Re-opening from raw bytes automatically detects ROOT_FLAG_SORTED without out-of-band state.
    let sorted = Flat::from_bytes(&flat_buf).unwrap();
    assert!(sorted.is_sorted());
    sorted.validate_all().unwrap();
    for tag in 1u32..=12 {
        if tag == 7 {
            let m = sorted.root().tag(7).unwrap().unwrap();
            assert_eq!(m.pair_at(0).unwrap().0.as_bytes().unwrap(), b"alpha_long_key");
            assert_eq!(m.get_bytes(b"alpha_long_key").unwrap().unwrap().as_u64().unwrap(), 1u64 << 40);
            assert_eq!(m.get_bytes(b"zebra_long_key").unwrap().unwrap().as_bytes().unwrap(), b"value_longer_than_three_bytes");
        } else {
            assert_eq!(
                sorted.root().tag(tag).unwrap().unwrap().as_bytes().unwrap(),
                format!("payload-{tag:02}").as_bytes()
            );
        }
    }
    let mut canon_wire = Encoder::to_vec();
    sorted.to_wire(&mut canon_wire).unwrap();
    let canon_bytes = canon_wire.finish_vec();
    Decoder::new(&canon_bytes).validate_canonical().unwrap();
}

#[test]
fn regression_confirmed_bugs() {
    // Bug 1: Nested EOM must NOT be consumed by skip(), so find_tag(5) stops instead of reading body 05 2A
    let smuggled = [0xF4, 0x01, 0xF1, 0x07, 0xFE, 0x05, 0x2A];
    let mut d = Decoder::new(&smuggled);
    d.begin_tagged().unwrap();
    assert_eq!(d.find_tag(5), Ok(false));
    assert_eq!(d.peek_byte(), Some(0xFE));

    // Bug 2: encoded_value and validate_value reject subtrees containing EOM
    let mut enc = Encoder::to_vec();
    assert_eq!(enc.encoded_value(&[0xF1, 0x07, 0xFE]), Err(Error::Invalid));
    assert_eq!(
        Decoder::new(&[0xF1, 0x07, 0xFE]).validate_value(),
        Err(Error::Invalid)
    );

    // Bug 3: from_wire_root & validate_root reject trailing body bytes after nested EOM
    assert_eq!(from_wire_root(&smuggled), Err(Error::Invalid));
    assert_eq!(Decoder::new(&smuggled).validate_root(), Err(Error::Invalid));

    // Bug 4: SET / MAP with 400+ distinct keys must validate O(N) / O(N log N) without hitting ItemLimit
    let mut enc = Encoder::to_vec();
    enc.set(|e| {
        for i in 0..500u64 {
            e.u64(i)?;
        }
        Ok(())
    })
    .unwrap();
    let set500 = enc.finish_vec();
    Decoder::new(&set500).validate_value().unwrap();
    let fb = from_wire_value(&set500).unwrap();
    let fl = Flat::from_bytes(&fb).unwrap();
    fl.validate_all().unwrap();
    assert_eq!(fl.root().len().unwrap(), 500);
    assert!(fl.root().contains_uint(499).unwrap());

    // Bug 5: VEC with count > u16::MAX (70,000 elements) converts 1:1 to LIST_PACKED and back
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i & 0xFF) as u8).collect();
    let mut enc = Encoder::to_vec();
    enc.vec(1, 70_000, &payload).unwrap();
    let vec_wire = enc.finish_vec();
    let vec_flat_bytes = assert_wire_flat_roundtrip(&vec_wire);
    let vec_flat = Flat::from_bytes(&vec_flat_bytes).unwrap();
    let (stride, count, raw) = vec_flat.root().as_vec().unwrap();
    assert_eq!((stride, count), (1, 70_000));
    assert_eq!(raw.len(), 70_000);
    assert_eq!(raw[69_999], (69_999u32 & 0xFF) as u8);

    // Bug 6: EXT_REF returns Unsupported on to_wire(), materializes RAW_BYTES on to_wire_with_ext()
    let seg = b"hello external";
    let mut b = Builder::new_vec();
    b.ext_ref(0, 6, 8, ext_sub::RAW_BYTES).unwrap();
    let ebuf = b.finish_vec().unwrap();
    let ef = Flat::from_bytes(&ebuf).unwrap();
    ef.validate_all().unwrap();
    let mut enc = Encoder::to_vec();
    assert_eq!(ef.to_wire(&mut enc), Err(Error::Unsupported));
    let segs = [seg.as_slice()];
    let tbl = SliceExtTable::new(&segs);
    let mut enc2 = Encoder::to_vec();
    ef.root().to_wire_with_ext(&mut enc2, &tbl).unwrap();
    assert_eq!(
        Decoder::new(&enc2.finish_vec()).bytes().unwrap(),
        b"external"
    );

    // Bug 7: Iterative validation & to_wire handle depth 63 without recursion and reject depth 65
    let mut deep_ok = vec![0xF1; 63];
    deep_ok.push(0x2A);
    deep_ok.extend(core::iter::repeat_n(0xFF, 63));
    assert_wire_flat_roundtrip(&deep_ok);

    let mut too_deep = vec![0xF1; 65];
    too_deep.push(0x2A);
    too_deep.extend(core::iter::repeat_n(0xFF, 65));
    assert_eq!(
        Decoder::new(&too_deep).validate_value(),
        Err(Error::DepthLimit)
    );
    assert_eq!(from_wire_value(&too_deep), Err(Error::DepthLimit));
}

#[test]
fn review2_dag_to_wire_budget_alignment_sorted_flag_and_packed_path() {
    // 1. Crafted ~1 KiB DAG buffer (4 levels x 64 shared children = 16.7M virtual nodes)
    // must hit ItemLimit in both validate_all() and to_wire() / to_wire_root() immediately.
    let mut words: Vec<u32> = Vec::new();
    // Level 0: 64 inline uints at words 0..64
    let mut prev_dir = 0usize;
    for i in 0..64u32 {
        words.push(i);
    }
    // Levels 1..=3: each is 64 DIR(LIST) slots all pointing back to prev_dir (relative to cur_dir)
    for _level in 1..=3 {
        let cur_dir = words.len();
        let rel = (cur_dir - prev_dir) as u32;
        for _j in 0..64usize {
            words.push(0xC000_0000 | (rel << 12) | 64);
        }
        prev_dir = cur_dir;
    }
    // Root container footer: LIST, count=64, dir immediately precedes footer (prev_dir)
    words.push(0xC000_0000 | 64);
    let dag_bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(dag_bytes.len(), (64 * 4 + 1) * 4); // 1,028 B

    let dag_flat = Flat::from_bytes(&dag_bytes).unwrap();
    assert_eq!(dag_flat.validate_all(), Err(Error::ItemLimit));

    let mut wire_out = Encoder::to_vec();
    assert_eq!(dag_flat.to_wire(&mut wire_out), Err(Error::ItemLimit));
    assert!(wire_out.finish_vec().len() < 128 * 1024);

    let mut root_out = Encoder::to_vec();
    assert_eq!(dag_flat.to_wire_root(&mut root_out), Err(Error::ItemLimit));

    // 2. SliceStorage::new_aligned enforces 8-byte base alignment for C/GPU consumers.
    #[repr(align(8))]
    struct Aligned([u8; 128]);
    let mut aligned = Aligned([0u8; 128]);
    assert_eq!(
        fval::flat::SliceStorage::new_aligned(&mut aligned.0[1..]).err(),
        Some(Error::Invalid)
    );
    assert_eq!(
        fval::flat::SliceStorage::new_aligned(&mut aligned.0[4..]).err(),
        Some(Error::Invalid)
    );
    let st = fval::flat::SliceStorage::new_aligned(&mut aligned.0).unwrap();
    let mut staged = [fval::flat::StagedSlot::Inline(0); 16];
    let mut b = Builder::new(st, fval::flat::SliceStaged::new(&mut staged));
    b.begin_list().unwrap();
    b.u64(1).unwrap();
    b.u64(u64::MAX).unwrap();
    b.end().unwrap();
    let built = b.finish_storage().unwrap().into_written();
    assert_eq!((built.as_ptr() as usize) & 7, 0);
    let f = Flat::from_bytes_validated(built).unwrap();
    assert_eq!(f.root().at(1).unwrap().as_u64().unwrap(), u64::MAX);

    // 3. Forged ROOT_FLAG_SORTED on an unsorted >8-entry TAGGED is rejected by from_bytes_validated.
    let mut b = Builder::new_vec();
    b.begin_tagged().unwrap();
    for tag in [10u64, 8, 6, 4, 2, 9, 7, 5, 3, 1] {
        b.u64(tag).unwrap();
        b.u64(tag * 10).unwrap();
    }
    b.end().unwrap();
    let mut forged = b.finish_vec().unwrap();
    let n = forged.len();
    let mut footer = u32::from_le_bytes([forged[n - 4], forged[n - 3], forged[n - 2], forged[n - 1]]);
    footer |= fval::flat::ROOT_FLAG_SORTED;
    forged[n - 4..n].copy_from_slice(&footer.to_le_bytes());
    assert_eq!(Flat::from_bytes_validated(&forged).err(), Some(Error::TagOrder));

    // 4. eval_path PathStep::Index rejects VEC consistently (both in-bounds and out-of-bounds);
    // callers navigate to VEC and use vec_at().
    let mut b = Builder::new_vec();
    b.begin_tagged().unwrap();
    b.u64(1).unwrap();
    b.vec(4, 3, &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]).unwrap();
    b.end().unwrap();
    let pbuf = b.finish_vec().unwrap();
    let pf = Flat::from_bytes_validated(&pbuf).unwrap();
    assert_eq!(
        pf.root().eval_path(&[PathStep::Tag(1), PathStep::Index(0)]).err(),
        Some(Error::TypeMismatch)
    );
    assert_eq!(
        pf.root().eval_path(&[PathStep::Tag(1), PathStep::Index(99)]).err(),
        Some(Error::TypeMismatch)
    );
    let vec_val = pf.root().eval_path(&[PathStep::Tag(1)]).unwrap().unwrap();
    assert_eq!(vec_val.vec_at(1).unwrap(), &[2, 0, 0, 0]);
}

#[test]
fn conformance_profiles_normal_vs_distinguished_nan_and_duplicates() {
    use fval::flat::{self, IndexOptions};
    use fval::wire_index::{self, WireIndexOptions};

    // 1. Non-canonical NaN payloads: accepted under Normal profile, rejected under Distinguished.
    let noncanon_f32 = [0xF7, 0x01, 0x00, 0xC0, 0x7F]; // F32 0x7FC0_0001
    let noncanon_f64 = [0xF8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x7F]; // F64 0x7FF8_0000_0000_0001
    let canon_f32 = [0xF7, 0x00, 0x00, 0xC0, 0x7F]; // F32 0x7FC0_0000
    let canon_f64 = [0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x7F]; // F64 0x7FF8_0000_0000_0000

    Decoder::new(&noncanon_f32).validate_value().unwrap();
    Decoder::new(&noncanon_f64).validate_value().unwrap();
    assert_eq!(Decoder::new(&noncanon_f32).validate_canonical(), Err(Error::Invalid));
    assert_eq!(Decoder::new(&noncanon_f64).validate_canonical(), Err(Error::Invalid));
    Decoder::new(&canon_f32).validate_canonical().unwrap();
    Decoder::new(&canon_f64).validate_canonical().unwrap();

    // Craft Part 2 buffers containing non-canonical NaN payloads and verify Part 2 Distinguished rejects them too.
    let flat_noncanon_f32: Vec<u8> = [0x7FC0_0001u32, 0xDA00_0000 | (4 << 14) | 1, 0xDF00_0000]
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let f32_flat = Flat::from_bytes(&flat_noncanon_f32).unwrap();
    f32_flat.validate_all().unwrap();
    assert_eq!(f32_flat.validate_canonical(), Err(Error::Invalid));

    let flat_noncanon_f64: Vec<u8> = [0x0000_0001u32, 0x7FF8_0000u32, 0xDA00_0000 | (8 << 14) | 2, 0xDF00_0000]
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let f64_flat = Flat::from_bytes(&flat_noncanon_f64).unwrap();
    f64_flat.validate_all().unwrap();
    assert_eq!(f64_flat.validate_canonical(), Err(Error::Invalid));

    // 2. Duplicate keys in TAGGED / MAP / SET:
    // Normal lookups use last-wins and streaming validation / unsorted Part 2 skip O(N log N)
    // dup checks, while Distinguished validation, sort_in_place, and hash indexing reject them.
    let dup_tagged = [0xF4, 0x01, 0x0A, 0x01, 0x0B, 0xFF];
    let dup_map = [0xF3, 0x81, b'a', 0x01, 0x81, b'a', 0x02, 0xFF];
    let dup_map_int = [0xF3, 0x01, 0x0A, 0x01, 0x14, 0xFF];
    let dup_set = [0xF2, 0x05, 0x05, 0xFF];

    // Normal last-wins verification across Wire Decoder, compat, Flat, and unindexed IndexedWire.
    assert_eq!(compat::get_uint(&dup_tagged, 1).unwrap(), Some(0x0B));
    assert_eq!(compat::get_uint(&dup_map_int, 1).unwrap(), Some(20));
    let mut dec_t = Decoder::new(&dup_tagged);
    dec_t.begin_tagged().unwrap();
    assert!(dec_t.find_tag(1).unwrap());
    assert_eq!(dec_t.u64().unwrap(), 0x0B);
    let flat_t = from_wire_value(&dup_tagged).unwrap();
    assert_eq!(
        Flat::from_bytes(&flat_t).unwrap().root().tag(1).unwrap().unwrap().as_u64().unwrap(),
        0x0B
    );
    let flat_m = from_wire_value(&dup_map).unwrap();
    assert_eq!(
        Flat::from_bytes(&flat_m).unwrap().root().get_bytes(b"a").unwrap().unwrap().as_u64().unwrap(),
        2
    );
    assert_eq!(
        wire_index::IndexedWire::unindexed(&dup_tagged).unwrap().root().unwrap().tag(1).unwrap().unwrap().as_u64().unwrap(),
        0x0B
    );
    assert_eq!(
        wire_index::IndexedWire::unindexed(&dup_map).unwrap().root().unwrap().get_bytes(b"a").unwrap().unwrap().as_u64().unwrap(),
        2
    );

    for (name, wire, expect_err) in [
        ("tagged", dup_tagged.as_slice(), Error::TagOrder),
        ("map", dup_map.as_slice(), Error::DuplicateKey),
        ("set", dup_set.as_slice(), Error::DuplicateKey),
    ] {
        Decoder::new(wire).validate_value().unwrap();
        let mut flat_bytes = from_wire_value(wire).unwrap();
        Flat::from_bytes(&flat_bytes).unwrap().validate_all().unwrap();

        assert_eq!(
            Decoder::new(wire).validate_canonical(),
            Err(expect_err),
            "wire Distinguished must reject {name} duplicate"
        );
        assert_eq!(
            Flat::from_bytes(&flat_bytes).unwrap().validate_canonical(),
            Err(expect_err),
            "flat Distinguished must reject {name} duplicate"
        );
        assert_eq!(
            flat::sort_in_place(&mut flat_bytes).err(),
            Some(Error::DuplicateKey),
            "sort_in_place must reject {name} duplicate"
        );
        assert_eq!(
            flat::append_index(
                &mut flat_bytes.clone(),
                IndexOptions {
                    min_entries: 1,
                    index_tagged: true,
                    ..Default::default()
                },
            )
            .err(),
            Some(Error::DuplicateKey),
            "hash index must reject {name} duplicate"
        );
        assert_eq!(
            wire_index::build_index(
                wire,
                WireIndexOptions {
                    min_entries: 1,
                    index_tagged: true,
                    ..Default::default()
                },
            )
            .err(),
            Some(Error::DuplicateKey),
            "wire_index must reject {name} duplicate"
        );
    }
}

#[test]
fn vec_bomb_16k_rejected_without_stack_overflow() {
    let bomb = vec![fval::wire::op::VEC; 16 * 1024];
    assert!(Decoder::new(&bomb).next().is_err());
    assert!(Decoder::new(&bomb).validate_value().is_err());
}

#[test]
fn compat_chunked_map_key_and_invalid_key_regression() {
    // MAP { chunked("\x01"): 5, 1: 42 }
    let wire = [0xF3, 0xEB, 0x81, 0x01, 0xFF, 0x05, 0x01, 0x2A, 0xFF];
    assert_eq!(compat::get_uint(&wire, 1), Ok(Some(42)));
    let flat_bytes = from_wire_value(&wire).unwrap();
    let flat = Flat::from_bytes_validated(&flat_bytes).unwrap();
    assert_eq!(
        flat.root().get_uint(1).unwrap().unwrap().as_u64().unwrap(),
        42
    );
    // MAP with NONE key must fail InvalidKey in compat::get.
    assert_eq!(
        compat::get(&[0xF3, 0xF0, 0x01, 0xFF], 1).err(),
        Some(Error::InvalidKey)
    );
}

#[test]
fn dag_to_wire_and_schema_decode_flat_enforce_byte_budget() {
    // Single 20 KiB UTF-8 byte slice shared 20 times in a Schema TypeDef.oneofs DAG:
    // valid structural Flat (~20 KiB), but expands to ~400 KiB > budget.
    let mut words: Vec<u32> = vec![0x6161_6161; 5000]; // 20,000 bytes of 'a'
    // Word 5000..5003: WIDE(SLICE) descriptor -> target=word 0 (rel=5000), len=20000
    words.push(0); // wide_kind::SLICE
    words.push(5000);
    words.push(20_000);
    // Word 5003..5023: LIST directory of 20 slots all pointing to WIDE at word 5000 (rel=3)
    for _ in 0..20 {
        words.push(0xD600_0003);
    }
    // Word 5023..5025: TypeDef TAGGED { 5: list_slot } (dir_word=5023, base_word=5023, list at 5003 rel=20)
    words.push(5);
    words.push(0xC000_0000 | (20 << 12) | 20);
    // Word 5025: types LIST directory with 1 TypeDef (base_word=5025, tagged at 5023 rel=2)
    words.push(0xCC00_0000 | (2 << 12) | 1);
    // Word 5026..5028: Schema TAGGED { 1: types_list } (base_word=5026, list at 5025 rel=1)
    words.push(1);
    words.push(0xC000_0000 | (1 << 12) | 1);
    // Word 5028: Root TAGGED footer (count=1)
    words.push(0xCC00_0001);

    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let flat = Flat::from_bytes_validated(&bytes).unwrap();

    let mut enc = Encoder::to_vec();
    assert_eq!(flat.to_wire(&mut enc), Err(Error::ItemLimit));
    assert!(Schema::decode_flat(flat.root()).is_err());
}

#[test]
fn sort_in_place_overlapping_dirs_fails_and_leaves_sorted_unset() {
    // map0 at words[0..4] = {2:10, 1:20}; map1 at words[2..6] = {1:20, 0:30}
    // Sorting map0 turns words[0..4] into {1:20, 2:10}; sorting map1 then overwrites words[2..4]
    // with {0:30}, leaving map0 unsorted ({1:20, 0:30}).
    let words: [u32; 9] = [
        2, 10, 1, 20, 0, 30,
        0xC800_0000 | (6 << 12) | 2, // base_word=6, rel=6 -> dir 0, count 2
        0xC800_0000 | (4 << 12) | 2, // base_word=6, rel=4 -> dir 2, count 2
        0xC000_0002,                 // root LIST count 2
    ];
    let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    Flat::from_bytes_validated(&bytes).unwrap();
    assert_eq!(flat::sort_in_place(&mut bytes).err(), Some(Error::Invalid));
    let footer = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    assert_eq!(footer & flat::ROOT_FLAG_SORTED, 0);
}
