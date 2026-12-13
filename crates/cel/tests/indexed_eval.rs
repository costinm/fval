#![cfg(feature = "translate")]

use fval::flat::{self, Flat, IndexMode, IndexOptions};
use fval::wire::{op, Encoder};
use fval::wire_index::{self, IndexedWire, WireIndexOptions};
use micro_cel::host::translate::{Schema, translate};
use micro_cel::{
    Code, Invoke, Limits, MAX_INPUT_BYTES, MAX_MAP_ENTRIES, MAX_VALUE_DEPTH, NoInvoke, eval,
    eval_flat, eval_indexed_wire, eval_policy, eval_policy_flat, eval_policy_indexed_wire,
    validate_flat_data, validate_indexed_wire_data,
};

struct CaptureInvoke {
    last: Option<(i32, i32, Vec<u8>)>,
}

impl Invoke for CaptureInvoke {
    fn invoke<'a>(
        &mut self,
        c: i32,
        m: i32,
        params: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], i32> {
        self.last = Some((c, m, params.to_vec()));
        let mut enc = Encoder::from_slice(out);
        enc.map(|mp| {
            mp.bytes(b"ok")?;
            mp.bool(true)
        })
        .map_err(|_| -8)?;
        Ok(enc.finish_slice())
    }
}

fn enc_wire(f: impl FnOnce(&mut Encoder<Vec<u8>>) -> fval::Result<()>) -> Vec<u8> {
    let mut enc = Encoder::to_vec();
    f(&mut enc).unwrap();
    enc.finish_vec()
}

fn build_rich_vars_wire() -> (Schema, Vec<u8>) {
    let schema = Schema(vec![
        ("big_map".into(), 1),
        ("arr".into(), 2),
        ("nested".into(), 3),
        ("params".into(), 4),
        ("small".into(), 5),
        ("meta".into(), 6),
        ("sub_list".into(), 7),
        ("edge_keys".into(), 8),
    ]);

    let mut enc = Encoder::to_vec();
    // Root TAGGED container (unsorted tags 8, 1..=7 to verify unsorted wire + hash index)
    enc.begin_tagged().unwrap();

    // Tag 8: map with negative key and >u32::MAX key (allowed as keys in CEL)
    enc.u64(8).unwrap();
    enc.map(|m| {
        m.u64(u64::MAX)?;
        m.u64(777)?;
        m.i64(-50)?;
        m.bytes(b"neg50")?;
        m.i64(i64::MIN)?;
        m.bool(true)?;
        m.bool(false)?;
        m.u64(0)?;
        Ok(())
    })
    .unwrap();

    // Tag 1: >16-entry string-keyed MAP to exercise WIRE_HASH_U16 and HASH_IDX_U16/U32
    enc.u64(1).unwrap();
    enc.map(|m| {
        for i in 0..24i64 {
            let k = format!("k_{i:02}");
            m.bytes(k.as_bytes())?;
            m.i64(i * 10 + 1)?;
        }
        Ok(())
    })
    .unwrap();

    // Tag 2: LIST with nested scalars & strings
    enc.u64(2).unwrap();
    enc.list(|l| {
        l.i64(10)?;
        l.i64(20)?;
        l.bytes(b"hi")?;
        l.bool(true)?;
        l.none()?;
        Ok(())
    })
    .unwrap();

    // Tag 3: nested TAGGED -> MAP -> MAP
    enc.u64(3).unwrap();
    enc.begin_tagged().unwrap();
    enc.u64(2).unwrap();
    enc.map(|m| {
        m.bytes(b"items")?;
        m.map(|im| {
            for i in 0..16i64 {
                im.bytes(format!("item_{i}").as_bytes())?;
                im.i64(i + 100)?;
            }
            Ok(())
        })?;
        m.bytes(b"flag")?;
        m.bool(true)?;
        Ok(())
    })
    .unwrap();
    enc.u64(1).unwrap();
    enc.bytes(b"alice").unwrap();
    enc.end().unwrap();

    // Tag 4: params MAP passed to call(...)
    enc.u64(4).unwrap();
    enc.map(|m| {
        m.bytes(b"user")?;
        m.bytes(b"alice")?;
        m.bytes(b"port")?;
        m.i64(443)?;
        Ok(())
    })
    .unwrap();

    // Tag 5: tiny 2-entry map (below min_entries=4 -> linear fallback)
    enc.u64(5).unwrap();
    enc.map(|m| {
        m.bytes(b"x")?;
        m.i64(1)?;
        m.bytes(b"y")?;
        m.i64(2)?;
        Ok(())
    })
    .unwrap();

    // Tag 6: map matching literal equality test (`{"a": 1, "b": [2, 3]}`)
    enc.u64(6).unwrap();
    enc.map(|m| {
        m.bytes(b"b")?;
        m.list(|l| {
            l.i64(2)?;
            l.i64(3)
        })?;
        m.bytes(b"a")?;
        m.i64(1)?;
        Ok(())
    })
    .unwrap();

    // Tag 7: list for literal list equality (`[10, 20, "hi"]`)
    enc.u64(7).unwrap();
    enc.list(|l| {
        l.i64(10)?;
        l.i64(20)?;
        l.bytes(b"hi")
    })
    .unwrap();

    enc.end().unwrap();
    (schema, enc.finish_vec())
}

fn assert_wire_eq_unordered_maps(a: &[u8], b: &[u8], context: &str) {
    if a.first() == Some(&op::MAP) && b.first() == Some(&op::MAP) {
        let mut fa = flat::from_wire_value(a).unwrap();
        let mut fb = flat::from_wire_value(b).unwrap();
        flat::sort_in_place(&mut fa).unwrap();
        flat::sort_in_place(&mut fb).unwrap();
        let mut enc_a = Encoder::to_vec();
        Flat::from_bytes(&fa).unwrap().root().to_wire(&mut enc_a).unwrap();
        let mut enc_b = Encoder::to_vec();
        Flat::from_bytes(&fb).unwrap().root().to_wire(&mut enc_b).unwrap();
        assert_eq!(
            enc_a.finish_vec(),
            enc_b.finish_vec(),
            "canonical sorted wire mismatch: {context}"
        );
    } else {
        assert_eq!(a, b, "wire mismatch: {context}");
    }
}

fn eval_all_modes(expr: &str, schema: &Schema, wire: &[u8]) -> Result<Vec<u8>, Code> {
    let ast = translate(expr, schema).unwrap();
    let lim = Limits {
        max_depth: 32,
        max_nodes: 2048,
    };

    let wire_idx = wire_index::build_index(wire, WireIndexOptions::default()).unwrap();
    let iw_unindexed = IndexedWire::unindexed(wire).unwrap();
    let iw_indexed = IndexedWire::from_bytes(wire, &wire_idx).unwrap();
    assert!(iw_indexed.root().unwrap().is_indexed());

    let flat_unsorted_buf = flat::from_wire_value(wire).unwrap();
    let flat_unsorted = Flat::from_bytes(&flat_unsorted_buf).unwrap();

    let mut flat_sorted_buf = flat_unsorted_buf.clone();
    flat::sort_in_place(&mut flat_sorted_buf).unwrap();
    let flat_sorted = Flat::from_bytes(&flat_sorted_buf).unwrap();

    let mut flat_app_u16_buf = flat_unsorted_buf.clone();
    flat::append_index(
        &mut flat_app_u16_buf,
        IndexOptions {
            mode: IndexMode::CompactHash,
            min_entries: 4,
            index_tagged: true,
            ..Default::default()
        },
    )
    .unwrap();
    let flat_app_u16 = Flat::from_bytes(&flat_app_u16_buf).unwrap();
    assert!(flat_app_u16.has_index());
    assert!(flat_app_u16.root().is_indexed());
    assert!(flat_app_u16.root().tag(1).unwrap().unwrap().is_indexed());

    let mut flat_app_u32_buf = flat_unsorted_buf.clone();
    flat::append_index(
        &mut flat_app_u32_buf,
        IndexOptions {
            mode: IndexMode::Hash32,
            min_entries: 4,
            index_tagged: true,
            ..Default::default()
        },
    )
    .unwrap();
    let flat_app_u32 = Flat::from_bytes(&flat_app_u32_buf).unwrap();

    let flat_det_idx = flat::build_index(&flat_unsorted_buf, IndexOptions::default()).unwrap();
    let flat_detached = Flat::from_bytes_with_index(&flat_unsorted_buf, &flat_det_idx).unwrap();

    let run = |mode: usize| -> Result<(Vec<u8>, Option<(i32, i32, Vec<u8>)>), Code> {
        let mut scratch = [0u8; 8192];
        let mut out = [0u8; 4096];
        let mut inv = CaptureInvoke { last: None };
        let res = match mode {
            0 => eval(&ast, wire, &mut scratch, &mut out, lim, &mut inv)?,
            1 => eval_indexed_wire(&ast, &iw_unindexed, &mut scratch, &mut out, lim, &mut inv)?,
            2 => eval_indexed_wire(&ast, &iw_indexed, &mut scratch, &mut out, lim, &mut inv)?,
            3 => eval_flat(&ast, &flat_unsorted, &mut scratch, &mut out, lim, &mut inv)?,
            4 => eval_flat(&ast, &flat_sorted, &mut scratch, &mut out, lim, &mut inv)?,
            5 => eval_flat(&ast, &flat_app_u16, &mut scratch, &mut out, lim, &mut inv)?,
            6 => eval_flat(&ast, &flat_app_u32, &mut scratch, &mut out, lim, &mut inv)?,
            7 => eval_flat(&ast, &flat_detached, &mut scratch, &mut out, lim, &mut inv)?,
            _ => unreachable!(),
        };
        Ok((res.to_vec(), inv.last))
    };

    let base = run(0);
    for m in 1..=7 {
        let got = run(m);
        match (&base, &got) {
            (Ok((b_bytes, b_inv)), Ok((g_bytes, g_inv))) => {
                assert_eq!(
                    b_inv.as_ref().map(|(c, m, _)| (*c, *m)),
                    g_inv.as_ref().map(|(c, m, _)| (*c, *m)),
                    "invoke target mismatch on mode {m} for `{expr}`"
                );
                if let (Some((_, _, bp)), Some((_, _, gp))) = (b_inv, g_inv) {
                    assert_wire_eq_unordered_maps(bp, gp, &format!("invoke params mode {m} `{expr}`"));
                }
                assert_wire_eq_unordered_maps(b_bytes, g_bytes, &format!("output mode {m} `{expr}`"));
            }
            (Err(be), Err(ge)) => assert_eq!(be, ge, "error mismatch on mode {m} for `{expr}`"),
            _ => panic!("mode 0={:?} vs mode {m}={:?} for `{expr}`", base, got),
        }
    }
    base.map(|(b, _)| b)
}

#[test]
fn differential_equivalence_across_all_indexed_and_unindexed_backends() {
    let (schema, wire) = build_rich_vars_wire();

    // 1. Indexed >16-key MAP lookups
    assert_eq!(
        eval_all_modes("big_map[\"k_00\"]", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(1))
    );
    assert_eq!(
        eval_all_modes("big_map[\"k_23\"]", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(231))
    );
    assert_eq!(
        eval_all_modes("big_map.k_12", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(121))
    );
    assert_eq!(
        eval_all_modes("big_map[\"missing\"]", &schema, &wire),
        Err(Code::NotFound)
    );

    // 2. Nested TAGGED -> MAP -> MAP selection + tiny (<min_entries) linear map fallback
    assert_eq!(
        eval_all_modes("nested[2][\"items\"][\"item_15\"]", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(115))
    );
    assert_eq!(
        eval_all_modes("nested[1]", &schema, &wire).unwrap(),
        enc_wire(|e| e.bytes(b"alice"))
    );
    assert_eq!(
        eval_all_modes("nested[2].flag", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("small.x + small.y", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(3))
    );

    // 3. Negative, bool, and >i32::MAX keys in edge_keys
    assert_eq!(
        eval_all_modes("edge_keys[-50]", &schema, &wire).unwrap(),
        enc_wire(|e| e.bytes(b"neg50"))
    );
    assert_eq!(
        eval_all_modes("edge_keys[false]", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(0))
    );
    assert_eq!(
        eval_all_modes("edge_keys[999]", &schema, &wire),
        Err(Code::NotFound)
    );

    // 4. List indexing, negative index (must fail NotFound!), `in`, and `size`
    assert_eq!(
        eval_all_modes("arr[0]", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(10))
    );
    assert_eq!(
        eval_all_modes("arr[2]", &schema, &wire).unwrap(),
        enc_wire(|e| e.bytes(b"hi"))
    );
    assert_eq!(eval_all_modes("arr[-1]", &schema, &wire), Err(Code::NotFound));
    assert_eq!(eval_all_modes("arr[99]", &schema, &wire), Err(Code::NotFound));
    assert_eq!(
        eval_all_modes("\"hi\" in arr", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("!(\"nope\" in arr)", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("\"k_20\" in big_map", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("!(\"missing\" in big_map)", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("size(big_map)", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(24))
    );
    assert_eq!(
        eval_all_modes("size(arr)", &schema, &wire).unwrap(),
        enc_wire(|e| e.i64(5))
    );

    // 5. has(...) presence checks
    assert_eq!(
        eval_all_modes("has(big_map.k_19)", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("!has(big_map.missing)", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("has(nested[2].items[\"item_0\"])", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("!has(nested[2].items[\"nope\"])", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );

    // 6. Mixed Flat / IndexedWire vs Wire literal equality & returning nested containers
    assert_eq!(
        eval_all_modes("meta == {\"a\": 1, \"b\": [2, 3]}", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("sub_list == [10, 20, \"hi\"]", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    assert_eq!(
        eval_all_modes("meta != {\"a\": 2, \"b\": [2, 3]}", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
    let ret_meta = eval_all_modes("meta", &schema, &wire).unwrap();
    assert_eq!(ret_meta[0], op::MAP);
    let ret_list = eval_all_modes("sub_list", &schema, &wire).unwrap();
    assert_eq!(ret_list[0], op::LIST);

    // 7. Invoke call passing MAP from Flat / IndexedWire vars
    assert_eq!(
        eval_all_modes("call(7, 3, params).ok", &schema, &wire).unwrap(),
        vec![op::TRUE]
    );
}

#[test]
fn map_root_and_eval_policy_variants() {
    let schema = Schema(vec![
        ("port".into(), 1),
        ("role".into(), 20),
    ]);
    // Top-level MAP (not TAGGED) with Uint keys 1..=20
    let mut enc = Encoder::to_vec();
    enc.map(|m| {
        m.u64(1)?;
        m.i64(443)?;
        for k in 2..20u64 {
            m.u64(k)?;
            m.u64(k * 10)?;
        }
        m.u64(20)?;
        m.bytes(b"admin")?;
        Ok(())
    })
    .unwrap();
    let wire = enc.finish_vec();

    let ast_true = translate("port == 443 && role == \"admin\"", &schema).unwrap();
    let ast_false = translate("port == 80", &schema).unwrap();
    let ast_non_bool = translate("port + 1", &schema).unwrap();
    let ast_call = translate("call(1, 2, {}) == null", &schema).unwrap();

    let wire_idx = wire_index::build_index(&wire, WireIndexOptions::default()).unwrap();
    let iw_unidx = IndexedWire::unindexed(&wire).unwrap();
    let iw_idx = IndexedWire::from_bytes(&wire, &wire_idx).unwrap();
    assert!(iw_idx.root().unwrap().is_indexed());

    let flat_buf = flat::from_wire_value(&wire).unwrap();
    let flat_unsorted = Flat::from_bytes(&flat_buf).unwrap();

    let mut flat_sorted_buf = flat_buf.clone();
    flat::sort_in_place(&mut flat_sorted_buf).unwrap();
    let flat_sorted = Flat::from_bytes(&flat_sorted_buf).unwrap();

    let mut flat_app_buf = flat_buf.clone();
    flat::append_index(&mut flat_app_buf, IndexOptions::default()).unwrap();
    let flat_app = Flat::from_bytes(&flat_app_buf).unwrap();

    let flat_det_idx = flat::build_index(&flat_buf, IndexOptions::default()).unwrap();
    let flat_det = Flat::from_bytes_with_index(&flat_buf, &flat_det_idx).unwrap();

    let lim = Limits::default();
    let mut scratch = [0u8; 4096];

    assert_eq!(eval_policy(&ast_true, &wire, &mut scratch, lim), Ok(true));
    assert_eq!(eval_policy_indexed_wire(&ast_true, &iw_unidx, &mut scratch, lim), Ok(true));
    assert_eq!(eval_policy_indexed_wire(&ast_true, &iw_idx, &mut scratch, lim), Ok(true));
    assert_eq!(eval_policy_flat(&ast_true, &flat_unsorted, &mut scratch, lim), Ok(true));
    assert_eq!(eval_policy_flat(&ast_true, &flat_sorted, &mut scratch, lim), Ok(true));
    assert_eq!(eval_policy_flat(&ast_true, &flat_app, &mut scratch, lim), Ok(true));
    assert_eq!(eval_policy_flat(&ast_true, &flat_det, &mut scratch, lim), Ok(true));

    assert_eq!(eval_policy(&ast_false, &wire, &mut scratch, lim), Ok(false));
    assert_eq!(eval_policy_indexed_wire(&ast_false, &iw_idx, &mut scratch, lim), Ok(false));
    assert_eq!(eval_policy_flat(&ast_false, &flat_app, &mut scratch, lim), Ok(false));

    assert_eq!(eval_policy(&ast_non_bool, &wire, &mut scratch, lim), Err(Code::Type));
    assert_eq!(
        eval_policy_indexed_wire(&ast_non_bool, &iw_idx, &mut scratch, lim),
        Err(Code::Type)
    );
    assert_eq!(
        eval_policy_flat(&ast_non_bool, &flat_app, &mut scratch, lim),
        Err(Code::Type)
    );

    assert_eq!(eval_policy(&ast_call, &wire, &mut scratch, lim), Err(Code::Unsupported));
    assert_eq!(
        eval_policy_indexed_wire(&ast_call, &iw_idx, &mut scratch, lim),
        Err(Code::Unsupported)
    );
    assert_eq!(
        eval_policy_flat(&ast_call, &flat_app, &mut scratch, lim),
        Err(Code::Unsupported)
    );
}

#[test]
fn validation_bounds_and_tamper_rejections() {
    let lim = Limits::default();
    let ast_id1 = translate("x", &Schema(vec![("x".into(), 1)])).unwrap();
    let mut scratch = [0u8; 4096];
    let mut out = [0u8; 1024];

    // 1. MAX_INPUT_BYTES -> Code::Size
    let big_wire = enc_wire(|e| {
        e.map(|m| {
            m.u64(1)?;
            m.bytes(&vec![b'a'; MAX_INPUT_BYTES + 16])
        })
    });
    let big_iw = IndexedWire::unindexed(&big_wire).unwrap();
    assert_eq!(validate_indexed_wire_data(&big_iw, MAX_VALUE_DEPTH), Err(Code::Size));
    let big_flat_buf = flat::from_wire_value(&big_wire).unwrap();
    let big_flat = Flat::from_bytes(&big_flat_buf).unwrap();
    assert_eq!(validate_flat_data(&big_flat, MAX_VALUE_DEPTH), Err(Code::Size));

    // 2. MAX_MAP_ENTRIES (129) -> Code::Size
    let many_wire = enc_wire(|e| {
        e.map(|m| {
            for i in 0..=(MAX_MAP_ENTRIES as u64) {
                m.u64(i)?;
                m.u64(1)?;
            }
            Ok(())
        })
    });
    let many_idx = wire_index::build_index(&many_wire, WireIndexOptions::default()).unwrap();
    let many_iw = IndexedWire::from_bytes(&many_wire, &many_idx).unwrap();
    assert_eq!(validate_indexed_wire_data(&many_iw, MAX_VALUE_DEPTH), Err(Code::Size));
    let mut many_flat_buf = flat::from_wire_value(&many_wire).unwrap();
    flat::append_index(&mut many_flat_buf, IndexOptions::default()).unwrap();
    let many_flat = Flat::from_bytes(&many_flat_buf).unwrap();
    assert_eq!(validate_flat_data(&many_flat, MAX_VALUE_DEPTH), Err(Code::Size));

    // 3. Depth limits (`max_depth = 0` on non-empty map and >32 nested lists) -> Code::Depth
    let simple_wire = enc_wire(|e| {
        e.begin_tagged()?;
        e.u64(1)?;
        e.i64(42)?;
        e.end()
    });
    let simple_iw = IndexedWire::unindexed(&simple_wire).unwrap();
    assert_eq!(validate_indexed_wire_data(&simple_iw, 0), Err(Code::Depth));
    let simple_flat_buf = flat::from_wire_value(&simple_wire).unwrap();
    let simple_flat = Flat::from_bytes(&simple_flat_buf).unwrap();
    assert_eq!(validate_flat_data(&simple_flat, 0), Err(Code::Depth));

    let mut deep_wire = vec![op::LIST; 33];
    deep_wire.push(1);
    deep_wire.extend(core::iter::repeat_n(op::BREAK, 33));
    let deep_iw = IndexedWire::unindexed(&deep_wire).unwrap();
    assert_eq!(validate_indexed_wire_data(&deep_iw, MAX_VALUE_DEPTH), Err(Code::Depth));
    let deep_flat_buf = flat::from_wire_value(&deep_wire).unwrap();
    let deep_flat = Flat::from_bytes(&deep_flat_buf).unwrap();
    assert_eq!(validate_flat_data(&deep_flat, MAX_VALUE_DEPTH), Err(Code::Depth));

    // 4. Value > i32::MAX / < i32::MIN -> Code::Malformed
    for bad_val_wire in [
        enc_wire(|e| {
            e.begin_tagged()?;
            e.u64(1)?;
            e.u64((i32::MAX as u64) + 1)?;
            e.end()
        }),
        enc_wire(|e| {
            e.begin_tagged()?;
            e.u64(1)?;
            e.i64((i32::MIN as i64) - 1)?;
            e.end()
        }),
    ] {
        let iw = IndexedWire::unindexed(&bad_val_wire).unwrap();
        assert_eq!(validate_indexed_wire_data(&iw, MAX_VALUE_DEPTH), Err(Code::Malformed));
        let fb = flat::from_wire_value(&bad_val_wire).unwrap();
        let f = Flat::from_bytes(&fb).unwrap();
        assert_eq!(validate_flat_data(&f, MAX_VALUE_DEPTH), Err(Code::Malformed));
    }

    // 5. Forbidden types (f32, SET, VEC) -> Code::Malformed
    for forbidden_wire in [
        enc_wire(|e| {
            e.begin_tagged()?;
            e.u64(1)?;
            e.f32(1.25)?;
            e.end()
        }),
        enc_wire(|e| {
            e.begin_tagged()?;
            e.u64(1)?;
            e.set(|s| s.u64(1))?;
            e.end()
        }),
        enc_wire(|e| {
            e.begin_tagged()?;
            e.u64(1)?;
            e.vec(1, 2, &[1, 2])?;
            e.end()
        }),
    ] {
        let iw = IndexedWire::unindexed(&forbidden_wire).unwrap();
        assert_eq!(validate_indexed_wire_data(&iw, MAX_VALUE_DEPTH), Err(Code::Malformed));
        let fb = flat::from_wire_value(&forbidden_wire).unwrap();
        let f = Flat::from_bytes(&fb).unwrap();
        assert_eq!(validate_flat_data(&f, MAX_VALUE_DEPTH), Err(Code::Malformed));
    }

    // 6. Duplicate keys in unindexed IndexedWire and unsorted Flat use last-wins
    let dup_wire = enc_wire(|e| {
        e.map(|m| {
            m.u64(1)?;
            m.u64(10)?;
            m.u64(1)?;
            m.u64(20)
        })
    });
    let dup_iw = IndexedWire::unindexed(&dup_wire).unwrap();
    validate_indexed_wire_data(&dup_iw, MAX_VALUE_DEPTH).unwrap();
    let dup_fb = flat::from_wire_value(&dup_wire).unwrap();
    let dup_f = Flat::from_bytes(&dup_fb).unwrap();
    validate_flat_data(&dup_f, MAX_VALUE_DEPTH).unwrap();

    assert_eq!(
        eval_indexed_wire(&ast_id1, &dup_iw, &mut scratch, &mut out, lim, &mut NoInvoke),
        Ok(&[20][..])
    );
    assert_eq!(
        eval_flat(&ast_id1, &dup_f, &mut scratch, &mut out, lim, &mut NoInvoke),
        Ok(&[20][..])
    );

    // 7. Tampered buckets in IndexedWire and Flat index blocks -> Code::Malformed
    let (_, valid_wire) = build_rich_vars_wire();
    let mut bad_wire_idx = wire_index::build_index(&valid_wire, WireIndexOptions::default()).unwrap();
    // Corrupt first non-zero word in wire bucket table
    for chunk in bad_wire_idx[..16].chunks_exact_mut(4) {
        let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if w != 0 {
            chunk.copy_from_slice(&(w ^ 0x0001_0001u32).to_le_bytes());
            break;
        }
    }
    let tampered_iw = IndexedWire::from_bytes(&valid_wire, &bad_wire_idx).unwrap();
    assert_eq!(
        eval_indexed_wire(&ast_id1, &tampered_iw, &mut scratch, &mut out, lim, &mut NoInvoke),
        Err(Code::Malformed)
    );

    let flat_raw = flat::from_wire_value(&valid_wire).unwrap();
    let mut bad_flat_idx = flat::build_index(&flat_raw, IndexOptions::default()).unwrap();
    // Corrupt header word count or first non-zero bucket in flat index block
    bad_flat_idx[0] ^= 0xFF;
    let tampered_flat = Flat::from_bytes_with_index(&flat_raw, &bad_flat_idx).unwrap();
    assert_eq!(
        eval_flat(&ast_id1, &tampered_flat, &mut scratch, &mut out, lim, &mut NoInvoke),
        Err(Code::Malformed)
    );
}
