//! 2-way cross-format round-trip tests through Part 2 (`fval::flat`) hub:
//! JSON <-> flat <-> Protobuf <-> flat <-> CBOR <-> flat <-> wire, plus Serde.

use fval::flat::{Flat, from_wire_value};
#[cfg(feature = "json")]
use fval::flat::Kind;
use fval::schema::{EnumVal, FieldDef, FieldFlags, FieldMeta, FieldType, Schema, TypeDef, TypeKind};
use fval::wire::Encoder;
#[cfg(feature = "cbor")]
use fval_convert::cbor;
#[cfg(feature = "json")]
use fval_convert::json;
use fval_convert::proto;
#[cfg(feature = "serde")]
use fval_convert::serde_bridge;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "json")]
use serde_json::json as j;

fn sample_schema() -> Schema {
    Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![
            // Type 0: TAGGED message covering all field types & containers
            TypeDef {
                name: "DeviceStatus".into(),
                kind: TypeKind::Tagged,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "online".into(),
                        ftype: FieldType::Bool,
                        flags: FieldFlags(FieldFlags::REQUIRED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 2,
                        name: "rssi".into(),
                        ftype: FieldType::Sint,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 3,
                        name: "ts_ns".into(),
                        ftype: FieldType::Uint,
                        flags: FieldFlags(FieldFlags::BIT64),
                        target: None,
                        defval: None,
                        meta: Some(FieldMeta {
                            json_name: Some("tsNs".into()),
                            cbor_tag: Some(1),
                            oneof_idx: None,
                        }),
                    },
                    FieldDef {
                        tag: 4,
                        name: "temp".into(),
                        ftype: FieldType::F32,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 5,
                        name: "lat".into(),
                        ftype: FieldType::F64,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 6,
                        name: "host".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 7,
                        name: "key".into(),
                        ftype: FieldType::Bytes,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 8,
                        name: "state".into(),
                        ftype: FieldType::Enum,
                        flags: FieldFlags::NONE,
                        target: Some(2),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 9,
                        name: "samples".into(),
                        ftype: FieldType::Sint,
                        flags: FieldFlags(FieldFlags::PACKED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 10,
                        name: "tags".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags(FieldFlags::SET),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 11,
                        name: "labels".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags::NONE.with_map_key(FieldType::String),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 12,
                        name: "point".into(),
                        ftype: FieldType::Tagged,
                        flags: FieldFlags::NONE,
                        target: Some(1), // TYPE_TUPLE nested!
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 13,
                        name: "crc".into(),
                        ftype: FieldType::Fixed32,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                ],
                values: vec![],
                oneofs: vec![],
            },
            // Type 1: dense TUPLE (distinguished LIST)
            TypeDef {
                name: "Point".into(),
                kind: TypeKind::Tuple,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "x".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 3,
                        name: "z".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                ],
                values: vec![],
                oneofs: vec![],
            },
            // Type 2: ENUM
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
    }
}

#[test]
fn proto_wire_roundtrip_without_optional_codecs() {
    let schema = sample_schema();
    let mut enc = Encoder::to_vec();
    enc.tagged(|t| {
        t.field_bool(1, true)?;
        t.field_i64(2, -68)?;
        t.field_bytes(6, b"esp32c6")?;
        Ok(())
    })
    .unwrap();
    let flat_bytes = from_wire_value(&enc.finish_vec()).unwrap();
    let pb = proto::to_proto(&schema, 0, &flat_bytes).unwrap();
    let rt = proto::from_proto(&schema, 0, &pb).unwrap();
    let fl = Flat::from_bytes(&rt).unwrap();
    fl.validate_all().unwrap();
    assert_eq!(fl.root().tag(1).unwrap().unwrap().as_bool().unwrap(), true);
    assert_eq!(fl.root().tag(2).unwrap().unwrap().as_i64().unwrap(), -68);
    assert_eq!(fl.root().tag(6).unwrap().unwrap().as_bytes().unwrap(), b"esp32c6");
}

#[cfg(feature = "json")]
#[test]
fn full_four_way_schema_roundtrip() {
    let schema = sample_schema();
    let input_json = j!({
        "online": true,
        "rssi": -68,
        "tsNs": "9007199254740999", // > 2^53 -> preserved as string in JSON!
        "temp": 23.5,
        "lat": -37.8125,
        "host": "esp32c6",
        "key": "AQID/w==",
        "state": "ACTIVE",
        "samples": [-10, 0, 42, -999],
        "tags": ["lora", "ble"],
        "labels": {"env": "lab", "zone": "a"},
        "point": {"x": 10, "z": -5},
        "crc": 0xDEADBEEFu32
    });

    // 1. JSON -> Part 2 flat
    let flat_from_json = json::from_json_with_schema(&schema, 0, &input_json).unwrap();
    let fl = Flat::from_bytes(&flat_from_json).unwrap();
    fl.validate_all().unwrap();
    assert_eq!(fl.root().kind().unwrap(), Kind::Tagged);
    // Nested `point` uses distinguished TYPE_TUPLE -> LIST [10, NONE, -5]!
    let pt = fl.root().tag(12).unwrap().unwrap();
    assert_eq!(pt.kind().unwrap(), Kind::List);
    assert_eq!(pt.tag(1).unwrap().unwrap().as_i64().unwrap(), 10);
    assert!(pt.tag(2).unwrap().is_none());
    assert_eq!(pt.tag(3).unwrap().unwrap().as_i64().unwrap(), -5);
    // `samples` uses PACKED -> VEC
    assert_eq!(fl.root().tag(9).unwrap().unwrap().kind().unwrap(), Kind::Vec);

    // 2. flat -> Part 1 wire -> flat (exact bijection)
    let mut enc = Encoder::to_vec();
    fl.to_wire(&mut enc).unwrap();
    let wire = enc.finish_vec();
    let flat_from_wire = from_wire_value(&wire).unwrap();
    assert_eq!(flat_from_wire, flat_from_json);

    // 3. flat -> Protobuf binary -> flat -> JSON (unsorted preserves insertion order; sort_in_place canonicalizes)
    let pb = proto::to_proto(&schema, 0, &flat_from_json).unwrap();
    let mut flat_from_pb = proto::from_proto(&schema, 0, &pb).unwrap();
    Flat::from_bytes(&flat_from_pb).unwrap().validate_all().unwrap();
    let json_unsorted = json::to_json_with_schema(&schema, 0, &flat_from_pb).unwrap();
    assert_eq!(json_unsorted["tags"], j!(["lora", "ble"]));
    fval::flat::sort_in_place(&mut flat_from_pb).unwrap();
    let json_after_pb = json::to_json_with_schema(&schema, 0, &flat_from_pb).unwrap();
    assert_eq!(json_after_pb["online"], true);
    assert_eq!(json_after_pb["rssi"], -68);
    assert_eq!(json_after_pb["tsNs"], "9007199254740999");
    assert_eq!(json_after_pb["host"], "esp32c6");
    assert_eq!(json_after_pb["key"], "AQID/w==");
    assert_eq!(json_after_pb["state"], "ACTIVE");
    assert_eq!(json_after_pb["samples"], j!([-10, 0, 42, -999]));
    assert_eq!(json_after_pb["tags"], j!(["ble", "lora"])); // SET sorted after sort_in_place
    assert_eq!(json_after_pb["labels"], j!({"env": "lab", "zone": "a"}));
    assert_eq!(json_after_pb["point"], j!({"x": 10, "z": -5}));
    assert_eq!(json_after_pb["crc"], 0xDEADBEEFu32);

    // 4. flat -> RFC 8949 CBOR -> flat -> JSON
    #[cfg(feature = "cbor")]
    {
        let cb = cbor::to_cbor_with_schema(&schema, 0, &flat_from_json).unwrap();
        let mut flat_from_cbor = cbor::from_cbor_with_schema(&schema, 0, &cb).unwrap();
        fval::flat::sort_in_place(&mut flat_from_cbor).unwrap();
        let json_after_cbor = json::to_json_with_schema(&schema, 0, &flat_from_cbor).unwrap();
        assert_eq!(json_after_cbor, json_after_pb);
    }
}

#[cfg(all(feature = "json", feature = "serde"))]
#[test]
fn untyped_json_cbor_and_serde_roundtrips() {
    // Untyped JSON -> flat -> CBOR -> flat -> JSON
    #[cfg(feature = "cbor")]
    {
        let v = j!({"a": 1, "b": -42, "c": [true, "hi", null, 3.5]});
        let fl = json::from_json(&v).unwrap();
        let cb = cbor::to_cbor(Flat::from_bytes(&fl).unwrap().root()).unwrap();
        let fl2 = cbor::from_cbor(&cb).unwrap();
        let v2 = json::to_json(Flat::from_bytes(&fl2).unwrap().root()).unwrap();
        assert_eq!(v2["a"], 1);
        assert_eq!(v2["b"], -42);
        assert_eq!(v2["c"][0], true); // untyped bool preserved losslessly!
        assert_eq!(v2["c"][1], "hi");
        assert_eq!(v2["c"][2], j!(null));
        assert_eq!(v2["c"][3], 3.5);
    }

    // Direct Serde round-trip
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum Mode {
        Idle,
        Scan(u16),
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Cfg {
        name: String,
        rssi: i32,
        enabled: bool,
        opt: Option<u32>,
        mode: Mode,
        nums: Vec<i64>,
    }
    let cfg = Cfg {
        name: "node1".into(),
        rssi: -68,
        enabled: true,
        opt: None,
        mode: Mode::Scan(500),
        nums: vec![-1, 0, 42, 1 << 40],
    };
    let fb = serde_bridge::to_flat(&cfg).unwrap();
    Flat::from_bytes(&fb).unwrap().validate_all().unwrap();
    let decoded: Cfg = serde_bridge::from_flat(&fb).unwrap();
    assert_eq!(decoded, cfg);

    // Serde via Part 1 wire
    let wb = serde_bridge::to_wire(&cfg).unwrap();
    let decoded2: Cfg = serde_bridge::from_wire(&wb).unwrap();
    assert_eq!(decoded2, cfg);
}

#[cfg(feature = "json")]
#[test]
fn edge_cases_int_maps_repeated_msgs_num_enum_and_errors() {
    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![
            TypeDef {
                name: "EdgeMsg".into(),
                kind: TypeKind::Tagged,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "by_id".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags::NONE.with_map_key(FieldType::Int),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 2,
                        name: "mode_num".into(),
                        ftype: FieldType::Enum,
                        flags: FieldFlags(FieldFlags::JSON_NUM_ENUM),
                        target: Some(2),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 3,
                        name: "items".into(),
                        ftype: FieldType::Tagged,
                        flags: FieldFlags(FieldFlags::REPEATED),
                        target: Some(1),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 4,
                        name: "sf32".into(),
                        ftype: FieldType::Sfixed32,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 5,
                        name: "sf64".into(),
                        ftype: FieldType::Sfixed64,
                        flags: FieldFlags(FieldFlags::BIT64),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 6,
                        name: "f64_u".into(),
                        ftype: FieldType::Fixed64,
                        flags: FieldFlags(FieldFlags::BIT64),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                ],
                values: vec![],
                oneofs: vec![],
            },
            TypeDef {
                name: "Item".into(),
                kind: TypeKind::Tagged,
                fields: vec![FieldDef {
                    tag: 1,
                    name: "v".into(),
                    ftype: FieldType::Uint,
                    flags: FieldFlags::NONE,
                    target: None,
                    defval: None,
                    meta: None,
                }],
                values: vec![],
                oneofs: vec![],
            },
            TypeDef {
                name: "Mode".into(),
                kind: TypeKind::Enum,
                fields: vec![],
                values: vec![
                    EnumVal { number: 0, name: "OFF".into() },
                    EnumVal { number: 7, name: "RUN".into() },
                ],
                oneofs: vec![],
            },
        ],
    };

    let input = j!({
        "by_id": {"-5": "neg", "10": "ten"},
        "mode_num": "RUN",
        "items": [{"v": 1}, {"v": 2}],
        "sf32": -123456,
        "sf64": "-9007199254740999",
        "f64_u": "18446744073709551615"
    });

    let fl = json::from_json_with_schema(&schema, 0, &input).unwrap();
    let j_out = json::to_json_with_schema(&schema, 0, &fl).unwrap();
    assert_eq!(j_out["mode_num"], 7); // JSON_NUM_ENUM emits number
    assert_eq!(j_out["by_id"]["-5"], "neg");
    assert_eq!(j_out["by_id"]["10"], "ten");
    assert_eq!(j_out["items"], j!([{"v": 1}, {"v": 2}]));
    assert_eq!(j_out["sf32"], -123456);
    assert_eq!(j_out["sf64"], "-9007199254740999");
    assert_eq!(j_out["f64_u"], "18446744073709551615");

    // Proto round-trip
    let pb = proto::to_proto(&schema, 0, &fl).unwrap();
    let fl_pb = proto::from_proto(&schema, 0, &pb).unwrap();
    assert_eq!(json::to_json_with_schema(&schema, 0, &fl_pb).unwrap(), j_out);

    // CBOR round-trip
    #[cfg(feature = "cbor")]
    {
        let cb = cbor::to_cbor_with_schema(&schema, 0, &fl).unwrap();
        let fl_cb = cbor::from_cbor_with_schema(&schema, 0, &cb).unwrap();
        assert_eq!(json::to_json_with_schema(&schema, 0, &fl_cb).unwrap(), j_out);
    }

    // Malformed inputs fail cleanly without panicking
    assert!(proto::from_proto(&schema, 0, &[0x00]).is_err()); // tag 0
    assert!(proto::from_proto(&schema, 0, &[0x08]).is_err()); // truncated varint
    #[cfg(feature = "cbor")]
    {
        assert!(cbor::from_cbor(&[0x1A, 0x00]).is_err()); // truncated uint32
        assert!(cbor::from_cbor(&[0x01, 0x02]).is_err()); // trailing bytes
    }
    assert!(json::from_json_with_schema(&schema, 0, &j!({"by_id": {"abc": "x"}})).is_err());
}

#[test]
fn depth_limit_enforced_across_converters() {
    use fval::flat::Builder;

    // 64 nested LISTs + leaf u64 at depth 64 -> passes Builder/validate_all (depth < 64 containers),
    // but traverses to depth 64 when converting to JSON / Serde.
    let mut b = Builder::new_vec();
    for _ in 0..fval::DEFAULT_MAX_DEPTH {
        b.begin_list().unwrap();
    }
    b.u64(42).unwrap();
    for _ in 0..fval::DEFAULT_MAX_DEPTH {
        b.end().unwrap();
    }
    let deep_list = b.finish_vec().unwrap();
    let deep_flat = Flat::from_bytes(&deep_list).unwrap();
    deep_flat.validate_all().unwrap();

    #[cfg(feature = "json")]
    assert!(json::to_json(deep_flat.root()).is_err());

    #[cfg(feature = "serde")]
    {
        struct DepthSeq;
        impl<'de> serde::de::Visitor<'de> for DepthSeq {
            type Value = DepthSeq;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("nested seq")
            }
            fn visit_u64<E>(self, _v: u64) -> Result<DepthSeq, E> {
                Ok(DepthSeq)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<DepthSeq, A::Error> {
                while seq.next_element_seed(DepthSeed)?.is_some() {}
                Ok(DepthSeq)
            }
        }
        struct DepthSeed;
        impl<'de> serde::de::DeserializeSeed<'de> for DepthSeed {
            type Value = DepthSeq;
            fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<DepthSeq, D::Error> {
                d.deserialize_any(DepthSeq)
            }
        }
        impl<'de> serde::Deserialize<'de> for DepthSeq {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<DepthSeq, D::Error> {
                d.deserialize_any(DepthSeq)
            }
        }
        assert!(serde_bridge::from_flat::<DepthSeq>(&deep_list).is_err());
    }

    // Self-recursive schema: Node { 1: Node child, 2: uint64 leaf }
    let node_schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![TypeDef {
            name: "Node".into(),
            kind: TypeKind::Tagged,
            fields: vec![
                FieldDef {
                    tag: 1,
                    name: "child".into(),
                    ftype: FieldType::Tagged,
                    flags: FieldFlags::NONE,
                    target: Some(0),
                    defval: None,
                    meta: None,
                },
                FieldDef {
                    tag: 2,
                    name: "leaf".into(),
                    ftype: FieldType::Uint,
                    flags: FieldFlags(FieldFlags::BIT64),
                    target: None,
                    defval: None,
                    meta: None,
                },
            ],
            values: vec![],
            oneofs: vec![],
        }],
    };
    #[cfg(feature = "json")]
    {
        let mut tb = Builder::new_vec();
        for i in 0..fval::DEFAULT_MAX_DEPTH {
            tb.begin_tagged().unwrap();
            if i + 1 < fval::DEFAULT_MAX_DEPTH {
                tb.u64(1).unwrap();
            }
        }
        tb.u64(2).unwrap();
        tb.u64(7).unwrap();
        for _ in 0..fval::DEFAULT_MAX_DEPTH {
            tb.end().unwrap();
        }
        let deep_tagged = tb.finish_vec().unwrap();
        assert!(json::to_json_with_schema(&node_schema, 0, &deep_tagged).is_err());
    }

    // 65 nested Node proto messages trigger DepthLimit in proto::from_proto.
    let mut pb_deep = vec![0x10, 0x07];
    for _ in 0..fval::DEFAULT_MAX_DEPTH {
        let mut outer = vec![0x0a];
        let mut len = pb_deep.len();
        while len >= 0x80 {
            outer.push(((len as u8) & 0x7F) | 0x80);
            len >>= 7;
        }
        outer.push(len as u8);
        outer.extend_from_slice(&pb_deep);
        pb_deep = outer;
    }
    assert!(proto::from_proto(&node_schema, 0, &pb_deep).is_err());

    // 65-level nested TAGGED Flat hits DepthLimit in proto::to_proto as well.
    let mut w = vec![2u32, 7];
    for _ in 0..fval::DEFAULT_MAX_DEPTH {
        w.push(1);
        w.push(0xCC00_0000 | (2 << 12) | 1);
    }
    w.push(0xCC00_0001);
    let deep_flat65: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
    assert!(proto::to_proto(&node_schema, 0, &deep_flat65).is_err());
}

#[test]
fn proto_bounds_key_bit64_dedup_json_dup_and_cbor_types() {
    use fval::flat::Builder;

    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![TypeDef {
            name: "CompatCheck".into(),
            kind: TypeKind::Tagged,
            fields: vec![
                FieldDef {
                    tag: 1,
                    name: "i32_v".into(),
                    ftype: FieldType::Int,
                    flags: FieldFlags::NONE,
                    target: None,
                    defval: None,
                    meta: None,
                },
                FieldDef {
                    tag: 2,
                    name: "s32_v".into(),
                    ftype: FieldType::Sint,
                    flags: FieldFlags::NONE,
                    target: None,
                    defval: None,
                    meta: None,
                },
                FieldDef {
                    tag: 3,
                    name: "s64_map".into(),
                    ftype: FieldType::String,
                    flags: FieldFlags::NONE
                        .with_map_key(FieldType::Sint)
                        .with(FieldFlags::KEY_BIT64),
                    target: None,
                    defval: None,
                    meta: None,
                },
                FieldDef {
                    tag: 4,
                    name: "str_map".into(),
                    ftype: FieldType::String,
                    flags: FieldFlags::NONE.with_map_key(FieldType::String),
                    target: None,
                    defval: None,
                    meta: None,
                },
            ],
            values: vec![],
            oneofs: vec![],
        }],
    };

    fn push_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    // int32 = 2^40 rejected on decode
    let mut pb_oob_i32 = vec![0x08];
    push_varint(&mut pb_oob_i32, 1u64 << 40);
    assert!(proto::from_proto(&schema, 0, &pb_oob_i32).is_err());

    // sint32 = 2^40 rejected on decode
    let mut pb_oob_s32 = vec![0x10];
    push_varint(&mut pb_oob_s32, 1u64 << 40);
    assert!(proto::from_proto(&schema, 0, &pb_oob_s32).is_err());

    // int32 / sint32 out-of-range rejected on encode
    let mut b_i32 = Builder::new_vec();
    b_i32.begin_tagged().unwrap();
    b_i32.u64(1).unwrap();
    b_i32.i64(1i64 << 40).unwrap();
    b_i32.end().unwrap();
    assert!(proto::to_proto(&schema, 0, &b_i32.finish_vec().unwrap()).is_err());

    let mut b_s32 = Builder::new_vec();
    b_s32.begin_tagged().unwrap();
    b_s32.u64(2).unwrap();
    b_s32.i64(1i64 << 40).unwrap();
    b_s32.end().unwrap();
    assert!(proto::to_proto(&schema, 0, &b_s32.finish_vec().unwrap()).is_err());

    // 5-byte varint 0xFFFF_FFFF for int32 decodes as -1
    let pb_neg1 = [0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
    let fl_neg1 = proto::from_proto(&schema, 0, &pb_neg1).unwrap();
    let f_neg1 = Flat::from_bytes_validated(&fl_neg1).unwrap();
    assert_eq!(f_neg1.root().tag(1).unwrap().unwrap().as_i64().unwrap(), -1);

    // 64-bit sint64 map keys with KEY_BIT64 preserve negative 64-bit keys across proto round-trip
    let mut b_map = Builder::new_vec();
    b_map.begin_tagged().unwrap();
    b_map.u64(3).unwrap();
    b_map.begin_map().unwrap();
    b_map.i64(-5_000_000_000).unwrap();
    b_map.bytes(b"bigneg").unwrap();
    b_map.i64(42).unwrap();
    b_map.bytes(b"pos").unwrap();
    b_map.end().unwrap();
    b_map.end().unwrap();
    let fl_map = b_map.finish_vec().unwrap();
    let pb_map = proto::to_proto(&schema, 0, &fl_map).unwrap();
    let fl_map_rt = proto::from_proto(&schema, 0, &pb_map).unwrap();
    let f_rt = Flat::from_bytes_validated(&fl_map_rt).unwrap();
    let m = f_rt.root().tag(3).unwrap().unwrap();
    assert_eq!(
        m.get_int(-5_000_000_000).unwrap().unwrap().as_bytes().unwrap(),
        b"bigneg"
    );
    assert_eq!(m.get_int(42).unwrap().unwrap().as_bytes().unwrap(), b"pos");

    // Duplicate proto map entries deduplicate (last-wins) and produce canonical Flat
    let mut pb_dup = Vec::new();
    let entry1 = b"\x0a\x01a\x12\x05first";
    let entry2 = b"\x0a\x01a\x12\x06second";
    for entry in [&entry1[..], &entry2[..]] {
        pb_dup.push((4 << 3) | 2);
        push_varint(&mut pb_dup, entry.len() as u64);
        pb_dup.extend_from_slice(entry);
    }
    let fl_dup = proto::from_proto(&schema, 0, &pb_dup).unwrap();
    let f_dup = Flat::from_bytes(&fl_dup).unwrap();
    f_dup.validate_canonical().unwrap();
    assert_eq!(
        f_dup
            .root()
            .tag(4)
            .unwrap()
            .unwrap()
            .get_bytes(b"a")
            .unwrap()
            .unwrap()
            .as_bytes()
            .unwrap(),
        b"second"
    );

    // Duplicate parsed numeric JSON map keys ("01" and "1") deduplicate (last-wins) into canonical Flat
    #[cfg(feature = "json")]
    {
        let i32_map_schema = Schema {
            root_type: Some(0),
            version: Some(1),
            types: vec![TypeDef {
                name: "IntMap".into(),
                kind: TypeKind::Tagged,
                fields: vec![FieldDef {
                    tag: 1,
                    name: "by_id".into(),
                    ftype: FieldType::String,
                    flags: FieldFlags::NONE.with_map_key(FieldType::Int),
                    target: None,
                    defval: None,
                    meta: None,
                }],
                values: vec![],
                oneofs: vec![],
            }],
        };
        let fl_json_dup = json::from_json_with_schema(
            &i32_map_schema,
            0,
            &j!({"by_id": {"01": "first", "1": "second"}}),
        )
        .unwrap();
        let f_json_dup = Flat::from_bytes(&fl_json_dup).unwrap();
        f_json_dup.validate_canonical().unwrap();
        assert_eq!(
            f_json_dup
                .root()
                .tag(1)
                .unwrap()
                .unwrap()
                .get_int(1)
                .unwrap()
                .unwrap()
                .as_bytes()
                .unwrap(),
            b"second"
        );
    }

    // CBOR enforces schema scalar types and 32-bit bounds
    #[cfg(feature = "cbor")]
    {
        let bad_type = [0xA1, 0x01, 0x63, b'a', b'b', b'c']; // { 1: "abc" } for int32 field
        assert!(cbor::from_cbor_with_schema(&schema, 0, &bad_type).is_err());

        let oob_int = [0xA1, 0x01, 0x1B, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]; // { 1: 2^40 }
        assert!(cbor::from_cbor_with_schema(&schema, 0, &oob_int).is_err());
    }
}

#[cfg(feature = "serde")]
#[test]
fn serde_struct_auto_tagged_tuple_last_wins_and_schema_roundtrips() {
    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct AutoCfg {
        host: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retries: Option<u8>,
        enabled: bool,
    }

    // 1. Auto-tagged TAGGED wire/flat with unsorted tags, duplicate tag (last-wins),
    //    and unknown higher tag ignored by Deserialize.
    let mut enc = Encoder::to_vec();
    enc.tagged(|t| {
        t.field_bytes(1, b"stale.local")?;
        t.field_u64(2, 8080)?;
        t.field_bytes(1, b"fresh.local")?;
        t.field_bytes(99, b"future-field")?;
        t.field_bool(4, true)
    })
    .unwrap();
    let cfg_from_wire: AutoCfg = serde_bridge::from_wire(&enc.finish_vec()).unwrap();
    assert_eq!(
        cfg_from_wire,
        AutoCfg {
            host: "fresh.local".into(),
            port: 8080,
            retries: None,
            enabled: true,
        }
    );

    // 2. Dense LIST (tuple) with NONE holes populates struct in declaration order.
    let mut enc_list = Encoder::to_vec();
    enc_list
        .list(|l| {
            l.bytes(b"tuple.local")?;
            l.u64(443)?;
            l.none()?;
            l.bool(false)
        })
        .unwrap();
    let cfg_from_tuple: AutoCfg = serde_bridge::from_wire(&enc_list.finish_vec()).unwrap();
    assert_eq!(
        cfg_from_tuple,
        AutoCfg {
            host: "tuple.local".into(),
            port: 443,
            retries: None,
            enabled: false,
        }
    );

    // 3. to_flat_tagged / to_wire_tagged with skip_serializing_if preserves 1-based tags.
    let skipped = AutoCfg {
        host: "node.local".into(),
        port: 5227,
        retries: None,
        enabled: true,
    };
    let flat_tagged = serde_bridge::to_flat_tagged(&skipped).unwrap();
    let rt_flat = Flat::from_bytes(&flat_tagged).unwrap();
    assert_eq!(rt_flat.root().kind().unwrap(), fval::flat::Kind::Tagged);
    assert_eq!(
        rt_flat.root().tag(1).unwrap().unwrap().as_bytes().unwrap(),
        b"node.local"
    );
    assert_eq!(rt_flat.root().tag(2).unwrap().unwrap().as_u64().unwrap(), 5227);
    assert!(rt_flat.root().tag(3).unwrap().is_none());
    assert_eq!(rt_flat.root().tag(4).unwrap().unwrap().as_bool().unwrap(), true);
    let rt_cfg: AutoCfg = serde_bridge::from_flat(&flat_tagged).unwrap();
    assert_eq!(rt_cfg, skipped);

    // Also Verify wire_tagged preserves omitted tag numbers via skip_field!
    let wire_tagged = serde_bridge::to_wire_tagged(&skipped).unwrap();
    let rt_wire_cfg: AutoCfg = serde_bridge::from_wire(&wire_tagged).unwrap();
    assert_eq!(rt_wire_cfg, skipped);

    // 4. Sparse-tagged schema-driven Serde round-trip with nested struct, tuple, enum, vec, map.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum Role {
        Edge,
        Relay,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Coord {
        x: i32,
        z: i32,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct SparseMsg {
        role: Role,
        items: Vec<Coord>,
        meta: BTreeMap<String, Coord>,
        packed: Vec<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        primary: Option<Coord>,
    }

    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![
            TypeDef {
                name: "SparseMsg".into(),
                kind: TypeKind::Tagged,
                fields: vec![
                    FieldDef {
                        tag: 10,
                        name: "role".into(),
                        ftype: FieldType::Enum,
                        flags: FieldFlags::NONE,
                        target: Some(2),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 25,
                        name: "items".into(),
                        ftype: FieldType::Tagged,
                        flags: FieldFlags(FieldFlags::REPEATED),
                        target: Some(1),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 42,
                        name: "meta".into(),
                        ftype: FieldType::Tagged,
                        flags: FieldFlags::NONE.with_map_key(FieldType::String),
                        target: Some(1),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 50,
                        name: "packed".into(),
                        ftype: FieldType::Sint,
                        flags: FieldFlags(FieldFlags::PACKED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 77,
                        name: "primary".into(),
                        ftype: FieldType::Tagged,
                        flags: FieldFlags::NONE,
                        target: Some(1),
                        defval: None,
                        meta: None,
                    },
                ],
                values: vec![],
                oneofs: vec![],
            },
            TypeDef {
                name: "Coord".into(),
                kind: TypeKind::Tuple,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "x".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 3,
                        name: "z".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                ],
                values: vec![],
                oneofs: vec![],
            },
            TypeDef {
                name: "Role".into(),
                kind: TypeKind::Enum,
                fields: vec![],
                values: vec![
                    EnumVal {
                        number: 1,
                        name: "EDGE".into(),
                    },
                    EnumVal {
                        number: 5,
                        name: "RELAY".into(),
                    },
                ],
                oneofs: vec![],
            },
        ],
    };

    let msg = SparseMsg {
        role: Role::Relay,
        items: vec![Coord { x: -3, z: 9 }, Coord { x: 4, z: -1 }],
        meta: BTreeMap::from([("home".into(), Coord { x: 1, z: 2 })]),
        packed: vec![-100, 0, 12345],
        primary: Some(Coord { x: 7, z: 8 }),
    };

    let schema_flat = serde_bridge::to_flat_with_schema(&schema, 0, &msg).unwrap();
    let f = Flat::from_bytes_validated(&schema_flat).unwrap();
    assert_eq!(f.root().tag(10).unwrap().unwrap().as_i64().unwrap(), 5);
    assert_eq!(f.root().tag(50).unwrap().unwrap().kind().unwrap(), fval::flat::Kind::Vec);
    let primary_val = f.root().tag(77).unwrap().unwrap();
    assert_eq!(primary_val.kind().unwrap(), fval::flat::Kind::List);
    assert!(primary_val.tag(2).unwrap().is_none());

    // Round-trip through Protobuf wire + Flat + Wire + Serde!
    let pb = proto::to_proto(&schema, 0, &schema_flat).unwrap();
    let from_pb_flat = proto::from_proto(&schema, 0, &pb).unwrap();
    let decoded_schema: SparseMsg =
        serde_bridge::from_flat_with_schema(&schema, 0, &from_pb_flat).unwrap();
    assert_eq!(decoded_schema, msg);

    let schema_wire = serde_bridge::to_wire_with_schema(&schema, 0, &msg).unwrap();
    let decoded_wire: SparseMsg =
        serde_bridge::from_wire_with_schema(&schema, 0, &schema_wire).unwrap();
    assert_eq!(decoded_wire, msg);
}

#[test]
fn dag_memory_blowup_blocked_across_converters() {
    use fval_convert::ConvertError;

    fn build_dag_list_bytes() -> Vec<u8> {
        let mut words: Vec<u32> = vec![0x6161_6161; 16_384]; // 65,536 bytes of 'a'
        words.push(0); // wide_kind::SLICE
        words.push(16_384); // target = word 0
        words.push(65_536); // byte len
        // Directory at word 16_387..16_487 (100 entries pointing to WIDE at word 16_384, rel=3)
        words.extend(std::iter::repeat_n(0xD600_0003, 100));
        // Root LIST footer (count = 100)
        words.push(0xC000_0064);
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn build_dag_tagged_bytes() -> Vec<u8> {
        let mut words: Vec<u32> = vec![0x6161_6161; 16_384];
        words.push(0);
        words.push(16_384);
        words.push(65_536);
        words.extend(std::iter::repeat_n(0xD600_0003, 100));
        // Root TAGGED directory at word 16_487: { 1: LIST(rel=100, count=100) }
        words.push(1);
        words.push(0xC000_0000 | (100 << 12) | 100);
        words.push(0xCC00_0001);
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    let list_bytes = build_dag_list_bytes();
    let list_flat = Flat::from_bytes_validated(&list_bytes).unwrap();

    #[cfg(feature = "json")]
    assert_eq!(
        json::to_json(list_flat.root()),
        Err(ConvertError::Fval(fval::Error::ItemLimit))
    );
    #[cfg(feature = "cbor")]
    assert_eq!(
        cbor::to_cbor(list_flat.root()),
        Err(ConvertError::Fval(fval::Error::ItemLimit))
    );
    #[cfg(feature = "serde")]
    {
        assert_eq!(
            serde_bridge::from_flat::<Vec<String>>(&list_bytes),
            Err(ConvertError::Fval(fval::Error::ItemLimit))
        );
        assert_eq!(
            serde_bridge::from_flat_zero_copy::<Vec<&str>>(&list_bytes),
            Err(serde_bridge::SerdeError::Fval(fval::Error::ItemLimit))
        );
    }

    let msg_bytes = build_dag_tagged_bytes();
    Flat::from_bytes_validated(&msg_bytes).unwrap();
    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![TypeDef {
            name: "DagMsg".into(),
            kind: TypeKind::Tagged,
            fields: vec![FieldDef {
                tag: 1,
                name: "items".into(),
                ftype: FieldType::String,
                flags: FieldFlags(FieldFlags::REPEATED),
                target: None,
                defval: None,
                meta: None,
            }],
            values: vec![],
            oneofs: vec![],
        }],
    };
    #[cfg(feature = "json")]
    assert_eq!(
        json::to_json_with_schema(&schema, 0, &msg_bytes),
        Err(ConvertError::Fval(fval::Error::ItemLimit))
    );
    #[cfg(feature = "cbor")]
    assert_eq!(
        cbor::to_cbor_with_schema(&schema, 0, &msg_bytes),
        Err(ConvertError::Fval(fval::Error::ItemLimit))
    );
    assert_eq!(
        proto::to_proto(&schema, 0, &msg_bytes),
        Err(ConvertError::Fval(fval::Error::ItemLimit))
    );
    #[cfg(feature = "serde")]
    {
        #[derive(Debug, PartialEq, Deserialize)]
        struct DagMsg {
            #[allow(dead_code)]
            items: Vec<String>,
        }
        assert_eq!(
            serde_bridge::from_flat_with_schema::<DagMsg>(&schema, 0, &msg_bytes),
            Err(ConvertError::Fval(fval::Error::ItemLimit))
        );
    }

    // Any field containing a DAG subtree is also bounded in `to_proto`.
    let any_schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![TypeDef {
            name: "AnyMsg".into(),
            kind: TypeKind::Tagged,
            fields: vec![FieldDef {
                tag: 1,
                name: "payload".into(),
                ftype: FieldType::Any,
                flags: FieldFlags::NONE,
                target: None,
                defval: None,
                meta: None,
            }],
            values: vec![],
            oneofs: vec![],
        }],
    };
    assert_eq!(
        proto::to_proto(&any_schema, 0, &msg_bytes),
        Err(ConvertError::Fval(fval::Error::ItemLimit))
    );
}

#[cfg(feature = "serde")]
#[test]
fn unsorted_large_map_and_struct_dedup_scales_linearly() {
    use std::collections::BTreeMap;

    let mut b = fval::flat::Builder::new_vec();
    b.begin_map().unwrap();
    // 5,000 entries (~220 KB flat), with duplicate keys requiring last-wins resolution.
    for i in 0..2500u32 {
        let key = format!("key_{i:04}_padding_0123456789abcdef012345");
        b.bytes(key.as_bytes()).unwrap();
        b.u64(i as u64).unwrap();
    }
    for i in (0..2500u32).rev() {
        let key = format!("key_{i:04}_padding_0123456789abcdef012345");
        b.bytes(key.as_bytes()).unwrap();
        b.u64((i + 10_000) as u64).unwrap();
    }
    b.end().unwrap();
    let flat_bytes = b.finish_vec().unwrap();
    assert!(flat_bytes.len() > 160_000);

    let start = std::time::Instant::now();
    let decoded: BTreeMap<String, u32> = serde_bridge::from_flat(&flat_bytes).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(decoded.len(), 2500);
    assert_eq!(
        decoded["key_0000_padding_0123456789abcdef012345"],
        10_000
    );
    assert_eq!(
        decoded["key_2499_padding_0123456789abcdef012345"],
        12_499
    );
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "unsorted map dedup took too long: {elapsed:?}"
    );
}

#[cfg(feature = "json")]
#[test]
fn json_schema_range_check_and_nan_inf_roundtrip() {
    use fval::flat::Builder;
    use fval::schema::EnumVal;
    use fval_convert::ConvertError;

    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![
            TypeDef {
                name: "RangeAndFloats".into(),
                kind: TypeKind::Tagged,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "i32_val".into(),
                        ftype: FieldType::Sint,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 2,
                        name: "u64_val".into(),
                        ftype: FieldType::Uint,
                        flags: FieldFlags(FieldFlags::BIT64),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 3,
                        name: "u32_val".into(),
                        ftype: FieldType::Fixed32,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 4,
                        name: "state".into(),
                        ftype: FieldType::Enum,
                        flags: FieldFlags::NONE,
                        target: Some(1),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 5,
                        name: "f32_val".into(),
                        ftype: FieldType::F32,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 6,
                        name: "f64_val".into(),
                        ftype: FieldType::F64,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 7,
                        name: "f32s".into(),
                        ftype: FieldType::F32,
                        flags: FieldFlags(FieldFlags::REPEATED | FieldFlags::PACKED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 8,
                        name: "f64s".into(),
                        ftype: FieldType::F64,
                        flags: FieldFlags(FieldFlags::REPEATED | FieldFlags::PACKED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 9,
                        name: "i32s".into(),
                        ftype: FieldType::Sint,
                        flags: FieldFlags(FieldFlags::REPEATED | FieldFlags::PACKED),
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
                values: vec![EnumVal {
                    name: "OK".into(),
                    number: 1,
                }],
                oneofs: vec![],
            },
        ],
    };

    assert_eq!(
        json::from_json_with_schema(&schema, 0, &serde_json::json!({"i32_val": 1099511627776_i64})),
        Err(ConvertError::Fval(fval::Error::Bounds))
    );
    assert_eq!(
        json::from_json_with_schema(&schema, 0, &serde_json::json!({"i32_val": -1099511627776_i64})),
        Err(ConvertError::Fval(fval::Error::Bounds))
    );
    assert_eq!(
        json::from_json_with_schema(&schema, 0, &serde_json::json!({"u32_val": 4294967296_u64})),
        Err(ConvertError::Fval(fval::Error::Bounds))
    );
    assert_eq!(
        json::from_json_with_schema(&schema, 0, &serde_json::json!({"state": 1099511627776_i64})),
        Err(ConvertError::Fval(fval::Error::Bounds))
    );
    assert!(json::from_json_with_schema(
        &schema,
        0,
        &serde_json::json!({"i32s": [1, 1099511627776_i64]}),
    )
    .is_err());

    // 64-bit unsigned accepts 2^40 without overflow error.
    let ok_u64 =
        json::from_json_with_schema(&schema, 0, &serde_json::json!({"u64_val": 1099511627776_u64}))
            .unwrap();
    let ok_u64_flat = Flat::from_bytes(&ok_u64).unwrap();
    assert_eq!(
        ok_u64_flat.root().tag(2).unwrap().unwrap().as_u64(),
        Ok(1u64 << 40)
    );

    // NaN / Infinity / -Infinity round-trip across untyped & schema JSON (scalar + packed).
    let mut b = Builder::new_vec();
    b.begin_tagged().unwrap();
    b.u64(5).unwrap();
    b.f32(f32::NAN).unwrap();
    b.u64(6).unwrap();
    b.f64(f64::NEG_INFINITY).unwrap();
    let mut p32 = Vec::new();
    p32.extend_from_slice(&f32::INFINITY.to_le_bytes());
    p32.extend_from_slice(&f32::NEG_INFINITY.to_le_bytes());
    p32.extend_from_slice(&f32::NAN.to_le_bytes());
    b.u64(7).unwrap();
    b.vec(4, 3, &p32).unwrap();
    let mut p64 = Vec::new();
    p64.extend_from_slice(&f64::NAN.to_le_bytes());
    p64.extend_from_slice(&f64::INFINITY.to_le_bytes());
    b.u64(8).unwrap();
    b.vec(8, 2, &p64).unwrap();
    b.end().unwrap();
    let raw = b.finish_vec().unwrap();
    let raw_flat = Flat::from_bytes(&raw).unwrap();

    let untyped_json = json::to_json(raw_flat.root()).unwrap();
    assert_eq!(untyped_json["@5"], serde_json::json!("NaN"));
    assert_eq!(untyped_json["@6"], serde_json::json!("-Infinity"));

    let schema_json = json::to_json_with_schema(&schema, 0, &raw).unwrap();
    let roundtrip = json::from_json_with_schema(&schema, 0, &schema_json).unwrap();
    let rt_flat = Flat::from_bytes(&roundtrip).unwrap();
    assert!(rt_flat.root().tag(5).unwrap().unwrap().as_f32().unwrap().is_nan());
    assert_eq!(
        rt_flat.root().tag(6).unwrap().unwrap().as_f64().unwrap(),
        f64::NEG_INFINITY
    );
    let (s32, c32, rt_p32) = rt_flat.root().tag(7).unwrap().unwrap().as_vec().unwrap();
    assert_eq!((s32, c32, rt_p32.len()), (4, 3, 12));
    assert_eq!(f32::from_le_bytes(rt_p32[0..4].try_into().unwrap()), f32::INFINITY);
    assert_eq!(f32::from_le_bytes(rt_p32[4..8].try_into().unwrap()), f32::NEG_INFINITY);
    assert!(f32::from_le_bytes(rt_p32[8..12].try_into().unwrap()).is_nan());
    let (s64, c64, rt_p64) = rt_flat.root().tag(8).unwrap().unwrap().as_vec().unwrap();
    assert_eq!((s64, c64, rt_p64.len()), (8, 2, 16));
    assert!(f64::from_le_bytes(rt_p64[0..8].try_into().unwrap()).is_nan());
    assert_eq!(f64::from_le_bytes(rt_p64[8..16].try_into().unwrap()), f64::INFINITY);
}

#[test]
fn proto_any_structured_roundtrip() {
    use fval::flat::Builder;
    use fval_convert::ConvertError;

    let schema = Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![TypeDef {
            name: "AnyHolder".into(),
            kind: TypeKind::Tagged,
            fields: vec![FieldDef {
                tag: 1,
                name: "payload".into(),
                ftype: FieldType::Any,
                flags: FieldFlags::NONE,
                target: None,
                defval: None,
                meta: None,
            }],
            values: vec![],
            oneofs: vec![],
        }],
    };

    let mut b = Builder::new_vec();
    b.begin_tagged().unwrap();
    b.u64(1).unwrap();
    b.begin_map().unwrap();
    b.bytes(b"k").unwrap();
    b.begin_list().unwrap();
    b.u64(1).unwrap();
    b.i64(-2).unwrap();
    b.bool(true).unwrap();
    b.end().unwrap();
    b.end().unwrap();
    b.end().unwrap();
    let flat_in = b.finish_vec().unwrap();

    let wire = proto::to_proto(&schema, 0, &flat_in).unwrap();
    let flat_out = proto::from_proto(&schema, 0, &wire).unwrap();
    let out = Flat::from_bytes(&flat_out).unwrap();
    let payload = out.root().tag(1).unwrap().unwrap();
    assert_eq!(payload.kind(), Ok(fval::flat::Kind::Map));
    let list = payload.get_bytes(b"k").unwrap().unwrap();
    assert_eq!(list.kind(), Ok(fval::flat::Kind::List));
    assert_eq!(list.len(), Ok(3));
    assert_eq!(list.at(1).unwrap().as_i64(), Ok(-2));

    // Reject trailing garbage inside a FieldType::Any wire payload.
    // Proto field 1, wire type 2 (len=2): [TRUE, FALSE]
    let bad_wire = [0x0A, 0x02, fval::wire::op::TRUE, fval::wire::op::FALSE];
    assert_eq!(
        proto::from_proto(&schema, 0, &bad_wire),
        Err(ConvertError::Fval(fval::Error::Invalid))
    );
}
