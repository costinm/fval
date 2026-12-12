//! 2-way cross-format round-trip tests through Part 2 (`fval::flat`) hub:
//! JSON <-> flat <-> Protobuf <-> flat <-> CBOR <-> flat <-> wire, plus Serde.

use fval::flat::{Flat, Kind, from_wire_value};
use fval::schema::{EnumVal, FieldDef, FieldFlags, FieldMeta, FieldType, Schema, TypeDef, TypeKind};
use fval::wire::Encoder;
use fval_convert::{cbor, json, proto, serde_bridge};
use serde::{Deserialize, Serialize};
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
    let cb = cbor::to_cbor_with_schema(&schema, 0, &flat_from_json).unwrap();
    let mut flat_from_cbor = cbor::from_cbor_with_schema(&schema, 0, &cb).unwrap();
    fval::flat::sort_in_place(&mut flat_from_cbor).unwrap();
    let json_after_cbor = json::to_json_with_schema(&schema, 0, &flat_from_cbor).unwrap();
    assert_eq!(json_after_cbor, json_after_pb);
}

#[test]
fn untyped_json_cbor_and_serde_roundtrips() {
    // Untyped JSON -> flat -> CBOR -> flat -> JSON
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
    let cb = cbor::to_cbor_with_schema(&schema, 0, &fl).unwrap();
    let fl_cb = cbor::from_cbor_with_schema(&schema, 0, &cb).unwrap();
    assert_eq!(json::to_json_with_schema(&schema, 0, &fl_cb).unwrap(), j_out);

    // Malformed inputs fail cleanly without panicking
    assert!(proto::from_proto(&schema, 0, &[0x00]).is_err()); // tag 0
    assert!(proto::from_proto(&schema, 0, &[0x08]).is_err()); // truncated varint
    assert!(cbor::from_cbor(&[0x1A, 0x00]).is_err()); // truncated uint32
    assert!(cbor::from_cbor(&[0x01, 0x02]).is_err()); // trailing bytes
    assert!(json::from_json_with_schema(&schema, 0, &j!({"by_id": {"abc": "x"}})).is_err());
}
