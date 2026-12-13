//! Performance comparison:
//! - Generated `fval-gen` wire stubs (`fval::wire` direct match dispatch)
//! - Pure `#![no_std]` Serde (`wire` auto-tagged, `wire` + `SchemaView`, `flat` + `SchemaView`)
//! - `std` Serde (`Schema` + `Flat` / `wire`)
//! - `minicbor` direct stubs & `fval-convert::cbor` (`Schema` + `minicbor`)
//! - `serde_json`

use std::hint::black_box;
use std::time::{Duration, Instant};

use fval::flat::{Flat, StagedSlot, from_wire_into};
use fval::schema::{EnumVal, FieldDef, FieldFlags, FieldType, Schema, SchemaView, TypeDef, TypeKind};
use fval::wire::{Decoder, Encoder, Token};
use fval_convert::cbor;
use fval_convert::serde_bridge::{
    from_flat_with_schema, from_flat_with_schema_view, from_val_with_schema_view,
    from_wire_with_schema, from_wire_with_schema_view, from_wire_zero_copy, to_flat_with_schema,
    to_wire_slice_with_schema_view, to_wire_tagged_into, to_wire_with_schema,
};
use minicbor::encode::write::Cursor;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum LinkState {
    #[default]
    Idle,
    Up,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Endpoint<'a> {
    host: &'a str,
    port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Telemetry<'a> {
    node: &'a str,
    channel: u32,
    rssi: i32,
    tx_bytes: u64,
    online: bool,
    state: LinkState,
    endpoint: Endpoint<'a>,
    samples: [i32; 4],
    note: Option<&'a str>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct EndpointOwned {
    host: String,
    port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TelemetryOwned {
    node: String,
    channel: u32,
    rssi: i32,
    tx_bytes: u64,
    online: bool,
    state: LinkState,
    endpoint: EndpointOwned,
    samples: Vec<i32>,
    note: Option<String>,
}

// ============================================================================
// Generated-style zero-alloc borrowed stub (mirrors `fval-gen` wire style)
// ============================================================================

impl<'a> Endpoint<'a> {
    fn stub_encode<S: fval::wire::Sink>(&self, enc: &mut Encoder<S>) -> fval::Result<()> {
        enc.begin_tagged()?;
        enc.u64(1)?;
        enc.bytes(self.host.as_bytes())?;
        enc.u64(2)?;
        enc.u64(self.port as u64)?;
        enc.end()
    }

    fn stub_decode(dec: &mut Decoder<'a>) -> fval::Result<Self> {
        dec.begin_tagged_or_map()?;
        let mut out = Self::default();
        while !dec.at_container_end() {
            let tag = dec.u64()?;
            match tag {
                1 => {
                    out.host = std::str::from_utf8(dec.bytes()?).map_err(|_| fval::Error::Invalid)?;
                }
                2 => {
                    out.port = u16::try_from(dec.u64()?).map_err(|_| fval::Error::Bounds)?;
                }
                _ => dec.skip()?,
            }
        }
        Ok(out)
    }
}

impl<'a> Telemetry<'a> {
    fn stub_encode_slice<'b>(&self, out: &'b mut [u8]) -> fval::Result<&'b [u8]> {
        let mut enc = Encoder::from_slice(out);
        enc.begin_tagged()?;
        enc.u64(1)?;
        enc.bytes(self.node.as_bytes())?;
        enc.u64(2)?;
        enc.u64(self.channel as u64)?;
        enc.u64(3)?;
        enc.i64(self.rssi as i64)?;
        enc.u64(4)?;
        enc.u64(self.tx_bytes)?;
        enc.u64(5)?;
        enc.bool(self.online)?;
        enc.u64(6)?;
        enc.i64(match self.state {
            LinkState::Idle => 0,
            LinkState::Up => 7,
        })?;
        enc.u64(7)?;
        self.endpoint.stub_encode(&mut enc)?;
        enc.u64(8)?;
        let mut raw = [0u8; 16];
        for (i, v) in self.samples.iter().enumerate() {
            raw[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        enc.vec(4, 4, &raw)?;
        if let Some(note) = self.note {
            enc.u64(9)?;
            enc.bytes(note.as_bytes())?;
        }
        enc.end()?;
        Ok(enc.finish_slice())
    }

    fn stub_decode_slice(input: &'a [u8]) -> fval::Result<Self> {
        let mut dec = Decoder::new(input);
        dec.begin_tagged_or_map()?;
        let mut out = Self::default();
        while !dec.at_container_end() {
            let tag = dec.u64()?;
            match tag {
                1 => {
                    out.node = std::str::from_utf8(dec.bytes()?).map_err(|_| fval::Error::Invalid)?;
                }
                2 => {
                    out.channel = u32::try_from(dec.u64()?).map_err(|_| fval::Error::Bounds)?;
                }
                3 => {
                    out.rssi = i32::try_from(dec.i64()?).map_err(|_| fval::Error::Bounds)?;
                }
                4 => out.tx_bytes = dec.u64()?,
                5 => out.online = dec.bool()?,
                6 => {
                    out.state = match dec.i64()? {
                        0 => LinkState::Idle,
                        7 => LinkState::Up,
                        _ => return Err(fval::Error::Invalid),
                    };
                }
                7 => out.endpoint = Endpoint::stub_decode(&mut dec)?,
                8 => {
                    let (stride, count, data) = dec.vec()?;
                    if stride != 4 || count != 4 || data.len() != 16 {
                        return Err(fval::Error::Bounds);
                    }
                    for i in 0..4 {
                        out.samples[i] = i32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
                    }
                }
                9 => {
                    out.note = Some(std::str::from_utf8(dec.bytes()?).map_err(|_| fval::Error::Invalid)?);
                }
                _ => dec.skip()?,
            }
        }
        if !dec.is_finished() {
            return Err(fval::Error::Invalid);
        }
        Ok(out)
    }
}

// ============================================================================
// Generated `fval-gen --out-component` style owned stub (dual-key wire decoder)
// ============================================================================

impl EndpointOwned {
    fn encode_cbor_into_enc<S: fval::wire::Sink>(&self, e: &mut Encoder<S>) -> Option<()> {
        e.begin_tagged().ok()?;
        e.u64(1).ok()?;
        e.bytes(self.host.as_bytes()).ok()?;
        e.u64(2).ok()?;
        e.u64(self.port as u64).ok()?;
        e.end().ok()
    }

    fn decode_cbor_dec(d: &mut Decoder<'_>) -> Result<Self, &'static str> {
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            let tag = match d.next().map_err(|_| "bad key")? {
                Token::Uint(k) => k,
                Token::Bytes(b) => match b {
                    b"host" => 1,
                    b"port" => 2,
                    _ => 0,
                },
                _ => return Err("key type"),
            };
            match tag {
                1 => {
                    out.host = std::str::from_utf8(d.bytes().map_err(|_| "str")?)
                        .map_err(|_| "utf8")?
                        .to_owned();
                }
                2 => {
                    out.port = u16::try_from(d.u64().map_err(|_| "u16")?).map_err(|_| "range")?;
                }
                _ => d.skip().map_err(|_| "skip")?,
            }
        }
        Ok(out)
    }
}

impl TelemetryOwned {
    fn encode_cbor_into(&self, out: &mut [u8]) -> Option<usize> {
        let mut e = Encoder::from_slice(out);
        e.begin_tagged().ok()?;
        e.u64(1).ok()?;
        e.bytes(self.node.as_bytes()).ok()?;
        e.u64(2).ok()?;
        e.u64(self.channel as u64).ok()?;
        e.u64(3).ok()?;
        e.i64(self.rssi as i64).ok()?;
        e.u64(4).ok()?;
        e.u64(self.tx_bytes).ok()?;
        e.u64(5).ok()?;
        e.bool(self.online).ok()?;
        e.u64(6).ok()?;
        e.i64(match self.state {
            LinkState::Idle => 0,
            LinkState::Up => 7,
        })
        .ok()?;
        e.u64(7).ok()?;
        self.endpoint.encode_cbor_into_enc(&mut e)?;
        e.u64(8).ok()?;
        e.begin_list().ok()?;
        for &item in &self.samples {
            e.i64(item as i64).ok()?;
        }
        e.end().ok()?;
        if let Some(ref note) = self.note {
            e.u64(9).ok()?;
            e.bytes(note.as_bytes()).ok()?;
        }
        e.end().ok()?;
        Some(e.len())
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, &'static str> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            let tag = match d.next().map_err(|_| "bad key")? {
                Token::Uint(k) => k,
                Token::Bytes(b) => match b {
                    b"node" => 1,
                    b"channel" => 2,
                    b"rssi" => 3,
                    b"tx_bytes" => 4,
                    b"online" => 5,
                    b"state" => 6,
                    b"endpoint" => 7,
                    b"samples" => 8,
                    b"note" => 9,
                    _ => 0,
                },
                _ => return Err("key type"),
            };
            match tag {
                1 => {
                    out.node = std::str::from_utf8(d.bytes().map_err(|_| "str")?)
                        .map_err(|_| "utf8")?
                        .to_owned();
                }
                2 => {
                    out.channel =
                        u32::try_from(d.u64().map_err(|_| "u32")?).map_err(|_| "range")?;
                }
                3 => {
                    out.rssi = i32::try_from(d.i64().map_err(|_| "i32")?).map_err(|_| "range")?;
                }
                4 => out.tx_bytes = d.u64().map_err(|_| "u64")?,
                5 => out.online = d.bool().map_err(|_| "bool")?,
                6 => {
                    out.state = match d.i64().map_err(|_| "enum")? {
                        0 => LinkState::Idle,
                        7 => LinkState::Up,
                        _ => return Err("enum"),
                    };
                }
                7 => out.endpoint = EndpointOwned::decode_cbor_dec(&mut d)?,
                8 => {
                    d.begin_list().map_err(|_| "list")?;
                    let mut items = Vec::new();
                    while !d.at_container_end() {
                        items.push(
                            i32::try_from(d.i64().map_err(|_| "i32")?).map_err(|_| "range")?,
                        );
                    }
                    out.samples = items;
                }
                9 => {
                    out.note = Some(
                        std::str::from_utf8(d.bytes().map_err(|_| "str")?)
                            .map_err(|_| "utf8")?
                            .to_owned(),
                    );
                }
                _ => d.skip().map_err(|_| "skip")?,
            }
        }
        Ok(out)
    }
}

// ============================================================================
// Direct `minicbor` integer-keyed CBOR stubs (no `minicbor-serde` dep in tree)
// ============================================================================

impl<'a> Telemetry<'a> {
    fn minicbor_encode_slice<'b>(&self, buf: &'b mut [u8]) -> &'b [u8] {
        let len = {
            let mut enc = minicbor::Encoder::new(Cursor::new(&mut *buf));
            let map_len = if self.note.is_some() { 9 } else { 8 };
            enc.map(map_len).unwrap();
            enc.u8(1).unwrap().str(self.node).unwrap();
            enc.u8(2).unwrap().u32(self.channel).unwrap();
            enc.u8(3).unwrap().i32(self.rssi).unwrap();
            enc.u8(4).unwrap().u64(self.tx_bytes).unwrap();
            enc.u8(5).unwrap().bool(self.online).unwrap();
            enc.u8(6)
                .unwrap()
                .i32(match self.state {
                    LinkState::Idle => 0,
                    LinkState::Up => 7,
                })
                .unwrap();
            enc.u8(7)
                .unwrap()
                .map(2)
                .unwrap()
                .u8(1)
                .unwrap()
                .str(self.endpoint.host)
                .unwrap()
                .u8(2)
                .unwrap()
                .u16(self.endpoint.port)
                .unwrap();
            enc.u8(8).unwrap().array(4).unwrap();
            for v in self.samples {
                enc.i32(v).unwrap();
            }
            if let Some(note) = self.note {
                enc.u8(9).unwrap().str(note).unwrap();
            }
            enc.into_writer().position()
        };
        &buf[..len]
    }

    fn minicbor_decode_slice(bytes: &'a [u8]) -> Self {
        let mut d = minicbor::Decoder::new(bytes);
        let mut out = Self::default();
        let entries = d.map().unwrap().unwrap();
        for _ in 0..entries {
            match d.u8().unwrap() {
                1 => out.node = d.str().unwrap(),
                2 => out.channel = d.u32().unwrap(),
                3 => out.rssi = d.i32().unwrap(),
                4 => out.tx_bytes = d.u64().unwrap(),
                5 => out.online = d.bool().unwrap(),
                6 => {
                    out.state = match d.i32().unwrap() {
                        0 => LinkState::Idle,
                        7 => LinkState::Up,
                        _ => panic!("enum"),
                    };
                }
                7 => {
                    let sub = d.map().unwrap().unwrap();
                    for _ in 0..sub {
                        match d.u8().unwrap() {
                            1 => out.endpoint.host = d.str().unwrap(),
                            2 => out.endpoint.port = d.u16().unwrap(),
                            _ => d.skip().unwrap(),
                        }
                    }
                }
                8 => {
                    let n = d.array().unwrap().unwrap() as usize;
                    assert_eq!(n, 4);
                    for i in 0..n {
                        out.samples[i] = d.i32().unwrap();
                    }
                }
                9 => out.note = Some(d.str().unwrap()),
                _ => d.skip().unwrap(),
            }
        }
        out
    }
}

fn telemetry_schema() -> Schema {
    Schema {
        root_type: Some(0),
        version: Some(1),
        types: vec![
            TypeDef {
                name: "Telemetry".into(),
                kind: TypeKind::Tagged,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "node".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 2,
                        name: "channel".into(),
                        ftype: FieldType::Uint,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 3,
                        name: "rssi".into(),
                        ftype: FieldType::Sint,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 4,
                        name: "tx_bytes".into(),
                        ftype: FieldType::Uint,
                        flags: FieldFlags(FieldFlags::BIT64),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 5,
                        name: "online".into(),
                        ftype: FieldType::Bool,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 6,
                        name: "state".into(),
                        ftype: FieldType::Enum,
                        flags: FieldFlags::NONE,
                        target: Some(2),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 7,
                        name: "endpoint".into(),
                        ftype: FieldType::Tagged,
                        flags: FieldFlags::NONE,
                        target: Some(1),
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 8,
                        name: "samples".into(),
                        ftype: FieldType::Int,
                        flags: FieldFlags(FieldFlags::PACKED),
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 9,
                        name: "note".into(),
                        ftype: FieldType::String,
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
                name: "Endpoint".into(),
                kind: TypeKind::Tagged,
                fields: vec![
                    FieldDef {
                        tag: 1,
                        name: "host".into(),
                        ftype: FieldType::String,
                        flags: FieldFlags::NONE,
                        target: None,
                        defval: None,
                        meta: None,
                    },
                    FieldDef {
                        tag: 2,
                        name: "port".into(),
                        ftype: FieldType::Uint,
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
                name: "LinkState".into(),
                kind: TypeKind::Enum,
                fields: vec![],
                values: vec![
                    EnumVal {
                        number: 0,
                        name: "IDLE".into(),
                    },
                    EnumVal {
                        number: 7,
                        name: "UP".into(),
                    },
                ],
                oneofs: vec![],
            },
        ],
    }
}

fn measure_ns<R>(iters: usize, mut f: impl FnMut() -> R) -> f64 {
    let warmup = iters.min(1_000);
    for _ in 0..warmup {
        black_box(f());
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(f());
    }
    let d: Duration = t0.elapsed();
    d.as_nanos() as f64 / iters as f64
}

#[test]
fn perf_stubs_vs_nostd_serde_vs_minicbor_vs_json() {
    let iters = if cfg!(debug_assertions) {
        1_000
    } else {
        200_000
    };

    let borrowed_msg = Telemetry {
        node: "esp32c6-lab-01.mesh.local",
        channel: 44,
        rssi: -68,
        tx_bytes: 987_654_321,
        online: true,
        state: LinkState::Up,
        endpoint: Endpoint {
            host: "fe80::14c1:9fff:fee4:5d48%wlan0",
            port: 5227,
        },
        samples: [-68, -71, -65, -70],
        note: Some("nan-sync"),
    };

    let owned_msg = TelemetryOwned {
        node: borrowed_msg.node.to_owned(),
        channel: borrowed_msg.channel,
        rssi: borrowed_msg.rssi,
        tx_bytes: borrowed_msg.tx_bytes,
        online: borrowed_msg.online,
        state: borrowed_msg.state,
        endpoint: EndpointOwned {
            host: borrowed_msg.endpoint.host.to_owned(),
            port: borrowed_msg.endpoint.port,
        },
        samples: borrowed_msg.samples.to_vec(),
        note: borrowed_msg.note.map(str::to_owned),
    };

    let schema = telemetry_schema();
    let schema_flat_bytes = schema.encode_flat().unwrap();
    let schema_view = SchemaView::from_bytes_validated(&schema_flat_bytes).unwrap();

    // Scratch / golden buffers
    let mut stub_wire_buf = [0u8; 512];
    let stub_wire = borrowed_msg.stub_encode_slice(&mut stub_wire_buf).unwrap().to_vec();
    assert_eq!(Telemetry::stub_decode_slice(&stub_wire).unwrap(), borrowed_msg);

    let mut auto_wire_buf = [0u8; 512];
    let auto_wire_len = {
        let mut enc = Encoder::from_slice(&mut auto_wire_buf);
        to_wire_tagged_into(&borrowed_msg, &mut enc).unwrap();
        enc.len()
    };
    let auto_wire = auto_wire_buf[..auto_wire_len].to_vec();
    assert_eq!(from_wire_zero_copy::<Telemetry<'_>>(&auto_wire).unwrap(), borrowed_msg);

    let mut sv_wire_buf = [0u8; 512];
    let sv_wire = to_wire_slice_with_schema_view(schema_view, 0, &borrowed_msg, &mut sv_wire_buf)
        .unwrap()
        .to_vec();
    assert_eq!(sv_wire, stub_wire);
    assert_eq!(
        from_wire_with_schema_view::<Telemetry<'_>>(schema_view, 0, &sv_wire).unwrap(),
        borrowed_msg
    );

    let mut sv_flat_unsorted_buf = [0u8; 1024];
    let mut staged = [StagedSlot::Inline(0); 128];
    let sv_flat_unsorted = from_wire_into(&sv_wire, &mut sv_flat_unsorted_buf, &mut staged)
        .unwrap()
        .to_vec();
    let mut sv_flat_sorted = sv_flat_unsorted.clone();
    fval::flat::sort_in_place(&mut sv_flat_sorted).unwrap();
    assert_eq!(
        from_flat_with_schema_view::<Telemetry<'_>>(schema_view, 0, &sv_flat_unsorted).unwrap(),
        borrowed_msg
    );
    assert_eq!(
        from_flat_with_schema_view::<Telemetry<'_>>(schema_view, 0, &sv_flat_sorted).unwrap(),
        borrowed_msg
    );
    let pre_validated_sorted = Flat::from_bytes_validated(&sv_flat_sorted).unwrap();
    let pre_validated_unsorted = Flat::from_bytes_validated(&sv_flat_unsorted).unwrap();

    let mut cbor_buf = [0u8; 512];
    let cbor_direct = borrowed_msg.minicbor_encode_slice(&mut cbor_buf).to_vec();
    assert_eq!(Telemetry::minicbor_decode_slice(&cbor_direct), borrowed_msg);

    let json_bytes = serde_json::to_vec(&borrowed_msg).unwrap();
    assert_eq!(
        serde_json::from_slice::<Telemetry<'_>>(&json_bytes).unwrap(),
        borrowed_msg
    );

    // Owned verification
    let mut comp_wire_buf = [0u8; 512];
    let comp_len = owned_msg.encode_cbor_into(&mut comp_wire_buf).unwrap();
    let comp_wire = comp_wire_buf[..comp_len].to_vec();
    assert_eq!(TelemetryOwned::decode_cbor(&comp_wire).unwrap(), owned_msg);
    let std_flat = to_flat_with_schema(&schema, 0, &owned_msg).unwrap();
    let std_wire = to_wire_with_schema(&schema, 0, &owned_msg).unwrap();
    assert_eq!(
        from_flat_with_schema::<TelemetryOwned>(&schema, 0, &std_flat).unwrap(),
        owned_msg
    );
    assert_eq!(
        from_wire_with_schema::<TelemetryOwned>(&schema, 0, &std_wire).unwrap(),
        owned_msg
    );
    let schema_cbor = cbor::to_cbor_with_schema(&schema, 0, &std_flat).unwrap();
    assert_eq!(
        from_flat_with_schema::<TelemetryOwned>(
            &schema,
            0,
            &cbor::from_cbor_with_schema(&schema, 0, &schema_cbor).unwrap(),
        )
        .unwrap(),
        owned_msg
    );

    println!("\n=== PART A: Zero-copy / borrowed Telemetry<'a> (iters={iters}, 0 heap allocs on no_std paths) ===");
    println!(
        "{:<42} {:>7} {:>12} {:>12}",
        "Method", "Bytes", "Encode ns", "Decode ns"
    );

    let mut scratch = [0u8; 512];
    let enc_stub = measure_ns(iters, || {
        borrowed_msg.stub_encode_slice(black_box(&mut scratch)).unwrap().len()
    });
    let dec_stub = measure_ns(iters, || {
        Telemetry::stub_decode_slice(black_box(&stub_wire)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "fval-gen stub (wire, direct)",
        stub_wire.len(),
        enc_stub,
        dec_stub
    );

    let enc_sv_wire = measure_ns(iters, || {
        to_wire_slice_with_schema_view(schema_view, 0, black_box(&borrowed_msg), &mut scratch)
            .unwrap()
            .len()
    });
    let dec_sv_wire = measure_ns(iters, || {
        from_wire_with_schema_view::<Telemetry<'_>>(schema_view, 0, black_box(&sv_wire)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "no_std serde wire + SchemaView",
        sv_wire.len(),
        enc_sv_wire,
        dec_sv_wire
    );

    let enc_auto_wire = measure_ns(iters, || {
        let mut enc = Encoder::from_slice(&mut scratch);
        to_wire_tagged_into(black_box(&borrowed_msg), &mut enc).unwrap();
        enc.len()
    });
    let dec_auto_wire = measure_ns(iters, || {
        from_wire_zero_copy::<Telemetry<'_>>(black_box(&auto_wire)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "no_std serde wire (auto-tagged, no schema)",
        auto_wire.len(),
        enc_auto_wire,
        dec_auto_wire
    );

    let dec_sv_flat_unsorted = measure_ns(iters, || {
        from_flat_with_schema_view::<Telemetry<'_>>(schema_view, 0, black_box(&sv_flat_unsorted))
            .unwrap()
    });
    let dec_sv_flat_sorted = measure_ns(iters, || {
        from_flat_with_schema_view::<Telemetry<'_>>(schema_view, 0, black_box(&sv_flat_sorted))
            .unwrap()
    });
    let dec_sv_val_unsorted = measure_ns(iters, || {
        from_val_with_schema_view::<Telemetry<'_>>(schema_view, 0, black_box(pre_validated_unsorted.root()))
            .unwrap()
    });
    let dec_sv_val_sorted = measure_ns(iters, || {
        from_val_with_schema_view::<Telemetry<'_>>(schema_view, 0, black_box(pre_validated_sorted.root()))
            .unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12} {:>12.1}",
        "no_std serde flat + SchemaView (unsorted+val)",
        sv_flat_unsorted.len(),
        "-",
        dec_sv_flat_unsorted
    );
    println!(
        "{:<42} {:>7} {:>12} {:>12.1}",
        "no_std serde flat + SchemaView (sorted+val)",
        sv_flat_sorted.len(),
        "-",
        dec_sv_flat_sorted
    );
    println!(
        "{:<42} {:>7} {:>12} {:>12.1}",
        "no_std serde val + SchemaView (unsorted)",
        sv_flat_unsorted.len(),
        "-",
        dec_sv_val_unsorted
    );
    println!(
        "{:<42} {:>7} {:>12} {:>12.1}",
        "no_std serde val + SchemaView (sorted)",
        sv_flat_sorted.len(),
        "-",
        dec_sv_val_sorted
    );

    let enc_minicbor = measure_ns(iters, || {
        borrowed_msg.minicbor_encode_slice(black_box(&mut scratch)).len()
    });
    let dec_minicbor = measure_ns(iters, || {
        Telemetry::minicbor_decode_slice(black_box(&cbor_direct))
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "minicbor stub (RFC CBOR, direct)",
        cbor_direct.len(),
        enc_minicbor,
        dec_minicbor
    );

    let mut json_reused = Vec::with_capacity(512);
    let enc_json_reuse = measure_ns(iters, || {
        json_reused.clear();
        serde_json::to_writer(&mut json_reused, black_box(&borrowed_msg)).unwrap();
        json_reused.len()
    });
    let dec_json = measure_ns(iters, || {
        serde_json::from_slice::<Telemetry<'_>>(black_box(&json_bytes)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "serde_json (reused Vec / borrowed)",
        json_bytes.len(),
        enc_json_reuse,
        dec_json
    );

    println!("\n=== PART B: Owned TelemetryOwned (String + Vec<i32>, iters={iters}) ===");
    println!(
        "{:<42} {:>7} {:>12} {:>12}",
        "Method", "Bytes", "Encode ns", "Decode ns"
    );

    let enc_comp = measure_ns(iters, || {
        owned_msg.encode_cbor_into(black_box(&mut scratch)).unwrap()
    });
    let dec_comp = measure_ns(iters, || {
        TelemetryOwned::decode_cbor(black_box(&comp_wire)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "fval-gen component stub (wire, owned)",
        comp_wire.len(),
        enc_comp,
        dec_comp
    );

    let enc_sv_owned = measure_ns(iters, || {
        to_wire_slice_with_schema_view(schema_view, 0, black_box(&owned_msg), &mut scratch)
            .unwrap()
            .len()
    });
    let dec_sv_owned_wire = measure_ns(iters, || {
        from_wire_with_schema_view::<TelemetryOwned>(schema_view, 0, black_box(&sv_wire)).unwrap()
    });
    let dec_sv_owned_val = measure_ns(iters, || {
        from_val_with_schema_view::<TelemetryOwned>(schema_view, 0, black_box(pre_validated_sorted.root()))
            .unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "no_std serde wire + SchemaView (owned)",
        sv_wire.len(),
        enc_sv_owned,
        dec_sv_owned_wire
    );
    println!(
        "{:<42} {:>7} {:>12} {:>12.1}",
        "no_std serde val + SchemaView (owned)",
        sv_flat_sorted.len(),
        "-",
        dec_sv_owned_val
    );

    let enc_std_flat = measure_ns(iters, || {
        to_flat_with_schema(&schema, 0, black_box(&owned_msg)).unwrap().len()
    });
    let dec_std_flat = measure_ns(iters, || {
        from_flat_with_schema::<TelemetryOwned>(&schema, 0, black_box(&std_flat)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "std serde flat + Schema (alloc)",
        std_flat.len(),
        enc_std_flat,
        dec_std_flat
    );

    let enc_std_wire = measure_ns(iters, || {
        to_wire_with_schema(&schema, 0, black_box(&owned_msg)).unwrap().len()
    });
    let dec_std_wire = measure_ns(iters, || {
        from_wire_with_schema::<TelemetryOwned>(&schema, 0, black_box(&std_wire)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "std serde wire + Schema (alloc)",
        std_wire.len(),
        enc_std_wire,
        dec_std_wire
    );

    let enc_cbor_schema = measure_ns(iters, || {
        let fb = to_flat_with_schema(&schema, 0, black_box(&owned_msg)).unwrap();
        cbor::to_cbor_with_schema(&schema, 0, &fb).unwrap().len()
    });
    let dec_cbor_schema = measure_ns(iters, || {
        let fb = cbor::from_cbor_with_schema(&schema, 0, black_box(&schema_cbor)).unwrap();
        from_flat_with_schema::<TelemetryOwned>(&schema, 0, &fb).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "minicbor via fval-convert + Schema",
        schema_cbor.len(),
        enc_cbor_schema,
        dec_cbor_schema
    );

    let enc_json_owned = measure_ns(iters, || {
        serde_json::to_vec(black_box(&owned_msg)).unwrap().len()
    });
    let dec_json_owned = measure_ns(iters, || {
        serde_json::from_slice::<TelemetryOwned>(black_box(&json_bytes)).unwrap()
    });
    println!(
        "{:<42} {:>7} {:>12.1} {:>12.1}",
        "serde_json (to_vec / owned)",
        json_bytes.len(),
        enc_json_owned,
        dec_json_owned
    );
}
