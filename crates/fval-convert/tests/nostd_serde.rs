//! Integration tests for pure `#![no_std]` zero-copy, zero-allocation Serde bridges
//! over `SchemaView`, `Flat`, and `wire`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use fval::flat::{Builder, Flat, SliceStaged, SliceStorage, StagedSlot, from_wire_into};
use fval::schema::{FieldFlags, FieldType, SchemaView, TypeKind};
use fval::wire::{Encoder, op};
use fval_convert::serde_bridge::{
    SerdeError, from_flat_with_schema_view, from_flat_zero_copy, from_val_with_schema_view,
    from_wire_with_schema_view, from_wire_zero_copy, to_wire_slice_with_schema_view,
};
use serde::{Deserialize, Serialize};

struct CountingAlloc;

thread_local! {
    static TRACK_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static THREAD_ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = TRACK_ACTIVE.try_with(|active| {
            if active.get() {
                let _ = THREAD_ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = THREAD_ALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size()));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn assert_zero_alloc<R>(f: impl FnOnce() -> R) -> R {
    // Touch TLS slots before enabling tracking so any runtime setup happens outside the scope.
    let c0 = THREAD_ALLOC_COUNT.with(|c| c.get());
    let b0 = THREAD_ALLOC_BYTES.with(|b| b.get());
    let prev = TRACK_ACTIVE.with(|a| a.replace(true));
    let r = f();
    TRACK_ACTIVE.with(|a| a.set(prev));
    let c1 = THREAD_ALLOC_COUNT.with(|c| c.get());
    let b1 = THREAD_ALLOC_BYTES.with(|b| b.get());
    assert_eq!(c1 - c0, 0, "expected 0 allocations, got {}", c1 - c0);
    assert_eq!(b1 - b0, 0, "expected 0 allocated bytes, got {}", b1 - b0);
    r
}

mod bytes_serde {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &&[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<&'de [u8], D::Error> {
        serde::Deserialize::deserialize(d)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum LinkState {
    Idle,
    Up,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Endpoint<'a> {
    host: &'a str,
    port: u16,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Telemetry<'a> {
    node: &'a str,
    #[serde(with = "bytes_serde")]
    mac: &'a [u8],
    state: LinkState,
    endpoint: Endpoint<'a>,
    samples: [i32; 3],
    note: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TupleRecord<'a> {
    id: u32,
    tag: Option<&'a str>,
    flag: bool,
}

/// Build an immutable flat binary Schema on stack buffers (0 heap allocations):
/// - Type 0 (`Telemetry`, TAGGED):
///   - 10: `node` (String), meta json_name `"node_id"`
///   - 20: `mac` (Bytes)
///   - 30: `state` (Enum -> Type 2)
///   - 40: `endpoint` (Tagged -> Type 1)
///   - 50: `samples` (Int | PACKED)
///   - 60: `note` (String)
/// - Type 1 (`Endpoint`, TAGGED):
///   - 5: `host` (String)
///   - 9: `port` (Uint)
/// - Type 2 (`LinkState`, Enum):
///   - 0 => `IDLE`, 7 => `UP`
/// - Type 3 (`TupleRecord`, TUPLE):
///   - 1: `id` (Uint)
///   - 2: `tag` (String)
///   - 3: `flag` (Bool)
fn encode_sample_schema_flat(out_flat: &mut [u8]) -> usize {
    let mut wire_buf = [0u8; 1024];
    let mut enc = Encoder::from_slice(&mut wire_buf);
    enc.tagged(|s| {
        s.field(1, |e| {
            e.list(|e| {
                // Type 0: Telemetry
                e.tagged(|td| {
                    td.field_bytes(1, b"Telemetry")?;
                    td.field_u64(2, TypeKind::Tagged as u64)?;
                    td.field(3, |e| {
                        e.list(|e| {
                            // 10: node (json_name = "node_id")
                            e.tagged(|f| {
                                f.field_u64(1, 10)?;
                                f.field_bytes(2, b"node")?;
                                f.field_u64(3, FieldType::String as u64)?;
                                f.field(7, |e| e.tagged(|m| m.field_bytes(1, b"node_id")))
                            })?;
                            // 20: mac
                            e.tagged(|f| {
                                f.field_u64(1, 20)?;
                                f.field_bytes(2, b"mac")?;
                                f.field_u64(3, FieldType::Bytes as u64)
                            })?;
                            // 30: state -> Type 2
                            e.tagged(|f| {
                                f.field_u64(1, 30)?;
                                f.field_bytes(2, b"state")?;
                                f.field_u64(3, FieldType::Enum as u64)?;
                                f.field_u64(5, 2)
                            })?;
                            // 40: endpoint -> Type 1
                            e.tagged(|f| {
                                f.field_u64(1, 40)?;
                                f.field_bytes(2, b"endpoint")?;
                                f.field_u64(3, FieldType::Tagged as u64)?;
                                f.field_u64(5, 1)
                            })?;
                            // 50: samples (PACKED Int)
                            e.tagged(|f| {
                                f.field_u64(1, 50)?;
                                f.field_bytes(2, b"samples")?;
                                f.field_u64(3, FieldType::Int as u64)?;
                                f.field_u64(4, FieldFlags::PACKED as u64)
                            })?;
                            // 60: note
                            e.tagged(|f| {
                                f.field_u64(1, 60)?;
                                f.field_bytes(2, b"note")?;
                                f.field_u64(3, FieldType::String as u64)
                            })
                        })
                    })
                })?;
                // Type 1: Endpoint
                e.tagged(|td| {
                    td.field_bytes(1, b"Endpoint")?;
                    td.field_u64(2, TypeKind::Tagged as u64)?;
                    td.field(3, |e| {
                        e.list(|e| {
                            e.tagged(|f| {
                                f.field_u64(1, 5)?;
                                f.field_bytes(2, b"host")?;
                                f.field_u64(3, FieldType::String as u64)
                            })?;
                            e.tagged(|f| {
                                f.field_u64(1, 9)?;
                                f.field_bytes(2, b"port")?;
                                f.field_u64(3, FieldType::Uint as u64)
                            })
                        })
                    })
                })?;
                // Type 2: LinkState
                e.tagged(|td| {
                    td.field_bytes(1, b"LinkState")?;
                    td.field_u64(2, TypeKind::Enum as u64)?;
                    td.field(4, |e| {
                        e.list(|e| {
                            e.tagged(|ev| {
                                ev.field_i64(1, 0)?;
                                ev.field_bytes(2, b"IDLE")
                            })?;
                            e.tagged(|ev| {
                                ev.field_i64(1, 7)?;
                                ev.field_bytes(2, b"UP")
                            })
                        })
                    })
                })?;
                // Type 3: TupleRecord
                e.tagged(|td| {
                    td.field_bytes(1, b"TupleRecord")?;
                    td.field_u64(2, TypeKind::Tuple as u64)?;
                    td.field(3, |e| {
                        e.list(|e| {
                            e.tagged(|f| {
                                f.field_u64(1, 1)?;
                                f.field_bytes(2, b"id")?;
                                f.field_u64(3, FieldType::Uint as u64)
                            })?;
                            e.tagged(|f| {
                                f.field_u64(1, 2)?;
                                f.field_bytes(2, b"tag")?;
                                f.field_u64(3, FieldType::String as u64)
                            })?;
                            e.tagged(|f| {
                                f.field_u64(1, 3)?;
                                f.field_bytes(2, b"flag")?;
                                f.field_u64(3, FieldType::Bool as u64)
                            })
                        })
                    })
                })
            })
        })?;
        s.field_u64(2, 0)?;
        s.field_u64(3, 1)
    })
    .unwrap();
    let wire = enc.finish_slice();
    let mut staged = [StagedSlot::Inline(0); 128];
    from_wire_into(wire, out_flat, &mut staged).unwrap().len()
}

#[test]
fn schema_view_flat_and_wire_serde_run_with_zero_heap_allocations() {
    let mut schema_buf = [0u8; 2048];
    let schema_len = encode_sample_schema_flat(&mut schema_buf);
    let schema_bytes = &schema_buf[..schema_len];

    let msg = Telemetry {
        node: "node-c6",
        mac: &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        state: LinkState::Up,
        endpoint: Endpoint {
            host: "fe80::1",
            port: 5227,
        },
        samples: [-68, -71, -65],
        note: Some("direct-nan"),
    };

    let mut wire_buf = [0u8; 512];
    let mut flat_buf = [0u8; 1024];

    let (decoded_wire, decoded_flat) = assert_zero_alloc(|| {
        let schema = SchemaView::from_bytes_validated(schema_bytes).unwrap();
        let (root_idx, td) = schema.type_by_name(b"Telemetry").unwrap().unwrap();
        assert_eq!(root_idx, 0);
        assert_eq!(
            td.field_by_name_or_json(b"node_id").unwrap().unwrap().tag().unwrap(),
            10
        );

        let wire = to_wire_slice_with_schema_view(schema, 0, &msg, &mut wire_buf).unwrap();
        let w_out: Telemetry<'_> = from_wire_with_schema_view(schema, 0, wire).unwrap();

        let mut staged = [StagedSlot::Inline(0); 64];
        let flat = from_wire_into(wire, &mut flat_buf, &mut staged).unwrap();
        let f_out: Telemetry<'_> = from_flat_with_schema_view(schema, 0, flat).unwrap();
        (w_out, f_out)
    });

    assert_eq!(decoded_wire, msg);
    assert_eq!(decoded_flat, msg);
}

#[test]
fn tuple_with_gaps_unknown_tags_and_independent_lifetimes_zero_alloc() {
    let mut schema_buf = [0u8; 2048];
    let schema_len = encode_sample_schema_flat(&mut schema_buf);
    let schema = SchemaView::from_bytes_validated(&schema_buf[..schema_len]).unwrap();

    let rec = TupleRecord {
        id: 42,
        tag: None,
        flag: true,
    };

    let mut wire_buf = [0u8; 128];
    let mut flat_buf = [0u8; 256];
    let flat_len = assert_zero_alloc(|| {
        let wire = to_wire_slice_with_schema_view(schema, 3, &rec, &mut wire_buf).unwrap();
        let dec_wire: TupleRecord<'_> = from_wire_with_schema_view(schema, 3, wire).unwrap();
        assert_eq!(dec_wire, rec);

        let mut staged = [StagedSlot::Inline(0); 32];
        let flat = from_wire_into(wire, &mut flat_buf, &mut staged).unwrap();
        flat.len()
    });

    // Shorter-lived stack copy of the schema decoding longer-lived flat data (decoupled `'s` vs `'de`).
    let borrowed: TupleRecord<'_> = {
        let mut short_schema_buf = [0u8; 2048];
        short_schema_buf[..schema_len].copy_from_slice(&schema_buf[..schema_len]);
        let short_schema = SchemaView::from_bytes_validated(&short_schema_buf[..schema_len]).unwrap();
        let long_flat = Flat::from_bytes_validated(&flat_buf[..flat_len]).unwrap();
        assert_zero_alloc(|| from_val_with_schema_view(short_schema, 3, long_flat.root()).unwrap())
    };
    assert_eq!(borrowed, rec);

    // Unknown nested wire tag `{1: 99, 777: [1, 2, {"nested": "ignored"}], 3: true}` skipped in 1 pass.
    let mut unk_wire = [0u8; 128];
    let mut enc = Encoder::from_slice(&mut unk_wire);
    enc.tagged(|t| {
        t.field_u64(1, 99)?;
        t.field(777, |e| {
            e.list(|e| {
                e.u64(1)?;
                e.u64(2)?;
                e.map(|m| {
                    m.bytes(b"nested")?;
                    m.bytes(b"ignored")
                })
            })
        })?;
        t.field_bool(3, true)
    })
    .unwrap();
    let unk_bytes = enc.finish_slice();

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    struct AutoTiny {
        a: u32,
        #[serde(default)]
        b: Option<u32>,
        c: bool,
    }
    let decoded_unk: AutoTiny = assert_zero_alloc(|| from_wire_zero_copy(unk_bytes).unwrap());
    assert_eq!(
        decoded_unk,
        AutoTiny {
            a: 99,
            b: None,
            c: true
        }
    );
}

#[test]
fn unsorted_flat_last_wins_chunked_rejection_and_depth_limit() {
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    struct Pair<'a> {
        a: u32,
        b: &'a str,
    }

    // Build unsorted Flat TAGGED `{1: 1, 2: "old", 1: 9, 2: "new"}` on stack slices.
    let mut flat_buf = [0u8; 256];
    let mut staged = [StagedSlot::Inline(0); 32];
    let mut b = Builder::new(
        SliceStorage::new_aligned(&mut flat_buf).unwrap(),
        SliceStaged::new(&mut staged),
    );
    b.begin_tagged().unwrap();
    b.u64(1).unwrap();
    b.u64(1).unwrap();
    b.u64(2).unwrap();
    b.bytes(b"old").unwrap();
    b.u64(1).unwrap();
    b.u64(9).unwrap();
    b.u64(2).unwrap();
    b.bytes(b"new").unwrap();
    b.end().unwrap();
    let flat_bytes = b.finish_storage().unwrap().into_written();

    let pair: Pair<'_> = assert_zero_alloc(|| from_flat_zero_copy(flat_bytes).unwrap());
    assert_eq!(pair, Pair { a: 9, b: "new" });

    // Chunked bytes in wire mode return `SerdeError::Unsupported` cleanly without allocation.
    let chunked = [op::TAGGED, 1, 1, 2, op::BYTES_CHUNKED, 0x81, b'x', op::BREAK, op::BREAK];
    assert_eq!(
        from_wire_zero_copy::<Pair<'_>>(&chunked),
        Err(SerdeError::Unsupported)
    );

    // Depth exhaustion returns DepthLimit cleanly without heap allocation.
    #[derive(Debug, PartialEq)]
    struct DeepList;
    impl<'de> Deserialize<'de> for DeepList {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = DeepList;
                fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str("nested list")
                }
                fn visit_u64<E>(self, _: u64) -> Result<DeepList, E> {
                    Ok(DeepList)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<DeepList, A::Error> {
                    while seq.next_element::<DeepList>()?.is_some() {}
                    Ok(DeepList)
                }
            }
            d.deserialize_any(V)
        }
    }

    let mut deep = [0u8; 160];
    let d = fval::DEFAULT_MAX_DEPTH + 4;
    for i in 0..d {
        deep[i] = op::LIST;
    }
    deep[d] = 1;
    for i in 0..d {
        deep[d + 1 + i] = op::BREAK;
    }
    let total = 2 * d + 1;
    assert_eq!(
        assert_zero_alloc(|| from_wire_zero_copy::<DeepList>(&deep[..total])),
        Err(SerdeError::Fval(fval::Error::DepthLimit))
    );
}

#[test]
fn nostd_unsorted_large_struct_last_wins_and_dag_guard_zero_alloc() {
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    struct Pair<'a> {
        a: u32,
        b: &'a str,
    }

    // Build an unsorted TAGGED container with 4,000 duplicate entries in stack/heapless buffer:
    // verifies O(N) backward-scan last-wins without quadratic blowup or heap allocation.
    let mut flat_buf = vec![0u8; 64 * 1024];
    let mut staged = vec![StagedSlot::Inline(0); 8200];
    let flat_bytes = {
        let mut b = Builder::new(
            SliceStorage::new_aligned(&mut flat_buf).unwrap(),
            SliceStaged::new(&mut staged),
        );
        b.begin_tagged().unwrap();
        for i in 0..2000u64 {
            b.u64(1).unwrap();
            b.u64(i).unwrap();
            b.u64(2).unwrap();
            b.bytes(b"stale").unwrap();
        }
        b.u64(1).unwrap();
        b.u64(777).unwrap();
        b.u64(2).unwrap();
        b.bytes(b"final").unwrap();
        b.end().unwrap();
        b.finish_storage().unwrap().into_written().len()
    };
    let slice = &flat_buf[..flat_bytes];
    let start = std::time::Instant::now();
    let pair: Pair<'_> = assert_zero_alloc(|| from_flat_zero_copy(slice).unwrap());
    let elapsed = start.elapsed();
    assert_eq!(
        pair,
        Pair {
            a: 777,
            b: "final"
        }
    );
    assert!(
        elapsed.as_secs_f64() < 0.5,
        "unsorted zero-copy struct took too long: {elapsed:?}"
    );

    // Build an unsorted MAP container with both numeric tag keys and field-name string keys.
    let mut map_buf = [0u8; 512];
    let mut map_staged = [StagedSlot::Inline(0); 32];
    let map_len = {
        let mut b = Builder::new(
            SliceStorage::new_aligned(&mut map_buf).unwrap(),
            SliceStaged::new(&mut map_staged),
        );
        b.begin_map().unwrap();
        b.u64(1).unwrap();
        b.u64(10).unwrap();
        b.bytes(b"a").unwrap();
        b.u64(99).unwrap();
        b.bytes(b"b").unwrap();
        b.bytes(b"first").unwrap();
        b.u64(2).unwrap();
        b.bytes(b"last").unwrap();
        b.end().unwrap();
        b.finish_storage().unwrap().into_written().len()
    };
    let map_pair: Pair<'_> = assert_zero_alloc(|| from_flat_zero_copy(&map_buf[..map_len]).unwrap());
    assert_eq!(
        map_pair,
        Pair {
            a: 99,
            b: "last"
        }
    );

    // DAG shared slice blow-up is caught in zero-alloc mode with zero heap allocations.
    #[derive(Debug, PartialEq)]
    struct DagStrList;
    impl<'de> Deserialize<'de> for DagStrList {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = DagStrList;
                fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str("seq of borrowed strs")
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<DagStrList, A::Error> {
                    while let Some(s) = seq.next_element::<&'de str>()? {
                        core::hint::black_box(s);
                    }
                    Ok(DagStrList)
                }
            }
            d.deserialize_seq(V)
        }
    }

    let mut words: Vec<u32> = vec![0x6161_6161; 16_384];
    words.push(0);
    words.push(16_384);
    words.push(65_536);
    words.extend(std::iter::repeat_n(0xD600_0003, 100));
    words.push(0xC000_0064);
    let dag_bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(
        assert_zero_alloc(|| from_flat_zero_copy::<DagStrList>(&dag_bytes)),
        Err(SerdeError::Fval(fval::Error::ItemLimit))
    );
}
