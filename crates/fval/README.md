# `fval` — Framed Values

`fval` is the reference `no_std`, zero-dependency Rust implementation of the **Framed Values** specification ([SPEC.md](../../SPEC.md)).

It provides two losslessly interconvertible representations over a minimal set of hardware primitives (`u64`, `i64`, `f32`/`f64`, `bool`, raw `bytes`, `NONE`) and five structural containers (`LIST`, `SET`, `MAP`, `TAGGED`, `VEC`):

- **`fval::wire` (Part 1):** Compact little-endian wire framing (`128/80/16` + 32 extensions: `0..127` inline `uint`, `0..79 B` inline `bytes`, `-1..-16` inline `negint`, argument-free extensions, streaming validation, and deterministic canonical signing bytes).
- **`fval::wire_index`:** Optional detached O(1) Murmur3-32 hash index for Part 1 wire buffers (`WIRE_HASH_U16`) supporting transparent lookup via `IndexedWire`.
- **`fval::flat` (Part 2):** Single-buffer, 4-byte-word / 8-byte-aligned, position-independent inline-directory format built in one bottom-up pass for O(1) index/dense lookup, O(log N) binary search, and zero-copy IPC/shared-memory/GPU access.
- **`fval::path`:** Zero-allocation `PathStep` navigation (`Index`, `Tag`, `Key`, `Has`) over Part 1 indexed wire and Part 2 flat buffers.
- **`fval::schema`:** Minimal self-encoded binary schema descriptors (aligning with `proto3` syntax) for schema-driven transcoding.
- **`fval::envelope` / `fval::call`:** Generic framed service envelope and component call wire codecs.
- **`fval::compat`:** Fluent fixed-buffer `Writer`/`Reader` and tag-lookup helpers (`get`, `get_uint`, `get_int`, `get_bool`, `get_bytes`).

For 2-way conversion between Part 2 `flat` (or Part 1 `wire`) and **JSON**, **Protobuf binary**, **RFC 8949 CBOR**, and **Serde**, see the companion crate [`../fval-convert`](../fval-convert).

## Features

| Feature | Default | Description |
|---|---:|---|
| `alloc` | yes | `Vec`-backed `wire::Encoder`, `flat::Builder::new_vec`, `flat::from_wire_value`, and `flat::from_wire_root`. Disable with `--no-default-features` for pure stack/slice `no_std`. |
| `std` | no | Implies `alloc`. |
| `cbor` | no | Zero-dependency preserved definite-CBOR subset codec (`fval::cbor`) with direct `push_to_flat` conversion and benchmark comparisons (`tests/cbor_compare.rs`). Not compiled or linked unless enabled. |

## Quick Example

```rust
use fval::flat::{self, Flat};
use fval::path::PathStep;
use fval::wire::{Decoder, Encoder};

// Encode Part 1 compact wire bytes (TAGGED { 1: 42, 5: -68 })
let mut enc = Encoder::to_vec();
enc.begin_tagged().unwrap();
enc.u64(1).unwrap();
enc.u64(42).unwrap();
enc.u64(5).unwrap();
enc.i64(-68).unwrap();
enc.end().unwrap();
let wire_bytes = enc.finish_vec();

// Convert Part 1 -> Part 2 aligned flat buffer for O(log N) / O(1) lookup
let flat_bytes = flat::from_wire_value(&wire_bytes).unwrap();
let flat = Flat::from_bytes(&flat_bytes).unwrap();
let rssi = flat
    .root()
    .eval_path(&[PathStep::Tag(5)])
    .unwrap()
    .unwrap()
    .as_i64()
    .unwrap();
assert_eq!(rssi, -68);

// Round-trip Part 2 -> Part 1 (byte-for-byte identical)
let mut rt = Encoder::to_vec();
flat.to_wire(&mut rt).unwrap();
assert_eq!(rt.finish_vec(), wire_bytes);
```

## Testing

```sh
cargo test -p fval --all-targets
cargo check -p fval --no-default-features
cargo test -p fval --release --features cbor --test cbor_compare -- --nocapture
```
