# fval — Framed Values

Minimal binary framing for structured values, with detached schemas.

This is inspired and based on CBOR, Protobuf, FlatBuffers and FlexBuffers - but focused only on 
framing, i.e. defining the boundaries between values and the layout - without attempting to 
encode the type of the value unless needed for framing.

The result is more compact (less memory/flash) and easier to parse, with 1..2 bits per value
overhead and smaller representation for most values.  

See [SPEC.md](SPEC.md) for the wire (`fval2`) and aligned flat-buffer (`fval4`) specification, [alternatives.md](alternatives.md) for encoding trade-offs, and [BENCHMARKS.md](BENCHMARKS.md) for measured throughput and footprint.

## Repository Layout

no-std Rust is used for critical code - the source of this project is ESP32 and GPU Rust code.

- `crates/fval` — Reference `no_std`, zero-dependency Rust codec (`wire`, `wire_index`, `flat`, `path`, `schema`, `compat`, optional `cbor`)
- `crates/frpc` — Mesh-neutral `#![no_std]` RPC contracts (`status`, `envelope`, `call`, `spec`, `fields`, `hook`) and zero-copy pooled `PacketPool` / `PacketLink` / `RxStreamChunk` abstractions
- `crates/fval-schema` — Canonical binary schema descriptors (`schema.fval`) with 2-way `.proto`, Protobuf descriptor, JSON, and CBOR interop
- `crates/fval-convert` — Schema-driven and untyped 2-way format conversion (JSON, Protobuf wire, RFC 8949 CBOR, Serde) centered on `fval::flat`
- `crates/fval-gen` — Schema/code generator (`fval-gen`) for Protobuf, JSON Schema, `tools.json`, C/Rust structs, and service dispatchers
- `crates/cel` — `micro-cel`, a minimal `no_std` CEL evaluator operating directly on `fval` wire, indexed wire, and flat buffers
- `include/framed.h` — Freestanding C11 header-only codec for `fval2` wire framing

## Build & Test

```sh
cargo test --workspace
cargo check -p fval --no-default-features
cargo test -p fval --features cbor --all-targets
cargo check -p frpc --no-default-features
cargo test -p frpc --all-features --all-targets
cargo check -p micro-cel --no-default-features
cargo test -p micro-cel --all-features
```
