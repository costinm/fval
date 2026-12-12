# Benchmarks & Footprint

Non-normative performance and size measurements for the `128/80/16` Part 1 (`fval2`) layout (`include/framed.h` / `fval::wire`) and root-footer Part 2 (`fval4` / `fval::flat`).

---

## C11 Wire Codec (`include/framed.h`) vs. Power-of-2 `bswap` CBOR

Measured with `gcc -O2` on `x86_64`, and `-Os` `.text` size across Xtensa, RV32, and `x86_64`:

- **Wire size:** `17%` smaller on a 30-field tagged struct (`85 B` vs. `102 B`), `43%` smaller on a 100-element `uint` `0..99` array (`102 B` vs. `178 B`), and identical (`42 B`) on a 6-field RPC envelope with a 23 B string and `-73`.
- **`.text` size (`-Os`):** `fval_next` with canonical minimal-width checks and all 15 token kinds (`UINT`/`NEG`/`BYTES`/`CHUNKED`/`VEC`/`F32`/`F64`/`BOOL`/`NONE`/`EOM`/`BREAK`/4 containers) is `742 B` on Xtensa, `854 B` on RV32, and `1,100 B` on `x86_64` (full `fval_next + fval_skip + fval_get` across `TAGGED`/`MAP`/`LIST`: `1,714 B` Xtensa, `2,124 B` RV32, `2,620 B` `x86_64`; a minimal `bswap` `cbor_next` without `VEC`/`CHUNKED`/`EOM` is `380 B` / `424 B` / `469 B`).
- **C runtime note:** Full `fval_get` in `include/framed.h` allocates a 64-entry skip stack per skipped field and handles `TAGGED`/`MAP`/`LIST` dispatch (`311.7 ns` vs. `129.5 ns` on a minimal `maj 5` CBOR `get(28)`); random-access lookups on hot paths should use Part 2 (`fval4`), where `fval4` is an order of magnitude faster.

---

## Rust Reference Crate (`fval`) vs. Preserved Definite-Length CBOR

Command: `cargo test -p fval --release --features cbor --test cbor_compare -- --nocapture` (81 B nested mesh envelope, 20,000 iterations):

- **Nested tag lookup (`5 -> 17`):** `fval::wire` is **1.14×** faster than the preserved CBOR codec (`4.03 ms` vs. `4.58 ms`), and `fval::flat` (`fval4`) is **8.4×** faster (`0.55 ms`).
- **Zero-alloc conversion to Part 2 `flat` (`fval4`, unsorted default):** `fval::wire -> flat` is **1.59×** faster than `cbor -> flat` (`9.34 ms` vs. `14.82 ms`).
- **`fval4` unsorted default vs. sorted build:** **1.48×–2.87×** faster (`528 ns` vs. `782 ns` on RPC 5+6 tags; `1.13 µs` vs. `3.21 µs` on 32-key `MAP`; `276 ns` vs. `617 ns` direct `Builder` `MAP 8`).
- **Full skip/validate:** `fval::wire::skip` (`3.43 ms`) vs. unvalidated CBOR structural skip (`2.37 ms`), with `wire::skip` additionally validating canonical minimal-width integers, key kinds, container parity, and `EOM` scoping (Normal profile; `validate_canonical()` enforces Distinguished profile rules).

---

## Part 2 Hash Index vs. Binary Search & Linear Scan

Command: `cargo test -p fval --release --test hash_index -- --nocapture` (scrambled string-keyed `MAP`s, `key_NNNNN_payload_tag -> u64`):

| Entries (`N`) | Data (B) | `HASH_IDX_U16` (B/entry) | `HASH_IDX_U32` (B) | Hit Linear / Bin / `U16` / `U32` (ns) | Miss Bin / `U16` / `U32` (ns) | Build `U16` vs. Sort (µs) |
|---:|---:|---:|---:|---|---|---|
| `16` | `516` | `92` (`5.8`) | `156` | `127.3` / `52.3` / **`42.3`** / `43.2` | `36.7` / **`23.7`** / `23.9` | **`1.2`** vs. `4.0` |
| `64` | `2052` | `284` (`4.4`) | `540` | `360.9` / `71.3` / **`38.5`** / `39.3` | `50.9` / **`24.5`** / `25.2` | **`3.6`** vs. `22.7` |
| `256` | `8196` | `1052` (`4.1`) | `2076` | `1253.3` / `89.9` / **`41.5`** / `42.2` | `66.0` / **`26.3`** / `26.7` | **`15.4`** vs. `124.4` |
| `1024` | `32772` | `4124` (`4.0`) | `8220` | `4711.7` / `108.4` / **`43.0`** / `44.1` | `80.9` / `29.8` / **`29.5`** | **`64.8`** vs. `635.3` |

---

## Detached Part 1 (`fval2`) Wire Hash Index vs. Linear Scan & Part 2 Hash

Command: `cargo test -p fval --release --test wire_index -- --nocapture` (string-keyed `MAP`s, `key_NNNNN -> u64`, 100k lookups per point):

| Entries (`N`) | `fval2` wire (B) | `WIRE_HASH_U16` (B) | Wire Linear (ns) | `WIRE_HASH_U16` (ns) | `fval4` `U16` / `U32` (ns) | `U16` Speedup |
|---:|---:|---:|---:|---:|---:|---:|
| `16` | `187` | `100` | `235.1` | **`39.1`** | `37.3` / `37.9` | **`6.0×`** |
| `64` | `811` | `292` | `907.1` | **`46.5`** | `38.7` / `38.9` | **`19.5×`** |
| `256` | `3307` | `1060` | `3487.7` | **`43.1`** | `39.7` / `40.0` | **`80.9×`** |
| `1024` | `13291` | `4132` | `13641.6` | **`41.9`** | `41.4` / `41.3` | **`325.2×`** |
