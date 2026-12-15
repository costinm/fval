# Framed Values Specification (`fval`)

## Rationale

Most binary data formats fall into two camps:

- **Self-describing TLV formats (CBOR, MessagePack, JSON)** spend header bits trying to convey schema semantics on the wire (`text` vs. `bytes`, semantic tags, null/bool/float encodings), yet still require an out-of-band schema for enums, bitmasks, timestamps, IPv6 addresses, UUIDs, field names, and fixed-layout structs. Mixing partial schema information into the wire framing complicates decoders, shrinks inline integer ranges, and encourages ad-hoc "subset" parsers that diverge from the standard. Protobuf also includes small schema information on the wire.
- **Schema-only binary formats (Protobuf, FlatBuffers, C structs)** are compact or directly addressable, but either require a schema to inspect a message (Protobuf) or optimize only for in-memory random access at the expense of wire size and streaming (FlatBuffers).

**Framed Values (`fval`)** separates *framing* from *schema*, focusing on how values are delimited in a compact packet or in aligned memory. The compact format (`fval2`) is close to CBOR and Protobuf—without schema types on the wire—while the aligned format (`fval4`) is similar to FlatBuffers—preserving structure (`LIST`, `SET`, `MAP`, `TAGGED`, `VEC`) and relying on an optional detached schema for higher-level typing:

1. **Part 1 — `fval2` Compact Framed Wire:** A compact little-endian wire framing for network packets, flash storage, and canonical signing.
2. **Part 2 — `fval4` Aligned Flat Buffer:** A single-buffer, 4-byte-aligned (8-byte-aligned for 8-byte primitives), pointer-free inline-directory layout built in one bottom-up pass. It supports O(1) indexed/dense access, O(log N) word-compare binary search on `TAGGED` structs, relocatable subtrees, and shared-memory/IPC/GPU zero-copy reads without rewriting offsets.
3. **Part 3 — Minimal Binary Schema:** Optional schema descriptors (authored in standard `proto3` syntax and self-encoded in `fval`) supplying field names, `string` vs. `bytes`, enums, Protobuf wire flavors, and RFC 8949 CBOR semantic tags for lossless 2-way conversion across JSON, Protobuf, CBOR, and host object models.

Every leaf in Parts 1 and 2 is one of the minimal hardware/register primitives—**unsigned integer** (`uint`, `0..2^64 - 1`), **negative integer** (`negint`, `-2^63..-1`), **IEEE-754 float** (`f32`/`f64`), **boolean** (`false`/`true`), or **raw byte slice**—plus **`NONE`** and five structural containers: two **fixed-order** (**`LIST`**, **`VEC`**) and three **reorderable** (**`TAGGED`**, **`MAP`**, **`SET`**). Keeping register primitives distinct from raw bytes preserves both direct register loads (`u32`/`u64`/`i32`/`i64`/`f32`/`f64`) and a **deterministic, schema-free 2-way bijection between Part 1 and Part 2**.

Note that the `uint` and `negint` distinction is retained solely for framing and sign-extension into machine registers and wider integer types; similarly, dedicated extension codes for `bool` and `f32`/`f64` exist for pragmatic register loading and conversion rather than rich schema typing.

---

## 1. Part 1: Compact Wire Framing (`128 / 80 / 16` + 32 Extensions, LE)

```text
1-Byte Header Partition (zero wasted space; 6 reserved slots inside 0xE0..0xFF):
  0x00..0x7F (128) : inline uint    0..127   (bit 7 == 0; single sign-bit check b < 0x80)
  0x80..0xCF ( 80) : inline bytes   0..79 B  (len = b & 0x7F; fits 64 B Ed25519 signatures)
  0xD0..0xDF ( 16) : inline negint -1..-16   (val = -1 - (b & 0x0F); small error codes)
  0xE0..0xEB ( 12) : multi-byte LE primitives (UINT_1/2/4/8, NEG_1/2/4/8, BYTES_1/2/4, BYTES_CHUNKED)
  0xEC..0xEF (  4) : reserved
  0xF0..0xFF ( 16) : core structural extensions around 0xFF BREAK (4 reserved at 0xF6, 0xFB..0xFD)
```

| Band | Byte Range | Meaning | Inline 1-Byte | Multi-Byte (`0xE0..0xEB`, LE) |
|---|---|---|---|---|
| **Uint** | `0x00..0x7F` | **Unsigned int** (`0..2^64 - 1`) | **`0..127`** (also 127 one-byte field tags `1..127` in `TAGGED`) | `0xE0`=`u8` (`128..255`), `0xE1`=`u16`, `0xE2`=`u32`, `0xE3`=`u64` LE (**canonical minimal width required**) |
| **Bytes** | `0x80..0xCF` | **Raw byte slice** (`len` bytes follow) | **`0..79 B`** (`0x80` = empty; 32 B keys and 64 B signatures fit in 1 header byte) | `0xE8`=`u8` (`80..255 B`), `0xE9`=`u16`, `0xEA`=`u32`, `0xEB`=chunked definite byte slices until `0xFF` `BREAK` (no nested `0xEB`) |
| **Negint** | `0xD0..0xDF` | **Negative int (`-1 - arg`, i.e. `~arg`)** | **`-1..-16`** (`arg = b & 0x0F`) | `0xE4`=`-17..-256`, `0xE5`=`-257..-65536`, `0xE6`=`u32`, `0xE7`=`u64` LE (**`arg < 2^63`**, down to `-2^63`; `arg >= 2^63` rejected) |
| **Ext** | `0xE0..0xFF` | **32 extensions** | `0xE0..0xEB` (multi-byte primitives), `0xEC..0xEF` (4 reserved), `0xF0..0xFF` (16 core structural extensions) | — |

### 1.1 Extensions (`0xE0..0xFF`)

| Code | Name | Meaning |
|---:|---|---|
| `0xE0..0xE3` | **`UINT_1/2/4/8`** | `1 / 2 / 4 / 8 B` LE unsigned int (`>= 128`, `> 255`, `> 65535`, `> 2^32 - 1`) |
| `0xE4..0xE7` | **`NEG_1/2/4/8`** | `1 / 2 / 4 / 8 B` LE negative int `-1 - arg` (`arg >= 16`, `arg < 2^63`) |
| `0xE8..0xEA` | **`BYTES_1/2/4`** | `1 / 2 / 4 B` LE byte length (`>= 80`, `> 255`, `> 65535`) followed by raw bytes |
| `0xEB` | **`BYTES_CHUNKED`** | Definite byte chunks (`0x80..0xCF` or `0xE8..0xEA`) terminated by `0xFF` `BREAK` (no nested `0xEB`) |
| `0xEC..0xEF` | *(reserved)* | 4 free slots in the `0xEx` band |
| `0xF0` | **`NONE`** | Absent / missing optional field placeholder in positional tuples (distinct from `0x80` `""`, `0x81 0x00` `"\x00"`, and `0x00` `0`; maps 1:1 to Part 2 `NONE` `0xDB00_0000`) |
| `0xF1` | **`LIST`** | Fixed-order heterogeneous sequence `[v0, v1, ...]` (closed by `0xFF` `BREAK`). Under a schema (`TYPE_TUPLE`), a fixed-position struct can project field tag `t` onto index `t - 1`, using `NONE` for middle gaps and omitting trailing absent fields |
| `0xF2` | **`SET`** | Reorderable set of unique leaf keys (closed by `0xFF` `BREAK`) |
| `0xF3` | **`MAP`** | Reorderable key-value pairs (bytes, int, or bool keys; closed by `0xFF` `BREAK`) |
| `0xF4` | **`TAGGED`** | **Tagged struct** — reorderable `(tag, value)` sequence whose keys are unsigned integer tags in **`1..2^29 - 1`** (`tag == 0` invalid; matches Protobuf's maximum field number; `1..127` take 1 byte). Maps to Protobuf messages / JSON objects via schema; closed by `0xFF` `BREAK` |
| `0xF5` | **`VEC`** | Fixed-order packed array: `0xF5`, then `stride` (`> 0`) and `count` as framed uints, then `stride × count` raw LE bytes. Maps 1:1 to Part 2 `VEC` (`ext 0x5`) and schema `PACKED` |
| `0xF6` | *(reserved)* | Free core slot (`EXT_REF` lives in Part 2 `fval4` only) |
| `0xF7` | **`F32`** | IEEE-754 binary32 float (`4 B` LE follows; maps 1:1 to Part 2 `FLOAT_SLICE(4)`) |
| `0xF8` | **`F64`** | IEEE-754 binary64 double (`8 B` LE follows; maps 1:1 to Part 2 `FLOAT_SLICE(8)`) |
| `0xF9` | **`FALSE`** | Boolean `false` (1 byte; maps 1:1 to Part 2 `FALSE` `0xDC00_0000`) |
| `0xFA` | **`TRUE`** | Boolean `true` (1 byte; maps 1:1 to Part 2 `TRUE` `0xDD00_0000`) |
| `0xFB..0xFD` | *(reserved)* | 3 free slots in the core `0xFx` block (alignment lives in Part 2 `fval4`, no wire `PAD`) |
| `0xFE` | **`EOM`** | End of Message — closes **all** open containers at root (equivalent to emitting `0xFF` `BREAK` for every open container) |
| `0xFF` | **`BREAK`** | Closes the innermost `LIST`, `SET`, `MAP`, `TAGGED`, or chunked byte sequence (`0xEB`) — **same name and `0xFF` byte as CBOR `BREAK`** |

### 1.2 Conformance Profiles & Validation Rules (`Normal` vs. `Distinguished`)

`fval` separates validation into two explicit conformance profiles so constrained producers and fast decoders need not pay sorting/deduplication cost on every message, while security and signing boundaries have deterministic uniqueness guarantees:

1. **Normal (Unsorted / Fast) Profile:**
   - Enforces all **structural and framing rules** (rules 1–7 below): canonical minimal primitive widths, negative bounds (`arg < 2^63`), valid chunked byte sequences (`0xEB`), valid key kinds, `TAGGED` tag range `1..2^29 - 1`, even key/value parity, valid `VEC` strides/bounds, strict `EOM` scoping, and no reserved opcodes, stray `BREAK`, or truncated inputs.
   - Reorderable containers (`TAGGED`, `MAP`, `SET`) **MAY** appear in arbitrary key order. Normal streaming validators and fast unsorted Part 2 builders skip cross-element duplicate tracking in `O(1)` memory / `O(N)` time.
   - **Duplicate semantics (last-wins):** In **Normal** mode, repeated keys/tags in `TAGGED`, `MAP`, and `SET` overwrite earlier entries (**last value wins**, matching Protobuf); decoders and generated stubs do not allocate `seen` sets or reject duplicates. Only **Distinguished** validation (which requires sorted keys and checks `cur > prev` in `O(1)`), canonical sorting, and hash-index construction reject duplicate keys.
   - **Security requirement:** Normal validation alone **MUST NOT** be used as the basis for signature verification, authorization, policy evaluation over untrusted inputs, or untrusted gateway forwarding.

2. **Distinguished (Strict / Canonical) Profile:**
   - Enforces every **Normal** rule **plus** all strict canonicalization rules (rule 8 below):
     - **No `0xEB` chunked bytes** (definite `BYTES` encoding only).
     - **No `0xFE` `EOM`** (explicit `0xFF` `BREAK` for every open container).
     - **Canonical quiet `NaN`:** Every `NaN` payload in `F32`/`F64` MUST be quiet canonical `NaN` (`0x7FC0_0000` for `F32`, `0x7FF8_0000_0000_0000` for `F64`); alternative `NaN` bit patterns are rejected.
     - **Strictly ascending, duplicate-free keys:** Every `TAGGED`, `MAP`, and `SET` container MUST have keys strictly increasing without duplicates (`prev < cur`, checked in `O(1)` per key while streaming Part 1 or linearly across Part 2 directories):
       - `TAGGED`: strictly ascending unsigned integer tags (`tag > prev_tag`).
       - `MAP` / `SET`: `Neg < Uint < Bytes < Bool` (integers ordered numerically, raw bytes ordered lexicographically by `memcmp`, booleans `false < true`).
   - Part 2 Distinguished validation MUST verify strictly ascending duplicate-free keys across every reachable container (and when `ROOT_FLAG_SORTED` is set, Normal full validation verifies the flag to prevent false-absent binary search results).

**Core Wire Validation Rules:**

1. **Canonical minimal width (Normal & Distinguished):** `uint <= 127` uses `0x00..0x7F`; `bytes len <= 79` uses `0x80..0xCF`; `neg arg <= 15` (`-1..-16`) uses `0xD0..0xDF`. `0xE0..0xEA` width codes `0 / 1 / 2 / 3` (`1 / 2 / 4 / 8 B` LE) MUST satisfy `arg >= min_u8 / 256 / 65536 / 2^32` (`min_u8 = 128` for `UINT_1`, `16` for `NEG_1`, `80` for `BYTES_1`). This guarantees unique canonical bytes for signing and canonical `4`/`8`-byte widths for spilled Part 2 integers.
2. **Negative range (`0xD0..0xDF`, `0xE4..0xE7`) (Normal & Distinguished):** `arg >= 2^63` (`0xE7` with bit 63 set) MUST be rejected; valid negative arguments are `0..2^63 - 1` (`-1 .. -2^63`). Using `-1 - arg` (`~arg`) reuses 100% of the unsigned codec with a single bitwise NOT—no separate sign-extension or `0xFF`-trimming paths.
3. **Chunked bytes (`0xEB`):** Every chunk MUST be a definite-length byte slice (`0x80..0xCF` or `0xE8..0xEA`); nested `0xEB` and non-byte items MUST be rejected (Normal). Chunked bytes are forbidden altogether in Distinguished form.
4. **`TAGGED` range (`0xF4`) (Normal & Distinguished):** Every key MUST be an unsigned int in **`1..2^29 - 1`** (`tag == 0` invalid). In Distinguished validation, tags MUST also be strictly ascending (`tag > prev_tag`).
5. **`MAP` / `SET` keys (Normal & Distinguished):** Allowed keys/elements are integers (`uint`/`negint`), definite raw bytes (or chunked bytes in Normal streaming), and booleans (`FALSE`/`TRUE`); floats (`F32`/`F64`), `NONE`, and containers MUST be rejected as keys or set elements (avoiding `NaN`/`-0.0` equality traps). Because integers, bytes, and booleans are distinct primitive kinds, `1`, `"\x01"`, and `true` never collide. In Distinguished validation, chunked keys are forbidden and keys MUST be strictly ascending and duplicate-free (`Neg < Uint < Bytes < Bool`).
6. **`VEC` (`0xF5`) (Normal & Distinguished):** `1 <= stride <= 2^32 - 1` and `0 <= count <= 2^32 - 1` (each encoded as an unsigned int header), and `stride × count` MUST NOT overflow or exceed the remaining buffer. Alignment is handled by Part 2 (`fval4`), not wire padding.
7. **`EOM` (`0xFE`) scoping (Normal; forbidden in Distinguished):** Valid only to terminate a whole message at root under root-message validation; MUST be rejected inside embedded/standalone subtree values so an inner payload cannot smuggle premature termination of an outer message. When skipping a nested container inside a root message, `0xFE` is left unconsumed so enclosing containers also terminate cleanly.
8. **Canonical quiet `NaN` & sorted uniqueness (Distinguished):** Distinguished validators reject `0xEB`, `0xFE`, non-canonical `NaN` payloads, unsorted keys, and duplicate keys across `TAGGED`, `MAP`, and `SET`.
9. **Implicit root `LIST`:** When message length is framed out of band (packet, record, buffer), an implicit root `LIST` omits the leading `0xF1` and trailing `0xFF`, starting directly at item 0 (tag 1). A top-level sparse `TAGGED` or `MAP` record simply starts with `0xF4` or `0xF3` and ends with `0xFF` `BREAK` (or `0xFE` `EOM`).

### 1.3 Optional Detached Wire Hash Index (`fval2`, `0xDE40_0000`)

When random-access `O(1)` key/tag lookups are desired on a read-only or memory-mapped Part 1 (`fval2`) wire buffer **without** converting to `fval4`, an optional **4-byte-aligned LE Wire Index Block** (`WIRE_INDEX_FOOTER = 0xDE40_0000`, distinct from Part 2's `0xDF...` trailers) may be paired alongside the unmodified wire bytes:

```text
Detached Wire Index Block (4-byte-aligned u32 LE words; wire slice stays unmodified):
[0 .. table_words]                  : Bucket tables in ascending container order
[dir_start .. dir_start + K * 5]    : K container entries × 5 u32 words:
                                        w0=container_off (byte off of 0xF2/0xF3/0xF4),
                                        w1=table_word_off, w2=seed, w3=count,
                                        w4=(ckind:2 | index_kind:4 | hash_algo:4 | bucket_pow2:5 | 0:17)
[N-4 .. N]                          : 4-word trailer:
                                        wire_len | K | total_words (== N) | 0xDE40_0000
```

- **Bucket format `WIRE_HASH_U16`** (`index_kind = 0`, `2 B/bucket` packed 2 per word, open-addressed linear probing, power-of-2 `B >= 2`, load factor `<= 0.75`):
  - `0` = EMPTY, `1..=65535` = `rel_byte_off = entry_off - container_off`.
  - Uses a 1-byte canonical first-byte header pre-filter (`wire[entry_off] == expected_first_byte`) before decoding keys.
  - Containers whose last entry starts `> 65535 B` past `container_off` (or `count > 65535`) are skipped during index construction and transparently fall back to linear scan, while smaller nested/sibling containers are still indexed.
  - **`WIRE_HASH_U16` prerequisites:** Single-root wire stream only (`index_off` stores one root directory offset; nested/single-root containers must use definite-length keys when indexed — chunked byte keys are excluded).
- **Transparent access:** Indexed and unindexed wire readers expose one uniform zero-copy lookup and path-navigation interface whether a detached Wire Index Block is attached or not.
- **Hashing & key rules:** Uses 32-bit Murmur3-x86-32 with domain separation (`seed + kind_tag * 0x9e37_79b9` for `1=Neg(i64 LE)`, `2=Uint(u64 LE)`, `3=Bytes(raw)`, `4=Bool([0|1])`; `TAGGED` tags `1..2^29 - 1` hash in the `Uint` domain). Chunked-byte keys (`0xEB`), invalid key kinds, and duplicate keys/tags MUST be rejected during index construction and full index validation.
- **Zero-heap construction & verification:** Index construction runs in two non-recursive iterative passes (`K = 0` produces a valid 16-byte header/trailer that falls back to linear scan). Full verification walks the wire buffer iteratively, matching every `container_off` in lockstep and proving exact bijection between container entries and non-empty hash buckets (guaranteeing the index cannot hide or spoof entries).

---

## 2. Part 2: Aligned Flat Buffer (Inline Directory)

Alignment trades a modest memory footprint for direct word access and O(1)/O(log N) navigation. Part 2 targets **4-byte (`u32` LE) word slots** inside an 8-byte-base-aligned buffer, with automatic **8-byte alignment** for any out-of-line payload whose byte length is a multiple of 8.

### 2.1 Single-Buffer 1-Pass Bottom-Up Build

Each container's directory is appended inline immediately after the data it references inside one pointer-free buffer:

1. **Build-time scratch stack (discarded on finish):** While encoding, a small stack holds the staged 4-byte directory slots of currently-open containers.
2. **Writing leaves (primitive slot selection & length-driven alignment):**
   - **Unsigned ints:** `0..2^31 - 1` use **`INLINE UINT`** (`0...`, 0 data bytes, native signed 32-bit range). Spilled uints `2^31..2^64 - 1` use **`UINT_SLICE`** (`ext_op = 0x9`, canonical `4` B for `2^31..2^32 - 1` or `8` B for `2^32..2^64 - 1`, 4/8-byte aligned).
   - **Negative ints:** `-2^29..-1` use **`INLINE NEG`** (`111...`, 0 data bytes, native signed 32-bit range). Spilled negatives `-2^63..-2^29 - 1` use **`NEG_SLICE`** (`ext_op = 0x8`, canonical `4` B for `-2^31..-2^29 - 1` or `8` B for `-2^63..-2^31 - 1`, 4/8-byte aligned).
   - **Floats:** **`FLOAT_SLICE`** (`ext_op = 0xA`, `4` B LE `f32` or `8` B LE `f64`, 4/8-byte aligned).
   - **Booleans:** **`FALSE`** (`ext_op = 0xC`, `0xDC00_0000`) / **`TRUE`** (`ext_op = 0xD`, `0xDD00_0000`), 0 data bytes.
   - **Raw byte slices:** `0..3` bytes use **`INLINE_B0..INLINE_B3`** (`ext_op = 0x0..0x3`, 0 data bytes; byte count = `(slot >> 24) & 3`). Slices `>= 4 B` use **`SLICE`** (`10...`, up to `65532 B`; `> 65532 B` uses `WIDE`).
   - **`NONE`:** **`NONE`** (`ext_op = 0xB`, `0xDB00_0000`).
   - **Data-area alignment:** Out-of-line payloads are padded to **8 bytes when `len > 0 && (len & 7) == 0`, otherwise 4 bytes**. Because `sizeof(T)` is a multiple of `alignof(T)` in standard C and Rust ABIs, every 8-byte primitive (`u64`/`i64`/`f64`) and 8-aligned struct lands on an 8-byte boundary automatically without type-specific padding logic.
3. **Closing a container:** By default (`sorted = false`), directory entries are emitted in arrival order; in Distinguished / sorted builds (`sorted = true`), `TAGGED`/`MAP`/`SET` entries are sorted in-place on the scratch stack and duplicates are rejected. Every entry in the directory starting at `dir_word` converts its target word into a **backward relative word distance from the directory start (`rel_words = dir_word - target_word`)**. One 4-byte `CONTAINER DIR` slot referencing `dir_word` is pushed onto the parent frame.
4. **Closing the root:** The **special 4-byte Root Footer** is written at `words[n_words - 1]` (zero extra bytes for container roots, since the root directory immediately precedes the footer; scalar/`WIDE` roots emit the normal root slot at `words[n_words - 2]` with `base_word = n_words - 2`, followed by `0xDF...` `ROOT_SLOT_AT_PREV`). The scratch stack is discarded.

**Why backward relative word distances from directory start (`target_word = dir_word - rel_words`):**
- **Zero-patch in-place sorting:** Swapping entries inside a `TAGGED`, `MAP`, or `SET` directory is a raw 4-byte / 8-byte word swap—offsets never change when entries move, and sorting can never overflow 14-bit `rel_words`.
- **Position-independent subtrees:** Any self-contained subtree can be `memcpy`'d to any 4-byte-aligned (or 8-byte-aligned, preserving 8-byte leaf alignment) offset in another Part 2 buffer with zero offset rewriting. *(Signing is always done on Part 1, never Part 2.)*
- **Acyclic by construction:** Every non-empty directory reference satisfies `0 < rel_words <= dir_word` and `target_end <= dir_word * 4` (empty containers with `count == 0` use `rel_words == 0`). Cycles are mathematically impossible; full-tree walkers over untrusted buffers still enforce a finite visited-node budget against overlapping DAG subtrees.
- **Distance limit, not buffer limit:** The 14-bit word distance reaches `64 KiB` (`16383 × 4 B`) backward from `dir_word`, independent of directory length; larger buffers with local subtrees need no `WIDE` descriptors.

### 2.2 Unified 4-Byte (`u32` LE) Slot Encoding

Every directory entry is **one 4-byte `u32` LE word** (`4 B/item` in `LIST`/`SET`, `8 B/pair` `[key_slot, val_slot]` in `MAP`/`TAGGED`):

```text
32-Bit Aligned Slot (u32 LE, inside directory starting at `base_word = dir_word`, or `base_word = word_idx` for root `ROOT_SLOT_AT_PREV`):
  bit  31      == 0    : INLINE UINT   — 31-bit signed int32 unsigned range (0 .. +2,147,483,647)
  bits 31..30  == 10   : SLICE         — raw bytes >= 4 B: 14-bit rel_words (bits 29..16 -> base_word - rel_words)
                                       + 16-bit byte_len (bits 15..0 -> 4..65532 B; >65532 uses WIDE)
  bits 31..28  == 1100 : CONTAINER DIR — 2-bit  ckind     (bits 27..26: 0=LIST, 1=SET, 2=MAP, 3=TAGGED)
                                       + 14-bit rel_words (bits 25..12 -> dir_word = base_word - rel_words; 0 iff count==0)
                                       + 12-bit count     (bits 11..0  -> 0..4095 items or pairs)
  bits 31..28  == 1101 : EXTENSION     — 4-bit  ext_op    (bits 27..24)
                                       + 24-bit payload   (INLINE_B0..B3 for 0..3; refs/primitives for 4..A; NONE/FALSE/TRUE for B..D)
  bits 31..29  == 111  : INLINE NEG    — 29-bit signed int32 (-536,870,912 .. -1; bit-for-bit two's-complement int32_t)
```

```text
Special 4-Byte Root Footer (u32 LE, always at `words[n_words - 1]` of the buffer/trailer):
  bit  23          : SORTED flag (1 = entire message sorted & duplicate-free; 0 = unsorted)
  bit  22          : INDEXED flag on 0xDF trailer (1 = Index Block attached; reserved 0 on 0xC)
  bits 31..28 == C : CONTAINER root (0 extra bytes — directory immediately precedes footer):
                       bits 27..26 = ckind (0=LIST, 1=SET, 2=MAP, 3=TAGGED)
                       bits 25..24, 22..20 = reserved (0)
                       bits 19..0  = count (0..1,048,575; dir_word = footer_word - stride * count)
  bits 31..24 == DF: ROOT_SLOT_AT_PREV / INDEX_TRAILER:
                       bit 22 == 0: non-container / WIDE root; ordinary 32-bit root slot at `words[n_words - 2]` (`bits 21..0 = 0`, `n_words >= 2`)
                       bit 22 == 1: appended Index Block trailer (`bits 21..0 = 0`; see §2.6)
```

**Message-level sorting & lookup for `TAGGED`, `MAP`, and `SET`:**
- **Self-describing `ROOT_FLAG_SORTED` (bit 23):** Wrapping a Part 2 buffer reads bit 23 directly from the final 4 bytes without scanning the buffer; lookup operations use binary search when `sorted == true` and `count > 8`. For untrusted buffers, callers **MUST** run full structural validation before lookups (under Normal validation, if bit 23 is set it MUST still be verified across every reachable container; under Distinguished validation, sorted unique ordering MUST be verified across every reachable container), preventing a forged `SORTED` flag from causing false-absent lookups.
- **Unsorted by default (fast build):** Builders may skip sorting on `TAGGED`, `MAP`, and `SET` (`sorted = false`, bit 23 = `0`), avoiding heapsort overhead for stubs and ordinary IPC.
- **Small directories (`<= 8` entries):** Lookups always scan linearly when `count <= 8` (faster on L1 cache than binary search and works identically on both sorted and unsorted buffers).
- **Message-level in-place sort:** Sorting every reachable `TAGGED`, `MAP`, and `SET` directory in a Part 2 buffer in place via raw word swaps requires zero offset patching (because `rel_words` is relative to `dir_word`), rejects duplicate keys, and sets `ROOT_FLAG_SORTED` (bit 23) in `words[n_words - 1]`:
  1. **`TAGGED` (`ckind = 3`):** Strictly ascending `u32` tags in `1..2^29 - 1`.
  2. **`MAP` (`ckind = 2`) and `SET` (`ckind = 1`):** Integers first (`NEG_SLICE < INLINE NEG < INLINE UINT < UINT_SLICE`), then bytes (lexicographic `memcmp`), then booleans (`FALSE < TRUE`).
- Re-encoding a `sorted = true` Part 2 buffer produces **Distinguished (canonical) Part 1 wire**.

### 2.3 Extension Opcodes (`1101`, `ext_op = 0x0..0xF`)

For data-referenced extensions (`0x4`, `0x5`, `0x8`..`0xA`), `bits 23..14` hold 10-bit `sub_flags` (or `byte_len` = `4`/`8` for spilled primitives) and `bits 13..0` hold 14-bit backward `rel_words` (`desc_word = base_word - rel_words`). `WIDE` (`0x6`) has no `sub_flags` and uses all 24 bits (`bits 23..0`) for backward `rel_words` (`1..16,777,215` words = `64 MiB`, enabling `> 5.5M` `WIDE` slots per container). Internal offsets inside descriptors are 32-bit backward words relative to `desc_word`, preserving subtree relocatability.

| `ext_op` | Name | Payload / Inline Struct at `base_word - rel_words` | Purpose |
|---:|---|---|---|
| `0x0` | **`INLINE_B0`** | `0` bytes (`0xD000_0000`) | Empty byte slice `""` (`0` data bytes) |
| `0x1` | **`INLINE_B1`** | `b0` in `bits 7..0` | Any 1-byte slice (`0` data bytes) |
| `0x2` | **`INLINE_B2`** | `b0, b1` in `bits 15..0` | Any 2-byte slice (`0` data bytes) |
| `0x3` | **`INLINE_B3`** | `b0, b1, b2` in `bits 23..0` | Any 3-byte slice (`0` data bytes) |
| `0x4` | **`EXT_REF`** | `ExtRef` (**12 B** = 3 words): `{ buf_id: u32, off: u32, len: u32 }` | External buffer / arena / flat C-ABI struct / flash-extent reference (`sub_flags`: `0`=raw bytes, `1`=aligned sub-flat, `2`=packed elements, `3`=schema-mapped flat C-ABI struct). **Round-trip exception:** `EXT_REF` is local-only, so converting Part 2 -> Part 1 fails with `Unsupported` unless resolved via an external buffer table |
| `0x5` | **`VEC`** | `VecDesc` (**12 B** = 3 words): `{ data_rel_words: u32, count: u32, stride: u32 }` | Fixed-order packed array (`i32[]`, `f32[]`, flat fixed structs) -> O(1) element indexing with full `u32` `count`/`stride` parity with Part 1 `0xF5` `VEC` |
| `0x6` | **`WIDE`** | `WideDesc` (**12 B** = 3 words): `{ kind_flags: u32, rel_words: u32, len_or_cnt: u32 }` (`24-bit` slot `rel_words`, `bits 23..0`) | Backward distance `> 64 KiB`, slice `> 65532 B`, or containers with `> 4095` items/pairs |
| `0x7` | *(reserved)* | — | Reserved extension slot |
| `0x8` | **`NEG_SLICE`** | `bits 23..14` = `4`/`8`, `bits 13..0` = `rel_words` to `i32`/`i64` LE | Spilled negative ints (`-2^63..-2^29 - 1`), 4/8-byte aligned |
| `0x9` | **`UINT_SLICE`** | `bits 23..14` = `4`/`8`, `bits 13..0` = `rel_words` to `u32`/`u64` LE | Spilled unsigned ints (`2^31..2^64 - 1`), 4/8-byte aligned |
| `0xA` | **`FLOAT_SLICE`** | `bits 23..14` = `4`/`8`, `bits 13..0` = `rel_words` to `f32`/`f64` LE | IEEE-754 `f32`/`f64`, 4/8-byte aligned |
| `0xB` | **`NONE`** | `0xDB00_0000` | Absent optional field |
| `0xC` | **`FALSE`** | `0xDC00_0000` | Boolean `false` (matches Part 1 `0xF9`) |
| `0xD` | **`TRUE`** | `0xDD00_0000` | Boolean `true` (matches Part 1 `0xFA`) |
| `0xE` | *(reserved)* | — | Reserved extension slot |
| `0xF` | **`ROOT_SLOT_AT_PREV`** | `0xDF00_0000 \| flags` (`bit 23 = SORTED`, `bit 22 = INDEXED`) | **Root-footer-only** (`words[n_words - 1]`) for non-container / `WIDE` roots (`bit 22 == 0`, root slot at `words[n_words - 2]`) or appended Index Block trailers (`bit 22 == 1`); **invalid** inside any inner directory |

### 2.4 Worked Example (`72 B` Total: Data + Directory, Relocatable)

Encoding `TAGGED { 1: 42, 2: ["a", "bb", 99], 5: {"host": "esp32c6", "port": 5227} }`:

```text
Offset (B) | Word | Contents (all 4-byte aligned, backward distances relative to dir_word)
-----------+------+------------------------------------------------------------------------
0x00       |  0   | [LIST dir, 3×4 B = 12 B at words 0..2, dir_word = 0]:
           |  0   |   [0] INLINE_B1("a")                  (0xD1000061, len=1 -> "a")
           |  1   |   [1] INLINE_B2("bb")                 (0xD2006262, len=2 -> "bb")
           |  2   |   [2] INLINE_UINT(99)                 (0x00000063        -> 99)
0x0C       |  3   | "host"                                (4 B -> word 3)
0x10       |  4   | "esp32c6\0"                           (7 B padded to 4 B -> words 4..5)
0x18       |  6   | "port"                                (4 B -> word 6)
0x1C       |  7   | [MAP dir, 2×8 B = 16 B at words 7..10, dir_word = 7, sorted by memcmp]:
           |  7   |   pair 0 key: SLICE(rel=4, len=4)     -> word 7 - 4  = 3 ("host")
           |  8   |   pair 0 val: SLICE(rel=3, len=7)     -> word 7 - 3  = 4 ("esp32c6")
           |  9   |   pair 1 key: SLICE(rel=1, len=4)     -> word 7 - 1  = 6 ("port")
           | 10   |   pair 1 val: INLINE_UINT(5227)       -> 5227
0x2C       | 11   | [ROOT TAGGED dir, 3×8 B = 24 B at words 11..16, dir_word = 11]:
           | 11   |   pair 0 tag: INLINE_UINT(1)
           | 12   |   pair 0 val: INLINE_UINT(42)         -> 42
           | 13   |   pair 1 tag: INLINE_UINT(2)
           | 14   |   pair 1 val: DIR(LIST, rel=11, cnt=3)-> word 11 - 11 = 0 (LIST dir)
           | 15   |   pair 2 tag: INLINE_UINT(5)
           | 16   |   pair 2 val: DIR(MAP,  rel=4,  cnt=2)-> word 11 - 4  = 7 (MAP dir)
0x44       | 17   | [ROOT FOOTER, 4 B at word 17]:
           | 17   |   ROOT_CONTAINER(TAGGED, sorted=0/1, cnt=3) -> dir at word 17 - 6 = 11
```

Relocating the `{"host":"esp32c6", "port":5227}` subtree (`words 3..10`, 32 B, `dir_word = 7`) to word `100` (`dir_word = 104`) in another buffer preserves `rel=4` / `rel=3` / `rel=1` (`104-4=100`, `104-3=101`, `104-1=103`) with zero fixups.

### 2.5 Path Navigation & C-Struct Interop

Path traversal navigates Part 2 buffers iteratively with zero recursion and zero heap allocation using four primitive step operations:

- **`Index(i)`:** O(1) indexed slot load on `LIST` or `SET` (negative `i` counts from the end). Packed raw arrays (`VEC`) store fixed-stride elements without per-element 32-bit slot words, so path navigation stops at the `VEC` value itself and element access reads the `stride`-byte slice at `i * stride` directly (calling `Index(i)` on `VEC` returns a type error).
- **`Tag(tag)` (`1..2^29 - 1`):** O(log N) single-word `u32` binary search on sorted `TAGGED` (or O(N) linear scan on unsorted/`<= 8` entries; O(1) load at `tag - 1` when projecting a schema `TYPE_TUPLE` stored as `LIST`).
- **`Key(k)`:** Lookup by integer, byte slice, or boolean on `MAP` using the unified key order (`Neg < Uint < Bytes < Bool`).
- **`Has(k)`:** Membership test on `SET`.

**C-struct interop:**
- **Primary (`EXT_REF`):** Existing flat, pointer-free C-ABI structs in a registered heap/arena/page segment (`buf_id`) can be referenced via `EXT_REF` (`sub_flags = 3`) so expression evaluators and schema-driven converters read live C structs with zero copy. (Arbitrary raw pointers inside the struct are excluded; fixed arrays, nested flat structs, and segment-relative slices are supported.)
- **Secondary (directory view):** Because `INLINE UINT` (`0..2^31 - 1`) and `INLINE NEG` (`-2^29..-1`) use native two's-complement `int32_t` bits, a `LIST` directory can be read directly as an `int32_t` view after verifying each slot is inline (`((uint32_t)slot + 0x20000000u) < 0xA0000000u`).

### 2.6 Optional O(1) Hash Index Block (`ROOT_FLAG_INDEXED`, bit 22)

For larger `MAP` and `SET` directories (default threshold `count >= 16`; optional for `TAGGED`), an immutable 4-byte-aligned **Index Block** enables **O(1) bounded Robin Hood lookups** without rewriting or sorting existing data offsets—working identically either **appended** as a trailer (`[DATA | INDEX]`, recognized automatically by bit 22 of the trailing footer) or **detached** in a separate page/packet buffer over read-only/`mmap`/flash data:

```text
Index Block (`idx_words` × 4 B, offsets relative to `index[0]`):
  [0 .. table_end]        Robin Hood bucket arrays (4-byte aligned, power-of-2 B, load <= 0.75)
  [entry_start .. -3]     K × 4 words (16 B each), sorted by ascending `dir_word`:
                            word 0: dir_word  (u32 — word offset of directory in DATA buffer)
                            word 1: table_off (u32 — word offset of bucket array in Index Block)
                            word 2: meta      (u32 — index metadata bitfield, see below)
                            word 3: seed      (u32 — 32-bit hash seed)
  [idx_words - 3]         data_words  (u32 — exact word length of DATA buffer)
  [idx_words - 2]         index_count (u32 — K)
  [idx_words - 1]         footer      (u32 — 0xDF00_0000 | ROOT_FLAG_INDEXED | (data_footer & ROOT_FLAG_SORTED))
```

- **`IndexEntry.meta` bitfield (`u32` LE):**
  - `bits 31..30` (`2 b`): `ckind` (`1=SET`, `2=MAP`, `3=TAGGED`)
  - `bits 29..26` (`4 b`): `index_kind` — `0` = **`HASH_IDX_U16`** (`2 B/bucket`, `[4-bit fp | 12-bit (dir_idx + 1)]`, `N <= 4095`, low-RAM MCU default), `1` = **`HASH_IDX_U32`** (`4 B/bucket`, `[8-bit fp | 24-bit (dir_idx + 1)]`, `N <= 16_777_215`, GPU/large-map default). *(Reserved: `2 = HASH_DIRECT`, `3 = SORTED_IDX_U16`, `4 = SORTED_IDX_U32`.)*
  - `bits 25..22` (`4 b`): `hash_algo` — `1` = **`MURMUR3_32`** (`0` = `NONE`, `2..15` reserved). Uses pure 32-bit arithmetic (portable across RV32, Xtensa, SPIR-V/WGSL/CUDA, ARM64, `x86_64`) with canonical key-kind domain separation (`seed + kind_tag * 0x9e37_79b9` for `1=Neg(i64 LE)`, `2=Uint(u64 LE)`, `3=Bytes(raw)`, `4=Bool([0|1])`), so `1`, `"\x01"`, `true`, and `-1` never collide.
  - `bits 21..16` (`6 b`): `max_psl` (`0..63` — maximum Robin Hood probe distance; lookups scan at most `0..=max_psl` steps and stop immediately on empty `0` buckets, bounding GPU/MCU work).
  - `bits 15..8` (`8 b`): reserved (`0`).
  - `bits 7..0` (`8 b`): `log2_b` (`B = 1 << log2_b`).
- **Lifecycle & cost:** Stubs, `EXT_REF` views, and Part 2 -> Part 1 conversion ignore the Index Block; stripping an appended trailer is an `O(1)` truncation to `data_words * 4` bytes. Zero-heap index construction validates the buffer and rejects duplicate keys in `O(N)` without needing an `O(N log N)` sort; in-place canonical sorting rejects already-indexed buffers so bucket indices never go stale. Full validation verifies sorted unique `dir_word` entries, bounds, bucket counts, reachability (no orphan index entries), and full `0..=max_psl` probe completeness with duplicate rejection.

---

## 3. Part 3: Minimal Binary Schema & 2-Way Format Conversion

Schemas use standard **`proto3` syntax** for documentation and authoring (avoiding a bespoke DSL or CDDL) and self-encode in `fval` itself so runtimes need no second parser.

### 3.1 Minimal Schema Definition (`proto3`)

```protobuf
syntax = "proto3";

message Schema {
  repeated TypeDef types     = 1;
  uint32           root_type = 2; // optional index into types
  uint32           version   = 3;
}

enum TypeKind {
  TYPE_TAGGED = 0; // sparse TAGGED struct (distinguished form: 0xF4 / ckind 3)
  TYPE_TUPLE  = 1; // dense TAGGED tuple   (distinguished form: 0xF1 / ckind 0, idx + 1 = tag)
  TYPE_ENUM   = 2;
}

message TypeDef {
  string            name   = 1;
  TypeKind          kind   = 2; // selects the distinguished wire representation
  repeated FieldDef fields = 3; // when kind is TYPE_TAGGED or TYPE_TUPLE
  repeated EnumVal  values = 4; // when kind is TYPE_ENUM
  repeated string   oneofs = 5; // optional; for exact Protobuf oneof round-trip
}

message EnumVal {
  int32  number = 1;
  string name   = 2;
}

message FieldDef {
  uint32    tag    = 1; // 1..2^29-1 (0 invalid; in TYPE_TUPLE, position idx = tag - 1)
  string    name   = 2; // JSON / Protobuf / CEL / OpenAPI field name
  FieldType ftype  = 3; // 0..14 (see §3.2)
  uint32    flags  = 4; // bitmask (REPEATED, PACKED, SET, MAP, REQUIRED, BIT64, ...)
  uint32    target = 5; // Schema.types index when ftype is TAGGED or ENUM
  bytes     defval = 6; // optional default value (Part 1 framed bytes)
  FieldMeta meta   = 7; // optional conversion hints
}

message FieldMeta {
  string json_name = 1; // only if different from FieldDef.name
  uint32 cbor_tag  = 2; // optional RFC 8949 semantic tag (e.g. 0/1 timestamp, 37 UUID)
  uint32 oneof_idx = 3; // index into TypeDef.oneofs
}
```

**Distinguished representation:** Without a schema, Part 1 <-> Part 2 is a lossless bijection over framed primitives and containers, while the schema decides the distinguished representation for a type:
- `TYPE_TAGGED` -> `TAGGED` (`0xF4` / `ckind 3`), `(tag, value)` pairs with tags `1..2^29 - 1` (strictly ascending in Distinguished form).
- `TYPE_TUPLE` -> positional `LIST` (`0xF1` / `ckind 0`), where `idx + 1 = tag`, `NONE` fills absent middle slots, and trailing absent slots are omitted.
- `PACKED` (`0x0002`) -> Part 1 `VEC` (`0xF5`) / Part 2 `VEC` (`ext 0x5`).
- In expression evaluators and scripting languages, `TAGGED` and `LIST` tuples are addressed identically via field tag `1..2^29 - 1`.

**`FieldDef.flags` bitmask:** `0x0001` `REPEATED`, `0x0002` `PACKED`, `0x0004` `SET`, `0x0008` `MAP`, `0x0010` `REQUIRED`, `0x0020` `BIT64`, `0x0040` `JSON_NUM_ENUM`, `0x0F00` `KEY_FTYPE` (4-bit `FieldType` of `MAP` keys), `0x1000` `KEY_BIT64` (64-bit integer `MAP` key width).

### 3.2 2-Way Schema Conversion Matrix

| `ftype` | Name | `fval` (Part 1 / Part 2) | JSON | Protobuf (Wire Type) | CBOR (RFC 8949) |
|---:|---|---|---|---|---|
| `0` | `BOOL` | `0xF9`/`0xFA` (`FALSE`/`TRUE`; encoders MUST NOT emit `0`/`1`, while `compat::get_bool` keeps legacy `0`/`1` uint compat) | `false` / `true` | `bool` (varint `0`/`1`) | `major 7` (`0xF4`/`0xF5`) |
| `1` | `INT` | `uint` / `negint` | number *(or string if `BIT64` > `2^53`)* | `int32` / `int64` (varint, `0`) | `major 0` / `major 1` |
| `2` | `SINT` | `uint` / `negint` | number *(or string if `BIT64`)* | `sint32` / `sint64` (zigzag varint, `0`) | `major 0` / `major 1` |
| `3` | `UINT` | `uint` | number *(or string if `BIT64`)* | `uint32` / `uint64` (varint, `0`) | `major 0` |
| `4` | `FIXED32` | `uint` | number | `fixed32` (32-bit LE, `5`) | `major 0` |
| `5` | `SFIXED32` | `uint` / `negint` | number | `sfixed32` (32-bit LE, `5`) | `major 0` / `major 1` |
| `6` | `FIXED64` | `uint` | number / string | `fixed64` (64-bit LE, `1`) | `major 0` |
| `7` | `SFIXED64` | `uint` / `negint` | number / string | `sfixed64` (64-bit LE, `1`) | `major 0` / `major 1` |
| `8` | `F32` | `0xF7` `F32` (`FLOAT_SLICE(4)`) | number | `float` (32-bit LE, `5`) | `major 7` `0xFA` (f32 BE) |
| `9` | `F64` | `0xF8` `F64` (`FLOAT_SLICE(8)`) | number | `double` (64-bit LE, `1`) | `major 7` `0xFB` (f64 BE) |
| `10` | `STRING` | raw UTF-8 `bytes` | `"..."` | `string` (len-delimited, `2`) | `major 3` (text) |
| `11` | `BYTES` | raw `bytes` | base64 `"..."` | `bytes` (len-delimited, `2`) | `major 2` (bytes) |
| `12` | `TAGGED` | `TAGGED` or dense `LIST` | `{ "name": ... }` | submessage (len-delimited, `2`) | `major 5` (int-keyed map) |
| `13` | `ENUM` | `uint` / `negint` | `"NAME"` *(or int)* | `enum` (varint, `0`) | `major 0` / `major 1` |
| `14` | `ANY` | arbitrary framed value | untyped JSON | `google.protobuf.Value` / raw | untyped CBOR |
| — | `NONE` | `0xF0` / `0xDB00_0000` (or omitted) | omit *(or `null` in array)* | omit field | omit *(or `0xF6` `null`)* |

---

## 4. Canonical Test Vectors & Validation Matrix

Conformant implementations MUST pass the following round-trip and rejection vectors.

### 4.1 Valid Canonical Vectors (Part 1 <-> Part 2 Bijection)

| Value | Part 1 Hex (Canonical) | Part 2 Slot / Payload | Notes |
|---|---|---|---|
| `NONE` | `F0` | `0xDB00_0000` (`NONE`) | Distinct from `""`, `"\x00"`, `0`, `false` |
| `false` / `true` | `F9` / `FA` | `0xDC00_0000` / `0xDD00_0000` | Distinct from `0`/`1` uints |
| `""` (empty bytes) | `80` | `0xD000_0000` (`INLINE_B0`) | `len = 0` |
| `"\x00"` / `"\x01"` | `81 00` / `81 01` | `0xD100_0000` / `0xD100_0001` | Distinct from `0` (`0x00`) / `1` (`0x01`) |
| `"a"` / `"bb"` / `"sys"` | `81 61` / `82 62 62` / `83 73 79 73` | `INLINE_B1` / `INLINE_B2` / `INLINE_B3` | 0 data words (`len = (slot >> 24) & 3`) |
| `0` / `127` | `00` / `7F` | `INLINE UINT` (`0x0000_0000` / `0x0000_007F`) | Inline 1-byte unsigned boundaries (`b < 0x80`) |
| `128` / `255` | `E0 80` / `E0 FF` | `INLINE UINT` | `u8` LE boundaries |
| `256` / `65535` | `E1 00 01` / `E1 FF FF` | `INLINE UINT` | `u16` LE boundaries |
| `65536` / `2^31 - 1` | `E2 00 00 01 00` / `E2 FF FF FF 7F` | `INLINE UINT` (`0x7FFF_FFFF` max inline) | `u32` LE fitting inline |
| `2^31` / `2^32 - 1` | `E2 00 00 00 80` / `E2 FF FF FF FF` | `UINT_SLICE(4)` (4-byte aligned) | Distinct from `[0xFF; 4]` (`SLICE(4)`) and `-1` |
| `[0xFF; 4]` (4 raw bytes) | `84 FF FF FF FF` | `SLICE(4)` -> `FF FF FF FF` | Raw bytes, not `UINT` |
| `2^32` / `2^64 - 1` | `E3 00 00 00 00 01 00 00 00` / `E3 FF..FF` | `UINT_SLICE(8)` (8-byte aligned) | Direct `u64` LE load |
| `-1` / `-16` | `D0` / `DF` | `INLINE NEG` (`0xFFFF_FFFF` / `0xFFFF_FFF0`) | Inline 1-byte negative boundaries (`-1..-16`) |
| `-17` / `-68` / `-256` | `E4 10` / `E4 43` / `E4 FF` | `INLINE NEG` (`-68 == 0xFFFF_FFBC`) | `u8` LE `~val` boundaries |
| `-257` / `-2^29` | `E5 00 01` / `E6 FF FF FF 1F` | `INLINE NEG` (`0xE000_0000` min inline) | Last inline negative |
| `-2^29 - 1` / `-2^31` | `E6 00 00 00 20` / `E6 FF FF FF 7F` | `NEG_SLICE(4)` (`i32` LE, 4-byte aligned) | First negative spilling to `NEG_SLICE(4)` |
| `-2^63` | `E7 FF FF FF FF FF FF FF 7F` | `NEG_SLICE(8)` (`i64` LE, 8-byte aligned) | Minimum valid negative value |
| `0.0f` / `1.0f` (`F32`) | `F7 00 00 00 00` / `F7 00 00 80 3F` | `FLOAT_SLICE(4)` (4-byte aligned) | Direct `f32` LE load |
| `-1.5` (`F64`) | `F8 00 00 00 00 00 00 F8 BF` | `FLOAT_SLICE(8)` (8-byte aligned) | Direct `f64` LE load |
| Empty `LIST` | `F1 FF` | `DIR(LIST, rel=0, cnt=0)` (4 B total) | `rel_words == 0` iff `count == 0` |
| Dense tuple `[42, NONE, "hi"]` | `2A F0 82 68 69` *(implicit root)* | `LIST` dir `[42, 0xDB000000, INLINE_B2("hi")]` | Tag 1=`42`, Tag 2=absent, Tag 3=`"hi"` |
| `TAGGED { 1: 42, 5: -68 }` | `F4 01 2A 05 E4 43 FF` | `TAGGED` dir `[1, 42, 5, 0xFFFFFFBC]` | Strictly ascending inline tags |
| `MAP { -1: 0, 1: "a", "x": 2 }` | `F3 D0 00 01 81 61 81 78 02 FF` | `MAP` dir sorted: `-1 < 1 < "x"` | Numeric ints first, then bytes, then bools |
| `VEC` `i32[3]` = `[1, 2, 3]` | `F5 04 03 01 00 00 00 02 00 00 00 03 00 00 00` | `VEC(stride=4, cnt=3)` (`ext 0x5`) | 1:1 Part 1 `VEC` <-> Part 2 `VEC` |
| Nested `EOM` *(root message)* | `F4 01 F1 02 03 FE` *(root)* | Root `LIST` containing `TAGGED { 1: [2, 3] }` | Normal root valid; rejected in standalone values and Distinguished |
| Chunked bytes `"hi!"` *(streaming)* | `EB 82 68 69 81 21 FF` | `INLINE_B3("hi!")` | Normal stream valid; Distinguished uses `83 68 69 21` |

### 4.2 Mandatory Rejection Vectors

| Category | Profile | Invalid Input (Hex / Condition) | Why Rejected |
|---|---|---|---|
| Non-minimal `uint` | **Normal & Distinguished** | `E0 7F`, `E1 FF 00`, `E2 FF FF 00 00`, `E3 FF FF FF FF 00 00 00 00` | Value fits in smaller width (`127`, `255`, `65535`, `2^32 - 1`) |
| Non-minimal `negint` | **Normal & Distinguished** | `E4 0F`, `E5 FF 00` | Argument fits in smaller width (`-16`, `-256`) |
| Non-minimal `bytes` len | **Normal & Distinguished** | `E8 4F <79 B>`, `E9 FF 00 <255 B>` | Length fits in smaller width |
| `negint` overflow | **Normal & Distinguished** | `E7 00 00 00 00 00 00 00 80` | Negative `arg >= 2^63` (underflows `-2^63`) |
| Bad chunked bytes | **Normal & Distinguished** | `EB EB 81 61 FF FF`, `EB 01 FF`, `EB 81 61` | Nested `0xEB`, non-bytes chunk, or missing `0xFF` |
| Any chunked bytes (`0xEB`) | **Distinguished only** | `EB 82 68 69 81 21 FF` | Distinguished requires definite length only |
| Invalid `TAGGED` key | **Normal & Distinguished** | `F4 00 01 FF`, `F4 E2 00 00 00 20 01 FF`, `F4 81 61 01 FF` | `tag == 0`, `tag == 2^29`, or non-uint key |
| Unsorted / duplicate `TAGGED` | **Distinguished only** *(+ sort and index build)* | `F4 02 0A 01 0B FF`, `F4 01 0A 01 0B FF` | Descending or duplicate tag (Normal lookups use last-wins) |
| Invalid `MAP` / `SET` key | **Normal & Distinguished** | `F3 F7 00 00 80 3F 01 FF`, `F3 F0 01 FF`, `F3 F1 FF 01 FF`, `F3 01 FF` | Float/`NONE`/container key, or odd key without value |
| Unsorted / duplicate `MAP` / `SET` | **Distinguished only** *(+ sort and index build)* | `F3 02 00 01 00 FF`, `F3 81 61 01 81 61 02 FF`, `F2 01 01 FF` | Unsorted or duplicate key (Normal `MAP` lookups use last-wins) |
| Invalid `VEC` | **Normal & Distinguished** | `F5 00 03`, `F5 E2 00 00 01 00 E2 00 00 01 00`, `F5 04 02 01 02 03` | `stride == 0`, `stride × count` overflow, or truncated payload |
| Stray / reserved / truncated / embedded `EOM` | **Normal & Distinguished** | `FF` at root, `F1 07 FE` (standalone value), `F4 01 F1 07 FE 05 2A` at root, `EC`, `F6`, `FB`, `FD`, `E1 01`, `F7 00 00`, `F4 01 02` | Extra `BREAK`, embedded `EOM` smuggling or trailing bytes after `EOM`, reserved opcode, truncated payload or open container |
| Root `EOM` (`0xFE`) | **Distinguished only** | `F4 01 F1 02 03 FE` | Distinguished requires explicit `0xFF` `BREAK` closures |
| Non-canonical `NaN` | **Distinguished only** | `F7 01 00 C0 7F`, `F8 01 00 00 00 00 00 F8 7F` | `NaN` bit patterns other than quiet `0x7FC0_0000` (`F32`) / `0x7FF8_0000_0000_0000` (`F64`) |
| Malformed Part 2 structural | **Normal & Distinguished** | `rel_words == 0` with `count > 0`; `rel_words > base_word`; `target_end > base_word * 4`; `SLICE` `byte_len < 4`; `UINT/NEG/FLOAT_SLICE` `byte_len` not `4`/`8`; invalid `TAGGED` tag `0` or `> 2^29 - 1`; forged `ROOT_FLAG_SORTED` on unsorted buffer | Prevents cycles, out-of-bounds reads, misaligned primitive loads, and false-absent binary searches |
| Malformed Part 2 unsorted / duplicate dirs | **Distinguished** *(+ sort and index build)* | Unsorted/duplicate dirs with `ROOT_FLAG_SORTED == 0` | Distinguished requires strictly ascending unique keys across all `TAGGED`/`MAP`/`SET` directories |

*For measured throughput, `.text` footprint, and hash-index benchmarks (non-normative), see [BENCHMARKS.md](BENCHMARKS.md).*

---

## 5. Prior Art & Ecosystem Positioning

**`fval` does not compete with Protobuf or RFC 8949 CBOR.** Both ecosystems solve broad cross-language interchange and carry large ecosystems of tooling; `.proto` is the recommended schema authoring format (`fval-schema` / `fval-gen`), and `fval-convert` provides deterministic 2-way conversion between `fval` and subsets of Protobuf, RFC 8949 CBOR, and JSON (§3.2).

- **Protobuf:** `fval` adopts Protobuf's `1..2^29 - 1` field-tag evolution model and `.proto` schema definitions directly (removing a bespoke schema DSL), adding self-describing schema-free framing on the wire (`Part 1`, so relays/gateways/debuggers inspect unknown payloads safely) and in-place random-access + packed arrays on devices/GPUs (`Part 2`) without generated parser bloat.
- **RFC 8949 CBOR:** `Part 1` shares compact self-describing framing, while eliminating CBOR ambiguities that hurt constrained firmware (indefinite vs. definite ints, endian swaps on LE targets, half-floats, untyped map vs. tagged-struct keys) so `fval` converts cleanly to/from canonical RFC 8949 CBOR subsets at gateway boundaries.
- **FlatBuffers / FlexBuffers:** Closest in spirit for `Part 2`'s bottom-up backward-relative buffer layout; `fval4` replaces FlexBuffers' variable bit-width types and `O(log N)`-only maps with uniform 32-bit MCU/GPU slots, C/Rust POD/`EXT_REF` interop, and optional `O(1)` hash indexing.
- **djb's CDB (Constant Database):** Matches the append-only / detached immutable hash trailer model (`DATA | hash_table`, zero per-entry heap pointers), generalized from flat `bytes -> bytes` records to nested typed containers (`MAP`, `SET`, `TAGGED`) indexed via `u16`/`u32` slots.
- **SQLite / LMDB / RocksDB (explicit boundary):** `fval` does **not** implement a transactional storage engine. Mutable insert/delete/update, multi-page B+trees, WAL crash recovery, multi-field secondary indexes, locking, and query planners are explicitly out of scope—use SQLite or LMDB when a workload requires a mutable database.
