# Experimental expression and program encoding

For compiler interoperability only; this experimental format is not a stability promise. Applications should treat compiled artifacts as opaque. See the [component RPC contract](ABI.md).

## Values and expression `fval` wire format

Values and expressions use the canonical **Part 1 (`fval2`) framed wire format**
(`SPEC.md §1`), with minimal integer widths (`0x00..=0x7F` inline uint, `0xD0..=0xDF`
inline negative, `0xE0..=0xE7` multi-byte integers), `0x80..=0xCF`/`0xE8..=0xEA` byte
slices, `0xF0` `NONE` (`null`), `0xF9`/`0xFA` booleans (`false`/`true`), `0xF1 ... 0xFF`
lists, `0xF3 ... 0xFF` maps, and `0xF4 ... 0xFF` tagged containers. Floats (`0xF7`/`0xF8`),
sets (`0xF2`), packed `VEC` (`0xF5`), chunked bytes (`0xEB`), `EOM` (`0xFE`), and reserved
opcodes are rejected in CEL expressions and evaluation data.

Expressions are `TAGGED` (`0xF4`) or `MAP` (`0xF3`) containers holding a single entry keyed
by node kind: `1` constant, `2` identifier, `3` selection, `4` call, `5` list, `6` struct.
Comprehension (`7`) is unsupported. Payloads are:

* Constant: `{k: value}`, where k=1 signed i32, 2 unsigned fitting i32,
  3 boolean, 5 or 6 bytes (string/byte literals both evaluate to unified bytes),
  7 `NONE` (`0xF0` null); double (`4`) is unsupported.
* Identifier: `{1: unsignedTag}`. Contexts are `TAGGED` (`0xF4`) or `MAP` (`0xF3`)
  containers with unsigned integer tags (last-wins on repeats); a host schema
  maps source names to tags.
* Selection: `{1: operand, 2: unsignedTagOrBytes}`.
* Call: `{1: functionId, 2: [arguments], 3: optionalTarget}`.
* List: `{1: [expressions]}`. Struct: `{1: [[staticKey, expression], ...]}`;
  static keys are byte slices or i32 integers, and repeated keys follow
  last-wins semantics.

Function IDs: 1 `||`, 2 `&&`, 3 `!`, 4 `?:`, 5 `==`, 6 `!=`, 7 `<`,
8 `<=`, 9 `>`, 10 `>=`, 11 `in`, 12 `+`, 13 unary `-`, 14 binary `-`,
15 `*`, 16 `/`, 17 `%`, 18 index, 19 `size`, 20 `startsWith`,
21 `endsWith`, 22 `contains`, 23 `call`, 24 `has`. Other IDs are unsupported.
`call(component, method, params)` requires literal i32 component and method
arguments and an evaluated `fval` map for parameters. `has` only converts a
missing final selection/index into false; errors in the receiver or index
propagate. Logical short circuiting can absorb ordinary expression errors,
but not structural or resource errors. Lists and maps compare structurally;
all string/byte values are represented uniformly as raw bytes (`Val::Bytes`) and
compare by byte content. Other mixed-type equality is false, including inside
containers. `size(bytes)` counts byte length (no implicit UTF-8 validation or
codepoint counting), and `<`/`<=`/`>`/`>=`, `+`, `in`, `startsWith`, `endsWith`,
and `contains` operate directly on byte slices. Null equals null, but other null
operations are type errors. Floats (`0xF7`/`0xF8`) and reserved opcodes are rejected.

Values have scalar map keys (integer, boolean, or definite bytes; duplicate keys use
last-wins), at most 128 entries per map, and nesting at most 32 levels; lists
in expression literals have at most 128 elements. Each AST, variables value and
callback value is capped at 16 KiB. Validation and evaluation run iteratively
within fixed depth bounds (hard ceiling 128; default limits depth 32, 512 nodes).
Embedders can impose smaller limits. Resource limits do not yet meter all
comparison and scan work.

`Code` maps Ok to 0, Unsupported -1001, Depth -1002, Nodes -1003,
Malformed -1004, Type -1005, NotFound -1006, Arith -1007 and Size -1008.
`Invoke(i32)` preserves the component error code; integer conversion cannot
distinguish a coincident invocation code from a micro-CEL code.

## Compiled `fval` wire programs

The wire format is `{1: 1, 2: [list, ...]}`, with list
`{1: name, 2: contextMap, 3: [rule, ...]}`. Names are nonempty, unique UTF-8.
Rules are `{1: 1, 2: ast}` (eval), `{1: 2, 2: ast, 3: tag}` (set),
`{1: 3, 2: ast}` (break-if), or `{1: 4, 2: delayMs}` (after). Structural
map keys must be in ascending order and the decoder rejects trailing data.
`ProgramLimits` bounds input bytes, lists, total rules, pending calls, context
and value sizes, frames, node fuel and timeout. The generic `program::wire`
encoder and decoder check structure and bounds, not full AST semantics.
Use `host::program::compile`, `validate_program`, or checked `encode` on a
trusted host before distributing compiled programs. TOML is a host input, not an
on-device format.
