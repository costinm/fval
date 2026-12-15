#![cfg(feature = "translate")]

use fval::compat::Writer;
use fval::wire::op;
use micro_cel::{
    Limits, NoInvoke, eval, eval_flat, eval_indexed_wire,
    host::translate::{Schema, translate},
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountingAllocator;
thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT.with(|count| {
            if let Some(n) = count.get() {
                count.set(Some(n + 1));
            }
        });
        // SAFETY: delegate the allocator contract unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: allocations are obtained from System with the same layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn ast(source: &str) -> Vec<u8> {
    translate(source, &Schema::parse("x=1").unwrap()).unwrap()
}

fn run(source: &str) -> Vec<u8> {
    let mut scratch = [0; 8192];
    let mut out = [0; 128];
    eval(
        &ast(source),
        &[op::TAGGED, op::BREAK],
        &mut scratch,
        &mut out,
        Limits::default(),
        &mut NoInvoke,
    )
    .unwrap()
    .to_vec()
}

#[test]
fn mixed_equality_and_unicode_size() {
    for source in [
        "1 != true",
        "[1] != [true]",
        "{1: 1} != {1: true}",
        "size(\"é🙂\") == 6",
        "size(b\"é🙂\") == 6",
        "\"a\" == b\"a\"",
        "\"a\" < b\"b\"",
        "\"a\" + b\"b\" == b\"ab\"",
    ] {
        assert_eq!(run(source), [op::TRUE], "{source}");
    }
}

#[test]
fn unified_bytes_consistent_across_wire_indexed_and_flat() {
    let schema = Schema(vec![("utf8".into(), 1), ("raw".into(), 2)]);
    let mut enc = fval::wire::Encoder::to_vec();
    enc.begin_tagged().unwrap();
    enc.u64(1).unwrap();
    enc.bytes("é🙂".as_bytes()).unwrap();
    enc.u64(2).unwrap();
    enc.bytes(b"\xff\xfe\x00a").unwrap();
    enc.end().unwrap();
    let wire = enc.finish_vec();

    let idx = fval::wire_index::build_index(&wire, fval::wire_index::WireIndexOptions::default())
        .unwrap();
    let iw = fval::wire_index::IndexedWire::from_bytes(&wire, &idx).unwrap();
    let flat_bytes = fval::flat::from_wire_value(&wire).unwrap();
    let flat = fval::flat::Flat::from_bytes(&flat_bytes).unwrap();

    for source in [
        "size(utf8) == 6",
        "size(raw) == 4",
        "utf8 + b\"!\" == b\"é🙂!\"",
        "raw < utf8 || utf8 < raw",
        "utf8 == b\"é🙂\"",
        "raw == b\"\\xff\\xfe\\x00a\"",
        "b\"\\x00\" in raw",
        "utf8.startsWith(b\"é\")",
    ] {
        let compiled = translate(source, &schema).unwrap();
        let mut scratch = [0u8; 8192];
        let mut out_w = [0u8; 256];
        let mut out_i = [0u8; 256];
        let mut out_f = [0u8; 256];
        let w_res = eval(
            &compiled,
            &wire,
            &mut scratch,
            &mut out_w,
            Limits::default(),
            &mut NoInvoke,
        )
        .unwrap()
        .to_vec();
        let i_res = eval_indexed_wire(
            &compiled,
            &iw,
            &mut scratch,
            &mut out_i,
            Limits::default(),
            &mut NoInvoke,
        )
        .unwrap()
        .to_vec();
        let f_res = eval_flat(
            &compiled,
            &flat,
            &mut scratch,
            &mut out_f,
            Limits::default(),
            &mut NoInvoke,
        )
        .unwrap()
        .to_vec();
        assert_eq!(w_res, [op::TRUE], "wire mismatch for {source}");
        assert_eq!(i_res, [op::TRUE], "indexed mismatch for {source}");
        assert_eq!(f_res, [op::TRUE], "flat mismatch for {source}");
    }
}

#[test]
fn translator_bounds_recursive_syntax_and_flat_chains() {
    let schema = Schema::default();
    for source in [
        format!("{}true{}", "(".repeat(2000), ")".repeat(2000)),
        format!("{}true", "!".repeat(2000)),
        format!("{}1", "-".repeat(2000)),
        format!("1{}", "+1".repeat(2000)),
        format!("{{}}{}", ".x".repeat(2000)),
        format!("[0]{}", "[0]".repeat(2000)),
    ] {
        assert!(translate(&source, &schema).unwrap_err().contains("depth"));
    }
}

#[test]
fn container_equality_and_validation_allocate_nothing() {
    let expression = ast("x == x");
    let mut context = [0; 256];
    let mut writer = Writer::new(&mut context);
    writer
        .begin_tagged()
        .uint(1)
        .begin_map()
        .text("a")
        .begin_list()
        .int(1)
        .boolean(true)
        .end()
        .text("b")
        .begin_map()
        .text("c")
        .int(2)
        .end()
        .end()
        .end();
    let context = writer.finish().unwrap();
    let mut scratch = [0; 8192];
    let mut out = [0; 128];
    COUNT.with(|count| count.set(Some(0)));
    let result = eval(
        &expression,
        context,
        &mut scratch,
        &mut out,
        Limits::default(),
        &mut NoInvoke,
    );
    let allocations = COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(result, Ok(&[op::TRUE][..]));
    assert_eq!(allocations, 0);
}

#[cfg(feature = "service")]
#[test]
fn service_zero_expression_depth_reports_depth() {
    let result = micro_cel::service::evaluate_one(
        &ast("true"),
        &[op::TAGGED, op::BREAK],
        Limits {
            max_depth: 0,
            ..Limits::default()
        },
        false,
        micro_cel::program::ProgramLimits::default(),
        32,
        |_, _, _| panic!(),
    );
    assert_eq!(result, Err(micro_cel::Code::Depth));
}

#[test]
fn plain_wire_map_and_tagged_key_validation_and_lookup() {
    // MAP with NONE key rejected cleanly.
    assert!(micro_cel::validate_data(&[op::MAP, op::NONE, 1, op::BREAK], 8).is_err());

    // TAGGED with invalid keys (0, -1, bytes "k") rejected by validate_data.
    assert!(micro_cel::validate_data(&[op::TAGGED, 0x00, 1, op::BREAK], 8).is_err());
    assert!(micro_cel::validate_data(&[op::TAGGED, 0xD0, 1, op::BREAK], 8).is_err());
    assert!(micro_cel::validate_data(&[op::TAGGED, 0x81, b'k', 1, op::BREAK], 8).is_err());

    // Plain-wire TAGGED lookup must NOT match a bytes key ("k") against numeric tags.
    let expr = translate("x[\"k\"]", &Schema::parse("x=1").unwrap()).unwrap();
    let ctx = [op::TAGGED, 1, op::TAGGED, 1, 42, op::BREAK, op::BREAK];
    let mut scratch = [0; 4096];
    let mut out = [0; 64];
    let err = eval(&expr, &ctx, &mut scratch, &mut out, Limits::default(), &mut NoInvoke).unwrap_err();
    assert_eq!(err, micro_cel::Code::NotFound);
}

#[test]
fn work_budget_stops_large_map_equality_dos() {
    let mut ctx = vec![op::TAGGED];
    let pad = "x".repeat(30);
    for tag in [1u64, 2] {
        ctx.push(tag as u8);
        ctx.push(op::MAP);
        for k in 0..120u16 {
            let i = if tag == 1 { k } else { 119 - k };
            let key = format!("k{i:03}_{pad}");
            ctx.push(0x80 + key.len() as u8);
            ctx.extend_from_slice(key.as_bytes());
            ctx.push(0);
        }
        ctx.push(op::BREAK);
    }
    ctx.push(op::BREAK);
    assert!(ctx.len() > 8000 && ctx.len() < 16_384);

    let chain = std::iter::repeat_n("x == y", 10).collect::<Vec<_>>().join(" && ");
    let expr = translate(&chain, &Schema::parse("x=1\ny=2").unwrap()).unwrap();
    let mut scratch = vec![0; 16 * 1024];
    let mut out = [0; 64];
    let err = eval(
        &expr,
        &ctx,
        &mut scratch,
        &mut out,
        Limits::default(),
        &mut NoInvoke,
    )
    .unwrap_err();
    assert_eq!(err, micro_cel::Code::Nodes);
}
