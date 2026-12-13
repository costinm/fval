#![cfg(feature = "program")]

use fval::wire::op;
use micro_cel::{Code, program::Context};

#[test]
fn context_replaces_inserts_and_rejects_invalid_updates_atomically() {
    let mut c = Context::new(&[op::MAP, 1, 2, op::BREAK], 8, 2).unwrap();
    assert_eq!(c.get(1), Some(&[2][..]));
    c.set(1, &[3]).unwrap();
    c.set(2, &[op::TRUE]).unwrap();
    assert_eq!(c.encoded(), &[op::MAP, 1, 3, 2, op::TRUE, op::BREAK]);
    let old = c.encoded().to_vec();
    assert_eq!(c.set(3, &[0x82]), Err(Code::Malformed));
    assert_eq!(c.set(3, &[0x82, 1, 2]), Err(Code::Size));
    assert_eq!(c.encoded(), old);
}

#[test]
fn context_uses_last_wins_on_duplicate_and_rejects_non_integer_keys() {
    let mut dup = Context::new(&[op::MAP, 1, 0, 1, 1, op::BREAK], 16, 8).unwrap();
    assert_eq!(dup.get(1), Some(&[1][..]));
    dup.set(1, &[9]).unwrap();
    assert_eq!(dup.get(1), Some(&[9][..]));
    assert_eq!(dup.encoded(), &[op::MAP, 1, 9, op::BREAK]);
    assert!(Context::new(&[op::MAP, 0x81, b'x', 0, op::BREAK], 16, 8).is_err());
}

#[test]
fn context_rejects_129th_entry_atomically() {
    let mut context = Context::new(&[op::MAP, op::BREAK], 4096, 64).unwrap();
    for tag in 0..128 {
        context.set(tag, &[0]).unwrap();
    }
    let before = context.encoded().to_vec();
    assert_eq!(context.set(128, &[0]), Err(Code::Size));
    assert_eq!(context.encoded(), before);
    context.set(127, &[1]).unwrap();
    assert_eq!(context.get(127), Some(&[1][..]));
}

#[test]
fn context_checks_depth_after_wrapping_and_preserves_old_value() {
    let mut context = Context::new(&[op::MAP, 1, 0, op::BREAK], 4096, 128).unwrap();
    let mut boundary = vec![op::LIST; 31];
    boundary.push(0);
    boundary.extend(std::iter::repeat_n(op::BREAK, 31));
    context.set(1, &boundary).unwrap();
    let before = context.encoded().to_vec();
    let mut too_deep = vec![op::LIST; 32];
    too_deep.push(0);
    too_deep.extend(std::iter::repeat_n(op::BREAK, 32));
    assert_eq!(context.set(1, &too_deep), Err(Code::Depth));
    assert_eq!(context.encoded(), before);
    assert_eq!(context.get(1), Some(boundary.as_slice()));
}
