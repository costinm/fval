use fval::wire::op;
use micro_cel::{Code, Limits, NoInvoke, check, eval, validate_data};

const IDENT: &[u8] = &[op::TAGGED, 2, op::TAGGED, 1, 1, op::BREAK, op::BREAK];
const NULL: &[u8] = &[op::TAGGED, 1, op::TAGGED, 7, op::NONE, op::BREAK, op::BREAK];
const EQ_NULL: &[u8] = &[
    op::TAGGED,
    4,
    op::TAGGED,
    1,
    5,
    2,
    op::LIST,
    op::TAGGED,
    2,
    op::TAGGED,
    1,
    1,
    op::BREAK,
    op::BREAK,
    op::TAGGED,
    1,
    op::TAGGED,
    7,
    op::NONE,
    op::BREAK,
    op::BREAK,
    op::BREAK,
    op::BREAK,
    op::BREAK,
];

fn run(ast: &[u8], vars: &[u8]) -> Result<Vec<u8>, Code> {
    let mut scratch = [0; 4096];
    let mut out = [0; 256];
    eval(
        ast,
        vars,
        &mut scratch,
        &mut out,
        Limits::default(),
        &mut NoInvoke,
    )
    .map(|v| v.to_vec())
}

#[test]
fn value_tokens_not_payload_bytes() {
    // Reserved/unsupported extension bytes (e.g. 0xFB) are rejected as value tokens,
    // while allowed as payload inside a BYTES slice.
    for data in [
        &[0xfb][..],
        &[op::LIST, 0xfb, op::BREAK],
        &[op::MAP, 0xfb, 0, op::BREAK],
        &[op::MAP, op::NONE, 0, 0xfb, 1, op::BREAK],
    ] {
        assert_eq!(validate_data(data, 32), Err(Code::Malformed));
    }
    for data in [
        &[op::NONE][..],
        &[0x81, 0xfb],
        &[op::LIST, 0x81, 0xfb, op::BREAK],
        &[op::MAP, 0x81, 0xfb, op::NONE, op::BREAK],
    ] {
        assert_eq!(validate_data(data, 32), Ok(()));
    }
    assert_eq!(
        run(IDENT, &[op::TAGGED, 1, op::LIST, 0x81, 0xfb, op::BREAK, op::BREAK]),
        Ok(vec![op::LIST, 0x81, 0xfb, op::BREAK])
    );
}

#[test]
fn variables_and_constants_distinguish_null() {
    assert_eq!(run(EQ_NULL, &[op::TAGGED, 1, 0xfb, op::BREAK]), Err(Code::Malformed));
    assert_eq!(run(EQ_NULL, &[op::TAGGED, 1, op::NONE, op::BREAK]), Ok(vec![op::TRUE]));
    assert_eq!(run(IDENT, &[op::TAGGED, 1, op::LIST, 0xfb, op::BREAK, op::BREAK]), Err(Code::Malformed));
    assert_eq!(run(IDENT, &[op::TAGGED, 1, op::MAP, 0xfb, 0, op::BREAK, op::BREAK]), Err(Code::Malformed));
    assert_eq!(run(NULL, &[op::TAGGED, op::BREAK]), Ok(vec![op::NONE]));
    assert_eq!(
        check(&[op::TAGGED, 1, op::TAGGED, 7, 0xfb, op::BREAK, op::BREAK], &Limits::default()),
        Err(Code::Malformed)
    );
}

#[cfg(feature = "program")]
#[test]
fn context_updates_are_atomic() {
    use micro_cel::program::Context;
    assert!(matches!(
        Context::new(&[op::TAGGED, 1, 0xfb, op::BREAK], 64, 32),
        Err(Code::Malformed)
    ));
    let mut context = Context::new(&[op::TAGGED, 1, op::NONE, op::BREAK], 64, 32).unwrap();
    let before = context.encoded().to_vec();
    assert_eq!(context.set(1, &[op::LIST, 0xfb, op::BREAK]), Err(Code::Malformed));
    assert_eq!(context.encoded(), before);
}

#[cfg(all(feature = "program", feature = "translate"))]
#[test]
fn malformed_response_keeps_call_pending() {
    use micro_cel::host::translate::{Schema, translate};
    use micro_cel::program::{Event, Program, ProgramLimits, Rule, RuleList, Runner};
    let expr = translate("call(1, 2, {})", &Schema::parse("x=1").unwrap()).unwrap();
    let list = RuleList {
        name: "test".into(),
        context: vec![op::TAGGED, op::BREAK],
        rules: vec![Rule::Eval { expr }],
    };
    let mut runner = Runner::new(Program { lists: vec![list] }, ProgramLimits::default()).unwrap();
    let Event::Call { token, .. } = runner.poll(0) else {
        panic!("expected call")
    };
    assert_eq!(
        runner.resume_at(1, token, 1, 2, Ok(&[0xfb])),
        Err(Code::Malformed)
    );
    runner.resume_at(1, token, 1, 2, Ok(&[op::NONE])).unwrap();
    assert_eq!(
        runner.poll(1),
        Event::Complete {
            list: 0,
            result: vec![op::NONE]
        }
    );
}
