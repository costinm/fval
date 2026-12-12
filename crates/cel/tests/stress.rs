#![cfg(all(feature = "program", feature = "translate"))]
use fval::wire::op;
use micro_cel::{
    host::translate::{Schema, translate},
    program::{Context, Event, Program, ProgramLimits, Rule, RuleList, Runner},
};

fn program(expr: Vec<u8>, copies: usize) -> Program {
    Program {
        lists: (0..copies)
            .map(|i| RuleList {
                name: i.to_string(),
                context: vec![op::TAGGED, op::BREAK],
                rules: vec![Rule::Eval { expr: expr.clone() }],
            })
            .collect(),
    }
}

#[test]
fn deep_evaluation_uses_context_not_recursive_native_frames() {
    let mut expr = vec![op::TAGGED, 1, op::TAGGED, 1, 1, op::BREAK, op::BREAK];
    for _ in 0..120 {
        let mut p = vec![op::TAGGED, 4, op::TAGGED, 1, 13, 2, op::LIST];
        p.extend(expr);
        p.extend([op::BREAK, op::BREAK, op::BREAK]);
        expr = p;
    }
    let p = program(expr, 1);
    std::thread::Builder::new()
        .stack_size(32 * 1024)
        .spawn(move || {
            let limits = ProgramLimits {
                max_frames: 256,
                max_nodes: 1024,
                ..ProgramLimits::default()
            };
            let mut runner = Runner::new(p, limits).unwrap();
            assert_eq!(
                runner.poll(0),
                Event::Complete {
                    list: 0,
                    result: vec![1]
                }
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn repeated_context_updates_remain_bounded() {
    let mut context = Context::new(&[op::MAP, op::BREAK], 64, 16).unwrap();
    for i in 0..100_000 {
        context.set(1, &[(i % 24) as u8]).unwrap();
        assert!(context.encoded().len() <= 5);
    }
    assert_eq!(context.get(1), Some(&[15][..]));
}

#[test]
fn many_lists_and_many_repeated_runs() {
    let expression = translate(
        "{\"a\": [1, 2, 3], \"b\": 4} == {\"b\": 4, \"a\": [1, 2, 3]}",
        &Schema::parse("").unwrap(),
    )
    .unwrap();
    let p = program(expression, 16);
    for _ in 0..250 {
        let mut runner = Runner::new(p.clone(), ProgramLimits::default()).unwrap();
        for list in 0..16 {
            assert_eq!(
                runner.poll(0),
                Event::Complete {
                    list,
                    result: vec![op::TRUE]
                }
            );
        }
        assert_eq!(runner.poll(0), Event::Finished);
    }
}

#[test]
fn nested_container_equality_has_bounded_native_stack() {
    let mut value = vec![1];
    for _ in 0..24 {
        let mut p = vec![op::LIST];
        p.extend(value);
        p.push(op::BREAK);
        value = p;
    }
    let mut context = vec![op::TAGGED, 1];
    context.extend(&value);
    context.push(2);
    context.extend(&value);
    context.push(op::BREAK);
    let expression = translate("a == b", &Schema::parse("a=1\nb=2").unwrap()).unwrap();
    let p = Program {
        lists: vec![RuleList {
            name: "equal".into(),
            context,
            rules: vec![Rule::Eval { expr: expression }],
        }],
    };
    std::thread::Builder::new()
        .stack_size(32 * 1024)
        .spawn(move || {
            let mut runner = Runner::new(p, ProgramLimits::default()).unwrap();
            assert_eq!(
                runner.poll(0),
                Event::Complete {
                    list: 0,
                    result: vec![op::TRUE]
                }
            );
        })
        .unwrap()
        .join()
        .unwrap();
}
