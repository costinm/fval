#![cfg(feature = "program-host")]

use fval::wire::op;
use micro_cel::{
    Code,
    host::program::{self, Format},
    program::{Program, ProgramLimits, Rule, RuleList, wire},
};

fn program(expr: Vec<u8>) -> Program {
    Program {
        lists: vec![RuleList {
            name: "test".into(),
            context: vec![op::TAGGED, op::BREAK],
            rules: vec![Rule::Eval { expr }],
        }],
    }
}

#[test]
fn malformed_ast_is_structurally_decodable_but_not_host_encodable() {
    let limits = ProgramLimits::default();
    let p = program(vec![op::TAGGED, op::BREAK]);
    let artifact = wire::encode(&p, &limits).unwrap();
    assert_eq!(wire::decode(&artifact, &limits).unwrap(), p);
    assert!(program::validate_program(&p, &limits).is_err());
    assert!(program::encode(&p, &limits).is_err());
}

#[test]
fn validates_unexecuted_branch_and_depth() {
    // true ? 1 : <malformed expression>
    let p = program(vec![
        op::TAGGED,
        4,
        op::TAGGED,
        1,
        4,
        2,
        op::LIST,
        op::TAGGED,
        1,
        op::TAGGED,
        3,
        op::TRUE,
        op::BREAK,
        op::BREAK,
        op::TAGGED,
        1,
        op::TAGGED,
        1,
        1,
        op::BREAK,
        op::BREAK,
        op::TAGGED,
        op::BREAK,
        op::BREAK,
        op::BREAK,
        op::BREAK,
    ]);
    let limits = ProgramLimits::default();
    assert!(program::encode(&p, &limits).is_err());
    let mut expr = vec![op::TAGGED, 1, op::TAGGED, 1, 1, op::BREAK, op::BREAK];
    for _ in 0..9 {
        let mut parent = vec![op::TAGGED, 4, op::TAGGED, 1, 13, 2, op::LIST];
        parent.extend(expr);
        parent.extend([op::BREAK, op::BREAK, op::BREAK]);
        expr = parent;
    }
    let p = program(expr);
    let limits = ProgramLimits {
        max_frames: 8,
        ..limits
    };
    assert_eq!(program::validate_program(&p, &limits), Err(Code::Depth));
    assert!(wire::decode(&wire::encode(&p, &limits).unwrap(), &limits).is_ok());
}

#[test]
fn compiler_checks_limits_and_checked_artifact_roundtrips() {
    let source = "version = 1\nschema = {}\n[[lists]]\nname = 'test'\nrules = [{expr = '1 + 2'}]\n";
    let limits = ProgramLimits::default();
    let p = program::compile(source, Format::Toml, &limits).unwrap();
    let artifact = program::encode(&p, &limits).unwrap();
    assert_eq!(wire::decode(&artifact, &limits).unwrap(), p);
    let limits = ProgramLimits {
        max_frames: 1,
        ..limits
    };
    assert!(program::compile(source, Format::Toml, &limits).is_err());
}
