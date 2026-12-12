//! Bounded version 1 program wire format (`fval::wire`). Structural keys are in ascending order.
use super::{Context, Program, ProgramLimits, Rule, RuleList};
use crate::Code;
use alloc::{string::ToString, vec, vec::Vec};
use fval::compat::{Item, Reader, Writer};
use fval::wire::op;

fn whole<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Code> {
    crate::take(r)
}

fn key(r: &mut Reader<'_>, expected: u64) -> Result<(), Code> {
    if r.next() == Some(Item::Uint(expected)) {
        Ok(())
    } else {
        Err(Code::Malformed)
    }
}

fn uint(r: &mut Reader<'_>) -> Result<u64, Code> {
    match r.next() {
        Some(Item::Uint(n)) => Ok(n),
        _ => Err(Code::Malformed),
    }
}

fn begin_struct(r: &mut Reader<'_>) -> Result<(), Code> {
    match r.next() {
        Some(Item::BeginTagged | Item::BeginMap) => Ok(()),
        _ => Err(Code::Malformed),
    }
}

fn end_struct(r: &mut Reader<'_>) -> Result<(), Code> {
    if r.next() == Some(Item::Break) {
        Ok(())
    } else {
        Err(Code::Malformed)
    }
}

/// Decode a bounded program's structure, without semantically validating its ASTs.
/// Only accept artifacts from a trusted host that performed semantic validation.
pub fn decode(data: &[u8], limits: &ProgramLimits) -> Result<Program, Code> {
    if data.len() > limits.max_input_bytes {
        return Err(Code::Size);
    }
    let mut r = Reader::new(data);
    begin_struct(&mut r)?;
    key(&mut r, 1)?;
    if uint(&mut r)? != 1 {
        return Err(Code::Malformed);
    }
    key(&mut r, 2)?;
    if r.next() != Some(Item::BeginList) {
        return Err(Code::Malformed);
    }
    let mut lists = Vec::new();
    let mut total = 0usize;
    while r.rest().first() != Some(&op::BREAK) {
        if lists.len() >= limits.max_lists {
            return Err(Code::Size);
        }
        begin_struct(&mut r)?;
        key(&mut r, 1)?;
        let Some(Item::Bytes(name)) = r.next() else {
            return Err(Code::Malformed);
        };
        let name = core::str::from_utf8(name).map_err(|_| Code::Malformed)?;
        if name.is_empty() || lists.iter().any(|l: &RuleList| l.name == name) {
            return Err(Code::Malformed);
        }
        key(&mut r, 2)?;
        let context = whole(&mut r)?;
        Context::new(context, limits.max_context_bytes, limits.max_value_bytes)?;
        key(&mut r, 3)?;
        if r.next() != Some(Item::BeginList) {
            return Err(Code::Malformed);
        }
        let mut rules = Vec::new();
        while r.rest().first() != Some(&op::BREAK) {
            total = total.checked_add(1).ok_or(Code::Size)?;
            if total > limits.max_rules {
                return Err(Code::Size);
            }
            begin_struct(&mut r)?;
            key(&mut r, 1)?;
            let kind = uint(&mut r)?;
            key(&mut r, 2)?;
            let rule = if kind == 4 {
                Rule::After {
                    delay_ms: uint(&mut r)?,
                }
            } else {
                let expr = whole(&mut r)?;
                match kind {
                    1 => Rule::Eval {
                        expr: expr.to_vec(),
                    },
                    2 => {
                        key(&mut r, 3)?;
                        Rule::Set {
                            tag: uint(&mut r)?,
                            expr: expr.to_vec(),
                        }
                    }
                    3 => Rule::BreakIf {
                        expr: expr.to_vec(),
                    },
                    _ => return Err(Code::Malformed),
                }
            };
            end_struct(&mut r)?;
            rules.push(rule);
        }
        end_struct(&mut r)?; // rules list
        end_struct(&mut r)?; // list struct
        lists.push(RuleList {
            name: name.to_string(),
            context: context.to_vec(),
            rules,
        });
    }
    end_struct(&mut r)?; // lists array
    end_struct(&mut r)?; // root struct
    if !r.rest().is_empty() {
        return Err(Code::Malformed);
    }
    Ok(Program { lists })
}

/// Encode into a bounded buffer and validate its structure, not AST semantics.
/// Host producers should use `host::program::encode` instead.
pub fn encode(program: &Program, limits: &ProgramLimits) -> Result<Vec<u8>, Code> {
    if program.lists.len() > limits.max_lists {
        return Err(Code::Size);
    }
    let rules = program.lists.iter().try_fold(0usize, |n, list| {
        n.checked_add(list.rules.len()).ok_or(Code::Size)
    })?;
    if rules > limits.max_rules {
        return Err(Code::Size);
    }
    let mut data = vec![0; limits.max_input_bytes];
    let mut w = Writer::new(&mut data);
    w.begin_tagged().uint(1).uint(1).uint(2).begin_list();
    for list in &program.lists {
        w.begin_tagged()
            .uint(1)
            .text(&list.name)
            .uint(2)
            .raw(&list.context)
            .uint(3)
            .begin_list();
        for rule in &list.rules {
            match rule {
                Rule::Eval { expr } => {
                    w.begin_tagged().uint(1).uint(1).uint(2).raw(expr).end();
                }
                Rule::Set { tag, expr } => {
                    w.begin_tagged()
                        .uint(1)
                        .uint(2)
                        .uint(2)
                        .raw(expr)
                        .uint(3)
                        .uint(*tag)
                        .end();
                }
                Rule::BreakIf { expr } => {
                    w.begin_tagged().uint(1).uint(3).uint(2).raw(expr).end();
                }
                Rule::After { delay_ms } => {
                    w.begin_tagged().uint(1).uint(4).uint(2).uint(*delay_ms).end();
                }
            }
        }
        w.end().end();
    }
    w.end().end();
    let len = w.finish().ok_or(Code::Size)?.len();
    data.truncate(len);
    decode(&data, limits)?;
    Ok(data)
}
