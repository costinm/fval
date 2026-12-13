#![no_std]
#![warn(missing_docs)]
//! Types for the micro-CEL evaluator.
//!
//! Values have at most [`MAX_MAP_ENTRIES`] entries per map, scalar keys only
//! (integer, boolean, text, or bytes), and use last-wins semantics for repeated
//! keys (matching Protobuf maps and `fval` Normal mode). Validation and evaluation
//! are strictly iterative with O(1) native stack usage (no recursion or heap
//! allocation in core `eval`/`check`), suitable for FreeRTOS/embedded stacks.
//! Presence checks support both field selection and the index extension: only a
//! missing final lookup becomes false; errors evaluating the receiver or index
//! propagate. Container equality work is bounded by input limits.

pub mod support;
pub use support::encoding::{validate_data, validate_flat_data, validate_indexed_wire_data};
use core::mem::{MaybeUninit, align_of, size_of};
use support::encoding::{
    Container, Val, array, charge_work, constant, encoded_len, equal, fields, list_contains,
    list_len, lookup, lookup_tag, map_len, node, one, required, static_int, take, uint,
    validate_flat_value, validate_indexed_wire_value, validate_value, value, write_val,
};

#[cfg(feature = "program")]
extern crate alloc;
#[cfg(feature = "program")]
pub mod program;
#[cfg(feature = "service")]
pub mod service;

#[cfg(all(feature = "translate", not(test)))]
extern crate std;
#[cfg(feature = "translate")]
pub mod host;

/// Evaluator failures. Invocation errors retain the component's original code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// Successful operation.
    Ok,
    /// Unsupported expression or operation.
    Unsupported,
    /// Expression, continuation, or value nesting exceeds its limit.
    Depth,
    /// Expression node budget exhausted.
    Nodes,
    /// Invalid CBOR or expression structure.
    Malformed,
    /// Operand types do not support the requested operation.
    Type,
    /// Requested field, index, or continuation does not exist.
    NotFound,
    /// Arithmetic overflow or division by zero.
    Arith,
    /// Input, output, or storage bound exceeded.
    Size,
    /// Failure reported by an invoked component.
    Invoke(i32),
}

/// Bounds on the expression walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum expression nesting, with the root at depth one.
    pub max_depth: u32,
    /// Maximum expression nodes inspected or executed.
    pub max_nodes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_nodes: 512,
        }
    }
}
/// Node count and depth measured during expression validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    /// Number of expression nodes visited.
    pub nodes: u32,
    /// Maximum expression nesting, with the root at depth one.
    pub max_depth: u32,
}

/// Invokes a component, returning a CBOR value borrowed from `out`.
pub trait Invoke {
    /// Invoke a component with encoded parameters, returning its result borrowed from out.
    fn invoke<'a>(
        &mut self,
        component: i32,
        method: i32,
        params: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], i32>;
}

/// Invocation implementation for environments without external calls.
pub struct NoInvoke;

impl Invoke for NoInvoke {
    fn invoke<'a>(&mut self, _: i32, _: i32, _: &[u8], _: &'a mut [u8]) -> Result<&'a [u8], i32> {
        Err(crate::support::status::ERR_UNSUPPORTED)
    }
}

mod arena;
use arena::Arena;
use fval::compat::{Item, Writer};

/// Maximum encoded size of each AST, variables value, or invocation result.
pub const MAX_INPUT_BYTES: usize = 16_384;
/// Maximum nesting depth of CBOR values (the root is at depth zero).
pub const MAX_VALUE_DEPTH: u32 = 32;
/// Maximum entries in any CBOR map.
pub const MAX_MAP_ENTRIES: usize = 128;

impl Code {
    /// Encode a failure as a component status, preserving opaque invocation errors.
    pub fn to_i32(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::Unsupported => -1001,
            Self::Depth => -1002,
            Self::Nodes => -1003,
            Self::Malformed => -1004,
            Self::Type => -1005,
            Self::NotFound => -1006,
            Self::Arith => -1007,
            Self::Size => -1008,
            // Invocation codes are opaque; they are not a reversible encoding.
            Self::Invoke(rc) => rc,
        }
    }
    /// Decode a CEL status; unknown values remain opaque invocation errors.
    pub fn from_i32(n: i32) -> Self {
        match n {
            0 => Self::Ok,
            -1001 => Self::Unsupported,
            -1002 => Self::Depth,
            -1003 => Self::Nodes,
            -1004 => Self::Malformed,
            -1005 => Self::Type,
            -1006 => Self::NotFound,
            -1007 => Self::Arith,
            -1008 => Self::Size,
            n => Self::Invoke(n),
        }
    }
}

fn string(v: Val<'_>) -> Result<&[u8], Code> {
    match v {
        Val::Text(s) | Val::Bytes(s) => Ok(s),
        _ => Err(Code::Type),
    }
}
fn boolean(v: Val<'_>) -> Result<bool, Code> {
    if let Val::Bool(b) = v {
        Ok(b)
    } else {
        Err(Code::Type)
    }
}
fn contains(hay: &[u8], needle: &[u8], work: &mut u32) -> Result<bool, Code> {
    if needle.is_empty() {
        return Ok(true);
    }
    if needle.len() > hay.len() {
        return Ok(false);
    }
    let first = needle[0];
    let tail = &needle[1..];
    for (idx, &w) in hay[..=hay.len() - needle.len()].iter().enumerate() {
        if (idx & 15) == 0 {
            charge_work(work, 1)?;
        }
        if w == first {
            charge_work(work, (tail.len() / 32) as u32 + 1)?;
            if &hay[idx + 1..idx + needle.len()] == tail {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn arity(id: u64) -> Result<usize, Code> {
    match id {
        3 | 13 | 19 | 24 => Ok(1),
        4 | 23 => Ok(3),
        1 | 2 | 5..=12 | 14..=18 | 20..=22 => Ok(2),
        _ => Err(Code::Unsupported),
    }
}

fn select_value<'a>(
    operand: Val<'a>,
    field: Item<'_>,
    work: &mut u32,
) -> Result<Val<'a>, Code> {
    match (operand, field) {
        (Val::Map(m), Item::Uint(n)) => lookup_tag(m, n, work),
        (Val::Map(m), Item::Bytes(s)) => lookup(m, Val::Text(s), work),
        (Val::List(m), Item::Uint(n)) => lookup(
            m,
            Val::Int(i32::try_from(n).map_err(|_| Code::NotFound)?),
            work,
        ),
        (Val::Map(_) | Val::List(_), _) => Err(Code::Malformed),
        _ => Err(Code::Type),
    }
}

#[inline(never)]
pub(crate) fn apply<'a>(
    id: u64,
    a: Val<'a>,
    b: Option<Val<'a>>,
    arena: &mut Arena<'a>,
    work: &mut u32,
) -> Result<Val<'a>, Code> {
    match id {
        3 => return Ok(Val::Bool(!boolean(a)?)),
        13 => {
            return match a {
                Val::Int(x) => Ok(Val::Int(x.checked_neg().ok_or(Code::Arith)?)),
                _ => Err(Code::Type),
            };
        }
        19 => {
            let n = match a {
                Val::Text(s) => {
                    charge_work(work, 1 + (s.len() / 64) as u32)?;
                    core::str::from_utf8(s)
                        .map_err(|_| Code::Malformed)?
                        .chars()
                        .count()
                }
                Val::Bytes(s) => s.len(),
                Val::List(s) => list_len(s)?,
                Val::Map(s) => map_len(s, work)?,
                _ => return Err(Code::Type),
            };
            return Ok(Val::Int(i32::try_from(n).map_err(|_| Code::Size)?));
        }
        _ => {}
    }
    let b = b.ok_or(Code::Malformed)?;
    if id != 5 && id != 6 && (matches!(a, Val::Null) || matches!(b, Val::Null)) {
        return Err(Code::Type);
    }
    match id {
        5 | 6 => Ok(Val::Bool(equal(a, b, work)? == (id == 5))),
        7..=10 => {
            let ord = match (a, b) {
                (Val::Int(x), Val::Int(y)) => x.cmp(&y),
                (Val::Text(x), Val::Text(y)) | (Val::Bytes(x), Val::Bytes(y)) => {
                    charge_work(work, 1 + (x.len().min(y.len()) / 64) as u32)?;
                    x.cmp(y)
                }
                _ => return Err(Code::Type),
            };
            Ok(Val::Bool(match id {
                7 => ord.is_lt(),
                8 => !ord.is_gt(),
                9 => ord.is_gt(),
                _ => !ord.is_lt(),
            }))
        }
        11 => {
            let found = match b {
                Val::Text(s) | Val::Bytes(s) => contains(s, string(a)?, work)?,
                Val::List(c) => list_contains(c, a, work)?,
                Val::Map(s) => match lookup(s, a, work) {
                    Ok(_) => true,
                    Err(Code::NotFound) => false,
                    Err(e) => return Err(e),
                },
                _ => return Err(Code::Type),
            };
            Ok(Val::Bool(found))
        }
        12 => match (a, b) {
            (Val::Int(x), Val::Int(y)) => Ok(Val::Int(x.checked_add(y).ok_or(Code::Arith)?)),
            (Val::Text(x), Val::Text(y)) | (Val::Bytes(x), Val::Bytes(y)) => {
                charge_work(work, 1 + ((x.len().saturating_add(y.len())) / 64) as u32)?;
                let n = x.len().checked_add(y.len()).ok_or(Code::Size)?;
                let buf = arena.alloc(n).ok_or(Code::Size)?;
                buf[..x.len()].copy_from_slice(x);
                buf[x.len()..].copy_from_slice(y);
                if matches!(a, Val::Text(_)) {
                    Ok(Val::Text(buf))
                } else {
                    Ok(Val::Bytes(buf))
                }
            }
            _ => Err(Code::Type),
        },
        14..=17 => {
            let (Val::Int(x), Val::Int(y)) = (a, b) else {
                return Err(Code::Type);
            };
            Ok(Val::Int(
                match id {
                    14 => x.checked_sub(y),
                    15 => x.checked_mul(y),
                    16 => x.checked_div(y),
                    _ => x.checked_rem(y),
                }
                .ok_or(Code::Arith)?,
            ))
        }
        18 => match a {
            Val::Map(s) | Val::List(s) => lookup(s, b, work),
            _ => Err(Code::Type),
        },
        20..=22 => {
            let (x, y) = (string(a)?, string(b)?);
            Ok(Val::Bool(match id {
                20 => {
                    charge_work(work, 1 + (y.len() / 64) as u32)?;
                    x.starts_with(y)
                }
                21 => {
                    charge_work(work, 1 + (y.len() / 64) as u32)?;
                    x.ends_with(y)
                }
                _ => contains(x, y, work)?,
            }))
        }
        _ => Err(Code::Unsupported),
    }
}

type Span = (u16, u16);

#[inline]
fn ast_span(ast: &[u8], sub: &[u8]) -> Result<Span, Code> {
    let base = ast.as_ptr() as usize;
    let ptr = sub.as_ptr() as usize;
    let start = ptr.checked_sub(base).ok_or(Code::Malformed)?;
    let end = start.checked_add(sub.len()).ok_or(Code::Malformed)?;
    if end > ast.len() {
        return Err(Code::Malformed);
    }
    let s = u16::try_from(start).map_err(|_| Code::Size)?;
    let e = u16::try_from(end).map_err(|_| Code::Size)?;
    Ok((s, e))
}

#[inline]
fn next_container_elem(
    ast: &[u8],
    r: &mut fval::compat::Reader<'_>,
    map: bool,
) -> Result<(Span, Span), Code> {
    if map {
        let (count, mut pair) = array(take(r)?)?;
        if count != 2 {
            return Err(Code::Malformed);
        }
        let k = take(&mut pair)?;
        match one(k)? {
            Item::Bytes(_) | Item::Uint(_) | Item::Neg(_) => {
                value(k)?;
            }
            _ => return Err(Code::Malformed),
        }
        let e = take(&mut pair)?;
        if !pair.rest().is_empty() {
            return Err(Code::Malformed);
        }
        Ok((ast_span(ast, k)?, ast_span(ast, e)?))
    } else {
        Ok(((0, 0), ast_span(ast, take(r)?)?))
    }
}

#[derive(Clone, Copy)]
enum EvalState<'a> {
    Select { field: Span },
    HasSelect { field: Span },
    HasIndexA { idx: Span },
    HasIndexB { receiver: Val<'a> },
    LogicA { id: u8, rhs: Span },
    LogicB { id: u8, left_err: Option<Code> },
    Ternary { t_span: Span, f_span: Span },
    Unary { id: u8 },
    BinA { id: u8, rhs: Span },
    BinB { id: u8, lhs: Val<'a> },
    InvokeA { arg1: Span, arg2: Span },
    InvokeB { comp: i32, arg2: Span },
    InvokeC { comp: i32, method: i32 },
    Container {
        map: bool,
        n: u16,
        idx: u16,
        desc_off: u32,
        total_len: u32,
        cur_key: Span,
        rem: Span,
    },
}

#[derive(Clone, Copy)]
struct EvalEntry<'a> {
    depth: u8,
    state: EvalState<'a>,
}

struct Engine<'a, I> {
    vars: Container<'a>,
    arena: Arena<'a>,
    limits: Limits,
    left: u32,
    work: u32,
    inv: &'a mut I,
}

impl<'a, I: Invoke> Engine<'a, I> {
    #[inline(never)]
    fn eval_iterative(
        &mut self,
        ast: &'a [u8],
        frames: &mut [MaybeUninit<EvalEntry<'a>>],
    ) -> Result<Val<'a>, Code> {
        let mut sp = 0usize;
        let mut cur_expr: Option<(Span, u32)> = Some(((0, ast.len() as u16), 1));
        let word = size_of::<usize>();

        loop {
            let mut result: Result<Val<'a>, Code> = 'dispatch: loop {
                let (expr_span, depth) = match cur_expr.take() {
                    Some(x) => x,
                    None => break 'dispatch Err(Code::Malformed),
                };
                if depth > self.limits.max_depth || depth > 128 {
                    break 'dispatch Err(Code::Depth);
                }
                match self.left.checked_sub(1) {
                    Some(rem) => self.left = rem,
                    None => break 'dispatch Err(Code::Nodes),
                }
                let node_slice = &ast[expr_span.0 as usize..expr_span.1 as usize];
                let (kind, p) = match node(node_slice) {
                    Ok(v) => v,
                    Err(e) => break 'dispatch Err(e),
                };
                match kind {
                    1 => break 'dispatch constant(p),
                    2 => {
                        let res = (|| {
                            let f = fields(p)?;
                            let tag = uint(required(&f, 1)?)?;
                            if f[2].is_some() || f[3].is_some() {
                                return Err(Code::Malformed);
                            }
                            lookup_tag(self.vars, tag, &mut self.work)
                        })();
                        break 'dispatch res;
                    }
                    3 => {
                        let prep = (|| {
                            let f = fields(p)?;
                            if f[3].is_some() {
                                return Err(Code::Malformed);
                            }
                            let op_span = ast_span(ast, required(&f, 1)?)?;
                            let field_span = ast_span(ast, required(&f, 2)?)?;
                            Ok((op_span, field_span))
                        })();
                        match prep {
                            Ok((op_span, field_span)) => {
                                let Some(slot) = frames.get_mut(sp) else {
                                    break 'dispatch Err(Code::Depth);
                                };
                                slot.write(EvalEntry {
                                    depth: depth as u8,
                                    state: EvalState::Select { field: field_span },
                                });
                                sp += 1;
                                cur_expr = Some((op_span, depth + 1));
                            }
                            Err(e) => break 'dispatch Err(e),
                        }
                    }
                    4 => {
                        let prep: Result<Option<(EvalState<'a>, Span, u32)>, Code> = (|| {
                            let f = fields(p)?;
                            let id = uint(required(&f, 1)?)?;
                            let expected = arity(id)?;
                            let (n, mut r) = array(required(&f, 2)?)?;
                            let target = f[3];
                            if n.checked_add(usize::from(target.is_some())) != Some(expected) {
                                return Err(Code::Malformed);
                            }
                            let mut args = [None; 3];
                            let mut offset = 0;
                            if let Some(t) = target {
                                args[0] = Some(t);
                                offset = 1;
                            }
                            for i in 0..n {
                                args[i + offset] = Some(take(&mut r)?);
                            }
                            if !r.rest().is_empty() {
                                return Err(Code::Malformed);
                            }
                            if id == 23 {
                                static_int(args[0].ok_or(Code::Malformed)?)?;
                                static_int(args[1].ok_or(Code::Malformed)?)?;
                            }
                            if id == 24 {
                                let has_arg = args[0].ok_or(Code::Malformed)?;
                                let (hk, hp) = node(has_arg)?;
                                // Charge the presence operand node, as ordinary evaluation does.
                                if depth + 1 > self.limits.max_depth || depth + 1 > 128 {
                                    return Err(Code::Depth);
                                }
                                self.left = self.left.checked_sub(1).ok_or(Code::Nodes)?;
                                if hk == 3 {
                                    let hf = fields(hp)?;
                                    let op_span = ast_span(ast, required(&hf, 1)?)?;
                                    let field_span = ast_span(ast, required(&hf, 2)?)?;
                                    return Ok(Some((
                                        EvalState::HasSelect { field: field_span },
                                        op_span,
                                        depth + 2,
                                    )));
                                } else if hk == 4 {
                                    let hf = fields(hp)?;
                                    if uint(required(&hf, 1)?)? != 18 {
                                        return Err(Code::Malformed);
                                    }
                                    let (_, mut hr) = array(required(&hf, 2)?)?;
                                    let (receiver, index) = if let Some(t) = hf[3] {
                                        (t, take(&mut hr)?)
                                    } else {
                                        (take(&mut hr)?, take(&mut hr)?)
                                    };
                                    return Ok(Some((
                                        EvalState::HasIndexA {
                                            idx: ast_span(ast, index)?,
                                        },
                                        ast_span(ast, receiver)?,
                                        depth + 2,
                                    )));
                                } else {
                                    return Err(Code::Malformed);
                                }
                            }
                            let a0 = ast_span(ast, args[0].ok_or(Code::Malformed)?)?;
                            let state = if id == 1 || id == 2 {
                                EvalState::LogicA {
                                    id: id as u8,
                                    rhs: ast_span(ast, args[1].ok_or(Code::Malformed)?)?,
                                }
                            } else if id == 4 {
                                EvalState::Ternary {
                                    t_span: ast_span(ast, args[1].ok_or(Code::Malformed)?)?,
                                    f_span: ast_span(ast, args[2].ok_or(Code::Malformed)?)?,
                                }
                            } else if matches!(id, 3 | 13 | 19) {
                                EvalState::Unary { id: id as u8 }
                            } else if id == 23 {
                                EvalState::InvokeA {
                                    arg1: ast_span(ast, args[1].ok_or(Code::Malformed)?)?,
                                    arg2: ast_span(ast, args[2].ok_or(Code::Malformed)?)?,
                                }
                            } else {
                                EvalState::BinA {
                                    id: id as u8,
                                    rhs: ast_span(ast, args[1].ok_or(Code::Malformed)?)?,
                                }
                            };
                            Ok(Some((state, a0, depth + 1)))
                        })();
                        match prep {
                            Ok(Some((state, child_span, child_depth))) => {
                                let Some(slot) = frames.get_mut(sp) else {
                                    break 'dispatch Err(Code::Depth);
                                };
                                slot.write(EvalEntry {
                                    depth: depth as u8,
                                    state,
                                });
                                sp += 1;
                                cur_expr = Some((child_span, child_depth));
                            }
                            Ok(None) => unreachable!(),
                            Err(e) => break 'dispatch Err(e),
                        }
                    }
                    5 | 6 => {
                        enum Prep<'a> {
                            Empty(Val<'a>),
                            Push(EvalState<'a>, Span),
                        }
                        let map = kind == 6;
                        let prep = (|| -> Result<Prep<'a>, Code> {
                            let f = fields(p)?;
                            if f[2].is_some() || f[3].is_some() {
                                return Err(Code::Malformed);
                            }
                            let (n, mut r) = array(required(&f, 1)?)?;
                            if n > 128 {
                                return Err(Code::Size);
                            }
                            if n == 0 {
                                if !r.rest().is_empty() {
                                    return Err(Code::Malformed);
                                }
                                let buf = self.arena.alloc(2).ok_or(Code::Size)?;
                                buf[0] = if map {
                                    fval::wire::op::MAP
                                } else {
                                    fval::wire::op::LIST
                                };
                                buf[1] = fval::wire::op::BREAK;
                                return Ok(Prep::Empty(if map {
                                    Val::Map(Container::Wire(buf))
                                } else {
                                    Val::List(Container::Wire(buf))
                                }));
                            }
                            let desc_bytes = n.checked_mul(2 * word).ok_or(Code::Size)?;
                            let desc_off = self.arena.used();
                            let _ = self.arena.alloc(desc_bytes).ok_or(Code::Size)?;
                            let (cur_key, expr_span) = next_container_elem(ast, &mut r, map)?;
                            let rem = ast_span(ast, r.rest())?;
                            Ok(Prep::Push(
                                EvalState::Container {
                                    map,
                                    n: n as u16,
                                    idx: 0,
                                    desc_off: u32::try_from(desc_off).map_err(|_| Code::Size)?,
                                    total_len: 9,
                                    cur_key,
                                    rem,
                                },
                                expr_span,
                            ))
                        })();
                        match prep {
                            Ok(Prep::Empty(val)) => break 'dispatch Ok(val),
                            Ok(Prep::Push(state, first_expr)) => {
                                let Some(slot) = frames.get_mut(sp) else {
                                    break 'dispatch Err(Code::Depth);
                                };
                                slot.write(EvalEntry {
                                    depth: depth as u8,
                                    state,
                                });
                                sp += 1;
                                cur_expr = Some((first_expr, depth + 1));
                            }
                            Err(e) => break 'dispatch Err(e),
                        }
                    }
                    _ => break 'dispatch Err(Code::Malformed),
                }
            };

            // Unwind frames until either empty (return final result) or a frame dispatches next child.
            let mut next_child: Option<(Span, u32)> = None;
            loop {
                if sp == 0 {
                    return result;
                }
                sp -= 1;
                // SAFETY: `frames[sp]` was initialized before `sp` was incremented.
                let entry = unsafe { frames[sp].assume_init() };
                let depth = entry.depth as u32;

                result = match entry.state {
                    EvalState::Select { field } => match result {
                        Ok(operand) => (|| {
                            let item = one(&ast[field.0 as usize..field.1 as usize])?;
                            select_value(operand, item, &mut self.work)
                        })(),
                        Err(e) => Err(e),
                    },
                    EvalState::HasSelect { field } => match result {
                        Ok(operand) => (|| {
                            let item = one(&ast[field.0 as usize..field.1 as usize])?;
                            match select_value(operand, item, &mut self.work) {
                                Ok(_) => Ok(Val::Bool(true)),
                                Err(Code::NotFound) => Ok(Val::Bool(false)),
                                Err(e) => Err(e),
                            }
                        })(),
                        Err(e) => Err(e),
                    },
                    EvalState::HasIndexA { idx } => match result {
                        Ok(receiver) => {
                            let Some(slot) = frames.get_mut(sp) else {
                                return Err(Code::Depth);
                            };
                            slot.write(EvalEntry {
                                depth: entry.depth,
                                state: EvalState::HasIndexB { receiver },
                            });
                            sp += 1;
                            next_child = Some((idx, depth + 2));
                            break;
                        }
                        Err(e) => Err(e),
                    },
                    EvalState::HasIndexB { receiver } => match result {
                        Ok(index) => match match receiver {
                            Val::Map(s) | Val::List(s) => lookup(s, index, &mut self.work),
                            _ => Err(Code::Type),
                        } {
                            Ok(_) => Ok(Val::Bool(true)),
                            Err(Code::NotFound) => Ok(Val::Bool(false)),
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    },
                    EvalState::LogicA { id, rhs } => {
                        let left = result.and_then(boolean);
                        let absorb = id == 1;
                        match left {
                            Err(e)
                                if !matches!(
                                    e,
                                    Code::NotFound | Code::Type | Code::Arith | Code::Invoke(_)
                                ) =>
                            {
                                Err(e)
                            }
                            Ok(b) if b == absorb => Ok(Val::Bool(absorb)),
                            _ => {
                                let Some(slot) = frames.get_mut(sp) else {
                                    return Err(Code::Depth);
                                };
                                slot.write(EvalEntry {
                                    depth: entry.depth,
                                    state: EvalState::LogicB {
                                        id,
                                        left_err: left.err(),
                                    },
                                });
                                sp += 1;
                                next_child = Some((rhs, depth + 1));
                                break;
                            }
                        }
                    }
                    EvalState::LogicB { id, left_err } => {
                        let right = result.and_then(boolean);
                        let absorb = id == 1;
                        match right {
                            Err(e)
                                if !matches!(
                                    e,
                                    Code::NotFound | Code::Type | Code::Arith | Code::Invoke(_)
                                ) =>
                            {
                                Err(e)
                            }
                            Ok(b) if b == absorb => Ok(Val::Bool(absorb)),
                            _ => match (left_err, right) {
                                (Some(e), _) => Err(e),
                                (_, Err(e)) => Err(e),
                                _ => Ok(Val::Bool(!absorb)),
                            },
                        }
                    }
                    EvalState::Ternary { t_span, f_span } => match result.and_then(boolean) {
                        Ok(cond) => {
                            next_child = Some((if cond { t_span } else { f_span }, depth + 1));
                            break;
                        }
                        Err(e) => Err(e),
                    },
                    EvalState::Unary { id } => match result {
                        Ok(a) => apply(id as u64, a, None, &mut self.arena, &mut self.work),
                        Err(e) => Err(e),
                    },
                    EvalState::BinA { id, rhs } => match result {
                        Ok(lhs) => {
                            let Some(slot) = frames.get_mut(sp) else {
                                return Err(Code::Depth);
                            };
                            slot.write(EvalEntry {
                                depth: entry.depth,
                                state: EvalState::BinB { id, lhs },
                            });
                            sp += 1;
                            next_child = Some((rhs, depth + 1));
                            break;
                        }
                        Err(e) => Err(e),
                    },
                    EvalState::BinB { id, lhs } => match result {
                        Ok(b) => apply(id as u64, lhs, Some(b), &mut self.arena, &mut self.work),
                        Err(e) => Err(e),
                    },
                    EvalState::InvokeA { arg1, arg2 } => match result {
                        Ok(Val::Int(comp)) => {
                            let Some(slot) = frames.get_mut(sp) else {
                                return Err(Code::Depth);
                            };
                            slot.write(EvalEntry {
                                depth: entry.depth,
                                state: EvalState::InvokeB { comp, arg2 },
                            });
                            sp += 1;
                            next_child = Some((arg1, depth + 1));
                            break;
                        }
                        Ok(_) => Err(Code::Type),
                        Err(e) => Err(e),
                    },
                    EvalState::InvokeB { comp, arg2 } => match result {
                        Ok(Val::Int(method)) => {
                            let Some(slot) = frames.get_mut(sp) else {
                                return Err(Code::Depth);
                            };
                            slot.write(EvalEntry {
                                depth: entry.depth,
                                state: EvalState::InvokeC { comp, method },
                            });
                            sp += 1;
                            next_child = Some((arg2, depth + 1));
                            break;
                        }
                        Ok(_) => Err(Code::Type),
                        Err(e) => Err(e),
                    },
                    EvalState::InvokeC { comp, method } => match result {
                        Ok(c) => self.eval_invoke(Val::Int(comp), Val::Int(method), c),
                        Err(e) => Err(e),
                    },
                    EvalState::Container {
                        map,
                        n,
                        idx,
                        desc_off,
                        total_len,
                        cur_key,
                        rem,
                    } => match result {
                        Ok(v) => {
                            enum ContainerStep<'a> {
                                Next(EvalState<'a>, Span),
                                Done(u32),
                            }
                            let step = (|| -> Result<ContainerStep<'a>, Code> {
                                let key = if cur_key.0 != cur_key.1 {
                                    Some(&ast[cur_key.0 as usize..cur_key.1 as usize])
                                } else {
                                    None
                                };
                                let size = encoded_len(v)?
                                    .checked_add(key.map_or(0, |k| k.len()))
                                    .ok_or(Code::Size)?;
                                let chunk_off = self.arena.used();
                                let buf = self.arena.alloc(size).ok_or(Code::Size)?;
                                let mut w = Writer::new(buf);
                                if let Some(k) = key {
                                    w.raw(k);
                                }
                                write_val(&mut w, v);
                                let chunk_len = w.finish().ok_or(Code::Size)?.len();

                                let mut desc_entry = [0u8; 2 * size_of::<usize>()];
                                desc_entry[..word].copy_from_slice(&chunk_off.to_ne_bytes());
                                desc_entry[word..].copy_from_slice(&chunk_len.to_ne_bytes());
                                self.arena
                                    .write_allocated(
                                        desc_off as usize + (idx as usize) * 2 * word,
                                        &desc_entry,
                                    )
                                    .ok_or(Code::Size)?;
                                let total_len = u32::try_from(chunk_len)
                                    .ok()
                                    .and_then(|cl| total_len.checked_add(cl))
                                    .ok_or(Code::Size)?;
                                let next_idx = idx + 1;
                                if next_idx < n {
                                    let mut r = fval::compat::Reader::new(
                                        &ast[rem.0 as usize..rem.1 as usize],
                                    );
                                    let (next_key, next_expr) =
                                        next_container_elem(ast, &mut r, map)?;
                                    let next_rem = ast_span(ast, r.rest())?;
                                    return Ok(ContainerStep::Next(
                                        EvalState::Container {
                                            map,
                                            n,
                                            idx: next_idx,
                                            desc_off,
                                            total_len,
                                            cur_key: next_key,
                                            rem: next_rem,
                                        },
                                        next_expr,
                                    ));
                                }
                                if rem.0 != rem.1 {
                                    return Err(Code::Malformed);
                                }
                                Ok(ContainerStep::Done(total_len))
                            })();
                            match step {
                                Ok(ContainerStep::Next(next_state, next_expr)) => {
                                    let Some(slot) = frames.get_mut(sp) else {
                                        return Err(Code::Depth);
                                    };
                                    slot.write(EvalEntry {
                                        depth: entry.depth,
                                        state: next_state,
                                    });
                                    sp += 1;
                                    next_child = Some((next_expr, depth + 1));
                                    break;
                                }
                                Ok(ContainerStep::Done(final_len)) => (|| {
                                    let buf = self.arena.alloc(final_len as usize).ok_or(Code::Size)?;
                                    let mut written = {
                                        let mut w = Writer::new(&mut *buf);
                                        if map {
                                            w.begin_map();
                                        } else {
                                            w.begin_list();
                                        }
                                        w.finish().ok_or(Code::Size)?.len()
                                    };
                                    for j in 0..n as usize {
                                        let mut desc_entry = [0u8; 2 * size_of::<usize>()];
                                        self.arena
                                            .copy_allocated(
                                                desc_off as usize + j * 2 * word,
                                                &mut desc_entry,
                                            )
                                            .ok_or(Code::Size)?;
                                        let mut off_b = [0u8; size_of::<usize>()];
                                        let mut sz_b = [0u8; size_of::<usize>()];
                                        off_b.copy_from_slice(&desc_entry[..word]);
                                        sz_b.copy_from_slice(&desc_entry[word..]);
                                        let sz = usize::from_ne_bytes(sz_b);
                                        let end = written.checked_add(sz).ok_or(Code::Size)?;
                                        self.arena
                                            .copy_allocated(
                                                usize::from_ne_bytes(off_b),
                                                buf.get_mut(written..end).ok_or(Code::Size)?,
                                            )
                                            .ok_or(Code::Size)?;
                                        written = end;
                                    }
                                    *buf.get_mut(written).ok_or(Code::Size)? =
                                        fval::wire::op::BREAK;
                                    written += 1;
                                    let data = &buf[..written];
                                    validate_value(data, 0)?;
                                    if map {
                                        Ok(Val::Map(Container::Wire(data)))
                                    } else {
                                        Ok(Val::List(Container::Wire(data)))
                                    }
                                })(),
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e),
                    },
                };
                if next_child.is_some() {
                    break;
                }
            }
            cur_expr = next_child;
        }
    }
    #[inline(never)]
    fn eval_invoke(&mut self, a: Val<'a>, b: Val<'a>, c: Val<'a>) -> Result<Val<'a>, Code> {
        let (Val::Int(comp), Val::Int(method), Val::Map(params)) = (a, b, c) else {
            return Err(Code::Type);
        };
        let params_wire = match params {
            Container::Wire(p) => p,
            Container::IndexedWire(iw, off) => iw
                .val_at(off)
                .and_then(|wv| wv.raw_value_bytes())
                .map_err(|_| Code::Malformed)?,
            Container::Flat(f, bw, wi) => {
                let fv = f.val_at(bw as usize, wi as usize).map_err(|_| Code::Malformed)?;
                let need = encoded_len(c)?;
                let pbuf = self.arena.alloc(need).ok_or(Code::Size)?;
                let mut enc = fval::wire::Encoder::from_slice(pbuf);
                fv.to_wire(&mut enc).map_err(|e| match e {
                    fval::Error::BufFull => Code::Size,
                    _ => Code::Malformed,
                })?;
                enc.finish_slice()
            }
        };
        let len = self.arena.remaining() / 4;
        let buf = self.arena.alloc(len).ok_or(Code::Size)?;
        let result = self
            .inv
            .invoke(comp, method, params_wire, buf)
            .map_err(Code::Invoke)?;
        validate_value(result, 0)?;
        value(result)
    }
}

#[inline(never)]
fn eval_inner<'a, I: Invoke>(
    ast: &'a [u8],
    info: NodeInfo,
    vars: Container<'a>,
    scratch: &'a mut [u8],
    limits: Limits,
    inv: &'a mut I,
) -> Result<Val<'a>, Code> {
    let frame_count = (info.max_depth as usize).max(1);
    let align_off = scratch.as_ptr().align_offset(align_of::<EvalEntry<'a>>());
    if align_off > scratch.len() {
        return Err(Code::Size);
    }
    let aligned = &mut scratch[align_off..];
    let frame_bytes = frame_count
        .checked_mul(size_of::<EvalEntry<'a>>())
        .ok_or(Code::Size)?;
    if aligned.len() < frame_bytes {
        return Err(Code::Size);
    }
    let (raw_frames, rest) = aligned.split_at_mut(frame_bytes);
    // SAFETY: `raw_frames` is aligned to `align_of::<EvalEntry<'a>>()`, has exact byte size
    // `frame_count * size_of::<EvalEntry<'a>>()`, and `MaybeUninit<EvalEntry<'a>>` needs no
    // initialization or drop glue; `rest` is strictly disjoint.
    let frames = unsafe {
        core::slice::from_raw_parts_mut(
            raw_frames.as_mut_ptr().cast::<MaybeUninit<EvalEntry<'a>>>(),
            frame_count,
        )
    };
    let mut e = Engine {
        vars,
        arena: Arena::new(rest),
        limits,
        left: limits.max_nodes,
        work: limits.max_nodes.saturating_mul(64),
        inv,
    };
    e.eval_iterative(ast, frames)
}

/// Evaluate an expression, returning one Part 1 value borrowed from `out`.
pub fn eval<'o>(
    ast: &[u8],
    vars: &[u8],
    scratch: &mut [u8],
    out: &'o mut [u8],
    limits: Limits,
    inv: &mut impl Invoke,
) -> Result<&'o [u8], Code> {
    let info = check(ast, &limits)?;
    if vars.len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    if !matches!(one(vars)?, Item::BeginMap | Item::BeginTagged) {
        return Err(Code::Malformed);
    }
    validate_value(vars, 0)?;
    let v = eval_inner(ast, info, Container::Wire(vars), scratch, limits, inv)?;
    let mut w = Writer::new(out);
    write_val(&mut w, v);
    w.finish().ok_or(Code::Size)
}

/// Evaluate an expression against an [`fval::wire_index::IndexedWire`] (`fval2` + optional
/// `WIRE_HASH_U16` detached index), returning one Part 1 value borrowed from `out`.
pub fn eval_indexed_wire<'o>(
    ast: &[u8],
    vars: &fval::wire_index::IndexedWire<'_>,
    scratch: &mut [u8],
    out: &'o mut [u8],
    limits: Limits,
    inv: &mut impl Invoke,
) -> Result<&'o [u8], Code> {
    let info = check(ast, &limits)?;
    validate_indexed_wire_value(vars, 0)?;
    let root = vars.root().map_err(|_| Code::Malformed)?;
    if !matches!(
        root.token().map_err(|_| Code::Malformed)?,
        fval::wire::Token::BeginMap | fval::wire::Token::BeginTagged
    ) {
        return Err(Code::Malformed);
    }
    let v = eval_inner(
        ast,
        info,
        Container::IndexedWire(vars, 0),
        scratch,
        limits,
        inv,
    )?;
    let mut w = Writer::new(out);
    write_val(&mut w, v);
    w.finish().ok_or(Code::Size)
}

/// Evaluate an expression against an aligned Part 2 [`fval::flat::Flat`] buffer (using O(1) hash
/// lookups when indexed and O(log N) binary search when sorted), returning one Part 1 value
/// borrowed from `out`.
pub fn eval_flat<'o>(
    ast: &[u8],
    vars: &fval::flat::Flat<'_>,
    scratch: &mut [u8],
    out: &'o mut [u8],
    limits: Limits,
    inv: &mut impl Invoke,
) -> Result<&'o [u8], Code> {
    let info = check(ast, &limits)?;
    validate_flat_value(vars, 0)?;
    let root = vars.root();
    if !matches!(
        root.kind().map_err(|_| Code::Malformed)?,
        fval::flat::Kind::Map | fval::flat::Kind::Tagged
    ) {
        return Err(Code::Malformed);
    }
    let (bw, wi) = root.val_pos();
    let v = eval_inner(
        ast,
        info,
        Container::Flat(vars, bw as u32, wi as u32),
        scratch,
        limits,
        inv,
    )?;
    let mut w = Writer::new(out);
    write_val(&mut w, v);
    w.finish().ok_or(Code::Size)
}

#[inline(never)]
fn walk_iterative(ast: &[u8], limits: &Limits, policy: bool) -> Result<NodeInfo, Code> {
    #[derive(Clone, Copy)]
    struct WalkFrame {
        cur: u16,
        end: u16,
        rem: u16,
        depth: u8,
        is_map: bool,
    }
    let mut info = NodeInfo {
        nodes: 0,
        max_depth: 0,
    };
    let mut stack = [WalkFrame {
        cur: 0,
        end: 0,
        rem: 0,
        depth: 0,
        is_map: false,
    }; 130];
    let mut sp = 0usize;
    let mut cur_node: Option<(&[u8], u32)> = Some((ast, 1));

    loop {
        let (node_slice, depth) = if let Some(n) = cur_node.take() {
            n
        } else {
            if sp == 0 {
                break;
            }
            let frame = &mut stack[sp - 1];
            if frame.rem == 0 {
                if frame.cur != frame.end {
                    return Err(Code::Malformed);
                }
                sp -= 1;
                continue;
            }
            frame.rem -= 1;
            let mut r = fval::compat::Reader::new(&ast[frame.cur as usize..frame.end as usize]);
            let child = if frame.is_map {
                let (count, mut pair) = array(take(&mut r)?)?;
                if count != 2 {
                    return Err(Code::Malformed);
                }
                let key = take(&mut pair)?;
                match one(key)? {
                    Item::Bytes(_) | Item::Uint(_) | Item::Neg(_) => {
                        value(key)?;
                    }
                    _ => return Err(Code::Malformed),
                }
                let val_expr = take(&mut pair)?;
                if !pair.rest().is_empty() {
                    return Err(Code::Malformed);
                }
                val_expr
            } else {
                take(&mut r)?
            };
            frame.cur = frame.end - r.rest().len() as u16;
            (child, frame.depth as u32)
        };

        if depth > limits.max_depth || depth > 128 {
            return Err(Code::Depth);
        }
        info.nodes = info.nodes.checked_add(1).ok_or(Code::Nodes)?;
        if info.nodes > limits.max_nodes {
            return Err(Code::Nodes);
        }
        info.max_depth = info.max_depth.max(depth);
        let (k, p) = node(node_slice)?;
        match k {
            1 => {
                constant(p)?;
            }
            2 => {
                let f = fields(p)?;
                uint(required(&f, 1)?)?;
                if f[2].is_some() || f[3].is_some() {
                    return Err(Code::Malformed);
                }
            }
            3 => {
                let f = fields(p)?;
                if f[3].is_some() {
                    return Err(Code::Malformed);
                }
                match one(required(&f, 2)?)? {
                    Item::Uint(_) | Item::Bytes(_) => {}
                    _ => return Err(Code::Malformed),
                }
                cur_node = Some((required(&f, 1)?, depth + 1));
            }
            4 | 5 => {
                let f = fields(p)?;
                let (arr, target) = if k == 4 {
                    let id = uint(required(&f, 1)?)?;
                    if policy && id == 23 {
                        return Err(Code::Unsupported);
                    }
                    let (n, mut r) = array(required(&f, 2)?)?;
                    if n.checked_add(usize::from(f[3].is_some())) != Some(arity(id)?) {
                        return Err(Code::Malformed);
                    }
                    if id == 23 {
                        if let Some(t) = f[3] {
                            static_int(t)?;
                            static_int(take(&mut r)?)?;
                        } else {
                            static_int(take(&mut r)?)?;
                            static_int(take(&mut r)?)?;
                        }
                    }
                    if id == 24 {
                        let expr = if let Some(t) = f[3] {
                            t
                        } else {
                            let (_, mut rr) = array(required(&f, 2)?)?;
                            take(&mut rr)?
                        };
                        let (kind, payload) = node(expr)?;
                        if kind != 3 && !(kind == 4 && uint(required(&fields(payload)?, 1)?)? == 18)
                        {
                            return Err(Code::Malformed);
                        }
                    }
                    (required(&f, 2)?, f[3])
                } else {
                    if f[2].is_some() || f[3].is_some() {
                        return Err(Code::Malformed);
                    }
                    (required(&f, 1)?, None)
                };
                let (n, body) = array(arr)?;
                if k == 5 && n > 128 {
                    return Err(Code::Size);
                }
                if n > 0 {
                    let (bs, be) = ast_span(ast, body.rest())?;
                    let slot = stack.get_mut(sp).ok_or(Code::Depth)?;
                    *slot = WalkFrame {
                        cur: bs,
                        end: be,
                        rem: n as u16,
                        depth: (depth + 1) as u8,
                        is_map: false,
                    };
                    sp += 1;
                }
                if let Some(t) = target {
                    cur_node = Some((t, depth + 1));
                }
            }
            6 => {
                let f = fields(p)?;
                if f[2].is_some() || f[3].is_some() {
                    return Err(Code::Malformed);
                }
                let (n, body) = array(required(&f, 1)?)?;
                if n > 128 {
                    return Err(Code::Size);
                }
                if n > 0 {
                    let (bs, be) = ast_span(ast, body.rest())?;
                    let slot = stack.get_mut(sp).ok_or(Code::Depth)?;
                    *slot = WalkFrame {
                        cur: bs,
                        end: be,
                        rem: n as u16,
                        depth: (depth + 1) as u8,
                        is_map: true,
                    };
                    sp += 1;
                }
            }
            _ => return Err(Code::Malformed),
        }
    }
    Ok(info)
}

/// Validate an expression and report its size and nesting depth.
pub fn check(ast: &[u8], limits: &Limits) -> Result<NodeInfo, Code> {
    if ast.len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    walk_iterative(ast, limits, false)
}

/// Validate a pure policy, rejecting invocation in every branch.
pub fn check_policy(ast: &[u8], limits: &Limits) -> Result<NodeInfo, Code> {
    if ast.len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    walk_iterative(ast, limits, true)
}

/// Evaluate a validated, invocation-free policy; non-boolean results fail closed.
pub fn eval_policy(
    ast: &[u8],
    vars: &[u8],
    scratch: &mut [u8],
    limits: Limits,
) -> Result<bool, Code> {
    let info = check_policy(ast, &limits)?;
    if vars.len() > MAX_INPUT_BYTES {
        return Err(Code::Size);
    }
    if !matches!(one(vars)?, Item::BeginMap | Item::BeginTagged) {
        return Err(Code::Malformed);
    }
    validate_value(vars, 0)?;
    let mut inv = NoInvoke;
    boolean(eval_inner(
        ast,
        info,
        Container::Wire(vars),
        scratch,
        limits,
        &mut inv,
    )?)
}

/// Evaluate a validated, invocation-free policy against an [`fval::wire_index::IndexedWire`];
/// non-boolean results fail closed.
pub fn eval_policy_indexed_wire(
    ast: &[u8],
    vars: &fval::wire_index::IndexedWire<'_>,
    scratch: &mut [u8],
    limits: Limits,
) -> Result<bool, Code> {
    let info = check_policy(ast, &limits)?;
    validate_indexed_wire_value(vars, 0)?;
    let root = vars.root().map_err(|_| Code::Malformed)?;
    if !matches!(
        root.token().map_err(|_| Code::Malformed)?,
        fval::wire::Token::BeginMap | fval::wire::Token::BeginTagged
    ) {
        return Err(Code::Malformed);
    }
    let mut inv = NoInvoke;
    boolean(eval_inner(
        ast,
        info,
        Container::IndexedWire(vars, 0),
        scratch,
        limits,
        &mut inv,
    )?)
}

/// Evaluate a validated, invocation-free policy against an aligned Part 2 [`fval::flat::Flat`]
/// buffer; non-boolean results fail closed.
pub fn eval_policy_flat(
    ast: &[u8],
    vars: &fval::flat::Flat<'_>,
    scratch: &mut [u8],
    limits: Limits,
) -> Result<bool, Code> {
    let info = check_policy(ast, &limits)?;
    validate_flat_value(vars, 0)?;
    let root = vars.root();
    if !matches!(
        root.kind().map_err(|_| Code::Malformed)?,
        fval::flat::Kind::Map | fval::flat::Kind::Tagged
    ) {
        return Err(Code::Malformed);
    }
    let (bw, wi) = root.val_pos();
    let mut inv = NoInvoke;
    boolean(eval_inner(
        ast,
        info,
        Container::Flat(vars, bw as u32, wi as u32),
        scratch,
        limits,
        &mut inv,
    )?)
}

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    use std::{vec, vec::Vec};
    fn enc(f: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
        let mut buf = [0; 4096];
        let mut w = Writer::new(&mut buf);
        f(&mut w);
        w.finish().unwrap().to_vec()
    }
    fn lit(n: i32) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(1).begin_tagged().uint(1).int(n.into()).end().end();
        })
    }
    fn b(v: bool) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(1).begin_tagged().uint(3).boolean(v).end().end();
        })
    }
    fn txt(s: &str) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(1).begin_tagged().uint(5).text(s).end().end();
        })
    }
    fn bytes(s: &[u8]) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(1).begin_tagged().uint(6).bytes(s).end().end();
        })
    }
    fn ident(n: u64) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(2).begin_tagged().uint(1).uint(n).end().end();
        })
    }
    fn call(id: u64, args: &[Vec<u8>]) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged()
                .uint(4)
                .begin_tagged()
                .uint(1)
                .uint(id)
                .uint(2)
                .begin_list();
            for a in args {
                w.raw(a);
            }
            w.end().end().end();
        })
    }
    fn list(args: &[Vec<u8>]) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(5).begin_tagged().uint(1).begin_list();
            for a in args {
                w.raw(a);
            }
            w.end().end().end();
        })
    }
    fn select(expr: Vec<u8>, key: &[u8]) -> Vec<u8> {
        enc(|w| {
            w.begin_tagged().uint(3).begin_tagged().uint(1).raw(&expr).uint(2).raw(key).end().end();
        })
    }
    fn run(a: &[u8], vars: &[u8]) -> Result<Vec<u8>, Code> {
        let mut scratch = [0; 8192];
        let mut out = [0; 4096];
        eval(
            a,
            vars,
            &mut scratch,
            &mut out,
            Limits::default(),
            &mut NoInvoke,
        )
        .map(|x| x.to_vec())
    }
    fn ev(a: &[u8]) -> Result<Vec<u8>, Code> {
        run(a, &[0xf4, 0xff])
    }
    fn integer(n: i32) -> Vec<u8> {
        enc(|w| {
            w.int(n.into());
        })
    }
    fn truth(x: bool) -> Vec<u8> {
        enc(|w| {
            w.boolean(x);
        })
    }
    fn bin(id: u64, a: Vec<u8>, b: Vec<u8>) -> Result<Vec<u8>, Code> {
        ev(&call(id, &[a, b]))
    }
    #[test]
    fn arithmetic_add() {
        assert_eq!(bin(12, lit(3), lit(4)), Ok(integer(7)));
        assert_eq!(bin(12, lit(i32::MAX), lit(1)), Err(Code::Arith));
    }
    #[test]
    fn arithmetic_sub() {
        assert_eq!(bin(14, lit(3), lit(4)), Ok(integer(-1)));
        assert_eq!(bin(14, lit(i32::MIN), lit(1)), Err(Code::Arith));
    }
    #[test]
    fn arithmetic_mul() {
        assert_eq!(bin(15, lit(3), lit(4)), Ok(integer(12)));
        assert_eq!(bin(15, lit(i32::MAX), lit(2)), Err(Code::Arith));
    }
    #[test]
    fn arithmetic_div() {
        assert_eq!(bin(16, lit(9), lit(3)), Ok(integer(3)));
        assert_eq!(bin(16, lit(1), lit(0)), Err(Code::Arith));
        assert_eq!(bin(16, lit(i32::MIN), lit(-1)), Err(Code::Arith));
    }
    #[test]
    fn arithmetic_rem() {
        assert_eq!(bin(17, lit(10), lit(3)), Ok(integer(1)));
        assert_eq!(bin(17, lit(1), lit(0)), Err(Code::Arith));
    }
    #[test]
    fn unary() {
        assert_eq!(ev(&call(13, &[lit(5)])), Ok(integer(-5)));
        assert_eq!(ev(&call(3, &[b(true)])), Ok(truth(false)));
        assert_eq!(ev(&call(13, &[lit(i32::MIN)])), Err(Code::Arith));
    }
    #[test]
    fn short_circuit() {
        let bad = call(16, &[lit(1), lit(0)]);
        assert_eq!(bin(2, b(false), bad.clone()), Ok(truth(false)));
        assert_eq!(bin(1, b(true), bad), Ok(truth(true)));
        assert_eq!(ev(&call(4, &[b(true), lit(8), ident(88)])), Ok(integer(8)));
    }
    #[test]
    fn bools() {
        assert_eq!(bin(1, b(false), b(true)), Ok(truth(true)));
        assert_eq!(bin(2, b(true), b(false)), Ok(truth(false)));
        assert_eq!(bin(2, lit(1), b(false)), Ok(truth(false)));
    }
    #[test]
    fn equality() {
        assert_eq!(bin(5, txt("abc"), bytes(b"abc")), Ok(truth(true)));
        assert_eq!(bin(6, lit(2), lit(3)), Ok(truth(true)));
        assert_eq!(bin(5, b(true), lit(3)), Ok(truth(false)));
    }
    #[test]
    fn ordering() {
        for (id, x) in [(7, true), (8, true), (9, false), (10, false)] {
            assert_eq!(bin(id, lit(1), lit(2)), Ok(truth(x)));
        }
        assert_eq!(bin(7, txt("a"), txt("b")), Ok(truth(true)));
        assert_eq!(bin(7, txt("a"), bytes(b"b")), Err(Code::Type));
    }
    #[test]
    fn strings() {
        assert_eq!(
            bin(12, txt("a"), txt("b")),
            Ok(enc(|w| {
                w.text("ab");
            }))
        );
        assert_eq!(
            bin(12, bytes(b"a"), bytes(b"b")),
            Ok(enc(|w| {
                w.bytes(b"ab");
            }))
        );
        assert_eq!(bin(12, txt("a"), bytes(b"b")), Err(Code::Type));
        assert_eq!(ev(&call(19, &[txt("abc")])), Ok(integer(3)));
    }
    #[test]
    fn string_functions() {
        for (id, s) in [(20, "ab"), (21, "bc"), (22, "b")] {
            assert_eq!(bin(id, txt("abc"), txt(s)), Ok(truth(true)));
        }
        assert_eq!(bin(22, txt("abc"), txt("")), Ok(truth(true)));
    }
    #[test]
    fn membership() {
        assert_eq!(bin(11, lit(2), list(&[lit(1), lit(2)])), Ok(truth(true)));
        assert_eq!(bin(11, txt("bc"), txt("abcd")), Ok(truth(true)));
        let vars = enc(|w| {
            w.begin_tagged().uint(1).begin_map().text("x").int(9).end().end();
        });
        assert_eq!(
            run(&call(11, &[txt("x"), ident(1)]), &vars),
            Ok(truth(true))
        );
    }
    #[test]
    fn lists() {
        let l = list(&[lit(7), lit(8)]);
        assert_eq!(bin(18, l.clone(), lit(1)), Ok(integer(8)));
        assert_eq!(bin(18, l, lit(2)), Err(Code::NotFound));
    }
    #[test]
    fn maps() {
        let vars = enc(|w| {
            w.begin_tagged()
                .uint(1)
                .begin_map()
                .uint(7)
                .begin_map()
                .text("x")
                .int(8)
                .end()
                .text("a")
                .int(3)
                .end()
                .end();
        });
        let s = select(select(ident(1), &[7]), &[0x81, b'x']);
        assert_eq!(run(&s, &vars), Ok(integer(8)));
        assert_eq!(run(&select(ident(1), &[0x81, b'a']), &vars), Ok(integer(3)));
        assert_eq!(run(&ident(2), &vars), Err(Code::NotFound));
    }
    #[test]
    fn validation() {
        let a = call(12, &[lit(1), call(15, &[lit(2), lit(3)])]);
        assert_eq!(
            check(&a, &Limits::default()),
            Ok(NodeInfo {
                nodes: 5,
                max_depth: 3
            })
        );
        assert_eq!(
            check(
                &a,
                &Limits {
                    max_depth: 2,
                    max_nodes: 99
                }
            ),
            Err(Code::Depth)
        );
        assert_eq!(
            check(
                &a,
                &Limits {
                    max_depth: 9,
                    max_nodes: 4
                }
            ),
            Err(Code::Nodes)
        );
    }
    #[test]
    fn malformed() {
        let a = call(12, &[lit(1), lit(2)]);
        for n in 0..a.len() {
            assert!(ev(&a[..n]).is_err());
        }
        assert_eq!(ev(&[0]), Err(Code::Malformed));
        assert_eq!(ev(&[0xf4, 6, 0xf4, 0xff, 0xff]), Err(Code::Malformed));
        assert_eq!(ev(&[0xf4, 7, 0xf4, 0xff, 0xff]), Err(Code::Unsupported));
        assert_eq!(ev(&[0xf4, 1, 0xf4, 4, 0, 0xff, 0xff]), Err(Code::Unsupported));
        assert_eq!(ev(&call(12, &[lit(1)])), Err(Code::Malformed));
    }
    #[test]
    fn presence_logic_and_policy() {
        let missing = select(ident(1), &[0x81, b'x']);
        let vars = [0xf4, 1, 0xf3, 0xff, 0xff];
        assert_eq!(
            run(&call(24, core::slice::from_ref(&missing)), &vars),
            Ok(truth(false))
        );
        assert_eq!(
            run(&call(24, &[select(lit(1), &[0x81, b'x'])]), &vars),
            Err(Code::Type)
        );
        assert_eq!(
            run(&call(1, &[missing.clone(), b(true)]), &vars),
            Ok(truth(true))
        );
        assert_eq!(
            run(&call(2, &[missing.clone(), b(false)]), &vars),
            Ok(truth(false))
        );
        assert_eq!(
            run(&call(1, &[missing, b(false)]), &vars),
            Err(Code::NotFound)
        );
        let forbidden = call(
            4,
            &[b(true), b(true), call(23, &[lit(1), lit(2), ident(1)])],
        );
        assert_eq!(
            check_policy(&forbidden, &Limits::default()),
            Err(Code::Unsupported)
        );
        let mut scratch = [0; 1024];
        assert_eq!(
            eval_policy(&forbidden, &vars, &mut scratch, Limits::default()),
            Err(Code::Unsupported)
        );
        assert_eq!(
            eval_policy(&lit(1), &vars, &mut scratch, Limits::default()),
            Err(Code::Type)
        );
        assert_eq!(
            eval_policy(&b(true), &vars, &mut scratch, Limits::default()),
            Ok(true)
        );
    }
    #[test]
    fn stack_budget_subprocess() {
        assert!(size_of::<EvalEntry<'_>>() <= 48);
        if cfg!(debug_assertions) {
            return;
        }
        const ENV: &str = "MICRO_CEL_STACK_CHILD";
        if std::env::var_os(ENV).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::stack_budget_subprocess"])
                .env(ENV, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        std::thread::Builder::new()
            .stack_size(16 * 1024)
            .spawn(|| {
                let mut scratch = vec![0u8; 16 * 1024];
                let mut out = vec![0u8; 4096];

                let mut deep_unary = lit(1);
                for _ in 0..31 {
                    deep_unary = call(13, &[deep_unary]);
                }
                assert_eq!(
                    eval(
                        &deep_unary,
                        &[0xf4, 0xff],
                        &mut scratch,
                        &mut out,
                        Limits::default(),
                        &mut NoInvoke
                    )
                    .unwrap(),
                    integer(-1)
                );

                let mut deep_nested = lit(1);
                for _ in 0..31 {
                    deep_nested = list(&[deep_nested]);
                }
                assert!(eval(
                    &deep_nested,
                    &[0xf4, 0xff],
                    &mut scratch,
                    &mut out,
                    Limits::default(),
                    &mut NoInvoke
                )
                .is_ok());

                // Depth 64 unary also fits comfortably inside a 16 KiB stack in release.
                let mut deep64 = lit(1);
                for _ in 0..63 {
                    deep64 = call(13, &[deep64]);
                }
                let lim64 = Limits {
                    max_depth: 64,
                    max_nodes: 512,
                };
                assert_eq!(
                    eval(
                        &deep64,
                        &[0xf4, 0xff],
                        &mut scratch,
                        &mut out,
                        lim64,
                        &mut NoInvoke
                    )
                    .unwrap(),
                    integer(-1)
                );

                // Depth 31 nested map structural equality runs iterative eq without stack overflow.
                let mut m = vec![7];
                for _ in 0..30 {
                    let mut wrap = vec![fval::wire::op::MAP, 1];
                    wrap.extend_from_slice(&m);
                    wrap.push(fval::wire::op::BREAK);
                    m = wrap;
                }
                let mut vars = vec![fval::wire::op::TAGGED, 1];
                vars.extend_from_slice(&m);
                vars.push(2);
                vars.extend_from_slice(&m);
                vars.push(fval::wire::op::BREAK);
                let eq_ast = call(5, &[ident(1), ident(2)]);
                assert_eq!(
                    eval(
                        &eq_ast,
                        &vars,
                        &mut scratch,
                        &mut out,
                        Limits::default(),
                        &mut NoInvoke
                    )
                    .unwrap(),
                    truth(true)
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
    #[test]
    fn constructed_duplicate_keys_last_wins() {
        let ast = enc(|w| {
            w.begin_tagged()
                .uint(6)
                .begin_tagged()
                .uint(1)
                .begin_list()
                .begin_list()
                .text("x")
                .raw(&lit(1))
                .end()
                .begin_list()
                .bytes(b"x")
                .raw(&lit(2))
                .end()
                .end()
                .end()
                .end();
        });
        assert!(check(&ast, &Limits::default()).is_ok());
        assert_eq!(
            ev(&call(18, &[ast.clone(), txt("x")])),
            Ok(integer(2))
        );
        assert_eq!(ev(&call(19, &[ast.clone()])), Ok(integer(1)));
        let expected = enc(|w| {
            w.begin_tagged()
                .uint(6)
                .begin_tagged()
                .uint(1)
                .begin_list()
                .begin_list()
                .text("x")
                .raw(&lit(2))
                .end()
                .end()
                .end()
                .end();
        });
        assert_eq!(ev(&call(5, &[ast, expected])), Ok(truth(true)));
    }
    struct CountingInvoke(usize);
    impl Invoke for CountingInvoke {
        /// Invoke a component with encoded parameters, returning its result borrowed from out.
        fn invoke<'a>(
            &mut self,
            _: i32,
            _: i32,
            _: &[u8],
            out: &'a mut [u8],
        ) -> Result<&'a [u8], i32> {
            self.0 += 1;
            out[0] = 0xfa;
            Ok(&out[..1])
        }
    }
    struct LargeInvoke;
    impl Invoke for LargeInvoke {
        /// Invoke a component with encoded parameters, returning its result borrowed from out.
        fn invoke<'a>(
            &mut self,
            _: i32,
            _: i32,
            _: &[u8],
            out: &'a mut [u8],
        ) -> Result<&'a [u8], i32> {
            Ok(&out[..MAX_INPUT_BYTES + 1])
        }
    }
    #[test]
    fn preflight_and_fatal_errors_do_not_invoke() {
        let effect = call(23, &[lit(4), lit(5), ident(1)]);
        let bad_map_key = enc(|w| {
            w.begin_tagged()
                .uint(6)
                .begin_tagged()
                .uint(1)
                .begin_list()
                .begin_list()
                .begin_list()
                .end()
                .raw(&effect)
                .end()
                .end()
                .end()
                .end();
        });
        let malformed = call(1, &[vec![0], b(true)]);
        let mut s = [0; 1024];
        let mut o = [0; 64];
        let mut inv = CountingInvoke(0);
        for ast in [&bad_map_key, &malformed] {
            assert_eq!(
                eval(
                    ast,
                    &[0xf4, 1, 0xf3, 0xff, 0xff],
                    &mut s,
                    &mut o,
                    Limits::default(),
                    &mut inv
                ),
                Err(Code::Malformed)
            );
        }
        assert_eq!(inv.0, 0);
        let large = list(&[lit(1), lit(2)]);
        let ast = call(1, &[call(5, &[large.clone(), large]), effect]);
        let mut tiny = [0; 1];
        assert_eq!(
            eval(
                &ast,
                &[0xf4, 1, 0xf3, 0xff, 0xff],
                &mut tiny,
                &mut o,
                Limits::default(),
                &mut inv
            ),
            Err(Code::Size)
        );
        assert_eq!(inv.0, 0);
        let resource = call(1, &[list(&[lit(1)]), b(true)]);
        assert_eq!(
            eval(
                &resource,
                &[0xf4, 0xff],
                &mut tiny,
                &mut o,
                Limits::default(),
                &mut inv
            ),
            Err(Code::Size)
        );
    }
    #[test]
    fn presence_only_absorbs_final_lookup() {
        let vars = [0xf4, 1, 0xf3, 0xff, 0xff];
        assert_eq!(
            run(&call(24, &[call(18, &[ident(1), ident(2)])]), &vars),
            Err(Code::NotFound)
        );
        assert_eq!(
            run(&call(24, &[select(ident(1), &[0x81, b'x'])]), &vars),
            Ok(truth(false))
        );
        assert_eq!(
            run(&call(24, &[select(ident(2), &[0x81, b'x'])]), &vars),
            Err(Code::NotFound)
        );
        assert_eq!(
            run(&call(24, &[call(18, &[lit(1), lit(0)])]), &vars),
            Err(Code::Type)
        );
        assert_eq!(
            run(&call(24, &[call(18, &[ident(1), txt("x")])]), &vars),
            Ok(truth(false))
        );
    }
    #[test]
    fn data_depth_and_large_schema_tags() {
        let vars = enc(|w| {
            w.begin_map().uint(u64::MAX).int(7).end();
        });
        assert_eq!(run(&ident(u64::MAX), &vars), Ok(integer(7)));
        assert_eq!(validate_data(&[0xf1, 0xf1, 0, 0xff, 0xff], 1), Err(Code::Depth));
        assert_eq!(validate_data(&[0xf1, 0xf1, 0, 0xff, 0xff], 2), Ok(()));
        let large = enc(|w| {
            w.uint(u64::MAX);
        });
        assert_eq!(validate_data(&large, 32), Err(Code::Malformed));
    }
    #[test]
    fn input_and_value_limits() {
        let huge = vec![0; MAX_INPUT_BYTES + 1];
        let mut s = [0; 128];
        let mut o = [0; 32];
        assert_eq!(check(&huge, &Limits::default()), Err(Code::Size));
        assert_eq!(check_policy(&huge, &Limits::default()), Err(Code::Size));
        assert_eq!(
            eval(
                &lit(1),
                &huge,
                &mut s,
                &mut o,
                Limits::default(),
                &mut NoInvoke
            ),
            Err(Code::Size)
        );
        let mut big_s = vec![0; 4 * (MAX_INPUT_BYTES + 1) + 512];
        assert_eq!(
            eval(
                &call(23, &[lit(4), lit(5), ident(1)]),
                &[0xf4, 1, 0xf3, 0xff, 0xff],
                &mut big_s,
                &mut o,
                Limits::default(),
                &mut LargeInvoke
            ),
            Err(Code::Size)
        );
        let mut nested = vec![0xf4, 1];
        nested.extend(core::iter::repeat_n(0xf1, MAX_VALUE_DEPTH as usize));
        nested.push(0);
        nested.extend(core::iter::repeat_n(0xff, MAX_VALUE_DEPTH as usize + 1));
        assert_eq!(run(&lit(1), &nested), Err(Code::Depth));
        assert_eq!(run(&lit(1), &[0xf3, 0xf1, 0xff, 0, 0xff]), Err(Code::Malformed));
        let mut map = vec![0xf3];
        for i in 0u8..129 {
            if i < 128 {
                map.extend([i, 0]);
            } else {
                map.extend([0xe0, i, 0]);
            }
        }
        map.push(0xff);
        assert_eq!(run(&lit(1), &map), Err(Code::Size));
    }
    struct Fake(bool);
    impl Invoke for Fake {
        /// Invoke a component with encoded parameters, returning its result borrowed from out.
        fn invoke<'a>(
            &mut self,
            c: i32,
            m: i32,
            p: &[u8],
            out: &'a mut [u8],
        ) -> Result<&'a [u8], i32> {
            assert_eq!((c, m), (4, 5));
            assert_eq!(p, &[0xf3, 0xff]);
            if self.0 {
                return Err(-7);
            }
            out[..4].copy_from_slice(&[0xf4, 1, 9, 0xff]);
            Ok(&out[..4])
        }
    }
    #[test]
    fn invocation() {
        let ast = select(call(23, &[lit(4), lit(5), ident(1)]), &[1]);
        let vars = [0xf4, 1, 0xf3, 0xff, 0xff];
        let mut s = [0; 1024];
        let mut o = [0; 50];
        assert_eq!(
            eval(
                &ast,
                &vars,
                &mut s,
                &mut o,
                Limits::default(),
                &mut Fake(false)
            ),
            Ok(&[9][..])
        );
        assert_eq!(
            eval(
                &ast,
                &vars,
                &mut s,
                &mut o,
                Limits::default(),
                &mut Fake(true)
            ),
            Err(Code::Invoke(-7))
        );
    }
    #[test]
    fn codes() {
        for c in [
            Code::Ok,
            Code::Unsupported,
            Code::Depth,
            Code::Nodes,
            Code::Malformed,
            Code::Type,
            Code::NotFound,
            Code::Arith,
            Code::Size,
            Code::Invoke(-7),
        ] {
            assert_eq!(Code::from_i32(c.to_i32()), c);
        }
    }
    #[test]
    fn double_and_fits() {
        assert_eq!(
            ev(&[0xf4, 1, 0xf4, 4, 0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            Err(Code::Unsupported)
        );
        let u = enc(|w| {
            w.begin_tagged().uint(1).begin_tagged().uint(2).uint(2147483648).end().end();
        });
        assert_eq!(ev(&u), Err(Code::Malformed));
        assert_eq!(ev(&lit(i32::MIN)), Ok(integer(i32::MIN)));
    }
    #[test]
    fn depth_and_budget() {
        let mut a = lit(1);
        for _ in 0..32 {
            a = call(13, &[a]);
        }
        assert_eq!(check(&a, &Limits::default()), Err(Code::Depth));
        let mut s = [0; 512];
        let mut out = [0; 32];
        assert_eq!(
            eval(
                &a,
                &[0xf4, 0xff],
                &mut s,
                &mut out,
                Limits::default(),
                &mut NoInvoke
            ),
            Err(Code::Depth)
        );
        let a = call(12, &[lit(1), lit(2)]);
        assert_eq!(
            eval(
                &a,
                &[0xf4, 0xff],
                &mut s,
                &mut out,
                Limits {
                    max_depth: 32,
                    max_nodes: 2
                },
                &mut NoInvoke
            ),
            Err(Code::Nodes)
        );
    }
    #[test]
    fn corrupt_inputs_do_not_panic() {
        let a = call(12, &[lit(20), lit(5)]);
        for i in 0..a.len() {
            for v in [0, 0xff, 0xf1, 0xf3, 0xf8] {
                let mut x = a.clone();
                x[i] = v;
                let _ = ev(&x);
                let _ = check(&x, &Limits::default());
            }
        }
    }
    fn null() -> Vec<u8> {
        vec![0xf4, 1, 0xf4, 7, 0xf0, 0xff, 0xff]
    }
    #[test]
    fn structural_maps_and_nested_lists() {
        // Equal nested maps in different order.
        let vars = enc(|w| {
            w.begin_tagged()
                .uint(1)
                .begin_map()
                .text("a")
                .begin_list()
                .begin_tagged()
                .uint(1)
                .uint(5)
                .end()
                .end()
                .text("b")
                .uint(2)
                .end()
                .uint(2)
                .begin_map()
                .text("b")
                .uint(2)
                .text("a")
                .begin_list()
                .begin_map()
                .uint(1)
                .uint(5)
                .end()
                .end()
                .end()
                .end();
        });
        assert_eq!(run(&call(5, &[ident(1), ident(2)]), &vars), Ok(truth(true)));
        assert_eq!(
            run(&call(11, &[ident(1), list(&[ident(2)])]), &vars),
            Ok(truth(true))
        );
        assert_eq!(
            bin(5, lit(5), vec![0xf4, 1, 0xf4, 2, 5, 0xff, 0xff]),
            Ok(truth(true))
        );
    }
    #[test]
    fn duplicate_maps_use_last_wins_in_both_directions_and_nested() {
        let vars = enc(|w| {
            w.begin_tagged()
                .uint(1)
                .begin_map()
                .text("a")
                .uint(1)
                .text("a")
                .uint(2)
                .end()
                .uint(2)
                .begin_map()
                .text("a")
                .uint(1)
                .text("b")
                .uint(2)
                .end()
                .uint(3)
                .begin_map()
                .text("a")
                .uint(2)
                .end()
                .uint(4)
                .begin_map()
                .text("a")
                .uint(1)
                .end()
                .end();
        });
        for args in [[ident(1), ident(2)], [ident(2), ident(1)]] {
            assert_eq!(run(&call(5, &args), &vars), Ok(truth(false)));
        }
        assert_eq!(run(&call(5, &[ident(1), ident(3)]), &vars), Ok(truth(true)));
        assert_eq!(run(&call(5, &[ident(3), ident(1)]), &vars), Ok(truth(true)));
        assert_eq!(run(&call(5, &[ident(1), ident(4)]), &vars), Ok(truth(false)));
        assert_eq!(run(&call(19, &[ident(1)]), &vars), Ok(integer(1)));
        assert_eq!(
            run(&call(18, &[ident(1), txt("a")]), &vars),
            Ok(integer(2))
        );

        let nested = enc(|w| {
            w.begin_tagged()
                .uint(1)
                .begin_list()
                .begin_map()
                .text("a")
                .uint(1)
                .bytes(b"a")
                .uint(2)
                .end()
                .end()
                .end();
        });
        assert_eq!(
            run(
                &select(call(18, &[ident(1), lit(0)]), &[0x81, b'a']),
                &nested
            ),
            Ok(integer(2))
        );
    }
    struct DuplicateInvoke;
    impl Invoke for DuplicateInvoke {
        /// Invoke a component with encoded parameters, returning its result borrowed from out.
        fn invoke<'a>(
            &mut self,
            _: i32,
            _: i32,
            _: &[u8],
            out: &'a mut [u8],
        ) -> Result<&'a [u8], i32> {
            let data = [0xf1, 0xf3, 1, 1, 1, 2, 0xff, 0xff];
            out[..data.len()].copy_from_slice(&data);
            Ok(&out[..data.len()])
        }
    }
    #[test]
    fn invocation_nested_duplicate_map_uses_last_wins() {
        let inv_expr = call(23, &[lit(4), lit(5), ident(1)]);
        let ast = call(18, &[call(18, &[inv_expr, lit(0)]), lit(1)]);
        let mut s = [0; 1024];
        let mut o = [0; 50];
        assert_eq!(
            eval(
                &ast,
                &[0xf4, 1, 0xf3, 0xff, 0xff],
                &mut s,
                &mut o,
                Limits::default(),
                &mut DuplicateInvoke
            ),
            Ok(&[2][..])
        );
    }
    #[test]
    fn static_invocation_targets() {
        let ast = call(23, &[ident(1), lit(5), ident(2)]);
        assert_eq!(run(&ast, &[0xf4, 1, 4, 2, 0xf3, 0xff, 0xff]), Err(Code::Malformed));
        assert_eq!(check(&ast, &Limits::default()), Err(Code::Malformed));
        let ast = call(23, &[lit(4), ident(1), ident(2)]);
        assert_eq!(check(&ast, &Limits::default()), Err(Code::Malformed));
        assert_eq!(run(&ast, &[0xf4, 1, 5, 2, 0xf3, 0xff, 0xff]), Err(Code::Malformed));
    }
    #[test]
    fn null_values() {
        assert_eq!(ev(&null()), Ok(vec![0xf0]));
        assert!(check(&null(), &Limits::default()).is_ok());
        assert_eq!(bin(5, null(), null()), Ok(truth(true)));
        assert_eq!(bin(6, null(), lit(1)), Ok(truth(true)));
        for id in [7, 11, 12, 18, 20] {
            assert_eq!(bin(id, null(), lit(1)), Err(Code::Type));
        }
        assert_eq!(ev(&call(19, &[null()])), Err(Code::Type));
        assert_eq!(bin(11, null(), list(&[null()])), Err(Code::Type));
    }
    struct NullInvoke;
    impl Invoke for NullInvoke {
        /// Invoke a component with encoded parameters, returning its result borrowed from out.
        fn invoke<'a>(
            &mut self,
            _: i32,
            _: i32,
            _: &[u8],
            out: &'a mut [u8],
        ) -> Result<&'a [u8], i32> {
            out[0] = 0xf0;
            Ok(&out[..1])
        }
    }
    #[test]
    fn invocation_null_ternary() {
        let result = call(23, &[lit(4), lit(5), ident(1)]);
        let ast = call(4, &[call(5, &[result, null()]), lit(8), lit(9)]);
        let mut scratch = [0; 1024];
        let mut out = [0; 50];
        assert_eq!(
            eval(
                &ast,
                &[0xf4, 1, 0xf3, 0xff, 0xff],
                &mut scratch,
                &mut out,
                Limits::default(),
                &mut NullInvoke
            ),
            Ok(&[8][..])
        );
    }
}
