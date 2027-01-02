//! Structured C-like pseudo-code emitter over optimized SSA IR.

use std::collections::{BTreeMap, BTreeSet};

use super::flags::FlagModel;
use super::lift_x86::{branch_condition, LiftInsn};
use super::ssa::{BasicBlock, IrFunction};
use super::types::{IrOp, IrPred, IrType, ValueId};

/// The flag model of the function being emitted, so a condition is written
/// with the architecture's own carry sense.
fn flag_model_of(func: &IrFunction) -> FlagModel {
    FlagModel::of(func.arch)
}

/// Emit structured pseudo-code for a lifted + optimized function.
pub fn emit_structured(func: &IrFunction) -> String {
    let mut lines = Vec::new();
    lines.push(format!("function {}() {{", func.name));
    for (_, (name, ty)) in &func.stack_locals {
        lines.push(format!("    {}: {};", name, ty.c_name()));
    }
    if let Some(reason) = &func.stack_recovery.residual {
        // The frame stayed raw and the function says so: the residual names the
        // slot and the condition that could not be pinned.
        lines.push(format!("    // stack locals not recovered: {reason}"));
    }
    if func.blocks.is_empty() {
        lines.push("}".into());
        return lines.join("\n");
    }

    let postdom = compute_postdominators(func);
    let loops = find_loops(func);
    let mut visited = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    emit_region(
        func,
        func.entry,
        None,
        None,
        &loops,
        &postdom,
        &mut skipped,
        &mut visited,
        &mut lines,
        1,
    );
    lines.push("}".into());
    lines.join("\n")
}

fn indent(n: usize) -> String {
    " ".repeat(n * 4)
}

fn emit_region(
    func: &IrFunction,
    start: usize,
    stop: Option<usize>,
    allowed: Option<&BTreeSet<usize>>,
    loops: &BTreeMap<usize, BTreeSet<usize>>,
    postdom: &[BTreeSet<usize>],
    skipped: &mut BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
    lines: &mut Vec<String>,
    depth: usize,
) -> Option<usize> {
    let mut current = Some(start);
    while let Some(bi) = current {
        if Some(bi) == stop || allowed.is_some_and(|a| !a.contains(&bi)) {
            return Some(bi);
        }
        if !skipped.contains(&bi) {
            if let Some(body) = loops.get(&bi) {
                if let Some(exit) = emit_loop(
                    func, bi, body, loops, postdom, skipped, visited, lines, depth,
                ) {
                    current = exit;
                    continue;
                }
            }
        }
        if !visited.insert(bi) {
            lines.push(format!("{}jump_to(block_{bi});", indent(depth)));
            return None;
        }
        let block = &func.blocks[bi];
        emit_block_body(func, block, lines, depth, true);
        match terminator(block) {
            Term::CondBr { cond, t, f } => {
                let cond_text = value_expr(func, cond);
                if t == f {
                    current = Some(t);
                    continue;
                }
                let join = common_join(t, f, postdom);
                if let Some(join) = join {
                    let mut taken = Vec::new();
                    let mut not_taken = Vec::new();
                    let mut tv = visited.clone();
                    let mut fv = visited.clone();
                    if t != join {
                        let _ = emit_region(
                            func,
                            t,
                            Some(join),
                            allowed,
                            loops,
                            postdom,
                            skipped,
                            &mut tv,
                            &mut taken,
                            depth + 1,
                        );
                    }
                    if f != join {
                        let _ = emit_region(
                            func,
                            f,
                            Some(join),
                            allowed,
                            loops,
                            postdom,
                            skipped,
                            &mut fv,
                            &mut not_taken,
                            depth + 1,
                        );
                    }
                    if t == join {
                        lines.push(format!("{}if (!({cond_text})) {{", indent(depth)));
                        lines.extend(not_taken);
                        lines.push(format!("{}}}", indent(depth)));
                    } else if f == join {
                        lines.push(format!("{}if ({cond_text}) {{", indent(depth)));
                        lines.extend(taken);
                        lines.push(format!("{}}}", indent(depth)));
                    } else {
                        lines.push(format!("{}if ({cond_text}) {{", indent(depth)));
                        lines.extend(taken);
                        lines.push(format!("{}}} else {{", indent(depth)));
                        lines.extend(not_taken);
                        lines.push(format!("{}}}", indent(depth)));
                    }
                    visited.extend(tv);
                    visited.extend(fv);
                    current = Some(join);
                } else {
                    lines.push(format!("{}if ({cond_text}) {{", indent(depth)));
                    let _ = emit_region(
                        func,
                        t,
                        None,
                        allowed,
                        loops,
                        postdom,
                        skipped,
                        visited,
                        lines,
                        depth + 1,
                    );
                    lines.push(format!("{}}} else {{", indent(depth)));
                    let _ = emit_region(
                        func,
                        f,
                        None,
                        allowed,
                        loops,
                        postdom,
                        skipped,
                        visited,
                        lines,
                        depth + 1,
                    );
                    lines.push(format!("{}}}", indent(depth)));
                    return None;
                }
            }
            Term::Br { target } => {
                if Some(target) == stop || allowed.is_some_and(|a| !a.contains(&target)) {
                    return Some(target);
                }
                current = Some(target);
            }
            Term::Ret { value } => {
                if let Some(v) = value {
                    lines.push(format!("{}return {};", indent(depth), value_expr(func, v)));
                } else if let Some(v) = func.return_value {
                    lines.push(format!("{}return {};", indent(depth), value_expr(func, v)));
                } else {
                    // Void / no tracked return register: bare return, not a placeholder name.
                    lines.push(format!("{}return;", indent(depth)));
                }
                return None;
            }
            Term::Switch {
                index,
                cases,
                default,
            } => {
                lines.push(format!(
                    "{}switch ({}) {{",
                    indent(depth),
                    value_expr(func, index)
                ));
                for (case, target) in cases {
                    lines.push(format!("{}case {case}:", indent(depth + 1)));
                    let _ = emit_region(
                        func,
                        target,
                        None,
                        allowed,
                        loops,
                        postdom,
                        skipped,
                        visited,
                        lines,
                        depth + 2,
                    );
                    lines.push(format!("{}break;", indent(depth + 2)));
                }
                if let Some(d) = default {
                    lines.push(format!("{}default:", indent(depth + 1)));
                    let _ = emit_region(
                        func,
                        d,
                        None,
                        allowed,
                        loops,
                        postdom,
                        skipped,
                        visited,
                        lines,
                        depth + 2,
                    );
                    lines.push(format!("{}break;", indent(depth + 2)));
                }
                lines.push(format!("{}}}", indent(depth)));
                return None;
            }
            Term::None => {
                current = block.successors.first().copied();
            }
        }
    }
    None
}

fn emit_loop(
    func: &IrFunction,
    header: usize,
    body: &BTreeSet<usize>,
    loops: &BTreeMap<usize, BTreeSet<usize>>,
    postdom: &[BTreeSet<usize>],
    skipped: &mut BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
    lines: &mut Vec<String>,
    depth: usize,
) -> Option<Option<usize>> {
    let block = func.blocks.get(header)?;
    if let Term::CondBr { cond, t, f } = terminator(block) {
        let t_in = body.contains(&t);
        let f_in = body.contains(&f);
        if t_in != f_in {
            let body_start = if t_in { t } else { f };
            let exit = if t_in { f } else { t };
            let cond_text = value_expr(func, cond);
            let header_cond = if t_in {
                cond_text
            } else {
                format!("!({cond_text})")
            };
            // Bottom-tested single-block self-loop: header CondBr targets itself.
            // Body instructions already sit in the header before the back-edge.
            if body_start == header {
                lines.push(format!("{}do {{", indent(depth)));
                emit_block_body(func, block, lines, depth + 1, false);
                lines.push(format!("{}}} while ({header_cond});", indent(depth)));
                visited.extend(body.iter().copied());
                return Some(Some(exit));
            }
            emit_block_body(func, block, lines, depth, false);
            lines.push(format!("{}while ({header_cond}) {{", indent(depth)));
            let _ = emit_region(
                func,
                body_start,
                Some(header),
                Some(body),
                loops,
                postdom,
                skipped,
                visited,
                lines,
                depth + 1,
            );
            lines.push(format!("{}}}", indent(depth)));
            visited.extend(body.iter().copied());
            return Some(Some(exit));
        }
    }
    None
}

fn emit_block_body(
    func: &IrFunction,
    block: &BasicBlock,
    lines: &mut Vec<String>,
    depth: usize,
    include_term: bool,
) {
    let take = if include_term {
        block.insts.len()
    } else {
        block.insts.len().saturating_sub(1)
    };
    let mut last_addr: Option<u64> = None;
    for inst in block.insts.iter().take(take) {
        if matches!(
            inst.op,
            IrOp::Br { .. }
                | IrOp::CondBr { .. }
                | IrOp::Switch { .. }
                | IrOp::Ret { .. }
                | IrOp::Phi { .. }
        ) {
            continue;
        }
        let Some(text) = inst_to_stmt(func, inst) else {
            continue;
        };
        if is_self_assignment(&text) {
            continue;
        }
        if let Some(addr) = inst.address {
            if Some(addr) != last_addr {
                lines.push(format!("{}// 0x{addr:x}", indent(depth)));
                last_addr = Some(addr);
            }
        }
        lines.push(format!("{}{text}", indent(depth)));
    }
}

fn is_self_assignment(stmt: &str) -> bool {
    let Some(body) = stmt.strip_suffix(';') else {
        return false;
    };
    let Some((lhs, rhs)) = body.split_once(" = ") else {
        return false;
    };
    lhs == rhs
}

fn inst_to_stmt(func: &IrFunction, inst: &super::types::IrInst) -> Option<String> {
    // Pure nop hints produce no statement.
    if let IrOp::System {
        op: super::types::SystemOp::Hint { name },
        ..
    } = &inst.op
    {
        if name == "nop" {
            return None;
        }
    }

    if let Some(name) = inst.comment.as_ref().and_then(|c| c.strip_prefix("def ")) {
        if name == "condition_flags" {
            if let IrOp::Copy { value } = inst.op {
                return Some(format!("condition_flags = {};", value_expr(func, value)));
            }
        }
        // Format the defining op — never value_expr(inst.id), which would
        // short-circuit back to `name` and emit `name = name;`.
        return Some(format!("{name} = {};", format_expr(func, &inst.op)));
    }
    // A line the stack recovery replaced: the frame bookkeeping that only
    // opened or closed the recovered locals' storage, an address operand a
    // recovered store or load absorbed, or a load the recovered local now
    // supplies.
    let recovery = &func.stack_recovery;
    if recovery.suppressed.contains(&inst.id)
        || recovery.absorbed_addresses.contains(&inst.id)
        || recovery.load_locals.contains_key(&inst.id)
    {
        return None;
    }
    if let Some(name) = recovery.store_locals.get(&inst.id) {
        if let IrOp::Store { value, .. } = &inst.op {
            // The store is the recovered local's definition.
            return Some(format!("{name} = {};", value_expr(func, *value)));
        }
    }
    match &inst.op {
        IrOp::CompareFlags { lhs, rhs, kind } => {
            let k = match kind {
                super::types::CompareKind::Cmp => "compare",
                super::types::CompareKind::Cmn => "compare_cmn",
                super::types::CompareKind::Test => "compare",
            };
            Some(format!(
                "condition_flags = {k}({}, {});",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            ))
        }
        IrOp::Store { addr, value, .. } => Some(format!(
            "store({}, {});",
            value_expr(func, *addr),
            value_expr(func, *value)
        )),
        IrOp::StorePair { addr, lo, hi, .. } => Some(format!(
            "store_pair({}, {}, {});",
            value_expr(func, *addr),
            value_expr(func, *lo),
            value_expr(func, *hi)
        )),
        IrOp::StoreStruct { addr, values, .. } => {
            let args = values
                .iter()
                .map(|v| value_expr(func, *v))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(
                "store_struct({}, [{}]);",
                value_expr(func, *addr),
                args
            ))
        }
        IrOp::Call {
            target: Some(t), ..
        } => Some(format!("call sub_{t:x}();")),
        IrOp::Call { .. } => Some("call_indirect(target);".into()),
        IrOp::Opaque {
            mnemonic, operands, ..
        } => Some(format!("{}({});", mnemonic, operands.join(", "))),
        IrOp::Barrier { kind } => Some(format!("{}();", enum_lower(kind))),
        IrOp::System { op, args } => Some(format_system_stmt(func, op, args)),
        IrOp::Atomic {
            op,
            addr,
            values,
            bits,
        } => {
            let mut parts = vec![value_expr(func, *addr)];
            parts.extend(values.iter().map(|v| value_expr(func, *v)));
            parts.push(format!("{bits}"));
            let call = format!("{}({})", enum_lower(op), parts.join(", "));
            if inst.ty == IrType::Void {
                Some(format!("{call};"))
            } else {
                Some(format!("v{} = {call};", inst.id.0))
            }
        }
        IrOp::StackPush { value } => Some(format!("stack_push({});", value_expr(func, *value))),
        IrOp::SveStore {
            pred,
            src,
            addr,
            esize,
        } => {
            let pred_txt = if pred.is_none() {
                String::new()
            } else {
                format!("{}, ", value_expr(func, *pred))
            };
            Some(format!(
                "sve_store({pred_txt}{}, {}, {esize});",
                value_expr(func, *src),
                value_expr(func, *addr)
            ))
        }
        IrOp::FlagsAfter { mnemonic, expr } => Some(format!(
            "condition_flags = flags_after(\"{mnemonic}\", {});",
            value_expr(func, *expr)
        )),
        IrOp::Undef { .. }
        | IrOp::Const { .. }
        | IrOp::Copy { .. }
        | IrOp::Intrinsic { .. }
        | IrOp::Br { .. }
        | IrOp::CondBr { .. }
        | IrOp::Switch { .. }
        | IrOp::Ret { .. }
        | IrOp::Phi { .. } => None,
        _ => {
            if inst.ty == IrType::Void {
                None
            } else {
                Some(format!("v{} = {};", inst.id.0, format_expr(func, &inst.op)))
            }
        }
    }
}

fn format_system_stmt(func: &IrFunction, op: &super::types::SystemOp, args: &[ValueId]) -> String {
    let args_txt = args
        .iter()
        .map(|v| value_expr(func, *v))
        .collect::<Vec<_>>()
        .join(", ");
    match op {
        super::types::SystemOp::Mrs { sysreg } => {
            if args_txt.is_empty() {
                format!("mrs({sysreg});")
            } else {
                format!("mrs({sysreg}, {args_txt});")
            }
        }
        super::types::SystemOp::Msr { sysreg } => {
            if args_txt.is_empty() {
                format!("msr({sysreg});")
            } else {
                format!("msr({sysreg}, {args_txt});")
            }
        }
        super::types::SystemOp::Hint { name } => format!("hint(\"{name}\");"),
        super::types::SystemOp::Pac { kind }
        | super::types::SystemOp::Aut { kind }
        | super::types::SystemOp::Xpac { kind }
        | super::types::SystemOp::Crc32 { poly: kind }
        | super::types::SystemOp::Dc { op: kind }
        | super::types::SystemOp::Ic { op: kind }
        | super::types::SystemOp::At { op: kind }
        | super::types::SystemOp::Tlbi { op: kind } => {
            if args_txt.is_empty() {
                format!("{kind}();")
            } else {
                format!("{kind}({args_txt});")
            }
        }
        super::types::SystemOp::Svc
        | super::types::SystemOp::Hvc
        | super::types::SystemOp::Smc
        | super::types::SystemOp::Brk
        | super::types::SystemOp::Hlt
        | super::types::SystemOp::Prfm
        | super::types::SystemOp::Sev
        | super::types::SystemOp::Sevl
        | super::types::SystemOp::DaifSet
        | super::types::SystemOp::DaifClr
        | super::types::SystemOp::Wfi
        | super::types::SystemOp::Wfe
        | super::types::SystemOp::Yield => {
            let name = enum_lower(op);
            if args_txt.is_empty() {
                format!("{name}();")
            } else {
                format!("{name}({args_txt});")
            }
        }
        super::types::SystemOp::Eret { kind } => {
            if args_txt.is_empty() {
                format!("{kind}();")
            } else {
                format!("{kind}({args_txt});")
            }
        }
        super::types::SystemOp::Sys { spec } => {
            if args_txt.is_empty() {
                format!("sys({spec});")
            } else {
                format!("sys({spec}, {args_txt});")
            }
        }
        super::types::SystemOp::Sysl { spec } => {
            if args_txt.is_empty() {
                format!("sysl({spec});")
            } else {
                format!("sysl({spec}, {args_txt});")
            }
        }
    }
}

fn enum_lower(v: &impl std::fmt::Debug) -> String {
    format!("{v:?}").to_ascii_lowercase()
}

/// Immediate operand rendering for the vector shift/insert forms. A zero
/// amount is omitted: every shift-by-immediate encoding treats zero as the
/// identity amount and the operation name already states the shift kind.
fn imm_suffix(imm: u32) -> String {
    if imm == 0 {
        String::new()
    } else {
        format!(", #{imm}")
    }
}

fn unary_minus(inner: String) -> String {
    if inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        format!("-{inner}")
    } else {
        format!("-({inner})")
    }
}

fn round_name(mode: super::types::RoundMode) -> &'static str {
    match mode {
        super::types::RoundMode::Nearest => "n",
        super::types::RoundMode::PosInf => "p",
        super::types::RoundMode::NegInf => "m",
        super::types::RoundMode::Zero => "z",
        super::types::RoundMode::Exact => "x",
        super::types::RoundMode::Current => "i",
        super::types::RoundMode::AwayZero => "a",
    }
}

/// C-like operator precedence (higher binds tighter).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Prec {
    Or = 1,
    Xor = 2,
    And = 3,
    Cmp = 4,
    Shift = 5,
    Add = 6,
    Mul = 7,
    Unary = 8,
    Primary = 9,
}

fn op_prec(op: &IrOp) -> Prec {
    match op {
        IrOp::Or { .. } => Prec::Or,
        IrOp::Xor { .. } => Prec::Xor,
        IrOp::And { .. } => Prec::And,
        IrOp::ICmp { .. } | IrOp::SetCc { .. } | IrOp::Test { .. } => Prec::Cmp,
        IrOp::Shl { .. } | IrOp::LShr { .. } | IrOp::AShr { .. } => Prec::Shift,
        IrOp::Add { .. } | IrOp::Sub { .. } | IrOp::FAdd { .. } | IrOp::FSub { .. } => Prec::Add,
        IrOp::Mul { .. }
        | IrOp::SDiv { .. }
        | IrOp::UDiv { .. }
        | IrOp::SRem { .. }
        | IrOp::URem { .. }
        | IrOp::FMul { .. }
        | IrOp::FDiv { .. } => Prec::Mul,
        IrOp::Not { .. } | IrOp::Neg { .. } | IrOp::FNeg { .. } => Prec::Unary,
        _ => Prec::Primary,
    }
}

fn format_const(value: u128) -> String {
    if value == 0 {
        return "0".into();
    }
    // Prefer a signed decimal form when the constant is a small negative
    // two's-complement immediate (common for addi / addiu / stack adjusts).
    if value > 9 {
        let as_i64 = value as i64;
        if as_i64 < 0 {
            let mag = as_i64.unsigned_abs();
            if mag <= 0xffff {
                return format!("-{mag}");
            }
        }
    }
    if value <= 9 {
        format!("{value}")
    } else {
        format!("0x{value:x}")
    }
}

/// True when `id` is a zero constant or `trunc(0, …)` / `zext/sext(0)`.
fn is_zero_value(func: &IrFunction, id: ValueId) -> bool {
    let Some(inst) = func.value(id) else {
        return false;
    };
    match &inst.op {
        IrOp::Const { value, .. } => *value == 0,
        IrOp::Trunc { value, .. }
        | IrOp::Zext { value, .. }
        | IrOp::Sext { value, .. }
        | IrOp::Copy { value }
        | IrOp::Bitcast { value, .. } => is_zero_value(func, *value),
        _ => false,
    }
}

fn child_expr(func: &IrFunction, id: ValueId, parent: Prec, rhs: bool) -> String {
    let text = value_expr(func, id);
    let Some(inst) = func.value(id) else {
        return text;
    };
    // Named defs / reads are atoms.
    if inst
        .comment
        .as_ref()
        .is_some_and(|c| c.starts_with("def "))
        || matches!(&inst.op, IrOp::Intrinsic { name, .. } if name.starts_with("read:"))
        || matches!(&inst.op, IrOp::Const { .. } | IrOp::Copy { .. } | IrOp::Phi { .. })
    {
        return text;
    }
    let child = op_prec(&inst.op);
    let needs = child < parent
        || (rhs
            && child == parent
            && matches!(
                parent,
                Prec::Add | Prec::Mul | Prec::Shift | Prec::And | Prec::Xor | Prec::Or
            ));
    if needs {
        format!("({text})")
    } else {
        text
    }
}

/// Format an IR operation as a readable RHS expression (never uses the
/// defining instruction's `def name` short-circuit).
fn format_expr(func: &IrFunction, op: &IrOp) -> String {
    match op {
        IrOp::Const { value, .. } => format_const(*value),
        IrOp::Undef { .. } => "undef".into(),
        IrOp::Copy { value } => value_expr(func, *value),
        IrOp::Add { lhs, rhs } => {
            // Fold `0 + K` / `K + 0` (including trunc(0, …) + K).
            if is_zero_value(func, *lhs) {
                return value_expr(func, *rhs);
            }
            if is_zero_value(func, *rhs) {
                return value_expr(func, *lhs);
            }
            // Canonicalize `x + -N` to `x - N`.
            if let Some(inst) = func.value(*rhs) {
                if let IrOp::Const { value, .. } = inst.op {
                    let as_i64 = value as i64;
                    if as_i64 < 0 {
                        let mag = as_i64.unsigned_abs();
                        if mag <= 0xffff {
                            return format!(
                                "{} - {mag}",
                                child_expr(func, *lhs, Prec::Add, false)
                            );
                        }
                    }
                }
            }
            format!(
                "{} + {}",
                child_expr(func, *lhs, Prec::Add, false),
                child_expr(func, *rhs, Prec::Add, true)
            )
        }
        IrOp::Sub { lhs, rhs } => {
            format!(
                "{} - {}",
                child_expr(func, *lhs, Prec::Add, false),
                child_expr(func, *rhs, Prec::Add, true)
            )
        }
        IrOp::Mul { lhs, rhs } => {
            format!(
                "{} * {}",
                child_expr(func, *lhs, Prec::Mul, false),
                child_expr(func, *rhs, Prec::Mul, true)
            )
        }
        IrOp::SDiv { lhs, rhs } => {
            format!(
                "{} / {}",
                child_expr(func, *lhs, Prec::Mul, false),
                child_expr(func, *rhs, Prec::Mul, true)
            )
        }
        IrOp::UDiv { lhs, rhs } => {
            format!(
                "{} /u {}",
                child_expr(func, *lhs, Prec::Mul, false),
                child_expr(func, *rhs, Prec::Mul, true)
            )
        }
        IrOp::SRem { lhs, rhs } => {
            format!(
                "{} % {}",
                child_expr(func, *lhs, Prec::Mul, false),
                child_expr(func, *rhs, Prec::Mul, true)
            )
        }
        IrOp::URem { lhs, rhs } => {
            format!(
                "{} %u {}",
                child_expr(func, *lhs, Prec::Mul, false),
                child_expr(func, *rhs, Prec::Mul, true)
            )
        }
        IrOp::And { lhs, rhs } => {
            format!(
                "{} & {}",
                child_expr(func, *lhs, Prec::And, false),
                child_expr(func, *rhs, Prec::And, true)
            )
        }
        IrOp::Or { lhs, rhs } => {
            format!(
                "{} | {}",
                child_expr(func, *lhs, Prec::Or, false),
                child_expr(func, *rhs, Prec::Or, true)
            )
        }
        IrOp::Xor { lhs, rhs } => {
            // Always parenthesize XOR operands that are themselves operators so
            // `$a1 ^ $a0 ^ 0 + K` cannot be misread; prefer `($a1 ^ $a0) ^ K`.
            let left = {
                let t = child_expr(func, *lhs, Prec::Xor, false);
                if func.value(*lhs).is_some_and(|i| {
                    matches!(
                        &i.op,
                        IrOp::Xor { .. }
                            | IrOp::Or { .. }
                            | IrOp::And { .. }
                            | IrOp::Add { .. }
                            | IrOp::Sub { .. }
                    ) && i.comment.as_ref().is_none_or(|c| !c.starts_with("def "))
                }) {
                    format!("({t})")
                } else {
                    t
                }
            };
            format!(
                "{left} ^ {}",
                child_expr(func, *rhs, Prec::Xor, true)
            )
        }
        IrOp::Not { value } => format!("~({})", value_expr(func, *value)),
        IrOp::Neg { value } => unary_minus(value_expr(func, *value)),
        IrOp::Shl { value, amount } => {
            if func
                .value(*amount)
                .is_some_and(|a| matches!(a.op, IrOp::Const { value: 0, .. }))
            {
                return value_expr(func, *value);
            }
            format!(
                "{} << {}",
                child_expr(func, *value, Prec::Shift, false),
                child_expr(func, *amount, Prec::Shift, true)
            )
        }
        IrOp::LShr { value, amount } => {
            format!(
                "{} >> {}",
                child_expr(func, *value, Prec::Shift, false),
                child_expr(func, *amount, Prec::Shift, true)
            )
        }
        IrOp::AShr { value, amount } => {
            format!(
                "{} >>> {}",
                child_expr(func, *value, Prec::Shift, false),
                child_expr(func, *amount, Prec::Shift, true)
            )
        }
        IrOp::Rol { value, amount } => {
            format!(
                "rol({}, {})",
                value_expr(func, *value),
                value_expr(func, *amount)
            )
        }
        IrOp::Ror { value, amount } => {
            format!(
                "ror({}, {})",
                value_expr(func, *value),
                value_expr(func, *amount)
            )
        }
        IrOp::Rcl {
            value,
            amount,
            carry,
        } => format!(
            "rcl({}, {}, {})",
            value_expr(func, *value),
            value_expr(func, *amount),
            value_expr(func, *carry)
        ),
        IrOp::Rcr {
            value,
            amount,
            carry,
        } => format!(
            "rcr({}, {}, {})",
            value_expr(func, *value),
            value_expr(func, *amount),
            value_expr(func, *carry)
        ),
        IrOp::Shld { hi, lo, amount } => format!(
            "shld({}, {}, {})",
            value_expr(func, *hi),
            value_expr(func, *lo),
            value_expr(func, *amount)
        ),
        IrOp::Shrd { lo, hi, amount } => format!(
            "shrd({}, {}, {})",
            value_expr(func, *lo),
            value_expr(func, *hi),
            value_expr(func, *amount)
        ),
        IrOp::Sext { value, to } => {
            // Fold `sign_extend(trunc(x, i32), i64)` → `sign_extend_32(x)`.
            if let Some(inner) = func.value(*value) {
                if let IrOp::Trunc {
                    value: src,
                    to: IrType::I32 | IrType::U32,
                } = &inner.op
                {
                    if matches!(to, IrType::I64 | IrType::U64) {
                        return format!("sign_extend_32({})", value_expr(func, *src));
                    }
                }
                // Fold `sign_extend(0 + K)` / `sign_extend(K)` to the constant.
                if let IrOp::Add { lhs, rhs } = &inner.op {
                    if is_zero_value(func, *lhs) {
                        return value_expr(func, *rhs);
                    }
                    if is_zero_value(func, *rhs) {
                        return value_expr(func, *lhs);
                    }
                }
                if let IrOp::Const { value: c, .. } = &inner.op {
                    return format_const(*c);
                }
                // Fold word shifts: `sign_extend(trunc(x, i32) << k, i64)` →
                // `sign_extend_32(trunc(x, i32) << k)` (and same for >> / >>>).
                if matches!(to, IrType::I64 | IrType::U64) {
                    if let IrOp::Shl { value: shifted, amount }
                    | IrOp::LShr { value: shifted, amount }
                    | IrOp::AShr { value: shifted, amount } = &inner.op
                    {
                        if let Some(trunc) = func.value(*shifted) {
                            if let IrOp::Trunc {
                                value: src,
                                to: IrType::I32 | IrType::U32,
                            } = &trunc.op
                            {
                                let op = match &inner.op {
                                    IrOp::Shl { .. } => "<<",
                                    IrOp::LShr { .. } => ">>",
                                    _ => ">>>",
                                };
                                // Prefer `sign_extend_32(x << k)` over nesting trunc.
                                return format!(
                                    "sign_extend_32({} {op} {})",
                                    value_expr(func, *src),
                                    value_expr(func, *amount)
                                );
                            }
                        }
                        // Drop `sign_extend(x << 0, …)` noise.
                        if matches!(&inner.op, IrOp::Shl { .. })
                            && func
                                .value(*amount)
                                .is_some_and(|a| matches!(a.op, IrOp::Const { value: 0, .. }))
                        {
                            return format!(
                                "sign_extend({}, {})",
                                value_expr(func, *shifted),
                                to.c_name()
                            );
                        }
                    }
                }
            }
            format!("sign_extend({}, {})", value_expr(func, *value), to.c_name())
        }
        IrOp::Zext { value, to } => {
            if let Some(inner) = func.value(*value) {
                if let IrOp::Trunc {
                    value: src,
                    to: IrType::I32 | IrType::U32,
                } = &inner.op
                {
                    if matches!(to, IrType::I64 | IrType::U64) {
                        return format!("zero_extend_32({})", value_expr(func, *src));
                    }
                }
            }
            format!("zero_extend({}, {})", value_expr(func, *value), to.c_name())
        }
        IrOp::Trunc { value, to } => {
            format!("trunc({}, {})", value_expr(func, *value), to.c_name())
        }
        IrOp::Bitcast { value, to } => {
            format!("bitcast({}, {})", value_expr(func, *value), to.c_name())
        }
        IrOp::Bswap { value } => format!("bswap({})", value_expr(func, *value)),
        IrOp::ExtractBits { value, lsb, width } => {
            format!("extract_bits({}, {lsb}, {width})", value_expr(func, *value))
        }
        IrOp::InsertBits {
            dest,
            value,
            lsb,
            width,
        } => format!(
            "insert_bits({}, {}, {lsb}, {width})",
            value_expr(func, *dest),
            value_expr(func, *value)
        ),
        IrOp::Clz { value } => format!("clz({})", value_expr(func, *value)),
        IrOp::Cls { value } => format!("cls({})", value_expr(func, *value)),
        IrOp::Ctz { value } => format!("ctz({})", value_expr(func, *value)),
        IrOp::Popcnt { value } => format!("popcnt({})", value_expr(func, *value)),
        IrOp::Rbit { value } => format!("rbit({})", value_expr(func, *value)),
        IrOp::Rev { value, size } => {
            format!("rev{size}({})", value_expr(func, *value))
        }
        IrOp::ICmp { pred, lhs, rhs } => format!(
            "{} {} {}",
            child_expr(func, *lhs, Prec::Cmp, false),
            pred_op(*pred),
            child_expr(func, *rhs, Prec::Cmp, true)
        ),
        IrOp::Test { lhs, rhs } => format!(
            "test({}, {})",
            value_expr(func, *lhs),
            value_expr(func, *rhs)
        ),
        IrOp::SetCc { pred, .. } => {
            format!("{} ? 1 : 0", pred.flags_expr_for(flag_model_of(func)))
        }
        IrOp::Cmov {
            pred,
            flags,
            if_true,
            if_false,
        }
        | IrOp::FCsel {
            pred,
            flags,
            if_true,
            if_false,
        } => {
            // When `flags` is a Bool/ICmp producer (MIPS movz/movn), print that
            // compare instead of x86-style `flags.zero`.
            let cond = if let Some(finst) = func.value(*flags) {
                match &finst.op {
                    IrOp::ICmp { .. } | IrOp::SetCc { .. } if finst.ty == IrType::Bool => {
                        value_expr(func, *flags)
                    }
                    _ if finst.ty == IrType::Bool => value_expr(func, *flags),
                    _ => pred.flags_expr_for(flag_model_of(func)),
                }
            } else {
                pred.flags_expr_for(flag_model_of(func))
            };
            format!(
                "{} ? {} : {}",
                cond,
                value_expr(func, *if_true),
                value_expr(func, *if_false)
            )
        },
        IrOp::Load { addr, .. } => format!("load({})", value_expr(func, *addr)),
        IrOp::LoadPair { addr, bits } => {
            format!("load_pair({}, {bits})", value_expr(func, *addr))
        }
        IrOp::LoadStruct { addr, .. } => {
            format!("load_struct({})", value_expr(func, *addr))
        }
        IrOp::Store { addr, value, .. } => format!(
            "store({}, {})",
            value_expr(func, *addr),
            value_expr(func, *value)
        ),
        IrOp::StorePair { addr, lo, hi, bits } => format!(
            "store_pair({}, {}, {}, {bits})",
            value_expr(func, *addr),
            value_expr(func, *lo),
            value_expr(func, *hi)
        ),
        IrOp::StoreStruct { addr, values, .. } => {
            let args = values
                .iter()
                .map(|v| value_expr(func, *v))
                .collect::<Vec<_>>()
                .join(", ");
            format!("store_struct({}, [{args}])", value_expr(func, *addr))
        }
        IrOp::FAdd { lhs, rhs } => {
            format!(
                "fadd({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FSub { lhs, rhs } => {
            format!(
                "fsub({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FMul { lhs, rhs } => {
            format!(
                "fmul({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FDiv { lhs, rhs } => {
            format!(
                "fdiv({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FNeg { value } => unary_minus(value_expr(func, *value)),
        IrOp::FAbs { value } => format!("fabs({})", value_expr(func, *value)),
        IrOp::FSqrt { value } => format!("fsqrt({})", value_expr(func, *value)),
        IrOp::FMin { lhs, rhs } => {
            format!(
                "fmin({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FMax { lhs, rhs } => {
            format!(
                "fmax({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FMinNm { lhs, rhs } => {
            format!(
                "fminnm({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FMaxNm { lhs, rhs } => {
            format!(
                "fmaxnm({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FMadd { a, b, c } => format!(
            "fmadd({}, {}, {})",
            value_expr(func, *a),
            value_expr(func, *b),
            value_expr(func, *c)
        ),
        IrOp::FMsub { a, b, c } => format!(
            "fmsub({}, {}, {})",
            value_expr(func, *a),
            value_expr(func, *b),
            value_expr(func, *c)
        ),
        IrOp::FNmadd { a, b, c } => format!(
            "fnmadd({}, {}, {})",
            value_expr(func, *a),
            value_expr(func, *b),
            value_expr(func, *c)
        ),
        IrOp::FNmsub { a, b, c } => format!(
            "fnmsub({}, {}, {})",
            value_expr(func, *a),
            value_expr(func, *b),
            value_expr(func, *c)
        ),
        IrOp::FCmp {
            lhs,
            rhs,
            signaling,
        } => {
            let name = if *signaling { "fcmpe" } else { "fcmp" };
            format!(
                "{name}({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::FConvert {
            value,
            to,
            signed,
            round,
        } => {
            let stem = if *signed { "fcvt_s" } else { "fcvt_u" };
            format!(
                "{stem}({}, {}, {})",
                value_expr(func, *value),
                to.c_name(),
                round_name(*round)
            )
        }
        IrOp::FRound { value, mode } => {
            format!("frint({}, {})", value_expr(func, *value), round_name(*mode))
        }
        IrOp::VBin {
            op,
            lhs,
            rhs,
            lane,
            count,
            imm,
        } => format!(
            "{}({}, {}, {:?}, {count}{})",
            enum_lower(op),
            value_expr(func, *lhs),
            value_expr(func, *rhs),
            lane,
            imm_suffix(*imm)
        ),
        IrOp::VUnary {
            op,
            value,
            lane,
            count,
            imm,
        } => format!(
            "{}({}, {:?}, {count}{})",
            enum_lower(op),
            value_expr(func, *value),
            lane,
            imm_suffix(*imm)
        ),
        IrOp::VTernary {
            op,
            a,
            b,
            c,
            lane,
            count,
        } => format!(
            "{}({}, {}, {}, {:?}, {count})",
            enum_lower(op),
            value_expr(func, *a),
            value_expr(func, *b),
            value_expr(func, *c),
            lane
        ),
        IrOp::VPermute {
            op,
            sources,
            lane,
            count,
            imm,
        } => {
            let srcs = sources
                .iter()
                .map(|v| value_expr(func, *v))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{}([{srcs}], {:?}, {count}, {imm})", enum_lower(op), lane)
        }
        IrOp::VReduce {
            op,
            value,
            lane,
            count,
        } => format!(
            "{}({}, {:?}, {count})",
            enum_lower(op),
            value_expr(func, *value),
            lane
        ),
        IrOp::VDup { value, lane, count } => {
            format!("vdup({}, {:?}, {count})", value_expr(func, *value), lane)
        }
        IrOp::VIns {
            dest,
            value,
            lane_index,
            lane,
        } => format!(
            "vins({}, {}, {lane_index}, {:?})",
            value_expr(func, *dest),
            value_expr(func, *value),
            lane
        ),
        IrOp::VExtract {
            value,
            lane_index,
            lane,
            signed,
        } => format!(
            "vextract({}, {lane_index}, {:?}, {signed})",
            value_expr(func, *value),
            lane
        ),
        IrOp::VIndex {
            value,
            index,
            count,
            lane,
        } => format!(
            "vindex({}, {index}, {count}, {:?})",
            value_expr(func, *value),
            lane
        ),
        IrOp::VConvert {
            value,
            from,
            to,
            count,
            signed,
        } => format!(
            "vconvert({}, {:?}, {:?}, {count}, {signed})",
            value_expr(func, *value),
            from,
            to
        ),
        IrOp::Atomic {
            op,
            addr,
            values,
            bits,
        } => {
            let mut parts = vec![value_expr(func, *addr)];
            parts.extend(values.iter().map(|v| value_expr(func, *v)));
            parts.push(format!("{bits}"));
            format!("{}({})", enum_lower(op), parts.join(", "))
        }
        IrOp::Barrier { kind } => format!("{}()", enum_lower(kind)),
        IrOp::System { op, args } => format_system_stmt(func, op, args)
            .trim_end_matches(';')
            .to_string(),
        IrOp::Intrinsic { name, args, .. } => {
            if let Some(reg) = name.strip_prefix("read:") {
                reg.to_string()
            } else {
                let args_txt = args
                    .iter()
                    .map(|v| value_expr(func, *v))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{name}({args_txt})")
            }
        }
        IrOp::Call {
            target: Some(t), ..
        } => format!("call_sub_{t:x}()"),
        IrOp::Call { .. } => "call_indirect(target)".into(),
        IrOp::Ret { value } => match value {
            Some(v) => format!("return {}", value_expr(func, *v)),
            None => "return".into(),
        },
        IrOp::Br { target } => format!("goto block_{target}"),
        IrOp::CondBr {
            cond,
            if_true,
            if_false,
        } => format!(
            "cond_br({}, block_{if_true}, block_{if_false})",
            value_expr(func, *cond)
        ),
        IrOp::Switch {
            index,
            cases,
            default,
        } => {
            let case_txt = cases
                .iter()
                .map(|(c, t)| format!("{c} => block_{t}"))
                .collect::<Vec<_>>()
                .join(", ");
            match default {
                Some(d) => format!(
                    "switch({}, [{case_txt}], block_{d})",
                    value_expr(func, *index)
                ),
                None => format!("switch({}, [{case_txt}])", value_expr(func, *index)),
            }
        }
        IrOp::FlagsAfter { mnemonic, expr } => {
            format!("flags_after(\"{mnemonic}\", {})", value_expr(func, *expr))
        }
        IrOp::CompareFlags { lhs, rhs, kind } => {
            let k = match kind {
                super::types::CompareKind::Cmp => "compare",
                super::types::CompareKind::Cmn => "compare_cmn",
                super::types::CompareKind::Test => "compare",
            };
            format!(
                "{k}({}, {})",
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::StackPush { value } => format!("stack_push({})", value_expr(func, *value)),
        IrOp::StackPop { ty } => format!("stack_pop({})", ty.c_name()),
        // An operand of a recovered slot is never printed: the store that
        // defines the slot and the load that reads it name the local, and this
        // operand's own line is absorbed. Any other operand addresses what it
        // says it addresses.
        IrOp::AddressOf { expr, .. } => format!("address_of({expr})"),
        IrOp::Opaque {
            mnemonic, operands, ..
        } => format!("{mnemonic}({})", operands.join(", ")),
        IrOp::Phi { .. } => "phi".into(),
        IrOp::SvePredicated {
            op,
            pred,
            srcs,
            esize,
            merging,
        } => {
            let srcs_txt = srcs
                .iter()
                .map(|v| value_expr(func, *v))
                .collect::<Vec<_>>()
                .join(", ");
            let pred_txt = if pred.is_none() {
                String::new()
            } else {
                format!("{}, ", value_expr(func, *pred))
            };
            let merge = if *merging { "m" } else { "z" };
            format!(
                "sve_{}({pred_txt}{srcs_txt}, {esize}, {merge})",
                enum_lower(op)
            )
        }
        IrOp::SveWhile {
            cond,
            lhs,
            rhs,
            esize,
        } => format!(
            "sve_while({}, {}, {}, {esize})",
            pred_op(*cond),
            value_expr(func, *lhs),
            value_expr(func, *rhs)
        ),
        IrOp::SvePtrue {
            esize,
            pattern,
            set_flags,
        } => {
            let flags = if *set_flags { ", flags" } else { "" };
            format!("sve_ptrue({esize}, {pattern}{flags})")
        }
        IrOp::SvePfalse => "sve_pfalse()".into(),
        IrOp::SveCnt {
            kind,
            pattern,
            esize,
            imm,
            pred,
            src,
        } => {
            use super::types::SveCntKind;
            let name = match kind {
                SveCntKind::CntB => "cntb",
                SveCntKind::CntH => "cnth",
                SveCntKind::CntW => "cntw",
                SveCntKind::CntD => "cntd",
                SveCntKind::IncB => "incb",
                SveCntKind::IncH => "inch",
                SveCntKind::IncW => "incw",
                SveCntKind::IncD => "incd",
                SveCntKind::DecB => "decb",
                SveCntKind::DecH => "dech",
                SveCntKind::DecW => "decw",
                SveCntKind::DecD => "decd",
                SveCntKind::CntP => "cntp",
                SveCntKind::RdVl => "rdvl",
                SveCntKind::AddVl => "addvl",
            };
            let mut parts = Vec::new();
            if !pred.is_none() {
                parts.push(value_expr(func, *pred));
            }
            if !src.is_none() {
                parts.push(value_expr(func, *src));
            }
            if !pattern.is_empty() {
                parts.push(pattern.clone());
            } else if matches!(
                kind,
                SveCntKind::CntB
                    | SveCntKind::CntH
                    | SveCntKind::CntW
                    | SveCntKind::CntD
            ) {
                parts.push("all".into());
            }
            parts.push(format!("{imm}"));
            let _ = esize;
            format!("{name}({})", parts.join(", "))
        }
        IrOp::SveLoad {
            pred,
            addr,
            esize,
            signed,
        } => {
            let pred_txt = if pred.is_none() {
                String::new()
            } else {
                format!("{}, ", value_expr(func, *pred))
            };
            let sign = if *signed { ", signed" } else { "" };
            format!(
                "sve_load({pred_txt}{}, {esize}{sign})",
                value_expr(func, *addr)
            )
        }
        IrOp::SveStore {
            pred,
            src,
            addr,
            esize,
        } => {
            let pred_txt = if pred.is_none() {
                String::new()
            } else {
                format!("{}, ", value_expr(func, *pred))
            };
            format!(
                "sve_store({pred_txt}{}, {}, {esize})",
                value_expr(func, *src),
                value_expr(func, *addr)
            )
        }
        IrOp::SveCmp {
            pred,
            pg,
            lhs,
            rhs,
            esize,
            fp,
        } => {
            let kind = if *fp { "sve_fcmp" } else { "sve_cmp" };
            let pg_txt = if pg.is_none() {
                String::new()
            } else {
                format!("{}, ", value_expr(func, *pg))
            };
            format!(
                "{kind}({pg_txt}{}, {}, {}, {esize})",
                pred_op(*pred),
                value_expr(func, *lhs),
                value_expr(func, *rhs)
            )
        }
        IrOp::SveReduce {
            op,
            pred,
            src,
            esize,
        } => {
            let pred_txt = if pred.is_none() {
                String::new()
            } else {
                format!("{}, ", value_expr(func, *pred))
            };
            format!(
                "sve_{}({pred_txt}{}, {esize})",
                enum_lower(op),
                value_expr(func, *src)
            )
        }
        IrOp::SvePtest { pg, pn } => format!(
            "sve_ptest({}, {})",
            value_expr(func, *pg),
            value_expr(func, *pn)
        ),
    }
}

fn value_expr(func: &IrFunction, id: ValueId) -> String {
    if id.is_none() {
        return "undef".into();
    }
    let Some(inst) = func.value(id) else {
        return format!("v{}", id.0);
    };
    if let Some(name) = inst.comment.as_ref().and_then(|c| c.strip_prefix("def ")) {
        return name.to_string();
    }
    // A load the stack recovery recovered reads the named local: the load
    // itself has no line, every read of its value is a read of the local.
    if let Some(name) = func.stack_recovery.load_locals.get(&id) {
        return name.clone();
    }
    match &inst.op {
        IrOp::Phi { .. } => format!("φ{}", id.0),
        IrOp::Intrinsic { name, .. } if name.starts_with("read:") => {
            name.trim_start_matches("read:").to_string()
        }
        // Inline unnamed pure expressions (including compute Intrinsics so a
        // named Copy never prints `$at = vN` for a definition that has no
        // printed statement of its own).
        IrOp::Const { .. }
        | IrOp::Copy { .. }
        | IrOp::Add { .. }
        | IrOp::Sub { .. }
        | IrOp::Mul { .. }
        | IrOp::SDiv { .. }
        | IrOp::UDiv { .. }
        | IrOp::SRem { .. }
        | IrOp::URem { .. }
        | IrOp::And { .. }
        | IrOp::Or { .. }
        | IrOp::Xor { .. }
        | IrOp::Not { .. }
        | IrOp::Neg { .. }
        | IrOp::Shl { .. }
        | IrOp::LShr { .. }
        | IrOp::AShr { .. }
        | IrOp::Rol { .. }
        | IrOp::Ror { .. }
        | IrOp::Rcl { .. }
        | IrOp::Rcr { .. }
        | IrOp::Shld { .. }
        | IrOp::Shrd { .. }
        | IrOp::Sext { .. }
        | IrOp::Zext { .. }
        | IrOp::Trunc { .. }
        | IrOp::Bitcast { .. }
        | IrOp::Bswap { .. }
        | IrOp::ExtractBits { .. }
        | IrOp::InsertBits { .. }
        | IrOp::Clz { .. }
        | IrOp::Cls { .. }
        | IrOp::Ctz { .. }
        | IrOp::Popcnt { .. }
        | IrOp::Rbit { .. }
        | IrOp::Rev { .. }
        | IrOp::ICmp { .. }
        | IrOp::Test { .. }
        | IrOp::SetCc { .. }
        | IrOp::Cmov { .. }
        | IrOp::Load { .. }
        | IrOp::LoadPair { .. }
        | IrOp::LoadStruct { .. }
        | IrOp::AddressOf { .. }
        | IrOp::FAdd { .. }
        | IrOp::FSub { .. }
        | IrOp::FMul { .. }
        | IrOp::FDiv { .. }
        | IrOp::FNeg { .. }
        | IrOp::FAbs { .. }
        | IrOp::FSqrt { .. }
        | IrOp::FMin { .. }
        | IrOp::FMax { .. }
        | IrOp::FMinNm { .. }
        | IrOp::FMaxNm { .. }
        | IrOp::FMadd { .. }
        | IrOp::FMsub { .. }
        | IrOp::FNmadd { .. }
        | IrOp::FNmsub { .. }
        | IrOp::FCmp { .. }
        | IrOp::FCsel { .. }
        | IrOp::FConvert { .. }
        | IrOp::FRound { .. }
        | IrOp::VBin { .. }
        | IrOp::VUnary { .. }
        | IrOp::VTernary { .. }
        | IrOp::VPermute { .. }
        | IrOp::VReduce { .. }
        | IrOp::VDup { .. }
        | IrOp::VIns { .. }
        | IrOp::VExtract { .. }
        | IrOp::VIndex { .. }
        | IrOp::VConvert { .. }
        | IrOp::CompareFlags { .. }
        | IrOp::FlagsAfter { .. }
        | IrOp::StackPop { .. }
        | IrOp::Atomic { .. }
        | IrOp::Intrinsic { .. }
        | IrOp::SvePredicated { .. }
        | IrOp::SveWhile { .. }
        | IrOp::SvePtrue { .. }
        | IrOp::SvePfalse
        | IrOp::SveCnt { .. }
        | IrOp::SveLoad { .. }
        | IrOp::SveCmp { .. }
        | IrOp::SveReduce { .. }
        | IrOp::SvePtest { .. } => format_expr(func, &inst.op),
        _ => format!("v{}", id.0),
    }
}

fn pred_op(pred: IrPred) -> &'static str {
    match pred {
        IrPred::Eq => "==",
        IrPred::Ne => "!=",
        IrPred::Lt | IrPred::S => "<",
        IrPred::Le => "<=",
        IrPred::Gt => ">",
        IrPred::Ge | IrPred::Ns => ">=",
        IrPred::Ult => "<u",
        IrPred::Ule => "<=u",
        IrPred::Ugt => ">u",
        IrPred::Uge => ">=u",
        _ => "??",
    }
}

enum Term {
    None,
    Br {
        target: usize,
    },
    CondBr {
        cond: ValueId,
        t: usize,
        f: usize,
    },
    Ret {
        value: Option<ValueId>,
    },
    Switch {
        index: ValueId,
        cases: Vec<(u64, usize)>,
        default: Option<usize>,
    },
}

fn terminator(block: &BasicBlock) -> Term {
    let Some(last) = block.insts.last() else {
        return Term::None;
    };
    match &last.op {
        IrOp::Br { target } => Term::Br { target: *target },
        IrOp::CondBr {
            cond,
            if_true,
            if_false,
        } => Term::CondBr {
            cond: *cond,
            t: *if_true,
            f: *if_false,
        },
        IrOp::Ret { value } => Term::Ret { value: *value },
        IrOp::Switch {
            index,
            cases,
            default,
        } => Term::Switch {
            index: *index,
            cases: cases.clone(),
            default: *default,
        },
        _ => Term::None,
    }
}

fn compute_postdominators(func: &IrFunction) -> Vec<BTreeSet<usize>> {
    let n = func.blocks.len();
    let mut reaches = vec![false; n];
    let mut pending: Vec<_> = func
        .blocks
        .iter()
        .enumerate()
        .filter_map(|(i, b)| b.successors.is_empty().then_some(i))
        .collect();
    while let Some(node) = pending.pop() {
        if reaches[node] {
            continue;
        }
        reaches[node] = true;
        for &p in &func.blocks[node].predecessors {
            pending.push(p);
        }
    }
    let exit_reachable: BTreeSet<_> = (0..n).filter(|i| reaches[*i]).collect();
    let mut post = vec![BTreeSet::new(); n];
    for (i, block) in func.blocks.iter().enumerate() {
        post[i] = if !reaches[i] || block.successors.is_empty() {
            BTreeSet::from([i])
        } else {
            exit_reachable.clone()
        };
    }
    loop {
        let mut changed = false;
        for node in (0..n).rev() {
            if func.blocks[node].successors.is_empty() || !reaches[node] {
                continue;
            }
            let mut it = func.blocks[node].successors.iter();
            let mut common = it.next().map(|s| post[*s].clone()).unwrap_or_default();
            for s in it {
                common = common.intersection(&post[*s]).copied().collect();
            }
            common.insert(node);
            if common != post[node] {
                post[node] = common;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    post
}

fn find_loops(func: &IrFunction) -> BTreeMap<usize, BTreeSet<usize>> {
    let n = func.blocks.len();
    let all: BTreeSet<_> = (0..n).collect();
    let mut dom = vec![all.clone(); n];
    if n > 0 {
        dom[func.entry] = BTreeSet::from([func.entry]);
    }
    loop {
        let mut changed = false;
        for node in 0..n {
            if node == func.entry {
                continue;
            }
            let mut it = func.blocks[node].predecessors.iter();
            let mut common = it.next().map(|p| dom[*p].clone()).unwrap_or_default();
            for p in it {
                common = common.intersection(&dom[*p]).copied().collect();
            }
            common.insert(node);
            if common != dom[node] {
                dom[node] = common;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut loops = BTreeMap::new();
    for src in 0..n {
        for &header in &func.blocks[src].successors {
            if !dom[src].contains(&header) {
                continue;
            }
            let body = loops
                .entry(header)
                .or_insert_with(|| BTreeSet::from([header]));
            let mut pending = vec![src];
            while let Some(node) = pending.pop() {
                if !body.insert(node) || node == header {
                    continue;
                }
                for &p in &func.blocks[node].predecessors {
                    if !body.contains(&p) {
                        pending.push(p);
                    }
                }
            }
        }
    }
    loops
}

fn common_join(a: usize, b: usize, post: &[BTreeSet<usize>]) -> Option<usize> {
    post.get(a)?
        .intersection(post.get(b)?)
        .copied()
        .max_by_key(|n| {
            (
                post.get(*n).map(BTreeSet::len).unwrap_or(0),
                std::cmp::Reverse(*n),
            )
        })
}

/// Emit claim-compatible statements for one instruction (architecture-agnostic entry).
pub fn claims_for_insn(insn: &LiftInsn) -> Vec<String> {
    let m = insn.mnemonic.to_ascii_lowercase();
    if looks_mips_insn(insn) {
        return super::lift_mips::lift_claims(insn);
    }
    if looks_riscv_insn(insn) {
        return super::lift_riscv::lift_claims(insn);
    }
    if let Some(lines) = super::lift_a64_sve::lift_claims(insn) {
        return lines;
    }
    // Bare AArch64 `ret` (4-byte encoding) returns via x0. x86 `ret` is 1 byte.
    if insn.is_return
        && (m == "retaa" || m == "retab" || (m == "ret" && insn.bytes.len() >= 4))
    {
        return vec!["return x0;".into()];
    }
    if let Some(lines) = super::lift_a64_fp::lift_claims(insn) {
        return lines;
    }
    if let Some(lines) = super::lift_a64_system::lift_claims(insn) {
        return lines;
    }
    if let Some(lines) = super::lift_a64_simd::lift_claims(insn) {
        // Avoid stealing scalar integer adds: only when vectorish operands present.
        if insn
            .operands
            .iter()
            .any(|o| o.contains('.') || o.starts_with('v') || o.starts_with('q'))
            || matches!(
                insn.mnemonic.to_ascii_lowercase().as_str(),
                "ld1"
                    | "ld2"
                    | "ld3"
                    | "ld4"
                    | "st1"
                    | "st2"
                    | "st3"
                    | "st4"
                    | "ld1r"
                    | "ld2r"
                    | "ld3r"
                    | "ld4r"
                    | "movi"
                    | "mvni"
                    | "dup"
                    | "zip1"
                    | "zip2"
                    | "addv"
            )
        {
            return lines;
        }
    }
    // A64-specific integer extras not in the shared x86 table.
    if matches!(
        m.as_str(),
        "ubfm"
            | "sbfm"
            | "bfm"
            | "ubfx"
            | "sbfx"
            | "bfi"
            | "extr"
            | "sxtb"
            | "sxth"
            | "sxtw"
            | "uxtb"
            | "uxth"
            | "clz"
            | "cls"
            | "rbit"
            | "rev"
            | "rev16"
            | "rev32"
            | "smull"
            | "umull"
            | "smulh"
            | "umulh"
            | "msub"
            | "ccmp"
            | "ccmn"
            | "cinc"
            | "cinv"
            | "cneg"
    ) {
        return a64_integer_claims(insn);
    }
    super::lift_x86::lift_claims(insn)
}

fn looks_a64_or_sve_mnemonic(m: &str) -> bool {
    matches!(
        m,
        "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "ret"
            | "br"
            | "blr"
            | "bl"
            | "adr"
            | "adrp"
            | "ldr"
            | "str"
            | "ldp"
            | "stp"
            | "ldur"
            | "stur"
            | "ldrb"
            | "strb"
            | "ldrh"
            | "strh"
            | "ldxr"
            | "stxr"
            | "ldar"
            | "stlr"
            | "cas"
            | "swp"
            | "cntb"
            | "cnth"
            | "cntw"
            | "cntd"
            | "incb"
            | "inch"
            | "incw"
            | "incd"
            | "decb"
            | "dech"
            | "decw"
            | "decd"
            | "ptrue"
            | "ptrues"
            | "pfalse"
            | "whilelo"
            | "whilelt"
            | "whilele"
            | "whilels"
            | "whilehi"
            | "whilehs"
            | "whilegt"
            | "whilege"
            | "uaddv"
            | "saddv"
            | "faddv"
            | "ld1b"
            | "ld1h"
            | "ld1w"
            | "ld1d"
            | "st1b"
            | "st1h"
            | "st1w"
            | "st1d"
            | "dup"
            | "movprfx"
            | "cpy"
            | "index"
            | "rdvl"
            | "addvl"
            | "addpl"
            | "cntp"
            | "ptest"
            | "fmov"
            | "fmul"
            | "fadd"
            | "fsub"
            | "fdiv"
            | "fmadd"
            | "fmsub"
            | "fnmadd"
            | "fnmsub"
            | "scvtf"
            | "ucvtf"
            | "fcvtzs"
            | "fcvtzu"
            | "mrs"
            | "msr"
            | "svc"
            | "hvc"
            | "smc"
            | "eret"
            | "isb"
            | "dsb"
            | "dmb"
            | "hint"
            | "nop"
            | "yield"
            | "wfe"
            | "wfi"
            | "sev"
            | "sevl"
    ) || m.starts_with("b.")
        || m.starts_with("ld1")
        || m.starts_with("st1")
        || m.starts_with("cmp")
        || m.starts_with("cmn")
        || m.starts_with("ccmp")
        || m.starts_with("fccmp")
        || m.starts_with("fcm")
        || m.starts_with("sve")
}

/// Whether an operand names an SVE vector (`z0.s`) or predicate (`p0/z`)
/// register. No MIPS or RISC-V instruction names one, so the SVE claim path
/// owns every instruction that does — a shared mnemonic such as `add` must
/// not be claimed through another architecture's shapes.
fn names_sve_register(insn: &LiftInsn) -> bool {
    insn.operands.iter().any(|operand| {
        let text = operand.trim().trim_start_matches('{').trim();
        (text.starts_with('z') || text.starts_with('p'))
            && text.chars().nth(1).is_some_and(|c| c.is_ascii_digit())
    })
}

fn looks_mips_insn(insn: &LiftInsn) -> bool {
    if names_sve_register(insn) {
        return false;
    }
    insn.operands.iter().any(|o| o.starts_with('$'))
        || matches!(
            insn.mnemonic.to_ascii_lowercase().as_str(),
            "addiu"
                | "daddiu"
                | "addu"
                | "daddu"
                | "subu"
                | "dsubu"
                | "lui"
                | "ori"
                | "andi"
                | "xori"
                | "sll"
                | "srl"
                | "sra"
                | "sllv"
                | "srlv"
                | "srav"
                | "dsll"
                | "dsrl"
                | "dsra"
                | "jal"
                | "jalr"
                | "jr"
                | "bal"
                | "beq"
                | "bne"
                | "blez"
                | "bgtz"
                | "bltz"
                | "bgez"
                | "beql"
                | "bnel"
                | "mfhi"
                | "mflo"
                | "mthi"
                | "mtlo"
                | "mult"
                | "multu"
                | "dmult"
                | "ddiv"
                | "syscall"
                | "sync"
                | "seb"
                | "seh"
                | "wsbh"
                | "dext"
                | "dins"
                | "ext"
                | "ins"
                | "lwl"
                | "lwr"
                | "ldl"
                | "ldr"
                | "ll"
                | "lld"
                | "sc"
                | "scd"
                | "mfc0"
                | "mtc0"
                | "mfc1"
                | "mtc1"
                | "dmfc1"
                | "dmtc1"
                | "bc1t"
                | "bc1f"
                | "lwc1"
                | "ldc1"
                | "swc1"
                | "sdc1"
        )
}

fn looks_riscv_insn(insn: &LiftInsn) -> bool {
    let m = insn.mnemonic.to_ascii_lowercase();
    // An instruction whose operands name SVE registers is an SVE instruction
    // whatever its mnemonic: `add z0.s, z0.s, z1.s` is not a RISC-V `add`.
    if names_sve_register(insn) {
        return false;
    }
    // AArch64 / SVE / NEON mnemonics must never be claimed via the RISC-V path.
    // Bare `xN` / `sN` / `sp` also appear on AArch64, so they are not sufficient.
    if looks_a64_or_sve_mnemonic(&m) {
        return false;
    }
    if m.starts_with("c.") || m.starts_with("lr.") || m.starts_with("sc.") || m.starts_with("amo")
    {
        return true;
    }
    // RISC-V ABI names that AArch64 integer claims do not use as GPRs.
    let abi = insn.operands.iter().any(|o| {
        let stem = o.split(|c: char| c == '.' || c == '/' || c == '(').next().unwrap_or(o);
        matches!(
            stem,
            "zero"
                | "ra"
                | "gp"
                | "tp"
                | "a0"
                | "a1"
                | "a2"
                | "a3"
                | "a4"
                | "a5"
                | "a6"
                | "a7"
                | "t0"
                | "t1"
                | "t2"
                | "t3"
                | "t4"
                | "t5"
                | "t6"
                | "s1"
                | "s2"
                | "s3"
                | "s4"
                | "s5"
                | "s6"
                | "s7"
                | "s8"
                | "s9"
                | "s10"
                | "s11"
                | "fa0"
                | "fa1"
                | "fa2"
                | "fa3"
                | "fa4"
                | "fa5"
                | "fa6"
                | "fa7"
                | "ft0"
                | "ft1"
                | "ft2"
                | "ft3"
                | "ft4"
                | "ft5"
                | "ft6"
                | "ft7"
                | "ft8"
                | "ft9"
                | "ft10"
                | "ft11"
                | "fs0"
                | "fs1"
                | "fs2"
                | "fs3"
                | "fs4"
                | "fs5"
                | "fs6"
                | "fs7"
                | "fs8"
                | "fs9"
                | "fs10"
                | "fs11"
        )
    });
    if abi {
        return true;
    }
    matches!(
        m.as_str(),
        "addi"
            | "addiw"
            | "add"
            | "addw"
            | "sub"
            | "subw"
            | "lui"
            | "auipc"
            | "jal"
            | "jalr"
            | "beq"
            | "bne"
            | "blt"
            | "bge"
            | "bltu"
            | "bgeu"
            | "lb"
            | "lh"
            | "lw"
            | "ld"
            | "lbu"
            | "lhu"
            | "lwu"
            | "sb"
            | "sh"
            | "sw"
            | "sd"
            | "sll"
            | "srl"
            | "sra"
            | "slli"
            | "srli"
            | "srai"
            | "sllw"
            | "srlw"
            | "sraw"
            | "slliw"
            | "srliw"
            | "sraiw"
            | "slt"
            | "sltu"
            | "slti"
            | "sltiu"
            | "and"
            | "or"
            | "xor"
            | "andi"
            | "ori"
            | "xori"
            | "mul"
            | "mulh"
            | "mulhu"
            | "mulhsu"
            | "div"
            | "divu"
            | "rem"
            | "remu"
            | "mulw"
            | "divw"
            | "divuw"
            | "remw"
            | "remuw"
            | "fence"
            | "fence.i"
            | "ecall"
            | "ebreak"
            | "csrrw"
            | "csrrs"
            | "csrrc"
            | "csrrwi"
            | "csrrsi"
            | "csrrci"
            | "csrr"
            | "csrw"
            | "li"
            | "mv"
            | "ret"
            | "seqz"
            | "snez"
            | "sltz"
            | "sgtz"
    ) || m.starts_with('f')
}

fn a64_integer_claims(insn: &LiftInsn) -> Vec<String> {
    let m = insn.mnemonic.to_ascii_lowercase();
    let ops = &insn.operands;
    let a = ops.first().map(|s| s.as_str()).unwrap_or("");
    let b = ops.get(1).map(|s| s.as_str()).unwrap_or("");
    let c = ops.get(2).map(|s| s.as_str()).unwrap_or("");
    let d = ops.get(3).map(|s| s.as_str()).unwrap_or("");
    match m.as_str() {
        "ubfx" | "sbfx" | "ubfm" | "sbfm" | "bfm" => {
            vec![format!("{a} = bitfield_{m}({b}, {c}, {d});")]
        }
        "bfi" => vec![format!("{a} = bitfield_insert({a}, {b}, {c}, {d});")],
        "extr" => vec![format!("{a} = extr({b}, {c}, {d});")],
        "sxtb" | "sxth" | "sxtw" => vec![format!("{a} = sign_extend({b});")],
        "uxtb" | "uxth" => vec![format!("{a} = zero_extend({b});")],
        "clz" => vec![format!("{a} = clz({b});")],
        "cls" => vec![format!("{a} = cls({b});")],
        "rbit" => vec![format!("{a} = rbit({b});")],
        "rev" | "rev16" | "rev32" => vec![format!("{a} = {m}({b});")],
        "smull" | "umull" | "smulh" | "umulh" => vec![format!("{a} = {m}({b}, {c});")],
        "msub" => vec![format!("{a} = {d} - ({b} * {c});")],
        "ccmp" | "ccmn" => vec![format!("condition_flags = {m}({a}, {b}, {c}, {d});")],
        "cinc" => vec![format!("{a} = {b} ? {a} + 1 : {a};")],
        "cinv" => vec![format!("{a} = {b} ? ~{a} : {a};")],
        "cneg" => vec![format!("{a} = {b} ? -{a} : {a};")],
        _ => super::lift_x86::lift_claims(insn),
    }
}

#[allow(dead_code)]
fn _use_branch(m: &str, o: &[String]) -> String {
    branch_condition(m, o)
}

#[allow(dead_code)]
fn _use_flag_model(func: &IrFunction) -> FlagModel {
    flag_model_of(func)
}
