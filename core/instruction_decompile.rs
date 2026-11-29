//! Expression reconstruction over a captured AArch64 block graph.
//! Constants fold, a register write that is overwritten before it is read is
//! omitted, incoming parameter registers are arg0-arg7, entry-relative stack
//! slots have local names, and a return through the incoming link register
//! returns the reconstructed x0 value. A load keeps only the bits it reads:
//! LDRB and LDRH zero-extend, and LDRSB, LDRSH and LDRSW sign-extend through
//! the W or X destination. Nothing is executed.

use super::super::{coordinate_target, mask, Branch, Instruction, Word};
use super::{Block, End, Graph, Node, Target};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone)]
enum Expr {
    Imm(u64),
    Coord(u64),
    Arg(u8),
    Lr,
    Reg(u8),
    Sp(i64),
    Local(i64),
    Named(String),
    Bin { op: &'static str, width: u8, lhs: Box<Expr>, rhs: Box<Expr> },
    Unary { op: &'static str, arg: Box<Expr> },
    Load { bits: u8, addr: Box<Expr> },
    Call { target: String, args: Vec<Expr> },
    Unknown,
}

#[derive(Clone)]
struct Env {
    reg: [Expr; 32],
    mem: BTreeMap<i64, Expr>,
    flags: Option<String>,
}

fn entry_env() -> Env {
    let mut reg: [Expr; 32] = std::array::from_fn(|index| Expr::Reg(index as u8));
    for index in 0..8 { reg[index] = Expr::Arg(index as u8); }
    reg[30] = Expr::Lr;
    reg[31] = Expr::Sp(0);
    Env { reg, mem: BTreeMap::new(), flags: None }
}

fn same_expr(left: &Expr, right: &Expr) -> bool {
    match (left, right) {
        (Expr::Imm(a), Expr::Imm(b)) => a == b,
        (Expr::Coord(a), Expr::Coord(b)) => a == b,
        (Expr::Arg(a), Expr::Arg(b)) => a == b,
        (Expr::Lr, Expr::Lr) => true,
        (Expr::Reg(a), Expr::Reg(b)) => a == b,
        (Expr::Sp(a), Expr::Sp(b)) => a == b,
        (Expr::Local(a), Expr::Local(b)) => a == b,
        (Expr::Named(a), Expr::Named(b)) => a == b,
        (Expr::Unknown, Expr::Unknown) => true,
        (Expr::Bin { op: op_a, width: width_a, lhs: lhs_a, rhs: rhs_a },
            Expr::Bin { op: op_b, width: width_b, lhs: lhs_b, rhs: rhs_b }) =>
            op_a == op_b && width_a == width_b && same_expr(lhs_a, lhs_b) && same_expr(rhs_a, rhs_b),
        (Expr::Unary { op: op_a, arg: arg_a }, Expr::Unary { op: op_b, arg: arg_b }) =>
            op_a == op_b && same_expr(arg_a, arg_b),
        (Expr::Load { bits: bits_a, addr: addr_a }, Expr::Load { bits: bits_b, addr: addr_b }) =>
            bits_a == bits_b && same_expr(addr_a, addr_b),
        (Expr::Call { target: target_a, args: args_a }, Expr::Call { target: target_b, args: args_b }) =>
            target_a == target_b && args_a.len() == args_b.len()
                && args_a.iter().zip(args_b).all(|(left, right)| same_expr(left, right)),
        _ => false,
    }
}

fn same_env(left: &Env, right: &Env) -> bool {
    (0..32).all(|index| same_expr(&left.reg[index], &right.reg[index]))
        && left.mem.len() == right.mem.len()
        && left.mem.iter().all(|(slot, value)| right.mem.get(slot).is_some_and(|other| same_expr(value, other)))
        && left.flags == right.flags
}

fn join_expr(left: &Expr, right: &Expr, index: usize) -> Expr {
    if same_expr(left, right) { left.clone() }
    else if index == 31 { Expr::Named("sp".into()) }
    else { Expr::Reg(index as u8) }
}

fn join(left: &Env, right: &Env) -> Env {
    let mut reg: [Expr; 32] = std::array::from_fn(|_| Expr::Unknown);
    for index in 0..32 { reg[index] = join_expr(&left.reg[index], &right.reg[index], index); }
    let mut mem = BTreeMap::new();
    if matches!((&reg[31], &left.reg[31], &right.reg[31]), (Expr::Sp(delta), Expr::Sp(left_delta), Expr::Sp(right_delta))
        if delta == left_delta && delta == right_delta)
    {
        for (slot, value) in &left.mem {
            if right.mem.get(slot).is_some_and(|other| same_expr(value, other)) {
                mem.insert(*slot, value.clone());
            }
        }
    }
    let flags = (left.flags == right.flags).then(|| left.flags.clone()).flatten();
    Env { reg, mem, flags }
}

fn render(expr: &Expr, label: &str) -> String {
    match expr {
        Expr::Imm(value) => format!("{value:#x}"),
        Expr::Coord(value) => format!("address({label}0x{value:x})"),
        Expr::Arg(index) => format!("arg{index}"),
        Expr::Lr => "lr".into(),
        Expr::Reg(index) => format!("x{index}"),
        Expr::Sp(0) => "sp".into(),
        Expr::Sp(delta) if *delta > 0 => format!("sp_plus_{delta:#x}"),
        Expr::Sp(delta) => format!("sp_minus_{:#x}", delta.unsigned_abs()),
        Expr::Local(slot) if *slot >= 0 => format!("local_{slot:#x}"),
        Expr::Local(slot) => format!("local_n{:#x}", slot.unsigned_abs()),
        Expr::Named(name) => name.clone(),
        Expr::Bin { op, width, lhs, rhs } => format!("u{width}({} {op} {})", render(lhs, label), render(rhs, label)),
        Expr::Unary { op, arg } => format!("{op}({})", render(arg, label)),
        Expr::Load { bits, addr } => format!("load{bits}({})", render(addr, label)),
        Expr::Call { target, args } => format!("call {target}({})",
            args.iter().map(|arg| render(arg, label)).collect::<Vec<_>>().join(", ")),
        Expr::Unknown => "unknown".into(),
    }
}

fn width_mask(wide: bool) -> u64 { if wide { u64::MAX } else { 0xffff_ffff } }

fn within_u32(op: &str) -> bool {
    matches!(op, "u8" | "u16" | "u32" | "sext8to32" | "sext16to32")
}

fn narrow(expr: Expr) -> Expr {
    match expr {
        Expr::Imm(value) => Expr::Imm(value & 0xffff_ffff),
        Expr::Unary { op, arg } if within_u32(op) => Expr::Unary { op, arg },
        other => Expr::Unary { op: "u32", arg: Box::new(other) },
    }
}

fn zero_extend(expr: Expr, wide: bool) -> Expr {
    if wide { expr } else { narrow(expr) }
}

fn fold_bin(op: &'static str, wide: bool, lhs: Expr, rhs: Expr) -> Expr {
    let width = if wide { 64 } else { 32 };
    let mask = width_mask(wide);
    if let (Expr::Imm(left), Expr::Imm(right)) = (&lhs, &rhs) {
        let left = left & mask;
        let right = right & mask;
        let value = match op {
            "+" => left.wrapping_add(right),
            "-" => left.wrapping_sub(right),
            "*" => left.wrapping_mul(right),
            "&" => left & right,
            "|" => left | right,
            "^" => left ^ right,
            _ => return Expr::Bin { op, width, lhs: Box::new(lhs), rhs: Box::new(rhs) },
        };
        return Expr::Imm(value & mask);
    }
    if op == "+" || op == "-" {
        if let Expr::Imm(0) = rhs { return lhs; }
        if op == "+" {
            if let Expr::Imm(0) = lhs { return rhs; }
        }
    }
    if let (Expr::Sp(delta), Expr::Imm(value)) = (&lhs, &rhs) {
        if matches!(op, "+" | "-") && *value <= i64::MAX as u64 {
            let next = if op == "+" { delta.checked_add(*value as i64) } else { delta.checked_sub(*value as i64) };
            if let Some(next) = next { return Expr::Sp(next); }
        }
    }
    if let (Expr::Coord(base), Expr::Imm(value)) = (&lhs, &rhs) {
        let next = if op == "+" { base.checked_add(*value) } else if op == "-" { base.checked_sub(*value) } else { None };
        if let Some(next) = next { return Expr::Coord(next); }
    }
    Expr::Bin { op, width, lhs: Box::new(lhs), rhs: Box::new(rhs) }
}

fn add_imm(lhs: Expr, amount: u64, subtract: bool, wide: bool) -> Expr {
    if amount == 0 { return if wide { lhs } else { zero_extend(lhs, false) }; }
    let folded = fold_bin(if subtract { "-" } else { "+" }, wide, lhs, Expr::Imm(amount));
    if wide { folded } else { zero_extend(folded, false) }
}

fn read(env: &Env, index: u8, wide: bool, sp: bool) -> Expr {
    if index == 31 && !sp { Expr::Imm(0) }
    else {
        let value = env.reg[index as usize].clone();
        if wide { value } else { narrow(value) }
    }
}

fn cell_name(index: u8, wide: bool, sp: bool) -> String {
    if index == 31 { if sp { "sp".into() } else { "xzr".into() } }
    else if wide { format!("x{index}") }
    else { format!("w{index}") }
}

struct OutLine {
    dest: Option<u8>,
    text: String,
}

fn remember(env: &mut Env, index: u8, wide: bool, sp: bool, expr: Expr, label: &str) -> Option<OutLine> {
    if index == 31 && !sp { return None; }
    let expr = zero_extend(expr, wide || sp);
    let name = cell_name(index, wide || index == 31, sp || index == 31);
    let rendered = render(&expr, label);
    env.reg[index as usize] = expr;
    if rendered == name { None }
    else { Some(OutLine { dest: Some(index), text: format!("{name} = {rendered};") }) }
}

fn side(text: String) -> OutLine { OutLine { dest: None, text } }

fn shift_expr(value: Expr, wide: bool, kind: u8, amount: u8, label: &str) -> Expr {
    let bits = if wide { 64 } else { 32 };
    if amount == 0 || amount >= bits { return if amount == 0 { value } else { Expr::Unknown }; }
    if let Expr::Imm(raw) = value {
        let mask = width_mask(wide);
        let raw = raw & mask;
        let shifted = match kind {
            0 => raw << amount,
            1 => raw >> amount,
            2 => {
                let signed = if wide { raw as i64 } else { raw as i32 as i64 };
                (signed >> amount) as u64
            }
            _ => if wide { raw.rotate_right(u32::from(amount)) } else { (raw as u32).rotate_right(u32::from(amount)) as u64 },
        };
        return Expr::Imm(shifted & mask);
    }
    let name = ["lsl", "lsr", "asr", "ror"][kind as usize];
    Expr::Named(format!("{name}{bits}({}, {amount})", render(&value, label)))
}

fn low_mask(bits: u8) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << u32::from(bits)) - 1 }
}

fn zext_width(op: &str) -> Option<u8> {
    match op {
        "u8" => Some(8),
        "u16" => Some(16),
        "u32" => Some(32),
        _ => None,
    }
}

fn zext_op(bits: u8) -> &'static str {
    match bits {
        8 => "u8",
        16 => "u16",
        _ => "u32",
    }
}

fn sext_op(from: u8, to: u8) -> &'static str {
    match (from, to) {
        (8, 64) => "sext8to64",
        (8, _) => "sext8to32",
        (16, 64) => "sext16to64",
        (16, _) => "sext16to32",
        (_, 64) => "sext32to64",
        _ => "u32",
    }
}

fn strip_zext_at_least(expr: Expr, bits: u8) -> Expr {
    match expr {
        Expr::Unary { op, arg } if zext_width(op).is_some_and(|width| width >= bits) => {
            strip_zext_at_least(*arg, bits)
        }
        other => other,
    }
}

fn sign_imm(value: u64, from: u8, to: u8) -> u64 {
    if from == 0 || from >= 64 { return value & low_mask(to); }
    let mask = low_mask(from);
    let low = value & mask;
    if low & (1u64 << u32::from(from - 1)) == 0 { return low; }
    if to >= 64 { low | !mask } else { (low | !mask) & low_mask(to) }
}

fn zero_extend_bits(expr: Expr, bits: u8) -> Expr {
    if bits >= 64 { return expr; }
    if let Expr::Unary { op, .. } = &expr {
        if zext_width(op).is_some_and(|width| width <= bits) { return expr; }
    }
    match strip_zext_at_least(expr, bits) {
        Expr::Imm(value) => Expr::Imm(value & low_mask(bits)),
        Expr::Unary { op, arg } if zext_width(op) == Some(bits) => Expr::Unary { op, arg },
        other => Expr::Unary { op: zext_op(bits), arg: Box::new(other) },
    }
}

fn sign_extend_bits(expr: Expr, from: u8, to: u8) -> Expr {
    if from == 0 || from >= 64 { return expr; }
    if let Expr::Unary { op, .. } = &expr {
        if zext_width(op).is_some_and(|width| width < from) { return expr; }
    }
    match strip_zext_at_least(expr, from) {
        Expr::Imm(value) => Expr::Imm(sign_imm(value, from, to)),
        other => Expr::Unary { op: sext_op(from, to), arg: Box::new(other) },
    }
}

// A W destination sign-extends only through bit 31. An X destination, including
// LDRSW, sign-extends through bit 63. Unsigned LDRB and LDRH zero the rest.
fn extend_loaded(expr: Expr, bits: u8, signed: bool, dest_wide: bool) -> Expr {
    if bits >= 64 { return expr; }
    if !signed { return zero_extend_bits(expr, bits); }
    sign_extend_bits(expr, bits, if dest_wide { 64 } else { 32 })
}

fn apply(env: &mut Env, word: &Word, label: &str) -> Vec<OutLine> {
    use Instruction::*;
    let mut lines = Vec::new();
    let push_assign = |env: &mut Env, lines: &mut Vec<OutLine>, index, wide, sp, expr| {
        if let Some(line) = remember(env, index, wide, sp, expr, label) { lines.push(line); }
    };
    match word.4 {
        Nop | Branch => {}
        Trap { .. } => lines.push(side(format!("asm({:#010x});", word.2))),
        Wide { wide, kind, d, immediate, shift } => {
            let bits = u64::from(immediate) << shift;
            let expr = match kind {
                0 => Expr::Imm(!bits & mask(wide)),
                2 => Expr::Imm(bits & mask(wide)),
                _ => {
                    let old = read(env, d, wide, false);
                    let keep = !(0xffffu64 << shift) & mask(wide);
                    fold_bin("|", wide, fold_bin("&", wide, old, Expr::Imm(keep)), Expr::Imm(bits))
                }
            };
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Address { page, d, offset } => {
            let pc = if page { word.1 & !4095 } else { word.1 };
            let expr = coordinate_target(pc, offset).map(Expr::Coord)
                .unwrap_or_else(|| Expr::Named(format!("pc_relative({pc:#x}, {offset})")));
            push_assign(env, &mut lines, d, true, false, expr);
        }
        Immediate { wide, subtract, flags, d, n, value } => {
            let lhs = read(env, n, wide, true);
            if flags {
                env.flags = Some(format!("nzcv = flags_{}{}({}, {value:#x});",
                    if subtract { "sub" } else { "add" }, if wide { 64 } else { 32 }, render(&lhs, label)));
            }
            push_assign(env, &mut lines, d, wide, !flags, add_imm(lhs, value, subtract, wide));
        }
        Arithmetic { wide, subtract, flags, d, n, m, shift, amount } => {
            let lhs = read(env, n, wide, false);
            let rhs = shift_expr(read(env, m, wide, false), wide, shift, amount, label);
            if flags {
                env.flags = Some(format!("nzcv = flags_{}{}({}, {});",
                    if subtract { "sub" } else { "add" }, if wide { 64 } else { 32 },
                    render(&lhs, label), render(&rhs, label)));
            }
            let expr = if matches!(rhs, Expr::Imm(0)) { lhs } else { fold_bin(if subtract { "-" } else { "+" }, wide, lhs, rhs) };
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Carry { wide, subtract, flags, d, n, m } => {
            let lhs = read(env, n, wide, false);
            let rhs = read(env, m, wide, false);
            let name = if subtract { "sbc" } else { "adc" };
            let bits = if wide { 64 } else { 32 };
            let expr = Expr::Named(format!("{name}{bits}({}, {}, carry(nzcv))", render(&lhs, label), render(&rhs, label)));
            if flags { env.flags = Some(format!("nzcv = flags_{name}{bits}({}, {}, carry(nzcv));", render(&lhs, label), render(&rhs, label))); }
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Logical { wide, kind, invert, d, n, m, shift, amount } => {
            let lhs = read(env, n, wide, false);
            let mut rhs = shift_expr(read(env, m, wide, false), wide, shift, amount, label);
            if invert { rhs = fold_bin("^", wide, rhs, Expr::Imm(mask(wide))); }
            let op = ["&", "|", "^", "&"][kind as usize];
            let expr = if n == 31 && kind == 1 && !invert { rhs } else { fold_bin(op, wide, lhs, rhs) };
            if kind == 3 {
                env.flags = Some(format!("nzcv = flags_logical{}({});", if wide { 64 } else { 32 }, render(&expr, label)));
            }
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        LogicalImmediate { wide, kind, d, n, value } => {
            let expr = fold_bin(["&", "|", "^", "&"][kind as usize], wide, read(env, n, wide, false), Expr::Imm(value));
            if kind == 3 { env.flags = Some(format!("nzcv = flags_logical{}({});", if wide { 64 } else { 32 }, render(&expr, label))); }
            push_assign(env, &mut lines, d, wide, kind != 3, expr);
        }
        Bitfield { wide, kind, d, n, rotate, last } => {
            let source = read(env, n, wide, false);
            let bits = if wide { 64 } else { 32 };
            let expr = match kind {
                0 => Expr::Named(format!("signed_bitfield{bits}({}, {rotate}, {last})", render(&source, label))),
                1 => Expr::Named(format!("insert_bitfield{bits}({}, {}, {rotate}, {last})",
                    render(&read(env, d, wide, false), label), render(&source, label))),
                _ => Expr::Named(format!("unsigned_bitfield{bits}({}, {rotate}, {last})", render(&source, label))),
            };
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Select { wide, kind, d, n, m, condition: code } => {
            let yes = read(env, n, wide, false);
            let mut no = read(env, m, wide, false);
            no = match kind {
                1 => add_imm(no, 1, false, wide),
                2 => fold_bin("^", wide, no, Expr::Imm(mask(wide))),
                3 => fold_bin("-", wide, Expr::Imm(0), no),
                _ => no,
            };
            let names = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "al"];
            let expr = Expr::Named(format!("select({}(nzcv), {}, {})", names[code as usize], render(&yes, label), render(&no, label)));
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Product { wide, subtract, d, n, m, a } => {
            let product = fold_bin("*", wide, read(env, n, wide, false), read(env, m, wide, false));
            let expr = if !subtract && a == 31 { product }
            else { fold_bin(if subtract { "-" } else { "+" }, wide, read(env, a, wide, false), product) };
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Binary { wide, kind, d, n, m } => {
            let op = ["udiv_or_zero", "sdiv_wrapping_or_zero", "lsl_masked", "lsr_masked", "asr_masked", "ror_masked"][kind as usize];
            let expr = Expr::Named(format!("{op}{}({}, {})", if wide { 64 } else { 32 },
                render(&read(env, n, wide, false), label), render(&read(env, m, wide, false), label)));
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Extract { wide, d, n, m, amount } => {
            let low = read(env, m, wide, false);
            let expr = if amount == 0 { low } else {
                Expr::Named(format!("extract{}({}, {}, {amount})", if wide { 64 } else { 32 },
                    render(&read(env, n, wide, false), label), render(&low, label)))
            };
            push_assign(env, &mut lines, d, wide, false, expr);
        }
        Memory { load, size, t, n, offset, mode, .. } => {
            let bits = 8u8 << size;
            lines.extend(perform_memory(env, label, load, bits, false, size == 3, t, n, offset, mode, None));
        }
        Pair { load, wide, t, t2, n, offset, mode } => {
            let base = read(env, n, true, true);
            let updated = add_imm(base.clone(), offset.unsigned_abs(), offset < 0, true);
            let address = if mode == 1 { base } else { updated.clone() };
            let step = if wide { 8 } else { 4 };
            let bits = if wide { 64 } else { 32 };
            if load {
                let (low, high) = match &address {
                    Expr::Sp(slot) => {
                        let high_slot = slot.saturating_add(step);
                        let low = env.mem.get(slot).cloned().unwrap_or(Expr::Local(*slot));
                        let high = env.mem.get(&high_slot).cloned().unwrap_or(Expr::Local(high_slot));
                        (low, high)
                    }
                    other => {
                        let rendered = render(other, label);
                        (Expr::Named(format!("load_pair{bits}({rendered}).0")),
                            Expr::Named(format!("load_pair{bits}({rendered}).1")))
                    }
                };
                push_assign(env, &mut lines, t, wide, false, low);
                push_assign(env, &mut lines, t2, wide, false, high);
            } else {
                let first = read(env, t, wide, false);
                let second = read(env, t2, wide, false);
                match address {
                    Expr::Sp(slot) => {
                        let next = slot.saturating_add(step);
                        env.mem.insert(slot, first.clone());
                        env.mem.insert(next, second.clone());
                        lines.push(side(format!("{} = {};", local_name(slot), render(&first, label))));
                        lines.push(side(format!("{} = {};", local_name(next), render(&second, label))));
                    }
                    other => lines.push(side(format!("store_pair{bits}({}, {}, {});",
                        render(&other, label), render(&first, label), render(&second, label)))),
                }
            }
            if mode != 2 { push_assign(env, &mut lines, n, true, true, updated); }
        }
        Literal { wide, t, offset } => {
            let address = coordinate_target(word.1, offset).map(Expr::Coord)
                .unwrap_or_else(|| Expr::Named(format!("pc_relative({:#x}, {offset})", word.1)));
            let bits = if wide { 64 } else { 32 };
            push_assign(env, &mut lines, t, wide, false, Expr::Load { bits, addr: Box::new(address) });
        }
        Unknown => {
            if let Some(recovered) = recover_encoded_load(env, word, label) {
                lines.extend(recovered);
            } else {
                lines.push(side(format!("asm({:#010x});", word.2)));
                for index in 0..32 { env.reg[index] = Expr::Unknown; }
                env.mem.clear();
                env.flags = None;
            }
        }
    }
    lines
}

fn local_name(slot: i64) -> String {
    if slot >= 0 { format!("local_{slot:#x}") } else { format!("local_n{:#x}", slot.unsigned_abs()) }
}

fn load_expr(env: &Env, bits: u8, address: Expr) -> Expr {
    if let Expr::Sp(slot) = address {
        env.mem.get(&slot).cloned().unwrap_or(Expr::Local(slot))
    } else {
        Expr::Load { bits, addr: Box::new(address) }
    }
}

fn store_line(env: &mut Env, label: &str, bits: u8, address: Expr, value: Expr) -> OutLine {
    if let Expr::Sp(slot) = address {
        env.mem.insert(slot, value.clone());
        side(format!("{} = {};", local_name(slot), render(&value, label)))
    } else {
        side(format!("store{bits}({}, {});", render(&address, label), render(&value, label)))
    }
}

fn index_address(env: &Env, base: Expr, rm: u8, option: u8, amount: u8, label: &str) -> Expr {
    let index = match option {
        0b010 => zero_extend_bits(read(env, rm, false, false), 32),
        0b110 => sign_extend_bits(read(env, rm, false, false), 32, 64),
        _ => read(env, rm, true, false),
    };
    let shifted = if amount == 0 { index } else { shift_expr(index, true, 0, amount, label) };
    fold_bin("+", true, base, shifted)
}

fn perform_memory(
    env: &mut Env,
    label: &str,
    load: bool,
    bits: u8,
    signed: bool,
    dest_wide: bool,
    rt: u8,
    rn: u8,
    offset: i64,
    mode: u8,
    index: Option<(u8, u8, u8)>,
) -> Vec<OutLine> {
    let mut lines = Vec::new();
    let base = read(env, rn, true, true);
    let updated = add_imm(base.clone(), offset.unsigned_abs(), offset < 0, true);
    let address = if let Some((rm, option, amount)) = index {
        index_address(env, base, rm, option, amount, label)
    } else if mode == 1 {
        base
    } else {
        updated.clone()
    };
    if load {
        let loaded = extend_loaded(load_expr(env, bits, address), bits, signed, dest_wide);
        if let Some(line) = remember(env, rt, dest_wide, false, loaded, label) { lines.push(line); }
    } else {
        lines.push(store_line(env, label, bits, address, read(env, rt, bits >= 64, false)));
    }
    if index.is_none() && (mode == 1 || mode == 3) {
        if let Some(line) = remember(env, rn, true, true, updated, label) { lines.push(line); }
    }
    lines
}

fn imm_signed(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value as i64) << shift) >> shift
}

struct EncodedLoad {
    bits: u8,
    signed: bool,
    dest_wide: bool,
    rt: u8,
    rn: u8,
    offset: i64,
    mode: u8,
    index: Option<(u8, u8, u8)>,
}

fn classify_load(size: u32, opc: u32) -> Option<(u8, bool, bool)> {
    match (size, opc) {
        (0, 1) => Some((8, false, false)),
        (1, 1) => Some((16, false, false)),
        (2, 1) => Some((32, false, false)),
        (3, 1) => Some((64, false, true)),
        (0, 2) => Some((8, true, true)),
        (0, 3) => Some((8, true, false)),
        (1, 2) => Some((16, true, true)),
        (1, 3) => Some((16, true, false)),
        (2, 2) => Some((32, true, true)),
        _ => None,
    }
}

fn encoded_load(word: u32) -> Option<EncodedLoad> {
    let rt = (word & 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let size = word >> 30;
    let opc = (word >> 22) & 3;
    if word & 0x3f00_0000 == 0x3900_0000 {
        let (bits, signed, dest_wide) = classify_load(size, opc)?;
        let offset = i64::from((word >> 10) & 0xfff) << size;
        return Some(EncodedLoad { bits, signed, dest_wide, rt, rn, offset, mode: 0, index: None });
    }
    if word & 0x3f20_0000 == 0x3800_0000 {
        let mode = ((word >> 10) & 3) as u8;
        if mode == 2 || (mode != 0 && rt == rn && rn != 31) { return None; }
        let (bits, signed, dest_wide) = classify_load(size, opc)?;
        let offset = imm_signed((word >> 12) & 0x1ff, 9);
        return Some(EncodedLoad { bits, signed, dest_wide, rt, rn, offset, mode, index: None });
    }
    if word & 0x3f20_0c00 == 0x3820_0800 {
        let (bits, signed, dest_wide) = classify_load(size, opc)?;
        let rm = ((word >> 16) & 31) as u8;
        let option = ((word >> 13) & 7) as u8;
        if !matches!(option, 0b010 | 0b011 | 0b110 | 0b111) { return None; }
        let amount = if word & (1u32 << 12) != 0 { size as u8 } else { 0 };
        return Some(EncodedLoad {
            bits, signed, dest_wide, rt, rn, offset: 0, mode: 0, index: Some((rm, option, amount)),
        });
    }
    None
}

fn recover_encoded_load(env: &mut Env, word: &Word, label: &str) -> Option<Vec<OutLine>> {
    if !matches!(word.4, Instruction::Unknown) { return None; }
    let access = encoded_load(word.2)?;
    Some(perform_memory(
        env, label, true, access.bits, access.signed, access.dest_wide,
        access.rt, access.rn, access.offset, access.mode, access.index,
    ))
}

fn replay(env: &mut Env, block: &Block, label: &str) -> Vec<Vec<OutLine>> {
    let mut produced = Vec::new();
    for word in &block.effects { produced.push(apply(env, word, label)); }
    if let Some(extra) = recover_encoded_load(env, &block.tail, label) { produced.push(extra); }
    produced
}

fn keep_lines(produced: &[Vec<OutLine>]) -> Vec<String> {
    let mut last = [None; 32];
    for (index, group) in produced.iter().enumerate() {
        for line in group {
            if let Some(dest) = line.dest { last[dest as usize] = Some(index); }
        }
    }
    let mut lines = Vec::new();
    for (index, group) in produced.iter().enumerate() {
        for line in group {
            match line.dest {
                Some(dest) if last[dest as usize] != Some(index) => {}
                _ => lines.push(line.text.clone()),
            }
        }
    }
    lines
}

fn argument_list(env: &Env) -> Vec<Expr> {
    let mut count = 0;
    for index in 0..8 {
        if !matches!(env.reg[index], Expr::Arg(name) if name == index as u8) { count = index + 1; }
    }
    (0..count).map(|index| env.reg[index].clone()).collect()
}

fn clobber_call(env: &mut Env, result: Expr) {
    env.reg[0] = result;
    for index in 1..19 { env.reg[index] = Expr::Reg(index as u8); }
    env.reg[30] = Expr::Named("link_after_call".into());
    env.mem.clear();
    env.flags = None;
}

fn call_line(env: &mut Env, target: String, label: &str, indirect: bool) -> String {
    let args = argument_list(env);
    let rendered = args.iter().map(|arg| render(arg, label)).collect::<Vec<_>>().join(", ");
    let call = if indirect { format!("call_indirect {target}({rendered})") } else { format!("call {target}({rendered})") };
    let line = format!("x0 = {call};");
    // The call result is the architectural x0. Later reads use that name.
    clobber_call(env, Expr::Reg(0));
    line
}

fn apply_tail(env: &mut Env, block: &Block, label: &str) -> Vec<String> {
    if !block.tail_transfers { return Vec::new(); }
    match block.tail.3 {
        Some(Branch::Direct { link: true, offset }) => {
            let target = coordinate_target(block.tail.1, offset)
                .map(|pc| format!("{label}0x{pc:x}"))
                .unwrap_or_else(|| "unresolved".into());
            vec![call_line(env, target, label, false)]
        }
        Some(Branch::Register { kind: 1, register }) => {
            let target = render(&read(env, register, true, false), label);
            vec![call_line(env, target, label, true)]
        }
        Some(Branch::Authenticated { kind: 1, .. }) => {
            vec![call_line(env, format!("authenticated({:#010x})", block.tail.2), label, false)]
        }
        _ => Vec::new(),
    }
}

fn step(block: &Block, env_in: &Env, label: &str) -> Env {
    let mut env = env_in.clone();
    replay(&mut env, block, label);
    apply_tail(&mut env, block, label);
    env
}

fn replace_token(text: &str, token: &str, replacement: &str) -> String {
    let bytes = text.as_bytes();
    let needle = token.as_bytes();
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let matched = index + needle.len() <= bytes.len()
            && &bytes[index..index + needle.len()] == needle
            && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric())
            && (index + needle.len() == bytes.len() || !bytes[index + needle.len()].is_ascii_digit());
        if matched {
            if replacement.contains(' ') || replacement.contains('+') || replacement.contains('-') {
                out.push('(');
                out.push_str(replacement);
                out.push(')');
            } else {
                out.push_str(replacement);
            }
            index += needle.len();
        } else {
            out.push(bytes[index] as char);
            index += 1;
        }
    }
    out
}

fn operand_text(env: &Env, emitted: &[bool; 32], index: u8, wide: bool, label: &str) -> String {
    if emitted[index as usize] {
        cell_name(index, wide, false)
    } else if wide {
        render(&env.reg[index as usize], label)
    } else {
        render(&narrow(env.reg[index as usize].clone()), label)
    }
}

fn rewrite_registers(text: &str, env: &Env, emitted: &[bool; 32], label: &str) -> String {
    let mut rewritten = text.to_string();
    for index in (0..31).rev() {
        for (prefix, wide) in [("X", true), ("W", false)] {
            let token = format!("{prefix}{index}");
            let replacement = operand_text(env, emitted, index as u8, wide, label);
            rewritten = replace_token(&rewritten, &token, &replacement);
        }
    }
    rewritten
}

fn equality_immediate(predicate: &str) -> Option<(u64, bool)> {
    let mut parts = predicate.split_whitespace();
    let _lhs = parts.next()?;
    let op = parts.next()?;
    let raw = parts.next()?;
    if parts.next().is_some() || raw.contains('(') { return None; }
    let imm = if let Some(hex) = raw.strip_prefix("0x") { u64::from_str_radix(hex, 16).ok()? }
    else { raw.parse().ok()? };
    match op { "==" => Some((imm, true)), "!=" => Some((imm, false)), _ => None }
}

fn refine(mut env: Env, block: &Block, holds: bool) -> Option<Env> {
    let register = block.predicate_register?;
    let End::If { predicate, .. } = &block.end else { return Some(env) };
    let (imm, equal_when_true) = equality_immediate(predicate)?;
    let is_equal = if holds { equal_when_true } else { !equal_when_true };
    if is_equal {
        match env.reg[register as usize] {
            Expr::Imm(existing) if existing != imm => return None,
            _ => env.reg[register as usize] = Expr::Imm(imm),
        }
    }
    Some(env)
}

fn return_text(env: &Env, register: u8, label: &str) -> String {
    if register == 30 && matches!(env.reg[30], Expr::Lr) {
        format!("return {};", render(&env.reg[0], label))
    } else {
        format!("return_to({});", render(&read(env, register, true, false), label))
    }
}

fn render_block(block: &Block, env_in: &Env, label: &str) -> (Vec<String>, [bool; 32]) {
    let mut env = env_in.clone();
    let mut emitted = [false; 32];
    let produced = replay(&mut env, block, label);
    let mut lines = keep_lines(&produced);
    for line in &lines {
        if let Some(name) = line.split(" = ").next() {
            let index = name.strip_prefix('x').or_else(|| name.strip_prefix('w'))
                .and_then(|rest| rest.parse::<usize>().ok());
            if let Some(index) = index {
                if index < 32 { emitted[index] = true; }
            }
        }
    }
    if end_uses_nzcv(block) {
        if let Some(flags) = env.flags.clone() { lines.push(flags); }
    }
    lines.extend(apply_tail(&mut env, block, label));
    (lines, emitted)
}

fn end_uses_nzcv(block: &Block) -> bool {
    matches!(&block.end, End::If { predicate, .. } if predicate.contains("NZCV"))
}

fn recompute(edge_env: &[Vec<(Target, Env)>], members: &BTreeSet<Node>, entry: Node, node: Node) -> Option<Env> {
    let mut acc = (node == entry).then(entry_env);
    for &from in members {
        for (target, env) in &edge_env[from] {
            if *target == Target::Block(node) {
                acc = Some(match acc { Some(current) => join(&current, env), None => env.clone() });
            }
        }
    }
    acc
}

pub(super) fn expressions(graph: &mut Graph, entry: Node, members: &BTreeSet<Node>, label: &str) {
    if graph.blocks.is_empty() || !members.contains(&entry) { return; }
    let mut inbound = vec![None; graph.blocks.len()];
    inbound[entry] = Some(entry_env());
    let mut edge_env = vec![Vec::new(); graph.blocks.len()];
    let mut queued = VecDeque::from([entry]);
    let mut visits = vec![0u8; graph.blocks.len()];
    visits[entry] = 1;
    let mut steps = 0usize;
    let limit = members.len().saturating_mul(24).max(24);
    while let Some(node) = queued.pop_front() {
        steps += 1;
        if steps > limit { break; }
        let Some(env_in) = inbound[node].clone() else { continue };
        let env_out = step(&graph.blocks[node], &env_in, label);
        let flow = match &graph.blocks[node].end {
            End::Next(target) => (Some(*target), None, Vec::new()),
            End::If { yes, no, .. } => (None, Some((*yes, *no)), Vec::new()),
            End::Switch { cases, .. } => (None, None, cases.iter().map(|(_, target)| *target).collect()),
            End::Stop { .. } => (None, None, Vec::new()),
        };
        let mut edges = Vec::new();
        if let Some(target) = flow.0 { edges.push((target, env_out.clone())); }
        if let Some((yes, no)) = flow.1 {
            if let Some(taken) = refine(env_out.clone(), &graph.blocks[node], true) {
                edges.push((yes, taken));
            }
            if let Some(missed) = refine(env_out.clone(), &graph.blocks[node], false) {
                edges.push((no, missed));
            }
        }
        for target in flow.2 { edges.push((target, env_out.clone())); }
        let previous: Vec<Target> = edge_env[node].iter().map(|(target, _)| *target).collect();
        edge_env[node] = edges;
        let mut dirty = BTreeSet::new();
        for target in previous.into_iter().chain(edge_env[node].iter().map(|(target, _)| *target)) {
            if let Target::Block(succ) = target {
                if members.contains(&succ) { dirty.insert(succ); }
            }
        }
        for succ in dirty {
            if visits[succ] > 16 { continue; }
            let joined = recompute(&edge_env, members, entry, succ);
            let changed = match (&inbound[succ], &joined) {
                (Some(current), Some(next)) => !same_env(current, next),
                (None, None) => false,
                _ => true,
            };
            if !changed { continue; }
            visits[succ] = visits[succ].saturating_add(1);
            inbound[succ] = joined;
            if inbound[succ].is_some() { queued.push_back(succ); }
        }
    }
    let exhaustive: BTreeSet<Node> = graph.guarded_switches.values().copied()
        .filter(|&node| matches!(graph.blocks.get(node).map(|block| &block.end), Some(End::Switch { default, .. }) if default.is_empty()))
        .collect();
    for &node in members {
        let env_in = inbound[node].clone().unwrap_or_else(entry_env);
        let (mut lines, emitted) = render_block(&graph.blocks[node], &env_in, label);
        let mut env_tail = env_in.clone();
        replay(&mut env_tail, &graph.blocks[node], label);
        if exhaustive.contains(&node) { lines.clear(); }
        let block = &mut graph.blocks[node];
        match &mut block.end {
            End::If { predicate, .. } => *predicate = rewrite_registers(predicate, &env_tail, &emitted, label),
            End::Switch { selector, .. } => *selector = rewrite_registers(selector, &env_tail, &emitted, label),
            End::Stop { text, .. } => {
                if let Some(Branch::Register { kind: 2, register }) = block.tail.3 {
                    *text = return_text(&env_tail, register, label);
                } else if let Some(Branch::Authenticated { kind: 2, .. }) = block.tail.3 {
                    if matches!(env_tail.reg[30], Expr::Lr) { *text = return_text(&env_tail, 30, label); }
                } else {
                    *text = rewrite_registers(text, &env_tail, &emitted, label);
                }
            }
            End::Next(_) => {}
        }
        block.lines = lines;
    }
}
