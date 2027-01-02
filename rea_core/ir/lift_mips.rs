//! MIPS32/MIPS64 lifting into typed IR and certify claims.
//! Delay slots: this module lifts the instruction itself; CFG owns issue order.

use super::lift_x86::LiftInsn;
use super::ssa::LiftBuilder;
use super::types::{
    AtomicOp, BarrierKind, IrOp, IrPred, IrType, MemShape, RoundMode, SystemOp, ValueId,
};

const PTR: IrType = IrType::U64;

fn gpr_ty(builder: &LiftBuilder<'_>) -> IrType {
    if builder.func.gpr_bits <= 32 {
        IrType::I32
    } else {
        IrType::I64
    }
}

fn split_operands(text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (index, ch) in text.char_indices() {
        match ch {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth -= 1,
            ',' if depth == 0 => {
                rows.push(text[start..index].trim().to_owned());
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        rows.push(text[start..].trim().to_owned());
    }
    rows
}

fn operands_of(insn: &LiftInsn) -> Vec<String> {
    if insn.operands.is_empty() {
        insn.text
            .split_once(' ')
            .map(|(_, tail)| split_operands(tail))
            .unwrap_or_default()
    } else {
        insn.operands.clone()
    }
}

fn is_zero(name: &str) -> bool {
    matches!(name, "$zero" | "$0" | "zero" | "r0")
}

fn is_freg(name: &str) -> bool {
    let n = name.trim();
    n.starts_with("$f")
        || (n.starts_with('f') && n.as_bytes().get(1).is_some_and(|b| b.is_ascii_digit()))
}

fn looks_imm(text: &str) -> bool {
    let t = text.trim().trim_start_matches('#');
    let t = t.strip_prefix('+').unwrap_or(t);
    let t = t.strip_prefix('-').unwrap_or(t);
    if t.is_empty() || t.contains('(') || t.contains(')') {
        return false;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    t.bytes().all(|b| b.is_ascii_digit())
}

fn parse_imm(text: &str) -> i64 {
    let t = text.trim().trim_start_matches('#');
    let (neg, body) = if let Some(rest) = t.strip_prefix('-') {
        (true, rest)
    } else {
        (false, t.trim_start_matches('+'))
    };
    let v = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0) as i64
    } else {
        body.parse::<i64>().unwrap_or(0)
    };
    if neg {
        v.wrapping_neg()
    } else {
        v
    }
}

fn parse_mem(text: &str) -> Option<(i64, String)> {
    let text = text.trim();
    if text.starts_with('(') && text.ends_with(')') {
        return Some((0, text[1..text.len() - 1].trim().to_string()));
    }
    let (off, rest) = text.split_once('(')?;
    let base = rest.strip_suffix(')')?.trim();
    if base.is_empty() {
        return None;
    }
    Some((parse_imm(off.trim()), base.to_string()))
}

fn read_g(builder: &mut LiftBuilder<'_>, name: &str, ty: IrType) -> ValueId {
    if name.is_empty() || is_zero(name) {
        builder.const_u(0, ty)
    } else {
        builder.read(name, ty)
    }
}

fn write_g(builder: &mut LiftBuilder<'_>, name: &str, ty: IrType, value: ValueId) {
    if name.is_empty() || is_zero(name) {
        return;
    }
    builder.write(name, ty, value);
}

fn addr_of(builder: &mut LiftBuilder<'_>, base: &str, off: i64) -> ValueId {
    let base_l = base.to_ascii_lowercase();
    if matches!(
        base_l.as_str(),
        "$sp" | "$fp" | "$s8" | "sp" | "fp" | "$29" | "$30"
    ) {
        let expr = if off < 0 {
            format!("[{base} - 0x{:x}]", (-off) as u64)
        } else if off > 0 {
            format!("[{base} + 0x{off:x}]")
        } else {
            format!("[{base}]")
        };
        return builder.emit(
            IrType::Ptr,
            IrOp::AddressOf {
                expr,
                ty: IrType::Ptr,
            },
        );
    }
    let b = read_g(builder, base, PTR);
    if off == 0 {
        return b;
    }
    let o = builder.const_u(off as u64, gpr_ty(builder));
    builder.emit(IrType::Ptr, IrOp::Add { lhs: b, rhs: o })
}

fn fp_ty(m: &str) -> IrType {
    if m.ends_with(".d") || m.contains(".d") || m == "ldc1" || m == "sdc1" || m == "dmfc1" || m == "dmtc1"
    {
        IrType::F64
    } else {
        IrType::F32
    }
}

fn assignment(dst: &str, src: &str) -> String {
    format!("{dst} = {src};")
}

fn bin_claim(ops: &[String], op: &str) -> String {
    let d = ops.first().map(String::as_str).unwrap_or("$v0");
    if ops.len() >= 3 {
        assignment(d, &format!("{} {op} {}", ops[1], ops[2]))
    } else {
        let r = ops.get(1).map(String::as_str).unwrap_or("0");
        assignment(d, &format!("{d} {op} {r}"))
    }
}

fn branch_cmp_text(m: &str, ops: &[String]) -> String {
    let a = ops.first().map(String::as_str).unwrap_or("$v0");
    let b = ops.get(1).map(String::as_str).unwrap_or("$zero");
    match m {
        "beq" | "beql" => format!("{a} == {b}"),
        "bne" | "bnel" => format!("{a} != {b}"),
        "blez" | "blezl" => format!("{a} <= 0"),
        "bgtz" | "bgtzl" => format!("{a} > 0"),
        "bltz" | "bltzl" | "bltzal" | "bltzall" => format!("{a} < 0"),
        "bgez" | "bgezl" | "bgezal" | "bgezall" => format!("{a} >= 0"),
        "beqz" => format!("{a} == 0"),
        "bnez" => format!("{a} != 0"),
        "bc1t" | "bc1tl" => "fcc0".into(),
        "bc1f" | "bc1fl" => "!fcc0".into(),
        _ => "condition_flags".into(),
    }
}

fn goto_claim(insn: &LiftInsn, ops: &[String], cond: Option<&str>) -> String {
    match (cond, insn.branch_target) {
        (Some(cond), Some(t)) => format!("if ({cond}) {{ goto label_{t:x}; }}"),
        (Some(cond), None) => {
            let a = ops.first().map(String::as_str).unwrap_or("$ra");
            format!("if ({cond}) {{ goto_indirect({a}); }}")
        }
        (None, Some(t)) => format!("goto label_{t:x};"),
        (None, None) => {
            let a = ops.first().map(String::as_str).unwrap_or("$ra");
            format!("goto_indirect({a});")
        }
    }
}

fn call_claim(insn: &LiftInsn, ops: &[String]) -> String {
    match insn.call_target {
        Some(t) => format!("call sub_{t:x}();"),
        None => {
            let a = ops.last().map(String::as_str).unwrap_or("$ra");
            format!("call_indirect({a});")
        }
    }
}

fn load_width(m: &str) -> (u32, bool, &'static str) {
    match m {
        "ld" | "lld" | "ldl" | "ldr" => (64, true, ""),
        "lwu" => (32, false, "32"),
        "lw" | "ll" | "lwl" | "lwr" => (32, true, "32"),
        "lhu" => (16, false, "16"),
        "lh" => (16, true, "16"),
        "lbu" => (8, false, "8"),
        "lb" => (8, true, "8"),
        "ldc1" => (64, true, ""),
        "lwc1" => (32, true, "32"),
        _ => (32, true, "32"),
    }
}

fn store_width(m: &str) -> (u32, &'static str) {
    match m {
        "sd" | "scd" | "sdl" | "sdr" | "sdc1" => (64, ""),
        "sw" | "sc" | "swl" | "swr" | "swc1" => (32, "32"),
        "sh" => (16, "16"),
        "sb" => (8, "8"),
        _ => (32, "32"),
    }
}

fn is_load(m: &str) -> bool {
    matches!(
        m,
        "lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld" | "lwl" | "lwr" | "ldl" | "ldr" | "ll"
            | "lld" | "lwc1" | "ldc1"
    )
}

fn is_store(m: &str) -> bool {
    matches!(
        m,
        "sb" | "sh" | "sw" | "sd" | "swl" | "swr" | "sdl" | "sdr" | "sc" | "scd" | "swc1" | "sdc1"
    )
}

fn is_cond_branch(m: &str) -> bool {
    matches!(
        m,
        "beq" | "bne" | "blez" | "bgtz" | "bltz" | "bgez" | "beql" | "bnel" | "blezl" | "bgtzl"
            | "bltzl" | "bgezl" | "bltzal" | "bgezal" | "bltzall" | "bgezall" | "beqz" | "bnez"
            | "bc1t" | "bc1f" | "bc1tl" | "bc1fl"
    )
}

fn fallback_claim(m: &str, ops: &[String]) -> Vec<String> {
    if ops.is_empty() {
        return vec![format!("{m}();")];
    }
    if is_store(m) {
        let src = ops.first().map(String::as_str).unwrap_or("$v0");
        let mem_raw = ops.get(1).map(String::as_str).unwrap_or("0($sp)");
        let mem = if let Some((off, base)) = parse_mem(mem_raw) {
            if off < 0 {
                format!("[{base}-0x{:x}]", (-off) as u64)
            } else if off > 0 {
                format!("[{base}+0x{off:x}]")
            } else {
                format!("[{base}]")
            }
        } else {
            mem_raw.to_string()
        };
        return vec![format!("store({mem}, {src});")];
    }
    if ops[0].contains('(') {
        vec![format!("{m}({});", ops.join(", "))]
    } else {
        vec![assignment(
            &ops[0],
            &format!("{m}({})", ops.iter().skip(1).cloned().collect::<Vec<_>>().join(", ")),
        )]
    }
}

/// Certify-compatible claim statements. Never `effect_unknown`.
pub fn lift_claims(insn: &LiftInsn) -> Vec<String> {
    let m = insn.mnemonic.to_ascii_lowercase();
    let ops = operands_of(insn);

    if insn.is_return || (m == "jr" && ops.first().map(String::as_str) == Some("$ra")) {
        return vec!["return $v0;".into()];
    }
    if insn.is_call || (matches!(m.as_str(), "jal" | "jalr" | "bal") && insn.is_call) {
        return vec![call_claim(insn, &ops)];
    }
    if insn.is_branch || is_cond_branch(&m) || m == "j" || m == "jr" {
        if insn.branch_conditional || is_cond_branch(&m) {
            let cond = branch_cmp_text(&m, &ops);
            return vec![goto_claim(insn, &ops, Some(&cond))];
        }
        return vec![goto_claim(insn, &ops, None)];
    }
    if insn.is_terminal {
        return vec![format!("trap(\"{m}\");")];
    }

    match m.as_str() {
        "nop" => vec![";".into()],
        "move" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let s = ops.get(1).map(String::as_str).unwrap_or("$zero");
            vec![assignment(d, s)]
        }
        "li" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let i = ops.get(1).map(String::as_str).unwrap_or("0");
            vec![assignment(d, i)]
        }
        "lui" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let i = ops.get(1).map(String::as_str).unwrap_or("0");
            vec![assignment(d, &format!("{i} << 16"))]
        }
        "add" | "addu" | "addi" | "addiu" | "dadd" | "daddu" | "daddi" | "daddiu" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let l = ops.get(1).map(String::as_str).unwrap_or("$zero");
            let r = ops.get(2).map(String::as_str).unwrap_or("0");
            if matches!(m.as_str(), "addi" | "addiu" | "daddi" | "daddiu") && is_zero(l) {
                vec![assignment(d, r)]
            } else {
                vec![bin_claim(&ops, "+")]
            }
        }
        "sub" | "subu" | "dsub" | "dsubu" => vec![bin_claim(&ops, "-")],
        "and" | "andi" => vec![bin_claim(&ops, "&")],
        "or" | "ori" => vec![bin_claim(&ops, "|")],
        "xor" | "xori" => vec![bin_claim(&ops, "^")],
        "nor" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let l = ops.get(1).map(String::as_str).unwrap_or(d);
            let r = ops.get(2).map(String::as_str).unwrap_or("$zero");
            vec![assignment(d, &format!("~({l} | {r})"))]
        }
        "sll" | "sllv" | "dsll" | "dsllv" | "dsll32" => {
            // `sll rd, rs, 0` is the MIPS64 sign-extend-from-32 idiom.
            if matches!(m.as_str(), "sll")
                && ops.get(2).map(String::as_str) == Some("0")
            {
                let d = ops.first().map(String::as_str).unwrap_or("$v0");
                let s = ops.get(1).map(String::as_str).unwrap_or(d);
                vec![assignment(d, &format!("sign_extend_32({s})"))]
            } else {
                vec![bin_claim(&ops, "<<")]
            }
        }
        "dext" if ops.get(2).map(String::as_str) == Some("0")
            && ops.get(3).map(String::as_str) == Some("32") =>
        {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let s = ops.get(1).map(String::as_str).unwrap_or(d);
            vec![assignment(d, &format!("zero_extend_32({s})"))]
        }
        "srl" | "srlv" | "dsrl" | "dsrlv" | "dsrl32" => vec![bin_claim(&ops, ">>")],
        "sra" | "srav" | "dsra" | "dsrav" | "dsra32" => vec![bin_claim(&ops, ">>>")],
        "rotr" | "rotrv" | "drotr" | "drotrv" | "drotr32" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let v = ops.get(1).map(String::as_str).unwrap_or(d);
            let a = ops.get(2).map(String::as_str).unwrap_or("0");
            vec![assignment(d, &format!("ror({v}, {a})"))]
        }
        "movz" | "movn" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let s = ops.get(1).map(String::as_str).unwrap_or(d);
            let c = ops.get(2).map(String::as_str).unwrap_or("$zero");
            let cond = if m == "movz" {
                format!("{c} == 0")
            } else {
                format!("{c} != 0")
            };
            vec![assignment(d, &format!("{cond} ? {s} : {d}"))]
        }
        "mul" | "mult" | "multu" | "dmult" | "dmultu" => vec![bin_claim(&ops, "*")],
        "div" | "divu" | "ddiv" | "ddivu" => vec![bin_claim(&ops, "/")],
        "slt" | "sltu" | "slti" | "sltiu" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let l = ops.get(1).map(String::as_str).unwrap_or("$zero");
            let r = ops.get(2).map(String::as_str).unwrap_or("0");
            let cmp = if m.contains('u') { "<u" } else { "<" };
            vec![assignment(d, &format!("{l} {cmp} {r}"))]
        }
        "mflo" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            vec![assignment(d, "lo")]
        }
        "mfhi" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            vec![assignment(d, "hi")]
        }
        "mtlo" => {
            let s = ops.first().map(String::as_str).unwrap_or("$v0");
            vec![assignment("lo", s)]
        }
        "mthi" => {
            let s = ops.first().map(String::as_str).unwrap_or("$v0");
            vec![assignment("hi", s)]
        }
        "seb" | "seh" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let s = ops.get(1).map(String::as_str).unwrap_or(d);
            vec![assignment(d, &format!("sign_extend({s})"))]
        }
        "ext" | "dext" | "dextm" | "dextu" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            vec![assignment(
                d,
                &format!(
                    "extract_bits({}, {}, {})",
                    ops.get(1).map(String::as_str).unwrap_or("$zero"),
                    ops.get(2).map(String::as_str).unwrap_or("0"),
                    ops.get(3).map(String::as_str).unwrap_or("1")
                ),
            )]
        }
        "ins" | "dins" | "dinsm" | "dinsu" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            vec![assignment(
                d,
                &format!(
                    "insert_bits({d}, {}, {}, {})",
                    ops.get(1).map(String::as_str).unwrap_or("$zero"),
                    ops.get(2).map(String::as_str).unwrap_or("0"),
                    ops.get(3).map(String::as_str).unwrap_or("1")
                ),
            )]
        }
        "syscall" | "break" => vec![format!("trap(\"{m}\");")],
        "sync" => vec!["sync();".into()],
        "cache" => vec![format!("cache({});", ops.join(", "))],
        _ if is_load(&m) => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let mem = ops.get(1).map(String::as_str).unwrap_or("0($sp)");
            let (_, _, w) = load_width(&m);
            vec![assignment(d, &format!("load{w}({mem})"))]
        }
        _ if is_store(&m) => {
            let src = ops.first().map(String::as_str).unwrap_or("$v0");
            let mem = ops.get(1).map(String::as_str).unwrap_or("0($sp)");
            let (_, w) = store_width(&m);
            vec![format!("store{w}({mem}, {src});")]
        }
        s if s.starts_with("add.")
            || s.starts_with("sub.")
            || s.starts_with("mul.")
            || s.starts_with("div.") =>
        {
            let d = ops.first().map(String::as_str).unwrap_or("$f0");
            let x = ops.get(1).map(String::as_str).unwrap_or("$f0");
            let y = ops.get(2).map(String::as_str).unwrap_or("$f2");
            let name = if s.starts_with("add") {
                "fadd"
            } else if s.starts_with("sub") {
                "fsub"
            } else if s.starts_with("mul") {
                "fmul"
            } else {
                "fdiv"
            };
            vec![assignment(d, &format!("{name}({x}, {y})"))]
        }
        s if s.starts_with("sqrt.")
            || s.starts_with("abs.")
            || s.starts_with("neg.")
            || s.starts_with("mov.") =>
        {
            let d = ops.first().map(String::as_str).unwrap_or("$f0");
            let x = ops.get(1).map(String::as_str).unwrap_or("$f0");
            vec![assignment(d, &format!("{s}({x})"))]
        }
        s if s.starts_with("cvt.") => {
            let d = ops.first().map(String::as_str).unwrap_or("$f0");
            let x = ops.get(1).map(String::as_str).unwrap_or("$f0");
            vec![assignment(d, &format!("{s}({x})"))]
        }
        s if s.starts_with("c.") => {
            let x = ops.first().map(String::as_str).unwrap_or("$f0");
            let y = ops.get(1).map(String::as_str).unwrap_or("$f2");
            vec![assignment("fcc0", &format!("{x} ? {y}"))]
        }
        s if s.starts_with("movz.") || s.starts_with("movn.") => {
            let d = ops.first().map(String::as_str).unwrap_or("$f0");
            let x = ops.get(1).map(String::as_str).unwrap_or("$f0");
            let c = ops.get(2).map(String::as_str).unwrap_or("$zero");
            let cond = if s.starts_with("movz") {
                format!("{c} == 0")
            } else {
                format!("{c} != 0")
            };
            vec![assignment(d, &format!("{cond} ? {x} : {d}"))]
        }
        s if s.starts_with("movf.") || s.starts_with("movt.") => {
            let d = ops.first().map(String::as_str).unwrap_or("$f0");
            let x = ops.get(1).map(String::as_str).unwrap_or("$f0");
            vec![assignment(d, &format!("{s}({x})"))]
        }
        "mfc1" | "dmfc1" | "mfc0" => {
            let d = ops.first().map(String::as_str).unwrap_or("$v0");
            let s = ops.get(1).map(String::as_str).unwrap_or("$f0");
            vec![assignment(d, &format!("mrs({s})"))]
        }
        "mtc1" | "dmtc1" | "mtc0" => {
            let s = ops.first().map(String::as_str).unwrap_or("$v0");
            let d = ops.get(1).map(String::as_str).unwrap_or("$f0");
            vec![format!("msr({d}, {s});")]
        }
        _ => fallback_claim(&m, &ops),
    }
}

/// Lift one MIPS instruction into SSA. Never emits `IrOp::Opaque`.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) {
    let m = insn.mnemonic.to_ascii_lowercase();
    let ops = operands_of(insn);
    let a = ops.first().map(String::as_str).unwrap_or("");
    let b = ops.get(1).map(String::as_str).unwrap_or("");
    let c = ops.get(2).map(String::as_str).unwrap_or("");
    let e = ops.get(3).map(String::as_str).unwrap_or("");

    if insn.is_return || (m == "jr" && a == "$ra") {
        // Delay-slot instruction executes before the transfer and may write $v0/$f0.
        // Defer ABI return binding until after the delay slot is lifted (mod.rs).
        if insn.has_delay_slot {
            return;
        }
        // Always read the ABI return register at the return site ($f0 / $v0).
        let (v, ty) = if builder.env.contains_key("$f0") || builder.func.vars.contains_key("$f0")
        {
            (builder.read("$f0", IrType::F64), IrType::F64)
        } else {
            (read_g(builder, "$v0", gpr_ty(builder)), gpr_ty(builder))
        };
        builder.return_value = Some(v);
        builder.func.return_value = Some(v);
        builder.func.return_ty = ty;
        return;
    }

    if insn.is_call || (matches!(m.as_str(), "jal" | "jalr" | "bal") && insn.is_call) {
        let link = builder.const_u(insn.address.wrapping_add(8), PTR);
        let rd = if m == "jalr" && !a.is_empty() && a != "$ra" && !looks_imm(a) && ops.len() >= 2 {
            a
        } else {
            "$ra"
        };
        write_g(builder, rd, PTR, link);
        builder.emit(
            IrType::Unknown,
            IrOp::Call {
                target: insn.call_target,
                callee: None,
                args: Vec::new(),
            },
        );
        return;
    }

    if insn.is_branch || is_cond_branch(&m) {
        emit_branch(builder, &m, a, b);
        return;
    }

    match m.as_str() {
        "nop" => {}
        "move" => {
            let src = read_g(builder, b, gpr_ty(builder));
            write_g(builder, a, gpr_ty(builder), src);
        }
        "li" => {
            let k = builder.const_u(parse_imm(b) as u64, gpr_ty(builder));
            write_g(builder, a, gpr_ty(builder), k);
        }
        "lui" => {
            let imm = (parse_imm(b) as u64) << 16;
            let k = builder.const_u(imm, gpr_ty(builder));
            write_g(builder, a, gpr_ty(builder), k);
        }
        "add" | "addu" | "addi" | "addiu" => {
            // `addiu/addi rd, $zero, imm` is the synthetic `li` form; emit a
            // GPR constant directly so MIPS64 does not print trunc/sext of 0+K.
            let imm_form = matches!(m.as_str(), "addi" | "addiu");
            if imm_form && is_zero(b) {
                let imm = parse_imm(c) as i64;
                let raw = if builder.func.gpr_bits > 32 {
                    imm as u64
                } else {
                    imm as i32 as u32 as u64
                };
                let k = builder.const_u(raw, gpr_ty(builder));
                write_g(builder, a, gpr_ty(builder), k);
            } else {
                alu(builder, a, b, c, imm_form, Alu::Add, true);
            }
        }
        "dadd" | "daddu" | "daddi" | "daddiu" => {
            alu(builder, a, b, c, m.contains('i'), Alu::Add, false);
        }
        "sub" | "subu" => alu(builder, a, b, c, false, Alu::Sub, true),
        "dsub" | "dsubu" => alu(builder, a, b, c, false, Alu::Sub, false),
        "and" | "andi" => alu(builder, a, b, c, m.ends_with('i'), Alu::And, false),
        "or" | "ori" => alu(builder, a, b, c, m.ends_with('i'), Alu::Or, false),
        "xor" | "xori" => alu(builder, a, b, c, m.ends_with('i'), Alu::Xor, false),
        "nor" => {
            let lhs = read_g(builder, b, gpr_ty(builder));
            let rhs = read_g(builder, c, gpr_ty(builder));
            let o = builder.emit(gpr_ty(builder), IrOp::Or { lhs, rhs });
            let v = builder.emit(gpr_ty(builder), IrOp::Not { value: o });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "sll" | "srl" | "sra" | "rotr" => shift(builder, &m, a, b, c, true, false, false),
        "sllv" | "srlv" | "srav" | "rotrv" => shift(builder, &m, a, b, c, true, true, false),
        "dsll" | "dsrl" | "dsra" | "drotr" => shift(builder, &m, a, b, c, false, false, false),
        "dsllv" | "dsrlv" | "dsrav" | "drotrv" => shift(builder, &m, a, b, c, false, true, false),
        "dsll32" | "dsrl32" | "dsra32" | "drotr32" => shift(builder, &m, a, b, c, false, false, true),
        "slt" | "sltu" | "slti" | "sltiu" => emit_slt(builder, &m, a, b, c),
        "mul" => alu(builder, a, b, c, false, Alu::Mul, true),
        "mult" | "multu" | "dmult" | "dmultu" => emit_mult(builder, &m, a, b),
        "div" | "divu" | "ddiv" | "ddivu" => emit_div(builder, &m, a, b),
        "madd" | "maddu" | "msub" | "msubu" => emit_madd(builder, &m, a, b),
        "mflo" => {
            let v = builder.read("lo", gpr_ty(builder));
            write_g(builder, a, gpr_ty(builder), v);
        }
        "mfhi" => {
            let v = builder.read("hi", gpr_ty(builder));
            write_g(builder, a, gpr_ty(builder), v);
        }
        "mtlo" => {
            let v = read_g(builder, a, gpr_ty(builder));
            builder.write("lo", gpr_ty(builder), v);
        }
        "mthi" => {
            let v = read_g(builder, a, gpr_ty(builder));
            builder.write("hi", gpr_ty(builder), v);
        }
        "movz" | "movn" => emit_movcc(builder, &m, a, b, c),
        "seb" | "seh" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let narrow = if m == "seb" { IrType::I8 } else { IrType::I16 };
            let t = builder.emit(narrow, IrOp::Trunc { value: src, to: narrow });
            let v = builder.emit(gpr_ty(builder), IrOp::Sext { value: t, to: gpr_ty(builder) });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "wsbh" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let v = builder.emit(gpr_ty(builder), IrOp::Rev { value: src, size: 16 });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "dsbh" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let v = builder.emit(gpr_ty(builder), IrOp::Rev { value: src, size: 16 });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "dshd" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let v = builder.emit(gpr_ty(builder), IrOp::Rev { value: src, size: 32 });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "clz" | "dclz" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let v = builder.emit(gpr_ty(builder), IrOp::Clz { value: src });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "clo" | "dclo" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let n = builder.emit(gpr_ty(builder), IrOp::Not { value: src });
            let v = builder.emit(gpr_ty(builder), IrOp::Clz { value: n });
            write_g(builder, a, gpr_ty(builder), v);
        }
        "ext" | "dext" | "dextm" | "dextu" => {
            let src = read_g(builder, b, gpr_ty(builder));
            let lsb = parse_imm(c) as u32;
            let width = parse_imm(e) as u32;
            // `dext rd, rs, 0, 32` is the zero-extend-from-32 idiom.
            if m == "dext" && lsb == 0 && width == 32 && builder.func.gpr_bits > 32 {
                let t = builder.emit(
                    IrType::U32,
                    IrOp::Trunc {
                        value: src,
                        to: IrType::U32,
                    },
                );
                let v = builder.emit(gpr_ty(builder), IrOp::Zext { value: t, to: gpr_ty(builder) });
                write_g(builder, a, gpr_ty(builder), v);
            } else {
                let v = builder.emit(gpr_ty(builder), IrOp::ExtractBits { value: src, lsb, width });
                write_g(builder, a, gpr_ty(builder), v);
            }
        }
        "ins" | "dins" | "dinsm" | "dinsu" => {
            let dest = read_g(builder, a, gpr_ty(builder));
            let src = read_g(builder, b, gpr_ty(builder));
            let lsb = parse_imm(c) as u32;
            let width = parse_imm(e) as u32;
            let v = builder.emit(
                gpr_ty(builder),
                IrOp::InsertBits {
                    dest,
                    value: src,
                    lsb,
                    width,
                },
            );
            write_g(builder, a, gpr_ty(builder), v);
        }
        "lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld" | "lwl" | "lwr" | "ldl" | "ldr" => {
            emit_load(builder, &m, a, b, false);
        }
        "ll" | "lld" => emit_llsc(builder, &m, a, b, true),
        "sb" | "sh" | "sw" | "sd" | "swl" | "swr" | "sdl" | "sdr" => emit_store(builder, &m, a, b, false),
        "sc" | "scd" => emit_llsc(builder, &m, a, b, false),
        "lwc1" | "ldc1" => emit_load(builder, &m, a, b, true),
        "swc1" | "sdc1" => emit_store(builder, &m, a, b, true),
        "j" | "jr" => {}
        "jal" | "jalr" | "bal" => {
            let link = builder.const_u(insn.address.wrapping_add(8), PTR);
            write_g(builder, "$ra", PTR, link);
            builder.emit(
                IrType::Unknown,
                IrOp::Call {
                    target: insn.call_target,
                    callee: None,
                    args: Vec::new(),
                },
            );
        }
        "syscall" => {
            let arg = if looks_imm(a) {
                vec![builder.const_u(parse_imm(a) as u64, gpr_ty(builder))]
            } else {
                Vec::new()
            };
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Svc,
                    args: arg,
                },
            );
        }
        "break" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Brk,
                    args: Vec::new(),
                },
            );
        }
        "sync" => {
            builder.emit(IrType::Void, IrOp::Barrier { kind: BarrierKind::Dmb });
        }
        "cache" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Dc { op: a.to_string() },
                    args: Vec::new(),
                },
            );
        }
        "mfc0" | "mtc0" | "mfc1" | "mtc1" | "dmfc1" | "dmtc1" => emit_cop_move(builder, &m, a, b),
        s if s.starts_with("add.")
            || s.starts_with("sub.")
            || s.starts_with("mul.")
            || s.starts_with("div.")
            || s.starts_with("sqrt.")
            || s.starts_with("abs.")
            || s.starts_with("neg.")
            || s.starts_with("mov.")
            || s.starts_with("movz.")
            || s.starts_with("movn.")
            || s.starts_with("movf.")
            || s.starts_with("movt.")
            || s.starts_with("cvt.")
            || s.starts_with("c.")
            || s.starts_with("madd.")
            || s.starts_with("msub.")
            || s.starts_with("nmadd.")
            || s.starts_with("nmsub.") =>
        {
            emit_fp(builder, s, a, b, c);
        }
        _ => emit_intrinsic(builder, &m, &ops),
    }
}

#[derive(Clone, Copy)]
enum Alu {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
}

fn apply_alu(op: Alu, lhs: ValueId, rhs: ValueId) -> IrOp {
    match op {
        Alu::Add => IrOp::Add { lhs, rhs },
        Alu::Sub => IrOp::Sub { lhs, rhs },
        Alu::Mul => IrOp::Mul { lhs, rhs },
        Alu::And => IrOp::And { lhs, rhs },
        Alu::Or => IrOp::Or { lhs, rhs },
        Alu::Xor => IrOp::Xor { lhs, rhs },
    }
}

fn alu(
    builder: &mut LiftBuilder<'_>,
    dst: &str,
    lhs_n: &str,
    rhs_n: &str,
    rhs_imm: bool,
    op: Alu,
    word: bool,
) {
    let gpr = gpr_ty(builder);
    // On MIPS32 the native width is already 32-bit: keep arithmetic in I32 form
    // without trunc/sign_extend wrappers in the printed pseudo-code.
    if word && builder.func.gpr_bits > 32 {
        let lhs64 = read_g(builder, lhs_n, gpr);
        let lhs = builder.emit(
            IrType::I32,
            IrOp::Trunc {
                value: lhs64,
                to: IrType::I32,
            },
        );
        let rhs = if rhs_imm || looks_imm(rhs_n) {
            builder.const_u(parse_imm(rhs_n) as u64, IrType::I32)
        } else {
            let r = read_g(builder, rhs_n, gpr);
            builder.emit(
                IrType::I32,
                IrOp::Trunc {
                    value: r,
                    to: IrType::I32,
                },
            )
        };
        let mid = builder.emit(IrType::I32, apply_alu(op, lhs, rhs));
        let v = builder.emit(gpr, IrOp::Sext { value: mid, to: gpr });
        write_g(builder, dst, gpr, v);
    } else {
        let lhs = read_g(builder, lhs_n, gpr);
        let rhs = if rhs_imm || looks_imm(rhs_n) {
            builder.const_u(parse_imm(rhs_n) as u64, gpr)
        } else {
            read_g(builder, rhs_n, gpr)
        };
        let v = builder.emit(gpr, apply_alu(op, lhs, rhs));
        write_g(builder, dst, gpr, v);
    }
}

fn shift(
    builder: &mut LiftBuilder<'_>,
    m: &str,
    dst: &str,
    val_n: &str,
    amt_n: &str,
    word: bool,
    variable: bool,
    plus32: bool,
) {
    let gpr = gpr_ty(builder);
    let value64 = read_g(builder, val_n, gpr);
    // `sll rd, rs, 0` on MIPS64 is the canonical sign-extend-from-32 idiom.
    if !variable
        && !plus32
        && m.contains("sll")
        && !m.contains("srl")
        && !m.contains("sra")
        && parse_imm(amt_n) == 0
    {
        if builder.func.gpr_bits > 32 {
            let t = builder.emit(
                IrType::I32,
                IrOp::Trunc {
                    value: value64,
                    to: IrType::I32,
                },
            );
            let v = builder.emit(gpr, IrOp::Sext { value: t, to: gpr });
            write_g(builder, dst, gpr, v);
        } else {
            write_g(builder, dst, gpr, value64);
        }
        return;
    }
    let need_trunc = word && builder.func.gpr_bits > 32;
    let (value, ty) = if need_trunc {
        let v = builder.emit(
            IrType::I32,
            IrOp::Trunc {
                value: value64,
                to: IrType::I32,
            },
        );
        (v, IrType::I32)
    } else {
        (value64, gpr)
    };
    let mut amount = if variable {
        read_g(builder, amt_n, ty)
    } else {
        builder.const_u(parse_imm(amt_n) as u64, ty)
    };
    if plus32 {
        let k = builder.const_u(32, ty);
        amount = builder.emit(ty, IrOp::Add { lhs: amount, rhs: k });
    }
    let op = if m.contains("rotr") {
        IrOp::Ror { value, amount }
    } else if m.contains("sll") {
        IrOp::Shl { value, amount }
    } else if m.contains("sra") {
        IrOp::AShr { value, amount }
    } else {
        IrOp::LShr { value, amount }
    };
    let mid = builder.emit(ty, op);
    let v = if need_trunc {
        builder.emit(gpr, IrOp::Sext { value: mid, to: gpr })
    } else {
        mid
    };
    write_g(builder, dst, gpr, v);
}

fn emit_slt(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str, c: &str) {
    let lhs = read_g(builder, b, gpr_ty(builder));
    let rhs = if m.contains('i') {
        builder.const_u(parse_imm(c) as u64, gpr_ty(builder))
    } else {
        read_g(builder, c, gpr_ty(builder))
    };
    let pred = if m.contains('u') { IrPred::Ult } else { IrPred::Lt };
    // MIPS has no condition flags; emit a direct compare into the GPR.
    let bit = builder.emit(IrType::Bool, IrOp::ICmp { pred, lhs, rhs });
    let v = builder.emit(gpr_ty(builder), IrOp::Zext { value: bit, to: gpr_ty(builder) });
    write_g(builder, a, gpr_ty(builder), v);
}

fn concat_hi_lo(builder: &mut LiftBuilder<'_>) -> ValueId {
    let lo = builder.read("lo", gpr_ty(builder));
    let hi = builder.read("hi", gpr_ty(builder));
    let sh = builder.const_u(32, gpr_ty(builder));
    let hi_s = builder.emit(
        gpr_ty(builder),
        IrOp::Shl {
            value: hi,
            amount: sh,
        },
    );
    let t = builder.emit(
        IrType::U32,
        IrOp::Trunc {
            value: lo,
            to: IrType::U32,
        },
    );
    let lo_z = builder.emit(gpr_ty(builder), IrOp::Zext { value: t, to: gpr_ty(builder) });
    builder.emit(gpr_ty(builder), IrOp::Or { lhs: hi_s, rhs: lo_z })
}

fn split_hi_lo(builder: &mut LiftBuilder<'_>, value: ValueId) {
    let sh = builder.const_u(32, gpr_ty(builder));
    let lo_t = builder.emit(
        IrType::I32,
        IrOp::Trunc {
            value,
            to: IrType::I32,
        },
    );
    let lo = builder.emit(gpr_ty(builder), IrOp::Sext { value: lo_t, to: gpr_ty(builder) });
    let hi = builder.emit(
        gpr_ty(builder),
        IrOp::AShr {
            value,
            amount: sh,
        },
    );
    builder.write("lo", gpr_ty(builder), lo);
    builder.write("hi", gpr_ty(builder), hi);
}

fn emit_mult(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str) {
    let lhs = read_g(builder, a, gpr_ty(builder));
    let rhs = read_g(builder, b, gpr_ty(builder));
    let signed = !m.contains('u');
    let wide = IrType::I128;
    let x = if signed {
        builder.emit(wide, IrOp::Sext { value: lhs, to: wide })
    } else {
        builder.emit(wide, IrOp::Zext { value: lhs, to: wide })
    };
    let y = if signed {
        builder.emit(wide, IrOp::Sext { value: rhs, to: wide })
    } else {
        builder.emit(wide, IrOp::Zext { value: rhs, to: wide })
    };
    let p = builder.emit(wide, IrOp::Mul { lhs: x, rhs: y });
    let shift = if m.starts_with('d') { 64 } else { 32 };
    let lo = builder.emit(
        gpr_ty(builder),
        IrOp::ExtractBits {
            value: p,
            lsb: 0,
            width: shift,
        },
    );
    let hi = builder.emit(
        gpr_ty(builder),
        IrOp::ExtractBits {
            value: p,
            lsb: shift,
            width: shift,
        },
    );
    builder.write("lo", gpr_ty(builder), lo);
    builder.write("hi", gpr_ty(builder), hi);
}

fn emit_div(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str) {
    let lhs = read_g(builder, a, gpr_ty(builder));
    let rhs = read_g(builder, b, gpr_ty(builder));
    let unsigned = m.ends_with('u');
    let q = if unsigned {
        builder.emit(gpr_ty(builder), IrOp::UDiv { lhs, rhs })
    } else {
        builder.emit(gpr_ty(builder), IrOp::SDiv { lhs, rhs })
    };
    let r = if unsigned {
        builder.emit(gpr_ty(builder), IrOp::URem { lhs, rhs })
    } else {
        builder.emit(gpr_ty(builder), IrOp::SRem { lhs, rhs })
    };
    builder.write("lo", gpr_ty(builder), q);
    builder.write("hi", gpr_ty(builder), r);
}

fn emit_madd(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str) {
    let lhs = read_g(builder, a, gpr_ty(builder));
    let rhs = read_g(builder, b, gpr_ty(builder));
    let prod = builder.emit(gpr_ty(builder), IrOp::Mul { lhs, rhs });
    let acc = concat_hi_lo(builder);
    let next = if m.starts_with("msub") {
        builder.emit(gpr_ty(builder), IrOp::Sub { lhs: acc, rhs: prod })
    } else {
        builder.emit(gpr_ty(builder), IrOp::Add { lhs: acc, rhs: prod })
    };
    split_hi_lo(builder, next);
}

fn emit_movcc(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str, c: &str) {
    let src = read_g(builder, b, gpr_ty(builder));
    let cond_v = read_g(builder, c, gpr_ty(builder));
    let zero = builder.const_u(0, gpr_ty(builder));
    let pred = if m == "movz" { IrPred::Eq } else { IrPred::Ne };
    let bit = builder.emit(
        IrType::Bool,
        IrOp::ICmp {
            pred,
            lhs: cond_v,
            rhs: zero,
        },
    );
    let dst = read_g(builder, a, gpr_ty(builder));
    // Prefer a plain select via Cmov keyed off the ICmp bool as flags producer.
    let v = builder.emit(
        gpr_ty(builder),
        IrOp::Cmov {
            pred,
            flags: bit,
            if_true: src,
            if_false: dst,
        },
    );
    write_g(builder, a, gpr_ty(builder), v);
}

fn emit_load(builder: &mut LiftBuilder<'_>, m: &str, dst: &str, mem: &str, fp: bool) {
    let (off, base) = parse_mem(mem).unwrap_or((0, "$sp".into()));
    let addr = addr_of(builder, &base, off);
    if fp {
        let ty = if m.starts_with("ld") {
            IrType::F64
        } else {
            IrType::F32
        };
        let bits = ty.bits().unwrap_or(32);
        let v = builder.emit(
            ty,
            IrOp::Load {
                addr,
                shape: MemShape::Scalar { bits },
            },
        );
        builder.write(dst, ty, v);
        return;
    }
    let (bits, signed, _) = load_width(m);
    let gpr = gpr_ty(builder);
    let gpr_bits = builder.func.gpr_bits.max(32);
    let narrow = IrType::from_bits(bits, signed);
    let v = builder.emit(
        narrow,
        IrOp::Load {
            addr,
            shape: MemShape::Scalar { bits },
        },
    );
    // On MIPS32 keep 32-bit loads as native GPR values without sext/zext noise.
    let wide = if bits < gpr_bits {
        if signed {
            builder.emit(gpr, IrOp::Sext { value: v, to: gpr })
        } else {
            builder.emit(gpr, IrOp::Zext { value: v, to: gpr })
        }
    } else {
        v
    };
    write_g(builder, dst, gpr, wide);
}

fn emit_store(builder: &mut LiftBuilder<'_>, m: &str, src: &str, mem: &str, fp: bool) {
    let (off, base) = parse_mem(mem).unwrap_or((0, "$sp".into()));
    let addr = addr_of(builder, &base, off);
    if fp {
        let ty = if m.starts_with("sd") {
            IrType::F64
        } else {
            IrType::F32
        };
        let bits = ty.bits().unwrap_or(32);
        let val = builder.read(src, ty);
        builder.emit(
            IrType::Void,
            IrOp::Store {
                addr,
                value: val,
                shape: MemShape::Scalar { bits },
            },
        );
        return;
    }
    let (bits, _) = store_width(m);
    let val = read_g(builder, src, gpr_ty(builder));
    builder.emit(
        IrType::Void,
        IrOp::Store {
            addr,
            value: val,
            shape: MemShape::Scalar { bits },
        },
    );
}

fn emit_llsc(builder: &mut LiftBuilder<'_>, m: &str, rt: &str, mem: &str, load: bool) {
    let (off, base) = parse_mem(mem).unwrap_or((0, "$sp".into()));
    let addr = addr_of(builder, &base, off);
    let bits = if m.ends_with('d') { 64 } else { 32 };
    if load {
        let v = builder.emit(
            gpr_ty(builder),
            IrOp::Atomic {
                op: AtomicOp::Ldxr,
                addr,
                values: Vec::new(),
                bits,
            },
        );
        write_g(builder, rt, gpr_ty(builder), v);
    } else {
        let val = read_g(builder, rt, gpr_ty(builder));
        let v = builder.emit(
            gpr_ty(builder),
            IrOp::Atomic {
                op: AtomicOp::Stxr,
                addr,
                values: vec![val],
                bits,
            },
        );
        write_g(builder, rt, gpr_ty(builder), v);
    }
}

fn emit_branch(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str) {
    if m == "j" || m == "jr" {
        return;
    }
    if m.starts_with("bc1") {
        let flags = builder.ensure_flags();
        let pred = if m.contains('t') {
            IrPred::Eq
        } else {
            IrPred::Ne
        };
        let _ = builder.emit(IrType::Bool, IrOp::SetCc { pred, flags });
        return;
    }
    let zero = builder.const_u(0, gpr_ty(builder));
    let (lhs, rhs, pred) = if m.starts_with("blez") {
        (read_g(builder, a, gpr_ty(builder)), zero, IrPred::Le)
    } else if m.starts_with("bgtz") {
        (read_g(builder, a, gpr_ty(builder)), zero, IrPred::Gt)
    } else if m.starts_with("bltz") {
        (read_g(builder, a, gpr_ty(builder)), zero, IrPred::Lt)
    } else if m.starts_with("bgez") {
        (read_g(builder, a, gpr_ty(builder)), zero, IrPred::Ge)
    } else if m.starts_with("beq") {
        (read_g(builder, a, gpr_ty(builder)), read_g(builder, b, gpr_ty(builder)), IrPred::Eq)
    } else {
        (read_g(builder, a, gpr_ty(builder)), read_g(builder, b, gpr_ty(builder)), IrPred::Ne)
    };
    let _ = builder.emit(IrType::Bool, IrOp::ICmp { pred, lhs, rhs });
    if m.contains("al") {
        let link_pc = builder.address.wrapping_add(8);
        let link = builder.const_u(link_pc, PTR);
        write_g(builder, "$ra", PTR, link);
    }
}

fn emit_cop_move(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str) {
    if m.starts_with("mf") {
        if m.contains('1') {
            let ty = if m.starts_with('d') {
                IrType::F64
            } else {
                IrType::F32
            };
            let src = builder.read(b, ty);
            let v = builder.emit(
                gpr_ty(builder),
                IrOp::Bitcast {
                    value: src,
                    to: gpr_ty(builder),
                },
            );
            write_g(builder, a, gpr_ty(builder), v);
        } else {
            let v = builder.emit(
                gpr_ty(builder),
                IrOp::System {
                    op: SystemOp::Mrs {
                        sysreg: b.to_string(),
                    },
                    args: Vec::new(),
                },
            );
            write_g(builder, a, gpr_ty(builder), v);
        }
    } else if m.contains('1') {
        let ty = if m.starts_with('d') {
            IrType::F64
        } else {
            IrType::F32
        };
        let src = read_g(builder, a, gpr_ty(builder));
        let v = builder.emit(
            ty,
            IrOp::Bitcast {
                value: src,
                to: ty,
            },
        );
        builder.write(b, ty, v);
    } else {
        let val = read_g(builder, a, gpr_ty(builder));
        builder.emit(
            IrType::Void,
            IrOp::System {
                op: SystemOp::Msr {
                    sysreg: b.to_string(),
                },
                args: vec![val],
            },
        );
    }
}

fn emit_fp(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str, c: &str) {
    let ty = fp_ty(m);
    if m.starts_with("add.") || m.starts_with("sub.") || m.starts_with("mul.") || m.starts_with("div.") {
        let lhs = builder.read(b, ty);
        let rhs = builder.read(c, ty);
        let op = if m.starts_with("add") {
            IrOp::FAdd { lhs, rhs }
        } else if m.starts_with("sub") {
            IrOp::FSub { lhs, rhs }
        } else if m.starts_with("mul") {
            IrOp::FMul { lhs, rhs }
        } else {
            IrOp::FDiv { lhs, rhs }
        };
        let v = builder.emit(ty, op);
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("sqrt.") {
        let src = builder.read(b, ty);
        let v = builder.emit(ty, IrOp::FSqrt { value: src });
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("abs.") {
        let src = builder.read(b, ty);
        let v = builder.emit(ty, IrOp::FAbs { value: src });
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("neg.") {
        let src = builder.read(b, ty);
        let v = builder.emit(ty, IrOp::FNeg { value: src });
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("mov.") {
        let v = builder.read(b, ty);
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("movz.") || m.starts_with("movn.") {
        // Conditional FP move: ICmp + Cmov so emit prints `$f0 = $at == 0 ? $f2 : $f0`.
        let src = builder.read(b, ty);
        let dst = builder.read(a, ty);
        let cond_v = read_g(builder, c, gpr_ty(builder));
        let zero = builder.const_u(0, gpr_ty(builder));
        let pred = if m.starts_with("movz.") {
            IrPred::Eq
        } else {
            IrPred::Ne
        };
        let bit = builder.emit(
            IrType::Bool,
            IrOp::ICmp {
                pred,
                lhs: cond_v,
                rhs: zero,
            },
        );
        let v = builder.emit(
            ty,
            IrOp::Cmov {
                pred,
                flags: bit,
                if_true: src,
                if_false: dst,
            },
        );
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("movf.") || m.starts_with("movt.") {
        let src = builder.read(b, ty);
        let dst = builder.read(a, ty);
        let flags = builder.ensure_flags();
        let pred = if m.starts_with("movf.") {
            IrPred::Eq
        } else {
            IrPred::Ne
        };
        let v = builder.emit(
            ty,
            IrOp::Cmov {
                pred,
                flags,
                if_true: src,
                if_false: dst,
            },
        );
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("madd.") || m.starts_with("msub.") || m.starts_with("nmadd.") || m.starts_with("nmsub.")
    {
        let x = builder.read(a, ty);
        let y = builder.read(b, ty);
        let z = builder.read(c, ty);
        let op = if m.starts_with("madd") {
            IrOp::FMadd { a: x, b: y, c: z }
        } else if m.starts_with("msub") {
            IrOp::FMsub { a: x, b: y, c: z }
        } else if m.starts_with("nmadd") {
            IrOp::FNmadd { a: x, b: y, c: z }
        } else {
            IrOp::FNmsub { a: x, b: y, c: z }
        };
        let v = builder.emit(ty, op);
        builder.write(a, ty, v);
        return;
    }
    if m.starts_with("cvt.") {
        let rest = m.strip_prefix("cvt.").unwrap_or(m);
        let (dst_s, src_s) = rest.split_once('.').unwrap_or((rest, ""));
        let to = match dst_s {
            "s" => IrType::F32,
            "d" => IrType::F64,
            "w" => IrType::I32,
            "l" => IrType::I64,
            _ => ty,
        };
        let from = match src_s {
            "s" => IrType::F32,
            "d" => IrType::F64,
            "w" => IrType::I32,
            "l" => IrType::I64,
            _ => ty,
        };
        let src = builder.read(b, from);
        let conv = builder.emit(
            to,
            IrOp::FConvert {
                value: src,
                to,
                signed: true,
                round: RoundMode::Current,
            },
        );
        builder.write(a, to, conv);
        return;
    }
    if m.starts_with("c.") {
        let lhs = builder.read(a, ty);
        let rhs = builder.read(b, ty);
        let flags = builder.emit(
            IrType::U8,
            IrOp::FCmp {
                lhs,
                rhs,
                signaling: m.contains("sf") || m.contains("ngle"),
            },
        );
        builder.write("condition_flags", IrType::U8, flags);
        builder.write("fcc0", IrType::U8, flags);
        return;
    }
    let src = builder.read(b, ty);
    let v = builder.emit(
        ty,
        IrOp::Intrinsic {
            name: m.to_string(),
            args: vec![src],
            ty,
        },
    );
    builder.write(a, ty, v);
}

fn emit_intrinsic(builder: &mut LiftBuilder<'_>, m: &str, ops: &[String]) {
    let mut args: Vec<ValueId> = Vec::new();
    for o in ops.iter().skip(1) {
        let v = if let Some((off, base)) = parse_mem(o) {
            addr_of(builder, &base, off)
        } else if looks_imm(o) {
            builder.const_u(parse_imm(o) as u64, gpr_ty(builder))
        } else if is_freg(o) {
            builder.read(o, IrType::F64)
        } else {
            read_g(builder, o, gpr_ty(builder))
        };
        args.push(v);
    }
    let dst = ops.first().map(String::as_str).unwrap_or("");
    let ty = if is_freg(dst) { IrType::F64 } else { gpr_ty(builder) };
    let v = builder.emit(
        ty,
        IrOp::Intrinsic {
            name: m.to_string(),
            args,
            ty,
        },
    );
    if !dst.is_empty() && !dst.contains('(') {
        if is_freg(dst) {
            builder.write(dst, ty, v);
        } else {
            write_g(builder, dst, gpr_ty(builder), v);
        }
    }
}
