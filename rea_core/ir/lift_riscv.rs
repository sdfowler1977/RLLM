//! RISC-V (RV32/RV64 + C/M/A/F/D/Zicsr) lifting into typed IR and certify claims.

use super::lift_x86::LiftInsn;
use super::ssa::LiftBuilder;
use super::types::{
    AtomicOp, BarrierKind, IrOp, IrPred, IrType, MemShape, RoundMode, SystemOp, ValueId,
};

const GPR: IrType = IrType::I64;
const PTR: IrType = IrType::U64;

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
    matches!(name, "zero" | "x0")
}

fn is_freg(name: &str) -> bool {
    let n = name.trim();
    n.starts_with("ft")
        || n.starts_with("fa")
        || n.starts_with("fs")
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

fn strip_c(m: &str) -> &str {
    m.strip_prefix("c.").unwrap_or(m)
}

fn strip_aqrl(m: &str) -> &str {
    m.strip_suffix(".aqrl")
        .or_else(|| m.strip_suffix(".aq"))
        .or_else(|| m.strip_suffix(".rl"))
        .unwrap_or(m)
}

fn fp_ty(m: &str) -> IrType {
    if m.contains(".d") || m.contains("fld") || m.contains("fsd") || m.contains("fmv.x.d") || m.contains("fmv.d")
    {
        IrType::F64
    } else {
        IrType::F32
    }
}

fn insn_len(insn: &LiftInsn) -> u64 {
    if !insn.bytes.is_empty() {
        insn.bytes.len() as u64
    } else if insn.mnemonic.to_ascii_lowercase().starts_with("c.") {
        2
    } else {
        4
    }
}

fn read_x(builder: &mut LiftBuilder<'_>, name: &str, ty: IrType) -> ValueId {
    if name.is_empty() || is_zero(name) {
        builder.const_u(0, ty)
    } else {
        builder.read(name, ty)
    }
}

fn write_x(builder: &mut LiftBuilder<'_>, name: &str, ty: IrType, value: ValueId) {
    if name.is_empty() || is_zero(name) {
        return;
    }
    builder.write(name, ty, value);
}

fn read_val(builder: &mut LiftBuilder<'_>, text: &str, ty: IrType) -> ValueId {
    if looks_imm(text) {
        builder.const_u(parse_imm(text) as u64, ty)
    } else if is_freg(text) {
        builder.read(text, if ty.is_float() { ty } else { IrType::F64 })
    } else {
        read_x(builder, text, ty)
    }
}

fn addr_of(builder: &mut LiftBuilder<'_>, base: &str, off: i64) -> ValueId {
    let base_l = base.to_ascii_lowercase();
    if matches!(base_l.as_str(), "sp" | "fp" | "s0" | "x2" | "x8") {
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
    let b = read_x(builder, base, PTR);
    if off == 0 {
        return b;
    }
    let o = builder.const_u(off as u64, GPR);
    builder.emit(IrType::Ptr, IrOp::Add { lhs: b, rhs: o })
}

fn addr_operand(builder: &mut LiftBuilder<'_>, text: &str) -> ValueId {
    if let Some((off, base)) = parse_mem(text) {
        addr_of(builder, &base, off)
    } else {
        addr_of(builder, text.trim_matches(|ch| ch == '(' || ch == ')'), 0)
    }
}

fn dst_lhs_rhs<'a>(m: &str, a: &'a str, b: &'a str, c: &'a str) -> (&'a str, &'a str, &'a str) {
    let compressed = m.starts_with("c.");
    if compressed {
        if c.is_empty() {
            (a, a, b)
        } else {
            (a, b, c)
        }
    } else if c.is_empty() {
        (a, a, b)
    } else {
        (a, b, c)
    }
}

fn assignment(dst: &str, src: &str) -> String {
    format!("{dst} = {src};")
}

fn bin_claim(ops: &[String], op: &str, two_operand: bool) -> String {
    let d = ops.first().map(String::as_str).unwrap_or("a0");
    if two_operand {
        let r = ops.get(1).map(String::as_str).unwrap_or("0");
        assignment(d, &format!("{d} {op} {r}"))
    } else if ops.len() >= 3 {
        assignment(d, &format!("{} {op} {}", ops[1], ops[2]))
    } else {
        let r = ops.get(1).map(String::as_str).unwrap_or("0");
        assignment(d, &format!("{d} {op} {r}"))
    }
}

fn load_width(m: &str) -> (u32, bool, &'static str) {
    let s = strip_c(m);
    if s.contains("lwu") {
        (32, false, "32")
    } else if s.contains("ld") {
        (64, true, "")
    } else if s.contains("lhu") {
        (16, false, "16")
    } else if s.contains("lh") {
        (16, true, "16")
    } else if s.contains("lbu") {
        (8, false, "8")
    } else if s.contains("lb") {
        (8, true, "8")
    } else if s.contains("lw") {
        (32, true, "32")
    } else if s.contains("fld") {
        (64, true, "")
    } else if s.contains("flw") {
        (32, true, "32")
    } else {
        (64, true, "")
    }
}

fn store_width(m: &str) -> (u32, &'static str) {
    let s = strip_c(m);
    if s.contains("sd") || s.contains("fsd") {
        (64, "")
    } else if s.contains("sw") || s.contains("fsw") {
        (32, "32")
    } else if s.contains("sh") {
        (16, "16")
    } else {
        (8, "8")
    }
}

fn branch_cmp_text(m: &str, ops: &[String]) -> String {
    let a = ops.first().map(String::as_str).unwrap_or("a0");
    let b = ops.get(1).map(String::as_str).unwrap_or("zero");
    match strip_c(m) {
        "beq" => format!("{a} == {b}"),
        "bne" => format!("{a} != {b}"),
        "blt" => format!("{a} < {b}"),
        "bge" => format!("{a} >= {b}"),
        "bltu" => format!("{a} <u {b}"),
        "bgeu" => format!("{a} >=u {b}"),
        "beqz" => format!("{a} == 0"),
        "bnez" => format!("{a} != 0"),
        "blez" => format!("{a} <= 0"),
        "bgez" => format!("{a} >= 0"),
        "bltz" => format!("{a} < 0"),
        "bgtz" => format!("{a} > 0"),
        _ => format!("{a} != 0"),
    }
}

fn goto_claim(insn: &LiftInsn, ops: &[String], cond: Option<&str>) -> String {
    match (cond, insn.branch_target) {
        (Some(cond), Some(t)) => format!("if ({cond}) {{ goto label_{t:x}; }}"),
        (Some(cond), None) => {
            let a = ops.first().map(String::as_str).unwrap_or("ra");
            format!("if ({cond}) {{ goto_indirect({a}); }}")
        }
        (None, Some(t)) => format!("goto label_{t:x};"),
        (None, None) => {
            let a = ops.last().map(String::as_str).unwrap_or("ra");
            format!("goto_indirect({a});")
        }
    }
}

fn call_claim(insn: &LiftInsn, ops: &[String]) -> String {
    match insn.call_target {
        Some(t) => format!("call sub_{t:x}();"),
        None => {
            let a = ops.last().map(String::as_str).unwrap_or("ra");
            format!("call_indirect({a});")
        }
    }
}

fn mem_claim_bracket(off: i64, base: &str) -> String {
    if off < 0 {
        format!("[{base}-0x{:x}]", (-off) as u64)
    } else if off > 0 {
        format!("[{base}+0x{off:x}]")
    } else {
        format!("[{base}]")
    }
}

fn fallback_claim(m: &str, ops: &[String]) -> Vec<String> {
    if ops.is_empty() {
        return vec![format!("{m}();")];
    }
    if let Some((off, base)) = ops.last().and_then(|o| parse_mem(o)) {
        let mem = mem_claim_bracket(off, &base);
        if is_store_mnem(m) {
            return vec![format!("store({mem}, {});", ops[0])];
        }
        if is_load_mnem(m) {
            return vec![assignment(&ops[0], &format!("load({mem})"))];
        }
    }
    // Compressed / alternate operand order: mem may be first.
    if let Some((off, base)) = ops.first().and_then(|o| parse_mem(o)) {
        let mem = mem_claim_bracket(off, &base);
        if is_store_mnem(m) {
            return vec![format!("store({mem}, {});", ops.get(1).map(String::as_str).unwrap_or("a0"))];
        }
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

fn is_store_mnem(m: &str) -> bool {
    let s = strip_c(m);
    matches!(s, "sb" | "sh" | "sw" | "sd" | "fsw" | "fsd" | "swsp" | "sdsp" | "fswsp" | "fsdsp")
        || s.starts_with("sc.")
}

fn is_load_mnem(m: &str) -> bool {
    let s = strip_c(m);
    matches!(
        s,
        "lb" | "lh" | "lw" | "ld" | "lbu" | "lhu" | "lwu" | "flw" | "fld" | "lwsp" | "ldsp"
            | "flwsp" | "fldsp"
    ) || s.starts_with("lr.")
}

fn is_branch_mnem(m: &str) -> bool {
    matches!(
        strip_c(m),
        "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqz" | "bnez" | "blez" | "bgez"
            | "bltz" | "bgtz" | "j"
    )
}

/// Certify-compatible claim statements. Never `effect_unknown`.
pub fn lift_claims(insn: &LiftInsn) -> Vec<String> {
    let m = insn.mnemonic.to_ascii_lowercase();
    let ops = operands_of(insn);
    let stem = strip_aqrl(strip_c(&m));

    if insn.is_return || m == "ret" || (m == "c.jr" && ops.first().map(String::as_str) == Some("ra")) {
        // Claims stay Return-kind either way; prefer fa0 text when the insn text
        // mentions an FP ABI return, else a0.
        if insn.text.to_ascii_lowercase().contains("fa0") {
            return vec!["return fa0;".into()];
        }
        return vec!["return a0;".into()];
    }
    if insn.is_call
        || matches!(stem, "jal" | "jalr") && insn.is_call
        || matches!(m.as_str(), "c.jal" | "c.jalr")
    {
        if insn.is_return {
            return vec!["return a0;".into()];
        }
        return vec![call_claim(insn, &ops)];
    }
    if insn.is_branch || is_branch_mnem(&m) {
        if insn.branch_conditional || matches!(stem, "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqz" | "bnez" | "blez" | "bgez" | "bltz" | "bgtz")
        {
            let cond = branch_cmp_text(&m, &ops);
            return vec![goto_claim(insn, &ops, Some(&cond))];
        }
        return vec![goto_claim(insn, &ops, None)];
    }
    if insn.is_terminal {
        return vec![format!("trap(\"{m}\");")];
    }

    let two = m.starts_with("c.") && ops.len() < 3;
    match stem {
        "nop" => vec![";".into()],
        "lui" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let i = ops.get(1).map(String::as_str).unwrap_or("0");
            vec![assignment(d, &format!("{i} << 12"))]
        }
        "auipc" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let i = ops.get(1).map(String::as_str).unwrap_or("0");
            vec![assignment(d, &format!("pc + ({i} << 12)"))]
        }
        "li" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let i = ops.get(1).map(String::as_str).unwrap_or("0");
            vec![assignment(d, i)]
        }
        "mv" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let s = ops.get(1).map(String::as_str).unwrap_or("zero");
            vec![assignment(d, s)]
        }
        "addi" | "addiw" | "addi16sp" | "addi4spn" => vec![bin_claim(&ops, "+", two || stem == "addi16sp")],
        "add" | "addw" => vec![bin_claim(&ops, "+", two)],
        "sub" | "subw" | "neg" | "negw" => {
            if stem == "neg" || stem == "negw" {
                let d = ops.first().map(String::as_str).unwrap_or("a0");
                let s = ops.get(1).map(String::as_str).unwrap_or(d);
                vec![assignment(d, &format!("-({s})"))]
            } else {
                vec![bin_claim(&ops, "-", two)]
            }
        }
        "and" | "andi" => vec![bin_claim(&ops, "&", two)],
        "or" | "ori" => vec![bin_claim(&ops, "|", two)],
        "xor" | "xori" => vec![bin_claim(&ops, "^", two)],
        "not" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let s = ops.get(1).map(String::as_str).unwrap_or(d);
            vec![assignment(d, &format!("~({s})"))]
        }
        "sll" | "slli" | "sllw" | "slliw" => vec![bin_claim(&ops, "<<", two)],
        "srl" | "srli" | "srlw" | "srliw" => vec![bin_claim(&ops, ">>", two)],
        "sra" | "srai" | "sraw" | "sraiw" => vec![bin_claim(&ops, ">>>", two)],
        "mul" | "mulw" | "mulh" | "mulhsu" | "mulhu" => vec![bin_claim(&ops, "*", false)],
        "div" | "divu" | "divw" | "divuw" => vec![bin_claim(&ops, "/", false)],
        "rem" | "remu" | "remw" | "remuw" => vec![bin_claim(&ops, "%", false)],
        "slt" | "sltu" | "slti" | "sltiu" | "seqz" | "snez" | "sltz" | "sgtz" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let l = ops.get(1).map(String::as_str).unwrap_or("zero");
            let r = ops.get(2).map(String::as_str).unwrap_or("0");
            let expr = match stem {
                "seqz" => format!("{l} == 0"),
                "snez" => format!("{l} != 0"),
                "sltz" => format!("{l} < 0"),
                "sgtz" => format!("{l} > 0"),
                "sltu" | "sltiu" => format!("{l} <u {r}"),
                _ => format!("{l} < {r}"),
            };
            vec![assignment(d, &expr)]
        }
        _ if is_load_mnem(&m) => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let mem = ops.get(1).map(String::as_str).unwrap_or("0(sp)");
            let (_, _, w) = load_width(&m);
            vec![assignment(d, &format!("load{w}({mem})"))]
        }
        _ if is_store_mnem(&m) => {
            let src = ops.first().map(String::as_str).unwrap_or("a0");
            let mem = ops.get(1).map(String::as_str).unwrap_or("0(sp)");
            let (_, w) = store_width(&m);
            vec![format!("store{w}({mem}, {src});")]
        }
        "fence" | "fence.i" => vec![format!("{stem}();")],
        "ecall" | "ebreak" => vec![format!("trap(\"{stem}\");")],
        "csrr" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let csr = ops.get(1).map(String::as_str).unwrap_or("csr");
            vec![assignment(d, &format!("mrs({csr})"))]
        }
        "csrw" | "csrwi" => {
            let csr = ops.first().map(String::as_str).unwrap_or("csr");
            let v = ops.get(1).map(String::as_str).unwrap_or("a0");
            vec![format!("msr({csr}, {v});")]
        }
        "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let csr = ops.get(1).map(String::as_str).unwrap_or("csr");
            let v = ops.get(2).map(String::as_str).unwrap_or("zero");
            vec![
                assignment(d, &format!("mrs({csr})")),
                format!("msr({csr}, {v});"),
            ]
        }
        s if s.starts_with("lr.")
            || s.starts_with("sc.")
            || s.starts_with("amo") =>
        {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            vec![assignment(d, &format!("{m}({})", ops.iter().skip(1).cloned().collect::<Vec<_>>().join(", ")))]
        }
        s if s.starts_with("fadd")
            || s.starts_with("fsub")
            || s.starts_with("fmul")
            || s.starts_with("fdiv")
            || s.starts_with("fmin")
            || s.starts_with("fmax") =>
        {
            let d = ops.first().map(String::as_str).unwrap_or("fa0");
            let x = ops.get(1).map(String::as_str).unwrap_or("ft0");
            let y = ops.get(2).map(String::as_str).unwrap_or("ft1");
            let fn_name = if s.starts_with("fadd") {
                "fadd"
            } else if s.starts_with("fsub") {
                "fsub"
            } else if s.starts_with("fmul") {
                "fmul"
            } else if s.starts_with("fdiv") {
                "fdiv"
            } else if s.starts_with("fmin") {
                "fmin"
            } else {
                "fmax"
            };
            vec![assignment(d, &format!("{fn_name}({x}, {y})"))]
        }
        s if s.starts_with("fmadd")
            || s.starts_with("fmsub")
            || s.starts_with("fnmadd")
            || s.starts_with("fnmsub") =>
        {
            let d = ops.first().map(String::as_str).unwrap_or("fa0");
            vec![assignment(
                d,
                &format!("{s}({})", ops.iter().skip(1).cloned().collect::<Vec<_>>().join(", ")),
            )]
        }
        s if s.starts_with("fsqrt") || s.starts_with("fabs") || s.starts_with("fneg") => {
            let d = ops.first().map(String::as_str).unwrap_or("fa0");
            let x = ops.get(1).map(String::as_str).unwrap_or("ft0");
            vec![assignment(d, &format!("{s}({x})"))]
        }
        s if s.starts_with("feq") || s.starts_with("flt") || s.starts_with("fle") => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let x = ops.get(1).map(String::as_str).unwrap_or("fa0");
            let y = ops.get(2).map(String::as_str).unwrap_or("fa1");
            let op = if s.starts_with("feq") {
                "=="
            } else if s.starts_with("flt") {
                "<"
            } else {
                "<="
            };
            vec![assignment(d, &format!("{x} {op} {y}"))]
        }
        s if s.starts_with("fcvt") || s.starts_with("fmv") || s.starts_with("fclass") || s.starts_with("fsgnj") => {
            let d = ops.first().map(String::as_str).unwrap_or("a0");
            let x = ops.get(1).map(String::as_str).unwrap_or("fa0");
            vec![assignment(d, &format!("{s}({x})"))]
        }
        "jr" => vec![goto_claim(insn, &ops, None)],
        _ => fallback_claim(&m, &ops),
    }
}

/// Lift one RISC-V instruction into SSA. Never emits `IrOp::Opaque`.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) {
    let m = insn.mnemonic.to_ascii_lowercase();
    let ops = operands_of(insn);
    let a = ops.first().map(String::as_str).unwrap_or("");
    let b = ops.get(1).map(String::as_str).unwrap_or("");
    let c = ops.get(2).map(String::as_str).unwrap_or("");
    let d = ops.get(3).map(String::as_str).unwrap_or("");
    let stem = strip_aqrl(strip_c(&m));

    if insn.is_return || m == "ret" || (m == "c.jr" && a == "ra") {
        // Always read the ABI return register at the return site. Never reuse a
        // stale builder.return_value (e.g. epilogue `c.ldsp s0` used to steal it
        // when `s0` was mis-classified as an AArch64 FP return name).
        let (v, ty) = if builder.env.contains_key("fa0") || builder.func.vars.contains_key("fa0")
        {
            (builder.read("fa0", IrType::F64), IrType::F64)
        } else {
            (read_x(builder, "a0", GPR), GPR)
        };
        builder.return_value = Some(v);
        builder.func.return_value = Some(v);
        builder.func.return_ty = ty;
        return;
    }

    if insn.is_call || matches!(m.as_str(), "c.jal" | "c.jalr") || (matches!(stem, "jal" | "jalr") && insn.is_call)
    {
        builder.emit(
            IrType::Unknown,
            IrOp::Call {
                target: insn.call_target,
                callee: None,
                args: Vec::new(),
            },
        );
        let link = builder.const_u(insn.address.wrapping_add(insn_len(insn)), PTR);
        let rd = if m == "c.jal" || m == "c.jalr" {
            "ra"
        } else if looks_imm(a) || a.is_empty() {
            "ra"
        } else {
            a
        };
        write_x(builder, rd, PTR, link);
        return;
    }

    if insn.is_branch || is_branch_mnem(&m) {
        emit_branch(builder, &m, a, b);
        return;
    }

    match stem {
        "nop" => {}
        "lui" => {
            let imm = (parse_imm(b) as u64) << 12;
            let __imm1 = builder.const_u(imm, GPR);
            write_x(builder, a, GPR, __imm1);
        }
        "auipc" => {
            let imm = (parse_imm(b) as u64) << 12;
            let pc = builder.const_u(insn.address, PTR);
            let off = builder.const_u(imm, PTR);
            let v = builder.emit(PTR, IrOp::Add { lhs: pc, rhs: off });
            write_x(builder, a, PTR, v);
        }
        "li" => {
            let __imm2 = builder.const_u(parse_imm(b) as u64, GPR);
            write_x(builder, a, GPR, __imm2);
        }
        "mv" => {
            let src = read_x(builder, b, GPR);
            write_x(builder, a, GPR, src);
        }
        "addi" | "addi16sp" | "addi4spn" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, true, Alu::Add, false);
        }
        "add" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, false, Alu::Add, false);
        }
        "addiw" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, true, Alu::Add, true);
        }
        "addw" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, false, Alu::Add, true);
        }
        "sub" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, false, Alu::Sub, false);
        }
        "subw" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, false, Alu::Sub, true);
        }
        "neg" => {
            let src = ops.get(1).map(String::as_str).unwrap_or(a);
            alu(builder, a, "zero", src, false, Alu::Sub, false);
        }
        "negw" => {
            let src = ops.get(1).map(String::as_str).unwrap_or(a);
            alu(builder, a, "zero", src, false, Alu::Sub, true);
        }
        "and" | "andi" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, stem.ends_with('i'), Alu::And, false);
        }
        "or" | "ori" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, stem.ends_with('i'), Alu::Or, false);
        }
        "xor" | "xori" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(builder, dst, lhs, rhs, stem.ends_with('i'), Alu::Xor, false);
        }
        "not" => {
            let src = read_x(builder, if b.is_empty() { a } else { b }, GPR);
            let v = builder.emit(GPR, IrOp::Not { value: src });
            write_x(builder, a, GPR, v);
        }
        "sll" | "slli" | "sllw" | "slliw" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(
                builder,
                dst,
                lhs,
                rhs,
                stem.contains('i'),
                Alu::Shl,
                stem.contains('w'),
            );
        }
        "srl" | "srli" | "srlw" | "srliw" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(
                builder,
                dst,
                lhs,
                rhs,
                stem.contains('i'),
                Alu::LShr,
                stem.contains('w'),
            );
        }
        "sra" | "srai" | "sraw" | "sraiw" => {
            let (dst, lhs, rhs) = dst_lhs_rhs(&m, a, b, c);
            alu(
                builder,
                dst,
                lhs,
                rhs,
                stem.contains('i'),
                Alu::AShr,
                stem.contains('w'),
            );
        }
        "mul" => alu3(builder, a, b, c, Alu::Mul, false),
        "mulw" => alu3(builder, a, b, c, Alu::Mul, true),
        "mulh" => mulh(builder, a, b, c, true, true),
        "mulhu" => mulh(builder, a, b, c, false, false),
        "mulhsu" => mulh(builder, a, b, c, true, false),
        "div" => alu3(builder, a, b, c, Alu::SDiv, false),
        "divu" => alu3(builder, a, b, c, Alu::UDiv, false),
        "divw" => alu3(builder, a, b, c, Alu::SDiv, true),
        "divuw" => alu3(builder, a, b, c, Alu::UDiv, true),
        "rem" => alu3(builder, a, b, c, Alu::SRem, false),
        "remu" => alu3(builder, a, b, c, Alu::URem, false),
        "remw" => alu3(builder, a, b, c, Alu::SRem, true),
        "remuw" => alu3(builder, a, b, c, Alu::URem, true),
        "slt" | "sltu" | "slti" | "sltiu" | "seqz" | "snez" | "sltz" | "sgtz" => {
            emit_slt(builder, stem, a, b, c);
        }
        "lb" | "lh" | "lw" | "ld" | "lbu" | "lhu" | "lwu" | "lwsp" | "ldsp" => {
            emit_load(builder, stem, a, b, false);
        }
        "sb" | "sh" | "sw" | "sd" | "swsp" | "sdsp" => emit_store(builder, stem, a, b, false),
        "flw" | "fld" | "flwsp" | "fldsp" => emit_load(builder, stem, a, b, true),
        "fsw" | "fsd" | "fswsp" | "fsdsp" => emit_store(builder, stem, a, b, true),
        "jal" | "jalr" | "jr" | "j" => {
            if looks_imm(a) {
                // unconditional jump; CFG owns the edge
            } else if !a.is_empty() && !is_zero(a) && stem == "jal" {
                let link = builder.const_u(insn.address.wrapping_add(insn_len(insn)), PTR);
                write_x(builder, a, PTR, link);
            }
        }
        "fence" => {
            builder.emit(IrType::Void, IrOp::Barrier { kind: BarrierKind::Dmb });
        }
        "fence.i" => {
            builder.emit(IrType::Void, IrOp::Barrier { kind: BarrierKind::Isb });
        }
        "ecall" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Svc,
                    args: Vec::new(),
                },
            );
        }
        "ebreak" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Brk,
                    args: Vec::new(),
                },
            );
        }
        "csrr" | "csrw" | "csrwi" | "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" => {
            emit_csr(builder, stem, a, b, c);
        }
        s if s.starts_with("lr.") || s.starts_with("sc.") || s.starts_with("amo") => {
            emit_amo(builder, s, a, b, c);
        }
        s if s.starts_with('f') => emit_fp(builder, s, a, b, c, d),
        _ => emit_intrinsic(builder, &m, &ops),
    }
}

#[derive(Clone, Copy)]
enum Alu {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    SRem,
    URem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
}

fn apply_alu(op: Alu, lhs: ValueId, rhs: ValueId) -> IrOp {
    match op {
        Alu::Add => IrOp::Add { lhs, rhs },
        Alu::Sub => IrOp::Sub { lhs, rhs },
        Alu::Mul => IrOp::Mul { lhs, rhs },
        Alu::SDiv => IrOp::SDiv { lhs, rhs },
        Alu::UDiv => IrOp::UDiv { lhs, rhs },
        Alu::SRem => IrOp::SRem { lhs, rhs },
        Alu::URem => IrOp::URem { lhs, rhs },
        Alu::And => IrOp::And { lhs, rhs },
        Alu::Or => IrOp::Or { lhs, rhs },
        Alu::Xor => IrOp::Xor { lhs, rhs },
        Alu::Shl => IrOp::Shl {
            value: lhs,
            amount: rhs,
        },
        Alu::LShr => IrOp::LShr {
            value: lhs,
            amount: rhs,
        },
        Alu::AShr => IrOp::AShr {
            value: lhs,
            amount: rhs,
        },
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
    if word {
        let lhs64 = read_x(builder, lhs_n, GPR);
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
            let r = read_x(builder, rhs_n, GPR);
            builder.emit(
                IrType::I32,
                IrOp::Trunc {
                    value: r,
                    to: IrType::I32,
                },
            )
        };
        let mid = builder.emit(IrType::I32, apply_alu(op, lhs, rhs));
        let v = builder.emit(
            GPR,
            IrOp::Sext {
                value: mid,
                to: GPR,
            },
        );
        write_x(builder, dst, GPR, v);
    } else {
        let lhs = read_x(builder, lhs_n, GPR);
        let rhs = if rhs_imm || looks_imm(rhs_n) {
            builder.const_u(parse_imm(rhs_n) as u64, GPR)
        } else {
            read_x(builder, rhs_n, GPR)
        };
        let v = builder.emit(GPR, apply_alu(op, lhs, rhs));
        write_x(builder, dst, GPR, v);
    }
}

fn alu3(builder: &mut LiftBuilder<'_>, dst: &str, lhs: &str, rhs: &str, op: Alu, word: bool) {
    alu(builder, dst, lhs, rhs, looks_imm(rhs), op, word);
}

fn mulh(builder: &mut LiftBuilder<'_>, dst: &str, lhs_n: &str, rhs_n: &str, lhs_s: bool, rhs_s: bool) {
    let lhs = read_x(builder, lhs_n, GPR);
    let rhs = read_x(builder, rhs_n, GPR);
    let wide = IrType::I128;
    let a = if lhs_s {
        builder.emit(wide, IrOp::Sext { value: lhs, to: wide })
    } else {
        builder.emit(wide, IrOp::Zext { value: lhs, to: wide })
    };
    let b = if rhs_s {
        builder.emit(wide, IrOp::Sext { value: rhs, to: wide })
    } else {
        builder.emit(wide, IrOp::Zext { value: rhs, to: wide })
    };
    let p = builder.emit(wide, IrOp::Mul { lhs: a, rhs: b });
    let hi = builder.emit(
        GPR,
        IrOp::ExtractBits {
            value: p,
            lsb: 64,
            width: 64,
        },
    );
    write_x(builder, dst, GPR, hi);
}

fn emit_slt(builder: &mut LiftBuilder<'_>, stem: &str, a: &str, b: &str, c: &str) {
    let (lhs, rhs, pred) = match stem {
        "seqz" => (
            read_x(builder, b, GPR),
            builder.const_u(0, GPR),
            IrPred::Eq,
        ),
        "snez" => (
            read_x(builder, b, GPR),
            builder.const_u(0, GPR),
            IrPred::Ne,
        ),
        "sltz" => (
            read_x(builder, b, GPR),
            builder.const_u(0, GPR),
            IrPred::Lt,
        ),
        "sgtz" => (
            read_x(builder, b, GPR),
            builder.const_u(0, GPR),
            IrPred::Gt,
        ),
        "slti" => (
            read_x(builder, b, GPR),
            builder.const_u(parse_imm(c) as u64, GPR),
            IrPred::Lt,
        ),
        "sltiu" => (
            read_x(builder, b, GPR),
            builder.const_u(parse_imm(c) as u64, GPR),
            IrPred::Ult,
        ),
        "sltu" => (read_x(builder, b, GPR), read_x(builder, c, GPR), IrPred::Ult),
        _ => (read_x(builder, b, GPR), read_x(builder, c, GPR), IrPred::Lt),
    };
    // RISC-V has no condition flags; emit a direct compare into the GPR.
    let bit = builder.emit(IrType::Bool, IrOp::ICmp { pred, lhs, rhs });
    let v = builder.emit(GPR, IrOp::Zext { value: bit, to: GPR });
    write_x(builder, a, GPR, v);
}

fn emit_load(builder: &mut LiftBuilder<'_>, stem: &str, dst: &str, mem: &str, fp: bool) {
    let (off, base) = parse_mem(mem).unwrap_or((0, "sp".into()));
    let addr = addr_of(builder, &base, off);
    if fp {
        let ty = if stem.contains("ld") { IrType::F64 } else { IrType::F32 };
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
    let (bits, signed, _) = load_width(stem);
    let narrow = IrType::from_bits(bits, signed);
    let v = builder.emit(
        narrow,
        IrOp::Load {
            addr,
            shape: MemShape::Scalar { bits },
        },
    );
    let wide = if bits < 64 {
        if signed {
            builder.emit(GPR, IrOp::Sext { value: v, to: GPR })
        } else {
            builder.emit(IrType::U64, IrOp::Zext { value: v, to: IrType::U64 })
        }
    } else {
        v
    };
    write_x(builder, dst, GPR, wide);
}

fn emit_store(builder: &mut LiftBuilder<'_>, stem: &str, src: &str, mem: &str, fp: bool) {
    let (off, base) = parse_mem(mem).unwrap_or((0, "sp".into()));
    let addr = addr_of(builder, &base, off);
    if fp {
        let ty = if stem.contains("sd") { IrType::F64 } else { IrType::F32 };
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
    let (bits, _) = store_width(stem);
    let val = read_x(builder, src, GPR);
    builder.emit(
        IrType::Void,
        IrOp::Store {
            addr,
            value: val,
            shape: MemShape::Scalar { bits },
        },
    );
}

fn emit_branch(builder: &mut LiftBuilder<'_>, m: &str, a: &str, b: &str) {
    let stem = strip_c(m);
    if matches!(stem, "j" | "jr" | "jal" | "jalr") {
        return;
    }
    let zero = builder.const_u(0, GPR);
    let (lhs, rhs, pred) = match stem {
        "beqz" => (read_x(builder, a, GPR), zero, IrPred::Eq),
        "bnez" => (read_x(builder, a, GPR), zero, IrPred::Ne),
        "blez" => (read_x(builder, a, GPR), zero, IrPred::Le),
        "bgez" => (read_x(builder, a, GPR), zero, IrPred::Ge),
        "bltz" => (read_x(builder, a, GPR), zero, IrPred::Lt),
        "bgtz" => (read_x(builder, a, GPR), zero, IrPred::Gt),
        "beq" => (read_x(builder, a, GPR), read_x(builder, b, GPR), IrPred::Eq),
        "bne" => (read_x(builder, a, GPR), read_x(builder, b, GPR), IrPred::Ne),
        "blt" => (read_x(builder, a, GPR), read_x(builder, b, GPR), IrPred::Lt),
        "bge" => (read_x(builder, a, GPR), read_x(builder, b, GPR), IrPred::Ge),
        "bltu" => (read_x(builder, a, GPR), read_x(builder, b, GPR), IrPred::Ult),
        "bgeu" => (read_x(builder, a, GPR), read_x(builder, b, GPR), IrPred::Uge),
        _ => return,
    };
    // RISC-V has no flags; emit ICmp only so structured branches print the compare.
    let _ = builder.emit(IrType::Bool, IrOp::ICmp { pred, lhs, rhs });
}

fn emit_csr(builder: &mut LiftBuilder<'_>, stem: &str, a: &str, b: &str, c: &str) {
    match stem {
        "csrr" => {
            let v = builder.emit(
                GPR,
                IrOp::System {
                    op: SystemOp::Mrs {
                        sysreg: b.to_string(),
                    },
                    args: Vec::new(),
                },
            );
            write_x(builder, a, GPR, v);
        }
        "csrw" => {
            let val = read_x(builder, b, GPR);
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Msr {
                        sysreg: a.to_string(),
                    },
                    args: vec![val],
                },
            );
        }
        "csrwi" => {
            let val = builder.const_u(parse_imm(b) as u64, GPR);
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Msr {
                        sysreg: a.to_string(),
                    },
                    args: vec![val],
                },
            );
        }
        "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" => {
            let old = builder.emit(
                GPR,
                IrOp::System {
                    op: SystemOp::Mrs {
                        sysreg: b.to_string(),
                    },
                    args: Vec::new(),
                },
            );
            write_x(builder, a, GPR, old);
            let incoming = if stem.ends_with('i') {
                builder.const_u(parse_imm(c) as u64, GPR)
            } else {
                read_x(builder, c, GPR)
            };
            let written = match stem {
                "csrrs" | "csrrsi" => builder.emit(
                    GPR,
                    IrOp::Or {
                        lhs: old,
                        rhs: incoming,
                    },
                ),
                "csrrc" | "csrrci" => {
                    let n = builder.emit(GPR, IrOp::Not { value: incoming });
                    builder.emit(GPR, IrOp::And { lhs: old, rhs: n })
                }
                _ => incoming,
            };
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Msr {
                        sysreg: b.to_string(),
                    },
                    args: vec![written],
                },
            );
        }
        _ => {}
    }
}

fn emit_amo(builder: &mut LiftBuilder<'_>, stem: &str, a: &str, b: &str, c: &str) {
    let bits = if stem.contains(".d") { 64 } else { 32 };
    let is_lr = stem.starts_with("lr.");
    let addr = if is_lr {
        addr_operand(builder, b)
    } else {
        addr_operand(builder, c)
    };
    let mut values = Vec::new();
    if !is_lr {
        values.push(read_x(builder, b, GPR));
    }
    let op = if stem.starts_with("lr.") {
        AtomicOp::Ldxr
    } else if stem.starts_with("sc.") {
        AtomicOp::Stxr
    } else if stem.contains("swap") {
        AtomicOp::Swp
    } else if stem.contains("xor") {
        AtomicOp::LdEor
    } else if stem.contains("and") {
        // AMOAND = mem & rs2. LdClr is mem & ~val, so invert rs2.
        let inv = builder.emit(GPR, IrOp::Not { value: values[0] });
        values[0] = inv;
        AtomicOp::LdClr
    } else if stem.contains("or") {
        AtomicOp::LdSet
    } else if stem.contains("minu") {
        AtomicOp::LdUmin
    } else if stem.contains("maxu") {
        AtomicOp::LdUmax
    } else if stem.contains("min") {
        AtomicOp::LdSmin
    } else if stem.contains("max") {
        AtomicOp::LdSmax
    } else {
        AtomicOp::LdAdd
    };
    let v = builder.emit(
        GPR,
        IrOp::Atomic {
            op,
            addr,
            values,
            bits,
        },
    );
    write_x(builder, a, GPR, v);
}

fn emit_fp(builder: &mut LiftBuilder<'_>, stem: &str, a: &str, b: &str, c: &str, d: &str) {
    let ty = fp_ty(stem);
    if stem.starts_with("flw") || stem.starts_with("fld") {
        emit_load(builder, stem, a, b, true);
        return;
    }
    if stem.starts_with("fsw") || stem.starts_with("fsd") {
        emit_store(builder, stem, a, b, true);
        return;
    }
    if stem.starts_with("fmadd")
        || stem.starts_with("fmsub")
        || stem.starts_with("fnmadd")
        || stem.starts_with("fnmsub")
    {
        let x = builder.read(b, ty);
        let y = builder.read(c, ty);
        let z = builder.read(d, ty);
        let op = if stem.starts_with("fmadd") {
            IrOp::FMadd { a: x, b: y, c: z }
        } else if stem.starts_with("fmsub") {
            IrOp::FMsub { a: x, b: y, c: z }
        } else if stem.starts_with("fnmadd") {
            IrOp::FNmadd { a: x, b: y, c: z }
        } else {
            IrOp::FNmsub { a: x, b: y, c: z }
        };
        let v = builder.emit(ty, op);
        builder.write(a, ty, v);
        return;
    }
    if stem.starts_with("fadd")
        || stem.starts_with("fsub")
        || stem.starts_with("fmul")
        || stem.starts_with("fdiv")
        || stem.starts_with("fmin")
        || stem.starts_with("fmax")
    {
        let lhs = builder.read(b, ty);
        let rhs = builder.read(c, ty);
        let op = if stem.starts_with("fadd") {
            IrOp::FAdd { lhs, rhs }
        } else if stem.starts_with("fsub") {
            IrOp::FSub { lhs, rhs }
        } else if stem.starts_with("fmul") {
            IrOp::FMul { lhs, rhs }
        } else if stem.starts_with("fdiv") {
            IrOp::FDiv { lhs, rhs }
        } else if stem.starts_with("fmin") {
            // The F extension's FMIN/FMAX are the number forms: a NaN operand
            // is ignored and the numeric operand is the result.
            IrOp::FMinNm { lhs, rhs }
        } else {
            IrOp::FMaxNm { lhs, rhs }
        };
        let v = builder.emit(ty, op);
        builder.write(a, ty, v);
        return;
    }
    if stem.starts_with("fsqrt") {
        let src = builder.read(b, ty);
        let v = builder.emit(ty, IrOp::FSqrt { value: src });
        builder.write(a, ty, v);
        return;
    }
    if stem.starts_with("fsgnj") {
        let lhs = builder.read(b, ty);
        let rhs = builder.read(if c.is_empty() { b } else { c }, ty);
        if b == c || c.is_empty() {
            let v = if stem.starts_with("fsgnjn") {
                builder.emit(ty, IrOp::FNeg { value: lhs })
            } else if stem.starts_with("fsgnjx") {
                builder.emit(ty, IrOp::FAbs { value: lhs })
            } else {
                lhs
            };
            builder.write(a, ty, v);
            return;
        }
        let v = builder.emit(
            ty,
            IrOp::Intrinsic {
                name: stem.to_string(),
                args: vec![lhs, rhs],
                ty,
            },
        );
        builder.write(a, ty, v);
        return;
    }
    if stem.starts_with("feq") || stem.starts_with("flt") || stem.starts_with("fle") {
        let lhs = builder.read(b, ty);
        let rhs = builder.read(c, ty);
        let pred = if stem.starts_with("feq") {
            IrPred::Eq
        } else if stem.starts_with("flt") {
            IrPred::Lt
        } else {
            IrPred::Le
        };
        let bit = builder.emit(IrType::Bool, IrOp::ICmp { pred, lhs, rhs });
        let v = builder.emit(GPR, IrOp::Zext { value: bit, to: GPR });
        write_x(builder, a, GPR, v);
        return;
    }
    if stem.starts_with("fclass") {
        let src = builder.read(b, ty);
        let v = builder.emit(
            GPR,
            IrOp::Intrinsic {
                name: stem.to_string(),
                args: vec![src],
                ty: GPR,
            },
        );
        write_x(builder, a, GPR, v);
        return;
    }
    if stem.starts_with("fmv") {
        emit_fmv(builder, stem, a, b, ty);
        return;
    }
    if stem.starts_with("fcvt") {
        emit_fcvt(builder, stem, a, b);
        return;
    }
    let mut args = Vec::new();
    for s in [b, c, d] {
        if s.is_empty() {
            continue;
        }
        if is_freg(s) {
            args.push(builder.read(s, ty));
        } else {
            args.push(read_val(builder, s, GPR));
        }
    }
    let dst_ty = if is_freg(a) { ty } else { GPR };
    let v = builder.emit(
        dst_ty,
        IrOp::Intrinsic {
            name: stem.to_string(),
            args,
            ty: dst_ty,
        },
    );
    if is_freg(a) {
        builder.write(a, dst_ty, v);
    } else {
        write_x(builder, a, GPR, v);
    }
}

fn emit_fmv(builder: &mut LiftBuilder<'_>, stem: &str, a: &str, b: &str, ty: IrType) {
    if stem.contains("x.w") {
        let src = builder.read(b, IrType::F32);
        let bits = builder.emit(
            IrType::I32,
            IrOp::Bitcast {
                value: src,
                to: IrType::I32,
            },
        );
        let v = builder.emit(GPR, IrOp::Sext { value: bits, to: GPR });
        write_x(builder, a, GPR, v);
    } else if stem.contains("w.x") {
        let src = read_x(builder, b, GPR);
        let lo = builder.emit(
            IrType::I32,
            IrOp::Trunc {
                value: src,
                to: IrType::I32,
            },
        );
        let v = builder.emit(
            IrType::F32,
            IrOp::Bitcast {
                value: lo,
                to: IrType::F32,
            },
        );
        builder.write(a, IrType::F32, v);
    } else if stem.contains("x.d") {
        let src = builder.read(b, IrType::F64);
        let v = builder.emit(
            GPR,
            IrOp::Bitcast {
                value: src,
                to: GPR,
            },
        );
        write_x(builder, a, GPR, v);
    } else if stem.contains("d.x") {
        let src = read_x(builder, b, GPR);
        let v = builder.emit(
            IrType::F64,
            IrOp::Bitcast {
                value: src,
                to: IrType::F64,
            },
        );
        builder.write(a, IrType::F64, v);
    } else {
        let src = builder.read(b, ty);
        builder.write(a, ty, src);
    }
}

fn emit_fcvt(builder: &mut LiftBuilder<'_>, stem: &str, a: &str, b: &str) {
    // fcvt.<dst>.<src>  e.g. fcvt.w.s, fcvt.s.d, fcvt.d.l
    let rest = stem.strip_prefix("fcvt.").unwrap_or(stem);
    let (dst_s, src_s) = rest.split_once('.').unwrap_or((rest, ""));
    let to = match dst_s {
        "w" | "wu" => IrType::I32,
        "l" | "lu" => IrType::I64,
        "s" => IrType::F32,
        "d" => IrType::F64,
        _ => IrType::F64,
    };
    let from = match src_s {
        "w" | "wu" => IrType::I32,
        "l" | "lu" => IrType::I64,
        "s" => IrType::F32,
        "d" => IrType::F64,
        _ => fp_ty(stem),
    };
    let signed = !dst_s.ends_with('u') && !src_s.ends_with('u');
    let src = if from.is_float() {
        builder.read(b, from)
    } else {
        let wide = read_x(builder, b, GPR);
        if from == IrType::I32 {
            builder.emit(
                IrType::I32,
                IrOp::Trunc {
                    value: wide,
                    to: IrType::I32,
                },
            )
        } else {
            wide
        }
    };
    let conv = builder.emit(
        to,
        IrOp::FConvert {
            value: src,
            to,
            signed,
            round: RoundMode::Current,
        },
    );
    if to.is_float() {
        builder.write(a, to, conv);
    } else if to == IrType::I32 {
        let v = builder.emit(GPR, IrOp::Sext { value: conv, to: GPR });
        write_x(builder, a, GPR, v);
    } else {
        write_x(builder, a, GPR, conv);
    }
}

fn emit_intrinsic(builder: &mut LiftBuilder<'_>, m: &str, ops: &[String]) {
    let mut args = Vec::new();
    for o in ops.iter().skip(1) {
        if let Some((off, base)) = parse_mem(o) {
            args.push(addr_of(builder, &base, off));
        } else if looks_imm(o) {
            args.push(builder.const_u(parse_imm(o) as u64, GPR));
        } else if is_freg(o) {
            args.push(builder.read(o, IrType::F64));
        } else {
            args.push(read_x(builder, o, GPR));
        }
    }
    let dst = ops.first().map(String::as_str).unwrap_or("");
    let ty = if is_freg(dst) { IrType::F64 } else { GPR };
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
            write_x(builder, dst, GPR, v);
        }
    }
}
