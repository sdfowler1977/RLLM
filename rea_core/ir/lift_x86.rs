//! x86-64 instruction lifting into typed IR and claim text for certify_pseudo_code.

use super::ssa::LiftBuilder;
use super::types::{
    CompareKind, IrOp, IrPred, IrType, MemShape, RoundMode, ValueId, VecBinOp, VecLane, VecPermuteOp,
    VecUnaryOp,
};

/// Shared instruction view used by architecture lifters (avoids depending on analysis internals).
#[derive(Clone, Debug)]
pub struct LiftInsn {
    pub address: u64,
    pub mnemonic: String,
    pub operands: Vec<String>,
    pub text: String,
    pub bytes: Vec<u8>,
    pub is_return: bool,
    pub is_call: bool,
    pub call_target: Option<u64>,
    pub is_branch: bool,
    pub branch_conditional: bool,
    pub branch_target: Option<u64>,
    pub is_terminal: bool,
    pub switch_targets: Vec<(usize, u64)>,
    pub switch_index: Option<String>,
    /// MIPS-style delay slot follows this instruction.
    pub has_delay_slot: bool,
    /// MIPS branch-likely: delay slot annulled when not taken.
    pub branch_likely: bool,
}

fn memory(value: &str) -> bool {
    value.contains('[') && value.contains(']')
}

fn assignment(dst: &str, src: &str) -> String {
    if memory(dst) {
        format!("store({dst}, {src});")
    } else {
        format!("{dst} = {src};")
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

fn pred_expr(pred: IrPred) -> String {
    pred.flags_expr()
}

fn reg_ty(name: &str) -> IrType {
    let n = name.trim().to_ascii_lowercase();
    if n.starts_with("xmm") || n.starts_with("ymm") || n.starts_with("zmm") {
        return IrType::Vec128 {
            lane: VecLane::F32,
            count: 4,
        };
    }
    if n.starts_with('s') && n.len() <= 3 {
        return IrType::F32;
    }
    if matches!(
        n.as_str(),
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
            | "r8" | "r9" | "r10" | "r11" | "r12" | "r13" | "r14" | "r15"
    ) {
        return IrType::U64;
    }
    if matches!(
        n.as_str(),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
            | "r8d" | "r9d" | "r10d" | "r11d" | "r12d" | "r13d" | "r14d" | "r15d"
    ) {
        return IrType::U32;
    }
    if matches!(
        n.as_str(),
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp"
            | "r8w" | "r9w" | "r10w" | "r11w" | "r12w" | "r13w" | "r14w" | "r15w"
    ) {
        return IrType::U16;
    }
    if matches!(
        n.as_str(),
        "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl"
            | "r8b" | "r9b" | "r10b" | "r11b" | "r12b" | "r13b" | "r14b" | "r15b"
            | "ah" | "bh" | "ch" | "dh"
    ) {
        return IrType::U8;
    }
    IrType::Unknown
}

/// Emit certify-compatible claim statements for one x86/A64-shared mnemonic surface.
pub fn lift_claims(insn: &LiftInsn) -> Vec<String> {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    let operands = operands_of(insn);
    let op = |i: usize| operands.get(i).map(|v| v.trim()).unwrap_or("");
    let a = op(0);
    let b = op(1);
    let c = op(2);

    if insn.is_return {
        // Prefer a concrete return register when present in the text/operands.
        let ret = ["rax", "eax", "ax", "al", "xmm0", "x0", "w0", "a0", "fa0", "$v0", "$f0"]
            .into_iter()
            .find(|r| {
                operands.iter().any(|o| o.eq_ignore_ascii_case(r))
                    || insn.text.to_ascii_lowercase().contains(r)
            })
            .unwrap_or("return_value");
        return vec![format!("return {ret};")];
    }
    if insn.is_call {
        return match insn.call_target {
            Some(t) => vec![format!("call sub_{t:x}();")],
            None => vec![format!("call_indirect({});", a)],
        };
    }
    if insn.is_branch {
        if insn.branch_conditional {
            let cond = branch_condition(&mnemonic, &operands);
            return match insn.branch_target {
                Some(t) => vec![format!("if ({cond}) {{ goto label_{t:x}; }}")],
                None => vec![format!("if ({cond}) {{ goto_indirect({a}); }}")],
            };
        }
        return match insn.branch_target {
            Some(t) => vec![format!("goto label_{t:x};")],
            None => vec![format!("goto_indirect({a});")],
        };
    }
    if insn.is_terminal {
        return vec![format!("trap(\"{mnemonic}\");")];
    }

    let binary = |operator: &str| -> String {
        if a.is_empty() || b.is_empty() {
            return format!("effect_unknown(\"{mnemonic}\", [{}]);", operands.join(", "));
        }
        let (left, right) = if c.is_empty() { (a, b) } else { (b, c) };
        let expression = format!("{left} {operator} {right}");
        let mut lines = vec![assignment(a, &expression)];
        if mnemonic.ends_with('s')
            || matches!(mnemonic.as_str(), "cmp" | "cmn" | "test" | "tst")
        {
            // Flag updates for arithmetic are emitted as separate statements by callers
            // that need them; binary form keeps assignment only for non-flag ops.
            let _ = expression;
        }
        if mnemonic.ends_with('s') && matches!(mnemonic.as_str(), "adds" | "subs" | "ands") {
            lines.push(format!(
                "condition_flags = flags_after({}, {});",
                mnemonic,
                format!("{} {} {}", left, operator, right)
            ));
        }
        lines.join(" ")
    };

    // setcc family
    if let Some(pred) = IrPred::from_setcc(&mnemonic) {
        if a.is_empty() {
            return vec![format!("effect_unknown(\"{mnemonic}\", [{}]);", operands.join(", "))];
        }
        let cond = pred_expr(pred);
        return vec![format!("{a} = {cond} ? 1 : 0;")];
    }

    // cmovcc family
    if mnemonic.starts_with("cmov") {
        if let Some(pred) = IrPred::from_cmov(&mnemonic) {
            if a.is_empty() || b.is_empty() {
                return vec![format!("effect_unknown(\"{mnemonic}\", [{}]);", operands.join(", "))];
            }
            let cond = pred_expr(pred);
            return vec![format!("{a} = {cond} ? {b} : {a};")];
        }
    }

    match mnemonic.as_str() {
        "nop" | "bti" | "hint" | "yield" | "wfe" | "wfi" | "sevl" | "endbr64" | "endbr32" => {
            vec![";".into()]
        }
        "mov" | "movabs" | "movs" | "movz" if !a.is_empty() && !b.is_empty() => {
            vec![assignment(a, b)]
        }
        "movzx" | "movsx" | "movsxd" if !a.is_empty() && !b.is_empty() => vec![assignment(
            a,
            &format!(
                "{}extend({})",
                if mnemonic == "movzx" { "zero_" } else { "sign_" },
                b
            ),
        )],
        "movk" if !a.is_empty() && !b.is_empty() => {
            vec![format!("{a} = insert_immediate({a}, {b});")]
        }
        "lea" | "adr" | "adrp" if !a.is_empty() && !b.is_empty() => {
            vec![assignment(a, &format!("address_of({b})"))]
        }
        "add" | "adds" | "adc" | "adcs" => vec![binary("+")],
        "sub" | "subs" | "sbc" | "sbcs" => vec![binary("-")],
        "and" | "ands" => vec![binary("&")],
        "or" | "orr" => vec![binary("|")],
        "xor" | "eor" => {
            if !c.is_empty() {
                vec![binary("^")]
            } else if a == b {
                // xor reg, reg → clear
                vec![assignment(a, "0")]
            } else {
                vec![binary("^")]
            }
        }
        "mul" | "imul" => {
            if operands.len() >= 3 {
                vec![assignment(a, &format!("{b} * {c}"))]
            } else if operands.len() == 2 {
                vec![assignment(a, &format!("{a} * {b}"))]
            } else {
                vec![format!("rdx:rax = rax * {a};")]
            }
        }
        "div" | "idiv" => {
            if operands.len() == 1 {
                vec![format!("rax = rdx:rax / {a}; rdx = rdx:rax % {a};")]
            } else {
                vec![assignment(
                    a,
                    &format!("{} / {}", if c.is_empty() { a } else { b }, if c.is_empty() { b } else { c }),
                )]
            }
        }
        "udiv" | "sdiv" => vec![assignment(
            a,
            &format!("{} / {}", if c.is_empty() { a } else { b }, if c.is_empty() { b } else { c }),
        )],
        "madd" => vec![assignment(a, &format!("{b} * {c} + {}", op(3)))],
        "msub" => vec![assignment(a, &format!("{} - ({b} * {c})", op(3)))],
        "lsl" | "lsr" | "asr" | "shl" | "shr" | "sar" => {
            let op_tok = match mnemonic.as_str() {
                "lsl" | "shl" => "<<",
                "lsr" | "shr" => ">>",
                _ => ">>>",
            };
            vec![assignment(
                a,
                &format!(
                    "{} {} {}",
                    if c.is_empty() { a } else { b },
                    op_tok,
                    if c.is_empty() { b } else { c }
                ),
            )]
        }
        "rol" => vec![assignment(a, &format!("rol({a}, {b})"))],
        "ror" => vec![assignment(a, &format!("ror({a}, {b})"))],
        "rcl" => vec![assignment(a, &format!("rcl({a}, {b})"))],
        "rcr" => vec![assignment(a, &format!("rcr({a}, {b})"))],
        "shld" => vec![assignment(a, &format!("shld({a}, {b}, {c})"))],
        "shrd" => vec![assignment(a, &format!("shrd({a}, {b}, {c})"))],
        "cmp" | "cmn" | "test" | "tst" => {
            vec![format!("condition_flags = compare({a}, {b});")]
        }
        "inc" => vec![assignment(a, &format!("{a} + 1"))],
        "dec" => vec![assignment(a, &format!("{a} - 1"))],
        "neg" => vec![assignment(a, &format!("-({a})"))],
        "not" => vec![assignment(a, &format!("~({a})"))],
        "push" => vec![format!("stack_push({a});")],
        "pop" => vec![assignment(a, "stack_pop()")],
        "leave" => vec!["stack_frame_leave();".into()],
        "cbw" => vec!["ax = sign_extend(al);".into()],
        "cwde" => vec!["eax = sign_extend(ax);".into()],
        "cdqe" => vec!["rax = sign_extend(eax);".into()],
        "cwd" => vec!["dx = sign_extend_hi(ax);".into()],
        "cdq" => vec!["edx = sign_extend_hi(eax);".into()],
        "cqo" => vec!["rdx = sign_extend_hi(rax);".into()],
        "bswap" => vec![assignment(a, &format!("bswap({a})"))],
        "xchg" => vec![format!("xchg({a}, {b});")],
        "xadd" => vec![format!("{b} = {a}; {a} = {a} + {b};")],
        "cmpxchg" => vec![format!(
            "if (rax == {a}) {{ {a} = {b}; }} else {{ rax = {a}; }}"
        )],
        "bsf" | "tzcnt" => vec![assignment(a, &format!("tzcnt({b})"))],
        "bsr" => vec![assignment(a, &format!("bsr({b})"))],
        "lzcnt" => vec![assignment(a, &format!("lzcnt({b})"))],
        "popcnt" => vec![assignment(a, &format!("popcnt({b})"))],
        "bt" => vec![format!("condition_flags = bit_test({a}, {b});")],
        "bts" => vec![format!("{a} = bit_set({a}, {b}); condition_flags = bit_test({a}, {b});")],
        "btr" => vec![format!("{a} = bit_reset({a}, {b}); condition_flags = bit_test({a}, {b});")],
        "btc" => vec![format!("{a} = bit_complement({a}, {b}); condition_flags = bit_test({a}, {b});")],
        "movsb" | "movsw" | "movsd" | "movsq" if operands.is_empty() || mnemonic != "movsd" => {
            // bare string movs*
            vec![format!("string_movs(\"{mnemonic}\");")]
        }
        "stosb" | "stosw" | "stosd" | "stosq" => vec![format!("string_stos(\"{mnemonic}\");")],
        "lodsb" | "lodsw" | "lodsd" | "lodsq" => vec![format!("string_lods(\"{mnemonic}\");")],
        "cmpsb" | "cmpsw" | "cmpsd" | "cmpsq" => vec![format!("string_cmps(\"{mnemonic}\");")],
        "scasb" | "scasw" | "scasd" | "scasq" => vec![format!("string_scas(\"{mnemonic}\");")],
        "rep" | "repe" | "repz" | "repne" | "repnz" => {
            vec![format!("rep_prefix(\"{mnemonic}\", [{}]);", operands.join(", "))]
        }
        // SSE / AVX scalar & packed moves
        "movss" | "movsd" | "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu"
        | "movd" | "movq" | "vmovss" | "vmovsd" | "vmovaps" | "vmovups" | "vmovapd" | "vmovupd"
        | "vmovdqa" | "vmovdqu" | "vmovd" | "vmovq"
            if !a.is_empty() && !b.is_empty() =>
        {
            vec![assignment(a, b)]
        }
        m if is_sse_binary(m) => {
            let op_tok = sse_binop(m);
            if operands.len() >= 3 {
                vec![assignment(a, &format!("{op_tok}({b}, {c})"))]
            } else {
                vec![assignment(a, &format!("{op_tok}({a}, {b})"))]
            }
        }
        "ucomiss" | "ucomisd" | "comiss" | "comisd" | "vucomiss" | "vucomisd" | "vcomiss"
        | "vcomisd" => vec![format!("condition_flags = compare({a}, {b});")],
        m if m.starts_with("cvt") || m.starts_with("vcvt") => {
            vec![assignment(a, &format!("{mnemonic}({b})"))]
        }
        "pxor" | "por" | "pand" | "pandn" | "xorps" | "xorpd" | "andps" | "andpd" | "orps"
        | "orpd" | "andnps" | "andnpd" | "vpxor" | "vpor" | "vpand" | "vpandn" | "vxorps"
        | "vxorpd" | "vandps" | "vandpd" | "vorps" | "vorpd" => {
            let op_tok = match mnemonic.as_str() {
                "pxor" | "xorps" | "xorpd" | "vpxor" | "vxorps" | "vxorpd" => "^",
                "por" | "orps" | "orpd" | "vpor" | "vorps" | "vorpd" => "|",
                "pand" | "andps" | "andpd" | "vpand" | "vandps" | "vandpd" => "&",
                _ => "andn",
            };
            if op_tok == "andn" {
                vec![assignment(a, &format!("andn({a}, {b})"))]
            } else if operands.len() >= 3 {
                vec![assignment(a, &format!("{b} {op_tok} {c}"))]
            } else {
                vec![assignment(a, &format!("{a} {op_tok} {b}"))]
            }
        }
        m if m.starts_with("padd")
            || m.starts_with("psub")
            || m.starts_with("pmul")
            || m.starts_with("vpadd")
            || m.starts_with("vpsub")
            || m.starts_with("vpmul") =>
        {
            let op_tok = if m.contains("sub") { "-" } else if m.contains("mul") { "*" } else { "+" };
            if operands.len() >= 3 {
                vec![assignment(a, &format!("{b} {op_tok} {c}"))]
            } else {
                vec![assignment(a, &format!("{a} {op_tok} {b}"))]
            }
        }
        m if m.starts_with("pcmpeq")
            || m.starts_with("pcmpgt")
            || m.starts_with("vpcmpeq")
            || m.starts_with("vpcmpgt") =>
        {
            vec![assignment(a, &format!("{mnemonic}({a}, {b})"))]
        }
        m if m.starts_with("psll")
            || m.starts_with("psrl")
            || m.starts_with("psra")
            || m.starts_with("vpsll")
            || m.starts_with("vpsrl")
            || m.starts_with("vpsra") =>
        {
            let op_tok = if m.contains("sll") {
                "<<"
            } else if m.contains("sra") {
                ">>>"
            } else {
                ">>"
            };
            vec![assignment(a, &format!("{a} {op_tok} {b}"))]
        }
        m if m.starts_with("pshuf")
            || m.starts_with("punpck")
            || m.starts_with("shuf")
            || m.starts_with("vpshuf")
            || m.starts_with("vpunpck")
            || m.starts_with("vshuf") =>
        {
            vec![assignment(a, &format!("{mnemonic}({})", operands.join(", ")))]
        }
        // x87
        "fld" | "fld1" | "fldz" | "fldl2e" | "fldl2t" | "fldlg2" | "fldln2" | "fldpi" => {
            vec![format!("x87_push({});", if a.is_empty() { "const" } else { a })]
        }
        "fst" | "fstp" => vec![assignment(a, "x87_st0")],
        "fadd" | "faddp" | "fiadd" => vec![format!("x87_st0 = x87_st0 + {};", if a.is_empty() { "st1" } else { a })],
        "fsub" | "fsubp" | "fisub" | "fsubr" | "fsubrp" | "fisubr" => {
            vec![format!("x87_st0 = x87_st0 - {};", if a.is_empty() { "st1" } else { a })]
        }
        "fmul" | "fmulp" | "fimul" => {
            vec![format!("x87_st0 = x87_st0 * {};", if a.is_empty() { "st1" } else { a })]
        }
        "fdiv" | "fdivp" | "fidiv" | "fdivr" | "fdivrp" | "fidivr" => {
            vec![format!("x87_st0 = x87_st0 / {};", if a.is_empty() { "st1" } else { a })]
        }
        "fcom" | "fcomp" | "fcompp" | "fucom" | "fucomp" | "fucompp" | "fcomi" | "fcomip"
        | "fucomi" | "fucomip" => vec![format!("condition_flags = compare(x87_st0, {});", if a.is_empty() { "st1" } else { a })],
        "svc" | "hvc" | "smc" | "swi" => {
            vec![format!("system_service({});", operands.join(", "))]
        }
        "syscall" | "sysenter" | "int" | "int3" => {
            vec![format!(
                "software_interrupt(\"{mnemonic}\", [{}]);",
                operands.join(", ")
            )]
        }
        "csel" | "csinc" | "csinv" | "csneg" if operands.len() >= 4 => {
            vec![format!("{a} = select({}, {b}, {c});", op(3))]
        }
        "cset" | "csetm" if operands.len() >= 2 => {
            let one = if mnemonic == "csetm" { "all_ones" } else { "1" };
            vec![format!("{a} = {} ? {one} : 0;", op(1))]
        }
        "ldr" | "ldrb" | "ldrh" | "ldrsw" | "ldur" | "ldurb" | "ldurh" | "ldnp" | "ldar"
        | "ldarb" | "ldarh" | "ldaxr" | "ldxr"
            if !a.is_empty() && !b.is_empty() =>
        {
            vec![assignment(
                a,
                &format!(
                    "load{}({})",
                    if mnemonic.contains('b') {
                        "8"
                    } else if mnemonic.contains('h') {
                        "16"
                    } else {
                        ""
                    },
                    b
                ),
            )]
        }
        "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stnp" | "stlr" | "stlrb"
        | "stlrh" | "stlxr" | "stxr"
            if !a.is_empty() && !b.is_empty() =>
        {
            vec![format!(
                "store{}({}, {});",
                if mnemonic.contains('b') {
                    "8"
                } else if mnemonic.contains('h') {
                    "16"
                } else {
                    ""
                },
                b,
                a
            )]
        }
        "stp" if !a.is_empty() && !b.is_empty() => {
            vec![format!("store_pair({}, {}, {});", c, a, b)]
        }
        "ldp" if !a.is_empty() && !b.is_empty() => {
            vec![format!("({}, {}) = load_pair({});", a, b, c)]
        }
        _ => {
            // Broad catch for remaining SSE/AVX v* forms already handled above.
            if mnemonic.starts_with('v') && operands.len() >= 2 {
                return vec![assignment(a, &format!("{mnemonic}({})", operands[1..].join(", ")))];
            }
            vec![format!(
                "effect_unknown(\"{mnemonic}\", [{}]);",
                operands.join(", ")
            )]
        }
    }
}

fn is_sse_binary(m: &str) -> bool {
    let stems = [
        "addss", "addsd", "addps", "addpd", "subss", "subsd", "subps", "subpd", "mulss", "mulsd",
        "mulps", "mulpd", "divss", "divsd", "divps", "divpd", "sqrtss", "sqrtsd", "sqrtps", "sqrtpd",
        "minss", "minsd", "minps", "minpd", "maxss", "maxsd", "maxps", "maxpd", "vaddss", "vaddsd",
        "vaddps", "vaddpd", "vsubss", "vsubsd", "vsubps", "vsubpd", "vmulss", "vmulsd", "vmulps",
        "vmulpd", "vdivss", "vdivsd", "vdivps", "vdivpd", "vsqrtss", "vsqrtsd", "vsqrtps", "vsqrtpd",
        "vminss", "vminsd", "vminps", "vminpd", "vmaxss", "vmaxsd", "vmaxps", "vmaxpd",
    ];
    stems.contains(&m)
}

fn sse_binop(m: &str) -> &'static str {
    if m.contains("add") {
        "fadd"
    } else if m.contains("sub") {
        "fsub"
    } else if m.contains("mul") {
        "fmul"
    } else if m.contains("div") {
        "fdiv"
    } else if m.contains("sqrt") {
        "fsqrt"
    } else if m.contains("min") {
        "fmin"
    } else {
        "fmax"
    }
}

/// Map a conditional-branch mnemonic to its typed IR predicate.
pub fn branch_pred(mnemonic: &str) -> Option<IrPred> {
    let m = mnemonic.to_ascii_lowercase();
    match m.as_str() {
        "je" | "jz" | "b.eq" => Some(IrPred::Eq),
        "jne" | "jnz" | "b.ne" => Some(IrPred::Ne),
        "jl" | "jnge" | "b.lt" => Some(IrPred::Lt),
        "jle" | "jng" | "b.le" => Some(IrPred::Le),
        "jg" | "jnle" | "b.gt" => Some(IrPred::Gt),
        "jge" | "jnl" | "b.ge" => Some(IrPred::Ge),
        "jb" | "jnae" | "jc" | "b.lo" | "b.cc" => Some(IrPred::Ult),
        "jbe" | "jna" | "b.ls" => Some(IrPred::Ule),
        "ja" | "jnbe" | "b.hi" => Some(IrPred::Ugt),
        "jae" | "jnb" | "jnc" | "b.hs" | "b.cs" => Some(IrPred::Uge),
        "js" | "b.mi" => Some(IrPred::S),
        "jns" | "b.pl" => Some(IrPred::Ns),
        "jo" | "b.vs" => Some(IrPred::O),
        "jno" | "b.vc" => Some(IrPred::No),
        "jp" | "jpe" => Some(IrPred::P),
        "jnp" | "jpo" => Some(IrPred::Np),
        "b.al" | "b.nv" => Some(IrPred::True),
        value if value.starts_with("b.") => {
            Some(IrPred::from_a64_cond(value.trim_start_matches("b.")))
        }
        _ => None,
    }
}

/// The flag model a conditional-branch mnemonic's own instruction set writes.
///
/// The `b.<cond>` family is AArch64's and the `j<cc>` family is x86's; both
/// name the same abstract predicate, but the carry bit the unsigned ones read
/// means the opposite thing in the two architecture models, so the expression
/// that reads it differs. The mnemonic is the architecture's own word for the
/// instruction, so it decides which model applies.
fn branch_flag_model(mnemonic: &str) -> super::flags::FlagModel {
    if mnemonic.to_ascii_lowercase().starts_with("b.") {
        super::flags::FlagModel::of(super::Arch::AArch64)
    } else {
        super::flags::FlagModel::of(super::Arch::X86_64)
    }
}

pub fn branch_condition(mnemonic: &str, operands: &[String]) -> String {
    let first = operands.first().map(String::as_str).unwrap_or("");
    let second = operands.get(1).map(String::as_str).unwrap_or("");
    if let Some(pred) = branch_pred(mnemonic) {
        return match mnemonic {
            "cbz" | "cbzw" => format!("{first} == 0"),
            "cbnz" | "cbnzw" => format!("{first} != 0"),
            "tbz" => format!("bit({first}, {second}) == 0"),
            "tbnz" => format!("bit({first}, {second}) != 0"),
            _ => pred.flags_expr_for(branch_flag_model(mnemonic)),
        };
    }
    match mnemonic {
        "cbz" | "cbzw" => format!("{first} == 0"),
        "cbnz" | "cbnzw" => format!("{first} != 0"),
        "tbz" => format!("bit({first}, {second}) == 0"),
        "tbnz" => format!("bit({first}, {second}) != 0"),
        "loop" | "loope" | "loopne" => format!("{first} != 0"),
        "jcxz" | "jecxz" | "jrcxz" => "count_register == 0".into(),
        value if value.starts_with("b.") => format!("condition_{}", value.trim_start_matches("b.")),
        _ => "condition_flags".into(),
    }
}

/// Lift one x86 instruction into SSA ops on the builder.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    let operands = operands_of(insn);
    let op = |i: usize| operands.get(i).map(|v| v.as_str()).unwrap_or("");
    let a = op(0);
    let b = op(1);
    let c = op(2);

    if insn.is_return {
        let ret = builder
            .return_value
            .or_else(|| {
                for name in ["rax", "eax", "al", "xmm0"] {
                    if builder.env.contains_key(name) {
                        return builder.env.get(name).copied();
                    }
                }
                None
            });
        builder.emit(IrType::Void, IrOp::Ret { value: ret });
        return;
    }
    if insn.is_call {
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
    if insn.is_branch {
        if insn.branch_conditional {
            let pred = branch_pred(&mnemonic).unwrap_or(IrPred::True);
            let flags = builder.ensure_flags();
            let cond = builder.emit(
                IrType::Bool,
                IrOp::SetCc { pred, flags },
            );
            let _ = (cond, insn.branch_target);
        }
        return;
    }

    if let Some(pred) = IrPred::from_setcc(&mnemonic) {
        let ty = reg_ty(a);
        let flags = builder.ensure_flags();
        let v = builder.emit(ty, IrOp::SetCc { pred, flags });
        builder.write(a, ty, v);
        return;
    }
    if mnemonic.starts_with("cmov") {
        if let Some(pred) = IrPred::from_cmov(&mnemonic) {
            let ty = reg_ty(a);
            let dst = builder.read(a, ty);
            let src = builder.read(b, ty);
            let flags = builder.ensure_flags();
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
    }

    match mnemonic.as_str() {
        "nop" | "endbr64" | "endbr32" => {}
        "mov" | "movabs" | "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu"
        | "movss" | "movsd" | "movd" | "movq" => {
            if memory(a) {
                let ty = reg_ty(b);
                let src = builder.read(b, ty);
                let addr = builder.emit(
                    IrType::Ptr,
                    IrOp::AddressOf {
                        expr: a.to_string(),
                        ty: IrType::Ptr,
                    },
                );
                builder.emit(
                    IrType::Void,
                    IrOp::Store {
                        addr,
                        value: src,
                        shape: MemShape::Scalar {
                            bits: ty.bits().unwrap_or(64),
                        },
                    },
                );
            } else if memory(b) {
                let ty = reg_ty(a);
                let addr = builder.emit(
                    IrType::Ptr,
                    IrOp::AddressOf {
                        expr: b.to_string(),
                        ty: IrType::Ptr,
                    },
                );
                let v = builder.emit(
                    ty,
                    IrOp::Load {
                        addr,
                        shape: MemShape::Scalar {
                            bits: ty.bits().unwrap_or(64),
                        },
                    },
                );
                builder.write(a, ty, v);
            } else {
                let ty = reg_ty(a);
                let src = if looks_imm(b) {
                    builder.const_u(parse_imm(b) as u64, ty)
                } else {
                    builder.read(b, ty)
                };
                builder.write(a, ty, src);
            }
        }
        "movzx" => {
            let ty = reg_ty(a);
            let src = builder.read(b, reg_ty(b));
            let v = builder.emit(ty, IrOp::Zext { value: src, to: ty });
            builder.write(a, ty, v);
        }
        "movsx" | "movsxd" | "cdqe" | "cwde" | "cbw" => {
            let (dst, src_name) = if mnemonic == "cdqe" {
                ("rax", "eax")
            } else if mnemonic == "cwde" {
                ("eax", "ax")
            } else if mnemonic == "cbw" {
                ("ax", "al")
            } else {
                (a, b)
            };
            let ty = reg_ty(dst);
            let src = builder.read(src_name, reg_ty(src_name));
            let v = builder.emit(ty, IrOp::Sext { value: src, to: ty });
            builder.write(dst, ty, v);
        }
        "cdq" | "cqo" | "cwd" => {
            let (hi, lo) = match mnemonic.as_str() {
                "cqo" => ("rdx", "rax"),
                "cwd" => ("dx", "ax"),
                _ => ("edx", "eax"),
            };
            let src = builder.read(lo, reg_ty(lo));
            let v = builder.emit(
                reg_ty(hi),
                IrOp::Sext {
                    value: src,
                    to: reg_ty(hi),
                },
            );
            builder.write(hi, reg_ty(hi), v);
        }
        "add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar" | "rol" | "ror" => {
            let ty = reg_ty(a);
            let lhs = builder.read(a, ty);
            let rhs = if looks_imm(b) {
                builder.const_u(parse_imm(b) as u64, ty)
            } else {
                builder.read(b, ty)
            };
            if mnemonic == "xor" && a == b {
                let z = builder.const_u(0, ty);
                builder.write(a, ty, z);
                return;
            }
            if mnemonic == "sub" && a == b {
                let z = builder.const_u(0, ty);
                builder.write(a, ty, z);
                return;
            }
            let op = match mnemonic.as_str() {
                "add" => IrOp::Add { lhs, rhs },
                "sub" => IrOp::Sub { lhs, rhs },
                "and" => IrOp::And { lhs, rhs },
                "or" => IrOp::Or { lhs, rhs },
                "xor" => IrOp::Xor { lhs, rhs },
                "shl" => IrOp::Shl {
                    value: lhs,
                    amount: rhs,
                },
                "shr" => IrOp::LShr {
                    value: lhs,
                    amount: rhs,
                },
                "sar" => IrOp::AShr {
                    value: lhs,
                    amount: rhs,
                },
                "rol" => IrOp::Rol {
                    value: lhs,
                    amount: rhs,
                },
                _ => IrOp::Ror {
                    value: lhs,
                    amount: rhs,
                },
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "inc" | "dec" | "neg" | "not" => {
            let ty = reg_ty(a);
            let src = builder.read(a, ty);
            let one = builder.const_u(1, ty);
            let op = match mnemonic.as_str() {
                "inc" => IrOp::Add { lhs: src, rhs: one },
                "dec" => IrOp::Sub { lhs: src, rhs: one },
                "neg" => IrOp::Neg { value: src },
                _ => IrOp::Not { value: src },
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "rcl" | "rcr" => {
            let ty = reg_ty(a);
            let lhs = builder.read(a, ty);
            let amt = if looks_imm(b) {
                builder.const_u(parse_imm(b) as u64, ty)
            } else {
                builder.read(b, ty)
            };
            let carry = builder.ensure_flags();
            let op = if mnemonic == "rcl" {
                IrOp::Rcl {
                    value: lhs,
                    amount: amt,
                    carry,
                }
            } else {
                IrOp::Rcr {
                    value: lhs,
                    amount: amt,
                    carry,
                }
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "cmp" | "test" => {
            let ty = reg_ty(a);
            let lhs = builder.read(a, ty);
            let rhs = if looks_imm(b) {
                builder.const_u(parse_imm(b) as u64, ty)
            } else {
                builder.read(b, ty)
            };
            let kind = if mnemonic == "test" {
                CompareKind::Test
            } else {
                CompareKind::Cmp
            };
            let flags = builder.emit(
                IrType::U8,
                IrOp::CompareFlags { lhs, rhs, kind },
            );
            builder.write("condition_flags", IrType::U8, flags);
        }
        "bswap" => {
            let ty = reg_ty(a);
            let src = builder.read(a, ty);
            let v = builder.emit(ty, IrOp::Bswap { value: src });
            builder.write(a, ty, v);
        }
        "xchg" => {
            let ty = reg_ty(a);
            let va = builder.read(a, ty);
            let vb = builder.read(b, ty);
            builder.write(a, ty, vb);
            builder.write(b, ty, va);
        }
        "lea" => {
            let ty = reg_ty(a);
            let v = builder.emit(
                ty,
                IrOp::AddressOf {
                    expr: b.to_string(),
                    ty,
                },
            );
            builder.write(a, ty, v);
        }
        "push" => {
            let ty = reg_ty(a);
            let v = builder.read(a, ty);
            builder.emit(IrType::Void, IrOp::StackPush { value: v });
        }
        "pop" => {
            let ty = reg_ty(a);
            let v = builder.emit(ty, IrOp::StackPop { ty });
            builder.write(a, ty, v);
        }
        "addss" | "addsd" | "addps" | "addpd" | "subss" | "subsd" | "subps" | "subpd" | "mulss"
        | "mulsd" | "mulps" | "mulpd" | "divss" | "divsd" | "divps" | "divpd" => {
            let ty = if mnemonic.ends_with("ss") {
                IrType::F32
            } else if mnemonic.ends_with("sd") {
                IrType::F64
            } else {
                IrType::Vec128 {
                    lane: if mnemonic.ends_with("ps") {
                        VecLane::F32
                    } else {
                        VecLane::F64
                    },
                    count: if mnemonic.ends_with("ps") { 4 } else { 2 },
                }
            };
            let lhs = builder.read(a, ty);
            let rhs = builder.read(b, ty);
            let op = if mnemonic.starts_with("add") {
                IrOp::FAdd { lhs, rhs }
            } else if mnemonic.starts_with("sub") {
                IrOp::FSub { lhs, rhs }
            } else if mnemonic.starts_with("mul") {
                IrOp::FMul { lhs, rhs }
            } else {
                IrOp::FDiv { lhs, rhs }
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "pxor" | "xorps" | "xorpd" => {
            let ty = reg_ty(a);
            if a == b {
                let z = builder.const_u(0, ty);
                builder.write(a, ty, z);
            } else {
                let lhs = builder.read(a, ty);
                let rhs = builder.read(b, ty);
                let v = builder.emit(ty, IrOp::Xor { lhs, rhs });
                builder.write(a, ty, v);
            }
        }
        "comisd" | "ucomisd" | "comiss" | "ucomiss" | "vcomisd" | "vucomisd" | "vcomiss"
        | "vucomiss" => {
            let ty = if mnemonic.contains("sd") {
                IrType::F64
            } else {
                IrType::F32
            };
            let lhs = builder.read(a, ty);
            let rhs = builder.read(b, ty);
            let flags = builder.emit(
                IrType::U8,
                IrOp::FCmp {
                    lhs,
                    rhs,
                    signaling: !mnemonic.contains('u'),
                },
            );
            builder.write("condition_flags", IrType::U8, flags);
        }
        "shufps" | "pshufd" => {
            let ty = reg_ty(a);
            let src = builder.read(if c.is_empty() { b } else { b }, ty);
            let imm = parse_imm(if c.is_empty() { "0" } else { c });
            let v = builder.emit(
                ty,
                IrOp::VPermute {
                    op: if mnemonic == "shufps" {
                        VecPermuteOp::Shufps
                    } else {
                        VecPermuteOp::Pshufd
                    },
                    sources: vec![src],
                    lane: VecLane::I32,
                    count: 4,
                    imm,
                },
            );
            builder.write(a, ty, v);
        }
        _ => {
            let _ = builder.opaque(&mnemonic, &operands);
        }
    }
}

fn looks_imm(text: &str) -> bool {
    let t = text.trim().trim_start_matches('#');
    if t.is_empty() || memory(text) {
        return false;
    }
    let body = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
        && (t.starts_with("0x")
            || t.starts_with("0X")
            || t.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
}

fn parse_imm(text: &str) -> u32 {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    }
}

#[allow(dead_code)]
fn _use_vec_ops() {
    let _ = (VecBinOp::Add, VecUnaryOp::Neg, RoundMode::Nearest, ValueId::NONE);
}
