//! AArch64 SVE / SVE2 lifting into typed SSA IR.
//!
//! Dispatch is mnemonic + operand text (Z/P registers, element quals). Never
//! emits `IrOp::Opaque`.

use super::lift_x86::LiftInsn;
use super::ssa::LiftBuilder;
use super::types::{IrOp, IrPred, IrType, SveCntKind, SveOp, SveReduceKind, ValueId};

fn looks_z(raw: &str) -> bool {
    let t = raw
        .trim()
        .trim_start_matches('{')
        .trim_start_matches('[')
        .trim();
    let t = t.trim_start_matches('{').trim();
    t.starts_with('z') && t.chars().nth(1).is_some_and(|c| c.is_ascii_digit())
}

fn looks_p(raw: &str) -> bool {
    let t = raw.trim();
    if t.starts_with("pn") {
        return t.chars().nth(2).is_some_and(|c| c.is_ascii_digit());
    }
    t.starts_with('p') && t.chars().nth(1).is_some_and(|c| c.is_ascii_digit())
}

fn looks_mem(raw: &str) -> bool {
    raw.contains('[')
}

fn looks_imm(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with('#') || t.starts_with("0x") || t.parse::<i64>().is_ok()
}

fn has_sve_reg(ops: &[String]) -> bool {
    ops.iter().any(|o| looks_z(o) || looks_p(o))
}

fn is_sve_dedicated(m: &str) -> bool {
    matches!(
        m,
        "ptrue"
            | "ptrues"
            | "pfalse"
            | "whilelt"
            | "whilele"
            | "whilelo"
            | "whilels"
            | "whilege"
            | "whilegt"
            | "whilehs"
            | "whilehi"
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
            | "index"
            | "rdvl"
            | "addvl"
            | "addpl"
            | "ld1b"
            | "ld1h"
            | "ld1w"
            | "ld1d"
            | "ld1sb"
            | "ld1sh"
            | "ld1sw"
            | "st1b"
            | "st1h"
            | "st1w"
            | "st1d"
            | "compact"
            | "splice"
            | "lasta"
            | "lastb"
            | "punpkhi"
            | "punpklo"
            | "ptest"
            | "cntp"
            | "sdiv"
            | "udiv"
            | "mad"
            | "sel"
            | "saddv"
            | "uaddv"
            | "faddv"
            | "smaxv"
            | "umaxv"
            | "sminv"
            | "movprfx"
            | "cpy"
    ) || m.starts_with("while")
        || m.starts_with("punpk")
        || m.starts_with("cmpeq")
        || m.starts_with("cmpne")
        || m.starts_with("cmpgt")
        || m.starts_with("cmpge")
        || m.starts_with("cmplt")
        || m.starts_with("cmple")
        || m.starts_with("cmphs")
        || m.starts_with("cmphi")
        || m.starts_with("cmplo")
        || m.starts_with("cmpls")
}

/// Mnemonics the SVE and AdvSIMD/scalar encodings share. The mnemonic alone
/// never identifies these: an AdvSIMD `smaxv b0, v1.8b` or `uaddv h0, v1.8b`
/// spells the same as the SVE reduction of the same name, and SVE `ld1w` shares
/// its name with the AdvSIMD single-structure load. Only a real SVE operand
/// (a `z` or `p` register) routes them to the SVE lifter.
fn is_shared_with_advsimd(m: &str) -> bool {
    matches!(
        m,
        "saddv"
            | "uaddv"
            | "faddv"
            | "smaxv"
            | "sminv"
            | "umaxv"
            | "uminv"
            | "sdiv"
            | "udiv"
            | "mad"
            | "sel"
            | "cpy"
            | "index"
            | "compact"
            | "splice"
            | "lasta"
            | "lastb"
            | "ld1b"
            | "ld1h"
            | "ld1w"
            | "ld1d"
            | "ld1sb"
            | "ld1sh"
            | "ld1sw"
            | "st1b"
            | "st1h"
            | "st1w"
            | "st1d"
    )
}

fn is_sve_insn(insn: &LiftInsn) -> bool {
    let m = insn.mnemonic.to_ascii_lowercase();
    if has_sve_reg(&insn.operands) {
        return true;
    }
    if is_sve_dedicated(&m) && !is_shared_with_advsimd(&m) {
        return true;
    }
    // Decoder sometimes collapses cntw→cntb, leaves mov/dup operands empty, or
    // reports `unallocated` for valid SVE encodings.
    if insn.bytes.len() >= 4 {
        let word = u32::from_le_bytes([
            insn.bytes[0],
            insn.bytes[1],
            insn.bytes[2],
            insn.bytes[3],
        ]);
        // CNT / INC / DEC (vector length)
        if is_cnt_vl_encoding(word) {
            return true;
        }
        // DUP (scalar) from a general register, and DUP (indexed) from a
        // vector element: the two opcodes share all but `bits(15,10)`.
        if (word & 0xFF20_FC00) == 0x0520_3800 || (word & 0xFF20_FC00) == 0x0520_2000 {
            return true;
        }
        // DUP / MOV immediate (e.g. mov z0.b, #0): 0000 0101 01 ... 
        if (word & 0xFF3E_E000) == 0x2538_C000 || (word & 0xFF3E_E000) == 0x0510_0000 {
            return true;
        }
        // whilelo / whilelt family
        if (word & 0xFF20_E000) == 0x2520_0000 {
            return true;
        }
        // ld1w / st1w contiguous
        if (word & 0xFFA0_E000) == 0xA540_4000 || (word & 0xFFA0_E000) == 0xE540_4000 {
            return true;
        }
        // ptrue
        if (word & 0xFFF0_E000) == 0x2518_E000 {
            return true;
        }
        // uaddv / saddv / faddv
        if (word & 0xFFFF_E000) == 0x0481_2000 || (word & 0xFFFF_E000) == 0x0480_2000 {
            return true;
        }
        // SVE integer add (z,z,z)
        if (word & 0xFF20_FC00) == 0x0420_0000 {
            return true;
        }
    }
    false
}

fn strip_name(raw: &str) -> String {
    let t = raw.trim();
    if looks_mem(t) {
        return t.to_string();
    }
    let t = t.trim_matches(|c: char| c == '{' || c == '}' || c.is_whitespace());
    let first = t.split(',').next().unwrap_or(t).trim();
    let first = first.trim_start_matches('{').trim();
    let stem = first
        .split(|c: char| c == '.' || c == '/')
        .next()
        .unwrap_or(first);
    stem.trim().to_string()
}

fn esize_from_text(s: &str) -> Option<u8> {
    let lower = s.to_ascii_lowercase();
    if lower.contains(".b") {
        Some(8)
    } else if lower.contains(".h") {
        Some(16)
    } else if lower.contains(".s") {
        Some(32)
    } else if lower.contains(".d") {
        Some(64)
    } else {
        None
    }
}

fn esize_from_mnem(m: &str) -> Option<u8> {
    match m {
        "cntb" | "incb" | "decb" | "ld1b" | "st1b" | "ld1sb" => Some(8),
        "cnth" | "inch" | "dech" | "ld1h" | "st1h" | "ld1sh" => Some(16),
        "cntw" | "incw" | "decw" | "ld1w" | "st1w" | "ld1sw" => Some(32),
        "cntd" | "incd" | "decd" | "ld1d" | "st1d" => Some(64),
        "rdvl" | "addvl" | "addpl" => Some(64),
        _ => None,
    }
}

fn esize_of(insn: &LiftInsn) -> u8 {
    for o in &insn.operands {
        if let Some(e) = esize_from_text(o) {
            return e;
        }
    }
    if let Some(e) = esize_from_bytes(insn) {
        return e;
    }
    esize_from_mnem(&insn.mnemonic.to_ascii_lowercase()).unwrap_or(8)
}

/// Recover SVE element size from the encoding when the decoder collapsed
/// cntw/cnth/cntd to a generic `cntb` (or left operands empty).
fn is_cnt_vl_encoding(word: u32) -> bool {
    // CNT/INC/DEC (vector length): 0000 0100 1 size 10 imm4 111000 pattern Rd
    // Fixed: [31:24]=0x04, [21:20]=10, [15:10]=111000.
    (word & 0xFF20_FC00) == 0x0420_E000
}

fn esize_from_bytes(insn: &LiftInsn) -> Option<u8> {
    if insn.bytes.len() < 4 {
        return None;
    }
    let word = u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
    let m = insn.mnemonic.to_ascii_lowercase();
    // SVE CNT/INC/DEC (vector length): size is bits [23:22].
    if matches!(
        m.as_str(),
        "cntb" | "cnth" | "cntw" | "cntd" | "incb" | "inch" | "incw" | "incd" | "decb"
            | "dech" | "decw" | "decd"
    ) || is_cnt_vl_encoding(word)
    {
        if is_cnt_vl_encoding(word) {
            return Some(match (word >> 22) & 3 {
                0 => 8,
                1 => 16,
                2 => 32,
                _ => 64,
            });
        }
    }
    // SVE DUP (scalar): mov Zd.T, Wn/Dn/Sn — size in [23:22], opc distinguishes.
    if matches!(m.as_str(), "dup" | "mov" | "cpy") || (word & 0xFF20_FC00) == 0x0520_2000 {
        if (word & 0xFF20_FC00) == 0x0520_2000 {
            return Some(match (word >> 22) & 3 {
                0 => 8,
                1 => 16,
                2 => 32,
                _ => 64,
            });
        }
    }
    None
}

fn correct_cnt_mnemonic(insn: &LiftInsn) -> String {
    let m = insn.mnemonic.to_ascii_lowercase();
    let esz = esize_from_bytes(insn).or_else(|| esize_from_mnem(&m)).unwrap_or(8);
    let is_cnt = matches!(m.as_str(), "cntb" | "cnth" | "cntw" | "cntd")
        || (insn.bytes.len() >= 4 && {
            let w = u32::from_le_bytes([
                insn.bytes[0],
                insn.bytes[1],
                insn.bytes[2],
                insn.bytes[3],
            ]);
            is_cnt_vl_encoding(w)
        });
    if is_cnt {
        return match esz {
            16 => "cnth".into(),
            32 => "cntw".into(),
            64 => "cntd".into(),
            _ => "cntb".into(),
        };
    }
    m
}

fn recover_reduce_operands(insn: &LiftInsn) -> Option<(String, String, String, u8)> {
    if insn.bytes.len() < 4 {
        return None;
    }
    let word = u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
    // UADDV/SADDV/FADDV: size in [23:22], Pg in [12:10]? ARM: 00000100 size 0110001 Pg Zn Vd
    // Encoding 04812000 for uaddv d0, p0, z0.s: size=00? Actually size for .s is 10.
    if (word & 0xFF3F_E000) != 0x0401_2000 && (word & 0xFF3F_E000) != 0x0481_2000 {
        // Accept size-wildcard: bits [15:10] == 100100 (0x24 << 2)? Use looser mask.
        if (word & 0xFF20_E000) != 0x0400_2000 {
            return None;
        }
        // opc distinguishes; require bit 13 set for addv-family.
        if (word >> 13) & 7 != 0b100 {
            // fall through with alternative check
            if (word & 0xFFFF_E000) != 0x0481_2000 && (word & 0xFFFF_E000) != 0x0401_2000 {
                return None;
            }
        }
    }
    let size = (word >> 22) & 3;
    let esize = match size {
        0 => 8u8,
        1 => 16,
        2 => 32,
        _ => 64,
    };
    let zd = word & 0x1f; // Vd / Dd
    let zn = (word >> 5) & 0x1f;
    let pg = (word >> 10) & 0x7;
    let dest = match esize {
        64 => format!("d{zd}"),
        32 => format!("d{zd}"), // UADDV always writes a 64-bit SIMD&FP slot
        _ => format!("d{zd}"),
    };
    Some((dest, format!("p{pg}"), format!("z{zn}"), esize))
}

/// The operands of `DUP (scalar)` — the general-register broadcast
/// `0000 0101 0 size 1 00000 Rn 001110 Zd`.
///
/// `bits(15,10) = 001110` is what marks this form; the other opcode in the
/// same space, `001000`, is `DUP (indexed)`, whose source is an element of a
/// vector register selected by the imm5 in `bits(20,16)`. Reading `size` out
/// of `bits(23,22)` for that form names a byte element and a general
/// register the instruction never reads, so it is left to the decoder's own
/// operands. `bits(23,22)` fixes the element size and the source is `Wn`,
/// or `Xn` for a 64-bit element.
fn recover_dup_operands(insn: &LiftInsn) -> Option<(String, String, u8)> {
    if insn.bytes.len() < 4 {
        return None;
    }
    let word = u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
    if (word & 0xFF20_FC00) != 0x0520_3800 {
        return None;
    }
    let esize = match (word >> 22) & 3 {
        0 => 8u8,
        1 => 16,
        2 => 32,
        _ => 64,
    };
    let zd = word & 0x1f;
    let rn = (word >> 5) & 0x1f;
    let dest = format!("z{zd}");
    let src = if esize == 64 {
        format!("x{rn}")
    } else {
        format!("w{rn}")
    };
    Some((dest, src, esize))
}

fn parse_imm(text: &str) -> i64 {
    let t = text.trim().trim_start_matches('#');
    let t = t.split_whitespace().next().unwrap_or(t);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    }
}

fn pattern_of(rest: &[&str]) -> String {
    for s in rest {
        let t = s.trim().trim_start_matches('#').to_ascii_lowercase();
        if matches!(
            t.as_str(),
            "all"
                | "pow2"
                | "vl1"
                | "vl2"
                | "vl4"
                | "vl8"
                | "vl16"
                | "vl32"
                | "vl64"
                | "vl128"
                | "vl256"
                | "mul3"
                | "mul4"
        ) || t.starts_with("vl")
        {
            return t;
        }
    }
    String::new()
}

fn z_ty(esize: u8) -> IrType {
    IrType::SveZ { esize }
}

fn p_ty() -> IrType {
    IrType::SveP
}

fn gpr_ty(name: &str) -> IrType {
    let n = strip_name(name);
    if n.starts_with('x') || n == "sp" || n == "lr" || n == "fp" {
        IrType::U64
    } else {
        IrType::U32
    }
}

fn dest_ty(name: &str, esize: u8) -> IrType {
    let n = strip_name(name);
    if looks_z(name) || n.starts_with('z') {
        z_ty(esize)
    } else if looks_p(name) || n.starts_with('p') {
        p_ty()
    } else if n.starts_with('d') {
        IrType::F64
    } else if n.starts_with('s') {
        IrType::F32
    } else if n.starts_with('h') {
        IrType::F16
    } else if n.starts_with('b') {
        IrType::U8
    } else {
        gpr_ty(name)
    }
}

fn read_value(builder: &mut LiftBuilder<'_>, raw: &str, esize: u8) -> ValueId {
    let name = strip_name(raw);
    if looks_imm(raw) {
        builder.const_u(parse_imm(raw) as u64, IrType::U64)
    } else if looks_z(raw) || name.starts_with('z') {
        builder.read(&name, z_ty(esize))
    } else if looks_p(raw) || name.starts_with('p') {
        builder.read(&name, p_ty())
    } else {
        builder.read(&name, gpr_ty(raw))
    }
}

struct Opnds<'a> {
    dest: &'a str,
    dest_name: String,
    pred: Option<&'a str>,
    merging: bool,
    rest: Vec<&'a str>,
    esize: u8,
}

fn parse_opnds(insn: &LiftInsn) -> Opnds<'_> {
    let ops = &insn.operands;
    let dest = ops.first().map(|s| s.as_str()).unwrap_or("");
    let mut pred = None;
    let mut merging = false;
    let mut rest = Vec::new();
    for (i, o) in ops.iter().enumerate() {
        if i == 0 {
            continue;
        }
        let s = o.as_str();
        if pred.is_none() && looks_p(s) && (s.contains('/') || rest.is_empty()) {
            pred = Some(s);
            merging = s.contains("/m");
            continue;
        }
        rest.push(s);
    }
    Opnds {
        dest,
        dest_name: strip_name(dest),
        pred,
        merging,
        rest,
        esize: esize_of(insn),
    }
}

fn pred_val(builder: &mut LiftBuilder<'_>, pred: Option<&str>) -> ValueId {
    match pred {
        Some(p) => builder.read(&strip_name(p), p_ty()),
        None => ValueId::NONE,
    }
}

fn emit_addr(builder: &mut LiftBuilder<'_>, mem: &str) -> ValueId {
    builder.emit(
        IrType::Ptr,
        IrOp::AddressOf {
            expr: mem.to_string(),
            ty: IrType::Ptr,
        },
    )
}

fn emit_predicated(
    builder: &mut LiftBuilder<'_>,
    op: SveOp,
    dest_name: &str,
    pred: Option<&str>,
    srcs: &[&str],
    esize: u8,
    merging: bool,
    result_ty: IrType,
) {
    let pred_v = pred_val(builder, pred);
    let mut src_vs = Vec::new();
    if merging {
        src_vs.push(builder.read(dest_name, result_ty));
    }
    for s in srcs {
        src_vs.push(read_value(builder, s, esize));
    }
    let v = builder.emit(
        result_ty,
        IrOp::SvePredicated {
            op,
            pred: pred_v,
            srcs: src_vs,
            esize,
            merging,
        },
    );
    builder.write(dest_name, result_ty, v);
}

fn bin_op(m: &str) -> Option<SveOp> {
    Some(match m {
        "add" => SveOp::Add,
        "sub" => SveOp::Sub,
        "mul" => SveOp::Mul,
        "sdiv" => SveOp::SDiv,
        "udiv" => SveOp::UDiv,
        "and" => SveOp::And,
        "orr" => SveOp::Orr,
        "eor" => SveOp::Eor,
        "bic" => SveOp::Bic,
        "lsl" => SveOp::Lsl,
        "lsr" => SveOp::Lsr,
        "asr" => SveOp::Asr,
        "fadd" => SveOp::FAdd,
        "fsub" => SveOp::FSub,
        "fmul" => SveOp::FMul,
        "fdiv" => SveOp::FDiv,
        "fmin" | "fminnm" => SveOp::FMin,
        "fmax" | "fmaxnm" => SveOp::FMax,
        _ => return None,
    })
}

fn tern_op(m: &str) -> Option<SveOp> {
    Some(match m {
        "mla" => SveOp::Mla,
        "mls" => SveOp::Mls,
        "mad" => SveOp::Mad,
        "fmla" => SveOp::Fmla,
        "fmls" => SveOp::Fmls,
        _ => return None,
    })
}

fn cmp_pred(m: &str) -> Option<(IrPred, bool)> {
    Some(match m {
        "cmpeq" => (IrPred::Eq, false),
        "cmpne" => (IrPred::Ne, false),
        "cmpgt" => (IrPred::Gt, false),
        "cmpge" => (IrPred::Ge, false),
        "cmplt" => (IrPred::Lt, false),
        "cmple" => (IrPred::Le, false),
        "cmphs" => (IrPred::Uge, false),
        "cmphi" => (IrPred::Ugt, false),
        "cmplo" => (IrPred::Ult, false),
        "cmpls" => (IrPred::Ule, false),
        "fcmeq" => (IrPred::Eq, true),
        "fcmne" => (IrPred::Ne, true),
        "fcmgt" => (IrPred::Gt, true),
        "fcmge" => (IrPred::Ge, true),
        "fcmlt" => (IrPred::Lt, true),
        "fcmle" => (IrPred::Le, true),
        "fcmuo" => (IrPred::O, true),
        _ => return None,
    })
}

fn while_pred(m: &str) -> Option<IrPred> {
    Some(match m {
        "whilelt" => IrPred::Lt,
        "whilele" => IrPred::Le,
        "whilelo" => IrPred::Ult,
        "whilels" => IrPred::Ule,
        "whilege" => IrPred::Ge,
        "whilegt" => IrPred::Gt,
        "whilehs" => IrPred::Uge,
        "whilehi" => IrPred::Ugt,
        _ => return None,
    })
}

fn cnt_kind(m: &str) -> Option<SveCntKind> {
    Some(match m {
        "cntb" => SveCntKind::CntB,
        "cnth" => SveCntKind::CntH,
        "cntw" => SveCntKind::CntW,
        "cntd" => SveCntKind::CntD,
        "incb" => SveCntKind::IncB,
        "inch" => SveCntKind::IncH,
        "incw" => SveCntKind::IncW,
        "incd" => SveCntKind::IncD,
        "decb" => SveCntKind::DecB,
        "dech" => SveCntKind::DecH,
        "decw" => SveCntKind::DecW,
        "decd" => SveCntKind::DecD,
        "cntp" => SveCntKind::CntP,
        "rdvl" => SveCntKind::RdVl,
        "addvl" | "addpl" => SveCntKind::AddVl,
        _ => return None,
    })
}

fn reduce_kind(m: &str) -> Option<SveReduceKind> {
    Some(match m {
        "addv" => SveReduceKind::Addv,
        "saddv" => SveReduceKind::Saddv,
        "uaddv" => SveReduceKind::Uaddv,
        "faddv" => SveReduceKind::Faddv,
        "smaxv" => SveReduceKind::Smaxv,
        "umaxv" => SveReduceKind::Umaxv,
        "sminv" => SveReduceKind::Sminv,
        _ => return None,
    })
}

fn load_esize_signed(m: &str) -> Option<(u8, bool)> {
    Some(match m {
        "ld1b" => (8, false),
        "ld1h" => (16, false),
        "ld1w" => (32, false),
        "ld1d" => (64, false),
        "ld1sb" => (8, true),
        "ld1sh" => (16, true),
        "ld1sw" => (32, true),
        _ => return None,
    })
}

fn store_esize(m: &str) -> Option<u8> {
    Some(match m {
        "st1b" => 8,
        "st1h" => 16,
        "st1w" => 32,
        "st1d" => 64,
        _ => return None,
    })
}

fn mul_imm(rest: &[&str]) -> i32 {
    for (i, s) in rest.iter().enumerate() {
        let t = s.to_ascii_lowercase();
        if t.contains("mul") {
            if let Some(next) = rest.get(i + 1) {
                return parse_imm(next) as i32;
            }
            if let Some(stripped) = t.strip_prefix("mul #") {
                return parse_imm(stripped) as i32;
            }
        }
        if looks_imm(s) && !s.to_ascii_lowercase().starts_with("vl") {
            return parse_imm(s) as i32;
        }
    }
    1
}

fn emit_intrinsic(
    builder: &mut LiftBuilder<'_>,
    name: &str,
    args: Vec<ValueId>,
    ty: IrType,
) -> ValueId {
    builder.emit(
        ty,
        IrOp::Intrinsic {
            name: name.to_string(),
            args,
            ty,
        },
    )
}

/// Claim text for SVE ops. `None` when the insn is not SVE.
pub fn lift_claims(insn: &LiftInsn) -> Option<Vec<String>> {
    if !is_sve_insn(insn) {
        return None;
    }
    let mut m = insn.mnemonic.to_ascii_lowercase();
    if matches!(m.as_str(), "cntb" | "cnth" | "cntw" | "cntd")
        || (insn.bytes.len() >= 4 && {
            let w = u32::from_le_bytes([
                insn.bytes[0],
                insn.bytes[1],
                insn.bytes[2],
                insn.bytes[3],
            ]);
            is_cnt_vl_encoding(w)
        })
    {
        m = correct_cnt_mnemonic(insn);
    }
    if let Some((dest, src, esize)) = recover_dup_operands(insn) {
        return Some(vec![format!("{dest} = sve_dup({src}, {esize});")]);
    }
    let ops = insn.operands.join(", ");
    let dest = insn
        .operands
        .first()
        .map(|s| strip_name(s))
        .unwrap_or_default();
    Some(match m.as_str() {
        "cntb" | "cnth" | "cntw" | "cntd" => {
            let pattern = pattern_of(
                &insn
                    .operands
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            );
            let pattern = if pattern.is_empty() {
                "all".into()
            } else {
                pattern
            };
            let imm = mul_imm(
                &insn
                    .operands
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            );
            vec![format!("{dest} = {m}({pattern}, {imm});")]
        }
        "ptrue" | "ptrues" | "pfalse" => vec![format!("{dest} = sve_{m}({ops});")],
        "ptest" => vec![format!("condition_flags = sve_ptest({ops});")],
        "st1b" | "st1h" | "st1w" | "st1d" | "str" => vec![format!("sve_{m}({ops});")],
        _ => vec![format!("{dest} = sve_{m}({ops});")],
    })
}

/// Recover a usable SVE mnemonic when the decoder left `unallocated` / empty.
fn recover_mnemonic(insn: &LiftInsn) -> String {
    let m = insn.mnemonic.to_ascii_lowercase();
    if m != "unallocated" && !m.is_empty() && m != "udf" {
        return m;
    }
    if insn.bytes.len() < 4 {
        return m;
    }
    let word = u32::from_le_bytes([
        insn.bytes[0],
        insn.bytes[1],
        insn.bytes[2],
        insn.bytes[3],
    ]);
    if is_cnt_vl_encoding(word) {
        return correct_cnt_mnemonic(insn);
    }
    if (word & 0xFF20_FC00) == 0x0520_2000 {
        return "dup".into();
    }
    if (word & 0xFF3E_E000) == 0x2538_C000 {
        return "mov".into();
    }
    if (word & 0xFF20_E000) == 0x2520_0000 {
        return "whilelo".into();
    }
    if (word & 0xFFA0_E000) == 0xA540_4000 {
        return "ld1w".into();
    }
    if (word & 0xFFA0_E000) == 0xE540_4000 {
        return "st1w".into();
    }
    if (word & 0xFFF0_E000) == 0x2518_E000 {
        return "ptrue".into();
    }
    if (word & 0xFFFF_E000) == 0x0481_2000 {
        return "uaddv".into();
    }
    if (word & 0xFF20_FC00) == 0x0420_0000 {
        return "add".into();
    }
    m
}

/// Recover mnemonic + operands for an SVE word that `a64_decode` left
/// unallocated or misnamed (cntw→cntb, empty dup). Used by procedure decode.
pub fn decode_word(word: u32) -> Option<(String, Vec<String>)> {
    let bytes = word.to_le_bytes().to_vec();
    let stub = LiftInsn {
        address: 0,
        mnemonic: String::new(),
        operands: Vec::new(),
        text: String::new(),
        bytes: bytes.clone(),
        is_return: false,
        is_call: false,
        call_target: None,
        is_branch: false,
        branch_conditional: false,
        branch_target: None,
        is_terminal: false,
        switch_targets: Vec::new(),
        switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
    };
    if is_cnt_vl_encoding(word) {
        let m = correct_cnt_mnemonic(&stub);
        let rd = word & 0x1f;
        let pattern = (word >> 5) & 0x1f;
        let imm = ((word >> 16) & 0xf) + 1;
        let pat = match pattern {
            0x1f => "all",
            _ => "pow2",
        };
        return Some((m, vec![format!("x{rd}"), pat.into(), format!("#{imm}")]));
    }
    if let Some((dest, src, esize)) = recover_dup_operands(&stub) {
        let qual = match esize {
            64 => ".d",
            32 => ".s",
            16 => ".h",
            _ => ".b",
        };
        return Some((
            "mov".into(),
            vec![format!("{dest}{qual}"), src],
        ));
    }
    if (word & 0xFF3E_E000) == 0x2538_C000 {
        let zd = word & 0x1f;
        let imm = (word >> 5) & 0xff;
        return Some((
            "mov".into(),
            vec![format!("z{zd}.b"), format!("#{imm}")],
        ));
    }
    if (word & 0xFFF0_E000) == 0x2518_E000 {
        let pd = word & 0x1f;
        return Some(("ptrue".into(), vec![format!("p{pd}.b"), "all".into()]));
    }
    if let Some((dest, pg, zn, esize)) = recover_reduce_operands(&stub) {
        let qual = match esize {
            64 => ".d",
            32 => ".s",
            16 => ".h",
            _ => ".b",
        };
        return Some((
            "uaddv".into(),
            vec![dest, pg, format!("{zn}{qual}")],
        ));
    }
    if (word & 0xFF20_E000) == 0x2520_0000 {
        let pd = word & 0x1f;
        let rn = (word >> 5) & 0x1f;
        let rm = (word >> 16) & 0x1f;
        return Some((
            "whilelo".into(),
            vec![format!("p{pd}.s"), format!("x{rn}"), format!("x{rm}")],
        ));
    }
    if (word & 0xFFA0_E000) == 0xA540_4000 {
        let zt = word & 0x1f;
        let rn = (word >> 5) & 0x1f;
        let rm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 0x7;
        return Some((
            "ld1w".into(),
            vec![
                format!("{{ z{zt}.s }}"),
                format!("p{pg}/z"),
                format!("[x{rn}, x{rm}, lsl #2]"),
            ],
        ));
    }
    if (word & 0xFFA0_E000) == 0xE540_4000 {
        let zt = word & 0x1f;
        let rn = (word >> 5) & 0x1f;
        let rm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 0x7;
        return Some((
            "st1w".into(),
            vec![
                format!("{{ z{zt}.s }}"),
                format!("p{pg}"),
                format!("[x{rn}, x{rm}, lsl #2]"),
            ],
        ));
    }
    if (word & 0xFF20_FC00) == 0x0420_0000 && !is_cnt_vl_encoding(word) {
        let zd = word & 0x1f;
        let zn = (word >> 5) & 0x1f;
        let zm = (word >> 16) & 0x1f;
        return Some((
            "add".into(),
            vec![
                format!("z{zd}.s"),
                format!("z{zn}.s"),
                format!("z{zm}.s"),
            ],
        ));
    }
    let _ = bytes;
    None
}

/// Lift an SVE instruction into SSA. Returns false when not SVE.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) -> bool {
    if !is_sve_insn(insn) {
        return false;
    }
    let mut m = recover_mnemonic(insn);
    if matches!(m.as_str(), "cntb" | "cnth" | "cntw" | "cntd")
        || (insn.bytes.len() >= 4 && {
            let w = u32::from_le_bytes([
                insn.bytes[0],
                insn.bytes[1],
                insn.bytes[2],
                insn.bytes[3],
            ]);
            is_cnt_vl_encoding(w)
        })
    {
        m = correct_cnt_mnemonic(insn);
    }
    // Recover empty/broken mov/dup operands from the encoding.
    if matches!(m.as_str(), "dup" | "mov" | "cpy") || recover_dup_operands(insn).is_some() {
        if let Some((dest, src, esize)) = recover_dup_operands(insn) {
            let ty = dest_ty(&dest, esize);
            let src_v = read_value(builder, &src, esize);
            let v = builder.emit(
                ty,
                IrOp::SvePredicated {
                    op: SveOp::Dup,
                    pred: ValueId::NONE,
                    srcs: vec![src_v],
                    esize,
                    merging: false,
                },
            );
            builder.write(&dest, ty, v);
            return true;
        }
    }
    let p = parse_opnds(insn);
    let dest = p.dest_name.as_str();
    let esize = if matches!(m.as_str(), "cntb" | "cnth" | "cntw" | "cntd") {
        esize_from_bytes(insn).unwrap_or(p.esize)
    } else {
        p.esize
    };

    if m == "ptrue" || m == "ptrues" {
        let pattern = pattern_of(&p.rest);
        let pattern = if pattern.is_empty() {
            "all".into()
        } else {
            pattern
        };
        let v = builder.emit(
            p_ty(),
            IrOp::SvePtrue {
                esize,
                pattern,
                set_flags: m == "ptrues",
            },
        );
        builder.write(dest, p_ty(), v);
        return true;
    }
    if m == "pfalse" {
        let v = builder.emit(p_ty(), IrOp::SvePfalse);
        builder.write(dest, p_ty(), v);
        return true;
    }
    if let Some(cond) = while_pred(&m) {
        let lhs = p
            .rest
            .first()
            .map(|s| read_value(builder, s, 64))
            .unwrap_or_else(|| builder.const_u(0, IrType::U64));
        let rhs = p
            .rest
            .get(1)
            .map(|s| read_value(builder, s, 64))
            .unwrap_or(lhs);
        let v = builder.emit(
            p_ty(),
            IrOp::SveWhile {
                cond,
                lhs,
                rhs,
                esize,
            },
        );
        builder.write(dest, p_ty(), v);
        return true;
    }
    if let Some(kind) = cnt_kind(&m) {
        let pattern = pattern_of(&p.rest);
        let mut imm = if m == "rdvl" || m == "addvl" || m == "addpl" {
            p.rest
                .iter()
                .find(|s| looks_imm(s))
                .map(|s| parse_imm(s) as i32)
                .unwrap_or(1)
        } else {
            mul_imm(&p.rest)
        };
        // Architectural multiplier is (imm4 + 1); empty operands often decode as 0.
        if imm <= 0 {
            imm = 1;
        }
        let src = if m == "addvl" || m == "addpl" {
            p.rest
                .first()
                .filter(|s| !looks_imm(s) && !looks_p(s))
                .map(|s| read_value(builder, s, 64))
                .unwrap_or_else(|| builder.read(dest, dest_ty(p.dest, 64)))
        } else if m.starts_with("inc") || m.starts_with("dec") {
            builder.read(dest, dest_ty(p.dest, esize))
        } else if m == "cntp" {
            p.rest
                .first()
                .map(|s| read_value(builder, s, esize))
                .unwrap_or(ValueId::NONE)
        } else {
            ValueId::NONE
        };
        let ty = dest_ty(p.dest, esize);
        let pred = pred_val(builder, p.pred);
        let v = builder.emit(
            ty,
            IrOp::SveCnt {
                kind,
                pattern,
                esize,
                imm,
                pred,
                src,
            },
        );
        builder.write(dest, ty, v);
        return true;
    }
    if m == "index" {
        let start = p
            .rest
            .first()
            .map(|s| read_value(builder, s, esize))
            .unwrap_or_else(|| builder.const_u(0, IrType::U64));
        let step = p
            .rest
            .get(1)
            .map(|s| read_value(builder, s, esize))
            .unwrap_or_else(|| builder.const_u(1, IrType::U64));
        let v = builder.emit(
            z_ty(esize),
            IrOp::SvePredicated {
                op: SveOp::Index,
                pred: ValueId::NONE,
                srcs: vec![start, step],
                esize,
                merging: false,
            },
        );
        builder.write(dest, z_ty(esize), v);
        return true;
    }
    if matches!(m.as_str(), "dup" | "mov" | "cpy" | "movprfx") {
        let ty = dest_ty(p.dest, esize);
        let op = if m == "dup" { SveOp::Dup } else { SveOp::Mov };
        let srcs: Vec<&str> = if p.rest.is_empty() {
            Vec::new()
        } else {
            p.rest.clone()
        };
        emit_predicated(
            builder,
            op,
            dest,
            p.pred,
            &srcs,
            esize,
            p.merging && looks_z(p.dest),
            ty,
        );
        return true;
    }
    if let Some((esz, signed)) = load_esize_signed(&m) {
        let mem = p
            .rest
            .iter()
            .find(|s| looks_mem(s))
            .copied()
            .or_else(|| p.rest.last().copied())
            .unwrap_or("[x0]");
        let addr = emit_addr(builder, mem);
        let pred = pred_val(builder, p.pred);
        let v = builder.emit(
            z_ty(esz),
            IrOp::SveLoad {
                pred,
                addr,
                esize: esz,
                signed,
            },
        );
        builder.write(dest, z_ty(esz), v);
        return true;
    }
    if let Some(esz) = store_esize(&m) {
        let mem = p
            .rest
            .iter()
            .find(|s| looks_mem(s))
            .copied()
            .or_else(|| p.rest.last().copied())
            .unwrap_or("[x0]");
        let addr = emit_addr(builder, mem);
        let src = builder.read(dest, z_ty(esz));
        let pred = pred_val(builder, p.pred);
        builder.emit(
            IrType::Void,
            IrOp::SveStore {
                pred,
                src,
                addr,
                esize: esz,
            },
        );
        return true;
    }
    if m == "ldr" || m == "str" {
        let mem = insn
            .operands
            .iter()
            .find(|o| looks_mem(o))
            .map(|s| s.as_str())
            .unwrap_or("[x0]");
        let addr = emit_addr(builder, mem);
        let ty = dest_ty(p.dest, esize);
        let esz = if looks_p(p.dest) { 0 } else { esize.max(8) };
        if m == "ldr" {
            let v = builder.emit(
                ty,
                IrOp::SveLoad {
                    pred: ValueId::NONE,
                    addr,
                    esize: esz,
                    signed: false,
                },
            );
            builder.write(dest, ty, v);
        } else {
            let src = builder.read(dest, ty);
            builder.emit(
                IrType::Void,
                IrOp::SveStore {
                    pred: ValueId::NONE,
                    src,
                    addr,
                    esize: esz,
                },
            );
        }
        return true;
    }
    if let Some((pred, fp)) = cmp_pred(&m) {
        let lhs = p
            .rest
            .first()
            .map(|s| read_value(builder, s, esize))
            .unwrap_or_else(|| builder.const_u(0, IrType::U64));
        let rhs = p
            .rest
            .get(1)
            .map(|s| read_value(builder, s, esize))
            .unwrap_or(lhs);
        let pg = pred_val(builder, p.pred);
        let v = builder.emit(
            p_ty(),
            IrOp::SveCmp {
                pred,
                pg,
                lhs,
                rhs,
                esize,
                fp,
            },
        );
        builder.write(dest, p_ty(), v);
        return true;
    }
    if let Some(kind) = reduce_kind(&m) {
        let (dest_name, pred_name, src_name, red_esize) =
            recover_reduce_operands(insn).unwrap_or_else(|| {
                (
                    dest.to_string(),
                    p.pred.map(|s| strip_name(s)).unwrap_or_default(),
                    p.rest
                        .iter()
                        .find(|s| looks_z(s))
                        .or_else(|| p.rest.last())
                        .map(|s| strip_name(s))
                        .unwrap_or_else(|| "z0".into()),
                    esize,
                )
            });
        let src = read_value(builder, &src_name, red_esize);
        let ty = dest_ty(&dest_name, red_esize);
        let pred = if pred_name.is_empty() {
            pred_val(builder, p.pred)
        } else {
            builder.read(&pred_name, p_ty())
        };
        let v = builder.emit(
            ty,
            IrOp::SveReduce {
                op: kind,
                pred,
                src,
                esize: red_esize,
            },
        );
        builder.write(&dest_name, ty, v);
        return true;
    }
    if m == "ptest" {
        let pg_name = dest;
        let pn_name = p.pred.or_else(|| p.rest.first().copied()).unwrap_or(dest);
        let pg = builder.read(pg_name, p_ty());
        let pn = builder.read(&strip_name(pn_name), p_ty());
        let flags = builder.emit(IrType::U8, IrOp::SvePtest { pg, pn });
        builder.write("condition_flags", IrType::U8, flags);
        return true;
    }
    if m == "punpkhi" || m == "punpklo" {
        let op = if m.ends_with("hi") {
            SveOp::PunpkHi
        } else {
            SveOp::PunpkLo
        };
        let srcs: Vec<&str> = p.rest.clone();
        emit_predicated(builder, op, dest, p.pred, &srcs, esize, false, p_ty());
        return true;
    }
    if m == "sel" {
        emit_predicated(
            builder,
            SveOp::Sel,
            dest,
            p.pred,
            &p.rest,
            esize,
            false,
            z_ty(esize),
        );
        return true;
    }
    if m == "lasta" || m == "lastb" {
        let op = if m == "lasta" {
            SveOp::LastA
        } else {
            SveOp::LastB
        };
        let ty = dest_ty(p.dest, esize);
        emit_predicated(builder, op, dest, p.pred, &p.rest, esize, false, ty);
        return true;
    }
    if m == "compact" {
        emit_predicated(
            builder,
            SveOp::Compact,
            dest,
            p.pred,
            &p.rest,
            esize,
            false,
            z_ty(esize),
        );
        return true;
    }
    if m == "splice" {
        emit_predicated(
            builder,
            SveOp::Splice,
            dest,
            p.pred,
            &p.rest,
            esize,
            true,
            z_ty(esize),
        );
        return true;
    }
    if m == "rev" {
        emit_predicated(
            builder,
            SveOp::Rev,
            dest,
            p.pred,
            &p.rest,
            esize,
            false,
            dest_ty(p.dest, esize),
        );
        return true;
    }
    if m == "tbl" {
        emit_predicated(
            builder,
            SveOp::Tbl,
            dest,
            p.pred,
            &p.rest,
            esize,
            false,
            z_ty(esize),
        );
        return true;
    }
    if m == "fcvt" || m == "scvtf" || m == "fcvtzs" || m == "ucvtf" || m == "fcvtzu" {
        let op = match m.as_str() {
            "scvtf" | "ucvtf" => SveOp::Scvtf,
            "fcvtzs" | "fcvtzu" => SveOp::FCvts,
            _ => SveOp::FCvt,
        };
        emit_predicated(
            builder,
            op,
            dest,
            p.pred,
            &p.rest,
            esize,
            p.merging,
            z_ty(esize),
        );
        return true;
    }
    if let Some(op) = tern_op(&m) {
        emit_predicated(builder, op, dest, p.pred, &p.rest, esize, true, z_ty(esize));
        return true;
    }
    if looks_p(p.dest) && matches!(m.as_str(), "and" | "orr" | "eor" | "not" | "bic") {
        let op = match m.as_str() {
            "and" => SveOp::AndPred,
            "orr" => SveOp::OrrPred,
            "eor" => SveOp::EorPred,
            "not" => SveOp::NotPred,
            _ => SveOp::Bic,
        };
        emit_predicated(builder, op, dest, p.pred, &p.rest, esize, false, p_ty());
        return true;
    }
    if let Some(op) = bin_op(&m) {
        let ty = dest_ty(p.dest, esize);
        emit_predicated(builder, op, dest, p.pred, &p.rest, esize, p.merging, ty);
        return true;
    }

    let ty = dest_ty(p.dest, esize);
    let mut args = Vec::new();
    if let Some(pr) = p.pred {
        args.push(read_value(builder, pr, esize));
    }
    for s in &p.rest {
        if looks_mem(s) {
            args.push(emit_addr(builder, s));
        } else {
            args.push(read_value(builder, s, esize));
        }
    }
    let v = emit_intrinsic(builder, &format!("sve_{m}"), args, ty);
    if !dest.is_empty() && !looks_mem(p.dest) {
        builder.write(dest, ty, v);
    }
    true
}
