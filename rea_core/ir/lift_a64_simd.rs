//! AArch64 AdvSIMD / vector FP / vector memory / structure lifting.
//!
//! Operands are parsed into typed shapes (whole vector, element or element
//! group of a vector, scalar register, general register, immediate, memory)
//! before any lifting decision is taken. Every AdvSIMD mnemonic the decoder
//! produces maps to a typed vector operation; a mnemonic with no typed mapping
//! is reported as opaque rather than guessed.

use super::lift_x86::LiftInsn;
use super::ssa::LiftBuilder;
use super::types::{
    IrOp, IrType, MemShape, ValueId, VecBinOp, VecLane, VecPermuteOp, VecReduceOp, VecTernaryOp,
    VecUnaryOp,
};

// ---------------------------------------------------------------------------
// Operand shape
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Operand {
    /// `v0.4s`, `v0.16b`: a whole vector register.
    Vec {
        reg: String,
        lane: VecLane,
        count: u8,
    },
    /// `v0.s[3]`, `v0.4b[0]`: one element, or a group of `group` elements
    /// starting at element `index`, of a vector register.
    VecElem {
        reg: String,
        lane: VecLane,
        group: u8,
        index: u32,
    },
    /// `b0`, `h0`, `s0`, `d0`, `q0`, and bare `v0`.
    Scalar { reg: String, bits: u8 },
    /// `w0`, `x0`, `sp`.
    Gpr { reg: String, bits: u8 },
    /// `#3`, `#0x1f`, `#0.0`.
    Imm { text: String, int: Option<i64> },
    /// `[x0, #16]`.
    Mem { text: String },
    Other { text: String },
}

struct VecQual {
    count: Option<u8>,
    lane: VecLane,
    index: Option<u32>,
}

fn lane_of_letter(letter: char) -> Option<VecLane> {
    match letter {
        'b' => Some(VecLane::I8),
        'h' => Some(VecLane::I16),
        's' => Some(VecLane::I32),
        'd' => Some(VecLane::I64),
        _ => None,
    }
}

fn lane_bits(lane: VecLane) -> u8 {
    match lane {
        VecLane::I8 => 8,
        VecLane::I16 | VecLane::F16 => 16,
        VecLane::I32 | VecLane::F32 => 32,
        VecLane::I64 | VecLane::F64 => 64,
    }
}

/// Parse the arrangement qualifier of a vector operand: `8b`, `4s`, `s[3]`,
/// `4b[0]`, `2h[1]`.
fn parse_vec_qual(qual: &str) -> Option<VecQual> {
    let q = qual.trim().to_ascii_lowercase();
    let (body, index) = match q.find('[') {
        Some(open) => {
            let close = q.rfind(']')?;
            let idx: u32 = q[open + 1..close].trim().parse().ok()?;
            (&q[..open], Some(idx))
        }
        None => (q.as_str(), None),
    };
    let split = body.find(|c: char| c.is_ascii_alphabetic())?;
    let (digits, letter) = body.split_at(split);
    if letter.len() != 1 {
        return None;
    }
    let lane = lane_of_letter(letter.chars().next()?)?;
    let count = if digits.is_empty() {
        None
    } else {
        Some(digits.parse::<u8>().ok()?)
    };
    Some(VecQual { count, lane, index })
}

fn parse_operand(text: &str) -> Operand {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(body) = lower.strip_prefix('#') {
        let body = body.trim().to_string();
        let int = if let Some(hex) = body.strip_prefix("0x") {
            i64::from_str_radix(hex, 16).ok()
        } else if let Some(hex) = body.strip_prefix("-0x") {
            i64::from_str_radix(hex, 16).ok().map(|v| -v)
        } else {
            body.parse::<i64>().ok()
        };
        return Operand::Imm { text: body, int };
    }
    if lower.starts_with('[') {
        return Operand::Mem {
            text: trimmed.to_string(),
        };
    }
    if let Some(rest) = lower.strip_prefix('v') {
        if let Some(dot) = rest.find('.') {
            let reg = format!("v{}", &rest[..dot]);
            match parse_vec_qual(&rest[dot + 1..]) {
                Some(q) => {
                    return match q.index {
                        Some(index) => Operand::VecElem {
                            reg,
                            lane: q.lane,
                            group: q.count.unwrap_or(1),
                            index,
                        },
                        None => Operand::Vec {
                            reg,
                            lane: q.lane,
                            count: q.count.unwrap_or(1),
                        },
                    }
                }
                None => return Operand::Other { text: trimmed.to_string() },
            }
        }
    }
    let first = lower.chars().next().unwrap_or(' ');
    let tail = &lower[first.len_utf8()..];
    if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
        if "bhsdqv".contains(first) {
            let bits = match first {
                'b' => 8,
                'h' => 16,
                's' => 32,
                'd' => 64,
                _ => 128,
            };
            return Operand::Scalar {
                reg: lower.clone(),
                bits,
            };
        }
        if first == 'w' || first == 'x' {
            return Operand::Gpr {
                reg: lower.clone(),
                bits: if first == 'x' { 64 } else { 32 },
            };
        }
    }
    if matches!(lower.as_str(), "sp" | "lr" | "xzr" | "wzr" | "pc") {
        return Operand::Gpr {
            reg: lower,
            bits: 64,
        };
    }
    Operand::Other {
        text: trimmed.to_string(),
    }
}

fn reg_of(op: &Operand) -> Option<&str> {
    match op {
        Operand::Vec { reg, .. }
        | Operand::VecElem { reg, .. }
        | Operand::Scalar { reg, .. }
        | Operand::Gpr { reg, .. } => Some(reg.as_str()),
        _ => None,
    }
}

fn imm_u32(op: &Operand) -> Option<u32> {
    match op {
        Operand::Imm { int: Some(v), .. } if *v >= 0 => Some(*v as u32),
        _ => None,
    }
}

fn operand_ty(op: &Operand) -> IrType {
    match op {
        Operand::Vec { lane, count, .. } => IrType::Vec128 {
            lane: *lane,
            count: *count,
        },
        Operand::VecElem { lane, .. } => IrType::Vec128 {
            lane: *lane,
            count: (128 / lane_bits(*lane)).max(1),
        },
        Operand::Scalar { bits, .. } => match bits {
            8 => IrType::U8,
            16 => IrType::U16,
            32 => IrType::U32,
            _ => IrType::U64,
        },
        Operand::Gpr { .. } => IrType::U64,
        _ => IrType::U64,
    }
}

/// (lane, count) of the vector arrangement an operand carries.
fn vec_arrangement(op: &Operand) -> Option<(VecLane, u8)> {
    match op {
        Operand::Vec { lane, count, .. } => Some((*lane, *count)),
        Operand::VecElem { lane, .. } => Some((*lane, (128 / lane_bits(*lane)).max(1))),
        _ => None,
    }
}

/// The lane and count of the destination operand. A scalar register names one
/// element of the register file, so the scalar encodings of the
/// shift-by-immediate and fixed-point families (`shl d0, d1, #3`,
/// `scvtf h0, h0, #16`) are the same lane-wise operation with a single lane.
/// Without this the scalar forms carried no arrangement, fell through the
/// vector path and lost their operands entirely.
fn dest_arrangement(op: &Operand) -> (VecLane, u8) {
    if let Some(a) = vec_arrangement(op) {
        return a;
    }
    match op {
        Operand::Scalar { bits, .. } => (
            match bits {
                8 => VecLane::I8,
                16 => VecLane::I16,
                32 => VecLane::I32,
                _ => VecLane::I64,
            },
            1,
        ),
        _ => (VecLane::I8, 16),
    }
}

/// True for a scalar-encoded shift-by-immediate or fixed-point conversion:
/// these name the same mnemonics as the vector forms but carry the shift or
/// scale as an immediate operand and no arrangement. No other lifter owns
/// them, so the vector lifter takes them lane-wise with one element.
fn is_scalar_imm_form(m: &str, ops: &[Operand]) -> bool {
    if !matches!(ops.get(2), Some(Operand::Imm { .. })) {
        return false;
    }
    matches!(
        m,
        "shl"
            | "sshr"
            | "ushr"
            | "ssra"
            | "usra"
            | "srshr"
            | "srsra"
            | "urshr"
            | "ursra"
            | "sli"
            | "sri"
            | "sqshl"
            | "uqshl"
            | "sqshlu"
            | "sqshrn"
            | "sqshrun"
            | "sqrshrn"
            | "sqrshrun"
            | "uqshrn"
            | "uqrshrn"
            | "scvtf"
            | "ucvtf"
            | "fcvtzs"
            | "fcvtzu"
    )
}

/// Vector floating point arrangements are reported with a float lane, so an
/// `fadd v0.4s` result is typed F32 x4 rather than I32 x4.
fn fp_lane(mnemonic: &str, lane: VecLane) -> VecLane {
    if !(mnemonic.starts_with('f') || mnemonic.starts_with("bf")) {
        return lane;
    }
    match lane {
        VecLane::I16 => VecLane::F16,
        VecLane::I32 => VecLane::F32,
        VecLane::I64 => VecLane::F64,
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Mnemonic classification tables
// ---------------------------------------------------------------------------

fn binop_entry(m: &str) -> Option<VecBinOp> {
    Some(match m {
        "add" => VecBinOp::Add,
        "sub" => VecBinOp::Sub,
        "mul" => VecBinOp::Mul,
        "and" => VecBinOp::And,
        "orr" => VecBinOp::Or,
        "eor" => VecBinOp::Xor,
        "bic" => VecBinOp::Andn,
        "orn" => VecBinOp::Orn,
        "smin" => VecBinOp::SMin,
        "smax" => VecBinOp::SMax,
        "umin" => VecBinOp::UMin,
        "umax" => VecBinOp::UMax,
        "smaxp" => VecBinOp::SMaxp,
        "sminp" => VecBinOp::SMinp,
        "umaxp" => VecBinOp::UMaxp,
        "uminp" => VecBinOp::UMinp,
        "cmeq" => VecBinOp::Cmeq,
        "cmgt" => VecBinOp::Cmgt,
        "cmge" => VecBinOp::Cmge,
        "cmhi" => VecBinOp::Cmhi,
        "cmhs" => VecBinOp::Cmhs,
        "cmtst" => VecBinOp::Cmtst,
        "sqadd" => VecBinOp::Sqadd,
        "uqadd" => VecBinOp::Uqadd,
        "sqsub" => VecBinOp::Sqsub,
        "uqsub" => VecBinOp::Uqsub,
        "shadd" => VecBinOp::Shadd,
        "uhadd" => VecBinOp::Uhadd,
        "shsub" => VecBinOp::Shsub,
        "uhsub" => VecBinOp::Uhsub,
        "srhadd" => VecBinOp::Srhadd,
        "urhadd" => VecBinOp::Urhadd,
        "sabd" => VecBinOp::Sabd,
        "uabd" => VecBinOp::Uabd,
        "suqadd" => VecBinOp::Suqadd,
        "usqadd" => VecBinOp::Usqadd,
        "sadalp" => VecBinOp::Sadalp,
        "uadalp" => VecBinOp::Uadalp,
        "sshl" => VecBinOp::Sshl,
        "ushl" => VecBinOp::Ushl,
        "sqshl" => VecBinOp::Sqshl,
        "uqshl" => VecBinOp::Uqshl,
        "srshl" => VecBinOp::Srshl,
        "urshl" => VecBinOp::Urshl,
        "sqrshl" => VecBinOp::Sqrshl,
        "uqrshl" => VecBinOp::Uqrshl,
        "ssra" => VecBinOp::Ssra,
        "usra" => VecBinOp::Usra,
        "srsra" => VecBinOp::Srsra,
        "ursra" => VecBinOp::Ursra,
        "sli" => VecBinOp::Sli,
        "sri" => VecBinOp::Sri,
        "sqdmulh" => VecBinOp::Sqdmulh,
        "sqrdmulh" => VecBinOp::Sqrdmulh,
        "pmul" => VecBinOp::Pmul,
        "pmull" => VecBinOp::Pmull,
        "pmull2" => VecBinOp::Pmull2,
        "saddl" => VecBinOp::Saddl,
        "saddl2" => VecBinOp::Saddl2,
        "uaddl" => VecBinOp::Uaddl,
        "uaddl2" => VecBinOp::Uaddl2,
        "ssubl" => VecBinOp::Ssubl,
        "ssubl2" => VecBinOp::Ssubl2,
        "usubl" => VecBinOp::Usubl,
        "usubl2" => VecBinOp::Usubl2,
        "smull" => VecBinOp::Smull,
        "smull2" => VecBinOp::Smull2,
        "umull" => VecBinOp::Umull,
        "umull2" => VecBinOp::Umull2,
        "sqdmull" => VecBinOp::Sqdmull,
        "sqdmull2" => VecBinOp::Sqdmull2,
        "saddw" => VecBinOp::Saddw,
        "saddw2" => VecBinOp::Saddw2,
        "uaddw" => VecBinOp::Uaddw,
        "uaddw2" => VecBinOp::Uaddw2,
        "ssubw" => VecBinOp::Ssubw,
        "ssubw2" => VecBinOp::Ssubw2,
        "usubw" => VecBinOp::Usubw,
        "usubw2" => VecBinOp::Usubw2,
        "addhn" => VecBinOp::Addhn,
        "addhn2" => VecBinOp::Addhn2,
        "raddhn" => VecBinOp::Raddhn,
        "raddhn2" => VecBinOp::Raddhn2,
        "subhn" => VecBinOp::Subhn,
        "subhn2" => VecBinOp::Subhn2,
        "rsubhn" => VecBinOp::Rsubhn,
        "rsubhn2" => VecBinOp::Rsubhn2,
        "addp" => VecBinOp::Addp,
        "fadd" => VecBinOp::FAdd,
        "fsub" => VecBinOp::FSub,
        "fmul" => VecBinOp::FMul,
        "fdiv" => VecBinOp::FDiv,
        "fmin" => VecBinOp::FMin,
        "fmax" => VecBinOp::FMax,
        "fminnm" => VecBinOp::FMinNm,
        "fmaxnm" => VecBinOp::FMaxNm,
        "fcmeq" => VecBinOp::FCmeq,
        "fcmgt" => VecBinOp::FCmgt,
        "fcmge" => VecBinOp::FCmge,
        "facge" => VecBinOp::Facge,
        "facgt" => VecBinOp::Facgt,
        "fabd" => VecBinOp::Fabd,
        "fmulx" => VecBinOp::FMulx,
        "frecps" => VecBinOp::FRecps,
        "frsqrts" => VecBinOp::FRsqrts,
        "faddp" => VecBinOp::FAddp,
        "fmaxp" => VecBinOp::FMaxp,
        "fminp" => VecBinOp::FMinp,
        "fmaxnmp" => VecBinOp::FMaxNmp,
        "fminnmp" => VecBinOp::FMinNmp,
        _ => return None,
    })
}

fn unary_entry(m: &str) -> Option<VecUnaryOp> {
    Some(match m {
        "abs" => VecUnaryOp::Abs,
        "neg" => VecUnaryOp::Neg,
        "mvn" | "not" => VecUnaryOp::Not,
        "cnt" => VecUnaryOp::Cnt,
        "cls" => VecUnaryOp::Cls,
        "clz" => VecUnaryOp::Clz,
        "rbit" => VecUnaryOp::Rbit,
        "sqabs" => VecUnaryOp::Sqabs,
        "sqneg" => VecUnaryOp::Sqneg,
        "fabs" => VecUnaryOp::FAbs,
        "fneg" => VecUnaryOp::FNeg,
        "fsqrt" => VecUnaryOp::FSqrt,
        "frecpe" => VecUnaryOp::FRecpe,
        "frsqrte" => VecUnaryOp::FRsqrte,
        "urecpe" => VecUnaryOp::Urecpe,
        "ursqrte" => VecUnaryOp::Ursqrte,
        "xtn" => VecUnaryOp::Xtn,
        "xtn2" => VecUnaryOp::Xtn2,
        "sqxtn" => VecUnaryOp::Sqxtn,
        "sqxtn2" => VecUnaryOp::Sqxtn2,
        "uqxtn" => VecUnaryOp::Uqxtn,
        "uqxtn2" => VecUnaryOp::Uqxtn2,
        "sqxtun" => VecUnaryOp::Sqxtun,
        "sqxtun2" => VecUnaryOp::Sqxtun2,
        "saddlp" => VecUnaryOp::Saddlp,
        "uaddlp" => VecUnaryOp::Uaddlp,
        "shl" => VecUnaryOp::Shl,
        "sshr" => VecUnaryOp::SShr,
        "ushr" => VecUnaryOp::UShr,
        "srshr" => VecUnaryOp::Srshr,
        "urshr" => VecUnaryOp::Urshr,
        "sxtl" | "sshll" => VecUnaryOp::Sshll,
        "sxtl2" | "sshll2" => VecUnaryOp::Sshll2,
        "uxtl" | "ushll" | "shll" => VecUnaryOp::Ushll,
        "uxtl2" | "ushll2" | "shll2" => VecUnaryOp::Ushll2,
        "sqshl" => VecUnaryOp::Sqshl,
        "uqshl" => VecUnaryOp::Uqshl,
        "sqshlu" => VecUnaryOp::Sqshlu,
        "shrn" => VecUnaryOp::Shrn,
        "shrn2" => VecUnaryOp::Shrn2,
        "rshrn" => VecUnaryOp::Rshrn,
        "rshrn2" => VecUnaryOp::Rshrn2,
        "sqshrn" => VecUnaryOp::Sqshrn,
        "sqshrn2" => VecUnaryOp::Sqshrn2,
        "uqshrn" => VecUnaryOp::Uqshrn,
        "uqshrn2" => VecUnaryOp::Uqshrn2,
        "sqrshrn" => VecUnaryOp::Sqrshrn,
        "sqrshrn2" => VecUnaryOp::Sqrshrn2,
        "uqrshrn" => VecUnaryOp::Uqrshrn,
        "uqrshrn2" => VecUnaryOp::Uqrshrn2,
        "sqshrun" => VecUnaryOp::Sqshrun,
        "sqshrun2" => VecUnaryOp::Sqshrun2,
        "sqrshrun" => VecUnaryOp::Sqrshrun,
        "sqrshrun2" => VecUnaryOp::Sqrshrun2,
        "uqshrun" => VecUnaryOp::Uqshrun,
        "uqshrun2" => VecUnaryOp::Uqshrun2,
        "frintn" => VecUnaryOp::Frintn,
        "frintp" => VecUnaryOp::Frintp,
        "frintm" => VecUnaryOp::Frintm,
        "frintz" => VecUnaryOp::Frintz,
        "frinta" => VecUnaryOp::Frinta,
        "frintx" => VecUnaryOp::Frintx,
        "frinti" => VecUnaryOp::Frinti,
        "frint32z" => VecUnaryOp::Frint32z,
        "frint32x" => VecUnaryOp::Frint32x,
        "frint64z" => VecUnaryOp::Frint64z,
        "frint64x" => VecUnaryOp::Frint64x,
        "fcvtns" => VecUnaryOp::Fcvtns,
        "fcvtps" => VecUnaryOp::Fcvtps,
        "fcvtms" => VecUnaryOp::Fcvtms,
        "fcvtzs" => VecUnaryOp::Fcvtzs,
        "fcvtas" => VecUnaryOp::Fcvtas,
        "fcvtnu" => VecUnaryOp::Fcvtnu,
        "fcvtpu" => VecUnaryOp::Fcvtpu,
        "fcvtmu" => VecUnaryOp::Fcvtmu,
        "fcvtzu" => VecUnaryOp::Fcvtzu,
        "fcvtau" => VecUnaryOp::Fcvtau,
        "scvtf" => VecUnaryOp::Scvtf,
        "ucvtf" => VecUnaryOp::Ucvtf,
        "fcvtl" => VecUnaryOp::Fcvtl,
        "fcvtl2" => VecUnaryOp::Fcvtl2,
        "fcvtn" => VecUnaryOp::Fcvtn,
        "fcvtn2" => VecUnaryOp::Fcvtn2,
        "fcvtxn" => VecUnaryOp::Fcvtxn,
        "fcvtxn2" => VecUnaryOp::Fcvtxn2,
        "bfcvtn" => VecUnaryOp::Bfcvtn,
        "bfcvtn2" => VecUnaryOp::Bfcvtn2,
        _ => return None,
    })
}

/// Compare-against-zero forms (`cmeq v0.8b, v1.8b, #0`) take a vector and an
/// immediate; they are unary operations.
fn zero_cmp_entry(m: &str) -> Option<VecUnaryOp> {
    Some(match m {
        "cmeq" => VecUnaryOp::CmeqZero,
        "cmgt" => VecUnaryOp::CmgtZero,
        "cmge" => VecUnaryOp::CmgeZero,
        "cmle" => VecUnaryOp::CmleZero,
        "cmlt" => VecUnaryOp::CmltZero,
        "fcmeq" => VecUnaryOp::FCmeqZero,
        "fcmgt" => VecUnaryOp::FCmgtZero,
        "fcmge" => VecUnaryOp::FCmgeZero,
        "fcmle" => VecUnaryOp::FCmleZero,
        "fcmlt" => VecUnaryOp::FCmltZero,
        _ => return None,
    })
}

/// Accumulating shift/insert forms whose destination is also a source and that
/// carry a shift amount.
fn accum_imm_mnemonic(m: &str) -> bool {
    matches!(m, "ssra" | "usra" | "srsra" | "ursra" | "sli" | "sri")
}

fn ternary_entry(m: &str) -> Option<VecTernaryOp> {
    Some(match m {
        "mla" => VecTernaryOp::Mla,
        "mls" => VecTernaryOp::Mls,
        "bsl" => VecTernaryOp::Bsl,
        "bit" => VecTernaryOp::Bit,
        "bif" => VecTernaryOp::Bif,
        "fmla" => VecTernaryOp::Fmla,
        "fmls" => VecTernaryOp::Fmls,
        "saba" => VecTernaryOp::Saba,
        "uaba" => VecTernaryOp::Uaba,
        "sabal" => VecTernaryOp::Sabal,
        "uabal" => VecTernaryOp::Uabal,
        "smlal" => VecTernaryOp::Smlal,
        "smlal2" => VecTernaryOp::Smlal2,
        "umlal" => VecTernaryOp::Umlal,
        "umlal2" => VecTernaryOp::Umlal2,
        "smlsl" => VecTernaryOp::Smlsl,
        "smlsl2" => VecTernaryOp::Smlsl2,
        "umlsl" => VecTernaryOp::Umlsl,
        "umlsl2" => VecTernaryOp::Umlsl2,
        "sqdmlal" => VecTernaryOp::Sqdmlal,
        "sqdmlal2" => VecTernaryOp::Sqdmlal2,
        "sqdmlsl" => VecTernaryOp::Sqdmlsl,
        "sqdmlsl2" => VecTernaryOp::Sqdmlsl2,
        "sqrdmlah" => VecTernaryOp::Sqrdmlah,
        "sqrdmlsh" => VecTernaryOp::Sqrdmlsh,
        "sdot" => VecTernaryOp::Sdot,
        "udot" => VecTernaryOp::Udot,
        "sudot" => VecTernaryOp::Sudot,
        "usdot" => VecTernaryOp::Usdot,
        "bfdot" => VecTernaryOp::Bfdot,
        "bfmlalb" => VecTernaryOp::Bfmlalb,
        "bfmlalt" => VecTernaryOp::Bfmlalt,
        "fmlal" => VecTernaryOp::Fmlal,
        "fmlal2" => VecTernaryOp::Fmlal2,
        "fmlsl" => VecTernaryOp::Fmlsl,
        "fmlsl2" => VecTernaryOp::Fmlsl2,
        _ => return None,
    })
}

fn reduce_entry(m: &str) -> Option<VecReduceOp> {
    Some(match m {
        "addv" => VecReduceOp::Addv,
        "addp" => VecReduceOp::Addp,
        "smaxv" => VecReduceOp::SMaxv,
        "sminv" => VecReduceOp::SMinv,
        "umaxv" => VecReduceOp::UMaxv,
        "uminv" => VecReduceOp::UMinv,
        "saddlv" => VecReduceOp::Saddlv,
        "uaddlv" => VecReduceOp::Uaddlv,
        "fmaxv" => VecReduceOp::FMaxv,
        "fminv" => VecReduceOp::FMinv,
        "fmaxnmv" => VecReduceOp::FMaxNmv,
        "fminnmv" => VecReduceOp::FMinNmv,
        _ => return None,
    })
}

fn permute_entry(m: &str) -> Option<VecPermuteOp> {
    Some(match m {
        "ext" => VecPermuteOp::Ext,
        "zip1" => VecPermuteOp::Zip1,
        "zip2" => VecPermuteOp::Zip2,
        "uzp1" => VecPermuteOp::Uzp1,
        "uzp2" => VecPermuteOp::Uzp2,
        "trn1" => VecPermuteOp::Trn1,
        "trn2" => VecPermuteOp::Trn2,
        "rev16" => VecPermuteOp::Rev16,
        "rev32" => VecPermuteOp::Rev32,
        "rev64" => VecPermuteOp::Rev64,
        "tbl" => VecPermuteOp::Tbl,
        "tbx" => VecPermuteOp::Tbx,
        _ => return None,
    })
}

fn is_move_mnemonic(m: &str) -> bool {
    matches!(
        m,
        "dup" | "ins" | "umov" | "smov" | "movi" | "mvni" | "fmov" | "mov"
    )
}

fn is_structure_mem(m: &str) -> bool {
    matches!(
        m,
        "ld1" | "ld2" | "ld3" | "ld4" | "ld1r" | "ld2r" | "ld3r" | "ld4r" | "st1" | "st2" | "st3"
            | "st4"
    )
}

fn is_vector_mem(m: &str) -> bool {
    is_structure_mem(m)
        || matches!(
            m,
            "ldr" | "str" | "ldur" | "stur" | "ldp" | "stp" | "ldnp" | "stnp"
        )
}

// ---------------------------------------------------------------------------
// Vector crypto (data-processing vector crypto, and the three-source forms)
// ---------------------------------------------------------------------------

/// How a vector crypto instruction moves data. The shape decides which
/// operands are inputs: an accumulating form reads its destination as well as
/// writing it, so getting it wrong would drop a real input.
#[derive(Clone, Copy)]
enum CryptoShape {
    /// `Vd = op(Vn)`
    Src1(VecUnaryOp),
    /// `Vd = op(Vd, Vn)`
    Acc1(VecBinOp),
    /// `Vd = op(Vn, Vm)` (with `xar`'s rotate amount in the immediate)
    Src2(VecBinOp),
    /// `Vd = op(Vd, Vn, Vm)` — `Vm.<T>[i]` in the sm3tt forms.
    Acc2(VecTernaryOp),
    /// `Vd = op(Vn, Vm, Va)`
    Src3(VecTernaryOp),
}

fn crypto_entry(m: &str) -> Option<CryptoShape> {
    use CryptoShape::*;
    Some(match m {
        "aese" => Acc1(VecBinOp::AesE),
        "aesd" => Acc1(VecBinOp::AesD),
        "aesmc" => Src1(VecUnaryOp::AesMc),
        "aesimc" => Src1(VecUnaryOp::AesImc),
        "sha1h" => Src1(VecUnaryOp::Sha1H),
        "sha1su1" => Acc1(VecBinOp::Sha1Su1),
        "sha256su0" => Src1(VecUnaryOp::Sha256Su0),
        "sha512su0" => Src1(VecUnaryOp::Sha512Su0),
        "sha1c" => Acc2(VecTernaryOp::Sha1C),
        "sha1p" => Acc2(VecTernaryOp::Sha1P),
        "sha1m" => Acc2(VecTernaryOp::Sha1M),
        "sha1su0" => Acc2(VecTernaryOp::Sha1Su0),
        "sha256h" => Acc2(VecTernaryOp::Sha256H),
        "sha256h2" => Acc2(VecTernaryOp::Sha256H2),
        "sha256su1" => Acc2(VecTernaryOp::Sha256Su1),
        "sha512h" => Acc2(VecTernaryOp::Sha512H),
        "sha512h2" => Acc2(VecTernaryOp::Sha512H2),
        "sha512su1" => Acc2(VecTernaryOp::Sha512Su1),
        "sm3partw1" => Acc2(VecTernaryOp::Sm3PartW1),
        "sm3partw2" => Acc2(VecTernaryOp::Sm3PartW2),
        "sm3tt1a" => Acc2(VecTernaryOp::Sm3Tt1a),
        "sm3tt1b" => Acc2(VecTernaryOp::Sm3Tt1b),
        "sm3tt2a" => Acc2(VecTernaryOp::Sm3Tt2a),
        "sm3tt2b" => Acc2(VecTernaryOp::Sm3Tt2b),
        "sm3ss1" => Src3(VecTernaryOp::Sm3Ss1),
        "sm4e" => Acc1(VecBinOp::Sm4E),
        "sm4ekey" => Src2(VecBinOp::Sm4EKey),
        "rax1" => Src2(VecBinOp::Rax1),
        "eor3" => Src3(VecTernaryOp::Eor3),
        "bcax" => Src3(VecTernaryOp::Bcax),
        "xar" => Src2(VecBinOp::Xar),
        _ => return None,
    })
}

/// The type a crypto result is typed at. The destination arrangement wins; the
/// SHA state forms name the destination `q0`/`s0` (the register, not an
/// arrangement), so the first arranged source supplies the lane and count.
fn crypto_ty(ops: &[Operand]) -> IrType {
    if let Some((lane, count)) = vec_arrangement(&ops[0]) {
        return IrType::Vec128 { lane, count };
    }
    for op in ops.iter().skip(1) {
        if let Some((lane, count)) = vec_arrangement(op) {
            return IrType::Vec128 { lane, count };
        }
    }
    operand_ty(&ops[0])
}

fn lane_count_of(ty: IrType) -> (VecLane, u8) {
    match ty {
        IrType::Vec128 { lane, count } => (lane, count),
        IrType::U32 => (VecLane::I32, 1),
        IrType::U16 => (VecLane::I16, 1),
        IrType::U8 => (VecLane::I8, 1),
        _ => (VecLane::I64, 1),
    }
}

fn lift_crypto(
    builder: &mut LiftBuilder<'_>,
    shape: CryptoShape,
    ops: &[Operand],
) -> bool {
    let ty = crypto_ty(ops);
    let (lane, count) = lane_count_of(ty);
    let a_name = match reg_of(&ops[0]) {
        Some(n) => n.to_string(),
        None => return false,
    };
    let imm = ops.iter().skip(3).find_map(imm_u32).unwrap_or(0);
    let v = match shape {
        CryptoShape::Src1(op) => {
            let value = match ops.get(1).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            builder.emit(
                ty,
                IrOp::VUnary {
                    op,
                    value,
                    lane,
                    count,
                    imm: 0,
                },
            )
        }
        CryptoShape::Acc1(op) => {
            let lhs = builder.read(&a_name, ty);
            let rhs = match ops.get(1).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            builder.emit(
                ty,
                IrOp::VBin {
                    op,
                    lhs,
                    rhs,
                    lane,
                    count,
                    imm: 0,
                },
            )
        }
        CryptoShape::Src2(op) => {
            let lhs = match ops.get(1).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            let rhs = match ops.get(2).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            builder.emit(
                ty,
                IrOp::VBin {
                    op,
                    lhs,
                    rhs,
                    lane,
                    count,
                    imm,
                },
            )
        }
        CryptoShape::Acc2(op) => {
            let a = builder.read(&a_name, ty);
            let b = match ops.get(1).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            let c = match ops.get(2).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            builder.emit(
                ty,
                IrOp::VTernary {
                    op,
                    a,
                    b,
                    c,
                    lane,
                    count,
                },
            )
        }
        CryptoShape::Src3(op) => {
            let a = match ops.get(1).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            let b = match ops.get(2).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            let c = match ops.get(3).and_then(|o| read_vec_operand(builder, o, ty)) {
                Some(v) => v,
                None => return false,
            };
            builder.emit(
                ty,
                IrOp::VTernary {
                    op,
                    a,
                    b,
                    c,
                    lane,
                    count,
                },
            )
        }
    };
    builder.write(&a_name, ty, v);
    true
}

/// True when the mnemonic names a vector operation this lifter owns.
fn is_simd_ops_mnemonic(m: &str) -> bool {
    binop_entry(m).is_some()
        || unary_entry(m).is_some()
        || zero_cmp_entry(m).is_some()
        || ternary_entry(m).is_some()
        || reduce_entry(m).is_some()
        || permute_entry(m).is_some()
        || is_move_mnemonic(m)
        || m == "fcmla"
        || crypto_entry(m).is_some()
}

fn is_vector_reg_operand(op: &Operand) -> bool {
    matches!(
        op,
        Operand::Vec { .. } | Operand::VecElem { .. } | Operand::Scalar { .. }
    )
}

// ---------------------------------------------------------------------------
// Text helpers (claims)
// ---------------------------------------------------------------------------

fn parse_lane_qual(text: &str) -> Option<(VecLane, u8)> {
    let t = text.trim();
    let idx = t.find('.')?;
    let qual = parse_vec_qual(&t[idx + 1..])?;
    Some((qual.lane, qual.count.unwrap_or(1)))
}

fn lane_from_operands(ops: &[String]) -> (VecLane, u8) {
    for op in ops {
        if let Some(q) = parse_lane_qual(op) {
            return q;
        }
    }
    (VecLane::I8, 16)
}

fn aux_qual(lane: VecLane, count: u8) -> String {
    let letter = match lane {
        VecLane::I8 => "b",
        VecLane::I16 | VecLane::F16 => "h",
        VecLane::I32 | VecLane::F32 => "s",
        VecLane::I64 | VecLane::F64 => "d",
    };
    format!(".{count}{letter}")
}

fn strip_qual(name: &str) -> String {
    name.split('.').next().unwrap_or(name).to_string()
}

fn looks_vector(insn: &LiftInsn) -> bool {
    let m = insn.mnemonic.to_ascii_lowercase();
    if is_vector_mem(&m) {
        return true;
    }
    if !is_simd_ops_mnemonic(&m) {
        return false;
    }
    insn.operands.iter().any(|o| o.contains('.'))
}

/// Claim text for vector / SIMD ops.
pub fn lift_claims(insn: &LiftInsn) -> Option<Vec<String>> {
    if !looks_vector(insn) && !is_vector_mem(&insn.mnemonic) {
        return None;
    }
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    let ops = &insn.operands;
    let (lane, count) = lane_from_operands(ops);
    let qual = aux_qual(lane, count);
    let a = ops.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if ops.len() > 1 {
        ops[1..].join(", ")
    } else {
        String::new()
    };
    if is_vector_mem(&mnemonic) {
        return Some(vec![format!("{mnemonic}{qual}({});", ops.join(", "))]);
    }
    Some(vec![format!(
        "{} = {}{}({});",
        strip_qual(a),
        mnemonic,
        qual,
        rest
    )])
}

// ---------------------------------------------------------------------------
// Lifting
// ---------------------------------------------------------------------------

fn opaque_out(builder: &mut LiftBuilder<'_>, mnemonic: &str, raw: &[String]) {
    builder.opaque(mnemonic, raw);
}

/// Lift vector/SIMD into SSA. Returns true when handled.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) -> bool {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    let raw = &insn.operands;
    let ops: Vec<Operand> = raw.iter().map(|o| parse_operand(o)).collect();

    // --- vector memory and structure forms --------------------------------
    if matches!(
        mnemonic.as_str(),
        "ldp" | "stp" | "ldnp" | "stnp" | "ldr" | "str" | "ldur" | "stur"
    ) {
        if !ops.first().map(is_vector_reg_operand).unwrap_or(false) {
            return false;
        }
        lift_load_store(builder, &mnemonic, &ops);
        return true;
    }
    if is_structure_mem(&mnemonic) {
        lift_structure_mem(builder, &mnemonic, raw, &ops);
        return true;
    }

    // --- vector arithmetic and moves --------------------------------------
    // Vector crypto is dispatched before the arrangement guard: the SHA state
    // forms name their operands `q0`/`s0`, which carry no arrangement at all.
    if let Some(shape) = crypto_entry(&mnemonic) {
        if lift_crypto(builder, shape, &ops) {
            return true;
        }
        opaque_out(builder, &mnemonic, raw);
        return true;
    }
    if !is_simd_ops_mnemonic(&mnemonic) {
        return false;
    }
    if !raw.iter().any(|o| o.contains('.')) && !is_scalar_imm_form(&mnemonic, &ops) {
        // Scalar forms belong to the scalar FP / general lifters, except the
        // shift-by-immediate and fixed-point encodings, which no other lifter
        // owns and which are lifted here lane-wise with one element.
        return false;
    }

    if is_move_mnemonic(&mnemonic) {
        if lift_move(builder, &mnemonic, &ops) {
            return true;
        }
        opaque_out(builder, &mnemonic, raw);
        return true;
    }

    if let Some(op) = permute_entry(&mnemonic) {
        lift_permute(builder, &mnemonic, op, &ops);
        return true;
    }

    if mnemonic == "fcmla" {
        if lift_fcmla(builder, &ops) {
            return true;
        }
        opaque_out(builder, &mnemonic, raw);
        return true;
    }

    if let Some(op) = ternary_entry(&mnemonic) {
        if lift_ternary(builder, &mnemonic, op, &ops) {
            return true;
        }
    }

    // Across-lanes reductions: 2 operands, scalar destination.
    if let Some(op) = reduce_entry(&mnemonic) {
        if ops.len() == 2 && lift_reduce(builder, &mnemonic, op, &ops) {
            return true;
        }
    }

    if let Some(op) = binop_entry(&mnemonic) {
        let third_is_imm = matches!(ops.get(2), Some(Operand::Imm { .. }));
        if third_is_imm && accum_imm_mnemonic(&mnemonic) {
            if lift_bin_imm_accum(builder, op, &ops) {
                return true;
            }
        } else if !third_is_imm || ops.len() < 3 {
            if lift_binary(builder, &mnemonic, op, &ops) {
                return true;
            }
        }
    }

    if let Some(op) = zero_cmp_entry(&mnemonic) {
        if matches!(ops.get(2), Some(Operand::Imm { .. }))
            && lift_unary(builder, &mnemonic, op, &ops, 0)
        {
            return true;
        }
    }

    if let Some(op) = unary_entry(&mnemonic) {
        let imm = ops.get(2).and_then(imm_u32).unwrap_or(0);
        if lift_unary(builder, &mnemonic, op, &ops, imm) {
            return true;
        }
    }

    opaque_out(builder, &mnemonic, raw);
    true
}

fn lift_load_store(builder: &mut LiftBuilder<'_>, mnemonic: &str, ops: &[Operand]) {
    let first = &ops[0];
    let bits: u32 = match first {
        Operand::Scalar { bits, .. } => (*bits).into(),
        Operand::Vec { lane, count, .. } => (lane_bits(*lane) as u32) * (*count as u32),
        _ => 64,
    };
    let ty = operand_ty(first);
    let addr_text = ops
        .iter()
        .find_map(|o| match o {
            Operand::Mem { text } => Some(text.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "[sp]".to_string());
    let addr = builder.emit(
        IrType::Ptr,
        IrOp::AddressOf {
            expr: addr_text,
            ty: IrType::Ptr,
        },
    );
    if matches!(mnemonic, "ldp" | "stp" | "ldnp" | "stnp") {
        let a = reg_of(first).unwrap_or("v0").to_string();
        let b = ops
            .get(1)
            .and_then(reg_of)
            .unwrap_or("v1")
            .to_string();
        if mnemonic.starts_with("ld") {
            let v = builder.emit(ty, IrOp::LoadPair { addr, bits });
            builder.write(&a, ty, v);
            builder.write(&b, ty, v);
        } else {
            let lo = builder.read(&a, ty);
            let hi = builder.read(&b, ty);
            builder.emit(
                IrType::Void,
                IrOp::StorePair {
                    addr,
                    lo,
                    hi,
                    bits,
                },
            );
        }
        return;
    }
    let a = reg_of(first).unwrap_or("v0").to_string();
    if mnemonic.starts_with("ld") {
        let v = builder.emit(
            ty,
            IrOp::Load {
                addr,
                shape: MemShape::Scalar { bits },
            },
        );
        builder.write(&a, ty, v);
    } else {
        let val = builder.read(&a, ty);
        builder.emit(
            IrType::Void,
            IrOp::Store {
                addr,
                value: val,
                shape: MemShape::Scalar { bits },
            },
        );
    }
}

fn lift_structure_mem(
    builder: &mut LiftBuilder<'_>,
    mnemonic: &str,
    raw: &[String],
    ops: &[Operand],
) {
    let regs = mnemonic
        .chars()
        .find(|c| c.is_ascii_digit())
        .and_then(|c| c.to_digit(10))
        .unwrap_or(1) as u8;
    let replicate = mnemonic.ends_with('r');
    let (lane, count) = lane_from_operands(raw);
    let ty = IrType::Vec128 { lane, count };
    let addr_text = ops
        .iter()
        .rev()
        .find_map(|o| match o {
            Operand::Mem { text } => Some(text.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "[x0]".to_string());
    let addr = builder.emit(
        IrType::Ptr,
        IrOp::AddressOf {
            expr: addr_text,
            ty: IrType::Ptr,
        },
    );
    let shape = MemShape::Structure {
        regs,
        lane,
        count,
        replicate,
    };
    let dest = ops
        .iter()
        .find_map(reg_of)
        .unwrap_or("v0")
        .to_string();
    if mnemonic.starts_with("ld") {
        let v = builder.emit(ty, IrOp::LoadStruct { addr, shape });
        builder.write(&dest, ty, v);
    } else {
        let val = builder.read(&dest, ty);
        builder.emit(
            IrType::Void,
            IrOp::StoreStruct {
                addr,
                values: vec![val],
                shape,
            },
        );
    }
}

/// Element and immediate moves: `dup`, `movi`, `mvni`, `ins`, `umov`, `smov`,
/// `fmov` and the `mov` aliases the decoder emits for them.
fn lift_move(builder: &mut LiftBuilder<'_>, mnemonic: &str, ops: &[Operand]) -> bool {
    let dest = &ops[0];
    let src = match ops.get(1) {
        Some(s) => s,
        None => return false,
    };
    match mnemonic {
        "dup" | "movi" | "mvni" => {
            let (lane, count) = match vec_arrangement(dest) {
                Some(a) => a,
                None => return false,
            };
            let ty = IrType::Vec128 { lane, count };
            let value = match src {
                Operand::Imm { text, int } => {
                    let val = match int {
                        Some(v) => *v as u64,
                        None => text.parse::<u64>().unwrap_or(0),
                    };
                    builder.const_u(val, IrType::U64)
                }
                Operand::VecElem { reg, lane: el, index, .. } => {
                    let whole = builder.read(reg, IrType::Vec128 {
                        lane: *el,
                        count: (128 / lane_bits(*el)).max(1),
                    });
                    builder.emit(
                        operand_ty(src),
                        IrOp::VExtract {
                            value: whole,
                            lane_index: *index as u8,
                            lane: *el,
                            signed: false,
                        },
                    )
                }
                other => match reg_of(other) {
                    Some(r) => builder.read(r, operand_ty(other)),
                    None => return false,
                },
            };
            let v = builder.emit(ty, IrOp::VDup { value, lane, count });
            let a = reg_of(dest).unwrap_or("v0").to_string();
            builder.write(&a, ty, v);
            true
        }
        "fmov" => {
            // Vector immediate move: every lane is set to the float constant.
            let (lane, count) = match vec_arrangement(dest) {
                Some(a) => a,
                None => return false,
            };
            let bits = match src {
                Operand::Imm { text, .. } => {
                    let f: f64 = match text.parse() {
                        Ok(v) => v,
                        Err(_) => return false,
                    };
                    if lane_bits(lane) == 64 {
                        f.to_bits()
                    } else {
                        (f as f32).to_bits() as u64
                    }
                }
                _ => return false,
            };
            let ty = IrType::Vec128 { lane, count };
            let value = builder.const_u(bits, IrType::U64);
            let v = builder.emit(ty, IrOp::VDup { value, lane, count });
            let a = reg_of(dest).unwrap_or("v0").to_string();
            builder.write(&a, ty, v);
            true
        }
        "ins" => {
            let (lane, count) = match vec_arrangement(dest) {
                Some(a) => a,
                None => return false,
            };
            let index = match dest {
                Operand::VecElem { index, .. } => *index,
                _ => 0,
            }
            .min(count.saturating_sub(1) as u32) as u8;
            let ty = IrType::Vec128 { lane, count };
            let dest_val = builder.read(reg_of(dest).unwrap_or("v0"), ty);
            let src_val = match reg_of(src) {
                Some(r) => builder.read(r, operand_ty(src)),
                None => return false,
            };
            let v = builder.emit(
                ty,
                IrOp::VIns {
                    dest: dest_val,
                    value: src_val,
                    lane_index: index,
                    lane,
                },
            );
            let a = reg_of(dest).unwrap_or("v0").to_string();
            builder.write(&a, ty, v);
            true
        }
        "umov" | "smov" => {
            let (lane, _) = match vec_arrangement(src) {
                Some(a) => a,
                None => return false,
            };
            let index = match src {
                Operand::VecElem { index, .. } => *index,
                _ => 0,
            } as u8;
            let whole = builder.read(
                reg_of(src).unwrap_or("v0"),
                IrType::Vec128 {
                    lane,
                    count: (128 / lane_bits(lane)).max(1),
                },
            );
            let ty = operand_ty(dest);
            let v = builder.emit(
                ty,
                IrOp::VExtract {
                    value: whole,
                    lane_index: index,
                    lane,
                    signed: mnemonic == "smov",
                },
            );
            let a = reg_of(dest).unwrap_or("w0").to_string();
            builder.write(&a, ty, v);
            true
        }
        "mov" => match (dest, src) {
            // `mov d0, v1.d[1]` / `mov s0, v1.s[2]` — the DUP (element) alias
            // that writes the selected lane into a scalar register. The
            // destination register name states whether the lane is read as a
            // float, so `s0` takes an F32 lane and `d0` an F64 one.
            (Operand::Scalar { .. }, Operand::VecElem { lane, index, reg, .. }) => {
                let dest_name = reg_of(dest).unwrap_or("d0").to_string();
                let float = matches!(
                    dest_name.as_bytes().first().copied(),
                    Some(b's') | Some(b'd') | Some(b'h')
                );
                let lane = if float { fp_lane("f", *lane) } else { *lane };
                let ty = match lane {
                    VecLane::F16 => IrType::F16,
                    VecLane::F32 => IrType::F32,
                    VecLane::F64 => IrType::F64,
                    other => IrType::from_bits(lane_bits(other) as u32, false),
                };
                let whole = builder.read(
                    reg,
                    IrType::Vec128 {
                        lane,
                        count: (128 / lane_bits(lane)).max(1),
                    },
                );
                let v = builder.emit(
                    ty,
                    IrOp::VExtract {
                        value: whole,
                        lane_index: *index as u8,
                        lane,
                        signed: false,
                    },
                );
                builder.write(&dest_name, ty, v);
                true
            }
            // `mov w0, v1.s[1]` — the UMOV alias.
            (Operand::Gpr { .. }, Operand::VecElem { lane, index, reg, .. }) => {
                let whole = builder.read(
                    reg,
                    IrType::Vec128 {
                        lane: *lane,
                        count: (128 / lane_bits(*lane)).max(1),
                    },
                );
                let ty = operand_ty(dest);
                let v = builder.emit(
                    ty,
                    IrOp::VExtract {
                        value: whole,
                        lane_index: *index as u8,
                        lane: *lane,
                        signed: false,
                    },
                );
                let a = reg_of(dest).unwrap_or("w0").to_string();
                builder.write(&a, ty, v);
                true
            }
            // `mov v0.s[1], w0` — the INS alias.
            (
                Operand::VecElem {
                    lane,
                    index,
                    reg,
                    ..
                },
                src,
            ) => {
                let count = (128 / lane_bits(*lane)).max(1);
                let ty = IrType::Vec128 {
                    lane: *lane,
                    count,
                };
                let dest_val = builder.read(reg, ty);
                let src_val = match reg_of(src) {
                    Some(r) => builder.read(r, operand_ty(src)),
                    None => return false,
                };
                let v = builder.emit(
                    ty,
                    IrOp::VIns {
                        dest: dest_val,
                        value: src_val,
                        lane_index: *index as u8,
                        lane: *lane,
                    },
                );
                builder.write(reg, ty, v);
                true
            }
            // `mov v0.16b, v1.16b` — the ORR alias, a whole-register copy.
            (dest, src) => {
                let (lane, count) = match vec_arrangement(dest) {
                    Some(a) => a,
                    None => return false,
                };
                let ty = IrType::Vec128 { lane, count };
                let value = match reg_of(src) {
                    Some(r) => builder.read(r, ty),
                    None => return false,
                };
                let v = builder.emit(
                    ty,
                    IrOp::VBin {
                        op: VecBinOp::Or,
                        lhs: value,
                        rhs: value,
                        lane,
                        count,
                        imm: 0,
                    },
                );
                let a = reg_of(dest).unwrap_or("v0").to_string();
                builder.write(&a, ty, v);
                true
            }
        },
        _ => false,
    }
}

fn lift_permute(
    builder: &mut LiftBuilder<'_>,
    mnemonic: &str,
    op: VecPermuteOp,
    ops: &[Operand],
) {
    let (lane, count) = match ops.first().and_then(vec_arrangement) {
        Some(a) => a,
        None => (VecLane::I8, 16),
    };
    let ty = IrType::Vec128 { lane, count };
    let a_name = reg_of(&ops[0]).unwrap_or("v0").to_string();
    // The table form (`tbl v0.16b, {v1.16b}, v2.16b`) carries its register list
    // as a single braced operand; the plain forms carry one or two sources.
    let mut sources: Vec<ValueId> = Vec::new();
    let mut imm = 0u32;
    for operand in ops.iter().skip(1) {
        match operand {
            Operand::Imm { int, .. } => {
                imm = int.unwrap_or(0) as u32;
            }
            Operand::Mem { .. } => {}
            other => {
                if let Some(r) = reg_of(other) {
                    let ty = if matches!(other, Operand::Vec { .. }) {
                        operand_ty(other)
                    } else {
                        ty
                    };
                    sources.push(builder.read(r, ty));
                }
            }
        }
    }
    if sources.is_empty() {
        builder.opaque(mnemonic, &[]);
        return;
    }
    if sources.len() == 1 {
        let s = sources[0];
        sources.push(s);
    }
    let v = builder.emit(
        ty,
        IrOp::VPermute {
            op,
            sources,
            lane,
            count,
            imm,
        },
    );
    builder.write(&a_name, ty, v);
}

/// The lane an element-indexed operand is read at. The element letters (`h`,
/// `s`, `d`) name a width, not a type, so the operation decides: an FP
/// mnemonic reads its element as the float lane its result carries (`fcmla
/// v0.4h, ..., v0.h[0]` selects an IEEE half pair), an integer mnemonic keeps
/// the integer lane. Only a same-width lane is taken, so `sdot`'s eight-bit
/// byte group stays a byte.
fn index_lane(want: IrType, lane: VecLane) -> VecLane {
    match want {
        IrType::Vec128 { lane: wl, .. } if lane_bits(wl) == lane_bits(lane) => wl,
        _ => lane,
    }
}

/// Read the operand as a vector value: a whole register reads as itself, an
/// element or element group reads as the element-indexed broadcast.
fn read_vec_operand(
    builder: &mut LiftBuilder<'_>,
    op: &Operand,
    want: IrType,
) -> Option<ValueId> {
    match op {
        Operand::Vec { reg, lane, count } => {
            let ty = IrType::Vec128 {
                lane: *lane,
                count: *count,
            };
            Some(builder.read(reg, ty))
        }
        Operand::VecElem {
            reg,
            lane,
            group,
            index,
        } => {
            let whole = builder.read(
                reg,
                IrType::Vec128 {
                    lane: *lane,
                    count: (128 / lane_bits(*lane)).max(1),
                },
            );
            // The encoding names the group index; the element offset is the
            // group index times the group width.
            let elem_index = index.saturating_mul(*group as u32);
            Some(builder.emit(
                want,
                IrOp::VIndex {
                    value: whole,
                    index: elem_index,
                    count: *group,
                    lane: index_lane(want, *lane),
                },
            ))
        }
        other => reg_of(other).map(|r| builder.read(r, operand_ty(other))),
    }
}

fn lift_binary(
    builder: &mut LiftBuilder<'_>,
    mnemonic: &str,
    op: VecBinOp,
    ops: &[Operand],
) -> bool {
    let (lane, count) = match vec_arrangement(&ops[0]) {
        Some(a) => a,
        None => (VecLane::I8, 16),
    };
    let lane = fp_lane(mnemonic, lane);
    let ty = IrType::Vec128 { lane, count };
    let a_name = reg_of(&ops[0]).unwrap_or("v0").to_string();
    // Accumulating forms (`suqadd`, `sadalp`) take the destination as the left
    // operand as well.
    let lhs;
    let rhs;
    if matches!(mnemonic, "suqadd" | "usqadd" | "sadalp" | "uadalp") {
        lhs = builder.read(&a_name, ty);
        rhs = match read_vec_operand(builder, &ops[1], ty) {
            Some(v) => v,
            None => return false,
        };
    } else {
        match (
            read_vec_operand(builder, &ops[1], ty),
            read_vec_operand(builder, &ops[2], ty),
        ) {
            (Some(l), Some(r)) => {
                lhs = l;
                rhs = r;
            }
            _ => return false,
        }
    }
    let v = builder.emit(
        ty,
        IrOp::VBin {
            op,
            lhs,
            rhs,
            lane,
            count,
            imm: 0,
        },
    );
    builder.write(&a_name, ty, v);
    true
}

/// Accumulating immediate forms: `ssra`, `usra`, `srsra`, `ursra`, `sli`, `sri`.
fn lift_bin_imm_accum(
    builder: &mut LiftBuilder<'_>,
    op: VecBinOp,
    ops: &[Operand],
) -> bool {
    let (lane, count) = dest_arrangement(&ops[0]);
    let ty = IrType::Vec128 { lane, count };
    let a_name = reg_of(&ops[0]).unwrap_or("v0").to_string();
    let imm = ops.get(2).and_then(imm_u32).unwrap_or(0);
    let lhs = builder.read(&a_name, ty);
    let rhs = match read_vec_operand(builder, &ops[1], ty) {
        Some(v) => v,
        None => return false,
    };
    let v = builder.emit(
        ty,
        IrOp::VBin {
            op,
            lhs,
            rhs,
            lane,
            count,
            imm,
        },
    );
    builder.write(&a_name, ty, v);
    true
}

fn lift_unary(
    builder: &mut LiftBuilder<'_>,
    mnemonic: &str,
    op: VecUnaryOp,
    ops: &[Operand],
    imm: u32,
) -> bool {
    let (lane, count) = dest_arrangement(&ops[0]);
    let lane = fp_lane(mnemonic, lane);
    let ty = IrType::Vec128 { lane, count };
    let a_name = reg_of(&ops[0]).unwrap_or("v0").to_string();
    let value = match read_vec_operand(builder, &ops[1], ty) {
        Some(v) => v,
        None => return false,
    };
    let v = builder.emit(
        ty,
        IrOp::VUnary {
            op,
            value,
            lane,
            count,
            imm,
        },
    );
    builder.write(&a_name, ty, v);
    true
}

fn lift_ternary(
    builder: &mut LiftBuilder<'_>,
    mnemonic: &str,
    op: VecTernaryOp,
    ops: &[Operand],
) -> bool {
    let (lane, count) = match vec_arrangement(&ops[0]) {
        Some(a) => a,
        None => (VecLane::I8, 16),
    };
    let lane = fp_lane(mnemonic, lane);
    let ty = IrType::Vec128 { lane, count };
    let a_name = reg_of(&ops[0]).unwrap_or("v0").to_string();
    let acc = builder.read(&a_name, ty);
    let b = match read_vec_operand(builder, &ops[1], ty) {
        Some(v) => v,
        None => return false,
    };
    let c = match ops.get(2).and_then(|o| read_vec_operand(builder, o, ty)) {
        Some(v) => v,
        None => return false,
    };
    let v = builder.emit(
        ty,
        IrOp::VTernary {
            op,
            a: acc,
            b,
            c,
            lane,
            count,
        },
    );
    builder.write(&a_name, ty, v);
    true
}

/// `fcmla Vd.<T>, Vn.<T>, Vm.<Ts>[<index>], #<rotate>`: complex multiply
/// accumulate over consecutive element pairs.
fn lift_fcmla(builder: &mut LiftBuilder<'_>, ops: &[Operand]) -> bool {
    let (lane, count) = match vec_arrangement(&ops[0]) {
        Some(a) => a,
        None => return false,
    };
    let lane = fp_lane("fcmla", lane);
    let ty = IrType::Vec128 { lane, count };
    let a_name = reg_of(&ops[0]).unwrap_or("v0").to_string();
    let rotate = ops.get(3).and_then(imm_u32).unwrap_or(0);
    let op = match rotate {
        0 => VecTernaryOp::Fcmla0,
        90 => VecTernaryOp::Fcmla90,
        180 => VecTernaryOp::Fcmla180,
        270 => VecTernaryOp::Fcmla270,
        _ => return false,
    };
    let acc = builder.read(&a_name, ty);
    let b = match read_vec_operand(builder, &ops[1], ty) {
        Some(v) => v,
        None => return false,
    };
    let c = match ops.get(2) {
        // The element form selects a complex pair: the element at the encoded
        // index and its neighbour.
        Some(Operand::VecElem {
            reg,
            lane: el,
            index,
            ..
        }) => {
            let whole = builder.read(
                reg,
                IrType::Vec128 {
                    lane: *el,
                    count: (128 / lane_bits(*el)).max(1),
                },
            );
            builder.emit(
                ty,
                IrOp::VIndex {
                    value: whole,
                    index: *index,
                    count: 2,
                    lane: index_lane(ty, *el),
                },
            )
        }
        Some(other) => match read_vec_operand(builder, other, ty) {
            Some(v) => v,
            None => return false,
        },
        None => return false,
    };
    let v = builder.emit(
        ty,
        IrOp::VTernary {
            op,
            a: acc,
            b,
            c,
            lane,
            count,
        },
    );
    builder.write(&a_name, ty, v);
    true
}

fn lift_reduce(
    builder: &mut LiftBuilder<'_>,
    mnemonic: &str,
    op: VecReduceOp,
    ops: &[Operand],
) -> bool {
    let (lane, count) = match vec_arrangement(&ops[1]) {
        Some(a) => a,
        None => return false,
    };
    let lane = fp_lane(mnemonic, lane);
    let src_ty = IrType::Vec128 { lane, count };
    let value = match read_vec_operand(builder, &ops[1], src_ty) {
        Some(v) => v,
        None => return false,
    };
    let is_fp = matches!(
        op,
        VecReduceOp::FMaxv
            | VecReduceOp::FMinv
            | VecReduceOp::FMaxNmv
            | VecReduceOp::FMinNmv
    );
    let out_ty = if is_fp {
        match lane_bits(lane) {
            16 => IrType::F16,
            32 => IrType::F32,
            _ => IrType::F64,
        }
    } else {
        operand_ty(&ops[0])
    };
    let v = builder.emit(
        out_ty,
        IrOp::VReduce {
            op,
            value,
            lane,
            count,
        },
    );
    let a_name = reg_of(&ops[0]).unwrap_or("b0").to_string();
    builder.write(&a_name, out_ty, v);
    true
}
