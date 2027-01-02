//! AArch64 scalar floating-point IR lifting (fmov/fadd/fmadd/fcmp/fcsel/fcvt*/...).

use super::lift_x86::LiftInsn;
use super::ssa::LiftBuilder;
use super::types::{IrOp, IrPred, IrType, RoundMode};

/// The IR type a register spelling states: `w`/`x` are the general registers
/// and `s`/`d`/`h` the floating-point ones. An immediate, a flag or any
/// spelling this lifter does not type is `None`, so no caller reaches an
/// integer register through a float default.
fn reg_ty(name: &str) -> Option<IrType> {
    let n = name.trim().to_ascii_lowercase();
    match n.as_bytes().first().copied() {
        Some(b'w') => Some(IrType::U32),
        Some(b'x') => Some(IrType::U64),
        Some(b's') => Some(IrType::F32),
        Some(b'd') => Some(IrType::F64),
        Some(b'h') => Some(IrType::F16),
        _ => None,
    }
}

/// The floating-point type of a register, for the operand positions where the
/// encoding itself already guarantees a floating-point register (a zero
/// literal in `fcmp`/`fcmpe`, an `fmov` immediate).
fn fp_ty(name: &str) -> IrType {
    match reg_ty(name) {
        Some(IrType::F32) => IrType::F32,
        Some(IrType::F16) => IrType::F16,
        _ => IrType::F64,
    }
}

/// Signedness and rounding mode of a scalar conversion mnemonic. The direction
/// letter after `fcvt` names the rounding mode exactly; the bare `fcvt`
/// (float to float) and `scvtf`/`ucvtf` (integer to float) round with the
/// current FPCR mode, which is `Current` and not a guess at `Nearest`.
fn convert_shape(mnemonic: &str) -> Option<(bool, RoundMode)> {
    Some(match mnemonic {
        "fcvt" | "scvtf" => (true, RoundMode::Current),
        "ucvtf" => (false, RoundMode::Current),
        "fcvtns" => (true, RoundMode::Nearest),
        "fcvtnu" => (false, RoundMode::Nearest),
        "fcvtps" => (true, RoundMode::PosInf),
        "fcvtpu" => (false, RoundMode::PosInf),
        "fcvtms" => (true, RoundMode::NegInf),
        "fcvtmu" => (false, RoundMode::NegInf),
        "fcvtzs" => (true, RoundMode::Zero),
        "fcvtzu" => (false, RoundMode::Zero),
        "fcvtas" => (true, RoundMode::AwayZero),
        "fcvtau" => (false, RoundMode::AwayZero),
        _ => return None,
    })
}

fn a64_cond(text: &str) -> IrPred {
    IrPred::from_a64_cond(text.trim().trim_start_matches('.'))
}

/// A vector register operand (`v0.4s`, `v1.s[2]`, `{v0.16b}`) means the
/// instruction is AdvSIMD, not scalar FP. Scalar FP operands are `s`/`d`/`h`/`b`
/// registers, general registers and immediates, so no scalar operand starts
/// with `v`. AdvSIMD mnemonics share many spellings with scalar FP (`fadd`,
/// `fsqrt`, `fabs`, `frintn`, `scvtf`, `fcvtzs`, ...), so this guard is what
/// keeps them out of the scalar path and lets lift_a64_simd type them as
/// lane-wise vector operations.
fn has_vector_operand(ops: &[String]) -> bool {
    ops.iter().any(|o| {
        let t = o.trim_start();
        t.starts_with('v') || t.starts_with("{v") || t.starts_with("{ v")
    })
}

fn is_scalar_fp(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "fmov"
            | "fadd"
            | "fsub"
            | "fmul"
            | "fnmul"
            | "fdiv"
            | "fmadd"
            | "fmsub"
            | "fnmadd"
            | "fnmsub"
            | "fsqrt"
            | "fabs"
            | "fneg"
            | "fcmp"
            | "fcmpe"
            | "fccmp"
            | "fccmpe"
            | "fcsel"
            | "fcvt"
            | "fcvtzs"
            | "fcvtzu"
            | "fcvtas"
            | "fcvtau"
            | "fcvtms"
            | "fcvtmu"
            | "fcvtns"
            | "fcvtnu"
            | "fcvtps"
            | "fcvtpu"
            | "scvtf"
            | "ucvtf"
            | "frintn"
            | "frintp"
            | "frintm"
            | "frintz"
            | "frinta"
            | "frintx"
            | "frinti"
            | "fmin"
            | "fminnm"
            | "fmax"
            | "fmaxnm"
    ) || mnemonic.starts_with("fcvt")
        || mnemonic.starts_with("frint")
}

/// The scalar fixed-point conversion forms (`scvtf h0, h0, #16`,
/// `fcvtzs d0, d1, #3`) name the same mnemonics as the plain integer/float
/// conversions but carry a scale immediate as a third operand. Adopting them
/// by mnemonic alone dropped the scale and silently changed the arithmetic,
/// so they are not this lifter's: the AdvSIMD lifter lifts them lane-wise
/// with the scale kept.
fn is_fixed_point_scale(mnemonic: &str, ops: &[String]) -> bool {
    matches!(mnemonic, "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu")
        && ops.get(2).is_some_and(|o| o.starts_with('#'))
}

/// Claim text for scalar FP.
pub fn lift_claims(insn: &LiftInsn) -> Option<Vec<String>> {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    if !is_scalar_fp(&mnemonic) || has_vector_operand(&insn.operands) {
        return None;
    }
    let ops = &insn.operands;
    // `fccmp`/`fccmpe` are claimed as an opaque op (their conditional flag
    // update is not modelled), so no scalar FP claim describes them.
    if mnemonic.starts_with("fccmp") || is_fixed_point_scale(&mnemonic, ops) {
        return None;
    }
    let a = ops.first().map(|s| s.as_str()).unwrap_or("");
    let b = ops.get(1).map(|s| s.as_str()).unwrap_or("");
    let c = ops.get(2).map(|s| s.as_str()).unwrap_or("");
    let d = ops.get(3).map(|s| s.as_str()).unwrap_or("");
    Some(match mnemonic.as_str() {
        "fmov" => vec![format!("{a} = {b};")],
        "fadd" => vec![format!("{a} = fadd({b}, {c});")],
        "fsub" => vec![format!("{a} = fsub({b}, {c});")],
        "fmul" => vec![format!("{a} = fmul({b}, {c});")],
        "fnmul" => vec![format!("{a} = -(fmul({b}, {c}));")],
        "fdiv" => vec![format!("{a} = fdiv({b}, {c});")],
        "fmadd" => vec![format!("{a} = fmadd({b}, {c}, {d});")],
        "fmsub" => vec![format!("{a} = fmsub({b}, {c}, {d});")],
        "fnmadd" => vec![format!("{a} = fnmadd({b}, {c}, {d});")],
        "fnmsub" => vec![format!("{a} = fnmsub({b}, {c}, {d});")],
        "fsqrt" => vec![format!("{a} = fsqrt({b});")],
        "fabs" => vec![format!("{a} = fabs({b});")],
        "fneg" => vec![format!("{a} = fneg({b});")],
        "fcmp" | "fcmpe" => vec![format!("condition_flags = compare({a}, {b});")],
        "fccmp" | "fccmpe" => vec![format!("condition_flags = fccmp({a}, {b}, {c}, {d});")],
        "fcsel" => vec![format!("{a} = {d} ? {b} : {c};")],
        "fmin" | "fminnm" => vec![format!("{a} = {mnemonic}({b}, {c});")],
        "fmax" | "fmaxnm" => vec![format!("{a} = {mnemonic}({b}, {c});")],
        m if m.starts_with("fcvt") || m == "scvtf" || m == "ucvtf" || m.starts_with("frint") => {
            vec![format!("{a} = {mnemonic}({b});")]
        }
        _ => vec![format!("{a} = {mnemonic}({});", ops.join(", "))],
    })
}

/// Lift scalar FP into SSA.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) -> bool {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    if !is_scalar_fp(&mnemonic) || has_vector_operand(&insn.operands) {
        return false;
    }
    let ops = &insn.operands;
    if is_fixed_point_scale(&mnemonic, ops) {
        return false;
    }
    let a = ops.first().map(|s| s.as_str()).unwrap_or("");
    let b = ops.get(1).map(|s| s.as_str()).unwrap_or("");
    let c = ops.get(2).map(|s| s.as_str()).unwrap_or("");
    let d = ops.get(3).map(|s| s.as_str()).unwrap_or("");
    let ty = reg_ty(a).unwrap_or_else(|| fp_ty(a));

    match mnemonic.as_str() {
        "fmov" => {
            // `fmov` moves a bit pattern. An immediate operand loads a constant
            // of the destination's own type (never a bitcast of a wider
            // constant); a register operand keeps its own type, and the move
            // reinterprets the bits. When a general register is the wider side
            // the pattern narrows to the destination width, and when it is the
            // narrower side the low bits zero-extend into it.
            if b.starts_with('#') {
                let k = builder.read(b, ty);
                builder.write(a, ty, k);
            } else {
                let src_ty = reg_ty(b).unwrap_or_else(|| fp_ty(b));
                let src = builder.read(b, src_ty);
                let v = match (src_ty.bits(), ty.bits()) {
                    (Some(s), Some(d)) if s == d => {
                        if src_ty == ty {
                            src
                        } else {
                            builder.emit(
                                ty,
                                IrOp::Bitcast {
                                    value: src,
                                    to: ty,
                                },
                            )
                        }
                    }
                    (Some(s), Some(d)) if s > d => {
                        // Narrow to the destination width, then reinterpret.
                        let narrow = IrType::from_bits(d, false);
                        let low = builder.emit(
                            narrow,
                            IrOp::Trunc {
                                value: src,
                                to: narrow,
                            },
                        );
                        builder.emit(
                            ty,
                            IrOp::Bitcast {
                                value: low,
                                to: ty,
                            },
                        )
                    }
                    (Some(s), _) => {
                        // The source is narrower: reinterpret, then zero-extend.
                        let narrow = IrType::from_bits(s, false);
                        let bits = builder.emit(
                            narrow,
                            IrOp::Bitcast {
                                value: src,
                                to: narrow,
                            },
                        );
                        builder.emit(
                            ty,
                            IrOp::Zext {
                                value: bits,
                                to: ty,
                            },
                        )
                    }
                    _ => builder.emit(
                        ty,
                        IrOp::Bitcast {
                            value: src,
                            to: ty,
                        },
                    ),
                };
                builder.write(a, ty, v);
            }
        }
        "fadd" | "fsub" | "fmul" | "fdiv" | "fnmul" | "fmin" | "fminnm" | "fmax" | "fmaxnm" => {
            let lhs = builder.read(b, ty);
            let rhs = builder.read(c, ty);
            let mut v = match mnemonic.as_str() {
                "fadd" => builder.emit(ty, IrOp::FAdd { lhs, rhs }),
                "fsub" => builder.emit(ty, IrOp::FSub { lhs, rhs }),
                "fmul" | "fnmul" => builder.emit(ty, IrOp::FMul { lhs, rhs }),
                "fdiv" => builder.emit(ty, IrOp::FDiv { lhs, rhs }),
                // `fmin`/`fmax` propagate a NaN operand; the `nm` forms take
                // the numeric operand instead, so the two pairs stay distinct
                // in the IR exactly as they are on the machine.
                "fmin" => builder.emit(ty, IrOp::FMin { lhs, rhs }),
                "fmax" => builder.emit(ty, IrOp::FMax { lhs, rhs }),
                "fminnm" => builder.emit(ty, IrOp::FMinNm { lhs, rhs }),
                _ => builder.emit(ty, IrOp::FMaxNm { lhs, rhs }),
            };
            if mnemonic == "fnmul" {
                v = builder.emit(ty, IrOp::FNeg { value: v });
            }
            builder.write(a, ty, v);
        }
        "fmadd" | "fmsub" | "fnmadd" | "fnmsub" => {
            let n = builder.read(b, ty);
            let m = builder.read(c, ty);
            let a_reg = builder.read(d, ty);
            let op = match mnemonic.as_str() {
                "fmadd" => IrOp::FMadd {
                    a: n,
                    b: m,
                    c: a_reg,
                },
                "fmsub" => IrOp::FMsub {
                    a: n,
                    b: m,
                    c: a_reg,
                },
                "fnmadd" => IrOp::FNmadd {
                    a: n,
                    b: m,
                    c: a_reg,
                },
                _ => IrOp::FNmsub {
                    a: n,
                    b: m,
                    c: a_reg,
                },
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "fsqrt" => {
            let src = builder.read(b, ty);
            let v = builder.emit(ty, IrOp::FSqrt { value: src });
            builder.write(a, ty, v);
        }
        "fabs" => {
            let src = builder.read(b, ty);
            let v = builder.emit(ty, IrOp::FAbs { value: src });
            builder.write(a, ty, v);
        }
        "fneg" => {
            let src = builder.read(b, ty);
            let v = builder.emit(ty, IrOp::FNeg { value: src });
            builder.write(a, ty, v);
        }
        // `fccmp`/`fccmpe` compare only when the named condition holds and
        // otherwise load the NZCV immediate, so an unconditional `fcmp` would
        // claim a flag update the instruction does not always make. The
        // conditional form keeps every operand it was given.
        "fccmp" | "fccmpe" => {
            builder.opaque(&mnemonic, ops);
        }
        "fcmp" | "fcmpe" => {
            let lhs = builder.read(a, fp_ty(a));
            let rhs = if b == "#0.0" || b == "0.0" || b == "#0" {
                builder.const_u(0, fp_ty(a))
            } else {
                builder.read(b, fp_ty(b))
            };
            let flags = builder.emit(
                IrType::U8,
                IrOp::FCmp {
                    lhs,
                    rhs,
                    signaling: mnemonic == "fcmpe",
                },
            );
            builder.write("condition_flags", IrType::U8, flags);
        }
        "fcsel" => {
            let t = builder.read(b, ty);
            let f = builder.read(c, ty);
            let pred = a64_cond(d);
            let flags = builder.ensure_flags();
            let v = builder.emit(
                ty,
                IrOp::FCsel {
                    pred,
                    flags,
                    if_true: t,
                    if_false: f,
                },
            );
            builder.write(a, ty, v);
        }
        m if convert_shape(m).is_some() => {
            let (signed, round) = convert_shape(m).unwrap();
            // Both registers state their own type: the source is the register
            // the instruction names, and the destination is whatever `a` is —
            // `w`/`x` for the float-to-integer forms, `s`/`d`/`h` for the
            // integer-to-float and float-to-float ones.
            let src_ty = reg_ty(b).unwrap_or_else(|| fp_ty(b));
            let src = builder.read(b, src_ty);
            let v = builder.emit(
                ty,
                IrOp::FConvert {
                    value: src,
                    to: ty,
                    signed,
                    round,
                },
            );
            builder.write(a, ty, v);
        }
        m if m.starts_with("frint") => {
            let src = builder.read(b, ty);
            // The trailing letter of the mnemonic is the rounding direction:
            // `frintx` and `frinti` both round with the current FPCR mode (they
            // differ only in whether an inexact result is signalled, which the
            // IR has no exception model for), and `frinta` rounds ties away
            // from zero, which is neither `Nearest` nor `Zero`.
            let mode = match m.chars().last().unwrap_or('n') {
                'p' => RoundMode::PosInf,
                'm' => RoundMode::NegInf,
                'z' => RoundMode::Zero,
                'a' => RoundMode::AwayZero,
                'x' | 'i' => RoundMode::Current,
                _ => RoundMode::Nearest,
            };
            let v = builder.emit(ty, IrOp::FRound { value: src, mode });
            builder.write(a, ty, v);
        }
        _ => {
            builder.opaque(&mnemonic, ops);
        }
    }
    true
}
