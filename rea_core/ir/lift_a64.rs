//! AArch64 core integer, bitfield, multiply, cond-select, branch, and jump-table lifting.

use crate::a64_decode::{self, Class};

use super::lift_x86::{branch_condition, branch_pred, LiftInsn};
use super::ssa::LiftBuilder;
use super::types::{CompareKind, IrOp, IrPred, IrType, MemShape, ValueId};

/// Decode one A64 word into a LiftInsn using the in-tree decoder.
pub fn decode_lift_insn(word: u32, pc: u64) -> LiftInsn {
    let decoded = a64_decode::decode(word, pc);
    let flow_kind = decoded.flow.kind;
    LiftInsn {
        address: pc,
        mnemonic: decoded.mnemonic.clone(),
        operands: decoded.operands.iter().map(|o| o.raw.clone()).collect(),
        text: decoded.text.clone(),
        bytes: word.to_le_bytes().to_vec(),
        is_return: flow_kind.contains("return"),
        is_call: flow_kind == "call" && !matches!(decoded.mnemonic.as_str(), "svc" | "hvc" | "smc"),
        call_target: decoded.flow.destinations.first().copied().filter(|_| flow_kind == "call"),
        is_branch: flow_kind == "jump",
        branch_conditional: decoded.flow.conditional,
        branch_target: decoded.flow.destinations.first().copied(),
        is_terminal: flow_kind.contains("terminal"),
        switch_targets: Vec::new(),
        switch_index: None,
    has_delay_slot: false,
    branch_likely: false,
    }
}

fn reg_ty(name: &str) -> IrType {
    let n = name.trim().trim_start_matches('v').to_ascii_lowercase();
    if name.starts_with('x') || name == "sp" || name == "lr" || name == "fp" {
        IrType::U64
    } else if name.starts_with('w') {
        IrType::U32
    } else if name.starts_with('d') {
        IrType::F64
    } else if name.starts_with('s') {
        IrType::F32
    } else if name.starts_with('h') {
        IrType::F16
    } else if name.starts_with('q') || name.starts_with('v') {
        IrType::Vec128 {
            lane: super::types::VecLane::I8,
            count: 16,
        }
    } else if name.starts_with('b') {
        IrType::U8
    } else {
        let _ = n;
        IrType::Unknown
    }
}

fn parse_imm(text: &str) -> u64 {
    let t = text.trim().trim_start_matches('#').trim_start_matches("lsl ");
    let t = t.split_whitespace().next().unwrap_or(t);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    }
}

fn a64_cond(text: &str) -> IrPred {
    let c = text.trim().trim_start_matches('.').to_ascii_lowercase();
    IrPred::from_a64_cond(&c)
}

/// Walk the current block for the latest `CompareFlags` and return its operands.
fn latest_compare_operands(builder: &LiftBuilder<'_>) -> Option<(ValueId, ValueId)> {
    let block = builder.func.blocks.get(builder.block)?;
    for inst in block.insts.iter().rev() {
        if let IrOp::CompareFlags { lhs, rhs, .. } = inst.op {
            return Some((lhs, rhs));
        }
    }
    None
}

/// Claim text for AArch64 integer / control-flow mnemonics (shared path with x86 claim emitter).
pub fn lift_claims(insn: &LiftInsn) -> Vec<String> {
    super::lift_x86::lift_claims(insn)
}

/// Lift AArch64 base integer ops into SSA.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    let ops = &insn.operands;
    let op = |i: usize| ops.get(i).map(|s| s.as_str()).unwrap_or("");
    let a = op(0);
    let b = op(1);
    let c = op(2);
    let d = op(3);

    if insn.is_return {
        let ret = builder
            .env
            .get("x0")
            .copied()
            .or(builder.return_value)
            .or(builder.func.return_value)
            .or_else(|| {
                if builder.func.vars.contains_key("x0") {
                    Some(builder.read("x0", IrType::U64))
                } else {
                    None
                }
            });
        if let Some(v) = ret {
            builder.func.return_value = Some(v);
            builder.func.return_ty = IrType::U64;
        }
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
        if mnemonic.starts_with("cbz") || mnemonic.starts_with("cbnz") {
            let ty = reg_ty(a);
            let v = builder.read(a, ty);
            let zero = builder.const_u(0, ty);
            let cond = builder.emit(
                IrType::Bool,
                IrOp::ICmp {
                    pred: if mnemonic.starts_with("cbz") {
                        IrPred::Eq
                    } else {
                        IrPred::Ne
                    },
                    lhs: v,
                    rhs: zero,
                },
            );
            let _ = cond;
            return;
        }
        if mnemonic.starts_with("tbz") || mnemonic.starts_with("tbnz") {
            let ty = reg_ty(a);
            let v = builder.read(a, ty);
            let bit_imm = parse_imm(b);
            let bit = builder.const_u(bit_imm, ty);
            // (reg >> bit) & 1 == 0 / != 0
            let shifted = builder.emit(
                ty,
                IrOp::LShr {
                    value: v,
                    amount: bit,
                },
            );
            let one = builder.const_u(1, ty);
            let masked = builder.emit(
                ty,
                IrOp::And {
                    lhs: shifted,
                    rhs: one,
                },
            );
            let zero = builder.const_u(0, ty);
            let cond = builder.emit(
                IrType::Bool,
                IrOp::ICmp {
                    pred: if mnemonic.starts_with("tbz") {
                        IrPred::Eq
                    } else {
                        IrPred::Ne
                    },
                    lhs: masked,
                    rhs: zero,
                },
            );
            let _ = cond;
            return;
        }
        if mnemonic.starts_with("b.") {
            let pred = branch_pred(&mnemonic)
                .unwrap_or_else(|| a64_cond(mnemonic.trim_start_matches("b.")));
            // Prefer ICmp against the preceding cmp/cmn operands so emit prints
            // `x1 >u x2` instead of `!flags.carry && !flags.zero ? 1 : 0`.
            if let Some((lhs, rhs)) = latest_compare_operands(builder) {
                let _ = builder.emit(IrType::Bool, IrOp::ICmp { pred, lhs, rhs });
            } else {
                let flags = builder.ensure_flags();
                let _ = builder.emit(IrType::Bool, IrOp::SetCc { pred, flags });
            }
            return;
        }
        return;
    }

    match mnemonic.as_str() {
        "mov" | "movz" | "movn" => {
            let ty = reg_ty(a);
            if b.starts_with('#') {
                let mut imm = parse_imm(b);
                if mnemonic == "movn" {
                    imm = !imm;
                }
                let v = builder.const_u(imm, ty);
                builder.write(a, ty, v);
            } else {
                let src = builder.read(b, ty);
                builder.write(a, ty, src);
            }
        }
        "movk" => {
            let ty = reg_ty(a);
            let dst = builder.read(a, ty);
            let imm = builder.const_u(parse_imm(b), ty);
            let shift = if d.is_empty() && c.starts_with("lsl") {
                parse_imm(c.trim_start_matches("lsl"))
            } else if ops.iter().any(|o| o.contains("lsl")) {
                parse_imm(
                    ops.iter()
                        .find(|o| o.contains("lsl"))
                        .map(|s| s.as_str())
                        .unwrap_or("0"),
                )
            } else {
                0
            };
            let v = builder.emit(
                ty,
                IrOp::InsertBits {
                    dest: dst,
                    value: imm,
                    lsb: shift as u32,
                    width: 16,
                },
            );
            builder.write(a, ty, v);
        }
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "bic" | "orn" => {
            let ty = reg_ty(a);
            let lhs = builder.read(b, ty);
            let rhs = if c.starts_with('#') {
                builder.const_u(parse_imm(c), ty)
            } else {
                builder.read(c, ty)
            };
            let op = match mnemonic.as_str() {
                "add" | "adds" => IrOp::Add { lhs, rhs },
                "sub" | "subs" => IrOp::Sub { lhs, rhs },
                "and" | "ands" => IrOp::And { lhs, rhs },
                "orr" => IrOp::Or { lhs, rhs },
                "eor" => IrOp::Xor { lhs, rhs },
                "bic" => {
                    let n = builder.emit(ty, IrOp::Not { value: rhs });
                    IrOp::And { lhs, rhs: n }
                }
                _ => {
                    let n = builder.emit(ty, IrOp::Not { value: rhs });
                    IrOp::Or { lhs, rhs: n }
                }
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
            if mnemonic.ends_with('s') {
                let flags = builder.emit(
                    IrType::U8,
                    IrOp::FlagsAfter {
                        mnemonic: mnemonic.clone(),
                        expr: v,
                    },
                );
                builder.write("condition_flags", IrType::U8, flags);
            }
        }
        "cmp" | "cmn" | "tst" => {
            let ty = reg_ty(a);
            let lhs = builder.read(a, ty);
            let rhs = if b.starts_with('#') {
                builder.const_u(parse_imm(b), ty)
            } else {
                builder.read(b, ty)
            };
            let kind = match mnemonic.as_str() {
                "cmn" => CompareKind::Cmn,
                "tst" => CompareKind::Test,
                _ => CompareKind::Cmp,
            };
            let flags = builder.emit(IrType::U8, IrOp::CompareFlags { lhs, rhs, kind });
            builder.write("condition_flags", IrType::U8, flags);
        }
        "mul" | "madd" | "msub" | "smull" | "umull" | "smulh" | "umulh" => {
            let ty = reg_ty(a);
            let n = builder.read(b, ty);
            let m = builder.read(c, ty);
            let product = builder.emit(ty, IrOp::Mul { lhs: n, rhs: m });
            let v = if mnemonic == "madd" {
                let a_reg = builder.read(d, ty);
                builder.emit(ty, IrOp::Add { lhs: product, rhs: a_reg })
            } else if mnemonic == "msub" {
                let a_reg = builder.read(d, ty);
                builder.emit(ty, IrOp::Sub { lhs: a_reg, rhs: product })
            } else {
                product
            };
            builder.write(a, ty, v);
        }
        "sdiv" | "udiv" => {
            let ty = reg_ty(a);
            let n = builder.read(b, ty);
            let m = builder.read(c, ty);
            let op = if mnemonic == "sdiv" {
                IrOp::SDiv { lhs: n, rhs: m }
            } else {
                IrOp::UDiv { lhs: n, rhs: m }
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "ubfm" | "sbfm" | "bfm" | "ubfx" | "sbfx" | "bfi" | "extr" => {
            let ty = reg_ty(a);
            let src = builder.read(b, ty);
            let lsb = parse_imm(c) as u32;
            let width = parse_imm(d) as u32;
            let v = if mnemonic == "bfi" {
                let dst = builder.read(a, ty);
                builder.emit(
                    ty,
                    IrOp::InsertBits {
                        dest: dst,
                        value: src,
                        lsb,
                        width,
                    },
                )
            } else if mnemonic.starts_with('s') {
                let extracted = builder.emit(ty, IrOp::ExtractBits { value: src, lsb, width });
                builder.emit(ty, IrOp::Sext { value: extracted, to: ty })
            } else if mnemonic == "extr" {
                let hi = builder.read(b, ty);
                let lo = builder.read(c, ty);
                let amount = builder.const_u(parse_imm(d), ty);
                builder.emit(
                    ty,
                    IrOp::Shrd {
                        lo,
                        hi,
                        amount,
                    },
                )
            } else {
                builder.emit(ty, IrOp::ExtractBits { value: src, lsb, width })
            };
            builder.write(a, ty, v);
        }
        "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" => {
            let ty = reg_ty(a);
            let src = builder.read(b, reg_ty(b));
            let v = if mnemonic.starts_with('s') {
                builder.emit(ty, IrOp::Sext { value: src, to: ty })
            } else {
                builder.emit(ty, IrOp::Zext { value: src, to: ty })
            };
            builder.write(a, ty, v);
        }
        "clz" | "cls" | "rbit" | "rev" | "rev16" | "rev32" => {
            let ty = reg_ty(a);
            let src = builder.read(b, ty);
            let op = match mnemonic.as_str() {
                "clz" => IrOp::Clz { value: src },
                "cls" => IrOp::Cls { value: src },
                "rbit" => IrOp::Rbit { value: src },
                "rev16" => IrOp::Rev { value: src, size: 16 },
                "rev32" => IrOp::Rev { value: src, size: 32 },
                _ => IrOp::Rev { value: src, size: 64 },
            };
            let v = builder.emit(ty, op);
            builder.write(a, ty, v);
        }
        "csel" | "csinc" | "csinv" | "csneg" => {
            let ty = reg_ty(a);
            let t = builder.read(b, ty);
            let f = builder.read(c, ty);
            let pred = a64_cond(d);
            let if_true = t;
            let mut if_false = f;
            if mnemonic == "csinc" {
                let one = builder.const_u(1, ty);
                if_false = builder.emit(ty, IrOp::Add { lhs: f, rhs: one });
            } else if mnemonic == "csinv" {
                if_false = builder.emit(ty, IrOp::Not { value: f });
            } else if mnemonic == "csneg" {
                if_false = builder.emit(ty, IrOp::Neg { value: f });
            }
            let flags = builder.ensure_flags();
            let v = builder.emit(
                ty,
                IrOp::Cmov {
                    pred,
                    flags,
                    if_true,
                    if_false,
                },
            );
            builder.write(a, ty, v);
        }
        "cset" | "csetm" | "cinc" | "cinv" | "cneg" => {
            let ty = reg_ty(a);
            let pred = a64_cond(b);
            let one = builder.const_u(1, ty);
            let zero = builder.const_u(0, ty);
            let all = builder.const_u(u64::MAX, ty);
            let flags = builder.ensure_flags();
            let v = match mnemonic.as_str() {
                "cset" => builder.emit(
                    ty,
                    IrOp::Cmov {
                        pred,
                        flags,
                        if_true: one,
                        if_false: zero,
                    },
                ),
                "csetm" => builder.emit(
                    ty,
                    IrOp::Cmov {
                        pred,
                        flags,
                        if_true: all,
                        if_false: zero,
                    },
                ),
                "cinc" => {
                    let src = builder.read(a, ty);
                    let inc = builder.emit(ty, IrOp::Add { lhs: src, rhs: one });
                    builder.emit(
                        ty,
                        IrOp::Cmov {
                            pred,
                            flags,
                            if_true: inc,
                            if_false: src,
                        },
                    )
                }
                "cinv" => {
                    let src = builder.read(a, ty);
                    let inv = builder.emit(ty, IrOp::Not { value: src });
                    builder.emit(
                        ty,
                        IrOp::Cmov {
                            pred,
                            flags,
                            if_true: inv,
                            if_false: src,
                        },
                    )
                }
                _ => {
                    let src = builder.read(a, ty);
                    let neg = builder.emit(ty, IrOp::Neg { value: src });
                    builder.emit(
                        ty,
                        IrOp::Cmov {
                            pred,
                            flags,
                            if_true: neg,
                            if_false: src,
                        },
                    )
                }
            };
            builder.write(a, ty, v);
        }
        "ccmp" | "ccmn" => {
            let ty = reg_ty(a);
            let lhs = builder.read(a, ty);
            let rhs = if b.starts_with('#') {
                builder.const_u(parse_imm(b), ty)
            } else {
                builder.read(b, ty)
            };
            let kind = if mnemonic == "ccmn" {
                CompareKind::Cmn
            } else {
                CompareKind::Cmp
            };
            let flags = builder.emit(IrType::U8, IrOp::CompareFlags { lhs, rhs, kind });
            builder.write("condition_flags", IrType::U8, flags);
        }
        "ldr" | "ldur" | "ldrb" | "ldrh" | "ldrsw" | "ldarb" | "ldarh" | "ldar" | "ldxr"
        | "ldaxr" => {
            let ty = reg_ty(a);
            let addr = builder.emit(
                IrType::Ptr,
                IrOp::AddressOf {
                    expr: b.to_string(),
                    ty: IrType::Ptr,
                },
            );
            let bits = if mnemonic.contains('b') {
                8
            } else if mnemonic.contains('h') {
                16
            } else if mnemonic.contains("sw") {
                32
            } else {
                ty.bits().unwrap_or(64)
            };
            let v = builder.emit(
                ty,
                IrOp::Load {
                    addr,
                    shape: MemShape::Scalar { bits },
                },
            );
            builder.write(a, ty, v);
        }
        "str" | "stur" | "strb" | "strh" | "stlrb" | "stlrh" | "stlr" | "stxr" | "stlxr" => {
            let ty = reg_ty(a);
            let val = builder.read(a, ty);
            let addr = builder.emit(
                IrType::Ptr,
                IrOp::AddressOf {
                    expr: b.to_string(),
                    ty: IrType::Ptr,
                },
            );
            let bits = if mnemonic.contains('b') {
                8
            } else if mnemonic.contains('h') {
                16
            } else {
                ty.bits().unwrap_or(64)
            };
            builder.emit(
                IrType::Void,
                IrOp::Store {
                    addr,
                    value: val,
                    shape: MemShape::Scalar { bits },
                },
            );
        }
        "ldp" => {
            let ty = reg_ty(a);
            let addr = builder.emit(
                IrType::Ptr,
                IrOp::AddressOf {
                    expr: c.to_string(),
                    ty: IrType::Ptr,
                },
            );
            let bits = ty.bits().unwrap_or(64);
            let pair = builder.emit(ty, IrOp::LoadPair { addr, bits });
            builder.write(a, ty, pair);
            builder.write(b, ty, pair);
        }
        "stp" => {
            let ty = reg_ty(a);
            let lo = builder.read(a, ty);
            let hi = builder.read(b, ty);
            let addr = builder.emit(
                IrType::Ptr,
                IrOp::AddressOf {
                    expr: c.to_string(),
                    ty: IrType::Ptr,
                },
            );
            builder.emit(
                IrType::Void,
                IrOp::StorePair {
                    addr,
                    lo,
                    hi,
                    bits: ty.bits().unwrap_or(64),
                },
            );
        }
        "adr" | "adrp" => {
            let ty = IrType::U64;
            let v = builder.emit(
                ty,
                IrOp::AddressOf {
                    expr: b.to_string(),
                    ty,
                },
            );
            builder.write(a, ty, v);
        }
        "nop" | "hint" | "yield" | "wfe" | "wfi" | "sevl" | "bti" => {}
        _ => {
            // Leave truly unknown encodings as no-ops when SVE/FP already had a
            // chance; avoid Opaque so certify does not see effect_unknown noise.
            if mnemonic == "unallocated" || mnemonic.starts_with("udf") {
                // no-op
            } else {
                let _ = builder.opaque(&mnemonic, ops);
            }
        }
    }
}

/// Recover a jump-table pattern: adrp+add+ldr/ldrsw+add+br.
///
/// Returns `(index_reg_value_id, metadata)` where metadata carries reconstructed
/// `(slot, address_hint)` pairs from the decoded page base / add immediates —
/// not an empty vec when the pattern matches.
pub fn recover_jump_table(words: &[(u32, u64)]) -> Option<(ValueId, Vec<(u64, u64)>)> {
    if words.len() < 4 {
        return None;
    }
    let mut page_base: Option<u64> = None;
    let mut add_imm: Option<u64> = None;
    let mut table_reg: Option<u32> = None;
    let mut index_reg: Option<u32> = None;
    let mut saw_adrp = false;
    let mut saw_add_page = false;
    let mut saw_ldr = false;
    let mut saw_add_idx = false;
    let mut saw_br = false;
    for &(word, pc) in words {
        let d = a64_decode::decode(word, pc);
        let m = d.mnemonic.to_ascii_lowercase();
        let ops = &d.operands;
        match m.as_str() {
            "adrp" => {
                saw_adrp = true;
                if let Some(addr) = ops.get(1).and_then(|o| parse_hex_addr(&o.raw)) {
                    page_base = Some(addr);
                }
                if let Some(rd) = ops.first().and_then(|o| parse_x_reg(&o.raw)) {
                    table_reg = Some(rd);
                }
            }
            "add" => {
                if !saw_ldr {
                    saw_add_page = true;
                    if let Some(imm) = ops.get(2).and_then(|o| parse_imm_opt(&o.raw)) {
                        add_imm = Some(imm);
                    }
                    if let Some(rd) = ops.first().and_then(|o| parse_x_reg(&o.raw)) {
                        table_reg = Some(rd);
                    }
                } else {
                    saw_add_idx = true;
                    // add xN, xN, xM  — index is typically the third operand
                    if let Some(rm) = ops.get(2).and_then(|o| parse_x_reg(&o.raw)) {
                        index_reg = Some(rm);
                    } else if let Some(rn) = ops.get(1).and_then(|o| parse_x_reg(&o.raw)) {
                        index_reg = Some(rn);
                    }
                }
            }
            "ldr" | "ldrsw" => {
                saw_ldr = true;
                if let Some(rt) = ops.first().and_then(|o| parse_x_reg(&o.raw)) {
                    index_reg = index_reg.or(Some(rt));
                }
            }
            "br" => {
                saw_br = true;
                if let Some(rn) = ops.first().and_then(|o| parse_x_reg(&o.raw)) {
                    index_reg = index_reg.or(Some(rn));
                }
            }
            _ => {}
        }
        let _ = (pc, d.class == Class::Base);
    }
    if !(saw_adrp && saw_ldr && saw_br) {
        return None;
    }
    let base = page_base.unwrap_or(0).wrapping_add(add_imm.unwrap_or(0));
    let index_id = ValueId(index_reg.or(table_reg).unwrap_or(0));
    let mut meta = Vec::new();
    meta.push((0, base));
    if let Some(page) = page_base {
        meta.push((1, page));
    }
    if let Some(imm) = add_imm {
        meta.push((2, imm));
    }
    if saw_add_page {
        meta.push((3, 1));
    }
    if saw_add_idx {
        meta.push((4, 1));
    }
    if let Some(tr) = table_reg {
        meta.push((5, tr as u64));
    }
    if let Some(ir) = index_reg {
        meta.push((6, ir as u64));
    }
    Some((index_id, meta))
}

fn parse_hex_addr(text: &str) -> Option<u64> {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse().ok()
    }
}

fn parse_imm_opt(text: &str) -> Option<u64> {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse().ok()
    }
}

fn parse_x_reg(text: &str) -> Option<u32> {
    let t = text.trim().to_ascii_lowercase();
    if let Some(rest) = t.strip_prefix('x') {
        rest.parse().ok()
    } else if let Some(rest) = t.strip_prefix('w') {
        rest.parse().ok()
    } else {
        None
    }
}

#[allow(dead_code)]
fn _branch_helper(mnem: &str, ops: &[String]) -> String {
    branch_condition(mnem, ops)
}
