//! AArch64 system, atomic, barrier, PAC, CRC, AES/SHA, and cache op lifting.

use super::lift_x86::LiftInsn;
use super::ssa::LiftBuilder;
use super::types::{AtomicOp, BarrierKind, IrOp, IrType, SystemOp};

fn is_systemish(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "mrs"
            | "msr"
            | "dmb"
            | "dsb"
            | "isb"
            | "sb"
            | "clrex"
            | "svc"
            | "hvc"
            | "smc"
            | "brk"
            | "hlt"
            | "prfm"
            | "dc"
            | "ic"
            | "at"
            | "tlbi"
            | "yield"
            | "wfe"
            | "wfi"
            | "sev"
            | "sevl"
            | "hint"
            | "nop"
            | "bti"
            | "eret"
            | "eretaa"
            | "eretab"
            | "sys"
            | "sysl"
            | "drps"
    ) || mnemonic.starts_with("ldxr")
        || mnemonic.starts_with("stxr")
        || mnemonic.starts_with("ldaxr")
        || mnemonic.starts_with("stlxr")
        || mnemonic.starts_with("ldar")
        || mnemonic.starts_with("stlr")
        || mnemonic.starts_with("cas")
        || mnemonic.starts_with("swp")
        || mnemonic.starts_with("ldadd")
        || mnemonic.starts_with("ldclr")
        || mnemonic.starts_with("ldeor")
        || mnemonic.starts_with("ldset")
        || mnemonic.starts_with("ldsmax")
        || mnemonic.starts_with("ldsmin")
        || mnemonic.starts_with("ldumax")
        || mnemonic.starts_with("ldumin")
        || mnemonic.starts_with("pac")
        || mnemonic.starts_with("aut")
        || mnemonic.starts_with("xpac")
        || mnemonic.starts_with("crc32")
        // Vector crypto (`aese`, `sha1c`, `sm3ss1`, ...) is AdvSIMD, not a
        // system op: lift_a64_simd lifts it with its operands. Claiming it here
        // by an `aes`/`sha` prefix also swallowed the AdvSIMD `shadd` and
        // `shsub` mnemonics, and emitted the crypto forms with no operands and
        // no destination, which silently dropped the whole data flow.
}

/// Claim text for system / atomic / intrinsic ops.
pub fn lift_claims(insn: &LiftInsn) -> Option<Vec<String>> {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    if !is_systemish(&mnemonic) {
        return None;
    }
    let ops = insn.operands.join(", ");
    Some(match mnemonic.as_str() {
        "mrs" => vec![format!(
            "{} = mrs({});",
            insn.operands.first().map(|s| s.as_str()).unwrap_or("x0"),
            insn.operands.get(1).map(|s| s.as_str()).unwrap_or("sysreg")
        )],
        "msr" => vec![format!(
            "msr({}, {});",
            insn.operands
                .first()
                .map(|s| s.as_str())
                .unwrap_or("sysreg"),
            insn.operands.get(1).map(|s| s.as_str()).unwrap_or("x0")
        )],
        "dmb" | "dsb" | "isb" | "sb" => vec![format!("{mnemonic}({});", ops)],
        "clrex" => vec!["clrex();".into()],
        "svc" | "hvc" | "smc" => vec![format!("{mnemonic}({ops});")],
        "brk" | "hlt" => vec![format!("{mnemonic}({ops});")],
        "prfm" => vec![format!("prfm({ops});")],
        "dc" | "ic" | "at" | "tlbi" => vec![format!("{mnemonic}({ops});")],
        "eret" | "eretaa" | "eretab" => vec![format!("{mnemonic}();")],
        "sys" | "sysl" => vec![format!("{mnemonic}({ops});")],
        m if m.starts_with("cas")
            || m.starts_with("swp")
            || m.starts_with("ldadd")
            || m.starts_with("ldclr")
            || m.starts_with("ldeor")
            || m.starts_with("ldset")
            || m.starts_with("ldsmax")
            || m.starts_with("ldsmin")
            || m.starts_with("ldumax")
            || m.starts_with("ldumin")
            || m.starts_with("ldxr")
            || m.starts_with("stxr")
            || m.starts_with("ldaxr")
            || m.starts_with("stlxr")
            || m.starts_with("ldar")
            || m.starts_with("stlr") =>
        {
            vec![format!("atomic_{mnemonic}({ops});")]
        }
        m if m.starts_with("pac") || m.starts_with("aut") || m.starts_with("xpac") => {
            vec![format!("{mnemonic}({ops});")]
        }
        m if m.starts_with("crc32") => vec![format!(
            "{} = {mnemonic}({});",
            insn.operands.first().map(|s| s.as_str()).unwrap_or("w0"),
            insn.operands
                .iter()
                .skip(1)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        )],
        "nop" | "hint" | "yield" | "wfe" | "wfi" | "sev" | "sevl" | "bti" | "drps" => {
            vec![format!("{mnemonic}();")]
        }
        _ => vec![format!("system_op(\"{mnemonic}\", [{ops}]);")],
    })
}

fn parse_sys_imm(text: &str) -> u64 {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    }
}

fn looks_gpr(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    n.starts_with('x') || n.starts_with('w') || n == "sp" || n == "lr" || n == "fp"
}

fn atomic_op(mnemonic: &str) -> Option<AtomicOp> {
    let m = mnemonic;
    if m.starts_with("ldxr") {
        Some(AtomicOp::Ldxr)
    } else if m.starts_with("stxr") {
        Some(AtomicOp::Stxr)
    } else if m.starts_with("ldaxr") {
        Some(AtomicOp::Ldaxr)
    } else if m.starts_with("stlxr") {
        Some(AtomicOp::Stlxr)
    } else if m.starts_with("ldar") {
        Some(AtomicOp::Ldar)
    } else if m.starts_with("stlr") {
        Some(AtomicOp::Stlr)
    } else if m.starts_with("cas") {
        Some(AtomicOp::Cas)
    } else if m.starts_with("swp") {
        Some(AtomicOp::Swp)
    } else if m.starts_with("ldadd") {
        Some(AtomicOp::LdAdd)
    } else if m.starts_with("ldclr") {
        Some(AtomicOp::LdClr)
    } else if m.starts_with("ldeor") {
        Some(AtomicOp::LdEor)
    } else if m.starts_with("ldset") {
        Some(AtomicOp::LdSet)
    } else if m.starts_with("ldsmax") {
        Some(AtomicOp::LdSmax)
    } else if m.starts_with("ldsmin") {
        Some(AtomicOp::LdSmin)
    } else if m.starts_with("ldumax") {
        Some(AtomicOp::LdUmax)
    } else if m.starts_with("ldumin") {
        Some(AtomicOp::LdUmin)
    } else if m == "clrex" {
        Some(AtomicOp::Clrex)
    } else {
        None
    }
}

/// Lift system/atomic ops into SSA. Returns true when handled.
pub fn lift_into(builder: &mut LiftBuilder<'_>, insn: &LiftInsn) -> bool {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    if !is_systemish(&mnemonic) {
        return false;
    }
    let ops = &insn.operands;
    let a = ops.first().map(|s| s.as_str()).unwrap_or("");
    let b = ops.get(1).map(|s| s.as_str()).unwrap_or("");

    if let Some(op) = atomic_op(&mnemonic) {
        let addr_text = ops
            .iter()
            .find(|o| o.contains('['))
            .map(|s| s.as_str())
            .unwrap_or("[x0]");
        let addr = builder.emit(
            IrType::Ptr,
            IrOp::AddressOf {
                expr: addr_text.to_string(),
                ty: IrType::Ptr,
            },
        );
        let mut values = Vec::new();
        for opnd in ops.iter().filter(|o| !o.contains('[')) {
            let ty = if opnd.starts_with('x') {
                IrType::U64
            } else {
                IrType::U32
            };
            values.push(builder.read(opnd, ty));
        }
        let bits = if mnemonic.contains('b') {
            8
        } else if mnemonic.contains('h') {
            16
        } else if a.starts_with('w') || mnemonic.ends_with('w') {
            32
        } else {
            64
        };
        let v = builder.emit(
            IrType::U64,
            IrOp::Atomic {
                op,
                addr,
                values,
                bits,
            },
        );
        if mnemonic.starts_with("ld") || mnemonic.starts_with("cas") || mnemonic.starts_with("swp")
        {
            if !a.is_empty() && !a.contains('[') {
                let ty = if a.starts_with('x') {
                    IrType::U64
                } else {
                    IrType::U32
                };
                builder.write(a, ty, v);
            }
        }
        return true;
    }

    match mnemonic.as_str() {
        "mrs" => {
            let ty = if a.starts_with('x') {
                IrType::U64
            } else {
                IrType::U32
            };
            let v = builder.emit(
                ty,
                IrOp::System {
                    op: SystemOp::Mrs {
                        sysreg: b.to_string(),
                    },
                    args: Vec::new(),
                },
            );
            builder.write(a, ty, v);
            if b.eq_ignore_ascii_case("nzcv") {
                builder.write("condition_flags", IrType::U8, v);
            }
        }
        "msr" => {
            let field = a.to_ascii_lowercase();
            if field == "daifset" || field == "daifclr" {
                let val = builder.const_u(parse_sys_imm(b), IrType::U64);
                let op = if field == "daifset" {
                    SystemOp::DaifSet
                } else {
                    SystemOp::DaifClr
                };
                builder.emit(
                    IrType::Void,
                    IrOp::System {
                        op,
                        args: vec![val],
                    },
                );
            } else {
                let ty = if b.starts_with('x') {
                    IrType::U64
                } else {
                    IrType::U32
                };
                let val = if b.starts_with('#') {
                    builder.const_u(parse_sys_imm(b), IrType::U64)
                } else if looks_gpr(b) {
                    builder.read(b, ty)
                } else {
                    builder.const_u(parse_sys_imm(b), IrType::U64)
                };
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
        }
        "dmb" => {
            builder.emit(
                IrType::Void,
                IrOp::Barrier {
                    kind: BarrierKind::Dmb,
                },
            );
        }
        "dsb" => {
            builder.emit(
                IrType::Void,
                IrOp::Barrier {
                    kind: BarrierKind::Dsb,
                },
            );
        }
        "isb" => {
            builder.emit(
                IrType::Void,
                IrOp::Barrier {
                    kind: BarrierKind::Isb,
                },
            );
        }
        "sb" => {
            builder.emit(
                IrType::Void,
                IrOp::Barrier {
                    kind: BarrierKind::Sb,
                },
            );
        }
        "svc" | "hvc" | "smc" | "brk" | "hlt" => {
            let op = match mnemonic.as_str() {
                "svc" => SystemOp::Svc,
                "hvc" => SystemOp::Hvc,
                "smc" => SystemOp::Smc,
                "brk" => SystemOp::Brk,
                _ => SystemOp::Hlt,
            };
            let args = if a.is_empty() {
                Vec::new()
            } else {
                vec![builder.const_u(parse_sys_imm(a), IrType::U64)]
            };
            builder.emit(IrType::Void, IrOp::System { op, args });
        }
        "prfm" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Prfm,
                    args: Vec::new(),
                },
            );
        }
        "dc" | "ic" | "at" | "tlbi" => {
            let op = match mnemonic.as_str() {
                "dc" => SystemOp::Dc { op: a.to_string() },
                "ic" => SystemOp::Ic { op: a.to_string() },
                "at" => SystemOp::At { op: a.to_string() },
                _ => SystemOp::Tlbi { op: a.to_string() },
            };
            let args = if b.is_empty() {
                Vec::new()
            } else if looks_gpr(b) {
                vec![builder.read(b, IrType::U64)]
            } else {
                vec![builder.const_u(parse_sys_imm(b), IrType::U64)]
            };
            builder.emit(IrType::Void, IrOp::System { op, args });
        }
        "sys" => {
            let mut args = Vec::new();
            for opnd in ops {
                if looks_gpr(opnd) {
                    args.push(builder.read(opnd, IrType::U64));
                }
            }
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Sys {
                        spec: ops.join(", "),
                    },
                    args,
                },
            );
        }
        "sysl" => {
            let spec = if ops.len() > 1 {
                ops[1..].join(", ")
            } else {
                ops.join(", ")
            };
            let v = builder.emit(
                IrType::U64,
                IrOp::System {
                    op: SystemOp::Sysl { spec },
                    args: Vec::new(),
                },
            );
            if looks_gpr(a) {
                builder.write(a, IrType::U64, v);
            }
        }
        "eret" | "eretaa" | "eretab" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Eret {
                        kind: mnemonic.clone(),
                    },
                    args: Vec::new(),
                },
            );
        }
        "sev" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Sev,
                    args: Vec::new(),
                },
            );
        }
        "sevl" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Sevl,
                    args: Vec::new(),
                },
            );
        }
        "wfi" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Wfi,
                    args: Vec::new(),
                },
            );
        }
        "wfe" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Wfe,
                    args: Vec::new(),
                },
            );
        }
        "yield" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Yield,
                    args: Vec::new(),
                },
            );
        }
        m if m.starts_with("pac") => {
            let ty = IrType::U64;
            let src = builder.read(a, ty);
            let v = builder.emit(
                ty,
                IrOp::System {
                    op: SystemOp::Pac {
                        kind: mnemonic.clone(),
                    },
                    args: vec![src],
                },
            );
            builder.write(a, ty, v);
        }
        m if m.starts_with("aut") => {
            let ty = IrType::U64;
            let src = builder.read(a, ty);
            let v = builder.emit(
                ty,
                IrOp::System {
                    op: SystemOp::Aut {
                        kind: mnemonic.clone(),
                    },
                    args: vec![src],
                },
            );
            builder.write(a, ty, v);
        }
        m if m.starts_with("xpac") => {
            let ty = IrType::U64;
            let src = builder.read(a, ty);
            let v = builder.emit(
                ty,
                IrOp::System {
                    op: SystemOp::Xpac {
                        kind: mnemonic.clone(),
                    },
                    args: vec![src],
                },
            );
            builder.write(a, ty, v);
        }
        m if m.starts_with("crc32") => {
            let ty = IrType::U32;
            let n = builder.read(b, ty);
            let mreg = builder.read(ops.get(2).map(|s| s.as_str()).unwrap_or("wzr"), ty);
            let v = builder.emit(
                ty,
                IrOp::System {
                    op: SystemOp::Crc32 {
                        poly: mnemonic.clone(),
                    },
                    args: vec![n, mreg],
                },
            );
            builder.write(a, ty, v);
        }
        "nop" | "hint" | "bti" | "drps" => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Hint {
                        name: mnemonic.clone(),
                    },
                    args: Vec::new(),
                },
            );
        }
        _ => {
            builder.emit(
                IrType::Void,
                IrOp::System {
                    op: SystemOp::Sys {
                        spec: if ops.is_empty() {
                            mnemonic.clone()
                        } else {
                            format!("{mnemonic} {}", ops.join(", "))
                        },
                    },
                    args: Vec::new(),
                },
            );
        }
    }
    true
}
