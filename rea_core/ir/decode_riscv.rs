//! RV64GC instruction decoder (RV32/RV64 IMAFDC + Zicsr).
//!
//! Produces GNU objdump-style mnemonic and operand strings together with
//! control-flow metadata used by the procedure lifter.

/// One decoded RISC-V instruction.
#[derive(Clone, Debug)]
pub struct DecodedInsn {
    /// Encoded length in bytes: 2 (compressed) or 4.
    pub length: usize,
    /// Mnemonic, including `c.` prefix for compressed encodings.
    pub mnemonic: String,
    /// Operand strings in objdump order.
    pub operands: Vec<String>,
    /// `"mnemonic op1, op2, ..."` (mnemonic only when there are no operands).
    pub text: String,
    /// `jalr`/`c.jr` returning via `ra`.
    pub is_return: bool,
    /// Direct or indirect call (link register written).
    pub is_call: bool,
    /// Absolute target of a PC-relative call, when known.
    pub call_target: Option<u64>,
    /// Taken jump or branch (not a call or return).
    pub is_branch: bool,
    /// Conditional branch (`beq`/`c.beqz`/…); false for `j`/`c.j`.
    pub branch_conditional: bool,
    /// Absolute target of a PC-relative jump or branch, when known.
    pub branch_target: Option<u64>,
    /// `ecall`/`ebreak`/`c.ebreak` (and similar traps).
    pub is_terminal: bool,
    /// Target comes from a register (`jalr`/`c.jr`/`c.jalr`).
    pub is_indirect_jump: bool,
}

/// Decode one instruction at `pc` from little-endian `bytes`.
/// `bits` is 32 (RV32) or 64 (RV64).
///
/// Returns `None` if not enough bytes remain or the encoding is illegal.
pub fn decode(bytes: &[u8], pc: u64, bits: u32) -> Option<DecodedInsn> {
    if bytes.len() < 2 {
        return None;
    }
    let half = u16::from_le_bytes([bytes[0], bytes[1]]);
    let xlen64 = bits != 32;
    if half & 3 != 3 {
        decode_compressed(half, pc, xlen64)
    } else {
        if bytes.len() < 4 {
            return None;
        }
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        // inst[4:2] == 111 is a 48-bit or longer encoding.
        if word & 0x1c == 0x1c {
            return None;
        }
        decode_32(word, pc, xlen64)
    }
}

fn finish(length: usize, mnemonic: impl Into<String>, operands: Vec<String>) -> DecodedInsn {
    let mnemonic = mnemonic.into();
    let text = if operands.is_empty() {
        mnemonic.clone()
    } else {
        format!("{mnemonic} {}", operands.join(", "))
    };
    DecodedInsn {
        length,
        mnemonic,
        operands,
        text,
        is_return: false,
        is_call: false,
        call_target: None,
        is_branch: false,
        branch_conditional: false,
        branch_target: None,
        is_terminal: false,
        is_indirect_jump: false,
    }
}

fn ops(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_string()).collect()
}

fn xreg(r: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    NAMES[(r & 31) as usize]
}

fn freg(r: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
        "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
        "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
    ];
    NAMES[(r & 31) as usize]
}

fn creg(r: u16) -> &'static str {
    xreg(8 + u32::from(r & 7))
}

fn cfreg(r: u16) -> &'static str {
    freg(8 + u32::from(r & 7))
}

fn sex(value: u64, width: u32) -> i64 {
    let shift = 64 - width;
    ((value << shift) as i64) >> shift
}

fn tgt(pc: u64, imm: i64) -> u64 {
    pc.wrapping_add(imm as u64)
}

fn imm_i(v: i64) -> String {
    if (-4096..=4095).contains(&v) {
        v.to_string()
    } else if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{v:x}")
    }
}

fn imm_hex_u(v: u32) -> String {
    format!("0x{v:x}")
}

fn addr(v: u64) -> String {
    format!("0x{v:x}")
}

fn mem(off: i64, base: &str) -> String {
    format!("{off}({base})")
}

fn amo_mem(base: &str) -> String {
    format!("({base})")
}

fn cimm6(h: u16) -> i64 {
    sex(((((h as u32 >> 12) & 1) << 5) | ((h as u32 >> 2) & 0x1f)) as u64, 6)
}

fn c_shamt(h: u16) -> u32 {
    u32::from(((h >> 12) & 1) << 5) | u32::from((h >> 2) & 0x1f)
}

fn c0_addi4spn_off(h: u16) -> u32 {
    (((h as u32 >> 7) & 0xf) << 6)
        | (((h as u32 >> 11) & 3) << 4)
        | (((h as u32 >> 5) & 1) << 3)
        | (((h as u32 >> 6) & 1) << 2)
}

fn c_addi16sp_off(h: u16) -> i64 {
    let enc = (((h as u32 >> 12) & 1) << 9)
        | (((h as u32 >> 6) & 1) << 4)
        | (((h as u32 >> 5) & 1) << 6)
        | (((h as u32 >> 3) & 3) << 7)
        | (((h as u32 >> 2) & 1) << 5);
    sex(enc as u64, 10)
}

fn c0_lw_off(h: u16) -> i64 {
    i64::from((((h >> 5) & 1) << 6) | (((h >> 10) & 7) << 3) | (((h >> 6) & 1) << 2))
}

fn c0_ld_off(h: u16) -> i64 {
    i64::from((((h >> 5) & 3) << 6) | (((h >> 10) & 7) << 3))
}

fn c2_lwsp_off(h: u16) -> i64 {
    i64::from((((h >> 2) & 3) << 6) | (((h >> 12) & 1) << 5) | (((h >> 4) & 7) << 2))
}

fn c2_ldsp_off(h: u16) -> i64 {
    i64::from((((h >> 2) & 7) << 6) | (((h >> 5) & 3) << 3) | (((h >> 12) & 1) << 5))
}

fn c2_swsp_off(h: u16) -> i64 {
    i64::from((((h >> 7) & 3) << 6) | (((h >> 9) & 0xf) << 2))
}

fn c2_sdsp_off(h: u16) -> i64 {
    i64::from((((h >> 7) & 7) << 6) | (((h >> 10) & 7) << 3))
}

fn c_j_off(h: u16) -> i64 {
    let enc = (((h as u32 >> 12) & 1) << 11)
        | (((h as u32 >> 11) & 1) << 4)
        | (((h as u32 >> 9) & 3) << 8)
        | (((h as u32 >> 8) & 1) << 10)
        | (((h as u32 >> 7) & 1) << 6)
        | (((h as u32 >> 6) & 1) << 7)
        | (((h as u32 >> 3) & 7) << 1)
        | (((h as u32 >> 2) & 1) << 5);
    sex(enc as u64, 12)
}

fn c_b_off(h: u16) -> i64 {
    let enc = (((h as u32 >> 12) & 1) << 8)
        | (((h as u32 >> 10) & 3) << 3)
        | (((h as u32 >> 5) & 3) << 6)
        | (((h as u32 >> 3) & 3) << 1)
        | (((h as u32 >> 2) & 1) << 5);
    sex(enc as u64, 9)
}

fn jal_imm(w: u32) -> i64 {
    let enc = (((w >> 31) & 1) << 20)
        | (((w >> 21) & 0x3ff) << 1)
        | (((w >> 20) & 1) << 11)
        | (((w >> 12) & 0xff) << 12);
    sex(enc as u64, 21)
}

fn b_imm(w: u32) -> i64 {
    let enc = (((w >> 31) & 1) << 12)
        | (((w >> 25) & 0x3f) << 5)
        | (((w >> 8) & 0xf) << 1)
        | (((w >> 7) & 1) << 11);
    sex(enc as u64, 13)
}

fn store_imm(w: u32) -> i64 {
    sex(((((w >> 25) & 0x7f) << 5) | ((w >> 7) & 0x1f)) as u64, 12)
}

fn iorw(bits: u32) -> String {
    let mut s = String::new();
    if bits & 8 != 0 {
        s.push('i');
    }
    if bits & 4 != 0 {
        s.push('o');
    }
    if bits & 2 != 0 {
        s.push('r');
    }
    if bits & 1 != 0 {
        s.push('w');
    }
    if s.is_empty() {
        s.push('0');
    }
    s
}

fn push_rm(operands: &mut Vec<String>, rm: u32) -> Option<()> {
    match rm {
        0 => operands.push("rne".into()),
        1 => operands.push("rtz".into()),
        2 => operands.push("rdn".into()),
        3 => operands.push("rup".into()),
        4 => operands.push("rmm".into()),
        7 => {}
        _ => return None,
    }
    Some(())
}

fn csr_name(csr: u32) -> String {
    match csr {
        0x001 => "fflags".into(),
        0x002 => "frm".into(),
        0x003 => "fcsr".into(),
        0x100 => "sstatus".into(),
        0x104 => "sie".into(),
        0x105 => "stvec".into(),
        0x106 => "scounteren".into(),
        0x10a => "senvcfg".into(),
        0x140 => "sscratch".into(),
        0x141 => "sepc".into(),
        0x142 => "scause".into(),
        0x143 => "stval".into(),
        0x144 => "sip".into(),
        0x180 => "satp".into(),
        0x300 => "mstatus".into(),
        0x301 => "misa".into(),
        0x302 => "medeleg".into(),
        0x303 => "mideleg".into(),
        0x304 => "mie".into(),
        0x305 => "mtvec".into(),
        0x306 => "mcounteren".into(),
        0x30a => "menvcfg".into(),
        0x310 => "mstatush".into(),
        0x320 => "mcountinhibit".into(),
        0x340 => "mscratch".into(),
        0x341 => "mepc".into(),
        0x342 => "mcause".into(),
        0x343 => "mtval".into(),
        0x344 => "mip".into(),
        0x3a0 => "pmpcfg0".into(),
        0x3b0 => "pmpaddr0".into(),
        0x7a0 => "tselect".into(),
        0x7a1 => "tdata1".into(),
        0x7a2 => "tdata2".into(),
        0x7a3 => "tdata3".into(),
        0x7b0 => "dcsr".into(),
        0x7b1 => "dpc".into(),
        0x7b2 => "dscratch0".into(),
        0x7b3 => "dscratch1".into(),
        0xb00 => "mcycle".into(),
        0xb02 => "minstret".into(),
        0xc00 => "cycle".into(),
        0xc01 => "time".into(),
        0xc02 => "instret".into(),
        0xc80 => "cycleh".into(),
        0xc81 => "timeh".into(),
        0xc82 => "instreth".into(),
        0xf11 => "mvendorid".into(),
        0xf12 => "marchid".into(),
        0xf13 => "mimpid".into(),
        0xf14 => "mhartid".into(),
        0xf15 => "mconfigptr".into(),
        other => format!("0x{other:x}"),
    }
}

fn shift_imm(w: u32, xlen64: bool, arith: bool) -> Option<u32> {
    if xlen64 {
        let top = w >> 26;
        if arith && top != 0x10 {
            return None;
        }
        if !arith && top != 0 {
            return None;
        }
        Some((w >> 20) & 0x3f)
    } else {
        let top = w >> 25;
        if arith && top != 0x20 {
            return None;
        }
        if !arith && top != 0 {
            return None;
        }
        Some((w >> 20) & 0x1f)
    }
}

fn shift_imm_w(w: u32, arith: bool) -> Option<u32> {
    let top = w >> 25;
    if arith && top != 0x20 {
        return None;
    }
    if !arith && top != 0 {
        return None;
    }
    Some((w >> 20) & 0x1f)
}

fn decode_compressed(h: u16, pc: u64, xlen64: bool) -> Option<DecodedInsn> {
    match h & 3 {
        0 => decode_c0(h, xlen64),
        1 => decode_c1(h, pc, xlen64),
        2 => decode_c2(h, xlen64),
        _ => None,
    }
}

fn decode_c0(h: u16, xlen64: bool) -> Option<DecodedInsn> {
    let funct3 = (h >> 13) & 7;
    let rd_p = (h >> 2) & 7;
    let rs1_p = (h >> 7) & 7;
    match funct3 {
        0 => {
            let imm = c0_addi4spn_off(h);
            if imm == 0 {
                return None;
            }
            Some(finish(
                2,
                "c.addi4spn",
                ops(&[creg(rd_p), "sp", &imm_i(i64::from(imm))]),
            ))
        }
        1 => Some(finish(
            2,
            "c.fld",
            ops(&[cfreg(rd_p), &mem(c0_ld_off(h), creg(rs1_p))]),
        )),
        2 => Some(finish(
            2,
            "c.lw",
            ops(&[creg(rd_p), &mem(c0_lw_off(h), creg(rs1_p))]),
        )),
        3 if xlen64 => Some(finish(
            2,
            "c.ld",
            ops(&[creg(rd_p), &mem(c0_ld_off(h), creg(rs1_p))]),
        )),
        3 => Some(finish(
            2,
            "c.flw",
            ops(&[cfreg(rd_p), &mem(c0_lw_off(h), creg(rs1_p))]),
        )),
        5 => Some(finish(
            2,
            "c.fsd",
            ops(&[cfreg(rd_p), &mem(c0_ld_off(h), creg(rs1_p))]),
        )),
        6 => Some(finish(
            2,
            "c.sw",
            ops(&[creg(rd_p), &mem(c0_lw_off(h), creg(rs1_p))]),
        )),
        7 if xlen64 => Some(finish(
            2,
            "c.sd",
            ops(&[creg(rd_p), &mem(c0_ld_off(h), creg(rs1_p))]),
        )),
        7 => Some(finish(
            2,
            "c.fsw",
            ops(&[cfreg(rd_p), &mem(c0_lw_off(h), creg(rs1_p))]),
        )),
        _ => None,
    }
}

fn decode_c1(h: u16, pc: u64, xlen64: bool) -> Option<DecodedInsn> {
    let funct3 = (h >> 13) & 7;
    let rd = u32::from((h >> 7) & 0x1f);
    let imm6 = cimm6(h);
    match funct3 {
        0 => {
            if rd == 0 && imm6 == 0 {
                Some(finish(2, "c.nop", Vec::new()))
            } else {
                Some(finish(2, "c.addi", ops(&[xreg(rd), &imm_i(imm6)])))
            }
        }
        1 if xlen64 => {
            if rd == 0 {
                return None;
            }
            Some(finish(2, "c.addiw", ops(&[xreg(rd), &imm_i(imm6)])))
        }
        1 => {
            let dest = tgt(pc, c_j_off(h));
            let mut insn = finish(2, "c.jal", ops(&[&addr(dest)]));
            insn.is_call = true;
            insn.call_target = Some(dest);
            insn.branch_target = Some(dest);
            Some(insn)
        }
        2 => Some(finish(2, "c.li", ops(&[xreg(rd), &imm_i(imm6)]))),
        3 => {
            if rd == 2 {
                let off = c_addi16sp_off(h);
                if off == 0 {
                    return None;
                }
                Some(finish(2, "c.addi16sp", ops(&["sp", &imm_i(off)])))
            } else if rd == 0 {
                None
            } else {
                let raw = (((h as u32 >> 12) & 1) << 5) | ((h as u32 >> 2) & 0x1f);
                if raw == 0 {
                    return None;
                }
                let lui_imm = (sex(raw as u64, 6) as u32) & 0xf_ffff;
                Some(finish(2, "c.lui", ops(&[xreg(rd), &imm_hex_u(lui_imm)])))
            }
        }
        4 => decode_c1_arith(h, xlen64),
        5 => {
            let dest = tgt(pc, c_j_off(h));
            let mut insn = finish(2, "c.j", ops(&[&addr(dest)]));
            insn.is_branch = true;
            insn.branch_conditional = false;
            insn.branch_target = Some(dest);
            Some(insn)
        }
        6 | 7 => {
            let dest = tgt(pc, c_b_off(h));
            let name = if funct3 == 6 { "c.beqz" } else { "c.bnez" };
            let mut insn = finish(2, name, ops(&[creg((h >> 7) & 7), &addr(dest)]));
            insn.is_branch = true;
            insn.branch_conditional = true;
            insn.branch_target = Some(dest);
            Some(insn)
        }
        _ => None,
    }
}

fn decode_c1_arith(h: u16, xlen64: bool) -> Option<DecodedInsn> {
    let rd = creg((h >> 7) & 7);
    let rs2 = creg((h >> 2) & 7);
    let subop = (h >> 10) & 3;
    match subop {
        0 | 1 => {
            let sh = c_shamt(h);
            if !xlen64 && sh >= 32 {
                return None;
            }
            let name = if subop == 0 { "c.srli" } else { "c.srai" };
            Some(finish(2, name, ops(&[rd, &sh.to_string()])))
        }
        2 => Some(finish(2, "c.andi", ops(&[rd, &imm_i(cimm6(h))]))),
        3 => {
            let high = h & (1 << 12) != 0;
            let op = (h >> 5) & 3;
            let name = match (high, op) {
                (false, 0) => "c.sub",
                (false, 1) => "c.xor",
                (false, 2) => "c.or",
                (false, 3) => "c.and",
                (true, 0) if xlen64 => "c.subw",
                (true, 1) if xlen64 => "c.addw",
                _ => return None,
            };
            Some(finish(2, name, ops(&[rd, rs2])))
        }
        _ => None,
    }
}

fn decode_c2(h: u16, xlen64: bool) -> Option<DecodedInsn> {
    let funct3 = (h >> 13) & 7;
    let rd = u32::from((h >> 7) & 0x1f);
    let rs2 = u32::from((h >> 2) & 0x1f);
    match funct3 {
        0 => {
            let sh = c_shamt(h);
            if !xlen64 && sh >= 32 {
                return None;
            }
            Some(finish(2, "c.slli", ops(&[xreg(rd), &sh.to_string()])))
        }
        1 => Some(finish(
            2,
            "c.fldsp",
            ops(&[freg(rd), &mem(c2_ldsp_off(h), "sp")]),
        )),
        2 => {
            if rd == 0 {
                return None;
            }
            Some(finish(
                2,
                "c.lwsp",
                ops(&[xreg(rd), &mem(c2_lwsp_off(h), "sp")]),
            ))
        }
        3 if xlen64 => {
            if rd == 0 {
                return None;
            }
            Some(finish(
                2,
                "c.ldsp",
                ops(&[xreg(rd), &mem(c2_ldsp_off(h), "sp")]),
            ))
        }
        3 => Some(finish(
            2,
            "c.flwsp",
            ops(&[freg(rd), &mem(c2_lwsp_off(h), "sp")]),
        )),
        4 => decode_c2_jr(h, rd, rs2),
        5 => Some(finish(
            2,
            "c.fsdsp",
            ops(&[freg(rs2), &mem(c2_sdsp_off(h), "sp")]),
        )),
        6 => Some(finish(
            2,
            "c.swsp",
            ops(&[xreg(rs2), &mem(c2_swsp_off(h), "sp")]),
        )),
        7 if xlen64 => Some(finish(
            2,
            "c.sdsp",
            ops(&[xreg(rs2), &mem(c2_sdsp_off(h), "sp")]),
        )),
        7 => Some(finish(
            2,
            "c.fswsp",
            ops(&[freg(rs2), &mem(c2_swsp_off(h), "sp")]),
        )),
        _ => None,
    }
}

fn decode_c2_jr(h: u16, rd: u32, rs2: u32) -> Option<DecodedInsn> {
    let link = h & (1 << 12) != 0;
    match (link, rd, rs2) {
        (false, 0, 0) => None,
        (false, 0, _) => Some(finish(2, "c.mv", ops(&["zero", xreg(rs2)]))),
        (false, rs1, 0) => {
            let mut insn = finish(2, "c.jr", ops(&[xreg(rs1)]));
            if rs1 == 1 {
                insn.is_return = true;
            } else {
                insn.is_branch = true;
                insn.branch_conditional = false;
                insn.is_indirect_jump = true;
            }
            Some(insn)
        }
        (false, rs1, rs2) => Some(finish(2, "c.mv", ops(&[xreg(rs1), xreg(rs2)]))),
        (true, 0, 0) => {
            let mut insn = finish(2, "c.ebreak", Vec::new());
            insn.is_terminal = true;
            Some(insn)
        }
        (true, 0, _) => None,
        (true, rs1, 0) => {
            let mut insn = finish(2, "c.jalr", ops(&[xreg(rs1)]));
            insn.is_call = true;
            insn.is_indirect_jump = true;
            Some(insn)
        }
        (true, rs1, rs2) => Some(finish(2, "c.add", ops(&[xreg(rs1), xreg(rs2)]))),
    }
}

fn decode_32(w: u32, pc: u64, xlen64: bool) -> Option<DecodedInsn> {
    match w & 0x7f {
        0x37 => decode_lui(w),
        0x17 => decode_auipc(w),
        0x6f => decode_jal(w, pc),
        0x67 => decode_jalr(w),
        0x63 => decode_branch(w, pc),
        0x03 => decode_load(w, xlen64),
        0x23 => decode_store(w, xlen64),
        0x13 => decode_op_imm(w, xlen64),
        0x33 => decode_op(w),
        0x1b => decode_op_imm32(w, xlen64),
        0x3b => decode_op32(w, xlen64),
        0x0f => decode_misc_mem(w),
        0x73 => decode_system(w),
        0x07 => decode_load_fp(w),
        0x27 => decode_store_fp(w),
        0x2f => decode_amo(w, xlen64),
        0x43 => decode_fmadd(w, "fmadd"),
        0x47 => decode_fmadd(w, "fmsub"),
        0x4b => decode_fmadd(w, "fnmsub"),
        0x4f => decode_fmadd(w, "fnmadd"),
        0x53 => decode_op_fp(w, xlen64),
        _ => None,
    }
}

fn decode_lui(w: u32) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    Some(finish(4, "lui", ops(&[xreg(rd), &imm_hex_u(w >> 12)])))
}

fn decode_auipc(w: u32) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    Some(finish(4, "auipc", ops(&[xreg(rd), &imm_hex_u(w >> 12)])))
}

fn decode_jal(w: u32, pc: u64) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    let dest = tgt(pc, jal_imm(w));
    if rd == 0 {
        let mut insn = finish(4, "j", ops(&[&addr(dest)]));
        insn.is_branch = true;
        insn.branch_conditional = false;
        insn.branch_target = Some(dest);
        Some(insn)
    } else {
        let mut insn = finish(4, "jal", ops(&[xreg(rd), &addr(dest)]));
        insn.is_call = true;
        insn.call_target = Some(dest);
        insn.branch_target = Some(dest);
        Some(insn)
    }
}

fn decode_jalr(w: u32) -> Option<DecodedInsn> {
    if (w >> 12) & 7 != 0 {
        return None;
    }
    let rd = (w >> 7) & 31;
    let rs1 = (w >> 15) & 31;
    let imm = sex((w >> 20) as u64, 12);
    if rd == 0 && rs1 == 1 && imm == 0 {
        let mut insn = finish(4, "ret", Vec::new());
        insn.is_return = true;
        return Some(insn);
    }
    let mut insn = finish(4, "jalr", ops(&[xreg(rd), &mem(imm, xreg(rs1))]));
    if rd != 0 {
        insn.is_call = true;
        insn.is_indirect_jump = true;
    } else {
        insn.is_branch = true;
        insn.branch_conditional = false;
        insn.is_indirect_jump = true;
    }
    Some(insn)
}

fn decode_branch(w: u32, pc: u64) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let name = match funct3 {
        0 => "beq",
        1 => "bne",
        4 => "blt",
        5 => "bge",
        6 => "bltu",
        7 => "bgeu",
        _ => return None,
    };
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let dest = tgt(pc, b_imm(w));
    let mut insn = finish(4, name, ops(&[xreg(rs1), xreg(rs2), &addr(dest)]));
    insn.is_branch = true;
    insn.branch_conditional = true;
    insn.branch_target = Some(dest);
    Some(insn)
}

fn decode_load(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let name = match (funct3, xlen64) {
        (0, _) => "lb",
        (1, _) => "lh",
        (2, _) => "lw",
        (3, true) => "ld",
        (4, _) => "lbu",
        (5, _) => "lhu",
        (6, true) => "lwu",
        _ => return None,
    };
    let rd = (w >> 7) & 31;
    let rs1 = (w >> 15) & 31;
    let imm = sex((w >> 20) as u64, 12);
    Some(finish(4, name, ops(&[xreg(rd), &mem(imm, xreg(rs1))])))
}

fn decode_store(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let name = match (funct3, xlen64) {
        (0, _) => "sb",
        (1, _) => "sh",
        (2, _) => "sw",
        (3, true) => "sd",
        _ => return None,
    };
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    Some(finish(
        4,
        name,
        ops(&[xreg(rs2), &mem(store_imm(w), xreg(rs1))]),
    ))
}

fn decode_op_imm(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    let funct3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let imm = sex((w >> 20) as u64, 12);
    match funct3 {
        0 => {
            if rd == 0 && rs1 == 0 && imm == 0 {
                return Some(finish(4, "nop", Vec::new()));
            }
            Some(finish(
                4,
                "addi",
                ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]),
            ))
        }
        2 => Some(finish(
            4,
            "slti",
            ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]),
        )),
        3 => Some(finish(
            4,
            "sltiu",
            ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]),
        )),
        4 => Some(finish(
            4,
            "xori",
            ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]),
        )),
        6 => Some(finish(4, "ori", ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]))),
        7 => Some(finish(
            4,
            "andi",
            ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]),
        )),
        1 => {
            let sh = shift_imm(w, xlen64, false)?;
            Some(finish(
                4,
                "slli",
                ops(&[xreg(rd), xreg(rs1), &sh.to_string()]),
            ))
        }
        5 => {
            let arith = if xlen64 {
                w >> 26 == 0x10
            } else {
                w >> 25 == 0x20
            };
            let sh = shift_imm(w, xlen64, arith)?;
            let name = if arith { "srai" } else { "srli" };
            Some(finish(
                4,
                name,
                ops(&[xreg(rd), xreg(rs1), &sh.to_string()]),
            ))
        }
        _ => None,
    }
}

fn decode_op(w: u32) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    let funct3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let funct7 = w >> 25;
    let name = match (funct7, funct3) {
        (0, 0) => "add",
        (0x20, 0) => "sub",
        (0, 1) => "sll",
        (0, 2) => "slt",
        (0, 3) => "sltu",
        (0, 4) => "xor",
        (0, 5) => "srl",
        (0x20, 5) => "sra",
        (0, 6) => "or",
        (0, 7) => "and",
        (1, 0) => "mul",
        (1, 1) => "mulh",
        (1, 2) => "mulhsu",
        (1, 3) => "mulhu",
        (1, 4) => "div",
        (1, 5) => "divu",
        (1, 6) => "rem",
        (1, 7) => "remu",
        _ => return None,
    };
    Some(finish(4, name, ops(&[xreg(rd), xreg(rs1), xreg(rs2)])))
}

fn decode_op_imm32(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    if !xlen64 {
        return None;
    }
    let rd = (w >> 7) & 31;
    let funct3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    match funct3 {
        0 => {
            let imm = sex((w >> 20) as u64, 12);
            Some(finish(
                4,
                "addiw",
                ops(&[xreg(rd), xreg(rs1), &imm_i(imm)]),
            ))
        }
        1 => {
            let sh = shift_imm_w(w, false)?;
            Some(finish(
                4,
                "slliw",
                ops(&[xreg(rd), xreg(rs1), &sh.to_string()]),
            ))
        }
        5 => {
            let arith = w >> 25 == 0x20;
            let sh = shift_imm_w(w, arith)?;
            let name = if arith { "sraiw" } else { "srliw" };
            Some(finish(
                4,
                name,
                ops(&[xreg(rd), xreg(rs1), &sh.to_string()]),
            ))
        }
        _ => None,
    }
}

fn decode_op32(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    if !xlen64 {
        return None;
    }
    let rd = (w >> 7) & 31;
    let funct3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let funct7 = w >> 25;
    let name = match (funct7, funct3) {
        (0, 0) => "addw",
        (0x20, 0) => "subw",
        (0, 1) => "sllw",
        (0, 5) => "srlw",
        (0x20, 5) => "sraw",
        (1, 0) => "mulw",
        (1, 4) => "divw",
        (1, 5) => "divuw",
        (1, 6) => "remw",
        (1, 7) => "remuw",
        _ => return None,
    };
    Some(finish(4, name, ops(&[xreg(rd), xreg(rs1), xreg(rs2)])))
}

fn decode_misc_mem(w: u32) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    match funct3 {
        0 => {
            let pred = (w >> 24) & 0xf;
            let succ = (w >> 20) & 0xf;
            let fm = w >> 28;
            if fm == 8 && pred == 3 && succ == 3 {
                Some(finish(4, "fence.tso", Vec::new()))
            } else if fm != 0 {
                None
            } else if pred == 0xf && succ == 0xf {
                Some(finish(4, "fence", Vec::new()))
            } else {
                Some(finish(4, "fence", ops(&[&iorw(pred), &iorw(succ)])))
            }
        }
        1 => Some(finish(4, "fence.i", Vec::new())),
        _ => None,
    }
}

fn decode_system(w: u32) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let rd = (w >> 7) & 31;
    let rs1 = (w >> 15) & 31;
    if funct3 == 0 {
        let rs2 = (w >> 20) & 31;
        let funct7 = w >> 25;
        return match (funct7, rs2, rs1, rd) {
            (0, 0, 0, 0) => {
                let mut insn = finish(4, "ecall", Vec::new());
                insn.is_terminal = true;
                Some(insn)
            }
            (0, 1, 0, 0) => {
                let mut insn = finish(4, "ebreak", Vec::new());
                insn.is_terminal = true;
                Some(insn)
            }
            (0, 2, 0, 0) => {
                let mut insn = finish(4, "uret", Vec::new());
                insn.is_return = true;
                Some(insn)
            }
            (0x8, 2, 0, 0) => {
                let mut insn = finish(4, "sret", Vec::new());
                insn.is_return = true;
                Some(insn)
            }
            (0x18, 2, 0, 0) => {
                let mut insn = finish(4, "mret", Vec::new());
                insn.is_return = true;
                Some(insn)
            }
            (0x8, 5, 0, 0) => Some(finish(4, "wfi", Vec::new())),
            (0x9, _, _, 0) => Some(finish(4, "sfence.vma", ops(&[xreg(rs1), xreg(rs2)]))),
            _ => None,
        };
    }
    decode_csr(w)
}

fn decode_csr(w: u32) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    let funct3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let csr = csr_name(w >> 20);
    match funct3 {
        1 => {
            if rd == 0 {
                Some(finish(4, "csrw", ops(&[&csr, xreg(rs1)])))
            } else {
                Some(finish(4, "csrrw", ops(&[xreg(rd), &csr, xreg(rs1)])))
            }
        }
        2 => {
            if rs1 == 0 && rd != 0 {
                Some(finish(4, "csrr", ops(&[xreg(rd), &csr])))
            } else {
                Some(finish(4, "csrrs", ops(&[xreg(rd), &csr, xreg(rs1)])))
            }
        }
        3 => Some(finish(4, "csrrc", ops(&[xreg(rd), &csr, xreg(rs1)]))),
        5 => {
            let uimm = rs1.to_string();
            if rd == 0 {
                Some(finish(4, "csrwi", ops(&[&csr, &uimm])))
            } else {
                Some(finish(4, "csrrwi", ops(&[xreg(rd), &csr, &uimm])))
            }
        }
        6 => {
            let uimm = rs1.to_string();
            Some(finish(4, "csrrsi", ops(&[xreg(rd), &csr, &uimm])))
        }
        7 => {
            let uimm = rs1.to_string();
            Some(finish(4, "csrrci", ops(&[xreg(rd), &csr, &uimm])))
        }
        _ => None,
    }
}

fn decode_load_fp(w: u32) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let name = match funct3 {
        2 => "flw",
        3 => "fld",
        _ => return None,
    };
    let rd = (w >> 7) & 31;
    let rs1 = (w >> 15) & 31;
    let imm = sex((w >> 20) as u64, 12);
    Some(finish(4, name, ops(&[freg(rd), &mem(imm, xreg(rs1))])))
}

fn decode_store_fp(w: u32) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let name = match funct3 {
        2 => "fsw",
        3 => "fsd",
        _ => return None,
    };
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    Some(finish(
        4,
        name,
        ops(&[freg(rs2), &mem(store_imm(w), xreg(rs1))]),
    ))
}

fn decode_amo(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    let funct3 = (w >> 12) & 7;
    let width = match funct3 {
        2 => ".w",
        3 if xlen64 => ".d",
        _ => return None,
    };
    let rd = (w >> 7) & 31;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let aq = (w >> 26) & 1 != 0;
    let rl = (w >> 25) & 1 != 0;
    let ord = match (aq, rl) {
        (true, true) => ".aqrl",
        (true, false) => ".aq",
        (false, true) => ".rl",
        (false, false) => "",
    };
    let funct5 = w >> 27;
    let stem = match funct5 {
        0x02 => {
            if rs2 != 0 {
                return None;
            }
            "lr"
        }
        0x03 => "sc",
        0x01 => "amoswap",
        0x00 => "amoadd",
        0x04 => "amoxor",
        0x0c => "amoand",
        0x08 => "amoor",
        0x10 => "amomin",
        0x14 => "amomax",
        0x18 => "amominu",
        0x1c => "amomaxu",
        _ => return None,
    };
    let name = format!("{stem}{width}{ord}");
    let operands = if funct5 == 0x02 {
        ops(&[xreg(rd), &amo_mem(xreg(rs1))])
    } else {
        ops(&[xreg(rd), xreg(rs2), &amo_mem(xreg(rs1))])
    };
    Some(finish(4, name, operands))
}

fn decode_fmadd(w: u32, stem: &str) -> Option<DecodedInsn> {
    let fmt = (w >> 25) & 3;
    let suffix = match fmt {
        0 => ".s",
        1 => ".d",
        _ => return None,
    };
    let rd = (w >> 7) & 31;
    let rm = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let rs3 = w >> 27;
    let mut operands = ops(&[freg(rd), freg(rs1), freg(rs2), freg(rs3)]);
    push_rm(&mut operands, rm)?;
    Some(finish(4, format!("{stem}{suffix}"), operands))
}

fn fp_suffix(fmt: u32) -> Option<&'static str> {
    match fmt {
        0 => Some(".s"),
        1 => Some(".d"),
        _ => None,
    }
}

fn fp_rrr(stem: &str, suffix: &str, rd: u32, rs1: u32, rs2: u32, rm: u32) -> Option<DecodedInsn> {
    let mut operands = ops(&[freg(rd), freg(rs1), freg(rs2)]);
    push_rm(&mut operands, rm)?;
    Some(finish(4, format!("{stem}{suffix}"), operands))
}

fn fp_rr_rm(name: &str, rd: &str, rs1: &str, rm: u32) -> Option<DecodedInsn> {
    let mut operands = ops(&[rd, rs1]);
    push_rm(&mut operands, rm)?;
    Some(finish(4, name, operands))
}

fn int_width(rs2: u32, xlen64: bool) -> Option<&'static str> {
    match rs2 {
        0 => Some("w"),
        1 => Some("wu"),
        2 if xlen64 => Some("l"),
        3 if xlen64 => Some("lu"),
        _ => None,
    }
}

fn fp_width(fmt: u32) -> Option<&'static str> {
    match fmt {
        0 => Some("s"),
        1 => Some("d"),
        _ => None,
    }
}

fn decode_op_fp(w: u32, xlen64: bool) -> Option<DecodedInsn> {
    let rd = (w >> 7) & 31;
    let rm = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let funct7 = w >> 25;
    let fmt = funct7 & 3;
    let op = funct7 >> 2;
    let suffix = fp_suffix(fmt)?;
    match op {
        0x00 => fp_rrr("fadd", suffix, rd, rs1, rs2, rm),
        0x01 => fp_rrr("fsub", suffix, rd, rs1, rs2, rm),
        0x02 => fp_rrr("fmul", suffix, rd, rs1, rs2, rm),
        0x03 => fp_rrr("fdiv", suffix, rd, rs1, rs2, rm),
        0x0b => {
            if rs2 != 0 {
                return None;
            }
            fp_rr_rm(&format!("fsqrt{suffix}"), freg(rd), freg(rs1), rm)
        }
        0x04 => {
            let stem = match rm {
                0 => "fsgnj",
                1 => "fsgnjn",
                2 => "fsgnjx",
                _ => return None,
            };
            Some(finish(
                4,
                format!("{stem}{suffix}"),
                ops(&[freg(rd), freg(rs1), freg(rs2)]),
            ))
        }
        0x05 => {
            let stem = match rm {
                0 => "fmin",
                1 => "fmax",
                _ => return None,
            };
            Some(finish(
                4,
                format!("{stem}{suffix}"),
                ops(&[freg(rd), freg(rs1), freg(rs2)]),
            ))
        }
        0x08 => {
            let dst = fp_width(fmt)?;
            let src = match rs2 {
                0 => "s",
                1 => "d",
                _ => return None,
            };
            if dst == src {
                return None;
            }
            fp_rr_rm(&format!("fcvt.{dst}.{src}"), freg(rd), freg(rs1), rm)
        }
        0x14 => {
            let stem = match rm {
                0 => "fle",
                1 => "flt",
                2 => "feq",
                _ => return None,
            };
            Some(finish(
                4,
                format!("{stem}{suffix}"),
                ops(&[xreg(rd), freg(rs1), freg(rs2)]),
            ))
        }
        0x18 => {
            let int = int_width(rs2, xlen64)?;
            let fp = fp_width(fmt)?;
            fp_rr_rm(&format!("fcvt.{int}.{fp}"), xreg(rd), freg(rs1), rm)
        }
        0x1a => {
            let int = int_width(rs2, xlen64)?;
            let fp = fp_width(fmt)?;
            fp_rr_rm(&format!("fcvt.{fp}.{int}"), freg(rd), xreg(rs1), rm)
        }
        0x1c => {
            if rs2 != 0 {
                return None;
            }
            match rm {
                0 => {
                    let name = match fmt {
                        0 => "fmv.x.w",
                        1 if xlen64 => "fmv.x.d",
                        _ => return None,
                    };
                    Some(finish(4, name, ops(&[xreg(rd), freg(rs1)])))
                }
                1 => Some(finish(
                    4,
                    format!("fclass{suffix}"),
                    ops(&[xreg(rd), freg(rs1)]),
                )),
                _ => None,
            }
        }
        0x1e => {
            if rs2 != 0 || rm != 0 {
                return None;
            }
            let name = match fmt {
                0 => "fmv.w.x",
                1 if xlen64 => "fmv.d.x",
                _ => return None,
            };
            Some(finish(4, name, ops(&[freg(rd), xreg(rs1)])))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d16(h: u16, bits: u32) -> DecodedInsn {
        decode(&h.to_le_bytes(), 0, bits).expect("decode 16-bit")
    }

    fn d32(w: u32, bits: u32) -> DecodedInsn {
        decode(&w.to_le_bytes(), 0, bits).expect("decode 32-bit")
    }

    #[test]
    fn sample_c_addi_sp() {
        let i = d16(0x1141, 64);
        assert_eq!(i.length, 2);
        assert_eq!(i.mnemonic, "c.addi");
        assert_eq!(i.operands, ["sp", "-16"]);
        assert_eq!(i.text, "c.addi sp, -16");
    }

    #[test]
    fn sample_c_jr_ra() {
        let i = d16(0x8082, 64);
        assert_eq!(i.length, 2);
        assert_eq!(i.mnemonic, "c.jr");
        assert_eq!(i.operands, ["ra"]);
        assert!(i.is_return);
        assert!(!i.is_call);
        assert!(!i.is_branch);
    }

    #[test]
    fn sample_addi_a0() {
        let i = d32(0xfa65_0513, 64);
        assert_eq!(i.length, 4);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, ["a0", "a0", "-90"]);
        assert_eq!(i.text, "addi a0, a0, -90");
    }

    #[test]
    fn truncated_and_illegal() {
        assert!(decode(&[0x13], 0, 64).is_none());
        assert!(decode(&[0x13, 0x00], 0, 64).is_none());
        assert!(decode(&0u16.to_le_bytes(), 0, 64).is_none());
        assert!(decode(&[0xff, 0xff, 0xff, 0xff], 0, 64).is_none());
    }

    #[test]
    fn ecall_ebreak_nop() {
        let e = d32(0x0000_0073, 64);
        assert_eq!(e.mnemonic, "ecall");
        assert!(e.is_terminal);
        let b = d32(0x0010_0073, 64);
        assert_eq!(b.mnemonic, "ebreak");
        assert!(b.is_terminal);
        let n = d32(0x0000_0013, 64);
        assert_eq!(n.mnemonic, "nop");
        let cn = d16(0x0001, 64);
        assert_eq!(cn.mnemonic, "c.nop");
        let ce = d16(0x9002, 64);
        assert_eq!(ce.mnemonic, "c.ebreak");
        assert!(ce.is_terminal);
    }

    #[test]
    fn jal_jalr_branch() {
        let j = decode(&0x0080_00efu32.to_le_bytes(), 0, 64).unwrap();
        assert_eq!(j.mnemonic, "jal");
        assert!(j.is_call);
        assert_eq!(j.call_target, Some(8));
        assert_eq!(j.branch_target, Some(8));
        let r = d32(0x0000_8067, 64);
        assert_eq!(r.mnemonic, "ret");
        assert!(r.is_return);
        let b = decode(&0x0025_0463u32.to_le_bytes(), 0, 64).unwrap();
        assert_eq!(b.mnemonic, "beq");
        assert!(b.is_branch && b.branch_conditional);
        assert_eq!(b.branch_target, Some(8));
    }

    #[test]
    fn rv64_word_and_m() {
        let a = d32(0x00b5_053b, 64);
        assert_eq!(a.mnemonic, "addw");
        assert_eq!(a.operands, ["a0", "a0", "a1"]);
        let m = d32(0x02b5_0533, 64);
        assert_eq!(m.mnemonic, "mul");
        assert!(decode(&0x00b5_053bu32.to_le_bytes(), 0, 32).is_none());
    }

    #[test]
    fn amo_and_fp_and_csr() {
        let a = d32(0x00b6_252f, 64);
        assert_eq!(a.mnemonic, "amoadd.w");
        assert_eq!(a.operands, ["a0", "a1", "(a2)"]);
        let lr = d32(0x1005_252f, 64);
        assert_eq!(lr.mnemonic, "lr.w");
        let f = d32(0x00b5_7553, 64);
        assert_eq!(f.mnemonic, "fadd.s");
        assert_eq!(f.operands[0], "fa0");
        let c = d32(0x3000_2573, 64);
        assert_eq!(c.mnemonic, "csrr");
        assert_eq!(c.operands, ["a0", "mstatus"]);
    }

    #[test]
    fn compressed_sp_and_jump() {
        let lw = d16(0x4502, 64);
        assert_eq!(lw.mnemonic, "c.lwsp");
        assert_eq!(lw.operands[0], "a0");
        let j = decode(&0xa001u16.to_le_bytes(), 0x100, 64).unwrap();
        assert_eq!(j.mnemonic, "c.j");
        assert!(j.is_branch && !j.branch_conditional);
        let jal = decode(&0x2001u16.to_le_bytes(), 0, 32).unwrap();
        assert_eq!(jal.mnemonic, "c.jal");
        assert!(jal.is_call);
        let iw = d16(0x2501, 64);
        assert_eq!(iw.mnemonic, "c.addiw");
        assert_eq!(iw.operands[0], "a0");
    }
}
