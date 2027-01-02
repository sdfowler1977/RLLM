//! MIPS32 / MIPS64 instruction decoder (big- and little-endian).
//!
//! GNU-style ABI register names (`$a0`, `$ra`, `$sp`) and delay-slot
//! metadata for CFG construction. `bits` is 32 or 64; `little_endian`
//! follows ELF `EI_DATA`.

/// One decoded MIPS instruction (always 4 bytes).
#[derive(Clone, Debug)]
pub struct DecodedInsn {
    /// Architectural length in bytes; always 4 for this ISA.
    pub length: usize,
    pub mnemonic: String,
    pub operands: Vec<String>,
    pub text: String,
    pub is_return: bool,
    pub is_call: bool,
    pub call_target: Option<u64>,
    pub is_branch: bool,
    pub branch_conditional: bool,
    pub branch_target: Option<u64>,
    pub is_terminal: bool,
    pub is_indirect_jump: bool,
    /// True when this insn has a delay slot (branch/jump/call).
    pub has_delay_slot: bool,
    /// Branch-likely: delay slot annulled when branch not taken.
    pub branch_likely: bool,
}

/// o32 / n32 names: `$t0`–`$t3` occupy r8–r11.
const GPR32: [&str; 32] = [
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$t0", "$t1", "$t2", "$t3", "$t4",
    "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8", "$t9",
    "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
];

/// n64 names: r8–r11 are `$a4`–`$a7`, then `$t0`–`$t3`.
const GPR64: [&str; 32] = [
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7", "$t0",
    "$t1", "$t2", "$t3", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8", "$t9",
    "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
];

const FP_COND: [&str; 16] = [
    "f", "un", "eq", "ueq", "olt", "ult", "ole", "ule", "sf", "ngle", "seq", "ngl", "lt", "nge",
    "le", "ngt",
];

fn gpr(bits: u32, reg: u32) -> &'static str {
    let idx = (reg as usize) & 31;
    if bits == 64 {
        GPR64[idx]
    } else {
        GPR32[idx]
    }
}

fn fpr(reg: u32) -> String {
    format!("$f{}", reg & 31)
}

fn fcc(cc: u32) -> String {
    format!("$fcc{}", cc & 7)
}

fn uimm(value: u32) -> String {
    if value >= 10 {
        format!("0x{value:x}")
    } else {
        format!("{value}")
    }
}

fn simm(value: i32) -> String {
    format!("{value}")
}

fn addr(target: u64) -> String {
    format!("{target:#x}")
}

fn mem(offset: i32, base: u32, bits: u32) -> String {
    format!("{}({})", offset, gpr(bits, base))
}

fn branch_tgt(pc: u64, offset: i16, bits: u32) -> u64 {
    let delta = ((offset as i32 as i64) << 2) as u64;
    let target = pc.wrapping_add(4).wrapping_add(delta);
    if bits == 32 {
        target as u32 as u64
    } else {
        target
    }
}

fn jump_tgt(pc: u64, index: u32, bits: u32) -> u64 {
    let next = pc.wrapping_add(4);
    let region = if bits == 32 {
        (next as u32 as u64) & 0xf000_0000
    } else {
        next & 0xffff_ffff_f000_0000
    };
    let target = region | ((u64::from(index) & 0x03ff_ffff) << 2);
    if bits == 32 {
        target as u32 as u64
    } else {
        target
    }
}

impl DecodedInsn {
    fn make(mnemonic: &str, operands: Vec<String>) -> Self {
        let mnemonic = mnemonic.to_string();
        let text = if operands.is_empty() {
            mnemonic.clone()
        } else {
            format!("{mnemonic} {}", operands.join(", "))
        };
        Self {
            length: 4,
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
            has_delay_slot: false,
            branch_likely: false,
        }
    }

    fn mark_return(mut self) -> Self {
        self.is_return = true;
        self.is_indirect_jump = true;
        self.has_delay_slot = true;
        self
    }

    fn mark_call(mut self, target: Option<u64>, indirect: bool) -> Self {
        self.is_call = true;
        self.call_target = target;
        self.is_indirect_jump = indirect;
        self.has_delay_slot = true;
        self
    }

    fn mark_jump(
        mut self,
        target: Option<u64>,
        conditional: bool,
        likely: bool,
        indirect: bool,
    ) -> Self {
        self.is_branch = true;
        self.branch_target = target;
        self.branch_conditional = conditional;
        self.branch_likely = likely;
        self.is_indirect_jump = indirect;
        self.has_delay_slot = true;
        self
    }

    fn mark_link_branch(mut self, target: u64, conditional: bool, likely: bool) -> Self {
        self.is_call = true;
        self.call_target = Some(target);
        self.is_branch = true;
        self.branch_target = Some(target);
        self.branch_conditional = conditional;
        self.branch_likely = likely;
        self.has_delay_slot = true;
        self
    }
}

/// Decode one MIPS instruction. `bits` is 32 or 64; endianness from ELF `EI_DATA`.
pub fn decode(bytes: &[u8], pc: u64, bits: u32, little_endian: bool) -> Option<DecodedInsn> {
    if bits != 32 && bits != 64 {
        return None;
    }
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let word = if little_endian {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    };
    decode_word(word, pc, bits)
}

fn decode_word(word: u32, pc: u64, bits: u32) -> Option<DecodedInsn> {
    let op = word >> 26;
    let rs = (word >> 21) & 31;
    let rt = (word >> 16) & 31;
    let rd = (word >> 11) & 31;
    let sa = (word >> 6) & 31;
    let funct = word & 63;
    let imm = word & 0xffff;
    let sim = (imm as i16) as i32;
    match op {
        0 => decode_special(word, rs, rt, rd, sa, funct, bits),
        1 => decode_regimm(rs, rt, sim as i16, pc, bits),
        2 => {
            let target = jump_tgt(pc, word & 0x03ff_ffff, bits);
            Some(DecodedInsn::make("j", vec![addr(target)]).mark_jump(
                Some(target),
                false,
                false,
                false,
            ))
        }
        3 => {
            let target = jump_tgt(pc, word & 0x03ff_ffff, bits);
            Some(DecodedInsn::make("jal", vec![addr(target)]).mark_call(Some(target), false))
        }
        4 => Some(cond_eq("beq", rs, rt, sim as i16, pc, bits, false)),
        5 => Some(cond_eq("bne", rs, rt, sim as i16, pc, bits, false)),
        6 => Some(cond_rs("blez", rs, sim as i16, pc, bits, false)),
        7 => Some(cond_rs("bgtz", rs, sim as i16, pc, bits, false)),
        8 => Some(imm3("addi", rt, rs, sim, bits)),
        9 => Some(imm3("addiu", rt, rs, sim, bits)),
        0x0a => Some(imm3("slti", rt, rs, sim, bits)),
        0x0b => Some(imm3("sltiu", rt, rs, sim, bits)),
        0x0c => Some(imm3u("andi", rt, rs, imm, bits)),
        0x0d => Some(imm3u("ori", rt, rs, imm, bits)),
        0x0e => Some(imm3u("xori", rt, rs, imm, bits)),
        0x0f => Some(DecodedInsn::make(
            "lui",
            vec![gpr(bits, rt).into(), format!("0x{imm:x}")],
        )),
        0x10 => decode_cop0(word, rs, rt, rd, bits),
        0x11 => decode_cop1(word, rs, rt, rd, sa, funct, sim as i16, pc, bits),
        0x14 => Some(cond_eq("beql", rs, rt, sim as i16, pc, bits, true)),
        0x15 => Some(cond_eq("bnel", rs, rt, sim as i16, pc, bits, true)),
        0x16 => Some(cond_rs("blezl", rs, sim as i16, pc, bits, true)),
        0x17 => Some(cond_rs("bgtzl", rs, sim as i16, pc, bits, true)),
        0x18 if bits == 64 => Some(imm3("daddi", rt, rs, sim, bits)),
        0x19 if bits == 64 => Some(imm3("daddiu", rt, rs, sim, bits)),
        0x1a if bits == 64 => Some(loadstore("ldl", rt, rs, sim, bits)),
        0x1b if bits == 64 => Some(loadstore("ldr", rt, rs, sim, bits)),
        0x1c => decode_special2(rs, rt, rd, funct, bits),
        0x1f => decode_special3(rs, rt, rd, sa, funct, bits),
        0x20 => Some(loadstore("lb", rt, rs, sim, bits)),
        0x21 => Some(loadstore("lh", rt, rs, sim, bits)),
        0x22 => Some(loadstore("lwl", rt, rs, sim, bits)),
        0x23 => Some(loadstore("lw", rt, rs, sim, bits)),
        0x24 => Some(loadstore("lbu", rt, rs, sim, bits)),
        0x25 => Some(loadstore("lhu", rt, rs, sim, bits)),
        0x26 => Some(loadstore("lwr", rt, rs, sim, bits)),
        0x27 if bits == 64 => Some(loadstore("lwu", rt, rs, sim, bits)),
        0x28 => Some(loadstore("sb", rt, rs, sim, bits)),
        0x29 => Some(loadstore("sh", rt, rs, sim, bits)),
        0x2a => Some(loadstore("swl", rt, rs, sim, bits)),
        0x2b => Some(loadstore("sw", rt, rs, sim, bits)),
        0x2c if bits == 64 => Some(loadstore("sdl", rt, rs, sim, bits)),
        0x2d if bits == 64 => Some(loadstore("sdr", rt, rs, sim, bits)),
        0x2e => Some(loadstore("swr", rt, rs, sim, bits)),
        0x30 => Some(loadstore("ll", rt, rs, sim, bits)),
        0x31 => Some(fpmem("lwc1", rt, rs, sim, bits)),
        0x34 if bits == 64 => Some(loadstore("lld", rt, rs, sim, bits)),
        0x35 => Some(fpmem("ldc1", rt, rs, sim, bits)),
        0x37 if bits == 64 => Some(loadstore("ld", rt, rs, sim, bits)),
        0x38 => Some(loadstore("sc", rt, rs, sim, bits)),
        0x39 => Some(fpmem("swc1", rt, rs, sim, bits)),
        0x3c if bits == 64 => Some(loadstore("scd", rt, rs, sim, bits)),
        0x3d => Some(fpmem("sdc1", rt, rs, sim, bits)),
        0x3f if bits == 64 => Some(loadstore("sd", rt, rs, sim, bits)),
        _ => None,
    }
}

fn imm3(name: &str, rt: u32, rs: u32, sim: i32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(
        name,
        vec![gpr(bits, rt).into(), gpr(bits, rs).into(), simm(sim)],
    )
}

fn imm3u(name: &str, rt: u32, rs: u32, imm: u32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(
        name,
        vec![gpr(bits, rt).into(), gpr(bits, rs).into(), uimm(imm)],
    )
}

fn loadstore(name: &str, rt: u32, rs: u32, sim: i32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(name, vec![gpr(bits, rt).into(), mem(sim, rs, bits)])
}

fn fpmem(name: &str, ft: u32, rs: u32, sim: i32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(name, vec![fpr(ft), mem(sim, rs, bits)])
}

fn r3(name: &str, rd: u32, rs: u32, rt: u32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(
        name,
        vec![
            gpr(bits, rd).into(),
            gpr(bits, rs).into(),
            gpr(bits, rt).into(),
        ],
    )
}

fn shift_imm(name: &str, rd: u32, rt: u32, sa: u32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(
        name,
        vec![gpr(bits, rd).into(), gpr(bits, rt).into(), format!("{sa}")],
    )
}

fn shift_v(name: &str, rd: u32, rt: u32, rs: u32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(
        name,
        vec![
            gpr(bits, rd).into(),
            gpr(bits, rt).into(),
            gpr(bits, rs).into(),
        ],
    )
}

fn cond_eq(
    name: &str,
    rs: u32,
    rt: u32,
    offset: i16,
    pc: u64,
    bits: u32,
    likely: bool,
) -> DecodedInsn {
    let target = branch_tgt(pc, offset, bits);
    DecodedInsn::make(
        name,
        vec![gpr(bits, rs).into(), gpr(bits, rt).into(), addr(target)],
    )
    .mark_jump(Some(target), true, likely, false)
}

fn cond_rs(name: &str, rs: u32, offset: i16, pc: u64, bits: u32, likely: bool) -> DecodedInsn {
    let target = branch_tgt(pc, offset, bits);
    DecodedInsn::make(name, vec![gpr(bits, rs).into(), addr(target)]).mark_jump(
        Some(target),
        true,
        likely,
        false,
    )
}

fn decode_regimm(rs: u32, rt: u32, offset: i16, pc: u64, bits: u32) -> Option<DecodedInsn> {
    let target = branch_tgt(pc, offset, bits);
    let dest = addr(target);
    match rt {
        0x00 => Some(
            DecodedInsn::make("bltz", vec![gpr(bits, rs).into(), dest]).mark_jump(
                Some(target),
                true,
                false,
                false,
            ),
        ),
        0x01 => Some(
            DecodedInsn::make("bgez", vec![gpr(bits, rs).into(), dest]).mark_jump(
                Some(target),
                true,
                false,
                false,
            ),
        ),
        0x02 => Some(
            DecodedInsn::make("bltzl", vec![gpr(bits, rs).into(), dest]).mark_jump(
                Some(target),
                true,
                true,
                false,
            ),
        ),
        0x03 => Some(
            DecodedInsn::make("bgezl", vec![gpr(bits, rs).into(), dest]).mark_jump(
                Some(target),
                true,
                true,
                false,
            ),
        ),
        0x10 => Some(
            DecodedInsn::make("bltzal", vec![gpr(bits, rs).into(), dest])
                .mark_link_branch(target, true, false),
        ),
        0x11 if rs == 0 => {
            Some(DecodedInsn::make("bal", vec![dest]).mark_call(Some(target), false))
        }
        0x11 => Some(
            DecodedInsn::make("bgezal", vec![gpr(bits, rs).into(), dest])
                .mark_link_branch(target, true, false),
        ),
        0x12 => Some(
            DecodedInsn::make("bltzall", vec![gpr(bits, rs).into(), dest])
                .mark_link_branch(target, true, true),
        ),
        0x13 => Some(
            DecodedInsn::make("bgezall", vec![gpr(bits, rs).into(), dest])
                .mark_link_branch(target, true, true),
        ),
        _ => None,
    }
}

fn decode_special(
    word: u32,
    rs: u32,
    rt: u32,
    rd: u32,
    sa: u32,
    funct: u32,
    bits: u32,
) -> Option<DecodedInsn> {
    match funct {
        0x00 if word == 0 => Some(DecodedInsn::make("nop", Vec::new())),
        0x00 if rd == 0 && rt == 0 && sa == 1 => Some(DecodedInsn::make("ssnop", Vec::new())),
        0x00 if rd == 0 && rt == 0 && sa == 3 => Some(DecodedInsn::make("ehb", Vec::new())),
        0x00 if rd == 0 && rt == 0 && sa == 5 => Some(DecodedInsn::make("pause", Vec::new())),
        0x00 => Some(shift_imm("sll", rd, rt, sa, bits)),
        0x02 if rs == 1 => Some(shift_imm("rotr", rd, rt, sa, bits)),
        0x02 => Some(shift_imm("srl", rd, rt, sa, bits)),
        0x03 => Some(shift_imm("sra", rd, rt, sa, bits)),
        0x04 => Some(shift_v("sllv", rd, rt, rs, bits)),
        0x06 if sa == 1 => Some(shift_v("rotrv", rd, rt, rs, bits)),
        0x06 => Some(shift_v("srlv", rd, rt, rs, bits)),
        0x07 => Some(shift_v("srav", rd, rt, rs, bits)),
        0x08 => {
            let insn = DecodedInsn::make("jr", vec![gpr(bits, rs).into()]);
            if rs == 31 {
                Some(insn.mark_return())
            } else {
                Some(insn.mark_jump(None, false, false, true))
            }
        }
        0x09 => Some(decode_jalr(rs, rd, bits)),
        0x0a => Some(r3("movz", rd, rs, rt, bits)),
        0x0b => Some(r3("movn", rd, rs, rt, bits)),
        0x0c => {
            let code = (word >> 6) & 0xfffff;
            let ops = if code == 0 {
                Vec::new()
            } else {
                vec![uimm(code)]
            };
            Some(DecodedInsn::make("syscall", ops))
        }
        0x0d => {
            let code = (word >> 6) & 0xfffff;
            let ops = if code == 0 {
                Vec::new()
            } else {
                vec![uimm(code)]
            };
            Some(DecodedInsn::make("break", ops))
        }
        0x0f => {
            let stype = sa;
            let ops = if stype == 0 {
                Vec::new()
            } else {
                vec![uimm(stype)]
            };
            Some(DecodedInsn::make("sync", ops))
        }
        0x10 => Some(DecodedInsn::make("mfhi", vec![gpr(bits, rd).into()])),
        0x11 => Some(DecodedInsn::make("mthi", vec![gpr(bits, rs).into()])),
        0x12 => Some(DecodedInsn::make("mflo", vec![gpr(bits, rd).into()])),
        0x13 => Some(DecodedInsn::make("mtlo", vec![gpr(bits, rs).into()])),
        0x14 if bits == 64 => Some(shift_v("dsllv", rd, rt, rs, bits)),
        0x16 if bits == 64 && sa == 1 => Some(shift_v("drotrv", rd, rt, rs, bits)),
        0x16 if bits == 64 => Some(shift_v("dsrlv", rd, rt, rs, bits)),
        0x17 if bits == 64 => Some(shift_v("dsrav", rd, rt, rs, bits)),
        0x18 => Some(DecodedInsn::make(
            "mult",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x19 => Some(DecodedInsn::make(
            "multu",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x1a => Some(DecodedInsn::make(
            "div",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x1b => Some(DecodedInsn::make(
            "divu",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x1c if bits == 64 => Some(DecodedInsn::make(
            "dmult",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x1d if bits == 64 => Some(DecodedInsn::make(
            "dmultu",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x1e if bits == 64 => Some(DecodedInsn::make(
            "ddiv",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x1f if bits == 64 => Some(DecodedInsn::make(
            "ddivu",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x20 => Some(r3("add", rd, rs, rt, bits)),
        0x21 => Some(r3("addu", rd, rs, rt, bits)),
        0x22 => Some(r3("sub", rd, rs, rt, bits)),
        0x23 => Some(r3("subu", rd, rs, rt, bits)),
        0x24 => Some(r3("and", rd, rs, rt, bits)),
        0x25 => Some(r3("or", rd, rs, rt, bits)),
        0x26 => Some(r3("xor", rd, rs, rt, bits)),
        0x27 => Some(r3("nor", rd, rs, rt, bits)),
        0x2a => Some(r3("slt", rd, rs, rt, bits)),
        0x2b => Some(r3("sltu", rd, rs, rt, bits)),
        0x2c if bits == 64 => Some(r3("dadd", rd, rs, rt, bits)),
        0x2d if bits == 64 => Some(r3("daddu", rd, rs, rt, bits)),
        0x2e if bits == 64 => Some(r3("dsub", rd, rs, rt, bits)),
        0x2f if bits == 64 => Some(r3("dsubu", rd, rs, rt, bits)),
        0x38 if bits == 64 => Some(shift_imm("dsll", rd, rt, sa, bits)),
        0x3a if bits == 64 && rs == 1 => Some(shift_imm("drotr", rd, rt, sa, bits)),
        0x3a if bits == 64 => Some(shift_imm("dsrl", rd, rt, sa, bits)),
        0x3b if bits == 64 => Some(shift_imm("dsra", rd, rt, sa, bits)),
        0x3c if bits == 64 => Some(shift_imm("dsll32", rd, rt, sa, bits)),
        0x3e if bits == 64 && rs == 1 => Some(shift_imm("drotr32", rd, rt, sa, bits)),
        0x3e if bits == 64 => Some(shift_imm("dsrl32", rd, rt, sa, bits)),
        0x3f if bits == 64 => Some(shift_imm("dsra32", rd, rt, sa, bits)),
        _ => None,
    }
}

fn decode_jalr(rs: u32, rd: u32, bits: u32) -> DecodedInsn {
    let operands = if rd == 31 {
        vec![gpr(bits, rs).into()]
    } else {
        vec![gpr(bits, rd).into(), gpr(bits, rs).into()]
    };
    let insn = DecodedInsn::make("jalr", operands);
    if rd == 0 && rs == 31 {
        insn.mark_return()
    } else if rd != 0 {
        insn.mark_call(None, true)
    } else {
        insn.mark_jump(None, false, false, true)
    }
}

fn decode_special2(rs: u32, rt: u32, rd: u32, funct: u32, bits: u32) -> Option<DecodedInsn> {
    match funct {
        0x00 => Some(DecodedInsn::make(
            "madd",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x01 => Some(DecodedInsn::make(
            "maddu",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x02 => Some(r3("mul", rd, rs, rt, bits)),
        0x04 => Some(DecodedInsn::make(
            "msub",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x05 => Some(DecodedInsn::make(
            "msubu",
            vec![gpr(bits, rs).into(), gpr(bits, rt).into()],
        )),
        0x20 => Some(DecodedInsn::make(
            "clz",
            vec![gpr(bits, rd).into(), gpr(bits, rs).into()],
        )),
        0x21 => Some(DecodedInsn::make(
            "clo",
            vec![gpr(bits, rd).into(), gpr(bits, rs).into()],
        )),
        0x24 if bits == 64 => Some(DecodedInsn::make(
            "dclz",
            vec![gpr(bits, rd).into(), gpr(bits, rs).into()],
        )),
        0x25 if bits == 64 => Some(DecodedInsn::make(
            "dclo",
            vec![gpr(bits, rd).into(), gpr(bits, rs).into()],
        )),
        _ => None,
    }
}

fn decode_special3(
    rs: u32,
    rt: u32,
    rd: u32,
    sa: u32,
    funct: u32,
    bits: u32,
) -> Option<DecodedInsn> {
    match funct {
        0x00 => {
            let pos = sa;
            let size = rd + 1;
            Some(bitfield("ext", rt, rs, pos, size, bits))
        }
        0x01 if bits == 64 => {
            let pos = sa;
            let size = rd + 33;
            Some(bitfield("dextm", rt, rs, pos, size, bits))
        }
        0x02 if bits == 64 => {
            let pos = sa + 32;
            let size = rd + 1;
            Some(bitfield("dextu", rt, rs, pos, size, bits))
        }
        0x03 if bits == 64 => {
            let pos = sa;
            let size = rd + 1;
            Some(bitfield("dext", rt, rs, pos, size, bits))
        }
        0x04 => {
            if rd < sa {
                return None;
            }
            let pos = sa;
            let size = rd - sa + 1;
            Some(bitfield("ins", rt, rs, pos, size, bits))
        }
        0x05 if bits == 64 => {
            let msb = rd + 32;
            if msb < sa {
                return None;
            }
            let pos = sa;
            let size = msb - sa + 1;
            Some(bitfield("dinsm", rt, rs, pos, size, bits))
        }
        0x06 if bits == 64 => {
            if rd < sa {
                return None;
            }
            let pos = sa + 32;
            let size = rd - sa + 1;
            Some(bitfield("dinsu", rt, rs, pos, size, bits))
        }
        0x07 if bits == 64 => {
            if rd < sa {
                return None;
            }
            let pos = sa;
            let size = rd - sa + 1;
            Some(bitfield("dins", rt, rs, pos, size, bits))
        }
        0x20 => match sa {
            0x00 => Some(DecodedInsn::make(
                "bitswap",
                vec![gpr(bits, rd).into(), gpr(bits, rt).into()],
            )),
            0x02 => Some(DecodedInsn::make(
                "wsbh",
                vec![gpr(bits, rd).into(), gpr(bits, rt).into()],
            )),
            0x10 => Some(DecodedInsn::make(
                "seb",
                vec![gpr(bits, rd).into(), gpr(bits, rt).into()],
            )),
            0x18 => Some(DecodedInsn::make(
                "seh",
                vec![gpr(bits, rd).into(), gpr(bits, rt).into()],
            )),
            _ => None,
        },
        0x24 if bits == 64 => match sa {
            0x02 => Some(DecodedInsn::make(
                "dsbh",
                vec![gpr(bits, rd).into(), gpr(bits, rt).into()],
            )),
            0x05 => Some(DecodedInsn::make(
                "dshd",
                vec![gpr(bits, rd).into(), gpr(bits, rt).into()],
            )),
            _ => None,
        },
        _ => None,
    }
}

fn bitfield(name: &str, rt: u32, rs: u32, pos: u32, size: u32, bits: u32) -> DecodedInsn {
    DecodedInsn::make(
        name,
        vec![
            gpr(bits, rt).into(),
            gpr(bits, rs).into(),
            format!("{pos}"),
            format!("{size}"),
        ],
    )
}

fn decode_cop0(word: u32, rs: u32, rt: u32, rd: u32, bits: u32) -> Option<DecodedInsn> {
    let sel = word & 7;
    let mut ops = vec![gpr(bits, rt).into(), format!("${rd}")];
    if sel != 0 {
        ops.push(format!("{sel}"));
    }
    match rs {
        0 => Some(DecodedInsn::make("mfc0", ops)),
        1 if bits == 64 => Some(DecodedInsn::make("dmfc0", ops)),
        4 => Some(DecodedInsn::make("mtc0", ops)),
        5 if bits == 64 => Some(DecodedInsn::make("dmtc0", ops)),
        _ => None,
    }
}

fn decode_cop1(
    word: u32,
    rs: u32,
    rt: u32,
    rd: u32,
    sa: u32,
    funct: u32,
    offset: i16,
    pc: u64,
    bits: u32,
) -> Option<DecodedInsn> {
    match rs {
        0 => Some(DecodedInsn::make(
            "mfc1",
            vec![gpr(bits, rt).into(), fpr(rd)],
        )),
        1 => Some(DecodedInsn::make(
            "dmfc1",
            vec![gpr(bits, rt).into(), fpr(rd)],
        )),
        2 => Some(DecodedInsn::make(
            "cfc1",
            vec![gpr(bits, rt).into(), format!("${rd}")],
        )),
        4 => Some(DecodedInsn::make(
            "mtc1",
            vec![gpr(bits, rt).into(), fpr(rd)],
        )),
        5 => Some(DecodedInsn::make(
            "dmtc1",
            vec![gpr(bits, rt).into(), fpr(rd)],
        )),
        6 => Some(DecodedInsn::make(
            "ctc1",
            vec![gpr(bits, rt).into(), format!("${rd}")],
        )),
        8 => decode_bc1(rt, offset, pc, bits),
        16 => decode_fp_fmt(".s", rt, rd, sa, funct, word, bits),
        17 => decode_fp_fmt(".d", rt, rd, sa, funct, word, bits),
        20 => decode_fp_cvt_from("w", funct, sa, rd),
        21 => decode_fp_cvt_from("l", funct, sa, rd),
        _ => None,
    }
}

fn decode_bc1(rt: u32, offset: i16, pc: u64, bits: u32) -> Option<DecodedInsn> {
    let tf = rt & 1;
    let likely = ((rt >> 1) & 1) == 1;
    let cc = (rt >> 2) & 7;
    let target = branch_tgt(pc, offset, bits);
    let name = match (tf, likely) {
        (0, false) => "bc1f",
        (1, false) => "bc1t",
        (0, true) => "bc1fl",
        (1, true) => "bc1tl",
        _ => return None,
    };
    let mut ops = Vec::new();
    if cc != 0 {
        ops.push(fcc(cc));
    }
    ops.push(addr(target));
    Some(DecodedInsn::make(name, ops).mark_jump(Some(target), true, likely, false))
}

fn decode_fp_fmt(
    fmt: &str,
    ft: u32,
    fs: u32,
    fd: u32,
    funct: u32,
    word: u32,
    bits: u32,
) -> Option<DecodedInsn> {
    if (0x30..=0x3f).contains(&funct) {
        let cond = FP_COND[(funct - 0x30) as usize];
        let cc = (word >> 8) & 7;
        let mut ops = Vec::new();
        if cc != 0 {
            ops.push(fcc(cc));
        }
        ops.push(fpr(fs));
        ops.push(fpr(ft));
        return Some(DecodedInsn::make(&format!("c.{cond}{fmt}"), ops));
    }
    // Conditional FP moves: MOVZ.fmt / MOVN.fmt use GPR rt; MOVF/MOVT use cc.
    if funct == 0x12 {
        return Some(DecodedInsn::make(
            &format!("movz{fmt}"),
            vec![fpr(fd), fpr(fs), gpr(bits, ft).into()],
        ));
    }
    if funct == 0x13 {
        return Some(DecodedInsn::make(
            &format!("movn{fmt}"),
            vec![fpr(fd), fpr(fs), gpr(bits, ft).into()],
        ));
    }
    if funct == 0x11 {
        let cc = (ft >> 2) & 7;
        let tf = (ft & 1) != 0;
        let name = if tf {
            format!("movt{fmt}")
        } else {
            format!("movf{fmt}")
        };
        let mut ops = vec![fpr(fd), fpr(fs)];
        if cc != 0 {
            ops.push(fcc(cc));
        }
        return Some(DecodedInsn::make(&name, ops));
    }
    let name = match funct {
        0x00 => format!("add{fmt}"),
        0x01 => format!("sub{fmt}"),
        0x02 => format!("mul{fmt}"),
        0x03 => format!("div{fmt}"),
        0x04 => format!("sqrt{fmt}"),
        0x05 => format!("abs{fmt}"),
        0x06 => format!("mov{fmt}"),
        0x07 => format!("neg{fmt}"),
        0x08 => format!("round.l{fmt}"),
        0x09 => format!("trunc.l{fmt}"),
        0x0a => format!("ceil.l{fmt}"),
        0x0b => format!("floor.l{fmt}"),
        0x0c => format!("round.w{fmt}"),
        0x0d => format!("trunc.w{fmt}"),
        0x0e => format!("ceil.w{fmt}"),
        0x0f => format!("floor.w{fmt}"),
        0x15 => format!("recip{fmt}"),
        0x16 => format!("rsqrt{fmt}"),
        0x20 if fmt == ".d" => "cvt.s.d".to_string(),
        0x21 if fmt == ".s" => "cvt.d.s".to_string(),
        0x24 => format!("cvt.w{fmt}"),
        0x25 => format!("cvt.l{fmt}"),
        _ => return None,
    };
    let ops = if matches!(funct, 0x00 | 0x01 | 0x02 | 0x03) {
        vec![fpr(fd), fpr(fs), fpr(ft)]
    } else {
        vec![fpr(fd), fpr(fs)]
    };
    Some(DecodedInsn::make(&name, ops))
}

fn decode_fp_cvt_from(from: &str, funct: u32, fd: u32, fs: u32) -> Option<DecodedInsn> {
    let name = match funct {
        0x20 => format!("cvt.s.{from}"),
        0x21 => format!("cvt.d.{from}"),
        _ => return None,
    };
    Some(DecodedInsn::make(&name, vec![fpr(fd), fpr(fs)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r_type(rs: u32, rt: u32, rd: u32, sa: u32, funct: u32) -> u32 {
        (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | funct
    }

    fn i_type(op: u32, rs: u32, rt: u32, imm: u16) -> u32 {
        (op << 26) | (rs << 21) | (rt << 16) | u32::from(imm)
    }

    fn j_type(op: u32, index: u32) -> u32 {
        (op << 26) | (index & 0x03ff_ffff)
    }

    fn spec2(rs: u32, rt: u32, rd: u32, funct: u32) -> u32 {
        (0x1c << 26) | (rs << 21) | (rt << 16) | (rd << 11) | funct
    }

    fn spec3(rs: u32, rt: u32, rd: u32, sa: u32, funct: u32) -> u32 {
        (0x1f << 26) | (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | funct
    }

    fn cop1_arith(fmt: u32, ft: u32, fs: u32, fd: u32, funct: u32) -> u32 {
        (0x11 << 26) | (fmt << 21) | (ft << 16) | (fs << 11) | (fd << 6) | funct
    }

    fn dec32(word: u32, pc: u64) -> DecodedInsn {
        decode(&word.to_le_bytes(), pc, 32, true).expect("decode 32")
    }

    fn dec64(word: u32, pc: u64) -> DecodedInsn {
        decode(&word.to_le_bytes(), pc, 64, true).expect("decode 64")
    }

    #[test]
    fn nop_and_endian() {
        let le = decode(&[0, 0, 0, 0], 0, 32, true).unwrap();
        assert_eq!(le.mnemonic, "nop");
        assert_eq!(le.length, 4);
        assert_eq!(le.text, "nop");
        assert!(!le.has_delay_slot);
        let word = i_type(9, 29, 29, (-32i16) as u16);
        let be = decode(&word.to_be_bytes(), 0x400000, 32, false).unwrap();
        let le = decode(&word.to_le_bytes(), 0x400000, 32, true).unwrap();
        assert_eq!(be.mnemonic, le.mnemonic);
        assert_eq!(be.operands, le.operands);
        assert_eq!(be.mnemonic, "addiu");
        assert_eq!(be.operands, vec!["$sp", "$sp", "-32"]);
    }

    #[test]
    fn rejects_short_and_bad_bits() {
        assert!(decode(&[0, 0, 0], 0, 32, true).is_none());
        assert!(decode(&[0, 0, 0, 0], 0, 16, true).is_none());
    }

    #[test]
    fn integer_r_and_i() {
        let d = dec32(r_type(4, 5, 2, 0, 0x21), 0);
        assert_eq!(d.text, "addu $v0, $a0, $a1");
        let d = dec32(i_type(9, 4, 2, 8), 0);
        assert_eq!(d.text, "addiu $v0, $a0, 8");
        let d = dec32(r_type(4, 5, 2, 0, 0x23), 0);
        assert_eq!(d.mnemonic, "subu");
        let d = dec32(r_type(4, 5, 2, 0, 0x24), 0);
        assert_eq!(d.mnemonic, "and");
        let d = dec32(r_type(4, 5, 2, 0, 0x25), 0);
        assert_eq!(d.mnemonic, "or");
        let d = dec32(r_type(4, 5, 2, 0, 0x26), 0);
        assert_eq!(d.mnemonic, "xor");
        let d = dec32(r_type(4, 5, 2, 0, 0x27), 0);
        assert_eq!(d.mnemonic, "nor");
        let d = dec32(i_type(0x0c, 4, 2, 0x5a), 0);
        assert_eq!(d.text, "andi $v0, $a0, 0x5a");
        let d = dec32(i_type(0x0d, 4, 2, 0xff), 0);
        assert_eq!(d.mnemonic, "ori");
        let d = dec32(i_type(0x0e, 4, 2, 1), 0);
        assert_eq!(d.mnemonic, "xori");
        let d = dec32(r_type(4, 5, 2, 0, 0x2a), 0);
        assert_eq!(d.mnemonic, "slt");
        let d = dec32(r_type(4, 5, 2, 0, 0x2b), 0);
        assert_eq!(d.mnemonic, "sltu");
        let d = dec32(i_type(0x0a, 4, 2, 1), 0);
        assert_eq!(d.mnemonic, "slti");
        let d = dec32(i_type(0x0b, 4, 2, 1), 0);
        assert_eq!(d.mnemonic, "sltiu");
        let d = dec32(i_type(0x0f, 0, 1, 0x1234), 0);
        assert_eq!(d.text, "lui $at, 0x1234");
    }

    #[test]
    fn shifts_and_hi_lo() {
        let d = dec32(r_type(0, 4, 2, 3, 0x00), 0);
        assert_eq!(d.text, "sll $v0, $a0, 3");
        assert_eq!(dec32(r_type(0, 4, 2, 3, 0x02), 0).mnemonic, "srl");
        assert_eq!(dec32(r_type(0, 4, 2, 3, 0x03), 0).mnemonic, "sra");
        assert_eq!(dec32(r_type(5, 4, 2, 0, 0x04), 0).mnemonic, "sllv");
        assert_eq!(dec32(r_type(5, 4, 2, 0, 0x06), 0).mnemonic, "srlv");
        assert_eq!(dec32(r_type(5, 4, 2, 0, 0x07), 0).mnemonic, "srav");
        assert_eq!(dec32(r_type(4, 5, 0, 0, 0x18), 0).mnemonic, "mult");
        assert_eq!(dec32(r_type(4, 5, 0, 0, 0x19), 0).mnemonic, "multu");
        assert_eq!(dec32(r_type(4, 5, 0, 0, 0x1a), 0).mnemonic, "div");
        assert_eq!(dec32(r_type(4, 5, 0, 0, 0x1b), 0).mnemonic, "divu");
        assert_eq!(dec32(r_type(0, 0, 2, 0, 0x10), 0).text, "mfhi $v0");
        assert_eq!(dec32(r_type(0, 0, 2, 0, 0x12), 0).text, "mflo $v0");
        assert_eq!(dec32(r_type(4, 0, 0, 0, 0x11), 0).text, "mthi $a0");
        assert_eq!(dec32(r_type(4, 0, 0, 0, 0x13), 0).text, "mtlo $a0");
        assert_eq!(dec32(spec2(4, 5, 2, 2), 0).text, "mul $v0, $a0, $a1");
        assert_eq!(dec32(r_type(4, 5, 2, 0, 0x0a), 0).mnemonic, "movz");
        assert_eq!(dec32(r_type(4, 5, 2, 0, 0x0b), 0).mnemonic, "movn");
    }

    #[test]
    fn mips64_gpr_and_dword() {
        let d = dec64(r_type(8, 9, 2, 0, 0x2d), 0);
        assert_eq!(d.text, "daddu $v0, $a4, $a5");
        assert_eq!(dec64(i_type(0x19, 4, 2, 8), 0).mnemonic, "daddiu");
        assert_eq!(dec64(r_type(4, 5, 2, 0, 0x2f), 0).mnemonic, "dsubu");
        assert_eq!(dec64(r_type(0, 4, 2, 3, 0x38), 0).mnemonic, "dsll");
        assert_eq!(dec64(r_type(0, 4, 2, 3, 0x3a), 0).mnemonic, "dsrl");
        assert_eq!(dec64(r_type(0, 4, 2, 3, 0x3b), 0).mnemonic, "dsra");
        assert_eq!(dec64(r_type(0, 4, 2, 3, 0x3c), 0).mnemonic, "dsll32");
        assert_eq!(dec64(r_type(0, 4, 2, 3, 0x3e), 0).mnemonic, "dsrl32");
        assert_eq!(dec64(r_type(0, 4, 2, 3, 0x3f), 0).mnemonic, "dsra32");
        assert_eq!(dec64(r_type(5, 4, 2, 0, 0x14), 0).mnemonic, "dsllv");
        assert_eq!(dec64(r_type(5, 4, 2, 0, 0x16), 0).mnemonic, "dsrlv");
        assert_eq!(dec64(r_type(5, 4, 2, 0, 0x17), 0).mnemonic, "dsrav");
        assert_eq!(dec64(r_type(4, 5, 0, 0, 0x1c), 0).mnemonic, "dmult");
        assert_eq!(dec64(r_type(4, 5, 0, 0, 0x1d), 0).mnemonic, "dmultu");
        assert_eq!(dec64(r_type(4, 5, 0, 0, 0x1e), 0).mnemonic, "ddiv");
        assert_eq!(dec64(r_type(4, 5, 0, 0, 0x1f), 0).mnemonic, "ddivu");
        let d = dec32(r_type(8, 9, 2, 0, 0x21), 0);
        assert_eq!(d.operands[1], "$t0");
    }

    #[test]
    fn bitfield_and_bshfl() {
        // EXT rt, rs, pos=2, size=8 → rd=7, sa=2, funct=0
        let d = dec32(spec3(4, 2, 7, 2, 0x00), 0);
        assert_eq!(d.text, "ext $v0, $a0, 2, 8");
        let d = dec32(spec3(4, 2, 9, 2, 0x04), 0);
        assert_eq!(d.text, "ins $v0, $a0, 2, 8");
        let d = dec64(spec3(4, 2, 7, 2, 0x03), 0);
        assert_eq!(d.text, "dext $v0, $a0, 2, 8");
        let d = dec64(spec3(4, 2, 1, 2, 0x01), 0);
        assert_eq!(d.text, "dextm $v0, $a0, 2, 34");
        let d = dec64(spec3(4, 2, 7, 2, 0x02), 0);
        assert_eq!(d.text, "dextu $v0, $a0, 34, 8");
        let d = dec64(spec3(4, 2, 9, 2, 0x07), 0);
        assert_eq!(d.text, "dins $v0, $a0, 2, 8");
        let d = dec64(spec3(4, 2, 1, 2, 0x05), 0);
        assert_eq!(d.text, "dinsm $v0, $a0, 2, 32");
        let d = dec64(spec3(4, 2, 9, 2, 0x06), 0);
        assert_eq!(d.text, "dinsu $v0, $a0, 34, 8");
        assert_eq!(dec32(spec3(0, 4, 2, 0x10, 0x20), 0).text, "seb $v0, $a0");
        assert_eq!(dec32(spec3(0, 4, 2, 0x18, 0x20), 0).text, "seh $v0, $a0");
        assert_eq!(dec32(spec3(0, 4, 2, 0x02, 0x20), 0).text, "wsbh $v0, $a0");
        assert_eq!(dec64(spec3(0, 4, 2, 0x02, 0x24), 0).text, "dsbh $v0, $a0");
        assert_eq!(dec64(spec3(0, 4, 2, 0x05, 0x24), 0).text, "dshd $v0, $a0");
        assert_eq!(dec32(spec2(4, 4, 2, 0x20), 0).mnemonic, "clz");
        assert_eq!(dec32(spec2(4, 4, 2, 0x21), 0).mnemonic, "clo");
        assert_eq!(dec64(spec2(4, 4, 2, 0x24), 0).mnemonic, "dclz");
        assert_eq!(dec64(spec2(4, 4, 2, 0x25), 0).mnemonic, "dclo");
    }

    #[test]
    fn memory_and_atomics() {
        let d = dec32(i_type(0x23, 29, 4, 8), 0);
        assert_eq!(d.text, "lw $a0, 8($sp)");
        assert_eq!(dec32(i_type(0x20, 29, 2, 0), 0).mnemonic, "lb");
        assert_eq!(dec32(i_type(0x24, 29, 2, 0), 0).mnemonic, "lbu");
        assert_eq!(dec32(i_type(0x21, 29, 2, 0), 0).mnemonic, "lh");
        assert_eq!(dec32(i_type(0x25, 29, 2, 0), 0).mnemonic, "lhu");
        assert_eq!(dec32(i_type(0x28, 29, 2, 0), 0).mnemonic, "sb");
        assert_eq!(dec32(i_type(0x29, 29, 2, 0), 0).mnemonic, "sh");
        assert_eq!(dec32(i_type(0x2b, 29, 2, 0), 0).mnemonic, "sw");
        assert_eq!(dec32(i_type(0x22, 29, 2, 3), 0).mnemonic, "lwl");
        assert_eq!(dec32(i_type(0x26, 29, 2, 0), 0).mnemonic, "lwr");
        assert_eq!(dec32(i_type(0x2a, 29, 2, 0), 0).mnemonic, "swl");
        assert_eq!(dec32(i_type(0x2e, 29, 2, 0), 0).mnemonic, "swr");
        assert_eq!(dec32(i_type(0x30, 4, 2, 0), 0).mnemonic, "ll");
        assert_eq!(dec32(i_type(0x38, 4, 2, 0), 0).mnemonic, "sc");
        assert_eq!(dec64(i_type(0x37, 29, 2, 8), 0).text, "ld $v0, 8($sp)");
        assert_eq!(dec64(i_type(0x3f, 29, 2, 8), 0).mnemonic, "sd");
        assert_eq!(dec64(i_type(0x27, 29, 2, 0), 0).mnemonic, "lwu");
        assert_eq!(dec64(i_type(0x1a, 29, 2, 0), 0).mnemonic, "ldl");
        assert_eq!(dec64(i_type(0x1b, 29, 2, 0), 0).mnemonic, "ldr");
        assert_eq!(dec64(i_type(0x2c, 29, 2, 0), 0).mnemonic, "sdl");
        assert_eq!(dec64(i_type(0x2d, 29, 2, 0), 0).mnemonic, "sdr");
        assert_eq!(dec64(i_type(0x34, 4, 2, 0), 0).mnemonic, "lld");
        assert_eq!(dec64(i_type(0x3c, 4, 2, 0), 0).mnemonic, "scd");
        let d = dec32(i_type(0x23, 29, 4, (-8i16) as u16), 0);
        assert_eq!(d.operands[1], "-8($sp)");
    }

    #[test]
    fn delay_slot_control() {
        let jr = dec32(r_type(31, 0, 0, 0, 0x08), 0x400000);
        assert_eq!(jr.text, "jr $ra");
        assert!(jr.is_return);
        assert!(jr.has_delay_slot);
        assert!(jr.is_indirect_jump);
        assert!(!jr.is_call);
        assert!(!jr.is_branch);

        let jalr_ret = dec32(r_type(31, 0, 0, 0, 0x09), 0x400000);
        assert!(jalr_ret.is_return);
        assert!(jalr_ret.has_delay_slot);
        assert_eq!(jalr_ret.mnemonic, "jalr");

        let jalr = dec32(r_type(25, 0, 31, 0, 0x09), 0x400000);
        assert_eq!(jalr.text, "jalr $t9");
        assert!(jalr.is_call);
        assert!(jalr.is_indirect_jump);
        assert!(jalr.has_delay_slot);
        assert!(!jalr.is_return);

        let jal = dec32(j_type(3, 0x100000), 0x400000);
        assert_eq!(jal.mnemonic, "jal");
        assert!(jal.is_call);
        assert_eq!(jal.call_target, Some(0x400000));
        assert!(jal.has_delay_slot);
        assert!(!jal.branch_likely);

        let j = dec32(j_type(2, 0x100000), 0x400000);
        assert!(j.is_branch);
        assert!(!j.branch_conditional);
        assert!(j.has_delay_slot);
        assert_eq!(j.branch_target, Some(0x400000));

        let beq = dec32(i_type(4, 2, 0, 1), 0x400000);
        assert_eq!(beq.mnemonic, "beq");
        assert!(beq.is_branch && beq.branch_conditional && beq.has_delay_slot);
        assert_eq!(beq.branch_target, Some(0x400008));
        assert!(!beq.branch_likely);

        let beql = dec32(i_type(0x14, 2, 0, 1), 0x400000);
        assert_eq!(beql.mnemonic, "beql");
        assert!(beql.branch_likely && beql.has_delay_slot);

        let bal = dec32(i_type(1, 0, 0x11, 4), 0x400000);
        assert_eq!(bal.mnemonic, "bal");
        assert!(bal.is_call && bal.has_delay_slot);
        assert_eq!(bal.call_target, Some(0x400014));

        assert!(dec32(i_type(5, 2, 3, 1), 0).mnemonic == "bne");
        assert!(dec32(i_type(6, 2, 0, 1), 0).mnemonic == "blez");
        assert!(dec32(i_type(7, 2, 0, 1), 0).mnemonic == "bgtz");
        assert!(dec32(i_type(1, 2, 0, 1), 0).mnemonic == "bltz");
        assert!(dec32(i_type(1, 2, 1, 1), 0).mnemonic == "bgez");
        let al = dec32(i_type(1, 2, 0x10, 1), 0x1000);
        assert_eq!(al.mnemonic, "bltzal");
        assert!(al.is_call && al.is_branch && al.has_delay_slot);
        assert!(dec32(i_type(1, 2, 2, 1), 0).branch_likely);
        assert!(dec32(i_type(1, 2, 3, 1), 0).branch_likely);
        assert!(dec32(i_type(0x15, 2, 3, 1), 0).branch_likely);
        assert!(dec32(i_type(0x16, 2, 0, 1), 0).branch_likely);
        assert!(dec32(i_type(0x17, 2, 0, 1), 0).branch_likely);
        assert!(dec32(i_type(1, 2, 0x12, 1), 0).branch_likely);
        assert!(dec32(i_type(1, 2, 0x13, 1), 0).branch_likely);
    }

    #[test]
    fn syscall_break_sync() {
        assert_eq!(dec32(r_type(0, 0, 0, 0, 0x0c), 0).mnemonic, "syscall");
        assert_eq!(dec32(r_type(0, 0, 0, 0, 0x0d), 0).mnemonic, "break");
        assert_eq!(dec32(r_type(0, 0, 0, 0, 0x0f), 0).mnemonic, "sync");
        assert!(!dec32(r_type(0, 0, 0, 0, 0x0c), 0).has_delay_slot);
    }

    #[test]
    fn cop0_and_cop1() {
        let mfc0 = (0x10 << 26) | (4 << 16) | (12 << 11);
        let d = dec32(mfc0, 0);
        assert_eq!(d.text, "mfc0 $a0, $12");
        let mtc0 = (0x10 << 26) | (4 << 21) | (4 << 16) | (12 << 11);
        assert_eq!(dec32(mtc0, 0).mnemonic, "mtc0");

        let d = dec32(i_type(0x31, 29, 0, 8), 0);
        assert_eq!(d.text, "lwc1 $f0, 8($sp)");
        assert_eq!(dec32(i_type(0x35, 29, 2, 0), 0).mnemonic, "ldc1");
        assert_eq!(dec32(i_type(0x39, 29, 0, 8), 0).mnemonic, "swc1");
        assert_eq!(dec32(i_type(0x3d, 29, 0, 8), 0).mnemonic, "sdc1");

        let add_s = cop1_arith(16, 2, 4, 0, 0);
        assert_eq!(dec32(add_s, 0).text, "add.s $f0, $f4, $f2");
        assert_eq!(dec32(cop1_arith(17, 2, 4, 0, 1), 0).mnemonic, "sub.d");
        assert_eq!(dec32(cop1_arith(16, 2, 4, 0, 2), 0).mnemonic, "mul.s");
        assert_eq!(dec32(cop1_arith(16, 2, 4, 0, 3), 0).mnemonic, "div.s");
        assert_eq!(dec32(cop1_arith(16, 0, 4, 0, 4), 0).text, "sqrt.s $f0, $f4");
        assert_eq!(dec32(cop1_arith(16, 0, 4, 0, 5), 0).mnemonic, "abs.s");
        assert_eq!(dec32(cop1_arith(16, 0, 4, 0, 6), 0).mnemonic, "mov.s");
        assert_eq!(dec32(cop1_arith(16, 0, 4, 0, 7), 0).mnemonic, "neg.s");
        assert_eq!(dec32(cop1_arith(16, 0, 4, 0, 0x21), 0).mnemonic, "cvt.d.s");
        assert_eq!(dec32(cop1_arith(17, 0, 4, 0, 0x20), 0).mnemonic, "cvt.s.d");
        assert_eq!(dec32(cop1_arith(16, 0, 4, 0, 0x24), 0).mnemonic, "cvt.w.s");
        assert_eq!(
            dec32(cop1_arith(16, 2, 4, 0, 0x32), 0).text,
            "c.eq.s $f4, $f2"
        );

        let mfc1 = (0x11 << 26) | (4 << 16) | (0 << 11);
        assert_eq!(dec32(mfc1, 0).text, "mfc1 $a0, $f0");
        let mtc1 = (0x11 << 26) | (4 << 21) | (4 << 16) | (2 << 11);
        assert_eq!(dec32(mtc1, 0).mnemonic, "mtc1");
        let dmfc1 = (0x11 << 26) | (1 << 21) | (4 << 16) | (0 << 11);
        assert_eq!(dec32(dmfc1, 0).mnemonic, "dmfc1");
        let dmtc1 = (0x11 << 26) | (5 << 21) | (4 << 16) | (0 << 11);
        assert_eq!(dec32(dmtc1, 0).mnemonic, "dmtc1");

        let bc1t = (0x11 << 26) | (8 << 21) | (1 << 16) | 1;
        let d = dec32(bc1t, 0x400000);
        assert_eq!(d.mnemonic, "bc1t");
        assert!(d.is_branch && d.has_delay_slot && !d.branch_likely);
        let bc1fl = (0x11 << 26) | (8 << 21) | (2 << 16) | 1;
        let d = dec32(bc1fl, 0x400000);
        assert_eq!(d.mnemonic, "bc1fl");
        assert!(d.branch_likely);
        let cvt_s_w = cop1_arith(20, 0, 4, 0, 0x20);
        assert_eq!(dec32(cvt_s_w, 0).mnemonic, "cvt.s.w");
        let cvt_d_l = cop1_arith(21, 0, 4, 0, 0x21);
        assert_eq!(dec32(cvt_d_l, 0).mnemonic, "cvt.d.l");
    }

    #[test]
    fn jump_region_and_32bit_wrap() {
        let jal = dec32(j_type(3, 0x10), 0x8000_0000);
        assert_eq!(jal.call_target, Some(0x8000_0040));
        let beq = dec32(i_type(4, 0, 0, 1), 0xffff_fffc);
        assert_eq!(beq.branch_target, Some(0x4));
        let j64 = dec64(j_type(2, 0x10), 0x1_0000_0000);
        assert_eq!(j64.branch_target, Some(0x1_0000_0040));
    }
}
