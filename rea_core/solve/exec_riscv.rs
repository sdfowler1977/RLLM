//! RISC-V (RV64I/M, RV32I/M, RVC) symbolic execution for the solver.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::TermId;
use crate::application::stdio_service::emulation::{Arch, Endian, RETURN_SENTINEL};

pub(crate) fn step(explorer: &mut Explorer<'_>, state: &mut State) -> Result<Step, Refusal> {
    let pc = state.rip;
    let half = fetch_u16(explorer, state, pc)?;
    if half & 0b11 != 0b11 {
        return step_compressed(explorer, state, pc, half);
    }
    let word = fetch_u32(explorer, state, pc)?;
    step_full(explorer, state, pc, word)
}

pub(crate) fn transfer_term(
    explorer: &mut Explorer<'_>,
    state: &State,
) -> Result<(TermId, &'static str), Refusal> {
    let pc = state.rip;
    let half = fetch_u16(explorer, state, pc)?;
    if half & 0b11 != 0b11 {
        // c.jr / c.jalr: funct4 + rs1 + 0 + op
        let op = half & 0b11;
        let fun = (half >> 13) & 0b111;
        if op == 0b10 && fun == 0b100 {
            let rs1 = ((half >> 7) & 0x1F) as u8;
            let rs2 = ((half >> 2) & 0x1F) as u8;
            if rs2 == 0 && rs1 != 0 {
                return Ok((read_x(state, rs1), "register_indirect"));
            }
        }
        return Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: "not an indirect compressed jump".into(),
        });
    }
    let word = fetch_u32(explorer, state, pc)?;
    let opcode = word & 0x7F;
    if opcode == 0x67 {
        // JALR
        let rs1 = ((word >> 15) & 0x1F) as u8;
        return Ok((read_x(state, rs1), "register_indirect"));
    }
    Err(Refusal::UnsupportedInstruction {
        address: pc,
        class: "not an indirect JALR transfer".into(),
    })
}

fn is_rv64(explorer: &Explorer<'_>) -> bool {
    matches!(explorer.elf.arch, Arch::RiscV64)
}

fn return_sentinel(explorer: &Explorer<'_>) -> u64 {
    if is_rv64(explorer) {
        RETURN_SENTINEL
    } else {
        RETURN_SENTINEL as u32 as u64
    }
}

fn little(explorer: &Explorer<'_>) -> bool {
    matches!(explorer.elf.endian, Endian::Little)
}

fn fetch_u16(explorer: &mut Explorer<'_>, state: &State, addr: u64) -> Result<u16, Refusal> {
    let b0 = concrete_byte(explorer, state, addr)?;
    let b1 = concrete_byte(explorer, state, addr + 1)?;
    Ok(if little(explorer) {
        u16::from_le_bytes([b0, b1])
    } else {
        u16::from_be_bytes([b0, b1])
    })
}

fn fetch_u32(explorer: &mut Explorer<'_>, state: &State, addr: u64) -> Result<u32, Refusal> {
    let mut b = [0u8; 4];
    for i in 0..4 {
        b[i] = concrete_byte(explorer, state, addr + i as u64)?;
    }
    Ok(if little(explorer) {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn concrete_byte(explorer: &mut Explorer<'_>, state: &State, addr: u64) -> Result<u8, Refusal> {
    let term = explorer.read_byte(state, addr)?;
    Ok(explorer.known_value(term).ok_or(Refusal::SymbolicAddress { address: addr })? as u8)
}

fn read_x(state: &State, n: u8) -> TermId {
    // x0 is hardwired zero; initial_state places a 0 constant in gp[0].
    if n == 0 {
        return state.gp[0];
    }
    state.gp.get(n as usize).copied().unwrap_or(state.gp[0])
}

fn write_x(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    n: u8,
    value: TermId,
    bits: u8,
) -> Result<(), Refusal> {
    if n == 0 {
        return Ok(());
    }
    while state.gp.len() <= n as usize {
        let z = explorer.constant(0, 64);
        state.gp.push(z);
    }
    if bits == 64 {
        state.gp[n as usize] = value;
    } else {
        let low = explorer.terms.extract(value, bits - 1, 0).ok_or(Refusal::UnsupportedInstruction {
            address: state.rip,
            class: "narrow gp write".into(),
        })?;
        // For RV64 *W ops: sign-extend 32→64; for RV32: zero high is N/A in 32-bit file — store zext.
        if is_rv64(explorer) && bits == 32 {
            state.gp[n as usize] = explorer.terms.sext(low, 64).ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "sext W result".into(),
            })?;
        } else {
            state.gp[n as usize] = explorer.terms.zext(low, 64).unwrap_or(low);
        }
    }
    Ok(())
}

fn xlen(explorer: &Explorer<'_>) -> u8 {
    if is_rv64(explorer) { 64 } else { 32 }
}

fn step_full(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    word: u32,
) -> Result<Step, Refusal> {
    let opcode = word & 0x7F;
    let rd = ((word >> 7) & 0x1F) as u8;
    let funct3 = (word >> 12) & 0x7;
    let rs1 = ((word >> 15) & 0x1F) as u8;
    let rs2 = ((word >> 20) & 0x1F) as u8;
    let funct7 = (word >> 25) & 0x7F;
    let xl = xlen(explorer);

    match opcode {
        0x37 => {
            // LUI
            let imm = (word & 0xFFFFF000) as i32 as i64 as u64;
            { let __r = explorer.constant(imm, 64); write_x(explorer, state, rd, __r, xl)?; }
        }
        0x17 => {
            // AUIPC
            let imm = (word & 0xFFFFF000) as i32 as i64 as u64;
            { let __r = explorer.constant(pc.wrapping_add(imm), 64); write_x(explorer, state, rd, __r, xl)?; }
        }
        0x6F => {
            // JAL
            let imm = jal_imm(word);
            let dest = pc.wrapping_add(imm as u64);
            { let __r = explorer.constant(pc.wrapping_add(4), 64); write_x(explorer, state, rd, __r, xl)?; }
            if dest == return_sentinel(explorer) {
                return Ok(Step::Returned);
            }
            state.rip = dest;
            return Ok(Step::Continue);
        }
        0x67 => {
            // JALR
            let imm = (word as i32) >> 20;
            let base = read_x(state, rs1);
            let base_v = explorer.known_value(base).ok_or(Refusal::SymbolicAddress { address: pc })?;
            let dest = base_v.wrapping_add(imm as u64) & !1u64;
            { let __r = explorer.constant(pc.wrapping_add(4), 64); write_x(explorer, state, rd, __r, xl)?; }
            if dest == return_sentinel(explorer) {
                return Ok(Step::Returned);
            }
            state.rip = dest;
            return Ok(Step::Continue);
        }
        0x63 => {
            // Branches
            let imm = branch_imm(word);
            let taken = pc.wrapping_add(imm as u64);
            let fallthrough = pc.wrapping_add(4);
            let a = narrow(explorer, read_x(state, rs1), xl)?;
            let b = narrow(explorer, read_x(state, rs2), xl)?;
            let condition = match funct3 {
                0b000 => explorer.terms.eq(a, b),
                0b001 => {
                    let eq = explorer.terms.eq(a, b);
                    explorer.terms.not(eq)
                }
                0b100 => explorer.terms.slt(a, b),
                0b101 => explorer.terms.sle(b, a), // a >= b signed → b <= a
                0b110 => explorer.terms.ult(a, b),
                0b111 => explorer.terms.ule(b, a),
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: format!("branch funct3 {funct3}"),
                    })
                }
            };
            return Ok(Step::Branch { condition, taken, fallthrough });
        }
        0x03 => {
            // Loads
            let imm = (word as i32) >> 20;
            let base = explorer
                .known_value(read_x(state, rs1))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = base.wrapping_add(imm as u64);
            let (bytes, signed) = match funct3 {
                0b000 => (1u8, true),
                0b001 => (2, true),
                0b010 => (4, true),
                0b011 => (8, false),
                0b100 => (1, false),
                0b101 => (2, false),
                0b110 => (4, false),
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "load funct3".into(),
                    })
                }
            };
            if bytes == 8 && !is_rv64(explorer) {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "LD on RV32".into(),
                });
            }
            let mut val = explorer.read_memory(state, addr, bytes)?;
            if signed && (bytes as u8) * 8 < xl {
                val = explorer.terms.sext(val, xl).unwrap_or(val);
            } else if (bytes as u8) * 8 < 64 {
                val = explorer.terms.zext(val, 64).unwrap_or(val);
            }
            write_x(explorer, state, rd, val, xl)?;
        }
        0x23 => {
            // Stores
            let imm = store_imm(word);
            let base = explorer
                .known_value(read_x(state, rs1))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = base.wrapping_add(imm as u64);
            let bytes = match funct3 {
                0b000 => 1u8,
                0b001 => 2,
                0b010 => 4,
                0b011 => 8,
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "store funct3".into(),
                    })
                }
            };
            let val = read_x(state, rs2);
            explorer.write_memory(state, addr, bytes, val)?;
        }
        0x13 => {
            // OP-IMM
            let imm = (word as i32) >> 20;
            let a = narrow(explorer, read_x(state, rs1), xl)?;
            let result = match funct3 {
                0b000 => { let __c = explorer.constant(imm as u64, xl); explorer.terms.add(a, __c) },
                0b010 => {
                    let b = explorer.constant(imm as u64, xl);
                    let t = explorer.terms.slt(a, b);
                    explorer.terms.zext(t, xl).unwrap_or(t)
                }
                0b011 => {
                    let b = explorer.constant((imm as u64) & mask(xl), xl);
                    let t = explorer.terms.ult(a, b);
                    explorer.terms.zext(t, xl).unwrap_or(t)
                }
                0b100 => { let __c = explorer.constant(imm as u64, xl); explorer.terms.xor(a, __c) },
                0b110 => { let __c = explorer.constant(imm as u64, xl); explorer.terms.or(a, __c) },
                0b111 => { let __c = explorer.constant(imm as u64, xl); explorer.terms.and(a, __c) },
                0b001 => {
                    let sh = (word >> 20) & if is_rv64(explorer) { 0x3F } else { 0x1F };
                    explorer.terms.shl(a, sh as u8)
                }
                0b101 => {
                    let sh = (word >> 20) & if is_rv64(explorer) { 0x3F } else { 0x1F };
                    if funct7 & 0x20 != 0 {
                        explorer.terms.sar(a, sh as u8)
                    } else {
                        explorer.terms.shr(a, sh as u8)
                    }
                }
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "OP-IMM".into(),
                    })
                }
            };
            write_x(explorer, state, rd, result, xl)?;
        }
        0x1B if is_rv64(explorer) => {
            // OP-IMM-32
            let imm = (word as i32) >> 20;
            let a = narrow(explorer, read_x(state, rs1), 32)?;
            let result = match funct3 {
                0b000 => { let __c = explorer.constant(imm as u64, 32); explorer.terms.add(a, __c) },
                0b001 => explorer.terms.shl(a, ((word >> 20) & 0x1F) as u8),
                0b101 => {
                    let sh = ((word >> 20) & 0x1F) as u8;
                    if funct7 & 0x20 != 0 {
                        explorer.terms.sar(a, sh)
                    } else {
                        explorer.terms.shr(a, sh)
                    }
                }
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "OP-IMM-32".into(),
                    })
                }
            };
            write_x(explorer, state, rd, result, 32)?;
        }
        0x33 => {
            // OP
            let a = narrow(explorer, read_x(state, rs1), xl)?;
            let b = narrow(explorer, read_x(state, rs2), xl)?;
            if funct7 == 0x01 {
                // M extension — refuse fully symbolic mul/div
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "M-extension mul/div (symbolic)".into(),
                });
            }
            let result = match (funct3, funct7) {
                (0b000, 0x00) => explorer.terms.add(a, b),
                (0b000, 0x20) => explorer.terms.sub(a, b),
                (0b001, 0x00) => {
                    let sh = explorer.known_value(b).unwrap_or(0) as u8 & (xl - 1);
                    explorer.terms.shl(a, sh)
                }
                (0b010, 0x00) => {
                    let t = explorer.terms.slt(a, b);
                    explorer.terms.zext(t, xl).unwrap_or(t)
                }
                (0b011, 0x00) => {
                    let t = explorer.terms.ult(a, b);
                    explorer.terms.zext(t, xl).unwrap_or(t)
                }
                (0b100, 0x00) => explorer.terms.xor(a, b),
                (0b101, 0x00) => {
                    let sh = explorer.known_value(b).unwrap_or(0) as u8 & (xl - 1);
                    explorer.terms.shr(a, sh)
                }
                (0b101, 0x20) => {
                    let sh = explorer.known_value(b).unwrap_or(0) as u8 & (xl - 1);
                    explorer.terms.sar(a, sh)
                }
                (0b110, 0x00) => explorer.terms.or(a, b),
                (0b111, 0x00) => explorer.terms.and(a, b),
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: format!("OP funct3={funct3} funct7={funct7:#x}"),
                    })
                }
            };
            write_x(explorer, state, rd, result, xl)?;
        }
        0x3B if is_rv64(explorer) => {
            let a = narrow(explorer, read_x(state, rs1), 32)?;
            let b = narrow(explorer, read_x(state, rs2), 32)?;
            if funct7 == 0x01 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "M-extension W mul/div".into(),
                });
            }
            let result = match (funct3, funct7) {
                (0b000, 0x00) => explorer.terms.add(a, b),
                (0b000, 0x20) => explorer.terms.sub(a, b),
                (0b001, 0x00) => {
                    let sh = (explorer.known_value(b).unwrap_or(0) as u8) & 31;
                    explorer.terms.shl(a, sh)
                }
                (0b101, 0x00) => {
                    let sh = (explorer.known_value(b).unwrap_or(0) as u8) & 31;
                    explorer.terms.shr(a, sh)
                }
                (0b101, 0x20) => {
                    let sh = (explorer.known_value(b).unwrap_or(0) as u8) & 31;
                    explorer.terms.sar(a, sh)
                }
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "OP-32".into(),
                    })
                }
            };
            write_x(explorer, state, rd, result, 32)?;
        }
        _ => {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: format!("unsupported RISC-V opcode {opcode:#x}"),
            })
        }
    }
    state.rip = pc.wrapping_add(4);
    Ok(Step::Continue)
}

fn step_compressed(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    half: u16,
) -> Result<Step, Refusal> {
    let op = half & 0b11;
    let fun = (half >> 13) & 0b111;
    let xl = xlen(explorer);
    match (op, fun) {
        (0b01, 0b000) => {
            // C.ADDI / C.NOP
            let rd = ((half >> 7) & 0x1F) as u8;
            let imm = sext((((half >> 2) & 0x1F) | (((half >> 12) & 1) << 5)) as i32, 6);
            if rd != 0 {
                let a = read_x(state, rd);
                let a = narrow(explorer, a, xl)?;
                let c = explorer.constant(imm as u64, xl);
                let r = explorer.terms.add(a, c);
                write_x(explorer, state, rd, r, xl)?;
            }
        }
        (0b01, 0b010) => {
            // C.LI
            let rd = ((half >> 7) & 0x1F) as u8;
            let imm = sext((((half >> 2) & 0x1F) | (((half >> 12) & 1) << 5)) as i32, 6);
            { let __r = explorer.constant(imm as u64, 64); write_x(explorer, state, rd, __r, xl)?; }
        }
        (0b01, 0b011) if ((half >> 7) & 0x1F) == 2 => {
            // C.ADDI16SP
            let imm = sext(
                ((((half >> 2) & 1) << 5)
                    | (((half >> 3) & 3) << 7)
                    | (((half >> 5) & 1) << 6)
                    | (((half >> 6) & 1) << 4)
                    | (((half >> 12) & 1) << 9)) as i32,
                10,
            );
            let sp = read_x(state, 2);
            let __c = explorer.constant(imm as u64, 64); let r = explorer.terms.add(sp, __c);
            write_x(explorer, state, 2, r, xl)?;
        }
        (0b01, 0b011) => {
            // C.LUI
            let rd = ((half >> 7) & 0x1F) as u8;
            let imm = sext((((half >> 2) & 0x1F) | (((half >> 12) & 1) << 5)) as i32, 6) << 12;
            { let __r = explorer.constant(imm as u64, 64); write_x(explorer, state, rd, __r, xl)?; }
        }
        (0b01, 0b100) => {
            let rs1d = 8 + (((half >> 7) & 0x7) as u8);
            let rs2d = 8 + (((half >> 2) & 0x7) as u8);
            let funct2 = (half >> 10) & 0x3;
            let b12 = (half >> 12) & 1;
            if funct2 == 0b11 {
                let a = narrow(explorer, read_x(state, rs1d), xl)?;
                let b = narrow(explorer, read_x(state, rs2d), xl)?;
                let subfun = (half >> 5) & 0x3;
                let r = match (b12, subfun) {
                    (0, 0b00) => explorer.terms.sub(a, b), // C.SUB
                    (0, 0b01) => explorer.terms.xor(a, b),
                    (0, 0b10) => explorer.terms.or(a, b),
                    (0, 0b11) => explorer.terms.and(a, b),
                    _ => {
                        return Err(Refusal::UnsupportedInstruction {
                            address: pc,
                            class: "C.ALU".into(),
                        })
                    }
                };
                write_x(explorer, state, rs1d, r, xl)?;
            } else {
                let shamt = (((half >> 2) & 0x1F) | (((half >> 12) & 1) << 5)) as u8;
                let a = narrow(explorer, read_x(state, rs1d), xl)?;
                let r = match funct2 {
                    0b00 => explorer.terms.shr(a, shamt), // C.SRLI
                    0b01 => explorer.terms.sar(a, shamt), // C.SRAI
                    0b10 => {
                        let c = explorer.constant(sext(shamt as i32, 6) as u64, xl);
                        explorer.terms.and(a, c)
                    } // C.ANDI
                    _ => a,
                };
                write_x(explorer, state, rs1d, r, xl)?;
            }
        }
        (0b01, 0b101) => {
            // C.J
            let imm = cj_imm(half);
            state.rip = pc.wrapping_add(imm as u64);
            return Ok(Step::Continue);
        }
        (0b01, 0b001) if !is_rv64(explorer) => {
            // C.JAL (RV32)
            let imm = cj_imm(half);
            { let __r = explorer.constant(pc.wrapping_add(2), 64); write_x(explorer, state, 1, __r, xl)?; }
            state.rip = pc.wrapping_add(imm as u64);
            return Ok(Step::Continue);
        }
        (0b01, 0b110) | (0b01, 0b111) => {
            // C.BEQZ / C.BNEZ
            let rs1 = 8 + (((half >> 7) & 0x7) as u8);
            let imm = cb_imm(half);
            let taken = pc.wrapping_add(imm as u64);
            let fallthrough = pc.wrapping_add(2);
            let a = narrow(explorer, read_x(state, rs1), xl)?;
            let zero = explorer.constant(0, xl);
            let is_zero = explorer.terms.eq(a, zero);
            let condition = if fun == 0b110 {
                is_zero
            } else {
                explorer.terms.not(is_zero)
            };
            return Ok(Step::Branch { condition, taken, fallthrough });
        }
        (0b10, 0b000) => {
            // C.SLLI
            let rd = ((half >> 7) & 0x1F) as u8;
            let shamt = (((half >> 2) & 0x1F) | (((half >> 12) & 1) << 5)) as u8;
            let a = narrow(explorer, read_x(state, rd), xl)?;
            { let __r = explorer.terms.shl(a, shamt); write_x(explorer, state, rd, __r, xl)?; }
        }
        (0b10, 0b100) => {
            let rs1 = ((half >> 7) & 0x1F) as u8;
            let rs2 = ((half >> 2) & 0x1F) as u8;
            let b12 = (half >> 12) & 1;
            if rs2 == 0 {
                // C.JR / C.JALR / C.EBREAK
                if rs1 == 0 {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "C.EBREAK".into(),
                    });
                }
                let dest = explorer
                    .known_value(read_x(state, rs1))
                    .ok_or(Refusal::SymbolicAddress { address: pc })?;
                if b12 != 0 {
                    { let __r = explorer.constant(pc.wrapping_add(2), 64); write_x(explorer, state, 1, __r, xl)?; }
                }
                if dest == return_sentinel(explorer) {
                    return Ok(Step::Returned);
                }
                state.rip = dest;
                return Ok(Step::Continue);
            } else if b12 == 0 {
                // C.MV
                write_x(explorer, state, rs1, read_x(state, rs2), xl)?;
            } else {
                // C.ADD
                let a = narrow(explorer, read_x(state, rs1), xl)?;
                let b = narrow(explorer, read_x(state, rs2), xl)?;
                { let __r = explorer.terms.add(a, b); write_x(explorer, state, rs1, __r, xl)?; }
            }
        }
        (0b10, 0b010) => {
            // C.LWSP
            let rd = ((half >> 7) & 0x1F) as u8;
            let imm = ((((half >> 2) & 0x3) << 6)
                | (((half >> 4) & 0x7) << 2)
                | (((half >> 12) & 1) << 5)) as u64;
            let sp = explorer
                .known_value(read_x(state, 2))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let val = explorer.read_memory(state, sp.wrapping_add(imm), 4)?;
            write_x(explorer, state, rd, val, xl)?;
        }
        (0b10, 0b011) if is_rv64(explorer) => {
            // C.LDSP
            let rd = ((half >> 7) & 0x1F) as u8;
            let imm = ((((half >> 2) & 0x7) << 6)
                | (((half >> 5) & 0x3) << 3)
                | (((half >> 12) & 1) << 5)) as u64;
            let sp = explorer
                .known_value(read_x(state, 2))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let val = explorer.read_memory(state, sp.wrapping_add(imm), 8)?;
            write_x(explorer, state, rd, val, xl)?;
        }
        (0b10, 0b110) => {
            // C.SWSP
            let rs2 = ((half >> 2) & 0x1F) as u8;
            let imm = ((((half >> 7) & 0x3) << 6) | (((half >> 9) & 0xF) << 2)) as u64;
            let sp = explorer
                .known_value(read_x(state, 2))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            explorer.write_memory(state, sp.wrapping_add(imm), 4, read_x(state, rs2))?;
        }
        (0b10, 0b111) if is_rv64(explorer) => {
            let rs2 = ((half >> 2) & 0x1F) as u8;
            let imm = ((((half >> 7) & 0x7) << 6) | (((half >> 10) & 0x7) << 3)) as u64;
            let sp = explorer
                .known_value(read_x(state, 2))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            explorer.write_memory(state, sp.wrapping_add(imm), 8, read_x(state, rs2))?;
        }
        (0b00, 0b000) => {
            // C.ADDI4SPN
            let rd = 8 + (((half >> 2) & 0x7) as u8);
            let imm = ((((half >> 5) & 0x1) << 3)
                | (((half >> 6) & 0x1) << 2)
                | (((half >> 7) & 0xF) << 6)
                | (((half >> 11) & 0x3) << 4)) as u64;
            let sp = read_x(state, 2);
            { let __c = explorer.constant(imm, 64); let __r = explorer.terms.add(sp, __c); write_x(explorer, state, rd, __r, xl)?; }
        }
        (0b00, 0b010) => {
            // C.LW
            let rd = 8 + (((half >> 2) & 0x7) as u8);
            let rs1 = 8 + (((half >> 7) & 0x7) as u8);
            let imm = ((((half >> 5) & 0x1) << 6)
                | (((half >> 6) & 0x1) << 2)
                | (((half >> 10) & 0x7) << 3)) as u64;
            let base = explorer
                .known_value(read_x(state, rs1))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let val = explorer.read_memory(state, base.wrapping_add(imm), 4)?;
            write_x(explorer, state, rd, val, xl)?;
        }
        (0b00, 0b110) => {
            let rs2 = 8 + (((half >> 2) & 0x7) as u8);
            let rs1 = 8 + (((half >> 7) & 0x7) as u8);
            let imm = ((((half >> 5) & 0x1) << 6)
                | (((half >> 6) & 0x1) << 2)
                | (((half >> 10) & 0x7) << 3)) as u64;
            let base = explorer
                .known_value(read_x(state, rs1))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            explorer.write_memory(state, base.wrapping_add(imm), 4, read_x(state, rs2))?;
        }
        (0b00, 0b011) if is_rv64(explorer) => {
            let rd = 8 + (((half >> 2) & 0x7) as u8);
            let rs1 = 8 + (((half >> 7) & 0x7) as u8);
            let imm = ((((half >> 5) & 0x3) << 6) | (((half >> 10) & 0x7) << 3)) as u64;
            let base = explorer
                .known_value(read_x(state, rs1))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let val = explorer.read_memory(state, base.wrapping_add(imm), 8)?;
            write_x(explorer, state, rd, val, xl)?;
        }
        (0b00, 0b111) if is_rv64(explorer) => {
            let rs2 = 8 + (((half >> 2) & 0x7) as u8);
            let rs1 = 8 + (((half >> 7) & 0x7) as u8);
            let imm = ((((half >> 5) & 0x3) << 6) | (((half >> 10) & 0x7) << 3)) as u64;
            let base = explorer
                .known_value(read_x(state, rs1))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            explorer.write_memory(state, base.wrapping_add(imm), 8, read_x(state, rs2))?;
        }
        _ => {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: format!("unsupported RVC {half:#06x}"),
            })
        }
    }
    state.rip = pc.wrapping_add(2);
    Ok(Step::Continue)
}

fn narrow(explorer: &mut Explorer<'_>, v: TermId, width: u8) -> Result<TermId, Refusal> {
    if explorer.terms.width(v) == width {
        return Ok(v);
    }
    if width < explorer.terms.width(v) {
        return explorer.terms.extract(v, width - 1, 0).ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "narrow".into(),
        });
    }
    Ok(v)
}

fn mask(width: u8) -> u64 {
    if width >= 64 { u64::MAX } else { (1u64 << width) - 1 }
}

fn sext(v: i32, bits: u32) -> i32 {
    let shift = 32 - bits;
    (v << shift) >> shift
}

fn jal_imm(word: u32) -> i32 {
    let imm = (((word >> 31) & 1) << 20)
        | (((word >> 12) & 0xFF) << 12)
        | (((word >> 20) & 1) << 11)
        | (((word >> 21) & 0x3FF) << 1);
    sext(imm as i32, 21)
}

fn branch_imm(word: u32) -> i32 {
    let imm = (((word >> 31) & 1) << 12)
        | (((word >> 7) & 1) << 11)
        | (((word >> 25) & 0x3F) << 5)
        | (((word >> 8) & 0xF) << 1);
    sext(imm as i32, 13)
}

fn store_imm(word: u32) -> i32 {
    let imm = (((word >> 25) & 0x7F) << 5) | ((word >> 7) & 0x1F);
    sext(imm as i32, 12)
}

fn cj_imm(half: u16) -> i32 {
    let imm = (((half >> 2) & 1) << 5)
        | (((half >> 3) & 7) << 1)
        | (((half >> 6) & 1) << 7)
        | (((half >> 7) & 1) << 6)
        | (((half >> 8) & 1) << 10)
        | (((half >> 9) & 3) << 8)
        | (((half >> 11) & 1) << 4)
        | (((half >> 12) & 1) << 11);
    sext(imm as i32, 12)
}

fn cb_imm(half: u16) -> i32 {
    let imm = (((half >> 2) & 1) << 5)
        | (((half >> 3) & 3) << 1)
        | (((half >> 5) & 3) << 6)
        | (((half >> 10) & 3) << 3)
        | (((half >> 12) & 1) << 8);
    sext(imm as i32, 9)
}
