//! MIPS32/MIPS64 symbolic execution with branch delay slots.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::TermId;
use crate::application::stdio_service::emulation::{Arch, Endian, RETURN_SENTINEL};

pub(crate) fn step(explorer: &mut Explorer<'_>, state: &mut State) -> Result<Step, Refusal> {
    let pc = state.rip;
    let word = fetch_u32(explorer, state, pc)?;
    execute(explorer, state, pc, word)
}

pub(crate) fn transfer_term(
    explorer: &mut Explorer<'_>,
    state: &State,
) -> Result<(TermId, &'static str), Refusal> {
    let word = fetch_u32(explorer, state, state.rip)?;
    let op = (word >> 26) & 0x3F;
    if op == 0 {
        let funct = word & 0x3F;
        if funct == 0x08 || funct == 0x09 {
            // JR / JALR
            let rs = ((word >> 21) & 0x1F) as u8;
            return Ok((read_g(state, rs), "register_indirect"));
        }
    }
    Err(Refusal::UnsupportedInstruction {
        address: state.rip,
        class: "not an indirect JR/JALR transfer".into(),
    })
}

fn is64(explorer: &Explorer<'_>) -> bool {
    matches!(explorer.elf.arch, Arch::Mips64)
}

fn return_sentinel(explorer: &Explorer<'_>) -> u64 {
    if is64(explorer) {
        RETURN_SENTINEL
    } else {
        RETURN_SENTINEL as u32 as u64
    }
}

fn little(explorer: &Explorer<'_>) -> bool {
    matches!(explorer.elf.endian, Endian::Little)
}

fn xlen(explorer: &Explorer<'_>) -> u8 {
    if is64(explorer) { 64 } else { 32 }
}

fn fetch_u32(explorer: &mut Explorer<'_>, state: &State, addr: u64) -> Result<u32, Refusal> {
    let mut b = [0u8; 4];
    for i in 0..4 {
        let t = explorer.read_byte(state, addr + i as u64)?;
        b[i] = explorer.known_value(t).ok_or(Refusal::SymbolicAddress { address: addr })? as u8;
    }
    Ok(if little(explorer) {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn read_g(state: &State, n: u8) -> TermId {
    if n == 0 {
        return state.gp[0];
    }
    state.gp.get(n as usize).copied().unwrap_or(state.gp[0])
}

fn write_g(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    n: u8,
    value: TermId,
) -> Result<(), Refusal> {
    if n == 0 {
        return Ok(());
    }
    while state.gp.len() <= n as usize {
        state.gp.push(explorer.constant(0, 64));
    }
    let bits = xlen(explorer);
    if bits == 64 {
        state.gp[n as usize] = value;
    } else {
        let low = explorer.terms.extract(value, 31, 0).unwrap_or(value);
        state.gp[n as usize] = explorer.terms.zext(low, 64).unwrap_or(low);
    }
    Ok(())
}

fn lo(state: &State) -> TermId {
    state.simd_lo.first().copied().unwrap_or(state.gp[0])
}
fn hi(state: &State) -> TermId {
    state.simd_lo.get(1).copied().unwrap_or(state.gp[0])
}
fn set_lo_hi(explorer: &mut Explorer<'_>, state: &mut State, l: TermId, h: TermId) {
    while state.simd_lo.len() < 2 {
        state.simd_lo.push(explorer.constant(0, 64));
        state.simd_hi.push(explorer.constant(0, 64));
    }
    state.simd_lo[0] = l;
    state.simd_lo[1] = h;
}

fn execute(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    word: u32,
) -> Result<Step, Refusal> {
    let op = (word >> 26) & 0x3F;
    let rs = ((word >> 21) & 0x1F) as u8;
    let rt = ((word >> 16) & 0x1F) as u8;
    let rd = ((word >> 11) & 0x1F) as u8;
    let sa = ((word >> 6) & 0x1F) as u8;
    let funct = word & 0x3F;
    let imm = word as i16 as i64;
    let xl = xlen(explorer);

    // If previous instruction scheduled a delay destination, we are the
    // delay slot: execute this insn then branch.
    let after_delay = state.delay_next.take();

    let step = match op {
        0x00 => special(explorer, state, pc, rs, rt, rd, sa, funct as u8)?,
        0x01 => regimm(explorer, state, pc, rs, rt, imm)?,
        0x02 | 0x03 => {
            // J / JAL
            let target = (pc.wrapping_add(4) & 0xFFFF_FFFF_F000_0000)
                | (((word & 0x03FF_FFFF) as u64) << 2);
            if op == 0x03 {
                { let __r = explorer.constant(pc.wrapping_add(8), 64); write_g(explorer, state, 31, __r)?; }
            }
            delay_jump(state, pc, target)
        }
        0x04 | 0x05 => {
            // BEQ / BNE
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let b = narrow(explorer, read_g(state, rt), xl)?;
            let eq = explorer.terms.eq(a, b);
            let condition = if op == 0x04 { eq } else { explorer.terms.not(eq) };
            let taken = pc.wrapping_add(4).wrapping_add((imm as u64) << 2);
            let fallthrough = pc.wrapping_add(8);
            // Execute delay slot first by advancing into it with branch pending —
            // shared delay: mutate by running delay then return Branch.
            run_delay_then_branch(explorer, state, pc, condition, taken, fallthrough)?
        }
        0x06 | 0x07 => {
            // BLEZ / BGTZ
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let zero = explorer.constant(0, xl);
            let le = explorer.terms.sle(a, zero);
            let condition = if op == 0x06 {
                le
            } else {
                explorer.terms.not(le)
            };
            let taken = pc.wrapping_add(4).wrapping_add((imm as u64) << 2);
            let fallthrough = pc.wrapping_add(8);
            run_delay_then_branch(explorer, state, pc, condition, taken, fallthrough)?
        }
        0x08 | 0x09 => {
            // ADDI / ADDIU
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let r = { let __c = explorer.constant(imm as u64, xl); explorer.terms.add(a, __c) };
            write_g(explorer, state, rt, r)?;
            Step::Continue
        }
        0x0A | 0x0B => {
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let b = explorer.constant(imm as u64, xl);
            let t = if op == 0x0A {
                explorer.terms.slt(a, b)
            } else {
                explorer.terms.ult(a, b)
            };
            { let __r = explorer.terms.zext(t, 64).unwrap_or(t); write_g(explorer, state, rt, __r)?; }
            Step::Continue
        }
        0x0C | 0x0D | 0x0E => {
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let imm_u = (word & 0xFFFF) as u64;
            let b = explorer.constant(imm_u, xl);
            let r = match op {
                0x0C => explorer.terms.and(a, b),
                0x0D => explorer.terms.or(a, b),
                _ => explorer.terms.xor(a, b),
            };
            write_g(explorer, state, rt, r)?;
            Step::Continue
        }
        0x0F => {
            // LUI
            let v = ((word & 0xFFFF) as u64) << 16;
            { let __r = explorer.constant(v, 64); write_g(explorer, state, rt, __r)?; }
            Step::Continue
        }
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 | 0x27 | 0x37 => {
            // Loads
            let base = explorer
                .known_value(read_g(state, rs))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = base.wrapping_add(imm as u64);
            let (bytes, signed) = match op {
                0x20 => (1u8, true),  // LB
                0x24 => (1, false),   // LBU
                0x21 => (2, true),    // LH
                0x25 => (2, false),   // LHU
                0x23 => (4, true),    // LW
                0x27 => (4, false),   // LWU
                0x37 => (8, false),   // LD
                _ => unreachable!(),
            };
            if bytes == 8 && !is64(explorer) {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "LD on MIPS32".into(),
                });
            }
            let mut val = explorer.read_memory(state, addr, bytes)?;
            if signed && bytes * 8 < xl {
                val = explorer.terms.sext(val, xl).unwrap_or(val);
            }
            write_g(explorer, state, rt, val)?;
            Step::Continue
        }
        0x28 | 0x29 | 0x2B | 0x3F => {
            let base = explorer
                .known_value(read_g(state, rs))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = base.wrapping_add(imm as u64);
            let bytes = match op {
                0x28 => 1u8,
                0x29 => 2,
                0x2B => 4,
                0x3F => 8,
                _ => 4,
            };
            explorer.write_memory(state, addr, bytes, read_g(state, rt))?;
            Step::Continue
        }
        0x1F => special3(explorer, state, pc, rs, rt, rd, sa, funct as u8)?,
        _ => {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: format!("unsupported MIPS opcode {op:#x}"),
            })
        }
    };

    if let Some(dest) = after_delay {
        // We just finished the delay slot.
        match step {
            Step::Continue => {
                if dest == return_sentinel(explorer) {
                    return Ok(Step::Returned);
                }
                state.rip = dest;
                return Ok(Step::Continue);
            }
            other => return Ok(other),
        }
    }

    if matches!(step, Step::Continue) {
        state.rip = pc.wrapping_add(4);
    }
    Ok(step)
}

fn delay_jump(state: &mut State, pc: u64, target: u64) -> Step {
    state.delay_next = Some(target);
    state.rip = pc.wrapping_add(4);
    Step::Continue
}

fn run_delay_then_branch(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    condition: TermId,
    taken: u64,
    fallthrough: u64,
) -> Result<Step, Refusal> {
    // Execute delay-slot instruction at pc+4 on this state (always runs).
    let delay_pc = pc.wrapping_add(4);
    let word = fetch_u32(explorer, state, delay_pc)?;
    // Prevent nested delay handling: clear delay_next and run body without
    // the after_delay path by temporarily setting rip and calling special paths.
    let saved = state.delay_next.take();
    state.rip = delay_pc;
    // Recurse carefully: execute without consuming after_delay
    let delay_step = execute_no_delay_follow(explorer, state, delay_pc, word)?;
    state.delay_next = saved;
    match delay_step {
        Step::Continue => {}
        Step::Returned => return Ok(Step::Returned),
        Step::Branch { .. } => {
            return Err(Refusal::UnsupportedInstruction {
                address: delay_pc,
                class: "branch in MIPS delay slot".into(),
            })
        }
    }
    // Path walker will fork on Branch; both edges share the already-executed delay.
    Ok(Step::Branch {
        condition,
        taken,
        fallthrough,
    })
}

fn execute_no_delay_follow(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    word: u32,
) -> Result<Step, Refusal> {
    // Same as execute but never applies after_delay and always advances +4 on Continue.
    let op = (word >> 26) & 0x3F;
    let rs = ((word >> 21) & 0x1F) as u8;
    let rt = ((word >> 16) & 0x1F) as u8;
    let rd = ((word >> 11) & 0x1F) as u8;
    let sa = ((word >> 6) & 0x1F) as u8;
    let funct = word & 0x3F;
    let imm = word as i16 as i64;
    let xl = xlen(explorer);
    let step = match op {
        0x00 => special(explorer, state, pc, rs, rt, rd, sa, funct as u8)?,
        0x08 | 0x09 => {
            let a = narrow(explorer, read_g(state, rs), xl)?;
            {
                let __c = explorer.constant(imm as u64, xl);
                let __r = explorer.terms.add(a, __c);
                write_g(explorer, state, rt, __r)?;
            }
            Step::Continue
        }
        0x0C | 0x0D | 0x0E => {
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let imm_u = (word & 0xFFFF) as u64;
            let b = explorer.constant(imm_u, xl);
            let r = match op {
                0x0C => explorer.terms.and(a, b),
                0x0D => explorer.terms.or(a, b),
                _ => explorer.terms.xor(a, b),
            };
            write_g(explorer, state, rt, r)?;
            Step::Continue
        }
        0x0F => {
            {
                let __r = explorer.constant(((word & 0xFFFF) as u64) << 16, 64);
                write_g(explorer, state, rt, __r)?;
            }
            Step::Continue
        }
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 | 0x27 | 0x37 => {
            let base = explorer
                .known_value(read_g(state, rs))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = base.wrapping_add(imm as u64);
            let (bytes, signed) = match op {
                0x20 => (1u8, true),
                0x24 => (1, false),
                0x21 => (2, true),
                0x25 => (2, false),
                0x23 => (4, true),
                0x27 => (4, false),
                0x37 => (8, false),
                _ => unreachable!(),
            };
            let mut val = explorer.read_memory(state, addr, bytes)?;
            if signed && bytes * 8 < xl {
                val = explorer.terms.sext(val, xl).unwrap_or(val);
            }
            write_g(explorer, state, rt, val)?;
            Step::Continue
        }
        0x28 | 0x29 | 0x2B | 0x3F => {
            let base = explorer
                .known_value(read_g(state, rs))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = base.wrapping_add(imm as u64);
            let bytes = match op {
                0x28 => 1u8,
                0x29 => 2,
                0x2B => 4,
                _ => 8,
            };
            explorer.write_memory(state, addr, bytes, read_g(state, rt))?;
            Step::Continue
        }
        0x1F => special3(explorer, state, pc, rs, rt, rd, sa, funct as u8)?,
        _ => {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: format!("unsupported delay-slot opcode {op:#x}"),
            })
        }
    };
    if matches!(step, Step::Continue) {
        state.rip = pc.wrapping_add(4);
    }
    Ok(step)
}

fn special(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    rs: u8,
    rt: u8,
    rd: u8,
    sa: u8,
    funct: u8,
) -> Result<Step, Refusal> {
    let xl = xlen(explorer);
    match funct {
        0x00 | 0x02 | 0x03 => {
            // SLL / SRL / SRA
            let a = narrow(explorer, read_g(state, rt), xl)?;
            let r = match funct {
                0x00 => explorer.terms.shl(a, sa),
                0x02 => explorer.terms.shr(a, sa),
                _ => explorer.terms.sar(a, sa),
            };
            write_g(explorer, state, rd, r)?;
            Ok(Step::Continue)
        }
        0x04 | 0x06 | 0x07 => {
            let a = narrow(explorer, read_g(state, rt), xl)?;
            let sh = explorer.known_value(read_g(state, rs)).unwrap_or(0) as u8
                & if xl == 64 { 63 } else { 31 };
            let r = match funct {
                0x04 => explorer.terms.shl(a, sh),
                0x06 => explorer.terms.shr(a, sh),
                _ => explorer.terms.sar(a, sh),
            };
            write_g(explorer, state, rd, r)?;
            Ok(Step::Continue)
        }
        0x08 | 0x09 => {
            // JR / JALR
            let target = explorer
                .known_value(read_g(state, rs))
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            if funct == 0x09 {
                let link_rd = if rd == 0 { 31 } else { rd };
                { let __r = explorer.constant(pc.wrapping_add(8), 64); write_g(explorer, state, link_rd, __r)?; }
            }
            Ok(delay_jump(state, pc, target))
        }
        0x10 => {
            // MFHI
            write_g(explorer, state, rd, hi(state))?;
            Ok(Step::Continue)
        }
        0x12 => {
            write_g(explorer, state, rd, lo(state))?;
            Ok(Step::Continue)
        }
        0x11 => {
            set_lo_hi(explorer, state, lo(state), read_g(state, rs));
            Ok(Step::Continue)
        }
        0x13 => {
            set_lo_hi(explorer, state, read_g(state, rs), hi(state));
            Ok(Step::Continue)
        }
        0x18 | 0x19 | 0x1A | 0x1B => {
            Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: "MIPS MULT/DIV (symbolic)".into(),
            })
        }
        0x20 | 0x21 | 0x22 | 0x23 | 0x24 | 0x25 | 0x26 | 0x27 | 0x2A | 0x2B => {
            let a = narrow(explorer, read_g(state, rs), xl)?;
            let b = narrow(explorer, read_g(state, rt), xl)?;
            let r = match funct {
                0x20 | 0x21 => explorer.terms.add(a, b),
                0x22 | 0x23 => explorer.terms.sub(a, b),
                0x24 => explorer.terms.and(a, b),
                0x25 => explorer.terms.or(a, b),
                0x26 => explorer.terms.xor(a, b),
                0x27 => {
                    let __or = explorer.terms.or(a, b);
                    let __m = explorer.constant(mask(xl), xl);
                    explorer.terms.xor(__or, __m)
                }
                0x2A => {
                    let t = explorer.terms.slt(a, b);
                    explorer.terms.zext(t, 64).unwrap_or(t)
                }
                0x2B => {
                    let t = explorer.terms.ult(a, b);
                    explorer.terms.zext(t, 64).unwrap_or(t)
                }
                _ => unreachable!(),
            };
            write_g(explorer, state, rd, r)?;
            Ok(Step::Continue)
        }
        _ => Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: format!("SPECIAL funct {funct:#x}"),
        }),
    }
}

fn regimm(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    rs: u8,
    rt: u8,
    imm: i64,
) -> Result<Step, Refusal> {
    let xl = xlen(explorer);
    let a = narrow(explorer, read_g(state, rs), xl)?;
    let zero = explorer.constant(0, xl);
    let condition = match rt {
        0x00 => explorer.terms.slt(a, zero), // BLTZ
        0x01 => explorer.terms.sle(zero, a), // BGEZ
        0x10 | 0x11 => {
            // BLTZAL / BGEZAL
            { let __r = explorer.constant(pc.wrapping_add(8), 64); write_g(explorer, state, 31, __r)?; }
            if rt == 0x10 {
                explorer.terms.slt(a, zero)
            } else {
                explorer.terms.sle(zero, a)
            }
        }
        _ => {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: format!("REGIMM rt={rt:#x}"),
            })
        }
    };
    let taken = pc.wrapping_add(4).wrapping_add((imm as u64) << 2);
    let fallthrough = pc.wrapping_add(8);
    run_delay_then_branch(explorer, state, pc, condition, taken, fallthrough)
}

fn narrow(explorer: &mut Explorer<'_>, v: TermId, width: u8) -> Result<TermId, Refusal> {
    if explorer.terms.width(v) == width {
        Ok(v)
    } else if width < explorer.terms.width(v) {
        explorer.terms.extract(v, width - 1, 0).ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "narrow".into(),
        })
    } else {
        Ok(v)
    }
}

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn field_mask(pos: u32, size: u32) -> u64 {
    if size == 0 {
        0
    } else if size >= 64 {
        u64::MAX.wrapping_shl(pos)
    } else {
        ((1u64 << size) - 1).wrapping_shl(pos)
    }
}

fn sym_extract(
    explorer: &mut Explorer<'_>,
    src: TermId,
    pos: u32,
    size: u32,
) -> Result<TermId, Refusal> {
    let src64 = if explorer.terms.width(src) == 64 {
        src
    } else {
        explorer.terms.zext(src, 64).unwrap_or(src)
    };
    if size == 0 || size > 64 || pos >= 64 || pos as u64 + size as u64 > 64 {
        return Err(Refusal::UnsupportedInstruction {
            address: 0,
            class: format!("bitfield extract pos={pos} size={size}"),
        });
    }
    if size == 64 {
        return Ok(src64);
    }
    let high = (pos + size - 1) as u8;
    let low = pos as u8;
    let part = explorer.terms.extract(src64, high, low).ok_or(Refusal::UnsupportedInstruction {
        address: 0,
        class: "bitfield extract".into(),
    })?;
    Ok(explorer.terms.zext(part, 64).unwrap_or(part))
}

fn sym_insert(
    explorer: &mut Explorer<'_>,
    dest: TermId,
    src: TermId,
    pos: u32,
    size: u32,
) -> Result<TermId, Refusal> {
    let dest64 = if explorer.terms.width(dest) == 64 {
        dest
    } else {
        explorer.terms.zext(dest, 64).unwrap_or(dest)
    };
    let src64 = if explorer.terms.width(src) == 64 {
        src
    } else {
        explorer.terms.zext(src, 64).unwrap_or(src)
    };
    if size == 0 || size > 64 || pos >= 64 || pos as u64 + size as u64 > 64 {
        return Err(Refusal::UnsupportedInstruction {
            address: 0,
            class: format!("bitfield insert pos={pos} size={size}"),
        });
    }
    let m = explorer.constant(field_mask(pos, size), 64);
    let not_m = explorer.terms.not(m);
    let cleared = explorer.terms.and(dest64, not_m);
    let placed = if size == 64 {
        src64
    } else {
        let low = explorer.terms.extract(src64, (size - 1) as u8, 0).ok_or(
            Refusal::UnsupportedInstruction {
                address: 0,
                class: "bitfield insert src".into(),
            },
        )?;
        let wide = explorer.terms.zext(low, 64).unwrap_or(low);
        let shifted = explorer.terms.shl(wide, pos as u8);
        explorer.terms.and(shifted, m)
    };
    Ok(explorer.terms.or(cleared, placed))
}

fn special3(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    rs: u8,
    rt: u8,
    msb_or_rd: u8,
    sa: u8,
    funct: u8,
) -> Result<Step, Refusal> {
    let msb = msb_or_rd as u32;
    let sa = sa as u32;
    match funct {
        // EXT
        0x00 => {
            let pos = sa;
            let size = msb.wrapping_add(1);
            if size == 0 || size > 32 || pos > 31 || pos + size > 32 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("EXT pos={pos} size={size}"),
                });
            }
            let value = sym_extract(explorer, read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // DEXTM
        0x01 if is64(explorer) => {
            let pos = sa;
            let size = msb.wrapping_add(1).wrapping_add(32);
            if size > 64 || pos > 31 || pos as u64 + size as u64 > 64 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("DEXTM pos={pos} size={size}"),
                });
            }
            let value = sym_extract(explorer, read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // DEXTU
        0x02 if is64(explorer) => {
            let pos = sa.wrapping_add(32);
            let size = msb.wrapping_add(1);
            if size == 0 || size > 32 || pos > 63 || pos as u64 + size as u64 > 64 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("DEXTU pos={pos} size={size}"),
                });
            }
            let value = sym_extract(explorer, read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // DEXT
        0x03 if is64(explorer) => {
            let pos = sa;
            let size = msb.wrapping_add(1);
            if size == 0 || size > 32 || pos > 31 || pos as u64 + size as u64 > 64 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("DEXT pos={pos} size={size}"),
                });
            }
            let value = sym_extract(explorer, read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // INS
        0x04 => {
            let pos = sa;
            let size = msb.wrapping_sub(pos).wrapping_add(1);
            if size == 0 || size > 32 || pos > 31 || msb > 31 || pos > msb {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("INS pos={pos} size={size}"),
                });
            }
            let value = sym_insert(explorer, read_g(state, rt), read_g(state, rs), pos, size)?;
            // 32-bit INS: keep architectural low 32 via write_g narrowing when xl=32;
            // on MIPS64 sign-extend like other 32-bit ALU results.
            if is64(explorer) {
                let low = explorer.terms.extract(value, 31, 0).unwrap_or(value);
                let sext = explorer.terms.sext(low, 64).unwrap_or(low);
                write_g(explorer, state, rt, sext)?;
            } else {
                write_g(explorer, state, rt, value)?;
            }
            Ok(Step::Continue)
        }
        // DINSM
        0x05 if is64(explorer) => {
            let pos = sa;
            let size = msb.wrapping_sub(pos).wrapping_add(1).wrapping_add(32);
            if size > 64 || pos > 31 || pos as u64 + size as u64 > 64 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("DINSM pos={pos} size={size}"),
                });
            }
            let value = sym_insert(explorer, read_g(state, rt), read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // DINSU
        0x06 if is64(explorer) => {
            let pos = sa.wrapping_add(32);
            let size = msb.wrapping_sub(sa).wrapping_add(1);
            if size == 0 || size > 32 || pos > 63 || pos as u64 + size as u64 > 64 {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("DINSU pos={pos} size={size}"),
                });
            }
            let value = sym_insert(explorer, read_g(state, rt), read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // DINS
        0x07 if is64(explorer) => {
            let pos = sa;
            let size = msb.wrapping_sub(pos).wrapping_add(1);
            if size == 0 || size > 32 || pos > 31 || msb > 31 || pos > msb {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: format!("DINS pos={pos} size={size}"),
                });
            }
            let value = sym_insert(explorer, read_g(state, rt), read_g(state, rs), pos, size)?;
            write_g(explorer, state, rt, value)?;
            Ok(Step::Continue)
        }
        // BSHFL / DBSHFL — only when the source is concrete (byte permute).
        0x20 | 0x24 => {
            let rd = msb_or_rd;
            let src = explorer
                .known_value(read_g(state, rt))
                .ok_or(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "symbolic BSHFL/DBSHFL".into(),
                })?;
            let value = match (funct, sa) {
                (0x20, 0x02) => {
                    let v = src as u32;
                    (((v & 0x00ff_00ff) << 8) | ((v & 0xff00_ff00) >> 8)) as u64
                }
                (0x20, 0x10) => src as u8 as i8 as i64 as u64,
                (0x20, 0x18) => src as u16 as i16 as i64 as u64,
                (0x24, 0x02) if is64(explorer) => {
                    let swap = |half: u64| ((half & 0xff) << 8) | ((half >> 8) & 0xff);
                    swap(src & 0xffff)
                        | (swap((src >> 16) & 0xffff) << 16)
                        | (swap((src >> 32) & 0xffff) << 32)
                        | (swap((src >> 48) & 0xffff) << 48)
                }
                (0x24, 0x05) if is64(explorer) => {
                    ((src & 0xffff) << 48)
                        | (((src >> 16) & 0xffff) << 32)
                        | (((src >> 32) & 0xffff) << 16)
                        | ((src >> 48) & 0xffff)
                }
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: format!("BSHFL/DBSHFL funct={funct:#x} sa={sa:#x}"),
                    })
                }
            };
            let term = if funct == 0x20 {
                // Sign-extend 32-bit BSHFL results on a 64-bit machine.
                let t = explorer.constant(value as u32 as u64, 32);
                if is64(explorer) {
                    explorer.terms.sext(t, 64).unwrap_or(explorer.constant(value, 64))
                } else {
                    explorer.terms.zext(t, 64).unwrap_or(t)
                }
            } else {
                explorer.constant(value, 64)
            };
            write_g(explorer, state, rd, term)?;
            Ok(Step::Continue)
        }
        _ => Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: format!("SPECIAL3 funct {funct:#x}"),
        }),
    }
}
