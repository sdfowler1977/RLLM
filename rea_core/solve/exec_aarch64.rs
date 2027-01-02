//! AArch64 symbolic execution for the path solver and devirtualizer.
//!
//! Mirrors the concrete AArch64 emulator's integer/control-flow and
//! selected SIMD-move semantics over the bit-vector term domain. Novel
//! Rust; no third-party dependency.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::TermId;
use crate::application::stdio_service::emulation::sve::{try_decode, SveError};
use crate::application::stdio_service::emulation::RETURN_SENTINEL;

/// Execute the instruction at `state.rip`.
pub(crate) fn step(explorer: &mut Explorer<'_>, state: &mut State) -> Result<Step, Refusal> {
    let pc = state.rip;
    let word = fetch_u32(explorer, state, pc)?;
    match try_decode(word) {
        None => execute(explorer, state, pc, word),
        Some(Err(SveError::Unmodelled { instruction })) => Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: instruction.to_string(),
        }),
        Some(Err(other)) => Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: other.to_string(),
        }),
        Some(Ok(op)) => {
            let mut sve = state
                .sve
                .take()
                .unwrap_or_else(|| super::exec_sve::SveSym::default_vl(explorer));
            let result = super::exec_sve::step(explorer, state, &mut sve, op);
            state.sve = Some(sve);
            result
        }
    }
}

/// Indirect BR/BLR target term at `state.rip`.
pub(crate) fn transfer_term(
    explorer: &mut Explorer<'_>,
    state: &State,
) -> Result<(TermId, &'static str), Refusal> {
    let word = fetch_u32(explorer, state, state.rip)?;
    // BR Xn:  1101011 0 0 00 11111 000000 Rn 00000
    // BLR Xn: 1101011 0 0 01 11111 000000 Rn 00000
    if word & 0xFFFF_FC1F == 0xD61F_0000 || word & 0xFFFF_FC1F == 0xD63F_0000 {
        let rn = ((word >> 5) & 0x1f) as u8;
        let term = if rn == 31 {
            explorer.constant(0, 64)
        } else if let Some(v) = state.gp.get(rn as usize).copied() {
            v
        } else {
            explorer.constant(0, 64)
        };
        return Ok((term, "register_indirect"));
    }
    Err(Refusal::UnsupportedInstruction {
        address: state.rip,
        class: "not an indirect BR/BLR transfer".into(),
    })
}

fn fetch_u32(explorer: &mut Explorer<'_>, state: &State, addr: u64) -> Result<u32, Refusal> {
    let mut bytes = [0u8; 4];
    for i in 0..4 {
        let term = explorer.read_byte(state, addr + i as u64)?;
        let value = explorer.known_value(term).ok_or(Refusal::SymbolicAddress { address: addr })?;
        bytes[i] = value as u8;
    }
    Ok(u32::from_le_bytes(bytes))
}

fn read_reg(state: &State, n: u8, sp_ok: bool, zero: TermId) -> TermId {
    if n == 31 {
        if sp_ok {
            return state.sp;
        }
        return zero;
    }
    state.gp.get(n as usize).copied().unwrap_or(zero)
}

fn write_reg(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    n: u8,
    sf: bool,
    value: TermId,
    sp_ok: bool,
) -> Result<(), Refusal> {
    if n == 31 {
        if sp_ok {
            state.sp = if sf {
                value
            } else {
                explorer.terms.zext(value, 64).unwrap_or(value)
            };
        }
        return Ok(());
    }
    while state.gp.len() <= n as usize {
        let z = explorer.constant(0, 64);
        state.gp.push(z);
    }
    if sf {
        state.gp[n as usize] = value;
    } else {
        // W writes zero-extend into X. The source may already be narrower
        // than 32 bits (e.g. LDRB), so widen or extract before the zext.
        let width = explorer.terms.width(value);
        let low32 = if width > 32 {
            explorer.terms.extract(value, 31, 0).ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a 32-bit register write".into(),
            })?
        } else if width < 32 {
            explorer.terms.zext(value, 32).ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a 32-bit register write".into(),
            })?
        } else {
            value
        };
        state.gp[n as usize] = explorer.terms.zext(low32, 64).ok_or(Refusal::UnsupportedInstruction {
            address: state.rip,
            class: "a 32-bit zero extension".into(),
        })?;
    }
    Ok(())
}

fn ensure_simd(explorer: &mut Explorer<'_>, state: &mut State, n: usize) {
    let z = explorer.constant(0, 64);
    while state.simd_lo.len() <= n {
        state.simd_lo.push(z);
        state.simd_hi.push(z);
    }
}

fn execute(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    word: u32,
) -> Result<Step, Refusal> {
    let zero_t = explorer.constant(0, 64);
    // RET / BR Xn / BLR Xn
    if word & 0xFFFF_FC1F == 0xD65F_0000 {
        // RET Xn (default X30 when Rn encoded)
        let rn = ((word >> 5) & 0x1f) as u8;
        let target = read_reg(state, rn, false, zero_t);
        let dest = explorer.known_value(target).ok_or(Refusal::SymbolicAddress { address: pc })?;
        if dest == RETURN_SENTINEL {
            return Ok(Step::Returned);
        }
        state.rip = dest;
        return Ok(Step::Continue);
    }
    if word & 0xFFFF_FC1F == 0xD61F_0000 {
        // BR Xn
        let rn = ((word >> 5) & 0x1f) as u8;
        let target = read_reg(state, rn, false, zero_t);
        let dest = explorer.known_value(target).ok_or(Refusal::SymbolicAddress { address: pc })?;
        if dest == RETURN_SENTINEL {
            return Ok(Step::Returned);
        }
        state.rip = dest;
        return Ok(Step::Continue);
    }
    if word & 0xFFFF_FC1F == 0xD63F_0000 {
        // BLR Xn
        let rn = ((word >> 5) & 0x1f) as u8;
        let target = read_reg(state, rn, false, zero_t);
        let dest = explorer.known_value(target).ok_or(Refusal::SymbolicAddress { address: pc })?;
        if dest == RETURN_SENTINEL {
            return Ok(Step::Returned);
        }
        let link = explorer.constant(pc.wrapping_add(4), 64);
        write_reg(explorer, state, 30, true, link, false)?;
        state.rip = dest;
        return Ok(Step::Continue);
    }

    // B / BL imm26
    if word & 0x7C00_0000 == 0x1400_0000 {
        let imm26 = (word & 0x03FF_FFFF) as i32;
        let imm = ((imm26 << 6) >> 6) as i64; // sign-extend 26
        let offset = (imm as u64) << 2;
        let dest = pc.wrapping_add(offset);
        let link = (word >> 31) & 1 == 1;
        if link {
            let lr = explorer.constant(pc.wrapping_add(4), 64);
            write_reg(explorer, state, 30, true, lr, false)?;
        }
        if dest == RETURN_SENTINEL {
            return Ok(Step::Returned);
        }
        state.rip = dest;
        return Ok(Step::Continue);
    }

    // B.cond
    if word & 0xFF00_0010 == 0x5400_0000 {
        let imm19 = ((word >> 5) & 0x7FFFF) as i32;
        let imm = ((imm19 << 13) >> 13) as i64;
        let taken = pc.wrapping_add((imm as u64) << 2);
        let fallthrough = pc.wrapping_add(4);
        let cond = (word & 0xF) as u8;
        let condition = condition_term(explorer, state, cond);
        return Ok(Step::Branch { condition, taken, fallthrough });
    }

    // CBZ / CBNZ
    if word & 0x7E00_0000 == 0x3400_0000 {
        let sf = (word >> 31) & 1 == 1;
        let op = (word >> 24) & 1; // 0=CBZ, 1=CBNZ
        let imm19 = ((word >> 5) & 0x7FFFF) as i32;
        let imm = ((imm19 << 13) >> 13) as i64;
        let taken = pc.wrapping_add((imm as u64) << 2);
        let fallthrough = pc.wrapping_add(4);
        let rt = (word & 0x1F) as u8;
        let mut val = read_reg(state, rt, false, zero_t);
        if !sf {
            val = explorer.terms.extract(val, 31, 0).unwrap_or(val);
        }
        let zero = explorer.constant(0, if sf { 64 } else { 32 });
        let is_zero = explorer.terms.eq(val, zero);
        let condition = if op == 0 {
            is_zero
        } else {
            explorer.terms.not(is_zero)
        };
        return Ok(Step::Branch { condition, taken, fallthrough });
    }

    // TBZ / TBNZ
    if word & 0x7E00_0000 == 0x3600_0000 {
        let b5 = (word >> 31) & 1;
        let op = (word >> 24) & 1; // 0=TBZ, 1=TBNZ
        let b40 = (word >> 19) & 0x1F;
        let bit = ((b5 << 5) | b40) as u8;
        let imm14 = ((word >> 5) & 0x3FFF) as i32;
        let imm = ((imm14 << 18) >> 18) as i64;
        let taken = pc.wrapping_add((imm as u64) << 2);
        let fallthrough = pc.wrapping_add(4);
        let rt = (word & 0x1F) as u8;
        let val = read_reg(state, rt, false, zero_t);
        let bit_term = explorer.terms.extract(val, bit, bit).ok_or(Refusal::UnsupportedInstruction {
            address: pc,
            class: format!("bit {bit} test"),
        })?;
        let condition = if op == 0 {
            explorer.terms.not(bit_term)
        } else {
            bit_term
        };
        return Ok(Step::Branch { condition, taken, fallthrough });
    }

    // MOVZ / MOVN / MOVK
    if word & 0x7F80_0000 == 0x5280_0000
        || word & 0x7F80_0000 == 0x1280_0000
        || word & 0x7F80_0000 == 0x7280_0000
    {
        let sf = (word >> 31) & 1 == 1;
        let opc = (word >> 29) & 0x3;
        let hw = ((word >> 21) & 0x3) as u8;
        let imm16 = ((word >> 5) & 0xFFFF) as u64;
        let rd = (word & 0x1F) as u8;
        let shift = (hw as u64) * 16;
        let width = if sf { 64u8 } else { 32 };
        if !sf && hw > 1 {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: "MOVK/MOVZ/MOVN with invalid hw for W register".into(),
            });
        }
        let piece = imm16 << shift;
        let value = match opc {
            0b10 => {
                // MOVZ
                explorer.constant(piece & mask(width), width)
            }
            0b00 => {
                // MOVN
                explorer.constant((!piece) & mask(width), width)
            }
            0b11 => {
                // MOVK
                let current = read_reg(state, rd, false, zero_t);
                let cur = if sf {
                    current
                } else {
                    explorer.terms.extract(current, 31, 0).unwrap_or(current)
                };
                let clear_mask = !(0xFFFFu64 << shift) & mask(width);
                let __c1 = explorer.constant(clear_mask, width);
                let cleared = explorer.terms.and(cur, __c1);
                let __c2 = explorer.constant(piece & mask(width), width);
                explorer.terms.or(cleared, __c2)
            }
            _ => {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "unknown move-wide opc".into(),
                })
            }
        };
        write_reg(explorer, state, rd, sf, value, false)?;
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // ADR / ADRP
    if word & 0x1F00_0000 == 0x1000_0000 {
        let op = (word >> 31) & 1; // 0=ADR, 1=ADRP
        let immlo = (word >> 29) & 0x3;
        let immhi = (word >> 5) & 0x7FFFF;
        let _imm_unused = (((immhi << 2) | immlo) as i32) << 12 >> 12; // computed per-op below
        let rd = (word & 0x1F) as u8;
        let value = if op == 0 {
            // ADR: sex 21-bit from immhi:immlo without the <<12 dance above
            let raw = ((immhi << 2) | immlo) as i32;
            let sex = (raw << 11) >> 11;
            pc.wrapping_add(sex as u64)
        } else {
            let raw = ((immhi << 2) | immlo) as i32;
            let sex = (raw << 11) >> 11;
            (pc & !0xFFFu64).wrapping_add(((sex as i64) << 12) as u64)
        };
        let term = explorer.constant(value, 64);
        write_reg(explorer, state, rd, true, term, false)?;
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // Add/sub immediate (with optional flag set): op0=0b10001x
    if word & 0x1F00_0000 == 0x1100_0000 {
        let sf = (word >> 31) & 1 == 1;
        let op = (word >> 30) & 1; // 0=add, 1=sub
        let s = (word >> 29) & 1 == 1;
        let sh = (word >> 22) & 0x3;
        let imm12 = ((word >> 10) & 0xFFF) as u64;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let imm = if sh == 0 {
            imm12
        } else if sh == 1 {
            imm12 << 12
        } else {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: "add/sub immediate with invalid shift".into(),
            });
        };
        let width = if sf { 64u8 } else { 32 };
        let __tmp_a = read_reg(state, rn, true, zero_t);
        let a = narrow(explorer, __tmp_a, width)?;
        let b = explorer.constant(imm & mask(width), width);
        let (result, flags) = if op == 0 {
            add_with_flags(explorer, a, b, false, width)?
        } else {
            add_with_flags(explorer, a, b, true, width)?
        };
        if s {
            apply_nzcv(state, flags);
        }
        if !(s && rd == 31) {
            write_reg(explorer, state, rd, sf, result, true)?;
        }
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // Logical immediate: AND/ORR/EOR/ANDS
    if word & 0x1F80_0000 == 0x1200_0000 {
        let sf = (word >> 31) & 1 == 1;
        let opc = (word >> 29) & 0x3;
        let n_bit = (word >> 22) & 1;
        let immr = (word >> 16) & 0x3F;
        let imms = (word >> 10) & 0x3F;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let width = if sf { 64u8 } else { 32 };
        let imm = decode_bitmask(n_bit != 0, immr as u8, imms as u8, width).ok_or(
            Refusal::UnsupportedInstruction {
                address: pc,
                class: "logical immediate with undecodable bitmask".into(),
            },
        )?;
        let __tmp_a = read_reg(state, rn, false, zero_t);
        let a = narrow(explorer, __tmp_a, width)?;
        let b = explorer.constant(imm, width);
        let result = match opc {
            0b00 => explorer.terms.and(a, b),
            0b01 => explorer.terms.or(a, b),
            0b10 => explorer.terms.xor(a, b),
            0b11 => explorer.terms.and(a, b),
            _ => unreachable!(),
        };
        if opc == 0b11 {
            // ANDS
            let zflag = explorer.constant(0, width);
            state.flags.zf = explorer.terms.eq(result, zflag);
            state.flags.sf = explorer
                .terms
                .extract(result, width - 1, width - 1)
                .unwrap_or(zflag);
            state.flags.cf = explorer.constant(0, 1);
            state.flags.of = explorer.constant(0, 1);
            if rd != 31 {
                write_reg(explorer, state, rd, sf, result, false)?;
            }
        } else {
            write_reg(explorer, state, rd, sf, result, false)?;
        }
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // Add/sub shifted register
    if word & 0x1F20_0000 == 0x0B00_0000 {
        let sf = (word >> 31) & 1 == 1;
        let op = (word >> 30) & 1;
        let s = (word >> 29) & 1 == 1;
        let shift = (word >> 22) & 0x3;
        let rm = ((word >> 16) & 0x1F) as u8;
        let imm6 = ((word >> 10) & 0x3F) as u8;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let width = if sf { 64u8 } else { 32 };
        if !sf && imm6 >= 32 {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: "shifted-register imm6 out of range for W".into(),
            });
        }
        let __tmp_a = read_reg(state, rn, true, zero_t);
        let a = narrow(explorer, __tmp_a, width)?;
        let __tmp_b = read_reg(state, rm, false, zero_t);
        let mut b = narrow(explorer, __tmp_b, width)?;
        b = match shift {
            0b00 => explorer.terms.shl(b, imm6), // LSL
            0b01 => explorer.terms.shr(b, imm6), // LSR
            0b10 => explorer.terms.sar(b, imm6), // ASR
            _ => {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "ROR in add/sub shifted register".into(),
                })
            }
        };
        let (result, flags) = if op == 0 {
            add_with_flags(explorer, a, b, false, width)?
        } else {
            add_with_flags(explorer, a, b, true, width)?
        };
        if s {
            apply_nzcv(state, flags);
        }
        if !(s && rd == 31) {
            write_reg(explorer, state, rd, sf, result, true)?;
        }
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // Logical shifted register
    if word & 0x1F00_0000 == 0x0A00_0000 {
        let sf = (word >> 31) & 1 == 1;
        let opc = (word >> 29) & 0x3;
        let shift = (word >> 22) & 0x3;
        let n_invert = (word >> 21) & 1 == 1;
        let rm = ((word >> 16) & 0x1F) as u8;
        let imm6 = ((word >> 10) & 0x3F) as u8;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let width = if sf { 64u8 } else { 32 };
        let __tmp_a = read_reg(state, rn, false, zero_t);
        let a = narrow(explorer, __tmp_a, width)?;
        let __tmp_b = read_reg(state, rm, false, zero_t);
        let mut b = narrow(explorer, __tmp_b, width)?;
        b = match shift {
            0b00 => explorer.terms.shl(b, imm6),
            0b01 => explorer.terms.shr(b, imm6),
            0b10 => explorer.terms.sar(b, imm6),
            0b11 => {
                // ROR via extr-like: (b >> imm) | (b << (width-imm))
                let right = explorer.terms.shr(b, imm6);
                let left = explorer.terms.shl(b, width.wrapping_sub(imm6));
                explorer.terms.or(right, left)
            }
            _ => b,
        };
        if n_invert {
            let ones = explorer.constant(mask(width), width);
            b = explorer.terms.xor(b, ones);
        }
        let result = match opc {
            0b00 => explorer.terms.and(a, b),
            0b01 => explorer.terms.or(a, b),
            0b10 => explorer.terms.xor(a, b),
            0b11 => explorer.terms.and(a, b),
            _ => unreachable!(),
        };
        if opc == 0b11 {
            let zflag = explorer.constant(0, width);
            state.flags.zf = explorer.terms.eq(result, zflag);
            state.flags.sf = explorer
                .terms
                .extract(result, width - 1, width - 1)
                .unwrap_or(zflag);
            state.flags.cf = explorer.constant(0, 1);
            state.flags.of = explorer.constant(0, 1);
            if rd != 31 {
                write_reg(explorer, state, rd, sf, result, false)?;
            }
        } else {
            write_reg(explorer, state, rd, sf, result, false)?;
        }
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // CSEL / CSINC / CSINV / CSNEG
    if word & 0x1FE0_0000 == 0x1A80_0000 {
        let sf = (word >> 31) & 1 == 1;
        let op = (word >> 30) & 1;
        let rm = ((word >> 16) & 0x1F) as u8;
        let cond = ((word >> 12) & 0xF) as u8;
        let o2 = (word >> 10) & 0x3;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let width = if sf { 64u8 } else { 32 };
        let __tmp_a = read_reg(state, rn, false, zero_t);
        let a = narrow(explorer, __tmp_a, width)?;
        let __tmp_b = read_reg(state, rm, false, zero_t);
        let mut b = narrow(explorer, __tmp_b, width)?;
        // o2: 00 CSEL, 01 CSINC; with op=1: CSINV / CSNEG
        if op == 1 {
            let ones = explorer.constant(mask(width), width);
            b = explorer.terms.xor(b, ones);
        }
        if o2 == 0b01 {
            let one = explorer.constant(1, width);
            b = explorer.terms.add(b, one);
        }
        let cond_t = condition_term(explorer, state, cond);
        let mask_t = explorer.terms.zext(cond_t, width).unwrap_or(cond_t);
        // result = cond ? a : b  => (a & -cond) | (b & ~-cond) using mask_of style
        let zero = explorer.constant(0, width);
        let all = explorer.terms.sub(zero, mask_t); // -cond as mask
        let ones = explorer.constant(mask(width), width);
        let not_all = explorer.terms.xor(all, ones);
        let left = explorer.terms.and(a, all);
        let right = explorer.terms.and(b, not_all);
        let result = explorer.terms.or(left, right);
        write_reg(explorer, state, rd, sf, result, false)?;
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // UBFM / SBFM / BFM (covers LSL/LSR/ASR/UXTH aliases)
    if word & 0x1F80_0000 == 0x1300_0000 {
        let sf = (word >> 31) & 1 == 1;
        let opc = (word >> 29) & 0x3;
        let n_bit = (word >> 22) & 1;
        let immr = ((word >> 16) & 0x3F) as u8;
        let imms = ((word >> 10) & 0x3F) as u8;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let width = if sf { 64u8 } else { 32 };
        if (sf && n_bit == 0) || (!sf && n_bit != 0) {
            return Err(Refusal::UnsupportedInstruction {
                address: pc,
                class: "bitfield N/sf mismatch".into(),
            });
        }
        let __tmp_src = read_reg(state, rn, false, zero_t);
        let src = narrow(explorer, __tmp_src, width)?;
        let result = match opc {
            0b10 => {
                // UBFM
                ubfm(explorer, src, immr, imms, width)?
            }
            0b00 => {
                // SBFM
                sbfm(explorer, src, immr, imms, width)?
            }
            0b01 => {
                // BFM — insert into rd
                let __tmp_dst = read_reg(state, rd, false, zero_t);
        let dst = narrow(explorer, __tmp_dst, width)?;
                bfm(explorer, dst, src, immr, imms, width)?
            }
            _ => {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "unknown bitfield opc".into(),
                })
            }
        };
        write_reg(explorer, state, rd, sf, result, false)?;
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // Load/store unsigned immediate (LDR/STR size variants)
    if word & 0x3B00_0000 == 0x3900_0000 || word & 0x3B00_0000 == 0x3800_0000 {
        // Simplified: handle unsigned imm (V=0) LDR/STR
        if let Some(step) = try_load_store(explorer, state, pc, word)? {
            return Ok(step);
        }
    }

    // Literal LDR
    if word & 0x3B00_0000 == 0x1800_0000 {
        let opc = (word >> 30) & 0x3;
        let imm19 = ((word >> 5) & 0x7FFFF) as i32;
        let imm = ((imm19 << 13) >> 13) as i64;
        let rt = (word & 0x1F) as u8;
        let addr = pc.wrapping_add((imm as u64) << 2);
        let (size, sf) = match opc {
            0b00 => (4u8, false), // LDR SW? actually 00=32-bit literal
            0b01 => (8u8, true),
            0b10 => (4u8, true), // LDRSW
            _ => {
                return Err(Refusal::UnsupportedInstruction {
                    address: pc,
                    class: "literal load opc".into(),
                })
            }
        };
        let mut value = explorer.read_memory(state, addr, size)?;
        if opc == 0b10 {
            value = explorer.terms.sext(value, 64).ok_or(Refusal::UnsupportedInstruction {
                address: pc,
                class: "LDRSW literal".into(),
            })?;
            write_reg(explorer, state, rt, true, value, false)?;
        } else {
            write_reg(explorer, state, rt, sf, value, false)?;
        }
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // NOP / HINT
    if word & 0xFFFF_FF1F == 0xD503_201F {
        state.rip = pc.wrapping_add(4);
        return Ok(Step::Continue);
    }

    // SIMD/FP: FMOV general <-> scalar (basic), and vector AND/ORR/EOR
    if let Some(step) = try_simd(explorer, state, pc, word)? {
        return Ok(step);
    }

    Err(Refusal::UnsupportedInstruction {
        address: pc,
        class: format!("unsupported AArch64 encoding {word:#010x}"),
    })
}

fn try_load_store(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    word: u32,
) -> Result<Option<Step>, Refusal> {
    let zero_t = explorer.constant(0, 64);
    // Load/store register (unsigned immediate): size:opc in top
    // 1x1110xx1x ... pattern for unsigned offset when bits 24:23 etc.
    let v = (word >> 26) & 1;
    if v != 0 {
        return Ok(None);
    }
    let size = (word >> 30) & 0x3;
    let opc = (word >> 22) & 0x3;
    let imm12 = ((word >> 10) & 0xFFF) as u64;
    let rn = ((word >> 5) & 0x1F) as u8;
    let rt = (word & 0x1F) as u8;
    // Distinguish unsigned offset (bits 24..23 = 01) vs others
    let enc = (word >> 24) & 0x3;
    if enc != 0b01 {
        // try post/pre index: bits 24=0, 21=0, 10=1 for reg, or 10!=1 for imm9
        if (word >> 21) & 0x1 == 0 && (word & (1 << 10)) != 0 {
            // imm9 post/pre
            let imm9 = ((word >> 12) & 0x1FF) as i32;
            let sex = (imm9 << 23) >> 23;
            let pre = (word >> 11) & 1 == 1;
            let base = read_reg(state, rn, true, zero_t);
            let base_v = explorer
                .known_value(base)
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            let addr = if pre {
                base_v.wrapping_add(sex as u64)
            } else {
                base_v
            };
            let bytes = 1u8 << size;
            let is_load = match (size, opc) {
                (_, 0b01) => true,  // LDR
                (_, 0b00) => false, // STR
                (0, 0b10) | (0, 0b11) | (1, 0b10) | (2, 0b10) => true, // signed loads
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: pc,
                        class: "load/store opc".into(),
                    })
                }
            };
            if is_load {
                let mut val = explorer.read_memory(state, addr, bytes)?;
                let sf = bytes == 8 || opc >= 0b10;
                if opc >= 0b10 && bytes < 8 {
                    val = explorer.terms.sext(val, 64).unwrap_or(val);
                }
                write_reg(explorer, state, rt, sf || bytes == 8, val, false)?;
            } else {
                let val = read_reg(state, rt, false, zero_t);
                explorer.write_memory(state, addr, bytes, val)?;
            }
            let new_base = base_v.wrapping_add(sex as u64);
            { let __r = explorer.constant(new_base, 64); write_reg(explorer, state, rn, true, __r, true)?; }
            state.rip = pc.wrapping_add(4);
            return Ok(Some(Step::Continue));
        }
        return Ok(None);
    }
    let bytes = 1u8 << size;
    let offset = imm12 << size;
    let base = read_reg(state, rn, true, zero_t);
    let base_v = explorer
        .known_value(base)
        .ok_or(Refusal::SymbolicAddress { address: pc })?;
    let addr = base_v.wrapping_add(offset);
    let is_load = match opc {
        0b01 => true,
        0b00 => false,
        0b10 | 0b11 => true, // LDRSW / signed
        _ => false,
    };
    if is_load {
        let mut val = explorer.read_memory(state, addr, bytes)?;
        if opc == 0b10 && size == 0b10 {
            // LDRSW
            val = explorer.terms.sext(val, 64).ok_or(Refusal::UnsupportedInstruction {
                address: pc,
                class: "LDRSW".into(),
            })?;
            write_reg(explorer, state, rt, true, val, false)?;
        } else {
            let sf = bytes == 8;
            write_reg(explorer, state, rt, sf, val, false)?;
        }
    } else {
        let val = read_reg(state, rt, false, zero_t);
        explorer.write_memory(state, addr, bytes, val)?;
    }
    state.rip = pc.wrapping_add(4);
    Ok(Some(Step::Continue))
}

fn try_simd(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    pc: u64,
    word: u32,
) -> Result<Option<Step>, Refusal> {
    let zero_t = explorer.constant(0, 64);
    // FMOV Xd, Dn / FMOV Dd, Xn (64-bit scalar)
    // FMOV (general): 0b0x0x_0110_011x_1111_0000_00nn_nnnd_dddd with variants
    if word & 0x7FE0_FC00 == 0x9E67_0000 {
        // FMOV Xd, Dn
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        ensure_simd(explorer, state, rn as usize);
        let lo = state.simd_lo[rn as usize];
        write_reg(explorer, state, rd, true, lo, false)?;
        state.rip = pc.wrapping_add(4);
        return Ok(Some(Step::Continue));
    }
    if word & 0x7FE0_FC00 == 0x9E67_0000 {
        return Ok(None);
    }
    if word & 0x7FE0_FC00 == 0x9E6F_0000 {
        // FMOV Dd, Xn
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        ensure_simd(explorer, state, rd as usize);
        state.simd_lo[rd as usize] = read_reg(state, rn, false, zero_t);
        state.simd_hi[rd as usize] = explorer.constant(0, 64);
        state.rip = pc.wrapping_add(4);
        return Ok(Some(Step::Continue));
    }
    // Vector AND/ORR/EOR (16B): opc in bits
    // AND Vd.16B, Vn.16B, Vm.16B: 0x4E201C00 family
    if word & 0xBFE0_FC00 == 0x0E20_1C00 {
        let q = (word >> 30) & 1;
        let rm = ((word >> 16) & 0x1F) as u8;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rd = (word & 0x1F) as u8;
        let opc = (word >> 22) & 0x3; // distinguishes AND/ORR/EOR via U/size encoding — simplified
        ensure_simd(explorer, state, rm as usize);
        ensure_simd(explorer, state, rn as usize);
        ensure_simd(explorer, state, rd as usize);
        let (op_lo, op_hi) = match (word >> 29) & 0x7 {
            // Rough: use opcode bits 15..10 etc. Prefer matching exact
            _ => {
                // Decode via bits 15-10: 000111=AND/ORR/EOR depending on U
                let u = (word >> 29) & 1;
                let size = (word >> 22) & 0x3;
                if size != 0 {
                    return Ok(None);
                }
                if u == 0 && (word & 0x3E00_FC00) == 0x0E20_1C00 {
                    (
                        explorer.terms.and(state.simd_lo[rn as usize], state.simd_lo[rm as usize]),
                        if q == 1 {
                            explorer.terms.and(state.simd_hi[rn as usize], state.simd_hi[rm as usize])
                        } else {
                            explorer.constant(0, 64)
                        },
                    )
                } else if (word & 0xBFE0_FC00) == 0x0EA0_1C00 {
                    (
                        explorer.terms.or(state.simd_lo[rn as usize], state.simd_lo[rm as usize]),
                        if q == 1 {
                            explorer.terms.or(state.simd_hi[rn as usize], state.simd_hi[rm as usize])
                        } else {
                            explorer.constant(0, 64)
                        },
                    )
                } else if (word & 0xBFE0_FC00) == 0x2E20_1C00 {
                    (
                        explorer.terms.xor(state.simd_lo[rn as usize], state.simd_lo[rm as usize]),
                        if q == 1 {
                            explorer.terms.xor(state.simd_hi[rn as usize], state.simd_hi[rm as usize])
                        } else {
                            explorer.constant(0, 64)
                        },
                    )
                } else {
                    let _ = opc;
                    return Ok(None);
                }
            }
        };
        state.simd_lo[rd as usize] = op_lo;
        state.simd_hi[rd as usize] = op_hi;
        state.rip = pc.wrapping_add(4);
        return Ok(Some(Step::Continue));
    }
    Ok(None)
}

fn condition_term(explorer: &mut Explorer<'_>, state: &State, cond: u8) -> TermId {
    let n = state.flags.sf;
    let z = state.flags.zf;
    let c = state.flags.cf;
    let v = state.flags.of;
    let base = cond & 0xE;
    let inv = cond & 1 == 1;
    let raw = match base {
        0x0 => z,                                        // EQ/NE
        0x2 => c,                                        // CS/CC
        0x4 => n,                                        // MI/PL
        0x6 => v,                                        // VS/VC
        0x8 => {
            let nz = explorer.terms.not(z);
            explorer.terms.and(c, nz)
        }
        0xA => {
            let eq = explorer.terms.xor(n, v);
            explorer.terms.not(eq)
        }
        0xC => {
            let xv = explorer.terms.xor(n, v);
            let nv = explorer.terms.not(xv);
            let nz = explorer.terms.not(z);
            explorer.terms.and(nz, nv)
        }
        0xE => explorer.constant(1, 1), // AL
        _ => explorer.constant(0, 1),
    };
    if inv && base != 0xE {
        explorer.terms.not(raw)
    } else {
        raw
    }
}

struct Nzcv {
    n: TermId,
    z: TermId,
    c: TermId,
    v: TermId,
}

fn apply_nzcv(state: &mut State, f: Nzcv) {
    state.flags.sf = f.n;
    state.flags.zf = f.z;
    state.flags.cf = f.c;
    state.flags.of = f.v;
}

fn add_with_flags(
    explorer: &mut Explorer<'_>,
    a: TermId,
    b: TermId,
    sub: bool,
    width: u8,
) -> Result<(TermId, Nzcv), Refusal> {
    let result = if sub {
        explorer.terms.sub(a, b)
    } else {
        explorer.terms.add(a, b)
    };
    let zero = explorer.constant(0, width);
    let z = explorer.terms.eq(result, zero);
    let n = explorer
        .terms
        .extract(result, width - 1, width - 1)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "flag extract".into(),
        })?;
    // Carry: for add, carry out; for sub, NOT borrow (ARM)
    let c = if sub {
        // C = a >= b (unsigned)
        explorer.terms.ule(b, a)
    } else {
        // Carry out of width: (a + b) > max → compare via  wider… domain is width-limited.
        // Approximate: carry if result < a (unsigned wrap)
        explorer.terms.ult(result, a)
    };
    let v = {
        let a_sign = explorer.terms.extract(a, width - 1, width - 1).unwrap_or(zero);
        let b_sign = explorer.terms.extract(b, width - 1, width - 1).unwrap_or(zero);
        let r_sign = n;
        if sub {
            let ab = explorer.terms.xor(a_sign, b_sign);
            let ar = explorer.terms.xor(a_sign, r_sign);
            explorer.terms.and(ab, ar)
        } else {
            let xv = explorer.terms.xor(a_sign, b_sign);
            let ab = explorer.terms.not(xv);
            let ar = explorer.terms.xor(a_sign, r_sign);
            explorer.terms.and(ab, ar)
        }
    };
    Ok((result, Nzcv { n, z, c, v }))
}

fn narrow(explorer: &mut Explorer<'_>, value: TermId, width: u8) -> Result<TermId, Refusal> {
    if width == 64 {
        return Ok(value);
    }
    let current = explorer.terms.width(value);
    if current == width {
        return Ok(value);
    }
    if current < width {
        return explorer.terms.zext(value, width).ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "narrow".into(),
        });
    }
    explorer.terms.extract(value, width - 1, 0).ok_or(Refusal::UnsupportedInstruction {
        address: 0,
        class: "narrow".into(),
    })
}

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn ubfm(
    explorer: &mut Explorer<'_>,
    src: TermId,
    immr: u8,
    imms: u8,
    width: u8,
) -> Result<TermId, Refusal> {
    // ROR then mask of (imms+1) bits, or alias forms
    if imms < immr {
        // BFXIL-like / UBFX: distance = imms+1, rotate immr
        let rotated = if immr == 0 {
            src
        } else {
            let right = explorer.terms.shr(src, immr);
            let left = explorer.terms.shl(src, width - immr);
            explorer.terms.or(right, left)
        };
        let len = imms + 1;
        let m = mask(len.min(width));
        let __c = explorer.constant(m, width);
        Ok(explorer.terms.and(rotated, __c))
    } else {
        // UBFX: bits [imms:immr] extracted to bottom? Actually UBFM when imms >= immr:
        // copy (imms-immr+1) bits from position immr
        let len = imms - immr + 1;
        let shifted = explorer.terms.shr(src, immr);
        let m = mask(len.min(width));
        let __c = explorer.constant(m, width);
        Ok(explorer.terms.and(shifted, __c))
    }
}

fn sbfm(
    explorer: &mut Explorer<'_>,
    src: TermId,
    immr: u8,
    imms: u8,
    width: u8,
) -> Result<TermId, Refusal> {
    let unsigned = ubfm(explorer, src, immr, imms, width)?;
    let len = if imms >= immr {
        imms - immr + 1
    } else {
        imms + 1
    };
    if len >= width {
        return Ok(unsigned);
    }
    // Sign-extend from bit (len-1)
    {
        let piece = explorer
            .terms
            .extract(unsigned, len - 1, 0)
            .unwrap_or(unsigned);
        explorer.terms.sext(piece, width).ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "sbfm sext".into(),
        })
    }
}

fn bfm(
    explorer: &mut Explorer<'_>,
    dst: TermId,
    src: TermId,
    immr: u8,
    imms: u8,
    width: u8,
) -> Result<TermId, Refusal> {
    let piece = ubfm(explorer, src, immr, imms, width)?;
    let len = if imms >= immr {
        imms - immr + 1
    } else {
        imms + 1
    };
    let insert_at = if imms >= immr { 0 } else { width - immr };
    let m = mask(len.min(width)) << insert_at;
    let clear = explorer.constant(!m & mask(width), width);
    let cleared = explorer.terms.and(dst, clear);
    let placed = explorer.terms.shl(piece, insert_at as u8);
    Ok(explorer.terms.or(cleared, placed))
}

fn decode_bitmask(n: bool, immr: u8, imms: u8, width: u8) -> Option<u64> {
    // Standard ARM bitmask immediate decode.
    let len = if n {
        6
    } else {
        let mut len = 0u8;
        for i in (0..5).rev() {
            if (imms >> i) & 1 == 0 {
                len = i + 1;
                break;
            }
        }
        if len == 0 {
            return None;
        }
        len
    };
    let levels = (1u8 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    let e_size = 1u32 << len;
    if e_size > width as u32 {
        return None;
    }
    let welem = if s == levels {
        return None;
    } else {
        (1u64 << (s + 1)) - 1
    };
    let mut elem = welem;
    if r != 0 {
        let r = r as u32 % e_size;
        elem = ((elem >> r) | (elem << (e_size - r))) & ((1u64 << e_size) - 1);
    }
    let mut result = 0u64;
    let mut i = 0u32;
    while i < width as u32 {
        result |= elem << i;
        i += e_size;
    }
    Some(result & mask(width))
}
