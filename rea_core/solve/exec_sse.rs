//! Symbolic SSE/SSE2 integer, move, and compare ops for the x86-64 solver.
//!
//! FP arithmetic stays a named refusal (IEEE lanes are not in the
//! bit-vector domain). Moves, bitwise, packed-integer ALU/compare, and
//! PMOVMSKB execute over `simd_lo`/`simd_hi` bit-vector terms.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::TermId;
use crate::application::stdio_service::emulation::{BitKind, IntKind, SseOp, XmmSrc};

/// Execute one decoded SSE op at `state.rip`.
pub(crate) fn step(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    op: SseOp,
    ins_len: usize,
) -> Result<Step, Refusal> {
    ensure_xmm(explorer, state);
    match op {
        SseOp::Load {
            dst,
            src,
            bytes,
            merge,
        } => {
            let (lo, hi) = read_src(explorer, state, src, bytes, ins_len)?;
            write_dst(explorer, state, dst, lo, hi, bytes, merge)?;
        }
        SseOp::Store { src, dst, bytes } => {
            let (lo, hi) = read_xmm(state, src);
            write_src_dest(explorer, state, dst, lo, hi, bytes, ins_len)?;
        }
        SseOp::Movd {
            to_xmm,
            xmm,
            gp,
            bytes,
        } => {
            if to_xmm {
                let value = explorer.read_operand(state, &gp, bytes, ins_len)?;
                let zero = explorer.constant(0, 64);
                let (lo, hi) = if bytes <= 4 {
                    let w = explorer.terms.width(value);
                    let lo32 = if w > 32 {
                        explorer.terms.extract(value, 31, 0).unwrap_or(value)
                    } else if w < 32 {
                        explorer.terms.zext(value, 32).unwrap_or(value)
                    } else {
                        value
                    };
                    (explorer.terms.zext(lo32, 64).unwrap_or(lo32), zero)
                } else {
                    let w = explorer.terms.width(value);
                    let lo64 = if w < 64 {
                        explorer.terms.zext(value, 64).unwrap_or(value)
                    } else {
                        value
                    };
                    (lo64, zero)
                };
                state.simd_lo[xmm as usize] = lo;
                state.simd_hi[xmm as usize] = hi;
            } else {
                let (lo, _) = read_xmm(state, xmm);
                let value = if bytes <= 4 {
                    narrow(explorer, lo, 32)?
                } else {
                    lo
                };
                explorer.write_operand(state, &gp, bytes, value, ins_len)?;
            }
        }
        SseOp::Bitwise { kind, dst, src } => {
            let (alo, ahi) = read_xmm(state, dst);
            let (blo, bhi) = read_src(explorer, state, src, 16, ins_len)?;
            let (lo, hi) = match kind {
                BitKind::Xor => (explorer.terms.xor(alo, blo), explorer.terms.xor(ahi, bhi)),
                BitKind::And => (explorer.terms.and(alo, blo), explorer.terms.and(ahi, bhi)),
                BitKind::Or => (explorer.terms.or(alo, blo), explorer.terms.or(ahi, bhi)),
            };
            state.simd_lo[dst as usize] = lo;
            state.simd_hi[dst as usize] = hi;
        }
        SseOp::PackedInt { kind, dst, src } => {
            let (alo, ahi) = read_xmm(state, dst);
            let (blo, bhi) = read_src(explorer, state, src, 16, ins_len)?;
            match kind {
                IntKind::Pxor => {
                    state.simd_lo[dst as usize] = explorer.terms.xor(alo, blo);
                    state.simd_hi[dst as usize] = explorer.terms.xor(ahi, bhi);
                }
                IntKind::Por => {
                    state.simd_lo[dst as usize] = explorer.terms.or(alo, blo);
                    state.simd_hi[dst as usize] = explorer.terms.or(ahi, bhi);
                }
                IntKind::Pand => {
                    state.simd_lo[dst as usize] = explorer.terms.and(alo, blo);
                    state.simd_hi[dst as usize] = explorer.terms.and(ahi, bhi);
                }
                IntKind::Paddq => {
                    state.simd_lo[dst as usize] = explorer.terms.add(alo, blo);
                    state.simd_hi[dst as usize] = explorer.terms.add(ahi, bhi);
                }
                IntKind::Psubq => {
                    state.simd_lo[dst as usize] = explorer.terms.sub(alo, blo);
                    state.simd_hi[dst as usize] = explorer.terms.sub(ahi, bhi);
                }
                IntKind::Paddd | IntKind::Psubd | IntKind::Pcmpeqd => {
                    packed_lanes(explorer, state, dst, alo, ahi, blo, bhi, 32, kind)?;
                }
                IntKind::Paddw | IntKind::Psubw => {
                    packed_lanes(explorer, state, dst, alo, ahi, blo, bhi, 16, kind)?;
                }
                IntKind::Paddb | IntKind::Psubb | IntKind::Pcmpeqb => {
                    packed_lanes(explorer, state, dst, alo, ahi, blo, bhi, 8, kind)?;
                }
            }
        }
        SseOp::Pmovmskb { dst_gp, src_xmm } => {
            let (lo, hi) = read_xmm(state, src_xmm);
            let mut mask = explorer.constant(0, 32);
            for i in 0..8u8 {
                let bit = explorer
                    .terms
                    .extract(lo, i * 8 + 7, i * 8 + 7)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "pmovmskb bit".into(),
                    })?;
                let placed = explorer.terms.zext(bit, 32).unwrap_or(bit);
                let shifted = explorer.terms.shl(placed, i);
                mask = explorer.terms.or(mask, shifted);
            }
            for i in 0..8u8 {
                let bit = explorer
                    .terms
                    .extract(hi, i * 8 + 7, i * 8 + 7)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "pmovmskb bit".into(),
                    })?;
                let placed = explorer.terms.zext(bit, 32).unwrap_or(bit);
                let shifted = explorer.terms.shl(placed, 8 + i);
                mask = explorer.terms.or(mask, shifted);
            }
            let wide = explorer.terms.zext(mask, 64).unwrap_or(mask);
            while state.regs.len() <= dst_gp as usize {
                // regs is a fixed array — index directly.
                break;
            }
            state.regs[dst_gp as usize] = wide;
        }
        SseOp::CompareFp { .. }
        | SseOp::ScalarFp { .. }
        | SseOp::PackedFp { .. }
        | SseOp::Si2Fp { .. }
        | SseOp::Fp2Si { .. }
        | SseOp::Ss2Sd { .. }
        | SseOp::Sd2Ss { .. } => {
            return Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "SSE floating-point arithmetic or compare".into(),
            });
        }
    }
    state.rip = state.rip.wrapping_add(ins_len as u64);
    Ok(Step::Continue)
}

fn ensure_xmm(explorer: &mut Explorer<'_>, state: &mut State) {
    let z = explorer.constant(0, 64);
    while state.simd_lo.len() < 16 {
        state.simd_lo.push(z);
        state.simd_hi.push(z);
    }
}

fn read_xmm(state: &State, n: u8) -> (TermId, TermId) {
    let lo = state
        .simd_lo
        .get(n as usize)
        .copied()
        .unwrap_or(state.simd_lo[0]);
    let hi = state
        .simd_hi
        .get(n as usize)
        .copied()
        .unwrap_or(state.simd_hi[0]);
    (lo, hi)
}

fn read_src(
    explorer: &mut Explorer<'_>,
    state: &State,
    src: XmmSrc,
    bytes: u8,
    ins_len: usize,
) -> Result<(TermId, TermId), Refusal> {
    match src {
        XmmSrc::Xmm(i) => Ok(read_xmm(state, i)),
        XmmSrc::Mem(opnd) => {
            let addr = explorer.address_of(state, &opnd, ins_len)?;
            let n = bytes as u8;
            if n <= 8 {
                let lo = explorer.read_memory(state, addr, n)?;
                let lo = if n < 8 {
                    explorer.terms.zext(lo, 64).unwrap_or(lo)
                } else {
                    lo
                };
                Ok((lo, explorer.constant(0, 64)))
            } else {
                let lo = explorer.read_memory(state, addr, 8)?;
                let hi = explorer.read_memory(state, addr.wrapping_add(8), n - 8)?;
                let hi = if n - 8 < 8 {
                    explorer.terms.zext(hi, 64).unwrap_or(hi)
                } else {
                    hi
                };
                Ok((lo, hi))
            }
        }
    }
}

fn write_dst(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    dst: u8,
    lo: TermId,
    hi: TermId,
    bytes: u8,
    merge: bool,
) -> Result<(), Refusal> {
    ensure_xmm(explorer, state);
    if bytes >= 16 {
        state.simd_lo[dst as usize] = lo;
        state.simd_hi[dst as usize] = hi;
        return Ok(());
    }
    if merge {
        if bytes <= 8 {
            let keep = explorer.terms.shr(state.simd_lo[dst as usize], bytes * 8);
            let keep = explorer.terms.shl(keep, bytes * 8);
            let insert = if bytes < 8 {
                let part = narrow(explorer, lo, bytes * 8)?;
                explorer.terms.zext(part, 64).unwrap_or(part)
            } else {
                lo
            };
            state.simd_lo[dst as usize] = explorer.terms.or(keep, insert);
        } else {
            state.simd_lo[dst as usize] = lo;
            let keep_hi = explorer
                .terms
                .shr(state.simd_hi[dst as usize], (bytes - 8) * 8);
            let keep_hi = explorer.terms.shl(keep_hi, (bytes - 8) * 8);
            let part = narrow(explorer, hi, (bytes - 8) * 8)?;
            let insert = explorer.terms.zext(part, 64).unwrap_or(part);
            state.simd_hi[dst as usize] = explorer.terms.or(keep_hi, insert);
        }
    } else {
        let zero = explorer.constant(0, 64);
        if bytes <= 8 {
            let insert = if bytes < 8 {
                let part = narrow(explorer, lo, bytes * 8)?;
                explorer.terms.zext(part, 64).unwrap_or(part)
            } else {
                lo
            };
            state.simd_lo[dst as usize] = insert;
            state.simd_hi[dst as usize] = zero;
        } else {
            state.simd_lo[dst as usize] = lo;
            let part = narrow(explorer, hi, (bytes - 8) * 8)?;
            state.simd_hi[dst as usize] = explorer.terms.zext(part, 64).unwrap_or(part);
        }
    }
    Ok(())
}

fn write_src_dest(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    dst: XmmSrc,
    lo: TermId,
    hi: TermId,
    bytes: u8,
    ins_len: usize,
) -> Result<(), Refusal> {
    match dst {
        XmmSrc::Xmm(i) => write_dst(explorer, state, i, lo, hi, bytes, bytes < 16),
        XmmSrc::Mem(opnd) => {
            let addr = explorer.address_of(state, &opnd, ins_len)?;
            if bytes <= 8 {
                explorer.write_memory(state, addr, bytes, lo)?;
            } else {
                explorer.write_memory(state, addr, 8, lo)?;
                explorer.write_memory(state, addr.wrapping_add(8), bytes - 8, hi)?;
            }
            Ok(())
        }
    }
}

fn packed_lanes(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    dst: u8,
    alo: TermId,
    ahi: TermId,
    blo: TermId,
    bhi: TermId,
    lane_bits: u8,
    kind: IntKind,
) -> Result<(), Refusal> {
    let lanes_per_half = 64 / lane_bits;
    let mut out_lo = explorer.constant(0, 64);
    let mut out_hi = explorer.constant(0, 64);
    for half in 0..2u8 {
        let (a_half, b_half) = if half == 0 {
            (alo, blo)
        } else {
            (ahi, bhi)
        };
        let mut acc = explorer.constant(0, 64);
        for lane in 0..lanes_per_half {
            let low = lane * lane_bits;
            let high = low + lane_bits - 1;
            let a = explorer.terms.extract(a_half, high, low).ok_or(
                Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "packed lane extract".into(),
                },
            )?;
            let b = explorer.terms.extract(b_half, high, low).ok_or(
                Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "packed lane extract".into(),
                },
            )?;
            let r = match kind {
                IntKind::Paddb | IntKind::Paddw | IntKind::Paddd => explorer.terms.add(a, b),
                IntKind::Psubb | IntKind::Psubw | IntKind::Psubd => explorer.terms.sub(a, b),
                IntKind::Pcmpeqb | IntKind::Pcmpeqd => {
                    let eq = explorer.terms.eq(a, b);
                    // Materialize all-ones or zero for the lane.
                    let ones = explorer.constant(mask(lane_bits), lane_bits);
                    let zero = explorer.constant(0, lane_bits);
                    // eq is 1-bit; select via (0 - eq) & ones in wider domain:
                    // zext eq to lane, then (0 - eq_lane) yields 0 or all-ones.
                    let eq_w = explorer.terms.zext(eq, lane_bits).unwrap_or(eq);
                    let neg = explorer.terms.sub(zero, eq_w);
                    explorer.terms.and(neg, ones)
                }
                _ => {
                    return Err(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "packed int kind".into(),
                    })
                }
            };
            let placed = explorer.terms.zext(r, 64).unwrap_or(r);
            let shifted = explorer.terms.shl(placed, low);
            acc = explorer.terms.or(acc, shifted);
        }
        if half == 0 {
            out_lo = acc;
        } else {
            out_hi = acc;
        }
    }
    state.simd_lo[dst as usize] = out_lo;
    state.simd_hi[dst as usize] = out_hi;
    Ok(())
}

fn narrow(explorer: &mut Explorer<'_>, value: TermId, width: u8) -> Result<TermId, Refusal> {
    let current = explorer.terms.width(value);
    if current == width {
        return Ok(value);
    }
    if current < width {
        return explorer.terms.zext(value, width).ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "sse narrow".into(),
        });
    }
    explorer
        .terms
        .extract(value, width - 1, 0)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "sse narrow".into(),
        })
}

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}
