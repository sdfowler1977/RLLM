//! Symbolic AVX/AVX2 integer, move, bitwise, shuffle, and permute ops.
//!
//! FP arithmetic and FP compare stay a named refusal, matching `exec_sse`.
//! Integer SIMD, blends, broadcasts, unpacks, and VEX moves execute over
//! four 64-bit quarters per ymm.
//!
//! # Wiring (orchestrator)
//!
//! `core/solve/mod.rs`: `pub(crate) mod exec_avx;`
//!
//! `core/emulation.rs` must expose `pub(crate) mod avx` so this module can
//! `use crate::application::stdio_service::emulation::avx::{...}`.
//!
//! YMM storage reuses `State.simd_lo` / `simd_hi` with length 32:
//!
//! * `ymm[n][63:0]`   = `simd_lo[n]`
//! * `ymm[n][127:64]` = `simd_hi[n]`
//! * `ymm[n][191:128]`= `simd_lo[n + 16]`
//! * `ymm[n][255:192]`= `simd_hi[n + 16]`
//!
//! `ensure_ymm` grows both vectors to 32. SSE's `ensure_xmm` (length 16)
//! stays valid: it only touches the low 128 bits. A 128-bit AVX write
//! zeros the high half (`n + 16`), matching VEX zero-extension.
//!
//! In `exec.rs`, after decoding `Op::Avx(op)`:
//! `exec_avx::step(explorer, state, op, ins_len)`.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::{TermId, Terms};
use crate::application::stdio_service::emulation::avx::{
    AvxOp, AvxWidth, BitKind, IntKind, ShiftDir, ShiftKind, VecSrc,
};

/// Execute one decoded AVX op at `state.rip`.
pub(crate) fn step(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    op: AvxOp,
    ins_len: usize,
) -> Result<Step, Refusal> {
    ensure_ymm(explorer, state);
    match op {
        AvxOp::ZeroUpper => {
            let z = explorer.constant(0, 64);
            for n in 0..16 {
                state.simd_lo[n + 16] = z;
                state.simd_hi[n + 16] = z;
            }
        }
        AvxOp::ZeroAll => {
            let z = explorer.constant(0, 64);
            for n in 0..32 {
                state.simd_lo[n] = z;
                state.simd_hi[n] = z;
            }
        }
        AvxOp::Load {
            dst,
            src1,
            src2,
            bytes,
            merge,
            width,
        } => {
            let src = read_src(explorer, state, src2, bytes, ins_len)?;
            let mut out = if merge {
                read_ymm(explorer, state, src1)
            } else {
                [explorer.constant(0, 64); 4]
            };
            if merge {
                out = merge_low(explorer, out, src, bytes)?;
            } else {
                out = take_bytes(explorer, src, bytes)?;
            }
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::Store { src, dst, bytes } => {
            let val = read_ymm(explorer, state, src);
            write_src_dest(explorer, state, dst, val, bytes, ins_len)?;
        }
        AvxOp::Movd {
            to_vec,
            vec,
            gp,
            bytes,
        } => {
            if to_vec {
                let value = explorer.read_operand(state, &gp, bytes, ins_len)?;
                let z = explorer.constant(0, 64);
                let lo = if bytes <= 4 {
                    let p = narrow(explorer, value, 32)?;
                    explorer.terms.zext(p, 64).unwrap_or(p)
                } else {
                    let w = explorer.terms.width(value);
                    if w < 64 {
                        explorer.terms.zext(value, 64).unwrap_or(value)
                    } else {
                        value
                    }
                };
                write_ymm(
                    explorer,
                    state,
                    vec,
                    [lo, z, z, z],
                    AvxWidth::Xmm,
                );
            } else {
                let q = read_ymm(explorer, state, vec);
                let value = if bytes <= 4 {
                    narrow(explorer, q[0], 32)?
                } else {
                    q[0]
                };
                explorer.write_operand(state, &gp, bytes, value, ins_len)?;
            }
        }
        AvxOp::Bitwise {
            kind,
            dst,
            src1,
            src2,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let mut out = [explorer.constant(0, 64); 4];
            for i in 0..4 {
                out[i] = match kind {
                    BitKind::And => explorer.terms.and(a[i], b[i]),
                    BitKind::Or => explorer.terms.or(a[i], b[i]),
                    BitKind::Xor => explorer.terms.xor(a[i], b[i]),
                    BitKind::Andn => {
                        let n = explorer.terms.not(a[i]);
                        explorer.terms.and(n, b[i])
                    }
                };
            }
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::PackedInt {
            kind,
            dst,
            src1,
            src2,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let n = width.bytes();
            let out = packed_int(explorer, state, a, b, kind, n)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::ShuffleD {
            dst,
            src,
            imm,
            width,
        } => {
            let s = read_src(explorer, state, src, width.bytes() as u8, ins_len)?;
            let out = vpshufd(explorer, s, imm, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::ShuffleB {
            dst,
            src1,
            src2,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let idx = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let out = vpshufb(explorer, state, a, idx, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::ShuffleLoHi {
            dst,
            src,
            imm,
            high,
            width,
        } => {
            let s = read_src(explorer, state, src, width.bytes() as u8, ins_len)?;
            let out = vpshuf_lohi(explorer, s, imm, high, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::Perm2i128 {
            dst,
            src1,
            src2,
            imm,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, 32, ins_len)?;
            let lo = select_i128(explorer, a, b, imm & 0x0f);
            let hi = select_i128(explorer, a, b, (imm >> 4) & 0x0f);
            write_ymm(
                explorer,
                state,
                dst,
                [lo[0], lo[1], hi[0], hi[1]],
                AvxWidth::Ymm,
            );
        }
        AvxOp::Permq { dst, src, imm } => {
            let s = read_src(explorer, state, src, 32, ins_len)?;
            let mut out = [explorer.constant(0, 64); 4];
            for i in 0..4 {
                out[i] = s[((imm >> (2 * i)) & 3) as usize];
            }
            write_ymm(explorer, state, dst, out, AvxWidth::Ymm);
        }
        AvxOp::Broadcast {
            dst,
            src,
            elem,
            width,
        } => {
            let s = read_src(explorer, state, src, elem, ins_len)?;
            let out = broadcast(explorer, s[0], elem, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::ShiftImm {
            kind,
            dst,
            src,
            imm,
            width,
        } => {
            let s = read_src(explorer, state, src, width.bytes() as u8, ins_len)?;
            let out = shift_imm(explorer, state, s, kind, imm, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::ShiftReg {
            kind,
            dst,
            src1,
            src2,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let out = shift_reg(explorer, state, a, b, kind, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::BlendImm {
            dst,
            src1,
            src2,
            imm,
            elem,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let out = blend_imm(explorer, a, b, imm, elem, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::BlendVb {
            dst,
            src1,
            src2,
            mask,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let m = read_ymm(explorer, state, mask);
            let out = blend_vb(explorer, state, a, b, m, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::InsertI128 {
            dst,
            src1,
            src2,
            lane,
        } => {
            let mut a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, 16, ins_len)?;
            if lane == 0 {
                a[0] = b[0];
                a[1] = b[1];
            } else {
                a[2] = b[0];
                a[3] = b[1];
            }
            write_ymm(explorer, state, dst, a, AvxWidth::Ymm);
        }
        AvxOp::ExtractI128 { dst, src, lane } => {
            let s = read_ymm(explorer, state, src);
            let pair = if lane == 0 {
                [s[0], s[1]]
            } else {
                [s[2], s[3]]
            };
            let z = explorer.constant(0, 64);
            write_src_dest(
                explorer,
                state,
                dst,
                [pair[0], pair[1], z, z],
                16,
                ins_len,
            )?;
        }
        AvxOp::Pmovzx {
            dst,
            src,
            src_elem,
            dst_elem,
            width,
        } => {
            let n_lanes = width.bytes() / dst_elem as usize;
            let src_n = (n_lanes * src_elem as usize) as u8;
            let s = read_src(explorer, state, src, src_n, ins_len)?;
            let out = pmov(explorer, state, s, src_elem, dst_elem, width, false)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::Pmovsx {
            dst,
            src,
            src_elem,
            dst_elem,
            width,
        } => {
            let n_lanes = width.bytes() / dst_elem as usize;
            let src_n = (n_lanes * src_elem as usize) as u8;
            let s = read_src(explorer, state, src, src_n, ins_len)?;
            let out = pmov(explorer, state, s, src_elem, dst_elem, width, true)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::Punpck {
            dst,
            src1,
            src2,
            elem,
            high,
            width,
        } => {
            let a = read_ymm(explorer, state, src1);
            let b = read_src(explorer, state, src2, width.bytes() as u8, ins_len)?;
            let out = punpck(explorer, state, a, b, elem, high, width)?;
            write_ymm(explorer, state, dst, out, width);
        }
        AvxOp::ScalarFp { .. }
        | AvxOp::PackedFp { .. }
        | AvxOp::CompareFp { .. } => {
            return Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX floating-point arithmetic or compare".into(),
            });
        }
        // GAP-7.5 residue item 1 added the VEX FP<->int converts to the
        // concrete emulator. The symbolic solver keeps its named refusal for
        // floating-point state; the convert family names its own class.
        AvxOp::Si2Fp { .. } | AvxOp::Fp2Si { .. } => {
            return Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX floating-point convert".into(),
            });
        }
    }
    state.rip = state.rip.wrapping_add(ins_len as u64);
    Ok(Step::Continue)
}

fn ensure_ymm(explorer: &mut Explorer<'_>, state: &mut State) {
    let z = explorer.constant(0, 64);
    while state.simd_lo.len() < 32 {
        state.simd_lo.push(z);
    }
    while state.simd_hi.len() < 32 {
        state.simd_hi.push(z);
    }
}

fn read_ymm(explorer: &mut Explorer<'_>, state: &State, n: u8) -> [TermId; 4] {
    let z = explorer.constant(0, 64);
    let i = n as usize;
    let lo = |v: &Vec<TermId>, i: usize| v.get(i).copied().unwrap_or(z);
    [
        lo(&state.simd_lo, i),
        lo(&state.simd_hi, i),
        lo(&state.simd_lo, i + 16),
        lo(&state.simd_hi, i + 16),
    ]
}

fn write_ymm(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    n: u8,
    q: [TermId; 4],
    width: AvxWidth,
) {
    ensure_ymm(explorer, state);
    let i = n as usize;
    state.simd_lo[i] = q[0];
    state.simd_hi[i] = q[1];
    match width {
        AvxWidth::Xmm => {
            let z = explorer.constant(0, 64);
            state.simd_lo[i + 16] = z;
            state.simd_hi[i + 16] = z;
        }
        AvxWidth::Ymm => {
            state.simd_lo[i + 16] = q[2];
            state.simd_hi[i + 16] = q[3];
        }
    }
}

fn read_src(
    explorer: &mut Explorer<'_>,
    state: &State,
    src: VecSrc,
    bytes: u8,
    ins_len: usize,
) -> Result<[TermId; 4], Refusal> {
    match src {
        VecSrc::Ymm(i) => Ok(read_ymm(explorer, state, i)),
        VecSrc::Mem(opnd) => {
            let addr = explorer.address_of(state, &opnd, ins_len)?;
            read_mem_ymm(explorer, state, addr, bytes)
        }
    }
}

fn read_mem_ymm(
    explorer: &mut Explorer<'_>,
    state: &State,
    addr: u64,
    bytes: u8,
) -> Result<[TermId; 4], Refusal> {
    let z = explorer.constant(0, 64);
    let mut out = [z; 4];
    let mut left = bytes;
    let mut at = addr;
    let mut qi = 0usize;
    while left > 0 && qi < 4 {
        let n = left.min(8);
        let t = explorer.read_memory(state, at, n)?;
        out[qi] = if n < 8 {
            explorer.terms.zext(t, 64).unwrap_or(t)
        } else {
            t
        };
        at = at.wrapping_add(n as u64);
        left -= n;
        qi += 1;
    }
    Ok(out)
}

fn write_src_dest(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    dst: VecSrc,
    q: [TermId; 4],
    bytes: u8,
    ins_len: usize,
) -> Result<(), Refusal> {
    match dst {
        VecSrc::Ymm(i) => {
            ensure_ymm(explorer, state);
            let cur = read_ymm(explorer, state, i);
            let merged = merge_low(explorer, cur, q, bytes)?;
            let width = if bytes >= 32 {
                AvxWidth::Ymm
            } else if bytes >= 16 {
                AvxWidth::Xmm
            } else {
                AvxWidth::Ymm
            };
            let out = if bytes >= 32 {
                q
            } else if bytes >= 16 {
                let z = explorer.constant(0, 64);
                [merged[0], merged[1], z, z]
            } else {
                [merged[0], merged[1], cur[2], cur[3]]
            };
            write_ymm(explorer, state, i, out, width);
            Ok(())
        }
        VecSrc::Mem(opnd) => {
            let addr = explorer.address_of(state, &opnd, ins_len)?;
            write_mem_ymm(explorer, state, addr, q, bytes)
        }
    }
}

fn write_mem_ymm(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    addr: u64,
    q: [TermId; 4],
    bytes: u8,
) -> Result<(), Refusal> {
    let mut left = bytes;
    let mut at = addr;
    let mut qi = 0usize;
    while left > 0 && qi < 4 {
        let n = left.min(8);
        explorer.write_memory(state, at, n, q[qi])?;
        at = at.wrapping_add(n as u64);
        left -= n;
        qi += 1;
    }
    Ok(())
}

fn take_bytes(
    explorer: &mut Explorer<'_>,
    src: [TermId; 4],
    bytes: u8,
) -> Result<[TermId; 4], Refusal> {
    let z = explorer.constant(0, 64);
    if bytes >= 32 {
        return Ok(src);
    }
    if bytes >= 16 {
        return Ok([src[0], src[1], z, z]);
    }
    if bytes >= 8 {
        return Ok([src[0], z, z, z]);
    }
    let part = narrow(explorer, src[0], bytes * 8)?;
    Ok([explorer.terms.zext(part, 64).unwrap_or(part), z, z, z])
}

fn merge_low(
    explorer: &mut Explorer<'_>,
    dst: [TermId; 4],
    src: [TermId; 4],
    bytes: u8,
) -> Result<[TermId; 4], Refusal> {
    if bytes >= 32 {
        return Ok(src);
    }
    if bytes >= 16 {
        return Ok([src[0], src[1], dst[2], dst[3]]);
    }
    if bytes >= 8 {
        return Ok([src[0], dst[1], dst[2], dst[3]]);
    }
    let keep = explorer.terms.shr(dst[0], bytes * 8);
    let keep = explorer.terms.shl(keep, bytes * 8);
    let part = narrow(explorer, src[0], bytes * 8)?;
    let insert = explorer.terms.zext(part, 64).unwrap_or(part);
    Ok([explorer.terms.or(keep, insert), dst[1], dst[2], dst[3]])
}

fn packed_int(
    explorer: &mut Explorer<'_>,
    state: &State,
    a: [TermId; 4],
    b: [TermId; 4],
    kind: IntKind,
    n: usize,
) -> Result<[TermId; 4], Refusal> {
    match kind {
        IntKind::And | IntKind::Or | IntKind::Xor | IntKind::Andn => {
            let mut out = [explorer.constant(0, 64); 4];
            let used = (n / 8).max(1).min(4);
            for i in 0..used {
                out[i] = match kind {
                    IntKind::And => explorer.terms.and(a[i], b[i]),
                    IntKind::Or => explorer.terms.or(a[i], b[i]),
                    IntKind::Xor => explorer.terms.xor(a[i], b[i]),
                    IntKind::Andn => {
                        let n = explorer.terms.not(a[i]);
                        explorer.terms.and(n, b[i])
                    }
                    _ => a[i],
                };
            }
            Ok(out)
        }
        IntKind::Addq | IntKind::Subq | IntKind::Cmpeqq | IntKind::Cmpgtq => {
            packed_lanes(explorer, state, a, b, 64, kind, n)
        }
        IntKind::Addd | IntKind::Subd | IntKind::Cmpeqd | IntKind::Cmpgtd => {
            packed_lanes(explorer, state, a, b, 32, kind, n)
        }
        IntKind::Addw | IntKind::Subw | IntKind::Cmpeqw | IntKind::Cmpgtw => {
            packed_lanes(explorer, state, a, b, 16, kind, n)
        }
        IntKind::Addb | IntKind::Subb | IntKind::Cmpeqb | IntKind::Cmpgtb => {
            packed_lanes(explorer, state, a, b, 8, kind, n)
        }
        IntKind::Haddw
        | IntKind::Haddd
        | IntKind::Haddsw
        | IntKind::Hsubw
        | IntKind::Hsubd => packed_horiz(explorer, a, b, kind, n),
    }
}

fn packed_lanes(
    explorer: &mut Explorer<'_>,
    state: &State,
    a: [TermId; 4],
    b: [TermId; 4],
    lane_bits: u8,
    kind: IntKind,
    n: usize,
) -> Result<[TermId; 4], Refusal> {
    let used = (n / 8).min(4);
    let lanes_per_q = 64 / lane_bits;
    let mut out = [explorer.constant(0, 64); 4];
    for qi in 0..used {
        let mut acc = explorer.constant(0, 64);
        for lane in 0..lanes_per_q {
            let low = lane * lane_bits;
            let high = low + lane_bits - 1;
            let av = explorer.terms.extract(a[qi], high, low).ok_or(
                Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "AVX packed lane extract".into(),
                },
            )?;
            let bv = explorer.terms.extract(b[qi], high, low).ok_or(
                Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "AVX packed lane extract".into(),
                },
            )?;
            let r = lane_op(explorer, av, bv, kind, lane_bits)?;
            let placed = explorer.terms.zext(r, 64).unwrap_or(r);
            let shifted = explorer.terms.shl(placed, low);
            acc = explorer.terms.or(acc, shifted);
        }
        out[qi] = acc;
    }
    Ok(out)
}

fn lane_op(
    explorer: &mut Explorer<'_>,
    a: TermId,
    b: TermId,
    kind: IntKind,
    lane_bits: u8,
) -> Result<TermId, Refusal> {
    Ok(match kind {
        IntKind::Addb | IntKind::Addw | IntKind::Addd | IntKind::Addq => explorer.terms.add(a, b),
        IntKind::Subb | IntKind::Subw | IntKind::Subd | IntKind::Subq => explorer.terms.sub(a, b),
        IntKind::Cmpeqb | IntKind::Cmpeqw | IntKind::Cmpeqd | IntKind::Cmpeqq => {
            let eq = explorer.terms.eq(a, b);
            ones_if(explorer, eq, lane_bits)
        }
        IntKind::Cmpgtb | IntKind::Cmpgtw | IntKind::Cmpgtd | IntKind::Cmpgtq => {
            let gt = explorer.terms.slt(b, a);
            ones_if(explorer, gt, lane_bits)
        }
        _ => {
            return Err(Refusal::UnsupportedInstruction {
                address: 0,
                class: "AVX packed int kind".into(),
            });
        }
    })
}

fn ones_if(explorer: &mut Explorer<'_>, cond: TermId, lane_bits: u8) -> TermId {
    let ones = explorer.constant(mask(lane_bits), lane_bits);
    let zero = explorer.constant(0, lane_bits);
    let eq_w = explorer.terms.zext(cond, lane_bits).unwrap_or(cond);
    let neg = explorer.terms.sub(zero, eq_w);
    explorer.terms.and(neg, ones)
}

fn mux(explorer: &mut Explorer<'_>, cond: TermId, t: TermId, f: TermId) -> TermId {
    let w = explorer.terms.width(t);
    let c = explorer.terms.zext(cond, w).unwrap_or(cond);
    let zero = explorer.constant(0, w);
    let mask = explorer.terms.sub(zero, c);
    let a = explorer.terms.and(mask, t);
    let n = explorer.terms.not(mask);
    let b = explorer.terms.and(n, f);
    explorer.terms.or(a, b)
}

fn vpshufd(
    explorer: &mut Explorer<'_>,
    s: [TermId; 4],
    imm: u8,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let lanes = match width {
        AvxWidth::Xmm => 1,
        AvxWidth::Ymm => 2,
    };
    let mut out = [explorer.constant(0, 64); 4];
    for lane in 0..lanes {
        let base = lane * 2;
        let mut dwords = [explorer.constant(0, 32); 4];
        for i in 0..4 {
            dwords[i] = dword(explorer, s, lane, i)?;
        }
        let mut picked = [explorer.constant(0, 32); 4];
        for i in 0..4 {
            picked[i] = dwords[((imm >> (2 * i)) & 3) as usize];
        }
        out[base] = concat32(explorer, picked[1], picked[0])?;
        out[base + 1] = concat32(explorer, picked[3], picked[2])?;
    }
    Ok(out)
}

fn packed_horiz(
    explorer: &mut Explorer<'_>,
    a: [TermId; 4],
    b: [TermId; 4],
    kind: IntKind,
    n: usize,
) -> Result<[TermId; 4], Refusal> {
    let lanes = n / 16;
    let mut out = [explorer.constant(0, 64); 4];
    match kind {
        IntKind::Haddd | IntKind::Hsubd => {
            let sub = matches!(kind, IntKind::Hsubd);
            for lane in 0..lanes {
                let mut s1 = [explorer.constant(0, 32); 4];
                let mut s2 = [explorer.constant(0, 32); 4];
                for i in 0..4 {
                    s1[i] = dword(explorer, a, lane, i)?;
                    s2[i] = dword(explorer, b, lane, i)?;
                }
                let r0 = horiz_addsub(explorer, s1[0], s1[1], sub);
                let r1 = horiz_addsub(explorer, s1[2], s1[3], sub);
                let r2 = horiz_addsub(explorer, s2[0], s2[1], sub);
                let r3 = horiz_addsub(explorer, s2[2], s2[3], sub);
                let base = lane * 2;
                out[base] = concat32(explorer, r1, r0)?;
                out[base + 1] = concat32(explorer, r3, r2)?;
            }
            Ok(out)
        }
        IntKind::Haddw | IntKind::Hsubw | IntKind::Haddsw => {
            let sub = matches!(kind, IntKind::Hsubw);
            let sat = matches!(kind, IntKind::Haddsw);
            for lane in 0..lanes {
                let mut s1 = [explorer.constant(0, 16); 8];
                let mut s2 = [explorer.constant(0, 16); 8];
                for i in 0..8 {
                    s1[i] = word(explorer, a, lane, i)?;
                    s2[i] = word(explorer, b, lane, i)?;
                }
                let mut r = [explorer.constant(0, 16); 8];
                for i in 0..4 {
                    r[i] = horiz_word(explorer, s1[i * 2], s1[i * 2 + 1], sub, sat)?;
                    r[i + 4] = horiz_word(explorer, s2[i * 2], s2[i * 2 + 1], sub, sat)?;
                }
                let w0 = concat16(explorer, r[1], r[0])?;
                let w1 = concat16(explorer, r[3], r[2])?;
                let w2 = concat16(explorer, r[5], r[4])?;
                let w3 = concat16(explorer, r[7], r[6])?;
                out[lane * 2] = concat32(explorer, w1, w0)?;
                out[lane * 2 + 1] = concat32(explorer, w3, w2)?;
            }
            Ok(out)
        }
        _ => Err(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX packed int kind".into(),
        }),
    }
}

fn horiz_addsub(explorer: &mut Explorer<'_>, x: TermId, y: TermId, sub: bool) -> TermId {
    if sub {
        explorer.terms.sub(x, y)
    } else {
        explorer.terms.add(x, y)
    }
}

fn horiz_word(
    explorer: &mut Explorer<'_>,
    x: TermId,
    y: TermId,
    sub: bool,
    sat: bool,
) -> Result<TermId, Refusal> {
    if sat {
        sat_add_i16(explorer, x, y)
    } else {
        Ok(horiz_addsub(explorer, x, y, sub))
    }
}

fn sat_add_i16(
    explorer: &mut Explorer<'_>,
    a: TermId,
    b: TermId,
) -> Result<TermId, Refusal> {
    let sum = explorer.terms.add(a, b);
    let sa = explorer
        .terms
        .extract(a, 15, 15)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX vphaddsw sign".into(),
        })?;
    let sb = explorer
        .terms
        .extract(b, 15, 15)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX vphaddsw sign".into(),
        })?;
    let ss = explorer
        .terms
        .extract(sum, 15, 15)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX vphaddsw sign".into(),
        })?;
    let same = explorer.terms.eq(sa, sb);
    let changed = explorer.terms.xor(sa, ss);
    let overflow = explorer.terms.and(same, changed);
    let pos = explorer.constant(0x7fff, 16);
    let neg = explorer.constant(0x8000, 16);
    let sat = mux(explorer, sa, neg, pos);
    Ok(mux(explorer, overflow, sat, sum))
}

fn word(
    explorer: &mut Explorer<'_>,
    s: [TermId; 4],
    lane: usize,
    i: usize,
) -> Result<TermId, Refusal> {
    let q = s[lane * 2 + i / 4];
    let low = ((i % 4) * 16) as u8;
    explorer
        .terms
        .extract(q, low + 15, low)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX word extract".into(),
        })
}

fn concat16(explorer: &mut Explorer<'_>, hi: TermId, lo: TermId) -> Result<TermId, Refusal> {
    explorer
        .terms
        .concat(hi, lo)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX concat".into(),
        })
}

fn dword(
    explorer: &mut Explorer<'_>,
    s: [TermId; 4],
    lane: usize,
    i: usize,
) -> Result<TermId, Refusal> {
    let q = s[lane * 2 + i / 2];
    let low = if i % 2 == 0 { 0 } else { 32 };
    explorer
        .terms
        .extract(q, low + 31, low)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX dword extract".into(),
        })
}

fn concat32(explorer: &mut Explorer<'_>, hi: TermId, lo: TermId) -> Result<TermId, Refusal> {
    explorer
        .terms
        .concat(hi, lo)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX concat".into(),
        })
}

fn vpshufb(
    explorer: &mut Explorer<'_>,
    state: &State,
    a: [TermId; 4],
    idx: [TermId; 4],
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let n = width.bytes();
    let mut out = [explorer.constant(0, 64); 4];
    for byte_i in 0..n {
        let qi = byte_i / 8;
        let bo = ((byte_i % 8) * 8) as u8;
        let control = explorer
            .terms
            .extract(idx[qi], bo + 7, bo)
            .ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX vpshufb control".into(),
            })?;
        let high = explorer
            .terms
            .extract(control, 7, 7)
            .ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX vpshufb high bit".into(),
            })?;
        let index = explorer
            .terms
            .extract(control, 3, 0)
            .ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX vpshufb index".into(),
            })?;
        let lane = byte_i / 16;
        let mut picked = explorer.constant(0, 8);
        for j in 0..16u8 {
            let jterm = explorer.constant(j as u64, 4);
            let eq = explorer.terms.eq(index, jterm);
            let src_byte = byte_at(explorer, a, lane * 16 + j as usize)?;
            picked = mux(explorer, eq, src_byte, picked);
        }
        let zero = explorer.constant(0, 8);
        let val = mux(explorer, high, zero, picked);
        let placed = explorer.terms.zext(val, 64).unwrap_or(val);
        let shifted = explorer.terms.shl(placed, bo);
        out[qi] = explorer.terms.or(out[qi], shifted);
    }
    Ok(out)
}

fn byte_at(explorer: &mut Explorer<'_>, q: [TermId; 4], i: usize) -> Result<TermId, Refusal> {
    let term = q[i / 8];
    let low = ((i % 8) * 8) as u8;
    explorer
        .terms
        .extract(term, low + 7, low)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX byte extract".into(),
        })
}

fn vpshuf_lohi(
    explorer: &mut Explorer<'_>,
    s: [TermId; 4],
    imm: u8,
    high: bool,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let lanes = match width {
        AvxWidth::Xmm => 1,
        AvxWidth::Ymm => 2,
    };
    let mut out = s;
    for lane in 0..lanes {
        let q = if high {
            s[lane * 2 + 1]
        } else {
            s[lane * 2]
        };
        let mut words = [explorer.constant(0, 16); 4];
        for i in 0..4u8 {
            words[i as usize] = explorer
                .terms
                .extract(q, i * 16 + 15, i * 16)
                .ok_or(Refusal::UnsupportedInstruction {
                    address: 0,
                    class: "AVX word extract".into(),
                })?;
        }
        let mut acc = explorer.constant(0, 64);
        for i in 0..4u8 {
            let sel = (imm >> (2 * i)) & 3;
            let placed = explorer.terms.zext(words[sel as usize], 64).unwrap_or(words[sel as usize]);
            let shifted = explorer.terms.shl(placed, i * 16);
            acc = explorer.terms.or(acc, shifted);
        }
        if high {
            out[lane * 2 + 1] = acc;
        } else {
            out[lane * 2] = acc;
        }
    }
    Ok(out)
}

fn select_i128(explorer: &mut Explorer<'_>, a: [TermId; 4], b: [TermId; 4], sel: u8) -> [TermId; 2] {
    let z = explorer.constant(0, 64);
    if sel & 0x08 != 0 {
        return [z, z];
    }
    match sel & 3 {
        0 => [a[0], a[1]],
        1 => [a[2], a[3]],
        2 => [b[0], b[1]],
        _ => [b[2], b[3]],
    }
}

fn broadcast(
    explorer: &mut Explorer<'_>,
    src0: TermId,
    elem: u8,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let bits = elem * 8;
    let piece = narrow(explorer, src0, bits)?;
    let z = explorer.constant(0, 64);
    let mut q = [z; 4];
    let used = width.bytes() / 8;
    for qi in 0..used {
        let mut acc = z;
        let mut off = 0u8;
        while off + bits <= 64 {
            let placed = explorer.terms.zext(piece, 64).unwrap_or(piece);
            let shifted = explorer.terms.shl(placed, off);
            acc = explorer.terms.or(acc, shifted);
            off += bits;
        }
        q[qi] = acc;
    }
    Ok(q)
}

fn shift_imm(
    explorer: &mut Explorer<'_>,
    state: &State,
    s: [TermId; 4],
    kind: ShiftKind,
    imm: u8,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    match kind {
        ShiftKind::Dq { left } => shift_dq(explorer, s, imm as usize, left, width),
        ShiftKind::Elem { dir, lane, .. } => {
            let n = width.bytes();
            packed_shift_const(explorer, state, s, dir, lane, imm as u64, n)
        }
    }
}

fn shift_reg(
    explorer: &mut Explorer<'_>,
    state: &State,
    a: [TermId; 4],
    b: [TermId; 4],
    kind: ShiftKind,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    match kind {
        ShiftKind::Dq { left } => {
            let amt = explorer.known_value(b[0]).unwrap_or(u64::MAX);
            shift_dq(explorer, a, amt as usize, left, width)
        }
        ShiftKind::Elem {
            dir,
            lane,
            per_lane,
        } => {
            let n = width.bytes();
            if per_lane {
                packed_shift_var(explorer, state, a, b, dir, lane, n)
            } else {
                packed_shift_term(explorer, state, a, b[0], dir, lane, n)
            }
        }
    }
}

fn shift_dq(
    explorer: &mut Explorer<'_>,
    s: [TermId; 4],
    amt: usize,
    left: bool,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let lanes = match width {
        AvxWidth::Xmm => 1,
        AvxWidth::Ymm => 2,
    };
    let z = explorer.constant(0, 64);
    let mut out = [z; 4];
    if amt >= 16 {
        return Ok(out);
    }
    let bits = (amt * 8) as u8;
    for lane in 0..lanes {
        let lo = s[lane * 2];
        let hi = s[lane * 2 + 1];
        if left {
            if bits == 0 {
                out[lane * 2] = lo;
                out[lane * 2 + 1] = hi;
            } else if bits < 64 {
                let lo_s = explorer.terms.shl(lo, bits);
                let spill = explorer.terms.shr(lo, 64 - bits);
                let hi_shl = explorer.terms.shl(hi, bits);
                let hi_s = explorer.terms.or(hi_shl, spill);
                out[lane * 2] = lo_s;
                out[lane * 2 + 1] = hi_s;
            } else {
                let b = bits - 64;
                out[lane * 2] = z;
                out[lane * 2 + 1] = explorer.terms.shl(lo, b);
            }
        } else if bits == 0 {
            out[lane * 2] = lo;
            out[lane * 2 + 1] = hi;
        } else if bits < 64 {
            let hi_s = explorer.terms.shr(hi, bits);
            let spill = explorer.terms.shl(hi, 64 - bits);
            let lo_shr = explorer.terms.shr(lo, bits);
            let lo_s = explorer.terms.or(lo_shr, spill);
            out[lane * 2] = lo_s;
            out[lane * 2 + 1] = hi_s;
        } else {
            let b = bits - 64;
            out[lane * 2] = explorer.terms.shr(hi, b);
            out[lane * 2 + 1] = z;
        }
    }
    Ok(out)
}

fn packed_shift_const(
    explorer: &mut Explorer<'_>,
    state: &State,
    s: [TermId; 4],
    dir: ShiftDir,
    lane: u8,
    count: u64,
    n: usize,
) -> Result<[TermId; 4], Refusal> {
    let bits = (lane as u32) * 8;
    packed_lanes_shift(
        explorer,
        state,
        s,
        lane * 8,
        n,
        |ex, v, _| Ok(shift_const(ex, v, dir, count, bits)),
    )
}

fn packed_shift_term(
    explorer: &mut Explorer<'_>,
    state: &State,
    s: [TermId; 4],
    count: TermId,
    dir: ShiftDir,
    lane: u8,
    n: usize,
) -> Result<[TermId; 4], Refusal> {
    let bits = lane * 8;
    packed_lanes_shift(explorer, state, s, bits, n, |ex, v, _| {
        Ok(shift_symbolic(ex, v, count, dir, bits))
    })
}

fn packed_shift_var(
    explorer: &mut Explorer<'_>,
    state: &State,
    s: [TermId; 4],
    c: [TermId; 4],
    dir: ShiftDir,
    lane: u8,
    n: usize,
) -> Result<[TermId; 4], Refusal> {
    let bits = lane * 8;
    packed_lanes_shift(explorer, state, s, bits, n, |ex, v, loc| {
        let qi = loc.0;
        let low = loc.1;
        let high = low + bits - 1;
        let cnt = ex
            .terms
            .extract(c[qi], high, low)
            .ok_or(Refusal::UnsupportedInstruction {
                address: 0,
                class: "AVX shift count extract".into(),
            })?;
        Ok(shift_symbolic(ex, v, cnt, dir, bits))
    })
}

fn packed_lanes_shift<F>(
    explorer: &mut Explorer<'_>,
    state: &State,
    s: [TermId; 4],
    lane_bits: u8,
    n: usize,
    mut f: F,
) -> Result<[TermId; 4], Refusal>
where
    F: FnMut(&mut Explorer<'_>, TermId, (usize, u8)) -> Result<TermId, Refusal>,
{
    let _ = state;
    let used = (n / 8).min(4);
    let lanes_per_q = 64 / lane_bits;
    let mut out = [explorer.constant(0, 64); 4];
    for qi in 0..used {
        let mut acc = explorer.constant(0, 64);
        for lane in 0..lanes_per_q {
            let low = lane * lane_bits;
            let high = low + lane_bits - 1;
            let v = explorer.terms.extract(s[qi], high, low).ok_or(
                Refusal::UnsupportedInstruction {
                    address: 0,
                    class: "AVX shift lane extract".into(),
                },
            )?;
            let r = f(explorer, v, (qi, low))?;
            let placed = explorer.terms.zext(r, 64).unwrap_or(r);
            let shifted = explorer.terms.shl(placed, low);
            acc = explorer.terms.or(acc, shifted);
        }
        out[qi] = acc;
    }
    Ok(out)
}

fn shift_const(
    explorer: &mut Explorer<'_>,
    v: TermId,
    dir: ShiftDir,
    count: u64,
    bits: u32,
) -> TermId {
    if count >= bits as u64 {
        return match dir {
            ShiftDir::Arith => {
                let fallback = explorer.constant(0, 1);
                let sign = explorer
                    .terms
                    .extract(v, bits as u8 - 1, bits as u8 - 1)
                    .unwrap_or(fallback);
                let w = explorer.terms.width(v);
                let z = explorer.constant(0, w);
                let ext = explorer.terms.zext(sign, w).unwrap_or(sign);
                explorer.terms.sub(z, ext)
            }
            _ => {
                let w = explorer.terms.width(v);
                explorer.constant(0, w)
            }
        };
    }
    let c = count as u8;
    match dir {
        ShiftDir::Left => explorer.terms.shl(v, c),
        ShiftDir::Right => explorer.terms.shr(v, c),
        ShiftDir::Arith => explorer.terms.sar(v, c),
    }
}

fn shift_symbolic(
    explorer: &mut Explorer<'_>,
    v: TermId,
    count: TermId,
    dir: ShiftDir,
    bits: u8,
) -> TermId {
    let w = explorer.terms.width(v);
    let mut acc = explorer.constant(0, w);
    let cw = explorer.terms.width(count);
    for c in 0..bits {
        let cterm = explorer.constant(c as u64, cw);
        let eq = explorer.terms.eq(count, cterm);
        let shifted = match dir {
            ShiftDir::Left => explorer.terms.shl(v, c),
            ShiftDir::Right => explorer.terms.shr(v, c),
            ShiftDir::Arith => explorer.terms.sar(v, c),
        };
        acc = mux(explorer, eq, shifted, acc);
    }
    if dir == ShiftDir::Arith {
        let fallback = explorer.constant(0, 1);
        let sign = explorer
            .terms
            .extract(v, bits - 1, bits - 1)
            .unwrap_or(fallback);
        let z = explorer.constant(0, w);
        let ext = explorer.terms.zext(sign, w).unwrap_or(sign);
        let fill = explorer.terms.sub(z, ext);
        let bound = explorer.constant(bits as u64, cw);
        let lt = explorer.terms.ult(count, bound);
        mux(explorer, lt, acc, fill)
    } else {
        acc
    }
}

fn blend_imm(
    explorer: &mut Explorer<'_>,
    a: [TermId; 4],
    b: [TermId; 4],
    imm: u8,
    elem: u8,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let n = width.bytes();
    let e = elem as usize;
    let mut out = [explorer.constant(0, 64); 4];
    for i in 0..(n / e) {
        let bit = if elem == 2 {
            (imm >> (i % 8)) & 1
        } else {
            (imm >> i) & 1
        };
        let src = if bit != 0 { b } else { a };
        let off = i * e;
        let qi = off / 8;
        let bo = ((off % 8) * 8) as u8;
        let bits = (e * 8) as u8;
        let piece = explorer
            .terms
            .extract(src[qi], bo + bits - 1, bo)
            .ok_or(Refusal::UnsupportedInstruction {
                address: 0,
                class: "AVX blend extract".into(),
            })?;
        let placed = explorer.terms.zext(piece, 64).unwrap_or(piece);
        let shifted = explorer.terms.shl(placed, bo);
        out[qi] = explorer.terms.or(out[qi], shifted);
    }
    Ok(out)
}

fn blend_vb(
    explorer: &mut Explorer<'_>,
    state: &State,
    a: [TermId; 4],
    b: [TermId; 4],
    m: [TermId; 4],
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let n = width.bytes();
    let mut out = [explorer.constant(0, 64); 4];
    for i in 0..n {
        let qi = i / 8;
        let bo = ((i % 8) * 8) as u8;
        let av = byte_at(explorer, a, i)?;
        let bv = byte_at(explorer, b, i)?;
        let sign = explorer
            .terms
            .extract(m[qi], bo + 7, bo + 7)
            .ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX blendv sign".into(),
            })?;
        let val = mux(explorer, sign, bv, av);
        let placed = explorer.terms.zext(val, 64).unwrap_or(val);
        let shifted = explorer.terms.shl(placed, bo);
        out[qi] = explorer.terms.or(out[qi], shifted);
    }
    Ok(out)
}

fn pmov(
    explorer: &mut Explorer<'_>,
    state: &State,
    s: [TermId; 4],
    src_elem: u8,
    dst_elem: u8,
    width: AvxWidth,
    signed: bool,
) -> Result<[TermId; 4], Refusal> {
    let n_lanes = width.bytes() / dst_elem as usize;
    let mut out = [explorer.constant(0, 64); 4];
    for i in 0..n_lanes {
        let src_off = i * src_elem as usize;
        let src_qi = src_off / 8;
        let src_bo = ((src_off % 8) * 8) as u8;
        let src_bits = src_elem * 8;
        let raw = explorer
            .terms
            .extract(s[src_qi], src_bo + src_bits - 1, src_bo)
            .ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "AVX pmov extract".into(),
            })?;
        let dst_bits = dst_elem * 8;
        let ext = if signed {
            explorer.terms.sext(raw, dst_bits).unwrap_or(raw)
        } else {
            explorer.terms.zext(raw, dst_bits).unwrap_or(raw)
        };
        let dst_off = i * dst_elem as usize;
        let dst_qi = dst_off / 8;
        let dst_bo = ((dst_off % 8) * 8) as u8;
        let placed = explorer.terms.zext(ext, 64).unwrap_or(ext);
        let shifted = explorer.terms.shl(placed, dst_bo);
        out[dst_qi] = explorer.terms.or(out[dst_qi], shifted);
    }
    Ok(out)
}

fn punpck(
    explorer: &mut Explorer<'_>,
    state: &State,
    a: [TermId; 4],
    b: [TermId; 4],
    elem: u8,
    high: bool,
    width: AvxWidth,
) -> Result<[TermId; 4], Refusal> {
    let n = width.bytes();
    let e = elem as usize;
    let mut out = [explorer.constant(0, 64); 4];
    for lane in 0..(n / 16) {
        let start = if high { 8 } else { 0 };
        let pairs = 8 / e;
        let mut dst_off = lane * 16;
        for i in 0..pairs {
            let src_off = lane * 16 + start + i * e;
            let av = extract_bytes(explorer, a, src_off, e)?;
            let bv = extract_bytes(explorer, b, src_off, e)?;
            insert_bytes(explorer, &mut out, dst_off, e, av)?;
            dst_off += e;
            insert_bytes(explorer, &mut out, dst_off, e, bv)?;
            dst_off += e;
        }
    }
    let _ = state;
    Ok(out)
}

fn extract_bytes(
    explorer: &mut Explorer<'_>,
    q: [TermId; 4],
    off: usize,
    n: usize,
) -> Result<TermId, Refusal> {
    let qi = off / 8;
    let bo = ((off % 8) * 8) as u8;
    let bits = (n * 8) as u8;
    explorer
        .terms
        .extract(q[qi], bo + bits - 1, bo)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX unpack extract".into(),
        })
}

fn insert_bytes(
    explorer: &mut Explorer<'_>,
    q: &mut [TermId; 4],
    off: usize,
    n: usize,
    v: TermId,
) -> Result<(), Refusal> {
    let qi = off / 8;
    let bo = ((off % 8) * 8) as u8;
    let placed = explorer.terms.zext(v, 64).unwrap_or(v);
    let shifted = explorer.terms.shl(placed, bo);
    q[qi] = explorer.terms.or(q[qi], shifted);
    let _ = n;
    Ok(())
}

fn narrow(explorer: &mut Explorer<'_>, value: TermId, width: u8) -> Result<TermId, Refusal> {
    let current = explorer.terms.width(value);
    if current == width {
        return Ok(value);
    }
    if current < width {
        return explorer.terms.zext(value, width).ok_or(
            Refusal::UnsupportedInstruction {
                address: 0,
                class: "AVX narrow".into(),
            },
        );
    }
    explorer
        .terms
        .extract(value, width - 1, 0)
        .ok_or(Refusal::UnsupportedInstruction {
            address: 0,
            class: "AVX narrow".into(),
        })
}

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// Bit-exact packed XOR of four 64-bit quarters. Tests and the parent
/// can use this without an image.
pub(crate) fn xor_quarters(terms: &mut Terms, a: [TermId; 4], b: [TermId; 4]) -> [TermId; 4] {
    [
        terms.xor(a[0], b[0]),
        terms.xor(a[1], b[1]),
        terms.xor(a[2], b[2]),
        terms.xor(a[3], b[3]),
    ]
}

/// Bit-exact packed add of `lane_bits`-wide lanes across one 64-bit quarter.
pub(crate) fn add_lanes_quarter(
    terms: &mut Terms,
    a: TermId,
    b: TermId,
    lane_bits: u8,
) -> Option<TermId> {
    let lanes = 64 / lane_bits;
    let mut acc = terms.constant(0, 64)?;
    for lane in 0..lanes {
        let low = lane * lane_bits;
        let high = low + lane_bits - 1;
        let av = terms.extract(a, high, low)?;
        let bv = terms.extract(b, high, low)?;
        let r = terms.add(av, bv);
        let placed = terms.zext(r, 64)?;
        let shifted = terms.shl(placed, low);
        acc = terms.or(acc, shifted);
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::terms::Terms;

    #[test]
    fn xor_quarters_is_bit_exact() {
        let mut t = Terms::new();
        let a = [
            t.constant(0x1111_1111_1111_1111, 64).unwrap(),
            t.constant(0x2222_2222_2222_2222, 64).unwrap(),
            t.constant(0x3333_3333_3333_3333, 64).unwrap(),
            t.constant(0x4444_4444_4444_4444, 64).unwrap(),
        ];
        let b = [
            t.constant(0xeeee_eeee_eeee_eeee, 64).unwrap(),
            t.constant(0xdddd_dddd_dddd_dddd, 64).unwrap(),
            t.constant(0xcccc_cccc_cccc_cccc, 64).unwrap(),
            t.constant(0xbbbb_bbbb_bbbb_bbbb, 64).unwrap(),
        ];
        let r = xor_quarters(&mut t, a, b);
        assert_eq!(t.evaluate(r[0], &[]), Some(0xffff_ffff_ffff_ffff));
        assert_eq!(t.evaluate(r[1], &[]), Some(0xffff_ffff_ffff_ffff));
        assert_eq!(t.evaluate(r[2], &[]), Some(0xffff_ffff_ffff_ffff));
        assert_eq!(t.evaluate(r[3], &[]), Some(0xffff_ffff_ffff_ffff));
    }

    #[test]
    fn add_dwords_quarter_is_bit_exact() {
        let mut t = Terms::new();
        let a = t.constant(0x0000_0002_0000_0001, 64).unwrap();
        let b = t.constant(0x0000_0003_0000_0004, 64).unwrap();
        let r = add_lanes_quarter(&mut t, a, b, 32).unwrap();
        assert_eq!(t.evaluate(r, &[]), Some(0x0000_0005_0000_0005));
    }

    #[test]
    fn add_bytes_wraps() {
        let mut t = Terms::new();
        let a = t.constant(0x0101_0101_0101_01ff, 64).unwrap();
        let b = t.constant(0x0101_0101_0101_0102, 64).unwrap();
        let r = add_lanes_quarter(&mut t, a, b, 8).unwrap();
        assert_eq!(t.evaluate(r, &[]), Some(0x0202_0202_0202_0201));
    }
}
