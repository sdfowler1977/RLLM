//! Symbolic SVE stepping for the path solver.
//!
//! Mirrors `core/emulation/sve.rs` over the bit-vector domain in
//! `terms.rs`. Integer, predicate, while, contiguous memory, and
//! VL-derived GP ops execute as terms. Floating-point lanes run only
//! when every operand is concrete (IEEE bits as constants); a symbolic
//! FP operand is a named refusal. Integer `mul` with two symbolic
//! operands is a named refusal; a concrete operand expands to
//! shift-and-add, matching the solver's missing multiply operator.
//!
//! Z registers at VL=128 occupy `State::simd_lo`/`simd_hi` so they
//! overlap NEON. Predicates and any VL above 128 bits live in `SveSym`.
//!
//! # Wiring (orchestrator)
//!
//! `core/solve/mod.rs`: `pub(crate) mod exec_sve;`
//!
//! `core/emulation.rs` already has `pub(crate) mod sve`. Optionally re-export
//! `SveOp`, `SveState`, `try_decode`, `execute`, `SveGpr`, `SveMem`,
//! `CallbackMem`, `SveError`, `ElemSize`.
//!
//! Keep `SveSym` beside `State` on the walk (it is `Clone`), built with
//! `SveSym::default_vl`. Do not pass `&mut state.sve` together with
//! `&mut state` — `try_step(explorer, state, &mut sve)`. If `State` later
//! owns the file, fold the third argument into `try_step` so it projects
//! `sve` internally. In `exec_aarch64::execute`, before integer decode:
//! `if let Some(s) = exec_sve::try_step(explorer, state, sve)? { return Ok(s); }`.
//! Unmodelled SVE becomes `Refusal::UnsupportedInstruction` with `class`
//! equal to the ARM mnemonic.
//!
//! Concrete `aarch64::Machine`: `sve: SveState` (VL=128) or `Option<SveState>`.
//! After fetching a word, `sve::try_decode(word)`: `Some(Ok(op))` →
//! `sve::execute` with `SveGpr { x: &mut self.x, sp: &mut self.sp, nzcv }`
//! packed from N/Z/C/V (`Machine::nzcv` / unpack), and a `SveMem` over
//! `self.mem`; sync `z0..z31` low 16 bytes with `vreg`. `Some(Err(e))` →
//! named `Stop::Unsupported`. `None` → existing A64 decode.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::TermId;
use crate::application::stdio_service::emulation::sve::{
    fp_lane_bits, pred_count, try_decode, CmpKind, ElemSize, FpBin, IndexSrc, IntBin, MemOff,
    PredLog, ReduceKind, SveError, SveOp, DEFAULT_VL_BYTES,
};

/// Symbolic SVE file: predicates and Z bits above the low 128.
#[derive(Clone)]
pub(crate) struct SveSym {
    pub vl_bytes: usize,
    /// `p0..p15`, each a 64-bit term (low `vl_bytes` bits are PL).
    /// VL bytes > 64 uses further chunks in `p_ext`.
    p: Vec<TermId>,
    p_ext: Vec<Vec<TermId>>,
    /// Extra 64-bit chunks of each Z after `simd_lo`/`simd_hi`.
    z_ext: Vec<Vec<TermId>>,
}

impl SveSym {
    /// Zeroed SVE file at `vl_bytes` (multiple of 16, 16..=256).
    pub(crate) fn new(explorer: &mut Explorer<'_>, vl_bytes: usize) -> Result<SveSym, Refusal> {
        if vl_bytes < 16 || vl_bytes > 256 || vl_bytes % 16 != 0 {
            return Err(Refusal::UnsupportedInstruction {
                address: 0,
                class: "sve vl".into(),
            });
        }
        let zero64 = explorer.constant(0, 64);
        let extra_z = extra_z_chunks(vl_bytes);
        let extra_p = extra_p_chunks(vl_bytes);
        Ok(SveSym {
            vl_bytes,
            p: vec![zero64; 16],
            p_ext: (0..16).map(|_| vec![zero64; extra_p]).collect(),
            z_ext: (0..32).map(|_| vec![zero64; extra_z]).collect(),
        })
    }

    /// Default VL = 128 bits.
    pub(crate) fn default_vl(explorer: &mut Explorer<'_>) -> SveSym {
        match SveSym::new(explorer, DEFAULT_VL_BYTES) {
            Ok(s) => s,
            Err(_) => {
                let z = explorer.constant(0, 64);
                SveSym {
                    vl_bytes: DEFAULT_VL_BYTES,
                    p: vec![z; 16],
                    p_ext: vec![Vec::new(); 16],
                    z_ext: vec![Vec::new(); 32],
                }
            }
        }
    }
}

fn extra_z_chunks(vl_bytes: usize) -> usize {
    (vl_bytes / 8).saturating_sub(2)
}

fn extra_p_chunks(vl_bytes: usize) -> usize {
    if vl_bytes > 64 {
        (vl_bytes - 1) / 64
    } else {
        0
    }
}

/// Fetch, decode, and execute one SVE instruction at `state.rip`.
/// `Ok(None)` means the word is not SVE.
pub(crate) fn try_step(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
) -> Result<Option<Step>, Refusal> {
    let pc = state.rip;
    let word = fetch_u32(explorer, state, pc)?;
    match try_decode(word) {
        None => Ok(None),
        Some(Err(SveError::Unmodelled { instruction })) => Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: instruction.to_string(),
        }),
        Some(Err(other)) => Err(Refusal::UnsupportedInstruction {
            address: pc,
            class: other.to_string(),
        }),
        Some(Ok(op)) => {
            step(explorer, state, sve, op)?;
            Ok(Some(Step::Continue))
        }
    }
}

/// Execute one decoded SVE op and advance `state.rip` by 4.
pub(crate) fn step(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    op: SveOp,
) -> Result<Step, Refusal> {
    ensure_z(explorer, state);
    ensure_sve(explorer, sve);
    let pc = state.rip;
    match op {
        SveOp::Ptrue { pd, elem, pattern } => {
            exec_ptrue(explorer, sve, pd, elem, pattern)?;
        }
        SveOp::While {
            pd,
            elem,
            rn,
            rm,
            sf,
            unsigned,
            eq,
        } => {
            exec_while(explorer, state, sve, pd, elem, rn, rm, sf, unsigned, eq, pc)?;
        }
        SveOp::Ld1 {
            zt,
            pg,
            rn,
            elem,
            offset,
        } => {
            exec_ld1(explorer, state, sve, zt, pg, rn, elem, offset, pc)?;
        }
        SveOp::St1 {
            zt,
            pg,
            rn,
            elem,
            offset,
        } => {
            exec_st1(explorer, state, sve, zt, pg, rn, elem, offset, pc)?;
        }
        SveOp::IntArith {
            kind,
            zd,
            zn,
            zm,
            pg,
            elem,
        } => {
            exec_int(explorer, state, sve, kind, zd, zn, zm, pg, elem, pc)?;
        }
        SveOp::MulImm { zd, imm, elem } => {
            exec_mul_imm(explorer, state, sve, zd, imm, elem, pc)?;
        }
        SveOp::FpArith {
            kind,
            zd,
            zn,
            zm,
            pg,
            elem,
        } => {
            exec_fp(explorer, state, sve, kind, zd, zn, zm, pg, elem, pc)?;
        }
        SveOp::Fmla {
            zd,
            zn,
            zm,
            pg,
            elem,
        } => {
            exec_fmla(explorer, state, sve, zd, zn, zm, pg, elem, pc)?;
        }
        SveOp::Sel {
            zd,
            pg,
            zn,
            zm,
            elem,
        } => {
            exec_sel(explorer, state, sve, zd, pg, zn, zm, elem, pc)?;
        }
        SveOp::DupGp { zd, rn, elem } => {
            exec_dup_gp(explorer, state, sve, zd, rn, elem, pc)?;
        }
        SveOp::DupImm { zd, imm, elem } => {
            exec_dup_imm(explorer, state, sve, zd, imm, elem, pc)?;
        }
        SveOp::CpyGp {
            zd,
            pg,
            rn,
            elem,
            zeroing,
        } => {
            exec_cpy_gp(explorer, state, sve, zd, pg, rn, elem, zeroing, pc)?;
        }
        SveOp::CpyImm {
            zd,
            pg,
            imm,
            elem,
            zeroing,
        } => {
            exec_cpy_imm(explorer, state, sve, zd, pg, imm, elem, zeroing, pc)?;
        }
        SveOp::Index {
            zd,
            elem,
            start,
            step,
        } => {
            exec_index(explorer, state, sve, zd, elem, start, step, pc)?;
        }
        SveOp::IncCnt {
            rd,
            elem,
            pattern,
            mul,
            count_only,
        } => {
            let n = pred_count(pattern, sve.vl_bytes, elem.bytes()) as u64;
            let delta = n.wrapping_mul(mul as u64);
            let k = explorer.constant(delta, 64);
            if count_only {
                write_gp(explorer, state, rd, false, k)?;
            } else {
                let cur = read_gp(explorer, state, rd, false);
                let sum = explorer.terms.add(cur, k);
                write_gp(explorer, state, rd, false, sum)?;
            }
        }
        SveOp::AddVl {
            rd,
            rn,
            imm,
            pred_len,
        } => {
            let step = if pred_len {
                sve.vl_bytes / 8
            } else {
                sve.vl_bytes
            };
            let off = (imm as i64).wrapping_mul(step as i64) as u64;
            let base = read_gp(explorer, state, rn, true);
            let k = explorer.constant(off, 64);
            let sum = explorer.terms.add(base, k);
            write_gp(explorer, state, rd, true, sum)?;
        }
        SveOp::RdVl { rd, imm } => {
            let v = (imm as i64).wrapping_mul(sve.vl_bytes as i64) as u64;
            let t = explorer.constant(v, 64);
            write_gp(explorer, state, rd, false, t)?;
        }
        SveOp::Cmp {
            pd,
            pg,
            zn,
            zm,
            elem,
            kind,
        } => {
            exec_cmp(explorer, state, sve, pd, pg, zn, zm, elem, kind, pc)?;
        }
        SveOp::Reduce {
            zd,
            pg,
            zn,
            elem,
            kind,
        } => {
            exec_reduce(explorer, state, sve, zd, pg, zn, elem, kind, pc)?;
        }
        SveOp::PredLogic {
            kind,
            pd,
            pg,
            pn,
            pm,
        } => {
            exec_pred_logic(explorer, sve, kind, pd, pg, pn, pm)?;
        }
        SveOp::Ptest { pg, pn } => {
            exec_ptest(explorer, state, sve, pg, pn, pc)?;
        }
        SveOp::Cntp { rd, pg, pn, elem } => {
            exec_cntp(explorer, state, sve, rd, pg, pn, elem, pc)?;
        }
        SveOp::DupElem {
            zd,
            zn,
            elem,
            index,
        } => {
            exec_dup_elem(explorer, state, sve, zd, zn, elem, index, pc)?;
        }
        SveOp::Dupm { zd, imm, elem } => {
            let nbytes = elem.bytes();
            let lanes = sve.vl_bytes / nbytes;
            let mut dst = z_chunks(explorer, state, sve, zd);
            let k = explorer.constant(imm, (nbytes * 8) as u8);
            for lane in 0..lanes {
                insert_lane(explorer, &mut dst, lane, nbytes, k, pc)?;
            }
            write_z_chunks(state, sve, zd, dst);
        }
    }
    state.rip = pc.wrapping_add(4);
    Ok(Step::Continue)
}

fn fetch_u32(explorer: &mut Explorer<'_>, state: &State, addr: u64) -> Result<u32, Refusal> {
    let mut bytes = [0u8; 4];
    for i in 0..4 {
        let term = explorer.read_byte(state, addr + i as u64)?;
        let value = explorer
            .known_value(term)
            .ok_or(Refusal::SymbolicAddress { address: addr })?;
        bytes[i] = value as u8;
    }
    Ok(u32::from_le_bytes(bytes))
}

fn refuse(address: u64, class: &str) -> Refusal {
    Refusal::UnsupportedInstruction {
        address,
        class: class.into(),
    }
}

fn ensure_z(explorer: &mut Explorer<'_>, state: &mut State) {
    let z = explorer.constant(0, 64);
    while state.simd_lo.len() < 32 {
        state.simd_lo.push(z);
        state.simd_hi.push(z);
    }
}

fn ensure_sve(explorer: &mut Explorer<'_>, sve: &mut SveSym) {
    let z = explorer.constant(0, 64);
    let extra_z = extra_z_chunks(sve.vl_bytes);
    let extra_p = extra_p_chunks(sve.vl_bytes);
    while sve.p.len() < 16 {
        sve.p.push(z);
        sve.p_ext.push(vec![z; extra_p]);
    }
    while sve.z_ext.len() < 32 {
        sve.z_ext.push(vec![z; extra_z]);
    }
    for ext in &mut sve.p_ext {
        while ext.len() < extra_p {
            ext.push(z);
        }
    }
    for ext in &mut sve.z_ext {
        while ext.len() < extra_z {
            ext.push(z);
        }
    }
}

fn read_gp(explorer: &mut Explorer<'_>, state: &State, n: u8, sp_ok: bool) -> TermId {
    if n == 31 {
        if sp_ok {
            return state.sp;
        }
        return explorer.constant(0, 64);
    }
    state.gp.get(n as usize).copied().unwrap_or_else(|| explorer.constant(0, 64))
}

fn write_gp(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    n: u8,
    sp_ok: bool,
    value: TermId,
) -> Result<(), Refusal> {
    let wide = if explorer.terms.width(value) < 64 {
        explorer
            .terms
            .zext(value, 64)
            .ok_or(refuse(state.rip, "sve gp zext"))?
    } else {
        value
    };
    if n == 31 {
        if sp_ok {
            state.sp = wide;
        }
        return Ok(());
    }
    while state.gp.len() <= n as usize {
        let z = explorer.constant(0, 64);
        state.gp.push(z);
    }
    state.gp[n as usize] = wide;
    Ok(())
}

fn z_chunks(explorer: &mut Explorer<'_>, state: &State, sve: &SveSym, n: u8) -> Vec<TermId> {
    let i = (n as usize) & 31;
    let need = sve.vl_bytes / 8;
    let mut out = Vec::with_capacity(need);
    if let Some(lo) = state.simd_lo.get(i).copied() {
        out.push(lo);
    }
    if let Some(hi) = state.simd_hi.get(i).copied() {
        out.push(hi);
    }
    if let Some(ext) = sve.z_ext.get(i) {
        out.extend_from_slice(ext);
    }
    let z = explorer.constant(0, 64);
    while out.len() < need {
        out.push(z);
    }
    out.truncate(need);
    out
}

fn write_z_chunks(state: &mut State, sve: &mut SveSym, n: u8, chunks: Vec<TermId>) {
    let i = (n as usize) & 31;
    if !chunks.is_empty() && i < state.simd_lo.len() {
        state.simd_lo[i] = chunks[0];
    }
    if chunks.len() > 1 && i < state.simd_hi.len() {
        state.simd_hi[i] = chunks[1];
    }
    if chunks.len() > 2 {
        sve.z_ext[i] = chunks[2..].to_vec();
    } else if i < sve.z_ext.len() {
        sve.z_ext[i].clear();
    }
}

fn extract_lane(
    explorer: &mut Explorer<'_>,
    chunks: &[TermId],
    lane: usize,
    nbytes: usize,
    addr: u64,
) -> Result<TermId, Refusal> {
    let bit = lane * nbytes * 8;
    let chunk_i = bit / 64;
    let lo = (bit % 64) as u8;
    let width = (nbytes * 8) as u8;
    let hi = lo + width - 1;
    let chunk = *chunks.get(chunk_i).ok_or(refuse(addr, "sve lane"))?;
    explorer
        .terms
        .extract(chunk, hi, lo)
        .ok_or(refuse(addr, "sve lane extract"))
}

fn insert_lane(
    explorer: &mut Explorer<'_>,
    chunks: &mut [TermId],
    lane: usize,
    nbytes: usize,
    val: TermId,
    addr: u64,
) -> Result<(), Refusal> {
    let bit = lane * nbytes * 8;
    let chunk_i = bit / 64;
    let lo_bit = bit % 64;
    let start_byte = lo_bit / 8;
    if chunk_i >= chunks.len() {
        return Err(refuse(addr, "sve lane"));
    }
    let chunk = chunks[chunk_i];
    let mut bytes = [chunk; 8];
    for i in 0..8u8 {
        let b = i * 8;
        bytes[i as usize] = explorer
            .terms
            .extract(chunk, b + 7, b)
            .ok_or(refuse(addr, "sve chunk byte"))?;
    }
    let width = (nbytes * 8) as u8;
    let val = fit(explorer, val, width, addr)?;
    for i in 0..nbytes {
        let b = (i * 8) as u8;
        bytes[start_byte + i] = explorer
            .terms
            .extract(val, b + 7, b)
            .ok_or(refuse(addr, "sve lane byte"))?;
    }
    chunks[chunk_i] = join_bytes64(explorer, &bytes, addr)?;
    Ok(())
}

fn fit(explorer: &mut Explorer<'_>, val: TermId, width: u8, addr: u64) -> Result<TermId, Refusal> {
    let cur = explorer.terms.width(val);
    if cur == width {
        return Ok(val);
    }
    if cur < width {
        return explorer
            .terms
            .zext(val, width)
            .ok_or(refuse(addr, "sve zext"));
    }
    explorer
        .terms
        .extract(val, width - 1, 0)
        .ok_or(refuse(addr, "sve extract"))
}

fn join_bytes64(
    explorer: &mut Explorer<'_>,
    bytes: &[TermId; 8],
    addr: u64,
) -> Result<TermId, Refusal> {
    let w0 = explorer
        .terms
        .concat(bytes[1], bytes[0])
        .ok_or(refuse(addr, "sve concat"))?;
    let w1 = explorer
        .terms
        .concat(bytes[3], bytes[2])
        .ok_or(refuse(addr, "sve concat"))?;
    let w2 = explorer
        .terms
        .concat(bytes[5], bytes[4])
        .ok_or(refuse(addr, "sve concat"))?;
    let w3 = explorer
        .terms
        .concat(bytes[7], bytes[6])
        .ok_or(refuse(addr, "sve concat"))?;
    let d0 = explorer
        .terms
        .concat(w1, w0)
        .ok_or(refuse(addr, "sve concat"))?;
    let d1 = explorer
        .terms
        .concat(w3, w2)
        .ok_or(refuse(addr, "sve concat"))?;
    explorer
        .terms
        .concat(d1, d0)
        .ok_or(refuse(addr, "sve concat"))
}

fn mux(explorer: &mut Explorer<'_>, bit: TermId, t: TermId, f: TermId) -> TermId {
    let w = explorer.terms.width(t).max(explorer.terms.width(f));
    let t = if explorer.terms.width(t) < w {
        explorer.terms.zext(t, w).unwrap_or(t)
    } else {
        t
    };
    let f = if explorer.terms.width(f) < w {
        explorer.terms.zext(f, w).unwrap_or(f)
    } else {
        f
    };
    let wide = explorer.terms.zext(bit, w).unwrap_or(bit);
    let zero = explorer.constant(0, w);
    let mask = explorer.terms.sub(zero, wide);
    let a = explorer.terms.and(t, mask);
    let inv = explorer.terms.not(mask);
    let b = explorer.terms.and(f, inv);
    explorer.terms.or(a, b)
}

fn pred_bit(
    explorer: &mut Explorer<'_>,
    sve: &SveSym,
    pg: u8,
    bit_i: usize,
    addr: u64,
) -> Result<TermId, Refusal> {
    let i = (pg as usize) & 15;
    let chunk_i = bit_i / 64;
    let off = (bit_i % 64) as u8;
    let term = if chunk_i == 0 {
        sve.p[i]
    } else {
        *sve.p_ext[i]
            .get(chunk_i - 1)
            .ok_or(refuse(addr, "sve pred"))?
    };
    explorer
        .terms
        .extract(term, off, off)
        .ok_or(refuse(addr, "sve pred bit"))
}

fn lane_pred(
    explorer: &mut Explorer<'_>,
    sve: &SveSym,
    pg: u8,
    lane: usize,
    elem: ElemSize,
    addr: u64,
) -> Result<TermId, Refusal> {
    pred_bit(explorer, sve, pg, lane * elem.bytes(), addr)
}

fn set_pred_elem(
    explorer: &mut Explorer<'_>,
    sve: &mut SveSym,
    pd: u8,
    lane: usize,
    elem: ElemSize,
    bit: TermId,
    addr: u64,
) -> Result<(), Refusal> {
    let start = lane * elem.bytes();
    for i in 0..elem.bytes() {
        set_pred_bit(explorer, sve, pd, start + i, bit, addr)?;
    }
    Ok(())
}

fn set_pred_bit(
    explorer: &mut Explorer<'_>,
    sve: &mut SveSym,
    pd: u8,
    bit_i: usize,
    bit: TermId,
    addr: u64,
) -> Result<(), Refusal> {
    let i = (pd as usize) & 15;
    let chunk_i = bit_i / 64;
    let off = (bit_i % 64) as u8;
    let old = if chunk_i == 0 {
        sve.p[i]
    } else {
        *sve.p_ext[i]
            .get(chunk_i - 1)
            .ok_or(refuse(addr, "sve pred"))?
    };
    let mut bytes = [old; 8];
    for b in 0..8u8 {
        let lo = b * 8;
        bytes[b as usize] = explorer
            .terms
            .extract(old, lo + 7, lo)
            .ok_or(refuse(addr, "sve pred byte"))?;
    }
    let byte_i = (off / 8) as usize;
    let bit_in = off % 8;
    let old_byte = bytes[byte_i];
    let mut rebuilt = explorer.constant(0, 8);
    for k in 0..8u8 {
        let src = if k == bit_in {
            fit(explorer, bit, 1, addr)?
        } else {
            explorer
                .terms
                .extract(old_byte, k, k)
                .ok_or(refuse(addr, "sve pred bit"))?
        };
        let placed = explorer.terms.zext(src, 8).ok_or(refuse(addr, "sve pred zext"))?;
        let shifted = explorer.terms.shl(placed, k);
        rebuilt = explorer.terms.or(rebuilt, shifted);
    }
    bytes[byte_i] = rebuilt;
    let new = join_bytes64(explorer, &bytes, addr)?;
    if chunk_i == 0 {
        sve.p[i] = new;
    } else {
        while sve.p_ext[i].len() < chunk_i {
            let z = explorer.constant(0, 64);
            sve.p_ext[i].push(z);
        }
        sve.p_ext[i][chunk_i - 1] = new;
    }
    Ok(())
}

fn clear_pred(explorer: &mut Explorer<'_>, sve: &mut SveSym, pd: u8) {
    let z = explorer.constant(0, 64);
    let i = (pd as usize) & 15;
    sve.p[i] = z;
    for c in &mut sve.p_ext[i] {
        *c = z;
    }
}

fn pred_is_zero_term(explorer: &mut Explorer<'_>, sve: &SveSym, pd: u8) -> TermId {
    let i = (pd as usize) & 15;
    let zero = explorer.constant(0, 64);
    let mut zbit = explorer.terms.eq(sve.p[i], zero);
    for c in &sve.p_ext[i] {
        let ez = explorer.terms.eq(*c, zero);
        zbit = explorer.terms.and(zbit, ez);
    }
    zbit
}

fn exec_ptrue(
    explorer: &mut Explorer<'_>,
    sve: &mut SveSym,
    pd: u8,
    elem: ElemSize,
    pattern: u8,
) -> Result<(), Refusal> {
    let count = pred_count(pattern, sve.vl_bytes, elem.bytes());
    let lanes = sve.vl_bytes / elem.bytes();
    let mut bits = vec![0u64; 1 + extra_p_chunks(sve.vl_bytes)];
    for lane in 0..lanes {
        if lane < count {
            or_pred_elem(&mut bits, lane, elem);
        }
    }
    write_pred_mask(explorer, sve, pd, &bits);
    Ok(())
}

fn or_pred_elem(bits: &mut [u64], lane: usize, elem: ElemSize) {
    let start = lane * elem.bytes();
    for i in 0..elem.bytes() {
        let bit_i = start + i;
        let chunk = bit_i / 64;
        if chunk < bits.len() {
            bits[chunk] |= 1u64 << (bit_i % 64);
        }
    }
}

fn write_pred_mask(explorer: &mut Explorer<'_>, sve: &mut SveSym, pd: u8, bits: &[u64]) {
    let i = (pd as usize) & 15;
    let z = explorer.constant(0, 64);
    while sve.p.len() <= i {
        sve.p.push(z);
        sve.p_ext.push(Vec::new());
    }
    sve.p[i] = explorer.constant(bits.first().copied().unwrap_or(0), 64);
    let extra = extra_p_chunks(sve.vl_bytes);
    while sve.p_ext[i].len() < extra {
        sve.p_ext[i].push(z);
    }
    for c in 0..extra {
        sve.p_ext[i][c] = explorer.constant(bits.get(c + 1).copied().unwrap_or(0), 64);
    }
}

fn exec_while(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    pd: u8,
    elem: ElemSize,
    rn: u8,
    rm: u8,
    sf: bool,
    unsigned: bool,
    eq: bool,
    pc: u64,
) -> Result<(), Refusal> {
    let lanes = sve.vl_bytes / elem.bytes();
    let left_t = read_gp(explorer, state, rn, false);
    let right_t = read_gp(explorer, state, rm, false);
    if let (Some(rn_v), Some(rm_v)) = (
        explorer.known_value(left_t),
        explorer.known_value(right_t),
    ) {
        let mut bits = vec![0u64; 1 + extra_p_chunks(sve.vl_bytes)];
        let mut last = false;
        for lane in 0..lanes {
            let on = while_lane_conc(rn_v, rm_v, lane, sf, unsigned, eq);
            if on {
                or_pred_elem(&mut bits, lane, elem);
            }
            last = on;
        }
        write_pred_mask(explorer, sve, pd, &bits);
        state.flags.sf = explorer.constant(last as u64, 1);
        state.flags.zf = pred_is_zero_term(explorer, sve, pd);
        state.flags.cf = explorer.constant((!last) as u64, 1);
        state.flags.of = explorer.constant(0, 1);
        return Ok(());
    }
    let mut left = left_t;
    let mut right = right_t;
    if !sf {
        left = explorer
            .terms
            .extract(left, 31, 0)
            .ok_or(refuse(pc, "sve while w"))?;
        right = explorer
            .terms
            .extract(right, 31, 0)
            .ok_or(refuse(pc, "sve while w"))?;
        if !unsigned {
            left = explorer
                .terms
                .sext(left, 64)
                .ok_or(refuse(pc, "sve while sext"))?;
            right = explorer
                .terms
                .sext(right, 64)
                .ok_or(refuse(pc, "sve while sext"))?;
        } else {
            left = explorer
                .terms
                .zext(left, 64)
                .ok_or(refuse(pc, "sve while zext"))?;
            right = explorer
                .terms
                .zext(right, 64)
                .ok_or(refuse(pc, "sve while zext"))?;
        }
    }
    clear_pred(explorer, sve, pd);
    let mut last = explorer.constant(0, 1);
    let cin0 = explorer.constant(0, 1);
    for lane in 0..lanes {
        let idx = explorer.constant(lane as u64, 64);
        let cur = explorer.terms.add(left, idx);
        let cond = if unsigned {
            let cout = explorer.terms.add_carry(left, idx, cin0);
            let raw = if eq {
                explorer.terms.ule(cur, right)
            } else {
                explorer.terms.ult(cur, right)
            };
            let no_wrap = explorer.terms.not(cout);
            explorer.terms.and(no_wrap, raw)
        } else if eq {
            explorer.terms.sle(cur, right)
        } else {
            explorer.terms.slt(cur, right)
        };
        set_pred_elem(explorer, sve, pd, lane, elem, cond, pc)?;
        last = cond;
    }
    let z = pred_is_zero_term(explorer, sve, pd);
    let n = last;
    let c = explorer.terms.not(n);
    let v = explorer.constant(0, 1);
    state.flags.sf = n;
    state.flags.zf = z;
    state.flags.cf = c;
    state.flags.of = v;
    Ok(())
}

fn while_lane_conc(rn: u64, rm: u64, lane: usize, sf: bool, unsigned: bool, eq: bool) -> bool {
    let e = lane as i128;
    if unsigned {
        let a = if sf { rn as u128 } else { (rn as u32) as u128 };
        let b = if sf { rm as u128 } else { (rm as u32) as u128 };
        let left = a.saturating_add(e as u128);
        if eq {
            left <= b
        } else {
            left < b
        }
    } else {
        let a = if sf {
            rn as i64 as i128
        } else {
            (rn as u32 as i32) as i128
        };
        let b = if sf {
            rm as i64 as i128
        } else {
            (rm as u32 as i32) as i128
        };
        let left = a + e;
        if eq {
            left <= b
        } else {
            left < b
        }
    }
}

fn mem_base(
    explorer: &mut Explorer<'_>,
    state: &State,
    rn: u8,
    offset: MemOff,
    elem: ElemSize,
    vl_bytes: usize,
    pc: u64,
) -> Result<u64, Refusal> {
    let base_t = read_gp(explorer, state, rn, true);
    let base = explorer
        .known_value(base_t)
        .ok_or(Refusal::SymbolicAddress { address: pc })?;
    let off = match offset {
        MemOff::ImmVl(imm) => (imm as i64).wrapping_mul(vl_bytes as i64) as u64,
        MemOff::Scalar(rm) => {
            let idx_t = read_gp(explorer, state, rm, false);
            let idx = explorer
                .known_value(idx_t)
                .ok_or(Refusal::SymbolicAddress { address: pc })?;
            idx.wrapping_shl(elem.shift())
        }
    };
    Ok(base.wrapping_add(off))
}

fn exec_ld1(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zt: u8,
    pg: u8,
    rn: u8,
    elem: ElemSize,
    offset: MemOff,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let lanes = sve.vl_bytes / nbytes;
    let addr0 = mem_base(explorer, state, rn, offset, elem, sve.vl_bytes, pc)?;
    let mut chunks = z_chunks(explorer, state, sve, zt);
    let zero = explorer.constant(0, (nbytes * 8) as u8);
    for lane in 0..lanes {
        let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        let skip = explorer.known_value(active) == Some(0);
        let loaded = if skip {
            zero
        } else {
            let addr = addr0.wrapping_add((lane * nbytes) as u64);
            explorer.read_memory(state, addr, nbytes as u8)?
        };
        let dest = if skip {
            zero
        } else {
            mux(explorer, active, loaded, zero)
        };
        insert_lane(explorer, &mut chunks, lane, nbytes, dest, pc)?;
    }
    write_z_chunks(state, sve, zt, chunks);
    Ok(())
}

fn exec_st1(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &SveSym,
    zt: u8,
    pg: u8,
    rn: u8,
    elem: ElemSize,
    offset: MemOff,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let lanes = sve.vl_bytes / nbytes;
    let addr0 = mem_base(explorer, state, rn, offset, elem, sve.vl_bytes, pc)?;
    let chunks = z_chunks(explorer, state, sve, zt);
    for lane in 0..lanes {
        let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        if explorer.known_value(active) == Some(0) {
            continue;
        }
        if explorer.known_value(active) != Some(1) {
            return Err(refuse(pc, "sve st1 symbolic predicate"));
        }
        let val = extract_lane(explorer, &chunks, lane, nbytes, pc)?;
        let addr = addr0.wrapping_add((lane * nbytes) as u64);
        explorer.write_memory(state, addr, nbytes as u8, val)?;
    }
    Ok(())
}

fn exec_int(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    kind: IntBin,
    zd: u8,
    zn: u8,
    zm: u8,
    pg: Option<u8>,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let src_n = z_chunks(explorer, state, sve, zn);
    let src_m = z_chunks(explorer, state, sve, zm);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let old = extract_lane(explorer, &dst, lane, nbytes, pc)?;
        if let Some(p) = pg {
            let active = lane_pred(explorer, sve, p, lane, elem, pc)?;
            if explorer.known_value(active) == Some(0) {
                continue;
            }
            let a = extract_lane(explorer, &src_n, lane, nbytes, pc)?;
            let b = extract_lane(explorer, &src_m, lane, nbytes, pc)?;
            let r = int_term(explorer, kind, a, b, width, pc)?;
            let merged = mux(explorer, active, r, old);
            insert_lane(explorer, &mut dst, lane, nbytes, merged, pc)?;
        } else {
            let a = extract_lane(explorer, &src_n, lane, nbytes, pc)?;
            let b = extract_lane(explorer, &src_m, lane, nbytes, pc)?;
            let r = int_term(explorer, kind, a, b, width, pc)?;
            insert_lane(explorer, &mut dst, lane, nbytes, r, pc)?;
        }
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn int_term(
    explorer: &mut Explorer<'_>,
    kind: IntBin,
    a: TermId,
    b: TermId,
    width: u8,
    pc: u64,
) -> Result<TermId, Refusal> {
    let a = fit(explorer, a, width, pc)?;
    let b = fit(explorer, b, width, pc)?;
    match kind {
        IntBin::Add => Ok(explorer.terms.add(a, b)),
        IntBin::Sub => Ok(explorer.terms.sub(a, b)),
        IntBin::Mul => mul_term(explorer, a, b, width, pc),
        IntBin::Smax | IntBin::Umax | IntBin::Smin | IntBin::Umin => {
            int_minmax_term(explorer, kind, a, b, width, pc)
        }
    }
}

fn int_minmax_term(
    explorer: &mut Explorer<'_>,
    kind: IntBin,
    a: TermId,
    b: TermId,
    width: u8,
    pc: u64,
) -> Result<TermId, Refusal> {
    if let (Some(x), Some(y)) = (explorer.known_value(a), explorer.known_value(b)) {
        let nbytes = (width as usize) / 8;
        let r = match kind {
            IntBin::Smax => {
                let sx = if nbytes >= 8 {
                    x as i64
                } else {
                    let shift = 64 - width as u32;
                    ((x << shift) as i64) >> shift
                };
                let sy = if nbytes >= 8 {
                    y as i64
                } else {
                    let shift = 64 - width as u32;
                    ((y << shift) as i64) >> shift
                };
                if sx >= sy {
                    x
                } else {
                    y
                }
            }
            IntBin::Umax => x.max(y),
            IntBin::Smin => {
                let sx = if nbytes >= 8 {
                    x as i64
                } else {
                    let shift = 64 - width as u32;
                    ((x << shift) as i64) >> shift
                };
                let sy = if nbytes >= 8 {
                    y as i64
                } else {
                    let shift = 64 - width as u32;
                    ((y << shift) as i64) >> shift
                };
                if sx <= sy {
                    x
                } else {
                    y
                }
            }
            IntBin::Umin => x.min(y),
            _ => return Err(refuse(pc, "minmax")),
        };
        return Ok(explorer.constant(r, width));
    }
    let cond = match kind {
        IntBin::Smax | IntBin::Smin => explorer.terms.slt(a, b),
        IntBin::Umax | IntBin::Umin => explorer.terms.ult(a, b),
        _ => return Err(refuse(pc, "minmax")),
    };
    // Smax/Umax pick b when a < b; Smin/Umin pick a when a < b.
    let (if_true, if_false) = match kind {
        IntBin::Smax | IntBin::Umax => (b, a),
        IntBin::Smin | IntBin::Umin => (a, b),
        _ => return Err(refuse(pc, "minmax")),
    };
    Ok(mux(explorer, cond, if_true, if_false))
}

fn mul_term(
    explorer: &mut Explorer<'_>,
    a: TermId,
    b: TermId,
    width: u8,
    pc: u64,
) -> Result<TermId, Refusal> {
    let ka = explorer.known_value(a);
    let kb = explorer.known_value(b);
    if let (Some(x), Some(y)) = (ka, kb) {
        let m = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        return Ok(explorer.constant(x.wrapping_mul(y) & m, width));
    }
    if let Some(k) = kb {
        return mul_by_const(explorer, a, k, width, pc);
    }
    if let Some(k) = ka {
        return mul_by_const(explorer, b, k, width, pc);
    }
    Err(refuse(pc, "mul"))
}

fn mul_by_const(
    explorer: &mut Explorer<'_>,
    val: TermId,
    k: u64,
    width: u8,
    pc: u64,
) -> Result<TermId, Refusal> {
    if k == 0 {
        return Ok(explorer.constant(0, width));
    }
    let mut acc: Option<TermId> = None;
    for i in 0..width {
        if (k >> i) & 1 == 1 {
            let part = explorer.terms.shl(val, i);
            acc = Some(match acc {
                None => part,
                Some(s) => explorer.terms.add(s, part),
            });
        }
    }
    acc.ok_or(refuse(pc, "mul"))
}

fn exec_mul_imm(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    imm: i8,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let k = explorer.constant(imm as i64 as u64, width);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let a = extract_lane(explorer, &dst, lane, nbytes, pc)?;
        let r = mul_term(explorer, a, k, width, pc)?;
        insert_lane(explorer, &mut dst, lane, nbytes, r, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_fp(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    kind: FpBin,
    zd: u8,
    zn: u8,
    zm: u8,
    pg: Option<u8>,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let src_n = z_chunks(explorer, state, sve, zn);
    let src_m = z_chunks(explorer, state, sve, zm);
    let mut dst = z_chunks(explorer, state, sve, zd);
    let mnem = match kind {
        FpBin::Add => "fadd",
        FpBin::Sub => "fsub",
        FpBin::Mul => "fmul",
    };
    for lane in 0..lanes {
        let old = extract_lane(explorer, &dst, lane, nbytes, pc)?;
        if let Some(p) = pg {
            let active = lane_pred(explorer, sve, p, lane, elem, pc)?;
            if explorer.known_value(active) == Some(0) {
                continue;
            }
        }
        let a = extract_lane(explorer, &src_n, lane, nbytes, pc)?;
        let b = extract_lane(explorer, &src_m, lane, nbytes, pc)?;
        let va = explorer.known_value(a).ok_or(refuse(pc, mnem))?;
        let vb = explorer.known_value(b).ok_or(refuse(pc, mnem))?;
        let bits = fp_lane_bits(kind, elem, va, vb);
        let r = explorer.constant(bits, width);
        let out = if let Some(p) = pg {
            let active = lane_pred(explorer, sve, p, lane, elem, pc)?;
            mux(explorer, active, r, old)
        } else {
            r
        };
        insert_lane(explorer, &mut dst, lane, nbytes, out, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_fmla(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    zn: u8,
    zm: u8,
    pg: u8,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let src_n = z_chunks(explorer, state, sve, zn);
    let src_m = z_chunks(explorer, state, sve, zm);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        if explorer.known_value(active) == Some(0) {
            continue;
        }
        let a = extract_lane(explorer, &src_n, lane, nbytes, pc)?;
        let b = extract_lane(explorer, &src_m, lane, nbytes, pc)?;
        let acc = extract_lane(explorer, &dst, lane, nbytes, pc)?;
        let va = explorer.known_value(a).ok_or(refuse(pc, "fmla"))?;
        let vb = explorer.known_value(b).ok_or(refuse(pc, "fmla"))?;
        let vacc = explorer.known_value(acc).ok_or(refuse(pc, "fmla"))?;
        let prod = fp_lane_bits(FpBin::Mul, elem, va, vb);
        let bits = fp_lane_bits(FpBin::Add, elem, vacc, prod);
        let r = explorer.constant(bits, width);
        let out = mux(explorer, active, r, acc);
        insert_lane(explorer, &mut dst, lane, nbytes, out, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_sel(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    pg: u8,
    zn: u8,
    zm: u8,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let lanes = sve.vl_bytes / nbytes;
    let src_n = z_chunks(explorer, state, sve, zn);
    let src_m = z_chunks(explorer, state, sve, zm);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        let t = extract_lane(explorer, &src_n, lane, nbytes, pc)?;
        let f = extract_lane(explorer, &src_m, lane, nbytes, pc)?;
        let r = mux(explorer, active, t, f);
        insert_lane(explorer, &mut dst, lane, nbytes, r, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_dup_gp(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    rn: u8,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let g = read_gp(explorer, state, rn, false);
    let src = fit(explorer, g, width, pc)?;
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        insert_lane(explorer, &mut dst, lane, nbytes, src, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_dup_imm(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    imm: i16,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let src = explorer.constant(imm as i64 as u64, width);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        insert_lane(explorer, &mut dst, lane, nbytes, src, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_cpy_gp(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    pg: u8,
    rn: u8,
    elem: ElemSize,
    zeroing: bool,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let g = read_gp(explorer, state, rn, false);
    let src = fit(explorer, g, width, pc)?;
    let zero = explorer.constant(0, width);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        let old = extract_lane(explorer, &dst, lane, nbytes, pc)?;
        let inactive = if zeroing { zero } else { old };
        let r = mux(explorer, active, src, inactive);
        insert_lane(explorer, &mut dst, lane, nbytes, r, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_cpy_imm(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    pg: u8,
    imm: i16,
    elem: ElemSize,
    zeroing: bool,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let src = explorer.constant(imm as i64 as u64, width);
    let zero = explorer.constant(0, width);
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        let old = extract_lane(explorer, &dst, lane, nbytes, pc)?;
        let inactive = if zeroing { zero } else { old };
        let r = mux(explorer, active, src, inactive);
        insert_lane(explorer, &mut dst, lane, nbytes, r, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_index(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    elem: ElemSize,
    start: IndexSrc,
    step: IndexSrc,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let start_t = index_src(explorer, state, start, width, pc)?;
    let step_t = index_src(explorer, state, step, width, pc)?;
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        let k = explorer.constant(lane as u64, width);
        let off = mul_term(explorer, step_t, k, width, pc)?;
        let v = explorer.terms.add(start_t, off);
        insert_lane(explorer, &mut dst, lane, nbytes, v, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn index_src(
    explorer: &mut Explorer<'_>,
    state: &State,
    src: IndexSrc,
    width: u8,
    pc: u64,
) -> Result<TermId, Refusal> {
    match src {
        IndexSrc::Imm(v) => Ok(explorer.constant(v as i64 as u64, width)),
        IndexSrc::Reg(n) => {
            let g = read_gp(explorer, state, n, false);
            fit(explorer, g, width, pc)
        }
    }
}

fn exec_cmp(
    explorer: &mut Explorer<'_>,
    state: &State,
    sve: &mut SveSym,
    pd: u8,
    pg: u8,
    zn: u8,
    zm: u8,
    elem: ElemSize,
    kind: CmpKind,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let lanes = sve.vl_bytes / nbytes;
    let src_n = z_chunks(explorer, state, sve, zn);
    let src_m = z_chunks(explorer, state, sve, zm);
    clear_pred(explorer, sve, pd);
    let zero = explorer.constant(0, 1);
    for lane in 0..lanes {
        let gov = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        let a = extract_lane(explorer, &src_n, lane, nbytes, pc)?;
        let b = extract_lane(explorer, &src_m, lane, nbytes, pc)?;
        let raw = cmp_term(explorer, kind, a, b);
        let bit = explorer.terms.and(gov, raw);
        let bit = mux(explorer, gov, bit, zero);
        set_pred_elem(explorer, sve, pd, lane, elem, bit, pc)?;
    }
    Ok(())
}

fn cmp_term(explorer: &mut Explorer<'_>, kind: CmpKind, a: TermId, b: TermId) -> TermId {
    match kind {
        CmpKind::Eq => explorer.terms.eq(a, b),
        CmpKind::Ne => {
            let e = explorer.terms.eq(a, b);
            explorer.terms.not(e)
        }
        CmpKind::Ge => explorer.terms.sle(b, a),
        CmpKind::Gt => explorer.terms.slt(b, a),
        CmpKind::Lt => explorer.terms.slt(a, b),
        CmpKind::Le => explorer.terms.sle(a, b),
        CmpKind::Hs => explorer.terms.ule(b, a),
        CmpKind::Hi => explorer.terms.ult(b, a),
        CmpKind::Lo => explorer.terms.ult(a, b),
        CmpKind::Ls => explorer.terms.ule(a, b),
    }
}

fn exec_reduce(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    pg: u8,
    zn: u8,
    elem: ElemSize,
    kind: ReduceKind,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let width = (nbytes * 8) as u8;
    let lanes = sve.vl_bytes / nbytes;
    let src = z_chunks(explorer, state, sve, zn);
    match kind {
        ReduceKind::SAdd | ReduceKind::UAdd => {
            let mut acc = explorer.constant(0, 64);
            for lane in 0..lanes {
                let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
                let v = extract_lane(explorer, &src, lane, nbytes, pc)?;
                let wide = if matches!(kind, ReduceKind::SAdd) {
                    explorer
                        .terms
                        .sext(v, 64)
                        .ok_or(refuse(pc, "saddv"))?
                } else {
                    explorer.terms.zext(v, 64).ok_or(refuse(pc, "uaddv"))?
                };
                let z64 = explorer.constant(0, 64);
                let addend = mux(explorer, active, wide, z64);
                acc = explorer.terms.add(acc, addend);
            }
            let mut dst = z_chunks(explorer, state, sve, zd);
            let zero = explorer.constant(0, 64);
            for c in dst.iter_mut() {
                *c = zero;
            }
            if !dst.is_empty() {
                dst[0] = acc;
            }
            write_z_chunks(state, sve, zd, dst);
            Ok(())
        }
        ReduceKind::SMax | ReduceKind::UMax | ReduceKind::SMin | ReduceKind::UMin => {
            let bin = match kind {
                ReduceKind::SMax => IntBin::Smax,
                ReduceKind::UMax => IntBin::Umax,
                ReduceKind::SMin => IntBin::Smin,
                ReduceKind::UMin => IntBin::Umin,
                _ => return Err(refuse(pc, "reduce")),
            };
            let mut acc: Option<TermId> = None;
            for lane in 0..lanes {
                let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
                if explorer.known_value(active) == Some(0) {
                    continue;
                }
                let v = extract_lane(explorer, &src, lane, nbytes, pc)?;
                acc = Some(match acc {
                    None => v,
                    Some(a) => int_term(explorer, bin, a, v, width, pc)?,
                });
            }
            let out = acc.unwrap_or_else(|| explorer.constant(0, width));
            let mut dst = z_chunks(explorer, state, sve, zd);
            let zero = explorer.constant(0, 64);
            for c in dst.iter_mut() {
                *c = zero;
            }
            insert_lane(explorer, &mut dst, 0, nbytes.max(4).min(8), out, pc)?;
            write_z_chunks(state, sve, zd, dst);
            Ok(())
        }
        ReduceKind::FAdd | ReduceKind::FMax | ReduceKind::FMin => {
            let mut acc: Option<u64> = None;
            for lane in 0..lanes {
                let active = lane_pred(explorer, sve, pg, lane, elem, pc)?;
                if explorer.known_value(active) != Some(1) {
                    if explorer.known_value(active).is_none() {
                        return Err(refuse(pc, "faddv"));
                    }
                    continue;
                }
                let v = extract_lane(explorer, &src, lane, nbytes, pc)?;
                let bits = explorer
                    .known_value(v)
                    .ok_or(refuse(pc, "faddv"))?;
                acc = Some(match acc {
                    None => bits,
                    Some(a) => match kind {
                        ReduceKind::FAdd => fp_lane_bits(FpBin::Add, elem, a, bits),
                        ReduceKind::FMax => {
                            if fp_gt_conc(elem, bits, a) {
                                bits
                            } else {
                                a
                            }
                        }
                        ReduceKind::FMin => {
                            if fp_gt_conc(elem, a, bits) {
                                bits
                            } else {
                                a
                            }
                        }
                        _ => a,
                    },
                });
            }
            let out = explorer.constant(acc.unwrap_or(0), 64);
            let mut dst = z_chunks(explorer, state, sve, zd);
            let zero = explorer.constant(0, 64);
            for c in dst.iter_mut() {
                *c = zero;
            }
            if !dst.is_empty() {
                dst[0] = out;
            }
            write_z_chunks(state, sve, zd, dst);
            Ok(())
        }
    }
}

fn fp_gt_conc(elem: ElemSize, a: u64, b: u64) -> bool {
    match elem {
        ElemSize::S => f32::from_bits(a as u32) > f32::from_bits(b as u32),
        ElemSize::D => f64::from_bits(a) > f64::from_bits(b),
        ElemSize::H => {
            // Half-precision: compare via f32 after a widen that preserves order
            // for finite values (sufficient for the modelled compiler output).
            let widen = |h: u64| -> f32 {
                let h = h as u16;
                let sign = (h >> 15) & 1;
                let exp = (h >> 10) & 0x1f;
                let frac = h & 0x3ff;
                if exp == 0 {
                    f32::from_bits((sign as u32) << 31)
                } else if exp == 31 {
                    f32::from_bits((sign as u32) << 31 | 0x7f80_0000 | ((frac as u32) << 13))
                } else {
                    f32::from_bits(
                        (sign as u32) << 31 | ((exp as u32 + 112) << 23) | ((frac as u32) << 13),
                    )
                }
            };
            widen(a) > widen(b)
        }
        ElemSize::B => a > b,
    }
}

fn exec_ptest(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    pg: u8,
    pn: u8,
    pc: u64,
) -> Result<(), Refusal> {
    let pl = sve.vl_bytes;
    let mut first = None;
    let mut last = None;
    let mut any_both = false;
    for bit_i in 0..pl {
        let g = pred_bit(explorer, sve, pg, bit_i, pc)?;
        let gv = explorer
            .known_value(g)
            .ok_or(refuse(pc, "ptest"))?;
        if gv == 0 {
            continue;
        }
        if first.is_none() {
            first = Some(bit_i);
        }
        last = Some(bit_i);
        let n = pred_bit(explorer, sve, pn, bit_i, pc)?;
        let nv = explorer
            .known_value(n)
            .ok_or(refuse(pc, "ptest"))?;
        if nv != 0 {
            any_both = true;
        }
    }
    let n_flag = if let Some(i) = first {
        let t = pred_bit(explorer, sve, pn, i, pc)?;
        explorer.known_value(t).unwrap_or(0) != 0
    } else {
        false
    };
    let z_flag = !any_both;
    let c_flag = if let Some(i) = last {
        let t = pred_bit(explorer, sve, pn, i, pc)?;
        explorer.known_value(t).unwrap_or(0) == 0
    } else {
        true
    };
    state.flags.sf = explorer.constant(n_flag as u64, 1);
    state.flags.zf = explorer.constant(z_flag as u64, 1);
    state.flags.cf = explorer.constant(c_flag as u64, 1);
    state.flags.of = explorer.constant(0, 1);
    Ok(())
}

fn exec_cntp(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    rd: u8,
    pg: u8,
    pn: u8,
    elem: ElemSize,
    pc: u64,
) -> Result<(), Refusal> {
    let lanes = sve.vl_bytes / elem.bytes();
    let mut count = explorer.constant(0, 64);
    for lane in 0..lanes {
        let g = lane_pred(explorer, sve, pg, lane, elem, pc)?;
        let n = lane_pred(explorer, sve, pn, lane, elem, pc)?;
        let both = explorer.terms.and(g, n);
        let one = explorer.constant(1, 64);
        let zero = explorer.constant(0, 64);
        let addend = mux(explorer, both, one, zero);
        count = explorer.terms.add(count, addend);
    }
    write_gp(explorer, state, rd, false, count)?;
    Ok(())
}

fn exec_dup_elem(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    sve: &mut SveSym,
    zd: u8,
    zn: u8,
    elem: ElemSize,
    index: u8,
    pc: u64,
) -> Result<(), Refusal> {
    let nbytes = elem.bytes();
    let lanes = sve.vl_bytes / nbytes;
    let src = z_chunks(explorer, state, sve, zn);
    let val = if (index as usize) < lanes {
        extract_lane(explorer, &src, index as usize, nbytes, pc)?
    } else {
        explorer.constant(0, (nbytes * 8) as u8)
    };
    let mut dst = z_chunks(explorer, state, sve, zd);
    for lane in 0..lanes {
        insert_lane(explorer, &mut dst, lane, nbytes, val, pc)?;
    }
    write_z_chunks(state, sve, zd, dst);
    Ok(())
}

fn exec_pred_logic(
    explorer: &mut Explorer<'_>,
    sve: &mut SveSym,
    kind: PredLog,
    pd: u8,
    pg: u8,
    pn: u8,
    pm: u8,
) -> Result<(), Refusal> {
    let di = (pd as usize) & 15;
    let chunks = 1 + extra_p_chunks(sve.vl_bytes);
    let zero = explorer.constant(0, 64);
    for chunk in 0..chunks {
        let g = pred_chunk(sve, pg, chunk, zero);
        let n = pred_chunk(sve, pn, chunk, zero);
        let m = pred_chunk(sve, pm, chunk, zero);
        let raw = match kind {
            PredLog::And => explorer.terms.and(n, m),
            PredLog::Orr => explorer.terms.or(n, m),
            PredLog::Eor => explorer.terms.xor(n, m),
            PredLog::Not => explorer.terms.not(n),
            PredLog::Andn => {
                let inv = explorer.terms.not(m);
                explorer.terms.and(n, inv)
            }
        };
        let out = explorer.terms.and(raw, g);
        set_pred_chunk(sve, di, chunk, out);
    }
    Ok(())
}

fn pred_chunk(sve: &SveSym, p: u8, chunk: usize, zero: TermId) -> TermId {
    let i = (p as usize) & 15;
    if chunk == 0 {
        sve.p.get(i).copied().unwrap_or(zero)
    } else {
        sve.p_ext
            .get(i)
            .and_then(|c| c.get(chunk - 1).copied())
            .unwrap_or(zero)
    }
}

fn set_pred_chunk(sve: &mut SveSym, p: usize, chunk: usize, val: TermId) {
    if chunk == 0 {
        if p < sve.p.len() {
            sve.p[p] = val;
        }
    } else if p < sve.p_ext.len() {
        while sve.p_ext[p].len() < chunk {
            sve.p_ext[p].push(val);
        }
        sve.p_ext[p][chunk - 1] = val;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::stdio_service::emulation::{
        entry_state, parse_emu_elf, Arch, ImageFormat,
    };

    fn elf64_le(machine: u16, entry: u64, code: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        let mut ph = vec![0u8; 56];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&5u32.to_le_bytes());
        let fileoff = (64 + 56) as u64;
        ph[8..16].copy_from_slice(&fileoff.to_le_bytes());
        ph[16..24].copy_from_slice(&entry.to_le_bytes());
        let filesz = code.len() as u64;
        ph[32..40].copy_from_slice(&filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&filesz.to_le_bytes());
        bytes.extend_from_slice(&ph);
        bytes.extend_from_slice(code);
        bytes
    }

    fn harness_words(words: &[u32]) -> (crate::application::stdio_service::emulation::EmuElf, u64) {
        let entry = 0x400000u64;
        let mut code = Vec::new();
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let bytes = elf64_le(0xb7, entry, &code);
        let elf = parse_emu_elf(&bytes).expect("elf");
        assert_eq!(elf.arch, Arch::AArch64);
        assert_eq!(elf.format, ImageFormat::Elf);
        (elf, entry)
    }

    fn harness() -> (crate::application::stdio_service::emulation::EmuElf, u64) {
        harness_words(&[0xd503201fu32, 0xd65f03c0u32])
    }

    fn decode_word(word: u32) -> SveOp {
        try_decode(word)
            .expect("sve")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn symbolic_ptrue_and_whilelt() {
        let (elf, entry) = harness();
        let entry_st = entry_state(&elf, &format!("{entry:#x}"), 16, &[]).expect("entry");
        let mut explorer = Explorer::new(&elf, 16).expect("explorer");
        let mut state = explorer.initial_state(&entry_st);
        let mut sve = SveSym::new(&mut explorer, 16).expect("sve");
        step(&mut explorer, &mut state, &mut sve, decode_word(0x2518e3e0)).expect("ptrue");
        let p0 = explorer.known_value(sve.p[0]).expect("concrete pred");
        assert_eq!(p0 & 0xffff, 0xffff);
        state.gp[0] = explorer.constant(0, 64);
        state.gp[1] = explorer.constant(3, 64);
        step(&mut explorer, &mut state, &mut sve, decode_word(0x25a11400)).expect("whilelt");
        let p0 = explorer.known_value(sve.p[0]).expect("while pred");
        assert_eq!(p0 & 0xffff, 0x0fff);
        assert_eq!(explorer.known_value(state.flags.zf), Some(0));
        assert_eq!(explorer.known_value(state.flags.cf), Some(1));
    }

    #[test]
    fn symbolic_add_lanes() {
        let (elf, entry) = harness();
        let entry_st = entry_state(&elf, &format!("{entry:#x}"), 8, &[]).expect("entry");
        let mut explorer = Explorer::new(&elf, 8).expect("explorer");
        let mut state = explorer.initial_state(&entry_st);
        let mut sve = SveSym::new(&mut explorer, 16).expect("sve");
        ensure_z(&mut explorer, &mut state);
        state.simd_lo[0] = explorer.constant(2, 64);
        state.simd_lo[1] = explorer.constant(5, 64);
        step(&mut explorer, &mut state, &mut sve, decode_word(0x04a10000)).expect("add");
        let lo = explorer.known_value(state.simd_lo[0]).expect("sum");
        assert_eq!(lo & 0xffff_ffff, 7);
    }

    #[test]
    fn symbolic_unmodelled_refuses_named() {
        let (elf, entry) = harness();
        let entry_st = entry_state(&elf, &format!("{entry:#x}"), 4, &[]).expect("entry");
        let mut explorer = Explorer::new(&elf, 4).expect("explorer");
        let mut state = explorer.initial_state(&entry_st);
        let mut sve = SveSym::new(&mut explorer, 16).expect("sve");
        state.rip = entry;
        // Compact is not in the image; feed try_decode path via a fake by
        // calling the refusal mapping directly through step's decode helper.
        match try_decode(0x05a18020) {
            Some(Err(SveError::Unmodelled { instruction })) => {
                assert_eq!(instruction, "compact");
                let err = Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: instruction.to_string(),
                };
                assert_eq!(err.name(), "unsupported_instruction");
                assert!(err.reason().contains("compact"));
            }
            Some(Ok(_)) => panic!("compact modelled"),
            Some(Err(other)) => panic!("{other}"),
            None => panic!("compact not sve"),
        }
        let _ = (&mut explorer, &mut state, &mut sve);
        let _ = SveSym::default_vl(&mut explorer);
    }

    #[test]
    fn symbolic_try_step_skips_non_sve() {
        let (elf, entry) = harness();
        let entry_st = entry_state(&elf, &format!("{entry:#x}"), 4, &[]).expect("entry");
        let mut explorer = Explorer::new(&elf, 4).expect("explorer");
        let mut state = explorer.initial_state(&entry_st);
        let mut sve = SveSym::new(&mut explorer, 16).expect("sve");
        state.rip = entry;
        let r = try_step(&mut explorer, &mut state, &mut sve).expect("step");
        assert!(r.is_none());
    }

    #[test]
    fn symbolic_try_step_unmodelled_compact() {
        let (elf, entry) = harness_words(&[0x05a18020u32, 0xd65f03c0u32]);
        let entry_st = entry_state(&elf, &format!("{entry:#x}"), 4, &[]).expect("entry");
        let mut explorer = Explorer::new(&elf, 4).expect("explorer");
        let mut state = explorer.initial_state(&entry_st);
        let mut sve = SveSym::new(&mut explorer, 16).expect("sve");
        state.rip = entry;
        match try_step(&mut explorer, &mut state, &mut sve) {
            Err(Refusal::UnsupportedInstruction { class, .. }) => {
                assert_eq!(class, "compact");
            }
            Err(other) => panic!("{}", other.reason()),
            Ok(None) => panic!("compact decoded as not SVE"),
            Ok(Some(_)) => panic!("compact executed"),
        }
    }

    #[test]
    fn symbolic_ld1_from_buffer() {
        let (elf, entry) = harness();
        let entry_st = entry_state(&elf, &format!("{entry:#x}"), 16, &[]).expect("entry");
        let mut explorer = Explorer::new(&elf, 16).expect("explorer");
        let mut state = explorer.initial_state(&entry_st);
        let mut sve = SveSym::new(&mut explorer, 16).expect("sve");
        step(&mut explorer, &mut state, &mut sve, decode_word(0x2598e3e0)).expect("ptrue p0.s");
        // x0 already points at the symbolic buffer.
        step(&mut explorer, &mut state, &mut sve, decode_word(0xa540a000)).expect("ld1w");
        // First lane is input[0..3], little-endian.
        let lane = {
            let chunks = z_chunks(&mut explorer, &state, &sve, 0);
            extract_lane(&mut explorer, &chunks, 0, 4, 0).expect("lane")
        };
        assert!(!explorer.terms.input_indices(lane).is_empty());
    }
}
