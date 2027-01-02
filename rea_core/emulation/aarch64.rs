//! Bounded in-process AArch64 function emulation for GAP-7.5.2.
//!
//! Concrete interpreter over little-endian A64 encodings. No host execution
//! of image bytes. Built-in libc stubs match the x86 emulator's heap and
//! taint model. Pure std; no third-party crates.

use std::time::{Duration, Instant};

use super::taint::{self, Val, ValueTaint};
use super::{
    cert_multi, coalesce_bytes, parse_reg_override, plan_placements, ArgPlacement, ArgSpec,
    CertificateStep, EmuElf, Memory, RegOverride, Stop, ARGS_BASE, BUILTIN_NAMES, HEAP_BASE,
    RETURN_SENTINEL, STACK_BASE, normalize_symbol,
};
use super::sve::{self, SveError, SveGpr, SveMem, SveOp, SveState};

const HEAP_GAP: u64 = 16;
const MAX_BLOCKS: usize = 65536;
const STRING_SCAN_LIMIT: u64 = 64 << 20;
const WALL_CHECK_STEPS: u32 = 1024;
const MAX_CALL_ROWS: usize = 256;
const MAX_WRITTEN_ROWS: usize = 32;
/// The most bytes one written range carries into a certificate step.
const MAX_CERT_BYTES: usize = 64;
const MAX_ARGS: usize = 16;
const MAX_BUFFERS_TOTAL: usize = 4 << 20;

// ---------------------------------------------------------------- outcome

pub(crate) struct A64Outcome {
    pub stop: Stop,
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: u8,
    pub v: [[u8; 16]; 32],
    pub executed: u64,
    pub calls: Vec<(u32, u64, String, String)>,
    pub written_ranges: Vec<(u64, u64)>,
    /// The bytes each written range holds at the stop, so a certificate can
    /// compare a claimed store against what the engine really wrote.
    pub written: Vec<(u64, Vec<u8>)>,
    pub reg_taint: [u64; 31],
    pub mem_taint_runs: Vec<(u64, u64, u64)>,
    /// The instruction-by-instruction trace a certificate is checked against,
    /// recorded when the run was given a step budget.
    pub steps: Vec<CertificateStep>,
    /// Set when the run executed more instructions than the recording budget.
    pub steps_truncated: bool,
}

// ---------------------------------------------------------------- decode

#[inline]
fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & if hi - lo >= 31 { u32::MAX } else { (1u32 << (hi - lo + 1)) - 1 }
}

fn sex(v: u64, width: u32) -> i64 {
    if width == 0 {
        return 0;
    }
    let shift = 64 - width.min(64);
    ((v << shift) as i64) >> shift
}

fn mask_width(sf: bool) -> u64 {
    if sf { u64::MAX } else { 0xffff_ffff }
}

fn ror_width(val: u64, rot: u32, width: u32) -> u64 {
    let width = width.max(1).min(64);
    let m = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
    let v = val & m;
    let r = rot % width;
    if r == 0 {
        v
    } else {
        ((v >> r) | (v << (width - r))) & m
    }
}

fn replicate_elem(elem: u64, esize: u32, datasize: u32) -> u64 {
    let esize = esize.max(1).min(64);
    let datasize = datasize.min(64);
    let em = if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let e = elem & em;
    let mut out = 0u64;
    let mut at = 0u32;
    while at < datasize {
        out |= e << at;
        at += esize;
    }
    if datasize >= 64 {
        out
    } else {
        out & ((1u64 << datasize) - 1)
    }
}

/// ARM DecodeBitMasks: `(wmask, tmask)`.
fn decode_bit_masks(
    immn: u32,
    imms: u32,
    immr: u32,
    immediate: bool,
    datasize: u32,
) -> Option<(u64, u64)> {
    let packed = ((immn & 1) << 6) | ((!imms) & 0x3f);
    if packed == 0 {
        return None;
    }
    let len = 31 - packed.leading_zeros();
    if len < 1 {
        return None;
    }
    let esize = 1u32 << len;
    if esize > datasize {
        return None;
    }
    let levels = (1u32 << len) - 1;
    if immediate && (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let welem = if s >= 63 { u64::MAX } else { (1u64 << (s + 1)) - 1 };
    let wmask = replicate_elem(ror_width(welem, r, esize), esize, datasize);
    let diff = s.wrapping_sub(r) & 0x3f;
    let d = diff & levels;
    let telem = if d >= 63 { u64::MAX } else { (1u64 << (d + 1)) - 1 };
    let tmask = replicate_elem(telem, esize, datasize);
    Some((wmask, tmask))
}

fn decode_logical_imm(immn: u32, imms: u32, immr: u32, sf: bool) -> Option<u64> {
    let ds = if sf { 64 } else { 32 };
    let (wmask, _) = decode_bit_masks(immn, imms, immr, true, ds)?;
    Some(if sf { wmask } else { wmask & 0xffff_ffff })
}

fn shift_imm(val: u64, kind: u32, amount: u32, datasize: u32) -> u64 {
    let m = if datasize >= 64 { u64::MAX } else { (1u64 << datasize) - 1 };
    let v = val & m;
    let amount = if datasize >= 64 { amount & 63 } else { amount & 31 };
    match kind & 3 {
        0 => v.wrapping_shl(amount) & m,
        1 => v >> amount,
        2 => ((sex(v, datasize) >> amount) as u64) & m,
        _ => ror_width(v, amount, datasize),
    }
}

fn shift_var(val: u64, kind: u32, amount: u64, sf: bool) -> u64 {
    let ds = if sf { 64 } else { 32 };
    let amt = if sf { (amount & 63) as u32 } else { (amount & 31) as u32 };
    shift_imm(val, kind, amt, ds)
}

fn extend_reg(val: u64, option: u32, amount: u32, sf: bool) -> u64 {
    let width = match option & 3 {
        0 => 8,
        1 => 16,
        2 => 32,
        _ => 64,
    };
    let m = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
    let v = val & m;
    let ext = if option & 4 != 0 {
        (sex(v, width) as u64).wrapping_shl(amount)
    } else {
        v.wrapping_shl(amount)
    };
    ext & mask_width(sf)
}

fn elem_from_imm5(imm5: u32) -> Option<(u8, u8)> {
    if imm5 & 1 != 0 {
        Some((0, ((imm5 >> 1) & 0xf) as u8))
    } else if imm5 & 2 != 0 {
        Some((1, ((imm5 >> 2) & 7) as u8))
    } else if imm5 & 4 != 0 {
        Some((2, ((imm5 >> 3) & 3) as u8))
    } else if imm5 & 8 != 0 {
        Some((3, ((imm5 >> 4) & 1) as u8))
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug)]
struct MemOp {
    rt: u8,
    rn: u8,
    rm: u8,
    size: u8,
    load: bool,
    simd: bool,
    /// 0 unsigned, 1 sign-to-32, 2 sign-to-64.
    signed: u8,
    /// 0 unsigned-imm, 1 unscaled, 2 post, 3 pre, 4 reg-off, 5 literal.
    mode: u8,
    imm: i32,
    option: u8,
    sh: bool,
}

#[derive(Clone, Copy, Debug)]
struct PairOp {
    rt: u8,
    rt2: u8,
    rn: u8,
    size: u8,
    load: bool,
    simd: bool,
    signed: bool,
    /// 0 offset, 1 post, 2 pre.
    mode: u8,
    imm: i32,
}

#[derive(Clone, Copy, Debug)]
enum Inst {
    Nop,
    AddSubImm { sf: bool, s: bool, sub: bool, rd: u8, rn: u8, imm12: u16, sh: bool },
    AddSubShift {
        sf: bool,
        s: bool,
        sub: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: u8,
        amount: u8,
    },
    AddSubExt {
        sf: bool,
        s: bool,
        sub: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        option: u8,
        amount: u8,
    },
    AddSubCarry { sf: bool, s: bool, sub: bool, rd: u8, rn: u8, rm: u8 },
    LogicImm { sf: bool, op: u8, s: bool, rd: u8, rn: u8, imm: u64 },
    LogicShift {
        sf: bool,
        op: u8,
        invert: bool,
        s: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: u8,
        amount: u8,
    },
    MovWide { sf: bool, opc: u8, hw: u8, rd: u8, imm16: u16 },
    Adr { rd: u8, page: bool, imm: i64 },
    Bfm { sf: bool, opc: u8, rd: u8, rn: u8, nbit: u8, immr: u8, imms: u8 },
    Extr { sf: bool, rd: u8, rn: u8, rm: u8, imms: u8 },
    ShiftV { sf: bool, rd: u8, rn: u8, rm: u8, kind: u8 },
    Madd { sf: bool, rd: u8, rn: u8, rm: u8, ra: u8, sub: bool },
    MulLl { rd: u8, rn: u8, rm: u8, ra: u8, signed: bool, sub: bool },
    MulH { rd: u8, rn: u8, rm: u8, signed: bool },
    Div { sf: bool, rd: u8, rn: u8, rm: u8, signed: bool },
    Csel { sf: bool, rd: u8, rn: u8, rm: u8, cond: u8, kind: u8 },
    Ccmp { sf: bool, rn: u8, rm_imm: u8, cond: u8, nzcv: u8, imm: bool, ccmn: bool },
    Clz { sf: bool, rd: u8, rn: u8 },
    Rbit { sf: bool, rd: u8, rn: u8 },
    Rev { sf: bool, rd: u8, rn: u8, opc: u8 },
    Mem(MemOp),
    Pair(PairOp),
    BImm { link: bool, off: i64 },
    Br { rn: u8, link: bool, is_ret: bool },
    BCond { cond: u8, off: i64 },
    Cbz { sf: bool, rt: u8, off: i64, nz: bool },
    Tbz { rt: u8, bit: u8, off: i64, nz: bool },
    Fp1 { ptype: u8, rd: u8, rn: u8, opc: u8 },
    Fp2 { ptype: u8, rd: u8, rn: u8, rm: u8, opc: u8 },
    Fp3 { ptype: u8, rd: u8, rn: u8, rm: u8, ra: u8, o1: bool, o0: bool },
    FmovImm { ptype: u8, rd: u8, imm8: u8 },
    Fcmp { ptype: u8, rn: u8, rm: u8, zero: bool },
    Fcsel { ptype: u8, rd: u8, rn: u8, rm: u8, cond: u8 },
    Cvt { sf: bool, ptype: u8, rd: u8, rn: u8, kind: u8 },
    Fcvt { rd: u8, rn: u8, dst: u8, src: u8 },
    VecBin { q: bool, size: u8, rd: u8, rn: u8, rm: u8, op: u8 },
    VecDup { q: bool, rd: u8, rn: u8, size: u8, index: u8, from_gp: bool },
    VecIns { rd: u8, rn: u8, size: u8, didx: u8, sidx: u8, from_gp: bool },
    VecMov { q: bool, rd: u8, rn: u8, size: u8, index: u8, signed: bool },
    Sve(SveOp),
}

fn gpr_access(size: u32, opc: u32) -> Option<(u8, bool, u8)> {
    match (size, opc) {
        (0, 0) => Some((1, false, 0)),
        (0, 1) => Some((1, true, 0)),
        (0, 2) => Some((1, true, 2)),
        (0, 3) => Some((1, true, 1)),
        (1, 0) => Some((2, false, 0)),
        (1, 1) => Some((2, true, 0)),
        (1, 2) => Some((2, true, 2)),
        (1, 3) => Some((2, true, 1)),
        (2, 0) => Some((4, false, 0)),
        (2, 1) => Some((4, true, 0)),
        (2, 2) => Some((4, true, 2)),
        (3, 0) => Some((8, false, 0)),
        (3, 1) => Some((8, true, 0)),
        _ => None,
    }
}

fn simd_access(size: u32, opc: u32) -> Option<(u8, bool)> {
    match (size, opc) {
        (0, 0) => Some((1, false)),
        (0, 1) => Some((1, true)),
        (1, 0) => Some((2, false)),
        (1, 1) => Some((2, true)),
        (2, 0) => Some((4, false)),
        (2, 1) => Some((4, true)),
        (3, 0) => Some((8, false)),
        (3, 1) => Some((8, true)),
        (0, 2) => Some((16, false)),
        (0, 3) => Some((16, true)),
        _ => None,
    }
}

fn decode(word: u32) -> Result<Inst, &'static str> {
    match sve::try_decode(word) {
        Some(Ok(op)) => return Ok(Inst::Sve(op)),
        Some(Err(err)) => {
            return Err(err.instruction().unwrap_or("sve-unmodelled"));
        }
        None => {}
    }
    // HINT / NOP / BTI / PAC-as-hint / barriers in the hint space.
    if (word & 0xffff_f01f) == 0xd503_201f || (word & 0xffff_f01f) == 0xd503_301f {
        return Ok(Inst::Nop);
    }

    let group = bits(word, 28, 25);
    match group {
        0b1000 | 0b1001 => decode_dp_imm(word),
        0b1010 | 0b1011 => decode_branch(word),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => decode_ldst(word),
        0b0101 | 0b1101 => decode_dp_reg(word),
        0b0111 | 0b1111 => decode_fpsimd(word),
        _ => Err("unallocated AArch64 group"),
    }
}

fn decode_dp_imm(word: u32) -> Result<Inst, &'static str> {
    let op0 = bits(word, 25, 23);
    let sf = bits(word, 31, 31) != 0;
    let rd = bits(word, 4, 0) as u8;
    let rn = bits(word, 9, 5) as u8;
    match op0 {
        0b000 | 0b001 => {
            // ADR / ADRP: bits 28-24 = 10000
            if bits(word, 28, 24) != 0b10000 {
                return Err("pc-relative");
            }
            let immlo = bits(word, 30, 29);
            let immhi = bits(word, 23, 5);
            let imm21 = (immhi << 2) | immlo;
            let page = bits(word, 31, 31) != 0;
            let imm = if page {
                sex((imm21 as u64) << 12, 33)
            } else {
                sex(imm21 as u64, 21)
            };
            Ok(Inst::Adr { rd, page, imm })
        }
        0b010 => {
            // ADD/SUB immediate: bits 28-24 = 10001, bit 23 = sh
            if bits(word, 28, 24) != 0b10001 {
                return Err("add/sub imm");
            }
            Ok(Inst::AddSubImm {
                sf,
                s: bits(word, 29, 29) != 0,
                sub: bits(word, 30, 30) != 0,
                rd,
                rn,
                imm12: bits(word, 21, 10) as u16,
                sh: bits(word, 22, 22) != 0,
            })
        }
        0b100 => {
            // Logical immediate
            if bits(word, 28, 23) != 0b100100 {
                return Err("logical imm");
            }
            let immn = bits(word, 22, 22);
            let immr = bits(word, 21, 16);
            let imms = bits(word, 15, 10);
            if !sf && immn != 0 {
                return Err("logical imm N");
            }
            let imm = decode_logical_imm(immn, imms, immr, sf).ok_or("logical immediate")?;
            let opc = bits(word, 30, 29) as u8;
            Ok(Inst::LogicImm { sf, op: opc, s: opc == 3, rd, rn, imm })
        }
        0b101 => {
            if bits(word, 28, 23) != 0b100101 {
                return Err("move wide");
            }
            Ok(Inst::MovWide {
                sf,
                opc: bits(word, 30, 29) as u8,
                hw: bits(word, 22, 21) as u8,
                rd,
                imm16: bits(word, 20, 5) as u16,
            })
        }
        0b110 => {
            if bits(word, 28, 23) != 0b100110 {
                return Err("bitfield");
            }
            Ok(Inst::Bfm {
                sf,
                opc: bits(word, 30, 29) as u8,
                rd,
                rn,
                nbit: bits(word, 22, 22) as u8,
                immr: bits(word, 21, 16) as u8,
                imms: bits(word, 15, 10) as u8,
            })
        }
        0b111 => {
            if bits(word, 28, 23) != 0b100111 {
                return Err("extract");
            }
            Ok(Inst::Extr {
                sf,
                rd,
                rn,
                rm: bits(word, 20, 16) as u8,
                imms: bits(word, 15, 10) as u8,
            })
        }
        _ => Err("dp immediate"),
    }
}

fn decode_branch(word: u32) -> Result<Inst, &'static str> {
    // B / BL: bits 30-26 = 00101
    if bits(word, 30, 26) == 0b00101 {
        let imm26 = bits(word, 25, 0);
        return Ok(Inst::BImm {
            link: bits(word, 31, 31) != 0,
            off: sex((imm26 as u64) << 2, 28),
        });
    }
    // B.cond: 01010100 imm19 0 cond
    if bits(word, 31, 24) == 0x54 && bits(word, 4, 4) == 0 {
        let imm19 = bits(word, 23, 5);
        return Ok(Inst::BCond {
            cond: bits(word, 3, 0) as u8,
            off: sex((imm19 as u64) << 2, 21),
        });
    }
    // CBZ / CBNZ: bits 30-25 = 011010
    if bits(word, 30, 25) == 0b011010 {
        let imm19 = bits(word, 23, 5);
        return Ok(Inst::Cbz {
            sf: bits(word, 31, 31) != 0,
            rt: bits(word, 4, 0) as u8,
            off: sex((imm19 as u64) << 2, 21),
            nz: bits(word, 24, 24) != 0,
        });
    }
    // TBZ / TBNZ: bits 30-25 = 011011
    if bits(word, 30, 25) == 0b011011 {
        let b40 = bits(word, 23, 19);
        let b5 = bits(word, 31, 31);
        let imm14 = bits(word, 18, 5);
        return Ok(Inst::Tbz {
            rt: bits(word, 4, 0) as u8,
            bit: ((b5 << 5) | b40) as u8,
            off: sex((imm14 as u64) << 2, 16),
            nz: bits(word, 24, 24) != 0,
        });
    }
    // BR / BLR / RET: bits 31-25 = 1101011
    if bits(word, 31, 25) == 0b1101011 {
        let opc = bits(word, 24, 21);
        let rn = bits(word, 9, 5) as u8;
        return match opc {
            0b0000 => Ok(Inst::Br { rn, link: false, is_ret: false }),
            0b0001 => Ok(Inst::Br { rn, link: true, is_ret: false }),
            0b0010 => Ok(Inst::Br { rn, link: false, is_ret: true }),
            _ => Err("branch register"),
        };
    }
    Err("branch")
}

fn decode_ldst(word: u32) -> Result<Inst, &'static str> {
    let v = bits(word, 26, 26) != 0;
    let rt = bits(word, 4, 0) as u8;
    let rn = bits(word, 9, 5) as u8;
    let size = bits(word, 31, 30);

    // Load literal: bits 29-27 = 011, bits 25-24 = 00
    if bits(word, 29, 27) == 0b011 && bits(word, 25, 24) == 0 {
        let opc = size;
        let imm19 = bits(word, 23, 5);
        let off = sex((imm19 as u64) << 2, 21) as i32;
        if !v {
            if opc == 3 {
                return Ok(Inst::Nop); // PRFM
            }
            let (bytes, signed) = match opc {
                0 => (4u8, 0u8),
                1 => (8, 0),
                2 => (4, 2),
                _ => return Err("literal"),
            };
            return Ok(Inst::Mem(MemOp {
                rt,
                rn: 31,
                rm: 31,
                size: bytes,
                load: true,
                simd: false,
                signed,
                mode: 5,
                imm: off,
                option: 0,
                sh: false,
            }));
        }
        let bytes = match opc {
            0 => 4u8,
            1 => 8,
            2 => 16,
            _ => return Err("simd literal"),
        };
        return Ok(Inst::Mem(MemOp {
            rt,
            rn: 31,
            rm: 31,
            size: bytes,
            load: true,
            simd: true,
            signed: 0,
            mode: 5,
            imm: off,
            option: 0,
            sh: false,
        }));
    }

    // Load/store pair: bits 29-27 = 101
    if bits(word, 29, 27) == 0b101 {
        let opc = size;
        let l = bits(word, 22, 22) != 0;
        let mode_bits = bits(word, 24, 23);
        let mode = match mode_bits {
            0b01 => 1u8,
            0b10 => 0,
            0b11 => 2,
            _ => return Err("pair addressing"),
        };
        let imm7 = sex(bits(word, 21, 15) as u64, 7) as i32;
        let rt2 = bits(word, 14, 10) as u8;
        let (bytes, signed) = if v {
            match opc {
                0 => (4u8, false),
                1 => (8, false),
                2 => (16, false),
                _ => return Err("simd pair size"),
            }
        } else {
            match opc {
                0 => (4u8, false),
                1 => {
                    if !l {
                        return Err("stpsw");
                    }
                    (4, true)
                }
                2 => (8, false),
                _ => return Err("pair size"),
            }
        };
        return Ok(Inst::Pair(PairOp {
            rt,
            rt2,
            rn,
            size: bytes,
            load: l,
            simd: v,
            signed,
            mode,
            imm: imm7 * bytes as i32,
        }));
    }

    // Load/store register (unsigned / unscaled / pre / post / reg)
    let top = bits(word, 29, 24);
    let opc = bits(word, 23, 22);
    let (bytes, load, signed) = if v {
        let (b, l) = simd_access(size, opc).ok_or("simd ldr/str")?;
        (b, l, 0u8)
    } else {
        gpr_access(size, opc).ok_or("gpr ldr/str")?
    };

    if top == 0b111001 || top == 0b111101 {
        // unsigned offset
        let imm12 = bits(word, 21, 10);
        return Ok(Inst::Mem(MemOp {
            rt,
            rn,
            rm: 31,
            size: bytes,
            load,
            simd: v,
            signed,
            mode: 0,
            imm: (imm12 * bytes as u32) as i32,
            option: 0,
            sh: false,
        }));
    }

    if top == 0b111000 || top == 0b111100 {
        let rm = bits(word, 20, 16) as u8;
        let imm9 = sex(bits(word, 20, 12) as u64, 9) as i32;
        if bits(word, 21, 21) == 1 && bits(word, 11, 10) == 0b10 {
            return Ok(Inst::Mem(MemOp {
                rt,
                rn,
                rm,
                size: bytes,
                load,
                simd: v,
                signed,
                mode: 4,
                imm: 0,
                option: bits(word, 15, 13) as u8,
                sh: bits(word, 12, 12) != 0,
            }));
        }
        if bits(word, 21, 21) != 0 {
            return Err("ldst register");
        }
        let mode = match bits(word, 11, 10) {
            0b00 => 1u8,
            0b01 => 2,
            0b11 => 3,
            _ => return Err("ldst index"),
        };
        return Ok(Inst::Mem(MemOp {
            rt,
            rn,
            rm: 31,
            size: bytes,
            load,
            simd: v,
            signed,
            mode,
            imm: imm9,
            option: 0,
            sh: false,
        }));
    }

    Err("load/store")
}

fn decode_dp_reg(word: u32) -> Result<Inst, &'static str> {
    let sf = bits(word, 31, 31) != 0;
    let rd = bits(word, 4, 0) as u8;
    let rn = bits(word, 9, 5) as u8;
    let rm = bits(word, 20, 16) as u8;

    // Logical shifted register: bits 28-24 = 01010
    if bits(word, 28, 24) == 0b01010 {
        let opc = bits(word, 30, 29) as u8;
        return Ok(Inst::LogicShift {
            sf,
            op: opc,
            invert: bits(word, 21, 21) != 0,
            s: opc == 3,
            rd,
            rn,
            rm,
            shift: bits(word, 23, 22) as u8,
            amount: bits(word, 15, 10) as u8,
        });
    }

    // Add/subtract shifted or extended: bits 28-24 = 01011
    if bits(word, 28, 24) == 0b01011 {
        let s = bits(word, 29, 29) != 0;
        let sub = bits(word, 30, 30) != 0;
        if bits(word, 21, 21) == 0 {
            return Ok(Inst::AddSubShift {
                sf,
                s,
                sub,
                rd,
                rn,
                rm,
                shift: bits(word, 23, 22) as u8,
                amount: bits(word, 15, 10) as u8,
            });
        }
        return Ok(Inst::AddSubExt {
            sf,
            s,
            sub,
            rd,
            rn,
            rm,
            option: bits(word, 15, 13) as u8,
            amount: bits(word, 12, 10) as u8,
        });
    }

    // ADC / SBC: bits 28-21 = 11010000
    if bits(word, 28, 21) == 0b11010000 {
        return Ok(Inst::AddSubCarry {
            sf,
            s: bits(word, 29, 29) != 0,
            sub: bits(word, 30, 30) != 0,
            rd,
            rn,
            rm,
        });
    }

    // CCMP / CCMN: bits 28-21 = 11010010
    if bits(word, 28, 21) == 0b11010010 {
        return Ok(Inst::Ccmp {
            sf,
            rn,
            rm_imm: rm,
            cond: bits(word, 15, 12) as u8,
            nzcv: bits(word, 3, 0) as u8,
            imm: bits(word, 11, 11) != 0,
            ccmn: bits(word, 30, 30) == 0,
        });
    }

    // CSEL family: bits 28-21 = 11010100
    if bits(word, 28, 21) == 0b11010100 {
        let op = bits(word, 30, 30);
        let op2 = bits(word, 11, 10);
        let kind = match (op, op2) {
            (0, 0b00) => 0u8,
            (0, 0b01) => 1,
            (1, 0b00) => 2,
            (1, 0b01) => 3,
            _ => return Err("csel"),
        };
        return Ok(Inst::Csel {
            sf,
            rd,
            rn,
            rm,
            cond: bits(word, 15, 12) as u8,
            kind,
        });
    }

    // Data-processing 3 source (MADD family): bits 28-24 = 11011
    if bits(word, 28, 24) == 0b11011 && bits(word, 30, 29) == 0 {
        let op31 = bits(word, 23, 21);
        let o0 = bits(word, 15, 15) != 0;
        let ra = bits(word, 14, 10) as u8;
        return match op31 {
            0b000 => Ok(Inst::Madd { sf, rd, rn, rm, ra, sub: o0 }),
            0b001 => Ok(Inst::MulLl { rd, rn, rm, ra, signed: true, sub: o0 }),
            0b010 if !o0 => Ok(Inst::MulH { rd, rn, rm, signed: true }),
            0b101 => Ok(Inst::MulLl { rd, rn, rm, ra, signed: false, sub: o0 }),
            0b110 if !o0 => Ok(Inst::MulH { rd, rn, rm, signed: false }),
            _ => Err("dp 3-source"),
        };
    }

    // Data-processing 2 source: bits 30-21 = 0011010110
    if bits(word, 30, 21) == 0b0011010110 {
        let opcode = bits(word, 15, 10);
        return match opcode {
            0b000010 => Ok(Inst::Div { sf, rd, rn, rm, signed: false }),
            0b000011 => Ok(Inst::Div { sf, rd, rn, rm, signed: true }),
            0b001000 => Ok(Inst::ShiftV { sf, rd, rn, rm, kind: 0 }),
            0b001001 => Ok(Inst::ShiftV { sf, rd, rn, rm, kind: 1 }),
            0b001010 => Ok(Inst::ShiftV { sf, rd, rn, rm, kind: 2 }),
            0b001011 => Ok(Inst::ShiftV { sf, rd, rn, rm, kind: 3 }),
            _ => Err("dp 2-source"),
        };
    }

    // Data-processing 1 source: bits 30-21 = 1011010110
    if bits(word, 30, 21) == 0b1011010110 {
        let opcode = bits(word, 15, 10);
        return match opcode {
            0b000000 => Ok(Inst::Rbit { sf, rd, rn }),
            0b000001 | 0b000010 | 0b000011 => Ok(Inst::Rev { sf, rd, rn, opc: opcode as u8 }),
            0b000100 => Ok(Inst::Clz { sf, rd, rn }),
            _ => Err("dp 1-source"),
        };
    }

    Err("dp register")
}

fn decode_fpsimd(word: u32) -> Result<Inst, &'static str> {
    let op24 = bits(word, 28, 24);
    if op24 == 0b11110 || op24 == 0b11111 {
        return decode_fp(word);
    }
    decode_simd(word)
}

fn decode_fp(word: u32) -> Result<Inst, &'static str> {
    let ptype = bits(word, 23, 22) as u8;
    if ptype == 2 {
        return Err("fp ptype");
    }
    let rd = bits(word, 4, 0) as u8;
    let rn = bits(word, 9, 5) as u8;
    let rm = bits(word, 20, 16) as u8;
    if bits(word, 28, 24) == 0b11111 && bits(word, 30, 29) == 0 {
        return Ok(Inst::Fp3 {
            ptype,
            rd,
            rn,
            rm,
            ra: bits(word, 14, 10) as u8,
            o1: bits(word, 21, 21) != 0,
            o0: bits(word, 15, 15) != 0,
        });
    }
    if bits(word, 28, 24) != 0b11110 || bits(word, 21, 21) != 1 {
        return Err("fp");
    }
    if bits(word, 14, 10) == 0b10000 {
        let opcode = bits(word, 20, 15);
        return match opcode {
            0b000000 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 0 }),
            0b000001 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 1 }),
            0b000010 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 2 }),
            0b000011 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 3 }),
            0b000100 => Ok(Inst::Fcvt { rd, rn, dst: 0, src: ptype }),
            0b000101 => Ok(Inst::Fcvt { rd, rn, dst: 1, src: ptype }),
            0b000111 => Ok(Inst::Fcvt { rd, rn, dst: 3, src: ptype }),
            // FRINT family, opcode bits 20-15. 0b001101 is unallocated.
            0b001000 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 4 }), // frintn
            0b001001 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 5 }), // frintp
            0b001010 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 6 }), // frintm
            0b001011 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 7 }), // frintz
            0b001100 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 8 }), // frinta
            0b001110 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 9 }), // frintx
            0b001111 => Ok(Inst::Fp1 { ptype, rd, rn, opc: 10 }), // frinti
            // FRINT32Z/32X force single width, FRINT64Z/64X force double
            // width; the word's ptype bits already carry that width, and the
            // ptype == 2 guard above rejects the f16 encodings.
            0b010000 => Ok(Inst::Fp1 { ptype: 0, rd, rn, opc: 7 }), // frint32z
            0b010001 => Ok(Inst::Fp1 { ptype: 0, rd, rn, opc: 9 }), // frint32x
            0b010010 => Ok(Inst::Fp1 { ptype: 1, rd, rn, opc: 7 }), // frint64z
            0b010011 => Ok(Inst::Fp1 { ptype: 1, rd, rn, opc: 9 }), // frint64x
            _ => Err("fp 1-source"),
        };
    }
    if bits(word, 11, 10) == 0b10 {
        let opcode = bits(word, 15, 12);
        let opc = match opcode {
            0b0000 => 0u8,
            0b0001 => 1,
            0b0010 => 2,
            0b0011 => 3,
            0b0100 => 4, // fmax
            0b0101 => 5, // fmin
            0b0110 => 6, // fmaxnm
            0b0111 => 7, // fminnm
            0b1000 => 8, // fnmul
            _ => return Err("fp 2-source"),
        };
        return Ok(Inst::Fp2 { ptype, rd, rn, rm, opc });
    }
    // FCMP / FCMPE: bits 15-10 = 001000; opcode2 bit 3 selects #0.0
    if bits(word, 15, 10) == 0b001000 {
        return Ok(Inst::Fcmp {
            ptype,
            rn,
            rm,
            zero: bits(word, 3, 3) != 0,
        });
    }
    if bits(word, 11, 10) == 0b11 {
        return Ok(Inst::Fcsel {
            ptype,
            rd,
            rn,
            rm,
            cond: bits(word, 15, 12) as u8,
        });
    }
    if bits(word, 15, 10) == 0 {
        let sf = bits(word, 31, 31) != 0;
        let rmode = bits(word, 20, 19);
        let opcode = bits(word, 18, 16);
        let kind = match (rmode, opcode) {
            (0b00, 0b010) => 0u8,
            (0b00, 0b011) => 1,
            (0b11, 0b000) => 2,
            (0b11, 0b001) => 3,
            (0b00, 0b111) => 4,
            (0b00, 0b110) => 5,
            _ => return Err("fp convert"),
        };
        return Ok(Inst::Cvt { sf, ptype, rd, rn, kind });
    }
    // FMOV (immediate): bits 12-5 = 10000000; ftype in bits 23-22.
    if bits(word, 12, 5) == 0b1000_0000 {
        return Ok(Inst::FmovImm {
            ptype,
            rd,
            imm8: bits(word, 20, 13) as u8,
        });
    }
    Err("fp")
}

/// FMIN semantics: a NaN operand propagates (the first NaN in program
/// order, payload preserved); two zeros produce negative zero when either
/// is negative. Used by the Fp2 exec arm.
fn fp_min(a: f64, b: f64) -> f64 {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        };
    }
    a.min(b)
}

/// FMAX semantics: the mirror of `fp_min` — first NaN propagates, and two
/// zeros produce negative zero only when both are negative.
fn fp_max(a: f64, b: f64) -> f64 {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a.is_sign_negative() && b.is_sign_negative() {
            -0.0
        } else {
            0.0
        };
    }
    a.max(b)
}

/// ARMv8 VFPExpandImm — expand an 8-bit FP immediate to f32/f64 bits.
fn vfp_expand_imm(imm8: u8, ptype: u8) -> f64 {
    let sign = (imm8 >> 7) & 1;
    let exp_top = (imm8 >> 6) & 1;
    let exp_rest = (imm8 >> 4) & 3;
    let frac = imm8 & 0xf;
    if ptype == 0 {
        let bits = (u32::from(sign) << 31)
            | ((u32::from(!exp_top & 1)) << 30)
            | ((if exp_top == 1 { 0x1fu32 } else { 0 }) << 25)
            | (u32::from(exp_rest) << 23)
            | (u32::from(frac) << 19);
        f32::from_bits(bits) as f64
    } else {
        let bits = (u64::from(sign) << 63)
            | ((u64::from(!exp_top & 1)) << 62)
            | ((if exp_top == 1 { 0xffu64 } else { 0 }) << 54)
            | (u64::from(exp_rest) << 52)
            | (u64::from(frac) << 48);
        f64::from_bits(bits)
    }
}

fn decode_simd(word: u32) -> Result<Inst, &'static str> {
    let q = bits(word, 30, 30) != 0;
    let u = bits(word, 29, 29) != 0;
    let rd = bits(word, 4, 0) as u8;
    let rn = bits(word, 9, 5) as u8;
    let rm = bits(word, 20, 16) as u8;

    // Advanced SIMD copy: bits 28-21 = 01110000
    if bits(word, 28, 21) == 0b01110000 && bits(word, 15, 15) == 0 && bits(word, 10, 10) == 1 {
        let imm5 = bits(word, 20, 16);
        let (size, index) = elem_from_imm5(imm5).ok_or("simd copy imm5")?;
        let imm4 = bits(word, 14, 11);
        if u {
            // INS (element): op=1
            let (ssize, sidx) = if size == 0 {
                (0u8, (imm4 & 0xf) as u8)
            } else if size == 1 {
                (1, ((imm4 >> 1) & 7) as u8)
            } else if size == 2 {
                (2, ((imm4 >> 2) & 3) as u8)
            } else {
                (3, ((imm4 >> 3) & 1) as u8)
            };
            return Ok(Inst::VecIns { rd, rn, size: ssize, didx: index, sidx, from_gp: false });
        }
        return match imm4 {
            0b0000 => Ok(Inst::VecDup { q, rd, rn, size, index, from_gp: false }),
            0b0001 => Ok(Inst::VecDup { q, rd, rn, size, index: 0, from_gp: true }),
            0b0011 => Ok(Inst::VecIns { rd, rn, size, didx: index, sidx: 0, from_gp: true }),
            0b0101 => Ok(Inst::VecMov { q, rd, rn, size, index, signed: true }),
            0b0111 => Ok(Inst::VecMov { q, rd, rn, size, index, signed: false }),
            _ => Err("simd copy"),
        };
    }

    // Three-same: bit 21 = 1, bit 10 = 1, bits 28-24 = 01110
    if bits(word, 28, 24) == 0b01110 && bits(word, 21, 21) == 1 && bits(word, 10, 10) == 1 {
        let size = bits(word, 23, 22) as u8;
        let opcode = bits(word, 15, 11);
        if opcode == 0b00011 {
            let op = match (u, size) {
                (false, 0) => 2u8, // AND
                (false, 1) => return Err("bic"),
                (false, 2) => 3, // ORR
                (false, 3) => return Err("orn"),
                (true, 0) => 4, // EOR
                _ => return Err("simd logic"),
            };
            return Ok(Inst::VecBin { q, size: 0, rd, rn, rm, op });
        }
        if opcode == 0b10000 {
            return Ok(Inst::VecBin {
                q,
                size,
                rd,
                rn,
                rm,
                op: if u { 1 } else { 0 },
            });
        }
        if opcode == 0b10011 && !u {
            return Ok(Inst::VecBin { q, size, rd, rn, rm, op: 5 });
        }
    }
    Err("simd")
}

// ---------------------------------------------------------------- machine

struct HeapBlock {
    start: u64,
    size: u64,
    freed: bool,
}

struct Machine<'a> {
    elf: &'a EmuElf,
    mem: Memory,
    x: [u64; 31],
    x_taint: [ValueTaint; 31],
    sp: u64,
    sp_taint: ValueTaint,
    pc: u64,
    n: bool,
    z: bool,
    c: bool,
    vflag: bool,
    flags_taint: u64,
    vreg: [[u8; 16]; 32],
    v_taint: [[u64; 16]; 32],
    sve: SveState,
    taint: bool,
    advance: bool,
    depth: u32,
    max_depth: u32,
    executed: u64,
    max_instructions: u64,
    wall_ms: u64,
    steps_to_check: u32,
    deadline: Instant,
    calls: Vec<(u32, u64, String, String)>,
    builtin_stubs: bool,
    heap_next: u64,
    heap_blocks: Vec<HeapBlock>,
    heap_limit: u64,
    until: Option<(u64, u32)>,
    until_hits: u32,
    max_written: u64,
    /// The most steps the certificate trace may hold; zero records none.
    step_budget: usize,
    /// The recorded trace, one row per executed instruction.
    trace: Vec<CertificateStep>,
    /// Set when an instruction ran past the recording budget.
    trace_truncated: bool,
}

enum Exec {
    Cont,
    Stop(Stop),
}

/// Image/heap memory as the SVE contiguous load/store host.
struct A64SveMem<'a> {
    mem: &'a mut Memory,
}

impl SveMem for A64SveMem<'_> {
    /// Read the bytes a SVE load transfers.
    ///
    /// `Memory::read_range` is the read that records its bytes for the
    /// certificate trace; the single-byte `Memory::read` records nothing. A
    /// load that read through the recording-free path would leave a
    /// certificate claiming a load and a trace showing no read, so the SVE
    /// load reads through `read_range` and the trace names what was read.
    fn read(&mut self, addr: u64, dst: &mut [u8]) -> Result<(), SveError> {
        match self.mem.read_range(addr, dst.len()) {
            Ok(bytes) => {
                dst.copy_from_slice(&bytes);
                Ok(())
            }
            Err(_) => {
                // `read_range` records nothing when it faults. Name the first
                // byte that did not read, which is the address the caller's
                // fault report must carry.
                let fault = (0..dst.len())
                    .map(|i| addr.wrapping_add(i as u64))
                    .find(|at| self.mem.read(*at).is_err())
                    .unwrap_or(addr);
                Err(SveError::Memory {
                    address: fault,
                    store: false,
                })
            }
        }
    }

    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), SveError> {
        self.mem
            .write_range(addr, src)
            .map_err(|_| SveError::Memory {
                address: addr,
                store: true,
            })
    }
}

impl<'a> Machine<'a> {
    fn nzcv(&self) -> u8 {
        (self.n as u8) << 3 | (self.z as u8) << 2 | (self.c as u8) << 1 | self.vflag as u8
    }

    fn set_nzcv_byte(&mut self, nzcv: u8) {
        self.n = nzcv & 8 != 0;
        self.z = nzcv & 4 != 0;
        self.c = nzcv & 2 != 0;
        self.vflag = nzcv & 1 != 0;
    }

    /// Copy NEON `Vn` into the low 128 bits of `Zn` so SVE sees the alias.
    fn sync_v_into_z(&mut self) {
        for i in 0..32u8 {
            let v = self.vreg[i as usize];
            let z = self.sve.z_bytes_mut(i);
            let n = z.len().min(16);
            z[..n].copy_from_slice(&v[..n]);
        }
    }

    /// Copy the low 128 bits of `Zn` back into `Vn` after an SVE write.
    fn sync_z_into_v(&mut self) {
        for i in 0..32u8 {
            let z = self.sve.z_bytes(i);
            let n = z.len().min(16);
            self.vreg[i as usize][..n].copy_from_slice(&z[..n]);
        }
    }

    fn exec_sve(&mut self, op: SveOp) -> Exec {
        self.sync_v_into_z();
        let mut nzcv = self.nzcv();
        let result = {
            let mut gpr = SveGpr {
                x: &mut self.x,
                sp: &mut self.sp,
                nzcv: &mut nzcv,
            };
            let mut host = A64SveMem {
                mem: &mut self.mem,
            };
            sve::execute(&mut self.sve, &mut gpr, op, &mut host)
        };
        self.set_nzcv_byte(nzcv);
        self.sync_z_into_v();
        match result {
            Ok(()) => Exec::Cont,
            Err(SveError::Memory { address, store }) => {
                let why = if store {
                    format!("SVE store at {address:#x}")
                } else {
                    format!("SVE load at {address:#x}")
                };
                Exec::Stop(self.map_mem_err(address, why))
            }
            Err(e) => Exec::Stop(Stop::Unsupported {
                address: self.pc,
                bytes: self.pc_bytes(),
                why: e.to_string(),
            }),
        }
    }

    fn cond(&self, cond: u8) -> bool {
        let (n, z, c, v) = (self.n, self.z, self.c, self.vflag);
        match cond & 0xf {
            0x0 => z,
            0x1 => !z,
            0x2 => c,
            0x3 => !c,
            0x4 => n,
            0x5 => !n,
            0x6 => v,
            0x7 => !v,
            0x8 => c && !z,
            0x9 => !c || z,
            0xa => n == v,
            0xb => n != v,
            0xc => !z && n == v,
            0xd => z || n != v,
            _ => true,
        }
    }

    fn read_x(&self, n: u8) -> Val {
        if n == 31 {
            Val::plain(0)
        } else {
            Val { bits: self.x[n as usize], taint: self.x_taint[n as usize] }
        }
    }

    fn read_base(&self, n: u8) -> Val {
        if n == 31 {
            Val { bits: self.sp, taint: self.sp_taint }
        } else {
            self.read_x(n)
        }
    }

    fn write_x(&mut self, n: u8, sf: bool, val: Val) {
        if n == 31 {
            return;
        }
        let bits = val.bits & mask_width(sf);
        self.x[n as usize] = bits;
        if !self.taint {
            return;
        }
        let width = if sf { 8 } else { 4 };
        let mut t = ValueTaint::empty();
        for i in 0..8 {
            t.set(i, if i < width { val.taint.get(i) } else { 0 });
        }
        self.x_taint[n as usize] = t;
    }

    fn write_sp(&mut self, sf: bool, val: Val) {
        self.sp = val.bits & mask_width(sf);
        if self.taint {
            let width = if sf { 8 } else { 4 };
            let mut t = ValueTaint::empty();
            for i in 0..8 {
                t.set(i, if i < width { val.taint.get(i) } else { 0 });
            }
            self.sp_taint = t;
        }
    }

    fn write_d(&mut self, n: u8, sf: bool, s: bool, val: Val) {
        if n == 31 {
            if !s {
                self.write_sp(sf, val);
            }
            return;
        }
        self.write_x(n, sf, val);
    }

    fn map_mem_err(&self, addr: u64, why: String) -> Stop {
        if self.mem.write_limit_hit {
            Stop::WrittenLimit { limit: self.max_written }
        } else {
            Stop::Fault { address: addr, why }
        }
    }

    fn load_bytes(&self, addr: u64, n: usize) -> Result<(Vec<u8>, Vec<u64>), Stop> {
        let mut bytes = Vec::with_capacity(n);
        let mut masks = Vec::with_capacity(n);
        for i in 0..n {
            let at = addr.wrapping_add(i as u64);
            let b = self.mem.read(at).map_err(|why| self.map_mem_err(at, why))?;
            bytes.push(b);
            masks.push(if self.taint { self.mem.taint_at(at) } else { 0 });
        }
        Ok((bytes, masks))
    }

    fn store_bytes(&mut self, addr: u64, bytes: &[u8], masks: &[u64]) -> Result<(), Stop> {
        if self.taint {
            self.mem
                .write_labeled(addr, bytes, masks)
                .map_err(|why| self.map_mem_err(addr, why))
        } else {
            self.mem
                .write_range(addr, bytes)
                .map_err(|why| self.map_mem_err(addr, why))
        }
    }

    fn taint_from_masks(masks: &[u64]) -> ValueTaint {
        let mut t = ValueTaint::empty();
        for (i, m) in masks.iter().take(8).enumerate() {
            t.set(i, *m);
        }
        t
    }

    fn val_to_le(val: Val, n: usize) -> (Vec<u8>, Vec<u64>) {
        let mut bytes = Vec::with_capacity(n);
        let mut masks = Vec::with_capacity(n);
        for i in 0..n {
            bytes.push(((val.bits >> (8 * i)) & 0xff) as u8);
            masks.push(val.taint.get(i));
        }
        (bytes, masks)
    }

    fn load_val(&self, addr: u64, n: usize) -> Result<Val, Stop> {
        let (bytes, masks) = self.load_bytes(addr, n)?;
        let mut bits = 0u64;
        for (i, b) in bytes.iter().enumerate() {
            bits |= (*b as u64) << (8 * i);
        }
        Ok(Val { bits, taint: Self::taint_from_masks(&masks) })
    }

    fn store_val(&mut self, addr: u64, n: usize, val: Val) -> Result<(), Stop> {
        let (bytes, masks) = Self::val_to_le(val, n);
        self.store_bytes(addr, &bytes, &masks)
    }

    fn set_flags_add(&mut self, a: u64, b: u64, cin: bool, sub: bool, sf: bool, taint: u64) {
        let width = if sf { 64 } else { 32 };
        let m = mask_width(sf);
        let aa = a & m;
        let bb = if sub { (!b) & m } else { b & m };
        let sum = aa as u128 + bb as u128 + u128::from(cin);
        let result = (sum as u64) & m;
        let c = if width == 64 {
            sum > u64::MAX as u128
        } else {
            (sum >> 32) != 0
        };
        let sign = 1u64 << (width - 1);
        self.n = result & sign != 0;
        self.z = result == 0;
        self.c = c;
        let as_ = aa & sign != 0;
        let bs = bb & sign != 0;
        self.vflag = as_ == bs && as_ != self.n;
        self.flags_taint = taint;
    }

    fn add_sub(
        &mut self,
        a: Val,
        b: Val,
        cin: bool,
        sub: bool,
        sf: bool,
    ) -> Val {
        let m = mask_width(sf);
        let aa = a.bits & m;
        let bb = if sub { (!b.bits) & m } else { b.bits & m };
        let sum = aa as u128 + bb as u128 + u128::from(cin);
        let result = (sum as u64) & m;
        let taint = ValueTaint::carried(&a.taint, &b.taint);
        Val { bits: result, taint }
    }

    fn logic(&self, a: Val, b: Val, op: u8, invert: bool, sf: bool) -> Val {
        let m = mask_width(sf);
        let bb = if invert { !b.bits } else { b.bits } & m;
        let aa = a.bits & m;
        let bits = match op {
            0 => aa & bb,
            1 => aa | bb,
            2 => aa ^ bb,
            _ => aa & bb,
        } & m;
        Val { bits, taint: ValueTaint::merged(&a.taint, &b.taint) }
    }

    fn apply_logic_flags(&mut self, val: Val, sf: bool) {
        let m = mask_width(sf);
        let r = val.bits & m;
        let sign = if sf { 1u64 << 63 } else { 1u64 << 31 };
        self.n = r & sign != 0;
        self.z = r == 0;
        self.c = false;
        self.vflag = false;
        self.flags_taint = val.taint.union();
    }

    fn shift_taint(val: &Val, kind: u8, count: &Val) -> ValueTaint {
        let mut moved = ValueTaint::empty();
        for position in 0..8 {
            let labels = match kind {
                0 => val.taint.prefix(position),
                1 | 2 => ValueTaint::window(&val.taint, position, 7),
                _ => val.taint.union(),
            };
            moved.set(position, labels);
        }
        ValueTaint::merged(&moved, &count.taint)
    }

    fn record_call(&mut self, depth: u32, target: u64, name: &str, resolved: &str) {
        if self.calls.len() < MAX_CALL_ROWS {
            self.calls.push((depth, target, name.to_string(), resolved.to_string()));
        }
    }

    fn resolve_name(&self, target: u64) -> Option<String> {
        if let Some(name) = self.elf.addr_names.get(&target) {
            return Some(name.clone());
        }
        self.plt_import(target)
    }

    fn plt_import(&self, target: u64) -> Option<String> {
        let (lo, hi) = self.elf.plt_range?;
        if target < lo || target >= hi {
            return None;
        }
        let w0 = self.fetch_at(target).ok()?;
        let w1 = self.fetch_at(target.wrapping_add(4)).ok()?;
        // adrp x16, page; ldr x17, [x16, #off]
        if bits(w0, 28, 24) != 0b10000 || bits(w0, 31, 31) != 1 {
            return None;
        }
        if bits(w0, 4, 0) != 16 {
            return None;
        }
        let immlo = bits(w0, 30, 29);
        let immhi = bits(w0, 23, 5);
        let page_off = sex(((immhi << 2) | immlo) as u64, 21) << 12;
        let page = (target & !0xfff).wrapping_add(page_off as u64);
        // LDR Xt, [Xn, #imm12] unsigned offset: size=11 V=0 opc=01
        if bits(w1, 31, 22) != 0x3e5 || bits(w1, 9, 5) != 16 {
            return None;
        }
        let imm12 = bits(w1, 21, 10);
        let slot = page.wrapping_add((imm12 as u64) * 8);
        self.elf.got_symbols.get(&slot).cloned()
    }

    fn fetch_at(&self, addr: u64) -> Result<u32, String> {
        let b0 = self.mem.read(addr)?;
        let b1 = self.mem.read(addr.wrapping_add(1))?;
        let b2 = self.mem.read(addr.wrapping_add(2))?;
        let b3 = self.mem.read(addr.wrapping_add(3))?;
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    fn call_args(&self) -> Vec<u64> {
        let mut out = Vec::with_capacity(MAX_ARGS);
        for i in 0..MAX_ARGS {
            if i < 8 {
                out.push(self.x[i]);
            } else {
                let at = self.sp.wrapping_add(((i - 8) as u64) * 8);
                out.push(self.load_val(at, 8).map(|v| v.bits).unwrap_or(0));
            }
        }
        out
    }

    fn arg_taint(&self, index: usize) -> u64 {
        if index < 8 {
            self.x_taint[index].union()
        } else {
            let at = self.sp.wrapping_add(((index - 8) as u64) * 8);
            self.mem.taint_range_union(at, 8)
        }
    }

    fn go_to(&mut self, target: u64, link: bool) -> Exec {
        let ret = self.pc.wrapping_add(4);
        if link {
            self.write_x(30, true, Val::plain(ret));
        }
        if target == RETURN_SENTINEL {
            return Exec::Stop(Stop::Returned { value: self.x[0] });
        }
        if let Some(name) = self.resolve_name(target) {
            let normalized = normalize_symbol(&name);
            if self.builtin_stubs && BUILTIN_NAMES.contains(&normalized.as_str()) {
                self.record_call(self.depth, target, &name, "built-in stub");
                let args = self.call_args();
                match self.builtin_call(&normalized, &args) {
                    Ok(val) => {
                        self.write_x(0, true, val);
                        if link {
                            self.pc = ret;
                            self.advance = false;
                        } else {
                            return self.do_ret();
                        }
                        return Exec::Cont;
                    }
                    Err(stop) => return Exec::Stop(stop),
                }
            }
        }
        if self.mem.try_read(target).is_some() {
            if link {
                if self.depth + 1 > self.max_depth {
                    return Exec::Stop(Stop::DepthLimit { depth: self.max_depth });
                }
                self.depth += 1;
                let name = self
                    .resolve_name(target)
                    .unwrap_or_else(|| format!("{target:#x}"));
                self.record_call(self.depth, target, &name, "emulated");
            }
            self.pc = target;
            self.advance = false;
            return Exec::Cont;
        }
        let name = self.resolve_name(target);
        Exec::Stop(Stop::UnknownCall { target, name, depth: self.depth })
    }

    fn do_ret(&mut self) -> Exec {
        let target = self.read_x(30).bits;
        if target == RETURN_SENTINEL {
            return Exec::Stop(Stop::Returned { value: self.x[0] });
        }
        self.depth = self.depth.saturating_sub(1);
        self.pc = target;
        self.advance = false;
        Exec::Cont
    }

    fn v_read_f(&self, n: u8, ptype: u8) -> (f64, u64) {
        let bytes = &self.vreg[n as usize];
        let taint: u64 = if ptype == 0 {
            self.v_taint[n as usize][..4].iter().fold(0, |a, b| a | *b)
        } else {
            self.v_taint[n as usize][..8].iter().fold(0, |a, b| a | *b)
        };
        if ptype == 0 {
            let mut b = [0u8; 4];
            b.copy_from_slice(&bytes[..4]);
            (f32::from_le_bytes(b) as f64, taint)
        } else {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[..8]);
            (f64::from_le_bytes(b), taint)
        }
    }

    fn v_write_f(&mut self, n: u8, ptype: u8, val: f64, taint: u64) {
        let idx = n as usize;
        self.vreg[idx] = [0; 16];
        self.v_taint[idx] = [0; 16];
        if ptype == 0 {
            let b = (val as f32).to_le_bytes();
            self.vreg[idx][..4].copy_from_slice(&b);
            for i in 0..4 {
                self.v_taint[idx][i] = taint;
            }
        } else {
            let b = val.to_le_bytes();
            self.vreg[idx][..8].copy_from_slice(&b);
            for i in 0..8 {
                self.v_taint[idx][i] = taint;
            }
        }
    }

    fn v_write_bytes(&mut self, n: u8, bytes: [u8; 16], taint: [u64; 16], q: bool) {
        let mut b = bytes;
        let mut t = taint;
        if !q {
            for i in 8..16 {
                b[i] = 0;
                t[i] = 0;
            }
        }
        self.vreg[n as usize] = b;
        self.v_taint[n as usize] = t;
    }

    fn read_elem(bytes: &[u8; 16], lane: usize, ebytes: usize) -> u64 {
        let mut v = 0u64;
        let off = lane * ebytes;
        for i in 0..ebytes {
            v |= (bytes[off + i] as u64) << (8 * i);
        }
        v
    }

    fn write_elem(bytes: &mut [u8; 16], lane: usize, ebytes: usize, val: u64) {
        let off = lane * ebytes;
        for i in 0..ebytes {
            bytes[off + i] = ((val >> (8 * i)) & 0xff) as u8;
        }
    }

    fn fcmp_flags(&mut self, a: f64, b: f64, taint: u64) {
        if a.is_nan() || b.is_nan() {
            self.n = false;
            self.z = false;
            self.c = true;
            self.vflag = true;
        } else if a == b {
            self.n = false;
            self.z = true;
            self.c = true;
            self.vflag = false;
        } else if a < b {
            self.n = true;
            self.z = false;
            self.c = false;
            self.vflag = false;
        } else {
            self.n = false;
            self.z = false;
            self.c = true;
            self.vflag = false;
        }
        self.flags_taint = taint;
    }
}

fn f_to_int_tz(v: f64, signed: bool, sf: bool) -> u64 {
    if !v.is_finite() {
        if v.is_nan() {
            return 0;
        }
        if signed {
            return if v.is_sign_positive() {
                if sf { i64::MAX as u64 } else { i32::MAX as u32 as u64 }
            } else if sf {
                i64::MIN as u64
            } else {
                i32::MIN as u32 as u64
            };
        }
        return if v.is_sign_positive() {
            if sf { u64::MAX } else { u32::MAX as u64 }
        } else {
            0
        };
    }
    if signed {
        if sf {
            v.trunc() as i64 as u64
        } else {
            v.trunc() as i32 as u32 as u64
        }
    } else if sf {
        v.trunc() as u64
    } else {
        v.trunc() as u32 as u64
    }
}

fn fcvt_val(val: f64, dst: u8) -> f64 {
    match dst {
        0 => val as f32 as f64,
        1 => val,
        3 => {
            let h = f32_to_f16_bits(val as f32);
            f16_bits_to_f32(h) as f64
        }
        _ => val,
    }
}

fn f32_to_f16_bits(v: f32) -> u16 {
    let b = v.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xff) as i32;
    let man = b & 0x7f_ffff;
    if exp == 255 {
        return sign | 0x7c00 | if man != 0 { 0x200 } else { 0 };
    }
    let exp16 = exp - 127 + 15;
    if exp16 >= 31 {
        return sign | 0x7c00;
    }
    if exp16 <= 0 {
        return sign;
    }
    sign | ((exp16 as u16) << 10) | ((man >> 13) as u16)
}

fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h as u32) & 0x8000) << 16;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x3ff) as u32;
    if exp == 0 {
        return f32::from_bits(sign);
    }
    if exp == 31 {
        let bits = sign | 0x7f80_0000 | (man << 13);
        return f32::from_bits(bits);
    }
    let exp32 = exp + 127 - 15;
    f32::from_bits(sign | (exp32 << 23) | (man << 13))
}

impl<'a> Machine<'a> {
    fn exec(&mut self, inst: Inst) -> Exec {
        match inst {
            Inst::Nop => Exec::Cont,
            Inst::AddSubImm { sf, s, sub, rd, rn, imm12, sh } => {
                let a = self.read_base(rn);
                let imm = if sh { (imm12 as u64) << 12 } else { imm12 as u64 };
                let b = Val::plain(imm);
                let cin = sub;
                let r = self.add_sub(a, b, cin, sub, sf);
                if s {
                    self.set_flags_add(a.bits, b.bits, cin, sub, sf, a.taint.union());
                }
                self.write_d(rd, sf, s, r);
                Exec::Cont
            }
            Inst::AddSubShift { sf, s, sub, rd, rn, rm, shift, amount } => {
                let a = self.read_x(rn);
                let raw = self.read_x(rm);
                let shifted = shift_imm(raw.bits, shift as u32, amount as u32, if sf { 64 } else { 32 });
                let count = Val::plain(amount as u64);
                let b = Val { bits: shifted, taint: Self::shift_taint(&raw, shift, &count) };
                let cin = sub;
                let r = self.add_sub(a, b, cin, sub, sf);
                if s {
                    self.set_flags_add(a.bits, b.bits, cin, sub, sf, a.taint.union() | b.taint.union());
                }
                self.write_x(rd, sf, r);
                Exec::Cont
            }
            Inst::AddSubExt { sf, s, sub, rd, rn, rm, option, amount } => {
                let a = self.read_base(rn);
                let raw = self.read_x(rm);
                let ext = extend_reg(raw.bits, option as u32, amount as u32, sf);
                let b = Val { bits: ext, taint: raw.taint };
                let cin = sub;
                let r = self.add_sub(a, b, cin, sub, sf);
                if s {
                    self.set_flags_add(a.bits, b.bits, cin, sub, sf, a.taint.union() | b.taint.union());
                }
                self.write_d(rd, sf, s, r);
                Exec::Cont
            }
            Inst::AddSubCarry { sf, s, sub, rd, rn, rm } => {
                let a = self.read_x(rn);
                let b = self.read_x(rm);
                let r = self.add_sub(a, b, self.c, sub, sf);
                if s {
                    self.set_flags_add(a.bits, b.bits, self.c, sub, sf, a.taint.union() | b.taint.union());
                }
                self.write_x(rd, sf, r);
                Exec::Cont
            }
            Inst::LogicImm { sf, op, s, rd, rn, imm } => {
                let a = self.read_x(rn);
                let r = self.logic(a, Val::plain(imm), op, false, sf);
                if s {
                    self.apply_logic_flags(r, sf);
                }
                self.write_x(rd, sf, r);
                Exec::Cont
            }
            Inst::LogicShift { sf, op, invert, s, rd, rn, rm, shift, amount } => {
                let a = self.read_x(rn);
                let raw = self.read_x(rm);
                let shifted = shift_imm(raw.bits, shift as u32, amount as u32, if sf { 64 } else { 32 });
                let count = Val::plain(amount as u64);
                let b = Val { bits: shifted, taint: Self::shift_taint(&raw, shift, &count) };
                let r = self.logic(a, b, op, invert, sf);
                if s {
                    self.apply_logic_flags(r, sf);
                }
                self.write_x(rd, sf, r);
                Exec::Cont
            }
            Inst::MovWide { sf, opc, hw, rd, imm16 } => {
                if !sf && hw > 1 {
                    return Exec::Stop(Stop::Unsupported {
                        address: self.pc,
                        bytes: self.pc_bytes(),
                        why: "MOVK/MOVZ hw out of range for 32-bit".into(),
                    });
                }
                let shift = (hw as u32) * 16;
                let piece = (imm16 as u64) << shift;
                let bits = match opc {
                    0 => !piece, // MOVN
                    2 => piece,  // MOVZ
                    3 => {
                        let old = self.read_x(rd).bits;
                        let mask = 0xffffu64 << shift;
                        (old & !mask) | piece
                    }
                    _ => {
                        return Exec::Stop(Stop::Unsupported {
                            address: self.pc,
                            bytes: self.pc_bytes(),
                            why: "move-wide opc".into(),
                        });
                    }
                };
                let taint = if opc == 3 { self.read_x(rd).taint } else { ValueTaint::empty() };
                self.write_x(rd, sf, Val { bits: bits & mask_width(sf), taint });
                Exec::Cont
            }
            Inst::Adr { rd, page, imm } => {
                let base = if page { self.pc & !0xfff } else { self.pc };
                self.write_x(rd, true, Val::plain(base.wrapping_add(imm as u64)));
                Exec::Cont
            }
            Inst::Bfm { sf, opc, rd, rn, nbit, immr, imms } => {
                let ds = if sf { 64 } else { 32 };
                let Some((wmask, tmask)) =
                    decode_bit_masks(nbit as u32, imms as u32, immr as u32, false, ds)
                else {
                    return Exec::Stop(Stop::Unsupported {
                        address: self.pc,
                        bytes: self.pc_bytes(),
                        why: "bitfield masks".into(),
                    });
                };
                let src = self.read_x(rn);
                let dst = self.read_x(rd);
                let bot = ror_width(src.bits, immr as u32, ds) & wmask;
                let bits = match opc {
                    0 => {
                        let sbit = (src.bits >> (imms as u32)) & 1;
                        let top = if sbit != 0 { mask_width(sf) } else { 0 };
                        (top & !tmask) | (bot & tmask)
                    }
                    1 => (dst.bits & !wmask) | bot,
                    2 => bot & tmask,
                    _ => {
                        return Exec::Stop(Stop::Unsupported {
                            address: self.pc,
                            bytes: self.pc_bytes(),
                            why: "bitfield opc".into(),
                        });
                    }
                };
                let taint = if opc == 1 {
                    ValueTaint::merged(&src.taint, &dst.taint)
                } else {
                    src.taint
                };
                self.write_x(rd, sf, Val { bits: bits & mask_width(sf), taint });
                Exec::Cont
            }
            Inst::Extr { sf, rd, rn, rm, imms } => {
                let ds = if sf { 64 } else { 32 };
                let a = self.read_x(rn);
                let b = self.read_x(rm);
                let lsb = (imms as u32) % ds;
                let concat = if sf {
                    ((a.bits as u128) << 64) | b.bits as u128
                } else {
                    ((a.bits as u32 as u128) << 32) | (b.bits as u32 as u128)
                };
                let bits = ((concat >> lsb) as u64) & mask_width(sf);
                self.write_x(
                    rd,
                    sf,
                    Val { bits, taint: ValueTaint::merged(&a.taint, &b.taint) },
                );
                Exec::Cont
            }
            Inst::ShiftV { sf, rd, rn, rm, kind } => {
                let a = self.read_x(rn);
                let c = self.read_x(rm);
                let bits = shift_var(a.bits, kind as u32, c.bits, sf);
                let taint = Self::shift_taint(&a, kind, &c);
                self.write_x(rd, sf, Val { bits, taint });
                Exec::Cont
            }
            Inst::Madd { sf, rd, rn, rm, ra, sub } => {
                let n = self.read_x(rn);
                let m = self.read_x(rm);
                let a = self.read_x(ra);
                let prod = n.bits.wrapping_mul(m.bits);
                let bits = if sub { a.bits.wrapping_sub(prod) } else { a.bits.wrapping_add(prod) };
                let taint = ValueTaint::merged(&ValueTaint::merged(&n.taint, &m.taint), &a.taint);
                self.write_x(rd, sf, Val { bits: bits & mask_width(sf), taint });
                Exec::Cont
            }
            Inst::MulLl { rd, rn, rm, ra, signed, sub } => {
                let n = self.read_x(rn);
                let m = self.read_x(rm);
                let a = self.read_x(ra);
                let prod = if signed {
                    (n.bits as i32 as i64).wrapping_mul(m.bits as i32 as i64) as u64
                } else {
                    (n.bits as u32 as u64).wrapping_mul(m.bits as u32 as u64)
                };
                let bits = if sub { a.bits.wrapping_sub(prod) } else { a.bits.wrapping_add(prod) };
                let taint = ValueTaint::merged(&ValueTaint::merged(&n.taint, &m.taint), &a.taint);
                self.write_x(rd, true, Val { bits, taint });
                Exec::Cont
            }
            Inst::MulH { rd, rn, rm, signed } => {
                let n = self.read_x(rn);
                let m = self.read_x(rm);
                let prod = if signed {
                    (n.bits as i64 as i128).wrapping_mul(m.bits as i64 as i128) as u128
                } else {
                    (n.bits as u128).wrapping_mul(m.bits as u128)
                };
                let bits = (prod >> 64) as u64;
                self.write_x(
                    rd,
                    true,
                    Val { bits, taint: ValueTaint::merged(&n.taint, &m.taint) },
                );
                Exec::Cont
            }
            Inst::Div { sf, rd, rn, rm, signed } => {
                let n = self.read_x(rn);
                let m = self.read_x(rm);
                let aa = n.bits & mask_width(sf);
                let bb = m.bits & mask_width(sf);
                let bits = if bb == 0 {
                    0
                } else if signed {
                    let width = if sf { 64 } else { 32 };
                    let sa = sex(aa, width);
                    let sb = sex(bb, width);
                    if !sf && aa == 0x8000_0000 && bb == 0xffff_ffff {
                        0x8000_0000
                    } else if sf && aa == 0x8000_0000_0000_0000 && bb == u64::MAX {
                        0x8000_0000_0000_0000
                    } else {
                        (sa / sb) as u64 & mask_width(sf)
                    }
                } else {
                    aa / bb
                };
                self.write_x(
                    rd,
                    sf,
                    Val { bits, taint: ValueTaint::merged(&n.taint, &m.taint) },
                );
                Exec::Cont
            }
            Inst::Csel { sf, rd, rn, rm, cond, kind } => {
                let a = self.read_x(rn);
                let b = self.read_x(rm);
                let val = if self.cond(cond) {
                    a
                } else {
                    let bits = match kind {
                        0 => b.bits,
                        1 => b.bits.wrapping_add(1),
                        2 => !b.bits,
                        _ => b.bits.wrapping_neg(),
                    };
                    Val { bits: bits & mask_width(sf), taint: b.taint }
                };
                self.write_x(rd, sf, val);
                Exec::Cont
            }
            Inst::Ccmp { sf, rn, rm_imm, cond, nzcv, imm, ccmn } => {
                if self.cond(cond) {
                    let a = self.read_x(rn);
                    let b = if imm {
                        Val::plain(rm_imm as u64)
                    } else {
                        self.read_x(rm_imm)
                    };
                    let sub = !ccmn;
                    self.set_flags_add(
                        a.bits,
                        b.bits,
                        sub,
                        sub,
                        sf,
                        a.taint.union() | b.taint.union(),
                    );
                } else {
                    self.n = nzcv & 8 != 0;
                    self.z = nzcv & 4 != 0;
                    self.c = nzcv & 2 != 0;
                    self.vflag = nzcv & 1 != 0;
                }
                Exec::Cont
            }
            Inst::Clz { sf, rd, rn } => {
                let a = self.read_x(rn);
                let width = if sf { 64 } else { 32 };
                let v = a.bits & mask_width(sf);
                let bits = if v == 0 {
                    width
                } else {
                    (v.leading_zeros() as u64) - (64 - width)
                };
                self.write_x(rd, sf, Val { bits, taint: ValueTaint::uniform(a.taint.union()) });
                Exec::Cont
            }
            Inst::Rbit { sf, rd, rn } => {
                let a = self.read_x(rn);
                let bits = if sf {
                    a.bits.reverse_bits()
                } else {
                    (a.bits as u32).reverse_bits() as u64
                };
                let mut t = ValueTaint::empty();
                let n = if sf { 8 } else { 4 };
                for i in 0..n {
                    t.set(i, a.taint.get(n - 1 - i));
                }
                self.write_x(rd, sf, Val { bits, taint: t });
                Exec::Cont
            }
            Inst::Rev { sf, rd, rn, opc } => {
                let a = self.read_x(rn);
                let bits = match opc {
                    1 => {
                        // REV16
                        let mut o = 0u64;
                        let bytes = if sf { 8 } else { 4 };
                        for i in (0..bytes).step_by(2) {
                            let lo = (a.bits >> (8 * i)) & 0xff;
                            let hi = (a.bits >> (8 * (i + 1))) & 0xff;
                            o |= lo << (8 * (i + 1));
                            o |= hi << (8 * i);
                        }
                        o
                    }
                    2 => {
                        // REV32
                        let mut o = 0u64;
                        let chunks = if sf { 2 } else { 1 };
                        for c in 0..chunks {
                            let w = ((a.bits >> (32 * c)) as u32).swap_bytes() as u64;
                            o |= w << (32 * c);
                        }
                        o
                    }
                    3 => a.bits.swap_bytes(),
                    _ => a.bits.swap_bytes(),
                };
                self.write_x(rd, sf, Val { bits, taint: ValueTaint::uniform(a.taint.union()) });
                Exec::Cont
            }
            Inst::Mem(op) => self.exec_mem(op),
            Inst::Pair(op) => self.exec_pair(op),
            Inst::BImm { link, off } => {
                let target = self.pc.wrapping_add(off as u64);
                self.go_to(target, link)
            }
            Inst::Br { rn, link, is_ret } => {
                if is_ret {
                    if rn != 30 {
                        self.write_x(30, true, self.read_x(rn));
                    }
                    return self.do_ret();
                }
                let target = self.read_x(rn).bits;
                self.go_to(target, link)
            }
            Inst::BCond { cond, off } => {
                if self.cond(cond) {
                    self.pc = self.pc.wrapping_add(off as u64);
                    self.advance = false;
                }
                Exec::Cont
            }
            Inst::Cbz { sf, rt, off, nz } => {
                let val = self.read_x(rt).bits & mask_width(sf);
                if (val == 0) != nz {
                    self.pc = self.pc.wrapping_add(off as u64);
                    self.advance = false;
                }
                Exec::Cont
            }
            Inst::Tbz { rt, bit, off, nz } => {
                let set = (self.read_x(rt).bits >> bit) & 1 != 0;
                if set == nz {
                    self.pc = self.pc.wrapping_add(off as u64);
                    self.advance = false;
                }
                Exec::Cont
            }
            Inst::Fp1 { ptype, rd, rn, opc } => {
                let (src, t) = self.v_read_f(rn, ptype);
                let dst = match opc {
                    0 => src,
                    1 => src.abs(),
                    2 => -src,
                    3 => src.sqrt(),
                    // FRINTN: nearest integer, ties to even.
                    4 => src.round_ties_even(),
                    // FRINTP: toward positive infinity.
                    5 => src.ceil(),
                    // FRINTM: toward negative infinity.
                    6 => src.floor(),
                    // FRINTZ (and the FRINT32Z/FRINT64Z forced-width forms):
                    // toward zero.
                    7 => src.trunc(),
                    // FRINTA: nearest integer, ties away from zero.
                    8 => src.round(),
                    // FRINTX / FRINTI (and FRINT32X/FRINT64X): round per
                    // FPCR.RMode. The engine models no FPCR, so this uses the
                    // architectural reset state RMode=00, round to nearest
                    // with ties to even.
                    9 | 10 => src.round_ties_even(),
                    _ => src,
                };
                self.v_write_f(rd, ptype, dst, t);
                Exec::Cont
            }
            Inst::FmovImm { ptype, rd, imm8 } => {
                let dst = vfp_expand_imm(imm8, ptype);
                self.v_write_f(rd, ptype, dst, 0);
                Exec::Cont
            }
            Inst::Fp2 { ptype, rd, rn, rm, opc } => {
                let (a, ta) = self.v_read_f(rn, ptype);
                let (b, tb) = self.v_read_f(rm, ptype);
                let dst = match opc {
                    0 => a * b,
                    1 => a / b,
                    2 => a + b,
                    3 => a - b,
                    // FMAX/FMIN: a NaN operand propagates, payload preserved.
                    4 => fp_max(a, b),
                    5 => fp_min(a, b),
                    // FMAXNM/FMINNM: the number forms — the host min/max
                    // returns the non-NaN operand when one is NaN.
                    6 => a.max(b),
                    7 => a.min(b),
                    // FNMUL: negate the product.
                    8 => -(a * b),
                    _ => a,
                };
                self.v_write_f(rd, ptype, dst, ta | tb);
                Exec::Cont
            }
            Inst::Fp3 { ptype, rd, rn, rm, ra, o1, o0 } => {
                let (n, tn) = self.v_read_f(rn, ptype);
                let (m, tm) = self.v_read_f(rm, ptype);
                let (a, ta) = self.v_read_f(ra, ptype);
                let prod = n * m;
                let mut dst = if o0 { a - prod } else { a + prod };
                if o1 {
                    dst = -dst;
                }
                self.v_write_f(rd, ptype, dst, tn | tm | ta);
                Exec::Cont
            }
            Inst::Fcmp { ptype, rn, rm, zero } => {
                let (a, ta) = self.v_read_f(rn, ptype);
                let (b, tb) = if zero {
                    (0.0, 0)
                } else {
                    self.v_read_f(rm, ptype)
                };
                self.fcmp_flags(a, b, ta | tb);
                Exec::Cont
            }
            Inst::Fcsel { ptype, rd, rn, rm, cond } => {
                let (a, ta) = self.v_read_f(rn, ptype);
                let (b, tb) = self.v_read_f(rm, ptype);
                if self.cond(cond) {
                    self.v_write_f(rd, ptype, a, ta);
                } else {
                    self.v_write_f(rd, ptype, b, tb);
                }
                Exec::Cont
            }
            Inst::Cvt { sf, ptype, rd, rn, kind } => match kind {
                0 | 1 => {
                    let src = self.read_x(rn);
                    let iv = src.bits & mask_width(sf);
                    let fv = if kind == 0 {
                        if sf { iv as i64 as f64 } else { iv as i32 as f64 }
                    } else if sf {
                        iv as f64
                    } else {
                        iv as u32 as f64
                    };
                    self.v_write_f(rd, ptype, fv, src.taint.union());
                    Exec::Cont
                }
                2 | 3 => {
                    let (fv, t) = self.v_read_f(rn, ptype);
                    let bits = f_to_int_tz(fv, kind == 2, sf);
                    self.write_x(rd, sf, Val { bits, taint: ValueTaint::uniform(t) });
                    Exec::Cont
                }
                4 => {
                    let src = self.read_x(rn);
                    if ptype == 0 {
                        let b = (src.bits as u32).to_le_bytes();
                        let mut v = [0u8; 16];
                        v[..4].copy_from_slice(&b);
                        let mut t = [0u64; 16];
                        for i in 0..4 {
                            t[i] = src.taint.get(i);
                        }
                        self.vreg[rd as usize] = v;
                        self.v_taint[rd as usize] = t;
                    } else {
                        let b = src.bits.to_le_bytes();
                        let mut v = [0u8; 16];
                        v[..8].copy_from_slice(&b);
                        let mut t = [0u64; 16];
                        for i in 0..8 {
                            t[i] = src.taint.get(i);
                        }
                        self.vreg[rd as usize] = v;
                        self.v_taint[rd as usize] = t;
                    }
                    Exec::Cont
                }
                5 => {
                    let mut bits = 0u64;
                    let n = if ptype == 0 { 4 } else { 8 };
                    let mut t = ValueTaint::empty();
                    for i in 0..n {
                        bits |= (self.vreg[rn as usize][i] as u64) << (8 * i);
                        t.set(i, self.v_taint[rn as usize][i]);
                    }
                    self.write_x(rd, sf, Val { bits, taint: t });
                    Exec::Cont
                }
                _ => Exec::Stop(Stop::Unsupported {
                    address: self.pc,
                    bytes: self.pc_bytes(),
                    why: "cvt kind".into(),
                }),
            },
            Inst::Fcvt { rd, rn, dst, src } => {
                let (fv, t) = self.v_read_f(rn, src);
                self.v_write_f(rd, dst, fcvt_val(fv, dst), t);
                Exec::Cont
            }
            Inst::VecBin { q, size, rd, rn, rm, op } => self.exec_vec_bin(q, size, rd, rn, rm, op),
            Inst::VecDup { q, rd, rn, size, index, from_gp } => {
                let ebytes = 1usize << size;
                let mut out = [0u8; 16];
                let mut t = [0u64; 16];
                let bytes = if q { 16 } else { 8 };
                if from_gp {
                    let src = self.read_x(rn);
                    let lanes = bytes / ebytes;
                    for lane in 0..lanes {
                        Self::write_elem(&mut out, lane, ebytes, src.bits);
                        for i in 0..ebytes {
                            t[lane * ebytes + i] = src.taint.get(i);
                        }
                    }
                } else {
                    let srcb = self.vreg[rn as usize];
                    let srct = self.v_taint[rn as usize];
                    let val = Self::read_elem(&srcb, index as usize, ebytes);
                    let off = index as usize * ebytes;
                    let lanes = bytes / ebytes;
                    for lane in 0..lanes {
                        Self::write_elem(&mut out, lane, ebytes, val);
                        for i in 0..ebytes {
                            t[lane * ebytes + i] = srct[off + i];
                        }
                    }
                }
                self.v_write_bytes(rd, out, t, q);
                Exec::Cont
            }
            Inst::VecIns { rd, rn, size, didx, sidx, from_gp } => {
                let ebytes = 1usize << size;
                let mut out = self.vreg[rd as usize];
                let mut t = self.v_taint[rd as usize];
                if from_gp {
                    let src = self.read_x(rn);
                    Self::write_elem(&mut out, didx as usize, ebytes, src.bits);
                    for i in 0..ebytes {
                        t[didx as usize * ebytes + i] = src.taint.get(i);
                    }
                } else {
                    let val = Self::read_elem(&self.vreg[rn as usize], sidx as usize, ebytes);
                    Self::write_elem(&mut out, didx as usize, ebytes, val);
                    let soff = sidx as usize * ebytes;
                    for i in 0..ebytes {
                        t[didx as usize * ebytes + i] = self.v_taint[rn as usize][soff + i];
                    }
                }
                self.vreg[rd as usize] = out;
                self.v_taint[rd as usize] = t;
                Exec::Cont
            }
            Inst::VecMov { q, rd, rn, size, index, signed } => {
                let ebytes = 1usize << size;
                let val = Self::read_elem(&self.vreg[rn as usize], index as usize, ebytes);
                let width = ebytes as u32 * 8;
                let bits = if signed { sex(val, width) as u64 } else { val };
                let sf = q && size == 3;
                let off = index as usize * ebytes;
                let mut t = ValueTaint::empty();
                for i in 0..ebytes.min(8) {
                    t.set(i, self.v_taint[rn as usize][off + i]);
                }
                if signed {
                    t = ValueTaint::uniform(t.union());
                }
                self.write_x(rd, sf || signed && ebytes >= 4, Val { bits, taint: t });
                Exec::Cont
            }
            Inst::Sve(op) => self.exec_sve(op),
        }
    }

    fn exec_vec_bin(&mut self, q: bool, size: u8, rd: u8, rn: u8, rm: u8, op: u8) -> Exec {
        let bytes = if q { 16 } else { 8 };
        let n = self.vreg[rn as usize];
        let m = self.vreg[rm as usize];
        let nt = self.v_taint[rn as usize];
        let mt = self.v_taint[rm as usize];
        let mut d = [0u8; 16];
        let mut t = [0u64; 16];
        if op == 2 || op == 3 || op == 4 {
            for i in 0..bytes {
                d[i] = match op {
                    2 => n[i] & m[i],
                    3 => n[i] | m[i],
                    _ => n[i] ^ m[i],
                };
                t[i] = nt[i] | mt[i];
            }
        } else {
            let ebytes = 1usize << size;
            if ebytes == 0 || bytes % ebytes != 0 {
                return Exec::Stop(Stop::Unsupported {
                    address: self.pc,
                    bytes: self.pc_bytes(),
                    why: "vector element size".into(),
                });
            }
            let lanes = bytes / ebytes;
            let emask = if ebytes >= 8 { u64::MAX } else { (1u64 << (ebytes * 8)) - 1 };
            for lane in 0..lanes {
                let a = Self::read_elem(&n, lane, ebytes);
                let b = Self::read_elem(&m, lane, ebytes);
                let r = match op {
                    0 => a.wrapping_add(b),
                    1 => a.wrapping_sub(b),
                    5 => a.wrapping_mul(b),
                    _ => 0,
                } & emask;
                Self::write_elem(&mut d, lane, ebytes, r);
                let mut u = 0u64;
                for i in 0..ebytes {
                    u |= nt[lane * ebytes + i] | mt[lane * ebytes + i];
                }
                for i in 0..ebytes {
                    t[lane * ebytes + i] = u;
                }
            }
        }
        self.v_write_bytes(rd, d, t, q);
        Exec::Cont
    }

    fn ea(&self, op: &MemOp) -> Result<(u64, Option<(u8, u64)>), Stop> {
        let base = self.read_base(op.rn).bits;
        match op.mode {
            0 | 1 => Ok((base.wrapping_add(op.imm as i64 as u64), None)),
            2 => Ok((base, Some((op.rn, base.wrapping_add(op.imm as i64 as u64))))),
            3 => {
                let addr = base.wrapping_add(op.imm as i64 as u64);
                Ok((addr, Some((op.rn, addr))))
            }
            4 => {
                let idx = self.read_x(op.rm).bits;
                let amount = if op.sh { op.size.trailing_zeros() } else { 0 };
                let ext = extend_reg(idx, op.option as u32, amount, true);
                Ok((base.wrapping_add(ext), None))
            }
            5 => Ok((self.pc.wrapping_add(op.imm as i64 as u64), None)),
            _ => Err(Stop::Fault {
                address: self.pc,
                why: "addressing mode".into(),
            }),
        }
    }

    fn writeback(&mut self, wb: Option<(u8, u64)>) {
        if let Some((rn, val)) = wb {
            if rn == 31 {
                self.write_sp(true, Val::plain(val));
            } else {
                self.write_x(rn, true, Val::plain(val));
            }
        }
    }

    fn exec_mem(&mut self, op: MemOp) -> Exec {
        let (addr, wb) = match self.ea(&op) {
            Ok(v) => v,
            Err(s) => return Exec::Stop(s),
        };
        if op.mode == 3 {
            self.writeback(wb);
        }
        let n = op.size as usize;
        let result = if op.load {
            match self.load_bytes(addr, n) {
                Ok((bytes, masks)) => {
                    if op.simd {
                        let mut v = [0u8; 16];
                        let mut t = [0u64; 16];
                        v[..n].copy_from_slice(&bytes);
                        t[..n].copy_from_slice(&masks);
                        self.vreg[op.rt as usize] = v;
                        self.v_taint[op.rt as usize] = t;
                    } else {
                        let mut bits = 0u64;
                        for (i, b) in bytes.iter().enumerate() {
                            bits |= (*b as u64) << (8 * i);
                        }
                        if op.signed != 0 {
                            let width = (n as u32) * 8;
                            bits = sex(bits, width) as u64;
                            if op.signed == 1 {
                                bits = bits as u32 as u64;
                            }
                        }
                        let sf = op.signed != 1 && (n == 8 || op.signed == 2);
                        let mut taint = Self::taint_from_masks(&masks);
                        if op.signed != 0 {
                            taint = ValueTaint::uniform(taint.union());
                        }
                        self.write_x(op.rt, sf || n == 8, Val { bits, taint });
                    }
                    Exec::Cont
                }
                Err(s) => Exec::Stop(s),
            }
        } else if op.simd {
            let bytes = self.vreg[op.rt as usize][..n].to_vec();
            let masks = self.v_taint[op.rt as usize][..n].to_vec();
            match self.store_bytes(addr, &bytes, &masks) {
                Ok(()) => Exec::Cont,
                Err(s) => Exec::Stop(s),
            }
        } else {
            let val = self.read_x(op.rt);
            match self.store_val(addr, n, val) {
                Ok(()) => Exec::Cont,
                Err(s) => Exec::Stop(s),
            }
        };
        if op.mode == 2 {
            if matches!(result, Exec::Cont) {
                self.writeback(wb);
            }
        }
        result
    }

    fn exec_pair(&mut self, op: PairOp) -> Exec {
        let base = self.read_base(op.rn).bits;
        let addr = match op.mode {
            1 => base,
            _ => base.wrapping_add(op.imm as i64 as u64),
        };
        let wb = match op.mode {
            0 => None,
            1 => Some((op.rn, base.wrapping_add(op.imm as i64 as u64))),
            2 => Some((op.rn, addr)),
            _ => None,
        };
        if op.mode == 2 {
            self.writeback(wb);
        }
        let n = op.size as usize;
        let second = addr.wrapping_add(n as u64);
        let result = if op.load {
            match (self.load_bytes(addr, n), self.load_bytes(second, n)) {
                (Ok((b1, m1)), Ok((b2, m2))) => {
                    if op.simd {
                        let mut v1 = [0u8; 16];
                        let mut t1 = [0u64; 16];
                        let mut v2 = [0u8; 16];
                        let mut t2 = [0u64; 16];
                        v1[..n].copy_from_slice(&b1);
                        t1[..n].copy_from_slice(&m1);
                        v2[..n].copy_from_slice(&b2);
                        t2[..n].copy_from_slice(&m2);
                        self.vreg[op.rt as usize] = v1;
                        self.v_taint[op.rt as usize] = t1;
                        self.vreg[op.rt2 as usize] = v2;
                        self.v_taint[op.rt2 as usize] = t2;
                    } else {
                        let pack = |b: &[u8], m: &[u64], signed: bool| {
                            let mut bits = 0u64;
                            for (i, x) in b.iter().enumerate() {
                                bits |= (*x as u64) << (8 * i);
                            }
                            if signed {
                                bits = sex(bits, (n as u32) * 8) as u64;
                            }
                            let t = if signed {
                                ValueTaint::uniform(m.iter().fold(0, |a, x| a | *x))
                            } else {
                                Self::taint_from_masks(m)
                            };
                            Val { bits, taint: t }
                        };
                        self.write_x(op.rt, true, pack(&b1, &m1, op.signed));
                        self.write_x(op.rt2, true, pack(&b2, &m2, op.signed));
                    }
                    Exec::Cont
                }
                (Err(s), _) | (_, Err(s)) => Exec::Stop(s),
            }
        } else if op.simd {
            let b1 = self.vreg[op.rt as usize][..n].to_vec();
            let m1 = self.v_taint[op.rt as usize][..n].to_vec();
            let b2 = self.vreg[op.rt2 as usize][..n].to_vec();
            let m2 = self.v_taint[op.rt2 as usize][..n].to_vec();
            match self
                .store_bytes(addr, &b1, &m1)
                .and_then(|_| self.store_bytes(second, &b2, &m2))
            {
                Ok(()) => Exec::Cont,
                Err(s) => Exec::Stop(s),
            }
        } else {
            match self
                .store_val(addr, n, self.read_x(op.rt))
                .and_then(|_| self.store_val(second, n, self.read_x(op.rt2)))
            {
                Ok(()) => Exec::Cont,
                Err(s) => Exec::Stop(s),
            }
        };
        if op.mode == 1 {
            if matches!(result, Exec::Cont) {
                self.writeback(wb);
            }
        }
        result
    }

    fn pc_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..4u64 {
            match self.mem.try_read(self.pc.wrapping_add(i)) {
                Some(b) => out.push(b),
                None => break,
            }
        }
        out
    }

    fn heap_alloc(&mut self, size: u64, producer: u64) -> Result<u64, Stop> {
        if size > self.heap_limit || self.heap_blocks.len() >= MAX_BLOCKS {
            return Ok(0);
        }
        let start = (self.heap_next + 15) & !15;
        let end = start + size.max(1);
        if end.wrapping_sub(HEAP_BASE) > self.heap_limit {
            return Ok(0);
        }
        let name = format!("heap block {}", self.heap_blocks.len());
        if self
            .mem
            .add(&name, start, vec![0u8; size.max(1) as usize], true)
            .is_err()
        {
            return Ok(0);
        }
        if self.taint {
            self.mem.taint_fill(start, size.max(1), producer);
        }
        self.heap_blocks.push(HeapBlock { start, size, freed: false });
        self.heap_next = end + HEAP_GAP;
        Ok(start)
    }

    fn heap_free(&mut self, pointer: u64) -> Result<(), Stop> {
        if pointer == 0 {
            return Ok(());
        }
        for block in &mut self.heap_blocks {
            if block.start == pointer {
                if block.freed {
                    return Err(Stop::BadFree { pointer });
                }
                block.freed = true;
                return Ok(());
            }
        }
        Err(Stop::BadFree { pointer })
    }

    fn scan_charge(&mut self, scanned: &mut u64) -> Result<(), Stop> {
        *scanned += 1;
        if *scanned & 63 == 0 {
            self.executed += 1;
            if self.executed >= self.max_instructions {
                return Err(Stop::InstructionLimit { limit: self.max_instructions });
            }
            if Instant::now() >= self.deadline {
                return Err(Stop::WallClock { limit_ms: self.wall_ms });
            }
        }
        Ok(())
    }

    fn scan_length(&mut self, at: u64, producer: u64) -> Result<Val, Stop> {
        let mut scanned = 0u64;
        let mut labels = producer;
        loop {
            let byte = self
                .mem
                .read(at + scanned)
                .map_err(|why| self.map_mem_err(at + scanned, why))?;
            labels |= self.mem.taint_at(at + scanned);
            if byte == 0 {
                return Ok(Val { bits: scanned, taint: ValueTaint::uniform(labels) });
            }
            self.scan_charge(&mut scanned)?;
            if scanned > STRING_SCAN_LIMIT {
                return Err(Stop::Fault {
                    address: at,
                    why: format!("a string scan passed {STRING_SCAN_LIMIT} bytes without a NUL"),
                });
            }
        }
    }

    fn copy_between(
        &mut self,
        dst: u64,
        src: u64,
        len: u64,
        backwards_when_overlapping: bool,
        producer: u64,
    ) -> Result<(), Stop> {
        if len > STRING_SCAN_LIMIT {
            return Err(Stop::Fault {
                address: dst,
                why: format!("a copy of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
            });
        }
        let chunk = 65536u64;
        let overlaps = dst > src && dst - src < len;
        if backwards_when_overlapping && overlaps {
            let mut offset = len;
            while offset > 0 {
                let step = chunk.min(offset);
                offset -= step;
                let (bytes, labels) = self.load_bytes(src + offset, step as usize)?;
                let masks: Vec<u64> = labels.iter().map(|m| m | producer).collect();
                self.store_bytes(dst + offset, &bytes, &masks)?;
                self.executed += step / 64;
                if self.executed >= self.max_instructions {
                    return Err(Stop::InstructionLimit { limit: self.max_instructions });
                }
            }
        } else {
            let mut offset = 0;
            while offset < len {
                let step = chunk.min(len - offset);
                let (bytes, labels) = self.load_bytes(src + offset, step as usize)?;
                let masks: Vec<u64> = labels.iter().map(|m| m | producer).collect();
                self.store_bytes(dst + offset, &bytes, &masks)?;
                self.executed += step / 64;
                if self.executed >= self.max_instructions {
                    return Err(Stop::InstructionLimit { limit: self.max_instructions });
                }
                offset += step;
            }
        }
        Ok(())
    }

    fn fill(&mut self, dst: u64, value: u8, len: u64, label: u64) -> Result<(), Stop> {
        if len > STRING_SCAN_LIMIT {
            return Err(Stop::Fault {
                address: dst,
                why: format!("a fill of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
            });
        }
        let chunk = 65536u64;
        let mut offset = 0;
        while offset < len {
            let step = chunk.min(len - offset) as usize;
            let bytes = vec![value; step];
            let masks = vec![label; step];
            self.store_bytes(dst + offset, &bytes, &masks)?;
            self.executed += step as u64 / 64;
            if self.executed >= self.max_instructions {
                return Err(Stop::InstructionLimit { limit: self.max_instructions });
            }
            offset += step as u64;
        }
        Ok(())
    }

    fn compare(
        &mut self,
        a: u64,
        b: u64,
        limit: u64,
        string_mode: bool,
        producer: u64,
    ) -> Result<Val, Stop> {
        let limit = limit.min(STRING_SCAN_LIMIT);
        let mut scanned = 0u64;
        let mut index = 0u64;
        let mut labels = producer;
        loop {
            let left = self.mem.read(a + index).map_err(|why| self.map_mem_err(a + index, why))?;
            let right = self.mem.read(b + index).map_err(|why| self.map_mem_err(b + index, why))?;
            labels |= self.mem.taint_at(a + index) | self.mem.taint_at(b + index);
            self.scan_charge(&mut scanned)?;
            if left != right {
                let difference = ((left as i32).wrapping_sub(right as i32)) as u64 & 0xffff_ffff;
                return Ok(Val { bits: difference, taint: ValueTaint::uniform(labels) });
            }
            if string_mode && left == 0 {
                return Ok(Val { bits: 0, taint: ValueTaint::uniform(labels) });
            }
            index += 1;
            if index >= limit {
                return Ok(Val { bits: 0, taint: ValueTaint::uniform(labels) });
            }
        }
    }

    fn builtin_call(&mut self, name: &str, args: &[u64]) -> Result<Val, Stop> {
        let arg = |index: usize| args.get(index).copied().unwrap_or(0);
        let arg_labels: Vec<u64> = (0..MAX_ARGS).map(|index| self.arg_taint(index)).collect();
        let producer = taint::producer_label(name);
        let arg_label = |index: usize| arg_labels.get(index).copied().unwrap_or(0);
        match name {
            "memcpy" | "memmove" => {
                let (dst, src, len) = (arg(0), arg(1), arg(2));
                self.copy_between(dst, src, len, name == "memmove", producer)?;
                Ok(Val { bits: dst, taint: ValueTaint::uniform(arg_label(0)) })
            }
            "memset" => {
                let (dst, value, len) = (arg(0), arg(1), arg(2));
                self.fill(dst, value as u8, len, arg_label(1) | producer)?;
                Ok(Val { bits: dst, taint: ValueTaint::uniform(arg_label(0)) })
            }
            "memcmp" => self.compare(arg(0), arg(1), arg(2), false, producer),
            "strlen" => self.scan_length(arg(0), producer),
            "strcmp" => self.compare(arg(0), arg(1), STRING_SCAN_LIMIT, true, producer),
            "strncmp" => self.compare(arg(0), arg(1), arg(2).max(1), true, producer),
            "strcpy" => {
                let (dst, src) = (arg(0), arg(1));
                let len = self.scan_length(src, producer)?.bits + 1;
                self.copy_between(dst, src, len, false, producer)?;
                Ok(Val { bits: dst, taint: ValueTaint::uniform(arg_label(0)) })
            }
            "malloc" => {
                let pointer = self.heap_alloc(arg(0), producer)?;
                Ok(Val { bits: pointer, taint: ValueTaint::uniform(producer) })
            }
            "calloc" => {
                let pointer = self.heap_alloc(arg(0).wrapping_mul(arg(1)), producer)?;
                Ok(Val { bits: pointer, taint: ValueTaint::uniform(producer) })
            }
            "free" => {
                self.heap_free(arg(0))?;
                Ok(Val::plain(0))
            }
            "realloc" => {
                let (pointer, size) = (arg(0), arg(1));
                if pointer == 0 {
                    let fresh = self.heap_alloc(size, producer)?;
                    return Ok(Val { bits: fresh, taint: ValueTaint::uniform(producer) });
                }
                let (old_size, freed) = match self.heap_blocks.iter().find(|b| b.start == pointer) {
                    Some(block) => (block.size, block.freed),
                    None => return Err(Stop::BadFree { pointer }),
                };
                let new = self.heap_alloc(size, producer)?;
                if new == 0 {
                    return Ok(Val::plain(0));
                }
                if !freed {
                    self.copy_between(new, pointer, old_size.min(size), false, producer)?;
                    if let Some(block) = self.heap_blocks.iter_mut().find(|b| b.start == pointer) {
                        block.freed = true;
                    }
                }
                Ok(Val { bits: new, taint: ValueTaint::uniform(producer) })
            }
            "strdup" => {
                let src = arg(0);
                let len = self.scan_length(src, producer)?.bits + 1;
                let new = self.heap_alloc(len, producer)?;
                if new == 0 {
                    return Ok(Val::plain(0));
                }
                self.copy_between(new, src, len, false, producer)?;
                Ok(Val { bits: new, taint: ValueTaint::uniform(producer) })
            }
            _ => Ok(Val::plain(0)),
        }
    }

    fn outcome(self, stop: Stop) -> A64Outcome {
        let mut reg_taint = [0u64; 31];
        for i in 0..31 {
            reg_taint[i] = self.x_taint[i].union();
        }
        let written_ranges = self.mem.written_ranges(MAX_WRITTEN_ROWS, false);
        let written = written_ranges
            .iter()
            .map(|(base, len)| {
                let bytes = self
                    .mem
                    .read_range(*base, (*len as usize).min(MAX_CERT_BYTES))
                    .unwrap_or_default();
                (*base, bytes)
            })
            .collect();
        A64Outcome {
            stop,
            x: self.x,
            sp: self.sp,
            pc: self.pc,
            nzcv: self.nzcv(),
            v: self.vreg,
            executed: self.executed,
            calls: self.calls.clone(),
            written_ranges,
            written,
            reg_taint,
            mem_taint_runs: self.mem.taint_runs(Some("stack")),
            steps: self.trace,
            steps_truncated: self.trace_truncated,
        }
    }
}

fn run(m: &mut Machine<'_>) -> Stop {
    m.deadline = Instant::now() + Duration::from_millis(m.wall_ms);
    // The setup placed the arguments and the return sentinel on the stack.
    // Those writes are not an instruction's effect, so each step's memory log
    // starts empty.
    m.mem.take_recent();
    loop {
        if m.executed >= m.max_instructions {
            return Stop::InstructionLimit { limit: m.max_instructions };
        }
        m.steps_to_check = m.steps_to_check.wrapping_sub(1);
        if m.steps_to_check == 0 {
            m.steps_to_check = WALL_CHECK_STEPS;
            if Instant::now() >= m.deadline {
                return Stop::WallClock { limit_ms: m.wall_ms };
            }
        }
        if let Some((address, hits)) = m.until {
            if m.pc == address {
                m.until_hits += 1;
                if m.until_hits >= hits {
                    return Stop::UntilHit { address, hits: m.until_hits };
                }
            }
        }
        if m.pc % 4 != 0 {
            return Stop::Fault {
                address: m.pc,
                why: format!("unaligned PC {:#x}", m.pc),
            };
        }
        let word = match m.fetch_at(m.pc) {
            Ok(w) => w,
            Err(why) => return Stop::Fault { address: m.pc, why },
        };
        let inst = match decode(word) {
            Ok(i) => i,
            Err(why) => {
                let why = if sve::is_sve(word) {
                    format!("unmodelled SVE instruction {why}")
                } else {
                    why.to_string()
                };
                return Stop::Unsupported {
                    address: m.pc,
                    bytes: word.to_le_bytes().to_vec(),
                    why,
                };
            }
        };
        let address = m.pc;
        let recording = m.step_budget > 0;
        let before = recording.then(|| {
            (
                cert_multi::pack_aarch64_regs(&m.x),
                cert_multi::pack_nzcv_to_flags(m.nzcv()),
            )
        });
        let calls_before = m.calls.len();
        m.executed += 1;
        m.advance = true;
        let stop = match m.exec(inst) {
            Exec::Cont => {
                if m.advance {
                    m.pc = m.pc.wrapping_add(4);
                }
                None
            }
            Exec::Stop(stop) => Some(stop),
        };
        if let Some((before_regs, before_flags)) = before {
            let (reads, writes, dropped) = m.mem.take_recent();
            let after_regs = cert_multi::pack_aarch64_regs(&m.x);
            let after_flags = cert_multi::pack_nzcv_to_flags(m.nzcv());
            let (read_runs, write_runs) = (coalesce_bytes(&reads), coalesce_bytes(&writes));
            let step = cert_multi::certificate_step_flow(
                address,
                &word.to_le_bytes(),
                before_regs,
                after_regs,
                before_flags,
                after_flags,
                write_runs,
                m.pc,
                m.calls.get(calls_before).map(|call| call.1),
                read_runs,
                dropped,
            );
            if m.trace.len() < m.step_budget {
                m.trace.push(step);
            } else {
                m.trace_truncated = true;
            }
        }
        if let Some(stop) = stop {
            return stop;
        }
    }
}

fn place_args(
    mem: &mut Memory,
    args: &[ArgSpec],
    taint: bool,
) -> Result<(Vec<u64>, Vec<ValueTaint>), String> {
    let total_placed: usize = args
        .iter()
        .map(|arg| match arg {
            ArgSpec::Place(bytes) => bytes.len(),
            ArgSpec::Int(_) | ArgSpec::Float { .. } => 0,
        })
        .sum();
    if total_placed > MAX_BUFFERS_TOTAL {
        return Err(format!(
            "the placed buffers total {total_placed} bytes, past the {MAX_BUFFERS_TOTAL}-byte limit"
        ));
    }
    let mut values = Vec::new();
    let mut taints = Vec::new();
    let mut region_bytes: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cursor = ARGS_BASE;
    for (index, arg) in args.iter().enumerate() {
        match arg {
            ArgSpec::Int(v) => {
                values.push(*v);
                let mut t = ValueTaint::empty();
                if taint {
                    t = ValueTaint::uniform(taint::input_label(index));
                }
                taints.push(t);
            }
            ArgSpec::Float { bits, single } => {
                let v = if *single { *bits & 0xffff_ffff } else { *bits };
                values.push(v);
                let mut t = ValueTaint::empty();
                if taint {
                    t = ValueTaint::uniform(taint::input_label(index));
                }
                taints.push(t);
            }
            ArgSpec::Place(bytes) => {
                let at = cursor;
                values.push(at);
                taints.push(ValueTaint::empty());
                region_bytes.push((at, bytes.clone()));
                cursor = (at + bytes.len() as u64 + 15) & !15;
            }
        }
    }
    if !region_bytes.is_empty() {
        let span = (cursor - ARGS_BASE) as usize;
        let mut data = vec![0u8; span.max(1)];
        for (at, bytes) in &region_bytes {
            let offset = (*at - ARGS_BASE) as usize;
            data[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        mem.add("argument buffers", ARGS_BASE, data, true)?;
        if taint {
            for (index, arg) in args.iter().enumerate() {
                if let ArgSpec::Place(bytes) = arg {
                    mem.taint_fill(values[index], bytes.len() as u64, taint::input_label(index));
                }
            }
        }
    }
    Ok((values, taints))
}

pub(crate) fn emulate(
    elf: &EmuElf,
    entry: u64,
    args: &[ArgSpec],
    max_instructions: u64,
    max_depth: u32,
    max_written: u64,
    heap: u64,
    stack: u64,
    wall_ms: u64,
    until: Option<(u64, u32)>,
    taint: bool,
    builtin_stubs: bool,
    registers: &[(String, String)],
    step_budget: usize,
) -> Result<A64Outcome, String> {
    let stack = stack.max(4096);
    let wall_ms = if wall_ms == 0 { 10_000 } else { wall_ms };
    let mut mem = Memory::new(max_written);
    for (index, seg) in elf.segs.iter().enumerate() {
        mem.add(
            &format!("image segment {index}"),
            seg.vaddr,
            seg.data.clone(),
            seg.writable,
        )?;
    }
    mem.add("stack", STACK_BASE, vec![0u8; stack as usize], true)?;
    let (values, taints) = place_args(&mut mem, args, taint)?;
    let classes: Vec<_> = args.iter().map(|a| a.class()).collect();
    let plan = plan_placements(elf.abi, elf.soft_float, &classes);

    let mut x = [0u64; 31];
    let mut x_taint = [ValueTaint::empty(); 31];
    let mut vreg = [[0u8; 16]; 32];
    let mut v_taint = [[0u64; 16]; 32];
    let mut stack_vals: Vec<(usize, u64)> = Vec::new();
    for (i, (val, tmask)) in values.iter().zip(taints.iter()).enumerate() {
        match plan.get(i) {
            Some(ArgPlacement::Gp(slot)) if (*slot as usize) < 31 => {
                let s = *slot as usize;
                x[s] = *val;
                x_taint[s] = *tmask;
            }
            Some(ArgPlacement::Fp(slot)) if (*slot as usize) < 32 => {
                let s = *slot as usize;
                match args.get(i) {
                    Some(ArgSpec::Float { single: true, .. }) => {
                        vreg[s][..4].copy_from_slice(&(*val as u32).to_le_bytes());
                        if taint {
                            let label = tmask.get(0);
                            for b in &mut v_taint[s][..4] {
                                *b = label;
                            }
                        }
                    }
                    _ => {
                        vreg[s][..8].copy_from_slice(&val.to_le_bytes());
                        if taint {
                            let label = tmask.get(0);
                            for b in &mut v_taint[s][..8] {
                                *b = label;
                            }
                        }
                    }
                }
            }
            Some(ArgPlacement::Stack(_)) => stack_vals.push((i, *val)),
            _ => {}
        }
    }

    let mut sp = STACK_BASE + stack;
    for (i, val) in stack_vals.iter().rev() {
        sp = sp.wrapping_sub(8);
        mem.write_range(sp, &val.to_le_bytes())?;
        if taint {
            let mask = match args.get(*i) {
                Some(ArgSpec::Int(_)) | Some(ArgSpec::Float { .. }) => taint::input_label(*i),
                _ => 0,
            };
            mem.taint_fill(sp, 8, mask);
        }
    }
    if sp % 16 != 0 {
        sp &= !15;
    }

    x[30] = RETURN_SENTINEL;

    let mut m = Machine {
        elf,
        mem,
        x,
        x_taint,
        sp,
        sp_taint: ValueTaint::empty(),
        pc: entry,
        n: false,
        z: false,
        c: false,
        vflag: false,
        flags_taint: 0,
        vreg,
        v_taint,
        sve: SveState::new(),
        taint,
        advance: true,
        depth: 0,
        max_depth,
        executed: 0,
        max_instructions,
        wall_ms,
        steps_to_check: WALL_CHECK_STEPS,
        deadline: Instant::now(),
        calls: Vec::new(),
        builtin_stubs,
        heap_next: HEAP_BASE,
        heap_blocks: Vec::new(),
        heap_limit: heap,
        until,
        until_hits: 0,
        max_written,
        step_budget,
        trace: Vec::new(),
        trace_truncated: false,
    };
    apply_reg_overrides(&mut m, registers)?;
    let stop = run(&mut m);
    Ok(m.outcome(stop))
}

fn apply_reg_overrides(m: &mut Machine<'_>, registers: &[(String, String)]) -> Result<(), String> {
    for (name, value) in registers {
        match parse_reg_override(m.elf.arch, name, value)? {
            RegOverride::A64X(index, bits) => m.x[index as usize] = bits,
            RegOverride::A64W(index, bits) => m.x[index as usize] = u64::from(bits),
            RegOverride::A64Sp(bits) => m.sp = bits,
            RegOverride::A64V { index, bytes } => {
                m.vreg[index as usize] = bytes;
                let z = m.sve.z_bytes_mut(index);
                let n = z.len().min(16);
                z[..n].copy_from_slice(&bytes[..n]);
            }
            RegOverride::A64D { index, bits } => {
                let raw = bits.to_le_bytes();
                m.vreg[index as usize][..8].copy_from_slice(&raw);
                let z = m.sve.z_bytes_mut(index);
                let n = z.len().min(8);
                z[..n].copy_from_slice(&raw[..n]);
            }
            RegOverride::A64S { index, bits } => {
                let raw = bits.to_le_bytes();
                m.vreg[index as usize][..4].copy_from_slice(&raw);
                let z = m.sve.z_bytes_mut(index);
                let n = z.len().min(4);
                z[..n].copy_from_slice(&raw[..n]);
            }
            RegOverride::A64Z { index, bytes } => {
                let n = {
                    let z = m.sve.z_bytes_mut(index);
                    for b in z.iter_mut() {
                        *b = 0;
                    }
                    let n = bytes.len().min(z.len());
                    z[..n].copy_from_slice(&bytes[..n]);
                    n
                };
                let vn = n.min(16);
                m.vreg[index as usize][..vn].copy_from_slice(&bytes[..vn]);
                if vn < 16 {
                    for b in &mut m.vreg[index as usize][vn..] {
                        *b = 0;
                    }
                }
            }
            RegOverride::A64P { index, bits } => {
                let p = m.sve.p_bytes_mut(index);
                for b in p.iter_mut() {
                    *b = 0;
                }
                let raw = bits.to_le_bytes();
                let n = p.len().min(8);
                p[..n].copy_from_slice(&raw[..n]);
            }
            _ => {
                return Err(format!(
                    "{name} is not a register on {}",
                    m.elf.arch.name()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{
        Arch, ArgSpec, CallingConv, EmuElf, Endian, ImageFormat, Seg, Stop,
    };
    use std::collections::BTreeMap;

    fn words(ws: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ws.len() * 4);
        for w in ws {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn elf_at(entry: u64, code: &[u32], names: &[(&str, u64)]) -> EmuElf {
        let data = words(code);
        let mut syms = BTreeMap::new();
        let mut addr_names = BTreeMap::new();
        for (name, addr) in names {
            syms.insert((*name).to_string(), *addr);
            addr_names.insert(*addr, (*name).to_string());
        }
        addr_names.entry(entry).or_insert_with(|| "entry".into());
        EmuElf {
            entry,
            segs: vec![Seg {
                vaddr: entry,
                memsz: data.len() as u64,
                data,
                writable: true,
            }],
            syms,
            addr_names,
            got_symbols: BTreeMap::new(),
            plt_range: None,
            arch: Arch::AArch64,
            format: ImageFormat::Elf,
            abi: CallingConv::Aapcs64,
            endian: Endian::Little,
            word_bits: 64,
            soft_float: false,
        }
    }

    fn run_ok(
        elf: &EmuElf,
        args: &[ArgSpec],
        taint: bool,
        stubs: bool,
        depth: u32,
    ) -> A64Outcome {
        emulate(
            elf,
            elf.entry,
            args,
            100_000,
            depth,
            1 << 20,
            1 << 16,
            1 << 16,
            5_000,
            None,
            taint,
            stubs,
            &[],
            0,
        )
        .unwrap_or_else(|e| panic!("emulate failed: {e}"))
    }

    fn assert_returned(out: &A64Outcome, x0: u64) {
        match &out.stop {
            Stop::Returned { value } => {
                assert_eq!(*value, x0, "returned x0 mismatch");
                assert_eq!(out.x[0], x0);
            }
            Stop::Fault { address, why } => panic!("fault at {address:#x}: {why}"),
            Stop::Unsupported { address, why, bytes } => {
                panic!("unsupported at {address:#x}: {why} bytes {bytes:?}")
            }
            Stop::UnknownCall { target, name, depth } => {
                panic!("unknown call {target:#x} {name:?} depth {depth}")
            }
            Stop::InstructionLimit { limit } => panic!("instruction limit {limit}"),
            Stop::WrittenLimit { limit } => panic!("written limit {limit}"),
            Stop::WallClock { limit_ms } => panic!("wall clock {limit_ms} ms"),
            Stop::DepthLimit { depth } => panic!("depth limit {depth}"),
            Stop::UntilHit { address, hits } => panic!("until {address:#x} hits {hits}"),
            Stop::Cancelled => panic!("cancelled"),
            Stop::BadFree { pointer } => panic!("bad free {pointer:#x}"),
            Stop::DivideError { at } => panic!("divide error at {at:#x}"),
            Stop::StubStopped => panic!("stub stopped"),
        }
    }

    #[test]
    fn integer_add_and_ret_returns_sum_in_x0() {
        // add x0, x0, x1 ; ret
        let elf = elf_at(0x400000, &[0x8B010000, 0xD65F03C0], &[]);
        let out = run_ok(
            &elf,
            &[ArgSpec::Int(2), ArgSpec::Int(3)],
            false,
            true,
            4,
        );
        assert_returned(&out, 5);
        assert!(out.executed >= 2);
    }

    #[test]
    fn fp_fadd_on_d0_d1() {
        // fmov d0, x0 ; fmov d1, x1 ; fadd d0, d0, d1 ; fmov x0, d0 ; ret
        let elf = elf_at(
            0x400000,
            &[0x9E670000, 0x9E670021, 0x1E612800, 0x9E660000, 0xD65F03C0],
            &[],
        );
        let one: u64 = 1.0f64.to_bits();
        let two: u64 = 2.0f64.to_bits();
        let out = run_ok(&elf, &[ArgSpec::Int(one), ArgSpec::Int(two)], false, true, 4);
        assert_returned(&out, 3.0f64.to_bits());
    }

    #[test]
    fn fp_fmov_imm_2_5_fmul_fadd() {
        // Real aarch64-linux-gnu-gcc emits 1e609002 = fmov d2, #2.5.
        // fmov d2, #2.5 ; fmul d0, d2, d2 ; fadd d0, d0, d2 ; fmov x0, d0 ; ret
        // → 2.5*2.5 + 2.5 = 8.75
        let elf = elf_at(
            0x400000,
            &[0x1E609002, 0x1E620840, 0x1E622800, 0x9E660000, 0xD65F03C0],
            &[],
        );
        let out = run_ok(&elf, &[], false, true, 4);
        assert_returned(&out, 8.75f64.to_bits());
        assert_eq!(vfp_expand_imm(0x04, 1).to_bits(), 2.5f64.to_bits());
    }

    // ---- GAP-7.5 residue item 3: fmin/fmax/fmaxnm/fminnm/fnmul and the
    // FRINT family. Every instruction word below is ground truth from
    // aarch64-linux-gnu-as (frint32/64 forms at -march=armv8.5-a). On the
    // base commit each word stops the engine with
    // Err("fp 2-source")/Err("fp 1-source"), so these tests fail on base
    // exactly at the decode gap.

    /// fmov d1,x0 (0x9e670001) ; fmov d2,x1 (0x9e670022) ; <op d0,d1,d2> ;
    /// fmov x0,d0 (0x9e660000) ; ret. Staging words ground-truthed with
    /// aarch64-linux-gnu-as.
    fn fp2_ternary_test(op: u32, a: u64, b: u64) -> u64 {
        let elf = elf_at(
            0x400000,
            &[0x9E670001, 0x9E670022, op, 0x9E660000, 0xD65F03C0],
            &[],
        );
        let out = run_ok(&elf, &[ArgSpec::Int(a), ArgSpec::Int(b)], false, true, 4);
        match &out.stop {
            Stop::Returned { value } => *value,
            Stop::Unsupported { address, why, .. } => {
                panic!("unsupported at {address:#x}: {why}")
            }
            Stop::Fault { address, why } => panic!("fault at {address:#x}: {why}"),
            _ => panic!("expected a return, run stopped early"),
        }
    }

    /// fmov d1,x0 (0x9e670001) ; <op d0,d1> ; fmov x0,d0 ; ret.
    fn fp1_binary_test(op: u32, a: u64) -> u64 {
        let elf = elf_at(
            0x400000,
            &[0x9E670001, op, 0x9E660000, 0xD65F03C0],
            &[],
        );
        let out = run_ok(&elf, &[ArgSpec::Int(a)], false, true, 4);
        match &out.stop {
            Stop::Returned { value } => *value,
            Stop::Unsupported { address, why, .. } => {
                panic!("unsupported at {address:#x}: {why}")
            }
            Stop::Fault { address, why } => panic!("fault at {address:#x}: {why}"),
            _ => panic!("expected a return, run stopped early"),
        }
    }

    #[test]
    fn fp_fmin_d_form_selects_the_smaller_operand() {
        // fmin d0, d1, d2 = 0x1e625820 (GNU as).
        let got = fp2_ternary_test(0x1E625820, 3.0f64.to_bits(), 7.0f64.to_bits());
        assert_eq!(got, 3.0f64.to_bits());
    }

    #[test]
    fn fp_fmax_d_form_selects_the_larger_operand() {
        // fmax d0, d1, d2 = 0x1e624820 (GNU as).
        let got = fp2_ternary_test(0x1E624820, 3.0f64.to_bits(), 7.0f64.to_bits());
        assert_eq!(got, 7.0f64.to_bits());
    }

    #[test]
    fn fp_fmin_propagates_a_nan_operand_with_its_payload() {
        // A quiet NaN in rn propagates to the result, payload preserved.
        let nan: u64 = 0x7FF8_0000_0000_0042;
        let got = fp2_ternary_test(0x1E625820, nan, 2.0f64.to_bits());
        assert_eq!(got, nan);
        // The mirror: a NaN in rm also propagates.
        let got = fp2_ternary_test(0x1E625820, 2.0f64.to_bits(), nan);
        assert_eq!(got, nan);
    }

    #[test]
    fn fp_fmaxnm_and_fminnm_return_the_numeric_operand() {
        // fmaxnm d = 0x1e626820, fminnm d = 0x1e627820 (GNU as).
        let nan: u64 = 0x7FF8_0000_0000_0000;
        let got = fp2_ternary_test(0x1E626820, nan, 4.0f64.to_bits());
        assert_eq!(got, 4.0f64.to_bits());
        let got = fp2_ternary_test(0x1E627820, nan, 4.0f64.to_bits());
        assert_eq!(got, 4.0f64.to_bits());
    }

    #[test]
    fn fp_fnmul_d_form_negates_the_product() {
        // fnmul d0, d1, d2 = 0x1e628820 (GNU as).
        let got = fp2_ternary_test(0x1E628820, 3.0f64.to_bits(), 4.0f64.to_bits());
        assert_eq!(got, (-12.0f64).to_bits());
    }

    #[test]
    fn fp_frintn_s_form_rounds_half_to_even() {
        // frintn s0, s1 = 0x1e244020 (GNU as). 2.5 -> 2.0.
        let got = fp1_binary_test(0x1E244020, (2.5f32).to_bits() as u64);
        assert_eq!(got, (2.0f32).to_bits() as u64);
    }

    #[test]
    fn fp_frinti_s_form_rounds_half_to_even_upward() {
        // frinti s0, s1 = 0x1e27c020 (GNU as). 3.5 -> 4.0.
        let got = fp1_binary_test(0x1E27C020, (3.5f32).to_bits() as u64);
        assert_eq!(got, (4.0f32).to_bits() as u64);
    }

    #[test]
    fn fp_frintp_d_form_rounds_toward_positive_infinity() {
        // frintp d0, d1 = 0x1e64c020 (GNU as). -2.5 -> -2.0.
        let got = fp1_binary_test(0x1E64C020, (-2.5f64).to_bits());
        assert_eq!(got, (-2.0f64).to_bits());
    }

    #[test]
    fn fp_frintm_s_form_rounds_toward_negative_infinity() {
        // frintm s0, s1 = 0x1e254020 (GNU as). -2.5 -> -3.0.
        let got = fp1_binary_test(0x1E254020, (-2.5f32).to_bits() as u64);
        assert_eq!(got, (-3.0f32).to_bits() as u64);
    }

    #[test]
    fn fp_frintz_d_form_rounds_toward_zero() {
        // frintz d0, d1 = 0x1e65c020 (GNU as). -2.7 -> -2.0.
        let got = fp1_binary_test(0x1E65C020, (-2.7f64).to_bits());
        assert_eq!(got, (-2.0f64).to_bits());
    }

    #[test]
    fn fp_frinta_s_form_rounds_half_away_from_zero() {
        // frinta s0, s1 = 0x1e264020 (GNU as). 2.5 -> 3.0.
        let got = fp1_binary_test(0x1E264020, (2.5f32).to_bits() as u64);
        assert_eq!(got, (3.0f32).to_bits() as u64);
    }

    #[test]
    fn fp_frintx_d_form_uses_fpcr_reset_rounding() {
        // frintx d0, d1 = 0x1e674020 (GNU as). The engine models no FPCR, so
        // RMode=00 (nearest, ties to even) applies: 2.5 -> 2.0.
        let got = fp1_binary_test(0x1E674020, 2.5f64.to_bits());
        assert_eq!(got, 2.0f64.to_bits());
    }

    #[test]
    fn fp_frint32z_and_frint64z_forced_width_forms() {
        // frint32z s0, s1 = 0x1e284020, frint64z d0, d1 = 0x1e694020
        // (GNU as at -march=armv8.5-a). Both round toward zero.
        let got = fp1_binary_test(0x1E284020, (2.7f32).to_bits() as u64);
        assert_eq!(got, (2.0f32).to_bits() as u64);
        let got = fp1_binary_test(0x1E694020, (-2.7f64).to_bits());
        assert_eq!(got, (-2.0f64).to_bits());
    }

    #[test]
    fn fp_decode_pins_opcodes_for_every_new_word() {
        // Decode-level pin: each ground-truth word maps to the expected
        // Inst variant, opc and ptype. This is the claim the certificate
        // grades against, independent of any run. kind: 0 = Fp2, 1 = Fp1.
        let cases: &[(u32, u8, u8, u8)] = &[
            // (word, kind, opc, ptype)
            (0x1E625820, 0, 5, 1), // fmin  d0,d1,d2
            (0x1E624820, 0, 4, 1), // fmax  d0,d1,d2
            (0x1E626820, 0, 6, 1), // fmaxnm d0,d1,d2
            (0x1E627820, 0, 7, 1), // fminnm d0,d1,d2
            (0x1E628820, 0, 8, 1), // fnmul d0,d1,d2
            (0x1E225820, 0, 5, 0), // fmin  s0,s1,s2
            (0x1E244020, 1, 4, 0), // frintn s0,s1
            (0x1E64C020, 1, 5, 1), // frintp d0,d1
            (0x1E254020, 1, 6, 0), // frintm s0,s1
            (0x1E65C020, 1, 7, 1), // frintz d0,d1
            (0x1E264020, 1, 8, 0), // frinta s0,s1
            (0x1E674020, 1, 9, 1), // frintx d0,d1
            (0x1E27C020, 1, 10, 0), // frinti s0,s1
            (0x1E284020, 1, 7, 0), // frint32z s0,s1 (trunc, forced S)
            (0x1E28C020, 1, 9, 0), // frint32x s0,s1 (nearest, forced S)
            (0x1E694020, 1, 7, 1), // frint64z d0,d1 (trunc, forced D)
            (0x1E69C020, 1, 9, 1), // frint64x d0,d1 (nearest, forced D)
        ];
        for &(word, kind, opc, ptype) in cases {
            match decode_fp(word) {
                Ok(Inst::Fp2 { opc: o, ptype: p, .. }) if kind == 0 => {
                    assert_eq!(opc, o, "word {word:#010x} Fp2 opc");
                    assert_eq!(ptype, p, "word {word:#010x} Fp2 ptype");
                }
                Ok(Inst::Fp1 { opc: o, ptype: p, .. }) if kind == 1 => {
                    assert_eq!(opc, o, "word {word:#010x} Fp1 opc");
                    assert_eq!(ptype, p, "word {word:#010x} Fp1 ptype");
                }
                other => panic!("word {word:#010x} decoded to {other:?}, expected Fp{kind}"),
            }
        }
    }

    #[test]
    fn memcpy_stub_copies_and_ldrb_reads_first_byte() {
        // stp x29,x30,[sp,#-16]! ; bl memcpy@0x500000 ; ldrb w0,[x0] ; ldp x29,x30,[sp],#16 ; ret
        // BL from 0x400004: imm26 = (0x500000-0x400004)/4 = 0x3ffff
        let elf = elf_at(
            0x400000,
            &[0xA9BF7BFD, 0x9403FFFF, 0x39400000, 0xA8C17BFD, 0xD65F03C0],
            &[("memcpy", 0x500000)],
        );
        let out = run_ok(
            &elf,
            &[
                ArgSpec::Place(vec![0; 8]),
                ArgSpec::Place(b"Hello!\0".to_vec()),
                ArgSpec::Int(6),
            ],
            false,
            true,
            4,
        );
        assert_returned(&out, b'H' as u64);
        assert!(out.calls.iter().any(|c| c.2.contains("memcpy") || c.3.contains("stub")));
        assert!(!out.written_ranges.is_empty());
    }

    #[test]
    fn taint_from_arg0_buffer_flows_to_x0_via_ldr() {
        // ldr x0, [x0] ; ret
        let elf = elf_at(0x400000, &[0xF9400000, 0xD65F03C0], &[]);
        let out = run_ok(
            &elf,
            &[ArgSpec::Place(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])],
            true,
            true,
            4,
        );
        assert_returned(&out, 0x8877_6655_4433_2211);
        assert_ne!(out.reg_taint[0] & taint::input_label(0), 0, "x0 should carry arg0 taint");
        assert!(out.mem_taint_runs.iter().any(|(_, _, mask)| mask & taint::input_label(0) != 0));
    }

    #[test]
    fn bl_ret_with_return_sentinel() {
        // 0x400000: stp x29, x30, [sp, #-16]!
        // 0x400004: bl  0x400010
        // 0x400008: ldp x29, x30, [sp], #16
        // 0x40000c: ret
        // 0x400010: movz x0, #42
        // 0x400014: ret
        let elf = elf_at(
            0x400000,
            &[0xA9BF7BFD, 0x94000003, 0xA8C17BFD, 0xD65F03C0, 0xD2800540, 0xD65F03C0],
            &[],
        );
        let out = run_ok(&elf, &[], false, true, 8);
        assert_returned(&out, 42);
        assert_eq!(out.x[30], RETURN_SENTINEL);
        assert!(out.calls.iter().any(|c| c.0 >= 1));
    }

    #[test]
    fn sve_decode_ptrue_and_unmodelled_name() {
        assert!(matches!(decode(0x2598e3e0), Ok(Inst::Sve(_))));
        assert!(matches!(decode(0x04a10000), Ok(Inst::Sve(_))));
        match decode(0x05a18020) {
            Err(why) => assert_eq!(why, "compact"),
            Ok(_) => panic!("expected named compact"),
        }
        assert!(matches!(decode(0x8B010000), Ok(Inst::AddSubShift { .. })));
    }

    #[test]
    fn sve_ptrue_and_add_through_engine() {
        // mov z0.s, w0 ; mov z1.s, w1 ; ptrue p0.s ; add z0.s, p0/m, z0.s, z1.s ; ret
        let elf = elf_at(
            0x400000,
            &[0x05a03800, 0x05a03821, 0x2598e3e0, 0x04800020, 0xD65F03C0],
            &[],
        );
        let out = run_ok(
            &elf,
            &[ArgSpec::Int(2), ArgSpec::Int(3)],
            false,
            true,
            4,
        );
        match &out.stop {
            Stop::Returned { .. } => {}
            Stop::Unsupported { address, why, bytes } => {
                panic!("unsupported at {address:#x}: {why} bytes {bytes:?}")
            }
            Stop::Fault { address, why } => panic!("fault at {address:#x}: {why}"),
            _ => panic!("expected return from SVE ptrue+add"),
        }
        for lane in 0..4 {
            let mut b = [0u8; 4];
            b.copy_from_slice(&out.v[0][lane * 4..lane * 4 + 4]);
            assert_eq!(u32::from_le_bytes(b), 5, "lane {lane}");
        }
    }

    #[test]
    fn sve_unmodelled_stop_names_instruction() {
        let elf = elf_at(0x400000, &[0x05a18020, 0xD65F03C0], &[]);
        let out = run_ok(&elf, &[], false, true, 4);
        match &out.stop {
            Stop::Unsupported { why, .. } => {
                assert!(
                    why.contains("compact"),
                    "named limit must name the instruction, got {why}"
                );
                assert!(
                    why.contains("unmodelled SVE instruction"),
                    "stop text {why}"
                );
            }
            _ => panic!("expected unsupported compact"),
        }
    }

    #[test]
    fn sve_z_override_then_unpredicated_add() {
        // add z0.s, z0.s, z1.s ; ret
        let elf = elf_at(0x400000, &[0x04a10000, 0xD65F03C0], &[]);
        let mut z0 = vec![0u8; 16];
        let mut z1 = vec![0u8; 16];
        z0[..4].copy_from_slice(&2u32.to_le_bytes());
        z0[4..8].copy_from_slice(&10u32.to_le_bytes());
        z1[..4].copy_from_slice(&5u32.to_le_bytes());
        z1[4..8].copy_from_slice(&7u32.to_le_bytes());
        let z0_hex: String = z0.iter().map(|b| format!("{b:02x}")).collect();
        let z1_hex: String = z1.iter().map(|b| format!("{b:02x}")).collect();
        let out = emulate(
            &elf,
            elf.entry,
            &[],
            100_000,
            4,
            1 << 20,
            1 << 16,
            1 << 16,
            5_000,
            None,
            false,
            true,
            &[("z0".into(), z0_hex), ("z1".into(), z1_hex)],
            0,
        )
        .unwrap_or_else(|e| panic!("emulate failed: {e}"));
        match &out.stop {
            Stop::Returned { .. } => {}
            Stop::Unsupported { address, why, bytes } => {
                panic!("unsupported at {address:#x}: {why} bytes {bytes:?}")
            }
            _ => panic!("expected return after SVE add"),
        }
        let mut lo = [0u8; 4];
        lo.copy_from_slice(&out.v[0][..4]);
        let mut hi = [0u8; 4];
        hi.copy_from_slice(&out.v[0][4..8]);
        assert_eq!(u32::from_le_bytes(lo), 7);
        assert_eq!(u32::from_le_bytes(hi), 17);
    }
}
