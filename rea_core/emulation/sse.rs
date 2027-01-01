//! SSE / SSE2 scalar and packed FP/SIMD for the x86-64 emulator.
//!
//! Sixteen 128-bit xmm registers, the listed move/ALU/compare/convert
//! and integer-SIMD ops, and byte-granular taint through every lane.
//! Novel Rust; IEEE-754 via the host `f32`/`f64` bit patterns.

use super::taint::{Val, ValueTaint};
use super::{Operand, Prefixes};

/// One SSE/SSE2 operation the decoder recognised.
#[derive(Clone, Copy)]
pub(crate) enum SseOp {
    /// Load into xmm from xmm/mem (partial or full).
    Load {
        dst: u8,
        src: XmmSrc,
        bytes: u8,
        /// When true and bytes < 16, keep the unwritten high bytes of dst.
        merge: bool,
    },
    /// Store xmm into mem (or another xmm).
    Store { src: u8, dst: XmmSrc, bytes: u8 },
    /// movd/movq between GP and xmm.
    Movd { to_xmm: bool, xmm: u8, gp: Operand, bytes: u8 },
    ScalarFp { kind: FpKind, dst: u8, src: XmmSrc, f64: bool },
    PackedFp { kind: FpKind, dst: u8, src: XmmSrc, f64: bool },
    CompareFp { dst: u8, src: XmmSrc, f64: bool },
    /// cvtsi2ss/sd: GP/mem → xmm
    Si2Fp { dst: u8, gp: Operand, src_bits: u8, f64: bool },
    /// cvttss/sd2si: xmm/mem → GP
    Fp2Si { dst_gp: Operand, src: XmmSrc, dst_bits: u8, f64: bool },
    Ss2Sd { dst: u8, src: XmmSrc },
    Sd2Ss { dst: u8, src: XmmSrc },
    Bitwise { kind: BitKind, dst: u8, src: XmmSrc },
    PackedInt { kind: IntKind, dst: u8, src: XmmSrc },
    Pmovmskb { dst_gp: u8, src_xmm: u8 },
}

#[derive(Clone, Copy)]
pub(crate) enum XmmSrc {
    Xmm(u8),
    Mem(Operand),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FpKind {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
    Min,
    Max,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum BitKind {
    Xor,
    And,
    Or,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum IntKind {
    Paddb,
    Paddw,
    Paddd,
    Paddq,
    Psubb,
    Psubw,
    Psubd,
    Psubq,
    Pcmpeqb,
    Pcmpeqd,
    Pxor,
    Por,
    Pand,
}

fn xmm_src(rm: Operand) -> XmmSrc {
    match rm {
        Operand::Reg { index, .. } => XmmSrc::Xmm(index),
        other => XmmSrc::Mem(other),
    }
}

/// Try to decode an SSE opcode after 0F. `rm`/`reg` come from modrm.
pub(super) fn try_decode(
    op2: u8,
    prefixes: &Prefixes,
    rex_w: bool,
    rm: Operand,
    reg: u8,
) -> Option<SseOp> {
    let f3 = prefixes.rep == 1;
    let f2 = prefixes.rep == 2;
    let p66 = prefixes.op16;
    let none = !f3 && !f2 && !p66;
    let src = xmm_src(rm);
    let gp_bits = if rex_w { 8u8 } else { 4u8 };

    match op2 {
        0x10 if f3 => Some(SseOp::Load { dst: reg, src, bytes: 4, merge: true }),
        0x10 if f2 => Some(SseOp::Load { dst: reg, src, bytes: 8, merge: false }),
        0x10 if none => Some(SseOp::Load { dst: reg, src, bytes: 16, merge: false }),
        0x10 if p66 => Some(SseOp::Load { dst: reg, src, bytes: 16, merge: false }),
        0x11 if f3 => Some(SseOp::Store { src: reg, dst: src, bytes: 4 }),
        0x11 if f2 => Some(SseOp::Store { src: reg, dst: src, bytes: 8 }),
        0x11 if none || p66 => Some(SseOp::Store { src: reg, dst: src, bytes: 16 }),
        0x28 if none || p66 => Some(SseOp::Load { dst: reg, src, bytes: 16, merge: false }),
        0x29 if none || p66 => Some(SseOp::Store { src: reg, dst: src, bytes: 16 }),
        0x6f if p66 => Some(SseOp::Load { dst: reg, src, bytes: 16, merge: false }),
        0x6f if f3 => Some(SseOp::Load { dst: reg, src, bytes: 16, merge: false }),
        0x7f if p66 || f3 => Some(SseOp::Store { src: reg, dst: src, bytes: 16 }),
        0x6e if p66 => Some(SseOp::Movd {
            to_xmm: true,
            xmm: reg,
            gp: rm,
            bytes: gp_bits,
        }),
        0x7e if p66 => Some(SseOp::Movd {
            to_xmm: false,
            xmm: reg,
            gp: rm,
            bytes: gp_bits,
        }),
        0x7e if f3 => Some(SseOp::Load { dst: reg, src, bytes: 8, merge: false }),
        0xd6 if p66 => Some(SseOp::Store { src: reg, dst: src, bytes: 8 }),
        0x51 if f3 => Some(SseOp::ScalarFp { kind: FpKind::Sqrt, dst: reg, src, f64: false }),
        0x51 if f2 => Some(SseOp::ScalarFp { kind: FpKind::Sqrt, dst: reg, src, f64: true }),
        0x58 if f3 => Some(SseOp::ScalarFp { kind: FpKind::Add, dst: reg, src, f64: false }),
        0x58 if f2 => Some(SseOp::ScalarFp { kind: FpKind::Add, dst: reg, src, f64: true }),
        0x58 if none => Some(SseOp::PackedFp { kind: FpKind::Add, dst: reg, src, f64: false }),
        0x58 if p66 => Some(SseOp::PackedFp { kind: FpKind::Add, dst: reg, src, f64: true }),
        0x59 if f3 => Some(SseOp::ScalarFp { kind: FpKind::Mul, dst: reg, src, f64: false }),
        0x59 if f2 => Some(SseOp::ScalarFp { kind: FpKind::Mul, dst: reg, src, f64: true }),
        0x59 if none => Some(SseOp::PackedFp { kind: FpKind::Mul, dst: reg, src, f64: false }),
        0x59 if p66 => Some(SseOp::PackedFp { kind: FpKind::Mul, dst: reg, src, f64: true }),
        0x5c if f3 => Some(SseOp::ScalarFp { kind: FpKind::Sub, dst: reg, src, f64: false }),
        0x5c if f2 => Some(SseOp::ScalarFp { kind: FpKind::Sub, dst: reg, src, f64: true }),
        0x5c if none => Some(SseOp::PackedFp { kind: FpKind::Sub, dst: reg, src, f64: false }),
        0x5c if p66 => Some(SseOp::PackedFp { kind: FpKind::Sub, dst: reg, src, f64: true }),
        0x5d if f3 => Some(SseOp::ScalarFp { kind: FpKind::Min, dst: reg, src, f64: false }),
        0x5d if f2 => Some(SseOp::ScalarFp { kind: FpKind::Min, dst: reg, src, f64: true }),
        0x5e if f3 => Some(SseOp::ScalarFp { kind: FpKind::Div, dst: reg, src, f64: false }),
        0x5e if f2 => Some(SseOp::ScalarFp { kind: FpKind::Div, dst: reg, src, f64: true }),
        0x5e if none => Some(SseOp::PackedFp { kind: FpKind::Div, dst: reg, src, f64: false }),
        0x5e if p66 => Some(SseOp::PackedFp { kind: FpKind::Div, dst: reg, src, f64: true }),
        0x5f if f3 => Some(SseOp::ScalarFp { kind: FpKind::Max, dst: reg, src, f64: false }),
        0x5f if f2 => Some(SseOp::ScalarFp { kind: FpKind::Max, dst: reg, src, f64: true }),
        0x2e if none => Some(SseOp::CompareFp { dst: reg, src, f64: false }),
        0x2f if none => Some(SseOp::CompareFp { dst: reg, src, f64: false }),
        0x2e if p66 => Some(SseOp::CompareFp { dst: reg, src, f64: true }),
        0x2f if p66 => Some(SseOp::CompareFp { dst: reg, src, f64: true }),
        0x2a if f3 => Some(SseOp::Si2Fp {
            dst: reg,
            gp: rm,
            src_bits: gp_bits * 8,
            f64: false,
        }),
        0x2a if f2 => Some(SseOp::Si2Fp {
            dst: reg,
            gp: rm,
            src_bits: gp_bits * 8,
            f64: true,
        }),
        0x2c if f3 => Some(SseOp::Fp2Si {
            dst_gp: Operand::Reg {
                index: reg,
                size: gp_bits,
            },
            src,
            dst_bits: gp_bits * 8,
            f64: false,
        }),
        0x2c if f2 => Some(SseOp::Fp2Si {
            dst_gp: Operand::Reg {
                index: reg,
                size: gp_bits,
            },
            src,
            dst_bits: gp_bits * 8,
            f64: true,
        }),
        0x5a if f3 => Some(SseOp::Ss2Sd { dst: reg, src }),
        0x5a if f2 => Some(SseOp::Sd2Ss { dst: reg, src }),
        0x57 if none || p66 => Some(SseOp::Bitwise { kind: BitKind::Xor, dst: reg, src }),
        0x54 if none || p66 => Some(SseOp::Bitwise { kind: BitKind::And, dst: reg, src }),
        0x56 if none || p66 => Some(SseOp::Bitwise { kind: BitKind::Or, dst: reg, src }),
        0xef if p66 => Some(SseOp::PackedInt { kind: IntKind::Pxor, dst: reg, src }),
        0xeb if p66 => Some(SseOp::PackedInt { kind: IntKind::Por, dst: reg, src }),
        0xdb if p66 => Some(SseOp::PackedInt { kind: IntKind::Pand, dst: reg, src }),
        0xfc if p66 => Some(SseOp::PackedInt { kind: IntKind::Paddb, dst: reg, src }),
        0xfd if p66 => Some(SseOp::PackedInt { kind: IntKind::Paddw, dst: reg, src }),
        0xfe if p66 => Some(SseOp::PackedInt { kind: IntKind::Paddd, dst: reg, src }),
        0xd4 if p66 => Some(SseOp::PackedInt { kind: IntKind::Paddq, dst: reg, src }),
        0xf8 if p66 => Some(SseOp::PackedInt { kind: IntKind::Psubb, dst: reg, src }),
        0xf9 if p66 => Some(SseOp::PackedInt { kind: IntKind::Psubw, dst: reg, src }),
        0xfa if p66 => Some(SseOp::PackedInt { kind: IntKind::Psubd, dst: reg, src }),
        0xfb if p66 => Some(SseOp::PackedInt { kind: IntKind::Psubq, dst: reg, src }),
        0x74 if p66 => Some(SseOp::PackedInt { kind: IntKind::Pcmpeqb, dst: reg, src }),
        0x76 if p66 => Some(SseOp::PackedInt { kind: IntKind::Pcmpeqd, dst: reg, src }),
        0xd7 if p66 => match src {
            XmmSrc::Xmm(i) => Some(SseOp::Pmovmskb {
                dst_gp: reg,
                src_xmm: i,
            }),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Xmm {
    pub bytes: [u8; 16],
    pub taint: [u64; 16],
}

impl Default for Xmm {
    fn default() -> Self {
        Self {
            bytes: [0; 16],
            taint: [0; 16],
        }
    }
}

impl Xmm {
    pub fn lo_u64(self) -> u64 {
        u64::from_le_bytes(self.bytes[..8].try_into().unwrap())
    }
    pub fn lo_u32(self) -> u32 {
        u32::from_le_bytes(self.bytes[..4].try_into().unwrap())
    }
    pub fn set_lo_u32(&mut self, v: u32) {
        self.bytes[..4].copy_from_slice(&v.to_le_bytes());
    }
    pub fn set_lo_u64(&mut self, v: u64) {
        self.bytes[..8].copy_from_slice(&v.to_le_bytes());
    }
    pub fn f32_lane(self, i: usize) -> f32 {
        let off = i * 4;
        f32::from_bits(u32::from_le_bytes(self.bytes[off..off + 4].try_into().unwrap()))
    }
    pub fn set_f32_lane(&mut self, i: usize, v: f32) {
        let off = i * 4;
        self.bytes[off..off + 4].copy_from_slice(&v.to_bits().to_le_bytes());
    }
    pub fn f64_lane(self, i: usize) -> f64 {
        let off = i * 8;
        f64::from_bits(u64::from_le_bytes(self.bytes[off..off + 8].try_into().unwrap()))
    }
    pub fn set_f64_lane(&mut self, i: usize, v: f64) {
        let off = i * 8;
        self.bytes[off..off + 8].copy_from_slice(&v.to_bits().to_le_bytes());
    }
    pub fn taint_union(&self, n: usize) -> u64 {
        self.taint[..n.min(16)].iter().fold(0u64, |a, b| a | *b)
    }
    pub fn set_taint_span(&mut self, start: usize, len: usize, mask: u64) {
        for i in start..(start + len).min(16) {
            self.taint[i] = mask;
        }
    }
    pub fn hex16(&self) -> String {
        self.bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub(crate) fn fp32(kind: FpKind, a: f32, b: f32) -> f32 {
    match kind {
        FpKind::Add => a + b,
        FpKind::Sub => a - b,
        FpKind::Mul => a * b,
        FpKind::Div => a / b,
        FpKind::Sqrt => b.sqrt(),
        FpKind::Min => a.min(b),
        FpKind::Max => a.max(b),
    }
}

pub(crate) fn fp64(kind: FpKind, a: f64, b: f64) -> f64 {
    match kind {
        FpKind::Add => a + b,
        FpKind::Sub => a - b,
        FpKind::Mul => a * b,
        FpKind::Div => a / b,
        FpKind::Sqrt => b.sqrt(),
        FpKind::Min => a.min(b),
        FpKind::Max => a.max(b),
    }
}

/// ZF, PF, CF for ucomis*/comis*.
pub(crate) fn cmp_flags(unordered: bool, eq: bool, less: bool) -> (bool, bool, bool) {
    if unordered {
        (true, true, true)
    } else if eq {
        (true, false, false)
    } else if less {
        (false, false, true)
    } else {
        (false, false, false)
    }
}

/// Apply packed-integer op in place on dst using src bytes.
pub(crate) fn packed_int(kind: IntKind, dst: &mut Xmm, src: &Xmm, st: u64) {
    match kind {
        IntKind::Pxor | IntKind::Por | IntKind::Pand => {
            for i in 0..16 {
                dst.bytes[i] = match kind {
                    IntKind::Pxor => dst.bytes[i] ^ src.bytes[i],
                    IntKind::Por => dst.bytes[i] | src.bytes[i],
                    IntKind::Pand => dst.bytes[i] & src.bytes[i],
                    _ => unreachable!(),
                };
                dst.taint[i] |= st | src.taint[i];
            }
        }
        IntKind::Paddb | IntKind::Psubb | IntKind::Pcmpeqb => {
            for i in 0..16 {
                let a = dst.bytes[i];
                let b = src.bytes[i];
                dst.bytes[i] = match kind {
                    IntKind::Paddb => a.wrapping_add(b),
                    IntKind::Psubb => a.wrapping_sub(b),
                    IntKind::Pcmpeqb => {
                        if a == b {
                            0xff
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                dst.taint[i] |= st | src.taint[i];
            }
        }
        IntKind::Paddw | IntKind::Psubw => {
            for i in 0..8 {
                let off = i * 2;
                let a = u16::from_le_bytes(dst.bytes[off..off + 2].try_into().unwrap());
                let b = u16::from_le_bytes(src.bytes[off..off + 2].try_into().unwrap());
                let r = if matches!(kind, IntKind::Paddw) {
                    a.wrapping_add(b)
                } else {
                    a.wrapping_sub(b)
                };
                dst.bytes[off..off + 2].copy_from_slice(&r.to_le_bytes());
                dst.taint[off] |= st;
                dst.taint[off + 1] |= st;
            }
        }
        IntKind::Paddd | IntKind::Psubd | IntKind::Pcmpeqd => {
            for i in 0..4 {
                let off = i * 4;
                let a = u32::from_le_bytes(dst.bytes[off..off + 4].try_into().unwrap());
                let b = u32::from_le_bytes(src.bytes[off..off + 4].try_into().unwrap());
                let r = match kind {
                    IntKind::Paddd => a.wrapping_add(b),
                    IntKind::Psubd => a.wrapping_sub(b),
                    IntKind::Pcmpeqd => {
                        if a == b {
                            0xffff_ffff
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                dst.bytes[off..off + 4].copy_from_slice(&r.to_le_bytes());
                for j in 0..4 {
                    dst.taint[off + j] |= st;
                }
            }
        }
        IntKind::Paddq | IntKind::Psubq => {
            for i in 0..2 {
                let off = i * 8;
                let a = u64::from_le_bytes(dst.bytes[off..off + 8].try_into().unwrap());
                let b = u64::from_le_bytes(src.bytes[off..off + 8].try_into().unwrap());
                let r = if matches!(kind, IntKind::Paddq) {
                    a.wrapping_add(b)
                } else {
                    a.wrapping_sub(b)
                };
                dst.bytes[off..off + 8].copy_from_slice(&r.to_le_bytes());
                for j in 0..8 {
                    dst.taint[off + j] |= st;
                }
            }
        }
    }
}

/// Read helper result for xmm/mem sources used by the parent Machine.
pub(crate) fn val_from_bytes(bytes: &[u8], taint: u64) -> Val {
    let mut bits = 0u64;
    for (i, b) in bytes.iter().take(8).enumerate() {
        bits |= (*b as u64) << (8 * i);
    }
    Val {
        bits,
        taint: ValueTaint::uniform(taint),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addss_lane() {
        let mut x = Xmm::default();
        x.set_f32_lane(0, 1.5);
        let r = fp32(FpKind::Add, x.f32_lane(0), 2.25);
        assert!((r - 3.75).abs() < 1e-6);
    }

    #[test]
    fn decode_addss() {
        let mut p = Prefixes::default();
        p.rep = 1;
        let op = try_decode(
            0x58,
            &p,
            false,
            Operand::Reg { index: 1, size: 0 },
            0,
        );
        assert!(matches!(
            op,
            Some(SseOp::ScalarFp {
                kind: FpKind::Add,
                f64: false,
                ..
            })
        ));
    }
}
