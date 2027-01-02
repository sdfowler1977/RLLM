//! AVX / AVX2 concrete decode and execute helpers for the x86-64 emulator.
//!
//! Sixteen 256-bit ymm registers (`Ymm`), VEX C4/C5 decode of the AVX
//! three-operand forms of the SSE ops in `sse.rs`, `vzeroupper`/`vzeroall`,
//! AVX2 integer SIMD including the VEX.66.0F38 horizontal add/sub family
//! (`vphaddw`/`vphaddd`/`vphaddsw`/`vphsubw`/`vphsubd`), and IEEE-754 via
//! host `f32`/`f64` bit patterns, matching `sse.rs`. Novel Rust; no
//! third-party dependency.
//!
//! # Wiring (orchestrator)
//!
//! Parent `core/emulation.rs`:
//!
//! ```ignore
//! #[path = "emulation/avx.rs"]
//! pub(crate) mod avx;
//! pub(crate) use self::avx::{AvxOp, VecSrc, Ymm};
//!
//! // On Machine, keep ymm as the file of record. xmm[i] is ymm[i].bytes[0..16]
//! // (either a view or a copy synced after every SSE/AVX step).
//! ymm: [avx::Ymm; 16],
//!
//! // Decode, replacing `0xc4 | 0xc5 => Ok(unsupported(LIM_VEX))`.
//! // `bytes` starts at the C4/C5 (or 62) opcode. Length includes the prefix.
//! 0xc4 | 0xc5 => match avx::try_decode_vex(rest, prefixes.op16) {
//!     Ok(Some((len, op))) => { /* consume `len` bytes from the C4/C5 */; Ok(Op::Avx(op)) }
//!     Ok(None) => Ok(unsupported(LIM_VEX)),
//!     Err(why) => Ok(Op::Unsupported { why: intern_lim(&why) }),
//! }
//! 0x62 => Ok(unsupported(avx::LIM_EVEX)),
//!
//! // Execute: wrap Machine in AvxHost (mem, GP, ucomis flags).
//! Op::Avx(op) => avx::execute(&mut m.ymm, &mut Host(m), op, len),
//! ```
//!
//! `Op::Unsupported { why }` is `&'static str` today; intern formatted
//! `String` why-values or map them onto a static LIM. REX or a 66 prefix
//! before VEX is #UD: refuse before calling `try_decode_vex`.
//!
//! 128-bit AVX writes zero bytes 16..32 of the destination ymm (VEX
//! zero-extension). SSE writes must not go through this module.
//!
//! Encodings outside the modelled AVX2 set return a LIM why-string, e.g.
//! [`LIM_EVEX`] or `"AVX opcode 0x.. is outside the modelled AVX2 set"`.

use super::Operand;

/// EVEX (0x62) is not in this model.
pub(crate) const LIM_EVEX: &str = "EVEX encoding is outside these classes";
const LIM_LEGACY_66: &str = "a 66 prefix before VEX is outside these classes";
const LIM_TRUNC: &str = "truncated VEX instruction";
const LIM_MAP: &str = "a VEX map outside 0F/0F38/0F3A is outside the modelled AVX2 set";
const LIM_VVVV: &str = "AVX vvvv is outside these classes";

fn lim_op(op: u8) -> String {
    format!("AVX opcode 0x{op:02x} is outside the modelled AVX2 set")
}

fn lim_map2(op: u8) -> String {
    format!("AVX opcode 0x38 0x{op:02x} is outside the modelled AVX2 set")
}

fn lim_map3(op: u8) -> String {
    format!("AVX opcode 0x3a 0x{op:02x} is outside the modelled AVX2 set")
}

/// 128-bit (zero the ymm high half on write) or 256-bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AvxWidth {
    Xmm,
    Ymm,
}

impl AvxWidth {
    pub(crate) fn bytes(self) -> usize {
        match self {
            AvxWidth::Xmm => 16,
            AvxWidth::Ymm => 32,
        }
    }
}

/// xmm/ymm register or memory.
#[derive(Clone, Copy, Debug)]
pub(crate) enum VecSrc {
    Ymm(u8),
    Mem(Operand),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FpKind {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
    Min,
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BitKind {
    And,
    Or,
    Xor,
    Andn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntKind {
    Addb,
    Addw,
    Addd,
    Addq,
    Subb,
    Subw,
    Subd,
    Subq,
    And,
    Or,
    Xor,
    Andn,
    Cmpeqb,
    Cmpeqw,
    Cmpeqd,
    Cmpeqq,
    Cmpgtb,
    Cmpgtw,
    Cmpgtd,
    Cmpgtq,
    /// vphaddw: pairwise horizontal add of words, per 128-bit lane.
    Haddw,
    /// vphaddd: pairwise horizontal add of dwords, per 128-bit lane.
    Haddd,
    /// vphaddsw: pairwise horizontal add of signed words with saturation.
    Haddsw,
    /// vphsubw: pairwise horizontal subtract of words, per 128-bit lane.
    Hsubw,
    /// vphsubd: pairwise horizontal subtract of dwords, per 128-bit lane.
    Hsubd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShiftDir {
    Left,
    Right,
    Arith,
}

/// Packed shift: element (`lane` 2/4/8) or 128-bit byte shift (`dq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShiftKind {
    Elem {
        dir: ShiftDir,
        lane: u8,
        /// AVX2 per-lane count (vpsllvd and friends).
        per_lane: bool,
    },
    Dq {
        left: bool,
    },
}

/// One AVX/AVX2 operation the decoder recognised.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AvxOp {
    ZeroUpper,
    ZeroAll,
    Load {
        dst: u8,
        /// Merge register (vvvv) for scalar reg-reg moves; ignored on mem.
        src1: u8,
        src2: VecSrc,
        bytes: u8,
        merge: bool,
        width: AvxWidth,
    },
    Store {
        src: u8,
        dst: VecSrc,
        bytes: u8,
    },
    Movd {
        to_vec: bool,
        vec: u8,
        gp: Operand,
        bytes: u8,
    },
    ScalarFp {
        kind: FpKind,
        dst: u8,
        src1: u8,
        src2: VecSrc,
        f64: bool,
    },
    PackedFp {
        kind: FpKind,
        dst: u8,
        src1: u8,
        src2: VecSrc,
        f64: bool,
        width: AvxWidth,
    },
    /// vucomis/vcomis: two-operand, writes EFLAGS, not the dest register.
    CompareFp {
        a: u8,
        src: VecSrc,
        f64: bool,
    },
    Bitwise {
        kind: BitKind,
        dst: u8,
        src1: u8,
        src2: VecSrc,
        width: AvxWidth,
    },
    PackedInt {
        kind: IntKind,
        dst: u8,
        src1: u8,
        src2: VecSrc,
        width: AvxWidth,
    },
    /// vcvtsi2ss/sd: a signed integer from a GP register or memory becomes the
    /// destination's low float lane; the untouched upper bits merge from the
    /// vvvv register. GAP-7.5 residue item 1: the VEX map had no convert arms,
    /// so fp_sum3's `vcvtsi2sd` stopped the x86 engine and fell back to the IR
    /// interpreter.
    Si2Fp {
        dst: u8,
        src1: u8,
        gp: Operand,
        src_bytes: u8,
        f64: bool,
    },
    /// vcvttss2si/sd2si: an xmm or memory low float lane becomes a GP signed
    /// integer. The result is the truncated value clamped to the signed 32-bit
    /// range (the indefinite 0x80000000 when out of range or NaN), sign-extended
    /// to the destination width.
    Fp2Si {
        dst_gp: Operand,
        src: VecSrc,
        src_f64: bool,
        dst_bytes: u8,
    },
    ShuffleD {
        dst: u8,
        src: VecSrc,
        imm: u8,
        width: AvxWidth,
    },
    ShuffleB {
        dst: u8,
        src1: u8,
        src2: VecSrc,
        width: AvxWidth,
    },
    ShuffleLoHi {
        dst: u8,
        src: VecSrc,
        imm: u8,
        high: bool,
        width: AvxWidth,
    },
    Perm2i128 {
        dst: u8,
        src1: u8,
        src2: VecSrc,
        imm: u8,
    },
    Permq {
        dst: u8,
        src: VecSrc,
        imm: u8,
    },
    Broadcast {
        dst: u8,
        src: VecSrc,
        elem: u8,
        width: AvxWidth,
    },
    ShiftImm {
        kind: ShiftKind,
        dst: u8,
        src: VecSrc,
        imm: u8,
        width: AvxWidth,
    },
    ShiftReg {
        kind: ShiftKind,
        dst: u8,
        src1: u8,
        src2: VecSrc,
        width: AvxWidth,
    },
    BlendImm {
        dst: u8,
        src1: u8,
        src2: VecSrc,
        imm: u8,
        /// 2 = vpblendw, 4 = vpblendd.
        elem: u8,
        width: AvxWidth,
    },
    BlendVb {
        dst: u8,
        src1: u8,
        src2: VecSrc,
        mask: u8,
        width: AvxWidth,
    },
    InsertI128 {
        dst: u8,
        src1: u8,
        src2: VecSrc,
        lane: u8,
    },
    ExtractI128 {
        dst: VecSrc,
        src: u8,
        lane: u8,
    },
    Pmovzx {
        dst: u8,
        src: VecSrc,
        src_elem: u8,
        dst_elem: u8,
        width: AvxWidth,
    },
    Pmovsx {
        dst: u8,
        src: VecSrc,
        src_elem: u8,
        dst_elem: u8,
        width: AvxWidth,
    },
    Punpck {
        dst: u8,
        src1: u8,
        src2: VecSrc,
        elem: u8,
        high: bool,
        width: AvxWidth,
    },
}

/// One ymm register: 32 data bytes and a per-byte taint mask.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ymm {
    pub bytes: [u8; 32],
    pub taint: [u64; 32],
}

impl Default for Ymm {
    fn default() -> Self {
        Self {
            bytes: [0; 32],
            taint: [0; 32],
        }
    }
}

impl Ymm {
    pub fn taint_union(&self, n: usize) -> u64 {
        self.taint[..n.min(32)].iter().fold(0u64, |a, b| a | *b)
    }

    pub fn set_taint_span(&mut self, start: usize, len: usize, mask: u64) {
        let end = (start + len).min(32);
        for i in start..end {
            self.taint[i] = mask;
        }
    }

    pub fn f32_lane(self, i: usize) -> f32 {
        let off = i * 4;
        f32::from_bits(u32::from_le_bytes(
            self.bytes[off..off + 4].try_into().expect("4"),
        ))
    }

    pub fn set_f32_lane(&mut self, i: usize, v: f32) {
        let off = i * 4;
        self.bytes[off..off + 4].copy_from_slice(&v.to_bits().to_le_bytes());
    }

    pub fn f64_lane(self, i: usize) -> f64 {
        let off = i * 8;
        f64::from_bits(u64::from_le_bytes(
            self.bytes[off..off + 8].try_into().expect("8"),
        ))
    }

    pub fn set_f64_lane(&mut self, i: usize, v: f64) {
        let off = i * 8;
        self.bytes[off..off + 8].copy_from_slice(&v.to_bits().to_le_bytes());
    }

    fn u16_at(self, off: usize) -> u16 {
        u16::from_le_bytes(self.bytes[off..off + 2].try_into().expect("2"))
    }

    fn set_u16_at(&mut self, off: usize, v: u16) {
        self.bytes[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn u32_at(self, off: usize) -> u32 {
        u32::from_le_bytes(self.bytes[off..off + 4].try_into().expect("4"))
    }

    fn set_u32_at(&mut self, off: usize, v: u32) {
        self.bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn u64_at(self, off: usize) -> u64 {
        u64::from_le_bytes(self.bytes[off..off + 8].try_into().expect("8"))
    }

    fn set_u64_at(&mut self, off: usize, v: u64) {
        self.bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn copy_bytes_from(&mut self, src: &Ymm, n: usize) {
        let n = n.min(32);
        self.bytes[..n].copy_from_slice(&src.bytes[..n]);
        self.taint[..n].copy_from_slice(&src.taint[..n]);
    }
}

/// Memory, GP, and flag surface the parent Machine implements.
pub(crate) trait AvxHost {
    fn read_mem(
        &mut self,
        opnd: &Operand,
        n: usize,
        ins_len: usize,
    ) -> Result<Ymm, AvxStop>;
    fn write_mem(
        &mut self,
        opnd: &Operand,
        data: &[u8],
        taint: u64,
        ins_len: usize,
    ) -> Result<(), AvxStop>;
    fn read_gp(
        &mut self,
        opnd: &Operand,
        bytes: u8,
        ins_len: usize,
    ) -> Result<(u64, u64), AvxStop>;
    fn write_gp(
        &mut self,
        opnd: &Operand,
        bytes: u8,
        bits: u64,
        taint: u64,
        ins_len: usize,
    ) -> Result<(), AvxStop>;
    fn set_compare_flags(&mut self, zf: bool, pf: bool, cf: bool, taint: u64);
}

/// Why AVX execute stopped.
#[derive(Debug)]
pub(crate) enum AvxStop {
    Fault { address: u64, why: String },
    Unsupported { why: String },
}

impl AvxStop {
    /// The why-string the parent maps onto `ExecStop`.
    pub(crate) fn why(&self) -> String {
        match self {
            AvxStop::Fault { address, why } => {
                format!("AVX memory at {address:#x}: {why}")
            }
            AvxStop::Unsupported { why } => why.clone(),
        }
    }
}

// ---------------------------------------------------------------- decode

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.bytes.get(self.pos).ok_or(LIM_TRUNC)?;
        self.pos += 1;
        Ok(b)
    }
    fn i8(&mut self) -> Result<i64, String> {
        Ok(self.byte()? as i8 as i64)
    }
    fn i32(&mut self) -> Result<i64, String> {
        let a = self.byte()?;
        let b = self.byte()?;
        let c = self.byte()?;
        let d = self.byte()?;
        Ok(i32::from_le_bytes([a, b, c, d]) as i64)
    }
}

struct Vex {
    r: u8,
    x: u8,
    b: u8,
    w: bool,
    vvvv: u8,
    l: bool,
    pp: u8,
    map: u8,
}

/// Decode a VEX-prefixed stream starting at C4/C5 (or refuse EVEX at 62).
///
/// `Ok(None)` when the first byte is not a vector prefix. `prefixes_op16`
/// is the parent's leftover 66 prefix: illegal with VEX.
pub(crate) fn try_decode_vex(
    bytes: &[u8],
    prefixes_op16: bool,
) -> Result<Option<(usize, AvxOp)>, String> {
    let first = match bytes.first() {
        Some(&b) => b,
        None => return Ok(None),
    };
    if first == 0x62 {
        return Err(LIM_EVEX.into());
    }
    if first != 0xc4 && first != 0xc5 {
        return Ok(None);
    }
    if prefixes_op16 {
        return Err(LIM_LEGACY_66.into());
    }
    let mut cur = Cursor::new(bytes);
    let lead = cur.byte()?;
    let vex = if lead == 0xc5 {
        let pay = cur.byte()?;
        Vex {
            r: u8::from(pay & 0x80 == 0),
            x: 0,
            b: 0,
            w: false,
            vvvv: (!((pay >> 3) & 0x0f)) & 0x0f,
            l: pay & 0x04 != 0,
            pp: pay & 3,
            map: 1,
        }
    } else {
        let p1 = cur.byte()?;
        let p2 = cur.byte()?;
        let map = p1 & 0x1f;
        if map == 0 || map > 3 {
            return Err(LIM_MAP.into());
        }
        Vex {
            r: u8::from(p1 & 0x80 == 0),
            x: u8::from(p1 & 0x40 == 0),
            b: u8::from(p1 & 0x20 == 0),
            w: p2 & 0x80 != 0,
            vvvv: (!((p2 >> 3) & 0x0f)) & 0x0f,
            l: p2 & 0x04 != 0,
            pp: p2 & 3,
            map,
        }
    };
    let opcode = cur.byte()?;
    let width = if vex.l { AvxWidth::Ymm } else { AvxWidth::Xmm };
    if vex.map == 1 && opcode == 0x77 {
        if vex.pp != 0 || vex.vvvv != 0 {
            return Err(lim_op(opcode));
        }
        let op = if vex.l {
            AvxOp::ZeroAll
        } else {
            AvxOp::ZeroUpper
        };
        return Ok(Some((cur.pos, op)));
    }
    let (rm, reg) = decode_modrm(&mut cur, vex.r, vex.x, vex.b)?;
    let op = match vex.map {
        1 => decode_map1(&mut cur, &vex, opcode, width, rm, reg)?,
        2 => decode_map2(&mut cur, &vex, opcode, width, rm, reg)?,
        3 => decode_map3(&mut cur, &vex, opcode, width, rm, reg)?,
        _ => return Err(LIM_MAP.into()),
    };
    if cur.pos > 15 {
        return Err("AVX instruction exceeds 15 bytes".into());
    }
    Ok(Some((cur.pos, op)))
}

fn decode_modrm(
    cur: &mut Cursor<'_>,
    rex_r: u8,
    rex_x: u8,
    rex_b: u8,
) -> Result<(Operand, u8), String> {
    let modrm = cur.byte()?;
    let mode = modrm >> 6;
    let reg = ((modrm >> 3) & 7) | (rex_r << 3);
    let rm = modrm & 7;
    if mode == 3 {
        let index = rm | (rex_b << 3);
        return Ok((Operand::Reg { index, size: 0 }, reg));
    }
    let mut rip_relative = false;
    let mut absolute = false;
    let mut base: Option<u8> = None;
    let mut index_reg: Option<u8> = None;
    let mut scale: u64 = 1;
    let disp: i64;
    if mode == 0 && rm == 5 {
        rip_relative = true;
        disp = cur.i32()?;
    } else {
        if rm == 4 {
            let sib = cur.byte()?;
            let sib_scale = (sib >> 6) as u64;
            let sib_index = ((sib >> 3) & 7) | (rex_x << 3);
            let sib_base = (sib & 7) | (rex_b << 3);
            scale = 1u64 << sib_scale;
            if sib_index != 4 || rex_x != 0 {
                index_reg = Some(sib_index);
            }
            if !(mode == 0 && (sib & 7) == 5) {
                base = Some(sib_base);
            } else {
                absolute = true;
            }
        } else {
            base = Some(rm | (rex_b << 3));
        }
        disp = match mode {
            0 => 0,
            1 => cur.i8()?,
            _ => cur.i32()?,
        };
    }
    Ok((
        Operand::Mem {
            rip: rip_relative,
            abs: absolute,
            tls: false,
            base,
            index: index_reg,
            scale,
            disp,
            size: 0,
        },
        reg,
    ))
}

fn vec_src(rm: Operand) -> VecSrc {
    match rm {
        Operand::Reg { index, .. } => VecSrc::Ymm(index),
        other => VecSrc::Mem(other),
    }
}

fn require_vvvv0(vvvv: u8) -> Result<(), String> {
    if vvvv == 0 {
        Ok(())
    } else {
        Err(LIM_VVVV.into())
    }
}

fn ib(cur: &mut Cursor<'_>) -> Result<u8, String> {
    cur.byte()
}

fn nds_int(
    kind: IntKind,
    dst: u8,
    vvvv: u8,
    rm: Operand,
    width: AvxWidth,
) -> AvxOp {
    AvxOp::PackedInt {
        kind,
        dst,
        src1: vvvv,
        src2: vec_src(rm),
        width,
    }
}

fn nds_bit(
    kind: BitKind,
    dst: u8,
    vvvv: u8,
    rm: Operand,
    width: AvxWidth,
) -> AvxOp {
    AvxOp::Bitwise {
        kind,
        dst,
        src1: vvvv,
        src2: vec_src(rm),
        width,
    }
}

fn nds_fp(
    kind: FpKind,
    dst: u8,
    vvvv: u8,
    rm: Operand,
    f64: bool,
    packed: bool,
    width: AvxWidth,
) -> AvxOp {
    if packed {
        AvxOp::PackedFp {
            kind,
            dst,
            src1: vvvv,
            src2: vec_src(rm),
            f64,
            width,
        }
    } else {
        AvxOp::ScalarFp {
            kind,
            dst,
            src1: vvvv,
            src2: vec_src(rm),
            f64,
        }
    }
}

fn decode_map1(
    cur: &mut Cursor<'_>,
    vex: &Vex,
    op: u8,
    width: AvxWidth,
    rm: Operand,
    reg: u8,
) -> Result<AvxOp, String> {
    let pp = vex.pp;
    let v = vex.vvvv;
    let src = vec_src(rm);
    let w = vex.w;
    match (op, pp) {
        (0x10, 0) | (0x10, 1) => {
            require_vvvv0(v)?;
            let bytes = width.bytes() as u8;
            Ok(AvxOp::Load {
                dst: reg,
                src1: 0,
                src2: src,
                bytes,
                merge: false,
                width,
            })
        }
        (0x10, 2) => {
            // vmovss: mem → zero-extend; reg → merge from vvvv.
            let merge = matches!(src, VecSrc::Ymm(_));
            if width == AvxWidth::Ymm {
                return Err(lim_op(op));
            }
            Ok(AvxOp::Load {
                dst: reg,
                src1: v,
                src2: src,
                bytes: 4,
                merge,
                width: AvxWidth::Xmm,
            })
        }
        (0x10, 3) => {
            let merge = matches!(src, VecSrc::Ymm(_));
            if width == AvxWidth::Ymm {
                return Err(lim_op(op));
            }
            Ok(AvxOp::Load {
                dst: reg,
                src1: v,
                src2: src,
                bytes: 8,
                merge,
                width: AvxWidth::Xmm,
            })
        }
        (0x11, 0) | (0x11, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Store {
                src: reg,
                dst: src,
                bytes: width.bytes() as u8,
            })
        }
        (0x11, 2) => {
            if width == AvxWidth::Ymm {
                return Err(lim_op(op));
            }
            Ok(AvxOp::Store {
                src: reg,
                dst: src,
                bytes: 4,
            })
        }
        (0x11, 3) => {
            if width == AvxWidth::Ymm {
                return Err(lim_op(op));
            }
            Ok(AvxOp::Store {
                src: reg,
                dst: src,
                bytes: 8,
            })
        }
        (0x28, 0) | (0x28, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Load {
                dst: reg,
                src1: 0,
                src2: src,
                bytes: width.bytes() as u8,
                merge: false,
                width,
            })
        }
        (0x29, 0) | (0x29, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Store {
                src: reg,
                dst: src,
                bytes: width.bytes() as u8,
            })
        }
        (0x2e, 0) | (0x2f, 0) => {
            require_vvvv0(v)?;
            Ok(AvxOp::CompareFp {
                a: reg,
                src,
                f64: false,
            })
        }
        (0x2e, 1) | (0x2f, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::CompareFp {
                a: reg,
                src,
                f64: true,
            })
        }
        // ---- GAP-7.5 residue item 1: the VEX FP<->int convert family. ----
        // vcvtsi2ss xmm, xmm, r/m32 (F3 0F 2A): the source is always 32-bit.
        (0x2a, 2) => Ok(AvxOp::Si2Fp {
            dst: reg,
            src1: v,
            gp: stamp(rm, 4),
            src_bytes: 4,
            f64: false,
        }),
        // vcvtsi2sd xmm, xmm, r/m32 (W=0) or r/m64 (W=1) (F2 0F 2A).
        (0x2a, 3) => {
            let src_bytes = if w { 8 } else { 4 };
            Ok(AvxOp::Si2Fp {
                dst: reg,
                src1: v,
                gp: stamp(rm, src_bytes),
                src_bytes,
                f64: true,
            })
        }
        // vcvttss2si r32 (W=0) / r64 (W=1), xmm/m32 (F3 0F 2C): truncate.
        (0x2c, 2) => {
            let dst_bytes = if w { 8 } else { 4 };
            Ok(AvxOp::Fp2Si {
                dst_gp: stamp(Operand::Reg { index: reg, size: 0 }, dst_bytes),
                src,
                src_f64: false,
                dst_bytes,
            })
        }
        // vcvttssd2si r32 (W=0) / r64 (W=1), xmm/m64 (F2 0F 2C): truncate.
        (0x2c, 3) => {
            let dst_bytes = if w { 8 } else { 4 };
            Ok(AvxOp::Fp2Si {
                dst_gp: stamp(Operand::Reg { index: reg, size: 0 }, dst_bytes),
                src,
                src_f64: true,
                dst_bytes,
            })
        }
        (0x51, 2) => Ok(nds_fp(FpKind::Sqrt, reg, v, rm, false, false, width)),
        (0x51, 3) => Ok(nds_fp(FpKind::Sqrt, reg, v, rm, true, false, width)),
        (0x51, 0) => {
            require_vvvv0(v)?;
            Ok(AvxOp::PackedFp {
                kind: FpKind::Sqrt,
                dst: reg,
                src1: 0,
                src2: src,
                f64: false,
                width,
            })
        }
        (0x51, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::PackedFp {
                kind: FpKind::Sqrt,
                dst: reg,
                src1: 0,
                src2: src,
                f64: true,
                width,
            })
        }
        (0x54, 0) => Ok(nds_bit(BitKind::And, reg, v, rm, width)),
        (0x54, 1) => Ok(nds_bit(BitKind::And, reg, v, rm, width)),
        (0x55, 0) | (0x55, 1) => Ok(nds_bit(BitKind::Andn, reg, v, rm, width)),
        (0x56, 0) | (0x56, 1) => Ok(nds_bit(BitKind::Or, reg, v, rm, width)),
        (0x57, 0) | (0x57, 1) => Ok(nds_bit(BitKind::Xor, reg, v, rm, width)),
        (0x58, 2) => Ok(nds_fp(FpKind::Add, reg, v, rm, false, false, width)),
        (0x58, 3) => Ok(nds_fp(FpKind::Add, reg, v, rm, true, false, width)),
        (0x58, 0) => Ok(nds_fp(FpKind::Add, reg, v, rm, false, true, width)),
        (0x58, 1) => Ok(nds_fp(FpKind::Add, reg, v, rm, true, true, width)),
        (0x59, 2) => Ok(nds_fp(FpKind::Mul, reg, v, rm, false, false, width)),
        (0x59, 3) => Ok(nds_fp(FpKind::Mul, reg, v, rm, true, false, width)),
        (0x59, 0) => Ok(nds_fp(FpKind::Mul, reg, v, rm, false, true, width)),
        (0x59, 1) => Ok(nds_fp(FpKind::Mul, reg, v, rm, true, true, width)),
        (0x5c, 2) => Ok(nds_fp(FpKind::Sub, reg, v, rm, false, false, width)),
        (0x5c, 3) => Ok(nds_fp(FpKind::Sub, reg, v, rm, true, false, width)),
        (0x5c, 0) => Ok(nds_fp(FpKind::Sub, reg, v, rm, false, true, width)),
        (0x5c, 1) => Ok(nds_fp(FpKind::Sub, reg, v, rm, true, true, width)),
        (0x5d, 2) => Ok(nds_fp(FpKind::Min, reg, v, rm, false, false, width)),
        (0x5d, 3) => Ok(nds_fp(FpKind::Min, reg, v, rm, true, false, width)),
        (0x5d, 0) => Ok(nds_fp(FpKind::Min, reg, v, rm, false, true, width)),
        (0x5d, 1) => Ok(nds_fp(FpKind::Min, reg, v, rm, true, true, width)),
        (0x5e, 2) => Ok(nds_fp(FpKind::Div, reg, v, rm, false, false, width)),
        (0x5e, 3) => Ok(nds_fp(FpKind::Div, reg, v, rm, true, false, width)),
        (0x5e, 0) => Ok(nds_fp(FpKind::Div, reg, v, rm, false, true, width)),
        (0x5e, 1) => Ok(nds_fp(FpKind::Div, reg, v, rm, true, true, width)),
        (0x5f, 2) => Ok(nds_fp(FpKind::Max, reg, v, rm, false, false, width)),
        (0x5f, 3) => Ok(nds_fp(FpKind::Max, reg, v, rm, true, false, width)),
        (0x5f, 0) => Ok(nds_fp(FpKind::Max, reg, v, rm, false, true, width)),
        (0x5f, 1) => Ok(nds_fp(FpKind::Max, reg, v, rm, true, true, width)),
        (0x6e, 1) => {
            require_vvvv0(v)?;
            let bytes = if w { 8 } else { 4 };
            Ok(AvxOp::Movd {
                to_vec: true,
                vec: reg,
                gp: stamp(rm, bytes),
                bytes,
            })
        }
        (0x6f, 1) | (0x6f, 2) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Load {
                dst: reg,
                src1: 0,
                src2: src,
                bytes: width.bytes() as u8,
                merge: false,
                width,
            })
        }
        (0x70, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::ShuffleD {
                dst: reg,
                src,
                imm: ib(cur)?,
                width,
            })
        }
        (0x70, 2) => {
            // F3: vpshufhw
            require_vvvv0(v)?;
            Ok(AvxOp::ShuffleLoHi {
                dst: reg,
                src,
                imm: ib(cur)?,
                high: true,
                width,
            })
        }
        (0x70, 3) => {
            // F2: vpshuflw
            require_vvvv0(v)?;
            Ok(AvxOp::ShuffleLoHi {
                dst: reg,
                src,
                imm: ib(cur)?,
                high: false,
                width,
            })
        }
        (0x7e, 1) => {
            require_vvvv0(v)?;
            let bytes = if w { 8 } else { 4 };
            Ok(AvxOp::Movd {
                to_vec: false,
                vec: reg,
                gp: stamp(rm, bytes),
                bytes,
            })
        }
        (0x7e, 2) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Load {
                dst: reg,
                src1: 0,
                src2: src,
                bytes: 8,
                merge: false,
                width: AvxWidth::Xmm,
            })
        }
        (0x7f, 1) | (0x7f, 2) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Store {
                src: reg,
                dst: src,
                bytes: width.bytes() as u8,
            })
        }
        (0xd6, 1) => {
            require_vvvv0(v)?;
            Ok(AvxOp::Store {
                src: reg,
                dst: src,
                bytes: 8,
            })
        }
        (0x60, 1) => Ok(punpck(reg, v, rm, 1, false, width)),
        (0x61, 1) => Ok(punpck(reg, v, rm, 2, false, width)),
        (0x62, 1) => Ok(punpck(reg, v, rm, 4, false, width)),
        (0x6c, 1) => Ok(punpck(reg, v, rm, 8, false, width)),
        (0x68, 1) => Ok(punpck(reg, v, rm, 1, true, width)),
        (0x69, 1) => Ok(punpck(reg, v, rm, 2, true, width)),
        (0x6a, 1) => Ok(punpck(reg, v, rm, 4, true, width)),
        (0x6d, 1) => Ok(punpck(reg, v, rm, 8, true, width)),
        (0x64, 1) => Ok(nds_int(IntKind::Cmpgtb, reg, v, rm, width)),
        (0x65, 1) => Ok(nds_int(IntKind::Cmpgtw, reg, v, rm, width)),
        (0x66, 1) => Ok(nds_int(IntKind::Cmpgtd, reg, v, rm, width)),
        (0x74, 1) => Ok(nds_int(IntKind::Cmpeqb, reg, v, rm, width)),
        (0x75, 1) => Ok(nds_int(IntKind::Cmpeqw, reg, v, rm, width)),
        (0x76, 1) => Ok(nds_int(IntKind::Cmpeqd, reg, v, rm, width)),
        (0xdb, 1) => Ok(nds_int(IntKind::And, reg, v, rm, width)),
        (0xdf, 1) => Ok(nds_int(IntKind::Andn, reg, v, rm, width)),
        (0xeb, 1) => Ok(nds_int(IntKind::Or, reg, v, rm, width)),
        (0xef, 1) => Ok(nds_int(IntKind::Xor, reg, v, rm, width)),
        (0xfc, 1) => Ok(nds_int(IntKind::Addb, reg, v, rm, width)),
        (0xfd, 1) => Ok(nds_int(IntKind::Addw, reg, v, rm, width)),
        (0xfe, 1) => Ok(nds_int(IntKind::Addd, reg, v, rm, width)),
        (0xd4, 1) => Ok(nds_int(IntKind::Addq, reg, v, rm, width)),
        (0xf8, 1) => Ok(nds_int(IntKind::Subb, reg, v, rm, width)),
        (0xf9, 1) => Ok(nds_int(IntKind::Subw, reg, v, rm, width)),
        (0xfa, 1) => Ok(nds_int(IntKind::Subd, reg, v, rm, width)),
        (0xfb, 1) => Ok(nds_int(IntKind::Subq, reg, v, rm, width)),
        (0xf1, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Left,
                lane: 2,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xf2, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Left,
                lane: 4,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xf3, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Left,
                lane: 8,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xd1, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Right,
                lane: 2,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xd2, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Right,
                lane: 4,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xd3, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Right,
                lane: 8,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xe1, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Arith,
                lane: 2,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0xe2, 1) => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Arith,
                lane: 4,
                per_lane: false,
            },
            reg,
            v,
            rm,
            width,
        )),
        (0x71, 1) => shift_group(cur, 2, v, rm, width, (reg >> 0) & 7),
        (0x72, 1) => shift_group(cur, 4, v, rm, width, (reg >> 0) & 7),
        (0x73, 1) => shift_group_q(cur, v, rm, width, (reg >> 0) & 7),
        _ => Err(lim_op(op)),
    }
}

fn punpck(dst: u8, v: u8, rm: Operand, elem: u8, high: bool, width: AvxWidth) -> AvxOp {
    AvxOp::Punpck {
        dst,
        src1: v,
        src2: vec_src(rm),
        elem,
        high,
        width,
    }
}

fn shift_reg(kind: ShiftKind, dst: u8, v: u8, rm: Operand, width: AvxWidth) -> AvxOp {
    AvxOp::ShiftReg {
        kind,
        dst,
        src1: v,
        src2: vec_src(rm),
        width,
    }
}

fn shift_group(
    cur: &mut Cursor<'_>,
    lane: u8,
    vvvv: u8,
    rm: Operand,
    width: AvxWidth,
    g: u8,
) -> Result<AvxOp, String> {
    // ModRM.reg is the group; dest is vvvv.
    let dir = match g {
        2 => ShiftDir::Right,
        4 => ShiftDir::Arith,
        6 => ShiftDir::Left,
        _ => return Err(lim_op(0x71)),
    };
    Ok(AvxOp::ShiftImm {
        kind: ShiftKind::Elem {
            dir,
            lane,
            per_lane: false,
        },
        dst: vvvv,
        src: vec_src(rm),
        imm: ib(cur)?,
        width,
    })
}

fn shift_group_q(
    cur: &mut Cursor<'_>,
    vvvv: u8,
    rm: Operand,
    width: AvxWidth,
    g: u8,
) -> Result<AvxOp, String> {
    let kind = match g {
        2 => ShiftKind::Elem {
            dir: ShiftDir::Right,
            lane: 8,
            per_lane: false,
        },
        3 => ShiftKind::Dq { left: false },
        6 => ShiftKind::Elem {
            dir: ShiftDir::Left,
            lane: 8,
            per_lane: false,
        },
        7 => ShiftKind::Dq { left: true },
        _ => return Err(lim_op(0x73)),
    };
    Ok(AvxOp::ShiftImm {
        kind,
        dst: vvvv,
        src: vec_src(rm),
        imm: ib(cur)?,
        width,
    })
}

fn stamp(op: Operand, size: u8) -> Operand {
    match op {
        Operand::Reg { index, size: 0 } => Operand::Reg { index, size },
        Operand::Mem {
            size: 0,
            rip,
            abs,
            tls,
            base,
            index,
            scale,
            disp,
        } => Operand::Mem {
            rip,
            abs,
            tls,
            base,
            index,
            scale,
            disp,
            size,
        },
        other => other,
    }
}

fn decode_map2(
    cur: &mut Cursor<'_>,
    vex: &Vex,
    op: u8,
    width: AvxWidth,
    rm: Operand,
    reg: u8,
) -> Result<AvxOp, String> {
    let _ = cur;
    if vex.pp != 1 {
        return Err(lim_map2(op));
    }
    let v = vex.vvvv;
    let src = vec_src(rm);
    match op {
        0x00 => Ok(AvxOp::ShuffleB {
            dst: reg,
            src1: v,
            src2: src,
            width,
        }),
        0x01 => Ok(nds_int(IntKind::Haddw, reg, v, rm, width)),
        0x02 => Ok(nds_int(IntKind::Haddd, reg, v, rm, width)),
        0x03 => Ok(nds_int(IntKind::Haddsw, reg, v, rm, width)),
        0x05 => Ok(nds_int(IntKind::Hsubw, reg, v, rm, width)),
        0x06 => Ok(nds_int(IntKind::Hsubd, reg, v, rm, width)),
        0x20 => pmov(reg, src, v, 1, 2, width, true),
        0x21 => pmov(reg, src, v, 1, 4, width, true),
        0x22 => pmov(reg, src, v, 1, 8, width, true),
        0x23 => pmov(reg, src, v, 2, 4, width, true),
        0x24 => pmov(reg, src, v, 2, 8, width, true),
        0x25 => pmov(reg, src, v, 4, 8, width, true),
        0x30 => pmov(reg, src, v, 1, 2, width, false),
        0x31 => pmov(reg, src, v, 1, 4, width, false),
        0x32 => pmov(reg, src, v, 1, 8, width, false),
        0x33 => pmov(reg, src, v, 2, 4, width, false),
        0x34 => pmov(reg, src, v, 2, 8, width, false),
        0x35 => pmov(reg, src, v, 4, 8, width, false),
        0x29 => Ok(nds_int(IntKind::Cmpeqq, reg, v, rm, width)),
        0x37 => Ok(nds_int(IntKind::Cmpgtq, reg, v, rm, width)),
        0x45 => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Right,
                lane: if vex.w { 8 } else { 4 },
                per_lane: true,
            },
            reg,
            v,
            rm,
            width,
        )),
        0x46 => {
            if vex.w {
                return Err(lim_map2(op));
            }
            Ok(shift_reg(
                ShiftKind::Elem {
                    dir: ShiftDir::Arith,
                    lane: 4,
                    per_lane: true,
                },
                reg,
                v,
                rm,
                width,
            ))
        }
        0x47 => Ok(shift_reg(
            ShiftKind::Elem {
                dir: ShiftDir::Left,
                lane: if vex.w { 8 } else { 4 },
                per_lane: true,
            },
            reg,
            v,
            rm,
            width,
        )),
        0x58 => {
            require_vvvv0(v)?;
            Ok(AvxOp::Broadcast {
                dst: reg,
                src,
                elem: 4,
                width,
            })
        }
        0x59 => {
            require_vvvv0(v)?;
            Ok(AvxOp::Broadcast {
                dst: reg,
                src,
                elem: 8,
                width,
            })
        }
        0x78 => {
            require_vvvv0(v)?;
            Ok(AvxOp::Broadcast {
                dst: reg,
                src,
                elem: 1,
                width,
            })
        }
        0x79 => {
            require_vvvv0(v)?;
            Ok(AvxOp::Broadcast {
                dst: reg,
                src,
                elem: 2,
                width,
            })
        }
        _ => Err(lim_map2(op)),
    }
}

fn pmov(
    dst: u8,
    src: VecSrc,
    vvvv: u8,
    src_elem: u8,
    dst_elem: u8,
    width: AvxWidth,
    signed: bool,
) -> Result<AvxOp, String> {
    require_vvvv0(vvvv)?;
    if signed {
        Ok(AvxOp::Pmovsx {
            dst,
            src,
            src_elem,
            dst_elem,
            width,
        })
    } else {
        Ok(AvxOp::Pmovzx {
            dst,
            src,
            src_elem,
            dst_elem,
            width,
        })
    }
}

fn decode_map3(
    cur: &mut Cursor<'_>,
    vex: &Vex,
    op: u8,
    width: AvxWidth,
    rm: Operand,
    reg: u8,
) -> Result<AvxOp, String> {
    if vex.pp != 1 {
        return Err(lim_map3(op));
    }
    let v = vex.vvvv;
    let src = vec_src(rm);
    match op {
        0x00 if vex.w => {
            require_vvvv0(v)?;
            if width != AvxWidth::Ymm {
                return Err(lim_map3(op));
            }
            Ok(AvxOp::Permq {
                dst: reg,
                src,
                imm: ib(cur)?,
            })
        }
        0x02 => Ok(AvxOp::BlendImm {
            dst: reg,
            src1: v,
            src2: src,
            imm: ib(cur)?,
            elem: 4,
            width,
        }),
        0x06 => {
            if width != AvxWidth::Ymm {
                return Err(lim_map3(op));
            }
            Ok(AvxOp::Perm2i128 {
                dst: reg,
                src1: v,
                src2: src,
                imm: ib(cur)?,
            })
        }
        0x0e => Ok(AvxOp::BlendImm {
            dst: reg,
            src1: v,
            src2: src,
            imm: ib(cur)?,
            elem: 2,
            width,
        }),
        0x38 => {
            if width != AvxWidth::Ymm {
                return Err(lim_map3(op));
            }
            Ok(AvxOp::InsertI128 {
                dst: reg,
                src1: v,
                src2: src,
                lane: ib(cur)? & 1,
            })
        }
        0x39 => {
            require_vvvv0(v)?;
            if width != AvxWidth::Ymm {
                return Err(lim_map3(op));
            }
            Ok(AvxOp::ExtractI128 {
                dst: src,
                src: reg,
                lane: ib(cur)? & 1,
            })
        }
        0x4c => {
            let is4 = ib(cur)?;
            Ok(AvxOp::BlendVb {
                dst: reg,
                src1: v,
                src2: src,
                mask: (is4 >> 4) & 0x0f,
                width,
            })
        }
        _ => Err(lim_map3(op)),
    }
}

// ---------------------------------------------------------------- execute

/// Run one decoded AVX op against `ymm` and the host's memory/GP/flags.
pub(crate) fn execute<H: AvxHost>(
    ymm: &mut [Ymm; 16],
    host: &mut H,
    op: AvxOp,
    ins_len: usize,
) -> Result<(), AvxStop> {
    match op {
        AvxOp::ZeroUpper => {
            for r in ymm.iter_mut() {
                for i in 16..32 {
                    r.bytes[i] = 0;
                    r.taint[i] = 0;
                }
            }
            Ok(())
        }
        AvxOp::ZeroAll => {
            for r in ymm.iter_mut() {
                *r = Ymm::default();
            }
            Ok(())
        }
        AvxOp::Load {
            dst,
            src1,
            src2,
            bytes,
            merge,
            width,
        } => {
            let n = bytes as usize;
            let src = read_src(ymm, host, src2, n.max(width.bytes()), ins_len)?;
            let mut d = Ymm::default();
            if merge {
                let a = ymm[src1 as usize];
                d.copy_bytes_from(&a, 16);
                d.bytes[..n].copy_from_slice(&src.bytes[..n]);
                let t = src.taint_union(n) | a.taint_union(16);
                d.set_taint_span(0, n, t);
                for i in n..16 {
                    d.taint[i] = a.taint[i] | t;
                }
            } else {
                d.copy_bytes_from(&src, n);
                d.set_taint_span(0, n, src.taint_union(n));
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::Store { src, dst, bytes } => {
            let n = bytes as usize;
            let x = ymm[src as usize];
            let mask = x.taint_union(n);
            match dst {
                VecSrc::Ymm(i) => {
                    let d = &mut ymm[i as usize];
                    d.bytes[..n].copy_from_slice(&x.bytes[..n]);
                    d.set_taint_span(0, n, mask);
                    if n < 32 {
                        // A 128-bit ymm dest store still zeros the high half
                        // only when the dest is a vector register written as
                        // a full xmm. Partial stores (ss/sd/q) merge.
                        if n >= 16 {
                            for i in n..32 {
                                d.bytes[i] = 0;
                                d.taint[i] = 0;
                            }
                        }
                    }
                }
                VecSrc::Mem(opnd) => host.write_mem(&opnd, &x.bytes[..n], mask, ins_len)?,
            }
            Ok(())
        }
        AvxOp::Movd {
            to_vec,
            vec,
            gp,
            bytes,
        } => {
            if to_vec {
                let (bits, taint) = host.read_gp(&gp, bytes, ins_len)?;
                let mut x = Ymm::default();
                if bytes == 4 {
                    x.set_u32_at(0, bits as u32);
                    x.set_taint_span(0, 4, taint);
                } else {
                    x.set_u64_at(0, bits);
                    x.set_taint_span(0, 8, taint);
                }
                write_dest(ymm, vec, x, AvxWidth::Xmm);
            } else {
                let x = ymm[vec as usize];
                let bits = if bytes == 4 {
                    x.u32_at(0) as u64
                } else {
                    x.u64_at(0)
                };
                host.write_gp(&gp, bytes, bits, x.taint_union(bytes as usize), ins_len)?;
            }
            Ok(())
        }
        AvxOp::ScalarFp {
            kind,
            dst,
            src1,
            src2,
            f64,
        } => {
            let n = if f64 { 8 } else { 4 };
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let a = ymm[src1 as usize];
            let mut d = a;
            let t = a.taint_union(16) | b.taint_union(n);
            if f64 {
                d.set_f64_lane(0, fp64(kind, a.f64_lane(0), b.f64_lane(0)));
                d.bytes[8..16].copy_from_slice(&a.bytes[8..16]);
            } else {
                d.set_f32_lane(0, fp32(kind, a.f32_lane(0), b.f32_lane(0)));
                d.bytes[4..16].copy_from_slice(&a.bytes[4..16]);
            }
            d.set_taint_span(0, n, t);
            write_dest(ymm, dst, d, AvxWidth::Xmm);
            Ok(())
        }
        AvxOp::PackedFp {
            kind,
            dst,
            src1,
            src2,
            f64,
            width,
        } => {
            let n = width.bytes();
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let a = ymm[src1 as usize];
            let mut d = Ymm::default();
            if f64 {
                let lanes = n / 8;
                for i in 0..lanes {
                    d.set_f64_lane(i, fp64(kind, a.f64_lane(i), b.f64_lane(i)));
                }
            } else {
                let lanes = n / 4;
                for i in 0..lanes {
                    d.set_f32_lane(i, fp32(kind, a.f32_lane(i), b.f32_lane(i)));
                }
            }
            let t = a.taint_union(n) | b.taint_union(n);
            d.set_taint_span(0, n, t);
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::CompareFp { a, src, f64 } => {
            let n = if f64 { 8 } else { 4 };
            let b = read_src(ymm, host, src, n, ins_len)?;
            let x = ymm[a as usize];
            let (zf, pf, cf) = if f64 {
                let av = x.f64_lane(0);
                let bv = b.f64_lane(0);
                cmp_flags(av.is_nan() || bv.is_nan(), av == bv, av < bv)
            } else {
                let av = x.f32_lane(0);
                let bv = b.f32_lane(0);
                cmp_flags(av.is_nan() || bv.is_nan(), av == bv, av < bv)
            };
            host.set_compare_flags(zf, pf, cf, x.taint_union(n) | b.taint_union(n));
            Ok(())
        }
        AvxOp::Si2Fp {
            dst,
            src1,
            gp,
            src_bytes,
            f64,
        } => {
            let (bits, gt) = host.read_gp(&gp, src_bytes, ins_len)?;
            let signed = if src_bytes == 8 {
                bits as i64 as f64
            } else {
                bits as i32 as f64
            };
            // The untouched upper bits merge from the vvvv register; the
            // converted low lane takes the integer source's taint.
            let mut d = ymm[src1 as usize];
            let n = if f64 { 8 } else { 4 };
            if f64 {
                d.set_f64_lane(0, signed);
            } else {
                d.set_f32_lane(0, signed as f32);
            }
            d.set_taint_span(0, n, gt);
            write_dest(ymm, dst, d, AvxWidth::Xmm);
            Ok(())
        }
        AvxOp::Fp2Si {
            dst_gp,
            src,
            src_f64,
            dst_bytes,
        } => {
            let n = if src_f64 { 8 } else { 4 };
            let x = read_src(ymm, host, src, n, ins_len)?;
            let st = x.taint_union(n);
            let t = if src_f64 {
                x.f64_lane(0)
            } else {
                x.f32_lane(0) as f64
            };
            // The result is the truncated value clamped to the signed range
            // of the destination width; out of range or NaN gives that
            // width's indefinite value.
            let bits: u64 = if dst_bytes == 8 {
                // 64-bit destination (W=1): signed 64-bit range; the
                // indefinite value is 0x8000_0000_0000_0000.
                if t >= -9223372036854775808.0 && t < 9223372036854775808.0 {
                    t as i64 as u64
                } else {
                    0x8000_0000_0000_0000
                }
            } else {
                // 32-bit destination: the truncated value clamped to the
                // signed 32-bit range; out of range or NaN gives the
                // indefinite 0x80000000.
                let low: u32 = if t >= -2147483648.0 && t < 2147483648.0 {
                    t as i32 as u32
                } else {
                    0x8000_0000
                };
                low as u64
            };
            host.write_gp(&dst_gp, dst_bytes, bits, st, ins_len)?;
            Ok(())
        }
        AvxOp::Bitwise {
            kind,
            dst,
            src1,
            src2,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let mut d = Ymm::default();
            for i in 0..n {
                d.bytes[i] = match kind {
                    BitKind::And => a.bytes[i] & b.bytes[i],
                    BitKind::Or => a.bytes[i] | b.bytes[i],
                    BitKind::Xor => a.bytes[i] ^ b.bytes[i],
                    BitKind::Andn => (!a.bytes[i]) & b.bytes[i],
                };
                d.taint[i] = a.taint[i] | b.taint[i];
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::PackedInt {
            kind,
            dst,
            src1,
            src2,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let d = packed_int(kind, &a, &b, n);
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::ShuffleD {
            dst,
            src,
            imm,
            width,
        } => {
            let n = width.bytes();
            let s = read_src(ymm, host, src, n, ins_len)?;
            let mut d = Ymm::default();
            let lanes = n / 16;
            for lane in 0..lanes {
                let base = lane * 16;
                for i in 0..4 {
                    let sel = (imm >> (2 * i)) & 3;
                    let so = base + sel as usize * 4;
                    let doff = base + i * 4;
                    d.bytes[doff..doff + 4].copy_from_slice(&s.bytes[so..so + 4]);
                    d.taint[doff..doff + 4].copy_from_slice(&s.taint[so..so + 4]);
                }
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::ShuffleB {
            dst,
            src1,
            src2,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let idx = read_src(ymm, host, src2, n, ins_len)?;
            let mut d = Ymm::default();
            for lane in 0..(n / 16) {
                let base = lane * 16;
                for i in 0..16 {
                    let control = idx.bytes[base + i];
                    if control & 0x80 != 0 {
                        d.bytes[base + i] = 0;
                        d.taint[base + i] = idx.taint[base + i];
                    } else {
                        let j = (control & 0x0f) as usize;
                        d.bytes[base + i] = a.bytes[base + j];
                        d.taint[base + i] = a.taint[base + j] | idx.taint[base + i];
                    }
                }
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::ShuffleLoHi {
            dst,
            src,
            imm,
            high,
            width,
        } => {
            let n = width.bytes();
            let s = read_src(ymm, host, src, n, ins_len)?;
            let mut d = s;
            for lane in 0..(n / 16) {
                let base = lane * 16 + if high { 8 } else { 0 };
                let mut tmp = [0u8; 8];
                let mut tt = [0u64; 8];
                for i in 0..4 {
                    let sel = (imm >> (2 * i)) & 3;
                    let so = base + sel as usize * 2;
                    tmp[i * 2..i * 2 + 2].copy_from_slice(&s.bytes[so..so + 2]);
                    tt[i * 2] = s.taint[so];
                    tt[i * 2 + 1] = s.taint[so + 1];
                }
                d.bytes[base..base + 8].copy_from_slice(&tmp);
                d.taint[base..base + 8].copy_from_slice(&tt);
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::Perm2i128 {
            dst,
            src1,
            src2,
            imm,
        } => {
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, 32, ins_len)?;
            let mut d = Ymm::default();
            copy_lane128(&mut d, 0, select_i128(&a, &b, imm & 0x0f));
            copy_lane128(&mut d, 1, select_i128(&a, &b, (imm >> 4) & 0x0f));
            write_dest(ymm, dst, d, AvxWidth::Ymm);
            Ok(())
        }
        AvxOp::Permq { dst, src, imm } => {
            let s = read_src(ymm, host, src, 32, ins_len)?;
            let mut d = Ymm::default();
            for i in 0..4 {
                let sel = (imm >> (2 * i)) & 3;
                let so = sel as usize * 8;
                let doff = i * 8;
                d.bytes[doff..doff + 8].copy_from_slice(&s.bytes[so..so + 8]);
                d.taint[doff..doff + 8].copy_from_slice(&s.taint[so..so + 8]);
            }
            write_dest(ymm, dst, d, AvxWidth::Ymm);
            Ok(())
        }
        AvxOp::Broadcast {
            dst,
            src,
            elem,
            width,
        } => {
            let s = read_src(ymm, host, src, elem as usize, ins_len)?;
            let mut d = Ymm::default();
            let n = width.bytes();
            let e = elem as usize;
            let t = s.taint_union(e);
            let mut off = 0;
            while off + e <= n {
                d.bytes[off..off + e].copy_from_slice(&s.bytes[..e]);
                d.set_taint_span(off, e, t);
                off += e;
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::ShiftImm {
            kind,
            dst,
            src,
            imm,
            width,
        } => {
            let n = width.bytes();
            let s = read_src(ymm, host, src, n, ins_len)?;
            let d = apply_shift(&s, kind, n, Count::Imm(imm), None);
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::ShiftReg {
            kind,
            dst,
            src1,
            src2,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let count = b.u64_at(0);
            let d = apply_shift(&a, kind, n, Count::Splat(count), Some(&b));
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::BlendImm {
            dst,
            src1,
            src2,
            imm,
            elem,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let mut d = a;
            let e = elem as usize;
            let lanes_per_imm = match elem {
                2 => 8, // vpblendw: imm bits apply per 128-bit lane
                _ => 8, // vpblendd: 8 bits cover a ymm
            };
            for i in 0..(n / e) {
                let bit = if elem == 2 {
                    (imm >> (i % lanes_per_imm)) & 1
                } else {
                    (imm >> i) & 1
                };
                if bit != 0 {
                    let off = i * e;
                    d.bytes[off..off + e].copy_from_slice(&b.bytes[off..off + e]);
                    d.taint[off..off + e].copy_from_slice(&b.taint[off..off + e]);
                }
            }
            let t = a.taint_union(n) | b.taint_union(n);
            for i in 0..n {
                d.taint[i] |= t;
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::BlendVb {
            dst,
            src1,
            src2,
            mask,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let m = ymm[mask as usize];
            let mut d = Ymm::default();
            for i in 0..n {
                if m.bytes[i] & 0x80 != 0 {
                    d.bytes[i] = b.bytes[i];
                } else {
                    d.bytes[i] = a.bytes[i];
                }
                d.taint[i] = a.taint[i] | b.taint[i] | m.taint[i];
            }
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::InsertI128 {
            dst,
            src1,
            src2,
            lane,
        } => {
            let mut d = ymm[src1 as usize];
            let s = read_src(ymm, host, src2, 16, ins_len)?;
            let off = if lane == 0 { 0 } else { 16 };
            d.bytes[off..off + 16].copy_from_slice(&s.bytes[..16]);
            d.taint[off..off + 16].copy_from_slice(&s.taint[..16]);
            write_dest(ymm, dst, d, AvxWidth::Ymm);
            Ok(())
        }
        AvxOp::ExtractI128 { dst, src, lane } => {
            let s = ymm[src as usize];
            let off = if lane == 0 { 0 } else { 16 };
            match dst {
                VecSrc::Ymm(i) => {
                    let mut d = Ymm::default();
                    d.bytes[..16].copy_from_slice(&s.bytes[off..off + 16]);
                    d.taint[..16].copy_from_slice(&s.taint[off..off + 16]);
                    write_dest(ymm, i, d, AvxWidth::Xmm);
                }
                VecSrc::Mem(opnd) => {
                    host.write_mem(
                        &opnd,
                        &s.bytes[off..off + 16],
                        s.taint[off..off + 16].iter().fold(0u64, |a, b| a | *b),
                        ins_len,
                    )?;
                }
            }
            Ok(())
        }
        AvxOp::Pmovzx {
            dst,
            src,
            src_elem,
            dst_elem,
            width,
        } => {
            let d = pmov_exec(ymm, host, src, src_elem, dst_elem, width, false, ins_len)?;
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::Pmovsx {
            dst,
            src,
            src_elem,
            dst_elem,
            width,
        } => {
            let d = pmov_exec(ymm, host, src, src_elem, dst_elem, width, true, ins_len)?;
            write_dest(ymm, dst, d, width);
            Ok(())
        }
        AvxOp::Punpck {
            dst,
            src1,
            src2,
            elem,
            high,
            width,
        } => {
            let n = width.bytes();
            let a = ymm[src1 as usize];
            let b = read_src(ymm, host, src2, n, ins_len)?;
            let d = punpck_exec(&a, &b, elem as usize, high, n);
            write_dest(ymm, dst, d, width);
            Ok(())
        }
    }
}

fn read_src<H: AvxHost>(
    ymm: &[Ymm; 16],
    host: &mut H,
    src: VecSrc,
    n: usize,
    ins_len: usize,
) -> Result<Ymm, AvxStop> {
    match src {
        VecSrc::Ymm(i) => Ok(ymm[i as usize]),
        VecSrc::Mem(opnd) => host.read_mem(&opnd, n, ins_len),
    }
}

fn write_dest(ymm: &mut [Ymm; 16], dst: u8, val: Ymm, width: AvxWidth) {
    let d = &mut ymm[dst as usize];
    match width {
        AvxWidth::Xmm => {
            d.bytes[..16].copy_from_slice(&val.bytes[..16]);
            d.taint[..16].copy_from_slice(&val.taint[..16]);
            for i in 16..32 {
                d.bytes[i] = 0;
                d.taint[i] = 0;
            }
        }
        AvxWidth::Ymm => *d = val,
    }
}

fn fp32(kind: FpKind, a: f32, b: f32) -> f32 {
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

fn fp64(kind: FpKind, a: f64, b: f64) -> f64 {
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

fn packed_int(kind: IntKind, a: &Ymm, b: &Ymm, n: usize) -> Ymm {
    let mut d = Ymm::default();
    match kind {
        IntKind::And | IntKind::Or | IntKind::Xor | IntKind::Andn => {
            for i in 0..n {
                d.bytes[i] = match kind {
                    IntKind::And => a.bytes[i] & b.bytes[i],
                    IntKind::Or => a.bytes[i] | b.bytes[i],
                    IntKind::Xor => a.bytes[i] ^ b.bytes[i],
                    IntKind::Andn => (!a.bytes[i]) & b.bytes[i],
                    _ => 0,
                };
                d.taint[i] = a.taint[i] | b.taint[i];
            }
        }
        IntKind::Addb | IntKind::Subb | IntKind::Cmpeqb | IntKind::Cmpgtb => {
            for i in 0..n {
                let x = a.bytes[i];
                let y = b.bytes[i];
                d.bytes[i] = match kind {
                    IntKind::Addb => x.wrapping_add(y),
                    IntKind::Subb => x.wrapping_sub(y),
                    IntKind::Cmpeqb => {
                        if x == y {
                            0xff
                        } else {
                            0
                        }
                    }
                    IntKind::Cmpgtb => {
                        if (x as i8) > (y as i8) {
                            0xff
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                d.taint[i] = a.taint[i] | b.taint[i];
            }
        }
        IntKind::Addw | IntKind::Subw | IntKind::Cmpeqw | IntKind::Cmpgtw => {
            for i in 0..(n / 2) {
                let off = i * 2;
                let x = a.u16_at(off);
                let y = b.u16_at(off);
                let r = match kind {
                    IntKind::Addw => x.wrapping_add(y),
                    IntKind::Subw => x.wrapping_sub(y),
                    IntKind::Cmpeqw => {
                        if x == y {
                            0xffff
                        } else {
                            0
                        }
                    }
                    IntKind::Cmpgtw => {
                        if (x as i16) > (y as i16) {
                            0xffff
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                d.set_u16_at(off, r);
                d.taint[off] = a.taint[off] | b.taint[off];
                d.taint[off + 1] = a.taint[off + 1] | b.taint[off + 1];
            }
        }
        IntKind::Addd | IntKind::Subd | IntKind::Cmpeqd | IntKind::Cmpgtd => {
            for i in 0..(n / 4) {
                let off = i * 4;
                let x = a.u32_at(off);
                let y = b.u32_at(off);
                let r = match kind {
                    IntKind::Addd => x.wrapping_add(y),
                    IntKind::Subd => x.wrapping_sub(y),
                    IntKind::Cmpeqd => {
                        if x == y {
                            0xffff_ffff
                        } else {
                            0
                        }
                    }
                    IntKind::Cmpgtd => {
                        if (x as i32) > (y as i32) {
                            0xffff_ffff
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                d.set_u32_at(off, r);
                for j in 0..4 {
                    d.taint[off + j] = a.taint[off + j] | b.taint[off + j];
                }
            }
        }
        IntKind::Addq | IntKind::Subq | IntKind::Cmpeqq | IntKind::Cmpgtq => {
            for i in 0..(n / 8) {
                let off = i * 8;
                let x = a.u64_at(off);
                let y = b.u64_at(off);
                let r = match kind {
                    IntKind::Addq => x.wrapping_add(y),
                    IntKind::Subq => x.wrapping_sub(y),
                    IntKind::Cmpeqq => {
                        if x == y {
                            u64::MAX
                        } else {
                            0
                        }
                    }
                    IntKind::Cmpgtq => {
                        if (x as i64) > (y as i64) {
                            u64::MAX
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                d.set_u64_at(off, r);
                for j in 0..8 {
                    d.taint[off + j] = a.taint[off + j] | b.taint[off + j];
                }
            }
        }
        IntKind::Haddw
        | IntKind::Haddd
        | IntKind::Haddsw
        | IntKind::Hsubw
        | IntKind::Hsubd => return horiz_int(kind, a, b, n),
    }
    d
}

/// Pairwise horizontal add/sub inside each 128-bit lane: dest low half
/// from `a`, dest high half from `b`.
fn horiz_int(kind: IntKind, a: &Ymm, b: &Ymm, n: usize) -> Ymm {
    let dword = matches!(kind, IntKind::Haddd | IntKind::Hsubd);
    let elem = if dword { 4usize } else { 2usize };
    let sub = matches!(kind, IntKind::Hsubw | IntKind::Hsubd);
    let sat = matches!(kind, IntKind::Haddsw);
    let mut d = Ymm::default();
    let pairs = 8 / elem;
    for lane in 0..(n / 16) {
        let base = lane * 16;
        for (src, half) in [(a, 0usize), (b, 8usize)] {
            for i in 0..pairs {
                let left = base + i * elem * 2;
                let right = left + elem;
                let out = base + half + i * elem;
                if dword {
                    let x = src.u32_at(left);
                    let y = src.u32_at(right);
                    let r = if sub {
                        x.wrapping_sub(y)
                    } else {
                        x.wrapping_add(y)
                    };
                    d.set_u32_at(out, r);
                } else {
                    let x = src.u16_at(left);
                    let y = src.u16_at(right);
                    let r = if sat {
                        (x as i16).saturating_add(y as i16) as u16
                    } else if sub {
                        x.wrapping_sub(y)
                    } else {
                        x.wrapping_add(y)
                    };
                    d.set_u16_at(out, r);
                }
                let mut t = 0u64;
                for j in 0..elem {
                    t |= src.taint[left + j] | src.taint[right + j];
                }
                d.set_taint_span(out, elem, t);
            }
        }
    }
    d
}

enum Count {
    Imm(u8),
    Splat(u64),
}

fn apply_shift(src: &Ymm, kind: ShiftKind, n: usize, count: Count, var: Option<&Ymm>) -> Ymm {
    let mut d = Ymm::default();
    match kind {
        ShiftKind::Dq { left } => {
            let amt = match count {
                Count::Imm(i) => i as usize,
                Count::Splat(c) => c as usize,
            };
            for lane in 0..(n / 16) {
                let base = lane * 16;
                if amt >= 16 {
                    continue;
                }
                if left {
                    d.bytes[base + amt..base + 16]
                        .copy_from_slice(&src.bytes[base..base + 16 - amt]);
                    d.taint[base + amt..base + 16]
                        .copy_from_slice(&src.taint[base..base + 16 - amt]);
                } else {
                    d.bytes[base..base + 16 - amt]
                        .copy_from_slice(&src.bytes[base + amt..base + 16]);
                    d.taint[base..base + 16 - amt]
                        .copy_from_slice(&src.taint[base + amt..base + 16]);
                }
            }
        }
        ShiftKind::Elem {
            dir,
            lane,
            per_lane,
        } => {
            let lane = lane as usize;
            let bits = (lane * 8) as u32;
            for i in 0..(n / lane) {
                let off = i * lane;
                let c = if per_lane {
                    if let Some(v) = var {
                        match lane {
                            4 => v.u32_at(off) as u64,
                            _ => v.u64_at(off),
                        }
                    } else {
                        0
                    }
                } else {
                    match count {
                        Count::Imm(i) => i as u64,
                        Count::Splat(c) => c,
                    }
                };
                match lane {
                    2 => {
                        let x = src.u16_at(off);
                        d.set_u16_at(off, shift_u16(x, dir, c, bits));
                    }
                    4 => {
                        let x = src.u32_at(off);
                        d.set_u32_at(off, shift_u32(x, dir, c, bits));
                    }
                    _ => {
                        let x = src.u64_at(off);
                        d.set_u64_at(off, shift_u64(x, dir, c, bits));
                    }
                }
                for j in 0..lane {
                    d.taint[off + j] = src.taint[off + j];
                    if let Some(v) = var {
                        d.taint[off + j] |= v.taint[off + j];
                    }
                }
            }
        }
    }
    d
}

fn shift_u16(x: u16, dir: ShiftDir, c: u64, bits: u32) -> u16 {
    if c >= bits as u64 {
        return match dir {
            ShiftDir::Arith => ((x as i16) >> 15) as u16,
            _ => 0,
        };
    }
    let c = c as u32;
    match dir {
        ShiftDir::Left => x << c,
        ShiftDir::Right => x >> c,
        ShiftDir::Arith => ((x as i16) >> c) as u16,
    }
}

fn shift_u32(x: u32, dir: ShiftDir, c: u64, bits: u32) -> u32 {
    if c >= bits as u64 {
        return match dir {
            ShiftDir::Arith => ((x as i32) >> 31) as u32,
            _ => 0,
        };
    }
    let c = c as u32;
    match dir {
        ShiftDir::Left => x << c,
        ShiftDir::Right => x >> c,
        ShiftDir::Arith => ((x as i32) >> c) as u32,
    }
}

fn shift_u64(x: u64, dir: ShiftDir, c: u64, bits: u32) -> u64 {
    if c >= bits as u64 {
        return match dir {
            ShiftDir::Arith => ((x as i64) >> 63) as u64,
            _ => 0,
        };
    }
    let c = c as u32;
    match dir {
        ShiftDir::Left => x << c,
        ShiftDir::Right => x >> c,
        ShiftDir::Arith => ((x as i64) >> c) as u64,
    }
}

fn select_i128<'a>(a: &'a Ymm, b: &'a Ymm, sel: u8) -> ([u8; 16], [u64; 16]) {
    if sel & 0x08 != 0 {
        return ([0; 16], [0; 16]);
    }
    let (src, half) = match sel & 3 {
        0 => (a, 0),
        1 => (a, 16),
        2 => (b, 0),
        _ => (b, 16),
    };
    let mut bytes = [0u8; 16];
    let mut taint = [0u64; 16];
    bytes.copy_from_slice(&src.bytes[half..half + 16]);
    taint.copy_from_slice(&src.taint[half..half + 16]);
    (bytes, taint)
}

fn copy_lane128(d: &mut Ymm, lane: usize, data: ([u8; 16], [u64; 16])) {
    let off = lane * 16;
    d.bytes[off..off + 16].copy_from_slice(&data.0);
    d.taint[off..off + 16].copy_from_slice(&data.1);
}

fn pmov_exec<H: AvxHost>(
    ymm: &[Ymm; 16],
    host: &mut H,
    src: VecSrc,
    src_elem: u8,
    dst_elem: u8,
    width: AvxWidth,
    signed: bool,
    ins_len: usize,
) -> Result<Ymm, AvxStop> {
    let dst_n = width.bytes();
    let n_lanes = dst_n / dst_elem as usize;
    let src_n = n_lanes * src_elem as usize;
    let s = read_src(ymm, host, src, src_n, ins_len)?;
    let mut d = Ymm::default();
    for i in 0..n_lanes {
        let so = i * src_elem as usize;
        let mut raw = 0u64;
        for k in 0..src_elem as usize {
            raw |= (s.bytes[so + k] as u64) << (8 * k);
        }
        let ext = if signed {
            let shift = 64 - 8 * src_elem as u32;
            ((raw << shift) as i64 >> shift) as u64
        } else {
            raw
        };
        let mask = if dst_elem == 8 {
            u64::MAX
        } else {
            (1u64 << (8 * dst_elem)) - 1
        };
        let val = ext & mask;
        let doff = i * dst_elem as usize;
        for k in 0..dst_elem as usize {
            d.bytes[doff + k] = (val >> (8 * k)) as u8;
            d.taint[doff + k] = s.taint_union(src_n);
        }
    }
    Ok(d)
}

fn punpck_exec(a: &Ymm, b: &Ymm, elem: usize, high: bool, n: usize) -> Ymm {
    let mut d = Ymm::default();
    for lane in 0..(n / 16) {
        let base = lane * 16;
        let start = if high { 8 } else { 0 };
        let mut out = 0usize;
        let pairs = 8 / elem;
        for i in 0..pairs {
            let ao = base + start + i * elem;
            let bo = base + start + i * elem;
            d.bytes[base + out..base + out + elem]
                .copy_from_slice(&a.bytes[ao..ao + elem]);
            d.taint[base + out..base + out + elem]
                .copy_from_slice(&a.taint[ao..ao + elem]);
            out += elem;
            d.bytes[base + out..base + out + elem]
                .copy_from_slice(&b.bytes[bo..bo + elem]);
            d.taint[base + out..base + out + elem]
                .copy_from_slice(&b.taint[bo..bo + elem]);
            out += elem;
        }
    }
    d
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    struct NullHost;

    impl AvxHost for NullHost {
        fn read_mem(
            &mut self,
            _opnd: &Operand,
            _n: usize,
            _ins_len: usize,
        ) -> Result<Ymm, AvxStop> {
            Err(AvxStop::Unsupported {
                why: "test host has no memory".into(),
            })
        }
        fn write_mem(
            &mut self,
            _opnd: &Operand,
            _data: &[u8],
            _taint: u64,
            _ins_len: usize,
        ) -> Result<(), AvxStop> {
            Err(AvxStop::Unsupported {
                why: "test host has no memory".into(),
            })
        }
        fn read_gp(
            &mut self,
            _opnd: &Operand,
            _bytes: u8,
            _ins_len: usize,
        ) -> Result<(u64, u64), AvxStop> {
            Err(AvxStop::Unsupported {
                why: "test host has no gp".into(),
            })
        }
        fn write_gp(
            &mut self,
            _opnd: &Operand,
            _bytes: u8,
            _bits: u64,
            _taint: u64,
            _ins_len: usize,
        ) -> Result<(), AvxStop> {
            Err(AvxStop::Unsupported {
                why: "test host has no gp".into(),
            })
        }
        fn set_compare_flags(&mut self, _zf: bool, _pf: bool, _cf: bool, _taint: u64) {}
    }

    /// A host with a real GP register file so the convert family's GP<->vector
    /// traffic runs end to end. Register reads and writes mask to the operand
    /// width exactly as the machine's op_read/op_write do.
    struct GpHost {
        gp: [u64; 16],
    }

    impl GpHost {
        fn new() -> Self {
            Self { gp: [0; 16] }
        }
    }

    impl AvxHost for GpHost {
        fn read_mem(
            &mut self,
            _opnd: &Operand,
            _n: usize,
            _ins_len: usize,
        ) -> Result<Ymm, AvxStop> {
            Err(AvxStop::Unsupported {
                why: "test host has no memory".into(),
            })
        }
        fn write_mem(
            &mut self,
            _opnd: &Operand,
            _data: &[u8],
            _taint: u64,
            _ins_len: usize,
        ) -> Result<(), AvxStop> {
            Err(AvxStop::Unsupported {
                why: "test host has no memory".into(),
            })
        }
        fn read_gp(
            &mut self,
            opnd: &Operand,
            bytes: u8,
            _ins_len: usize,
        ) -> Result<(u64, u64), AvxStop> {
            match opnd {
                Operand::Reg { index, .. } => {
                    let v = self.gp[*index as usize & 15];
                    let mask = if bytes == 8 { u64::MAX } else { u32::MAX as u64 };
                    Ok((v & mask, 0))
                }
                other => Err(AvxStop::Unsupported {
                    why: format!("test host has no memory for {other:?}"),
                }),
            }
        }
        fn write_gp(
            &mut self,
            opnd: &Operand,
            bytes: u8,
            bits: u64,
            _taint: u64,
            _ins_len: usize,
        ) -> Result<(), AvxStop> {
            match opnd {
                Operand::Reg { index, .. } => {
                    let mask = if bytes == 8 { u64::MAX } else { u32::MAX as u64 };
                    self.gp[*index as usize & 15] = bits & mask;
                    Ok(())
                }
                other => Err(AvxStop::Unsupported {
                    why: format!("test host has no memory for {other:?}"),
                }),
            }
        }
        fn set_compare_flags(&mut self, _zf: bool, _pf: bool, _cf: bool, _taint: u64) {}
    }

    fn decode(bytes: &[u8]) -> (usize, AvxOp) {
        try_decode_vex(bytes, false)
            .expect("decode")
            .expect("vex")
    }

    #[test]
    fn decode_vxorps_xmm0() {
        // vxorps xmm0, xmm0, xmm0
        let (len, op) = decode(&[0xc5, 0xf8, 0x57, 0xc0]);
        assert_eq!(len, 4);
        match op {
            AvxOp::Bitwise {
                kind: BitKind::Xor,
                dst: 0,
                src1: 0,
                src2: VecSrc::Ymm(0),
                width: AvxWidth::Xmm,
            } => {}
            _ => panic!("not vxorps xmm0"),
        }
    }

    #[test]
    fn decode_vzeroupper() {
        let (len, op) = decode(&[0xc5, 0xf8, 0x77]);
        assert_eq!(len, 3);
        assert!(matches!(op, AvxOp::ZeroUpper));
    }

    #[test]
    fn decode_vzeroall() {
        let (len, op) = decode(&[0xc5, 0xfc, 0x77]);
        assert_eq!(len, 3);
        assert!(matches!(op, AvxOp::ZeroAll));
    }

    #[test]
    fn decode_vpaddd_ymm() {
        // vpaddd ymm1, ymm2, ymm3 = c5 ed fe cb
        let (len, op) = decode(&[0xc5, 0xed, 0xfe, 0xcb]);
        assert_eq!(len, 4);
        match op {
            AvxOp::PackedInt {
                kind: IntKind::Addd,
                dst: 1,
                src1: 2,
                src2: VecSrc::Ymm(3),
                width: AvxWidth::Ymm,
            } => {}
            _ => panic!("not vpaddd ymm1, ymm2, ymm3"),
        }
    }

    #[test]
    fn execute_vxorps_zeroes() {
        let mut ymm = [Ymm::default(); 16];
        ymm[0].bytes[0] = 0xaa;
        ymm[0].bytes[16] = 0xbb;
        let (_, op) = decode(&[0xc5, 0xf8, 0x57, 0xc0]);
        execute(&mut ymm, &mut NullHost, op, 4).expect("exec");
        assert!(ymm[0].bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn execute_vzeroupper_clears_high() {
        let mut ymm = [Ymm::default(); 16];
        ymm[3].bytes[0] = 1;
        ymm[3].bytes[16] = 2;
        ymm[3].bytes[31] = 3;
        let (_, op) = decode(&[0xc5, 0xf8, 0x77]);
        execute(&mut ymm, &mut NullHost, op, 3).expect("exec");
        assert_eq!(ymm[3].bytes[0], 1);
        assert_eq!(ymm[3].bytes[16], 0);
        assert_eq!(ymm[3].bytes[31], 0);
    }

    // ---- GAP-7.5 residue item 1: the VEX FP<->int convert family. Every
    // instruction word below is ground truth from x86_64 GNU as. On the base
    // commit each of these VEX opcodes stops the x86 engine with the named
    // "opcode outside the modelled set" limit, so fp_sum3 falls back to the IR
    // interpreter; these tests fail on base exactly at the decode gap.

    #[test]
    fn decode_vcvtsi2sd_matches_fp_sum3_bytes() {
        // c5 fb 2a c7 = vcvtsi2sd %edi,%xmm0,%xmm0 (the fp_sum3 instruction).
        let (len, op) = decode(&[0xc5, 0xfb, 0x2a, 0xc7]);
        assert_eq!(len, 4);
        match op {
            AvxOp::Si2Fp {
                dst: 0,
                src1: 0,
                gp,
                src_bytes: 4,
                f64: true,
            } => match gp {
                Operand::Reg { index: 7, .. } => {}
                other => panic!("source is not edi: {other:?}"),
            },
            _ => panic!("not vcvtsi2sd xmm0, xmm0, edi"),
        }
    }

    #[test]
    fn decode_vcvtsi2ss_uses_a_32_bit_source() {
        // c5 fa 2a c7 = vcvtsi2ss %edi,%xmm0,%xmm0 (F3 0F 2A, source r/m32).
        let (len, op) = decode(&[0xc5, 0xfa, 0x2a, 0xc7]);
        assert_eq!(len, 4);
        match op {
            AvxOp::Si2Fp {
                dst: 0,
                src1: 0,
                src_bytes: 4,
                f64: false,
                ..
            } => {}
            _ => panic!("not vcvtsi2ss xmm0, xmm0, edi"),
        }
    }

    #[test]
    fn decode_vcvtsi2sd_w1_reads_a_64_bit_source() {
        // c4 e1 f3 2a c0 = vcvtsi2sd %rax,%xmm1,%xmm0 (W=1 forces C4, r/m64).
        let (len, op) = decode(&[0xc4, 0xe1, 0xf3, 0x2a, 0xc0]);
        assert_eq!(len, 5);
        match op {
            AvxOp::Si2Fp {
                dst: 0,
                src1: 1,
                src_bytes: 8,
                f64: true,
                ..
            } => {}
            _ => panic!("not vcvtsi2sd with a 64-bit source"),
        }
    }

    #[test]
    fn decode_vcvttsd2si_is_truncating() {
        // c5 fb 2c c0 = vcvttsd2si %xmm0,%eax (F2 0F 2C, truncate f64 -> i32).
        let (len, op) = decode(&[0xc5, 0xfb, 0x2c, 0xc0]);
        assert_eq!(len, 4);
        match op {
            AvxOp::Fp2Si {
                dst_gp,
                src: VecSrc::Ymm(0),
                src_f64: true,
                dst_bytes: 4,
            } => match dst_gp {
                Operand::Reg { index: 0, .. } => {}
                other => panic!("destination is not eax: {other:?}"),
            },
            _ => panic!("not vcvttsd2si eax, xmm0"),
        }
    }

    #[test]
    fn execute_vcvtsi2sd_converts_and_merges_upper() {
        // vcvtsi2sd %edi,%xmm0,%xmm0 with edi=7: xmm0 lane0 becomes 7.0 and the
        // untouched upper 64 bits merge from vvvv (vvvv=0, the dest itself).
        let mut host = GpHost::new();
        host.gp[7] = 7;
        let mut ymm = [Ymm::default(); 16];
        ymm[0].bytes[8..16].copy_from_slice(&0x0011_2233_4455_6677u64.to_le_bytes());
        let (_, op) = decode(&[0xc5, 0xfb, 0x2a, 0xc7]);
        execute(&mut ymm, &mut host, op, 4).expect("exec");
        let got = f64::from_bits(u64::from_le_bytes(ymm[0].bytes[0..8].try_into().unwrap()));
        assert_eq!(got, 7.0, "vcvtsi2sd must convert the integer to 7.0");
        let upper = u64::from_le_bytes(ymm[0].bytes[8..16].try_into().unwrap());
        assert_eq!(
            upper, 0x0011_2233_4455_6677,
            "the untouched upper bits must merge from vvvv"
        );
    }

    #[test]
    fn execute_vcvttsd2si_truncates_toward_zero() {
        // vcvttsd2si %xmm0,%eax with xmm0 = 3.9: truncates to 3, not rounds.
        let mut host = GpHost::new();
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_f64_lane(0, 3.9);
        let (_, op) = decode(&[0xc5, 0xfb, 0x2c, 0xc0]);
        execute(&mut ymm, &mut host, op, 4).expect("exec");
        assert_eq!(host.gp[0], 3, "vcvttsd2si must truncate 3.9 toward zero");
    }

    #[test]
    fn execute_vcvttsd2si_out_of_range_is_indefinite() {
        // vcvttsd2si %xmm0,%eax with xmm0 = 1e30: out of the signed 32-bit
        // range, so the result is the indefinite integer 0x80000000.
        let mut host = GpHost::new();
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_f64_lane(0, 1e30);
        let (_, op) = decode(&[0xc5, 0xfb, 0x2c, 0xc0]);
        execute(&mut ymm, &mut host, op, 4).expect("exec");
        assert_eq!(
            host.gp[0] as u32, 0x8000_0000,
            "an out-of-range convert must give the indefinite 0x80000000"
        );
    }

    #[test]
    fn execute_vcvttsd2si_w1_sign_extends_to_64_bits() {
        // vcvttsd2si %xmm0,%rax (c4 e1 fb 2c c0, W=1) with xmm0 = -3.0: -3.0
        // is inside the signed 64-bit range, so the 64-bit conversion gives
        // 0xFFFF_FFFF_FFFF_FFFD (hardware ground truth, gap75r2-w1-probe).
        let mut host = GpHost::new();
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_f64_lane(0, -3.0);
        let (_, op) = decode(&[0xc4, 0xe1, 0xfb, 0x2c, 0xc0]);
        execute(&mut ymm, &mut host, op, 5).expect("exec");
        assert_eq!(
            host.gp[0], 0xFFFF_FFFF_FFFF_FFFD,
            "a W=1 in-range convert gives the 64-bit result"
        );
    }

    #[test]
    fn execute_vcvttsd2si_w1_in_range_converts_at_64_bit() {
        // vcvttsd2si %xmm0,%rax (c4 e1 fb 2c c0, W=1) with xmm0 = 3e9: 3e9 is
        // outside the signed 32-bit range but inside the signed 64-bit range,
        // so a 64-bit destination converts it to 3000000000 rather than
        // clamping to the 32-bit indefinite. Hardware ground truth measured on
        // this machine (gcc -O0, bloat/scratch/gap75r2-w1-probe.c):
        // 3e9 -> 3000000000 (0x00000000b2d05e00).
        let mut host = GpHost::new();
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_f64_lane(0, 3e9);
        let (_, op) = decode(&[0xc4, 0xe1, 0xfb, 0x2c, 0xc0]);
        execute(&mut ymm, &mut host, op, 5).expect("exec");
        assert_eq!(
            host.gp[0], 3000000000,
            "W=1 must convert 3e9 at the 64-bit range, not the 32-bit one"
        );
    }

    #[test]
    fn execute_vcvttsd2si_w1_out_of_range_is_64_bit_indefinite() {
        // vcvttsd2si %xmm0,%rax (W=1) with xmm0 = 1e30: outside the signed
        // 64-bit range, so the result is the 64-bit indefinite
        // 0x8000_0000_0000_0000, not the 32-bit 0x80000000 sign-extended.
        // Hardware ground truth (gap75r2-w1-probe.c): 1e30 ->
        // 0x8000000000000000.
        let mut host = GpHost::new();
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_f64_lane(0, 1e30);
        let (_, op) = decode(&[0xc4, 0xe1, 0xfb, 0x2c, 0xc0]);
        execute(&mut ymm, &mut host, op, 5).expect("exec");
        assert_eq!(
            host.gp[0], 0x8000_0000_0000_0000,
            "a W=1 out-of-range convert must give the 64-bit indefinite"
        );
    }

    #[test]
    fn execute_vpaddd_ymm() {
        let mut ymm = [Ymm::default(); 16];
        for i in 0..8 {
            ymm[2].set_u32_at(i * 4, 1);
            ymm[3].set_u32_at(i * 4, 2);
        }
        let (_, op) = decode(&[0xc5, 0xed, 0xfe, 0xcb]);
        execute(&mut ymm, &mut NullHost, op, 4).expect("exec");
        for i in 0..8 {
            assert_eq!(ymm[1].u32_at(i * 4), 3);
        }
    }

    #[test]
    fn evex_is_outside() {
        let err = try_decode_vex(&[0x62, 0xf1, 0x7c, 0x48, 0x57, 0xc0], false).unwrap_err();
        assert_eq!(err, LIM_EVEX);
    }

    #[test]
    fn unmapped_opcode_names_the_byte() {
        // vmovmskps xmm, xmm — VEX.128.0F.WIG 50 /r, not modelled
        let err = try_decode_vex(&[0xc5, 0xf8, 0x50, 0xc0], false).unwrap_err();
        assert!(err.contains("0x50"), "{err}");
        assert!(err.contains("outside the modelled AVX2 set"), "{err}");
    }

    #[test]
    fn not_vex_is_none() {
        assert!(try_decode_vex(&[0x0f, 0x57, 0xc0], false)
            .unwrap()
            .is_none());
    }

    #[test]
    fn avx_stop_why_reads_both_arms() {
        let f = AvxStop::Fault {
            address: 0x40,
            why: "unmapped".into(),
        };
        assert!(f.why().contains("0x40"));
        let u = AvxStop::Unsupported {
            why: "AVX opcode 0x50 is outside the modelled AVX2 set".into(),
        };
        assert!(u.why().contains("0x50"));
    }

    #[test]
    fn packed_fp_addps_xmm() {
        // vaddps xmm0, xmm1, xmm2 = c5 f0 58 c2
        let (len, op) = decode(&[0xc5, 0xf0, 0x58, 0xc2]);
        assert_eq!(len, 4);
        let mut ymm = [Ymm::default(); 16];
        ymm[1].set_f32_lane(0, 1.0);
        ymm[1].set_f32_lane(1, 2.0);
        ymm[2].set_f32_lane(0, 3.0);
        ymm[2].set_f32_lane(1, 4.0);
        execute(&mut ymm, &mut NullHost, op, 4).expect("exec");
        assert!((ymm[0].f32_lane(0) - 4.0).abs() < 1e-6);
        assert!((ymm[0].f32_lane(1) - 6.0).abs() < 1e-6);
        assert_eq!(ymm[0].bytes[16], 0);
    }

    #[test]
    fn vpshufd_xmm() {
        // vpshufd xmm0, xmm1, 0x1b = c5 f9 70 c1 1b
        let (len, op) = decode(&[0xc5, 0xf9, 0x70, 0xc1, 0x1b]);
        assert_eq!(len, 5);
        let mut ymm = [Ymm::default(); 16];
        ymm[1].set_u32_at(0, 0x10);
        ymm[1].set_u32_at(4, 0x20);
        ymm[1].set_u32_at(8, 0x30);
        ymm[1].set_u32_at(12, 0x40);
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        assert_eq!(ymm[0].u32_at(0), 0x40);
        assert_eq!(ymm[0].u32_at(4), 0x30);
        assert_eq!(ymm[0].u32_at(8), 0x20);
        assert_eq!(ymm[0].u32_at(12), 0x10);
    }

    #[test]
    fn decode_vphaddd_xmm0() {
        // vphaddd xmm0, xmm0, xmm0 = c4 e2 79 02 c0
        let (len, op) = decode(&[0xc4, 0xe2, 0x79, 0x02, 0xc0]);
        assert_eq!(len, 5);
        match op {
            AvxOp::PackedInt {
                kind: IntKind::Haddd,
                dst: 0,
                src1: 0,
                src2: VecSrc::Ymm(0),
                width: AvxWidth::Xmm,
            } => {}
            _ => panic!("not vphaddd xmm0, xmm0, xmm0"),
        }
    }

    #[test]
    fn execute_vphaddd_xmm0_self() {
        // vphaddd xmm0, xmm0, xmm0 = c4 e2 79 02 c0
        let (_, op) = decode(&[0xc4, 0xe2, 0x79, 0x02, 0xc0]);
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_u32_at(0, 1);
        ymm[0].set_u32_at(4, 2);
        ymm[0].set_u32_at(8, 3);
        ymm[0].set_u32_at(12, 4);
        ymm[0].bytes[16] = 0xaa;
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        assert_eq!(ymm[0].u32_at(0), 3);
        assert_eq!(ymm[0].u32_at(4), 7);
        assert_eq!(ymm[0].u32_at(8), 3);
        assert_eq!(ymm[0].u32_at(12), 7);
        assert_eq!(ymm[0].bytes[16], 0);
    }

    #[test]
    fn execute_vphaddd_xmm_nds() {
        // vphaddd xmm1, xmm2, xmm3 = c4 e2 69 02 cb
        let (len, op) = decode(&[0xc4, 0xe2, 0x69, 0x02, 0xcb]);
        assert_eq!(len, 5);
        let mut ymm = [Ymm::default(); 16];
        ymm[2].set_u32_at(0, 1);
        ymm[2].set_u32_at(4, 2);
        ymm[2].set_u32_at(8, 3);
        ymm[2].set_u32_at(12, 4);
        ymm[3].set_u32_at(0, 10);
        ymm[3].set_u32_at(4, 20);
        ymm[3].set_u32_at(8, 30);
        ymm[3].set_u32_at(12, 40);
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        assert_eq!(ymm[1].u32_at(0), 3);
        assert_eq!(ymm[1].u32_at(4), 7);
        assert_eq!(ymm[1].u32_at(8), 30);
        assert_eq!(ymm[1].u32_at(12), 70);
        assert_eq!(ymm[1].bytes[16], 0);
    }

    #[test]
    fn execute_vphaddd_ymm() {
        // vphaddd ymm1, ymm2, ymm3 = c4 e2 6d 02 cb
        let (len, op) = decode(&[0xc4, 0xe2, 0x6d, 0x02, 0xcb]);
        assert_eq!(len, 5);
        let mut ymm = [Ymm::default(); 16];
        for i in 0..8 {
            ymm[2].set_u32_at(i * 4, (i as u32) + 1);
            ymm[3].set_u32_at(i * 4, ((i as u32) + 1) * 10);
        }
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        // Low 128: src1 [1,2,3,4] + src2 [10,20,30,40]
        assert_eq!(ymm[1].u32_at(0), 3);
        assert_eq!(ymm[1].u32_at(4), 7);
        assert_eq!(ymm[1].u32_at(8), 30);
        assert_eq!(ymm[1].u32_at(12), 70);
        // High 128: src1 [5,6,7,8] + src2 [50,60,70,80]
        assert_eq!(ymm[1].u32_at(16), 11);
        assert_eq!(ymm[1].u32_at(20), 15);
        assert_eq!(ymm[1].u32_at(24), 110);
        assert_eq!(ymm[1].u32_at(28), 150);
    }

    #[test]
    fn execute_vphaddd_hadd_reduction() {
        // Two vphaddd xmm0, xmm0, xmm0 steps fold four dwords, as in
        // compiler hadd reduction of an 8-wide i32 sum after lo+hi add.
        let (_, op) = decode(&[0xc4, 0xe2, 0x79, 0x02, 0xc0]);
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_u32_at(0, 6);
        ymm[0].set_u32_at(4, 8);
        ymm[0].set_u32_at(8, 10);
        ymm[0].set_u32_at(12, 12);
        execute(&mut ymm, &mut NullHost, op, 5).expect("first");
        execute(&mut ymm, &mut NullHost, op, 5).expect("second");
        assert_eq!(ymm[0].u32_at(0), 36);
        assert_eq!(ymm[0].u32_at(4), 36);
        assert_eq!(ymm[0].u32_at(8), 36);
        assert_eq!(ymm[0].u32_at(12), 36);
    }

    #[test]
    fn execute_vphaddw_xmm() {
        // vphaddw xmm1, xmm2, xmm3 = c4 e2 69 01 cb
        let (len, op) = decode(&[0xc4, 0xe2, 0x69, 0x01, 0xcb]);
        assert_eq!(len, 5);
        let mut ymm = [Ymm::default(); 16];
        for i in 0..8 {
            ymm[2].set_u16_at(i * 2, (i as u16) + 1);
            ymm[3].set_u16_at(i * 2, ((i as u16) + 1) * 10);
        }
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        assert_eq!(ymm[1].u16_at(0), 3);
        assert_eq!(ymm[1].u16_at(2), 7);
        assert_eq!(ymm[1].u16_at(4), 11);
        assert_eq!(ymm[1].u16_at(6), 15);
        assert_eq!(ymm[1].u16_at(8), 30);
        assert_eq!(ymm[1].u16_at(10), 70);
        assert_eq!(ymm[1].u16_at(12), 110);
        assert_eq!(ymm[1].u16_at(14), 150);
    }

    #[test]
    fn execute_vphsubd_xmm() {
        // vphsubd xmm1, xmm2, xmm3 = c4 e2 69 06 cb
        let (len, op) = decode(&[0xc4, 0xe2, 0x69, 0x06, 0xcb]);
        assert_eq!(len, 5);
        let mut ymm = [Ymm::default(); 16];
        ymm[2].set_u32_at(0, 10);
        ymm[2].set_u32_at(4, 3);
        ymm[2].set_u32_at(8, 20);
        ymm[2].set_u32_at(12, 5);
        ymm[3].set_u32_at(0, 8);
        ymm[3].set_u32_at(4, 2);
        ymm[3].set_u32_at(8, 9);
        ymm[3].set_u32_at(12, 1);
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        assert_eq!(ymm[1].u32_at(0), 7);
        assert_eq!(ymm[1].u32_at(4), 15);
        assert_eq!(ymm[1].u32_at(8), 6);
        assert_eq!(ymm[1].u32_at(12), 8);
    }

    #[test]
    fn execute_vphaddsw_saturates() {
        // vphaddsw xmm0, xmm0, xmm0 = c4 e2 79 03 c0
        let (len, op) = decode(&[0xc4, 0xe2, 0x79, 0x03, 0xc0]);
        assert_eq!(len, 5);
        let mut ymm = [Ymm::default(); 16];
        ymm[0].set_u16_at(0, 0x7fff);
        ymm[0].set_u16_at(2, 1);
        ymm[0].set_u16_at(4, 0x8000);
        ymm[0].set_u16_at(6, 0xffff);
        execute(&mut ymm, &mut NullHost, op, 5).expect("exec");
        assert_eq!(ymm[0].u16_at(0), 0x7fff);
        assert_eq!(ymm[0].u16_at(2), 0x8000);
        assert_eq!(ymm[0].u16_at(8), 0x7fff);
        assert_eq!(ymm[0].u16_at(10), 0x8000);
    }
}
