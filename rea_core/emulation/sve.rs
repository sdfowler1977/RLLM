//! AArch64 SVE concrete state, decode, and execute for compiler-emitted
//! simple loops at `-march=armv8-a+sve`.
//!
//! Vector length is configurable (multiple of 16 bytes, 16..=256). The
//! default is 128 bits (16 bytes), so an AArch64 `Machine` can hold an
//! always-present `SveState` that overlaps the low 128 bits of each `Zn`
//! with `Vn`, or an `Option<SveState>` filled when SVE is in use.
//!
//! Unmodelled SVE encodings return a named limit: the ARM mnemonic.

use std::fmt;

/// Default VL in bytes (128-bit vectors).
pub const DEFAULT_VL_BYTES: usize = 16;
/// Architectural minimum VL in bytes.
pub const MIN_VL_BYTES: usize = 16;
/// Architectural maximum VL in bytes (2048-bit vectors).
pub const MAX_VL_BYTES: usize = 256;

/// Element size of an SVE operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElemSize {
    B,
    H,
    S,
    D,
}

impl ElemSize {
    /// Width in bytes.
    pub fn bytes(self) -> usize {
        match self {
            ElemSize::B => 1,
            ElemSize::H => 2,
            ElemSize::S => 4,
            ElemSize::D => 8,
        }
    }

    /// Width in bits.
    pub fn bits(self) -> u32 {
        (self.bytes() as u32) * 8
    }

    /// `log2` of the width in bytes: the contiguous scalar shift.
    pub fn shift(self) -> u32 {
        match self {
            ElemSize::B => 0,
            ElemSize::H => 1,
            ElemSize::S => 2,
            ElemSize::D => 3,
        }
    }

    fn from_size(size: u32) -> Option<ElemSize> {
        match size {
            0 => Some(ElemSize::B),
            1 => Some(ElemSize::H),
            2 => Some(ElemSize::S),
            3 => Some(ElemSize::D),
            _ => None,
        }
    }
}

/// Why decode or execute stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SveError {
    /// An SVE encoding this module does not execute, named.
    Unmodelled { instruction: &'static str },
    /// A memory callback failed.
    Memory { address: u64, store: bool },
    /// VL is outside 16..=256 or not a multiple of 16.
    InvalidVl { bytes: usize },
}

impl fmt::Display for SveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SveError::Unmodelled { instruction } => {
                write!(f, "unmodelled SVE instruction {instruction}")
            }
            SveError::Memory { address, store } => {
                if *store {
                    write!(f, "SVE store at {address:#x}")
                } else {
                    write!(f, "SVE load at {address:#x}")
                }
            }
            SveError::InvalidVl { bytes } => {
                write!(f, "SVE vector length {bytes} bytes is not a valid VL")
            }
        }
    }
}

impl SveError {
    /// The instruction a named limit reports, when this is one.
    pub fn instruction(&self) -> Option<&'static str> {
        match self {
            SveError::Unmodelled { instruction } => Some(*instruction),
            _ => None,
        }
    }
}

/// Integer binary operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntBin {
    Add,
    Sub,
    Mul,
    Smax,
    Umax,
    Smin,
    Umin,
}

/// Integer or floating reduction across active lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReduceKind {
    SAdd,
    UAdd,
    SMax,
    UMax,
    SMin,
    UMin,
    FAdd,
    FMax,
    FMin,
}

/// Floating-point binary operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpBin {
    Add,
    Sub,
    Mul,
}

/// Integer compare that writes a predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpKind {
    Eq,
    Ne,
    Ge,
    Gt,
    Lt,
    Le,
    Hs,
    Hi,
    Lo,
    Ls,
}

/// Predicate bitwise operation. `Andn` is the ARM `bic` encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PredLog {
    And,
    Orr,
    Eor,
    Not,
    Andn,
}

/// Index operand: a 5-bit signed immediate or a general-purpose register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexSrc {
    Imm(i8),
    Reg(u8),
}

/// Contiguous load/store offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemOff {
    /// `[Xn, #imm, MUL VL]`. `imm` is signed 4-bit. `[Xn]` is `ImmVl(0)`.
    ImmVl(i8),
    /// `[Xn, Xm, LSL #esize_log2]`.
    Scalar(u8),
}

/// One SVE instruction this emulator executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SveOp {
    Ptrue {
        pd: u8,
        elem: ElemSize,
        pattern: u8,
    },
    While {
        pd: u8,
        elem: ElemSize,
        rn: u8,
        rm: u8,
        /// 64-bit `Xn` when set, else 32-bit `Wn`.
        sf: bool,
        /// `WHILELO`/`WHILELS` when set, else `WHILELT`/`WHILELE`.
        unsigned: bool,
        /// Inclusive (`LE`/`LS`) when set.
        eq: bool,
    },
    Ld1 {
        zt: u8,
        pg: u8,
        rn: u8,
        elem: ElemSize,
        offset: MemOff,
    },
    St1 {
        zt: u8,
        pg: u8,
        rn: u8,
        elem: ElemSize,
        offset: MemOff,
    },
    IntArith {
        kind: IntBin,
        zd: u8,
        zn: u8,
        zm: u8,
        /// `None` is the unpredicated three-operand form.
        pg: Option<u8>,
        elem: ElemSize,
    },
    MulImm {
        zd: u8,
        imm: i8,
        elem: ElemSize,
    },
    FpArith {
        kind: FpBin,
        zd: u8,
        zn: u8,
        zm: u8,
        pg: Option<u8>,
        elem: ElemSize,
    },
    Fmla {
        zd: u8,
        zn: u8,
        zm: u8,
        pg: u8,
        elem: ElemSize,
    },
    Sel {
        zd: u8,
        pg: u8,
        zn: u8,
        zm: u8,
        elem: ElemSize,
    },
    DupGp {
        zd: u8,
        rn: u8,
        elem: ElemSize,
    },
    DupImm {
        zd: u8,
        imm: i16,
        elem: ElemSize,
    },
    CpyGp {
        zd: u8,
        pg: u8,
        rn: u8,
        elem: ElemSize,
        zeroing: bool,
    },
    CpyImm {
        zd: u8,
        pg: u8,
        imm: i16,
        elem: ElemSize,
        zeroing: bool,
    },
    Index {
        zd: u8,
        elem: ElemSize,
        start: IndexSrc,
        step: IndexSrc,
    },
    /// `INC[B,H,W,D]` when `count_only` is false; `CNT*` when true.
    IncCnt {
        rd: u8,
        elem: ElemSize,
        pattern: u8,
        /// Encoded `imm4 + 1`.
        mul: u8,
        count_only: bool,
    },
    /// `ADDVL` when `pred_len` is false; `ADDPL` when true.
    AddVl {
        rd: u8,
        rn: u8,
        imm: i8,
        pred_len: bool,
    },
    RdVl {
        rd: u8,
        imm: i8,
    },
    Cmp {
        pd: u8,
        pg: u8,
        zn: u8,
        zm: u8,
        elem: ElemSize,
        kind: CmpKind,
    },
    Reduce {
        zd: u8,
        pg: u8,
        zn: u8,
        elem: ElemSize,
        kind: ReduceKind,
    },
    PredLogic {
        kind: PredLog,
        pd: u8,
        pg: u8,
        pn: u8,
        pm: u8,
    },
    /// `PTEST <Pg>.B, <Pn>.B` — sets NZCV from the governing/predicate pair.
    Ptest {
        pg: u8,
        pn: u8,
    },
    /// `CNTP <Xd>, <Pg>, <Pn>.<T>` — count active elements of `Pn` under `Pg`.
    Cntp {
        rd: u8,
        pg: u8,
        pn: u8,
        elem: ElemSize,
    },
    /// `DUP <Zd>.<T>, <Zn>.<T>[imm]` (includes `mov Zd.T, Vn.T` as index 0).
    DupElem {
        zd: u8,
        zn: u8,
        elem: ElemSize,
        index: u8,
    },
    /// `DUPM <Zd>.<T>, #imm` — broadcast a decoded bitmask immediate.
    Dupm {
        zd: u8,
        imm: u64,
        elem: ElemSize,
    },
}

impl SveOp {
    /// The element size this operation works at, when it has one.
    ///
    /// The element size is a property of the encoding the word declares, so a
    /// reader that wants to know what element size a recorded instruction
    /// names asks the decoder that would execute it rather than re-deriving
    /// the size from the word. `ADDVL`, `RDVL`, the predicate logical
    /// operations and `PTEST` move addresses, predicates or flags and have no
    /// element size.
    pub fn elem(self) -> Option<ElemSize> {
        match self {
            SveOp::Ptrue { elem, .. }
            | SveOp::While { elem, .. }
            | SveOp::Ld1 { elem, .. }
            | SveOp::St1 { elem, .. }
            | SveOp::IntArith { elem, .. }
            | SveOp::MulImm { elem, .. }
            | SveOp::FpArith { elem, .. }
            | SveOp::Fmla { elem, .. }
            | SveOp::Sel { elem, .. }
            | SveOp::DupGp { elem, .. }
            | SveOp::DupImm { elem, .. }
            | SveOp::CpyGp { elem, .. }
            | SveOp::CpyImm { elem, .. }
            | SveOp::Index { elem, .. }
            | SveOp::IncCnt { elem, .. }
            | SveOp::Cmp { elem, .. }
            | SveOp::Reduce { elem, .. }
            | SveOp::Cntp { elem, .. }
            | SveOp::DupElem { elem, .. }
            | SveOp::Dupm { elem, .. } => Some(elem),
            SveOp::AddVl { .. }
            | SveOp::RdVl { .. }
            | SveOp::PredLogic { .. }
            | SveOp::Ptest { .. } => None,
        }
    }
}

/// SVE vector and predicate file. `Machine` can store this always (VL=16)
/// or behind `Option`.
#[derive(Clone, Debug)]
pub struct SveState {
    vl_bytes: usize,
    /// `z0..z31`, each `vl_bytes` long, little-endian lanes.
    z: [Vec<u8>; 32],
    /// `p0..p15`, one bit per byte of VL, packed little-endian.
    p: [Vec<u8>; 16],
}

impl Default for SveState {
    fn default() -> Self {
        Self::new()
    }
}

impl SveState {
    /// VL = 128 bits.
    pub fn new() -> Self {
        Self {
            vl_bytes: DEFAULT_VL_BYTES,
            z: [(); 32].map(|_| vec![0u8; DEFAULT_VL_BYTES]),
            p: [(); 16].map(|_| vec![0u8; DEFAULT_VL_BYTES / 8]),
        }
    }

    /// A state at `vl_bytes`. `vl_bytes` must be a multiple of 16 in 16..=256.
    pub fn with_vl(vl_bytes: usize) -> Result<Self, SveError> {
        if !valid_vl(vl_bytes) {
            return Err(SveError::InvalidVl { bytes: vl_bytes });
        }
        Ok(Self {
            vl_bytes,
            z: [(); 32].map(|_| vec![0u8; vl_bytes]),
            p: [(); 16].map(|_| vec![0u8; pred_bytes(vl_bytes)]),
        })
    }

    /// Current VL in bytes.
    pub fn vl_bytes(&self) -> usize {
        self.vl_bytes
    }

    /// Predicate length in bits (one bit per byte of VL).
    pub fn pl_bits(&self) -> usize {
        self.vl_bytes
    }

    /// Bytes of one Z register.
    pub fn z_bytes(&self, n: u8) -> &[u8] {
        &self.z[(n as usize) & 31]
    }

    /// Mutable bytes of one Z register.
    pub fn z_bytes_mut(&mut self, n: u8) -> &mut [u8] {
        &mut self.z[(n as usize) & 31]
    }

    /// Packed predicate bits of `Pn`.
    pub fn p_bytes(&self, n: u8) -> &[u8] {
        &self.p[(n as usize) & 15]
    }

    /// Mutable packed predicate bits of `Pn`.
    pub fn p_bytes_mut(&mut self, n: u8) -> &mut [u8] {
        &mut self.p[(n as usize) & 15]
    }

    /// Zero every Z and P register, keeping VL.
    pub fn clear(&mut self) {
        for z in &mut self.z {
            for b in z.iter_mut() {
                *b = 0;
            }
        }
        for p in &mut self.p {
            for b in p.iter_mut() {
                *b = 0;
            }
        }
    }
}

/// General-purpose file the SVE ops that read `Xn`/`SP` and write `Xd`/`SP`
/// and NZCV talk to. `Machine` passes its own `x`/`sp`/`nzcv` here.
pub struct SveGpr<'a> {
    pub x: &'a mut [u64; 31],
    pub sp: &'a mut u64,
    /// `N<<3 | Z<<2 | C<<1 | V`, matching the AArch64 emulator.
    pub nzcv: &'a mut u8,
}

/// Memory the contiguous predicated loads and stores talk to.
pub trait SveMem {
    fn read(&mut self, addr: u64, dst: &mut [u8]) -> Result<(), SveError>;
    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), SveError>;
}

/// Two callbacks as a `SveMem`, for callers that already have separate read/write.
pub struct CallbackMem<R, W> {
    pub read: R,
    pub write: W,
}

impl<R, W> SveMem for CallbackMem<R, W>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), SveError>,
    W: FnMut(u64, &[u8]) -> Result<(), SveError>,
{
    fn read(&mut self, addr: u64, dst: &mut [u8]) -> Result<(), SveError> {
        (self.read)(addr, dst)
    }
    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), SveError> {
        (self.write)(addr, src)
    }
}

impl<'a> SveGpr<'a> {
    fn read(&self, n: u8, sp_ok: bool) -> u64 {
        if n == 31 {
            if sp_ok {
                *self.sp
            } else {
                0
            }
        } else {
            self.x[n as usize]
        }
    }

    fn write(&mut self, n: u8, sp_ok: bool, val: u64) {
        if n == 31 {
            if sp_ok {
                *self.sp = val;
            }
            return;
        }
        self.x[n as usize] = val;
    }

    fn set_nzcv(&mut self, n: bool, z: bool, c: bool, v: bool) {
        *self.nzcv = ((n as u8) << 3) | ((z as u8) << 2) | ((c as u8) << 1) | (v as u8);
    }
}

fn valid_vl(vl_bytes: usize) -> bool {
    vl_bytes >= MIN_VL_BYTES && vl_bytes <= MAX_VL_BYTES && vl_bytes % 16 == 0
}

fn pred_bytes(vl_bytes: usize) -> usize {
    (vl_bytes + 7) / 8
}

#[inline]
fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & if hi - lo >= 31 {
        u32::MAX
    } else {
        (1u32 << (hi - lo + 1)) - 1
    }
}

#[inline]
fn bit(w: u32, n: u32) -> bool {
    (w >> n) & 1 == 1
}

fn sex(v: u32, width: u32) -> i32 {
    if width == 0 {
        return 0;
    }
    let shift = 32 - width.min(32);
    ((v << shift) as i32) >> shift
}

fn is_sve_dp(word: u32) -> bool {
    ((word >> 25) & 0xf) == 0x2
}

fn is_sve_contig_mem(word: u32) -> bool {
    let op0 = (word >> 25) & 0x7f;
    op0 == 0x52 || op0 == 0x72
}

/// Whether `word` sits in an SVE encoding space this decoder considers.
pub fn is_sve(word: u32) -> bool {
    if is_sve_dp(word) {
        return true;
    }
    let op0 = (word >> 25) & 0x7f;
    op0 == 0x42 || op0 == 0x52 || op0 == 0x62 || op0 == 0x72
}

/// Decode a modelled SVE instruction.
///
/// * `None` — not an SVE encoding.
/// * `Some(Ok(op))` — modelled.
/// * `Some(Err(Unmodelled { instruction }))` — SVE, named limit.
pub fn try_decode(word: u32) -> Option<Result<SveOp, SveError>> {
    if let Some(op) = decode_modelled(word) {
        return Some(Ok(op));
    }
    if is_sve(word) {
        return Some(Err(SveError::Unmodelled {
            instruction: name_sve(word),
        }));
    }
    None
}

fn decode_modelled(word: u32) -> Option<SveOp> {
    if is_sve_contig_mem(word) {
        return decode_mem(word);
    }
    if !is_sve_dp(word) {
        return None;
    }
    if let Some(op) = decode_ptrue(word) {
        return Some(op);
    }
    if let Some(op) = decode_while(word) {
        return Some(op);
    }
    if let Some(op) = decode_ptest(word) {
        return Some(op);
    }
    if let Some(op) = decode_cntp(word) {
        return Some(op);
    }
    if let Some(op) = decode_pred_logic(word) {
        return Some(op);
    }
    if let Some(op) = decode_dup_imm(word) {
        return Some(op);
    }
    if let Some(op) = decode_dupm(word) {
        return Some(op);
    }
    if let Some(op) = decode_mul_imm(word) {
        return Some(op);
    }
    if let Some(op) = decode_cmp(word) {
        return Some(op);
    }
    if let Some(op) = decode_addvl(word) {
        return Some(op);
    }
    if let Some(op) = decode_inc_cnt(word) {
        return Some(op);
    }
    if let Some(op) = decode_index(word) {
        return Some(op);
    }
    if let Some(op) = decode_reduce(word) {
        return Some(op);
    }
    if let Some(op) = decode_int_unpred(word) {
        return Some(op);
    }
    if let Some(op) = decode_int_pred(word) {
        return Some(op);
    }
    if let Some(op) = decode_sel_dup_cpy(word) {
        return Some(op);
    }
    if let Some(op) = decode_fp(word) {
        return Some(op);
    }
    None
}

fn decode_ptest(word: u32) -> Option<SveOp> {
    // 00100101 01 010000 11 Pg 0 Pn 0 0000
    if word & 0xffff_c210 != 0x2550_c000 {
        return None;
    }
    if bits(word, 3, 0) != 0 || bit(word, 4) || bit(word, 9) {
        return None;
    }
    Some(SveOp::Ptest {
        pg: bits(word, 13, 10) as u8,
        pn: bits(word, 8, 5) as u8,
    })
}

fn decode_cntp(word: u32) -> Option<SveOp> {
    // 00100101 size 100000 10 Pg 0 Pn Rd
    if word & 0xff3f_c200 != 0x2520_8000 {
        return None;
    }
    if bit(word, 9) {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    Some(SveOp::Cntp {
        rd: bits(word, 4, 0) as u8,
        pg: bits(word, 13, 10) as u8,
        pn: bits(word, 8, 5) as u8,
        elem,
    })
}

fn decode_dupm(word: u32) -> Option<SveOp> {
    // 00000101 11 00 imm13 Zd  (bits 21:20 must be 00; 05e0… is DUP from GP)
    if word & 0xfff0_0000 != 0x05c0_0000 {
        return None;
    }
    let imm13 = bits(word, 17, 5);
    let (imm, elem) = decode_dupm_imm(imm13)?;
    Some(SveOp::Dupm {
        zd: bits(word, 4, 0) as u8,
        imm,
        elem,
    })
}

/// Decode an SVE `DUPM` imm13 into a lane value and element size.
fn decode_dupm_imm(imm13: u32) -> Option<(u64, ElemSize)> {
    let immn = (imm13 >> 12) & 1;
    let immr = (imm13 >> 6) & 0x3f;
    let imms = imm13 & 0x3f;
    let packed = ((immn & 1) << 6) | ((!imms) & 0x3f);
    if packed == 0 {
        return None;
    }
    let len = 31 - packed.leading_zeros();
    if len < 1 {
        return None;
    }
    let esize = 1u32 << len;
    let elem = ElemSize::from_size(match esize {
        8 => 0,
        16 => 1,
        32 => 2,
        64 => 3,
        _ => return None,
    })?;
    let levels = (1u32 << len) - 1;
    if (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let welem = if s >= 63 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let mask = if esize >= 64 {
        welem.rotate_right(r)
    } else {
        let m = (1u64 << esize) - 1;
        let v = welem & m;
        ((v >> r) | (v << (esize - r))) & m
    };
    Some((mask, elem))
}

fn decode_mem(word: u32) -> Option<SveOp> {
    let load = ((word >> 25) & 0x7f) == 0x52;
    let dtype = bits(word, 24, 21);
    let elem = match dtype {
        0b0000 => ElemSize::B,
        0b0101 => ElemSize::H,
        0b1010 => ElemSize::S,
        0b1111 => ElemSize::D,
        _ => return None,
    };
    let form = bits(word, 15, 13);
    let pg = bits(word, 12, 10) as u8;
    let rn = bits(word, 9, 5) as u8;
    let zt = bits(word, 4, 0) as u8;
    let offset = if form == 0b010 {
        MemOff::Scalar(bits(word, 20, 16) as u8)
    } else if load && form == 0b101 {
        MemOff::ImmVl(sex(bits(word, 19, 16), 4) as i8)
    } else if !load && form == 0b111 {
        MemOff::ImmVl(sex(bits(word, 19, 16), 4) as i8)
    } else {
        return None;
    };
    if load {
        Some(SveOp::Ld1 {
            zt,
            pg,
            rn,
            elem,
            offset,
        })
    } else {
        Some(SveOp::St1 {
            zt,
            pg,
            rn,
            elem,
            offset,
        })
    }
}

fn decode_ptrue(word: u32) -> Option<SveOp> {
    // 00100101 size 011000 111000 pattern 0 Pd
    if word & 0xff3f_fc10 != 0x2518_e000 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    Some(SveOp::Ptrue {
        pd: bits(word, 3, 0) as u8,
        elem,
        pattern: bits(word, 9, 5) as u8,
    })
}

fn decode_while(word: u32) -> Option<SveOp> {
    // 00100101 size 1 Rm 000 sf U 1 Rn eq Pd
    if word & 0xff20_e400 != 0x2520_0400 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    Some(SveOp::While {
        pd: bits(word, 3, 0) as u8,
        elem,
        rn: bits(word, 9, 5) as u8,
        rm: bits(word, 20, 16) as u8,
        sf: bit(word, 12),
        unsigned: bit(word, 11),
        eq: bit(word, 4),
    })
}

fn decode_pred_logic(word: u32) -> Option<SveOp> {
    // 00100101 opc 00 Pm 01 Pg S Pn N Pd
    if bits(word, 31, 24) != 0x25 {
        return None;
    }
    if bits(word, 21, 20) != 0 || bits(word, 15, 14) != 0b01 {
        return None;
    }
    let opc = bits(word, 23, 22);
    let s = bit(word, 9);
    let n = bit(word, 4);
    let kind = match (opc, s, n) {
        (0b00, false, false) => PredLog::And,
        (0b00, false, true) => PredLog::Andn,
        (0b00, true, false) => PredLog::Eor,
        (0b10, false, false) => PredLog::Orr,
        _ => return None,
    };
    let pd = bits(word, 3, 0) as u8;
    let pg = bits(word, 13, 10) as u8;
    let pn = bits(word, 8, 5) as u8;
    let pm = bits(word, 19, 16) as u8;
    let kind = if kind == PredLog::Eor && pm == pg {
        PredLog::Not
    } else {
        kind
    };
    Some(SveOp::PredLogic {
        kind,
        pd,
        pg,
        pn,
        pm,
    })
}

fn decode_dup_imm(word: u32) -> Option<SveOp> {
    // 00100101 size 11100 11 sh imm8 Zd
    if word & 0xff3f_c000 != 0x2538_c000 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    let sh = bit(word, 13);
    let imm8 = bits(word, 12, 5) as u8 as i8;
    let imm = if sh {
        (imm8 as i16) << 8
    } else {
        imm8 as i16
    };
    Some(SveOp::DupImm {
        zd: bits(word, 4, 0) as u8,
        imm,
        elem,
    })
}

fn decode_mul_imm(word: u32) -> Option<SveOp> {
    // 00100101 size 11000 11 imm8 Zd  (unpredicated Zd *= #imm)
    if word & 0xff3f_c000 != 0x2530_c000 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    Some(SveOp::MulImm {
        zd: bits(word, 4, 0) as u8,
        imm: bits(word, 12, 5) as u8 as i8,
        elem,
    })
}

fn decode_cmp(word: u32) -> Option<SveOp> {
    // 00100100 size 0 Zm opc Pg Zn ne Pd
    if bits(word, 31, 24) != 0x24 || bit(word, 21) {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    let opc = bits(word, 15, 13);
    let ne = bit(word, 4);
    let kind = match (opc, ne) {
        (0b101, false) => CmpKind::Eq,
        (0b101, true) => CmpKind::Ne,
        (0b100, false) => CmpKind::Ge,
        (0b100, true) => CmpKind::Gt,
        (0b011, false) => CmpKind::Lt,
        (0b011, true) => CmpKind::Le,
        (0b010, false) => CmpKind::Ge,
        (0b010, true) => CmpKind::Gt,
        (0b000, false) => CmpKind::Hs,
        (0b000, true) => CmpKind::Hi,
        (0b111, false) => CmpKind::Lo,
        (0b111, true) => CmpKind::Ls,
        (0b110, false) => CmpKind::Hs,
        (0b110, true) => CmpKind::Hi,
        _ => return None,
    };
    Some(SveOp::Cmp {
        pd: bits(word, 3, 0) as u8,
        pg: bits(word, 12, 10) as u8,
        zn: bits(word, 9, 5) as u8,
        zm: bits(word, 20, 16) as u8,
        elem,
        kind,
    })
}

fn decode_addvl(word: u32) -> Option<SveOp> {
    // 00000100 opc 1 Rn 01010 imm6 Rd   opc: 00 ADDVL, 01 ADDPL, 10 RDVL
    if word & 0xff20_f800 != 0x0420_5000 {
        return None;
    }
    let opc = bits(word, 23, 22);
    let rn = bits(word, 20, 16) as u8;
    let rd = bits(word, 4, 0) as u8;
    let imm = sex(bits(word, 10, 5), 6) as i8;
    match opc {
        0 => Some(SveOp::AddVl {
            rd,
            rn,
            imm,
            pred_len: false,
        }),
        1 => Some(SveOp::AddVl {
            rd,
            rn,
            imm,
            pred_len: true,
        }),
        2 => Some(SveOp::RdVl { rd, imm }),
        _ => None,
    }
}

fn decode_inc_cnt(word: u32) -> Option<SveOp> {
    // 00000100 size 1 is_inc imm4 111000 pattern Rd
    if word & 0xff20_fc00 != 0x0420_e000 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    Some(SveOp::IncCnt {
        rd: bits(word, 4, 0) as u8,
        elem,
        pattern: bits(word, 9, 5) as u8,
        mul: (bits(word, 19, 16) as u8) + 1,
        count_only: !bit(word, 20),
    })
}

fn decode_index(word: u32) -> Option<SveOp> {
    // 00000100 size 1 Rm/imm2 0100xx Rn/imm1 Zd
    if bits(word, 31, 24) != 0x04 || !bit(word, 21) {
        return None;
    }
    let form = bits(word, 15, 10);
    if form & 0b111100 != 0b010000 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    let hi = bits(word, 20, 16);
    let lo = bits(word, 9, 5);
    let (start, step) = match form & 0b11 {
        0b00 => (
            IndexSrc::Imm(sex(lo, 5) as i8),
            IndexSrc::Imm(sex(hi, 5) as i8),
        ),
        0b01 => (IndexSrc::Reg(lo as u8), IndexSrc::Imm(sex(hi, 5) as i8)),
        0b10 => (IndexSrc::Imm(sex(lo, 5) as i8), IndexSrc::Reg(hi as u8)),
        0b11 => (IndexSrc::Reg(lo as u8), IndexSrc::Reg(hi as u8)),
        _ => return None,
    };
    Some(SveOp::Index {
        zd: bits(word, 4, 0) as u8,
        elem,
        start,
        step,
    })
}

fn decode_reduce(word: u32) -> Option<SveOp> {
    // Integer reductions: 00000100 size 0 opc 001 Pg Zn Vd
    // FP reductions:      01100101 size 0 opc 001 Pg Zn Vd
    let top = bits(word, 31, 24);
    if bit(word, 21) || bits(word, 15, 13) != 0b001 {
        return None;
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    let opc = bits(word, 20, 16);
    let kind = if top == 0x04 {
        match opc {
            0b00000 => ReduceKind::SAdd,
            0b00001 => ReduceKind::UAdd,
            0b01000 => ReduceKind::SMax,
            0b01001 => ReduceKind::UMax,
            0b01010 => ReduceKind::SMin,
            0b01011 => ReduceKind::UMin,
            _ => return None,
        }
    } else if top == 0x65 {
        // FP reductions: bits 20:19 are 00; opc in 18:16.
        match opc {
            0b00000 => ReduceKind::FAdd,  // faddv
            0b00100 => ReduceKind::FMax,  // fmaxnmv
            0b00101 => ReduceKind::FMin,  // fminnmv
            0b00110 => ReduceKind::FMax,  // fmaxv
            0b00111 => ReduceKind::FMin,  // fminv
            _ => return None,
        }
    } else {
        return None;
    };
    Some(SveOp::Reduce {
        zd: bits(word, 4, 0) as u8,
        pg: bits(word, 12, 10) as u8,
        zn: bits(word, 9, 5) as u8,
        elem,
        kind,
    })
}

fn decode_int_unpred(word: u32) -> Option<SveOp> {
    // 00000100 size 1 Zm 00000x Zn Zd   x: 0 add, 1 sub
    if bits(word, 31, 24) != 0x04 || !bit(word, 21) {
        return None;
    }
    let opc = bits(word, 15, 10);
    let kind = match opc {
        0 => IntBin::Add,
        1 => IntBin::Sub,
        _ => return None,
    };
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    Some(SveOp::IntArith {
        kind,
        zd: bits(word, 4, 0) as u8,
        zn: bits(word, 9, 5) as u8,
        zm: bits(word, 20, 16) as u8,
        pg: None,
        elem,
    })
}

fn decode_int_pred(word: u32) -> Option<SveOp> {
    // 00000100 size 0 opc 000 Pg Zm Zd
    if bits(word, 31, 24) != 0x04 || bit(word, 21) {
        return None;
    }
    if bits(word, 15, 13) != 0 {
        return None;
    }
    let opc = bits(word, 20, 16);
    let kind = match opc {
        0b00000 => IntBin::Add,
        0b00001 => IntBin::Sub,
        0b01000 => IntBin::Smax,
        0b01001 => IntBin::Umax,
        0b01010 => IntBin::Smin,
        0b01011 => IntBin::Umin,
        0b10000 => IntBin::Mul,
        _ => return None,
    };
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    let zd = bits(word, 4, 0) as u8;
    Some(SveOp::IntArith {
        kind,
        zd,
        zn: zd,
        zm: bits(word, 9, 5) as u8,
        pg: Some(bits(word, 12, 10) as u8),
        elem,
    })
}

fn decode_sel_dup_cpy(word: u32) -> Option<SveOp> {
    if bits(word, 31, 24) != 0x05 {
        return None;
    }
    let zd = bits(word, 4, 0) as u8;
    // Indexed DUP: 00000101 0 1 imm5 001000 Zn Zd (bit 21 set)
    if !bit(word, 23) && bit(word, 21) && bits(word, 15, 10) == 0b001000 {
        let imm5 = bits(word, 20, 16);
        let (elem, index) = decode_dup_index(imm5)?;
        return Some(SveOp::DupElem {
            zd,
            zn: bits(word, 9, 5) as u8,
            elem,
            index,
        });
    }
    let elem = ElemSize::from_size(bits(word, 23, 22))?;
    // CPY immediate: size 01 Pg … bit14 merging, bits12:5 imm8. Pg is 4 bits.
    if word & 0xff30_0000 == 0x0510_0000 {
        let sh = bit(word, 13);
        let imm8 = bits(word, 12, 5) as u8 as i8;
        let imm = if sh {
            (imm8 as i16) << 8
        } else {
            imm8 as i16
        };
        return Some(SveOp::CpyImm {
            zd,
            pg: bits(word, 19, 16) as u8,
            imm,
            elem,
            zeroing: !bit(word, 14),
        });
    }
    if !bit(word, 21) {
        return None;
    }
    // DUP from GP: size 1 00000 001110 Rn Zd
    if bits(word, 20, 16) == 0 && bits(word, 15, 10) == 0b001110 {
        return Some(SveOp::DupGp {
            zd,
            rn: bits(word, 9, 5) as u8,
            elem,
        });
    }
    // CPY from GP: size 1 01000 101 Pg Rn Zd
    if bits(word, 20, 16) == 0b01000 && bits(word, 15, 13) == 0b101 {
        return Some(SveOp::CpyGp {
            zd,
            pg: bits(word, 12, 10) as u8,
            rn: bits(word, 9, 5) as u8,
            elem,
            zeroing: false,
        });
    }
    // SEL / predicated MOV: size 1 Zm 11 Pg Zn Zd
    if bits(word, 15, 14) == 0b11 {
        return Some(SveOp::Sel {
            zd,
            pg: bits(word, 12, 10) as u8,
            zn: bits(word, 9, 5) as u8,
            zm: bits(word, 20, 16) as u8,
            elem,
        });
    }
    None
}

/// Decode the 5-bit `imm5` field of an indexed `DUP`.
fn decode_dup_index(imm5: u32) -> Option<(ElemSize, u8)> {
    // Lowest set bit selects element size; higher bits are the index.
    if imm5 & 0b00001 != 0 {
        Some((ElemSize::B, (imm5 >> 1) as u8))
    } else if imm5 & 0b00010 != 0 {
        Some((ElemSize::H, (imm5 >> 2) as u8))
    } else if imm5 & 0b00100 != 0 {
        Some((ElemSize::S, (imm5 >> 3) as u8))
    } else if imm5 & 0b01000 != 0 {
        Some((ElemSize::D, (imm5 >> 4) as u8))
    } else {
        None
    }
}

fn decode_fp(word: u32) -> Option<SveOp> {
    if bits(word, 31, 24) != 0x65 {
        return None;
    }
    let elem = match bits(word, 23, 22) {
        1 => ElemSize::H,
        2 => ElemSize::S,
        3 => ElemSize::D,
        _ => return None,
    };
    let zd = bits(word, 4, 0) as u8;
    // FMLA: size 1 Zm 000 Pg Zn Zd
    if bit(word, 21) && bits(word, 15, 13) == 0 {
        return Some(SveOp::Fmla {
            zd,
            zn: bits(word, 9, 5) as u8,
            zm: bits(word, 20, 16) as u8,
            pg: bits(word, 12, 10) as u8,
            elem,
        });
    }
    if bit(word, 21) {
        return None;
    }
    // Predicated: size 0 opc 100 Pg Zm Zd
    if bits(word, 15, 13) == 0b100 {
        let kind = match bits(word, 20, 16) {
            0b00000 => FpBin::Add,
            0b00001 => FpBin::Sub,
            0b00010 => FpBin::Mul,
            _ => return None,
        };
        return Some(SveOp::FpArith {
            kind,
            zd,
            zn: zd,
            zm: bits(word, 9, 5) as u8,
            pg: Some(bits(word, 12, 10) as u8),
            elem,
        });
    }
    // Unpredicated: size 0 Zm opc Zn Zd, opc 15:10 = 000000/001/010
    let kind = match bits(word, 15, 10) {
        0 => FpBin::Add,
        1 => FpBin::Sub,
        2 => FpBin::Mul,
        _ => return None,
    };
    Some(SveOp::FpArith {
        kind,
        zd,
        zn: bits(word, 9, 5) as u8,
        zm: bits(word, 20, 16) as u8,
        pg: None,
        elem,
    })
}

/// ARM `DecodePredCount`: number of active elements a pattern names.
pub fn pred_count(pattern: u8, vl_bytes: usize, esize_bytes: usize) -> usize {
    if esize_bytes == 0 {
        return 0;
    }
    let elements = vl_bytes / esize_bytes;
    let requested = match pattern {
        0x00 => {
            // POW2: largest power of two ≤ elements.
            let mut p = 1usize;
            while p.saturating_mul(2) <= elements {
                p *= 2;
            }
            if elements == 0 {
                0
            } else {
                p
            }
        }
        0x01 => 1,
        0x02 => 2,
        0x03 => 3,
        0x04 => 4,
        0x05 => 5,
        0x06 => 6,
        0x07 => 7,
        0x08 => 8,
        0x09 => 16,
        0x0a => 32,
        0x0b => 64,
        0x0c => 128,
        0x0d => 256,
        0x1d => elements - (elements % 4),
        0x1e => elements - (elements % 3),
        0x1f => elements,
        _ => 0,
    };
    if pattern == 0x00 || pattern == 0x1d || pattern == 0x1e || pattern == 0x1f {
        requested.min(elements)
    } else if requested > elements {
        0
    } else {
        requested
    }
}

fn p_bit(p: &[u8], bit_i: usize) -> bool {
    let byte = bit_i / 8;
    if byte >= p.len() {
        return false;
    }
    (p[byte] >> (bit_i % 8)) & 1 == 1
}

fn p_set_bit(p: &mut [u8], bit_i: usize, on: bool) {
    let byte = bit_i / 8;
    if byte >= p.len() {
        return;
    }
    let mask = 1u8 << (bit_i % 8);
    if on {
        p[byte] |= mask;
    } else {
        p[byte] &= !mask;
    }
}

/// Governing bit of lane `lane` at `elem` (the LSB of that element's predicate group).
pub fn lane_active(p: &[u8], lane: usize, elem: ElemSize) -> bool {
    p_bit(p, lane * elem.bytes())
}

fn write_pred_elem(p: &mut [u8], lane: usize, elem: ElemSize, on: bool) {
    let start = lane * elem.bytes();
    for i in 0..elem.bytes() {
        p_set_bit(p, start + i, on);
    }
}

fn clear_pred(p: &mut [u8]) {
    for b in p.iter_mut() {
        *b = 0;
    }
}

fn pred_is_zero(p: &[u8]) -> bool {
    p.iter().all(|b| *b == 0)
}

fn read_lane(z: &[u8], lane: usize, nbytes: usize) -> u64 {
    let off = lane * nbytes;
    let mut v = 0u64;
    let mut i = 0;
    while i < nbytes && off + i < z.len() {
        v |= (z[off + i] as u64) << (8 * i);
        i += 1;
    }
    v
}

fn write_lane(z: &mut [u8], lane: usize, nbytes: usize, val: u64) {
    let off = lane * nbytes;
    let mut i = 0;
    while i < nbytes && off + i < z.len() {
        z[off + i] = (val >> (8 * i)) as u8;
        i += 1;
    }
}

fn lane_mask(nbytes: usize) -> u64 {
    if nbytes >= 8 {
        u64::MAX
    } else {
        (1u64 << (nbytes * 8)) - 1
    }
}

fn sign_ext_lane(v: u64, nbytes: usize) -> i64 {
    sex64(v, (nbytes * 8) as u32)
}

fn sex64(v: u64, width: u32) -> i64 {
    if width == 0 {
        return 0;
    }
    if width >= 64 {
        return v as i64;
    }
    let shift = 64 - width;
    ((v << shift) as i64) >> shift
}

fn gpr_index_val(gpr: &SveGpr<'_>, src: IndexSrc, elem: ElemSize) -> i64 {
    match src {
        IndexSrc::Imm(v) => v as i64,
        IndexSrc::Reg(n) => {
            let raw = gpr.read(n, false);
            if elem == ElemSize::D {
                raw as i64
            } else {
                sign_ext_lane(raw, elem.bytes().min(4))
            }
        }
    }
}

fn broadcast_bits(val: u64, nbytes: usize) -> u64 {
    val & lane_mask(nbytes)
}

fn f16_to_f32(h: u16) -> f32 {
    let sign = (h >> 15) & 1;
    let exp = (h >> 10) & 0x1f;
    let frac = h & 0x3ff;
    if exp == 0 {
        if frac == 0 {
            return f32::from_bits((sign as u32) << 31);
        }
        let mut f = frac as u32;
        let mut e = 113u32;
        while f & 0x400 == 0 {
            f <<= 1;
            e -= 1;
        }
        f &= 0x3ff;
        return f32::from_bits((sign as u32) << 31 | e << 23 | f << 13);
    }
    if exp == 31 {
        return f32::from_bits((sign as u32) << 31 | 0x7f80_0000 | ((frac as u32) << 13));
    }
    f32::from_bits((sign as u32) << 31 | ((exp as u32 + 112) << 23) | ((frac as u32) << 13))
}

fn f32_to_f16(f: f32) -> u16 {
    let bits = f.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let frac = bits & 0x7f_ffff;
    if exp == 255 {
        let nan = if frac != 0 { 0x200 } else { 0 };
        return sign | 0x7c00 | nan;
    }
    let exp16 = exp - 127 + 15;
    if exp16 >= 31 {
        return sign | 0x7c00;
    }
    if exp16 <= 0 {
        if exp16 < -10 {
            return sign;
        }
        let round = (frac | 0x800_000) >> (1 - exp16 + 13);
        return sign | (round as u16);
    }
    let rounded = frac + 0x1000;
    if rounded & 0x80_0000 != 0 {
        let e = (exp16 as u16) + 1;
        if e >= 31 {
            return sign | 0x7c00;
        }
        return sign | (e << 10);
    }
    sign | ((exp16 as u16) << 10) | ((rounded >> 13) as u16)
}

/// Host IEEE lane arithmetic used by the concrete emulator and the
/// symbolic stepper when every operand of a lane is concrete.
pub fn fp_lane_bits(kind: FpBin, elem: ElemSize, a: u64, b: u64) -> u64 {
    fp_bin(kind, elem, a, b)
}

fn fp_bin(kind: FpBin, elem: ElemSize, a: u64, b: u64) -> u64 {
    match elem {
        ElemSize::H => {
            let x = f16_to_f32(a as u16);
            let y = f16_to_f32(b as u16);
            let r = match kind {
                FpBin::Add => x + y,
                FpBin::Sub => x - y,
                FpBin::Mul => x * y,
            };
            f32_to_f16(r) as u64
        }
        ElemSize::S => {
            let x = f32::from_bits(a as u32);
            let y = f32::from_bits(b as u32);
            let r = match kind {
                FpBin::Add => x + y,
                FpBin::Sub => x - y,
                FpBin::Mul => x * y,
            };
            r.to_bits() as u64
        }
        ElemSize::D => {
            let x = f64::from_bits(a);
            let y = f64::from_bits(b);
            let r = match kind {
                FpBin::Add => x + y,
                FpBin::Sub => x - y,
                FpBin::Mul => x * y,
            };
            r.to_bits()
        }
        ElemSize::B => a,
    }
}

fn int_bin(kind: IntBin, a: u64, b: u64, nbytes: usize) -> u64 {
    let m = lane_mask(nbytes);
    let a = a & m;
    let b = b & m;
    let r = match kind {
        IntBin::Add => a.wrapping_add(b),
        IntBin::Sub => a.wrapping_sub(b),
        IntBin::Mul => a.wrapping_mul(b),
        IntBin::Smax => {
            if sign_ext_lane(a, nbytes) >= sign_ext_lane(b, nbytes) {
                a
            } else {
                b
            }
        }
        IntBin::Umax => a.max(b),
        IntBin::Smin => {
            if sign_ext_lane(a, nbytes) <= sign_ext_lane(b, nbytes) {
                a
            } else {
                b
            }
        }
        IntBin::Umin => a.min(b),
    };
    r & m
}

fn cmp_lanes(kind: CmpKind, a: u64, b: u64, nbytes: usize) -> bool {
    match kind {
        CmpKind::Eq => a == b,
        CmpKind::Ne => a != b,
        CmpKind::Ge => sign_ext_lane(a, nbytes) >= sign_ext_lane(b, nbytes),
        CmpKind::Gt => sign_ext_lane(a, nbytes) > sign_ext_lane(b, nbytes),
        CmpKind::Lt => sign_ext_lane(a, nbytes) < sign_ext_lane(b, nbytes),
        CmpKind::Le => sign_ext_lane(a, nbytes) <= sign_ext_lane(b, nbytes),
        CmpKind::Hs => a >= b,
        CmpKind::Hi => a > b,
        CmpKind::Lo => a < b,
        CmpKind::Ls => a <= b,
    }
}

fn mem_addr(gpr: &SveGpr<'_>, rn: u8, offset: MemOff, elem: ElemSize, vl_bytes: usize) -> u64 {
    let base = gpr.read(rn, true);
    match offset {
        MemOff::ImmVl(imm) => base.wrapping_add((imm as i64 as u64).wrapping_mul(vl_bytes as u64)),
        MemOff::Scalar(rm) => {
            let idx = gpr.read(rm, false);
            base.wrapping_add(idx.wrapping_shl(elem.shift()))
        }
    }
}

/// Execute one modelled SVE op. Memory is supplied by `SveMem` so the
/// AArch64 `Machine` can pass its own image/heap without this module
/// knowing that type. Closures go through `CallbackMem`.
pub fn execute<M: SveMem>(
    state: &mut SveState,
    gpr: &mut SveGpr<'_>,
    op: SveOp,
    mem: &mut M,
) -> Result<(), SveError> {
    let vl = state.vl_bytes;
    match op {
        SveOp::Ptrue { pd, elem, pattern } => exec_ptrue(state, pd, elem, pattern),
        SveOp::While {
            pd,
            elem,
            rn,
            rm,
            sf,
            unsigned,
            eq,
        } => exec_while(state, gpr, pd, elem, rn, rm, sf, unsigned, eq),
        SveOp::Ld1 {
            zt,
            pg,
            rn,
            elem,
            offset,
        } => exec_ld1(state, gpr, zt, pg, rn, elem, offset, mem),
        SveOp::St1 {
            zt,
            pg,
            rn,
            elem,
            offset,
        } => exec_st1(state, gpr, zt, pg, rn, elem, offset, mem),
        SveOp::IntArith {
            kind,
            zd,
            zn,
            zm,
            pg,
            elem,
        } => exec_int(state, kind, zd, zn, zm, pg, elem),
        SveOp::MulImm { zd, imm, elem } => exec_mul_imm(state, zd, imm, elem),
        SveOp::FpArith {
            kind,
            zd,
            zn,
            zm,
            pg,
            elem,
        } => exec_fp(state, kind, zd, zn, zm, pg, elem),
        SveOp::Fmla {
            zd,
            zn,
            zm,
            pg,
            elem,
        } => exec_fmla(state, zd, zn, zm, pg, elem),
        SveOp::Sel {
            zd,
            pg,
            zn,
            zm,
            elem,
        } => exec_sel(state, zd, pg, zn, zm, elem),
        SveOp::DupGp { zd, rn, elem } => exec_dup_gp(state, gpr, zd, rn, elem),
        SveOp::DupImm { zd, imm, elem } => exec_dup_imm(state, zd, imm, elem),
        SveOp::CpyGp {
            zd,
            pg,
            rn,
            elem,
            zeroing,
        } => exec_cpy_gp(state, gpr, zd, pg, rn, elem, zeroing),
        SveOp::CpyImm {
            zd,
            pg,
            imm,
            elem,
            zeroing,
        } => exec_cpy_imm(state, zd, pg, imm, elem, zeroing),
        SveOp::Index {
            zd,
            elem,
            start,
            step,
        } => exec_index(state, gpr, zd, elem, start, step),
        SveOp::IncCnt {
            rd,
            elem,
            pattern,
            mul,
            count_only,
        } => {
            let n = pred_count(pattern, vl, elem.bytes()) as u64;
            let delta = n.wrapping_mul(mul as u64);
            if count_only {
                gpr.write(rd, false, delta);
            } else {
                let v = gpr.read(rd, false).wrapping_add(delta);
                gpr.write(rd, false, v);
            }
            Ok(())
        }
        SveOp::AddVl {
            rd,
            rn,
            imm,
            pred_len,
        } => {
            let step = if pred_len { vl / 8 } else { vl };
            let off = (imm as i64).wrapping_mul(step as i64) as u64;
            let v = gpr.read(rn, true).wrapping_add(off);
            gpr.write(rd, true, v);
            Ok(())
        }
        SveOp::RdVl { rd, imm } => {
            let v = (imm as i64).wrapping_mul(vl as i64) as u64;
            gpr.write(rd, false, v);
            Ok(())
        }
        SveOp::Cmp {
            pd,
            pg,
            zn,
            zm,
            elem,
            kind,
        } => exec_cmp(state, pd, pg, zn, zm, elem, kind),
        SveOp::Reduce {
            zd,
            pg,
            zn,
            elem,
            kind,
        } => exec_reduce(state, zd, pg, zn, elem, kind),
        SveOp::PredLogic {
            kind,
            pd,
            pg,
            pn,
            pm,
        } => exec_pred_logic(state, kind, pd, pg, pn, pm),
        SveOp::Ptest { pg, pn } => exec_ptest(state, gpr, pg, pn),
        SveOp::Cntp { rd, pg, pn, elem } => exec_cntp(state, gpr, rd, pg, pn, elem),
        SveOp::DupElem {
            zd,
            zn,
            elem,
            index,
        } => exec_dup_elem(state, zd, zn, elem, index),
        SveOp::Dupm { zd, imm, elem } => exec_dupm(state, zd, imm, elem),
    }
}

fn exec_ptrue(
    state: &mut SveState,
    pd: u8,
    elem: ElemSize,
    pattern: u8,
) -> Result<(), SveError> {
    let count = pred_count(pattern, state.vl_bytes, elem.bytes());
    let lanes = state.vl_bytes / elem.bytes();
    let p = &mut state.p[(pd as usize) & 15];
    clear_pred(p);
    for lane in 0..lanes {
        write_pred_elem(p, lane, elem, lane < count);
    }
    Ok(())
}

fn exec_while(
    state: &mut SveState,
    gpr: &mut SveGpr<'_>,
    pd: u8,
    elem: ElemSize,
    rn: u8,
    rm: u8,
    sf: bool,
    unsigned: bool,
    eq: bool,
) -> Result<(), SveError> {
    let lanes = state.vl_bytes / elem.bytes();
    let rn_v = gpr.read(rn, false);
    let rm_v = gpr.read(rm, false);
    let p = &mut state.p[(pd as usize) & 15];
    clear_pred(p);
    let mut last = false;
    for lane in 0..lanes {
        let on = while_lane(rn_v, rm_v, lane, sf, unsigned, eq);
        write_pred_elem(p, lane, elem, on);
        last = on;
    }
    let z = pred_is_zero(p);
    gpr.set_nzcv(last, z, !last, false);
    Ok(())
}

fn while_lane(rn: u64, rm: u64, lane: usize, sf: bool, unsigned: bool, eq: bool) -> bool {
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

fn exec_ld1<M: SveMem>(
    state: &mut SveState,
    gpr: &SveGpr<'_>,
    zt: u8,
    pg: u8,
    rn: u8,
    elem: ElemSize,
    offset: MemOff,
    mem: &mut M,
) -> Result<(), SveError> {
    let vl = state.vl_bytes;
    let nbytes = elem.bytes();
    let lanes = vl / nbytes;
    let addr0 = mem_addr(gpr, rn, offset, elem, vl);
    let pred: Vec<u8> = state.p[(pg as usize) & 15].clone();
    let z = &mut state.z[(zt as usize) & 31];
    for lane in 0..lanes {
        let off = lane * nbytes;
        if lane_active(&pred, lane, elem) {
            let addr = addr0.wrapping_add((lane * nbytes) as u64);
            let mut buf = [0u8; 8];
            mem.read(addr, &mut buf[..nbytes])?;
            for i in 0..nbytes {
                z[off + i] = buf[i];
            }
        } else {
            for i in 0..nbytes {
                z[off + i] = 0;
            }
        }
    }
    Ok(())
}

fn exec_st1<M: SveMem>(
    state: &SveState,
    gpr: &SveGpr<'_>,
    zt: u8,
    pg: u8,
    rn: u8,
    elem: ElemSize,
    offset: MemOff,
    mem: &mut M,
) -> Result<(), SveError> {
    let vl = state.vl_bytes;
    let nbytes = elem.bytes();
    let lanes = vl / nbytes;
    let addr0 = mem_addr(gpr, rn, offset, elem, vl);
    let pred = &state.p[(pg as usize) & 15];
    let z = &state.z[(zt as usize) & 31];
    for lane in 0..lanes {
        if !lane_active(pred, lane, elem) {
            continue;
        }
        let off = lane * nbytes;
        let addr = addr0.wrapping_add((lane * nbytes) as u64);
        mem.write(addr, &z[off..off + nbytes])?;
    }
    Ok(())
}

fn exec_int(
    state: &mut SveState,
    kind: IntBin,
    zd: u8,
    zn: u8,
    zm: u8,
    pg: Option<u8>,
    elem: ElemSize,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let src_n = state.z[(zn as usize) & 31].clone();
    let src_m = state.z[(zm as usize) & 31].clone();
    let pred = pg.map(|p| state.p[(p as usize) & 15].clone());
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        if let Some(ref p) = pred {
            if !lane_active(p, lane, elem) {
                continue;
            }
        }
        let a = read_lane(&src_n, lane, nbytes);
        let b = read_lane(&src_m, lane, nbytes);
        write_lane(dst, lane, nbytes, int_bin(kind, a, b, nbytes));
    }
    Ok(())
}

fn exec_mul_imm(state: &mut SveState, zd: u8, imm: i8, elem: ElemSize) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let k = imm as i64 as u64;
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        let a = read_lane(dst, lane, nbytes);
        write_lane(dst, lane, nbytes, int_bin(IntBin::Mul, a, k, nbytes));
    }
    Ok(())
}

fn exec_fp(
    state: &mut SveState,
    kind: FpBin,
    zd: u8,
    zn: u8,
    zm: u8,
    pg: Option<u8>,
    elem: ElemSize,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let src_n = state.z[(zn as usize) & 31].clone();
    let src_m = state.z[(zm as usize) & 31].clone();
    let pred = pg.map(|p| state.p[(p as usize) & 15].clone());
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        if let Some(ref p) = pred {
            if !lane_active(p, lane, elem) {
                continue;
            }
        }
        let a = read_lane(&src_n, lane, nbytes);
        let b = read_lane(&src_m, lane, nbytes);
        write_lane(dst, lane, nbytes, fp_bin(kind, elem, a, b));
    }
    Ok(())
}

fn exec_fmla(
    state: &mut SveState,
    zd: u8,
    zn: u8,
    zm: u8,
    pg: u8,
    elem: ElemSize,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let src_n = state.z[(zn as usize) & 31].clone();
    let src_m = state.z[(zm as usize) & 31].clone();
    let pred = state.p[(pg as usize) & 15].clone();
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        if !lane_active(&pred, lane, elem) {
            continue;
        }
        let a = read_lane(&src_n, lane, nbytes);
        let b = read_lane(&src_m, lane, nbytes);
        let acc = read_lane(dst, lane, nbytes);
        let prod = fp_bin(FpBin::Mul, elem, a, b);
        write_lane(dst, lane, nbytes, fp_bin(FpBin::Add, elem, acc, prod));
    }
    Ok(())
}

fn exec_sel(
    state: &mut SveState,
    zd: u8,
    pg: u8,
    zn: u8,
    zm: u8,
    elem: ElemSize,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let src_n = state.z[(zn as usize) & 31].clone();
    let src_m = state.z[(zm as usize) & 31].clone();
    let pred = state.p[(pg as usize) & 15].clone();
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        let src = if lane_active(&pred, lane, elem) {
            &src_n
        } else {
            &src_m
        };
        let v = read_lane(src, lane, nbytes);
        write_lane(dst, lane, nbytes, v);
    }
    Ok(())
}

fn exec_dup_gp(
    state: &mut SveState,
    gpr: &SveGpr<'_>,
    zd: u8,
    rn: u8,
    elem: ElemSize,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let val = broadcast_bits(gpr.read(rn, false), nbytes);
    let lanes = state.vl_bytes / nbytes;
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        write_lane(dst, lane, nbytes, val);
    }
    Ok(())
}

fn exec_dup_imm(state: &mut SveState, zd: u8, imm: i16, elem: ElemSize) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let val = broadcast_bits(imm as i64 as u64, nbytes);
    let lanes = state.vl_bytes / nbytes;
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        write_lane(dst, lane, nbytes, val);
    }
    Ok(())
}

fn exec_cpy_gp(
    state: &mut SveState,
    gpr: &SveGpr<'_>,
    zd: u8,
    pg: u8,
    rn: u8,
    elem: ElemSize,
    zeroing: bool,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let val = broadcast_bits(gpr.read(rn, false), nbytes);
    let lanes = state.vl_bytes / nbytes;
    let pred = state.p[(pg as usize) & 15].clone();
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        if lane_active(&pred, lane, elem) {
            write_lane(dst, lane, nbytes, val);
        } else if zeroing {
            write_lane(dst, lane, nbytes, 0);
        }
    }
    Ok(())
}

fn exec_cpy_imm(
    state: &mut SveState,
    zd: u8,
    pg: u8,
    imm: i16,
    elem: ElemSize,
    zeroing: bool,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let val = broadcast_bits(imm as i64 as u64, nbytes);
    let lanes = state.vl_bytes / nbytes;
    let pred = state.p[(pg as usize) & 15].clone();
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        if lane_active(&pred, lane, elem) {
            write_lane(dst, lane, nbytes, val);
        } else if zeroing {
            write_lane(dst, lane, nbytes, 0);
        }
    }
    Ok(())
}

fn exec_index(
    state: &mut SveState,
    gpr: &SveGpr<'_>,
    zd: u8,
    elem: ElemSize,
    start: IndexSrc,
    step: IndexSrc,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let start_v = gpr_index_val(gpr, start, elem);
    let step_v = gpr_index_val(gpr, step, elem);
    let m = lane_mask(nbytes);
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        let v = start_v.wrapping_add(step_v.wrapping_mul(lane as i64)) as u64 & m;
        write_lane(dst, lane, nbytes, v);
    }
    Ok(())
}

fn exec_cmp(
    state: &mut SveState,
    pd: u8,
    pg: u8,
    zn: u8,
    zm: u8,
    elem: ElemSize,
    kind: CmpKind,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let src_n = state.z[(zn as usize) & 31].clone();
    let src_m = state.z[(zm as usize) & 31].clone();
    let gov = state.p[(pg as usize) & 15].clone();
    let p = &mut state.p[(pd as usize) & 15];
    clear_pred(p);
    for lane in 0..lanes {
        let on = if lane_active(&gov, lane, elem) {
            cmp_lanes(
                kind,
                read_lane(&src_n, lane, nbytes),
                read_lane(&src_m, lane, nbytes),
                nbytes,
            )
        } else {
            false
        };
        write_pred_elem(p, lane, elem, on);
    }
    Ok(())
}

fn exec_reduce(
    state: &mut SveState,
    zd: u8,
    pg: u8,
    zn: u8,
    elem: ElemSize,
    kind: ReduceKind,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let pred = state.p[(pg as usize) & 15].clone();
    let src = state.z[(zn as usize) & 31].clone();
    let mut values: Vec<u64> = Vec::new();
    for lane in 0..lanes {
        if lane_active(&pred, lane, elem) {
            values.push(read_lane(&src, lane, nbytes));
        }
    }
    let out = if values.is_empty() {
        reduce_identity(kind, elem, nbytes)
    } else if matches!(kind, ReduceKind::SAdd | ReduceKind::UAdd) {
        let mut acc: i128 = 0;
        for &v in &values {
            if matches!(kind, ReduceKind::SAdd) {
                acc = acc.wrapping_add(sign_ext_lane(v, nbytes) as i128);
            } else {
                acc = acc.wrapping_add(v as i128);
            }
        }
        acc as u64
    } else {
        let mut acc = values[0];
        for &v in &values[1..] {
            acc = match kind {
                ReduceKind::SMax => int_bin(IntBin::Smax, acc, v, nbytes),
                ReduceKind::UMax => int_bin(IntBin::Umax, acc, v, nbytes),
                ReduceKind::SMin => int_bin(IntBin::Smin, acc, v, nbytes),
                ReduceKind::UMin => int_bin(IntBin::Umin, acc, v, nbytes),
                ReduceKind::FAdd => fp_bin(FpBin::Add, elem, acc, v),
                ReduceKind::FMax => {
                    if fp_cmp_gt(elem, v, acc) {
                        v
                    } else {
                        acc
                    }
                }
                ReduceKind::FMin => {
                    if fp_cmp_gt(elem, acc, v) {
                        v
                    } else {
                        acc
                    }
                }
                ReduceKind::SAdd | ReduceKind::UAdd => acc,
            };
        }
        acc
    };
    let dst = &mut state.z[(zd as usize) & 31];
    for b in dst.iter_mut() {
        *b = 0;
    }
    // Scalar result in the low bytes of Zd (and the overlapping Vd).
    let width = match elem {
        ElemSize::D => 8,
        ElemSize::S => 4,
        ElemSize::H => 2,
        ElemSize::B => 1,
    };
    let width = if matches!(kind, ReduceKind::SAdd | ReduceKind::UAdd) {
        8
    } else {
        width.max(4).min(8)
    };
    write_lane(dst, 0, width, out);
    Ok(())
}

fn reduce_identity(kind: ReduceKind, elem: ElemSize, nbytes: usize) -> u64 {
    match kind {
        ReduceKind::SAdd | ReduceKind::UAdd | ReduceKind::FAdd => 0,
        ReduceKind::SMax => match nbytes {
            1 => i8::MIN as u8 as u64,
            2 => i16::MIN as u16 as u64,
            4 => i32::MIN as u32 as u64,
            _ => i64::MIN as u64,
        },
        ReduceKind::UMax => 0,
        ReduceKind::SMin => match nbytes {
            1 => i8::MAX as u8 as u64,
            2 => i16::MAX as u16 as u64,
            4 => i32::MAX as u32 as u64,
            _ => i64::MAX as u64,
        },
        ReduceKind::UMin => lane_mask(nbytes),
        ReduceKind::FMax => match elem {
            ElemSize::H => 0xfc00,
            ElemSize::S => 0xff80_0000,
            ElemSize::D => 0xfff0_0000_0000_0000,
            ElemSize::B => 0,
        },
        ReduceKind::FMin => match elem {
            ElemSize::H => 0x7c00,
            ElemSize::S => 0x7f80_0000,
            ElemSize::D => 0x7ff0_0000_0000_0000,
            ElemSize::B => 0,
        },
    }
}

fn fp_cmp_gt(elem: ElemSize, a: u64, b: u64) -> bool {
    match elem {
        ElemSize::H => f16_to_f32(a as u16) > f16_to_f32(b as u16),
        ElemSize::S => f32::from_bits(a as u32) > f32::from_bits(b as u32),
        ElemSize::D => f64::from_bits(a) > f64::from_bits(b),
        ElemSize::B => a > b,
    }
}

fn exec_ptest(
    state: &mut SveState,
    gpr: &mut SveGpr<'_>,
    pg: u8,
    pn: u8,
) -> Result<(), SveError> {
    let mask = state.p[(pg as usize) & 15].clone();
    let pred = state.p[(pn as usize) & 15].clone();
    let pl = state.vl_bytes;
    let mut first = None;
    let mut last = None;
    let mut any_both = false;
    for bit_i in 0..pl {
        if !p_bit(&mask, bit_i) {
            continue;
        }
        if first.is_none() {
            first = Some(bit_i);
        }
        last = Some(bit_i);
        if p_bit(&pred, bit_i) {
            any_both = true;
        }
    }
    let n = first.map(|i| p_bit(&pred, i)).unwrap_or(false);
    let z = !any_both;
    let c = match last {
        Some(i) => !p_bit(&pred, i),
        None => true,
    };
    gpr.set_nzcv(n, z, c, false);
    Ok(())
}

fn exec_cntp(
    state: &mut SveState,
    gpr: &mut SveGpr<'_>,
    rd: u8,
    pg: u8,
    pn: u8,
    elem: ElemSize,
) -> Result<(), SveError> {
    let lanes = state.vl_bytes / elem.bytes();
    let gov = state.p[(pg as usize) & 15].clone();
    let src = state.p[(pn as usize) & 15].clone();
    let mut count = 0u64;
    for lane in 0..lanes {
        if lane_active(&gov, lane, elem) && lane_active(&src, lane, elem) {
            count += 1;
        }
    }
    gpr.write(rd, false, count);
    Ok(())
}

fn exec_dup_elem(
    state: &mut SveState,
    zd: u8,
    zn: u8,
    elem: ElemSize,
    index: u8,
) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let src = state.z[(zn as usize) & 31].clone();
    let idx = index as usize;
    let val = if idx < lanes {
        read_lane(&src, idx, nbytes)
    } else {
        0
    };
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        write_lane(dst, lane, nbytes, val);
    }
    Ok(())
}

fn exec_dupm(state: &mut SveState, zd: u8, imm: u64, elem: ElemSize) -> Result<(), SveError> {
    let nbytes = elem.bytes();
    let lanes = state.vl_bytes / nbytes;
    let val = imm & lane_mask(nbytes);
    let dst = &mut state.z[(zd as usize) & 31];
    for lane in 0..lanes {
        write_lane(dst, lane, nbytes, val);
    }
    Ok(())
}

fn exec_pred_logic(
    state: &mut SveState,
    kind: PredLog,
    pd: u8,
    pg: u8,
    pn: u8,
    pm: u8,
) -> Result<(), SveError> {
    let pb = pred_bytes(state.vl_bytes);
    let g = state.p[(pg as usize) & 15].clone();
    let n = state.p[(pn as usize) & 15].clone();
    let m = state.p[(pm as usize) & 15].clone();
    let d = &mut state.p[(pd as usize) & 15];
    for i in 0..pb {
        let gv = g.get(i).copied().unwrap_or(0);
        let nv = n.get(i).copied().unwrap_or(0);
        let mv = m.get(i).copied().unwrap_or(0);
        let raw = match kind {
            PredLog::And => nv & mv,
            PredLog::Orr => nv | mv,
            PredLog::Eor => nv ^ mv,
            PredLog::Not => !nv,
            PredLog::Andn => nv & !mv,
        };
        d[i] = raw & gv;
    }
    Ok(())
}

fn name_sve(word: u32) -> &'static str {
    if let Some(n) = name_sve_mem(word) {
        return n;
    }
    if !is_sve_dp(word) {
        // Gather/scatter and other non-DP SVE spaces that did not match a
        // more specific mnemonic above still name the class, never bare "sve".
        return "sve-mem";
    }
    name_sve_dp(word)
}

fn name_sve_mem(word: u32) -> Option<&'static str> {
    let op0 = (word >> 25) & 0x7f;
    if !matches!(op0, 0x42 | 0x52 | 0x62 | 0x72) {
        return None;
    }
    let form = bits(word, 15, 13);
    let dtype = bits(word, 24, 21);
    if op0 == 0x42 || op0 == 0x62 {
        if form == 0b110 || bits(word, 23, 21) != 0 && bits(word, 13, 13) == 0 {
            return Some(name_gather(word, op0 == 0x62));
        }
        if (word & 0xffe0_e000) == 0x8540_c000 {
            return Some("ld1rw");
        }
        if (word & 0xffc0_e000) == 0x85c0_0000 {
            return Some("prfb");
        }
        return Some(if op0 == 0x62 { "st1-scatter" } else { "ld1-gather" });
    }
    if form == 0b011 {
        return Some(if op0 == 0x52 { "ldff1w" } else { "stnt1" });
    }
    if form == 0b111 && op0 == 0x52 {
        return Some(name_ld_n(dtype));
    }
    if form == 0b110 {
        return Some(if op0 == 0x52 { "ld1-gather" } else { "st1-scatter" });
    }
    Some(name_ldst_dtype(op0 == 0x52, dtype))
}

fn name_ld_n(dtype: u32) -> &'static str {
    match dtype {
        0b0000 | 0b0010 => "ld2b",
        0b0100 | 0b0110 => "ld2h",
        0b1000 | 0b1010 => "ld2w",
        0b1100 | 0b1110 => "ld2d",
        _ => "ld2w",
    }
}

fn name_gather(word: u32, store: bool) -> &'static str {
    let dtype = bits(word, 24, 21);
    if store {
        match dtype {
            0b0000 | 0b0001 => "st1b",
            0b0100 | 0b0101 => "st1h",
            0b1000 | 0b1010 => "st1w",
            _ => "st1d",
        }
    } else {
        match dtype {
            0b0000 => "ld1b",
            0b0101 => "ld1h",
            0b1010 => "ld1w",
            0b1111 => "ld1d",
            _ => "ld1w",
        }
    }
}

fn name_ldst_dtype(load: bool, dtype: u32) -> &'static str {
    if load {
        match dtype {
            0b0000 => "ld1b",
            0b0001 | 0b0010 | 0b0011 => "ld1sb",
            0b0101 => "ld1h",
            0b0110 | 0b0111 => "ld1sh",
            0b1010 => "ld1w",
            0b1011 => "ld1sw",
            0b1111 => "ld1d",
            _ => "ld1",
        }
    } else {
        match dtype {
            0b0000 => "st1b",
            0b0101 => "st1h",
            0b1010 => "st1w",
            0b1111 => "st1d",
            _ => "st1",
        }
    }
}

fn name_sve_dp(word: u32) -> &'static str {
    let top = bits(word, 31, 24);
    if top == 0x65 {
        return name_sve_fp(word);
    }
    if top == 0x25 {
        if word & 0xff3f_fc10 == 0x2518_e400 {
            return "pfalse";
        }
        if bits(word, 15, 10) == 0b111000 && bits(word, 21, 16) == 0b010000 {
            return "ptrues";
        }
        // PTEST: 01 010000 11 Pg … — Pg is variable, so mask bits 15:14 only.
        if bits(word, 23, 22) == 0b01
            && bits(word, 21, 16) == 0b010000
            && bits(word, 15, 14) == 0b11
            && !bit(word, 9)
            && !bit(word, 4)
            && bits(word, 3, 0) == 0
        {
            return "ptest";
        }
        if bits(word, 21, 16) == 0b100000 && bits(word, 15, 14) == 0b10 {
            return "cntp";
        }
        if bits(word, 15, 10) == 0b110000 && bits(word, 21, 16) == 0b011000 {
            return "pfirst";
        }
        if bits(word, 15, 13) == 0b110 && bits(word, 21, 17) == 0b01100 {
            return "pnext";
        }
        if bits(word, 15, 10) == 0b010000 && bits(word, 21, 16) == 0 {
            return "brka";
        }
        if bits(word, 23, 22) == 0b01 && bits(word, 15, 14) == 0b01 {
            return "ands";
        }
        if bits(word, 23, 22) == 0b11 && bits(word, 15, 14) == 0b01 {
            return "orrs";
        }
        if bits(word, 23, 22) == 0b10 && bit(word, 4) && bits(word, 15, 14) == 0b01 {
            return "orn";
        }
        if bits(word, 15, 14) == 0b10 {
            return "while";
        }
        return "sve-pred";
    }
    if top == 0x24 {
        return "cmp";
    }
    if top == 0x05 {
        return name_sve_05(word);
    }
    if top == 0x04 {
        return name_sve_04(word);
    }
    "sve-dp"
}

fn name_sve_fp(word: u32) -> &'static str {
    if bit(word, 21) {
        return match bits(word, 15, 13) {
            0b001 => "fmls",
            0b010 => "fnmla",
            0b011 => "fnmls",
            _ if bits(word, 15, 13) == 0 && bits(word, 20, 16) != 0 => "fmla",
            _ => "fmad",
        };
    }
    if bits(word, 15, 13) == 0b001 {
        return match bits(word, 20, 16) {
            0b00000 => "faddv",
            0b00100 | 0b00110 => "fmaxv",
            0b00101 | 0b00111 => "fminv",
            _ => "sve-fp-reduce",
        };
    }
    if bits(word, 15, 13) == 0b100 {
        return match bits(word, 20, 16) {
            0b00011 => "fmin",
            0b00100 => "fmax",
            0b00101 => "fminnm",
            0b00110 => "fmaxnm",
            0b00111 => "fabd",
            0b01100 => "fscale",
            0b01101 => "fdiv",
            0b01110 => "fmulx",
            _ => "sve-fp",
        };
    }
    "sve-fp"
}

fn name_sve_05(word: u32) -> &'static str {
    let opc = bits(word, 20, 16);
    let op2 = bits(word, 15, 10);
    if word & 0xfff0_0000 == 0x05c0_0000 {
        return "dupm";
    }
    if !bit(word, 23) && bit(word, 21) && bits(word, 15, 10) == 0b001000 {
        return "dup";
    }
    if bit(word, 21) && opc == 0b00001 && bits(word, 15, 13) == 0b100 {
        return "compact";
    }
    if op2 == 0b011000 {
        return "zip1";
    }
    if op2 == 0b011001 {
        return "zip2";
    }
    if op2 == 0b011010 {
        return "uzp1";
    }
    if op2 == 0b011011 {
        return "uzp2";
    }
    if op2 == 0b011100 {
        return "trn1";
    }
    if op2 == 0b011101 {
        return "trn2";
    }
    if op2 == 0b001100 {
        return "tbl";
    }
    if bit(word, 21) && op2 == 0b001110 {
        return match opc {
            0 => "dup",
            0b10000 => "sunpklo",
            0b10001 => "sunpkhi",
            0b10010 => "uunpklo",
            0b10011 => "uunpkhi",
            0b11000 => "rev",
            _ => "sve-perm",
        };
    }
    if bit(word, 21) && opc == 0 && bits(word, 15, 13) == 0b101 {
        return "lasta";
    }
    if bits(word, 15, 14) == 0b11 {
        return "sel";
    }
    "sve-perm"
}

fn name_sve_04(word: u32) -> &'static str {
    if bits(word, 15, 10) == 0b101111 {
        return "movprfx";
    }
    if !bit(word, 21) {
        let opc = bits(word, 20, 16);
        let hi = bits(word, 15, 13);
        if hi == 0b001 {
            return match opc {
                0b00000 => "saddv",
                0b00001 => "uaddv",
                0b01000 => "smaxv",
                0b01001 => "umaxv",
                0b01010 => "sminv",
                0b01011 => "uminv",
                _ => "sve-reduce",
            };
        }
        if hi == 0b100 {
            return match opc {
                0b10000 => "asr",
                0b10001 => "lsr",
                0b10011 => "lsl",
                _ => "sve-shift",
            };
        }
        if hi == 0 {
            return match opc {
                0b00000 => "add",
                0b00001 => "sub",
                0b01000 => "smax",
                0b01001 => "umax",
                0b01010 => "smin",
                0b01011 => "umin",
                0b01100 => "sabd",
                0b01101 => "uabd",
                0b10000 => "mul",
                0b10001 => "smulh",
                0b10010 => "umulh",
                _ => "sve-int",
            };
        }
        if hi == 0b010 {
            return "mla";
        }
        if hi == 0b110 {
            return "mad";
        }
        return "sve-int";
    }
    "sve-int"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mem {
        m: HashMap<u64, u8>,
    }

    impl Mem {
        fn new() -> Self {
            Self { m: HashMap::new() }
        }
        fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), SveError> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.m.get(&(addr + i as u64)).copied().unwrap_or(0);
            }
            Ok(())
        }
        fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), SveError> {
            for (i, b) in buf.iter().enumerate() {
                self.m.insert(addr + i as u64, *b);
            }
            Ok(())
        }
        fn put_u32(&mut self, addr: u64, v: u32) {
            let b = v.to_le_bytes();
            for (i, x) in b.iter().enumerate() {
                self.m.insert(addr + i as u64, *x);
            }
        }
        fn get_u32(&self, addr: u64) -> u32 {
            let mut b = [0u8; 4];
            for i in 0..4 {
                b[i] = self.m.get(&(addr + i as u64)).copied().unwrap_or(0);
            }
            u32::from_le_bytes(b)
        }
    }

    impl SveMem for Mem {
        fn read(&mut self, addr: u64, dst: &mut [u8]) -> Result<(), SveError> {
            Mem::read(self, addr, dst)
        }
        fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), SveError> {
            Mem::write(self, addr, src)
        }
    }

    fn gpr() -> ([u64; 31], u64, u8) {
        ([0; 31], 0, 0)
    }

    fn run(state: &mut SveState, x: &mut [u64; 31], sp: &mut u64, nzcv: &mut u8, word: u32, mem: &mut Mem) {
        let op = try_decode(word)
            .expect("SVE word")
            .unwrap_or_else(|e| panic!("unmodelled {}", e));
        let mut g = SveGpr { x, sp, nzcv };
        execute(state, &mut g, op, mem).expect("execute");
    }

    fn decode_ok(word: u32) -> SveOp {
        try_decode(word)
            .expect("SVE")
            .unwrap_or_else(|e| panic!("unmodelled {}", e))
    }

    #[test]
    fn decode_ptrue_p0_b() {
        // ptrue p0.b
        let op = decode_ok(0x2518e3e0);
        assert_eq!(
            op,
            SveOp::Ptrue {
                pd: 0,
                elem: ElemSize::B,
                pattern: 0x1f
            }
        );
    }

    #[test]
    fn decode_ptrue_patterns() {
        assert!(matches!(
            decode_ok(0x2518e021),
            SveOp::Ptrue {
                pd: 1,
                elem: ElemSize::B,
                pattern: 1
            }
        ));
        assert!(matches!(
            decode_ok(0x2598e3e0),
            SveOp::Ptrue {
                pd: 0,
                elem: ElemSize::S,
                pattern: 0x1f
            }
        ));
        assert!(matches!(
            decode_ok(0x2518e00a),
            SveOp::Ptrue { pattern: 0, .. }
        ));
        assert!(matches!(
            decode_ok(0x2518e3ab),
            SveOp::Ptrue { pattern: 0x1d, .. }
        ));
        assert!(matches!(
            decode_ok(0x2518e3cc),
            SveOp::Ptrue { pattern: 0x1e, .. }
        ));
        assert!(matches!(
            decode_ok(0x2518e1a9),
            SveOp::Ptrue { pattern: 0x0d, .. }
        ));
    }

    #[test]
    fn execute_ptrue_all_b_vl128() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e3e0, &mut mem);
        assert_eq!(st.p_bytes(0), &[0xff, 0xff]);
    }

    #[test]
    fn execute_ptrue_vl1_s() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        // ptrue p1.b, vl1 is 2518e021; ptrue p0.s, vl1 = size=S pattern=1 pd=0
        // 2598e000 | (1<<5) = 2598e020
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e020, &mut mem);
        // first 32-bit lane: 4 predicate bits set
        assert_eq!(st.p_bytes(0)[0] & 0x0f, 0x0f);
        assert_eq!(st.p_bytes(0)[0] & 0xf0, 0);
        assert_eq!(st.p_bytes(0)[1], 0);
    }

    #[test]
    fn ptrue_vl256_on_vl128_is_empty() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        // ptrue p9.b, vl256
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e1a9, &mut mem);
        assert_eq!(st.p_bytes(9), &[0, 0]);
    }

    #[test]
    fn decode_whilelt() {
        // whilelt p0.s, x0, x1
        let op = decode_ok(0x25a11400);
        assert!(matches!(
            op,
            SveOp::While {
                pd: 0,
                elem: ElemSize::S,
                rn: 0,
                rm: 1,
                sf: true,
                unsigned: false,
                eq: false
            }
        ));
        let lo = decode_ok(0x25a30c41);
        assert!(matches!(
            lo,
            SveOp::While {
                unsigned: true,
                sf: false,
                pd: 1,
                rn: 2,
                rm: 3,
                ..
            }
        ));
    }

    #[test]
    fn execute_whilelt_s() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = 0;
        x[1] = 3;
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25a11400, &mut mem);
        // 4 S lanes, first 3 active → bits 0..11 set
        assert_eq!(st.p_bytes(0), &[0xff, 0x0f]);
        // last lane inactive → N=0, Z=0, C=1
        assert_eq!(nzcv & 0x8, 0);
        assert_eq!(nzcv & 0x4, 0);
        assert_ne!(nzcv & 0x2, 0);
    }

    #[test]
    fn decode_add_z0_s() {
        // add z0.s, z0.s, z1.s
        let op = decode_ok(0x04a10000);
        assert!(matches!(
            op,
            SveOp::IntArith {
                kind: IntBin::Add,
                zd: 0,
                zn: 0,
                zm: 1,
                pg: None,
                elem: ElemSize::S
            }
        ));
        // add z0.s, p0/m, z0.s, z1.s
        let p = decode_ok(0x04800020);
        assert!(matches!(
            p,
            SveOp::IntArith {
                kind: IntBin::Add,
                pg: Some(0),
                zm: 1,
                ..
            }
        ));
    }

    #[test]
    fn execute_add_unpredicated() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 0, 4, 2);
        write_lane(st.z_bytes_mut(0), 1, 4, 10);
        write_lane(st.z_bytes_mut(1), 0, 4, 5);
        write_lane(st.z_bytes_mut(1), 1, 4, 7);
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04a10000, &mut mem);
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 7);
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 17);
    }

    #[test]
    fn execute_predicated_add_merging() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 0, 4, 1);
        write_lane(st.z_bytes_mut(0), 1, 4, 2);
        write_lane(st.z_bytes_mut(1), 0, 4, 10);
        write_lane(st.z_bytes_mut(1), 1, 4, 20);
        // p0.s vl1: only lane 0
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e020, &mut mem);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04800020, &mut mem);
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 11);
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 2);
    }

    #[test]
    fn execute_ld1_st1_contiguous() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = 0x1000;
        let mut mem = Mem::new();
        mem.put_u32(0x1000, 1);
        mem.put_u32(0x1004, 2);
        mem.put_u32(0x1008, 3);
        mem.put_u32(0x100c, 4);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e3e0, &mut mem); // ptrue p0.s
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0xa540a000, &mut mem); // ld1w z0.s, p0/z, [x0]
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 1);
        assert_eq!(read_lane(st.z_bytes(0), 3, 4), 4);
        x[2] = 0x2000;
        // st1w z2 encoded as e540e842 is z2 p2 [x2]; store z0 to [x0] is e540e000? st1w z0 p0 [x0]
        // st1w {z0.s}, p0, [x0] : dtype s, zt=0, pg=0, rn=0 → e540e000
        x[0] = 0x2000;
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0xe540e000, &mut mem);
        assert_eq!(mem.get_u32(0x2000), 1);
        assert_eq!(mem.get_u32(0x200c), 4);
    }

    #[test]
    fn execute_index_incw_cntw() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        // index z0.s, #0, #1
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04a14000, &mut mem);
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 0);
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 1);
        assert_eq!(read_lane(st.z_bytes(0), 3, 4), 3);
        // cntw x0
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04a0e3e0, &mut mem);
        assert_eq!(x[0], 4);
        x[0] = 10;
        // incw x0
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04b0e3e0, &mut mem);
        assert_eq!(x[0], 14);
    }

    #[test]
    fn execute_addvl_rdvl() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = 100;
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04205020, &mut mem); // addvl x0, x0, #1
        assert_eq!(x[0], 116);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04bf5020, &mut mem); // rdvl x0, #1
        assert_eq!(x[0], 16);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04605020, &mut mem); // addpl x0, x0, #1
        assert_eq!(x[0], 18); // PL = 16/8 = 2
    }

    #[test]
    fn execute_cmp_sel() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 0, 4, 1);
        write_lane(st.z_bytes_mut(0), 1, 4, 5);
        write_lane(st.z_bytes_mut(1), 0, 4, 1);
        write_lane(st.z_bytes_mut(1), 1, 4, 9);
        write_lane(st.z_bytes_mut(2), 0, 4, 100);
        write_lane(st.z_bytes_mut(2), 1, 4, 200);
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e3e0, &mut mem); // ptrue p0.s
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2481a000, &mut mem); // cmpeq p0.s, p0/z, z0.s, z1.s
        assert!(lane_active(st.p_bytes(0), 0, ElemSize::S));
        assert!(!lane_active(st.p_bytes(0), 1, ElemSize::S));
        // sel z0.s, p0, z1.s, z2.s — wait current p0 is the cmp result
        // Rebuild: ptrue, then sel with that predicate of ones... use ptrue p0 then
        // sel z3.s, p0, z1.s, z2.s after restoring p0 to all-true.
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e3e0, &mut mem);
        // sel z0.s, p0, z1.s, z2.s = 05a2c020 with zm=2 zn=1 zd=0
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x05a2c020, &mut mem);
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 1);
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 9);
    }

    #[test]
    fn execute_uaddv() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 0, 4, 1);
        write_lane(st.z_bytes_mut(0), 1, 4, 2);
        write_lane(st.z_bytes_mut(0), 2, 4, 3);
        write_lane(st.z_bytes_mut(0), 3, 4, 4);
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e3e0, &mut mem);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04812000, &mut mem); // uaddv d0, p0, z0.s
        assert_eq!(read_lane(st.z_bytes(0), 0, 8), 10);
        assert_eq!(read_lane(st.z_bytes(0), 1, 8), 0);
    }

    #[test]
    fn execute_pred_logic() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e3e0, &mut mem); // ptrue p0.b
        // ptrue p1.b, vl1
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e021, &mut mem);
        // ptrue p2.b, vl2
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e042, &mut mem);
        // and p0.b, p0/z, p1.b, p2.b → only bit 0
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25024020, &mut mem);
        assert_eq!(st.p_bytes(0)[0] & 1, 1);
        assert_eq!(st.p_bytes(0)[0] & 2, 0);
        // not p0.b, p0/z, p1.b — restore p0 all-true first
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e3e0, &mut mem);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25004220, &mut mem);
        assert_eq!(st.p_bytes(0)[0] & 1, 0);
        assert_ne!(st.p_bytes(0)[0] & 2, 0);
    }

    #[test]
    fn execute_fp_fadd_fmla() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 0, 4, 1.0f32.to_bits() as u64);
        write_lane(st.z_bytes_mut(1), 0, 4, 2.0f32.to_bits() as u64);
        write_lane(st.z_bytes_mut(2), 0, 4, 3.0f32.to_bits() as u64);
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e3e0, &mut mem);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x65808020, &mut mem); // fadd z0.s, p0/m, z0.s, z1.s
        let s = f32::from_bits(read_lane(st.z_bytes(0), 0, 4) as u32);
        assert!((s - 3.0).abs() < 1e-6);
        // fmla z0.s, p0/m, z1.s, z2.s → 3 + 2*3 = 9
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x65a20020, &mut mem);
        let s = f32::from_bits(read_lane(st.z_bytes(0), 0, 4) as u32);
        assert!((s - 9.0).abs() < 1e-6);
    }

    #[test]
    fn execute_dup_mov() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = 0x1111_2222;
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x05a03800, &mut mem); // mov z0.s, w0
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 0x1111_2222);
        assert_eq!(read_lane(st.z_bytes(0), 3, 4), 0x1111_2222);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25b8c020, &mut mem); // mov z0.s, #1
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 1);
    }

    #[test]
    fn dup_from_gp_d_is_not_dupm() {
        // mov z1.d, x2  → 05e03841. Bits 23:22 are 11 like DUPM, but bit 21 is set.
        assert!(matches!(
            try_decode(0x05e03841),
            Some(Ok(SveOp::DupGp {
                zd: 1,
                rn: 2,
                elem: ElemSize::D
            }))
        ));
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[2] = 4;
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x05e03841, &mut mem);
        assert_eq!(read_lane(st.z_bytes(1), 0, 8), 4);
        assert_eq!(read_lane(st.z_bytes(1), 1, 8), 4);
    }

    #[test]
    fn count_gt_cmpgt_cntp_sequence() {
        // Minimal body of compiler sve_count_gt: cmpgt then cntp under the same pg.
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        write_lane(st.z_bytes_mut(0), 0, 8, 5);
        write_lane(st.z_bytes_mut(0), 1, 8, 6);
        x[1] = 2;
        x[2] = 4;
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x05e03841, &mut mem); // mov z1.d, x2
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25e11fe0, &mut mem); // whilelo p0.d, xzr, x1
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x24c18011, &mut mem); // cmpgt p1.d, p0/z, z0.d, z1.d
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25e08022, &mut mem); // cntp x2, p0, p1.d
        assert_eq!(x[2], 2);
    }

    #[test]
    fn decode_ld1_st1_forms() {
        assert!(matches!(
            decode_ok(0xa400a000),
            SveOp::Ld1 {
                zt: 0,
                elem: ElemSize::B,
                offset: MemOff::ImmVl(0),
                ..
            }
        ));
        assert!(matches!(
            decode_ok(0xa5414000),
            SveOp::Ld1 {
                elem: ElemSize::S,
                offset: MemOff::Scalar(1),
                ..
            }
        ));
        assert!(matches!(
            decode_ok(0xa541a000),
            SveOp::Ld1 {
                offset: MemOff::ImmVl(1),
                ..
            }
        ));
        assert!(matches!(
            decode_ok(0xe540e000),
            SveOp::St1 {
                elem: ElemSize::S,
                offset: MemOff::ImmVl(0),
                ..
            }
        ));
    }

    #[test]
    fn unmodelled_compact_names_instruction() {
        match try_decode(0x05a18020) {
            Some(Err(e)) => {
                assert_eq!(e.instruction(), Some("compact"));
                assert_eq!(format!("{e}"), "unmodelled SVE instruction compact");
            }
            other => panic!("expected named compact, got {other:?}"),
        }
    }

    #[test]
    fn unmodelled_ld2w_names_instruction() {
        match try_decode(0xa520e000) {
            Some(Err(SveError::Unmodelled { instruction })) => {
                assert_eq!(instruction, "ld2w");
            }
            other => panic!("expected named ld2w, got {other:?}"),
        }
    }

    #[test]
    fn not_sve_returns_none() {
        // add x0, x0, x1
        assert!(try_decode(0x8B010000).is_none());
        assert!(!is_sve(0x8B010000));
        // ret
        assert!(try_decode(0xD65F03C0).is_none());
        assert!(is_sve(0x2518e3e0));
        assert_eq!(pred_count(0x1f, 16, 4), 4);
        let mut st = SveState::default();
        st.clear();
        assert_eq!(st.z_bytes(0)[0], 0);
    }

    #[test]
    fn vl_256_ptrue_all() {
        let mut st = SveState::with_vl(32).expect("vl");
        assert_eq!(st.vl_bytes(), 32);
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e3e0, &mut mem);
        assert_eq!(st.p_bytes(0), &[0xff, 0xff, 0xff, 0xff]);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04a0e3e0, &mut mem); // cntw
        assert_eq!(x[0], 8);
    }

    #[test]
    fn execute_saddv_negative() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 0, 4, (-2i32) as u32 as u64);
        write_lane(st.z_bytes_mut(0), 1, 4, 5);
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e3e0, &mut mem);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04802000, &mut mem); // saddv
        assert_eq!(read_lane(st.z_bytes(0), 0, 8) as i64, 3);
    }

    #[test]
    fn execute_ld1_zeroing_inactive() {
        let mut st = SveState::new();
        write_lane(st.z_bytes_mut(0), 1, 4, 0xdead);
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = 0x40;
        let mut mem = Mem::new();
        mem.put_u32(0x40, 9);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2598e020, &mut mem); // ptrue p0.s, vl1
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0xa540a000, &mut mem);
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 9);
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 0);
    }

    #[test]
    fn decode_fmla_and_index_reg() {
        assert!(matches!(
            decode_ok(0x65a20020),
            SveOp::Fmla {
                zd: 0,
                zn: 1,
                zm: 2,
                pg: 0,
                elem: ElemSize::S
            }
        ));
        assert!(matches!(
            decode_ok(0x04a14c00),
            SveOp::Index {
                start: IndexSrc::Reg(0),
                step: IndexSrc::Reg(1),
                ..
            }
        ));
    }

    #[test]
    fn invalid_vl_rejected() {
        assert!(SveState::with_vl(8).is_err());
        assert!(SveState::with_vl(17).is_err());
        assert!(SveState::with_vl(512).is_err());
        let mut st = SveState::new();
        st.p_bytes_mut(0)[0] = 0x01;
        assert_eq!(st.p_bytes(0)[0], 0x01);
    }

    #[test]
    fn callback_mem_ld1() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = 0x80;
        let mut store: HashMap<u64, u8> = HashMap::new();
        store.insert(0x80, 0x11);
        store.insert(0x81, 0x22);
        store.insert(0x82, 0x33);
        store.insert(0x83, 0x44);
        let mut mem = CallbackMem {
            read: |addr: u64, dst: &mut [u8]| {
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = store.get(&(addr + i as u64)).copied().unwrap_or(0);
                }
                Ok(())
            },
            write: |_addr: u64, _src: &[u8]| Ok(()),
        };
        let mut g = SveGpr {
            x: &mut x,
            sp: &mut sp,
            nzcv: &mut nzcv,
        };
        execute(&mut st, &mut g, decode_ok(0x2598e3e0), &mut mem).expect("ptrue");
        execute(&mut st, &mut g, decode_ok(0xa540a000), &mut mem).expect("ld1");
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 0x4433_2211);
    }

    #[test]
    fn whilelo_unsigned_wrap() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        x[0] = u32::MAX as u64;
        x[1] = 2;
        let mut mem = Mem::new();
        // whilelo p0.s, w0, w1  → 25a10c00 (sf=0, U=1, rn=0, rm=1, size=S)
        // assembled whilelo p0.s, x0, x1 = 25a11c00 (sf=1)
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25a10c00, &mut mem);
        // unsigned: MAX + 0 < 2 is false. Empty predicate, Z=1
        assert!(pred_is_zero(st.p_bytes(0)));
        assert_ne!(nzcv & 0x4, 0);
    }

    #[test]
    fn ptest_sets_nzcv_and_names() {
        assert!(matches!(
            try_decode(0x2550c440),
            Some(Ok(SveOp::Ptest { pg: 1, pn: 2 }))
        ));
        assert_eq!(name_sve(0x2550c440), "ptest");
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        // ptrue p1.b ; whilelo into p2 then ptest p1, p2
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e3e1, &mut mem); // ptrue p1.b
        // Empty p2 → Z=1, C=1, N=0, V=0
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2550c440, &mut mem); // ptest p1, p2
        assert_eq!(nzcv & 0x8, 0, "N");
        assert_ne!(nzcv & 0x4, 0, "Z");
        assert_ne!(nzcv & 0x2, 0, "C");
        assert_eq!(nzcv & 0x1, 0, "V");
    }

    #[test]
    fn predicate_mov_via_orr_and_cntp() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        x[1] = 2; // whilelo against 2 elements
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25e11fe2, &mut mem); // whilelo p2.d, xzr, x1
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25824840, &mut mem); // mov p0.b, p2.b
        assert!(!pred_is_zero(st.p_bytes(0)));
        assert_eq!(
            try_decode(0x25e08022),
            Some(Ok(SveOp::Cntp {
                rd: 2,
                pg: 0,
                pn: 1,
                elem: ElemSize::D
            }))
        );
        // cntp with empty pn under pg → 0
        clear_pred(&mut st.p[1]);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x25e08022, &mut mem);
        assert_eq!(x[2], 0);
    }

    #[test]
    fn smax_smaxv_dupm_and_faddv_decode() {
        assert!(matches!(
            try_decode(0x04880020),
            Some(Ok(SveOp::IntArith {
                kind: IntBin::Smax,
                ..
            }))
        ));
        assert!(matches!(
            try_decode(0x04882000),
            Some(Ok(SveOp::Reduce {
                kind: ReduceKind::SMax,
                ..
            }))
        ));
        assert!(matches!(
            try_decode(0x65c02000),
            Some(Ok(SveOp::Reduce {
                kind: ReduceKind::FAdd,
                ..
            }))
        ));
        assert!(matches!(
            try_decode(0x05c00800),
            Some(Ok(SveOp::Dupm {
                imm: 0x8000_0000,
                elem: ElemSize::S,
                ..
            }))
        ));
        assert!(matches!(
            try_decode(0x05242000),
            Some(Ok(SveOp::DupElem {
                elem: ElemSize::S,
                index: 0,
                ..
            }))
        ));
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x05c00800, &mut mem);
        assert_eq!(read_lane(st.z_bytes(0), 0, 4), 0x8000_0000);
        assert_eq!(read_lane(st.z_bytes(0), 1, 4), 0x8000_0000);
    }

    #[test]
    fn uaddv_sums_active_lanes() {
        let mut st = SveState::new();
        let (mut x, mut sp, mut nzcv) = gpr();
        let mut mem = Mem::new();
        write_lane(st.z_bytes_mut(0), 0, 8, 10);
        write_lane(st.z_bytes_mut(0), 1, 8, 20);
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x2518e3e0, &mut mem); // ptrue p0.b
        run(&mut st, &mut x, &mut sp, &mut nzcv, 0x04c12000, &mut mem); // uaddv d0, p0, z0.d
        assert_eq!(read_lane(st.z_bytes(0), 0, 8), 30);
    }
}
