//! x87 stack model for the x86-64 emulator.
//!
//! Eight physical registers `st0..st7` as a TOP-relative stack. Usual
//! arithmetic uses host `f64` (IEEE-754 binary64) with the control-word
//! rounding bits stored and applied on integer stores (`fist`/`fistp`).
//! Packed 80-bit memory forms (`fld`/`fstp m80`) convert through a simple
//! sign/exponent/mantissa mapping; the in-register payload stays `f64`.
//! That is exact enough for the usual ops this module names and is not
//! an 80-bit precision model — document it as matching host `f64`.
//!
//! Default control word `0x037F`: round-to-nearest-even, 64-bit precision
//! field, all exceptions masked. The precision field is stored and not
//! applied (host `f64` has a 53-bit mantissa).
//!
//! # Wiring (orchestrator)
//!
//! Parent `core/emulation.rs`:
//!
//! ```ignore
//! #[path = "emulation/x87.rs"]
//! pub(crate) mod x87;
//!
//! // On Machine:
//! x87: x87::X87Fpu,
//!
//! // Decode, replacing `0xd8..=0xdf => Ok(unsupported(LIM_X87))`.
//! 0xd8..=0xdf => {
//!     let rest = /* bytes after the opcode */;
//!     match x87::try_decode_x87(opcode, rest) {
//!         Ok((n, op)) => { /* consume n bytes of rest */; Ok(Op::X87(op)) }
//!         Err(why) => Ok(Op::Unsupported { why: intern_lim(&why) }),
//!     }
//! }
//!
//! // Execute. fcomi* returns CF/PF/ZF; parent also clears OF/SF/AF.
//! Op::X87(op) => {
//!     let flags = x87::execute(&mut m.x87, &mut Host(m), op, len)?;
//!     if let Some(f) = flags {
//!         m.flags.cf = f.cf; m.flags.pf = f.pf; m.flags.zf = f.zf;
//!         m.flags.of = false; m.flags.sf = false; m.flags.af = false;
//!     }
//! }
//! ```
//!
//! Unmodelled x87 (fldenv, fbld, trigonometric, etc.) returns a LIM
//! why-string: `"x87 opcode 0x.. is outside these classes"`.

use super::Operand;

const LIM_TRUNC: &str = "truncated x87 instruction";

fn lim_op(op: u8) -> String {
    format!("x87 opcode 0x{op:02x} is outside these classes")
}

fn lim_op_reg(op: u8, reg: u8) -> String {
    format!("x87 opcode 0x{op:02x} /{reg} is outside these classes")
}

/// Control-word rounding: 00 nearest-even, 01 down, 10 up, 11 toward zero.
const CW_DEFAULT: u16 = 0x037F;

/// Tag: 0 valid, 1 zero, 2 special, 3 empty.
const TAG_VALID: u8 = 0;
const TAG_ZERO: u8 = 1;
const TAG_SPECIAL: u8 = 2;
const TAG_EMPTY: u8 = 3;

/// Memory width a load/store uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemKind {
    F32,
    F64,
    F80,
}

/// An x87 source: a relative stack slot, a float memory operand, or a
/// signed integer memory operand (`fild`/`fiadd` and friends).
#[derive(Clone, Copy, Debug)]
pub(crate) enum X87Src {
    St(u8),
    Mem(Operand),
    IntMem { opnd: Operand, bytes: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FpBin {
    Add,
    Sub,
    Subr,
    Mul,
    Div,
    Divr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X87Const {
    Z,
    One,
    Pi,
    L2e,
    L2t,
    Lg2,
    Ln2,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum SwDst {
    Ax,
    Mem(Operand),
}

/// One decoded x87 operation.
#[derive(Clone, Copy, Debug)]
pub(crate) enum X87Op {
    Fld { src: X87Src, kind: MemKind },
    Fst { dst: X87Src, pop: bool, kind: MemKind },
    Fild { src: Operand, bytes: u8 },
    Fist { dst: Operand, bytes: u8, pop: bool },
    Const(X87Const),
    /// `dest_st` is the relative destination (0 = ST(0), i = ST(i)).
    Bin {
        kind: FpBin,
        dest_st: u8,
        src: X87Src,
        pop: bool,
    },
    Fchs,
    Fabs,
    Fsqrt,
    Fxch { i: u8 },
    /// `pop` is 0, 1, or 2. `unordered` is fucom*.
    Fcom {
        src: X87Src,
        pop: u8,
        unordered: bool,
    },
    Fcomi {
        i: u8,
        pop: bool,
        unordered: bool,
    },
    Fnstsw { dst: SwDst },
    Fnstcw { dst: Operand },
    Fldcw { src: Operand },
}

/// The x87 register file the parent Machine holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct X87Fpu {
    /// Physical registers 0..7 as host f64.
    pub phys: [f64; 8],
    pub taint: [u64; 8],
    pub tags: [u8; 8],
    /// TOP, 0..7: ST(i) is `phys[(top + i) & 7]`.
    pub top: u8,
    pub cw: u16,
    /// Status word without TOP (TOP is `top`). C0/C2/C3 live here.
    pub sw: u16,
}

impl Default for X87Fpu {
    fn default() -> Self {
        Self {
            phys: [0.0; 8],
            taint: [0; 8],
            tags: [TAG_EMPTY; 8],
            top: 0,
            cw: CW_DEFAULT,
            sw: 0,
        }
    }
}

impl X87Fpu {
    fn phys_index(&self, st: u8) -> usize {
        ((self.top as usize) + (st as usize)) & 7
    }

    fn read_st(&self, st: u8) -> (f64, u64) {
        let i = self.phys_index(st);
        (self.phys[i], self.taint[i])
    }

    fn write_st(&mut self, st: u8, v: f64, t: u64) {
        let i = self.phys_index(st);
        self.phys[i] = v;
        self.taint[i] = t;
        self.tags[i] = tag_of(v);
    }

    fn push(&mut self, v: f64, t: u64) {
        self.top = (self.top.wrapping_sub(1)) & 7;
        let i = self.top as usize;
        self.phys[i] = v;
        self.taint[i] = t;
        self.tags[i] = tag_of(v);
    }

    fn pop(&mut self) -> (f64, u64) {
        let i = self.top as usize;
        let v = self.phys[i];
        let t = self.taint[i];
        self.tags[i] = TAG_EMPTY;
        self.top = (self.top + 1) & 7;
        (v, t)
    }

    /// Status word with TOP in bits 11..13.
    pub fn status_word(&self) -> u16 {
        (self.sw & !0x3800) | ((self.top as u16) << 11)
    }

    fn set_c(&mut self, c0: bool, c2: bool, c3: bool) {
        self.sw &= !((1 << 8) | (1 << 10) | (1 << 14));
        if c0 {
            self.sw |= 1 << 8;
        }
        if c2 {
            self.sw |= 1 << 10;
        }
        if c3 {
            self.sw |= 1 << 14;
        }
        self.sw &= !(1 << 9); // C1 = 0 on compares
    }

    fn rc(&self) -> u8 {
        ((self.cw >> 10) & 3) as u8
    }
}

fn tag_of(v: f64) -> u8 {
    if v == 0.0 && !v.is_sign_negative() {
        TAG_ZERO
    } else if v.is_nan() || v.is_infinite() {
        TAG_SPECIAL
    } else {
        TAG_VALID
    }
}

/// CF/PF/ZF produced by fcomi/fucomi (OF/SF/AF are cleared by the parent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct X87Eflags {
    pub cf: bool,
    pub pf: bool,
    pub zf: bool,
}

/// Memory / AX surface the parent Machine implements.
pub(crate) trait X87Host {
    fn read_mem(
        &mut self,
        opnd: &Operand,
        n: usize,
        ins_len: usize,
    ) -> Result<(Vec<u8>, u64), X87Stop>;
    fn write_mem(
        &mut self,
        opnd: &Operand,
        data: &[u8],
        taint: u64,
        ins_len: usize,
    ) -> Result<(), X87Stop>;
    fn read_ax(&mut self) -> (u16, u64);
    fn write_ax(&mut self, v: u16, taint: u64);
}

/// Why x87 execute stopped.
#[derive(Debug)]
pub(crate) enum X87Stop {
    Fault { address: u64, why: String },
    Unsupported { why: String },
}

impl X87Stop {
    /// The why-string the parent maps onto `ExecStop`.
    pub(crate) fn why(&self) -> String {
        match self {
            X87Stop::Fault { address, why } => {
                format!("x87 memory at {address:#x}: {why}")
            }
            X87Stop::Unsupported { why } => why.clone(),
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

/// Decode one x87 instruction. `rest` begins at the ModR/M byte.
/// Returns bytes consumed from `rest` plus the op.
pub(crate) fn try_decode_x87(opcode: u8, rest: &[u8]) -> Result<(usize, X87Op), String> {
    if !(0xd8..=0xdf).contains(&opcode) {
        return Err(lim_op(opcode));
    }
    let mut cur = Cursor::new(rest);
    let (rm, reg) = decode_modrm(&mut cur)?;
    let mode3 = matches!(rm, Operand::Reg { .. });
    let st = match rm {
        Operand::Reg { index, .. } => index & 7,
        _ => 0,
    };
    let op = if mode3 {
        decode_reg(opcode, reg, st)?
    } else {
        decode_mem(opcode, reg, rm)?
    };
    Ok((cur.pos, op))
}

fn decode_modrm(cur: &mut Cursor<'_>) -> Result<(Operand, u8), String> {
    let modrm = cur.byte()?;
    let mode = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    if mode == 3 {
        return Ok((Operand::Reg { index: rm, size: 0 }, reg));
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
            let sib_index = (sib >> 3) & 7;
            let sib_base = sib & 7;
            scale = 1u64 << sib_scale;
            if sib_index != 4 {
                index_reg = Some(sib_index);
            }
            if !(mode == 0 && sib_base == 5) {
                base = Some(sib_base);
            } else {
                absolute = true;
            }
        } else {
            base = Some(rm);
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

fn decode_reg(opcode: u8, reg: u8, st: u8) -> Result<X87Op, String> {
    match opcode {
        0xd8 => match reg {
            2 => Ok(X87Op::Fcom {
                src: X87Src::St(st),
                pop: 0,
                unordered: false,
            }),
            3 => Ok(X87Op::Fcom {
                src: X87Src::St(st),
                pop: 1,
                unordered: false,
            }),
            _ => Ok(X87Op::Bin {
                kind: bin_of_reg(reg)?,
                dest_st: 0,
                src: X87Src::St(st),
                pop: false,
            }),
        },
        0xd9 => match (reg, st) {
            (0, i) => Ok(X87Op::Fld {
                src: X87Src::St(i),
                kind: MemKind::F64,
            }),
            (1, i) => Ok(X87Op::Fxch { i }),
            (2, 0) => Err(lim_op_reg(0xd9, 2)), // fnop: not in the listed set
            (4, 0) => Ok(X87Op::Fchs),
            (4, 1) => Ok(X87Op::Fabs),
            (5, 0) => Ok(X87Op::Const(X87Const::One)),
            (5, 1) => Ok(X87Op::Const(X87Const::L2t)),
            (5, 2) => Ok(X87Op::Const(X87Const::L2e)),
            (5, 3) => Ok(X87Op::Const(X87Const::Pi)),
            (5, 4) => Ok(X87Op::Const(X87Const::Lg2)),
            (5, 5) => Ok(X87Op::Const(X87Const::Ln2)),
            (5, 6) => Ok(X87Op::Const(X87Const::Z)),
            (7, 2) => Ok(X87Op::Fsqrt),
            _ => Err(lim_op_reg(0xd9, reg)),
        },
        0xda => {
            // DA E9 = fucompp (reg=5, st=1)
            if reg == 5 && st == 1 {
                Ok(X87Op::Fcom {
                    src: X87Src::St(1),
                    pop: 2,
                    unordered: true,
                })
            } else {
                Err(lim_op_reg(0xda, reg))
            }
        }
        0xdb => match reg {
            5 => Ok(X87Op::Fcomi {
                i: st,
                pop: false,
                unordered: true,
            }),
            6 => Ok(X87Op::Fcomi {
                i: st,
                pop: false,
                unordered: false,
            }),
            _ => Err(lim_op_reg(0xdb, reg)),
        },
        0xdc => {
            // dest is ST(i), src is ST(0); /4 and /5 swap names vs D8
            let kind = match reg {
                0 => FpBin::Add,
                1 => FpBin::Mul,
                2 | 3 => {
                    return Ok(X87Op::Fcom {
                        src: X87Src::St(st),
                        pop: if reg == 3 { 1 } else { 0 },
                        unordered: false,
                    });
                }
                4 => FpBin::Subr,
                5 => FpBin::Sub,
                6 => FpBin::Divr,
                7 => FpBin::Div,
                _ => return Err(lim_op_reg(0xdc, reg)),
            };
            Ok(X87Op::Bin {
                kind,
                dest_st: st,
                src: X87Src::St(0),
                pop: false,
            })
        }
        0xdd => match reg {
            2 => Ok(X87Op::Fst {
                dst: X87Src::St(st),
                pop: false,
                kind: MemKind::F64,
            }),
            3 => Ok(X87Op::Fst {
                dst: X87Src::St(st),
                pop: true,
                kind: MemKind::F64,
            }),
            4 => Ok(X87Op::Fcom {
                src: X87Src::St(st),
                pop: 0,
                unordered: true,
            }),
            5 => Ok(X87Op::Fcom {
                src: X87Src::St(st),
                pop: 1,
                unordered: true,
            }),
            _ => Err(lim_op_reg(0xdd, reg)),
        },
        0xde => {
            if reg == 3 && st == 1 {
                return Ok(X87Op::Fcom {
                    src: X87Src::St(1),
                    pop: 2,
                    unordered: false,
                });
            }
            let kind = match reg {
                0 => FpBin::Add,
                1 => FpBin::Mul,
                4 => FpBin::Subr,
                5 => FpBin::Sub,
                6 => FpBin::Divr,
                7 => FpBin::Div,
                _ => return Err(lim_op_reg(0xde, reg)),
            };
            Ok(X87Op::Bin {
                kind,
                dest_st: st,
                src: X87Src::St(0),
                pop: true,
            })
        }
        0xdf => match reg {
            4 if st == 0 => Ok(X87Op::Fnstsw { dst: SwDst::Ax }),
            5 => Ok(X87Op::Fcomi {
                i: st,
                pop: true,
                unordered: true,
            }),
            6 => Ok(X87Op::Fcomi {
                i: st,
                pop: true,
                unordered: false,
            }),
            _ => Err(lim_op_reg(0xdf, reg)),
        },
        _ => Err(lim_op(opcode)),
    }
}

fn bin_of_reg(reg: u8) -> Result<FpBin, String> {
    Ok(match reg {
        0 => FpBin::Add,
        1 => FpBin::Mul,
        4 => FpBin::Sub,
        5 => FpBin::Subr,
        6 => FpBin::Div,
        7 => FpBin::Divr,
        _ => return Err(lim_op_reg(0xd8, reg)),
    })
}

fn decode_mem(opcode: u8, reg: u8, rm: Operand) -> Result<X87Op, String> {
    match opcode {
        0xd8 => Ok(X87Op::Bin {
            kind: match reg {
                0 => FpBin::Add,
                1 => FpBin::Mul,
                4 => FpBin::Sub,
                5 => FpBin::Subr,
                6 => FpBin::Div,
                7 => FpBin::Divr,
                2 => {
                    return Ok(X87Op::Fcom {
                        src: X87Src::Mem(stamp(rm, 4)),
                        pop: 0,
                        unordered: false,
                    });
                }
                3 => {
                    return Ok(X87Op::Fcom {
                        src: X87Src::Mem(stamp(rm, 4)),
                        pop: 1,
                        unordered: false,
                    });
                }
                _ => return Err(lim_op_reg(0xd8, reg)),
            },
            dest_st: 0,
            src: X87Src::Mem(stamp(rm, 4)),
            pop: false,
        }),
        0xd9 => match reg {
            0 => Ok(X87Op::Fld {
                src: X87Src::Mem(stamp(rm, 4)),
                kind: MemKind::F32,
            }),
            2 => Ok(X87Op::Fst {
                dst: X87Src::Mem(stamp(rm, 4)),
                pop: false,
                kind: MemKind::F32,
            }),
            3 => Ok(X87Op::Fst {
                dst: X87Src::Mem(stamp(rm, 4)),
                pop: true,
                kind: MemKind::F32,
            }),
            5 => Ok(X87Op::Fldcw {
                src: stamp(rm, 2),
            }),
            7 => Ok(X87Op::Fnstcw {
                dst: stamp(rm, 2),
            }),
            _ => Err(lim_op_reg(0xd9, reg)),
        },
        0xda => match reg {
            2 => Ok(X87Op::Fcom {
                src: X87Src::IntMem {
                    opnd: stamp(rm, 4),
                    bytes: 4,
                },
                pop: 0,
                unordered: false,
            }),
            3 => Ok(X87Op::Fcom {
                src: X87Src::IntMem {
                    opnd: stamp(rm, 4),
                    bytes: 4,
                },
                pop: 1,
                unordered: false,
            }),
            0 | 1 | 4 | 5 | 6 | 7 => Ok(X87Op::Bin {
                kind: match reg {
                    0 => FpBin::Add,
                    1 => FpBin::Mul,
                    4 => FpBin::Sub,
                    5 => FpBin::Subr,
                    6 => FpBin::Div,
                    _ => FpBin::Divr,
                },
                dest_st: 0,
                src: X87Src::IntMem {
                    opnd: stamp(rm, 4),
                    bytes: 4,
                },
                pop: false,
            }),
            _ => Err(lim_op_reg(0xda, reg)),
        },
        0xdb => match reg {
            0 => Ok(X87Op::Fild {
                src: stamp(rm, 4),
                bytes: 4,
            }),
            2 => Ok(X87Op::Fist {
                dst: stamp(rm, 4),
                bytes: 4,
                pop: false,
            }),
            3 => Ok(X87Op::Fist {
                dst: stamp(rm, 4),
                bytes: 4,
                pop: true,
            }),
            5 => Ok(X87Op::Fld {
                src: X87Src::Mem(stamp(rm, 10)),
                kind: MemKind::F80,
            }),
            7 => Ok(X87Op::Fst {
                dst: X87Src::Mem(stamp(rm, 10)),
                pop: true,
                kind: MemKind::F80,
            }),
            _ => Err(lim_op_reg(0xdb, reg)),
        },
        0xdc => Ok(X87Op::Bin {
            kind: match reg {
                0 => FpBin::Add,
                1 => FpBin::Mul,
                4 => FpBin::Sub,
                5 => FpBin::Subr,
                6 => FpBin::Div,
                7 => FpBin::Divr,
                2 => {
                    return Ok(X87Op::Fcom {
                        src: X87Src::Mem(stamp(rm, 8)),
                        pop: 0,
                        unordered: false,
                    });
                }
                3 => {
                    return Ok(X87Op::Fcom {
                        src: X87Src::Mem(stamp(rm, 8)),
                        pop: 1,
                        unordered: false,
                    });
                }
                _ => return Err(lim_op_reg(0xdc, reg)),
            },
            dest_st: 0,
            src: X87Src::Mem(stamp(rm, 8)),
            pop: false,
        }),
        0xdd => match reg {
            0 => Ok(X87Op::Fld {
                src: X87Src::Mem(stamp(rm, 8)),
                kind: MemKind::F64,
            }),
            2 => Ok(X87Op::Fst {
                dst: X87Src::Mem(stamp(rm, 8)),
                pop: false,
                kind: MemKind::F64,
            }),
            3 => Ok(X87Op::Fst {
                dst: X87Src::Mem(stamp(rm, 8)),
                pop: true,
                kind: MemKind::F64,
            }),
            7 => Ok(X87Op::Fnstsw {
                dst: SwDst::Mem(stamp(rm, 2)),
            }),
            _ => Err(lim_op_reg(0xdd, reg)),
        },
        0xde => match reg {
            2 => Ok(X87Op::Fcom {
                src: X87Src::IntMem {
                    opnd: stamp(rm, 2),
                    bytes: 2,
                },
                pop: 0,
                unordered: false,
            }),
            3 => Ok(X87Op::Fcom {
                src: X87Src::IntMem {
                    opnd: stamp(rm, 2),
                    bytes: 2,
                },
                pop: 1,
                unordered: false,
            }),
            0 | 1 | 4 | 5 | 6 | 7 => Ok(X87Op::Bin {
                kind: match reg {
                    0 => FpBin::Add,
                    1 => FpBin::Mul,
                    4 => FpBin::Sub,
                    5 => FpBin::Subr,
                    6 => FpBin::Div,
                    _ => FpBin::Divr,
                },
                dest_st: 0,
                src: X87Src::IntMem {
                    opnd: stamp(rm, 2),
                    bytes: 2,
                },
                pop: false,
            }),
            _ => Err(lim_op_reg(0xde, reg)),
        },
        0xdf => match reg {
            0 => Ok(X87Op::Fild {
                src: stamp(rm, 2),
                bytes: 2,
            }),
            2 => Ok(X87Op::Fist {
                dst: stamp(rm, 2),
                bytes: 2,
                pop: false,
            }),
            3 => Ok(X87Op::Fist {
                dst: stamp(rm, 2),
                bytes: 2,
                pop: true,
            }),
            5 => Ok(X87Op::Fild {
                src: stamp(rm, 8),
                bytes: 8,
            }),
            7 => Ok(X87Op::Fist {
                dst: stamp(rm, 8),
                bytes: 8,
                pop: true,
            }),
            _ => Err(lim_op_reg(0xdf, reg)),
        },
        _ => Err(lim_op(opcode)),
    }
}

// ---------------------------------------------------------------- execute

/// Run one decoded x87 op. `Some(flags)` is fcomi/fucomi/fcomip/fucomip.
pub(crate) fn execute<H: X87Host>(
    fpu: &mut X87Fpu,
    host: &mut H,
    op: X87Op,
    ins_len: usize,
) -> Result<Option<X87Eflags>, X87Stop> {
    match op {
        X87Op::Fld { src, kind } => {
            let (v, t) = read_src(fpu, host, src, kind, ins_len)?;
            fpu.push(v, t);
            Ok(None)
        }
        X87Op::Fst { dst, pop, kind } => {
            let (v, t) = fpu.read_st(0);
            write_dst(fpu, host, dst, kind, v, t, ins_len)?;
            if pop {
                let _ = fpu.pop();
            }
            Ok(None)
        }
        X87Op::Fild { src, bytes } => {
            let (raw, t) = host.read_mem(&src, bytes as usize, ins_len)?;
            let v = int_from_le(&raw, bytes);
            fpu.push(v as f64, t);
            Ok(None)
        }
        X87Op::Fist { dst, bytes, pop } => {
            let (v, t) = fpu.read_st(0);
            let iv = round_to_int(v, fpu.rc());
            let data = int_to_le(iv, bytes);
            host.write_mem(&dst, &data, t, ins_len)?;
            if pop {
                let _ = fpu.pop();
            }
            Ok(None)
        }
        X87Op::Const(c) => {
            fpu.push(const_value(c), 0);
            Ok(None)
        }
        X87Op::Bin {
            kind,
            dest_st,
            src,
            pop,
        } => {
            let mem_kind = match src {
                X87Src::Mem(Operand::Mem { size: 4, .. }) => MemKind::F32,
                X87Src::Mem(Operand::Mem { size: 8, .. }) => MemKind::F64,
                _ => MemKind::F64,
            };
            let (sv, staint) = read_src(fpu, host, src, mem_kind, ins_len)?;
            let (dv, dt) = fpu.read_st(dest_st);
            let r = fp_bin(kind, dv, sv);
            fpu.write_st(dest_st, r, dt | staint);
            if pop {
                let _ = fpu.pop();
            }
            Ok(None)
        }
        X87Op::Fchs => {
            let (v, t) = fpu.read_st(0);
            fpu.write_st(0, -v, t);
            Ok(None)
        }
        X87Op::Fabs => {
            let (v, t) = fpu.read_st(0);
            fpu.write_st(0, v.abs(), t);
            Ok(None)
        }
        X87Op::Fsqrt => {
            let (v, t) = fpu.read_st(0);
            fpu.write_st(0, v.sqrt(), t);
            Ok(None)
        }
        X87Op::Fxch { i } => {
            let (a, at) = fpu.read_st(0);
            let (b, bt) = fpu.read_st(i);
            fpu.write_st(0, b, bt);
            fpu.write_st(i, a, at);
            Ok(None)
        }
        X87Op::Fcom {
            src,
            pop,
            unordered,
        } => {
            let kind = match src {
                X87Src::Mem(Operand::Mem { size: 4, .. }) => MemKind::F32,
                X87Src::Mem(Operand::Mem { size: 8, .. }) => MemKind::F64,
                X87Src::IntMem { .. } => MemKind::F64,
                _ => MemKind::F64,
            };
            let (sv, staint) = read_src(fpu, host, src, kind, ins_len)?;
            let (av, at) = fpu.read_st(0);
            let _ = at | staint;
            // fucom* (unordered) does not raise IE on QNaN; this model does
            // not raise, and both families share C0/C2/C3.
            let (c0, c2, c3) = fcom_codes(av, sv);
            let _ = unordered;
            fpu.set_c(c0, c2, c3);
            for _ in 0..pop {
                let _ = fpu.pop();
            }
            Ok(None)
        }
        X87Op::Fcomi {
            i,
            pop,
            unordered,
        } => {
            let (av, _) = fpu.read_st(0);
            let (bv, _) = fpu.read_st(i);
            let flags = fcomi_flags(av, bv);
            let _ = unordered;
            if pop {
                let _ = fpu.pop();
            }
            Ok(Some(flags))
        }
        X87Op::Fnstsw { dst } => {
            let sw = fpu.status_word();
            match dst {
                SwDst::Ax => host.write_ax(sw, 0),
                SwDst::Mem(opnd) => {
                    host.write_mem(&opnd, &sw.to_le_bytes(), 0, ins_len)?;
                }
            }
            Ok(None)
        }
        X87Op::Fnstcw { dst } => {
            host.write_mem(&dst, &fpu.cw.to_le_bytes(), 0, ins_len)?;
            Ok(None)
        }
        X87Op::Fldcw { src } => {
            let (raw, _) = host.read_mem(&src, 2, ins_len)?;
            fpu.cw = u16::from_le_bytes([raw[0], raw.get(1).copied().unwrap_or(0)]);
            Ok(None)
        }
    }
}

fn read_src<H: X87Host>(
    fpu: &X87Fpu,
    host: &mut H,
    src: X87Src,
    kind: MemKind,
    ins_len: usize,
) -> Result<(f64, u64), X87Stop> {
    match src {
        X87Src::St(i) => Ok(fpu.read_st(i)),
        X87Src::IntMem { opnd, bytes } => {
            let (raw, t) = host.read_mem(&opnd, bytes as usize, ins_len)?;
            Ok((int_from_le(&raw, bytes) as f64, t))
        }
        X87Src::Mem(opnd) => {
            let n = match kind {
                MemKind::F32 => 4,
                MemKind::F64 => 8,
                MemKind::F80 => 10,
            };
            let (raw, t) = host.read_mem(&opnd, n, ins_len)?;
            let v = match kind {
                MemKind::F32 => {
                    let b = [raw[0], raw[1], raw[2], raw[3]];
                    f32::from_bits(u32::from_le_bytes(b)) as f64
                }
                MemKind::F64 => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&raw[..8]);
                    f64::from_bits(u64::from_le_bytes(b))
                }
                MemKind::F80 => {
                    let mut b = [0u8; 10];
                    b.copy_from_slice(&raw[..10]);
                    ext80_to_f64(&b)
                }
            };
            Ok((v, t))
        }
    }
}

fn write_dst<H: X87Host>(
    fpu: &mut X87Fpu,
    host: &mut H,
    dst: X87Src,
    kind: MemKind,
    v: f64,
    t: u64,
    ins_len: usize,
) -> Result<(), X87Stop> {
    match dst {
        X87Src::St(i) => {
            fpu.write_st(i, v, t);
            Ok(())
        }
        X87Src::Mem(opnd) => {
            let data = match kind {
                MemKind::F32 => (v as f32).to_bits().to_le_bytes().to_vec(),
                MemKind::F64 => v.to_bits().to_le_bytes().to_vec(),
                MemKind::F80 => f64_to_ext80(v).to_vec(),
            };
            host.write_mem(&opnd, &data, t, ins_len)
        }
        X87Src::IntMem { .. } => Err(X87Stop::Unsupported {
            why: "x87 integer store uses fist/fistp".into(),
        }),
    }
}

fn fp_bin(kind: FpBin, a: f64, b: f64) -> f64 {
    match kind {
        FpBin::Add => a + b,
        FpBin::Sub => a - b,
        FpBin::Subr => b - a,
        FpBin::Mul => a * b,
        FpBin::Div => a / b,
        FpBin::Divr => b / a,
    }
}

fn const_value(c: X87Const) -> f64 {
    match c {
        X87Const::Z => 0.0,
        X87Const::One => 1.0,
        X87Const::Pi => std::f64::consts::PI,
        X87Const::L2e => std::f64::consts::LOG2_E,
        X87Const::L2t => std::f64::consts::LOG2_10,
        X87Const::Lg2 => std::f64::consts::LOG10_2,
        X87Const::Ln2 => std::f64::consts::LN_2,
    }
}

fn fcom_codes(a: f64, b: f64) -> (bool, bool, bool) {
    if a.is_nan() || b.is_nan() {
        (true, true, true)
    } else if a == b {
        (false, false, true)
    } else if a < b {
        (true, false, false)
    } else {
        (false, false, false)
    }
}

fn fcomi_flags(a: f64, b: f64) -> X87Eflags {
    if a.is_nan() || b.is_nan() {
        X87Eflags {
            zf: true,
            pf: true,
            cf: true,
        }
    } else if a == b {
        X87Eflags {
            zf: true,
            pf: false,
            cf: false,
        }
    } else if a < b {
        X87Eflags {
            zf: false,
            pf: false,
            cf: true,
        }
    } else {
        X87Eflags {
            zf: false,
            pf: false,
            cf: false,
        }
    }
}

fn round_to_int(x: f64, rc: u8) -> i64 {
    if !x.is_finite() {
        return 0x8000_0000_0000_0000u64 as i64;
    }
    match rc {
        0 => x.round_ties_even() as i64,
        1 => x.floor() as i64,
        2 => x.ceil() as i64,
        _ => x.trunc() as i64,
    }
}

fn int_from_le(raw: &[u8], bytes: u8) -> i64 {
    match bytes {
        2 => {
            let v = i16::from_le_bytes([raw[0], raw.get(1).copied().unwrap_or(0)]);
            v as i64
        }
        4 => {
            let mut b = [0u8; 4];
            for i in 0..4.min(raw.len()) {
                b[i] = raw[i];
            }
            i32::from_le_bytes(b) as i64
        }
        _ => {
            let mut b = [0u8; 8];
            for i in 0..8.min(raw.len()) {
                b[i] = raw[i];
            }
            i64::from_le_bytes(b)
        }
    }
}

fn int_to_le(v: i64, bytes: u8) -> Vec<u8> {
    match bytes {
        2 => (v as i16).to_le_bytes().to_vec(),
        4 => (v as i32).to_le_bytes().to_vec(),
        _ => v.to_le_bytes().to_vec(),
    }
}

fn ext80_to_f64(bytes: &[u8; 10]) -> f64 {
    let mantissa = u64::from_le_bytes(bytes[0..8].try_into().expect("8"));
    let exp_sign = u16::from_le_bytes(bytes[8..10].try_into().expect("2"));
    let sign = ((exp_sign >> 15) & 1) as u64;
    let exp = exp_sign & 0x7fff;
    if exp == 0 && mantissa == 0 {
        return f64::from_bits(sign << 63);
    }
    if exp == 0x7fff {
        let frac = (mantissa >> 11) & ((1u64 << 52) - 1);
        return f64::from_bits((sign << 63) | (0x7ffu64 << 52) | frac);
    }
    let frac = (mantissa >> 11) & ((1u64 << 52) - 1);
    let exp64 = exp as i32 - 16383 + 1023;
    if exp64 <= 0 {
        return f64::from_bits(sign << 63);
    }
    if exp64 >= 0x7ff {
        return f64::from_bits((sign << 63) | (0x7ffu64 << 52));
    }
    f64::from_bits((sign << 63) | ((exp64 as u64) << 52) | frac)
}

fn f64_to_ext80(v: f64) -> [u8; 10] {
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u16) & 1;
    let exp = ((bits >> 52) & 0x7ff) as u16;
    let frac = bits & ((1u64 << 52) - 1);
    let mut out = [0u8; 10];
    if exp == 0 && frac == 0 {
        out[8..10].copy_from_slice(&(sign << 15).to_le_bytes());
        return out;
    }
    if exp == 0x7ff {
        let mant = (frac << 11) | (1u64 << 63);
        out[0..8].copy_from_slice(&mant.to_le_bytes());
        out[8..10].copy_from_slice(&(sign << 15 | 0x7fff).to_le_bytes());
        return out;
    }
    let exp80 = exp + 16383 - 1023;
    let mant = (frac << 11) | (1u64 << 63);
    out[0..8].copy_from_slice(&mant.to_le_bytes());
    out[8..10].copy_from_slice(&(sign << 15 | exp80).to_le_bytes());
    out
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MemHost {
        mem: BTreeMap<u64, u8>,
        ax: u16,
    }

    impl MemHost {
        fn new() -> Self {
            Self {
                mem: BTreeMap::new(),
                ax: 0,
            }
        }
    }

    impl X87Host for MemHost {
        fn read_mem(
            &mut self,
            opnd: &Operand,
            n: usize,
            _ins_len: usize,
        ) -> Result<(Vec<u8>, u64), X87Stop> {
            let addr = match opnd {
                Operand::Mem { disp, abs: true, .. } => *disp as u64,
                Operand::Mem { disp, .. } => *disp as u64,
                Operand::Abs(a) => *a,
                _ => {
                    return Err(X87Stop::Unsupported {
                        why: "test host needs mem/abs".into(),
                    });
                }
            };
            let mut out = vec![0u8; n];
            for i in 0..n {
                out[i] = self.mem.get(&(addr + i as u64)).copied().unwrap_or(0);
            }
            Ok((out, 0))
        }
        fn write_mem(
            &mut self,
            opnd: &Operand,
            data: &[u8],
            _taint: u64,
            _ins_len: usize,
        ) -> Result<(), X87Stop> {
            let addr = match opnd {
                Operand::Mem { disp, .. } => *disp as u64,
                Operand::Abs(a) => *a,
                _ => {
                    return Err(X87Stop::Unsupported {
                        why: "test host needs mem/abs".into(),
                    });
                }
            };
            for (i, b) in data.iter().enumerate() {
                self.mem.insert(addr + i as u64, *b);
            }
            Ok(())
        }
        fn read_ax(&mut self) -> (u16, u64) {
            (self.ax, 0)
        }
        fn write_ax(&mut self, v: u16, _taint: u64) {
            self.ax = v;
        }
    }

    fn dec(op: u8, rest: &[u8]) -> (usize, X87Op) {
        try_decode_x87(op, rest).expect("decode")
    }

    #[test]
    fn decode_fld1() {
        // fld1 = D9 E8
        let (n, op) = dec(0xd9, &[0xe8]);
        assert_eq!(n, 1);
        assert!(matches!(op, X87Op::Const(X87Const::One)));
    }

    #[test]
    fn decode_fldz() {
        let (n, op) = dec(0xd9, &[0xee]);
        assert_eq!(n, 1);
        assert!(matches!(op, X87Op::Const(X87Const::Z)));
    }

    #[test]
    fn decode_faddp() {
        // faddp st(1), st = DE C1
        let (n, op) = dec(0xde, &[0xc1]);
        assert_eq!(n, 1);
        match op {
            X87Op::Bin {
                kind: FpBin::Add,
                dest_st: 1,
                pop: true,
                ..
            } => {}
            _ => panic!("not faddp"),
        }
    }

    #[test]
    fn decode_fchs() {
        let (_, op) = dec(0xd9, &[0xe0]);
        assert!(matches!(op, X87Op::Fchs));
    }

    #[test]
    fn decode_fcomi() {
        // fcomi st, st(1) = DB F1
        let (_, op) = dec(0xdb, &[0xf1]);
        match op {
            X87Op::Fcomi {
                i: 1,
                pop: false,
                unordered: false,
            } => {}
            _ => panic!("not fcomi"),
        }
    }

    #[test]
    fn decode_fnstsw_ax() {
        let (_, op) = dec(0xdf, &[0xe0]);
        assert!(matches!(op, X87Op::Fnstsw { dst: SwDst::Ax }));
    }

    #[test]
    fn execute_fld1_fldz_fadd() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        let (_, op) = dec(0xd9, &[0xe8]);
        execute(&mut fpu, &mut host, op, 2).expect("fld1");
        let (_, op) = dec(0xd9, &[0xee]);
        execute(&mut fpu, &mut host, op, 2).expect("fldz");
        // fadd st, st(1) = D8 C1 : st0 = st0 + st1 = 0 + 1
        let (_, op) = dec(0xd8, &[0xc1]);
        execute(&mut fpu, &mut host, op, 2).expect("fadd");
        let (v, _) = fpu.read_st(0);
        assert!((v - 1.0).abs() < 1e-12);
    }

    #[test]
    fn execute_fchs() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        let (_, op) = dec(0xd9, &[0xe8]);
        execute(&mut fpu, &mut host, op, 2).expect("fld1");
        let (_, op) = dec(0xd9, &[0xe0]);
        execute(&mut fpu, &mut host, op, 2).expect("fchs");
        let (v, _) = fpu.read_st(0);
        assert!((v + 1.0).abs() < 1e-12);
    }

    #[test]
    fn execute_fxch() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        execute(&mut fpu, &mut host, X87Op::Const(X87Const::One), 2).unwrap();
        execute(&mut fpu, &mut host, X87Op::Const(X87Const::Pi), 2).unwrap();
        execute(&mut fpu, &mut host, X87Op::Fxch { i: 1 }, 2).unwrap();
        let (a, _) = fpu.read_st(0);
        let (b, _) = fpu.read_st(1);
        assert!((a - 1.0).abs() < 1e-12);
        assert!((b - std::f64::consts::PI).abs() < 1e-12);
    }

    #[test]
    fn execute_fcomi_flags() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        execute(&mut fpu, &mut host, X87Op::Const(X87Const::One), 2).unwrap();
        execute(&mut fpu, &mut host, X87Op::Const(X87Const::Z), 2).unwrap();
        // st0 = 0, st1 = 1 → 0 < 1 → CF
        let flags = execute(
            &mut fpu,
            &mut host,
            X87Op::Fcomi {
                i: 1,
                pop: false,
                unordered: false,
            },
            2,
        )
        .unwrap()
        .expect("flags");
        assert!(flags.cf);
        assert!(!flags.zf);
        assert!(!flags.pf);
    }

    #[test]
    fn execute_fnstsw_ax() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        execute(&mut fpu, &mut host, X87Op::Const(X87Const::One), 2).unwrap();
        execute(
            &mut fpu,
            &mut host,
            X87Op::Fcom {
                src: X87Src::St(0),
                pop: 0,
                unordered: false,
            },
            2,
        )
        .unwrap();
        execute(
            &mut fpu,
            &mut host,
            X87Op::Fnstsw { dst: SwDst::Ax },
            2,
        )
        .unwrap();
        let (ax, _) = host.read_ax();
        assert_eq!(ax, fpu.status_word());
        assert!(ax & (1 << 14) != 0, "C3 set on equal compare");
    }

    #[test]
    fn execute_fnstcw_fldcw() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        let mem = Operand::Mem {
            rip: false,
            abs: true,
            tls: false,
            base: None,
            index: None,
            scale: 1,
            disp: 0x100,
            size: 2,
        };
        execute(&mut fpu, &mut host, X87Op::Fnstcw { dst: mem }, 4).unwrap();
        assert_eq!(host.mem.get(&0x100).copied().unwrap(), 0x7f);
        assert_eq!(host.mem.get(&0x101).copied().unwrap(), 0x03);
        host.mem.insert(0x100, 0x7f);
        host.mem.insert(0x101, 0x0f); // RC = 3 (toward zero), still precision 11
        execute(&mut fpu, &mut host, X87Op::Fldcw { src: mem }, 4).unwrap();
        assert_eq!(fpu.cw, 0x0f7f);
    }

    #[test]
    fn execute_memory_fld_fstp() {
        let mut fpu = X87Fpu::default();
        let mut host = MemHost::new();
        let bits = 2.5f64.to_bits().to_le_bytes();
        for (i, b) in bits.iter().enumerate() {
            host.mem.insert(0x200 + i as u64, *b);
        }
        let mem = Operand::Mem {
            rip: false,
            abs: true,
            tls: false,
            base: None,
            index: None,
            scale: 1,
            disp: 0x200,
            size: 8,
        };
        execute(
            &mut fpu,
            &mut host,
            X87Op::Fld {
                src: X87Src::Mem(mem),
                kind: MemKind::F64,
            },
            6,
        )
        .unwrap();
        let dest = Operand::Mem {
            rip: false,
            abs: true,
            tls: false,
            base: None,
            index: None,
            scale: 1,
            disp: 0x300,
            size: 8,
        };
        execute(
            &mut fpu,
            &mut host,
            X87Op::Fst {
                dst: X87Src::Mem(dest),
                pop: true,
                kind: MemKind::F64,
            },
            6,
        )
        .unwrap();
        let mut out = [0u8; 8];
        for i in 0..8 {
            out[i] = host.mem[&(0x300 + i as u64)];
        }
        assert!((f64::from_bits(u64::from_le_bytes(out)) - 2.5).abs() < 1e-12);
        assert_eq!(fpu.tags.iter().filter(|t| **t != TAG_EMPTY).count(), 0);
    }

    #[test]
    fn unmapped_x87_names_the_opcode() {
        // fldenv D9 /4 mem
        let mem = [0x20]; // mod=00 rm=000, reg=4 → 0x20
        let err = try_decode_x87(0xd9, &mem).unwrap_err();
        assert!(err.contains("0xd9"), "{err}");
        assert!(err.contains("outside these classes"), "{err}");
    }

    #[test]
    fn x87_stop_why_reads_both_arms() {
        let f = X87Stop::Fault {
            address: 0x80,
            why: "unmapped".into(),
        };
        assert!(f.why().contains("0x80"));
        let u = X87Stop::Unsupported {
            why: "x87 opcode 0xd9 /4 is outside these classes".into(),
        };
        assert!(u.why().contains("0xd9"));
    }
}
