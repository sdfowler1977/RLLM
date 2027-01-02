//! The CIL opcode table in novel Rust.
//!
//! Every defined single-byte opcode and the whole `0xFE` two-byte family is
//! listed with three facts this lane needs and the shipped reader does not
//! carry: the operand shape (how many operand bytes follow and how they are
//! read), the operand-stack effect (how many values the instruction pops and
//! pushes), and the control-flow role (prefix, block terminator, or
//! signature-dependent). The table is generated from the ECMA-335 Partition
//! III instruction set; nothing is copied from any other reader.
//!
//! An opcode that is absent from the table is undefined on this lane's
//! vocabulary: the decoder refuses it by name rather than guessing a width.

/// The operand shape of one opcode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operand {
    /// No operand bytes.
    None,
    /// One unsigned byte (a short argument or local index, an alignment hint).
    U8,
    /// One signed byte (a small immediate).
    I8,
    /// One signed byte branch displacement.
    Br8,
    /// Two unsigned bytes (a long argument or local index).
    Var16,
    /// Four signed bytes (an `int32` immediate).
    I32,
    /// Eight bytes (an `int64` immediate).
    I64,
    /// Four bytes (a `float32` immediate).
    F32,
    /// Eight bytes (a `float64` immediate).
    F64,
    /// Four signed bytes branch displacement.
    Br32,
    /// A four-byte target count followed by that many four-byte displacements.
    Switch,
    /// A four-byte method token (MethodDef, MemberRef or MethodSpec).
    Method,
    /// A four-byte field token.
    Field,
    /// A four-byte type token (TypeDefOrRef).
    Type,
    /// A four-byte signature token.
    Sig,
    /// A four-byte generic token (the `ldtoken` operand).
    Tok,
    /// A four-byte user-string token.
    String,
}

/// OpInfo flag bits.
pub const F_SIGNATURE: u8 = 0b001;
pub const F_PREFIX: u8 = 0b010;
pub const F_TERMINATOR: u8 = 0b100;

/// One opcode's static description.
#[derive(Clone, Copy, Debug)]
pub struct OpInfo {
    /// The mnemonic as ECMA-335 spells it.
    pub mnemonic: &'static str,
    /// The operand shape.
    pub operand: Operand,
    /// Values popped. Meaningful only when `F_SIGNATURE` is not set.
    pub pops: u8,
    /// Values pushed. Meaningful only when `F_SIGNATURE` is not set.
    pub pushes: u8,
    /// `F_SIGNATURE`, `F_PREFIX` and `F_TERMINATOR` bits.
    pub flags: u8,
}

impl OpInfo {
    /// True when the real stack effect comes from the callee signature.
    pub fn signature_dependent(&self) -> bool {
        self.flags & F_SIGNATURE != 0
    }

    /// True when this opcode modifies the instruction that follows it.
    pub fn prefix(&self) -> bool {
        self.flags & F_PREFIX != 0
    }

    /// The fixed operand width, or `None` for the variable-width switch.
    pub fn operand_width(&self) -> Option<usize> {
        operand_width(self.operand)
    }
}

/// The fixed width of an operand shape, or `None` for the switch.
pub fn operand_width(operand: Operand) -> Option<usize> {
    match operand {
        Operand::None => Some(0),
        Operand::U8 | Operand::I8 | Operand::Br8 => Some(1),
        Operand::Var16 => Some(2),
        Operand::I32
        | Operand::F32
        | Operand::Br32
        | Operand::Method
        | Operand::Field
        | Operand::Type
        | Operand::Sig
        | Operand::Tok
        | Operand::String => Some(4),
        Operand::I64 | Operand::F64 => Some(8),
        Operand::Switch => None,
    }
}

const fn op(mnemonic: &'static str, operand: Operand, pops: u8, pushes: u8, flags: u8) -> OpInfo {
    OpInfo {
        mnemonic,
        operand,
        pops,
        pushes,
        flags,
    }
}

const NONE: Operand = Operand::None;
const U8: Operand = Operand::U8;
const I8: Operand = Operand::I8;
const BR8: Operand = Operand::Br8;
const VAR16: Operand = Operand::Var16;
const I32: Operand = Operand::I32;
const I64: Operand = Operand::I64;
const F32: Operand = Operand::F32;
const F64: Operand = Operand::F64;
const BR32: Operand = Operand::Br32;
const SWITCH: Operand = Operand::Switch;
const METHOD: Operand = Operand::Method;
const FIELD: Operand = Operand::Field;
const TYPE: Operand = Operand::Type;
const SIG: Operand = Operand::Sig;
const TOK: Operand = Operand::Tok;
const STRING: Operand = Operand::String;

/// Single-byte opcodes. `0xFE` opens the two-byte family and is not listed
/// here. The reserved tail `0xF8..=0xFF` (except the `0xFE` prefix) carries no
/// opcode on this lane's vocabulary and is refused by name by the decoder.
const SINGLE: &[(u8, OpInfo)] = &[
    (0x00, op("nop", NONE, 0, 0, 0)),
    (0x01, op("break", NONE, 0, 0, 0)),
    (0x02, op("ldarg.0", NONE, 0, 1, 0)),
    (0x03, op("ldarg.1", NONE, 0, 1, 0)),
    (0x04, op("ldarg.2", NONE, 0, 1, 0)),
    (0x05, op("ldarg.3", NONE, 0, 1, 0)),
    (0x06, op("ldloc.0", NONE, 0, 1, 0)),
    (0x07, op("ldloc.1", NONE, 0, 1, 0)),
    (0x08, op("ldloc.2", NONE, 0, 1, 0)),
    (0x09, op("ldloc.3", NONE, 0, 1, 0)),
    (0x0A, op("stloc.0", NONE, 1, 0, 0)),
    (0x0B, op("stloc.1", NONE, 1, 0, 0)),
    (0x0C, op("stloc.2", NONE, 1, 0, 0)),
    (0x0D, op("stloc.3", NONE, 1, 0, 0)),
    (0x0E, op("ldarg.s", U8, 0, 1, 0)),
    (0x0F, op("ldarga.s", U8, 0, 1, 0)),
    (0x10, op("starg.s", U8, 1, 0, 0)),
    (0x11, op("ldloc.s", U8, 0, 1, 0)),
    (0x12, op("ldloca.s", U8, 0, 1, 0)),
    (0x13, op("stloc.s", U8, 1, 0, 0)),
    (0x14, op("ldnull", NONE, 0, 1, 0)),
    (0x15, op("ldc.i4.m1", NONE, 0, 1, 0)),
    (0x16, op("ldc.i4.0", NONE, 0, 1, 0)),
    (0x17, op("ldc.i4.1", NONE, 0, 1, 0)),
    (0x18, op("ldc.i4.2", NONE, 0, 1, 0)),
    (0x19, op("ldc.i4.3", NONE, 0, 1, 0)),
    (0x1A, op("ldc.i4.4", NONE, 0, 1, 0)),
    (0x1B, op("ldc.i4.5", NONE, 0, 1, 0)),
    (0x1C, op("ldc.i4.6", NONE, 0, 1, 0)),
    (0x1D, op("ldc.i4.7", NONE, 0, 1, 0)),
    (0x1E, op("ldc.i4.8", NONE, 0, 1, 0)),
    (0x1F, op("ldc.i4.s", I8, 0, 1, 0)),
    (0x20, op("ldc.i4", I32, 0, 1, 0)),
    (0x21, op("ldc.i8", I64, 0, 1, 0)),
    (0x22, op("ldc.r4", F32, 0, 1, 0)),
    (0x23, op("ldc.r8", F64, 0, 1, 0)),
    (0x24, op("unused", NONE, 0, 0, 0)),
    (0x25, op("dup", NONE, 1, 2, 0)),
    (0x26, op("pop", NONE, 1, 0, 0)),
    // jmp/call/callvirt/calli: the real stack effect is the callee's.
    (0x27, op("jmp", METHOD, 0, 0, F_SIGNATURE)),
    (0x28, op("call", METHOD, 0, 0, F_SIGNATURE)),
    (0x29, op("calli", SIG, 0, 0, F_SIGNATURE)),
    (0x2A, op("ret", NONE, 0, 0, F_TERMINATOR)),
    (0x2B, op("br.s", BR8, 0, 0, 0)),
    (0x2C, op("brfalse.s", BR8, 1, 0, 0)),
    (0x2D, op("brtrue.s", BR8, 1, 0, 0)),
    (0x2E, op("beq.s", BR8, 2, 0, 0)),
    (0x2F, op("bge.s", BR8, 2, 0, 0)),
    (0x30, op("bgt.s", BR8, 2, 0, 0)),
    (0x31, op("ble.s", BR8, 2, 0, 0)),
    (0x32, op("blt.s", BR8, 2, 0, 0)),
    (0x33, op("bne.un.s", BR8, 2, 0, 0)),
    (0x34, op("bge.un.s", BR8, 2, 0, 0)),
    (0x35, op("bgt.un.s", BR8, 2, 0, 0)),
    (0x36, op("ble.un.s", BR8, 2, 0, 0)),
    (0x37, op("blt.un.s", BR8, 2, 0, 0)),
    (0x38, op("br", BR32, 0, 0, 0)),
    (0x39, op("brfalse", BR32, 1, 0, 0)),
    (0x3A, op("brtrue", BR32, 1, 0, 0)),
    (0x3B, op("beq", BR32, 2, 0, 0)),
    (0x3C, op("bge", BR32, 2, 0, 0)),
    (0x3D, op("bgt", BR32, 2, 0, 0)),
    (0x3E, op("ble", BR32, 2, 0, 0)),
    (0x3F, op("blt", BR32, 2, 0, 0)),
    (0x40, op("bne.un", BR32, 2, 0, 0)),
    (0x41, op("bge.un", BR32, 2, 0, 0)),
    (0x42, op("bgt.un", BR32, 2, 0, 0)),
    (0x43, op("ble.un", BR32, 2, 0, 0)),
    (0x44, op("blt.un", BR32, 2, 0, 0)),
    (0x45, op("switch", SWITCH, 1, 0, 0)),
    (0x46, op("ldind.i1", NONE, 1, 1, 0)),
    (0x47, op("ldind.u1", NONE, 1, 1, 0)),
    (0x48, op("ldind.i2", NONE, 1, 1, 0)),
    (0x49, op("ldind.u2", NONE, 1, 1, 0)),
    (0x4A, op("ldind.i4", NONE, 1, 1, 0)),
    (0x4B, op("ldind.u4", NONE, 1, 1, 0)),
    (0x4C, op("ldind.i8", NONE, 1, 1, 0)),
    (0x4D, op("ldind.i", NONE, 1, 1, 0)),
    (0x4E, op("ldind.r4", NONE, 1, 1, 0)),
    (0x4F, op("ldind.r8", NONE, 1, 1, 0)),
    (0x50, op("ldind.ref", NONE, 1, 1, 0)),
    (0x51, op("stind.ref", NONE, 2, 0, 0)),
    (0x52, op("stind.i1", NONE, 2, 0, 0)),
    (0x53, op("stind.i2", NONE, 2, 0, 0)),
    (0x54, op("stind.i4", NONE, 2, 0, 0)),
    (0x55, op("stind.i8", NONE, 2, 0, 0)),
    (0x56, op("stind.r4", NONE, 2, 0, 0)),
    (0x57, op("stind.r8", NONE, 2, 0, 0)),
    (0x58, op("add", NONE, 2, 1, 0)),
    (0x59, op("sub", NONE, 2, 1, 0)),
    (0x5A, op("mul", NONE, 2, 1, 0)),
    (0x5B, op("div", NONE, 2, 1, 0)),
    (0x5C, op("div.un", NONE, 2, 1, 0)),
    (0x5D, op("rem", NONE, 2, 1, 0)),
    (0x5E, op("rem.un", NONE, 2, 1, 0)),
    (0x5F, op("and", NONE, 2, 1, 0)),
    (0x60, op("or", NONE, 2, 1, 0)),
    (0x61, op("xor", NONE, 2, 1, 0)),
    (0x62, op("shl", NONE, 2, 1, 0)),
    (0x63, op("shr", NONE, 2, 1, 0)),
    (0x64, op("shr.un", NONE, 2, 1, 0)),
    (0x65, op("neg", NONE, 1, 1, 0)),
    (0x66, op("not", NONE, 1, 1, 0)),
    (0x67, op("conv.i1", NONE, 1, 1, 0)),
    (0x68, op("conv.i2", NONE, 1, 1, 0)),
    (0x69, op("conv.i4", NONE, 1, 1, 0)),
    (0x6A, op("conv.i8", NONE, 1, 1, 0)),
    (0x6B, op("conv.r4", NONE, 1, 1, 0)),
    (0x6C, op("conv.r8", NONE, 1, 1, 0)),
    (0x6D, op("conv.u4", NONE, 1, 1, 0)),
    (0x6E, op("conv.u8", NONE, 1, 1, 0)),
    (0x6F, op("callvirt", METHOD, 0, 0, F_SIGNATURE)),
    // Value-type moves. A value wider than one stack slot is counted as one
    // slot here; the decompiler records that limitation in its coverage.
    (0x70, op("cpobj", TYPE, 2, 0, 0)),
    (0x71, op("ldobj", TYPE, 1, 1, 0)),
    (0x72, op("ldstr", STRING, 0, 1, 0)),
    // newobj always pushes the fresh object reference; its pops come from the
    // constructor signature, so it stays signature-dependent.
    (0x73, op("newobj", METHOD, 0, 1, F_SIGNATURE)),
    (0x74, op("castclass", TYPE, 1, 1, 0)),
    (0x75, op("isinst", TYPE, 1, 1, 0)),
    (0x76, op("conv.r.un", NONE, 1, 1, 0)),
    (0x77, op("unused", NONE, 0, 0, 0)),
    (0x78, op("unused", NONE, 0, 0, 0)),
    (0x79, op("unbox", TYPE, 1, 1, 0)),
    (0x7A, op("throw", NONE, 0, 0, F_TERMINATOR)),
    (0x7B, op("ldfld", FIELD, 1, 1, 0)),
    (0x7C, op("ldflda", FIELD, 1, 1, 0)),
    (0x7D, op("stfld", FIELD, 2, 0, 0)),
    (0x7E, op("ldsfld", FIELD, 0, 1, 0)),
    (0x7F, op("ldsflda", FIELD, 0, 1, 0)),
    (0x80, op("stsfld", FIELD, 1, 0, 0)),
    (0x81, op("stobj", TYPE, 2, 0, 0)),
    (0x82, op("conv.ovf.i1.un", NONE, 1, 1, 0)),
    (0x83, op("conv.ovf.i2.un", NONE, 1, 1, 0)),
    (0x84, op("conv.ovf.i4.un", NONE, 1, 1, 0)),
    (0x85, op("conv.ovf.i8.un", NONE, 1, 1, 0)),
    (0x86, op("conv.ovf.u1.un", NONE, 1, 1, 0)),
    (0x87, op("conv.ovf.u2.un", NONE, 1, 1, 0)),
    (0x88, op("conv.ovf.u4.un", NONE, 1, 1, 0)),
    (0x89, op("conv.ovf.u8.un", NONE, 1, 1, 0)),
    (0x8A, op("conv.ovf.i.un", NONE, 1, 1, 0)),
    (0x8B, op("conv.ovf.u.un", NONE, 1, 1, 0)),
    (0x8C, op("box", TYPE, 1, 1, 0)),
    (0x8D, op("newarr", TYPE, 1, 1, 0)),
    (0x8E, op("ldlen", NONE, 1, 1, 0)),
    (0x8F, op("ldelema", TYPE, 2, 1, 0)),
    (0x90, op("ldelem.i1", NONE, 2, 1, 0)),
    (0x91, op("ldelem.u1", NONE, 2, 1, 0)),
    (0x92, op("ldelem.i2", NONE, 2, 1, 0)),
    (0x93, op("ldelem.u2", NONE, 2, 1, 0)),
    (0x94, op("ldelem.i4", NONE, 2, 1, 0)),
    (0x95, op("ldelem.u4", NONE, 2, 1, 0)),
    (0x96, op("ldelem.i8", NONE, 2, 1, 0)),
    (0x97, op("ldelem.i", NONE, 2, 1, 0)),
    (0x98, op("ldelem.r4", NONE, 2, 1, 0)),
    (0x99, op("ldelem.r8", NONE, 2, 1, 0)),
    (0x9A, op("ldelem.ref", NONE, 2, 1, 0)),
    (0x9B, op("stelem.i", NONE, 3, 0, 0)),
    (0x9C, op("stelem.i1", NONE, 3, 0, 0)),
    (0x9D, op("stelem.i2", NONE, 3, 0, 0)),
    (0x9E, op("stelem.i4", NONE, 3, 0, 0)),
    (0x9F, op("stelem.i8", NONE, 3, 0, 0)),
    (0xA0, op("stelem.r4", NONE, 3, 0, 0)),
    (0xA1, op("stelem.r8", NONE, 3, 0, 0)),
    (0xA2, op("stelem.ref", NONE, 3, 0, 0)),
    (0xA3, op("ldelem", TYPE, 2, 1, 0)),
    (0xA4, op("stelem", TYPE, 3, 0, 0)),
    (0xA5, op("unbox.any", TYPE, 1, 1, 0)),
    (0xA6, op("unused", NONE, 0, 0, 0)),
    (0xA7, op("unused", NONE, 0, 0, 0)),
    (0xA8, op("unused", NONE, 0, 0, 0)),
    (0xA9, op("unused", NONE, 0, 0, 0)),
    (0xAA, op("unused", NONE, 0, 0, 0)),
    (0xAB, op("unused", NONE, 0, 0, 0)),
    (0xAC, op("unused", NONE, 0, 0, 0)),
    (0xAD, op("unused", NONE, 0, 0, 0)),
    (0xAE, op("unused", NONE, 0, 0, 0)),
    (0xAF, op("unused", NONE, 0, 0, 0)),
    (0xB0, op("unused", NONE, 0, 0, 0)),
    (0xB1, op("unused", NONE, 0, 0, 0)),
    (0xB2, op("unused", NONE, 0, 0, 0)),
    (0xB3, op("conv.ovf.i1", NONE, 1, 1, 0)),
    (0xB4, op("conv.ovf.u1", NONE, 1, 1, 0)),
    (0xB5, op("conv.ovf.i2", NONE, 1, 1, 0)),
    (0xB6, op("conv.ovf.u2", NONE, 1, 1, 0)),
    (0xB7, op("conv.ovf.i4", NONE, 1, 1, 0)),
    (0xB8, op("conv.ovf.u4", NONE, 1, 1, 0)),
    (0xB9, op("conv.ovf.i8", NONE, 1, 1, 0)),
    (0xBA, op("conv.ovf.u8", NONE, 1, 1, 0)),
    (0xBB, op("unused", NONE, 0, 0, 0)),
    (0xBC, op("unused", NONE, 0, 0, 0)),
    (0xBD, op("unused", NONE, 0, 0, 0)),
    (0xBE, op("unused", NONE, 0, 0, 0)),
    (0xBF, op("unused", NONE, 0, 0, 0)),
    (0xC0, op("unused", NONE, 0, 0, 0)),
    (0xC1, op("unused", NONE, 0, 0, 0)),
    (0xC2, op("refanyval", TYPE, 1, 1, 0)),
    (0xC3, op("ckfinite", NONE, 1, 1, 0)),
    (0xC4, op("unused", NONE, 0, 0, 0)),
    (0xC5, op("unused", NONE, 0, 0, 0)),
    (0xC6, op("mkrefany", TYPE, 1, 1, 0)),
    (0xC7, op("unused", NONE, 0, 0, 0)),
    (0xC8, op("unused", NONE, 0, 0, 0)),
    (0xC9, op("unused", NONE, 0, 0, 0)),
    (0xCA, op("unused", NONE, 0, 0, 0)),
    (0xCB, op("unused", NONE, 0, 0, 0)),
    (0xCC, op("unused", NONE, 0, 0, 0)),
    (0xCD, op("unused", NONE, 0, 0, 0)),
    (0xCE, op("unused", NONE, 0, 0, 0)),
    (0xCF, op("unused", NONE, 0, 0, 0)),
    (0xD0, op("ldtoken", TOK, 0, 1, 0)),
    (0xD1, op("conv.u2", NONE, 1, 1, 0)),
    (0xD2, op("conv.u1", NONE, 1, 1, 0)),
    (0xD3, op("conv.i", NONE, 1, 1, 0)),
    (0xD4, op("conv.ovf.i", NONE, 1, 1, 0)),
    (0xD5, op("conv.ovf.u", NONE, 1, 1, 0)),
    (0xD6, op("add.ovf", NONE, 2, 1, 0)),
    (0xD7, op("add.ovf.un", NONE, 2, 1, 0)),
    (0xD8, op("mul.ovf", NONE, 2, 1, 0)),
    (0xD9, op("mul.ovf.un", NONE, 2, 1, 0)),
    (0xDA, op("sub.ovf", NONE, 2, 1, 0)),
    (0xDB, op("sub.ovf.un", NONE, 2, 1, 0)),
    // The shipped reader labels 0xDC "endfault/endfinally"; both are EH
    // terminators with the same static effect, so this lane keeps one row.
    (0xDC, op("endfault/endfinally", NONE, 0, 0, F_TERMINATOR)),
    (0xDD, op("leave", BR32, 0, 0, F_TERMINATOR)),
    (0xDE, op("leave.s", BR8, 0, 0, F_TERMINATOR)),
    (0xDF, op("stind.i", NONE, 2, 0, 0)),
    (0xE0, op("conv.u", NONE, 1, 1, 0)),
    (0xE1, op("unused", NONE, 0, 0, 0)),
    (0xE2, op("unused", NONE, 0, 0, 0)),
    (0xE3, op("unused", NONE, 0, 0, 0)),
    (0xE4, op("unused", NONE, 0, 0, 0)),
    (0xE5, op("unused", NONE, 0, 0, 0)),
    (0xE6, op("unused", NONE, 0, 0, 0)),
    (0xE7, op("unused", NONE, 0, 0, 0)),
    (0xE8, op("unused", NONE, 0, 0, 0)),
    (0xE9, op("unused", NONE, 0, 0, 0)),
    (0xEA, op("unused", NONE, 0, 0, 0)),
    (0xEB, op("unused", NONE, 0, 0, 0)),
    (0xEC, op("unused", NONE, 0, 0, 0)),
    (0xED, op("unused", NONE, 0, 0, 0)),
    (0xEE, op("unused", NONE, 0, 0, 0)),
    (0xEF, op("unused", NONE, 0, 0, 0)),
    (0xF0, op("unused", NONE, 0, 0, 0)),
    (0xF1, op("unused", NONE, 0, 0, 0)),
    (0xF2, op("unused", NONE, 0, 0, 0)),
    (0xF3, op("unused", NONE, 0, 0, 0)),
    (0xF4, op("unused", NONE, 0, 0, 0)),
    (0xF5, op("unused", NONE, 0, 0, 0)),
    (0xF6, op("unused", NONE, 0, 0, 0)),
    (0xF7, op("unused", NONE, 0, 0, 0)),
];

/// The `0xFE` two-byte family. The instruction prefixes (`unaligned.`,
/// `volatile.`, `tail.`, `no.`, `constrained.`, `readonly.`) modify the
/// instruction that follows and carry `F_PREFIX`.
const TWO_BYTE: &[(u8, OpInfo)] = &[
    (0x00, op("arglist", NONE, 0, 1, 0)),
    (0x01, op("ceq", NONE, 2, 1, 0)),
    (0x02, op("cgt", NONE, 2, 1, 0)),
    (0x03, op("cgt.un", NONE, 2, 1, 0)),
    (0x04, op("clt", NONE, 2, 1, 0)),
    (0x05, op("clt.un", NONE, 2, 1, 0)),
    (0x06, op("ldftn", METHOD, 0, 1, 0)),
    (0x07, op("ldvirtftn", METHOD, 0, 1, 0)),
    (0x08, op("unused", NONE, 0, 0, 0)),
    (0x09, op("ldarg", VAR16, 0, 1, 0)),
    (0x0A, op("ldarga", VAR16, 0, 1, 0)),
    (0x0B, op("starg", VAR16, 1, 0, 0)),
    (0x0C, op("ldloc", VAR16, 0, 1, 0)),
    (0x0D, op("ldloca", VAR16, 0, 1, 0)),
    (0x0E, op("stloc", VAR16, 1, 0, 0)),
    (0x0F, op("localloc", NONE, 1, 1, 0)),
    (0x10, op("unused", NONE, 0, 0, 0)),
    (0x11, op("endfilter", NONE, 0, 0, F_TERMINATOR)),
    (0x12, op("unaligned.", U8, 0, 0, F_PREFIX)),
    (0x13, op("volatile.", NONE, 0, 0, F_PREFIX)),
    (0x14, op("tail.", NONE, 0, 0, F_PREFIX)),
    (0x15, op("initobj", TYPE, 1, 0, 0)),
    (0x16, op("constrained.", TYPE, 0, 0, F_PREFIX)),
    (0x17, op("cpblk", NONE, 3, 0, 0)),
    (0x18, op("initblk", NONE, 2, 0, 0)),
    (0x19, op("no.", U8, 0, 0, F_PREFIX)),
    (0x1A, op("rethrow", NONE, 0, 0, F_TERMINATOR)),
    (0x1B, op("unused", NONE, 0, 0, 0)),
    (0x1C, op("sizeof", TYPE, 0, 1, 0)),
    (0x1D, op("refanytype", NONE, 1, 1, 0)),
    (0x1E, op("readonly.", NONE, 0, 0, F_PREFIX)),
    (0x1F, op("unused", NONE, 0, 0, 0)),
    (0x20, op("unused", NONE, 0, 0, 0)),
    (0x21, op("unused", NONE, 0, 0, 0)),
    (0x22, op("unused", NONE, 0, 0, 0)),
];

/// Look up one single-byte opcode. `0xFE` and the reserved tail `0xF8..=0xFF`
/// return `None`.
pub fn lookup_one(op: u8) -> Option<&'static OpInfo> {
    SINGLE.iter().find(|row| row.0 == op).map(|row| &row.1)
}

/// Look up one `0xFE`-family opcode by its second byte.
pub fn lookup_fe(op: u8) -> Option<&'static OpInfo> {
    TWO_BYTE.iter().find(|row| row.0 == op).map(|row| &row.1)
}