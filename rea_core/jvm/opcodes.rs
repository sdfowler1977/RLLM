//! The JVM opcode table: mnemonic, operand shape and operand-stack effect.
//!
//! The table is written from the JVM specification, not from any other
//! implementation. Slot counts follow the specification's category rules: a
//! `long` or a `double` occupies two operand-stack slots.

/// The value kind of one operand-stack slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Int,
    Long,
    Float,
    Double,
    Ref,
    /// The second half of a category-2 value.
    Top,
    /// Whatever the stack holds at this point.
    Unknown,
}

/// The shape of an opcode's operand bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operand {
    None,
    /// A signed byte immediate.
    Byte,
    /// A signed short immediate.
    Short,
    /// A one-byte local-variable index.
    Local,
    /// A two-byte local-variable index.
    LocalWide,
    /// A one-byte constant-pool index.
    ConstantNarrow,
    /// A two-byte constant-pool index.
    ConstantWide,
    /// A signed two-byte branch offset.
    Branch,
    /// A signed four-byte branch offset.
    BranchWide,
    /// A local index and a signed constant.
    Increment,
    /// A two-byte local index and a signed short constant.
    IncrementWide,
    /// A primitive array type code.
    ArrayType,
    /// `tableswitch`.
    TableSwitch,
    /// `lookupswitch`.
    LookupSwitch,
    /// `invokeinterface`: a constant-pool index and an argument count.
    Interface,
    /// `invokedynamic`: a bootstrap index and two zero bytes.
    InvokeDynamic,
    /// `multianewarray`: a class index and a dimension count.
    MultiArray,
}

/// What one opcode does to the operand stack.
#[derive(Clone, Copy, Debug)]
pub struct OpInfo {
    pub mnemonic: &'static str,
    pub operand: Operand,
    /// The kinds of the slots the opcode pops, bottom first. `Unknown` means
    /// the slot takes whatever kind is on the stack.
    pub pops: &'static [Kind],
    /// The kinds of the slots the opcode pushes, bottom first.
    pub pushes: &'static [Kind],
    /// True when the effect depends on a constant-pool descriptor or on the
    /// kind already on the stack.
    pub dynamic: bool,
}

const NONE: &[Kind] = &[];
const I: &[Kind] = &[Kind::Int];
const L: &[Kind] = &[Kind::Long, Kind::Top];
const F: &[Kind] = &[Kind::Float];
const D: &[Kind] = &[Kind::Double, Kind::Top];
const R: &[Kind] = &[Kind::Ref];
const UNKNOWN: &[Kind] = &[Kind::Unknown];
const UNKNOWN2: &[Kind] = &[Kind::Unknown, Kind::Unknown];
const UNKNOWN3: &[Kind] = &[Kind::Unknown, Kind::Unknown, Kind::Unknown];
const UNKNOWN4: &[Kind] = &[Kind::Unknown, Kind::Unknown, Kind::Unknown, Kind::Unknown];
const UNKNOWN5: &[Kind] = &[Kind::Unknown; 5];
const UNKNOWN6: &[Kind] = &[Kind::Unknown; 6];

/// The table entry for one opcode, or `None` when the opcode is not defined.
pub fn info(opcode: u8) -> Option<OpInfo> {
    let entry = match opcode {
        0x00 => OpInfo { mnemonic: "nop", operand: Operand::None, pops: NONE, pushes: NONE, dynamic: false },
        0x01 => OpInfo { mnemonic: "aconst_null", operand: Operand::None, pops: NONE, pushes: R, dynamic: false },
        0x02 => OpInfo { mnemonic: "iconst_m1", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x03 => OpInfo { mnemonic: "iconst_0", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x04 => OpInfo { mnemonic: "iconst_1", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x05 => OpInfo { mnemonic: "iconst_2", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x06 => OpInfo { mnemonic: "iconst_3", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x07 => OpInfo { mnemonic: "iconst_4", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x08 => OpInfo { mnemonic: "iconst_5", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x09 => OpInfo { mnemonic: "lconst_0", operand: Operand::None, pops: NONE, pushes: L, dynamic: false },
        0x0a => OpInfo { mnemonic: "lconst_1", operand: Operand::None, pops: NONE, pushes: L, dynamic: false },
        0x0b => OpInfo { mnemonic: "fconst_0", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x0c => OpInfo { mnemonic: "fconst_1", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x0d => OpInfo { mnemonic: "fconst_2", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x0e => OpInfo { mnemonic: "dconst_0", operand: Operand::None, pops: NONE, pushes: D, dynamic: false },
        0x0f => OpInfo { mnemonic: "dconst_1", operand: Operand::None, pops: NONE, pushes: D, dynamic: false },
        0x10 => OpInfo { mnemonic: "bipush", operand: Operand::Byte, pops: NONE, pushes: I, dynamic: false },
        0x11 => OpInfo { mnemonic: "sipush", operand: Operand::Short, pops: NONE, pushes: I, dynamic: false },
        0x12 => OpInfo { mnemonic: "ldc", operand: Operand::ConstantNarrow, pops: NONE, pushes: I, dynamic: true },
        0x13 => OpInfo { mnemonic: "ldc_w", operand: Operand::ConstantWide, pops: NONE, pushes: I, dynamic: true },
        0x14 => OpInfo { mnemonic: "ldc2_w", operand: Operand::ConstantWide, pops: NONE, pushes: L, dynamic: true },
        0x15 => OpInfo { mnemonic: "iload", operand: Operand::Local, pops: NONE, pushes: I, dynamic: false },
        0x16 => OpInfo { mnemonic: "lload", operand: Operand::Local, pops: NONE, pushes: L, dynamic: false },
        0x17 => OpInfo { mnemonic: "fload", operand: Operand::Local, pops: NONE, pushes: F, dynamic: false },
        0x18 => OpInfo { mnemonic: "dload", operand: Operand::Local, pops: NONE, pushes: D, dynamic: false },
        0x19 => OpInfo { mnemonic: "aload", operand: Operand::Local, pops: NONE, pushes: R, dynamic: false },
        0x1a => OpInfo { mnemonic: "iload_0", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x1b => OpInfo { mnemonic: "iload_1", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x1c => OpInfo { mnemonic: "iload_2", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x1d => OpInfo { mnemonic: "iload_3", operand: Operand::None, pops: NONE, pushes: I, dynamic: false },
        0x1e => OpInfo { mnemonic: "lload_0", operand: Operand::None, pops: NONE, pushes: L, dynamic: false },
        0x1f => OpInfo { mnemonic: "lload_1", operand: Operand::None, pops: NONE, pushes: L, dynamic: false },
        0x20 => OpInfo { mnemonic: "lload_2", operand: Operand::None, pops: NONE, pushes: L, dynamic: false },
        0x21 => OpInfo { mnemonic: "lload_3", operand: Operand::None, pops: NONE, pushes: L, dynamic: false },
        0x22 => OpInfo { mnemonic: "fload_0", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x23 => OpInfo { mnemonic: "fload_1", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x24 => OpInfo { mnemonic: "fload_2", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x25 => OpInfo { mnemonic: "fload_3", operand: Operand::None, pops: NONE, pushes: F, dynamic: false },
        0x26 => OpInfo { mnemonic: "dload_0", operand: Operand::None, pops: NONE, pushes: D, dynamic: false },
        0x27 => OpInfo { mnemonic: "dload_1", operand: Operand::None, pops: NONE, pushes: D, dynamic: false },
        0x28 => OpInfo { mnemonic: "dload_2", operand: Operand::None, pops: NONE, pushes: D, dynamic: false },
        0x29 => OpInfo { mnemonic: "dload_3", operand: Operand::None, pops: NONE, pushes: D, dynamic: false },
        0x2a => OpInfo { mnemonic: "aload_0", operand: Operand::None, pops: NONE, pushes: R, dynamic: false },
        0x2b => OpInfo { mnemonic: "aload_1", operand: Operand::None, pops: NONE, pushes: R, dynamic: false },
        0x2c => OpInfo { mnemonic: "aload_2", operand: Operand::None, pops: NONE, pushes: R, dynamic: false },
        0x2d => OpInfo { mnemonic: "aload_3", operand: Operand::None, pops: NONE, pushes: R, dynamic: false },
        0x2e => OpInfo { mnemonic: "iaload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: I, dynamic: false },
        0x2f => OpInfo { mnemonic: "laload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: L, dynamic: false },
        0x30 => OpInfo { mnemonic: "faload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: F, dynamic: false },
        0x31 => OpInfo { mnemonic: "daload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: D, dynamic: false },
        0x32 => OpInfo { mnemonic: "aaload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: R, dynamic: false },
        0x33 => OpInfo { mnemonic: "baload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: I, dynamic: false },
        0x34 => OpInfo { mnemonic: "caload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: I, dynamic: false },
        0x35 => OpInfo { mnemonic: "saload", operand: Operand::None, pops: &[Kind::Int, Kind::Ref], pushes: I, dynamic: false },
        0x36 => OpInfo { mnemonic: "istore", operand: Operand::Local, pops: I, pushes: NONE, dynamic: false },
        0x37 => OpInfo { mnemonic: "lstore", operand: Operand::Local, pops: L, pushes: NONE, dynamic: false },
        0x38 => OpInfo { mnemonic: "fstore", operand: Operand::Local, pops: F, pushes: NONE, dynamic: false },
        0x39 => OpInfo { mnemonic: "dstore", operand: Operand::Local, pops: D, pushes: NONE, dynamic: false },
        0x3a => OpInfo { mnemonic: "astore", operand: Operand::Local, pops: R, pushes: NONE, dynamic: false },
        0x3b => OpInfo { mnemonic: "istore_0", operand: Operand::None, pops: I, pushes: NONE, dynamic: false },
        0x3c => OpInfo { mnemonic: "istore_1", operand: Operand::None, pops: I, pushes: NONE, dynamic: false },
        0x3d => OpInfo { mnemonic: "istore_2", operand: Operand::None, pops: I, pushes: NONE, dynamic: false },
        0x3e => OpInfo { mnemonic: "istore_3", operand: Operand::None, pops: I, pushes: NONE, dynamic: false },
        0x3f => OpInfo { mnemonic: "lstore_0", operand: Operand::None, pops: L, pushes: NONE, dynamic: false },
        0x40 => OpInfo { mnemonic: "lstore_1", operand: Operand::None, pops: L, pushes: NONE, dynamic: false },
        0x41 => OpInfo { mnemonic: "lstore_2", operand: Operand::None, pops: L, pushes: NONE, dynamic: false },
        0x42 => OpInfo { mnemonic: "lstore_3", operand: Operand::None, pops: L, pushes: NONE, dynamic: false },
        0x43 => OpInfo { mnemonic: "fstore_0", operand: Operand::None, pops: F, pushes: NONE, dynamic: false },
        0x44 => OpInfo { mnemonic: "fstore_1", operand: Operand::None, pops: F, pushes: NONE, dynamic: false },
        0x45 => OpInfo { mnemonic: "fstore_2", operand: Operand::None, pops: F, pushes: NONE, dynamic: false },
        0x46 => OpInfo { mnemonic: "fstore_3", operand: Operand::None, pops: F, pushes: NONE, dynamic: false },
        0x47 => OpInfo { mnemonic: "dstore_0", operand: Operand::None, pops: D, pushes: NONE, dynamic: false },
        0x48 => OpInfo { mnemonic: "dstore_1", operand: Operand::None, pops: D, pushes: NONE, dynamic: false },
        0x49 => OpInfo { mnemonic: "dstore_2", operand: Operand::None, pops: D, pushes: NONE, dynamic: false },
        0x4a => OpInfo { mnemonic: "dstore_3", operand: Operand::None, pops: D, pushes: NONE, dynamic: false },
        0x4b => OpInfo { mnemonic: "astore_0", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0x4c => OpInfo { mnemonic: "astore_1", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0x4d => OpInfo { mnemonic: "astore_2", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0x4e => OpInfo { mnemonic: "astore_3", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0x4f => OpInfo { mnemonic: "iastore", operand: Operand::None, pops: &[Kind::Int, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x50 => OpInfo { mnemonic: "lastore", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x51 => OpInfo { mnemonic: "fastore", operand: Operand::None, pops: &[Kind::Float, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x52 => OpInfo { mnemonic: "dastore", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x53 => OpInfo { mnemonic: "aastore", operand: Operand::None, pops: &[Kind::Ref, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x54 => OpInfo { mnemonic: "bastore", operand: Operand::None, pops: &[Kind::Int, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x55 => OpInfo { mnemonic: "castore", operand: Operand::None, pops: &[Kind::Int, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x56 => OpInfo { mnemonic: "sastore", operand: Operand::None, pops: &[Kind::Int, Kind::Int, Kind::Ref], pushes: NONE, dynamic: false },
        0x57 => OpInfo { mnemonic: "pop", operand: Operand::None, pops: UNKNOWN, pushes: NONE, dynamic: true },
        0x58 => OpInfo { mnemonic: "pop2", operand: Operand::None, pops: UNKNOWN2, pushes: NONE, dynamic: true },
        0x59 => OpInfo { mnemonic: "dup", operand: Operand::None, pops: UNKNOWN, pushes: UNKNOWN2, dynamic: true },
        0x5a => OpInfo { mnemonic: "dup_x1", operand: Operand::None, pops: UNKNOWN2, pushes: UNKNOWN3, dynamic: true },
        0x5b => OpInfo { mnemonic: "dup_x2", operand: Operand::None, pops: UNKNOWN3, pushes: UNKNOWN4, dynamic: true },
        0x5c => OpInfo { mnemonic: "dup2", operand: Operand::None, pops: UNKNOWN2, pushes: UNKNOWN4, dynamic: true },
        0x5d => OpInfo { mnemonic: "dup2_x1", operand: Operand::None, pops: UNKNOWN3, pushes: UNKNOWN5, dynamic: true },
        0x5e => OpInfo { mnemonic: "dup2_x2", operand: Operand::None, pops: UNKNOWN4, pushes: UNKNOWN6, dynamic: true },
        0x5f => OpInfo { mnemonic: "swap", operand: Operand::None, pops: UNKNOWN2, pushes: UNKNOWN2, dynamic: true },
        0x60 => OpInfo { mnemonic: "iadd", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x61 => OpInfo { mnemonic: "ladd", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x62 => OpInfo { mnemonic: "fadd", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: F, dynamic: false },
        0x63 => OpInfo { mnemonic: "dadd", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: D, dynamic: false },
        0x64 => OpInfo { mnemonic: "isub", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x65 => OpInfo { mnemonic: "lsub", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x66 => OpInfo { mnemonic: "fsub", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: F, dynamic: false },
        0x67 => OpInfo { mnemonic: "dsub", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: D, dynamic: false },
        0x68 => OpInfo { mnemonic: "imul", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x69 => OpInfo { mnemonic: "lmul", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x6a => OpInfo { mnemonic: "fmul", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: F, dynamic: false },
        0x6b => OpInfo { mnemonic: "dmul", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: D, dynamic: false },
        0x6c => OpInfo { mnemonic: "idiv", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x6d => OpInfo { mnemonic: "ldiv", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x6e => OpInfo { mnemonic: "fdiv", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: F, dynamic: false },
        0x6f => OpInfo { mnemonic: "ddiv", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: D, dynamic: false },
        0x70 => OpInfo { mnemonic: "irem", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x71 => OpInfo { mnemonic: "lrem", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x72 => OpInfo { mnemonic: "frem", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: F, dynamic: false },
        0x73 => OpInfo { mnemonic: "drem", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: D, dynamic: false },
        0x74 => OpInfo { mnemonic: "ineg", operand: Operand::None, pops: I, pushes: I, dynamic: false },
        0x75 => OpInfo { mnemonic: "lneg", operand: Operand::None, pops: L, pushes: L, dynamic: false },
        0x76 => OpInfo { mnemonic: "fneg", operand: Operand::None, pops: F, pushes: F, dynamic: false },
        0x77 => OpInfo { mnemonic: "dneg", operand: Operand::None, pops: D, pushes: D, dynamic: false },
        0x78 => OpInfo { mnemonic: "ishl", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x79 => OpInfo { mnemonic: "lshl", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Int], pushes: L, dynamic: false },
        0x7a => OpInfo { mnemonic: "ishr", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x7b => OpInfo { mnemonic: "lshr", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Int], pushes: L, dynamic: false },
        0x7c => OpInfo { mnemonic: "iushr", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x7d => OpInfo { mnemonic: "lushr", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Int], pushes: L, dynamic: false },
        0x7e => OpInfo { mnemonic: "iand", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x7f => OpInfo { mnemonic: "land", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x80 => OpInfo { mnemonic: "ior", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x81 => OpInfo { mnemonic: "lor", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x82 => OpInfo { mnemonic: "ixor", operand: Operand::None, pops: &[Kind::Int, Kind::Int], pushes: I, dynamic: false },
        0x83 => OpInfo { mnemonic: "lxor", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: L, dynamic: false },
        0x84 => OpInfo { mnemonic: "iinc", operand: Operand::Increment, pops: NONE, pushes: NONE, dynamic: false },
        0x85 => OpInfo { mnemonic: "i2l", operand: Operand::None, pops: I, pushes: L, dynamic: false },
        0x86 => OpInfo { mnemonic: "i2f", operand: Operand::None, pops: I, pushes: F, dynamic: false },
        0x87 => OpInfo { mnemonic: "i2d", operand: Operand::None, pops: I, pushes: D, dynamic: false },
        0x88 => OpInfo { mnemonic: "l2i", operand: Operand::None, pops: L, pushes: I, dynamic: false },
        0x89 => OpInfo { mnemonic: "l2f", operand: Operand::None, pops: L, pushes: F, dynamic: false },
        0x8a => OpInfo { mnemonic: "l2d", operand: Operand::None, pops: L, pushes: D, dynamic: false },
        0x8b => OpInfo { mnemonic: "f2i", operand: Operand::None, pops: F, pushes: I, dynamic: false },
        0x8c => OpInfo { mnemonic: "f2l", operand: Operand::None, pops: F, pushes: L, dynamic: false },
        0x8d => OpInfo { mnemonic: "f2d", operand: Operand::None, pops: F, pushes: D, dynamic: false },
        0x8e => OpInfo { mnemonic: "d2i", operand: Operand::None, pops: D, pushes: I, dynamic: false },
        0x8f => OpInfo { mnemonic: "d2l", operand: Operand::None, pops: D, pushes: L, dynamic: false },
        0x90 => OpInfo { mnemonic: "d2f", operand: Operand::None, pops: D, pushes: F, dynamic: false },
        0x91 => OpInfo { mnemonic: "i2b", operand: Operand::None, pops: I, pushes: I, dynamic: false },
        0x92 => OpInfo { mnemonic: "i2c", operand: Operand::None, pops: I, pushes: I, dynamic: false },
        0x93 => OpInfo { mnemonic: "i2s", operand: Operand::None, pops: I, pushes: I, dynamic: false },
        0x94 => OpInfo { mnemonic: "lcmp", operand: Operand::None, pops: &[Kind::Long, Kind::Top, Kind::Long, Kind::Top], pushes: I, dynamic: false },
        0x95 => OpInfo { mnemonic: "fcmpl", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: I, dynamic: false },
        0x96 => OpInfo { mnemonic: "fcmpg", operand: Operand::None, pops: &[Kind::Float, Kind::Float], pushes: I, dynamic: false },
        0x97 => OpInfo { mnemonic: "dcmpl", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: I, dynamic: false },
        0x98 => OpInfo { mnemonic: "dcmpg", operand: Operand::None, pops: &[Kind::Double, Kind::Top, Kind::Double, Kind::Top], pushes: I, dynamic: false },
        0x99 => OpInfo { mnemonic: "ifeq", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0x9a => OpInfo { mnemonic: "ifne", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0x9b => OpInfo { mnemonic: "iflt", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0x9c => OpInfo { mnemonic: "ifge", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0x9d => OpInfo { mnemonic: "ifgt", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0x9e => OpInfo { mnemonic: "ifle", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0x9f => OpInfo { mnemonic: "if_icmpeq", operand: Operand::Branch, pops: &[Kind::Int, Kind::Int], pushes: NONE, dynamic: false },
        0xa0 => OpInfo { mnemonic: "if_icmpne", operand: Operand::Branch, pops: &[Kind::Int, Kind::Int], pushes: NONE, dynamic: false },
        0xa1 => OpInfo { mnemonic: "if_icmplt", operand: Operand::Branch, pops: &[Kind::Int, Kind::Int], pushes: NONE, dynamic: false },
        0xa2 => OpInfo { mnemonic: "if_icmpge", operand: Operand::Branch, pops: &[Kind::Int, Kind::Int], pushes: NONE, dynamic: false },
        0xa3 => OpInfo { mnemonic: "if_icmpgt", operand: Operand::Branch, pops: &[Kind::Int, Kind::Int], pushes: NONE, dynamic: false },
        0xa4 => OpInfo { mnemonic: "if_icmple", operand: Operand::Branch, pops: &[Kind::Int, Kind::Int], pushes: NONE, dynamic: false },
        0xa5 => OpInfo { mnemonic: "if_acmpeq", operand: Operand::Branch, pops: &[Kind::Ref, Kind::Ref], pushes: NONE, dynamic: false },
        0xa6 => OpInfo { mnemonic: "if_acmpne", operand: Operand::Branch, pops: &[Kind::Ref, Kind::Ref], pushes: NONE, dynamic: false },
        0xa7 => OpInfo { mnemonic: "goto", operand: Operand::Branch, pops: NONE, pushes: NONE, dynamic: false },
        0xa8 => OpInfo { mnemonic: "jsr", operand: Operand::Branch, pops: I, pushes: NONE, dynamic: false },
        0xa9 => OpInfo { mnemonic: "ret", operand: Operand::Local, pops: NONE, pushes: NONE, dynamic: false },
        0xaa => OpInfo { mnemonic: "tableswitch", operand: Operand::TableSwitch, pops: I, pushes: NONE, dynamic: false },
        0xab => OpInfo { mnemonic: "lookupswitch", operand: Operand::LookupSwitch, pops: I, pushes: NONE, dynamic: false },
        0xac => OpInfo { mnemonic: "ireturn", operand: Operand::None, pops: I, pushes: NONE, dynamic: false },
        0xad => OpInfo { mnemonic: "lreturn", operand: Operand::None, pops: L, pushes: NONE, dynamic: false },
        0xae => OpInfo { mnemonic: "freturn", operand: Operand::None, pops: F, pushes: NONE, dynamic: false },
        0xaf => OpInfo { mnemonic: "dreturn", operand: Operand::None, pops: D, pushes: NONE, dynamic: false },
        0xb0 => OpInfo { mnemonic: "areturn", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0xb1 => OpInfo { mnemonic: "return", operand: Operand::None, pops: NONE, pushes: NONE, dynamic: false },
        0xb2 => OpInfo { mnemonic: "getstatic", operand: Operand::ConstantWide, pops: NONE, pushes: UNKNOWN, dynamic: true },
        0xb3 => OpInfo { mnemonic: "putstatic", operand: Operand::ConstantWide, pops: UNKNOWN, pushes: NONE, dynamic: true },
        0xb4 => OpInfo { mnemonic: "getfield", operand: Operand::ConstantWide, pops: R, pushes: UNKNOWN, dynamic: true },
        0xb5 => OpInfo { mnemonic: "putfield", operand: Operand::ConstantWide, pops: &[Kind::Unknown, Kind::Ref], pushes: NONE, dynamic: true },
        0xb6 => OpInfo { mnemonic: "invokevirtual", operand: Operand::ConstantWide, pops: UNKNOWN, pushes: UNKNOWN, dynamic: true },
        0xb7 => OpInfo { mnemonic: "invokespecial", operand: Operand::ConstantWide, pops: UNKNOWN, pushes: UNKNOWN, dynamic: true },
        0xb8 => OpInfo { mnemonic: "invokestatic", operand: Operand::ConstantWide, pops: UNKNOWN, pushes: UNKNOWN, dynamic: true },
        0xb9 => OpInfo { mnemonic: "invokeinterface", operand: Operand::Interface, pops: UNKNOWN, pushes: UNKNOWN, dynamic: true },
        0xba => OpInfo { mnemonic: "invokedynamic", operand: Operand::InvokeDynamic, pops: UNKNOWN, pushes: UNKNOWN, dynamic: true },
        0xbb => OpInfo { mnemonic: "new", operand: Operand::ConstantWide, pops: NONE, pushes: R, dynamic: false },
        0xbc => OpInfo { mnemonic: "newarray", operand: Operand::ArrayType, pops: I, pushes: R, dynamic: false },
        0xbd => OpInfo { mnemonic: "anewarray", operand: Operand::ConstantWide, pops: I, pushes: R, dynamic: false },
        0xbe => OpInfo { mnemonic: "arraylength", operand: Operand::None, pops: R, pushes: I, dynamic: false },
        0xbf => OpInfo { mnemonic: "athrow", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0xc0 => OpInfo { mnemonic: "checkcast", operand: Operand::ConstantWide, pops: R, pushes: R, dynamic: false },
        0xc1 => OpInfo { mnemonic: "instanceof", operand: Operand::ConstantWide, pops: R, pushes: I, dynamic: false },
        0xc2 => OpInfo { mnemonic: "monitorenter", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0xc3 => OpInfo { mnemonic: "monitorexit", operand: Operand::None, pops: R, pushes: NONE, dynamic: false },
        0xc4 => OpInfo { mnemonic: "wide", operand: Operand::None, pops: NONE, pushes: NONE, dynamic: false },
        0xc5 => OpInfo { mnemonic: "multianewarray", operand: Operand::MultiArray, pops: UNKNOWN, pushes: R, dynamic: true },
        0xc6 => OpInfo { mnemonic: "ifnull", operand: Operand::Branch, pops: R, pushes: NONE, dynamic: false },
        0xc7 => OpInfo { mnemonic: "ifnonnull", operand: Operand::Branch, pops: R, pushes: NONE, dynamic: false },
        0xc8 => OpInfo { mnemonic: "goto_w", operand: Operand::BranchWide, pops: NONE, pushes: NONE, dynamic: false },
        0xc9 => OpInfo { mnemonic: "jsr_w", operand: Operand::BranchWide, pops: I, pushes: NONE, dynamic: false },
        _ => return None,
    };
    Some(entry)
}

/// True when the opcode ends a basic block by falling through to nothing.
pub fn terminates_flow(opcode: u8) -> bool {
    matches!(opcode, 0xa7 | 0xc8 | 0xac | 0xad | 0xae | 0xaf | 0xb0 | 0xb1 | 0xbf)
}

/// True when the opcode is a conditional branch.
pub fn is_conditional(opcode: u8) -> bool {
    matches!(opcode, 0x99..=0xa6 | 0xc6 | 0xc7)
}

/// True when the opcode reads or writes a local variable.
pub fn touches_local(opcode: u8) -> bool {
    matches!(opcode, 0x15..=0x36 | 0x3b..=0x4e | 0x84 | 0xa9)
}

/// The primitive array type codes `newarray` accepts.
pub fn array_type_name(code: u8) -> Option<&'static str> {
    Some(match code {
        4 => "boolean",
        5 => "char",
        6 => "float",
        7 => "double",
        8 => "byte",
        9 => "short",
        10 => "int",
        11 => "long",
        _ => return None,
    })
}
