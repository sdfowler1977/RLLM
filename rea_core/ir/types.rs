//! Typed SSA IR value and operation vocabulary for the pseudo-code lifter.

use std::fmt;

/// Concrete value type carried by an SSA value or memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IrType {
    Void,
    Bool,
    I8,
    I16,
    I32,
    I64,
    I128,
    U8,
    U16,
    U32,
    U64,
    U128,
    F16,
    F32,
    F64,
    Vec128 {
        lane: VecLane,
        count: u8,
    },
    /// Scalable SVE vector with element size in bits (8/16/32/64).
    SveZ {
        esize: u8,
    },
    /// Scalable SVE predicate register.
    SveP,
    Ptr,
    Unknown,
}

/// Lane width for a 128-bit vector type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecLane {
    I8,
    I16,
    I32,
    I64,
    F16,
    F32,
    F64,
}

impl IrType {
    pub fn bits(self) -> Option<u32> {
        match self {
            IrType::Void => Some(0),
            IrType::Bool => Some(1),
            IrType::I8 | IrType::U8 => Some(8),
            IrType::I16 | IrType::U16 | IrType::F16 => Some(16),
            IrType::I32 | IrType::U32 | IrType::F32 => Some(32),
            IrType::I64 | IrType::U64 | IrType::F64 | IrType::Ptr => Some(64),
            IrType::I128 | IrType::U128 | IrType::Vec128 { .. } => Some(128),
            IrType::SveZ { .. } | IrType::SveP => None,
            IrType::Unknown => None,
        }
    }

    pub fn is_float(self) -> bool {
        matches!(self, IrType::F16 | IrType::F32 | IrType::F64)
    }

    pub fn is_vector(self) -> bool {
        matches!(self, IrType::Vec128 { .. } | IrType::SveZ { .. })
    }

    pub fn c_name(self) -> &'static str {
        match self {
            IrType::Void => "void",
            IrType::Bool => "bool",
            IrType::I8 => "i8",
            IrType::I16 => "i16",
            IrType::I32 => "i32",
            IrType::I64 => "i64",
            IrType::I128 => "i128",
            IrType::U8 => "u8",
            IrType::U16 => "u16",
            IrType::U32 => "u32",
            IrType::U64 => "u64",
            IrType::U128 => "u128",
            IrType::F16 => "f16",
            IrType::F32 => "f32",
            IrType::F64 => "f64",
            IrType::Vec128 { .. } => "v128",
            IrType::SveZ { .. } => "sve_z",
            IrType::SveP => "sve_p",
            IrType::Ptr => "ptr",
            IrType::Unknown => "unknown",
        }
    }

    pub fn from_bits(bits: u32, signed: bool) -> IrType {
        match (bits, signed) {
            (8, true) => IrType::I8,
            (8, false) => IrType::U8,
            (16, true) => IrType::I16,
            (16, false) => IrType::U16,
            (32, true) => IrType::I32,
            (32, false) => IrType::U32,
            (64, true) => IrType::I64,
            (64, false) => IrType::U64,
            (128, true) => IrType::I128,
            (128, false) => IrType::U128,
            _ => IrType::Unknown,
        }
    }

    pub fn vec128(lane: VecLane, count: u8) -> IrType {
        IrType::Vec128 { lane, count }
    }
}

impl fmt::Display for IrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IrType::Vec128 { lane, count } => {
                let lane = match lane {
                    VecLane::I8 => "i8",
                    VecLane::I16 => "i16",
                    VecLane::I32 => "i32",
                    VecLane::I64 => "i64",
                    VecLane::F16 => "f16",
                    VecLane::F32 => "f32",
                    VecLane::F64 => "f64",
                };
                write!(f, "v{count}{lane}")
            }
            IrType::SveZ { esize } => write!(f, "svz{esize}"),
            other => write!(f, "{}", other.c_name()),
        }
    }
}

/// Stable SSA value identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueId(pub u32);

impl ValueId {
    pub const NONE: ValueId = ValueId(u32::MAX);

    pub fn is_none(self) -> bool {
        self.0 == u32::MAX
    }
}

impl fmt::Display for ValueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_none() {
            write!(f, "_")
        } else {
            write!(f, "v{}", self.0)
        }
    }
}

/// Named machine / recovered variable with an SSA version space.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SsaVar {
    pub name: String,
    pub ty: IrType,
}

/// Compare / setcc / csel predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IrPred {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ult,
    Ule,
    Ugt,
    Uge,
    S,
    Ns,
    O,
    No,
    P,
    Np,
    True,
    False,
}

impl IrPred {
    pub fn from_setcc(mnem: &str) -> Option<IrPred> {
        match mnem {
            "sete" | "setz" => Some(IrPred::Eq),
            "setne" | "setnz" => Some(IrPred::Ne),
            "setl" | "setnge" => Some(IrPred::Lt),
            "setle" | "setng" => Some(IrPred::Le),
            "setg" | "setnle" => Some(IrPred::Gt),
            "setge" | "setnl" => Some(IrPred::Ge),
            "seta" | "setnbe" => Some(IrPred::Ugt),
            "setae" | "setnb" | "setnc" => Some(IrPred::Uge),
            "setb" | "setnae" | "setc" => Some(IrPred::Ult),
            "setbe" | "setna" => Some(IrPred::Ule),
            "sets" => Some(IrPred::S),
            "setns" => Some(IrPred::Ns),
            "seto" => Some(IrPred::O),
            "setno" => Some(IrPred::No),
            "setp" | "setpe" => Some(IrPred::P),
            "setnp" | "setpo" => Some(IrPred::Np),
            _ => None,
        }
    }

    pub fn from_cmov(mnem: &str) -> Option<IrPred> {
        let stem = mnem.strip_prefix("cmov").unwrap_or(mnem);
        match stem {
            "e" | "z" => Some(IrPred::Eq),
            "ne" | "nz" => Some(IrPred::Ne),
            "l" | "nge" => Some(IrPred::Lt),
            "le" | "ng" => Some(IrPred::Le),
            "g" | "nle" => Some(IrPred::Gt),
            "ge" | "nl" => Some(IrPred::Ge),
            "a" | "nbe" => Some(IrPred::Ugt),
            "ae" | "nb" | "nc" => Some(IrPred::Uge),
            "b" | "nae" | "c" => Some(IrPred::Ult),
            "be" | "na" => Some(IrPred::Ule),
            "s" => Some(IrPred::S),
            "ns" => Some(IrPred::Ns),
            "o" => Some(IrPred::O),
            "no" => Some(IrPred::No),
            "p" | "pe" => Some(IrPred::P),
            "np" | "po" => Some(IrPred::Np),
            _ => None,
        }
    }

    pub fn from_a64_cond(code: &str) -> IrPred {
        match code {
            "eq" => IrPred::Eq,
            "ne" => IrPred::Ne,
            "hs" | "cs" => IrPred::Uge,
            "lo" | "cc" => IrPred::Ult,
            "mi" => IrPred::S,
            "pl" => IrPred::Ns,
            "vs" => IrPred::O,
            "vc" => IrPred::No,
            "hi" => IrPred::Ugt,
            "ls" => IrPred::Ule,
            "ge" => IrPred::Ge,
            "lt" => IrPred::Lt,
            "gt" => IrPred::Gt,
            "le" => IrPred::Le,
            "al" | "nv" => IrPred::True,
            _ => IrPred::True,
        }
    }

    pub fn flags_expr(self) -> String {
        self.flags_expr_for(super::flags::FlagModel::of(super::Arch::X86_64))
    }

    /// The flag expression this predicate reads under one architecture's flag
    /// model.
    ///
    /// The unsigned family is the same abstract comparison in both
    /// architectures, but the carry bit it reads means opposite things: on
    /// x86 a subtraction's carry is a borrow, so "unsigned above" is a clear
    /// carry; on AArch64 C is the carry out of `a + ~b + 1`, so "unsigned
    /// higher" is a set carry. Rendering the pair with one table described
    /// AArch64's `b.hi` after `cmp` as the fall-through the run did not take.
    /// The signed and zero predicates read the same flags everywhere.
    pub fn flags_expr_for(self, model: super::flags::FlagModel) -> String {
        let above = model.carry_holds_above();
        match self {
            IrPred::Eq => "flags.zero".into(),
            IrPred::Ne => "!flags.zero".into(),
            IrPred::Lt => "flags.negative != flags.overflow".into(),
            IrPred::Le => "flags.zero || flags.negative != flags.overflow".into(),
            IrPred::Gt => "!flags.zero && flags.negative == flags.overflow".into(),
            IrPred::Ge => "flags.negative == flags.overflow".into(),
            IrPred::Ult if above => "!flags.carry".into(),
            IrPred::Ult => "flags.carry".into(),
            IrPred::Ule if above => "!flags.carry || flags.zero".into(),
            IrPred::Ule => "flags.carry || flags.zero".into(),
            IrPred::Ugt if above => "flags.carry && !flags.zero".into(),
            IrPred::Ugt => "!flags.carry && !flags.zero".into(),
            IrPred::Uge if above => "flags.carry".into(),
            IrPred::Uge => "!flags.carry".into(),
            IrPred::S => "flags.negative".into(),
            IrPred::Ns => "!flags.negative".into(),
            IrPred::O => "flags.overflow".into(),
            IrPred::No => "!flags.overflow".into(),
            IrPred::P => "flags.parity".into(),
            IrPred::Np => "!flags.parity".into(),
            IrPred::True => "true".into(),
            IrPred::False => "false".into(),
        }
    }
}

/// Memory access width / shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemShape {
    Scalar {
        bits: u32,
    },
    Pair {
        bits: u32,
    },
    Vector {
        lane: VecLane,
        count: u8,
    },
    Structure {
        regs: u8,
        lane: VecLane,
        count: u8,
        replicate: bool,
    },
}

/// Typed IR operations.
#[derive(Clone, Debug, PartialEq)]
pub enum IrOp {
    Const {
        value: u128,
        ty: IrType,
    },
    Undef {
        ty: IrType,
    },
    Phi {
        ty: IrType,
        incomings: Vec<(usize, ValueId)>,
    },
    Copy {
        value: ValueId,
    },
    Add {
        lhs: ValueId,
        rhs: ValueId,
    },
    Sub {
        lhs: ValueId,
        rhs: ValueId,
    },
    Mul {
        lhs: ValueId,
        rhs: ValueId,
    },
    SDiv {
        lhs: ValueId,
        rhs: ValueId,
    },
    UDiv {
        lhs: ValueId,
        rhs: ValueId,
    },
    SRem {
        lhs: ValueId,
        rhs: ValueId,
    },
    URem {
        lhs: ValueId,
        rhs: ValueId,
    },
    And {
        lhs: ValueId,
        rhs: ValueId,
    },
    Or {
        lhs: ValueId,
        rhs: ValueId,
    },
    Xor {
        lhs: ValueId,
        rhs: ValueId,
    },
    Not {
        value: ValueId,
    },
    Neg {
        value: ValueId,
    },
    Shl {
        value: ValueId,
        amount: ValueId,
    },
    LShr {
        value: ValueId,
        amount: ValueId,
    },
    AShr {
        value: ValueId,
        amount: ValueId,
    },
    Rol {
        value: ValueId,
        amount: ValueId,
    },
    Ror {
        value: ValueId,
        amount: ValueId,
    },
    Rcl {
        value: ValueId,
        amount: ValueId,
        carry: ValueId,
    },
    Rcr {
        value: ValueId,
        amount: ValueId,
        carry: ValueId,
    },
    Shld {
        hi: ValueId,
        lo: ValueId,
        amount: ValueId,
    },
    Shrd {
        lo: ValueId,
        hi: ValueId,
        amount: ValueId,
    },
    Sext {
        value: ValueId,
        to: IrType,
    },
    Zext {
        value: ValueId,
        to: IrType,
    },
    Trunc {
        value: ValueId,
        to: IrType,
    },
    Bitcast {
        value: ValueId,
        to: IrType,
    },
    Bswap {
        value: ValueId,
    },
    ExtractBits {
        value: ValueId,
        lsb: u32,
        width: u32,
    },
    InsertBits {
        dest: ValueId,
        value: ValueId,
        lsb: u32,
        width: u32,
    },
    Clz {
        value: ValueId,
    },
    Cls {
        value: ValueId,
    },
    Ctz {
        value: ValueId,
    },
    Popcnt {
        value: ValueId,
    },
    Rbit {
        value: ValueId,
    },
    Rev {
        value: ValueId,
        size: u32,
    },
    ICmp {
        pred: IrPred,
        lhs: ValueId,
        rhs: ValueId,
    },
    Test {
        lhs: ValueId,
        rhs: ValueId,
    },
    SetCc {
        pred: IrPred,
        flags: ValueId,
    },
    Cmov {
        pred: IrPred,
        flags: ValueId,
        if_true: ValueId,
        if_false: ValueId,
    },
    Load {
        addr: ValueId,
        shape: MemShape,
    },
    Store {
        addr: ValueId,
        value: ValueId,
        shape: MemShape,
    },
    LoadPair {
        addr: ValueId,
        bits: u32,
    },
    StorePair {
        addr: ValueId,
        lo: ValueId,
        hi: ValueId,
        bits: u32,
    },
    LoadStruct {
        addr: ValueId,
        shape: MemShape,
    },
    StoreStruct {
        addr: ValueId,
        values: Vec<ValueId>,
        shape: MemShape,
    },
    FAdd {
        lhs: ValueId,
        rhs: ValueId,
    },
    FSub {
        lhs: ValueId,
        rhs: ValueId,
    },
    FMul {
        lhs: ValueId,
        rhs: ValueId,
    },
    FDiv {
        lhs: ValueId,
        rhs: ValueId,
    },
    FNeg {
        value: ValueId,
    },
    FAbs {
        value: ValueId,
    },
    FSqrt {
        value: ValueId,
    },
    FMin {
        lhs: ValueId,
        rhs: ValueId,
    },
    FMax {
        lhs: ValueId,
        rhs: ValueId,
    },
    /// Minimum/Maximum Number: a quiet NaN operand is ignored and the numeric
    /// operand wins (`fminnm`/`fmaxnm`). `FMin`/`FMax` propagate the NaN
    /// instead (`fmin`/`fmax`), so the two pairs are not interchangeable: the
    /// same inputs that give a number under one give a NaN under the other.
    FMinNm {
        lhs: ValueId,
        rhs: ValueId,
    },
    FMaxNm {
        lhs: ValueId,
        rhs: ValueId,
    },
    FMadd {
        a: ValueId,
        b: ValueId,
        c: ValueId,
    },
    FMsub {
        a: ValueId,
        b: ValueId,
        c: ValueId,
    },
    FNmadd {
        a: ValueId,
        b: ValueId,
        c: ValueId,
    },
    FNmsub {
        a: ValueId,
        b: ValueId,
        c: ValueId,
    },
    FCmp {
        lhs: ValueId,
        rhs: ValueId,
        signaling: bool,
    },
    FCsel {
        pred: IrPred,
        flags: ValueId,
        if_true: ValueId,
        if_false: ValueId,
    },
    FConvert {
        value: ValueId,
        to: IrType,
        signed: bool,
        round: RoundMode,
    },
    FRound {
        value: ValueId,
        mode: RoundMode,
    },
    VBin {
        op: VecBinOp,
        lhs: ValueId,
        rhs: ValueId,
        lane: VecLane,
        count: u8,
        /// Immediate operand for the shift/insert forms (zero when unused).
        imm: u32,
    },
    VUnary {
        op: VecUnaryOp,
        value: ValueId,
        lane: VecLane,
        count: u8,
        /// Immediate operand for the shift forms (zero when unused).
        imm: u32,
    },
    VTernary {
        op: VecTernaryOp,
        a: ValueId,
        b: ValueId,
        c: ValueId,
        lane: VecLane,
        count: u8,
    },
    VPermute {
        op: VecPermuteOp,
        sources: Vec<ValueId>,
        lane: VecLane,
        count: u8,
        imm: u32,
    },
    VReduce {
        op: VecReduceOp,
        value: ValueId,
        lane: VecLane,
        count: u8,
    },
    VDup {
        value: ValueId,
        lane: VecLane,
        count: u8,
    },
    VIns {
        dest: ValueId,
        value: ValueId,
        lane_index: u8,
        lane: VecLane,
    },
    VExtract {
        value: ValueId,
        lane_index: u8,
        lane: VecLane,
        signed: bool,
    },
    /// Element-indexed AdvSIMD operand: the `count` consecutive elements
    /// starting at element `index` of `value`, broadcast across every lane.
    /// `count` is 1 for the plain indexed forms and 2 or 4 for the group forms
    /// (the complex pair of FCMLA, the 2-halfword group of BFDOT, the
    /// 4-byte group of SDOT).
    VIndex {
        value: ValueId,
        index: u32,
        count: u8,
        lane: VecLane,
    },
    VConvert {
        value: ValueId,
        from: VecLane,
        to: VecLane,
        count: u8,
        signed: bool,
    },
    Atomic {
        op: AtomicOp,
        addr: ValueId,
        values: Vec<ValueId>,
        bits: u32,
    },
    Barrier {
        kind: BarrierKind,
    },
    System {
        op: SystemOp,
        args: Vec<ValueId>,
    },
    Intrinsic {
        name: String,
        args: Vec<ValueId>,
        ty: IrType,
    },
    Call {
        target: Option<u64>,
        callee: Option<ValueId>,
        args: Vec<ValueId>,
    },
    Ret {
        value: Option<ValueId>,
    },
    Br {
        target: usize,
    },
    CondBr {
        cond: ValueId,
        if_true: usize,
        if_false: usize,
    },
    Switch {
        index: ValueId,
        cases: Vec<(u64, usize)>,
        default: Option<usize>,
    },
    FlagsAfter {
        mnemonic: String,
        expr: ValueId,
    },
    CompareFlags {
        lhs: ValueId,
        rhs: ValueId,
        kind: CompareKind,
    },
    StackPush {
        value: ValueId,
    },
    StackPop {
        ty: IrType,
    },
    AddressOf {
        expr: String,
        ty: IrType,
    },
    SvePredicated {
        op: SveOp,
        pred: ValueId,
        srcs: Vec<ValueId>,
        esize: u8,
        merging: bool,
    },
    SveWhile {
        cond: IrPred,
        lhs: ValueId,
        rhs: ValueId,
        esize: u8,
    },
    SvePtrue {
        esize: u8,
        pattern: String,
        set_flags: bool,
    },
    SvePfalse,
    SveCnt {
        kind: SveCntKind,
        pattern: String,
        esize: u8,
        imm: i32,
        pred: ValueId,
        src: ValueId,
    },
    SveLoad {
        pred: ValueId,
        addr: ValueId,
        esize: u8,
        signed: bool,
    },
    SveStore {
        pred: ValueId,
        src: ValueId,
        addr: ValueId,
        esize: u8,
    },
    SveCmp {
        pred: IrPred,
        pg: ValueId,
        lhs: ValueId,
        rhs: ValueId,
        esize: u8,
        fp: bool,
    },
    SveReduce {
        op: SveReduceKind,
        pred: ValueId,
        src: ValueId,
        esize: u8,
    },
    SvePtest {
        pg: ValueId,
        pn: ValueId,
    },
    Opaque {
        mnemonic: String,
        operands: Vec<String>,
        ty: IrType,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RoundMode {
    Nearest,
    PosInf,
    NegInf,
    Zero,
    Exact,
    Current,
    /// Round to integral, ties away from zero (`frinta`). Neither `Nearest`
    /// (ties to even) nor `Zero` names this direction: 0.5 rounds to 1 and
    /// -0.5 rounds to -1, which is exactly what the field states.
    AwayZero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompareKind {
    Cmp,
    Cmn,
    Test,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecBinOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Andn,
    Orn,
    Shl,
    SShr,
    UShr,
    SMin,
    SMax,
    UMin,
    UMax,
    Cmeq,
    Cmgt,
    Cmge,
    Cmhi,
    Cmhs,
    Cmtst,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FMin,
    FMax,
    FCmeq,
    FCmgt,
    FCmge,
    Saddl,
    Uaddl,
    Ssubl,
    Usubl,
    Smull,
    Umull,
    // Saturating and halving integer arithmetic (three-same group).
    Sqadd,
    Uqadd,
    Sqsub,
    Uqsub,
    Shadd,
    Uhadd,
    Shsub,
    Uhsub,
    Srhadd,
    Urhadd,
    Sabd,
    Uabd,
    /// Accumulating forms: the destination register is also the left operand.
    Suqadd,
    Usqadd,
    Sadalp,
    Uadalp,
    // Register-specified shifts and the saturating/rounding variants.
    Sshl,
    Ushl,
    Sqshl,
    Uqshl,
    Srshl,
    Urshl,
    Sqrshl,
    Uqrshl,
    /// Shift-and-insert forms: the destination register is also the left operand.
    Sli,
    Sri,
    Ssra,
    Usra,
    Srsra,
    Ursra,
    /// Three-operand pairwise add (the across-lanes form is VecReduceOp::Addp).
    Addp,
    // Saturating doubling multiplies and polynomial multiply.
    Sqdmulh,
    Sqrdmulh,
    Pmul,
    Pmull,
    Pmull2,
    // Pairwise (three-same) and widening/narrowing integer forms.
    SMaxp,
    SMinp,
    UMaxp,
    UMinp,
    Saddl2,
    Uaddl2,
    Ssubl2,
    Usubl2,
    Smull2,
    Umull2,
    Sqdmull,
    Sqdmull2,
    Saddw,
    Saddw2,
    Uaddw,
    Uaddw2,
    Ssubw,
    Ssubw2,
    Usubw,
    Usubw2,
    Addhn,
    Addhn2,
    Raddhn,
    Raddhn2,
    Subhn,
    Subhn2,
    Rsubhn,
    Rsubhn2,
    // Vector floating point.
    FAddp,
    FMaxp,
    FMinp,
    FMaxNmp,
    FMinNmp,
    FMaxNm,
    FMinNm,
    FMulx,
    FRecps,
    FRsqrts,
    Fabd,
    Facge,
    Facgt,
    // Vector crypto: destination accumulating a second source.
    AesE,
    AesD,
    Sha1Su1,
    Sm4E,
    /// `rax1 Vd, Vn, Vm`: destination is not a source.
    Rax1,
    /// `sm4ekey Vd, Vn, Vm`: destination is not a source.
    Sm4EKey,
    /// `xar Vd, Vn, Vm, #shift`: the rotate amount rides in the immediate.
    Xar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecUnaryOp {
    Neg,
    Not,
    Abs,
    Cnt,
    FAbs,
    FNeg,
    FSqrt,
    FRecpe,
    FRsqrte,
    Xtn,
    Sqxtn,
    Uqxtn,
    // Bit and saturating two-register-misc forms.
    Cls,
    Clz,
    Rbit,
    Sqabs,
    Sqneg,
    Urecpe,
    Ursqrte,
    Xtn2,
    Sqxtn2,
    Uqxtn2,
    Sqxtun,
    Sqxtun2,
    /// Compare against zero: the register form is a binary operation, the
    /// zero form takes only the source vector.
    CmeqZero,
    CmgtZero,
    CmgeZero,
    CmleZero,
    CmltZero,
    FCmeqZero,
    FCmgtZero,
    FCmgeZero,
    FCmleZero,
    FCmltZero,
    // Pairwise-add-long forms (two-register-misc).
    Saddlp,
    Uaddlp,
    // Immediate shifts.
    Shl,
    SShr,
    UShr,
    Srshr,
    Urshr,
    /// Shift-left-long: destination lanes are twice the source width.
    Sshll,
    Ushll,
    Sshll2,
    Ushll2,
    Sqshl,
    Uqshl,
    /// Narrowing shifts: destination lanes are half the source width.
    Shrn,
    Shrn2,
    Rshrn,
    Rshrn2,
    Sqshrn,
    Sqshrn2,
    Uqshrn,
    Uqshrn2,
    Sqrshrn,
    Sqrshrn2,
    Uqrshrn,
    Uqrshrn2,
    Sqshrun,
    Sqshrun2,
    Sqrshrun,
    Sqrshrun2,
    Uqrshrun,
    Uqrshrun2,
    Uqshrun,
    Uqshrun2,
    Sqshlu,
    // Vector floating point rounding and conversion.
    Frintn,
    Frintp,
    Frintm,
    Frintz,
    Frinta,
    Frintx,
    Frinti,
    Frint32z,
    Frint32x,
    Frint64z,
    Frint64x,
    Fcvtns,
    Fcvtps,
    Fcvtms,
    Fcvtzs,
    Fcvtas,
    Fcvtnu,
    Fcvtpu,
    Fcvtmu,
    Fcvtzu,
    Fcvtau,
    Scvtf,
    Ucvtf,
    Fcvtl,
    Fcvtl2,
    Fcvtn,
    Fcvtn2,
    Fcvtxn,
    Fcvtxn2,
    Bfcvtn,
    Bfcvtn2,
    // Vector crypto: single source, destination is not an input.
    AesMc,
    AesImc,
    Sha1H,
    Sha256Su0,
    Sha512Su0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecTernaryOp {
    Mla,
    Mls,
    Bsl,
    Bit,
    Bif,
    Fmla,
    Fmls,
    // Absolute-difference accumulate (three-same).
    Saba,
    Uaba,
    Sabal,
    Uabal,
    // Widening multiply-accumulate (three-different group).
    Smlal,
    Smlal2,
    Umlal,
    Umlal2,
    Smlsl,
    Smlsl2,
    Umlsl,
    Umlsl2,
    Sqdmlal,
    Sqdmlal2,
    Sqdmlsl,
    Sqdmlsl2,
    // Saturating rounding doubling multiply-accumulate and dot products.
    Sqrdmlah,
    Sqrdmlsh,
    Sdot,
    Udot,
    Sudot,
    Usdot,
    Bfdot,
    Bfmlalb,
    Bfmlalt,
    // Half-precision widening multiply-accumulate.
    Fmlal,
    Fmlal2,
    Fmlsl,
    Fmlsl2,
    /// FCMLA at the four #<rotate> angles.
    Fcmla0,
    Fcmla90,
    Fcmla180,
    Fcmla270,
    // Vector crypto: three sources, the destination accumulating.
    Sha1C,
    Sha1P,
    Sha1M,
    Sha1Su0,
    Sha256H,
    Sha256H2,
    Sha256Su1,
    Sha512H,
    Sha512H2,
    Sha512Su1,
    Sm3PartW1,
    Sm3PartW2,
    Sm3Tt1a,
    Sm3Tt1b,
    Sm3Tt2a,
    Sm3Tt2b,
    /// `sm3ss1 Vd, Vn, Vm, Va`: the destination is not an input.
    Sm3Ss1,
    /// `eor3 Vd, Vn, Vm, Va`: the destination is not an input.
    Eor3,
    /// `bcax Vd, Vn, Vm, Va`: the destination is not an input.
    Bcax,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecPermuteOp {
    Ext,
    Zip1,
    Zip2,
    Uzp1,
    Uzp2,
    Trn1,
    Trn2,
    Rev16,
    Rev32,
    Rev64,
    Tbl,
    Tbx,
    Shufps,
    Pshufd,
    Punpck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecReduceOp {
    Addv,
    Addp,
    SMaxv,
    SMinv,
    UMaxv,
    UMinv,
    Saddlv,
    Uaddlv,
    FMaxv,
    FMinv,
    FMaxNmv,
    FMinNmv,
}

/// Predicated SVE vector / predicate operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SveOp {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    And,
    Orr,
    Eor,
    Bic,
    Lsl,
    Lsr,
    Asr,
    Mla,
    Mls,
    Mad,
    FAdd,
    FSub,
    FMul,
    FDiv,
    Fmla,
    Fmls,
    FCvt,
    Scvtf,
    FCvts,
    FMin,
    FMax,
    Sel,
    LastA,
    LastB,
    Compact,
    Splice,
    Rev,
    Tbl,
    Dup,
    Mov,
    Index,
    AndPred,
    OrrPred,
    EorPred,
    NotPred,
    PunpkLo,
    PunpkHi,
}

/// SVE element-count / VL increment family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SveCntKind {
    CntB,
    CntH,
    CntW,
    CntD,
    IncB,
    IncH,
    IncW,
    IncD,
    DecB,
    DecH,
    DecW,
    DecD,
    CntP,
    RdVl,
    AddVl,
}

/// SVE horizontal reductions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SveReduceKind {
    Addv,
    Saddv,
    Uaddv,
    Faddv,
    Smaxv,
    Umaxv,
    Sminv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AtomicOp {
    Ldxr,
    Stxr,
    Ldaxr,
    Stlxr,
    Ldar,
    Stlr,
    Cas,
    Swp,
    LdAdd,
    LdClr,
    LdEor,
    LdSet,
    LdSmax,
    LdSmin,
    LdUmax,
    LdUmin,
    Clrex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BarrierKind {
    Dmb,
    Dsb,
    Isb,
    Sb,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SystemOp {
    Mrs { sysreg: String },
    Msr { sysreg: String },
    Svc,
    Hvc,
    Smc,
    Brk,
    Hlt,
    Pac { kind: String },
    Aut { kind: String },
    Xpac { kind: String },
    Crc32 { poly: String },
    Prfm,
    Dc { op: String },
    Ic { op: String },
    At { op: String },
    Tlbi { op: String },
    Hint { name: String },
    Eret { kind: String },
    Sys { spec: String },
    Sysl { spec: String },
    Sev,
    Sevl,
    DaifSet,
    DaifClr,
    Wfi,
    Wfe,
    Yield,
}

/// One SSA instruction: optional defined value plus operation.
#[derive(Clone, Debug)]
pub struct IrInst {
    pub id: ValueId,
    pub ty: IrType,
    pub op: IrOp,
    pub address: Option<u64>,
    pub comment: Option<String>,
}

impl IrInst {
    pub fn new(id: ValueId, ty: IrType, op: IrOp) -> Self {
        Self {
            id,
            ty,
            op,
            address: None,
            comment: None,
        }
    }

    pub fn at(mut self, address: u64) -> Self {
        self.address = Some(address);
        self
    }

    pub fn with_comment(mut self, text: impl Into<String>) -> Self {
        self.comment = Some(text.into());
        self
    }

    pub fn is_pure(&self) -> bool {
        matches!(
            self.op,
            IrOp::Const { .. }
                | IrOp::Undef { .. }
                | IrOp::Phi { .. }
                | IrOp::Copy { .. }
                | IrOp::Add { .. }
                | IrOp::Sub { .. }
                | IrOp::Mul { .. }
                | IrOp::SDiv { .. }
                | IrOp::UDiv { .. }
                | IrOp::SRem { .. }
                | IrOp::URem { .. }
                | IrOp::And { .. }
                | IrOp::Or { .. }
                | IrOp::Xor { .. }
                | IrOp::Not { .. }
                | IrOp::Neg { .. }
                | IrOp::Shl { .. }
                | IrOp::LShr { .. }
                | IrOp::AShr { .. }
                | IrOp::Rol { .. }
                | IrOp::Ror { .. }
                | IrOp::Sext { .. }
                | IrOp::Zext { .. }
                | IrOp::Trunc { .. }
                | IrOp::Bitcast { .. }
                | IrOp::Bswap { .. }
                | IrOp::ExtractBits { .. }
                | IrOp::InsertBits { .. }
                | IrOp::Clz { .. }
                | IrOp::Cls { .. }
                | IrOp::Ctz { .. }
                | IrOp::Popcnt { .. }
                | IrOp::Rbit { .. }
                | IrOp::Rev { .. }
                | IrOp::ICmp { .. }
                | IrOp::Test { .. }
                | IrOp::SetCc { .. }
                | IrOp::Cmov { .. }
                | IrOp::FAdd { .. }
                | IrOp::FSub { .. }
                | IrOp::FMul { .. }
                | IrOp::FDiv { .. }
                | IrOp::FNeg { .. }
                | IrOp::FAbs { .. }
                | IrOp::FSqrt { .. }
                | IrOp::FMin { .. }
                | IrOp::FMax { .. }
                | IrOp::FMinNm { .. }
                | IrOp::FMaxNm { .. }
                | IrOp::FMadd { .. }
                | IrOp::FMsub { .. }
                | IrOp::FNmadd { .. }
                | IrOp::FNmsub { .. }
                | IrOp::FCsel { .. }
                | IrOp::FConvert { .. }
                | IrOp::FRound { .. }
                | IrOp::VBin { .. }
                | IrOp::VUnary { .. }
                | IrOp::VTernary { .. }
                | IrOp::VPermute { .. }
                | IrOp::VReduce { .. }
                | IrOp::VDup { .. }
                | IrOp::VIns { .. }
                | IrOp::VExtract { .. }
                | IrOp::VIndex { .. }
                | IrOp::VConvert { .. }
                | IrOp::AddressOf { .. }
                | IrOp::SvePredicated { .. }
                | IrOp::SveWhile { .. }
                | IrOp::SvePtrue { .. }
                | IrOp::SvePfalse
                | IrOp::SveCnt { .. }
                | IrOp::SveCmp { .. }
                | IrOp::SveReduce { .. }
        )
    }

    pub fn uses(&self) -> Vec<ValueId> {
        use IrOp::*;
        match &self.op {
            Const { .. }
            | Undef { .. }
            | Opaque { .. }
            | Barrier { .. }
            | Br { .. }
            | SvePfalse
            | SvePtrue { .. } => Vec::new(),
            Phi { incomings, .. } => incomings.iter().map(|(_, v)| *v).collect(),
            Copy { value }
            | Not { value }
            | Neg { value }
            | Sext { value, .. }
            | Zext { value, .. }
            | Trunc { value, .. }
            | Bitcast { value, .. }
            | Bswap { value }
            | ExtractBits { value, .. }
            | Clz { value }
            | Cls { value }
            | Ctz { value }
            | Popcnt { value }
            | Rbit { value }
            | Rev { value, .. }
            | Load { addr: value, .. }
            | LoadPair { addr: value, .. }
            | LoadStruct { addr: value, .. }
            | FNeg { value }
            | FAbs { value }
            | FSqrt { value }
            | FConvert { value, .. }
            | FRound { value, .. }
            | VUnary { value, .. }
            | VIndex { value, .. }
            | VReduce { value, .. }
            | VDup { value, .. }
            | VConvert { value, .. }
            | StackPush { value }
            | FlagsAfter { expr: value, .. }
            | Ret { value: Some(value) } => vec![*value],
            System { args, .. } | Intrinsic { args, .. } => args.clone(),
            Add { lhs, rhs }
            | Sub { lhs, rhs }
            | Mul { lhs, rhs }
            | SDiv { lhs, rhs }
            | UDiv { lhs, rhs }
            | SRem { lhs, rhs }
            | URem { lhs, rhs }
            | And { lhs, rhs }
            | Or { lhs, rhs }
            | Xor { lhs, rhs }
            | Shl {
                value: lhs,
                amount: rhs,
            }
            | LShr {
                value: lhs,
                amount: rhs,
            }
            | AShr {
                value: lhs,
                amount: rhs,
            }
            | Rol {
                value: lhs,
                amount: rhs,
            }
            | Ror {
                value: lhs,
                amount: rhs,
            }
            | ICmp { lhs, rhs, .. }
            | Test { lhs, rhs }
            | FAdd { lhs, rhs }
            | FSub { lhs, rhs }
            | FMul { lhs, rhs }
            | FDiv { lhs, rhs }
            | FMin { lhs, rhs }
            | FMax { lhs, rhs }
            | FMinNm { lhs, rhs }
            | FMaxNm { lhs, rhs }
            | FCmp { lhs, rhs, .. }
            | CompareFlags { lhs, rhs, .. }
            | Store {
                addr: lhs,
                value: rhs,
                ..
            }
            | VBin { lhs, rhs, .. } => vec![*lhs, *rhs],
            InsertBits { dest, value, .. } | VIns { dest, value, .. } => vec![*dest, *value],
            Rcl {
                value,
                amount,
                carry,
            }
            | Rcr {
                value,
                amount,
                carry,
            } => {
                vec![*value, *amount, *carry]
            }
            Shld { hi, lo, amount } | Shrd { lo, hi, amount } => vec![*hi, *lo, *amount],
            SetCc { flags, .. } => vec![*flags],
            Cmov {
                flags,
                if_true,
                if_false,
                ..
            }
            | FCsel {
                flags,
                if_true,
                if_false,
                ..
            } => {
                vec![*flags, *if_true, *if_false]
            }
            StorePair { addr, lo, hi, .. } => vec![*addr, *lo, *hi],
            StoreStruct { addr, values, .. } => {
                let mut out = vec![*addr];
                out.extend(values.iter().copied());
                out
            }
            FMadd { a, b, c }
            | FMsub { a, b, c }
            | FNmadd { a, b, c }
            | FNmsub { a, b, c }
            | VTernary { a, b, c, .. } => vec![*a, *b, *c],
            VPermute { sources, .. } => sources.clone(),
            VExtract { value, .. } => vec![*value],
            Atomic { addr, values, .. } => {
                let mut out = vec![*addr];
                out.extend(values.iter().copied());
                out
            }
            Call {
                callee: Some(callee),
                args,
                ..
            } => {
                let mut out = vec![*callee];
                out.extend(args.iter().copied());
                out
            }
            Call {
                callee: None, args, ..
            } => args.clone(),
            CondBr { cond, .. } => vec![*cond],
            Switch { index, .. } => vec![*index],
            Ret { value: None } | StackPop { .. } | AddressOf { .. } => Vec::new(),
            SvePredicated { pred, srcs, .. } => {
                let mut out = Vec::new();
                if !pred.is_none() {
                    out.push(*pred);
                }
                out.extend(srcs.iter().copied());
                out
            }
            SveWhile { lhs, rhs, .. } => vec![*lhs, *rhs],
            SveCnt { pred, src, .. } => {
                let mut out = Vec::new();
                if !pred.is_none() {
                    out.push(*pred);
                }
                if !src.is_none() {
                    out.push(*src);
                }
                out
            }
            SveLoad { pred, addr, .. } => {
                if pred.is_none() {
                    vec![*addr]
                } else {
                    vec![*pred, *addr]
                }
            }
            SveStore {
                pred, src, addr, ..
            } => {
                if pred.is_none() {
                    vec![*src, *addr]
                } else {
                    vec![*pred, *src, *addr]
                }
            }
            SveCmp { pg, lhs, rhs, .. } => {
                if pg.is_none() {
                    vec![*lhs, *rhs]
                } else {
                    vec![*pg, *lhs, *rhs]
                }
            }
            SveReduce { pred, src, .. } => {
                if pred.is_none() {
                    vec![*src]
                } else {
                    vec![*pred, *src]
                }
            }
            SvePtest { pg, pn } => vec![*pg, *pn],
        }
    }
}
