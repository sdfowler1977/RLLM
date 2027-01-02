//! The symbolic value domain: bit-vector terms over the caller's input
//! bytes, the bit-blaster that turns them into clauses, and the evaluator
//! that re-checks a model against them.
//!
//! Novel Rust, no third-party dependency (R1). A term is a bit-vector of
//! width 1, 8, 16, 32 or 64. The leaves are constants and the caller's
//! symbolic input bytes; the operators are the bitwise and arithmetic forms
//! an x86-64 integer instruction produces. Terms are interned, so an equal
//! subterm is one node and the constraint chain is a DAG.
//!
//! Three readers exist for a term, and they must agree:
//!
//! * the bit-blaster turns a term into clauses, so the SAT solver can
//!   decide it;
//! * the renderer prints a term as the constraint a reader can check;
//! * the evaluator computes a term's value under concrete input bytes, so
//!   a model can be checked against the constraints that produced it.

use std::collections::{HashMap, HashSet};

use super::sat::{negate, positive, var, Formula, Lit};

/// One term in the arena.
pub type TermId = u32;

/// The operator a term node holds.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Op {
    /// A constant of the node's width.
    Const,
    /// One byte of the caller's symbolic input.
    Input,
    Not,
    And,
    Or,
    Xor,
    Add,
    Sub,
    /// The carry out of `a + b + cin` at the operands' width.
    AddCout,
    /// The borrow out of `a - b - bin` at the operands' width.
    SubBout,
    Shl,
    Shr,
    Sar,
    /// The high half then the low half.
    Concat,
    /// Bits `hi..=lo` of the operand.
    Extract,
    /// Zero extension to the node's width.
    ZExt,
    /// Sign extension to the node's width.
    SExt,
    Eq,
    Ult,
    Ule,
    Slt,
    Sle,
}

/// One node of the arena.
#[derive(Clone, Copy)]
struct Node {
    op: Op,
    width: u8,
    a: TermId,
    b: TermId,
    imm: u64,
}

/// The interning key of a node.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    op: Op,
    width: u8,
    a: TermId,
    b: TermId,
    imm: u64,
}

/// The mask of a width in bits.
pub fn width_mask(width: u8) -> u64 {
    match width {
        0 => 0,
        64 => u64::MAX,
        other if other > 64 => u64::MAX,
        other => (1u64 << other) - 1,
    }
}

/// The widest term the domain holds. A term's value is a machine word,
/// so no term is wider than 64 bits: the constructors that take a width
/// refuse one that is outside the domain, and the evaluator, whose
/// value is a `u64`, can read every term exactly.
pub const MAX_WIDTH: u8 = 64;

/// The arena of terms.
pub struct Terms {
    nodes: Vec<Node>,
    index: HashMap<Key, TermId>,
}

impl Terms {
    /// A fresh arena.
    pub fn new() -> Terms {
        Terms { nodes: Vec::new(), index: HashMap::new() }
    }

    /// The number of terms the arena holds.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the arena holds no term.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn node(&mut self, op: Op, width: u8, a: TermId, b: TermId, imm: u64) -> TermId {
        let key = Key { op, width, a, b, imm };
        if let Some(existing) = self.index.get(&key) {
            return *existing;
        }
        let id = self.nodes.len() as TermId;
        self.nodes.push(Node { op, width, a, b, imm });
        self.index.insert(key, id);
        id
    }

    /// The width of a term in bits.
    pub fn width(&self, id: TermId) -> u8 {
        self.nodes[id as usize].width
    }

    /// The operator a term holds.
    pub fn op(&self, id: TermId) -> Op {
        self.nodes[id as usize].op
    }

    /// The count of bits a shift term shifts by.
    pub fn shift_amount(&self, id: TermId) -> u8 {
        self.nodes[id as usize].imm as u8
    }

    /// The high bit of an extract term.
    pub fn extract_high(&self, id: TermId) -> u8 {
        (self.nodes[id as usize].imm >> 8) as u8
    }

    /// The low bit of an extract term.
    pub fn extract_low(&self, id: TermId) -> u8 {
        (self.nodes[id as usize].imm & 0xff) as u8
    }

    /// The input byte an input term names.
    pub fn input_index(&self, id: TermId) -> u16 {
        self.nodes[id as usize].imm as u16
    }

    /// The input bytes a term depends on, in order.
    pub fn input_indices(&self, id: TermId) -> Vec<u16> {
        let mut found: Vec<u16> = Vec::new();
        let mut seen: HashSet<TermId> = HashSet::new();
        let mut pending: Vec<TermId> = vec![id];
        while let Some(current) = pending.pop() {
            let node = self.nodes[current as usize];
            match node.op {
                // A constant depends on nothing, and its operands are
                // not terms at all: reading them would name whatever
                // term the arena happened to hold first.
                Op::Const => continue,
                Op::Input => {
                    let index = node.imm as u16;
                    if !found.contains(&index) {
                        found.push(index);
                    }
                    continue;
                }
                _ => {}
            }
            if !seen.insert(current) {
                continue;
            }
            pending.push(node.a);
            // Only the operators with two operands carry a second one:
            // the unary operators leave that field at the arena's first
            // term, and reading it would name an input the term does
            // not depend on.
            if matches!(
                node.op,
                Op::And
                    | Op::Or
                    | Op::Xor
                    | Op::Add
                    | Op::Sub
                    | Op::Eq
                    | Op::Ult
                    | Op::Ule
                    | Op::Slt
                    | Op::Sle
                    | Op::Concat
            ) {
                pending.push(node.b);
            }
            if matches!(node.op, Op::AddCout | Op::SubBout) {
                pending.push(node.imm as TermId);
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    /// The constant a term holds, when it holds one.
    pub fn constant_value(&self, id: TermId) -> Option<u64> {
        let node = self.nodes[id as usize];
        if node.op == Op::Const {
            Some(node.imm)
        } else {
            None
        }
    }

    /// A constant of the given width, when the width is inside the
    /// domain.
    pub fn constant(&mut self, value: u64, width: u8) -> Option<TermId> {
        if width == 0 || width > MAX_WIDTH {
            return None;
        }
        let masked = value & width_mask(width);
        Some(self.node(Op::Const, width, 0, 0, masked))
    }

    /// One byte of the caller's symbolic input.
    pub fn input(&mut self, byte: u16) -> TermId {
        self.node(Op::Input, 8, 0, 0, byte as u64)
    }

    /// The bitwise negation.
    pub fn not(&mut self, term: TermId) -> TermId {
        let width = self.width(term);
        self.node(Op::Not, width, term, 0, 0)
    }

    fn binary(&mut self, op: Op, a: TermId, b: TermId) -> TermId {
        let (a, b, width) = self.align(a, b);
        self.node(op, width, a, b, 0)
    }

    /// Bring two terms to one width: the narrower one is zero-extended.
    fn align(&mut self, a: TermId, b: TermId) -> (TermId, TermId, u8) {
        let width_a = self.width(a);
        let width_b = self.width(b);
        if width_a == width_b {
            return (a, b, width_a);
        }
        if width_a < width_b {
            let extended = self.extend(a, width_b, false);
            (extended, b, width_b)
        } else {
            let extended = self.extend(b, width_a, false);
            (a, extended, width_a)
        }
    }

    /// Bring two terms to one width for a signed comparison: the narrower
    /// one is sign-extended, so a negative value stays negative.
    fn align_signed(&mut self, a: TermId, b: TermId) -> (TermId, TermId, u8) {
        let width_a = self.width(a);
        let width_b = self.width(b);
        if width_a == width_b {
            return (a, b, width_a);
        }
        if width_a < width_b {
            let extended = self.extend(a, width_b, true);
            (extended, b, width_b)
        } else {
            let extended = self.extend(b, width_a, true);
            (a, extended, width_a)
        }
    }

    /// The bitwise and.
    pub fn and(&mut self, a: TermId, b: TermId) -> TermId {
        self.binary(Op::And, a, b)
    }

    /// The bitwise or.
    pub fn or(&mut self, a: TermId, b: TermId) -> TermId {
        self.binary(Op::Or, a, b)
    }

    /// The bitwise exclusive or.
    pub fn xor(&mut self, a: TermId, b: TermId) -> TermId {
        self.binary(Op::Xor, a, b)
    }

    /// The sum, modulo the width.
    pub fn add(&mut self, a: TermId, b: TermId) -> TermId {
        self.binary(Op::Add, a, b)
    }

    /// The difference, modulo the width.
    pub fn sub(&mut self, a: TermId, b: TermId) -> TermId {
        self.binary(Op::Sub, a, b)
    }

    /// The carry out of `a + b + cin` at the operands' width.
    pub fn add_carry(&mut self, a: TermId, b: TermId, cin: TermId) -> TermId {
        let (a, b, _) = self.align(a, b);
        self.node(Op::AddCout, 1, a, b, cin as u64)
    }

    /// The borrow out of `a - b - bin` at the operands' width.
    pub fn sub_borrow(&mut self, a: TermId, b: TermId, bin: TermId) -> TermId {
        let (a, b, _) = self.align(a, b);
        self.node(Op::SubBout, 1, a, b, bin as u64)
    }

    /// The left shift by a constant count of bits.
    pub fn shl(&mut self, term: TermId, amount: u8) -> TermId {
        let width = self.width(term);
        self.node(Op::Shl, width, term, 0, amount as u64)
    }

    /// The right shift by a constant count of bits, filling with zeros.
    pub fn shr(&mut self, term: TermId, amount: u8) -> TermId {
        let width = self.width(term);
        self.node(Op::Shr, width, term, 0, amount as u64)
    }

    /// The arithmetic right shift by a constant count of bits.
    pub fn sar(&mut self, term: TermId, amount: u8) -> TermId {
        let width = self.width(term);
        self.node(Op::Sar, width, term, 0, amount as u64)
    }

    /// The high half followed by the low half, when the two halves fit
    /// in one word.
    pub fn concat(&mut self, high: TermId, low: TermId) -> Option<TermId> {
        let width = self.width(high) + self.width(low);
        if width > MAX_WIDTH {
            return None;
        }
        Some(self.node(Op::Concat, width, high, low, 0))
    }

    /// Bits `high..=low` of a term, when the range is inside the term.
    pub fn extract(&mut self, term: TermId, high: u8, low: u8) -> Option<TermId> {
        let width = self.width(term);
        if high < low || high >= width {
            return None;
        }
        Some(self.node(Op::Extract, high - low + 1, term, 0, ((high as u64) << 8) | low as u64))
    }

    /// The zero extension to a width, when the width is inside the
    /// domain.
    pub fn zext(&mut self, term: TermId, width: u8) -> Option<TermId> {
        if width == 0 || width > MAX_WIDTH {
            return None;
        }
        Some(self.extend(term, width, false))
    }

    /// The sign extension to a width, when the width is inside the
    /// domain.
    pub fn sext(&mut self, term: TermId, width: u8) -> Option<TermId> {
        if width == 0 || width > MAX_WIDTH {
            return None;
        }
        Some(self.extend(term, width, true))
    }

    /// Widen or narrow a term to a width. The width is the width of an
    /// existing term, so it is inside the domain by construction.
    fn extend(&mut self, term: TermId, width: u8, sign: bool) -> TermId {
        let current = self.width(term);
        if current == width {
            return term;
        }
        if current > width {
            return self.node(Op::Extract, width, term, 0, (width as u64 - 1) << 8);
        }
        let op = if sign { Op::SExt } else { Op::ZExt };
        self.node(op, width, term, 0, 0)
    }

    /// The equality test: width 1.
    pub fn eq(&mut self, a: TermId, b: TermId) -> TermId {
        let (a, b, _) = self.align(a, b);
        self.node(Op::Eq, 1, a, b, 0)
    }

    /// The unsigned less-than test: width 1.
    pub fn ult(&mut self, a: TermId, b: TermId) -> TermId {
        let (a, b, _) = self.align(a, b);
        self.node(Op::Ult, 1, a, b, 0)
    }

    /// The unsigned less-or-equal test: width 1.
    pub fn ule(&mut self, a: TermId, b: TermId) -> TermId {
        let (a, b, _) = self.align(a, b);
        self.node(Op::Ule, 1, a, b, 0)
    }

    /// The signed less-than test: width 1.
    pub fn slt(&mut self, a: TermId, b: TermId) -> TermId {
        let (a, b, _) = self.align_signed(a, b);
        self.node(Op::Slt, 1, a, b, 0)
    }

    /// The signed less-or-equal test: width 1.
    pub fn sle(&mut self, a: TermId, b: TermId) -> TermId {
        let (a, b, _) = self.align_signed(a, b);
        self.node(Op::Sle, 1, a, b, 0)
    }

    /// The term's rendering, as the constraint a reader can check.
    pub fn render(&self, id: TermId) -> String {
        let mut out = String::new();
        self.render_into(id, &mut out, 0);
        out
    }

    fn render_into(&self, id: TermId, out: &mut String, depth: u32) {
        if depth > 24 {
            out.push_str("...");
            return;
        }
        let node = self.nodes[id as usize];
        let width = node.width;
        match node.op {
            Op::Const => {
                if width == 1 {
                    out.push_str(if node.imm != 0 { "1" } else { "0" });
                } else {
                    out.push_str(&format!("0x{:x}", node.imm));
                }
            }
            Op::Input => {
                out.push_str(&format!("input[{}]", node.imm));
            }
            Op::Not => {
                out.push('~');
                self.render_into(node.a, out, depth + 1);
            }
            Op::And | Op::Or | Op::Xor | Op::Add | Op::Sub => {
                let symbol = match node.op {
                    Op::And => " & ",
                    Op::Or => " | ",
                    Op::Xor => " ^ ",
                    Op::Add => " + ",
                    _ => " - ",
                };
                out.push('(');
                self.render_into(node.a, out, depth + 1);
                out.push_str(symbol);
                self.render_into(node.b, out, depth + 1);
                out.push(')');
            }
            Op::AddCout | Op::SubBout => {
                let symbol = if node.op == Op::AddCout { " + " } else { " - " };
                out.push_str("carry(");
                self.render_into(node.a, out, depth + 1);
                out.push_str(symbol);
                self.render_into(node.b, out, depth + 1);
                out.push(')');
            }
            Op::Shl | Op::Shr | Op::Sar => {
                let symbol = if node.op == Op::Shl { " << " } else { " >> " };
                out.push('(');
                self.render_into(node.a, out, depth + 1);
                out.push_str(symbol);
                out.push_str(&node.imm.to_string());
                out.push(')');
            }
            Op::Concat => {
                out.push_str("concat(");
                self.render_into(node.a, out, depth + 1);
                out.push_str(", ");
                self.render_into(node.b, out, depth + 1);
                out.push(')');
            }
            Op::Extract => {
                let high = (node.imm >> 8) as u8;
                let low = (node.imm & 0xff) as u8;
                out.push_str("bits(");
                self.render_into(node.a, out, depth + 1);
                out.push_str(&format!(", {high}..{low})"));
            }
            Op::ZExt => {
                out.push_str("zext(");
                self.render_into(node.a, out, depth + 1);
                out.push(')');
            }
            Op::SExt => {
                out.push_str("sext(");
                self.render_into(node.a, out, depth + 1);
                out.push(')');
            }
            Op::Eq => {
                out.push('(');
                self.render_into(node.a, out, depth + 1);
                out.push_str(" == ");
                self.render_into(node.b, out, depth + 1);
                out.push(')');
            }
            Op::Ult | Op::Ule | Op::Slt | Op::Sle => {
                let symbol = match node.op {
                    Op::Ult => " <u ",
                    Op::Ule => " <=u ",
                    Op::Slt => " <s ",
                    _ => " <=s ",
                };
                out.push('(');
                self.render_into(node.a, out, depth + 1);
                out.push_str(symbol);
                self.render_into(node.b, out, depth + 1);
                out.push(')');
            }
        }
    }

    /// A term's value under concrete input bytes.
    pub fn evaluate(&self, id: TermId, bytes: &[u8]) -> Option<u64> {
        let mut memo: HashMap<TermId, u64> = HashMap::new();
        self.evaluate_inner(id, bytes, &mut memo, 0)
    }

    fn evaluate_inner(
        &self,
        id: TermId,
        bytes: &[u8],
        memo: &mut HashMap<TermId, u64>,
        depth: u32,
    ) -> Option<u64> {
        if depth > 64 {
            return None;
        }
        if let Some(value) = memo.get(&id) {
            return Some(*value);
        }
        let node = self.nodes[id as usize];
        let width = node.width;
        let mask = width_mask(width);
        let value = match node.op {
            Op::Const => node.imm,
            Op::Input => {
                let index = node.imm as usize;
                let byte = *bytes.get(index)?;
                byte as u64
            }
            Op::Not => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                !a & mask
            }
            Op::And | Op::Or | Op::Xor | Op::Add | Op::Sub => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let b = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                match node.op {
                    Op::And => a & b,
                    Op::Or => a | b,
                    Op::Xor => a ^ b,
                    Op::Add => a.wrapping_add(b) & mask,
                    _ => a.wrapping_sub(b) & mask,
                }
            }
            Op::AddCout => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let b = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                let cin = self.evaluate_inner(node.imm as TermId, bytes, memo, depth + 1)?;
                // The carry is the bit that leaves the operands' width,
                // so the sum is taken unwrapped: a wrapping sum has
                // already thrown the carry away, and a comparison
                // against the width's mask could then never hold.
                let operand_mask = width_mask(self.width(node.a));
                let full = (a & operand_mask) as u128
                    + (b & operand_mask) as u128
                    + (cin & 1) as u128;
                if full > operand_mask as u128 { 1 } else { 0 }
            }
            Op::SubBout => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let b = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                let bin = self.evaluate_inner(node.imm as TermId, bytes, memo, depth + 1)?;
                // The borrow of `a - b - bin` is set when `b + bin`
                // leaves the operands' width, or when it does not and
                // `a` is below it. The sum is unwrapped for the same
                // reason the carry's is: the wrapping sum loses the
                // very bit the borrow reads.
                let operand_mask = width_mask(self.width(node.a));
                let total = (b & operand_mask) as u128 + (bin & 1) as u128;
                let left = (a & operand_mask) as u128;
                if total > operand_mask as u128 || left < total { 1 } else { 0 }
            }
            Op::Shl => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                a.wrapping_shl(node.imm as u32) & mask
            }
            Op::Shr => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                a.wrapping_shr(node.imm as u32) & mask
            }
            Op::Sar => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let shift = node.imm as u32;
                let signed = sign_extend(a, width) >> shift;
                (signed as u64) & mask
            }
            Op::Concat => {
                let high = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let low = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                let low_width = self.width(node.b);
                (high << low_width) | low
            }
            Op::Extract => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let high = (node.imm >> 8) as u8;
                let low = (node.imm & 0xff) as u8;
                (a >> low) & width_mask(high - low + 1)
            }
            Op::ZExt => self.evaluate_inner(node.a, bytes, memo, depth + 1)? & mask,
            Op::SExt => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                (sign_extend(a, self.width(node.a)) as u64) & mask
            }
            Op::Eq => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let b = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                if a == b { 1 } else { 0 }
            }
            Op::Ult => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let b = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                if a < b { 1 } else { 0 }
            }
            Op::Ule => {
                let a = self.evaluate_inner(node.a, bytes, memo, depth + 1)?;
                let b = self.evaluate_inner(node.b, bytes, memo, depth + 1)?;
                if a <= b { 1 } else { 0 }
            }
            Op::Slt => {
                let a = sign_extend(
                    self.evaluate_inner(node.a, bytes, memo, depth + 1)?,
                    self.width(node.a),
                );
                let b = sign_extend(
                    self.evaluate_inner(node.b, bytes, memo, depth + 1)?,
                    self.width(node.b),
                );
                if a < b { 1 } else { 0 }
            }
            Op::Sle => {
                let a = sign_extend(
                    self.evaluate_inner(node.a, bytes, memo, depth + 1)?,
                    self.width(node.a),
                );
                let b = sign_extend(
                    self.evaluate_inner(node.b, bytes, memo, depth + 1)?,
                    self.width(node.b),
                );
                if a <= b { 1 } else { 0 }
            }
        };
        memo.insert(id, value);
        Some(value)
    }
}

/// The sign extension of a value to 64 bits.
pub fn sign_extend(value: u64, width: u8) -> i64 {
    if width >= 64 {
        return value as i64;
    }
    let shift = 64 - width;
    ((value << shift) as i64) >> shift
}

/// The `n`-th child of a term: 0 is the left operand, 1 the right one.
fn child(terms: &Terms, id: TermId, n: u8) -> TermId {
    let node = terms.nodes[id as usize];
    if n == 0 { node.a } else { node.b }
}

/// The carry-in term of a carry or borrow node.
fn carry_child(terms: &Terms, id: TermId) -> TermId {
    terms.nodes[id as usize].imm as TermId
}

/// The bit-blaster: terms become clauses over Boolean variables.
pub struct Blaster<'a> {
    terms: &'a Terms,
    formula: Formula,
    memo: HashMap<TermId, Vec<Lit>>,
    input_bits: HashMap<u16, Vec<Lit>>,
    true_lit: Lit,
    false_lit: Lit,
}

impl<'a> Blaster<'a> {
    /// A blaster over a term arena.
    pub fn new(terms: &'a Terms) -> Blaster<'a> {
        let mut formula = Formula::default();
        let true_var = formula.new_variable();
        let false_var = formula.new_variable();
        // The formula holds `true_var` and refuses `false_var`, so the
        // literal that is true in every model is `true_var` and the one
        // that is false in every model is `false_var` itself. The
        // negation of `false_var` is what the formula asserts, so it
        // must never stand for the false literal.
        formula.assert(positive(true_var));
        formula.assert(negate(positive(false_var)));
        Blaster {
            terms,
            formula,
            memo: HashMap::new(),
            input_bits: HashMap::new(),
            true_lit: positive(true_var),
            false_lit: positive(false_var),
        }
    }

    /// The formula the blast produced.
    pub fn into_formula(self) -> Formula {
        self.formula
    }

    /// The number of clauses the blast produced.
    pub fn clause_count(&self) -> usize {
        self.formula.clauses.len()
    }

    /// The number of variables the blast produced.
    pub fn variable_count(&self) -> u32 {
        self.formula.variables
    }

    fn and_gate(&mut self, a: Lit, b: Lit) -> Lit {
        let out = positive(self.formula.new_variable());
        self.formula.add_clause(&[negate(a), negate(b), out]);
        self.formula.add_clause(&[a, negate(out)]);
        self.formula.add_clause(&[b, negate(out)]);
        out
    }

    fn or_gate(&mut self, a: Lit, b: Lit) -> Lit {
        // `out` is `a OR b`: three clauses say `out` implies the
        // disjunction and that either operand implies `out`. The first
        // clause is `NOT out OR a OR b`, the second is `NOT a OR out` and
        // the third is `NOT b OR out`. Two clauses would not do: the
        // disjunction implying `out` alone leaves `out` free when one
        // operand is the negation of the other.
        let out = positive(self.formula.new_variable());
        self.formula.add_clause(&[negate(out), a, b]);
        self.formula.add_clause(&[negate(a), out]);
        self.formula.add_clause(&[negate(b), out]);
        out
    }

    fn xor_gate(&mut self, a: Lit, b: Lit) -> Lit {
        let out = positive(self.formula.new_variable());
        self.formula.add_clause(&[negate(a), negate(b), negate(out)]);
        self.formula.add_clause(&[negate(a), b, out]);
        self.formula.add_clause(&[a, negate(b), out]);
        self.formula.add_clause(&[a, b, negate(out)]);
        out
    }

    fn ite(&mut self, selector: Lit, then: Lit, other: Lit) -> Lit {
        let out = positive(self.formula.new_variable());
        self.formula.add_clause(&[negate(selector), negate(then), out]);
        self.formula.add_clause(&[negate(selector), then, negate(out)]);
        self.formula.add_clause(&[selector, negate(other), out]);
        self.formula.add_clause(&[selector, other, negate(out)]);
        out
    }

    /// The bits of a term, least significant first.
    pub fn blast(&mut self, id: TermId) -> Vec<Lit> {
        if let Some(bits) = self.memo.get(&id) {
            return bits.clone();
        }
        let node = self.terms.op(id);
        let width = self.terms.width(id);
        let bits = match node {
            Op::Const => {
                let value = self.terms.constant_value(id).unwrap_or(0);
                (0..width)
                    .map(|bit| if value >> bit & 1 == 1 { self.true_lit } else { self.false_lit })
                    .collect()
            }
            Op::Input => {
                let byte = self.input_byte(id);
                byte
            }
            Op::Not => {
                let inner = self.blast(child(self.terms, id, 0));
                inner.iter().map(|lit| negate(*lit)).collect()
            }
            Op::And | Op::Or | Op::Xor => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let mut out = Vec::with_capacity(width as usize);
                for bit in 0..width as usize {
                    let value = match node {
                        Op::And => self.and_gate(left[bit], right[bit]),
                        Op::Or => self.or_gate(left[bit], right[bit]),
                        _ => self.xor_gate(left[bit], right[bit]),
                    };
                    out.push(value);
                }
                out
            }
            Op::Add => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let (sum, _) = self.add_bits(&left, &right, self.false_lit);
                sum
            }
            Op::Sub => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let inverted: Vec<Lit> = right.iter().map(|lit| negate(*lit)).collect();
                let (sum, _) = self.add_bits(&left, &inverted, self.true_lit);
                sum
            }
            Op::AddCout => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let carry_in = self.blast(carry_child(self.terms, id));
                let carry_in = carry_in.first().copied().unwrap_or(self.false_lit);
                let (_, carry) = self.add_bits(&left, &right, carry_in);
                vec![carry]
            }
            Op::SubBout => {
                // The borrow out of `a - b - bin` is the comparison
                // `a < b + bin`: the sum wraps at the operands' width,
                // exactly as the emulator's own flag model computes it.
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let borrow_in = self.blast(carry_child(self.terms, id));
                let borrow_in = borrow_in.first().copied().unwrap_or(self.false_lit);
                // `b + bin` at the operands' width: the borrow-in is one
                // bit wide, so it enters the sum at bit zero as the
                // carry-in of a sum whose other operand is zero.
                let zeros: Vec<Lit> = vec![self.false_lit; left.len()];
                let (sum, carry) = self.add_bits(&right, &zeros, borrow_in);
                // The borrow is set when the sum of `b` and the borrow-in
                // leaves the operands' width, or when `a` is below that
                // sum.
                let inverted: Vec<Lit> = sum.iter().map(|lit| negate(*lit)).collect();
                let (_, below) = self.add_bits(&left, &inverted, self.true_lit);
                vec![self.or_gate(carry, negate(below))]
            }
            Op::Shl | Op::Shr | Op::Sar => {
                let inner = self.blast(child(self.terms, id, 0));
                let amount = self.terms.shift_amount(id) as usize;
                let mut out = vec![self.false_lit; width as usize];
                match node {
                    Op::Shl => {
                        for bit in amount..width as usize {
                            out[bit] = inner[bit - amount];
                        }
                    }
                    Op::Shr => {
                        for bit in 0..width as usize {
                            if bit + amount < width as usize {
                                out[bit] = inner[bit + amount];
                            }
                        }
                    }
                    _ => {
                        let sign = inner[width as usize - 1];
                        for bit in 0..width as usize {
                            if bit + amount < width as usize {
                                out[bit] = inner[bit + amount];
                            } else {
                                out[bit] = sign;
                            }
                        }
                    }
                }
                out
            }
            Op::Concat => {
                let high = self.blast(child(self.terms, id, 0));
                let low = self.blast(child(self.terms, id, 1));
                let mut out = low;
                out.extend(high);
                out
            }
            Op::Extract => {
                let inner = self.blast(child(self.terms, id, 0));
                let high = self.terms.extract_high(id) as usize;
                let low = self.terms.extract_low(id) as usize;
                inner[low..=high].to_vec()
            }
            Op::ZExt => {
                let inner = self.blast(child(self.terms, id, 0));
                let mut out = inner;
                out.resize(width as usize, self.false_lit);
                out
            }
            Op::SExt => {
                let inner = self.blast(child(self.terms, id, 0));
                let sign = *inner.last().unwrap_or(&self.false_lit);
                let mut out = inner;
                out.resize(width as usize, sign);
                out
            }
            Op::Eq => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let mut difference = Vec::with_capacity(left.len());
                for bit in 0..left.len() {
                    difference.push(self.xor_gate(left[bit], right[bit]));
                }
                let mut any = self.false_lit;
                for lit in difference {
                    any = self.or_gate(any, lit);
                }
                vec![negate(any)]
            }
            Op::Ult => {
                // `a < b` is the negated carry of `a + ~b + 1`: that carry
                // is one exactly when `a >= b`.
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let inverted: Vec<Lit> = right.iter().map(|lit| negate(*lit)).collect();
                let (_, carry) = self.add_bits(&left, &inverted, self.true_lit);
                vec![negate(carry)]
            }
            Op::Ule => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let inverted: Vec<Lit> = right.iter().map(|lit| negate(*lit)).collect();
                let (_, carry) = self.add_bits(&left, &inverted, self.true_lit);
                let less = negate(carry);
                let mut difference = Vec::with_capacity(left.len());
                for bit in 0..left.len() {
                    difference.push(self.xor_gate(left[bit], right[bit]));
                }
                let mut any = self.false_lit;
                for lit in difference {
                    any = self.or_gate(any, lit);
                }
                let equal = negate(any);
                vec![self.or_gate(less, equal)]
            }
            Op::Slt => {
                // A signed comparison is the unsigned one with the sign
                // bits flipped.
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let sign = 1u64 << (left.len() - 1);
                let flipped_left: Vec<Lit> = left
                    .iter()
                    .enumerate()
                    .map(|(bit, lit)| if sign >> bit & 1 == 1 { negate(*lit) } else { *lit })
                    .collect();
                let flipped_right: Vec<Lit> = right
                    .iter()
                    .enumerate()
                    .map(|(bit, lit)| if sign >> bit & 1 == 1 { negate(*lit) } else { *lit })
                    .collect();
                let inverted: Vec<Lit> = flipped_right.iter().map(|lit| negate(*lit)).collect();
                let (_, carry) = self.add_bits(&flipped_left, &inverted, self.true_lit);
                vec![negate(carry)]
            }
            Op::Sle => {
                let left = self.blast(child(self.terms, id, 0));
                let right = self.blast(child(self.terms, id, 1));
                let sign = 1u64 << (left.len() - 1);
                let flipped_left: Vec<Lit> = left
                    .iter()
                    .enumerate()
                    .map(|(bit, lit)| if sign >> bit & 1 == 1 { negate(*lit) } else { *lit })
                    .collect();
                let flipped_right: Vec<Lit> = right
                    .iter()
                    .enumerate()
                    .map(|(bit, lit)| if sign >> bit & 1 == 1 { negate(*lit) } else { *lit })
                    .collect();
                let inverted: Vec<Lit> = flipped_right.iter().map(|lit| negate(*lit)).collect();
                let (_, carry) = self.add_bits(&flipped_left, &inverted, self.true_lit);
                let less = negate(carry);
                let mut difference = Vec::with_capacity(left.len());
                for bit in 0..left.len() {
                    difference.push(self.xor_gate(flipped_left[bit], flipped_right[bit]));
                }
                let mut any = self.false_lit;
                for lit in difference {
                    any = self.or_gate(any, lit);
                }
                let equal = negate(any);
                vec![self.or_gate(less, equal)]
            }
        };
        self.memo.insert(id, bits.clone());
        bits
    }

    /// The bits of one symbolic input byte, eight fresh variables.
    fn input_byte(&mut self, id: TermId) -> Vec<Lit> {
        let byte = self.terms.input_index(id);
        if let Some(bits) = self.input_bits.get(&byte) {
            return bits.clone();
        }
        let mut bits = Vec::with_capacity(8);
        for _ in 0..8 {
            bits.push(positive(self.formula.new_variable()));
        }
        self.input_bits.insert(byte, bits.clone());
        bits
    }

    /// The bits of one input byte, created on demand: the caller uses
    /// them to fix the byte's value in a formula.
    pub fn bits_of_input(&mut self, byte: u16) -> Vec<Lit> {
        if let Some(bits) = self.input_bits.get(&byte) {
            return bits.clone();
        }
        let mut bits = Vec::with_capacity(8);
        for _ in 0..8 {
            bits.push(positive(self.formula.new_variable()));
        }
        self.input_bits.insert(byte, bits.clone());
        bits
    }

    /// The sum of two bit vectors and the carry out.
    fn add_bits(&mut self, left: &[Lit], right: &[Lit], carry_in: Lit) -> (Vec<Lit>, Lit) {
        let mut carry = carry_in;
        let mut sum = Vec::with_capacity(left.len());
        for bit in 0..left.len() {
            let first = self.xor_gate(left[bit], right[bit]);
            let value = self.xor_gate(first, carry);
            let generate = self.and_gate(left[bit], right[bit]);
            // The carry out is the incoming carry when the operand bits
            // differ, and the AND of those bits when they agree. That is
            // the same function as `(a AND b) OR ((a XOR b) AND cin)`.
            carry = self.ite(first, carry, generate);
            sum.push(value);
        }
        (sum, carry)
    }

    /// The value of one input byte under a model: the model's bits.
    pub fn byte_value(model: &[bool], bits: &[Lit]) -> u8 {
        let mut value = 0u8;
        for (bit, lit) in bits.iter().enumerate() {
            let set = if lit & 1 == 1 { !model[var(*lit) as usize] } else { model[var(*lit) as usize] };
            if set {
                value |= 1 << bit;
            }
        }
        value
    }
}
