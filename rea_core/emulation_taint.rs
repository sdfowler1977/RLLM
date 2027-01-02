//! Taint and data-dependency tracking for the bounded in-process x86-64
//! emulator: the label model, the per-byte memory taint, the per-byte value
//! taint, and the wording the taint reports use.
//!
//! Novel Rust written for this tree. The design follows the public dynamic
//! taint literature (a label mask carried per byte of memory and propagated
//! through the instruction semantics) and is implemented from scratch here:
//! no code is copied from any other project, no third-party library is
//! linked, and no external program is run.
//!
//! One mask carries three label classes, reported apart from one another:
//!
//!   * input labels, bit 0..15, name the caller's typed inputs arg0..arg15;
//!   * producer labels, bit 16..28, name the built-in libc stub whose model
//!     wrote the byte or produced the value;
//!   * caller-register labels, bit 29..44, name a general register the
//!     caller set directly.
//!
//! A byte with no label at all is a constant as far as data dependence
//! goes: an immediate, a byte of the image's own data, a zeroed page, a
//! byte the code stored from a constant, or a byte a caller-supplied
//! stub wrote. The report says which, so a caller never has to guess
//! what an untainted byte means.

use super::{BUILTIN_NAMES, REG_NAMES};

/// The number of caller-supplied input labels: arg0..arg15.
pub const INPUT_LABELS: u32 = 16;
/// The number of producer labels: one per built-in stub name.
pub const PRODUCER_LABELS: u32 = 13;
/// The number of caller-register labels: one per general register.
pub const REGISTER_LABELS: u32 = 16;

/// The mask bits that name the caller's typed inputs.
pub const INPUT_MASK: u64 = (1u64 << INPUT_LABELS) - 1;
/// The mask bits that name the built-in stub that wrote a byte.
pub const PRODUCER_MASK: u64 = ((1u64 << PRODUCER_LABELS) - 1) << INPUT_LABELS;
/// The mask bits that name a general register the caller set directly.
pub const REGISTER_MASK: u64 = ((1u64 << REGISTER_LABELS) - 1) << (INPUT_LABELS + PRODUCER_LABELS);

/// The label mask of one typed input.
pub fn input_label(index: usize) -> u64 {
    if index < INPUT_LABELS as usize {
        1u64 << index
    } else {
        0
    }
}

/// The producer label of one built-in stub name.
pub fn producer_label(name: &str) -> u64 {
    match BUILTIN_NAMES.iter().position(|candidate| *candidate == name) {
        Some(index) => 1u64 << (INPUT_LABELS + index as u32),
        None => 0,
    }
}

/// The label of one general register the caller set directly.
pub fn register_label(index: usize) -> u64 {
    if index < REGISTER_LABELS as usize {
        1u64 << (INPUT_LABELS + PRODUCER_LABELS + index as u32)
    } else {
        0
    }
}

/// The name of one label bit.
pub fn label_name(bit: u32) -> String {
    if bit < INPUT_LABELS {
        format!("arg{bit}")
    } else if bit < INPUT_LABELS + PRODUCER_LABELS {
        let index = (bit - INPUT_LABELS) as usize;
        BUILTIN_NAMES
            .get(index)
            .map(|name| (*name).to_string())
            .unwrap_or_else(|| format!("label{bit}"))
    } else {
        let index = (bit - INPUT_LABELS - PRODUCER_LABELS) as usize;
        REG_NAMES
            .get(index)
            .map(|name| format!("reg:{name}"))
            .unwrap_or_else(|| format!("label{bit}"))
    }
}

/// The names of the label bits a mask carries, lowest bit first.
pub fn label_names(mask: u64) -> Vec<String> {
    let mut out = Vec::new();
    for bit in 0..64u32 {
        if mask & (1u64 << bit) != 0 {
            out.push(label_name(bit));
        }
    }
    out
}

/// The names of the input labels a mask carries.
pub fn input_names(mask: u64) -> Vec<String> {
    let mut out = Vec::new();
    for bit in 0..INPUT_LABELS {
        if mask & (1u64 << bit) != 0 {
            out.push(format!("arg{bit}"));
        }
    }
    out
}

/// The names of the producer labels a mask carries.
pub fn producer_names(mask: u64) -> Vec<String> {
    let mut out = Vec::new();
    for bit in 0..PRODUCER_LABELS {
        let mask_bit = 1u64 << (INPUT_LABELS + bit);
        if mask & mask_bit != 0 {
            let index = bit as usize;
            if let Some(name) = BUILTIN_NAMES.get(index) {
                out.push((*name).to_string());
            }
        }
    }
    out
}

/// The names of the caller-register labels a mask carries.
pub fn register_names(mask: u64) -> Vec<String> {
    let mut out = Vec::new();
    for bit in 0..REGISTER_LABELS {
        let mask_bit = 1u64 << (INPUT_LABELS + PRODUCER_LABELS + bit);
        if mask & mask_bit != 0 {
            let index = bit as usize;
            if let Some(name) = REG_NAMES.get(index) {
                out.push(format!("reg:{name}"));
            }
        }
    }
    out
}

/// The wording for a mask: the label names, or "none".
pub fn describe_mask(mask: u64) -> String {
    let names = label_names(mask);
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

/// The wording for the sources of a mask: the input and caller-register
/// labels, or "none".
pub fn describe_sources(mask: u64) -> String {
    let mut names = input_names(mask);
    names.extend(register_names(mask));
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

/// The wording for the producers of a mask: the built-in stub names, or
/// "none".
pub fn describe_producers(mask: u64) -> String {
    let names = producer_names(mask);
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

/// The taint of a value: one label mask per byte position, least
/// significant byte first.
#[derive(Clone, Copy, Default)]
pub struct ValueTaint {
    masks: [u64; 8],
}

impl ValueTaint {
    /// The taint of a value nothing depends on.
    pub fn empty() -> Self {
        Self { masks: [0; 8] }
    }

    /// The taint of a value whose every byte depends on the same labels.
    pub fn uniform(mask: u64) -> Self {
        Self { masks: [mask; 8] }
    }

    /// The mask of one byte position.
    pub fn get(&self, position: usize) -> u64 {
        self.masks[position & 7]
    }

    /// Set the mask of one byte position.
    pub fn set(&mut self, position: usize, mask: u64) {
        self.masks[position & 7] = mask;
    }

    /// The union of every byte position's mask.
    pub fn union(&self) -> u64 {
        let mut out = 0;
        for mask in self.masks {
            out |= mask;
        }
        out
    }

    /// The union of the byte positions 0..=position.
    pub fn prefix(&self, position: usize) -> u64 {
        let mut out = 0;
        for index in 0..=position.min(7) {
            out |= self.masks[index];
        }
        out
    }

    /// The byte-wise union of two taints.
    pub fn merged(a: &ValueTaint, b: &ValueTaint) -> ValueTaint {
        let mut out = ValueTaint::empty();
        for index in 0..8 {
            out.set(index, a.get(index) | b.get(index));
        }
        out
    }

    /// The taint of an addition or a subtraction: a result byte depends on
    /// the operand bytes at or below it, because a carry or a borrow
    /// travels upward.
    pub fn carried(a: &ValueTaint, b: &ValueTaint) -> ValueTaint {
        let mut out = ValueTaint::empty();
        let mut running = 0u64;
        for index in 0..8 {
            running |= a.get(index) | b.get(index);
            out.set(index, running);
        }
        out
    }

    /// The byte ranges of a value that carry a label, with the mask of
    /// each range: the from-byte, the byte past the end, and the mask.
    pub fn tainted_ranges(&self, size: usize) -> Vec<(usize, usize, u64)> {
        let mut out: Vec<(usize, usize, u64)> = Vec::new();
        for position in 0..size.min(8) {
            let mask = self.get(position);
            let extends = match out.last() {
                Some(last) => last.2 == mask,
                None => false,
            };
            if extends {
                if let Some(last) = out.last_mut() {
                    last.1 = position + 1;
                }
            } else {
                out.push((position, position + 1, mask));
            }
        }
        out.retain(|(_, _, mask)| *mask != 0);
        out
    }

    /// The union of the byte positions from..=to.
    pub fn window(a: &ValueTaint, from: usize, to: usize) -> u64 {
        let mut out = 0;
        for index in from..=to.min(7) {
            out |= a.get(index);
        }
        out
    }
}

/// A value the machine read: its bits and the taint of each of its bytes.
#[derive(Clone, Copy)]
pub struct Val {
    pub bits: u64,
    pub taint: ValueTaint,
}

impl Val {
    /// A value nothing depends on.
    pub fn plain(bits: u64) -> Val {
        Val { bits, taint: ValueTaint::empty() }
    }
}

/// One run of bytes that share a label mask: (offset, length, mask).
type Run = (u64, u64, u64);

/// The taint of a memory region's bytes, held as sorted runs of bytes
/// that share a label mask. A byte that is not in a run is untainted.
#[derive(Default)]
pub struct ByteTaint {
    runs: Vec<Run>,
}

impl ByteTaint {
    /// An empty taint map.
    pub fn new() -> Self {
        Self { runs: Vec::new() }
    }

    /// The mask of one byte.
    pub fn get(&self, offset: u64) -> u64 {
        let mut low = 0usize;
        let mut high = self.runs.len();
        while low < high {
            let middle = (low + high) / 2;
            let (start, length, mask) = self.runs[middle];
            if offset < start {
                high = middle;
            } else if offset >= start + length {
                low = middle + 1;
            } else {
                return mask;
            }
        }
        0
    }

    /// The masks of `length` bytes from `offset`, byte by byte.
    pub fn range(&self, offset: u64, length: u64) -> Vec<u64> {
        (0..length).map(|index| self.get(offset + index)).collect()
    }

    /// Give the bytes from `offset` for `length` bytes the mask, dropping
    /// the taint of the bytes the mask does not cover. A mask of zero
    /// clears the labels: an untainted overwrite leaves no stale label
    /// behind.
    pub fn set(&mut self, offset: u64, length: u64, mask: u64) {
        if length == 0 {
            return;
        }
        let end = offset + length;
        let mut before: Vec<Run> = Vec::with_capacity(self.runs.len());
        let mut after: Vec<Run> = Vec::with_capacity(self.runs.len());
        let mut tail: Option<Run> = None;
        for run in self.runs.drain(..) {
            let (start, run_length, run_mask) = run;
            let run_end = start + run_length;
            if run_end <= offset {
                before.push(run);
                continue;
            }
            if start >= end {
                after.push(run);
                continue;
            }
            // The run overlaps the new range: keep what is before it and
            // hand back what is after it.
            if start < offset {
                before.push((start, offset - start, run_mask));
            }
            if run_end > end {
                tail = Some((end, run_end - end, run_mask));
            }
        }
        if let Some(tail) = tail {
            after.insert(0, tail);
        }
        if mask != 0 {
            // Merge the new run with a touching run of the same mask.
            let mut merged = false;
            if let Some(last) = before.last_mut() {
                if last.2 == mask && last.0 + last.1 == offset {
                    last.1 += length;
                    if let Some(first) = after.first_mut() {
                        if first.2 == mask && last.0 + last.1 == first.0 {
                            last.1 += first.1;
                            after.remove(0);
                        }
                    }
                    merged = true;
                }
            }
            if !merged {
                if let Some(first) = after.first_mut() {
                    if first.2 == mask && offset + length == first.0 {
                        first.0 = offset;
                        first.1 += length;
                        merged = true;
                    }
                }
            }
            if !merged {
                before.push((offset, length, mask));
            }
        }
        before.extend(after);
        self.runs = before;
    }

    /// The runs, lowest offset first.
    pub fn runs(&self) -> &[Run] {
        &self.runs
    }

    /// How many bytes carry a label.
    pub fn tainted_bytes(&self) -> u64 {
        self.runs.iter().map(|(_, length, _)| *length).sum()
    }
}
