//! Bounded in-process multi-architecture function emulation: run one
//! function of one linked image (ELF, PE, or Mach-O) with arguments,
//! stubs and limits, or run until one address, and report what the run
//! produced. Novel Rust. The reference design for the x86-64 integer
//! core is the zword emulate module (Apache-2.0, bloat/research/zword
//! tip 13399e6); the port is novel Rust and no code is copied from it.
//!
//! Architectures: x86-64 (integer + SSE/SSE2 scalar & packed FP/SIMD),
//! AArch64, RISC-V (RV64/RV32 + RVC), and MIPS32/MIPS64. Formats: ELF32
//! and ELF64, PE32+, and Mach-O 64 (including Fat). No byte of the image
//! is executed on the host. Calls into the image are emulated within a
//! depth; calls to libc functions the built-in stubs answer run natively
//! inside the emulator. AVX/x87/MMX and far branches remain named limits
//! on x86-64 where not modelled.
//!
//! Everything this module reports about values is inferred: it is the result
//! of running REA's model of the code, not the code running on the host.

use super::*;
use std::collections::BTreeMap;
use std::path::Path;

#[path = "emulation_taint.rs"]
mod taint;
use self::taint::{ByteTaint, Val, ValueTaint};

#[path = "emulation/image.rs"]
mod image;
pub(crate) use self::image::{Arch, CallingConv, Endian, ImageFormat};

#[path = "emulation/sse.rs"]
mod sse;
pub(crate) use self::sse::{BitKind, IntKind, SseOp, XmmSrc};

#[path = "emulation/abi_float.rs"]
mod abi_float;
pub(crate) use self::abi_float::{
    format_float_bits, is_float_literal, parse_float_literal, plan_placements, ArgClass,
    ArgPlacement, FloatKind,
};

#[path = "emulation/arch_regs.rs"]
mod arch_regs;
pub(crate) use self::arch_regs::{parse_reg_override, RegOverride};

#[path = "emulation/cert_multi.rs"]
pub(crate) mod cert_multi;

#[path = "emulation/avx.rs"]
pub(crate) mod avx;

#[path = "emulation/sve.rs"]
pub(crate) mod sve;

#[path = "emulation/x87.rs"]
pub(crate) mod x87;

#[path = "emulation/riscv.rs"]
pub(crate) mod riscv;

#[path = "emulation/mips.rs"]
pub(crate) mod mips;

#[path = "emulation/aarch64.rs"]
mod aarch64;

// ---------------------------------------------------------------- bounds

pub(crate) const MAX_INPUT_BYTES: u64 = 1 << 30;
pub const DEFAULT_MAX_INSTRUCTIONS: u64 = 1_000_000;
pub const MAX_INSTRUCTIONS: u64 = 50_000_000;
pub const DEFAULT_MAX_DEPTH: u32 = 16;
pub const MAX_DEPTH: u32 = 64;
pub const DEFAULT_MAX_WRITTEN: u64 = 4 << 20;
pub const MAX_WRITTEN: u64 = 64 << 20;
pub const DEFAULT_HEAP: u64 = 16 << 20;
pub const MAX_HEAP: u64 = 256 << 20;
pub const DEFAULT_STACK: u64 = 1 << 20;
pub const MAX_STACK: u64 = 16 << 20;
pub const DEFAULT_WALL_MS: u64 = 10_000;
pub const MAX_WALL_MS: u64 = 120_000;
const MAX_TRACE: usize = 256;
/// How many tainted byte runs the taint report names by default.
pub const DEFAULT_TAINT_MAX_RUNS: usize = 64;
/// The ceiling on the tainted byte runs the taint report names.
pub const MAX_TAINT_MAX_RUNS: usize = 1024;
const MAX_ARGS: usize = 16;
const MAX_REGISTERS: usize = 64;
const MAX_PATCHES: usize = 64;
const MAX_PATCH_BYTES: usize = 1 << 20;
const MAX_STUBS: usize = 256;
const MAX_STUB_WRITES: usize = 16;
const MAX_BUFFER: usize = 1 << 20;
const MAX_BUFFERS_TOTAL: usize = 4 << 20;
const MAX_CALL_ROWS: usize = 256;
const MAX_WRITTEN_ROWS: usize = 32;
/// The most bytes one written range is dumped with. The non-x86 engines put
/// the same cap on the range bytes they record, so one report reads the same
/// whichever engine ran the function.
const MAX_WRITTEN_BYTES: usize = 64;
const MAX_SYMBOLS: usize = 1_000_000;
const MAX_NAME_BYTES: usize = 4096;
const MAX_SECTIONS: usize = 4096;
const MAX_RELA_ENTRIES: usize = 1_000_000;
/// The sentinel the preparation leaves on the stack as the return
/// address of the entry frame. The solver's symbolic machine reads the
/// same value, so the two agree on where a path ends.
pub(crate) const RETURN_SENTINEL: u64 = 0x0000_dead_beef_c0de;
const WALL_CHECK_STEPS: u32 = 1024;
const STRING_SCAN_LIMIT: u64 = 64 << 20;
/// Region bases, placed in high canonical user space so they clear the
/// addresses a static image (0x40_0000) or a PIE's preferred addresses
/// (small offsets) use. A collision with a mapped segment is refused.
pub(crate) const ARGS_BASE: u64 = 0x0000_4000_0000_0000;
pub(crate) const HEAP_BASE: u64 = 0x0000_4100_0000_0000;
pub(crate) const STACK_BASE: u64 = 0x0000_4200_0000_0000;

const INFERRED_NOTE: &str = "Every value here is the result of executing REA's model of the \
     image's bytes (its decoder and instruction semantics), not of running the image on the \
     host. The model stops with a named limit where its instruction classes end instead of \
     guessing.";

// ------------------------------------------------------------- image

pub(crate) use self::image::Seg;

pub(crate) struct EmuElf {
    pub(crate) entry: u64,
    pub(crate) segs: Vec<Seg>,
    /// Symbol name -> address, from .symtab/.strtab, PE exports, or
    /// Mach-O LC_SYMTAB. Function symbols win; a repeated name keeps the
    /// lowest address.
    pub(crate) syms: BTreeMap<String, u64>,
    /// Address -> symbol name, the same table reversed, for naming call
    /// targets and stub resolution.
    pub(crate) addr_names: BTreeMap<u64, String>,
    /// PLT/GOT/IAT resolution: a slot address -> the imported symbol's
    /// name. A memory-indirect call/jump landing on one of these slots
    /// is an import call.
    pub(crate) got_symbols: BTreeMap<u64, String>,
    /// The .plt section's address range, when section headers name it.
    pub(crate) plt_range: Option<(u64, u64)>,
    pub(crate) arch: Arch,
    pub(crate) format: ImageFormat,
    pub(crate) abi: CallingConv,
    pub(crate) endian: Endian,
    pub(crate) word_bits: u8,
    /// RISC-V soft-float ABI (EF_RISCV_FLOAT_ABI_SOFT): floats in GP regs.
    pub(crate) soft_float: bool,
}

/// The image the emulator reads: its segments, its symbols and its
/// entry. The solver reads the same image, so the two cannot disagree
/// about what the code is. Accepts ELF, PE, and Mach-O across the
/// supported architectures.
pub(crate) fn parse_emu_elf(bytes: &[u8]) -> Result<EmuElf> {
    let loaded = image::load_image(bytes)?;
    Ok(EmuElf {
        entry: loaded.entry,
        segs: loaded.segs,
        syms: loaded.syms,
        addr_names: loaded.addr_names,
        got_symbols: loaded.got_symbols,
        plt_range: loaded.plt_range,
        arch: loaded.arch,
        format: loaded.format,
        abi: loaded.abi,
        endian: loaded.endian,
        word_bits: loaded.word_bits,
        soft_float: loaded.soft_float,
    })
}

// ------------------------------------------------------------ memory model

struct MemRegion {
    name: String,
    base: u64,
    data: Vec<u8>,
    /// One bit per byte of `data`: set when the byte was written. Drives
    /// the distinct-byte write accounting and the written-ranges rows.
    touched: Vec<u64>,
    writable: bool,
    /// Set when the heap marked a block freed; only heap regions use it.
    freed: bool,
    /// The label mask of each byte, held as runs. Empty until a tainted
    /// byte is written into the region.
    taint: ByteTaint,
}

impl MemRegion {
    fn new(name: &str, base: u64, data: Vec<u8>, writable: bool) -> Self {
        let words = data.len().div_ceil(64);
        Self {
            name: name.to_string(),
            base,
            data,
            touched: vec![0u64; words],
            writable,
            freed: false,
            taint: ByteTaint::new(),
        }
    }
    fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr - self.base < self.data.len() as u64
    }
    fn index(&self, addr: u64) -> usize {
        (addr - self.base) as usize
    }
}

pub(crate) struct Memory {
    regions: Vec<MemRegion>,
    /// Distinct bytes written so far (a byte re-written counts once).
    written_total: u64,
    written_limit: u64,
    /// Set when a write crossed the written limit, so the run loop can
    /// report the named limit stop instead of a generic fault.
    write_limit_hit: bool,
    /// The bytes read since the last step boundary, as (address, value).
    /// The instruction fetch reads single bytes through `read`, so only the
    /// data reads that `read_range` serves are recorded here. The log is
    /// shared because a data read reaches the memory through a shared
    /// reference, while the run loop owns the memory outright.
    recent_reads: std::cell::RefCell<Vec<(u64, u8)>>,
    /// The bytes written since the last step boundary, as (address, value).
    recent_writes: Vec<(u64, u8)>,
    /// How many entries the two recent logs dropped past their bound.
    recent_dropped: std::cell::Cell<u64>,
}

/// The bound on one step's read and write log. A step that exceeds it keeps
/// its memory effect but loses the tail of the log, and the certificate says
/// so instead of reporting a truncated effect as a whole one.
const RECENT_LOG_LIMIT: usize = 65_536;

impl Memory {
    fn new(written_limit: u64) -> Self {
        Self {
            regions: Vec::new(),
            written_total: 0,
            written_limit,
            write_limit_hit: false,
            recent_reads: std::cell::RefCell::new(Vec::new()),
            recent_writes: Vec::new(),
            recent_dropped: std::cell::Cell::new(0),
        }
    }

    fn add(&mut self, name: &str, base: u64, data: Vec<u8>, writable: bool) -> Result<()> {
        let end = base.checked_add(data.len() as u64).ok_or("a region does not fit an address")?;
        for region in &self.regions {
            let other_end = region.base + region.data.len() as u64;
            if base < other_end && region.base < end {
                return Err(format!(
                    "the region {name} at {base:#x}..{end:#x} collides with {} at \
                     {:#x}..{other_end:#x}",
                    region.name, region.base
                ));
            }
        }
        self.regions.push(MemRegion::new(name, base, data, writable));
        Ok(())
    }

    fn region_at(&self, addr: u64) -> Option<&MemRegion> {
        self.regions.iter().find(|region| region.contains(addr))
    }
    fn region_at_mut(&mut self, addr: u64) -> Option<&mut MemRegion> {
        self.regions.iter_mut().find(|region| region.contains(addr))
    }
    fn try_read(&self, addr: u64) -> Option<u8> {
        let region = self.region_at(addr)?;
        Some(region.data[region.index(addr)])
    }

    fn read(&self, addr: u64) -> Result<u8> {
        self.try_read(addr)
            .ok_or_else(|| format!("read of the unmapped address {addr:#x}"))
    }

    /// Read `len` bytes; the error names the first address that faults.
    fn read_range(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut seen = Vec::with_capacity(len);
        for byte in 0..len as u64 {
            let at = addr.checked_add(byte).ok_or("a read range leaves the address space")?;
            let value = self.read(at)?;
            seen.push((at, value));
            out.push(value);
        }
        let mut log = self.recent_reads.borrow_mut();
        let room = RECENT_LOG_LIMIT.saturating_sub(log.len());
        if seen.len() > room {
            self.recent_dropped.set(self.recent_dropped.get() + (seen.len() - room) as u64);
        }
        for entry in seen.into_iter().take(room) {
            log.push(entry);
        }
        Ok(out)
    }

    fn write(&mut self, addr: u64, value: u8) -> Result<()> {
        match self.write_byte(addr, value) {
            (_, Some(fault)) => Err(fault),
            (_, None) => Ok(()),
        }
    }

    /// Write one byte into memory and report both whether the byte
    /// reached memory and the fault that stopped the write, if any.
    ///
    /// The byte that trips the distinct-written-byte limit is stored
    /// before the fault is raised, so it is both stored and a fault: a
    /// caller that labels what it wrote must count that byte and give
    /// it the label of the value it now holds, or the report would name
    /// a source for a byte that no longer holds it.
    fn write_byte(&mut self, addr: u64, value: u8) -> (bool, Option<String>) {
        // The region borrow is confined to its own block so the recent
        // writes log stays reachable while the region is being updated.
        let first_write = {
            let region = match self.region_at_mut(addr) {
                Some(region) => region,
                None => {
                    return (false, Some(format!("write of the unmapped address {addr:#x}")))
                }
            };
            if !region.writable {
                return (
                    false,
                    Some(format!("write to the read-only address {addr:#x} ({})", region.name)),
                );
            }
            let index = region.index(addr);
            region.data[index] = value;
            let word = index / 64;
            let bit = index % 64;
            let first_write = region.touched[word] & (1u64 << bit) == 0;
            if first_write {
                region.touched[word] |= 1u64 << bit;
            }
            first_write
        };
        if self.recent_writes.len() < RECENT_LOG_LIMIT {
            self.recent_writes.push((addr, value));
        } else {
            let dropped = self.recent_dropped.get();
            self.recent_dropped.set(dropped + 1);
        }
        if first_write {
            self.written_total += 1;
            if self.written_total > self.written_limit {
                self.write_limit_hit = true;
                return (
                    true,
                    Some(format!(
                        "the run wrote more than {} distinct bytes",
                        self.written_limit
                    )),
                );
            }
        }
        (true, None)
    }

    /// Take the reads and writes recorded since the last step boundary.
    fn take_recent(&mut self) -> (Vec<(u64, u8)>, Vec<(u64, u8)>, u64) {
        let reads = std::mem::take(&mut *self.recent_reads.borrow_mut());
        let writes = std::mem::take(&mut self.recent_writes);
        let dropped = self.recent_dropped.take();
        (reads, writes, dropped)
    }

    fn write_range(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        for (offset, byte) in bytes.iter().enumerate() {
            self.write(
                addr.checked_add(offset as u64).ok_or("a write range leaves the address space")?,
                *byte,
            )?;
        }
        Ok(())
    }

    /// Write the bytes into memory and report how many of them were
    /// written before a fault stopped the write.
    ///
    /// A byte that faults before it is stored was not written, so it
    /// does not count. A byte that trips the distinct-written-byte
    /// limit was stored and then the run stopped, so it counts: the
    /// bytes that were written are the bytes the caller must label.
    fn write_count(&mut self, addr: u64, bytes: &[u8]) -> (usize, Option<String>) {
        let mut written = 0usize;
        for (offset, byte) in bytes.iter().enumerate() {
            let at = match addr.checked_add(offset as u64) {
                Some(at) => at,
                None => {
                    return (written, Some("a write range leaves the address space".to_string()))
                }
            };
            let (stored, fault) = self.write_byte(at, *byte);
            if stored {
                written = offset + 1;
            }
            if let Some(fault) = fault {
                return (written, Some(fault));
            }
        }
        (written, None)
    }

    /// Write the bytes into memory and give each written byte the label
    /// mask at the same offset. The write and the labels are one step:
    /// the bytes that were written are the bytes that carry a label, so
    /// a write that faults part way labels only what it wrote and no
    /// byte keeps a label it no longer has. A byte the caller gave no
    /// mask for carries no label at all, so a written byte never keeps
    /// the label of the value it held before.
    fn write_labeled(&mut self, addr: u64, bytes: &[u8], masks: &[u64]) -> Result<()> {
        let (written, fault) = self.write_count(addr, bytes);
        if written <= masks.len() {
            self.taint_write_count(addr, masks, written);
        } else {
            let mut row: Vec<u64> = masks.to_vec();
            row.resize(written, 0);
            self.taint_write_count(addr, &row, written);
        }
        match fault {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }

    /// Write the bytes into memory and give every one of them the same
    /// label mask.
    fn write_labeled_uniform(&mut self, addr: u64, bytes: &[u8], mask: u64) -> Result<()> {
        let (written, fault) = self.write_count(addr, bytes);
        self.taint_span(addr, written as u64, mask);
        match fault {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }

    /// The label mask of one byte: zero when the byte carries no label.
    fn taint_at(&self, addr: u64) -> u64 {
        match self.region_at(addr) {
            Some(region) => region.taint.get(region.index(addr) as u64),
            None => 0,
        }
    }

    /// Give the first `count` bytes of a range their label masks. A
    /// write that stops part way labels only the bytes it wrote, so no
    /// byte keeps a label it no longer has. The labels are grouped into
    /// runs of equal masks before they are stored, so a block of bytes
    /// that share a label costs one run. A mask of zero clears the
    /// labels the bytes held, so an untainted overwrite leaves no stale
    /// label behind.
    fn taint_write_count(&mut self, addr: u64, masks: &[u64], count: usize) {
        let count = count.min(masks.len());
        let mut index = 0usize;
        while index < count {
            let mask = masks[index];
            let mut length = 1usize;
            while index + length < count && masks[index + length] == mask {
                length += 1;
            }
            self.taint_span(addr + index as u64, length as u64, mask);
            index += length;
        }
    }

    /// Give every byte of a range the same label mask.
    fn taint_fill(&mut self, addr: u64, len: u64, mask: u64) {
        if len == 0 {
            return;
        }
        self.taint_span(addr, len, mask);
    }

    /// Give `len` bytes from `addr` the mask, in every mapped region the
    /// range touches. A write that crosses from one region into the next
    /// labels the bytes on both sides, so the bytes on the far side do
    /// not keep the label they held before: a report never names a
    /// source for a byte that no longer holds it.
    fn taint_span(&mut self, addr: u64, len: u64, mask: u64) {
        let mut at = addr;
        let mut left = len;
        while left > 0 {
            let (offset, room) = match self.region_at(at) {
                Some(region) => {
                    let offset = region.index(at) as u64;
                    (offset, region.data.len() as u64 - offset)
                }
                None => return,
            };
            let step = left.min(room);
            if let Some(region) = self.region_at_mut(at) {
                region.taint.set(offset, step, mask);
            }
            at += step;
            left -= step;
        }
    }

    /// The union of the label masks of `len` bytes from `addr`.
    fn taint_range_union(&self, addr: u64, len: u64) -> u64 {
        if let Some(region) = self.region_at(addr) {
            let offset = region.index(addr) as u64;
            let room = region.data.len() as u64 - offset;
            if len <= room {
                return region.taint.range(offset, len).into_iter().fold(0, |union, mask| union | mask);
            }
        }
        let mut out = 0;
        for index in 0..len {
            out |= self.taint_at(addr + index);
        }
        out
    }

    /// The label masks of `len` bytes from `addr`, one mask per byte.
    fn taint_masks(&self, addr: u64, len: u64) -> Vec<u64> {
        (0..len).map(|index| self.taint_at(addr + index)).collect()
    }

    /// The label runs of every region, lowest address first: the address,
    /// the length, and the mask. The region named `skip` is left out.
    fn taint_runs(&self, skip: Option<&str>) -> Vec<(u64, u64, u64)> {
        let mut out = Vec::new();
        for region in &self.regions {
            if let Some(name) = skip {
                if region.name == name {
                    continue;
                }
            }
            for (offset, length, mask) in region.taint.runs() {
                out.push((region.base + offset, *length, *mask));
            }
        }
        out.sort();
        out
    }

    /// How many bytes of the named region carry a label.
    fn taint_bytes_in(&self, name: &str) -> u64 {
        self.regions
            .iter()
            .filter(|region| region.name == name)
            .map(|region| region.taint.tainted_bytes())
            .sum()
    }

    /// Contiguous written ranges, lowest address first, at most `rows`.
    /// Stack bytes are excluded unless `include_stack` names the stack.
    fn written_ranges(&self, rows: usize, include_stack: bool) -> Vec<(u64, u64)> {
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for region in &self.regions {
            if region.touched.iter().all(|word| *word == 0) {
                continue;
            }
            if !include_stack && region.name == "stack" {
                continue;
            }
            let mut start: Option<u64> = None;
            for (index, word) in region.touched.iter().enumerate() {
                for bit in 0..64 {
                    let set = index * 64 + bit;
                    let on = set < region.data.len() && word & (1u64 << bit) != 0;
                    if on && start.is_none() {
                        start = Some(set as u64);
                    } else if !on {
                        if let Some(begin) = start.take() {
                            spans.push((region.base + begin, set as u64 - begin));
                        }
                    }
                }
            }
            if let Some(begin) = start {
                spans.push((region.base + begin, region.data.len() as u64 - begin));
            }
        }
        spans.sort();
        spans.truncate(rows);
        spans
    }
}

/// The x86-64 status flags this emulator tracks.
#[derive(Clone, Copy, Default)]
struct Flags {
    cf: bool,
    pf: bool,
    af: bool,
    zf: bool,
    sf: bool,
    of: bool,
    df: bool,
}

impl Flags {
    /// The flag bits packed into one byte, in the order the certificate
    /// reads them: cf, pf, af, zf, sf, of, df.
    fn pack(&self) -> u8 {
        let mut bits = 0u8;
        if self.cf { bits |= 1; }
        if self.pf { bits |= 2; }
        if self.af { bits |= 4; }
        if self.zf { bits |= 8; }
        if self.sf { bits |= 16; }
        if self.of { bits |= 32; }
        if self.df { bits |= 64; }
        bits
    }

    fn condition(&self, cond: u8) -> bool {
        match cond {
            0x0 => self.of,
            0x1 => !self.of,
            0x2 => self.cf,
            0x3 => !self.cf,
            0x4 => self.zf,
            0x5 => !self.zf,
            0x6 => self.cf || self.zf,
            0x7 => !self.cf && !self.zf,
            0x8 => self.sf,
            0x9 => !self.sf,
            0xa => self.pf,
            0xb => !self.pf,
            0xc => self.sf != self.of,
            0xd => self.sf == self.of,
            0xe => self.zf || self.sf != self.of,
            _ => !self.zf && self.sf == self.of,
        }
    }
}

// The half-byte (adjust) flag, as pure rules owned here: the emulator's
// set_common and set_arith are the consumers, and no other site re-derives
// them. The solver models no af at all and says why at its Flags.
/// The half-byte (adjust) flag of a logic operation: bit 4 of
/// operand^other^result. The manual leaves the logic af undefined; this is
/// the form the emulator has always carried, pinned here as the one rule.
fn af_logic(operand: u64, other: u64, result: u64) -> bool {
    ((operand ^ other ^ result) >> 4) & 1 != 0
}

/// The half-byte (adjust) flag of an addition: a carry out of bit 3, with
/// the carry-in of adc.
fn af_add(a: u64, b: u64, carry_in: u64) -> bool {
    (a & 0xf) + (b & 0xf) + carry_in > 0xf
}

/// The half-byte (adjust) flag of a subtraction: a borrow into bit 4, with
/// the borrow-in of sbb.
fn af_sub(a: u64, b: u64, carry_in: u64) -> bool {
    (a & 0xf) < ((b & 0xf) + carry_in)
}

/// Set sf/zf/pf (and af for the logic forms) from a result.
fn set_common(flags: &mut Flags, result: u64, operand: u64, other: u64, logic: bool) {
    flags.sf = result & (1u64 << 63) != 0;
    flags.zf = result == 0;
    flags.pf = (result as u8).count_ones() % 2 == 0;
    if logic {
        flags.af = af_logic(operand, other, result);
    }
}

/// Arithmetic flags for `a OP b` over `size` bits (32 or 64), `cin` for
/// adc/sbb. `sub` selects the subtraction forms.
fn set_arith(flags: &mut Flags, result: u64, a: u64, b: u64, size: u32, sub: bool, cin: bool) {
    let mask: u64 = if size >= 64 { u64::MAX } else { (1u64 << size) - 1 };
    let result = result & mask;
    let a = a & mask;
    let b = b & mask;
    let sign = 1u64 << (size - 1);
    flags.sf = result & sign != 0;
    flags.zf = result == 0;
    flags.pf = (result as u8).count_ones() % 2 == 0;
    let carry_in = cin as u64;
    if sub {
        let full = b + carry_in;
        flags.cf = a < full || full > mask;
        flags.of = (a ^ b) & (a ^ result) & sign != 0;
        flags.af = af_sub(a, b, carry_in);
    } else {
        let full = a + b + carry_in;
        flags.cf = full > mask;
        flags.of = (a ^ b) & (a ^ result) & sign != 0;
        flags.af = af_add(a, b, carry_in);
    }
}

/// Shift flags: cf is the last bit shifted out; of is only defined for a
/// one-bit shift (result sign XOR cf).
fn set_shift_flags(flags: &mut Flags, result: u64, size: u32, out_bit: bool) {
    let mask: u64 = if size >= 64 { u64::MAX } else { (1u64 << size) - 1 };
    let result = result & mask;
    let sign = 1u64 << (size - 1);
    flags.cf = out_bit;
    flags.of = result & sign != 0;
    flags.sf = result & sign != 0;
    flags.zf = result == 0;
    flags.pf = (result as u8).count_ones() % 2 == 0;
}

// ------------------------------------------------------------- call state

/// Why a run stopped. Every variant names its cause in the report.
pub(crate) enum Stop {
    Returned { value: u64 },
    DepthLimit { depth: u32 },
    InstructionLimit { limit: u64 },
    WrittenLimit { limit: u64 },
    WallClock { limit_ms: u64 },
    Fault { address: u64, why: String },
    Unsupported { address: u64, bytes: Vec<u8>, why: String },
    UnknownCall { target: u64, name: Option<String>, depth: u32 },
    UntilHit { address: u64, hits: u32 },
    Cancelled,
    BadFree { pointer: u64 },
    DivideError { at: u64 },
    /// A stub answered `stop`: the run ends at that stub by request.
    StubStopped,
}

struct CallRow {
    depth: u32,
    target: u64,
    name: String,
    resolved: String,
}

struct TraceRow {
    address: u64,
    bytes: String,
    wrote: String,
}

struct HeapBlock {
    start: u64,
    size: u64,
    freed: bool,
}

#[derive(Clone, Copy)]
enum UnknownCalls {
    Stop,
    Return(u64),
}

#[derive(Clone)]
enum StubReturn {
    Value(u64),
    Arg(usize),
    Keep,
    Stop,
}

#[derive(Clone)]
enum AddrSpec {
    Fixed(u64),
    Arg(usize, u64),
}

#[derive(Clone)]
struct StubWrite {
    at: AddrSpec,
    bytes: Vec<u8>,
}

#[derive(Clone)]
struct StubDef {
    function: String,
    returned: StubReturn,
    writes: Vec<StubWrite>,
}

// ------------------------------------------------------- argument parsing

#[derive(Clone)]
pub(crate) enum ArgSpec {
    Int(u64),
    /// Floating argument: IEEE bits and whether they are single-precision.
    Float { bits: u64, single: bool },
    Place(Vec<u8>),
}

impl ArgSpec {
    pub(crate) fn class(&self) -> ArgClass {
        match self {
            ArgSpec::Int(_) | ArgSpec::Place(_) => ArgClass::Int,
            ArgSpec::Float { single: true, .. } => ArgClass::Float(FloatKind::F32),
            ArgSpec::Float { single: false, .. } => ArgClass::Float(FloatKind::F64),
        }
    }

    /// Bits placed in a GP/stack slot (pointer address or integer/float bits).
    pub(crate) fn scalar_bits(&self) -> Option<u64> {
        match self {
            ArgSpec::Int(v) => Some(*v),
            ArgSpec::Float { bits, .. } => Some(*bits),
            ArgSpec::Place(_) => None,
        }
    }
}

fn parse_hex_digits(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn parse_int_text(text: &str) -> Result<u64> {
    if text.starts_with("0x") || text.starts_with("0X") {
        return parse_hex_digits(text).ok_or_else(|| format!("{text} is not a hexadecimal integer"));
    }
    if let Some(negative) = text.strip_prefix('-') {
        let magnitude: i128 = negative
            .parse()
            .map_err(|_| format!("{text} is not an integer"))?;
        return Ok((magnitude as i64) as u64);
    }
    text.parse::<i128>()
        .map(|value| value as u64)
        .map_err(|_| format!("{text} is not an integer"))
}

fn parse_hex_bytes(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err(format!("{text} is not an even number of hexadecimal digits"));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 1 < bytes.len() {
        let high = (bytes[index] as char).to_digit(16);
        let low = (bytes[index + 1] as char).to_digit(16);
        let (Some(high), Some(low)) = (high, low) else {
            return Err(format!("{text} is not hexadecimal"));
        };
        out.push((high * 16 + low) as u8);
        index += 2;
    }
    Ok(out)
}

/// One argument, the CLI and JSON forms share: an integer, a float/double,
/// or bytes placed in emulator memory and passed as a pointer — str:TEXT
/// (UTF-8 + NUL), wstr:TEXT (UTF-16LE + NUL), hex:... or buf:N (N zero bytes).
fn parse_arg_spec(text: &str) -> Result<ArgSpec> {
    if let Some(body) = text.strip_prefix("str:") {
        let mut bytes = body.as_bytes().to_vec();
        bytes.push(0);
        return Ok(ArgSpec::Place(bytes));
    }
    if let Some(body) = text.strip_prefix("wstr:") {
        let mut bytes = Vec::new();
        for unit in body.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        return Ok(ArgSpec::Place(bytes));
    }
    if let Some(body) = text.strip_prefix("hex:") {
        if body.len() > MAX_BUFFER * 2 {
            return Err("a hex: buffer is larger than 1 MiB".into());
        }
        return Ok(ArgSpec::Place(parse_hex_bytes(body)?));
    }
    if let Some(body) = text.strip_prefix("buf:") {
        let count: usize = body
            .parse()
            .map_err(|_| format!("buf:{body} is not a byte count"))?;
        if count > MAX_BUFFER {
            return Err(format!("buf:{count} is larger than {MAX_BUFFER} bytes"));
        }
        return Ok(ArgSpec::Place(vec![0u8; count]));
    }
    if is_float_literal(text) {
        let (bits, kind) = parse_float_literal(text)?;
        return Ok(ArgSpec::Float {
            bits,
            single: matches!(kind, FloatKind::F32),
        });
    }
    Ok(ArgSpec::Int(parse_int_text(text)?))
}

enum RegTarget {
    Reg(usize),
    FsBase,
    GsBase,
    RFlags,
}

/// NAME=VALUE: rax..r15 (case-insensitive), rip, fs_base, gs_base, rflags.
fn parse_register(text: &str) -> Result<(RegTarget, u64)> {
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| format!("{text} is not NAME=VALUE"))?;
    let lower = name.trim().to_ascii_lowercase();
    let value = parse_int_text(value.trim())?;
    let target = if lower == "fs_base" {
        RegTarget::FsBase
    } else if lower == "gs_base" {
        RegTarget::GsBase
    } else if lower == "rflags" || lower == "eflags" {
        RegTarget::RFlags
    } else {
        let ordinal = REG_NAMES
            .iter()
            .position(|held| *held == lower)
            .ok_or_else(|| format!("{name} is not a register this emulator sets"))?;
        RegTarget::Reg(ordinal)
    };
    Ok((target, value))
}

const REG_NAMES: [&str; 17] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
    "r13", "r14", "r15", "rip",
];

/// 0xADDR=HEX or 0xADDR=str:TEXT.
fn parse_patch(text: &str) -> Result<(u64, Vec<u8>)> {
    let (address, body) = text
        .split_once('=')
        .ok_or_else(|| format!("{text} is not 0xADDR=HEX or 0xADDR=str:TEXT"))?;
    let at = parse_hex_digits(address.trim())
        .ok_or_else(|| format!("{address} is not a 0x... address"))?;
    let bytes = if let Some(text_body) = body.strip_prefix("str:") {
        let mut out = text_body.as_bytes().to_vec();
        out.push(0);
        out
    } else {
        if body.len() > MAX_PATCH_BYTES * 2 {
            return Err("a patch is larger than 1 MiB".into());
        }
        parse_hex_bytes(body)?
    };
    if bytes.is_empty() {
        return Err("a patch writes no bytes".into());
    }
    Ok((at, bytes))
}

fn parse_addr_spec(text: &str) -> Result<AddrSpec> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix("arg:") {
        let (index, offset) = match rest.split_once('+') {
            Some((index, offset)) => (index, Some(offset)),
            None => (rest, None),
        };
        let ordinal: usize = index
            .parse()
            .map_err(|_| format!("{text} is not arg:N or arg:N+0xOFF"))?;
        if ordinal >= 16 {
            return Err(format!("{text} names an argument past arg:15"));
        }
        let offset = match offset {
            Some(offset) => parse_hex_digits(offset).ok_or_else(|| format!("{offset} is not 0x..."))?,
            None => 0,
        };
        return Ok(AddrSpec::Arg(ordinal, offset));
    }
    if text.starts_with("0x") || text.starts_with("0X") {
        return parse_hex_digits(text)
            .map(AddrSpec::Fixed)
            .ok_or_else(|| format!("{text} is not a 0x... address"));
    }
    parse_int_text(text).map(AddrSpec::Fixed)
}

fn parse_stub_value(text: &str) -> Result<StubReturn> {
    let text = text.trim();
    if text == "keep" {
        return Ok(StubReturn::Keep);
    }
    if text == "stop" {
        return Ok(StubReturn::Stop);
    }
    if let Some(rest) = text.strip_prefix("arg:") {
        let ordinal: usize = rest
            .parse()
            .map_err(|_| format!("{text} is not arg:N"))?;
        if ordinal >= 16 {
            return Err(format!("{text} names an argument past arg:15"));
        }
        return Ok(StubReturn::Arg(ordinal));
    }
    Ok(StubReturn::Value(parse_int_text(text)?))
}

/// A name as callers spell it: no __imp_, no @version, no .plt suffix, and
/// a leading underscore dropped only when the bare name is not a builtin.
pub(crate) fn normalize_symbol(name: &str) -> String {
    let mut name = name.strip_prefix("__imp_").unwrap_or(name).to_string();
    if let Some(at) = name.find('@') {
        name.truncate(at);
    }
    if let Some(without) = name.strip_suffix(".plt") {
        name = without.to_string();
    }
    if !BUILTIN_NAMES.contains(&name.as_str()) {
        if let Some(stripped) = name.strip_prefix('_') {
            name = stripped.to_string();
        }
    }
    name
}

pub(crate) const BUILTIN_NAMES: [&str; 13] = [
    "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp", "strncmp", "strcpy", "malloc",
    "calloc", "free", "realloc", "strdup",
];

/// NAME_OR_0xADDR=VALUE[,write:ADDR:BYTES]... — the CLI stub form.
fn parse_stub(text: &str) -> Result<StubDef> {
    let (function, rest) = text
        .split_once('=')
        .ok_or_else(|| format!("{text} is not NAME_OR_0xADDR=VALUE"))?;
    let returned = parse_stub_value(rest)?;
    let mut writes = Vec::new();
    for part in rest.split(';').skip(1) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some(body) = part.strip_prefix("write:") else {
            return Err(format!("{part} is not write:ADDR:BYTES"));
        };
        let (at, bytes) = body
            .split_once(':')
            .ok_or_else(|| format!("{body} is not ADDR:BYTES"))?;
        let bytes = if let Some(text_body) = bytes.strip_prefix("str:") {
            let mut out = text_body.as_bytes().to_vec();
            out.push(0);
            out
        } else {
            parse_hex_bytes(bytes)?
        };
        writes.push(StubWrite { at: parse_addr_spec(at)?, bytes });
        if writes.len() >= MAX_STUB_WRITES {
            return Err(format!("a stub carries at most {MAX_STUB_WRITES} writes"));
        }
    }
    Ok(StubDef { function: function.trim().to_string(), returned, writes })
}

fn stub_from_json(value: &Json) -> Result<StubDef> {
    let function = value.get("function")?.text()?.to_string();
    if function.is_empty() {
        return Err("a stub needs function (name or 0xADDR)".into());
    }
    let returned = match value.get("return") {
        Ok(item) if !matches!(item, Json::Null) => match item {
            Json::Str(text) => parse_stub_value(text)?,
            Json::Num(text) => parse_stub_value(text)?,
            _ => return Err("a stub return is an integer, keep, stop or arg:N".into()),
        },
        _ => StubReturn::Value(0),
    };
    let mut writes = Vec::new();
    if let Ok(items) = value.get("writes").and_then(Json::array) {
        if items.len() > MAX_STUB_WRITES {
            return Err(format!("a stub carries at most {MAX_STUB_WRITES} writes"));
        }
        for item in items {
            let at = item.get("at")?.text()?.to_string();
            let bytes = match (item.get("bytes"), item.get("text")) {
                (Ok(Json::Str(hex)), Err(_)) => parse_hex_bytes(hex)?,
                (Err(_), Ok(Json::Str(text))) => {
                    let mut out = text.as_bytes().to_vec();
                    out.push(0);
                    out
                }
                _ => return Err("a stub write has bytes (hex) or text, not both".into()),
            };
            writes.push(StubWrite { at: parse_addr_spec(&at)?, bytes });
        }
    }
    Ok(StubDef { function, returned, writes })
}

// ---------------------------------------------------------- machine state

/// One executed instruction with the state the certificate compares the
/// structurer's claimed effect against.
pub(crate) struct CertificateStep {
    /// The address of the instruction.
    pub address: u64,
    /// The length of the instruction in bytes.
    pub length: u8,
    /// The instruction's own bytes.
    pub bytes: Vec<u8>,
    /// The instruction's operand size in bytes.
    pub operand_size: u8,
    /// The general registers before the instruction.
    pub regs_before: [u64; 16],
    /// The general registers after the instruction.
    pub regs_after: [u64; 16],
    /// The packed flags before the instruction.
    pub flags_before: u8,
    /// The packed flags after the instruction.
    pub flags_after: u8,
    /// The address of the next instruction the run reached.
    pub next_rip: u64,
    /// The direct call target, when this step was a call.
    pub call_target: Option<u64>,
    /// The memory the instruction read, as (address, bytes) runs.
    pub reads: Vec<(u64, Vec<u8>)>,
    /// The memory the instruction wrote, as (address, bytes) runs.
    pub writes: Vec<(u64, Vec<u8>)>,
    /// How many memory entries the step's log dropped past its bound.
    pub dropped: u64,
}

/// One call the run made.
pub(crate) struct CertificateCall {
    pub depth: u32,
    pub target: u64,
    pub name: String,
    pub resolved: String,
}

/// Group a run of single-byte memory accesses into contiguous address runs,
/// so one instruction's memory effect reads as the bytes it touched.
/// Group the per-byte memory log into runs of consecutive addresses.
pub(crate) fn coalesce_bytes(entries: &[(u64, u8)]) -> Vec<(u64, Vec<u8>)> {
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    for (address, value) in entries {
        match out.last_mut() {
            Some((start, bytes)) if *start + bytes.len() as u64 == *address => {
                bytes.push(*value);
            }
            _ => out.push((*address, vec![*value])),
        }
    }
    out
}

/// The outcome of one emulated run, in the shape the certificate needs.
pub(crate) struct CertificateRun {
    /// The executed steps, in order.
    pub steps: Vec<CertificateStep>,
    /// Set when the run executed more steps than the recording budget.
    pub steps_truncated: bool,
    /// Why the run stopped.
    pub stop: Stop,
    /// The calls the run made.
    pub calls: Vec<CertificateCall>,
    /// The general registers at the stop.
    pub final_regs: [u64; 16],
    /// The packed flags at the stop.
    pub final_flags: u8,
    /// How many instructions the run executed.
    pub executed: u64,
}

struct Machine<'a> {
    elf: &'a EmuElf,
    mem: Memory,
    /// rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15.
    regs: [u64; 16],
    /// The label mask of each byte of each register, least significant
    /// byte first. Empty when the run does not track taint.
    reg_taint: [ValueTaint; 16],
    /// xmm0..xmm15 for SSE/SSE2 (aliases the low 128 bits of ymm).
    xmm: [sse::Xmm; 16],
    /// ymm0..ymm15 for AVX/AVX2 (low 128 bits kept in sync with xmm).
    ymm: [avx::Ymm; 16],
    /// x87 stack (st0..st7) and control/status words.
    x87: x87::X87Fpu,
    /// The label mask the status flags carry: the labels of the values the
    /// last comparison read.
    flags_taint: u64,
    /// Set when the run tracks taint and data dependence.
    taint_enabled: bool,
    rip: u64,
    flags: Flags,
    fs_base: u64,
    gs_base: u64,
    depth: u32,
    max_depth: u32,
    executed: u64,
    max_instructions: u64,
    wall_ms: u64,
    steps_to_check: u32,
    calls: Vec<CallRow>,
    calls_truncated: bool,
    trace: Vec<TraceRow>,
    trace_budget: usize,
    stubs: Vec<StubDef>,
    builtin_stubs: bool,
    unknown_calls: UnknownCalls,
    heap_next: u64,
    heap_blocks: Vec<HeapBlock>,
    heap_limit: u64,
    include_stack: bool,
    until: Option<(u64, u32)>,
    until_hits: u32,
    /// The wall-clock deadline set when the run loop starts; string-op
    /// loops that run far inside one instruction check it themselves.
    deadline: std::time::Instant,
    /// When positive, every executed step is recorded for the certificate
    /// layer, up to this many steps.
    step_budget: usize,
    /// The recorded steps.
    steps: Vec<CertificateStep>,
    /// Set when the run executed more steps than the recording budget.
    steps_truncated: bool,
}

// ------------------------------------------------------------- decoding

#[derive(Clone, Copy, Debug)]
pub(crate) enum Operand {
    /// index 0..15 (r8..r15 folded in), size in bytes 1/2/4/8.
    Reg { index: u8, size: u8 },
    /// The legacy high bytes ah(4) ch(5) dh(6) bh(7), no REX allowed.
    RegHigh(u8),
    Imm(i64),
    /// A branch target expressed as rip + the instruction length + disp.
    RipRel(i64),
    /// A memory reference. rip=true: the address is rip + the instruction
    /// length + disp. abs=true: the address is disp alone (mod 00, SIB base
    /// 101). tls=true: an fs:/gs: override named it and the segment base is
    /// not modelled, so the executor stops naming it. size is the operation
    /// width the decoder stamped on this operand: 0 until stamped, and a
    /// stamped size gives the access its width, so an 8-bit operation on a
    /// memory operand takes one byte whatever the instruction's operand
    /// size is.
    Mem { rip: bool, abs: bool, tls: bool, base: Option<u8>, index: Option<u8>, scale: u64, disp: i64, size: u8 },
    /// The moffs absolute address (A0-A3).
    Abs(u64),
}

#[derive(Clone, Copy)]
pub(crate) enum AluOp {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
    Test,
}

#[derive(Clone, Copy)]
pub(crate) enum ShiftOp {
    Sal,
    Sar,
    Shr,
    Rol,
    Ror,
}

#[derive(Clone)]
pub(crate) enum Op {
    Nop,
    Ret { pop: u16 },
    CallNear { target: Operand },
    JmpNear { target: Operand },
    JccNear { cond: u8, target: Operand },
    /// 0xE0..0xE3: cond 0=loopne, 1=loope, 2=loop, 3=jrcxz.
    Loop { cond: u8, target: Operand },
    Mov { dst: Operand, src: Operand },
    Movzx { dst: Operand, src: Operand, src_size: u8 },
    Movsx { dst: Operand, src: Operand, src_size: u8 },
    Lea { dst: Operand, src: Operand },
    Push { src: Operand },
    Pop { dst: Operand },
    Leave,
    Alu { kind: AluOp, dst: Operand, src: Operand },
    AluImm { kind: AluOp, dst: Operand, imm: u64 },
    Inc { opnd: Operand },
    Dec { opnd: Operand },
    Neg { opnd: Operand },
    /// F6/F7 /2: one's complement; only OF is defined.
    Not { opnd: Operand },
    /// F6/F7 /2,/3 accumulator forms: ax = al * src (8-bit) or
    /// rdx:rax = rax * src (wide). Signed and unsigned give the same bits.
    MulAcc { src: Operand, wide: bool },
    /// F7 /3: the two-operand signed imul r, r/m.
    Imul { dst: Operand, src: Operand },
    ImulImm { dst: Operand, src: Operand, imm: i64 },
    Div { src: Operand },
    Idiv { src: Operand },
    /// cbw/cwde/cdqe: sign-extend a `from`-byte value into `from`*2 bytes.
    SignExtend { from: u8 },
    /// cwd/cdq/cqo: sign-extend rax at `from` bytes into rdx at `from`.
    Cqo { from: u8 },
    ShiftCl { kind: ShiftOp, dst: Operand },
    ShiftImm { kind: ShiftOp, dst: Operand, imm: u8 },
    Setcc { cond: u8, opnd: Operand },
    Cmovcc { cond: u8, dst: Operand, src: Operand },
    /// bt/bts/btr/btc with a register source: kind 0..3.
    Bt { kind: u8, opnd: Operand, src: Operand },
    /// 0F BA /4../7 with an immediate bit index.
    BtImm { kind: u8, opnd: Operand, imm: u8 },
    /// kind 0=popcnt, 1=tzcnt, 2=lzcnt, 3=bsf, 4=bsr.
    CountBits { kind: u8, dst: Operand, src: Operand },
    Bswap { dst: Operand },
    Cmpxchg { dst: Operand, src: Operand },
    Xadd { dst: Operand, src: Operand },
    Xchg { a: Operand, b: Operand },
    PushFlags,
    PopFlags,
    Sahf,
    Lahf,
    /// 0=clc, 1=stc, 2=cli, 3=sti, 4=cld, 5=std, 6=cmc.
    FlagOp { code: u8 },
    /// kind 0=movs, 1=stos, 2=scas, 3=cmps, 4=lods; rep 0=none, 1=rep,
    /// 2=repne/repe.
    StringOp { kind: u8, size: u8, rep: u8 },
    /// SSE/SSE2 scalar and packed FP/SIMD (see `sse` module).
    Sse(sse::SseOp),
    /// AVX/AVX2 VEX-encoded op (see `avx` module).
    Avx(avx::AvxOp),
    /// x87 stack FP op (see `x87` module).
    X87(x87::X87Op),
    /// Named limit with a static reason (legacy class strings).
    Unsupported { why: &'static str },
    /// Named limit with an owned reason (AVX/x87 opcode text, etc.).
    UnsupportedOwned { why: String },
}

pub(crate) struct Decoded {
    pub(crate) len: usize,
    pub(crate) op: Op,
    /// The instruction's operand size in bytes (1, 2, 4 or 8): memory
    /// operands take their width from this, registers carry their own.
    pub(crate) size: u8,
}

#[derive(Default)]
struct Prefixes {
    op16: bool,
    /// 0 none, 1 = F3 (rep), 2 = F2 (repne/repe).
    rep: u8,
    lock: bool,
    /// Some(1) = fs, Some(2) = gs.
    seg: Option<u8>,
    rex_w: bool,
    rex_r: bool,
    rex_x: bool,
    rex_b: bool,
    has_rex: bool,
}

const GROUP1: [AluOp; 8] = [
    AluOp::Add,
    AluOp::Or,
    AluOp::Adc,
    AluOp::Sbb,
    AluOp::And,
    AluOp::Sub,
    AluOp::Xor,
    AluOp::Cmp,
];

// Named limits, each one a stop the report names instead of guessing.
const LIM_ADDRESSING32: &str =
    "the 0x67 prefix selects 32-bit addressing; this emulator's instruction classes decode 64-bit addressing only";
const LIM_LEGACY_ALU: &str =
    "a legacy segment or BCD opcode (daa/das/aaa/aas/push seg/pop seg) that 64-bit mode does not encode";
const LIM_PUSHA: &str = "pusha/popa do not exist in 64-bit mode";
const LIM_IO: &str = "an I/O port instruction is outside this emulator's classes";
const LIM_OP82: &str = "opcode 0x82 is an unused alias of 0x83 in 64-bit mode";
const LIM_MOV_SEG: &str = "a mov to or from a segment register is outside these classes";
const LIM_OP8F: &str = "0x8F /reg other than /0 (pop) is outside these classes";
const LIM_FAR: &str = "a far branch is outside this emulator's classes";
const LIM_VEX: &str = "a VEX encoding is outside these classes (SSE and AVX)";
const LIM_ENTER: &str = "enter is outside these classes";
const LIM_INT3: &str =
    "int3: a breakpoint or alignment padding has no meaning inside the emulator";
const LIM_SOFT_INT: &str = "a software interrupt is outside these classes";
const LIM_IRET: &str = "iret leaves the emulated frame and is outside these classes";
const LIM_BCD: &str = "BCD arithmetic (aad/aam) is outside these classes";
const LIM_X87: &str = "an x87 opcode is outside these classes";
const LIM_HLT: &str = "hlt halts the machine; there is no halt model here";
const LIM_SYSCALL: &str =
    "syscall leaves the emulated image and there is no kernel model here";
const LIM_SYSRET: &str = "sysret leaves the emulated frame and is outside these classes";
const LIM_SYSENTER: &str = "sysenter leaves the emulated frame and is outside these classes";
const LIM_UD1: &str = "ud1 is a debug instruction outside these classes";
const LIM_SSE: &str = "an SSE opcode is outside these classes";
const LIM_MMX: &str = "an MMX opcode is outside these classes";
const LIM_SSE3_BMI: &str =
    "a 0F 38 or 0F 3A opcode (the SSE3, SSSE3 and BMI families) is outside these classes";
const LIM_RDTSC: &str = "rdtsc has no model here";
const LIM_CPUID: &str = "cpuid has no model here";
const LIM_MOVMSK: &str = "movmsk is an SSE opcode outside these classes";
const LIM_SHLD: &str = "a double shift (shld/shrd) is outside these classes";
const LIM_3DNOW: &str = "a 3DNow! or SSE3 escape opcode is outside these classes";
const LIM_TLS: &str =
    "a TLS access through fs: or gs: has no model in this emulator";
const LIM_OPCODE: &str = "the opcode is outside this emulator's instruction classes";
const LIM_OP0F: &str = "the 0F opcode is outside this emulator's instruction classes";

impl Machine<'_> {
    fn fetch(&self, rip: u64, offset: usize) -> Result<u8> {
        self.mem
            .read(rip.checked_add(offset as u64).ok_or("an instruction leaves the address space")?)
    }

    fn fetch_at(&self, pos: usize, rip: u64) -> Result<u8> {
        self.fetch(rip, pos)
    }
}

struct Reader<'a, 'b> {
    machine: &'a Machine<'b>,
    rip: u64,
    pos: usize,
}

impl<'a, 'b> Reader<'a, 'b> {
    fn byte(&mut self) -> Result<u8> {
        let value = self.machine.fetch_at(self.pos, self.rip)?;
        self.pos += 1;
        Ok(value)
    }
    fn bytes(&mut self, count: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.byte()?);
        }
        Ok(out)
    }
    fn i8(&mut self) -> Result<i64> {
        Ok(self.byte()? as i8 as i64)
    }
    fn i32(&mut self) -> Result<i64> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().expect("four bytes")) as i32 as i64)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().expect("eight bytes")))
    }
}

/// Decode modrm/sib/displacement after the opcode byte. Returns the operand
/// (a register with size 0 for the caller to stamp, or a memory reference)
/// and the modrm reg field with REX.R applied.
fn decode_modrm(reader: &mut Reader<'_, '_>, prefixes: &Prefixes) -> Result<(Operand, u8)> {
    let modrm = reader.byte()?;
    let mode = modrm >> 6;
    let reg = ((modrm >> 3) & 7) | (prefixes.rex_r as u8 * 8);
    let rm = modrm & 7;
    let rex_b = prefixes.rex_b as u8;
    let rex_x = prefixes.rex_x as u8;
    let tls = prefixes.seg.is_some();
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
        disp = reader.i32()?;
    } else {
        if rm == 4 {
            // SIB byte.
            let sib = reader.byte()?;
            let sib_scale = (sib >> 6) as u64;
            let sib_index = ((sib >> 3) & 7) | (rex_x << 3);
            let sib_base = (sib & 7) | (rex_b << 3);
            scale = 1u64 << sib_scale;
            if sib_index != 4 || prefixes.rex_x {
                index_reg = Some(sib_index as u8);
            }
            if !(mode == 0 && (sib & 7) == 5) {
                base = Some(sib_base as u8);
            } else {
                absolute = true;
            }
        } else {
            base = Some(rm | (rex_b << 3));
        }
        disp = match mode {
            0 => 0,
            1 => reader.i8()?,
            _ => reader.i32()?,
        };
    }
    Ok((
        Operand::Mem {
            rip: rip_relative,
            abs: absolute,
            tls,
            base,
            index: index_reg,
            scale,
            disp,
            size: 0,
        },
        reg,
    ))
}

/// Stamp the operand size a register or memory operand was decoded with
/// size 0. The stamp is the operation's own width: an 8-bit operation on a
/// memory operand takes one byte whatever the instruction's operand size
/// is.
fn stamp_size(op: Operand, size: u8) -> Operand {
    match op {
        Operand::Reg { index, size: 0 } => Operand::Reg { index, size },
        Operand::Mem { size: 0, rip, abs, tls, base, index, scale, disp } => Operand::Mem {
            rip,
            abs,
            tls,
            base,
            index,
            scale,
            disp,
            size,
        },
        _ => op,
    }
}

/// The 8-bit register an index names, honouring REX: with REX the low byte
/// of r8..r15 is addressable; without it, indices 4..7 are ah..bh.
fn reg8(index: u8, prefixes: &Prefixes) -> Operand {
    if prefixes.has_rex || index < 4 {
        Operand::Reg { index, size: 1 }
    } else {
        Operand::RegHigh(index)
    }
}

/// Read an immediate of the operand size, zero-extended.
fn read_imm_of_size(reader: &mut Reader<'_, '_>, size: u8) -> Result<u64> {
    match size {
        1 => Ok(reader.byte()? as u64),
        2 => Ok(u16::from_le_bytes(reader.bytes(2)?.try_into().expect("two bytes")) as u64),
        4 => Ok(u32::from_le_bytes(reader.bytes(4)?.try_into().expect("four bytes")) as u64),
        _ => Ok(reader.u64()?),
    }
}

/// The moffs absolute address of the A0-A3 forms.
fn read_moffs(reader: &mut Reader<'_, '_>, prefixes: &Prefixes) -> Result<u64> {
    if prefixes.op16 {
        Ok(u32::from_le_bytes(reader.bytes(4)?.try_into().expect("four bytes")) as u64)
    } else {
        Ok(reader.u64()?)
    }
}

fn decode(m: &Machine, rip: u64) -> Result<Decoded> {
    let mut reader = Reader { machine: m, rip, pos: 0 };
    let mut prefixes = Prefixes::default();
    loop {
        let byte = reader.byte()?;
        match byte {
            0x66 => prefixes.op16 = true,
            0x67 => {
                return Ok(Decoded { len: reader.pos, op: unsupported(LIM_ADDRESSING32), size: 4 })
            }
            0xf0 => prefixes.lock = true,
            0xf2 => prefixes.rep = 2,
            0xf3 => prefixes.rep = 1,
            0x64 => prefixes.seg = Some(1),
            0x65 => prefixes.seg = Some(2),
            0x26 | 0x2e | 0x36 | 0x3e => {} // segment overrides with no effect here
            byte if (0x40..=0x4f).contains(&byte) => {
                prefixes.has_rex = true;
                prefixes.rex_w = byte & 8 != 0;
                prefixes.rex_r = byte & 4 != 0;
                prefixes.rex_x = byte & 2 != 0;
                prefixes.rex_b = byte & 1 != 0;
            }
            _ => {
                reader.pos -= 1;
                break;
            }
        }
    }
    // VEX / EVEX start at C4/C5/62 and own their own prefix space.
    let peek = reader.byte()?;
    reader.pos -= 1;
    if peek == 0xc4 || peek == 0xc5 || peek == 0x62 {
        let mut buf = [0u8; 16];
        let mut n = 0usize;
        while n < buf.len() {
            match reader.machine.fetch(reader.rip, reader.pos + n) {
                Ok(b) => {
                    buf[n] = b;
                    n += 1;
                }
                Err(_) => break,
            }
        }
        match avx::try_decode_vex(&buf[..n], prefixes.op16) {
            Ok(Some((len, op))) => {
                reader.pos += len;
                return Ok(Decoded {
                    len: reader.pos,
                    op: Op::Avx(op),
                    size: if prefixes.rex_w { 8 } else if prefixes.op16 { 2 } else { 4 },
                });
            }
            Ok(None) => {}
            Err(why) => {
                // Named limit: consume the lead byte so the stop names a spot.
                // Keep the specific AVX/EVEX reason (opcode / map / …).
                let _ = reader.byte()?;
                return Ok(Decoded {
                    len: reader.pos,
                    op: unsupported_owned(why),
                    size: 4,
                });
            }
        }
    }
    let opcode = reader.byte()?;
    let op_size: u8 = if prefixes.rex_w { 8 } else if prefixes.op16 { 2 } else { 4 };
    let op = decode_opcode(&mut reader, &prefixes, opcode, op_size)?;
    Ok(Decoded { len: reader.pos, op, size: op_size })
}

fn unsupported(why: &'static str) -> Op {
    Op::Unsupported { why }
}

fn unsupported_owned(why: String) -> Op {
    Op::UnsupportedOwned { why }
}

fn decode_opcode(
    reader: &mut Reader<'_, '_>,
    prefixes: &Prefixes,
    opcode: u8,
    size: u8,
) -> Result<Op> {
    let rex_b = prefixes.rex_b as u8;

    // 0x0F is the two-byte escape and must be tested before the single-byte
    // ALU family below: the Or family's delta-7 slot would otherwise capture
    // 0x0F (0x0F - 0x08 = 7) and refuse every two-byte opcode with the
    // legacy-segment limit, including the endbr64 that opens each function.
    if opcode == 0x0f {
        return decode_opcode_0f(reader, prefixes, size);
    }

    // The add/or/adc/sbb/and/sub/xor/cmp family, 0x00 through 0x3d.
    const ALU_BASES: [(u8, AluOp); 8] = [
        (0x00, AluOp::Add),
        (0x08, AluOp::Or),
        (0x10, AluOp::Adc),
        (0x18, AluOp::Sbb),
        (0x20, AluOp::And),
        (0x28, AluOp::Sub),
        (0x30, AluOp::Xor),
        (0x38, AluOp::Cmp),
    ];
    for (base, kind) in ALU_BASES {
        let delta = opcode.wrapping_sub(base);
        if delta >= 8 {
            continue;
        }
        match delta {
            0 => {
                let (rm, r) = decode_modrm(reader, prefixes)?;
                return Ok(Op::Alu { kind, dst: stamp_size(rm, 1), src: reg8(r, prefixes) });
            }
            1 => {
                let (rm, r) = decode_modrm(reader, prefixes)?;
                return Ok(Op::Alu {
                    kind,
                    dst: stamp_size(rm, size),
                    src: Operand::Reg { index: r, size },
                });
            }
            2 => {
                let (rm, r) = decode_modrm(reader, prefixes)?;
                return Ok(Op::Alu {
                    kind,
                    dst: Operand::Reg { index: r, size: 1 },
                    src: stamp_size(rm, 1),
                });
            }
            3 => {
                let (rm, r) = decode_modrm(reader, prefixes)?;
                return Ok(Op::Alu {
                    kind,
                    dst: Operand::Reg { index: r, size },
                    src: stamp_size(rm, size),
                });
            }
            4 => {
                // The accumulator form: AL/AX with an 8/16-bit immediate.
                let acc = if prefixes.op16 { 2 } else { 1 };
                let imm = read_imm_of_size(reader, acc)?;
                return Ok(Op::AluImm {
                    kind,
                    dst: Operand::Reg { index: 0, size: acc },
                    imm,
                });
            }
            5 => {
                // eAX/AX/RAX with a 32-bit immediate, sign-extended.
                let imm = reader.i32()?;
                return Ok(Op::AluImm {
                    kind,
                    dst: Operand::Reg { index: 0, size },
                    imm: imm as u64,
                });
            }
            _ => return Ok(unsupported(LIM_LEGACY_ALU)),
        }
    }

    match opcode {
        0x50..=0x57 => {
            let push_size = if prefixes.op16 { 2 } else { 8 };
            Ok(Op::Push {
                src: Operand::Reg { index: (opcode - 0x50) | (rex_b * 8), size: push_size },
            })
        }
        0x58..=0x5f => {
            let pop_size = if prefixes.op16 { 2 } else { 8 };
            Ok(Op::Pop {
                dst: Operand::Reg { index: (opcode - 0x58) | (rex_b * 8), size: pop_size },
            })
        }
        0x60 | 0x61 => Ok(unsupported(LIM_PUSHA)),
        0x63 => {
            let (rm, _) = decode_modrm(reader, prefixes)?;
            let dst = match rm {
                Operand::Reg { index, .. } => Operand::Reg { index, size: 8 },
                other => {
                    let _ = other;
                    return Ok(unsupported(LIM_OPCODE));
                }
            };
            Ok(Op::Movsx { dst, src: stamp_size(rm, 4), src_size: 4 })
        }
        0x68 => {
            let imm = reader.i32()?;
            Ok(Op::Push { src: Operand::Imm(imm) })
        }
        0x69 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let imm = reader.i32()?;
            Ok(Op::ImulImm {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, size),
                imm,
            })
        }
        0x6a => {
            let imm = reader.i8()?;
            Ok(Op::Push { src: Operand::Imm(imm) })
        }
        0x6b => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let imm = reader.i8()?;
            Ok(Op::ImulImm {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, size),
                imm,
            })
        }
        0x6c..=0x6f => Ok(unsupported(LIM_IO)),
        0x70..=0x7f => {
            let disp = reader.i8()?;
            Ok(Op::JccNear { cond: opcode - 0x70, target: Operand::RipRel(disp) })
        }
        0x80 | 0x81 | 0x83 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let kind = GROUP1[r as usize & 7];
            let (dst, imm) = match opcode {
                0x80 => (stamp_size(rm, 1), reader.byte()? as u64),
                0x81 => {
                    let imm = if prefixes.op16 {
                        u16::from_le_bytes(reader.bytes(2)?.try_into().expect("two bytes")) as i64
                    } else {
                        reader.i32()?
                    };
                    (stamp_size(rm, size), imm as u64)
                }
                _ => {
                    let imm = reader.i8()?;
                    (stamp_size(rm, size), imm as u64)
                }
            };
            Ok(Op::AluImm { kind, dst, imm })
        }
        0x82 => Ok(unsupported(LIM_OP82)),
        0x84 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Alu { kind: AluOp::Test, dst: stamp_size(rm, 1), src: reg8(r, prefixes) })
        }
        0x85 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Alu {
                kind: AluOp::Test,
                dst: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0x86 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Xchg { a: stamp_size(rm, 1), b: reg8(r, prefixes) })
        }
        0x87 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Xchg {
                a: stamp_size(rm, size),
                b: Operand::Reg { index: r, size },
            })
        }
        0x88 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Mov { dst: stamp_size(rm, 1), src: reg8(r, prefixes) })
        }
        0x89 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Mov {
                dst: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0x8a => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Mov { dst: Operand::Reg { index: r, size }, src: stamp_size(rm, 1) })
        }
        0x8b => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Mov {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, size),
            })
        }
        0x8d => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Lea {
                dst: Operand::Reg { index: r, size },
                src: rm,
            })
        }
        0x8e => Ok(unsupported(LIM_MOV_SEG)),
        0x8f => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            if r == 0 {
                Ok(Op::Pop { dst: stamp_size(rm, 8) })
            } else {
                Ok(unsupported(LIM_OP8F))
            }
        }
        0x90 => {
            if prefixes.has_rex && prefixes.rex_b {
                Ok(Op::Xchg {
                    a: Operand::Reg { index: 0, size },
                    b: Operand::Reg { index: 8, size },
                })
            } else {
                Ok(Op::Nop)
            }
        }
        0x91..=0x97 => Ok(Op::Xchg {
            a: Operand::Reg { index: 0, size },
            b: Operand::Reg { index: (opcode - 0x90) | (rex_b * 8), size },
        }),
        0x98 => Ok(Op::SignExtend {
            from: if prefixes.op16 { 1 } else if prefixes.rex_w { 4 } else { 2 },
        }),
        0x99 => Ok(Op::Cqo {
            from: if prefixes.op16 { 2 } else if prefixes.rex_w { 8 } else { 4 },
        }),
        0x9a => Ok(unsupported(LIM_FAR)),
        0x9c => Ok(Op::PushFlags),
        0x9d => Ok(Op::PopFlags),
        0x9e => Ok(Op::Sahf),
        0x9f => Ok(Op::Lahf),
        0xa0 => {
            let addr = read_moffs(reader, prefixes)?;
            Ok(Op::Mov { dst: Operand::Reg { index: 0, size: 1 }, src: Operand::Abs(addr) })
        }
        0xa1 => {
            let addr = read_moffs(reader, prefixes)?;
            Ok(Op::Mov { dst: Operand::Reg { index: 0, size }, src: Operand::Abs(addr) })
        }
        0xa2 => {
            let addr = read_moffs(reader, prefixes)?;
            Ok(Op::Mov { dst: Operand::Abs(addr), src: Operand::Reg { index: 0, size: 1 } })
        }
        0xa3 => {
            let addr = read_moffs(reader, prefixes)?;
            Ok(Op::Mov { dst: Operand::Abs(addr), src: Operand::Reg { index: 0, size } })
        }
        0xa4 | 0xa6 | 0xaa | 0xac | 0xae => {
            // movs, cmps, stos, lods, scas — the size follows the operand
            // size and the rep prefix rides along.
            let kind = match opcode {
                0xa4 => 0,
                0xa6 => 3,
                0xaa => 1,
                0xac => 4,
                _ => 2,
            };
            Ok(Op::StringOp { kind, size, rep: prefixes.rep })
        }
        0xa5 | 0xa7 | 0xab | 0xad | 0xaf => {
            // The paired opcodes of the string family: they encode the same
            // operations at the operand-size default; decode them the same
            // way until the fixture evidence says otherwise.
            let kind = match opcode {
                0xa5 => 0,
                0xa7 => 3,
                0xab => 1,
                0xad => 4,
                _ => 2,
            };
            Ok(Op::StringOp { kind, size, rep: prefixes.rep })
        }
        0xa8 => {
            let imm = reader.byte()? as u64;
            Ok(Op::AluImm {
                kind: AluOp::Test,
                dst: Operand::Reg { index: 0, size: 1 },
                imm,
            })
        }
        0xa9 => {
            // TEST eAX, imm: the immediate is 16 or 32 bits and stays that
            // size under REX.W; the hardware sign-extends it.
            let imm = if prefixes.op16 {
                u16::from_le_bytes(reader.bytes(2)?.try_into().expect("two bytes")) as i16 as i64
            } else {
                reader.i32()?
            };
            Ok(Op::AluImm {
                kind: AluOp::Test,
                dst: Operand::Reg { index: 0, size },
                imm: imm as u64,
            })
        }
        0xb0..=0xb7 => {
            let index = (opcode - 0xb0) | (rex_b * 8);
            let dst = reg8(index, prefixes);
            let imm = reader.byte()? as u64;
            Ok(Op::Mov { dst, src: Operand::Imm(imm as i64) })
        }
        0xb8..=0xbf => {
            let index = (opcode - 0xb8) | (rex_b * 8);
            let imm = if prefixes.rex_w {
                reader.u64()?
            } else {
                read_imm_of_size(reader, if prefixes.op16 { 2 } else { 4 })?
            };
            Ok(Op::Mov {
                dst: Operand::Reg { index, size },
                src: Operand::Imm(imm as i64),
            })
        }
        0xc0 | 0xc1 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let kind = shift_kind(r)?;
            let imm = reader.byte()?;
            Ok(Op::ShiftImm { kind, dst: stamp_size(rm, size), imm })
        }
        0xc2 => {
            let pop = u16::from_le_bytes(reader.bytes(2)?.try_into().expect("two bytes"));
            Ok(Op::Ret { pop })
        }
        0xc3 => Ok(Op::Ret { pop: 0 }),
        0xc4 | 0xc5 => {
            // Reached only if the VEX peek path above missed; name the limit.
            Ok(unsupported(LIM_VEX))
        }
        0xc6 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            if r != 0 {
                return Ok(unsupported(LIM_OP0F));
            }
            let imm = reader.byte()? as u64;
            Ok(Op::Mov { dst: stamp_size(rm, 1), src: Operand::Imm(imm as i64) })
        }
        0xc7 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            if r != 0 {
                return Ok(unsupported(LIM_OP0F));
            }
            let imm = reader.i32()?;
            Ok(Op::Mov { dst: stamp_size(rm, size), src: Operand::Imm(imm) })
        }
        0xc8 => Ok(unsupported(LIM_ENTER)),
        0xc9 => Ok(Op::Leave),
        0xca | 0xcb => Ok(unsupported(LIM_FAR)),
        0xcc => Ok(unsupported(LIM_INT3)),
        0xcd => {
            let _ = reader.byte()?;
            Ok(unsupported(LIM_SOFT_INT))
        }
        0xce | 0xcf => Ok(unsupported(LIM_IRET)),
        0xd0 | 0xd1 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let kind = shift_kind(r)?;
            Ok(Op::ShiftImm { kind, dst: stamp_size(rm, size), imm: 1 })
        }
        0xd2 | 0xd3 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let kind = shift_kind(r)?;
            Ok(Op::ShiftCl { kind, dst: stamp_size(rm, size) })
        }
        0xd4 | 0xd5 => Ok(unsupported(LIM_BCD)),
        0xd6 => Ok(unsupported(LIM_OPCODE)),
        0xd8..=0xdf => {
            let mut buf = [0u8; 16];
            let mut n = 0usize;
            while n < buf.len() {
                match reader.machine.fetch(reader.rip, reader.pos + n) {
                    Ok(b) => {
                        buf[n] = b;
                        n += 1;
                    }
                    Err(_) => break,
                }
            }
            match x87::try_decode_x87(opcode, &buf[..n]) {
                Ok((consumed, op)) => {
                    reader.pos += consumed;
                    Ok(Op::X87(op))
                }
                Err(why) => {
                    // Named limit: consume ModR/M when present so the stop
                    // names an instruction boundary. Keep the specific
                    // opcode /r reason from the x87 decoder.
                    if n > 0 {
                        let _ = reader.byte()?;
                    }
                    Ok(unsupported_owned(why))
                }
            }
        }
        0xe0..=0xe3 => {
            let disp = reader.i8()?;
            Ok(Op::Loop { cond: opcode - 0xe0, target: Operand::RipRel(disp) })
        }
        0xe4..=0xe7 => Ok(unsupported(LIM_IO)),
        0xe8 => {
            let disp = reader.i32()?;
            Ok(Op::CallNear { target: Operand::RipRel(disp) })
        }
        0xe9 => {
            let disp = reader.i32()?;
            Ok(Op::JmpNear { target: Operand::RipRel(disp) })
        }
        0xeb => {
            let disp = reader.i8()?;
            Ok(Op::JmpNear { target: Operand::RipRel(disp) })
        }
        0xea => Ok(unsupported(LIM_FAR)),
        0xec..=0xef => Ok(unsupported(LIM_IO)),
        0xf4 => Ok(unsupported(LIM_HLT)),
        0xf5 => Ok(Op::FlagOp { code: 6 }),
        0xf6 | 0xf7 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let eight = opcode == 0xf6;
            let access = if eight { 1 } else { size };
            let opnd = stamp_size(rm, access);
            // The real group: /0,/1 TEST, /2 NOT, /3 NEG, /4 MUL, /5 IMUL
            // (single operand, the same bits as MUL), /6 DIV, /7 IDIV.
            match r {
                0 | 1 => {
                    // TEST: F6 carries an 8-bit immediate, F7 a 16- or
                    // 32-bit one that stays four bytes even under REX.W.
                    // The immediate is sign-extended to the operand size.
                    let imm_size = if eight {
                        1
                    } else if prefixes.op16 {
                        2
                    } else {
                        4
                    };
                    let imm = read_imm_of_size(reader, imm_size)?;
                    let imm = sign_extend(imm, imm_size) as u64;
                    Ok(Op::AluImm { kind: AluOp::Test, dst: opnd, imm })
                }
                2 => Ok(Op::Not { opnd }),
                3 => Ok(Op::Neg { opnd }),
                4 | 5 => Ok(Op::MulAcc { src: opnd, wide: !eight }),
                6 => Ok(Op::Div { src: opnd }),
                7 => Ok(Op::Idiv { src: opnd }),
                _ => Ok(unsupported(LIM_OPCODE)),
            }
        }
        0xf8..=0xfd => Ok(Op::FlagOp { code: opcode - 0xf8 }),
        0xfe => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            match r {
                0 => Ok(Op::Inc { opnd: stamp_size(rm, size) }),
                1 => Ok(Op::Dec { opnd: stamp_size(rm, size) }),
                _ => Ok(unsupported(LIM_OPCODE)),
            }
        }
        0xff => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            match r {
                0 => Ok(Op::Inc { opnd: stamp_size(rm, size) }),
                1 => Ok(Op::Dec { opnd: stamp_size(rm, size) }),
                2 => Ok(Op::CallNear { target: rm }),
                4 => Ok(Op::JmpNear { target: rm }),
                6 => Ok(Op::Push { src: stamp_size(rm, size) }),
                _ => Ok(unsupported(LIM_FAR)),
            }
        }
        _ => Ok(unsupported(LIM_OPCODE)),
    }
}

/// The shift-group reg field of the C0/C1/D0-D3 encodings.
fn shift_kind(r: u8) -> Result<ShiftOp> {
    Ok(match r {
        0 => ShiftOp::Rol,
        1 => ShiftOp::Ror,
        2 | 4 => ShiftOp::Sal,
        3 => ShiftOp::Sar,
        5 => ShiftOp::Shr,
        6 => ShiftOp::Sal,
        7 => ShiftOp::Sar,
        _ => ShiftOp::Sal,
    })
}

fn decode_opcode_0f(
    reader: &mut Reader<'_, '_>,
    prefixes: &Prefixes,
    size: u8,
) -> Result<Op> {
    let op2 = reader.byte()?;
    let rex_b = prefixes.rex_b as u8;
    match op2 {
        0x00 | 0x01 => {
            // The privileged and segment group (SLDT, LLDT, LSL, LTR, VERR,
            // VERW, INVD, WBINVD, ...). User-mode fixtures do not emit it,
            // and a wrong decode is worse than a named refusal, so the
            // modrm is consumed and the instruction stops named.
            let _ = decode_modrm(reader, prefixes)?;
            Ok(unsupported(LIM_OPCODE))
        }
        0x05 => Ok(unsupported(LIM_SYSCALL)),
        0x07 => Ok(unsupported(LIM_SYSRET)),
        0x0b => Ok(unsupported(LIM_UD1)),
        0x0d => {
            let _ = decode_modrm(reader, prefixes)?;
            Ok(Op::Nop)
        }
        0x0e => Ok(unsupported(LIM_3DNOW)),
        0x18..=0x1f => {
            // The hint-nop and endbr family: F3 0F 1E FA is endbr64, the
            // rest are multi-byte nops. All consume a modrm and do nothing.
            let _ = decode_modrm(reader, prefixes)?;
            Ok(Op::Nop)
        }
        0x10..=0x2f | 0x51..=0x6f | 0x70..=0x76 | 0x7c..=0x7f | 0xd0..=0xef => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            match sse::try_decode(op2, prefixes, prefixes.rex_w, rm, r) {
                Some(op) => Ok(Op::Sse(op)),
                None => Ok(unsupported(LIM_SSE)),
            }
        }
        0x31 => Ok(unsupported(LIM_RDTSC)),
        0x34 => Ok(unsupported(LIM_SYSENTER)),
        0x38 | 0x3a => {
            let _ = reader.byte()?;
            Ok(unsupported(LIM_SSE3_BMI))
        }
        0x40..=0x4f => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Cmovcc {
                cond: op2 - 0x40,
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, size),
            })
        }
        0x50 => Ok(unsupported(LIM_MOVMSK)),
        0x77 => Ok(unsupported(LIM_MMX)),
        0x80..=0x8f => {
            // The jcc family with a 32-bit displacement; the condition
            // codes match the single-byte 0x70..=0x7f encoding.
            let disp = reader.i32()?;
            Ok(Op::JccNear {
                cond: op2 - 0x80,
                target: Operand::RipRel(disp),
            })
        }
        0x90..=0x9f => {
            let (rm, _) = decode_modrm(reader, prefixes)?;
            Ok(Op::Setcc { cond: op2 - 0x90, opnd: stamp_size(rm, 1) })
        }
        0xa2 => Ok(unsupported(LIM_CPUID)),
        0xa3 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Bt {
                kind: 0,
                opnd: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0xa5 | 0xad => Ok(unsupported(LIM_SHLD)),
        0xab => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Bt {
                kind: 1,
                opnd: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0xb0 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Cmpxchg { dst: stamp_size(rm, 1), src: reg8(r, prefixes) })
        }
        0xb1 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Cmpxchg {
                dst: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0xb3 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Bt {
                kind: 2,
                opnd: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0xbb => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Bt {
                kind: 3,
                opnd: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0xaf => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Imul {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, size),
            })
        }
        0xba => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let imm = reader.byte()?;
            let kind = match r {
                4 => 0, // bt
                5 => 1, // bts
                6 => 2, // btr
                7 => 3, // btc
                _ => return Ok(unsupported(LIM_OPCODE)),
            };
            Ok(Op::BtImm { kind, opnd: stamp_size(rm, size), imm })
        }
        0xb6 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Movzx {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, 1),
                src_size: 1,
            })
        }
        0xb7 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Movzx {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, 2),
                src_size: 2,
            })
        }
        0xb8 | 0xbc | 0xbd => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            let kind = if prefixes.rep == 1 {
                match op2 {
                    0xb8 => 0, // popcnt
                    0xbc => 1, // tzcnt
                    _ => 2,    // lzcnt
                }
            } else {
                match op2 {
                    0xb8 => 0,
                    0xbc => 3, // bsf
                    _ => 4,    // bsr
                }
            };
            let _ = rex_b;
            Ok(Op::CountBits {
                kind,
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, size),
            })
        }
        0xbe => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Movsx {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, 1),
                src_size: 1,
            })
        }
        0xbf => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Movsx {
                dst: Operand::Reg { index: r, size },
                src: stamp_size(rm, 2),
                src_size: 2,
            })
        }
        0xc0 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Xadd { dst: stamp_size(rm, 1), src: reg8(r, prefixes) })
        }
        0xc1 => {
            let (rm, r) = decode_modrm(reader, prefixes)?;
            Ok(Op::Xadd {
                dst: stamp_size(rm, size),
                src: Operand::Reg { index: r, size },
            })
        }
        0xc8..=0xcf => Ok(Op::Bswap {
            dst: Operand::Reg { index: (op2 - 0xc8) | (rex_b * 8), size },
        }),
        0xae => Ok(unsupported(LIM_SSE)),
        0xc2..=0xc6 => Ok(unsupported(LIM_SSE)),
        0x0f => Ok(unsupported(LIM_3DNOW)),
        _ => Ok(unsupported(LIM_OP0F)),
    }
}

// ================================================================== part D
// Execution: the operand access helpers, the ALU and shift semantics, the
// call and import resolution, the built-in stubs with their heap, the run
// loop, and the report assembly behind the two MCP tools.

/// SysV argument registers in order: rdi, rsi, rdx, rcx, r8, r9.
/// System V AMD64: rdi, rsi, rdx, rcx, r8, r9.
const ARG_REGS_SYSV: [usize; 6] = [7, 6, 2, 1, 8, 9];
/// Windows x64: rcx, rdx, r8, r9 (then stack).
const ARG_REGS_WIN64: [usize; 4] = [1, 2, 8, 9];
/// Kept for call-arg readers that still assume SysV register order.
const ARG_REGS: [usize; 6] = ARG_REGS_SYSV;
/// The heap gap between blocks and the block ceiling, as zword models it.
const HEAP_GAP: u64 = 16;
const MAX_BLOCKS: usize = 65536;

fn size_mask(size: u8) -> u64 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

fn sign_extend(value: u64, size: u8) -> i64 {
    match size {
        1 => value as i8 as i64,
        2 => value as u16 as i16 as i64,
        4 => value as u32 as i32 as i64,
        _ => value as i64,
    }
}

/// The full register a legacy high byte lives in: ah is the high byte of
/// rax, ch of rcx, dh of rdx and bh of rbx.
fn high_byte_base(slot: u8) -> usize {
    match slot {
        4 => 0,
        5 => 1,
        6 => 2,
        _ => 3,
    }
}

fn flags_word(flags: &Flags) -> u64 {
    let mut word = 2u64 | 8 | 0x20 | 0x8000; // the reserved bits read as one
    if flags.cf {
        word |= 1;
    }
    if flags.pf {
        word |= 1 << 2;
    }
    if flags.af {
        word |= 1 << 4;
    }
    if flags.zf {
        word |= 1 << 6;
    }
    if flags.sf {
        word |= 1 << 7;
    }
    if flags.df {
        word |= 1 << 10;
    }
    if flags.of {
        word |= 1 << 11;
    }
    word
}

fn set_flags_word(flags: &mut Flags, word: u64) {
    flags.cf = word & 1 != 0;
    flags.pf = word & (1 << 2) != 0;
    flags.af = word & (1 << 4) != 0;
    flags.zf = word & (1 << 6) != 0;
    flags.sf = word & (1 << 7) != 0;
    flags.df = word & (1 << 10) != 0;
    flags.of = word & (1 << 11) != 0;
}

fn hex_of(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .join(" ")
}

fn ascii_of(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| if (0x20..=0x7e).contains(byte) { *byte as char } else { '.' })
        .collect()
}

/// The written-memory section of a report: each range, with the bytes the run
/// left in it.
///
/// A range without its bytes was only half the answer a caller asks for — what
/// the run wrote is the bytes, not the extent. The dump comes from the engine's
/// own record of the run's writes, stops at `MAX_WRITTEN_BYTES` per range and
/// names the rest instead of trimming it silently.
fn written_section(lines: &mut Vec<String>, ranges: &[(u64, u64)], written: &[(u64, Vec<u8>)]) {
    if ranges.is_empty() {
        lines.push("Memory written: none.".into());
        return;
    }
    lines.push(format!("Memory written (at most {MAX_WRITTEN_ROWS} ranges):"));
    for (base, len) in ranges.iter().take(MAX_WRITTEN_ROWS) {
        lines.push(format!("- {base:#x}..{:#x} ({len} bytes)", base + len));
        match written.iter().find(|(at, _)| at == base) {
            Some((_, bytes)) => {
                lines.push(format!("  bytes: {}", hex_of(bytes)));
                if (bytes.len() as u64) < *len {
                    lines.push(format!(
                        "  the dump stops at {} bytes; the other {} of the range's {len} bytes are not shown.",
                        bytes.len(),
                        len - bytes.len() as u64
                    ));
                }
            }
            None => lines
                .push("  the bytes this range holds at the stop were not recorded.".into()),
        }
    }
}

fn set_result_flags(m: &mut Machine<'_>, result: u64, op_size: u8) {
    let sign = 1u64 << (op_size * 8 - 1);
    m.flags.sf = result & sign != 0;
    m.flags.zf = result & size_mask(op_size) == 0;
    m.flags.pf = (result as u8).count_ones() % 2 == 0;
}

/// Why one instruction stopped the run. The run loop converts these into
/// the named `Stop` variants the report names.
enum ExecStop {
    Returned(u64),
    DepthLimit,
    UnknownCall { target: u64, name: Option<String> },
    Fault { address: u64, why: String },
    Unsupported { why: String },
    BadFree(u64),
    DivideError,
    StubStopped,
    WallClock,
    InstructionLimit,
}

/// The execution-level result. The crate's `Result` alias names String as
/// its error type, so the emulator's own error channel needs its own name.
type EmuResult<T> = std::result::Result<T, ExecStop>;

impl<'a> Machine<'a> {
    fn reg_get(&self, index: usize, size: u8) -> u64 {
        self.regs[index] & size_mask(size)
    }

    /// Write a register. The emulator's register write keeps the bits the
    /// written width does not cover at zero, and the taint follows the same
    /// widths: the written byte positions take the value's labels and the
    /// others take none.
    fn reg_set(&mut self, index: usize, size: u8, value: Val) {
        self.regs[index] = value.bits & size_mask(size);
        if !self.taint_enabled {
            return;
        }
        for position in 0..8 {
            let mask = if position < size as usize { value.taint.get(position) } else { 0 };
            self.reg_taint[index].set(position, mask);
        }
    }

    /// The taint of a register's low `size` bytes.
    fn reg_taint_of(&self, index: usize, size: u8) -> ValueTaint {
        let mut out = ValueTaint::empty();
        for position in 0..size.max(1) as usize {
            out.set(position, self.reg_taint[index].get(position));
        }
        out
    }

    /// Write a register directly, without labels: the value is one the
    /// model computed (an address, a pointer), so it depends on nothing
    /// and any label the register held is dropped.
    fn reg_set_plain(&mut self, index: usize, bits: u64) {
        self.regs[index] = bits;
        self.reg_taint[index] = ValueTaint::empty();
    }

    fn high_get(&self, slot: u8) -> u64 {
        (self.regs[high_byte_base(slot)] >> 8) & 0xff
    }

    fn high_set(&mut self, slot: u8, value: Val) {
        let base = high_byte_base(slot);
        self.regs[base] = (self.regs[base] & !0xff00) | (value.bits & 0xff) << 8;
        if self.taint_enabled {
            self.reg_taint[base].set(1, value.taint.get(0));
        }
    }

    /// The width a memory access takes: an operand carries its own stamped
    /// size, and anything unstamped takes the instruction's operand size.
    fn op_size_of(&self, op: &Operand, default: u8) -> u8 {
        match op {
            Operand::Reg { size, .. } if *size != 0 => *size,
            Operand::Mem { size, .. } if *size != 0 => *size,
            Operand::RegHigh(_) => 1,
            _ => default,
        }
    }

    /// Read a value from memory with the label mask of each of its bytes.
    fn read_mem_val(&self, addr: u64, size: u8) -> EmuResult<Val> {
        let bytes = self
            .mem
            .read_range(addr, size as usize)
            .map_err(|why| ExecStop::Fault { address: addr, why })?;
        let bits = match size {
            1 => bytes[0] as u64,
            2 => u16::from_le_bytes(bytes[..2].try_into().expect("two bytes")) as u64,
            4 => u32::from_le_bytes(bytes[..4].try_into().expect("four bytes")) as u64,
            _ => u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes")),
        };
        let mut taint = ValueTaint::empty();
        if self.taint_enabled {
            for position in 0..size as usize {
                taint.set(position, self.mem.taint_at(addr + position as u64));
            }
        }
        Ok(Val { bits, taint })
    }

    fn read_mem(&self, addr: u64, size: u8) -> EmuResult<u64> {
        Ok(self.read_mem_val(addr, size)?.bits)
    }

    /// Write a value to memory and give the written bytes the label masks
    /// of the value's byte positions.
    fn write_mem_val(&mut self, addr: u64, size: u8, value: Val) -> EmuResult<()> {
        let bytes: Vec<u8> = match size {
            1 => vec![value.bits as u8],
            2 => (value.bits as u16).to_le_bytes().to_vec(),
            4 => (value.bits as u32).to_le_bytes().to_vec(),
            _ => value.bits.to_le_bytes().to_vec(),
        };
        if self.taint_enabled {
            // The write and the labels are one step: the bytes that were
            // written are the bytes that carry a label.
            let mut masks = [0u64; 8];
            for position in 0..size as usize {
                masks[position] = value.taint.get(position);
            }
            self.mem
                .write_labeled(addr, &bytes, &masks[..size as usize])
                .map_err(|why| ExecStop::Fault { address: addr, why })?;
        } else {
            self.mem
                .write_range(addr, &bytes)
                .map_err(|why| ExecStop::Fault { address: addr, why })?;
        }
        Ok(())
    }

    fn write_mem(&mut self, addr: u64, size: u8, value: u64) -> EmuResult<()> {
        self.write_mem_val(addr, size, Val::plain(value))
    }

    fn write_range_checked(&mut self, addr: u64, bytes: &[u8]) -> EmuResult<()> {
        self.mem
            .write_range(addr, bytes)
            .map_err(|why| ExecStop::Fault { address: addr, why })
    }

    /// The address a memory operand names.
    fn addr_of(&self, op: &Operand, ins_len: usize) -> EmuResult<u64> {
        let fault = || ExecStop::Fault { address: self.rip, why: "the operand leaves the address space".into() };
        match op {
            Operand::Mem { rip: true, disp, .. } | Operand::RipRel(disp) => {
                let base = self.rip.checked_add(ins_len as u64).ok_or_else(fault)?;
                Ok(base.wrapping_add(*disp as u64))
            }
            Operand::Mem { abs: true, disp, .. } => Ok(*disp as u64),
            Operand::Mem { base, index, scale, disp, .. } => {
                let mut addr = match base {
                    Some(b) => self.regs[*b as usize],
                    None => 0,
                };
                if let Some(i) = index {
                    addr = addr.wrapping_add(self.regs[*i as usize].wrapping_mul(*scale));
                }
                Ok(addr.wrapping_add(*disp as u64))
            }
            Operand::Abs(a) => Ok(*a),
            _ => Err(ExecStop::Fault {
                address: self.rip,
                why: "the operand does not name a memory location".into(),
            }),
        }
    }

    /// Read an operand with the label mask of each of the value's bytes.
    /// An immediate carries no label: it is a constant of the code.
    fn op_read(&self, op: &Operand, size: u8, ins_len: usize) -> EmuResult<Val> {
        match op {
            Operand::Reg { index, size: stamped } => {
                let width = if *stamped != 0 { *stamped } else { size };
                Ok(Val {
                    bits: self.reg_get(*index as usize, width),
                    taint: self.reg_taint_of(*index as usize, width),
                })
            }
            Operand::RegHigh(slot) => {
                let base = high_byte_base(*slot);
                let mut taint = ValueTaint::empty();
                taint.set(0, self.reg_taint[base].get(1));
                Ok(Val { bits: self.high_get(*slot), taint })
            }
            Operand::Imm(value) => Ok(Val::plain(*value as u64)),
            Operand::Abs(addr) => self.read_mem_val(*addr, size),
            Operand::Mem { tls: true, .. } => Err(ExecStop::Unsupported {
                why: LIM_TLS.to_string(),
            }),
            Operand::Mem { .. } => {
                let addr = self.addr_of(op, ins_len)?;
                self.read_mem_val(addr, size)
            }
            Operand::RipRel(_) => Err(ExecStop::Fault {
                address: self.rip,
                why: "the operand does not name a value".into(),
            }),
        }
    }

    /// Read an operand and keep only its bits.
    /// The labels of the registers an address is built from.
    fn operand_base_taint(&self, op: &Operand) -> ValueTaint {
        let mut out = ValueTaint::empty();
        if let Operand::Mem { base, index, .. } = op {
            if let Some(b) = base {
                out = ValueTaint::merged(&out, &self.reg_taint_of(*b as usize, 8));
            }
            if let Some(i) = index {
                out = ValueTaint::merged(&out, &self.reg_taint_of(*i as usize, 8));
            }
        }
        out
    }

    fn op_bits(&self, op: &Operand, size: u8, ins_len: usize) -> EmuResult<u64> {
        Ok(self.op_read(op, size, ins_len)?.bits)
    }

    /// Write a value to an operand and give the written bytes the label
    /// masks of the value's byte positions.
    fn op_write(&mut self, op: &Operand, size: u8, value: Val, ins_len: usize) -> EmuResult<()> {
        match op {
            Operand::Reg { index, size: stamped } => {
                let width = if *stamped != 0 { *stamped } else { size };
                self.reg_set(*index as usize, width, value);
                Ok(())
            }
            Operand::RegHigh(slot) => {
                self.high_set(*slot, value);
                Ok(())
            }
            Operand::Abs(addr) => self.write_mem_val(*addr, size, value),
            Operand::Mem { tls: true, .. } => Err(ExecStop::Unsupported {
                why: LIM_TLS.to_string(),
            }),
            Operand::Mem { .. } => {
                let addr = self.addr_of(op, ins_len)?;
                self.write_mem_val(addr, size, value)
            }
            _ => Err(ExecStop::Fault {
                address: self.rip,
                why: "the operand does not name a writable location".into(),
            }),
        }
    }

    /// Write an operand a value that depends on nothing.
    fn op_write_plain(&mut self, op: &Operand, size: u8, value: u64, ins_len: usize) -> EmuResult<()> {
        self.op_write(op, size, Val::plain(value), ins_len)
    }

    fn push_stack(&mut self, value: Val) -> EmuResult<()> {
        self.regs[4] = self.regs[4].wrapping_sub(8);
        self.write_mem_val(self.regs[4], 8, value)
    }

    fn pop_value(&mut self) -> EmuResult<Val> {
        let value = self.read_mem_val(self.regs[4], 8)?;
        self.regs[4] = self.regs[4].wrapping_add(8);
        Ok(value)
    }

    /// RET: pop the return address; the entry sentinel ends the run.
    fn do_ret(&mut self, pop: u16) -> EmuResult<()> {
        let value = self.pop_value()?;
        self.regs[4] = self.regs[4].wrapping_add(pop as u64);
        if value.bits == RETURN_SENTINEL {
            return Err(ExecStop::Returned(self.regs[0]));
        }
        if self.depth > 0 {
            self.depth -= 1;
        }
        self.rip = value.bits;
        Ok(())
    }

    fn branch_target(&self, op: &Operand, ins_len: usize) -> EmuResult<u64> {
        match op {
            Operand::RipRel(disp) => {
                let base = self
                    .rip
                    .checked_add(ins_len as u64)
                    .ok_or_else(|| ExecStop::Fault { address: self.rip, why: "a branch leaves the address space".into() })?;
                Ok(base.wrapping_add(*disp as u64))
            }
            Operand::Imm(value) => Ok(*value as u64),
            Operand::Reg { index, .. } => Ok(self.regs[*index as usize]),
            Operand::Mem { .. } => self.op_bits(op, 8, ins_len),
            Operand::Abs(addr) => Ok(*addr),
            _ => Err(ExecStop::Fault {
                address: self.rip,
                why: "the branch target does not name an address".into(),
            }),
        }
    }

    /// The import a call or jump target resolves to: a symbol name, or a
    /// PLT entry decoded through its GOT slot.
    fn import_at(&self, target: u64) -> Option<String> {
        if let Some(name) = self.elf.addr_names.get(&target) {
            return Some(name.clone());
        }
        let (lo, hi) = self.elf.plt_range?;
        if target < lo || target >= hi {
            return None;
        }
        // A PLT entry is [endbr64] FF 25 <disp32>: jmp [rip+disp] names the
        // GOT slot. endbr64 is the four bytes F3 0F 1E FA; when it is absent
        // the jump opcode sits at the entry itself.
        let mut off = 0u64;
        if self.mem.try_read(target) == Some(0xf3) {
            let tail = self.mem.read_range(target + 1, 3).unwrap_or_default();
            if tail.as_slice() == [0x0f, 0x1e, 0xfa] {
                off = 4;
            }
        }
        if self.mem.try_read(target + off) != Some(0xff) {
            return None;
        }
        let modrm = self.mem.try_read(target + off + 1)?;
        if modrm != 0x25 {
            return None;
        }
        let bytes = self.mem.read_range(target + off + 2, 4).ok()?;
        let disp = i32::from_le_bytes(bytes.try_into().ok()?) as i64;
        let slot = target
            .checked_add(off)?
            .checked_add(6)?
            .checked_add_signed(disp)?;
        self.elf.got_symbols.get(&slot).cloned()
    }

    fn match_stub(&self, target: u64, import: Option<&str>) -> Option<usize> {
        for (index, stub) in self.stubs.iter().enumerate() {
            if let Some(addr) = parse_hex_digits(&stub.function) {
                if addr == target {
                    return Some(index);
                }
                continue;
            }
            if let Some(name) = import {
                if normalize_symbol(&stub.function) == normalize_symbol(name) {
                    return Some(index);
                }
            }
        }
        None
    }

    fn match_stub_name(&self, import: &str) -> Option<usize> {
        let normalized = normalize_symbol(import);
        self.stubs
            .iter()
            .position(|stub| normalize_symbol(&stub.function) == normalized)
    }

    /// The arguments of the call being made: the six register arguments,
    /// then the stack arguments above the pushed return address.
    fn call_args(&self, count: usize) -> EmuResult<Vec<u64>> {
        let mut out = Vec::with_capacity(count.min(MAX_ARGS));
        for index in 0..count.min(MAX_ARGS) {
            if index < 6 {
                out.push(self.regs[ARG_REGS[index]]);
            } else {
                let at = self
                    .regs[4]
                    .checked_add(8 + (index - 6) as u64 * 8)
                    .ok_or_else(|| ExecStop::Fault { address: self.regs[4], why: "a stack argument leaves the address space".into() })?;
                // The stack is a fixed window whose top is the entry rsp,
                // and the eager MAX_ARGS read of a shallow call reaches
                // slots at or past that top. A real process holds argv,
                // envp and auxv above the entry rsp; this model holds
                // nothing there, so a slot outside the window reads as
                // zero instead of faulting the call.
                out.push(self.read_mem(at, 8).unwrap_or(0));
            }
        }
        Ok(out)
    }

    /// The label mask of one call argument: the register's own labels for
    /// the register arguments, and the stack slot's labels for the ones
    /// above the pushed return address.
    fn arg_taint(&self, index: usize) -> u64 {
        if index < 6 {
            self.reg_taint[ARG_REGS[index]].union()
        } else {
            let at = self
                .regs[4]
                .checked_add(8 + (index - 6) as u64 * 8)
                .unwrap_or(0);
            self.mem.taint_range_union(at, 8)
        }
    }

    fn record_call(&mut self, depth: u32, target: u64, import: Option<&str>, resolved: &str) {
        if self.calls.len() < MAX_CALL_ROWS {
            self.calls.push(CallRow {
                depth,
                target,
                name: import.map(str::to_string).unwrap_or_else(|| format!("{target:#x}")),
                resolved: resolved.to_string(),
            });
        } else {
            self.calls_truncated = true;
        }
    }

    /// Apply a stub's writes, then answer its return. A caller-supplied
    /// stub writes constant bytes, so its writes carry no label and clear
    /// whatever label the address held; the value it returns carries the
    /// labels of the argument it echoes.
    fn run_stub(&mut self, stub: &StubDef, args: &[u64]) -> EmuResult<Val> {
        for write in &stub.writes {
            let at = match &write.at {
                AddrSpec::Fixed(address) => *address,
                AddrSpec::Arg(index, offset) => args.get(*index).copied().unwrap_or(0).wrapping_add(*offset),
            };
            if self.taint_enabled {
                // A caller-supplied stub writes constant bytes, so its
                // writes carry no label and clear the label the address
                // held. The write and the labels are one step, so a
                // write that faults part way clears only what it wrote.
                self.mem
                    .write_labeled_uniform(at, &write.bytes, 0)
                    .map_err(|why| ExecStop::Fault { address: at, why })?;
            } else {
                self.write_range_checked(at, &write.bytes)?;
            }
        }
        match &stub.returned {
            StubReturn::Value(value) => Ok(Val::plain(*value)),
            StubReturn::Arg(index) => {
                let value = args.get(*index).copied().unwrap_or(0);
                Ok(Val { bits: value, taint: ValueTaint::uniform(self.arg_taint(*index)) })
            }
            StubReturn::Keep => Ok(Val { bits: self.regs[0], taint: self.reg_taint_of(0, 8) }),
            StubReturn::Stop => Err(ExecStop::StubStopped),
        }
    }

    fn heap_alloc(&mut self, size: u64, producer: u64) -> EmuResult<u64> {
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
        // The block's bytes are produced by the allocating stub.
        if self.taint_enabled {
            self.mem.taint_fill(start, size.max(1), producer);
        }
        self.heap_blocks.push(HeapBlock { start, size, freed: false });
        self.heap_next = end + HEAP_GAP;
        Ok(start)
    }

    fn heap_free(&mut self, pointer: u64) -> EmuResult<()> {
        if pointer == 0 {
            return Ok(());
        }
        for block in &mut self.heap_blocks {
            if block.start == pointer {
                if block.freed {
                    return Err(ExecStop::BadFree(pointer));
                }
                block.freed = true;
                return Ok(());
            }
        }
        Err(ExecStop::BadFree(pointer))
    }

    /// Meter a byte-scanning builtin: 64 scanned bytes charge one step.
    fn scan_charge(&mut self, scanned: &mut u64) -> EmuResult<()> {
        *scanned += 1;
        if *scanned & 63 == 0 {
            self.executed += 1;
            if self.executed >= self.max_instructions {
                return Err(ExecStop::InstructionLimit);
            }
            if std::time::Instant::now() >= self.deadline {
                return Err(ExecStop::WallClock);
            }
        }
        Ok(())
    }

    fn scan_length(&mut self, at: u64, producer: u64) -> EmuResult<Val> {
        let mut scanned = 0u64;
        let mut labels = producer;
        loop {
            let byte = self
                .mem
                .read(at + scanned)
                .map_err(|why| ExecStop::Fault { address: at + scanned, why })?;
            labels |= self.mem.taint_at(at + scanned);
            // The length is the number of bytes before the NUL, so the NUL
            // itself is never charged: a charge before this test would
            // count the terminator and report every string one byte long.
            if byte == 0 {
                return Ok(Val { bits: scanned, taint: ValueTaint::uniform(labels) });
            }
            self.scan_charge(&mut scanned)?;
            if scanned > STRING_SCAN_LIMIT {
                return Err(ExecStop::Fault {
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
    ) -> EmuResult<()> {
        if len > STRING_SCAN_LIMIT {
            return Err(ExecStop::Fault {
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
                let labels = if self.taint_enabled { self.mem.taint_masks(src + offset, step) } else { Vec::new() };
                let bytes = self
                    .mem
                    .read_range(src + offset, step as usize)
                    .map_err(|why| ExecStop::Fault { address: src + offset, why })?;
                if self.taint_enabled {
                    // The copied bytes keep the labels of the bytes they
                    // came from and name the stub that moved them. The
                    // write and the labels are one step, so the bytes
                    // that were copied are the bytes that carry a label.
                    let masks: Vec<u64> = labels.iter().map(|mask| mask | producer).collect();
                    self.mem
                        .write_labeled(dst + offset, &bytes, &masks)
                        .map_err(|why| ExecStop::Fault { address: dst + offset, why })?;
                } else {
                    self.write_range_checked(dst + offset, &bytes)?;
                }
                self.executed += step / 64;
                if self.executed >= self.max_instructions {
                    return Err(ExecStop::InstructionLimit);
                }
            }
        } else {
            let mut offset = 0;
            while offset < len {
                let step = chunk.min(len - offset);
                let labels = if self.taint_enabled { self.mem.taint_masks(src + offset, step) } else { Vec::new() };
                let bytes = self
                    .mem
                    .read_range(src + offset, step as usize)
                    .map_err(|why| ExecStop::Fault { address: src + offset, why })?;
                if self.taint_enabled {
                    let masks: Vec<u64> = labels.iter().map(|mask| mask | producer).collect();
                    self.mem
                        .write_labeled(dst + offset, &bytes, &masks)
                        .map_err(|why| ExecStop::Fault { address: dst + offset, why })?;
                } else {
                    self.write_range_checked(dst + offset, &bytes)?;
                }
                self.executed += step / 64;
                if self.executed >= self.max_instructions {
                    return Err(ExecStop::InstructionLimit);
                }
                offset += step;
            }
        }
        Ok(())
    }

    fn fill(&mut self, dst: u64, value: u8, len: u64, label: u64) -> EmuResult<()> {
        if len > STRING_SCAN_LIMIT {
            return Err(ExecStop::Fault {
                address: dst,
                why: format!("a fill of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
            });
        }
        let chunk = 65536u64;
        let mut offset = 0;
        while offset < len {
            let step = chunk.min(len - offset) as usize;
            let bytes = vec![value; step];
            if self.taint_enabled {
                // The filled bytes depend on the value that was written
                // and name the stub that wrote them. The write and the
                // labels are one step, so a fill that faults part way
                // labels only the bytes it filled.
                self.mem
                    .write_labeled_uniform(dst + offset, &bytes, label)
                    .map_err(|why| ExecStop::Fault { address: dst + offset, why })?;
            } else {
                self.write_range_checked(dst + offset, &bytes)?;
            }
            self.executed += step as u64 / 64;
            if self.executed >= self.max_instructions {
                return Err(ExecStop::InstructionLimit);
            }
            offset += step as u64;
        }
        Ok(())
    }

    /// Byte comparison; `string_mode` stops at the NUL. Returns the
    /// i32-style difference zword returns, already masked to 32 bits,
    /// with the labels of the bytes the comparison read.
    fn compare(&mut self, a: u64, b: u64, limit: u64, string_mode: bool, producer: u64) -> EmuResult<Val> {
        let limit = limit.min(STRING_SCAN_LIMIT);
        let mut scanned = 0u64;
        let mut index = 0u64;
        let mut labels = producer;
        loop {
            let left = self
                .mem
                .read(a + index)
                .map_err(|why| ExecStop::Fault { address: a + index, why })?;
            let right = self
                .mem
                .read(b + index)
                .map_err(|why| ExecStop::Fault { address: b + index, why })?;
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

    fn builtin_call(&mut self, name: &str, args: &[u64]) -> EmuResult<Val> {
        let arg = |index: usize| args.get(index).copied().unwrap_or(0);
        // The labels of the arguments as they stand now, and the label of
        // the built-in that is running.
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
                let label = arg_label(1) | producer;
                self.fill(dst, value as u8, len, label)?;
                Ok(Val { bits: dst, taint: ValueTaint::uniform(arg_label(0)) })
            }
            "memcmp" => {
                let (a, b, len) = (arg(0), arg(1), arg(2));
                self.compare(a, b, len, false, producer)
            }
            "strlen" => {
                let at = arg(0);
                self.scan_length(at, producer)
            }
            "strcmp" => {
                let (a, b) = (arg(0), arg(1));
                self.compare(a, b, STRING_SCAN_LIMIT, true, producer)
            }
            "strncmp" => {
                let (a, b, len) = (arg(0), arg(1), arg(2));
                self.compare(a, b, len.max(1), true, producer)
            }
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
                let (old_size, freed) = match self.heap_blocks.iter().find(|block| block.start == pointer) {
                    Some(block) => (block.size, block.freed),
                    None => return Err(ExecStop::BadFree(pointer)),
                };
                let new = self.heap_alloc(size, producer)?;
                if new == 0 {
                    return Ok(Val::plain(0));
                }
                if !freed {
                    self.copy_between(new, pointer, old_size.min(size), false, producer)?;
                    if let Some(block) = self.heap_blocks.iter_mut().find(|block| block.start == pointer) {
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

    /// An unmapped call follows the unknown-call policy.
    fn unknown_call_policy(&mut self, target: u64, import: Option<String>, return_address: u64) -> EmuResult<()> {
        match self.unknown_calls {
            UnknownCalls::Stop => Err(ExecStop::UnknownCall { target, name: import }),
            UnknownCalls::Return(value) => {
                self.reg_set_plain(0, value);
                self.rip = return_address;
                Ok(())
            }
        }
    }

    /// A jump into an import: run whatever answers it, then return as a
    /// tail call does (the current frame's return address is already on
    /// the stack).
    fn import_tail(&mut self, import: String, at: u64) -> EmuResult<()> {
        let normalized = normalize_symbol(&import);
        if let Some(index) = self.match_stub_name(&import) {
            let stub = self.stubs[index].clone();
            self.record_call(self.depth, at, Some(&import), "user stub");
            let args = self.call_args(MAX_ARGS)?;
            let value = self.run_stub(&stub, &args)?;
            self.reg_set(0, 8, value);
            return self.do_ret(0);
        }
        if self.builtin_stubs && BUILTIN_NAMES.contains(&normalized.as_str()) {
            self.record_call(self.depth, at, Some(&import), "built-in stub");
            let args = self.call_args(MAX_ARGS)?;
            let value = self.builtin_call(&normalized, &args)?;
            self.reg_set(0, 8, value);
            return self.do_ret(0);
        }
        self.record_call(self.depth, at, Some(&import), "unknown call");
        match self.unknown_calls {
            UnknownCalls::Stop => Err(ExecStop::UnknownCall { target: at, name: Some(import) }),
            UnknownCalls::Return(value) => {
                self.reg_set_plain(0, value);
                self.do_ret(0)
            }
        }
    }
}

/// ALU execution for both the register/memory and the immediate forms.
enum AluSrc<'o> {
    Opnd(&'o Operand),
    Imm(u64),
}

/// The width an ALU operation takes, over both of its operands: a stamped
/// memory side decides first on either side, then a stamped register side
/// governs, a high-byte register reads one byte, and with neither side
/// stamped the instruction's operand size governs.
///
/// This is the one audited width path for the ALU: the emulator's
/// execute_alu and the solver's alu both take their width here, so no
/// operand-width path can bypass it. The high-byte arm is a deliberate
/// divergence from the Mov anchor's width match, which has no high-byte
/// case: an ALU on a legacy high byte has always read one byte, and the
/// audited entry keeps that.
pub(crate) fn operand_alu_width(dst: &Operand, src: Option<&Operand>, size: u8) -> u8 {
    match (Some(dst), src) {
        (Some(Operand::Mem { size, .. }), _) if *size != 0 => *size,
        (_, Some(Operand::Mem { size, .. })) if *size != 0 => *size,
        (Some(Operand::Reg { size, .. }), _) if *size != 0 => *size,
        (_, Some(Operand::Reg { size, .. })) if *size != 0 => *size,
        (Some(Operand::RegHigh(_)), _) => 1,
        (_, Some(Operand::RegHigh(_))) => 1,
        _ => size,
    }
}

fn execute_alu(
    m: &mut Machine<'_>,
    kind: AluOp,
    dst: &Operand,
    src: AluSrc<'_>,
    ins_len: usize,
    size: u8,
) -> EmuResult<()> {
    let op_size = operand_alu_width(
        dst,
        match &src {
            AluSrc::Opnd(op) => Some(*op),
            AluSrc::Imm(_) => None,
        },
        size,
    );
    let mask = size_mask(op_size);
    let a = m.op_read(dst, op_size, ins_len)?;
    let b = match src {
        AluSrc::Opnd(op) => m.op_read(op, op_size, ins_len)?,
        AluSrc::Imm(value) => Val::plain(value & mask),
    };
    let cin = matches!(kind, AluOp::Adc | AluOp::Sbb) && m.flags.cf;
    let writes = !matches!(kind, AluOp::Cmp | AluOp::Test);
    let (result, sub) = match kind {
        AluOp::Add | AluOp::Adc => (a.bits.wrapping_add(b.bits).wrapping_add(cin as u64), false),
        AluOp::Sub | AluOp::Sbb | AluOp::Cmp => {
            (a.bits.wrapping_sub(b.bits).wrapping_sub(cin as u64), true)
        }
        AluOp::And | AluOp::Test => (a.bits & b.bits, false),
        AluOp::Or => (a.bits | b.bits, false),
        AluOp::Xor => (a.bits ^ b.bits, false),
    };
    // An addition or a subtraction carries upward, so a result byte
    // depends on the operand bytes at or below it; the bitwise forms
    // keep the byte positions apart.
    let taint = match kind {
        AluOp::Add | AluOp::Adc | AluOp::Sub | AluOp::Sbb | AluOp::Cmp => {
            ValueTaint::carried(&a.taint, &b.taint)
        }
        _ => ValueTaint::merged(&a.taint, &b.taint),
    };
    match kind {
        AluOp::And | AluOp::Or | AluOp::Xor | AluOp::Test => {
            m.flags.cf = false;
            m.flags.of = false;
            set_common(&mut m.flags, result & mask, a.bits, b.bits, true);
        }
        _ => set_arith(&mut m.flags, result, a.bits, b.bits, (op_size * 8) as u32, sub, cin),
    }
    // The flags are computed from the operands, so they carry the
    // operands' labels.
    m.flags_taint = a.taint.union() | b.taint.union();
    if writes {
        m.op_write(dst, op_size, Val { bits: result & mask, taint }, ins_len)?;
    }
    Ok(())
}

fn inc_dec(m: &mut Machine<'_>, opnd: &Operand, add: bool, ins_len: usize, size: u8) -> EmuResult<()> {
    let op_size = m.op_size_of(opnd, size);
    let mask = size_mask(op_size);
    let value = m.op_read(opnd, op_size, ins_len)?;
    let result = if add { value.bits.wrapping_add(1) } else { value.bits.wrapping_sub(1) } & mask;
    let sign = 1u64 << (op_size * 8 - 1);
    m.flags.sf = result & sign != 0;
    m.flags.zf = result == 0;
    m.flags.pf = (result as u8).count_ones() % 2 == 0;
    m.flags.af = if add { (value.bits & 0xf) + 1 > 0xf } else { value.bits & 0xf == 0 };
    m.flags.of = if add { value.bits == sign - 1 } else { value.bits == sign };
    // cf is unchanged by inc/dec.
    m.flags_taint = value.taint.union();
    // The carry of the one travels upward, so a result byte depends on
    // the operand bytes at or below it.
    let taint = ValueTaint::carried(&value.taint, &ValueTaint::empty());
    m.op_write(opnd, op_size, Val { bits: result, taint }, ins_len)
}

fn sign_extend_u128(value: u128, width: u32) -> i128 {
    ((value << (128 - width)) as i128) >> (128 - width)
}

/// DIV/IDIV over the zword model: the 8-bit form divides ax and answers
/// al with the quotient and ah with the remainder; the wider forms divide
/// the rdx:rax pair and answer rax and rdx. A zero divisor or a quotient
/// that does not fit is the named #DE stop.
fn divide(m: &mut Machine<'_>, src: &Operand, ins_len: usize, size: u8, signed: bool) -> EmuResult<()> {
    let divisor = m.op_read(src, size, ins_len)?;
    if divisor.bits == 0 {
        return Err(ExecStop::DivideError);
    }
    let bits = (size * 8) as u32;
    let dividend: u128 = match size {
        1 => (m.regs[0] & 0xffff) as u128,
        2 => (((m.regs[2] & 0xffff) as u128) << 16) | (m.regs[0] & 0xffff) as u128,
        4 => (((m.regs[2] & 0xffff_ffff) as u128) << 32) | (m.regs[0] & 0xffff_ffff) as u128,
        _ => ((m.regs[2] as u128) << 64) | (m.regs[0] as u128),
    };
    let dividend_width = (bits * 2).min(128);
    let q_mask: u128 = (1u128 << bits) - 1;
    let (quotient, remainder): (u128, u128) = if signed {
        let d = sign_extend_u128(dividend, dividend_width);
        let s = sign_extend_u128(divisor.bits as u128, bits);
        let quotient = d.checked_div(s).ok_or(ExecStop::DivideError)?;
        let half = 1i128 << (bits - 1);
        if quotient > half - 1 || quotient < -half {
            return Err(ExecStop::DivideError);
        }
        let remainder = d.checked_rem(s).unwrap_or(0);
        (quotient as u128 & q_mask, remainder as u128 & q_mask)
    } else {
        let d = divisor.bits as u128;
        let quotient = dividend / d;
        if quotient > q_mask {
            return Err(ExecStop::DivideError);
        }
        (quotient, dividend % d)
    };
    match size {
        1 => {
            m.regs[0] =
                (m.regs[0] & !0xffff) | (quotient as u64 & 0xff) | ((remainder as u64 & 0xff) << 8);
        }
        2 => {
            m.regs[0] = (m.regs[0] & !0xffff) | (quotient as u64 & 0xffff);
            m.regs[2] = (m.regs[2] & !0xffff) | (remainder as u64 & 0xffff);
        }
        4 => {
            m.regs[0] = (m.regs[0] & !0xffff_ffff) | (quotient as u64 & 0xffff_ffff);
            m.regs[2] = (m.regs[2] & !0xffff_ffff) | (remainder as u64 & 0xffff_ffff);
        }
        _ => {
            m.regs[0] = quotient as u64;
            m.regs[2] = remainder as u64;
        }
    }
    // The quotient and the remainder both depend on the dividend and on
    // the divisor.
    let dividend_labels = match size {
        1 => m.reg_taint_of(0, 2).union(),
        2 => m.reg_taint_of(0, 2).union() | m.reg_taint_of(2, 2).union(),
        4 => m.reg_taint_of(0, 4).union() | m.reg_taint_of(2, 4).union(),
        _ => m.reg_taint_of(0, 8).union() | m.reg_taint_of(2, 8).union(),
    };
    let labels = dividend_labels | divisor.taint.union();
    match size {
        1 => {
            m.reg_taint[0].set(0, labels);
            m.reg_taint[0].set(1, labels);
        }
        2 => {
            for position in 0..2 {
                m.reg_taint[0].set(position, labels);
                m.reg_taint[2].set(position, labels);
            }
        }
        4 => {
            for position in 0..4 {
                m.reg_taint[0].set(position, labels);
                m.reg_taint[2].set(position, labels);
            }
        }
        _ => {
            for position in 0..8 {
                m.reg_taint[0].set(position, labels);
                m.reg_taint[2].set(position, labels);
            }
        }
    }
    Ok(())
}

fn imul_exec(
    m: &mut Machine<'_>,
    a: i128,
    b: i128,
    taint: ValueTaint,
    dst: &Operand,
    op_size: u8,
    ins_len: usize,
) -> EmuResult<()> {
    let mask = size_mask(op_size);
    let product = a * b;
    let result = (product & mask as i128) as u64;
    let truncated = product != sign_extend(result, op_size) as i128;
    m.op_write(dst, op_size, Val { bits: result, taint }, ins_len)?;
    m.flags.cf = truncated;
    m.flags.of = truncated;
    m.flags_taint = taint.union();
    set_result_flags(m, result, op_size);
    Ok(())
}

fn shift_exec(
    m: &mut Machine<'_>,
    kind: ShiftOp,
    dst: &Operand,
    count: Val,
    ins_len: usize,
    size: u8,
) -> EmuResult<()> {
    let op_size = m.op_size_of(dst, size);
    let bits = (op_size * 8) as u32;
    let mask = size_mask(op_size);
    let value = m.op_read(dst, op_size, ins_len)?;
    let count_mask: u64 = if op_size >= 8 { 0x3f } else { 0x1f };
    let c = (count.bits & count_mask) as u32;
    if c == 0 {
        return Ok(()); // a zero count leaves every flag as it was
    }
    let sign = 1u64 << (bits - 1);
    let shifted;
    let out_bit;
    match kind {
        ShiftOp::Sal => {
            shifted = (value.bits << c) & mask;
            out_bit = (value.bits >> (bits - c)) & 1 != 0;
        }
        ShiftOp::Shr => {
            shifted = value.bits >> c;
            out_bit = (value.bits >> (c - 1)) & 1 != 0;
        }
        ShiftOp::Sar => {
            let signed = sign_extend(value.bits, op_size);
            shifted = ((signed >> c) as u64) & mask;
            out_bit = (value.bits >> (c - 1)) & 1 != 0;
        }
        ShiftOp::Rol => {
            shifted = ((value.bits << c) | (value.bits >> (bits - c))) & mask;
            out_bit = (value.bits >> (c - 1)) & 1 != 0;
        }
        ShiftOp::Ror => {
            shifted = ((value.bits >> c) | (value.bits << (bits - c))) & mask;
            out_bit = (value.bits >> (c - 1)) & 1 != 0;
        }
    }
    let of_before = m.flags.of;
    set_shift_flags(&mut m.flags, shifted, bits, out_bit);
    // of is defined only for a one-bit shift, where each kind has its own
    // rule (the zword contract); a wider count leaves it as it was.
    m.flags.of = if c == 1 {
        match kind {
            ShiftOp::Sal => (shifted & sign != 0) != out_bit,
            ShiftOp::Shr => value.bits & sign != 0,
            ShiftOp::Sar => false,
            ShiftOp::Rol => (shifted & sign != 0) != (shifted & 1 != 0),
            ShiftOp::Ror => (shifted & sign != 0) != ((shifted >> (bits - 2)) & 1 != 0),
        }
    } else {
        of_before
    };
    // A shift left carries the low bytes upward; a shift right brings the
    // high bytes down; a rotation mixes every byte. The count is an
    // input too: a shift by a tainted count moves bytes to places the
    // program did not choose.
    let mut moved = ValueTaint::empty();
    for position in 0..8 {
        let labels = match kind {
            ShiftOp::Sal => value.taint.prefix(position),
            ShiftOp::Shr | ShiftOp::Sar => ValueTaint::window(&value.taint, position, 7),
            ShiftOp::Rol | ShiftOp::Ror => value.taint.union(),
        };
        moved.set(position, labels);
    }
    let taint = ValueTaint::merged(&moved, &count.taint);
    m.flags_taint = value.taint.union() | count.taint.union();
    m.op_write(dst, op_size, Val { bits: shifted, taint }, ins_len)
}

fn string_exec(m: &mut Machine<'_>, kind: u8, size: u8, rep: u8) -> EmuResult<()> {
    // The rep counter is rcx, and a zero rcx ends the string operation
    // before its first iteration (the zword protocol). The index registers
    // and rcx are buffered here and written back once, as the zword contract
    // does, so a fault or a limit mid-run leaves the caller's registers as
    // they were.
    let rep_active = rep != 0;
    let mut rsi = m.regs[6];
    let mut rdi = m.regs[7];
    let mut rcx = if rep_active { m.regs[1] } else { 0 };
    if rep_active && rcx == 0 {
        return Ok(());
    }
    let mut since_check = 0u32;
    loop {
        match kind {
            0 => {
                // movs: [rsi] to [rdi]
                let value = m.read_mem_val(rsi, size)?;
                m.write_mem_val(rdi, size, value)?;
            }
            1 => {
                // stos: the accumulator to [rdi]
                let value = Val { bits: m.reg_get(0, size), taint: m.reg_taint_of(0, size) };
                m.write_mem_val(rdi, size, value)?;
            }
            2 => {
                // scas: flags from the accumulator minus [rdi]
                let at_memory = m.read_mem_val(rdi, size)?;
                let accumulator = Val { bits: m.reg_get(0, size), taint: m.reg_taint_of(0, size) };
                set_arith(
                    &mut m.flags,
                    accumulator.bits.wrapping_sub(at_memory.bits),
                    accumulator.bits,
                    at_memory.bits,
                    (size * 8) as u32,
                    true,
                    false,
                );
                m.flags_taint = accumulator.taint.union() | at_memory.taint.union();
            }
            3 => {
                // cmps: flags from [rsi] minus [rdi]
                let left = m.read_mem_val(rsi, size)?;
                let right = m.read_mem_val(rdi, size)?;
                set_arith(
                    &mut m.flags,
                    left.bits.wrapping_sub(right.bits),
                    left.bits,
                    right.bits,
                    (size * 8) as u32,
                    true,
                    false,
                );
                m.flags_taint = left.taint.union() | right.taint.union();
            }
            4 => {
                // lods: [rsi] into the accumulator
                let value = m.read_mem_val(rsi, size)?;
                m.reg_set(0, size, value);
            }
            _ => {
                return Err(ExecStop::Fault { address: m.rip, why: "the string operation is unknown".into() })
            }
        }
        let delta = if m.flags.df { (size as u64).wrapping_neg() } else { size as u64 };
        match kind {
            0 | 3 => {
                rsi = rsi.wrapping_add(delta);
                rdi = rdi.wrapping_add(delta);
            }
            1 | 2 => rdi = rdi.wrapping_add(delta),
            _ => rsi = rsi.wrapping_add(delta),
        }
        // Each iteration charges one instruction.
        m.executed += 1;
        if m.executed >= m.max_instructions {
            return Err(ExecStop::InstructionLimit);
        }
        if rep == 0 {
            break;
        }
        rcx = rcx.wrapping_sub(1);
        if rcx == 0 {
            break;
        }
        if rep == 1 && matches!(kind, 2 | 3) && !m.flags.zf {
            break; // repe: stop once the comparison says not-equal
        }
        if rep == 2 && matches!(kind, 2 | 3) && m.flags.zf {
            break; // repne: stop once the comparison says equal
        }
        since_check += 1;
        if since_check >= 1024 {
            since_check = 0;
            if std::time::Instant::now() >= m.deadline {
                return Err(ExecStop::WallClock);
            }
        }
    }
    match kind {
        0 | 3 => {
            m.reg_set_plain(6, rsi);
            m.reg_set_plain(7, rdi);
        }
        1 | 2 => m.reg_set_plain(7, rdi),
        _ => m.reg_set_plain(6, rsi),
    }
    if rep_active {
        m.reg_set_plain(1, rcx);
    }
    Ok(())
}

fn bt_exec(
    m: &mut Machine<'_>,
    kind: u8,
    opnd: &Operand,
    src: Option<&Operand>,
    imm: u64,
    ins_len: usize,
    size: u8,
) -> EmuResult<()> {
    let op_size = m.op_size_of(opnd, size);
    let bits = (op_size * 8) as u64;
    let (index, index_labels) = match src {
        Some(op) => {
            let value = m.op_read(op, op_size, ins_len)?;
            (value.bits & (bits - 1), value.taint.union())
        }
        None => (imm & (bits - 1), 0),
    };
    let current = m.op_read(opnd, op_size, ins_len)?;
    let bit = (current.bits >> index) & 1;
    m.flags.cf = bit != 0;
    m.flags_taint = current.taint.union() | index_labels;
    if kind != 0 {
        let updated = match kind {
            1 => current.bits | (1 << index),
            2 => current.bits & !(1 << index),
            _ => current.bits ^ (1 << index), // btc
        };
        let taint = ValueTaint::merged(&current.taint, &ValueTaint::uniform(index_labels));
        m.op_write(opnd, op_size, Val { bits: updated, taint }, ins_len)?;
    }
    Ok(())
}

fn call_exec(m: &mut Machine<'_>, target_op: &Operand, ins_len: usize) -> EmuResult<()> {
    let target = m.branch_target(target_op, ins_len)?;
    let return_address = m
        .rip
        .checked_add(ins_len as u64)
        .ok_or_else(|| ExecStop::Fault { address: m.rip, why: "the call leaves the address space".into() })?;
    let import = m.import_at(target);
    // A user stub answers the call by address or by import name.
    if let Some(index) = m.match_stub(target, import.as_deref()) {
        let stub = m.stubs[index].clone();
        m.record_call(m.depth, target, import.as_deref(), "user stub");
        m.push_stack(Val::plain(return_address))?;
        let args = m.call_args(MAX_ARGS)?;
        let value = m.run_stub(&stub, &args)?;
        m.reg_set(0, 8, value);
        return m.do_ret(0);
    }
    // A built-in stub answers the libc imports.
    if m.builtin_stubs {
        if let Some(name) = import.as_deref() {
            let normalized = normalize_symbol(name);
            if BUILTIN_NAMES.contains(&normalized.as_str()) {
                m.record_call(m.depth, target, import.as_deref(), "built-in stub");
                m.push_stack(Val::plain(return_address))?;
                let args = m.call_args(MAX_ARGS)?;
                let value = m.builtin_call(&normalized, &args)?;
                m.reg_set(0, 8, value);
                return m.do_ret(0);
            }
        }
    }
    // An unmapped callee follows the unknown-call policy.
    if m.mem.region_at(target).is_none() {
        m.record_call(m.depth, target, import.as_deref(), "unknown call");
        return m.unknown_call_policy(target, import, return_address);
    }
    // A mapped callee inside the depth limit is emulated.
    if m.depth + 1 > m.max_depth {
        return Err(ExecStop::DepthLimit);
    }
    m.record_call(m.depth + 1, target, import.as_deref(), "emulated");
    m.push_stack(Val::plain(return_address))?;
    m.rip = target;
    m.depth += 1;
    Ok(())
}

fn jmp_exec(m: &mut Machine<'_>, target_op: &Operand, ins_len: usize) -> EmuResult<()> {
    match target_op {
        // jmp [rip+disp] through a GOT slot: the slot names the import.
        Operand::Mem { rip: true, .. } => {
            let slot = m.addr_of(target_op, ins_len)?;
            if let Some(import) = m.elf.got_symbols.get(&slot).cloned() {
                return m.import_tail(import, slot);
            }
            let pointer = m.op_read(target_op, 8, ins_len)?;
            // The loaded slot names a code address, not data: the jump
            // target itself carries no byte label.
            m.rip = pointer.bits;
            Ok(())
        }
        _ => {
            let target = m.branch_target(target_op, ins_len)?;
            // A jump into a PLT entry or a named thunk is an import tail call.
            if let Some(import) = m.import_at(target) {
                return m.import_tail(import, target);
            }
            m.rip = target;
            Ok(())
        }
    }
}

/// Execute one decoded instruction.
fn exec(m: &mut Machine<'_>, dec: &Decoded) -> EmuResult<()> {
    let len = dec.len;
    let size = dec.size;
    match dec.op.clone() {
        Op::Nop => Ok(()),
        Op::Ret { pop } => m.do_ret(pop),
        Op::CallNear { target } => call_exec(m, &target, len),
        Op::JmpNear { target } => jmp_exec(m, &target, len),
        Op::JccNear { cond, target } => {
            if m.flags.condition(cond) {
                jmp_exec(m, &target, len)
            } else {
                Ok(())
            }
        }
        Op::Loop { cond, target } => {
            // loop, loope, loopne and jrcxz all count in rcx.
            let counter = m.reg_taint_of(1, 8);
            let decremented = m.regs[1].wrapping_sub(1);
            let taken = match cond {
                0 => decremented != 0 && !m.flags.zf, // loopne
                1 => decremented != 0 && m.flags.zf,  // loope
                _ => decremented != 0,                // loop, jrcxz
            };
            m.regs[1] = decremented;
            // The borrow of the decrement travels upward.
            m.reg_taint[1] = ValueTaint::carried(&counter, &ValueTaint::empty());
            if taken {
                jmp_exec(m, &target, len)
            } else {
                Ok(())
            }
        }
        Op::Mov { dst, src } => {
            // A stamped operand carries its own width, and a stamped
            // memory side decides first: an 8-bit operation on a memory
            // operand takes one byte whatever the instruction's operand
            // size is. With neither side a stamped memory, a register
            // operand's stamped width governs; with neither stamped the
            // instruction's operand size governs both sides.
            let op_size = match (dst, src) {
                (Operand::Mem { size, .. }, _) if size != 0 => size,
                (_, Operand::Mem { size, .. }) if size != 0 => size,
                (Operand::Reg { size, .. }, _) if size != 0 => size,
                (_, Operand::Reg { size, .. }) if size != 0 => size,
                _ => size,
            };
            let value = m.op_read(&src, op_size, len)?;
            m.op_write(&dst, op_size, value, len)
        }
        Op::Movzx { dst, src, src_size } => {
            let value = m.op_read(&src, src_size, len)?;
            let op_size = m.op_size_of(&dst, size);
            // A zero extension keeps the source's byte positions and
            // gives the bytes above them no label.
            let mut taint = ValueTaint::empty();
            for position in 0..8 {
                let labels = if position < src_size as usize { value.taint.get(position) } else { 0 };
                taint.set(position, labels);
            }
            m.op_write(&dst, op_size, Val { bits: value.bits, taint }, len)
        }
        Op::Movsx { dst, src, src_size } => {
            let value = m.op_read(&src, src_size, len)?;
            let extended = sign_extend(value.bits, src_size) as u64;
            let op_size = m.op_size_of(&dst, size);
            // A sign extension repeats the sign byte, so the bytes above
            // the source depend on the source's bytes at or below the
            // sign.
            let sign_labels = value.taint.prefix(src_size as usize - 1);
            let mut taint = ValueTaint::empty();
            for position in 0..8 {
                let labels = if position < src_size as usize {
                    value.taint.get(position)
                } else {
                    sign_labels
                };
                taint.set(position, labels);
            }
            m.op_write(&dst, op_size, Val { bits: extended, taint }, len)
        }
        Op::Lea { dst, src } => {
            let address = m.addr_of(&src, len)?;
            let op_size = m.op_size_of(&dst, size);
            // The address is a value the model computed, and it is built
            // from the registers the operand names. A length the caller
            // supplied therefore stays the caller's data in the result:
            // a compiler that computes a length with lea does not make
            // the length independent of the input.
            let taint = m.operand_base_taint(&src);
            m.op_write(&dst, op_size, Val { bits: address, taint }, len)
        }
        Op::Push { src } => {
            let op_size = m.op_size_of(&src, size);
            let value = m.op_read(&src, op_size, len)?;
            m.push_stack(value)
        }
        Op::Pop { dst } => {
            let value = m.pop_value()?;
            let op_size = m.op_size_of(&dst, size);
            m.op_write(&dst, op_size, value, len)
        }
        Op::Leave => {
            m.reg_set_plain(4, m.regs[5]);
            let value = m.pop_value()?;
            m.reg_set(5, 8, value);
            Ok(())
        }
        Op::Alu { kind, dst, src } => execute_alu(m, kind, &dst, AluSrc::Opnd(&src), len, size),
        Op::AluImm { kind, dst, imm } => execute_alu(m, kind, &dst, AluSrc::Imm(imm), len, size),
        Op::Inc { opnd } => inc_dec(m, &opnd, true, len, size),
        Op::Dec { opnd } => inc_dec(m, &opnd, false, len, size),
        Op::Neg { opnd } => {
            let op_size = m.op_size_of(&opnd, size);
            let mask = size_mask(op_size);
            let value = m.op_read(&opnd, op_size, len)?;
            let result = value.bits.wrapping_neg() & mask;
            let sign = 1u64 << (op_size * 8 - 1);
            m.flags.cf = value.bits != 0;
            m.flags.of = value.bits == sign;
            m.flags.af = value.bits & 0xf != 0;
            m.flags_taint = value.taint.union();
            set_result_flags(m, result, op_size);
            // The borrow travels upward: a result byte depends on the
            // operand bytes at or below it.
            let taint = ValueTaint::carried(&value.taint, &ValueTaint::empty());
            m.op_write(&opnd, op_size, Val { bits: result, taint }, len)
        }
        Op::Not { opnd } => {
            let op_size = m.op_size_of(&opnd, size);
            let value = m.op_read(&opnd, op_size, len)?;
            let result = !value.bits & size_mask(op_size);
            // NOT defines only OF: set when the operand was the most-negative value.
            let sign = 1u64 << (op_size * 8 - 1);
            m.flags.of = value.bits & sign != 0;
            m.flags_taint = value.taint.union();
            m.op_write(&opnd, op_size, Val { bits: result, taint: value.taint }, len)
        }
        Op::MulAcc { src, wide } => {
            let src_size = if wide { size } else { 1 };
            let src_value = m.op_read(&src, src_size, len)?;
            if wide {
                let product = (m.regs[0] as u128) * (src_value.bits as u128);
                // The product depends on the accumulator and on the
                // multiplier; the high half depends on all of them.
                let labels = ValueTaint::merged(&m.reg_taint_of(0, 8), &src_value.taint);
                m.reg_set(0, 8, Val { bits: product as u64, taint: labels });
                m.reg_set(2, 8, Val { bits: (product >> 64) as u64, taint: labels });
                let overflow = (product >> 64) != 0;
                m.flags.cf = overflow;
                m.flags.of = overflow;
                m.flags_taint = labels.union();
            } else {
                let product = (m.regs[0] & 0xff) * (src_value.bits & 0xff);
                m.regs[0] = (m.regs[0] & !0xffff) | (product & 0xffff);
                // The 8-bit product's two bytes both depend on the two
                // factors.
                let labels = m.reg_taint[0].get(0) | src_value.taint.get(0);
                m.reg_taint[0].set(0, labels);
                m.reg_taint[0].set(1, labels);
                let overflow = product > 0xff;
                m.flags.cf = overflow;
                m.flags.of = overflow;
                m.flags.sf = product & 0x8000 != 0;
                m.flags.zf = product == 0;
                m.flags.pf = ((product & 0xff) as u8).count_ones() % 2 == 0;
                m.flags_taint = labels;
            }
            Ok(())
        }
        Op::Imul { dst, src } => {
            let op_size = m.op_size_of(&dst, size);
            let left = m.op_read(&dst, op_size, len)?;
            let right = m.op_read(&src, op_size, len)?;
            let a = sign_extend(left.bits, op_size) as i128;
            let b = sign_extend(right.bits, op_size) as i128;
            let taint = ValueTaint::merged(&left.taint, &right.taint);
            imul_exec(m, a, b, taint, &dst, op_size, len)
        }
        Op::ImulImm { dst, src, imm } => {
            let op_size = m.op_size_of(&dst, size);
            let left = m.op_read(&src, op_size, len)?;
            let a = sign_extend(left.bits, op_size) as i128;
            imul_exec(m, a, imm as i128, left.taint, &dst, op_size, len)
        }
        Op::Div { src } => divide(m, &src, len, size, false),
        Op::Idiv { src } => divide(m, &src, len, size, true),
        Op::SignExtend { from } => {
            let value = m.regs[0] & size_mask(from);
            let extended = sign_extend(value, from) as u64;
            // The extension repeats the sign byte, so the bytes above
            // the source depend on the source's bytes at or below it.
            let source = m.reg_taint_of(0, from);
            let sign_labels = source.prefix(from as usize - 1);
            let mut taint = ValueTaint::empty();
            for position in 0..8 {
                let labels = if position < from as usize { source.get(position) } else { sign_labels };
                taint.set(position, labels);
            }
            match from {
                1 => {
                    m.regs[0] = (m.regs[0] & !0xffff) | (extended & 0xffff); // cbw: only ax
                    m.reg_taint[0].set(0, taint.get(0));
                    m.reg_taint[0].set(1, taint.get(1));
                }
                2 => {
                    m.regs[0] = extended & 0xffff_ffff; // cwde: eax, high zeroed
                    for position in 0..4 {
                        m.reg_taint[0].set(position, taint.get(position));
                    }
                    for position in 4..8 {
                        m.reg_taint[0].set(position, 0);
                    }
                }
                _ => {
                    m.regs[0] = extended; // cdqe: rax
                    for position in 0..8 {
                        m.reg_taint[0].set(position, taint.get(position));
                    }
                }
            }
            Ok(())
        }
        Op::Cqo { from } => {
            let sign_bit = match from {
                2 => (m.regs[0] & 0xffff) >> 15,
                4 => (m.regs[0] & 0xffff_ffff) >> 31,
                _ => m.regs[0] >> 63,
            };
            let value = if sign_bit != 0 { u64::MAX } else { 0 };
            // The extension repeats the sign bit of the accumulator, so
            // every byte depends on the accumulator's bytes at or below
            // the sign.
            let source = m.reg_taint_of(0, from);
            let sign_labels = source.prefix(from as usize - 1);
            match from {
                2 => {
                    m.regs[2] = (m.regs[2] & !0xffff) | (value & 0xffff);
                    m.reg_taint[2].set(0, sign_labels);
                    m.reg_taint[2].set(1, sign_labels);
                }
                4 => {
                    m.regs[2] = value & 0xffff_ffff;
                    for position in 0..4 {
                        m.reg_taint[2].set(position, sign_labels);
                    }
                    for position in 4..8 {
                        m.reg_taint[2].set(position, 0);
                    }
                }
                _ => {
                    m.regs[2] = value;
                    for position in 0..8 {
                        m.reg_taint[2].set(position, sign_labels);
                    }
                }
            }
            Ok(())
        }
        Op::ShiftCl { kind, dst } => {
            let count = Val { bits: m.reg_get(1, 1), taint: m.reg_taint_of(1, 1) }; // cl
            shift_exec(m, kind, &dst, count, len, size)
        }
        Op::ShiftImm { kind, dst, imm } => {
            shift_exec(m, kind, &dst, Val::plain(imm as u64), len, size)
        }
        Op::Setcc { cond, opnd } => {
            let value = if m.flags.condition(cond) { 1 } else { 0 };
            // The value comes from the flags, so it carries the labels
            // the flags hold.
            m.op_write(&opnd, 1, Val { bits: value, taint: ValueTaint::uniform(m.flags_taint) }, len)
        }
        Op::Cmovcc { cond, dst, src } => {
            if m.flags.condition(cond) {
                let op_size = m.op_size_of(&dst, size);
                let value = m.op_read(&src, op_size, len)?;
                // The move happens only when the condition held, so the
                // result depends on the flags as well.
                let taint = ValueTaint::merged(&value.taint, &ValueTaint::uniform(m.flags_taint));
                m.op_write(&dst, op_size, Val { bits: value.bits, taint }, len)?;
            }
            Ok(())
        }
        Op::Bt { kind, opnd, src } => bt_exec(m, kind, &opnd, Some(&src), 0, len, size),
        Op::BtImm { kind, opnd, imm } => bt_exec(m, kind, &opnd, None, imm as u64, len, size),
        Op::CountBits { kind, dst, src } => {
            let op_size = m.op_size_of(&dst, size);
            let value = m.op_read(&src, op_size, len)?;
            let bits = (op_size * 8) as u64;
            // A count and a bit index both depend on every byte of the
            // operand.
            let counted = ValueTaint::uniform(value.taint.union());
            match kind {
                0 => {
                    // popcnt
                    let result = value.bits.count_ones() as u64;
                    m.op_write(&dst, op_size, Val { bits: result, taint: counted }, len)?;
                    m.flags.zf = result == 0;
                    m.flags.sf = result & (1u64 << (op_size * 8 - 1)) != 0;
                    m.flags.pf = (result as u8).count_ones() % 2 == 0;
                    m.flags.cf = false;
                    m.flags.of = false;
                    m.flags_taint = counted.union();
                }
                1 | 3 => {
                    // tzcnt / bsf
                    if value.bits == 0 {
                        m.flags.zf = true;
                        m.flags_taint = counted.union();
                        if kind == 1 {
                            m.op_write(&dst, op_size, Val::plain(bits), len)?;
                        }
                    } else {
                        m.flags.zf = false;
                        m.flags_taint = counted.union();
                        m.op_write(
                            &dst,
                            op_size,
                            Val { bits: value.bits.trailing_zeros() as u64, taint: counted },
                            len,
                        )?;
                    }
                }
                _ => {
                    // lzcnt / bsr
                    if value.bits == 0 {
                        m.flags.zf = true;
                        m.flags_taint = counted.union();
                        if kind == 2 {
                            m.op_write(&dst, op_size, Val::plain(bits), len)?;
                        }
                    } else {
                        m.flags.zf = false;
                        // lzcnt counts the leading zeros inside the operand
                        // width; bsr answers the index of the highest set
                        // bit, which is the same count from the top of the
                        // 64-bit register.
                        let result = if kind == 2 {
                            value.bits.leading_zeros() as u64 - (64 - bits)
                        } else {
                            63 - value.bits.leading_zeros() as u64
                        };
                        m.op_write(&dst, op_size, Val { bits: result, taint: counted }, len)?;
                        m.flags_taint = counted.union();
                    }
                }
            }
            Ok(())
        }
        Op::Bswap { dst } => {
            let op_size = m.op_size_of(&dst, size);
            let value = m.op_read(&dst, op_size, len)?;
            let swapped = match op_size {
                1 => value.bits,
                2 => (value.bits & 0xff) << 8 | ((value.bits >> 8) & 0xff),
                _ => value.bits.swap_bytes(),
            };
            // The swap reverses the bytes: the 64-bit form reverses all
            // eight, the 16-bit form reverses the two it keeps, and the
            // 32-bit form keeps the low half of the eight-byte
            // reversal. The labels follow the same movement.
            let mut taint = ValueTaint::empty();
            for position in 0..8 {
                let source = match op_size {
                    1 => 0,
                    2 => 1 - position,
                    4 => 4 + position,
                    _ => 7 - position,
                };
                let labels = if position < op_size as usize { value.taint.get(source) } else { 0 };
                taint.set(position, labels);
            }
            m.op_write(&dst, op_size, Val { bits: swapped, taint }, len)
        }
        Op::Cmpxchg { dst, src } => {
            let op_size = m.op_size_of(&dst, size);
            let mask = size_mask(op_size);
            let accumulator = m.regs[0] & mask;
            let current = m.op_read(&dst, op_size, len)?;
            m.flags_taint = current.taint.union() | m.reg_taint[0].union();
            if current.bits == accumulator {
                let value = m.op_read(&src, op_size, len)?;
                m.op_write(&dst, op_size, value, len)?;
                m.flags.zf = true;
            } else {
                m.reg_set(0, op_size, current);
                m.flags.zf = false;
            }
            Ok(())
        }
        Op::Xadd { dst, src } => {
            let op_size = m.op_size_of(&dst, size);
            let a = m.op_read(&dst, op_size, len)?;
            let b = m.op_read(&src, op_size, len)?;
            let sum = a.bits.wrapping_add(b.bits);
            let taint = ValueTaint::carried(&a.taint, &b.taint);
            m.op_write(&dst, op_size, Val { bits: sum, taint }, len)?;
            m.op_write(&src, op_size, a, len)?;
            set_arith(&mut m.flags, sum, a.bits, b.bits, (op_size * 8) as u32, false, false);
            m.flags_taint = a.taint.union() | b.taint.union();
            Ok(())
        }
        Op::Xchg { a, b } => {
            let op_size = m.op_size_of(&a, size);
            let left = m.op_read(&a, op_size, len)?;
            let right = m.op_read(&b, op_size, len)?;
            m.op_write(&a, op_size, right, len)?;
            m.op_write(&b, op_size, left, len)
        }
        Op::PushFlags => {
            let word = flags_word(&m.flags);
            m.push_stack(Val { bits: word, taint: ValueTaint::uniform(m.flags_taint) })
        }
        Op::PopFlags => {
            let word = m.pop_value()?;
            set_flags_word(&mut m.flags, word.bits);
            m.flags_taint = word.taint.union();
            Ok(())
        }
        Op::Sahf => {
            let ah = m.high_get(4);
            m.flags.cf = ah & 1 != 0;
            m.flags.pf = ah & 4 != 0;
            m.flags.af = ah & 0x10 != 0;
            m.flags.zf = ah & 0x40 != 0;
            m.flags.sf = ah & 0x80 != 0;
            m.flags_taint = m.reg_taint[high_byte_base(4)].get(1);
            Ok(())
        }
        Op::Lahf => {
            let mut ah = 2u64 | 8 | 0x20; // the reserved bits read as one
            ah |= m.flags.cf as u64;
            ah |= (m.flags.pf as u64) << 2;
            ah |= (m.flags.af as u64) << 4;
            ah |= (m.flags.zf as u64) << 6;
            ah |= (m.flags.sf as u64) << 7;
            m.high_set(4, Val { bits: ah, taint: ValueTaint::uniform(m.flags_taint) });
            Ok(())
        }
        Op::FlagOp { code } => {
            match code {
                0 => m.flags.cf = false, // clc
                1 => m.flags.cf = true,  // stc
                2 | 3 => {}              // cli/sti: no interrupt model here
                4 => m.flags.df = false, // cld
                5 => m.flags.df = true,  // std
                _ => m.flags.cf = !m.flags.cf, // cmc
            }
            // The flag now holds a constant of the code.
            m.flags_taint = 0;
            Ok(())
        }
        Op::StringOp { kind, size, rep } => string_exec(m, kind, size, rep),
        Op::Sse(op) => execute_sse(m, op, len),
        Op::Avx(op) => execute_avx(m, op, len),
        Op::X87(op) => execute_x87(m, op, len),
        Op::Unsupported { why } => Err(ExecStop::Unsupported {
            why: why.to_string(),
        }),
        Op::UnsupportedOwned { why } => Err(ExecStop::Unsupported { why }),
    }
}

fn map_x87_err<T>(r: EmuResult<T>) -> std::result::Result<T, x87::X87Stop> {
    r.map_err(|e| match e {
        ExecStop::Fault { address, why } => x87::X87Stop::Fault { address, why },
        ExecStop::Unsupported { why } => x87::X87Stop::Unsupported { why },
        _ => x87::X87Stop::Fault {
            address: 0,
            why: "unexpected stop during x87 memory access".into(),
        },
    })
}

fn execute_x87(m: &mut Machine<'_>, op: x87::X87Op, ins_len: usize) -> EmuResult<()> {
    struct Host<'a, 'b> {
        m: &'a mut Machine<'b>,
    }
    impl x87::X87Host for Host<'_, '_> {
        fn read_mem(
            &mut self,
            opnd: &Operand,
            n: usize,
            ins_len: usize,
        ) -> std::result::Result<(Vec<u8>, u64), x87::X87Stop> {
            let addr = map_x87_err(self.m.addr_of(opnd, ins_len))?;
            let data = self
                .m
                .mem
                .read_range(addr, n)
                .map_err(|why| x87::X87Stop::Fault { address: addr, why })?;
            let taint = if self.m.taint_enabled {
                self.m.mem.taint_range_union(addr, n as u64)
            } else {
                0
            };
            Ok((data, taint))
        }
        fn write_mem(
            &mut self,
            opnd: &Operand,
            data: &[u8],
            taint: u64,
            ins_len: usize,
        ) -> std::result::Result<(), x87::X87Stop> {
            let addr = map_x87_err(self.m.addr_of(opnd, ins_len))?;
            self.m
                .mem
                .write_range(addr, data)
                .map_err(|why| x87::X87Stop::Fault { address: addr, why })?;
            if self.m.taint_enabled {
                self.m.mem.taint_fill(addr, data.len() as u64, taint);
            }
            Ok(())
        }
        fn read_ax(&mut self) -> (u16, u64) {
            let bits = (self.m.regs[0] & 0xffff) as u16;
            let taint = if self.m.taint_enabled {
                self.m.reg_taint[0].get(0) | self.m.reg_taint[0].get(1)
            } else {
                0
            };
            (bits, taint)
        }
        fn write_ax(&mut self, v: u16, taint: u64) {
            self.m.regs[0] = (self.m.regs[0] & !0xffff) | (v as u64);
            if self.m.taint_enabled {
                self.m.reg_taint[0].set(0, taint);
                self.m.reg_taint[0].set(1, taint);
            }
        }
    }
    let mut fpu = std::mem::replace(&mut m.x87, x87::X87Fpu::default());
    let result = {
        let mut host = Host { m };
        x87::execute(&mut fpu, &mut host, op, ins_len)
    };
    m.x87 = fpu;
    match result {
        Ok(None) => Ok(()),
        Ok(Some(flags)) => {
            m.flags.cf = flags.cf;
            m.flags.pf = flags.pf;
            m.flags.zf = flags.zf;
            m.flags.of = false;
            m.flags.sf = false;
            m.flags.af = false;
            m.flags_taint = 0;
            Ok(())
        }
        Err(x87::X87Stop::Unsupported { why }) => Err(ExecStop::Unsupported { why }),
        Err(x87::X87Stop::Fault { address, why }) => Err(ExecStop::Fault { address, why }),
    }
}

fn map_avx_err<T>(r: EmuResult<T>) -> std::result::Result<T, avx::AvxStop> {
    r.map_err(|e| match e {
        ExecStop::Fault { address, why } => avx::AvxStop::Fault { address, why },
        ExecStop::Unsupported { why } => avx::AvxStop::Unsupported { why },
        ExecStop::Returned(_) => avx::AvxStop::Fault {
            address: 0,
            why: "unexpected return during AVX memory access".into(),
        },
        ExecStop::DepthLimit => avx::AvxStop::Fault {
            address: 0,
            why: "depth limit during AVX memory access".into(),
        },
        ExecStop::UnknownCall { target, .. } => avx::AvxStop::Fault {
            address: target,
            why: "unknown call during AVX memory access".into(),
        },
        ExecStop::BadFree(a) => avx::AvxStop::Fault {
            address: a,
            why: "bad free during AVX memory access".into(),
        },
        ExecStop::DivideError => avx::AvxStop::Fault {
            address: 0,
            why: "divide error during AVX memory access".into(),
        },
        ExecStop::StubStopped => avx::AvxStop::Fault {
            address: 0,
            why: "stub stop during AVX memory access".into(),
        },
        ExecStop::WallClock => avx::AvxStop::Fault {
            address: 0,
            why: "wall clock during AVX memory access".into(),
        },
        ExecStop::InstructionLimit => avx::AvxStop::Fault {
            address: 0,
            why: "instruction limit during AVX memory access".into(),
        },
    })
}

fn sync_ymm_from_xmm(m: &mut Machine<'_>) {
    for i in 0..16 {
        m.ymm[i].bytes[..16].copy_from_slice(&m.xmm[i].bytes);
        m.ymm[i].taint[..16].copy_from_slice(&m.xmm[i].taint);
    }
}

fn sync_xmm_from_ymm(m: &mut Machine<'_>) {
    for i in 0..16 {
        m.xmm[i].bytes.copy_from_slice(&m.ymm[i].bytes[..16]);
        m.xmm[i].taint.copy_from_slice(&m.ymm[i].taint[..16]);
    }
}

fn execute_avx(m: &mut Machine<'_>, op: avx::AvxOp, ins_len: usize) -> EmuResult<()> {
    sync_ymm_from_xmm(m);
    struct Host<'a, 'b> {
        m: &'a mut Machine<'b>,
    }
    impl avx::AvxHost for Host<'_, '_> {
        fn read_mem(
            &mut self,
            opnd: &Operand,
            n: usize,
            ins_len: usize,
        ) -> std::result::Result<avx::Ymm, avx::AvxStop> {
            let addr = map_avx_err(self.m.addr_of(opnd, ins_len))?;
            let mut out = avx::Ymm::default();
            for i in 0..n.min(32) {
                let b = self.m.mem.read(addr + i as u64).map_err(|why| avx::AvxStop::Fault {
                    address: addr + i as u64,
                    why,
                })?;
                out.bytes[i] = b;
                if self.m.taint_enabled {
                    out.taint[i] = self.m.mem.taint_at(addr + i as u64);
                }
            }
            Ok(out)
        }
        fn write_mem(
            &mut self,
            opnd: &Operand,
            data: &[u8],
            taint: u64,
            ins_len: usize,
        ) -> std::result::Result<(), avx::AvxStop> {
            let addr = map_avx_err(self.m.addr_of(opnd, ins_len))?;
            self.m
                .mem
                .write_range(addr, data)
                .map_err(|why| avx::AvxStop::Fault { address: addr, why })?;
            if self.m.taint_enabled {
                self.m.mem.taint_fill(addr, data.len() as u64, taint);
            }
            Ok(())
        }
        fn read_gp(
            &mut self,
            opnd: &Operand,
            bytes: u8,
            ins_len: usize,
        ) -> std::result::Result<(u64, u64), avx::AvxStop> {
            let v = map_avx_err(self.m.op_read(opnd, bytes, ins_len))?;
            Ok((v.bits, v.taint.union()))
        }
        fn write_gp(
            &mut self,
            opnd: &Operand,
            bytes: u8,
            bits: u64,
            taint_mask: u64,
            ins_len: usize,
        ) -> std::result::Result<(), avx::AvxStop> {
            let val = Val {
                bits,
                taint: ValueTaint::uniform(taint_mask),
            };
            map_avx_err(self.m.op_write(opnd, bytes, val, ins_len))
        }
        fn set_compare_flags(&mut self, zf: bool, pf: bool, cf: bool, taint: u64) {
            self.m.flags.zf = zf;
            self.m.flags.pf = pf;
            self.m.flags.cf = cf;
            self.m.flags.of = false;
            self.m.flags.sf = false;
            self.m.flags_taint = taint;
        }
    }
    let mut ymm = std::mem::replace(&mut m.ymm, [avx::Ymm::default(); 16]);
    let result = {
        let mut host = Host { m };
        avx::execute(&mut ymm, &mut host, op, ins_len)
    };
    m.ymm = ymm;
    match result {
        Ok(()) => {
            sync_xmm_from_ymm(m);
            Ok(())
        }
        Err(avx::AvxStop::Unsupported { why }) => Err(ExecStop::Unsupported { why }),
        Err(avx::AvxStop::Fault { address, why }) => Err(ExecStop::Fault { address, why }),
    }
}

fn execute_sse(m: &mut Machine<'_>, op: sse::SseOp, ins_len: usize) -> EmuResult<()> {
    use sse::{BitKind, SseOp, Xmm, XmmSrc};
    let read_xmm_src = |m: &mut Machine<'_>, src: XmmSrc, bytes: usize, ins_len: usize| -> EmuResult<(Xmm, u64)> {
        match src {
            XmmSrc::Xmm(i) => {
                let x = m.xmm[i as usize];
                Ok((x, x.taint_union(bytes)))
            }
            XmmSrc::Mem(opnd) => {
                let addr = m.addr_of(&opnd, ins_len)?;
                let data = m
                    .mem
                    .read_range(addr, bytes)
                    .map_err(|why| ExecStop::Fault { address: addr, why })?;
                let taint = if m.taint_enabled {
                    m.mem.taint_range_union(addr, bytes as u64)
                } else {
                    0
                };
                let mut x = Xmm::default();
                x.bytes[..bytes.min(16)].copy_from_slice(&data[..bytes.min(16)]);
                x.set_taint_span(0, bytes.min(16), taint);
                Ok((x, taint))
            }
        }
    };
    match op {
        SseOp::Load { dst, src, bytes, merge } => {
            let (srcx, st) = read_xmm_src(m, src, bytes as usize, ins_len)?;
            let d = &mut m.xmm[dst as usize];
            let n = bytes as usize;
            if merge && n < 16 {
                d.bytes[..n].copy_from_slice(&srcx.bytes[..n]);
                d.set_taint_span(0, n, st);
            } else {
                d.bytes = [0; 16];
                d.taint = [0; 16];
                d.bytes[..n].copy_from_slice(&srcx.bytes[..n]);
                d.set_taint_span(0, n, st);
            }
            Ok(())
        }
        SseOp::Store { src, dst, bytes } => {
            let x = m.xmm[src as usize];
            let n = bytes as usize;
            let mask = x.taint_union(n);
            match dst {
                XmmSrc::Xmm(i) => {
                    let d = &mut m.xmm[i as usize];
                    if n < 16 {
                        d.bytes[..n].copy_from_slice(&x.bytes[..n]);
                        d.set_taint_span(0, n, mask);
                    } else {
                        *d = x;
                    }
                }
                XmmSrc::Mem(opnd) => {
                    let addr = m.addr_of(&opnd, ins_len)?;
                    m.mem
                        .write_labeled_uniform(addr, &x.bytes[..n], mask)
                        .map_err(|why| ExecStop::Fault { address: addr, why })?;
                }
            }
            Ok(())
        }
        SseOp::Movd {
            to_xmm,
            xmm,
            gp,
            bytes,
        } => {
            if to_xmm {
                let v = m.op_read(&gp, bytes, ins_len)?;
                let x = &mut m.xmm[xmm as usize];
                *x = Xmm::default();
                if bytes == 4 {
                    x.set_lo_u32(v.bits as u32);
                    x.set_taint_span(0, 4, v.taint.union());
                } else {
                    x.set_lo_u64(v.bits);
                    x.set_taint_span(0, 8, v.taint.union());
                }
            } else {
                let x = m.xmm[xmm as usize];
                let bits = if bytes == 4 {
                    x.lo_u32() as u64
                } else {
                    x.lo_u64()
                };
                m.op_write(
                    &gp,
                    bytes,
                    Val {
                        bits,
                        taint: ValueTaint::uniform(x.taint_union(bytes as usize)),
                    },
                    ins_len,
                )?;
            }
            Ok(())
        }
        SseOp::ScalarFp { kind, dst, src, f64 } => {
            let n = if f64 { 8 } else { 4 };
            let (srcx, st) = read_xmm_src(m, src, n, ins_len)?;
            let dt = m.xmm[dst as usize].taint_union(n);
            if f64 {
                let a = m.xmm[dst as usize].f64_lane(0);
                let b = srcx.f64_lane(0);
                m.xmm[dst as usize].set_f64_lane(0, sse::fp64(kind, a, b));
                m.xmm[dst as usize].set_taint_span(0, 8, dt | st);
            } else {
                let a = m.xmm[dst as usize].f32_lane(0);
                let b = srcx.f32_lane(0);
                m.xmm[dst as usize].set_f32_lane(0, sse::fp32(kind, a, b));
                m.xmm[dst as usize].set_taint_span(0, 4, dt | st);
            }
            Ok(())
        }
        SseOp::PackedFp { kind, dst, src, f64 } => {
            let (srcx, st) = read_xmm_src(m, src, 16, ins_len)?;
            if f64 {
                for i in 0..2 {
                    let a = m.xmm[dst as usize].f64_lane(i);
                    let b = srcx.f64_lane(i);
                    m.xmm[dst as usize].set_f64_lane(i, sse::fp64(kind, a, b));
                }
            } else {
                for i in 0..4 {
                    let a = m.xmm[dst as usize].f32_lane(i);
                    let b = srcx.f32_lane(i);
                    m.xmm[dst as usize].set_f32_lane(i, sse::fp32(kind, a, b));
                }
            }
            m.xmm[dst as usize].set_taint_span(0, 16, m.xmm[dst as usize].taint_union(16) | st);
            Ok(())
        }
        SseOp::CompareFp { dst, src, f64 } => {
            let n = if f64 { 8 } else { 4 };
            let (srcx, st) = read_xmm_src(m, src, n, ins_len)?;
            let dt = m.xmm[dst as usize].taint_union(n);
            let (zf, pf, cf) = if f64 {
                let a = m.xmm[dst as usize].f64_lane(0);
                let b = srcx.f64_lane(0);
                sse::cmp_flags(a.is_nan() || b.is_nan(), a == b, a < b)
            } else {
                let a = m.xmm[dst as usize].f32_lane(0);
                let b = srcx.f32_lane(0);
                sse::cmp_flags(a.is_nan() || b.is_nan(), a == b, a < b)
            };
            m.flags.zf = zf;
            m.flags.pf = pf;
            m.flags.cf = cf;
            m.flags.of = false;
            m.flags.sf = false;
            m.flags_taint = dt | st;
            Ok(())
        }
        SseOp::Si2Fp {
            dst,
            gp,
            src_bits,
            f64,
        } => {
            let v = m.op_read(&gp, src_bits / 8, ins_len)?;
            let signed = if src_bits == 64 {
                v.bits as i64 as f64
            } else {
                v.bits as i32 as f64
            };
            let x = &mut m.xmm[dst as usize];
            if f64 {
                x.set_f64_lane(0, signed);
                x.set_taint_span(0, 8, v.taint.union());
            } else {
                x.set_f32_lane(0, signed as f32);
                x.set_taint_span(0, 4, v.taint.union());
            }
            Ok(())
        }
        SseOp::Fp2Si {
            dst_gp,
            src,
            dst_bits,
            f64,
        } => {
            let n = if f64 { 8 } else { 4 };
            let (srcx, st) = read_xmm_src(m, src, n, ins_len)?;
            let bits = if f64 {
                srcx.f64_lane(0).trunc() as i64 as u64
            } else {
                srcx.f32_lane(0).trunc() as i32 as u64
            };
            m.op_write(
                &dst_gp,
                dst_bits / 8,
                Val {
                    bits,
                    taint: ValueTaint::uniform(st),
                },
                ins_len,
            )?;
            Ok(())
        }
        SseOp::Ss2Sd { dst, src } => {
            let (srcx, st) = read_xmm_src(m, src, 4, ins_len)?;
            let v = srcx.f32_lane(0) as f64;
            m.xmm[dst as usize].set_f64_lane(0, v);
            m.xmm[dst as usize].set_taint_span(0, 8, st);
            Ok(())
        }
        SseOp::Sd2Ss { dst, src } => {
            let (srcx, st) = read_xmm_src(m, src, 8, ins_len)?;
            let v = srcx.f64_lane(0) as f32;
            m.xmm[dst as usize].set_f32_lane(0, v);
            m.xmm[dst as usize].set_taint_span(0, 4, st);
            Ok(())
        }
        SseOp::Bitwise { kind, dst, src } => {
            let (srcx, st) = read_xmm_src(m, src, 16, ins_len)?;
            let d = &mut m.xmm[dst as usize];
            for i in 0..16 {
                d.bytes[i] = match kind {
                    BitKind::Xor => d.bytes[i] ^ srcx.bytes[i],
                    BitKind::And => d.bytes[i] & srcx.bytes[i],
                    BitKind::Or => d.bytes[i] | srcx.bytes[i],
                };
                d.taint[i] |= st | srcx.taint[i];
            }
            Ok(())
        }
        SseOp::PackedInt { kind, dst, src } => {
            let (srcx, st) = read_xmm_src(m, src, 16, ins_len)?;
            sse::packed_int(kind, &mut m.xmm[dst as usize], &srcx, st);
            Ok(())
        }
        SseOp::Pmovmskb { dst_gp, src_xmm } => {
            let x = m.xmm[src_xmm as usize];
            let mut mask = 0u64;
            for i in 0..16 {
                if x.bytes[i] & 0x80 != 0 {
                    mask |= 1 << i;
                }
            }
            m.op_write(
                &Operand::Reg {
                    index: dst_gp,
                    size: 4,
                },
                4,
                Val {
                    bits: mask,
                    taint: ValueTaint::uniform(x.taint_union(16)),
                },
                ins_len,
            )?;
            Ok(())
        }
    }
}

/// The run loop: cancellation, instruction limit, wall clock, the until
/// address, the trace ring, and the stop conversion.
fn run(m: &mut Machine<'_>) -> Result<Stop> {
    let start = std::time::Instant::now();
    m.deadline = start + std::time::Duration::from_millis(m.wall_ms);
    // The machine's setup placed the arguments and the return sentinel on
    // the stack. Those writes are not an instruction's effect, so the
    // certificate's per-step memory log starts empty.
    m.mem.take_recent();
    loop {
        io_stop()?;
        if m.executed >= m.max_instructions {
            return Ok(Stop::InstructionLimit { limit: m.max_instructions });
        }
        m.steps_to_check = m.steps_to_check.wrapping_sub(1);
        if m.steps_to_check == 0 {
            m.steps_to_check = WALL_CHECK_STEPS;
            if std::time::Instant::now() >= m.deadline {
                return Ok(Stop::WallClock { limit_ms: m.wall_ms });
            }
        }
        if let Some((address, hits)) = m.until {
            if m.rip == address {
                m.until_hits += 1;
                if m.until_hits >= hits {
                    return Ok(Stop::UntilHit { address, hits: m.until_hits });
                }
            }
        }
        let rip_before = m.rip;
        let dec = match decode(m, rip_before) {
            Ok(dec) => dec,
            Err(why) => return Ok(Stop::Fault { address: rip_before, why }),
        };
        let trace_on = m.trace_budget > 0;
        let recording = m.step_budget > 0;
        let before_regs = if trace_on || recording { Some(m.regs) } else { None };
        let before_flags = if recording { Some(m.flags.pack()) } else { None };
        let before_bytes = if trace_on || recording {
            let mut out = Vec::new();
            for offset in 0..16u64 {
                match m.mem.try_read(rip_before + offset) {
                    Some(byte) => out.push(byte),
                    None => break,
                }
            }
            out
        } else {
            Vec::new()
        };
        let calls_before = m.calls.len();
        m.executed += 1;
        let outcome = exec(m, &dec);
        if recording {
            let next_rip = if m.rip != rip_before {
                m.rip
            } else {
                rip_before.wrapping_add(dec.len as u64)
            };
            let call_target = m.calls.get(calls_before).map(|call| call.target);
            let (reads, writes, dropped) = m.mem.take_recent();
            if m.steps.len() < m.step_budget {
                m.steps.push(CertificateStep {
                    address: rip_before,
                    length: dec.len as u8,
                    bytes: before_bytes.iter().copied().take(dec.len).collect(),
                    operand_size: dec.size,
                    regs_before: before_regs.unwrap_or([0u64; 16]),
                    regs_after: m.regs,
                    flags_before: before_flags.unwrap_or(0),
                    flags_after: m.flags.pack(),
                    next_rip,
                    call_target,
                    reads: coalesce_bytes(&reads),
                    writes: coalesce_bytes(&writes),
                    dropped,
                });
            } else {
                m.steps_truncated = true;
            }
        }
        if trace_on {
            let before = before_regs.unwrap_or([0u64; 16]);
            let mut wrote: Vec<&str> = Vec::new();
            for index in 0..16 {
                if m.regs[index] != before[index] {
                    wrote.push(REG_NAMES[index]);
                }
            }
            if m.rip != rip_before {
                wrote.push("rip");
            }
            m.trace.push(TraceRow {
                address: rip_before,
                bytes: hex_of(&before_bytes),
                wrote: if wrote.is_empty() { "none".to_string() } else { wrote.join("+") },
            });
            if m.trace.len() > m.trace_budget {
                m.trace.remove(0);
            }
        }
        if let Err(stop) = outcome {
            return Ok(exec_stop_to_stop(m, stop, rip_before));
        }
        // Sequential advance: a control-flow instruction that took its
        // branch, call or return has already moved rip, so every other
        // instruction falls through to the next byte here. A branch whose
        // target is its own address is the one degenerate case this
        // comparison cannot tell from a fall-through; it still loops, and
        // the wall-clock and instruction limits name the stop.
        if m.rip == rip_before {
            m.rip = rip_before.wrapping_add(dec.len as u64);
        }
    }
}

fn exec_stop_to_stop(m: &Machine<'_>, stop: ExecStop, rip_before: u64) -> Stop {
    match stop {
        ExecStop::Returned(value) => Stop::Returned { value },
        ExecStop::DepthLimit => Stop::DepthLimit { depth: m.max_depth },
        ExecStop::UnknownCall { target, name } => Stop::UnknownCall { target, name, depth: m.depth },
        ExecStop::Fault { address, why } => Stop::Fault { address, why },
        ExecStop::Unsupported { why } => {
            let mut bytes = Vec::new();
            for offset in 0..16u64 {
                match m.mem.try_read(rip_before + offset) {
                    Some(byte) => bytes.push(byte),
                    None => break,
                }
            }
            Stop::Unsupported { address: rip_before, bytes, why: why.to_string() }
        }
        ExecStop::BadFree(pointer) => Stop::BadFree { pointer },
        ExecStop::DivideError => Stop::DivideError { at: rip_before },
        ExecStop::StubStopped => Stop::StubStopped,
        ExecStop::WallClock => Stop::WallClock { limit_ms: m.wall_ms },
        ExecStop::InstructionLimit => Stop::InstructionLimit { limit: m.max_instructions },
    }
}

// ---------------------------------------------------------------- requests

struct Request {
    function: String,
    args: Vec<ArgSpec>,
    /// Register overrides as (name, value text). Resolved against the
    /// image architecture after the image is loaded.
    registers: Vec<(String, String)>,
    patches: Vec<(u64, Vec<u8>)>,
    stubs: Vec<StubDef>,
    builtin_stubs: bool,
    unknown_calls: UnknownCalls,
    max_instructions: u64,
    max_depth: u32,
    max_written: u64,
    heap: u64,
    stack: u64,
    trace: usize,
    wall_ms: u64,
    include_stack: bool,
    until: Option<(u64, u32)>,
    entry: u64,
    /// Set when the run tracks taint and data dependence.
    taint: bool,
    /// How many tainted byte runs the report names.
    taint_max_runs: usize,
    /// When positive, the run records every executed step for the
    /// certificate layer, up to this many steps.
    step_budget: usize,
}

/// A request with the product's default limits. The emulator's own
/// requests and the solver's entry state share it, so both start from
/// the same preparation.
fn default_request(function: String, taint: bool) -> Request {
    Request {
        function,
        args: Vec::new(),
        registers: Vec::new(),
        patches: Vec::new(),
        stubs: Vec::new(),
        builtin_stubs: true,
        unknown_calls: UnknownCalls::Stop,
        max_instructions: DEFAULT_MAX_INSTRUCTIONS,
        max_depth: DEFAULT_MAX_DEPTH,
        max_written: DEFAULT_MAX_WRITTEN,
        heap: DEFAULT_HEAP,
        stack: DEFAULT_STACK,
        trace: 0,
        wall_ms: DEFAULT_WALL_MS,
        include_stack: false,
        until: None,
        entry: 0,
        taint,
        taint_max_runs: DEFAULT_TAINT_MAX_RUNS,
        step_budget: 0,
    }
}

fn parse_unknown_calls(text: &str) -> Result<UnknownCalls> {
    let text = text.trim();
    if text == "stop" {
        return Ok(UnknownCalls::Stop);
    }
    if let Some(value) = text.strip_prefix("return:") {
        return Ok(UnknownCalls::Return(parse_int_text(value.trim())?));
    }
    Err(format!("unknown_calls is stop or return:VALUE, not {text}"))
}

fn parse_request(args: &Json, want_until: bool, taint: bool) -> Result<Request> {
    let function = optional_text(args, "function")?
        .ok_or("function (a name or a 0x address) is required")?
        .to_string();
    let mut request = default_request(function, taint);
    match args.get("args") {
        Err(_) | Ok(Json::Null) => {}
        Ok(Json::Arr(items)) => {
            if items.len() > MAX_ARGS {
                note_limit(&format!("args holds {} entries; the first {MAX_ARGS} were used.", items.len()));
            }
            for item in items.iter().take(MAX_ARGS) {
                match item {
                    Json::Str(text) => request.args.push(parse_arg_spec(text)?),
                    Json::Num(text) => {
                        // A JSON number that is not an integer is a float.
                        if text.contains('.') || text.contains('e') || text.contains('E') {
                            let (bits, kind) = parse_float_literal(text)?;
                            request.args.push(ArgSpec::Float {
                                bits,
                                single: matches!(kind, FloatKind::F32),
                            });
                        } else if let Ok(v) = text.parse::<i128>() {
                            request.args.push(ArgSpec::Int(v as u64));
                        } else {
                            let (bits, kind) = parse_float_literal(text)?;
                            request.args.push(ArgSpec::Float {
                                bits,
                                single: matches!(kind, FloatKind::F32),
                            });
                        }
                    }
                    _ => {
                        return Err("args must be an array of argument strings or numbers".into());
                    }
                }
            }
        }
        Ok(_) => return Err("args must be an array of argument strings".into()),
    }
    match args.get("registers") {
        Err(_) | Ok(Json::Null) => {}
        Ok(Json::Obj(fields)) => {
            let pairs = fields.ordered_pairs();
            if pairs.len() > MAX_REGISTERS {
                note_limit(&format!(
                    "registers holds {} names; the first {MAX_REGISTERS} were used.",
                    pairs.len()
                ));
            }
            for (name, value) in pairs.into_iter().take(MAX_REGISTERS) {
                let text = match value {
                    Json::Str(text) | Json::Num(text) => text.clone(),
                    _ => {
                        return Err(format!(
                            "registers {name} must be an integer, float, or string value"
                        ));
                    }
                };
                request.registers.push((name.to_string(), text));
            }
        }
        Ok(_) => return Err("registers must be an object of NAME: VALUE".into()),
    }
    match args.get("patches") {
        Err(_) | Ok(Json::Null) => {}
        Ok(Json::Arr(items)) => {
            if items.len() > MAX_PATCHES {
                note_limit(&format!("patches holds {} entries; the first {MAX_PATCHES} were used.", items.len()));
            }
            for item in items.iter().take(MAX_PATCHES) {
                request.patches.push(parse_patch(item.text()?)?);
            }
        }
        Ok(_) => return Err("patches must be an array of 0xADDR=HEX strings".into()),
    }
    match args.get("stubs") {
        Err(_) | Ok(Json::Null) => {}
        Ok(Json::Arr(items)) => {
            if items.len() > MAX_STUBS {
                note_limit(&format!("stubs holds {} entries; the first {MAX_STUBS} were used.", items.len()));
            }
            for item in items.iter().take(MAX_STUBS) {
                request.stubs.push(match item {
                    Json::Str(text) => parse_stub(text)?,
                    Json::Obj(_) => stub_from_json(item)?,
                    _ => return Err("a stub is an object or a string".into()),
                });
            }
        }
        Ok(_) => return Err("stubs must be an array of objects or strings".into()),
    }
    match args.get("builtin_stubs") {
        Err(_) | Ok(Json::Null) => {}
        Ok(Json::Bool(value)) => request.builtin_stubs = *value,
        Ok(_) => return Err("builtin_stubs must be true or false".into()),
    }
    if let Ok(Json::Str(text)) = args.get("unknown_calls") {
        request.unknown_calls = parse_unknown_calls(text)?;
    }
    match args.get("include_stack") {
        Err(_) | Ok(Json::Null) => {}
        Ok(Json::Bool(value)) => request.include_stack = *value,
        Ok(_) => return Err("include_stack must be true or false".into()),
    }
    request.max_instructions = bounded_u64(args, "max_instructions", DEFAULT_MAX_INSTRUCTIONS, 1, MAX_INSTRUCTIONS)?;
    request.max_depth = bounded_u64(args, "max_depth", DEFAULT_MAX_DEPTH as u64, 0, MAX_DEPTH as u64)? as u32;
    request.max_written = bounded_u64(args, "max_written", DEFAULT_MAX_WRITTEN, 1, MAX_WRITTEN)?;
    request.heap = bounded_u64(args, "heap", DEFAULT_HEAP, 0, MAX_HEAP)?;
    request.stack = bounded_u64(args, "stack", DEFAULT_STACK, 4096, MAX_STACK)?;
    request.trace = bounded_u64(args, "trace", 0, 0, MAX_TRACE as u64)? as usize;
    request.taint_max_runs = bounded_u64(
        args,
        "taint_max_runs",
        DEFAULT_TAINT_MAX_RUNS as u64,
        1,
        MAX_TAINT_MAX_RUNS as u64,
    )? as usize;
    request.wall_ms = bounded_u64(args, "max_wall_ms", DEFAULT_WALL_MS, 0, MAX_WALL_MS)?;
    if request.wall_ms == 0 {
        request.wall_ms = DEFAULT_WALL_MS;
    }
    if want_until {
        let text = optional_text(args, "until")?
            .ok_or("until (a 0x address) is required")?;
        let address = parse_hex_digits(text)
            .ok_or_else(|| format!("until is a hexadecimal address, not {text}"))?;
        let hit = bounded_u64(args, "hit", 1, 1, u32::MAX as u64)? as u32;
        request.until = Some((address, hit));
    }
    Ok(request)
}

fn resolve_function(elf: &EmuElf, spec: &str) -> Result<u64> {
    let trimmed = spec.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        return parse_hex_digits(trimmed)
            .ok_or_else(|| format!("the function is not a hexadecimal address: {spec}"));
    }
    if let Some(address) = elf.syms.get(trimmed) {
        return Ok(*address);
    }
    let normalized = normalize_symbol(trimmed);
    if let Some(address) = elf.syms.get(&normalized) {
        return Ok(*address);
    }
    // Mach-O callers may pass a bare name while the table holds `_name`.
    if !trimmed.starts_with('_') {
        if let Some(address) = elf.syms.get(&format!("_{trimmed}")) {
            return Ok(*address);
        }
    }
    Err(format!(
        "the function {spec} is not a function symbol in this image; give a name from its \
         symbol tables or a 0x address"
    ))
}

/// Read the whole image with the digest and cancellation pattern the other
/// readers use.
fn read_image_bytes(path: &Path, limit: u64) -> Result<(Vec<u8>, u64, String)> {
    let (mut file, len) = open_file(path)?;
    if len > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    let mut hasher = incremental_digest::Digest::new();
    let mut out = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        io_stop()?;
        let got = std::io::Read::read(&mut file, &mut buffer).map_err(|error| error.to_string())?;
        if got == 0 {
            break;
        }
        hasher.update(&buffer[..got]).map_err(|error| error.to_string())?;
        out.extend_from_slice(&buffer[..got]);
        io_progress(out.len() as u64, len);
    }
    if out.len() as u64 != len {
        return Err(format!("{} changed size while it was read", path.display()));
    }
    Ok((out, len, hasher.finish()))
}

/// Read an image for the solver's tool and record the read in the
/// service's account, the way the emulator's own tools do. The solver
/// reads the image the emulator would read, so the two report the same
/// source identity.
pub(crate) fn read_image_for(path: &Path, limit: u64) -> Result<(Vec<u8>, u64, String)> {
    let (bytes, length, digest) = read_image_bytes(path, limit)?;
    note_account(ReadAccount {
        length,
        digest: digest.clone(),
        examined: length,
        complete: true,
        limitations: Vec::new(),
    });
    Ok((bytes, length, digest))
}

// ------------------------------------------------------------- the machine

fn build_machine<'a>(elf: &'a EmuElf, request: &Request) -> Result<Machine<'a>> {
    let mut mem = Memory::new(request.max_written);
    for (index, seg) in elf.segs.iter().enumerate() {
        mem.add(
            &format!("image segment {index}"),
            seg.vaddr,
            seg.data.clone(),
            seg.writable,
        )?;
    }
    mem.add("stack", STACK_BASE, vec![0u8; request.stack as usize], true)?;

    // Place the buffer arguments, 16-aligned, in one region.
    let total_placed: usize = request
        .args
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
    let mut placements: Vec<Option<u64>> = Vec::new();
    let mut region_bytes: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cursor = ARGS_BASE;
    for arg in &request.args {
        match arg {
            ArgSpec::Int(_) | ArgSpec::Float { .. } => placements.push(None),
            ArgSpec::Place(bytes) => {
                let at = cursor;
                placements.push(Some(at));
                region_bytes.push((at, bytes.clone()));
                cursor = (at + bytes.len() as u64 + 15) & !15;
            }
        }
    }
    if !region_bytes.is_empty() {
        let span = (cursor - ARGS_BASE) as usize;
        let mut data = vec![0u8; span];
        for (at, bytes) in &region_bytes {
            let offset = (at - ARGS_BASE) as usize;
            data[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        mem.add("argument buffers", ARGS_BASE, data, true)?;
        // The placed bytes are the caller's own data: each buffer carries
        // the label of the input it was passed as.
        if request.taint {
            for (index, arg) in request.args.iter().enumerate() {
                if let ArgSpec::Place(bytes) = arg {
                    if let Some(at) = placements[index] {
                        mem.taint_fill(at, bytes.len() as u64, taint::input_label(index));
                    }
                }
            }
        }
    }

    // ABI placement: integer/pointer and floating arguments follow the
    // image calling convention (SysV separates sequences; Win64 is positional).
    let win64 = elf.abi == CallingConv::Win64;
    let classes: Vec<ArgClass> = request.args.iter().map(|a| a.class()).collect();
    let plan = plan_placements(elf.abi, elf.soft_float, &classes);
    let arg_value = |index: usize, arg: &ArgSpec| -> u64 {
        match arg {
            ArgSpec::Int(value) => *value,
            ArgSpec::Float { bits, single } => {
                if *single {
                    *bits & 0xffff_ffff
                } else {
                    *bits
                }
            }
            ArgSpec::Place(_) => placements[index].unwrap_or(0),
        }
    };

    let mut sp = STACK_BASE + request.stack;
    let mut stack_arg_values: Vec<(usize, u64)> = Vec::new();
    for (index, (arg, place)) in request.args.iter().zip(plan.iter()).enumerate() {
        if let ArgPlacement::Stack(_) = place {
            stack_arg_values.push((index, arg_value(index, arg)));
        }
    }
    // Push stack args in reverse so the first spilled sits at the lowest
    // address above the return address (and Win64 shadow).
    for (_index, value) in stack_arg_values.iter().rev() {
        sp = sp.wrapping_sub(8);
        mem.write_range(sp, &value.to_le_bytes())?;
    }
    if win64 {
        // Shadow space the caller allocates for rcx/rdx/r8/r9 homes.
        sp = sp.wrapping_sub(32);
        mem.write_range(sp, &[0u8; 32])?;
    }
    sp = sp.wrapping_sub(8);
    mem.write_range(sp, &RETURN_SENTINEL.to_le_bytes())?;
    if sp % 16 != 8 {
        sp = sp.wrapping_sub(8);
        mem.write_range(sp, &0u64.to_le_bytes())?;
    }

    // Registers: SysV or Win64 argument placement, then the caller's overrides.
    let mut regs = [0u64; 16];
    regs[4] = sp;
    let mut xmm = [sse::Xmm::default(); 16];
    // The label each register starts with. An integer or float argument is
    // the caller's own value, so it carries its input's label; a placed
    // buffer is passed as an address the model chose, and an address
    // carries no label of its own: the bytes it addresses do.
    let mut reg_labels = [0u64; 16];
    let mut xmm_labels = [0u64; 16];
    for (index, (arg, place)) in request.args.iter().zip(plan.iter()).enumerate() {
        let value = arg_value(index, arg);
        let taint_label = match arg {
            ArgSpec::Int(_) | ArgSpec::Float { .. } => {
                if request.taint {
                    taint::input_label(index)
                } else {
                    0
                }
            }
            ArgSpec::Place(_) => 0,
        };
        match place {
            ArgPlacement::Gp(slot) => {
                let reg = if win64 {
                    ARG_REGS_WIN64[*slot as usize]
                } else {
                    ARG_REGS_SYSV[*slot as usize]
                };
                regs[reg] = value;
                reg_labels[reg] = taint_label;
            }
            ArgPlacement::Fp(slot) => {
                let i = *slot as usize;
                if i < 16 {
                    match arg {
                        ArgSpec::Float { single: true, .. } => {
                            xmm[i].set_lo_u32(value as u32);
                        }
                        _ => {
                            xmm[i].set_lo_u64(value);
                        }
                    }
                    xmm_labels[i] = taint_label;
                }
            }
            ArgPlacement::Stack(_) => {}
        }
    }
    // The stack arguments: each slot above the return address (and above
    // the Win64 shadow space) carries its own input's label.
    if request.taint {
        for (stack_i, (index, _value)) in stack_arg_values.iter().enumerate() {
            let shadow = if win64 { 32 } else { 0 };
            let at = sp + 8 + shadow + stack_i as u64 * 8;
            let label = match request.args.get(*index) {
                Some(ArgSpec::Int(_)) | Some(ArgSpec::Float { .. }) => taint::input_label(*index),
                _ => 0,
            };
            mem.taint_fill(at, 8, label);
        }
    }
    let mut fs_base = 0u64;
    let mut gs_base = 0u64;
    let mut rip = request.entry;
    let mut flags = Flags::default();
    let mut ymm = [avx::Ymm::default(); 16];
    let mut x87_fpu = x87::X87Fpu::default();
    for (name, value_text) in &request.registers {
        let over = parse_reg_override(elf.arch, name, value_text)?;
        match over {
            RegOverride::X86Gp(16) => rip = parse_int_text(value_text)?,
            RegOverride::X86Gp(index) => {
                regs[index] = parse_int_text(value_text)?;
                if request.taint && index < 16 {
                    reg_labels[index] = taint::register_label(index);
                }
            }
            RegOverride::X86FsBase => fs_base = parse_int_text(value_text)?,
            RegOverride::X86GsBase => gs_base = parse_int_text(value_text)?,
            RegOverride::X86Rflags => {
                let value = parse_int_text(value_text)?;
                flags = Flags {
                    cf: value & 1 != 0,
                    pf: (value >> 2) & 1 != 0,
                    af: (value >> 4) & 1 != 0,
                    zf: (value >> 6) & 1 != 0,
                    sf: (value >> 7) & 1 != 0,
                    of: (value >> 11) & 1 != 0,
                    df: (value >> 10) & 1 != 0,
                };
            }
            RegOverride::X86Xmm { index, bytes } => {
                xmm[index as usize].bytes = bytes;
            }
            RegOverride::X86Ymm { index, bytes } => {
                ymm[index as usize].bytes = bytes;
                xmm[index as usize].bytes = bytes[..16].try_into().unwrap_or([0u8; 16]);
            }
            RegOverride::X87St { index, bits } => {
                // stN is TOP-relative: with TOP=0, physical slot N is ST(N).
                let i = index as usize & 7;
                x87_fpu.phys[i] = f64::from_bits(bits);
                x87_fpu.tags[i] = if bits == 0 { 1 } else { 0 };
                x87_fpu.taint[i] = 0;
            }
            other => {
                return Err(format!(
                    "{name} is not a register on {} (resolved as {other:?})",
                    elf.arch.name()
                ));
            }
        }
    }

    // Patches: write into an existing region, or map a new writable page.
    for (at, bytes) in &request.patches {
        if mem.region_at(*at).is_some() {
            mem.write_range(*at, bytes)?;
        } else {
            let page = at & !0xfff;
            let end = at + bytes.len() as u64;
            let end_page = (end + 0xfff) & !0xfff;
            let len = (end_page - page) as usize;
            let mut data = vec![0u8; len];
            let offset = (at - page) as usize;
            data[offset..offset + bytes.len()].copy_from_slice(bytes);
            mem.add(&format!("patch region at {page:#x}"), page, data, true)?;
        }
        // A patch is a constant the caller wrote, so it clears whatever
        // label the bytes it overwrote held.
        if request.taint {
            mem.taint_fill(*at, bytes.len() as u64, 0);
        }
    }

    // The taint each register starts with.
    let mut reg_taint = [ValueTaint::empty(); 16];
    for (index, label) in reg_labels.iter().enumerate() {
        if *label != 0 {
            reg_taint[index] = ValueTaint::uniform(*label);
        }
    }

    for (i, label) in xmm_labels.iter().enumerate() {
        if *label != 0 {
            xmm[i].set_taint_span(0, 16, *label);
        }
    }

    for i in 0..16 {
        ymm[i].bytes[..16].copy_from_slice(&xmm[i].bytes);
        ymm[i].taint[..16].copy_from_slice(&xmm[i].taint);
    }

    Ok(Machine {
        elf,
        mem,
        regs,
        reg_taint,
        xmm,
        ymm,
        x87: x87_fpu,
        flags_taint: 0,
        taint_enabled: request.taint,
        rip,
        flags,
        fs_base,
        gs_base,
        depth: 0,
        max_depth: request.max_depth,
        executed: 0,
        max_instructions: request.max_instructions,
        wall_ms: request.wall_ms,
        steps_to_check: WALL_CHECK_STEPS,
        calls: Vec::new(),
        calls_truncated: false,
        trace: Vec::new(),
        trace_budget: request.trace,
        stubs: request.stubs.clone(),
        builtin_stubs: request.builtin_stubs,
        unknown_calls: request.unknown_calls,
        heap_next: HEAP_BASE,
        heap_blocks: Vec::new(),
        heap_limit: request.heap,
        include_stack: request.include_stack,
        until: request.until,
        until_hits: 0,
        deadline: std::time::Instant::now(),
        step_budget: request.step_budget,
        steps: Vec::new(),
        steps_truncated: false,
    })
}

// --------------------------------------------------------------- reporting

/// The wording for the reason a run stopped.
fn status_line(stop: &Stop) -> String {
    match stop {
        Stop::Returned { value } => format!("the function returned; rax = {value:#x} ({} signed).", *value as i64),
        Stop::DepthLimit { depth } => format!("stopped at the call-depth limit {depth}; the deepest frame was not entered."),
        Stop::InstructionLimit { limit } => format!("stopped at the instruction limit {limit}."),
        Stop::WrittenLimit { limit } => format!("stopped at the written limit: more than {limit} distinct bytes."),
        Stop::WallClock { limit_ms } => format!("stopped at the wall-clock limit {limit_ms} ms."),
        Stop::Fault { address, why } => format!("stopped at {address:#x}: {why}."),
        Stop::Unsupported { address, bytes, why } => format!("stopped at {address:#x}: {why} (instruction bytes {}).", hex_of(bytes)),
        Stop::UnknownCall { target, name, depth } => match name {
            Some(name) => format!("stopped at the unknown call to {name} at {target:#x} at depth {depth}; give a stub for it or set unknown_calls."),
            None => format!("stopped at the unknown call to {target:#x} at depth {depth}; give a stub for it or set unknown_calls."),
        },
        Stop::UntilHit { address, hits } => format!("stopped at {address:#x} after {hits} hit(s) of the until address."),
        Stop::Cancelled => "stopped: the request was cancelled.".into(),
        Stop::BadFree { pointer } => format!("stopped: free of {pointer:#x}, which is not a live heap block."),
        Stop::DivideError { at } => format!("stopped at {at:#x}: division by zero, or a quotient that does not fit."),
        Stop::StubStopped => "stopped: a stub answered stop.".into(),
    }
}

fn render(
    m: &Machine<'_>,
    request: &Request,
    stop: &Stop,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{tool} report for {}", path.display()));
    lines.push(format!("Target: {length} bytes, sha256 {digest}."));
    lines.push(format!(
        "Image: {} {}, {}, {}-bit, {}.",
        m.elf.format.name(),
        m.elf.arch.name(),
        m.elf.abi.name(),
        m.elf.word_bits,
        match m.elf.endian {
            Endian::Little => "little-endian",
            Endian::Big => "big-endian",
        }
    ));
    let name = m.elf.addr_names.get(&request.entry);
    match name {
        Some(name) => lines.push(format!("Function: {name} at {:#x}.", request.entry)),
        None => lines.push(format!("Function: (unnamed) at {:#x}.", request.entry)),
    }
    if !request.args.is_empty() {
        let described: Vec<String> = request
            .args
            .iter()
            .enumerate()
            .map(|(index, arg)| match arg {
                ArgSpec::Int(value) => format!("arg{index} = {value:#x}"),
                ArgSpec::Float { bits, single } => {
                    format!("arg{index} = {}", format_float_bits(*bits, *single))
                }
                ArgSpec::Place(bytes) => format!("arg{index} = {} bytes placed in memory", bytes.len()),
            })
            .collect();
        lines.push(format!("Arguments: {}.", described.join(", ")));
    }
    let status = status_line(stop);
    lines.push(format!("Status: {status}"));
    if matches!(stop, Stop::Returned { .. }) {
        let bits = u64::from_le_bytes(m.xmm[0].bytes[0..8].try_into().unwrap_or([0; 8]));
        let want_float = bits != 0
            || request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { .. }));
        if want_float {
            let single = request.args.iter().any(|a| {
                matches!(a, ArgSpec::Float { single: true, .. })
            });
            lines.push(format!(
                "Float return (xmm0): {}",
                format_float_bits(bits, single)
            ));
        }
    }
    lines.push("Registers at the stop:".into());
    for index in 0..16 {
        lines.push(format!("- {} = {:#x}", REG_NAMES[index], m.regs[index]));
    }
    let flags = flags_word(&m.flags);
    lines.push(format!(
        "- rip = {:#x}",
        m.rip
    ));
    lines.push(format!(
        "- rflags = {flags:#x} (cf={} pf={} af={} zf={} sf={} of={} df={})",
        m.flags.cf, m.flags.pf, m.flags.af, m.flags.zf, m.flags.sf, m.flags.of, m.flags.df
    ));
    lines.push(format!(
        "- fs_base = {:#x}, gs_base = {:#x}",
        m.fs_base, m.gs_base
    ));
    if m.xmm.iter().any(|x| x.bytes.iter().any(|b| *b != 0)) {
        lines.push("SSE registers at the stop:".into());
        for index in 0..16 {
            let x = &m.xmm[index];
            if x.bytes.iter().all(|b| *b == 0) {
                continue;
            }
            lines.push(format!("- xmm{index} = {}", x.hex16()));
        }
    }
    if !m.calls.is_empty() {
        lines.push("Calls:".into());
        for call in &m.calls {
            lines.push(format!(
                "- depth {}: {} at {:#x} ({})",
                call.depth, call.name, call.target, call.resolved
            ));
        }
        if m.calls_truncated {
            lines.push(format!("- the call list is truncated at {MAX_CALL_ROWS} rows."));
        }
    }
    let ranges = m.mem.written_ranges(MAX_WRITTEN_ROWS, m.include_stack);
    let written: Vec<(u64, Vec<u8>)> = ranges
        .iter()
        .map(|(base, len)| {
            let bytes = m
                .mem
                .read_range(*base, (*len as usize).min(MAX_WRITTEN_BYTES))
                .unwrap_or_default();
            (*base, bytes)
        })
        .collect();
    written_section(&mut lines, &ranges, &written);
    if !m.trace.is_empty() {
        lines.push("Trace (the last instructions, with the registers each wrote):".into());
        for row in &m.trace {
            lines.push(format!("- {:#x}: {} -> wrote {}", row.address, row.bytes, row.wrote));
        }
    }
    if tool == "emulate_until" {
        if let Some((address, _)) = request.until {
            lines.push(format!("Memory at the until address {address:#x}:"));
            let bytes = m.mem.read_range(address, 32).unwrap_or_default();
            lines.push(format!("- {}", hex_of(&bytes)));
            lines.push(format!("- {}", ascii_of(&bytes)));
        }
    }
    lines.push(format!(
        "Instructions executed: {} (limit {}). Distinct bytes written: {} (limit {}).",
        m.executed, m.max_instructions, m.mem.written_total, request.max_written
    ));
    lines.push("Limitations:".into());
    lines.push(format!("- {INFERRED_NOTE}"));
    lines.push("- The built-in stubs model malloc with a bump heap: 16-aligned zeroed blocks, a 16-byte gap, at most 65536 blocks, within the heap limit; free of a pointer that is not a live block is a named stop.".into());
    lines.push("- Segment registers are modelled only as fs_base/gs_base values; an fs:/gs: memory operand stops with the named TLS limit.".into());
    lines.join("\n")
}

/// The name of one input, with the kind of input it is.
fn input_name(index: usize, request: &Request) -> String {
    match request.args.get(index) {
        Some(ArgSpec::Int(_)) | Some(ArgSpec::Float { .. }) => {
            format!("arg{index} (input value)")
        }
        Some(ArgSpec::Place(bytes)) => format!("arg{index} (input buffer, {} bytes)", bytes.len()),
        None => format!("arg{index}"),
    }
}

/// The sources a label mask names: the caller's typed inputs and the
/// registers the caller set itself, each named the way the caller wrote
/// it.
fn source_names(mask: u64, request: &Request) -> Vec<String> {
    let inputs = mask & taint::INPUT_MASK;
    let registers = mask & taint::REGISTER_MASK;
    if taint::describe_sources(inputs | registers) == "none" {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in taint::input_names(inputs) {
        let index = name[3..].parse::<usize>().unwrap_or(0);
        out.push(input_name(index, request));
    }
    for name in taint::register_names(registers) {
        out.push(format!("{name} (caller register)"));
    }
    out
}

/// The wording for a run of tainted bytes: the sources it came from and
/// the built-in that produced it.
fn tainted_run_line(at: u64, len: u64, mask: u64, request: &Request) -> String {
    let sources = source_names(mask, request);
    let sources = if sources.is_empty() { "none".to_string() } else { sources.join(", ") };
    format!(
        "- {at:#x}..{:#x} ({len} bytes): from {sources}; produced by {}",
        at + len,
        taint::describe_producers(mask)
    )
}

/// The report of a run that tracked taint: the tainted byte ranges of
/// every register, the tainted bytes of memory with the producer that
/// made them, and what the model does and does not claim.
fn render_taint(
    m: &Machine<'_>,
    request: &Request,
    stop: &Stop,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{tool} report for {}", path.display()));
    lines.push(format!("Target: {length} bytes, sha256 {digest}."));
    lines.push(format!(
        "Image: {} {}, {}, {}-bit, {}.",
        m.elf.format.name(),
        m.elf.arch.name(),
        m.elf.abi.name(),
        m.elf.word_bits,
        match m.elf.endian {
            Endian::Little => "little-endian",
            Endian::Big => "big-endian",
        }
    ));
    let name = m.elf.addr_names.get(&request.entry);
    match name {
        Some(name) => lines.push(format!("Function: {name} at {:#x}.", request.entry)),
        None => lines.push(format!("Function: (unnamed) at {:#x}.", request.entry)),
    }
    if !request.args.is_empty() {
        let described: Vec<String> = request
            .args
            .iter()
            .enumerate()
            .map(|(index, arg)| match arg {
                ArgSpec::Int(value) => format!("arg{index} = {value:#x} (input value)"),
                ArgSpec::Float { bits, single } => {
                    format!("arg{index} = {} (input value)", format_float_bits(*bits, *single))
                }
                ArgSpec::Place(bytes) => format!("arg{index} = {} bytes of input data", bytes.len()),
            })
            .collect();
        lines.push(format!("Inputs: {}.", described.join(", ")));
    }
    lines.push(format!("Status: {}", status_line(stop)));
    lines.push("Taint at the stop:".into());
    lines.push("Registers (the tainted byte ranges of each):".into());
    for index in 0..16 {
        let ranges = m.reg_taint[index].tainted_ranges(8);
        if ranges.is_empty() {
            lines.push(format!("- {} = {:#x}: none", REG_NAMES[index], m.regs[index]));
            continue;
        }
        let described: Vec<String> = ranges
            .iter()
            .map(|(from, to, mask)| {
                if *to == from + 1 {
                    format!("byte {from} {}", taint::describe_mask(*mask))
                } else {
                    format!("bytes {from}..{} {}", to - 1, taint::describe_mask(*mask))
                }
            })
            .collect();
        lines.push(format!(
            "- {} = {:#x}: {}",
            REG_NAMES[index],
            m.regs[index],
            described.join(", ")
        ));
    }
    if m.flags_taint != 0 {
        lines.push(format!(
            "- rflags carry the labels {}.",
            taint::describe_mask(m.flags_taint)
        ));
    }
    // The stack region is left out of the memory sections unless the
    // caller asks for it, the same rule the written-memory report uses.
    let skip_stack = if request.include_stack { None } else { Some("stack") };
    let stack_bytes = m.mem.taint_bytes_in("stack");
    let runs = m.mem.taint_runs(skip_stack);
    if runs.is_empty() {
        if stack_bytes > 0 {
            lines.push("Tainted memory: none outside the stack region.".into());
        } else {
            lines.push("Tainted memory: none.".into());
        }
    } else {
        lines.push(format!(
            "Tainted memory ({} run(s), at most {} named):",
            runs.len(),
            request.taint_max_runs
        ));
        for (at, len, mask) in runs.iter().take(request.taint_max_runs) {
            lines.push(tainted_run_line(*at, *len, *mask, request));
            if *len <= 64 {
                let bytes = m.mem.read_range(*at, *len as usize).unwrap_or_default();
                lines.push(format!("  hex: {}", hex_of(&bytes)));
                lines.push(format!("  text: {}", ascii_of(&bytes)));
            }
        }
        if runs.len() > request.taint_max_runs {
            lines.push(format!(
                "- the report names the first {} of {} runs; raise taint_max_runs to see the rest.",
                request.taint_max_runs,
                runs.len()
            ));
        }
    }
    // The stack is never left out silently: the report says how many
    // tainted bytes it holds and how to have them named.
    if stack_bytes > 0 && skip_stack.is_some() {
        lines.push(format!(
            "- the stack region holds {stack_bytes} tainted byte(s) that this report leaves out; pass include_stack to list them."
        ));
    }
    // Which built-in produced tainted bytes, and how many.
    let mut producers: Vec<(u64, u64, u64)> = Vec::new();
    for (at, len, mask) in &runs {
        let producer_mask = mask & taint::PRODUCER_MASK;
        if producer_mask == 0 {
            continue;
        }
        match producers.iter_mut().find(|row| row.0 == producer_mask) {
            Some(row) => row.1 += len,
            None => producers.push((producer_mask, *len, *at)),
        }
    }
    if !producers.is_empty() {
        lines.push("Built-in producers of tainted bytes:".into());
        for (mask, bytes, at) in &producers {
            lines.push(format!(
                "- {} produced {bytes} tainted byte(s), the first at {at:#x}",
                taint::describe_producers(*mask)
            ));
        }
    }
    // Which input reached memory, and how much of it.
    let mut input_bytes = [0u64; taint::INPUT_LABELS as usize];
    for (_, len, mask) in &runs {
        for bit in 0..taint::INPUT_LABELS {
            if mask & (1u64 << bit) != 0 {
                input_bytes[bit as usize] += len;
            }
        }
    }
    let reached: Vec<String> = (0..taint::INPUT_LABELS as usize)
        .filter(|index| input_bytes[*index] > 0)
        .map(|index| {
            format!(
                "- {}: {} tainted byte(s) carry it",
                input_name(index, request),
                input_bytes[index]
            )
        })
        .collect();
    if !reached.is_empty() {
        lines.push("Inputs that reached memory:".into());
        lines.extend(reached);
    }
    // The memory the run wrote, the same rows the emulate report names.
    let ranges = m.mem.written_ranges(MAX_WRITTEN_ROWS, request.include_stack);
    let written: Vec<(u64, Vec<u8>)> = ranges
        .iter()
        .map(|(base, len)| {
            let bytes = m
                .mem
                .read_range(*base, (*len as usize).min(MAX_WRITTEN_BYTES))
                .unwrap_or_default();
            (*base, bytes)
        })
        .collect();
    written_section(&mut lines, &ranges, &written);
    // The last instructions, when the caller asked for a trace.
    if !m.trace.is_empty() {
        lines.push("Trace (the last instructions, with the registers each wrote):".into());
        for row in &m.trace {
            lines.push(format!("- {:#x}: {} -> wrote {}", row.address, row.bytes, row.wrote));
        }
    }
    if tool == "taint_trace_until" {
        if let Some((address, _)) = request.until {
            lines.push(format!("Memory at the until address {address:#x}:"));
            let bytes = m.mem.read_range(address, 32).unwrap_or_default();
            lines.push(format!("- {}", hex_of(&bytes)));
            lines.push(format!("- {}", ascii_of(&bytes)));
            let mask = m.mem.taint_range_union(address, bytes.len() as u64);
            let sources = source_names(mask, request);
            let sources = if sources.is_empty() { "none".to_string() } else { sources.join(", ") };
            lines.push(format!(
                "- those bytes come from {sources}; produced by {}",
                taint::describe_producers(mask)
            ));
        }
    }
    lines.push(format!(
        "Instructions executed: {} (limit {}). Distinct bytes written: {} (limit {}).",
        m.executed, m.max_instructions, m.mem.written_total, request.max_written
    ));
    lines.push("Limitations:".into());
    lines.push(format!("- {INFERRED_NOTE}"));
    lines.push("- The taint model is byte-granular and one label deep: a byte carries the union of the labels of the values it was computed from, and the model does not count how many times a value passed through an instruction.".into());
    lines.push("- A pointer carries no label of its own: only the bytes it addresses do. A placed input buffer is labelled at its own bytes, and the address the emulator passes for it is one the model chose.".into());
    lines.push("- The built-in libc models are REA's own: a real library that behaves differently from the model would give a byte a different label than the report names.".into());
    lines.push("- A caller-supplied stub writes constant bytes, so its writes carry no label and clear the label the address held before.".into());
    lines.push("- A byte stored from a constant carries no label, like an immediate or a byte of the image's own data: the report names a source only where the value had one.".into());
    lines.push("- The memory sections leave the stack region out unless include_stack is true; when the stack holds tainted bytes the report says how many of them there are and how to have them named.".into());
    lines.push("- A label names where a value came from, not whether it is safe: the report answers 'this byte came from that input', and nothing more.".into());
    lines.push("- The taint of a run that stopped early covers the instructions that ran; an unsupported instruction stops the run before the rest.".into());
    lines.join("\n")
}

fn run_request(args: &Json, until_mode: bool, taint: bool) -> Result<String> {
    let request = parse_request(args, until_mode, taint)?;
    let path = path_arg(args)?;
    let (bytes, length, digest) = read_image_bytes(&path, MAX_INPUT_BYTES)?;
    note_account(ReadAccount {
        length,
        digest: digest.clone(),
        examined: length,
        complete: true,
        limitations: Vec::new(),
    });
    let elf = parse_emu_elf(&bytes)?;
    let mut request = request;
    request.entry = resolve_function(&elf, &request.function)?;
    let tool = match (until_mode, taint) {
        (false, false) => "emulate_function",
        (true, false) => "emulate_until",
        (false, true) => "taint_trace_function",
        (true, true) => "taint_trace_until",
    };
    match elf.arch {
        Arch::X86_64 => {
            let mut machine = build_machine(&elf, &request)?;
            let stop = run(&mut machine)?;
            if taint {
                Ok(render_taint(&machine, &request, &stop, &path, length, &digest, tool))
            } else {
                Ok(render(&machine, &request, &stop, &path, length, &digest, tool))
            }
        }
        Arch::RiscV64 | Arch::RiscV32 => {
            Ok(run_riscv_request(&elf, &request, &path, length, &digest, tool, taint)?)
        }
        Arch::Mips64 | Arch::Mips32 => {
            Ok(run_mips_request(&elf, &request, &path, length, &digest, tool, taint)?)
        }
        Arch::AArch64 => {
            Ok(run_aarch64_request(&elf, &request, &path, length, &digest, tool, taint)?)
        }
    }
}

fn run_aarch64_request(
    elf: &EmuElf,
    request: &Request,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
    taint: bool,
) -> Result<String> {
    let outcome = aarch64::emulate(
        elf,
        request.entry,
        &request.args,
        request.max_instructions,
        request.max_depth,
        request.max_written,
        request.heap,
        request.stack,
        request.wall_ms,
        request.until,
        taint,
        request.builtin_stubs,
        &request.registers,
        0,
    )?;
    Ok(render_aarch64(
        elf, request, &outcome, path, length, digest, tool, taint,
    ))
}

fn render_aarch64(
    elf: &EmuElf,
    request: &Request,
    outcome: &aarch64::A64Outcome,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
    taint: bool,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{tool} report for {}", path.display()));
    lines.push(format!("Target: {length} bytes, sha256 {digest}."));
    lines.push(format!(
        "Image: {} {}, {}, {}-bit, {}.",
        elf.format.name(),
        elf.arch.name(),
        elf.abi.name(),
        elf.word_bits,
        match elf.endian {
            Endian::Little => "little-endian",
            Endian::Big => "big-endian",
        }
    ));
    let name = elf.addr_names.get(&request.entry);
    match name {
        Some(name) => lines.push(format!("Function: {name} at {:#x}.", request.entry)),
        None => lines.push(format!("Function: (unnamed) at {:#x}.", request.entry)),
    }
    lines.push(format!("Status: {}", status_line(&outcome.stop)));
    if matches!(outcome.stop, Stop::Returned { .. }) {
        let bits = u64::from_le_bytes(outcome.v[0][0..8].try_into().unwrap_or([0; 8]));
        let want_float = bits != 0
            || request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { .. }));
        if want_float {
            let single = request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { single: true, .. }));
            lines.push(format!(
                "Float return (v0/d0): {}",
                format_float_bits(bits, single)
            ));
        }
    }
    lines.push("Registers at the stop:".into());
    for i in 0..31 {
        if outcome.x[i] != 0 || i < 8 {
            lines.push(format!("- x{i} = {:#x}", outcome.x[i]));
        }
    }
    lines.push(format!("- sp = {:#x}", outcome.sp));
    lines.push(format!("- pc = {:#x}", outcome.pc));
    lines.push(format!(
        "- nzcv = {:#x} (n={} z={} c={} v={})",
        outcome.nzcv,
        (outcome.nzcv >> 3) & 1,
        (outcome.nzcv >> 2) & 1,
        (outcome.nzcv >> 1) & 1,
        outcome.nzcv & 1
    ));
    for i in 0..32 {
        if outcome.v[i].iter().any(|b| *b != 0) {
            let hex: String = outcome.v[i].iter().map(|b| format!("{b:02x}")).collect();
            lines.push(format!("- v{i} = {hex}"));
        }
    }
    if !outcome.calls.is_empty() {
        lines.push("Calls:".into());
        for (depth, target, name, resolved) in &outcome.calls {
            lines.push(format!(
                "- depth {depth}: {name} at {target:#x} ({resolved})"
            ));
        }
    }
    written_section(&mut lines, &outcome.written_ranges, &outcome.written);
    if taint {
        lines.push("Register taint:".into());
        for i in 0..31 {
            if outcome.reg_taint[i] != 0 {
                lines.push(format!(
                    "- x{i}: {}",
                    taint::describe_sources(outcome.reg_taint[i])
                ));
            }
        }
        if !outcome.mem_taint_runs.is_empty() {
            lines.push("Memory taint:".into());
            for (at, len, mask) in outcome.mem_taint_runs.iter().take(request.taint_max_runs) {
                lines.push(format!(
                    "- {at:#x}..{:#x} ({len} bytes): {}",
                    at + len,
                    taint::describe_sources(*mask)
                ));
            }
        }
    }
    lines.push(format!(
        "Instructions executed: {} (limit {}).",
        outcome.executed, request.max_instructions
    ));
    lines.push("Limitations:".into());
    lines.push(format!("- {INFERRED_NOTE}"));
    lines.join("\n")
}

fn run_riscv_request(
    elf: &EmuElf,
    request: &Request,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
    taint: bool,
) -> Result<String> {
    let segs: Vec<(u64, Vec<u8>, bool)> = elf
        .segs
        .iter()
        .map(|s| (s.vaddr, s.data.clone(), s.writable))
        .collect();
    let is_rv64 = matches!(elf.arch, Arch::RiscV64);
    let little = matches!(elf.endian, Endian::Little);
    let outcome = riscv::emulate(
        &segs,
        &elf.syms,
        &elf.got_symbols,
        request.entry,
        is_rv64,
        little,
        &request.args,
        elf.soft_float,
        &request.registers,
        request.max_instructions,
        request.max_depth,
        request.max_written,
        request.heap,
        request.stack,
        request.wall_ms,
        request.until,
        taint,
        request.builtin_stubs,
        0,
    )?;
    Ok(render_riscv(
        elf, request, &outcome, path, length, digest, tool, taint,
    ))
}

fn run_mips_request(
    elf: &EmuElf,
    request: &Request,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
    taint: bool,
) -> Result<String> {
    let segs: Vec<(u64, Vec<u8>, bool)> = elf
        .segs
        .iter()
        .map(|s| (s.vaddr, s.data.clone(), s.writable))
        .collect();
    let is_mips64 = matches!(elf.arch, Arch::Mips64);
    let little = matches!(elf.endian, Endian::Little);
    let outcome = mips::emulate(
        &segs,
        &elf.syms,
        &elf.got_symbols,
        request.entry,
        is_mips64,
        little,
        &request.args,
        elf.soft_float,
        &request.registers,
        request.max_instructions,
        request.max_depth,
        request.max_written,
        request.heap,
        request.stack,
        request.wall_ms,
        request.until,
        taint,
        request.builtin_stubs,
        0,
    )?;
    Ok(render_mips(
        elf, request, &outcome, path, length, digest, tool, taint,
    ))
}

fn render_mips(
    elf: &EmuElf,
    request: &Request,
    outcome: &mips::MipsOutcome,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
    taint: bool,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{tool} report for {}", path.display()));
    lines.push(format!("Target: {length} bytes, sha256 {digest}."));
    lines.push(format!(
        "Image: {} {}, {}, {}-bit, {}.",
        elf.format.name(),
        elf.arch.name(),
        elf.abi.name(),
        elf.word_bits,
        match elf.endian {
            Endian::Little => "little-endian",
            Endian::Big => "big-endian",
        }
    ));
    let name = elf.addr_names.get(&request.entry);
    match name {
        Some(name) => lines.push(format!("Function: {name} at {:#x}.", request.entry)),
        None => lines.push(format!("Function: (unnamed) at {:#x}.", request.entry)),
    }
    lines.push(format!(
        "Status: {} ({})",
        outcome.stop_kind, outcome.stop_detail
    ));
    if outcome.stop_kind.eq_ignore_ascii_case("returned") {
        let bits = outcome.fpr[0];
        let want_float = bits != 0
            || request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { .. }));
        if want_float {
            let single = request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { single: true, .. }));
            lines.push(format!(
                "Float return ($f0): {}",
                format_float_bits(bits, single)
            ));
        }
    }
    lines.push("Registers at the stop:".into());
    for i in 0..32 {
        if outcome.gpr[i] != 0 || i == 29 || i == 2 {
            lines.push(format!("- ${i} = {:#x}", outcome.gpr[i]));
        }
    }
    lines.push(format!("- hi = {:#x}, lo = {:#x}", outcome.hi, outcome.lo));
    lines.push(format!("- pc = {:#x}", outcome.pc));
    for i in 0..32 {
        if outcome.fpr[i] != 0 {
            lines.push(format!("- $f{i} = {:#x}", outcome.fpr[i]));
        }
    }
    if !outcome.calls.is_empty() {
        lines.push("Calls:".into());
        for (depth, target, name, resolved) in &outcome.calls {
            lines.push(format!(
                "- depth {depth}: {name} at {target:#x} ({resolved})"
            ));
        }
    }
    written_section(&mut lines, &outcome.written_ranges, &outcome.written);
    if taint {
        lines.push("Register taint:".into());
        for i in 0..32 {
            if outcome.reg_taint[i] != 0 {
                lines.push(format!(
                    "- ${i}: {}",
                    taint::describe_sources(outcome.reg_taint[i])
                ));
            }
        }
        if !outcome.mem_taint_runs.is_empty() {
            lines.push("Memory taint:".into());
            for (at, len, mask) in outcome.mem_taint_runs.iter().take(request.taint_max_runs) {
                lines.push(format!(
                    "- {at:#x}..{:#x} ({len} bytes): {}",
                    at + len,
                    taint::describe_sources(*mask)
                ));
            }
        }
    }
    lines.push(format!(
        "Instructions executed: {} (limit {}).",
        outcome.executed, request.max_instructions
    ));
    lines.push("Limitations:".into());
    lines.push(format!("- {INFERRED_NOTE}"));
    lines.join("\n")
}

fn render_riscv(
    elf: &EmuElf,
    request: &Request,
    outcome: &riscv::RvOutcome,
    path: &Path,
    length: u64,
    digest: &str,
    tool: &str,
    taint: bool,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{tool} report for {}", path.display()));
    lines.push(format!("Target: {length} bytes, sha256 {digest}."));
    lines.push(format!(
        "Image: {} {}, {}, {}-bit, {}.",
        elf.format.name(),
        elf.arch.name(),
        elf.abi.name(),
        elf.word_bits,
        match elf.endian {
            Endian::Little => "little-endian",
            Endian::Big => "big-endian",
        }
    ));
    let name = elf.addr_names.get(&request.entry);
    match name {
        Some(name) => lines.push(format!("Function: {name} at {:#x}.", request.entry)),
        None => lines.push(format!("Function: (unnamed) at {:#x}.", request.entry)),
    }
    lines.push(format!(
        "Status: {} ({})",
        outcome.stop_kind, outcome.stop_detail
    ));
    if outcome.stop_kind.eq_ignore_ascii_case("returned") {
        let bits = outcome.f[10];
        let want_float = bits != 0
            || request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { .. }));
        if want_float {
            let single = request
                .args
                .iter()
                .any(|a| matches!(a, ArgSpec::Float { single: true, .. }));
            let bits = if single { bits & 0xffff_ffff } else { bits };
            lines.push(format!(
                "Float return (fa0 / f10): {}",
                format_float_bits(bits, single)
            ));
        }
    }
    lines.push("Registers at the stop:".into());
    for i in 0..32 {
        if outcome.x[i] != 0 || i == 2 || i == 10 {
            lines.push(format!("- x{i} = {:#x}", outcome.x[i]));
        }
    }
    lines.push(format!("- pc = {:#x}", outcome.pc));
    for i in 0..32 {
        if outcome.f[i] != 0 {
            lines.push(format!("- f{i} = {:#x}", outcome.f[i]));
        }
    }
    if !outcome.calls.is_empty() {
        lines.push("Calls:".into());
        for (depth, target, name, resolved) in &outcome.calls {
            lines.push(format!(
                "- depth {depth}: {name} at {target:#x} ({resolved})"
            ));
        }
    }
    written_section(&mut lines, &outcome.written_ranges, &outcome.written);
    if taint {
        lines.push("Register taint:".into());
        for i in 0..32 {
            if outcome.reg_taint[i] != 0 {
                lines.push(format!(
                    "- x{i}: {}",
                    taint::describe_sources(outcome.reg_taint[i])
                ));
            }
        }
        if !outcome.mem_taint_runs.is_empty() {
            lines.push("Memory taint:".into());
            for (at, len, mask) in outcome.mem_taint_runs.iter().take(request.taint_max_runs) {
                lines.push(format!(
                    "- {at:#x}..{:#x} ({len} bytes): {}",
                    at + len,
                    taint::describe_sources(*mask)
                ));
            }
        }
    }
    lines.push(format!(
        "Instructions executed: {} (limit {}).",
        outcome.executed, request.max_instructions
    ));
    lines.push("Limitations:".into());
    lines.push(format!("- {INFERRED_NOTE}"));
    lines.join("\n")
}

/// emulate_function: run one function and report the stop, the registers,
/// the calls, and the memory the run wrote.
pub(super) fn report(args: &Json) -> Result<String> {
    run_request(args, false, false)
}

/// emulate_until: run until the until address is reached, then report the
/// registers and the memory there.
pub(super) fn report_until(args: &Json) -> Result<String> {
    run_request(args, true, false)
}

/// taint_trace_function: run one function and report, at the stop, the
/// label of every tainted register byte and every tainted memory byte,
/// with the built-in that produced it.
pub(super) fn taint_trace(args: &Json) -> Result<String> {
    run_request(args, false, true)
}

/// taint_trace_until: run until the until address is reached, then report
/// the taint there.
pub(super) fn taint_trace_until(args: &Json) -> Result<String> {
    run_request(args, true, true)
}

// ------------------------------------------------------- certificate runs

/// The largest number of steps one certificate run records.
pub(crate) const MAX_CERTIFICATE_STEPS: usize = 200_000;

/// The default number of steps one certificate run records.
pub(crate) const DEFAULT_CERTIFICATE_STEPS: usize = 20_000;

/// Run one function and return the executed steps with the state each one
/// observed, so a caller can check a claimed effect against the trace. The
/// run shares the emulator's own engine: the target never executes on the
/// host, and every stop names its cause.
pub(crate) fn run_certificate(args: &Json, step_budget: usize) -> Result<CertificateRun> {
    let path = path_arg(args)?;
    let (bytes, length, digest) = read_image_bytes(&path, MAX_INPUT_BYTES)?;
    note_account(ReadAccount {
        length,
        digest: digest.clone(),
        examined: length,
        complete: true,
        limitations: Vec::new(),
    });
    run_certificate_bytes(&bytes, args, step_budget)
}

/// Certificate run over in-memory image bytes. Tests and the path-backed
/// entry share this body so a fixture does not need a filesystem path.
pub(crate) fn run_certificate_bytes(
    bytes: &[u8],
    args: &Json,
    step_budget: usize,
) -> Result<CertificateRun> {
    let mut request = parse_request(args, false, false)?;
    let elf = parse_emu_elf(bytes)?;
    request.entry = resolve_function(&elf, &request.function)?;
    request.step_budget = step_budget.min(MAX_CERTIFICATE_STEPS);
    run_certificate_loaded(&elf, &request)
}

fn run_certificate_loaded(elf: &EmuElf, request: &Request) -> Result<CertificateRun> {
    match elf.arch {
        Arch::X86_64 => {
            // Byte-identical to the prior x86-only path for existing reports.
            let mut machine = build_machine(elf, request)?;
            let stop = run(&mut machine)?;
            let calls = machine
                .calls
                .iter()
                .map(|call| CertificateCall {
                    depth: call.depth,
                    target: call.target,
                    name: call.name.clone(),
                    resolved: call.resolved.clone(),
                })
                .collect();
            Ok(CertificateRun {
                steps: std::mem::take(&mut machine.steps),
                steps_truncated: machine.steps_truncated,
                stop,
                calls,
                final_regs: machine.regs,
                final_flags: machine.flags.pack(),
                executed: machine.executed,
            })
        }
        Arch::AArch64 => run_certificate_aarch64(elf, request),
        Arch::RiscV64 | Arch::RiscV32 => run_certificate_riscv(elf, request),
        Arch::Mips64 | Arch::Mips32 => run_certificate_mips(elf, request),
    }
}

/// AArch64 certificate: `final_regs[i] = x{i}` for i in 0..16; flags from NZCV.
fn run_certificate_aarch64(elf: &EmuElf, request: &Request) -> Result<CertificateRun> {
    let outcome = aarch64::emulate(
        elf,
        request.entry,
        &request.args,
        request.max_instructions,
        request.max_depth,
        request.max_written,
        request.heap,
        request.stack,
        request.wall_ms,
        request.until,
        false,
        request.builtin_stubs,
        &request.registers,
        request.step_budget,
    )?;
    let (final_regs, final_flags) = cert_multi::pack_aarch64_final(&outcome.x, outcome.nzcv);
    let calls = cert_multi::pack_calls(&outcome.calls);
    // The engine records one step per executed instruction when it is given
    // a step budget, so a claim is checked against the step it describes.
    let steps = outcome.steps;
    Ok(cert_multi::certificate_run_full(
        steps,
        outcome.stop,
        final_regs,
        final_flags,
        outcome.executed,
        calls,
        outcome.steps_truncated,
    ))
}

fn run_certificate_riscv(elf: &EmuElf, request: &Request) -> Result<CertificateRun> {
    let segs: Vec<(u64, Vec<u8>, bool)> = elf
        .segs
        .iter()
        .map(|s| (s.vaddr, s.data.clone(), s.writable))
        .collect();
    let is_rv64 = matches!(elf.arch, Arch::RiscV64);
    let little = matches!(elf.endian, Endian::Little);
    let outcome = riscv::emulate(
        &segs,
        &elf.syms,
        &elf.got_symbols,
        request.entry,
        is_rv64,
        little,
        &request.args,
        elf.soft_float,
        &request.registers,
        request.max_instructions,
        request.max_depth,
        request.max_written,
        request.heap,
        request.stack,
        request.wall_ms,
        request.until,
        false,
        request.builtin_stubs,
        request.step_budget,
    )?;
    let (final_regs, final_flags) = cert_multi::pack_riscv_final(&outcome.x, &outcome.f);
    let calls = cert_multi::pack_calls(&outcome.calls);
    let stop = stop_from_engine(
        &outcome.stop_kind,
        &outcome.stop_detail,
        outcome.return_value,
        outcome.pc,
    );
    let steps = outcome.steps;
    Ok(cert_multi::certificate_run_full(
        steps,
        stop,
        final_regs,
        final_flags,
        outcome.executed,
        calls,
        outcome.steps_truncated,
    ))
}

fn stop_from_engine(kind: &str, detail: &str, ret: Option<u64>, pc: u64) -> Stop {
    let kind_l = kind.to_ascii_lowercase();
    if kind_l.contains("return") {
        return Stop::Returned {
            value: ret.unwrap_or(0),
        };
    }
    if kind_l.contains("until") {
        return Stop::UntilHit {
            address: pc,
            hits: 1,
        };
    }
    if kind_l.contains("instruction") {
        return Stop::InstructionLimit { limit: 0 };
    }
    if kind_l.contains("wall") || kind_l.contains("clock") {
        return Stop::WallClock { limit_ms: 0 };
    }
    if kind_l.contains("depth") {
        return Stop::DepthLimit { depth: 0 };
    }
    if kind_l.contains("unknown") {
        return Stop::UnknownCall {
            target: pc,
            name: None,
            depth: 0,
        };
    }
    if kind_l.contains("fault") || kind_l.contains("segfault") || kind_l.contains("unmapped") {
        return Stop::Fault {
            address: pc,
            why: detail.to_string(),
        };
    }
    if kind_l.contains("divide") {
        return Stop::DivideError { at: pc };
    }
    if kind_l.contains("stub") {
        return Stop::StubStopped;
    }
    Stop::Unsupported {
        address: pc,
        bytes: Vec::new(),
        why: format!("{kind}: {detail}"),
    }
}

fn run_certificate_mips(elf: &EmuElf, request: &Request) -> Result<CertificateRun> {
    let segs: Vec<(u64, Vec<u8>, bool)> = elf
        .segs
        .iter()
        .map(|s| (s.vaddr, s.data.clone(), s.writable))
        .collect();
    let is_mips64 = matches!(elf.arch, Arch::Mips64);
    let little = matches!(elf.endian, Endian::Little);
    let outcome = mips::emulate(
        &segs,
        &elf.syms,
        &elf.got_symbols,
        request.entry,
        is_mips64,
        little,
        &request.args,
        elf.soft_float,
        &request.registers,
        request.max_instructions,
        request.max_depth,
        request.max_written,
        request.heap,
        request.stack,
        request.wall_ms,
        request.until,
        false,
        request.builtin_stubs,
        request.step_budget,
    )?;
    let (final_regs, final_flags) = cert_multi::pack_mips_final(&outcome.gpr, &outcome.fpr);
    let calls = cert_multi::pack_calls(&outcome.calls);
    let stop = stop_from_engine(
        &outcome.stop_kind,
        &outcome.stop_detail,
        outcome.return_value,
        outcome.pc,
    );
    let steps = outcome.steps;
    Ok(cert_multi::certificate_run_full(
        steps,
        stop,
        final_regs,
        final_flags,
        outcome.executed,
        calls,
        outcome.steps_truncated,
    ))
}

// ------------------------------------------------------- the solver's view
//
// The symbolic executor reads the same decode this emulator executes, so
// the two cannot drift apart. What it needs is exposed here, additively:
// the decode's own result types, a decoder over an image, and the state a
// concrete run starts in. Nothing here changes what the emulator does, and
// the emulator's reports stay byte-identical.

/// The state a concrete run starts in: where the function begins, what
/// the argument registers hold, the flags, where the caller's first
/// buffer was placed, and what the stack held.
pub(crate) struct EntryState {
    /// The address the function begins at.
    pub entry: u64,
    /// The registers a concrete run starts with (x86-64 GP layout).
    pub regs: [u64; 16],
    /// The status flags a concrete run starts with, packed the way the
    /// emulator packs them.
    pub flags: u64,
    /// Where the caller's first buffer was placed.
    pub buffer_base: u64,
    /// The length of that buffer.
    pub buffer_len: u64,
    /// The stack's initial bytes that are not zero: the return sentinel
    /// and the stack arguments the preparation placed there.
    pub stack_bytes: Vec<(u64, u8)>,
    /// The stack's bounds: the region's base and its end.
    pub stack_base: u64,
    pub stack_top: u64,
    /// Architecture and calling convention of the image.
    pub arch: Arch,
    pub abi: CallingConv,
    pub format: ImageFormat,
    pub endian: Endian,
    pub word_bits: u8,
    /// Extended GP file for non-x86 (AArch64 x0..x30, RISC-V/MIPS x0..x31).
    pub gp_ext: Vec<u64>,
    /// SIMD/FP register file as 16-byte lanes (xmm/v/f) when present.
    pub simd: Vec<[u8; 16]>,
}

/// A decoder over one image: the emulator's own decode, without the
/// execution model.
pub(crate) struct Decoder<'a> {
    machine: Machine<'a>,
}

impl<'a> Decoder<'a> {
    /// A decoder over an image.
    pub(crate) fn new(elf: &'a EmuElf) -> Result<Decoder<'a>> {
        if elf.arch != Arch::X86_64 {
            return Err(format!(
                "the x86-64 instruction decoder does not read {}; use the arch-specific symbolic explorer",
                elf.arch.name()
            ));
        }
        let mut request = default_request(String::new(), false);
        request.entry = elf.entry;
        // The decoder reads bytes, not frames: the smallest stack the
        // preparation allows is enough for it.
        request.stack = 4096;
        let machine = build_machine(elf, &request)?;
        Ok(Decoder { machine })
    }

    /// The decode of the instruction at one address.
    pub(crate) fn decode_at(&mut self, rip: u64) -> Result<Decoded> {
        decode(&self.machine, rip)
    }
}

/// The state a concrete run of `function` starts in, with a buffer of
/// `buffer_len` bytes as the first argument and `args` after it.
pub(crate) fn entry_state(
    elf: &EmuElf,
    function: &str,
    buffer_len: u64,
    args: &[u64],
) -> Result<EntryState> {
    if buffer_len > MAX_BUFFER as u64 {
        return Err(format!(
            "the symbolic input is {buffer_len} bytes, past the {MAX_BUFFER}-byte limit"
        ));
    }
    let mut request = default_request(function.to_string(), false);
    request.entry = resolve_function(elf, function)?;
    request.args.push(ArgSpec::Place(vec![0u8; buffer_len as usize]));
    for value in args {
        request.args.push(ArgSpec::Int(*value));
    }
    match elf.arch {
        Arch::X86_64 => entry_state_x86(elf, &request, buffer_len),
        Arch::RiscV64 | Arch::RiscV32 | Arch::Mips64 | Arch::Mips32 | Arch::AArch64 => {
            entry_state_generic(elf, &request, buffer_len)
        }
    }
}

fn entry_state_x86(elf: &EmuElf, request: &Request, buffer_len: u64) -> Result<EntryState> {
    let machine = build_machine(elf, request)?;
    let stack_pointer = machine.regs[4];
    let mut stack_bytes = Vec::new();
    let mut stack_base = 0u64;
    let mut stack_top = 0u64;
    if let Some(region) = machine.mem.region_at(stack_pointer) {
        stack_base = region.base;
        stack_top = region.base + region.data.len() as u64;
        let start = region.index(stack_pointer);
        for index in start..region.data.len() {
            let value = region.data[index];
            if value != 0 {
                stack_bytes.push((region.base + index as u64, value));
            }
        }
    }
    Ok(EntryState {
        entry: machine.rip,
        regs: machine.regs,
        flags: machine.flags.pack() as u64,
        buffer_base: ARGS_BASE,
        buffer_len,
        stack_bytes,
        stack_base,
        stack_top,
        arch: elf.arch,
        abi: elf.abi,
        format: elf.format,
        endian: elf.endian,
        word_bits: elf.word_bits,
        gp_ext: Vec::new(),
        simd: machine.xmm.iter().map(|x| x.bytes).collect(),
    })
}

/// Region bases that match the concrete emulator for each architecture.
/// 32-bit ABIs keep buffers in the low 31 bits so 32-bit pointer arithmetic
/// (MIPS `addiu`, RV32 `addi`) cannot sign-extend a high canonical address
/// into a near-null fault.
fn arch_placement(arch: Arch) -> (u64, u64, u64) {
    match arch {
        Arch::RiscV32 => (
            riscv::ARGS_BASE_RV32,
            riscv::HEAP_BASE_RV32,
            riscv::STACK_BASE_RV32,
        ),
        Arch::Mips32 => (
            mips::ARGS_BASE_MIPS32,
            mips::HEAP_BASE_MIPS32,
            mips::STACK_BASE_MIPS32,
        ),
        _ => (ARGS_BASE, HEAP_BASE, STACK_BASE),
    }
}

fn arch_return_sentinel(arch: Arch) -> u64 {
    match arch {
        Arch::RiscV32 | Arch::Mips32 => RETURN_SENTINEL as u32 as u64,
        _ => RETURN_SENTINEL,
    }
}

/// Entry state for non-x86 images: place the symbolic buffer as arg0 and
/// leave the return sentinel on the stack the way each ABI expects.
fn entry_state_generic(elf: &EmuElf, request: &Request, buffer_len: u64) -> Result<EntryState> {
    let (args_base, _heap_base, stack_base) = arch_placement(elf.arch);
    let stack_top = stack_base + request.stack;
    let sentinel = arch_return_sentinel(elf.arch);
    let mut sp = stack_top;
    let mut stack_bytes = Vec::new();
    // Return sentinel at the top of the frame.
    let sentinel_width = if matches!(elf.arch, Arch::RiscV32 | Arch::Mips32) {
        4usize
    } else {
        8usize
    };
    sp = sp.wrapping_sub(sentinel_width as u64);
    let sentinel_bytes = sentinel.to_le_bytes();
    for i in 0..sentinel_width {
        stack_bytes.push((sp + i as u64, sentinel_bytes[i]));
    }
    let mut regs = [0u64; 16];
    let mut gp_ext = vec![0u64; 32];
    match elf.arch {
        Arch::RiscV64 | Arch::RiscV32 => {
            gp_ext[1] = sentinel; // ra
            gp_ext[2] = sp; // sp
            gp_ext[10] = args_base; // a0 = buffer
            for (i, v) in request.args.iter().enumerate().skip(1).take(7) {
                let value = match v {
                    ArgSpec::Int(value) => *value,
                    ArgSpec::Float { bits, single } => {
                        if *single {
                            *bits & 0xffff_ffff
                        } else {
                            *bits
                        }
                    }
                    ArgSpec::Place(_) => continue,
                };
                gp_ext[10 + i] = if elf.arch == Arch::RiscV32 {
                    value as u32 as u64
                } else {
                    value
                };
            }
            regs[4] = sp;
        }
        Arch::Mips64 | Arch::Mips32 => {
            gp_ext[31] = sentinel; // $ra
            gp_ext[29] = sp; // $sp
            gp_ext[4] = args_base; // $a0
            for (i, v) in request.args.iter().enumerate().skip(1).take(7) {
                let value = match v {
                    ArgSpec::Int(value) => *value,
                    ArgSpec::Float { bits, single } => {
                        if *single {
                            *bits & 0xffff_ffff
                        } else {
                            *bits
                        }
                    }
                    ArgSpec::Place(_) => continue,
                };
                gp_ext[4 + i] = if elf.arch == Arch::Mips32 {
                    value as u32 as u64
                } else {
                    value
                };
            }
            regs[4] = sp;
        }
        Arch::AArch64 => {
            gp_ext[30] = sentinel; // lr
            gp_ext.resize(31, 0);
            // sp is separate in AArch64; stash in regs[4] for the solver.
            regs[4] = sp;
            gp_ext[0] = args_base; // x0
            for (i, v) in request.args.iter().enumerate().skip(1).take(7) {
                let value = match v {
                    ArgSpec::Int(value) => *value,
                    ArgSpec::Float { bits, single } => {
                        if *single {
                            *bits & 0xffff_ffff
                        } else {
                            *bits
                        }
                    }
                    ArgSpec::Place(_) => continue,
                };
                gp_ext[i] = value;
            }
        }
        Arch::X86_64 => unreachable!(),
    }
    Ok(EntryState {
        entry: request.entry,
        regs,
        flags: 0,
        buffer_base: args_base,
        buffer_len,
        stack_bytes,
        stack_base,
        stack_top,
        arch: elf.arch,
        abi: elf.abi,
        format: elf.format,
        endian: elf.endian,
        word_bits: elf.word_bits,
        gp_ext,
        simd: Vec::new(),
    })
}

#[cfg(test)]
mod operand_alu_width_audit {
    use super::*;

    fn mem(size: u8) -> Operand {
        Operand::Mem {
            rip: false,
            abs: false,
            tls: false,
            base: None,
            index: None,
            scale: 1,
            disp: 0,
            size,
        }
    }

    fn reg(index: u8, size: u8) -> Operand {
        Operand::Reg { index, size }
    }

    /// The legacy dst-only width rule the ALU used before the audited
    /// entry: an operand carries its own stamped size, anything unstamped
    /// takes the instruction's operand size, and a high byte reads one.
    fn legacy_width(op: &Operand, default: u8) -> u8 {
        match op {
            Operand::Reg { size, .. } if *size != 0 => *size,
            Operand::Mem { size, .. } if *size != 0 => *size,
            Operand::RegHigh(_) => 1,
            _ => default,
        }
    }

    #[test]
    fn a_stamped_memory_side_decides_first_on_either_side() {
        // A stamped memory on dst governs whatever the src is.
        assert_eq!(operand_alu_width(&mem(1), Some(&reg(0, 2)), 4), 1);
        assert_eq!(operand_alu_width(&mem(1), None, 8), 1);
        // A stamped memory on src governs when dst is unstamped.
        assert_eq!(operand_alu_width(&Operand::Imm(0), Some(&mem(1)), 4), 1);
        // Both stamped: the memory side still decides first.
        assert_eq!(operand_alu_width(&mem(1), Some(&mem(2)), 4), 1);
        // An unstamped dst with a stamped memory src takes the memory's stamp.
        assert_eq!(operand_alu_width(&reg(0, 0), Some(&mem(2)), 4), 2);
    }

    #[test]
    fn a_stamped_register_side_governs_when_no_memory_side_is_stamped() {
        assert_eq!(operand_alu_width(&reg(0, 2), None, 4), 2);
        assert_eq!(operand_alu_width(&Operand::Imm(0), Some(&reg(1, 4)), 8), 4);
        // A stamped dst governs over a stamped src register.
        assert_eq!(operand_alu_width(&reg(0, 1), Some(&reg(1, 8)), 4), 1);
    }

    #[test]
    fn a_high_byte_register_reads_one_byte() {
        assert_eq!(operand_alu_width(&Operand::RegHigh(4), None, 4), 1);
        assert_eq!(
            operand_alu_width(&Operand::Imm(0), Some(&Operand::RegHigh(5)), 2),
            1
        );
        // An unstamped dst does not beat a stamped high byte.
        assert_eq!(operand_alu_width(&reg(0, 0), Some(&Operand::RegHigh(4)), 8), 1);
    }

    #[test]
    fn with_neither_side_stamped_the_instruction_size_governs() {
        assert_eq!(operand_alu_width(&Operand::Imm(0), None, 4), 4);
        assert_eq!(operand_alu_width(&Operand::Imm(0), Some(&Operand::Imm(0)), 2), 2);
        assert_eq!(operand_alu_width(&Operand::RipRel(0), None, 8), 8);
        assert_eq!(operand_alu_width(&Operand::Abs(0x1000), Some(&Operand::Imm(0)), 4), 4);
    }

    #[test]
    fn an_absent_source_reduces_to_the_legacy_dst_only_rule() {
        // For every operand shape, src = None must reproduce exactly what
        // the legacy dst-only width rule returned for the same operand.
        let shapes = [
            mem(0),
            mem(1),
            mem(2),
            mem(4),
            mem(8),
            reg(0, 0),
            reg(0, 1),
            reg(0, 2),
            reg(0, 4),
            reg(0, 8),
            Operand::RegHigh(4),
            Operand::RegHigh(7),
            Operand::Imm(0),
            Operand::Imm(-1),
            Operand::RipRel(0),
            Operand::Abs(0),
        ];
        for op in shapes {
            for default in [1u8, 2, 4, 8] {
                assert_eq!(
                    operand_alu_width(&op, None, default),
                    legacy_width(&op, default)
                );
            }
        }
    }

    #[test]
    fn all_nine_alu_operations_share_one_width_decision() {
        // The audited entry takes no operation: every ALU operation runs at
        // the one width this entry returns. This pins that the decision
        // never varies with the operation across all nine.
        let ops = [
            AluOp::Add,
            AluOp::Adc,
            AluOp::Sub,
            AluOp::Sbb,
            AluOp::Cmp,
            AluOp::And,
            AluOp::Test,
            AluOp::Or,
            AluOp::Xor,
        ];
        assert_eq!(ops.len(), 9);
        let dst = mem(1);
        let src = reg(0, 4);
        let width = operand_alu_width(&dst, Some(&src), 4);
        for _kind in ops {
            assert_eq!(operand_alu_width(&dst, Some(&src), 4), width);
        }
        // And the shared width for a stamped memory is the stamp itself.
        assert_eq!(width, 1);
    }

    #[test]
    fn the_width_is_always_a_machine_width() {
        // Over every stamped and unstamped operand shape and every
        // instruction operand size, the audited entry answers with a width
        // the machine knows how to mask: one, two, four or eight bytes.
        let dsts = [
            mem(0),
            mem(1),
            mem(2),
            mem(4),
            mem(8),
            reg(0, 0),
            reg(0, 1),
            reg(0, 2),
            reg(0, 4),
            reg(0, 8),
            Operand::RegHigh(4),
            Operand::RegHigh(7),
            Operand::Imm(0),
            Operand::Imm(-1),
            Operand::RipRel(0),
            Operand::Abs(0x1000),
        ];
        let srcs = [
            None,
            Some(mem(0)),
            Some(mem(1)),
            Some(reg(1, 0)),
            Some(reg(1, 4)),
            Some(Operand::RegHigh(5)),
            Some(Operand::Imm(0)),
            Some(Operand::RipRel(8)),
        ];
        for dst in dsts {
            for src in srcs {
                for size in [1u8, 2, 4, 8] {
                    let width = operand_alu_width(&dst, src.as_ref(), size);
                    assert!(
                        matches!(width, 1 | 2 | 4 | 8),
                        "width {width} is not a machine width"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod unsupported_naming {
    use super::Op;

    #[test]
    fn avx_decode_error_keeps_opcode_name() {
        let why = super::avx::try_decode_vex(&[0xc5, 0xf8, 0x50, 0xc0], false)
            .expect_err("vmovmskps is outside");
        assert!(why.contains("0x50"), "{why}");
        let op = super::unsupported_owned(why);
        match op {
            Op::UnsupportedOwned { why } => {
                assert!(why.contains("0x50"), "{why}");
                assert!(why.contains("outside the modelled AVX2 set"), "{why}");
            }
            _ => panic!("expected UnsupportedOwned"),
        }
    }

    #[test]
    fn x87_decode_error_keeps_opcode_name() {
        let why = super::x87::try_decode_x87(0xd9, &[0xe4]).expect_err("fnop-ish");
        assert!(why.contains("0xd9"), "{why}");
        let op = super::unsupported_owned(why);
        match op {
            Op::UnsupportedOwned { why } => {
                assert!(why.contains("0xd9"), "{why}");
                assert!(!why.contains("an x87 opcode is outside these classes") || why.contains("0xd9"));
            }
            _ => panic!("expected UnsupportedOwned"),
        }
    }
}

#[cfg(test)]
mod af_flags_audit {
    use super::{af_add, af_logic, af_sub};

    /// An addition carries out of the low nibble exactly when the two
    /// nibbles plus the carry-in exceed 0xF: 0x0F + 1 carries, 0x01 + 2
    /// does not, and an adc carry-in alone carries over 0x0F but not over
    /// 0x00. Only the low nibble is consulted.
    #[test]
    fn af_add_pins_the_half_byte_carry() {
        assert!(af_add(0x0f, 0x01, 0));
        assert!(!af_add(0x01, 0x02, 0));
        assert!(af_add(0x0f, 0x00, 1));
        assert!(!af_add(0x00, 0x00, 1));
        // A nibble carry with no full-byte carry: 0x1F + 1 = 0x20.
        assert!(af_add(0x1f, 0x01, 0));
        // The mask discriminator: unmasked 0xF0 + 1 would exceed 0xF, but
        // the low nibbles 0 + 1 do not.
        assert!(!af_add(0xf0, 0x01, 0));
    }

    /// A subtraction borrows into bit 4 exactly when the minuend nibble is
    /// below the subtrahend nibble plus the borrow-in.
    #[test]
    fn af_sub_pins_the_half_byte_borrow() {
        assert!(af_sub(0x00, 0x01, 0));
        assert!(!af_sub(0x02, 0x01, 0));
        assert!(af_sub(0x00, 0x00, 1));
        assert!(!af_sub(0x0f, 0x00, 1));
        // The mask discriminator: unmasked 0x01 < 0x10 would borrow, but
        // the low nibbles 1 and 0 do not.
        assert!(!af_sub(0x01, 0x10, 0));
    }

    /// The logic form is bit 4 of operand^other^result. For xor that is
    /// always zero; for and it is bit 4 of the union; for or it is bit 4
    /// of the intersection.
    #[test]
    fn af_logic_pins_the_bit_four_of_the_xor_chain() {
        assert!(af_logic(0xf0, 0x0f, 0x00)); // 0xFF has bit 4 set
        assert!(!af_logic(0x0f, 0x00, 0x00)); // 0x0F does not
        assert!(af_logic(0x00, 0x00, 0x10)); // 0x10 has bit 4 set
        assert!(!af_logic(0x10, 0x10, 0x00)); // 0x00 does not
        // xor: operand^other^result is always zero, so af never sets.
        assert!(!af_logic(0xff, 0x0f, 0xf0));
        // and: bit 4 of the union, 0x10 | 0x00 = 0x10.
        assert!(af_logic(0x10, 0x00, 0x00));
        // or: bit 4 of the intersection, 0x10 & 0x10 = 0x10.
        assert!(af_logic(0x10, 0x10, 0x10));
    }
}