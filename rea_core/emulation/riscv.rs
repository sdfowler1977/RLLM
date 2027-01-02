//! Bounded in-process RISC-V function emulation: RV64I/M/F/D, RV32I/M, and
//! the common RVC forms, with libc stubs, a bump heap, and label taint.
//! Novel Rust. No host execution of the image's bytes.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::{
    cert_multi, coalesce_bytes, parse_reg_override, plan_placements, ArgPlacement, ArgSpec, Arch,
    CallingConv, CertificateStep, RegOverride,
};

const RETURN_SENTINEL: u64 = 0x0000_dead_beef_c0de;
const ARGS_BASE: u64 = 0x0000_4000_0000_0000;
const HEAP_BASE: u64 = 0x0000_4100_0000_0000;
const STACK_BASE: u64 = 0x0000_4200_0000_0000;
const IMPORT_BASE: u64 = 0x0000_4300_0000_0000;
pub(crate) const ARGS_BASE_RV32: u64 = 0x4000_0000;
pub(crate) const HEAP_BASE_RV32: u64 = 0x4100_0000;
pub(crate) const STACK_BASE_RV32: u64 = 0x4200_0000;
const IMPORT_BASE_RV32: u64 = 0x4300_0000;

const X0: usize = 0;
const RA: usize = 1;
const SP: usize = 2;
const A0: usize = 10;
const FA0: usize = 10;

const HEAP_GAP: u64 = 16;
const MAX_BLOCKS: usize = 65_536;
const STRING_SCAN_LIMIT: u64 = 64 << 20;
const WALL_CHECK_STEPS: u32 = 1024;
const MAX_CALL_ROWS: usize = 256;
const MAX_WRITTEN_ROWS: usize = 256;
const MAX_TAINT_RUNS: usize = 1024;

const BUILTIN_NAMES: [&str; 13] = [
    "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp", "strncmp", "strcpy", "malloc",
    "calloc", "free", "realloc", "strdup",
];

const INPUT_LABELS: u32 = 16;
const PRODUCER_BASE: u32 = 16;

/// Outcome of one bounded RISC-V run.
pub(crate) struct RvOutcome {
    pub stop_kind: String,
    pub stop_detail: String,
    pub return_value: Option<u64>,
    pub x: [u64; 32],
    pub f: [u64; 32],
    pub pc: u64,
    pub executed: u64,
    pub calls: Vec<(u32, u64, String, String)>,
    pub written_ranges: Vec<(u64, u64)>,
    /// The bytes each written range holds at the stop, so a certificate can
    /// compare a claimed store against what the engine really wrote.
    pub written: Vec<(u64, Vec<u8>)>,
    pub reg_taint: [u64; 32],
    pub mem_taint_runs: Vec<(u64, u64, u64)>,
    /// The instruction-by-instruction trace a certificate is checked against,
    /// recorded when the run was given a step budget.
    pub steps: Vec<CertificateStep>,
    /// Set when the run executed more instructions than the recording budget.
    pub steps_truncated: bool,
}

/// The most bytes one written range carries into a certificate step.
const MAX_CERT_BYTES: usize = 64;

/// The bytes each written range holds at the stop, capped so one step stays
/// bounded.
fn written_bytes(mem: &Memory, ranges: &[(u64, u64)]) -> Vec<(u64, Vec<u8>)> {
    ranges
        .iter()
        .map(|(base, len)| {
            let mut bytes = Vec::new();
            for offset in 0..(*len as usize).min(MAX_CERT_BYTES) {
                match mem.read(base.wrapping_add(offset as u64)) {
                    Ok(byte) => bytes.push(byte),
                    Err(_) => break,
                }
            }
            (*base, bytes)
        })
        .collect()
}

type Run = (u64, u64, u64);

/// Sorted runs of bytes that share a label mask.
#[derive(Default, Clone)]
struct ByteTaint {
    runs: Vec<Run>,
}

impl ByteTaint {
    fn new() -> Self {
        Self { runs: Vec::new() }
    }

    fn get(&self, offset: u64) -> u64 {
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

    fn set(&mut self, offset: u64, length: u64, mask: u64) {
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
            let mut merged = false;
            if let Some(last) = before.last_mut() {
                if last.2 == mask && last.0 + last.1 == offset {
                    last.1 += length;
                    if let Some(first) = after.first() {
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
}

fn input_label(index: usize) -> u64 {
    if index < INPUT_LABELS as usize {
        1u64 << index
    } else {
        0
    }
}

fn producer_label(name: &str) -> u64 {
    match BUILTIN_NAMES.iter().position(|candidate| *candidate == name) {
        Some(index) => 1u64 << (PRODUCER_BASE + index as u32),
        None => 0,
    }
}

fn sext(value: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    ((value as i64) << shift >> shift) as u64
}

fn sign_extend_32(value: u64) -> u64 {
    value as u32 as i32 as i64 as u64
}

fn canonical_f32_nan() -> u32 {
    0x7fc0_0000
}

fn canonical_f64_nan() -> u64 {
    0x7ff8_0000_0000_0000
}

fn box_f32(bits: u32) -> u64 {
    0xFFFF_FFFF_0000_0000 | bits as u64
}

fn unbox_f32(bits: u64) -> f32 {
    if bits >> 32 == 0xFFFF_FFFF {
        f32::from_bits(bits as u32)
    } else {
        f32::from_bits(canonical_f32_nan())
    }
}

fn f32_to_boxed(value: f32) -> u64 {
    let bits = if value.is_nan() { canonical_f32_nan() } else { value.to_bits() };
    box_f32(bits)
}

fn f64_bits(value: f64) -> u64 {
    if value.is_nan() {
        canonical_f64_nan()
    } else {
        value.to_bits()
    }
}

struct MemRegion {
    name: String,
    base: u64,
    data: Vec<u8>,
    touched: Vec<u64>,
    writable: bool,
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

struct Memory {
    regions: Vec<MemRegion>,
    written_total: u64,
    written_limit: u64,
    write_limit_hit: bool,
    /// The data bytes read since the last step boundary, as (address, value).
    /// The instruction fetch reads memory too and is not a data read, so only
    /// the load path logs here.
    recent_reads: std::cell::RefCell<Vec<(u64, u8)>>,
    /// The bytes written since the last step boundary, as (address, value).
    recent_writes: Vec<(u64, u8)>,
    /// How many entries the two recent logs dropped past their bound.
    recent_dropped: std::cell::Cell<u64>,
}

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

    /// Take the reads and writes recorded since the last step boundary.
    fn take_recent(&mut self) -> (Vec<(u64, u8)>, Vec<(u64, u8)>, u64) {
        let reads = std::mem::take(&mut *self.recent_reads.borrow_mut());
        let writes = std::mem::take(&mut self.recent_writes);
        let dropped = self.recent_dropped.take();
        (reads, writes, dropped)
    }

    /// Read one data byte and log it for the step being recorded.
    fn read_data(&self, addr: u64) -> Result<u8, String> {
        let value = self.read(addr)?;
        let mut log = self.recent_reads.borrow_mut();
        if log.len() < super::RECENT_LOG_LIMIT {
            log.push((addr, value));
        } else {
            let dropped = self.recent_dropped.get();
            self.recent_dropped.set(dropped + 1);
        }
        Ok(value)
    }

    fn add(&mut self, name: &str, base: u64, data: Vec<u8>, writable: bool) -> Result<(), String> {
        let end = base
            .checked_add(data.len() as u64)
            .ok_or_else(|| format!("the region {name} does not fit an address"))?;
        for region in &self.regions {
            let other_end = region.base + region.data.len() as u64;
            if base < other_end && region.base < end {
                return Err(format!(
                    "the region {name} at {base:#x}..{end:#x} collides with {} at {:#x}..{other_end:#x}",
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

    fn mapped(&self, addr: u64) -> bool {
        self.region_at(addr).is_some()
    }

    fn read(&self, addr: u64) -> Result<u8, String> {
        let region = self
            .region_at(addr)
            .ok_or_else(|| format!("read of the unmapped address {addr:#x}"))?;
        Ok(region.data[region.index(addr)])
    }

    fn write_byte(&mut self, addr: u64, value: u8) -> Result<(), String> {
        let first_write = {
            let region = self
                .region_at_mut(addr)
                .ok_or_else(|| format!("write of the unmapped address {addr:#x}"))?;
            if !region.writable {
                return Err(format!(
                    "write to the read-only address {addr:#x} ({})",
                    region.name
                ));
            }
            let index = region.index(addr);
            region.data[index] = value;
            let word = index / 64;
            let bit = index % 64;
            let first = region.touched[word] & (1u64 << bit) == 0;
            if first {
                region.touched[word] |= 1u64 << bit;
            }
            first
        };
        if first_write {
            self.written_total += 1;
            if self.written_total > self.written_limit {
                self.write_limit_hit = true;
                return Err(format!(
                    "the run wrote more than {} distinct bytes",
                    self.written_limit
                ));
            }
        }
        if self.recent_writes.len() < super::RECENT_LOG_LIMIT {
            self.recent_writes.push((addr, value));
        } else {
            let dropped = self.recent_dropped.get();
            self.recent_dropped.set(dropped + 1);
        }
        Ok(())
    }

    fn taint_at(&self, addr: u64) -> u64 {
        match self.region_at(addr) {
            Some(region) => region.taint.get(region.index(addr) as u64),
            None => 0,
        }
    }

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

    fn taint_union(&self, addr: u64, len: u64) -> u64 {
        let mut out = 0u64;
        for i in 0..len {
            out |= self.taint_at(addr.wrapping_add(i));
        }
        out
    }

    fn written_ranges(&self) -> Vec<(u64, u64)> {
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for region in &self.regions {
            if region.touched.iter().all(|word| *word == 0) {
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
        spans.sort_unstable();
        spans.truncate(MAX_WRITTEN_ROWS);
        spans
    }

    fn mem_taint_runs(&self) -> Vec<(u64, u64, u64)> {
        let mut out = Vec::new();
        for region in &self.regions {
            for (start, length, mask) in &region.taint.runs {
                if *mask != 0 {
                    out.push((region.base + *start, *length, *mask));
                }
            }
        }
        out.sort_unstable();
        out.truncate(MAX_TAINT_RUNS);
        out
    }
}

struct HeapBlock {
    start: u64,
    size: u64,
    freed: bool,
}

struct Stop {
    kind: &'static str,
    detail: String,
    returned: Option<u64>,
}

impl Stop {
    fn kind(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            returned: None,
        }
    }

    fn returned(value: u64) -> Self {
        Self {
            kind: "returned",
            detail: format!("the function returned; a0 = {value:#x}"),
            returned: Some(value),
        }
    }
}

struct Machine {
    mem: Memory,
    x: [u64; 32],
    f: [u64; 32],
    x_taint: [u64; 32],
    f_taint: [u64; 32],
    pc: u64,
    is_rv64: bool,
    little: bool,
    taint: bool,
    builtin_stubs: bool,
    depth: u32,
    max_depth: u32,
    executed: u64,
    max_instructions: u64,
    deadline: Instant,
    wall_ms: u64,
    steps_to_check: u32,
    until: Option<(u64, u32)>,
    until_hits: u32,
    calls: Vec<(u32, u64, String, String)>,
    heap_next: u64,
    heap_base: u64,
    heap_limit: u64,
    heap_blocks: Vec<HeapBlock>,
    imports: BTreeMap<u64, String>,
    got_loads: BTreeMap<u64, u64>,
    symbols: BTreeMap<u64, String>,
    /// The most steps the certificate trace may hold; zero records none.
    step_budget: usize,
    /// The recorded trace, one row per executed instruction.
    trace: Vec<CertificateStep>,
    /// Set when an instruction ran past the recording budget.
    trace_truncated: bool,
}

impl Machine {
    fn mask_x(&self, value: u64) -> u64 {
        if self.is_rv64 {
            value
        } else {
            value as u32 as u64
        }
    }

    fn mask_pc(&self, value: u64) -> u64 {
        self.mask_x(value)
    }

    fn as_signed(&self, value: u64) -> i64 {
        if self.is_rv64 {
            value as i64
        } else {
            value as u32 as i32 as i64
        }
    }

    fn shift_mask(&self) -> u64 {
        if self.is_rv64 {
            63
        } else {
            31
        }
    }

    fn x(&self, index: usize) -> u64 {
        if index == X0 {
            0
        } else {
            self.x[index]
        }
    }

    fn x_t(&self, index: usize) -> u64 {
        if index == X0 || !self.taint {
            0
        } else {
            self.x_taint[index]
        }
    }

    fn set_x(&mut self, index: usize, value: u64, taint: u64) {
        if index == X0 {
            return;
        }
        self.x[index] = self.mask_x(value);
        if self.taint {
            self.x_taint[index] = taint;
        }
    }

    fn set_f(&mut self, index: usize, value: u64, taint: u64) {
        self.f[index] = value;
        if self.taint {
            self.f_taint[index] = taint;
        }
    }

    fn sentinel(&self) -> u64 {
        self.mask_x(RETURN_SENTINEL)
    }

    fn read_u(&mut self, addr: u64, size: usize) -> Result<(u64, u64), Stop> {
        if let Some(got) = self.load_got_override(addr, size) {
            let bits = if size <= 4 { got as u32 as u64 } else { got };
            return Ok((bits, 0));
        }
        let mut bytes = [0u8; 8];
        for i in 0..size {
            let at = addr.wrapping_add(i as u64);
            bytes[i] = self.mem.read_data(at).map_err(|why| Stop::kind("fault", why))?;
        }
        let bits = if self.little {
            match size {
                1 => bytes[0] as u64,
                2 => u16::from_le_bytes(bytes[..2].try_into().unwrap()) as u64,
                4 => u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64,
                _ => u64::from_le_bytes(bytes),
            }
        } else {
            match size {
                1 => bytes[0] as u64,
                2 => u16::from_be_bytes(bytes[..2].try_into().unwrap()) as u64,
                4 => u32::from_be_bytes(bytes[..4].try_into().unwrap()) as u64,
                _ => u64::from_be_bytes(bytes),
            }
        };
        let taint = if self.taint {
            self.mem.taint_union(addr, size as u64)
        } else {
            0
        };
        Ok((bits, taint))
    }

    fn write_u(&mut self, addr: u64, size: usize, value: u64, taint: u64) -> Result<(), Stop> {
        let bytes_buf: [u8; 8] = if self.little {
            value.to_le_bytes()
        } else {
            match size {
                1 => {
                    let mut b = [0u8; 8];
                    b[0] = value as u8;
                    b
                }
                2 => {
                    let mut b = [0u8; 8];
                    b[..2].copy_from_slice(&(value as u16).to_be_bytes());
                    b
                }
                4 => {
                    let mut b = [0u8; 8];
                    b[..4].copy_from_slice(&(value as u32).to_be_bytes());
                    b
                }
                _ => value.to_be_bytes(),
            }
        };
        for i in 0..size {
            let at = addr.wrapping_add(i as u64);
            self.mem
                .write_byte(at, bytes_buf[i])
                .map_err(|why| {
                    if self.mem.write_limit_hit {
                        Stop::kind("written_limit", why)
                    } else {
                        Stop::kind("fault", why)
                    }
                })?;
        }
        if self.taint {
            self.mem.taint_span(addr, size as u64, taint);
        }
        Ok(())
    }

    fn fetch_half(&self, pc: u64) -> Result<u16, Stop> {
        let b0 = self.mem.read(pc).map_err(|why| Stop::kind("fault", why))?;
        let b1 = self
            .mem
            .read(pc.wrapping_add(1))
            .map_err(|why| Stop::kind("fault", why))?;
        if self.little {
            Ok(u16::from_le_bytes([b0, b1]))
        } else {
            Ok(u16::from_be_bytes([b0, b1]))
        }
    }

    fn fetch_word(&self, pc: u64) -> Result<u32, Stop> {
        let lo = self.fetch_half(pc)?;
        let hi = self.fetch_half(pc.wrapping_add(2))?;
        if self.little {
            Ok((hi as u32) << 16 | lo as u32)
        } else {
            Ok((lo as u32) << 16 | hi as u32)
        }
    }

    fn record_call(&mut self, target: u64, name: &str, resolved: &str) {
        if self.calls.len() < MAX_CALL_ROWS {
            self.calls
                .push((self.depth, target, name.to_string(), resolved.to_string()));
        }
    }

    fn lookup_import(&self, addr: u64) -> Option<String> {
        if let Some(name) = self.imports.get(&addr) {
            return Some(name.clone());
        }
        if let Some(name) = self.symbols.get(&addr) {
            return Some(name.clone());
        }
        None
    }

    fn is_builtin(name: &str) -> bool {
        let normalized = normalize_symbol(name);
        BUILTIN_NAMES.contains(&normalized.as_str())
    }

    fn handle_import(&mut self, target: u64, name: &str) -> Result<(), Stop> {
        let normalized = normalize_symbol(name);
        if self.builtin_stubs && Self::is_builtin(&normalized) {
            self.record_call(target, &normalized, "built-in stub");
            let value = self.builtin_call(&normalized)?;
            let taint = self.x_t(A0);
            self.set_x(A0, value, taint);
            self.pc = self.mask_pc(self.x(RA));
            if self.pc == self.sentinel() {
                return Err(Stop::returned(self.x(A0)));
            }
            return Ok(());
        }
        self.record_call(target, name, "unknown call");
        Err(Stop::kind(
            "unknown_call",
            format!("call to {name} at {target:#x} has no stub"),
        ))
    }

    fn transfer(&mut self, target: u64, is_call: bool, is_ret: bool) -> Result<(), Stop> {
        let target = self.mask_pc(target & !1);
        if target == self.sentinel() {
            return Err(Stop::returned(self.x(A0)));
        }
        if let Some(name) = self.lookup_import(target) {
            if self.builtin_stubs && Self::is_builtin(&name) {
                return self.handle_import(target, &name);
            }
            if !self.mem.mapped(target) {
                return self.handle_import(target, &name);
            }
        }
        if is_call {
            if self.depth >= self.max_depth {
                return Err(Stop::kind(
                    "depth_limit",
                    format!("stopped at the call-depth limit {}", self.max_depth),
                ));
            }
            self.depth += 1;
            self.record_call(target, &self.symbols.get(&target).cloned().unwrap_or_default(), "image");
        } else if is_ret {
            self.depth = self.depth.saturating_sub(1);
        }
        self.pc = target;
        Ok(())
    }

    fn load_got_override(&self, addr: u64, size: usize) -> Option<u64> {
        if size < 4 {
            return None;
        }
        self.got_loads.get(&addr).copied()
    }

    fn scan_charge(&mut self, scanned: &mut u64) -> Result<(), Stop> {
        *scanned += 1;
        if *scanned & 63 == 0 {
            self.executed += 1;
            if self.executed >= self.max_instructions {
                return Err(Stop::kind(
                    "instruction_limit",
                    format!("stopped at the instruction limit {}", self.max_instructions),
                ));
            }
            if Instant::now() >= self.deadline {
                return Err(Stop::kind(
                    "wall_clock",
                    format!("stopped at the wall-clock limit {} ms", self.wall_ms),
                ));
            }
        }
        Ok(())
    }

    fn heap_alloc(&mut self, size: u64, producer: u64) -> Result<u64, Stop> {
        if size > self.heap_limit || self.heap_blocks.len() >= MAX_BLOCKS {
            return Ok(0);
        }
        let start = (self.heap_next + 15) & !15;
        let use_size = size.max(1);
        let end = start.wrapping_add(use_size);
        if end.wrapping_sub(self.heap_base) > self.heap_limit {
            return Ok(0);
        }
        for i in 0..use_size {
            self.mem
                .write_byte(start + i, 0)
                .map_err(|why| Stop::kind("fault", why))?;
        }
        if self.taint {
            self.mem.taint_span(start, use_size, producer);
        }
        self.heap_blocks.push(HeapBlock {
            start,
            size: use_size,
            freed: false,
        });
        self.heap_next = end + HEAP_GAP;
        Ok(start)
    }

    fn heap_free(&mut self, pointer: u64) -> Result<(), Stop> {
        if pointer == 0 {
            return Ok(());
        }
        for block in &mut self.heap_blocks {
            if block.start == pointer {
                if block.freed {
                    return Err(Stop::kind(
                        "bad_free",
                        format!("double free of {pointer:#x}"),
                    ));
                }
                block.freed = true;
                return Ok(());
            }
        }
        Err(Stop::kind(
            "bad_free",
            format!("free of an unknown pointer {pointer:#x}"),
        ))
    }

    fn copy_between(
        &mut self,
        dst: u64,
        src: u64,
        len: u64,
        overlap: bool,
        producer: u64,
    ) -> Result<(), Stop> {
        if len > STRING_SCAN_LIMIT {
            return Err(Stop::kind(
                "fault",
                format!("a copy of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
            ));
        }
        let backwards = overlap && dst > src && dst < src.wrapping_add(len);
        let mut scanned = 0u64;
        for i in 0..len {
            let (from, to) = if backwards {
                let off = len - 1 - i;
                (src.wrapping_add(off), dst.wrapping_add(off))
            } else {
                (src.wrapping_add(i), dst.wrapping_add(i))
            };
            let byte = self.mem.read(from).map_err(|why| Stop::kind("fault", why))?;
            let label = if self.taint {
                self.mem.taint_at(from) | producer
            } else {
                0
            };
            self.mem.write_byte(to, byte).map_err(|why| {
                if self.mem.write_limit_hit {
                    Stop::kind("written_limit", why)
                } else {
                    Stop::kind("fault", why)
                }
            })?;
            if self.taint {
                self.mem.taint_span(to, 1, label);
            }
            self.scan_charge(&mut scanned)?;
        }
        Ok(())
    }

    fn fill(&mut self, dst: u64, value: u8, len: u64, label: u64) -> Result<(), Stop> {
        if len > STRING_SCAN_LIMIT {
            return Err(Stop::kind(
                "fault",
                format!("a fill of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
            ));
        }
        let mut scanned = 0u64;
        for i in 0..len {
            let at = dst.wrapping_add(i);
            self.mem.write_byte(at, value).map_err(|why| {
                if self.mem.write_limit_hit {
                    Stop::kind("written_limit", why)
                } else {
                    Stop::kind("fault", why)
                }
            })?;
            if self.taint {
                self.mem.taint_span(at, 1, label);
            }
            self.scan_charge(&mut scanned)?;
        }
        Ok(())
    }

    fn compare(
        &mut self,
        a: u64,
        b: u64,
        limit: u64,
        string_mode: bool,
        producer: u64,
    ) -> Result<u64, Stop> {
        let limit = limit.min(STRING_SCAN_LIMIT);
        let mut scanned = 0u64;
        let mut index = 0u64;
        let mut labels = producer;
        loop {
            let left = self
                .mem
                .read(a.wrapping_add(index))
                .map_err(|why| Stop::kind("fault", why))?;
            let right = self
                .mem
                .read(b.wrapping_add(index))
                .map_err(|why| Stop::kind("fault", why))?;
            if self.taint {
                labels |= self.mem.taint_at(a.wrapping_add(index))
                    | self.mem.taint_at(b.wrapping_add(index));
            }
            self.scan_charge(&mut scanned)?;
            if left != right {
                let difference = (left as i32).wrapping_sub(right as i32) as u64 & 0xffff_ffff;
                if self.taint {
                    self.x_taint[A0] = labels;
                }
                return Ok(difference);
            }
            if string_mode && left == 0 {
                if self.taint {
                    self.x_taint[A0] = labels;
                }
                return Ok(0);
            }
            index += 1;
            if index >= limit {
                if self.taint {
                    self.x_taint[A0] = labels;
                }
                return Ok(0);
            }
        }
    }

    fn scan_length(&mut self, at: u64, producer: u64) -> Result<u64, Stop> {
        let mut scanned = 0u64;
        let mut index = 0u64;
        let mut labels = producer;
        loop {
            let byte = self
                .mem
                .read(at.wrapping_add(index))
                .map_err(|why| Stop::kind("fault", why))?;
            if self.taint {
                labels |= self.mem.taint_at(at.wrapping_add(index));
            }
            self.scan_charge(&mut scanned)?;
            if byte == 0 {
                if self.taint {
                    self.x_taint[A0] = labels;
                }
                return Ok(index);
            }
            index += 1;
            if index >= STRING_SCAN_LIMIT {
                return Err(Stop::kind(
                    "fault",
                    "strlen passed the scan cap without a NUL",
                ));
            }
        }
    }

    fn arg(&self, index: usize) -> u64 {
        self.x(A0 + index)
    }

    fn builtin_call(&mut self, name: &str) -> Result<u64, Stop> {
        let producer = producer_label(name);
        match name {
            "memcpy" | "memmove" => {
                let (dst, src, len) = (self.arg(0), self.arg(1), self.arg(2));
                self.copy_between(dst, src, len, name == "memmove", producer)?;
                if self.taint {
                    self.x_taint[A0] = self.x_t(A0);
                }
                Ok(dst)
            }
            "memset" => {
                let (dst, value, len) = (self.arg(0), self.arg(1), self.arg(2));
                let label = self.x_t(A0 + 1) | producer;
                self.fill(dst, value as u8, len, label)?;
                Ok(dst)
            }
            "memcmp" => {
                let (a, b, len) = (self.arg(0), self.arg(1), self.arg(2));
                self.compare(a, b, len, false, producer)
            }
            "strlen" => {
                let at = self.arg(0);
                self.scan_length(at, producer)
            }
            "strcmp" => {
                let (a, b) = (self.arg(0), self.arg(1));
                self.compare(a, b, STRING_SCAN_LIMIT, true, producer)
            }
            "strncmp" => {
                let (a, b, len) = (self.arg(0), self.arg(1), self.arg(2));
                self.compare(a, b, len.max(1), true, producer)
            }
            "strcpy" => {
                let (dst, src) = (self.arg(0), self.arg(1));
                let len = self.scan_length(src, producer)? + 1;
                self.copy_between(dst, src, len, false, producer)?;
                Ok(dst)
            }
            "malloc" => {
                let pointer = self.heap_alloc(self.arg(0), producer)?;
                if self.taint {
                    self.x_taint[A0] = producer;
                }
                Ok(pointer)
            }
            "calloc" => {
                let pointer = self.heap_alloc(self.arg(0).wrapping_mul(self.arg(1)), producer)?;
                if self.taint {
                    self.x_taint[A0] = producer;
                }
                Ok(pointer)
            }
            "free" => {
                self.heap_free(self.arg(0))?;
                if self.taint {
                    self.x_taint[A0] = 0;
                }
                Ok(0)
            }
            "realloc" => {
                let (pointer, size) = (self.arg(0), self.arg(1));
                if pointer == 0 {
                    let fresh = self.heap_alloc(size, producer)?;
                    if self.taint {
                        self.x_taint[A0] = producer;
                    }
                    return Ok(fresh);
                }
                let (old_size, freed) = match self.heap_blocks.iter().find(|block| block.start == pointer)
                {
                    Some(block) => (block.size, block.freed),
                    None => {
                        return Err(Stop::kind(
                            "bad_free",
                            format!("realloc of an unknown pointer {pointer:#x}"),
                        ))
                    }
                };
                if size == 0 {
                    if !freed {
                        self.heap_free(pointer)?;
                    }
                    return Ok(0);
                }
                let new = self.heap_alloc(size, producer)?;
                if new == 0 {
                    return Ok(0);
                }
                if !freed {
                    self.copy_between(new, pointer, old_size.min(size), false, producer)?;
                    if let Some(block) = self
                        .heap_blocks
                        .iter_mut()
                        .find(|block| block.start == pointer)
                    {
                        block.freed = true;
                    }
                }
                if self.taint {
                    self.x_taint[A0] = producer;
                }
                Ok(new)
            }
            "strdup" => {
                let src = self.arg(0);
                let len = self.scan_length(src, producer)? + 1;
                let new = self.heap_alloc(len, producer)?;
                if new == 0 {
                    return Ok(0);
                }
                self.copy_between(new, src, len, false, producer)?;
                if self.taint {
                    self.x_taint[A0] = producer;
                }
                Ok(new)
            }
            _ => Ok(0),
        }
    }
}

fn normalize_symbol(name: &str) -> String {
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

fn rd(inst: u32) -> usize {
    ((inst >> 7) & 0x1f) as usize
}
fn rs1(inst: u32) -> usize {
    ((inst >> 15) & 0x1f) as usize
}
fn rs2(inst: u32) -> usize {
    ((inst >> 20) & 0x1f) as usize
}
fn rs3(inst: u32) -> usize {
    ((inst >> 27) & 0x1f) as usize
}
fn funct3(inst: u32) -> u32 {
    (inst >> 12) & 7
}
fn funct7(inst: u32) -> u32 {
    inst >> 25
}
fn opcode(inst: u32) -> u32 {
    inst & 0x7f
}

fn imm_i(inst: u32) -> u64 {
    sext((inst >> 20) as u64, 12)
}

fn imm_s(inst: u32) -> u64 {
    let imm = ((inst >> 25) << 5) | ((inst >> 7) & 0x1f);
    sext(imm as u64, 12)
}

fn imm_b(inst: u32) -> u64 {
    let imm = ((inst >> 31) << 12)
        | (((inst >> 7) & 1) << 11)
        | (((inst >> 25) & 0x3f) << 5)
        | (((inst >> 8) & 0xf) << 1);
    sext(imm as u64, 13)
}

fn imm_u(inst: u32) -> u64 {
    (inst & 0xffff_f000) as i32 as i64 as u64
}

fn imm_j(inst: u32) -> u64 {
    let imm = ((inst >> 31) << 20)
        | (((inst >> 12) & 0xff) << 12)
        | (((inst >> 20) & 1) << 11)
        | (((inst >> 21) & 0x3ff) << 1);
    sext(imm as u64, 21)
}

fn shamt(inst: u32, rv64: bool) -> u32 {
    if rv64 {
        (inst >> 20) & 0x3f
    } else {
        (inst >> 20) & 0x1f
    }
}

fn rvc_reg(slot: u32) -> usize {
    (8 + (slot & 7)) as usize
}

fn mulh_ss(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        ((a as i64 as i128).wrapping_mul(b as i64 as i128) >> 64) as u64
    } else {
        (((a as i32 as i64).wrapping_mul(b as i32 as i64) >> 32) as u32) as u64
    }
}

fn mulh_su(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        ((a as i64 as i128).wrapping_mul(b as u128 as i128) >> 64) as u64
    } else {
        (((a as i32 as i64).wrapping_mul(b as u32 as i64) >> 32) as u32) as u64
    }
}

fn mulh_uu(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        ((a as u128).wrapping_mul(b as u128) >> 64) as u64
    } else {
        (((a as u32 as u64).wrapping_mul(b as u32 as u64) >> 32) as u32) as u64
    }
}

fn div_signed(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        if b == 0 {
            u64::MAX
        } else if a == i64::MIN as u64 && b == (-1i64) as u64 {
            a
        } else {
            (a as i64).wrapping_div(b as i64) as u64
        }
    } else {
        let a = a as u32;
        let b = b as u32;
        if b == 0 {
            u32::MAX as u64
        } else if a == i32::MIN as u32 && b == (-1i32) as u32 {
            sign_extend_32(a as u64)
        } else {
            sign_extend_32((a as i32).wrapping_div(b as i32) as u32 as u64)
        }
    }
}

fn div_unsigned(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        if b == 0 {
            u64::MAX
        } else {
            a / b
        }
    } else {
        let a = a as u32;
        let b = b as u32;
        if b == 0 {
            u32::MAX as u64
        } else {
            (a / b) as u64
        }
    }
}

fn rem_signed(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        if b == 0 {
            a
        } else if a == i64::MIN as u64 && b == (-1i64) as u64 {
            0
        } else {
            (a as i64).wrapping_rem(b as i64) as u64
        }
    } else {
        let a32 = a as u32;
        let b32 = b as u32;
        if b32 == 0 {
            sign_extend_32(a32 as u64)
        } else if a32 == i32::MIN as u32 && b32 == (-1i32) as u32 {
            0
        } else {
            sign_extend_32((a32 as i32).wrapping_rem(b32 as i32) as u32 as u64)
        }
    }
}

fn rem_unsigned(a: u64, b: u64, rv64: bool) -> u64 {
    if rv64 {
        if b == 0 {
            a
        } else {
            a % b
        }
    } else {
        let a = a as u32;
        let b = b as u32;
        if b == 0 {
            a as u64
        } else {
            (a % b) as u64
        }
    }
}

fn fmin_s(a: f32, b: f32) -> f32 {
    if a.is_nan() {
        return if b.is_nan() { f32::from_bits(canonical_f32_nan()) } else { b };
    }
    if b.is_nan() {
        return a;
    }
    if a == 0.0 && b == 0.0 {
        if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else if a < b {
        a
    } else {
        b
    }
}

fn fmax_s(a: f32, b: f32) -> f32 {
    if a.is_nan() {
        return if b.is_nan() { f32::from_bits(canonical_f32_nan()) } else { b };
    }
    if b.is_nan() {
        return a;
    }
    if a == 0.0 && b == 0.0 {
        if a.is_sign_positive() && b.is_sign_positive() {
            0.0
        } else if a.is_sign_negative() && b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else if a > b {
        a
    } else {
        b
    }
}

fn fmin_d(a: f64, b: f64) -> f64 {
    if a.is_nan() {
        return if b.is_nan() { f64::from_bits(canonical_f64_nan()) } else { b };
    }
    if b.is_nan() {
        return a;
    }
    if a == 0.0 && b == 0.0 {
        if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else if a < b {
        a
    } else {
        b
    }
}

fn fmax_d(a: f64, b: f64) -> f64 {
    if a.is_nan() {
        return if b.is_nan() { f64::from_bits(canonical_f64_nan()) } else { b };
    }
    if b.is_nan() {
        return a;
    }
    if a == 0.0 && b == 0.0 {
        if a.is_sign_positive() && b.is_sign_positive() {
            0.0
        } else if a.is_sign_negative() && b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else if a > b {
        a
    } else {
        b
    }
}

fn fsgnj_s(a: u32, b: u32, mode: u32) -> u32 {
    let mag = a & 0x7fff_ffff;
    let sa = a >> 31;
    let sb = b >> 31;
    let sign = match mode {
        0 => sb,
        1 => sb ^ 1,
        _ => sa ^ sb,
    };
    mag | (sign << 31)
}

fn fsgnj_d(a: u64, b: u64, mode: u32) -> u64 {
    let mag = a & 0x7fff_ffff_ffff_ffff;
    let sa = a >> 63;
    let sb = b >> 63;
    let sign = match mode {
        0 => sb,
        1 => sb ^ 1,
        _ => sa ^ sb,
    };
    mag | (sign << 63)
}

fn fcvt_to_int_s(value: f32, unsigned: bool, wide: bool) -> u64 {
    if value.is_nan() {
        return if unsigned { 0 } else { 0 };
    }
    if wide {
        if unsigned {
            if value >= u64::MAX as f32 {
                u64::MAX
            } else if value <= 0.0 {
                0
            } else {
                value as u64
            }
        } else if value >= i64::MAX as f32 {
            i64::MAX as u64
        } else if value <= i64::MIN as f32 {
            i64::MIN as u64
        } else {
            value as i64 as u64
        }
    } else if unsigned {
        let v = if value >= u32::MAX as f32 {
            u32::MAX
        } else if value <= 0.0 {
            0
        } else {
            value as u32
        };
        v as u64
    } else {
        let v = if value >= i32::MAX as f32 {
            i32::MAX
        } else if value <= i32::MIN as f32 {
            i32::MIN
        } else {
            value as i32
        };
        v as u32 as i32 as i64 as u64
    }
}

fn fcvt_to_int_d(value: f64, unsigned: bool, wide: bool) -> u64 {
    if value.is_nan() {
        return 0;
    }
    if wide {
        if unsigned {
            if value >= u64::MAX as f64 {
                u64::MAX
            } else if value <= 0.0 {
                0
            } else {
                value as u64
            }
        } else if value >= i64::MAX as f64 {
            i64::MAX as u64
        } else if value <= i64::MIN as f64 {
            i64::MIN as u64
        } else {
            value as i64 as u64
        }
    } else if unsigned {
        let v = if value >= u32::MAX as f64 {
            u32::MAX
        } else if value <= 0.0 {
            0
        } else {
            value as u32
        };
        v as u64
    } else {
        let v = if value >= i32::MAX as f64 {
            i32::MAX
        } else if value <= i32::MIN as f64 {
            i32::MIN
        } else {
            value as i32
        };
        v as u32 as i32 as i64 as u64
    }
}

impl Machine {
    fn execute(&mut self, inst: u32, pc: u64, len: u64) -> Result<(), Stop> {
        let op = opcode(inst);
        let next = self.mask_pc(pc.wrapping_add(len));
        match op {
            0x37 => {
                // lui
                self.set_x(rd(inst), imm_u(inst), 0);
                self.pc = next;
            }
            0x17 => {
                // auipc
                self.set_x(rd(inst), self.mask_x(pc.wrapping_add(imm_u(inst))), 0);
                self.pc = next;
            }
            0x6f => {
                // jal — RISC-V has no delay slot; the instruction after jal
                // runs only if the callee returns to it.
                let dest = self.mask_pc(pc.wrapping_add(imm_j(inst)));
                if rd(inst) != X0 {
                    self.set_x(rd(inst), next, 0);
                }
                self.transfer(dest, rd(inst) == RA, false)?;
            }
            0x67 => {
                // jalr — no delay slot; LSB of the target is cleared
                let off = imm_i(inst);
                let dest = self.x(rs1(inst)).wrapping_add(off);
                let is_call = rd(inst) == RA;
                let is_ret = rd(inst) == X0 && rs1(inst) == RA;
                if rd(inst) != X0 {
                    self.set_x(rd(inst), next, 0);
                }
                self.transfer(dest, is_call, is_ret)?;
            }
            0x63 => {
                let a = self.x(rs1(inst));
                let b = self.x(rs2(inst));
                let taken = match funct3(inst) {
                    0 => a == b,
                    1 => a != b,
                    4 => self.as_signed(a) < self.as_signed(b),
                    5 => self.as_signed(a) >= self.as_signed(b),
                    6 => a < b,
                    7 => a >= b,
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("branch funct3={other} at {pc:#x}"),
                        ))
                    }
                };
                if taken {
                    self.pc = self.mask_pc(pc.wrapping_add(imm_b(inst)));
                } else {
                    self.pc = next;
                }
            }
            0x03 => {
                let addr = self.x(rs1(inst)).wrapping_add(imm_i(inst));
                let addr_t = self.x_t(rs1(inst));
                let (bits, mem_t, size, signed) = match funct3(inst) {
                    0 => {
                        let (b, t) = self.read_u(addr, 1)?;
                        (sext(b, 8), t, 1, true)
                    }
                    1 => {
                        let (b, t) = self.read_u(addr, 2)?;
                        (sext(b, 16), t, 2, true)
                    }
                    2 => {
                        let (b, t) = self.read_u(addr, 4)?;
                        (sign_extend_32(b), t, 4, true)
                    }
                    3 => {
                        if !self.is_rv64 {
                            return Err(Stop::kind("unsupported", format!("ld on RV32 at {pc:#x}")));
                        }
                        let (b, t) = self.read_u(addr, 8)?;
                        (b, t, 8, false)
                    }
                    4 => {
                        let (b, t) = self.read_u(addr, 1)?;
                        (b, t, 1, false)
                    }
                    5 => {
                        let (b, t) = self.read_u(addr, 2)?;
                        (b, t, 2, false)
                    }
                    6 => {
                        let (b, t) = self.read_u(addr, 4)?;
                        (b, t, 4, false)
                    }
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("load funct3={other} at {pc:#x}"),
                        ))
                    }
                };
                let _ = (size, signed);
                self.set_x(rd(inst), bits, addr_t | mem_t);
                self.pc = next;
            }
            0x23 => {
                let addr = self.x(rs1(inst)).wrapping_add(imm_s(inst));
                let value = self.x(rs2(inst));
                let taint = self.x_t(rs2(inst)) | self.x_t(rs1(inst));
                match funct3(inst) {
                    0 => self.write_u(addr, 1, value, taint)?,
                    1 => self.write_u(addr, 2, value, taint)?,
                    2 => self.write_u(addr, 4, value, taint)?,
                    3 => {
                        if !self.is_rv64 {
                            return Err(Stop::kind("unsupported", format!("sd on RV32 at {pc:#x}")));
                        }
                        self.write_u(addr, 8, value, taint)?;
                    }
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("store funct3={other} at {pc:#x}"),
                        ))
                    }
                }
                self.pc = next;
            }
            0x13 => {
                let a = self.x(rs1(inst));
                let imm = imm_i(inst);
                let t = self.x_t(rs1(inst));
                let f3 = funct3(inst);
                let result = match f3 {
                    0 => a.wrapping_add(imm),
                    2 => {
                        if self.as_signed(a) < (imm as i64) {
                            1
                        } else {
                            0
                        }
                    }
                    3 => {
                        if a < imm {
                            1
                        } else {
                            0
                        }
                    }
                    4 => a ^ imm,
                    6 => a | imm,
                    7 => a & imm,
                    1 => {
                        let sh = shamt(inst, self.is_rv64);
                        a << sh
                    }
                    5 => {
                        let sh = shamt(inst, self.is_rv64);
                        if funct7(inst) & 0x40 != 0 {
                            (self.as_signed(a) >> sh) as u64
                        } else {
                            a >> sh
                        }
                    }
                    _ => unreachable!(),
                };
                self.set_x(rd(inst), result, t);
                self.pc = next;
            }
            0x33 => {
                let a = self.x(rs1(inst));
                let b = self.x(rs2(inst));
                let t = self.x_t(rs1(inst)) | self.x_t(rs2(inst));
                let f3 = funct3(inst);
                let f7 = funct7(inst);
                let result = if f7 == 1 {
                    match f3 {
                        0 => a.wrapping_mul(b),
                        1 => mulh_ss(a, b, self.is_rv64),
                        2 => mulh_su(a, b, self.is_rv64),
                        3 => mulh_uu(a, b, self.is_rv64),
                        4 => div_signed(a, b, self.is_rv64),
                        5 => div_unsigned(a, b, self.is_rv64),
                        6 => rem_signed(a, b, self.is_rv64),
                        7 => rem_unsigned(a, b, self.is_rv64),
                        _ => unreachable!(),
                    }
                } else {
                    match (f3, f7) {
                        (0, 0) => a.wrapping_add(b),
                        (0, 0x20) => a.wrapping_sub(b),
                        (1, 0) => a << (b & self.shift_mask()),
                        (2, 0) => {
                            if self.as_signed(a) < self.as_signed(b) {
                                1
                            } else {
                                0
                            }
                        }
                        (3, 0) => {
                            if a < b {
                                1
                            } else {
                                0
                            }
                        }
                        (4, 0) => a ^ b,
                        (5, 0) => a >> (b & self.shift_mask()),
                        (5, 0x20) => (self.as_signed(a) >> (b & self.shift_mask())) as u64,
                        (6, 0) => a | b,
                        (7, 0) => a & b,
                        _ => {
                            return Err(Stop::kind(
                                "unsupported",
                                format!("op funct3={f3} funct7={f7:#x} at {pc:#x}"),
                            ))
                        }
                    }
                };
                self.set_x(rd(inst), result, t);
                self.pc = next;
            }
            0x1b => {
                if !self.is_rv64 {
                    return Err(Stop::kind("unsupported", format!("OP-IMM-32 on RV32 at {pc:#x}")));
                }
                let a = self.x(rs1(inst)) as u32;
                let t = self.x_t(rs1(inst));
                let f3 = funct3(inst);
                let result = match f3 {
                    0 => sign_extend_32(a.wrapping_add(imm_i(inst) as u32) as u64),
                    1 => {
                        let sh = (inst >> 20) & 0x1f;
                        sign_extend_32((a << sh) as u64)
                    }
                    5 => {
                        let sh = (inst >> 20) & 0x1f;
                        if funct7(inst) & 0x40 != 0 {
                            sign_extend_32(((a as i32) >> sh) as u32 as u64)
                        } else {
                            sign_extend_32((a >> sh) as u64)
                        }
                    }
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("op-imm-32 funct3={other} at {pc:#x}"),
                        ))
                    }
                };
                self.set_x(rd(inst), result, t);
                self.pc = next;
            }
            0x3b => {
                if !self.is_rv64 {
                    return Err(Stop::kind("unsupported", format!("OP-32 on RV32 at {pc:#x}")));
                }
                let a = self.x(rs1(inst)) as u32;
                let b = self.x(rs2(inst)) as u32;
                let t = self.x_t(rs1(inst)) | self.x_t(rs2(inst));
                let f3 = funct3(inst);
                let f7 = funct7(inst);
                let result = if f7 == 1 {
                    match f3 {
                        0 => sign_extend_32(a.wrapping_mul(b) as u64),
                        4 => {
                            if b == 0 {
                                sign_extend_32(u32::MAX as u64)
                            } else if a == i32::MIN as u32 && b == (-1i32) as u32 {
                                sign_extend_32(a as u64)
                            } else {
                                sign_extend_32((a as i32).wrapping_div(b as i32) as u32 as u64)
                            }
                        }
                        5 => {
                            if b == 0 {
                                sign_extend_32(u32::MAX as u64)
                            } else {
                                sign_extend_32((a / b) as u64)
                            }
                        }
                        6 => {
                            if b == 0 {
                                sign_extend_32(a as u64)
                            } else if a == i32::MIN as u32 && b == (-1i32) as u32 {
                                0
                            } else {
                                sign_extend_32((a as i32).wrapping_rem(b as i32) as u32 as u64)
                            }
                        }
                        7 => {
                            if b == 0 {
                                sign_extend_32(a as u64)
                            } else {
                                sign_extend_32((a % b) as u64)
                            }
                        }
                        other => {
                            return Err(Stop::kind(
                                "unsupported",
                                format!("mulw/divw funct3={other} at {pc:#x}"),
                            ))
                        }
                    }
                } else {
                    match (f3, f7) {
                        (0, 0) => sign_extend_32(a.wrapping_add(b) as u64),
                        (0, 0x20) => sign_extend_32(a.wrapping_sub(b) as u64),
                        (1, 0) => sign_extend_32((a << (b & 31)) as u64),
                        (5, 0) => sign_extend_32((a >> (b & 31)) as u64),
                        (5, 0x20) => sign_extend_32(((a as i32) >> (b & 31)) as u32 as u64),
                        _ => {
                            return Err(Stop::kind(
                                "unsupported",
                                format!("op-32 funct3={f3} funct7={f7:#x} at {pc:#x}"),
                            ))
                        }
                    }
                };
                self.set_x(rd(inst), result, t);
                self.pc = next;
            }
            0x07 => {
                let addr = self.x(rs1(inst)).wrapping_add(imm_i(inst));
                let t = self.x_t(rs1(inst));
                match funct3(inst) {
                    2 => {
                        let (bits, mt) = self.read_u(addr, 4)?;
                        self.set_f(rd(inst), box_f32(bits as u32), t | mt);
                    }
                    3 => {
                        let (bits, mt) = self.read_u(addr, 8)?;
                        self.set_f(rd(inst), bits, t | mt);
                    }
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("fp load funct3={other} at {pc:#x}"),
                        ))
                    }
                }
                self.pc = next;
            }
            0x27 => {
                let addr = self.x(rs1(inst)).wrapping_add(imm_s(inst));
                let t = self.f_taint[rs2(inst)] | self.x_t(rs1(inst));
                match funct3(inst) {
                    2 => self.write_u(addr, 4, self.f[rs2(inst)], t)?,
                    3 => self.write_u(addr, 8, self.f[rs2(inst)], t)?,
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("fp store funct3={other} at {pc:#x}"),
                        ))
                    }
                }
                self.pc = next;
            }
            0x43 | 0x47 | 0x4b | 0x4f => {
                self.exec_fmadd(inst, pc)?;
                self.pc = next;
            }
            0x53 => {
                self.exec_op_fp(inst, pc)?;
                self.pc = next;
            }
            0x0f => {
                // fence / fence.i: no-op
                self.pc = next;
            }
            0x73 => {
                let csr_imm = inst >> 20;
                match (funct3(inst), csr_imm) {
                    (0, 0) => {
                        return Err(Stop::kind("ecall", format!("ecall at {pc:#x}")));
                    }
                    (0, 1) => {
                        return Err(Stop::kind("ebreak", format!("ebreak at {pc:#x}")));
                    }
                    (0, 0x302 | 0x102) => {
                        // mret / sret: leave the frame
                        return Err(Stop::kind(
                            "unsupported",
                            format!("xret at {pc:#x} leaves the emulated frame"),
                        ));
                    }
                    _ => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("csr instruction {inst:#010x} at {pc:#x}"),
                        ));
                    }
                }
            }
            other => {
                return Err(Stop::kind(
                    "unsupported",
                    format!("opcode {other:#x} at {pc:#x} ({inst:#010x})"),
                ));
            }
        }
        Ok(())
    }

    fn exec_fmadd(&mut self, inst: u32, pc: u64) -> Result<(), Stop> {
        let fmt = (inst >> 25) & 3;
        let t = self.f_taint[rs1(inst)] | self.f_taint[rs2(inst)] | self.f_taint[rs3(inst)];
        let op = opcode(inst);
        if fmt == 0 {
            let a = unbox_f32(self.f[rs1(inst)]);
            let b = unbox_f32(self.f[rs2(inst)]);
            let c = unbox_f32(self.f[rs3(inst)]);
            let prod = a * b;
            let value = match op {
                0x43 => prod + c,
                0x47 => prod - c,
                0x4b => -prod + c,
                0x4f => -prod - c,
                _ => {
                    return Err(Stop::kind(
                        "unsupported",
                        format!("fmadd opcode {op:#x} at {pc:#x}"),
                    ))
                }
            };
            self.set_f(rd(inst), f32_to_boxed(value), t);
        } else if fmt == 1 {
            let a = f64::from_bits(self.f[rs1(inst)]);
            let b = f64::from_bits(self.f[rs2(inst)]);
            let c = f64::from_bits(self.f[rs3(inst)]);
            let prod = a * b;
            let value = match op {
                0x43 => prod + c,
                0x47 => prod - c,
                0x4b => -prod + c,
                0x4f => -prod - c,
                _ => {
                    return Err(Stop::kind(
                        "unsupported",
                        format!("fmadd opcode {op:#x} at {pc:#x}"),
                    ))
                }
            };
            self.set_f(rd(inst), f64_bits(value), t);
        } else {
            return Err(Stop::kind(
                "unsupported",
                format!("fmadd fmt={fmt} at {pc:#x}"),
            ));
        }
        Ok(())
    }

    fn exec_op_fp(&mut self, inst: u32, pc: u64) -> Result<(), Stop> {
        let f5 = inst >> 27;
        let fmt = (inst >> 25) & 3;
        let f3 = funct3(inst);
        let rs2v = rs2(inst);
        let t12 = self.f_taint[rs1(inst)] | self.f_taint[rs2v];
        let t1 = self.f_taint[rs1(inst)];
        match (f5, fmt) {
            (0x00, 0) | (0x01, 0) | (0x02, 0) | (0x03, 0) => {
                let a = unbox_f32(self.f[rs1(inst)]);
                let b = unbox_f32(self.f[rs2v]);
                let value = match f5 {
                    0x00 => a + b,
                    0x01 => a - b,
                    0x02 => a * b,
                    0x03 => a / b,
                    _ => unreachable!(),
                };
                self.set_f(rd(inst), f32_to_boxed(value), t12);
            }
            (0x00, 1) | (0x01, 1) | (0x02, 1) | (0x03, 1) => {
                let a = f64::from_bits(self.f[rs1(inst)]);
                let b = f64::from_bits(self.f[rs2v]);
                let value = match f5 {
                    0x00 => a + b,
                    0x01 => a - b,
                    0x02 => a * b,
                    0x03 => a / b,
                    _ => unreachable!(),
                };
                self.set_f(rd(inst), f64_bits(value), t12);
            }
            (0x0b, 0) => {
                let a = unbox_f32(self.f[rs1(inst)]);
                let value = if a < 0.0 { f32::from_bits(canonical_f32_nan()) } else { a.sqrt() };
                self.set_f(rd(inst), f32_to_boxed(value), t1);
            }
            (0x0b, 1) => {
                let a = f64::from_bits(self.f[rs1(inst)]);
                let value = if a < 0.0 { f64::from_bits(canonical_f64_nan()) } else { a.sqrt() };
                self.set_f(rd(inst), f64_bits(value), t1);
            }
            (0x04, 0) => {
                let bits = fsgnj_s(unbox_f32(self.f[rs1(inst)]).to_bits(), unbox_f32(self.f[rs2v]).to_bits(), f3);
                self.set_f(rd(inst), box_f32(bits), t12);
            }
            (0x04, 1) => {
                let bits = fsgnj_d(self.f[rs1(inst)], self.f[rs2v], f3);
                self.set_f(rd(inst), bits, t12);
            }
            (0x05, 0) => {
                let a = unbox_f32(self.f[rs1(inst)]);
                let b = unbox_f32(self.f[rs2v]);
                let value = if f3 == 0 { fmin_s(a, b) } else { fmax_s(a, b) };
                self.set_f(rd(inst), f32_to_boxed(value), t12);
            }
            (0x05, 1) => {
                let a = f64::from_bits(self.f[rs1(inst)]);
                let b = f64::from_bits(self.f[rs2v]);
                let value = if f3 == 0 { fmin_d(a, b) } else { fmax_d(a, b) };
                self.set_f(rd(inst), f64_bits(value), t12);
            }
            (0x14, 0) => {
                let a = unbox_f32(self.f[rs1(inst)]);
                let b = unbox_f32(self.f[rs2v]);
                let bit = match f3 {
                    2 => a == b && !a.is_nan() && !b.is_nan(),
                    1 => a < b && !a.is_nan() && !b.is_nan(),
                    0 => a <= b && !a.is_nan() && !b.is_nan(),
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("fcmp.s funct3={other} at {pc:#x}"),
                        ))
                    }
                };
                self.set_x(rd(inst), bit as u64, t12);
            }
            (0x14, 1) => {
                let a = f64::from_bits(self.f[rs1(inst)]);
                let b = f64::from_bits(self.f[rs2v]);
                let bit = match f3 {
                    2 => a == b && !a.is_nan() && !b.is_nan(),
                    1 => a < b && !a.is_nan() && !b.is_nan(),
                    0 => a <= b && !a.is_nan() && !b.is_nan(),
                    other => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("fcmp.d funct3={other} at {pc:#x}"),
                        ))
                    }
                };
                self.set_x(rd(inst), bit as u64, t12);
            }
            (0x18, 0) => {
                let a = unbox_f32(self.f[rs1(inst)]);
                let unsigned = rs2v == 1 || rs2v == 3;
                let wide = rs2v >= 2;
                if wide && !self.is_rv64 {
                    return Err(Stop::kind("unsupported", format!("fcvt.l.s on RV32 at {pc:#x}")));
                }
                let bits = fcvt_to_int_s(a, unsigned, wide);
                self.set_x(rd(inst), bits, t1);
            }
            (0x18, 1) => {
                let a = f64::from_bits(self.f[rs1(inst)]);
                let unsigned = rs2v == 1 || rs2v == 3;
                let wide = rs2v >= 2;
                if wide && !self.is_rv64 {
                    return Err(Stop::kind("unsupported", format!("fcvt.l.d on RV32 at {pc:#x}")));
                }
                let bits = fcvt_to_int_d(a, unsigned, wide);
                self.set_x(rd(inst), bits, t1);
            }
            (0x1a, 0) => {
                let src = self.x(rs1(inst));
                let t = self.x_t(rs1(inst));
                let value = match rs2v {
                    0 => src as i32 as f32,
                    1 => src as u32 as f32,
                    2 => src as i64 as f32,
                    3 => src as f32,
                    _ => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("fcvt.s.rs2={rs2v} at {pc:#x}"),
                        ))
                    }
                };
                self.set_f(rd(inst), f32_to_boxed(value), t);
            }
            (0x1a, 1) => {
                let src = self.x(rs1(inst));
                let t = self.x_t(rs1(inst));
                let value = match rs2v {
                    0 => src as i32 as f64,
                    1 => src as u32 as f64,
                    2 => src as i64 as f64,
                    3 => src as u64 as f64,
                    _ => {
                        return Err(Stop::kind(
                            "unsupported",
                            format!("fcvt.d.rs2={rs2v} at {pc:#x}"),
                        ))
                    }
                };
                self.set_f(rd(inst), f64_bits(value), t);
            }
            (0x08, 0) => {
                // fcvt.s.d
                let a = f64::from_bits(self.f[rs1(inst)]);
                self.set_f(rd(inst), f32_to_boxed(a as f32), t1);
            }
            (0x08, 1) => {
                // fcvt.d.s
                let a = unbox_f32(self.f[rs1(inst)]);
                self.set_f(rd(inst), f64_bits(a as f64), t1);
            }
            (0x1c, 0) => {
                if f3 == 0 {
                    // fmv.x.w
                    let bits = self.f[rs1(inst)] as u32;
                    self.set_x(rd(inst), sign_extend_32(bits as u64), t1);
                } else {
                    return Err(Stop::kind(
                        "unsupported",
                        format!("fclass/fmv.x.w funct3={f3} at {pc:#x}"),
                    ));
                }
            }
            (0x1c, 1) => {
                if !self.is_rv64 {
                    return Err(Stop::kind("unsupported", format!("fmv.x.d on RV32 at {pc:#x}")));
                }
                self.set_x(rd(inst), self.f[rs1(inst)], t1);
            }
            (0x1e, 0) => {
                // fmv.w.x
                let bits = self.x(rs1(inst)) as u32;
                self.set_f(rd(inst), box_f32(bits), self.x_t(rs1(inst)));
            }
            (0x1e, 1) => {
                if !self.is_rv64 {
                    return Err(Stop::kind("unsupported", format!("fmv.d.x on RV32 at {pc:#x}")));
                }
                self.set_f(rd(inst), self.x(rs1(inst)), self.x_t(rs1(inst)));
            }
            _ => {
                return Err(Stop::kind(
                    "unsupported",
                    format!("op-fp funct5={f5:#x} fmt={fmt} at {pc:#x}"),
                ));
            }
        }
        Ok(())
    }

    fn execute_compressed(&mut self, half: u16, pc: u64) -> Result<(), Stop> {
        let inst = expand_compressed(half, self.is_rv64, pc)?;
        self.execute(inst, pc, 2)
    }
}

/// Expand one RVC halfword into the 32-bit instruction it denotes, or a
/// synthetic 32-bit form the executor already handles.
fn expand_compressed(half: u16, is_rv64: bool, pc: u64) -> Result<u32, Stop> {
    let op = half & 3;
    let f3 = (half >> 13) & 7;
    let unsupported = |why: String| Err(Stop::kind("unsupported", why));
    match op {
        0 => match f3 {
            0 => {
                // c.addi4spn
                let nzuimm = (((half >> 11) & 3) << 4)
                    | (((half >> 7) & 0xf) << 6)
                    | (((half >> 6) & 1) << 2)
                    | (((half >> 5) & 1) << 3);
                if nzuimm == 0 {
                    return unsupported(format!("reserved c.addi4spn at {pc:#x}"));
                }
                let rd = rvc_reg((half >> 2) as u32);
                Ok(encode_i(0x13, 0, rd, SP, nzuimm as i32))
            }
            1 => {
                // c.fld
                let rd = rvc_reg((half >> 2) as u32);
                let rs1 = rvc_reg((half >> 7) as u32);
                let uimm = (((half >> 10) & 7) << 3) | (((half >> 5) & 3) << 6);
                Ok(encode_i(0x07, 3, rd, rs1, uimm as i32))
            }
            2 => {
                // c.lw
                let rd = rvc_reg((half >> 2) as u32);
                let rs1 = rvc_reg((half >> 7) as u32);
                let uimm = (((half >> 10) & 7) << 3)
                    | (((half >> 6) & 1) << 2)
                    | (((half >> 5) & 1) << 6);
                Ok(encode_i(0x03, 2, rd, rs1, uimm as i32))
            }
            3 => {
                if is_rv64 {
                    // c.ld
                    let rd = rvc_reg((half >> 2) as u32);
                    let rs1 = rvc_reg((half >> 7) as u32);
                    let uimm = (((half >> 10) & 7) << 3) | (((half >> 5) & 3) << 6);
                    Ok(encode_i(0x03, 3, rd, rs1, uimm as i32))
                } else {
                    let rd = rvc_reg((half >> 2) as u32);
                    let rs1 = rvc_reg((half >> 7) as u32);
                    let uimm = (((half >> 10) & 7) << 3)
                        | (((half >> 6) & 1) << 2)
                        | (((half >> 5) & 1) << 6);
                    Ok(encode_i(0x07, 2, rd, rs1, uimm as i32))
                }
            }
            5 => {
                // c.fsd
                let rs2 = rvc_reg((half >> 2) as u32);
                let rs1 = rvc_reg((half >> 7) as u32);
                let uimm = (((half >> 10) & 7) << 3) | (((half >> 5) & 3) << 6);
                Ok(encode_s(0x27, 3, rs1, rs2, uimm as i32))
            }
            6 => {
                // c.sw
                let rs2 = rvc_reg((half >> 2) as u32);
                let rs1 = rvc_reg((half >> 7) as u32);
                let uimm = (((half >> 10) & 7) << 3)
                    | (((half >> 6) & 1) << 2)
                    | (((half >> 5) & 1) << 6);
                Ok(encode_s(0x23, 2, rs1, rs2, uimm as i32))
            }
            7 => {
                if is_rv64 {
                    let rs2 = rvc_reg((half >> 2) as u32);
                    let rs1 = rvc_reg((half >> 7) as u32);
                    let uimm = (((half >> 10) & 7) << 3) | (((half >> 5) & 3) << 6);
                    Ok(encode_s(0x23, 3, rs1, rs2, uimm as i32))
                } else {
                    let rs2 = rvc_reg((half >> 2) as u32);
                    let rs1 = rvc_reg((half >> 7) as u32);
                    let uimm = (((half >> 10) & 7) << 3)
                        | (((half >> 6) & 1) << 2)
                        | (((half >> 5) & 1) << 6);
                    Ok(encode_s(0x27, 2, rs1, rs2, uimm as i32))
                }
            }
            other => unsupported(format!("compressed quadrant 0 funct3={other} at {pc:#x}")),
        },
        1 => match f3 {
            0 => {
                // c.addi / c.nop
                let rd = ((half >> 7) & 0x1f) as usize;
                let imm = sext(((((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f)) as u64, 6) as i32;
                Ok(encode_i(0x13, 0, rd, rd, imm))
            }
            1 => {
                if is_rv64 {
                    // c.addiw
                    let rd = ((half >> 7) & 0x1f) as usize;
                    if rd == 0 {
                        return unsupported(format!("reserved c.addiw x0 at {pc:#x}"));
                    }
                    let imm = sext(((((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f)) as u64, 6) as i32;
                    Ok(encode_i(0x1b, 0, rd, rd, imm))
                } else {
                    // c.jal
                    let imm = c_j_imm(half);
                    Ok(encode_j(1, imm))
                }
            }
            2 => {
                // c.li
                let rd = ((half >> 7) & 0x1f) as usize;
                let imm = sext(((((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f)) as u64, 6) as i32;
                Ok(encode_i(0x13, 0, rd, 0, imm))
            }
            3 => {
                let rd = ((half >> 7) & 0x1f) as usize;
                if rd == 2 {
                    // c.addi16sp
                    let imm = sext(
                        (((((half >> 12) & 1) as u64) << 9)
                            | ((((half >> 6) & 1) as u64) << 4)
                            | ((((half >> 5) & 1) as u64) << 6)
                            | ((((half >> 3) & 3) as u64) << 7)
                            | ((((half >> 2) & 1) as u64) << 5)) as u64,
                        10,
                    ) as i32;
                    if imm == 0 {
                        return unsupported(format!("reserved c.addi16sp at {pc:#x}"));
                    }
                    Ok(encode_i(0x13, 0, SP, SP, imm))
                } else {
                    // c.lui
                    if rd == 0 {
                        return unsupported(format!("reserved c.lui x0 at {pc:#x}"));
                    }
                    let imm = sext(((((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f)) as u64, 6) as i32;
                    if imm == 0 {
                        return unsupported(format!("reserved c.lui imm=0 at {pc:#x}"));
                    }
                    Ok(encode_u(0x37, rd, imm << 12))
                }
            }
            4 => {
                let rd = rvc_reg((half >> 7) as u32);
                let f2 = (half >> 10) & 3;
                match f2 {
                    0 | 1 => {
                        // c.srli / c.srai
                        let shamt = (((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f);
                        if !is_rv64 && shamt & 0x20 != 0 {
                            return unsupported(format!("c.srli shamt[5] on RV32 at {pc:#x}"));
                        }
                        let arith = if f2 == 1 { 0x20 } else { 0 };
                        Ok(encode_i(0x13, 5, rd, rd, ((arith << 5) | shamt) as i32))
                    }
                    2 => {
                        // c.andi
                        let imm = sext(((((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f)) as u64, 6) as i32;
                        Ok(encode_i(0x13, 7, rd, rd, imm))
                    }
                    3 => {
                        let rs2 = rvc_reg((half >> 2) as u32);
                        let bit12 = (half >> 12) & 1;
                        let f2b = (half >> 5) & 3;
                        if bit12 == 0 {
                            let (f3, f7) = match f2b {
                                0 => (0u32, 0x20u32), // sub
                                1 => (4, 0),          // xor
                                2 => (6, 0),          // or
                                3 => (7, 0),          // and
                                _ => unreachable!(),
                            };
                            Ok(encode_r(0x33, f3, f7, rd, rd, rs2))
                        } else if is_rv64 {
                            match f2b {
                                0 => Ok(encode_r(0x3b, 0, 0x20, rd, rd, rs2)), // c.subw
                                1 => Ok(encode_r(0x3b, 0, 0, rd, rd, rs2)),    // c.addw
                                _ => unsupported(format!("reserved c.alu at {pc:#x}")),
                            }
                        } else {
                            unsupported(format!("reserved c.alu at {pc:#x}"))
                        }
                    }
                    _ => unreachable!(),
                }
            }
            5 => {
                let imm = c_j_imm(half);
                Ok(encode_j(0, imm))
            }
            6 => {
                // c.beqz
                let rs1 = rvc_reg((half >> 7) as u32);
                let imm = c_b_imm(half);
                Ok(encode_b(0, rs1, 0, imm))
            }
            7 => {
                let rs1 = rvc_reg((half >> 7) as u32);
                let imm = c_b_imm(half);
                Ok(encode_b(1, rs1, 0, imm))
            }
            _ => unreachable!(),
        },
        2 => match f3 {
            0 => {
                // c.slli
                let rd = ((half >> 7) & 0x1f) as usize;
                let sh = (((half >> 12) & 1) << 5) | ((half >> 2) & 0x1f);
                if !is_rv64 && sh & 0x20 != 0 {
                    return unsupported(format!("c.slli shamt[5] on RV32 at {pc:#x}"));
                }
                Ok(encode_i(0x13, 1, rd, rd, sh as i32))
            }
            1 => {
                // c.fldsp
                let rd = ((half >> 7) & 0x1f) as usize;
                let uimm = (((half >> 12) & 1) << 5) | (((half >> 5) & 3) << 3) | (((half >> 2) & 7) << 6);
                Ok(encode_i(0x07, 3, rd, SP, uimm as i32))
            }
            2 => {
                // c.lwsp
                let rd = ((half >> 7) & 0x1f) as usize;
                if rd == 0 {
                    return unsupported(format!("reserved c.lwsp x0 at {pc:#x}"));
                }
                let uimm = (((half >> 12) & 1) << 5)
                    | (((half >> 4) & 7) << 2)
                    | (((half >> 2) & 3) << 6);
                Ok(encode_i(0x03, 2, rd, SP, uimm as i32))
            }
            3 => {
                if is_rv64 {
                    let rd = ((half >> 7) & 0x1f) as usize;
                    if rd == 0 {
                        return unsupported(format!("reserved c.ldsp x0 at {pc:#x}"));
                    }
                    let uimm = (((half >> 12) & 1) << 5)
                        | (((half >> 5) & 3) << 3)
                        | (((half >> 2) & 7) << 6);
                    Ok(encode_i(0x03, 3, rd, SP, uimm as i32))
                } else {
                    let rd = ((half >> 7) & 0x1f) as usize;
                    let uimm = (((half >> 12) & 1) << 5)
                        | (((half >> 4) & 7) << 2)
                        | (((half >> 2) & 3) << 6);
                    Ok(encode_i(0x07, 2, rd, SP, uimm as i32))
                }
            }
            4 => {
                let rs1 = ((half >> 7) & 0x1f) as usize;
                let rs2 = ((half >> 2) & 0x1f) as usize;
                let bit12 = (half >> 12) & 1;
                if bit12 == 0 {
                    if rs2 == 0 {
                        // c.jr
                        if rs1 == 0 {
                            return unsupported(format!("reserved c.jr x0 at {pc:#x}"));
                        }
                        Ok(encode_i(0x67, 0, 0, rs1, 0))
                    } else {
                        // c.mv
                        Ok(encode_r(0x33, 0, 0, rs1, 0, rs2))
                    }
                } else if rs1 == 0 && rs2 == 0 {
                    Ok(0x00100073) // ebreak
                } else if rs2 == 0 {
                    // c.jalr
                    Ok(encode_i(0x67, 0, RA, rs1, 0))
                } else {
                    // c.add
                    Ok(encode_r(0x33, 0, 0, rs1, rs1, rs2))
                }
            }
            5 => {
                let rs2 = ((half >> 2) & 0x1f) as usize;
                let uimm = (((half >> 10) & 7) << 3) | (((half >> 7) & 7) << 6);
                Ok(encode_s(0x27, 3, SP, rs2, uimm as i32))
            }
            6 => {
                // c.swsp
                let rs2 = ((half >> 2) & 0x1f) as usize;
                let uimm = (((half >> 9) & 0xf) << 2) | (((half >> 7) & 3) << 6);
                Ok(encode_s(0x23, 2, SP, rs2, uimm as i32))
            }
            7 => {
                if is_rv64 {
                    let rs2 = ((half >> 2) & 0x1f) as usize;
                    let uimm = (((half >> 10) & 7) << 3) | (((half >> 7) & 7) << 6);
                    Ok(encode_s(0x23, 3, SP, rs2, uimm as i32))
                } else {
                    let rs2 = ((half >> 2) & 0x1f) as usize;
                    let uimm = (((half >> 9) & 0xf) << 2) | (((half >> 7) & 3) << 6);
                    Ok(encode_s(0x27, 2, SP, rs2, uimm as i32))
                }
            }
            _ => unreachable!(),
        },
        _ => unsupported(format!("not a compressed opcode at {pc:#x}")),
    }
}

fn c_j_imm(half: u16) -> i32 {
    let imm = ((((half >> 12) & 1) as u32) << 11)
        | ((((half >> 11) & 1) as u32) << 4)
        | ((((half >> 9) & 3) as u32) << 8)
        | ((((half >> 8) & 1) as u32) << 10)
        | ((((half >> 7) & 1) as u32) << 6)
        | ((((half >> 6) & 1) as u32) << 7)
        | ((((half >> 3) & 7) as u32) << 1)
        | ((((half >> 2) & 1) as u32) << 5);
    sext(imm as u64, 12) as i32
}

fn c_b_imm(half: u16) -> i32 {
    let imm = ((((half >> 12) & 1) as u32) << 8)
        | ((((half >> 10) & 3) as u32) << 3)
        | ((((half >> 5) & 3) as u32) << 6)
        | ((((half >> 3) & 3) as u32) << 1)
        | ((((half >> 2) & 1) as u32) << 5);
    sext(imm as u64, 9) as i32
}

fn encode_r(opcode: u32, f3: u32, f7: u32, rd: usize, rs1: usize, rs2: usize) -> u32 {
    opcode | ((rd as u32) << 7) | (f3 << 12) | ((rs1 as u32) << 15) | ((rs2 as u32) << 20) | (f7 << 25)
}

fn encode_i(opcode: u32, f3: u32, rd: usize, rs1: usize, imm: i32) -> u32 {
    opcode | ((rd as u32) << 7) | (f3 << 12) | ((rs1 as u32) << 15) | ((imm as u32) << 20)
}

fn encode_s(opcode: u32, f3: u32, rs1: usize, rs2: usize, imm: i32) -> u32 {
    let imm = imm as u32;
    opcode
        | ((imm & 0x1f) << 7)
        | (f3 << 12)
        | ((rs1 as u32) << 15)
        | ((rs2 as u32) << 20)
        | ((imm >> 5) << 25)
}

fn encode_b(f3: u32, rs1: usize, rs2: usize, imm: i32) -> u32 {
    let imm = imm as u32;
    0x63 | (((imm >> 11) & 1) << 7)
        | (((imm >> 1) & 0xf) << 8)
        | (f3 << 12)
        | ((rs1 as u32) << 15)
        | ((rs2 as u32) << 20)
        | (((imm >> 5) & 0x3f) << 25)
        | (((imm >> 12) & 1) << 31)
}

fn encode_u(opcode: u32, rd: usize, imm: i32) -> u32 {
    opcode | ((rd as u32) << 7) | (imm as u32 & 0xffff_f000)
}

fn encode_j(rd: usize, imm: i32) -> u32 {
    let imm = imm as u32;
    0x6f | ((rd as u32) << 7)
        | (((imm >> 12) & 0xff) << 12)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 1) & 0x3ff) << 21)
        | (((imm >> 20) & 1) << 31)
}

fn run_loop(m: &mut Machine) -> Stop {
    loop {
        if m.executed >= m.max_instructions {
            return Stop::kind(
                "instruction_limit",
                format!("stopped at the instruction limit {}", m.max_instructions),
            );
        }
        m.steps_to_check = m.steps_to_check.saturating_sub(1);
        if m.steps_to_check == 0 {
            m.steps_to_check = WALL_CHECK_STEPS;
            if Instant::now() >= m.deadline {
                return Stop::kind(
                    "wall_clock",
                    format!("stopped at the wall-clock limit {} ms", m.wall_ms),
                );
            }
        }
        let pc = m.mask_pc(m.pc);
        if pc == m.sentinel() {
            return Stop::returned(m.x(A0));
        }
        if let Some((address, hits)) = m.until {
            if pc == address {
                m.until_hits += 1;
                if m.until_hits >= hits {
                    return Stop {
                        kind: "until",
                        detail: format!("stopped at {address:#x} after {hits} hits"),
                        returned: None,
                    };
                }
            }
        }
        if let Some(name) = m.lookup_import(pc) {
            if m.builtin_stubs && Machine::is_builtin(&name) && !m.mem.mapped(pc) {
                if let Err(stop) = m.handle_import(pc, &name) {
                    return stop;
                }
                continue;
            }
        }
        let half = match m.fetch_half(pc) {
            Ok(h) => h,
            Err(stop) => return stop,
        };
        // A compressed instruction is 16 bits; anything else is a 32-bit word.
        let compressed = half & 3 != 3;
        let word = if compressed {
            0u32
        } else {
            match m.fetch_word(pc) {
                Ok(word) => word,
                Err(stop) => return stop,
            }
        };
        // A certificate run records each instruction's before-state, the
        // effect, and the after-state, so a claim can be checked against the
        // step it describes.
        let recording = m.step_budget > 0;
        let before = recording.then(|| {
            // Anything logged before this instruction is setup, not effect.
            m.mem.take_recent();
            cert_multi::pack_riscv_regs(&m.x, &m.f)
        });
        let calls_before = m.calls.len();
        m.executed += 1;
        let result = if compressed {
            m.execute_compressed(half, pc)
        } else {
            m.execute(word, pc, 4)
        };
        if let Some(before_regs) = before {
            let bytes: Vec<u8> = if compressed {
                if m.little { half.to_le_bytes().to_vec() } else { half.to_be_bytes().to_vec() }
            } else if m.little {
                word.to_le_bytes().to_vec()
            } else {
                word.to_be_bytes().to_vec()
            };
            let (reads, writes, dropped) = m.mem.take_recent();
            let step = cert_multi::certificate_step_flow(
                pc,
                &bytes,
                before_regs,
                cert_multi::pack_riscv_regs(&m.x, &m.f),
                0,
                0,
                coalesce_bytes(&writes),
                m.mask_pc(m.pc),
                m.calls.get(calls_before).map(|call| call.1),
                coalesce_bytes(&reads),
                dropped,
            );
            if m.trace.len() < m.step_budget {
                m.trace.push(step);
            } else {
                m.trace_truncated = true;
            }
        }
        if let Err(stop) = result {
            return stop;
        }
    }
}

fn bases(is_rv64: bool) -> (u64, u64, u64, u64) {
    if is_rv64 {
        (ARGS_BASE, HEAP_BASE, STACK_BASE, IMPORT_BASE)
    } else {
        (ARGS_BASE_RV32, HEAP_BASE_RV32, STACK_BASE_RV32, IMPORT_BASE_RV32)
    }
}

fn args_from_split(args_int: &[u64], args_buf: &[(usize, Vec<u8>)]) -> Vec<ArgSpec> {
    let mut n = args_int.len();
    for (index, _) in args_buf {
        n = n.max(*index + 1);
    }
    let mut args = vec![ArgSpec::Int(0); n];
    for (index, value) in args_int.iter().enumerate() {
        args[index] = ArgSpec::Int(*value);
    }
    for (index, bytes) in args_buf {
        args[*index] = ArgSpec::Place(bytes.clone());
    }
    args
}

fn scalar_arg_bits(arg: &ArgSpec, placements: &BTreeMap<usize, u64>, index: usize) -> u64 {
    match arg {
        ArgSpec::Int(value) => *value,
        ArgSpec::Float { bits, single } => {
            if *single {
                *bits & 0xffff_ffff
            } else {
                *bits
            }
        }
        ArgSpec::Place(_) => placements.get(&index).copied().unwrap_or(0),
    }
}

fn stack_slot_bytes(value: u64, width: usize, little: bool) -> [u8; 8] {
    let mut out = [0u8; 8];
    if little {
        let raw = value.to_le_bytes();
        out[..width].copy_from_slice(&raw[..width]);
    } else if width == 4 {
        out[..4].copy_from_slice(&(value as u32).to_be_bytes());
    } else {
        out = value.to_be_bytes();
    }
    out
}

fn poke_mem(mem: &mut Memory, addr: u64, bytes: &[u8]) -> Result<(), String> {
    for (i, byte) in bytes.iter().enumerate() {
        let at = addr
            .checked_add(i as u64)
            .ok_or_else(|| "a stack argument leaves the address space".to_string())?;
        let region = mem
            .region_at_mut(at)
            .ok_or_else(|| format!("write of the unmapped address {at:#x}"))?;
        if !region.writable {
            return Err(format!(
                "write to the read-only address {at:#x} ({})",
                region.name
            ));
        }
        let index = region.index(at);
        region.data[index] = *byte;
    }
    Ok(())
}

fn apply_rv_overrides(
    m: &mut Machine,
    registers: &[(String, String)],
    is_rv64: bool,
) -> Result<(), String> {
    let arch = if is_rv64 {
        Arch::RiscV64
    } else {
        Arch::RiscV32
    };
    for (name, value) in registers {
        match parse_reg_override(arch, name, value)? {
            RegOverride::RvX(0, _) => {}
            RegOverride::RvX(index, bits) => {
                m.x[index as usize] = m.mask_x(bits);
            }
            RegOverride::RvF(index, bits) => {
                m.f[index as usize] = bits;
            }
            _ => {
                return Err(format!("{name} is not a register on {}", arch.name()));
            }
        }
    }
    Ok(())
}

/// Integer-only wrapper: each `args_int` slot is [`ArgSpec::Int`], each
/// buffer is [`ArgSpec::Place`]. Hard-float ABI. No register overrides.
pub(crate) fn emulate_ints(
    segs: &[(u64, Vec<u8>, bool)],
    symbols: &BTreeMap<String, u64>,
    got: &BTreeMap<u64, String>,
    entry: u64,
    is_rv64: bool,
    little_endian: bool,
    args_int: &[u64],
    args_buf: &[(usize, Vec<u8>)],
    max_instructions: u64,
    max_depth: u32,
    max_written: u64,
    heap: u64,
    stack: u64,
    wall_ms: u64,
    until: Option<(u64, u32)>,
    taint: bool,
    builtin_stubs: bool,
) -> Result<RvOutcome, String> {
    emulate(
        segs,
        symbols,
        got,
        entry,
        is_rv64,
        little_endian,
        &args_from_split(args_int, args_buf),
        false,
        &[],
        max_instructions,
        max_depth,
        max_written,
        heap,
        stack,
        wall_ms,
        until,
        taint,
        builtin_stubs,
        0,
    )
}

/// Run one RISC-V function of a mapped image with arguments, stubs, taint
/// and limits. Every value is the result of this model, not of the host.
/// Floating arguments follow lp64d/ilp32d (`fa0`..`fa7`) unless `soft_float`
/// is set, in which case they occupy `a0`..`a7` like integers.
pub(crate) fn emulate(
    segs: &[(u64, Vec<u8>, bool)],
    symbols: &BTreeMap<String, u64>,
    got: &BTreeMap<u64, String>,
    entry: u64,
    is_rv64: bool,
    little_endian: bool,
    args: &[ArgSpec],
    soft_float: bool,
    registers: &[(String, String)],
    max_instructions: u64,
    max_depth: u32,
    max_written: u64,
    heap: u64,
    stack: u64,
    wall_ms: u64,
    until: Option<(u64, u32)>,
    taint: bool,
    builtin_stubs: bool,
    step_budget: usize,
) -> Result<RvOutcome, String> {
    let max_instructions = if max_instructions == 0 {
        1_000_000
    } else {
        max_instructions
    };
    let max_depth = if max_depth == 0 { 16 } else { max_depth };
    let max_written = if max_written == 0 { 4 << 20 } else { max_written };
    let heap = if heap == 0 { 16 << 20 } else { heap };
    let stack = if stack == 0 { 1 << 20 } else { stack };
    let wall_ms = if wall_ms == 0 { 10_000 } else { wall_ms };
    let (args_base, heap_base, stack_base, import_base) = bases(is_rv64);

    let mut mem = Memory::new(max_written);
    for (index, (vaddr, data, writable)) in segs.iter().enumerate() {
        mem.add(
            &format!("image segment {index}"),
            *vaddr,
            data.clone(),
            *writable,
        )?;
    }
    mem.add("stack", stack_base, vec![0u8; stack as usize], true)?;
    mem.add("heap", heap_base, vec![0u8; heap as usize], true)?;

    let mut placements: BTreeMap<usize, u64> = BTreeMap::new();
    let mut cursor = args_base;
    let mut region_bytes: Vec<(u64, Vec<u8>)> = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if let ArgSpec::Place(bytes) = arg {
            let at = cursor;
            placements.insert(index, at);
            region_bytes.push((at, bytes.clone()));
            cursor = (at + bytes.len() as u64 + 15) & !15;
        }
    }
    if !region_bytes.is_empty() {
        let span = (cursor - args_base) as usize;
        let mut data = vec![0u8; span.max(1)];
        for (at, bytes) in &region_bytes {
            let offset = (at - args_base) as usize;
            data[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        mem.add("argument buffers", args_base, data, true)?;
        if taint {
            for (index, arg) in args.iter().enumerate() {
                if let ArgSpec::Place(bytes) = arg {
                    if let Some(at) = placements.get(&index) {
                        mem.taint_span(*at, bytes.len() as u64, input_label(index));
                    }
                }
            }
        }
    }

    let mut imports: BTreeMap<u64, String> = BTreeMap::new();
    let mut got_loads: BTreeMap<u64, u64> = BTreeMap::new();
    let mut addr_names: BTreeMap<u64, String> = BTreeMap::new();
    for (name, addr) in symbols {
        addr_names.insert(*addr, name.clone());
        imports.insert(*addr, name.clone());
    }
    for (i, (slot, name)) in got.iter().enumerate() {
        let thunk = import_base + (i as u64) * 8;
        imports.insert(thunk, name.clone());
        imports.insert(*slot, name.clone());
        got_loads.insert(*slot, thunk);
        addr_names.insert(thunk, name.clone());
        addr_names.insert(*slot, name.clone());
    }

    let mut x = [0u64; 32];
    let mut x_taint = [0u64; 32];
    let mut f = [0u64; 32];
    let mut f_taint = [0u64; 32];
    x[RA] = if is_rv64 {
        RETURN_SENTINEL
    } else {
        RETURN_SENTINEL as u32 as u64
    };
    let mut sp = stack_base + stack;
    let classes: Vec<_> = args.iter().map(|a| a.class()).collect();
    let plan = plan_placements(CallingConv::RiscV, soft_float, &classes);
    let mut stack_vals: Vec<(usize, u64)> = Vec::new();
    for (index, (arg, place)) in args.iter().zip(plan.iter()).enumerate() {
        let value = scalar_arg_bits(arg, &placements, index);
        let label = match arg {
            ArgSpec::Int(_) | ArgSpec::Float { .. } if taint => input_label(index),
            _ => 0,
        };
        match *place {
            ArgPlacement::Gp(slot) if (slot as usize) < 8 => {
                let reg = A0 + slot as usize;
                x[reg] = if is_rv64 { value } else { value as u32 as u64 };
                x_taint[reg] = label;
            }
            ArgPlacement::Fp(slot) if (slot as usize) < 8 => {
                let reg = FA0 + slot as usize;
                f[reg] = match arg {
                    ArgSpec::Float { single: true, .. } => box_f32(value as u32),
                    _ => value,
                };
                f_taint[reg] = label;
            }
            ArgPlacement::Stack(_) => stack_vals.push((index, value)),
            _ => {}
        }
    }
    let width = if is_rv64 { 8usize } else { 4usize };
    if !stack_vals.is_empty() {
        let raw = (stack_vals.len() * width) as u64;
        let space = (raw + 15) & !15;
        sp = sp.wrapping_sub(space);
        for (i, (index, value)) in stack_vals.iter().enumerate() {
            let at = sp.wrapping_add((i * width) as u64);
            let bytes = stack_slot_bytes(*value, width, little_endian);
            poke_mem(&mut mem, at, &bytes[..width])?;
            if taint {
                let mask = match args.get(*index) {
                    Some(ArgSpec::Int(_)) | Some(ArgSpec::Float { .. }) => input_label(*index),
                    _ => 0,
                };
                mem.taint_span(at, width as u64, mask);
            }
        }
    }
    x[SP] = if is_rv64 { sp } else { sp as u32 as u64 };

    let mut m = Machine {
        mem,
        x,
        f,
        x_taint,
        f_taint,
        pc: if is_rv64 { entry } else { entry as u32 as u64 },
        is_rv64,
        little: little_endian,
        taint,
        builtin_stubs,
        depth: 0,
        max_depth,
        executed: 0,
        max_instructions,
        deadline: Instant::now() + Duration::from_millis(wall_ms),
        wall_ms,
        steps_to_check: WALL_CHECK_STEPS,
        until,
        until_hits: 0,
        calls: Vec::new(),
        heap_next: heap_base,
        heap_base,
        heap_limit: heap,
        heap_blocks: Vec::new(),
        imports,
        got_loads,
        symbols: addr_names,
        step_budget,
        trace: Vec::new(),
        trace_truncated: false,
    };
    // The setup placed the arguments and the stack; those writes are not an
    // instruction's effect, so each step's memory log starts empty.
    m.mem.take_recent();
    m.x[X0] = 0;
    apply_rv_overrides(&mut m, registers, is_rv64)?;
    m.x[X0] = 0;

    let stop = run_loop(&mut m);
    m.x[X0] = 0;
    let mut reg_taint = [0u64; 32];
    if taint {
        reg_taint.copy_from_slice(&m.x_taint);
        reg_taint[X0] = 0;
    }
    Ok(RvOutcome {
        stop_kind: stop.kind.to_string(),
        stop_detail: stop.detail,
        return_value: stop.returned,
        x: m.x,
        f: m.f,
        pc: m.pc,
        executed: m.executed,
        calls: m.calls,
        written: written_bytes(&m.mem, &m.mem.written_ranges()),
        written_ranges: m.mem.written_ranges(),
        reg_taint,
        mem_taint_runs: m.mem.mem_taint_runs(),
        steps: m.trace,
        steps_truncated: m.trace_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: u64 = 0x1000;
    const TARGET: u64 = 0x2000;

    fn le_words(words: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(words.len() * 4);
        for w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn le_mixed(parts: &[Item]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            match part {
                Item::C(h) => out.extend_from_slice(&h.to_le_bytes()),
            }
        }
        out
    }

    enum Item {
        C(u16),
    }

    fn run(
        code: Vec<u8>,
        extra: Vec<(u64, Vec<u8>, bool)>,
        symbols: BTreeMap<String, u64>,
        got: BTreeMap<u64, String>,
        args_int: &[u64],
        args_buf: &[(usize, Vec<u8>)],
        taint: bool,
        builtin_stubs: bool,
    ) -> RvOutcome {
        let mut segs = vec![(CODE, code, false)];
        segs.extend(extra);
        emulate_ints(
            &segs,
            &symbols,
            &got,
            CODE,
            true,
            true,
            args_int,
            args_buf,
            100_000,
            16,
            1 << 20,
            64 << 10,
            64 << 10,
            5_000,
            None,
            taint,
            builtin_stubs,
        )
        .expect("emulate")
    }

    fn add(rd: usize, rs1: usize, rs2: usize) -> u32 {
        encode_r(0x33, 0, 0, rd, rs1, rs2)
    }
    fn jalr(rd: usize, rs1: usize, imm: i32) -> u32 {
        encode_i(0x67, 0, rd, rs1, imm)
    }
    fn addi(rd: usize, rs1: usize, imm: i32) -> u32 {
        encode_i(0x13, 0, rd, rs1, imm)
    }
    fn ret() -> u32 {
        jalr(0, RA, 0)
    }

    fn c_li(rd: usize, imm: i32) -> u16 {
        let imm = imm as u16;
        0x4001 | ((rd as u16) << 7) | ((imm & 0x1f) << 2) | ((imm & 0x20) << 7)
    }
    fn c_add(rd: usize, rs2: usize) -> u16 {
        0x9002 | ((rd as u16) << 7) | ((rs2 as u16) << 2)
    }
    fn c_jr(rs1: usize) -> u16 {
        0x8002 | ((rs1 as u16) << 7)
    }

    #[test]
    fn rv64_add_and_ret() {
        let code = le_words(&[add(A0, A0, A0 + 1), ret()]);
        let out = run(code, vec![], BTreeMap::new(), BTreeMap::new(), &[2, 3], &[], false, true);
        assert_eq!(out.stop_kind, "returned");
        assert_eq!(out.return_value, Some(5));
        assert_eq!(out.x[A0], 5);
        assert!(out.executed >= 2);
    }

    #[test]
    fn compressed_li_add_jr() {
        let code = le_mixed(&[
            Item::C(c_li(A0, 2)),
            Item::C(c_li(A0 + 1, 3)),
            Item::C(c_add(A0, A0 + 1)),
            Item::C(c_jr(RA)),
        ]);
        let out = run(code, vec![], BTreeMap::new(), BTreeMap::new(), &[], &[], false, true);
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.return_value, Some(5));
        assert_eq!(out.x[A0], 5);
    }

    #[test]
    fn fp_fadd_d() {
        // fmv.d.x fa0, a0; fmv.d.x fa1, a1; fadd.d fa0, fa0, fa1; ret
        let fmv_d_x = |rd: usize, rs1: usize| encode_r(0x53, 0, 0x79, rd, rs1, 0);
        let fadd_d = encode_r(0x53, 0, 0x01, FA0, FA0, FA0 + 1);
        let one = 1.0f64.to_bits();
        let two = 2.0f64.to_bits();
        let code = le_words(&[fmv_d_x(FA0, A0), fmv_d_x(FA0 + 1, A0 + 1), fadd_d, ret()]);
        let out = run(
            code,
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            &[one, two],
            &[],
            false,
            true,
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        let sum = f64::from_bits(out.f[FA0]);
        assert!((sum - 3.0).abs() < 1e-12, "fa0={sum}");
    }

    #[test]
    fn fp_abi_places_doubles_in_fa0_fa1() {
        // fadd.d fa0, fa0, fa1; ret — 1.5 and 2.5 arrive in fa0/fa1, not a0/a1.
        let fadd_d = encode_r(0x53, 0, 0x01, FA0, FA0, FA0 + 1);
        let code = le_words(&[fadd_d, ret()]);
        let args = [
            ArgSpec::Float {
                bits: 1.5f64.to_bits(),
                single: false,
            },
            ArgSpec::Float {
                bits: 2.5f64.to_bits(),
                single: false,
            },
        ];
        let out = emulate(
            &[(CODE, code, false)],
            &BTreeMap::new(),
            &BTreeMap::new(),
            CODE,
            true,
            true,
            &args,
            false,
            &[],
            100_000,
            16,
            1 << 20,
            64 << 10,
            64 << 10,
            5_000,
            None,
            false,
            true,
            0,
        )
        .expect("emulate");
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        let sum = f64::from_bits(out.f[FA0]);
        assert!((sum - 4.0).abs() < 1e-12, "fa0={sum}");
        assert_eq!(out.x[A0], 0, "doubles must not occupy a0");
        assert_eq!(out.x[A0 + 1], 0, "doubles must not occupy a1");
    }

    #[test]
    fn delay_free_jalr_indirect() {
        // jalr x0, 0(a0) is an indirect jump: RISC-V has no delay slot, so
        // the following addi must not run. The target writes 42 into a0
        // and returns through the entry ra sentinel.
        //
        // A delay-slot machine would execute addi a1, a1, 1 first (a1==1).
        let caller = le_words(&[jalr(0, A0, 0), addi(A0 + 1, A0 + 1, 1), ret()]);
        let callee = le_words(&[addi(A0, X0, 42), ret()]);
        let out = run(
            caller,
            vec![(TARGET, callee, false)],
            BTreeMap::new(),
            BTreeMap::new(),
            &[TARGET, 0],
            &[],
            false,
            true,
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.x[A0], 42, "indirect jalr must land on the target");
        assert_eq!(out.x[A0 + 1], 0, "the instruction after jalr is not a delay slot");
    }

    #[test]
    fn taint_flow() {
        let code = le_words(&[add(A0, A0, A0 + 1), ret()]);
        let out = run(
            code,
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            &[1, 2],
            &[],
            true,
            true,
        );
        assert_eq!(out.stop_kind, "returned");
        assert_eq!(out.return_value, Some(3));
        let merged = input_label(0) | input_label(1);
        assert_eq!(out.reg_taint[A0] & merged, merged);
        assert_ne!(out.reg_taint[A0], 0);
        let _ = &out.mem_taint_runs;
    }

    fn lbu(rd: usize, rs1: usize, imm: i32) -> u32 {
        encode_i(0x03, 4, rd, rs1, imm)
    }

    #[test]
    fn memcpy_stub() {
        let memcpy_addr = 0x8000u64;
        let t0 = 5usize;
        let t1 = 6usize;
        // Save the entry sentinel, call memcpy through a7, load the first
        // copied byte, restore ra, return. a0/a1/a2 are dst/src/len.
        let code = le_words(&[
            addi(t1, RA, 0),
            add(t0, A0 + 7, X0),
            jalr(RA, t0, 0),
            lbu(A0, A0, 0),
            addi(RA, t1, 0),
            ret(),
        ]);
        let mut symbols = BTreeMap::new();
        symbols.insert("memcpy".into(), memcpy_addr);
        let src = b"hello!!!".to_vec();
        let dst = vec![0u8; 8];
        let out = run(
            code,
            vec![],
            symbols,
            BTreeMap::new(),
            &[0, 0, 5, 0, 0, 0, 0, memcpy_addr],
            &[(0, dst), (1, src.clone())],
            false,
            true,
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert!(
            out.calls
                .iter()
                .any(|(_, _, name, resolved)| name == "memcpy" && resolved == "built-in stub"),
            "calls: {:?}",
            out.calls
        );
        assert_eq!(out.return_value, Some(b'h' as u64));
        assert!(
            out.written_ranges.iter().any(|(_, len)| *len >= 5),
            "written_ranges: {:x?}",
            out.written_ranges
        );
    }

    #[test]
    fn jalr_call_restores_link() {
        let t1 = 6usize;
        let code = le_words(&[
            addi(t1, RA, 0),
            jalr(RA, A0 + 1, 0),
            addi(RA, t1, 0),
            ret(),
        ]);
        let callee = le_words(&[addi(A0, A0, 10), ret()]);
        let out = run(
            code,
            vec![(TARGET, callee, false)],
            BTreeMap::new(),
            BTreeMap::new(),
            &[5, TARGET],
            &[],
            false,
            true,
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.return_value, Some(15));
    }

    fn mul(rd: usize, rs1: usize, rs2: usize) -> u32 {
        encode_r(0x33, 0, 1, rd, rs1, rs2)
    }
    fn sw(rs2: usize, rs1: usize, imm: i32) -> u32 {
        encode_s(0x23, 2, rs1, rs2, imm)
    }
    fn lw(rd: usize, rs1: usize, imm: i32) -> u32 {
        encode_i(0x03, 2, rd, rs1, imm)
    }
    fn beq(rs1: usize, rs2: usize, imm: i32) -> u32 {
        encode_b(0, rs1, rs2, imm)
    }

    #[test]
    fn rv32_add_and_ret() {
        let code = le_words(&[add(A0, A0, A0 + 1), ret()]);
        let segs = vec![(CODE, code, false)];
        let out = emulate_ints(
            &segs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            CODE,
            false,
            true,
            &[0x1_0000_0003, 5],
            &[],
            1000,
            8,
            1 << 20,
            4096,
            4096,
            1000,
            None,
            false,
            true,
        )
        .expect("emulate");
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        // RV32 truncates GP writes: 3 + 5 = 8, the high 32 bits of arg0 drop.
        assert_eq!(out.return_value, Some(8));
    }

    #[test]
    fn load_store_and_mul() {
        let code = le_words(&[
            sw(A0, SP, -8),
            lw(A0 + 2, SP, -8),
            mul(A0, A0 + 2, A0 + 1),
            ret(),
        ]);
        let out = run(
            code,
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            &[6, 7],
            &[],
            false,
            true,
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.return_value, Some(42));
        assert_eq!(out.x[A0 + 2], 6);
    }

    #[test]
    fn branch_not_taken_falls_through() {
        // beq a0, a1, +12 ; addi a0, a0, 1 ; ret ; addi a0, a0, 4 ; ret
        let code = le_words(&[beq(A0, A0 + 1, 12), addi(A0, A0, 1), ret(), addi(A0, A0, 4), ret()]);
        let taken = run(
            code.clone(),
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            &[3, 3],
            &[],
            false,
            true,
        );
        assert_eq!(taken.stop_kind, "returned");
        assert_eq!(taken.return_value, Some(7));
        let not_taken = run(
            code,
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            &[3, 4],
            &[],
            false,
            true,
        );
        assert_eq!(not_taken.stop_kind, "returned");
        assert_eq!(not_taken.return_value, Some(4));
    }

    #[test]
    fn until_stops_before_return() {
        let code = le_words(&[add(A0, A0, A0 + 1), ret()]);
        let segs = vec![(CODE, code, false)];
        let out = emulate_ints(
            &segs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            CODE,
            true,
            true,
            &[1, 1],
            &[],
            1000,
            16,
            1 << 20,
            4096,
            4096,
            1000,
            Some((CODE + 4, 1)),
            false,
            true,
        )
        .expect("emulate");
        assert_eq!(out.stop_kind, "until");
        assert_eq!(out.pc, CODE + 4);
        assert_eq!(out.x[A0], 2);
    }
}
