//! Bounded MIPS32/MIPS64 function emulation for GAP-7.5.2.
//!
//! Interprets MIPS32 and MIPS64 (big- and little-endian) from mapped
//! segments. Branch and jump delay slots always run the following
//! instruction before control transfers, including architecturally
//! forbidden delay-slot contents. Built-in libc stubs run inside the
//! model. No host execution of target bytes. Novel Rust; std only.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::{
    cert_multi, coalesce_bytes, parse_reg_override, plan_placements, ArgPlacement, ArgSpec, Arch,
    CallingConv, CertificateStep, RegOverride,
};

pub(crate) const ARGS_BASE: u64 = 0x0000_4000_0000_0000;
pub(crate) const HEAP_BASE: u64 = 0x0000_4100_0000_0000;
pub(crate) const STACK_BASE: u64 = 0x0000_4200_0000_0000;
/// MIPS32 bases stay in the low 31 bits so `addiu`/`addu` sign-extension
/// cannot turn a pointer into a near-null address (GAP-7.5.2).
pub(crate) const ARGS_BASE_MIPS32: u64 = 0x4000_0000;
pub(crate) const HEAP_BASE_MIPS32: u64 = 0x4100_0000;
pub(crate) const STACK_BASE_MIPS32: u64 = 0x4200_0000;
pub(crate) const RETURN_SENTINEL: u64 = 0x0000_dead_beef_c0de;

const REG_V0: usize = 2;
const REG_A0: usize = 4;
const REG_T9: usize = 25;
const REG_GP: usize = 28;
const REG_SP: usize = 29;
const REG_RA: usize = 31;

const WALL_CHECK: u32 = 1024;
const STRING_SCAN_LIMIT: u64 = 64 << 20;
const HEAP_GAP: u64 = 16;
const MAX_HEAP_BLOCKS: usize = 65_536;
const MAX_REGION: u64 = 1 << 30;
const WRITTEN_ROWS: usize = 256;
const INPUT_LABELS: u32 = 16;
const STUB_BASE: u64 = 0x0000_00fd_0000_0000;
const STUB_BASE_MIPS32: u64 = 0x4300_0000;

fn bases(is_mips64: bool) -> (u64, u64, u64, u64) {
    if is_mips64 {
        (ARGS_BASE, HEAP_BASE, STACK_BASE, STUB_BASE)
    } else {
        (ARGS_BASE_MIPS32, HEAP_BASE_MIPS32, STACK_BASE_MIPS32, STUB_BASE_MIPS32)
    }
}

fn return_sentinel(is_mips64: bool) -> u64 {
    if is_mips64 {
        RETURN_SENTINEL
    } else {
        RETURN_SENTINEL as u32 as u64
    }
}

const BUILTIN_NAMES: [&str; 13] = [
    "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp", "strncmp", "strcpy", "malloc",
    "calloc", "free", "realloc", "strdup",
];

/// The most bytes one written range carries into a certificate step.
const MAX_CERT_BYTES: usize = 64;

/// The bytes each written range holds at the stop, capped so one step stays
/// bounded.
fn written_bytes(mem: &Memory, ranges: &[(u64, u64)]) -> Vec<(u64, Vec<u8>)> {
    ranges
        .iter()
        .map(|(base, len)| {
            let bytes = mem
                .read_bytes(*base, (*len as usize).min(MAX_CERT_BYTES))
                .unwrap_or_default();
            (*base, bytes)
        })
        .collect()
}

pub(crate) struct MipsOutcome {
    pub stop_kind: String,
    pub stop_detail: String,
    pub return_value: Option<u64>,
    pub gpr: [u64; 32],
    pub hi: u64,
    pub lo: u64,
    pub fpr: [u64; 32],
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

fn mips_fp_arg_reg(is_mips64: bool, slot: u8) -> Option<usize> {
    if is_mips64 {
        let reg = 12usize.saturating_add(slot as usize);
        if reg < 32 {
            Some(reg)
        } else {
            None
        }
    } else {
        match slot {
            0 => Some(12),
            1 => Some(14),
            _ => None,
        }
    }
}

fn stack_slot_bytes(value: u64, width: usize, little: bool) -> Vec<u8> {
    if width == 4 {
        if little {
            (value as u32).to_le_bytes().to_vec()
        } else {
            (value as u32).to_be_bytes().to_vec()
        }
    } else if little {
        value.to_le_bytes().to_vec()
    } else {
        value.to_be_bytes().to_vec()
    }
}

fn apply_mips_overrides(
    is_mips64: bool,
    registers: &[(String, String)],
    gpr: &mut [u64; 32],
    fpr: &mut [u64; 32],
) -> Result<(), String> {
    let arch = if is_mips64 {
        Arch::Mips64
    } else {
        Arch::Mips32
    };
    for (name, value) in registers {
        match parse_reg_override(arch, name, value)? {
            RegOverride::MipsGpr(0, _) => {}
            RegOverride::MipsGpr(index, bits) => {
                gpr[index as usize] = if is_mips64 {
                    bits
                } else {
                    bits as u32 as u64
                };
            }
            RegOverride::MipsFpr(index, bits) => {
                fpr[index as usize] = bits;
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
    is_mips64: bool,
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
) -> Result<MipsOutcome, String> {
    emulate(
        segs,
        symbols,
        got,
        entry,
        is_mips64,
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

pub(crate) fn emulate(
    segs: &[(u64, Vec<u8>, bool)],
    symbols: &BTreeMap<String, u64>,
    got: &BTreeMap<u64, String>,
    entry: u64,
    is_mips64: bool,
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
) -> Result<MipsOutcome, String> {
    if heap > MAX_REGION {
        return Err(format!("heap size {heap} exceeds the {MAX_REGION}-byte cap"));
    }
    if stack > MAX_REGION {
        return Err(format!("stack size {stack} exceeds the {MAX_REGION}-byte cap"));
    }
    let mut machine = Machine::prepare(
        segs,
        symbols,
        got,
        entry,
        is_mips64,
        little_endian,
        args,
        soft_float,
        registers,
        max_instructions,
        max_depth,
        max_written,
        heap,
        stack,
        wall_ms,
        until,
        taint,
        builtin_stubs,
    )?;
    machine.step_budget = step_budget;
    // The setup placed the arguments and the stack; those writes are not an
    // instruction's effect, so each step's memory log starts empty.
    machine.mem.take_recent();
    machine.run();
    Ok(machine.outcome())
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
        Some(index) => 1u64 << (INPUT_LABELS + index as u32),
        None => 0,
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

fn w32(value: u64) -> u64 {
    value as u32 as i32 as i64 as u64
}

/// Extract `size` bits starting at `pos` (zero-extended).
fn bit_extract(value: u64, pos: u32, size: u32) -> u64 {
    if size == 0 || size > 64 || pos >= 64 {
        return 0;
    }
    if size == 64 {
        return value.wrapping_shr(pos);
    }
    (value.wrapping_shr(pos)) & ((1u64 << size) - 1)
}

/// Insert the low `size` bits of `src` into `dest` at bit `pos`.
fn bit_insert(dest: u64, src: u64, pos: u32, size: u32) -> u64 {
    if size == 0 || size > 64 || pos >= 64 {
        return dest;
    }
    if size == 64 {
        return src.wrapping_shl(pos);
    }
    let mask = ((1u64 << size) - 1).wrapping_shl(pos);
    (dest & !mask) | (src.wrapping_shl(pos) & mask)
}

/// DSBH: swap bytes within each halfword of a doubleword.
fn dsbh(value: u64) -> u64 {
    let swap = |half: u64| ((half & 0xff) << 8) | ((half >> 8) & 0xff);
    swap(value & 0xffff)
        | (swap((value >> 16) & 0xffff) << 16)
        | (swap((value >> 32) & 0xffff) << 32)
        | (swap((value >> 48) & 0xffff) << 48)
}

/// DSHD: reverse the four halfwords of a doubleword.
fn dshd(value: u64) -> u64 {
    ((value & 0xffff) << 48)
        | (((value >> 16) & 0xffff) << 32)
        | (((value >> 32) & 0xffff) << 16)
        | ((value >> 48) & 0xffff)
}

fn sext8(value: u8) -> u64 {
    value as i8 as i64 as u64
}

fn sext16(value: u16) -> u64 {
    value as i16 as i64 as u64
}

fn is_builtin(name: &str) -> bool {
    BUILTIN_NAMES.contains(&normalize_symbol(name).as_str())
}

// ------------------------------------------------------------- taint map

#[derive(Default)]
struct TaintMap {
    runs: Vec<(u64, u64, u64)>,
}

impl TaintMap {
    fn get(&self, addr: u64) -> u64 {
        for (start, len, mask) in &self.runs {
            if addr < *start {
                return 0;
            }
            if addr < start.saturating_add(*len) {
                return *mask;
            }
        }
        0
    }

    fn set_range(&mut self, start: u64, len: u64, mask: u64) {
        if len == 0 {
            return;
        }
        let end = match start.checked_add(len) {
            Some(end) => end,
            None => return,
        };
        let previous = std::mem::take(&mut self.runs);
        let mut out: Vec<(u64, u64, u64)> = Vec::with_capacity(previous.len() + 1);
        for (run_start, run_len, run_mask) in previous {
            let run_end = run_start.saturating_add(run_len);
            if run_end <= start || run_start >= end {
                out.push((run_start, run_len, run_mask));
                continue;
            }
            if run_start < start {
                out.push((run_start, start - run_start, run_mask));
            }
            if run_end > end {
                out.push((end, run_end - end, run_mask));
            }
        }
        if mask != 0 {
            out.push((start, len, mask));
        }
        out.sort_by_key(|run| run.0);
        let mut merged: Vec<(u64, u64, u64)> = Vec::with_capacity(out.len());
        for run in out {
            if run.1 == 0 {
                continue;
            }
            if let Some(last) = merged.last_mut() {
                if last.2 == run.2 && last.0.saturating_add(last.1) == run.0 {
                    last.1 += run.1;
                    continue;
                }
            }
            merged.push(run);
        }
        self.runs = merged;
    }

    fn export(&self) -> Vec<(u64, u64, u64)> {
        self.runs.clone()
    }
}

// ------------------------------------------------------------- memory

struct Region {
    name: String,
    base: u64,
    data: Vec<u8>,
    writable: bool,
    touched: Vec<u64>,
}

impl Region {
    fn new(name: &str, base: u64, data: Vec<u8>, writable: bool) -> Self {
        let words = data.len() / 64 + usize::from(data.len() % 64 != 0);
        Self {
            name: name.to_string(),
            base,
            data,
            writable,
            touched: vec![0u64; words],
        }
    }

    fn contains(&self, addr: u64) -> bool {
        addr >= self.base && (addr - self.base) < self.data.len() as u64
    }

    fn index(&self, addr: u64) -> usize {
        (addr - self.base) as usize
    }

    fn mark(&mut self, addr: u64) -> bool {
        let index = self.index(addr);
        let word = index / 64;
        let bit = index % 64;
        if word >= self.touched.len() {
            return false;
        }
        let first = self.touched[word] & (1u64 << bit) == 0;
        self.touched[word] |= 1u64 << bit;
        first
    }
}

struct Memory {
    regions: Vec<Region>,
    taint: TaintMap,
    taint_on: bool,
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
    fn new(written_limit: u64, taint_on: bool) -> Self {
        Self {
            regions: Vec::new(),
            taint: TaintMap::default(),
            taint_on,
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
    fn read_data_u8(&self, addr: u64) -> Result<u8, String> {
        let value = self.read_u8(addr)?;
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
        let len = data.len() as u64;
        let end = base
            .checked_add(len)
            .ok_or_else(|| format!("region {name} does not fit an address"))?;
        for region in &self.regions {
            let other_end = region.base + region.data.len() as u64;
            if base < other_end && region.base < end {
                return Err(format!(
                    "region {name} at {base:#x}..{end:#x} collides with {} at {:#x}..{other_end:#x}",
                    region.name, region.base
                ));
            }
        }
        self.regions.push(Region::new(name, base, data, writable));
        Ok(())
    }

    fn region_at(&self, addr: u64) -> Option<usize> {
        self.regions.iter().position(|region| region.contains(addr))
    }

    fn read_u8(&self, addr: u64) -> Result<u8, String> {
        let index = self
            .region_at(addr)
            .ok_or_else(|| format!("read of the unmapped address {addr:#x}"))?;
        let region = &self.regions[index];
        Ok(region.data[region.index(addr)])
    }

    fn write_u8(&mut self, addr: u64, value: u8, force: bool) -> Result<(), String> {
        let index = self
            .region_at(addr)
            .ok_or_else(|| format!("write of the unmapped address {addr:#x}"))?;
        {
            let region = &self.regions[index];
            if !force && !region.writable {
                return Err(format!(
                    "write to the read-only address {addr:#x} ({})",
                    region.name
                ));
            }
        }
        let first = {
            let region = &mut self.regions[index];
            let at = region.index(addr);
            region.data[at] = value;
            region.mark(addr)
        };
        if first && !force {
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

    fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len);
        for offset in 0..len as u64 {
            let at = addr
                .checked_add(offset)
                .ok_or("a read range leaves the address space")?;
            out.push(self.read_u8(at)?);
        }
        Ok(out)
    }

    /// Read `len` data bytes and log each one for the step being recorded.
    fn load_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len);
        for offset in 0..len as u64 {
            let at = addr
                .checked_add(offset)
                .ok_or("a read range leaves the address space")?;
            out.push(self.read_data_u8(at)?);
        }
        Ok(out)
    }

    fn write_bytes(&mut self, addr: u64, bytes: &[u8], force: bool) -> Result<(), String> {
        for (offset, byte) in bytes.iter().enumerate() {
            let at = addr
                .checked_add(offset as u64)
                .ok_or("a write range leaves the address space")?;
            self.write_u8(at, *byte, force)?;
        }
        Ok(())
    }

    fn taint_at(&self, addr: u64) -> u64 {
        if self.taint_on {
            self.taint.get(addr)
        } else {
            0
        }
    }

    fn taint_fill(&mut self, addr: u64, len: u64, mask: u64) {
        if self.taint_on {
            self.taint.set_range(addr, len, mask);
        }
    }

    fn taint_union(&self, addr: u64, len: u64) -> u64 {
        if !self.taint_on || len == 0 {
            return 0;
        }
        let mut mask = 0u64;
        for offset in 0..len {
            mask |= self.taint.get(addr.wrapping_add(offset));
        }
        mask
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
        spans.sort_by_key(|span| span.0);
        spans.truncate(WRITTEN_ROWS);
        spans
    }
}

// ------------------------------------------------------------- machine

struct HeapBlock {
    start: u64,
    size: u64,
    freed: bool,
}

struct Stop {
    kind: String,
    detail: String,
    value: Option<u64>,
}

enum Flow {
    Next,
    Delay { target: u64, call: bool },
    Halt(Stop),
}

struct Machine {
    mem: Memory,
    gpr: [u64; 32],
    reg_taint: [u64; 32],
    fpr: [u64; 32],
    fpr_taint: [u64; 32],
    hi: u64,
    lo: u64,
    hi_taint: u64,
    lo_taint: u64,
    fcc: bool,
    pc: u64,
    is_mips64: bool,
    le: bool,
    executed: u64,
    max_instructions: u64,
    depth: u32,
    max_depth: u32,
    wall_ms: u64,
    deadline: Instant,
    steps_to_check: u32,
    until: Option<(u64, u32)>,
    until_hits: u32,
    taint: bool,
    builtin_stubs: bool,
    stubs: BTreeMap<u64, String>,
    names: BTreeMap<u64, String>,
    calls: Vec<(u32, u64, String, String)>,
    heap_next: u64,
    heap_base: u64,
    heap_limit: u64,
    heap_blocks: Vec<HeapBlock>,
    stop: Option<Stop>,
    /// The most steps the certificate trace may hold; zero records none.
    step_budget: usize,
    /// The recorded trace, one row per executed instruction.
    trace: Vec<CertificateStep>,
    /// Set when an instruction ran past the recording budget.
    trace_truncated: bool,
}

impl Machine {
    fn prepare(
        segs: &[(u64, Vec<u8>, bool)],
        symbols: &BTreeMap<String, u64>,
        got: &BTreeMap<u64, String>,
        entry: u64,
        is_mips64: bool,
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
    ) -> Result<Self, String> {
        let (args_base, heap_base, stack_base, stub_base) = bases(is_mips64);
        let mut mem = Memory::new(max_written, taint);
        for (index, (vaddr, data, writable)) in segs.iter().enumerate() {
            if data.len() as u64 > MAX_REGION {
                return Err(format!("segment {index} is larger than the {MAX_REGION}-byte cap"));
            }
            mem.add(
                &format!("segment {index}"),
                *vaddr,
                data.clone(),
                *writable,
            )?;
        }

        let reserved = [
            (args_base, "argument buffers"),
            (heap_base, "heap"),
            (stack_base, "stack"),
        ];
        for (base, name) in reserved {
            if mem.region_at(base).is_some() {
                return Err(format!("a mapped segment collides with the {name} region at {base:#x}"));
            }
        }

        let mut placements: BTreeMap<usize, u64> = BTreeMap::new();
        let mut pieces: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cursor = args_base;
        for (index, arg) in args.iter().enumerate() {
            if let ArgSpec::Place(bytes) = arg {
                if bytes.len() as u64 > MAX_REGION {
                    return Err("an argument buffer exceeds the size cap".into());
                }
                placements.insert(index, cursor);
                pieces.push((cursor, bytes.clone()));
                cursor = (cursor + bytes.len() as u64 + 15) & !15;
            }
        }
        if !pieces.is_empty() {
            let span = (cursor - args_base) as usize;
            if span == 0 {
                // keep a mapped page so a zero-length buffer still has an address
                mem.add("argument buffers", args_base, vec![0u8; 16], true)?;
            } else {
                let mut data = vec![0u8; span];
                for (at, bytes) in &pieces {
                    let offset = (*at - args_base) as usize;
                    data[offset..offset + bytes.len()].copy_from_slice(bytes);
                }
                mem.add("argument buffers", args_base, data, true)?;
            }
            if taint {
                for (index, arg) in args.iter().enumerate() {
                    if let ArgSpec::Place(bytes) = arg {
                        if let Some(at) = placements.get(&index) {
                            mem.taint_fill(*at, bytes.len() as u64, input_label(index));
                        }
                    }
                }
            }
        }

        if stack > 0 {
            mem.add("stack", stack_base, vec![0u8; stack as usize], true)?;
        }

        let mut gpr = [0u64; 32];
        let mut reg_taint = [0u64; 32];
        let align = if is_mips64 { 16 } else { 8 };
        let mut sp = stack_base.saturating_add(stack);
        sp &= !(align - 1);
        gpr[REG_SP] = if is_mips64 { sp } else { sp as u32 as u64 };
        gpr[REG_RA] = return_sentinel(is_mips64);
        // PIC callees expect the function address in $t9; non-PIC code
        // still ignores it. $gp is the image's `_gp` when the symbol exists.
        let entry_bits = if is_mips64 { entry } else { entry as u32 as u64 };
        gpr[REG_T9] = entry_bits;
        if let Some(gp) = symbols.get("_gp").or(symbols.get("gp")) {
            gpr[REG_GP] = if is_mips64 { *gp } else { *gp as u32 as u64 };
        }

        let nregs = if is_mips64 { 8usize } else { 4usize };
        let abi = if is_mips64 {
            CallingConv::MipsN64
        } else {
            CallingConv::MipsO32
        };
        let classes: Vec<_> = args.iter().map(|a| a.class()).collect();
        let plan = plan_placements(abi, soft_float, &classes);
        let mut fpr = [0u64; 32];
        let mut fpr_taint = [0u64; 32];
        let mut stack_vals: Vec<(usize, u64, u64)> = Vec::new();
        for (index, (arg, place)) in args.iter().zip(plan.iter()).enumerate() {
            let value = scalar_arg_bits(arg, &placements, index);
            let label = match arg {
                ArgSpec::Int(_) | ArgSpec::Float { .. } if taint => input_label(index),
                _ => 0,
            };
            match *place {
                ArgPlacement::Gp(slot) if (slot as usize) < nregs => {
                    let reg = REG_A0 + slot as usize;
                    gpr[reg] = if is_mips64 {
                        value
                    } else {
                        value as u32 as u64
                    };
                    if taint {
                        reg_taint[reg] = label;
                    }
                }
                ArgPlacement::Fp(slot) => {
                    if let Some(reg) = mips_fp_arg_reg(is_mips64, slot) {
                        fpr[reg] = match arg {
                            ArgSpec::Float { single: true, .. } => value as u32 as u64,
                            _ => value,
                        };
                        fpr_taint[reg] = label;
                    }
                }
                ArgPlacement::Stack(_) => stack_vals.push((index, value, label)),
                _ => {}
            }
        }
        let home = if is_mips64 { 0u64 } else { 16u64 };
        // Build stack-arg layout with ABI sizes: o32 ints are 4 bytes,
        // doubles are 8-byte aligned; n64 slots are 8 bytes.
        let mut stack_layout: Vec<(u64, usize, u64, u64)> = Vec::new(); // (offset, width, value, label)
        if !stack_vals.is_empty() {
            let mut off = 0u64;
            for (index, value, label) in &stack_vals {
                let width = if is_mips64 {
                    8usize
                } else {
                    match args.get(*index) {
                        Some(ArgSpec::Float { single: false, .. }) => 8,
                        _ => 4,
                    }
                };
                if !is_mips64 && width == 8 && (off & 7) != 0 {
                    off = (off + 7) & !7;
                }
                stack_layout.push((off, width, *value, *label));
                off = off.wrapping_add(width as u64);
            }
            let arg_bytes = stack_layout
                .last()
                .map(|(o, w, _, _)| o.wrapping_add(*w as u64))
                .unwrap_or(0);
            if stack > 0 {
                let need = home.wrapping_add(arg_bytes);
                let need = (need + (align - 1)) & !(align - 1);
                // Entry SP must leave the home area and stack-passed
                // arguments mapped: they sit at SP+home .. SP+home+arg_bytes.
                sp = sp.wrapping_sub(need);
                gpr[REG_SP] = if is_mips64 { sp } else { sp as u32 as u64 };
                for (off, width, value, label) in &stack_layout {
                    let at = sp.wrapping_add(home).wrapping_add(*off);
                    let bytes = stack_slot_bytes(*value, *width, little_endian);
                    let _ = mem.write_bytes(at, &bytes, true);
                    if taint {
                        mem.taint_fill(at, *width as u64, *label);
                    }
                }
            }
        }
        apply_mips_overrides(is_mips64, registers, &mut gpr, &mut fpr)?;
        gpr[0] = 0;
        reg_taint[0] = 0;

        let mut names: BTreeMap<u64, String> = BTreeMap::new();
        for (name, addr) in symbols {
            names.insert(*addr, name.clone());
        }
        for (addr, name) in got {
            names.entry(*addr).or_insert_with(|| name.clone());
        }

        let mut stubs: BTreeMap<u64, String> = BTreeMap::new();
        if builtin_stubs {
            for (name, addr) in symbols {
                if is_builtin(name) {
                    stubs.insert(*addr, normalize_symbol(name));
                }
            }
            let ptr_size = if is_mips64 { 8usize } else { 4usize };
            for (got_addr, name) in got {
                let normalized = normalize_symbol(name);
                if !is_builtin(&normalized) {
                    continue;
                }
                let stub_va = symbols
                    .get(name)
                    .copied()
                    .or_else(|| symbols.get(&normalized).copied())
                    .unwrap_or_else(|| stub_base.wrapping_add((*got_addr & 0xffff) << 4));
                let stub_va = if is_mips64 {
                    stub_va
                } else {
                    stub_va as u32 as u64
                };
                stubs.insert(stub_va, normalized.clone());
                let ptr_bytes = if little_endian {
                    if is_mips64 {
                        stub_va.to_le_bytes().to_vec()
                    } else {
                        (stub_va as u32).to_le_bytes().to_vec()
                    }
                } else if is_mips64 {
                    stub_va.to_be_bytes().to_vec()
                } else {
                    (stub_va as u32).to_be_bytes().to_vec()
                };
                if mem.region_at(*got_addr).is_none() {
                    let page = got_addr & !0xfff;
                    let mut data = vec![0u8; 0x1000];
                    let offset = (*got_addr - page) as usize;
                    if offset + ptr_size <= data.len() {
                        data[offset..offset + ptr_size].copy_from_slice(&ptr_bytes[..ptr_size]);
                    }
                    if mem.add(&format!("got page {page:#x}"), page, data, true).is_err() {
                        continue;
                    }
                } else {
                    let _ = mem.write_bytes(*got_addr, &ptr_bytes[..ptr_size], true);
                }
            }
        }

        // Setup writes are not the function's effect.
        mem.written_total = 0;
        mem.write_limit_hit = false;

        let deadline = if wall_ms == 0 {
            Instant::now() + Duration::from_secs(60 * 60 * 24)
        } else {
            Instant::now() + Duration::from_millis(wall_ms)
        };

        Ok(Self {
            mem,
            gpr,
            reg_taint,
            fpr,
            fpr_taint,
            hi: 0,
            lo: 0,
            hi_taint: 0,
            lo_taint: 0,
            fcc: false,
            pc: if is_mips64 { entry } else { entry as u32 as u64 },
            is_mips64,
            le: little_endian,
            executed: 0,
            max_instructions,
            depth: 0,
            max_depth,
            wall_ms,
            deadline,
            steps_to_check: WALL_CHECK,
            until,
            until_hits: 0,
            taint,
            builtin_stubs,
            stubs,
            names,
            calls: Vec::new(),
            heap_next: heap_base,
            heap_base,
            heap_limit: heap,
            heap_blocks: Vec::new(),
            stop: None,
            step_budget: 0,
            trace: Vec::new(),
            trace_truncated: false,
        })
    }

    fn outcome(self) -> MipsOutcome {
        let ranges = self.mem.written_ranges();
        let stop = self.stop.unwrap_or(Stop {
            kind: "fault".into(),
            detail: "the run ended without a named stop".into(),
            value: None,
        });
        MipsOutcome {
            stop_kind: stop.kind,
            stop_detail: stop.detail,
            return_value: stop.value,
            gpr: self.gpr,
            hi: self.hi,
            lo: self.lo,
            fpr: self.fpr,
            pc: self.pc,
            executed: self.executed,
            calls: self.calls,
            written_ranges: ranges.clone(),
            written: written_bytes(&self.mem, &ranges),
            reg_taint: self.reg_taint,
            mem_taint_runs: self.mem.taint.export(),
            steps: self.trace,
            steps_truncated: self.trace_truncated,
        }
    }

    fn gpr(&self, index: usize) -> u64 {
        if index == 0 {
            0
        } else {
            self.gpr[index]
        }
    }

    fn gpr_taint(&self, index: usize) -> u64 {
        if index == 0 || !self.taint {
            0
        } else {
            self.reg_taint[index]
        }
    }

    fn set_gpr(&mut self, index: usize, value: u64, taint: u64) {
        if index == 0 {
            return;
        }
        self.gpr[index] = value;
        if self.taint {
            self.reg_taint[index] = taint;
        }
    }

    /// The image a 32-bit register result leaves in a general register.
    ///
    /// A 64-bit MIPS sign-extends a 32-bit result to the register width, and
    /// a 32-bit MIPS register *is* its 32-bit content. Storing the
    /// sign-extended image on the 32-bit machine made `lw $ra` of a return
    /// address with bit 31 set leave `0xffffffff_beefc0de`, so the `jr $ra`
    /// that followed named an address the machine cannot reach and the run
    /// stopped instead of returning. The entry state, the register overrides
    /// and the return sentinel already hold the 32-bit content, so the
    /// register image is the register.
    fn reg32(&self, value: u64) -> u64 {
        if self.is_mips64 {
            w32(value)
        } else {
            value as u32 as u64
        }
    }

    fn set_gpr32(&mut self, index: usize, value: u64, taint: u64) {
        self.set_gpr(index, self.reg32(value), taint);
    }

    fn set_gpr_width(&mut self, index: usize, value: u64, taint: u64, wide: bool) {
        if wide {
            self.set_gpr(index, value, taint);
        } else {
            self.set_gpr32(index, value, taint);
        }
    }

    fn fetch_u32(&self, addr: u64) -> Result<u32, String> {
        if addr & 3 != 0 {
            return Err(format!("instruction fetch from the unaligned address {addr:#x}"));
        }
        let bytes = self.mem.read_bytes(addr, 4)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(&bytes);
        Ok(if self.le {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }

    fn load_bytes(&self, addr: u64, len: usize) -> Result<(u64, u64), String> {
        // A load is a data read: it logs into the step being recorded, while
        // the instruction fetch stays out of the log.
        let bytes = self.mem.load_bytes(addr, len)?;
        let taint = self.mem.taint_union(addr, len as u64);
        let mut value = 0u64;
        if self.le {
            for (index, byte) in bytes.iter().enumerate() {
                value |= (*byte as u64) << (8 * index);
            }
        } else {
            for byte in bytes {
                value = (value << 8) | byte as u64;
            }
        }
        Ok((value, taint))
    }

    fn store_bytes(&mut self, addr: u64, value: u64, len: usize, taint: u64) -> Result<(), String> {
        let mut bytes = vec![0u8; len];
        if self.le {
            for index in 0..len {
                bytes[index] = (value >> (8 * index)) as u8;
            }
        } else {
            for index in 0..len {
                bytes[len - 1 - index] = (value >> (8 * index)) as u8;
            }
        }
        self.mem.write_bytes(addr, &bytes, false)?;
        self.mem.taint_fill(addr, len as u64, taint);
        Ok(())
    }

    fn halt(kind: &str, detail: String, value: Option<u64>) -> Flow {
        Flow::Halt(Stop {
            kind: kind.into(),
            detail,
            value,
        })
    }

    fn check_until(&mut self, pc: u64) -> Option<Flow> {
        if let Some((address, hits)) = self.until {
            if pc == address {
                self.until_hits += 1;
                if self.until_hits >= hits {
                    return Some(Self::halt(
                        "until",
                        format!("stopped at {address:#x} after {} hit(s) of the until address", self.until_hits),
                        None,
                    ));
                }
            }
        }
        None
    }

    fn charge(&mut self) -> Option<Flow> {
        if self.executed >= self.max_instructions {
            return Some(Self::halt(
                "instruction_limit",
                format!("stopped at the instruction limit {}", self.max_instructions),
                None,
            ));
        }
        self.executed += 1;
        self.steps_to_check = self.steps_to_check.wrapping_sub(1);
        if self.steps_to_check == 0 {
            self.steps_to_check = WALL_CHECK;
            if self.wall_ms != 0 && Instant::now() >= self.deadline {
                return Some(Self::halt(
                    "wall_clock",
                    format!("stopped at the wall-clock limit {} ms", self.wall_ms),
                    None,
                ));
            }
        }
        None
    }

    fn run(&mut self) {
        if let Some(stop) = self.loop_body() {
            self.stop = Some(stop);
        }
    }

    fn loop_body(&mut self) -> Option<Stop> {
        loop {
            if self.mem.write_limit_hit {
                return Some(Stop {
                    kind: "written_limit".into(),
                    detail: format!("stopped at the written limit: more than {} distinct bytes", self.mem.written_limit),
                    value: None,
                });
            }
            if let Some(Flow::Halt(stop)) = self.check_until(self.pc) {
                return Some(stop);
            }
            if let Some(flow) = self.charge() {
                if let Flow::Halt(stop) = flow {
                    return Some(stop);
                }
            }
            let word = match self.fetch_u32(self.pc) {
                Ok(word) => word,
                Err(why) => {
                    return Some(Stop {
                        kind: "fault".into(),
                        detail: format!("stopped at {:#x}: {why}", self.pc),
                        value: None,
                    });
                }
            };
            let pc = self.pc;
            // A certificate run records each instruction's before-state, the
            // effect, and the after-state, so a claim can be checked against
            // the step it describes.
            let recording = self.step_budget > 0;
            if recording {
                // Anything logged before this instruction is setup, not effect.
                self.mem.take_recent();
            }
            let before = recording.then(|| cert_multi::pack_mips_regs(&self.gpr, &self.fpr));
            let calls_before = self.calls.len();
            let flow = self.exec(word, pc, true);
            match flow {
                Flow::Next => {
                    self.pc = pc.wrapping_add(4);
                    if let Some(before_regs) = before {
                        self.record_step(pc, word, before_regs, calls_before, self.pc);
                    }
                }
                Flow::Delay { target, call } => {
                    if let Some(before_regs) = before {
                        // The delay slot executes next, so the branch's own
                        // step continues at the instruction after it.
                        self.record_step(pc, word, before_regs, calls_before, pc.wrapping_add(4));
                    }
                    let delay_pc = pc.wrapping_add(4);
                    if let Some(Flow::Halt(stop)) = self.check_until(delay_pc) {
                        return Some(stop);
                    }
                    if let Some(flow) = self.charge() {
                        if let Flow::Halt(stop) = flow {
                            return Some(stop);
                        }
                    }
                    let delay_word = match self.fetch_u32(delay_pc) {
                        Ok(word) => word,
                        Err(why) => {
                            return Some(Stop {
                                kind: "fault".into(),
                                detail: format!("stopped at {delay_pc:#x}: {why}"),
                                value: None,
                            });
                        }
                    };
                    let recording_delay = self.step_budget > 0;
                    if recording_delay {
                        self.mem.take_recent();
                    }
                    let before_delay =
                        recording_delay.then(|| cert_multi::pack_mips_regs(&self.gpr, &self.fpr));
                    let calls_delay = self.calls.len();
                    let delay_flow = self.exec(delay_word, delay_pc, false);
                    if let Flow::Halt(stop) = delay_flow {
                        if let Some(before_regs) = before_delay {
                            self.record_step(delay_pc, delay_word, before_regs, calls_delay, self.pc);
                        }
                        return Some(stop);
                    }
                    if self.mem.write_limit_hit {
                        if let Some(before_regs) = before_delay {
                            self.record_step(delay_pc, delay_word, before_regs, calls_delay, self.pc);
                        }
                        return Some(Stop {
                            kind: "written_limit".into(),
                            detail: format!(
                                "stopped at the written limit: more than {} distinct bytes",
                                self.mem.written_limit
                            ),
                            value: None,
                        });
                    }
                    let transfer = self.take_transfer(target, call);
                    // The delay slot owns the transfer, so its step continues
                    // where the transfer went.
                    if let Some(before_regs) = before_delay {
                        self.record_step(delay_pc, delay_word, before_regs, calls_delay, self.pc);
                    }
                    if let Some(stop) = transfer {
                        return Some(stop);
                    }
                }
                Flow::Halt(stop) => {
                    if let Some(before_regs) = before {
                        self.record_step(pc, word, before_regs, calls_before, self.pc);
                    }
                    return Some(stop);
                }
            }
        }
    }

    /// Record one executed instruction into the certificate trace: the
    /// registers before and after, the memory the instruction read and wrote,
    /// and the PC the run moved to.
    fn record_step(
        &mut self,
        pc: u64,
        word: u32,
        before_regs: [u64; 16],
        calls_before: usize,
        next_pc: u64,
    ) {
        let (reads, writes, dropped) = self.mem.take_recent();
        let bytes: Vec<u8> = if self.le {
            word.to_le_bytes().to_vec()
        } else {
            word.to_be_bytes().to_vec()
        };
        let step = cert_multi::certificate_step_flow(
            pc,
            &bytes,
            before_regs,
            cert_multi::pack_mips_regs(&self.gpr, &self.fpr),
            0,
            0,
            coalesce_bytes(&writes),
            next_pc,
            self.calls.get(calls_before).map(|call| call.1),
            coalesce_bytes(&reads),
            dropped,
        );
        if self.trace.len() < self.step_budget {
            self.trace.push(step);
        } else {
            self.trace_truncated = true;
        }
    }

    fn sentinel(&self) -> u64 {
        return_sentinel(self.is_mips64)
    }

    fn take_transfer(&mut self, target: u64, call: bool) -> Option<Stop> {
        if target == self.sentinel() {
            self.pc = target;
            return Some(Stop {
                kind: "returned".into(),
                detail: format!("the function returned; $v0 = {:#x}", self.gpr(REG_V0)),
                value: Some(self.gpr(REG_V0)),
            });
        }
        if self.builtin_stubs {
            if let Some(name) = self.stubs.get(&target).cloned() {
                self.record_call(target, &name, "built-in stub");
                if let Err(stop) = self.run_builtin(&name) {
                    return Some(stop);
                }
                self.pc = self.gpr(REG_RA);
                if self.pc == self.sentinel() {
                    return Some(Stop {
                        kind: "returned".into(),
                        detail: format!("the function returned; $v0 = {:#x}", self.gpr(REG_V0)),
                        value: Some(self.gpr(REG_V0)),
                    });
                }
                return None;
            }
        }
        if call {
            if self.depth >= self.max_depth {
                return Some(Stop {
                    kind: "depth_limit".into(),
                    detail: format!("stopped at the call-depth limit {}", self.max_depth),
                    value: None,
                });
            }
            self.depth = self.depth.saturating_add(1);
            let name = self
                .names
                .get(&target)
                .cloned()
                .unwrap_or_else(|| format!("{target:#x}"));
            if self.mem.region_at(target).is_none() {
                self.record_call(target, &name, "unknown call");
                return Some(Stop {
                    kind: "unknown_call".into(),
                    detail: format!("stopped at the unknown call to {name} at {target:#x} at depth {}", self.depth),
                    value: None,
                });
            }
            self.record_call(target, &name, "image");
        }
        if !call && self.mem.region_at(target).is_none() {
            return Some(Stop {
                kind: "fault".into(),
                detail: format!("stopped at {:#x}: fetch of the unmapped address {target:#x}", self.pc),
                value: None,
            });
        }
        self.pc = target;
        None
    }

    fn record_call(&mut self, target: u64, name: &str, resolved: &str) {
        self.calls
            .push((self.depth, target, name.to_string(), resolved.to_string()));
    }

    fn branch_target(pc: u64, imm: i16) -> u64 {
        pc.wrapping_add(4).wrapping_add(((imm as i32 as i64) << 2) as u64)
    }

    fn jump_target(pc: u64, index: u32) -> u64 {
        let next = pc.wrapping_add(4);
        (next & 0xffff_ffff_f000_0000) | ((index as u64) << 2)
    }

    fn signed_cmp(&self, left: u64, right: u64) -> bool {
        if self.is_mips64 {
            (left as i64) < (right as i64)
        } else {
            (left as i32) < (right as i32)
        }
    }

    fn unsigned_cmp(&self, left: u64, right: u64) -> bool {
        if self.is_mips64 {
            left < right
        } else {
            (left as u32) < (right as u32)
        }
    }

    fn signed_val(&self, value: u64) -> i64 {
        if self.is_mips64 {
            value as i64
        } else {
            value as i32 as i64
        }
    }

    fn exec(&mut self, word: u32, pc: u64, allow_transfer: bool) -> Flow {
        if word == 0 {
            return Flow::Next;
        }
        let op = word >> 26;
        let rs = ((word >> 21) & 31) as usize;
        let rt = ((word >> 16) & 31) as usize;
        let rd = ((word >> 11) & 31) as usize;
        let sa = (word >> 6) & 31;
        let funct = word & 63;
        let imm = word as u16;
        let simm = imm as i16;
        let result = match op {
            0 => self.exec_special(rs, rt, rd, sa, funct, pc, allow_transfer),
            1 => self.exec_regimm(rs, rt, simm, pc, allow_transfer),
            2 | 3 => {
                let target = Self::jump_target(pc, word & 0x03ff_ffff);
                if op == 3 {
                    self.set_gpr(REG_RA, pc.wrapping_add(8), 0);
                }
                self.maybe_delay(target, op == 3, allow_transfer)
            }
            4 => self.cond_branch(self.gpr(rs) == self.gpr(rt), rs, rt, simm, pc, false, allow_transfer),
            5 => self.cond_branch(self.gpr(rs) != self.gpr(rt), rs, rt, simm, pc, false, allow_transfer),
            6 => self.cond_branch(self.signed_val(self.gpr(rs)) <= 0, rs, 0, simm, pc, false, allow_transfer),
            7 => self.cond_branch(self.signed_val(self.gpr(rs)) > 0, rs, 0, simm, pc, false, allow_transfer),
            8 => self.trapping_add(rt, self.gpr(rs), simm as i64 as u64, self.gpr_taint(rs)),
            9 => {
                let taint = self.gpr_taint(rs);
                self.set_gpr32(rt, self.gpr(rs).wrapping_add(simm as i64 as u64), taint);
                Flow::Next
            }
            0x0a => {
                let taint = self.gpr_taint(rs);
                let less = self.signed_cmp(self.gpr(rs), simm as i64 as u64);
                self.set_gpr_width(rt, less as u64, taint, self.is_mips64);
                Flow::Next
            }
            0x0b => {
                let taint = self.gpr_taint(rs);
                let less = self.unsigned_cmp(self.gpr(rs), simm as i64 as u64);
                self.set_gpr_width(rt, less as u64, taint, self.is_mips64);
                Flow::Next
            }
            0x0c => {
                let taint = self.gpr_taint(rs);
                let value = self.gpr(rs) & (imm as u64);
                self.set_gpr_width(rt, value, taint, self.is_mips64);
                Flow::Next
            }
            0x0d => {
                let taint = self.gpr_taint(rs);
                let value = self.gpr(rs) | (imm as u64);
                self.set_gpr_width(rt, value, taint, self.is_mips64);
                Flow::Next
            }
            0x0e => {
                let taint = self.gpr_taint(rs);
                let value = self.gpr(rs) ^ (imm as u64);
                self.set_gpr_width(rt, value, taint, self.is_mips64);
                Flow::Next
            }
            0x0f => {
                self.set_gpr32(rt, (imm as u64) << 16, 0);
                Flow::Next
            }
            0x11 => self.exec_cop1(word, pc, allow_transfer),
            0x18 if self.is_mips64 => self.trapping_dadd(rt, self.gpr(rs), simm as i64 as u64, self.gpr_taint(rs)),
            0x19 if self.is_mips64 => {
                let taint = self.gpr_taint(rs);
                self.set_gpr(rt, self.gpr(rs).wrapping_add(simm as i64 as u64), taint);
                Flow::Next
            }
            0x1c => self.exec_special2(rs, rt, rd, funct),
            0x1f => self.exec_special3(rs, rt, rd, sa, funct, pc),
            0x20 => self.load(rt, rs, simm, 1, true, false),
            0x21 => self.load(rt, rs, simm, 2, true, false),
            0x22 => self.lwl(rt, rs, simm),
            0x23 => self.load(rt, rs, simm, 4, true, false),
            0x24 => self.load(rt, rs, simm, 1, false, false),
            0x25 => self.load(rt, rs, simm, 2, false, false),
            0x26 => self.lwr(rt, rs, simm),
            0x27 => self.load(rt, rs, simm, 4, false, false),
            0x28 => self.store(rt, rs, simm, 1),
            0x29 => self.store(rt, rs, simm, 2),
            0x2a => self.swl(rt, rs, simm),
            0x2b => self.store(rt, rs, simm, 4),
            0x2e => self.swr(rt, rs, simm),
            0x31 => self.fp_load(rt, rs, simm, 4),
            0x33 => Flow::Next, // pref
            0x35 => self.fp_load(rt, rs, simm, 8),
            0x37 => self.load(rt, rs, simm, 8, true, true),
            0x39 => self.fp_store(rt, rs, simm, 4),
            0x3d => self.fp_store(rt, rs, simm, 8),
            0x3f => self.store(rt, rs, simm, 8),
            _ => Self::halt(
                "unsupported",
                format!("stopped at {pc:#x}: unsupported opcode {op:#x} (instruction {word:#010x})"),
                None,
            ),
        };
        if self.mem.write_limit_hit {
            return Self::halt(
                "written_limit",
                format!("stopped at the written limit: more than {} distinct bytes", self.mem.written_limit),
                None,
            );
        }
        result
    }

    fn maybe_delay(&self, target: u64, call: bool, allow_transfer: bool) -> Flow {
        if allow_transfer {
            Flow::Delay { target, call }
        } else {
            Flow::Next
        }
    }

    fn cond_branch(
        &mut self,
        taken: bool,
        _rs: usize,
        _rt: usize,
        simm: i16,
        pc: u64,
        link: bool,
        allow_transfer: bool,
    ) -> Flow {
        if link {
            self.set_gpr(REG_RA, pc.wrapping_add(8), 0);
        }
        let target = if taken {
            Self::branch_target(pc, simm)
        } else {
            pc.wrapping_add(8)
        };
        self.maybe_delay(target, link && taken, allow_transfer)
    }

    fn exec_regimm(&mut self, rs: usize, rt: usize, simm: i16, pc: u64, allow_transfer: bool) -> Flow {
        let value = self.signed_val(self.gpr(rs));
        match rt {
            0 => self.cond_branch(value < 0, rs, 0, simm, pc, false, allow_transfer),
            1 => self.cond_branch(value >= 0, rs, 0, simm, pc, false, allow_transfer),
            0x10 => self.cond_branch(value < 0, rs, 0, simm, pc, true, allow_transfer),
            0x11 => self.cond_branch(value >= 0, rs, 0, simm, pc, true, allow_transfer),
            _ => Self::halt(
                "unsupported",
                format!("stopped at {pc:#x}: unsupported REGIMM rt {rt}"),
                None,
            ),
        }
    }

    fn exec_special(
        &mut self,
        rs: usize,
        rt: usize,
        rd: usize,
        sa: u32,
        funct: u32,
        pc: u64,
        allow_transfer: bool,
    ) -> Flow {
        let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
        match funct {
            0x00 => {
                self.set_gpr32(rd, (self.gpr(rt) as u32).wrapping_shl(sa) as u64, self.gpr_taint(rt));
                Flow::Next
            }
            0x02 if rs <= 1 => {
                let value = if rs == 1 {
                    (self.gpr(rt) as u32).rotate_right(sa) as u64
                } else {
                    (self.gpr(rt) as u32).wrapping_shr(sa) as u64
                };
                self.set_gpr32(rd, value, self.gpr_taint(rt));
                Flow::Next
            }
            0x03 => {
                self.set_gpr32(
                    rd,
                    ((self.gpr(rt) as i32) >> (sa & 31)) as u32 as u64,
                    self.gpr_taint(rt),
                );
                Flow::Next
            }
            0x04 => {
                let amount = (self.gpr(rs) as u32) & 31;
                self.set_gpr32(rd, (self.gpr(rt) as u32).wrapping_shl(amount) as u64, taint);
                Flow::Next
            }
            0x06 => {
                let amount = (self.gpr(rs) as u32) & 31;
                self.set_gpr32(rd, (self.gpr(rt) as u32).wrapping_shr(amount) as u64, taint);
                Flow::Next
            }
            0x07 => {
                let amount = (self.gpr(rs) as u32) & 31;
                self.set_gpr32(rd, ((self.gpr(rt) as i32) >> amount) as u32 as u64, taint);
                Flow::Next
            }
            0x08 => {
                let target = self.gpr(rs);
                if rs == REG_RA {
                    self.depth = self.depth.saturating_sub(1);
                }
                self.maybe_delay(target, false, allow_transfer)
            }
            0x09 => {
                let target = self.gpr(rs);
                let is_call = rd != 0;
                if is_call {
                    self.set_gpr(rd, pc.wrapping_add(8), 0);
                }
                self.maybe_delay(target, is_call, allow_transfer)
            }
            0x0c => Self::halt("syscall", format!("stopped at {pc:#x}: syscall"), None),
            0x0d => Self::halt("break", format!("stopped at {pc:#x}: break"), None),
            0x0f => Flow::Next, // sync
            0x10 => {
                self.set_gpr_width(rd, self.hi, self.hi_taint, self.is_mips64);
                Flow::Next
            }
            0x11 => {
                self.hi = self.gpr(rs);
                self.hi_taint = self.gpr_taint(rs);
                Flow::Next
            }
            0x12 => {
                self.set_gpr_width(rd, self.lo, self.lo_taint, self.is_mips64);
                Flow::Next
            }
            0x13 => {
                self.lo = self.gpr(rs);
                self.lo_taint = self.gpr_taint(rs);
                Flow::Next
            }
            0x14 if self.is_mips64 => {
                let amount = (self.gpr(rs) as u32) & 63;
                self.set_gpr(rd, self.gpr(rt).wrapping_shl(amount), taint);
                Flow::Next
            }
            0x16 if self.is_mips64 => {
                let amount = (self.gpr(rs) as u32) & 63;
                self.set_gpr(rd, self.gpr(rt).wrapping_shr(amount), taint);
                Flow::Next
            }
            0x17 if self.is_mips64 => {
                let amount = (self.gpr(rs) as u32) & 63;
                self.set_gpr(rd, ((self.gpr(rt) as i64) >> amount) as u64, taint);
                Flow::Next
            }
            0x18 => self.mult(rs, rt, true, false),
            0x19 => self.mult(rs, rt, false, false),
            0x1a => self.div(rs, rt, true, false, pc),
            0x1b => self.div(rs, rt, false, false, pc),
            0x1c if self.is_mips64 => self.mult(rs, rt, true, true),
            0x1d if self.is_mips64 => self.mult(rs, rt, false, true),
            0x1e if self.is_mips64 => self.div(rs, rt, true, true, pc),
            0x1f if self.is_mips64 => self.div(rs, rt, false, true, pc),
            0x20 => self.trapping_add(rd, self.gpr(rs), self.gpr(rt), taint),
            0x21 => {
                self.set_gpr32(rd, self.gpr(rs).wrapping_add(self.gpr(rt)), taint);
                Flow::Next
            }
            0x22 => self.trapping_sub(rd, self.gpr(rs), self.gpr(rt), taint),
            0x23 => {
                self.set_gpr32(rd, self.gpr(rs).wrapping_sub(self.gpr(rt)), taint);
                Flow::Next
            }
            0x24 => {
                self.set_gpr_width(rd, self.gpr(rs) & self.gpr(rt), taint, self.is_mips64);
                Flow::Next
            }
            0x25 => {
                self.set_gpr_width(rd, self.gpr(rs) | self.gpr(rt), taint, self.is_mips64);
                Flow::Next
            }
            0x26 => {
                self.set_gpr_width(rd, self.gpr(rs) ^ self.gpr(rt), taint, self.is_mips64);
                Flow::Next
            }
            0x27 => {
                self.set_gpr_width(rd, !(self.gpr(rs) | self.gpr(rt)), taint, self.is_mips64);
                Flow::Next
            }
            0x2a => {
                let less = self.signed_cmp(self.gpr(rs), self.gpr(rt));
                self.set_gpr_width(rd, less as u64, taint, self.is_mips64);
                Flow::Next
            }
            0x2b => {
                let less = self.unsigned_cmp(self.gpr(rs), self.gpr(rt));
                self.set_gpr_width(rd, less as u64, taint, self.is_mips64);
                Flow::Next
            }
            0x2c if self.is_mips64 => self.trapping_dadd(rd, self.gpr(rs), self.gpr(rt), taint),
            0x2d if self.is_mips64 => {
                self.set_gpr(rd, self.gpr(rs).wrapping_add(self.gpr(rt)), taint);
                Flow::Next
            }
            0x2e if self.is_mips64 => self.trapping_dsub(rd, self.gpr(rs), self.gpr(rt), taint),
            0x2f if self.is_mips64 => {
                self.set_gpr(rd, self.gpr(rs).wrapping_sub(self.gpr(rt)), taint);
                Flow::Next
            }
            0x38 if self.is_mips64 => {
                self.set_gpr(rd, self.gpr(rt).wrapping_shl(sa), self.gpr_taint(rt));
                Flow::Next
            }
            0x3a if self.is_mips64 => {
                self.set_gpr(rd, self.gpr(rt).wrapping_shr(sa), self.gpr_taint(rt));
                Flow::Next
            }
            0x3b if self.is_mips64 => {
                self.set_gpr(rd, ((self.gpr(rt) as i64) >> (sa & 31)) as u64, self.gpr_taint(rt));
                Flow::Next
            }
            0x3c if self.is_mips64 => {
                self.set_gpr(rd, self.gpr(rt).wrapping_shl(sa + 32), self.gpr_taint(rt));
                Flow::Next
            }
            0x3e if self.is_mips64 => {
                self.set_gpr(rd, self.gpr(rt).wrapping_shr(sa + 32), self.gpr_taint(rt));
                Flow::Next
            }
            0x3f if self.is_mips64 => {
                self.set_gpr(rd, ((self.gpr(rt) as i64) >> (sa + 32)) as u64, self.gpr_taint(rt));
                Flow::Next
            }
            _ => Self::halt(
                "unsupported",
                format!("stopped at {pc:#x}: unsupported SPECIAL funct {funct:#x}"),
                None,
            ),
        }
    }

    fn exec_special2(&mut self, rs: usize, rt: usize, rd: usize, funct: u32) -> Flow {
        let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
        match funct {
            2 => {
                let product = (self.gpr(rs) as i32 as i64).wrapping_mul(self.gpr(rt) as i32 as i64) as u64;
                self.set_gpr32(rd, product, taint);
                Flow::Next
            }
            _ => Self::halt(
                "unsupported",
                format!("unsupported SPECIAL2 funct {funct:#x}"),
                None,
            ),
        }
    }

    /// SPECIAL3 (opcode 0x1f): EXT/INS, MIPS64 DEXT/DINS family, BSHFL/DBSHFL.
    fn exec_special3(
        &mut self,
        rs: usize,
        rt: usize,
        msb: usize,
        sa: u32,
        funct: u32,
        pc: u64,
    ) -> Flow {
        let msb = msb as u32;
        match funct {
            // EXT rt, rs, pos, size  — pos=sa, size=msb+1; zero-extended
            0x00 => {
                let pos = sa;
                let size = msb.wrapping_add(1);
                if size == 0 || size > 32 || pos > 31 || pos + size > 32 {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid EXT pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_extract(self.gpr(rs), pos, size);
                self.set_gpr(rt, value, self.gpr_taint(rs));
                Flow::Next
            }
            // DEXTM rt, rs, pos, size — pos=sa, size=msb+1+32
            0x01 if self.is_mips64 => {
                let pos = sa;
                let size = msb.wrapping_add(1).wrapping_add(32);
                if size > 64 || pos > 31 || pos as u64 + size as u64 > 64 {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid DEXTM pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_extract(self.gpr(rs), pos, size);
                self.set_gpr(rt, value, self.gpr_taint(rs));
                Flow::Next
            }
            // DEXTU rt, rs, pos, size — pos=sa+32, size=msb+1
            0x02 if self.is_mips64 => {
                let pos = sa.wrapping_add(32);
                let size = msb.wrapping_add(1);
                if size == 0 || size > 32 || pos > 63 || pos as u64 + size as u64 > 64 {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid DEXTU pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_extract(self.gpr(rs), pos, size);
                self.set_gpr(rt, value, self.gpr_taint(rs));
                Flow::Next
            }
            // DEXT rt, rs, pos, size — pos=sa, size=msb+1
            0x03 if self.is_mips64 => {
                let pos = sa;
                let size = msb.wrapping_add(1);
                if size == 0 || size > 32 || pos > 31 || pos as u64 + size as u64 > 64 {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid DEXT pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_extract(self.gpr(rs), pos, size);
                self.set_gpr(rt, value, self.gpr_taint(rs));
                Flow::Next
            }
            // INS rt, rs, pos, size — pos=sa, size=msb-sa+1; rt is src/dst
            0x04 => {
                let pos = sa;
                let size = msb.wrapping_sub(pos).wrapping_add(1);
                if size == 0 || size > 32 || pos > 31 || msb > 31 || pos > msb {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid INS pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_insert(self.gpr(rt), self.gpr(rs), pos, size);
                let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
                self.set_gpr32(rt, value, taint);
                Flow::Next
            }
            // DINSM rt, rs, pos, size — pos=sa, size=msb-sa+1+32
            0x05 if self.is_mips64 => {
                let pos = sa;
                let size = msb.wrapping_sub(pos).wrapping_add(1).wrapping_add(32);
                if size > 64 || pos > 31 || pos as u64 + size as u64 > 64 {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid DINSM pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_insert(self.gpr(rt), self.gpr(rs), pos, size);
                let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
                self.set_gpr(rt, value, taint);
                Flow::Next
            }
            // DINSU rt, rs, pos, size — pos=sa+32, size=msb-sa+1
            0x06 if self.is_mips64 => {
                let pos = sa.wrapping_add(32);
                let size = msb.wrapping_sub(sa).wrapping_add(1);
                if size == 0 || size > 32 || pos > 63 || pos as u64 + size as u64 > 64 {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid DINSU pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_insert(self.gpr(rt), self.gpr(rs), pos, size);
                let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
                self.set_gpr(rt, value, taint);
                Flow::Next
            }
            // DINS rt, rs, pos, size — pos=sa, size=msb-sa+1
            0x07 if self.is_mips64 => {
                let pos = sa;
                let size = msb.wrapping_sub(pos).wrapping_add(1);
                if size == 0 || size > 32 || pos > 31 || msb > 31 || pos > msb {
                    return Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: invalid DINS pos={pos} size={size}"),
                        None,
                    );
                }
                let value = bit_insert(self.gpr(rt), self.gpr(rs), pos, size);
                let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
                self.set_gpr(rt, value, taint);
                Flow::Next
            }
            // BSHFL: WSBH / SEB / SEH — rd field is the destination.
            0x20 => {
                let rd = msb as usize;
                match sa {
                    0x02 => {
                        let v = self.gpr(rt) as u32;
                        let swapped = ((v & 0x00ff_00ff) << 8) | ((v & 0xff00_ff00) >> 8);
                        self.set_gpr32(rd, swapped as u64, self.gpr_taint(rt));
                        Flow::Next
                    }
                    0x10 => {
                        self.set_gpr32(rd, sext8(self.gpr(rt) as u8), self.gpr_taint(rt));
                        Flow::Next
                    }
                    0x18 => {
                        self.set_gpr32(rd, sext16(self.gpr(rt) as u16), self.gpr_taint(rt));
                        Flow::Next
                    }
                    _ => Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: unsupported BSHFL sa {sa:#x}"),
                        None,
                    ),
                }
            }
            // DBSHFL: DSBH / DSHD — rd field is the destination.
            0x24 if self.is_mips64 => {
                let rd = msb as usize;
                match sa {
                    0x02 => {
                        let value = dsbh(self.gpr(rt));
                        self.set_gpr(rd, value, self.gpr_taint(rt));
                        Flow::Next
                    }
                    0x05 => {
                        let value = dshd(self.gpr(rt));
                        self.set_gpr(rd, value, self.gpr_taint(rt));
                        Flow::Next
                    }
                    _ => Self::halt(
                        "unsupported",
                        format!("stopped at {pc:#x}: unsupported DBSHFL sa {sa:#x}"),
                        None,
                    ),
                }
            }
            _ => Self::halt(
                "unsupported",
                format!(
                    "stopped at {pc:#x}: unsupported SPECIAL3 funct {funct:#x} (instruction fields rs={rs} rt={rt} msb={msb} sa={sa})"
                ),
                None,
            ),
        }
    }

    fn trapping_add(&mut self, dest: usize, left: u64, right: u64, taint: u64) -> Flow {
        let a = left as i32;
        let b = right as i32;
        match a.checked_add(b) {
            Some(sum) => {
                self.set_gpr32(dest, sum as u32 as u64, taint);
                Flow::Next
            }
            None => Self::halt("overflow", "integer overflow on add/addi".into(), None),
        }
    }

    fn trapping_sub(&mut self, dest: usize, left: u64, right: u64, taint: u64) -> Flow {
        let a = left as i32;
        let b = right as i32;
        match a.checked_sub(b) {
            Some(diff) => {
                self.set_gpr32(dest, diff as u32 as u64, taint);
                Flow::Next
            }
            None => Self::halt("overflow", "integer overflow on sub".into(), None),
        }
    }

    fn trapping_dadd(&mut self, dest: usize, left: u64, right: u64, taint: u64) -> Flow {
        match (left as i64).checked_add(right as i64) {
            Some(sum) => {
                self.set_gpr(dest, sum as u64, taint);
                Flow::Next
            }
            None => Self::halt("overflow", "integer overflow on dadd/daddi".into(), None),
        }
    }

    fn trapping_dsub(&mut self, dest: usize, left: u64, right: u64, taint: u64) -> Flow {
        match (left as i64).checked_sub(right as i64) {
            Some(diff) => {
                self.set_gpr(dest, diff as u64, taint);
                Flow::Next
            }
            None => Self::halt("overflow", "integer overflow on dsub".into(), None),
        }
    }

    fn mult(&mut self, rs: usize, rt: usize, signed: bool, wide: bool) -> Flow {
        let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
        if wide {
            let product = if signed {
                (self.gpr(rs) as i64 as i128).wrapping_mul(self.gpr(rt) as i64 as i128) as u128
            } else {
                (self.gpr(rs) as u128).wrapping_mul(self.gpr(rt) as u128)
            };
            self.lo = product as u64;
            self.hi = (product >> 64) as u64;
        } else if signed {
            let product = (self.gpr(rs) as i32 as i64).wrapping_mul(self.gpr(rt) as i32 as i64) as u64;
            self.lo = self.reg32(product);
            self.hi = self.reg32(product >> 32);
        } else {
            let product = (self.gpr(rs) as u32 as u64).wrapping_mul(self.gpr(rt) as u32 as u64);
            self.lo = product as u32 as u64;
            self.hi = (product >> 32) as u32 as u64;
        }
        self.lo_taint = taint;
        self.hi_taint = taint;
        Flow::Next
    }

    fn div(&mut self, rs: usize, rt: usize, signed: bool, wide: bool, pc: u64) -> Flow {
        let divisor = self.gpr(rt);
        if divisor == 0 {
            return Self::halt("divide_error", format!("stopped at {pc:#x}: division by zero"), None);
        }
        let taint = self.gpr_taint(rs) | self.gpr_taint(rt);
        if wide {
            if signed {
                let num = self.gpr(rs) as i64;
                let den = divisor as i64;
                if num == i64::MIN && den == -1 {
                    return Self::halt("divide_error", format!("stopped at {pc:#x}: quotient does not fit"), None);
                }
                self.lo = num.wrapping_div(den) as u64;
                self.hi = num.wrapping_rem(den) as u64;
            } else {
                self.lo = self.gpr(rs) / divisor;
                self.hi = self.gpr(rs) % divisor;
            }
        } else if signed {
            let num = self.gpr(rs) as i32;
            let den = divisor as i32;
            if den == 0 || (num == i32::MIN && den == -1) {
                return Self::halt("divide_error", format!("stopped at {pc:#x}: division by zero, or a quotient that does not fit"), None);
            }
            self.lo = self.reg32(num.wrapping_div(den) as u32 as u64);
            self.hi = self.reg32(num.wrapping_rem(den) as u32 as u64);
        } else {
            let num = self.gpr(rs) as u32;
            let den = divisor as u32;
            self.lo = (num / den) as u64;
            self.hi = (num % den) as u64;
        }
        self.lo_taint = taint;
        self.hi_taint = taint;
        Flow::Next
    }

    fn ea(&self, rs: usize, simm: i16) -> u64 {
        self.gpr(rs).wrapping_add(simm as i64 as u64)
    }

    fn load(&mut self, rt: usize, rs: usize, simm: i16, len: usize, signed: bool, wide: bool) -> Flow {
        let addr = self.ea(rs, simm);
        match self.load_bytes(addr, len) {
            Ok((value, taint)) => {
                let taint = taint | self.gpr_taint(rs);
                let result = if signed {
                    match len {
                        1 => sext8(value as u8),
                        2 => sext16(value as u16),
                        4 => w32(value),
                        _ => value,
                    }
                } else {
                    match len {
                        1 => value as u8 as u64,
                        2 => value as u16 as u64,
                        4 => value as u32 as u64,
                        _ => value,
                    }
                };
                if wide || len == 8 || (!signed && len == 4 && self.is_mips64) {
                    self.set_gpr(rt, result, taint);
                } else if signed || len == 4 {
                    self.set_gpr32(rt, result, taint);
                } else {
                    self.set_gpr_width(rt, result, taint, self.is_mips64);
                }
                Flow::Next
            }
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn store(&mut self, rt: usize, rs: usize, simm: i16, len: usize) -> Flow {
        let addr = self.ea(rs, simm);
        match self.store_bytes(addr, self.gpr(rt), len, self.gpr_taint(rt) | self.gpr_taint(rs)) {
            Ok(()) => Flow::Next,
            Err(why) => {
                if self.mem.write_limit_hit {
                    Self::halt(
                        "written_limit",
                        format!("stopped at the written limit: more than {} distinct bytes", self.mem.written_limit),
                        None,
                    )
                } else {
                    Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None)
                }
            }
        }
    }

    fn aligned_word(&self, addr: u64) -> Result<(u32, u64), String> {
        let aligned = addr & !3;
        let (value, taint) = self.load_bytes(aligned, 4)?;
        Ok((value as u32, taint))
    }

    fn write_aligned_word(&mut self, addr: u64, value: u32, taint: u64) -> Result<(), String> {
        self.store_bytes(addr & !3, value as u64, 4, taint)
    }

    fn lwl(&mut self, rt: usize, rs: usize, simm: i16) -> Flow {
        let addr = self.ea(rs, simm);
        match self.aligned_word(addr) {
            Ok((mem, mem_taint)) => {
                let merged = merge_lwl(self.gpr(rt) as u32, mem, (addr & 3) as u32, self.le);
                let taint = self.gpr_taint(rt) | mem_taint | self.gpr_taint(rs);
                self.set_gpr32(rt, merged as u64, taint);
                Flow::Next
            }
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn lwr(&mut self, rt: usize, rs: usize, simm: i16) -> Flow {
        let addr = self.ea(rs, simm);
        match self.aligned_word(addr) {
            Ok((mem, mem_taint)) => {
                let merged = merge_lwr(self.gpr(rt) as u32, mem, (addr & 3) as u32, self.le);
                let taint = self.gpr_taint(rt) | mem_taint | self.gpr_taint(rs);
                self.set_gpr32(rt, merged as u64, taint);
                Flow::Next
            }
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn swl(&mut self, rt: usize, rs: usize, simm: i16) -> Flow {
        let addr = self.ea(rs, simm);
        match self.aligned_word(addr) {
            Ok((mem, mem_taint)) => {
                let merged = merge_swl(self.gpr(rt) as u32, mem, (addr & 3) as u32, self.le);
                let taint = self.gpr_taint(rt) | mem_taint | self.gpr_taint(rs);
                match self.write_aligned_word(addr, merged, taint) {
                    Ok(()) => Flow::Next,
                    Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
                }
            }
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn swr(&mut self, rt: usize, rs: usize, simm: i16) -> Flow {
        let addr = self.ea(rs, simm);
        match self.aligned_word(addr) {
            Ok((mem, mem_taint)) => {
                let merged = merge_swr(self.gpr(rt) as u32, mem, (addr & 3) as u32, self.le);
                let taint = self.gpr_taint(rt) | mem_taint | self.gpr_taint(rs);
                match self.write_aligned_word(addr, merged, taint) {
                    Ok(()) => Flow::Next,
                    Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
                }
            }
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn fp_load(&mut self, ft: usize, rs: usize, simm: i16, len: usize) -> Flow {
        let addr = self.ea(rs, simm);
        match self.load_bytes(addr, len) {
            Ok((value, taint)) => {
                if len == 4 {
                    self.fpr[ft] = value as u32 as u64;
                } else {
                    self.fpr[ft] = value;
                }
                self.fpr_taint[ft] = taint | self.gpr_taint(rs);
                Flow::Next
            }
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn fp_store(&mut self, ft: usize, rs: usize, simm: i16, len: usize) -> Flow {
        let addr = self.ea(rs, simm);
        let value = if len == 4 {
            self.fpr[ft] as u32 as u64
        } else {
            self.fpr[ft]
        };
        match self.store_bytes(addr, value, len, self.fpr_taint[ft] | self.gpr_taint(rs)) {
            Ok(()) => Flow::Next,
            Err(why) => Self::halt("fault", format!("stopped at {addr:#x}: {why}"), None),
        }
    }

    fn exec_cop1(&mut self, word: u32, pc: u64, allow_transfer: bool) -> Flow {
        let fmt = ((word >> 21) & 31) as usize;
        let ft = ((word >> 16) & 31) as usize;
        let fs = ((word >> 11) & 31) as usize;
        let fd = ((word >> 6) & 31) as usize;
        let funct = word & 63;
        match fmt {
            0 => {
                // mfc1
                self.set_gpr32(ft, self.fpr[fs], self.fpr_taint[fs]);
                Flow::Next
            }
            1 if self.is_mips64 => {
                self.set_gpr(ft, self.fpr[fs], self.fpr_taint[fs]);
                Flow::Next
            }
            4 => {
                self.fpr[fs] = self.gpr(ft) as u32 as u64;
                self.fpr_taint[fs] = self.gpr_taint(ft);
                Flow::Next
            }
            5 if self.is_mips64 => {
                self.fpr[fs] = self.gpr(ft);
                self.fpr_taint[fs] = self.gpr_taint(ft);
                Flow::Next
            }
            8 => {
                let taken = if ft & 1 == 1 { self.fcc } else { !self.fcc };
                let simm = word as u16 as i16;
                let target = if taken {
                    Self::branch_target(pc, simm)
                } else {
                    pc.wrapping_add(8)
                };
                self.maybe_delay(target, false, allow_transfer)
            }
            16 | 17 | 20 | 21 => self.exec_fp_fmt(fmt, ft, fs, fd, funct, pc),
            _ => Self::halt(
                "unsupported",
                format!("stopped at {pc:#x}: unsupported COP1 fmt {fmt}"),
                None,
            ),
        }
    }

    fn exec_fp_fmt(&mut self, fmt: usize, ft: usize, fs: usize, fd: usize, funct: u32, pc: u64) -> Flow {
        let single = fmt == 16 || fmt == 20;
        let taint = self.fpr_taint[fs] | self.fpr_taint[ft];
        match funct {
            0 | 1 | 2 | 3 | 6 => {
                if single {
                    let a = f32::from_bits(self.fpr[fs] as u32);
                    let b = f32::from_bits(self.fpr[ft] as u32);
                    let result = match funct {
                        0 => a + b,
                        1 => a - b,
                        2 => a * b,
                        3 => a / b,
                        6 => a,
                        _ => a,
                    };
                    self.fpr[fd] = result.to_bits() as u64;
                } else {
                    let a = f64::from_bits(self.fpr[fs]);
                    let b = f64::from_bits(self.fpr[ft]);
                    let result = match funct {
                        0 => a + b,
                        1 => a - b,
                        2 => a * b,
                        3 => a / b,
                        6 => a,
                        _ => a,
                    };
                    self.fpr[fd] = result.to_bits();
                }
                self.fpr_taint[fd] = if funct == 6 { self.fpr_taint[fs] } else { taint };
                Flow::Next
            }
            0x20 | 0x21 | 0x24 | 0x25 => {
                // cvt.s / cvt.d / cvt.w / cvt.l
                match (fmt, funct) {
                    (16, 0x21) => {
                        let v = f32::from_bits(self.fpr[fs] as u32) as f64;
                        self.fpr[fd] = v.to_bits();
                    }
                    (17, 0x20) => {
                        let v = f64::from_bits(self.fpr[fs]) as f32;
                        self.fpr[fd] = v.to_bits() as u64;
                    }
                    (16, 0x24) => {
                        let v = f32::from_bits(self.fpr[fs] as u32);
                        self.fpr[fd] = fp_to_i32(v) as u32 as u64;
                    }
                    (17, 0x24) => {
                        let v = f64::from_bits(self.fpr[fs]);
                        self.fpr[fd] = fp_to_i32(v as f32) as u32 as u64;
                    }
                    (20, 0x20) => {
                        let v = (self.fpr[fs] as i32) as f32;
                        self.fpr[fd] = v.to_bits() as u64;
                    }
                    (20, 0x21) => {
                        let v = (self.fpr[fs] as i32) as f64;
                        self.fpr[fd] = v.to_bits();
                    }
                    (16, 0x25) => {
                        let v = f32::from_bits(self.fpr[fs] as u32);
                        self.fpr[fd] = fp_to_i64(v as f64) as u64;
                    }
                    (17, 0x25) => {
                        let v = f64::from_bits(self.fpr[fs]);
                        self.fpr[fd] = fp_to_i64(v) as u64;
                    }
                    (21, 0x20) => {
                        let v = (self.fpr[fs] as i64) as f32;
                        self.fpr[fd] = v.to_bits() as u64;
                    }
                    (21, 0x21) => {
                        let v = (self.fpr[fs] as i64) as f64;
                        self.fpr[fd] = v.to_bits();
                    }
                    _ => {
                        return Self::halt(
                            "unsupported",
                            format!("stopped at {pc:#x}: unsupported cvt fmt {fmt} funct {funct:#x}"),
                            None,
                        );
                    }
                }
                self.fpr_taint[fd] = self.fpr_taint[fs];
                Flow::Next
            }
            0x32 | 0x34 | 0x3c => {
                let less = funct != 0x32;
                if single {
                    let a = f32::from_bits(self.fpr[fs] as u32);
                    let b = f32::from_bits(self.fpr[ft] as u32);
                    self.fcc = if less { a < b } else { a == b };
                } else {
                    let a = f64::from_bits(self.fpr[fs]);
                    let b = f64::from_bits(self.fpr[ft]);
                    self.fcc = if less { a < b } else { a == b };
                }
                Flow::Next
            }
            _ => Self::halt(
                "unsupported",
                format!("stopped at {pc:#x}: unsupported COP1 funct {funct:#x}"),
                None,
            ),
        }
    }

    fn arg_regs(&self) -> usize {
        if self.is_mips64 {
            8
        } else {
            4
        }
    }

    fn call_arg(&self, index: usize) -> u64 {
        if index < self.arg_regs() {
            self.gpr(REG_A0 + index)
        } else {
            0
        }
    }

    fn call_arg_taint(&self, index: usize) -> u64 {
        if index < self.arg_regs() {
            self.gpr_taint(REG_A0 + index)
        } else {
            0
        }
    }

    fn run_builtin(&mut self, name: &str) -> Result<(), Stop> {
        let producer = producer_label(name);
        let a0 = self.call_arg(0);
        let a1 = self.call_arg(1);
        let a2 = self.call_arg(2);
        let t0 = self.call_arg_taint(0);
        match name {
            "memcpy" | "memmove" => {
                self.copy_between(a0, a1, a2, name == "memmove", producer)?;
                self.set_gpr(REG_V0, a0, t0);
            }
            "memset" => {
                self.fill(a0, a1 as u8, a2, self.call_arg_taint(1) | producer)?;
                self.set_gpr(REG_V0, a0, t0);
            }
            "memcmp" => {
                let (value, taint) = self.compare(a0, a1, a2, false, producer)?;
                self.set_gpr32(REG_V0, value, taint);
            }
            "strlen" => {
                let (value, taint) = self.scan_length(a0, producer)?;
                self.set_gpr_width(REG_V0, value, taint, self.is_mips64);
            }
            "strcmp" => {
                let (value, taint) = self.compare(a0, a1, STRING_SCAN_LIMIT, true, producer)?;
                self.set_gpr32(REG_V0, value, taint);
            }
            "strncmp" => {
                let (value, taint) = self.compare(a0, a1, a2.max(1), true, producer)?;
                self.set_gpr32(REG_V0, value, taint);
            }
            "strcpy" => {
                let (len, _) = self.scan_length(a1, producer)?;
                self.copy_between(a0, a1, len.saturating_add(1), false, producer)?;
                self.set_gpr(REG_V0, a0, t0);
            }
            "malloc" => {
                let pointer = self.heap_alloc(a0, producer)?;
                self.set_gpr(REG_V0, pointer, producer);
            }
            "calloc" => {
                let size = match a0.checked_mul(a1) {
                    Some(size) => size,
                    None => {
                        self.set_gpr(REG_V0, 0, 0);
                        return Ok(());
                    }
                };
                let pointer = self.heap_alloc(size, producer)?;
                self.set_gpr(REG_V0, pointer, producer);
            }
            "free" => {
                self.heap_free(a0)?;
                self.set_gpr(REG_V0, 0, 0);
            }
            "realloc" => {
                if a0 == 0 {
                    let pointer = self.heap_alloc(a1, producer)?;
                    self.set_gpr(REG_V0, pointer, producer);
                    return Ok(());
                }
                if a1 == 0 {
                    self.heap_free(a0)?;
                    self.set_gpr(REG_V0, 0, 0);
                    return Ok(());
                }
                let (old_size, freed) = match self.heap_blocks.iter().find(|block| block.start == a0) {
                    Some(block) => (block.size, block.freed),
                    None => {
                        return Err(Stop {
                            kind: "bad_free".into(),
                            detail: format!("stopped: realloc of {a0:#x}, which is not a live heap block"),
                            value: None,
                        });
                    }
                };
                let fresh = self.heap_alloc(a1, producer)?;
                if fresh == 0 {
                    self.set_gpr(REG_V0, 0, 0);
                    return Ok(());
                }
                if !freed {
                    self.copy_between(fresh, a0, old_size.min(a1), false, producer)?;
                    if let Some(block) = self.heap_blocks.iter_mut().find(|block| block.start == a0) {
                        block.freed = true;
                    }
                }
                self.set_gpr(REG_V0, fresh, producer);
            }
            "strdup" => {
                let (len, _) = self.scan_length(a0, producer)?;
                let n = len.saturating_add(1);
                let fresh = self.heap_alloc(n, producer)?;
                if fresh == 0 {
                    self.set_gpr(REG_V0, 0, 0);
                    return Ok(());
                }
                self.copy_between(fresh, a0, n, false, producer)?;
                self.set_gpr(REG_V0, fresh, producer);
            }
            _ => {}
        }
        Ok(())
    }

    fn heap_alloc(&mut self, size: u64, producer: u64) -> Result<u64, Stop> {
        if size > self.heap_limit || self.heap_blocks.len() >= MAX_HEAP_BLOCKS {
            return Ok(0);
        }
        let start = (self.heap_next + 15) & !15;
        let need = size.max(1);
        let end = match start.checked_add(need) {
            Some(end) => end,
            None => return Ok(0),
        };
        if end.wrapping_sub(self.heap_base) > self.heap_limit {
            return Ok(0);
        }
        let name = format!("heap block {}", self.heap_blocks.len());
        if self.mem.add(&name, start, vec![0u8; need as usize], true).is_err() {
            return Ok(0);
        }
        self.mem.taint_fill(start, need, producer);
        self.heap_blocks.push(HeapBlock {
            start,
            size: need,
            freed: false,
        });
        self.heap_next = end.saturating_add(HEAP_GAP);
        Ok(start)
    }

    fn heap_free(&mut self, pointer: u64) -> Result<(), Stop> {
        if pointer == 0 {
            return Ok(());
        }
        for block in &mut self.heap_blocks {
            if block.start == pointer {
                if block.freed {
                    return Err(Stop {
                        kind: "bad_free".into(),
                        detail: format!("stopped: free of {pointer:#x}, which is not a live heap block"),
                        value: None,
                    });
                }
                block.freed = true;
                return Ok(());
            }
        }
        Err(Stop {
            kind: "bad_free".into(),
            detail: format!("stopped: free of {pointer:#x}, which is not a live heap block"),
            value: None,
        })
    }

    fn scan_charge(&mut self, scanned: &mut u64) -> Result<(), Stop> {
        *scanned += 1;
        if *scanned & 63 == 0 {
            self.executed += 1;
            if self.executed >= self.max_instructions {
                return Err(Stop {
                    kind: "instruction_limit".into(),
                    detail: format!("stopped at the instruction limit {}", self.max_instructions),
                    value: None,
                });
            }
            if self.wall_ms != 0 && Instant::now() >= self.deadline {
                return Err(Stop {
                    kind: "wall_clock".into(),
                    detail: format!("stopped at the wall-clock limit {} ms", self.wall_ms),
                    value: None,
                });
            }
        }
        Ok(())
    }

    fn scan_length(&mut self, at: u64, producer: u64) -> Result<(u64, u64), Stop> {
        let mut scanned = 0u64;
        let mut labels = producer;
        loop {
            let byte = self.mem.read_u8(at.wrapping_add(scanned)).map_err(|why| Stop {
                kind: "fault".into(),
                detail: format!("stopped at {:#x}: {why}", at.wrapping_add(scanned)),
                value: None,
            })?;
            labels |= self.mem.taint_at(at.wrapping_add(scanned));
            if byte == 0 {
                return Ok((scanned, labels));
            }
            self.scan_charge(&mut scanned)?;
            if scanned > STRING_SCAN_LIMIT {
                return Err(Stop {
                    kind: "fault".into(),
                    detail: format!("a string scan passed {STRING_SCAN_LIMIT} bytes without a NUL"),
                    value: None,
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
    ) -> Result<(), Stop> {
        if len > STRING_SCAN_LIMIT {
            return Err(Stop {
                kind: "fault".into(),
                detail: format!("a copy of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
                value: None,
            });
        }
        let overlaps = dst > src && dst.wrapping_sub(src) < len;
        let mut copy = |from: u64, to: u64, n: u64| -> Result<(), Stop> {
            let bytes = self.mem.read_bytes(from, n as usize).map_err(|why| Stop {
                kind: "fault".into(),
                detail: format!("stopped at {from:#x}: {why}"),
                value: None,
            })?;
            self.mem.write_bytes(to, &bytes, false).map_err(|why| {
                if self.mem.write_limit_hit {
                    Stop {
                        kind: "written_limit".into(),
                        detail: format!(
                            "stopped at the written limit: more than {} distinct bytes",
                            self.mem.written_limit
                        ),
                        value: None,
                    }
                } else {
                    Stop {
                        kind: "fault".into(),
                        detail: format!("stopped at {to:#x}: {why}"),
                        value: None,
                    }
                }
            })?;
            if self.taint {
                let mut offset = 0u64;
                while offset < n {
                    let mask = self.mem.taint_at(from.wrapping_add(offset)) | producer;
                    let mut run = 1u64;
                    while offset + run < n
                        && (self.mem.taint_at(from.wrapping_add(offset + run)) | producer) == mask
                    {
                        run += 1;
                    }
                    self.mem.taint_fill(to.wrapping_add(offset), run, mask);
                    offset += run;
                }
            }
            Ok(())
        };
        if backwards_when_overlapping && overlaps {
            let mut offset = len;
            while offset > 0 {
                let step = 65536u64.min(offset);
                offset -= step;
                copy(src.wrapping_add(offset), dst.wrapping_add(offset), step)?;
                self.executed += step / 64;
            }
        } else {
            let mut offset = 0u64;
            while offset < len {
                let step = 65536u64.min(len - offset);
                copy(src.wrapping_add(offset), dst.wrapping_add(offset), step)?;
                self.executed += step / 64;
                offset += step;
            }
        }
        Ok(())
    }

    fn fill(&mut self, dst: u64, value: u8, len: u64, label: u64) -> Result<(), Stop> {
        if len > STRING_SCAN_LIMIT {
            return Err(Stop {
                kind: "fault".into(),
                detail: format!("a fill of {len} bytes passes the {STRING_SCAN_LIMIT}-byte scan cap"),
                value: None,
            });
        }
        let mut offset = 0u64;
        while offset < len {
            let step = 65536u64.min(len - offset);
            let bytes = vec![value; step as usize];
            self.mem
                .write_bytes(dst.wrapping_add(offset), &bytes, false)
                .map_err(|why| {
                    if self.mem.write_limit_hit {
                        Stop {
                            kind: "written_limit".into(),
                            detail: format!(
                                "stopped at the written limit: more than {} distinct bytes",
                                self.mem.written_limit
                            ),
                            value: None,
                        }
                    } else {
                        Stop {
                            kind: "fault".into(),
                            detail: format!("stopped at {:#x}: {why}", dst.wrapping_add(offset)),
                            value: None,
                        }
                    }
                })?;
            self.mem.taint_fill(dst.wrapping_add(offset), step, label);
            self.executed += step / 64;
            offset += step;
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
    ) -> Result<(u64, u64), Stop> {
        let limit = limit.min(STRING_SCAN_LIMIT);
        let mut scanned = 0u64;
        let mut index = 0u64;
        let mut labels = producer;
        loop {
            let left = self.mem.read_u8(a.wrapping_add(index)).map_err(|why| Stop {
                kind: "fault".into(),
                detail: format!("stopped at {:#x}: {why}", a.wrapping_add(index)),
                value: None,
            })?;
            let right = self.mem.read_u8(b.wrapping_add(index)).map_err(|why| Stop {
                kind: "fault".into(),
                detail: format!("stopped at {:#x}: {why}", b.wrapping_add(index)),
                value: None,
            })?;
            labels |= self.mem.taint_at(a.wrapping_add(index)) | self.mem.taint_at(b.wrapping_add(index));
            self.scan_charge(&mut scanned)?;
            if left != right {
                let difference = ((left as i32).wrapping_sub(right as i32)) as u64 & 0xffff_ffff;
                return Ok((difference, labels));
            }
            if string_mode && left == 0 {
                return Ok((0, labels));
            }
            index += 1;
            if index >= limit {
                return Ok((0, labels));
            }
        }
    }
}

fn xor_off(le: bool, off: u32) -> u32 {
    if le {
        off ^ 3
    } else {
        off
    }
}

fn merge_lwl(rt: u32, mem: u32, off: u32, le: bool) -> u32 {
    match xor_off(le, off) {
        0 => mem,
        1 => (mem << 8) | (rt & 0xff),
        2 => (mem << 16) | (rt & 0xffff),
        3 => (mem << 24) | (rt & 0x00ff_ffff),
        _ => rt,
    }
}

fn merge_lwr(rt: u32, mem: u32, off: u32, le: bool) -> u32 {
    match xor_off(le, off) {
        0 => (rt & 0xffff_ff00) | (mem >> 24),
        1 => (rt & 0xffff_0000) | (mem >> 16),
        2 => (rt & 0xff00_0000) | (mem >> 8),
        3 => mem,
        _ => rt,
    }
}

fn merge_swl(rt: u32, mem: u32, off: u32, le: bool) -> u32 {
    match xor_off(le, off) {
        0 => rt,
        1 => (mem & 0xff00_0000) | (rt >> 8),
        2 => (mem & 0xffff_0000) | (rt >> 16),
        3 => (mem & 0xffff_ff00) | (rt >> 24),
        _ => mem,
    }
}

fn merge_swr(rt: u32, mem: u32, off: u32, le: bool) -> u32 {
    match xor_off(le, off) {
        0 => (rt << 24) | (mem & 0x00ff_ffff),
        1 => (rt << 16) | (mem & 0xffff),
        2 => (rt << 8) | (mem & 0xff),
        3 => rt,
        _ => mem,
    }
}

fn fp_to_i32(value: f32) -> i32 {
    if !value.is_finite() {
        return if value.is_sign_negative() { i32::MIN } else { i32::MAX };
    }
    value.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

fn fp_to_i64(value: f64) -> i64 {
    if !value.is_finite() {
        return if value.is_sign_negative() { i64::MIN } else { i64::MAX };
    }
    value.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: u64 = 0x1000;

    fn enc_r(rs: u32, rt: u32, rd: u32, sa: u32, funct: u32) -> u32 {
        (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | funct
    }

    fn enc_i(op: u32, rs: u32, rt: u32, imm: i16) -> u32 {
        (op << 26) | (rs << 21) | (rt << 16) | (imm as u16 as u32)
    }

    fn enc_j(op: u32, target: u64) -> u32 {
        (op << 26) | (((target >> 2) as u32) & 0x03ff_ffff)
    }

    fn to_bytes(words: &[u32], le: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(words.len() * 4);
        for word in words {
            if le {
                out.extend_from_slice(&word.to_le_bytes());
            } else {
                out.extend_from_slice(&word.to_be_bytes());
            }
        }
        out
    }

    fn run(
        words: &[u32],
        is_mips64: bool,
        le: bool,
        args_int: &[u64],
        args_buf: &[(usize, Vec<u8>)],
        symbols: BTreeMap<String, u64>,
        got: BTreeMap<u64, String>,
        taint: bool,
        stubs: bool,
        extra_segs: Vec<(u64, Vec<u8>, bool)>,
    ) -> MipsOutcome {
        let mut segs = vec![(ENTRY, to_bytes(words, le), false)];
        segs.extend(extra_segs);
        emulate_ints(
            &segs,
            &symbols,
            &got,
            ENTRY,
            is_mips64,
            le,
            args_int,
            args_buf,
            100_000,
            16,
            1 << 20,
            1 << 20,
            1 << 16,
            5_000,
            None,
            taint,
            stubs,
        )
        .expect("emulate")
    }

    #[test]
    fn delay_slot_beq_addi_then_jr() {
        // beq $0,$0,target; addi $v0,$0,42 / target: jr $ra; nop
        let words = [
            enc_i(4, 0, 0, 1),
            enc_i(8, 0, 2, 42),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.stop_kind, "returned");
        assert_eq!(out.return_value, Some(42));
        assert_eq!(out.gpr[2], 42);
    }

    #[test]
    fn delay_slot_skips_the_instruction_after_the_slot() {
        // beq taken over a junk addi; delay still writes 42
        let words = [
            enc_i(4, 0, 0, 2),
            enc_i(8, 0, 2, 42),
            enc_i(8, 0, 2, 99),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.return_value, Some(42));
    }

    #[test]
    fn delay_slot_runs_when_branch_not_taken() {
        // bne $0,$0 never taken; delay addi 7 then addi 1 => 8
        let words = [
            enc_i(5, 0, 0, 4),
            enc_i(8, 0, 2, 7),
            enc_i(8, 2, 2, 1),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.return_value, Some(8));
    }

    #[test]
    fn mips32_le_add() {
        let words = [
            enc_i(9, 0, 2, 40),
            enc_i(9, 0, 3, 2),
            enc_r(2, 3, 2, 0, 0x21),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.stop_kind, "returned");
        assert_eq!(out.return_value, Some(42));
    }

    #[test]
    fn mips32_be_addiu() {
        let words = [
            enc_i(9, 0, 2, 41),
            enc_i(9, 2, 2, 1),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, false, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.return_value, Some(42));
    }

    #[test]
    fn mips64_dsll32_daddiu() {
        let words = [
            enc_i(0x19, 0, 2, 1),
            enc_r(0, 2, 2, 0, 0x3c),
            enc_i(0x19, 2, 2, 2),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, true, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.stop_kind, "returned");
        assert_eq!(out.return_value, Some((1u64 << 32) + 2));
    }

    #[test]
    fn taint_follows_addu_from_a0() {
        let words = [
            enc_r(4, 0, 2, 0, 0x21),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &words,
            false,
            true,
            &[0x55],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            true,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0x55));
        assert_ne!(out.reg_taint[2] & input_label(0), 0);
        assert_ne!(out.reg_taint[4] & input_label(0), 0);
        assert_eq!(out.reg_taint[0], 0);
    }

    #[test]
    fn memcpy_stub_copies_and_returns_dest() {
        let memcpy_addr = 0x8000u64;
        let words = [
            enc_i(0x3f, 29, 31, -8), // sd $ra, -8($sp) — 64-bit address calc, keeps the sentinel
            enc_j(3, memcpy_addr),
            0,
            enc_i(0x24, 4, 2, 0),    // lbu $v0, 0($a0)
            enc_i(0x37, 29, 31, -8), // ld $ra, -8($sp)
            enc_r(31, 0, 0, 0, 8),   // jr $ra
            0,
        ];
        let mut symbols = BTreeMap::new();
        symbols.insert("memcpy".into(), memcpy_addr);
        let dest = vec![0u8; 8];
        let src = b"ABCD".to_vec();
        let out = run(
            &words,
            false,
            true,
            &[0, 0, 4],
            &[(0, dest), (1, src)],
            symbols,
            BTreeMap::new(),
            true,
            true,
            vec![],
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.return_value, Some(b'A' as u64));
        assert!(out.calls.iter().any(|call| call.2 == "memcpy" && call.3 == "built-in stub"));
        assert!(out.written_ranges.iter().any(|(addr, len)| *len >= 4 && *addr >= ARGS_BASE_MIPS32));
        let producer = producer_label("memcpy");
        assert!(
            out.mem_taint_runs.iter().any(|(_, _, mask)| mask & producer != 0),
            "memcpy producer taint missing: {:?}",
            out.mem_taint_runs
        );
    }

    #[test]
    fn zero_is_hardwired() {
        let words = [
            enc_i(9, 0, 0, 99),
            enc_r(0, 0, 2, 0, 0x21),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.gpr[0], 0);
        assert_eq!(out.return_value, Some(0));
    }

    #[test]
    fn jr_delay_slot_writes_v0_before_return() {
        let words = [
            enc_r(31, 0, 0, 0, 8),
            enc_i(8, 0, 2, 77),
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.stop_kind, "returned");
        assert_eq!(out.return_value, Some(77));
        assert_eq!(out.pc, return_sentinel(false));
    }

    /// MIPS32: walk a buffer with `lbu` + `addiu a0,a0,1` in a loop. The
    /// argument buffer must sit in the low 31 bits so addiu's 32-bit
    /// sign-extension cannot collapse the pointer to near-null.
    #[test]
    fn mips32_addiu_pointer_walk_sums_bytes() {
        // sum_bytes shape: v0=0; loop: beq a1,0,done; nop; lbu t0,0(a0);
        // xor/rotate omitted — just accumulate with addu; addiu a0,1; addiu a1,-1; b loop; nop; done: jr ra; nop
        // Compact: load 5 bytes via addiu increments and xor them into v0.
        let words = [
            enc_i(9, 0, 2, 0),       // addiu $v0,$0,0
            enc_i(0x24, 4, 8, 0),    // lbu $t0,0($a0)
            enc_r(2, 8, 2, 0, 0x26), // xor $v0,$v0,$t0
            enc_i(9, 4, 4, 1),       // addiu $a0,$a0,1
            enc_i(0x24, 4, 8, 0),    // lbu $t0,0($a0)
            enc_r(2, 8, 2, 0, 0x26),
            enc_i(9, 4, 4, 1),
            enc_i(0x24, 4, 8, 0),
            enc_r(2, 8, 2, 0, 0x26),
            enc_i(9, 4, 4, 1),
            enc_i(0x24, 4, 8, 0),
            enc_r(2, 8, 2, 0, 0x26),
            enc_i(9, 4, 4, 1),
            enc_i(0x24, 4, 8, 0),
            enc_r(2, 8, 2, 0, 0x26),
            enc_r(31, 0, 0, 0, 8),   // jr $ra
            0,
        ];
        let buf = vec![0x01, 0x02, 0x03, 0x04, 0x05];
        for le in [true, false] {
            let out = run(
                &words,
                false,
                le,
                &[],
                &[(0, buf.clone())],
                BTreeMap::new(),
                BTreeMap::new(),
                false,
                false,
                vec![],
            );
            assert_eq!(out.stop_kind, "returned", "le={le}: {}", out.stop_detail);
            assert_eq!(out.return_value, Some(0x01 ^ 0x02 ^ 0x03 ^ 0x04 ^ 0x05));
            assert_eq!(out.gpr[REG_A0], ARGS_BASE_MIPS32 + 4);
            assert!(
                out.gpr[REG_A0] < 0x8000_0000,
                "pointer must stay in the low 31 bits after addiu"
            );
        }
    }

    #[test]
    fn mips32_buffer_base_is_low_32() {
        let words = [enc_r(31, 0, 0, 0, 8), 0];
        let out = run(
            &words,
            false,
            true,
            &[],
            &[(0, vec![0xaa, 0xbb])],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.gpr[REG_A0], ARGS_BASE_MIPS32);
        assert_ne!(ARGS_BASE_MIPS32, ARGS_BASE);
    }

    #[test]
    fn lwl_lwr_tables_match_the_isa() {
        let word = 0x1122_3344u32;
        let rt = 0xaabb_ccdd;
        // BE LWL off 0 is the whole word.
        assert_eq!(merge_lwl(rt, word, 0, false), word);
        assert_eq!(merge_lwl(rt, word, 1, false), 0x2233_44dd);
        // LE LWL off 3 is the whole word; off 0 replaces the MSB with the LSB of mem.
        assert_eq!(merge_lwl(rt, word, 3, true), word);
        assert_eq!(merge_lwl(rt, word, 0, true), 0x44bb_ccdd);
        // LE LWR off 0 is the whole word.
        assert_eq!(merge_lwr(rt, word, 0, true), word);
        assert_eq!(merge_lwr(rt, word, 3, false), word);
    }

    #[test]
    fn add_s_and_mfc1() {
        let words = [
            enc_i(0x0f, 0, 8, 0x3f80),                      // lui $t0, 0x3f80 ; 1.0f
            (0x11 << 26) | (4 << 21) | (8 << 16),           // mtc1 $t0, $f0
            enc_i(0x0f, 0, 8, 0x4000),                      // lui $t0, 0x4000 ; 2.0f
            (0x11 << 26) | (4 << 21) | (8 << 16) | (2 << 11), // mtc1 $t0, $f2
            (0x11 << 26) | (16 << 21) | (2 << 16) | (4 << 6), // add.s $f4, $f0, $f2
            (0x11 << 26) | (2 << 16) | (4 << 11),            // mfc1 $v0, $f4
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(&words, false, true, &[], &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.return_value, Some(3.0f32.to_bits() as u64));
    }

    #[test]
    fn o32_fp_sum3_stack_double_is_mapped() {
        // mtc1 a2,$f0; cvt.d.w; add.d $f0,$f0,$f12; ldc1 $f2,16(sp); jr ra; add.d $f0,$f0,$f2
        let words = [
            0x4486_0000u32,
            0x4680_0021,
            0x462c_0000,
            0xd7a2_0010,
            0x03e0_0008,
            0x4622_0000,
        ];
        let args = [
            ArgSpec::Float {
                bits: 1.5f64.to_bits(),
                single: false,
            },
            ArgSpec::Int(4),
            ArgSpec::Float {
                bits: 2.25f64.to_bits(),
                single: false,
            },
        ];
        for little in [true, false] {
            let segs = vec![(ENTRY, to_bytes(&words, little), false)];
            let out = emulate(
                &segs,
                &BTreeMap::new(),
                &BTreeMap::new(),
                ENTRY,
                false,
                little,
                &args,
                false,
                &[],
                100_000,
                16,
                1 << 20,
                1 << 20,
                1 << 16,
                5_000,
                None,
                false,
                false,
                0,
            )
            .unwrap_or_else(|e| panic!("emulate little={little}: {e}"));
            assert_eq!(out.stop_kind, "returned", "{} {}", little, out.stop_detail);
            let sum = f64::from_bits(out.fpr[0]);
            assert!(
                (sum - 7.75).abs() < 1e-12,
                "little={little} $f0={sum} detail={}",
                out.stop_detail
            );
        }
    }

    #[test]
    fn o32_dstack_third_double_from_stack() {
        // add.d $f0,$f14,$f14; add.d $f0,$f0,$f12; lui; ldc1 const; ldc1 16(sp); mul.d; jr; add.d
        // Simplified: just load third double from 16(sp) and add to $f12+$f14*2 path
        // uses the same stack write as production: a in f12, b in f14, c at 16(sp).
        let words = [
            0x462e_7000u32, // add.d $f0, $f14, $f14
            0x462c_0000,    // add.d $f0, $f0, $f12
            0xd7a2_0010,    // ldc1 $f2, 16($sp)
            0x4622_0000,    // add.d $f0, $f0, $f2
            0x03e0_0008,    // jr $ra
            0,              // nop
        ];
        let args = [
            ArgSpec::Float {
                bits: 1.0f64.to_bits(),
                single: false,
            },
            ArgSpec::Float {
                bits: 2.0f64.to_bits(),
                single: false,
            },
            ArgSpec::Float {
                bits: 3.0f64.to_bits(),
                single: false,
            },
        ];
        for little in [true, false] {
            let segs = vec![(ENTRY, to_bytes(&words, little), false)];
            let out = emulate(
                &segs,
                &BTreeMap::new(),
                &BTreeMap::new(),
                ENTRY,
                false,
                little,
                &args,
                false,
                &[],
                100_000,
                16,
                1 << 20,
                1 << 20,
                1 << 16,
                5_000,
                None,
                false,
                false,
                0,
            )
            .unwrap_or_else(|e| panic!("dstack little={little}: {e}"));
            assert_eq!(out.stop_kind, "returned", "{} {}", little, out.stop_detail);
            let sum = f64::from_bits(out.fpr[0]);
            // 2*b + a + c = 4 + 1 + 3 = 8 (no *4 on c in this reduced fixture)
            assert!(
                (sum - 8.0).abs() < 1e-12,
                "little={little} $f0={sum}"
            );
        }
    }

    #[test]
    fn fp_abi_places_doubles_in_f12_f13() {
        // add.d $f0, $f12, $f13; jr $ra; nop — 1.5 and 2.5 arrive in $f12/$f13.
        let add_d = (0x11 << 26) | (17 << 21) | (13 << 16) | (12 << 11);
        let words = [add_d, enc_r(31, 0, 0, 0, 8), 0];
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
        let segs = vec![(ENTRY, to_bytes(&words, true), false)];
        let out = emulate(
            &segs,
            &BTreeMap::new(),
            &BTreeMap::new(),
            ENTRY,
            true,
            true,
            &args,
            false,
            &[],
            100_000,
            16,
            1 << 20,
            1 << 20,
            1 << 16,
            5_000,
            None,
            false,
            false,
            0,
        )
        .expect("emulate");
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        let sum = f64::from_bits(out.fpr[0]);
        assert!((sum - 4.0).abs() < 1e-12, "$f0={sum}");
        assert_eq!(out.gpr[REG_A0], 0, "n64 doubles must not occupy $a0");
        assert_eq!(out.gpr[REG_A0 + 1], 0, "n64 doubles must not occupy $a1");
        assert_eq!(f64::from_bits(out.fpr[12]), 1.5);
        assert_eq!(f64::from_bits(out.fpr[13]), 2.5);
    }

    #[test]
    fn n64_uses_a4_through_a7() {
        // addu $v0, $a4, $a7  (regs 8 and 11) then jr
        let words = [
            enc_r(8, 11, 2, 0, 0x21),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let mut args = [0u64; 8];
        args[4] = 20;
        args[7] = 22;
        let out = run(&words, true, true, &args, &[], BTreeMap::new(), BTreeMap::new(), false, false, vec![]);
        assert_eq!(out.return_value, Some(42));
    }

    fn enc_special3(rs: u32, rt: u32, msb_or_rd: u32, sa: u32, funct: u32) -> u32 {
        (0x1f << 26) | (rs << 21) | (rt << 16) | (msb_or_rd << 11) | (sa << 6) | funct
    }

    #[test]
    fn bit_extract_insert_helpers() {
        assert_eq!(bit_extract(0x1111_2222_3333_4444, 0, 32), 0x3333_4444);
        assert_eq!(bit_extract(0x1111_2222_3333_4444, 32, 16), 0x2222);
        assert_eq!(bit_extract(0xabcd_ef01_2345_6789, 4, 8), 0x78);
        assert_eq!(
            bit_insert(0xffff_ffff_ffff_ffff, 0x1234, 16, 16),
            0xffff_ffff_1234_ffff
        );
        assert_eq!(bit_insert(0, 0xaa, 8, 8), 0xaa00);
        assert_eq!(dsbh(0x0123_4567_89ab_cdef), 0x2301_6745_ab89_efcd);
        assert_eq!(dshd(0x0123_4567_89ab_cdef), 0xcdef_89ab_4567_0123);
    }

    #[test]
    fn dext_zero_extends_low_32_in_jr_delay_slot() {
        // Real clang -O2 pattern: jr $ra ; dext $v0, $v0, 0, 32
        let words = [
            enc_r(4, 0, 2, 0, 0x2d),            // daddu $v0, $a0, $0
            enc_r(31, 0, 0, 0, 8),              // jr $ra
            enc_special3(2, 2, 31, 0, 0x03),    // dext $v0, $v0, 0, 32
        ];
        let out = run(
            &words,
            true,
            true,
            &[0xdead_beef_0000_1337],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.stop_kind, "returned", "{}", out.stop_detail);
        assert_eq!(out.return_value, Some(0x1337));
    }

    #[test]
    fn dext_dextu_dextm_known_values() {
        // dext $v0, $a0, 16, 16 → bits [31:16]
        let dext = [
            enc_special3(4, 2, 15, 16, 0x03),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &dext,
            true,
            true,
            &[0x0000_00ab_cdef_0123],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            true,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0xcdef));
        assert_ne!(out.reg_taint[2] & input_label(0), 0);

        // dextu $v0, $a0, 0, 16 → bits [47:32] (pos = 0+32)
        let dextu = [
            enc_special3(4, 2, 15, 0, 0x02),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &dextu,
            true,
            true,
            &[0x0123_4567_89ab_cdef],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0x4567));

        // dextm $v0, $a0, 0, 40 → bits [39:0] (size = 7+1+32 = 40)
        let dextm = [
            enc_special3(4, 2, 7, 0, 0x01),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &dextm,
            true,
            true,
            &[0xffff_005f_ffff_ffff],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0x5f_ffff_ffff));
    }

    #[test]
    fn dins_dinsu_dinsm_known_values() {
        // dins $v0, $a1, 8, 8 with v0=a0: insert low 8 of a1 at bit 8
        // msb = pos+size-1 = 15
        let dins = [
            enc_r(4, 0, 2, 0, 0x2d),            // daddu $v0, $a0, $0
            enc_special3(5, 2, 15, 8, 0x07),    // dins $v0, $a1, 8, 8
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &dins,
            true,
            true,
            &[0x1111_2222_3333_4444, 0xaa],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            true,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0x1111_2222_3333_aa44));
        assert_ne!(out.reg_taint[2] & input_label(0), 0);
        assert_ne!(out.reg_taint[2] & input_label(1), 0);

        // dinsu $v0, $a1, 0, 16 → insert at pos 32, size 16; msb field = size-1 = 15
        let dinsu = [
            enc_r(4, 0, 2, 0, 0x2d),
            enc_special3(5, 2, 15, 0, 0x06),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &dinsu,
            true,
            true,
            &[0xffff_0000_ffff_ffff, 0xabcd],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0xffff_abcd_ffff_ffff));

        // dinsm $v0, $a1, 0, 40 → size = msb-sa+1+32; msb=7 → size=40
        let dinsm = [
            enc_r(4, 0, 2, 0, 0x2d),
            enc_special3(5, 2, 7, 0, 0x05),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &dinsm,
            true,
            true,
            &[0xffff_0000_0000_0000, 0x5f_ffff_ffff],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0xffff_005f_ffff_ffff));
    }

    #[test]
    fn ext_ins_32bit() {
        // ext $v0, $a0, 4, 8 → bits [11:4] of 0xabc = 0xab
        let ext = [
            enc_special3(4, 2, 7, 4, 0x00),
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &ext,
            false,
            true,
            &[0x0000_0abc],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(0xab));

        // ins $v0, $a1, 8, 8 into a0 copy
        let ins = [
            enc_r(4, 0, 2, 0, 0x21),            // addu $v0, $a0, $0
            enc_special3(5, 2, 15, 8, 0x04),    // ins $v0, $a1, 8, 8
            enc_r(31, 0, 0, 0, 8),
            0,
        ];
        let out = run(
            &ins,
            false,
            true,
            &[0x1122_3344, 0xee],
            &[],
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            false,
            vec![],
        );
        assert_eq!(out.return_value, Some(w32(0x1122_ee44)));
    }

    /// Real clang -O2 `check_gate` instruction words (MIPS64), including
    /// DEXT in the `jr ra` delay slot.
    const CHECK_GATE_WORDS: &[u32] = &[
        0x9081_0000, 0x2402_0042, 0x1422_0007, 0x0000_0000, 0x9081_0001, 0x9082_0002,
        0x0041_0826, 0x2403_0055, 0x1023_0002, 0x2402_1337, 0x2402_0000, 0x03e0_0008,
        0x7c42_f803, 0x0000_0000,
    ];

    /// Minimal ELF64 EM_MIPS executable with one PT_LOAD holding
    /// `check_gate` and a `.symtab` entry naming it. Built in memory.
    fn mips64_elf_check_gate(little: bool) -> Vec<u8> {
        let put_u16 = |out: &mut [u8], v: u16| {
            if little {
                out.copy_from_slice(&v.to_le_bytes());
            } else {
                out.copy_from_slice(&v.to_be_bytes());
            }
        };
        let put_u32 = |out: &mut [u8], v: u32| {
            if little {
                out.copy_from_slice(&v.to_le_bytes());
            } else {
                out.copy_from_slice(&v.to_be_bytes());
            }
        };
        let put_u64 = |out: &mut [u8], v: u64| {
            if little {
                out.copy_from_slice(&v.to_le_bytes());
            } else {
                out.copy_from_slice(&v.to_be_bytes());
            }
        };

        let mut code = Vec::with_capacity(CHECK_GATE_WORDS.len() * 4);
        for &w in CHECK_GATE_WORDS {
            let mut word = [0u8; 4];
            put_u32(&mut word, w);
            code.extend_from_slice(&word);
        }

        let vaddr = 0x1000u64;
        let phoff = 64u64;
        let code_off = 64 + 56; // after ELF header + one PT_LOAD
        let sym_off = code_off + code.len();
        let nsyms = 2usize; // null + check_gate
        let str_off = sym_off + nsyms * 24;
        let strtab = b"\0check_gate\0";
        let shstr_off = str_off + strtab.len();
        let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
        let shoff = shstr_off + shstrtab.len();
        let shnum = 5u16; // null, .text, .symtab, .strtab, .shstrtab
        let total = shoff + shnum as usize * 64;
        let mut b = vec![0u8; total];

        // ELF64 header
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELF64
        b[5] = if little { 1 } else { 2 };
        b[6] = 1;
        put_u16(&mut b[16..18], 2); // ET_EXEC
        put_u16(&mut b[18..20], 8); // EM_MIPS
        put_u32(&mut b[20..24], 1); // EV_CURRENT
        put_u64(&mut b[24..32], vaddr); // e_entry
        put_u64(&mut b[32..40], phoff);
        put_u64(&mut b[40..48], shoff as u64);
        put_u32(&mut b[48..52], 0x8000_0007); // EF_MIPS_ARCH_64R2 | noreorder|pic|cpic
        put_u16(&mut b[52..54], 64); // e_ehsize
        put_u16(&mut b[54..56], 56); // e_phentsize
        put_u16(&mut b[56..58], 1); // e_phnum
        put_u16(&mut b[58..60], 64); // e_shentsize
        put_u16(&mut b[60..62], shnum);
        put_u16(&mut b[62..64], 4); // e_shstrndx

        // PT_LOAD
        let ph = phoff as usize;
        put_u32(&mut b[ph..ph + 4], 1); // PT_LOAD
        put_u32(&mut b[ph + 4..ph + 8], 5); // PF_R|PF_X
        put_u64(&mut b[ph + 8..ph + 16], code_off as u64);
        put_u64(&mut b[ph + 16..ph + 24], vaddr);
        put_u64(&mut b[ph + 24..ph + 32], vaddr);
        put_u64(&mut b[ph + 32..ph + 40], code.len() as u64);
        put_u64(&mut b[ph + 40..ph + 48], code.len() as u64);
        put_u64(&mut b[ph + 48..ph + 56], 0x1000);

        b[code_off..code_off + code.len()].copy_from_slice(&code);

        // .symtab: null + GLOBAL FUNC check_gate
        // entry 0 is already zero
        let sym1 = sym_off + 24;
        put_u32(&mut b[sym1..sym1 + 4], 1); // st_name -> "check_gate"
        b[sym1 + 4] = 0x12; // STB_GLOBAL << 4 | STT_FUNC
        put_u16(&mut b[sym1 + 6..sym1 + 8], 1); // st_shndx = .text
        put_u64(&mut b[sym1 + 8..sym1 + 16], vaddr);
        put_u64(&mut b[sym1 + 16..sym1 + 24], code.len() as u64);

        b[str_off..str_off + strtab.len()].copy_from_slice(strtab);
        b[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

        // Section headers
        // 0: null (already zero)
        // 1: .text
        let sh1 = shoff + 64;
        put_u32(&mut b[sh1..sh1 + 4], 1); // ".text"
        put_u32(&mut b[sh1 + 4..sh1 + 8], 1); // SHT_PROGBITS
        put_u64(&mut b[sh1 + 8..sh1 + 16], 6); // SHF_ALLOC|SHF_EXECINSTR
        put_u64(&mut b[sh1 + 16..sh1 + 24], vaddr);
        put_u64(&mut b[sh1 + 24..sh1 + 32], code_off as u64);
        put_u64(&mut b[sh1 + 32..sh1 + 40], code.len() as u64);
        put_u64(&mut b[sh1 + 48..sh1 + 56], 4); // addralign
        // 2: .symtab
        let sh2 = shoff + 128;
        put_u32(&mut b[sh2..sh2 + 4], 7); // ".symtab"
        put_u32(&mut b[sh2 + 4..sh2 + 8], 2); // SHT_SYMTAB
        put_u64(&mut b[sh2 + 24..sh2 + 32], sym_off as u64);
        put_u64(&mut b[sh2 + 32..sh2 + 40], (nsyms * 24) as u64);
        put_u32(&mut b[sh2 + 40..sh2 + 44], 3); // link -> .strtab
        put_u32(&mut b[sh2 + 44..sh2 + 48], 1); // info = first non-local
        put_u64(&mut b[sh2 + 48..sh2 + 56], 8);
        put_u64(&mut b[sh2 + 56..sh2 + 64], 24); // entsize
        // 3: .strtab
        let sh3 = shoff + 192;
        put_u32(&mut b[sh3..sh3 + 4], 15); // ".strtab"
        put_u32(&mut b[sh3 + 4..sh3 + 8], 3); // SHT_STRTAB
        put_u64(&mut b[sh3 + 24..sh3 + 32], str_off as u64);
        put_u64(&mut b[sh3 + 32..sh3 + 40], strtab.len() as u64);
        put_u64(&mut b[sh3 + 48..sh3 + 56], 1);
        // 4: .shstrtab
        let sh4 = shoff + 256;
        put_u32(&mut b[sh4..sh4 + 4], 23); // ".shstrtab"
        put_u32(&mut b[sh4 + 4..sh4 + 8], 3); // SHT_STRTAB
        put_u64(&mut b[sh4 + 24..sh4 + 32], shstr_off as u64);
        put_u64(&mut b[sh4 + 32..sh4 + 40], shstrtab.len() as u64);
        put_u64(&mut b[sh4 + 48..sh4 + 56], 1);

        b
    }

    fn emulate_built_mips64(little: bool) {
        let label = if little { "mips64le" } else { "mips64be" };
        let bytes = mips64_elf_check_gate(little);
        let elf = crate::application::stdio_service::emulation::parse_emu_elf(&bytes).expect("elf");
        assert!(matches!(
            elf.arch,
            crate::application::stdio_service::emulation::Arch::Mips64
        ));
        assert_eq!(
            matches!(
                elf.endian,
                crate::application::stdio_service::emulation::Endian::Little
            ),
            little
        );
        let entry = *elf.syms.get("check_gate").expect("check_gate");
        let segs: Vec<(u64, Vec<u8>, bool)> = elf
            .segs
            .iter()
            .map(|s| (s.vaddr, s.data.clone(), s.writable))
            .collect();
        let gate = vec![0x42u8, 0x10, 0x45, 0x00];
        let out = emulate_ints(
            &segs,
            &elf.syms,
            &elf.got_symbols,
            entry,
            true,
            little,
            &[],
            &[(0, gate)],
            100_000,
            16,
            1 << 20,
            1 << 20,
            1 << 16,
            5_000,
            None,
            false,
            true,
        )
        .expect("emulate");
        assert_eq!(out.stop_kind, "returned", "{label}: {}", out.stop_detail);
        assert_eq!(out.return_value, Some(0x1337), "{label}");

        let bad = vec![0x42u8, 0x10, 0x46, 0x00];
        let out = emulate_ints(
            &segs,
            &elf.syms,
            &elf.got_symbols,
            entry,
            true,
            little,
            &[],
            &[(0, bad)],
            100_000,
            16,
            1 << 20,
            1 << 20,
            1 << 16,
            5_000,
            None,
            false,
            true,
        )
        .expect("emulate bad");
        assert_eq!(out.return_value, Some(0), "{label} bad gate");
    }

    #[test]
    fn real_mips64_be_check_gate() {
        emulate_built_mips64(false);
    }

    #[test]
    fn real_mips64_le_check_gate() {
        emulate_built_mips64(true);
    }
}
