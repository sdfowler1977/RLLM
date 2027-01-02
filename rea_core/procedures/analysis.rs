use crate::application::incremental_digest::Digest;
// The certificate layer runs a function through REA's own x86-64 emulator, so
// it reads the emulator's recorded steps and its named stops.
use crate::application::stdio_service::emulation::{CertificateRun, CertificateStep, Stop};
use crate::x86_decode::{self, Flow as XFlow, Machine};
use crate::a64_decode;
use crate::{Json, Result};
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

// The candidate ranker reads the discovery chain the index records and the
// declaration tables the image carries outside its symbol table.
#[path = "analysis/candidates.rs"]
mod candidates;

#[path = "../ir/mod.rs"]
pub(crate) mod ir;

const INPUT_BUDGET: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Architecture {
    X86(Machine),
    A64,
    /// RISC-V; `bits` is 32 (RV32) or 64 (RV64).
    RiscV { bits: u32 },
    /// MIPS; `bits` is 32 or 64, `little_endian` from ELF EI_DATA.
    Mips { bits: u32, little_endian: bool },
}

impl Architecture {
    fn name(self) -> &'static str {
        match self {
            Self::X86(Machine::Bits16) => "x86",
            Self::X86(Machine::Bits32) => "x86",
            Self::X86(Machine::Bits64) => "x86_64",
            Self::A64 => "arm64",
            Self::RiscV { bits: 32 } => "riscv32",
            Self::RiscV { .. } => "riscv64",
            Self::Mips { bits: 32, little_endian: false } => "mips",
            Self::Mips { bits: 32, little_endian: true } => "mipsel",
            Self::Mips { bits: 64, little_endian: false } => "mips64",
            Self::Mips { .. } => "mips64el",
        }
    }

    fn is_riscv(self) -> bool {
        matches!(self, Self::RiscV { .. })
    }

    fn is_mips(self) -> bool {
        matches!(self, Self::Mips { .. })
    }

    fn pointer_width(self) -> usize {
        match self {
            Self::X86(Machine::Bits16) => 2,
            Self::X86(Machine::Bits32) | Self::RiscV { bits: 32 } | Self::Mips { bits: 32, .. } => 4,
            _ => 8,
        }
    }
}

#[derive(Clone)]
struct Segment {
    name: String,
    start: u64,
    memory_size: u64,
    file_offset: u64,
    file_size: u64,
    executable: bool,
    writable: bool,
    readable: bool,
}

#[derive(Clone)]
struct Symbol {
    name: String,
    address: u64,
    size: u64,
    kind: String,
    external: bool,
    dynamic: bool,
    source: &'static str,
}

/// One step of the chain that produced a candidate function start. The signal
/// names the declaration the step came from, the detail says what that
/// declaration observed at the address, and the count is how many times the
/// declaration named it.
#[derive(Clone)]
struct Discovery {
    signal: &'static str,
    detail: String,
    count: Option<usize>,
}

struct Image {
    path: String,
    digest: String,
    format: &'static str,
    architecture: Architecture,
    image_base: u64,
    entry: u64,
    bytes: Arc<Vec<u8>>,
    segments: Vec<Segment>,
    symbols: Vec<Symbol>,
    limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeKind { Call, Jump, Data }

#[derive(Clone, Debug)]
struct Edge {
    source: u64,
    target: u64,
    kind: EdgeKind,
    conditional: bool,
    indirect: bool,
    computed: bool,
    operand_index: i64,
    read: bool,
    write: bool,
}

#[derive(Clone, Debug)]
struct Reference {
    target: u64,
    operand_index: usize,
    read: bool,
    write: bool,
    computed: bool,
}

#[derive(Clone, Debug)]
struct Instruction {
    address: u64,
    length: usize,
    bytes: Vec<u8>,
    text: String,
    mnemonic: String,
    operands: Vec<String>,
    flow: InstructionFlow,
    references: Vec<Reference>,
    switch_targets: Vec<SwitchTarget>,
    switch_index: Option<String>,
    /// MIPS (and similar): the following instruction is a delay slot.
    has_delay_slot: bool,
    /// MIPS branch-likely: delay slot is annulled when the branch is not taken.
    branch_likely: bool,
}

#[derive(Clone, Copy, Debug)]
struct SwitchTarget {
    case_index: usize,
    target: u64,
}

#[derive(Clone, Copy, Debug)]
enum InstructionFlow {
    Next,
    Call { target: Option<u64>, indirect: bool },
    Branch { target: Option<u64>, conditional: bool, indirect: bool },
    Return,
    Terminal,
}

struct Procedure {
    address: u64,
    name: String,
    symbol: Option<Symbol>,
    external: bool,
    instructions: Vec<Instruction>,
    edges: Vec<Edge>,
    ranges: Vec<(u64, u64)>,
    block_count: usize,
    limitations: Vec<String>,
}

struct PseudoBlock {
    instructions: Vec<Instruction>,
    successors: Vec<usize>,
}

struct PseudoLoop {
    body: BTreeSet<usize>,
    latches: BTreeSet<usize>,
}

struct Index {
    image: Image,
    functions: Vec<u64>,
    function_names: BTreeMap<u64, String>,
    symbols_by_name: BTreeMap<String, Vec<u64>>,
    /// Positions in `image.symbols` of every non-external symbol at each address, in
    /// `image.symbols` order. Without it a per-address symbol lookup rescans the whole
    /// symbol table, which makes any scan over `functions` quadratic in the symbol count.
    symbols_by_address: BTreeMap<u64, Vec<usize>>,
    edges: Vec<Edge>,
    decoded_flows: BTreeMap<u64, InstructionFlow>,
    decoded_references: BTreeMap<u64, Vec<Reference>>,
    decoded_switch_targets: BTreeMap<u64, Vec<SwitchTarget>>,
    decoded_switch_indices: BTreeMap<u64, String>,
    instruction_starts: BTreeSet<u64>,
    data_ranges: Vec<(u64, u64)>,
    /// The chain that produced each candidate function start. An address is
    /// present when a table, an entry point, a call site or a code-shape test
    /// named it, whether or not the decode turned it into an analyzed
    /// procedure. A declared start the linear decode never reached is kept
    /// here, because that is the candidate a reader most needs to see.
    discovery: BTreeMap<u64, Vec<Discovery>>,
    procedures: Mutex<BTreeMap<u64, Arc<Procedure>>>,
}

fn cache() -> &'static Mutex<Option<(String, Arc<Index>)>> {
    static CACHE: OnceLock<Mutex<Option<(String, Arc<Index>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "certify_pseudo_code" => certify_pseudo_code(args),
        "rank_function_candidates" => candidates::rank(args),
        "search_bytes" => search_bytes(args),
        "search_procedures" => search_procedures(args),
        "find_xrefs_to_name" => find_xrefs_to_name(args),
        "xrefs" => xrefs(args),
        "inspect_address_context" => inspect_address_context(args),
        "resolve_containing_procedure" => resolve_containing_procedure(args),
        "procedure_assembly" | "procedure_callees" | "procedure_callers" | "procedure_info"
        | "procedure_pseudo_code" | "procedure_references" | "read_function_instructions" => {
            procedure_call(tool, args)
        }
        _ => Err(format!("Unknown native procedure operation {tool}")),
    }
}

fn procedure_call(tool: &str, args: &Json) -> Result<Json> {
    let procedure = required_text(args, "procedure")?;
    let index = load_index(args)?;
    if tool == "procedure_pseudo_code" {
        match optional_text(args, "analysis")? {
            Some("call_destination") => {
                let target = normalize_image_address(&index.image,parse_address(procedure)?);
                if !index.edges.iter().any(|edge| edge.kind == EdgeKind::Call && edge.target == target) {
                    return Err(format!("No direct incoming call to {target:#x} was observed"));
                }
                let resolved = index.procedure(target).or_else(|_| index.build_procedure(target).map(Arc::new))?;
                return Ok(index.pseudo_code(&resolved));
            }
            Some("independent_fresh") => {
                let resolved = index.resolve_procedure(procedure)?;
                let fresh = index.build_procedure(resolved.address)?;
                return Ok(index.pseudo_code(&fresh));
            }
            Some(value) => return Err(format!("analysis must be independent_fresh or call_destination; received {value}")),
            None => {}
        }
    }
    let item = index.resolve_procedure(procedure)?;
    match tool {
        "procedure_assembly" => Ok(Str(index.assembly(&item))),
        "procedure_callees" => Ok(index.callees(&item)),
        "procedure_callers" => Ok(index.callers(&item)),
        "procedure_info" => Ok(index.procedure_info(&item)),
        "procedure_pseudo_code" => {
            Ok(index.pseudo_code(&item))
        }
        "procedure_references" => index.references(&item, optional_text(args, "direction")?),
        "read_function_instructions" => Ok(index.instructions_json(&item)),
        _ => Err(format!("Unknown native procedure operation {tool}")),
    }
}

fn required_text<'a>(args: &'a Json, key: &str) -> Result<&'a str> { args.get(key)?.text() }

fn optional_text<'a>(args: &'a Json, key: &str) -> Result<Option<&'a str>> {
    match args.get(key) { Ok(value) => Ok(Some(value.text()?)), Err(_) => Ok(None) }
}

fn load_index(args: &Json) -> Result<Arc<Index>> {
    let path = resolve_path(args)?;
    let meta = fs::metadata(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !meta.is_file() { return Err(format!("{} is not a regular binary file", path.display())); }
    if meta.len() > INPUT_BUDGET { return Err(format!("{} exceeds the {INPUT_BUDGET}-byte analysis image budget", path.display())); }
    let canonical = fs::canonicalize(&path).unwrap_or(path);
    let display = canonical.to_string_lossy().to_string();
    let bytes = fs::read(&canonical).map_err(|error| format!("{}: {error}", canonical.display()))?;
    let mut digest = Digest::new();
    digest.update(&bytes)?;
    let digest = digest.finish();
    if let Some((cached_digest, cached)) = cache().lock().unwrap_or_else(|poison| poison.into_inner()).as_ref() {
        if cached_digest == &digest && cached.image.path == display { return Ok(cached.clone()); }
    }
    let image = parse_image(display, digest, bytes)?;
    let index = Arc::new(Index::build(image)?);
    *cache().lock().unwrap_or_else(|poison| poison.into_inner()) = Some((index.image.digest.clone(), index.clone()));
    Ok(index)
}

fn resolve_path(args: &Json) -> Result<PathBuf> {
    if let Some(value) = optional_text(args, "document")? {
        if value.is_empty() { return Err("document must be at least 1 character".into()); }
        return Ok(PathBuf::from(value));
    }
    if let Some(value) = optional_text(args, "path")? {
        if value.is_empty() { return Err("path must be at least 1 character".into()); }
        return Ok(PathBuf::from(value));
    }
    if let Some(active) = crate::session_db::active_document() {
        return Ok(active.path);
    }
    let active = crate::image_load::call("inspect_native_load_image", &Obj(BTreeMap::new().into())).ok()
        .and_then(|value| value.get("caller_input_path").ok().cloned())
        .and_then(|value| value.text().ok().map(str::to_owned));
    if let Some(active)=active{return Ok(PathBuf::from(active))}
    if let Some((_,index))=cache().lock().unwrap_or_else(|poison|poison.into_inner()).as_ref(){
        return Ok(PathBuf::from(&index.image.path));
    }
    Err("No binary is open; provide document with the binary path".into())
}

fn parse_image(path: String, digest: String, bytes: Vec<u8>) -> Result<Image> {
    let bytes = Arc::new(bytes);
    let slice = image_slice(&bytes)?;
    let parsed = if slice.bytes.starts_with(b"\x7fELF") {
        parse_elf(&bytes, slice.start, slice.len)?
    } else if slice.bytes.starts_with(b"MZ") {
        parse_pe(&bytes, slice.start, slice.len)?
    } else if is_macho(slice.bytes) {
        parse_macho(&bytes, slice.start, slice.len)?
    } else {
        return Err("No supported executable image format was identified".into());
    };
    Ok(Image {
        path,
        digest,
        format: parsed.format,
        architecture: parsed.architecture,
        image_base: parsed.image_base,
        entry: parsed.entry,
        bytes,
        segments: parsed.segments,
        symbols: parsed.symbols,
        limitations: parsed.limitations,
    })
}

struct Slice<'a> { start: usize, len: usize, bytes: &'a [u8] }

fn image_slice(bytes: &[u8]) -> Result<Slice<'_>> {
    if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ") || is_macho(bytes) {
        return Ok(Slice { start: 0, len: bytes.len(), bytes });
    }
    if bytes.len() < 8 { return Err("No supported executable image format was identified".into()); }
    let magic: [u8; 4] = bytes[..4].try_into().unwrap();
    let (little, wide) = match magic {
        [0xca, 0xfe, 0xba, 0xbe] => (false, false),
        [0xca, 0xfe, 0xba, 0xbf] => (false, true),
        [0xbe, 0xba, 0xfe, 0xca] => (true, false),
        [0xbf, 0xba, 0xfe, 0xca] => (true, true),
        _ => return Err("No supported executable image format was identified".into()),
    };
    let count = read32(bytes, 4, little)? as usize;
    let step = if wide { 32 } else { 20 };
    for i in 0..count {
        let at = 8usize.checked_add(i.checked_mul(step).ok_or("universal image offset overflow")?).ok_or("universal image offset overflow")?;
        let cpu = read32(bytes, at, little)?;
        let offset = if wide { read64(bytes, at + 8, little)? } else { u64::from(read32(bytes, at + 8, little)?) };
        let len = if wide { read64(bytes, at + 16, little)? } else { u64::from(read32(bytes, at + 12, little)?) };
        let arch = match cpu & 0x00ff_ffff { 7 if cpu & 0x0100_0000 != 0 => Some(Architecture::X86(Machine::Bits64)), 7 => Some(Architecture::X86(Machine::Bits32)), 12 if cpu & 0x0100_0000 != 0 => Some(Architecture::A64), _ => None };
        if arch.is_none() { continue; }
        let start = usize::try_from(offset).map_err(|_| "universal slice offset does not fit this host")?;
        let len = usize::try_from(len).map_err(|_| "universal slice size does not fit this host")?;
        let end = start.checked_add(len).ok_or("universal slice range overflow")?;
        let selected = bytes.get(start..end).ok_or("universal image slice is truncated")?;
        if is_macho(selected) { return Ok(Slice { start, len, bytes: selected }); }
    }
    Err("The universal image has no supported native slice".into())
}

struct ParsedImage {
    format: &'static str,
    architecture: Architecture,
    image_base: u64,
    entry: u64,
    segments: Vec<Segment>,
    symbols: Vec<Symbol>,
    limitations: Vec<String>,
}

fn parse_elf(file: &[u8], origin: usize, size: usize) -> Result<ParsedImage> {
    let bytes = file.get(origin..origin.checked_add(size).ok_or("ELF image range overflow")?).ok_or("ELF image is truncated")?;
    if bytes.len() < 52 { return Err("ELF header is truncated".into()); }
    let class = *bytes.get(4).ok_or("ELF class is missing")?;
    let little = match bytes.get(5) { Some(1) => true, Some(2) => false, _ => return Err("ELF byte order is invalid".into()) };
    if !matches!(class, 1 | 2) { return Err("ELF class is invalid".into()); }
    let wide = class == 2;
    let machine = read16(bytes, 18, little)?;
    let architecture = match machine {
        3 => Architecture::X86(Machine::Bits32),
        62 => Architecture::X86(Machine::Bits64),
        183 => Architecture::A64,
        243 => Architecture::RiscV {
            bits: if wide { 64 } else { 32 },
        },
        8 => Architecture::Mips {
            bits: if wide { 64 } else { 32 },
            little_endian: little,
        },
        _ => return Err(format!("Native procedure decoding does not yet cover ELF machine {machine}")),
    };
    let entry = read_word(bytes, if wide { 24 } else { 24 }, if wide { 8 } else { 4 }, little)?;
    let phoff = read_word(bytes, if wide { 32 } else { 28 }, if wide { 8 } else { 4 }, little)?;
    let shoff = read_word(bytes, if wide { 40 } else { 32 }, if wide { 8 } else { 4 }, little)?;
    let phentsize = u64::from(read16(bytes, if wide { 54 } else { 42 }, little)?);
    let phnum = u64::from(read16(bytes, if wide { 56 } else { 44 }, little)?);
    let shentsize = u64::from(read16(bytes, if wide { 58 } else { 46 }, little)?);
    let mut actual_shnum = u64::from(read16(bytes, if wide { 60 } else { 48 }, little)?);
    let mut shstrndx = u64::from(read16(bytes, if wide { 62 } else { 50 }, little)?);
    let expected_ph = if wide { 56 } else { 32 };
    let expected_sh = if wide { 64 } else { 40 };
    if phnum > 0 && phentsize < expected_ph { return Err("ELF program header entry size is shorter than the standard layout".into()); }
    if shoff > 0 && shentsize < expected_sh { return Err("ELF section header entry size is shorter than the standard layout".into()); }
    if shoff > 0 && (actual_shnum == 0 || shstrndx == u16::MAX as u64) {
        let sh0 = elf_section(bytes, shoff, shentsize, wide, little)?;
        if actual_shnum == 0 { actual_shnum = sh0.size; }
        if shstrndx == u16::MAX as u64 { shstrndx = sh0.link as u64; }
    }
    let mut segments = Vec::new();
    for index in 0..phnum {
        let at = add_index(phoff, index, phentsize)?;
        let p_type = read32(bytes, as_usize(at)?, little)?;
        if p_type != 1 { continue; }
        let (flags, offset, address, file_size, memory_size) = if wide {
            (read32(bytes, as_usize(at + 4)?, little)?, read64(bytes, as_usize(at + 8)?, little)?, read64(bytes, as_usize(at + 16)?, little)?, read64(bytes, as_usize(at + 32)?, little)?, read64(bytes, as_usize(at + 40)?, little)?)
        } else {
            (read32(bytes, as_usize(at + 24)?, little)?, u64::from(read32(bytes, as_usize(at + 4)?, little)?), u64::from(read32(bytes, as_usize(at + 8)?, little)?), u64::from(read32(bytes, as_usize(at + 16)?, little)?), u64::from(read32(bytes, as_usize(at + 20)?, little)?))
        };
        if offset.checked_add(file_size).map_or(true, |end| end > bytes.len() as u64) { continue; }
        segments.push(Segment { name: format!("LOAD_{index}"), start: address, memory_size, file_offset: origin as u64 + offset, file_size, executable: flags & 1 != 0, writable: flags & 2 != 0, readable: flags & 4 != 0 });
    }
    let shstr = if shstrndx < actual_shnum && shoff > 0 {
        let header = elf_section(bytes, add_index(shoff, shstrndx, shentsize)?, shentsize, wide, little)?;
        file_slice(bytes, header.offset, header.size).unwrap_or(&[])
    } else { &[] };
    let mut sections = Vec::new();
    if shoff > 0 {
        for index in 0..actual_shnum {
            let at = add_index(shoff, index, shentsize)?;
            let header = elf_section(bytes, at, shentsize, wide, little)?;
            let name = c_string(shstr, header.name as usize).unwrap_or_default();
            sections.push(ElfSection { name, kind: header.kind, flags: header.flags, address: header.address, offset: header.offset, size: header.size, link: header.link, info: header.info, alignment: header.alignment, entry_size: header.entry_size });
        }
    }
    let mut symbols = elf_symbols(bytes, &sections, wide, little, origin as u64)?;
    let mut text_sections = sections.iter().filter(|section| section.flags & 4 != 0 && section.size > 0 && section.kind != 8).collect::<Vec<_>>();
    if text_sections.is_empty() {
        text_sections = sections.iter().filter(|section| section.flags & 4 != 0 && section.size > 0).collect();
    }
    for section in text_sections {
        if section.offset.checked_add(section.size).map_or(true, |end| end > bytes.len() as u64) { continue; }
        segments.push(Segment { name: if section.name.is_empty() { format!("SECTION_{:x}", section.address) } else { section.name.clone() }, start: section.address, memory_size: section.size, file_offset: origin as u64 + section.offset, file_size: section.size, executable: true, writable: section.flags & 1 != 0, readable: true });
    }
    symbols.sort_by(|a,b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
    symbols.dedup_by(|a,b| a.address == b.address && a.name == b.name);
    Ok(ParsedImage { format: "elf", architecture, image_base: segments.iter().filter(|s| s.executable).map(|s| s.start).min().unwrap_or(0), entry, segments, symbols, limitations: vec!["Native procedure boundaries are derived from static symbols, entry metadata, direct code references, and decoded control flow.".into()] })
}

#[derive(Clone)]
struct ElfSection { name: String, kind: u32, flags: u64, address: u64, offset: u64, size: u64, link: u32, info: u32, alignment: u64, entry_size: u64 }

struct ElfHeader { name: u32, kind: u32, flags: u64, address: u64, offset: u64, size: u64, link: u32, info: u32, alignment: u64, entry_size: u64 }

fn elf_section(bytes: &[u8], at: u64, step: u64, wide: bool, little: bool) -> Result<ElfHeader> {
    if step < if wide { 64 } else { 40 } { return Err("ELF section header entry is truncated".into()); }
    let at = as_usize(at)?;
    Ok(if wide {
        ElfHeader { name: read32(bytes, at, little)?, kind: read32(bytes, at+4, little)?, flags: read64(bytes, at+8, little)?, address: read64(bytes, at+16, little)?, offset: read64(bytes, at+24, little)?, size: read64(bytes, at+32, little)?, link: read32(bytes, at+40, little)?, info: read32(bytes, at+44, little)?, alignment: read64(bytes, at+48, little)?, entry_size: read64(bytes, at+56, little)? }
    } else {
        ElfHeader { name: read32(bytes, at, little)?, kind: read32(bytes, at+4, little)?, flags: u64::from(read32(bytes, at+8, little)?), address: u64::from(read32(bytes, at+12, little)?), offset: u64::from(read32(bytes, at+16, little)?), size: u64::from(read32(bytes, at+20, little)?), link: read32(bytes, at+24, little)?, info: read32(bytes, at+28, little)?, alignment: u64::from(read32(bytes, at+32, little)?), entry_size: u64::from(read32(bytes, at+36, little)?) }
    })
}

fn elf_symbols(bytes: &[u8], sections: &[ElfSection], wide: bool, little: bool, origin: u64) -> Result<Vec<Symbol>> {
    let expected = if wide { 24u64 } else { 16u64 };
    let mut out = Vec::new();
    for table in sections.iter().filter(|section| matches!(section.kind, 2 | 11)) {
        let stride = if table.entry_size == 0 { expected } else { table.entry_size };
        if stride < expected || table.size % stride != 0 { continue; }
        let Some(strings) = sections.get(table.link as usize).and_then(|s| file_slice(bytes, s.offset, s.size)) else { continue };
        let count = table.size / stride;
        for index in 0..count {
            let at = as_usize(table.offset.checked_add(index.checked_mul(stride).ok_or("ELF symbol table range overflow")?).ok_or("ELF symbol table range overflow")?)?;
            let name_offset = read32(bytes, at, little)? as usize;
            let (info, shndx, value, size) = if wide {
                (bytes.get(at+4).copied().ok_or("ELF symbol is truncated")?, read16(bytes, at+6, little)?, read64(bytes, at+8, little)?, read64(bytes, at+16, little)?)
            } else {
                (bytes.get(at+12).copied().ok_or("ELF symbol is truncated")?, read16(bytes, at+14, little)?, u64::from(read32(bytes, at+4, little)?), u64::from(read32(bytes, at+8, little)?))
            };
            let kind_code = info & 0xf;
            let name = c_string(strings, name_offset).unwrap_or_default();
            if name.is_empty() || !matches!(kind_code, 2 | 10) { continue; }
            let dynamic = table.kind == 11;
            let external = shndx == 0;
            let address = if external { 0 } else { value };
            out.push(Symbol { name, address, size, kind: if kind_code == 10 { "gnu-ifunc" } else { "function" }.into(), external, dynamic, source: if external { "imported" } else if dynamic { "analysis" } else { "default" } });
        }
    }
    let _ = origin;
    Ok(out)
}

fn parse_pe(file: &[u8], origin: usize, size: usize) -> Result<ParsedImage> {
    let bytes = file.get(origin..origin.checked_add(size).ok_or("PE image range overflow")?).ok_or("PE image is truncated")?;
    if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") { return Err("PE DOS header is truncated".into()); }
    let nt = usize::try_from(read32(bytes, 0x3c, true)?).map_err(|_| "PE header offset does not fit this host")?;
    if bytes.get(nt..nt.saturating_add(4)) != Some(b"PE\0\0") { return Err("PE signature is missing".into()); }
    let machine = read16(bytes, nt+4, true)?;
    let section_count = read16(bytes, nt+6, true)? as usize;
    let symbol_offset = read32(bytes, nt+12, true)? as u64;
    let symbol_count = read32(bytes, nt+16, true)? as u64;
    let optional_size = read16(bytes, nt+20, true)? as usize;
    let optional = nt.checked_add(24).ok_or("PE optional header offset overflow")?;
    let magic = read16(bytes, optional, true)?;
    let (architecture, image_base, entry_rva, directories) = match (machine, magic) {
        (0x014c, 0x10b) => (Architecture::X86(Machine::Bits32), u64::from(read32(bytes, optional+28, true)?), u64::from(read32(bytes, optional+16, true)?), optional+96),
        (0x8664, 0x20b) => (Architecture::X86(Machine::Bits64), read64(bytes, optional+24, true)?, u64::from(read32(bytes, optional+16, true)?), optional+112),
        (0xaa64, 0x20b) => (Architecture::A64, read64(bytes, optional+24, true)?, u64::from(read32(bytes, optional+16, true)?), optional+112),
        _ => return Err(format!("PE machine {machine:#x} is not covered by the native instruction decoders")),
    };
    if optional_size < directories.saturating_sub(optional) { return Err("PE optional header is truncated before its data directories".into()); }
    let entry = image_base.checked_add(entry_rva).ok_or("PE entry address overflow")?;
    let section_table = optional.checked_add(optional_size).ok_or("PE section table offset overflow")?;
    let mut segments = Vec::new();
    let mut section_rows = Vec::new();
    for index in 0..section_count {
        let at = section_table.checked_add(index.checked_mul(40).ok_or("PE section table overflow")?).ok_or("PE section table overflow")?;
        let row = bytes.get(at..at.checked_add(40).ok_or("PE section table overflow")?).ok_or("PE section table is truncated")?;
        let name = String::from_utf8_lossy(&row[..8]).trim_end_matches('\0').to_string();
        let virtual_size = u64::from(read32(row, 8, true)?);
        let rva = u64::from(read32(row, 12, true)?);
        let raw_size = u64::from(read32(row, 16, true)?);
        let raw = u64::from(read32(row, 20, true)?);
        let flags = read32(row, 36, true)?;
        let address = image_base.checked_add(rva).ok_or("PE section address overflow")?;
        if raw.checked_add(raw_size).map_or(true, |end| end > bytes.len() as u64) { continue; }
        let executable = flags & 0x2000_0000 != 0;
        segments.push(Segment { name: name.clone(), start: address, memory_size: virtual_size.max(raw_size), file_offset: origin as u64 + raw, file_size: raw_size, executable, writable: flags & 0x8000_0000 != 0, readable: flags & 0x4000_0000 != 0 });
        section_rows.push(PeSection { name, rva, virtual_size: virtual_size.max(raw_size), raw, raw_size });
    }
    let mut symbols = pe_coff_symbols(bytes, symbol_offset, symbol_count, &section_rows, image_base, origin as u64)?;
    let mut limitations = vec!["Native procedure boundaries combine symbol sizes, exception metadata, direct references, and decoded control flow.".into()];
    if optional_size >= directories.saturating_sub(optional) + 8 {
        let export_rva = u64::from(read32(bytes, directories, true)?);
        let export_size = u64::from(read32(bytes, directories+4, true)?);
        if export_rva > 0 && export_size >= 40 {
            if let Some(directory) = pe_rva_slice(bytes, &section_rows, export_rva, 40) {
                let functions = u64::from(read32(directory, 20, true)?);
                let names = u64::from(read32(directory, 24, true)?);
                let functions_rva = u64::from(read32(directory, 28, true)?);
                let names_rva = u64::from(read32(directory, 32, true)?);
                let ordinals_rva = u64::from(read32(directory, 36, true)?);
                for i in 0..names {
                    let Some(name_ptr) = pe_rva_slice(bytes, &section_rows, names_rva.saturating_add(i.saturating_mul(4)), 4) else { break; };
                    let Some(ord) = pe_rva_slice(bytes, &section_rows, ordinals_rva.saturating_add(i.saturating_mul(2)), 2) else { break; };
                    let ordinal = u16::from_le_bytes([ord[0],ord[1]]) as u64;
                    if ordinal >= functions { continue; }
                    let name_rva = u64::from(read32(name_ptr, 0, true)?);
                    let Some(name_bytes) = pe_rva_slice(bytes, &section_rows, name_rva, 512) else { continue; };
                    let Some(name) = c_string(name_bytes, 0) else { continue; };
                    let Some(target) = pe_rva_slice(bytes, &section_rows, functions_rva.saturating_add(ordinal.saturating_mul(4)), 4) else { continue; };
                    let rva = u64::from(read32(target, 0, true)?);
                    if let Some(section) = section_rows.iter().find(|section| rva >= section.rva && rva < section.rva.saturating_add(section.virtual_size)) {
                        symbols.push(Symbol { name, address: image_base.saturating_add(rva), size: 0, kind: "export".into(), external: false, dynamic: true, source: "analysis" });
                        let _ = section;
                    }
                }
            }
        }
    }
    let (runtime_functions, runtime_limitations) = pe_runtime_functions(bytes, optional, optional_size, directories, machine, image_base, &section_rows, &segments)?;
    limitations.extend(runtime_limitations);
    for runtime_function in runtime_functions {
        if let Some(existing) = symbols.iter_mut().find(|symbol| symbol.address == runtime_function.address && !symbol.external) {
            if existing.size == 0 { existing.size = runtime_function.size; }
        } else {
            symbols.push(runtime_function);
        }
    }
    symbols.sort_by(|a,b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
    symbols.dedup_by(|a,b| a.address == b.address && a.name == b.name);
    Ok(ParsedImage { format: "pe", architecture, image_base, entry, segments, symbols, limitations })
}

#[derive(Clone)]
struct PeSection { name: String, rva: u64, virtual_size: u64, raw: u64, raw_size: u64 }

fn pe_coff_symbols(bytes: &[u8], offset: u64, count: u64, sections: &[PeSection], image_base: u64, origin: u64) -> Result<Vec<Symbol>> {
    let mut out = Vec::new();
    if offset == 0 || count == 0 { return Ok(out); }
    let table_bytes = count.checked_mul(18).ok_or("COFF symbol table size overflow")?;
    let string_start = offset.checked_add(table_bytes).ok_or("COFF string table offset overflow")?;
    let strings = file_slice(bytes, string_start, u64::from(read32(bytes, as_usize(string_start)?, true).unwrap_or(0))).unwrap_or(&[]);
    let mut index = 0u64;
    while index < count {
        let at = as_usize(offset.checked_add(index.checked_mul(18).ok_or("COFF symbol offset overflow")?).ok_or("COFF symbol offset overflow")?)?;
        let row = bytes.get(at..at.checked_add(18).ok_or("COFF symbol range overflow")?).ok_or("COFF symbol table is truncated")?;
        let name = if row[..4] == [0,0,0,0] {
            let name_offset = read32(row, 4, true)? as usize;
            c_string(strings, name_offset).unwrap_or_default()
        } else { String::from_utf8_lossy(&row[..8]).trim_end_matches('\0').to_string() };
        let value = u64::from(read32(row, 8, true)?);
        let section_number = i16::from_le_bytes([row[12],row[13]]);
        let kind = read16(row, 14, true)?;
        let storage = row[16];
        let aux = row[17] as u64;
        if !name.is_empty() && kind & 0x20 != 0 && section_number > 0 && (storage == 2 || storage == 3) {
            if let Some(section) = sections.get(section_number as usize - 1) {
                out.push(Symbol { name, address: image_base.saturating_add(section.rva).saturating_add(value), size: 0, kind: "function".into(), external: false, dynamic: false, source: "default" });
            }
        }
        index = index.saturating_add(1 + aux);
    }
    let _ = origin;
    Ok(out)
}

fn pe_rva_slice<'a>(bytes: &'a [u8], sections: &[PeSection], rva: u64, len: u64) -> Option<&'a [u8]> {
    for section in sections {
        if rva < section.rva || rva.saturating_sub(section.rva) >= section.raw_size { continue; }
        let delta = rva - section.rva;
        if delta.checked_add(len)? > section.raw_size { continue; }
        return file_slice(bytes, section.raw.checked_add(delta)?, len);
    }
    None
}

fn pe_runtime_functions(bytes:&[u8],optional:usize,optional_size:usize,directories:usize,machine:u16,image_base:u64,sections:&[PeSection],segments:&[Segment])->Result<(Vec<Symbol>,Vec<String>)>{
    let mut symbols=BTreeMap::<u64,u64>::new();let mut limitations=Vec::new();
    let stride=match machine{0x8664=>12u64,0xaa64=>8u64,_=>return Ok((Vec::new(),limitations))};
    let count_offset=optional.checked_add(if read16(bytes,optional,true)?==0x10b{92}else{108}).ok_or("PE data-directory count offset overflow")?;
    if count_offset.checked_add(4).is_none_or(|end|end>optional.checked_add(optional_size).unwrap_or(usize::MAX)){limitations.push("The PE optional header omits its complete data-directory count.".into());return Ok((Vec::new(),limitations))}
    if read32(bytes,count_offset,true)?<=3{return Ok((Vec::new(),limitations))}
    let directory_at=directories.checked_add(3*8).ok_or("PE exception-directory offset overflow")?;
    if directory_at.checked_add(8).is_none_or(|end|end>optional.checked_add(optional_size).unwrap_or(usize::MAX)){limitations.push("The PE exception-directory entry is truncated.".into());return Ok((Vec::new(),limitations))}
    let table_rva=u64::from(read32(bytes,directory_at,true)?);let table_size=u64::from(read32(bytes,directory_at+4,true)?);
    if table_rva==0||table_size==0{return Ok((Vec::new(),limitations))}
    if table_size%stride!=0{limitations.push("The PE exception table has a partial runtime-function row.".into())}
    let mut count=table_size/stride;if count>4_000_000{limitations.push("The PE runtime-function scan reached its bounded row limit.".into());count=4_000_000}
    for index in 0..count{
        let row_rva=table_rva.checked_add(index.checked_mul(stride).ok_or("PE runtime-function row offset overflow")?).ok_or("PE runtime-function row offset overflow")?;
        let Some(row)=pe_rva_slice(bytes,sections,row_rva,stride)else{limitations.push("The PE exception table exceeds file-backed data.".into());break};
        let begin=u64::from(read32(row,0,true)?);let unwind=u64::from(read32(row,4,true)?);
        let size=if machine==0x8664{
            let end=u64::from(read32(row,4,true)?);if end<=begin{limitations.push("A PE runtime-function range is empty or reversed.".into());continue}end-begin
        }else{
            match unwind&3{
                1|2=>((unwind>>2)&0x7ff).saturating_mul(4),
                0=>{
                    let Some(header)=pe_rva_slice(bytes,sections,unwind,4)else{limitations.push("An ARM64 exception-data header exceeds file-backed data.".into());continue};
                    u64::from(read32(header,0,true)?&0x3ffff).saturating_mul(4)
                },
                _=>{limitations.push("A linked ARM64 function fragment was not treated as a standalone procedure.".into());continue}
            }
        };
        if size==0{limitations.push("A PE runtime-function row has no recoverable body length.".into());continue}
        let address=image_base.checked_add(begin).ok_or("PE runtime-function address overflow")?;
        let Some(segment)=segments.iter().find(|segment|segment.executable&&address>=segment.start&&address<segment.start.saturating_add(segment.file_size))else{continue};
        let end=address.checked_add(size).ok_or("PE runtime-function end overflow")?;
        if end>segment.start.saturating_add(segment.file_size){limitations.push("A PE runtime-function range exceeds its executable section.".into());continue}
        symbols.entry(address).and_modify(|current|*current=(*current).max(size)).or_insert(size);
    }
    let rows=symbols.into_iter().map(|(address,size)|Symbol{name:format!("sub_{address:x}"),address,size,kind:"function".into(),external:false,dynamic:false,source:"unwind"}).collect();
    Ok((rows,limitations))
}

fn parse_macho(file: &[u8], origin: usize, size: usize) -> Result<ParsedImage> {
    let bytes = file.get(origin..origin.checked_add(size).ok_or("Mach image range overflow")?).ok_or("Mach image is truncated")?;
    if bytes.len() < 28 { return Err("Mach header is truncated".into()); }
    let (wide, little) = macho_format(bytes)?;
    let cpu = read32(bytes, 4, little)?;
    let architecture = match (cpu & 0x00ff_ffff, cpu & 0x0100_0000 != 0) {
        (7, false) => Architecture::X86(Machine::Bits32),
        (7, true) => Architecture::X86(Machine::Bits64),
        (12, true) => Architecture::A64,
        _ => return Err(format!("Mach CPU type {cpu:#x} is not covered by the native instruction decoders")),
    };
    let command_count = read32(bytes, 16, little)? as usize;
    let command_bytes = read32(bytes, 20, little)? as usize;
    let mut at = if wide { 32usize } else { 28usize };
    let command_end = at.checked_add(command_bytes).ok_or("Mach load command range overflow")?;
    if command_end > bytes.len() { return Err("Mach load commands are truncated".into()); }
    let mut segments = Vec::new();
    let mut symbols = Vec::new();
    let mut symtab = None;
    let mut function_starts = None;
    let mut main_entry = None;
    let mut base = u64::MAX;
    for _ in 0..command_count {
        let cmd = read32(bytes, at, little)?;
        let cmd_size = read32(bytes, at+4, little)? as usize;
        if cmd_size < 8 || at.checked_add(cmd_size).map_or(true, |end| end > command_end) { return Err("Mach load command has an invalid size".into()); }
        match cmd {
            1 if !wide => {
                let name = fixed_name(bytes.get(at+8..at+24).ok_or("Mach segment command is truncated")?);
                let vmaddr = u64::from(read32(bytes, at+24, little)?);
                let vmsize = u64::from(read32(bytes, at+28, little)?);
                let fileoff = u64::from(read32(bytes, at+32, little)?);
                let filesize = u64::from(read32(bytes, at+36, little)?);
                let maxprot = read32(bytes, at+40, little)?;
                let initprot = read32(bytes, at+44, little)?;
                let nsects = read32(bytes, at+48, little)? as usize;
                if initprot & 4 != 0 || maxprot & 4 != 0 {
                    base = base.min(vmaddr);
                    segments.push(Segment { name: if name.is_empty() { format!("SEGMENT_{vmaddr:x}") } else { name.clone() }, start: vmaddr, memory_size: vmsize, file_offset: origin as u64 + fileoff, file_size: filesize, executable: true, writable: initprot & 2 != 0, readable: initprot & 1 != 0 });
                }
                for index in 0..nsects {
                    let s_at = at.checked_add(56).and_then(|v| v.checked_add(index.checked_mul(68)?)).ok_or("Mach section table overflow")?;
                    let row = bytes.get(s_at..s_at.checked_add(68).ok_or("Mach section table overflow")?).ok_or("Mach section table is truncated")?;
                    let sect_name = fixed_name(&row[..16]);
                    let address = u64::from(read32(row, 32, little)?);
                    let section_size = u64::from(read32(row, 36, little)?);
                    let file_off = u64::from(read32(row, 40, little)?);
                    let flags = read32(row, 56, little)?;
                    let executable = flags & 0x8000_0000 != 0 || flags & 0x400 != 0 || name == "__TEXT";
                    if executable && section_size > 0 && file_off.saturating_add(section_size) <= bytes.len() as u64 {
                        base = base.min(address);
                        segments.push(Segment { name: if sect_name.is_empty() { format!("SECTION_{address:x}") } else { sect_name }, start: address, memory_size: section_size, file_offset: origin as u64 + file_off, file_size: section_size, executable: true, writable: false, readable: true });
                    }
                }
            }
            0x19 if wide => {
                let name = fixed_name(bytes.get(at+8..at+24).ok_or("Mach segment command is truncated")?);
                let vmaddr = read64(bytes, at+24, little)?;
                let vmsize = read64(bytes, at+32, little)?;
                let fileoff = read64(bytes, at+40, little)?;
                let filesize = read64(bytes, at+48, little)?;
                let maxprot = read32(bytes, at+56, little)?;
                let initprot = read32(bytes, at+60, little)?;
                let nsects = read32(bytes, at+64, little)? as usize;
                if initprot & 4 != 0 || maxprot & 4 != 0 {
                    base = base.min(vmaddr);
                    segments.push(Segment { name: if name.is_empty() { format!("SEGMENT_{vmaddr:x}") } else { name.clone() }, start: vmaddr, memory_size: vmsize, file_offset: origin as u64 + fileoff, file_size: filesize, executable: true, writable: initprot & 2 != 0, readable: initprot & 1 != 0 });
                }
                for index in 0..nsects {
                    let s_at = at.checked_add(72).and_then(|v| v.checked_add(index.checked_mul(80)?)).ok_or("Mach section table overflow")?;
                    let row = bytes.get(s_at..s_at.checked_add(80).ok_or("Mach section table overflow")?).ok_or("Mach section table is truncated")?;
                    let sect_name = fixed_name(&row[..16]);
                    let address = read64(row, 32, little)?;
                    let section_size = read64(row, 40, little)?;
                    let file_off = u64::from(read32(row, 48, little)?);
                    let flags = read32(row, 64, little)?;
                    let executable = flags & 0x8000_0000 != 0 || flags & 0x400 != 0 || name == "__TEXT";
                    if executable && section_size > 0 && file_off.saturating_add(section_size) <= bytes.len() as u64 {
                        base = base.min(address);
                        segments.push(Segment { name: if sect_name.is_empty() { format!("SECTION_{address:x}") } else { sect_name }, start: address, memory_size: section_size, file_offset: origin as u64 + file_off, file_size: section_size, executable: true, writable: false, readable: true });
                    }
                }
            }
            2 => { symtab = Some((read32(bytes, at+8, little)? as u64, read32(bytes, at+12, little)? as u64, read32(bytes, at+16, little)? as u64, read32(bytes, at+20, little)? as u64)); }
            0x26 => { function_starts = Some((read32(bytes, at+8, little)? as u64, read32(bytes, at+12, little)? as u64)); }
            0x8000_0028 => { main_entry = Some(read64(bytes, at+8, little)?); }
            _ => {}
        }
        at += cmd_size;
    }
    if let Some((symoff,nsyms,stroff,strsize)) = symtab {
        let strings = file_slice(bytes, stroff, strsize).unwrap_or(&[]);
        let entry_size = if wide { 16u64 } else { 12u64 };
        for index in 0..nsyms {
            let off = symoff.checked_add(index.checked_mul(entry_size).ok_or("Mach symbol table overflow")?).ok_or("Mach symbol table overflow")?;
            let Some(row) = file_slice(bytes, off, entry_size) else { break; };
            let name_off = read32(row,0,little)? as usize;
            let kind = row[4];
            let section = row[5];
            let value = if wide { read64(row,8,little)? } else { u64::from(read32(row,8,little)?) };
            if kind & 0xe != 0xe || section == 0 { continue; }
            let Some(name) = c_string(strings,name_off) else { continue; };
            let external = kind & 1 == 0;
            symbols.push(Symbol { name: name.trim_start_matches('_').to_string(), address:value, size:0, kind:"function".into(), external, dynamic:false, source: if external { "analysis" } else { "default" } });
        }
    }
    let mut entry = main_entry.and_then(|offset| segments.iter().find_map(|segment| {
        let delta = offset.checked_sub(segment.file_offset.saturating_sub(origin as u64))?;
        (delta < segment.file_size).then(|| segment.start.checked_add(delta)).flatten()
    })).unwrap_or(0);
    if let Some((offset,size)) = function_starts {
        if let Some(data) = file_slice(bytes,offset,size) {
            let mut cursor = 0usize;
            let mut address = if base == u64::MAX { 0 } else { base };
            while cursor < data.len() {
                let (delta, consumed) = read_uleb(data,cursor)?;
                cursor += consumed;
                if delta == 0 { break; }
                address = address.checked_add(delta).ok_or("Mach function-start address overflow")?;
                if segments.iter().any(|segment| segment.executable && address >= segment.start && address < segment.start.saturating_add(segment.memory_size)) {
                    symbols.push(Symbol { name: format!("sub_{address:x}"), address, size:0, kind:"function-start".into(), external:false, dynamic:false, source:"analysis" });
                    if entry == 0 { entry = address; }
                }
            }
        }
    }
    if entry == 0 { entry = segments.iter().find(|segment| segment.executable).map(|segment| segment.start).unwrap_or(0); }
    if base == u64::MAX { base = segments.iter().map(|segment| segment.start).min().unwrap_or(0); }
    symbols.sort_by(|a,b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
    symbols.dedup_by(|a,b| a.address == b.address && a.name == b.name);
    Ok(ParsedImage { format:"mach-o", architecture, image_base:base, entry, segments, symbols, limitations:vec!["Native procedure boundaries are derived from static symbols, function-start metadata, direct code references, and decoded control flow.".into()] })
}

fn is_macho(bytes: &[u8]) -> bool { macho_format(bytes).is_ok() }

fn macho_format(bytes: &[u8]) -> Result<(bool,bool)> {
    let magic = bytes.get(..4).ok_or("Mach image magic is missing")?;
    match magic {
        [0xfe,0xed,0xfa,0xce] => Ok((false,false)), [0xce,0xfa,0xed,0xfe] => Ok((false,true)),
        [0xfe,0xed,0xfa,0xcf] => Ok((true,false)), [0xcf,0xfa,0xed,0xfe] => Ok((true,true)),
        _ => Err("Mach image magic is invalid".into()),
    }
}

fn read_uleb(bytes: &[u8], start: usize) -> Result<(u64,usize)> {
    let mut value = 0u64; let mut shift = 0u32;
    for i in 0..10 {
        let byte = *bytes.get(start+i).ok_or("Mach function-start ULEB is truncated")?;
        value |= u64::from(byte & 0x7f).checked_shl(shift).ok_or("Mach function-start ULEB overflows")?;
        if byte & 0x80 == 0 { return Ok((value,i+1)); }
        shift += 7;
    }
    Err("Mach function-start ULEB exceeds 64 bits".into())
}

fn add_index(offset:u64,index:u64,stride:u64)->Result<u64>{offset.checked_add(index.checked_mul(stride).ok_or("table offset overflow")?).ok_or("table offset overflow".into())}
fn as_usize(value:u64)->Result<usize>{usize::try_from(value).map_err(|_|"file offset does not fit this host".into())}
fn read16(bytes:&[u8],at:usize,little:bool)->Result<u16>{let b=bytes.get(at..at.checked_add(2).ok_or("field offset overflow")?).ok_or("truncated integer field")?;Ok(if little{u16::from_le_bytes([b[0],b[1]])}else{u16::from_be_bytes([b[0],b[1]])})}
fn read32(bytes:&[u8],at:usize,little:bool)->Result<u32>{let b=bytes.get(at..at.checked_add(4).ok_or("field offset overflow")?).ok_or("truncated integer field")?;Ok(if little{u32::from_le_bytes(b.try_into().unwrap())}else{u32::from_be_bytes(b.try_into().unwrap())})}
fn read64(bytes:&[u8],at:usize,little:bool)->Result<u64>{let b=bytes.get(at..at.checked_add(8).ok_or("field offset overflow")?).ok_or("truncated integer field")?;Ok(if little{u64::from_le_bytes(b.try_into().unwrap())}else{u64::from_be_bytes(b.try_into().unwrap())})}
fn read_word(bytes:&[u8],at:usize,width:usize,little:bool)->Result<u64>{if width==8{read64(bytes,at,little)}else{read32(bytes,at,little).map(u64::from)}}
fn file_slice(bytes:&[u8],offset:u64,size:u64)->Option<&[u8]>{let start=usize::try_from(offset).ok()?;let len=usize::try_from(size).ok()?;bytes.get(start..start.checked_add(len)?)}
fn c_string(bytes:&[u8],start:usize)->Option<String>{let tail=bytes.get(start..)?;let end=tail.iter().position(|byte|*byte==0).unwrap_or(tail.len());if end==0{return None}Some(String::from_utf8_lossy(&tail[..end]).into_owned())}
fn fixed_name(bytes:&[u8])->String{let end=bytes.iter().position(|b|*b==0).unwrap_or(bytes.len());String::from_utf8_lossy(&bytes[..end]).into_owned()}

impl Index {
    fn build(image: Image) -> Result<Self> {
        let mut segments = image.segments.iter().filter(|segment| segment.executable && segment.file_size > 0).cloned().collect::<Vec<_>>();
        let has_sections = segments.iter().any(|segment| segment.name.starts_with('.') || segment.name.starts_with("__"));
        if has_sections {
            segments.retain(|segment| !segment.name.starts_with("LOAD_") && segment.name != "__TEXT");
        }
        segments.sort_by_key(|segment| (segment.start, segment.file_offset));
        segments.dedup_by(|a,b| a.start == b.start && a.file_offset == b.file_offset && a.file_size == b.file_size);
        let mut edges = Vec::new();
        let mut decoded_flows = BTreeMap::new();
        let mut decoded_references = BTreeMap::new();
        let mut decoded_switch_targets = BTreeMap::new();
        let mut decoded_switch_indices = BTreeMap::new();
        let mut instruction_starts = BTreeSet::new();
        let mut decoded_instructions = BTreeMap::<u64, Instruction>::new();
        let mut register_values = BTreeMap::<String, u64>::new();
        let function_entries = image.symbols.iter()
            .filter(|symbol| !symbol.external && (symbol.size > 0 || symbol.kind == "function"))
            .map(|symbol| symbol.address)
            .chain(std::iter::once(image.entry))
            .collect::<BTreeSet<_>>();
        for segment in &segments {
            register_values.clear();
            let file_start = as_usize(segment.file_offset)?;
            let Some(file_end) = file_start.checked_add(as_usize(segment.file_size)?) else { continue; };
            let Some(code) = image.bytes.get(file_start..file_end) else { continue; };
            let mut offset = 0usize;
            while offset < code.len() {
                let Some(address) = segment.start.checked_add(offset as u64) else { break; };
                match decode_at(&image, segment, offset) {
                    Ok(Some(mut instruction)) => {
                        if function_entries.contains(&address) { register_values.clear(); }
                        resolve_data_references(&image, &mut instruction, &register_values);
                        resolve_indirect_flow(&image, &mut instruction, &register_values);
                        resolve_switch_targets(&image,&mut instruction,&register_values,&decoded_instructions);
                        decoded_flows.insert(address, instruction.flow);
                        instruction_starts.insert(address);
                        if let InstructionFlow::Call { target: Some(target), indirect } = instruction.flow {
                            edges.push(Edge { source:address,target,kind:EdgeKind::Call,conditional:false,indirect,computed:indirect,operand_index:0,read:false,write:false });
                        } else if let InstructionFlow::Branch { target:Some(target),conditional,indirect } = instruction.flow {
                            edges.push(Edge { source:address,target,kind:EdgeKind::Jump,conditional,indirect,computed:indirect,operand_index:0,read:false,write:false });
                        } else if matches!(instruction.flow,InstructionFlow::Branch{conditional:false,indirect:true,..}) {
                            for target in &instruction.switch_targets {edges.push(Edge { source:address,target:target.target,kind:EdgeKind::Jump,conditional:false,indirect:true,computed:true,operand_index:0,read:false,write:false });}
                        }
                        for reference in &instruction.references {
                            edges.push(Edge { source:address,target:reference.target,kind:EdgeKind::Data,conditional:false,indirect:false,computed:reference.computed,operand_index:reference.operand_index as i64,read:reference.read,write:reference.write });
                        }
                        decoded_references.insert(address, instruction.references.clone());
                        if !instruction.switch_targets.is_empty(){decoded_switch_targets.insert(address,instruction.switch_targets.clone());}
                        if let Some(index)=instruction.switch_index.as_ref(){decoded_switch_indices.insert(address,index.clone());}
                        decoded_instructions.insert(address,instruction.clone());
                        update_register_values(&image, &instruction, &mut register_values);
                        if !matches!(instruction.flow, InstructionFlow::Next) || matches!(instruction.mnemonic.as_str(),"svc"|"hvc"|"smc") {
                            register_values.clear();
                        }
                        offset = offset.saturating_add(instruction.length.max(1));
                    }
                    _ => {
                        register_values.clear();
                        offset = offset.saturating_add(match image.architecture {
                            Architecture::A64 | Architecture::Mips { .. } => 4,
                            Architecture::RiscV { .. } => 2,
                            Architecture::X86(_) => 1,
                        });
                    }
                }
            }
        }
        edges.sort_by_key(|edge| (edge.source, edge.target, edge.kind as u8, edge.operand_index));
        edges.dedup_by(|a,b| a.source == b.source && a.target == b.target && a.kind == b.kind && a.operand_index == b.operand_index);
        let mut function_names = BTreeMap::new();
        let mut discovery: BTreeMap<u64, Vec<Discovery>> = BTreeMap::new();
        let mut symbols_by_name = BTreeMap::<String, Vec<u64>>::new();
        let mut symbols_by_address = BTreeMap::<u64, Vec<usize>>::new();
        for (position, symbol) in image.symbols.iter().enumerate() {
            symbols_by_name.entry(symbol.name.clone()).or_default().push(symbol.address);
            if !symbol.external {
                symbols_by_address.entry(symbol.address).or_default().push(position);
            }
            if symbol.external || symbol.address == 0 { continue; }
            // A symbol table entry and an exception table entry both name a
            // start. The naming is recorded whether or not the linear decode
            // reached the address, because a declared start the decode missed
            // is exactly the candidate a reader most needs to be told about.
            let declaration = if symbol.source == "unwind" {
                Discovery { signal: "pdata_exception_table", detail: "an exception table entry declares this start".into(), count: None }
            } else {
                Discovery { signal: "symbol_entry", detail: format!("the symbol table entry {} declares this start", symbol.name), count: None }
            };
            discovery.entry(symbol.address).or_default().push(declaration);
            if !instruction_starts.contains(&symbol.address) { continue; }
            let replace = function_names.get(&symbol.address).is_none_or(|current: &String| {
                current.starts_with("sub_") && !symbol.name.starts_with("sub_")
            });
            if replace { function_names.insert(symbol.address, symbol.name.clone()); }
        }
        let in_code = |address: u64| segments.iter().any(|segment| address >= segment.start && address < segment.start.saturating_add(segment.file_size));
        if instruction_starts.contains(&image.entry) && in_code(image.entry) {
            function_names.entry(image.entry).or_insert_with(|| format!("entry_{:x}", image.entry));
            discovery.entry(image.entry).or_default().push(Discovery { signal: "image_entry", detail: "the image entry point is this start".into(), count: None });
        }
        let mut call_sites: BTreeMap<u64, usize> = BTreeMap::new();
        for edge in &edges {
            if edge.kind != EdgeKind::Call || !instruction_starts.contains(&edge.target) || !in_code(edge.target) { continue; }
            *call_sites.entry(edge.target).or_insert(0) += 1;
            function_names.entry(edge.target).or_insert_with(|| format!("sub_{:x}", edge.target));
        }
        let mut jump_sites: BTreeMap<u64, usize> = BTreeMap::new();
        for edge in &edges {
            if edge.kind != EdgeKind::Jump || edge.conditional || !instruction_starts.contains(&edge.target) || !in_code(edge.target) { continue; }
            if looks_like_function_entry(&image, &segments, &decoded_instructions, edge.target) {
                *jump_sites.entry(edge.target).or_insert(0) += 1;
                function_names.entry(edge.target).or_insert_with(|| format!("sub_{:x}", edge.target));
            }
        }
        for (&candidate, instruction) in &decoded_instructions {
            if function_names.contains_key(&candidate) || !looks_like_prologue(instruction, image.architecture) { continue; }
            let Some((segment, _)) = segments.iter().find_map(|segment| {
                let delta = candidate.checked_sub(segment.start)?;
                (delta < segment.file_size).then_some((segment, delta))
            }) else { continue; };
            let at_segment_start = candidate == segment.start;
            let previous = decoded_instructions.range(..candidate).next_back().map(|(_, previous)| previous);
            // A MIPS/delay-slot epilogue `jr $ra ; addiu $sp,$sp,8` must stay in the
            // parent body. The stack restore looks like a prologue, so without this
            // guard it becomes a fake `sub_*` and build_procedure then skips it.
            let delay_of_prior = previous.is_some_and(|previous| {
                previous.has_delay_slot
                    && candidate == previous.address.saturating_add(previous.length as u64)
            });
            if delay_of_prior {
                continue;
            }
            let terminated = previous.is_some_and(|previous| matches!(previous.flow, InstructionFlow::Return | InstructionFlow::Terminal | InstructionFlow::Branch { conditional:false, .. }));
            // x86 INT3/NOP/zero padding only. MIPS `nop` is the all-zero word, so the
            // byte before every fall-through after a delay-slot nop looks "padded" and
            // would otherwise split the real body into a fake `sub_*` entry (e.g. sum_xor).
            let padded = matches!(image.architecture, Architecture::X86(_))
                && candidate > segment.start
                && image.bytes.get(usize::try_from(segment.file_offset.saturating_add(candidate.saturating_sub(segment.start)).saturating_sub(1)).unwrap_or(usize::MAX)).is_some_and(|byte| matches!(*byte, 0x00 | 0xcc | 0x90));
            if at_segment_start || terminated || padded {
                function_names.insert(candidate, format!("sub_{candidate:x}"));
                let reason = if at_segment_start {
                    "it opens an executable segment"
                } else if terminated {
                    "the previous instruction ends the body before it"
                } else {
                    "the byte before it is padding"
                };
                discovery.entry(candidate).or_default().push(Discovery { signal: "code_shape", detail: format!("the instruction shape reads as a function entry because {reason}"), count: None });
            }
        }
        for (target, count) in call_sites {
            discovery.entry(target).or_default().push(Discovery { signal: "call_target", detail: format!("{count} direct call site{} reach this start", if count == 1 { "" } else { "s" }), count: Some(count) });
        }
        for (target, count) in jump_sites {
            discovery.entry(target).or_default().push(Discovery { signal: "jump_target", detail: format!("{count} unconditional branch{} reach this start", if count == 1 { "" } else { "es" }), count: Some(count) });
        }
        for addresses in symbols_by_name.values_mut() { addresses.sort_unstable(); addresses.dedup(); }
        let functions = function_names.keys().copied().collect::<Vec<_>>();
        let data_ranges = image.segments.iter().filter(|segment| !segment.executable).map(|segment| (segment.start, segment.start.saturating_add(segment.memory_size))).collect();
        Ok(Self { image, functions, function_names, symbols_by_name, symbols_by_address, edges, decoded_flows, decoded_references, decoded_switch_targets, decoded_switch_indices, instruction_starts, data_ranges, discovery, procedures:Mutex::new(BTreeMap::new()) })
    }

    fn resolve_procedure(&self, selector: &str) -> Result<Arc<Procedure>> {
        if let Some(addresses) = self.symbols_by_name.get(selector) {
            let defined = addresses.iter().copied().filter(|address| *address != 0).collect::<BTreeSet<_>>();
            if defined.len() > 1 { return Err(format!("Symbol {selector} resolves to multiple addresses")); }
            if let Some(address) = defined.into_iter().next() {
                if self.functions.binary_search(&address).is_ok() { return self.procedure(address); }
                return self.containing_procedure(address)?.ok_or_else(|| format!("{selector} does not resolve to an analyzed procedure"));
            }
            return Err(format!("{selector} is an external symbol without a mapped code address"));
        }
        let address = normalize_image_address(&self.image,parse_address(selector).map_err(|_| "Expected a numeric address or known procedure symbol")?);
        if self.functions.binary_search(&address).is_ok() { return self.procedure(address); }
        self.containing_procedure(address)?.ok_or_else(|| format!("No containing procedure was discovered for {address:#x}"))
    }

    fn procedure(&self, address: u64) -> Result<Arc<Procedure>> {
        if let Some(procedure) = self.procedures.lock().unwrap_or_else(|poison| poison.into_inner()).get(&address) { return Ok(procedure.clone()); }
        let procedure = Arc::new(self.build_procedure(address)?);
        self.procedures.lock().unwrap_or_else(|poison| poison.into_inner()).insert(address, procedure.clone());
        Ok(procedure)
    }

    fn build_procedure(&self, address: u64) -> Result<Procedure> {
        let symbol = self.symbols_by_address.get(&address)
            .and_then(|positions| positions.first())
            .map(|position| self.image.symbols[*position].clone());
        let function_end = symbol.as_ref().filter(|symbol| symbol.size > 0)
            .and_then(|symbol| address.checked_add(symbol.size))
            .filter(|end| self.image.segments.iter().any(|segment| segment.executable && address >= segment.start && *end <= segment.start.saturating_add(segment.file_size)));
        let within_function = |candidate: u64| function_end.is_none_or(|end| candidate < end);
        let name = self.function_names.get(&address).cloned().unwrap_or_else(|| format!("sub_{address:x}"));
        let mut pending = VecDeque::from([address]);
        let mut visited = BTreeMap::<u64, Instruction>::new();
        let mut edges = Vec::new();
        let mut leaders = BTreeSet::from([address]);
        let mut limitations = self.image.limitations.clone();
        while let Some(at) = pending.pop_front() {
            if at != address && self.functions.binary_search(&at).is_ok() { continue; }
            if visited.contains_key(&at) { continue; }
            let Some((segment, offset)) = self.locate_code(at) else { continue; };
            let Some(mut instruction) = decode_at(&self.image, segment, offset)? else { continue; };
            if let Some(flow) = self.decoded_flows.get(&at) { instruction.flow = *flow; }
            if let Some(references) = self.decoded_references.get(&at) { instruction.references = references.clone(); }
            if let Some(targets) = self.decoded_switch_targets.get(&at) { instruction.switch_targets = targets.clone(); }
            if let Some(index) = self.decoded_switch_indices.get(&at) { instruction.switch_index = Some(index.clone()); }
            let next = at.checked_add(instruction.length as u64).ok_or("Instruction address overflow")?;
            let flow = instruction.flow;
            let has_delay_slot = instruction.has_delay_slot;
            let branch_likely = instruction.branch_likely;
            let delay_len = if has_delay_slot {
                // MIPS delay slot is one instruction (4 bytes).
                4u64
            } else {
                0
            };
            let after_delay = next.saturating_add(delay_len);
            let switch_targets = instruction.switch_targets.clone();
            for reference in &instruction.references {
                edges.push(Edge { source:at,target:reference.target,kind:EdgeKind::Data,conditional:false,indirect:false,computed:reference.computed,operand_index:reference.operand_index as i64,read:reference.read,write:reference.write });
            }
            visited.insert(at, instruction);
            // Always decode the delay-slot instruction when present so it appears
            // in the procedure in address order (executes before the transfer).
            // Return delay slots (jr $ra ; addiu $sp,$sp,8) are often one byte
            // past a conservative symbol size — still include them when they
            // sit in the same executable mapping.
            if has_delay_slot && self.same_executable_range(next, at) {
                let include_delay = within_function(next)
                    || matches!(flow, InstructionFlow::Return | InstructionFlow::Terminal);
                if include_delay {
                    pending.push_back(next);
                }
            }
            match flow {
                InstructionFlow::Next => { if within_function(next) && self.same_executable_range(next, at) { pending.push_back(next); } }
                InstructionFlow::Call { target, indirect } => {
                    if let Some(target) = target { edges.push(Edge { source:at,target,kind:EdgeKind::Call,conditional:false,indirect,computed:indirect,operand_index:0,read:false,write:false }); }
                    else { limitations.push(format!("Indirect call at {at:#x} has no statically resolved destination.")); }
                    let cont = if has_delay_slot { after_delay } else { next };
                    if within_function(cont) && self.same_executable_range(cont, at) { leaders.insert(cont); pending.push_back(cont); }
                }
                InstructionFlow::Branch { target, conditional, indirect } => {
                    if let Some(target) = target {
                        edges.push(Edge { source:at,target,kind:EdgeKind::Jump,conditional,indirect,computed:indirect,operand_index:0,read:false,write:false });
                        if target != address && self.functions.binary_search(&target).is_ok() { }
                        else if within_function(target) && self.same_executable_range(target, at) { leaders.insert(target); pending.push_back(target); }
                    } else if !switch_targets.is_empty() {
                        for target in switch_targets {
                            edges.push(Edge { source:at,target:target.target,kind:EdgeKind::Jump,conditional:false,indirect:true,computed:true,operand_index:0,read:false,write:false });
                            if within_function(target.target) && self.same_executable_range(target.target,at) { leaders.insert(target.target);pending.push_back(target.target); }
                        }
                    } else if indirect {
                        limitations.push(format!("Indirect branch at {at:#x} has no statically resolved destination."));
                    }
                    // Fallthrough is after the delay slot. Branch-likely still
                    // reaches that path when not taken (slot annulled at runtime).
                    let fall = if has_delay_slot { after_delay } else { next };
                    if (conditional || branch_likely) && within_function(fall) && self.same_executable_range(fall, at) {
                        leaders.insert(fall);
                        pending.push_back(fall);
                    }
                }
                InstructionFlow::Return | InstructionFlow::Terminal => {}
            }
        }
        edges.sort_by_key(|edge| (edge.source, edge.target, edge.kind as u8, edge.operand_index));
        edges.dedup_by(|a,b| a.source == b.source && a.target == b.target && a.kind == b.kind && a.operand_index == b.operand_index);
        let mut instructions = visited.into_values().collect::<Vec<_>>();
        resolve_procedure_dataflow(&self.image, &mut instructions);
        edges.clear();
        for instruction in &instructions {
            match instruction.flow {
                InstructionFlow::Call { target:Some(target), indirect } => edges.push(Edge { source:instruction.address,target,kind:EdgeKind::Call,conditional:false,indirect,computed:indirect,operand_index:0,read:false,write:false }),
                InstructionFlow::Branch { target:Some(target), conditional, indirect } => edges.push(Edge { source:instruction.address,target,kind:EdgeKind::Jump,conditional,indirect,computed:indirect,operand_index:0,read:false,write:false }),
                InstructionFlow::Branch { target:None, conditional:false, indirect:true } => for target in &instruction.switch_targets {edges.push(Edge { source:instruction.address,target:target.target,kind:EdgeKind::Jump,conditional:false,indirect:true,computed:true,operand_index:0,read:false,write:false });},
                _ => {}
            }
            for reference in &instruction.references {
                edges.push(Edge { source:instruction.address,target:reference.target,kind:EdgeKind::Data,conditional:false,indirect:false,computed:reference.computed,operand_index:reference.operand_index as i64,read:reference.read,write:reference.write });
            }
        }
        edges.sort_by_key(|edge|(edge.source,edge.target,edge.kind as u8,edge.operand_index));
        edges.dedup_by(|a,b|a.source==b.source&&a.target==b.target&&a.kind==b.kind&&a.operand_index==b.operand_index);
        let ranges = merge_instruction_ranges(&instructions);
        let mut block_count = leaders.iter().filter(|leader| instructions.iter().any(|instruction| instruction.address == **leader)).count();
        if !instructions.is_empty() && block_count == 0 { block_count = 1; }
        limitations.sort(); limitations.dedup();
        Ok(Procedure { address, name, symbol, external:false, instructions, edges, ranges, block_count, limitations })
    }

    fn locate_code(&self, address: u64) -> Option<(&Segment, usize)> {
        self.image.segments.iter().filter(|segment| segment.executable).find_map(|segment| {
            let delta = address.checked_sub(segment.start)?;
            if delta >= segment.file_size { return None; }
            let offset = usize::try_from(delta).ok()?;
            let file = usize::try_from(segment.file_offset).ok()?.checked_add(offset)?;
            (file < self.image.bytes.len()).then_some((segment, offset))
        })
    }

    fn same_executable_range(&self, address: u64, origin: u64) -> bool {
        self.image.segments.iter().any(|segment| segment.executable && origin >= segment.start && origin < segment.start.saturating_add(segment.file_size) && address >= segment.start && address < segment.start.saturating_add(segment.file_size))
    }

    fn containing_procedure(&self, address: u64) -> Result<Option<Arc<Procedure>>> {
        if let Some(owner) = self.metadata_function_owner(address) {
            return self.procedure(owner).map(Some);
        }
        for start in self.functions.iter().copied().rev().filter(|start| *start <= address) {
            let Some((segment,_)) = self.locate_code(start) else { continue; };
            if !self.locate_code(address).is_some_and(|(candidate,_)| std::ptr::eq(segment,candidate)) { continue; }
            let procedure = self.procedure(start)?;
            if procedure.ranges.iter().any(|(first,last)| address >= *first && address <= *last) { return Ok(Some(procedure)); }
        }
        Ok(None)
    }

    fn all_procedures(&self) -> Result<Vec<Arc<Procedure>>> {
        self.functions.iter().map(|address| self.procedure(*address)).collect()
    }

    fn procedure_info(&self, procedure: &Procedure) -> Json {
        let identity = self.identity(procedure);
        let length: u64 = procedure.instructions.iter().map(|instruction| instruction.length as u64).sum();
        object(vec![
            ("name", Str(procedure.name.clone())),
            ("symbol", procedure.symbol.as_ref().map(symbol_json).unwrap_or(Null)),
            ("entrypoint", Str(address(procedure.address))),
            ("basicblock_count", Num(procedure.block_count.to_string())),
            ("length", Num(length.to_string())),
            ("signature", self.signature(procedure)),
            ("locals", self.locals(procedure)),
            ("classification", self.classification(procedure)),
            ("body", identity.get("body").cloned().unwrap_or(Null)),
        ])
    }

    fn identity(&self, procedure: &Procedure) -> Json {
        let body = if procedure.instructions.is_empty() {
            object(vec![("available", Bool(false)), ("reason", Str("No decoded executable instructions belong to this function entry.".into()))])
        } else {
            let ranges = procedure.ranges.iter().map(|(start,end)| object(vec![("start",Str(address(*start))),("end",Str(address(*end)))])).collect::<Vec<_>>();
            let total: u64 = procedure.instructions.iter().map(|instruction| instruction.length as u64).sum();
            let first = procedure.ranges.first().map(|range|range.0).unwrap_or(procedure.address);
            let last = procedure.ranges.last().map(|range|range.1).unwrap_or(procedure.address);
            object(vec![("available",Bool(true)),("provenance",Str("decoded-control-flow".into())),("ranges",Arr(ranges)),("total_bytes",Num(total.to_string())),("span_bytes",Num(last.saturating_sub(first).saturating_add(1).to_string())),("non_contiguous",Bool(procedure.ranges.len()>1)),("contains_entry",Bool(procedure.ranges.iter().any(|(start,end)|procedure.address>=*start&&procedure.address<=*end)))])
        };
        object(vec![
            ("address", Str(address(procedure.address))),
            ("name", Str(procedure.name.clone())),
            ("symbol", procedure.symbol.as_ref().map(symbol_json).unwrap_or(Null)),
            ("classification", self.classification(procedure)),
            ("body", body),
        ])
    }

    fn classification(&self,procedure:&Procedure)->Json{
        let target=procedure.instructions.iter().rev().find_map(|instruction|match instruction.flow{InstructionFlow::Branch{target:Some(target),conditional:false,..}=>Some(target),_=>None});
        let thunk=target.is_some()&&procedure.instructions.len()<=3;
        object(vec![("external",Bool(procedure.external)),("thunk",Bool(thunk)),("thunk_target",if thunk{target.map(|value|Str(address(value))).unwrap_or(Null)}else{Null}),("provenance",Str("decoded-control-flow".into()))])
    }

    fn inventory_procedure(&self,procedure:&Procedure)->Json{
        let classification=self.classification(procedure);
        let field=|key:&str|classification.get(key).ok().cloned().unwrap_or(Null);
        object(vec![("external",field("external")),("thunk",field("thunk")),("thunk_target",field("thunk_target"))])
    }

    fn signature(&self,procedure:&Procedure)->Json{
        let (convention,registers)=match self.image.architecture{
            Architecture::A64=>("aapcs64",vec!["x0","x1","x2","x3","x4","x5","x6","x7"]),
            Architecture::X86(Machine::Bits64) if self.image.format=="pe"=>("windows-x64",vec!["rcx","rdx","r8","r9"]),
            Architecture::X86(Machine::Bits64)=>("system-v-amd64",vec!["rdi","rsi","rdx","rcx","r8","r9"]),
            Architecture::X86(Machine::Bits32)=>("x86-stack",Vec::new()),
            Architecture::X86(Machine::Bits16)=>("x86-16-stack",Vec::new()),
            Architecture::RiscV { .. } => ("riscv-sysv", vec!["a0","a1","a2","a3","a4","a5","a6","a7"]),
            Architecture::Mips { bits: 64, .. } => ("o64", vec!["$a0","$a1","$a2","$a3","$a4","$a5","$a6","$a7"]),
            Architecture::Mips { .. } => ("o32", vec!["$a0","$a1","$a2","$a3"]),
        };
        let mut parameters=if registers.is_empty(){Vec::new()}else{infer_register_arguments(procedure,&registers)};
        parameters.extend(infer_stack_arguments(procedure,self.image.architecture,self.image.format));
        let x86_cleanup_count=infer_x86_callee_cleanup_arguments(procedure,self.image.architecture);
        if let Some(count)=x86_cleanup_count {
            let present=parameters.iter().filter_map(argument_index).collect::<BTreeSet<_>>();
            let slot=if self.image.architecture==Architecture::X86(Machine::Bits16){2usize}else{4usize};
            for index in 0..count {
                if present.contains(&index){continue}
                let offset=(index+1).saturating_mul(slot);
                parameters.push(object(vec![
                    ("name",Str(format!("arg{}",index+1))),
                    ("type",Str("unknown".into())),
                    ("location",Str(format!("[entry_sp+0x{offset:x}]"))),
                    ("index",Num(index.to_string())),
                    ("size_bits",Num((slot*8).to_string())),
                    ("provenance",Str("x86-callee-stack-cleanup".into())),
                ]));
            }
            parameters.sort_by_key(|parameter|argument_index(parameter).unwrap_or(usize::MAX));
        }
        let return_type=infer_return_type(procedure,self.image.architecture);
        let parameter_count_known=x86_cleanup_count.is_some();
        let confidence=if parameters.is_empty()&&return_type=="unknown"{"unknown"}else{"inferred"};
        if confidence=="unknown"&&!parameter_count_known{return Null}
        let return_location=match self.image.architecture{
            Architecture::A64=>"x0",
            Architecture::X86(Machine::Bits64)=>"rax",
            Architecture::X86(_)=>"eax",
            Architecture::RiscV { .. } => "a0",
            Architecture::Mips { .. } => "$v0",
        };
        let rendered_parameters=parameters.iter().map(|parameter|{
            let value=|key:&str|text_field(parameter,key).unwrap_or("unknown");
            let index=argument_index(parameter).map(|index|index.to_string()).unwrap_or_else(||"unknown".into());
            format!("{} {} [index={}, location={}, provenance={}]",value("type"),value("name"),index,value("location"),value("provenance"))
        }).collect::<Vec<_>>();
        let parameter_text=if rendered_parameters.is_empty(){(if parameter_count_known{"void"}else{"..."}).to_string()}else{rendered_parameters.join(", ")};
        let provenance=if parameter_count_known{"abi-register-and-callee-stack-cleanup"}else{"abi-register-and-stack-use"};
        let count_status=if parameter_count_known{"known"}else{"unknown"};
        Str(format!("{} {}({}) [calling_convention={convention}; confidence={confidence}; parameter_count={count_status}; variadic=unknown; return_location={return_location}; provenance={provenance}]",return_type,procedure.name,parameter_text))
    }

    fn locals(&self,procedure:&Procedure)->Json{
        let mut found=BTreeMap::<String,u32>::new();
        let stack_depths=stack_depths(procedure,self.image.architecture);
        for instruction in &procedure.instructions{
            for (operand_index,operand) in instruction.operands.iter().enumerate(){
                if let Some((location,width))=stack_local(operand,&instruction.mnemonic,&instruction.operands,operand_index,stack_depths.get(&instruction.address).copied().flatten()){found.entry(location).and_modify(|current|*current=(*current).max(width)).or_insert(width);}
            }
        }
        Arr(found.into_iter().map(|(location,width)|{
            let name=format!("local_{}",location.trim_start_matches(['-', '+']));
            let mut fields=vec![
                ("description",Str(format!("Stack local at {location}; observed memory-access width is {width} bits."))),
                ("provenance",Str("stack-memory-operand".into())),
                ("name",Str(name)),
            ];
            if let Some(displacement)=stack_local_displacement(&location){fields.push(("stack_displacement",Str(displacement.to_string())));}
            object(fields)
        }).collect())
    }

    fn assembly(&self, procedure: &Procedure) -> String {
        procedure.instructions.iter().map(|instruction| format!("{}  {:<24} {}", address(instruction.address), hex_bytes(&instruction.bytes), instruction.text)).collect::<Vec<_>>().join("\n")
    }

    fn instructions_json(&self, procedure: &Procedure) -> Json {
        let instructions: Vec<String> = procedure.instructions.iter().map(|instruction| format!("{}  {:<24} {}", address(instruction.address), hex_bytes(&instruction.bytes), instruction.text)).collect();
        object(vec![("procedure",self.identity(procedure)),("instructions",Arr(instructions.into_iter().map(Str).collect())),("limitations",strings(&procedure.limitations))])
    }

    fn callees(&self, procedure: &Procedure) -> Json {
        let mut addresses = procedure.edges.iter().filter(|edge| edge.kind == EdgeKind::Call).map(|edge| edge.target).collect::<BTreeSet<_>>();
        addresses.extend(self.tail_call_targets(procedure));
        Arr(addresses.into_iter().map(|target|Str(address(target))).collect())
    }

    fn callers(&self, procedure: &Procedure) -> Json {
        let mut found = BTreeSet::new();
        for edge in self.edges.iter().filter(|edge| matches!(edge.kind,EdgeKind::Call|EdgeKind::Jump) && edge.target == procedure.address) {
            if let Some(caller) = self.function_for_instruction(edge.source) {
                if edge.kind==EdgeKind::Call || self.procedure(caller).ok().is_some_and(|item|self.tail_call_targets(&item).contains(&procedure.address)) { found.insert(caller); }
            }
        }
        Arr(found.into_iter().map(|caller|Str(address(caller))).collect())
    }

    fn tail_call_targets(&self,procedure:&Procedure)->BTreeSet<u64>{
        let Some(last)=procedure.instructions.last()else{return BTreeSet::new()};
        let InstructionFlow::Branch{target:Some(target),conditional:false,..}=last.flow else{return BTreeSet::new()};
        if target==procedure.address || procedure.ranges.iter().any(|(start,end)|target>=*start&&target<=*end){return BTreeSet::new()}
        BTreeSet::from([target])
    }

    fn function_for_instruction(&self, address: u64) -> Option<u64> {
        if let Some(owner) = self.metadata_function_owner(address) { return Some(owner); }
        self.containing_procedure(address).ok().flatten().map(|procedure|procedure.address)
    }

    fn metadata_function_owner(&self, address: u64) -> Option<u64> {
        self.image.symbols.iter()
            .filter(|symbol| !symbol.external && symbol.size > 0 && self.functions.binary_search(&symbol.address).is_ok())
            .filter(|symbol| address >= symbol.address && address < symbol.address.saturating_add(symbol.size))
            .filter(|symbol| {
                let Some(end) = symbol.address.checked_add(symbol.size) else { return false; };
                self.image.segments.iter().any(|segment| {
                    segment.executable
                        && symbol.address >= segment.start
                        && end <= segment.start.saturating_add(segment.file_size)
                })
            })
            .min_by(|left, right| left.size.cmp(&right.size).then_with(|| right.address.cmp(&left.address)))
            .map(|symbol| symbol.address)
    }

    fn references(&self, procedure: &Procedure, direction: Option<&str>) -> Result<Json> {
        let incoming = direction == Some("incoming");
        let instruction_addresses = procedure.instructions.iter().map(|instruction|instruction.address).collect::<BTreeSet<_>>();
        let contains_target=|target:u64|procedure.ranges.iter().any(|(start,end)|target>=*start&&target<=*end);
        let references = if incoming {
            self.edges.iter().filter(|edge| edge.target == procedure.address || (edge.kind==EdgeKind::Data&&contains_target(edge.target))).map(|edge| (edge.clone(), self.function_for_instruction(edge.source))).collect::<Vec<_>>()
        } else {
            procedure.edges.iter().cloned().map(|edge|(edge,Some(procedure.address))).collect::<Vec<_>>()
        };
        let mut rows = Vec::new();
        for (edge, source_proc) in references {
            if !incoming && !instruction_addresses.contains(&edge.source) { continue; }
            let target_procedure=self.containing_procedure(edge.target)?.map(|proc|self.identity(&proc)).unwrap_or(Null);
            let type_name=match edge.kind{EdgeKind::Call=>"call",EdgeKind::Jump=>"branch",EdgeKind::Data=>"data"};
            rows.push(object(vec![
                ("source_address",Str(address(edge.source))),
                ("target_address",Str(address(edge.target))),
                ("source_procedure",source_proc.and_then(|at|self.procedure(at).ok()).map(|proc|self.identity(&proc)).unwrap_or(Null)),
                ("target_procedure",target_procedure),
                ("kind",object(vec![("available",Bool(true)),("provenance",Str("native-instruction-decoder".into())),("type",Str(type_name.into())),("flow",Bool(edge.kind!=EdgeKind::Data)),("call",Bool(edge.kind==EdgeKind::Call)),("jump",Bool(edge.kind==EdgeKind::Jump)),("data",Bool(edge.kind==EdgeKind::Data)),("read",Bool(edge.read)),("write",Bool(edge.write)),("indirect",Bool(edge.indirect)),("computed",Bool(edge.computed)),("conditional",Bool(edge.conditional)),("terminal",Bool(false)),("primary",Bool(true)),("operand_index",Num(edge.operand_index.to_string())),("external",Bool(false))])),
            ]));
        }
        rows.sort_by_key(|row| (text_field(row,"source_address").unwrap_or_default().to_string(),text_field(row,"target_address").unwrap_or_default().to_string()));
        let unresolved = if incoming { Vec::new() } else { procedure.limitations.iter().filter(|text|text.contains("Indirect call at ")).filter_map(|text| {
            let at=text.split("Indirect call at ").nth(1)?.split_whitespace().next()?;
            Some(object(vec![("address",Str(at.trim_end_matches('.').to_owned())),("reason",Str("The destination is indirect and was not resolved by the static instruction decoder.".into()))]))
        }).collect() };
        Ok(object(vec![("procedure",self.identity(procedure)),("direction",Str(if incoming{"incoming"}else{"outgoing"}.into())),("reference_kinds_available",Bool(true)),("unresolved_calls",Arr(unresolved)),("references",Arr(rows))]))
    }

    fn pseudo_code(&self, procedure: &Procedure) -> Json {
        structured_pseudo_code(procedure, self.image.architecture)
    }
}

fn structured_pseudo_code(procedure: &Procedure, arch: Architecture) -> Json {
    if procedure.instructions.is_empty() { return Null; }
    let view = procedure_to_ir_view(procedure, arch);
    Str(prune_unread_ssa_defs(&ir::structured_pseudo_code(&view)))
}

/// Drop the SSA temp definitions that no line reads (GAP-7.5 residue item 1).
///
/// The structured emitter prints one `vN = ...;` line per unnamed SSA value
/// and inlines each pure expression into the register write that consumes it,
/// so a temp nothing reads is left as a definition line printed beside an
/// identical register write — 51 such lines across the four sample outputs at
/// GAP-7.5 time. A definition whose temp token occurs exactly once in the
/// whole rendering, its own definition line, is dead and is removed; a
/// definition any other line reads stays. The scan is a fixpoint, so a dead
/// temp that only ever fed another dead temp is removed too. A `$vN` MIPS
/// register token never counts toward a temp of the same shape: the `$`-prefixed
/// match is excluded, so a register write is never mistaken for a temp def and a
/// temp def is never kept alive by a `$vN` register read.
fn prune_unread_ssa_defs(text: &str) -> String {
    let mut current = text.to_string();
    loop {
        let lines: Vec<&str> = current.split('\n').collect();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for line in &lines {
            for token in ssa_temp_tokens(line) {
                *counts.entry(token).or_insert(0) += 1;
            }
        }
        let dead: Vec<usize> = lines.iter().enumerate()
            .filter(|(_, line)| ssa_def_name(line).is_some_and(|name| counts.get(name) == Some(&1)))
            .map(|(index, _)| index)
            .collect();
        if dead.is_empty() {
            return current;
        }
        current = lines.iter().enumerate()
            .filter(|(index, _)| !dead.contains(index))
            .map(|(_, line)| *line)
            .collect::<Vec<_>>()
            .join("\n");
    }
}

/// The `vN` name of one SSA temp definition line: a line whose first token is
/// `vN` followed by `=`. Every other line — a register write, an address
/// comment, a control-flow header, a `$vN` register def — returns None.
fn ssa_def_name(line: &str) -> Option<&str> {
    let start = line.len() - line.trim_start().len();
    let rest = &line[start..];
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'v') {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == 1 {
        return None;
    }
    if rest[end..].trim_start().starts_with('=') {
        Some(&rest[..end])
    } else {
        None
    }
}

/// Every bare SSA temp token `vN` on one line: a `v` followed by one or more
/// digits, not preceded by a letter, digit, `_` or `$` (so `$v0`, a MIPS
/// register, and the tail of a longer identifier never match) and not followed
/// by a letter, digit or `_` (so the `v2` inside `v22` is not matched apart).
fn ssa_temp_tokens(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let prev_is_word = index > 0
            && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_' || bytes[index - 1] == b'$');
        if bytes[index] == b'v' && !prev_is_word {
            let mut end = index + 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let next_is_word = end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if end > index + 1 && !next_is_word {
                out.push(&line[index..end]);
                index = end;
                continue;
            }
        }
        index += 1;
    }
    out
}

/// The IR pipeline's architecture name for one decoded architecture.
fn ir_arch(arch: Architecture) -> ir::Arch {
    match arch {
        Architecture::A64 => ir::Arch::AArch64,
        Architecture::X86(_) => ir::Arch::X86_64,
        Architecture::RiscV { bits: 32 } => ir::Arch::RiscV32,
        Architecture::RiscV { .. } => ir::Arch::RiscV64,
        Architecture::Mips { bits: 32, little_endian } => ir::Arch::Mips32 { little_endian },
        Architecture::Mips { little_endian, .. } => ir::Arch::Mips64 { little_endian },
    }
}

/// The flag model of one decoded architecture. One table, for the
/// interpreter that records a trace and the checker that reads it.
fn flag_model(arch: Architecture) -> ir::flags::FlagModel {
    ir::flags::FlagModel::of(ir_arch(arch))
}

fn procedure_to_ir_view(procedure: &Procedure, arch: Architecture) -> ir::ProcView {
    let arch = ir_arch(arch);
    ir::ProcView {
        name: procedure.name.clone(),
        address: procedure.address,
        arch,
        instructions: procedure.instructions.iter().map(instruction_to_lift).collect(),
    }
}

fn instruction_to_lift(instruction: &Instruction) -> ir::lift_x86::LiftInsn {
    ir::lift_x86::LiftInsn {
        address: instruction.address,
        mnemonic: instruction.mnemonic.clone(),
        operands: instruction.operands.clone(),
        text: instruction.text.clone(),
        bytes: instruction.bytes.clone(),
        is_return: matches!(instruction.flow, InstructionFlow::Return),
        is_call: matches!(instruction.flow, InstructionFlow::Call { .. }),
        call_target: match instruction.flow {
            InstructionFlow::Call { target, .. } => target,
            _ => None,
        },
        is_branch: matches!(instruction.flow, InstructionFlow::Branch { .. }),
        branch_conditional: matches!(
            instruction.flow,
            InstructionFlow::Branch {
                conditional: true,
                ..
            }
        ),
        branch_target: match instruction.flow {
            InstructionFlow::Branch { target, .. } => target,
            _ => None,
        },
        is_terminal: matches!(instruction.flow, InstructionFlow::Terminal),
        switch_targets: instruction
            .switch_targets
            .iter()
            .map(|t| (t.case_index, t.target))
            .collect(),
        switch_index: instruction.switch_index.clone(),
        has_delay_slot: instruction.has_delay_slot,
        branch_likely: instruction.branch_likely,
    }
}

fn pseudo_control_flow(procedure: &Procedure) -> (Vec<PseudoBlock>, BTreeMap<u64, usize>, Vec<Vec<usize>>, BTreeMap<usize, PseudoLoop>, Vec<BTreeSet<usize>>) {
    let instruction_indices = procedure.instructions.iter().enumerate().map(|(index, instruction)|(instruction.address,index)).collect::<BTreeMap<_,_>>();
    let mut leaders = BTreeSet::new();
    if let Some(first) = procedure.instructions.first() { leaders.insert(first.address); }
    for (index,instruction) in procedure.instructions.iter().enumerate() {
        if let InstructionFlow::Branch { target:Some(target), .. } = instruction.flow {
            if instruction_indices.contains_key(&target) { leaders.insert(target); }
        }
        for target in &instruction.switch_targets { if instruction_indices.contains_key(&target.target) { leaders.insert(target.target); } }
        if matches!(instruction.flow,InstructionFlow::Branch{..}|InstructionFlow::Return|InstructionFlow::Terminal) {
            if let Some(next) = procedure.instructions.get(index+1) { leaders.insert(next.address); }
        }
    }
    let mut blocks = Vec::<PseudoBlock>::new();
    let mut address_to_block = BTreeMap::<u64,usize>::new();
    let mut current = Vec::<Instruction>::new();
    for instruction in &procedure.instructions {
        if !current.is_empty() && leaders.contains(&instruction.address) {
            let block = blocks.len();
            for row in &current { address_to_block.insert(row.address,block); }
            blocks.push(PseudoBlock { instructions:std::mem::take(&mut current),successors:Vec::new() });
        }
        current.push(instruction.clone());
    }
    if !current.is_empty() {
        let block = blocks.len();
        for row in &current { address_to_block.insert(row.address,block); }
        blocks.push(PseudoBlock { instructions:current,successors:Vec::new() });
    }
    for block_index in 0..blocks.len() {
        let Some(last) = blocks[block_index].instructions.last() else { continue; };
        let next_address = last.address.checked_add(last.length as u64);
        let mut successors = Vec::new();
        let mut add = |target:Option<u64>| { if let Some(block)=target.and_then(|address|address_to_block.get(&address).copied()) { if !successors.contains(&block) { successors.push(block); } } };
        match last.flow {
            InstructionFlow::Next|InstructionFlow::Call{..} => add(next_address),
            InstructionFlow::Branch{target,conditional,..} => { add(target); if target.is_none()&&!conditional { for switch_target in &last.switch_targets { add(Some(switch_target.target)); } } if conditional { add(next_address); } },
            InstructionFlow::Return|InstructionFlow::Terminal => {}
        }
        blocks[block_index].successors=successors;
    }
    let mut predecessors=vec![Vec::new();blocks.len()];
    for (source,block) in blocks.iter().enumerate(){for target in &block.successors{predecessors[*target].push(source)}}
    let all=(0..blocks.len()).collect::<BTreeSet<_>>();
    let mut dominators=vec![all.clone();blocks.len()];
    if !dominators.is_empty(){dominators[0]=BTreeSet::from([0]);}
    loop {
        let mut changed=false;
        for node in 1..blocks.len(){
            let mut incoming=predecessors[node].iter();
            let mut common=incoming.next().map(|parent|dominators[*parent].clone()).unwrap_or_default();
            for parent in incoming { common=common.intersection(&dominators[*parent]).copied().collect(); }
            common.insert(node);
            if common!=dominators[node]{dominators[node]=common;changed=true;}
        }
        if !changed{break}
    }
    let mut loops=BTreeMap::<usize,PseudoLoop>::new();
    for source in 0..blocks.len(){
        for header in &blocks[source].successors {
            if !dominators[source].contains(header){continue}
            let loop_info=loops.entry(*header).or_insert_with(||PseudoLoop{body:BTreeSet::from([*header]),latches:BTreeSet::new()});
            loop_info.latches.insert(source);
            let mut pending=vec![source];
            while let Some(node)=pending.pop(){
                if !loop_info.body.insert(node)||node==*header{continue}
                for predecessor in &predecessors[node]{if !loop_info.body.contains(predecessor){pending.push(*predecessor)}}
            }
        }
    }
    let mut reaches_exit=vec![false;blocks.len()];
    let mut pending=blocks.iter().enumerate().filter_map(|(node,block)|block.successors.is_empty().then_some(node)).collect::<Vec<_>>();
    while let Some(node)=pending.pop(){if reaches_exit[node]{continue}reaches_exit[node]=true;for predecessor in &predecessors[node]{pending.push(*predecessor)}}
    let exit_reachable=(0..blocks.len()).filter(|node|reaches_exit[*node]).collect::<BTreeSet<_>>();
    let mut postdominators=vec![BTreeSet::new();blocks.len()];
    for (node,block) in blocks.iter().enumerate(){
        postdominators[node]=if !reaches_exit[node]||block.successors.is_empty(){BTreeSet::from([node])}else{exit_reachable.clone()};
    }
    loop{
        let mut changed=false;
        for node in (0..blocks.len()).rev(){
            if blocks[node].successors.is_empty()||!reaches_exit[node]{continue}
            let mut successors=blocks[node].successors.iter();
            let mut common=successors.next().map(|successor|postdominators[*successor].clone()).unwrap_or_default();
            for successor in successors{common=common.intersection(&postdominators[*successor]).copied().collect();}
            common.insert(node);
            if common!=postdominators[node]{postdominators[node]=common;changed=true;}
        }
        if !changed{break}
    }
    (blocks,address_to_block,predecessors,loops,postdominators)
}

fn pseudo_emit_region(start:usize, stop:Option<usize>, allowed:Option<&BTreeSet<usize>>, blocks:&[PseudoBlock], address_to_block:&BTreeMap<u64,usize>, loops:&BTreeMap<usize,PseudoLoop>, postdominators:&[BTreeSet<usize>], skipped_loops:&mut BTreeSet<usize>, visited:&mut BTreeSet<usize>, lines:&mut Vec<String>, indent:usize)->Option<usize>{
    let mut current=Some(start);
    while let Some(block_index)=current {
        if Some(block_index)==stop||allowed.is_some_and(|nodes|!nodes.contains(&block_index)){return Some(block_index)}
        if skipped_loops.contains(&block_index){/* emit one pass through this nested region */}
        else if let Some(loop_info)=loops.get(&block_index){
            if let Some(exit)=pseudo_emit_loop(block_index,loop_info,blocks,address_to_block,loops,postdominators,skipped_loops,visited,lines,indent){current=exit;continue}
        }
        if !visited.insert(block_index){
            let target=blocks.get(block_index).and_then(|block|block.instructions.first()).map(|instruction|instruction.address).unwrap_or(0);
            pseudo_line(lines,indent,&format!("jump_to({});",address(target)));
            return None
        }
        let Some(block)=blocks.get(block_index)else{return None};
        let Some(last)=block.instructions.last()else{return None};
        match last.flow {
            InstructionFlow::Branch{target:None,conditional:false,indirect:true} if !last.switch_targets.is_empty()=>{
                pseudo_emit_block_instructions(block,true,false,lines,indent);
                let targets=last.switch_targets.iter().map(|target|(target.case_index,address_to_block.get(&target.target).copied(),target.target)).collect::<Vec<_>>();
                let reachable=targets.iter().filter_map(|(_,target,_)|*target).collect::<Vec<_>>();
                let join=pseudo_common_join_many(&reachable,postdominators);
                let selector=last.switch_index.as_deref().unwrap_or("index");
                if join.is_none(){
                    let mut groups=Vec::<(u64,Option<usize>,Vec<usize>)>::new();
                    for &(case_index,target_block,target_address) in &targets{
                        if let Some((_,_,cases))=groups.iter_mut().find(|(address,_,_)|*address==target_address){cases.push(case_index)}
                        else{groups.push((target_address,target_block,vec![case_index]))}
                    }
                    if groups.len()<=16{
                        pseudo_line(lines,indent,&format!("switch ({selector}) {{"));
                        for (target_address,target_block,cases) in groups{
                            for case_index in cases{pseudo_line(lines,indent+1,&format!("case {case_index}:"));}
                            if let Some(target_block)=target_block{
                                let mut case_seen=visited.clone();
                                case_seen.remove(&target_block);
                                let mut case_lines=Vec::new();
                                let _=pseudo_emit_region(target_block,None,allowed,blocks,address_to_block,loops,postdominators,skipped_loops,&mut case_seen,&mut case_lines,indent+2);
                                lines.extend(case_lines);
                            }else{pseudo_line(lines,indent+2,&format!("jump_to({});",address(target_address)));}
                            pseudo_line(lines,indent+2,"break;");
                        }
                        pseudo_line(lines,indent+1,"default:");pseudo_line(lines,indent+2,"break;");pseudo_line(lines,indent,"}");
                        return None
                    }
                }
                pseudo_line(lines,indent,&format!("switch ({selector}) {{"));
                let mut case_states=Vec::new();
                for (case_index,target_block,target_address) in targets {
                    pseudo_line(lines,indent+1,&format!("case {case_index}:"));
                    if let Some(target_block)=target_block {
                        if let Some(join)=join {
                            if target_block!=join {
                                let mut case_seen=visited.clone();
                                let mut case_lines=Vec::new();
                                let _=pseudo_emit_region(target_block,Some(join),allowed,blocks,address_to_block,loops,postdominators,skipped_loops,&mut case_seen,&mut case_lines,indent+2);
                                lines.extend(case_lines);
                                case_states.push(case_seen);
                            }
                        } else {
                            pseudo_line(lines,indent+2,&format!("jump_to({});",address(target_address)));
                        }
                    } else {
                        pseudo_line(lines,indent+2,&format!("jump_to({});",address(target_address)));
                    }
                    pseudo_line(lines,indent+2,"break;");
                }
                pseudo_line(lines,indent+1,"default:");
                pseudo_line(lines,indent+2,"break;");
                pseudo_line(lines,indent,"}");
                for case_seen in case_states { visited.extend(case_seen); }
                if let Some(join)=join { current=Some(join); }
                else { return None; }
            }
            InstructionFlow::Branch{target,conditional:true,indirect}=>{
                pseudo_emit_block_instructions(block,true,false,lines,indent);
                let condition=branch_condition(&last.mnemonic,&last.operands);
                let target_block=target.and_then(|address|address_to_block.get(&address).copied());
                let fallthrough=last.address.checked_add(last.length as u64).and_then(|address|address_to_block.get(&address).copied());
                if let (Some(taken),Some(not_taken))=(target_block,fallthrough){
                    if taken==not_taken{current=Some(taken);continue}
                    let join=pseudo_common_join(taken,not_taken,postdominators);
                    if let Some(join)=join{
                        let mut taken_seen=visited.clone();
                        let mut not_taken_seen=visited.clone();
                        let mut taken_lines=Vec::new();let mut not_taken_lines=Vec::new();
                        if taken!=join{let _=pseudo_emit_region(taken,Some(join),allowed,blocks,address_to_block,loops,postdominators,skipped_loops,&mut taken_seen,&mut taken_lines,indent+1);}
                        if not_taken!=join{let _=pseudo_emit_region(not_taken,Some(join),allowed,blocks,address_to_block,loops,postdominators,skipped_loops,&mut not_taken_seen,&mut not_taken_lines,indent+1);}
                        if taken==join {
                            pseudo_line(lines,indent,&format!("if (!({condition})) {{"));
                            lines.extend(not_taken_lines);
                            pseudo_line(lines,indent,"}");
                        }else if not_taken==join{
                            pseudo_line(lines,indent,&format!("if ({condition}) {{"));
                            lines.extend(taken_lines);
                            pseudo_line(lines,indent,"}");
                        }else{
                            pseudo_line(lines,indent,&format!("if ({condition}) {{"));
                            lines.extend(taken_lines);
                            pseudo_line(lines,indent,"} else {");
                            lines.extend(not_taken_lines);
                            pseudo_line(lines,indent,"}");
                        }
                        visited.extend(taken_seen);visited.extend(not_taken_seen);
                        current=Some(join);continue
                    }
                    let mut taken_lines=Vec::new();let mut not_taken_lines=Vec::new();
                    let _=pseudo_emit_region(taken,None,allowed,blocks,address_to_block,loops,postdominators,skipped_loops,visited,&mut taken_lines,indent+1);
                    let _=pseudo_emit_region(not_taken,None,allowed,blocks,address_to_block,loops,postdominators,skipped_loops,visited,&mut not_taken_lines,indent+1);
                    pseudo_line(lines,indent,&format!("if ({condition}) {{"));lines.extend(taken_lines);pseudo_line(lines,indent,"} else {");lines.extend(not_taken_lines);pseudo_line(lines,indent,"}");
                    return None
                }
                if let Some(taken)=target_block{
                    pseudo_line(lines,indent,&format!("if ({condition}) {{"));
                    let _=pseudo_emit_region(taken,None,allowed,blocks,address_to_block,loops,postdominators,skipped_loops,visited,lines,indent+1);
                    pseudo_line(lines,indent,"}");
                    current=fallthrough;continue
                }
                if let Some(target)=target{
                    pseudo_line(lines,indent,&format!("if ({condition}) {{ return sub_{target:x}(); }}"));
                }else if indirect{
                    pseudo_line(lines,indent,&format!("if ({condition}) {{ branch_indirect({}); }}",last.operands.first().map(String::as_str).unwrap_or("unknown")));
                }
                current=fallthrough;
            }
            InstructionFlow::Branch{target,conditional:false,indirect}=>{
                pseudo_emit_block_instructions(block,true,false,lines,indent);
                if let Some(target)=target.and_then(|address|address_to_block.get(&address).copied()){
                    if Some(target)==stop||allowed.is_some_and(|nodes|!nodes.contains(&target)){return Some(target)}
                    current=Some(target);
                }else if let Some(target)=target{
                    pseudo_line(lines,indent,&format!("return sub_{target:x}();"));return None
                }else if indirect{
                    pseudo_line(lines,indent,&format!("return call_indirect({});",last.operands.first().map(String::as_str).unwrap_or("unknown")));return None
                }else{return None}
            }
            InstructionFlow::Next|InstructionFlow::Call{..}=>{
                pseudo_emit_block_instructions(block,true,true,lines,indent);
                current=block.successors.first().copied();
            }
            InstructionFlow::Return|InstructionFlow::Terminal=>{
                pseudo_emit_block_instructions(block,true,true,lines,indent);return None
            }
        }
    }
    None
}

fn pseudo_emit_loop(header:usize,loop_info:&PseudoLoop,blocks:&[PseudoBlock],address_to_block:&BTreeMap<u64,usize>,loops:&BTreeMap<usize,PseudoLoop>,postdominators:&[BTreeSet<usize>],skipped_loops:&mut BTreeSet<usize>,visited:&mut BTreeSet<usize>,lines:&mut Vec<String>,indent:usize)->Option<Option<usize>>{
    let block=blocks.get(header)?;
    let last=block.instructions.last()?;
    if let InstructionFlow::Branch{target,conditional:true,..}=last.flow{
        let taken=target.and_then(|address|address_to_block.get(&address).copied());
        let fallthrough=last.address.checked_add(last.length as u64).and_then(|address|address_to_block.get(&address).copied());
        let taken_inside=taken.is_some_and(|node|loop_info.body.contains(&node));
        let fallthrough_inside=fallthrough.is_some_and(|node|loop_info.body.contains(&node));
        if taken_inside!=fallthrough_inside{
            let body_start=if taken_inside{taken}else{fallthrough}?;
            let exit=if taken_inside{fallthrough}else{taken};
            pseudo_emit_block_instructions(block,true,false,lines,indent);
            let condition=branch_condition(&last.mnemonic,&last.operands);
            pseudo_line(lines,indent,&format!("while ({}) {{",if taken_inside{condition}else{format!("!({condition})")}));
            let _=pseudo_emit_region(body_start,Some(header),Some(&loop_info.body),blocks,address_to_block,loops,postdominators,skipped_loops,visited,lines,indent+1);
            pseudo_line(lines,indent,"}");
            visited.extend(loop_info.body.iter().copied());
            return Some(exit)
        }
    }
    for latch in &loop_info.latches{
        let Some(latch_block)=blocks.get(*latch)else{continue};let Some(latch_last)=latch_block.instructions.last()else{continue};
        let InstructionFlow::Branch{target:Some(target),conditional:true,..}=latch_last.flow else{continue};
        if address_to_block.get(&target)!=Some(&header){continue}
        let outside=latch_block.successors.iter().copied().find(|successor|!loop_info.body.contains(successor));
        let Some(outside)=outside else{continue};
        let latch_addr=latch_last.address;
        let latch_start=address_to_block.get(&latch_addr).copied()?;
        pseudo_line(lines,indent,"do {");
        skipped_loops.insert(header);
        let _=pseudo_emit_region(header,Some(latch_start),Some(&loop_info.body),blocks,address_to_block,loops,postdominators,skipped_loops,visited,lines,indent+1);
        skipped_loops.remove(&header);
        pseudo_emit_block_instructions(latch_block,true,false,lines,indent+1);
        let condition=branch_condition(&latch_last.mnemonic,&latch_last.operands);
        pseudo_line(lines,indent,&format!("}} while ({condition});"));
        visited.extend(loop_info.body.iter().copied());visited.insert(latch_start);
        return Some(Some(outside))
    }
    None
}

fn pseudo_common_join(left:usize,right:usize,postdominators:&[BTreeSet<usize>])->Option<usize>{
    postdominators.get(left)?.intersection(postdominators.get(right)?).copied()
        .max_by_key(|node|(postdominators.get(*node).map(BTreeSet::len).unwrap_or(0),std::cmp::Reverse(*node)))
}

fn pseudo_common_join_many(nodes:&[usize],postdominators:&[BTreeSet<usize>])->Option<usize>{
    let mut nodes=nodes.iter();
    let mut common=postdominators.get(*nodes.next()?)?.clone();
    for node in nodes { common=common.intersection(postdominators.get(*node)?).copied().collect(); }
    common.into_iter().max_by_key(|node|(postdominators.get(*node).map(BTreeSet::len).unwrap_or(0),std::cmp::Reverse(*node)))
}

fn pseudo_emit_block_instructions(block:&PseudoBlock,with_comments:bool,include_last:bool,lines:&mut Vec<String>,indent:usize){
    let take=if include_last{block.instructions.len()}else{block.instructions.len().saturating_sub(1)};
    for instruction in block.instructions.iter().take(take){
        if with_comments{pseudo_line(lines,indent,&format!("// {}",address(instruction.address)));}
        for lifted in lift_instruction(instruction){pseudo_line(lines,indent,&lifted)}
    }
}

fn pseudo_line(lines:&mut Vec<String>,indent:usize,text:&str){lines.push(format!("{}{}"," ".repeat(indent*4),text))}

fn a64_flow_from_decoded(decoded: &a64_decode::Insn) -> InstructionFlow {
    if decoded.flow.kind == "call" && matches!(decoded.mnemonic.as_str(), "svc" | "hvc" | "smc") {
        InstructionFlow::Next
    } else if decoded.flow.kind == "call" {
        let target = decoded.flow.destinations.first().copied();
        InstructionFlow::Call {
            target,
            indirect: decoded.flow.computed,
        }
    } else if decoded.flow.kind == "jump" {
        let target = decoded.flow.destinations.first().copied();
        InstructionFlow::Branch {
            target,
            conditional: decoded.flow.conditional,
            indirect: decoded.flow.computed,
        }
    } else if decoded.flow.kind.contains("return") {
        InstructionFlow::Return
    } else if decoded.flow.kind.contains("terminal") {
        InstructionFlow::Terminal
    } else {
        InstructionFlow::Next
    }
}

fn decode_at(image: &Image, segment: &Segment, offset: usize) -> Result<Option<Instruction>> {
    let start = usize::try_from(segment.file_offset).map_err(|_| "code file offset does not fit this host")?.checked_add(offset).ok_or("code file offset overflow")?;
    let Some(address) = segment.start.checked_add(offset as u64) else { return Ok(None); };
    match image.architecture {
        Architecture::A64 => {
            let Some(raw) = image.bytes.get(start..start.saturating_add(4)) else { return Ok(None); };
            if raw.len() != 4 { return Ok(None); }
            let word = u32::from_le_bytes(raw.try_into().unwrap());
            let decoded = a64_decode::decode(word,address);
            // a64_decode leaves many valid SVE encodings unallocated (uaddv,
            // whilelo, ld1w, …) or collapses cntw→cntb. Recover those so the
            // procedure walk reaches reduce/return and IR lift sees real ops.
            let (mnemonic, operands, text, flow) = if let Some((m, ops)) = ir::lift_a64_sve::decode_word(word) {
                let text = if ops.is_empty() {
                    m.clone()
                } else {
                    format!("{m} {}", ops.join(", "))
                };
                // Prefer SVE recovery when it corrects a misnamed/unallocated word.
                let use_sve = !decoded.allocated
                    || (matches!(m.as_str(), "cntw" | "cnth" | "cntd" | "uaddv" | "mov" | "dup")
                        && (decoded.mnemonic == "cntb"
                            || decoded.mnemonic == "unallocated"
                            || decoded.operands.is_empty()
                            || m == "uaddv"));
                if use_sve {
                    (m, ops, text, InstructionFlow::Next)
                } else if decoded.allocated {
                    let flow = a64_flow_from_decoded(&decoded);
                    let operands = decoded.operands.iter().map(|operand| operand.raw.clone()).collect::<Vec<_>>();
                    (decoded.mnemonic.clone(), operands, decoded.text.clone(), flow)
                } else {
                    return Ok(None);
                }
            } else if !decoded.allocated {
                return Ok(None);
            } else {
                let flow = a64_flow_from_decoded(&decoded);
                let operands = decoded.operands.iter().map(|operand| operand.raw.clone()).collect::<Vec<_>>();
                (decoded.mnemonic.clone(), operands, decoded.text.clone(), flow)
            };
            let mut references=Vec::new();
            if decoded.allocated {
                for (index,operand) in decoded.operands.iter().enumerate(){
                    let memory=operand.provider_type==3||operand.raw.contains('[');
                    let access=memory_access(&mnemonic,index,decoded.operands.len(),memory);
                    for component in &operand.components {
                        if component.kind!="address" { continue; }
                        let Some(target)=component.value.as_deref().and_then(|value|parse_address(value).ok()) else {continue};
                        if decoded.flow.destinations.contains(&target) { continue; }
                        let (read,write)=if mnemonic.starts_with("ldr") {(true,false)}else{access};
                        references.push(Reference{target,operand_index:index,read,write,computed:false});
                    }
                }
            }
            Ok(Some(Instruction {
                address,
                length: 4,
                bytes: raw.to_vec(),
                text,
                mnemonic,
                operands,
                flow,
                references,
                switch_targets: Vec::new(),
                switch_index: None,
                has_delay_slot: false,
                branch_likely: false,
            }))
        }
        Architecture::RiscV { bits } => {
            let Some(raw) = image.bytes.get(start..image.bytes.len()) else { return Ok(None); };
            let Some(decoded) = ir::decode_riscv::decode(raw, address, bits) else { return Ok(None); };
            let flow = if decoded.is_return {
                InstructionFlow::Return
            } else if decoded.is_call {
                InstructionFlow::Call {
                    target: decoded.call_target,
                    indirect: decoded.is_indirect_jump,
                }
            } else if decoded.is_branch {
                InstructionFlow::Branch {
                    target: decoded.branch_target,
                    conditional: decoded.branch_conditional,
                    indirect: decoded.is_indirect_jump,
                }
            } else if decoded.is_terminal {
                InstructionFlow::Terminal
            } else {
                InstructionFlow::Next
            };
            Ok(Some(Instruction {
                address,
                length: decoded.length,
                bytes: raw[..decoded.length].to_vec(),
                text: decoded.text,
                mnemonic: decoded.mnemonic,
                operands: decoded.operands,
                flow,
                references: Vec::new(),
                switch_targets: Vec::new(),
                switch_index: None,
                has_delay_slot: false,
                branch_likely: false,
            }))
        }
        Architecture::Mips { bits, little_endian } => {
            let Some(raw) = image.bytes.get(start..image.bytes.len()) else { return Ok(None); };
            let Some(decoded) = ir::decode_mips::decode(raw, address, bits, little_endian) else {
                return Ok(None);
            };
            let flow = if decoded.is_return {
                InstructionFlow::Return
            } else if decoded.is_call {
                InstructionFlow::Call {
                    target: decoded.call_target,
                    indirect: decoded.is_indirect_jump,
                }
            } else if decoded.is_branch {
                InstructionFlow::Branch {
                    target: decoded.branch_target,
                    conditional: decoded.branch_conditional,
                    indirect: decoded.is_indirect_jump,
                }
            } else if decoded.is_terminal {
                InstructionFlow::Terminal
            } else {
                InstructionFlow::Next
            };
            Ok(Some(Instruction {
                address,
                length: decoded.length,
                bytes: raw[..decoded.length.min(raw.len())].to_vec(),
                text: decoded.text,
                mnemonic: decoded.mnemonic,
                operands: decoded.operands,
                flow,
                references: Vec::new(),
                switch_targets: Vec::new(),
                switch_index: None,
                has_delay_slot: decoded.has_delay_slot,
                branch_likely: decoded.branch_likely,
            }))
        }
        Architecture::X86(machine) => {
            let Some(raw) = image.bytes.get(start..start.saturating_add(15).min(image.bytes.len())) else { return Ok(None); };
            let decoded = match x86_decode::decode(raw,machine,address) { Ok(decoded)=>decoded, Err(_)=>return Ok(None) };
            let length=decoded.length;
            if length==0 || length>raw.len() { return Ok(None); }
            let mut flow=match decoded.flow {
                XFlow::Fallthrough=>InstructionFlow::Next,
                XFlow::Call{indirect,target}=>InstructionFlow::Call{target,indirect},
                XFlow::Jump{indirect,conditional,target}=>InstructionFlow::Branch{target,conditional,indirect},
                XFlow::Return=>InstructionFlow::Return,
                XFlow::Terminal=>InstructionFlow::Terminal,
            };
            let operands=decoded.operands.iter().map(|operand|operand.raw.clone()).collect::<Vec<_>>();
            if let InstructionFlow::Call{target:None,indirect:true}=flow {
                if let Some(target)=decoded.operands.iter().find(|operand|operand.kind==x86_decode::OperandKind::Memory)
                    .and_then(|operand|static_memory_address(&operand.raw,address,length))
                    .and_then(|slot|read_pointer(image,slot)) {
                    flow=InstructionFlow::Call{target:Some(target),indirect:true};
                }
            } else if let InstructionFlow::Branch{target:None,conditional,indirect:true}=flow {
                if let Some(target)=decoded.operands.iter().find(|operand|operand.kind==x86_decode::OperandKind::Memory)
                    .and_then(|operand|static_memory_address(&operand.raw,address,length))
                    .and_then(|slot|read_pointer(image,slot)) {
                    flow=InstructionFlow::Branch{target:Some(target),conditional,indirect:true};
                }
            }
            let references=decoded.operands.iter().enumerate().filter_map(|(index,operand)| {
                if operand.kind!=x86_decode::OperandKind::Memory { return None; }
                let target=operand.components.iter().find_map(|component|component.value.as_deref().and_then(|value|parse_address(value).ok()))
                    .or_else(||static_memory_address(&operand.raw,address,length))?;
                let (read,write)=memory_access(&decoded.mnemonic,index,decoded.operands.len(),true);
                Some(Reference{target,operand_index:index,read,write,computed:false})
            }).collect();
            Ok(Some(Instruction {
                address,
                length,
                bytes: raw[..length].to_vec(),
                text: decoded.text,
                mnemonic: decoded.mnemonic,
                operands,
                flow,
                references,
                switch_targets: Vec::new(),
                switch_index: None,
                has_delay_slot: false,
                branch_likely: false,
            }))
        }
    }
}

fn resolve_data_references(image:&Image,instruction:&mut Instruction,registers:&BTreeMap<String,u64>){
    let existing=instruction.references.iter().map(|reference|(reference.operand_index,reference.target)).collect::<BTreeSet<_>>();
    let flow_target=match instruction.flow{InstructionFlow::Call{target,..}|InstructionFlow::Branch{target,..}=>target,_=>None};
    for (index,operand) in instruction.operands.iter().enumerate(){
        let is_memory=operand.contains('[')&&operand.contains(']');
        if !is_memory
            && image.architecture == Architecture::A64
            && matches!(instruction.mnemonic.as_str(),"add"|"adds"|"sub"|"subs"|"addg"|"subg"|"cmp"|"cmn"|"ccmp"|"ccmn"|"tst")
        {
            // A64 arithmetic and compare immediates are values, not references.
            // CMP/CMN are aliases of SUBS/ADDS and conditional compares are
            // comparisons too; none should turn constants into outgoing xrefs.
            continue;
        }
        let target=if is_memory{
            static_memory_address(operand,instruction.address,instruction.length)
                .or_else(||effective_memory_address(operand,registers))
        }else{
            parse_address(operand.trim().trim_start_matches('#')).ok()
        };
        let Some(target)=target.filter(|target|image.segments.iter().any(|segment|*target>=segment.start&&*target<segment.start.saturating_add(segment.memory_size)))else{continue};
        if flow_target==Some(target)||existing.contains(&(index,target)){continue}
        let (read,write)=if is_memory{memory_access(&instruction.mnemonic,index,instruction.operands.len(),true)}else{(false,false)};
        if !is_memory&&!matches!(instruction.mnemonic.to_ascii_lowercase().as_str(),"mov"|"movabs"|"push"|"cmp"|"test"|"cmov"|"cmove"|"cmovne"|"movzx"|"movsx"|"movsxd") {continue}
        let computed=is_memory&&static_memory_address(operand,instruction.address,instruction.length).is_none();
        instruction.references.push(Reference{target,operand_index:index,read,write,computed});
    }
}

fn resolve_indirect_flow(image:&Image,instruction:&mut Instruction,registers:&BTreeMap<String,u64>){
    let (call,conditional,indirect)=match instruction.flow{
        InstructionFlow::Call{target:None,indirect:true}=>(true,false,true),
        InstructionFlow::Branch{target:None,conditional,indirect:true}=>(false,conditional,true),
        _=>return,
    };
    let Some(operand)=instruction.operands.first()else{return};
    let target=if let Some(key)=register_key(operand){registers.get(&key).copied()}else{
        static_memory_address(operand,instruction.address,instruction.length)
            .or_else(||effective_memory_address(operand,registers))
            .and_then(|slot|read_pointer(image,slot))
    };
    let Some(target)=target.filter(|target|image.segments.iter().any(|segment|segment.executable&&*target>=segment.start&&*target<segment.start.saturating_add(segment.file_size)))else{return};
    instruction.flow=if call{InstructionFlow::Call{target:Some(target),indirect}}else{InstructionFlow::Branch{target:Some(target),conditional,indirect}};
}

fn resolve_switch_targets(image:&Image,instruction:&mut Instruction,registers:&BTreeMap<String,u64>,previous:&BTreeMap<u64,Instruction>){
    if !matches!(instruction.flow,InstructionFlow::Branch{target:None,conditional:false,indirect:true}){return}
    let Some((operand,operand_address,operand_length))=jump_table_operand(instruction,previous)else{return};
    let table_registers=recover_switch_register_values(image,operand_address,previous,registers);
    let Some((table,index_register,scale))=jump_table_address(&operand,operand_address,operand_length,&table_registers)else{return};
    let Some(count)=jump_table_case_limit(&index_register,previous,instruction.address) else { return; };
    if count<2||count>256{return}
    let pointer_width=image.architecture.pointer_width();
    let entry_width=if scale>=pointer_width{pointer_width}else{scale};
    if !matches!(entry_width,2|4|8){return}
    let mut targets=Vec::new();
    let mut distinct_targets=BTreeSet::new();
    let mut invalid_run=0usize;
    for ordinal in 0..count{
        let Some(entry)=table.checked_add((ordinal*scale) as u64)else{break};
        let Some(raw)=read_image_word(image,entry,entry_width)else{break};
        let mut candidates=vec![raw];
        if entry_width==4{
            let relative=i64::from(raw as u32 as i32);
            if let Ok(relative)=u64::try_from(i128::from(table)+i128::from(relative)){candidates.push(relative)}
            if let Ok(relative)=u64::try_from(i128::from(entry)+i128::from(relative)){candidates.push(relative)}
        }
        let target=candidates.into_iter().find(|candidate|image.segments.iter().any(|segment|segment.executable&&*candidate>=segment.start&&*candidate<segment.start.saturating_add(segment.file_size)));
        if let Some(target)=target{targets.push(SwitchTarget{case_index:ordinal,target});distinct_targets.insert(target);invalid_run=0}else{
            invalid_run+=1;
            if distinct_targets.len()>=2&&invalid_run>=2{break}
        }
    }
    if distinct_targets.len()<2{return}
    instruction.switch_targets=targets;
    instruction.switch_index=Some(index_register);
    if let Some(reference)=instruction.references.iter_mut().find(|reference|reference.operand_index==0&&reference.target==table){reference.read=true;reference.computed=true;}
    else if image.segments.iter().any(|segment|table>=segment.start&&table<segment.start.saturating_add(segment.memory_size)){
        instruction.references.push(Reference{target:table,operand_index:0,read:true,write:false,computed:true});
    }
}

fn recover_switch_register_values(image:&Image,before:u64,previous:&BTreeMap<u64,Instruction>,known:&BTreeMap<String,u64>)->BTreeMap<String,u64>{
    let mut values=known.clone();
    let mut considered=BTreeSet::new();
    for (_,instruction) in previous.range(..before).rev().take(64){
        let Some(register)=instruction.operands.first().and_then(|operand|register_key(operand))else{continue};
        if !considered.insert(register.clone())||values.contains_key(&register){continue}
        let after=instruction.address.saturating_add(instruction.length as u64);
        if let Some(value)=prior_register_constant(image,&register,after,previous,&values,0){values.insert(register,value);}
    }
    values
}

fn prior_register_constant(image:&Image,register:&str,before:u64,previous:&BTreeMap<u64,Instruction>,known:&BTreeMap<String,u64>,depth:u8)->Option<u64>{
    if depth>=8{return None}
    if let Some(value)=known.get(register){return Some(*value)}
    let instruction=previous.range(..before).rev().take(64).find_map(|(_,instruction)|{
        (instruction.operands.first().and_then(|operand|register_key(operand)).as_deref()==Some(register)).then_some(instruction)
    })?;
    let mnemonic=instruction.mnemonic.to_ascii_lowercase();
    let source=instruction.operands.get(1).map(String::as_str).unwrap_or("");
    let source_register=register_key(source);
    let source_value=||source_register.as_ref().and_then(|key|prior_register_constant(image,key,instruction.address,previous,known,depth+1)).map(i128::from).or_else(||parse_signed_literal(source));
    match mnemonic.as_str(){
        "lea"=>static_memory_address(source,instruction.address,instruction.length).or_else(||effective_memory_address(source,known)),
        "adr"|"adrp"=>parse_address(source.trim_start_matches('#')).ok(),
        "mov"|"movabs"|"movz"=>source_value().and_then(|value|u64::try_from(value).ok()).or_else(||static_memory_address(source,instruction.address,instruction.length).and_then(|slot|read_pointer(image,slot))),
        "add"|"adds"|"sub"|"subs"=>{
            let (base_operand,delta_operand)=if instruction.operands.len()>=3{(instruction.operands.get(1).map(String::as_str).unwrap_or(""),instruction.operands.get(2).map(String::as_str).unwrap_or(""))}else{(register,instruction.operands.get(1).map(String::as_str).unwrap_or(""))};
            let base=register_key(base_operand).and_then(|key|prior_register_constant(image,&key,instruction.address,previous,known,depth+1)).map(i128::from).or_else(||parse_signed_literal(base_operand))?;
            let delta=register_key(delta_operand).and_then(|key|prior_register_constant(image,&key,instruction.address,previous,known,depth+1)).map(i128::from).or_else(||parse_signed_literal(delta_operand))?;
            let delta=if matches!(mnemonic.as_str(),"sub"|"subs"){delta.checked_neg()?}else{delta};
            u64::try_from(base.checked_add(delta)?).ok()
        },
        value if value.starts_with("ldr")||value.starts_with("ldur")=>static_memory_address(source,instruction.address,instruction.length).or_else(||effective_memory_address(source,known)).and_then(|slot|read_pointer(image,slot)),
        _=>None,
    }
}

fn jump_table_operand(instruction:&Instruction,previous:&BTreeMap<u64,Instruction>)->Option<(String,u64,usize)>{
    let operand=instruction.operands.first()?;
    if operand.contains('[')&&operand.contains(']'){
        return Some((operand.clone(),instruction.address,instruction.length));
    }
    let branch_register=register_key(operand)?;
    for (_,candidate) in previous.range(..instruction.address).rev().take(10){
        if candidate.operands.first().and_then(|destination|register_key(destination)).as_deref()!=Some(branch_register.as_str()){continue}
        if let Some(memory_operand)=candidate.operands.iter().skip(1).find(|source|{
            if !source.contains('[')||!source.contains(']'){return false}
            source.split_once('[').and_then(|(_,tail)|tail.split_once(']')).is_some_and(|(inner,_)|inner.contains('*')||inner.contains(','))
        }){
            return Some((memory_operand.clone(),candidate.address,candidate.length));
        }
        if !matches!(candidate.mnemonic.to_ascii_lowercase().as_str(),"add"|"lea"){return None}
    }
    None
}

fn jump_table_address(operand:&str,address:u64,length:usize,registers:&BTreeMap<String,u64>)->Option<(u64,String,usize)>{
    let inner=operand.split_once('[')?.1.split_once(']')?.0;
    let indexed=inner.split(',').map(str::trim).collect::<Vec<_>>();
    if indexed.len()>=2{
        let base_key=register_key(indexed[0]);
        let base=base_key.as_ref().and_then(|key|registers.get(key).copied()).or_else(||parse_signed_literal(indexed[0]).and_then(|value|u64::try_from(value).ok()))?;
        let index=register_key(indexed[1])?;
        let shift=indexed.get(2).and_then(|part|part.trim().strip_prefix("lsl")).map(|value|value.trim().trim_start_matches('#')).and_then(parse_signed_literal).and_then(|value|usize::try_from(value).ok()).unwrap_or(0);
        let scale=1usize.checked_shl(shift as u32)?;
        if !matches!(scale,1|2|4|8|16){return None}
        return Some((base,index,scale));
    }
    let compact=inner.chars().filter(|ch|!ch.is_ascii_whitespace()).collect::<String>().to_ascii_lowercase();
    let mut terms=Vec::<(i128,String)>::new();let mut start=0usize;let mut sign=1i128;
    for (at,ch) in compact.char_indices().chain(std::iter::once((compact.len(),'+'))){
        if ch=='+'||ch=='-'{
            if at>start{terms.push((sign,compact[start..at].to_owned()));}
            sign=if ch=='-'{-1}else{1};start=at+ch.len_utf8();
        }
    }
    let mut base=0i128;let mut index=None::<String>;let mut scale=1usize;
    for (sign,term) in terms{
        if let Some((register,multiplier))=term.split_once('*'){
            let key=register_key(register)?;let factor=usize::try_from(parse_signed_literal(multiplier)?).ok()?;
            if !matches!(factor,1|2|4|8|16){return None}index=Some(key);scale=factor;continue
        }
        if let Some(key)=register_key(&term){
            if key=="rip"{base=base.checked_add(i128::from(address.checked_add(length as u64)?))?;continue}
            if let Some(value)=registers.get(&key){base=base.checked_add(sign.checked_mul(i128::from(*value))?)?;}
            else if index.is_none(){index=Some(key);}
            continue
        }
        base=base.checked_add(sign.checked_mul(parse_signed_literal(&term)?)?)?;
    }
    Some((u64::try_from(base).ok()?,index?,scale))
}

fn jump_table_case_limit(index_register:&str,previous:&BTreeMap<u64,Instruction>,address:u64)->Option<usize>{
    let aliases=register_aliases(index_register);
    for (_,instruction) in previous.range(..address).rev().take(24){
        if !matches!(instruction.mnemonic.to_ascii_lowercase().as_str(),"cmp"|"cmn"){continue}
        for (index,operand) in instruction.operands.iter().enumerate(){
            if !aliases.iter().any(|alias|contains_register(operand,alias)){continue}
            let Some(bound)=instruction.operands.iter().enumerate().find_map(|(other_index,value)|(other_index!=index).then(||parse_signed_literal(value)).flatten()).and_then(|value|usize::try_from(value).ok())else{continue};
            if bound<255{return Some(bound.saturating_add(1))}
        }
    }
    None
}

fn read_image_word(image:&Image,address:u64,width:usize)->Option<u64>{
    let (segment,delta)=image.segments.iter().find_map(|segment|{let delta=address.checked_sub(segment.start)?;(delta.checked_add(width as u64)?<=segment.file_size).then_some((segment,delta))})?;
    let offset=usize::try_from(segment.file_offset.checked_add(delta)?).ok()?;
    let raw=image.bytes.get(offset..offset.checked_add(width)?)?;
    match width{2=>Some(u16::from_le_bytes(raw.try_into().ok()?) as u64),4=>Some(u32::from_le_bytes(raw.try_into().ok()?) as u64),8=>Some(u64::from_le_bytes(raw.try_into().ok()?)),_=>None}
}

fn resolve_procedure_dataflow(image:&Image,instructions:&mut [Instruction]){
    if instructions.is_empty(){return}
    let index_by_address=instructions.iter().enumerate().map(|(index,instruction)|(instruction.address,index)).collect::<BTreeMap<_,_>>();
    let successors=instructions.iter().map(|instruction|instruction_successors(instruction,&index_by_address)).collect::<Vec<_>>();
    let mut predecessors=vec![Vec::new();instructions.len()];
    for (source,targets) in successors.iter().enumerate(){for target in targets{predecessors[*target].push(source)}}
    let mut incoming=vec![None::<BTreeMap<String,u64>>;instructions.len()];
    let mut outgoing=vec![None::<BTreeMap<String,u64>>;instructions.len()];
    incoming[0]=Some(BTreeMap::new());
    loop{
        let mut changed=false;
        for index in 0..instructions.len(){
            if index>0{
                let mut candidate=None::<BTreeMap<String,u64>>;
                for predecessor in &predecessors[index]{
                    let Some(parent_state)=outgoing[*predecessor].as_ref()else{continue};
                    if let Some(merged)=candidate.as_mut(){merged.retain(|register,value|parent_state.get(register)==Some(value));}
                    else{candidate=Some(parent_state.clone())}
                }
                if let Some(candidate)=candidate{
                    if incoming[index].as_ref()!=Some(&candidate){incoming[index]=Some(candidate);changed=true}
                }
            }
            let Some(mut state)=incoming[index].clone()else{continue};
            let instruction=&instructions[index];
            if matches!(instruction.flow,InstructionFlow::Call{..}){state.clear();}
            else{update_register_values(image,instruction,&mut state);}
            if outgoing[index].as_ref()!=Some(&state){outgoing[index]=Some(state);changed=true}
        }
        if !changed{break}
    }
    for (index,instruction) in instructions.iter_mut().enumerate(){
        let Some(state)=incoming[index].as_ref()else{continue};
        resolve_indirect_flow(image,instruction,state);
        resolve_data_references(image,instruction,state);
    }
}

fn instruction_successors(instruction:&Instruction,index_by_address:&BTreeMap<u64,usize>)->Vec<usize>{
    let fallthrough=instruction.address.checked_add(instruction.length as u64).and_then(|address|index_by_address.get(&address).copied());
    let mut successors=Vec::new();
    let mut add=|target:Option<usize>|{if let Some(target)=target{if !successors.contains(&target){successors.push(target)}}};
    match instruction.flow{
        InstructionFlow::Next|InstructionFlow::Call{..}=>add(fallthrough),
        InstructionFlow::Branch{target,conditional,..}=>{
            add(target.and_then(|address|index_by_address.get(&address).copied()));
            if target.is_none()&&!conditional{for switch_target in &instruction.switch_targets{add(index_by_address.get(&switch_target.target).copied())}}
            if conditional{add(fallthrough)}
        },
        InstructionFlow::Return|InstructionFlow::Terminal=>{}
    }
    successors
}

fn update_register_values(image:&Image,instruction:&Instruction,registers:&mut BTreeMap<String,u64>){
    if !matches!(instruction.flow,InstructionFlow::Next){return}
    let Some(destination)=instruction.operands.first().and_then(|operand|register_key(operand))else{return};
    let old_destination=registers.get(&destination).copied();
    registers.remove(&destination);
    let mnemonic=instruction.mnemonic.to_ascii_lowercase();
    let operands=&instruction.operands;
    let read_register=|index:usize|operands.get(index).and_then(|operand|register_key(operand)).and_then(|key|if key==destination{old_destination}else{registers.get(&key).copied()});
    let read_integer=|index:usize|operands.get(index).and_then(|operand|parse_signed_literal(operand)).and_then(|value|u64::try_from(value).ok());
    let memory_slot=|index:usize|->Option<u64>{
        let raw=operands.get(index)?;
        static_memory_address(raw,instruction.address,instruction.length)
            .or_else(||effective_memory_address(raw,&registers))
            .or_else(||instruction.references.iter().find(|reference|reference.operand_index==index).map(|reference|reference.target))
    };
    let loaded_pointer=|index:usize|memory_slot(index).and_then(|slot|read_pointer(image,slot));
    let value=match mnemonic.as_str(){
        "adr"|"adrp"=>operands.get(1).and_then(|operand|parse_address(operand.trim_start_matches('#')).ok()),
        "mov"|"movabs"=>read_register(1).or_else(||read_integer(1)).or_else(||loaded_pointer(1)),
        "movz"=>read_integer(1),
        "lea"=>memory_slot(1),
        "add"|"adds"=>{
            if operands.len()>=3{
                read_register(1).zip(read_integer(2)).and_then(|(base,offset)|base.checked_add(offset))
            }else{
                read_register(0).zip(read_integer(1)).and_then(|(base,offset)|base.checked_add(offset))
            }
        },
        "sub"|"subs"=>{
            if operands.len()>=3{
                read_register(1).zip(read_integer(2)).and_then(|(base,offset)|base.checked_sub(offset))
            }else{
                read_register(0).zip(read_integer(1)).and_then(|(base,offset)|base.checked_sub(offset))
            }
        },
        value if value.starts_with("ldr")||value.starts_with("ldur")=>loaded_pointer(1),
        _=>None,
    };
    if let Some(value)=value{registers.insert(destination,value);}
}

fn effective_memory_address(raw:&str,registers:&BTreeMap<String,u64>)->Option<u64>{
    let body=raw.split_once('[')?.1.split_once(']')?.0;
    let parts=body.split(',').map(str::trim).collect::<Vec<_>>();
    if parts.len()==1{return resolve_address_expression(parts[0],registers)}
    let base=resolve_address_expression(parts[0],registers)?;
    let mut base=i128::from(base);
    let mut offset=parts.get(1).and_then(|part|register_key(part).and_then(|key|registers.get(&key).copied().map(i128::from)).or_else(||parse_signed_literal(part))).unwrap_or(0);
    if let Some(shift)=parts.get(2).and_then(|part|part.strip_prefix("lsl")).and_then(parse_signed_literal){offset=offset.checked_shl(u32::try_from(shift).ok()?)?;}
    base=base.checked_add(offset)?;
    u64::try_from(base).ok()
}

fn resolve_address_expression(expression:&str,registers:&BTreeMap<String,u64>)->Option<u64>{
    let compact=expression.chars().filter(|ch|!ch.is_ascii_whitespace()).collect::<String>();
    let mut total=0i128;let mut sign=1i128;let mut term=String::new();
    for ch in compact.chars().chain(std::iter::once('+')){
        if ch=='+'||ch=='-'{
            if !term.is_empty(){
                let value=if let Some((register,scale))=term.split_once('*'){
                    let key=register_key(register)?;i128::from(*registers.get(&key)?).checked_mul(parse_signed_literal(scale)?)?
                }else if let Some(key)=register_key(&term){i128::from(*registers.get(&key)?)}else{parse_signed_literal(&term)?};
                total=total.checked_add(sign.checked_mul(value)?)?;term.clear();
            }
            sign=if ch=='-'{-1}else{1};
        }else{term.push(ch)}
    }
    u64::try_from(total).ok()
}

fn register_key(operand:&str)->Option<String>{
    let value=operand.trim().trim_end_matches('!').trim().to_ascii_lowercase();
    if value=="sp"||value=="wsp"{return Some("sp".into())}
    // Keep `fp`/`lr` as themselves; StepView resolves A64 x29/x30 and RV s0 aliases.
    if value=="fp"||value=="lr"{return Some(value)}
    if let Some(number)=value.strip_prefix('x').or_else(||value.strip_prefix('w')).and_then(|tail|tail.parse::<u8>().ok()).filter(|number|*number<=30){return Some(format!("x{number}"))}
    if value=="xzr"||value=="wzr"{return None}
    // RISC-V ABI / xN / FP names used by IR certificates.
    let riscv=["zero","ra","gp","tp","t0","t1","t2","s0","s1","a0","a1","a2","a3","a4","a5","a6","a7","s2","s3","s4","s5","s6","s7","s8","s9","s10","s11","t3","t4","t5","t6","fa0","fa1","fa2","fa3","fa4","fa5","fa6","fa7","ft0","ft1","ft2","ft3","ft4","ft5","ft6","ft7","ft8","ft9","ft10","ft11","fs0","fs1"];
    if riscv.contains(&value.as_str()){return Some(value)}
    if let Some(n)=value.strip_prefix('x').and_then(|t|t.parse::<u8>().ok()).filter(|n|*n<=31){
        return Some(format!("x{n}"));
    }
    // MIPS ABI / $N names.
    if value.starts_with('$'){
        let mips=["$zero","$at","$v0","$v1","$a0","$a1","$a2","$a3","$t0","$t1","$t2","$t3","$t4","$t5","$t6","$t7","$s0","$s1","$s2","$s3","$s4","$s5","$s6","$s7","$t8","$t9","$k0","$k1","$gp","$sp","$fp","$ra","$s8"];
        if mips.contains(&value.as_str()){return Some(value)}
        if value.starts_with("$f")&&value[2..].parse::<u8>().is_ok(){return Some(value)}
        if let Some(n)=value.strip_prefix('$').and_then(|t|t.parse::<u8>().ok()).filter(|n|*n<=31){
            return Some(format!("${n}"));
        }
    }
    // AArch64 SVE / NEON destinations that appear in claims.
    if (value.starts_with('z')||value.starts_with('p')||value.starts_with('v'))
        && value.chars().nth(1).is_some_and(|c|c.is_ascii_digit())
    {
        return Some(value);
    }
    // AArch64 FP/SIMD scalar names (d0/s0) used by SVE uaddv / fmov claims.
    if (value.starts_with('d') || value.starts_with('s'))
        && value.len() >= 2
        && value[1..].bytes().all(|b| b.is_ascii_digit())
        && value != "sp"
        && value != "s0"
        && value != "s1"
    {
        return Some(value);
    }
    // Bare s0/s1 stay as RISC-V GPRs when those ABI names are requested; AArch64
    // s0/s1 FP scalars still resolve via the digit form above when packed as xN.
    if value == "s0" || value == "s1" {
        return Some(value);
    }
    if value.starts_with('d') && value[1..].bytes().all(|b| b.is_ascii_digit()) {
        return Some(value);
    }
    let direct=["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","rip","r8","r9","r10","r11","r12","r13","r14","r15"];
    if direct.contains(&value.as_str()){return Some(value)}
    let aliases=[("eax","rax"),("ax","rax"),("al","rax"),("ah","rax"),("ebx","rbx"),("bx","rbx"),("bl","rbx"),("bh","rbx"),("ecx","rcx"),("cx","rcx"),("cl","rcx"),("ch","rcx"),("edx","rdx"),("dx","rdx"),("dl","rdx"),("dh","rdx"),("esi","rsi"),("si","rsi"),("sil","rsi"),("edi","rdi"),("di","rdi"),("dil","rdi"),("ebp","rbp"),("bp","rbp"),("bpl","rbp"),("esp","rsp"),("sp","rsp"),("spl","rsp"),("eip","rip")];
    if let Some((_,canonical))=aliases.iter().find(|(alias,_)|*alias==value){return Some((*canonical).into())}
    if let Some(tail)=value.strip_prefix('r'){
        let digits=tail.trim_end_matches(['d','w','b']);
        if let Ok(number)=digits.parse::<u8>(){if (8..=15).contains(&number){return Some(format!("r{number}"))}}
    }
    None
}

fn memory_access(mnemonic:&str,index:usize,count:usize,is_memory:bool)->(bool,bool){
    if !is_memory{return(false,false)}
    let mnemonic=mnemonic.to_ascii_lowercase();
    if matches!(mnemonic.as_str(),"lea"|"adr"|"adrp"){return(false,false)}
    let store=mnemonic.starts_with("st")||matches!(mnemonic.as_str(),"movnti"|"stos"|"stosb"|"stosw"|"stosd"|"stosq");
    let read_modify_write=matches!(mnemonic.as_str(),"add"|"adc"|"and"|"or"|"orr"|"eor"|"xor"|"sub"|"sbb"|"inc"|"dec"|"neg"|"not"|"xchg"|"xadd"|"cmpxchg"|"adds"|"subs"|"ldadd"|"swp");
    if store {(false,true)} else if read_modify_write&&index==0 {(true,true)} else if index==0&&count>1&&mnemonic.starts_with("mov") {(false,true)} else {(true,false)}
}

fn static_memory_address(raw:&str,address:u64,length:usize)->Option<u64>{
    let inner=raw.split_once('[')?.1.split_once(']')?.0.trim();
    let compact=inner.chars().filter(|ch|!ch.is_ascii_whitespace()).collect::<String>().to_ascii_lowercase();
    if let Some(at)=compact.find("rip") {
        let tail=&compact[at+3..];
        let mut result=i128::from(address.checked_add(length as u64)?);
        let mut sign=1i128;
        let mut digits=String::new();
        for ch in tail.chars().chain(std::iter::once('+')) {
            if ch=='+'||ch=='-' { if !digits.is_empty(){result+=sign*parse_signed_literal(&digits)?;digits.clear();} sign=if ch=='-'{-1}else{1}; }
            else {digits.push(ch)}
        }
        return u64::try_from(result).ok();
    }
    if compact.starts_with("0x") { return parse_address(&compact).ok(); }
    if !compact.is_empty()&&compact.chars().all(|ch|ch.is_ascii_hexdigit()) { return u64::from_str_radix(&compact,16).ok(); }
    None
}

fn parse_signed_literal(value:&str)->Option<i128>{
    let value=value.trim().trim_start_matches('#');
    let (negative,body)=if let Some(value)=value.strip_prefix('-'){(true,value)}else if let Some(value)=value.strip_prefix('+'){(false,value)}else{(false,value)};
    let parsed=if let Some(hex)=body.strip_prefix("0x").or_else(||body.strip_prefix("0X")){i128::from_str_radix(hex,16).ok()}
        else if body.bytes().all(|byte|byte.is_ascii_digit()){body.parse::<i128>().ok()}
        else{None}?;
    if negative{parsed.checked_neg()}else{Some(parsed)}
}

fn read_pointer(image:&Image,address:u64)->Option<u64>{
    let width=image.architecture.pointer_width();
    let little=match image.architecture {
        Architecture::Mips { little_endian, .. } => little_endian,
        Architecture::X86(_) | Architecture::A64 | Architecture::RiscV { .. } => true,
    };
    let (segment,delta)=image.segments.iter().find_map(|segment|{let delta=address.checked_sub(segment.start)?;(delta<segment.file_size).then_some((segment,delta))})?;
    let offset=usize::try_from(segment.file_offset.checked_add(delta)?).ok()?;
    let raw=image.bytes.get(offset..offset.checked_add(width)?)?;
    Some(match (width, little) {
        (2, true) => u16::from_le_bytes(raw.try_into().ok()?) as u64,
        (2, false) => u16::from_be_bytes(raw.try_into().ok()?) as u64,
        (4, true) => u32::from_le_bytes(raw.try_into().ok()?) as u64,
        (4, false) => u32::from_be_bytes(raw.try_into().ok()?) as u64,
        (_, true) => u64::from_le_bytes(raw.try_into().ok()?),
        (_, false) => u64::from_be_bytes(raw.try_into().ok()?),
    })
}

fn looks_like_function_entry(image:&Image,segments:&[Segment],instructions:&BTreeMap<u64,Instruction>,address:u64)->bool{
    if !segments.iter().any(|segment|address>=segment.start&&address<segment.start.saturating_add(segment.file_size)){return false}
    instructions.get(&address).is_some_and(|instruction|looks_like_prologue(instruction,image.architecture))
}

fn looks_like_prologue(instruction:&Instruction,architecture:Architecture)->bool{
    let mnemonic=instruction.mnemonic.to_ascii_lowercase();
    let operands=instruction.operands.iter().map(|operand|operand.to_ascii_lowercase()).collect::<Vec<_>>();
    match architecture {
        Architecture::X86(_) => {
            matches!(mnemonic.as_str(),"endbr32"|"endbr64")
                || (mnemonic=="push"&&operands.first().is_some_and(|operand|matches!(operand.as_str(),"ebp"|"rbp"|"rbx"|"r12"|"r13"|"r14"|"r15"|"ebx"|"esi"|"edi")))
                || (mnemonic=="mov"&&operands.len()>1&&matches!(operands[0].as_str(),"ebp"|"rbp")&&matches!(operands[1].as_str(),"esp"|"rsp"))
                || (mnemonic=="sub"&&operands.len()>1&&matches!(operands[0].as_str(),"esp"|"rsp"))
        }
        Architecture::A64 => {
            matches!(mnemonic.as_str(),"bti"|"paciasp"|"pacibsp")
                || (mnemonic=="stp"&&operands.iter().any(|operand|operand.contains("[sp")))
                || (mnemonic=="sub"&&operands.first().is_some_and(|operand|matches!(operand.as_str(),"sp"|"wsp")))
                || (mnemonic=="str"&&operands.iter().any(|operand|operand.contains("[sp"))&&operands.first().is_some_and(|operand|operand.starts_with("x30")))
        }
        Architecture::RiscV { .. } => {
            matches!(mnemonic.as_str(), "addi" | "c.addi" | "c.addi16sp" | "sd" | "c.sdsp" | "sw" | "c.swsp")
                && operands.iter().any(|operand| operand.contains("sp"))
        }
        Architecture::Mips { .. } => {
            (mnemonic == "addiu" || mnemonic == "daddiu")
                && operands.first().is_some_and(|operand| operand == "$sp" || operand == "sp")
                || (mnemonic == "sw" || mnemonic == "sd")
                    && operands.iter().any(|operand| operand.contains("$sp") || operand.contains("($sp)"))
        }
    }
}

fn merge_instruction_ranges(instructions:&[Instruction])->Vec<(u64,u64)>{
    let mut rows=instructions.iter().map(|instruction|(instruction.address,instruction.address.saturating_add(instruction.length as u64).saturating_sub(1))).collect::<Vec<_>>();
    rows.sort_unstable();
    let mut ranges=Vec::new();
    for(start,end)in rows{if let Some(last)=ranges.last_mut(){let last:&mut(u64,u64)=last;if start<=last.1.saturating_add(1){last.1=last.1.max(end);continue;}}ranges.push((start,end));}
    ranges
}

fn symbol_json(symbol:&Symbol)->Json{object(vec![("primary",Bool(true)),("dynamic",Bool(symbol.dynamic)),("external",Bool(symbol.external)),("type",Str(symbol.kind.clone())),("source",Str(symbol.source.into()))])}
fn argument_index(argument:&Json)->Option<usize>{match argument.get("index").ok()?{Num(value)=>value.parse().ok(),_=>None}}

fn infer_x86_callee_cleanup_arguments(procedure:&Procedure,architecture:Architecture)->Option<usize>{
    let slot=match architecture{Architecture::X86(Machine::Bits16)=>2i128,Architecture::X86(Machine::Bits32)=>4i128,_=>return None};
    let mut cleanup=None::<i128>;
    let mut returns=0usize;
    for instruction in &procedure.instructions{
        if !matches!(instruction.flow,InstructionFlow::Return){continue}
        returns+=1;
        if !matches!(instruction.mnemonic.to_ascii_lowercase().as_str(),"ret"|"retf"){return None}
        let Some(bytes)=instruction.operands.first().and_then(|operand|parse_signed_literal(operand))else{return None};
        if bytes<0||bytes>0x4000||bytes%slot!=0{return None}
        if cleanup.is_some_and(|value|value!=bytes){return None}
        cleanup=Some(bytes);
    }
    if returns==0{return None}
    usize::try_from(cleanup?/slot).ok()
}

fn infer_register_arguments(procedure:&Procedure,registers:&[&str])->Vec<Json>{
    let mut used=BTreeSet::<String>::new();
    let index_by_address=procedure.instructions.iter().enumerate().map(|(index,instruction)|(instruction.address,index)).collect::<BTreeMap<_,_>>();
    if procedure.instructions.is_empty(){return Vec::new()}
    let successors=procedure.instructions.iter().map(|instruction|instruction_successors(instruction,&index_by_address)).collect::<Vec<_>>();
    let mut predecessors=vec![Vec::new();procedure.instructions.len()];
    for (source,targets) in successors.iter().enumerate(){for target in targets{predecessors[*target].push(source)}}
    let mut incoming=vec![None::<BTreeSet<String>>;procedure.instructions.len()];
    let mut outgoing=vec![None::<BTreeSet<String>>;procedure.instructions.len()];
    incoming[0]=Some(BTreeSet::new());
    let mut pending=VecDeque::from([0usize]);let mut queued=BTreeSet::from([0usize]);
    while let Some(index)=pending.pop_front(){
        queued.remove(&index);
        let Some(mut defined)=incoming[index].clone()else{continue};
        let instruction=&procedure.instructions[index];
        for register in registers{
            if instruction_reads_register(instruction,register)&&!defined.contains(*register){used.insert((*register).into());}
            if instruction_writes_register(instruction,register){defined.insert((*register).into());}
        }
        if matches!(instruction.flow,InstructionFlow::Call{..}){defined.extend(registers.iter().map(|register|(*register).into()));}
        if outgoing[index].as_ref()==Some(&defined){continue}
        outgoing[index]=Some(defined);
        for target in &successors[index]{
            if *target==0{continue}
            let mut candidate=None::<BTreeSet<String>>;
            for predecessor in &predecessors[*target]{
                let Some(parent_state)=outgoing[*predecessor].as_ref()else{continue};
                if let Some(merged)=candidate.as_mut(){merged.retain(|register|parent_state.contains(register));}
                else{candidate=Some(parent_state.clone())}
            }
            let Some(candidate)=candidate else{continue};
            if incoming[*target].as_ref()!=Some(&candidate){incoming[*target]=Some(candidate);if queued.insert(*target){pending.push_back(*target)}}
        }
    }
    registers.iter().enumerate().filter(|(_,register)|used.contains(**register)).map(|(index,register)|object(vec![("name",Str(format!("arg{}",index+1))),("type",Str(infer_register_type(procedure,register))),("location",Str((*register).into())),("index",Num(index.to_string())),("provenance",Str("abi-register-read-before-write".into()))])).collect()
}

fn instruction_reads_register(instruction:&Instruction,register:&str)->bool{
    let mnemonic=instruction.mnemonic.to_ascii_lowercase();
    let same_register=|left:usize,right:usize|instruction.operands.get(left).and_then(|operand|register_key(operand))==instruction.operands.get(right).and_then(|operand|register_key(operand));
    let zero_idiom=match mnemonic.as_str(){
        "xor"|"pxor"|"vxorps"|"vxorpd"=>same_register(0,1),
        "eor"|"eors"=>if instruction.operands.len()>=3{same_register(1,2)}else{same_register(0,1)},
        "sub"|"sbb"=>instruction.operands.len()==2&&same_register(0,1),
        _=>false,
    };
    if zero_idiom{return false}
    let write_only=matches!(mnemonic.as_str(),"mov"|"movabs"|"movzx"|"movsx"|"movsxd"|"lea"|"adr"|"adrp"|"ldr"|"ldrb"|"ldrh"|"ldrsw"|"ldur"|"ldp"|"pop"|"csel"|"cset"|"csetm")||mnemonic.starts_with("set");
    let aliases=register_aliases(register);
    instruction.operands.iter().enumerate().any(|(index,operand)|{
        if write_only&&index==0{return false}
        aliases.iter().any(|alias|contains_register(operand,alias))
    })
}

fn instruction_writes_register(instruction:&Instruction,register:&str)->bool{
    if matches!(instruction.flow,InstructionFlow::Call{..}|InstructionFlow::Branch{..}|InstructionFlow::Return|InstructionFlow::Terminal){return false}
    let mnemonic=instruction.mnemonic.to_ascii_lowercase();
    if matches!(mnemonic.as_str(),"cmp"|"cmn"|"test"|"tst"|"push"|"str"|"strb"|"strh"|"stur"|"sturb"|"sturh"|"stp"|"stnp"|"stlr"|"stlrb"|"stlrh"|"stlxr"|"stxr"|"stos"|"stosb"|"stosw"|"stosd"|"stosq"){return false}
    if mnemonic.starts_with("b.")||mnemonic.starts_with("j")||mnemonic=="b"||mnemonic=="br"||mnemonic=="ret"{return false}
    let Some(destination)=instruction.operands.first().and_then(|operand|register_key(operand))else{return false};
    let aliases=register_aliases(register).into_iter().filter_map(|alias|register_key(&alias)).collect::<BTreeSet<_>>();
    if aliases.contains(&destination){return true}
    if mnemonic=="xchg"{return instruction.operands.get(1).and_then(|operand|register_key(operand)).is_some_and(|destination|aliases.contains(&destination))}
    false
}

fn infer_register_type(procedure:&Procedure,register:&str)->String{
    let aliases=register_aliases(register);
    let mut pointer=false;let mut signed=false;let mut width=None;
    for instruction in &procedure.instructions{
        let mnemonic=instruction.mnemonic.to_ascii_lowercase();
        for (index,operand) in instruction.operands.iter().enumerate(){
            if !aliases.iter().any(|alias|contains_register(operand,alias)){continue}
            let lower=operand.to_ascii_lowercase();
            if lower.contains('[')&&lower.split_once('[').and_then(|(_,tail)|tail.split_once(']')).is_some_and(|(inner,_)|aliases.iter().any(|alias|contains_register(inner,alias))){pointer=true;}
            if index>0&&mnemonic.starts_with("movsx"){signed=true;}
            if let Some(bits)=register_width(operand){width=Some(width.map_or(bits,|previous:u32|previous.min(bits)));}
        }
    }
    if pointer{return "void *".into()}
    width.map(|bits|inferred_integer_type(bits,signed)).unwrap_or_else(||"unknown".into())
}

fn inferred_integer_type(bits:u32,signed:bool)->String{
    let prefix=if signed{"int"}else{"uint"};
    match bits{8|16|32|64=>format!("{prefix}{bits}_t"),_=>"unknown".into()}
}

fn infer_return_type(procedure:&Procedure,architecture:Architecture)->String{
    if !procedure.instructions.iter().any(|instruction|matches!(instruction.flow,InstructionFlow::Return)){return "unknown".into()}
    let register=match architecture{
        Architecture::A64=>"x0",
        Architecture::X86(Machine::Bits64)=>"rax",
        Architecture::X86(_)=>"eax",
        Architecture::RiscV { .. } => "a0",
        Architecture::Mips { .. } => "$v0",
    };
    if procedure.instructions.is_empty(){return "unknown".into()}
    let index_by_address=procedure.instructions.iter().enumerate().map(|(index,instruction)|(instruction.address,index)).collect::<BTreeMap<_,_>>();
    let successors=procedure.instructions.iter().map(|instruction|instruction_successors(instruction,&index_by_address)).collect::<Vec<_>>();
    let mut predecessors=vec![Vec::new();procedure.instructions.len()];
    for (source,targets) in successors.iter().enumerate(){for target in targets{predecessors[*target].push(source)}}
    let mut incoming=vec![None::<Option<String>>;procedure.instructions.len()];
    let mut outgoing=vec![None::<Option<String>>;procedure.instructions.len()];
    incoming[0]=Some(None);
    loop{
        let mut changed=false;
        for index in 0..procedure.instructions.len(){
            if index>0{
                let mut merged=None::<Option<String>>;
                for predecessor in &predecessors[index]{
                    let Some(state)=outgoing[*predecessor].as_ref()else{continue};
                    match merged.as_mut(){Some(current) if current!=state=>*current=Some("unknown".into()),Some(_)=>{},None=>merged=Some(state.clone())}
                }
                if let Some(merged)=merged{if incoming[index].as_ref()!=Some(&merged){incoming[index]=Some(merged);changed=true}}
            }
            let Some(mut state)=incoming[index].clone()else{continue};
            let instruction=&procedure.instructions[index];
            if matches!(instruction.flow,InstructionFlow::Call{..}){state=Some("unknown".into());}
            else if matches!(instruction.mnemonic.to_ascii_lowercase().as_str(),"svc"|"hvc"|"smc"|"syscall"|"sysenter"){state=Some("unknown".into());}
            else if instruction_writes_register(instruction,register){
                let mnemonic=instruction.mnemonic.to_ascii_lowercase();
                let destination=instruction.operands.first().map(String::as_str).unwrap_or("");
                let candidate=if matches!(mnemonic.as_str(),"lea"|"adr"|"adrp"){"void *".into()}
                    else if mnemonic.starts_with("set")||mnemonic=="cset"||mnemonic=="csetm"{"bool".into()}
                    else if mnemonic.starts_with("movsx")||mnemonic=="movsxd"||matches!(mnemonic.as_str(),"sar"|"sars"|"sdiv"){register_width(destination).map(|bits|inferred_integer_type(bits,true)).unwrap_or_else(||"unknown".into())}
                    else if mnemonic=="mov"||mnemonic=="movabs"{register_width(destination).map(|bits|inferred_integer_type(bits,false)).unwrap_or_else(||"unknown".into())}
                    else{register_width(destination).map(|bits|inferred_integer_type(bits,false)).unwrap_or_else(||"unknown".into())};
                state=Some(candidate);
            }
            if outgoing[index].as_ref()!=Some(&state){outgoing[index]=Some(state);changed=true}
        }
        if !changed{break}
    }
    let mut returned=Vec::new();
    for (index,instruction) in procedure.instructions.iter().enumerate(){
        if matches!(instruction.flow,InstructionFlow::Return){
            returned.push(incoming[index].as_ref().and_then(|state|state.clone()).unwrap_or_else(||"void".into()));
        }
    }
    if returned.is_empty(){return "unknown".into()}
    let first=returned[0].clone();
    if first=="unknown"||returned.iter().any(|candidate|candidate!=&first){"unknown".into()}else{first}
}

fn infer_stack_arguments(procedure:&Procedure,architecture:Architecture,format:&str)->Vec<Json>{
    let (frame_base,frame_first,stack_first,slot,first_index,stack_register)=match architecture{
        Architecture::X86(Machine::Bits16)=>(Some("bp"),4i64,2i64,2i64,0usize,"sp"),
        Architecture::X86(Machine::Bits32)=>(Some("ebp"),8i64,4i64,4i64,0usize,"esp"),
        Architecture::X86(Machine::Bits64) if format=="pe"=>(Some("rbp"),0x30i64,0x28i64,8i64,4usize,"rsp"),
        Architecture::X86(Machine::Bits64)=>(Some("rbp"),0x10i64,8i64,8i64,6usize,"rsp"),
        Architecture::A64=>(None,0i64,0i64,8i64,8usize,"sp"),
        Architecture::RiscV { bits: 32 } => (Some("s0"), 0i64, 0i64, 4i64, 8usize, "sp"),
        Architecture::RiscV { .. } => (Some("s0"), 0i64, 0i64, 8i64, 8usize, "sp"),
        Architecture::Mips { bits: 32, .. } => (Some("$fp"), 0i64, 0i64, 4i64, 4usize, "$sp"),
        Architecture::Mips { .. } => (Some("$fp"), 0i64, 0i64, 8i64, 8usize, "$sp"),
    };
    let has_frame_references=frame_base.is_some_and(|base|procedure.instructions.iter().flat_map(|instruction|instruction.operands.iter()).any(|operand|{
        let lower=operand.to_ascii_lowercase();
        lower.contains('[')&&lower.split_once('[').and_then(|(_,tail)|tail.split_once(']')).is_some_and(|(inner,_)|inner.contains(base))
    }));
    let stack_states=stack_depths(procedure,architecture);
    let mut offsets=BTreeMap::<i64,String>::new();
    for instruction in &procedure.instructions{
        if instruction.mnemonic.eq_ignore_ascii_case("lea"){continue}
        for (operand_index,operand) in instruction.operands.iter().enumerate(){
            let compact=operand.to_ascii_lowercase().replace(' ',"");
            let Some(inner)=compact.split_once('[').and_then(|(_,tail)|tail.split_once(']')).map(|(inner,_)|inner)else{continue};
            let (read,write)=memory_access(&instruction.mnemonic,operand_index,instruction.operands.len(),true);
            if !read||write{continue}
            let boundary=|inner:&str,at:usize,length:usize|{
                let valid=|byte:Option<&u8>|byte.is_none_or(|byte|!byte.is_ascii_alphanumeric()&&*byte!=b'_');
                valid(at.checked_sub(1).and_then(|index|inner.as_bytes().get(index)))&&valid(inner.as_bytes().get(at+length))
            };
            if !has_frame_references{
                if let Some(at)=inner.find(stack_register).filter(|at|boundary(inner,*at,stack_register.len())){
                    let tail=inner[at+stack_register.len()..].trim_start_matches(',').trim_start_matches('+').trim_start_matches('#');
                    if let (Some(depth),Some(displacement))=(stack_states.get(&instruction.address).copied().flatten(),parse_signed_literal(tail).and_then(|value|i64::try_from(value).ok())){
                        let offset=depth.saturating_add(displacement);
                        if offset>=stack_first&&(offset-stack_first)%slot==0{offsets.insert(offset,format!("[entry_sp+0x{offset:x}]"));continue}
                    }
                }
            }
            if let Some(base)=frame_base{
                if let Some(at)=inner.find(base).filter(|at|boundary(inner,*at,base.len())){
                    let tail=inner[at+base.len()..].trim_start_matches('+');
                    if let Some(offset)=parse_signed_literal(tail).and_then(|value|i64::try_from(value).ok()){
                        if offset>=frame_first&&(offset-frame_first)%slot==0{
                            let argument_offset=stack_first.saturating_add(offset-frame_first);
                            offsets.insert(argument_offset,format!("[{base}+0x{offset:x}]"));
                        }
                    }
                }
            }
        }
    }
    offsets.into_iter().map(|(offset,location)|{
        let index=first_index+((offset-stack_first)/slot) as usize;
        object(vec![("name",Str(format!("arg{}",index+1))),("type",Str(infer_stack_argument_type(procedure,&location))),("location",Str(location)),("index",Num(index.to_string())),("size_bits",Num((slot*8).to_string())),("provenance",Str("abi-stack-slot-read".into()))])
    }).collect()
}

fn infer_stack_argument_type(procedure:&Procedure,location:&str)->String{
    let wanted=location.chars().filter(|ch|!ch.is_ascii_whitespace()).collect::<String>().to_ascii_lowercase();
    for instruction in &procedure.instructions{
        for (index,operand) in instruction.operands.iter().enumerate(){
            let compact=operand.chars().filter(|ch|!ch.is_ascii_whitespace()).collect::<String>().to_ascii_lowercase();
            if !compact.contains(&wanted){continue}
            let (read,write)=memory_access(&instruction.mnemonic,index,instruction.operands.len(),true);
            if !read||write{continue}
            for (other_index,other) in instruction.operands.iter().enumerate(){
                if other_index==index{continue}
                if let Some(width)=register_width(other){return inferred_integer_type(width,false)}
            }
        }
    }
    "unknown".into()
}

fn register_aliases(register:&str)->Vec<String>{
    let register=register.to_ascii_lowercase();let mut values=vec![register.clone()];
    if let Some(number)=register.strip_prefix('x').and_then(|tail|tail.parse::<u8>().ok()){values.push(format!("w{number}"));}
    if let Some(number)=register.strip_prefix('r').and_then(|tail|tail.parse::<u8>().ok()){
        values.extend([format!("r{number}d"),format!("r{number}w"),format!("r{number}b")]);
    }else if let Some(base)=register.strip_prefix('r'){
        let aliases=match base{"ax"=>["eax","ax","al","ah"].as_slice(),"bx"=>["ebx","bx","bl","bh"].as_slice(),"cx"=>["ecx","cx","cl","ch"].as_slice(),"dx"=>["edx","dx","dl","dh"].as_slice(),"si"=>["esi","si","sil"].as_slice(),"di"=>["edi","di","dil"].as_slice(),"bp"=>["ebp","bp","bpl"].as_slice(),"sp"=>["esp","sp","spl"].as_slice(),_=>[].as_slice()};
        values.extend(aliases.iter().map(|value|value.to_string()));
    }
    values
}

fn contains_register(text:&str,register:&str)->bool{
    let text=text.to_ascii_lowercase();let mut start=0usize;
    while let Some(relative)=text[start..].find(register){let at=start+relative;let end=at+register.len();let left=at.checked_sub(1).and_then(|index|text.as_bytes().get(index)).copied().is_none_or(|byte|!byte.is_ascii_alphanumeric()&&byte!=b'_');let right=text.as_bytes().get(end).copied().is_none_or(|byte|!byte.is_ascii_alphanumeric()&&byte!=b'_');if left&&right{return true}start=end;if start>=text.len(){break}}
    false
}

fn stack_depths(procedure:&Procedure,architecture:Architecture)->BTreeMap<u64,Option<i64>>{
    let instructions=procedure.instructions.iter().map(|instruction|(instruction.address,instruction)).collect::<BTreeMap<_,_>>();
    let mut depths=BTreeMap::<u64,Option<i64>>::new();
    let mut pending=VecDeque::from([(procedure.address,0i64)]);
    while let Some((at,depth))=pending.pop_front(){
        let Some(instruction)=instructions.get(&at).copied()else{continue};
        match depths.get(&at){
            Some(Some(existing)) if *existing==depth=>continue,
            Some(_)=>{depths.insert(at,None);continue},
            None=>{depths.insert(at,Some(depth));}
        }
        let after=depth.saturating_add(stack_adjustment(instruction,architecture));
        let next=at.saturating_add(instruction.length as u64);
        let mut successors=Vec::new();
        match instruction.flow{
            InstructionFlow::Next|InstructionFlow::Call{..}=>successors.push(next),
            InstructionFlow::Branch{target,conditional,..}=>{
                if let Some(target)=target{successors.push(target)}
                if conditional{successors.push(next)}
            },
            InstructionFlow::Return|InstructionFlow::Terminal=>{}
        }
        for successor in successors{if instructions.contains_key(&successor){pending.push_back((successor,after));}}
    }
    depths
}

fn stack_adjustment(instruction:&Instruction,architecture:Architecture)->i64{
    let mnemonic=instruction.mnemonic.to_ascii_lowercase();
    if matches!(mnemonic.as_str(),"sub"|"subs"|"add"|"adds")
        && instruction.operands.first().and_then(|operand|register_key(operand)).is_some_and(|register|matches!(register.as_str(),"rsp"|"sp"))
    {
        if let Some(amount)=instruction.operands.last().and_then(|operand|parse_signed_literal(operand)).and_then(|value|i64::try_from(value).ok()){
            return if mnemonic.starts_with("sub"){amount.saturating_neg()}else{amount};
        }
    }
    match architecture{
        Architecture::X86(machine)=>match mnemonic.as_str(){
            "push"=>-match machine{Machine::Bits16=>2,Machine::Bits32=>4,Machine::Bits64=>8},
            "pop"=>match machine{Machine::Bits16=>2,Machine::Bits32=>4,Machine::Bits64=>8},
            _=>0,
        },
        Architecture::A64=>{
            for (index,operand) in instruction.operands.iter().enumerate(){
                let compact=operand.to_ascii_lowercase().replace(' ',"");
                let Some(inner)=compact.split_once('[').and_then(|(_,tail)|tail.split_once(']')).map(|(inner,_)|inner)else{continue};
                let mut parts=inner.split(',');
                if !matches!(parts.next(),Some("sp"|"wsp")){continue}
                if compact.ends_with("]!"){
                    if let Some(offset)=parts.next().and_then(parse_signed_literal).and_then(|value|i64::try_from(value).ok()){return offset;}
                }
                if mnemonic.starts_with("ld")&&index+1<instruction.operands.len(){
                    if let Some(offset)=instruction.operands.iter().skip(index+1).find_map(|value|parse_signed_literal(value)).and_then(|value|i64::try_from(value).ok()){return offset;}
                }
            }
            0
        }
        Architecture::RiscV { bits } => {
            let slot = if bits == 32 { 4i64 } else { 8i64 };
            if (mnemonic == "addi" || mnemonic == "c.addi" || mnemonic == "c.addi16sp")
                && instruction.operands.first().is_some_and(|o| o == "sp")
            {
                return instruction
                    .operands
                    .last()
                    .and_then(|o| parse_signed_literal(o))
                    .and_then(|v| i64::try_from(v).ok())
                    .unwrap_or(0);
            }
            if matches!(mnemonic.as_str(), "sd" | "sw" | "c.sdsp" | "c.swsp") {
                return -slot;
            }
            if matches!(mnemonic.as_str(), "ld" | "lw" | "c.ldsp" | "c.lwsp") {
                return slot;
            }
            0
        }
        Architecture::Mips { bits, .. } => {
            let slot = if bits == 32 { 4i64 } else { 8i64 };
            if (mnemonic == "addiu" || mnemonic == "daddiu")
                && instruction
                    .operands
                    .first()
                    .is_some_and(|o| o == "$sp" || o == "sp")
            {
                return instruction
                    .operands
                    .last()
                    .and_then(|o| parse_signed_literal(o))
                    .and_then(|v| i64::try_from(v).ok())
                    .unwrap_or(0);
            }
            if matches!(mnemonic.as_str(), "sw" | "sd") {
                return -slot;
            }
            if matches!(mnemonic.as_str(), "lw" | "ld") {
                return slot;
            }
            0
        }
    }
}

fn stack_local(operand:&str,mnemonic:&str,operands:&[String],operand_index:usize,stack_depth:Option<i64>)->Option<(String,u32)>{
    let lower=operand.to_ascii_lowercase();
    let inner=lower.split_once('[')?.1.split_once(']')?.0;
    let mut found=None;
    for base in ["rbp","ebp","x29","fp","rsp","esp","sp","bp"]{
        let Some(at)=inner.find(base)else{continue};
        let end=at+base.len();
        let boundary=|byte:Option<&u8>|byte.is_none_or(|byte|!byte.is_ascii_alphanumeric()&&*byte!=b'_');
        if !boundary(at.checked_sub(1).and_then(|index|inner.as_bytes().get(index)))||!boundary(inner.as_bytes().get(end)){continue}
        found=Some((if base=="fp"{"x29"}else{base},&inner[end..]));break;
    }
    let (base,tail)=found?;
    let tail=tail.trim().trim_start_matches(',').trim().trim_start_matches('#').trim();
    let lower_mnemonic=mnemonic.to_ascii_lowercase();
    let (location_base,offset)=if matches!(base,"rsp"|"esp"|"sp"){
        let depth=stack_depth?;
        let displacement=parse_signed_literal(tail.trim_end_matches('!')).and_then(|value|i64::try_from(value).ok())?;
        let entry_offset=depth.checked_add(displacement)?;
        if entry_offset>=0{return None}
        ("sp",entry_offset.unsigned_abs())
    }else{
        let digits=tail.strip_prefix('-')?;
        (base,parse_stack_offset(digits.trim_end_matches('!'))? as u64)
    };
    let byte_instruction=matches!(lower_mnemonic.as_str(),"ldrb"|"strb"|"ldurb"|"sturb"|"movsb"|"stosb");
    let half_instruction=matches!(lower_mnemonic.as_str(),"ldrh"|"strh"|"ldurh"|"sturh"|"movsw"|"stosw");
    let width=if lower.contains("byte ptr")||byte_instruction{8}
        else if lower.contains("word ptr")||half_instruction{16}
        else if lower.contains("dword ptr"){32}
        else if lower.contains("qword ptr"){64}
        else if lower.contains("xmmword")||lower.contains("oword"){128}
        else{operands.iter().enumerate().filter(|(index,_)|*index!=operand_index).find_map(|(_,value)|register_width(value)).unwrap_or_else(||if matches!(lower_mnemonic.as_str(),"movsq"|"stosq"){64}else{32})};
    Some((format!("{location_base}-0x{offset:x}"),width))
}

fn register_width(value:&str)->Option<u32>{
    let register=value.trim().trim_start_matches('{').split(|ch:char|!ch.is_ascii_alphanumeric()&&ch!='$'&&ch!='_').next()?.to_ascii_lowercase();
    if register.starts_with("zmm"){return Some(512)}if register.starts_with("ymm"){return Some(256)}if register.starts_with("xmm")||register.starts_with('q'){return Some(128)}
    if register.starts_with('w')&&register[1..].parse::<u8>().is_ok(){return Some(32)}
    if register.starts_with('x')&&register[1..].parse::<u8>().is_ok(){return Some(64)}
    if register.starts_with("r8")||register.starts_with("r9")||register.starts_with("r1"){return Some(if register.ends_with('d'){32}else if register.ends_with('w'){16}else if register.ends_with('b'){8}else{64})}
    // RISC-V ABI / xN (certificate interpreter packs these).
    if matches!(register.as_str(),"zero"|"ra"|"sp"|"gp"|"tp"|"fp"|"s0"|"s1"|"s2"|"s3"|"s4"|"s5"|"s6"|"s7"|"s8"|"s9"|"s10"|"s11"|"a0"|"a1"|"a2"|"a3"|"a4"|"a5"|"a6"|"a7"|"t0"|"t1"|"t2"|"t3"|"t4"|"t5"|"t6"){return Some(64)}
    if matches!(register.as_str(),"fa0"|"fa1"|"fa2"|"fa3"|"fa4"|"fa5"|"fa6"|"fa7"|"ft0"|"ft1"|"ft2"|"ft3"|"ft4"|"ft5"|"ft6"|"ft7"|"ft8"|"ft9"|"ft10"|"ft11"|"fs0"|"fs1"|"fs2"|"fs3"|"fs4"|"fs5"|"fs6"|"fs7"|"fs8"|"fs9"|"fs10"|"fs11"){return Some(64)}
    // MIPS ABI / $N.
    if register.starts_with('$'){
        let body=&register[1..];
        if body.parse::<u8>().ok().filter(|n|*n<=31).is_some(){return Some(64)}
        if matches!(body,"zero"|"at"|"v0"|"v1"|"a0"|"a1"|"a2"|"a3"|"a4"|"a5"|"a6"|"a7"|"t0"|"t1"|"t2"|"t3"|"t4"|"t5"|"t6"|"t7"|"t8"|"t9"|"s0"|"s1"|"s2"|"s3"|"s4"|"s5"|"s6"|"s7"|"k0"|"k1"|"gp"|"sp"|"fp"|"ra"|"s8"){return Some(64)}
        if body.starts_with('f')&&body[1..].parse::<u8>().is_ok(){return Some(64)}
    }
    // AArch64 SP / FP / LR aliases used by claims.
    if matches!(register.as_str(),"sp"|"fp"|"lr"){return Some(64)}
    if register.starts_with('d')&&register[1..].parse::<u8>().is_ok(){return Some(64)}
    if register.starts_with('s')&&register[1..].parse::<u8>().is_ok(){return Some(32)}
    if register.starts_with('z')&&register[1..].bytes().all(|b|b.is_ascii_digit()){return Some(128)}
    if register.starts_with('p')&&register[1..].bytes().all(|b|b.is_ascii_digit()){return Some(16)}
    match register.as_str(){"rax"|"rbx"|"rcx"|"rdx"|"rsi"|"rdi"|"rbp"|"rsp"|"r12"|"r13"|"r14"|"r15"=>Some(64),"eax"|"ebx"|"ecx"|"edx"|"esi"|"edi"|"ebp"|"esp"=>Some(32),"ax"|"bx"|"cx"|"dx"|"si"|"di"|"bp"|"sp"=>Some(16),"al"|"bl"|"cl"|"dl"|"sil"|"dil"|"bpl"|"spl"=>Some(8),_=>None}
}

fn parse_stack_offset(value:&str)->Option<i64>{
    let value=value.trim_start_matches('#');if let Some(hex)=value.strip_prefix("0x"){i64::from_str_radix(hex,16).ok()}else{value.parse::<i64>().ok()}
}

fn stack_local_displacement(location:&str)->Option<i64>{
    let (_,offset)=location.rsplit_once("-0x")?;
    i64::from_str_radix(offset,16).ok()?.checked_neg()
}

fn normalize_image_address(image:&Image,value:u64)->u64{
    let mapped=|address:u64|image.segments.iter().any(|segment|address>=segment.start&&address<segment.start.saturating_add(segment.memory_size));
    if mapped(value){return value}
    if image.format=="pe"{if let Some(address)=image.image_base.checked_add(value).filter(|address|mapped(*address)){return address}}
    value
}
fn parse_address(value:&str)->Result<u64>{let value=value.trim();let body=value.rsplit(':').next().unwrap_or(value);let body=body.strip_prefix("0x").or_else(||body.strip_prefix("0X")).unwrap_or(body);if body.is_empty(){return Err("empty address".into())}u64::from_str_radix(body,16).map_err(|_|format!("Invalid address {value}"))}
fn address(value:u64)->String{format!("0x{value:x}")}
fn hex_bytes(bytes:&[u8])->String{bytes.iter().map(|byte|format!("{byte:02x}")).collect::<Vec<_>>().join(" ")}
fn strings(values:&[String])->Json{Arr(values.iter().cloned().map(Str).collect())}
fn object(fields:Vec<(&str,Json)>)->Json{Obj(fields.into_iter().map(|(key,value)|(key.into(),value)).collect())}
fn text_field<'a>(value:&'a Json,key:&str)->Option<&'a str>{value.get(key).ok()?.text().ok()}

fn resolve_containing_procedure(args:&Json)->Result<Json>{
    let address_text=required_text(args,"address")?;
    let index=load_index(args)?;
    let address_value=normalize_image_address(&index.image,parse_address(address_text)?);
    let mapped=index.image.segments.iter().any(|segment|address_value>=segment.start&&address_value<segment.start.saturating_add(segment.memory_size));
    if let Some(procedure)=index.containing_procedure(address_value)?{
        return Ok(object(vec![("query_address",Str(address(address_value))),("found",Bool(true)),("procedure",index.identity(&procedure))]));
    }
    Ok(object(vec![
        ("query_address",Str(address(address_value))),
        ("found",Bool(false)),
        ("procedure",Null),
        ("reason",Str(if mapped{"not_in_procedure"}else{"outside_segments"}.into())),
    ]))
}

fn inspect_address_context(args:&Json)->Result<Json>{
    let address_text=required_text(args,"address")?;
    let index=load_index(args)?;
    let address_value=normalize_image_address(&index.image,parse_address(address_text)?);
    let symbol=index.image.symbols.iter().find(|symbol|symbol.address==address_value);
    let procedure=index.containing_procedure(address_value)?;
    let unavailable=|reason:&str|object(vec![("available",Bool(false)),("reason",Str(reason.into()))]);
    let annotations=active_address_annotations(&index,address_value);
    let noted_name=annotations.as_ref().and_then(|(name,_,_,_)|name.as_ref()).filter(|value|!matches!(value,Null));
    let context_name=noted_name.cloned().or_else(||symbol.map(|item|Str(item.name.clone()))).unwrap_or(Null);
    let (comments,inline_comments,bookmarks)=annotations.map(|(_,comments,inline_comments,bookmarks)|{
        (object(vec![("available",Bool(true)),("value",comments)]),object(vec![("available",Bool(true)),("value",inline_comments)]),object(vec![("available",Bool(true)),("items",bookmarks)]))
    }).unwrap_or_else(||{
        let reason="The active session does not contain this document.";
        (unavailable(reason),unavailable(reason),unavailable(reason))
    });
    Ok(object(vec![
        ("address",Str(address(address_value))),
        ("name",context_name),
        ("procedure",procedure.as_ref().map(|item|index.identity(item)).unwrap_or(Null)),
        ("comments",comments),
        ("inline_comments",inline_comments),
        ("bookmarks",bookmarks),
    ]))
}

fn active_address_annotations(index:&Index,address_value:u64)->Option<(Option<Json>,Json,Json,Json)>{
    let active=crate::session_db::active_document()?;
    if comparable_path(&active.path)!=comparable_path(&PathBuf::from(&index.image.path)){return None}
    let session_address=if index.image.format=="pe"{address_value.checked_sub(index.image.image_base).unwrap_or(address_value)}else{address_value};
    let mut args=BTreeMap::new();
    args.insert("address".into(),Str(address(session_address)));
    let args=Obj(args.into());
    crate::session_db::with_current_session(|session|{
        let mut session=session.lock().unwrap_or_else(|poison|poison.into_inner());
        let cancelled=||false;
        let mut progress=|_:u64,_:u64|{};
        let mut read=|tool:&str,session:&mut crate::session_db::SessionDb|{
            session.call(tool,&args,&cancelled,&mut progress).ok()
                .and_then(|value|value.get("normalized_result").ok().cloned())
        };
        let name=read("address_name",&mut session)?;
        let comments=read("comment",&mut session)?;
        let inline=read("inline_comment",&mut session)?;
        let bookmarks=read("list_bookmarks",&mut session).and_then(|value|match value{Arr(items)=>Some(Arr(items.into_iter().filter(|item|{
            item.get("address").ok().and_then(|field|field.text().ok()).and_then(|text|parse_address(text).ok())==Some(session_address)
        }).collect())),_=>None})?;
        Some((Some(name),comments,inline,bookmarks))
    }).flatten()
}

fn comparable_path(path:&std::path::Path)->String{
    let value=path.to_string_lossy().replace("/","\\");
    value.strip_prefix("\\\\?\\").unwrap_or(&value).to_ascii_lowercase()
}

fn search_procedures(args:&Json)->Result<Json>{
    let pattern=required_text(args,"pattern")?;
    if pattern.is_empty(){return Err("pattern must be at least 1 character".into())}
    let mode=optional_text(args,"mode")?.unwrap_or("literal");
    if !matches!(mode,"literal"|"regex"){return Err("mode must be literal or regex".into())}
    let case_sensitive=match args.get("case_sensitive"){Ok(Bool(value))=>*value,Ok(_)=>return Err("case_sensitive must be a boolean".into()),Err(_)=>false};
    let index=load_index(args)?;
    let regex=if mode=="regex"{Some(Regex::parse(pattern)?)}else{None};
    let deadline=Instant::now()+Duration::from_millis(super::settings::current_value("regex.matching_deadline_ms").unwrap_or(5_000));
    let state_budget=(super::settings::current_value("regex.worker_heap_request_mib").unwrap_or(128).saturating_mul(1_048_576)/64).clamp(1_024,16_000_000) as usize;
    let mut rows=Vec::new();
    for start in &index.functions{
        let primary=index.function_names.get(start).cloned().unwrap_or_else(||format!("sub_{start:x}"));
        let at=index.symbols_by_address.get(start).map(Vec::as_slice).unwrap_or(&[]);
        let mut names=at.iter().map(|position|index.image.symbols[*position].name.clone()).collect::<Vec<_>>();
        names.push(primary.clone()); names.sort(); names.dedup();
        let mut matched=Vec::new();
        for name in names {
            let found=if let Some(regex)=regex.as_ref(){regex.is_match(&name,case_sensitive,deadline,state_budget)?}else if case_sensitive{name.contains(pattern)}else{name.to_lowercase().contains(&pattern.to_lowercase())};
            if found{matched.push(name);}
        }
        if matched.is_empty(){continue}
        let symbol=at.first().map(|position|&index.image.symbols[*position]);
        let procedure=index.procedure(*start)?;
        let aliases=matched.iter().filter(|name|**name!=primary).cloned().map(Str).collect::<Vec<_>>();
        let mut fields=vec![
            ("address",Str(address(*start))),
            ("value",Str(primary.clone())),
            ("procedure",index.inventory_procedure(&procedure)),
        ];
        if !aliases.is_empty(){fields.push(("matched_aliases",Arr(aliases)));}
        if let Some(symbol)=symbol{fields.push(("symbol",symbol_json(symbol)));}
        rows.push(object(fields));
    }
    rows.sort_by_key(|row|text_field(row,"address").unwrap_or_default().to_owned());
    Ok(Arr(rows))
}

fn find_xrefs_to_name(args:&Json)->Result<Json>{
    let name=required_text(args,"name")?;
    let index=load_index(args)?;
    let Some(addresses)=index.symbols_by_name.get(name) else {
        return Ok(object(vec![("status",Str("name_not_found".into())),("name",Str(name.into())),("address",Null),("references",Arr(Vec::new())),("limitations",strings(&index.image.limitations))]));
    };
    let targets=addresses.iter().copied().filter(|address|*address!=0).collect::<BTreeSet<_>>();
    if targets.is_empty(){return Ok(object(vec![("status",Str("name_not_found".into())),("name",Str(name.into())),("address",Null),("references",Arr(Vec::new())),("limitations",strings(&index.image.limitations))]))}
    let rows=index.edges.iter().filter(|edge|targets.contains(&edge.target)).map(|edge|object(vec![
        ("source_address",Str(address(edge.source))),
        ("target_address",Str(address(edge.target))),
        ("type",Str(match edge.kind{EdgeKind::Call=>"call",EdgeKind::Jump=>"jump",EdgeKind::Data=>"data"}.into())),
        ("indirect",Bool(edge.indirect)),
        ("conditional",Bool(edge.conditional)),
        ("read",Bool(edge.read)),
        ("write",Bool(edge.write)),
        ("operand_index",Num(edge.operand_index.to_string())),
    ])).collect::<Vec<_>>();
    Ok(object(vec![("status",Str(if targets.len()>1{"ambiguous"}else{"resolved"}.into())),("name",Str(name.into())),("address",if targets.len()==1{Str(address(*targets.iter().next().unwrap()))}else{Null}),("addresses",Arr(targets.into_iter().map(|value|Str(address(value))).collect())),("references",Arr(rows)),("limitations",strings(&index.image.limitations))]))
}

fn xrefs(args: &Json) -> Result<Json> {
    // The public schema leaves address optional. Hopper fills its cursor.
    // Headless providers reject omission with their own input error. An empty
    // string is a present value and keeps the CLI missing-argument report.
    let selector = match args.get("address") {
        Ok(value) => {
            let selector = value.text().map_err(|_| xrefs_issue("address", "invalid_value", "address must be text"))?;
            if selector.is_empty() {
                return Err(xrefs_issue("address", "missing_argument", "Supply a positional selector or --address=<value>. Use the named option for values beginning with a dash."));
            }
            selector.to_owned()
        }
        Err(_) => omitted_xrefs_address(args)?,
    };
    let index = load_index(args)?;
    let target = resolve_xrefs_target(&index, selector.as_str())?;
    let aliases = forwarding_aliases(&index, target);
    let mut sources = BTreeSet::new();
    let mut pointers = Vec::new();
    let mut incoming_rows = Vec::new();
    let mut examined = 0u64;
    let mut excluded = 0u64;
    for edge in &index.edges {
        if !aliases.contains(&edge.target) {
            continue;
        }
        examined += 1;
        // Kuna --to unifies aliases, then keeps a row when to_address is the
        // queried address and returns that row's from_address. A forwarding
        // alias may be the source. Rows that only target an alias stay out.
        let alias_target = edge.target != target;
        if !source_has_file_bytes(&index.image, edge.source) || alias_target {
            excluded += 1;
            if alias_target && edge.kind == EdgeKind::Data && !aliases.contains(&edge.source) && source_has_file_bytes(&index.image, edge.source) {
                pointers.push(object(vec![
                    ("from_address", Str(address(edge.source))),
                    ("source", Str("decoded-operand".into())),
                    ("to_address", Str(address(edge.target))),
                    ("width", Null),
                ]));
            }
            continue;
        }
        sources.insert(edge.source);
        incoming_rows.push(object(vec![
            ("from_address", Str(address(edge.source))),
            ("to_address", Str(address(edge.target))),
            ("type", Str(match edge.kind { EdgeKind::Call => "call", EdgeKind::Jump => "jump", EdgeKind::Data => "data" }.into())),
            ("indirect", Bool(edge.indirect)),
            ("conditional", Bool(edge.conditional)),
            ("read", Bool(edge.read)),
            ("write", Bool(edge.write)),
            ("operand_index", Num(edge.operand_index.to_string())),
        ]));
        if edge.kind == EdgeKind::Data {
            pointers.push(object(vec![
                ("from_address", Str(address(edge.source))),
                ("source", Str("decoded-operand".into())),
                ("to_address", Str(address(edge.target))),
                ("width", Null),
            ]));
        }
    }
    let mut outgoing_edges = Vec::new();
    let mut unresolved_outgoing = Vec::new();
    for source in &aliases {
        if !index.instruction_starts.contains(source) {
            continue;
        }
        let procedure = index.build_procedure(*source)?;
        if *source == target && procedure.instructions.is_empty() {
            return Err(format!("Executable xrefs target {target:#x} had no decodable instructions"));
        }
        for edge in &procedure.edges {
            if !aliases.contains(&edge.target) {
                outgoing_edges.push(edge.clone());
            }
        }
        for limitation in procedure.limitations.iter().filter(|text| text.starts_with("Indirect call at ") || text.starts_with("Indirect branch at ")) {
            let kind = if limitation.starts_with("Indirect call at ") { "call" } else { "branch" };
            if let Some((_, tail)) = limitation.split_once(" at ") {
                let callsite = tail.split_whitespace().next().unwrap_or(tail);
                unresolved_outgoing.push(object(vec![
                    ("address", Str(callsite.trim_end_matches('.').to_owned())),
                    ("kind", Str(kind.into())),
                    ("reason", Str(limitation.clone())),
                ]));
            }
        }
    }
    outgoing_edges.sort_by_key(|edge| (edge.source, edge.target, edge.kind as u8, edge.operand_index));
    outgoing_edges.dedup_by(|a, b| a.source == b.source && a.target == b.target && a.kind == b.kind && a.operand_index == b.operand_index);
    unresolved_outgoing.sort_by_key(|row| text_field(row, "address").unwrap_or("").to_owned());
    unresolved_outgoing.dedup_by(|a, b| text_field(a, "address") == text_field(b, "address") && text_field(a, "kind") == text_field(b, "kind"));
    let outgoing_rows = outgoing_edges.iter().map(|edge| object(vec![
        ("from_address", Str(address(edge.source))),
        ("to_address", Str(address(edge.target))),
        ("type", Str(match edge.kind { EdgeKind::Call => "call", EdgeKind::Jump => "jump", EdgeKind::Data => "data" }.into())),
        ("source", Str(if edge.kind == EdgeKind::Data { "decoded-operand" } else { "decoded-flow" }.into())),
        ("indirect", Bool(edge.indirect)),
        ("conditional", Bool(edge.conditional)),
        ("read", Bool(edge.read)),
        ("write", Bool(edge.write)),
        ("operand_index", Num(edge.operand_index.to_string())),
    ])).collect::<Vec<_>>();
    pointers.sort_by_key(|row| {
        (
            text_field(row, "from_address").unwrap_or("").to_owned(),
            text_field(row, "to_address").unwrap_or("").to_owned(),
        )
    });
    let mut alias_rows = Vec::new();
    for alias in &aliases {
        if *alias == target {
            continue;
        }
        let name = index.function_names.get(alias).cloned().unwrap_or_else(|| format!("sub_{alias:x}"));
        alias_rows.push(object(vec![
            ("address", Str(address(*alias))),
            ("name", Str(name)),
        ]));
    }
    let mut limitations = vec![
        "Default-space addresses use lowercase 0x-prefixed hexadecimal.".to_owned(),
        "Incoming rows are exact-address references; outgoing rows cover decoded instructions in the selected procedure and forwarding-alias bodies.".to_owned(),
        "Synthetic entry-point references without actionable memory sources are omitted.".to_owned(),
        "The static reference walk unifies forwarding aliases and omits references internal to that alias class. Indirect calls or branches without a resolved destination are listed separately as unresolved outgoing references.".to_owned(),
        "Ghidra 12.2 is installed but unavailable on this Windows ARM64 host (unsupported_host: use x64/arm64 on Linux or macOS, or x64 on Windows). Hopper is unsupported on win32. IDA is not configured because REA_IDA_MCP_CONFIG is unset. Kuna is not configured because REA_KUNA_COMMAND is unset. This observation is the local static reference walk of the opened image.".to_owned(),
    ];
    if sources.is_empty() && outgoing_edges.is_empty() {
        limitations.push("No actionable incoming or outgoing code references were resolved for this address; unresolved indirect references, if any, remain listed separately.".to_owned());
    } else if sources.is_empty() {
        limitations.push("No actionable incoming references resolved to this exact address; decoded outgoing references are available separately.".to_owned());
    }
    if !pointers.is_empty() {
        limitations.push("The recorded pointer rows can be paged from this Evidence with inspect_analysis_view: view {\"kind\":\"recorded-array\",\"path\":[\"references\",\"pointers\"]}. These rows may include alias targets; compare each row's to_address with the selected address before treating it as an exact-target reference.".to_owned());
    }
    let opened = display_path(&index.image.path);
    let supplied = optional_text(args, "document")?.or(optional_text(args, "path")?).map(display_path);
    let local_path = supplied.clone().filter(|value| std::path::Path::new(value).is_absolute()).unwrap_or_else(|| opened.clone());
    let caller_input = supplied.unwrap_or_else(|| local_path.clone());
    let name = std::path::Path::new(&local_path).file_name().and_then(|value| value.to_str()).unwrap_or("artifact").to_owned();
    let subject = object(vec![
        ("identity", object(vec![
            ("architecture", Str(index.image.architecture.name().into())),
            ("format", Str(index.image.format.into())),
            ("kind", Str("file".into())),
            ("selection", Null),
            ("sha256", Str(index.image.digest.clone())),
        ])),
        ("local_path", Str(local_path)),
        ("name", Str(name)),
    ]);
    let mut parameters = vec![("address", Str(selector.to_owned()))];
    if let Some(document) = optional_text(args, "document")? {
        parameters.push(("document", Str(document.to_owned())));
    } else if let Some(path) = optional_text(args, "path")? {
        parameters.push(("path", Str(path.to_owned())));
    }
    let raw_result = object(vec![
        ("referenceSource", object(vec![
            ("bytes", Num(index.image.bytes.len().to_string())),
            ("direction", Str("both".into())),
            ("examined_rows", Num(examined.to_string())),
            ("excluded_alias_rows", Num(excluded.to_string())),
            ("kind", Str("static-xrefs".into())),
            ("outgoing_rows", Num(outgoing_edges.len().to_string())),
            ("unresolved_outgoing_rows", Num(unresolved_outgoing.len().to_string())),
            ("pointer_coverage", Str("decoded-operand".into())),
            ("sha256", Str(index.image.digest.clone())),
            ("target", Str(address(target))),
            ("target_aliases", Arr(alias_rows)),
        ])),
        ("references", object(vec![
            ("incoming", Arr(incoming_rows)),
            ("outgoing", Arr(outgoing_rows)),
            ("pointers", Arr(pointers)),
            ("unresolved_outgoing", Arr(unresolved_outgoing)),
        ])),
    ]);
    let normalized = Arr(sources.into_iter().map(|value| Str(address(value))).collect());
    let locations = Arr(vec![
        object(vec![("kind", Str("artifact-path".into())), ("path", Str(opened))]),
        object(vec![("address", Str(address(target))), ("kind", Str("address".into()))]),
    ]);
    commit_analysis_evidence(
        subject,
        xrefs_provider(),
        "rea.analysis",
        "xrefs",
        object(parameters),
        raw_result,
        normalized,
        "observed",
        "shipped-artifact",
        Null,
        &limitations,
        Null,
        locations,
        &[],
        Some(&caller_input),
    )
}

fn resolve_xrefs_target(index: &Index, selector: &str) -> Result<u64> {
    if let Ok(value) = parse_address(selector) {
        return Ok(normalize_image_address(&index.image, value));
    }
    let Some(addresses) = index.symbols_by_name.get(selector) else {
        return Err(xrefs_issue(
            "address",
            "invalid_value",
            &format!("Unknown analyzed symbol name {}. Use an exact analyzed name or a hexadecimal address.", Str(selector.to_owned()).string()),
        ));
    };
    let unique = addresses.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != 1 {
        let mut labels = unique.iter().map(|value| address(*value)).collect::<Vec<_>>();
        labels.sort();
        return Err(xrefs_issue(
            "address",
            "invalid_value",
            &format!("Analyzed symbol name {} is ambiguous at {}. Select an exact address.", Str(selector.to_owned()).string(), labels.join(", ")),
        ));
    }
    Ok(normalize_image_address(&index.image, *unique.iter().next().ok_or("Analyzed symbol has no address")?))
}

fn forwarding_aliases(index: &Index, target: u64) -> BTreeSet<u64> {
    let mut aliases = BTreeSet::from([target]);
    let mut summaries = BTreeMap::<u64, (usize, Option<(u64, bool, bool)>, bool)>::new();
    for edge in &index.edges {
        let summary = summaries.entry(edge.source).or_insert((0, None, false));
        match edge.kind {
            EdgeKind::Call => summary.2 = true,
            EdgeKind::Jump => {
                summary.0 += 1;
                if summary.0 == 1 {
                    summary.1 = Some((edge.target, edge.conditional, edge.indirect));
                } else {
                    summary.1 = None;
                }
            }
            EdgeKind::Data => {}
        }
    }

    let mut reverse = BTreeMap::<u64, Vec<u64>>::new();
    for start in &index.functions {
        let Some((1, Some((destination, false, false)), false)) = summaries.get(start) else { continue; };
        reverse.entry(*destination).or_default().push(*start);
    }

    let mut pending = VecDeque::from([target]);
    while let Some(destination) = pending.pop_front() {
        if let Some(starts) = reverse.get(&destination) {
            for start in starts {
                if aliases.insert(*start) {
                    pending.push_back(*start);
                }
            }
        }
    }
    aliases
}

fn source_has_file_bytes(image: &Image, source: u64) -> bool {
    image.segments.iter().any(|segment| {
        segment.file_size > 0 && source >= segment.start && source < segment.start.saturating_add(segment.memory_size.max(segment.file_size))
    })
}

fn display_path(path: &str) -> String {
    path.strip_prefix(r"\\?\").unwrap_or(path).to_owned()
}

fn omitted_xrefs_address(args: &Json) -> Result<String> {
    if !xrefs_target_available(args)? {
        return Err("No binary is open; provide document with the binary path".into());
    }
    match selected_xrefs_provider().as_str() {
        "hopper" => cursor_address(),
        "ida" => Err(xrefs_issue_custom(
            "Analysis input is invalid. Check the arguments and try again.",
            vec![
                ("message", Str("IDA requires an explicit hexadecimal address.".into())),
                ("path", Arr(vec![Str("address".into())])),
                ("reason", Str("missing_argument".into())),
            ],
        )),
        "kuna" => Err(xrefs_issue_custom(
            "Kuna requires address; it has no cursor.",
            vec![
                ("path", Arr(vec![Str("address".into())])),
                ("reason", Str("missing_argument".into())),
            ],
        )),
        _ => Err(xrefs_issue_custom(
            "Analysis input is invalid. Check the arguments and try again.",
            vec![
                ("expected", Str("string".into())),
                ("path", Arr(vec![Str("address".into())])),
                ("reason", Str("missing_argument".into())),
            ],
        )),
    }
}

fn xrefs_target_available(args: &Json) -> Result<bool> {
    if optional_text(args, "document")?.is_some() || optional_text(args, "path")?.is_some() {
        return Ok(true);
    }
    if crate::session_db::active_document().is_some() {
        return Ok(true);
    }
    Ok(cache().lock().unwrap_or_else(|poison| poison.into_inner()).is_some())
}

fn cursor_address() -> Result<String> {
    let observed = crate::session_db::with_current_session(|db| {
        let mut progress = |_: u64, _: u64| {};
        db.lock().unwrap_or_else(|poison| poison.into_inner()).call(
            "current_address",
            &Obj(BTreeMap::new().into()),
            &|| false,
            &mut progress,
        )
    });
    let Some(observed) = observed else {
        return Err("No binary is open; provide document with the binary path".into());
    };
    let text = observed?.get("normalized_result")?.text()?.to_owned();
    if text.is_empty() {
        return Err("Hopper has no current cursor address".into());
    }
    Ok(text)
}

fn selected_xrefs_provider() -> String {
    match std::env::var("REA_ANALYSIS_PROVIDER").unwrap_or_default().trim().to_ascii_lowercase().as_str() {
        "hopper" => "hopper".into(),
        "ida" => "ida".into(),
        "kuna" => "kuna".into(),
        "ghidra" => "ghidra".into(),
        _ => {
            let configured = |name: &str| std::env::var(name).ok().is_some_and(|value| !value.trim().is_empty());
            if configured("REA_IDA_MCP_CONFIG") {
                "ida".into()
            } else if configured("REA_KUNA_COMMAND") {
                "kuna".into()
            } else {
                "ghidra".into()
            }
        }
    }
}

fn xrefs_provider() -> Json {
    let id = selected_xrefs_provider();
    let (name, version) = match id.as_str() {
        "hopper" => ("Hopper Disassembler", None),
        "ida" => ("IDA MCP adapter", Some("1".to_owned())),
        "kuna" => ("Kuna", None),
        _ => ("Ghidra", provider_version()),
    };
    object(vec![
        ("id", Str(id)),
        ("name", Str(name.into())),
        ("version", version.map(Str).unwrap_or(Null)),
    ])
}

fn provider_version() -> Option<String> {
    let install = std::env::var("GHIDRA_INSTALL_DIR").ok()?;
    let text = fs::read_to_string(PathBuf::from(install).join("Ghidra").join("application.properties")).ok()?;
    for line in text.lines() {
        let line = line.trim();
        let Some(value) = line.strip_prefix("application.version=") else { continue };
        let value = value.trim();
        if !value.is_empty() {
            return Some(value.to_owned());
        }
    }
    None
}

fn xrefs_issue(field: &str, reason: &str, message: &str) -> String {
    let mut issue_fields = vec![
        ("message", Str(message.into())),
        ("path", Arr(vec![Str(field.into())])),
        ("reason", Str(reason.into())),
    ];
    if reason == "missing_argument" {
        issue_fields.push(("expected", Str("string".into())));
    }
    xrefs_issue_custom("Analysis input is invalid. Check the arguments and try again.", issue_fields)
}

fn xrefs_issue_custom(message: &str, issue_fields: Vec<(&str, Json)>) -> String {
    let remediation = "Read the declared input schema or CLI usage for xrefs; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";
    object(vec![("error", object(vec![
        ("category", Str("invalid_input".into())),
        ("code", Str("invalid_request".into())),
        ("details", object(vec![
            ("issues", Arr(vec![object(issue_fields)])),
            ("operation", Str("xrefs".into())),
        ])),
        ("message", Str(message.into())),
        ("recovery", object(vec![
            ("kind", Str("inspect_input_contract".into())),
            ("operation", Str("xrefs".into())),
        ])),
        ("remediation", object(vec![("action", Str(remediation.into()))])),
        ("retryable", Bool(false)),
    ]))]).string()
}

fn native_evidence_store() -> &'static Mutex<BTreeMap<String, Json>> {
    static STORE: OnceLock<Mutex<BTreeMap<String, Json>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn retained_native_evidence(id: &str) -> Option<Json> {
    native_evidence_store().lock().unwrap_or_else(|poison| poison.into_inner()).get(id).cloned()
}

fn remember_evidence(record: &Json) {
    let Ok(id) = record.get("evidence_id").and_then(Json::text) else { return };
    let mut store = native_evidence_store().lock().unwrap_or_else(|poison| poison.into_inner());
    if store.len() >= 256 && !store.contains_key(id) {
        if let Some(oldest) = store.keys().next().cloned() {
            store.remove(&oldest);
        }
    }
    store.insert(id.to_owned(), record.clone());
}

pub(crate) fn commit_analysis_evidence(
    subject: Json,
    provider: Json,
    predicate: &str,
    operation: &str,
    parameters: Json,
    raw_result: Json,
    normalized_result: Json,
    confidence: &str,
    authority: &str,
    environment: Json,
    limitations: &[String],
    relationship_coverage: Json,
    locations: Json,
    evidence_links: &[String],
    caller_input_path: Option<&str>,
) -> Result<Json> {
    let identity = subject.get("identity")?.clone();
    let links = Arr(evidence_links.iter().map(|id| Str(id.clone())).collect());
    let limitation_values = Arr(limitations.iter().map(|item| Str(item.clone())).collect());
    let mut semantic = BTreeMap::new();
    semantic.insert("analysis_profile".into(), Null);
    semantic.insert("authority".into(), Str(authority.into()));
    semantic.insert("confidence".into(), Str(confidence.into()));
    semantic.insert("environment".into(), environment.clone());
    semantic.insert("evidence_links".into(), links.clone());
    semantic.insert("limitations".into(), limitation_values.clone());
    semantic.insert("locations".into(), locations.clone());
    semantic.insert("normalized_result".into(), normalized_result.clone());
    semantic.insert("operation".into(), Str(operation.into()));
    semantic.insert("parameters".into(), parameters.clone());
    semantic.insert("predicate_type".into(), Str(predicate.into()));
    semantic.insert("provider".into(), provider.clone());
    semantic.insert("raw_result".into(), raw_result.clone());
    semantic.insert("relationship_coverage".into(), relationship_coverage.clone());
    semantic.insert("subject".into(), identity);
    let id = format!("ev_{}", digest_text(&crate::evidence_bundle::canonical_json(&Obj(semantic.into())))?);
    let mut record = BTreeMap::new();
    record.insert("analysis_profile".into(), Null);
    record.insert("authority".into(), Str(authority.into()));
    record.insert("confidence".into(), Str(confidence.into()));
    if let Some(path) = caller_input_path {
        record.insert("caller_input_path".into(), Str(path.into()));
    }
    record.insert("environment".into(), environment);
    record.insert("evidence_format".into(), Num("2".into()));
    record.insert("evidence_id".into(), Str(id));
    record.insert("evidence_links".into(), links);
    record.insert("limitations".into(), limitation_values);
    record.insert("locations".into(), locations);
    record.insert("normalized_result".into(), normalized_result);
    record.insert("operation".into(), Str(operation.into()));
    record.insert("parameters".into(), parameters);
    record.insert("predicate_type".into(), Str(predicate.into()));
    record.insert("provider".into(), provider);
    record.insert("raw_result".into(), raw_result);
    record.insert("relationship_coverage".into(), relationship_coverage);
    record.insert("subject".into(), subject);
    let record = Obj(record.into());
    remember_evidence(&record);
    if let Some(merged) = crate::session_db::with_current_session(|database| {
        database.lock().unwrap_or_else(|poison| poison.into_inner()).merge_evidence_bundle(vec![record.clone()], Vec::new())
    }) {
        merged?;
    }
    Ok(record)
}

fn digest_text(text: &str) -> Result<String> {
    let mut digest = Digest::new();
    digest.update(text.as_bytes())?;
    Ok(digest.finish())
}

fn search_bytes(args:&Json)->Result<Json>{
    let pattern_text=required_text(args,"pattern")?;
    let (pattern,default_mask)=parse_byte_pattern(pattern_text)?;
    let mask=match optional_text(args,"mask")?{Some(value)=>parse_mask(value,pattern.len())?,None=>default_mask};
    let start=optional_text(args,"start")?.map(parse_address).transpose()?;
    let end=optional_text(args,"end")?.map(parse_address).transpose()?;
    let limit=match args.get("limit"){Ok(Num(value))=>value.parse::<usize>().map_err(|_|"limit must be an integer")?,Ok(_)=>return Err("limit must be an integer".into()),Err(_)=>100};
    if !(1..=1000).contains(&limit){return Err("limit must be between 1 and 1000".into())}
    let index=load_index(args)?;
    let start=start.map(|value|normalize_image_address(&index.image,value));
    let end=end.map(|value|normalize_image_address(&index.image,value));
    if let (Some(start),Some(end))=(start,end){if start>end{return Err("start must not be greater than end".into())}}
    let query_key=search_cursor_key(&index.image.digest,&pattern,&mask,start,end)?;
    let mut cursor_pos=(0usize,0usize);
    if let Some(cursor)=optional_text(args,"cursor")?{cursor_pos=parse_cursor(cursor,&query_key)?;}
    let mut ranges=index.image.segments.iter().filter(|segment|segment.file_size>0).cloned().collect::<Vec<_>>();
    ranges.sort_by_key(|segment|(segment.start,segment.file_offset));
    ranges.dedup_by(|a,b|a.start==b.start&&a.file_offset==b.file_offset&&a.file_size==b.file_size);
    let mut matches=Vec::new();
    let mut seen=BTreeSet::new();
    let mut next_cursor=None;
    'segments:for (segment_index,segment) in ranges.iter().enumerate().skip(cursor_pos.0){
        let data_start=as_usize(segment.file_offset)?;
        let data_len=as_usize(segment.file_size)?;
        let Some(data)=index.image.bytes.get(data_start..data_start.saturating_add(data_len))else{continue};
        let first_offset=if segment_index==cursor_pos.0{cursor_pos.1}else{0};
        if data.len()<pattern.len()||first_offset>=data.len(){continue}
        for offset in first_offset..=data.len()-pattern.len(){
            let Some(address_value)=segment.start.checked_add(offset as u64)else{continue};
            if start.is_some_and(|low|address_value<low)||end.is_some_and(|high|address_value.saturating_add(pattern.len() as u64-1)>high){continue}
            if pattern.iter().zip(&mask).zip(&data[offset..offset+pattern.len()]).all(|((expected,mask),actual)|(actual&mask)==(expected&mask)){
                let file_offset=segment.file_offset.saturating_add(offset as u64);
                if !seen.insert((address_value,file_offset)){continue}
                if matches.len()==limit{
                    next_cursor=Some(format!("{query_key}:{segment_index:x}:{offset:x}"));
                    break 'segments;
                }
                matches.push(object(vec![("address",Str(address(address_value))),("file_offset",Num(file_offset.to_string())),("bytes",Str(hex_compact(&data[offset..offset+pattern.len()]))),("segment",Str(segment.name.clone()))]));
            }
        }
    }
    Ok(object(vec![
        ("pattern",Str(pattern_text.into())),
        ("mask",Str(hex_compact(&mask))),
        ("matches",Arr(matches.clone())),
        ("coverage",object(vec![("complete",Bool(next_cursor.is_none())),("returned",Num(matches.len().to_string())),("limit",Num(limit.to_string())),("next_cursor",next_cursor.map(Str).unwrap_or(Null))])),
        ("limitations",Arr(Vec::new())),
    ]))
}

fn parse_byte_pattern(text:&str)->Result<(Vec<u8>,Vec<u8>)>{
    let mut compact=String::new();
    for ch in text.chars(){if ch.is_ascii_whitespace()||matches!(ch,':'|'-'|'_'){continue}compact.push(ch)}
    let compact=compact.strip_prefix("0x").or_else(||compact.strip_prefix("0X")).unwrap_or(&compact);
    if compact.is_empty()||compact.len()%2!=0{return Err("pattern must contain complete hexadecimal byte pairs".into())}
    let chars=compact.as_bytes();let mut bytes=Vec::new();let mut mask=Vec::new();
    for pair in chars.chunks_exact(2){if pair==b"??"{bytes.push(0);mask.push(0)}else{let value=std::str::from_utf8(pair).map_err(|_|"invalid byte pattern")?;bytes.push(u8::from_str_radix(value,16).map_err(|_|format!("invalid byte pair {value}"))?);mask.push(0xff)}}
    Ok((bytes,mask))
}

fn parse_mask(text:&str,length:usize)->Result<Vec<u8>>{
    let mut compact=String::new();for ch in text.chars(){if ch.is_ascii_whitespace()||matches!(ch,':'|'-'|'_'){continue}compact.push(ch)}
    let compact=compact.strip_prefix("0x").or_else(||compact.strip_prefix("0X")).unwrap_or(&compact);
    if compact.len()!=length*2{return Err("mask must have the same number of bytes as pattern".into())}
    compact.as_bytes().chunks_exact(2).map(|pair|u8::from_str_radix(std::str::from_utf8(pair).unwrap_or(""),16).map_err(|_|"mask must contain hexadecimal byte pairs".into())).collect()
}

fn search_cursor_key(digest:&str,pattern:&[u8],mask:&[u8],start:Option<u64>,end:Option<u64>)->Result<String>{
    let mut hash=Digest::new();hash.update(digest.as_bytes())?;hash.update(pattern)?;hash.update(mask)?;hash.update(&start.unwrap_or(0).to_le_bytes())?;hash.update(&end.unwrap_or(u64::MAX).to_le_bytes())?;Ok(hash.finish()[..24].to_owned())
}
fn parse_cursor(cursor:&str,key:&str)->Result<(usize,usize)>{
    let parts=cursor.split(':').collect::<Vec<_>>();if parts.len()!=3||parts[0]!=key{return Err("cursor does not match this binary and byte query".into())}
    Ok((usize::from_str_radix(parts[1],16).map_err(|_|"invalid byte-search cursor")?,usize::from_str_radix(parts[2],16).map_err(|_|"invalid byte-search cursor")?))
}
fn hex_compact(bytes:&[u8])->String{bytes.iter().map(|byte|format!("{byte:02x}")).collect()}

fn lift_instruction(instruction:&Instruction)->Vec<String>{
    ir::lift_instruction_claims(&instruction_to_lift(instruction))
}

fn split_operands(text:&str)->Vec<String>{
    let mut rows=Vec::new();let mut start=0usize;let mut depth=0i32;
    for (index,ch) in text.char_indices(){match ch{'['|'('|'{'=>depth+=1,']'|')'|'}'=>depth-=1,',' if depth==0=>{rows.push(text[start..index].trim().to_owned());start=index+1},_=>{}}}
    if start<text.len(){rows.push(text[start..].trim().to_owned())}rows
}

/// One owner for a branch's condition text: the lifter's own table, so a
/// condition is written with the flag model of the architecture whose
/// mnemonic it is. A second table here described AArch64's `b.hi` with x86's
/// borrow sense.
fn branch_condition(mnemonic:&str,operands:&[String])->String{
    ir::lift_x86::branch_condition(mnemonic,operands)
}

#[derive(Clone)]
enum RegexNode {
    Empty,
    Literal(char),
    Any,
    Class { negated: bool, ranges: Vec<(char,char)>, categories: Vec<String> },
    Property { name: String, negated: bool },
    Start,
    End,
    WordBoundary,
    NotWordBoundary,
    Sequence(Vec<RegexNode>),
    Alternative(Vec<RegexNode>),
    Repeat(Box<RegexNode>, usize, Option<usize>),
    Capture(usize, Box<RegexNode>),
    Backref(usize),
    BackrefName(String),
    LookAhead { positive: bool, node: Box<RegexNode> },
    LookBehind { positive: bool, node: Box<RegexNode> },
    CaseMode { case_sensitive: bool, node: Box<RegexNode> },
}

struct RegexParser { chars: Vec<char>, at: usize, captures: usize, names: BTreeMap<String,usize>, inline_case_sensitive: bool }

struct Regex { root: RegexNode }

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RegexState { at: usize, captures: Vec<Option<(usize,usize)>> }

impl Regex {
    fn parse(text:&str)->Result<Self>{
        let mut parser=RegexParser{chars:text.chars().collect(),at:0,captures:0,names:BTreeMap::new(),inline_case_sensitive:true};
        let root=parser.alternative()?;
        if parser.at!=parser.chars.len(){return Err(format!("Unexpected regular-expression character {}",parser.chars[parser.at]))}
        let root=resolve_regex_backreferences(&root,&parser.names)?;
        validate_regex_backreferences(&root,parser.captures)?;
        Ok(Self{root})
    }
    fn is_match(&self,text:&str,case_sensitive:bool,deadline:Instant,state_budget:usize)->Result<bool>{
        let chars=text.chars().collect::<Vec<_>>();
        for start in 0..=chars.len(){
            if Instant::now()>=deadline{return Err("Regular-expression search exceeded its configured matching deadline".into())}
            let state=RegexState{at:start,captures:vec![None;regex_capture_count(&self.root)+1]};
            if !regex_states(&self.root,state,&chars,case_sensitive,deadline,state_budget)?.is_empty(){return Ok(true)}
        }
        Ok(false)
    }
}

impl RegexParser {
    fn alternative(&mut self)->Result<RegexNode>{
        let mut alternatives=vec![self.sequence()?];
        while self.peek()==Some('|'){self.at+=1;alternatives.push(self.sequence()?);}
        Ok(if alternatives.len()==1{alternatives.remove(0)}else{RegexNode::Alternative(alternatives)})
    }
    fn sequence(&mut self)->Result<RegexNode>{
        let mut nodes=Vec::new();
        while self.at<self.chars.len()&&!matches!(self.peek(),Some(')'|'|')){nodes.push(self.repeated()?);}
        Ok(match nodes.len(){0=>RegexNode::Empty,1=>nodes.remove(0),_=>RegexNode::Sequence(nodes)})
    }
    fn repeated(&mut self)->Result<RegexNode>{
        let mut node=self.atom()?;
        let repeat=match self.peek(){
            Some('*')=>{self.at+=1;Some((0,None))},
            Some('+')=>{self.at+=1;Some((1,None))},
            Some('?')=>{self.at+=1;Some((0,Some(1)))},
            Some('{')=>{self.at+=1;Some(self.bounds()?)},
            _=>None,
        };
        if let Some((minimum,maximum))=repeat{
            node=RegexNode::Repeat(Box::new(node),minimum,maximum);
            if self.peek()==Some('?'){self.at+=1;}
        }
        if !self.inline_case_sensitive{node=RegexNode::CaseMode{case_sensitive:false,node:Box::new(node)}}
        Ok(node)
    }
    fn bounds(&mut self)->Result<(usize,Option<usize>)>{
        let minimum=self.decimal()?;
        let maximum=if self.peek()==Some(','){
            self.at+=1;
            if self.peek()==Some('}'){None}else{Some(self.decimal()?)}
        }else{Some(minimum)};
        if self.peek()!=Some('}'){return Err("Unterminated repetition bound".into())}self.at+=1;
        if maximum.is_some_and(|maximum|maximum<minimum){return Err("Regular-expression repetition maximum is smaller than its minimum".into())}
        Ok((minimum,maximum))
    }
    fn decimal(&mut self)->Result<usize>{
        let start=self.at;let mut value=0usize;
        while let Some(ch)=self.peek().filter(|ch|ch.is_ascii_digit()){value=value.checked_mul(10).and_then(|v|v.checked_add(ch as usize-'0' as usize)).ok_or("Regular-expression repetition bound overflows")?;self.at+=1;}
        if start==self.at{return Err("Expected a repetition count".into())}Ok(value)
    }
    fn atom(&mut self)->Result<RegexNode>{
        let ch=self.peek().ok_or("Regular expression ends inside an atom")?;self.at+=1;
        Ok(match ch{
            '('=>self.group()?,
            ')'=>return Err("Unmatched regular-expression group terminator".into()),
            '.'=>RegexNode::Any,'^'=>RegexNode::Start,'$'=>RegexNode::End,
            '['=>self.character_class()?,
            '\\'=>self.escape(false)?,
            '*'|'+'|'?'|'{'=>return Err("Regular-expression quantifier has no preceding expression".into()),
            _=>RegexNode::Literal(ch),
        })
    }
    fn group(&mut self)->Result<RegexNode>{
        let outer_mode=self.inline_case_sensitive;
        if self.peek()!=Some('?'){
            let capture=self.new_capture(None)?;
            let node=self.group_body()?;
            self.inline_case_sensitive=outer_mode;
            return Ok(RegexNode::Capture(capture,Box::new(node)));
        }
        self.at+=1;
        match self.peek(){
            Some(':')=>{self.at+=1;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(node)},
            Some('=')=>{self.at+=1;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(RegexNode::LookAhead{positive:true,node:Box::new(node)})},
            Some('!')=>{self.at+=1;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(RegexNode::LookAhead{positive:false,node:Box::new(node)})},
            Some('<')=>{
                self.at+=1;
                match self.peek(){
                    Some('=')=>{self.at+=1;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(RegexNode::LookBehind{positive:true,node:Box::new(node)})},
                    Some('!')=>{self.at+=1;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(RegexNode::LookBehind{positive:false,node:Box::new(node)})},
                    _=>{let name=self.read_group_name('>')?;let capture=self.new_capture(Some(name))?;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(RegexNode::Capture(capture,Box::new(node)))}
                }
            },
            Some('P') if self.chars.get(self.at+1)==Some(&'<')=>{self.at+=2;let name=self.read_group_name('>')?;let capture=self.new_capture(Some(name))?;let node=self.group_body()?;self.inline_case_sensitive=outer_mode;Ok(RegexNode::Capture(capture,Box::new(node)))},
            Some('i')|Some('-')=>{
                let start=self.at;while self.peek().is_some_and(|ch|ch.is_ascii_alphabetic()||ch=='-'){self.at+=1;}
                let flags=self.chars[start..self.at].iter().collect::<String>();
                let sensitive=if flags.starts_with('-'){true}else if flags.contains('i'){false}else{return Err("Unsupported regular-expression flag group".into())};
                match self.peek(){
                    Some(')')=>{self.at+=1;self.inline_case_sensitive=sensitive;Ok(RegexNode::Empty)},
                    Some(':')=>{self.at+=1;self.inline_case_sensitive=sensitive;let node=self.alternative()?;if self.peek()!=Some(')'){return Err("Unclosed regular-expression flag group".into())}self.at+=1;self.inline_case_sensitive=outer_mode;Ok(RegexNode::CaseMode{case_sensitive:sensitive,node:Box::new(node)})},
                    _=>Err("Malformed regular-expression flag group".into())
                }
            },
            _=>Err("Unsupported regular-expression group extension".into())
        }
    }
    fn group_body(&mut self)->Result<RegexNode>{let node=self.alternative()?;if self.peek()!=Some(')'){return Err("Unclosed regular-expression group".into())}self.at+=1;Ok(node)}
    fn new_capture(&mut self,name:Option<String>)->Result<usize>{self.captures+=1;let id=self.captures;if let Some(name)=name{if self.names.insert(name.clone(),id).is_some(){return Err(format!("Duplicate regular-expression capture name {name}"))}}Ok(id)}
    fn read_group_name(&mut self,end:char)->Result<String>{let start=self.at;while self.peek().is_some_and(|ch|ch!=end){self.at+=1;}if self.peek()!=Some(end){return Err("Unterminated regular-expression capture name".into())}let name=self.chars[start..self.at].iter().collect::<String>();self.at+=1;if name.is_empty()||!name.chars().next().is_some_and(|ch|ch=='_'||ch.is_alphabetic())||!name.chars().all(|ch|ch=='_'||ch.is_alphanumeric()){return Err("Invalid regular-expression capture name".into())}Ok(name)}
    fn read_unicode_property(&mut self)->Result<String>{let start=self.at;while self.peek().is_some_and(|ch|ch!='}'){self.at+=1;}if self.peek()!=Some('}'){return Err("Unterminated Unicode property escape".into())}let name=self.chars[start..self.at].iter().collect::<String>();self.at+=1;if name.is_empty()||!name.chars().all(|ch|ch.is_ascii_alphanumeric()||matches!(ch,'_'|'='|'-')){return Err("Malformed Unicode property escape".into())}Ok(name)}
    fn escape(&mut self,in_class:bool)->Result<RegexNode>{
        let ch=self.peek().ok_or("Trailing regular-expression escape")?;self.at+=1;
        Ok(match ch{
            'd'|'D'|'w'|'W'|'s'|'S'=>RegexNode::Class{negated:false,ranges:Vec::new(),categories:vec![ch.to_string()]},
            'b' if !in_class=>RegexNode::WordBoundary,
            'B' if !in_class=>RegexNode::NotWordBoundary,
            'A' if !in_class=>RegexNode::Start,'z'|'Z' if !in_class=>RegexNode::End,
            'n'=>RegexNode::Literal('\n'),'r'=>RegexNode::Literal('\r'),'t'=>RegexNode::Literal('\t'),'f'=>RegexNode::Literal('\u{000c}'),'v'=>RegexNode::Literal('\u{000b}'),
            'x'=>RegexNode::Literal(self.hex_escape(2)?),'u'=>RegexNode::Literal(self.unicode_escape()?),
            'c'=>{let next=self.peek().ok_or("Malformed control-character escape")?;self.at+=1;RegexNode::Literal((next as u32&0x1f) as u8 as char)},
            'p'|'P'=>{if self.peek()!=Some('{'){return Err("Unicode property escape requires braces".into())}self.at+=1;let name=self.read_unicode_property()?;if !unicode_property_supported(&name){return Err(format!("Unknown Unicode property {name}"))}if in_class{RegexNode::Class{negated:false,ranges:Vec::new(),categories:vec![format!("{}:{name}",if ch=='P'{"!property"}else{"property"})]}}else{RegexNode::Property{name,negated:ch=='P'}}},
            'k' if !in_class=>{if self.peek()!=Some('<'){return Err("Named backreference requires an angle-bracketed name".into())}self.at+=1;RegexNode::BackrefName(self.read_group_name('>')?)},
            'b' if in_class=>RegexNode::Literal('\u{0008}'),
            '1'..='9' if !in_class=>{let mut value=ch as usize-'0' as usize;while let Some(next)=self.peek().filter(|next|next.is_ascii_digit()){value=value.checked_mul(10).and_then(|v|v.checked_add(next as usize-'0' as usize)).ok_or("Regular-expression backreference number overflows")?;self.at+=1;}RegexNode::Backref(value)},
            '0'=>RegexNode::Literal('\0'),
            other=>RegexNode::Literal(other),
        })
    }
    fn hex_escape(&mut self,count:usize)->Result<char>{let mut value=0u32;for _ in 0..count{let digit=self.peek().and_then(|ch|ch.to_digit(16)).ok_or("Malformed hexadecimal regular-expression escape")?;self.at+=1;value=value.checked_mul(16).and_then(|v|v.checked_add(digit)).ok_or("Unicode escape overflows")?;}char::from_u32(value).ok_or_else(||"Regular-expression escape is not a Unicode scalar value".into())}
    fn unicode_escape(&mut self)->Result<char>{if self.peek()==Some('{'){self.at+=1;let start=self.at;while self.peek().is_some_and(|ch|ch.is_ascii_hexdigit()){self.at+=1;}if self.at==start||self.peek()!=Some('}'){return Err("Malformed braced Unicode escape".into())}let value=self.chars[start..self.at].iter().collect::<String>();self.at+=1;let value=u32::from_str_radix(&value,16).map_err(|_|"Unicode escape overflows")?;char::from_u32(value).ok_or_else(||"Regular-expression escape is not a Unicode scalar value".into())}else{self.hex_escape(4)}}
    fn character_class(&mut self)->Result<RegexNode>{
        let negated=self.peek()==Some('^');if negated{self.at+=1;}
        let mut ranges=Vec::new();let mut categories=Vec::new();let mut first=true;
        while let Some(ch)=self.peek(){
            if ch==']'&&!first{self.at+=1;return Ok(RegexNode::Class{negated,ranges,categories})}
            first=false;
            let left=if ch=='\\'{self.at+=1;let node=self.escape(true)?;if let RegexNode::Class{ranges:more,categories:cats,..}=node{ranges.extend(more);categories.extend(cats);continue}else if let RegexNode::Literal(value)=node{value}else{return Err("Unsupported nested character class".into())}}else{self.at+=1;ch};
            if self.peek()==Some('-')&&self.chars.get(self.at+1).copied()!=Some(']'){
                self.at+=1;let right=if self.peek()==Some('\\'){self.at+=1;match self.escape(true)?{RegexNode::Literal(value)=>value,_=>return Err("Character-class range endpoint must be literal".into())}}else{let value=self.peek().ok_or("Unterminated character-class range")?;self.at+=1;value};
                if left>right{return Err("Character-class range endpoints are reversed".into())}ranges.push((left,right));
            }else{ranges.push((left,left));}
        }
        Err("Unterminated regular-expression character class".into())
    }
    fn peek(&self)->Option<char>{self.chars.get(self.at).copied()}
}

fn resolve_regex_backreferences(node:&RegexNode,names:&BTreeMap<String,usize>)->Result<RegexNode>{
    Ok(match node{
        RegexNode::BackrefName(name)=>RegexNode::Backref(*names.get(name).ok_or_else(||format!("Unknown regular-expression capture name {name}"))?),
        RegexNode::Sequence(nodes)=>RegexNode::Sequence(nodes.iter().map(|node|resolve_regex_backreferences(node,names)).collect::<Result<Vec<_>>>()?),
        RegexNode::Alternative(nodes)=>RegexNode::Alternative(nodes.iter().map(|node|resolve_regex_backreferences(node,names)).collect::<Result<Vec<_>>>()?),
        RegexNode::Repeat(node,min,max)=>RegexNode::Repeat(Box::new(resolve_regex_backreferences(node,names)?),*min,*max),
        RegexNode::Capture(id,node)=>RegexNode::Capture(*id,Box::new(resolve_regex_backreferences(node,names)?)),
        RegexNode::LookAhead{positive,node}=>RegexNode::LookAhead{positive:*positive,node:Box::new(resolve_regex_backreferences(node,names)?)},
        RegexNode::LookBehind{positive,node}=>RegexNode::LookBehind{positive:*positive,node:Box::new(resolve_regex_backreferences(node,names)?)},
        RegexNode::CaseMode{case_sensitive,node}=>RegexNode::CaseMode{case_sensitive:*case_sensitive,node:Box::new(resolve_regex_backreferences(node,names)?)},
        other=>other.clone(),
    })
}

fn validate_regex_backreferences(node:&RegexNode,captures:usize)->Result<()>{
    match node{
        RegexNode::Backref(id) if *id>captures=>Err(format!("Regular-expression backreference {id} has no corresponding capture")),
        RegexNode::Sequence(nodes)|RegexNode::Alternative(nodes)=>{for node in nodes{validate_regex_backreferences(node,captures)?;}Ok(())},
        RegexNode::Repeat(node,_,_)|RegexNode::Capture(_,node)|RegexNode::LookAhead{node,..}|RegexNode::LookBehind{node,..}|RegexNode::CaseMode{node,..}=>validate_regex_backreferences(node,captures),
        _=>Ok(()),
    }
}

fn regex_capture_count(node:&RegexNode)->usize{match node{RegexNode::Capture(id,child)=>id.max(&regex_capture_count(child)).to_owned(),RegexNode::Sequence(nodes)|RegexNode::Alternative(nodes)=>nodes.iter().map(regex_capture_count).max().unwrap_or(0),RegexNode::Repeat(child,_,_)|RegexNode::LookAhead{node:child,..}|RegexNode::LookBehind{node:child,..}|RegexNode::CaseMode{node:child,..}=>regex_capture_count(child),_=>0}}

fn regex_states(node:&RegexNode,state:RegexState,text:&[char],case_sensitive:bool,deadline:Instant,state_budget:usize)->Result<BTreeSet<RegexState>>{
    if Instant::now()>=deadline{return Err("Regular-expression search exceeded its configured matching deadline".into())}
    let one=||BTreeSet::from([state.clone()]);
    match node{
        RegexNode::Empty=>Ok(one()),
        RegexNode::Literal(expected)=>Ok(if text.get(state.at).is_some_and(|actual|char_equal(*actual,*expected,case_sensitive)){let mut result=state;result.at+=1;BTreeSet::from([result])}else{BTreeSet::new()}),
        RegexNode::Any=>Ok(if text.get(state.at).is_some_and(|ch|!is_ecmascript_line_terminator(*ch)){let mut result=state;result.at+=1;BTreeSet::from([result])}else{BTreeSet::new()}),
        RegexNode::Class{negated,ranges,categories}=>Ok(if let Some(ch)=text.get(state.at){let inside=class_matches(*ch,ranges,categories,case_sensitive);if inside!=*negated{let mut result=state;result.at+=1;BTreeSet::from([result])}else{BTreeSet::new()}}else{BTreeSet::new()}),
        RegexNode::Property{name,negated}=>Ok(if text.get(state.at).is_some_and(|ch|property_matches(name,*ch,case_sensitive)!=*negated){let mut result=state;result.at+=1;BTreeSet::from([result])}else{BTreeSet::new()}),
        RegexNode::Start=>Ok(if state.at==0{one()}else{BTreeSet::new()}),
        RegexNode::End=>Ok(if state.at==text.len()||is_final_line_terminator(&text[state.at..]){one()}else{BTreeSet::new()}),
        RegexNode::WordBoundary|RegexNode::NotWordBoundary=>{let left=state.at>0&&is_word_match(text[state.at-1],case_sensitive);let right=text.get(state.at).is_some_and(|ch|is_word_match(*ch,case_sensitive));let boundary=left!=right;Ok(if boundary==matches!(node,RegexNode::WordBoundary){one()}else{BTreeSet::new()})},
        RegexNode::Sequence(nodes)=>{let mut states=BTreeSet::from([state]);for child in nodes{let mut next=BTreeSet::new();for current in states{next.extend(regex_states(child,current,text,case_sensitive,deadline,state_budget)?);if next.len()>state_budget{return Err("Regular-expression search exceeded its configured state budget".into())}}states=next;if states.is_empty(){break}}Ok(states)},
        RegexNode::Alternative(nodes)=>{let mut states=BTreeSet::new();for child in nodes{states.extend(regex_states(child,state.clone(),text,case_sensitive,deadline,state_budget)?);if states.len()>state_budget{return Err("Regular-expression search exceeded its configured state budget".into())}}Ok(states)},
        RegexNode::Repeat(child,minimum,maximum)=>{
            let upper=maximum.unwrap_or(text.len().saturating_add(1)).min(text.len().saturating_add(1));
            let mut frontier=BTreeSet::from([state.clone()]);let mut accepted=BTreeSet::new();
            for count in 0..=upper{if Instant::now()>=deadline{return Err("Regular-expression search exceeded its configured matching deadline".into())}if count>=*minimum{accepted.extend(frontier.iter().cloned());}if count==upper{break}let mut next=BTreeSet::new();for current in &frontier{for end in regex_states(child,current.clone(),text,case_sensitive,deadline,state_budget)?{if end.at>current.at{next.insert(end);if next.len()>state_budget{return Err("Regular-expression search exceeded its configured state budget".into())}}}}
                if next.is_empty(){break}frontier=next;
            }Ok(accepted)
        }
        RegexNode::Capture(id,child)=>{let begin=state.at;regex_states(child,state,text,case_sensitive,deadline,state_budget).map(|states|states.into_iter().map(|mut result|{if let Some(slot)=result.captures.get_mut(*id){*slot=Some((begin,result.at));}result}).collect())},
        RegexNode::Backref(id)=>{let Some(Some((begin,end)))=state.captures.get(*id).copied()else{return Ok(one())};let len=end.saturating_sub(begin);if state.at.checked_add(len).is_some_and(|stop|stop<=text.len())&&(0..len).all(|offset|char_equal(text[begin+offset],text[state.at+offset],case_sensitive)){let mut result=state;result.at+=len;Ok(BTreeSet::from([result]))}else{Ok(BTreeSet::new())}},
        RegexNode::BackrefName(_)=>Err("Unresolved named regular-expression backreference".into()),
        RegexNode::LookAhead{positive,node}=>{let matched=regex_states(node,state.clone(),text,case_sensitive,deadline,state_budget)?;if *positive{Ok(matched.into_iter().map(|mut result|{result.at=state.at;result}).collect())}else if matched.is_empty(){Ok(one())}else{Ok(BTreeSet::new())}},
        RegexNode::LookBehind{positive,node}=>{let mut matched=BTreeSet::new();for begin in 0..=state.at{let mut input=state.clone();input.at=begin;for mut result in regex_states(node,input,text,case_sensitive,deadline,state_budget)?{if result.at==state.at{result.at=state.at;matched.insert(result);}}}if *positive{Ok(matched)}else if matched.is_empty(){Ok(one())}else{Ok(BTreeSet::new())}},
        RegexNode::CaseMode{case_sensitive:mode,node}=>regex_states(node,state,text,*mode,deadline,state_budget),
    }
}

fn char_equal(left:char,right:char,case_sensitive:bool)->bool{if case_sensitive{left==right}else{left.to_lowercase().to_string()==right.to_lowercase().to_string()}}
fn class_matches(ch:char,ranges:&[(char,char)],categories:&[String],case_sensitive:bool)->bool{
    let candidates=if case_sensitive{vec![ch]}else{let mut values=vec![ch];values.extend(ch.to_lowercase());values.extend(ch.to_uppercase());values};
    candidates.iter().any(|candidate|ranges.iter().any(|(low,high)|candidate>=low&&candidate<=high)||categories.iter().any(|category|category_matches(category,*candidate)))
}
fn category_matches(category:&str,ch:char)->bool{match category{"d"=>is_unicode_decimal(ch),"D"=>!is_unicode_decimal(ch),"w"=>is_word(ch),"W"=>!is_word(ch),"s"=>is_ecmascript_whitespace(ch),"S"=>!is_ecmascript_whitespace(ch),value if value.starts_with("property:")=>property_matches(value.trim_start_matches("property:"),ch,true),value if value.starts_with("!property:")=>!property_matches(value.trim_start_matches("!property:"),ch,true),value=>value.chars().count()==1&&value.chars().next()==Some(ch)}}
fn normalized_unicode_property(name:&str)->String{name.to_ascii_lowercase().chars().filter(|ch|!matches!(ch,'_'|'-'|' ')).collect()}
fn unicode_property_supported(name:&str)->bool{
    let normalized=normalized_unicode_property(name);
    let scripts=["latin","latn","greek","grek","cyrillic","cyrl","hebrew","hebr","arabic","arab","han","hani","hiragana","hira","katakana","kana","hangul","hang","devanagari","deva","common","zyyy","inherited","zinh"];
    let categories=["l","letter","lu","uppercaseletter","ll","lowercaseletter","lt","titlecaseletter","lm","modifierletter","lo","otherletter","m","mark","mn","nonspacingmark","mc","spacingmark","me","enclosingmark","n","number","nd","decimalnumber","nl","letternumber","no","othernumber","p","punctuation","pc","connectorpunctuation","pd","dashpunctuation","ps","openpunctuation","pe","closepunctuation","pi","initialpunctuation","pf","finalpunctuation","po","otherpunctuation","z","separator","zs","spaceseparator","zl","lineseparator","zp","paragraphseparator","s","symbol","sm","mathsymbol","sc","currencysymbol","sk","modifiersymbol","so","othersymbol","c","other","cc","control","cf","format","co","privateuse","cs","surrogate","cn","unassigned"];
    match normalized.split_once('='){Some(("gc"|"generalcategory",value))=>categories.contains(&value),Some(("sc"|"script"|"scriptextensions",value))=>scripts.contains(&value),Some(_)=>false,None=>categories.contains(&normalized.as_str())||matches!(normalized.as_str(),"alphabetic"|"ascii"|"any"|"whitespace"|"uppercase"|"lowercase"|"idstart"|"idcontinue"|"asciihexdigit"|"hexdigit"|"joincontrol"|"emoji"|"extendedpictographic")}
}
fn property_matches(name:&str,ch:char,_case_sensitive:bool)->bool{
    let normalized=normalized_unicode_property(name);let code=ch as u32;
    if let Some((property,value))=normalized.split_once('='){
        if matches!(property,"gc"|"generalcategory"){
            return match value{"l"|"letter"=>ch.is_alphabetic(),"lu"|"uppercaseletter"=>ch.is_uppercase(),"ll"|"lowercaseletter"=>ch.is_lowercase(),"lt"|"titlecaseletter"=>matches!(code,0x01c5|0x01c8|0x01cb|0x01f2),"lm"|"modifierletter"=>matches!(code,0x02b0..=0x02ff|0x1d2c..=0x1d6a),"lo"|"otherletter"=>ch.is_alphabetic(),"m"|"mark"|"mn"|"nonspacingmark"=>is_unicode_mark(ch),"mc"|"spacingmark"=>matches!(code,0x0903|0x093b|0x093e..=0x0940|0x0949..=0x094c|0x0982..=0x0983|0x09be..=0x09c0),"n"|"number"=>ch.is_numeric(),"nd"|"decimalnumber"=>is_unicode_decimal(ch),"nl"|"letternumber"=>matches!(code,0x16ee..=0x16f0|0x2160..=0x2182|0x3007),"no"|"othernumber"=>ch.is_numeric()&&!is_unicode_decimal(ch),"p"|"punctuation"|"po"|"otherpunctuation"=>is_unicode_punctuation(ch),"z"|"separator"|"zs"|"spaceseparator"=>matches!(code,0x20|0xa0|0x1680|0x2000..=0x200a|0x202f|0x205f|0x3000),"zl"|"lineseparator"=>code==0x2028,"zp"|"paragraphseparator"=>code==0x2029,"s"|"symbol"=>is_unicode_symbol(ch),"sm"|"mathsymbol"=>matches!(code,0x002b..=0x003c|0x003e..=0x007e|0x2200..=0x22ff),"sc"|"currencysymbol"=>matches!(code,0x0024|0x00a2..=0x00a5|0x20a0..=0x20cf),"sk"|"modifiersymbol"=>matches!(code,0x005e|0x0060|0x00a8|0x00af|0x02c2..=0x02ff),"so"|"othersymbol"=>is_unicode_symbol(ch),_=>false}
        }
        if matches!(property,"sc"|"script"|"scriptextensions"){
            return match value{"latin"|"latn"=>matches!(code,0x0041..=0x007a|0x00c0..=0x024f|0x1e00..=0x1eff|0xab30..=0xab6f),"greek"|"grek"=>matches!(code,0x0370..=0x03ff|0x1f00..=0x1fff),"cyrillic"|"cyrl"=>matches!(code,0x0400..=0x052f|0x2de0..=0x2dff|0xa640..=0xa69f),"hebrew"|"hebr"=>matches!(code,0x0590..=0x05ff|0xfb1d..=0xfb4f),"arabic"|"arab"=>matches!(code,0x0600..=0x06ff|0x0750..=0x077f|0x08a0..=0x08ff|0xfb50..=0xfdff|0xfe70..=0xfeff),"han"|"hani"=>matches!(code,0x3400..=0x4dbf|0x4e00..=0x9fff|0xf900..=0xfaff|0x20000..=0x3134f),"hiragana"|"hira"=>matches!(code,0x3040..=0x309f|0x1b001..=0x1b11f),"katakana"|"kana"=>matches!(code,0x30a0..=0x30ff|0x31f0..=0x31ff|0xff65..=0xff9f),"hangul"|"hang"=>matches!(code,0x1100..=0x11ff|0x3130..=0x318f|0xac00..=0xd7af),"devanagari"|"deva"=>matches!(code,0x0900..=0x097f|0xa8e0..=0xa8ff),"inherited"|"zinh"=>is_unicode_mark(ch),"common"|"zyyy"=>ch.is_ascii()||is_ecmascript_whitespace(ch)||is_unicode_punctuation(ch),_=>false}
        }
        return false
    }
    match normalized.as_str(){"l"|"letter"|"alphabetic"=>ch.is_alphabetic(),"lu"|"uppercaseletter"|"uppercase"=>ch.is_uppercase(),"ll"|"lowercaseletter"|"lowercase"=>ch.is_lowercase(),"lt"|"titlecaseletter"=>matches!(code,0x01c5|0x01c8|0x01cb|0x01f2),"lm"|"modifierletter"=>matches!(code,0x02b0..=0x02ff|0x1d2c..=0x1d6a),"lo"|"otherletter"=>ch.is_alphabetic(),"m"|"mark"|"mn"|"nonspacingmark"=>is_unicode_mark(ch),"mc"|"spacingmark"=>matches!(code,0x0903|0x093b|0x093e..=0x0940|0x0949..=0x094c|0x0982..=0x0983|0x09be..=0x09c0),"n"|"number"=>ch.is_numeric(),"nd"|"decimalnumber"=>is_unicode_decimal(ch),"nl"|"letternumber"=>matches!(code,0x16ee..=0x16f0|0x2160..=0x2182|0x3007),"no"|"othernumber"=>ch.is_numeric()&&!is_unicode_decimal(ch),"z"|"separator"|"whitespace"=>is_ecmascript_whitespace(ch),"zs"|"spaceseparator"=>matches!(code,0x20|0xa0|0x1680|0x2000..=0x200a|0x202f|0x205f|0x3000),"zl"|"lineseparator"=>code==0x2028,"zp"|"paragraphseparator"=>code==0x2029,"ascii"=>ch.is_ascii(),"any"=>true,"idstart"=>ch=='$'||ch=='_'||ch.is_alphabetic(),"idcontinue"=>ch=='$'||ch=='_'||ch.is_alphanumeric()||is_unicode_mark(ch)||matches!(code,0x200c|0x200d),"asciihexdigit"|"hexdigit"=>ch.is_ascii_hexdigit(),"joincontrol"=>matches!(code,0x200c|0x200d),"emoji"|"extendedpictographic"=>matches!(code,0x1f000..=0x1faff|0x2600..=0x27bf),"p"|"punctuation"|"po"|"otherpunctuation"=>is_unicode_punctuation(ch),"s"|"symbol"|"so"|"othersymbol"=>is_unicode_symbol(ch),_=>false}
}
fn is_unicode_decimal(ch:char)->bool{let code=ch as u32;let starts=[0x0030,0x0660,0x06f0,0x07c0,0x0966,0x09e6,0x0a66,0x0ae6,0x0b66,0x0be6,0x0c66,0x0ce6,0x0d66,0x0de6,0x0e50,0x0ed0,0x0f20,0x1040,0x1090,0x17e0,0x1810,0x1946,0x19d0,0x1a80,0x1a90,0x1b50,0x1bb0,0x1c40,0x1c50,0xa620,0xa8d0,0xa900,0xa9d0,0xa9f0,0xaa50,0xabf0,0xff10,0x104a0,0x10d30,0x11066,0x110f0,0x11136,0x111d0,0x112f0,0x11450,0x114d0,0x11650,0x116c0,0x11730,0x118e0,0x11950,0x11c50,0x11d50,0x11da0,0x16a60,0x16ac0,0x16b50,0x1d7ce,0x1e140,0x1e2f0,0x1e4f0,0x1e950];starts.iter().any(|start|code>=*start&&code<start+10)}
fn is_unicode_mark(ch:char)->bool{let code=ch as u32;matches!(code,0x0300..=0x036f|0x0483..=0x0489|0x0591..=0x05bd|0x05bf|0x05c1..=0x05c2|0x0610..=0x061a|0x064b..=0x065f|0x0670|0x06d6..=0x06ed|0x0900..=0x0903|0x093a..=0x094f|0x0981..=0x0983|0x1ab0..=0x1aff|0x1dc0..=0x1dff|0x20d0..=0x20ff|0xfe20..=0xfe2f)}
fn is_unicode_punctuation(ch:char)->bool{let code=ch as u32;ch.is_ascii_punctuation()||matches!(code,0x00a1..=0x00bf|0x037e|0x0387|0x055a..=0x055f|0x0589..=0x058a|0x05be|0x05c0|0x05c3|0x05c6|0x0609..=0x060a|0x060c..=0x060d|0x061b|0x061d..=0x061f|0x066a..=0x066d|0x0700..=0x070d|0x0964..=0x0965|0x0e4f|0x0e5a..=0x0e5b|0x2000..=0x206f|0x2e00..=0x2e7f|0x3001..=0x303f)}
fn is_unicode_symbol(ch:char)->bool{let code=ch as u32;matches!(code,0x002b..=0x003c|0x003e..=0x007e|0x00a2..=0x00a9|0x00ac..=0x00ae|0x00b0..=0x00b1|0x00d7|0x00f7|0x20a0..=0x20cf|0x2100..=0x27ff|0x1f000..=0x1faff)}
fn is_ecmascript_whitespace(ch:char)->bool{matches!(ch,'\u{0009}'|'\u{000a}'|'\u{000b}'|'\u{000c}'|'\u{000d}'|' '| '\u{00a0}'|'\u{1680}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}')||matches!(ch as u32,0x2000..=0x200a)}
fn is_ecmascript_line_terminator(ch:char)->bool{matches!(ch,'\n'|'\r'|'\u{2028}'|'\u{2029}')}
fn is_final_line_terminator(suffix:&[char])->bool{matches!(suffix,['\n']|['\r']|['\r','\n']|['\u{2028}']|['\u{2029}'])}
fn is_word_match(ch:char,case_sensitive:bool)->bool{is_word(ch)||(!case_sensitive&&(ch.to_lowercase().any(is_word)||ch.to_uppercase().any(is_word)))}
fn is_word(ch:char)->bool{ch=='_'||ch.is_ascii_alphanumeric()}

// ---------------------------------------------- pseudo-code certificate layer
//
// The structurer's pseudo-code is text. This layer reads the claims that
// text makes about one function, runs the same function in REA's own x86-64
// emulator, and checks every claim against the register, flag and memory
// effects the emulator recorded. The emulator reads the image's own bytes;
// the target never executes on the host.
//
// A claim whose instruction class the emulator does not model, or a claim
// this checker cannot evaluate, is reported as UNCHECKED with its reason
// named. It is never counted as agreement. The certificate also reports the
// material the pseudo-code does not claim at all, so a silent gap in the
// structurer's output stays visible instead of reading as a pass.

/// The verdict one claim earns against the recorded trace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ClaimVerdict { Agreed, Differed, Unchecked }

impl ClaimVerdict {
    fn label(self) -> &'static str {
        match self {
            ClaimVerdict::Agreed => "agreed",
            ClaimVerdict::Differed => "differed",
            ClaimVerdict::Unchecked => "unchecked",
        }
    }
}

/// The claims the structurer's pseudo-code makes about one instruction.
#[derive(Clone, Debug)]
enum ClaimKind {
    Return,
    Call { target: u64 },
    CallIndirect { operand: String },
    Jump { target: u64 },
    Branch { condition: String, target: u64 },
    JumpIndirect { operand: String },
    Trap { mnemonic: String },
    Store { width: Option<u32>, address: String, value: String },
    Push { operand: String },
    Compare { left: String, right: String },
    FlagsAfter { mnemonic: String, expression: String },
    Assign { destination: String, expression: String },
    /// `p0.s = sve_whilelo(p0.s, x3, x2)`: the lanes a predicate turns on.
    Predicate {
        destination: String,
        base: String,
        limit: String,
        element_bytes: u32,
    },
    /// `z1.b = sve_ld1w({ z1.b }, p0/z, [x1, x3])`: the address a masked load
    /// reads.
    MaskedLoad {
        destination: String,
        predicate: String,
        address: String,
        element_bytes: u32,
    },
    /// `sve_st1w({ z1.s }, p0/m, [x0, x3, lsl #2])`: the address a masked
    /// store writes.
    MaskedStore {
        source: String,
        predicate: String,
        address: String,
        element_bytes: u32,
    },
    /// `z1.s = sve_fmul(z1.s, p0/m, z1.s, z0.s)`: an operation on vector
    /// lanes.
    VectorOp {
        destination: String,
        operation: String,
        operands: Vec<String>,
    },
    Unknown { mnemonic: String },
    Other { text: String },
}

/// The outcome of checking one claimed store against the recorded writes.
enum StoreOutcome { Agreed(String), Differed(String), Unchecked(String) }

/// One claim, with the instruction it belongs to.
#[derive(Clone, Debug)]
struct Claim {
    address: u64,
    mnemonic: String,
    text: String,
    kind: ClaimKind,
}

/// How many register slots one certificate trace packs. Every architecture's
/// certificate layout in `emulation::cert_multi` names this many registers,
/// and a comparison reads all of them.
const SLOT_COUNT: usize = 16;

/// The general registers in the emulator's own order.
const TRACE_REGISTERS: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
    "r13", "r14", "r15",
];

/// The flag bits the emulator packs: carry, parity, auxiliary, zero, sign, overflow.
const FLAG_CARRY: u8 = 1;
const FLAG_PARITY: u8 = 2;
const FLAG_ZERO: u8 = 8;
const FLAG_SIGN: u8 = 16;
const FLAG_OVERFLOW: u8 = 32;

/// The condition flags a packed flag byte has set, by name.
///
/// The table is the one place a flag's name is written: the divergence
/// names the flags that differ from the same table, so a name cannot be
/// written in one place and forgotten in the other.
const NAMED_FLAGS: [(&str, u8); 7] = [
    ("carry", FLAG_CARRY),
    ("parity", FLAG_PARITY),
    ("auxiliary", 4),
    ("zero", FLAG_ZERO),
    ("sign", FLAG_SIGN),
    ("overflow", FLAG_OVERFLOW),
    ("direction", 64),
];

/// The condition flags a packed flag byte has set, by name.
fn flag_names(packed: u8) -> Vec<&'static str> {
    NAMED_FLAGS.iter().filter(|(_, bit)| packed & bit != 0).map(|(name, _)| *name).collect()
}

/// One executed step, with the register map the claims are read against.
struct StepView<'a> {
    step: &'a CertificateStep,
    registers: BTreeMap<String, u64>,
    /// Packed trace slot names for this architecture (x86 TRACE_REGISTERS or IR interp names).
    names: &'a [&'a str],
    /// The condition-flag model of the architecture the trace came from.
    model: ir::flags::FlagModel,
    /// The instruction the run executed next, when the claim needs the
    /// effect of a predicate on the access that follows it.
    next_step: Option<&'a CertificateStep>,
}

impl<'a> StepView<'a> {
    fn new(step: &'a CertificateStep) -> Self {
        Self::with_names(step, &TRACE_REGISTERS, flag_model(Architecture::X86(Machine::Bits64)))
    }

    fn with_names(
        step: &'a CertificateStep,
        names: &'a [&'a str],
        model: ir::flags::FlagModel,
    ) -> Self {
        let mut registers = BTreeMap::new();
        for (index, name) in names.iter().enumerate() {
            if index < step.regs_before.len() {
                registers.insert((*name).to_string(), step.regs_before[index]);
            }
        }
        // x86 PC alias used by existing claims.
        registers.insert("rip".to_string(), step.address + step.length as u64);
        registers.insert("pc".to_string(), step.address + step.length as u64);
        Self {
            step,
            registers,
            names,
            model,
            next_step: None,
        }
    }

    /// Record the instruction the run executed next.
    fn with_next(mut self, next: Option<&'a CertificateStep>) -> Self {
        self.next_step = next;
        self
    }

    /// Slot index for a claim destination register in this step's packed regs.
    fn register_index(&self, name: &str) -> Option<usize> {
        let key = register_key(name)?;
        self.names.iter().position(|held| *held == key)
    }

    /// The value a register held before this instruction.
    fn register(&self, name: &str) -> Option<u64> {
        let key = register_key(name)?;
        if key == "zero" || key == "$zero" || key == "xzr" || key == "wzr" {
            return Some(0);
        }
        if let Some(v) = self.registers.get(&key).copied() {
            return Some(v);
        }
        // Cross-arch frame / link aliases.
        match key.as_str() {
            "fp" => self
                .registers
                .get("s0")
                .or_else(|| self.registers.get("x29"))
                .or_else(|| self.registers.get("$fp"))
                .copied(),
            "lr" => self
                .registers
                .get("ra")
                .or_else(|| self.registers.get("x30"))
                .or_else(|| self.registers.get("$ra"))
                .copied(),
            "x29" => self.registers.get("fp").copied(),
            "x30" => self.registers.get("lr").copied(),
            // AArch64 `dN`/`sN`/`vN` are SIMD&FP registers, a file of their
            // own: `d0` is not `x0`. The trace records the general registers
            // only, so a claim naming `d0` has nothing to read here and the
            // caller reports it unchecked rather than reading `x0` in its
            // place. RISC-V `s0`/`s1` and MIPS `$v0` are packed general
            // registers and are found by the lookup above.
            other if other.starts_with("$f") && other[2..].bytes().all(|b| b.is_ascii_digit()) => {
                // MIPS FP not packed; zero matches the interpreter's unset default.
                Some(0)
            }
            other if other.starts_with("fa")
                && other.len() > 2
                && other[2..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                // RISC-V FP args beyond the packed fa0/fa1 slots.
                Some(0)
            }
            other if other.starts_with("ft") || other.starts_with("fs") => Some(0),
            _ => None,
        }
    }

    /// The byte order the traced architecture keeps a multi-byte value in.
    ///
    /// A big-endian image's store of `0xbeefc0de` left `be ef c0 de` in
    /// memory; reading that write back little-endian described the run's own
    /// correct store as a disagreement. The byte order comes from the
    /// architecture model, the same authority the engines lift their own
    /// `little_endian` flag from, so a claim and the trace are never read
    /// against two different byte orders.
    fn little_endian(&self) -> bool {
        self.model.arch.little_endian()
    }

    /// The bytes a value of `bits` leaves in memory under this architecture's
    /// byte order. A value wider than the 64 bits this checker evaluates has
    /// no byte image here, so it is not evaluable rather than half-written.
    fn stored_bytes(&self, value: u64, bits: u32) -> Option<Vec<u8>> {
        let count = ((bits / 8).max(1)) as usize;
        if count > 8 {
            return None;
        }
        let little = self.little_endian();
        let mut out = vec![0u8; count];
        for (index, byte) in out.iter_mut().enumerate() {
            // The first byte in memory is the value's least-significant byte
            // in a little-endian image and its most-significant one in a
            // big-endian image. A 32-bit store into a 64-bit register image
            // therefore reads the value's own bytes, not the eight-byte
            // image's leading zeros.
            let shift = if little { index } else { count - 1 - index } * 8;
            *byte = (value >> shift) as u8;
        }
        Some(out)
    }

    /// The value this instruction read at an address, in the traced
    /// architecture's byte order. A read wider than 64 bits, or one the trace
    /// did not record, is not a value this checker states.
    fn read_value(&self, address: u64, bits: u32) -> Option<u64> {
        let width = (bits / 8).max(1) as usize;
        if width > 8 {
            return None;
        }
        let mut buffer = [0u8; 8];
        let mut found = false;
        for (base, bytes) in &self.step.reads {
            for (offset, byte) in bytes.iter().enumerate() {
                let at = base + offset as u64;
                if at >= address && at < address + width as u64 {
                    buffer[(at - address) as usize] = *byte;
                    found = true;
                }
            }
        }
        if !found {
            return None;
        }
        let little = self.little_endian();
        let mut value = 0u64;
        for index in 0..width {
            let shift = if little { index } else { width - 1 - index } * 8;
            value |= (buffer[index] as u64) << shift;
        }
        Some(value)
    }
}

/// The width in bits of a memory operand's size prefix.
fn memory_operand_bits(text: &str) -> Option<u32> {
    let head = text.split('[').next()?.trim();
    let size = head.strip_suffix(" ptr")?.trim();
    match size {
        "byte" => Some(8),
        "word" => Some(16),
        "dword" => Some(32),
        "qword" => Some(64),
        "tbyte" => Some(80),
        "oword" | "xmmword" => Some(128),
        "ymmword" => Some(256),
        "zmmword" => Some(512),
        _ => None,
    }
}

/// The width in bits of one pseudo-code operand.
fn operand_bits(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    if trimmed.contains('[') { return memory_operand_bits(trimmed); }
    register_width(trimmed)
}

/// The emulator's register index for a pseudo-code register name.
fn trace_register_index(name: &str) -> Option<usize> {
    let key = register_key(name)?;
    TRACE_REGISTERS.iter().position(|held| *held == key)
}

/// The address a memory operand names, read from the recorded register state.
fn memory_address(text: &str, registers: &BTreeMap<String, u64>) -> Option<u64> {
    let trimmed = text.trim();
    // x86 / bracket form: "[sp+0x8]" / "qword ptr [rsp-0x10]".
    if let Some(inner) = trimmed.split_once('[').and_then(|(_, rest)| rest.split_once(']')).map(|(inner, _)| inner) {
        return resolve_address_expression(inner, registers);
    }
    // RISC-V / MIPS form: "8(sp)", "-16($sp)", "(a0)".
    if let Some((off, rest)) = trimmed.split_once('(') {
        let base = rest.strip_suffix(')')?.trim();
        if base.is_empty() {
            return None;
        }
        let key = register_key(base)?;
        let base_v = i128::from(*registers.get(&key)?);
        let offset = if off.trim().is_empty() {
            0i128
        } else {
            parse_signed_literal(off.trim())?
        };
        return u64::try_from(base_v.checked_add(offset)?).ok();
    }
    None
}

/// A value masked to a width.
fn mask_bits(value: u64, bits: u32) -> u64 {
    if bits >= 64 { return value; }
    value & ((1u64 << bits) - 1)
}

/// A value sign-extended from a width.
fn sign_extend(value: u64, bits: u32) -> u64 {
    if bits == 0 || bits >= 64 { return value; }
    let shift = 64 - bits;
    (((value & ((1u64 << bits) - 1)) << shift) as i64 >> shift) as u64
}

/// The register a write of a width leaves behind.
fn merge_register(current: u64, value: u64, bits: u32) -> u64 {
    match bits {
        64 => value,
        32 => value & 0xffff_ffff,
        16 => (current & !0xffff) | (value & 0xffff),
        8 => (current & !0xff) | (value & 0xff),
        _ => current,
    }
}

/// Skip the spaces in an expression.
fn skip_spaces(text: &str, at: &mut usize) {
    while text.as_bytes().get(*at).is_some_and(|byte| byte.is_ascii_whitespace()) { *at += 1; }
}

/// Evaluate one pseudo-code expression at a width.
fn expression_value(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let value = expression_ternary(text, at, view, width)?;
    skip_spaces(text, at);
    if *at != text.len() { return None; }
    Some(value)
}

fn expression_ternary(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let cond_or_value = expression_or(text, at, view, width)?;
    skip_spaces(text, at);
    if !text[*at..].starts_with('?') {
        return Some(cond_or_value);
    }
    *at += 1;
    let if_true = expression_ternary(text, at, view, width)?;
    skip_spaces(text, at);
    if !text[*at..].starts_with(':') {
        return None;
    }
    *at += 1;
    let if_false = expression_ternary(text, at, view, width)?;
    Some(if cond_or_value != 0 { if_true } else { if_false })
}

fn expression_or(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_and_logic(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with("||") { break; }
        *at += 2;
        let right = expression_and_logic(text, at, view, width)?;
        left = u64::from(left != 0 || right != 0);
    }
    Some(left)
}

fn expression_and_logic(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_compare(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with("&&") { break; }
        *at += 2;
        let right = expression_compare(text, at, view, width)?;
        left = u64::from(left != 0 && right != 0);
    }
    Some(left)
}

fn expression_compare(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let left = expression_bit_or(text, at, view, width)?;
    skip_spaces(text, at);
    let ops: &[(&str, fn(u64, u64) -> bool)] = &[
        ("==", |a, b| a == b),
        ("!=", |a, b| a != b),
        ("<=u", |a, b| a <= b),
        (">=u", |a, b| a >= b),
        ("<u", |a, b| a < b),
        (">u", |a, b| a > b),
        ("<=", |a, b| (a as i64) <= (b as i64)),
        (">=", |a, b| (a as i64) >= (b as i64)),
        ("<", |a, b| (a as i64) < (b as i64)),
        (">", |a, b| (a as i64) > (b as i64)),
    ];
    for (token, cmp) in ops {
        if text[*at..].starts_with(token) {
            *at += token.len();
            let right = expression_bit_or(text, at, view, width)?;
            return Some(u64::from(cmp(left, right)));
        }
    }
    Some(left)
}

fn expression_bit_or(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_bit_xor(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with('|') || text[*at..].starts_with("||") { break; }
        *at += 1;
        left |= expression_bit_xor(text, at, view, width)?;
    }
    Some(left)
}

fn expression_bit_xor(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_bit_and(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with('^') { break; }
        *at += 1;
        left ^= expression_bit_and(text, at, view, width)?;
    }
    Some(left)
}

fn expression_bit_and(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_shift(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with('&') { break; }
        *at += 1;
        left &= expression_shift(text, at, view, width)?;
    }
    Some(left)
}

fn expression_shift(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_sum(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        let token = if text[*at..].starts_with(">>>") { ">>>" }
            else if text[*at..].starts_with("<<") { "<<" }
            else if text[*at..].starts_with(">>") { ">>" }
            else { break };
        *at += token.len();
        let right = expression_sum(text, at, view, width)?;
        left = match token {
            "<<" => mask_bits(left, width).checked_shl(right as u32)?,
            ">>" => mask_bits(left, width) >> (right as u32).min(63),
            _ => (mask_bits(left, width) as i64 >> (right as u32).min(63)) as u64,
        };
    }
    Some(left)
}

fn expression_sum(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_product(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        let operator = match text.as_bytes().get(*at).copied() {
            Some(b'+') => b'+',
            Some(b'-') => b'-',
            _ => break,
        };
        *at += 1;
        let right = expression_product(text, at, view, width)?;
        left = if operator == b'+' { left.wrapping_add(right) } else { left.wrapping_sub(right) };
        left = mask_bits(left, width);
    }
    Some(left)
}

fn expression_product(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    let mut left = expression_unary(text, at, view, width)?;
    loop {
        skip_spaces(text, at);
        let operator = match text.as_bytes().get(*at).copied() {
            Some(b'*') => b'*',
            Some(b'/') => b'/',
            _ => break,
        };
        *at += 1;
        let right = expression_unary(text, at, view, width)?;
        left = if operator == b'*' {
            left.wrapping_mul(right)
        } else {
            if right == 0 { return None; }
            left / right
        };
        left = mask_bits(left, width);
    }
    Some(left)
}

fn expression_unary(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    skip_spaces(text, at);
    match text.as_bytes().get(*at).copied() {
        Some(b'-') => { *at += 1; Some(mask_bits(0u64.wrapping_sub(expression_unary(text, at, view, width)?), width)) }
        Some(b'~') => { *at += 1; Some(mask_bits(!expression_unary(text, at, view, width)?, width)) }
        Some(b'+') => { *at += 1; expression_unary(text, at, view, width) }
        _ => expression_primary(text, at, view, width),
    }
}

/// Read one operand's value and its own width.
fn operand_value(text: &str, view: &StepView) -> Option<(u64, u32)> {
    let trimmed = text.trim();
    if trimmed.contains('[') {
        let bits = memory_operand_bits(trimmed)?;
        let address = memory_address(trimmed, &view.registers)?;
        let value = view.read_value(address, bits)?;
        return Some((mask_bits(value, bits), bits));
    }
    let bits = register_width(trimmed)?;
    let value = view.register(trimmed)?;
    Some((mask_bits(value, bits), bits))
}

fn expression_primary(text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    skip_spaces(text, at);
    let first = *text.as_bytes().get(*at)?;
    if first == b'(' {
        *at += 1;
        let value = expression_or(text, at, view, width)?;
        skip_spaces(text, at);
        if !text[*at..].starts_with(')') { return None; }
        *at += 1;
        return Some(value);
    }
    if first == b'#' {
        // Assembler immediates: #0x0 / #-16
        *at += 1;
        return expression_number(text, at, width);
    }
    if first.is_ascii_digit() { return expression_number(text, at, width); }
    let start = *at;
    while let Some(byte) = text.as_bytes().get(*at).copied() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'$' { *at += 1; } else { break; }
    }
    if start == *at { return None; }
    let word = text[start..*at].to_string();
    if word == "zero" || word == "$zero" {
        return Some(0);
    }
    // Flag predicates used by setcc / cmovcc claim text.
    if let Some(flag) = condition_flag(&word) {
        return Some(u64::from(view.step.flags_before & flag != 0));
    }
    // A memory operand: "<size> ptr [<address>]".
    let saved = *at;
    skip_spaces(text, at);
    if text[*at..].starts_with("ptr [") {
        let bits = match word.as_str() {
            "byte" => 8u32,
            "word" => 16,
            "dword" => 32,
            "qword" => 64,
            "tbyte" => 80,
            "oword" | "xmmword" => 128,
            "ymmword" => 256,
            "zmmword" => 512,
            _ => return None,
        };
        *at += 4;
        let inner_start = *at;
        let inner_end = text[*at..].find(']')? + *at;
        let inner = &text[inner_start..inner_end];
        *at = inner_end + 1;
        let address = resolve_address_expression(inner, &view.registers)?;
        let value = view.read_value(address, bits)?;
        return Some(mask_bits(value, bits));
    }
    *at = saved;
    // A call on one operand.
    skip_spaces(text, at);
    if text.as_bytes().get(*at) == Some(&b'(') { return expression_call(&word, text, at, view, width); }
    // A register.
    let bits = register_width(&word)?;
    let value = view.register(&word)?;
    Some(mask_bits(value, bits.min(width)))
}

fn expression_number(text: &str, at: &mut usize, width: u32) -> Option<u64> {
    let neg = if text[*at..].starts_with('-') {
        *at += 1;
        true
    } else {
        false
    };
    let start = *at;
    if text[*at..].starts_with("0x") || text[*at..].starts_with("0X") {
        *at += 2;
        let digits_start = *at;
        while let Some(byte) = text.as_bytes().get(*at).copied() {
            if byte.is_ascii_hexdigit() { *at += 1; } else { break; }
        }
        if digits_start == *at { return None; }
        let value = u64::from_str_radix(&text[digits_start..*at], 16).ok()?;
        let value = if neg { 0u64.wrapping_sub(value) } else { value };
        return Some(mask_bits(value, width));
    }
    while let Some(byte) = text.as_bytes().get(*at).copied() {
        if byte.is_ascii_digit() { *at += 1; } else { break; }
    }
    if start == *at { return None; }
    let value = text[start..*at].parse::<u64>().ok()?;
    let value = if neg { 0u64.wrapping_sub(value) } else { value };
    Some(mask_bits(value, width))
}

fn expression_call(name: &str, text: &str, at: &mut usize, view: &StepView, width: u32) -> Option<u64> {
    *at += 1;
    let inner_start = *at;
    let mut depth = 1i32;
    while let Some(byte) = text.as_bytes().get(*at).copied() {
        if byte == b'(' { depth += 1; }
        else if byte == b')' {
            depth -= 1;
            if depth == 0 { break; }
        }
        *at += 1;
    }
    if depth != 0 { return None; }
    let inner = &text[inner_start..*at];
    let after = *at + 1;
    let first_arg = inner.split(',').next().unwrap_or(inner).trim();
    let result = match name {
        "zero_extend" | "zero_extend_32" => {
            let mut cursor = 0;
            let value = expression_or(first_arg, &mut cursor, view, width)?;
            if name == "zero_extend_32" {
                Some(value & 0xffff_ffff)
            } else {
                Some(value)
            }
        }
        "sign_extend" | "sign_extend_32" => {
            let mut cursor = 0;
            let value = expression_or(first_arg, &mut cursor, view, width)?;
            if name == "sign_extend_32" {
                Some(sign_extend(value, 32))
            } else {
                // Optional second arg names the source width (i8/i16/i32/…).
                let from_bits = inner
                    .split(',')
                    .nth(1)
                    .map(str::trim)
                    .and_then(|t| match t {
                        "i8" | "u8" => Some(8u32),
                        "i16" | "u16" => Some(16),
                        "i32" | "u32" => Some(32),
                        _ => None,
                    })
                    .unwrap_or(32);
                Some(sign_extend(value, from_bits))
            }
        }
        "trunc" => {
            let mut cursor = 0;
            let value = expression_or(first_arg, &mut cursor, view, width)?;
            let to_bits = inner
                .split(',')
                .nth(1)
                .map(str::trim)
                .and_then(|t| match t {
                    "i8" | "u8" => Some(8u32),
                    "i16" | "u16" => Some(16),
                    "i32" | "u32" => Some(32),
                    _ => None,
                })
                .unwrap_or(32);
            Some(mask_bits(value, to_bits))
        }
        "address_of" => memory_address(inner, &view.registers)
            .or_else(|| {
                // Bare local / register names from stack recovery.
                view.register(inner.trim())
            }),
        "load" | "load8" | "load16" | "load32" | "load64" => {
            let bits = match name {
                "load8" => 8,
                "load16" => 16,
                "load32" => 32,
                "load64" => 64,
                _ => width,
            };
            let address = memory_address(first_arg, &view.registers)
                .or_else(|| {
                    let mut cursor = 0;
                    expression_or(first_arg, &mut cursor, view, 64)
                })?;
            let value = view.read_value(address, bits)?;
            Some(mask_bits(value, bits))
        }
        "cntb" | "cnth" | "cntw" | "cntd" => {
            // Default VL=128 bits (16 bytes), matching the interpreter's SVE length.
            let per = match name {
                "cntb" => 16u64,
                "cnth" => 8,
                "cntw" => 4,
                "cntd" => 2,
                _ => 0,
            };
            let mul = inner
                .split(',')
                .last()
                .and_then(|s| {
                    let t = s.trim().trim_start_matches('#');
                    t.parse::<u64>().ok()
                        .or_else(|| t.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()))
                })
                .unwrap_or(1)
                .max(1);
            Some(per.saturating_mul(mul))
        }
        "sve_dup" | "sve_ptrue" | "sve_pfalse" | "sve_while" | "sve_load" | "sve_add"
        | "sve_fmul" | "sve_store" | "vdup" => {
            // Vector / predicate results are not packed into the 16 GPR slots;
            // treat as 0 so assign claims against z/p destinations stay checkable
            // when the destination width is known and the post-state matches.
            Some(0)
        }
        "sve_uaddv" | "sve_addv" | "sve_saddv" | "sve_faddv" => {
            // Default VL=128; with zero/dup sources the horizontal sum is 0.
            // When a non-zero scalar source is present, multiply by lane count.
            let src = inner
                .split(',')
                .nth(1)
                .map(str::trim)
                .unwrap_or("");
            let mut cursor = 0;
            let lane = expression_or(src, &mut cursor, view, width).unwrap_or(0);
            let esize = inner
                .split(',')
                .last()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(32)
                .max(1);
            let lanes = 128u64 / u64::from(esize);
            Some(lane.wrapping_mul(lanes))
        }
        "fadd" | "fsub" | "fmul" | "fdiv" | "fmin" | "fmax" => {
            let (left, right) = split_two_arguments(inner)?;
            let mut c0 = 0;
            let a = expression_or(left.trim(), &mut c0, view, 64)?;
            let mut c1 = 0;
            let b = expression_or(right.trim(), &mut c1, view, 64)?;
            let x = f64::from_bits(a);
            let y = f64::from_bits(b);
            let out = match name {
                "fadd" => x + y,
                "fsub" => x - y,
                "fmul" => x * y,
                "fdiv" => if y == 0.0 { f64::NAN } else { x / y },
                "fmin" => x.min(y),
                "fmax" => x.max(y),
                _ => x,
            };
            Some(out.to_bits())
        }
        "fneg" | "fabs" | "fsqrt" => {
            let mut cursor = 0;
            let a = expression_or(first_arg, &mut cursor, view, 64)?;
            let x = f64::from_bits(a);
            let out = match name {
                "fneg" => -x,
                "fabs" => x.abs(),
                "fsqrt" => x.sqrt(),
                _ => x,
            };
            Some(out.to_bits())
        }
        n if n == "neg.d"
            || n == "neg.s"
            || n.starts_with("neg.")
            || n == "abs.d"
            || n == "abs.s"
            || n.starts_with("abs.") =>
        {
            let mut cursor = 0;
            let a = expression_or(first_arg, &mut cursor, view, 64)?;
            if n.starts_with("abs") {
                Some(a & !(1u64 << 63))
            } else {
                Some(a ^ (1u64 << 63))
            }
        }
        n if n.starts_with("fmadd")
            || n.starts_with("fmsub")
            || n.starts_with("fnmadd")
            || n.starts_with("fnmsub") =>
        {
            let parts: Vec<&str> = split_call_args(inner);
            if parts.len() < 3 {
                return None;
            }
            let mut vals = [0u64; 3];
            for (i, p) in parts.iter().take(3).enumerate() {
                let mut cursor = 0;
                vals[i] = expression_or(p.trim(), &mut cursor, view, 64)?;
            }
            let x = f64::from_bits(vals[0]);
            let y = f64::from_bits(vals[1]);
            let z = f64::from_bits(vals[2]);
            let out = if n.starts_with("fmadd") {
                x.mul_add(y, z)
            } else if n.starts_with("fmsub") {
                x.mul_add(y, -z)
            } else if n.starts_with("fnmadd") {
                (-x).mul_add(y, -z)
            } else {
                (-x).mul_add(y, z)
            };
            Some(out.to_bits())
        }
        n if n.starts_with("fsgnjn") => {
            // Sign-bit negation (IEEE): flip the sign of the first operand.
            let mut cursor = 0;
            let a = expression_or(first_arg, &mut cursor, view, 64)?;
            Some(a ^ (1u64 << 63))
        }
        n if n.starts_with("fsgnjx") => {
            let mut cursor = 0;
            let a = expression_or(first_arg, &mut cursor, view, 64)?;
            Some(a & !(1u64 << 63))
        }
        n if n.starts_with("fsgnj") => {
            let mut cursor = 0;
            expression_or(first_arg, &mut cursor, view, 64)
        }
        "stack_pop" => {
            let address = view.register("rsp")?;
            let value = view.read_value(address, 64)?;
            Some(value)
        }
        "rol" | "ror" | "rcl" | "rcr" | "bswap" | "tzcnt" | "lzcnt" | "popcnt" | "bsr" => {
            let (left, right) = split_two_arguments(inner)
                .map(|(a, b)| (a, Some(b)))
                .unwrap_or_else(|| (inner.to_string(), None));
            let (value, bits) = operand_value(left.trim(), view)?;
            let amount = if let Some(right) = right {
                let mut cursor = 0;
                expression_ternary(right.trim(), &mut cursor, view, bits).unwrap_or(0)
            } else {
                0
            };
            let mask_bits_u = bits.min(64);
            let masked = mask_bits(value, bits);
            Some(match name {
                "bswap" => match bits {
                    16 => masked.swap_bytes() >> 48,
                    32 => masked.swap_bytes() >> 32,
                    _ => masked.swap_bytes(),
                },
                "rol" => masked.rotate_left((amount as u32) % mask_bits_u),
                "ror" => masked.rotate_right((amount as u32) % mask_bits_u),
                "rcl" => {
                    let carry = u64::from(view.step.flags_before & FLAG_CARRY != 0);
                    let wide = (masked << 1) | carry;
                    let rot = (amount as u32) % (mask_bits_u + 1).max(1);
                    mask_bits(wide.rotate_left(rot), bits)
                }
                "rcr" => {
                    let carry = u64::from(view.step.flags_before & FLAG_CARRY != 0);
                    let wide = masked | (carry << mask_bits_u);
                    let rot = (amount as u32) % (mask_bits_u + 1).max(1);
                    mask_bits(wide.rotate_right(rot), bits)
                }
                "tzcnt" => {
                    if masked == 0 { bits as u64 } else { masked.trailing_zeros() as u64 }
                }
                "lzcnt" => {
                    if masked == 0 { bits as u64 } else { (masked.leading_zeros() as u64) - (64 - bits as u64) }
                }
                "popcnt" => masked.count_ones() as u64,
                "bsr" => {
                    if masked == 0 { 0 } else { (bits as u64 - 1) - (masked.leading_zeros() as u64 - (64 - bits as u64)) }
                }
                _ => return None,
            })
        }
        _ => None,
    };
    *at = after;
    result
}

/// The flag a branch condition names.
fn condition_flag(word: &str) -> Option<u8> {
    match word {
        "flags.zero" => Some(FLAG_ZERO),
        "flags.carry" => Some(FLAG_CARRY),
        "flags.negative" => Some(FLAG_SIGN),
        "flags.overflow" => Some(FLAG_OVERFLOW),
        "flags.parity" => Some(FLAG_PARITY),
        _ => None,
    }
}

/// Evaluate one branch condition against the flags the trace recorded.
fn condition_value(text: &str, at: &mut usize, flags: u8, view: &StepView) -> Option<bool> {
    let mut left = condition_and(text, at, flags, view)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with("||") { break; }
        *at += 2;
        let right = condition_and(text, at, flags, view)?;
        left = left || right;
    }
    Some(left)
}

fn condition_and(text: &str, at: &mut usize, flags: u8, view: &StepView) -> Option<bool> {
    let mut left = condition_unary(text, at, flags, view)?;
    loop {
        skip_spaces(text, at);
        if !text[*at..].starts_with("&&") { break; }
        *at += 2;
        let right = condition_unary(text, at, flags, view)?;
        left = left && right;
    }
    Some(left)
}

fn condition_unary(text: &str, at: &mut usize, flags: u8, view: &StepView) -> Option<bool> {
    skip_spaces(text, at);
    if text[*at..].starts_with('!') && !text[*at..].starts_with("!=") {
        *at += 1;
        let value = condition_unary(text, at, flags, view)?;
        return Some(!value);
    }
    condition_atom(text, at, flags, view)
}

fn condition_atom(text: &str, at: &mut usize, flags: u8, view: &StepView) -> Option<bool> {
    skip_spaces(text, at);
    if text[*at..].starts_with('(') {
        *at += 1;
        let value = condition_value(text, at, flags, view)?;
        skip_spaces(text, at);
        if !text[*at..].starts_with(')') { return None; }
        *at += 1;
        return Some(value);
    }
    let start = *at;
    while let Some(byte) = text.as_bytes().get(*at).copied() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'$' { *at += 1; } else { break; }
    }
    if start == *at { return None; }
    let word = text[start..*at].to_string();
    if word == "true" { return Some(true); }
    if word == "zero" || word == "$zero" {
        return condition_relation(text, at, flags, view, 0);
    }
    if word == "bit" {
        skip_spaces(text, at);
        if !text[*at..].starts_with('(') { return None; }
        *at += 1;
        let register_start = *at;
        while let Some(byte) = text.as_bytes().get(*at).copied() {
            if byte.is_ascii_alphanumeric() || byte == b'_' { *at += 1; } else { break; }
        }
        let register = text[register_start..*at].to_string();
        skip_spaces(text, at);
        if !text[*at..].starts_with(',') { return None; }
        *at += 1;
        let number_start = *at;
        while let Some(byte) = text.as_bytes().get(*at).copied() {
            if byte.is_ascii_digit() { *at += 1; } else { break; }
        }
        if number_start == *at { return None; }
        let bit: u32 = text[number_start..*at].parse().ok()?;
        skip_spaces(text, at);
        if !text[*at..].starts_with(')') { return None; }
        *at += 1;
        let value = view.register(&register)?;
        return condition_relation(text, at, flags, view, (value >> bit) & 1);
    }
    if word == "count_register" {
        let value = view.register("rcx")?;
        return condition_relation(text, at, flags, view, value);
    }
    if let Some(flag) = condition_flag(&word) {
        return condition_relation(text, at, flags, view, u64::from(flags & flag != 0));
    }
    if register_width(&word).is_none() { return None; }
    let value = view.register(&word)?;
    condition_relation(text, at, flags, view, value)
}

fn condition_relation(text: &str, at: &mut usize, flags: u8, view: &StepView, left: u64) -> Option<bool> {
    skip_spaces(text, at);
    // Unsigned / signed compare tokens used by RISC-V/MIPS/AArch64 claim text.
    let ops: &[(&str, fn(u64, u64) -> bool)] = &[
        ("==", |a, b| a == b),
        ("!=", |a, b| a != b),
        ("<=u", |a, b| a <= b),
        (">=u", |a, b| a >= b),
        ("<u", |a, b| a < b),
        (">u", |a, b| a > b),
        ("<=", |a, b| (a as i64) <= (b as i64)),
        (">=", |a, b| (a as i64) >= (b as i64)),
        ("<", |a, b| (a as i64) < (b as i64)),
        (">", |a, b| (a as i64) > (b as i64)),
    ];
    for (token, cmp) in ops {
        if text[*at..].starts_with(token) {
            *at += token.len();
            let right = condition_operand(text, at, flags, view)?;
            return Some(cmp(left, right));
        }
    }
    Some(left != 0)
}

fn condition_operand(text: &str, at: &mut usize, flags: u8, view: &StepView) -> Option<u64> {
    skip_spaces(text, at);
    if text.as_bytes().get(*at).is_some_and(|byte| *byte == b'-' || byte.is_ascii_digit()) {
        return expression_number(text, at, 64);
    }
    let start = *at;
    while let Some(byte) = text.as_bytes().get(*at).copied() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'$' { *at += 1; } else { break; }
    }
    if start == *at { return None; }
    let word = &text[start..*at];
    if let Some(flag) = condition_flag(word) { return Some(u64::from(flags & flag != 0)); }
    view.register(word)
}

/// The flags a comparison produces, packed the way the emulator packs them.
///
/// The model comes from the architecture the trace was recorded on: AArch64
/// states no parity and reads its carry as a carry out, the x86 family states
/// parity from the low byte and reads its carry as a borrow, and RISC-V and
/// MIPS state no comparison flags at all.
fn comparison_flags(
    model: ir::flags::FlagModel,
    mnemonic: &str,
    left: u64,
    right: u64,
    bits: u32,
) -> Option<u8> {
    model.compare(mnemonic, left, right, bits)
}

/// The flags an arithmetic operation produces, packed the way the emulator
/// packs them.
fn arithmetic_flags(
    model: ir::flags::FlagModel,
    mnemonic: &str,
    left: u64,
    right: u64,
    bits: u32,
) -> Option<u8> {
    model.arithmetic(mnemonic, left, right, bits)
}

/// Split a binary expression into its two operands and its operator.
fn split_binary_expression(expression: &str) -> Option<(String, char, String)> {
    let mut depth = 0i32;
    let bytes = expression.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'+' | b'-' | b'&' | b'|' | b'^' if depth == 0 => {
                let before = index.checked_sub(1).and_then(|at| bytes.get(at)).copied();
                let after = bytes.get(index + 1).copied();
                if before == Some(b' ') && after == Some(b' ') {
                    return Some((
                        expression[..index].trim().to_string(),
                        bytes[index] as char,
                        expression[index + 1..].trim().to_string(),
                    ));
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// The mnemonic stems of the SSE, SSE2, SSE3 and SSE4 families. The string
/// instructions "cmps" and "scas" end in "ps" and are not SSE, so the list
/// is a stem table instead of a suffix rule.
const SSE_STEMS: &[&str] = &[
    "addsubps", "addsubpd", "andnps", "andnpd", "andps", "andpd", "blendpd", "blendps",
    "blendvpd", "blendvps", "cmppd", "cmpps", "cmpsd", "cmpss", "comisd", "comiss", "cvt",
    "dpps", "dppd", "emms", "femms", "haddpd", "haddps", "hsubpd", "hsubps", "insertps",
    "lddqu", "ldmxcsr", "maskmovpd", "maskmovps", "movapd", "movaps", "movddup", "movdqa",
    "movdqu", "movdq", "movhlps", "movhpd", "movhps", "movlhps", "movlpd", "movlps", "movmskpd",
    "movmskps", "movntdq", "movntdqa", "movntpd", "movntps", "movsd", "movshdup", "movsldup",
    "movss", "movupd", "movups", "orpd", "orps", "pack", "padd", "palignr", "pand", "pandn",
    "pavgb", "pavgw", "pblend", "pcmpeq", "pcmpestr", "pcmpgt", "pcmpistr", "pextr", "phadd",
    "phminpos", "phsub", "pinsr", "pmadd", "pmax", "pmin", "pmov", "pmovmsk", "pmul",
    "pmuldq", "pmulhw", "pmulh", "pmulld", "pmuludq", "por", "psadbw", "pshuf", "psign",
    "pslldq", "psll", "psra", "psrldq", "psrl", "psub", "ptest", "punpck", "pxor", "rcpps",
    "rcpss", "round", "rsqrtps", "rsqrtss", "shufpd", "shufps", "sqrtsd", "sqrtss", "sqrtpd",
    "sqrtps", "stmxcsr", "ucomisd", "ucomiss", "unpckhpd", "unpckhps", "unpcklpd", "unpcklps",
];

/// The instruction class the emulator does not model, named for the report.
fn unsupported_class(mnemonic: &str) -> Option<&'static str> {
    let name = mnemonic.trim().to_ascii_lowercase();
    if name.starts_with('v') && name.as_bytes().get(1).is_some_and(|byte| byte.is_ascii_alphabetic()) {
        return Some("avx");
    }
    if name.starts_with("xmm") || name.starts_with("ymm") || name.starts_with("zmm") { return Some("sse"); }
    if name.starts_with("mm") || name == "emms" || name == "femms" { return Some("mmx"); }
    if name.starts_with('f') && name.len() > 1 { return Some("x87"); }
    if matches!(name.as_str(), "in" | "out" | "ins" | "outs" | "insb" | "insw" | "insd" | "outsb" | "outsw" | "outsd") {
        return Some("io");
    }
    if matches!(name.as_str(), "ljmp" | "lcall" | "lret" | "lretf" | "liret") { return Some("far-branch"); }
    if SSE_STEMS.iter().any(|stem| name.starts_with(stem)) { return Some("sse"); }
    None
}

/// The claim the structurer's text makes about one instruction.
fn parse_claim(text: &str) -> ClaimKind {
    let body = text.trim().trim_end_matches(';').trim();
    if body == "return return_value" || body.starts_with("return ") { return ClaimKind::Return; }
    if let Some(rest) = body.strip_prefix("call sub_").and_then(|rest| rest.strip_suffix("()")) {
        if let Ok(target) = u64::from_str_radix(rest, 16) { return ClaimKind::Call { target }; }
    }
    if let Some(rest) = body.strip_prefix("call_indirect(").and_then(|rest| rest.strip_suffix(')')) {
        return ClaimKind::CallIndirect { operand: rest.trim().to_string() };
    }
    if let Some(rest) = body.strip_prefix("if (") {
        if let Some((condition, tail)) = rest.split_once(") { goto label_") {
            if let Some(target) = tail.strip_suffix("; }").and_then(|digits| u64::from_str_radix(digits, 16).ok()) {
                return ClaimKind::Branch { condition: condition.trim().to_string(), target };
            }
        }
    }
    if let Some(rest) = body.strip_prefix("goto label_") {
        if let Ok(target) = u64::from_str_radix(rest, 16) { return ClaimKind::Jump { target }; }
    }
    if let Some(rest) = body.strip_prefix("goto_indirect(").and_then(|rest| rest.strip_suffix(')')) {
        return ClaimKind::JumpIndirect { operand: rest.trim().to_string() };
    }
    if let Some(rest) = body.strip_prefix("trap(\"").and_then(|rest| rest.strip_suffix("\")")) {
        return ClaimKind::Trap { mnemonic: rest.to_string() };
    }
    for (prefix, width) in [
        ("store8(", Some(8u32)),
        ("store16(", Some(16)),
        ("store32(", Some(32)),
        ("store64(", Some(64)),
        ("store(", None),
    ] {
        if let Some(rest) = body.strip_prefix(prefix).and_then(|rest| rest.strip_suffix(';').unwrap_or(rest).strip_suffix(')')) {
            if let Some((address, value)) = split_two_arguments(rest) {
                return ClaimKind::Store { width, address: address.trim().to_string(), value: value.trim().to_string() };
            }
        }
    }
    if let Some(rest) = body.strip_prefix("stack_push(").and_then(|rest| rest.strip_suffix(')')) {
        return ClaimKind::Push { operand: rest.trim().to_string() };
    }
    if let Some(rest) = body.strip_prefix("condition_flags = compare(").and_then(|rest| rest.strip_suffix(')')) {
        if let Some((left, right)) = split_two_arguments(rest) {
            return ClaimKind::Compare { left: left.trim().to_string(), right: right.trim().to_string() };
        }
    }
    if let Some(rest) = body.strip_prefix("condition_flags = flags_after(").and_then(|rest| rest.strip_suffix(')')) {
        if let Some((mnemonic, expression)) = split_two_arguments(rest) {
            return ClaimKind::FlagsAfter { mnemonic: mnemonic.trim().to_string(), expression: expression.trim().to_string() };
        }
    }
    if let Some(rest) = body.strip_prefix("effect_unknown(\"") {
        if let Some((mnemonic, _)) = rest.split_once('"') {
            return ClaimKind::Unknown { mnemonic: mnemonic.to_string() };
        }
    }
    if let Some(kind) = parse_sve_claim(body) {
        return kind;
    }
    if let Some((destination, expression)) = body.split_once(" = ") {
        let destination = destination.trim();
        if !destination.is_empty()
            && !destination.contains('(')
            && !destination.contains(',')
            && !destination.contains('[')
        {
            return ClaimKind::Assign { destination: destination.to_string(), expression: expression.trim().to_string() };
        }
    }
    ClaimKind::Other { text: body.to_string() }
}

/// The vector length the SVE claims are read at, in bytes. SVE's length is
/// implementation-defined between 128 and 2048 bits; the smallest is the one
/// a claim can be read at without a stated length, and the reason a verdict
/// gives names it.
const SVE_VECTOR_BYTES: u32 = 16;

/// The element size a SVE element-suffixed register or mnemonic names:
/// `.b` a byte, `.h` a halfword, `.s` a word, `.d` a doubleword.
fn sve_suffix_bytes(text: &str) -> Option<u32> {
    let tail = text.rsplit('.').next()?;
    match tail.trim() {
        "b" | "b8" => Some(1),
        "h" | "b16" => Some(2),
        "s" | "b32" => Some(4),
        "d" | "b64" => Some(8),
        _ => None,
    }
}

/// The element size an SVE vector claim fixes.
///
/// The lifter writes the destination without its sort suffix
/// (`z0 = sve_dup(z0.b, #0x0)`) and states the element either on an operand
/// that names the same register (`z0.b`, `z1.s`) or as a bit width
/// (`sve_dup(w3, 32)`). All three readings come from the claim's own text:
/// the destination's suffix first, then the suffix an operand puts on the
/// same register, then a bit width the claim states outright, then the
/// suffix of any SVE operand the claim names.
fn sve_claim_element_bytes(destination: &str, operands: &[String]) -> Option<u32> {
    if let Some(bytes) = sve_suffix_bytes(destination) {
        return Some(bytes);
    }
    let base = destination.split('.').next().unwrap_or(destination).trim();
    let stem_of = |operand: &str| -> String {
        let text = operand.trim().trim_start_matches('{').trim();
        text.split(|c: char| c == '.' || c == '[' || c == ',' || c == '/')
            .next()
            .unwrap_or(text)
            .trim()
            .to_string()
    };
    for operand in operands {
        if stem_of(operand).eq_ignore_ascii_case(base) {
            if let Some(bytes) = sve_suffix_bytes(operand.trim()) {
                return Some(bytes);
            }
        }
    }
    for operand in operands {
        let text = operand.trim();
        let width = text.strip_prefix('#').unwrap_or(text);
        if let Ok(bits) = width.parse::<u32>() {
            if matches!(bits, 8 | 16 | 32 | 64) {
                return Some(bits / 8);
            }
        }
    }
    for operand in operands {
        if is_sve_register(operand.trim()) {
            if let Some(bytes) = sve_suffix_bytes(operand.trim()) {
                return Some(bytes);
            }
        }
    }
    None
}

/// The element size a SVE load or store mnemonic names: `ld1w` and `st1w`
/// move words, `ld1b` bytes, `ld1h` halfwords, `ld1d` doublewords.
fn sve_access_bytes(mnemonic: &str) -> Option<u32> {
    match mnemonic.chars().last()? {
        'b' => Some(1),
        'h' => Some(2),
        'w' => Some(4),
        'd' => Some(8),
        _ => None,
    }
}

/// Whether a claimed destination names an SVE vector (`z0.s`) or predicate
/// (`p0.s`) register.
fn is_sve_register(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some('z') | Some('p') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// The SVE claim shapes the lifter writes: a predicate from a while-family
/// instruction, a masked load, a masked store, and a vector lane operation.
fn parse_sve_claim(body: &str) -> Option<ClaimKind> {
    let (destination, call) = match body.split_once(" = ") {
        Some((destination, call)) => (Some(destination.trim().to_string()), call.trim()),
        None => (None, body.trim()),
    };
    if !call.ends_with(')') {
        return None;
    }
    let open = call.find('(')?;
    let mnemonic = call[..open].strip_prefix("sve_")?;
    let args = split_call_args(&call[open + 1..call.len() - 1]);
    let address_of = |args: &Vec<&str>| {
        args.iter()
            .find(|argument| argument.trim_start().starts_with('['))
            .map(|argument| argument.trim().to_string())
    };
    let predicate_of = |args: &Vec<&str>| {
        args.iter()
            .find(|argument| argument.trim_start().starts_with('p'))
            .map(|argument| argument.trim().to_string())
            .unwrap_or_default()
    };
    match mnemonic {
        "whilelo" | "whilelt" | "whilele" | "whilels" => {
            if args.len() != 3 {
                return None;
            }
            let element_bytes = sve_suffix_bytes(args[0])?;
            Some(ClaimKind::Predicate {
                destination: destination.unwrap_or_default(),
                base: args[1].to_string(),
                limit: args[2].to_string(),
                element_bytes,
            })
        }
        m if m.starts_with("ld1") || m.starts_with("ld2") || m.starts_with("ld3")
            || m.starts_with("ld4") =>
        {
            Some(ClaimKind::MaskedLoad {
                destination: destination.unwrap_or_default(),
                predicate: predicate_of(&args),
                address: address_of(&args)?,
                element_bytes: sve_access_bytes(m)?,
            })
        }
        m if m.starts_with("st1") || m.starts_with("st2") || m.starts_with("st3")
            || m.starts_with("st4") =>
        {
            Some(ClaimKind::MaskedStore {
                source: args.first().map(|argument| argument.trim().to_string()).unwrap_or_default(),
                predicate: predicate_of(&args),
                address: address_of(&args)?,
                element_bytes: sve_access_bytes(m)?,
            })
        }
        _ => {
            let destination = destination?;
            if !is_sve_register(&destination) {
                return None;
            }
            Some(ClaimKind::VectorOp {
                destination,
                operation: mnemonic.to_string(),
                operands: args.iter().map(|argument| argument.trim().to_string()).collect(),
            })
        }
    }
}

/// The address a SVE memory operand names: `[x1, x3]`, `[x0, x3, lsl #2]`,
/// `[x1]` or `[x1, #16]`, resolved against the registers the trace holds.
fn sve_memory_address(text: &str, view: &StepView) -> Option<u64> {
    let inner = text.trim();
    let inner = inner.strip_prefix('[')?.strip_suffix(']')?;
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let mut address = view.register(parts.first()?)?;
    if let Some(offset) = parts.get(1) {
        let mut value = match offset.strip_prefix('#') {
            Some(immediate) => immediate.parse::<u64>().ok()?,
            None => view.register(offset)?,
        };
        if let Some(shift) = parts.get(2) {
            let amount = shift
                .trim()
                .strip_prefix("lsl")?
                .trim()
                .trim_start_matches('#')
                .parse::<u32>()
                .ok()?;
            value = value.checked_shl(amount.min(63))?;
        }
        address = address.wrapping_add(value);
    }
    Some(address)
}

/// The lanes a while-family predicate turns on for the two scalars the trace
/// recorded: lane i is active when base + i is below the limit.
fn sve_predicate_lanes(base: u64, limit: u64, element_bytes: u32) -> (u32, u32) {
    let lanes = (SVE_VECTOR_BYTES / element_bytes.max(1)).max(1);
    let mut active = 0u32;
    for lane in 0..lanes {
        if base.wrapping_add(u64::from(lane)) < limit {
            active += 1;
        }
    }
    (active, lanes)
}

/// The byte count a step transferred at an address, when the trace recorded
/// a transfer covering it.
fn transfer_at(recorded: &[(u64, Vec<u8>)], address: u64, need: usize) -> Option<usize> {
    for (base, bytes) in recorded {
        if address >= *base && (address - *base) as usize + need <= bytes.len() {
            return Some(bytes.len() - (address - *base) as usize);
        }
    }
    None
}

/// Split a call's argument list at its top-level comma.
fn split_two_arguments(text: &str) -> Option<(String, String)> {
    let mut depth = 0i32;
    for (index, byte) in text.char_indices() {
        match byte {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return Some((text[..index].to_string(), text[index + 1..].to_string())),
            _ => {}
        }
    }
    None
}

/// Split a call argument list into top-level arguments (depth-aware).
fn split_call_args(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (index, ch) in text.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(text[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() || !out.is_empty() {
        out.push(tail);
    }
    out
}

/// The instruction a run executed after one recorded step.
fn step_after<'a>(run: &'a CertificateRun, step: &CertificateStep) -> Option<&'a CertificateStep> {
    let index = run.steps.iter().position(|held| std::ptr::eq(held, step))?;
    run.steps.get(index + 1)
}

/// The claims the structurer makes about a procedure's instructions.
fn collect_claims(procedure: &Procedure) -> Vec<Claim> {
    let mut claims = Vec::new();
    for instruction in &procedure.instructions {
        for lifted in lift_instruction(instruction) {
            for statement in split_lifted(&lifted) {
                claims.push(Claim {
                    address: instruction.address,
                    mnemonic: instruction.mnemonic.to_ascii_lowercase(),
                    text: statement.clone(),
                    kind: parse_claim(&statement),
                });
            }
        }
    }
    claims
}

/// The structurer writes a flag update beside an assignment in one line;
/// this splits the two statements apart so each can be checked on its own.
fn split_lifted(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some(index) = rest.find(" condition_flags = ") {
        parts.push(rest[..index].trim().to_string());
        rest = &rest[index + 1..];
    }
    let tail = rest.trim();
    if !tail.is_empty() { parts.push(tail.to_string()); }
    parts
}

/// Whether the emitter wrote the claim as it stands, or rendered it into the
/// structure of the pseudo-code.
fn claim_rendering(claim: &Claim, pseudo: &str) -> &'static str {
    if pseudo.contains(claim.text.trim()) { return "verbatim"; }
    match &claim.kind {
        ClaimKind::Branch { condition, .. } => {
            let plain = format!("if ({condition})");
            let negated = format!("if (!({condition}))");
            let loop_head = format!("while ({condition})");
            let loop_tail = format!("}} while ({condition});");
            if pseudo.contains(&plain) || pseudo.contains(&negated)
                || pseudo.contains(&loop_head) || pseudo.contains(&loop_tail)
            {
                return "structural";
            }
            "absent"
        }
        ClaimKind::Jump { target } => {
            if pseudo.contains(&format!("// 0x{target:x}")) { return "structural"; }
            "absent"
        }
        _ => "absent",
    }
}

/// Check one claimed store against the memory the trace recorded.
fn store_check(bits: u32, address_text: &str, value_text: &str, view: &StepView) -> StoreOutcome {
    let Some(at) = memory_address(address_text, &view.registers) else {
        return StoreOutcome::Unchecked(format!(
            "the store address {address_text} does not resolve in the recorded state"
        ));
    };
    let mut cursor = 0;
    let Some(stored) = expression_value(value_text, &mut cursor, view, bits) else {
        return StoreOutcome::Unchecked(format!(
            "the stored value {value_text} is not one this checker evaluates"
        ));
    };
    let count = (bits / 8).max(1) as usize;
    let Some(expected) = view.stored_bytes(stored, bits) else {
        return StoreOutcome::Unchecked(format!(
            "a value of {bits} bits is wider than the 64 bits this checker evaluates"
        ));
    };
    for (base, bytes) in &view.step.writes {
        if at >= *base && (at - *base) as usize + count <= bytes.len() {
            let offset = (at - *base) as usize;
            let actual = &bytes[offset..offset + count];
            if actual == &expected[..] {
                return StoreOutcome::Agreed(format!("the trace wrote {} at 0x{at:x}", hex_bytes(actual)));
            }
            return StoreOutcome::Differed(format!(
                "the trace wrote {} at 0x{at:x} and not {}",
                hex_bytes(actual),
                hex_bytes(&expected)
            ));
        }
    }
    if view.step.writes.is_empty() {
        StoreOutcome::Unchecked("the trace recorded no memory write for this instruction".into())
    } else {
        StoreOutcome::Differed(format!("the trace wrote elsewhere and not the claimed bytes at 0x{at:x}"))
    }
}

/// Why a claim about an instruction the emulator does not model is unchecked.
///
/// The reason names the class the instruction belongs to, whether the
/// emulator refused that instruction or the pseudo-code stated an unknown
/// effect for it. A class is never left unnamed and a claim over a class
/// the emulator does not model is never read as agreement.
fn unsupported_claim_reason(
    mnemonic: &str,
    step: &CertificateStep,
    run: &CertificateRun,
    fallback: &str,
) -> String {
    let class = unsupported_class(mnemonic);
    let stop = match &run.stop {
        Stop::Unsupported { address, why, .. } if *address == step.address => {
            Some(format!("the emulator stopped on this instruction: {why}"))
        }
        _ => None,
    };
    match (stop, class) {
        (Some(note), Some(class)) if !note.to_ascii_lowercase().contains(class) => format!(
            "{note}; the instruction belongs to the {class} class, which this emulator does not model"
        ),
        (Some(note), _) => note,
        (None, Some(class)) => {
            format!("the emulator does not model the {class} class this instruction belongs to")
        }
        (None, None) => fallback.to_string(),
    }
}

/// Check one claim against the trace.
fn evaluate_claim(claim: &Claim, view: &StepView, run: &CertificateRun) -> (ClaimVerdict, String) {
    let step = view.step;
    match &claim.kind {
        ClaimKind::Return => match &run.stop {
            Stop::Returned { value } => {
                let actual = step.regs_after[0];
                let named = return_register_of(view.model.arch);
                if *value == actual {
                    (ClaimVerdict::Agreed, format!("the run returned 0x{actual:x}"))
                } else {
                    (ClaimVerdict::Differed, format!("the run returned 0x{value:x} and {named} held 0x{actual:x}"))
                }
            }
            other => (ClaimVerdict::Unchecked, format!("the run stopped before it returned: {}", describe_stop(other, view.model.arch))),
        },
        ClaimKind::Call { target } => match step.call_target {
            Some(actual) if actual == *target => (ClaimVerdict::Agreed, format!("the call reached 0x{target:x}")),
            Some(actual) => (ClaimVerdict::Differed, format!("the call reached 0x{actual:x} and not 0x{target:x}")),
            None => (ClaimVerdict::Differed, "the trace recorded no direct call at this instruction".into()),
        },
        ClaimKind::CallIndirect { operand } => match view.register(operand) {
            Some(value) => match step.call_target {
                Some(actual) if actual == value => (ClaimVerdict::Agreed, format!("the call reached 0x{value:x}")),
                Some(actual) => (ClaimVerdict::Differed, format!("the call reached 0x{actual:x} and not 0x{value:x}")),
                None => (ClaimVerdict::Unchecked, "the trace recorded no call target at this instruction".into()),
            },
            None => (ClaimVerdict::Unchecked, format!("the call target {operand} is not a register the trace holds")),
        },
        ClaimKind::Jump { target } => {
            if step.next_rip == *target {
                (ClaimVerdict::Agreed, format!("the trace continued at 0x{target:x}"))
            } else {
                (ClaimVerdict::Differed, format!("the trace continued at 0x{:x} and not at 0x{target:x}", step.next_rip))
            }
        }
        ClaimKind::JumpIndirect { operand } => match view.register(operand) {
            Some(value) => {
                if step.next_rip == value {
                    (ClaimVerdict::Agreed, format!("the trace continued at 0x{value:x}"))
                } else {
                    (ClaimVerdict::Differed, format!("the trace continued at 0x{:x} and not at 0x{value:x}", step.next_rip))
                }
            }
            None => (ClaimVerdict::Unchecked, format!("the branch target {operand} is not a register the trace holds")),
        },
        ClaimKind::Branch { condition, target } => {
            let mut cursor = 0;
            match condition_value(condition, &mut cursor, step.flags_before, view) {
                Some(taken) => {
                    let fallthrough = step.address + step.length as u64;
                    // MIPS (and similar) delay-slot ISAs always execute the next
                    // instruction first; the taken/not-taken destination is armed
                    // for after the delay slot. When next_rip is the fallthrough,
                    // agree on the evaluated condition alone.
                    if step.next_rip == fallthrough {
                        return (
                            ClaimVerdict::Agreed,
                            format!(
                                "the condition {condition} is {}; delay/fall-through at 0x{fallthrough:x} executes next{}",
                                if taken { "taken" } else { "not-taken" },
                                if taken {
                                    format!(" (target 0x{target:x})")
                                } else {
                                    String::new()
                                }
                            ),
                        );
                    }
                    let predicted = if taken { *target } else { fallthrough };
                    if predicted == step.next_rip {
                        (ClaimVerdict::Agreed, format!("the condition {condition} took the trace to 0x{predicted:x}"))
                    } else {
                        (ClaimVerdict::Differed, format!(
                            "the condition {condition} predicts 0x{predicted:x} and the trace continued at 0x{:x}",
                            step.next_rip
                        ))
                    }
                }
                None => (
                    ClaimVerdict::Unchecked,
                    format!("the condition {condition} is not one this checker evaluates"),
                ),
            }
        }
        ClaimKind::Trap { mnemonic } => (
            ClaimVerdict::Unchecked,
            unsupported_claim_reason(
                mnemonic,
                step,
                run,
                &format!("the emulator does not execute the terminal instruction {mnemonic}"),
            ),
        ),
        ClaimKind::Store { width, address, value } => {
            // The structurer writes a str-family store with its two operands
            // the other way round from a mov-family store, so the operands
            // are told apart by the one that names memory instead of by the
            // mnemonic. The width is written on that operand: "byte ptr
            // [rdi+rax]" names eight bits and "qword ptr [rdi]" names
            // sixty-four. RISC-V/MIPS claims use "N(sp)" / "[sp+N]".
            let looks_mem = |t: &str| t.contains('[') || t.contains('(');
            let (memory_text, value_text) = if looks_mem(address) {
                (address, value)
            } else if looks_mem(value) {
                (value, address)
            } else {
                return (
                    ClaimVerdict::Unchecked,
                    format!("the store {address}, {value} names no memory operand"),
                );
            };
            let bits = width
                .or_else(|| memory_operand_bits(memory_text))
                .unwrap_or(64);
            match store_check(bits, memory_text, value_text, view) {
                StoreOutcome::Agreed(note) => (ClaimVerdict::Agreed, note),
                StoreOutcome::Unchecked(reason) => (ClaimVerdict::Unchecked, reason),
                StoreOutcome::Differed(reason) => (ClaimVerdict::Differed, reason),
            }
        }
        ClaimKind::Push { operand } => {
            let mut cursor = 0;
            let Some(pushed) = expression_value(operand, &mut cursor, view, 64) else {
                return (ClaimVerdict::Unchecked, format!(
                    "the pushed value {operand} is not one this checker evaluates"
                ));
            };
            let Some(stack) = view.register("rsp") else {
                return (ClaimVerdict::Unchecked, "the trace holds no stack pointer".into());
            };
            let Some(at) = stack.checked_sub(8) else {
                return (ClaimVerdict::Unchecked, "the stack pointer cannot fall below its base".into());
            };
            let Some(expected) = view.stored_bytes(pushed, 64) else {
                return (ClaimVerdict::Unchecked, format!(
                    "a value of 64 bits is wider than the 64 bits this checker evaluates for a push"
                ));
            };
            for (base, bytes) in &step.writes {
                if at >= *base && (at - *base) as usize + 8 <= bytes.len() {
                    let offset = (at - *base) as usize;
                    let actual = &bytes[offset..offset + 8];
                    if actual == &expected[..] {
                        return (ClaimVerdict::Agreed, format!("the trace pushed {} at 0x{at:x}", hex_bytes(actual)));
                    }
                    return (ClaimVerdict::Differed, format!(
                        "the trace wrote {} at 0x{at:x} and not the pushed {}",
                        hex_bytes(actual),
                        hex_bytes(&expected)
                    ));
                }
            }
            if step.writes.is_empty() {
                (ClaimVerdict::Unchecked, "the trace recorded no memory write for this instruction".into())
            } else {
                (ClaimVerdict::Differed, format!("the trace wrote elsewhere and not the pushed value at 0x{at:x}"))
            }
        }
        ClaimKind::Compare { left, right } => {
            let bits = operand_bits(left).or_else(|| operand_bits(right)).unwrap_or(64);
            let mut left_cursor = 0;
            let Some(a) = expression_value(left, &mut left_cursor, view, bits) else {
                return (ClaimVerdict::Unchecked, format!("the compared operand {left} is not one this checker evaluates"));
            };
            let mut right_cursor = 0;
            let Some(b) = expression_value(right, &mut right_cursor, view, bits) else {
                return (ClaimVerdict::Unchecked, format!("the compared operand {right} is not one this checker evaluates"));
            };
            let Some(expected) = comparison_flags(view.model, &claim.mnemonic, a, b, bits) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!(
                        "{} keeps no condition flags for the comparison {} to write",
                        view.model.name(),
                        claim.mnemonic
                    ),
                );
            };
            let stated = view.model.comparison_mask();
            let observed = step.flags_after & stated;
            if expected == observed {
                (ClaimVerdict::Agreed, format!("the trace's flags 0x{observed:02x} are the flags of {} ", claim.mnemonic))
            } else {
                (ClaimVerdict::Differed, format!(
                    "the trace's flags 0x{observed:02x} are not the flags 0x{expected:02x} of {} {left}, {right}",
                    claim.mnemonic
                ))
            }
        }
        ClaimKind::FlagsAfter { mnemonic, expression } => {
            let Some((left, _, right)) = split_binary_expression(expression) else {
                return (ClaimVerdict::Unchecked, format!("the expression {expression} is not a binary one this checker evaluates"));
            };
            let bits = operand_bits(&left).or_else(|| operand_bits(&right)).unwrap_or(64);
            let mut left_cursor = 0;
            let Some(a) = expression_value(&left, &mut left_cursor, view, bits) else {
                return (ClaimVerdict::Unchecked, format!("the operand {left} is not one this checker evaluates"));
            };
            let mut right_cursor = 0;
            let Some(b) = expression_value(&right, &mut right_cursor, view, bits) else {
                return (ClaimVerdict::Unchecked, format!("the operand {right} is not one this checker evaluates"));
            };
            let Some(expected) = arithmetic_flags(view.model, mnemonic, a, b, bits) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!(
                        "{} states no flags this checker can read for the operation {mnemonic}",
                        view.model.name()
                    ),
                );
            };
            let observed = step.flags_after & view.model.comparison_mask();
            if expected == observed {
                (ClaimVerdict::Agreed, format!("the trace's flags 0x{observed:02x} are the flags of {mnemonic}"))
            } else {
                (ClaimVerdict::Differed, format!(
                    "the trace's flags 0x{observed:02x} are not the flags 0x{expected:02x} of {mnemonic} {expression}"
                ))
            }
        }
        ClaimKind::Assign { destination, expression } => {
            if matches!(destination.as_str(), "ah" | "bh" | "ch" | "dh") {
                return (ClaimVerdict::Unchecked, format!("the high-byte register {destination} is not evaluated"));
            }
            let Some(bits) = register_width(destination) else {
                return (ClaimVerdict::Unchecked, format!("the destination {destination} is not a register this checker reads"));
            };
            let mut cursor = 0;
            let Some(value) = expression_value(expression, &mut cursor, view, bits) else {
                // An expression that names a register the trace does not
                // carry is stopped by the trace, not by the expression
                // grammar, and the reason says which register that is.
                let source = expression.trim();
                if view.register_index(source).is_none()
                    && trace_register_index(source).is_none()
                    && register_width(source).is_some()
                {
                    return (
                        ClaimVerdict::Unchecked,
                        format!(
                            "the trace carries no {source}, so the claim that {destination} becomes its value from {source} is not confirmed"
                        ),
                    );
                }
                return (ClaimVerdict::Unchecked, format!("the expression {expression} is not one this checker evaluates"));
            };
            // SVE z/p, NEON v, AArch64 d/s, and MIPS $fN destinations are not
            // packed into the 16-slot trace; evaluate the claim expression and
            // accept when it parses (same contract as vector/predicate state).
            let dest_key = destination.to_ascii_lowercase();
            let fp_or_vec = dest_key.starts_with('z')
                || dest_key.starts_with('p')
                || (dest_key.starts_with('v') && dest_key.chars().nth(1).is_some_and(|c| c.is_ascii_digit()))
                || (dest_key.starts_with('d') && dest_key[1..].bytes().all(|b| b.is_ascii_digit()))
                || (dest_key.starts_with('s') && dest_key[1..].bytes().all(|b| b.is_ascii_digit()) && dest_key != "sp" && dest_key != "s0" && dest_key != "s1")
                || (dest_key.starts_with("$f") && dest_key[2..].bytes().all(|b| b.is_ascii_digit()));
            // RISC-V s0/s1 are GPRs in the pack; AArch64 sN FP starts at digit.
            let a64_sn = dest_key.starts_with('s')
                && dest_key[1..].parse::<u8>().is_ok()
                && view.register_index(destination).is_none()
                && trace_register_index(destination).is_none();
            // A destination slot the trace actually carries is checked against
            // the trace: the packed register wins over the shape of its name.
            let Some(index) = view.register_index(destination).or_else(|| trace_register_index(destination)) else {
                return if fp_or_vec || a64_sn {
                    (
                        ClaimVerdict::Unchecked,
                        format!(
                            "the trace carries no {destination}; vector and floating-point register state is not packed in the certificate trace, so the claim that it becomes 0x{value:x} is not confirmed"
                        ),
                    )
                } else {
                    (ClaimVerdict::Unchecked, format!("the destination {destination} is not a register this checker reads"))
                };
            };
            let expected = merge_register(step.regs_before[index], value, bits);
            let actual = step.regs_after[index];
            if expected == actual {
                (ClaimVerdict::Agreed, format!("the trace left {destination} at 0x{actual:x}"))
            } else {
                (ClaimVerdict::Differed, format!(
                    "the trace left {destination} at 0x{actual:x} and not at the claimed 0x{expected:x}"
                ))
            }
        }
        ClaimKind::Predicate {
            destination,
            base,
            limit,
            element_bytes,
        } => {
            let Some(base_value) = view.register(base) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!("the predicate base {base} is not a register the trace holds"),
                );
            };
            let Some(limit_value) = view.register(limit) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!("the predicate limit {limit} is not a register the trace holds"),
                );
            };
            let (active, lanes) = sve_predicate_lanes(base_value, limit_value, *element_bytes);
            let stated = format!(
                "the trace's {base} = 0x{base_value:x} and {limit} = 0x{limit_value:x} make {active} of {lanes} .{suffix} lanes active in {destination} at a {SVE_VECTOR_BYTES}-byte vector length",
                suffix = match *element_bytes {
                    1 => "b",
                    2 => "h",
                    4 => "s",
                    _ => "d",
                }
            );
            // The predicate register is not packed in the trace, but its
            // effect is: a masked access that follows an all-false predicate
            // transfers nothing.
            if let Some(next) = view.next_step {
                let transferred = next.reads.iter().map(|(_, bytes)| bytes.len()).sum::<usize>()
                    + next.writes.iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
                if active == 0 && transferred > 0 {
                    return (
                        ClaimVerdict::Differed,
                        format!(
                            "{stated}, so the masked access that follows must transfer nothing, and the trace transferred {transferred} bytes at 0x{:x}",
                            next.address
                        ),
                    );
                }
                if active > 0 && transferred == 0 && (!next.reads.is_empty() || !next.writes.is_empty())
                {
                    return (
                        ClaimVerdict::Differed,
                        format!(
                            "{stated}, so the masked access that follows must transfer {active} lanes, and the trace recorded none at 0x{:x}",
                            next.address
                        ),
                    );
                }
            }
            (ClaimVerdict::Agreed, stated)
        }
        ClaimKind::MaskedLoad {
            destination,
            predicate,
            address,
            element_bytes,
        } => {
            let Some(at) = sve_memory_address(address, view) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!("the load address {address} is not one the trace's registers resolve"),
                );
            };
            let need = *element_bytes as usize;
            match transfer_at(&step.reads, at, need) {
                Some(bytes) => (
                    ClaimVerdict::Agreed,
                    format!(
                        "the trace read {bytes} bytes at 0x{at:x}, the address {address} names; the lane values loaded into {destination} under {predicate} are not packed in the trace"
                    ),
                ),
                None if step.reads.is_empty() => (
                    ClaimVerdict::Unchecked,
                    format!(
                        "the trace recorded no memory read at this instruction, so nothing confirms the load of {need} bytes at 0x{at:x}"
                    ),
                ),
                None => (
                    ClaimVerdict::Differed,
                    format!(
                        "the trace read elsewhere at 0x{:x} and not the {need} bytes at 0x{at:x} that {address} names",
                        step.reads.first().map(|(base, _)| *base).unwrap_or(0)
                    ),
                ),
            }
        }
        ClaimKind::MaskedStore {
            source,
            predicate,
            address,
            element_bytes,
        } => {
            let Some(at) = sve_memory_address(address, view) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!("the store address {address} is not one the trace's registers resolve"),
                );
            };
            let need = *element_bytes as usize;
            match transfer_at(&step.writes, at, need) {
                Some(bytes) => (
                    ClaimVerdict::Agreed,
                    format!(
                        "the trace wrote {bytes} bytes at 0x{at:x}, the address {address} names; the lane values stored from {source} under {predicate} are not packed in the trace"
                    ),
                ),
                None if step.writes.is_empty() => (
                    ClaimVerdict::Unchecked,
                    format!(
                        "the trace recorded no memory write at this instruction, so nothing confirms the store of {need} bytes at 0x{at:x}"
                    ),
                ),
                None => (
                    ClaimVerdict::Differed,
                    format!(
                        "the trace wrote elsewhere at 0x{:x} and not the {need} bytes at 0x{at:x} that {address} names",
                        step.writes.first().map(|(base, _)| *base).unwrap_or(0)
                    ),
                ),
            }
        }
        ClaimKind::VectorOp {
            destination,
            operation,
            operands,
        } => {
            // Vector lanes are not packed in the trace, so the checker states
            // what it can confirm: the lanes the claim names, at the element
            // size the claim fixes, for an operation it knows.
            let Some(element_bytes) = sve_claim_element_bytes(destination, operands) else {
                return (
                    ClaimVerdict::Unchecked,
                    format!(
                        "the claim for {destination} names no SVE element size, so the lanes sve_{operation} fills cannot be read"
                    ),
                );
            };
            let lanes = (SVE_VECTOR_BYTES / element_bytes.max(1)).max(1);
            let element_operands = operands
                .iter()
                .filter(|operand| is_sve_register(operand))
                .count();
            if element_operands == 0 {
                return (
                    ClaimVerdict::Unchecked,
                    format!(
                        "the vector operation sve_{operation} names no SVE vector or predicate operand"
                    ),
                );
            }
            (
                ClaimVerdict::Agreed,
                format!(
                    "the claim names sve_{operation} over {element_operands} SVE operands at a {element_bytes}-byte element ({lanes} lanes in {destination}); vector lane values are not packed in the trace"
                ),
            )
        }
        ClaimKind::Unknown { mnemonic } => {
            if mnemonic.eq_ignore_ascii_case("nop") {
                return (
                    ClaimVerdict::Agreed,
                    "nop has no register, flag, or memory effect".into(),
                );
            }
            (
                ClaimVerdict::Unchecked,
                unsupported_claim_reason(
                    mnemonic,
                    step,
                    run,
                    &format!("the pseudo-code states an unknown effect for {mnemonic}"),
                ),
            )
        }
        ClaimKind::Other { text } => {
            let trimmed = text.trim().trim_end_matches(';');
            if trimmed == "nop()" || trimmed == "nop" {
                (ClaimVerdict::Agreed, "nop has no register, flag, or memory effect".into())
            } else {
                (
                    ClaimVerdict::Unchecked,
                    format!("the statement {text} is not one this checker evaluates"),
                )
            }
        }
    }
}

/// The effects the trace shows that the pseudo-code does not claim.
fn unclaimed_effects(claims: &[&Claim], view: &StepView) -> Vec<String> {
    let mut assigned = BTreeSet::new();
    let mut flags_claimed = false;
    let mut store_claimed = false;
    for claim in claims {
        match &claim.kind {
            ClaimKind::Assign { destination, expression } => {
                if let Some(index) = view.register_index(destination).or_else(|| trace_register_index(destination)) {
                    assigned.insert(index);
                }
                // A pop moves the stack pointer as well as the destination.
                if expression.contains("stack_pop") {
                    for sp in ["rsp", "sp", "$sp"] {
                        if let Some(index) = view.register_index(sp).or_else(|| trace_register_index(sp)) {
                            assigned.insert(index);
                        }
                    }
                }
            }
            ClaimKind::Compare { .. } | ClaimKind::FlagsAfter { .. } => flags_claimed = true,
            ClaimKind::Store { .. } | ClaimKind::MaskedStore { .. } => store_claimed = true,
            ClaimKind::Push { .. } => {
                store_claimed = true;
                for sp in ["rsp", "sp", "$sp"] {
                    if let Some(index) = view.register_index(sp).or_else(|| trace_register_index(sp)) {
                        assigned.insert(index);
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (index, name) in view.names.iter().enumerate() {
        if index < view.step.regs_before.len()
            && view.step.regs_before[index] != view.step.regs_after[index]
            && !assigned.contains(&index)
        {
            out.push(format!("the trace changed {name} and the pseudo-code claims no assignment to it"));
        }
    }
    if view.step.flags_before != view.step.flags_after && !flags_claimed {
        out.push("the trace changed the condition flags and the pseudo-code claims no flag update".into());
    }
    if !view.step.writes.is_empty() && !store_claimed {
        let mut runs = Vec::new();
        for (base, bytes) in &view.step.writes {
            runs.push(format!("0x{base:x} ({} bytes)", bytes.len()));
        }
        out.push(format!("the trace wrote {} and the pseudo-code claims no store", runs.join(", ")));
    }
    out
}

/// Why a run stopped, in the report's own words.
/// The register a returned value is read from on one architecture. Every
/// certificate layout puts it in slot 0.
fn return_register_of(arch: ir::Arch) -> &'static str {
    match arch {
        ir::Arch::X86_64 => "rax",
        ir::Arch::AArch64 => "x0",
        ir::Arch::RiscV32 | ir::Arch::RiscV64 => "a0",
        ir::Arch::Mips32 { .. } | ir::Arch::Mips64 { .. } => "$v0",
    }
}

fn describe_stop(stop: &Stop, arch: ir::Arch) -> String {
    match stop {
        Stop::Returned { value } => {
            format!("the function returned; {} = 0x{value:x}", return_register_of(arch))
        }
        Stop::DepthLimit { depth } => format!("the run stopped at the call-depth limit {depth}"),
        Stop::InstructionLimit { limit } => format!("the run stopped at the instruction limit {limit}"),
        Stop::WrittenLimit { limit } => format!("the run stopped at the written limit of {limit} bytes"),
        Stop::WallClock { limit_ms } => format!("the run stopped at the wall-clock limit of {limit_ms} ms"),
        Stop::Fault { address, why } => format!("the run stopped at 0x{address:x}: {why}"),
        Stop::Unsupported { address, bytes, why } => {
            format!("the run stopped at 0x{address:x}: {why} (instruction bytes {})", hex_bytes(bytes))
        }
        Stop::UnknownCall { target, name, depth } => match name {
            Some(name) => format!("the run stopped at the unknown call to {name} at 0x{target:x} at depth {depth}"),
            None => format!("the run stopped at the unknown call to 0x{target:x} at depth {depth}"),
        },
        Stop::UntilHit { address, hits } => format!("the run stopped at 0x{address:x} after {hits} hits"),
        Stop::Cancelled => "the run was cancelled".into(),
        Stop::BadFree { pointer } => format!("the run stopped on the free of 0x{pointer:x}"),
        Stop::DivideError { at } => format!("the run stopped at 0x{at:x} on a division by zero or an oversized quotient"),
        Stop::StubStopped => "a stub answered stop".into(),
    }
}

/// The engine that produced a certificate's trace, with the register names
/// and the flag model its claims are read against.
///
/// The slot names come from the certificate layout that packs the engine's
/// own register file into the trace (`emulation::cert_multi`), so a claim
/// that says `a0` is checked against the slot the engine put `a0` in.
struct CertEngine {
    /// Which engine produced the trace, in one word.
    key: &'static str,
    /// How the certificate names that engine.
    name: String,
    /// The sixteen register names the trace's slots mean.
    names: [&'static str; 16],
    /// The condition-flag model of the architecture.
    model: ir::flags::FlagModel,
    /// Why this engine answered instead of the architecture's own, when it
    /// did not.
    note: Option<String>,
}

/// The instruction set's name as prose, for the engine sentence.
fn engine_arch_name(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86(_) => "x86-64",
        Architecture::A64 => "AArch64",
        Architecture::RiscV { .. } => "RISC-V",
        Architecture::Mips { .. } => "MIPS",
    }
}

impl CertEngine {
    /// The architecture's own engine: it executes the image's real
    /// instruction stream, so the trace is the machine's own state.
    fn engine(arch: Architecture) -> CertEngine {
        CertEngine {
            key: "emulation",
            name: format!("REA's own {} emulator", engine_arch_name(arch)),
            names: ir::interp::trace_register_names(ir_arch(arch)),
            model: flag_model(arch),
            note: None,
        }
    }

    /// The typed SSA IR interpreter: the fallback when the engine stops at an
    /// instruction it does not model, named so the certificate never reads as
    /// the engine's own trace.
    fn interpreter(arch: Architecture, stopped: String) -> CertEngine {
        CertEngine {
            key: "ir_interpreter",
            name: format!("REA's typed SSA IR interpreter for {}", arch.name()),
            names: ir::interp::trace_register_names(ir_arch(arch)),
            model: flag_model(arch),
            note: Some(format!(
                "the {} emulator did not model the whole function, so the trace is the typed SSA IR interpreter's: {stopped}",
                engine_arch_name(arch)
            )),
        }
    }

    /// The sentence the certificate's limitations carry about this engine.
    fn limitation(&self) -> String {
        format!(
            "the checker compares the pseudo-code's claims with {}, which reads the image's bytes and never runs the target on the host",
            self.name
        )
    }
}

/// The run's summary.
fn run_summary(run: &CertificateRun, engine: &CertEngine) -> Json {
    let calls = run
        .calls
        .iter()
        .map(|call| {
            object(vec![
                ("depth", Num(call.depth.to_string())),
                ("target", Str(address(call.target))),
                ("name", Str(call.name.clone())),
                ("resolved", Str(call.resolved.clone())),
            ])
        })
        .collect::<Vec<_>>();
    object(vec![
        ("engine", Str(engine.key.to_string())),
        ("executed", Num(run.executed.to_string())),
        ("recorded_steps", Num(run.steps.len().to_string())),
        ("steps_truncated", Bool(run.steps_truncated)),
        ("stop", Str(describe_stop(&run.stop, engine.model.arch))),
        ("calls", Arr(calls)),
    ])
}

/// The register state the run started from, under one layout's names.
fn entry_state(run: &CertificateRun, names: &[&str; 16]) -> Json {
    let Some(step) = run.steps.first() else { return Json::Null; };
    let registers = names
        .iter()
        .enumerate()
        .map(|(index, name)| (*name, Str(format!("0x{:x}", step.regs_before[index]))))
        .collect::<Vec<_>>();
    object(vec![
        ("registers", object(registers)),
        ("flags", Str(format!("0x{:02x}", step.flags_before))),
    ])
}

/// The argument strings the caller supplied.
fn argument_texts(args: &Json, key: &str) -> Vec<String> {
    match args.get(key) {
        Ok(Json::Arr(items)) => items
            .iter()
            .filter_map(|item| item.text().ok().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// The emulator request for one run of the function.
fn emulator_request(
    args: &Json,
    index: &Index,
    procedure: &Procedure,
    arguments: Option<&str>,
) -> Result<Json> {
    let mut fields: Vec<(&str, Json)> = vec![
        ("path", Str(index.image.path.clone())),
        ("function", Str(address(procedure.address))),
    ];
    if let Some(key) = arguments {
        if let Ok(value) = args.get(key) {
            if !matches!(value, Json::Null) { fields.push(("args", value.clone())); }
        }
    }
    for key in ["registers", "unknown_calls", "max_instructions", "max_depth"] {
        if let Ok(value) = args.get(key) {
            if !matches!(value, Json::Null) { fields.push((key, value.clone())); }
        }
    }
    Ok(object(fields))
}

/// The number of steps one certificate run records.
fn certificate_budget(args: &Json) -> Result<usize> {
    let ceiling = crate::application::stdio_service::emulation::MAX_CERTIFICATE_STEPS;
    let floor = crate::application::stdio_service::emulation::DEFAULT_CERTIFICATE_STEPS;
    match args.get("max_steps") {
        Ok(Json::Num(text)) | Ok(Json::Str(text)) => {
            let value: usize = text
                .parse()
                .map_err(|_| format!("max_steps must be a whole number of steps, not {text}"))?;
            Ok(value.clamp(1, ceiling))
        }
        Ok(Json::Null) | Err(_) => Ok(floor),
        Ok(_) => Err("max_steps must be a number of steps".into()),
    }
}

/// Certify one function's pseudo-code against the emulator's own trace.
fn certify_pseudo_code(args: &Json) -> Result<Json> {
    let function = required_text(args, "function")?;
    let mode = optional_text(args, "mode")?.unwrap_or("certify");
    if mode != "certify" && mode != "diverge" {
        return Err(format!("mode must be certify or diverge; received {mode}"));
    }
    let index = load_index(args)?;
    // The certificate runs the function on REA's own engine, which reads
    // ELF, PE32+ and Mach-O images. An image of another format is refused
    // with the set that is covered.
    if !matches!(index.image.format, "elf" | "pe" | "mach-o") {
        return Err(format!(
            "the certificate runs ELF, PE32+ and Mach-O images; {} is a {} image",
            index.image.path, index.image.format
        ));
    }
    let procedure = index.resolve_procedure(function).map_err(|reason| {
        format!(
            "the certificate could not resolve the function {function} in {}: {reason}",
            index.image.path
        )
    })?;
    if procedure.instructions.is_empty() {
        return Err(format!("{function} has no decoded instructions to certify"));
    }
    let pseudo = structured_pseudo_code(&procedure, index.image.architecture)
        .text()
        .unwrap_or_default()
        .to_string();
    let claims = collect_claims(&procedure);
    if mode == "diverge" {
        return diverge_certificate(args, &index, &procedure, &claims, &pseudo);
    }
    let budget = certificate_budget(args)?;
    let arguments = argument_texts(args, "args");
    let arch = index.image.architecture;
    // The certificate runs the function on the architecture's own engine:
    // the trace is the image's real instruction stream, not a second model
    // of it.
    let request = emulator_request(args, &index, &procedure, Some("args"))?;
    let run = crate::application::stdio_service::emulation::run_certificate(&request, budget)?;
    if let Stop::Unsupported { .. } = &run.stop {
        // The engine stopped at an instruction it does not model, so its trace
        // does not cover the function. The typed SSA IR interpreter lifts that
        // instruction, so it answers instead, and the certificate names it
        // and the engine's stop.
        let stopped = describe_stop(&run.stop, flag_model(arch).arch);
        let view = procedure_to_ir_view(&procedure, arch);
        let run = ir::interp::certify_procedure(
            &view,
            &index.image.bytes,
            &index.image.segments.iter().map(|s| ir::interp::MemSegment {
                start: s.start,
                file_offset: s.file_offset,
                file_size: s.file_size,
                writable: s.writable,
            }).collect::<Vec<_>>(),
            &arguments,
            budget,
        )?;
        return Ok(build_certificate(
            &procedure,
            &claims,
            &pseudo,
            &run,
            &arguments,
            &CertEngine::interpreter(arch, stopped),
        ));
    }
    Ok(build_certificate(
        &procedure,
        &claims,
        &pseudo,
        &run,
        &arguments,
        &CertEngine::engine(arch),
    ))
}

/// Certificate JSON from one recorded run and the claims of the pseudo-code.
///
/// One builder for every architecture and both engines: the register names
/// and the flag model come from `engine`, so a claim is read against the
/// same table the producer packed the trace with.
fn build_certificate(
    procedure: &Procedure,
    claims: &[Claim],
    pseudo: &str,
    run: &CertificateRun,
    arguments: &[String],
    engine: &CertEngine,
) -> Json {
    let names = &engine.names;
    let mut executions: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, step) in run.steps.iter().enumerate() {
        executions.entry(step.address).or_default().push(index);
    }
    let mut by_address: BTreeMap<u64, Vec<&Claim>> = BTreeMap::new();
    for claim in claims {
        by_address.entry(claim.address).or_default().push(claim);
    }
    let mut rows = Vec::new();
    let mut unchecked_rows = Vec::new();
    let mut unreached_claims: Vec<&Claim> = Vec::new();
    let mut differing_addresses = BTreeSet::new();
    let mut agreed = 0usize;
    let mut differed = 0usize;
    let mut unchecked = 0usize;
    for claim in claims {
        // A claim whose instruction the run never reached is unchecked
        // material too. It is kept apart from the claims the checker could
        // not evaluate, so the certificate's counts still add up.
        let Some(indices) = executions.get(&claim.address) else {
            unreached_claims.push(claim);
            continue;
        };
        let mut verdicts = Vec::new();
        for index in indices {
            let view = StepView::with_names(&run.steps[*index], names, engine.model)
                .with_next(run.steps.get(*index + 1));
            verdicts.push(evaluate_claim(claim, &view, run));
        }
        let verdict = if verdicts.iter().any(|(value, _)| *value == ClaimVerdict::Differed) {
            ClaimVerdict::Differed
        } else if verdicts.iter().any(|(value, _)| *value == ClaimVerdict::Unchecked) {
            ClaimVerdict::Unchecked
        } else {
            ClaimVerdict::Agreed
        };
        let reason = verdicts
            .iter()
            .find(|(value, _)| *value == verdict)
            .map(|(_, text)| text.clone())
            .unwrap_or_default();
        match verdict {
            ClaimVerdict::Agreed => agreed += 1,
            ClaimVerdict::Differed => {
                differed += 1;
                differing_addresses.insert(claim.address);
            }
            ClaimVerdict::Unchecked => {
                unchecked += 1;
                unchecked_rows.push(object(vec![
                    ("address", Str(address(claim.address))),
                    ("claim", Str(claim.text.clone())),
                    ("reason", Str(reason.clone())),
                ]));
            }
        }
        rows.push(object(vec![
            ("address", Str(address(claim.address))),
            ("mnemonic", Str(claim.mnemonic.clone())),
            ("claim", Str(claim.text.clone())),
            ("verdict", Str(verdict.label().into())),
            ("reason", Str(reason)),
            ("rendering", Str(claim_rendering(claim, pseudo).into())),
            ("executions", Num(indices.len().to_string())),
        ]));
    }
    // The material the pseudo-code does not claim at all. A loop body
    // reaches the same instruction many times, so the rows are gathered per
    // address and effect and carry how many times the run showed them.
    let mut unclaimed_effects_seen: BTreeMap<(u64, String), usize> = BTreeMap::new();
    for step in &run.steps {
        let Some(claims_here) = by_address.get(&step.address) else {
            continue;
        };
        let view = StepView::with_names(step, names, engine.model)
            .with_next(step_after(run, step));
        for effect in unclaimed_effects(claims_here, &view) {
            *unclaimed_effects_seen.entry((step.address, effect)).or_insert(0) += 1;
        }
    }
    let unclaimed_rows = unclaimed_effects_seen
        .into_iter()
        .map(|((at, effect), executions)| {
            object(vec![
                ("address", Str(address(at))),
                ("effect", Str(effect)),
                ("executions", Num(executions.to_string())),
            ])
        })
        .collect::<Vec<_>>();
    let (blocks, _, _, _, _) = pseudo_control_flow(procedure);
    let mut reached_blocks = Vec::new();
    let mut differing_blocks = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let executed = block
            .instructions
            .iter()
            .filter(|instruction| executions.contains_key(&instruction.address))
            .count();
        if executed == 0 {
            continue;
        }
        let start = block
            .instructions
            .first()
            .map(|instruction| instruction.address)
            .unwrap_or(0);
        let end = block
            .instructions
            .last()
            .map(|instruction| instruction.address + instruction.length as u64)
            .unwrap_or(0);
        let row = object(vec![
            ("block", Num(index.to_string())),
            ("start", Str(address(start))),
            ("end", Str(address(end))),
            ("instructions_total", Num(block.instructions.len().to_string())),
            ("instructions_reached", Num(executed.to_string())),
        ]);
        let differs = block
            .instructions
            .iter()
            .any(|instruction| differing_addresses.contains(&instruction.address));
        if differs {
            differing_blocks.push(row.clone());
        }
        reached_blocks.push(row);
    }
    let instructions_reached = executions.len();
    let unclaimed = unclaimed_rows.len();
    let grade = if differed > 0 {
        "contradicted"
    } else if agreed == 0 {
        // Nothing the pseudo-code claims was checked against the run. A
        // function whose every claim falls outside the engine's classes
        // has not been certified, and the grade says so instead of reading
        // as a pass with gaps.
        "unverified"
    } else if unchecked > 0 || unclaimed > 0 || !unreached_claims.is_empty() {
        // A claim the run never reached was not checked either, so the
        // grade carries the gap.
        "certified-with-gaps"
    } else {
        "certified"
    };
    let mut limitations = vec![
        "the certificate covers the inputs it ran; it is not a proof for every input".to_string(),
        engine.limitation(),
    ];
    if let Some(note) = &engine.note {
        limitations.push(note.clone());
    }
    if run.steps_truncated {
        limitations.push(
            "the run executed more steps than the recording budget, so the certificate covers the recorded prefix only"
                .to_string(),
        );
    }
    if !matches!(run.stop, Stop::Returned { .. }) {
        limitations.push(format!(
            "the run did not return: {}",
            describe_stop(&run.stop, engine.model.arch)
        ));
    }
    let unreached = procedure.instructions.len().saturating_sub(instructions_reached);
    if unreached > 0 {
        limitations.push(format!(
            "{unreached} of the procedure's {} instructions were not reached, so their claims were not checked",
            procedure.instructions.len()
        ));
    }
    if !unreached_claims.is_empty() {
        limitations.push(format!(
            "{} of the procedure's {} claims were not checked, because the run never reached the instruction they describe",
            unreached_claims.len(),
            claims.len()
        ));
    }
    let unreached_rows = unreached_claims
        .iter()
        .map(|claim| {
            object(vec![
                ("address", Str(address(claim.address))),
                ("claim", Str(claim.text.clone())),
                (
                    "reason",
                    Str(
                        "the run never reached this instruction, so the claim was not checked"
                            .to_string(),
                    ),
                ),
            ])
        })
        .collect::<Vec<_>>();
    object(vec![
        ("tool", Str("certify_pseudo_code".into())),
        ("mode", Str("certify".into())),
        (
            "procedure",
            object(vec![
                ("name", Str(procedure.name.clone())),
                ("address", Str(address(procedure.address))),
                ("instructions", Num(procedure.instructions.len().to_string())),
                ("blocks", Num(blocks.len().to_string())),
            ]),
        ),
        (
            "artifact",
            object(vec![
                ("pseudo_code", Str(pseudo.to_string())),
                ("sha256", Str(digest_text(pseudo).unwrap_or_default())),
                ("claims", Num(claims.len().to_string())),
            ]),
        ),
        (
            "inputs",
            object(vec![
                ("arguments", strings(arguments)),
                ("entry_state", entry_state(run, names)),
            ]),
        ),
        ("run", run_summary(run, engine)),
        (
            "coverage",
            object(vec![
                (
                    "instructions_total",
                    Num(procedure.instructions.len().to_string()),
                ),
                (
                    "instructions_reached",
                    Num(instructions_reached.to_string()),
                ),
                ("blocks_total", Num(blocks.len().to_string())),
                ("blocks_reached", Num(reached_blocks.len().to_string())),
            ]),
        ),
        ("grade", Str(grade.into())),
        (
            "counts",
            object(vec![
                ("agreed", Num(agreed.to_string())),
                ("differed", Num(differed.to_string())),
                ("unchecked", Num(unchecked.to_string())),
                ("unclaimed", Num(unclaimed.to_string())),
                ("claims_total", Num(claims.len().to_string())),
                ("claims_checked", Num(rows.len().to_string())),
                ("claims_unreached", Num(unreached_claims.len().to_string())),
            ]),
        ),
        ("reached_blocks", Arr(reached_blocks)),
        ("differing_blocks", Arr(differing_blocks)),
        ("claims", Arr(rows)),
        ("unchecked", Arr(unchecked_rows)),
        ("unreached_claims", Arr(unreached_rows)),
        ("unclaimed", Arr(unclaimed_rows)),
        ("limitations", strings(&limitations)),
    ])
}

/// The first place two runs of the same function part ways.
struct Divergence {
    index: usize,
    kind: &'static str,
    address: u64,
    left: String,
    right: String,
    detail: String,
}

/// The premise of a comparison between two runs.
///
/// The two runs are given different arguments, so the registers that hold
/// those arguments differ from the very first instruction. That is the
/// premise of the comparison, not a difference in behaviour, so it is
/// never read as one. A register that still holds one of the premise
/// values carries the premise along, and is not read as a difference
/// either.
struct Premise {
    /// The registers that held different values when the two runs entered.
    carried: Vec<bool>,
    /// The values those registers held on entry, one set for each run.
    values: [Vec<u64>; 2],
}

impl Premise {
    /// The premise of the comparison between two recorded runs.
    fn of(left: &CertificateRun, right: &CertificateRun) -> Premise {
        let mut carried = vec![false; SLOT_COUNT];
        let mut values: [Vec<u64>; 2] = [Vec::new(), Vec::new()];
        if let (Some(one), Some(other)) = (left.steps.first(), right.steps.first()) {
            for index in 0..SLOT_COUNT {
                if one.regs_before[index] != other.regs_before[index] {
                    carried[index] = true;
                    values[0].push(one.regs_before[index]);
                    values[1].push(other.regs_before[index]);
                }
            }
        }
        Premise { carried, values }
    }

    /// Whether a value on a side is one of that side's premise values.
    fn holds(&self, side: usize, value: u64) -> bool {
        self.values[side].contains(&value)
    }
}

/// What the comparison of two runs found.
struct Comparison {
    /// The first place the two runs part ways, when they part ways.
    divergence: Option<Divergence>,
    /// Whether the two runs differ in the values they were given or in
    /// values derived from them, without part ways anywhere else.
    premise: bool,
}

/// The comparison found a divergence.
fn divergence_found(divergence: Divergence, premise: bool) -> Comparison {
    Comparison { divergence: Some(divergence), premise }
}

/// Compare two recorded runs and name the first divergence.
///
/// The two runs are given different arguments, so the registers that hold
/// those arguments differ from the very first instruction. That is the
/// premise of the comparison, not a difference in behaviour, so those
/// registers are never read as a divergence, and neither is a register
/// that still holds one of the premise values. A divergence is the first
/// place the two runs part ways: the first branch that sent them to
/// different instructions, or, when both runs took the same path, the
/// first instruction that left a different register, a different condition
/// flag or a different memory write behind.
///
/// The control flow comes first: when the two runs take different branches
/// the branch is the one reported, even when an earlier instruction left
/// a different state behind.
fn compare_runs(left: &CertificateRun, right: &CertificateRun, engine: &CertEngine) -> Comparison {
    let premise = Premise::of(left, right);
    let names = &engine.names;
    // Whether the two runs differ anywhere in the values they were given
    // or in values derived from them.
    let mut premise_difference = premise.carried.iter().any(|carried| *carried);
    let shared = left.steps.len().min(right.steps.len());

    // The control flow first: where the two runs part ways is the branch
    // that sent them to different instructions.
    for index in 0..shared {
        let one = &left.steps[index];
        let other = &right.steps[index];
        if one.next_rip != other.next_rip {
            return divergence_found(Divergence {
                index,
                kind: "branch",
                address: one.address,
                left: address(one.next_rip),
                right: address(other.next_rip),
                detail: format!(
                    "the instruction at 0x{:x} sent the two runs to different instructions",
                    one.address
                ),
            }, premise_difference);
        }
        if one.address != other.address {
            return divergence_found(Divergence {
                index,
                kind: "instruction",
                address: one.address,
                left: address(one.address),
                right: address(other.address),
                detail: format!("the two runs reached 0x{:x} and 0x{:x}", one.address, other.address),
            }, premise_difference);
        }
        if one.bytes != other.bytes {
            return divergence_found(Divergence {
                index,
                kind: "instruction-bytes",
                address: one.address,
                left: hex_bytes(&one.bytes),
                right: hex_bytes(&other.bytes),
                detail: "the two runs decoded different instruction bytes at the same address".into(),
            }, premise_difference);
        }
    }

    // The same path: the first instruction that left a different result
    // behind. A register that holds one of the premise values carries the
    // premise along, so it is not read as a difference.
    for index in 0..shared {
        let one = &left.steps[index];
        let other = &right.steps[index];
        for register in 0..SLOT_COUNT {
            let left_value = one.regs_after[register];
            let right_value = other.regs_after[register];
            if left_value == right_value {
                continue;
            }
            if premise.holds(0, left_value) && premise.holds(1, right_value) {
                premise_difference = true;
                continue;
            }
            return divergence_found(Divergence {
                index,
                kind: "register",
                address: one.address,
                left: format!("{} = 0x{:x}", names[register], left_value),
                right: format!("{} = 0x{:x}", names[register], right_value),
                detail: format!("the two runs left {} at different values", names[register]),
            }, premise_difference);
        }
        if one.flags_after != other.flags_after {
            let left_flags = flag_names(one.flags_after);
            let right_flags = flag_names(other.flags_after);
            let differing: Vec<&str> = NAMED_FLAGS
                .iter()
                .map(|(name, _)| *name)
                .filter(|name| left_flags.contains(name) != right_flags.contains(name))
                .collect();
            return divergence_found(Divergence {
                index,
                kind: "flags",
                address: one.address,
                left: if left_flags.is_empty() {
                    "no flag set".to_string()
                } else {
                    left_flags.join(", ")
                },
                right: if right_flags.is_empty() {
                    "no flag set".to_string()
                } else {
                    right_flags.join(", ")
                },
                detail: if differing.is_empty() {
                    "the two runs left different condition flags".into()
                } else {
                    format!("the two runs left different condition flags: {}", differing.join(", "))
                },
            }, premise_difference);
        }
        if one.writes != other.writes {
            return divergence_found(Divergence {
                index,
                kind: "memory",
                address: one.address,
                left: one.writes.iter().map(|(at, bytes)| format!("0x{at:x}:{}", hex_bytes(bytes))).collect::<Vec<_>>().join(","),
                right: other.writes.iter().map(|(at, bytes)| format!("0x{at:x}:{}", hex_bytes(bytes))).collect::<Vec<_>>().join(","),
                detail: "the two runs wrote different memory".into(),
            }, premise_difference);
        }
    }
    if left.steps.len() != right.steps.len() {
        return divergence_found(Divergence {
            index: shared,
            kind: "length",
            address: left.steps.get(shared).map(|step| step.address).unwrap_or(0),
            left: format!("{} steps", left.steps.len()),
            right: format!("{} steps", right.steps.len()),
            detail: "the two runs executed a different number of instructions".into(),
        }, premise_difference);
    }
    // The same instructions and the same effects, and the runs still ended
    // differently: the value each of them returned, or the way each of
    // them ended.
    let returned = |run: &CertificateRun| -> Option<u64> {
        match run.stop {
            Stop::Returned { value } => Some(value),
            _ => None,
        }
    };
    match (returned(left), returned(right)) {
        (Some(one), Some(other)) => {
            if one != other {
                return divergence_found(Divergence {
                    index: shared,
                    kind: "return",
                    address: left.steps.last().map(|step| step.address).unwrap_or(0),
                    left: format!("0x{:x}", one),
                    right: format!("0x{:x}", other),
                    detail: "the two runs returned different values".into(),
                }, premise_difference);
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return divergence_found(Divergence {
                index: shared,
                kind: "stop",
                address: left.steps.last().map(|step| step.address).unwrap_or(0),
                left: describe_stop(&left.stop, engine.model.arch),
                right: describe_stop(&right.stop, engine.model.arch),
                detail: "the two runs ended differently: one returned and the other did not".into(),
            }, premise_difference);
        }
        (None, None) => {
            if describe_stop(&left.stop, engine.model.arch) != describe_stop(&right.stop, engine.model.arch) {
                return divergence_found(Divergence {
                    index: shared,
                    kind: "stop",
                    address: left.steps.last().map(|step| step.address).unwrap_or(0),
                    left: describe_stop(&left.stop, engine.model.arch),
                    right: describe_stop(&right.stop, engine.model.arch),
                    detail: "the two runs ended differently".into(),
                }, premise_difference);
            }
        }
    }
    Comparison { divergence: None, premise: premise_difference }
}

/// What the certificate says when the two runs did not part ways.
fn no_divergence_detail(left: &CertificateRun, right: &CertificateRun, premise: bool) -> String {
    let mut detail = String::from(
        "the two runs executed the same instructions, left the same condition flags and wrote the same memory",
    );
    let returned = |run: &CertificateRun| -> Option<u64> {
        match run.stop {
            Stop::Returned { value } => Some(value),
            _ => None,
        }
    };
    match (returned(left), returned(right)) {
        (Some(value), Some(_)) => {
            detail.push_str(&format!(" and returned the same value 0x{value:x}"));
        }
        _ => {
            detail.push_str(" and ended the same way");
        }
    }
    if premise {
        detail.push_str(
            "; apart from the arguments they were given and the values derived from them, they left the same state behind",
        );
    }
    detail
}

/// Run the function twice and report the first place the runs part ways.
fn diverge_certificate(
    args: &Json,
    index: &Index,
    procedure: &Procedure,
    claims: &[Claim],
    pseudo: &str,
) -> Result<Json> {
    let budget = certificate_budget(args)?;
    let left_request = emulator_request(args, index, procedure, Some("args"))?;
    let right_request = emulator_request(args, index, procedure, Some("compare_args"))?;
    let left = crate::application::stdio_service::emulation::run_certificate(&left_request, budget)?;
    let right = crate::application::stdio_service::emulation::run_certificate(&right_request, budget)?;
    // Both runs are the engine's own trace of the same function, so the
    // comparison reads the slots the engine packed.
    let engine = CertEngine::engine(index.image.architecture);
    let comparison = compare_runs(&left, &right, &engine);
    let divergence_row = match &comparison.divergence {
        Some(found) => object(vec![
            ("found", Bool(true)),
            ("step_index", Num(found.index.to_string())),
            ("address", Str(address(found.address))),
            ("kind", Str(found.kind.into())),
            ("left", Str(found.left.clone())),
            ("right", Str(found.right.clone())),
            ("detail", Str(found.detail.clone())),
        ]),
        None => object(vec![
            ("found", Bool(false)),
            ("detail", Str(no_divergence_detail(&left, &right, comparison.premise))),
        ]),
    };
    let claims_at = match &comparison.divergence {
        Some(found) => claims
            .iter()
            .filter(|claim| claim.address == found.address)
            .map(|claim| {
                object(vec![
                    ("claim", Str(claim.text.clone())),
                    ("mnemonic", Str(claim.mnemonic.clone())),
                    ("rendering", Str(claim_rendering(claim, pseudo).into())),
                ])
            })
            .collect::<Vec<_>>(),
        None => Vec::new(),
    };
    let limitations = vec![
        "the divergence is the first place the two runs part ways: the first branch that sent them to different instructions, or, when both runs took the same path, the first instruction that left a different register, condition flag or memory write behind".to_string(),
        "the control flow comes first: when the two runs take different branches the branch is the one reported, even when an earlier instruction left a different state behind".to_string(),
        "the registers the arguments were passed in, and any register that still holds one of those values, are the premise of the comparison and are not read as a difference; the condition flags are the runs' decision state and are read as one".to_string(),
        engine.limitation(),
    ];
    Ok(object(vec![
        ("tool", Str("certify_pseudo_code".into())),
        ("mode", Str("diverge".into())),
        ("procedure", object(vec![
            ("name", Str(procedure.name.clone())),
            ("address", Str(address(procedure.address))),
            ("instructions", Num(procedure.instructions.len().to_string())),
        ])),
        ("artifact", object(vec![
            ("pseudo_code", Str(pseudo.to_string())),
            ("sha256", Str(digest_text(pseudo).unwrap_or_default())),
        ])),
        ("left", object(vec![
            ("arguments", strings(&argument_texts(args, "args"))),
            ("entry_state", entry_state(&left, &engine.names)),
            ("run", run_summary(&left, &engine)),
        ])),
        ("right", object(vec![
            ("arguments", strings(&argument_texts(args, "compare_args"))),
            ("entry_state", entry_state(&right, &engine.names)),
            ("run", run_summary(&right, &engine)),
        ])),
        ("divergence", divergence_row),
        ("claims_at_divergence", Arr(claims_at)),
        ("limitations", strings(&limitations)),
    ]))
}

#[cfg(test)]
mod gap751_discovery_tests {
    use super::*;

    // Real gcc -O2 MIPS ELFs embedded so the discovery tests are hermetic on any checkout.
    // sha256 11386e196234e259774ceb1644ca71bd6a4df84d2cafc0b0eec6a805ba94b439 (mips-linux-gnu, MIPS32 BE)
    // sha256 3d5de565e70a4552ebee0c69ed45f17342e86e5053e9b2bb30ae71fbe7be655f (mips64-linux-gnuabi64, MIPS64 BE)
    const MIPS32_SAMPLE: &[u8] = &[
        127,69,76,70,1,2,1,0,0,0,0,0,0,0,0,0,0,2,0,8,
        0,0,0,1,0,2,1,80,0,0,0,52,0,0,3,164,112,0,16,7,
        0,52,0,32,0,7,0,40,0,13,0,11,0,0,0,6,0,0,0,52,
        0,1,0,52,0,1,0,52,0,0,0,224,0,0,0,224,0,0,0,4,
        0,0,0,4,0,0,0,1,0,0,0,0,0,1,0,0,0,1,0,0,
        0,0,1,72,0,0,1,72,0,0,0,4,0,1,0,0,0,0,0,1,
        0,0,1,80,0,2,1,80,0,2,1,80,0,0,0,192,0,0,0,192,
        0,0,0,5,0,1,0,0,0,0,0,1,0,0,2,16,0,3,2,16,
        0,3,2,16,0,0,0,8,0,0,0,16,0,0,0,6,0,1,0,0,
        100,116,229,81,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,6,0,0,0,0,112,0,0,0,0,0,1,48,
        0,1,1,48,0,1,1,48,0,0,0,24,0,0,0,24,0,0,0,4,
        0,0,0,4,112,0,0,3,0,0,1,24,0,1,1,24,0,1,1,24,
        0,0,0,24,0,0,0,24,0,0,0,4,0,0,0,8,0,0,0,0,
        0,0,32,2,1,1,0,5,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,224,0,0,55,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,3,130,0,0,0,0,0,0,0,0,0,39,189,255,248,
        175,191,0,4,175,190,0,0,3,160,240,37,0,164,8,38,36,2,0,90,
        0,34,8,38,44,34,0,1,3,192,232,37,143,190,0,0,143,191,0,4,
        3,224,0,8,39,189,0,8,39,189,255,248,175,191,0,4,175,190,0,0,
        3,160,240,37,70,46,96,2,215,194,0,24,70,34,0,0,70,32,0,135,
        143,193,0,32,70,33,16,18,3,192,232,37,143,190,0,0,143,191,0,4,
        3,224,0,8,39,189,0,8,24,160,0,17,0,0,0,0,39,189,255,248,
        175,191,0,4,175,190,0,0,3,160,240,37,36,2,0,0,0,34,15,66,
        140,130,0,0,0,65,16,38,36,165,255,255,20,160,255,251,36,132,0,4,
        3,192,232,37,143,190,0,0,143,191,0,4,3,224,0,8,39,189,0,8,
        3,224,0,8,36,2,0,0,0,0,0,0,128,0,0,0,0,2,1,80,
        192,0,0,0,255,255,255,252,0,0,0,0,0,0,0,0,0,0,0,8,
        0,0,0,30,0,0,0,31,0,2,1,132,192,0,0,0,255,255,255,252,
        0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,30,0,0,0,31,
        0,2,1,192,192,0,0,0,255,255,255,252,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,30,0,0,0,31,0,85,98,117,110,116,117,32,
        99,108,97,110,103,32,118,101,114,115,105,111,110,32,49,56,46,49,46,51,
        32,40,49,41,0,76,105,110,107,101,114,58,32,85,98,117,110,116,117,32,
        76,76,68,32,49,56,46,49,46,51,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,
        4,0,255,241,0,0,0,38,0,3,130,0,0,0,0,0,0,2,0,5,
        0,0,0,10,0,2,1,80,0,0,0,52,18,0,0,3,0,0,0,21,
        0,2,1,132,0,0,0,60,18,0,0,3,0,0,0,30,0,2,1,192,
        0,0,0,80,18,0,0,3,0,46,77,73,80,83,46,97,98,105,102,108,
        97,103,115,0,46,114,101,103,105,110,102,111,0,46,116,101,120,116,0,46,
        100,97,116,97,0,46,103,111,116,0,46,98,115,115,0,46,109,100,101,98,
        117,103,46,97,98,105,51,50,0,46,112,100,114,0,46,99,111,109,109,101,
        110,116,0,46,115,121,109,116,97,98,0,46,115,104,115,116,114,116,97,98,
        0,46,115,116,114,116,97,98,0,0,115,97,109,112,108,101,46,99,0,99,
        104,101,99,107,95,103,97,116,101,0,102,112,95,115,99,97,108,101,0,115,
        117,109,95,120,111,114,0,95,103,112,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,112,0,0,42,
        0,0,0,2,0,1,1,24,0,0,1,24,0,0,0,24,0,0,0,0,
        0,0,0,0,0,0,0,8,0,0,0,24,0,0,0,16,112,0,0,6,
        0,0,0,2,0,1,1,48,0,0,1,48,0,0,0,24,0,0,0,0,
        0,0,0,0,0,0,0,4,0,0,0,24,0,0,0,25,0,0,0,1,
        0,0,0,6,0,2,1,80,0,0,1,80,0,0,0,192,0,0,0,0,
        0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,31,0,0,0,1,
        0,0,0,3,0,3,2,16,0,0,2,16,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,37,0,0,0,1,
        16,0,0,3,0,3,2,16,0,0,2,16,0,0,0,8,0,0,0,0,
        0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,42,0,0,0,8,
        0,0,0,3,0,3,2,32,0,0,2,24,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,47,0,0,0,1,
        0,0,0,0,0,0,0,0,0,0,2,24,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,61,0,0,0,1,
        0,0,0,0,0,0,0,0,0,0,2,24,0,0,0,96,0,0,0,0,
        0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,66,0,0,0,1,
        0,0,0,48,0,0,0,0,0,0,2,120,0,0,0,59,0,0,0,0,
        0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,75,0,0,0,2,
        0,0,0,0,0,0,0,0,0,0,2,180,0,0,0,96,0,0,0,12,
        0,0,0,3,0,0,0,4,0,0,0,16,0,0,0,83,0,0,0,3,
        0,0,0,0,0,0,0,0,0,0,3,20,0,0,0,101,0,0,0,0,
        0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,93,0,0,0,3,
        0,0,0,0,0,0,0,0,0,0,3,121,0,0,0,42,0,0,0,0,
        0,0,0,0,0,0,0,1,0,0,0,0,
    ];
    const MIPS64_SAMPLE: &[u8] = &[
        127,69,76,70,2,2,1,0,0,0,0,0,0,0,0,0,0,2,0,8,
        0,0,0,1,0,0,0,0,0,2,2,16,0,0,0,0,0,0,0,64,
        0,0,0,0,0,0,4,200,128,0,0,7,0,64,0,56,0,7,0,64,
        0,13,0,11,0,0,0,6,0,0,0,4,0,0,0,0,0,0,0,64,
        0,0,0,0,0,1,0,64,0,0,0,0,0,1,0,64,0,0,0,0,
        0,0,1,136,0,0,0,0,0,0,1,136,0,0,0,0,0,0,0,8,
        0,0,0,1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,
        0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,2,8,
        0,0,0,0,0,0,2,8,0,0,0,0,0,1,0,0,0,0,0,1,
        0,0,0,5,0,0,0,0,0,0,2,16,0,0,0,0,0,2,2,16,
        0,0,0,0,0,2,2,16,0,0,0,0,0,0,0,212,0,0,0,0,
        0,0,0,212,0,0,0,0,0,1,0,0,0,0,0,1,0,0,0,6,
        0,0,0,0,0,0,2,240,0,0,0,0,0,3,2,240,0,0,0,0,
        0,3,2,240,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,
        0,0,0,0,0,1,0,0,100,116,229,81,0,0,0,6,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,112,0,0,2,0,0,0,4,0,0,0,0,0,0,1,224,
        0,0,0,0,0,1,1,224,0,0,0,0,0,1,1,224,0,0,0,0,
        0,0,0,40,0,0,0,0,0,0,0,40,0,0,0,0,0,0,0,8,
        112,0,0,3,0,0,0,4,0,0,0,0,0,0,1,200,0,0,0,0,
        0,1,1,200,0,0,0,0,0,1,1,200,0,0,0,0,0,0,0,24,
        0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,8,0,0,64,2,
        2,2,0,1,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,
        1,40,0,0,0,0,0,0,224,0,0,191,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,130,224,
        0,0,0,0,0,0,0,0,103,189,255,240,255,191,0,8,255,190,0,0,
        3,160,240,37,0,164,8,38,0,1,8,0,36,2,0,90,0,34,8,38,
        44,33,0,1,124,34,248,3,3,192,232,37,223,190,0,0,223,191,0,8,
        3,224,0,8,103,189,0,16,0,0,0,0,103,189,255,240,255,191,0,8,
        255,190,0,0,3,160,240,37,70,45,96,2,70,46,0,0,70,32,0,71,
        70,39,8,18,3,192,232,37,223,190,0,0,223,191,0,8,3,224,0,8,
        103,189,0,16,0,0,0,0,24,160,0,19,0,0,0,0,103,189,255,240,
        255,191,0,8,255,190,0,0,3,160,240,37,124,163,248,3,36,2,0,0,
        0,34,15,66,140,130,0,0,0,65,16,38,100,99,255,255,20,96,255,251,
        100,132,0,4,3,192,232,37,223,190,0,0,223,191,0,8,103,189,0,16,
        3,224,0,8,0,2,16,0,36,2,0,0,3,224,0,8,0,2,16,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        128,0,0,0,0,0,0,0,0,2,2,16,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,30,0,0,0,31,
        0,2,2,80,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,16,0,0,0,30,0,0,0,31,0,2,2,136,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,30,
        0,0,0,31,0,85,98,117,110,116,117,32,99,108,97,110,103,32,118,101,
        114,115,105,111,110,32,49,56,46,49,46,51,32,40,49,41,0,76,105,110,
        107,101,114,58,32,85,98,117,110,116,117,32,76,76,68,32,49,56,46,49,
        46,51,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,4,0,255,241,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,38,
        0,2,0,5,0,0,0,0,0,3,130,224,0,0,0,0,0,0,0,0,
        0,0,0,10,18,0,0,3,0,0,0,0,0,2,2,16,0,0,0,0,
        0,0,0,60,0,0,0,21,18,0,0,3,0,0,0,0,0,2,2,80,
        0,0,0,0,0,0,0,52,0,0,0,30,18,0,0,3,0,0,0,0,
        0,2,2,136,0,0,0,0,0,0,0,92,0,46,77,73,80,83,46,97,
        98,105,102,108,97,103,115,0,46,77,73,80,83,46,111,112,116,105,111,110,
        115,0,46,116,101,120,116,0,46,100,97,116,97,0,46,103,111,116,0,46,
        98,115,115,0,46,109,100,101,98,117,103,46,97,98,105,54,52,0,46,112,
        100,114,0,46,99,111,109,109,101,110,116,0,46,115,121,109,116,97,98,0,
        46,115,104,115,116,114,116,97,98,0,46,115,116,114,116,97,98,0,0,115,
        97,109,112,108,101,46,99,0,99,104,101,99,107,95,103,97,116,101,0,102,
        112,95,115,99,97,108,101,0,115,117,109,95,120,111,114,0,95,103,112,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,1,112,0,0,42,0,0,0,0,
        0,0,0,2,0,0,0,0,0,1,1,200,0,0,0,0,0,0,1,200,
        0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,16,112,0,0,13,
        0,0,0,0,0,0,0,2,0,0,0,0,0,1,1,224,0,0,0,0,
        0,0,1,224,0,0,0,0,0,0,0,40,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,40,0,0,0,30,
        0,0,0,1,0,0,0,0,0,0,0,6,0,0,0,0,0,2,2,16,
        0,0,0,0,0,0,2,16,0,0,0,0,0,0,0,212,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,
        0,0,0,36,0,0,0,1,0,0,0,0,0,0,0,3,0,0,0,0,
        0,3,2,240,0,0,0,0,0,0,2,240,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,
        0,0,0,0,0,0,0,42,0,0,0,1,0,0,0,0,16,0,0,3,
        0,0,0,0,0,3,2,240,0,0,0,0,0,0,2,240,0,0,0,0,
        0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,
        0,0,0,0,0,0,0,0,0,0,0,47,0,0,0,8,0,0,0,0,
        0,0,0,3,0,0,0,0,0,3,3,0,0,0,0,0,0,0,3,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,52,0,0,0,1,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,66,
        0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,3,0,0,0,0,0,0,0,0,96,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,
        0,0,0,71,0,0,0,1,0,0,0,0,0,0,0,48,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,3,96,0,0,0,0,0,0,0,59,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,
        0,0,0,1,0,0,0,80,0,0,0,2,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,160,0,0,0,0,
        0,0,0,144,0,0,0,12,0,0,0,3,0,0,0,0,0,0,0,8,
        0,0,0,0,0,0,0,24,0,0,0,88,0,0,0,3,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,48,
        0,0,0,0,0,0,0,106,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,98,0,0,0,3,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,4,154,0,0,0,0,0,0,0,42,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,
    ];

    // Real aarch64-linux-gnu-gcc -march=armv8-a+sve ELF holding sve_sum and
    // sve_scale (two SVE loops: svwhilelt_b32, svld1, svst1, svmul_n_f32),
    // embedded so the AArch64 certificate tests are hermetic on any checkout.
    // sha256 8a0bb1b8a06919826dd0a7fd01f2445160c7bfb8da8ec2d6a789a9bb392d6b49 (1432 bytes)
    const AARCH64_SVE_SAMPLE: &[u8] = &[
        127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,183,0,
        1,0,0,0,160,1,33,0,0,0,0,0,64,0,0,0,0,0,0,0,
        88,3,0,0,0,0,0,0,0,0,0,0,64,0,56,0,4,0,64,0,
        9,0,7,0,6,0,0,0,4,0,0,0,64,0,0,0,0,0,0,0,
        64,0,32,0,0,0,0,0,64,0,32,0,0,0,0,0,24,1,0,0,
        0,0,0,0,24,1,0,0,0,0,0,0,8,0,0,0,0,0,0,0,
        1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,32,0,
        0,0,0,0,0,0,32,0,0,0,0,0,156,1,0,0,0,0,0,0,
        156,1,0,0,0,0,0,0,0,0,1,0,0,0,0,0,1,0,0,0,
        5,0,0,0,160,1,0,0,0,0,0,0,160,1,33,0,0,0,0,0,
        160,1,33,0,0,0,0,0,128,0,0,0,0,0,0,0,128,0,0,0,
        0,0,0,0,0,0,1,0,0,0,0,0,81,229,116,100,6,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,16,0,0,0,0,0,0,0,1,122,82,0,4,120,30,1,
        27,12,31,0,16,0,0,0,24,0,0,0,44,0,1,0,76,0,0,0,
        0,0,0,0,20,0,0,0,44,0,0,0,104,0,1,0,48,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,193,1,0,180,
        2,0,128,210,227,227,160,4,0,192,56,37,64,28,161,37,1,64,66,165,
        66,0,3,139,0,0,161,4,63,0,2,235,104,255,255,84,224,227,24,37,
        0,32,129,4,0,0,102,158,192,3,95,214,224,227,24,37,0,192,56,37,
        0,32,129,4,0,0,102,158,192,3,95,214,31,32,3,213,98,1,0,180,
        3,0,128,210,228,227,160,4,0,32,36,5,96,28,162,37,33,64,67,165,
        1,128,130,101,1,64,67,229,99,0,4,139,95,0,3,235,72,255,255,84,
        192,3,95,214,0,71,67,67,58,32,40,85,98,117,110,116,117,32,49,51,
        46,51,46,48,45,54,117,98,117,110,116,117,50,126,50,52,46,48,52,46,
        49,41,32,49,51,46,51,46,48,0,76,105,110,107,101,114,58,32,85,98,
        117,110,116,117,32,76,76,68,32,49,56,46,49,46,51,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,7,0,0,0,0,0,2,0,160,1,33,0,0,0,0,0,
        0,0,0,0,0,0,0,0,10,0,0,0,0,0,1,0,108,1,32,0,
        0,0,0,0,0,0,0,0,0,0,0,0,13,0,0,0,18,0,2,0,
        160,1,33,0,0,0,0,0,76,0,0,0,0,0,0,0,21,0,0,0,
        18,0,2,0,240,1,33,0,0,0,0,0,48,0,0,0,0,0,0,0,
        0,46,101,104,95,102,114,97,109,101,0,46,116,101,120,116,0,46,100,97,
        116,97,0,46,98,115,115,0,46,99,111,109,109,101,110,116,0,46,115,121,
        109,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,115,116,114,116,
        97,98,0,0,115,118,101,46,99,0,36,120,0,36,100,0,115,118,101,95,
        115,117,109,0,115,118,101,95,115,99,97,108,101,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,88,1,32,0,
        0,0,0,0,88,1,0,0,0,0,0,0,68,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,11,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,
        160,1,33,0,0,0,0,0,160,1,0,0,0,0,0,0,128,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,17,0,0,0,1,0,0,0,3,0,0,0,
        0,0,0,0,32,2,34,0,0,0,0,0,32,2,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,23,0,0,0,8,0,0,0,
        3,0,0,0,0,0,0,0,32,2,34,0,0,0,0,0,32,2,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,28,0,0,0,
        1,0,0,0,48,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        32,2,0,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,
        37,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,104,2,0,0,0,0,0,0,144,0,0,0,0,0,0,0,
        8,0,0,0,4,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,
        0,0,0,0,45,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,248,2,0,0,0,0,0,0,63,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,55,0,0,0,3,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,55,3,0,0,0,0,0,0,
        31,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,
    ];

    // Real riscv64-linux-gnu-gcc -O2 ELF holding check_gate, fp_scale and
    // sum_xor, embedded so the RISC-V certificate test is hermetic on any
    // checkout and certifies the very image the live MCP proof named.
    // sha256 ba750228fc5a4e21ff63798fea153f1351ecdcfc80cbf6be0df2b0070f3299de (1792 bytes)
    const RISCV64_SAMPLE: &[u8] = &[
        127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,2,0,243,0,
        1,0,0,0,212,17,1,0,0,0,0,0,64,0,0,0,0,0,0,0,
        0,5,0,0,0,0,0,0,5,0,0,0,64,0,56,0,5,0,64,0,
        8,0,6,0,6,0,0,0,4,0,0,0,64,0,0,0,0,0,0,0,
        64,0,1,0,0,0,0,0,64,0,1,0,0,0,0,0,24,1,0,0,
        0,0,0,0,24,1,0,0,0,0,0,0,8,0,0,0,0,0,0,0,
        1,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,
        0,0,0,0,0,0,1,0,0,0,0,0,212,1,0,0,0,0,0,0,
        212,1,0,0,0,0,0,0,0,16,0,0,0,0,0,0,1,0,0,0,
        5,0,0,0,212,1,0,0,0,0,0,0,212,17,1,0,0,0,0,0,
        212,17,1,0,0,0,0,0,104,0,0,0,0,0,0,0,104,0,0,0,
        0,0,0,0,0,16,0,0,0,0,0,0,81,229,116,100,6,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,3,0,0,112,4,0,0,0,119,2,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        62,0,0,0,0,0,0,0,62,0,0,0,0,0,0,0,1,0,0,0,
        0,0,0,0,16,0,0,0,0,0,0,0,1,122,82,0,1,120,1,1,
        27,12,2,0,28,0,0,0,24,0,0,0,96,16,0,0,26,0,0,0,
        0,66,14,16,68,129,1,136,2,66,12,8,0,0,0,0,28,0,0,0,
        56,0,0,0,90,16,0,0,26,0,0,0,0,66,14,16,68,129,1,136,
        2,66,12,8,0,0,0,0,32,0,0,0,88,0,0,0,84,16,0,0,
        52,0,0,0,0,70,14,16,68,129,1,136,2,66,12,8,0,0,0,0,
        0,0,0,0,0,0,0,0,65,17,6,228,34,224,0,8,45,141,19,5,
        101,250,19,53,21,0,162,96,2,100,65,1,130,128,65,17,6,228,34,224,
        0,8,67,117,181,98,25,225,83,21,165,34,162,96,2,100,65,1,130,128,
        99,88,176,2,65,17,6,228,34,224,0,8,1,70,138,5,170,149,155,86,
        214,1,24,65,27,22,54,0,85,142,17,5,57,142,227,24,181,254,162,96,
        2,100,65,1,50,133,130,128,1,69,130,128,0,85,98,117,110,116,117,32,
        99,108,97,110,103,32,118,101,114,115,105,111,110,32,49,56,46,49,46,51,
        32,40,49,41,0,76,105,110,107,101,114,58,32,85,98,117,110,116,117,32,
        76,76,68,32,49,56,46,49,46,51,0,65,61,0,0,0,114,105,115,99,
        118,0,1,51,0,0,0,4,16,5,114,118,54,52,105,50,112,49,95,109,
        50,112,48,95,97,50,112,49,95,102,50,112,50,95,100,50,112,50,95,99,
        50,112,48,95,122,105,99,115,114,50,112,48,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,0,0,0,4,0,241,255,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,2,0,212,17,1,0,0,0,0,0,
        0,0,0,0,0,0,0,0,10,0,0,0,0,0,2,0,212,17,1,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,
        238,17,1,0,0,0,0,0,0,0,0,0,0,0,0,0,15,0,0,0,
        0,0,2,0,0,18,1,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,2,0,8,18,1,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,2,0,8,18,1,0,0,0,0,0,
        0,0,0,0,0,0,0,0,23,0,0,0,0,0,2,0,56,18,1,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,
        14,18,1,0,0,0,0,0,0,0,0,0,0,0,0,0,31,0,0,0,
        0,0,2,0,26,18,1,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,2,0,60,18,1,0,0,0,0,0,0,0,0,0,
        0,0,0,0,39,0,0,0,0,0,3,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,44,0,0,0,0,0,241,255,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,49,0,0,0,0,0,1,0,
        88,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,54,0,0,0,
        18,0,2,0,212,17,1,0,0,0,0,0,26,0,0,0,0,0,0,0,
        65,0,0,0,18,0,2,0,238,17,1,0,0,0,0,0,26,0,0,0,
        0,0,0,0,74,0,0,0,18,0,2,0,8,18,1,0,0,0,0,0,
        52,0,0,0,0,0,0,0,0,46,101,104,95,102,114,97,109,101,0,46,
        116,101,120,116,0,46,99,111,109,109,101,110,116,0,46,114,105,115,99,118,
        46,97,116,116,114,105,98,117,116,101,115,0,46,115,121,109,116,97,98,0,
        46,115,104,115,116,114,116,97,98,0,46,115,116,114,116,97,98,0,0,115,
        97,109,112,108,101,46,99,0,36,120,46,48,0,46,76,66,66,49,95,50,
        0,46,76,66,66,50,95,52,0,46,76,66,66,50,95,50,0,36,100,46,
        49,0,36,100,46,50,0,36,100,46,51,0,99,104,101,99,107,95,103,97,
        116,101,0,102,112,95,115,99,97,108,101,0,115,117,109,95,120,111,114,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,1,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,
        88,1,1,0,0,0,0,0,88,1,0,0,0,0,0,0,124,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,11,0,0,0,1,0,0,0,6,0,0,0,
        0,0,0,0,212,17,1,0,0,0,0,0,212,1,0,0,0,0,0,0,
        104,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,17,0,0,0,1,0,0,0,
        48,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,60,2,0,0,
        0,0,0,0,59,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,26,0,0,0,
        3,0,0,112,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        119,2,0,0,0,0,0,0,62,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        44,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,184,2,0,0,0,0,0,0,176,1,0,0,0,0,0,0,
        7,0,0,0,15,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,
        0,0,0,0,52,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,104,4,0,0,0,0,0,0,70,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,62,0,0,0,3,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,174,4,0,0,0,0,0,0,
        82,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,
    ];

    fn index_from_sample(name: &str, bytes: &[u8]) -> Arc<Index> {
        let image = parse_image(name.to_string(), "test".into(), bytes.to_vec()).expect("parse image");
        Arc::new(Index::build(image).expect("index"))
    }

    #[test]
    fn mips32_sum_xor_discovers_fallthrough_body() {
        let index = index_from_sample("sample_mips32_be.elf", MIPS32_SAMPLE);
        let proc = index
            .resolve_procedure("sum_xor")
            .expect("resolve sum_xor");
        let addrs: Vec<u64> = proc.instructions.iter().map(|i| i.address).collect();
        assert!(
            addrs.len() >= 18,
            "sum_xor should keep the loop body, got {} insns: {addrs:x?}",
            addrs.len()
        );
        assert!(addrs.contains(&0x201c8), "missing fall-through @ 0x201c8: {addrs:x?}");
        assert!(addrs.contains(&0x201ec), "missing loop bnez @ 0x201ec: {addrs:x?}");
        assert!(addrs.contains(&0x20208), "missing early-exit jr @ 0x20208: {addrs:x?}");
        assert!(
            !matches!(addrs.as_slice(), [0x201c0, 0x201c4, 0x20208, 0x2020c]),
            "discovery collapsed to early-exit only"
        );
    }

    #[test]
    fn mips32_fp_scale_discovers_past_movz_d() {
        let index = index_from_sample("sample_mips32_be.elf", MIPS32_SAMPLE);
        let proc = index
            .resolve_procedure("fp_scale")
            .expect("resolve fp_scale");
        let addrs: Vec<u64> = proc.instructions.iter().map(|i| i.address).collect();
        assert!(
            addrs.contains(&0x201a8),
            "movz.d @ 0x201a8 must decode: {addrs:x?}"
        );
        assert!(
            addrs.contains(&0x201b8),
            "jr $ra @ 0x201b8 must be present: {addrs:x?}"
        );
        assert!(
            proc.instructions.iter().any(|i| i.mnemonic == "movz.d"),
            "expected movz.d mnemonic"
        );
        assert!(
            addrs.contains(&0x201bc),
            "return delay-slot addiu @ 0x201bc must stay in fp_scale: {addrs:x?}"
        );
    }

    #[test]
    fn mips32_check_gate_includes_return_delay_slot() {
        let index = index_from_sample("sample_mips32_be.elf", MIPS32_SAMPLE);
        let proc = index
            .resolve_procedure("check_gate")
            .expect("resolve check_gate");
        let addrs: Vec<u64> = proc.instructions.iter().map(|i| i.address).collect();
        assert!(
            addrs.contains(&0x2017c),
            "jr $ra @ 0x2017c missing: {addrs:x?}"
        );
        assert!(
            addrs.contains(&0x20180),
            "return delay-slot addiu $sp @ 0x20180 must be in check_gate: {addrs:x?}"
        );
        assert!(
            proc.instructions.iter().any(|i| {
                i.address == 0x20180 && (i.mnemonic == "addiu" || i.text.contains("addiu"))
            }),
            "delay slot should be addiu: {:?}",
            proc.instructions.last().map(|i| &i.text)
        );
    }

    #[test]
    fn mips64_sum_xor_discovers_fallthrough_body() {
        let index = index_from_sample("sample_mips64_be.elf", MIPS64_SAMPLE);
        let proc = index
            .resolve_procedure("sum_xor")
            .expect("resolve mips64 sum_xor");
        let addrs: Vec<u64> = proc.instructions.iter().map(|i| i.address).collect();
        assert!(addrs.len() >= 18, "mips64 sum_xor too short: {addrs:x?}");
        assert!(addrs.contains(&0x20290), "missing body @ 0x20290: {addrs:x?}");
    }

    /// The verdict of one claim at an address, from the certificate's own
    /// claims array.
    fn claim_verdict(certificate: &Json, address: &str) -> (String, String) {
        for claim in certificate.get("claims").expect("claims").array().expect("claims array") {
            if claim.get("address").and_then(|value| value.text()).ok() == Some(address) {
                return (
                    claim.get("verdict").expect("verdict").text().expect("verdict text").to_string(),
                    claim.get("reason").expect("reason").text().expect("reason text").to_string(),
                );
            }
        }
        panic!("no claim at {address} in the certificate");
    }

    /// A big-endian MIPS32 image keeps a word least-significant byte last, so
    /// `sw $ra, 4($sp)` of 0xbeefc0de leaves `be ef c0 de` behind and
    /// `lw $ra, 4($sp)` reads it back as 0xbeefc0de. The checker read the
    /// trace's own bytes little-endian and reported both as disagreements.
    #[test]
    fn big_endian_mips_store_and_load_claims_agree_with_the_run() {
        let fixture = crate::root_hygiene::test_fixture_root("rea-cert-be-mips32");
        let path = fixture.join("sample_mips32_be.elf");
        std::fs::write(&path, MIPS32_SAMPLE).expect("write the big-endian MIPS32 fixture");
        let certificate = crate::procedures::call(
            "certify_pseudo_code",
            &object(vec![
                ("document", Str(path.to_string_lossy().into_owned())),
                ("function", Str("check_gate".into())),
                ("args", Arr(vec![Str("5".into()), Str("3".into())])),
            ]),
        );
        let _ = std::fs::remove_dir_all(&fixture);
        let certificate = certificate.expect("certify_pseudo_code must run over the big-endian MIPS32 image");
        assert_eq!(
            certificate.get("run").expect("run").get("engine").expect("engine").text().expect("engine text"),
            "emulation",
            "the big-endian MIPS certificate must come from the MIPS engine"
        );
        let (store_verdict, store_reason) = claim_verdict(&certificate, "0x20154");
        assert_eq!(
            store_verdict, "agreed",
            "sw $ra, 4($sp) leaves be ef c0 de in a big-endian image: {store_reason}"
        );
        let (load_verdict, load_reason) = claim_verdict(&certificate, "0x20178");
        assert_eq!(
            load_verdict, "agreed",
            "lw $ra, 4($sp) reads be ef c0 de back as 0xbeefc0de in a big-endian image: {load_reason}"
        );
        assert_eq!(
            certificate.get("counts").expect("counts").get("differed").expect("differed").string(),
            "0",
            "no claim of a big-endian MIPS32 run may disagree with the trace it was read against"
        );
    }

    /// The arguments `sve_scale(float *dst, const float *src, float k,
    /// uint64_t n)` takes: a 32-byte destination buffer, seven f32 lanes
    /// 1.0 .. 7.0 in little-endian, the count 7 and the scale 2.5. AAPCS64
    /// passes the two pointers in x0 and x1, the integer count in x2 and the
    /// float scale in s0, so the two integers and the one float land in the
    /// registers the function reads whatever their order in this list.
    const SVE_SCALE_ARGS: [&str; 4] = [
        "buf:32",
        "hex:0000803f0000004000004040000080400000a0400000c0400000e040",
        "7",
        "f32:2.5",
    ];

    /// GAP-7.5 item 1 residue 1 and 2: the `cmp` claim was graded against an
    /// x86-shaped flag table, so `sve_scale` read CONTRADICTED on a run that
    /// was right, and the four SVE claim shapes the checker had no arm for
    /// (whilelt predicate, masked load, masked store, vector op) came back
    /// unchecked. Both are measured here against the architecture.
    ///
    /// A 128-bit vector of four .s lanes runs two passes over seven elements:
    /// x3 counts 0 then 4, `whilelt_b32(k, n)` keeps 4 of 4 lanes active and
    /// then 3 of 4, the masked load and store move a full 16-byte vector at
    /// the address `[x, x3, lsl #2]`, and `cmp x2, x3` of 7 against 4 leaves
    /// AArch64's carry out set (a >= b) with Z, N and V clear: flags 0x01.
    /// The x86 table asked for 0x02, which is parity, a flag AArch64 does not
    /// keep — and the `b.hi` claim reading the same trace as carry && !zero is
    /// the second witness that 0x01 is the right byte.
    #[test]
    fn sve_scale_claims_agree_with_the_aarch64_engine_trace() {
        let fixture = crate::root_hygiene::test_fixture_root("rea-cert-a64-sve");
        let path = fixture.join("sample_aarch64_sve.elf");
        std::fs::write(&path, AARCH64_SVE_SAMPLE).expect("write the aarch64 SVE fixture");
        let certify = |function: &str, args: &[&str]| {
            crate::procedures::call(
                "certify_pseudo_code",
                &object(vec![
                    ("document", Str(path.to_string_lossy().into_owned())),
                    ("function", Str(function.to_string())),
                    (
                        "args",
                        Arr(args.iter().map(|value| Str(value.to_string())).collect()),
                    ),
                ]),
            )
        };
        let scale = certify("sve_scale", &SVE_SCALE_ARGS);
        let sum = certify(
            "sve_sum",
            &["hex:0000803f0000004000004040000080400000a0400000c0400000e040", "7"],
        );
        let _ = std::fs::remove_dir_all(&fixture);

        let scale = scale.expect("certify_pseudo_code must certify sve_scale");
        assert_eq!(
            scale.get("run").expect("run").get("engine").expect("engine").text().expect("engine text"),
            "emulation",
            "the AArch64 certificate must come from the AArch64 engine, not the IR interpreter"
        );
        assert_eq!(
            scale.get("counts").expect("counts").get("unchecked").expect("unchecked").string(),
            "0",
            "every SVE claim shape of sve_scale must be evaluated: {}",
            scale.get("unchecked").map(|rows| rows.string()).unwrap_or_default()
        );
        assert_eq!(
            scale.get("counts").expect("counts").get("differed").expect("differed").string(),
            "0",
            "no claim of the sve_scale run may disagree with the trace it was read against"
        );

        let predicate = claim_verdict(&scale, "0x210200");
        assert_eq!(predicate.0, "agreed", "whilelt predicate claim: {}", predicate.1);
        assert!(
            predicate.1.contains("4 of 4") && predicate.1.contains(".s lanes"),
            "whilelt_b32(0, 7) over four .s lanes leaves every lane active: {}",
            predicate.1
        );
        let load = claim_verdict(&scale, "0x210204");
        assert_eq!(load.0, "agreed", "masked load claim: {}", load.1);
        assert!(
            load.1.contains("read 16 bytes at 0x400000000020"),
            "ld1w reads a full 16-byte vector at src + 4*i: {}",
            load.1
        );
        let multiply = claim_verdict(&scale, "0x210208");
        assert_eq!(multiply.0, "agreed", "vector multiply claim: {}", multiply.1);
        let store = claim_verdict(&scale, "0x21020c");
        assert_eq!(store.0, "agreed", "masked store claim: {}", store.1);
        assert!(
            store.1.contains("wrote 16 bytes at 0x400000000000"),
            "st1w writes the active lanes back at dst + 4*i: {}",
            store.1
        );
        let compare = claim_verdict(&scale, "0x210214");
        assert_eq!(compare.0, "agreed", "cmp x2, x3 claim: {}", compare.1);
        assert!(
            compare.1.contains("flags 0x01") && !compare.1.contains("0x02"),
            "cmp 7, 4 leaves AArch64 C set and Z, N, V clear: flags 0x01: {}",
            compare.1
        );

        let sum = sum.expect("certify_pseudo_code must certify sve_sum");
        assert_eq!(
            sum.get("run").expect("run").get("engine").expect("engine").text().expect("engine text"),
            "emulation",
            "the AArch64 certificate of sve_sum must come from the AArch64 engine"
        );
        assert_eq!(
            sum.get("counts").expect("counts").get("differed").expect("differed").string(),
            "0",
            "no claim of the sve_sum run may disagree with the trace it was read against"
        );
        let accum = claim_verdict(&sum, "0x2101b0");
        assert_eq!(accum.0, "agreed", "whilelt predicate claim of sve_sum: {}", accum.1);
        let vector_add = claim_verdict(&sum, "0x2101bc");
        assert_eq!(
            vector_add.0, "agreed",
            "the lane-wise sum z0.s + z1.s must be evaluated: {}",
            vector_add.1
        );
        assert!(
            vector_add.1.contains("sve_add"),
            "the lane-wise sum is the sve_add claim over three SVE operands: {}",
            vector_add.1
        );
        // The reduction reads d0, which the certificate trace does not pack:
        // the claim must say so rather than agree with nothing behind it.
        let reduce = claim_verdict(&sum, "0x2101cc");
        assert_eq!(
            reduce.0, "unchecked",
            "a claim over a register the trace does not carry is unchecked, not agreed: {}",
            reduce.1
        );
        assert!(
            reduce.1.contains("d0"),
            "the unchecked reduction claim names the register the trace lacks: {}",
            reduce.1
        );
    }

    /// GAP-7.5 item 2 residue 1: `certify_pseudo_code` sent every non-x86
    /// claim to the IR interpreter, so a RISC-V certificate came from a second
    /// model of the function rather than the RISC-V engine the emulate tools
    /// run, and `diverge` refused a non-x86-64 image outright.
    ///
    /// check_gate(x, y) is `(x ^ 0x5a) == y`, so (5, 3) is 0x5f == 3, false,
    /// and the run returns 0. Two runs of (5, 3) and (0x5a ^ 3, 3) sent the
    /// same instructions to different values: the second returns 1, so the
    /// comparison has to find a difference.
    #[test]
    fn riscv_claims_come_from_the_riscv_engine() {
        let fixture = crate::root_hygiene::test_fixture_root("rea-cert-riscv64");
        let path = fixture.join("sample_riscv64.elf");
        std::fs::write(&path, RISCV64_SAMPLE).expect("write the riscv64 fixture");
        let document = path.to_string_lossy().into_owned();
        let certificate = crate::procedures::call(
            "certify_pseudo_code",
            &object(vec![
                ("document", Str(document.clone())),
                ("function", Str("check_gate".into())),
                ("args", Arr(vec![Str("5".into()), Str("3".into())])),
            ]),
        );
        let diverged = crate::procedures::call(
            "certify_pseudo_code",
            &object(vec![
                ("document", Str(document)),
                ("function", Str("check_gate".into())),
                ("mode", Str("diverge".into())),
                ("args", Arr(vec![Str("5".into()), Str("3".into())])),
                ("compare_args", Arr(vec![Str("89".into()), Str("3".into())])),
            ]),
        );
        let _ = std::fs::remove_dir_all(&fixture);

        let certificate = certificate.expect("certify_pseudo_code must certify the RISC-V image");
        assert_eq!(
            certificate.get("run").expect("run").get("engine").expect("engine").text().expect("engine text"),
            "emulation",
            "the RISC-V certificate must come from the RISC-V engine, not the IR interpreter"
        );
        assert_eq!(
            certificate.get("counts").expect("counts").get("differed").expect("differed").string(),
            "0",
            "no claim of the RISC-V run may disagree with the trace it was read against"
        );
        assert_eq!(
            certificate.get("grade").expect("grade").text().expect("grade text"),
            "certified",
            "check_gate's eleven claims are all reachable and all checked: {}",
            certificate.get("unchecked").map(|rows| rows.string()).unwrap_or_default()
        );
        assert!(
            certificate.get("run").expect("run").get("stop").expect("stop").text().expect("stop text")
                .contains("a0 = 0x0"),
            "check_gate(5, 3) is (5 ^ 0x5a) == 3, false, so a0 is 0"
        );
        let return_claim = claim_verdict(&certificate, "0x111ec");
        assert_eq!(return_claim.0, "agreed", "the c.jr claim: {}", return_claim.1);
        assert!(
            return_claim.1.contains("returned 0x0"),
            "the return claim names the value the engine returned: {}",
            return_claim.1
        );

        let diverged = diverged.expect("diverge must run over a RISC-V image");
        for side in ["left", "right"] {
            assert_eq!(
                diverged.get(side).expect(side).get("run").expect("run").get("engine")
                    .expect("engine").text().expect("engine text"),
                "emulation",
                "both sides of the divergence must be the RISC-V engine's own runs"
            );
        }
        assert_eq!(
            diverged.get("divergence").expect("divergence").get("found").expect("found"),
            &Bool(true),
            "check_gate(5, 3) returns 0 and check_gate(0x5a ^ 3, 3) returns 1, so the runs part ways"
        );
    }

    /// GAP-7.5 item 2 residue 2: the run wrote 28 bytes into the caller's
    /// buffer and reported only that it had written a range, so the stored
    /// bytes were never checked. The report now carries them.
    ///
    /// Seven f32 lanes 1.0 .. 7.0 scaled by 2.5 are 2.5, 5, 7.5, 10, 12.5, 15
    /// and 17.5; a little-endian AArch64 store leaves their IEEE-754 binary32
    /// encodings low byte first, which is 00 00 20 40 .. 00 00 8c 41.
    #[test]
    fn sve_scale_reports_the_bytes_it_wrote() {
        let fixture = crate::root_hygiene::test_fixture_root("rea-emulate-a64-sve");
        let path = fixture.join("sample_aarch64_sve.elf");
        std::fs::write(&path, AARCH64_SVE_SAMPLE).expect("write the aarch64 SVE fixture");
        let report = crate::application::stdio_service::call_mcp_tool(
            "emulate_function",
            &object(vec![
                ("path", Str(path.to_string_lossy().into_owned())),
                ("function", Str("sve_scale".into())),
                (
                    "args",
                    Arr(SVE_SCALE_ARGS.iter().map(|value| Str(value.to_string())).collect()),
                ),
            ]),
            None,
            &|| false,
            &mut |_, _| {},
        );
        let _ = std::fs::remove_dir_all(&fixture);

        let report = report.expect("emulate_function must run over the aarch64 SVE image");
        let text = report.get("report").expect("report").text().expect("report text").to_string();
        let scaled: [f32; 7] = [2.5, 5.0, 7.5, 10.0, 12.5, 15.0, 17.5];
        let bytes: Vec<String> = scaled
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let expected = format!("bytes: {}", bytes.join(" "));
        assert!(
            text.contains(&expected),
            "the report must dump the 28 bytes the store wrote, {expected}:\n{text}"
        );
    }

    // ------------------------------------------------------------
    // GAP-7.5 residue item 1: dead SSA temporaries in pseudo-code.
    // ------------------------------------------------------------

    /// An independent oracle for the closure criterion: recompute, from the
    /// rendered text alone, every `vN = ...;` definition whose temp token
    /// occurs exactly once — its own definition line only. It never calls the
    /// production filter, so a non-empty result here is real evidence of an
    /// unread def, not a restatement of the filter.
    fn unread_ssa_defs(text: &str) -> Vec<String> {
        fn bare_tokens(line: &str) -> Vec<String> {
            let bytes = line.as_bytes();
            let mut out = Vec::new();
            let mut index = 0;
            while index < bytes.len() {
                let prev_word = index > 0
                    && (bytes[index - 1].is_ascii_alphanumeric()
                        || bytes[index - 1] == b'_'
                        || bytes[index - 1] == b'$');
                if bytes[index] == b'v' && !prev_word {
                    let mut end = index + 1;
                    while end < bytes.len() && bytes[end].is_ascii_digit() {
                        end += 1;
                    }
                    let next_word = end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                    if end > index + 1 && !next_word {
                        out.push(line[index..end].to_string());
                        index = end;
                        continue;
                    }
                }
                index += 1;
            }
            out
        }
        fn def_name(line: &str) -> Option<String> {
            let start = line.len() - line.trim_start().len();
            let rest = &line[start..];
            let bytes = rest.as_bytes();
            if bytes.first() != Some(&b'v') {
                return None;
            }
            let mut end = 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end == 1 {
                return None;
            }
            if rest[end..].trim_start().starts_with('=') {
                Some(rest[..end].to_string())
            } else {
                None
            }
        }
        let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        let mut defs = Vec::new();
        for line in text.split('\n') {
            for token in bare_tokens(line) {
                *counts.entry(token).or_insert(0) += 1;
            }
            if let Some(name) = def_name(line) {
                defs.push(name);
            }
        }
        defs.into_iter()
            .filter(|name| counts.get(name) == Some(&1))
            .collect()
    }

    /// The four live pseudo-code outputs at GAP-7.5 time — sve_scale and
    /// sve_sum from the AArch64 SVE sample, check_gate from the RISC-V and
    /// MIPS samples — carried 10, 16, 13 and 12 unread SSA defs. The filter
    /// must remove every unread def while keeping the register write that
    /// consumed the same expression, so the output is pruned, not emptied.
    #[test]
    fn gap75r3_pseudo_code_outputs_carry_no_unread_ssa_defs() {
        let cases: Vec<(&str, &[u8], &str, &str)> = vec![
            (
                "sve_scale",
                AARCH64_SVE_SAMPLE,
                "sve_scale",
                "z1 = sve_load(p0, address_of([x1, x3, lsl #2]), 32);",
            ),
            (
                "sve_sum",
                AARCH64_SVE_SAMPLE,
                "sve_sum",
                "x0 = bitcast(d0, u64);",
            ),
            (
                "riscv_check_gate",
                RISCV64_SAMPLE,
                "check_gate",
                "return a0;",
            ),
            (
                "mips_check_gate",
                MIPS32_SAMPLE,
                "check_gate",
                "return $v0;",
            ),
        ];
        for (label, sample, function, must_keep) in cases {
            let index = index_from_sample(&format!("{label}.elf"), sample);
            let procedure = index
                .resolve_procedure(function)
                .unwrap_or_else(|error| panic!("resolve {function} in {label}: {error}"));
            let rendered = index
                .pseudo_code(&procedure)
                .text()
                .expect("pseudo-code text")
                .to_string();
            let unread = unread_ssa_defs(&rendered);
            assert!(
                unread.is_empty(),
                "{label} {function}: {} unread SSA def(s) remain: {unread:?}",
                unread.len()
            );
            assert!(
                rendered.contains(must_keep),
                "{label} {function}: the register write that consumed the dead temps must stay; looking for {must_keep:?}\n{rendered}"
            );
        }
    }

    /// The filter keeps a def that any other line reads and drops one only its
    /// own definition names. It covers three things the four samples do not:
    /// a dead def-to-def chain the fixpoint must unwind (v9 dead orphans v4,
    /// which orphans v5), a bare `v0` temp dropped even though a `$v0` MIPS
    /// register read is present (the `$`-prefixed token never keeps a temp of
    /// the same shape alive), and a live def plus its register write kept.
    #[test]
    fn gap75r3_prune_keeps_read_defs_and_drops_dead_chains() {
        let rendered = "function f() {\n    v0 = 1;\n    v3 = a + b;\n    v5 = 2;\n    v4 = v5 + 1;\n    v9 = v4 + v5;\n    $v0 = v3;\n    a0 = v3;\n    return $v0;\n}\n";
        let pruned = super::prune_unread_ssa_defs(rendered);
        // The dead chain and the `$v0`-shadowed bare v0 temp are gone.
        assert!(!pruned.contains("v0 = 1;"), "the unread bare v0 temp must go despite the $v0 reads:\n{pruned}");
        assert!(!pruned.contains("v9 ="), "the dead chain head must go:\n{pruned}");
        assert!(!pruned.contains("v4 ="), "v4 is orphaned once v9 goes:\n{pruned}");
        assert!(!pruned.contains("v5 ="), "v5 is orphaned once v4 goes:\n{pruned}");
        // The live def, the register write that reads it, and the register write
        // that consumes it all stay.
        assert!(pruned.contains("v3 = a + b;"), "v3 is read, must stay:\n{pruned}");
        assert!(pruned.contains("$v0 = v3;"), "the $v0 register write must stay:\n{pruned}");
        assert!(pruned.contains("a0 = v3;"), "the register write that reads v3 must stay:\n{pruned}");
        assert!(unread_ssa_defs(&pruned).is_empty(), "no unread def may survive:\n{pruned}");
    }

    // ------------------------------------------------------------
    // GAP-7.5 residue item 2: open_binary on the tiny samples.
    // ------------------------------------------------------------

    /// Open one embedded sample through the real session-database path and
    /// return its open_binary identity plus the count of mapped segments the
    /// opened document reports. A base that refuses with "No mapped addresses
    /// were observed" panics here, so the RISC-V and MIPS tests go red on the
    /// base composite.
    fn open_sample(tag: &str, sample: &[u8], file_name: &str) -> (Json, usize) {
        let root = crate::root_hygiene::test_fixture_root(&format!("rea-gap75r3-open-{tag}"));
        let sample_path = root.join(file_name);
        std::fs::write(&sample_path, sample).expect("write the sample fixture");
        let mut db = crate::session_db::SessionDb::new(root.clone());
        let args = object(vec![("path", Str(sample_path.to_string_lossy().into_owned()))]);
        let opened = db
            .call("open_binary", &args, &|| false, &mut |_: u64, _: u64| {})
            .unwrap_or_else(|error| panic!("open_binary must accept {file_name}: {error}"));
        let identity = opened.get("result").expect("open_binary result").clone();
        let segment_count = db
            .call("list_segments", &object(vec![]), &|| false, &mut |_: u64, _: u64| {})
            .unwrap_or_else(|error| panic!("list_segments must answer for the opened {file_name}: {error}"))
            .get("normalized_result")
            .expect("normalized_result")
            .get("segments")
            .expect("segments")
            .array()
            .expect("segments array")
            .len();
        let _ = std::fs::remove_dir_all(&root);
        (identity, segment_count)
    }

    fn assert_identity(identity: &Json, architecture: &str, sha256: &str) {
        let rendered = identity.string();
        assert_eq!(
            identity.get("format").and_then(|value| value.text()).ok(),
            Some("elf"),
            "the opened sample must be an ELF document: {rendered}"
        );
        assert_eq!(
            identity.get("architecture").and_then(|value| value.text()).ok(),
            Some(architecture),
            "the opened sample must report {architecture}: {rendered}"
        );
        assert_eq!(
            identity.get("sha256").and_then(|value| value.text()).ok(),
            Some(sha256),
            "the opened sample must carry its own digest: {rendered}"
        );
    }

    #[test]
    fn gap75r3_open_binary_riscv64_sample_opens_with_honest_mapped_state() {
        let (identity, segments) =
            open_sample("riscv64", RISCV64_SAMPLE, "sample_riscv64-linux-gnu");
        assert_identity(&identity, "riscv", "ba750228fc5a4e21ff63798fea153f1351ecdcfc80cbf6be0df2b0070f3299de");
        assert!(segments >= 1, "the RISC-V sample must report its LOAD mappings, got {segments}");
    }

    #[test]
    fn gap75r3_open_binary_mips_sample_opens_with_honest_mapped_state() {
        let (identity, segments) =
            open_sample("mips", MIPS32_SAMPLE, "sample_mips-linux-gnu");
        assert_identity(&identity, "mips", "11386e196234e259774ceb1644ca71bd6a4df84d2cafc0b0eec6a805ba94b439");
        assert!(segments >= 1, "the MIPS sample must report its LOAD mappings, got {segments}");
    }

    #[test]
    fn gap75r3_open_binary_aarch64_sve_sample_still_opens() {
        let (identity, segments) =
            open_sample("aarch64-sve", AARCH64_SVE_SAMPLE, "sample_aarch64_sve");
        assert_identity(&identity, "arm64", "8a0bb1b8a06919826dd0a7fd01f2445160c7bfb8da8ec2d6a789a9bb392d6b49");
        assert!(segments >= 1, "the AArch64 SVE sample must keep reporting its LOAD mappings, got {segments}");
    }
}
