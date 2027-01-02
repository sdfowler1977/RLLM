//! Firmware interrupt/trap vector-table decoding for ARM M-profile and RISC-V,
//! with optional CMSIS-SVD external-IRQ name binding. White-room implementation
//! from the documented Cortex-M vector table layout (exception number == word
//! index, word 0 is the initial SP), the RISC-V mtvec trap-table jump encodings,
//! and the CMSIS-SVD <peripheral><interrupt> binding rules, per the
//! inspect_firmware_vector_table contract. No session, no execution.
//!
//! Structured Evidence is produced so detail=summary retains the complete
//! Evidence in the session bundle; its parent_evidence_id resolves through
//! inspect_analysis_view (generic retained-evidence summary). detail=complete
//! returns the complete Evidence inline. The arm-a-r, avr, and m68k profiles are
//! decoded natively from their vector-table layouts (A/R: LDR pc / B / MOV pc /
//! exception-return across the 8 architectural slots; AVR: JMP/RJMP/RETI with 2- or
//! 4-byte slot detection; M68000: big-endian pointer table with InitialSSP, fixed
//! exceptions, TRAP vectors and SVD-bound user-device vectors).
#![cfg_attr(not(test), allow(dead_code))]

use crate::{
    obj, s,
    Json::{self, Arr, Bool, Null, Num, Obj},
};
use std::collections::BTreeMap;
use std::path::Path;

const OP: &str = "inspect_firmware_vector_table";
const ARM_EXTERNAL_IRQ_BASE: usize = 16;
const DEFAULT_MAX_ENTRIES: u64 = 256;
const MAX_ENTRIES_CAP: u64 = 1024;
const DEFAULT_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_SVD_XML_NODES: u64 = 200_000;
const MAX_SVD_XML_NODES: u64 = 1_000_000;
const DEFAULT_SVD_EXPANDED_CHARS: u64 = 1024 * 1024;
const MAX_SVD_EXPANDED_CHARS: u64 = 8 * 1024 * 1024;
const MAX_SVD_XML_CHARS: u64 = 4 * 1024 * 1024;

fn domain(message: &str) -> String {
    crate::evidence_bundle::admission::invalid_input(OP, message, Vec::new(), None)
}
fn n(value: u64) -> Json { Num(value.to_string()) }
fn hex32(value: u32) -> String { format!("0x{:x}", value) }

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn mainline(profile: &str) -> bool {
    matches!(profile, "armv7-m" | "armv7e-m" | "armv8-m.main" | "armv8.1-m.main")
}
fn secure(profile: &str) -> bool {
    matches!(profile, "armv8-m.main" | "armv8.1-m.main")
}

/// Named ARM M-profile system exceptions for a profile: word_index -> name.
fn arm_system_exceptions(profile: &str) -> BTreeMap<usize, &'static str> {
    let mut slots: BTreeMap<usize, &'static str> = BTreeMap::new();
    slots.insert(1, "Reset");
    slots.insert(2, "NMI");
    slots.insert(3, "HardFault");
    if mainline(profile) {
        slots.insert(4, "MemManage");
        slots.insert(5, "BusFault");
        slots.insert(6, "UsageFault");
    }
    if secure(profile) {
        slots.insert(7, "SecureFault");
    }
    slots.insert(11, "SVCall");
    if mainline(profile) {
        slots.insert(12, "DebugMonitor");
    }
    slots.insert(14, "PendSV");
    slots.insert(15, "SysTick");
    slots
}

fn sign_extend(value: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((value << shift) as i32) >> shift
}

fn decode_cj_imm(half: u16) -> i32 {
    let h = half as u32;
    let imm = ((h >> 12) & 1) << 11
        | ((h >> 11) & 1) << 4
        | ((h >> 9) & 3) << 8
        | ((h >> 8) & 1) << 10
        | ((h >> 7) & 1) << 6
        | ((h >> 6) & 1) << 7
        | ((h >> 3) & 7) << 1
        | ((h >> 2) & 1) << 5;
    sign_extend(imm, 12)
}

// ---------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------

fn strict_keys(value: &Json) -> Result<(), String> {
    const ALLOWED: &[&str] = &[
        "path", "architecture", "base_address", "vector_table_offset", "max_entries",
        "svd_xml", "max_svd_xml_nodes", "max_svd_expanded_chars", "max_file_bytes",
        "avr_slot_bytes", "detail", "native_command_timeout_ms",
    ];
    let Obj(map) = value else { return Err(domain("Expected object")) };
    for key in map.keys() {
        if !ALLOWED.iter().any(|known| known == key) {
            return Err(domain(&format!("Unrecognized key: {key}")));
        }
    }
    Ok(())
}

fn required_text(value: &Json, key: &str) -> Result<String, String> {
    let text = value.get(key).and_then(Json::text).map_err(|_| domain(&format!("{key} is required")))?;
    if text.is_empty() || text.contains('\0') {
        return Err(domain(&format!("Invalid {key}")));
    }
    Ok(text.to_string())
}

fn optional_u64(value: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let Obj(map) = value else { return Err(domain("Expected object")) };
    let parsed = match map.get(key) {
        None => return Ok(default),
        Some(Num(raw)) => raw.parse::<u64>().map_err(|_| domain(&format!("Invalid integer for {key}")))?,
        Some(_) => return Err(domain(&format!("Expected integer for {key}"))),
    };
    if parsed < min || parsed > max {
        return Err(domain(&format!("{key} must be between {min} and {max}")));
    }
    Ok(parsed)
}

fn optional_text<'a>(value: &'a Json, key: &str) -> Result<Option<&'a str>, String> {
    let Obj(map) = value else { return Err(domain("Expected object")) };
    match map.get(key) {
        None | Some(Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(domain(&format!("Expected text for {key}"))),
    }
}

fn parse_base(text: &str) -> Result<u32, String> {
    let ok = text.len() >= 3
        && text.len() <= 10
        && (text.starts_with("0x") || text.starts_with("0X"))
        && text[2..].bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(domain("base_address must be a 32-bit hex address such as 0x08000000"));
    }
    u32::from_str_radix(&text[2..], 16).map_err(|_| domain("base_address is not a valid 32-bit hex value"))
}

fn absolute_local(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() == Some(&b'/') || bytes.first() == Some(&b'\\') {
        return true;
    }
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')
}

fn read_bounded(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let file = Path::new(path);
    let before = std::fs::metadata(file).map_err(|error| domain(&format!("Could not inspect {path}: {error}")))?;
    if !before.is_file() {
        return Err(domain(&format!("Selected path is not a regular file: {path}")));
    }
    if before.len() > max {
        return Err(domain(&format!("Selected file is {} bytes; max_file_bytes is {max}", before.len())));
    }
    let bytes = std::fs::read(file).map_err(|error| domain(&format!("Could not read {path}: {error}")))?;
    let after = std::fs::metadata(file).map_err(|error| domain(&format!("Could not recheck {path}: {error}")))?;
    if bytes.len() as u64 != before.len() || after.len() != before.len() {
        return Err(domain(&format!("Selected file changed while it was being read: {path}")));
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// CMSIS-SVD interrupt name binding
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SvdEntry {
    primary_name: Option<String>,
    primary_peripheral: Option<String>,
    ambiguous_names: Vec<String>,
}

struct SvdMap {
    by_irq: BTreeMap<u32, SvdEntry>,
    skipped: Vec<String>,
}

/// Parse an IRQ <value>: decimal (optional +) or 0x hex, non-negative.
fn parse_irq_number(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return u32::from_str_radix(hex, 16).ok();
        }
        return None;
    }
    let body = t.strip_prefix('+').unwrap_or(t);
    if !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit()) {
        return body.parse::<u32>().ok();
    }
    None
}

/// Return the trimmed text of the first direct-or-nested child element named
/// `tag` that opens before the enclosing element closes. The scanner is bounded
/// by node_budget; it does not resolve DTDs or entities beyond the basic five.
fn first_child_text(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let close = format!("</{tag}>");
    let start = block.find(&open).map(|i| i + open.len()).or_else(|| {
        block.find(&open_attr).and_then(|i| block[i..].find('>').map(|j| i + j + 1))
    })?;
    let end = block[start..].find(&close)? + start;
    Some(decode_xml_entities(block[start..end].trim()))
}

fn decode_xml_entities(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn charge_expanded(expanded: &mut u64, add: usize, max: u64) -> Result<(), String> {
    *expanded = expanded.saturating_add(add as u64);
    if *expanded > max {
        return Err(domain(&format!(
            "CMSIS-SVD interrupt metadata expands beyond {max} characters (max_svd_expanded_chars)."
        )));
    }
    Ok(())
}

/// True for a rooted path, a value containing a path separator, or a bare
/// name of an existing file. Document text contains '<', so an SVD document
/// is not classified as a path.
fn svd_text_looks_like_path(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() || text.len() > 4096 || text.contains('<') || text.contains('\n') || text.contains('\r') {
        return false;
    }
    let bytes = text.as_bytes();
    let rooted = bytes.first() == Some(&b'/')
        || bytes.first() == Some(&b'\\')
        || (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'));
    if rooted || text.contains('/') || text.contains('\\') {
        return true;
    }
    Path::new(text).is_file()
}

fn reject_svd_document(svd_xml: &str) -> String {
    if svd_text_looks_like_path(svd_xml) {
        return domain("svd_xml takes SVD XML text, not a file path. Pass the document text; the path is not read.");
    }
    domain("svd_xml takes SVD XML text and must contain a <peripherals> element. None was found, so no interrupt names were bound.")
}

/// Extract the body of each top-level <peripheral>...</peripheral> block within
/// the <peripherals> element. Bounded by node_budget to refuse huge documents.
fn parse_svd(svd_xml: &str, max_nodes: u64, max_expanded: u64) -> Result<SvdMap, String> {
    if svd_xml.len() as u64 > MAX_SVD_XML_CHARS {
        return Err(domain(&format!(
            "svd_xml holds more than {MAX_SVD_XML_CHARS} characters, above the allowance for its document text."
        )));
    }
    let lower = svd_xml.to_ascii_lowercase();
    if lower.contains("<!doctype") {
        return Err(domain("svd_xml declares a document type, which is unsupported."));
    }
    // Node budget: count element opens.
    let node_count = svd_xml.matches('<').count() as u64;
    if node_count > max_nodes {
        return Err(domain(&format!(
            "svd_xml holds more than {max_nodes} XML nodes, above max_svd_xml_nodes."
        )));
    }
    let mut skipped: Vec<String> = Vec::new();
    let mut expanded: u64 = 0;

    // Locate the <peripherals> ... </peripherals> span.
    // A complete <peripherals> element with no interrupts is a real document
    // and binds nothing. A path or other text with no such element is not.
    let periphs = match (svd_xml.find("<peripherals>").or_else(|| svd_xml.find("<peripherals ")), svd_xml.find("</peripherals>")) {
        (Some(a), Some(b)) if b > a => {
            let open_end = svd_xml[a..].find('>').map(|j| a + j + 1).unwrap_or(a);
            &svd_xml[open_end..b]
        }
        _ => return Err(reject_svd_document(svd_xml)),
    };

    // raw accumulation: irq -> list of (periph, interrupt)
    let mut raw: BTreeMap<u32, Vec<(String, String)>> = BTreeMap::new();
    // dedupe: periph -> irq -> set of names
    let mut bound: BTreeMap<String, BTreeMap<u32, Vec<String>>> = BTreeMap::new();

    let mut cursor = 0usize;
    let mut periph_index = 0usize;
    while let Some(rel) = periphs[cursor..].find("<peripheral") {
        let pstart = cursor + rel;
        // require it is <peripheral> or <peripheral ...>
        let after = &periphs[pstart + "<peripheral".len()..];
        if !(after.starts_with('>') || after.starts_with(' ') || after.starts_with('\n') || after.starts_with('\r') || after.starts_with('\t')) {
            cursor = pstart + "<peripheral".len();
            continue;
        }
        let pend = match periphs[pstart..].find("</peripheral>") {
            Some(e) => pstart + e + "</peripheral>".len(),
            None => break,
        };
        let block = &periphs[pstart..pend];
        let periph_name = first_child_text(block, "name");
        let interrupts = collect_interrupt_blocks(block);
        match periph_name {
            None => {
                if !interrupts.is_empty() {
                    let msg = format!(
                        "CMSIS-SVD peripheral {periph_index} has no <name>; its {} interrupt declaration(s) were not bound.",
                        interrupts.len()
                    );
                    charge_expanded(&mut expanded, msg.len(), max_expanded)?;
                    skipped.push(msg);
                }
            }
            Some(periph_name) => {
                let by_irq = bound.entry(periph_name.clone()).or_default();
                for intb in &interrupts {
                    let int_name = first_child_text(intb, "name");
                    let value_text = first_child_text(intb, "value");
                    let irq = value_text.as_deref().and_then(parse_irq_number);
                    match (int_name, irq) {
                        (None, _) => {
                            let msg = format!(
                                "CMSIS-SVD interrupt of peripheral {periph_name} has no <name>; it was not bound."
                            );
                            charge_expanded(&mut expanded, msg.len(), max_expanded)?;
                    skipped.push(msg);
                        }
                        (Some(_), None) => {
                            let vt = value_text.unwrap_or_default();
                            let msg = format!(
                                "CMSIS-SVD interrupt of peripheral {periph_name} has value \"{vt}\", which is not a non-negative integer; it was not bound."
                            );
                            charge_expanded(&mut expanded, msg.len(), max_expanded)?;
                    skipped.push(msg);
                        }
                        (Some(int_name), Some(irq)) => {
                            let names = by_irq.entry(irq).or_default();
                            if names.iter().any(|n| n == &int_name) {
                                continue;
                            }
                            let entry_chars = periph_name.len() + 1 + int_name.len();
                            expanded = expanded.saturating_add(entry_chars as u64);
                            if expanded > max_expanded {
                                return Err(domain(&format!(
                                    "CMSIS-SVD interrupt metadata expands beyond {max_expanded} characters (max_svd_expanded_chars)."
                                )));
                            }
                            names.push(int_name.clone());
                            raw.entry(irq).or_default().push((periph_name.clone(), int_name));
                        }
                    }
                }
            }
        }
        periph_index += 1;
        cursor = pend;
    }

    let mut by_irq: BTreeMap<u32, SvdEntry> = BTreeMap::new();
    for (irq, items) in raw {
        if items.len() == 1 {
            let (periph, name) = items.into_iter().next().unwrap();
            by_irq.insert(irq, SvdEntry { primary_name: Some(name), primary_peripheral: Some(periph), ambiguous_names: Vec::new() });
        } else {
            let ambiguous = items.iter().map(|(p, i)| format!("{p}:{i}")).collect();
            by_irq.insert(irq, SvdEntry { primary_name: None, primary_peripheral: None, ambiguous_names: ambiguous });
        }
    }
    Ok(SvdMap { by_irq, skipped })
}

fn collect_interrupt_blocks(block: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = block[cursor..].find("<interrupt") {
        let istart = cursor + rel;
        let after = &block[istart + "<interrupt".len()..];
        if !(after.starts_with('>') || after.starts_with(' ') || after.starts_with('\n') || after.starts_with('\r') || after.starts_with('\t')) {
            cursor = istart + "<interrupt".len();
            continue;
        }
        let iend = match block[istart..].find("</interrupt>") {
            Some(e) => istart + e + "</interrupt>".len(),
            None => break,
        };
        out.push(block[istart..iend].to_string());
        cursor = iend;
    }
    out
}

// ---------------------------------------------------------------------------
// Decoders producing structured collections
// ---------------------------------------------------------------------------

struct Decoded {
    initial_sp: Option<u32>,
    reset_code_address: Json,
    trap_entry_address: Option<u32>,
    arm_entries: Vec<Json>,
    riscv_slots: Vec<Json>,
    shared_handler_groups: Vec<Json>,
    anomalies: Vec<String>,
    active_arm_entry_count: usize,
    recognized_riscv_slot_count: usize,
    svd_bound_count: usize,
    arm_ar_slots: Vec<Json>,
    avr_slots: Vec<Json>,
    m68k_entries: Vec<Json>,
    recognized_arm_ar_slot_count: usize,
    recognized_avr_slot_count: usize,
    active_m68k_entry_count: usize,
    avr_slot_bytes: Option<u64>,
}

fn decode_arm(bytes: &[u8], base: u32, vt_offset: usize, max_entries: usize, profile: &str, svd: Option<&SvdMap>) -> Result<Decoded, String> {
    let sp = u32_at(bytes, vt_offset).ok_or_else(|| domain("Vector table does not contain an initial SP word."))?;
    let named = arm_system_exceptions(profile);
    let mut anomalies: Vec<String> = Vec::new();
    let mut handler_addrs: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut arm_entries: Vec<Json> = Vec::new();
    let mut active = 0usize;
    let mut svd_bound = 0usize;

    // slot 0: InitialSP
    arm_entries.push(obj(vec![
        ("slot_index", n(0)),
        ("file_offset", n(vt_offset as u64)),
        ("slot_address", s(&hex32(base.wrapping_add(vt_offset as u32)))),
        ("kind", s("initial_stack_pointer")),
        ("exception_number", Null),
        ("irq_number", Null),
        ("name", s("InitialSP")),
        ("name_basis", s("architecture_manual")),
        ("peripheral_name", Null),
        ("ambiguous_profile_names", Arr(Vec::new())),
        ("raw_word", s(&hex32(sp))),
        ("target_code_address", Null),
        ("thumb_bit_set", Null),
        ("status", s("stack_pointer")),
    ]));

    for slot_index in 1..max_entries {
        let at = vt_offset + slot_index * 4;
        let raw = match u32_at(bytes, at) { Some(w) => w, None => break };
        let slot_addr = base.wrapping_add(at as u32);
        let (kind, exception_number, irq_number, mut name, mut name_basis, mut peripheral, mut ambiguous): (&str, Json, Json, Json, &str, Json, Vec<String>) =
            if slot_index < ARM_EXTERNAL_IRQ_BASE {
                match named.get(&slot_index) {
                    Some(system) => ("system_exception", n(slot_index as u64), Null, s(system), "architecture_manual", Null, Vec::new()),
                    None => ("reserved", n(slot_index as u64), Null, Null, "architecture_manual", Null, Vec::new()),
                }
            } else {
                let irq = (slot_index - ARM_EXTERNAL_IRQ_BASE) as u32;
                let mut nm = Null;
                let mut nb = "observed_slot";
                let mut per = Null;
                let mut amb = Vec::new();
                if let Some(entry) = svd.and_then(|m| m.by_irq.get(&irq)) {
                    if let Some(primary) = &entry.primary_name {
                        nm = s(primary);
                        nb = "explicit_profile";
                        per = entry.primary_peripheral.as_deref().map(s).unwrap_or(Null);
                        svd_bound += 1;
                    } else if !entry.ambiguous_names.is_empty() {
                        amb = entry.ambiguous_names.clone();
                    }
                }
                ("external_irq", n(slot_index as u64), n(irq as u64), nm, nb, per, amb)
            };

        let (status, target, thumb_set): (&str, Json, Json) = if raw == 0 {
            ("null_entry", Null, Null)
        } else if raw == 0xffff_ffff {
            ("erased_entry", Null, Null)
        } else if kind == "reserved" {
            anomalies.push(format!("Reserved slot {slot_index} (word {slot_index}) holds nonzero value {}.", hex32(raw)));
            ("nonzero_reserved", Null, Null)
        } else {
            let thumb = raw & 1 == 1;
            let code = raw & !1;
            if !thumb {
                anomalies.push(format!("{} (word {slot_index}) handler {} has Thumb bit 0 clear.",
                    name.text().unwrap_or("slot"), hex32(raw)));
                ("invalid_even_thumb_address", s(&hex32(code)), Bool(false))
            } else {
                let owner = match name.text() { Ok(t) if !t.is_empty() => t.to_string(), _ => format!("IRQ{}", slot_index.saturating_sub(ARM_EXTERNAL_IRQ_BASE)) };
                handler_addrs.entry(code).or_default().push(owner);
                active += 1;
                ("active", s(&hex32(code)), Bool(true))
            }
        };
        if matches!(status, "null_entry" | "erased_entry") && kind == "external_irq" {
            // empty external IRQ slot is not a stop condition; keep enumerating.
            name = name; name_basis = name_basis; peripheral = peripheral; ambiguous = ambiguous;
        }

        arm_entries.push(obj(vec![
            ("slot_index", n(slot_index as u64)),
            ("file_offset", n(at as u64)),
            ("slot_address", s(&hex32(slot_addr))),
            ("kind", s(kind)),
            ("exception_number", exception_number),
            ("irq_number", irq_number),
            ("name", name),
            ("name_basis", s(name_basis)),
            ("peripheral_name", peripheral),
            ("ambiguous_profile_names", Arr(ambiguous.iter().map(|a| s(a)).collect())),
            ("raw_word", s(&hex32(raw))),
            ("target_code_address", target),
            ("thumb_bit_set", thumb_set),
            ("status", s(status)),
        ]));
    }

    let mut shared = Vec::new();
    for (addr, owners) in &handler_addrs {
        if owners.len() > 1 {
            shared.push(obj(vec![
                ("handler_address", s(&hex32(*addr))),
                ("slot_count", n(owners.len() as u64)),
                ("slots", Arr(owners.iter().map(|o| s(o)).collect())),
            ]));
        }
    }

    Ok(Decoded {
        initial_sp: Some(sp),
        reset_code_address: Null,
        trap_entry_address: None,
        arm_entries,
        riscv_slots: Vec::new(),
        shared_handler_groups: shared,
        anomalies,
        active_arm_entry_count: active,
        recognized_riscv_slot_count: 0,
        svd_bound_count: svd_bound,
        arm_ar_slots: Vec::new(),
        avr_slots: Vec::new(),
        m68k_entries: Vec::new(),
        recognized_arm_ar_slot_count: 0,
        recognized_avr_slot_count: 0,
        active_m68k_entry_count: 0,
        avr_slot_bytes: None,
    })
}

fn decode_riscv(bytes: &[u8], base: u32, vt_offset: usize, max_entries: usize) -> Decoded {
    let mut anomalies: Vec<String> = Vec::new();
    let trap_entry = base.wrapping_add(vt_offset as u32);
    if trap_entry & 0x3 != 0 {
        anomalies.push(format!("Trap table address {} is not 4-byte aligned as required by RISC-V mtvec.BASE.", hex32(trap_entry)));
    }
    let mut slots: Vec<Json> = Vec::new();
    let mut recognized = 0usize;
    for i in 0..max_entries {
        let at = vt_offset + i * 4;
        let slot_addr = base.wrapping_add(at as u32);
        let word = match u32_at(bytes, at) { Some(w) => w, None => break };
        let opcode = word & 0x7f;
        let (encoding, target, mnemonic): (&str, Json, Json) = if opcode == 0x6f {
            let imm20 = ((word >> 31) & 1) << 20
                | ((word >> 21) & 0x3ff) << 1
                | ((word >> 20) & 1) << 11
                | ((word >> 12) & 0xff) << 12;
            let imm = sign_extend(imm20, 21);
            let target = (slot_addr as i64 + imm as i64) as u32;
            recognized += 1;
            ("jal", s(&hex32(target)), s(&format!("jal {}", hex32(target))))
        } else if opcode == 0x17 {
            let upper = (word & 0xffff_f000) as i32 as i64;
            let auipc_target = (slot_addr as i64).wrapping_add(upper) as u32;
            recognized += 1;
            ("auipc_jalr", s(&hex32(auipc_target)), s(&format!("auipc base {}", hex32(auipc_target))))
        } else {
            let half = (word & 0xffff) as u16;
            if half & 0x3 != 0x3 && (half & 0xe003) == 0xa001 {
                let imm = decode_cj_imm(half);
                let target = (slot_addr as i64 + imm as i64) as u32;
                recognized += 1;
                ("c_j", s(&hex32(target)), s(&format!("c.j {}", hex32(target))))
            } else if half == 0 || word == 0xffff_ffff {
                ("zero_or_erased", Null, Null)
            } else {
                ("unrecognized", Null, Null)
            }
        };
        slots.push(obj(vec![
            ("slot_index", n(i as u64)),
            ("file_offset", n(at as u64)),
            ("slot_address", s(&hex32(slot_addr))),
            ("cause_code", n(i as u64)),
            ("name", Null),
            ("name_basis", s("observed_slot")),
            ("peripheral_name", Null),
            ("ambiguous_profile_names", Arr(Vec::new())),
            ("encoding", s(encoding)),
            ("raw_words", Arr(vec![s(&hex32(word))])),
            ("decoded_mnemonic", mnemonic),
            ("target_code_address", target),
        ]));
    }
    Decoded {
        initial_sp: None,
        reset_code_address: Null,
        trap_entry_address: Some(trap_entry),
        arm_entries: Vec::new(),
        riscv_slots: slots,
        shared_handler_groups: Vec::new(),
        anomalies,
        active_arm_entry_count: 0,
        recognized_riscv_slot_count: recognized,
        svd_bound_count: 0,
        arm_ar_slots: Vec::new(),
        avr_slots: Vec::new(),
        m68k_entries: Vec::new(),
        recognized_arm_ar_slot_count: 0,
        recognized_avr_slot_count: 0,
        active_m68k_entry_count: 0,
        avr_slot_bytes: None,
    }
}

// ---------------------------------------------------------------------------
// Evidence assembly
// ---------------------------------------------------------------------------

fn evidence_record(path: &str, digest: &str, file_bytes: u64, parameters: Json, normalized: Json, limitations: Vec<String>) -> Result<Json, String> {
    let identity = obj(vec![
        ("kind", s("file")),
        ("sha256", s(digest)),
        ("selection", Null),
        ("format", s("file")),
        ("architecture", Null),
    ]);
    let provider = obj(vec![
        ("id", s("rea-firmware-vector-table")),
        ("name", s("Firmware vector table decoder")),
        ("version", s("1")),
    ]);
    let name = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or("artifact");
    let limitations_json = Arr(limitations.iter().map(|l| s(l)).collect());
    let locations = Arr(vec![
        obj(vec![("kind", s("artifact-path")), ("path", s(path))]),
        obj(vec![("kind", s("file-offset-range")), ("start", n(0)), ("end", n(file_bytes))]),
    ]);
    // Compute the semantic evidence_id exactly as the authenticator does.
    let mut semantic: BTreeMap<String, Json> = BTreeMap::new();
    semantic.insert("subject".into(), identity.get("kind").map(|_| identity.clone()).unwrap_or(Null));
    // subject in the semantic map is the identity object itself.
    semantic.insert("subject".into(), identity.clone());
    semantic.insert("provider".into(), provider.clone());
    semantic.insert("analysis_profile".into(), Null);
    semantic.insert("predicate_type".into(), s("rea.analysis"));
    semantic.insert("operation".into(), s(OP));
    semantic.insert("parameters".into(), parameters.clone());
    semantic.insert("raw_result".into(), Null);
    semantic.insert("normalized_result".into(), normalized.clone());
    semantic.insert("confidence".into(), s("observed"));
    semantic.insert("authority".into(), s("shipped-artifact"));
    semantic.insert("environment".into(), Null);
    semantic.insert("limitations".into(), limitations_json.clone());
    semantic.insert("relationship_coverage".into(), Null);
    semantic.insert("locations".into(), locations.clone());
    semantic.insert("evidence_links".into(), Arr(Vec::new()));
    let digest_id = crate::evidence_bundle::digest_json(&Obj(semantic.into()))?;
    let evidence_id = format!("ev_{digest_id}");

    Ok(obj(vec![
        ("evidence_id", s(&evidence_id)),
        ("evidence_format", n(2)),
        ("subject", obj(vec![("identity", identity), ("name", s(name)), ("local_path", s(path))])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s(OP)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", normalized),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", limitations_json),
        ("relationship_coverage", Null),
        ("locations", locations),
        ("evidence_links", Arr(Vec::new())),
        ("caller_input_path", s(path)),
    ]))
}

fn remember_complete(record: &Json) {
    let _ = crate::session_db::with_current_session(|database| {
        let mut database = database.lock().unwrap_or_else(|poison| poison.into_inner());
        let _ = database.merge_evidence_bundle(vec![record.clone()], Vec::new());
    });
}

fn summary_view(evidence: &Json, normalized: &Json) -> Json {
    let count = |key: &str| -> Json {
        n(normalized.get(key).ok().and_then(|v| v.array().ok()).map(|a| a.len()).unwrap_or(0) as u64)
    };
    let summary = obj(vec![
        ("architecture", normalized.get("architecture").cloned().unwrap_or(Null)),
        ("base_address", normalized.get("base_address").cloned().unwrap_or(Null)),
        ("vector_table_offset", normalized.get("vector_table_offset").cloned().unwrap_or(Null)),
        ("initial_sp", normalized.get("initial_sp").cloned().unwrap_or(Null)),
        ("trap_entry_address", normalized.get("trap_entry_address").cloned().unwrap_or(Null)),
        ("arm_entry_count", count("arm_entries")),
        ("arm_ar_slot_count", count("arm_ar_slots")),
        ("riscv_slot_count", count("riscv_slots")),
        ("avr_slot_count", count("avr_slots")),
        ("m68k_entry_count", count("m68k_entries")),
        ("shared_handler_group_count", count("shared_handler_groups")),
        ("anomaly_count", count("anomalies")),
        ("svd", normalized.get("svd").cloned().unwrap_or(Null)),
    ]);
    let eid = evidence.get("evidence_id").and_then(Json::text).unwrap_or("");
    obj(vec![
        ("parent_evidence_id", s(eid)),
        ("parent_operation", s(OP)),
        ("parent_digest", s(eid.trim_start_matches("ev_"))),
        ("artifact", normalized.get("artifact").cloned().unwrap_or(Null)),
        ("limitations", evidence.get("limitations").cloned().unwrap_or(Arr(Vec::new()))),
        ("unknowns", Arr(Vec::new())),
        ("kind", s("summary")),
        ("view", obj(vec![("kind", s("summary"))])),
        ("summary", summary),
        ("coverage", obj(vec![
            ("status", s("complete-within-view")),
            ("examined", n(1)),
            ("total", n(1)),
            ("next_offset", Null),
            ("exhausted", Bool(true)),
        ])),
    ])
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub fn inspect(args: &Json) -> Result<Json, String> {
    strict_keys(args)?;
    let path = required_text(args, "path")?;
    if !absolute_local(&path) {
        return Err(domain("path must be an absolute local path"));
    }
    let profile = required_text(args, "architecture")?;
    const ARCHES: &[&str] = &[
        "armv6-m", "armv7-m", "armv7e-m", "armv8-m.base", "armv8-m.main", "armv8.1-m.main",
        "arm-a-r", "riscv", "avr", "m68k",
    ];
    if !ARCHES.contains(&profile.as_str()) {
        return Err(domain(&format!("architecture {profile} is not a supported vector-table profile.")));
    }
    let base = parse_base(&required_text(args, "base_address")?)?;
    let vt_offset = optional_u64(args, "vector_table_offset", 0, 0, 67_108_864)?;
    if vt_offset % 2 != 0 {
        return Err(domain("vector_table_offset must be a multiple of 2."));
    }
    let max_entries = optional_u64(args, "max_entries", DEFAULT_MAX_ENTRIES, 1, MAX_ENTRIES_CAP)? as usize;
    let max_file = optional_u64(args, "max_file_bytes", DEFAULT_MAX_FILE_BYTES, 2, MAX_FILE_BYTES)?;
    let max_svd_nodes = optional_u64(args, "max_svd_xml_nodes", DEFAULT_SVD_XML_NODES, 1, MAX_SVD_XML_NODES)?;
    let max_svd_expanded = optional_u64(args, "max_svd_expanded_chars", DEFAULT_SVD_EXPANDED_CHARS, 64, MAX_SVD_EXPANDED_CHARS)?;
    // avr_slot_bytes: optional, 2 or 4.
    let avr_slot_bytes: Option<u64> = match args.get("avr_slot_bytes").ok() {
        Some(Num(raw)) => {
            let v: u64 = raw.parse().map_err(|_| domain("avr_slot_bytes must be 2 or 4"))?;
            if v != 2 && v != 4 {
                return Err(domain("avr_slot_bytes must be 2 or 4"));
            }
            if profile != "avr" {
                return Err(domain("avr_slot_bytes applies only when architecture is avr."));
            }
            Some(v)
        }
        _ => None,
    };
    let detail = match optional_text(args, "detail")? {
        None | Some("complete") => "complete",
        Some("summary") => "summary",
        Some(other) => return Err(domain(&format!("detail must be complete or summary, not {other}"))),
    };
    let svd_xml = optional_text(args, "svd_xml")?.map(|s| s.to_string());

    let bytes = read_bounded(&path, max_file)?;
    if (bytes.len() as u64) < 2 {
        return Err(domain("Selected file is shorter than the 2-byte minimum vector table."));
    }
    let digest = crate::plist::sha256(&bytes);

    // Overflow guard: base_address + vector_table_offset must fit 32 bits.
    if (base as u64) + vt_offset > 0xffff_ffff {
        return Err(domain("base_address + vector_table_offset overflows the 32-bit address space."));
    }
    let vt = vt_offset as usize;

    let mut limitations: Vec<String> = vec![
        "The firmware image is decoded without opening a session or executing code.".into(),
        "Vector slots are decoded by architecture rule; handler bodies are not disassembled.".into(),
    ];

    let svd = match &svd_xml {
        None => None,
        Some(xml) => {
            if profile == "riscv" {
                limitations.push("svd_xml binds ARM M-profile external IRQ names; it does not apply to RISC-V trap slots and was ignored.".into());
                None
            } else {
                let map = parse_svd(xml, max_svd_nodes, max_svd_expanded)?;
                Some(map)
            }
        }
    };

    let decoded = match profile.as_str() {
        "riscv" => decode_riscv(&bytes, base, vt, max_entries),
        "arm-a-r" => {
            if svd.is_some() {
                limitations.push("CMSIS-SVD peripheral interrupts are not bound directly to the 8 ARM A/R architectural exception slots because IRQ/FIQ dispatch is mediated by the interrupt controller.".into());
            }
            decode_arm_ar(&bytes, base, vt, max_entries)
        }
        "avr" => decode_avr(&bytes, base, vt, max_entries, avr_slot_bytes.map(|v| v as u8), svd.as_ref()),
        "m68k" => decode_m68k(&bytes, base, vt, max_entries, svd.as_ref()),
        _ => decode_arm(&bytes, base, vt, max_entries, &profile, svd.as_ref())?,
    };

    let mut anomalies = decoded.anomalies.clone();
    let mut svd_json = Null;
    if let Some(map) = &svd {
        for skip in &map.skipped { anomalies.push(skip.clone()); }
        svd_json = obj(vec![
            ("declared_irq_count", n(map.by_irq.len() as u64)),
            ("bound_slot_count", n(decoded.svd_bound_count as u64)),
            ("skipped", Arr(map.skipped.iter().map(|m| s(m)).collect())),
        ]);
    }

    let parameters = obj(vec![
        ("path", s(&path)),
        ("architecture", s(&profile)),
        ("base_address", s(&hex32(base))),
        ("vector_table_offset", n(vt_offset)),
        ("max_entries", n(max_entries as u64)),
        ("max_file_bytes", n(max_file)),
        ("detail", s(detail)),
        ("svd_xml_present", Bool(svd_xml.is_some())),
    ]);

    let artifact = obj(vec![
        ("path", s(&path)),
        ("sha256", s(&digest)),
        ("bytes", n(bytes.len() as u64)),
    ]);

    let normalized = obj(vec![
        ("artifact", artifact),
        ("architecture", s(&profile)),
        ("base_address", s(&hex32(base))),
        ("vector_table_offset", n(vt_offset)),
        ("initial_sp", decoded.initial_sp.map(|v| s(&hex32(v))).unwrap_or(Null)),
        ("reset_code_address", decoded.reset_code_address.clone()),
        ("trap_entry_address", decoded.trap_entry_address.map(|v| s(&hex32(v))).unwrap_or(Null)),
        ("arm_entries", Arr(decoded.arm_entries.clone())),
        ("arm_ar_slots", Arr(decoded.arm_ar_slots.clone())),
        ("riscv_slots", Arr(decoded.riscv_slots.clone())),
        ("avr_slots", Arr(decoded.avr_slots.clone())),
        ("m68k_entries", Arr(decoded.m68k_entries.clone())),
        ("avr_slot_bytes", decoded.avr_slot_bytes.map(n).unwrap_or(Null)),
        ("shared_handler_groups", Arr(decoded.shared_handler_groups.clone())),
        ("anomalies", Arr(anomalies.iter().map(|a| s(a)).collect())),
        ("active_arm_entry_count", n(decoded.active_arm_entry_count as u64)),
        ("recognized_arm_ar_slot_count", n(decoded.recognized_arm_ar_slot_count as u64)),
        ("recognized_riscv_slot_count", n(decoded.recognized_riscv_slot_count as u64)),
        ("recognized_avr_slot_count", n(decoded.recognized_avr_slot_count as u64)),
        ("active_m68k_entry_count", n(decoded.active_m68k_entry_count as u64)),
        ("svd", svd_json),
        ("limitations", Arr(limitations.iter().map(|l| s(l)).collect())),
    ]);

    let evidence = evidence_record(&path, &digest, bytes.len() as u64, parameters, normalized.clone(), limitations)?;
    remember_complete(&evidence);
    if detail == "summary" {
        return Ok(summary_view(&evidence, &normalized));
    }
    Ok(evidence)
}

// ---------------------------------------------------------------------------
// ARM A/R-profile, AVR and M68000 vector decoders (white-room port of upstream
// firmwareArmArVector.ts / firmwareAvrVector.ts / firmwareM68kVector.ts).
// Same slot semantics, same per-slot evidence shape, SVD external-IRQ binding
// where upstream binds it (AVR interrupt slots, M68000 user-device vectors),
// and the same shared-handler grouping. No session, no execution.
// ---------------------------------------------------------------------------

fn hex16(value: u16) -> String { format!("0x{:04x}", value) }

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn ror32(value: u32, shift: u32) -> u32 { value.rotate_right(shift & 31) }

/// Group active targets sharing a handler address, matching upstream
/// collectSharedHandlers: insertion order preserved, groups of >= 2 slots,
/// sorted by descending slot count. Shape: {target_code_address, slot_count,
/// slot_indices}.
fn collect_shared_handlers(targets: &[(usize, String)]) -> Vec<Json> {
    let mut order: Vec<String> = Vec::new();
    let mut by_addr: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, addr) in targets {
        by_addr.entry(addr.clone()).or_insert_with(|| { order.push(addr.clone()); Vec::new() }).push(*idx);
    }
    let mut groups: Vec<(String, Vec<usize>)> = order
        .into_iter()
        .map(|a| { let v = by_addr.get(&a).cloned().unwrap_or_default(); (a, v) })
        .filter(|(_, v)| v.len() >= 2)
        .collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    groups
        .into_iter()
        .map(|(addr, idxs)| obj(vec![
            ("target_code_address", s(&addr)),
            ("slot_count", n(idxs.len() as u64)),
            ("slot_indices", Arr(idxs.iter().map(|i| n(*i as u64)).collect())),
        ]))
        .collect()
}

// --- ARM A/R ---------------------------------------------------------------

const ARM_AR_EXCEPTION_NAMES: [&str; 8] = [
    "Reset", "UndefinedInstruction", "SupervisorCall", "PrefetchAbort",
    "DataAbort", "Reserved", "IRQ", "FIQ",
];

#[allow(clippy::too_many_arguments)]
fn arm_ar_slot(
    slot_index: usize, file_offset: usize, slot_address: u32, name: Json, encoding: &str,
    raw_word: u32, decoded_mnemonic: Json, literal_pool_address: Json, literal_word: Json,
    thumb_interworking: Json, self_loop: bool, target_code_address: Json,
) -> Json {
    obj(vec![
        ("slot_index", n(slot_index as u64)),
        ("file_offset", n(file_offset as u64)),
        ("slot_address", s(&hex32(slot_address))),
        ("name", name),
        ("name_basis", s("architecture_manual")),
        ("encoding", s(encoding)),
        ("raw_word", s(&hex32(raw_word))),
        ("decoded_mnemonic", decoded_mnemonic),
        ("literal_pool_address", literal_pool_address),
        ("literal_word", literal_word),
        ("thumb_interworking", thumb_interworking),
        ("self_loop", Bool(self_loop)),
        ("target_code_address", target_code_address),
    ])
}

fn decode_arm_ar(bytes: &[u8], base: u32, vt_offset: usize, max_entries: usize) -> Decoded {
    let mut anomalies: Vec<String> = Vec::new();
    let vtor = base.wrapping_add(vt_offset as u32);
    if vtor % 32 != 0 {
        anomalies.push(format!(
            "Vector table address {} is not 32-byte aligned as required by ARMv7-A/R VBAR.",
            hex32(vtor)
        ));
    }
    let slot_count = max_entries.min(ARM_AR_EXCEPTION_NAMES.len());
    let table_len = bytes.len().saturating_sub(vt_offset);
    let mut slots: Vec<Json> = Vec::new();
    let mut targets: Vec<(usize, String)> = Vec::new();

    for i in 0..slot_count {
        let rel = i * 4;
        let word = match u32_at(bytes, vt_offset + rel) { Some(w) => w, None => break };
        let slot_addr = vtor.wrapping_add(rel as u32);
        let is_reserved = i == 5;
        let name: Json = if is_reserved { Null } else { s(ARM_AR_EXCEPTION_NAMES[i]) };
        let name_str = if is_reserved { "Reserved".to_string() } else { ARM_AR_EXCEPTION_NAMES[i].to_string() };

        if word == 0 || word == 0xffff_ffff {
            slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "zero_or_erased", word, Null, Null, Null, Null, false, Null));
            continue;
        }
        if is_reserved {
            anomalies.push(format!(
                "Slot 5 (architecturally reserved on classic ARM, or HypTrap with Virtualization Extensions) holds non-zero word {}.",
                hex32(word)
            ));
        }

        // Unconditional A32 branch: 1110 1010 imm24
        if word >> 24 == 0xea {
            let disp = sign_extend(word & 0x00ff_ffff, 24) * 4;
            let target = (slot_addr as i64 + 8 + disp as i64) as u32;
            let self_loop = disp == -8;
            if self_loop {
                anomalies.push(format!(
                    "Slot {i} ({name_str}) is an infinite self-branch ({} at {}).",
                    hex32(word), hex32(slot_addr)
                ));
            }
            let target_hex = hex32(target);
            targets.push((i, target_hex.clone()));
            let mnem = format!("b {}", target_hex);
            slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "b", word, s(&mnem), Null, Null, Bool(false), self_loop, s(&target_hex)));
            continue;
        }

        // LDR pc, [pc, #+/-imm12]: mask 0xff7ff000 == 0xe51ff000
        if (word & 0xff7f_f000) == 0xe51f_f000 {
            let u_add = word & 0x0080_0000 != 0;
            let imm12 = (word & 0x0fff) as i64;
            let signed_disp = if u_add { imm12 } else { -imm12 };
            let pool_rel = rel as i64 + 8 + signed_disp;
            let pool_addr_big = slot_addr as i64 + 8 + signed_disp;
            let disp_text = if u_add { format!("#0x{:x}", imm12) } else { format!("#-0x{:x}", imm12) };
            let mnemonic = format!("ldr pc, [pc, {}]", disp_text);
            let out_of_range = !(0..=0xffff_ffff).contains(&pool_addr_big)
                || pool_rel < 0
                || pool_rel + 4 > table_len as i64
                || (pool_rel & 3) != 0;
            if out_of_range {
                let (pool_hex_json, pool_hex_text) = if (0..=0xffff_ffff).contains(&pool_addr_big) {
                    (s(&hex32(pool_addr_big as u32)), hex32(pool_addr_big as u32))
                } else {
                    (Null, "an out-of-range address".to_string())
                };
                anomalies.push(format!(
                    "Slot {i} ({name_str}) loads PC from {}, outside the readable image slice.",
                    pool_hex_text
                ));
                slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "ldr_pc_literal", word, s(&mnemonic), pool_hex_json, Null, Null, false, Null));
                continue;
            }
            let lit_word = u32_at(bytes, vt_offset + pool_rel as usize).unwrap_or(0);
            let pool_hex = hex32(pool_addr_big as u32);
            let lit_hex = hex32(lit_word);
            let aligned = lit_word & 3 == 0;
            let odd = lit_word & 1 == 1;
            if aligned {
                targets.push((i, lit_hex.clone()));
            } else if odd {
                if lit_word != 0xffff_ffff {
                    anomalies.push(format!(
                        "Slot {i} ({name_str}) loads odd destination {lit_hex} from {pool_hex} via '{mnemonic}'; ARMv5T-v7 LoadWritePC interworks to Thumb at {} while ARMv4/v4T LDR pc does not switch state, so thumb_interworking and target_code_address remain null.",
                        hex32(lit_word & !1)
                    ));
                }
            } else {
                anomalies.push(format!(
                    "Slot {i} ({name_str}) loads unaligned ARM destination {lit_hex} from {pool_hex} via '{mnemonic}'; 32-bit A32 instruction fetches require 4-byte alignment, so target_code_address remains null."
                ));
            }
            let thumb_iw = if odd { Null } else { Bool(false) };
            let self_loop = aligned && lit_word == slot_addr;
            let target = if aligned { s(&lit_hex) } else { Null };
            slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "ldr_pc_literal", word, s(&mnemonic), s(&pool_hex), s(&lit_hex), thumb_iw, self_loop, target));
            continue;
        }

        // MOV pc, #imm: 1110 0011 1010 0000 1111 rot4 imm8
        if (word & 0xfff0_f000) == 0xe3a0_f000 {
            let rot = ((word >> 8) & 0x0f) * 2;
            let imm = ror32(word & 0xff, rot);
            let imm_hex = hex32(imm);
            let mnemonic = format!("mov pc, {}", imm_hex);
            if imm & 1 == 1 {
                anomalies.push(format!(
                    "Slot {i} ({name_str}) writes odd immediate {imm_hex} via 'mov pc, {imm_hex}'; ARMv7 A/R ALUWritePC interworks to Thumb at {} while ARMv4-v6 A32 does not switch state, so thumb_interworking and target_code_address remain null.",
                    hex32(imm & !1)
                ));
                slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "mov_pc_imm", word, s(&mnemonic), Null, Null, Null, false, Null));
                continue;
            }
            if imm & 3 != 0 {
                anomalies.push(format!(
                    "Slot {i} ({name_str}) writes unaligned ARM immediate {imm_hex} via 'mov pc, {imm_hex}'; 32-bit A32 instruction fetches require 4-byte alignment, so target_code_address remains null."
                ));
                slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "mov_pc_imm", word, s(&mnemonic), Null, Null, Bool(false), false, Null));
                continue;
            }
            targets.push((i, imm_hex.clone()));
            let self_loop = imm == slot_addr;
            slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "mov_pc_imm", word, s(&mnemonic), Null, Null, Bool(false), self_loop, s(&imm_hex)));
            continue;
        }

        // Direct exception return: MOVS pc, lr or SUBS pc, lr, #imm
        if word == 0xe1b0_f00e || (word & 0xffff_f000) == 0xe25e_f000 {
            let mnemonic = if word == 0xe1b0_f00e {
                "movs pc, lr".to_string()
            } else {
                format!("subs pc, lr, #0x{:x}", ror32(word & 0xff, ((word >> 8) & 0x0f) * 2))
            };
            slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "exception_return", word, s(&mnemonic), Null, Null, Null, false, Null));
            continue;
        }

        slots.push(arm_ar_slot(i, vt_offset + rel, slot_addr, name, "unrecognized", word, Null, Null, Null, Null, false, Null));
    }

    let reset_code_address = slots
        .first()
        .and_then(|sl| sl.get("target_code_address").ok().cloned())
        .unwrap_or(Null);
    let recognized = targets.len();
    let shared = collect_shared_handlers(&targets);
    Decoded {
        initial_sp: None,
        reset_code_address,
        trap_entry_address: None,
        arm_entries: Vec::new(),
        riscv_slots: Vec::new(),
        shared_handler_groups: shared,
        anomalies,
        active_arm_entry_count: 0,
        recognized_riscv_slot_count: 0,
        svd_bound_count: 0,
        arm_ar_slots: slots,
        avr_slots: Vec::new(),
        m68k_entries: Vec::new(),
        recognized_arm_ar_slot_count: recognized,
        recognized_avr_slot_count: 0,
        active_m68k_entry_count: 0,
        avr_slot_bytes: None,
    }
}

// --- AVR -------------------------------------------------------------------

const AVR_PROGRAM_SPACE_END_BYTES: i64 = 0x80_0000;

fn is_avr_jmp_prefix(hw: u16) -> bool { hw & 0xfe0e == 0x940c }
fn is_avr_rjmp(hw: u16) -> bool { hw & 0xf000 == 0xc000 }
fn is_avr_reti(hw: u16) -> bool { hw == 0x9518 }
fn is_erased_hw(hw: u16) -> bool { hw == 0x0000 || hw == 0xffff }

fn detect_avr_layout(table: &[u8], max_entries: usize) -> (Option<u8>, usize) {
    let usable = table.len() & !1;
    if usable < 2 { return (None, 0); }
    let hw0 = u16_le(table, 0).unwrap_or(0);
    if is_avr_jmp_prefix(hw0) { return (Some(4), 2); }
    if usable < 4 { return (Some(2), 2); }
    let scan_limit = usable.min(max_entries.saturating_mul(4));
    let mut furthest = 2usize;
    let mut off = 0usize;
    while off + 2 <= scan_limit {
        let even_hw = u16_le(table, off).unwrap_or(0);
        furthest = furthest.max(off + 2);
        if is_avr_jmp_prefix(even_hw) { return (Some(4), furthest); }
        if off + 4 <= scan_limit {
            let odd_hw = u16_le(table, off + 2).unwrap_or(0);
            furthest = furthest.max(off + 4);
            if !is_erased_hw(odd_hw) { return (Some(2), furthest); }
        }
        off += 4;
    }
    (None, furthest)
}

#[allow(clippy::too_many_arguments)]
fn avr_slot(
    slot_index: usize, file_offset: usize, slot_address: u32, irq_number: Json, name: Json,
    name_basis: &str, peripheral_name: Json, ambiguous: &[String], encoding: &str,
    raw_words: Vec<Json>, decoded_mnemonic: Json, target_code_address: Json,
) -> Json {
    obj(vec![
        ("slot_index", n(slot_index as u64)),
        ("file_offset", n(file_offset as u64)),
        ("slot_address", s(&hex32(slot_address))),
        ("irq_number", irq_number),
        ("name", name),
        ("name_basis", s(name_basis)),
        ("peripheral_name", peripheral_name),
        ("ambiguous_profile_names", Arr(ambiguous.iter().map(|a| s(a)).collect())),
        ("encoding", s(encoding)),
        ("raw_words", Arr(raw_words)),
        ("decoded_mnemonic", decoded_mnemonic),
        ("target_code_address", target_code_address),
    ])
}

#[allow(clippy::too_many_arguments)]
fn decode_avr_rjmp(
    slot_index: usize, file_offset: usize, slot_address: u32, irq_number: Option<u32>, name: Json,
    name_basis: &str, peripheral_name: Json, ambiguous: &[String], raw_words: Vec<Json>, hw0: u16,
    anomalies: &mut Vec<String>, targets: &mut Vec<(usize, String)>, active_irqs: &mut Vec<u32>,
) -> Json {
    let word_disp = sign_extend((hw0 as u32) & 0x0fff, 12);
    let byte_target = slot_address as i64 + 2 + (word_disp as i64) * 2;
    let name_label = match name.text() {
        Ok(t) if !t.is_empty() => t.to_string(),
        _ => format!("IRQ {}", irq_number.map(|v| v.to_string()).unwrap_or_else(|| "null".into())),
    };
    let irq_json = irq_number.map(|v| n(v as u64)).unwrap_or(Null);
    if byte_target < 0 || byte_target >= AVR_PROGRAM_SPACE_END_BYTES {
        let reason = if byte_target < 0 {
            format!("uses negative RJMP displacement ({} words) wrapping below 0x0", word_disp)
        } else {
            format!(
                "uses RJMP displacement ({} words) exceeding the 8 MiB AVR program address space ({})",
                word_disp, hex32(AVR_PROGRAM_SPACE_END_BYTES as u32)
            )
        };
        anomalies.push(format!(
            "Slot {} ({}) {}; flash wrap modulus is unknown, so target_code_address is left null.",
            slot_index, name_label, reason
        ));
        let mnem = if word_disp >= 0 {
            format!("rjmp .+{}", word_disp * 2)
        } else {
            format!("rjmp .{}", word_disp * 2)
        };
        return avr_slot(slot_index, file_offset, slot_address, irq_json, name, name_basis, peripheral_name, ambiguous, "rjmp", raw_words, s(&mnem), Null);
    }
    let target_hex = hex32(byte_target as u32);
    targets.push((slot_index, target_hex.clone()));
    if let Some(irq) = irq_number { active_irqs.push(irq); }
    avr_slot(slot_index, file_offset, slot_address, irq_json, name, name_basis, peripheral_name, ambiguous, "rjmp", raw_words, s(&format!("rjmp {}", target_hex)), s(&target_hex))
}

fn decode_avr(bytes: &[u8], base: u32, vt_offset: usize, max_entries: usize, explicit: Option<u8>, svd: Option<&SvdMap>) -> Decoded {
    let table = &bytes[vt_offset.min(bytes.len())..];
    let mut anomalies: Vec<String> = Vec::new();
    let table_addr_u32 = base.wrapping_add(vt_offset as u32);
    if table_addr_u32 & 1 != 0 {
        anomalies.push(format!(
            "AVR vector table byte address {} is odd; AVR program flash instructions are 2-byte word aligned.",
            hex32(table_addr_u32)
        ));
    }
    let table_address = table_addr_u32 as i64;
    let (slot_bytes, _inspected) = match explicit {
        Some(b) => (Some(b), 0usize),
        None => detect_avr_layout(table, max_entries),
    };
    let mut slots: Vec<Json> = Vec::new();
    let mut targets: Vec<(usize, String)> = Vec::new();
    let mut active_irqs: Vec<u32> = Vec::new();
    let mut svd_bound = 0usize;

    let sb = match slot_bytes {
        None => {
            if table.len() >= 2 && max_entries >= 1 && table_address < AVR_PROGRAM_SPACE_END_BYTES {
                let hw0 = u16_le(table, 0).unwrap_or(0);
                let raw_words = vec![s(&hex16(hw0))];
                let erased = is_erased_hw(hw0);
                if !erased && is_avr_rjmp(hw0) {
                    slots.push(decode_avr_rjmp(0, vt_offset, table_addr_u32, None, s("RESET"), "architecture_manual", Null, &[], raw_words, hw0, &mut anomalies, &mut targets, &mut active_irqs));
                } else {
                    let reti = !erased && is_avr_reti(hw0);
                    let enc = if erased { "zero_or_erased" } else if reti { "reti" } else { "unrecognized" };
                    let mnem = if reti { s("reti") } else { Null };
                    slots.push(avr_slot(0, vt_offset, table_addr_u32, Null, s("RESET"), "architecture_manual", Null, &[], enc, raw_words, mnem, Null));
                }
            }
            anomalies.push(
                "AVR vector slot width (2 vs 4 bytes) is ambiguous because observed bytes contain neither a 32-bit JMP nor a non-erased odd halfword; pass avr_slot_bytes (2 or 4) to decode interrupt vectors past RESET.".to_string()
            );
            None
        }
        Some(sb) => {
            let sb = sb as usize;
            let addressable = if table_address >= AVR_PROGRAM_SPACE_END_BYTES {
                0
            } else {
                ((AVR_PROGRAM_SPACE_END_BYTES - table_address) / sb as i64) as usize
            };
            let entry_count = max_entries.min(table.len() / sb).min(addressable);
            for i in 0..entry_count {
                let rel = i * sb;
                let slot_addr = table_addr_u32.wrapping_add(rel as u32);
                let hw0 = u16_le(table, rel).unwrap_or(0);
                let hw1 = if sb == 4 { u16_le(table, rel + 2) } else { None };
                let raw_words: Vec<Json> = match hw1 {
                    Some(h) => vec![s(&hex16(hw0)), s(&hex16(h))],
                    None => vec![s(&hex16(hw0))],
                };
                let irq_number: Option<u32> = if i == 0 { None } else { Some((i - 1) as u32) };
                let mut name: Json = if i == 0 { s("RESET") } else { Null };
                let mut name_basis: &str = if i == 0 { "architecture_manual" } else { "observed_slot" };
                let mut peripheral: Json = Null;
                let mut ambiguous: Vec<String> = Vec::new();
                if let Some(irq) = irq_number {
                    if let Some(entry) = svd.and_then(|m| m.by_irq.get(&irq)) {
                        if let Some(primary) = &entry.primary_name {
                            name = s(primary);
                            name_basis = "explicit_profile";
                            peripheral = entry.primary_peripheral.as_deref().map(s).unwrap_or(Null);
                            svd_bound += 1;
                        } else if !entry.ambiguous_names.is_empty() {
                            ambiguous = entry.ambiguous_names.clone();
                        }
                    }
                }
                let irq_json = irq_number.map(|v| n(v as u64)).unwrap_or(Null);
                let erased = is_erased_hw(hw0) && hw1.map(is_erased_hw).unwrap_or(true);
                if erased {
                    slots.push(avr_slot(i, vt_offset + rel, slot_addr, irq_json, name, name_basis, peripheral, &ambiguous, "zero_or_erased", raw_words, Null, Null));
                    continue;
                }
                if sb == 4 {
                    if let Some(h1) = hw1 {
                        if is_avr_jmp_prefix(hw0) {
                            let word_target = (((hw0 as u32 >> 4) & 0x1f) << 17) | ((hw0 as u32 & 1) << 16) | h1 as u32;
                            let byte_target = word_target.wrapping_mul(2);
                            let target_hex = hex32(byte_target);
                            targets.push((i, target_hex.clone()));
                            if let Some(irq) = irq_number { active_irqs.push(irq); }
                            slots.push(avr_slot(i, vt_offset + rel, slot_addr, irq_json, name, name_basis, peripheral, &ambiguous, "jmp", raw_words, s(&format!("jmp {}", target_hex)), s(&target_hex)));
                            continue;
                        }
                    }
                }
                if is_avr_rjmp(hw0) && hw1.map(is_erased_hw).unwrap_or(true) {
                    slots.push(decode_avr_rjmp(i, vt_offset + rel, slot_addr, irq_number, name, name_basis, peripheral, &ambiguous, raw_words, hw0, &mut anomalies, &mut targets, &mut active_irqs));
                    continue;
                }
                if is_avr_reti(hw0) && hw1.map(is_erased_hw).unwrap_or(true) {
                    slots.push(avr_slot(i, vt_offset + rel, slot_addr, irq_json, name, name_basis, peripheral, &ambiguous, "reti", raw_words, s("reti"), Null));
                    continue;
                }
                slots.push(avr_slot(i, vt_offset + rel, slot_addr, irq_json, name, name_basis, peripheral, &ambiguous, "unrecognized", raw_words, Null, Null));
            }
            Some(sb as u64)
        }
    };

    let _ = &active_irqs;
    let reset_code_address = slots
        .first()
        .and_then(|sl| sl.get("target_code_address").ok().cloned())
        .unwrap_or(Null);
    let recognized = targets.len();
    let shared = collect_shared_handlers(&targets);
    Decoded {
        initial_sp: None,
        reset_code_address,
        trap_entry_address: None,
        arm_entries: Vec::new(),
        riscv_slots: Vec::new(),
        shared_handler_groups: shared,
        anomalies,
        active_arm_entry_count: 0,
        recognized_riscv_slot_count: 0,
        svd_bound_count: svd_bound,
        arm_ar_slots: Vec::new(),
        avr_slots: slots,
        m68k_entries: Vec::new(),
        recognized_arm_ar_slot_count: 0,
        recognized_avr_slot_count: recognized,
        active_m68k_entry_count: 0,
        avr_slot_bytes: sb,
    }
}

// --- M68000 ----------------------------------------------------------------

const M68K_MAX_ARCHITECTURAL_VECTORS: usize = 256;

fn m68k_fixed(slot: usize) -> Option<&'static str> {
    Some(match slot {
        1 => "Reset", 2 => "BusError", 3 => "AddressError", 4 => "IllegalInstruction",
        5 => "ZeroDivide", 6 => "CHK", 7 => "TRAPV", 8 => "PrivilegeViolation", 9 => "Trace",
        10 => "Line1010Emulator", 11 => "Line1111Emulator", 15 => "UninitializedInterrupt",
        24 => "SpuriousInterrupt", 25 => "Level1Autovector", 26 => "Level2Autovector",
        27 => "Level3Autovector", 28 => "Level4Autovector", 29 => "Level5Autovector",
        30 => "Level6Autovector", 31 => "Level7Autovector",
        _ => return None,
    })
}

fn m68k_identity(slot: usize, svd: Option<&SvdMap>) -> (&'static str, usize, Option<u32>, Json, &'static str, Json, Vec<String>) {
    if slot == 0 {
        return ("initial_stack_pointer", 0, None, s("InitialSSP"), "architecture_manual", Null, Vec::new());
    }
    if let Some(f) = m68k_fixed(slot) {
        return ("system_exception", slot, None, s(f), "architecture_manual", Null, Vec::new());
    }
    if (32..=47).contains(&slot) {
        return ("trap_vector", slot, None, s(&format!("TRAP{}", slot - 32)), "architecture_manual", Null, Vec::new());
    }
    if slot < 64 {
        return ("reserved", slot, None, Null, "architecture_manual", Null, Vec::new());
    }
    let irq = (slot - 64) as u32;
    if let Some(entry) = svd.and_then(|m| m.by_irq.get(&irq)) {
        if let Some(primary) = &entry.primary_name {
            return ("user_device_vector", slot, Some(irq), s(primary), "explicit_profile", entry.primary_peripheral.as_deref().map(s).unwrap_or(Null), Vec::new());
        }
        return ("user_device_vector", slot, Some(irq), Null, "observed_slot", Null, entry.ambiguous_names.clone());
    }
    ("user_device_vector", slot, Some(irq), Null, "observed_slot", Null, Vec::new())
}

fn decode_m68k(bytes: &[u8], base: u32, vt_offset: usize, max_entries: usize, svd: Option<&SvdMap>) -> Decoded {
    let mut anomalies: Vec<String> = Vec::new();
    let vtor = base.wrapping_add(vt_offset as u32);
    if vtor & 1 != 0 {
        anomalies.push(format!(
            "M68000 vector table address {} is odd; 68000 longword vector fetches require even word alignment.",
            hex32(vtor)
        ));
    }
    let slot_count = max_entries.min(M68K_MAX_ARCHITECTURAL_VECTORS);
    let table = &bytes[vt_offset.min(bytes.len())..];
    let mut entries: Vec<Json> = Vec::new();
    let mut targets: Vec<(usize, String)> = Vec::new();
    let mut initial_sp: Option<u32> = None;
    let mut svd_bound = 0usize;

    for i in 0..slot_count {
        let rel = i * 4;
        let raw = match u32_be(table, rel) { Some(w) => w, None => break };
        let slot_addr = vtor.wrapping_add(rel as u32);
        let (kind, vector_number, irq_number, name, name_basis, peripheral, ambiguous) = m68k_identity(i, svd);
        if name_basis == "explicit_profile" { svd_bound += 1; }
        let word = hex32(raw);
        let (status, target): (&str, Json) = if kind == "initial_stack_pointer" {
            initial_sp = Some(raw);
            if raw == 0 || raw == 0xffff_ffff {
                anomalies.push(format!("Slot 0 InitialSSP is {}, which is not an initialized supervisor stack pointer.", word));
            } else if raw & 1 == 1 {
                anomalies.push(format!("Slot 0 InitialSSP {} is odd; MC68000 word/long stack pushes fault on odd addresses.", word));
            }
            ("stack_pointer", Null)
        } else if raw == 0 {
            ("null_entry", Null)
        } else if raw == 0xffff_ffff {
            ("erased_entry", Null)
        } else if kind == "reserved" {
            anomalies.push(format!("Architecturally reserved M68000 vector {} is non-zero ({}).", i, word));
            ("nonzero_reserved", Null)
        } else if raw & 1 == 1 {
            let label = match name.text() {
                Ok(t) if !t.is_empty() => t.to_string(),
                _ => format!("UserVector {}", irq_number.map(|v| v.to_string()).unwrap_or_else(|| "null".into())),
            };
            anomalies.push(format!("Slot {} ({}) holds odd address {}; 68000 instruction fetches must be 2-byte aligned.", i, label, word));
            ("invalid_odd_code_address", s(&word))
        } else {
            targets.push((i, word.clone()));
            ("active", s(&word))
        };
        entries.push(obj(vec![
            ("slot_index", n(i as u64)),
            ("file_offset", n((vt_offset + rel) as u64)),
            ("slot_address", s(&hex32(slot_addr))),
            ("kind", s(kind)),
            ("vector_number", n(vector_number as u64)),
            ("irq_number", irq_number.map(|v| n(v as u64)).unwrap_or(Null)),
            ("name", name),
            ("name_basis", s(name_basis)),
            ("peripheral_name", peripheral),
            ("ambiguous_profile_names", Arr(ambiguous.iter().map(|a| s(a)).collect())),
            ("raw_word", s(&word)),
            ("target_code_address", target),
            ("status", s(status)),
        ]));
    }

    let reset_code_address = entries
        .get(1)
        .and_then(|e| {
            if e.get("status").and_then(Json::text).ok() == Some("active") {
                e.get("target_code_address").ok().cloned()
            } else {
                None
            }
        })
        .unwrap_or(Null);
    let active = targets.len();
    let shared = collect_shared_handlers(&targets);
    Decoded {
        initial_sp,
        reset_code_address,
        trap_entry_address: None,
        arm_entries: Vec::new(),
        riscv_slots: Vec::new(),
        shared_handler_groups: shared,
        anomalies,
        active_arm_entry_count: 0,
        recognized_riscv_slot_count: 0,
        svd_bound_count: svd_bound,
        arm_ar_slots: Vec::new(),
        avr_slots: Vec::new(),
        m68k_entries: entries,
        recognized_arm_ar_slot_count: 0,
        recognized_avr_slot_count: 0,
        active_m68k_entry_count: active,
        avr_slot_bytes: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch_dir(tag: &str) -> PathBuf {
        crate::root_hygiene::test_fixture_root(&format!("rea-firmware-vectors-{tag}"))
    }

    /// 22 little-endian words: slot 0 is the initial SP, slots 1..=21 exist.
    /// IRQ 0 is slot 16 and IRQ 5 is slot 21.
    fn write_vector_image(dir: &std::path::Path) -> String {
        let mut bytes = Vec::with_capacity(22 * 4);
        bytes.extend_from_slice(&0x2002_0000u32.to_le_bytes());
        for _ in 1..22 {
            bytes.extend_from_slice(&0u32.to_le_bytes());
        }
        let path = dir.join("fw_vectors.bin");
        fs::write(&path, &bytes).unwrap();
        path.to_str().unwrap().to_string()
    }

    const SVD_TEXT: &str = concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
        "<device schemaVersion=\"1.3\">\n",
        "  <name>DEMO32</name>\n",
        "  <peripherals>\n",
        "    <peripheral>\n",
        "      <name>TIM1</name>\n",
        "      <baseAddress>0x40010000</baseAddress>\n",
        "      <interrupt>\n",
        "        <name>TIM1_UP</name>\n",
        "        <value>0</value>\n",
        "      </interrupt>\n",
        "    </peripheral>\n",
        "    <peripheral>\n",
        "      <name>UART1</name>\n",
        "      <baseAddress>0x40011000</baseAddress>\n",
        "      <interrupt>\n",
        "        <name>UART1_RX</name>\n",
        "        <value>5</value>\n",
        "      </interrupt>\n",
        "    </peripheral>\n",
        "  </peripherals>\n",
        "</device>\n",
    );

    fn call(path: &str, svd_xml: &str) -> Result<Json, String> {
        let args = obj(vec![
            ("path", s(path)),
            ("architecture", s("armv7-m")),
            ("base_address", s("0x08000000")),
            ("svd_xml", s(svd_xml)),
        ]);
        inspect(&args)
    }

    fn json_num(value: &Json) -> u64 {
        match value {
            Num(text) => text.parse().unwrap_or_else(|_| panic!("bad number {text}")),
            other => panic!("expected number, got {other:?}"),
        }
    }

    fn svd_counts(evidence: &Json) -> (u64, u64) {
        let svd = evidence.get("normalized_result").unwrap().get("svd").unwrap();
        (
            json_num(svd.get("declared_irq_count").unwrap()),
            json_num(svd.get("bound_slot_count").unwrap()),
        )
    }

    fn slot_name(evidence: &Json, slot: usize) -> String {
        let entries = evidence.get("normalized_result").unwrap().get("arm_entries").unwrap().array().unwrap();
        let entry = &entries[slot];
        assert_eq!(json_num(entry.get("slot_index").unwrap()), slot as u64);
        entry.get("name").unwrap().text().unwrap().to_string()
    }

    fn anomaly_lines(evidence: &Json) -> Vec<String> {
        evidence
            .get("normalized_result")
            .unwrap()
            .get("anomalies")
            .unwrap()
            .array()
            .unwrap()
            .iter()
            .map(|item| item.text().unwrap().to_string())
            .collect()
    }

    fn assert_refused(result: Result<Json, String>, needle: &str) {
        match result {
            Ok(evidence) => panic!("svd_xml was accepted: {:?}", evidence.get("normalized_result").ok().and_then(|item| item.get("svd").ok())),
            Err(error) => assert!(error.contains(needle), "error missing {needle}: {error}"),
        }
    }

    #[test]
    fn svd_xml_path_is_refused() {
        let dir = scratch_dir("path");
        let image = write_vector_image(&dir);
        let svd_path = dir.join("fw_svd.xml");
        fs::write(&svd_path, SVD_TEXT).unwrap();
        let absolute = svd_path.to_str().unwrap().to_string();
        assert_refused(call(&image, &absolute), "not a file path");
        assert_refused(call(&image, "fixtures/fw_svd.xml"), "not a file path");
    }

    #[test]
    fn svd_xml_without_peripherals_is_refused() {
        let dir = scratch_dir("noperiph");
        let image = write_vector_image(&dir);
        let text = "<device><name>DEMO32</name></device>";
        assert_refused(call(&image, text), "<peripherals>");
    }

    #[test]
    fn svd_xml_text_binds_uart1_rx() {
        let dir = scratch_dir("text");
        let image = write_vector_image(&dir);
        let evidence = call(&image, SVD_TEXT).expect("SVD XML text");
        let (declared, bound) = svd_counts(&evidence);
        assert_eq!(declared, 2);
        assert_eq!(bound, 2);
        assert_eq!(slot_name(&evidence, 21), "UART1_RX");
        assert!(anomaly_lines(&evidence).iter().all(|line| !line.contains("svd_xml")));
    }

    #[test]
    fn svd_xml_empty_peripherals_declares_none() {
        let dir = scratch_dir("empty");
        let image = write_vector_image(&dir);
        let evidence = call(&image, "<device><peripherals></peripherals></device>").expect("empty peripherals element");
        let (declared, bound) = svd_counts(&evidence);
        assert_eq!(declared, 0);
        assert_eq!(bound, 0);
    }

    #[test]
    fn svd_xml_schema_describes_xml_text() {
        let catalog = crate::parse(include_str!("mcp_catalog.json")).expect("catalog parses");
        let tools = catalog.get("tools").unwrap().array().unwrap();
        let tool = tools
            .iter()
            .find(|tool| tool.get("name").and_then(Json::text).ok() == Some("inspect_firmware_vector_table"))
            .expect("inspect_firmware_vector_table");
        let description = tool
            .get("inputSchema")
            .unwrap()
            .get("properties")
            .unwrap()
            .get("svd_xml")
            .unwrap()
            .get("description")
            .unwrap()
            .text()
            .unwrap();
        assert_eq!(description, "Takes SVD XML text for a CMSIS-SVD document, not a file path.");
    }
}
