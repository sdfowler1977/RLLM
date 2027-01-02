//! Packet capture dissection: Ethernet, IP fragment and TCP reassembly, UDP, DNS,
//! HTTP/1.x, HTTP/2, QUIC headers, and TLS recovery from a key log.
//! Research: RFC 791, RFC 793, RFC 1035, RFC 8200, RFC 7540, RFC 7541,
//! RFC 8446, RFC 9000, RFC 9001, RFC 9369, and the classic capture block layouts.
#![allow(dead_code)]

use crate::tls_keylog;
use crate::evidence_bundle::admission;
use crate::Json::{self, *};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const TOOLS: &[&str] = &[
    "inspect_pcap_capture",
    "inspect_packet_capture",
    "inspect_packet_fields",
    "inspect_pcap_client",
    "capture_live_interface",
];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_pcap_client" => inspect_client(args),
        "capture_live_interface" => capture_live(args),
        "inspect_pcap_capture" => capture_summary(args),
        "inspect_packet_capture" => capture_fields(args),
        "inspect_packet_fields" => field_catalog(args),
        _ => Err(format!("Unknown tool {tool}")),
    }
}

/// Version of the in-process dissector, field registry and display-filter engine.
const NATIVE_ENGINE_VERSION: &str = "rea-native-dissector 2";

fn inspect_client(args: &Json) -> Result<Json, String> {
    Ok(evidence_unknown(
        "inspect_pcap_client",
        args,
        crate::obj(vec![("client", native_client())]),
    ))
}

/// Describes the native packet engine, its field registry and its display-filter engine.
fn native_client() -> Json {
    let protocols: Vec<Json> = CATALOG.iter().filter(|def| def.kind == "protocol").map(|def| s(def.abbr)).collect();
    let field_count = CATALOG.iter().filter(|def| def.kind == "field").count() as u64;
    crate::obj(vec![
        ("engine", s(NATIVE_ENGINE_VERSION)),
        ("execution", s("in-process")),
        ("external_programs", Arr(Vec::new())),
        ("capture_formats", Arr(vec![
            s("pcap (microsecond and nanosecond, either byte order)"),
            s("pcapng (SHB/IDB/EPB/SPB/legacy PB, multi-section, DSB TLS key logs)"),
        ])),
        ("link_types", Arr(vec![
            s("0 NULL/loopback"), s("1 Ethernet (802.1Q/802.1ad VLAN)"), s("12/101 raw IP"),
            s("113 Linux cooked SLL"), s("276 Linux cooked SLL2"),
            s("249 USBPcap"), s("189 Linux usbmon"), s("220 Linux usbmon mmapped"),
        ])),
        ("protocols", Arr(protocols)),
        ("field_count", n(field_count)),
        ("display_filter", crate::obj(vec![
            ("logical", Arr(["and &&", "or ||", "xor ^^", "not !", "( )"].iter().map(|v| s(v)).collect())),
            ("comparison", Arr(["== eq any_eq", "!= ne all_ne", "=== all_eq", "!== ~= any_ne", "> gt", ">= ge", "< lt", "<= le", "contains", "matches ~", "in { a b c..d }", "not in", "field slices [i:j] [i-j] [i] [:j] [i:] with negative offsets and comma lists", "field to field: ip.src == ip.dst, eth.src[0:3] == eth.dst[0:3]"].iter().map(|v| s(v)).collect())),
            ("values", Arr(["numbers (decimal, 0x hex, 0o octal, 0b binary)", "IPv4/IPv6 addresses and CIDR prefixes", "MAC addresses (: - . separators)", "byte strings (aa:bb:cc or quoted text)", "quoted strings with \\\" \\\\ \\n \\t \\xHH escapes", "character constants ('C', '\\n', '\\x41')", "PCRE-style regular expressions with (?i)"].iter().map(|v| s(v)).collect())),
        ])),
        ("decode_as", s("tcp.port==N,PROTOCOL or udp.port==N,PROTOCOL")),
        ("tls_decryption", s("TLS 1.2/1.3 and QUIC with an NSS key log (keylog_file or pcapng DSB)")),
    ])
}

fn capture_summary(args: &Json) -> Result<Json, String> {
    let started = clock_now();
    let limits = limits_of(args, 4 * 1024 * 1024)?;
    let summary = detail_summary(args)?;
    let path = absolute_text(args, "path")?;
    let bytes = load_limited(&path, limits.file_bytes.min(limits.input_bytes))?;
    let sha = tls_keylog::sha256_hex(&bytes);
    let keylog = read_keylog(args, &limits)?;
    let apps = applications(args, &limits)?;
    let mut report = dissect_bytes(&bytes, &keylog, &apps, &[], true, None, &limits, started)?;
    let normalized = present_summary(summary_json(&path, &sha, bytes.len() as u64, &mut report), false, None);
    let gaps = std::mem::take(&mut report.gaps);
    let full = evidence("inspect_pcap_capture", args, &path, &sha, &report.file_type, normalized.clone(), gaps.clone(), "derived");
    let retained = remember_capture(&full);
    let parent = json_text(&full, "evidence_id");
    let returned = if summary {
        let view = present_summary(normalized, true, if retained { parent.as_deref() } else { None });
        let mut summary_gaps = gaps;
        if !retained {
            summary_gaps.push("Complete capture evidence exceeds the in-process retention budget.".into());
        }
        evidence("inspect_pcap_capture", args, &path, &sha, &report.file_type, view, summary_gaps, "derived")
    } else {
        full
    };
    bounded_evidence(returned, &limits)
}

fn capture_fields(args: &Json) -> Result<Json, String> {
    let started = clock_now();
    let limits = limits_of(args, 4 * 1024 * 1024)?;
    let path = absolute_text(args, "path")?;
    let fields = string_list(args, "fields", true)?;
    if fields.is_empty() { return Err("Name at least one field.".into()); }
    let decode_text = string_list(args, "decode_as", false)?;
    let filter = opt_text(args, "display_filter");
    budget(&fields, &decode_text, filter.as_deref())?;
    let mut account = Account { limit: limits.address_space_bytes, used: 0 };
    account.charge(selector_bytes(&fields, &decode_text, filter.as_deref()))?;
    let decode = decode_rules(&decode_text)?;
    let packet_limit = opt_u64(args, "packet_limit")?;
    let two_pass = opt_bool(args, "two_pass", true)?;
    let match_offset = opt_u64(args, "match_offset")?.unwrap_or(0);
    let match_limit = match present(args, "match_limit") {
        Some(Null) => None,
        Some(_) => Some(opt_u64(args, "match_limit")?.ok_or("match_limit must be a positive integer or null")?),
        None => Some(50),
    };
    if matches!(match_limit, Some(0)) { return Err("match_limit must be a positive integer or null.".into()); }
    let bytes = load_limited(&path, limits.file_bytes.min(limits.input_bytes))?;
    let sha = tls_keylog::sha256_hex(&bytes);
    let keylog = read_keylog(args, &limits)?;
    let apps = applications(args, &limits)?;
    let report = dissect_bytes(&bytes, &keylog, &apps, &decode, two_pass, packet_limit, &limits, started)?;
    let program = match filter.as_deref() {
        Some(text) if !text.trim().is_empty() => Some(display_filter::compile(text)?),
        _ => None,
    };
    let simple = match (filter.as_deref(), program.as_ref()) {
        (Some(text), Some(program)) if !text.trim().is_empty() => simple_predicate(text, program, started, &limits)?,
        _ => None,
    };
    let invalid: Vec<&str> = fields.iter().map(String::as_str).filter(|field| field_def(field).is_none()).collect();
    if !invalid.is_empty() {
        return Err(format!("Some fields aren't valid: {}. Use inspect_packet_fields with kind fields to list the registered fields.", invalid.join(", ")));
    }
    let field_rows = native_capture_rows(&report.packets, &fields, program.as_ref(), simple.as_ref(), &limits, started, &mut account)?;
    let matching = field_rows.len() as u64;
    let rest = matching.saturating_sub(match_offset);
    let returned = match match_limit { Some(limit) => rest.min(limit), None => rest };
    let mut packets = Vec::new();
    for pkt in field_rows.iter().skip(match_offset as usize).take(returned as usize) {
        check_budget(started, &limits)?;
        account.charge(pkt.string().len() as u64)?;
        packets.push(pkt.clone());
    }
    let selection = selection_json(&path, &fields, filter.as_deref(), &decode_text, packet_limit, two_pass, match_offset, match_limit, args);
    let identity = program_identity();
    let normalized = crate::obj(vec![
        ("artifact", crate::obj(vec![("path", s(&path)), ("sha256", s(&sha)), ("bytes", n(bytes.len() as u64))])),
        ("selection", selection),
        ("packets", Arr(packets)),
        ("output_window", crate::obj(vec![
            ("matching_packets", n(matching)),
            ("returned_packets", n(returned)),
            ("has_more", Bool(rest > returned)),
        ])),
        ("read_scope", s(if packet_limit.is_some() { "up-to-input-packet-limit" } else { "to-eof" })),
        ("diagnostics", s(&if two_pass { String::new() } else { "Single pass kept each packet payload separate. TCP stream and IP fragment reassembly were not applied.".into() })),
        ("tool", identity.1),
        ("configuration", s("private-empty-personal-profile")),
        ("resource_limiter", identity.2),
        ("limits", limits_json(&limits)),
        ("hardware_acquisition", s("not-performed")),
    ]);
    let mut gaps = report.gaps;
    if !two_pass { gaps.push("Single pass did not reassemble TCP streams or IP fragments.".into()); }
    let produced = evidence("inspect_packet_capture", args, &path, &sha, &report.file_type, normalized, gaps, "observed");
    let produced_len = produced.string().len() as u64;
    if produced_len > limits.address_space_bytes || account.used.saturating_add(produced_len) > limits.address_space_bytes {
        return Err(format!("Capture dissection exceeded address_space_bytes {}.", limits.address_space_bytes));
    }
    bounded_evidence(produced, &limits)
}

fn field_catalog(args: &Json) -> Result<Json, String> {
    let started = clock_now();
    let limits = limits_of(args, 32 * 1024 * 1024)?;
    let mut account = Account { limit: limits.address_space_bytes, used: 0 };
    check_budget(started, &limits)?;
    let kind = opt_text(args, "kind").unwrap_or_else(|| "protocols".into());
    account.charge(kind.len() as u64)?;
    let catalog_kind = match kind.as_str() {
        "protocols" => "protocol",
        "fields" => "field",
        _ => return Err("kind must be protocols or fields.".into()),
    };
    let protocol = opt_text(args, "protocol");
    if let Some(protocol) = protocol.as_deref() { account.charge(protocol.len() as u64)?; }
    let query_len = match present(args, "query") {
        Some(Str(text)) => text.len() as u64,
        _ => 0,
    };
    let reserved = query_len.checked_mul(3).ok_or_else(|| format!("Capture dissection exceeded address_space_bytes {}.", limits.address_space_bytes))?;
    account.charge(reserved)?;
    let query_raw = opt_text(args, "query").unwrap_or_default();
    let query = query_raw.to_ascii_lowercase();
    let offset = opt_u64(args, "offset")?.unwrap_or(0);
    let limit = match present(args, "limit") {
        Some(Null) => None,
        Some(_) => Some(opt_u64(args, "limit")?.ok_or("limit must be a positive integer or null")?),
        None => Some(50),
    };
    let registry = CATALOG;
    let mut examined = 0u64;
    let mut matched = Vec::new();
    for (index, record) in registry.iter().enumerate() {
        if index % 8 == 0 { check_budget(started, &limits)?; }
        if record.kind != catalog_kind { continue; }
        examined += 1;
        if let Some(protocol) = protocol.as_deref() {
            let parent = if catalog_kind == "protocol" { record.abbr } else { record.parent.unwrap_or("") };
            if parent != protocol { continue; }
        }
        let hay = format!("{} {} {}", record.name, record.abbr, record.description).to_ascii_lowercase();
        account.charge(hay.len() as u64)?;
        if !query.is_empty() && !hay.contains(&query) { continue; }
        account.charge(RECORD_BYTES)?;
        matched.push((index + 1, record));
    }
    let matching = matched.len() as u64;
    let rest = matching.saturating_sub(offset);
    let returned = match limit { Some(limit) => rest.min(limit), None => rest };
    let records: Vec<Json> = matched.into_iter().skip(offset as usize).take(returned as usize)
        .map(|(index, record)| catalog_row(index, record)).collect();
    let identity = program_identity();
    let mut selection = vec![
        ("kind", s(&kind)),
        ("protocol", protocol.as_deref().map(s).unwrap_or(Null)),
        ("query", s(&query_raw)),
        ("offset", n(offset)),
        ("limit", limit.map(n).unwrap_or(Null)),
    ];
    if present(args, "producer_limits").is_some() { selection.push(("producer_limits", present(args, "producer_limits").unwrap().clone())); }
    let mut limits_out = limits_json(&limits);
    if let Obj(map) = &mut limits_out { map.insert("record_budget_bytes".into(), n(8_388_608)); }
    let normalized = crate::obj(vec![
        ("selection", crate::obj(selection)),
        ("records", Arr(records)),
        ("output_window", crate::obj(vec![
            ("examined", n(examined)),
            ("matching", n(matching)),
            ("returned", n(returned)),
            ("has_more", Bool(rest > returned)),
        ])),
        ("diagnostics", s("")),
        ("tool", identity.1),
        ("resource_limiter", identity.2),
        ("limits", limits_out),
        ("configuration", s("private-empty-personal-profile")),
        ("hardware_acquisition", s("not-performed")),
    ]);
    let produced = evidence_unknown("inspect_packet_fields", args, normalized);
    let produced_len = produced.string().len() as u64;
    if produced_len > limits.address_space_bytes || account.used.saturating_add(produced_len) > limits.address_space_bytes {
        return Err(format!("Capture dissection exceeded address_space_bytes {}.", limits.address_space_bytes));
    }
    bounded_evidence(produced, &limits)
}

#[derive(Clone, Copy)]
struct Limits { input_bytes: u64, output_bytes: u64, command_timeout_ms: u128, address_space_bytes: u64, file_bytes: u64, cpu_seconds: u64 }

struct Account { limit: u64, used: u64 }

impl Account {
    fn charge(&mut self, bytes: u64) -> Result<(), String> {
        let next = self.used.saturating_add(bytes);
        if next > self.limit {
            return Err(format!("Capture dissection exceeded address_space_bytes {}.", self.limit));
        }
        self.used = next;
        Ok(())
    }
}

const CEIL_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const CEIL_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;
const CEIL_TIMEOUT_MS: u128 = 120_000;
const CEIL_ADDRESS_BYTES: u64 = 1024 * 1024 * 1024;
const CEIL_FILE_BYTES: u64 = 64 * 1024 * 1024;
const CEIL_CPU_SECONDS: u64 = 120;
const MAX_KEYLOG_BYTES: usize = 16 * 1024 * 1024;
/// Working memory reserved for one retained frame, packet, or segment record.
const RECORD_BYTES: u64 = 256;
const MAX_RETAINED_CAPTURES: usize = 4;
const MAX_RETAINED_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const QUIC_PN_MAX: u64 = (1u64 << 62) - 1;

fn clamp_u64(value: u64, ceiling: u64) -> u64 {
    value.clamp(1, ceiling.max(1))
}

#[derive(Clone, Copy)]
struct Clock {
    wall: Instant,
    cpu_start_ns: u128,
}

fn clock_now() -> Clock {
    Clock { wall: Instant::now(), cpu_start_ns: thread_cpu_ns() }
}

fn check_budget(started: Clock, limits: &Limits) -> Result<(), String> {
    match budget_exceeded(started, limits) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn budget_failure(error: &str) -> bool {
    error.contains("address_space_bytes") || error.contains("cpu_seconds") || error.contains("command_timeout_ms")
}

fn budget_exceeded(started: Clock, limits: &Limits) -> Option<String> {
    let elapsed = started.wall.elapsed();
    if elapsed.as_millis() > limits.command_timeout_ms {
        return Some(format!("Capture dissection exceeded command_timeout_ms {}.", limits.command_timeout_ms));
    }
    let cpu_ns = thread_cpu_ns().saturating_sub(started.cpu_start_ns);
    if cpu_ns / 1_000_000_000 >= u128::from(limits.cpu_seconds) {
        return Some(format!("Capture dissection exceeded cpu_seconds {}.", limits.cpu_seconds));
    }
    None
}

#[cfg(windows)]
fn thread_cpu_ns() -> u128 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThread() -> *mut core::ffi::c_void;
        fn GetThreadTimes(thread: *mut core::ffi::c_void, created: *mut i64, exited: *mut i64, kernel: *mut i64, user: *mut i64) -> i32;
    }
    let mut created = 0i64;
    let mut exited = 0i64;
    let mut kernel = 0i64;
    let mut user = 0i64;
    let ok = unsafe { GetThreadTimes(GetCurrentThread(), &mut created, &mut exited, &mut kernel, &mut user) };
    if ok == 0 { return 0; }
    let _ = (created, exited);
    (kernel.max(0) as u128).saturating_add(user.max(0) as u128).saturating_mul(100)
}

#[cfg(unix)]
fn thread_cpu_ns() -> u128 {
    #[repr(C)]
    struct Timespec { tv_sec: i64, tv_nsec: i64 }
    #[link(name = "c")]
    extern "C" {
        fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32;
    }
    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
    let mut sample = Timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut sample) } != 0 { return 0; }
    if sample.tv_sec < 0 || sample.tv_nsec < 0 { return 0; }
    (sample.tv_sec as u128).saturating_mul(1_000_000_000).saturating_add(sample.tv_nsec as u128)
}

#[cfg(not(any(windows, unix)))]
fn thread_cpu_ns() -> u128 { 0 }

fn limits_of(args: &Json, output_default: u64) -> Result<Limits, String> {
    let src = present(args, "producer_limits").unwrap_or(&Null);
    let mut limits = Limits {
        input_bytes: clamp_u64(32 * 1024 * 1024, CEIL_INPUT_BYTES),
        output_bytes: clamp_u64(output_default, CEIL_OUTPUT_BYTES),
        command_timeout_ms: 30_000u128.clamp(1, CEIL_TIMEOUT_MS),
        address_space_bytes: clamp_u64(1024 * 1024 * 1024, CEIL_ADDRESS_BYTES),
        file_bytes: clamp_u64(64 * 1024 * 1024, CEIL_FILE_BYTES),
        cpu_seconds: clamp_u64(30, CEIL_CPU_SECONDS),
    };
    if let Obj(_) = src {
        if let Some(v) = opt_u64(src, "input_bytes")? { limits.input_bytes = clamp_u64(v, CEIL_INPUT_BYTES); }
        if let Some(v) = opt_u64(src, "output_bytes")? { limits.output_bytes = clamp_u64(v, CEIL_OUTPUT_BYTES); }
        if let Some(v) = opt_u64(src, "command_timeout_ms")? { limits.command_timeout_ms = (v as u128).clamp(1, CEIL_TIMEOUT_MS); }
        if let Some(v) = opt_u64(src, "address_space_bytes")? { limits.address_space_bytes = clamp_u64(v, CEIL_ADDRESS_BYTES); }
        if let Some(v) = opt_u64(src, "file_bytes")? { limits.file_bytes = clamp_u64(v, CEIL_FILE_BYTES); }
        if let Some(v) = opt_u64(src, "cpu_seconds")? { limits.cpu_seconds = clamp_u64(v, CEIL_CPU_SECONDS); }
    } else if !matches!(src, Null) && present(args, "producer_limits").is_some() {
        return Err("producer_limits must be an object.".into());
    }
    limits.input_bytes = limits.input_bytes.min(limits.address_space_bytes);
    limits.file_bytes = limits.file_bytes.min(limits.address_space_bytes);
    Ok(limits)
}

fn limits_json(limits: &Limits) -> Json {
    crate::obj(vec![
        ("input_bytes", n(limits.input_bytes)),
        ("output_bytes", n(limits.output_bytes)),
        ("command_timeout_ms", n(limits.command_timeout_ms as u64)),
        ("address_space_bytes", n(limits.address_space_bytes)),
        ("file_bytes", n(limits.file_bytes)),
        ("cpu_seconds", n(limits.cpu_seconds)),
    ])
}

struct Report {
    file_type: String,
    encapsulation: String,
    snaplen: Option<u32>,
    packets: Vec<Pkt>,
    gaps: Vec<String>,
    dns: Vec<DnsRow>,
    sni: Vec<String>,
    uris: Vec<String>,
    redactions: u64,
    unattributed: Vec<String>,
    unattributed_packets: u64,
    attribution: Vec<Json>,
    start_ns: Option<u128>,
    end_ns: Option<u128>,
}

struct Pkt {
    number: u64,
    ns: Option<u128>,
    stack: Vec<String>,
    eth_src: Option<String>,
    eth_dst: Option<String>,
    eth_type: Option<u16>,
    src: Option<String>,
    dst: Option<String>,
    v6: bool,
    proto: Option<u8>,
    sport: Option<u16>,
    dport: Option<u16>,
    tcp: bool,
    udp: bool,
    seq: Option<u32>,
    syn: bool,
    stream: Option<u64>,
    payload: Vec<u8>,
    fragment: Option<IpFragment>,
    fields: BTreeMap<String, Vec<String>>,
    notes: Vec<String>,
    uri_redacted: Vec<bool>,
}

#[derive(Clone, Copy)]
struct IpFragment {
    id: u32,
    offset: usize,
    more: bool,
    next: u8,
    valid: bool,
    max_len: usize,
}

struct DnsRow { query: String, labels: Vec<String>, addrs: Vec<String> }
struct AppHint { name: String, address: Option<String>, port: Option<u16> }
struct DecodeAs { tcp: bool, port: u16, proto: String }

fn dissect_bytes(
    bytes: &[u8], keylog: &str, apps: &[AppHint], decode: &[DecodeAs], reassemble: bool,
    packet_limit: Option<u64>, limits: &Limits, started: Clock,
) -> Result<Report, String> {
    let mut account = Account { limit: limits.address_space_bytes, used: 0 };
    account.charge(application_bytes(apps))?;
    account.charge(bytes.len() as u64)?;
    account.charge(keylog.len() as u64)?;
    let captured = read_capture(bytes, &mut account, started, limits)?;
    let mut merged_keylog = keylog.to_string();
    if !captured.embedded_keylog.is_empty() {
        account.charge(captured.embedded_keylog.len() as u64)?;
        if !merged_keylog.is_empty() && !merged_keylog.ends_with('\n') { merged_keylog.push('\n'); }
        merged_keylog.push_str(&captured.embedded_keylog);
    }
    let mut packets: Vec<Pkt> = Vec::new();
    let mut fragment_resource = false;
    let mut fragment_retained = 0u64;
    let mut gaps = captured.file_gaps;
    let mut start_ns = None;
    let mut end_ns = None;
    let frame_total = captured.frames.len();
    let mut first_ns: Option<u128> = None;
    for frame in captured.frames {
        check_budget(started, limits)?;
        if let Some(limit) = packet_limit {
            if packets.len() as u64 >= limit { break; }
        }
        account.charge(RECORD_BYTES)?;
        if let Some(ns) = frame.ns {
            start_ns = Some(start_ns.map_or(ns, |have: u128| have.min(ns)));
            end_ns = Some(end_ns.map_or(ns, |have: u128| have.max(ns)));
        }
        let mut pkt = blank_packet(packets.len() as u64 + 1, frame.ns);
        pkt.fields.insert("frame.len".into(), vec![frame.orig_len.to_string()]);
        pkt.fields.insert("frame.cap_len".into(), vec![frame.data.len().to_string()]);
        if let Some(ns) = frame.ns {
            pkt.fields.insert("frame.time_epoch".into(), vec![seconds_text(ns as i128)]);
            let first = *first_ns.get_or_insert(ns);
            pkt.fields.insert("frame.time_relative".into(), vec![seconds_text(ns as i128 - first as i128)]);
        }
        match link_payload(frame.link, &frame.data, &mut pkt) {
            Ok(()) => {}
            Err(error) => gaps.push(format!("Packet {} was not decoded: {error}", pkt.number)),
        }
        if pkt.fragment.is_some() && reassemble {
            // Admit each fragment before retaining it across packet iterations.
            // Reserve its payload, map key, and membership records together.
            let cost = (pkt.payload.len() as u64).saturating_add(3 * RECORD_BYTES);
            if fragment_resource || account.used.saturating_add(cost).saturating_add(RECORD_BYTES) > account.limit {
                if !fragment_resource {
                    for previous in &mut packets {
                        if previous.fragment.is_some() { previous.payload = Vec::new(); }
                    }
                    account.used = account.used.saturating_sub(fragment_retained);
                }
                fragment_resource = true;
                pkt.payload = Vec::new();
            } else {
                account.charge(cost)?;
                fragment_retained = fragment_retained.saturating_add(cost);
            }
        }
        if frame.truncated {
            gaps.push(format!("Packet {} captured length is shorter than the original packet length.", pkt.number));
        }
        if frame.overlong {
            gaps.push(format!("Packet {} captured length is longer than the original packet length.", pkt.number));
        }
        if frame.timestamp_unrepresentable {
            gaps.push(format!("Packet {} timestamp does not fit a civil date.", pkt.number));
        }
        for note in pkt.notes.drain(..) {
            gaps.push(format!("Packet {} {note}", pkt.number));
        }
        packets.push(pkt);
    }
    if packets.len() < frame_total {
        gaps.push(format!("Stopped after {} of {frame_total} frames because the packet limit was reached.", packets.len()));
    }
    let mut history = QuicPnHistory::default();
    reassemble_ip_fragments(&mut packets, reassemble, fragment_resource, &mut account, started, limits)?;
    for pkt in &mut packets {
        for note in pkt.notes.drain(..) {
            gaps.push(format!("Packet {} {note}", pkt.number));
        }
    }
    if reassemble {
        enrich(&mut packets, &merged_keylog, decode, &mut gaps, started, limits, &mut account, &mut history)?;
    } else {
        for pkt in &mut packets { decode_one(pkt, &merged_keylog, decode, &mut gaps, &mut history, started, limits, &mut account)?; }
    }
    for pkt in &mut packets {
        for note in pkt.notes.drain(..) {
            gaps.push(format!("Packet {} {note}", pkt.number));
        }
    }
    let mut dns = Vec::new();
    let mut sni = Vec::new();
    let mut uris = Vec::new();
    let mut redactions = 0u64;
    let mut unattributed = Vec::new();
    let mut unattributed_packets = 0u64;
    for pkt in &packets {
        check_budget(started, limits)?;
        let queries = pkt.fields.get("dns.qry.name").cloned().unwrap_or_default();
        let labels = pkt.fields.get("dns.labels").cloned().unwrap_or_default();
        let grouped = pkt.fields.get("dns.qry.labels").cloned().unwrap_or_default();
        let addrs = pkt.fields.get("dns.answer").cloned().unwrap_or_default();
        let own_labels = grouped.len() == queries.len() && !grouped.is_empty();
        for (step, query) in queries.iter().enumerate() {
            if step % 32 == 0 { check_budget(started, limits)?; }
            let row_labels = if own_labels && grouped[step] != DNS_LABELS_UNGROUPED {
                split_dns_label_group(&grouped[step])
            } else if step == 0 { labels.clone() } else { Vec::new() };
            let row_addrs = if step == 0 { addrs.clone() } else { Vec::new() };
            if !dns.iter().any(|row: &DnsRow| row.query == *query && row.labels == row_labels) {
                dns.push(DnsRow { query: query.clone(), labels: row_labels, addrs: row_addrs });
            } else if let Some(row) = dns.iter_mut().find(|row| row.query == *query && row.labels == row_labels) {
                for addr in row_addrs { if !row.addrs.contains(&addr) { row.addrs.push(addr); } }
            }
        }
        if queries.is_empty() {
            if let Some(addrs) = pkt.fields.get("dns.unattributed") {
                if !addrs.is_empty() { unattributed_packets += 1; }
                for addr in addrs { if !unattributed.contains(addr) { unattributed.push(addr.clone()); } }
            }
        }
        for name in pkt.fields.get("tls.handshake.extensions_server_name").into_iter().flatten() {
            if !sni.contains(name) { sni.push(name.clone()); }
        }
        let uri_values = pkt.fields.get("http.request.full_uri").cloned().unwrap_or_default();
        for (step, uri) in uri_values.iter().enumerate() {
            if step % 32 == 0 { check_budget(started, limits)?; }
            let (shown, redacted) = redact_uri(uri, started, limits, &mut account)?;
            let already = pkt.uri_redacted.len() == uri_values.len() && pkt.uri_redacted.get(step).copied().unwrap_or(false);
            if redacted || already { redactions += 1; }
            if !uris.contains(&shown) { uris.push(shown); }
        }
    }
    bound(&mut dns, 1024, &mut gaps, "DNS queries");
    bound_str(&mut sni, 1024, &mut gaps, "server names");
    bound_str(&mut uris, 1024, &mut gaps, "HTTP URIs");
    let attribution = attribute(&packets, apps, &dns, started, limits)?;
    Ok(Report { file_type: captured.file_type, encapsulation: captured.encapsulation, snaplen: captured.snaplen, packets, gaps, dns, sni, uris, redactions, unattributed, unattributed_packets, attribution, start_ns, end_ns })
}

fn blank_packet(number: u64, ns: Option<u128>) -> Pkt {
    Pkt { number, ns, stack: Vec::new(), eth_src: None, eth_dst: None, eth_type: None, src: None, dst: None, v6: false, proto: None, sport: None, dport: None, tcp: false, udp: false, seq: None, syn: false, stream: None, payload: Vec::new(), fragment: None, fields: BTreeMap::new(), notes: Vec::new(), uri_redacted: Vec::new() }
}

fn link_payload(link: u32, data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    match link {
        1 => ethernet(data, pkt),
        0 => {
            if data.len() < 4 { return Err("Loopback header is short.".into()); }
            let family = u32::from_le_bytes(data[..4].try_into().unwrap());
            if family == 2 { ipv4(&data[4..], pkt) } else { ipv6(&data[4..], pkt) }
        }
        101 | 12 => if data.first().copied().unwrap_or(0) >> 4 == 6 { ipv6(data, pkt) } else { ipv4(data, pkt) },
        113 => {
            if data.len() < 16 { return Err("Cooked capture header is short.".into()); }
            let proto = u16::from_be_bytes([data[14], data[15]]);
            ether_type(proto, &data[16..], pkt)
        }
        276 => {
            if data.len() < 20 { return Err("Cooked capture header is short.".into()); }
            let proto = u16::from_be_bytes([data[0], data[1]]);
            ether_type(proto, &data[20..], pkt)
        }
        249 => usbpcap(data, pkt),
        189 => usbmon(data, pkt, 48),
        220 => usbmon(data, pkt, 64),
        other => Err(format!("Link type {other} is not dissected.")),
    }
}

const USB_TRANSFER_NAMES: [&str; 4] = ["isochronous", "interrupt", "control", "bulk"];

fn usb_common(pkt: &mut Pkt, bus: u16, device: u16, endpoint: u8, transfer: u8, from_device: bool) {
    pkt.stack.push("usb".into());
    let ep_number = endpoint & 0x7f;
    let device_text = format!("{bus}.{device}.{ep_number}");
    let (src, dst) = if from_device { (device_text, "host".to_owned()) } else { ("host".to_owned(), device_text) };
    pkt.fields.insert("usb.src".into(), vec![src.clone()]);
    pkt.fields.insert("usb.dst".into(), vec![dst.clone()]);
    pkt.fields.insert("usb.addr".into(), vec![src, dst]);
    pkt.fields.insert("usb.bus_id".into(), vec![bus.to_string()]);
    pkt.fields.insert("usb.device_address".into(), vec![device.to_string()]);
    pkt.fields.insert("usb.endpoint_address".into(), vec![format!("{endpoint:#04x}")]);
    pkt.fields.insert("usb.endpoint_address.direction".into(), vec![u8::from(endpoint & 0x80 != 0).to_string()]);
    pkt.fields.insert("usb.endpoint_address.number".into(), vec![ep_number.to_string()]);
    pkt.fields.insert("usb.transfer_type".into(), vec![format!("{transfer:#04x}")]);
    if let Some(name) = USB_TRANSFER_NAMES.get(transfer as usize) {
        pkt.fields.insert("usb.transfer_type.name".into(), vec![(*name).to_owned()]);
    }
}

fn usb_setup(pkt: &mut Pkt, setup: &[u8]) {
    pkt.fields.insert("usb.bmRequestType".into(), vec![format!("{:#04x}", setup[0])]);
    pkt.fields.insert("usb.setup.bRequest".into(), vec![setup[1].to_string()]);
    pkt.fields.insert("usb.setup.wValue".into(), vec![format!("{:#06x}", u16::from_le_bytes([setup[2], setup[3]]))]);
    pkt.fields.insert("usb.setup.wIndex".into(), vec![u16::from_le_bytes([setup[4], setup[5]]).to_string()]);
    pkt.fields.insert("usb.setup.wLength".into(), vec![u16::from_le_bytes([setup[6], setup[7]]).to_string()]);
}

fn usb_data(pkt: &mut Pkt, data: &[u8]) {
    if !data.is_empty() {
        pkt.fields.insert("usb.capdata".into(), vec![tls_keylog::hex(data)]);
        pkt.payload = data.to_vec();
    }
}

/// USBPcap pseudo-header (LINKTYPE_USBPCAP 249), little-endian, from the USBPcap capture format.
fn usbpcap(data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    if data.len() < 27 { return Err("USBPcap header is short.".into()); }
    let header_len = u16::from_le_bytes([data[0], data[1]]) as usize;
    if header_len < 27 || header_len > data.len() { return Err("USBPcap header length is outside the packet.".into()); }
    let irp_id = u64::from_le_bytes(data[2..10].try_into().unwrap());
    let status = u32::from_le_bytes(data[10..14].try_into().unwrap());
    let function = u16::from_le_bytes([data[14], data[15]]);
    let info = data[16];
    let bus = u16::from_le_bytes([data[17], data[18]]);
    let device = u16::from_le_bytes([data[19], data[20]]);
    let endpoint = data[21];
    let transfer = data[22];
    let data_len = u32::from_le_bytes(data[23..27].try_into().unwrap()) as usize;
    usb_common(pkt, bus, device, endpoint, transfer, info & 0x01 != 0);
    pkt.fields.insert("usb.irp_id".into(), vec![format!("{irp_id:#018x}")]);
    pkt.fields.insert("usb.usbd_status".into(), vec![format!("{status:#010x}")]);
    pkt.fields.insert("usb.function".into(), vec![function.to_string()]);
    pkt.fields.insert("usb.irp_info.direction".into(), vec![(info & 0x01).to_string()]);
    pkt.fields.insert("usb.data_len".into(), vec![data_len.to_string()]);
    let mut body = &data[header_len..];
    if data_len < body.len() { body = &body[..data_len]; }
    if data_len > body.len() { pkt.notes.push("USBPcap data length extends past the captured packet.".into()); }
    if transfer == 2 && header_len >= 28 {
        let stage = data[27];
        pkt.fields.insert("usb.control_stage".into(), vec![stage.to_string()]);
        if stage == 0 && body.len() >= 8 {
            usb_setup(pkt, &body[..8]);
            body = &body[8..];
        }
    }
    usb_data(pkt, body);
    Ok(())
}

/// Linux usbmon binary header (LINKTYPE_USB_LINUX 189, 48 bytes; LINKTYPE_USB_LINUX_MMAPPED 220, 64 bytes).
/// The kernel writes it in host byte order; captures from big-endian hosts are recognized by the bus number.
fn usbmon(data: &[u8], pkt: &mut Pkt, header_len: usize) -> Result<(), String> {
    if data.len() < header_len { return Err("Linux USB header is short.".into()); }
    let little_bus = u16::from_le_bytes([data[12], data[13]]);
    let big_bus = u16::from_be_bytes([data[12], data[13]]);
    let little = little_bus <= big_bus;
    let u16v = |at: usize| if little { u16::from_le_bytes([data[at], data[at + 1]]) } else { u16::from_be_bytes([data[at], data[at + 1]]) };
    let u32v = |at: usize| { let b = [data[at], data[at + 1], data[at + 2], data[at + 3]]; if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) } };
    let u64v = |at: usize| { let b: [u8; 8] = data[at..at + 8].try_into().unwrap(); if little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) } };
    let urb_id = u64v(0);
    let urb_type = data[8];
    let transfer = data[9];
    let endpoint = data[10];
    let device = data[11] as u16;
    let bus = u16v(12);
    let flag_setup = data[14];
    let flag_data = data[15];
    let status = u32v(28) as i32;
    let urb_len = u32v(32) as usize;
    let cap_len = u32v(36) as usize;
    // Submissions travel host to device and completions device to host, as Wireshark labels usbmon URBs.
    usb_common(pkt, bus, device, endpoint, transfer, urb_type == b'C');
    pkt.fields.insert("usb.urb_id".into(), vec![format!("{urb_id:#018x}")]);
    pkt.fields.insert("usb.urb_type".into(), vec![char::from(urb_type).to_string()]);
    pkt.fields.insert("usb.urb_status".into(), vec![status.to_string()]);
    pkt.fields.insert("usb.urb_len".into(), vec![urb_len.to_string()]);
    pkt.fields.insert("usb.data_len".into(), vec![cap_len.to_string()]);
    pkt.fields.insert("usb.setup_flag".into(), vec![flag_setup.to_string()]);
    pkt.fields.insert("usb.data_flag".into(), vec![char::from(flag_data).to_string()]);
    if transfer == 2 && urb_type == b'S' && flag_setup == 0 {
        usb_setup(pkt, &data[40..48]);
    }
    let body = &data[header_len..];
    let body = &body[..body.len().min(cap_len)];
    if cap_len > data.len() - header_len { pkt.notes.push("Linux USB captured data extends past the packet.".into()); }
    usb_data(pkt, body);
    Ok(())
}

fn ethernet(data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    if data.len() < 14 { return Err("Ethernet header is short.".into()); }
    pkt.stack.push("eth".into());
    pkt.eth_dst = Some(mac(&data[..6]));
    pkt.eth_src = Some(mac(&data[6..12]));
    let mut proto = u16::from_be_bytes([data[12], data[13]]);
    let mut rest = &data[14..];
    for _ in 0..2 {
        if matches!(proto, 0x8100 | 0x88a8 | 0x9100) {
            if rest.len() < 4 { return Err("VLAN header is short.".into()); }
            let tci = u16::from_be_bytes([rest[0], rest[1]]);
            if !pkt.stack.iter().any(|item| item == "vlan") { pkt.stack.push("vlan".into()); }
            pkt.fields.entry("vlan.id".into()).or_default().push((tci & 0x0fff).to_string());
            pkt.fields.entry("vlan.priority".into()).or_default().push((tci >> 13).to_string());
            proto = u16::from_be_bytes([rest[2], rest[3]]);
            rest = &rest[4..];
        }
    }
    pkt.eth_type = Some(proto);
    ether_type(proto, rest, pkt)
}

fn ether_type(proto: u16, data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    match proto {
        0x0800 => ipv4(data, pkt),
        0x86dd => ipv6(data, pkt),
        0x0806 => arp(data, pkt),
        _ => {
            pkt.notes.push(format!("EtherType {proto:#06x} is not dissected."));
            Ok(())
        }
    }
}

fn arp(data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    if data.len() < 8 { return Err("ARP header is short.".into()); }
    pkt.stack.push("arp".into());
    let htype = u16::from_be_bytes([data[0], data[1]]);
    let ptype = u16::from_be_bytes([data[2], data[3]]);
    let hlen = data[4] as usize;
    let plen = data[5] as usize;
    let opcode = u16::from_be_bytes([data[6], data[7]]);
    pkt.fields.insert("arp.opcode".into(), vec![opcode.to_string()]);
    let need = 8 + 2 * (hlen + plen);
    if data.len() < need { return Err("ARP addresses extend past the packet.".into()); }
    if htype == 1 && ptype == 0x0800 && hlen == 6 && plen == 4 {
        let body = &data[8..];
        pkt.fields.insert("arp.src.hw_mac".into(), vec![mac(&body[0..6])]);
        pkt.fields.insert("arp.src.proto_ipv4".into(), vec![ipv4_text(&body[6..10])]);
        pkt.fields.insert("arp.dst.hw_mac".into(), vec![mac(&body[10..16])]);
        pkt.fields.insert("arp.dst.proto_ipv4".into(), vec![ipv4_text(&body[16..20])]);
    } else {
        pkt.notes.push(format!("ARP hardware type {htype} with protocol type {ptype:#06x} keeps only its opcode."));
    }
    Ok(())
}

fn ipv4(data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    if data.len() < 20 || data[0] >> 4 != 4 { return Err("IPv4 header is short.".into()); }
    let ihl = (data[0] & 0x0f) as usize * 4;
    if ihl < 20 || data.len() < ihl { return Err("IPv4 header length is outside the packet.".into()); }
    pkt.stack.push("ip".into());
    pkt.v6 = false;
    pkt.proto = Some(data[9]);
    pkt.src = Some(ipv4_text(&data[12..16]));
    pkt.dst = Some(ipv4_text(&data[16..20]));
    let total = u16::from_be_bytes([data[2], data[3]]) as usize;
    {
        let word = u16::from_be_bytes([data[6], data[7]]);
        pkt.fields.insert("ip.ttl".into(), vec![data[8].to_string()]);
        pkt.fields.insert("ip.len".into(), vec![total.to_string()]);
        pkt.fields.insert("ip.id".into(), vec![format!("{:#06x}", u16::from_be_bytes([data[4], data[5]]))]);
        pkt.fields.insert("ip.hdr_len".into(), vec![ihl.to_string()]);
        pkt.fields.insert("ip.flags.df".into(), vec![u8::from(word & 0x4000 != 0).to_string()]);
        pkt.fields.insert("ip.flags.mf".into(), vec![u8::from(word & 0x2000 != 0).to_string()]);
        pkt.fields.insert("ip.frag_offset".into(), vec![((word & 0x1fff) as usize * 8).to_string()]);
    }
    let end = if total < ihl {
        pkt.notes.push("IPv4 total length is below the header length.".into());
        data.len()
    } else if total > data.len() {
        pkt.notes.push("IPv4 total length extends past the captured packet.".into());
        data.len()
    } else {
        total
    };
    let flags = u16::from_be_bytes([data[6], data[7]]);
    let offset = (flags & 0x1fff) as usize * 8;
    let more = flags & 0x2000 != 0;
    let payload = &data[ihl..end.max(ihl).min(data.len())];
    if offset != 0 || more {
        pkt.fields.entry("ip.fragment".into()).or_default().push(format!("{offset}+{}", payload.len()));
        pkt.fragment = Some(IpFragment {
            id: u16::from_be_bytes([data[4], data[5]]) as u32, offset, more,
            next: data[9], valid: total >= ihl && total <= data.len(), max_len: 65535 - ihl,
        });
        pkt.payload = payload.to_vec();
        return Ok(());
    }
    transport(data[9], payload, pkt)
}

fn jumbo_payload_len(data: &[u8]) -> Option<usize> {
    if data.len() < 42 || data[6] != 0 { return None; }
    let ext_len = (data[41] as usize).saturating_add(1).saturating_mul(8);
    if ext_len < 8 || data.len() < 40 + ext_len { return None; }
    let hbh = &data[40..40 + ext_len];
    let mut at = 2usize;
    while at < hbh.len() {
        let kind = hbh[at];
        if kind == 0 { at += 1; continue; }
        if at + 1 >= hbh.len() { return None; }
        let len = hbh[at + 1] as usize;
        let value = at.checked_add(2)?;
        let next = value.checked_add(len)?;
        if next > hbh.len() { return None; }
        if kind == 0xc2 && len == 4 {
            let jumbo = u32::from_be_bytes(hbh[value..value + 4].try_into().ok()?) as usize;
            return if jumbo > 65535 { Some(jumbo) } else { None };
        }
        at = next;
    }
    None
}

fn ipv6(data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    if data.len() < 40 || data[0] >> 4 != 6 { return Err("IPv6 header is short.".into()); }
    pkt.stack.push("ipv6".into());
    pkt.v6 = true;
    pkt.src = Some(ipv6_text(&data[8..24]));
    pkt.dst = Some(ipv6_text(&data[24..40]));
    pkt.proto = Some(data[6]);
    let next = data[6];
    let declared = u16::from_be_bytes([data[4], data[5]]) as usize;
    pkt.fields.insert("ipv6.hlim".into(), vec![data[7].to_string()]);
    pkt.fields.insert("ipv6.plen".into(), vec![declared.to_string()]);
    pkt.fields.insert("ipv6.flow".into(), vec![format!("{:#07x}", u32::from_be_bytes([0, data[1] & 0x0f, data[2], data[3]]))]);
    let mut payload_len = if declared == 0 { jumbo_payload_len(data).unwrap_or(0) } else { declared };
    let captured = data.len().saturating_sub(40);
    if payload_len > captured {
        pkt.notes.push("IPv6 payload length extends past the captured packet.".into());
        payload_len = captured;
    }
    ipv6_payload(next, &data[40..40 + payload_len], pkt, declared != 0 && declared <= captured, 65535, true)
}

fn ipv6_payload(mut next: u8, mut rest: &[u8], pkt: &mut Pkt, valid: bool, mut max_len: usize, allow_fragment: bool) -> Result<(), String> {
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                if rest.len() < 2 { return Err("IPv6 extension is short.".into()); }
                let len = (rest[1] as usize + 1) * 8;
                if rest.len() < len { return Err("IPv6 extension is truncated.".into()); }
                next = rest[0];
                rest = &rest[len..];
                max_len = max_len.saturating_sub(len);
            }
            44 => {
                if !allow_fragment { return Err("Nested IPv6 fragment header is invalid.".into()); }
                if rest.len() < 8 { return Err("IPv6 fragment header is short.".into()); }
                next = rest[0];
                let word = u16::from_be_bytes([rest[2], rest[3]]);
                let off = (word >> 3) as usize * 8;
                let more = word & 0x0001 != 0;
                let id = u32::from_be_bytes(rest[4..8].try_into().unwrap());
                rest = &rest[8..];
                if off != 0 || more {
                    pkt.fields.entry("ipv6.fragment".into()).or_default().push(format!("{off}+{}", rest.len()));
                    pkt.fragment = Some(IpFragment {
                        id, offset: off, more, next, valid, max_len,
                    });
                    pkt.payload = rest.to_vec();
                    return Ok(());
                }
            }
            51 => {
                if rest.len() < 2 { return Err("Authentication header is short.".into()); }
                let len = (rest[1] as usize + 2) * 4;
                if rest.len() < len { return Err("Authentication header is truncated.".into()); }
                next = rest[0];
                rest = &rest[len..];
                max_len = max_len.saturating_sub(len);
            }
            50 => {
                pkt.fields.entry("ip.proto".into()).or_default().push("50".into());
                pkt.notes.push("IPv6 encapsulated security payload was not decrypted.".into());
                return Ok(());
            }
            _ => break,
        }
    }
    if matches!(next, 0 | 43 | 44 | 50 | 51 | 60) {
        pkt.notes.push("IPv6 extension chain exceeds 8 headers.".into());
    }
    if rest.is_empty() && !matches!(next, 0 | 43 | 44 | 50 | 51 | 59 | 60) {
        pkt.notes.push("IPv6 payload length leaves no bytes for the next header.".into());
        return Ok(());
    }
    transport(next, rest, pkt)
}

// RFC 8200 requires the initial fragment to include the extension chain and
// upper-layer header. Check its own bytes, never bytes supplied by later fragments.
fn ipv6_initial_headers(mut next: u8, mut rest: &[u8]) -> Result<(), String> {
    for depth in 0..=8 {
        let len = match next {
            0 | 43 | 60 if depth < 8 && rest.len() >= 2 => (rest[1] as usize + 1) * 8,
            51 if depth < 8 && rest.len() >= 2 => (rest[1] as usize + 2) * 4,
            44 => return Err("Nested IPv6 fragment header is invalid.".into()),
            6 if rest.len() >= 20 => {
                let len = (rest[12] >> 4) as usize * 4;
                if len >= 20 && rest.len() >= len { return Ok(()); }
                break;
            }
            17 if rest.len() >= 8 => return Ok(()),
            132 if rest.len() >= 12 => return Ok(()),
            1 | 58 if rest.len() >= 4 => return Ok(()),
            59 => return Ok(()),
            _ => break,
        };
        if rest.len() < len { break; }
        next = rest[0];
        rest = &rest[len..];
    }
    Err("IPv6 initial fragment does not contain a complete known extension/upper-layer header chain (RFC 8200); invalid or incomplete fragmentation.".into())
}

fn reassemble_ip_fragments(packets: &mut [Pkt], enabled: bool, resource: bool, account: &mut Account, started: Clock, limits: &Limits) -> Result<(), String> {
    if !enabled || resource {
        for pkt in packets.iter_mut().filter(|pkt| pkt.fragment.is_some()) {
            pkt.payload = Vec::new();
            pkt.notes.push(if enabled {
                "IP fragment reassembly resource limit: retained fragments exceed address_space_bytes; not reassembled.".into()
            } else {
                "Single pass did not reassemble IP fragments.".into()
            });
        }
        return Ok(());
    }
    struct Generation {
        members: Vec<usize>,
        since: Option<u128>,
        ranges: Vec<(usize, usize)>,
        end: Option<usize>,
        expired: bool,
    }
    let mut active: BTreeMap<(bool, String, String, u8, u32), usize> = BTreeMap::new();
    let mut groups: Vec<Generation> = Vec::new();
    for (index, pkt) in packets.iter().enumerate() {
        check_budget(started, limits)?;
        if let Some(fragment) = pkt.fragment {
            let key = (pkt.v6, pkt.src.clone().unwrap_or_default(), pkt.dst.clone().unwrap_or_default(),
                if pkt.v6 { 0 } else { fragment.next }, fragment.id);
            // A fixed 15-second lifetime from the first timestamped member follows
            // RFC 791 timeout practice and supplies RFC 8200's finite lifetime.
            // Untimestamped members do not extend it; backward timestamps do not
            // wrap. Expiry is checked before admitting another member of the ID.
            if let Some(&group) = active.get(&key) {
                if pkt.ns.zip(groups[group].since).is_some_and(|(now, since)| now.saturating_sub(since) >= 15_000_000_000) {
                    groups[group].expired = true;
                    active.remove(&key);
                }
            }
            let group = *active.entry(key.clone()).or_insert_with(|| {
                groups.push(Generation { members: Vec::new(), since: pkt.ns, ranges: Vec::new(), end: None, expired: false });
                groups.len() - 1
            });
            let generation = &mut groups[group];
            if generation.since.is_none() { generation.since = pkt.ns; }
            generation.members.push(index);
            let stop = fragment.offset + pkt.payload.len();
            if !fragment.more { generation.end = Some(stop); }
            generation.ranges.push((fragment.offset, stop));
            generation.ranges.sort_unstable();
            let mut merged = 0;
            for at in 0..generation.ranges.len() {
                let range = generation.ranges[at];
                if merged > 0 && range.0 <= generation.ranges[merged - 1].1 {
                    generation.ranges[merged - 1].1 = generation.ranges[merged - 1].1.max(range.1);
                } else {
                    generation.ranges[merged] = range;
                    merged += 1;
                }
            }
            generation.ranges.truncate(merged);
            // Retire at coverage completion, before any later ID reuse can join.
            // Byte disagreement and validity are still checked within this set.
            if generation.ranges.len() == 1 && generation.ranges[0].0 == 0
                && generation.end == Some(generation.ranges[0].1) {
                active.remove(&key);
            }
        }
    }
    for generation in &groups {
        let members = &generation.members;
        check_budget(started, limits)?;
        let first = packets[members[0]].fragment.unwrap();
        let mut end = None;
        let mut extent = 0;
        let mut max_len = 65535;
        let mut invalid = false;
        let mut conflict = false;
        for &index in members {
            let pkt = &packets[index];
            let fragment = pkt.fragment.unwrap();
            let stop = fragment.offset + pkt.payload.len();
            extent = extent.max(stop);
            max_len = max_len.min(fragment.max_len);
            invalid |= !fragment.valid || fragment.next != first.next || pkt.payload.is_empty()
                || (fragment.more && pkt.payload.len() % 8 != 0);
            if !fragment.more {
                if end.is_some_and(|previous| previous != stop) { invalid = true; }
                end = Some(stop);
            }
        }
        // Two joined buffers plus the transport payload copy use the same memory
        // account as TCP stream reassembly. IP's wire length also bounds offsets.
        let resource = extent > max_len || account.charge((extent as u64).saturating_mul(3)).is_err();
        let mut joined = Vec::new();
        let mut present = Vec::new();
        if !resource {
            joined.resize(extent, 0);
            present.resize(extent, false);
            for &index in members {
                check_budget(started, limits)?;
                let pkt = &packets[index];
                let offset = pkt.fragment.unwrap().offset;
                for (at, &byte) in pkt.payload.iter().enumerate() {
                    let pos = offset + at;
                    if present[pos] && joined[pos] != byte { conflict = true; }
                    joined[pos] = byte;
                    present[pos] = true;
                }
            }
        }
        let target = *members.last().unwrap();
        let header_error = if packets[members[0]].v6 {
            members.iter().find(|&&index| packets[index].fragment.unwrap().offset == 0)
                .and_then(|&index| ipv6_initial_headers(first.next, &packets[index].payload).err())
        } else { None };
        let complete = !resource && !conflict && !invalid && !generation.expired && header_error.is_none()
            && end == Some(extent) && present.iter().all(|seen| *seen);
        let note = if resource {
            "IP fragment reassembly resource limit: joined datagram exceeds IP length or address_space_bytes; not reassembled.".to_owned()
        } else if conflict {
            "IP fragment overlap: overlapping bytes disagree; not reassembled.".to_owned()
        } else if let Some(error) = header_error {
            format!("IP fragment reassembly invalid or incomplete: {error} Not reassembled.")
        } else if generation.expired {
            "IP fragment reassembly incomplete: 15-second lifetime expired; not reassembled.".to_owned()
        } else if !complete {
            "IP fragment reassembly incomplete: missing, truncated, or invalid fragments at capture/packet-limit end; not reassembled.".to_owned()
        } else {
            format!("IP fragments reassembled as one datagram in packet {}.", packets[target].number)
        };
        for &index in members {
            packets[index].payload = Vec::new();
            packets[index].notes.push(note.clone());
        }
        if complete {
            let pkt = &mut packets[target];
            let decoded = if pkt.v6 {
                ipv6_payload(first.next, &joined, pkt, true, max_len, false)
            } else {
                transport(first.next, &joined, pkt)
            };
            if let Err(error) = decoded { pkt.notes.push(format!("Reassembled datagram was not decoded: {error}")); }
        }
    }
    Ok(())
}

fn transport(proto: u8, data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    match proto {
        6 => {
            if data.len() < 20 { return Err("TCP header is short.".into()); }
            let off = (data[12] >> 4) as usize * 4;
            if off < 20 || data.len() < off { return Err("TCP data offset is outside the packet.".into()); }
            pkt.tcp = true;
            pkt.stack.push("tcp".into());
            pkt.sport = Some(u16::from_be_bytes([data[0], data[1]]));
            pkt.dport = Some(u16::from_be_bytes([data[2], data[3]]));
            pkt.seq = Some(u32::from_be_bytes(data[4..8].try_into().unwrap()));
            pkt.syn = data[13] & 0x02 != 0;
            pkt.payload = data[off..].to_vec();
            let flags = (u16::from(data[12] & 0x0f) << 8) | u16::from(data[13]);
            let bit = |mask: u16| vec![u8::from(flags & mask != 0).to_string()];
            pkt.fields.insert("tcp.seq_raw".into(), vec![u32::from_be_bytes([data[4], data[5], data[6], data[7]]).to_string()]);
            pkt.fields.insert("tcp.ack_raw".into(), vec![u32::from_be_bytes([data[8], data[9], data[10], data[11]]).to_string()]);
            pkt.fields.insert("tcp.hdr_len".into(), vec![off.to_string()]);
            pkt.fields.insert("tcp.flags".into(), vec![format!("{flags:#06x}")]);
            pkt.fields.insert("tcp.flags.fin".into(), bit(0x001));
            pkt.fields.insert("tcp.flags.syn".into(), bit(0x002));
            pkt.fields.insert("tcp.flags.reset".into(), bit(0x004));
            pkt.fields.insert("tcp.flags.push".into(), bit(0x008));
            pkt.fields.insert("tcp.flags.ack".into(), bit(0x010));
            pkt.fields.insert("tcp.flags.urg".into(), bit(0x020));
            pkt.fields.insert("tcp.window_size_value".into(), vec![u16::from_be_bytes([data[14], data[15]]).to_string()]);
            pkt.fields.insert("tcp.len".into(), vec![(data.len() - off).to_string()]);
        }
        17 => {
            if data.len() < 8 { return Err("UDP header is short.".into()); }
            pkt.udp = true;
            pkt.stack.push("udp".into());
            pkt.sport = Some(u16::from_be_bytes([data[0], data[1]]));
            pkt.dport = Some(u16::from_be_bytes([data[2], data[3]]));
            let len = u16::from_be_bytes([data[4], data[5]]) as usize;
            pkt.fields.insert("udp.length".into(), vec![len.to_string()]);
            if len < 8 {
                pkt.notes.push("UDP length is below the header length.".into());
            } else if len > data.len() {
                pkt.notes.push("UDP length extends past the captured packet.".into());
            }
            let end = if len >= 8 { data.len().min(len) } else { data.len() };
            pkt.payload = data[8..end.max(8).min(data.len())].to_vec();
        }
        132 => {
            decode_sctp(data, pkt)?;
        }
        1 | 58 => {
            if data.len() < 4 { return Err(if proto == 1 { "ICMP header is short.".into() } else { "ICMPv6 header is short.".into() }); }
            let name = if proto == 1 { "icmp" } else { "icmpv6" };
            pkt.stack.push(name.into());
            pkt.fields.insert(format!("{name}.type"), vec![data[0].to_string()]);
            pkt.fields.insert(format!("{name}.code"), vec![data[1].to_string()]);
            pkt.payload = data[4..].to_vec();
        }
        0 | 43 | 44 | 50 | 51 | 59 | 60 => {}
        _ => pkt.notes.push(format!("IP protocol {proto} is not dissected.")),
    }
    Ok(())
}

fn enrich(packets: &mut [Pkt], keylog: &str, decode: &[DecodeAs], gaps: &mut Vec<String>, started: Clock, limits: &Limits, account: &mut Account, history: &mut QuicPnHistory) -> Result<(), String> {
    let mut groups: BTreeMap<(String, u16, String, u16), Vec<usize>> = BTreeMap::new();
    for (index, pkt) in packets.iter_mut().enumerate() {
        check_budget(started, limits)?;
        if pkt.tcp {
            if let (Some(src), Some(dst), Some(sp), Some(dp), Some(_)) = (&pkt.src, &pkt.dst, pkt.sport, pkt.dport, pkt.seq) {
                groups.entry((src.clone(), sp, dst.clone(), dp)).or_default().push(index);
            }
        } else {
            decode_one(pkt, keylog, decode, gaps, history, started, limits, account)?;
        }
    }
    let keys: Vec<_> = groups.keys().cloned().collect();
    let mut seen = BTreeMap::<((String, u16), (String, u16)), bool>::new();
    for key in keys {
        check_budget(started, limits)?;
        let rev = (key.2.clone(), key.3, key.0.clone(), key.1);
        let pair = canon(&key.0, key.1, &key.2, key.3);
        if seen.insert(pair, true).is_some() { continue; }
        let forward = groups.get(&key).cloned().unwrap_or_default();
        let back = groups.get(&rev).cloned().unwrap_or_default();
        let (fwd_bytes, fwd_gap, fwd_conflict, fwd_start) = join_tcp(packets, &forward, account, started, limits)?;
        let (back_bytes, back_gap, back_conflict, back_start) = join_tcp(packets, &back, account, started, limits)?;
        if fwd_gap || back_gap { gaps.push(format!("TCP {}:{} -> {}:{} has a sequence gap.", key.0, key.1, key.2, key.3)); }
        if fwd_conflict || back_conflict { gaps.push(format!("TCP {}:{} -> {}:{} has overlapping payload bytes that disagree.", key.0, key.1, key.2, key.3)); }
        if tcp_direction_uncertain(&fwd_bytes, &back_bytes) {
            gaps.push(format!("TCP {}:{} -> {}:{} direction was not identified.", key.0, key.1, key.2, key.3));
        }
        let forward_is_client = tcp_forward_is_client(&fwd_bytes, &back_bytes);
        let fwd_len = fwd_bytes.len();
        let back_len = back_bytes.len();
        let client_idx;
        let server_idx;
        let client_start;
        let server_start;
        let (client_bytes, server_bytes, client_indexes, server_indexes) = if forward_is_client {
            client_idx = completing_index(packets, &forward, fwd_start, fwd_len);
            server_idx = completing_index(packets, &back, back_start, back_len);
            client_start = fwd_start;
            server_start = back_start;
            (fwd_bytes, back_bytes, forward, back)
        } else {
            client_idx = completing_index(packets, &back, back_start, back_len);
            server_idx = completing_index(packets, &forward, fwd_start, fwd_len);
            client_start = back_start;
            server_start = fwd_start;
            (back_bytes, fwd_bytes, back, forward)
        };
        if looks_http_response(&server_bytes) && !client_bytes.is_empty() && !flow_from_client(&client_bytes) {
            gaps.push(format!("TCP {}:{} -> {}:{} response was present but the client request was not identified.", key.0, key.1, key.2, key.3));
        }
        apply_tcp(&client_bytes, &server_bytes, client_start, server_start, &client_indexes, &server_indexes, keylog, decode, packets, client_idx, server_idx, gaps, account, started, limits)?;
        let mut members = client_indexes.clone();
        members.extend(server_indexes.iter().copied());
        let first = members.iter().copied().min();
        if let Some(first) = first {
            for index in &members { packets[*index].stream = Some(first as u64); }
        }
    }
    let mut order: Vec<u64> = packets.iter().filter_map(|pkt| pkt.stream).collect();
    order.sort_unstable();
    order.dedup();
    for pkt in packets.iter_mut() {
        if let Some(mark) = pkt.stream {
            pkt.stream = order.iter().position(|value| *value == mark).map(|index| index as u64);
        }
    }
    Ok(())
}

fn tcp_payload_seq(pkt: &Pkt) -> Option<u32> {
    let seq = pkt.seq?;
    Some(if pkt.syn { seq.wrapping_add(1) } else { seq })
}

fn completing_index(packets: &[Pkt], indexes: &[usize], start: u32, len: usize) -> Option<usize> {
    if len == 0 { return indexes.first().copied(); }
    let end = start.wrapping_add((len as u32).wrapping_sub(1));
    let mut found = None;
    for &index in indexes {
        let pkt = &packets[index];
        let Some(seq) = tcp_payload_seq(pkt) else { continue };
        if pkt.payload.is_empty() { continue; }
        let off = end.wrapping_sub(seq) as usize;
        if off < pkt.payload.len() && found.map(|have: usize| index < have).unwrap_or(true) {
            found = Some(index);
        }
    }
    found.or_else(|| indexes.iter().rev().find(|index| !packets[**index].payload.is_empty()).copied())
}

fn join_tcp(packets: &[Pkt], indexes: &[usize], account: &mut Account, started: Clock, limits: &Limits) -> Result<(Vec<u8>, bool, bool, u32), String> {
    let mut segs = Vec::new();
    for index in indexes {
        check_budget(started, limits)?;
        if let Some(seq) = tcp_payload_seq(&packets[*index]) {
            segs.push((seq, packets[*index].payload.as_slice()));
        }
    }
    reassemble(&segs, account, started, limits)
}

fn reassemble(segs: &[(u32, &[u8])], account: &mut Account, started: Clock, limits: &Limits) -> Result<(Vec<u8>, bool, bool, u32), String> {
    check_budget(started, limits)?;
    let mut weight = 0u64;
    for (_, data) in segs {
        weight = weight.checked_add(data.len() as u64).ok_or_else(|| format!("Capture dissection exceeded address_space_bytes {}.", limits.address_space_bytes))?;
    }
    if weight == 0 { return Ok((Vec::new(), false, false, 0)); }
    let occupied = segs.iter().filter(|(_, data)| !data.is_empty()).count() as u64;
    account.charge(RECORD_BYTES.saturating_mul(occupied.max(1)))?;
    account.charge(weight)?;
    let mut order: Vec<usize> = (0..segs.len()).filter(|&index| !segs[index].1.is_empty()).collect();
    let initial = stream_initial_seq(segs, &order);
    order.sort_by(|&left, &right| {
        segs[left].0.wrapping_sub(initial).cmp(&segs[right].0.wrapping_sub(initial)).then(left.cmp(&right))
    });
    let max_len = segs.iter().map(|(_, data)| data.len()).max().unwrap_or(0);
    let mut starts = BTreeSet::new();
    for &index in &order {
        check_budget(started, limits)?;
        let seq = segs[index].0;
        if find_segment_byte(segs, &order, max_len, initial, seq.wrapping_sub(1), started, limits)?.0.is_none() {
            starts.insert(seq);
        }
    }
    if starts.is_empty() {
        if let Some((seq, _)) = segs.iter().find(|(_, data)| !data.is_empty()) {
            starts.insert(*seq);
        }
    }
    let mut best = Vec::new();
    let mut best_start = 0u32;
    let mut best_conflict = false;
    for start in starts {
        check_budget(started, limits)?;
        let mut out = Vec::new();
        let mut cur = start;
        let mut conflict = false;
        while (out.len() as u64) < weight {
            if out.len() % 256 == 0 { check_budget(started, limits)?; }
            let (byte, disagreed) = find_segment_byte(segs, &order, max_len, initial, cur, started, limits)?;
            if disagreed { conflict = true; }
            let Some(byte) = byte else { break };
            out.push(byte);
            cur = cur.wrapping_add(1);
        }
        if out.len() > best.len() {
            best_start = start;
            best_conflict = conflict;
            best = out;
        }
    }
    let gap = !segments_inside(segs, best_start, best.len(), started, limits)?;
    Ok((best, gap, best_conflict, best_start))
}

fn stream_initial_seq(segs: &[(u32, &[u8])], order: &[usize]) -> u32 {
    let mut best = segs[order[0]].0;
    for &index in &order[1..] {
        let seq = segs[index].0;
        if (seq.wrapping_sub(best) as i32) < 0 { best = seq; }
    }
    best
}

fn find_segment_byte(segs: &[(u32, &[u8])], order: &[usize], max_len: usize, initial: u32, cur: u32, started: Clock, limits: &Limits) -> Result<(Option<u8>, bool), String> {
    if max_len == 0 { return Ok((None, false)); }
    check_budget(started, limits)?;
    let window = (max_len as u32).saturating_sub(1);
    let mut best: Option<(usize, u8)> = None;
    let mut sample: Option<u8> = None;
    let mut conflict = false;
    let mut seen = 0usize;
    let consider = |best: &mut Option<(usize, u8)>, sample: &mut Option<u8>, conflict: &mut bool, idx: usize| {
        let (seq, data) = segs[idx];
        let off = cur.wrapping_sub(seq) as usize;
        if off < data.len() {
            let byte = data[off];
            if let Some(prev) = *sample {
                if prev != byte { *conflict = true; }
            } else {
                *sample = Some(byte);
            }
            if best.map(|(have, _)| idx < have).unwrap_or(true) {
                *best = Some((idx, byte));
            }
        }
    };
    let scan = |best: &mut Option<(usize, u8)>, sample: &mut Option<u8>, conflict: &mut bool, seen: &mut usize, indexes: &[usize]| -> Result<(), String> {
        for &idx in indexes {
            *seen += 1;
            if *seen % 32 == 0 { check_budget(started, limits)?; }
            consider(best, sample, conflict, idx);
        }
        Ok(())
    };
    let rel = |seq: u32| seq.wrapping_sub(initial);
    let cur_rel = rel(cur);
    if cur_rel >= window {
        let low = cur_rel - window;
        let start = order.partition_point(|&index| rel(segs[index].0) < low);
        let end = order.partition_point(|&index| rel(segs[index].0) <= cur_rel);
        scan(&mut best, &mut sample, &mut conflict, &mut seen, &order[start..end])?;
    } else {
        let low = cur_rel.wrapping_sub(window);
        let start_high = order.partition_point(|&index| rel(segs[index].0) < low);
        scan(&mut best, &mut sample, &mut conflict, &mut seen, &order[start_high..])?;
        let end_low = order.partition_point(|&index| rel(segs[index].0) <= cur_rel);
        scan(&mut best, &mut sample, &mut conflict, &mut seen, &order[..end_low])?;
    }
    Ok((best.map(|(_, byte)| byte), conflict))
}

fn byte_at(segs: &[(u32, &[u8])], seq: u32) -> Option<u8> {
    for (start, data) in segs {
        let off = seq.wrapping_sub(*start) as usize;
        if off < data.len() { return Some(data[off]); }
    }
    None
}

fn byte_covered(segs: &[(u32, &[u8])], seq: u32) -> bool { byte_at(segs, seq).is_some() }

fn segments_inside(segs: &[(u32, &[u8])], start: u32, len: usize, started: Clock, limits: &Limits) -> Result<bool, String> {
    if len == 0 { return Ok(segs.iter().all(|(_, data)| data.is_empty())); }
    let mut seen = 0usize;
    for (seq, data) in segs {
        for offset in 0..data.len() {
            seen += 1;
            if seen % 4096 == 0 { check_budget(started, limits)?; }
            let rel = seq.wrapping_add(offset as u32).wrapping_sub(start) as usize;
            if rel >= len { return Ok(false); }
        }
    }
    Ok(true)
}

fn looks_client(bytes: &[u8]) -> bool { bytes.len() > 6 && bytes[0] == 22 && bytes[5] == 1 }

fn flow_from_client(bytes: &[u8]) -> bool {
    looks_client(bytes) || looks_http_request(bytes) || looks_http2_preface(bytes)
}

fn tcp_forward_is_client(fwd: &[u8], back: &[u8]) -> bool {
    let fwd_client = flow_from_client(fwd);
    let back_client = flow_from_client(back);
    if back_client && !fwd_client { return false; }
    if fwd_client && !back_client { return true; }
    if looks_http_response(fwd) && !looks_http_response(back) { return false; }
    if looks_http_response(back) && !looks_http_response(fwd) { return true; }
    true
}

fn tcp_direction_uncertain(fwd: &[u8], back: &[u8]) -> bool {
    if fwd.is_empty() || back.is_empty() { return false; }
    let fwd_client = flow_from_client(fwd);
    let back_client = flow_from_client(back);
    if fwd_client != back_client { return false; }
    let fwd_server = looks_http_response(fwd);
    let back_server = looks_http_response(back);
    if fwd_server != back_server { return false; }
    !(fwd_client && back_server) && !(back_client && fwd_server)
}

fn apply_tcp(client: &[u8], server: &[u8], client_start: u32, server_start: u32, client_indexes: &[usize], server_indexes: &[usize], keylog: &str, decode: &[DecodeAs], packets: &mut [Pkt], client_idx: Option<usize>, server_idx: Option<usize>, gaps: &mut Vec<String>, account: &mut Account, started: Clock, limits: &Limits) -> Result<(), String> {
    if flow_is_dns(packets, client_idx, decode) || flow_is_dns(packets, server_idx, decode) {
        if let Some(index) = client_idx {
            let bytes = client.to_vec();
            decode_dns_stream(&bytes, &mut packets[index], gaps, started, limits)?;
        }
        if let Some(index) = server_idx {
            let bytes = server.to_vec();
            decode_dns_stream(&bytes, &mut packets[index], gaps, started, limits)?;
        }
        return Ok(());
    }
    if let Some(index) = client_idx {
        if let Some(receipt) = tcp_identity(&packets[index], client, server) {
            let proto = receipt.protocol;
            receipt.record(&mut packets[index]);
            decode_tcp_native_direction(proto, client, &mut packets[index], false);
            if let Some(index) = server_idx { decode_tcp_native_direction(proto, server, &mut packets[index], true); }
            return Ok(());
        }
    }
    if let Some(index) = client_idx {
        let packet = &mut packets[index];
        if let Some(proto) = tcp_app_protocol(packet, client, server) {
            decode_tcp_application(proto, client, packet);
            if let Some(index) = server_idx { decode_tcp_application(proto, server, &mut packets[index]); }
            return Ok(());
        }
        if client.starts_with(b"SSH-") || server.starts_with(b"SSH-") {
            decode_ssh(client, packet);
            if let Some(index) = server_idx { decode_ssh(server, &mut packets[index]); }
            return Ok(());
        }
        if smb_payload(client).is_some() || smb_payload(server).is_some() {
            if let Some(bytes) = smb_payload(client) { decode_smb(bytes, packet); }
            if let Some(index) = server_idx { if let Some(bytes) = smb_payload(server) { decode_smb(bytes, &mut packets[index]); } }
            return Ok(());
        }
        if looks_smtp(client) || looks_smtp(server) {
            decode_smtp(client, packet);
            if let Some(index) = server_idx { decode_smtp(server, &mut packets[index]); }
            return Ok(());
        }
    }
    let forced = forced_proto(decode, true, packets.get(client_idx.unwrap_or(0)));
    let tls = client.first() == Some(&22) || server.first() == Some(&22) || forced.as_deref() == Some("tls");
    if tls && forced.as_deref() != Some("http") && forced.as_deref() != Some("http2") {
        let recovered = tls_keylog::recover_tls(client, server, keylog);
        let mut client_table = new_hpack();
        let mut server_table = new_hpack();
        let mut client_methods = Vec::new();
        if let Some(index) = client_idx {
            push_names(&mut packets[index], "tls.handshake.extensions_server_name", &recovered.sni);
            if !recovered.sni.is_empty() && !packets[index].stack.iter().any(|p| p == "tls") { packets[index].stack.push("tls".into()); }
            if !recovered.client_data.is_empty() {
                packets[index].fields.entry("data.data".into()).or_default().push(tls_keylog::hex(&recovered.client_data));
                client_methods = decode_http_bytes(&recovered.client_data, true, false, &mut packets[index], gaps, account, started, limits, &mut client_table, &[])?;
            }
        }
        if let Some(index) = server_idx {
            if !recovered.server_data.is_empty() {
                packets[index].fields.entry("data.data".into()).or_default().push(tls_keylog::hex(&recovered.server_data));
                if !packets[index].stack.iter().any(|p| p == "tls") { packets[index].stack.push("tls".into()); }
                let raw_http2 = looks_http2_preface(&recovered.client_data);
                decode_http_bytes(&recovered.server_data, true, raw_http2, &mut packets[index], gaps, account, started, limits, &mut server_table, &client_methods)?;
            }
        }
        if recovered.decrypted_records == 0 && (!client.is_empty() || !server.is_empty()) && keylog.is_empty() {
            gaps.push("TLS records stayed sealed because no key log was supplied.".into());
        }
        gaps.extend(recovered.limitations);
        return Ok(());
    }
    let client_methods = if looks_http(client) {
        decode_http1_stream(client, client_start, client_indexes, client_idx, packets, false, gaps, account, started, limits, &[])?
    } else if let Some(index) = client_idx {
        let mut client_table = new_hpack();
        decode_http_bytes(client, false, false, &mut packets[index], gaps, account, started, limits, &mut client_table, &[])?
    } else {
        Vec::new()
    };
    if looks_http(server) {
        decode_http1_stream(server, server_start, server_indexes, server_idx, packets, false, gaps, account, started, limits, &client_methods)?;
    } else if let Some(index) = server_idx {
        let mut server_table = new_hpack();
        decode_http_bytes(server, false, looks_http2_preface(client), &mut packets[index], gaps, account, started, limits, &mut server_table, &client_methods)?;
    }
    Ok(())
}

fn decode_dhcp(data: &[u8], pkt: &mut Pkt) {
    if data.len() < 240 || data[236..240] != [99, 130, 83, 99] { return; }
    pkt.stack.push("dhcp".into());
    let op = data[0];
    pkt.fields.insert("dhcp.type".into(), vec![op.to_string()]);
    pkt.fields.insert("dhcp.id".into(), vec![format!("{:#010x}", u32::from_be_bytes(data[4..8].try_into().unwrap()))]);
    pkt.fields.insert("dhcp.ip.client".into(), vec![ipv4_text(&data[12..16])]);
    pkt.fields.insert("dhcp.ip.your".into(), vec![ipv4_text(&data[16..20])]);
    pkt.fields.insert("dhcp.ip.server".into(), vec![ipv4_text(&data[20..24])]);
    pkt.fields.insert("dhcp.ip.relay".into(), vec![ipv4_text(&data[24..28])]);
    let mut at = 240;
    while at < data.len() {
        let code = data[at]; at += 1;
        if code == 255 { break; }
        if code == 0 { continue; }
        if at >= data.len() { pkt.notes.push("DHCP option length is truncated.".into()); break; }
        let len = data[at] as usize; at += 1;
        let end = at.saturating_add(len);
        if end > data.len() { pkt.notes.push(format!("DHCP option {code} extends past the packet.")); break; }
        let value = &data[at..end];
        if code == 53 && !value.is_empty() { pkt.fields.insert("dhcp.option.dhcp".into(), vec![value[0].to_string()]); }
        if code == 50 && value.len() == 4 { pkt.fields.insert("dhcp.option.requested_ip_address".into(), vec![ipv4_text(value)]); }
        if code == 54 && value.len() == 4 { pkt.fields.insert("dhcp.option.dhcp_server_id".into(), vec![ipv4_text(value)]); }
        if code == 12 { if let Ok(name) = std::str::from_utf8(value) { pkt.fields.insert("dhcp.option.hostname".into(), vec![name.trim_end_matches('\0').to_owned()]); } }
        if code == 55 { pkt.fields.insert("dhcp.option.parameter_request_list".into(), vec![tls_keylog::hex(value)]); }
        at = end;
    }
}

fn tcp_app_protocol(pkt: &Pkt, client: &[u8], server: &[u8]) -> Option<&'static str> {
    if client.first() == Some(&22) || server.first() == Some(&22) { return None; }
    let ports = [pkt.sport?, pkt.dport?];
    if ports.iter().any(|p| matches!(p, 21)) { Some("ftp") }
    else if ports.iter().any(|p| matches!(p, 143 | 993)) && !(client.first() == Some(&22) || server.first() == Some(&22)) { Some("imap") }
    else if ports.iter().any(|p| matches!(p, 110 | 995)) && !(client.first() == Some(&22) || server.first() == Some(&22)) { Some("pop") }
    else { None }
}

fn decode_tcp_application(proto: &str, data: &[u8], pkt: &mut Pkt) {
    match proto { "ftp" => decode_ftp(data, pkt), "imap" => decode_imap(data, pkt), _ => decode_pop3(data, pkt) }
}

fn decode_ftp(data: &[u8], pkt: &mut Pkt) { decode_tcp_lines("ftp", data, pkt); }
fn decode_imap(data: &[u8], pkt: &mut Pkt) { decode_tcp_lines("imap", data, pkt); }
fn decode_pop3(data: &[u8], pkt: &mut Pkt) { decode_tcp_lines("pop", data, pkt); }

fn decode_tcp_lines(proto: &str, data: &[u8], pkt: &mut Pkt) {
    if data.is_empty() { return; }
    if proto == "imap" && (pkt.sport == Some(993) || pkt.dport == Some(993)) { return; }
    if proto == "pop" && (pkt.sport == Some(995) || pkt.dport == Some(995)) { return; }
    let (stack, prefix) = match proto { "ftp" => ("ftp", "ftp"), "imap" => ("imap", "imap"), _ => ("pop", "pop") };
    for line in data.split(|b| *b == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line)) {
        let Ok(line) = std::str::from_utf8(line) else { continue };
        if line.is_empty() { continue; }
        let mut words = line.splitn(2, char::is_whitespace);
        let first = words.next().unwrap_or("");
        let rest = words.next().unwrap_or("").trim();
        let imap_command = if proto == "imap" { rest.splitn(2, char::is_whitespace).next().unwrap_or("") } else { "" };
        let imap_tail = if proto == "imap" { rest.strip_prefix(imap_command).unwrap_or("").trim() } else { rest };
        let numeric_reply = first.len() == 3 && first.bytes().all(|b| b.is_ascii_digit());
        let imap_status = proto == "imap" && matches!(imap_command.to_ascii_uppercase().as_str(), "OK" | "NO" | "BAD");
        let is_reply = numeric_reply || first.eq_ignore_ascii_case("+OK") || first.eq_ignore_ascii_case("-ERR") || first.starts_with('*') || first.starts_with('+') || imap_status;
        if !is_reply && !first.is_ascii() { continue; }
        if !pkt.stack.iter().any(|p| p == stack) { pkt.stack.push(stack.into()); }
        if is_reply {
            if numeric_reply { pkt.fields.entry(format!("{prefix}.response.code")).or_default().push(first.into()); }
            pkt.fields.entry(format!("{prefix}.response")).or_default().push(line.to_owned());
        } else {
            let command = if proto == "imap" { imap_command } else { first };
            pkt.fields.entry(format!("{prefix}.command")).or_default().push(command.to_ascii_uppercase());
            let argument = if proto == "imap" { imap_tail } else { rest };
            if !argument.is_empty() { pkt.fields.entry(format!("{prefix}.argument")).or_default().push(argument.to_owned()); }
            if proto == "imap" && !first.starts_with('*') && !first.starts_with('+') { pkt.fields.entry("imap.tag".into()).or_default().push(first.to_owned()); }
        }
    }
}

fn decode_ntp(data: &[u8], pkt: &mut Pkt) {
    if data.len() < 48 { return; }
    pkt.stack.push("ntp".into());
    let flags = data[0];
    let mode = flags & 7;
    let names = ["reserved", "symmetric-active", "symmetric-passive", "client", "server", "broadcast", "control", "private"];
    pkt.fields.insert("ntp.flags.li".into(), vec![(flags >> 6).to_string()]);
    pkt.fields.insert("ntp.version".into(), vec![((flags >> 3) & 7).to_string()]);
    pkt.fields.insert("ntp.mode".into(), vec![mode.to_string()]);
    pkt.fields.insert("ntp.mode_name".into(), vec![names[mode as usize].into()]);
    pkt.fields.insert("ntp.stratum".into(), vec![data[1].to_string()]);
    pkt.fields.insert("ntp.poll".into(), vec![(data[2] as i8).to_string()]);
    pkt.fields.insert("ntp.precision".into(), vec![(data[3] as i8).to_string()]);
    for (name, at) in [("root_delay",4usize),("root_dispersion",8),("reference_id",12),("reference_timestamp",16),("originate_timestamp",24),("receive_timestamp",32),("transmit_timestamp",40)] {
        let value = if name.ends_with("timestamp") { format!("{:#018x}", u64::from_be_bytes(data[at..at+8].try_into().unwrap())) } else { format!("{:#010x}", u32::from_be_bytes(data[at..at+4].try_into().unwrap())) };
        pkt.fields.insert(format!("ntp.{name}"), vec![value]);
    }
}

fn ber_length(data: &[u8], at: &mut usize) -> Option<usize> {
    let first = *data.get(*at)?; *at += 1;
    if first & 0x80 == 0 { return Some(first as usize); }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || data.len().saturating_sub(*at) < count { return None; }
    let mut len = 0usize;
    for byte in &data[*at..*at+count] { len = len.checked_mul(256)?.checked_add(*byte as usize)?; }
    *at += count; Some(len)
}

fn ber_tlv<'a>(data: &'a [u8], at: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*at)?; *at += 1;
    let len = ber_length(data, at)?;
    let end = at.checked_add(len)?;
    if end > data.len() { return None; }
    let value = &data[*at..end]; *at = end; Some((tag, value))
}

fn ber_integer(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 8 { return None; }
    let mut value = if bytes[0] & 0x80 != 0 { -1i64 } else { 0 };
    for byte in bytes { value = (value << 8) | i64::from(*byte); }
    Some(value)
}

fn decode_snmp(data: &[u8], pkt: &mut Pkt) {
    let mut outer = 0;
    let Some((0x30, message)) = ber_tlv(data, &mut outer) else { return };
    let mut at = 0;
    let Some((0x02, version)) = ber_tlv(message, &mut at) else { return };
    let Some(version) = ber_integer(version) else { return };
    let Some((0x04, community)) = ber_tlv(message, &mut at) else { return };
    let Some((pdu_tag, pdu)) = ber_tlv(message, &mut at) else { return };
    if !(0xa0..=0xa8).contains(&pdu_tag) { return; }
    pkt.stack.push("snmp".into());
    pkt.fields.insert("snmp.version".into(), vec![version.to_string()]);
    pkt.fields.insert("snmp.community".into(), vec![String::from_utf8_lossy(community).into_owned()]);
    pkt.fields.insert("snmp.pdu_type".into(), vec![pdu_tag.to_string()]);
    pkt.fields.insert("snmp.pdu_name".into(), vec![match pdu_tag { 0xa0=>"get-request",0xa1=>"get-next",0xa2=>"response",0xa3=>"set-request",0xa4=>"trap-v1",0xa5=>"get-bulk",0xa6=>"inform",0xa7=>"trap-v2",_=>"report"}.into()]);
    let mut p = 0;
    if let Some((0x02, id)) = ber_tlv(pdu, &mut p) { if let Some(id) = ber_integer(id) { pkt.fields.insert("snmp.request_id".into(), vec![id.to_string()]); } }
    if let Some((0x02, status)) = ber_tlv(pdu, &mut p) { if let Some(v) = ber_integer(status) { pkt.fields.insert("snmp.error_status".into(), vec![v.to_string()]); } }
    if let Some((0x02, index)) = ber_tlv(pdu, &mut p) { if let Some(v) = ber_integer(index) { pkt.fields.insert("snmp.error_index".into(), vec![v.to_string()]); } }
    if let Some((0x30, list)) = ber_tlv(pdu, &mut p) {
        let mut q = 0; let mut count = 0;
        while q < list.len() {
            let Some((0x30, binding)) = ber_tlv(list, &mut q) else { break };
            let mut b = 0;
            if let Some((0x06, oid)) = ber_tlv(binding, &mut b) { pkt.fields.entry("snmp.varbind_oid".into()).or_default().push(ber_oid(oid)); count += 1; }
        }
        pkt.fields.insert("snmp.varbind_count".into(), vec![count.to_string()]);
    }
}

fn ber_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() { return String::new(); }
    let mut parts = vec![(bytes[0] / 40).min(2).to_string(), (bytes[0] - (bytes[0] / 40).min(2) * 40).to_string()];
    let mut value = 0u64;
    for byte in &bytes[1..] { value = value.saturating_mul(128).saturating_add((byte & 0x7f) as u64); if byte & 0x80 == 0 { parts.push(value.to_string()); value = 0; } }
    parts.join(".")
}

fn decode_ssh(data: &[u8], pkt: &mut Pkt) {
    let Some(end) = data.iter().position(|b| *b == b'\n') else { return; };
    let banner = String::from_utf8_lossy(&data[..end]).trim_end_matches('\r').to_owned();
    if !banner.starts_with("SSH-") { return; }
    if !pkt.stack.iter().any(|v| v == "ssh") { pkt.stack.push("ssh".into()); }
    let mut parts = banner.splitn(3, '-');
    let _ = parts.next();
    let protocol = parts.next().unwrap_or("");
    let software = parts.next().unwrap_or("");
    pkt.fields.entry("ssh.protocol".into()).or_default().push(protocol.to_owned());
    if let Some((software, comment)) = software.split_once(' ') {
        pkt.fields.entry("ssh.softwareversion".into()).or_default().push(software.to_owned());
        pkt.fields.entry("ssh.comments".into()).or_default().push(comment.to_owned());
    } else { pkt.fields.entry("ssh.softwareversion".into()).or_default().push(software.to_owned()); }
    let binary = end + 1;
    if data.len() >= binary + 22 {
        let packet_len = u32::from_be_bytes([0, data[binary], data[binary + 1], data[binary + 2]]) as usize;
        let padding = data[binary + 4] as usize;
        let message = binary + 5;
        if packet_len >= padding + 2 && data.len() >= binary + 4 + packet_len && data[message] == 20 && data.len() >= message + 17 {
        pkt.fields.entry("ssh.message_code".into()).or_default().push("20".into());
        pkt.fields.entry("ssh.kex.cookie".into()).or_default().push(tls_keylog::hex(&data[message + 1..message + 17]));
        }
    }
}

fn decode_smb(data: &[u8], pkt: &mut Pkt) {
    let smb = if data.starts_with(b"\xfeSMB") { &data[0..] } else if data.starts_with(b"\xffSMB") { &data[0..] } else { return };
    pkt.stack.push("smb".into());
    pkt.fields.insert("smb.protocol".into(), vec![if smb[0] == 0xfe { "SMB2" } else { "SMB1" }.into()]);
    if smb[0] == 0xfe {
        if smb.len() < 64 { pkt.notes.push("SMB2 header is truncated.".into()); return; }
        pkt.fields.insert("smb2.header.credit_charge".into(), vec![u16::from_le_bytes([smb[6], smb[7]]).to_string()]);
        pkt.fields.insert("smb2.cmd".into(), vec![u16::from_le_bytes([smb[12], smb[13]]).to_string()]);
        pkt.fields.insert("smb2.flags.response".into(), vec![u8::from(u32::from_le_bytes(smb[16..20].try_into().unwrap()) & 1 != 0).to_string()]);
        pkt.fields.insert("smb2.msg_id".into(), vec![u64::from_le_bytes(smb[24..32].try_into().unwrap()).to_string()]);
        pkt.fields.insert("smb2.tree".into(), vec![u32::from_le_bytes(smb[36..40].try_into().unwrap()).to_string()]);
        pkt.fields.insert("smb2.sesid".into(), vec![u64::from_le_bytes(smb[40..48].try_into().unwrap()).to_string()]);
        pkt.fields.insert("smb2.nt_status".into(), vec![format!("{:#010x}", u32::from_le_bytes(smb[8..12].try_into().unwrap()))]);
    } else if smb.len() >= 32 {
        pkt.fields.insert("smb.cmd".into(), vec![smb[4].to_string()]);
        pkt.fields.insert("smb.flags.response".into(), vec![u8::from(smb[9] & 0x80 != 0).to_string()]);
        pkt.fields.insert("smb.tid".into(), vec![u16::from_le_bytes([smb[24], smb[25]]).to_string()]);
        pkt.fields.insert("smb.uid".into(), vec![u16::from_le_bytes([smb[28], smb[29]]).to_string()]);
    }
}

fn smb_payload(data: &[u8]) -> Option<&[u8]> {
    if data.starts_with(b"\xfeSMB") || data.starts_with(b"\xffSMB") { return Some(data); }
    if data.len() >= 8 && data[0] == 0 && nbss_header(data)
        && (data[4..].starts_with(b"\xfeSMB") || data[4..].starts_with(b"\xffSMB")) { return Some(&data[4..]); }
    None
}

fn looks_smtp(data: &[u8]) -> bool {
    [b"HELO ".as_slice(), b"EHLO ", b"MAIL FROM:", b"RCPT TO:", b"DATA\r\n", b"220 ", b"250 ", b"421 ", b"354 "].iter().any(|prefix| data.starts_with(prefix))
}

fn decode_smtp(data: &[u8], pkt: &mut Pkt) {
    let mut at = 0;
    while at < data.len() {
        let Some(rel) = data[at..].iter().position(|b| *b == b'\n') else { break };
        let end = at + rel;
        let line = String::from_utf8_lossy(&data[at..end]).trim_end_matches('\r').to_owned();
        at = end + 1;
        if line.is_empty() { continue; }
        if !looks_smtp(line.as_bytes()) && !line.starts_with("250-") && !line.starts_with("220-") { continue; }
        if !pkt.stack.iter().any(|v| v == "smtp") { pkt.stack.push("smtp".into()); }
        if line.len() >= 3 && line[..3].bytes().all(|b| b.is_ascii_digit()) {
            pkt.fields.entry("smtp.response.code".into()).or_default().push(line[..3].to_owned());
            pkt.fields.entry("smtp.response".into()).or_default().push(line.get(4..).unwrap_or("").to_owned());
        } else {
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            pkt.fields.entry("smtp.command".into()).or_default().push(command.to_ascii_uppercase());
            if !argument.is_empty() { pkt.fields.entry("smtp.parameter".into()).or_default().push(argument.to_owned()); }
        }
    }
}

fn decode_sctp(data: &[u8], pkt: &mut Pkt) -> Result<(), String> {
    if data.len() < 12 { return Err("SCTP common header is short.".into()); }
    pkt.stack.push("sctp".into());
    pkt.sport = Some(u16::from_be_bytes([data[0], data[1]]));
    pkt.dport = Some(u16::from_be_bytes([data[2], data[3]]));
    pkt.fields.insert("sctp.srcport".into(), vec![pkt.sport.unwrap().to_string()]);
    pkt.fields.insert("sctp.dstport".into(), vec![pkt.dport.unwrap().to_string()]);
    pkt.fields.insert("sctp.verification_tag".into(), vec![format!("{:#010x}", u32::from_be_bytes(data[4..8].try_into().unwrap()))]);
    pkt.fields.insert("sctp.checksum".into(), vec![format!("{:#010x}", u32::from_le_bytes(data[8..12].try_into().unwrap()))]);
    let mut at = 12; let mut count = 0;
    while at < data.len() {
        if data.len() - at < 4 { pkt.notes.push("SCTP chunk header is truncated.".into()); break; }
        let kind = data[at]; let flags = data[at + 1]; let len = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
        if len < 4 || at + len > data.len() { pkt.notes.push("SCTP chunk length is invalid or truncated.".into()); break; }
        pkt.fields.entry("sctp.chunk_type".into()).or_default().push(kind.to_string());
        pkt.fields.entry("sctp.chunk_flags".into()).or_default().push(format!("{flags:#04x}"));
        if kind == 0 && len >= 16 {
            pkt.fields.entry("sctp.data_tsn".into()).or_default().push(u32::from_be_bytes(data[at+4..at+8].try_into().unwrap()).to_string());
            pkt.fields.entry("sctp.data_stream_id".into()).or_default().push(u16::from_be_bytes([data[at+8], data[at+9]]).to_string());
            pkt.fields.entry("sctp.data_stream_seq".into()).or_default().push(u16::from_be_bytes([data[at+10], data[at+11]]).to_string());
            pkt.fields.entry("sctp.data_payload".into()).or_default().push(tls_keylog::hex(&data[at+16..at+len]));
        }
        count += 1;
        at = at.saturating_add((len + 3) & !3);
    }
    pkt.fields.insert("sctp.chunk_count".into(), vec![count.to_string()]);
    pkt.payload = data[12..].to_vec();
    Ok(())
}

/// How an identity was reached. A payload signature that verifies on the stream
/// selects the protocol; the ports of the flow only break a tie between two
/// verifying signatures and otherwise corroborate the selected one.
const IDENTITY_PAYLOAD: &str = "payload-signature";
const IDENTITY_PAYLOAD_PORT: &str = "payload-signature-port-corroborated";
const IDENTITY_PORT: &str = "port-only";
const TIE_PORT: &str = "port";
const TIE_PRECEDENCE: &str = "catalog-precedence";
const IDENTITY_NONE: &str = "none";

/// The identity receipt: which payload signature verified, how the protocol was
/// selected, and whether the transport ports agree with that selection.
struct IdentityReceipt {
    protocol: &'static str,
    signature: &'static str,
    selection: &'static str,
    port_agrees: bool,
    tied: Vec<&'static str>,
    tie_break: &'static str,
}

impl IdentityReceipt {
    fn record(&self, pkt: &mut Pkt) {
        field_push(pkt, "identity.protocol", self.protocol);
        field_push(pkt, "identity.signature", self.signature);
        field_push(pkt, "identity.method", self.selection);
        field_push(pkt, "identity.port_agrees", if self.port_agrees { "true" } else { "false" });
        if !self.tied.is_empty() {
            field_push(pkt, "identity.tied", self.tied.join(","));
            field_push(pkt, "identity.tie_break", self.tie_break);
        }
    }
}

/// One protocol's payload signature, the ports it uses, and the second reading
/// that counts only on a flow whose port already belongs to the protocol.
struct Signature {
    protocol: &'static str,
    signature: &'static str,
    test: fn(&[u8]) -> bool,
    ports: &'static [u16],
    /// Whether the port alone names the protocol when no payload signature verifies.
    port_selects: bool,
    /// A reading that is only diagnostic when one of the ports is on the flow.
    on_port: Option<(&'static str, fn(&[u8]) -> bool)>,
}

fn nntp_status(data: &[u8]) -> bool { nntp_line(data, true) }

/// NetBIOS Session Service is only named when the same bytes are not already an
/// SMB message, which carries its own dissection further down the flow.
fn nbss_signature(data: &[u8]) -> bool { nbss_header(data) && smb_payload(data).is_none() }

/// CoAP RFC 7252 base header: version 1, a token that fits the datagram, and a
/// defined signal, request, or response code rather than an unused signal 0.00.
fn coap_signature(data: &[u8]) -> bool {
    if !coap_header(data) { return false; }
    let token_len = (data[0] & 0x0f) as usize;
    data.len() >= 4 + token_len && data[1] >> 5 <= 3 && data[1] & 0x1f != 0
}

/// Catalog order is the tie-breaker of last resort, so it is declared once here
/// and every consumer reads the same order.
const SIGNATURES: &[Signature] = &[
    Signature { protocol: "rtsp", signature: "rtsp request or status line", test: rtsp_header, ports: &[554, 8554], port_selects: false, on_port: None },
    Signature { protocol: "socks", signature: "socks4 or socks5 request header", test: socks_header, ports: &[1080], port_selects: false, on_port: None },
    Signature { protocol: "nntp", signature: "nntp news-only command", test: nntp_only_line, ports: &[119], port_selects: false, on_port: Some(("nntp status or greeting line", nntp_status)) },
    Signature { protocol: "rsync", signature: "rsync daemon greeting", test: rsync_greeting, ports: &[873], port_selects: false, on_port: None },
    Signature { protocol: "rpc", signature: "onc rpc record marking", test: rpc_portmap_record, ports: &[111], port_selects: false, on_port: None },
    Signature { protocol: "iscsi", signature: "iscsi basic header segment", test: iscsi_header, ports: &[3260], port_selects: false, on_port: None },
    Signature { protocol: "telnet", signature: "telnet iac option negotiation", test: telnet_header, ports: &[23], port_selects: false, on_port: None },
    Signature { protocol: "irc", signature: "irc command or numeric line", test: irc_header, ports: &[6667, 6697], port_selects: false, on_port: None },
    Signature { protocol: "xmpp", signature: "xmpp stream header", test: xmpp_header, ports: &[5222, 5269], port_selects: false, on_port: None },
    Signature { protocol: "nbss", signature: "netbios session header", test: nbss_signature, ports: &[139], port_selects: false, on_port: None },
    Signature { protocol: "dnp3", signature: "dnp3 data link header", test: dnp3_header, ports: &[20000], port_selects: false, on_port: None },
    Signature { protocol: "iec104", signature: "iec 104 apci", test: iec104_header, ports: &[2404], port_selects: false, on_port: None },
    Signature { protocol: "s7comm", signature: "s7comm over tpkt and cotp", test: s7comm_header, ports: &[102], port_selects: false, on_port: None },
    Signature { protocol: "enip", signature: "enip encapsulation header", test: enip_header, ports: &[44818], port_selects: false, on_port: None },
    Signature { protocol: "opcua", signature: "opc ua binary hello", test: opcua_header, ports: &[4840], port_selects: false, on_port: None },
    Signature { protocol: "modbus", signature: "modbus tcp mbap header", test: modbus_tcp_header, ports: &[502], port_selects: true, on_port: None },
    Signature { protocol: "ldap", signature: "ldap ber message header", test: ldap_message_start, ports: &[389, 636], port_selects: true, on_port: None },
    Signature { protocol: "mqtt", signature: "mqtt fixed header", test: mqtt_message_start, ports: &[1883, 8883], port_selects: true, on_port: None },
    Signature { protocol: "sip", signature: "sip start line", test: looks_sip, ports: &[5060, 5061], port_selects: true, on_port: None },
    Signature { protocol: "redis", signature: "resp type marker", test: redis_resp_start, ports: &[6379], port_selects: true, on_port: None },
    Signature { protocol: "mysql", signature: "mysql packet header", test: mysql_packet_start, ports: &[3306], port_selects: true, on_port: None },
    Signature { protocol: "pgsql", signature: "postgres message header", test: postgres_stream_start, ports: &[5432], port_selects: true, on_port: None },
    Signature { protocol: "kerberos", signature: "kerberos application message tag", test: kerberos_stream_start, ports: &[88], port_selects: true, on_port: None },
    Signature { protocol: "rdp", signature: "x.224 connection request", test: rdp_connection_request, ports: &[3389], port_selects: true, on_port: None },
    Signature { protocol: "tds", signature: "tds packet header", test: tds_header, ports: &[1433], port_selects: false, on_port: None },
    Signature { protocol: "mongodb", signature: "mongodb message header", test: mongodb_header, ports: &[27017], port_selects: false, on_port: None },
    Signature { protocol: "amqp", signature: "amqp protocol or frame header", test: amqp_header, ports: &[5672, 5671], port_selects: false, on_port: None },
    Signature { protocol: "vnc", signature: "rfb version greeting", test: vnc_greeting, ports: &[5900], port_selects: false, on_port: None },
    Signature { protocol: "bgp", signature: "bgp marker, length, and type", test: bgp_header, ports: &[179], port_selects: false, on_port: None },
];

const UDP_SIGNATURES: &[Signature] = &[
    Signature { protocol: "coap", signature: "coap base header", test: coap_signature, ports: &[5683], port_selects: true, on_port: None },
    Signature { protocol: "sip", signature: "sip start line", test: looks_sip, ports: &[5060, 5061], port_selects: false, on_port: None },
];

fn port_on_flow(ports: &[u16], pkt: &Pkt) -> bool {
    [pkt.sport, pkt.dport].iter().flatten().any(|port| ports.contains(port))
}

/// Payload-first identity with an identity receipt. Every protocol whose payload
/// signature verifies on the stream is a candidate, so a verified signature
/// selects the protocol even when the ports belong to another protocol. Where
/// more than one signature verifies, a port of the flow breaks the tie; with no
/// port among the candidates, catalog order settles it. The ports name a protocol
/// on their own only for the rows that were already port-selected.
fn select_identity(table: &[Signature], pkt: &Pkt, data: &[u8], other: &[u8]) -> Option<IdentityReceipt> {
    let mut verified: Vec<(&Signature, &'static str)> = Vec::new();
    for sig in table {
        let payload = sig.test;
        let port_reading = sig.on_port;
        if payload(data) || payload(other) {
            verified.push((sig, sig.signature));
            continue;
        }
        let Some((label, reading)) = port_reading else { continue };
        if port_on_flow(sig.ports, pkt) && (reading(data) || reading(other)) { verified.push((sig, label)); }
    }
    if !verified.is_empty() {
        // A port among the candidates settles the choice; with none, catalog order does.
        let chosen = verified.iter().position(|(sig, _)| port_on_flow(sig.ports, pkt)).unwrap_or(0);
        let (sig, label) = verified[chosen];
        let port_agrees = port_on_flow(sig.ports, pkt);
        let tied: Vec<&'static str> = verified.iter().enumerate()
            .filter(|(index, _)| *index != chosen)
            .map(|(_, (candidate, _))| candidate.protocol)
            .collect();
        return Some(IdentityReceipt {
            protocol: sig.protocol,
            signature: label,
            selection: if port_agrees { IDENTITY_PAYLOAD_PORT } else { IDENTITY_PAYLOAD },
            port_agrees,
            tie_break: if tied.is_empty() { "" } else if port_agrees { TIE_PORT } else { TIE_PRECEDENCE },
            tied,
        });
    }
    table.iter().find(|sig| sig.port_selects && port_on_flow(sig.ports, pkt)).map(|sig| IdentityReceipt {
        protocol: sig.protocol,
        signature: IDENTITY_NONE,
        selection: IDENTITY_PORT,
        port_agrees: true,
        tied: Vec::new(),
        tie_break: "",
    })
}

/// Select the native application protocol of a TCP stream and describe how it
/// was selected. TLS records and HTTP messages are left to their existing paths.
fn tcp_identity(pkt: &Pkt, data: &[u8], other: &[u8]) -> Option<IdentityReceipt> {
    let tls = is_tls_record(data) || is_tls_record(other);
    let http = looks_http(data) || looks_http(other);
    let http2 = looks_http2_preface(data) || looks_http2_preface(other);
    if tls || http || http2 { return None; }
    select_identity(SIGNATURES, pkt, data, other)
}

fn rtsp_header(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else { return false };
    let Some(line) = text.split("\r\n").next() else { return false };
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 3 { return false; }
    let version = |v: &str| matches!(v, "RTSP/1.0" | "RTSP/2.0");
    (version(parts[2]) && !parts[0].is_empty() && parts[1].starts_with("rtsp://"))
        || (version(parts[0]) && parts[1].len() == 3 && parts[1].bytes().all(|b| b.is_ascii_digit()) && !parts[2].is_empty())
}

fn telnet_header(data: &[u8]) -> bool {
    data.windows(3).any(|w| w[0] == 0xff && (0xfb..=0xfe).contains(&w[1]))
        || data.windows(2).any(|w| w == [0xff, 0xfa])
}

fn irc_header(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else { return false };
    if !text.contains("\r\n") { return false; }
    text.split_terminator("\r\n").any(|line| {
        if line.is_empty() { return false; }
        let line = line.strip_prefix(':').map(|s| s.split_once(' ').map(|(_, rest)| rest).unwrap_or("")).unwrap_or(line);
        let cmd = line.split_ascii_whitespace().next().unwrap_or("");
        ["NICK", "USER", "JOIN", "PART", "PRIVMSG", "NOTICE", "PING", "PONG", "QUIT", "MODE", "TOPIC", "CAP", "PASS"].iter().any(|known| cmd.eq_ignore_ascii_case(known))
            || (cmd.len() == 3 && cmd.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn xmpp_header(data: &[u8]) -> bool {
    data.starts_with(b"<?xml") || data.windows(b"<stream:stream".len()).any(|w| w == b"<stream:stream")
        && data.windows(b"xmlns:stream=\"http://etherx.jabber.org/streams\"".len()).any(|w| w == b"xmlns:stream=\"http://etherx.jabber.org/streams\"")
}

fn nbss_header(data: &[u8]) -> bool {
    if data.len() < 4 || !matches!(data[0], 0x00 | 0x81..=0x85) { return false; }
    let len = (((data[1] & 1) as usize) << 16) | u16::from_be_bytes([data[2], data[3]]) as usize;
    len <= data.len().saturating_sub(4) && (data[1] & 0xfe) == 0
}

/// Select the native application protocol of a datagram and describe how it was
/// selected, by the same payload-first rule as the TCP path.
fn udp_identity(pkt: &Pkt) -> Option<IdentityReceipt> {
    if is_tls_record(&pkt.payload) { return None; }
    select_identity(UDP_SIGNATURES, pkt, &pkt.payload, &[])
}

fn is_tls_record(data: &[u8]) -> bool {
    data.len() >= 5 && matches!(data[0], 20..=23) && data[1] == 3 && data[2] <= 4
}

fn dnp3_header(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x05 && data[1] == 0x64 && data[2] >= 5
}

fn iec104_header(data: &[u8]) -> bool {
    if data.len() < 6 || data[0] != 0x68 { return false; }
    let apdu_len = data[1] as usize;
    let format = data[2] & 3;
    let structured_i = data[2] & 1 == 0 && apdu_len >= 10 && data.len() >= 12;
    if modbus_tcp_header(data) { return false; }
    match format {
        0 | 2 => structured_i,
        1 => apdu_len == 4 && data[3] == 0,
        3 => apdu_len == 4,
        _ => false,
    }
}

fn s7comm_header(data: &[u8]) -> bool {
    if data.len() < 7 || data[0] != 3 || data[1] != 0 { return false; }
    let tpkt_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if tpkt_len < 7 || tpkt_len > data.len() { return false; }
    let li = data[4] as usize;
    let cotp_end = 5usize.saturating_add(li);
    if li < 2 || cotp_end >= tpkt_len || cotp_end > data.len() { return false; }
    data[5] == 0xf0 && data[cotp_end] == 0x32
}

fn enip_header(data: &[u8]) -> bool {
    if data.len() < 24 { return false; }
    let command = u16::from_le_bytes([data[0], data[1]]);
    let len = u16::from_le_bytes([data[2], data[3]]) as usize;
    matches!(command, 0x0004 | 0x0063 | 0x0064 | 0x0065 | 0x0066 | 0x006f | 0x0070)
        && len <= data.len().saturating_sub(24)
}

fn opcua_header(data: &[u8]) -> bool {
    if data.len() < 8 || !matches!(&data[..3], b"HEL" | b"ACK" | b"ERR" | b"OPN" | b"MSG" | b"CLO" | b"RHE")
        || !matches!(data[3], b'F' | b'C' | b'A') { return false; }
    u32::from_le_bytes(data[4..8].try_into().unwrap()) >= 8
}

fn mqtt_message_start(data: &[u8]) -> bool {
    if data.len() < 2 { return false; }
    let kind = data[0] >> 4;
    if !(1..=14).contains(&kind) { return false; }
    let mut at = 1;
    for _ in 0..4 {
        let Some(byte) = data.get(at).copied() else { return false };
        at += 1;
        if byte & 0x80 == 0 { return true; }
    }
    false
}

fn modbus_tcp_header(data: &[u8]) -> bool {
    data.len() >= 8 && data[2] == 0 && data[3] == 0 && (2..=254).contains(&u16::from_be_bytes([data[4], data[5]]))
}

fn tds_header(data: &[u8]) -> bool {
    if data.len() < 8 { return false; }
    let packet_type = data[0];
    let length = u16::from_be_bytes([data[2], data[3]]) as usize;
    matches!(packet_type, 0x01..=0x08 | 0x0e | 0x10..=0x12)
        && length >= 8 && length <= data.len()
}

fn mongodb_header(data: &[u8]) -> bool {
    if data.len() < 16 { return false; }
    let length = i32::from_le_bytes(data[0..4].try_into().unwrap());
    let opcode = i32::from_le_bytes(data[12..16].try_into().unwrap());
    (16..=48 * 1024 * 1024).contains(&length) && length as usize <= data.len()
        && matches!(opcode, 1 | 2001..=2007 | 2012 | 2013)
}

fn amqp_header(data: &[u8]) -> bool {
    let protocol_header = data.len() >= 8 && &data[..4] == b"AMQP"
        && matches!((data[4], data[5], data[6], data[7]), (0, 0, 9, 1) | (0, 1, 0, 0));
    protocol_header || amqp_frame(data)
}

fn amqp_frame(data: &[u8]) -> bool {
    if data.len() >= 8 && matches!(data[0], 1..=8) {
        let size = u32::from_be_bytes(data[3..7].try_into().unwrap()) as usize;
        if size <= data.len().saturating_sub(8) && data[7 + size] == 0xce { return true; }
    }
    if data.len() < 8 { return false; }
    let size = u32::from_be_bytes(data[0..4].try_into().unwrap()) as usize;
    let doff = data[4] as usize;
    matches!(data[5], 0 | 1) && size >= 8 && size <= data.len() && doff >= 2 && doff * 4 <= size
}

fn vnc_greeting(data: &[u8]) -> bool {
    data.len() >= 12 && &data[..4] == b"RFB " && data[7] == b'.' && data[11] == b'\n'
        && data[4..7].iter().all(u8::is_ascii_digit) && data[8..11].iter().all(u8::is_ascii_digit)
}

fn bgp_header(data: &[u8]) -> bool {
    if data.len() < 19 || data[..16].iter().any(|byte| *byte != 0xff) { return false; }
    let length = u16::from_be_bytes([data[16], data[17]]);
    (19..=4096).contains(&length) && length as usize <= data.len() && matches!(data[18], 1..=5)
}

fn ldap_message_start(data: &[u8]) -> bool {
    if data.len() < 7 || data[0] != 0x30 { return false; }
    let Some((len, body_at)) = ber_element_length(data, 1) else { return false };
    len >= 4 && body_at + 4 <= data.len()
}

fn coap_header(data: &[u8]) -> bool {
    data.len() >= 4 && data[0] >> 6 == 1 && (data[0] & 0x0f) <= 8
}

fn looks_sip(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else { return false };
    let line = text.lines().next().unwrap_or("");
    line.starts_with("SIP/2.0 ") || ["INVITE ", "ACK ", "BYE ", "CANCEL ", "REGISTER ", "OPTIONS ", "PRACK ", "SUBSCRIBE ", "NOTIFY ", "PUBLISH ", "INFO ", "REFER ", "MESSAGE ", "UPDATE "]
        .iter().any(|prefix| line.starts_with(prefix))
}

fn decode_tcp_native(proto: &str, data: &[u8], pkt: &mut Pkt) {
    match proto {
        "socks" => decode_socks(data, pkt, false),
        "nntp" => decode_nntp(data, pkt, false),
        "rsync" => decode_rsync(data, pkt, false),
        "rpc" => decode_rpc(data, pkt),
        "iscsi" => decode_iscsi(data, pkt),
        "dnp3" => decode_dnp3(data, pkt),
        "iec104" => decode_iec104(data, pkt),
        "s7comm" => decode_s7comm(data, pkt),
        "enip" => decode_enip(data, pkt),
        "opcua" => decode_opcua(data, pkt),
        "telnet" => decode_telnet(data, pkt),
        "rtsp" => decode_rtsp(data, pkt),
        "irc" => decode_irc(data, pkt),
        "xmpp" => decode_xmpp(data, pkt, false),
        "nbss" => decode_nbss(data, pkt),
        "tds" => decode_tds(data, pkt),
        "mongodb" => decode_mongodb(data, pkt),
        "amqp" => decode_amqp(data, pkt),
        "vnc" => decode_vnc(data, pkt),
        "bgp" => decode_bgp(data, pkt),
        "mqtt" => decode_mqtt_stream(data, pkt),
        "ldap" => decode_ldap_stream(data, pkt),
        "sip" => decode_sip_messages(data, pkt),
        "modbus" => decode_modbus_stream(data, pkt),
        "redis" => decode_redis_stream(data, pkt),
        "mysql" => decode_mysql_stream(data, pkt),
        "pgsql" => decode_postgres_stream(data, pkt),
        "kerberos" => decode_kerberos_stream(data, pkt),
        "rdp" => decode_rdp_stream(data, pkt),
        _ => {}
    }
}

fn decode_tcp_native_direction(proto: &str, data: &[u8], pkt: &mut Pkt, server: bool) {
    match proto {
        "xmpp" => decode_xmpp(data, pkt, server),
        "socks" => decode_socks(data, pkt, server),
        "nntp" => decode_nntp(data, pkt, server),
        "rsync" => decode_rsync(data, pkt, server),
        _ => decode_tcp_native(proto, data, pkt),
    }
}

fn socks_header(data: &[u8]) -> bool {
    if data.len() >= 2 && data[0] == 5 {
        if data.len() == 2 { return true; }
        if data.len() >= 4 && data[2] == 0 && matches!(data[1], 0..=8) && matches!(data[3], 1..=4) {
            let addr = match data[3] { 1 => 4, 3 => data.get(4).copied().unwrap_or(0) as usize + 1, 4 => 16, _ => return false };
            return data.len() >= 4 + addr + 2;
        }
        let count = data[1] as usize;
        if count > 0 && data.len() >= count + 2 { return true; }
    }
    data.len() >= 8 && data[0] == 4 && matches!(data[1], 1 | 2)
        && data[8..].contains(&0)
        || data.len() >= 8 && data[0] == 0 && matches!(data[1], 0x5a..=0x5d)
}

const NNTP_COMMANDS: &[&str] = &["ARTICLE", "BODY", "HEAD", "STAT", "GROUP", "LIST", "POST", "IHAVE", "AUTHINFO", "MODE", "CAPABILITIES", "HELP", "QUIT", "DATE", "NEWGROUPS", "NEWNEWS", "LAST", "NEXT", "XOVER", "XHDR"];
const NNTP_ONLY: &[&str] = &["GROUP", "ARTICLE", "XOVER", "NEWGROUPS", "NEWNEWS", "IHAVE", "AUTHINFO"];

fn nntp_line(data: &[u8], port119: bool) -> bool {
    let Ok(text) = std::str::from_utf8(data) else { return false };
    let Some(line) = text.split_once("\r\n").map(|(line, _)| line) else { return false };
    if nntp_status_line(line) { return port119 && nntp_greeting_line(line); }
    let command = line.split_ascii_whitespace().next().unwrap_or("");
    NNTP_COMMANDS.iter().any(|known| command.eq_ignore_ascii_case(known))
        && (port119 || NNTP_ONLY.iter().any(|known| command.eq_ignore_ascii_case(known)))
}

fn nntp_status_line(line: &str) -> bool {
    line.len() >= 3 && line.as_bytes()[..3].iter().all(u8::is_ascii_digit)
        && (line.len() == 3 || line.as_bytes()[3] == b' ' || line.as_bytes()[3] == b'-')
}

fn nntp_greeting_line(line: &str) -> bool {
    matches!(&line[..3], "200" | "201")
}

fn nntp_only_line(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else { return false };
    let Some(line) = text.split_once("\r\n").map(|(line, _)| line) else { return false };
    let command = line.split_ascii_whitespace().next().unwrap_or("");
    NNTP_ONLY.iter().any(|known| command.eq_ignore_ascii_case(known))
        && NNTP_COMMANDS.iter().any(|known| command.eq_ignore_ascii_case(known))
}

fn rsync_greeting(data: &[u8]) -> bool {
    let Some(line) = data.split(|byte| *byte == b'\n').next() else { return false };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.strip_prefix(b"@RSYNCD:").and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse::<u32>().ok()).is_some()
        && data.windows(2).any(|w| w == b"\r\n")
}

fn onc_rpc_record(data: &[u8]) -> bool {
    if data.len() < 4 { return false; }
    let mark = u32::from_be_bytes(data[..4].try_into().unwrap());
    if mark & 0x8000_0000 == 0 { return false; }
    let len = (mark & 0x7fff_ffff) as usize;
    if len < 8 || data.len() < len + 4 { return false; }
    let body = &data[4..4 + len];
    match u32::from_be_bytes(body[4..8].try_into().unwrap()) {
        0 => {
            if len < 40 || u32::from_be_bytes(body[8..12].try_into().unwrap()) != 2 { return false; }
            let cred_len = u32::from_be_bytes(body[28..32].try_into().unwrap()) as usize;
            let verifier = 32usize.saturating_add((cred_len + 3) & !3);
            if verifier + 8 > body.len() { return false; }
            let verf_len = u32::from_be_bytes(body[verifier + 4..verifier + 8].try_into().unwrap()) as usize;
            verifier + 8 + ((verf_len + 3) & !3) <= body.len()
        }
        1 => {
            let read_u32 = |offset: usize| -> Option<u32> {
                let end = offset.checked_add(4)?;
                Some(u32::from_be_bytes(body.get(offset..end)?.try_into().ok()?))
            };
            let Some(reply_stat) = read_u32(8) else { return false; };
            match reply_stat {
                0 => {
                    let Some(verifier_len) = read_u32(16).map(|value| value as usize) else { return false; };
                    let Some(padded_verifier_len) = verifier_len.checked_add(3).map(|value| value & !3) else { return false; };
                    let Some(accept_offset) = 20usize.checked_add(padded_verifier_len) else { return false; };
                    if body.get(12..accept_offset).is_none() { return false; }
                    let Some(accept_stat) = read_u32(accept_offset) else { return false; };
                    match accept_stat {
                        0 => true,
                        1 | 3..=5 => accept_offset.checked_add(4) == Some(body.len()),
                        2 => {
                            let Some(end) = accept_offset.checked_add(12) else { return false; };
                            body.len() == end
                                && read_u32(accept_offset + 4).is_some()
                                && read_u32(accept_offset + 8).is_some()
                        }
                        _ => false,
                    }
                }
                1 => {
                    let Some(reject_stat) = read_u32(12) else { return false; };
                    match reject_stat {
                        0 => body.len() == 24 && read_u32(16).is_some() && read_u32(20).is_some(),
                        1 => body.len() == 20 && read_u32(16).is_some(),
                        _ => false,
                    }
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn rpc_portmap_record(data: &[u8]) -> bool {
    if !onc_rpc_record(data) { return false; }
    let body = &data[4..4 + (u32::from_be_bytes(data[..4].try_into().unwrap()) & 0x7fff_ffff) as usize];
    let message_type = u32::from_be_bytes(body[4..8].try_into().unwrap());
    match message_type {
        0 => u32::from_be_bytes(body[8..12].try_into().unwrap()) == 2
            && u32::from_be_bytes(body[12..16].try_into().unwrap()) == 100000,
        1 => true,
        _ => false,
    }
}

fn iscsi_header(data: &[u8]) -> bool {
    if data.len() < 48 { return false; }
    const OPS: &[u8] = &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x31, 0x32, 0x3f];
    let opcode = data[0] & 0x3f;
    if !OPS.contains(&opcode) { return false; }
    let dlen = ((data[5] as usize) << 16) | ((data[6] as usize) << 8) | data[7] as usize;
    let padded = dlen.saturating_add(3) & !3;
    data.len() >= 48 + padded
}

fn decode_socks(data: &[u8], pkt: &mut Pkt, server: bool) {
    if server && data.len() >= 8 && data[0] == 0 && matches!(data[1], 0x5a..=0x5d) {
        field_push(pkt, "socks.version", data[0].to_string()); field_push(pkt, "socks.status", data[1].to_string());
    } else if !server && data.len() >= 8 && data[0] == 4 && matches!(data[1], 1 | 2) {
        if let Some(end) = data[8..].iter().position(|byte| *byte == 0) {
            field_push(pkt, "socks.version", "4"); field_push(pkt, "socks.command", data[1].to_string());
            field_push(pkt, "socks.dest_port", u16::from_be_bytes([data[2], data[3]]).to_string());
            field_push(pkt, "socks.dest_addr", std::net::Ipv4Addr::new(data[4], data[5], data[6], data[7]).to_string());
            let _ = end;
        }
    } else if data.len() >= 2 && data[0] == 5 {
        if data.len() >= 4 && data[2] == 0 && matches!(data[3], 1..=4)
            && ((!server && matches!(data[1], 1..=3)) || (server && data[1] <= 8)) {
            let (addr, end) = match data[3] {
                1 if data.len() >= 10 => (std::net::Ipv4Addr::new(data[4], data[5], data[6], data[7]).to_string(), 8),
                3 if data.len() >= 5 + data[4] as usize + 2 => (String::from_utf8_lossy(&data[5..5 + data[4] as usize]).into_owned(), 5 + data[4] as usize),
                4 if data.len() >= 22 => (std::net::Ipv6Addr::from(<[u8;16]>::try_from(&data[4..20]).unwrap()).to_string(), 20),
                _ => return,
            };
            field_push(pkt, "socks.version", "5"); field_push(pkt, if server { "socks.reply" } else { "socks.command" }, data[1].to_string());
            field_push(pkt, "socks.atyp", data[3].to_string()); field_push(pkt, "socks.address", addr);
            field_push(pkt, "socks.port", u16::from_be_bytes([data[end], data[end + 1]]).to_string());
        } else if !server && data.len() >= 2 + data[1] as usize {
            field_push(pkt, "socks.version", "5"); field_push(pkt, "socks.nmethods", data[1].to_string());
        } else if server && data.len() == 2 {
            field_push(pkt, "socks.version", "5"); field_push(pkt, "socks.method", data[1].to_string());
        }
    }
    if pkt.fields.keys().any(|key| key.starts_with("socks.")) && !pkt.stack.iter().any(|v| v == "socks") { pkt.stack.push("socks".into()); }
}

fn decode_nntp(data: &[u8], pkt: &mut Pkt, server: bool) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Some(first_line) = text.split_once("\r\n").map(|(line, _)| line) else { return };
    let recognized = if server {
        nntp_status_line(first_line)
    } else {
        let command = first_line.split_ascii_whitespace().next().unwrap_or("");
        NNTP_COMMANDS.iter().any(|known| command.eq_ignore_ascii_case(known))
    };
    if !recognized { return; }
    for line in text.split_terminator("\r\n") {
        if server && nntp_status_line(line) {
            field_push(pkt, "nntp.response.code", &line[..3]);
            field_push(pkt, "nntp.response.text", line.get(4..).unwrap_or(""));
        } else if !server {
            let mut parts = line.split_ascii_whitespace();
            if let Some(command) = parts.next() {
                if NNTP_COMMANDS.iter().any(|known| command.eq_ignore_ascii_case(known)) {
                    field_push(pkt, "nntp.command", command.to_ascii_uppercase());
                    if command.eq_ignore_ascii_case("GROUP") { if let Some(group) = parts.next() { field_push(pkt, "nntp.group", group); } }
                }
            }
        }
    }
    if !pkt.stack.iter().any(|v| v == "nntp") { pkt.stack.push("nntp".into()); }
}

fn decode_rsync(data: &[u8], pkt: &mut Pkt, server: bool) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    for line in text.split_terminator("\r\n") {
        if let Some(version) = line.strip_prefix("@RSYNCD:").and_then(|v| v.trim().parse::<u32>().ok()) {
            field_push(pkt, "rsync.version", version.to_string());
        } else if !server && !line.is_empty() && !line.starts_with("@RSYNCD:") && line != "AUTHREQD" && line != "OK" {
            field_push(pkt, "rsync.module", line); break;
        }
    }
    if pkt.fields.keys().any(|key| key.starts_with("rsync.")) && !pkt.stack.iter().any(|v| v == "rsync") { pkt.stack.push("rsync".into()); }
}

fn decode_rpc(data: &[u8], pkt: &mut Pkt) {
    if !onc_rpc_record(data) { return; }
    let mark = u32::from_be_bytes(data[..4].try_into().unwrap());
    let body = &data[4..4 + (mark & 0x7fff_ffff) as usize];
    let be = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().unwrap());
    field_push(pkt, "rpc.xid", be(0).to_string()); field_push(pkt, "rpc.msgtype", be(4).to_string());
    if be(4) == 0 {
        if be(12) != 100000 { return; }
        field_push(pkt, "rpc.program", be(12).to_string()); field_push(pkt, "rpc.version", be(16).to_string()); field_push(pkt, "rpc.procedure", be(20).to_string());
        if be(12) == 100000 && matches!(be(20), 3) {
            let cred_len = be(28) as usize; let verifier = 32usize.checked_add((cred_len + 3) & !3);
            if let Some(verifier) = verifier.filter(|at| at + 8 <= body.len()) {
                let verf_len = u32::from_be_bytes(body[verifier + 4..verifier + 8].try_into().unwrap()) as usize;
                let arg = verifier + 8 + ((verf_len + 3) & !3);
                if arg + 4 <= body.len() { field_push(pkt, "rpc.requested_program", u32::from_be_bytes(body[arg..arg + 4].try_into().unwrap()).to_string()); }
            }
        }
    } else { field_push(pkt, "rpc.reply_stat", be(8).to_string()); }
    if !pkt.stack.iter().any(|v| v == "rpc") { pkt.stack.push("rpc".into()); }
}

fn decode_iscsi(data: &[u8], pkt: &mut Pkt) {
    if !iscsi_header(data) { return; }
    let opcode = data[0] & 0x3f; let dlen = ((data[5] as u32) << 16) | ((data[6] as u32) << 8) | data[7] as u32;
    field_push(pkt, "iscsi.opcode", opcode.to_string()); field_push(pkt, "iscsi.immediate", u8::from(data[0] & 0x80 != 0).to_string());
    field_push(pkt, "iscsi.data_segment_length", dlen.to_string()); field_push(pkt, "iscsi.itt", u32::from_be_bytes(data[16..20].try_into().unwrap()).to_string());
    if matches!(opcode, 0x03 | 0x23) {
        field_push(pkt, "iscsi.isid", tls_keylog::hex(&data[8..14])); field_push(pkt, "iscsi.tsih", u16::from_be_bytes([data[14], data[15]]).to_string());
        if opcode == 0x23 { field_push(pkt, "iscsi.status_class", data[36].to_string()); field_push(pkt, "iscsi.status_detail", data[37].to_string()); }
    }
    if !pkt.stack.iter().any(|v| v == "iscsi") { pkt.stack.push("iscsi".into()); }
}

fn decode_telnet(data: &[u8], pkt: &mut Pkt) {
    let mut at = 0;
    while at + 2 < data.len() {
        if data[at] != 0xff { at += 1; continue; }
        match data[at + 1] {
            0xfb..=0xfe if at + 2 < data.len() => {
                field_push(pkt, "telnet.command", match data[at + 1] { 0xfb => "WILL", 0xfc => "WONT", 0xfd => "DO", _ => "DONT" });
                field_push(pkt, "telnet.option", data[at + 2].to_string()); at += 3;
            }
            0xfa => { field_push(pkt, "telnet.command", "SB"); if at + 2 < data.len() { field_push(pkt, "telnet.option", data[at + 2].to_string()); } at += 2; }
            0xff => at += 2,
            _ => at += 1,
        }
    }
    if pkt.fields.contains_key("telnet.command") && !pkt.stack.iter().any(|v| v == "telnet") { pkt.stack.push("telnet".into()); }
}

fn decode_rtsp(data: &[u8], pkt: &mut Pkt) {
    if !rtsp_header(data) { return; }
    let Ok(text) = std::str::from_utf8(data) else { return };
    let mut lines = text.split("\r\n"); let line = lines.next().unwrap_or("");
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() >= 3 {
        if parts[0].starts_with("RTSP/") {
            field_push(pkt, "rtsp.version", parts[0]); field_push(pkt, "rtsp.status.code", parts[1]);
        } else {
            field_push(pkt, "rtsp.method", parts[0]); field_push(pkt, "rtsp.request.uri", parts[1]); field_push(pkt, "rtsp.version", parts[2]);
        }
    }
    for line in lines {
        if line.is_empty() { break; }
        let Some((key, value)) = line.split_once(':') else { continue };
        let field = match key.trim().to_ascii_lowercase().as_str() { "cseq" => "rtsp.cseq", "session" => "rtsp.session", "transport" => "rtsp.transport", _ => continue };
        field_push(pkt, field, value.trim());
    }
    if !pkt.stack.iter().any(|v| v == "rtsp") { pkt.stack.push("rtsp".into()); }
}

fn decode_irc(data: &[u8], pkt: &mut Pkt) {
    if !irc_header(data) { return; }
    let Ok(text) = std::str::from_utf8(data) else { return };
    for line in text.split_terminator("\r\n") {
        let mut rest = line; if let Some(value) = rest.strip_prefix(':') { let Some((prefix, tail)) = value.split_once(' ') else { continue }; rest = tail; field_push(pkt, "irc.prefix.nick", prefix.split('!').next().unwrap_or(prefix)); }
        let mut words = rest.split_ascii_whitespace(); let Some(command) = words.next() else { continue };
        let numeric = command.len() == 3 && command.bytes().all(|b| b.is_ascii_digit());
        let known = ["NICK", "USER", "JOIN", "PART", "PRIVMSG", "NOTICE", "PING", "PONG", "QUIT", "MODE", "TOPIC", "CAP", "PASS"].iter().any(|v| command.eq_ignore_ascii_case(v));
        if !known && !numeric { continue; }
        field_push(pkt, "irc.command", command.to_ascii_uppercase()); if numeric { field_push(pkt, "irc.numeric", command); }
        if !numeric && ["JOIN", "PART", "MODE", "TOPIC", "PRIVMSG", "NOTICE"].iter().any(|v| command.eq_ignore_ascii_case(v)) {
            if let Some(target) = words.next() { if target.starts_with(['#', '&']) { field_push(pkt, "irc.channel", target); } }
        }
    }
    if !pkt.stack.iter().any(|v| v == "irc") { pkt.stack.push("irc".into()); }
}

fn xmpp_attr(tag: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\""); let start = tag.find(&needle)? + needle.len(); let end = tag[start..].find('"')? + start; Some(tag[start..end].to_owned())
}

fn decode_xmpp(data: &[u8], pkt: &mut Pkt, server: bool) {
    if !xmpp_header(data) { return; }
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Some(start) = text.find("<stream:stream") {
        if let Some(end) = text[start..].find('>') {
            let tag = &text[start..start + end + 1];
            for (attr, field) in [("to", "xmpp.stream.to"), ("from", "xmpp.stream.from"), ("version", "xmpp.stream.version")] { if let Some(value) = xmpp_attr(tag, attr) { field_push(pkt, field, value); } }
            if let Some(value) = xmpp_attr(tag, "xmlns") { if matches!(value.as_str(), "jabber:client" | "jabber:server") { field_push(pkt, "xmpp.stream.xmlns", value); } }
            if server { if let Some(value) = xmpp_attr(tag, "id") { field_push(pkt, "xmpp.stream.id", value); } }
        }
    }
    let stanza = ["message", "presence", "iq", "starttls", "auth"].iter().filter_map(|name| {
        let open = format!("<{name}");
        let at = text.find(&open)?;
        text.as_bytes().get(at + open.len()).is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/').then_some((at, *name))
    }).min_by_key(|(at, _)| *at);
    if let Some((_, name)) = stanza { field_push(pkt, "xmpp.stanza", name); }
    if !pkt.stack.iter().any(|v| v == "xmpp") { pkt.stack.push("xmpp".into()); }
}

fn decode_nbss(data: &[u8], pkt: &mut Pkt) {
    if !nbss_header(data) { return; }
    let len = (((data[1] & 1) as usize) << 16) | u16::from_be_bytes([data[2], data[3]]) as usize;
    field_push(pkt, "nbss.type", format!("0x{:02x}", data[0])); field_push(pkt, "nbss.length", len.to_string());
    let body = &data[4..4 + len];
    if data[0] == 0x83 && !body.is_empty() { field_push(pkt, "nbss.error", format!("0x{:02x}", body[0])); }
    if data[0] == 0x81 && body.len() >= 4 {
        let decode_name = |bytes: &[u8]| -> Option<String> {
            if bytes.len() < 32 { return None; }
            let mut out = Vec::with_capacity(16);
            for pair in bytes[..32].chunks_exact(2) {
                if !(b'A'..=b'P').contains(&pair[0]) || !(b'A'..=b'P').contains(&pair[1]) { return None; }
                out.push((pair[0] - b'A') << 4 | (pair[1] - b'A'));
            }
            Some(String::from_utf8_lossy(&out[..15]).trim_end().to_owned())
        };
        let called_len = body[0] as usize;
        if called_len == 32 && body.get(1 + called_len) == Some(&0) {
            if let Some(called) = body.get(1..1 + called_len).and_then(decode_name) { field_push(pkt, "nbss.called_name", called); }
            let calling_at = 1 + called_len + 1;
            if let Some(&name_len) = body.get(calling_at) {
                let end = calling_at + 1 + name_len as usize;
                if name_len == 32 && body.get(end) == Some(&0) {
                    if let Some(calling) = body.get(calling_at + 1..end).and_then(decode_name) { field_push(pkt, "nbss.calling_name", calling); }
                }
            }
        }
    }
    if !pkt.stack.iter().any(|v| v == "nbss") { pkt.stack.push("nbss".into()); }
}

fn decode_dnp3(data: &[u8], pkt: &mut Pkt) {
    if !dnp3_header(data) || data.len() < 10 { return; }
    field_push(pkt, "dnp3.start", "0x0564");
    field_push(pkt, "dnp3.length", data[2].to_string());
    field_push(pkt, "dnp3.control", format!("{:#04x}", data[3]));
    field_push(pkt, "dnp3.destination", u16::from_le_bytes([data[4], data[5]]).to_string());
    field_push(pkt, "dnp3.source", u16::from_le_bytes([data[6], data[7]]).to_string());
    if !pkt.stack.iter().any(|item| item == "dnp3") { pkt.stack.push("dnp3".into()); }
}

fn decode_iec104(data: &[u8], pkt: &mut Pkt) {
    if !iec104_header(data) { return; }
    let apdu_len = data[1] as usize;
    let control = u16::from_le_bytes([data[2], data[3]]);
    field_push(pkt, "iec104.start", "0x68");
    field_push(pkt, "iec104.length", apdu_len.to_string());
    if data[2] & 1 == 0 {
        field_push(pkt, "iec104.frame_format", "I");
        field_push(pkt, "iec104.send_sequence", ((control >> 1) & 0x7fff).to_string());
        field_push(pkt, "iec104.receive_sequence", (u16::from_le_bytes([data[4], data[5]]) >> 1).to_string());
        if apdu_len >= 5 && data.len() > 6 { field_push(pkt, "iec104.asdu_type_id", data[6].to_string()); }
        if apdu_len >= 7 && data.len() > 8 { field_push(pkt, "iec104.cause", (data[8] & 0x3f).to_string()); }
        if apdu_len >= 10 && data.len() > 11 { field_push(pkt, "iec104.common_address", u16::from_le_bytes([data[10], data[11]]).to_string()); }
    } else if data[2] & 3 == 1 {
        field_push(pkt, "iec104.frame_format", "S");
        field_push(pkt, "iec104.receive_sequence", (u16::from_le_bytes([data[4], data[5]]) >> 1).to_string());
    } else {
        field_push(pkt, "iec104.frame_format", "U");
        field_push(pkt, "iec104.u_function", format!("{:#04x}", data[2] & 0xfc));
    }
    if !pkt.stack.iter().any(|item| item == "iec104") { pkt.stack.push("iec104".into()); }
}

fn decode_s7comm(data: &[u8], pkt: &mut Pkt) {
    if !s7comm_header(data) { return; }
    let tpkt_len = u16::from_be_bytes([data[2], data[3]]);
    let cotp_end = 5 + data[4] as usize;
    let s7 = cotp_end;
    if s7 + 2 > data.len() { return; }
    field_push(pkt, "s7comm.tpkt_length", tpkt_len.to_string());
    field_push(pkt, "s7comm.cotp_pdu_type", format!("{:#04x}", data[5]));
    if s7 + 10 <= tpkt_len as usize && s7 + 10 <= data.len() && data[s7] == 0x32 {
        let rosctr = data[s7 + 1];
        field_push(pkt, "s7comm.rosctr", format!("{:#04x}", rosctr));
        field_push(pkt, "s7comm.pdu_reference", u16::from_be_bytes([data[s7 + 4], data[s7 + 5]]).to_string());
        let param_len = u16::from_be_bytes([data[s7 + 6], data[s7 + 7]]) as usize;
        field_push(pkt, "s7comm.parameter_length", param_len.to_string());
        field_push(pkt, "s7comm.data_length", u16::from_be_bytes([data[s7 + 8], data[s7 + 9]]).to_string());
        if rosctr == 1 && param_len > 0 && s7 + 10 < data.len() && s7 + 10 < tpkt_len as usize {
            field_push(pkt, "s7comm.function", format!("{:#04x}", data[s7 + 10]));
        } else if rosctr == 3 && param_len >= 3 && s7 + 12 < data.len() && s7 + 12 < tpkt_len as usize {
            field_push(pkt, "s7comm.function", format!("{:#04x}", data[s7 + 12]));
        }
    }
    if !pkt.stack.iter().any(|item| item == "s7comm") { pkt.stack.push("s7comm".into()); }
}

fn decode_enip(data: &[u8], pkt: &mut Pkt) {
    if !enip_header(data) { return; }
    field_push(pkt, "enip.command", format!("{:#06x}", u16::from_le_bytes([data[0], data[1]])));
    field_push(pkt, "enip.length", u16::from_le_bytes([data[2], data[3]]).to_string());
    field_push(pkt, "enip.session_handle", format!("{:#010x}", u32::from_le_bytes(data[4..8].try_into().unwrap())));
    field_push(pkt, "enip.status", format!("{:#010x}", u32::from_le_bytes(data[8..12].try_into().unwrap())));
    field_push(pkt, "enip.options", format!("{:#010x}", u32::from_le_bytes(data[20..24].try_into().unwrap())));
    if !pkt.stack.iter().any(|item| item == "enip") { pkt.stack.push("enip".into()); }
}

fn decode_opcua(data: &[u8], pkt: &mut Pkt) {
    if !opcua_header(data) { return; }
    let message_type = std::str::from_utf8(&data[..3]).unwrap_or("");
    let size = u32::from_le_bytes(data[4..8].try_into().unwrap());
    field_push(pkt, "opcua.message_type", message_type);
    field_push(pkt, "opcua.chunk_type", (data[3] as char).to_string());
    field_push(pkt, "opcua.message_size", size.to_string());
    if matches!(message_type, "HEL" | "ACK") && size >= 20 && data.len() >= 20 {
        field_push(pkt, "opcua.protocol_version", u32::from_le_bytes(data[8..12].try_into().unwrap()).to_string());
        field_push(pkt, "opcua.receive_buffer_size", u32::from_le_bytes(data[12..16].try_into().unwrap()).to_string());
        field_push(pkt, "opcua.send_buffer_size", u32::from_le_bytes(data[16..20].try_into().unwrap()).to_string());
    } else if matches!(message_type, "OPN" | "MSG" | "CLO") && size >= 12 && data.len() >= 12 {
        field_push(pkt, "opcua.secure_channel_id", u32::from_le_bytes(data[8..12].try_into().unwrap()).to_string());
    }
    if !pkt.stack.iter().any(|item| item == "opcua") { pkt.stack.push("opcua".into()); }
}

fn decode_tds(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while tds_header(data) {
        let packet_type = data[0];
        let length = u16::from_be_bytes([data[2], data[3]]) as usize;
        let packet = &data[..length];
        any = true;
        field_push(pkt, "tds.type", format!("{packet_type:#04x}"));
        field_push(pkt, "tds.status", format!("{:#04x}", packet[1]));
        field_push(pkt, "tds.length", length.to_string());
        field_push(pkt, "tds.spid", u16::from_be_bytes([packet[4], packet[5]]).to_string());
        field_push(pkt, "tds.packet_id", packet[6].to_string());
        field_push(pkt, "tds.window", packet[7].to_string());
        if packet_type == 0x10 && length >= 20 {
            field_push(pkt, "tds.login7.tds_version", format!("{:#010x}", u32::from_be_bytes(packet[12..16].try_into().unwrap())));
            field_push(pkt, "tds.login7.packet_size", u32::from_le_bytes(packet[16..20].try_into().unwrap()).to_string());
        } else if packet_type == 0x12 && length > 8 {
            let body = &packet[8..];
            let mut at = 0;
            while at < body.len() {
                let token = body[at]; at += 1;
                if token == 0xff { break; }
                if at + 4 > body.len() { break; }
                let offset = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
                let size = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
                at += 4;
                if offset.checked_add(size).map_or(true, |end| end > body.len()) { continue; }
                field_push(pkt, "tds.prelogin.option", token.to_string());
                if token == 1 && size == 1 { field_push(pkt, "tds.prelogin.encryption", body[offset].to_string()); }
            }
        }
        data = &data[length..];
    }
    if any && !pkt.stack.iter().any(|item| item == "tds") { pkt.stack.push("tds".into()); }
}

fn decode_mongodb(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while mongodb_header(data) {
        let length = i32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        any = true;
        field_push(pkt, "mongodb.message_length", length.to_string());
        field_push(pkt, "mongodb.request_id", i32::from_le_bytes(data[4..8].try_into().unwrap()).to_string());
        field_push(pkt, "mongodb.response_to", i32::from_le_bytes(data[8..12].try_into().unwrap()).to_string());
        field_push(pkt, "mongodb.opcode", i32::from_le_bytes(data[12..16].try_into().unwrap()).to_string());
        data = &data[length..];
    }
    if any && !pkt.stack.iter().any(|item| item == "mongodb") { pkt.stack.push("mongodb".into()); }
}

fn decode_amqp(data: &[u8], pkt: &mut Pkt) {
    if data.len() >= 8 && &data[..4] == b"AMQP" && matches!((data[4], data[5], data[6], data[7]), (0, 0, 9, 1) | (0, 1, 0, 0)) {
        field_push(pkt, "amqp.protocol_id", data[4].to_string());
        field_push(pkt, "amqp.protocol_major", data[5].to_string());
        field_push(pkt, "amqp.protocol_minor", data[6].to_string());
        field_push(pkt, "amqp.protocol_revision", data[7].to_string());
        pkt.stack.push("amqp".into());
    } else if amqp_frame(data) {
        if matches!(data[0], 1..=8) {
            field_push(pkt, "amqp.frame_type", data[0].to_string());
            field_push(pkt, "amqp.channel", u16::from_be_bytes([data[1], data[2]]).to_string());
            field_push(pkt, "amqp.frame_size", (u32::from_be_bytes(data[3..7].try_into().unwrap()) as usize + 8).to_string());
        } else {
            field_push(pkt, "amqp.frame_size", u32::from_be_bytes(data[0..4].try_into().unwrap()).to_string());
            field_push(pkt, "amqp.frame_type", data[5].to_string());
            field_push(pkt, "amqp.channel", u16::from_be_bytes([data[6], data[7]]).to_string());
            field_push(pkt, "amqp.data_offset", data[4].to_string());
        }
        pkt.stack.push("amqp".into());
    }
}

fn decode_vnc(data: &[u8], pkt: &mut Pkt) {
    if !vnc_greeting(data) { return; }
    field_push(pkt, "vnc.version", String::from_utf8_lossy(&data[4..12]).trim_end().to_owned());
    pkt.stack.push("vnc".into());
}

fn decode_bgp(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while bgp_header(data) {
        let length = u16::from_be_bytes([data[16], data[17]]) as usize;
        any = true;
        field_push(pkt, "bgp.marker", "1");
        field_push(pkt, "bgp.length", length.to_string());
        field_push(pkt, "bgp.type", data[18].to_string());
        data = &data[length..];
    }
    if any && !pkt.stack.iter().any(|item| item == "bgp") { pkt.stack.push("bgp".into()); }
}

fn decode_udp_native(proto: &str, data: &[u8], pkt: &mut Pkt) {
    match proto {
        "coap" => decode_coap(data, pkt),
        "sip" => decode_sip_messages(data, pkt),
        _ => {}
    }
}

fn field_push(pkt: &mut Pkt, name: &str, value: impl Into<String>) {
    pkt.fields.entry(name.into()).or_default().push(value.into());
}

fn redis_stream_start(data: &[u8]) -> bool {
    redis_resp_start(data) || redis_inline_command(data)
}

fn redis_resp_start(data: &[u8]) -> bool { matches!(data.first(), Some(b'+' | b'-' | b':' | b'$' | b'*' | b'_' | b'#' | b',' | b'(' | b'!')) }

fn redis_inline_command(data: &[u8]) -> bool {
    let line = data.split(|byte| *byte == b'\n').next().unwrap_or(data);
    let token = line.split(|byte| byte.is_ascii_whitespace()).next().unwrap_or(&[]);
    !token.is_empty() && token.len() <= 32 && token.iter().all(u8::is_ascii_alphabetic)
}

fn decode_redis_stream(mut data: &[u8], pkt: &mut Pkt) {
    if !redis_stream_start(data) {
        return;
    }
    if !redis_resp_start(data) {
        if let Some(end) = data.windows(2).position(|w| w == b"\r\n") {
            if let Ok(line) = std::str::from_utf8(&data[..end]) {
                let mut words = line.split_ascii_whitespace();
                if let Some(command) = words.next() { field_push(pkt, "redis.command", command.to_ascii_uppercase()); }
                if let Some(argument) = words.next() { field_push(pkt, "redis.argument", argument); }
                if !pkt.stack.iter().any(|item| item == "redis") { pkt.stack.push("redis".into()); }
            }
        }
        return;
    }
    let mut any = false;
    while !data.is_empty() {
        let end = data.windows(2).position(|w| w == b"\r\n");
        let Some(end) = end else { break };
        let line = &data[..end];
        let Some((&kind, value)) = line.split_first() else { break };
        any = true;
        field_push(pkt, "redis.type", (kind as char).to_string());
        match kind {
            b'+' | b'-' => if let Ok(text) = std::str::from_utf8(value) { field_push(pkt, "redis.text", text); },
            b':' | b'$' | b'*' => if let Ok(text) = std::str::from_utf8(value) { field_push(pkt, if kind == b':' { "redis.integer" } else if kind == b'$' { "redis.bulk_length" } else { "redis.array_length" }, text); },
            _ => {}
        }
        let consumed = end + 2;
        if kind == b'$' {
            if let Ok(count) = std::str::from_utf8(value).unwrap_or("").parse::<usize>() {
                if count > 0 && data.len() >= consumed.saturating_add(count).saturating_add(2) {
                    let blob = &data[consumed..consumed + count];
                    if let Ok(text) = std::str::from_utf8(blob) {
                        if !pkt.fields.contains_key("redis.command") && text.bytes().all(|b| b.is_ascii_graphic()) { field_push(pkt, "redis.command", text); }
                    }
                    data = &data[consumed + count + 2..]; continue;
                }
                if count == 0 { data = &data[consumed..]; continue; }
            }
        } else if kind == b'*' {
            // The array header is identifiable even when subsequent bulk items are split across TCP segments.
        } else if kind == b'_' || kind == b'#' || kind == b',' || kind == b'(' || kind == b'!' {
        } else if kind != b'+' && kind != b'-' && kind != b':' { break; }
        data = &data[consumed..];
    }
    if any && !pkt.stack.iter().any(|item| item == "redis") { pkt.stack.push("redis".into()); }
}

fn mysql_packet_start(data: &[u8]) -> bool {
    if data.len() < 10 || data[3] != 0 || data[4] != 0x0a { return false; }
    let len = data[0] as usize | ((data[1] as usize) << 8) | ((data[2] as usize) << 16);
    len >= 6 && len <= data.len().saturating_sub(4) && data[5..4 + len].contains(&0)
}

fn decode_mysql_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while data.len() >= 4 {
        let len = data[0] as usize | ((data[1] as usize) << 8) | ((data[2] as usize) << 16);
        if len == 0 || len > data.len().saturating_sub(4) { break; }
        let seq = data[3]; let body = &data[4..4 + len];
        any = true;
        field_push(pkt, "mysql.packet_length", len.to_string());
        field_push(pkt, "mysql.packet_number", seq.to_string());
        if body.first() == Some(&0x0a) && body.len() >= 5 {
            field_push(pkt, "mysql.protocol_version", "10");
            if let Some(end) = body[1..].iter().position(|b| *b == 0) {
                if let Ok(version) = std::str::from_utf8(&body[1..1 + end]) { field_push(pkt, "mysql.server_version", version); }
                let thread_id_start = 2 + end;
                if let Some(thread_id_bytes) = body.get(thread_id_start..thread_id_start + 4) {
                    field_push(pkt, "mysql.thread_id", u32::from_le_bytes(thread_id_bytes.try_into().unwrap()).to_string());
                }
            }
        } else if let Some(command) = body.first() {
            field_push(pkt, "mysql.command", format!("{command:#04x}"));
        }
        data = &data[4 + len..];
    }
    if any && !pkt.stack.iter().any(|item| item == "mysql") { pkt.stack.push("mysql".into()); }
}

fn postgres_stream_start(data: &[u8]) -> bool {
    if data.len() < 8 { return false; }
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    if len >= 8 && len <= data.len() && matches!(u32::from_be_bytes(data[4..8].try_into().unwrap()), 196608 | 80877102 | 80877103 | 80877104) { return true; }
    matches!(data[0], b'Q' | b'P' | b'B' | b'D' | b'E' | b'C' | b'S' | b'X' | b'R' | b'K' | b'Z' | b'T' | b'G' | b'H' | b'W' | b'1' | b'2' | b'3' | b'n' | b's' | b't' | b'c' | b'd' | b'I') && u32::from_be_bytes(data[1..5].try_into().unwrap()) >= 4
}

fn decode_postgres_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while data.len() >= 4 {
        let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        if len < 8 || len > data.len() { break; }
        let code = u32::from_be_bytes(data[4..8].try_into().unwrap());
        if !matches!(code, 196608 | 80877102 | 80877103 | 80877104) { break; }
        any = true; field_push(pkt, "pgsql.startup_length", len.to_string()); field_push(pkt, "pgsql.startup_code", code.to_string());
        data = &data[len..];
    }
    if !any {
        while data.len() >= 5 {
            let len = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
            if len < 4 || len > data.len().saturating_sub(1) { break; }
            any = true; field_push(pkt, "pgsql.message_type", (data[0] as char).to_string()); field_push(pkt, "pgsql.message_length", len.to_string());
            data = &data[1 + len..];
        }
    }
    if any && !pkt.stack.iter().any(|item| item == "pgsql") { pkt.stack.push("pgsql".into()); }
}

fn kerberos_message(data: &[u8]) -> Option<(u8, usize)> {
    let mut body = data;
    if body.first() == Some(&0) && body.len() >= 5 {
        let len = u32::from_be_bytes(body[..4].try_into().ok()?) as usize;
        if len <= body.len().saturating_sub(4) { body = &body[4..4 + len]; }
    }
    let tag = *body.first()?;
    if !(0x6a..=0x7e).contains(&tag) { return None; }
    let (len, at) = ber_element_length(body, 1)?;
    if len == 0 || at.saturating_add(len) > body.len() { return None; }
    Some((tag - 0x60, len))
}

fn kerberos_stream_start(data: &[u8]) -> bool { kerberos_message(data).is_some() }

fn decode_kerberos_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while !data.is_empty() {
        let (body, consumed) = if data.first() == Some(&0) && data.len() >= 4 {
            let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
            if len == 0 || len > data.len().saturating_sub(4) { break; }
            (&data[4..4 + len], 4 + len)
        } else { (data, data.len()) };
        let Some((msg_type, len)) = kerberos_message(body) else { break };
        any = true; field_push(pkt, "kerberos.msg_type", msg_type.to_string()); field_push(pkt, "kerberos.pdu_length", len.to_string());
        data = &data[consumed..];
    }
    if any && !pkt.stack.iter().any(|item| item == "kerberos") { pkt.stack.push("kerberos".into()); }
}

fn rdp_connection_request(data: &[u8]) -> bool {
    data.len() >= 11 && data[0] == 3 && data[1] == 0 && u16::from_be_bytes([data[2], data[3]]) as usize <= data.len() && data[4] >= 6 && data[4] as usize + 5 <= data.len() && data[5] == 0xe0
}

fn decode_rdp_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while data.len() >= 11 {
        let total = u16::from_be_bytes([data[2], data[3]]) as usize;
        if total < 11 || total > data.len() || data[0] != 3 || data[1] != 0 || data[5] != 0xe0 || data[4] < 6 { break; }
        let tpdu = data[4] as usize;
        if 5 + tpdu > total || tpdu < 6 { break; }
        any = true;
        field_push(pkt, "rdp.tpkt.version", data[0].to_string()); field_push(pkt, "rdp.tpkt.length", total.to_string());
        field_push(pkt, "rdp.x224.type", "connection_request"); field_push(pkt, "rdp.x224.destination_reference", u16::from_be_bytes([data[6], data[7]]).to_string());
        field_push(pkt, "rdp.x224.source_reference", u16::from_be_bytes([data[8], data[9]]).to_string()); field_push(pkt, "rdp.x224.class", (data[10] & 0x0f).to_string());
        data = &data[total..];
    }
    if any && !pkt.stack.iter().any(|item| item == "rdp") { pkt.stack.push("rdp".into()); }
}

fn decode_mqtt_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while data.len() >= 2 {
        let first = data[0];
        let mut at = 1usize;
        let mut remaining = 0usize;
        let mut multiplier = 1usize;
        let mut complete = false;
        for _ in 0..4 {
            let Some(byte) = data.get(at).copied() else { break };
            at += 1;
            remaining = remaining.saturating_add(((byte & 0x7f) as usize).saturating_mul(multiplier));
            if byte & 0x80 == 0 { complete = true; break; }
            multiplier = multiplier.saturating_mul(128);
        }
        if !complete || remaining > data.len().saturating_sub(at) { break; }
        let body = &data[at..at + remaining];
        let kind = first >> 4;
        if !(1..=14).contains(&kind) { break; }
        any = true;
        field_push(pkt, "mqtt.msgtype", kind.to_string());
        field_push(pkt, "mqtt.dup", (first & 8 != 0).to_string());
        field_push(pkt, "mqtt.qos", ((first >> 1) & 3).to_string());
        field_push(pkt, "mqtt.retain", (first & 1 != 0).to_string());
        field_push(pkt, "mqtt.len", remaining.to_string());
        if kind == 1 && body.len() >= 10 {
            let plen = u16::from_be_bytes([body[0], body[1]]) as usize;
            if body.len() >= 2 + plen + 4 {
                if let Ok(name) = std::str::from_utf8(&body[2..2 + plen]) { field_push(pkt, "mqtt.proto_name", name); }
                field_push(pkt, "mqtt.proto_level", body[2 + plen].to_string());
                let mut pos = 2 + plen + 4;
                if pos + 2 <= body.len() { let len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize; pos += 2; if pos + len <= body.len() { if let Ok(id) = std::str::from_utf8(&body[pos..pos + len]) { field_push(pkt, "mqtt.clientid", id); } } }
            }
        } else if kind == 3 && body.len() >= 2 {
            let len = u16::from_be_bytes([body[0], body[1]]) as usize;
            if body.len() >= 2 + len { if let Ok(topic) = std::str::from_utf8(&body[2..2 + len]) { field_push(pkt, "mqtt.topic", topic); } }
        }
        data = &data[at + remaining..];
    }
    if any && !pkt.stack.iter().any(|item| item == "mqtt") { pkt.stack.push("mqtt".into()); }
}

fn ber_element_length(data: &[u8], at: usize) -> Option<(usize, usize)> {
    let first = *data.get(at)?;
    if first & 0x80 == 0 { return Some((first as usize, at + 1)); }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || data.len() < at + 1 + count { return None; }
    let mut value = 0usize;
    for byte in &data[at + 1..at + 1 + count] { value = value.checked_mul(256)?.checked_add(*byte as usize)?; }
    Some((value, at + 1 + count))
}

fn decode_ldap_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while data.len() >= 2 && data[0] == 0x30 {
        let Some((len, body_at)) = ber_element_length(data, 1) else { break };
        if len > data.len().saturating_sub(body_at) || len == 0 { break; }
        let body = &data[body_at..body_at + len];
        if body.len() < 4 || body[0] != 0x02 { break; }
        let Some((id_len, id_at)) = ber_element_length(body, 1) else { break };
        if id_len == 0 || id_len > 4 || id_at + id_len >= body.len() { break; }
        let mut message_id = 0u32;
        for b in &body[id_at..id_at + id_len] { message_id = (message_id << 8) | *b as u32; }
        let tag = body[id_at + id_len];
        any = true;
        field_push(pkt, "ldap.message_id", message_id.to_string());
        field_push(pkt, "ldap.op", format!("{:#04x}", tag));
        if tag == 0x60 {
            let op_at = id_at + id_len;
            if let Some((op_len, op_body_at)) = ber_element_length(body, op_at + 1) {
                if op_body_at + op_len <= body.len() {
                    let op = &body[op_body_at..op_body_at + op_len];
                    if op.first() == Some(&0x02) {
                        if let Some((vlen, vat)) = ber_element_length(op, 1) { if vlen > 0 && vat + vlen <= op.len() { field_push(pkt, "ldap.bind.version", op[vat..vat + vlen].iter().fold(0u32, |v, b| (v << 8) | *b as u32).to_string()); } }
                    }
                }
            }
        }
        data = &data[body_at + len..];
    }
    if any && !pkt.stack.iter().any(|item| item == "ldap") { pkt.stack.push("ldap".into()); }
}

fn decode_sip_messages(data: &[u8], pkt: &mut Pkt) {
    let mut rest = data;
    let mut any = false;
    while let Some(end) = rest.windows(4).position(|window| window == b"\r\n\r\n") {
        let header = &rest[..end];
        let Ok(text) = std::str::from_utf8(header) else { break };
        let mut lines = text.split("\r\n");
        let start = lines.next().unwrap_or("");
        if !start.starts_with("SIP/2.0 ") && !looks_sip(start.as_bytes()) { break; }
        any = true;
        if let Some(restline) = start.strip_prefix("SIP/2.0 ") {
            let mut parts = restline.splitn(2, ' ');
            if let Some(code) = parts.next() { field_push(pkt, "sip.Status-Code", code); }
            field_push(pkt, "sip.version", "SIP/2.0");
        } else {
            let mut parts = start.splitn(3, ' ');
            if let Some(method) = parts.next() { field_push(pkt, "sip.Method", method); }
            if let Some(uri) = parts.next() { field_push(pkt, "sip.Request-URI", uri); }
            if let Some(version) = parts.next() { field_push(pkt, "sip.version", version); }
        }
        let mut content_len = 0usize;
        for line in lines {
            if let Some((key, value)) = line.split_once(':') {
                let value = value.trim();
                match key.to_ascii_lowercase().as_str() {
                    "call-id" | "i" => field_push(pkt, "sip.Call-ID", value),
                    "cseq" => field_push(pkt, "sip.CSeq", value),
                    "from" | "f" => field_push(pkt, "sip.from", value),
                    "to" | "t" => field_push(pkt, "sip.to", value),
                    "via" | "v" => field_push(pkt, "sip.via", value),
                    "content-type" => field_push(pkt, "sip.Content-Type", value),
                    "content-length" | "l" => content_len = value.parse::<usize>().unwrap_or(0),
                    _ => {}
                }
            }
        }
        let total = end.saturating_add(4).saturating_add(content_len);
        if rest.len() < total { break; }
        rest = &rest[total..];
    }
    if any && !pkt.stack.iter().any(|item| item == "sip") { pkt.stack.push("sip".into()); }
}

fn decode_coap(data: &[u8], pkt: &mut Pkt) {
    if !coap_header(data) { return; }
    let token_len = (data[0] & 0x0f) as usize;
    if data.len() < 4 + token_len { return; }
    field_push(pkt, "coap.version", (data[0] >> 6).to_string());
    field_push(pkt, "coap.type", ((data[0] >> 4) & 3).to_string());
    field_push(pkt, "coap.token_length", token_len.to_string());
    field_push(pkt, "coap.code", format!("{}.{:02}", data[1] >> 5, data[1] & 0x1f));
    field_push(pkt, "coap.message_id", u16::from_be_bytes([data[2], data[3]]).to_string());
    if token_len > 0 { field_push(pkt, "coap.token", tls_keylog::hex(&data[4..4 + token_len])); }
    if let Some(marker) = data[4 + token_len..].iter().position(|byte| *byte == 0xff) { if marker + 5 + token_len <= data.len() { field_push(pkt, "coap.payload", tls_keylog::hex(&data[5 + token_len + marker..])); } }
    if !pkt.stack.iter().any(|item| item == "coap") { pkt.stack.push("coap".into()); }
}

fn decode_modbus_stream(mut data: &[u8], pkt: &mut Pkt) {
    let mut any = false;
    while data.len() >= 7 {
        let len = u16::from_be_bytes([data[4], data[5]]) as usize;
        if data[2] != 0 || data[3] != 0 || !(2..=254).contains(&len) || data.len() < 6 + len { break; }
        let pdu = &data[7..6 + len];
        if pdu.is_empty() { break; }
        any = true;
        field_push(pkt, "mbtcp.trans_id", u16::from_be_bytes([data[0], data[1]]).to_string());
        field_push(pkt, "mbtcp.proto_id", "0");
        field_push(pkt, "mbtcp.len", len.to_string());
        field_push(pkt, "mbtcp.unit_id", data[6].to_string());
        field_push(pkt, "mbtcp.func_code", format!("{:#04x}", pdu[0]));
        if pdu[0] & 0x80 != 0 && pdu.len() > 1 { field_push(pkt, "mbtcp.exception_code", pdu[1].to_string()); }
        data = &data[6 + len..];
    }
    if any && !pkt.stack.iter().any(|item| item == "mbtcp") { pkt.stack.push("mbtcp".into()); }
}

fn decode_one(pkt: &mut Pkt, keylog: &str, decode: &[DecodeAs], gaps: &mut Vec<String>, history: &mut QuicPnHistory, started: Clock, limits: &Limits, account: &mut Account) -> Result<(), String> {
    check_budget(started, limits)?;
    if pkt.payload.is_empty() { return Ok(()); }
    let forced = forced_proto(decode, pkt.tcp, Some(pkt));
    if pkt.udp && (pkt.sport == Some(67) || pkt.sport == Some(68) || pkt.dport == Some(67) || pkt.dport == Some(68)) {
        decode_dhcp(&pkt.payload.clone(), pkt);
        return Ok(());
    }
    if pkt.udp && (pkt.sport == Some(123) || pkt.dport == Some(123)) { decode_ntp(&pkt.payload.clone(), pkt); return Ok(()); }
    if pkt.udp && (matches!(pkt.sport, Some(161 | 162)) || matches!(pkt.dport, Some(161 | 162))) { decode_snmp(&pkt.payload.clone(), pkt); return Ok(()); }
    if pkt.udp && (forced.as_deref() == Some("dns") || pkt.sport == Some(53) || pkt.dport == Some(53)) {
        decode_dns(&pkt.payload.clone(), pkt, gaps, started, limits)?;
        return Ok(());
    }
    if pkt.udp {
        if let Some(receipt) = udp_identity(pkt) {
            let proto = receipt.protocol;
            receipt.record(pkt);
            decode_udp_native(proto, &pkt.payload.clone(), pkt);
            return Ok(());
        }
    }
    if pkt.udp && (forced.as_deref() == Some("quic") || pkt.payload.first().copied().unwrap_or(0) & 0x80 != 0 || pkt.payload.first().copied().unwrap_or(0) & 0xc0 == 0x40) {
        let from_client = pkt.sport.unwrap_or(0) > pkt.dport.unwrap_or(0);
        return decode_quic(&pkt.payload.clone(), from_client, pkt, gaps, keylog, history, started, limits);
    }
    if pkt.tcp && packet_is_dns(pkt, decode) {
        let payload = pkt.payload.clone();
        return decode_dns_stream(&payload, pkt, gaps, started, limits);
    }
    if pkt.tcp {
        let payload = pkt.payload.clone();
        if let Some(receipt) = tcp_identity(pkt, &payload, &[]) {
            let proto = receipt.protocol;
            receipt.record(pkt);
            let server = pkt.sport.is_some_and(|port| matches!(port, 5222 | 5269 | 1080 | 119 | 873));
            decode_tcp_native_direction(proto, &payload, pkt, server);
            return Ok(());
        }
        if let Some(proto) = tcp_app_protocol(pkt, &payload, &[]) { decode_tcp_application(proto, &payload, pkt); return Ok(()); }
        if payload.starts_with(b"SSH-") { decode_ssh(&payload, pkt); return Ok(()); }
        if let Some(bytes) = smb_payload(&payload) { decode_smb(bytes, pkt); return Ok(()); }
        if looks_smtp(&payload) { decode_smtp(&payload, pkt); return Ok(()); }
        if looks_client(&payload) || forced.as_deref() == Some("tls") {
            let recovered = tls_keylog::recover_tls(&payload, b"", keylog);
            push_names(pkt, "tls.handshake.extensions_server_name", &recovered.sni);
            if !recovered.sni.is_empty() { pkt.stack.push("tls".into()); }
            if recovered.decrypted_records == 0 && keylog.is_empty() { gaps.push("TLS records stayed sealed because no key log was supplied.".into()); }
            gaps.extend(recovered.limitations);
        } else {
            let mut table = new_hpack();
            decode_http_bytes(&payload, false, false, pkt, gaps, account, started, limits, &mut table, &[])?;
        }
    }
    Ok(())
}

fn forced_proto(decode: &[DecodeAs], tcp: bool, pkt: Option<&Pkt>) -> Option<String> {
    let Some(pkt) = pkt else { return None };
    for rule in decode {
        if rule.tcp != tcp { continue; }
        if pkt.sport == Some(rule.port) || pkt.dport == Some(rule.port) { return Some(rule.proto.clone()); }
    }
    None
}

fn packet_is_dns(pkt: &Pkt, decode: &[DecodeAs]) -> bool {
    forced_proto(decode, pkt.tcp, Some(pkt)).as_deref() == Some("dns") || pkt.sport == Some(53) || pkt.dport == Some(53)
}

fn flow_is_dns(packets: &[Pkt], index: Option<usize>, decode: &[DecodeAs]) -> bool {
    index.and_then(|index| packets.get(index)).is_some_and(|pkt| packet_is_dns(pkt, decode))
}

fn decode_dns_stream(data: &[u8], pkt: &mut Pkt, gaps: &mut Vec<String>, started: Clock, limits: &Limits) -> Result<(), String> {
    if data.is_empty() { return Ok(()); }
    let mut rest = data;
    let mut messages = 0u32;
    let mut trailing = false;
    while !rest.is_empty() {
        messages = messages.saturating_add(1);
        if messages % 32 == 0 { check_budget(started, limits)?; }
        if messages > 4096 {
            gaps.push(format!("Packet {} DNS messages were limited.", pkt.number));
            trailing = true;
            break;
        }
        if rest.len() < 2 {
            trailing = true;
            break;
        }
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if len < 12 || rest.len() < len.saturating_add(2) {
            trailing = true;
            break;
        }
        decode_dns(&rest[2..2 + len], pkt, gaps, started, limits)?;
        rest = &rest[2 + len..];
    }
    if trailing {
        gaps.push(format!("Packet {} DNS-over-TCP message is truncated.", pkt.number));
    }
    Ok(())
}

fn emit_http2(data: &[u8], tls: bool, pkt: &mut Pkt, gaps: &mut Vec<String>, account: &mut Account, started: Clock, limits: &Limits, table: &mut Hpack) -> Result<(), String> {
    match http2_header_blocks(data, table, account, started, limits) {
        Ok(blocks) => {
            if !blocks.is_empty() && !pkt.stack.iter().any(|item| item == "http2") { pkt.stack.push("http2".into()); }
            for block in blocks {
                apply_headers(pkt, &block, tls, account, started, limits)?;
            }
        }
        Err(error) if budget_failure(&error) => return Err(error),
        Err(error) => gaps.push(format!("Packet {} HTTP/2 headers were not decoded: {error}", pkt.number)),
    }
    Ok(())
}

fn decode_http_bytes(payload: &[u8], tls: bool, raw_http2: bool, pkt: &mut Pkt, gaps: &mut Vec<String>, account: &mut Account, started: Clock, limits: &Limits, table: &mut Hpack, request_methods: &[String]) -> Result<Vec<String>, String> {
    if payload.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        emit_http2(&payload[24..], true, pkt, gaps, account, started, limits, table)?;
        return Ok(Vec::new());
    }
    if raw_http2 {
        emit_http2(payload, true, pkt, gaps, account, started, limits, table)?;
        return Ok(Vec::new());
    }
    if !looks_http(payload) { return Ok(Vec::new()); }
    match http1_messages(payload, request_methods, account, started, limits) {
        Ok((messages, trailing)) => {
            if messages.is_empty() && trailing {
                gaps.push(format!("Packet {} HTTP/1 header is truncated.", pkt.number));
                return Ok(Vec::new());
            }
            if !messages.is_empty() && !pkt.stack.iter().any(|item| item == "http") { pkt.stack.push("http".into()); }
            let mut seen = Vec::new();
            for (message, _) in messages {
                if let Some(method) = message.method.clone() { seen.push(method); }
                emit_http1_message(message, tls, pkt, account, started, limits)?;
            }
            if trailing { gaps.push(format!("Packet {} HTTP/1 message is truncated.", pkt.number)); }
            Ok(seen)
        }
        Err(error) if budget_failure(&error) => Err(error),
        Err(error) => {
            gaps.push(format!("Packet {} {error}", pkt.number));
            Ok(Vec::new())
        }
    }
}

struct HttpMsg { method: Option<String>, target: Option<String>, host: Option<String>, content_length: Option<usize>, chunked: bool, status_version: Option<String>, status_code: Option<String>, status_phrase: Option<String> }

fn is_http_tchar(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

fn looks_http_request(payload: &[u8]) -> bool {
    let mut index = 0usize;
    if payload.is_empty() || !is_http_tchar(payload[0]) { return false; }
    while index < payload.len() && is_http_tchar(payload[index]) { index += 1; }
    if index >= payload.len() || payload[index] != b' ' { return false; }
    index += 1;
    let target = index;
    while index < payload.len() && payload[index] != b' ' && payload[index] != b'\r' && payload[index] != b'\n' { index += 1; }
    if index == target || index >= payload.len() || payload[index] != b' ' { return false; }
    index += 1;
    index + 8 <= payload.len() && &payload[index..index + 7] == b"HTTP/1." && payload[index + 7].is_ascii_digit()
}

fn looks_http_response(payload: &[u8]) -> bool { payload.starts_with(b"HTTP/1.") }

fn looks_http2_preface(payload: &[u8]) -> bool { payload.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") }

fn looks_http(payload: &[u8]) -> bool { looks_http_request(payload) || looks_http_response(payload) }

fn interim_response(message: &HttpMsg) -> bool {
    let Some(code) = message.status_code.as_deref() else { return false };
    let bytes = code.as_bytes();
    bytes.len() == 3 && bytes[0] == b'1' && bytes.iter().all(|byte| byte.is_ascii_digit())
}

fn emit_http1_message(message: HttpMsg, tls: bool, pkt: &mut Pkt, account: &mut Account, started: Clock, limits: &Limits) -> Result<(), String> {
    if let Some(code) = &message.status_code {
        account.charge(code.len() as u64)?;
        pkt.fields.entry("http.response.code".into()).or_default().push(code.clone());
        if let Some(version) = &message.status_version {
            account.charge(version.len() as u64)?;
            pkt.fields.entry("http.response.version".into()).or_default().push(version.clone());
        }
        if let Some(phrase) = &message.status_phrase {
            account.charge(phrase.len() as u64)?;
            pkt.fields.entry("http.response.phrase".into()).or_default().push(phrase.clone());
        }
        let phrase = message.status_phrase.clone().unwrap_or_default();
        let line = match &message.status_version {
            Some(version) if phrase.is_empty() => format!("{version} {code}"),
            Some(version) => format!("{version} {code} {phrase}"),
            None => code.clone(),
        };
        account.charge(line.len() as u64)?;
        pkt.fields.entry("http.response.line".into()).or_default().push(line);
    }
    if let Some(method) = message.method { pkt.fields.entry("http.request.method".into()).or_default().push(method.clone()); }
    if let Some(target) = message.target {
        let (target_shown, _) = if target.contains("://") { redact_uri(&target, started, limits, account)? } else { redact_query_values(&target, started, limits, account)? };
        pkt.fields.entry("http.request.uri".into()).or_default().push(target_shown);
        let host = message.host.clone().unwrap_or_default();
        let (host_shown, _) = redact_authority(&host);
        if message.host.is_some() { pkt.fields.entry("http.host".into()).or_default().push(host_shown); }
        let full = if target.starts_with('/') && !host.is_empty() {
            format!("{}://{host}{target}", if tls { "https" } else { "http" })
        } else { target };
        let (full_shown, full_redacted) = redact_uri(&full, started, limits, account)?;
        pkt.uri_redacted.push(full_redacted);
        pkt.fields.entry("http.request.full_uri".into()).or_default().push(full_shown);
    }
    Ok(())
}

fn decode_http1_stream(payload: &[u8], stream_start: u32, indexes: &[usize], fallback: Option<usize>, packets: &mut [Pkt], tls: bool, gaps: &mut Vec<String>, account: &mut Account, started: Clock, limits: &Limits, request_methods: &[String]) -> Result<Vec<String>, String> {
    let anchor = completing_index(packets, indexes, stream_start, payload.len()).or(fallback);
    let number = |packets: &[Pkt], index: Option<usize>| index.map(|at| packets[at].number).unwrap_or(0);
    match http1_messages(payload, request_methods, account, started, limits) {
        Ok((messages, trailing)) => {
            if messages.is_empty() && trailing {
                gaps.push(format!("Packet {} HTTP/1 header is truncated.", number(packets, anchor)));
                return Ok(Vec::new());
            }
            let mut seen = Vec::new();
            for (message, end) in messages {
                if let Some(method) = message.method.clone() { seen.push(method); }
                let len = if end == 0 { payload.len() } else { end };
                let index = completing_index(packets, indexes, stream_start, len).or(anchor);
                let Some(index) = index else { continue };
                if !packets[index].stack.iter().any(|item| item == "http") { packets[index].stack.push("http".into()); }
                emit_http1_message(message, tls, &mut packets[index], account, started, limits)?;
            }
            if trailing { gaps.push(format!("Packet {} HTTP/1 message is truncated.", number(packets, anchor))); }
            Ok(seen)
        }
        Err(error) if budget_failure(&error) => Err(error),
        Err(error) => {
            gaps.push(format!("Packet {} {error}", number(packets, anchor)));
            Ok(Vec::new())
        }
    }
}

fn http1_messages(payload: &[u8], request_methods: &[String], account: &mut Account, started: Clock, limits: &Limits) -> Result<(Vec<(HttpMsg, usize)>, bool), String> {
    let mut rest = payload;
    let mut out = Vec::new();
    let mut steps = 0u32;
    let mut next_request = 0usize;
    while !rest.is_empty() {
        steps = steps.saturating_add(1);
        if steps % 16 == 0 { check_budget(started, limits)?; }
        if steps > 1024 { return Ok((out, true)); }
        if !looks_http(rest) {
            let trailing = !out.is_empty();
            return Ok((out, trailing));
        }
        let Some(split) = find_slice(rest, b"\r\n\r\n", started, limits)? else {
            return if out.is_empty() { Err("HTTP/1 header is truncated.".into()) } else { Ok((out, true)) };
        };
        let head = &rest[..split];
        let text = std::str::from_utf8(head).map_err(|_| "HTTP/1 header is not UTF-8.".to_string())?;
        let message = http1_head(text, started, limits)?;
        account.charge(message.method.as_ref().map_or(0, String::len) as u64)?;
        account.charge(message.target.as_ref().map_or(0, String::len) as u64)?;
        account.charge(message.host.as_ref().map_or(0, String::len) as u64)?;
        account.charge(message.status_version.as_ref().map_or(0, String::len) as u64)?;
        account.charge(message.status_code.as_ref().map_or(0, String::len) as u64)?;
        account.charge(message.status_phrase.as_ref().map_or(0, String::len) as u64)?;
        let mut body = &rest[split + 4..];
        let request = message.method.is_some();
        let head_response = if !request && message.status_code.is_some() && !interim_response(&message) {
            let head = request_methods.get(next_request).map(String::as_str) == Some("HEAD");
            next_request = next_request.saturating_add(1);
            head
        } else {
            false
        };
        let no_content = !request && (interim_response(&message) || message.status_code.as_deref() == Some("204") || message.status_code.as_deref() == Some("304") || head_response);
        let mut truncated = false;
        if !no_content {
            if message.chunked {
                match consume_chunks(body, started, limits)? {
                    Some(used) => body = &body[used..],
                    None => truncated = true,
                }
            } else if let Some(len) = message.content_length {
                if body.len() < len {
                    truncated = true;
                } else {
                    body = &body[len..];
                }
            } else if !request {
                out.push((message, payload.len()));
                return Ok((out, false));
            }
        }
        if truncated {
            out.push((message, payload.len()));
            return Ok((out, true));
        }
        let advanced = body.len() < rest.len();
        let end = payload.len() - body.len();
        out.push((message, end));
        if body.is_empty() || !looks_http(body) { return Ok((out, false)); }
        if !advanced { return Ok((out, true)); }
        rest = body;
    }
    Ok((out, false))
}

fn http1_head(head: &str, started: Clock, limits: &Limits) -> Result<HttpMsg, String> {
    let mut lines = head.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().map(|v| v.to_string());
    let target = parts.next().map(|v| v.to_string());
    let mut host = None;
    let mut content_length = None;
    let mut chunked = false;
    let mut saw_length = false;
    for (step, line) in lines.enumerate() {
        if step % 32 == 0 { check_budget(started, limits)?; }
        let Some((name, value)) = line.split_once(':') else { continue };
        let folded = name.trim();
        if folded.eq_ignore_ascii_case("host") { host = Some(value.trim().to_string()); }
        if folded.eq_ignore_ascii_case("transfer-encoding") && value.split(',').any(|item| item.trim().eq_ignore_ascii_case("chunked")) {
            chunked = true;
        }
        if folded.eq_ignore_ascii_case("content-length") {
            let Some(parsed) = value.trim().parse::<u64>().ok().and_then(|len| usize::try_from(len).ok()) else {
                return Err("HTTP/1 content-length is not a length.".into());
            };
            if saw_length && content_length != Some(parsed) {
                return Err("HTTP/1 content-length values disagree.".into());
            }
            saw_length = true;
            content_length = Some(parsed);
        }
    }
    if method.as_deref() == Some("HTTP/1.1") || method.as_deref() == Some("HTTP/1.0") {
        let mut words = request.split_whitespace().skip(2);
        let phrase = words.next().map(|first| {
            let mut text = first.to_string();
            for word in words {
                text.push(' ');
                text.push_str(word);
            }
            text
        });
        return Ok(HttpMsg { method: None, target: None, host: None, content_length, chunked, status_version: method, status_code: target, status_phrase: phrase });
    }
    Ok(HttpMsg { method, target, host, content_length, chunked, status_version: None, status_code: None, status_phrase: None })
}

fn find_slice(hay: &[u8], needle: &[u8], started: Clock, limits: &Limits) -> Result<Option<usize>, String> {
    if needle.is_empty() || hay.len() < needle.len() { return Ok(None); }
    let last = hay.len() - needle.len();
    let mut index = 0usize;
    while index <= last {
        if index % 4096 == 0 { check_budget(started, limits)?; }
        if &hay[index..index + needle.len()] == needle { return Ok(Some(index)); }
        index += 1;
    }
    Ok(None)
}

fn consume_chunks(data: &[u8], started: Clock, limits: &Limits) -> Result<Option<usize>, String> {
    let mut at = 0usize;
    let mut steps = 0u32;
    loop {
        steps = steps.saturating_add(1);
        if steps % 32 == 0 { check_budget(started, limits)?; }
        if steps > 100_000 { return Ok(None); }
        let Some(mark) = find_slice(&data[at..], b"\r\n", started, limits)? else { return Ok(None); };
        let line = &data[at..at + mark];
        let size_text = line.split(|&byte| byte == b';').next().unwrap_or(line);
        let Some(size) = parse_hex_len(size_text) else { return Ok(None); };
        at = at.saturating_add(mark).saturating_add(2);
        if size == 0 {
            if data[at..].starts_with(b"\r\n") { return Ok(Some(at.saturating_add(2))); }
            let Some(end) = find_slice(&data[at..], b"\r\n\r\n", started, limits)? else { return Ok(None); };
            return Ok(Some(at.saturating_add(end).saturating_add(4)));
        }
        let Some(next) = at.checked_add(size).and_then(|value| value.checked_add(2)) else { return Ok(None); };
        if next > data.len() || &data[next - 2..next] != b"\r\n" { return Ok(None); }
        at = next;
    }
}

fn parse_hex_len(text: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(text).ok()?.trim();
    if text.is_empty() || text.len() > 16 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) { return None; }
    usize::try_from(u64::from_str_radix(text, 16).ok()?).ok()
}

fn http2_header_blocks(mut data: &[u8], table: &mut Hpack, account: &mut Account, started: Clock, limits: &Limits) -> Result<Vec<Vec<(String, String)>>, String> {
    let mut blocks = Vec::new();
    let mut block = Vec::new();
    let mut open = false;
    while data.len() >= 9 {
        check_budget(started, limits)?;
        let len = u24(&data[..3]);
        let kind = data[3];
        let flags = data[4];
        let Some(frame_end) = len.checked_add(9) else { return Err("HTTP/2 frame is too large.".into()); };
        if frame_end > data.len() { return Err("HTTP/2 frame is truncated.".into()); }
        let mut body = &data[9..frame_end];
        data = &data[frame_end..];
        if kind == 9 && (flags & 0x08 != 0 || flags & 0x20 != 0) {
            return Err("HTTP/2 continuation flags are not valid.".into());
        }
        if flags & 0x08 != 0 {
            if body.is_empty() { return Err("HTTP/2 padding is truncated.".into()); }
            let pad = body[0] as usize;
            if pad.saturating_add(1) > body.len() { return Err("HTTP/2 padding is truncated.".into()); }
            body = &body[1..body.len() - pad];
        }
        if kind == 1 && flags & 0x20 != 0 {
            if body.len() < 5 { return Err("HTTP/2 priority is truncated.".into()); }
            body = &body[5..];
        }
        if kind == 1 {
            if open { return Err("HTTP/2 header block is incomplete.".into()); }
            account.charge(body.len() as u64)?;
            block.extend_from_slice(body);
            if flags & 0x04 != 0 {
                blocks.push(decode_hpack(&block, table, account, started, limits)?);
                block.clear();
                open = false;
            } else {
                open = true;
            }
        } else if kind == 9 {
            if !open { return Err("HTTP/2 continuation is outside a header block.".into()); }
            account.charge(body.len() as u64)?;
            block.extend_from_slice(body);
            if flags & 0x04 != 0 {
                blocks.push(decode_hpack(&block, table, account, started, limits)?);
                block.clear();
                open = false;
            }
        } else if open {
            return Err("HTTP/2 header block is incomplete.".into());
        }
    }
    if !data.is_empty() { return Err("HTTP/2 frame is truncated.".into()); }
    if open { return Err("HTTP/2 header block is incomplete.".into()); }
    Ok(blocks)
}

fn apply_headers(pkt: &mut Pkt, headers: &[(String, String)], tls: bool, account: &mut Account, started: Clock, limits: &Limits) -> Result<(), String> {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut scheme = None;
    for (step, (name, value)) in headers.iter().enumerate() {
        if step % 32 == 0 { check_budget(started, limits)?; }
        let (shown_value, _) = redact_header_value(name, value, started, limits, account)?;
        account.charge((name.len().saturating_add(shown_value.len()).saturating_add(2)) as u64)?;
        pkt.fields.entry("http2.header".into()).or_default().push(format!("{name}: {shown_value}"));
        match name.as_str() {
            ":method" => method = Some(value.clone()),
            ":path" => path = Some(shown_value),
            ":authority" => authority = Some(shown_value),
            ":scheme" => scheme = Some(value.clone()),
            "host" => {
                account.charge(shown_value.len() as u64)?;
                pkt.fields.entry("http.host".into()).or_default().push(shown_value);
            }
            _ => {}
        }
    }
    if let Some(method) = method {
        account.charge(method.len() as u64)?;
        pkt.fields.entry("http.request.method".into()).or_default().push(method);
    }
    if let Some(path) = path {
        let (path_shown, _) = if path.contains("://") { redact_uri(&path, started, limits, account)? } else { redact_query_values(&path, started, limits, account)? };
        account.charge(path_shown.len() as u64)?;
        pkt.fields.entry("http.request.uri".into()).or_default().push(path_shown);
        let scheme = scheme.unwrap_or_else(|| if tls { "https".into() } else { "http".into() });
        let full = if let Some(authority) = &authority { format!("{scheme}://{authority}{path}") } else { path };
        let (full_shown, _) = redact_uri(&full, started, limits, account)?;
        account.charge(full_shown.len() as u64)?;
        pkt.fields.entry("http.request.full_uri".into()).or_default().push(full_shown);
    }
    if let Some(authority) = authority {
        account.charge(authority.len() as u64)?;
        pkt.fields.entry("http.host".into()).or_default().push(authority);
    }
    Ok(())
}

fn decode_dns(data: &[u8], pkt: &mut Pkt, gaps: &mut Vec<String>, started: Clock, limits: &Limits) -> Result<(), String> {
    if data.len() < 12 {
        gaps.push(format!("Packet {} DNS header is short.", pkt.number));
        return Ok(());
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut i = 12;
    let mut questions = Vec::new();
    for step in 0..qd {
        if step % 32 == 0 { check_budget(started, limits)?; }
        let (name, wire, next) = match dns_name(data, i) {
            Ok(row) => row,
            Err(error) => {
                gaps.push(format!("Packet {} DNS name was not decoded: {error}", pkt.number));
                return Ok(());
            }
        };
        i = next;
        if i + 4 > data.len() {
            gaps.push(format!("Packet {} DNS question is truncated.", pkt.number));
            return Ok(());
        }
        let qtype = u16::from_be_bytes([data[i], data[i + 1]]);
        let qclass = u16::from_be_bytes([data[i + 2], data[i + 3]]);
        i += 4;
        questions.push((name, wire, qtype, qclass));
    }
    let mut answers = Vec::new();
    let mut unattributed = Vec::new();
    for step in 0..an {
        if step % 32 == 0 { check_budget(started, limits)?; }
        let next = match dns_name(data, i) {
            Ok((_, _, next)) => next,
            Err(error) => {
                gaps.push(format!("Packet {} DNS answer was not decoded: {error}", pkt.number));
                break;
            }
        };
        i = next;
        if i + 10 > data.len() {
            gaps.push(format!("Packet {} DNS answer is truncated.", pkt.number));
            break;
        }
        let kind = u16::from_be_bytes([data[i], data[i + 1]]);
        let rdlen = u16::from_be_bytes([data[i + 8], data[i + 9]]) as usize;
        i += 10;
        if i + rdlen > data.len() {
            gaps.push(format!("Packet {} DNS answer is truncated.", pkt.number));
            break;
        }
        let rdata = &data[i..i + rdlen];
        i += rdlen;
        let addr = match kind {
            1 if rdata.len() == 4 => Some(ipv4_text(rdata)),
            28 if rdata.len() == 16 => Some(ipv6_text(rdata)),
            _ => None,
        };
        if let Some(addr) = addr {
            if questions.is_empty() { unattributed.push(addr); } else { answers.push(addr); }
        }
    }
    if questions.is_empty() && answers.is_empty() && unattributed.is_empty() { return Ok(()); }
    pkt.stack.push("dns".into());
    if questions.len() == 1 {
        let (name, labels, qtype, qclass) = &questions[0];
        let prior = pkt.fields.get("dns.qry.name").map(|names| names.len()).unwrap_or(0);
        pkt.fields.entry("dns.qry.name".into()).or_default().push(name.clone());
        pkt.fields.entry("dns.qry.type".into()).or_default().push(qtype.to_string());
        pkt.fields.entry("dns.qry.class".into()).or_default().push(format!("{qclass:#06x}"));
        if prior == 0 {
            if !labels.is_empty() && !pkt.fields.contains_key("dns.labels") { pkt.fields.insert("dns.labels".into(), labels.clone()); }
            if pkt.fields.contains_key("dns.qry.labels") {
                pkt.fields.entry("dns.qry.labels".into()).or_default().push(DNS_LABELS_UNGROUPED.into());
            }
        } else {
            let shared = pkt.fields.get("dns.labels").cloned().unwrap_or_default();
            let group = labels.join(",");
            let grouped = pkt.fields.entry("dns.qry.labels".into()).or_default();
            if grouped.is_empty() {
                let first = if shared.is_empty() { DNS_LABELS_UNGROUPED.to_string() } else { shared.join(",") };
                grouped.push(first);
                while grouped.len() < prior { grouped.push(DNS_LABELS_UNGROUPED.into()); }
            } else {
                while grouped.len() < prior { grouped.push(DNS_LABELS_UNGROUPED.into()); }
            }
            grouped.push(group);
        }
    } else {
        let prior = pkt.fields.get("dns.qry.name").map(|names| names.len()).unwrap_or(0);
        {
            let grouped = pkt.fields.entry("dns.qry.labels".into()).or_default();
            while grouped.len() < prior { grouped.push(DNS_LABELS_UNGROUPED.into()); }
        }
        for (name, labels, qtype, qclass) in &questions {
            pkt.fields.entry("dns.qry.name".into()).or_default().push(name.clone());
            pkt.fields.entry("dns.qry.type".into()).or_default().push(qtype.to_string());
            pkt.fields.entry("dns.qry.class".into()).or_default().push(format!("{qclass:#06x}"));
            pkt.fields.entry("dns.qry.labels".into()).or_default().push(labels.join(","));
        }
    }
    if !answers.is_empty() { pkt.fields.entry("dns.answer".into()).or_default().extend(answers.iter().cloned()); }
    for addr in &answers {
        if addr.contains(':') { pkt.fields.entry("dns.aaaa".into()).or_default().push(addr.clone()); }
        else { pkt.fields.entry("dns.a".into()).or_default().push(addr.clone()); }
    }
    if !unattributed.is_empty() { pkt.fields.entry("dns.unattributed".into()).or_default().extend(unattributed); }
    Ok(())
}

fn dns_name(data: &[u8], mut at: usize) -> Result<(String, Vec<String>, usize), String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = at;
    let mut seen = Vec::new();
    for _ in 0..128 {
        if at >= data.len() { return Err("DNS name is truncated.".into()); }
        let len = data[at];
        if len == 0 {
            if !jumped { end = at + 1; }
            return Ok((labels.join("."), labels_hex(&labels), end));
        }
        if len & 0xc0 == 0xc0 {
            if at + 1 >= data.len() { return Err("DNS compression pointer is truncated.".into()); }
            let ptr = (((len & 0x3f) as usize) << 8) | data[at + 1] as usize;
            if ptr >= data.len() { return Err("DNS compression pointer is outside the message.".into()); }
            if seen.contains(&ptr) { return Err("DNS compression pointer loop.".into()); }
            seen.push(ptr);
            if !jumped { end = at + 2; }
            jumped = true;
            at = ptr;
            continue;
        }
        if len & 0xc0 != 0 { return Err("DNS name uses a reserved label length.".into()); }
        at += 1;
        if at + len as usize > data.len() { return Err("DNS label is truncated.".into()); }
        let label = data[at..at + len as usize].to_vec();
        let text = String::from_utf8(label).map_err(|_| "DNS label is not UTF-8.".to_string())?;
        labels.push(text);
        at += len as usize;
        if !jumped { end = at; }
    }
    Err("DNS name is too long.".into())
}

fn labels_hex(labels: &[String]) -> Vec<String> { labels.iter().map(|label| tls_keylog::hex(label.as_bytes())).collect() }

const DNS_LABELS_UNGROUPED: &str = "*";

fn split_dns_label_group(group: &str) -> Vec<String> {
    if group.is_empty() { Vec::new() } else { group.split(',').map(ToString::to_string).collect() }
}

fn quic_initial_type(version: u32) -> Option<u8> {
    match version {
        0x0000_0001 => Some(0b00),
        0x6b33_43cf => Some(0b01),
        _ => None,
    }
}

#[derive(Default)]
struct QuicPnHistory { largest: BTreeMap<(String, bool, u8), u64> }

impl QuicPnHistory {
    fn largest(&self, dcid: &str, from_client: bool, space: u8) -> Option<u64> {
        self.largest.get(&(dcid.to_string(), from_client, space)).copied()
    }
    fn observe(&mut self, dcid: &str, from_client: bool, space: u8, pn: u64) {
        let slot = self.largest.entry((dcid.to_string(), from_client, space)).or_insert(pn);
        if pn > *slot { *slot = pn; }
    }
}

fn quic_number_space(version: u32, first: u8) -> Option<u8> {
    if first & 0x80 == 0 { return Some(2); }
    let long_type = (first >> 4) & 0x03;
    match version {
        1 => match long_type { 0 => Some(0), 1 => Some(2), 2 => Some(1), _ => None },
        0x6b33_43cf => match long_type { 1 => Some(0), 2 => Some(2), 3 => Some(1), _ => None },
        _ => None,
    }
}

fn decode_quic(data: &[u8], from_client: bool, pkt: &mut Pkt, gaps: &mut Vec<String>, keylog: &str, history: &mut QuicPnHistory, started: Clock, limits: &Limits) -> Result<(), String> {
    check_budget(started, limits)?;
    if data.first().copied().unwrap_or(0) & 0x80 == 0 {
        pkt.stack.push("quic".into());
        pkt.fields.entry("quic.header_form".into()).or_default().push("short".into());
        if let Some((pn, plain)) = open_quic_short(data, keylog, from_client, history, started, limits)? {
            pkt.fields.entry("quic.packet_number".into()).or_default().push(pn.to_string());
            pkt.fields.entry("data.data".into()).or_default().push(tls_keylog::hex(&plain));
        } else if keylog.is_empty() {
            gaps.push("QUIC short-header packet number needs the connection's identifier length.".into());
        } else {
            gaps.push("QUIC short-header packet stayed sealed. The key log did not open it, and the connection identifier length is not in the header.".into());
        }
        return Ok(());
    }
    if data.len() < 6 {
        gaps.push(format!("Packet {} QUIC long header is short.", pkt.number));
        return Ok(());
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    let mut i = 5usize;
    let Some(dlen_b) = data.get(i) else {
        gaps.push(format!("Packet {} QUIC long header is short.", pkt.number));
        return Ok(());
    };
    let dlen = *dlen_b as usize; i += 1;
    if i.checked_add(dlen).map(|end| end >= data.len()).unwrap_or(true) {
        gaps.push(format!("Packet {} QUIC destination connection id is truncated.", pkt.number));
        return Ok(());
    }
    let dcid = data[i..i + dlen].to_vec(); i += dlen;
    let Some(slen_b) = data.get(i) else {
        gaps.push(format!("Packet {} QUIC long header is short.", pkt.number));
        return Ok(());
    };
    let slen = *slen_b as usize; i += 1;
    if i.checked_add(slen).map(|end| end > data.len()).unwrap_or(true) {
        gaps.push(format!("Packet {} QUIC source connection id is truncated.", pkt.number));
        return Ok(());
    }
    let scid = tls_keylog::hex(&data[i..i + slen]); i += slen;
    pkt.stack.push("quic".into());
    pkt.fields.entry("quic.version".into()).or_default().push(format!("{version:#x}"));
    pkt.fields.entry("quic.dcid".into()).or_default().push(tls_keylog::hex(&dcid));
    pkt.fields.entry("quic.scid".into()).or_default().push(scid);
    if version == 0 {
        gaps.push("QUIC version negotiation packet has no protected packet number.".into());
        return Ok(());
    }
    let space = quic_number_space(version, data[0]);
    let long_type = (data[0] >> 4) & 0x03;
    let Some(initial) = quic_initial_type(version) else {
        gaps.push(format!("QUIC version {version:#x} has no header-protection mapping."));
        return Ok(());
    };
    if long_type != initial {
        let mut cursor = i;
        let opened = match quic_varint(data, &mut cursor) {
            Some(length) if length > 0 => match usize::try_from(length) {
                Ok(span) => match cursor.checked_add(span) {
                    Some(end) if end <= data.len() => {
                        if end < data.len() {
                            gaps.push("QUIC datagram bytes after the first packet were not decoded.".into());
                        }
                        open_quic_protected(&data[..end], cursor, &[], keylog, from_client, version, pkt, history, &dcid, space, started, limits)?
                    }
                    _ => false,
                },
                Err(_) => false,
            },
            _ => false,
        };
        if opened { return Ok(()); }
        gaps.push("QUIC long header is not an Initial packet, so the packet number was not recovered.".into());
        return Ok(());
    }
    let token_len = match quic_varint(data, &mut i) {
        Some(v) => v as usize,
        None => {
            gaps.push(format!("Packet {} QUIC Initial token length is truncated.", pkt.number));
            return Ok(());
        }
    };
    if i.checked_add(token_len).map(|end| end > data.len()).unwrap_or(true) {
        gaps.push(format!("Packet {} QUIC Initial token is truncated.", pkt.number));
        return Ok(());
    }
    i += token_len;
    let Some(length) = quic_varint(data, &mut i) else {
        gaps.push(format!("Packet {} QUIC Initial length is truncated.", pkt.number));
        return Ok(());
    };
    if length == 0 {
        gaps.push(format!("Packet {} QUIC Initial length is zero, so no packet number was recovered.", pkt.number));
        return Ok(());
    }
    let Ok(span) = usize::try_from(length) else {
        gaps.push(format!("Packet {} QUIC Initial length extends past the datagram.", pkt.number));
        return Ok(());
    };
    let Some(end) = i.checked_add(span) else {
        gaps.push(format!("Packet {} QUIC Initial length extends past the datagram.", pkt.number));
        return Ok(());
    };
    if end > data.len() {
        gaps.push(format!("Packet {} QUIC Initial length extends past the datagram.", pkt.number));
        return Ok(());
    }
    if end < data.len() {
        gaps.push("QUIC datagram bytes after the first packet were not decoded.".into());
    }
    let packet = &data[..end];
    let initial_keys = tls_keylog::quic_initial_keys(&dcid, from_client, version).ok();
    let mut seeded = Vec::new();
    if let Some(keys) = &initial_keys {
        seeded.push((keys.key.clone(), keys.iv.clone(), keys.hp.to_vec()));
    }
    if open_quic_protected(packet, i, &seeded, keylog, from_client, version, pkt, history, &dcid, space, started, limits)? {
        return Ok(());
    }
    let mut copy = packet.to_vec();
    match tls_keylog::quic_unprotect_header(&mut copy, i, &dcid, from_client, version) {
        Ok(pn_len) if i.checked_add(pn_len).map(|pn_end| pn_end <= copy.len()).unwrap_or(false) => {
            if let Some(keys) = &initial_keys {
                let mut sealed = copy.clone();
                let restored = matches!(quic_protect_with_hp(&mut sealed, i, &keys.hp), Ok(len) if len == pn_len) && sealed.as_slice() == packet;
                if !restored {
                    gaps.push("QUIC header protection did not restore the datagram.".into());
                    return Ok(());
                }
            }
            let truncated = truncated_packet_number(&copy[i..i + pn_len]);
            let largest = space.and_then(|item| history.largest(&tls_keylog::hex(&dcid), from_client, item));
            let pn = reconstruct_packet_number(largest, truncated, pn_len);
            if let Some(keys) = &initial_keys {
                if let Some((full, plain)) = open_packet_number(&copy, i, pn_len, truncated, &keys.key, &keys.iv, largest, started, limits)? {
                    if let Some(item) = space { history.observe(&tls_keylog::hex(&dcid), from_client, item, full); }
                    pkt.fields.entry("quic.packet_number".into()).or_default().push(full.to_string());
                    pkt.fields.entry("data.data".into()).or_default().push(tls_keylog::hex(&plain));
                    return Ok(());
                }
            }
            pkt.fields.entry("quic.packet_number".into()).or_default().push(pn.to_string());
            gaps.push("QUIC payload was not decrypted. The header packet number was recovered.".into());
            if largest.is_none() && pn_len < 4 {
                gaps.push("QUIC packet number is the truncated wire value because no earlier packet number in this space was available.".into());
            }
        }
        Ok(_) => gaps.push(format!("Packet {} QUIC packet number is truncated.", pkt.number)),
        Err(error) => gaps.push(error),
    }
    Ok(())
}

fn quic_varint(data: &[u8], i: &mut usize) -> Option<u64> {
    let first = *data.get(*i)?;
    let len = 1usize << (first >> 6);
    let end = i.checked_add(len)?;
    if end > data.len() { return None; }
    let mut value = (first & 0x3f) as u64;
    for byte in &data[*i + 1..end] {
        value = value.checked_shl(8)?.checked_add(*byte as u64)?;
    }
    if value > QUIC_PN_MAX { return None; }
    *i = end;
    Some(value)
}

fn truncated_packet_number(bytes: &[u8]) -> u64 {
    let mut pn = 0u64;
    for byte in bytes { pn = (pn << 8) | *byte as u64; }
    pn
}

fn reconstruct_packet_number(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    let pn_nbits = (pn_len as u32).saturating_mul(8).min(62);
    if pn_nbits == 0 { return 0; }
    let pn_win = 1u64 << pn_nbits;
    let truncated = truncated & (pn_win - 1);
    let Some(largest_pn) = largest else { return truncated.min(QUIC_PN_MAX); };
    let expected = largest_pn.saturating_add(1).min(QUIC_PN_MAX);
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate = (expected & !pn_mask) | truncated;
    if let Some(floor) = expected.checked_sub(pn_hwin) {
        let room = QUIC_PN_MAX.saturating_sub(pn_win.saturating_sub(1));
        if candidate <= floor && candidate < room {
            let widened = candidate.saturating_add(pn_win);
            if widened <= QUIC_PN_MAX { return widened; }
        }
    }
    if let Some(ceil) = expected.checked_add(pn_hwin) {
        if candidate > ceil && candidate >= pn_win { return candidate - pn_win; }
    }
    candidate.min(QUIC_PN_MAX)
}

fn packet_number_candidates(largest: Option<u64>, truncated: u64, pn_len: usize) -> [Option<u64>; 3] {
    let primary = reconstruct_packet_number(largest, truncated, pn_len);
    let pn_nbits = (pn_len as u32).saturating_mul(8).min(62);
    let pn_win = 1u64 << pn_nbits;
    let up = primary.checked_add(pn_win).filter(|value| *value <= QUIC_PN_MAX && *value != primary);
    let down = if primary >= pn_win { Some(primary - pn_win).filter(|value| *value != primary) } else { None };
    [Some(primary), up, down]
}

fn open_packet_number(packet: &[u8], pn_offset: usize, pn_len: usize, truncated: u64, key: &[u8], iv: &[u8], largest: Option<u64>, started: Clock, limits: &Limits) -> Result<Option<(u64, Vec<u8>)>, String> {
    for candidate in packet_number_candidates(largest, truncated, pn_len).into_iter().flatten() {
        match quic_open_payload(packet, pn_offset, pn_len, candidate, key, iv, started, limits) {
            Ok(plain) => return Ok(Some((candidate, plain))),
            Err(error) if budget_failure(&error) => return Err(error),
            Err(_) => {}
        }
    }
    Ok(None)
}

fn quic_aead_key_len(secret_len: usize) -> Option<usize> {
    match secret_len {
        32 => Some(16),
        48 => Some(32),
        _ => None,
    }
}

struct QuicKey { key: Vec<u8>, iv: Vec<u8>, hp: Vec<u8> }

fn quic_secret_label(label: &str) -> bool {
    label == "CLIENT_EARLY_TRAFFIC_SECRET"
        || label == "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
        || label == "SERVER_HANDSHAKE_TRAFFIC_SECRET"
        || label.starts_with("CLIENT_TRAFFIC_SECRET_")
        || label.starts_with("SERVER_TRAFFIC_SECRET_")
}

fn quic_keys_from_log(keylog: &str, version: u32) -> Vec<QuicKey> {
    let mut out = Vec::new();
    if version == 0 || keylog.is_empty() { return out; }
    for line in keylog.lines().take(4096) {
        if out.len() >= 32 { break; }
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else { continue };
        if !quic_secret_label(label) { continue; }
        let Some(_client_random) = parts.next() else { continue };
        let Some(secret_hex) = parts.next() else { continue };
        if secret_hex.len() > 128 { continue; }
        let Ok(secret) = tls_keylog::unhex(secret_hex) else { continue };
        let Some(key_len) = quic_aead_key_len(secret.len()) else { continue };
        let Ok(keys) = tls_keylog::quic_protection_keys(&secret, version, key_len) else { continue };
        out.push(QuicKey { key: keys.key, iv: keys.iv, hp: keys.hp });
    }
    out
}

fn open_quic_protected(packet: &[u8], pn_offset: usize, seeded: &[(Vec<u8>, Vec<u8>, Vec<u8>)], keylog: &str, from_client: bool, version: u32, pkt: &mut Pkt, history: &mut QuicPnHistory, dcid: &[u8], space: Option<u8>, started: Clock, limits: &Limits) -> Result<bool, String> {
    check_budget(started, limits)?;
    let dcid_hex = tls_keylog::hex(dcid);
    let largest = space.and_then(|item| history.largest(&dcid_hex, from_client, item));
    let mut keys: Vec<QuicKey> = seeded.iter().map(|(key, iv, hp)| QuicKey { key: key.clone(), iv: iv.clone(), hp: hp.clone() }).collect();
    keys.extend(quic_keys_from_log(keylog, version));
    for key in &keys {
        check_budget(started, limits)?;
        let mut copy = packet.to_vec();
        let Ok(pn_len) = quic_unprotect_with_hp(&mut copy, pn_offset, &key.hp) else { continue };
        let Some(pn_end) = pn_offset.checked_add(pn_len) else { continue };
        if pn_end > copy.len() { continue; }
        let truncated = truncated_packet_number(&copy[pn_offset..pn_end]);
        if let Some((pn, plain)) = open_packet_number(&copy, pn_offset, pn_len, truncated, &key.key, &key.iv, largest, started, limits)? {
            if let Some(item) = space { history.observe(&dcid_hex, from_client, item, pn); }
            pkt.fields.entry("quic.packet_number".into()).or_default().push(pn.to_string());
            pkt.fields.entry("data.data".into()).or_default().push(tls_keylog::hex(&plain));
            return Ok(true);
        }
    }
    Ok(false)
}

fn open_quic_short(packet: &[u8], keylog: &str, from_client: bool, history: &mut QuicPnHistory, started: Clock, limits: &Limits) -> Result<Option<(u64, Vec<u8>)>, String> {
    if keylog.is_empty() || packet.len() < 21 { return Ok(None); }
    for version in [1u32, 0x6b33_43cf] {
        check_budget(started, limits)?;
        let keys = quic_keys_from_log(keylog, version);
        for dcid_len in 0..=20usize {
            check_budget(started, limits)?;
            let pn_offset = 1 + dcid_len;
            if pn_offset + 20 > packet.len() { break; }
            let dcid_hex = tls_keylog::hex(&packet[1..pn_offset]);
            let largest = history.largest(&dcid_hex, from_client, 2);
            for key in &keys {
                check_budget(started, limits)?;
                let mut copy = packet.to_vec();
                let Ok(pn_len) = quic_unprotect_with_hp(&mut copy, pn_offset, &key.hp) else { continue };
                let Some(pn_end) = pn_offset.checked_add(pn_len) else { continue };
                if pn_end > copy.len() { continue; }
                let truncated = truncated_packet_number(&copy[pn_offset..pn_end]);
                if let Some((pn, plain)) = open_packet_number(&copy, pn_offset, pn_len, truncated, &key.key, &key.iv, largest, started, limits)? {
                    history.observe(&dcid_hex, from_client, 2, pn);
                    return Ok(Some((pn, plain)));
                }
            }
        }
    }
    Ok(None)
}

fn quic_unprotect_with_hp(packet: &mut [u8], pn_offset: usize, hp: &[u8]) -> Result<usize, String> {
    let sample_end = pn_offset.checked_add(20).ok_or_else(|| "QUIC header sample is outside the datagram.".to_string())?;
    if sample_end > packet.len() || hp.is_empty() {
        return Err("QUIC header sample is outside the datagram.".into());
    }
    // The 16-byte sample starts four bytes after the packet number, so it does not
    // overlap a 1-to-4 byte packet number. Protect is the inverse of this unmask.
    let protected = packet.to_vec();
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..sample_end]);
    let mask = aes_encrypt_block(hp, &sample)?;
    let long = packet[0] & 0x80 != 0;
    packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
    let pn_len = (packet[0] & 0x03) as usize + 1;
    let Some(end) = pn_offset.checked_add(pn_len) else {
        return Err("QUIC packet number is truncated.".into());
    };
    if end > packet.len() { return Err("QUIC packet number is truncated.".into()); }
    for i in 0..pn_len { packet[pn_offset + i] ^= mask[1 + i]; }
    let mut sealed = packet.to_vec();
    let sealed_len = quic_protect_with_hp(&mut sealed, pn_offset, hp)?;
    if sealed_len != pn_len || sealed != protected {
        return Err("QUIC header protection did not restore the datagram.".into());
    }
    Ok(pn_len)
}

fn quic_protect_with_hp(packet: &mut [u8], pn_offset: usize, hp: &[u8]) -> Result<usize, String> {
    let sample_end = pn_offset.checked_add(20).ok_or_else(|| "QUIC header sample is outside the datagram.".to_string())?;
    if sample_end > packet.len() { return Err("QUIC header sample is outside the datagram.".into()); }
    let pn_len = (packet[0] & 0x03) as usize + 1;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..sample_end]);
    let mask = aes_encrypt_block(hp, &sample)?;
    let long = packet[0] & 0x80 != 0;
    packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
    for i in 0..pn_len { packet[pn_offset + i] ^= mask[1 + i]; }
    Ok(pn_len)
}

fn quic_nonce(iv: &[u8], pn: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let n = iv.len().min(12);
    nonce[..n].copy_from_slice(&iv[..n]);
    let be = pn.to_be_bytes();
    for i in 0..8 { nonce[4 + i] ^= be[i]; }
    nonce
}

fn quic_open_payload(packet: &[u8], pn_offset: usize, pn_len: usize, pn: u64, key: &[u8], iv: &[u8], started: Clock, limits: &Limits) -> Result<Vec<u8>, String> {
    let Some(header_end) = pn_offset.checked_add(pn_len) else {
        return Err("QUIC payload is truncated.".into());
    };
    let Some(body_at) = header_end.checked_add(16) else {
        return Err("QUIC payload is truncated.".into());
    };
    if packet.len() < body_at { return Err("QUIC payload is shorter than an authentication tag.".into()); }
    let aad = &packet[..header_end];
    let body = &packet[header_end..];
    let (ct, tag) = body.split_at(body.len() - 16);
    aes_gcm_open(key, &quic_nonce(iv, pn), aad, ct, tag, started, limits)
}

fn attribute(packets: &[Pkt], apps: &[AppHint], dns: &[DnsRow], started: Clock, limits: &Limits) -> Result<Vec<Json>, String> {
    let mut seen = BTreeMap::<String, Json>::new();
    for pkt in packets {
        check_budget(started, limits)?;
        let Some(src) = &pkt.src else { continue };
        let Some(dst) = &pkt.dst else { continue };
        let key = format!("{src}:{:?}-{}:{:?}", pkt.sport, dst, pkt.dport);
        if seen.contains_key(&key) { continue; }
        let peer = pkt.fields.get("tls.handshake.extensions_server_name").and_then(|v| v.first().cloned())
            .or_else(|| pkt.fields.get("http.host").and_then(|v| v.first().cloned()))
            .or_else(|| dns.iter().find(|row| row.addrs.iter().any(|addr| addr == src || addr == dst)).map(|row| row.query.clone()));
        let basis_name = if pkt.fields.get("tls.handshake.extensions_server_name").is_some() { "sni" }
            else if pkt.fields.get("http.host").is_some() { "http-host" }
            else if peer.is_some() { "dns" } else { "unattributed" };
        let mut application = None;
        let mut basis = basis_name.to_string();
        for hint in apps {
            let addr_ok = hint.address.as_ref().map(|addr| addr == src || addr == dst).unwrap_or(true);
            let port_ok = hint.port.map(|port| pkt.sport == Some(port) || pkt.dport == Some(port)).unwrap_or(true);
            if addr_ok && port_ok { application = Some(hint.name.clone()); basis = "caller".into(); break; }
        }
        seen.insert(key, crate::obj(vec![
            ("src", s(src)),
            ("src_port", pkt.sport.map(|p| n(p as u64)).unwrap_or(Null)),
            ("dst", s(dst)),
            ("dst_port", pkt.dport.map(|p| n(p as u64)).unwrap_or(Null)),
            ("transport", s(if pkt.tcp { "tcp" } else if pkt.udp { "udp" } else { "other" })),
            ("application", application.map(|name| s(&name)).unwrap_or(Null)),
            ("peer_name", peer.as_deref().map(s).unwrap_or(Null)),
            ("basis", s(&basis)),
        ]));
    }
    Ok(seen.into_values().collect())
}

fn summary_json(path: &str, sha: &str, size: u64, report: &mut Report) -> Json {
    let mut endpoints: BTreeMap<(String, Option<u16>), u64> = BTreeMap::new();
    let mut protocols: BTreeMap<String, u64> = BTreeMap::new();
    for pkt in &report.packets {
        for (addr, port) in [(&pkt.src, pkt.sport), (&pkt.dst, pkt.dport)] {
            if let Some(addr) = addr { *endpoints.entry((addr.clone(), port)).or_default() += 1; }
        }
        let stack = if pkt.stack.is_empty() { "frame".into() } else { pkt.stack.join(":") };
        *protocols.entry(stack).or_default() += 1;
    }
    let mut endpoint_rows = Vec::new();
    for ((address, port), count) in endpoints.iter().take(4096) {
        endpoint_rows.push(crate::obj(vec![("address", s(address)), ("port", port.map(|p| n(p as u64)).unwrap_or(Null)), ("packet_count", n(*count))]));
    }
    let endpoint_count = endpoint_rows.len();
    if endpoint_count < endpoints.len() {
        report.gaps.push(format!("Endpoints were limited to {endpoint_count} rows."));
    }
    let mut protocol_rows = Vec::new();
    for (protocol, count) in &protocols {
        protocol_rows.push(crate::obj(vec![("protocol", s(protocol)), ("packet_count", n(*count))]));
    }
    let mut dns_rows = Vec::new();
    for row in &report.dns {
        dns_rows.push(crate::obj(vec![
            ("query", s(&row.query)),
            ("query_labels_hex", Arr(row.labels.iter().map(|v| s(v)).collect())),
            ("response_addresses", Arr(row.addrs.iter().map(|v| s(v)).collect())),
            ("response_address_count", n(row.addrs.len() as u64)),
        ]));
    }
    let (client, _, _) = program_identity();
    crate::obj(vec![
        ("client", client),
        ("target", crate::obj(vec![("path", s(path)), ("bytes", n(size)), ("sha256", s(sha))])),
        ("file_type", s(&report.file_type)),
        ("encapsulation", s(&report.encapsulation)),
        ("packet_count", n(report.packets.len() as u64)),
        ("capture_start", report.start_ns.and_then(rfc3339).map(|v| s(&v)).unwrap_or(Null)),
        ("capture_end", report.end_ns.and_then(rfc3339).map(|v| s(&v)).unwrap_or(Null)),
        ("capture_duration_seconds", duration_json(report.start_ns, report.end_ns)),
        ("snapshot_length", report.snaplen.map(|v| n(v as u64)).unwrap_or(Null)),
        ("endpoints", Arr(endpoint_rows)),
        ("endpoint_count", n(endpoint_count as u64)),
        ("dns_queries", Arr(dns_rows)),
        ("dns_query_count", n(report.dns.len() as u64)),
        ("tls_sni_values", Arr(report.sni.iter().map(|v| s(v)).collect())),
        ("tls_sni_count", n(report.sni.len() as u64)),
        ("protocol_distribution", Arr(protocol_rows)),
        ("protocol_count", n(protocols.len() as u64)),
        ("http_request_uris", Arr(report.uris.iter().map(|v| s(v)).collect())),
        ("http_request_uri_count", n(report.uris.len() as u64)),
        ("http_uri_redaction_count", n(report.redactions)),
        ("unattributed_dns_addresses", Arr(report.unattributed.iter().map(|v| s(v)).collect())),
        ("unattributed_dns_address_count", n(report.unattributed.len() as u64)),
        ("unattributed_dns_packet_count", n(report.unattributed_packets)),
        ("coverage", s(if report.gaps.is_empty() { "complete" } else { "partial" })),
        ("attribution", Arr(report.attribution.clone())),
    ])
}

fn present_summary(mut normalized: Json, summary: bool, parent_evidence: Option<&str>) -> Json {
    let Obj(map) = &mut normalized else { return normalized; };
    map.insert("detail".into(), s(if summary { "summary" } else { "complete" }));
    if summary {
        for key in ["endpoints", "dns_queries", "tls_sni_values", "protocol_distribution", "http_request_uris", "unattributed_dns_addresses", "attribution"] {
            map.insert((*key).into(), Arr(Vec::new()));
        }
        map.insert("parent_evidence_id".into(), parent_evidence.map(s).unwrap_or(Null));
        map.insert("parent_operation".into(), s("inspect_pcap_capture"));
        map.insert("retention".into(), s(if parent_evidence.is_some() { "in-process" } else { "not-retained" }));
    }
    normalized
}

fn packet_fields(pkt: &Pkt, wanted: &[String], account: &mut Account) -> Result<Json, String> {
    let mut map = BTreeMap::new();
    for field in wanted {
        account.charge(field.len() as u64)?;
        let values = field_values(pkt, field);
        let mut charged = Vec::new();
        for value in values {
            account.charge(value.len() as u64)?;
            charged.push(s(&value));
        }
        if !charged.is_empty() { map.insert(field.clone(), Arr(charged)); }
    }
    account.charge(pkt.number.to_string().len() as u64)?;
    map.entry("frame.number".into()).or_insert_with(|| Arr(vec![s(&pkt.number.to_string())]));
    Ok(Obj(map.into()))
}

fn selection_json(path: &str, fields: &[String], filter: Option<&str>, decode: &[String], packet_limit: Option<u64>, two_pass: bool, offset: u64, limit: Option<u64>, args: &Json) -> Json {
    let mut rows = vec![
        ("path", s(path)),
        ("fields", Arr(fields.iter().map(|v| s(v)).collect())),
        ("display_filter", filter.map(s).unwrap_or(Null)),
        ("decode_as", Arr(decode.iter().map(|v| s(v)).collect())),
        ("packet_limit", packet_limit.map(n).unwrap_or(Null)),
        ("two_pass", Bool(two_pass)),
        ("match_offset", n(offset)),
        ("match_limit", limit.map(n).unwrap_or(Null)),
    ];
    if let Some(value) = present(args, "producer_limits") { rows.push(("producer_limits", value.clone())); }
    crate::obj(rows)
}

struct FieldDef { kind: &'static str, name: &'static str, abbr: &'static str, ftype: Option<&'static str>, parent: Option<&'static str>, base: Option<&'static str>, description: &'static str }

fn field_def(abbr: &str) -> Option<&'static FieldDef> { CATALOG.iter().find(|def| def.abbr == abbr) }

fn catalog_row(index: usize, def: &FieldDef) -> Json {
    crate::obj(vec![
        ("source_line", Null),
        ("catalog_index", n(index as u64)),
        ("provenance", s("built-in-catalog")),
        ("kind", s(def.kind)),
        ("name", s(def.name)),
        ("abbreviation", s(def.abbr)),
        ("field_type", def.ftype.map(s).unwrap_or(Null)),
        ("parent_protocol", def.parent.map(s).unwrap_or(Null)),
        ("display_base", def.base.map(s).unwrap_or(Null)),
        ("bitmask", Null),
        ("description", s(def.description)),
    ])
}

const CATALOG: &[FieldDef] = &[
    FieldDef { kind: "protocol", name: "SOCKS", abbr: "socks", ftype: None, parent: None, base: None, description: "SOCKS4 and SOCKS5 negotiation, requests, and replies" },
    FieldDef { kind: "protocol", name: "Network News Transfer Protocol", abbr: "nntp", ftype: None, parent: None, base: None, description: "NNTP status and command lines" },
    FieldDef { kind: "protocol", name: "Rsync protocol", abbr: "rsync", ftype: None, parent: None, base: None, description: "Rsync daemon greeting, module, and control lines" },
    FieldDef { kind: "protocol", name: "ONC RPC", abbr: "rpc", ftype: None, parent: None, base: None, description: "ONC RPC record marking and call/reply header fields" },
    FieldDef { kind: "protocol", name: "iSCSI", abbr: "iscsi", ftype: None, parent: None, base: None, description: "iSCSI Basic Header Segment fields" },
    FieldDef { kind: "protocol", name: "Telnet", abbr: "telnet", ftype: None, parent: None, base: None, description: "Telnet IAC option negotiation commands" },
    FieldDef { kind: "protocol", name: "Real Time Streaming Protocol", abbr: "rtsp", ftype: None, parent: None, base: None, description: "RTSP request/status lines and common headers" },
    FieldDef { kind: "protocol", name: "Internet Relay Chat", abbr: "irc", ftype: None, parent: None, base: None, description: "IRC commands, numeric replies, prefixes and channel targets" },
    FieldDef { kind: "protocol", name: "Extensible Messaging and Presence Protocol", abbr: "xmpp", ftype: None, parent: None, base: None, description: "XMPP stream headers and first stanza element" },
    FieldDef { kind: "protocol", name: "NetBIOS Session Service", abbr: "nbss", ftype: None, parent: None, base: None, description: "NetBIOS Session Service header and session request names" },
    FieldDef { kind: "protocol", name: "Dynamic Host Configuration Protocol", abbr: "dhcp", ftype: None, parent: None, base: None, description: "BOOTP/DHCP message and common options (RFC 2131)" },
    FieldDef { kind: "protocol", name: "Secure Shell", abbr: "ssh", ftype: None, parent: None, base: None, description: "SSH identification string and key exchange init header" },
    FieldDef { kind: "protocol", name: "Server Message Block", abbr: "smb", ftype: None, parent: None, base: None, description: "SMB1 and SMB2 message headers" },
    FieldDef { kind: "protocol", name: "Simple Mail Transfer Protocol", abbr: "smtp", ftype: None, parent: None, base: None, description: "SMTP command and reply lines" },
    FieldDef { kind: "protocol", name: "Stream Control Transmission Protocol", abbr: "sctp", ftype: None, parent: None, base: None, description: "SCTP common header and DATA chunk fields" },
    FieldDef { kind: "protocol", name: "Network Time Protocol", abbr: "ntp", ftype: None, parent: None, base: None, description: "NTP v3/v4 header fields (RFC 5905)" },
    FieldDef { kind: "protocol", name: "Simple Network Management Protocol", abbr: "snmp", ftype: None, parent: None, base: None, description: "SNMP BER message, PDU and variable binding OIDs" },
    FieldDef { kind: "protocol", name: "File Transfer Protocol", abbr: "ftp", ftype: None, parent: None, base: None, description: "FTP command and reply lines" },
    FieldDef { kind: "protocol", name: "Internet Message Access Protocol", abbr: "imap", ftype: None, parent: None, base: None, description: "IMAP command tags and response lines" },
    FieldDef { kind: "protocol", name: "Post Office Protocol version 3", abbr: "pop", ftype: None, parent: None, base: None, description: "POP3 command and response lines" },
    FieldDef { kind: "protocol", name: "MQ Telemetry Transport", abbr: "mqtt", ftype: None, parent: None, base: None, description: "MQTT fixed headers and selected CONNECT/PUBLISH fields" },
    FieldDef { kind: "protocol", name: "Lightweight Directory Access Protocol", abbr: "ldap", ftype: None, parent: None, base: None, description: "LDAP BER message ID, operation tag, and Bind version" },
    FieldDef { kind: "protocol", name: "Session Initiation Protocol", abbr: "sip", ftype: None, parent: None, base: None, description: "SIP start lines and selected text headers" },
    FieldDef { kind: "protocol", name: "Constrained Application Protocol", abbr: "coap", ftype: None, parent: None, base: None, description: "CoAP base header, token, and payload marker" },
    FieldDef { kind: "protocol", name: "Modbus TCP", abbr: "mbtcp", ftype: None, parent: None, base: None, description: "Modbus TCP MBAP header and function/exception codes" },
    FieldDef { kind: "protocol", name: "Redis Serialization Protocol", abbr: "redis", ftype: None, parent: None, base: None, description: "RESP type markers and selected inline or bulk command fields" },
    FieldDef { kind: "protocol", name: "MySQL Protocol", abbr: "mysql", ftype: None, parent: None, base: None, description: "MySQL packet sequence/length and initial handshake or command byte" },
    FieldDef { kind: "protocol", name: "PostgreSQL Protocol", abbr: "pgsql", ftype: None, parent: None, base: None, description: "PostgreSQL startup request codes and typed message headers" },
    FieldDef { kind: "protocol", name: "Kerberos", abbr: "kerberos", ftype: None, parent: None, base: None, description: "Kerberos application message tag and BER PDU length" },
    FieldDef { kind: "protocol", name: "Remote Desktop Protocol", abbr: "rdp", ftype: None, parent: None, base: None, description: "TPKT header and X.224 connection-request fields" },
    FieldDef { kind: "protocol", name: "Tabular Data Stream", abbr: "tds", ftype: None, parent: None, base: None, description: "Microsoft SQL Server TDS packet and initial Login7/Pre-Login fields" },
    FieldDef { kind: "protocol", name: "MongoDB Wire Protocol", abbr: "mongodb", ftype: None, parent: None, base: None, description: "MongoDB message header with validated length and opcode" },
    FieldDef { kind: "protocol", name: "AMQP", abbr: "amqp", ftype: None, parent: None, base: None, description: "AMQP protocol header and 0-9-1 or 1.0 frame header" },
    FieldDef { kind: "protocol", name: "VNC Remote Framebuffer", abbr: "vnc", ftype: None, parent: None, base: None, description: "RFB version greeting" },
    FieldDef { kind: "protocol", name: "Border Gateway Protocol", abbr: "bgp", ftype: None, parent: None, base: None, description: "BGP message marker, length, and message type" },
    FieldDef { kind: "protocol", name: "Distributed Network Protocol 3", abbr: "dnp3", ftype: None, parent: None, base: None, description: "DNP3 data link header fields over TCP" },
    FieldDef { kind: "protocol", name: "IEC 60870-5-104", abbr: "iec104", ftype: None, parent: None, base: None, description: "IEC 104 APCI and present ASDU header fields" },
    FieldDef { kind: "protocol", name: "Siemens S7 Communication", abbr: "s7comm", ftype: None, parent: None, base: None, description: "S7comm over TPKT and COTP data transfer" },
    FieldDef { kind: "protocol", name: "EtherNet/IP", abbr: "enip", ftype: None, parent: None, base: None, description: "EtherNet/IP encapsulation header" },
    FieldDef { kind: "protocol", name: "OPC UA Binary", abbr: "opcua", ftype: None, parent: None, base: None, description: "OPC UA Binary message and selected header fields" },
    FieldDef { kind: "field", name: "Operation code", abbr: "dhcp.type", ftype: Some("number"), parent: Some("dhcp"), base: Some("dec"), description: "BOOTP/DHCP request or reply opcode" },
    FieldDef { kind: "field", name: "Transaction ID", abbr: "dhcp.id", ftype: Some("number"), parent: Some("dhcp"), base: Some("hex"), description: "DHCP transaction identifier" },
    FieldDef { kind: "field", name: "Client address", abbr: "dhcp.ip.client", ftype: Some("ipv4"), parent: Some("dhcp"), base: None, description: "Client IPv4 address (ciaddr)" },
    FieldDef { kind: "field", name: "Offered address", abbr: "dhcp.ip.your", ftype: Some("ipv4"), parent: Some("dhcp"), base: None, description: "Offered client IPv4 address (yiaddr)" },
    FieldDef { kind: "field", name: "Server address", abbr: "dhcp.ip.server", ftype: Some("ipv4"), parent: Some("dhcp"), base: None, description: "Server IPv4 address (siaddr)" },
    FieldDef { kind: "field", name: "Relay address", abbr: "dhcp.ip.relay", ftype: Some("ipv4"), parent: Some("dhcp"), base: None, description: "Relay agent IPv4 address (giaddr)" },
    FieldDef { kind: "field", name: "Message type", abbr: "dhcp.option.dhcp", ftype: Some("number"), parent: Some("dhcp"), base: Some("dec"), description: "DHCP option 53 message type" },
    FieldDef { kind: "field", name: "Requested address", abbr: "dhcp.option.requested_ip_address", ftype: Some("ipv4"), parent: Some("dhcp"), base: None, description: "Requested IPv4 address option" },
    FieldDef { kind: "field", name: "Server identifier", abbr: "dhcp.option.dhcp_server_id", ftype: Some("ipv4"), parent: Some("dhcp"), base: None, description: "DHCP server identifier option" },
    FieldDef { kind: "field", name: "Host name", abbr: "dhcp.option.hostname", ftype: Some("string"), parent: Some("dhcp"), base: None, description: "Client host name option" },
    FieldDef { kind: "field", name: "Parameter request list", abbr: "dhcp.option.parameter_request_list", ftype: Some("bytes"), parent: Some("dhcp"), base: Some("hex"), description: "Requested DHCP option codes" },
    FieldDef { kind: "field", name: "Packet type", abbr: "tds.type", ftype: Some("number"), parent: Some("tds"), base: Some("hex"), description: "TDS packet type" },
    FieldDef { kind: "field", name: "Status", abbr: "tds.status", ftype: Some("number"), parent: Some("tds"), base: Some("hex"), description: "TDS packet status flags" },
    FieldDef { kind: "field", name: "Packet length", abbr: "tds.length", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "TDS packet length including its eight-byte header" },
    FieldDef { kind: "field", name: "SPID", abbr: "tds.spid", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "TDS server process identifier" },
    FieldDef { kind: "field", name: "Packet ID", abbr: "tds.packet_id", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "TDS packet sequence identifier" },
    FieldDef { kind: "field", name: "Window", abbr: "tds.window", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "TDS packet window byte" },
    FieldDef { kind: "field", name: "Login7 TDS version", abbr: "tds.login7.tds_version", ftype: Some("number"), parent: Some("tds"), base: Some("hex"), description: "TDS version from a Login7 packet" },
    FieldDef { kind: "field", name: "Login7 packet size", abbr: "tds.login7.packet_size", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "Requested TDS packet size from Login7" },
    FieldDef { kind: "field", name: "Pre-Login option", abbr: "tds.prelogin.option", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "TDS Pre-Login option token" },
    FieldDef { kind: "field", name: "Pre-Login encryption", abbr: "tds.prelogin.encryption", ftype: Some("number"), parent: Some("tds"), base: Some("dec"), description: "TDS Pre-Login encryption mode" },
    FieldDef { kind: "field", name: "Message length", abbr: "mongodb.message_length", ftype: Some("number"), parent: Some("mongodb"), base: Some("dec"), description: "MongoDB message length including its 16-byte header" },
    FieldDef { kind: "field", name: "Request ID", abbr: "mongodb.request_id", ftype: Some("number"), parent: Some("mongodb"), base: Some("dec"), description: "MongoDB request identifier" },
    FieldDef { kind: "field", name: "Response to", abbr: "mongodb.response_to", ftype: Some("number"), parent: Some("mongodb"), base: Some("dec"), description: "MongoDB request identifier being answered" },
    FieldDef { kind: "field", name: "Opcode", abbr: "mongodb.opcode", ftype: Some("number"), parent: Some("mongodb"), base: Some("dec"), description: "MongoDB wire protocol opcode" },
    FieldDef { kind: "field", name: "Protocol ID", abbr: "amqp.protocol_id", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP protocol header identifier" },
    FieldDef { kind: "field", name: "Protocol major version", abbr: "amqp.protocol_major", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP protocol header major version" },
    FieldDef { kind: "field", name: "Protocol minor version", abbr: "amqp.protocol_minor", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP protocol header minor version" },
    FieldDef { kind: "field", name: "Protocol revision", abbr: "amqp.protocol_revision", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP protocol header revision" },
    FieldDef { kind: "field", name: "Frame type", abbr: "amqp.frame_type", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP frame type" },
    FieldDef { kind: "field", name: "Channel", abbr: "amqp.channel", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP frame channel" },
    FieldDef { kind: "field", name: "Frame size", abbr: "amqp.frame_size", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP frame size including framing bytes" },
    FieldDef { kind: "field", name: "Data offset", abbr: "amqp.data_offset", ftype: Some("number"), parent: Some("amqp"), base: Some("dec"), description: "AMQP 1.0 frame data offset in four-byte words" },
    FieldDef { kind: "field", name: "Protocol version", abbr: "vnc.version", ftype: Some("string"), parent: Some("vnc"), base: None, description: "RFB protocol version greeting" },
    FieldDef { kind: "field", name: "Marker present", abbr: "bgp.marker", ftype: Some("boolean"), parent: Some("bgp"), base: None, description: "Presence of the 16-byte all-ones BGP marker" },
    FieldDef { kind: "field", name: "Message length", abbr: "bgp.length", ftype: Some("number"), parent: Some("bgp"), base: Some("dec"), description: "BGP message length including the 19-byte header" },
    FieldDef { kind: "field", name: "Message type", abbr: "bgp.type", ftype: Some("number"), parent: Some("bgp"), base: Some("dec"), description: "BGP message type code" },
    FieldDef { kind: "field", name: "Start", abbr: "dnp3.start", ftype: Some("number"), parent: Some("dnp3"), base: Some("hex"), description: "DNP3 data link start bytes" },
    FieldDef { kind: "field", name: "Length", abbr: "dnp3.length", ftype: Some("number"), parent: Some("dnp3"), base: Some("dec"), description: "DNP3 data link length" },
    FieldDef { kind: "field", name: "Control", abbr: "dnp3.control", ftype: Some("number"), parent: Some("dnp3"), base: Some("hex"), description: "DNP3 data link control octet" },
    FieldDef { kind: "field", name: "Destination", abbr: "dnp3.destination", ftype: Some("number"), parent: Some("dnp3"), base: Some("dec"), description: "DNP3 destination link address" },
    FieldDef { kind: "field", name: "Source", abbr: "dnp3.source", ftype: Some("number"), parent: Some("dnp3"), base: Some("dec"), description: "DNP3 source link address" },
    FieldDef { kind: "field", name: "Start", abbr: "iec104.start", ftype: Some("number"), parent: Some("iec104"), base: Some("hex"), description: "IEC 104 APCI start octet" },
    FieldDef { kind: "field", name: "APDU length", abbr: "iec104.length", ftype: Some("number"), parent: Some("iec104"), base: Some("dec"), description: "IEC 104 APDU length" },
    FieldDef { kind: "field", name: "Frame format", abbr: "iec104.frame_format", ftype: Some("string"), parent: Some("iec104"), base: None, description: "IEC 104 I, S, or U frame format" },
    FieldDef { kind: "field", name: "Send sequence", abbr: "iec104.send_sequence", ftype: Some("number"), parent: Some("iec104"), base: Some("dec"), description: "IEC 104 I-format send sequence number" },
    FieldDef { kind: "field", name: "Receive sequence", abbr: "iec104.receive_sequence", ftype: Some("number"), parent: Some("iec104"), base: Some("dec"), description: "IEC 104 receive sequence number" },
    FieldDef { kind: "field", name: "U-format function", abbr: "iec104.u_function", ftype: Some("number"), parent: Some("iec104"), base: Some("hex"), description: "IEC 104 U-format control function bits" },
    FieldDef { kind: "field", name: "ASDU type identifier", abbr: "iec104.asdu_type_id", ftype: Some("number"), parent: Some("iec104"), base: Some("dec"), description: "IEC 104 ASDU type identifier" },
    FieldDef { kind: "field", name: "Cause of transmission", abbr: "iec104.cause", ftype: Some("number"), parent: Some("iec104"), base: Some("dec"), description: "IEC 104 cause of transmission field" },
    FieldDef { kind: "field", name: "Common address", abbr: "iec104.common_address", ftype: Some("number"), parent: Some("iec104"), base: Some("dec"), description: "IEC 104 ASDU common address" },
    FieldDef { kind: "field", name: "TPKT length", abbr: "s7comm.tpkt_length", ftype: Some("number"), parent: Some("s7comm"), base: Some("dec"), description: "TPKT packet length" },
    FieldDef { kind: "field", name: "COTP PDU type", abbr: "s7comm.cotp_pdu_type", ftype: Some("number"), parent: Some("s7comm"), base: Some("hex"), description: "COTP transport protocol data unit type" },
    FieldDef { kind: "field", name: "ROSCTR", abbr: "s7comm.rosctr", ftype: Some("number"), parent: Some("s7comm"), base: Some("hex"), description: "S7 message type" },
    FieldDef { kind: "field", name: "PDU reference", abbr: "s7comm.pdu_reference", ftype: Some("number"), parent: Some("s7comm"), base: Some("dec"), description: "S7 PDU reference number" },
    FieldDef { kind: "field", name: "Parameter length", abbr: "s7comm.parameter_length", ftype: Some("number"), parent: Some("s7comm"), base: Some("dec"), description: "S7 parameter section length" },
    FieldDef { kind: "field", name: "Data length", abbr: "s7comm.data_length", ftype: Some("number"), parent: Some("s7comm"), base: Some("dec"), description: "S7 data section length" },
    FieldDef { kind: "field", name: "Function code", abbr: "s7comm.function", ftype: Some("number"), parent: Some("s7comm"), base: Some("hex"), description: "First S7 parameter function code for Job or Ack_Data" },
    FieldDef { kind: "field", name: "Command", abbr: "enip.command", ftype: Some("number"), parent: Some("enip"), base: Some("hex"), description: "EtherNet/IP encapsulation command" },
    FieldDef { kind: "field", name: "Length", abbr: "enip.length", ftype: Some("number"), parent: Some("enip"), base: Some("dec"), description: "EtherNet/IP encapsulation payload length" },
    FieldDef { kind: "field", name: "Session handle", abbr: "enip.session_handle", ftype: Some("number"), parent: Some("enip"), base: Some("hex"), description: "EtherNet/IP encapsulation session handle" },
    FieldDef { kind: "field", name: "Status", abbr: "enip.status", ftype: Some("number"), parent: Some("enip"), base: Some("hex"), description: "EtherNet/IP encapsulation status" },
    FieldDef { kind: "field", name: "Options", abbr: "enip.options", ftype: Some("number"), parent: Some("enip"), base: Some("hex"), description: "EtherNet/IP encapsulation options" },
    FieldDef { kind: "field", name: "Message type", abbr: "opcua.message_type", ftype: Some("string"), parent: Some("opcua"), base: None, description: "OPC UA Binary message type" },
    FieldDef { kind: "field", name: "Chunk type", abbr: "opcua.chunk_type", ftype: Some("string"), parent: Some("opcua"), base: None, description: "OPC UA Binary chunk type" },
    FieldDef { kind: "field", name: "Message size", abbr: "opcua.message_size", ftype: Some("number"), parent: Some("opcua"), base: Some("dec"), description: "OPC UA Binary message size" },
    FieldDef { kind: "field", name: "Protocol version", abbr: "opcua.protocol_version", ftype: Some("number"), parent: Some("opcua"), base: Some("dec"), description: "OPC UA HEL or ACK protocol version" },
    FieldDef { kind: "field", name: "Receive buffer size", abbr: "opcua.receive_buffer_size", ftype: Some("number"), parent: Some("opcua"), base: Some("dec"), description: "OPC UA HEL or ACK receive buffer size" },
    FieldDef { kind: "field", name: "Send buffer size", abbr: "opcua.send_buffer_size", ftype: Some("number"), parent: Some("opcua"), base: Some("dec"), description: "OPC UA HEL or ACK send buffer size" },
    FieldDef { kind: "field", name: "Secure channel ID", abbr: "opcua.secure_channel_id", ftype: Some("number"), parent: Some("opcua"), base: Some("dec"), description: "OPC UA secure channel identifier" },
    FieldDef { kind: "field", name: "Protocol version", abbr: "ssh.protocol", ftype: Some("string"), parent: Some("ssh"), base: None, description: "SSH identification protocol version" },
    FieldDef { kind: "field", name: "Software version", abbr: "ssh.softwareversion", ftype: Some("string"), parent: Some("ssh"), base: None, description: "SSH identification software version" },
    FieldDef { kind: "field", name: "Comments", abbr: "ssh.comments", ftype: Some("string"), parent: Some("ssh"), base: None, description: "SSH identification comments" },
    FieldDef { kind: "field", name: "Message code", abbr: "ssh.message_code", ftype: Some("number"), parent: Some("ssh"), base: Some("dec"), description: "SSH binary packet message code when the KEXINIT begins the stream" },
    FieldDef { kind: "field", name: "KEX cookie", abbr: "ssh.kex.cookie", ftype: Some("bytes"), parent: Some("ssh"), base: Some("hex"), description: "SSH_MSG_KEXINIT random cookie" },
    FieldDef { kind: "field", name: "Protocol signature", abbr: "smb.protocol", ftype: Some("string"), parent: Some("smb"), base: None, description: "SMB1 or SMB2 signature" },
    FieldDef { kind: "field", name: "Command", abbr: "smb2.cmd", ftype: Some("number"), parent: Some("smb"), base: Some("dec"), description: "SMB2 command code" },
    FieldDef { kind: "field", name: "Status", abbr: "smb2.nt_status", ftype: Some("number"), parent: Some("smb"), base: Some("hex"), description: "SMB2 NT status" },
    FieldDef { kind: "field", name: "Message ID", abbr: "smb2.msg_id", ftype: Some("number"), parent: Some("smb"), base: Some("dec"), description: "SMB2 message identifier" },
    FieldDef { kind: "field", name: "Tree ID", abbr: "smb2.tree", ftype: Some("number"), parent: Some("smb"), base: Some("dec"), description: "SMB2 tree identifier" },
    FieldDef { kind: "field", name: "Session ID", abbr: "smb2.sesid", ftype: Some("number"), parent: Some("smb"), base: Some("dec"), description: "SMB2 session identifier" },
    FieldDef { kind: "field", name: "Response flag", abbr: "smb2.flags.response", ftype: Some("boolean"), parent: Some("smb"), base: None, description: "SMB2 server response flag" },
    FieldDef { kind: "field", name: "Command", abbr: "smb.cmd", ftype: Some("number"), parent: Some("smb"), base: Some("hex"), description: "SMB1 command code" },
    FieldDef { kind: "field", name: "Tree ID", abbr: "smb.tid", ftype: Some("number"), parent: Some("smb"), base: Some("dec"), description: "SMB1 tree identifier" },
    FieldDef { kind: "field", name: "User ID", abbr: "smb.uid", ftype: Some("number"), parent: Some("smb"), base: Some("dec"), description: "SMB1 user identifier" },
    FieldDef { kind: "field", name: "Response flag", abbr: "smb.flags.response", ftype: Some("boolean"), parent: Some("smb"), base: None, description: "SMB1 server response flag" },
    FieldDef { kind: "field", name: "Command", abbr: "smtp.command", ftype: Some("string"), parent: Some("smtp"), base: None, description: "SMTP client command" },
    FieldDef { kind: "field", name: "Parameter", abbr: "smtp.parameter", ftype: Some("string"), parent: Some("smtp"), base: None, description: "SMTP command argument" },
    FieldDef { kind: "field", name: "Reply code", abbr: "smtp.response.code", ftype: Some("number"), parent: Some("smtp"), base: Some("dec"), description: "SMTP server reply code" },
    FieldDef { kind: "field", name: "Reply text", abbr: "smtp.response", ftype: Some("string"), parent: Some("smtp"), base: None, description: "SMTP server reply text" },
    FieldDef { kind: "field", name: "Negotiation command", abbr: "telnet.command", ftype: Some("string"), parent: Some("telnet"), base: None, description: "Telnet WILL/WONT/DO/DONT/SB command" },
    FieldDef { kind: "field", name: "Option code", abbr: "telnet.option", ftype: Some("number"), parent: Some("telnet"), base: Some("dec"), description: "Telnet option code associated with an IAC command" },
    FieldDef { kind: "field", name: "Method", abbr: "rtsp.method", ftype: Some("string"), parent: Some("rtsp"), base: None, description: "RTSP request method" },
    FieldDef { kind: "field", name: "Request URI", abbr: "rtsp.request.uri", ftype: Some("string"), parent: Some("rtsp"), base: None, description: "RTSP request URI" },
    FieldDef { kind: "field", name: "Version", abbr: "rtsp.version", ftype: Some("string"), parent: Some("rtsp"), base: None, description: "RTSP protocol version" },
    FieldDef { kind: "field", name: "Status code", abbr: "rtsp.status.code", ftype: Some("number"), parent: Some("rtsp"), base: Some("dec"), description: "RTSP response status code" },
    FieldDef { kind: "field", name: "CSeq", abbr: "rtsp.cseq", ftype: Some("string"), parent: Some("rtsp"), base: None, description: "RTSP CSeq header" },
    FieldDef { kind: "field", name: "Session", abbr: "rtsp.session", ftype: Some("string"), parent: Some("rtsp"), base: None, description: "RTSP Session header" },
    FieldDef { kind: "field", name: "Transport", abbr: "rtsp.transport", ftype: Some("string"), parent: Some("rtsp"), base: None, description: "RTSP Transport header" },
    FieldDef { kind: "field", name: "Command", abbr: "irc.command", ftype: Some("string"), parent: Some("irc"), base: None, description: "IRC command or numeric reply token" },
    FieldDef { kind: "field", name: "Prefix nick", abbr: "irc.prefix.nick", ftype: Some("string"), parent: Some("irc"), base: None, description: "IRC source nick from a message prefix" },
    FieldDef { kind: "field", name: "Numeric reply code", abbr: "irc.numeric", ftype: Some("number"), parent: Some("irc"), base: Some("dec"), description: "IRC three-digit numeric reply code" },
    FieldDef { kind: "field", name: "Channel", abbr: "irc.channel", ftype: Some("string"), parent: Some("irc"), base: None, description: "First IRC channel target" },
    FieldDef { kind: "field", name: "Stream to", abbr: "xmpp.stream.to", ftype: Some("string"), parent: Some("xmpp"), base: None, description: "XMPP stream to attribute" },
    FieldDef { kind: "field", name: "Stream from", abbr: "xmpp.stream.from", ftype: Some("string"), parent: Some("xmpp"), base: None, description: "XMPP stream from attribute" },
    FieldDef { kind: "field", name: "Stream version", abbr: "xmpp.stream.version", ftype: Some("string"), parent: Some("xmpp"), base: None, description: "XMPP stream version attribute" },
    FieldDef { kind: "field", name: "Stream namespace", abbr: "xmpp.stream.xmlns", ftype: Some("string"), parent: Some("xmpp"), base: None, description: "XMPP stream default namespace" },
    FieldDef { kind: "field", name: "Stream ID", abbr: "xmpp.stream.id", ftype: Some("string"), parent: Some("xmpp"), base: None, description: "Server XMPP stream ID" },
    FieldDef { kind: "field", name: "Stanza element", abbr: "xmpp.stanza", ftype: Some("string"), parent: Some("xmpp"), base: None, description: "First recognized XMPP stanza element" },
    FieldDef { kind: "field", name: "Session type", abbr: "nbss.type", ftype: Some("number"), parent: Some("nbss"), base: Some("hex"), description: "NetBIOS Session Service message type" },
    FieldDef { kind: "field", name: "Session length", abbr: "nbss.length", ftype: Some("number"), parent: Some("nbss"), base: Some("dec"), description: "NetBIOS Session Service payload length" },
    FieldDef { kind: "field", name: "Called name", abbr: "nbss.called_name", ftype: Some("string"), parent: Some("nbss"), base: None, description: "Decoded first-level NetBIOS called name" },
    FieldDef { kind: "field", name: "Calling name", abbr: "nbss.calling_name", ftype: Some("string"), parent: Some("nbss"), base: None, description: "Decoded first-level NetBIOS calling name" },
    FieldDef { kind: "field", name: "Error code", abbr: "nbss.error", ftype: Some("number"), parent: Some("nbss"), base: Some("hex"), description: "NetBIOS negative session response error code" },
    FieldDef { kind: "field", name: "Version", abbr: "socks.version", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS protocol version" },
    FieldDef { kind: "field", name: "Command", abbr: "socks.command", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS request command" },
    FieldDef { kind: "field", name: "Reply", abbr: "socks.reply", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS5 reply code" },
    FieldDef { kind: "field", name: "Status", abbr: "socks.status", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS4 reply status" },
    FieldDef { kind: "field", name: "Method count", abbr: "socks.nmethods", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS5 greeting method count" },
    FieldDef { kind: "field", name: "Method", abbr: "socks.method", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS5 selected authentication method" },
    FieldDef { kind: "field", name: "Address type", abbr: "socks.atyp", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS5 address type" },
    FieldDef { kind: "field", name: "Address", abbr: "socks.address", ftype: Some("string"), parent: Some("socks"), base: None, description: "SOCKS5 requested address" },
    FieldDef { kind: "field", name: "Destination address", abbr: "socks.dest_addr", ftype: Some("ipv4"), parent: Some("socks"), base: None, description: "SOCKS4 destination IPv4 address" },
    FieldDef { kind: "field", name: "Destination port", abbr: "socks.dest_port", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS4 destination port" },
    FieldDef { kind: "field", name: "Port", abbr: "socks.port", ftype: Some("number"), parent: Some("socks"), base: Some("dec"), description: "SOCKS5 requested port" },
    FieldDef { kind: "field", name: "Response code", abbr: "nntp.response.code", ftype: Some("number"), parent: Some("nntp"), base: Some("dec"), description: "NNTP server response code" },
    FieldDef { kind: "field", name: "Response text", abbr: "nntp.response.text", ftype: Some("string"), parent: Some("nntp"), base: None, description: "NNTP server response text" },
    FieldDef { kind: "field", name: "Command", abbr: "nntp.command", ftype: Some("string"), parent: Some("nntp"), base: None, description: "NNTP client command" },
    FieldDef { kind: "field", name: "Group", abbr: "nntp.group", ftype: Some("string"), parent: Some("nntp"), base: None, description: "Group name from an NNTP GROUP command" },
    FieldDef { kind: "field", name: "Protocol version", abbr: "rsync.version", ftype: Some("number"), parent: Some("rsync"), base: Some("dec"), description: "Rsync daemon protocol version" },
    FieldDef { kind: "field", name: "Module", abbr: "rsync.module", ftype: Some("string"), parent: Some("rsync"), base: None, description: "First rsync client module name" },
    FieldDef { kind: "field", name: "Transaction ID", abbr: "rpc.xid", ftype: Some("number"), parent: Some("rpc"), base: Some("hex"), description: "ONC RPC transaction identifier" },
    FieldDef { kind: "field", name: "Message type", abbr: "rpc.msgtype", ftype: Some("number"), parent: Some("rpc"), base: Some("dec"), description: "ONC RPC CALL or REPLY message type" },
    FieldDef { kind: "field", name: "Program", abbr: "rpc.program", ftype: Some("number"), parent: Some("rpc"), base: Some("dec"), description: "ONC RPC called program number" },
    FieldDef { kind: "field", name: "Version", abbr: "rpc.version", ftype: Some("number"), parent: Some("rpc"), base: Some("dec"), description: "ONC RPC program version" },
    FieldDef { kind: "field", name: "Procedure", abbr: "rpc.procedure", ftype: Some("number"), parent: Some("rpc"), base: Some("dec"), description: "ONC RPC procedure number" },
    FieldDef { kind: "field", name: "Reply status", abbr: "rpc.reply_stat", ftype: Some("number"), parent: Some("rpc"), base: Some("dec"), description: "ONC RPC reply status" },
    FieldDef { kind: "field", name: "Requested program", abbr: "rpc.requested_program", ftype: Some("number"), parent: Some("rpc"), base: Some("dec"), description: "Requested Portmap or Rpcbind program number" },
    FieldDef { kind: "field", name: "Opcode", abbr: "iscsi.opcode", ftype: Some("number"), parent: Some("iscsi"), base: Some("hex"), description: "iSCSI BHS opcode" },
    FieldDef { kind: "field", name: "Immediate", abbr: "iscsi.immediate", ftype: Some("boolean"), parent: Some("iscsi"), base: None, description: "iSCSI immediate flag" },
    FieldDef { kind: "field", name: "Data segment length", abbr: "iscsi.data_segment_length", ftype: Some("number"), parent: Some("iscsi"), base: Some("dec"), description: "iSCSI data segment length" },
    FieldDef { kind: "field", name: "Initiator task tag", abbr: "iscsi.itt", ftype: Some("number"), parent: Some("iscsi"), base: Some("hex"), description: "iSCSI Initiator Task Tag" },
    FieldDef { kind: "field", name: "ISID", abbr: "iscsi.isid", ftype: Some("bytes"), parent: Some("iscsi"), base: Some("hex"), description: "iSCSI Login ISID" },
    FieldDef { kind: "field", name: "TSIH", abbr: "iscsi.tsih", ftype: Some("number"), parent: Some("iscsi"), base: Some("hex"), description: "iSCSI Login TSIH" },
    FieldDef { kind: "field", name: "Status class", abbr: "iscsi.status_class", ftype: Some("number"), parent: Some("iscsi"), base: Some("dec"), description: "iSCSI Login Response status class" },
    FieldDef { kind: "field", name: "Status detail", abbr: "iscsi.status_detail", ftype: Some("number"), parent: Some("iscsi"), base: Some("dec"), description: "iSCSI Login Response status detail" },
    FieldDef { kind: "field", name: "Leap indicator", abbr: "ntp.flags.li", ftype: Some("number"), parent: Some("ntp"), base: Some("dec"), description: "NTP leap indicator" },
    FieldDef { kind: "field", name: "Version", abbr: "ntp.version", ftype: Some("number"), parent: Some("ntp"), base: Some("dec"), description: "NTP version number" },
    FieldDef { kind: "field", name: "Mode", abbr: "ntp.mode", ftype: Some("number"), parent: Some("ntp"), base: Some("dec"), description: "NTP mode code" },
    FieldDef { kind: "field", name: "Mode name", abbr: "ntp.mode_name", ftype: Some("string"), parent: Some("ntp"), base: None, description: "NTP mode label" },
    FieldDef { kind: "field", name: "Stratum", abbr: "ntp.stratum", ftype: Some("number"), parent: Some("ntp"), base: Some("dec"), description: "NTP stratum" },
    FieldDef { kind: "field", name: "Poll", abbr: "ntp.poll", ftype: Some("number"), parent: Some("ntp"), base: Some("dec"), description: "NTP poll interval exponent" },
    FieldDef { kind: "field", name: "Precision", abbr: "ntp.precision", ftype: Some("number"), parent: Some("ntp"), base: Some("dec"), description: "NTP precision exponent" },
    FieldDef { kind: "field", name: "Root delay", abbr: "ntp.root_delay", ftype: Some("number"), parent: Some("ntp"), base: Some("hex"), description: "NTP root delay fixed point value" },
    FieldDef { kind: "field", name: "Root dispersion", abbr: "ntp.root_dispersion", ftype: Some("number"), parent: Some("ntp"), base: Some("hex"), description: "NTP root dispersion fixed point value" },
    FieldDef { kind: "field", name: "Reference ID", abbr: "ntp.reference_id", ftype: Some("bytes"), parent: Some("ntp"), base: Some("hex"), description: "NTP reference identifier" },
    FieldDef { kind: "field", name: "Reference timestamp", abbr: "ntp.reference_timestamp", ftype: Some("number"), parent: Some("ntp"), base: Some("hex"), description: "NTP reference timestamp" },
    FieldDef { kind: "field", name: "Originate timestamp", abbr: "ntp.originate_timestamp", ftype: Some("number"), parent: Some("ntp"), base: Some("hex"), description: "NTP originate timestamp" },
    FieldDef { kind: "field", name: "Receive timestamp", abbr: "ntp.receive_timestamp", ftype: Some("number"), parent: Some("ntp"), base: Some("hex"), description: "NTP receive timestamp" },
    FieldDef { kind: "field", name: "Transmit timestamp", abbr: "ntp.transmit_timestamp", ftype: Some("number"), parent: Some("ntp"), base: Some("hex"), description: "NTP transmit timestamp" },
    FieldDef { kind: "field", name: "Version", abbr: "snmp.version", ftype: Some("number"), parent: Some("snmp"), base: Some("dec"), description: "SNMP version integer" },
    FieldDef { kind: "field", name: "Community", abbr: "snmp.community", ftype: Some("string"), parent: Some("snmp"), base: None, description: "SNMP community string" },
    FieldDef { kind: "field", name: "PDU type", abbr: "snmp.pdu_type", ftype: Some("number"), parent: Some("snmp"), base: Some("hex"), description: "SNMP PDU BER tag" },
    FieldDef { kind: "field", name: "PDU name", abbr: "snmp.pdu_name", ftype: Some("string"), parent: Some("snmp"), base: None, description: "SNMP PDU type label" },
    FieldDef { kind: "field", name: "Request ID", abbr: "snmp.request_id", ftype: Some("number"), parent: Some("snmp"), base: Some("dec"), description: "SNMP request identifier" },
    FieldDef { kind: "field", name: "Error status", abbr: "snmp.error_status", ftype: Some("number"), parent: Some("snmp"), base: Some("dec"), description: "SNMP PDU error status" },
    FieldDef { kind: "field", name: "Error index", abbr: "snmp.error_index", ftype: Some("number"), parent: Some("snmp"), base: Some("dec"), description: "SNMP PDU error index" },
    FieldDef { kind: "field", name: "Variable binding count", abbr: "snmp.varbind_count", ftype: Some("number"), parent: Some("snmp"), base: Some("dec"), description: "Number of parsed SNMP variable bindings" },
    FieldDef { kind: "field", name: "Variable binding OID", abbr: "snmp.varbind_oid", ftype: Some("string"), parent: Some("snmp"), base: None, description: "SNMP variable binding object identifier" },
    FieldDef { kind: "field", name: "Command", abbr: "ftp.command", ftype: Some("string"), parent: Some("ftp"), base: None, description: "FTP command token" },
    FieldDef { kind: "field", name: "Argument", abbr: "ftp.argument", ftype: Some("string"), parent: Some("ftp"), base: None, description: "FTP command argument" },
    FieldDef { kind: "field", name: "Reply code", abbr: "ftp.response.code", ftype: Some("number"), parent: Some("ftp"), base: Some("dec"), description: "FTP reply code" },
    FieldDef { kind: "field", name: "Reply", abbr: "ftp.response", ftype: Some("string"), parent: Some("ftp"), base: None, description: "FTP reply line" },
    FieldDef { kind: "field", name: "Command", abbr: "imap.command", ftype: Some("string"), parent: Some("imap"), base: None, description: "IMAP command token" },
    FieldDef { kind: "field", name: "Argument", abbr: "imap.argument", ftype: Some("string"), parent: Some("imap"), base: None, description: "IMAP command arguments" },
    FieldDef { kind: "field", name: "Tag", abbr: "imap.tag", ftype: Some("string"), parent: Some("imap"), base: None, description: "IMAP command tag" },
    FieldDef { kind: "field", name: "Reply", abbr: "imap.response", ftype: Some("string"), parent: Some("imap"), base: None, description: "IMAP response line" },
    FieldDef { kind: "field", name: "Command", abbr: "pop.command", ftype: Some("string"), parent: Some("pop"), base: None, description: "POP3 command token" },
    FieldDef { kind: "field", name: "Argument", abbr: "pop.argument", ftype: Some("string"), parent: Some("pop"), base: None, description: "POP3 command arguments" },
    FieldDef { kind: "field", name: "Reply", abbr: "pop.response", ftype: Some("string"), parent: Some("pop"), base: None, description: "POP3 response line" },
    FieldDef { kind: "field", name: "Message type", abbr: "mqtt.msgtype", ftype: Some("number"), parent: Some("mqtt"), base: Some("dec"), description: "MQTT fixed-header control packet type" },
    FieldDef { kind: "field", name: "Duplicate delivery", abbr: "mqtt.dup", ftype: Some("boolean"), parent: Some("mqtt"), base: None, description: "MQTT fixed-header DUP bit" },
    FieldDef { kind: "field", name: "Quality of service", abbr: "mqtt.qos", ftype: Some("number"), parent: Some("mqtt"), base: Some("dec"), description: "MQTT fixed-header QoS bits" },
    FieldDef { kind: "field", name: "Retain", abbr: "mqtt.retain", ftype: Some("boolean"), parent: Some("mqtt"), base: None, description: "MQTT fixed-header RETAIN bit" },
    FieldDef { kind: "field", name: "Remaining length", abbr: "mqtt.len", ftype: Some("number"), parent: Some("mqtt"), base: Some("dec"), description: "MQTT remaining length value" },
    FieldDef { kind: "field", name: "Protocol name", abbr: "mqtt.proto_name", ftype: Some("string"), parent: Some("mqtt"), base: None, description: "MQTT CONNECT protocol name" },
    FieldDef { kind: "field", name: "Protocol level", abbr: "mqtt.proto_level", ftype: Some("number"), parent: Some("mqtt"), base: Some("dec"), description: "MQTT CONNECT protocol level" },
    FieldDef { kind: "field", name: "Client identifier", abbr: "mqtt.clientid", ftype: Some("string"), parent: Some("mqtt"), base: None, description: "MQTT CONNECT client identifier" },
    FieldDef { kind: "field", name: "Topic name", abbr: "mqtt.topic", ftype: Some("string"), parent: Some("mqtt"), base: None, description: "MQTT PUBLISH topic name" },
    FieldDef { kind: "field", name: "Message ID", abbr: "ldap.message_id", ftype: Some("number"), parent: Some("ldap"), base: Some("dec"), description: "LDAP message identifier" },
    FieldDef { kind: "field", name: "Operation tag", abbr: "ldap.op", ftype: Some("number"), parent: Some("ldap"), base: Some("hex"), description: "LDAP protocol operation BER tag" },
    FieldDef { kind: "field", name: "Bind version", abbr: "ldap.bind.version", ftype: Some("number"), parent: Some("ldap"), base: Some("dec"), description: "LDAP BindRequest version integer" },
    FieldDef { kind: "field", name: "Method", abbr: "sip.Method", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP request method" },
    FieldDef { kind: "field", name: "Request URI", abbr: "sip.Request-URI", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP request target" },
    FieldDef { kind: "field", name: "Status code", abbr: "sip.Status-Code", ftype: Some("number"), parent: Some("sip"), base: Some("dec"), description: "SIP response status code" },
    FieldDef { kind: "field", name: "Version", abbr: "sip.version", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP message version" },
    FieldDef { kind: "field", name: "Call ID", abbr: "sip.Call-ID", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP Call-ID header" },
    FieldDef { kind: "field", name: "CSeq", abbr: "sip.CSeq", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP CSeq header" },
    FieldDef { kind: "field", name: "From", abbr: "sip.from", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP From header" },
    FieldDef { kind: "field", name: "To", abbr: "sip.to", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP To header" },
    FieldDef { kind: "field", name: "Via", abbr: "sip.via", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP Via header" },
    FieldDef { kind: "field", name: "Content type", abbr: "sip.Content-Type", ftype: Some("string"), parent: Some("sip"), base: None, description: "SIP Content-Type header" },
    FieldDef { kind: "field", name: "Version", abbr: "coap.version", ftype: Some("number"), parent: Some("coap"), base: Some("dec"), description: "CoAP version from the base header" },
    FieldDef { kind: "field", name: "Type", abbr: "coap.type", ftype: Some("number"), parent: Some("coap"), base: Some("dec"), description: "CoAP message type code" },
    FieldDef { kind: "field", name: "Token length", abbr: "coap.token_length", ftype: Some("number"), parent: Some("coap"), base: Some("dec"), description: "CoAP token length" },
    FieldDef { kind: "field", name: "Code", abbr: "coap.code", ftype: Some("string"), parent: Some("coap"), base: None, description: "CoAP class.detail code" },
    FieldDef { kind: "field", name: "Message ID", abbr: "coap.message_id", ftype: Some("number"), parent: Some("coap"), base: Some("dec"), description: "CoAP message identifier" },
    FieldDef { kind: "field", name: "Token", abbr: "coap.token", ftype: Some("bytes"), parent: Some("coap"), base: Some("hex"), description: "CoAP token bytes" },
    FieldDef { kind: "field", name: "Payload", abbr: "coap.payload", ftype: Some("bytes"), parent: Some("coap"), base: Some("hex"), description: "CoAP bytes after the payload marker" },
    FieldDef { kind: "field", name: "Transaction ID", abbr: "mbtcp.trans_id", ftype: Some("number"), parent: Some("mbtcp"), base: Some("dec"), description: "Modbus TCP transaction identifier" },
    FieldDef { kind: "field", name: "Protocol ID", abbr: "mbtcp.proto_id", ftype: Some("number"), parent: Some("mbtcp"), base: Some("dec"), description: "Modbus TCP protocol identifier" },
    FieldDef { kind: "field", name: "Length", abbr: "mbtcp.len", ftype: Some("number"), parent: Some("mbtcp"), base: Some("dec"), description: "Modbus TCP MBAP length" },
    FieldDef { kind: "field", name: "Unit ID", abbr: "mbtcp.unit_id", ftype: Some("number"), parent: Some("mbtcp"), base: Some("dec"), description: "Modbus TCP unit identifier" },
    FieldDef { kind: "field", name: "Function code", abbr: "mbtcp.func_code", ftype: Some("number"), parent: Some("mbtcp"), base: Some("hex"), description: "Modbus function code" },
    FieldDef { kind: "field", name: "Exception code", abbr: "mbtcp.exception_code", ftype: Some("number"), parent: Some("mbtcp"), base: Some("dec"), description: "Modbus exception code in an error response" },
    FieldDef { kind: "field", name: "RESP type", abbr: "redis.type", ftype: Some("string"), parent: Some("redis"), base: None, description: "RESP type marker" },
    FieldDef { kind: "field", name: "Text", abbr: "redis.text", ftype: Some("string"), parent: Some("redis"), base: None, description: "RESP simple string or error line" },
    FieldDef { kind: "field", name: "Integer", abbr: "redis.integer", ftype: Some("number"), parent: Some("redis"), base: Some("dec"), description: "RESP integer value" },
    FieldDef { kind: "field", name: "Bulk length", abbr: "redis.bulk_length", ftype: Some("number"), parent: Some("redis"), base: Some("dec"), description: "RESP bulk string length" },
    FieldDef { kind: "field", name: "Array length", abbr: "redis.array_length", ftype: Some("number"), parent: Some("redis"), base: Some("dec"), description: "RESP array element count" },
    FieldDef { kind: "field", name: "Command", abbr: "redis.command", ftype: Some("string"), parent: Some("redis"), base: None, description: "Redis inline command or first printable bulk string" },
    FieldDef { kind: "field", name: "Argument", abbr: "redis.argument", ftype: Some("string"), parent: Some("redis"), base: None, description: "First Redis inline argument" },
    FieldDef { kind: "field", name: "Packet length", abbr: "mysql.packet_length", ftype: Some("number"), parent: Some("mysql"), base: Some("dec"), description: "MySQL packet payload length" },
    FieldDef { kind: "field", name: "Packet number", abbr: "mysql.packet_number", ftype: Some("number"), parent: Some("mysql"), base: Some("dec"), description: "MySQL packet sequence number" },
    FieldDef { kind: "field", name: "Protocol version", abbr: "mysql.protocol_version", ftype: Some("number"), parent: Some("mysql"), base: Some("dec"), description: "MySQL server protocol version byte" },
    FieldDef { kind: "field", name: "Server version", abbr: "mysql.server_version", ftype: Some("string"), parent: Some("mysql"), base: None, description: "MySQL handshake server version string" },
    FieldDef { kind: "field", name: "Thread ID", abbr: "mysql.thread_id", ftype: Some("number"), parent: Some("mysql"), base: Some("dec"), description: "MySQL handshake connection identifier" },
    FieldDef { kind: "field", name: "Command byte", abbr: "mysql.command", ftype: Some("number"), parent: Some("mysql"), base: Some("hex"), description: "First byte of a non-handshake MySQL packet payload" },
    FieldDef { kind: "field", name: "Startup length", abbr: "pgsql.startup_length", ftype: Some("number"), parent: Some("pgsql"), base: Some("dec"), description: "PostgreSQL startup or special request length" },
    FieldDef { kind: "field", name: "Startup code", abbr: "pgsql.startup_code", ftype: Some("number"), parent: Some("pgsql"), base: Some("dec"), description: "PostgreSQL protocol version or special request code" },
    FieldDef { kind: "field", name: "Message type", abbr: "pgsql.message_type", ftype: Some("string"), parent: Some("pgsql"), base: None, description: "PostgreSQL typed message tag" },
    FieldDef { kind: "field", name: "Message length", abbr: "pgsql.message_length", ftype: Some("number"), parent: Some("pgsql"), base: Some("dec"), description: "PostgreSQL typed message length" },
    FieldDef { kind: "field", name: "Message type", abbr: "kerberos.msg_type", ftype: Some("number"), parent: Some("kerberos"), base: Some("dec"), description: "Kerberos application tag mapped to its message number" },
    FieldDef { kind: "field", name: "PDU length", abbr: "kerberos.pdu_length", ftype: Some("number"), parent: Some("kerberos"), base: Some("dec"), description: "BER content length of the outer Kerberos application PDU" },
    FieldDef { kind: "field", name: "TPKT version", abbr: "rdp.tpkt.version", ftype: Some("number"), parent: Some("rdp"), base: Some("dec"), description: "TPKT version byte" },
    FieldDef { kind: "field", name: "TPKT length", abbr: "rdp.tpkt.length", ftype: Some("number"), parent: Some("rdp"), base: Some("dec"), description: "TPKT total packet length" },
    FieldDef { kind: "field", name: "X.224 type", abbr: "rdp.x224.type", ftype: Some("string"), parent: Some("rdp"), base: None, description: "Recognized X.224 connection-request TPDU" },
    FieldDef { kind: "field", name: "Destination reference", abbr: "rdp.x224.destination_reference", ftype: Some("number"), parent: Some("rdp"), base: Some("dec"), description: "X.224 connection-request destination reference" },
    FieldDef { kind: "field", name: "Source reference", abbr: "rdp.x224.source_reference", ftype: Some("number"), parent: Some("rdp"), base: Some("dec"), description: "X.224 connection-request source reference" },
    FieldDef { kind: "field", name: "Class", abbr: "rdp.x224.class", ftype: Some("number"), parent: Some("rdp"), base: Some("dec"), description: "X.224 requested class/options low nibble" },
    FieldDef { kind: "field", name: "Source port", abbr: "sctp.srcport", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "SCTP source port" },
    FieldDef { kind: "field", name: "Destination port", abbr: "sctp.dstport", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "SCTP destination port" },
    FieldDef { kind: "field", name: "Verification tag", abbr: "sctp.verification_tag", ftype: Some("number"), parent: Some("sctp"), base: Some("hex"), description: "SCTP common header verification tag" },
    FieldDef { kind: "field", name: "Checksum", abbr: "sctp.checksum", ftype: Some("number"), parent: Some("sctp"), base: Some("hex"), description: "SCTP common header checksum" },
    FieldDef { kind: "field", name: "Chunk type", abbr: "sctp.chunk_type", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "SCTP chunk type code" },
    FieldDef { kind: "field", name: "Chunk flags", abbr: "sctp.chunk_flags", ftype: Some("number"), parent: Some("sctp"), base: Some("hex"), description: "SCTP chunk flags" },
    FieldDef { kind: "field", name: "Chunk count", abbr: "sctp.chunk_count", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "Number of complete SCTP chunks" },
    FieldDef { kind: "field", name: "DATA TSN", abbr: "sctp.data_tsn", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "SCTP DATA transmission sequence number" },
    FieldDef { kind: "field", name: "DATA stream ID", abbr: "sctp.data_stream_id", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "SCTP DATA stream identifier" },
    FieldDef { kind: "field", name: "DATA stream sequence", abbr: "sctp.data_stream_seq", ftype: Some("number"), parent: Some("sctp"), base: Some("dec"), description: "SCTP DATA stream sequence number" },
    FieldDef { kind: "field", name: "DATA payload", abbr: "sctp.data_payload", ftype: Some("bytes"), parent: Some("sctp"), base: Some("hex"), description: "SCTP DATA chunk user payload" },
    FieldDef { kind: "protocol", name: "Ethernet", abbr: "eth", ftype: None, parent: None, base: None, description: "Ethernet II header" },
    FieldDef { kind: "protocol", name: "IPv4", abbr: "ip", ftype: None, parent: None, base: None, description: "Internet Protocol version 4" },
    FieldDef { kind: "protocol", name: "IPv6", abbr: "ipv6", ftype: None, parent: None, base: None, description: "Internet Protocol version 6" },
    FieldDef { kind: "protocol", name: "TCP", abbr: "tcp", ftype: None, parent: None, base: None, description: "Transmission Control Protocol" },
    FieldDef { kind: "protocol", name: "UDP", abbr: "udp", ftype: None, parent: None, base: None, description: "User Datagram Protocol" },
    FieldDef { kind: "protocol", name: "DNS", abbr: "dns", ftype: None, parent: None, base: None, description: "Domain Name System" },
    FieldDef { kind: "protocol", name: "TLS", abbr: "tls", ftype: None, parent: None, base: None, description: "TLS record and handshake" },
    FieldDef { kind: "protocol", name: "HTTP", abbr: "http", ftype: None, parent: None, base: None, description: "HTTP/1.x" },
    FieldDef { kind: "protocol", name: "HTTP2", abbr: "http2", ftype: None, parent: None, base: None, description: "HTTP/2 frames and HPACK" },
    FieldDef { kind: "protocol", name: "QUIC", abbr: "quic", ftype: None, parent: None, base: None, description: "QUIC long and short headers" },
    FieldDef { kind: "field", name: "Frame number", abbr: "frame.number", ftype: Some("number"), parent: Some("frame"), base: Some("dec"), description: "Capture frame number starting at 1" },
    FieldDef { kind: "field", name: "Protocols", abbr: "frame.protocols", ftype: Some("string"), parent: Some("frame"), base: None, description: "Colon-separated protocol stack" },
    FieldDef { kind: "field", name: "Source", abbr: "eth.src", ftype: Some("string"), parent: Some("eth"), base: None, description: "Ethernet source" },
    FieldDef { kind: "field", name: "Destination", abbr: "eth.dst", ftype: Some("string"), parent: Some("eth"), base: None, description: "Ethernet destination" },
    FieldDef { kind: "field", name: "Type", abbr: "eth.type", ftype: Some("number"), parent: Some("eth"), base: Some("hex"), description: "Ethernet type" },
    FieldDef { kind: "field", name: "Source", abbr: "ip.src", ftype: Some("string"), parent: Some("ip"), base: None, description: "IPv4 source" },
    FieldDef { kind: "field", name: "Destination", abbr: "ip.dst", ftype: Some("string"), parent: Some("ip"), base: None, description: "IPv4 destination" },
    FieldDef { kind: "field", name: "Address", abbr: "ip.addr", ftype: Some("string"), parent: Some("ip"), base: None, description: "IPv4 source or destination" },
    FieldDef { kind: "field", name: "Protocol", abbr: "ip.proto", ftype: Some("number"), parent: Some("ip"), base: Some("dec"), description: "IP protocol number" },
    FieldDef { kind: "field", name: "Source", abbr: "ipv6.src", ftype: Some("string"), parent: Some("ipv6"), base: None, description: "IPv6 source" },
    FieldDef { kind: "field", name: "Destination", abbr: "ipv6.dst", ftype: Some("string"), parent: Some("ipv6"), base: None, description: "IPv6 destination" },
    FieldDef { kind: "field", name: "Address", abbr: "ipv6.addr", ftype: Some("string"), parent: Some("ipv6"), base: None, description: "IPv6 source or destination" },
    FieldDef { kind: "field", name: "Next header", abbr: "ipv6.nxt", ftype: Some("number"), parent: Some("ipv6"), base: Some("dec"), description: "IPv6 next header" },
    FieldDef { kind: "field", name: "Source port", abbr: "tcp.srcport", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP source port" },
    FieldDef { kind: "field", name: "Destination port", abbr: "tcp.dstport", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP destination port" },
    FieldDef { kind: "field", name: "Port", abbr: "tcp.port", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP source or destination port" },
    FieldDef { kind: "field", name: "Payload", abbr: "tcp.payload", ftype: Some("bytes"), parent: Some("tcp"), base: Some("hex"), description: "TCP payload bytes" },
    FieldDef { kind: "field", name: "Stream", abbr: "tcp.stream", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP stream index" },
    FieldDef { kind: "field", name: "Source port", abbr: "udp.srcport", ftype: Some("number"), parent: Some("udp"), base: Some("dec"), description: "UDP source port" },
    FieldDef { kind: "field", name: "Destination port", abbr: "udp.dstport", ftype: Some("number"), parent: Some("udp"), base: Some("dec"), description: "UDP destination port" },
    FieldDef { kind: "field", name: "Port", abbr: "udp.port", ftype: Some("number"), parent: Some("udp"), base: Some("dec"), description: "UDP source or destination port" },
    FieldDef { kind: "field", name: "Payload", abbr: "udp.payload", ftype: Some("bytes"), parent: Some("udp"), base: Some("hex"), description: "UDP payload bytes" },
    FieldDef { kind: "field", name: "Query", abbr: "dns.qry.name", ftype: Some("string"), parent: Some("dns"), base: None, description: "DNS question name" },
    FieldDef { kind: "field", name: "Type", abbr: "dns.qry.type", ftype: Some("number"), parent: Some("dns"), base: Some("dec"), description: "DNS question type" },
    FieldDef { kind: "field", name: "Class", abbr: "dns.qry.class", ftype: Some("number"), parent: Some("dns"), base: Some("hex"), description: "DNS question class" },
    FieldDef { kind: "field", name: "Address", abbr: "dns.a", ftype: Some("string"), parent: Some("dns"), base: None, description: "DNS A answer" },
    FieldDef { kind: "field", name: "Address", abbr: "dns.aaaa", ftype: Some("string"), parent: Some("dns"), base: None, description: "DNS AAAA answer" },
    FieldDef { kind: "field", name: "Server name", abbr: "tls.handshake.extensions_server_name", ftype: Some("string"), parent: Some("tls"), base: None, description: "TLS server name indication" },
    FieldDef { kind: "field", name: "Method", abbr: "http.request.method", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP request method" },
    FieldDef { kind: "field", name: "URI", abbr: "http.request.uri", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP request target" },
    FieldDef { kind: "field", name: "Full URI", abbr: "http.request.full_uri", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP request URI with host" },
    FieldDef { kind: "field", name: "Host", abbr: "http.host", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP host" },
    FieldDef { kind: "field", name: "Response version", abbr: "http.response.version", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP response version" },
    FieldDef { kind: "field", name: "Response code", abbr: "http.response.code", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP response status code" },
    FieldDef { kind: "field", name: "Response phrase", abbr: "http.response.phrase", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP response reason phrase" },
    FieldDef { kind: "field", name: "Response line", abbr: "http.response.line", ftype: Some("string"), parent: Some("http"), base: None, description: "HTTP response status line" },
    FieldDef { kind: "field", name: "Header", abbr: "http2.header", ftype: Some("string"), parent: Some("http2"), base: None, description: "HTTP/2 header decoded with HPACK" },
    FieldDef { kind: "field", name: "Version", abbr: "quic.version", ftype: Some("number"), parent: Some("quic"), base: Some("hex"), description: "QUIC version" },
    FieldDef { kind: "field", name: "Destination connection", abbr: "quic.dcid", ftype: Some("bytes"), parent: Some("quic"), base: Some("hex"), description: "QUIC destination connection id" },
    FieldDef { kind: "field", name: "Source connection", abbr: "quic.scid", ftype: Some("bytes"), parent: Some("quic"), base: Some("hex"), description: "QUIC source connection id" },
    FieldDef { kind: "field", name: "Packet number", abbr: "quic.packet_number", ftype: Some("number"), parent: Some("quic"), base: Some("dec"), description: "QUIC packet number reconstructed from the truncated wire value and packet-number-space history" },
    FieldDef { kind: "field", name: "Data", abbr: "data.data", ftype: Some("bytes"), parent: Some("data"), base: Some("hex"), description: "Recovered or transport payload" },
    FieldDef { kind: "protocol", name: "Frame", abbr: "frame", ftype: None, parent: None, base: None, description: "Capture frame metadata" },
    FieldDef { kind: "protocol", name: "Protocol Identity", abbr: "identity", ftype: None, parent: None, base: None, description: "Receipt describing how the application protocol of a stream was selected" },
    FieldDef { kind: "field", name: "Protocol", abbr: "identity.protocol", ftype: Some("string"), parent: Some("identity"), base: None, description: "Application protocol selected for the stream" },
    FieldDef { kind: "field", name: "Selection method", abbr: "identity.method", ftype: Some("string"), parent: Some("identity"), base: None, description: "Payload signature, payload signature corroborated by a port, or port only" },
    FieldDef { kind: "field", name: "Payload signature", abbr: "identity.signature", ftype: Some("string"), parent: Some("identity"), base: None, description: "The payload reading that verified, or none when only ports pointed at the protocol" },
    FieldDef { kind: "field", name: "Port agreement", abbr: "identity.port_agrees", ftype: Some("boolean"), parent: Some("identity"), base: None, description: "Whether a transport port of the flow belongs to the selected protocol" },
    FieldDef { kind: "field", name: "Tied candidates", abbr: "identity.tied", ftype: Some("string"), parent: Some("identity"), base: None, description: "Other protocols whose payload signature verified on the same bytes" },
    FieldDef { kind: "field", name: "Tie breaker", abbr: "identity.tie_break", ftype: Some("string"), parent: Some("identity"), base: None, description: "Whether a tied selection was settled by a port of the flow or by catalog order" },
    FieldDef { kind: "protocol", name: "Data", abbr: "data", ftype: None, parent: None, base: None, description: "Undissected or recovered payload bytes" },
    FieldDef { kind: "protocol", name: "802.1Q VLAN", abbr: "vlan", ftype: None, parent: None, base: None, description: "IEEE 802.1Q / 802.1ad VLAN tag" },
    FieldDef { kind: "protocol", name: "ARP", abbr: "arp", ftype: None, parent: None, base: None, description: "Address Resolution Protocol (RFC 826)" },
    FieldDef { kind: "protocol", name: "ICMP", abbr: "icmp", ftype: None, parent: None, base: None, description: "Internet Control Message Protocol (RFC 792)" },
    FieldDef { kind: "protocol", name: "ICMPv6", abbr: "icmpv6", ftype: None, parent: None, base: None, description: "Internet Control Message Protocol for IPv6 (RFC 4443)" },
    FieldDef { kind: "field", name: "Frame length on the wire", abbr: "frame.len", ftype: Some("number"), parent: Some("frame"), base: Some("dec"), description: "Original packet length" },
    FieldDef { kind: "field", name: "Frame length stored into the capture file", abbr: "frame.cap_len", ftype: Some("number"), parent: Some("frame"), base: Some("dec"), description: "Captured packet length" },
    FieldDef { kind: "field", name: "Epoch arrival time", abbr: "frame.time_epoch", ftype: Some("number"), parent: Some("frame"), base: Some("dec"), description: "Seconds since 1970-01-01 UTC with nanosecond fraction" },
    FieldDef { kind: "field", name: "Time since reference or first frame", abbr: "frame.time_relative", ftype: Some("number"), parent: Some("frame"), base: Some("dec"), description: "Seconds since the first timestamped frame" },
    FieldDef { kind: "field", name: "ID", abbr: "vlan.id", ftype: Some("number"), parent: Some("vlan"), base: Some("dec"), description: "VLAN identifier" },
    FieldDef { kind: "field", name: "Priority", abbr: "vlan.priority", ftype: Some("number"), parent: Some("vlan"), base: Some("dec"), description: "VLAN priority code point" },
    FieldDef { kind: "field", name: "Opcode", abbr: "arp.opcode", ftype: Some("number"), parent: Some("arp"), base: Some("dec"), description: "ARP opcode (1 request, 2 reply)" },
    FieldDef { kind: "field", name: "Sender MAC address", abbr: "arp.src.hw_mac", ftype: Some("ether"), parent: Some("arp"), base: None, description: "ARP sender hardware address" },
    FieldDef { kind: "field", name: "Sender IP address", abbr: "arp.src.proto_ipv4", ftype: Some("ipv4"), parent: Some("arp"), base: None, description: "ARP sender protocol address" },
    FieldDef { kind: "field", name: "Target MAC address", abbr: "arp.dst.hw_mac", ftype: Some("ether"), parent: Some("arp"), base: None, description: "ARP target hardware address" },
    FieldDef { kind: "field", name: "Target IP address", abbr: "arp.dst.proto_ipv4", ftype: Some("ipv4"), parent: Some("arp"), base: None, description: "ARP target protocol address" },
    FieldDef { kind: "field", name: "Time to Live", abbr: "ip.ttl", ftype: Some("number"), parent: Some("ip"), base: Some("dec"), description: "IPv4 time to live" },
    FieldDef { kind: "field", name: "Total Length", abbr: "ip.len", ftype: Some("number"), parent: Some("ip"), base: Some("dec"), description: "IPv4 total length" },
    FieldDef { kind: "field", name: "Identification", abbr: "ip.id", ftype: Some("number"), parent: Some("ip"), base: Some("hex"), description: "IPv4 identification" },
    FieldDef { kind: "field", name: "Header Length", abbr: "ip.hdr_len", ftype: Some("number"), parent: Some("ip"), base: Some("dec"), description: "IPv4 header length in bytes" },
    FieldDef { kind: "field", name: "Don't fragment", abbr: "ip.flags.df", ftype: Some("boolean"), parent: Some("ip"), base: None, description: "IPv4 don't-fragment flag" },
    FieldDef { kind: "field", name: "More fragments", abbr: "ip.flags.mf", ftype: Some("boolean"), parent: Some("ip"), base: None, description: "IPv4 more-fragments flag" },
    FieldDef { kind: "field", name: "Fragment Offset", abbr: "ip.frag_offset", ftype: Some("number"), parent: Some("ip"), base: Some("dec"), description: "IPv4 fragment offset in bytes" },
    FieldDef { kind: "field", name: "Hop Limit", abbr: "ipv6.hlim", ftype: Some("number"), parent: Some("ipv6"), base: Some("dec"), description: "IPv6 hop limit" },
    FieldDef { kind: "field", name: "Payload Length", abbr: "ipv6.plen", ftype: Some("number"), parent: Some("ipv6"), base: Some("dec"), description: "IPv6 payload length" },
    FieldDef { kind: "field", name: "Flow Label", abbr: "ipv6.flow", ftype: Some("number"), parent: Some("ipv6"), base: Some("hex"), description: "IPv6 flow label" },
    FieldDef { kind: "field", name: "Sequence Number (raw)", abbr: "tcp.seq_raw", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP sequence number as carried on the wire" },
    FieldDef { kind: "field", name: "Acknowledgment number (raw)", abbr: "tcp.ack_raw", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP acknowledgment number as carried on the wire" },
    FieldDef { kind: "field", name: "Header Length", abbr: "tcp.hdr_len", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP header length in bytes" },
    FieldDef { kind: "field", name: "Flags", abbr: "tcp.flags", ftype: Some("number"), parent: Some("tcp"), base: Some("hex"), description: "TCP flags (12 bits)" },
    FieldDef { kind: "field", name: "Syn", abbr: "tcp.flags.syn", ftype: Some("boolean"), parent: Some("tcp"), base: None, description: "TCP SYN flag" },
    FieldDef { kind: "field", name: "Acknowledgment", abbr: "tcp.flags.ack", ftype: Some("boolean"), parent: Some("tcp"), base: None, description: "TCP ACK flag" },
    FieldDef { kind: "field", name: "Fin", abbr: "tcp.flags.fin", ftype: Some("boolean"), parent: Some("tcp"), base: None, description: "TCP FIN flag" },
    FieldDef { kind: "field", name: "Reset", abbr: "tcp.flags.reset", ftype: Some("boolean"), parent: Some("tcp"), base: None, description: "TCP RST flag" },
    FieldDef { kind: "field", name: "Push", abbr: "tcp.flags.push", ftype: Some("boolean"), parent: Some("tcp"), base: None, description: "TCP PSH flag" },
    FieldDef { kind: "field", name: "Urgent", abbr: "tcp.flags.urg", ftype: Some("boolean"), parent: Some("tcp"), base: None, description: "TCP URG flag" },
    FieldDef { kind: "field", name: "Window", abbr: "tcp.window_size_value", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP window field before scaling" },
    FieldDef { kind: "field", name: "TCP Segment Len", abbr: "tcp.len", ftype: Some("number"), parent: Some("tcp"), base: Some("dec"), description: "TCP payload length in this segment" },
    FieldDef { kind: "field", name: "Length", abbr: "udp.length", ftype: Some("number"), parent: Some("udp"), base: Some("dec"), description: "UDP length field" },
    FieldDef { kind: "field", name: "Type", abbr: "icmp.type", ftype: Some("number"), parent: Some("icmp"), base: Some("dec"), description: "ICMP message type" },
    FieldDef { kind: "field", name: "Code", abbr: "icmp.code", ftype: Some("number"), parent: Some("icmp"), base: Some("dec"), description: "ICMP message code" },
    FieldDef { kind: "field", name: "Type", abbr: "icmpv6.type", ftype: Some("number"), parent: Some("icmpv6"), base: Some("dec"), description: "ICMPv6 message type" },
    FieldDef { kind: "field", name: "Code", abbr: "icmpv6.code", ftype: Some("number"), parent: Some("icmpv6"), base: Some("dec"), description: "ICMPv6 message code" },
    FieldDef { kind: "protocol", name: "USB", abbr: "usb", ftype: None, parent: None, base: None, description: "USB URB from USBPcap (LINKTYPE 249) or Linux usbmon (LINKTYPE 189/220)" },
    FieldDef { kind: "field", name: "Source", abbr: "usb.src", ftype: Some("string"), parent: Some("usb"), base: None, description: "host or bus.device.endpoint" },
    FieldDef { kind: "field", name: "Destination", abbr: "usb.dst", ftype: Some("string"), parent: Some("usb"), base: None, description: "host or bus.device.endpoint" },
    FieldDef { kind: "field", name: "Source or Destination", abbr: "usb.addr", ftype: Some("string"), parent: Some("usb"), base: None, description: "USB source or destination" },
    FieldDef { kind: "field", name: "Bus id", abbr: "usb.bus_id", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "USB bus number" },
    FieldDef { kind: "field", name: "Device address", abbr: "usb.device_address", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "USB device address" },
    FieldDef { kind: "field", name: "Endpoint", abbr: "usb.endpoint_address", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "USB endpoint address including the direction bit" },
    FieldDef { kind: "field", name: "Direction", abbr: "usb.endpoint_address.direction", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Endpoint direction (1 IN, 0 OUT)" },
    FieldDef { kind: "field", name: "Endpoint number", abbr: "usb.endpoint_address.number", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Endpoint number" },
    FieldDef { kind: "field", name: "URB transfer type", abbr: "usb.transfer_type", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "0 isochronous, 1 interrupt, 2 control, 3 bulk" },
    FieldDef { kind: "field", name: "URB transfer type name", abbr: "usb.transfer_type.name", ftype: Some("string"), parent: Some("usb"), base: None, description: "isochronous, interrupt, control or bulk" },
    FieldDef { kind: "field", name: "IRP ID", abbr: "usb.irp_id", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "USBPcap IRP identifier" },
    FieldDef { kind: "field", name: "IRP USBD_STATUS", abbr: "usb.usbd_status", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "USBPcap USBD status" },
    FieldDef { kind: "field", name: "URB Function", abbr: "usb.function", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "USBPcap URB function code" },
    FieldDef { kind: "field", name: "IRP direction", abbr: "usb.irp_info.direction", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "USBPcap IRP direction (0 FDO to PDO, 1 PDO to FDO)" },
    FieldDef { kind: "field", name: "Control transfer stage", abbr: "usb.control_stage", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "USBPcap control stage (0 setup, 1 data, 2 status, 3 complete)" },
    FieldDef { kind: "field", name: "Packet Data Length", abbr: "usb.data_len", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Captured URB data length" },
    FieldDef { kind: "field", name: "URB id", abbr: "usb.urb_id", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "Linux usbmon URB identifier" },
    FieldDef { kind: "field", name: "URB type", abbr: "usb.urb_type", ftype: Some("char"), parent: Some("usb"), base: None, description: "Linux usbmon URB type (S submit, C complete, E error)" },
    FieldDef { kind: "field", name: "URB status", abbr: "usb.urb_status", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Linux usbmon URB status (negative errno)" },
    FieldDef { kind: "field", name: "URB length", abbr: "usb.urb_len", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Linux usbmon URB length" },
    FieldDef { kind: "field", name: "Device setup request", abbr: "usb.setup_flag", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Linux usbmon setup flag (0 means a setup packet is present)" },
    FieldDef { kind: "field", name: "Data", abbr: "usb.data_flag", ftype: Some("string"), parent: Some("usb"), base: None, description: "Linux usbmon data flag" },
    FieldDef { kind: "field", name: "bmRequestType", abbr: "usb.bmRequestType", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "Control setup request type" },
    FieldDef { kind: "field", name: "bRequest", abbr: "usb.setup.bRequest", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Control setup request" },
    FieldDef { kind: "field", name: "wValue", abbr: "usb.setup.wValue", ftype: Some("number"), parent: Some("usb"), base: Some("hex"), description: "Control setup value" },
    FieldDef { kind: "field", name: "wIndex", abbr: "usb.setup.wIndex", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Control setup index" },
    FieldDef { kind: "field", name: "wLength", abbr: "usb.setup.wLength", ftype: Some("number"), parent: Some("usb"), base: Some("dec"), description: "Control setup length" },
    FieldDef { kind: "field", name: "Leftover Capture Data", abbr: "usb.capdata", ftype: Some("bytes"), parent: Some("usb"), base: Some("hex"), description: "URB payload bytes" },
];

const FILTER_NEST_LIMIT: u32 = 64;

enum Pred {
    Present(String),
    Compare { name: String, op: u8, value: String },
    Not(Box<Pred>),
    And(Vec<Pred>),
    Or(Vec<Pred>),
}

fn parse_filter(text: &str, started: Clock, limits: &Limits) -> Result<Pred, String> {
    let mut parser = Filter { s: text.as_bytes(), i: 0, depth: 0, steps: 0, started, limits };
    let value = parser.expr()?;
    parser.skip()?;
    if parser.i != parser.s.len() { return Err("Display filter has trailing input.".into()); }
    Ok(value)
}

fn pred_string_tests(pred: &Pred) -> bool {
    match pred {
        Pred::Present(name) => display_filter::field_presence_is_values(name),
        Pred::Compare { name, op: 0, value } => display_filter::field_equality_is_text(name, value),
        Pred::Compare { name, op: 2, value } => display_filter::field_contains_is_text(name, value),
        Pred::Compare { .. } => false,
        Pred::Not(inner) => pred_string_tests(inner),
        Pred::And(items) | Pred::Or(items) => items.iter().all(pred_string_tests),
    }
}

/// The predicate parser accepts `&&`, `||`, `!`, `==`, `!=`, and `contains`.
/// It decides a packet only when that tree and the display-filter program are
/// both limited to field presence, text equality, and text or address contains.
fn simple_predicate(text: &str, program: &display_filter::Program, started: Clock, limits: &Limits) -> Result<Option<Pred>, String> {
    if !program.string_tests_only() { return Ok(None); }
    match parse_filter(text, started, limits) {
        Ok(pred) if pred_string_tests(&pred) => Ok(Some(pred)),
        Ok(_) => Ok(None),
        Err(error) if budget_failure(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

fn filter_match(pkt: &Pkt, pred: &Pred) -> bool {
    eval_pred(pred, pkt)
}

fn eval_pred(pred: &Pred, pkt: &Pkt) -> bool {
    match pred {
        Pred::Present(name) => pkt.stack.iter().any(|item| item == name) || !field_values(pkt, name).is_empty(),
        Pred::Compare { name, op, value } => {
            let have = field_values(pkt, name);
            let hit = have.iter().any(|item| if *op == 2 { item.contains(value) } else { item == value });
            if *op == 1 { !hit } else { hit }
        }
        Pred::Not(inner) => !eval_pred(inner, pkt),
        Pred::And(items) => {
            for item in items {
                if !eval_pred(item, pkt) { return false; }
            }
            true
        }
        Pred::Or(items) => {
            for item in items {
                if eval_pred(item, pkt) { return true; }
            }
            false
        }
    }
}

fn flatten(pred: Pred, kind: u8) -> Pred {
    let items = match pred {
        Pred::And(items) if kind == 0 => items,
        Pred::Or(items) if kind == 1 => items,
        other => return other,
    };
    if items.len() == 1 { items.into_iter().next().unwrap() } else if kind == 0 { Pred::And(items) } else { Pred::Or(items) }
}

struct Filter<'a> { s: &'a [u8], i: usize, depth: u32, steps: u32, started: Clock, limits: &'a Limits }
impl<'a> Filter<'a> {
    fn tick(&mut self) -> Result<(), String> {
        self.steps = self.steps.wrapping_add(1);
        if self.steps % 64 == 0 { check_budget(self.started, self.limits)?; }
        Ok(())
    }
    fn skip(&mut self) -> Result<(), String> {
        while self.s.get(self.i).is_some_and(|b| b.is_ascii_whitespace()) {
            self.i += 1;
            self.tick()?;
        }
        Ok(())
    }
    fn expr(&mut self) -> Result<Pred, String> {
        let mut items = vec![self.and()?];
        loop {
            self.tick()?;
            self.skip()?;
            if self.s.get(self.i..self.i + 2) == Some(b"||") {
                self.i += 2;
                items.push(self.and()?);
            } else { break; }
        }
        Ok(flatten(Pred::Or(items), 1))
    }
    fn and(&mut self) -> Result<Pred, String> {
        let mut items = vec![self.not()?];
        loop {
            self.tick()?;
            self.skip()?;
            if self.s.get(self.i..self.i + 2) == Some(b"&&") {
                self.i += 2;
                items.push(self.not()?);
            } else { break; }
        }
        Ok(flatten(Pred::And(items), 0))
    }
    fn not(&mut self) -> Result<Pred, String> {
        let mut negate = false;
        loop {
            self.tick()?;
            self.skip()?;
            if self.s.get(self.i) == Some(&b'!') {
                self.i += 1;
                negate = !negate;
                continue;
            }
            break;
        }
        self.skip()?;
        let mut inner = if self.s.get(self.i) == Some(&b'(') {
            if self.depth >= FILTER_NEST_LIMIT {
                return Err(format!("Display filter nesting exceeds {FILTER_NEST_LIMIT}."));
            }
            self.depth += 1;
            self.i += 1;
            let inner = self.expr()?;
            self.depth -= 1;
            self.skip()?;
            if self.s.get(self.i) != Some(&b')') { return Err("Display filter is missing ')'.".into()); }
            self.i += 1;
            inner
        } else {
            self.atom()?
        };
        if negate { inner = Pred::Not(Box::new(inner)); }
        Ok(inner)
    }
    fn atom(&mut self) -> Result<Pred, String> {
        let name = self.word()?;
        self.skip()?;
        let op = if self.s.get(self.i..self.i + 2) == Some(b"==") { self.i += 2; 0 }
            else if self.s.get(self.i..self.i + 2) == Some(b"!=") { self.i += 2; 1 }
            else if self.s.get(self.i..).is_some_and(|rest| rest.starts_with(b"contains")) { self.i += 8; 2 }
            else { 255 };
        if op == 255 { return Ok(Pred::Present(name)); }
        let value = self.word()?;
        Ok(Pred::Compare { name, op, value })
    }
    fn word(&mut self) -> Result<String, String> {
        self.skip()?;
        if self.s.get(self.i) == Some(&b'"') {
            self.i += 1;
            let start = self.i;
            while self.s.get(self.i).is_some_and(|b| *b != b'"') {
                self.i += 1;
                if (self.i - start) % 4096 == 0 { self.tick()?; }
            }
            if self.s.get(self.i) != Some(&b'"') { return Err("Display filter string is unterminated.".into()); }
            let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "Display filter is not UTF-8.".to_string())?.to_string();
            self.i += 1;
            return Ok(text);
        }
        let start = self.i;
        while self.s.get(self.i).is_some_and(|b| !b.is_ascii_whitespace() && !matches!(*b, b'&' | b'|' | b'!' | b'(' | b')')) {
            self.i += 1;
            if (self.i - start) % 4096 == 0 { self.tick()?; }
        }
        if start == self.i { return Err("Display filter is missing a term.".into()); }
        std::str::from_utf8(&self.s[start..self.i]).map(|text| text.to_string()).map_err(|_| "Display filter is not UTF-8.".to_string())
    }
}

fn field_values(pkt: &Pkt, name: &str) -> Vec<String> {
    let v4 = !pkt.v6 && (pkt.src.is_some() || pkt.dst.is_some());
    let ports = |sport: Option<u16>, dport: Option<u16>| {
        [sport, dport].into_iter().flatten().map(|v| v.to_string()).collect()
    };
    let one = |port: Option<u16>| port.map(|v| v.to_string()).into_iter().collect();
    match name {
        "frame.number" => vec![pkt.number.to_string()],
        "frame.protocols" => vec![pkt.stack.join(":")],
        "eth.src" => pkt.eth_src.clone().into_iter().collect(),
        "eth.dst" => pkt.eth_dst.clone().into_iter().collect(),
        "eth.type" => pkt.eth_type.map(|v| format!("{v:#06x}")).into_iter().collect(),
        "ip.src" if v4 => pkt.src.clone().into_iter().collect(),
        "ip.dst" if v4 => pkt.dst.clone().into_iter().collect(),
        "ip.addr" if v4 => [pkt.src.clone(), pkt.dst.clone()].into_iter().flatten().collect(),
        "ipv6.src" if pkt.v6 => pkt.src.clone().into_iter().collect(),
        "ipv6.dst" if pkt.v6 => pkt.dst.clone().into_iter().collect(),
        "ipv6.addr" if pkt.v6 => [pkt.src.clone(), pkt.dst.clone()].into_iter().flatten().collect(),
        "ip.proto" if v4 => pkt.proto.map(|v| v.to_string()).into_iter().collect(),
        "ipv6.nxt" if pkt.v6 => pkt.proto.map(|v| v.to_string()).into_iter().collect(),
        "tcp.srcport" if pkt.tcp => one(pkt.sport),
        "tcp.dstport" if pkt.tcp => one(pkt.dport),
        "tcp.port" if pkt.tcp => ports(pkt.sport, pkt.dport),
        "udp.srcport" if pkt.udp => one(pkt.sport),
        "udp.dstport" if pkt.udp => one(pkt.dport),
        "udp.port" if pkt.udp => ports(pkt.sport, pkt.dport),
        "tcp.payload" if pkt.tcp => transport_payload(pkt),
        "udp.payload" if pkt.udp => transport_payload(pkt),
        "tcp.stream" if pkt.tcp => pkt.stream.map(|v| v.to_string()).into_iter().collect(),
        "data.data" => recovered_payload(pkt),
        "ip.src" | "ip.dst" | "ip.addr" | "ip.proto" | "ipv6.src" | "ipv6.dst" | "ipv6.addr" | "ipv6.nxt"
            | "tcp.srcport" | "tcp.dstport" | "tcp.port" | "udp.srcport" | "udp.dstport" | "udp.port"
            | "tcp.payload" | "udp.payload" | "tcp.stream" => Vec::new(),
        other => pkt.fields.get(other).cloned().unwrap_or_default(),
    }
}

fn transport_payload(pkt: &Pkt) -> Vec<String> {
    if pkt.payload.is_empty() { Vec::new() } else { vec![tls_keylog::hex(&pkt.payload)] }
}

fn recovered_payload(pkt: &Pkt) -> Vec<String> {
    if let Some(values) = pkt.fields.get("data.data") {
        if !values.is_empty() { return values.clone(); }
    }
    transport_payload(pkt)
}

fn decode_rules(values: &[String]) -> Result<Vec<DecodeAs>, String> {
    let mut out = Vec::new();
    for value in values {
        let Some((left, proto)) = value.split_once(',') else { return Err(format!("decode_as {value} must look like tcp.port==80,http.")); };
        let Some((kind, port)) = left.split_once("==") else { return Err(format!("decode_as {value} must name a port.")); };
        let tcp = match kind { "tcp.port" => true, "udp.port" => false, _ => return Err(format!("decode_as {value} must use tcp.port or udp.port.")) };
        let port = port.parse::<u16>().map_err(|_| format!("decode_as port in {value} is not a port."))?;
        out.push(DecodeAs { tcp, port, proto: proto.to_string() });
    }
    Ok(out)
}

struct CaptureFile {
    file_type: String,
    snaplen: Option<u32>,
    encapsulation: String,
    frames: Vec<Frame>,
    embedded_keylog: String,
    file_gaps: Vec<String>,
}

struct CaptureStore { records: BTreeMap<String, Json>, order: VecDeque<String>, bytes: usize }

fn capture_store() -> &'static Mutex<CaptureStore> {
    static STORE: OnceLock<Mutex<CaptureStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(CaptureStore { records: BTreeMap::new(), order: VecDeque::new(), bytes: 0 }))
}

fn remember_capture(record: &Json) -> bool {
    let Some(id) = json_text(record, "evidence_id") else { return false };
    let size = record.string().len();
    if size > MAX_RETAINED_CAPTURE_BYTES { return false; }
    let mut guard = capture_store().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(old) = guard.records.remove(&id) {
        guard.bytes = guard.bytes.saturating_sub(old.string().len());
        guard.order.retain(|item| item != &id);
    }
    while !guard.order.is_empty() && (guard.order.len() >= MAX_RETAINED_CAPTURES || guard.bytes.saturating_add(size) > MAX_RETAINED_CAPTURE_BYTES) {
        let Some(old) = guard.order.pop_front() else { break };
        if let Some(removed) = guard.records.remove(&old) {
            guard.bytes = guard.bytes.saturating_sub(removed.string().len());
        }
    }
    if guard.bytes.saturating_add(size) > MAX_RETAINED_CAPTURE_BYTES { return false; }
    guard.bytes = guard.bytes.saturating_add(size);
    guard.order.push_back(id.clone());
    guard.records.insert(id, record.clone());
    true
}

pub fn retained_capture_evidence(id: &str) -> Result<Json, String> {
    let guard = capture_store().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.records.get(id).cloned().ok_or_else(|| format!("retained capture evidence {id} is not loaded in this process"))
}

fn json_text(value: &Json, key: &str) -> Option<String> {
    value.get(key).ok().and_then(|item| item.text().ok()).map(|text| text.to_string())
}

fn read_capture(data: &[u8], account: &mut Account, started: Clock, limits: &Limits) -> Result<CaptureFile, String> {
    if data.len() >= 4 && matches!(&data[..4], [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4] | [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d]) {
        read_pcap(data, account, started, limits)
    } else if data.len() >= 4 && data[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        read_pcapng(data, account, started, limits)
    } else {
        Err(invalid_capture("A packet capture container signature was not recognized or was truncated."))
    }
}

fn invalid_capture(message: &str) -> String {
    admission::invalid_input(
        "inspect_packet_capture",
        "The packet capture container is malformed or truncated.",
        vec![crate::obj(vec![("kind", s("malformed_capture_container")), ("message", s(message))])],
        None,
    )
}

fn container_result<T>(result: Result<T, String>) -> Result<T, String> {
    result.map_err(|error| {
        if error.starts_with("Capture dissection exceeded ") || error.starts_with("Capture dissection exceeded its time budget") {
            error
        } else {
            invalid_capture(&error)
        }
    })
}

struct Frame { ns: Option<u128>, link: u32, data: Vec<u8>, orig_len: usize, truncated: bool, overlong: bool, timestamp_unrepresentable: bool }

fn push_frame(frames: &mut Vec<Frame>, account: &mut Account, link: u32, data: &[u8], ns: Option<u128>, orig_len: usize, truncated: bool, overlong: bool, timestamp_unrepresentable: bool) -> Result<(), String> {
    account.charge(RECORD_BYTES)?;
    account.charge(data.len() as u64)?;
    account.charge(data.len() as u64)?;
    frames.push(Frame { ns, link, data: data.to_vec(), orig_len, truncated, overlong, timestamp_unrepresentable });
    Ok(())
}

fn read_pcap(data: &[u8], account: &mut Account, started: Clock, limits: &Limits) -> Result<CaptureFile, String> {
    container_result(parse_pcap(data, account, started, limits))
}

fn parse_pcap(data: &[u8], account: &mut Account, started: Clock, limits: &Limits) -> Result<CaptureFile, String> {
    if data.len() < 24 { return Err("A pcap header was not read.".into()); }
    let (little, nano) = match &data[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err("A pcap header was not read.".into()),
    };
    if u16_at(data, 4, little) != 2 { return Err("A pcap header was not read.".into()); }
    let snap = u32_at(data, 16, little);
    let link = u32_at(data, 20, little);
    let mut frames = Vec::new();
    let mut at = 24usize;
    while at.checked_add(16).map(|end| end <= data.len()).unwrap_or(false) {
        check_budget(started, limits)?;
        let sec = u32_at(data, at, little) as u128;
        let frac = u32_at(data, at + 4, little) as u128;
        let incl = u32_at(data, at + 8, little) as usize;
        let orig = u32_at(data, at + 12, little) as usize;
        at += 16;
        let Some(end) = at.checked_add(incl) else {
            return Err("A pcap packet extends past the file.".into());
        };
        if end > data.len() {
            return Err("A pcap packet extends past the file.".into());
        }
        let raw = if nano { sec.saturating_mul(1_000_000_000).saturating_add(frac) } else { sec.saturating_mul(1_000_000_000).saturating_add(frac.saturating_mul(1_000)) };
        let ns = rfc3339(raw).map(|_| raw);
        push_frame(&mut frames, account, link, &data[at..end], ns, orig, orig > incl, orig < incl, ns.is_none())?;
        at = end;
    }
    if at != data.len() { return Err("A pcap file ended inside a packet header.".into()); }
    Ok(CaptureFile { file_type: "pcap".into(), snaplen: Some(snap), encapsulation: link_name(link), frames, embedded_keylog: String::new(), file_gaps: Vec::new() })
}

#[derive(Clone, Copy)]
struct Iface { link: u32, resol: u8, offset_sec: i64, snaplen: u32 }

fn read_pcapng(data: &[u8], account: &mut Account, started: Clock, limits: &Limits) -> Result<CaptureFile, String> {
    container_result(parse_pcapng(data, account, started, limits))
}

fn parse_pcapng(data: &[u8], account: &mut Account, started: Clock, limits: &Limits) -> Result<CaptureFile, String> {
    if data.len() < 12 { return Err("A pcapng header was not read.".into()); }
    let mut at = 0usize;
    let mut little = true;
    let mut interfaces: BTreeMap<u32, Iface> = BTreeMap::new();
    let mut frames = Vec::new();
    let mut snap = None;
    let mut encapsulation = "unknown".to_string();
    let mut next_iface = 0u32;
    let mut embedded_keylog = String::new();
    let mut file_gaps = Vec::new();
    let mut section_end: Option<usize> = None;
    while at.checked_add(12).map(|end| end <= data.len()).unwrap_or(false) {
        check_budget(started, limits)?;
        if let Some(end) = section_end {
            if at > end { return Err("A pcapng block extends past the section length.".into()); }
            if at == end {
                section_end = None;
                if at < data.len() {
                    if data.len().saturating_sub(at) < 12 || u32_at(data, at, little) != 0x0a0d0d0a {
                        return Err("A pcapng section length ended before the next section header.".into());
                    }
                }
            }
        }
        let kind = u32_at(data, at, little);
        if kind == 0x0a0d0d0a {
            little = match &data[at + 8..at + 12] {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => return Err("A pcapng header was not read.".into()),
            };
        }
        let block_len = u32_at(data, at + 4, little) as usize;
        if block_len < 12 || block_len % 4 != 0 || at.checked_add(block_len).map(|end| end > data.len()).unwrap_or(true) {
            return Err("A pcapng block extends past the file.".into());
        }
        if let Some(end) = section_end {
            if at.checked_add(block_len).map(|stop| stop > end).unwrap_or(true) {
                return Err("A pcapng block extends past the section length.".into());
            }
        }
        let trailer = u32_at(data, at + block_len - 4, little) as usize;
        if trailer != block_len {
            return Err("A pcapng block trailer does not match its header length.".into());
        }
        let body = &data[at + 8..at + block_len - 4];
        match kind {
            0x0a0d0d0a => {
                if body.len() < 16 {
                    return Err("A pcapng section header is missing the version or section length.".into());
                }
                let major = u16_at(body, 4, little);
                let minor = u16_at(body, 6, little);
                let section_len = u64_at(body, 8, little);
                interfaces.clear();
                next_iface = 0;
                if major != 1 {
                    file_gaps.push(format!("A pcapng section header version {major}.{minor} is not supported."));
                    if section_len == u64::MAX {
                        return Err("A pcapng section header version is not supported and its length is unspecified.".into());
                    }
                    let skip = usize::try_from(section_len).map_err(|_| "A pcapng section length is too large.".to_string())?;
                    let resume = at.checked_add(block_len).and_then(|start| start.checked_add(skip)).ok_or_else(|| "A pcapng section length is too large.".to_string())?;
                    if resume > data.len() { return Err("A pcapng section length extends past the file.".into()); }
                    section_end = None;
                    at = resume;
                    continue;
                }
                if section_len == u64::MAX {
                    section_end = None;
                } else {
                    let skip = usize::try_from(section_len).map_err(|_| "A pcapng section length is too large.".to_string())?;
                    let end = at.checked_add(block_len).and_then(|start| start.checked_add(skip)).ok_or_else(|| "A pcapng section length is too large.".to_string())?;
                    if end > data.len() { return Err("A pcapng section length extends past the file.".into()); }
                    section_end = Some(end);
                }
            }
            1 => {
                if body.len() < 8 { return Err("A pcapng interface block is short.".into()); }
                let link = u16_at(body, 0, little) as u32;
                let snaplen = u32_at(body, 4, little);
                snap = Some(snaplen);
                let resol = option_byte(body, 8, 9, little).unwrap_or(6);
                let offset_sec = option_i64(body, 8, 14, little).unwrap_or(0);
                if encapsulation == "unknown" { encapsulation = link_name(link); }
                interfaces.insert(next_iface, Iface { link, resol, offset_sec, snaplen });
                next_iface = next_iface.saturating_add(1);
            }
            6 => {
                if body.len() < 20 { return Err("A pcapng packet block is short.".into()); }
                let iface_id = u32_at(body, 0, little);
                let iface = *interfaces.get(&iface_id).ok_or("A pcapng packet names an unknown interface.")?;
                let ticks = ((u32_at(body, 4, little) as u128) << 32) | u32_at(body, 8, little) as u128;
                let incl = u32_at(body, 12, little) as usize;
                let orig = u32_at(body, 16, little) as usize;
                if 20usize.checked_add(incl).map(|end| end > body.len()).unwrap_or(true) { return Err("A pcapng packet extends past its block.".into()); }
                let ns = representable_ns(ticks, iface.resol, iface.offset_sec);
                push_frame(&mut frames, account, iface.link, &body[20..20 + incl], ns, orig, orig > incl, orig < incl, ns.is_none())?;
            }
            2 => {
                if body.len() < 20 { return Err("A pcapng packet block is short.".into()); }
                let iface_id = u16_at(body, 0, little) as u32;
                let iface = *interfaces.get(&iface_id).ok_or("A pcapng packet names an unknown interface.")?;
                let ticks = ((u32_at(body, 4, little) as u128) << 32) | u32_at(body, 8, little) as u128;
                let incl = u32_at(body, 12, little) as usize;
                let orig = u32_at(body, 16, little) as usize;
                if 20usize.checked_add(incl).map(|end| end > body.len()).unwrap_or(true) { return Err("A pcapng packet extends past its block.".into()); }
                let ns = representable_ns(ticks, iface.resol, iface.offset_sec);
                push_frame(&mut frames, account, iface.link, &body[20..20 + incl], ns, orig, orig > incl, orig < incl, ns.is_none())?;
            }
            3 => {
                if body.len() < 4 { return Err("A pcapng simple packet is short.".into()); }
                let iface = *interfaces.get(&0).ok_or("A pcapng simple packet has no interface.")?;
                let orig = u32_at(body, 0, little) as usize;
                let captured = if iface.snaplen == 0 { orig } else { orig.min(iface.snaplen as usize) };
                if 4usize.checked_add(captured).map(|end| end > body.len()).unwrap_or(true) {
                    return Err("A pcapng simple packet extends past its block.".into());
                }
                push_frame(&mut frames, account, iface.link, &body[4..4 + captured], None, orig, orig > captured, false, false)?;
            }
            0x0a => {
                if body.len() < 8 { return Err("A pcapng decryption secrets block is short.".into()); }
                let secrets_type = u32_at(body, 0, little);
                let secrets_len = u32_at(body, 4, little) as usize;
                if 8usize.checked_add(secrets_len).map(|end| end > body.len()).unwrap_or(true) {
                    return Err("A pcapng decryption secrets block is short.".into());
                }
                let secret_bytes = &body[8..8 + secrets_len];
                if secrets_type == 0x544c534b {
                    match std::str::from_utf8(secret_bytes) {
                        Ok(text) if embedded_keylog.len().saturating_add(text.len()) <= MAX_KEYLOG_BYTES => {
                            account.charge(text.len() as u64)?;
                            embedded_keylog.push_str(text);
                            if !embedded_keylog.ends_with('\n') { embedded_keylog.push('\n'); }
                        }
                        Ok(_) => file_gaps.push("A decryption-secrets block exceeded the key-log budget.".into()),
                        Err(_) => file_gaps.push("A decryption-secrets block was not valid text.".into()),
                    }
                } else {
                    file_gaps.push("A decryption-secrets block was not applied.".into());
                }
            }
            _ => {}
        }
        at += block_len;
    }
    if at != data.len() { return Err("A pcapng file ended inside a block.".into()); }
    if let Some(end) = section_end {
        if at != end { return Err("A pcapng section length does not match the section.".into()); }
    }
    Ok(CaptureFile { file_type: "pcapng".into(), snaplen: snap, encapsulation, frames, embedded_keylog, file_gaps })
}

fn option_value<'a>(body: &'a [u8], mut at: usize, want: u16, little: bool) -> Option<&'a [u8]> {
    while at.checked_add(4).map(|end| end <= body.len()).unwrap_or(false) {
        let code = u16_at(body, at, little);
        let len = u16_at(body, at + 2, little) as usize;
        if code == 0 { return None; }
        let value_at = at.checked_add(4)?;
        let value_end = value_at.checked_add(len)?;
        if value_end > body.len() { return None; }
        let next = value_at.checked_add((len + 3) & !3)?;
        if next > body.len() { return None; }
        if code == want { return Some(&body[value_at..value_end]); }
        at = next;
    }
    None
}

fn option_byte(body: &[u8], at: usize, want: u16, little: bool) -> Option<u8> {
    option_value(body, at, want, little)?.first().copied()
}

fn option_i64(body: &[u8], at: usize, want: u16, little: bool) -> Option<i64> {
    let bytes = option_value(body, at, want, little)?;
    if bytes.len() < 8 { return None; }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[..8]);
    Some(if little { i64::from_le_bytes(raw) } else { i64::from_be_bytes(raw) })
}

fn ticks_to_ns(ticks: u128, resol: u8) -> u128 {
    let pow = u32::from(resol & 0x7f);
    if resol & 0x80 != 0 {
        let denom = 1u128.checked_shl(pow).unwrap_or(u128::MAX).max(1);
        ticks.saturating_mul(1_000_000_000) / denom
    } else if pow <= 9 {
        let mul = 10u128.checked_pow(9 - pow).unwrap_or(1);
        ticks.saturating_mul(mul)
    } else {
        match 10u128.checked_pow(pow - 9) {
            Some(div) if div != 0 => ticks / div,
            _ => 0,
        }
    }
}

fn representable_ns(ticks: u128, resol: u8, offset_sec: i64) -> Option<u128> {
    let ns = ticks_to_ns(ticks, resol);
    let off = (offset_sec as i128).checked_mul(1_000_000_000)?;
    let base = i128::try_from(ns).ok()?;
    let sum = base.checked_add(off)?;
    if sum < 0 { return None; }
    let sum = u128::try_from(sum).ok()?;
    rfc3339(sum)?;
    Some(sum)
}

fn link_name(link: u32) -> String {
    match link { 1 => "ethernet", 0 => "loopback", 101 | 12 => "raw-ip", 113 | 276 => "cooked", 249 => "usbpcap", 189 | 220 => "usb-linux", _ => "other" }.into()
}

fn u16_at(data: &[u8], at: usize, little: bool) -> u16 {
    let b = [data[at], data[at + 1]];
    if little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }
}
fn u32_at(data: &[u8], at: usize, little: bool) -> u32 {
    let b = [data[at], data[at + 1], data[at + 2], data[at + 3]];
    if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
}
fn u64_at(data: &[u8], at: usize, little: bool) -> u64 {
    let b = [data[at], data[at + 1], data[at + 2], data[at + 3], data[at + 4], data[at + 5], data[at + 6], data[at + 7]];
    if little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }
}

fn evidence(op: &str, args: &Json, path: &str, sha: &str, format: &str, normalized: Json, gaps: Vec<String>, confidence: &str) -> Json {
    let name = Path::new(path).file_name().and_then(|v| v.to_str()).unwrap_or("capture");
    let subject = crate::obj(vec![
        ("identity", crate::obj(vec![("architecture", Null), ("format", s(format)), ("kind", s("file")), ("selection", Null), ("sha256", s(sha))])),
        ("local_path", s(path)),
        ("name", s(name)),
    ]);
    finish_evidence(op, args, subject, Some(path), normalized, gaps, confidence, "historical-reference")
}

fn evidence_unknown(op: &str, args: &Json, normalized: Json) -> Json {
    let subject = crate::obj(vec![
        ("identity", crate::obj(vec![("kind", s("unknown")), ("reason", s("not-observed"))])),
        ("local_path", Null),
        ("name", Null),
    ]);
    finish_evidence(op, args, subject, None, normalized, Vec::new(), "observed", "shipped-artifact")
}

fn finish_evidence(op: &str, args: &Json, subject: Json, caller: Option<&str>, normalized: Json, gaps: Vec<String>, confidence: &str, authority: &str) -> Json {
    let provider = crate::obj(vec![("id", s("local-dissector")), ("name", s("packet-dissector")), ("version", Null)]);
    let mut fields = vec![
        ("analysis_profile", Null),
        ("authority", s(authority)),
        ("caller_input_path", caller.map(s).unwrap_or(Null)),
        ("confidence", s(confidence)),
        ("environment", environment()),
        ("evidence_format", n(2)),
        ("evidence_links", Arr(Vec::new())),
        ("limitations", Arr(gaps.iter().map(|v| s(v)).collect())),
        ("locations", if caller.is_some() { Arr(vec![crate::obj(vec![("kind", s("file-offset")), ("offset", n(0))])]) } else { Arr(Vec::new()) }),
        ("normalized_result", normalized),
        ("operation", s(op)),
        ("parameters", parameters_for_evidence(args)),
        ("predicate_type", s("rea.analysis")),
        ("provider", provider),
        ("raw_result", Null),
        ("relationship_coverage", Null),
        ("subject", subject),
    ];
    if caller.is_none() { fields.retain(|(key, _)| *key != "caller_input_path"); }
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation.
    crate::evidence_bundle::seal_evidence_record(crate::obj(fields))
}

fn environment() -> Json {
    crate::obj(vec![
        ("architecture", s(std::env::consts::ARCH)),
        ("id", s("local")),
        ("isolation", s("process")),
        ("platform", s(std::env::consts::OS)),
    ])
}

fn program_identity() -> (Json, Json, Json) {
    let absent = s("not-selected");
    let client = crate::obj(vec![
        ("summary_command", Null),
        ("summary_identity_status", absent.clone()),
        ("summary_resolved_path", Null),
        ("summary_sha256", Null),
        ("summary_source", s("in-process")),
        ("summary_version", Null),
        ("field_command", Null),
        ("field_identity_status", absent),
        ("field_resolved_path", Null),
        ("field_sha256", Null),
        ("field_source", s("in-process")),
        ("field_version", Null),
    ]);
    let tool = crate::obj(vec![
        ("arguments", Arr(vec![s("in-process")])),
        ("configured_path", Null),
        ("path", Null),
        ("selection_source", s("in-process")),
        ("sha256", Null),
        ("version_banner", s("in-process dissector")),
        ("version_diagnostics", s("")),
    ]);
    let limiter = crate::obj(vec![
        ("arguments", Arr(vec![s("producer_limits")])),
        ("configured_path", Null),
        ("path", Null),
        ("sha256", Null),
    ]);
    (client, tool, limiter)
}

fn load_limited(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("Cannot read {path}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("Cannot read {path}: {e}"))?;
    if !meta.is_file() { return Err(format!("{path} is not a file.")); }
    if meta.len() > max { return Err(format!("{path} is {} bytes and the current limit is {max}.", meta.len())); }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = file.read(&mut chunk).map_err(|e| format!("Cannot read {path}: {e}"))?;
        if n == 0 { break; }
        if buf.len() as u64 + n as u64 > max {
            return Err(format!("{path} exceeds the current limit of {max} bytes."));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn detail_summary(args: &Json) -> Result<bool, String> {
    match present(args, "detail") {
        None | Some(Null) => Ok(false),
        Some(Str(text)) if text == "complete" || text.is_empty() => Ok(false),
        Some(Str(text)) if text == "summary" => Ok(true),
        Some(Str(text)) => Err(format!("detail must be complete or summary; received {text}")),
        Some(_) => Err("detail must be complete or summary.".into()),
    }
}

fn bounded_evidence(value: Json, limits: &Limits) -> Result<Json, String> {
    let size = value.string().len();
    if size > limits.output_bytes as usize {
        return Err(format!("Result is {size} bytes and producer_limits.output_bytes is {}.", limits.output_bytes));
    }
    Ok(value)
}

fn parameters_for_evidence(args: &Json) -> Json {
    let Obj(map) = args else { return args.clone(); };
    let mut out = BTreeMap::new();
    for (key, value) in map {
        if key == "keylog" {
            let bytes = match value { Str(text) => text.len(), _ => 0 };
            out.insert(key.clone(), s(&format!("redacted;bytes={bytes}")));
        } else {
            out.insert(key.clone(), value.clone());
        }
    }
    Obj(out.into())
}

fn read_keylog(args: &Json, limits: &Limits) -> Result<String, String> {
    let path = opt_text(args, "keylog_path");
    let inline = opt_text(args, "keylog");
    match (path, inline) {
        (Some(_), Some(_)) => Err("Pass keylog_path or keylog, not both.".into()),
        (Some(path), None) => {
            absolute_path(&path)?;
            let cap = (MAX_KEYLOG_BYTES as u64).min(limits.address_space_bytes);
            String::from_utf8(load_limited(&path, cap)?).map_err(|_| "Key log is not UTF-8.".to_string())
        },
        (None, Some(text)) => {
            if text.len() > MAX_KEYLOG_BYTES {
                return Err(format!("Key log is {} bytes and the current limit is {MAX_KEYLOG_BYTES}.", text.len()));
            }
            if text.len() as u64 > limits.address_space_bytes {
                return Err(format!("Key log is {} bytes and address_space_bytes is {}.", text.len(), limits.address_space_bytes));
            }
            Ok(text)
        }
        (None, None) => Ok(String::new()),
    }
}

const MAX_APPLICATIONS: usize = 1024;
const MAX_APPLICATION_TEXT: usize = 4096;

fn application_bytes(apps: &[AppHint]) -> u64 {
    apps.iter().fold(0u64, |sum, app| {
        sum.saturating_add(app.name.len() as u64)
            .saturating_add(app.address.as_ref().map(|text| text.len() as u64).unwrap_or(0))
    })
}

fn applications(args: &Json, limits: &Limits) -> Result<Vec<AppHint>, String> {
    let Some(value) = present(args, "applications") else { return Ok(Vec::new()); };
    if matches!(value, Null) { return Ok(Vec::new()); }
    let Arr(rows) = value else { return Err("applications must be an array.".into()); };
    if rows.len() > MAX_APPLICATIONS {
        return Err(format!("applications has {} entries and the limit is {MAX_APPLICATIONS}.", rows.len()));
    }
    let mut out = Vec::new();
    let mut used = 0u64;
    for row in rows {
        let name_ref = match row.get("name")?.text() {
            Ok(text) => text,
            Err(_) => return Err("application name must be text.".into()),
        };
        if name_ref.is_empty() || name_ref.len() > MAX_APPLICATION_TEXT {
            return Err(format!("application name must be 1..={MAX_APPLICATION_TEXT} bytes."));
        }
        let address_ref = match present(row, "address") {
            Some(Str(text)) => {
                if text.is_empty() || text.len() > MAX_APPLICATION_TEXT {
                    return Err(format!("application address must be 1..={MAX_APPLICATION_TEXT} bytes."));
                }
                Some(text.as_str())
            }
            Some(Null) | None => None,
            Some(_) => return Err("application address must be text.".into()),
        };
        used = used.saturating_add(name_ref.len() as u64).saturating_add(address_ref.map(|text| text.len() as u64).unwrap_or(0));
        if used > limits.address_space_bytes {
            return Err(format!("Application hints exceed address_space_bytes {}.", limits.address_space_bytes));
        }
        let port = opt_u64(row, "port")?.map(|v| u16::try_from(v).map_err(|_| "application port is outside 0..65535".to_string())).transpose()?;
        out.push(AppHint { name: name_ref.to_string(), address: address_ref.map(|text| text.to_string()), port });
    }
    Ok(out)
}

fn absolute_text(args: &Json, key: &str) -> Result<String, String> {
    let text = require_text(args, key)?;
    absolute_path(&text)?;
    Ok(text)
}
fn absolute_path(path: &str) -> Result<(), String> {
    if !Path::new(path).is_absolute() { return Err(format!("{path} must be an absolute local path.")); }
    Ok(())
}
fn require_text(args: &Json, key: &str) -> Result<String, String> {
    match present(args, key) { Some(Str(text)) if !text.is_empty() => Ok(text.clone()), _ => Err(format!("{key} must be text.")) }
}
fn opt_text(args: &Json, key: &str) -> Option<String> {
    match present(args, key) { Some(Str(text)) if !text.is_empty() => Some(text.clone()), _ => None }
}
fn present<'a>(args: &'a Json, key: &str) -> Option<&'a Json> { match args { Obj(map) => map.get(key), _ => None } }
fn opt_u64(args: &Json, key: &str) -> Result<Option<u64>, String> {
    match present(args, key) {
        None | Some(Null) => Ok(None),
        Some(Num(text)) | Some(Str(text)) => text.parse::<u64>().map(Some).map_err(|_| format!("{key} must be an integer.")),
        _ => Err(format!("{key} must be an integer.")),
    }
}
fn opt_bool(args: &Json, key: &str, default: bool) -> Result<bool, String> {
    match present(args, key) { None => Ok(default), Some(Bool(v)) => Ok(*v), Some(Str(v)) if v == "true" => Ok(true), Some(Str(v)) if v == "false" => Ok(false), _ => Err(format!("{key} must be a boolean.")) }
}
fn string_list(args: &Json, key: &str, required: bool) -> Result<Vec<String>, String> {
    match present(args, key) {
        None if !required => Ok(Vec::new()),
        Some(Arr(rows)) => rows.iter().map(|row| row.text().map(|v| v.to_string()).map_err(|_| format!("{key} entries must be text."))).collect(),
        _ => Err(format!("{key} must be an array of text.")),
    }
}
fn budget(fields: &[String], decode: &[String], filter: Option<&str>) -> Result<(), String> {
    let mut bytes = 0usize;
    for value in fields.iter().chain(decode.iter()) {
        bytes = bytes.saturating_add(value.len()).saturating_add(20);
        if bytes > 32768 { return Err("Packet selectors exceed the 32 KiB encoded argument budget.".into()); }
    }
    if let Some(filter) = filter { bytes = bytes.saturating_add(filter.len()).saturating_add(20); }
    if bytes > 32768 { Err("Packet selectors exceed the 32 KiB encoded argument budget.".into()) } else { Ok(()) }
}
fn selector_bytes(fields: &[String], decode: &[String], filter: Option<&str>) -> u64 {
    let mut bytes = 0u64;
    for value in fields.iter().chain(decode.iter()) { bytes = bytes.saturating_add(value.len() as u64); }
    if let Some(filter) = filter { bytes = bytes.saturating_add(filter.len() as u64); }
    bytes.saturating_mul(2)
}
fn push_names(pkt: &mut Pkt, key: &str, values: &[String]) { if !values.is_empty() { pkt.fields.insert(key.into(), values.to_vec()); } }
fn bound<T>(rows: &mut Vec<T>, max: usize, gaps: &mut Vec<String>, name: &str) { if rows.len() > max { rows.truncate(max); gaps.push(format!("{name} were limited to {max} rows.")); } }
fn bound_str(rows: &mut Vec<String>, max: usize, gaps: &mut Vec<String>, name: &str) { bound(rows, max, gaps, name); }
fn canon(a: &str, ap: u16, b: &str, bp: u16) -> ((String, u16), (String, u16)) {
    let left = (a.to_string(), ap); let right = (b.to_string(), bp);
    if left <= right { (left, right) } else { (right, left) }
}
fn mac(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":") }
fn ipv4_text(b: &[u8]) -> String { format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]) }
fn ipv6_text(b: &[u8]) -> String {
    let parts: Vec<u16> = (0..8).map(|i| u16::from_be_bytes([b[i * 2], b[i * 2 + 1]])).collect();
    let mut best = (0, 0);
    let mut i = 0;
    while i < 8 {
        if parts[i] == 0 { let start = i; while i < 8 && parts[i] == 0 { i += 1; } if i - start > best.1 - best.0 { best = (start, i); } } else { i += 1; }
    }
    if best.1 - best.0 < 2 { return parts.iter().map(|v| format!("{v:x}")).collect::<Vec<_>>().join(":"); }
    let head = parts[..best.0].iter().map(|v| format!("{v:x}")).collect::<Vec<_>>().join(":");
    let tail = parts[best.1..].iter().map(|v| format!("{v:x}")).collect::<Vec<_>>().join(":");
    format!("{head}::{tail}")
}
fn redact_uri(uri: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<(String, bool), String> {
    account.charge(uri.len() as u64)?;
    let Some(mark) = uri.find("://") else { return redact_query_values(uri, started, limits, account); };
    let scheme = &uri[..mark];
    let rest = &uri[mark + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    let mut redacted = false;
    if let Some(at) = authority.rfind('@') {
        authority = &authority[at + 1..];
        redacted = true;
    }
    let (tail, query_redacted) = redact_query_values(tail, started, limits, account)?;
    Ok((format!("{scheme}://{authority}{tail}"), redacted || query_redacted))
}

fn redact_query_values(text: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<(String, bool), String> {
    let mut redacted = false;
    let (head, frag) = split_once_char(text, '#');
    let (path, query) = split_once_char(head, '?');
    let mut out = path.to_string();
    if let Some(query) = query {
        out.push('?');
        out.push_str(&redact_pairs(query, &mut redacted, started, limits, account)?);
    }
    if let Some(frag) = frag {
        out.push('#');
        if frag.contains('=') { out.push_str(&redact_pairs(frag, &mut redacted, started, limits, account)?); }
        else { out.push_str(frag); }
    }
    Ok((out, redacted))
}

fn split_once_char(text: &str, mark: char) -> (&str, Option<&str>) {
    match text.find(mark) {
        Some(index) => (&text[..index], Some(&text[index + mark.len_utf8()..])),
        None => (text, None),
    }
}

fn redact_authority(authority: &str) -> (String, bool) {
    match authority.rfind('@') {
        Some(at) => (authority[at + 1..].to_string(), true),
        None => (authority.to_string(), false),
    }
}

fn redact_header_value(name: &str, value: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<(String, bool), String> {
    let folded = name.trim().to_ascii_lowercase();
    if !folded.starts_with(':') && header_carries_secret(&folded, started, limits, account)? {
        return Ok(("REDACTED".into(), true));
    }
    if folded == ":authority" || folded == "host" {
        return Ok(redact_authority(value));
    }
    if value.contains("://") {
        redact_uri(value, started, limits, account)
    } else if folded == ":path" || folded == "location" || folded == "referer" || folded == "referrer" || value.contains('?') || value.contains('=') || value.contains('%') {
        redact_query_values(value, started, limits, account)
    } else {
        Ok((value.to_string(), false))
    }
}

fn header_carries_secret(name: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<bool, String> {
    let (normalized, settled) = normalize_param(name, started, limits, account)?;
    if !settled { return Ok(true); }
    if sensitive_name(&normalized) { return Ok(true); }
    for part in normalized.split(|c: char| matches!(c, '-' | '_' | '.' | ' ')) {
        if !part.is_empty() && sensitive_name(part) { return Ok(true); }
    }
    let compact = compact_param(&normalized);
    const STEMS: &[&str] = &["token", "secret", "password", "passwd", "cookie", "session", "credential", "signature", "accesstoken", "apikey", "privatekey", "clientsecret", "sessionid", "refreshtoken"];
    Ok(STEMS.iter().any(|stem| compact.len() > stem.len() && compact.ends_with(stem)))
}

fn sensitive_param(name: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<bool, String> {
    let (folded, settled) = normalize_param(name, started, limits, account)?;
    if !settled { return Ok(true); }
    Ok(sensitive_name(&folded))
}

fn sensitive_name(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "token", "access_token", "refresh_token", "id_token", "password", "passwd", "pwd",
        "secret", "client_secret", "api_key", "apikey", "auth", "authorization",
        "session", "session_id", "sessionid", "cookie", "code", "sig", "signature", "jwt",
        "credential", "credentials", "private_key", "assertion", "key",
    ];
    let compact = compact_param(name);
    NAMES.iter().any(|item| {
        let stem = compact_param(item);
        if stem.is_empty() { return false; }
        if compact == stem { return true; }
        match compact.strip_prefix(&stem) {
            Some(rest) => rest.contains('%') && rest.chars().all(|c| c == '%' || c.is_ascii_hexdigit()),
            None => false,
        }
    })
}

fn compact_param(name: &str) -> String {
    name.chars().filter(|c| *c != '-' && *c != '_' && *c != '.').collect()
}

fn normalize_param(name: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<(String, bool), String> {
    const MAX_PERCENT_LAYERS: usize = 32;
    let mut cur = name.to_string();
    let mut settled = false;
    for _ in 0..MAX_PERCENT_LAYERS {
        let decoded = percent_decode_form(&cur, started, limits, account)?;
        if decoded == cur {
            settled = true;
            break;
        }
        cur = decoded;
    }
    if !settled {
        let decoded = percent_decode_form(&cur, started, limits, account)?;
        settled = decoded == cur;
    }
    if cur.len() > 4096 { check_budget(started, limits)?; }
    Ok((cur.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_ascii_lowercase(), settled))
}

fn percent_decode_form(text: &str, started: Clock, limits: &Limits, account: &mut Account) -> Result<String, String> {
    account.charge(text.len() as u64)?;
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i % 4096 == 0 { check_budget(started, limits)?; }
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
            let pair = [bytes[i + 1], bytes[i + 2]];
            let hex = std::str::from_utf8(&pair).unwrap_or("00");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn redact_pairs(text: &str, redacted: &mut bool, started: Clock, limits: &Limits, account: &mut Account) -> Result<String, String> {
    account.charge(text.len() as u64)?;
    let mut out = String::new();
    let mut rest = text;
    let mut steps = 0u32;
    loop {
        steps = steps.wrapping_add(1);
        if steps % 32 == 0 { check_budget(started, limits)?; }
        let split = rest.find(['&', ';']);
        let (part, sep, next) = match split {
            Some(index) => (&rest[..index], Some(rest.as_bytes()[index] as char), &rest[index + 1..]),
            None => (rest, None, ""),
        };
        if let Some((name, _)) = part.split_once('=') {
            if sensitive_param(name, started, limits, account)? {
                out.push_str(name);
                out.push('=');
                out.push_str("REDACTED");
                *redacted = true;
            } else {
                out.push_str(part);
            }
        } else if !part.is_empty() && sensitive_param(part, started, limits, account)? {
            out.push_str(part);
            out.push_str("=REDACTED");
            *redacted = true;
        } else {
            out.push_str(part);
        }
        if let Some(sep) = sep {
            out.push(sep);
            rest = next;
        } else {
            break;
        }
    }
    Ok(out)
}
fn duration_json(start: Option<u128>, end: Option<u128>) -> Json {
    let Some((start, end)) = start.zip(end) else { return Null };
    let delta = end.saturating_sub(start);
    let sec = delta / 1_000_000_000;
    let frac = delta % 1_000_000_000;
    let Ok(sec) = u64::try_from(sec) else { return Null };
    if frac == 0 { n(sec) } else { let mut text = format!("{frac:09}"); while text.ends_with('0') { text.pop(); } Num(format!("{sec}.{text}")) }
}
fn rfc3339(ns: u128) -> Option<String> {
    let sec = i64::try_from(ns / 1_000_000_000).ok()?;
    let days_base = sec.div_euclid(86_400);
    let tod = sec.rem_euclid(86_400) as u32;
    let days = days_base.checked_add(719468)?;
    let era = days.div_euclid(146097);
    let doe = days.rem_euclid(146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    if y < 1 { return None; }
    let hh = tod / 3600;
    let mm = (tod / 60) % 60;
    let ss = tod % 60;
    let frac = (ns % 1_000_000_000) as u32;
    if frac == 0 {
        Some(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"))
    } else {
        let mut text = format!("{frac:09}");
        while text.ends_with('0') { text.pop(); }
        Some(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{text}Z"))
    }
}
fn n(v: u64) -> Json { Num(v.to_string()) }
fn s(v: &str) -> Json { crate::s(v) }
fn u24(b: &[u8]) -> usize { ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize }

struct Hpack { entries: VecDeque<(String, String)>, size: usize, max: usize, started: bool }

fn new_hpack() -> Hpack {
    Hpack { entries: VecDeque::new(), size: 0, max: 4096, started: false }
}

fn decode_hpack(data: &[u8], table: &mut Hpack, account: &mut Account, started: Clock, limits: &Limits) -> Result<Vec<(String, String)>, String> {
    table.started = false;
    let mut i = 0;
    let mut out = Vec::new();
    while i < data.len() {
        if out.len() % 16 == 0 { check_budget(started, limits)?; }
        let byte = data[i];
        if byte & 0xe0 == 0x20 {
            if table.started { return Err("HPACK table-size update follows a header.".into()); }
            let size = read_int(data, &mut i, 5)?;
            table.max = usize::try_from(size).map_err(|_| "HPACK table size is too large.".to_string())?;
            evict(table);
            continue;
        }
        table.started = true;
        if byte & 0x80 != 0 {
            let index = usize::try_from(read_int(data, &mut i, 7)?).map_err(|_| "HPACK index is too large.".to_string())?;
            let (name_len, value_len) = header_lens(&table, index)?;
            account.charge(name_len.saturating_add(value_len) as u64)?;
            out.push(lookup(&table, index)?);
        } else {
            let (prefix, incremental) = if byte & 0xc0 == 0x40 { (6, true) } else if byte & 0xf0 == 0x10 { (4, false) } else if byte & 0xf0 == 0 { (4, false) } else { return Err("HPACK representation is not recognized.".into()); };
            let index = usize::try_from(read_int(data, &mut i, prefix)?).map_err(|_| "HPACK index is too large.".to_string())?;
            let name = if index == 0 {
                read_hpack_string(data, &mut i, account, started, limits)?
            } else {
                let (name_len, _) = header_lens(&table, index)?;
                account.charge(name_len as u64)?;
                lookup_name(&table, index)?
            };
            let value = read_hpack_string(data, &mut i, account, started, limits)?;
            account.charge(name.len().saturating_add(value.len()) as u64)?;
            out.push((name.clone(), value.clone()));
            if incremental { insert(table, name, value); }
        }
    }
    Ok(out)
}
fn header_lens(table: &Hpack, index: usize) -> Result<(usize, usize), String> {
    if index == 0 { return Err("HPACK index 0 is not a header.".into()); }
    if index < STATIC.len() { return Ok((STATIC[index].0.len(), STATIC[index].1.len())); }
    table.entries.get(index - STATIC.len()).map(|(name, value)| (name.len(), value.len())).ok_or_else(|| "HPACK dynamic index is outside the table.".into())
}
fn lookup_name(table: &Hpack, index: usize) -> Result<String, String> {
    if index == 0 { return Err("HPACK index 0 is not a header.".into()); }
    if index < STATIC.len() { return Ok(STATIC[index].0.into()); }
    table.entries.get(index - STATIC.len()).map(|(name, _)| name.clone()).ok_or_else(|| "HPACK dynamic index is outside the table.".into())
}
fn lookup(table: &Hpack, index: usize) -> Result<(String, String), String> {
    if index == 0 { return Err("HPACK index 0 is not a header.".into()); }
    if index < STATIC.len() { return Ok((STATIC[index].0.into(), STATIC[index].1.into())); }
    table.entries.get(index - STATIC.len()).cloned().ok_or_else(|| "HPACK dynamic index is outside the table.".into())
}
fn insert(table: &mut Hpack, name: String, value: String) {
    table.entries.push_front((name, value));
    table.size = table.entries.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
    evict(table);
}
fn evict(table: &mut Hpack) {
    while table.size > table.max {
        if table.entries.pop_back().is_none() { break; }
        table.size = table.entries.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
    }
}
fn read_int(data: &[u8], i: &mut usize, prefix: u8) -> Result<u64, String> {
    if *i >= data.len() { return Err("HPACK integer is truncated.".into()); }
    let max = (1u64 << prefix) - 1;
    let mut value = (data[*i] as u64) & max;
    *i += 1;
    if value < max { return Ok(value); }
    let mut shift = 0u32;
    loop {
        if *i >= data.len() { return Err("HPACK integer is truncated.".into()); }
        let byte = data[*i];
        *i += 1;
        value = value.checked_add(((byte & 0x7f) as u64).checked_shl(shift).unwrap_or(u64::MAX)).ok_or_else(|| "HPACK integer is too large.".to_string())?;
        shift += 7;
        if shift > 28 { return Err("HPACK integer is too large.".into()); }
        if byte & 0x80 == 0 { return Ok(value); }
    }
}
fn read_hpack_string(data: &[u8], i: &mut usize, account: &mut Account, started: Clock, limits: &Limits) -> Result<String, String> {
    if *i >= data.len() { return Err("HPACK string is truncated.".into()); }
    let huff = data[*i] & 0x80 != 0;
    let len = usize::try_from(read_int(data, i, 7)?).map_err(|_| "HPACK string is too large.".to_string())?;
    let end = i.checked_add(len).ok_or_else(|| "HPACK string is too large.".to_string())?;
    if end > data.len() { return Err("HPACK string is truncated.".into()); }
    let raw = &data[*i..end];
    *i = end;
    let bytes = if huff {
        huff_decode(raw, account, started, limits)?
    } else {
        account.charge(raw.len() as u64)?;
        raw.to_vec()
    };
    String::from_utf8(bytes).map_err(|_| "HPACK string is not UTF-8.".into())
}
fn huff_decode(bytes: &[u8], account: &mut Account, started: Clock, limits: &Limits) -> Result<Vec<u8>, String> {
    if HUFF.len() != 257 { return Err("HPACK Huffman table is incomplete.".into()); }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u8;
    for (step, byte) in bytes.iter().enumerate() {
        if step % 8 == 0 { check_budget(started, limits)?; }
        for shift in (0..8).rev() {
            acc = (acc << 1) | ((byte >> shift) & 1) as u32;
            bits += 1;
            if let Some(sym) = huff_symbol(acc, bits) {
                if sym == 256 { return Err("HPACK Huffman encoding contains the end marker.".into()); }
                account.charge(1)?;
                out.push(sym as u8);
                acc = 0;
                bits = 0;
            } else if bits > 30 { return Err("HPACK Huffman symbol is not in the table.".into()); }
        }
    }
    if bits > 7 || (bits > 0 && acc != (1u32 << bits) - 1) { return Err("HPACK Huffman padding is not the end marker.".into()); }
    Ok(out)
}
fn huff_symbol(acc: u32, bits: u8) -> Option<u16> {
    HUFF.iter().position(|(code, len)| *len == bits && *code == acc).map(|index| index as u16)
}

const STATIC: &[(&str, &str)] = &[
    ("", ""), (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"),
    (":scheme", "http"), (":scheme", "https"), (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"),
    (":status", "400"), (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""), ("age", ""),
    ("allow", ""), ("authorization", ""), ("cache-control", ""), ("content-disposition", ""), ("content-encoding", ""),
    ("content-language", ""), ("content-length", ""), ("content-location", ""), ("content-range", ""), ("content-type", ""),
    ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""), ("if-match", ""),
    ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""), ("range", ""),
    ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", ""),
];

const HUFF: &[(u32, u8)] = &[
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xfffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8),
    (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6),
    (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7),
    (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6),
    (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6),
    (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7), (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11),
    (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22),
    (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24),
    (0x7fffdf, 23), (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22),
    (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22),
    (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22),
    (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22),
    (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26),
    (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27),
    (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22),
    (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26), (0x7ffffe6, 27),
    (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xfffffffe, 28), (0x7ffffec, 27),
    (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30),
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn aes_xtime(x: u8) -> u8 {
    let mask = 0u8.wrapping_sub(x >> 7);
    (x << 1) ^ (0x1b & mask)
}

fn aes_mul8(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        a = aes_xtime(a);
        b >>= 1;
    }
    p
}

fn aes_inv(x: u8) -> u8 {
    let x2 = aes_mul8(x, x);
    let x4 = aes_mul8(x2, x2);
    let x8 = aes_mul8(x4, x4);
    let x16 = aes_mul8(x8, x8);
    let x32 = aes_mul8(x16, x16);
    let x64 = aes_mul8(x32, x32);
    let x128 = aes_mul8(x64, x64);
    let mut acc = aes_mul8(x128, x64);
    acc = aes_mul8(acc, x32);
    acc = aes_mul8(acc, x16);
    acc = aes_mul8(acc, x8);
    acc = aes_mul8(acc, x4);
    aes_mul8(acc, x2)
}

fn aes_sbox_byte(x: u8) -> u8 {
    let inv = aes_inv(x);
    inv ^ inv.rotate_right(4) ^ inv.rotate_right(5) ^ inv.rotate_right(6) ^ inv.rotate_right(7) ^ 0x63
}

fn aes_sbox(x: u8) -> u8 {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u8; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u8; 256];
        for i in 0..256 { table[i] = aes_sbox_byte(i as u8); }
        table
    })[x as usize]
}

fn aes_sub_word(x: u32) -> u32 {
    let b = x.to_be_bytes();
    u32::from_be_bytes([aes_sbox(b[0]), aes_sbox(b[1]), aes_sbox(b[2]), aes_sbox(b[3])])
}

fn aes_expand(key: &[u8]) -> Result<Vec<u8>, String> {
    if !matches!(key.len(), 16 | 24 | 32) { return Err("AES key must be 16, 24, or 32 bytes.".into()); }
    let nk = key.len() / 4;
    let nr = match nk { 4 => 10, 6 => 12, _ => 14 };
    let words = 4 * (nr + 1);
    let mut w = vec![0u32; words];
    for i in 0..nk { w[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap()); }
    for i in nk..words {
        let mut t = w[i - 1];
        if i % nk == 0 { t = aes_sub_word(t.rotate_left(8)) ^ ((AES_RCON[i / nk - 1] as u32) << 24); }
        else if nk > 6 && i % nk == 4 { t = aes_sub_word(t); }
        w[i] = w[i - nk] ^ t;
    }
    let mut out = Vec::with_capacity(words * 4);
    for word in w { out.extend_from_slice(&word.to_be_bytes()); }
    Ok(out)
}

fn aes_add(state: &mut [u8; 16], key: &[u8]) { for i in 0..16 { state[i] ^= key[i]; } }

fn aes_shift(state: &mut [u8; 16]) {
    let t = *state;
    state[1] = t[5]; state[5] = t[9]; state[9] = t[13]; state[13] = t[1];
    state[2] = t[10]; state[6] = t[14]; state[10] = t[2]; state[14] = t[6];
    state[3] = t[15]; state[7] = t[3]; state[11] = t[7]; state[15] = t[11];
}

fn aes_mix(state: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a = [state[i], state[i + 1], state[i + 2], state[i + 3]];
        state[i] = aes_xtime(a[0]) ^ aes_xtime(a[1]) ^ a[1] ^ a[2] ^ a[3];
        state[i + 1] = a[0] ^ aes_xtime(a[1]) ^ aes_xtime(a[2]) ^ a[2] ^ a[3];
        state[i + 2] = a[0] ^ a[1] ^ aes_xtime(a[2]) ^ aes_xtime(a[3]) ^ a[3];
        state[i + 3] = aes_xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ aes_xtime(a[3]);
    }
}

fn aes_encrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    let exp = aes_expand(key)?;
    let nr = match key.len() { 16 => 10, 24 => 12, _ => 14 };
    let mut state = *block;
    aes_add(&mut state, &exp[..16]);
    for round in 1..nr {
        for b in &mut state { *b = aes_sbox(*b); }
        aes_shift(&mut state);
        aes_mix(&mut state);
        aes_add(&mut state, &exp[round * 16..(round + 1) * 16]);
    }
    for b in &mut state { *b = aes_sbox(*b); }
    aes_shift(&mut state);
    aes_add(&mut state, &exp[nr * 16..(nr + 1) * 16]);
    Ok(state)
}

fn aes_inc32(block: &mut [u8; 16]) {
    let n = u32::from_be_bytes(block[12..16].try_into().unwrap()).wrapping_add(1);
    block[12..16].copy_from_slice(&n.to_be_bytes());
}

fn aes_gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for bit in 0..128 {
        let selector = (x[bit / 8] >> (7 - (bit % 8))) & 1;
        let mask = 0u8.wrapping_sub(selector);
        for i in 0..16 { z[i] ^= v[i] & mask; }
        let lsb = v[15] & 1;
        let reduce = 0u8.wrapping_sub(lsb);
        let mut carry = 0u8;
        for i in 0..16 {
            let next = (v[i] & 1) << 7;
            v[i] = (v[i] >> 1) | carry;
            carry = next;
        }
        v[0] ^= 0xe1 & reduce;
    }
    z
}

fn aes_ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    aes_ghash_blocks(&mut y, h, aad);
    aes_ghash_blocks(&mut y, h, ct);
    let mut lenb = [0u8; 16];
    lenb[..8].copy_from_slice(&((aad.len() as u64).saturating_mul(8)).to_be_bytes());
    lenb[8..].copy_from_slice(&((ct.len() as u64).saturating_mul(8)).to_be_bytes());
    for i in 0..16 { y[i] ^= lenb[i]; }
    aes_gf_mul(&y, h)
}

fn aes_ghash_blocks(y: &mut [u8; 16], h: &[u8; 16], data: &[u8]) {
    let _ = aes_ghash_blocks_timed(y, h, data, None);
}

fn aes_ghash_blocks_timed(y: &mut [u8; 16], h: &[u8; 16], data: &[u8], budget: Option<(Clock, &Limits)>) -> Result<(), String> {
    let mut i = 0;
    let mut blocks = 0usize;
    while i < data.len() {
        blocks += 1;
        if blocks % 256 == 0 {
            if let Some((started, limits)) = budget { check_budget(started, limits)?; }
        }
        let n = (data.len() - i).min(16);
        for b in 0..n { y[b] ^= data[i + b]; }
        *y = aes_gf_mul(y, h);
        i += n;
    }
    Ok(())
}

fn aes_tags_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8;
    for i in 0..a.len() { d |= a[i] ^ b[i]; }
    d == 0
}

fn aes_gcm_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, [u8; 16]), String> {
    let h = aes_encrypt_block(key, &[0u8; 16])?;
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut counter = j0;
    aes_inc32(&mut counter);
    let mut ct = vec![0u8; plain.len()];
    let mut off = 0;
    while off < plain.len() {
        let ks = aes_encrypt_block(key, &counter)?;
        let n = (plain.len() - off).min(16);
        for i in 0..n { ct[off + i] = plain[off + i] ^ ks[i]; }
        off += n;
        aes_inc32(&mut counter);
    }
    let s = aes_ghash(&h, aad, &ct);
    let ek = aes_encrypt_block(key, &j0)?;
    let mut tag = [0u8; 16];
    for i in 0..16 { tag[i] = s[i] ^ ek[i]; }
    Ok((ct, tag))
}

fn aes_gcm_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8], started: Clock, limits: &Limits) -> Result<Vec<u8>, String> {
    if tag.len() != 16 { return Err("QUIC payload authentication failed.".into()); }
    check_budget(started, limits)?;
    let h = aes_encrypt_block(key, &[0u8; 16])?;
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut y = [0u8; 16];
    aes_ghash_blocks_timed(&mut y, &h, aad, Some((started, limits)))?;
    aes_ghash_blocks_timed(&mut y, &h, ct, Some((started, limits)))?;
    let mut lenb = [0u8; 16];
    lenb[..8].copy_from_slice(&((aad.len() as u64).saturating_mul(8)).to_be_bytes());
    lenb[8..].copy_from_slice(&((ct.len() as u64).saturating_mul(8)).to_be_bytes());
    for i in 0..16 { y[i] ^= lenb[i]; }
    let s = aes_gf_mul(&y, &h);
    let ek = aes_encrypt_block(key, &j0)?;
    let mut expect = [0u8; 16];
    for i in 0..16 { expect[i] = s[i] ^ ek[i]; }
    if !aes_tags_equal(&expect, tag) { return Err("QUIC payload authentication failed.".into()); }
    let mut counter = j0;
    aes_inc32(&mut counter);
    check_budget(started, limits)?;
    let mut plain = vec![0u8; ct.len()];
    let mut off = 0;
    let mut blocks = 0usize;
    while off < ct.len() {
        blocks += 1;
        if blocks % 256 == 0 { check_budget(started, limits)?; }
        let ks = aes_encrypt_block(key, &counter)?;
        let n = (ct.len() - off).min(16);
        for i in 0..n { plain[off + i] = ct[off + i] ^ ks[i]; }
        off += n;
        aes_inc32(&mut counter);
    }
    check_budget(started, limits)?;
    let (sealed, sealed_tag) = aes_gcm_seal(key, nonce, aad, &plain)?;
    if sealed.as_slice() != ct || !aes_tags_equal(&sealed_tag, tag) {
        return Err("QUIC payload authentication failed.".into());
    }
    Ok(plain)
}

/// Seconds with a nine-digit nanosecond fraction, as Wireshark prints epoch and relative times.
fn seconds_text(ns: i128) -> String {
    let sign = if ns < 0 { "-" } else { "" };
    let magnitude = ns.unsigned_abs();
    format!("{sign}{}.{:09}", magnitude / 1_000_000_000, magnitude % 1_000_000_000)
}

/// Selected-field rows for every packet the display filter admits, in capture order.
/// `frame.number` is always present so rows stay linked to their source frame.
fn native_capture_rows(
    packets: &[Pkt],
    fields: &[String],
    program: Option<&display_filter::Program>,
    simple: Option<&Pred>,
    limits: &Limits,
    started: Clock,
    account: &mut Account,
) -> Result<Vec<Json>, String> {
    let mut extracted = fields.to_vec();
    if !extracted.iter().any(|field| field == "frame.number") { extracted.push("frame.number".into()); }
    let mut rows = Vec::new();
    for (index, pkt) in packets.iter().enumerate() {
        if index % 64 == 0 { check_budget(started, limits)?; }
        if let Some(pred) = simple {
            let decided = filter_match(pkt, pred);
            let Some(program) = program else {
                return Err("Display filter predicate has no expression.".into());
            };
            let rich = program.matches(pkt)?;
            if decided != rich {
                return Err("Display filter predicate and expression evaluators disagree.".into());
            }
            if !decided { continue; }
        } else if let Some(program) = program {
            if !program.matches(pkt)? { continue; }
        }
        let row = packet_fields(pkt, &extracted, account)?;
        account.charge(RECORD_BYTES)?;
        rows.push(row);
    }
    Ok(rows)
}

/// In-process Wireshark-style display filters over the native dissection.
/// Grammar: `or` < `xor` < `and` < `not`; tests are protocol/field presence,
/// comparisons (`== != === !== > >= < <=` and word forms), `contains`,
/// `matches`/`~` (bounded backtracking regular expressions), and set
/// membership `in { v a..b }` / `not in`. Multi-valued fields use Wireshark 4
/// semantics: `==` any-equal, `!=` all-not-equal, `===` all-equal, `!==` any-not-equal.
mod display_filter {
    use super::{field_def, field_values, Pkt};
    use std::cell::Cell;
    use std::net::IpAddr;

    const MAX_FILTER_BYTES: usize = 64 * 1024;
    const MAX_DEPTH: usize = 256;
    const REGEX_STEPS: u64 = 2_000_000;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Op { AnyEq, AllNe, AllEq, AnyNe, Gt, Ge, Lt, Le, Contains, Matches }

    #[derive(Debug, Clone, PartialEq)]
    enum Tok { LParen, RParen, LBrace, RBrace, Comma, And, Or, Xor, Not, In, Cmp(Op), Word(String), Quoted(String), Slice(String) }

    #[derive(Debug)]
    enum Member { One(Operand), Range(Operand, Operand) }

    #[derive(Debug)]
    enum Expr {
        Or(Box<Expr>, Box<Expr>),
        Xor(Box<Expr>, Box<Expr>),
        And(Box<Expr>, Box<Expr>),
        Not(Box<Expr>),
        Exists(Field),
        Cmp(Field, Op, Operand),
        /// A comparison whose right side is another field, as in `ip.src == ip.dst`.
        CmpField(Field, Op, Field),
        In(Field, Vec<Member>),
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Kind { Protocol, Number, Boolean, Bytes, Ether, Ip, Char, Text }

    #[derive(Debug)]
    struct Field { name: String, kind: Kind, slice: Option<Vec<SliceRange>>, base: Kind }

    /// One byte range of a field slice: `start` may count from the end when negative;
    /// `len` None runs to the end of the field.
    #[derive(Debug, Clone, Copy, PartialEq)]
    struct SliceRange { start: i64, len: Option<i64> }

    #[derive(Debug)]
    enum Operand {
        Number(i128),
        Ip(IpAddr, Option<u8>),
        Bytes(Vec<u8>),
        Text(String),
        Regex(Regex),
    }

    pub struct Program { root: Expr }

    pub fn compile(text: &str) -> Result<Program, String> {
        if text.len() > MAX_FILTER_BYTES {
            return Err(format!("display_filter is {} bytes; the limit is {MAX_FILTER_BYTES}.", text.len()));
        }
        let tokens = lex(text)?;
        let mut parser = Parser { tokens, at: 0, depth: 0 };
        let root = parser.or()?;
        if parser.at != parser.tokens.len() {
            return Err(format!("display_filter has unexpected {} after a complete expression.", describe(&parser.tokens[parser.at])));
        }
        Ok(Program { root })
    }

    impl Program {
        pub fn matches(&self, pkt: &Pkt) -> Result<bool, String> { eval(&self.root, pkt) }

        pub fn string_tests_only(&self) -> bool { expr_string_test(&self.root) }
    }

    pub fn field_presence_is_values(name: &str) -> bool {
        matches!(field_named(name), Ok(field) if field.kind != Kind::Protocol)
    }

    pub fn field_equality_is_text(name: &str, value: &str) -> bool {
        matches!(field_named(name), Ok(field) if field.kind == Kind::Text) && !catalog_dotted(value)
    }

    pub fn field_contains_is_text(name: &str, value: &str) -> bool {
        matches!(field_named(name), Ok(field) if matches!(field.kind, Kind::Text | Kind::Ip)) && !catalog_dotted(value)
    }

    fn catalog_dotted(text: &str) -> bool {
        text.contains('.') && field_def(text).is_some()
    }

    fn expr_string_test(expr: &Expr) -> bool {
        match expr {
            Expr::Or(left, right) | Expr::And(left, right) => expr_string_test(left) && expr_string_test(right),
            Expr::Not(inner) => expr_string_test(inner),
            Expr::Exists(field) => field.slice.is_none() && field.kind != Kind::Protocol,
            Expr::Cmp(field, Op::AnyEq, Operand::Text(text)) => {
                field.slice.is_none() && field.kind == Kind::Text && !catalog_dotted(text)
            }
            Expr::Cmp(field, Op::Contains, Operand::Text(text)) => {
                field.slice.is_none() && matches!(field.kind, Kind::Text | Kind::Ip) && !catalog_dotted(text)
            }
            _ => false,
        }
    }

    fn describe(tok: &Tok) -> String {
        match tok {
            Tok::Word(word) => format!("\"{word}\""),
            Tok::Quoted(text) => format!("string \"{text}\""),
            other => format!("{other:?}"),
        }
    }

    fn lex(text: &str) -> Result<Vec<Tok>, String> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            let next2 = chars.get(i + 2).copied();
            if c.is_whitespace() { i += 1; continue; }
            let (tok, width) = match c {
                '(' => (Tok::LParen, 1),
                ')' => (Tok::RParen, 1),
                '{' => (Tok::LBrace, 1),
                '}' => (Tok::RBrace, 1),
                ',' => (Tok::Comma, 1),
                '[' => {
                    let close = chars[i..].iter().position(|&ch| ch == ']').ok_or_else(|| "display_filter has an unclosed field slice '['.".to_string())?;
                    out.push(Tok::Slice(chars[i + 1..i + close].iter().collect()));
                    i += close + 1;
                    continue;
                }
                '&' if next == Some('&') => (Tok::And, 2),
                '|' if next == Some('|') => (Tok::Or, 2),
                '^' if next == Some('^') => (Tok::Xor, 2),
                '=' if next == Some('=') && next2 == Some('=') => (Tok::Cmp(Op::AllEq), 3),
                '=' if next == Some('=') => (Tok::Cmp(Op::AnyEq), 2),
                '!' if next == Some('=') && next2 == Some('=') => (Tok::Cmp(Op::AnyNe), 3),
                '!' if next == Some('=') => (Tok::Cmp(Op::AllNe), 2),
                '!' => (Tok::Not, 1),
                '~' if next == Some('=') => (Tok::Cmp(Op::AnyNe), 2),
                '~' => (Tok::Cmp(Op::Matches), 1),
                '>' if next == Some('=') => (Tok::Cmp(Op::Ge), 2),
                '>' => (Tok::Cmp(Op::Gt), 1),
                '<' if next == Some('=') => (Tok::Cmp(Op::Le), 2),
                '<' => (Tok::Cmp(Op::Lt), 1),
                '"' => {
                    let (value, used) = quoted(&chars[i..])?;
                    out.push(Tok::Quoted(value));
                    i += used;
                    continue;
                }
                '\'' => {
                    let (code, used) = char_literal(&chars[i..])?;
                    out.push(Tok::Word(code.to_string()));
                    i += used;
                    continue;
                }
                _ => {
                    let start = i;
                    while i < chars.len() {
                        let ch = chars[i];
                        if ch.is_whitespace() || "(){}[],\"!=<>&|^~".contains(ch) { break; }
                        i += 1;
                    }
                    if i == start { return Err(format!("display_filter has an unexpected character '{c}'.")); }
                    let word: String = chars[start..i].iter().collect();
                    out.push(keyword(&word).unwrap_or(Tok::Word(word)));
                    continue;
                }
            };
            out.push(tok);
            i += width;
        }
        Ok(out)
    }

    fn keyword(word: &str) -> Option<Tok> {
        Some(match word.to_ascii_lowercase().as_str() {
            "and" => Tok::And,
            "or" => Tok::Or,
            "xor" => Tok::Xor,
            "not" => Tok::Not,
            "in" => Tok::In,
            "eq" | "any_eq" => Tok::Cmp(Op::AnyEq),
            "ne" | "all_ne" => Tok::Cmp(Op::AllNe),
            "all_eq" => Tok::Cmp(Op::AllEq),
            "any_ne" => Tok::Cmp(Op::AnyNe),
            "gt" => Tok::Cmp(Op::Gt),
            "ge" => Tok::Cmp(Op::Ge),
            "lt" => Tok::Cmp(Op::Lt),
            "le" => Tok::Cmp(Op::Le),
            "contains" => Tok::Cmp(Op::Contains),
            "matches" => Tok::Cmp(Op::Matches),
            _ => return None,
        })
    }

    /// A character constant such as 'C', '\n' or '\x41', lexed as its code point.
    fn char_literal(chars: &[char]) -> Result<(u32, usize), String> {
        let bad = || "display_filter has an invalid character constant.".to_string();
        let (code, used) = match chars.get(1) {
            Some('\\') => match chars.get(2) {
                Some('x') => {
                    let hex: String = chars.iter().skip(3).take_while(|c| c.is_ascii_hexdigit()).take(2).collect();
                    (u32::from_str_radix(&hex, 16).map_err(|_| bad())?, 3 + hex.len())
                }
                Some(&c) => (match c { 'n' => 10, 't' => 9, 'r' => 13, '0' => 0, 'a' => 7, 'b' => 8, 'f' => 12, 'v' => 11, other => u32::from(other) }, 3),
                None => return Err(bad()),
            },
            Some(&c) if c != '\'' => (u32::from(c), 2),
            _ => return Err(bad()),
        };
        if chars.get(used) != Some(&'\'') { return Err(bad()); }
        Ok((code, used + 1))
    }

    fn quoted(chars: &[char]) -> Result<(String, usize), String> {
        let mut out = String::new();
        let mut i = 1;
        while i < chars.len() {
            match chars[i] {
                '"' => return Ok((out, i + 1)),
                '\\' => {
                    let escaped = *chars.get(i + 1).ok_or("display_filter has an unterminated string escape.")?;
                    i += 2;
                    match escaped {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        '0' => out.push('\0'),
                        'x' => {
                            let hex: String = chars.get(i..i + 2).ok_or("display_filter \\x escape needs two hex digits.")?.iter().collect();
                            let value = u8::from_str_radix(&hex, 16).map_err(|_| "display_filter \\x escape needs two hex digits.".to_string())?;
                            out.push(char::from(value));
                            i += 2;
                        }
                        other => out.push(other),
                    }
                }
                ch => { out.push(ch); i += 1; }
            }
        }
        Err("display_filter has an unterminated string.".into())
    }

    struct Parser { tokens: Vec<Tok>, at: usize, depth: usize }

    impl Parser {
        fn peek(&self) -> Option<&Tok> { self.tokens.get(self.at) }
        fn bump(&mut self) -> Option<Tok> { let tok = self.tokens.get(self.at).cloned(); self.at += 1; tok }
        fn enter(&mut self) -> Result<(), String> {
            self.depth += 1;
            if self.depth > MAX_DEPTH { Err(format!("display_filter nests deeper than {MAX_DEPTH} levels.")) } else { Ok(()) }
        }

        fn or(&mut self) -> Result<Expr, String> {
            self.enter()?;
            let mut left = self.xor()?;
            while self.peek() == Some(&Tok::Or) { self.at += 1; left = Expr::Or(Box::new(left), Box::new(self.xor()?)); }
            self.depth -= 1;
            Ok(left)
        }

        fn xor(&mut self) -> Result<Expr, String> {
            let mut left = self.and()?;
            while self.peek() == Some(&Tok::Xor) { self.at += 1; left = Expr::Xor(Box::new(left), Box::new(self.and()?)); }
            Ok(left)
        }

        fn and(&mut self) -> Result<Expr, String> {
            let mut left = self.unary()?;
            while self.peek() == Some(&Tok::And) { self.at += 1; left = Expr::And(Box::new(left), Box::new(self.unary()?)); }
            Ok(left)
        }

        fn unary(&mut self) -> Result<Expr, String> {
            if self.peek() == Some(&Tok::Not) {
                self.at += 1;
                self.enter()?;
                let inner = self.unary()?;
                self.depth -= 1;
                return Ok(Expr::Not(Box::new(inner)));
            }
            self.primary()
        }

        fn primary(&mut self) -> Result<Expr, String> {
            match self.bump() {
                Some(Tok::LParen) => {
                    let inner = self.or()?;
                    match self.bump() {
                        Some(Tok::RParen) => Ok(inner),
                        _ => Err("display_filter is missing a closing parenthesis.".into()),
                    }
                }
                Some(Tok::Word(name)) => self.test(name),
                Some(other) => Err(format!("display_filter expected a field or protocol but found {}.", describe(&other))),
                None => Err("display_filter ended where a field or protocol was expected.".into()),
            }
        }

        fn test(&mut self, name: String) -> Result<Expr, String> {
            let mut field = field_named(&name)?;
            if let Some(Tok::Slice(spec)) = self.peek().cloned() {
                self.at += 1;
                field = sliced(field, &spec)?;
            }
            match self.peek().cloned() {
                Some(Tok::Cmp(op)) => {
                    self.at += 1;
                    let value = self.bump().ok_or_else(|| format!("display_filter comparison on {name} has no value."))?;
                    if let Tok::Word(word) = &value {
                        if op != Op::Matches && word.contains('.') && field_def(word).is_some() {
                            let mut right = field_named(word)?;
                            if let Some(Tok::Slice(spec)) = self.peek().cloned() {
                                self.at += 1;
                                right = sliced(right, &spec)?;
                            }
                            if field.kind == Kind::Protocol || right.kind == Kind::Protocol {
                                return Err(format!("Protocol fields cannot be compared with {} and {}.", field.name, right.name));
                            }
                            return Ok(Expr::CmpField(field, op, right));
                        }
                    }
                    let operand = operand(&field, op, value)?;
                    Ok(Expr::Cmp(field, op, operand))
                }
                Some(Tok::In) => { self.at += 1; self.set(field) }
                Some(Tok::Not) if self.tokens.get(self.at + 1) == Some(&Tok::In) => {
                    self.at += 2;
                    Ok(Expr::Not(Box::new(self.set(field)?)))
                }
                _ => Ok(Expr::Exists(field)),
            }
        }

        fn set(&mut self, field: Field) -> Result<Expr, String> {
            if self.bump() != Some(Tok::LBrace) { return Err(format!("display_filter set for {} must start with {{.", field.name)); }
            let mut members = Vec::new();
            loop {
                match self.bump() {
                    Some(Tok::RBrace) => break,
                    Some(Tok::Comma) => continue,
                    Some(Tok::Word(word)) => {
                        if let Some((low, high)) = word.split_once("..").filter(|(low, high)| !low.is_empty() && !high.is_empty()) {
                            members.push(Member::Range(
                                operand(&field, Op::Ge, Tok::Word(low.to_owned()))?,
                                operand(&field, Op::Le, Tok::Word(high.to_owned()))?,
                            ));
                        } else {
                            members.push(Member::One(operand(&field, Op::AnyEq, Tok::Word(word))?));
                        }
                    }
                    Some(value @ Tok::Quoted(_)) => members.push(Member::One(operand(&field, Op::AnyEq, value)?)),
                    Some(other) => return Err(format!("display_filter set has unexpected {}.", describe(&other))),
                    None => return Err("display_filter set is missing its closing }.".into()),
                }
            }
            if members.is_empty() { return Err(format!("display_filter set for {} is empty.", field.name)); }
            Ok(Expr::In(field, members))
        }
    }

    fn field_named(name: &str) -> Result<Field, String> {
        let def = field_def(name).ok_or_else(|| format!("\"{name}\" is neither a field nor a protocol name."))?;
        let kind = if def.kind == "protocol" {
            Kind::Protocol
        } else {
            match def.ftype.unwrap_or("string") {
                "number" => Kind::Number,
                "char" => Kind::Char,
                "boolean" => Kind::Boolean,
                "bytes" => Kind::Bytes,
                "ether" => Kind::Ether,
                "ipv4" | "ipv6" => Kind::Ip,
                _ if matches!(name, "ip.src" | "ip.dst" | "ip.addr" | "ipv6.src" | "ipv6.dst" | "ipv6.addr" | "dns.a" | "dns.aaaa") => Kind::Ip,
                _ if matches!(name, "eth.src" | "eth.dst") => Kind::Ether,
                _ => Kind::Text,
            }
        };
        Ok(Field { name: name.to_owned(), kind, slice: None, base: kind })
    }

    /// Applies a Wireshark slice `[i:j]`, `[i-j]`, `[i]`, `[:j]`, `[i:]` (negative offsets count
    /// from the end; commas concatenate ranges). The slice is a byte string.
    fn sliced(mut field: Field, spec: &str) -> Result<Field, String> {
        if matches!(field.kind, Kind::Number | Kind::Boolean) {
            return Err(format!("{} is a number; slices apply to byte, address, string and protocol fields.", field.name));
        }
        let bad = || format!("\"[{spec}]\" is not a valid slice for {}.", field.name);
        let int = |text: &str| -> Result<i64, String> { text.trim().parse::<i64>().map_err(|_| bad()) };
        let mut ranges = Vec::new();
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() { return Err(bad()); }
            let range = if let Some((start, len)) = part.split_once(':') {
                let start = if start.trim().is_empty() { 0 } else { int(start)? };
                let len = if len.trim().is_empty() { None } else { Some(int(len)?) };
                if len.is_some_and(|n| n < 0) { return Err(bad()); }
                SliceRange { start, len }
            } else if let Some(dash) = part[1..].find('-').map(|at| at + 1) {
                let (start, end) = (int(&part[..dash])?, int(&part[dash + 1..])?);
                if (start >= 0) != (end >= 0) || end < start { return Err(bad()); }
                SliceRange { start, len: Some(end - start + 1) }
            } else {
                SliceRange { start: int(part)?, len: Some(1) }
            };
            ranges.push(range);
        }
        field.base = field.kind;
        field.kind = Kind::Bytes;
        field.slice = Some(ranges);
        Ok(field)
    }

    fn raw_bytes(kind: Kind, value: &str) -> Option<Vec<u8>> {
        match kind {
            Kind::Ether | Kind::Bytes => byte_string(value),
            Kind::Ip => match value.parse::<IpAddr>().ok()? {
                IpAddr::V4(addr) => Some(addr.octets().to_vec()),
                IpAddr::V6(addr) => Some(addr.octets().to_vec()),
            },
            _ => Some(value.as_bytes().to_vec()),
        }
    }

    fn apply_slice(bytes: &[u8], ranges: &[SliceRange]) -> Option<Vec<u8>> {
        let total = bytes.len() as i64;
        let mut out = Vec::new();
        for range in ranges {
            let start = if range.start < 0 { total + range.start } else { range.start };
            if start < 0 || start > total { return None; }
            let end = match range.len { Some(len) => start.checked_add(len)?, None => total };
            if end > total { return None; }
            out.extend_from_slice(&bytes[start as usize..end as usize]);
        }
        Some(out)
    }

    fn operand(field: &Field, op: Op, value: Tok) -> Result<Operand, String> {
        let (text, quoted) = match value {
            Tok::Word(word) => (word, false),
            Tok::Quoted(text) => (text, true),
            other => return Err(format!("display_filter expected a value for {} but found {}.", field.name, describe(&other))),
        };
        if op == Op::Matches {
            return Ok(Operand::Regex(Regex::compile(&text)?));
        }
        if field.kind == Kind::Protocol && op != Op::Contains {
            return Err(format!("Protocol {} can only be tested for presence, contains or matches.", field.name));
        }
        let invalid = |what: &str| format!("\"{text}\" is not a valid {what} for {}.", field.name);
        Ok(match field.kind {
            Kind::Number => Operand::Number(number(&text).ok_or_else(|| invalid("number"))?),
            Kind::Char if !quoted => match number(&text) { Some(code) => Operand::Number(code), None => Operand::Text(text) },
            Kind::Boolean => Operand::Number(match text.to_ascii_lowercase().as_str() {
                "1" | "true" => 1_000_000_000,
                "0" | "false" => 0,
                _ => return Err(invalid("boolean (true, false, 1 or 0)")),
            }),
            Kind::Ip if op != Op::Contains => {
                let (addr, prefix) = match text.split_once('/') {
                    Some((addr, bits)) => (addr, Some(bits.parse::<u8>().map_err(|_| invalid("CIDR prefix"))?)),
                    None => (text.as_str(), None),
                };
                let addr: IpAddr = addr.parse().map_err(|_| invalid("IP address"))?;
                let width = if addr.is_ipv4() { 32 } else { 128 };
                if prefix.is_some_and(|bits| bits > width) { return Err(invalid("CIDR prefix")); }
                Operand::Ip(addr, prefix)
            }
            Kind::Ether | Kind::Bytes | Kind::Protocol => {
                if quoted { Operand::Bytes(text.into_bytes()) } else { Operand::Bytes(byte_string(&text).ok_or_else(|| invalid("byte string"))?) }
            }
            _ => Operand::Text(text),
        })
    }

    /// Parses a number at nanosecond scale (value Ã— 10^9) so integers and
    /// fractional seconds such as frame.time_epoch compare exactly.
    fn number(text: &str) -> Option<i128> {
        const SCALE: i128 = 1_000_000_000;
        let (negative, digits) = match text.strip_prefix('-') { Some(rest) => (true, rest), None => (false, text) };
        let lower = digits.to_ascii_lowercase();
        let value = if let Some(hex) = lower.strip_prefix("0x") { i128::from_str_radix(hex, 16).ok()?.checked_mul(SCALE)? }
            else if let Some(oct) = lower.strip_prefix("0o") { i128::from_str_radix(oct, 8).ok()?.checked_mul(SCALE)? }
            else if let Some(bin) = lower.strip_prefix("0b") { i128::from_str_radix(bin, 2).ok()?.checked_mul(SCALE)? }
            else if let Some((whole, fraction)) = lower.split_once('.') {
                if fraction.len() > 9 || fraction.is_empty() || !fraction.chars().all(|c| c.is_ascii_digit()) { return None; }
                if !whole.is_empty() && !whole.chars().all(|c| c.is_ascii_digit()) { return None; }
                let whole: i128 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
                let scaled: i128 = format!("{fraction:0<9}").parse().ok()?;
                whole.checked_mul(SCALE)?.checked_add(scaled)?
            }
            else {
                if lower.is_empty() || !lower.chars().all(|c| c.is_ascii_digit()) { return None; }
                lower.parse::<i128>().ok()?.checked_mul(SCALE)?
            };
        Some(if negative { -value } else { value })
    }

    fn byte_string(text: &str) -> Option<Vec<u8>> {
        let compact: String = if text.contains(':') || text.contains('-') || text.contains('.') {
            let parts: Vec<&str> = text.split(|c| c == ':' || c == '-' || c == '.').collect();
            if parts.iter().any(|part| part.is_empty() || part.len() > 4 || part.len() % 2 == 1 && part.len() != 1) { return None; }
            parts.iter().map(|part| if part.len() == 1 { format!("0{part}") } else { (*part).to_owned() }).collect()
        } else {
            text.to_owned()
        };
        if compact.is_empty() || compact.len() % 2 != 0 { return None; }
        (0..compact.len()).step_by(2).map(|at| u8::from_str_radix(&compact[at..at + 2], 16).ok()).collect()
    }

    fn value_bytes(kind: Kind, value: &str) -> Option<Vec<u8>> {
        match kind {
            Kind::Ether => byte_string(value),
            Kind::Bytes => byte_string(value),
            _ => Some(value.as_bytes().to_vec()),
        }
    }

    fn protocol_present(pkt: &Pkt, name: &str) -> bool {
        name == "frame" || pkt.stack.iter().any(|item| item == name) || (name == "data" && !field_values(pkt, "data.data").is_empty())
    }

    fn values_of(pkt: &Pkt, field: &Field) -> Vec<String> {
        if let Some(ranges) = &field.slice {
            let whole = Field { name: field.name.clone(), kind: field.base, slice: None, base: field.base };
            let raw_kind = if field.base == Kind::Protocol { Kind::Bytes } else { field.base };
            return values_of(pkt, &whole).iter()
                .filter_map(|value| apply_slice(&raw_bytes(raw_kind, value)?, ranges))
                .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
                .collect();
        }
        if field.kind == Kind::Protocol {
            if !protocol_present(pkt, &field.name) { return Vec::new(); }
            let payload = field_values(pkt, "data.data");
            return if payload.is_empty() { vec![String::new()] } else { payload };
        }
        field_values(pkt, &field.name)
    }

    fn eval(expr: &Expr, pkt: &Pkt) -> Result<bool, String> {
        Ok(match expr {
            Expr::Or(left, right) => eval(left, pkt)? || eval(right, pkt)?,
            Expr::Xor(left, right) => eval(left, pkt)? ^ eval(right, pkt)?,
            Expr::And(left, right) => eval(left, pkt)? && eval(right, pkt)?,
            Expr::Not(inner) => !eval(inner, pkt)?,
            Expr::Exists(field) => if field.slice.is_some() { !values_of(pkt, field).is_empty() } else if field.kind == Kind::Protocol { protocol_present(pkt, &field.name) } else { !field_values(pkt, &field.name).is_empty() },
            Expr::Cmp(field, op, operand) => {
                let values = values_of(pkt, field);
                if values.is_empty() { return Ok(false); }
                let mut results = Vec::with_capacity(values.len());
                for value in &values { results.push(compare(field, *op, operand, value)?); }
                match op {
                    Op::AllNe => results.iter().all(|equal| !equal),
                    Op::AllEq => results.iter().all(|equal| *equal),
                    Op::AnyNe => results.iter().any(|equal| !equal),
                    _ => results.iter().any(|hit| *hit),
                }
            }
            Expr::CmpField(field, op, right) => {
                let values = values_of(pkt, field);
                let others = values_of(pkt, right);
                if values.is_empty() || others.is_empty() { return Ok(false); }
                let mut results = Vec::with_capacity(values.len() * others.len());
                for other in &others {
                    let Ok(operand) = operand(field, *op, Tok::Word(other.clone())) else { results.push(false); continue };
                    for value in &values { results.push(compare(field, *op, &operand, value)?); }
                }
                match op {
                    Op::AllNe => results.iter().all(|equal| !equal),
                    Op::AllEq => results.iter().all(|equal| *equal),
                    Op::AnyNe => results.iter().any(|equal| !equal),
                    _ => results.iter().any(|hit| *hit),
                }
            }
            Expr::In(field, members) => {
                let values = values_of(pkt, field);
                let mut hit = false;
                'values: for value in &values {
                    for member in members {
                        let inside = match member {
                            Member::One(one) => compare(field, Op::AnyEq, one, value)?,
                            Member::Range(low, high) => compare(field, Op::Ge, low, value)? && compare(field, Op::Le, high, value)?,
                        };
                        if inside { hit = true; break 'values; }
                    }
                }
                hit
            }
        })
    }

    /// For `!=` and `!==` this returns equality; the caller applies the quantifier.
    fn compare(field: &Field, op: Op, operand: &Operand, value: &str) -> Result<bool, String> {
        let eq_op = matches!(op, Op::AnyEq | Op::AllNe | Op::AllEq | Op::AnyNe);
        Ok(match operand {
            Operand::Regex(regex) => {
                let subject = match field.kind {
                    Kind::Bytes | Kind::Protocol => value_bytes(Kind::Bytes, value).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default(),
                    _ => value.to_owned(),
                };
                regex.is_match(&subject)?
            }
            Operand::Number(right) => {
                let left = if field.kind == Kind::Char {
                    let mut chars = value.chars();
                    match (chars.next(), chars.next()) { (Some(c), None) => Some(i128::from(u32::from(c)) * 1_000_000_000), _ => number(value) }
                } else { number(value) };
                let Some(left) = left else { return Ok(false) };
                order(op, left.cmp(right), eq_op)
            }
            Operand::Ip(addr, prefix) => {
                let Ok(left) = value.parse::<IpAddr>() else { return Ok(false) };
                match prefix {
                    Some(bits) if eq_op => in_prefix(left, *addr, *bits),
                    _ => {
                        let (Some(a), Some(b)) = (ip_number(left), ip_number(*addr)) else { return Ok(false) };
                        if left.is_ipv4() != addr.is_ipv4() { return Ok(false); }
                        order(op, a.cmp(&b), eq_op)
                    }
                }
            }
            Operand::Bytes(needle) => {
                let Some(hay) = value_bytes(if field.kind == Kind::Protocol { Kind::Bytes } else { field.kind }, value) else { return Ok(false) };
                if op == Op::Contains { contains(&hay, needle) } else { order(op, hay.as_slice().cmp(needle.as_slice()), eq_op) }
            }
            Operand::Text(text) => {
                if op == Op::Contains { value.contains(text.as_str()) }
                else if field.kind == Kind::Ip { value.contains(text.as_str()) }
                else if let (false, Some(left), Some(right)) = (eq_op, number(value), number(text)) { order(op, left.cmp(&right), eq_op) }
                else { order(op, value.cmp(text), eq_op) }
            }
        })
    }

    fn order(op: Op, ordering: std::cmp::Ordering, eq_op: bool) -> bool {
        use std::cmp::Ordering::*;
        if eq_op { return ordering == Equal; }
        match op {
            Op::Gt => ordering == Greater,
            Op::Ge => ordering != Less,
            Op::Lt => ordering == Less,
            Op::Le => ordering != Greater,
            _ => ordering == Equal,
        }
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        needle.is_empty() || hay.windows(needle.len()).any(|window| window == needle)
    }

    fn ip_number(addr: IpAddr) -> Option<u128> {
        Some(match addr { IpAddr::V4(v4) => u32::from(v4) as u128, IpAddr::V6(v6) => u128::from(v6) })
    }

    fn in_prefix(value: IpAddr, network: IpAddr, bits: u8) -> bool {
        match (value, network) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits as u32) };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    }

    // ---- Bounded backtracking regular expressions (PCRE subset) ----

    #[derive(Debug)]
    pub struct Regex { alternatives: Vec<Vec<Node>>, icase: bool, anchored_start: bool }

    #[derive(Debug)]
    enum Node {
        Literal(char),
        Any,
        Class(Vec<(char, char)>, bool),
        Start,
        End,
        WordBoundary(bool),
        Group(Vec<Vec<Node>>),
        Repeat(Box<Node>, u32, Option<u32>, bool),
    }

    impl Regex {
        pub fn compile(pattern: &str) -> Result<Regex, String> {
            let mut chars: Vec<char> = pattern.chars().collect();
            let mut icase = false;
            if chars.starts_with(&['(', '?', 'i', ')'][..]) { icase = true; chars.drain(..4); }
            let mut at = 0;
            let alternatives = parse_alternatives(&chars, &mut at, 0)?;
            if at != chars.len() { return Err(format!("Regular expression \"{pattern}\" has an unmatched ).")); }
            let anchored_start = alternatives.iter().all(|seq| matches!(seq.first(), Some(Node::Start)));
            Ok(Regex { alternatives, icase, anchored_start })
        }

        pub fn is_match(&self, text: &str) -> Result<bool, String> {
            let chars: Vec<char> = text.chars().collect();
            let steps = Cell::new(0u64);
            let last = if self.anchored_start { 0 } else { chars.len() };
            for start in 0..=last {
                let machine = Machine { text: &chars, icase: self.icase, steps: &steps };
                if machine.alt(&self.alternatives, start, &mut |_| true)? { return Ok(true); }
            }
            Ok(false)
        }
    }

    fn parse_alternatives(chars: &[char], at: &mut usize, depth: usize) -> Result<Vec<Vec<Node>>, String> {
        if depth > MAX_DEPTH { return Err("Regular expression nests too deeply.".into()); }
        let mut alternatives = vec![Vec::new()];
        while *at < chars.len() {
            let c = chars[*at];
            match c {
                '|' => { *at += 1; alternatives.push(Vec::new()); continue; }
                ')' => break,
                _ => {}
            }
            let atom = parse_atom(chars, at, depth)?;
            let atom = parse_quantifier(chars, at, atom)?;
            alternatives.last_mut().unwrap().push(atom);
        }
        Ok(alternatives)
    }

    fn parse_atom(chars: &[char], at: &mut usize, depth: usize) -> Result<Node, String> {
        let c = chars[*at];
        *at += 1;
        Ok(match c {
            '.' => Node::Any,
            '^' => Node::Start,
            '$' => Node::End,
            '(' => {
                if chars.get(*at..*at + 2) == Some(&['?', ':'][..]) { *at += 2; }
                let inner = parse_alternatives(chars, at, depth + 1)?;
                if chars.get(*at) != Some(&')') { return Err("Regular expression is missing a ).".into()); }
                *at += 1;
                Node::Group(inner)
            }
            '[' => parse_class(chars, at)?,
            '\\' => {
                let escaped = *chars.get(*at).ok_or("Regular expression ends with a backslash.")?;
                *at += 1;
                match escaped {
                    'b' => Node::WordBoundary(true),
                    'B' => Node::WordBoundary(false),
                    other => match class_escape(other) {
                        Some((ranges, negated)) => Node::Class(ranges, negated),
                        None => Node::Literal(literal_escape(other)),
                    },
                }
            }
            '*' | '+' | '?' => return Err(format!("Regular expression quantifier {c} has nothing to repeat.")),
            other => Node::Literal(other),
        })
    }

    fn literal_escape(c: char) -> char {
        match c { 'n' => '\n', 't' => '\t', 'r' => '\r', 'f' => '\u{c}', 'v' => '\u{b}', '0' => '\0', other => other }
    }

    fn class_escape(c: char) -> Option<(Vec<(char, char)>, bool)> {
        let digits = vec![('0', '9')];
        let word = vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')];
        let space = vec![(' ', ' '), ('\t', '\r')];
        Some(match c {
            'd' => (digits, false), 'D' => (digits, true),
            'w' => (word, false), 'W' => (word, true),
            's' => (space, false), 'S' => (space, true),
            _ => return None,
        })
    }

    fn parse_class(chars: &[char], at: &mut usize) -> Result<Node, String> {
        let mut negated = false;
        if chars.get(*at) == Some(&'^') { negated = true; *at += 1; }
        let mut ranges = Vec::new();
        let mut first = true;
        loop {
            let c = *chars.get(*at).ok_or("Regular expression has an unterminated [ class.")?;
            *at += 1;
            if c == ']' && !first { break; }
            first = false;
            let low = if c == '\\' {
                let escaped = *chars.get(*at).ok_or("Regular expression has an unterminated [ class.")?;
                *at += 1;
                if let Some((more, false)) = class_escape(escaped) { ranges.extend(more); continue; }
                literal_escape(escaped)
            } else { c };
            if chars.get(*at) == Some(&'-') && chars.get(*at + 1).is_some_and(|next| *next != ']') {
                *at += 1;
                let mut high = chars[*at];
                *at += 1;
                if high == '\\' { high = literal_escape(*chars.get(*at).ok_or("Regular expression has an unterminated [ class.")?); *at += 1; }
                if high < low { return Err("Regular expression class range is reversed.".into()); }
                ranges.push((low, high));
            } else {
                ranges.push((low, low));
            }
        }
        Ok(Node::Class(ranges, negated))
    }

    fn parse_quantifier(chars: &[char], at: &mut usize, atom: Node) -> Result<Node, String> {
        let (min, max) = match chars.get(*at) {
            Some('*') => { *at += 1; (0, None) }
            Some('+') => { *at += 1; (1, None) }
            Some('?') => { *at += 1; (0, Some(1)) }
            Some('{') => {
                let close = chars[*at..].iter().position(|c| *c == '}').map(|offset| *at + offset);
                let Some(close) = close else { return Ok(atom) };
                let body: String = chars[*at + 1..close].iter().collect();
                let bounds = match body.split_once(',') {
                    None => body.parse::<u32>().ok().map(|n| (n, Some(n))),
                    Some((low, "")) => low.parse::<u32>().ok().map(|n| (n, None)),
                    Some((low, high)) => match (low.parse::<u32>(), high.parse::<u32>()) { (Ok(a), Ok(b)) if a <= b => Some((a, Some(b))), _ => None },
                };
                let Some(bounds) = bounds else { return Ok(atom) };
                if bounds.0 > 1000 || bounds.1.is_some_and(|b| b > 1000) { return Err("Regular expression repeat bound exceeds 1000.".into()); }
                *at = close + 1;
                bounds
            }
            _ => return Ok(atom),
        };
        if matches!(atom, Node::Start | Node::End | Node::WordBoundary(_)) { return Err("Regular expression anchors cannot be repeated.".into()); }
        let greedy = if chars.get(*at) == Some(&'?') { *at += 1; false } else { true };
        Ok(Node::Repeat(Box::new(atom), min, max, greedy))
    }

    struct Machine<'a> { text: &'a [char], icase: bool, steps: &'a Cell<u64> }

    impl<'a> Machine<'a> {
        fn tick(&self) -> Result<(), String> {
            let next = self.steps.get() + 1;
            self.steps.set(next);
            if next > REGEX_STEPS { Err(format!("Regular expression evaluation exceeded {REGEX_STEPS} steps on one value.")) } else { Ok(()) }
        }

        fn alt(&self, alternatives: &[Vec<Node>], pos: usize, cont: &mut dyn FnMut(usize) -> bool) -> Result<bool, String> {
            for seq in alternatives {
                if self.seq(seq, pos, cont)? { return Ok(true); }
            }
            Ok(false)
        }

        fn seq(&self, nodes: &[Node], pos: usize, cont: &mut dyn FnMut(usize) -> bool) -> Result<bool, String> {
            self.tick()?;
            let Some((node, rest)) = nodes.split_first() else { return Ok(cont(pos)) };
            match node {
                Node::Repeat(inner, min, max, greedy) => self.repeat(inner, *min, *max, *greedy, 0, pos, rest, cont),
                Node::Group(inner) => {
                    let mut failure = None;
                    let hit = self.alt(inner, pos, &mut |next| match self.seq(rest, next, cont) {
                        Ok(hit) => hit,
                        Err(error) => { failure = Some(error); true }
                    })?;
                    if let Some(error) = failure { return Err(error); }
                    Ok(hit)
                }
                single => match self.step(single, pos) {
                    Some(next) => self.seq(rest, next, cont),
                    None => Ok(false),
                },
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn repeat(&self, inner: &Node, min: u32, max: Option<u32>, greedy: bool, count: u32, pos: usize, rest: &[Node], cont: &mut dyn FnMut(usize) -> bool) -> Result<bool, String> {
            self.tick()?;
            let can_more = max.map_or(true, |max| count < max);
            let more = |this: &Self, cont: &mut dyn FnMut(usize) -> bool| -> Result<bool, String> {
                if !can_more { return Ok(false); }
                let mut failure = None;
                let hit = this.seq(std::slice::from_ref(inner), pos, &mut |next| {
                    if next == pos && count >= min { return false; }
                    match this.repeat(inner, min, max, greedy, count + 1, next, rest, cont) {
                        Ok(hit) => hit,
                        Err(error) => { failure = Some(error); true }
                    }
                })?;
                if let Some(error) = failure { return Err(error); }
                Ok(hit)
            };
            if greedy {
                if more(self, cont)? { return Ok(true); }
                if count >= min { return self.seq(rest, pos, cont); }
                Ok(false)
            } else {
                if count >= min && self.seq(rest, pos, cont)? { return Ok(true); }
                more(self, cont)
            }
        }

        fn same(&self, a: char, b: char) -> bool {
            a == b || (self.icase && a.to_lowercase().eq(b.to_lowercase()))
        }

        fn step(&self, node: &Node, pos: usize) -> Option<usize> {
            let word = |at: usize| self.text.get(at).is_some_and(|c| c.is_alphanumeric() || *c == '_');
            match node {
                Node::Literal(c) => self.text.get(pos).filter(|t| self.same(**t, *c)).map(|_| pos + 1),
                Node::Any => self.text.get(pos).filter(|t| **t != '\n').map(|_| pos + 1),
                Node::Class(ranges, negated) => {
                    let t = *self.text.get(pos)?;
                    let fold: Vec<char> = if self.icase { t.to_lowercase().chain(t.to_uppercase()).collect() } else { vec![t] };
                    let inside = fold.iter().any(|c| ranges.iter().any(|(low, high)| low <= c && c <= high));
                    if inside != *negated { Some(pos + 1) } else { None }
                }
                Node::Start => if pos == 0 { Some(pos) } else { None },
                Node::End => if pos == self.text.len() { Some(pos) } else { None },
                Node::WordBoundary(want) => {
                    let boundary = (pos > 0 && word(pos - 1)) != word(pos);
                    if boundary == *want { Some(pos) } else { None }
                }
                Node::Group(_) | Node::Repeat(..) => None,
            }
        }
    }
}

/// Open an interface and ingest live Ethernet packets with Linux AF_PACKET.
/// Captures are bounded by packet count and duration; each record includes a short prefix.
fn capture_live(args: &Json) -> Result<Json, String> {
    #[cfg(target_os = "linux")]
    { return capture_live_linux(args); }
    #[cfg(not(target_os = "linux"))]
    { let _ = args; Err("Live interface capture currently requires Linux AF_PACKET; offline pcap/pcapng inspection remains cross-platform.".into()) }
}

#[cfg(target_os = "linux")]
fn capture_live_linux(args: &Json) -> Result<Json, String> {
    use std::ffi::CString;
    use std::io;
    use std::os::raw::{c_char, c_int, c_void};
    use std::time::Duration;
    #[repr(C)] struct SockAddrLl { family: u16, protocol: u16, ifindex: i32, hatype: u16, pkttype: u8, halen: u8, addr: [u8;8] }
    #[repr(C)] struct TimeVal { sec: i64, usec: i64 }
    unsafe extern "C" {
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn bind(fd: c_int, address: *const c_void, length: u32) -> c_int;
        fn if_nametoindex(name: *const c_char) -> u32;
        fn setsockopt(fd: c_int, level: c_int, option: c_int, value: *const c_void, length: u32) -> c_int;
        fn recv(fd: c_int, buffer: *mut c_void, length: usize, flags: c_int) -> isize;
        fn close(fd: c_int) -> c_int;
    }
    let iface = require_text(args, "interface")?;
    let iface = iface.trim();
    if iface.is_empty() || iface.len() > 128 || iface.chars().any(char::is_control) { return Err("A valid interface name is required.".into()); }
    let name = CString::new(iface).map_err(|_| "interface name contains NUL")?;
    let packet_limit = opt_u64(args, "packet_limit")?.unwrap_or(64).clamp(1, 2000) as usize;
    let timeout_ms = opt_u64(args, "timeout_ms")?.unwrap_or(3000).clamp(100, 30000);
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    if index == 0 { return Err(format!("Linux interface {iface} was not found: {}", io::Error::last_os_error())); }
    let fd = unsafe { socket(17, 3, 0x0300) };
    if fd < 0 { return Err(format!("AF_PACKET socket open failed: {}", io::Error::last_os_error())); }
    struct Fd(c_int); impl Drop for Fd { fn drop(&mut self) { unsafe { close(self.0); } } }
    let _fd = Fd(fd);
    let mut timeout = TimeVal { sec: (timeout_ms / 1000) as i64, usec: ((timeout_ms % 1000) * 1000) as i64 };
    let _ = unsafe { setsockopt(fd, 1, 20, &mut timeout as *mut _ as *const c_void, std::mem::size_of::<TimeVal>() as u32) };
    let address = SockAddrLl { family: 17, protocol: 0x0300, ifindex: index as i32, hatype: 0, pkttype: 0, halen: 0, addr: [0;8] };
    if unsafe { bind(fd, &address as *const _ as *const c_void, std::mem::size_of::<SockAddrLl>() as u32) } != 0 { return Err(format!("AF_PACKET bind to {iface} failed: {}", io::Error::last_os_error())); }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut packets = Vec::new();
    let mut buffer = vec![0u8; 65536];
    while packets.len() < packet_limit && Instant::now() < deadline {
        let got = unsafe { recv(fd, buffer.as_mut_ptr() as *mut c_void, buffer.len(), 0) };
        if got < 0 { let error = io::Error::last_os_error(); if error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::TimedOut || error.kind() == io::ErrorKind::Interrupted { continue; } return Err(format!("AF_PACKET receive failed: {error}")); }
        let frame = &buffer[..got as usize];
        let prefix = frame.iter().take(64).map(|b| format!("{b:02x}")).collect::<String>();
        packets.push(crate::obj(vec![("captured_length", n(frame.len() as u64)), ("prefix_hex", s(&prefix))]));
    }
    Ok(crate::obj(vec![("interface", s(iface)), ("link_type", s("Ethernet")), ("packets", Arr(packets.clone())), ("packet_count", n(packets.len() as u64)), ("duration_limit_ms", n(timeout_ms))]))
}

/// Proof that protocol identity is payload-first and that every selection
/// returns an identity receipt. Each case drives the shipped tool over a tiny
/// hand-built capture and reads the receipt back out of the product output.
#[cfg(test)]
mod identity_receipt_proof {
    use super::{call, Json};

    const RECEIPT_FIELDS: &[&str] = &[
        "frame.number",
        "identity.protocol",
        "identity.method",
        "identity.signature",
        "identity.port_agrees",
        "identity.tied",
        "identity.tie_break",
    ];

    fn text(value: &Json) -> String { value.text().map(|v| v.to_string()).unwrap_or_default() }

    fn row(result: &Json, index: usize) -> Json {
        let packets = result.get("normalized_result").and_then(|value| value.get("packets"))
            .and_then(|value| value.array()).expect("packet rows");
        packets[index].clone()
    }

    fn receipt(row: &Json, name: &str) -> String {
        match row.get(name) {
            Ok(value) => value.array().map(|values| values.first().map(text).unwrap_or_default()).unwrap_or_default(),
            Err(_) => String::new(),
        }
    }

    fn dissect(name: &str, bytes: &[u8]) -> Json {
        let fixture = crate::root_hygiene::test_fixture_root(&format!("rea-identity-{name}"));
        let path = fixture.join("capture.pcap");
        std::fs::write(&path, bytes).expect("the fixture capture was written");
        let args = crate::obj(vec![
            ("path", Json::Str(path.to_string_lossy().into_owned())),
            ("fields", Json::Arr(RECEIPT_FIELDS.iter().map(|field| Json::Str((*field).to_string())).collect())),
        ]);
        let result = call("inspect_packet_capture", &args).expect("the capture was dissected");
        std::fs::remove_dir_all(&fixture).ok();
        result
    }

    fn put_be16(out: &mut Vec<u8>, value: u16) { out.extend_from_slice(&value.to_be_bytes()); }
    fn put_le32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_le_bytes()); }

    fn ipv4(proto: u8, transport: &[u8]) -> Vec<u8> {
        let mut ip = Vec::new();
        ip.push(0x45);
        ip.push(0);
        put_be16(&mut ip, (20 + transport.len()) as u16);
        put_be16(&mut ip, 1);
        put_be16(&mut ip, 0x4000);
        ip.push(64);
        ip.push(proto);
        put_be16(&mut ip, 0);
        ip.extend_from_slice(&[10, 0, 0, 1]);
        ip.extend_from_slice(&[10, 0, 0, 2]);
        let mut frame = vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        put_be16(&mut frame, 0x0800);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(transport);
        frame
    }

    fn tcp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut segment = Vec::new();
        put_be16(&mut segment, sport);
        put_be16(&mut segment, dport);
        put_le32(&mut segment, 1000);
        put_le32(&mut segment, 0);
        segment.push(0x50);
        segment.push(0x18);
        put_be16(&mut segment, 8192);
        put_be16(&mut segment, 0);
        put_be16(&mut segment, 0);
        segment.extend_from_slice(payload);
        ipv4(6, &segment)
    }

    fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut datagram = Vec::new();
        put_be16(&mut datagram, sport);
        put_be16(&mut datagram, dport);
        put_be16(&mut datagram, (8 + payload.len()) as u16);
        put_be16(&mut datagram, 0);
        datagram.extend_from_slice(payload);
        ipv4(17, &datagram)
    }

    fn capture(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        for frame in frames {
            out.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(frame);
        }
        out
    }

    /// A DNP3 data link header on the ports of IEC 104 and RTSP. The payload
    /// signature selects DNP3 and the ports are recorded as not agreeing.
    #[test]
    fn payload_signature_selects_over_ports_of_another_protocol() {
        let payload = [0x05u8, 0x64, 0x05, 0xc0, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00];
        let result = dissect("payload-over-port", &capture(&[tcp(2404, 554, &payload)]));
        let row = row(&result, 0);
        assert_eq!(receipt(&row, "identity.protocol"), "dnp3");
        assert_eq!(receipt(&row, "identity.method"), "payload-signature");
        assert_eq!(receipt(&row, "identity.signature"), "dnp3 data link header");
        assert_eq!(receipt(&row, "identity.port_agrees"), "false");
        assert_eq!(receipt(&row, "identity.tied"), "");
    }

    /// An NNTP greeting on port 119 also reads as an IRC numeric and as a
    /// PostgreSQL message header. The port breaks that tie and the receipt
    /// names every candidate that verified and the breaker that settled it.
    #[test]
    fn port_breaks_a_tie_between_verifying_signatures() {
        let payload = b"200 pan NNTP server ready\r\n";
        let result = dissect("port-tie-break", &capture(&[tcp(119, 49152, payload)]));
        let row = row(&result, 0);
        assert_eq!(receipt(&row, "identity.protocol"), "nntp");
        assert_eq!(receipt(&row, "identity.signature"), "nntp status or greeting line");
        assert_eq!(receipt(&row, "identity.method"), "payload-signature-port-corroborated");
        assert_eq!(receipt(&row, "identity.port_agrees"), "true");
        assert_eq!(receipt(&row, "identity.tie_break"), "port");
        assert!(receipt(&row, "identity.tied").contains("irc"), "the IRC reading is disclosed: {}", receipt(&row, "identity.tied"));
        assert!(receipt(&row, "identity.tied").contains("pgsql"), "the PostgreSQL reading is disclosed: {}", receipt(&row, "identity.tied"));
    }

    /// A CoAP request on ports that name nothing. The datagram signature
    /// selects CoAP where the ports alone would have pointed elsewhere.
    #[test]
    fn payload_signature_selects_on_a_datagram_without_a_known_port() {
        let payload = [0x40u8, 0x01, 0x00, 0x01, 0xff, b'h', b'i'];
        let result = dissect("coap-off-port", &capture(&[udp(45000, 45001, &payload)]));
        let row = row(&result, 0);
        assert_eq!(receipt(&row, "identity.protocol"), "coap");
        assert_eq!(receipt(&row, "identity.method"), "payload-signature");
        assert_eq!(receipt(&row, "identity.signature"), "coap base header");
        assert_eq!(receipt(&row, "identity.port_agrees"), "false");
    }

    /// A payload that verifies no signature still takes its protocol from the
    /// port, and the receipt says so instead of passing the guess off as evidence.
    #[test]
    fn port_only_selection_is_named_and_disclosed() {
        let payload = [0xaa; 16];
        let result = dissect("port-only", &capture(&[tcp(502, 49152, &payload)]));
        let row = row(&result, 0);
        assert_eq!(receipt(&row, "identity.protocol"), "modbus");
        assert_eq!(receipt(&row, "identity.method"), "port-only");
        assert_eq!(receipt(&row, "identity.signature"), "none");
        assert_eq!(receipt(&row, "identity.port_agrees"), "true");
    }

    /// The same payload signature on a port that belongs to it is corroborated,
    /// so the receipt distinguishes evidence from a lucky port.
    #[test]
    fn payload_signature_on_its_own_port_is_corroborated() {
        let payload = [0x05u8, 0x64, 0x05, 0xc0, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00];
        let result = dissect("payload-corroborated", &capture(&[tcp(20000, 49152, &payload)]));
        let row = row(&result, 0);
        assert_eq!(receipt(&row, "identity.protocol"), "dnp3");
        assert_eq!(receipt(&row, "identity.method"), "payload-signature-port-corroborated");
        assert_eq!(receipt(&row, "identity.port_agrees"), "true");
        assert_eq!(receipt(&row, "identity.tie_break"), "");
    }
}
