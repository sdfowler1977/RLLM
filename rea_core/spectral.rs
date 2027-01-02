//! Spectral measurements and the in-process signal-decoder catalog.
//!
//! Research references implemented from the published algorithms:
//! Cooley–Tukey radix-2 FFT; chirp convolution for other DFT lengths;
//! Goertzel's single-bin DFT; the sine window and Princen–Bradley
//! MDCT/IMDCT pair reduced to one length-2N Fourier transform;
//! blocked matrix updates of a second-order recurrence.
//! RFC 6716 was reviewed for packet codes 0 through 3, SILK, Hybrid, and CELT.
//! A private band layout is rejected.
use crate::Json;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

type Result<T> = std::result::Result<T, String>;

pub const TOOLS: &[&str] = &["inspect_signal_decoders"];

pub struct DecoderHelp {
    pub id: &'static str,
    pub name: &'static str,
    pub lines: &'static [&'static str],
}

pub fn decoders() -> &'static [DecoderHelp] {
    &DECODERS
}

const DECODERS: [DecoderHelp; 8] = [
    DecoderHelp {
        id: "wav",
        name: "WAV PCM",
        lines: &[
            "id: wav",
            "Decodes a RIFF WAVE file: integer PCM, IEEE float, and extensible PCM.",
            "channels: taken from the format chunk",
            "samples: interleaved, full scale is 1.0",
        ],
    },
    DecoderHelp {
        id: "pcm",
        name: "raw PCM",
        lines: &[
            "id: pcm",
            "Decodes interleaved raw PCM.",
            "option rate: sample rate in hertz, required",
            "option channels: channel count, default 1",
            "option bits: sample width, required, 8, 16, 24, 32, or 64",
            "option encoding: signed, unsigned, or float. If omitted, 8-bit is unsigned, 16-bit and 24-bit are signed, and 32-bit and 64-bit are float. Float is only 32-bit or 64-bit.",
        ],
    },
    DecoderHelp {
        id: "opus",
        name: "fullband packet reader",
        lines: &[
            "id: opus",
            "Reads packet codes 0, 1, 2, and 3. RFC 6716 modes are SILK, Hybrid, and CELT. CELT frames are 120, 240, 480, or 960 samples. Active and inactive SILK frames are decoded. The post-filter is applied when a frame carries one.",
            "Channel mapping family 0 carries one or two channels. Family 1 carries one to eight channels. Family 255 uses the mapping in the identification header. Any other family returns an error.",
            "A private trailing integrity word and per-band layout is rejected.",
            "Output sample rate is 48000.",
        ],
    },
    DecoderHelp {
        id: "aac-lc",
        name: "AAC low complexity",
        lines: &[
            "id: aac-lc",
            "Decodes ADTS AAC-LC frames, including long windows, start and stop transitions, and eight-short sequences.",
            "Single-channel, channel-pair, and coupling elements are decoded.",
            "Spectral data uses the unsigned escape codebook.",
            "Prediction and gain control return an error for that frame.",
        ],
    },
    DecoderHelp {
        id: "stream-bytes",
        name: "byte stream compare",
        lines: &[
            "id: stream-bytes",
            "Compares the recording byte-for-byte with another local file.",
            "option other: absolute or relative path of the second stream, required",
            "Reports the first mismatch, mismatch count, and insertion or deletion gaps.",
        ],
    },
    DecoderHelp {
        id: "fft",
        name: "discrete Fourier transform",
        lines: &[
            "id: fft",
            "Radix-2 Fourier transform of decoded mono audio, zero-padded to a power of two.",
            "Returns bin frequencies and magnitudes.",
        ],
    },
    DecoderHelp {
        id: "goertzel",
        name: "Goertzel magnitude",
        lines: &[
            "id: goertzel",
            "Single-bin magnitude of decoded mono audio.",
            "option frequency: hertz, required",
        ],
    },
    DecoderHelp {
        id: "beacon",
        name: "18-20 kHz beacon",
        lines: &[
            "id: beacon",
            "Searches decoded mono audio for a tone in a high band.",
            "option low: band start in hertz, default 18000",
            "option high: band end in hertz, default 20000",
        ],
    },
];

fn catalog_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    for decoder in &DECODERS {
        bytes.extend(decoder.id.as_bytes());
        bytes.push(0);
        bytes.extend(decoder.name.as_bytes());
        bytes.push(0);
        for line in decoder.lines {
            bytes.extend(line.as_bytes());
            bytes.push(b'\n');
        }
    }
    bytes
}

pub fn catalog_sha256() -> Result<String> {
    sha256_digest(&catalog_bytes())
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "inspect_signal_decoders" => inspect(args),
        other => Err(format!("{other} is not implemented in this module")),
    }
}

fn fold_ascii(text: &str, cancel: &Cancel) -> Result<String> {
    let mut folded = String::new();
    folded.try_reserve(text.len()).map_err(|_| "allocation of query bytes exceeds the address-space limit".to_string())?;
    for (index, ch) in text.chars().enumerate() {
        if index % 4096 == 0 {
            tick(cancel)?;
        }
        folded.push(ch.to_ascii_lowercase());
    }
    Ok(folded)
}

fn inspect(args: &Json) -> Result<Json> {
    let _ = take_fault();
    let fields = object(args)?;
    for key in fields.keys() {
        if !matches!(
            key.as_str(),
            "producer_limits" | "decoder" | "query" | "offset" | "limit"
        ) {
            return Err(format!("unknown field {key}"));
        }
    }
    let limits = inspect_limits(fields.get("producer_limits"))?;
    let cancel = production_cancel();
    tick(&cancel)?;
    let decoder = optional_text(fields.get("decoder"))?;
    let query_src = match fields.get("query") {
        None => "",
        Some(Json::Str(text)) => text.as_str(),
        Some(_) => return Err("query must be a string".into()),
    };
    if query_src.len() as u64 > limits.output_bytes {
        return Err(format!("query of {} bytes exceeds output_bytes {}", query_src.len(), limits.output_bytes));
    }
    let query_bytes = query_src.len() as u64;
    let _query_hold = guard_bytes(query_bytes.saturating_mul(2))?;
    let escaped = json_escaped_len_timed(query_src, Some(&cancel))?;
    let projected = escaped.saturating_add(1024);
    if projected > limits.output_bytes {
        return Err(format!("inspector output of {projected} bytes exceeds output_bytes {}", limits.output_bytes));
    }
    let query_fold = fold_ascii(query_src, &cancel)?;
    let query = query_src.to_string();
    tick(&cancel)?;
    let offset = optional_u64(fields.get("offset"), 0)?;
    let limit = optional_limit(fields.get("limit"))?;
    if let Some(id) = decoder.as_deref() {
        if !valid_decoder_id(id) {
            return Err("decoder id is not a catalog identifier".into());
        }
        let found = DECODERS.iter().find(|item| item.id == id);
        let Some(found) = found else {
            return Err(format!("decoder {id} is not installed"));
        };
        let mut matched = Vec::new();
        for (index, line) in found.lines.iter().enumerate() {
            if index % 8 == 0 {
                tick(&cancel)?;
            }
            if query_fold.is_empty() || line.to_ascii_lowercase().contains(&query_fold) {
                matched.push((index + 1, *line));
            }
        }
        let page = page(matched.len(), offset, limit)?;
        let help: Vec<Json> = matched[page.start..page.end]
            .iter()
            .map(|(number, text)| obj([("line_number", jnum(*number as u64)), ("text", jstr(text))]))
            .collect();
        return ensure_output(
            inspect_body(
                selection(Some(id.to_string()), &query, offset, limit, &limits),
                &[],
                &help,
                "help-lines",
                found.lines.len(),
                matched.len(),
                page,
                &limits,
                &cancel,
            )?,
            &limits,
            &cancel,
        );
    }
    let mut matched = Vec::new();
    for (index, item) in DECODERS.iter().enumerate() {
        if index % 8 == 0 {
            tick(&cancel)?;
        }
        if query_fold.is_empty() || item.id.to_ascii_lowercase().contains(&query_fold) || item.name.to_ascii_lowercase().contains(&query_fold) {
            matched.push(item);
        }
    }
    let page = page(matched.len(), offset, limit)?;
    let rows: Vec<Json> = matched[page.start..page.end]
        .iter()
        .map(|item| obj([("id", jstr(item.id)), ("name", jstr(item.name))]))
        .collect();
    ensure_output(
        inspect_body(
            selection(None, &query, offset, limit, &limits),
            &rows,
            &[],
            "decoders",
            DECODERS.len(),
            matched.len(),
            page,
            &limits,
            &cancel,
        )?,
        &limits,
        &cancel,
    )
}

fn inspect_limits(value: Option<&Json>) -> Result<DecodeLimits> {
    if let Some(Json::Obj(map)) = value {
        if map.contains_key("input_bytes") {
            return Err("inspect_signal_decoders does not accept producer_limits.input_bytes".into());
        }
    }
    read_decode_limits(value)
}

struct Page {
    start: usize,
    end: usize,
    has_more: bool,
}

fn page(matching: usize, offset: u64, limit: Option<u64>) -> Result<Page> {
    if offset > usize::MAX as u64 {
        return Err("offset is too large".into());
    }
    let start = (offset as usize).min(matching);
    let remaining = matching - start;
    let take = match limit {
        None => remaining,
        Some(limit) => remaining.min(limit as usize),
    };
    Ok(Page {
        start,
        end: start + take,
        has_more: remaining > take,
    })
}

fn selection(decoder: Option<String>, query: &str, offset: u64, limit: Option<u64>, limits: &DecodeLimits) -> Json {
    obj([
        ("producer_limits", limit_json(limits, false)),
        ("decoder", decoder.map(|text| jstr(&text)).unwrap_or(Json::Null)),
        ("query", jstr(query)),
        ("offset", jnum(offset)),
        ("limit", limit.map(jnum).unwrap_or(Json::Null)),
    ])
}

fn inspect_body(
    selection: Json,
    decoders: &[Json],
    help: &[Json],
    unit: &str,
    examined: usize,
    matching: usize,
    page: Page,
    limits: &DecodeLimits,
    cancel: &Cancel,
) -> Result<Json> {
    let digest = sha256_limited(&catalog_bytes(), cancel)?;
    Ok(obj([
        ("selection", selection),
        ("decoders", Json::Arr(decoders.to_vec())),
        ("help_lines", Json::Arr(help.to_vec())),
        (
            "output_window",
            obj([
                ("unit", jstr(unit)),
                ("examined", jnum(examined as u64)),
                ("matching", jnum(matching as u64)),
                ("returned", jnum((page.end - page.start) as u64)),
                ("has_more", Json::Bool(page.has_more)),
            ]),
        ),
        (
            "diagnostics",
            jstr("In-process decoder catalog. Query bytes, serialized output, address space, and the producer deadline are enforced. No external process is launched and no hardware is acquired."),
        ),
        ("tool", tool_json(&digest)),
        ("resource_limiter", limiter_json(limits)?),
        ("limits", limit_json(limits, true)),
        ("hardware_acquisition", jstr("not-performed")),
    ]))
}

pub fn tool_json(digest: &str) -> Json {
    obj([
        ("configured_path", jstr("in-process")),
        ("path", jstr("in-process")),
        ("sha256", jstr(digest)),
        ("version_banner", jstr("in-process signal decoders")),
        ("version_diagnostics", jstr("")),
        ("arguments", Json::Arr(vec![])),
    ])
}

pub fn limiter_json(limits: &DecodeLimits) -> Result<Json> {
    let budget = resident_budget_bytes();
    let address = limits.address_space_bytes.min(budget);
    let text = format!(
        "{}:{}:{}:{}:{}:{}",
        limits.output_bytes, limits.command_timeout_ms, address, limits.file_bytes, limits.cpu_seconds, budget
    );
    let digest = sha256_digest(text.as_bytes())?;
    Ok(obj([
        ("configured_path", jstr("in-process")),
        ("path", jstr("in-process")),
        ("sha256", jstr(&digest)),
        ("arguments", Json::Arr(vec![])),
        ("address_space_bytes", jnum(address)),
        ("resident_budget_bytes", jnum(budget)),
        ("cpu_seconds", jnum(limits.cpu_seconds)),
        ("command_timeout_ms", jnum(limits.command_timeout_ms)),
    ]))
}

#[derive(Clone, Copy)]
pub struct DecodeLimits {
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub command_timeout_ms: u64,
    pub address_space_bytes: u64,
    pub file_bytes: u64,
    pub cpu_seconds: u64,
}

impl DecodeLimits {
    pub const fn defaults() -> Self {
        Self {
            input_bytes: 32 * 1024 * 1024,
            output_bytes: 4 * 1024 * 1024,
            command_timeout_ms: 30_000,
            address_space_bytes: 1024 * 1024 * 1024,
            file_bytes: 64 * 1024 * 1024,
            cpu_seconds: 30,
        }
    }
}

pub fn limit_json(limits: &DecodeLimits, with_input: bool) -> Json {
    let mut fields = Vec::new();
    if with_input {
        fields.push(("input_bytes", jnum(limits.input_bytes)));
    }
    fields.extend([
        ("output_bytes", jnum(limits.output_bytes)),
        ("command_timeout_ms", jnum(limits.command_timeout_ms)),
        ("address_space_bytes", jnum(limits.address_space_bytes)),
        ("file_bytes", jnum(limits.file_bytes)),
        ("cpu_seconds", jnum(limits.cpu_seconds)),
    ]);
    obj_vec(fields)
}

pub fn read_decode_limits(value: Option<&Json>) -> Result<DecodeLimits> {
    let limits = read_decode_limits_raw(value)?;
    let enforced = enforce_limits(limits);
    set_active(enforced);
    Ok(enforced)
}

fn read_decode_limits_raw(value: Option<&Json>) -> Result<DecodeLimits> {
    let Some(value) = value else {
        return Ok(DecodeLimits::defaults());
    };
    if matches!(value, Json::Null) {
        return Err("producer_limits must be an object".into());
    }
    let obj = match value {
        Json::Obj(map) => map,
        _ => return Err("producer_limits must be an object".into()),
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "input_bytes" | "output_bytes" | "command_timeout_ms" | "address_space_bytes" | "file_bytes" | "cpu_seconds"
        ) {
            return Err(format!("unknown producer limit {key}"));
        }
    }
    let mut limits = DecodeLimits::defaults();
    if let Some(value) = positive(obj.get("input_bytes"), "input_bytes")? {
        limits.input_bytes = value;
    }
    if let Some(value) = positive(obj.get("output_bytes"), "output_bytes")? {
        limits.output_bytes = value;
    }
    if let Some(value) = positive(obj.get("command_timeout_ms"), "command_timeout_ms")? {
        limits.command_timeout_ms = value;
    }
    if let Some(value) = positive(obj.get("address_space_bytes"), "address_space_bytes")? {
        limits.address_space_bytes = value;
    }
    if let Some(value) = positive(obj.get("file_bytes"), "file_bytes")? {
        limits.file_bytes = value;
    }
    if let Some(value) = positive(obj.get("cpu_seconds"), "cpu_seconds")? {
        limits.cpu_seconds = value;
    }
    Ok(limits)
}

fn positive(value: Option<&Json>, name: &str) -> Result<Option<u64>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let max = limit_max(name);
    match schema_u64(value, 1, max) {
        Ok(number) => Ok(Some(number)),
        Err(err) if err.contains("time limit") => Err(err),
        Err(_) => Err(format!("{name} must be an integer from 1 to {max}")),
    }
}

const JSON_INT_MAX: u64 = 9_007_199_254_740_991;
const TIMEOUT_MAX: u64 = 2_147_483_647;
const CPU_SECONDS_CEILING: u64 = 120;
const TIMEOUT_MS_CEILING: u64 = 120_000;

thread_local! {
    static ACTIVE: Cell<DecodeLimits> = Cell::new(DecodeLimits::defaults());
}

fn set_active(limits: DecodeLimits) {
    let _ = take_fault();
    ACTIVE.with(|slot| slot.set(limits));
}

thread_local! {
    static SPECTRAL_FAULT: Cell<Option<String>> = const { Cell::new(None) };
}

#[allow(dead_code)]
fn record_fault(message: String) {
    SPECTRAL_FAULT.with(|cell| {
        let existing = cell.take();
        cell.set(Some(existing.unwrap_or(message)));
    });
}

fn take_fault() -> Option<String> {
    SPECTRAL_FAULT.with(|cell| cell.take())
}

fn refuse_prior_fault() -> Result<()> {
    match take_fault() {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

fn active_limits() -> DecodeLimits {
    ACTIVE.with(|slot| slot.get())
}

pub fn resident_budget_bytes() -> u64 {
    static BUDGET: OnceLock<u64> = OnceLock::new();
    *BUDGET.get_or_init(|| resident_budget_from_physical(physical_memory_bytes()))
}

fn resident_budget_from_physical(physical: u64) -> u64 {
    physical / 2
}

fn physical_memory_bytes() -> u64 {
    match read_platform_memory() {
        Some(bytes) if bytes > 0 => bytes,
        _ => 32 << 30,
    }
}

fn read_platform_memory() -> Option<u64> {
    #[cfg(windows)]
    {
        return windows_physical_memory();
    }
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        if let Some(bytes) = linux_sysconf_memory() {
            return Some(bytes);
        }
        meminfo_file()
    }
}

#[cfg(windows)]
fn windows_physical_memory() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    }
    unsafe {
        let mut status = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        if GlobalMemoryStatusEx(&mut status) != 0 && status.total_phys > 0 {
            return Some(status.total_phys);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_sysconf_memory() -> Option<u64> {
    extern "C" {
        fn sysconf(name: i32) -> i64;
    }
    const SC_PAGESIZE: i32 = 30;
    const SC_PHYS_PAGES: i32 = 85;
    unsafe {
        let page = sysconf(SC_PAGESIZE);
        let pages = sysconf(SC_PHYS_PAGES);
        if page > 0 && pages > 0 {
            return Some((page as u64).saturating_mul(pages as u64));
        }
    }
    None
}

#[cfg(not(windows))]
fn meminfo_file() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    meminfo_total_bytes(&text)
}

fn meminfo_total_bytes(text: &str) -> Option<u64> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        if kb == 0 {
            return None;
        }
        return Some(kb.saturating_mul(1024));
    }
    None
}

fn enforce_limits(mut limits: DecodeLimits) -> DecodeLimits {
    let budget = resident_budget_bytes().max(1);
    limits.input_bytes = limits.input_bytes.min(budget);
    limits.output_bytes = limits.output_bytes.min(budget);
    limits.address_space_bytes = limits.address_space_bytes.min(budget);
    limits.file_bytes = limits.file_bytes.min(budget);
    limits.cpu_seconds = limits.cpu_seconds.min(CPU_SECONDS_CEILING).max(1);
    let timeout_cap = limits.cpu_seconds.saturating_mul(1000).min(TIMEOUT_MS_CEILING);
    limits.command_timeout_ms = limits.command_timeout_ms.min(timeout_cap).max(1);
    limits
}

static RESERVED: AtomicU64 = AtomicU64::new(0);

struct Reservation {
    bytes: u64,
}

fn subtract_reserved(bytes: u64) {
    if bytes == 0 {
        return;
    }
    let mut current = RESERVED.load(Ordering::Acquire);
    loop {
        let next = current.saturating_sub(bytes);
        match RESERVED.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(seen) => current = seen,
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        subtract_reserved(self.bytes);
    }
}

struct HeldCharge {
    ptr: usize,
    bytes: u64,
    next: *mut HeldCharge,
}

struct HeldHead(*mut HeldCharge);
unsafe impl Send for HeldHead {}

static HELD_OUTPUTS: Mutex<HeldHead> = Mutex::new(HeldHead(std::ptr::null_mut()));
static HELD_OUTPUTS_LIVE: AtomicUsize = AtomicUsize::new(0);

fn retain_output(buf: &Vec<f64>, mut charge: Reservation) -> Reservation {
    if charge.bytes == 0 || buf.capacity() == 0 {
        return charge;
    }
    let layout = Layout::new::<HeldCharge>();
    let node = unsafe { System.alloc(layout) } as *mut HeldCharge;
    if node.is_null() {
        std::mem::forget(charge);
        return Reservation { bytes: 0 };
    }
    unsafe {
        (*node).ptr = buf.as_ptr() as usize;
        (*node).bytes = charge.bytes;
        (*node).next = std::ptr::null_mut();
        let mut head = HELD_OUTPUTS.lock().unwrap_or_else(|err| err.into_inner());
        (*node).next = head.0;
        head.0 = node;
        HELD_OUTPUTS_LIVE.fetch_add(1, Ordering::Release);
    }
    charge.bytes = 0;
    charge
}

fn release_output_charge(ptr: *mut u8) {
    if ptr.is_null() || HELD_OUTPUTS_LIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = ptr as usize;
    let mut head = HELD_OUTPUTS.lock().unwrap_or_else(|err| err.into_inner());
    let mut prev: *mut HeldCharge = std::ptr::null_mut();
    let mut cur = head.0;
    while !cur.is_null() {
        unsafe {
            if (*cur).ptr == key {
                let next = (*cur).next;
                let bytes = (*cur).bytes;
                if prev.is_null() {
                    head.0 = next;
                } else {
                    (*prev).next = next;
                }
                HELD_OUTPUTS_LIVE.fetch_sub(1, Ordering::Release);
                drop(head);
                System.dealloc(cur as *mut u8, Layout::new::<HeldCharge>());
                subtract_reserved(bytes);
                return;
            }
            prev = cur;
            cur = (*cur).next;
        }
    }
}

fn move_output_charge(from: *mut u8, to: *mut u8) {
    if from == to || HELD_OUTPUTS_LIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = from as usize;
    let head = HELD_OUTPUTS.lock().unwrap_or_else(|err| err.into_inner());
    let mut cur = head.0;
    while !cur.is_null() {
        unsafe {
            if (*cur).ptr == key {
                (*cur).ptr = to as usize;
                return;
            }
            cur = (*cur).next;
        }
    }
}

struct OutputBudgetAlloc;

unsafe impl GlobalAlloc for OutputBudgetAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        release_output_charge(ptr);
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() && new_ptr != ptr {
            move_output_charge(ptr, new_ptr);
        }
        new_ptr
    }
}

#[global_allocator]
static OUTPUT_BUDGET_ALLOC: OutputBudgetAlloc = OutputBudgetAlloc;

fn reserved_bytes() -> u64 {
    RESERVED.load(Ordering::Acquire)
}

fn guard_bytes(bytes: u64) -> Result<Reservation> {
    if bytes == 0 {
        return Ok(Reservation { bytes: 0 });
    }
    let cap = active_limits().address_space_bytes.min(resident_budget_bytes());
    let mut current = RESERVED.load(Ordering::Acquire);
    loop {
        let next = current.saturating_add(bytes);
        if bytes > cap || next < current || next > cap {
            return Err(format!("allocation of {bytes} bytes exceeds the address-space limit {cap}"));
        }
        match RESERVED.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(Reservation { bytes }),
            Err(seen) => current = seen,
        }
    }
}

fn note_hash_block() {
}

fn note_examined() {
}

fn validate_samples(samples: &[f64], what: &str, cancel: &Cancel) -> Result<()> {
    let mut max_abs = 0.0;
    let mut max_at = 0usize;
    for (index, sample) in samples.iter().enumerate() {
        note_examined();
        if index % 256 == 0 {
            tick(cancel)?;
        }
        if !sample.is_finite() {
            return Err(format!("{what} sample {index} is not finite"));
        }
        let abs = sample.abs();
        if abs > max_abs {
            max_abs = abs;
            max_at = index;
        }
    }
    let n = samples.len().max(1) as f64;
    if max_abs > 0.0 && max_abs > 1e300 / n {
        return Err(format!("{what} sample {max_at} magnitude overflows the transform"));
    }
    Ok(())
}

struct Cancel {
    started: Instant,
    cpu_seconds: u64,
    timeout_ms: u64,
    ops: AtomicU64,
    op_limit: u64,
    cpu_ns: AtomicU64,
    generation: u64,
}

static CANCEL_GENERATION: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static THREAD_CPU: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

fn production_cancel() -> Cancel {
    let limits = active_limits();
    Cancel {
        started: Instant::now(),
        cpu_seconds: limits.cpu_seconds,
        timeout_ms: limits.command_timeout_ms,
        ops: AtomicU64::new(0),
        op_limit: limits.cpu_seconds.saturating_mul(5_000_000).max(1),
        cpu_ns: AtomicU64::new(0),
        generation: CANCEL_GENERATION.fetch_add(1, Ordering::Relaxed),
    }
}

fn budget_expired(cancel: &Cancel) -> bool {
    deadline_reached(cancel, cancel.ops.load(Ordering::Relaxed))
}

fn deadline_reached(cancel: &Cancel, seen: u64) -> bool {
    if cancel.cpu_seconds == 0 || cancel.timeout_ms == 0 {
        return true;
    }
    let wall_ms = cancel.started.elapsed().as_millis() as u64;
    if wall_ms >= cancel.timeout_ms {
        return true;
    }
    if seen % 64 == 0 {
        charge_thread_cpu(cancel);
    }
    cancel.cpu_ns.load(Ordering::Relaxed) >= cancel.cpu_seconds.saturating_mul(1_000_000_000)
}

fn charge_thread_cpu(cancel: &Cancel) {
    let now = thread_cpu_ns();
    THREAD_CPU.with(|cell| {
        let (generation, last) = cell.get();
        if generation != cancel.generation {
            cell.set((cancel.generation, now));
            return;
        }
        let delta = now.saturating_sub(last);
        cell.set((cancel.generation, now));
        if delta > 0 {
            cancel.cpu_ns.fetch_add(delta, Ordering::Relaxed);
        }
    });
}

fn thread_cpu_ns() -> u64 {
    #[cfg(windows)]
    {
        return windows_thread_cpu_ns();
    }
    #[cfg(all(not(windows), target_os = "linux"))]
    {
        return linux_thread_cpu_ns();
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        0
    }
}

#[cfg(windows)]
fn windows_thread_cpu_ns() -> u64 {
    #[repr(C)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }
    extern "system" {
        fn GetCurrentThread() -> isize;
        fn GetThreadTimes(thread: isize, created: *mut FileTime, exited: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    }
    unsafe {
        let mut created = FileTime { lo: 0, hi: 0 };
        let mut exited = FileTime { lo: 0, hi: 0 };
        let mut kernel = FileTime { lo: 0, hi: 0 };
        let mut user = FileTime { lo: 0, hi: 0 };
        if GetThreadTimes(GetCurrentThread(), &mut created, &mut exited, &mut kernel, &mut user) == 0 {
            return 0;
        }
        let kernel_ticks = ((kernel.hi as u64) << 32) | kernel.lo as u64;
        let user_ticks = ((user.hi as u64) << 32) | user.lo as u64;
        kernel_ticks.saturating_add(user_ticks).saturating_mul(100)
    }
}

#[cfg(all(not(windows), target_os = "linux"))]
fn linux_thread_cpu_ns() -> u64 {
    #[repr(C)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }
    extern "C" {
        fn clock_gettime(clock: i32, out: *mut Timespec) -> i32;
    }
    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
    unsafe {
        let mut spec = Timespec { sec: 0, nsec: 0 };
        if clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut spec) != 0 || spec.sec < 0 || spec.nsec < 0 {
            return 0;
        }
        (spec.sec as u64).saturating_mul(1_000_000_000).saturating_add(spec.nsec as u64)
    }
}

fn tick(cancel: &Cancel) -> Result<()> {
    let seen = cancel.ops.fetch_add(1, Ordering::Relaxed);
    if seen >= cancel.op_limit || deadline_reached(cancel, seen) {
        return Err("spectral work exceeded the producer time limit".into());
    }
    Ok(())
}

fn limit_max(name: &str) -> u64 {
    if name == "command_timeout_ms" {
        TIMEOUT_MAX
    } else {
        JSON_INT_MAX
    }
}

fn schema_u64(value: &Json, min: u64, max: u64) -> Result<u64> {
    let Json::Num(text) = value else {
        return Err("not-integer".into());
    };
    let cap = active_limits().address_space_bytes.max(active_limits().input_bytes).max(64);
    if text.len() as u64 > cap {
        return Err("not-integer".into());
    }
    let number = if text.len() <= 20 && canonical_u64(text) {
        text.parse::<u64>().map_err(|_| "not-integer".to_string())?
    } else {
        json_integer(text)?
    };
    if number < min || number > max {
        return Err("not-integer".into());
    }
    Ok(number)
}

fn lexeme_budget_hit(started: Instant) -> bool {
    let timeout_ms = active_limits().command_timeout_ms;
    timeout_ms == 0 || started.elapsed().as_millis() as u64 >= timeout_ms
}

fn lexeme_expired(started: Instant, index: usize) -> bool {
    if index % 4096 != 0 {
        return false;
    }
    lexeme_budget_hit(started)
}

fn json_integer(text: &str) -> Result<u64> {
    if text.is_empty() {
        return Err("not-integer".into());
    }
    let bytes = text.as_bytes();
    let started = Instant::now();
    let mut index = 0usize;
    if lexeme_expired(started, index) {
        return Err("spectral work exceeded the producer time limit".into());
    }
    let neg = if bytes[0] == b'-' {
        index = 1;
        true
    } else {
        false
    };
    if index >= bytes.len() {
        return Err("not-integer".into());
    }
    let int_start = index;
    if bytes[index] == b'0' {
        index += 1;
    } else if (b'1'..=b'9').contains(&bytes[index]) {
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            if lexeme_expired(started, index) {
                return Err("spectral work exceeded the producer time limit".into());
            }
            index += 1;
        }
    } else {
        return Err("not-integer".into());
    }
    let int_end = index;
    let mut frac_start = 0usize;
    let mut frac_end = 0usize;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        frac_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            if lexeme_expired(started, index) {
                return Err("spectral work exceeded the producer time limit".into());
            }
            index += 1;
        }
        frac_end = index;
        if frac_end == frac_start {
            return Err("not-integer".into());
        }
    }
    let mut exp = 0i32;
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        let mut exp_neg = false;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            exp_neg = bytes[index] == b'-';
            index += 1;
        }
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return Err("not-integer".into());
        }
        let mut value = 0i32;
        let mut nonzero = false;
        let mut digits = 0i32;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            if lexeme_expired(started, index) {
                return Err("spectral work exceeded the producer time limit".into());
            }
            let digit = (bytes[index] - b'0') as i32;
            index += 1;
            if !nonzero {
                if digit == 0 {
                    continue;
                }
                nonzero = true;
            }
            digits += 1;
            if digits > 9 {
                value = 1_000_000_001;
                let mut scanned = 0usize;
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    if scanned % 64 == 0 && lexeme_budget_hit(started) {
                        return Err("spectral work exceeded the producer time limit".into());
                    }
                    index += 1;
                    scanned += 1;
                }
                break;
            }
            value = value.saturating_mul(10).saturating_add(digit);
        }
        exp = if exp_neg { -value } else { value };
    }
    if index != bytes.len() {
        return Err("not-integer".into());
    }
    let value = scaled_integer(bytes, int_start, int_end, frac_start, frac_end, exp, started)?;
    if neg && value != 0 {
        return Err("not-integer".into());
    }
    Ok(value)
}

fn scaled_integer(bytes: &[u8], int_start: usize, int_end: usize, frac_start: usize, frac_end: usize, exp: i32, started: Instant) -> Result<u64> {
    let int_len = int_end - int_start;
    let frac_len = frac_end - frac_start;
    if frac_len > i64::MAX as usize {
        return Err("not-integer".into());
    }
    let digit_at = |pos: usize| -> u8 {
        if pos < int_len {
            bytes[int_start + pos] - b'0'
        } else {
            bytes[frac_start + (pos - int_len)] - b'0'
        }
    };
    let expired = |pos: usize| -> Result<()> {
        if pos % 64 == 0 && lexeme_budget_hit(started) {
            Err("spectral work exceeded the producer time limit".into())
        } else {
            Ok(())
        }
    };
    let total = int_len + frac_len;
    let mut nonzero = false;
    for pos in 0..total {
        expired(pos)?;
        if digit_at(pos) != 0 {
            nonzero = true;
            break;
        }
    }
    if !nonzero {
        return Ok(0);
    }
    if exp > 1_000_000 || exp < -1_000_000 {
        return Err("not-integer".into());
    }
    let scale = exp as i64 - frac_len as i64;
    if scale >= 0 {
        if scale > 20 {
            return Err("not-integer".into());
        }
        let mut value = 0u128;
        let mut significant = false;
        let mut kept = 0usize;
        for pos in 0..total {
            expired(pos)?;
            let digit = digit_at(pos);
            if digit != 0 {
                significant = true;
            }
            if !significant {
                continue;
            }
            kept += 1;
            if kept > 20 || value > (u64::MAX as u128) / 10 {
                return Err("not-integer".into());
            }
            value = value * 10 + digit as u128;
        }
        for _ in 0..scale {
            if value > (u64::MAX as u128) / 10 {
                return Err("not-integer".into());
            }
            value *= 10;
        }
        return Ok(value as u64);
    }
    let drop_count = (-scale) as u128;
    if drop_count > total as u128 {
        return Err("not-integer".into());
    }
    let drop_count = drop_count as usize;
    let keep = total - drop_count;
    for pos in keep..total {
        expired(pos)?;
        if digit_at(pos) != 0 {
            return Err("not-integer".into());
        }
    }
    let mut value = 0u128;
    let mut significant = false;
    let mut kept = 0usize;
    for pos in 0..keep {
        expired(pos)?;
        let digit = digit_at(pos);
        if digit != 0 {
            significant = true;
        }
        if !significant {
            continue;
        }
        kept += 1;
        if kept > 20 || value > (u64::MAX as u128) / 10 {
            return Err("not-integer".into());
        }
        value = value * 10 + digit as u128;
    }
    Ok(value as u64)
}

fn canonical_u64(text: &str) -> bool {
    let bytes = text.as_bytes();
    match bytes {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(|byte| byte.is_ascii_digit()),
        _ => false,
    }
}

fn valid_decoder_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 256
        && bytes.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_' | b'+' | b'-'))
}

fn ensure_output(body: Json, limits: &DecodeLimits, cancel: &Cancel) -> Result<Json> {
    let size = payload_len_inner(&body, Some(cancel))?;
    if size > limits.output_bytes {
        Err(format!("inspector output of {size} bytes exceeds output_bytes {}", limits.output_bytes))
    } else {
        Ok(body)
    }
}

fn json_escaped_len(text: &str) -> u64 {
    json_escaped_len_timed(text, None).unwrap_or(u64::MAX)
}

fn json_escaped_len_timed(text: &str, cancel: Option<&Cancel>) -> Result<u64> {
    let mut len = 2u64;
    for (index, ch) in text.chars().enumerate() {
        if index % 4096 == 0 {
            if let Some(cancel) = cancel {
                tick(cancel)?;
            }
        }
        len = len.saturating_add(match ch {
            '"' | '\\' | '\n' | '\r' | '\t' => 2,
            ch if (ch as u32) < 0x20 => 6,
            ch => ch.len_utf8() as u64,
        });
    }
    Ok(len)
}

fn payload_len(value: &Json) -> u64 {
    payload_len_inner(value, None).unwrap_or(u64::MAX)
}

fn payload_len_inner(value: &Json, cancel: Option<&Cancel>) -> Result<u64> {
    match value {
        Json::Null => Ok(4),
        Json::Bool(flag) => Ok(if *flag { 4 } else { 5 }),
        Json::Num(text) => Ok(text.len() as u64),
        Json::Str(text) => json_escaped_len_timed(text, cancel),
        Json::Arr(items) => {
            let mut len = 2u64;
            for (index, item) in items.iter().enumerate() {
                if index % 32 == 0 {
                    if let Some(cancel) = cancel {
                        tick(cancel)?;
                    }
                }
                if index > 0 {
                    len = len.saturating_add(1);
                }
                len = len.saturating_add(payload_len_inner(item, cancel)?);
            }
            Ok(len)
        }
        Json::Obj(map) => {
            let mut len = 2u64;
            for (index, (key, item)) in map.iter().enumerate() {
                if index % 32 == 0 {
                    if let Some(cancel) = cancel {
                        tick(cancel)?;
                    }
                }
                if index > 0 {
                    len = len.saturating_add(1);
                }
                len = len.saturating_add(json_escaped_len_timed(key, cancel)?);
                len = len.saturating_add(1);
                len = len.saturating_add(payload_len_inner(item, cancel)?);
            }
            Ok(len)
        }
    }
}

#[derive(Clone, Copy)]
enum Kernel {
    Scalar,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(target_arch = "aarch64")]
    Neon,
    #[cfg(target_arch = "aarch64")]
    Sve,
    #[cfg(target_arch = "aarch64")]
    Sme,
}

fn select_kernel() -> Kernel {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f") {
            return Kernel::Avx512;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            return Kernel::Avx2;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if arm_sme_f64() {
            return Kernel::Sme;
        }
        if std::arch::is_aarch64_feature_detected!("sve2") || std::arch::is_aarch64_feature_detected!("sve") {
            return Kernel::Sve;
        }
        if std::arch::is_aarch64_feature_detected!("neon") {
            return Kernel::Neon;
        }
    }
    Kernel::Scalar
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct ArmIsa {
    sme: bool,
    sme2: bool,
    sme_f64f64: bool,
}

#[cfg(target_arch = "aarch64")]
fn arm_isa() -> ArmIsa {
    static CACHED: OnceLock<ArmIsa> = OnceLock::new();
    *CACHED.get_or_init(|| {
        #[cfg(windows)]
        {
            extern "system" {
                fn IsProcessorFeaturePresent(feature: u32) -> i32;
            }
            unsafe {
                return ArmIsa {
                    sme: IsProcessorFeaturePresent(70) != 0,
                    sme2: IsProcessorFeaturePresent(71) != 0,
                    sme_f64f64: IsProcessorFeaturePresent(85) != 0,
                };
            }
        }
        #[cfg(target_os = "linux")]
        {
            extern "C" {
                fn getauxval(kind: u64) -> u64;
            }
            const AT_HWCAP2: u64 = 26;
            const HWCAP2_SME: u64 = 1 << 23;
            const HWCAP2_SME_F64F64: u64 = 1 << 25;
            const HWCAP2_SME2: u64 = 1 << 37;
            let bits = unsafe { getauxval(AT_HWCAP2) };
            return ArmIsa {
                sme: bits & HWCAP2_SME != 0,
                sme2: bits & HWCAP2_SME2 != 0,
                sme_f64f64: bits & HWCAP2_SME_F64F64 != 0,
            };
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            ArmIsa { sme: false, sme2: false, sme_f64f64: false }
        }
    })
}

#[cfg(target_arch = "aarch64")]
fn arm_sme_f64() -> bool {
    arm_isa().sme
}

#[cfg(target_arch = "aarch64")]
fn arm_sme_za_f64() -> bool {
    let isa = arm_isa();
    isa.sme && isa.sme_f64f64
}

fn matrix_width(kernel: Kernel) -> usize {
    match kernel {
        Kernel::Scalar => 1,
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx2 => 4,
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx512 => 8,
        #[cfg(target_arch = "aarch64")]
        Kernel::Neon => 2,
        #[cfg(target_arch = "aarch64")]
        Kernel::Sve => 8,
        #[cfg(target_arch = "aarch64")]
        Kernel::Sme => 8,
    }
}

fn worker_count(items: usize) -> usize {
    if items < 2 {
        return 1;
    }
    let available = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    available.max(1).min(items)
}

struct Twiddle {
    re: Vec<f64>,
    im: Vec<f64>,
    charge: Reservation,
}

fn twiddle_cache() -> &'static Mutex<BTreeMap<(usize, bool), Arc<Twiddle>>> {
    static CACHE: OnceLock<Mutex<BTreeMap<(usize, bool), Arc<Twiddle>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn stage_bytes(len: usize) -> u64 {
    (len as u64 / 2).saturating_mul(16)
}

fn cached_stage_bytes(len: usize, inverse: bool) -> u64 {
    let map = twiddle_cache().lock().unwrap_or_else(|err| err.into_inner());
    if map.contains_key(&(len, inverse)) { stage_bytes(len) } else { 0 }
}

fn fresh_twiddle_bytes(n: usize, inverse: bool) -> u64 {
    let mut len = 2usize;
    let mut bytes = 0u64;
    while len <= n {
        if cached_stage_bytes(len, inverse) == 0 {
            bytes = bytes.saturating_add(stage_bytes(len));
        }
        match len.checked_shl(1) {
            Some(next) if next > len => len = next,
            _ => break,
        }
    }
    bytes
}

fn take_cached_twiddle(len: usize, inverse: bool) -> Option<Arc<Twiddle>> {
    let mut map = twiddle_cache().lock().unwrap_or_else(|err| err.into_inner());
    map.remove(&(len, inverse))
}

fn load_twiddle(len: usize, inverse: bool, cancel: &Cancel) -> Result<Arc<Twiddle>> {
    let mut map = twiddle_cache().lock().unwrap_or_else(|err| err.into_inner());
    if let Some(found) = map.get(&(len, inverse)) {
        return Ok(Arc::clone(found));
    }
    let charge = guard_bytes(stage_bytes(len))?;
    let mut built = build_twiddle(len, inverse, cancel)?;
    built.charge = charge;
    let built = Arc::new(built);
    if map.len() >= 32 {
        map.clear();
    }
    map.insert((len, inverse), Arc::clone(&built));
    Ok(built)
}

fn build_twiddle(len: usize, inverse: bool, cancel: &Cancel) -> Result<Twiddle> {
    let ang = std::f64::consts::TAU / len as f64 * if inverse { 1.0 } else { -1.0 };
    let wlen_re = ang.cos();
    let wlen_im = ang.sin();
    let half = len / 2;
    let mut re = Vec::with_capacity(half);
    let mut im = Vec::with_capacity(half);
    let mut w_re = 1.0;
    let mut w_im = 0.0;
    for index in 0..half {
        if index % 1024 == 0 {
            tick(cancel)?;
        }
        re.push(w_re);
        im.push(w_im);
        let next_re = w_re * wlen_re - w_im * wlen_im;
        w_im = w_re * wlen_im + w_im * wlen_re;
        w_re = next_re;
    }
    Ok(Twiddle { re, im, charge: Reservation { bytes: 0 } })
}

pub fn fft(re: &mut [f64], im: &mut [f64], inverse: bool) -> Result<()> {
    refuse_prior_fault()?;
    let cancel = production_cancel();
    let workers = if re.len() >= 2048 { worker_count(re.len() / 256) } else { 1 };
    let kernel = if re.len() >= 256 { select_kernel() } else { Kernel::Scalar };
    fft_with(re, im, inverse, workers, kernel, &cancel)
}

fn fft_with(re: &mut [f64], im: &mut [f64], inverse: bool, workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    let n = re.len();
    if n == 0 || !n.is_power_of_two() || im.len() != n {
        return Err("FFT length must be a non-zero power of two".into());
    }
    validate_samples(re, "FFT real", cancel)?;
    validate_samples(im, "FFT imaginary", cancel)?;
    let _work = guard_bytes((n as u64).saturating_mul(16))?;
    fft_radix2(re, im, inverse, workers, kernel, cancel)
}

fn fft_radix2(re: &mut [f64], im: &mut [f64], inverse: bool, workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    let n = re.len();
    let mut j = 0usize;
    for i in 1..n {
        if i % 1024 == 0 {
            tick(cancel)?;
        }
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        tick(cancel)?;
        let twiddle = load_twiddle(len, inverse, cancel)?;
        let stage_workers = if n >= 2048 { workers } else { 1 };
        transform_stage(re, im, len, &twiddle, stage_workers, kernel, cancel)?;
        match len.checked_shl(1) {
            Some(next) if next > len => len = next,
            _ => break,
        }
    }
    tick(cancel)?;
    if inverse {
        let scale = 1.0 / n as f64;
        for (index, value) in re.iter_mut().chain(im.iter_mut()).enumerate() {
            if index % 1024 == 0 {
                tick(cancel)?;
            }
            *value *= scale;
            if !value.is_finite() {
                return Err("FFT output is not finite".into());
            }
        }
    }
    Ok(())
}

fn transform_stage(re: &mut [f64], im: &mut [f64], len: usize, twiddle: &Twiddle, workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    let groups = re.len() / len;
    let used = if groups < 2 { 1 } else { workers.max(1) };
    transform_groups(re, im, len, twiddle, used, kernel, cancel)
}

fn transform_groups(re: &mut [f64], im: &mut [f64], len: usize, twiddle: &Twiddle, workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    let groups = re.len() / len;
    if workers <= 1 || groups < 2 {
        let mut start = 0usize;
        while start < re.len() {
            tick(cancel)?;
            apply_group(re, im, start, len, twiddle, kernel, cancel)?;
            start += len;
        }
        return Ok(());
    }
    let left_groups = groups / 2;
    let mid = left_groups * len;
    let (re_left, re_right) = re.split_at_mut(mid);
    let (im_left, im_right) = im.split_at_mut(mid);
    let left_workers = workers / 2;
    let right_workers = workers - left_workers;
    let (left_result, right_result) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| transform_groups(re_left, im_left, len, twiddle, left_workers.max(1), kernel, cancel));
        let right_result = transform_groups(re_right, im_right, len, twiddle, right_workers.max(1), kernel, cancel);
        (handle.join().unwrap(), right_result)
    });
    left_result?;
    right_result
}

fn apply_group(re: &mut [f64], im: &mut [f64], start: usize, len: usize, twiddle: &Twiddle, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    if matches!(kernel, Kernel::Avx512) && len / 2 >= 8 && std::arch::is_x86_feature_detected!("avx512f") {
        unsafe { butterfly_avx512(re, im, start, len, &twiddle.re, &twiddle.im, cancel)? };
        return tick(cancel);
    }
    #[cfg(target_arch = "x86_64")]
    if matches!(kernel, Kernel::Avx2 | Kernel::Avx512) && len / 2 >= 4 && std::arch::is_x86_feature_detected!("avx2") {
        unsafe { butterfly_avx2(re, im, start, len, &twiddle.re, &twiddle.im, cancel)? };
        return tick(cancel);
    }
    #[cfg(target_arch = "aarch64")]
    if matches!(kernel, Kernel::Sme) {
        butterfly_sme(re, im, start, len, &twiddle.re, &twiddle.im, cancel)?;
        return tick(cancel);
    }
    #[cfg(target_arch = "aarch64")]
    if matches!(kernel, Kernel::Sve) {
        SVE_BUTTERFLY_ENTRIES.fetch_add(1, Ordering::Relaxed);
        if std::arch::is_aarch64_feature_detected!("sve") || std::arch::is_aarch64_feature_detected!("sve2") {
            unsafe { butterfly_sve(re, im, start, len, &twiddle.re, &twiddle.im, cancel)? };
            return tick(cancel);
        }
        for k in 0..len / 2 {
            if k % 64 == 0 {
                tick(cancel)?;
            }
            butterfly_one(re, im, start, k, len, twiddle.re[k], twiddle.im[k]);
        }
        return tick(cancel);
    }
    #[cfg(target_arch = "aarch64")]
    if matches!(kernel, Kernel::Neon) && len / 2 >= 2 && std::arch::is_aarch64_feature_detected!("neon") {
        unsafe { butterfly_neon(re, im, start, len, &twiddle.re, &twiddle.im, cancel)? };
        return tick(cancel);
    }
    let _ = kernel;
    for k in 0..len / 2 {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        butterfly_one(re, im, start, k, len, twiddle.re[k], twiddle.im[k]);
    }
    tick(cancel)
}

fn butterfly_one(re: &mut [f64], im: &mut [f64], start: usize, k: usize, len: usize, w_re: f64, w_im: f64) {
    let right = start + k + len / 2;
    let v_re = re[right] * w_re - im[right] * w_im;
    let v_im = re[right] * w_im + im[right] * w_re;
    let u_re = re[start + k];
    let u_im = im[start + k];
    re[start + k] = u_re + v_re;
    im[start + k] = u_im + v_im;
    re[right] = u_re - v_re;
    im[right] = u_im - v_im;
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn butterfly_avx2(re: &mut [f64], im: &mut [f64], start: usize, len: usize, tw_re: &[f64], tw_im: &[f64], cancel: &Cancel) -> Result<()> {
    use std::arch::x86_64::{
        _mm256_add_pd, _mm256_loadu_pd, _mm256_mul_pd, _mm256_storeu_pd, _mm256_sub_pd,
    };
    let half = len / 2;
    let mut k = 0usize;
    while k + 4 <= half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        let wr = _mm256_loadu_pd(tw_re.as_ptr().add(k));
        let wi = _mm256_loadu_pd(tw_im.as_ptr().add(k));
        let ur = _mm256_loadu_pd(re.as_ptr().add(start + k));
        let ui = _mm256_loadu_pd(im.as_ptr().add(start + k));
        let rr = _mm256_loadu_pd(re.as_ptr().add(start + half + k));
        let ri = _mm256_loadu_pd(im.as_ptr().add(start + half + k));
        let vre = _mm256_sub_pd(_mm256_mul_pd(rr, wr), _mm256_mul_pd(ri, wi));
        let vim = _mm256_add_pd(_mm256_mul_pd(rr, wi), _mm256_mul_pd(ri, wr));
        _mm256_storeu_pd(re.as_mut_ptr().add(start + k), _mm256_add_pd(ur, vre));
        _mm256_storeu_pd(im.as_mut_ptr().add(start + k), _mm256_add_pd(ui, vim));
        _mm256_storeu_pd(re.as_mut_ptr().add(start + half + k), _mm256_sub_pd(ur, vre));
        _mm256_storeu_pd(im.as_mut_ptr().add(start + half + k), _mm256_sub_pd(ui, vim));
        k += 4;
    }
    while k < half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        butterfly_one(re, im, start, k, len, tw_re[k], tw_im[k]);
        k += 1;
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn butterfly_neon(re: &mut [f64], im: &mut [f64], start: usize, len: usize, tw_re: &[f64], tw_im: &[f64], cancel: &Cancel) -> Result<()> {
    use std::arch::aarch64::{vaddq_f64, vld1q_f64, vmulq_f64, vst1q_f64, vsubq_f64};
    NEON_BUTTERFLY_ENTRIES.fetch_add(1, Ordering::Relaxed);
    let half = len / 2;
    let mut k = 0usize;
    while k + 2 <= half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        let wr = vld1q_f64(tw_re.as_ptr().add(k));
        let wi = vld1q_f64(tw_im.as_ptr().add(k));
        let ur = vld1q_f64(re.as_ptr().add(start + k));
        let ui = vld1q_f64(im.as_ptr().add(start + k));
        let rr = vld1q_f64(re.as_ptr().add(start + half + k));
        let ri = vld1q_f64(im.as_ptr().add(start + half + k));
        let vre = vsubq_f64(vmulq_f64(rr, wr), vmulq_f64(ri, wi));
        let vim = vaddq_f64(vmulq_f64(rr, wi), vmulq_f64(ri, wr));
        vst1q_f64(re.as_mut_ptr().add(start + k), vaddq_f64(ur, vre));
        vst1q_f64(im.as_mut_ptr().add(start + k), vaddq_f64(ui, vim));
        vst1q_f64(re.as_mut_ptr().add(start + half + k), vsubq_f64(ur, vre));
        vst1q_f64(im.as_mut_ptr().add(start + half + k), vsubq_f64(ui, vim));
        k += 2;
    }
    while k < half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        butterfly_one(re, im, start, k, len, tw_re[k], tw_im[k]);
        k += 1;
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sve")]
unsafe fn butterfly_sve(re: &mut [f64], im: &mut [f64], start: usize, len: usize, tw_re: &[f64], tw_im: &[f64], cancel: &Cancel) -> Result<()> {
    let half = len / 2;
    let mut k = 0usize;
    while k < half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        let mut step = 0usize;
        let remain = half - k;
        let re_ptr = re.as_mut_ptr();
        let im_ptr = im.as_mut_ptr();
        std::arch::asm!(
            "whilelo p0.d, xzr, {remain}",
            "ld1d {{z0.d}}, p0/z, [{tw_re}]",
            "ld1d {{z1.d}}, p0/z, [{tw_im}]",
            "ld1d {{z2.d}}, p0/z, [{re_right}]",
            "ld1d {{z3.d}}, p0/z, [{im_right}]",
            "ld1d {{z4.d}}, p0/z, [{re_left}]",
            "ld1d {{z5.d}}, p0/z, [{im_left}]",
            "fmul z6.d, z2.d, z0.d",
            "fmls z6.d, p0/m, z3.d, z1.d",
            "fmul z7.d, z2.d, z1.d",
            "fmla z7.d, p0/m, z3.d, z0.d",
            "fadd z2.d, z4.d, z6.d",
            "fadd z3.d, z5.d, z7.d",
            "fsub z4.d, z4.d, z6.d",
            "fsub z5.d, z5.d, z7.d",
            "st1d {{z2.d}}, p0, [{re_left}]",
            "st1d {{z3.d}}, p0, [{im_left}]",
            "st1d {{z4.d}}, p0, [{re_right}]",
            "st1d {{z5.d}}, p0, [{im_right}]",
            "cntd {step}",
            tw_re = in(reg) tw_re.as_ptr().add(k),
            tw_im = in(reg) tw_im.as_ptr().add(k),
            re_right = in(reg) re_ptr.add(start + half + k),
            im_right = in(reg) im_ptr.add(start + half + k),
            re_left = in(reg) re_ptr.add(start + k),
            im_left = in(reg) im_ptr.add(start + k),
            remain = in(reg) remain,
            step = lateout(reg) step,
            out("p0") _,
            out("z0") _,
            out("z1") _,
            out("z2") _,
            out("z3") _,
            out("z4") _,
            out("z5") _,
            out("z6") _,
            out("z7") _,
            options(nostack),
        );
        if step == 0 {
            break;
        }
        k += step.min(remain);
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
unsafe fn butterfly_avx512(re: &mut [f64], im: &mut [f64], start: usize, len: usize, tw_re: &[f64], tw_im: &[f64], cancel: &Cancel) -> Result<()> {
    use std::arch::x86_64::{
        _mm512_add_pd, _mm512_loadu_pd, _mm512_mul_pd, _mm512_storeu_pd, _mm512_sub_pd,
    };
    let half = len / 2;
    let mut k = 0usize;
    while k + 8 <= half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        let wr = _mm512_loadu_pd(tw_re.as_ptr().add(k));
        let wi = _mm512_loadu_pd(tw_im.as_ptr().add(k));
        let ur = _mm512_loadu_pd(re.as_ptr().add(start + k));
        let ui = _mm512_loadu_pd(im.as_ptr().add(start + k));
        let rr = _mm512_loadu_pd(re.as_ptr().add(start + half + k));
        let ri = _mm512_loadu_pd(im.as_ptr().add(start + half + k));
        let vre = _mm512_sub_pd(_mm512_mul_pd(rr, wr), _mm512_mul_pd(ri, wi));
        let vim = _mm512_add_pd(_mm512_mul_pd(rr, wi), _mm512_mul_pd(ri, wr));
        _mm512_storeu_pd(re.as_mut_ptr().add(start + k), _mm512_add_pd(ur, vre));
        _mm512_storeu_pd(im.as_mut_ptr().add(start + k), _mm512_add_pd(ui, vim));
        _mm512_storeu_pd(re.as_mut_ptr().add(start + half + k), _mm512_sub_pd(ur, vre));
        _mm512_storeu_pd(im.as_mut_ptr().add(start + half + k), _mm512_sub_pd(ui, vim));
        k += 8;
    }
    while k < half {
        if k % 64 == 0 {
            tick(cancel)?;
        }
        butterfly_one(re, im, start, k, len, tw_re[k], tw_im[k]);
        k += 1;
    }
    Ok(())
}

fn matrix_dot(left: &[f64], right: &[f64], kernel: Kernel) -> f64 {
    let n = left.len().min(right.len());
    let left = &left[..n];
    let right = &right[..n];
    #[cfg(target_arch = "x86_64")]
    unsafe {
        if matches!(kernel, Kernel::Avx512) && n >= 8 && std::arch::is_x86_feature_detected!("avx512f") {
            return dot_avx512(left, right);
        }
        if matches!(kernel, Kernel::Avx2 | Kernel::Avx512) && n >= 4 && std::arch::is_x86_feature_detected!("avx2") {
            return dot_avx2(left, right);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if matches!(kernel, Kernel::Sme) {
            return dot_sme(left, right);
        }
        unsafe {
            if matches!(kernel, Kernel::Sve) && n >= 2 && std::arch::is_aarch64_feature_detected!("sve") {
                return dot_sve(left, right);
            }
            if matches!(kernel, Kernel::Neon | Kernel::Sve) && n >= 2 {
                return dot_neon(left, right);
            }
        }
    }
    let _ = kernel;
    left.iter().zip(right).map(|(a, b)| a * b).sum()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_avx2(left: &[f64], right: &[f64]) -> f64 {
    use std::arch::x86_64::{_mm256_add_pd, _mm256_loadu_pd, _mm256_mul_pd, _mm256_storeu_pd, _mm256_setzero_pd};
    let mut acc = _mm256_setzero_pd();
    let mut index = 0usize;
    while index + 4 <= left.len() {
        let a = _mm256_loadu_pd(left.as_ptr().add(index));
        let b = _mm256_loadu_pd(right.as_ptr().add(index));
        acc = _mm256_add_pd(acc, _mm256_mul_pd(a, b));
        index += 4;
    }
    let mut lane = [0.0; 4];
    _mm256_storeu_pd(lane.as_mut_ptr(), acc);
    let mut sum = lane[0] + lane[1] + lane[2] + lane[3];
    while index < left.len() {
        sum += left[index] * right[index];
        index += 1;
    }
    sum
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
unsafe fn dot_avx512(left: &[f64], right: &[f64]) -> f64 {
    use std::arch::x86_64::{_mm512_fmadd_pd, _mm512_loadu_pd, _mm512_setzero_pd, _mm512_storeu_pd};
    let mut acc = _mm512_setzero_pd();
    let mut index = 0usize;
    while index + 8 <= left.len() {
        let a = _mm512_loadu_pd(left.as_ptr().add(index));
        let b = _mm512_loadu_pd(right.as_ptr().add(index));
        acc = _mm512_fmadd_pd(a, b, acc);
        index += 8;
    }
    let mut lane = [0.0; 8];
    _mm512_storeu_pd(lane.as_mut_ptr(), acc);
    let mut sum = 0.0;
    for value in lane {
        sum += value;
    }
    while index < left.len() {
        sum += left[index] * right[index];
        index += 1;
    }
    sum
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn dot_neon(left: &[f64], right: &[f64]) -> f64 {
    use std::arch::aarch64::{vaddq_f64, vaddvq_f64, vld1q_f64, vmulq_f64};
    let mut acc = vdup_zero();
    let mut index = 0usize;
    while index + 2 <= left.len() {
        let a = vld1q_f64(left.as_ptr().add(index));
        let b = vld1q_f64(right.as_ptr().add(index));
        acc = vaddq_f64(acc, vmulq_f64(a, b));
        index += 2;
    }
    let mut sum = vaddvq_f64(acc);
    while index < left.len() {
        sum += left[index] * right[index];
        index += 1;
    }
    sum
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn vdup_zero() -> std::arch::aarch64::float64x2_t {
    std::arch::aarch64::vdupq_n_f64(0.0)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sve")]
unsafe fn dot_sve(left: &[f64], right: &[f64]) -> f64 {
    let mut sum = 0.0f64;
    let mut index = 0usize;
    while index < left.len() {
        let mut chunk = 0.0f64;
        let mut step = 0usize;
        let remain = left.len() - index;
        std::arch::asm!(
            "ptrue p0.d",
            "eor z0.d, z0.d, z0.d",
            "whilelo p1.d, xzr, {remain}",
            "ld1d {{z1.d}}, p1/z, [{left}]",
            "ld1d {{z2.d}}, p1/z, [{right}]",
            "fmla z0.d, p1/m, z1.d, z2.d",
            "faddv {chunk:d}, p0, z0.d",
            "cntd {step}",
            left = in(reg) left.as_ptr().add(index),
            right = in(reg) right.as_ptr().add(index),
            remain = in(reg) remain,
            chunk = out(vreg) chunk,
            step = out(reg) step,
            out("p0") _,
            out("p1") _,
            out("z0") _,
            out("z1") _,
            out("z2") _,
            options(nostack, preserves_flags),
        );
        sum += chunk;
        if step == 0 {
            break;
        }
        index += step.min(remain);
    }
    sum
}

#[cfg(target_arch = "aarch64")]
static SME_DOT_ENTRIES: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
static SME_BUTTERFLY_ENTRIES: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
static SVE_BUTTERFLY_ENTRIES: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
static NEON_BUTTERFLY_ENTRIES: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "aarch64")]
fn dot_sme(left: &[f64], right: &[f64]) -> f64 {
    SME_DOT_ENTRIES.fetch_add(1, Ordering::Relaxed);
    let n = left.len().min(right.len());
    if n == 0 {
        return 0.0;
    }
    if !arm_sme_za_f64() {
        return left[..n].iter().zip(&right[..n]).map(|(a, b)| a * b).sum();
    }
    let bits = unsafe { streaming_dot(left.as_ptr(), right.as_ptr(), n, usize::from(arm_isa().sme2)) };
    f64::from_bits(bits)
}

#[cfg(target_arch = "aarch64")]
#[repr(C, align(64))]
struct StreamingRow([u8; 256]);

#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[target_feature(enable = "sve")]
unsafe fn streaming_dot(left: *const f64, right: *const f64, len: usize, sme2: usize) -> u64 {
    let mut bits = 0u64;
    let mut row = StreamingRow([0; 256]);
    std::arch::asm!(
        "smstart",
        ".inst 0xc00800ff",
        "ptrue p0.d",
        "mov x9, xzr",
        "2:",
        "cmp x9, {len}",
        "b.hs 3f",
        "cbz {sme2}, 4f",
        "cntd x10",
        "lsl x11, x10, #1",
        "add x12, x9, x11",
        "cmp x12, {len}",
        "b.hi 4f",
        "add x13, {left}, x9, lsl #3",
        "add x14, {right}, x9, lsl #3",
        ".inst 0x25eb4ff0",
        ".inst 0xa04061a0",
        ".inst 0xa04061c2",
        ".inst 0x80c20000",
        ".inst 0x80c30020",
        "add x9, x9, x11",
        "b 2b",
        "4:",
        "whilelo p1.d, x9, {len}",
        "ld1d {{z0.d}}, p1/z, [{left}, x9, lsl #3]",
        "ld1d {{z2.d}}, p1/z, [{right}, x9, lsl #3]",
        ".inst 0x80c22400",
        "cntd x10",
        "cbz x10, 3f",
        "add x9, x9, x10",
        "b 2b",
        "3:",
        "eor z4.d, z4.d, z4.d",
        "ptrue p2.d, vl1",
        "cntd x10",
        "mov x9, xzr",
        "5:",
        "cmp x9, x10",
        "b.hs 6f",
        "mov w12, w9",
        ".inst 0xc0c20002",
        "st1d {{z2.d}}, p0, [{row}]",
        "add x13, {row}, x9, lsl #3",
        "ld1d {{z3.d}}, p2/z, [x13]",
        "fadd z4.d, p2/m, z4.d, z3.d",
        "add x9, x9, #1",
        "b 5b",
        "6:",
        "faddv d0, p0, z4.d",
        "fmov {bits}, d0",
        "smstop",
        left = in(reg) left,
        right = in(reg) right,
        len = in(reg) len,
        sme2 = in(reg) sme2,
        row = in(reg) row.0.as_mut_ptr(),
        bits = lateout(reg) bits,
        out("x9") _,
        out("x10") _,
        out("x11") _,
        out("x12") _,
        out("x13") _,
        out("x14") _,
        out("p0") _,
        out("p1") _,
        out("p2") _,
        out("p3") _,
        out("p4") _,
        out("p5") _,
        out("p6") _,
        out("p7") _,
        out("p8") _,
        out("p9") _,
        out("p10") _,
        out("p11") _,
        out("p12") _,
        out("p13") _,
        out("p14") _,
        out("p15") _,
        out("z0") _,
        out("z1") _,
        out("z2") _,
        out("z3") _,
        out("z4") _,
        out("z5") _,
        out("z6") _,
        out("z7") _,
        out("z8") _,
        out("z9") _,
        out("z10") _,
        out("z11") _,
        out("z12") _,
        out("z13") _,
        out("z14") _,
        out("z15") _,
        out("z16") _,
        out("z17") _,
        out("z18") _,
        out("z19") _,
        out("z20") _,
        out("z21") _,
        out("z22") _,
        out("z23") _,
        out("z24") _,
        out("z25") _,
        out("z26") _,
        out("z27") _,
        out("z28") _,
        out("z29") _,
        out("z30") _,
        out("z31") _,
        options(nostack),
    );
    bits
}

#[cfg(target_arch = "aarch64")]
fn butterfly_sme(re: &mut [f64], im: &mut [f64], start: usize, len: usize, tw_re: &[f64], tw_im: &[f64], cancel: &Cancel) -> Result<()> {
    SME_BUTTERFLY_ENTRIES.fetch_add(1, Ordering::Relaxed);
    let half = len / 2;
    if !arm_sme_f64() {
        for k in 0..half {
            if k % 64 == 0 {
                tick(cancel)?;
            }
            butterfly_one(re, im, start, k, len, tw_re[k], tw_im[k]);
        }
        return Ok(());
    }
    let mut k = 0usize;
    while k < half {
        tick(cancel)?;
        let count = (half - k).min(64);
        unsafe {
            streaming_butterfly(
                re.as_mut_ptr().add(start + k),
                im.as_mut_ptr().add(start + k),
                re.as_mut_ptr().add(start + half + k),
                im.as_mut_ptr().add(start + half + k),
                tw_re.as_ptr().add(k),
                tw_im.as_ptr().add(k),
                count,
                usize::from(arm_isa().sme2),
            );
        }
        k += count;
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[target_feature(enable = "sve")]
unsafe fn streaming_butterfly(
    re_left: *mut f64,
    im_left: *mut f64,
    re_right: *mut f64,
    im_right: *mut f64,
    tw_re: *const f64,
    tw_im: *const f64,
    count: usize,
    sme2: usize,
) {
    std::arch::asm!(
        "smstart",
        "ptrue p0.d",
        "mov x9, xzr",
        "2:",
        "cmp x9, {count}",
        "b.hs 9f",
        "cbz {sme2}, 4f",
        "cntd x10",
        "lsl x11, x10, #1",
        "add x12, x9, x11",
        "cmp x12, {count}",
        "b.hi 4f",
        "add x13, {tw_re}, x9, lsl #3",
        "add x14, {tw_im}, x9, lsl #3",
        "add x15, {re_right}, x9, lsl #3",
        "add x16, {im_right}, x9, lsl #3",
        "add x17, {re_left}, x9, lsl #3",
        "add x12, {im_left}, x9, lsl #3",
        ".inst 0x25eb4ff0",
        ".inst 0xa04061a0",
        ".inst 0xa04061c2",
        ".inst 0xa04061e4",
        ".inst 0xa0406206",
        ".inst 0xa0406228",
        ".inst 0xa040618a",
        "fmul z12.d, z4.d, z0.d",
        "fmul z13.d, z5.d, z1.d",
        "fmls z12.d, p0/m, z6.d, z2.d",
        "fmls z13.d, p0/m, z7.d, z3.d",
        "fmul z14.d, z4.d, z2.d",
        "fmul z15.d, z5.d, z3.d",
        "fmla z14.d, p0/m, z6.d, z0.d",
        "fmla z15.d, p0/m, z7.d, z1.d",
        "fadd z16.d, z8.d, z12.d",
        "fadd z17.d, z9.d, z13.d",
        "fadd z18.d, z10.d, z14.d",
        "fadd z19.d, z11.d, z15.d",
        "fsub z20.d, z8.d, z12.d",
        "fsub z21.d, z9.d, z13.d",
        "fsub z22.d, z10.d, z14.d",
        "fsub z23.d, z11.d, z15.d",
        ".inst 0xa0606230",
        ".inst 0xa0606192",
        ".inst 0xa06061f4",
        ".inst 0xa0606216",
        "add x9, x9, x11",
        "b 2b",
        "4:",
        "whilelo p1.d, x9, {count}",
        "ld1d {{z0.d}}, p1/z, [{tw_re}, x9, lsl #3]",
        "ld1d {{z1.d}}, p1/z, [{tw_im}, x9, lsl #3]",
        "ld1d {{z2.d}}, p1/z, [{re_right}, x9, lsl #3]",
        "ld1d {{z3.d}}, p1/z, [{im_right}, x9, lsl #3]",
        "ld1d {{z4.d}}, p1/z, [{re_left}, x9, lsl #3]",
        "ld1d {{z5.d}}, p1/z, [{im_left}, x9, lsl #3]",
        "fmul z6.d, z2.d, z0.d",
        "fmls z6.d, p1/m, z3.d, z1.d",
        "fmul z7.d, z2.d, z1.d",
        "fmla z7.d, p1/m, z3.d, z0.d",
        "fadd z2.d, z4.d, z6.d",
        "fadd z3.d, z5.d, z7.d",
        "fsub z4.d, z4.d, z6.d",
        "fsub z5.d, z5.d, z7.d",
        "st1d {{z2.d}}, p1, [{re_left}, x9, lsl #3]",
        "st1d {{z3.d}}, p1, [{im_left}, x9, lsl #3]",
        "st1d {{z4.d}}, p1, [{re_right}, x9, lsl #3]",
        "st1d {{z5.d}}, p1, [{im_right}, x9, lsl #3]",
        "cntd x10",
        "cbz x10, 9f",
        "add x9, x9, x10",
        "b 2b",
        "9:",
        "smstop",
        re_left = in(reg) re_left,
        im_left = in(reg) im_left,
        re_right = in(reg) re_right,
        im_right = in(reg) im_right,
        tw_re = in(reg) tw_re,
        tw_im = in(reg) tw_im,
        count = in(reg) count,
        sme2 = in(reg) sme2,
        out("x9") _,
        out("x10") _,
        out("x11") _,
        out("x12") _,
        out("x13") _,
        out("x14") _,
        out("x15") _,
        out("x16") _,
        out("x17") _,
        out("p0") _,
        out("p1") _,
        out("p4") _,
        out("p5") _,
        out("p6") _,
        out("p7") _,
        out("p8") _,
        out("p9") _,
        out("p10") _,
        out("p11") _,
        out("p12") _,
        out("p13") _,
        out("p14") _,
        out("p15") _,
        out("z0") _,
        out("z1") _,
        out("z2") _,
        out("z3") _,
        out("z4") _,
        out("z5") _,
        out("z6") _,
        out("z7") _,
        out("z8") _,
        out("z9") _,
        out("z10") _,
        out("z11") _,
        out("z12") _,
        out("z13") _,
        out("z14") _,
        out("z15") _,
        out("z16") _,
        out("z17") _,
        out("z18") _,
        out("z19") _,
        out("z20") _,
        out("z21") _,
        out("z22") _,
        out("z23") _,
        out("z24") _,
        out("z25") _,
        out("z26") _,
        out("z27") _,
        out("z28") _,
        out("z29") _,
        out("z30") _,
        out("z31") _,
        options(nostack),
    );
}

pub struct Spectrum {
    pub frequencies: Vec<f64>,
    pub magnitudes: Vec<f64>,
    pub padded_length: usize,
    charge: Reservation,
}

pub fn spectrum(samples: &[f64], sample_rate: f64) -> Result<Spectrum> {
    refuse_prior_fault()?;
    let cancel = production_cancel();
    spectrum_limited(samples, sample_rate, &cancel)
}

fn spectrum_limited(samples: &[f64], sample_rate: f64, cancel: &Cancel) -> Result<Spectrum> {
    if samples.is_empty() {
        return Err("FFT input has no samples".into());
    }
    if !sample_rate.is_finite() || sample_rate <= 0.0 {
        return Err("sample rate must be positive".into());
    }
    validate_samples(samples, "FFT", cancel)?;
    let padded = samples.len().checked_next_power_of_two().ok_or("FFT length overflows")?;
    let bins = padded / 2 + 1;
    let input_bytes = (samples.len() as u64).saturating_mul(std::mem::size_of::<f64>() as u64);
    let output_bytes = (bins as u64).saturating_mul(16);
    let workspace = (padded as u64).checked_mul(16).ok_or_else(|| "FFT length overflows".to_string())?;
    let _input = guard_bytes(input_bytes)?;
    let charge = guard_bytes(output_bytes)?;
    let _workspace = guard_bytes(workspace)?;
    tick(cancel)?;
    let mut re = Vec::new();
    re.try_reserve(padded).map_err(|_| format!("allocation of {workspace} bytes exceeds the address-space limit"))?;
    re.resize(padded, 0.0);
    let mut im = Vec::new();
    im.try_reserve(padded).map_err(|_| format!("allocation of {workspace} bytes exceeds the address-space limit"))?;
    im.resize(padded, 0.0);
    for (index, sample) in samples.iter().enumerate() {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        re[index] = *sample;
    }
    let workers = if padded >= 2048 { worker_count(padded / 256) } else { 1 };
    let kernel = if padded >= 256 { select_kernel() } else { Kernel::Scalar };
    fft_radix2(&mut re, &mut im, false, workers, kernel, cancel)?;
    let mut frequencies = Vec::with_capacity(bins);
    let mut magnitudes = Vec::with_capacity(bins);
    let scale = 2.0 / padded as f64;
    let padded_f = padded as f64;
    for bin in 0..bins {
        if bin % 256 == 0 {
            tick(cancel)?;
        }
        let freq = (bin as f64) / padded_f * sample_rate;
        if !freq.is_finite() {
            return Err(format!("FFT bin {bin} frequency is not finite"));
        }
        frequencies.push(freq);
        let mag = (re[bin] * re[bin] + im[bin] * im[bin]).sqrt();
        let shown = if bin == 0 || bin == padded / 2 { mag / padded_f } else { mag * scale };
        if !shown.is_finite() {
            return Err(format!("FFT bin {bin} magnitude is not finite"));
        }
        magnitudes.push(shown);
    }
    Ok(Spectrum { frequencies, magnitudes, padded_length: padded, charge })
}

pub fn goertzel_power(samples: &[f64], sample_rate: f64, frequency: f64) -> Result<f64> {
    refuse_prior_fault()?;
    if samples.is_empty() {
        return Err("Goertzel input has no samples".into());
    }
    if !sample_rate.is_finite() || sample_rate <= 0.0 || !frequency.is_finite() || frequency < 0.0 {
        return Err("Goertzel frequency and sample rate must be finite and non-negative".into());
    }
    if frequency > sample_rate / 2.0 {
        return Err("Goertzel frequency is above Nyquist".into());
    }
    let cancel = production_cancel();
    validate_samples(samples, "Goertzel", &cancel)?;
    let _hold = guard_bytes((samples.len() as u64).saturating_mul(8))?;
    let workers = if samples.len() >= 8192 { worker_count(samples.len() / 1024) } else { 1 };
    let kernel = if samples.len() >= 64 { select_kernel() } else { Kernel::Scalar };
    let power = goertzel_power_with(samples, sample_rate, frequency, workers, &cancel, kernel)?;
    if !power.is_finite() {
        return Err("Goertzel power is not finite".into());
    }
    Ok(power)
}

fn goertzel_power_with(samples: &[f64], sample_rate: f64, frequency: f64, workers: usize, cancel: &Cancel, kernel: Kernel) -> Result<f64> {
    let omega = std::f64::consts::TAU * frequency / sample_rate;
    let coeff = 2.0 * omega.cos();
    let (s1, s2) = goertzel_state(samples, coeff, workers, cancel, kernel)?;
    Ok(s1 * s1 + s2 * s2 - coeff * s1 * s2)
}

fn impulse_weights(coeff: f64, n: usize) -> (Vec<f64>, Vec<f64>) {
    let mut s1 = 1.0;
    let mut s2 = 0.0;
    let mut states = Vec::with_capacity(n);
    for _ in 0..n {
        states.push((s1, s2));
        let next = coeff * s1 - s2;
        s2 = s1;
        s1 = next;
    }
    let mut left = vec![0.0; n];
    let mut right = vec![0.0; n];
    for index in 0..n {
        let (a, b) = states[n - 1 - index];
        left[index] = a;
        right[index] = b;
    }
    (left, right)
}

fn goertzel_serial(samples: &[f64], coeff: f64, cancel: &Cancel, kernel: Kernel) -> Result<(f64, f64)> {
    let width = matrix_width(kernel).clamp(1, 8);
    let (weights_a, weights_b) = if width > 1 { impulse_weights(coeff, width) } else { (Vec::new(), Vec::new()) };
    let advance = if width > 1 { mat_pow(coeff, width) } else { [[1.0, 0.0], [0.0, 1.0]] };
    let mut s1 = 0.0;
    let mut s2 = 0.0;
    let mut offset = 0usize;
    while offset < samples.len() {
        tick(cancel)?;
        let n = (samples.len() - offset).min(width);
        if n == width && width > 1 {
            let block = &samples[offset..offset + n];
            let da = matrix_dot(block, &weights_a, kernel);
            let db = matrix_dot(block, &weights_b, kernel);
            let h1 = advance[0][0] * s1 + advance[0][1] * s2;
            let h2 = advance[1][0] * s1 + advance[1][1] * s2;
            s1 = h1 + da;
            s2 = h2 + db;
        } else {
            for sample in &samples[offset..offset + n] {
                let s0 = sample + coeff * s1 - s2;
                s2 = s1;
                s1 = s0;
            }
        }
        offset += n;
    }
    Ok((s1, s2))
}

fn goertzel_state(samples: &[f64], coeff: f64, workers: usize, cancel: &Cancel, kernel: Kernel) -> Result<(f64, f64)> {
    if workers <= 1 || samples.len() < 1024 {
        return goertzel_serial(samples, coeff, cancel, kernel);
    }
    let workers = workers.min(samples.len() / 256).max(1);
    if workers <= 1 {
        return goertzel_serial(samples, coeff, cancel, kernel);
    }
    let chunk = samples.len().div_ceil(workers);
    let mut results = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for piece in samples.chunks(chunk) {
            handles.push(scope.spawn(move || goertzel_serial(piece, coeff, cancel, kernel).map(|state| (state, piece.len()))));
        }
        for handle in handles {
            results.push(handle.join().unwrap());
        }
    });
    let mut parts = Vec::new();
    for result in results {
        parts.push(result?);
    }
    let mut s1 = 0.0;
    let mut s2 = 0.0;
    for ((z1, z2), len) in parts {
        let matrix = mat_pow(coeff, len);
        let h1 = matrix[0][0] * s1 + matrix[0][1] * s2;
        let h2 = matrix[1][0] * s1 + matrix[1][1] * s2;
        s1 = h1 + z1;
        s2 = h2 + z2;
    }
    Ok((s1, s2))
}

fn mul2(left: [[f64; 2]; 2], right: [[f64; 2]; 2]) -> [[f64; 2]; 2] {
    [
        [
            left[0][0] * right[0][0] + left[0][1] * right[1][0],
            left[0][0] * right[0][1] + left[0][1] * right[1][1],
        ],
        [
            left[1][0] * right[0][0] + left[1][1] * right[1][0],
            left[1][0] * right[0][1] + left[1][1] * right[1][1],
        ],
    ]
}

fn mat_pow(coeff: f64, mut exp: usize) -> [[f64; 2]; 2] {
    let mut base = [[coeff, -1.0], [1.0, 0.0]];
    let mut result = [[1.0, 0.0], [0.0, 1.0]];
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul2(result, base);
        }
        base = mul2(base, base);
        exp >>= 1;
    }
    result
}

pub struct Beacon {
    pub frequency_hz: f64,
    pub start_sample: usize,
    pub sample_count: usize,
    pub magnitude: f64,
}

pub fn detect_beacons(samples: &[f64], sample_rate: f64, low: f64, high: f64) -> Result<Option<Vec<Beacon>>> {
    refuse_prior_fault()?;
    detect_beacons_limited(samples, sample_rate, low, high, &production_cancel())
}

fn detect_beacons_limited(samples: &[f64], sample_rate: f64, low: f64, high: f64, cancel: &Cancel) -> Result<Option<Vec<Beacon>>> {
    if !sample_rate.is_finite() || sample_rate <= 0.0 {
        return Err("sample rate must be positive".into());
    }
    if !low.is_finite() || !high.is_finite() || low < 0.0 || high <= low || high > sample_rate / 2.0 {
        return Err("beacon band must sit inside the Nyquist range".into());
    }
    validate_samples(samples, "beacon", cancel)?;
    let _hold = guard_bytes((samples.len() as u64).saturating_mul(8))?;
    let window = 2048usize;
    if samples.len() < window {
        return Ok(None);
    }
    let hop = 1024usize;
    let step = (sample_rate / window as f64).max(10.0);
    let freqs = band_frequencies(low, high, step, cancel)?;
    let mut hits: Vec<(usize, f64, f64)> = Vec::new();
    let mut start = 0usize;
    while start + window <= samples.len() {
        tick(cancel)?;
        let frame = &samples[start..start + window];
        let (best_f, best_p) = best_in_band(frame, sample_rate, &freqs, cancel)?;
        let mut outside = 0.0f64;
        for probe in [1000.0, 5000.0, 10000.0] {
            tick(cancel)?;
            if probe >= low && probe <= high {
                continue;
            }
            if probe < sample_rate / 2.0 {
                let power = goertzel_power_with(frame, sample_rate, probe, 1, cancel, select_kernel())?;
                if !power.is_finite() {
                    return Err("beacon probe power is not finite".into());
                }
                outside = outside.max(power);
            }
        }
        let floor = (0.02 * window as f64).powi(2);
        if best_p > floor && best_p > outside * 4.0 {
            let magnitude = best_p.sqrt() / window as f64;
            if !magnitude.is_finite() {
                return Err("beacon magnitude is not finite".into());
            }
            hits.push((start, best_f, magnitude));
        }
        start += hop;
    }
    if hits.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut groups: Vec<Beacon> = Vec::new();
    let (mut group_start, mut freq_sum, mut mag, mut count, mut last) = (hits[0].0, hits[0].1, hits[0].2, 1usize, hits[0].0);
    for hit in hits.iter().skip(1) {
        if hit.0 <= last + hop {
            freq_sum += hit.1;
            mag = mag.max(hit.2);
            count += 1;
            last = hit.0;
        } else {
            groups.push(Beacon {
                frequency_hz: freq_sum / count as f64,
                start_sample: group_start,
                sample_count: last + window - group_start,
                magnitude: mag,
            });
            group_start = hit.0;
            freq_sum = hit.1;
            mag = hit.2;
            count = 1;
            last = hit.0;
        }
    }
    groups.push(Beacon {
        frequency_hz: freq_sum / count as f64,
        start_sample: group_start,
        sample_count: last + window - group_start,
        magnitude: mag,
    });
    Ok(Some(groups))
}

fn band_frequencies(low: f64, high: f64, step: f64, cancel: &Cancel) -> Result<Vec<f64>> {
    if !step.is_finite() || step <= 0.0 || !low.is_finite() || !high.is_finite() {
        return Err("beacon band produced no candidates".into());
    }
    let span = (high - low) / step;
    if !span.is_finite() || span < 0.0 {
        return Err("beacon band produced no candidates".into());
    }
    let count = (span.floor() as u64).saturating_add(1);
    let _hold = guard_bytes(count.saturating_mul(8))?;
    let mut freqs = Vec::new();
    let mut freq = low;
    let mut seen = 0u64;
    while freq <= high && seen <= count {
        if seen % 256 == 0 {
            tick(cancel)?;
        }
        freqs.push(freq);
        let next = freq + step;
        if !(next > freq) {
            break;
        }
        freq = next;
        seen += 1;
    }
    Ok(freqs)
}

fn best_in_band(frame: &[f64], sample_rate: f64, freqs: &[f64], cancel: &Cancel) -> Result<(f64, f64)> {
    if freqs.is_empty() {
        return Err("beacon band produced no candidates".into());
    }
    let workers = if freqs.len() >= 32 { worker_count(freqs.len()) } else { 1 };
    if workers <= 1 {
        let mut best_f = freqs[0];
        let mut best_p = -1.0;
        for &freq in freqs {
            tick(cancel)?;
            let power = goertzel_power_with(frame, sample_rate, freq, 1, cancel, select_kernel())?;
            if !power.is_finite() {
                return Err("beacon power is not finite".into());
            }
            if power > best_p {
                best_p = power;
                best_f = freq;
            }
        }
        return Ok((best_f, best_p));
    }
    for _ in freqs {
        tick(cancel)?;
    }
    let chunk = freqs.len().div_ceil(workers);
    let mut parts = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for piece in freqs.chunks(chunk) {
            handles.push(scope.spawn(move || -> Result<(f64, f64)> {
                let kernel = select_kernel();
                let mut best_f = piece[0];
                let mut best_p = -1.0;
                for &freq in piece {
                    let power = goertzel_power_with(frame, sample_rate, freq, 1, cancel, kernel)?;
                    if !power.is_finite() {
                        return Err("beacon power is not finite".into());
                    }
                    if power > best_p {
                        best_p = power;
                        best_f = freq;
                    }
                }
                Ok((best_f, best_p))
            }));
        }
        for handle in handles {
            parts.push(handle.join().unwrap());
        }
    });
    let mut resolved = Vec::new();
    for part in parts {
        resolved.push(part?);
    }
    let mut best = resolved[0];
    for item in resolved.into_iter().skip(1) {
        if item.1 > best.1 {
            best = item;
        }
    }
    if !best.1.is_finite() && best.1 != -1.0 {
        return Err("beacon power is not finite".into());
    }
    Ok(best)
}

pub fn sine_window_samples(length: usize) -> Result<Vec<f64>> {
    let _ = take_fault();
    sine_window_limited(length)
}

fn sine_window_limited(length: usize) -> Result<Vec<f64>> {
    refuse_prior_fault()?;
    if length == 0 {
        return Ok(Vec::new());
    }
    let bytes = (length as u64).checked_mul(std::mem::size_of::<f64>() as u64).ok_or_else(|| "sine window length overflows".to_string())?;
    let _hold = guard_bytes(bytes)?;
    let cancel = production_cancel();
    tick(&cancel)?;
    let mut window = Vec::new();
    window.try_reserve(length).map_err(|_| format!("allocation of {bytes} bytes exceeds the address-space limit"))?;
    window.resize(length, 0.0);
    let denom = length as f64;
    for index in 0..length {
        if index % 256 == 0 {
            tick(&cancel)?;
        }
        window[index] = (std::f64::consts::PI * (index as f64 + 0.5) / denom).sin();
    }
    Ok(window)
}

pub fn mdct(input: &[f64]) -> Result<Vec<f64>> {
    refuse_prior_fault()?;
    if input.len() < 2 || input.len() % 2 != 0 {
        return Err("MDCT input length must be even".into());
    }
    let cancel = production_cancel();
    validate_samples(input, "MDCT", &cancel)?;
    let workers = if input.len() >= 512 { worker_count(input.len() / 2) } else { 1 };
    let kernel = if input.len() >= 64 { select_kernel() } else { Kernel::Scalar };
    mdct_with(input, workers, kernel, &cancel)
}

fn mdct_with(input: &[f64], workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<Vec<f64>> {
    let n = input.len() / 2;
    let len = input.len();
    let _input = guard_bytes((len as u64).saturating_mul(8))?;
    let output_charge = guard_bytes((n as u64).saturating_mul(8))?;
    let _workspace = guard_bytes(dft_extra_bytes(len)?)?;
    tick(cancel)?;
    let mut re = vec![0.0; len];
    let mut im = vec![0.0; len];
    for (index, sample) in input.iter().enumerate() {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        let angle = std::f64::consts::PI * (index as f64) / (len as f64);
        re[index] = *sample * angle.cos();
        im[index] = -*sample * angle.sin();
    }
    forward_dft(&mut re, &mut im, workers, kernel, cancel)?;
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        if k % 256 == 0 {
            tick(cancel)?;
        }
        let phase = std::f64::consts::PI * (n as f64 + 1.0) * (k as f64 + 0.5) / (len as f64);
        let value = phase.cos() * re[k] + phase.sin() * im[k];
        if !value.is_finite() {
            return Err("MDCT coefficient is not finite".into());
        }
        out.push(value);
    }
    let _ = retain_output(&out, output_charge);
    Ok(out)
}

fn dft_extra_bytes(len: usize) -> Result<u64> {
    let signal = (len as u64).saturating_mul(16);
    if len.is_power_of_two() {
        return Ok(signal);
    }
    let conv = convolution_length(len)?;
    Ok(signal.saturating_mul(2).saturating_add((conv as u64).saturating_mul(32)))
}

fn convolution_length(n: usize) -> Result<usize> {
    n.checked_mul(2)
        .and_then(|value| value.checked_sub(1))
        .and_then(usize::checked_next_power_of_two)
        .ok_or_else(|| "FFT length overflows".into())
}

fn forward_dft(re: &mut [f64], im: &mut [f64], workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    if re.len() != im.len() || re.is_empty() {
        return Err("FFT length must be a non-zero power of two".into());
    }
    if re.len().is_power_of_two() {
        return fft_radix2(re, im, false, workers, kernel, cancel);
    }
    bluestein(re, im, workers, kernel, cancel)
}

fn chirp_angle(index: usize, n: usize) -> f64 {
    let modulus = (n as u128).saturating_mul(2);
    let reduced = (index as u128).saturating_mul(index as u128) % modulus;
    std::f64::consts::PI * (reduced as f64) / (n as f64)
}

fn bluestein(re: &mut [f64], im: &mut [f64], workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<()> {
    let n = re.len();
    let m = convolution_length(n)?;
    let mut chirp_re = vec![0.0; n];
    let mut chirp_im = vec![0.0; n];
    for index in 0..n {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        let angle = chirp_angle(index, n);
        chirp_re[index] = angle.cos();
        chirp_im[index] = -angle.sin();
    }
    let mut a_re = vec![0.0; m];
    let mut a_im = vec![0.0; m];
    for index in 0..n {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        a_re[index] = re[index] * chirp_re[index] - im[index] * chirp_im[index];
        a_im[index] = re[index] * chirp_im[index] + im[index] * chirp_re[index];
    }
    let mut b_re = vec![0.0; m];
    let mut b_im = vec![0.0; m];
    b_re[0] = chirp_re[0];
    b_im[0] = -chirp_im[0];
    for index in 1..n {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        b_re[index] = chirp_re[index];
        b_im[index] = -chirp_im[index];
        b_re[m - index] = b_re[index];
        b_im[m - index] = b_im[index];
    }
    fft_radix2(&mut a_re, &mut a_im, false, workers, kernel, cancel)?;
    fft_radix2(&mut b_re, &mut b_im, false, workers, kernel, cancel)?;
    for index in 0..m {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        let ar = a_re[index];
        let ai = a_im[index];
        let br = b_re[index];
        let bi = b_im[index];
        a_re[index] = ar * br - ai * bi;
        a_im[index] = ar * bi + ai * br;
    }
    fft_radix2(&mut a_re, &mut a_im, true, workers, kernel, cancel)?;
    for index in 0..n {
        if index % 256 == 0 {
            tick(cancel)?;
        }
        let value_re = a_re[index] * chirp_re[index] - a_im[index] * chirp_im[index];
        let value_im = a_re[index] * chirp_im[index] + a_im[index] * chirp_re[index];
        if !value_re.is_finite() || !value_im.is_finite() {
            return Err("FFT output is not finite".into());
        }
        re[index] = value_re;
        im[index] = value_im;
    }
    Ok(())
}

pub fn imdct(coeff: &[f64]) -> Result<Vec<f64>> {
    refuse_prior_fault()?;
    if coeff.is_empty() {
        return Err("IMDCT input is empty".into());
    }
    let cancel = production_cancel();
    validate_samples(coeff, "IMDCT", &cancel)?;
    let workers = if coeff.len() >= 256 { worker_count(coeff.len()) } else { 1 };
    let kernel = if coeff.len() >= 32 { select_kernel() } else { Kernel::Scalar };
    imdct_with(coeff, workers, kernel, &cancel)
}

fn imdct_with(coeff: &[f64], workers: usize, kernel: Kernel, cancel: &Cancel) -> Result<Vec<f64>> {
    let n = coeff.len();
    let len = n.checked_mul(2).ok_or("IMDCT length overflows")?;
    let _input = guard_bytes((n as u64).saturating_mul(8))?;
    let output_charge = guard_bytes((len as u64).saturating_mul(8))?;
    let _workspace = guard_bytes(dft_extra_bytes(len)?)?;
    tick(cancel)?;
    let mut re = vec![0.0; len];
    let mut im = vec![0.0; len];
    for k in 0..n {
        if k % 256 == 0 {
            tick(cancel)?;
        }
        let phase = std::f64::consts::PI * (k as f64) * (n as f64 + 1.0) / (len as f64);
        re[k] = coeff[k] * phase.cos();
        im[k] = -coeff[k] * phase.sin();
    }
    forward_dft(&mut re, &mut im, workers, kernel, cancel)?;
    let scale = 2.0 / n as f64;
    let mut out = Vec::with_capacity(len);
    for t in 0..len {
        if t % 256 == 0 {
            tick(cancel)?;
        }
        let phase = std::f64::consts::PI * (t as f64 + (n as f64) / 2.0 + 0.5) / (len as f64);
        let value = (phase.cos() * re[t] + phase.sin() * im[t]) * scale;
        if !value.is_finite() {
            return Err("IMDCT sample is not finite".into());
        }
        out.push(value);
    }
    let _ = retain_output(&out, output_charge);
    Ok(out)
}



pub fn sha256_digest(data: &[u8]) -> Result<String> {
    let _ = take_fault();
    let cancel = production_cancel();
    sha256_limited(data, &cancel)
}

fn sha256_limited(data: &[u8], cancel: &Cancel) -> Result<String> {
    let mut digest = Sha256::new();
    digest.update(data, cancel)?;
    Ok(digest.finish())
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    used: usize,
    count: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            block: [0; 64],
            used: 0,
            count: 0,
        }
    }
    fn update(&mut self, mut data: &[u8], cancel: &Cancel) -> Result<()> {
        let add = u64::try_from(data.len()).map_err(|_| "SHA-256 length overflows".to_string())?;
        let count = self.count.checked_add(add).ok_or_else(|| "SHA-256 length overflows".to_string())?;
        if count > u64::MAX / 8 {
            return Err("SHA-256 length overflows".into());
        }
        self.count = count;
        let mut blocks = 0u64;
        while !data.is_empty() {
            if blocks % 32 == 0 {
                tick(cancel)?;
            }
            note_hash_block();
            let n = (64 - self.used).min(data.len());
            self.block[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used == 64 {
                self.compress();
                self.used = 0;
            }
            blocks = blocks.saturating_add(1);
        }
        Ok(())
    }
    fn finish(mut self) -> String {
        self.block[self.used] = 0x80;
        self.used += 1;
        if self.used > 56 {
            self.block[self.used..].fill(0);
            self.compress();
            self.block.fill(0);
        } else {
            self.block[self.used..56].fill(0);
        }
        self.block[56..].copy_from_slice(&(self.count * 8).to_be_bytes());
        self.compress();
        self.state.iter().map(|n| format!("{n:08x}")).collect()
    }
    fn compress(&mut self) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
            0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
            0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
            0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
            0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
            0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(self.block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let t1 = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in [a, b, c, d, e, f, g, h].into_iter().enumerate() {
            self.state[slot] = self.state[slot].wrapping_add(value);
        }
    }
}

fn object(value: &Json) -> Result<&BTreeMap<String, Json>> {
    match value {
        Json::Obj(map) => Ok(map),
        _ => Err("expected an object".into()),
    }
}

fn optional_text(value: Option<&Json>) -> Result<Option<String>> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err("decoder must be text or null".into()),
    }
}

fn optional_u64(value: Option<&Json>, default: u64) -> Result<u64> {
    match value {
        None => Ok(default),
        Some(value) => match schema_u64(value, 0, JSON_INT_MAX) {
            Ok(number) => Ok(number),
            Err(err) if err.contains("time limit") => Err(err),
            Err(_) => Err(format!("offset must be an integer from 0 to {JSON_INT_MAX}")),
        },
    }
}

fn optional_limit(value: Option<&Json>) -> Result<Option<u64>> {
    match value {
        None => Ok(Some(50)),
        Some(Json::Null) => Ok(None),
        Some(value) => match schema_u64(value, 1, JSON_INT_MAX) {
            Ok(number) => Ok(Some(number)),
            Err(err) if err.contains("time limit") => Err(err),
            Err(_) => Err(format!("limit must be an integer from 1 to {JSON_INT_MAX} or null")),
        },
    }
}

pub fn jstr(text: &str) -> Json {
    Json::Str(text.to_string())
}

pub fn jnum(value: u64) -> Json {
    Json::Num(value.to_string())
}

pub fn jfloat(value: f64) -> Json {
    if value.is_finite() {
        Json::Num(format!("{value}"))
    } else {
        Json::Null
    }
}

pub fn obj<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

pub fn obj_vec(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}
