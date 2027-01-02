//! ESP-IDF NVS (Non-Volatile Storage) partition decoding.
//! White-room implementation from the documented NVS v1/v2 on-flash layout
//! (4096-byte pages: 32-byte page header, 32-byte entry-state bitmap, 126
//! 32-byte entries) and the inspect_esp_nvs contract. No execution, no key
//! decryption.
//!
//! CRC: ESP-IDF uses `esp_rom_crc32_le(0xffffffff, data, len)`, i.e. the
//! reflected IEEE CRC (poly 0xEDB88320) seeded with 0xFFFFFFFF, equivalently
//! an internal state that starts at 0 with a final XOR of 0xFFFFFFFF.
#![cfg_attr(not(test), allow(dead_code))]

const PAGE_SIZE: usize = 4096;
const ENTRY_SIZE: usize = 32;
const ENTRY_COUNT: usize = 126;
const BITMAP_OFF: usize = 32;
const ENTRY_BASE: usize = 64;

fn u16_at(b: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(at..at+2)?.try_into().ok()?)) }
fn u32_at(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(at..at+4)?.try_into().ok()?)) }

/// ESP-IDF NVS CRC: esp_rom_crc32_le(0xffffffff, data). Reflected poly
/// 0xEDB88320, internal state starts at 0, final XOR 0xffffffff.
fn esp_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x0000_0000;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn type_name(t: u8) -> &'static str {
    match t {
        0x01 => "u8", 0x11 => "i8", 0x02 => "u16", 0x12 => "i16",
        0x04 => "u32", 0x14 => "i32", 0x08 => "u64", 0x18 => "i64",
        0x21 => "str", 0x41 => "blob", 0x42 => "blob_data", 0x48 => "blob_idx",
        0xff => "any", _ => "unknown",
    }
}

fn is_variable_length(t: u8) -> bool { matches!(t, 0x21 | 0x41 | 0x42) }

/// ESP-IDF nvs::Page::PageState values.
fn page_state(state: u32) -> &'static str {
    match state {
        0xFFFF_FFFF => "uninitialized",
        0xFFFF_FFFE => "active",
        0xFFFF_FFFC => "full",
        0xFFFF_FFF8 => "freeing",
        0xFFFF_FFF0 => "corrupt",
        0x0000_0000 => "invalid",
        _ => "corrupt",
    }
}

fn opt_u64(args: &crate::Json, key: &str, default: u64) -> u64 {
    match args.get(key).ok() {
        Some(crate::Json::Num(v)) => v.parse().unwrap_or(default),
        Some(crate::Json::Str(v)) => v.parse().unwrap_or(default),
        _ => default,
    }
}

struct Decoded {
    page: usize,
    ns_idx: u8,
    etype: u8,
    span: u8,
    chunk_index: u8,
    key: String,
    value: String,
    payload_crc: Option<bool>,
    payload: Option<Vec<u8>>,
}

pub fn report(bytes: &[u8], args: &crate::Json) -> Result<String, String> {
    let offset = opt_u64(args, "partition_offset", 0) as usize;
    let max_entries = opt_u64(args, "max_entries", 2_147_483_647).max(1) as usize;
    let max_decoded_bytes = opt_u64(args, "max_decoded_bytes", 4 * 1024 * 1024).max(1024) as usize;
    let declared = opt_u64(args, "partition_bytes", 0) as usize;
    let available = bytes.len().saturating_sub(offset);
    let span_bytes = if declared != 0 { declared.min(available) } else { available };
    if span_bytes < PAGE_SIZE {
        return Err("The partition slice is smaller than one 4096-byte NVS page.".into());
    }
    let pages = span_bytes / PAGE_SIZE;
    let mut lines = Vec::new();
    lines.push(format!("ESP-IDF NVS partition. offset {offset} bytes {} pages {pages}.", pages * PAGE_SIZE));
    let mut namespaces: std::collections::BTreeMap<u8, String> = std::collections::BTreeMap::new();
    let mut entries_emitted = 0usize;
    let mut decoded_bytes = 0usize;
    let mut anomalies = Vec::new();
    let mut items: Vec<Decoded> = Vec::new();
    // blob_data chunks: (ns, key, chunk_index) -> payload
    let mut chunks: std::collections::BTreeMap<(u8, String, u8), Vec<u8>> = std::collections::BTreeMap::new();
    // blob_idx records: (ns, key) -> (total_size, chunk_count, chunk_start, page)
    let mut blob_index: Vec<(u8, String, u32, u8, u8, usize)> = Vec::new();

    for page in 0..pages {
        let pbase = offset + page * PAGE_SIZE;
        let pg = match bytes.get(pbase..pbase + PAGE_SIZE) { Some(p) => p, None => break };
        let state = u32_at(pg, 0).unwrap_or(0xFFFF_FFFF);
        let seq = u32_at(pg, 4).unwrap_or(0);
        let version = pg[8];
        let ver_name = match version { 0xFF => "v2", 0xFE => "v1", _ => "unknown" };
        let crc_stored = u32_at(pg, 28).unwrap_or(0);
        let crc_calc = esp_crc32(&pg[4..28]);
        let header_ok = state == 0xFFFF_FFFF || crc_stored == crc_calc;
        lines.push(format!(
            "page {page} state {} seq {seq} version {ver_name} header_crc {}",
            page_state(state),
            if state == 0xFFFF_FFFF { "n/a (uninitialized)".to_string() } else if header_ok { "ok".to_string() } else { format!("MISMATCH stored {crc_stored:#010x} calc {crc_calc:#010x}") }
        ));
        if state == 0xFFFF_FFFF { continue; }
        if !header_ok {
            anomalies.push(format!("page {page} header CRC mismatch (corrupt or XTS-AES encrypted page)"));
            continue;
        }
        // Entry-state bitmap: 2 bits per entry. 0b10=written, 0b11=empty, 0b00=erased.
        let written = |e: usize| -> bool {
            let bm_byte = pg[BITMAP_OFF + e / 4];
            ((bm_byte >> ((e % 4) * 2)) & 0x3) == 0b10
        };
        let mut e = 0usize;
        while e < ENTRY_COUNT {
            if !written(e) { e += 1; continue; }
            let eoff = ENTRY_BASE + e * ENTRY_SIZE;
            let entry = &pg[eoff..eoff + ENTRY_SIZE];
            let ns_idx = entry[0];
            let etype = entry[1];
            let mut espan = entry[2];
            if espan == 0 || espan == 0xFF { espan = 1; }
            let chunk_index = entry[3];
            let crc_e = u32_at(entry, 4).unwrap_or(0);
            let mut crc_src = Vec::with_capacity(28);
            crc_src.extend_from_slice(&entry[0..4]);
            crc_src.extend_from_slice(&entry[8..32]);
            let crc_e_calc = esp_crc32(&crc_src);
            let key = {
                let raw = &entry[8..24];
                let end = raw.iter().position(|&c| c == 0).unwrap_or(16);
                String::from_utf8_lossy(&raw[..end]).to_string()
            };
            if crc_e != crc_e_calc {
                anomalies.push(format!("page {page} entry {e} key {key:?} header CRC mismatch (recovered slot past damaged header)"));
                e += 1;
                continue;
            }

            // Gather the payload of a variable-length item from the following
            // (span-1) continuation entries, and verify its data CRC.
            let mut payload: Option<Vec<u8>> = None;
            let mut payload_crc: Option<bool> = None;
            if is_variable_length(etype) && espan as usize > 1 {
                let data_size = u16_at(entry, 24).unwrap_or(0) as usize;
                let data_crc = u32_at(entry, 28).unwrap_or(0);
                let payload_entries = espan as usize - 1;
                if e + 1 + payload_entries <= ENTRY_COUNT {
                    let mut buf = Vec::with_capacity(payload_entries * ENTRY_SIZE);
                    for k in 1..=payload_entries {
                        let off = ENTRY_BASE + (e + k) * ENTRY_SIZE;
                        buf.extend_from_slice(&pg[off..off + ENTRY_SIZE]);
                    }
                    let take = data_size.min(buf.len());
                    let data = buf[..take].to_vec();
                    payload_crc = Some(esp_crc32(&data) == data_crc);
                    if payload_crc == Some(false) {
                        anomalies.push(format!("page {page} entry {e} key {key:?} payload CRC mismatch"));
                    }
                    if etype == 0x42 {
                        chunks.insert((ns_idx, key.clone(), chunk_index), data.clone());
                    }
                    decoded_bytes = decoded_bytes.saturating_add(take);
                    if decoded_bytes > max_decoded_bytes {
                        return Err(format!("Decoded payload exceeds max_decoded_bytes {max_decoded_bytes}; no partial report."));
                    }
                    payload = Some(data);
                } else {
                    anomalies.push(format!("page {page} entry {e} key {key:?} span {espan} runs past the page"));
                }
            }

            let value = decode_value(etype, &entry[24..32]);
            if ns_idx == 0 && etype == 0x01 {
                namespaces.insert(entry[24], key.clone());
            }
            if etype == 0x48 {
                let total = u32_at(entry, 24).unwrap_or(0);
                let chunk_count = entry[28];
                let chunk_start = entry[29];
                blob_index.push((ns_idx, key.clone(), total, chunk_count, chunk_start, page));
            }
            if entries_emitted < max_entries {
                items.push(Decoded { page, ns_idx, etype, span: espan, chunk_index, key, value, payload_crc, payload });
                entries_emitted += 1;
            }
            // Advance past this item and its continuation entries.
            e += (espan as usize).max(1);
        }
    }

    lines.push(format!("namespaces reconstructed {}:", namespaces.len()));
    for (idx, name) in &namespaces {
        lines.push(format!("namespace {idx} {name}"));
    }
    lines.push(format!("entries decoded {entries_emitted}:"));
    for item in &items {
        let ns = namespaces.get(&item.ns_idx).map(String::as_str).unwrap_or(if item.ns_idx == 0 { "<ns-table>" } else { "<unknown>" });
        let crc_note = match item.payload_crc { Some(true) => " payload_crc ok", Some(false) => " payload_crc MISMATCH", None => "" };
        lines.push(format!(
            "entry page {} ns {} ({ns}) key {:?} type {} span {} chunk {} value {}{crc_note}",
            item.page, item.ns_idx, item.key, type_name(item.etype), item.span, item.chunk_index, item.value
        ));
    }

    // Blob reassembly from BLOB_IDX + BLOB_DATA chunks.
    if !blob_index.is_empty() {
        lines.push(format!("blobs reassembled {}:", blob_index.len()));
        for (ns, key, total, chunk_count, chunk_start, page) in &blob_index {
            let mut assembled: Vec<u8> = Vec::new();
            let mut missing = Vec::new();
            for c in 0..*chunk_count {
                let ci = chunk_start.wrapping_add(c);
                match chunks.get(&(*ns, key.clone(), ci)) {
                    Some(part) => assembled.extend_from_slice(part),
                    None => missing.push(ci),
                }
            }
            let complete = missing.is_empty() && assembled.len() >= *total as usize;
            if assembled.len() > *total as usize { assembled.truncate(*total as usize); }
            let status = if complete { "complete" } else { "incomplete" };
            lines.push(format!(
                "blob page {page} ns {ns} key {key:?} total {total} chunks {chunk_count} start {chunk_start} assembled {} {status}{}",
                assembled.len(),
                if missing.is_empty() { String::new() } else { format!(" missing_chunks {missing:?}") }
            ));
        }
    }

    if anomalies.is_empty() {
        lines.push("anomalies none.".into());
    } else {
        for a in &anomalies { lines.push(format!("anomaly {a}")); }
    }
    Ok(lines.join("\n"))
}

fn decode_value(etype: u8, data: &[u8]) -> String {
    let u64v = u64::from_le_bytes(data.try_into().unwrap_or([0; 8]));
    match etype {
        0x01 => format!("{}", data[0]),
        0x11 => format!("{}", data[0] as i8),
        0x02 => format!("{}", u16_at(data, 0).unwrap_or(0)),
        0x12 => format!("{}", u16_at(data, 0).unwrap_or(0) as i16),
        0x04 => format!("{}", u32_at(data, 0).unwrap_or(0)),
        0x14 => format!("{}", u32_at(data, 0).unwrap_or(0) as i32),
        0x08 => format!("{u64v}"),
        0x18 => format!("{}", u64v as i64),
        0x21 => { let size = u16_at(data, 0).unwrap_or(0); format!("str(size {size})") }
        0x41 | 0x42 => { let size = u16_at(data, 0).unwrap_or(0); format!("blob(size {size})") }
        0x48 => { let size = u32_at(data, 0).unwrap_or(0); format!("blob_idx(total {size})") }
        _ => "<unknown>".into(),
    }
}
