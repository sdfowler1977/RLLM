//! PE overlay inspection: bytes appended after an explicit local PE32/PE32+ image.
//! White-room implementation from the documented PE layout
//! (Microsoft PE format) and the inspect_pe_overlay contract. No execution,
//! no disassembler, no signature verification, no packer identification.
#![cfg_attr(not(test), allow(dead_code))]

#[path = "incremental_digest.rs"]
mod digest;

const SECTION_LIMIT: usize = 96;
const ENTROPY_WINDOW: usize = 4096;
const CNT_CODE: u32 = 0x0000_0020;
const CNT_INITIALIZED: u32 = 0x0000_0040;
const CNT_UNINITIALIZED: u32 = 0x0000_0080;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn arch_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 | 0x01c4 => "arm",
        0xaa64 => "arm64",
        0x0200 => "ia64",
        0x5032 => "riscv32",
        0x5064 => "riscv64",
        _ => "unknown",
    }
}

struct Section {
    index: usize,
    name: String,
    raw_pointer: u32,
    raw_size: u32,
    characteristics: u32,
    contributes: bool,
    rounded_pointer: u64,
}

/// Recognize a PE32/PE32+ image by its MZ stub and PE signature.
pub fn recognized(bytes: &[u8]) -> bool {
    pe_signature_offset(bytes).is_some()
}

fn pe_signature_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 || bytes.get(0..2)? != b"MZ" {
        return None;
    }
    let off = u32_at(bytes, 0x3c)? as usize;
    if bytes.get(off..off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    Some(off)
}

fn shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in sample {
        counts[byte as usize] += 1;
    }
    let total = sample.len() as f64;
    let mut entropy = 0.0f64;
    for &count in counts.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / total;
        entropy -= p * p.log2();
    }
    entropy
}

fn leading_format(prefix: &[u8]) -> &'static str {
    if prefix.starts_with(b"MZ") {
        "pe-dos-stub"
    } else if prefix.starts_with(b"\x7fELF") {
        "elf"
    } else if prefix.starts_with(b"bplist00") {
        "plist-binary"
    } else if prefix.starts_with(b"<?xml") || prefix.starts_with(b"<plist") {
        "xml"
    } else if prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06") {
        "zip"
    } else if prefix.starts_with(&[0x1f, 0x8b]) {
        "gzip"
    } else if prefix.starts_with(b"%PDF-") {
        "pdf"
    } else {
        "unrecognized"
    }
}

fn digest_of(bytes: &[u8]) -> Result<String, String> {
    let mut hasher = digest::Digest::new();
    hasher.update(bytes)?;
    Ok(hasher.finish())
}

fn hex16(bytes: &[u8]) -> String {
    bytes.iter().take(16).map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join("")
}

/// Produce a textual overlay report, or an error that names the defect.
pub fn report(bytes: &[u8]) -> Result<String, String> {
    if !recognized(bytes) {
        return Err("Not a PE32 or PE32+ image.".into());
    }
    let file_size = bytes.len() as u64;
    let off = pe_signature_offset(bytes).ok_or("Not a PE32 or PE32+ image.")?;
    let num_sections = u16_at(bytes, off + 6).ok_or("PE file header is truncated.")? as usize;
    let size_opt = u16_at(bytes, off + 20).ok_or("PE file header is truncated.")? as usize;
    let machine = u16_at(bytes, off + 4).ok_or("PE file header is truncated.")?;
    let opt = off + 24;
    let magic = u16_at(bytes, opt).ok_or("PE optional header is truncated.")?;
    let format = match magic {
        0x10b => "pe32",
        0x20b => "pe32+",
        other => return Err(format!("Optional header magic {other:#06x} is not PE32 or PE32+.")),
    };
    let size_of_headers = u32_at(bytes, opt + 60).ok_or("PE optional header is truncated.")? as u64;
    let section_alignment = u32_at(bytes, opt + 32).ok_or("PE optional header is truncated.")?;
    let file_alignment = u32_at(bytes, opt + 36).ok_or("PE optional header is truncated.")?;
    let low_alignment = section_alignment != 0 && file_alignment != 0 && section_alignment < 512 && file_alignment < 512;
    let (dir_base, dir_count_at) = if magic == 0x10b { (opt + 96, opt + 92) } else { (opt + 112, opt + 108) };
    let number_of_dirs = u32_at(bytes, dir_count_at).unwrap_or(0);

    let section_table = opt + size_opt;
    let listed = num_sections.min(SECTION_LIMIT);
    let mut sections = Vec::new();
    let mut image_end = size_of_headers;
    let mut header_anomalies = Vec::new();

    for index in 0..num_sections {
        let entry = section_table + index * 40;
        if entry + 40 > bytes.len() {
            return Err(format!("Section {index} header lies outside the file."));
        }
        let name_raw = &bytes[entry..entry + 8];
        let name = String::from_utf8_lossy(name_raw).trim_end_matches('\0').to_string();
        let raw_size = u32_at(bytes, entry + 16).unwrap_or(0);
        let raw_pointer = u32_at(bytes, entry + 20).unwrap_or(0);
        let characteristics = u32_at(bytes, entry + 36).unwrap_or(0);
        let uninitialized_only = (characteristics & CNT_UNINITIALIZED) != 0 && (characteristics & (CNT_CODE | CNT_INITIALIZED)) == 0;
        let contributes = raw_size > 0 && raw_pointer > 0 && !uninitialized_only;
        let rounded_pointer = if low_alignment { raw_pointer as u64 } else { (raw_pointer as u64) & !511u64 };
        if contributes {
            let end = (raw_pointer as u64)
                .checked_add(raw_size as u64)
                .ok_or_else(|| format!("Section {index} raw range overflows."))?;
            if end > file_size {
                return Err(format!(
                    "Section {index} declares PointerToRawData + SizeOfRawData {end} past the file size {file_size}. No partial report."
                ));
            }
            if end > image_end {
                image_end = end;
            }
        }
        if index < listed {
            sections.push(Section { index, name, raw_pointer, raw_size, characteristics, contributes, rounded_pointer });
        }
    }

    if size_of_headers > file_size {
        return Err(format!("SizeOfHeaders {size_of_headers} exceeds the file size {file_size}. No partial report."));
    }
    if (section_table + num_sections * 40) as u64 > size_of_headers && size_of_headers > 0 {
        header_anomalies.push(format!(
            "size_of_headers {size_of_headers} ends before the section table ends at {}",
            section_table + num_sections * 40
        ));
    }

    let present = file_size > image_end;

    // Security directory (IMAGE_DIRECTORY_ENTRY_SECURITY = index 4), offset is a file offset.
    let mut security_line = String::from("security_directory absent");
    let mut certificate_range: Option<(u64, u64)> = None;
    if number_of_dirs > 4 {
        let sec_at = dir_base + 4 * 8;
        let sec_offset = u32_at(bytes, sec_at).unwrap_or(0) as u64;
        let sec_size = u32_at(bytes, sec_at + 4).unwrap_or(0) as u64;
        if sec_offset == 0 && sec_size == 0 {
            security_line = "security_directory absent".into();
        } else {
            let aligned = sec_offset % 8 == 0;
            let outside_headers = sec_offset >= size_of_headers;
            let size_ok = sec_size >= 8 && sec_size % 8 == 0;
            let in_file = sec_offset.checked_add(sec_size).map(|end| end <= file_size).unwrap_or(false);
            if aligned && outside_headers && size_ok && in_file {
                security_line = format!("security_directory table offset {sec_offset} size {sec_size}");
                if present && sec_offset >= image_end && sec_offset + sec_size <= file_size {
                    certificate_range = Some((sec_offset, sec_size));
                } else if present && sec_offset >= image_end && sec_offset < file_size {
                    header_anomalies.push(format!(
                        "security directory table starts in the overlay at {sec_offset} but ends past the file; left in one other range"
                    ));
                }
            } else {
                let mut defect = Vec::new();
                if !aligned { defect.push("offset not 8-byte aligned"); }
                if !outside_headers { defect.push("offset inside headers"); }
                if !size_ok { defect.push("size not a positive multiple of 8"); }
                if !in_file { defect.push("range leaves the file"); }
                security_line = format!("security_directory malformed ({})", defect.join(", "));
            }
        }
    }

    // Assemble overlay ranges in file order: certificate_table split out, remainder as other ranges.
    let mut lines = Vec::new();
    lines.push(format!(
        "PE overlay report. format {format} architecture {} machine {machine:#06x}.",
        arch_name(machine)
    ));
    lines.push(format!("size_of_headers {size_of_headers} image_end {image_end} file_size {file_size}."));
    lines.push(format!(
        "sections declared {num_sections} listed {listed}{}.",
        if num_sections > SECTION_LIMIT { format!(" section_coverage partial (declared {num_sections} exceeds loader limit {SECTION_LIMIT})") } else { String::new() }
    ));
    for section in &sections {
        lines.push(format!(
            "section {} name {} raw_pointer {:#x} raw_size {} rounded_pointer {:#x} characteristics {:#010x} contributes {}",
            section.index, if section.name.is_empty() { "(unnamed)" } else { &section.name },
            section.raw_pointer, section.raw_size, section.rounded_pointer, section.characteristics, section.contributes
        ));
    }
    lines.push(security_line);
    lines.push(format!("present {present}."));

    if present {
        let overlay_start = image_end;
        let overlay_size = file_size - image_end;
        lines.push(format!("overlay offset {overlay_start} size {overlay_size}."));
        // Build the ordered range boundaries within [overlay_start, file_size).
        let mut ranges: Vec<(&'static str, u64, u64)> = Vec::new();
        match certificate_range {
            Some((cert_off, cert_size)) => {
                if cert_off > overlay_start {
                    ranges.push(("other", overlay_start, cert_off - overlay_start));
                }
                ranges.push(("certificate_table", cert_off, cert_size));
                let after = cert_off + cert_size;
                if after < file_size {
                    ranges.push(("other", after, file_size - after));
                }
            }
            None => ranges.push(("other", overlay_start, overlay_size)),
        }
        for (kind, start, size) in ranges {
            let slice = bytes
                .get(start as usize..(start + size) as usize)
                .ok_or("Overlay range left the file during read.")?;
            if kind == "certificate_table" {
                lines.push(format!("range certificate_table offset {start} size {size} (inspect with inspect_pe_certificates)"));
                continue;
            }
            let sample = &slice[..slice.len().min(ENTROPY_WINDOW)];
            let entropy = shannon_entropy(sample);
            let sha = digest_of(slice)?;
            lines.push(format!(
                "range other offset {start} size {size} sha256 {sha} entropy {entropy:.4} first16 {} leading_format {}",
                hex16(slice), leading_format(slice)
            ));
        }
    } else {
        lines.push("The file ends at the image end; no overlay bytes follow.".into());
    }

    for anomaly in &header_anomalies {
        lines.push(format!("header_anomaly {anomaly}"));
    }
    lines.push("Packers are not identified, signatures are not verified, and section slack is not treated as overlay.".into());

    Ok(lines.join("\n"))
}
