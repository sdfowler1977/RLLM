//! Apple DMG container inspection (Apple remainder cluster).
//!
//! A DMG carrier is identified by its outermost form, in this order: a UDIF
//! image carries a 512-byte koly footer at the end of the file and reports
//! its footer fields plus a run-type summary of the block-map property list
//! (the block map is summarized, never materialized); an encrypted carrier
//! starts with the `encrcdsa` magic and stays a named blocker (no key search
//! is performed here); an IMG4/IM4P DER carrier is named and handed to
//! `inspect_apple_img4`; a file carrying an embedded HFS+ volume is located
//! by the shared geometry-validated scan and handed to `inspect_apple_hfs`.
//! Anything else is refused by name.
//!
//! The reader is bounded end to end: the block-map XML is clamped to 16 MiB,
//! the blkx array to 64 maps and the run scan to 1,000,000 runs, and every
//! unsupported or unreadable form is reported as an honest limitation
//! instead of being guessed at.

use super::*;
use std::collections::BTreeMap;

/// Largest container file read into memory for inspection (default budget).
const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
/// Hard ceiling on the inspected file size.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// The UDIF footer is this many bytes at the end of the file.
const FOOTER_SIZE: usize = 512;
/// The block-map property list is clamped to this many bytes.
const MAX_XML_BYTES: u64 = 16 * 1024 * 1024;
/// Cap on the blkx maps summarized from one block map.
const MAX_DMG_MAPS: usize = 64;
/// Cap on the runs scanned across all block maps.
const MAX_DMG_RUNS: usize = 1_000_000;
/// The binary BLKX table header is this many bytes.
const BLOCK_MAP_HEADER_SIZE: usize = 204;
/// Each binary BLKX run record is this many bytes.
const RUN_SIZE: usize = 40;

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn run_type_name(code: u32) -> &'static str {
    match code {
        0 => "zero",
        1 => "raw",
        2 => "sparse",
        0x8000_0005 => "zlib",
        0x8000_0007 => "lzfse",
        0x7fff_fffe => "comment",
        0xffff_ffff => "end",
        _ => "other",
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn hex_head(bytes: &[u8], maximum: usize) -> String {
    bytes
        .iter()
        .take(maximum)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Strict base64 decoding for the blkx `<data>` payloads; whitespace is
/// skipped and a trailing group of one character is refused. The property-list
/// layer re-encodes every `<data>` payload, so the error branches are only
/// reachable from a caller that hands raw base64 to the decoder; the harness
/// pins them directly.
pub(super) fn base64_decode(text: &str) -> Result<Vec<u8>> {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut table = [0xffu8; 256];
    for (index, byte) in ALPHABET.iter().enumerate() {
        table[*byte as usize] = index as u8;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 3);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => {
                index += 1;
                continue;
            }
            _ => {}
        }
        let value = table[bytes[index] as usize];
        if value == 0xff {
            return Err(format!(
                "the blkx base64 carries an invalid character at byte {index}"
            ));
        }
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
        index += 1;
    }
    if bits == 6 {
        return Err("the blkx base64 has an invalid trailing group".into());
    }
    Ok(out)
}

struct BlkxSummary {
    first_sector: u64,
    sector_count: u64,
    declared_runs: u32,
    runs_scanned: usize,
    truncated: bool,
    histogram: BTreeMap<&'static str, usize>,
}

/// Parse one base64-decoded binary BLKX table ("mish" header plus 40-byte
/// run records) into a run-type histogram.
fn parse_blkx_entry(data: &[u8], runs_budget: &mut usize) -> Result<BlkxSummary> {
    if data.len() < BLOCK_MAP_HEADER_SIZE || &data[..4] != b"mish" {
        return Err("the blkx entry is not a mish block-map table".into());
    }
    let version = be32(data, 4);
    if version != 1 {
        return Err(format!(
            "the blkx entry carries BLKX version {version}; only version 1 is read"
        ));
    }
    let declared_runs = be32(data, 200);
    let declared = usize::try_from(declared_runs).unwrap_or(usize::MAX);
    let available = (data.len() - BLOCK_MAP_HEADER_SIZE) / RUN_SIZE;
    if declared > available {
        return Err(format!(
            "the blkx entry declares {declared} runs but carries room for {available}"
        ));
    }
    let take = declared.min(*runs_budget);
    *runs_budget -= take;
    let mut histogram: BTreeMap<&'static str, usize> = BTreeMap::new();
    for index in 0..take {
        let start = BLOCK_MAP_HEADER_SIZE + index * RUN_SIZE;
        let code = be32(data, start);
        *histogram.entry(run_type_name(code)).or_insert(0) += 1;
    }
    Ok(BlkxSummary {
        first_sector: be64(data, 8),
        sector_count: be64(data, 16),
        declared_runs,
        runs_scanned: take,
        truncated: declared > take,
        histogram,
    })
}

fn summary_line(index: usize, summary: &BlkxSummary) -> String {
    let parts: Vec<String> = summary
        .histogram
        .iter()
        .map(|(name, count)| format!("{name} {count}"))
        .collect();
    let runs = if parts.is_empty() {
        "no runs".to_string()
    } else {
        parts.join("; ")
    };
    format!(
        "  map {index}: first sector {}; {} sectors; {} runs: {}",
        summary.first_sector, summary.sector_count, summary.runs_scanned, runs
    )
}

/// Locate the blkx array in a parsed block-map property list. The array has
/// been seen at the root (older images), under `resources` (current hdiutil
/// output), or under `resource-fork` / `data-fork` (the oldest UDIF shape,
/// as zword's design reference reads it); the first one found wins and the
/// report names where it was found.
fn find_blkx(value: &Json) -> Option<(&'static str, &Vec<Json>)> {
    if let Ok(found) = value.get("blkx") {
        if let Json::Arr(maps) = found {
            return Some(("blkx", maps));
        }
    }
    for (key, label) in [
        ("resources", "resources"),
        ("resource-fork", "resource fork"),
        ("data-fork", "data fork"),
    ] {
        if let Ok(container) = value.get(key) {
            if let Ok(found) = container.get("blkx") {
                if let Json::Arr(maps) = found {
                    return Some((label, maps));
                }
            }
        }
    }
    None
}

fn note(limitations: &mut Vec<String>, reason: String) {
    note_limit(&reason);
    limitations.push(reason);
}

fn udif_branch(
    out: &mut String,
    bytes: &[u8],
    len: u64,
    limitations: &mut Vec<String>,
) -> Result<()> {
    let footer_offset = len - FOOTER_SIZE as u64;
    let footer = &bytes[footer_offset as usize..];
    let version = be32(footer, 4);
    let header_size = be32(footer, 8);
    out.push_str("container: UDIF (koly)\n");
    out.push_str(&format!("footer offset: {footer_offset}\n"));
    out.push_str(&format!(
        "footer: version {version}; header size {header_size} bytes; flags {:#010x}\n",
        be32(footer, 12)
    ));
    out.push_str(&format!(
        "running data fork offset: {}\n",
        be64(footer, 16)
    ));
    if version != 4 {
        note(
            limitations,
            format!("the UDIF footer carries version {version}; only version 4 footers are read"),
        );
    }
    if header_size != FOOTER_SIZE as u32 {
        note(
            limitations,
            format!(
                "the UDIF footer declares a header size of {header_size}; \
                 only 512-byte footers are read"
            ),
        );
    }

    let range = |at: usize| -> (u64, u64, bool) {
        let offset = be64(footer, at);
        let length = be64(footer, at + 8);
        let in_bounds = offset
            .checked_add(length)
            .is_some_and(|end| end <= footer_offset);
        (offset, length, in_bounds)
    };
    let (data_offset, data_length, data_bounds) = range(24);
    let (resource_offset, resource_length, resource_bounds) = range(40);
    let (xml_offset, xml_length, xml_bounds) = range(216);
    out.push_str(&format!(
        "data fork: offset {data_offset}; length {data_length} bytes{}\n",
        if data_bounds { "" } else { " (extends past the footer)" }
    ));
    out.push_str(&format!(
        "resource fork: offset {resource_offset}; length {resource_length} bytes{}\n",
        if resource_bounds { "" } else { " (extends past the footer)" }
    ));
    out.push_str(&format!(
        "XML block map: offset {xml_offset}; length {xml_length} bytes{}\n",
        if xml_bounds { "" } else { " (extends past the footer)" }
    ));
    if !data_bounds || !resource_bounds || !xml_bounds {
        note(
            limitations,
            "a declared UDIF range extends outside the file data preceding the footer"
                .into(),
        );
    }

    let segment_number = be32(footer, 56);
    let segment_count = be32(footer, 60);
    let segment_id = &footer[64..80];
    out.push_str(&format!(
        "segments: {segment_number} of {segment_count}; segment id: {}\n",
        if segment_id.iter().all(|byte| *byte == 0) {
            "(none)".to_string()
        } else {
            hex_bytes(segment_id)
        }
    ));
    if segment_count > 1 {
        note(
            limitations,
            "the footer describes one segment of a multi-segment UDIF image".into(),
        );
    }

    out.push_str(&format!(
        "data fork checksum: type {}; {} bits\n",
        be32(footer, 80),
        be32(footer, 84)
    ));
    out.push_str(&format!(
        "master checksum: type {}; {} bits\n",
        be32(footer, 352),
        be32(footer, 356)
    ));
    out.push_str(&format!(
        "image variant: {}; sector count: {}\n",
        be32(footer, 488),
        be64(footer, 492)
    ));

    note(
        limitations,
        "the block map is summarized, not materialized; a volume inside the \
         image is not inspected here (inspect_apple_hfs reads a materialized \
         volume)"
            .into(),
    );

    if version != 4 || header_size != FOOTER_SIZE as u32 {
        return Ok(());
    }
    if !xml_bounds {
        note(
            limitations,
            "the XML block map range extends past the footer; it was not read".into(),
        );
        return Ok(());
    }
    if xml_length == 0 {
        note(
            limitations,
            "the footer declares no XML property list".into(),
        );
        return Ok(());
    }
    if xml_length > MAX_XML_BYTES {
        note(
            limitations,
            format!(
                "the XML block map ({xml_length} bytes) exceeds the {MAX_XML_BYTES}-byte \
                 inspection limit; it was not read"
            ),
        );
        return Ok(());
    }
    let xml = &bytes[xml_offset as usize..(xml_offset + xml_length) as usize];
    if xml.starts_with(b"bplist") || xml.starts_with(&[0xfe, 0xff]) || xml.starts_with(&[0xff, 0xfe])
    {
        note(
            limitations,
            "the UDIF property list uses a binary or UTF-16 encoding; \
             only text plists are read"
                .into(),
        );
        return Ok(());
    }
    let parsed = match crate::plist::parse_plist(xml) {
        Ok(parsed) => parsed,
        Err(error) => {
            note(
                limitations,
                format!("the block-map property list was not read: {error}"),
            );
            return Ok(());
        }
    };
    for item in parsed.limitations {
        note(limitations, item);
    }
    let Some((label, maps)) = find_blkx(&parsed.value) else {
        note(
            limitations,
            "the block-map property list carries no blkx array".into(),
        );
        return Ok(());
    };
    if label == "blkx" {
        out.push_str("block map:\n");
    } else {
        out.push_str(&format!("block map (under {label}):\n"));
    }
    out.push_str(&format!("  blkx maps: {}\n", maps.len()));
    if maps.len() > MAX_DMG_MAPS {
        note(
            limitations,
            format!(
                "the blkx array holds {} maps; only the first {MAX_DMG_MAPS} are summarized",
                maps.len()
            ),
        );
    }
    let mut runs_budget = MAX_DMG_RUNS;
    for (index, map) in maps.iter().take(MAX_DMG_MAPS).enumerate() {
        // The entry's block-map payload travels under a `data` key (current
        // hdiutil output) or a capitalised `Data` key (the oldest UDIF
        // shape, as zword's design reference reads it).
        let payload = match map.get("data") {
            Ok(data) => Some(data),
            Err(_) => map.get("Data").ok(),
        };
        let Some(data) = payload else {
            note(
                limitations,
                format!("blkx entry {index} carries no data field"),
            );
            continue;
        };
        let base64 = match data.get("base64") {
            Ok(Json::Str(text)) => text.clone(),
            Ok(other) => {
                note(
                    limitations,
                    format!("blkx entry {index} carries a non-text base64 field ({})",
                        json_kind_name(other)),
                );
                continue;
            }
            Err(_) => {
                note(
                    limitations,
                    format!("blkx entry {index} carries no base64 field"),
                );
                continue;
            }
        };
        let data = match base64_decode(&base64) {
            Ok(data) => data,
            Err(error) => {
                note(limitations, format!("blkx entry {index}: {error}"));
                continue;
            }
        };
        match parse_blkx_entry(&data, &mut runs_budget) {
            Ok(summary) => {
                out.push_str(&summary_line(index, &summary));
                out.push('\n');
                if summary.truncated {
                    note(
                        limitations,
                        format!(
                            "blkx entry {index} declares {} runs but the scan budget \
                             covered {}",
                            summary.declared_runs, summary.runs_scanned
                        ),
                    );
                }
            }
            Err(error) => note(limitations, format!("blkx entry {index}: {error}")),
        }
    }
    if runs_budget == 0 {
        note(
            limitations,
            format!("the run scan stopped after {MAX_DMG_RUNS} runs"),
        );
    }
    Ok(())
}

fn json_kind_name(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "boolean",
        Json::Num(_) => "number",
        Json::Str(_) => "text",
        Json::Arr(_) => "array",
        Json::Obj(_) => "object",
    }
}

pub(super) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let max_file_bytes =
        bounded_u64(args, "max_file_bytes", MAX_INPUT_BYTES, 4096, MAX_FILE_BYTES)?;

    let (bytes, len, digest) = super::apple_img4::read_source(&path, max_file_bytes)?;
    note_account(ReadAccount {
        length: len,
        digest: digest.clone(),
        examined: len,
        complete: true,
        limitations: Vec::new(),
    });

    let mut limitations: Vec<String> = Vec::new();
    let mut out = String::new();
    out.push_str("Apple DMG inspection\n");
    out.push_str(&format!("source: {}\n", path.display()));
    out.push_str(&format!("source length: {len} bytes\n"));
    out.push_str(&format!("source sha256: {digest}\n"));

    if len >= FOOTER_SIZE as u64 && &bytes[len as usize - FOOTER_SIZE..][..4] == b"koly" {
        udif_branch(&mut out, &bytes, len, &mut limitations)?;
    } else if bytes.starts_with(b"encrcdsa") {
        out.push_str("container: encrypted (encrcdsa)\n");
        note(
            &mut limitations,
            "the DMG payload stays encrypted; the key search and decryption \
             are not performed here"
                .into(),
        );
    } else if let Ok(summary) = super::apple_img4::describe_container(&bytes) {
        out.push_str(&format!(
            "container: {} (IMG4/IM4P DER)\n",
            summary.kind.to_uppercase()
        ));
        out.push_str(&format!(
            "component type: {}\n",
            if summary.component_type.is_empty() {
                "(none)"
            } else {
                &summary.component_type
            }
        ));
        out.push_str(&format!(
            "payload description: {}\n",
            summary.description.as_deref().unwrap_or("(none)")
        ));
        out.push_str(&format!("payload: {} bytes\n", summary.payload_length));
        out.push_str(&format!(
            "encryption: {}\n",
            if summary.encrypted {
                "a keybag component is present"
            } else {
                "plaintext"
            }
        ));
        note(
            &mut limitations,
            "the container is read in full by inspect_apple_img4; \
             this tool identifies carriers only"
                .into(),
        );
    } else if let Ok(volume) = super::apple_hfs::probe_volume(&bytes, None) {
        if volume.offset == 0 {
            out.push_str("container: HFS+ volume (the volume starts the file)\n");
        } else {
            out.push_str(&format!(
                "container: HFS+ volume behind a {}-byte prefix\n",
                volume.offset
            ));
            out.push_str(&format!("prefix head: {}\n", hex_head(&bytes, 32)));
        }
        out.push_str(&format!(
            "volume header: signature {}; version {}; block size {} bytes; \
             total blocks {}; free blocks {}; files {}; folders {}\n",
            volume.signature,
            volume.version,
            volume.block_size,
            volume.total_blocks,
            volume.free_blocks,
            volume.file_count,
            volume.folder_count
        ));
        note(
            &mut limitations,
            "inspect_apple_hfs reads the volume; this tool identifies carriers only"
                .into(),
        );
    } else {
        return Err(
            "the file is not a UDIF image, an encrypted DMG, an IMG4/IM4P \
             container, or a file carrying an HFS+ volume"
                .into(),
        );
    }

    if !limitations.is_empty() {
        out.push_str("limitations:\n");
        for item in &limitations {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    Ok(out)
}