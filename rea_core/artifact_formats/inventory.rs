use super::*;
use crate::Json::{Arr, Bool, Null, Obj};
use std::collections::{HashMap, HashSet, VecDeque};

const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024 * 1024usize;

#[derive(Clone)]
struct FileOccurrence {
    id: String,
    path: String,
    bytes: Vec<u8>,
    parent_id: String,
    parent_artifact: String,
    content_unavailable: Option<ContentUnavailable>,
}

#[derive(Clone)]
struct ContentUnavailable {
    cause: Json,
    limitation: String,
}

struct InventoryGraph {
    root_sha: String,
    root_format: String,
    root_artifact: String,
    manifest: Json,
    coverage: Json,
    limitations: Vec<String>,
    normalized: Json,
    files: Vec<FileOccurrence>,
    extractable: bool,
}

struct ContainerRead {
    members: Vec<ContainerMember>,
    coverage: &'static str,
    limitations: Vec<String>,
}

#[derive(Clone)]
struct ContainerMember {
    path: String,
    source_path: Option<String>,
    bytes: Vec<u8>,
    kind: &'static str,
    declared_size: Option<u64>,
    compressed_size: Option<u64>,
    encrypted: bool,
    executable: bool,
    external_attributes: u32,
    limitations: Vec<String>,
    parent_path: Option<String>,
    declared_sha256: Option<String>,
    unpacked: bool,
    block_integrity: bool,
    from_asar: bool,
    format_metadata: Option<Json>,
    content_unavailable: Option<ContentUnavailable>,
}

impl ContainerMember {
    fn file(path: String, bytes: Vec<u8>) -> Self {
        let declared_size = Some(bytes.len() as u64);
        Self { path, source_path: None, bytes, kind: "file", declared_size, compressed_size: None, encrypted: false, executable: false, external_attributes: 0, limitations: Vec::new(), parent_path: None, declared_sha256: None, unpacked: false, block_integrity: false, from_asar: false, format_metadata: None, content_unavailable: None }
    }

    fn unavailable_file(
        path: String,
        declared_size: Option<u64>,
        format_metadata: Json,
        cause: Json,
        limitation: String,
    ) -> Self {
        Self {
            path,
            source_path: None,
            bytes: Vec::new(),
            kind: "file",
            declared_size,
            compressed_size: None,
            encrypted: false,
            executable: false,
            external_attributes: 0,
            limitations: Vec::new(),
            parent_path: None,
            declared_sha256: None,
            unpacked: false,
            block_integrity: false,
            from_asar: false,
            format_metadata: Some(format_metadata),
            content_unavailable: Some(ContentUnavailable { cause, limitation }),
        }
    }

    fn directory(path: String, parent_path: Option<String>) -> Self {
        Self { path, source_path: None, bytes: Vec::new(), kind: "directory", declared_size: None, compressed_size: None, encrypted: false, executable: false, external_attributes: 0, limitations: Vec::new(), parent_path, declared_sha256: None, unpacked: false, block_integrity: false, from_asar: false, format_metadata: None, content_unavailable: None }
    }

    fn symlink(path: String, parent_path: Option<String>) -> Self {
        Self { path, source_path: None, bytes: Vec::new(), kind: "symlink", declared_size: None, compressed_size: None, encrypted: false, executable: false, external_attributes: 0, limitations: Vec::new(), parent_path, declared_sha256: None, unpacked: false, block_integrity: false, from_asar: false, format_metadata: None, content_unavailable: None }
    }
}

struct IntegrityMismatch {
    occurrence_id: String,
    parent_occurrence_id: String,
    path: String,
    declared_sha256: String,
    observed_sha256: String,
    unpacked: bool,
}

#[derive(Default)]
struct ZipCoverage {
    ranges: Vec<(usize, usize)>,
}

fn read_le16(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?)))
}

fn read_le32(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

fn native_uint(bytes: &[u8], at: usize, width: usize, little: bool) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(width)?)?;
    match (width, little) {
        (2, true) => Some(u16::from_le_bytes(raw.try_into().ok()?) as u64),
        (2, false) => Some(u16::from_be_bytes(raw.try_into().ok()?) as u64),
        (4, true) => Some(u32::from_le_bytes(raw.try_into().ok()?) as u64),
        (4, false) => Some(u32::from_be_bytes(raw.try_into().ok()?) as u64),
        (8, true) => Some(u64::from_le_bytes(raw.try_into().ok()?)),
        (8, false) => Some(u64::from_be_bytes(raw.try_into().ok()?)),
        _ => None,
    }
}

pub(super) fn native_image_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"MZ") { Some("pe") }
    else if bytes.starts_with(b"\x7fELF") { Some("elf") }
    else if matches!(bytes.get(..4),
        Some([0xcf, 0xfa, 0xed, 0xfe]) | Some([0xfe, 0xed, 0xfa, 0xcf])
        | Some([0xce, 0xfa, 0xed, 0xfe]) | Some([0xfe, 0xed, 0xfa, 0xce])) { Some("mach-o") }
    else if matches!(bytes.get(..4),
        Some([0xca, 0xfe, 0xba, 0xbe]) | Some([0xca, 0xfe, 0xba, 0xbf])
        | Some([0xbe, 0xba, 0xfe, 0xca]) | Some([0xbf, 0xba, 0xfe, 0xca])) { Some("mach-o-universal") }
    else { None }
}

pub(super) fn is_native_image(bytes: &[u8]) -> bool {
    native_image_kind(bytes).is_some()
}

/// Return file-backed native sections and data-bearing load/note ranges. These
/// ranges constrain standalone-runtime discovery to locations described by the
/// carrier instead of accepting an arbitrary byte pattern in unrelated data.
pub(super) fn native_data_ranges(bytes: &[u8]) -> Vec<(usize, usize, String)> {
    let mut ranges = Vec::<(usize, usize, String)>::new();
    let mut add = |offset: usize, size: usize, label: String| {
        if size == 0 { return; }
        if let Some(end) = offset.checked_add(size).filter(|end| *end <= bytes.len()) {
            ranges.push((offset, end, label));
        }
    };
    if bytes.starts_with(b"MZ") {
        if let Some(pe) = read_le32(bytes, 0x3c) {
            if bytes.get(pe..pe.saturating_add(4)) == Some(b"PE\0\0") {
                let section_count = read_le16(bytes, pe + 6).unwrap_or(0);
                let optional_size = read_le16(bytes, pe + 20).unwrap_or(0);
                if section_count <= 4096 {
                    let table = pe.saturating_add(24).saturating_add(optional_size);
                    let mut overlay = table;
                    for index in 0..section_count {
                        let at = table.saturating_add(index.saturating_mul(40));
                        let Some(header) = bytes.get(at..at.saturating_add(40)) else { break };
                        let name_end = header[..8].iter().position(|byte| *byte == 0).unwrap_or(8);
                        let name = String::from_utf8_lossy(&header[..name_end]).into_owned();
                        let raw_size = read_le32(header, 16).unwrap_or(0);
                        let raw_at = read_le32(header, 20).unwrap_or(0);
                        if let Some(end) = raw_at.checked_add(raw_size) { overlay = overlay.max(end); }
                        add(raw_at, raw_size, format!("pe-section:{name}"));
                    }
                    if overlay < bytes.len() { add(overlay, bytes.len() - overlay, "pe-overlay".into()); }
                }
            }
        }
    } else if bytes.starts_with(b"\x7fELF") && bytes.len() >= 52 {
        let class = bytes[4];
        let little = match bytes[5] { 1 => true, 2 => false, _ => return Vec::new() };
        if matches!(class, 1 | 2) {
            let (phoff_at, shoff_at, phentsize_at, phnum_at, shentsize_at, shnum_at, shstr_at, word) = if class == 2 {
                (32, 40, 54, 56, 58, 60, 62, 8usize)
            } else { (28, 32, 42, 44, 46, 48, 50, 4usize) };
            let phoff = usize::try_from(native_uint(bytes, phoff_at, word, little).unwrap_or(0)).unwrap_or(usize::MAX);
            let shoff = usize::try_from(native_uint(bytes, shoff_at, word, little).unwrap_or(0)).unwrap_or(usize::MAX);
            let phentsize = native_uint(bytes, phentsize_at, 2, little).unwrap_or(0) as usize;
            let phnum = native_uint(bytes, phnum_at, 2, little).unwrap_or(0) as usize;
            let shentsize = native_uint(bytes, shentsize_at, 2, little).unwrap_or(0) as usize;
            let shnum = native_uint(bytes, shnum_at, 2, little).unwrap_or(0) as usize;
            let shstr = native_uint(bytes, shstr_at, 2, little).unwrap_or(u64::MAX) as usize;
            if phnum <= 65_536 && phentsize >= if class == 2 { 56 } else { 32 } {
                for index in 0..phnum {
                    let at = phoff.saturating_add(index.saturating_mul(phentsize));
                    let kind = native_uint(bytes, at, 4, little).unwrap_or(u64::MAX);
                    if class == 2 {
                        if matches!(kind, 1 | 4) {
                            let offset = usize::try_from(native_uint(bytes, at + 8, 8, little).unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
                            let size = usize::try_from(native_uint(bytes, at + 32, 8, little).unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
                            add(offset, size, if kind == 4 { "elf-pt-note" } else { "elf-pt-load" }.into());
                        }
                    } else if matches!(kind, 1 | 4) {
                        let offset = native_uint(bytes, at + 4, 4, little).unwrap_or(u64::MAX) as usize;
                        let size = native_uint(bytes, at + 16, 4, little).unwrap_or(u64::MAX) as usize;
                        add(offset, size, if kind == 4 { "elf-pt-note" } else { "elf-pt-load" }.into());
                    }
                }
            }
            if shnum <= 65_536 && shentsize >= if class == 2 { 64 } else { 40 } {
                let table_end = shoff.checked_add(shentsize.saturating_mul(shnum));
                if table_end.is_some_and(|end| end <= bytes.len()) {
                    let strings = if shstr < shnum {
                        let at = shoff + shstr * shentsize;
                        let (offset_at, size_at, width) = if class == 2 { (at + 24, at + 32, 8) } else { (at + 16, at + 20, 4) };
                        let offset = native_uint(bytes, offset_at, width, little).unwrap_or(u64::MAX) as usize;
                        let size = native_uint(bytes, size_at, width, little).unwrap_or(u64::MAX) as usize;
                        offset.checked_add(size).filter(|end| *end <= bytes.len()).and_then(|end| bytes.get(offset..end))
                    } else { None };
                    for index in 0..shnum {
                        let at = shoff + index * shentsize;
                        let section_type = native_uint(bytes, at + 4, 4, little).unwrap_or(u64::MAX);
                        if section_type == 8 { continue; }
                        let (offset_at, size_at, width) = if class == 2 { (at + 24, at + 32, 8) } else { (at + 16, at + 20, 4) };
                        let offset = usize::try_from(native_uint(bytes, offset_at, width, little).unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
                        let size = usize::try_from(native_uint(bytes, size_at, width, little).unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
                        let name_at = native_uint(bytes, at, 4, little).unwrap_or(u64::MAX) as usize;
                        let name = strings.and_then(|strings| strings.get(name_at..)).and_then(|tail| tail.iter().position(|byte| *byte == 0).and_then(|end| std::str::from_utf8(&tail[..end]).ok())).unwrap_or("section");
                        add(offset, size, format!("elf-section:{name}"));
                    }
                }
            }
        }
    } else {
        let (is64, little) = match bytes.get(..4) {
            Some([0xcf, 0xfa, 0xed, 0xfe]) => (true, true),
            Some([0xfe, 0xed, 0xfa, 0xcf]) => (true, false),
            Some([0xce, 0xfa, 0xed, 0xfe]) => (false, true),
            Some([0xfe, 0xed, 0xfa, 0xce]) => (false, false),
            Some([0xca, 0xfe, 0xba, 0xbe]) | Some([0xca, 0xfe, 0xba, 0xbf])
            | Some([0xbe, 0xba, 0xfe, 0xca]) | Some([0xbf, 0xba, 0xfe, 0xca]) => {
                let fat64 = bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbf]) || bytes.starts_with(&[0xbf, 0xba, 0xfe, 0xca]);
                let fat_little = bytes.starts_with(&[0xbe, 0xba, 0xfe, 0xca]) || bytes.starts_with(&[0xbf, 0xba, 0xfe, 0xca]);
                let width = if fat64 { 32usize } else { 20usize };
                let count = native_uint(bytes, 4, 4, fat_little).unwrap_or(0) as usize;
                if count <= 4096 {
                    for index in 0..count {
                        let at = 8usize.saturating_add(index.saturating_mul(width));
                        let offset_at = at + 8;
                        let size_at = at + if fat64 { 16 } else { 12 };
                        let offset = native_uint(bytes, offset_at, if fat64 { 8 } else { 4 }, fat_little).unwrap_or(u64::MAX) as usize;
                        let size = native_uint(bytes, size_at, if fat64 { 8 } else { 4 }, fat_little).unwrap_or(u64::MAX) as usize;
                        add(offset, size, format!("mach-o-fat-slice:{index}"));
                    }
                }
                drop(add);
                ranges.sort_by_key(|range| (range.0, range.1));
                ranges.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1);
                return ranges;
            }
            _ => return Vec::new(),
        };
        let command_count = native_uint(bytes, 16, 4, little).unwrap_or(0) as usize;
        let command_bytes = native_uint(bytes, 20, 4, little).unwrap_or(0) as usize;
        let header_size: usize = if is64 { 32 } else { 28 };
        let Some(commands_end) = header_size.checked_add(command_bytes).filter(|end| *end <= bytes.len()) else { return Vec::new() };
        if command_count > 65_536 { return Vec::new(); }
        let mut cursor = header_size;
        for _ in 0..command_count {
            let Some(command) = native_uint(bytes, cursor, 4, little) else { break };
            let Some(size) = native_uint(bytes, cursor + 4, 4, little).map(|value| value as usize) else { break };
            if size < 8 || cursor.checked_add(size).is_none_or(|end| end > commands_end) { break; }
            if command == if is64 { 0x19 } else { 1 } {
                let segment_name = bytes.get(cursor + 8..cursor + 24).map(|raw| String::from_utf8_lossy(&raw[..raw.iter().position(|b| *b == 0).unwrap_or(raw.len())]).into_owned()).unwrap_or_default();
                let (fileoff_at, filesize_at, nsects_at, section_at, section_size) = if is64 { (cursor + 40, cursor + 48, cursor + 64, cursor + 72, 80usize) } else { (cursor + 32, cursor + 36, cursor + 48, cursor + 56, 68usize) };
                let fileoff = native_uint(bytes, fileoff_at, if is64 { 8 } else { 4 }, little).unwrap_or(u64::MAX) as usize;
                let filesize = native_uint(bytes, filesize_at, if is64 { 8 } else { 4 }, little).unwrap_or(u64::MAX) as usize;
                add(fileoff, filesize, format!("mach-o-segment:{segment_name}"));
                let nsects = native_uint(bytes, nsects_at, 4, little).unwrap_or(0) as usize;
                if nsects <= 65_536 {
                    for index in 0..nsects {
                        let at = section_at.saturating_add(index.saturating_mul(section_size));
                        let Some(section) = bytes.get(at..at.saturating_add(section_size)).filter(|_| at + section_size <= cursor + size) else { break };
                        let section_name = String::from_utf8_lossy(&section[..section[..16].iter().position(|b| *b == 0).unwrap_or(16)]).into_owned();
                        let offset_at = if is64 { at + 48 } else { at + 40 };
                        let len = if is64 { native_uint(bytes, at + 40, 8, little).unwrap_or(u64::MAX) as usize } else { native_uint(bytes, at + 36, 4, little).unwrap_or(u64::MAX) as usize };
                        let offset = native_uint(bytes, offset_at, 4, little).unwrap_or(u64::MAX) as usize;
                        add(offset, len, format!("mach-o-section:{segment_name},{section_name}"));
                    }
                }
            }
            cursor += size;
        }
    }
    drop(add);
    ranges.sort_by_key(|range| (range.0, range.1));
    ranges.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1);
    ranges
}

fn zip_unaccounted_ranges(bytes: &[u8]) -> ZipCoverage {
    let mut report = ZipCoverage::default();
    if bytes.len() < 22 { return report; }
    let search_start = bytes.len().saturating_sub(65_557);
    let Some(eocd) = (search_start..=bytes.len() - 22).rev()
        .find(|at| bytes.get(*at..at.saturating_add(4)) == Some(b"PK\x05\x06")) else { return report };
    let (Some(comment), Some(entries), Some(directory_size), Some(directory_offset)) = (
        read_le16(bytes, eocd + 20), read_le16(bytes, eocd + 10), read_le32(bytes, eocd + 12), read_le32(bytes, eocd + 16),
    ) else { return report };
    let Some(eocd_end) = eocd.checked_add(22).and_then(|value| value.checked_add(comment)) else { return report };
    let Some(directory_end) = directory_offset.checked_add(directory_size) else { return report };
    if eocd_end > bytes.len() || directory_end > eocd || directory_offset < 4 || entries > 262_144 { return report; }
    let mut directory_cursor = directory_offset;
    let mut local_ranges = Vec::new();
    for _ in 0..entries {
        if bytes.get(directory_cursor..directory_cursor.saturating_add(4)) != Some(b"PK\x01\x02") { return ZipCoverage::default(); }
        let (Some(flags), Some(compressed), Some(name_len), Some(extra_len), Some(comment_len), Some(local_offset)) = (
            read_le16(bytes, directory_cursor + 8), read_le32(bytes, directory_cursor + 20),
            read_le16(bytes, directory_cursor + 28), read_le16(bytes, directory_cursor + 30),
            read_le16(bytes, directory_cursor + 32), read_le32(bytes, directory_cursor + 42),
        ) else { return ZipCoverage::default() };
        let Some(next_directory) = directory_cursor.checked_add(46).and_then(|value| value.checked_add(name_len))
            .and_then(|value| value.checked_add(extra_len)).and_then(|value| value.checked_add(comment_len)) else { return ZipCoverage::default() };
        if next_directory > directory_end || bytes.get(local_offset..local_offset.saturating_add(4)) != Some(b"PK\x03\x04") { return ZipCoverage::default(); }
        let (Some(local_name), Some(local_extra)) = (read_le16(bytes, local_offset + 26), read_le16(bytes, local_offset + 28)) else { return ZipCoverage::default() };
        let Some(data_start) = local_offset.checked_add(30).and_then(|value| value.checked_add(local_name)).and_then(|value| value.checked_add(local_extra)) else { return ZipCoverage::default() };
        let Some(data_end) = data_start.checked_add(compressed) else { return ZipCoverage::default() };
        if data_end > directory_offset { return ZipCoverage::default(); }
        let mut local_end = data_end;
        if flags & 8 != 0 {
            if bytes.get(local_end..local_end.saturating_add(4)) == Some(b"PK\x07\x08") { local_end = local_end.saturating_add(16); }
            else { local_end = local_end.saturating_add(12); }
        }
        if local_end > directory_offset { return ZipCoverage::default(); }
        local_ranges.push((local_offset, local_end));
        directory_cursor = next_directory;
    }
    if directory_cursor != directory_end { return ZipCoverage::default(); }
    local_ranges.sort_unstable();
    // Android APK Signing Blocks are bounded by their repeated size and magic
    // immediately before the central directory. They are not archive entries,
    // but the original inventory accounts for that declared region separately.
    if directory_offset >= 24 {
        let footer = directory_offset - 24;
        if bytes.get(footer + 8..footer + 24) == Some(b"APK Sig Block 42") {
            if let Some(block_size) = read_le64(bytes, footer).and_then(|size| usize::try_from(size).ok()) {
                if let Some(total_size) = block_size.checked_add(8) {
                    if let Some(start) = directory_offset.checked_sub(total_size) {
                        let repeated = read_le64(bytes, start).and_then(|size| usize::try_from(size).ok());
                        let prior_end = local_ranges.iter().map(|(_, end)| *end).max().unwrap_or(0);
                        if repeated == Some(block_size) && start >= prior_end && start >= 8 {
                            local_ranges.push((start, directory_offset));
                            local_ranges.sort_unstable();
                        }
                    }
                }
            }
        }
    }
    let mut cursor = 0usize;
    for (start, end) in local_ranges {
        if start > cursor { report.ranges.push((cursor, start - cursor)); }
        cursor = cursor.max(end);
    }
    if cursor < directory_offset { report.ranges.push((cursor, directory_offset - cursor)); }
    report
}

fn zip_limitations(bytes: &[u8]) -> Vec<String> {
    let gaps = zip_unaccounted_ranges(bytes).ranges;
    let mut out = vec!["ZIP inventory lists central-directory entries only. Non-entry bytes, including leading bytes before the first entry such as a self-extractor stub, an APK Signing Block before the central directory or a ZIP comment after it, are not occurrences.".to_string()];
    if !gaps.is_empty() {
        let gap_bytes = gaps.iter().fold(0usize, |sum, (_, length)| sum.saturating_add(*length));
        out.push(format!("ZIP central directory does not account for {gap_bytes} byte(s) in {} range(s) before it, first at offset {}; local entries it does not list may exist there.", gaps.len(), gaps[0].0));
    }
    out
}

fn zip_compressed_sizes(bytes: &[u8]) -> HashMap<String, VecDeque<usize>> {
    if bytes.len() < 22 { return HashMap::new(); }
    let search_start = bytes.len().saturating_sub(65_557);
    let Some(eocd) = (search_start..=bytes.len() - 22).rev().find(|at| bytes.get(*at..at.saturating_add(4)) == Some(b"PK\x05\x06")) else { return HashMap::new() };
    let (Some(entries), Some(directory_size), Some(directory_offset)) = (read_le16(bytes, eocd + 10), read_le32(bytes, eocd + 12), read_le32(bytes, eocd + 16)) else { return HashMap::new() };
    if entries == u16::MAX as usize || directory_size == u32::MAX as usize || directory_offset == u32::MAX as usize || entries > 262_144 { return HashMap::new(); }
    let Some(directory_end) = directory_offset.checked_add(directory_size).filter(|end| *end <= eocd) else { return HashMap::new() };
    let mut cursor = directory_offset;
    let mut sizes = HashMap::<String, VecDeque<usize>>::new();
    for _ in 0..entries {
        if bytes.get(cursor..cursor.saturating_add(4)) != Some(b"PK\x01\x02") { return HashMap::new(); }
        let (Some(flags), Some(compressed), Some(name_len), Some(extra_len), Some(comment_len)) = (
            read_le16(bytes, cursor + 8), read_le32(bytes, cursor + 20), read_le16(bytes, cursor + 28),
            read_le16(bytes, cursor + 30), read_le16(bytes, cursor + 32),
        ) else { return HashMap::new() };
        let Some(name_start) = cursor.checked_add(46) else { return HashMap::new() };
        let Some(name_end) = name_start.checked_add(name_len).filter(|end| *end <= directory_end) else { return HashMap::new() };
        let raw_name = &bytes[name_start..name_end];
        let name = if flags & 0x800 != 0 { std::str::from_utf8(raw_name).ok() } else { std::str::from_utf8(raw_name).ok() };
        if let Some(name) = name {
            let path = name.strip_suffix('/').unwrap_or(name).to_owned();
            sizes.entry(path).or_default().push_back(compressed);
        }
        let Some(next) = name_end.checked_add(extra_len).and_then(|end| end.checked_add(comment_len)).filter(|end| *end <= directory_end) else { return HashMap::new() };
        cursor = next;
    }
    if cursor != directory_end { return HashMap::new(); }
    sizes
}

fn bind_zip_compressed_sizes(bytes: &[u8], members: &mut [ContainerMember]) -> Result<(), String> {
    let mut sizes = zip_compressed_sizes(bytes);
    if sizes.is_empty() || members.iter().any(|member| member.source_path.is_some()) {
        return Ok(());
    }
    let mut counts = HashMap::<&str, usize>::new();
    for member in members.iter() {
        *counts.entry(member.path.as_str()).or_default() += 1;
    }
    let listed = sizes.values().map(VecDeque::len).sum::<usize>();
    if listed != members.len() || counts.iter().any(|(path, count)| sizes.get(*path).map(VecDeque::len) != Some(*count)) {
        return Ok(());
    }
    for member in members.iter_mut() {
        let Some(size) = sizes.get_mut(&member.path).and_then(VecDeque::pop_front) else { continue };
        if member.kind == "directory" || size == u32::MAX as usize {
            continue;
        }
        let reported = size as u64;
        match member.compressed_size {
            Some(existing) if existing == reported => {}
            Some(_) => return Err(format!("ZIP compressed size for {} disagrees with the central directory", member.path)),
            None => member.compressed_size = Some(reported),
        }
    }
    Ok(())
}

fn input_parameters(args: &Json, path: &str, omit: &[&str]) -> Json {
    let mut fields = match args {
        Obj(fields) => fields.iter()
            .filter(|(key, _)| key.as_str() != "path" && !omit.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<std::collections::BTreeMap<_, _>>(),
        _ => std::collections::BTreeMap::new(),
    };
    fields.insert("input_path".to_string(), super::text(path));
    Obj(fields.into())
}

fn canonical_digest(value: &Json) -> String {
    super::sha256(super::canonical_string(value).as_bytes())
}

fn identity(prefix: &str, value: &Json) -> String {
    format!("{prefix}{}", canonical_digest(value))
}

fn inspection_probe(operation: &str, rationale: &str, authority: &str) -> Json {
    super::object(vec![
        ("operation", super::text(operation)),
        ("rationale", super::text(rationale)),
        ("authority", super::text(authority)),
    ])
}

fn inspection_probes(inventory: &Json) -> Result<Vec<Json>, String> {
    let manifest = inventory.get("manifest")?;
    let format = manifest.get("root_format")?.text()?;
    let occurrences = inventory.get("occurrences")?.array()?;
    let probes = match format {
        "node-sea" => {
            let source_main = occurrences.iter().any(|occurrence| {
                let metadata = occurrence.get("format_metadata").ok();
                let kind = metadata.and_then(|value| value.get("kind").ok()).and_then(|value| value.text().ok());
                let role = metadata.and_then(|value| value.get("role").ok()).and_then(|value| value.text().ok());
                let path = occurrence.get("logical_path").ok().and_then(|value| value.text().ok()).unwrap_or("").to_ascii_lowercase();
                kind == Some("node-sea-entry") && role == Some("main-script")
                    && [".cjs", ".cts", ".mjs", ".mts", ".js", ".jsx", ".ts", ".tsx"].iter().any(|suffix| path.ends_with(suffix))
            });
            if source_main {
                vec![inspection_probe(
                    "analyze_javascript_application",
                    "Extract the SEA main script with extract_artifact, then analyze the extracted JavaScript application.",
                    "ast-static-analysis",
                )]
            } else { Vec::new() }
        }
        "fit" => {
            let images: Vec<(&Json, &Json)> = occurrences.iter().filter_map(|occurrence| {
                let metadata = occurrence.get("format_metadata").ok()?;
                let kind = metadata.get("kind").ok()?.text().ok()?;
                let compression = metadata.get("compression").ok()?.text().ok();
                let cipher_present = matches!(metadata.get("cipher_present"), Ok(Json::Bool(true)));
                (kind == "fit-image" && compression == Some("none") && !cipher_present)
                    .then_some((occurrence, metadata))
            }).collect();
            let device_tree = images.iter().any(|(_, image)| {
                image.get("type").ok().and_then(|value| value.text().ok()) == Some("flat_dt")
            });
            let mut probes = Vec::new();
            if device_tree {
                probes.push(inspection_probe(
                    "inspect_devicetree",
                    "Extract images with extract_artifact, then inspect uncompressed, unciphered flat_dt images with inspect_devicetree.",
                    "artifact-bytes",
                ));
            }
            let raw_probe = images.iter().find_map(|(occurrence, image)| {
                let size = match occurrence.get("declared_size").ok()? {
                    Num(value) => value.parse::<usize>().ok()?,
                    _ => return None,
                };
                if size == 0 { return None; }
                let load = image.get("load").ok()?.text().ok()?;
                let entry = image.get("entry").ok()?;
                if !matches!(entry, Null)
                    && entry.text().ok().is_none_or(|value| value != load)
                { return None; }
                if image.get("unreadable_fields").ok()?.array().ok()?.iter().any(|value| value.text().ok() == Some("entry")) {
                    return None;
                }
                let architecture = image.get("arch").ok()?.text().ok()?;
                let entry_point = fit_raw_binary_entry(architecture, load, size)?;
                let logical_path = occurrence.get("logical_path").ok()?.text().ok()?;
                Some((logical_path.to_string(), architecture.to_string(), entry_point))
            });
            if let Some((logical_path, architecture, entry_point)) = raw_probe {
                let path = super::text(&logical_path).string();
                probes.push(inspection_probe(
                    "open_binary",
                    &format!("Extract {path} with extract_artifact, then open those uncompressed, unciphered bytes with format raw-binary, architecture {architecture} and entry_point {entry_point}. This maps offset 0 and seeds analysis at that address; the declared entry is absent or equal to load."),
                    "native-analysis-provider",
                ));
            }
            probes
        }
        "intel-hex" | "srec" | "uf2" | "dfuse" => {
            let has_region = occurrences.iter().any(|occurrence| {
                let kind = occurrence.get("format_metadata").ok()
                    .and_then(|metadata| metadata.get("kind").ok())
                    .and_then(|value| value.text().ok());
                matches!(kind, Some("hex-record-region" | "uf2-region" | "dfuse-element"))
            });
            if has_region {
                vec![inspection_probe(
                    "open_binary",
                    "Extract regions with extract_artifact, then open one with format raw-binary, a caller-chosen architecture, and entry_point set to the region start address (raw-binary maps file offset 0 at entry_point).",
                    "native-analysis-provider",
                )]
            } else { Vec::new() }
        }
        "bun-standalone" => vec![inspection_probe(
            "extract_artifact",
            "Extract the stored module regions into a fresh owned directory, then inspect compatible source separately. Bytecode and source-map regions remain stored evidence; they are not decoded or executed.",
            "artifact-bytes",
        )],
        "deno-standalone" => vec![inspection_probe(
            "extract_artifact",
            "Extract the stored virtual files into a fresh owned directory, then inspect compatible source separately. Environment-file values and CA certificate bytes remain in local Evidence with their counts and byte lengths, the npm snapshot stays undecoded, and the executable stays unrun.",
            "artifact-bytes",
        )],
        "dotnet-bundle" => vec![inspection_probe(
            "extract_artifact",
            "Extract members into a fresh owned directory, then inspect candidate files separately; bundle declarations do not establish their format.",
            "artifact-bytes",
        )],
        "asar" | "javascript-bundle" => vec![inspection_probe(
            "analyze_javascript_application",
            "Recover bounded JavaScript modules, source maps, Electron boundaries, and application relationships.",
            "ast-static-analysis",
        )],
        "pe" => vec![
            inspection_probe("inspect_managed_artifact", "Check execution-free CLI metadata before choosing a deep native provider.", "managed-static-analysis"),
            inspection_probe("open_binary", "Open as native code only when managed inspection reports a native or mixed boundary.", "native-analysis-provider"),
        ],
        recognized if recognized == super::rsrc_container::SUBJECT_FORMAT => vec![inspection_probe(
            "inspect_labview_artifact",
            "Inventory the RSRC container, recorded version, and block sections without running the file.",
            "artifact-bytes",
        )],
        "mach-o" | "mach-o-universal" | "elf" => vec![inspection_probe(
            "open_binary", "Bind one deep native provider before function-level analysis.", "native-analysis-provider",
        )],
        "plist" => vec![inspection_probe(
            "inspect_plist", "Parse property-list values without executing the artifact.", "artifact-bytes",
        )],
        _ => Vec::new(),
    };
    Ok(probes)
}

fn fit_raw_binary_entry(architecture: &str, load: &str, file_bytes: usize) -> Option<String> {
    if !matches!(architecture, "x86" | "x86_64" | "arm" | "arm64" | "6502" | "m68k")
        || !load.starts_with("0x") || load.len() < 3 || load.len() > 18
    { return None; }
    let address = u64::from_str_radix(&load[2..], 16).ok()?;
    if (matches!(architecture, "arm" | "arm64") && address % 4 != 0)
        || (architecture == "m68k" && address % 2 != 0)
    { return None; }
    let maximum = match architecture {
        "6502" => 0xffffu64,
        "x86" | "arm" | "m68k" => 0xffff_ffffu64,
        _ => u64::MAX,
    };
    if address > maximum || file_bytes.saturating_sub(1) as u64 > maximum.saturating_sub(address) {
        return None;
    }
    Some(format!("0x{address:x}"))
}

fn artifact_inspection_envelope(inventory: &Json, inventory_evidence: Json) -> Result<Json, String> {
    let manifest = inventory.get("manifest")?.clone();
    let root_artifact_id = manifest.get("root_artifact_id")?.text()?.to_string();
    let evidence_id = inventory_evidence.get("evidence_id")?.text()?.to_string();
    let root_format = manifest.get("root_format")?.text()?.to_string();

    let observation = |kind: &str, subject: &str, value: Json| {
        let semantic = super::object(vec![
            ("kind", super::text(kind)), ("subject", super::text(subject)),
            ("value", value), ("evidence_id", super::text(&evidence_id)),
        ]);
        let observation_id = identity("aio_", &semantic);
        match semantic {
            Obj(mut fields) => { fields.insert("observation_id".into(), super::text(&observation_id)); Obj(fields) }
            _ => unreachable!(),
        }
    };
    let mut observations = vec![observation("root-manifest", &root_artifact_id, manifest.clone())];
    if let Ok(contradictions) = inventory.get("integrity_contradictions") {
        for contradiction in contradictions.array()? {
            let subject = contradiction.get("contradiction_id")?.text()?.to_string();
            observations.push(observation("integrity", &subject, contradiction.clone()));
        }
    }
    if let Ok(ines) = inventory.get("ines") {
        let header = ines.get("header")?.clone();
        let reconstruction = ines.get("reconstruction")?.clone();
        observations.push(observation("container-header", &root_artifact_id, header));
        observations.push(observation("reconstruction", &root_artifact_id, reconstruction));
    }

    let mut hypotheses = Vec::new();
    let hypothesis_statements: &[&str] = match root_format.as_str() {
        "pe" => &["The PE artifact may contain managed CLI metadata or native code; inventory bytes alone do not distinguish them."],
        "asar" | "javascript-bundle" => &["The artifact may contain a recoverable JavaScript application graph."],
        _ => &[],
    };
    for statement in hypothesis_statements {
        let semantic = super::object(vec![
            ("statement", super::text(statement)), ("confidence", super::text("low")),
            ("basis_evidence_ids", Arr(vec![super::text(&evidence_id)])),
            ("limitation", super::text("Format classification proposes a bounded follow-up; it is not semantic proof.")),
        ]);
        let hypothesis_id = identity("aih_", &semantic);
        let mut fields = match semantic { Obj(fields) => fields, _ => BTreeMap::new().into() };
        fields.insert("hypothesis_id".into(), super::text(&hypothesis_id));
        hypotheses.push(Obj(fields));
    }

    let mut inspection_contradictions = Vec::new();
    if let Ok(values) = inventory.get("integrity_contradictions") {
        for value in values.array()? {
            let logical_path = value.get("logical_path")?.text()?;
            let statement = if logical_path == "." {
                "The container's declared integrity contradicts its observed bytes.".to_string()
            } else {
                format!("Declared integrity for {logical_path} contradicts observed bytes.")
            };
            let occurrence_id = value.get("occurrence_id")?.text()?.to_string();
            let declared = value.get("declared_sha256")?.clone();
            let observed = value.get("observed_sha256")?.clone();
            let semantic = super::object(vec![
                ("statement", super::text(&statement)), ("occurrence_id", super::text(&occurrence_id)),
                ("declared_sha256", declared), ("observed_sha256", observed),
                ("evidence_id", super::text(&evidence_id)),
            ]);
            let contradiction_id = identity("aic_", &semantic);
            let mut fields = match semantic { Obj(fields) => fields, _ => BTreeMap::new().into() };
            fields.insert("contradiction_id".into(), super::text(&contradiction_id));
            inspection_contradictions.push(Obj(fields));
        }
    }

    let next_probes = inspection_probes(inventory)?;
    let mut unexplored_branches = Vec::new();
    for probe in &next_probes {
        let operation = probe.get("operation")?.text()?;
        let semantic = super::object(vec![
            ("reason", super::text("format-specific-analysis-required")),
            ("detail", super::text(&format!("{operation} was not run by provider-neutral artifact inspection."))),
            ("next_probe", probe.clone()), ("evidence_id", super::text(&evidence_id)),
        ]);
        let branch_id = identity("aib_", &semantic);
        let mut fields = match semantic { Obj(fields) => fields, _ => BTreeMap::new().into() };
        fields.insert("branch_id".into(), super::text(&branch_id));
        unexplored_branches.push(Obj(fields));
    }
    if root_format == "unknown" {
        let semantic = super::object(vec![
            ("reason", super::text("unknown-format")),
            ("detail", super::text("Artifact bytes did not match an admitted format classifier.")),
            ("next_probe", Null), ("evidence_id", super::text(&evidence_id)),
        ]);
        let branch_id = identity("aib_", &semantic);
        let mut fields = match semantic { Obj(fields) => fields, _ => BTreeMap::new().into() };
        fields.insert("branch_id".into(), super::text(&branch_id));
        unexplored_branches.push(Obj(fields));
    }

    let omission_count = 0usize;
    let inventory_coverage = inventory.get("coverage")?.get("status")?.text()?;
    let coverage_status = if omission_count > 0 { "truncated" }
        else if inventory_coverage != "complete" { "partial" }
        else { "complete-within-substeps" };
    let coverage = super::object(vec![
        ("status", super::text(coverage_status)), ("substeps_completed", super::integer(1)),
        ("observations_retained", super::integer(observations.len())), ("observations_omitted", super::integer(0)),
        ("hypotheses_retained", super::integer(hypotheses.len())), ("hypotheses_omitted", super::integer(0)),
        ("unexplored_branches_retained", super::integer(unexplored_branches.len())), ("unexplored_branches_omitted", super::integer(0)),
        ("next_probes_retained", super::integer(next_probes.len())), ("next_probes_omitted", super::integer(0)),
    ]);
    let substep_id = identity("ais_", &super::object(vec![
        ("operation", super::text("inventory_artifact")), ("evidence_id", super::text(&evidence_id)),
    ]));
    let substeps = Arr(vec![super::object(vec![
        ("substep_id", super::text(&substep_id)), ("operation", super::text("inventory_artifact")),
        ("status", super::text("completed")), ("evidence_id", super::text(&evidence_id)),
        ("evidence", inventory_evidence),
    ])]);
    let mut limitations = BTreeSet::new();
    if let Ok(values) = inventory.get("limitations") {
        for value in values.array()? { limitations.insert(value.text()?.to_string()); }
    }
    limitations.insert("Inspection derives bounded static hypotheses and next probes; it does not execute the artifact or claim format-specific semantics.".into());
    let limitations = super::strings(limitations.into_iter());
    let semantic = super::object(vec![
        ("subject", super::object(vec![
            ("manifest_id", manifest.get("manifest_id")?.clone()),
            ("root_artifact_id", super::text(&root_artifact_id)),
            ("root_sha256", manifest.get("root_sha256")?.clone()),
            ("root_format", super::text(&root_format)),
        ])),
        ("substeps", substeps), ("observations", Arr(observations)), ("hypotheses", Arr(hypotheses)),
        ("contradictions", Arr(inspection_contradictions)), ("unexplored_branches", Arr(unexplored_branches)),
        ("next_probes", Arr(next_probes)), ("coverage", coverage),
        ("evidence_links", Arr(vec![super::text(&evidence_id)])), ("limitations", limitations),
    ]);
    let inspection_id = identity("ai_", &semantic);
    let mut result = match semantic { Obj(fields) => fields, _ => BTreeMap::new().into() };
    result.insert("inspection_id".into(), super::text(&inspection_id));
    Ok(Obj(result))
}

fn inventory_evidence_parameters(args: &Json) -> Json {
    let policy = args.get("integrity_policy").ok().and_then(|value| value.text().ok()).unwrap_or("fail");
    let mut fields = BTreeMap::new();
    fields.insert("integrity_policy".into(), super::text(policy));
    if let Ok(limits) = args.get("artifact_limits") { fields.insert("artifact_limits".into(), super::with_canonical_numbers(limits)); }
    Obj(fields.into())
}

fn artifact_id(digest: &str) -> String {
    identity("art_", &super::object(vec![("sha256", super::text(digest))]))
}

fn occurrence_id(root: &str, path: &str, kind: &str, duplicate: usize) -> String {
    let value = if path == "." {
        super::object(vec![("root", super::text(root))])
    } else {
        let mut fields = vec![
            ("root_artifact_id", super::text(root)),
            ("logical_path", super::text(path)),
            ("entry_kind", super::text(kind)),
        ];
        if duplicate > 0 { fields.push(("duplicate_ordinal", super::integer(duplicate))); }
        super::object(fields)
    };
    identity("occ_", &value)
}

fn looks_like_hex_records(bytes: &[u8], s_record: bool) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else { return false };
    let mut count = 0usize;
    let mut terminated = false;
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() { continue; }
        if terminated { return false; }
        let record = if s_record {
            let line_bytes = line.as_bytes();
            if line_bytes.len() < 4 || line_bytes[0] != b'S' || !matches!(line_bytes[1], b'0'..=b'9') { return false; }
            let Ok(record) = decode_hex_bytes(&line_bytes[2..]) else { return false };
            if record.is_empty() || usize::from(record[0]) != record.len() - 1 || record.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0xff { return false; }
            let address_bytes = match line_bytes[1] { b'0' | b'1' | b'5' | b'9' => 2, b'2' | b'6' | b'8' => 3, b'3' | b'7' => 4, _ => return false };
            if record.len() < address_bytes + 2 { return false; }
            if matches!(line_bytes[1], b'7' | b'8' | b'9') { terminated = true; }
            record
        } else {
            let line_bytes = line.as_bytes();
            if line_bytes.first() != Some(&b':') { return false; }
            let Ok(record) = decode_hex_bytes(&line_bytes[1..]) else { return false };
            if record.len() < 5 || usize::from(record[0]) != record.len() - 5 || record.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 { return false; }
            let length = record.len() - 5;
            let offset = u16::from_be_bytes([record[1], record[2]]);
            match record[3] {
                0 => (),
                1 if length == 0 && offset == 0 => terminated = true,
                2 | 4 if length == 2 && offset == 0 => (),
                3 | 5 if length == 4 => (),
                _ => return false,
            }
            record
        };
        let _ = record;
        count += 1;
    }
    count > 0 && terminated
}

struct SeaMember {
    path: String,
    bytes: Vec<u8>,
    metadata: Json,
}

struct SeaDecoded {
    metadata: Json,
    members: Vec<SeaMember>,
}

fn sea_take_size(bytes: &[u8], cursor: &mut usize, ceiling: usize) -> Result<usize, String> {
    let raw = read_le64(bytes, *cursor).ok_or("Node SEA blob is truncated at a size field")?;
    *cursor = cursor.checked_add(8).ok_or("Node SEA cursor overflows")?;
    let size = usize::try_from(raw).map_err(|_| "Node SEA size exceeds the host range")?;
    if size > ceiling { return Err(format!("Node SEA declared region {size} exceeds the {ceiling}-byte reader ceiling")); }
    Ok(size)
}

fn sea_take_bytes<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], String> {
    let end = cursor.checked_add(length).ok_or("Node SEA byte range overflows")?;
    let value = bytes.get(*cursor..end).ok_or("Node SEA blob is truncated")?;
    *cursor = end;
    Ok(value)
}

fn sea_string(bytes: &[u8], cursor: &mut usize, ceiling: usize, allow_empty: bool) -> Result<String, String> {
    let length = sea_take_size(bytes, cursor, ceiling)?;
    let value = sea_take_bytes(bytes, cursor, length)?;
    let text = std::str::from_utf8(value).map_err(|_| "Node SEA string is not valid UTF-8")?;
    if !allow_empty && text.is_empty() { return Err("Node SEA code path is empty".into()); }
    Ok(text.to_owned())
}

fn sea_path(raw: &str, fallback: &str) -> String {
    match portable_member_path(raw, "Node SEA") {
        Ok(path) if !path.starts_with("__node_sea__/") && path != "__node_sea__" => path,
        _ => fallback.to_owned(),
    }
}

fn decode_node_sea_at(file: &[u8], start: usize, carrier: &str, native_region: &str) -> Result<SeaDecoded, String> {
    const MAGIC: usize = 0x0143_da20;
    const MAX_REGION: usize = 256 * 1024 * 1024;
    const MAX_ENTRIES: usize = 100_000;
    if read_le32(file, start) != Some(MAGIC) { return Err("Node SEA blob magic is absent".into()); }
    let mut cursor = start.checked_add(4).ok_or("Node SEA blob offset overflows")?;
    let flags = read_le32(file, cursor).ok_or("Node SEA blob is truncated at flags")?;
    cursor += 4;
    if flags & !0x1f != 0 { return Err("Node SEA blob flags contain unknown bits".into()); }
    let extension = *file.get(cursor).ok_or("Node SEA blob is truncated at its argv extension")?;
    cursor += 1;
    let extension_name = match extension { 0 => "none", 1 => "env", 2 => "cli", _ => return Err("Node SEA exec argv extension is unknown".into()) };
    let mut main_code_format = None;
    if file.get(cursor.saturating_add(8)) == Some(&0) {
        let code_format = *file.get(cursor).ok_or("Node SEA blob is truncated at its main code format")?;
        main_code_format = Some(match code_format { 0 => "commonjs", 1 => "module", _ => return Err("Node SEA main code format is unknown".into()) });
        cursor += 1;
    }
    let code_path = sea_string(file, &mut cursor, 1024 * 1024, false)?;
    if code_path.starts_with('\0') { return Err("Node SEA code path begins with NUL".into()); }
    let body_length = sea_take_size(file, &mut cursor, MAX_REGION)?;
    let body = sea_take_bytes(file, &mut cursor, body_length)?.to_vec();
    let use_snapshot = flags & 2 != 0;
    let use_code_cache = flags & 4 != 0;
    let include_assets = flags & 8 != 0;
    let include_exec_argv = flags & 16 != 0;
    let code_cache = if use_code_cache {
        let length = sea_take_size(file, &mut cursor, MAX_REGION)?;
        let offset = cursor;
        let content = sea_take_bytes(file, &mut cursor, length)?.to_vec();
        Some((offset, content))
    } else { None };
    let mut members = Vec::new();
    let mut claimed = HashSet::new();
    let mut push_member = |path: String, source_path: &str, role: &str, content: Vec<u8>| -> Result<(), String> {
        if !claimed.insert(path.to_ascii_lowercase()) { return Err(format!("Node SEA entry path collides: {path}")); }
        let index = members.len();
        let metadata = obj(vec![
            ("kind", string("node-sea-entry")), ("role", string(role)),
            ("source_path", string(source_path)), ("index", number(index)),
        ]);
        members.push(SeaMember { path, bytes: content, metadata });
        Ok(())
    };
    if use_snapshot {
        push_member("__node_sea__/snapshot".into(), "__node_sea__/snapshot", "snapshot", body)?;
    } else {
        let fallback = if main_code_format == Some("module") { "__node_sea__/main.mjs" } else { "__node_sea__/main.cjs" };
        let path = sea_path(&code_path, fallback);
        push_member(path, &code_path, "main-script", body)?;
    }
    if let Some((offset, content)) = code_cache {
        let _ = offset;
        push_member("__node_sea__/code-cache".into(), "__node_sea__/code-cache", "code-cache", content)?;
    }
    if include_assets {
        let count = sea_take_size(file, &mut cursor, MAX_ENTRIES)?;
        let mut names = HashSet::new();
        for index in 0..count {
            let name = sea_string(file, &mut cursor, 1024 * 1024, true)?;
            if !names.insert(name.clone()) { return Err(format!("Node SEA asset name collides: {name}")); }
            let length = sea_take_size(file, &mut cursor, MAX_REGION)?;
            let content = sea_take_bytes(file, &mut cursor, length)?.to_vec();
            let fallback = format!("__node_sea__/assets/{index}");
            let path = sea_path(&name, &fallback);
            push_member(path, &name, "asset", content)?;
        }
    }
    let mut exec_argv = Vec::new();
    if include_exec_argv {
        let count = sea_take_size(file, &mut cursor, MAX_ENTRIES)?;
        for _ in 0..count { exec_argv.push(string(sea_string(file, &mut cursor, 1024 * 1024, true)?)); }
    }
    let blob_length = cursor.checked_sub(start).ok_or("Node SEA blob length underflows")?;
    let mut fuse_matches = HashSet::new();
    const FUSE: &[u8] = b"NODE_SEA_FUSE_";
    let fuse_length = FUSE.len() + 34;
    for candidate in file.windows(fuse_length).filter(|candidate| candidate.starts_with(FUSE)) {
        let suffix = &candidate[FUSE.len()..];
        if suffix[32] == b':' && matches!(suffix[33], b'0' | b'1')
            && suffix[..32].iter().all(u8::is_ascii_hexdigit) {
            fuse_matches.insert(String::from_utf8_lossy(candidate).into_owned());
        }
    }
    let (fuse_state, fuse_sentinel, fuse_contradiction) = if fuse_matches.is_empty() {
        ("absent", Null, string("Node SEA blob is present but no NODE_SEA_FUSE sentinel was observed"))
    } else {
        let mut values = fuse_matches.into_iter().collect::<Vec<_>>();
        values.sort_unstable();
        let hashes = values.iter().map(|value| &value["NODE_SEA_FUSE_".len()..value.len() - 2]).collect::<HashSet<_>>();
        let bits = values.iter().map(|value| value.as_bytes()[value.len() - 1]).collect::<HashSet<_>>();
        if hashes.len() != 1 || bits.len() != 1 {
            ("conflicting", Null, string("Node SEA fuse sentinels disagree"))
        } else {
            let sentinel = values[0].clone();
            if sentinel.ends_with(":1") { ("set", string(sentinel), Null) }
            else { ("unset", string(sentinel), string("Node SEA blob is present but the NODE_SEA_FUSE sentinel is unset")) }
        }
    };
    let mut metadata_fields = vec![
        ("kind", string("node-sea")), ("magic", number(MAGIC)), ("flags", number(flags)),
        ("disable_experimental_sea_warning", Json::Bool(flags & 1 != 0)),
        ("use_snapshot", Json::Bool(use_snapshot)), ("use_code_cache", Json::Bool(use_code_cache)),
        ("include_assets", Json::Bool(include_assets)), ("include_exec_argv", Json::Bool(include_exec_argv)),
        ("exec_argv_extension", string(extension_name)), ("exec_argv", Json::Arr(exec_argv)),
        ("code_path", string(code_path)), ("carrier", string(carrier)), ("native_region", string(native_region)),
        ("blob_offset", number(start)), ("blob_length", number(blob_length)),
        ("fuse_state", string(fuse_state)), ("fuse_sentinel", fuse_sentinel), ("fuse_contradiction", fuse_contradiction),
    ];
    if let Some(main_code_format) = main_code_format { metadata_fields.push(("main_code_format", string(main_code_format))); }
    Ok(SeaDecoded { metadata: obj(metadata_fields), members })
}

fn looks_like_node_sea(bytes: &[u8]) -> bool {
    super::inventory::is_native_image(bytes) && native_data_ranges(bytes).into_iter().any(|(start, end, _)| {
        bytes.get(start..end).is_some_and(|region| region.windows(13).any(|window| window == b"NODE_SEA_BLOB")
            && region.windows(4).any(|window| window == 0x0143_da20u32.to_le_bytes()))
    })
}

fn read_node_sea(bytes: &[u8]) -> Result<ContainerRead, String> {
    let Some(decoded) = scan_node_sea(bytes)? else { return Err("Node SEA carrier has no valid bounded NODE_SEA_BLOB payload".into()); };
    let mut limitations = vec!["Node SEA main code, assets, snapshot and code cache are inventoried as stored bytes; V8 snapshots and code cache are not deserialized, and the application is not executed.".into()];
    if let Json::Obj(fields) = &decoded.metadata {
        if fields.get("fuse_contradiction").is_some_and(|value| !matches!(value, Null)) {
            if let Some(Json::Str(message)) = fields.get("fuse_contradiction") { limitations.push(message.clone()); }
        }
    }
    Ok(ContainerRead {
        members: decoded.members.into_iter().map(|member| {
            let mut entry = ContainerMember::file(member.path, member.bytes);
            entry.format_metadata = Some(member.metadata);
            entry
        }).collect(),
        coverage: "complete",
        limitations,
    })
}

const BUN_TRAILER: &[u8] = b"\n---- Bun! ----\n";

fn looks_like_bun_appended(bytes: &[u8]) -> bool {
    let trailer = |region: &[u8]| region.ends_with(BUN_TRAILER) || region.len() >= 24
        && region.get(region.len() - 24..region.len() - 8) == Some(BUN_TRAILER)
        && read_le64(region, region.len() - 8) == Some(region.len() as u64);
    super::inventory::is_native_image(bytes) && (trailer(bytes) || native_data_ranges(bytes).into_iter().any(|(start, end, _)| bytes.get(start..end).is_some_and(trailer)))
}

fn bun_pointer(bytes: &[u8], at: usize) -> Result<(usize, usize), String> {
    let offset = read_le32(bytes, at).ok_or("Bun module graph pointer is truncated")?;
    let length = read_le32(bytes, at + 4).ok_or("Bun module graph pointer is truncated")?;
    Ok((offset, length))
}

fn bun_region<'a>(data: &'a [u8], pointer: (usize, usize), nul: bool, field: &str) -> Result<&'a [u8], String> {
    let (offset, length) = pointer;
    let end = offset.checked_add(length).ok_or("Bun module graph range overflows")?;
    if end > data.len() || (nul && length > 0 && end >= data.len()) { return Err(format!("Bun {field} pointer exceeds the module graph")); }
    if nul && length > 0 && data[end] != 0 { return Err(format!("Bun {field} is missing its terminating NUL")); }
    data.get(offset..end).ok_or_else(|| format!("Bun {field} pointer exceeds the module graph"))
}

fn bun_text_fact(raw: &[u8], empty_is_text: bool) -> (Json, Json) {
    if raw.is_empty() { return (if empty_is_text { string("") } else { Null }, Null); }
    if let Ok(value) = std::str::from_utf8(raw) { (string(value), Null) }
    else { (Null, string(super::hex(raw))) }
}

fn bun_logical_path(name: &str, index: usize, max_parts: usize) -> (String, Option<String>) {
    let fallback = format!("bun-modules/{index}");
    let candidate = name.strip_prefix('/').unwrap_or(name);
    if candidate.is_empty() || candidate.split('/').count() > max_parts { return (fallback, Some(name.to_owned())); }
    match portable_member_path(candidate, "Bun standalone") {
        Ok(path) => (path, Some(name.to_owned())),
        Err(_) => (fallback, Some(name.to_owned())),
    }
}

fn decode_bun_appended_region(bytes: &[u8], base_offset: usize, location: &str) -> Result<Option<(Json, ContainerRead)>, String> {
    let has_trailer = bytes.ends_with(BUN_TRAILER) || bytes.len() >= 24
        && bytes.get(bytes.len() - 24..bytes.len() - 8) == Some(BUN_TRAILER)
        && read_le64(bytes, bytes.len() - 8) == Some(bytes.len() as u64);
    if !has_trailer { return Ok(None); }
    let graph_end = if bytes.ends_with(BUN_TRAILER) { bytes.len() } else { bytes.len() - 8 };
    let suffix_size = 32usize.checked_add(BUN_TRAILER.len()).ok_or("Bun suffix size overflows")?;
    if graph_end < suffix_size { return Err("Bun appended module graph trailer is truncated".into()); }
    let trailer_at = graph_end - BUN_TRAILER.len();
    let offsets_at = trailer_at - 32;
    let offsets = bytes.get(offsets_at..trailer_at).ok_or("Bun module graph offsets are truncated")?;
    let data_length = usize::try_from(read_le64(offsets, 0).ok_or("Bun module graph byte_count is truncated")?)
        .map_err(|_| "Bun module graph exceeds the host range")?;
    let payload_length = data_length.checked_add(suffix_size).ok_or("Bun module graph payload length overflows")?;
    let payload_start = graph_end.checked_sub(payload_length).ok_or("Bun module graph trailer declares bytes before the file")?;
    let data = bytes.get(payload_start..payload_start + data_length).ok_or("Bun module graph data is truncated")?;
    let graph_tail = bytes.get(payload_start + data_length..graph_end).ok_or("Bun module graph suffix is truncated")?;
    if graph_tail.get(32..) != Some(BUN_TRAILER) || read_le64(graph_tail, 0) != Some(data_length as u64) {
        return Err("Bun module graph byte_count or sentinel does not match its appended payload".into());
    }
    let (table_offset, table_length) = bun_pointer(offsets, 8)?;
    let entry_point = read_le32(offsets, 16).ok_or("Bun entry_point_id is truncated")?;
    let (argv_offset, argv_length) = bun_pointer(offsets, 20)?;
    let flags = read_le32(offsets, 28).ok_or("Bun module graph flags are truncated")?;
    let table_end = table_offset.checked_add(table_length).filter(|end| *end <= data.len()).ok_or("Bun module table pointer exceeds the module graph")?;
    let argv = bun_region(data, (argv_offset, argv_length), true, "compile_exec_argv")?;
    let (argv_text, argv_hex) = bun_text_fact(argv, true);
    let mut layouts = Vec::new();
    if table_length > 0 {
        if table_length % 36 == 0 { layouts.push(36); }
        if table_length % 52 == 0 { layouts.push(52); }
    }
    if layouts.is_empty() { return Err("Bun module table length matches no supported record revision".into()); }
    let mut valid_layouts = Vec::new();
    for width in layouts {
        let count = table_length / width;
        if count > 100_000 || entry_point >= count { continue; }
        let mut valid = true;
        for index in 0..count {
            let record_at = table_offset + index * width;
            let record = &data[record_at..record_at + width];
            let pointer_fields: &[(usize, bool, &str)] = if width == 52 {
                &[(0, true, "name"), (8, true, "contents"), (16, false, "sourcemap"), (24, false, "bytecode"), (32, false, "module_info"), (40, true, "bytecode_origin")]
            } else { &[(0, true, "name"), (8, true, "contents"), (16, false, "sourcemap"), (24, false, "bytecode")] };
            for (at, nul, label) in pointer_fields {
                if bun_region(data, bun_pointer(record, *at)?, *nul, label).is_err() { valid = false; break; }
            }
            if !valid { break; }
        }
        if valid { valid_layouts.push(width); }
    }
    if valid_layouts.len() != 1 { return Err("Bun module table revision is unsupported or ambiguous".into()); }
    let width = valid_layouts[0];
    let count = table_length / width;
    let revision = if width == 36 { "bun-1.3.3" } else { "bun-1.3.9" };
    let mut members = Vec::new();
    let mut entry_name = Null;
    let mut entry_path = Null;
    let mut expanded = 0usize;
    for index in 0..count {
        let record_at = table_offset + index * width;
        let record = &data[record_at..record_at + width];
        let name_bytes = bun_region(data, bun_pointer(record, 0)?, true, "name")?;
        let (name_text, name_hex) = bun_text_fact(name_bytes, true);
        let name = std::str::from_utf8(name_bytes).ok().unwrap_or("");
        let (base_path, source_path) = bun_logical_path(name, index, 256);
        if index == entry_point {
            entry_name = name_text.clone();
            entry_path = string(&base_path);
        }
        let contents = bun_pointer(record, 8)?;
        let sourcemap = bun_pointer(record, 16)?;
        let bytecode = bun_pointer(record, 24)?;
        let module_info = if width == 52 { bun_pointer(record, 32)? } else { (0, 0) };
        let origin = if width == 52 { bun_region(data, bun_pointer(record, 40)?, true, "bytecode_origin")? } else { &[][..] };
        let (origin_text, origin_hex) = bun_text_fact(origin, false);
        let encoding = record[if width == 52 { 48 } else { 32 }];
        let loader = record[if width == 52 { 49 } else { 33 }];
        let module_format = record[if width == 52 { 50 } else { 34 }];
        let side = record[if width == 52 { 51 } else { 35 }];
        for (region, pointer, suffix) in [
            ("contents", contents, ""), ("sourcemap", sourcemap, ".bunmap"),
            ("bytecode", bytecode, ".bytecode"), ("module-info", module_info, ".module-info"),
        ] {
            if pointer.1 == 0 || (region == "module-info" && width != 52) { continue; }
            expanded = expanded.checked_add(pointer.1).filter(|total| *total <= 512 * 1024 * 1024).ok_or("Bun module graph member bytes exceed the 512 MiB expansion ceiling")?;
            let content = bun_region(data, pointer, region == "contents", region)?.to_vec();
            let path = format!("{base_path}{suffix}");
            let metadata = obj(vec![
                ("kind", string("bun-standalone-entry")), ("index", number(index)), ("region", string(region)),
                ("source_name", name_text.clone()), ("source_name_hex", name_hex.clone()),
                ("encoding", number(encoding)), ("encoding_name", match encoding { 0 => string("binary"), 1 => string("latin1"), 2 if width == 36 => string("utf8"), _ => Null }),
                ("loader", number(loader)), ("loader_name", ["jsx", "js", "ts", "tsx", "css", "file", "json", "jsonc", "toml", "wasm", "napi", "base64", "dataurl", "text", "bunsh", "sqlite", "sqlite-embedded", "html", "yaml", "json5", "md", "xml"].get(loader as usize).map(|value| string(*value)).unwrap_or(Null)),
                ("module_format", number(module_format)), ("module_format_name", match module_format { 0 => string("none"), 1 => string("esm"), 2 => string("cjs"), _ => Null }),
                ("side", number(side)), ("side_name", match side { 0 => string("server"), 1 => string("client"), _ => Null }),
                ("entry_point", Json::Bool(index == entry_point)), ("sourcemap_bytes", number(sourcemap.1)),
                ("bytecode_bytes", number(bytecode.1)), ("module_info_bytes", number(module_info.1)),
                ("bytecode_origin", origin_text.clone()), ("bytecode_origin_hex", origin_hex.clone()),
            ]);
            let mut member = ContainerMember::file(path, content);
            member.format_metadata = Some(metadata);
            members.push(member);
        }
        let _ = source_path;
    }
    if table_end > data.len() { return Err("Bun module table exceeds the graph data region".into()); }
    let header = obj(vec![
        ("kind", string("bun-standalone")), ("layout_revision", string(revision)), ("carrier", string("appended-trailer")), ("native_region", string(location)),
        ("payload_offset", number(base_offset.saturating_add(payload_start))), ("payload_length", number(payload_length)),
        ("module_count", number(count)), ("entry_point_id", number(entry_point)),
        ("entry_point_source_name", entry_name), ("entry_point_logical_path", entry_path),
        ("compile_exec_argv", argv_text), ("compile_exec_argv_hex", argv_hex), ("flags", number(flags)),
    ]);
    Ok(Some((header, ContainerRead {
        members,
        coverage: "complete",
        limitations: vec!["Bun module source, source maps, bytecode and module metadata are inventoried as stored bytes; bytecode, application behavior and execution are not interpreted.".into()],
    })))
}

fn decode_bun_appended(bytes: &[u8]) -> Result<Option<(Json, ContainerRead)>, String> {
    if !looks_like_bun_appended(bytes) { return Ok(None); }
    if !super::inventory::is_native_image(bytes) { return Ok(None); }
    let mut found = None;
    let mut seen = HashSet::new();
    if bytes.ends_with(BUN_TRAILER) || bytes.len() >= 24 && bytes.get(bytes.len() - 24..bytes.len() - 8) == Some(BUN_TRAILER) {
        seen.insert((0usize, bytes.len()));
        found = decode_bun_appended_region(bytes, 0, "native-file")?;
    }
    for (start, end, label) in native_data_ranges(bytes) {
        if !seen.insert((start, end)) { continue; }
        let Some(region) = bytes.get(start..end) else { continue };
        let has_trailer = region.ends_with(BUN_TRAILER) || region.len() >= 24
            && region.get(region.len() - 24..region.len() - 8) == Some(BUN_TRAILER)
            && read_le64(region, region.len() - 8) == Some(region.len() as u64);
        if !has_trailer { continue; }
        if let Some(candidate) = decode_bun_appended_region(region, start, &label)? {
            if found.is_some() { return Err("Bun module graph trailer is declared in more than one native range".into()); }
            found = Some(candidate);
        }
    }
    Ok(found)
}

fn scan_node_sea(bytes: &[u8]) -> Result<Option<SeaDecoded>, String> {
    let Some(carrier) = super::inventory::native_image_kind(bytes) else { return Ok(None) };
    let ranges = native_data_ranges(bytes);
    if !ranges.iter().any(|(start, end, _)| bytes.get(*start..*end).is_some_and(|region| region.windows(13).any(|window| window == b"NODE_SEA_BLOB"))) { return Ok(None); }
    let magic = 0x0143_da20u32.to_le_bytes();
    let mut decoded = None;
    let mut decoded_offsets = HashSet::new();
    for (range_start, range_end, label) in ranges {
        if !bytes.get(range_start..range_end).is_some_and(|region| region.windows(13).any(|window| window == b"NODE_SEA_BLOB")) { continue; }
        let mut cursor = range_start;
        while cursor.checked_add(4).is_some_and(|end| end <= range_end) {
            let Some(relative) = bytes[cursor..range_end].windows(4).position(|window| window == magic) else { break };
            let start = cursor + relative;
            cursor = start.saturating_add(4);
            if !decoded_offsets.insert(start) { continue; }
            if let Ok(candidate) = decode_node_sea_at(bytes, start, carrier, &label) {
                if decoded.is_some() { return Err("Node SEA blob is declared more than once".into()); }
                decoded = Some(candidate);
            }
        }
    }
    Ok(decoded)
}

fn format_for(path: &str, bytes: &[u8]) -> &'static str {
    let lower = path.to_ascii_lowercase();
    const DOTNET_BUNDLE_SIGNATURE: &[u8] = &[0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") || bytes.starts_with(b"PK\x07\x08") {
        if lower.ends_with(".apk") { "apk" }
        else if lower.ends_with(".ipa") { "ipa" }
        else if lower.ends_with(".hap") { "hap" }
        else if lower.ends_with(".hsp") { "hsp" }
        else if lower.ends_with(".app") { "app-pack" }
        else if lower.ends_with(".msix") { "msix" }
        else if lower.ends_with(".appx") { "appx" }
        else { "zip" }
    } else if looks_like_node_sea(bytes) { "node-sea" }
    else if looks_like_bun_appended(bytes) { "bun-standalone" }
    else if super::deno::has_section_marker(bytes) { "deno-standalone" }
    else if bytes.windows(DOTNET_BUNDLE_SIGNATURE.len()).enumerate().any(|(index, window)| {
        window == DOTNET_BUNDLE_SIGNATURE && index >= 8 && read_le64(bytes, index - 8).is_some_and(|offset| offset > 0 && offset < bytes.len() as u64)
    }) { "dotnet-bundle" }
    else if bytes.starts_with(b"PYZ\0") || bytes.windows(8).any(|window| window == b"MEI\x0c\x0b\x0a\x0b\x0e") { "pyinstaller" }
    else if bytes.starts_with(b"\x7fELF") { "elf" }
    else if bytes.starts_with(b"MZ") { "pe" }
    else if bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe]) || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce]) { "mach-o" }
    else if universal_macho_slices(bytes).is_ok() { "mach-o-universal" }
    else if bytes.starts_with(b"NES\x1a") { "ines" }
    else if bytes.starts_with(b"\x27\x05\x19\x56") { "uimage" }
    else if bytes.starts_with(b"ANDROID!") || bytes.starts_with(b"VNDRBOOT") { "android-boot-image" }
    else if bytes.starts_with(b"CrAU") { "android-ota-payload" }
    else if bytes.starts_with(b"DfuSe\x01") && bytes.len() >= 27 && bytes.get(bytes.len() - 8..bytes.len() - 5) == Some(b"UFD") { "dfuse" }
    else if bytes.starts_with(b"GDPC") { "godot-pck" }
    else if bytes.starts_with(b"UnityFS\0") { "unityfs" }
    else if bytes.starts_with(b"V1MMWX") || (bytes.len() >= 18 && bytes[0] == 0xbe && bytes[13] == 0xed) { "wxapkg" }
    else if bytes.starts_with(&[0xd0, 0x0d, 0xfe, 0xed]) { "fit" }
    else if looks_like_esp_flash_image(bytes) { "esp-flash-image" }
    else if looks_like_esp_image(bytes) { "esp-image" }
    else if super::unity::serialized_file_metadata(bytes).is_some() { "unity-serialized-file" }
    else if super::ntfs::looks_like_ntfs_volume(bytes) { "ntfs-mft" }
    else if lower.ends_with(".mft") || lower.ends_with("\\$mft") || lower.ends_with("/$mft") { "ntfs-mft" }
    else if lower.ends_with(".dmg") && bytes.get(bytes.len().saturating_sub(512)..bytes.len().saturating_sub(508)) == Some(b"koly") { "dmg" }
    else if bytes.chunks_exact(512).next().is_some_and(|block| read_le32(block, 0) == Some(0x0a324655) && read_le32(block, 4) == Some(0x9e5d5157)) { "uf2" }
    else if lower.ends_with(".hex") || lower.ends_with(".ihx") || (bytes.first() == Some(&b':') && looks_like_hex_records(bytes, false)) { "intel-hex" }
    else if lower.ends_with(".srec") || lower.ends_with(".s19") || lower.ends_with(".s28") || lower.ends_with(".s37") || lower.ends_with(".mot") || ((bytes.starts_with(b"S0") || bytes.starts_with(b"S1") || bytes.starts_with(b"S2") || bytes.starts_with(b"S3")) && looks_like_hex_records(bytes, true)) { "srec" }
    else if lower.ends_with(".asar") && bytes.len() >= 8 { "asar" }
    else if lower.ends_with(".map") { "source-map" }
    else if lower.ends_with(".js") || lower.ends_with(".cjs") || lower.ends_with(".mjs") { "javascript-bundle" }
    else if bytes.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") { "file" }
    else if bytes.starts_with(b"RSRC\r\n") { super::rsrc_container::SUBJECT_FORMAT }
    else if looks_like_uefi(bytes) { "uefi" }
    else { "file" }
}

fn format_metadata(format: &str, path: &str, bytes: &[u8]) -> Result<Option<Json>, String> {
    if format == "ntfs-mft" { return super::ntfs::read_mft(bytes).map(|(metadata, _)| Some(metadata)); }
    if format == "android-ota-payload" { return android_ota_metadata(bytes).map(Some); }
    if format == "esp-flash-image" { return esp_flash_metadata(bytes).map(Some); }
    if format == "node-sea" { return scan_node_sea(bytes).map(|decoded| decoded.map(|value| value.metadata)); }
    if format == "bun-standalone" { return decode_bun_appended(bytes).map(|decoded| decoded.map(|(metadata, _)| metadata)); }
    if format == "deno-standalone" { return super::deno::read(bytes).map(|decoded| decoded.map(|value| value.metadata)); }
    if format == "unity-serialized-file" { return Ok(super::unity::serialized_file_metadata(bytes)); }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".assets") || lower.ends_with(".asset") || lower.ends_with("globalgamemanagers") {
        if let Some(metadata) = super::unity::serialized_file_metadata(bytes) { return Ok(Some(metadata)); }
    }
    Ok(None)
}

fn archive_members(format: &str, bytes: &[u8], source_path: Option<&str>, args: Option<&Json>) -> Result<Option<ContainerRead>, String> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") || bytes.starts_with(b"PK\x07\x08") {
        let mut members: Vec<ContainerMember> = crate::ipa::read_zip_entries(bytes)?.into_iter().map(|source| {
            let crate::ipa::ZipMember {
                path, source_path, bytes, kind, declared_size, compressed_size, encrypted,
                executable, external_attributes, limitations,
            } = source;
            let mut member = match kind {
                "directory" => {
                    let mut member = ContainerMember::directory(path, None);
                    member.bytes = bytes;
                    member
                }
                "symlink" => {
                    let mut member = ContainerMember::symlink(path, None);
                    member.bytes = bytes;
                    member
                }
                _ => ContainerMember::file(path, bytes),
            };
            member.source_path = source_path;
            member.kind = kind;
            member.declared_size = declared_size;
            member.compressed_size = compressed_size;
            member.encrypted = encrypted;
            member.executable = executable;
            member.external_attributes = external_attributes;
            member.limitations = limitations;
            member
        }).collect();
        members.sort_by(|left, right| left.path.cmp(&right.path));
        bind_zip_compressed_sizes(bytes, &mut members)?;
        let limitations = zip_limitations(bytes);
        let coverage = if limitations.iter().any(|item| item.starts_with("ZIP central directory does not account for")) { "unknown" } else { "complete" };
        return Ok(Some(ContainerRead { members, coverage, limitations }));
    }
    match format {
        "ntfs-mft" => {
            let read = super::ntfs::read_mft_container(bytes)?;
            let members = read.members.into_iter().map(|(path, bytes, metadata)| {
                let mut member = ContainerMember::file(path, bytes);
                member.format_metadata = Some(metadata);
                member
            }).collect();
            let complete = !read.limitations.iter().any(|message| message.contains("could not be resolved")
                || message.contains("missing, stale, or cyclic") || message.contains("not materialized")
                || message.contains("absent from the selected MFT stream") || message.contains("record slot")
                || message.contains("trailing byte") || message.contains("fixup") || message.contains("limit")
                || message.contains("ceiling") || message.contains("incomplete"));
            Ok(Some(ContainerRead { members, coverage: if complete { "complete" } else { "unknown" }, limitations: read.limitations }))
        },
        "node-sea" => read_node_sea(bytes).map(Some),
        "bun-standalone" => {
            let (_, container) = decode_bun_appended(bytes)?.ok_or("Bun appended module graph trailer was not recognized")?;
            Ok(Some(container))
        },
        "deno-standalone" => {
            let read = super::deno::read(bytes)?.ok_or("Deno compile section was not recognized")?;
            let members = read.members.into_iter().map(|item| {
                let mut member = if item.kind == "symlink" { ContainerMember::symlink(item.path, None) }
                    else { ContainerMember::file(item.path, item.bytes) };
                member.format_metadata = Some(item.metadata);
                member
            }).collect();
            Ok(Some(ContainerRead { members, coverage: read.coverage, limitations: read.limitations }))
        },
        "unity-serialized-file" => {
            let objects = super::unity::serialized_file_objects(bytes).ok_or("Unity SerializedFile object table could not be reconstructed")?;
            let mut members = Vec::with_capacity(objects.len());
            let mut expanded = 0usize;
            for (path, payload, metadata) in objects {
                expanded = expanded.checked_add(payload.len()).filter(|total| *total <= 512 * 1024 * 1024)
                    .ok_or("Unity SerializedFile object payloads exceed the 512 MiB retention ceiling")?;
                let mut member = ContainerMember::file(path, payload);
                member.format_metadata = Some(metadata);
                members.push(member);
            }
            let omitted = super::unity::serialized_file_metadata(bytes).and_then(|value| match value {
                Obj(fields) => fields.get("omitted_objects").and_then(|value| match value { Num(count) => count.parse::<usize>().ok(), _ => None }),
                _ => None,
            }).unwrap_or(0);
            let limitations = if omitted > 0 { vec![format!("Only the first {} serialized object payloads are retained.", members.len())] } else { Vec::new() };
            Ok(Some(ContainerRead { members, coverage: if omitted == 0 { "complete" } else { "unknown" }, limitations }))
        },
        "ines" => read_ines(bytes).map(Some),
        "mach-o-universal" => read_universal_macho(bytes).map(Some),
        "uf2" => read_uf2(bytes).map(Some),
        "intel-hex" => read_hex_records(bytes, false).map(Some),
        "srec" => read_hex_records(bytes, true).map(Some),
        "uimage" => read_uimage(bytes).map(Some),
        "android-boot-image" => read_android_boot(bytes).map(Some),
        "android-ota-payload" => read_android_ota(bytes, args.and_then(|args| args.get("source_partitions").ok())).map(Some),
        "dfuse" => read_dfuse(bytes).map(Some),
        "esp-image" => read_esp_image(bytes).map(Some),
        "esp-flash-image" => read_esp_flash_image(bytes).map(Some),
        "godot-pck" => read_godot_pck(bytes).map(Some),
        "unityfs" => read_unityfs(bytes).map(Some),
        "wxapkg" => read_wxapkg(bytes).map(Some),
        "dotnet-bundle" => read_dotnet_bundle(bytes).map(Some),
        "pyinstaller" if bytes.starts_with(b"PYZ\0") => read_pyinstaller_pyz(bytes).map(Some),
        "pyinstaller" => read_pyinstaller(bytes).map(Some),
        "fit" => match read_fit(bytes) {
            Ok(read) => Ok(Some(read)),
            Err(error) if error == "FIT root has no /images node" => Ok(Some(ContainerRead {
                members: Vec::new(),
                coverage: "complete",
                limitations: vec!["Flattened device tree has no FIT /images node; no FIT image entries were present.".into()],
            })),
            Err(error) => Err(error),
        },
        "uefi" => read_uefi(bytes).map(Some),
        "asar" => read_asar(bytes, source_path).map(Some),
        _ => Ok(None),
    }
}

fn container_read(members: Vec<crate::ipa::Member>, coverage: &'static str, limitations: Vec<String>) -> ContainerRead {
    ContainerRead { members: members.into_iter().map(|member| ContainerMember::file(member.path, member.bytes)).collect(), coverage, limitations }
}

fn member_range(bytes: &[u8], path: String, offset: usize, size: usize) -> Result<crate::ipa::Member, String> {
    let end = offset.checked_add(size).ok_or_else(|| format!("{path} range overflows"))?;
    let data = bytes.get(offset..end).ok_or_else(|| format!("{path} range extends beyond the selected file"))?;
    Ok(crate::ipa::Member { path, bytes: data.to_vec() })
}

fn read_asar(bytes: &[u8], source_path: Option<&str>) -> Result<ContainerRead, String> {
    const HEADER_BUDGET: usize = 32 * 1024 * 1024;
    if bytes.len() < 16 { return Err("Truncated ASAR header extent prefix".into()); }
    let pickle = read_le32(bytes, 0).ok_or("Truncated ASAR header pickle")?;
    let header_bytes = read_le32(bytes, 4).ok_or("Truncated ASAR header size")?;
    let payload_bytes = read_le32(bytes, 8).ok_or("Truncated ASAR payload size")?;
    let json_bytes = read_le32(bytes, 12).ok_or("Truncated ASAR JSON size")?;
    if pickle != 4 || header_bytes < 8 || payload_bytes != header_bytes - 4 || json_bytes > payload_bytes - 4 {
        return Err("ASAR header has invalid Pickle extents".into());
    }
    if header_bytes > HEADER_BUDGET { return Err(format!("ASAR header exceeds the {HEADER_BUDGET}-byte parser allowance")); }
    if header_bytes > bytes.len().saturating_sub(8) { return Err("ASAR header extends beyond the archive".into()); }
    let json_end = 16usize.checked_add(json_bytes).ok_or("ASAR JSON extent overflow")?;
    let json = std::str::from_utf8(bytes.get(16..json_end).ok_or("Truncated ASAR JSON header")?)
        .map_err(|_| "ASAR JSON header is not valid UTF-8")?;
    let header = crate::cdp_client::parse_json(json).map_err(|error| format!("Malformed ASAR JSON header: {error}"))?;
    let root_children: Vec<(String, &Json)> = match header.get("files")? {
        Obj(fields) => fields.iter().map(|(name, value)| (name.clone(), value)).collect(),
        _ => return Err("ASAR root files table is not an object".into()),
    };
    let data_start = 8usize.checked_add(header_bytes).ok_or("ASAR data start overflow")?;
    if data_start > bytes.len() { return Err("ASAR data area starts beyond the archive".into()); }

    let mut members = Vec::new();
    let mut limitations = Vec::new();
    let mut coverage = "complete";
    struct AsarFrame<'a> { parent: String, children: Vec<(String, &'a Json)>, next: usize }
    let mut pending = vec![AsarFrame { parent: String::new(), children: root_children, next: 0 }];
    let mut count = 0usize;
    while !pending.is_empty() {
        if pending.last().is_some_and(|frame| frame.next >= frame.children.len()) { pending.pop(); continue; }
        let (parent, name, metadata) = {
            let frame = pending.last_mut().unwrap();
            let (name, metadata) = &frame.children[frame.next];
            frame.next += 1;
            (frame.parent.clone(), name.clone(), *metadata)
        };
            count = count.checked_add(1).ok_or("ASAR member count overflow")?;
            if count > 1_000_000 { return Err("ASAR member count exceeds the structural limit".into()); }
            if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') || name.contains('\0') {
                return Err(format!("ASAR member has an unsafe path component: {name:?}"));
            }
            let path = if parent.is_empty() { name.clone() } else { format!("{parent}/{name}") };
            let get_member = |key: &str| match metadata { Obj(fields) => fields.get(key), _ => None };
            if let Some(files) = get_member("files") {
                let child_entries = match files {
                    Obj(fields) => fields.iter().map(|(name, value)| (name.clone(), value)).collect(),
                    _ => return Err(format!("ASAR directory {path:?} has a non-object files table")),
                };
                let mut member = ContainerMember::directory(path.clone(), if parent.is_empty() { None } else { Some(parent.clone()) });
                member.from_asar = true;
                members.push(member);
                pending.push(AsarFrame { parent: path, children: child_entries, next: 0 });
                continue;
            }
            if get_member("link").is_some() {
                let mut member = ContainerMember::symlink(path, if parent.is_empty() { None } else { Some(parent.clone()) });
                member.from_asar = true;
                members.push(member);
                limitations.push("ASAR symlink entries are listed without following their targets.".into());
                continue;
            }
            let size = match get_member("size") {
                Some(Json::Num(value)) => value.parse::<usize>().map_err(|_| format!("ASAR file {path:?} has an invalid or out-of-range size"))?,
                _ => return Err(format!("ASAR file {path:?} has no non-negative integer size")),
            };
            let (declared_sha256, block_integrity) = match get_member("integrity") {
                Some(Json::Obj(integrity)) => {
                    let declared = if integrity.get("algorithm").and_then(|value| value.text().ok()) == Some("SHA256") {
                        integrity.get("hash").and_then(|value| value.text().ok())
                            .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
                            .map(str::to_owned)
                    } else { None };
                    (declared, integrity.contains_key("blockSize") || integrity.contains_key("blocks"))
                }
                _ => (None, false),
            };
            if matches!(get_member("unpacked"), Some(Json::Bool(true))) {
                let observed = source_path.map(|source| read_asar_companion(source, &path)).transpose()?.flatten();
                let Some(file_bytes) = observed else {
                    coverage = "unknown";
                    limitations.push(format!("ASAR unpacked file {path:?} has no safely readable companion file and was not included."));
                    continue;
                };
                let mut member = ContainerMember::file(path, file_bytes);
                member.declared_size = Some(size as u64);
                member.parent_path = if parent.is_empty() { None } else { Some(parent.clone()) };
                member.declared_sha256 = declared_sha256;
                member.unpacked = true;
                member.block_integrity = block_integrity;
                member.from_asar = true;
                members.push(member);
                continue;
            }
            let offset = match get_member("offset") {
                Some(Json::Str(value)) => value.parse::<usize>().map_err(|_| format!("ASAR file {path:?} has an invalid packed offset"))?,
                None if size == 0 => 0,
                _ => return Err(format!("ASAR file {path:?} has no decimal packed offset")),
            };
            let start = data_start.checked_add(offset).ok_or_else(|| format!("ASAR file {path:?} offset overflows"))?;
            let end = start.checked_add(size).ok_or_else(|| format!("ASAR file {path:?} extent overflows"))?;
            let file_bytes = bytes.get(start..end).ok_or_else(|| format!("ASAR file {path:?} extends beyond the archive"))?.to_vec();
            let mut member = ContainerMember::file(path, file_bytes);
            member.declared_size = Some(size as u64);
            member.parent_path = if parent.is_empty() { None } else { Some(parent.clone()) };
            member.declared_sha256 = declared_sha256;
            member.block_integrity = block_integrity;
            member.from_asar = true;
            members.push(member);
    }
    members.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(ContainerRead { members, coverage, limitations })
}

fn read_asar_companion(source_path: &str, relative_path: &str) -> Result<Option<Vec<u8>>, String> {
    let root = std::path::PathBuf::from(format!("{source_path}.unpacked"));
    let root_meta = match super::fs::symlink_metadata(&root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Unable to inspect ASAR unpacked companion directory: {error}")),
    };
    if root_meta.file_type().is_symlink() { return Err("ASAR unpacked companion directory is a symbolic link".into()); }
    if !root_meta.is_dir() { return Ok(None); }
    let mut candidate = root;
    let components: Vec<&str> = relative_path.split('/').collect();
    for (index, component) in components.iter().enumerate() {
        if component.is_empty() || *component == "." || *component == ".." || component.contains('\\') || component.contains('\0') {
            return Err(format!("ASAR unpacked path has an unsafe component: {component:?}"));
        }
        candidate.push(component);
        let metadata = match super::fs::symlink_metadata(&candidate) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("Unable to inspect ASAR unpacked companion path: {error}")),
        };
        if metadata.file_type().is_symlink() { return Err("ASAR unpacked companion path contains a symbolic link".into()); }
        let last = index + 1 == components.len();
        if last {
            if !metadata.is_file() { return Ok(None); }
            if metadata.len() > MAX_ARTIFACT_BYTES as u64 { return Err("ASAR unpacked file exceeds the artifact byte allowance".into()); }
            let bytes = super::fs::read(&candidate).map_err(|error| format!("Unable to read ASAR unpacked companion file: {error}"))?;
            if bytes.len() as u64 != metadata.len() { return Err("ASAR unpacked file changed while it was being read".into()); }
            return Ok(Some(bytes));
        }
        if !metadata.is_dir() { return Ok(None); }
    }
    Ok(None)
}

fn read_ines(bytes: &[u8]) -> Result<ContainerRead, String> {
    if bytes.len() < 16 { return Err("Truncated iNES header: expected 16 bytes".into()); }
    if bytes.get(..4) != Some(b"NES\x1a") { return Err("Malformed iNES signature".into()); }
    let classic = bytes[7] & 0x0c == 0;
    let nes2 = bytes[7] & 0x0c == 0x08;
    if !classic && !nes2 { return Err("Unsupported iNES header variant".into()); }
    let (prg, chr, misc) = if classic {
        if bytes[12..16].iter().any(|byte| *byte != 0) { return Err("Ambiguous iNES mapper: reserved header bytes 12..15 are nonzero".into()); }
        let prg = usize::from(bytes[4]).checked_mul(16_384).ok_or("iNES PRG size overflow")?;
        let chr = usize::from(bytes[5]).checked_mul(8_192).ok_or("iNES CHR size overflow")?;
        if prg == 0 { return Err("iNES requires at least one PRG-ROM unit".into()); }
        (prg, chr, 0usize)
    } else {
        let console = bytes[7] & 3;
        let reserved13 = match console { 1 => 0, 3 => 0xf0, _ => 0xff };
        if bytes[12] & 0xfc != 0 || bytes[13] & !reserved13 != 0 || bytes[14] & 0xfc != 0 || bytes[15] & 0x80 != 0 {
            return Err("Reserved NES 2.0 header bits are nonzero".into());
        }
        let rom_size = |lsb: u8, msb: u8, unit: usize| -> Result<usize, String> {
            if msb == 0x0f {
                let exponent = u32::from(lsb >> 2);
                let base = 1usize.checked_shl(exponent).ok_or("NES 2.0 exponent ROM size overflows the host address space")?;
                base.checked_mul(usize::from((lsb & 3) * 2 + 1)).ok_or_else(|| "NES 2.0 exponent ROM size overflows the host address space".into())
            } else {
                let units = (usize::from(msb) << 8) | usize::from(lsb);
                units.checked_mul(unit).ok_or_else(|| "NES 2.0 ROM size overflows the host address space".into())
            }
        };
        (rom_size(bytes[4], bytes[9] & 0x0f, 16_384)?, rom_size(bytes[5], bytes[9] >> 4, 8_192)?, usize::from(bytes[14] & 3))
    };
    if prg == 0 { return Err("NES 2.0 requires at least one PRG-ROM unit".into()); }
    let mut members = vec![member_range(bytes, "header.bin".into(), 0, 16)?];
    let mut offset = 16usize;
    if bytes[6] & 4 != 0 {
        members.push(member_range(bytes, "trainer.bin".into(), offset, 512)?);
        offset = offset.checked_add(512).ok_or("iNES trainer extent overflow")?;
    }
    if prg > bytes.len().saturating_sub(offset) { return Err("Truncated iNES PRG-ROM payload".into()); }
    if classic {
        for index in 0..(prg / 16_384) {
            let start = offset.checked_add(index.checked_mul(16_384).ok_or("iNES PRG offset overflow")?).ok_or("iNES PRG offset overflow")?;
            members.push(member_range(bytes, format!("prg/{index:03}.bin"), start, 16_384)?);
        }
    } else {
        members.push(member_range(bytes, "prg.bin".into(), offset, prg)?);
    }
    offset = offset.checked_add(prg).ok_or("iNES PRG extent overflow")?;
    if chr > bytes.len().saturating_sub(offset) { return Err("Truncated iNES CHR-ROM payload".into()); }
    if classic {
        for index in 0..(chr / 8_192) {
            let start = offset.checked_add(index.checked_mul(8_192).ok_or("iNES CHR offset overflow")?).ok_or("iNES CHR offset overflow")?;
            members.push(member_range(bytes, format!("chr/{index:03}.bin"), start, 8_192)?);
        }
    } else if chr > 0 {
        members.push(member_range(bytes, "chr.bin".into(), offset, chr)?);
    }
    offset = offset.checked_add(chr).ok_or("iNES CHR extent overflow")?;
    if misc > 0 {
        if offset == bytes.len() { return Err(format!("NES 2.0 declares {misc} miscellaneous ROM(s) but no bytes follow CHR-ROM")); }
        members.push(member_range(bytes, "misc-rom.bin".into(), offset, bytes.len() - offset)?);
    } else if offset < bytes.len() {
        members.push(member_range(bytes, "trailing.bin".into(), offset, bytes.len() - offset)?);
    }
    Ok(container_read(members, "complete", vec![
        if nes2 { "NES 2.0 header memory, timing, console and device values are declarations; mapper execution and runtime memory mapping are not observed.".into() }
        else { "Classic iNES mapper execution, CPU bank mappings, CHR-RAM contents and emulator behavior are not observed.".into() },
        "Trailing bytes are retained without interpretation; declared ROM regions are file ranges, not effective runtime mappings.".into(),
    ]))
}

fn ines_header_observation(bytes: &[u8]) -> Result<Json, String> {
    if bytes.len() < 16 { return Err("Truncated iNES header: expected 16 bytes".into()); }
    let flags6 = bytes[6];
    let flags7 = bytes[7];
    let nes2 = flags7 & 0x0c == 0x08;
    let header_hex = super::hex(&bytes[..16]);
    if !nes2 {
        let mirroring = if flags6 & 8 != 0 { "four-screen" }
            else if flags6 & 1 != 0 { "vertical" }
            else { "horizontal" };
        return Ok(super::object(vec![
            ("format", super::text("ines")), ("header_hex", super::text(&header_hex)),
            ("prg_rom_units_16k", super::integer(usize::from(bytes[4]))),
            ("chr_rom_units_8k", super::integer(usize::from(bytes[5]))),
            ("mapper", super::integer(usize::from((flags6 >> 4) | (flags7 & 0xf0)))),
            ("flags_6", super::integer(usize::from(flags6))), ("flags_7", super::integer(usize::from(flags7))),
            ("trainer_present", Bool(flags6 & 4 != 0)), ("battery_flag", Bool(flags6 & 2 != 0)),
            ("mirroring", super::text(mirroring)),
        ]));
    }
    let rom_area = |lsb: u8, msb: u8, unit: usize| -> Result<(usize, Option<usize>), String> {
        if msb == 0x0f {
            let exponent = u32::from(lsb >> 2);
            let base = 1usize.checked_shl(exponent).ok_or("NES 2.0 exponent ROM size overflows the host address space")?;
            let size = base.checked_mul(usize::from((lsb & 3) * 2 + 1)).ok_or("NES 2.0 exponent ROM size overflows the host address space")?;
            Ok((size, None))
        } else {
            let units = (usize::from(msb) << 8) | usize::from(lsb);
            let size = units.checked_mul(unit).ok_or("NES 2.0 ROM size overflows the host address space")?;
            Ok((size, Some(units)))
        }
    };
    let (prg_bytes, prg_units) = rom_area(bytes[4], bytes[9] & 0x0f, 16_384)?;
    let (chr_bytes, chr_units) = rom_area(bytes[5], bytes[9] >> 4, 8_192)?;
    let console = usize::from(flags7 & 3);
    let timing = ["ntsc", "pal", "multiple-region", "dendy"][usize::from(bytes[12] & 3)];
    let ram_bytes = |shift: u8| if shift == 0 { 0 } else { 64usize << shift };
    let mut fields = vec![
        ("format", super::text("nes-2.0")), ("header_hex", super::text(&header_hex)),
        ("prg_rom_bytes", super::integer(prg_bytes)), ("chr_rom_bytes", super::integer(chr_bytes)),
        ("mapper", super::integer((usize::from(bytes[8] & 0x0f) << 8) | usize::from(flags7 & 0xf0) | usize::from(flags6 >> 4))),
        ("submapper", super::integer(usize::from(bytes[8] >> 4))),
        ("flags_6", super::integer(usize::from(flags6))), ("flags_7", super::integer(usize::from(flags7))),
        ("trainer_present", Bool(flags6 & 4 != 0)), ("battery_flag", Bool(flags6 & 2 != 0)),
        ("nametable_layout_flags", super::object(vec![
            ("arrangement_bit", Bool(flags6 & 1 != 0)),
            ("alternative_layout_bit", Bool(flags6 & 8 != 0)),
        ])),
        ("console_type", super::text(["nes-famicom", "vs-system", "playchoice-10", "extended"][console])),
        ("cpu_ppu_timing", super::text(timing)),
        ("prg_ram_bytes", super::integer(ram_bytes(bytes[10] & 0x0f))),
        ("prg_nvram_bytes", super::integer(ram_bytes(bytes[10] >> 4))),
        ("chr_ram_bytes", super::integer(ram_bytes(bytes[11] & 0x0f))),
        ("chr_nvram_bytes", super::integer(ram_bytes(bytes[11] >> 4))),
        ("misc_rom_count", super::integer(usize::from(bytes[14] & 3))),
        ("default_expansion_device", super::integer(usize::from(bytes[15] & 0x7f))),
    ];
    if let Some(units) = prg_units { fields.push(("prg_rom_units_16k", super::integer(units))); }
    if let Some(units) = chr_units { fields.push(("chr_rom_units_8k", super::integer(units))); }
    if console == 1 {
        fields.push(("vs_ppu_type", super::integer(usize::from(bytes[13] & 0x0f))));
        fields.push(("vs_hardware_type", super::integer(usize::from(bytes[13] >> 4))));
    } else if console == 3 {
        fields.push(("extended_console_type", super::integer(usize::from(bytes[13] & 0x0f))));
    }
    Ok(super::object(fields))
}

fn ines_inventory_observation(bytes: &[u8], root_sha: &str, members: &[ContainerMember]) -> Result<Json, String> {
    let mut cursor = 0usize;
    let mut region_order = Vec::with_capacity(members.len());
    for member in members {
        if member.kind != "file" { return Err("iNES reconstruction contains a non-file region".into()); }
        let end = cursor.checked_add(member.bytes.len()).ok_or("iNES reconstruction extent overflows")?;
        if bytes.get(cursor..end) != Some(member.bytes.as_slice()) {
            return Err("iNES reconstruction differs from the source".into());
        }
        cursor = end;
        region_order.push(member.path.clone());
    }
    if region_order.len() < 2 || cursor != bytes.len() || super::sha256(bytes) != root_sha {
        return Err("iNES reconstruction differs from the source".into());
    }
    Ok(super::object(vec![
        ("header", ines_header_observation(bytes)?),
        ("reconstruction", super::object(vec![
            ("region_order", super::strings(region_order)),
            ("bytes", super::integer(cursor)),
            ("sha256", super::text(root_sha)),
            ("verified", Bool(true)),
        ])),
    ]))
}

// The 0xcafebabe magic is shared by a universal Mach-O container and a JVM
// class file, so the magic alone does not identify either one. A universal
// container is read structurally instead: word two is the slice count, the
// slice table must lie inside the file, every slice must lie inside the file,
// and every slice must begin with a thin Mach-O image, which is what a
// universal container holds. A class file has no slice table, so it cannot
// pass this reading.
struct UniversalSlice {
    cpu: u32,
    subtype: u32,
    offset: usize,
    length: usize,
}

fn thin_macho_magic(bytes: &[u8], at: usize) -> bool {
    let Some(start) = at.checked_add(4).and_then(|end| bytes.get(at..end)) else { return false; };
    matches!(start, [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xce] | [0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf])
}

fn universal_macho_slices(bytes: &[u8]) -> Result<Vec<UniversalSlice>, String> {
    let (little, wide) = match bytes.get(..4) {
        Some([0xca, 0xfe, 0xba, 0xbe]) => (false, false),
        Some([0xbe, 0xba, 0xfe, 0xca]) => (true, false),
        Some([0xca, 0xfe, 0xba, 0xbf]) => (false, true),
        Some([0xbf, 0xba, 0xfe, 0xca]) => (true, true),
        _ => return Err("Malformed universal Mach-O signature".into()),
    };
    let count = super::read_u32(bytes, 4, little).ok_or("Truncated universal Mach-O header")? as usize;
    let entry_size = if wide { 32usize } else { 20usize };
    if count == 0 || count > 4096 { return Err("Universal Mach-O slice count is outside the supported structural bound".into()); }
    let table_end = 8usize.checked_add(count.checked_mul(entry_size).ok_or("Universal Mach-O table size overflow")?).ok_or("Universal Mach-O table size overflow")?;
    if table_end > bytes.len() { return Err("Truncated universal Mach-O slice table".into()); }
    let mut table = Vec::with_capacity(count);
    for index in 0..count {
        let at = 8 + index * entry_size;
        let cpu = super::read_u32(bytes, at, little).ok_or("Truncated universal Mach-O CPU type")?;
        let subtype = super::read_u32(bytes, at + 4, little).ok_or("Truncated universal Mach-O CPU subtype")?;
        let (offset, length) = if wide {
            (super::read_u64(bytes, at + 8, little), super::read_u64(bytes, at + 16, little))
        } else {
            (super::read_u32(bytes, at + 8, little).map(u64::from), super::read_u32(bytes, at + 12, little).map(u64::from))
        };
        let (offset, length) = (usize::try_from(offset.ok_or("Truncated universal Mach-O slice offset")?).map_err(|_| "Universal Mach-O slice offset is too large")?,
            usize::try_from(length.ok_or("Truncated universal Mach-O slice size")?).map_err(|_| "Universal Mach-O slice size is too large")?);
        let end = offset.checked_add(length).ok_or("Universal Mach-O slice extent overflow")?;
        if offset < table_end || length == 0 || end > bytes.len() { return Err("Universal Mach-O slice lies outside the container".into()); }
        if !thin_macho_magic(bytes, offset) { return Err("Universal Mach-O slice does not begin with a thin Mach-O image".into()); }
        table.push(UniversalSlice { cpu, subtype, offset, length });
    }
    Ok(table)
}

// A JVM class file and a universal Mach-O container carry the same magic, and
// they are told apart at word two. A class file stores a class file version
// there, whose major half is 45 to 69. A universal Mach-O stores a slice
// count there, which is bounded to 4096 slices and therefore leaves the major
// half of that word at zero. The two readings cannot both hold, so a file
// whose second word names a class file version is not a universal container.
fn java_class_file_version(bytes: &[u8]) -> Option<(u16, u16)> {
    if bytes.len() < 10 || bytes.get(..4)? != b"\xca\xfe\xba\xbe" { return None; }
    let minor = u16::from_be_bytes([bytes[4], bytes[5]]);
    let major = u16::from_be_bytes([bytes[6], bytes[7]]);
    if !(45..=69).contains(&major) { return None; }
    Some((major, minor))
}

fn read_universal_macho(bytes: &[u8]) -> Result<ContainerRead, String> {
    let table = universal_macho_slices(bytes)?;
    let mut slices = Vec::with_capacity(table.len());
    let mut ranges = Vec::with_capacity(table.len());
    for (index, slice) in table.iter().enumerate() {
        let (cpu, subtype) = (slice.cpu, slice.subtype);
        let (offset, length) = (slice.offset, slice.length);
        let end = offset + length;
        let arch = match (cpu, subtype & 0x00ff_ffff) {
            (7, _) => "x86", (0x0100_0007, _) => "x86_64", (12, _) => "arm", (0x0100_000c, 2) => "arm64e", (0x0100_000c, _) => "arm64", _ => "unknown",
        };
        let layout = super::image_layout(&bytes[offset..end]).map_err(|error| format!("Invalid {arch} universal Mach-O slice: {error}"))?;
        let expected_cpu = match layout.architecture { "x86" => 7, "x86_64" => 0x0100_0007, "arm" => 12, "arm64" => 0x0100_000c, _ => cpu };
        if expected_cpu != cpu { return Err("Universal Mach-O CPU metadata disagrees with its slice header".into()); }
        ranges.push((offset, end));
        slices.push(member_range(bytes, format!("slices/{arch}-{index}.macho"), offset, length)?);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) { return Err("Universal Mach-O slices overlap".into()); }
    Ok(container_read(slices, "unknown", vec![
        "Only declared universal Mach-O slices are materialized; architecture-table padding and bytes outside slices are not occurrences.".into(),
        "Slice CPU declarations are checked against each thin Mach-O header; code signing and load-command semantics are not verified.".into(),
    ]))
}

fn read_uf2(bytes: &[u8]) -> Result<ContainerRead, String> {
    const BLOCK: usize = 512;
    const MAGIC_END: u32 = 0x0ab16f30;
    if bytes.is_empty() || bytes.len() % BLOCK != 0 { return Err("UF2 input length is not a positive multiple of 512 bytes".into()); }
    let mut expected_total = None;
    let mut block_numbers = HashSet::new();
    let mut regions = BTreeMap::<Option<u32>, BTreeMap<u64, u8>>::new();
    let mut skipped_non_flash = false;
    for (index, block) in bytes.chunks_exact(BLOCK).enumerate() {
        let word = |at| read_le32(block, at).map(|value| value as u32);
        if word(0) != Some(0x0a324655) || word(4) != Some(0x9e5d5157) || word(508) != Some(MAGIC_END) {
            return Err(format!("Malformed UF2 block at file offset {}", index * BLOCK));
        }
        let flags = word(8).ok_or("Truncated UF2 flags")?;
        let target = u64::from(word(12).ok_or("Truncated UF2 target address")?);
        let payload_size = word(16).ok_or("Truncated UF2 payload size")? as usize;
        let number = word(20).ok_or("Truncated UF2 block number")?;
        let total = word(24).ok_or("Truncated UF2 block count")?;
        let file_size = word(28).ok_or("Truncated UF2 family identifier")?;
        if total == 0 || number >= total || payload_size > 476 { return Err(format!("Invalid UF2 block dimensions at file offset {}", index * BLOCK)); }
        if expected_total.replace(total).is_some_and(|prior| prior != total) { return Err("UF2 blocks disagree about the total block count".into()); }
        if !block_numbers.insert(number) { return Err(format!("UF2 repeats block number {number}")); }
        if flags & 1 != 0 { skipped_non_flash = true; continue; }
        let family = if flags & 0x2000 != 0 { Some(file_size) } else { None };
        let target_end = target.checked_add(payload_size as u64).ok_or("UF2 address range overflow")?;
        let region = regions.entry(family).or_default();
        for (relative, byte) in block[32..32 + payload_size].iter().enumerate() {
            let address = target + relative as u64;
            if let Some(existing) = region.insert(address, *byte) {
                if existing != *byte { return Err(format!("UF2 blocks disagree at address 0x{address:08x}")); }
            }
        }
        let _ = target_end;
    }
    let complete = expected_total == Some(block_numbers.len() as u32) && !skipped_non_flash;
    let mut members = Vec::new();
    for (family, values) in regions {
        let Some((&first, _)) = values.first_key_value() else { continue };
        let mut start = first;
        let mut previous = first;
        let mut data = vec![values[&first]];
        let mut ordinal = 0usize;
        for (&address, &byte) in values.iter().skip(1) {
            if address == previous + 1 {
                data.push(byte);
            } else {
                let family_dir = family.map(|id| format!("family-0x{id:08x}")).unwrap_or_else(|| "no-family".into());
                members.push(crate::ipa::Member { path: format!("{family_dir}/region-{ordinal:04}-0x{start:08x}-0x{:08x}.bin", previous.saturating_add(1)), bytes: data });
                ordinal += 1;
                start = address;
                data = vec![byte];
            }
            previous = address;
        }
        let family_dir = family.map(|id| format!("family-0x{id:08x}")).unwrap_or_else(|| "no-family".into());
        members.push(crate::ipa::Member { path: format!("{family_dir}/region-{ordinal:04}-0x{start:08x}-0x{:08x}.bin", previous.saturating_add(1)), bytes: data });
    }
    Ok(container_read(members, if complete { "complete" } else { "unknown" }, vec![
        "UF2 family IDs and target addresses are declarations; CPU, byte order, memory map and entry point are not established.".into(),
        "Address gaps remain separate regions and are not filled with zero bytes.".into(),
        if complete { "All declared UF2 blocks were present and main-flash payload ranges were decoded.".into() }
        else { "Block counts indicate missing blocks or non-main-flash blocks were omitted; only observed main-flash ranges are materialized.".into() },
    ]))
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte { b'0'..=b'9' => Some(byte - b'0'), b'a'..=b'f' => Some(byte - b'a' + 10), b'A'..=b'F' => Some(byte - b'A' + 10), _ => None }
}

fn decode_hex_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() % 2 != 0 { return Err("Hex record has an odd number of digits".into()); }
    let mut decoded = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_digit(pair[0]).ok_or("Hex record contains a non-hexadecimal character")?;
        let low = hex_digit(pair[1]).ok_or("Hex record contains a non-hexadecimal character")?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn address_regions(values: BTreeMap<u64, u8>, prefix: &str) -> Vec<crate::ipa::Member> {
    let mut result = Vec::new();
    let mut iter = values.into_iter();
    let Some((mut start, first)) = iter.next() else { return result };
    let mut previous = start;
    let mut data = vec![first];
    let mut ordinal = 0usize;
    for (address, byte) in iter {
        if address == previous + 1 { data.push(byte); }
        else {
            result.push(crate::ipa::Member { path: format!("{prefix}/region-{ordinal:04}-0x{start:08x}-0x{:08x}.bin", previous + 1), bytes: data });
            ordinal += 1;
            start = address;
            data = vec![byte];
        }
        previous = address;
    }
    result.push(crate::ipa::Member { path: format!("{prefix}/region-{ordinal:04}-0x{start:08x}-0x{:08x}.bin", previous + 1), bytes: data });
    result
}

fn read_hex_records(bytes: &[u8], s_record: bool) -> Result<ContainerRead, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Hex-record image is not UTF-8")?;
    let mut values = BTreeMap::<u64, u8>::new();
    let mut base = 0u64;
    let mut terminated = false;
    let mut records = 0usize;
    for (line_index, raw) in text.lines().enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() { continue; }
        if terminated { return Err(format!("Record follows the end record at line {}", line_index + 1)); }
        if s_record {
            let bytes_line = line.as_bytes();
            if bytes_line.len() < 4 || bytes_line[0] != b'S' || !matches!(bytes_line[1], b'0'..=b'9') { return Err(format!("Malformed S-record at line {}", line_index + 1)); }
            let kind = bytes_line[1];
            let record = decode_hex_bytes(&bytes_line[2..]).map_err(|error| format!("Line {}: {error}", line_index + 1))?;
            if record.is_empty() || record[0] as usize != record.len() - 1 || record.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0xff {
                return Err(format!("S-record count or checksum is invalid at line {}", line_index + 1));
            }
            let address_bytes = match kind { b'0' | b'1' | b'5' | b'9' => 2usize, b'2' | b'6' | b'8' => 3usize, b'3' | b'7' => 4usize, _ => return Err(format!("Unsupported S-record type at line {}", line_index + 1)) };
            if record.len() < address_bytes + 2 { return Err(format!("Truncated S-record at line {}", line_index + 1)); }
            let address = record[1..1 + address_bytes].iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
            let data_end = record.len() - 1;
            let data = &record[1 + address_bytes..data_end];
            if matches!(kind, b'1' | b'2' | b'3') {
                for (index, byte) in data.iter().enumerate() {
                    let at = address.checked_add(index as u64).ok_or("S-record address overflow")?;
                    if let Some(previous) = values.insert(at, *byte) { if previous != *byte { return Err(format!("Conflicting S-record data at address 0x{at:x}")); } }
                }
            } else if matches!(kind, b'7' | b'8' | b'9') { terminated = true; }
            records += 1;
        } else {
            let raw_line = line.as_bytes();
            if raw_line.first() != Some(&b':') { return Err(format!("Malformed Intel HEX record at line {}", line_index + 1)); }
            let record = decode_hex_bytes(&raw_line[1..]).map_err(|error| format!("Line {}: {error}", line_index + 1))?;
            if record.len() < 5 || usize::from(record[0]) != record.len() - 5 || record.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
                return Err(format!("Intel HEX byte count or checksum is invalid at line {}", line_index + 1));
            }
            let offset = u64::from(u16::from_be_bytes([record[1], record[2]]));
            let kind = record[3];
            let data = &record[4..record.len() - 1];
            match kind {
                0 => for (index, byte) in data.iter().enumerate() {
                    let at = base.checked_add(offset).and_then(|value| value.checked_add(index as u64)).ok_or("Intel HEX address overflow")?;
                    if at > u64::from(u32::MAX) { return Err("Intel HEX address exceeds 32-bit address space".into()); }
                    if let Some(previous) = values.insert(at, *byte) { if previous != *byte { return Err(format!("Conflicting Intel HEX data at address 0x{at:x}")); } }
                },
                1 if data.is_empty() && offset == 0 => terminated = true,
                2 if data.len() == 2 && offset == 0 => base = u64::from(u16::from_be_bytes([data[0], data[1]])) << 4,
                4 if data.len() == 2 && offset == 0 => base = u64::from(u16::from_be_bytes([data[0], data[1]])) << 16,
                3 | 5 if data.len() == 4 => {},
                1 | 2 | 3 | 4 | 5 => return Err(format!("Intel HEX record type {kind} has invalid dimensions at line {}", line_index + 1)),
                _ => return Err(format!("Unsupported Intel HEX record type {kind} at line {}", line_index + 1)),
            }
            records += 1;
        }
    }
    if records == 0 { return Err("Hex-record image contains no records".into()); }
    if !terminated { return Err("Hex-record image is missing its termination record".into()); }
    let members = address_regions(values, if s_record { "srec" } else { "intel-hex" });
    Ok(container_read(members, "complete", vec![
        "Address-contiguous data records are materialized as separate regions; gaps are unwritten, not zero.".into(),
        "The record start address is retained by the output path and does not establish CPU, byte order, memory map or executability.".into(),
    ]))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 { crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1))); }
    }
    !crc
}

fn read_uimage(bytes: &[u8]) -> Result<ContainerRead, String> {
    if bytes.len() < 64 { return Err("Truncated uImage header".into()); }
    if super::read_u32(bytes, 0, false) != Some(0x2705_1956) { return Err("Malformed uImage magic".into()); }
    let expected_header_crc = super::read_u32(bytes, 4, false).ok_or("Truncated uImage header CRC")?;
    let mut header = bytes[..64].to_vec();
    header[4..8].fill(0);
    let observed_header_crc = crc32(&header);
    if observed_header_crc != expected_header_crc { return Err(format!("uImage header CRC32 mismatch: declared 0x{expected_header_crc:08x}, computed 0x{observed_header_crc:08x}")); }
    let payload_size = super::read_u32(bytes, 12, false).ok_or("Truncated uImage payload size")? as usize;
    let expected_data_crc = super::read_u32(bytes, 24, false).ok_or("Truncated uImage data CRC")?;
    let payload_end = 64usize.checked_add(payload_size).ok_or("uImage payload extent overflow")?;
    let payload = bytes.get(64..payload_end).ok_or("uImage payload is truncated")?;
    let observed_data_crc = crc32(payload);
    if observed_data_crc != expected_data_crc { return Err(format!("uImage data CRC32 mismatch: declared 0x{expected_data_crc:08x}, computed 0x{observed_data_crc:08x}")); }
    let mut members = vec![member_range(bytes, "header.bin".into(), 0, 64)?, member_range(bytes, "payload.bin".into(), 64, payload_size)?];
    if bytes[30] == 4 {
        let mut table_at = 0usize;
        let mut sizes = Vec::new();
        loop {
            let size = super::read_u32(payload, table_at, false).ok_or("uImage multi-image size table is truncated")? as usize;
            table_at = table_at.checked_add(4).ok_or("uImage multi-image table overflow")?;
            if size == 0 { break; }
            if sizes.len() >= 65_536 { return Err("uImage multi-image count exceeds the structural limit".into()); }
            sizes.push(size);
        }
        let mut cursor = table_at;
        for (index, size) in sizes.iter().copied().enumerate() {
            let end = cursor.checked_add(size).ok_or("uImage sub-image extent overflow")?;
            if end > payload.len() { return Err(format!("uImage sub-image {index} extends beyond the stored payload")); }
            members.push(crate::ipa::Member { path: format!("image-{index}.bin"), bytes: payload[cursor..end].to_vec() });
            cursor = end.checked_add(3).ok_or("uImage sub-image padding overflow")? & !3;
            if cursor > payload.len() { return Err(format!("uImage sub-image {index} alignment padding exceeds the payload")); }
        }
    }
    if payload_end < bytes.len() { members.push(member_range(bytes, "trailing.bin".into(), payload_end, bytes.len() - payload_end)?); }
    Ok(container_read(members, "complete", vec![
        "The legacy uImage header and payload CRC32 values were verified. Stored payload bytes are not decompressed or executed.".into(),
        if bytes[30] == 4 { "Multi-image children are split using the verified stored size table; payload.bin retains the complete original stored payload.".into() }
        else { "Payload type and compression fields are declarations; payload.bin retains the stored bytes.".into() },
    ]))
}

fn read_le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn read_be32(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

fn read_be64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn span_end(offset: usize, size: usize, label: &str) -> Result<usize, String> {
    offset.checked_add(size).ok_or_else(|| format!("{label} extent overflows"))
}

fn add_member_range(
    members: &mut Vec<ContainerMember>,
    carrier: &[u8],
    path: String,
    offset: usize,
    size: usize,
) -> Result<(), String> {
    let end = span_end(offset, size, &path)?;
    let value = carrier.get(offset..end).ok_or_else(|| format!("{path} range extends beyond the selected file"))?;
    members.push(ContainerMember::file(path, value.to_vec()));
    Ok(())
}

fn align_extent(value: usize, alignment: usize) -> Result<usize, String> {
    if alignment == 0 || !alignment.is_power_of_two() { return Err("invalid component alignment".into()); }
    value.checked_add(alignment - 1).map(|aligned| aligned & !(alignment - 1)).ok_or_else(|| "aligned component extent overflows".into())
}

fn read_android_boot(bytes: &[u8]) -> Result<ContainerRead, String> {
    let mut members = Vec::new();
    let mut limitations = vec![
        "Android boot component bytes are inventoried as stored; compression is not decoded and the image is not executed.".to_string(),
        "The AVB footer, v4 signature, and boot trust chain are not cryptographically verified.".to_string(),
    ];
    if bytes.starts_with(b"ANDROID!") {
        if bytes.len() < 44 { return Err("Truncated Android boot header".into()); }
        let version = read_le32(bytes, 40).ok_or("Truncated Android boot header version")?;
        if version > 4 { return Err(format!("Unsupported Android boot header version {version}")); }
        let (page, header_size) = if version <= 2 {
            let page = read_le32(bytes, 36).ok_or("Truncated Android boot page size")?;
            if !(2048..=65536).contains(&page) || !page.is_power_of_two() { return Err(format!("Invalid Android boot page size {page}")); }
            let header_size = match version { 0 => 1632, 1 => 1648, _ => 1660 };
            (page, header_size)
        } else {
            let header_size = read_le32(bytes, 20).ok_or("Truncated Android boot header size")?;
            let minimum = if version == 3 { 1580 } else { 1584 };
            if header_size < minimum || header_size > 1024 * 1024 { return Err(format!("Invalid Android boot v{version} header size {header_size}")); }
            (4096, header_size)
        };
        if bytes.len() < header_size { return Err(format!("Android boot header is truncated: {} bytes available, {header_size} required", bytes.len())); }
        let mut cursor = page;
        let mut data_end = header_size;
        let kernel = read_le32(bytes, 8).ok_or("Truncated Android kernel size")?;
        let ramdisk = read_le32(bytes, 12).ok_or("Truncated Android ramdisk size")?;
        let mut add_component = |members: &mut Vec<ContainerMember>, path: &str, at: usize, size: usize| -> Result<usize, String> {
            if size == 0 { return Ok(at); }
            let end = span_end(at, size, path)?;
            add_member_range(members, bytes, path.to_string(), at, size)?;
            data_end = data_end.max(end);
            align_extent(end, page)
        };
        cursor = add_component(&mut members, "kernel", cursor, kernel)?;
        cursor = add_component(&mut members, "ramdisk", cursor, ramdisk)?;
        if version <= 2 {
            let second = read_le32(bytes, 24).ok_or("Truncated Android second-stage size")?;
            cursor = add_component(&mut members, "second", cursor, second)?;
            if version >= 1 {
                let size = read_le32(bytes, 1632).ok_or("Truncated recovery_dtbo size")?;
                let offset = usize::try_from(read_le64(bytes, 1636).ok_or("Truncated recovery_dtbo offset")?).map_err(|_| "recovery_dtbo offset exceeds the host range")?;
                if size > 0 {
                    let at = if offset == 0 { cursor } else { offset };
                    cursor = add_component(&mut members, "recovery_dtbo", at, size)?.max(cursor);
                }
            }
            if version >= 2 {
                let size = read_le32(bytes, 1648).ok_or("Truncated Android DTB size")?;
                add_component(&mut members, "dtb", cursor, size)?;
            }
        } else if version == 4 {
            let signature = read_le32(bytes, 1580).ok_or("Truncated Android v4 signature size")?;
            add_component(&mut members, "signature", cursor, signature)?;
        }
        drop(add_component);
        if data_end > bytes.len() { return Err(format!("Android boot components end at byte {data_end}, beyond the {}-byte file", bytes.len())); }
        if bytes.len() > data_end { limitations.push(format!("{} trailing byte(s) after the declared Android boot components were not interpreted.", bytes.len() - data_end)); }
        Ok(ContainerRead { members, coverage: "complete", limitations })
    } else if bytes.starts_with(b"VNDRBOOT") {
        if bytes.len() < 12 { return Err("Truncated vendor_boot header".into()); }
        let version = read_le32(bytes, 8).ok_or("Truncated vendor_boot version")?;
        if version != 3 && version != 4 { return Err(format!("Unsupported vendor_boot header version {version}")); }
        let page = read_le32(bytes, 12).ok_or("Truncated vendor_boot page size")?;
        if !(2048..=65536).contains(&page) || !page.is_power_of_two() { return Err(format!("Invalid vendor_boot page size {page}")); }
        let minimum = if version == 3 { 2112 } else { 2128 };
        let header_size = read_le32(bytes, 2096).ok_or("Truncated vendor_boot header size")?;
        if header_size < minimum || header_size > 1024 * 1024 { return Err(format!("Invalid vendor_boot header size {header_size}")); }
        if bytes.len() < header_size { return Err("Truncated vendor_boot header".into()); }
        let mut cursor = align_extent(header_size, page)?;
        let mut data_end = header_size;
        let ramdisk_size = read_le32(bytes, 24).ok_or("Truncated vendor ramdisk size")?;
        let section_start = cursor;
        let section_end = span_end(section_start, ramdisk_size, "vendor ramdisk")?;
        if section_end > bytes.len() { return Err("Vendor ramdisk extends beyond the file".into()); }
        if ramdisk_size > 0 { data_end = data_end.max(section_end); }
        let table_end;
        if version == 3 && ramdisk_size > 0 {
            add_member_range(&mut members, bytes, "vendor_ramdisk".into(), section_start, ramdisk_size)?;
        }
        cursor = align_extent(section_end, page)?;
        let dtb_size = read_le32(bytes, 2100).ok_or("Truncated vendor DTB size")?;
        if dtb_size > 0 {
            let end = span_end(cursor, dtb_size, "vendor DTB")?;
            add_member_range(&mut members, bytes, "dtb".into(), cursor, dtb_size)?;
            data_end = data_end.max(end);
            cursor = align_extent(end, page)?;
        }
        if version == 4 {
            let table_size = read_le32(bytes, 2112).ok_or("Truncated vendor ramdisk table size")?;
            let count = read_le32(bytes, 2116).ok_or("Truncated vendor ramdisk table count")?;
            let entry_size = read_le32(bytes, 2120).ok_or("Truncated vendor ramdisk entry size")?;
            let bootconfig_size = read_le32(bytes, 2124).ok_or("Truncated vendor bootconfig size")?;
            if count > 4096 || entry_size > 4096 || (count > 0 && entry_size < 108) { return Err("Vendor ramdisk table exceeds its structural limits".into()); }
            if count.checked_mul(entry_size) != Some(table_size) { return Err("Vendor ramdisk table size disagrees with its entry count".into()); }
            table_end = span_end(cursor, table_size, "vendor ramdisk table")?;
            if table_end > bytes.len() { return Err("Vendor ramdisk table extends beyond the file".into()); }
            if table_size > 0 { data_end = data_end.max(table_end); }
            if ramdisk_size > 0 {
                if count == 0 {
                    add_member_range(&mut members, bytes, "vendor_ramdisk".into(), section_start, ramdisk_size)?;
                    limitations.push("Vendor ramdisk section bytes outside the ramdisk table were not exposed as entries.".into());
                } else {
                    let mut used = HashSet::new();
                    let mut ranges = Vec::new();
                    for index in 0..count {
                        let base = cursor + index * entry_size;
                        let size = read_le32(bytes, base).ok_or("Truncated vendor ramdisk table entry")?;
                        let offset = read_le32(bytes, base + 4).ok_or("Truncated vendor ramdisk table entry")?;
                        if offset > ramdisk_size || size > ramdisk_size - offset { return Err(format!("Vendor ramdisk table entry {index} exceeds its section")); }
                        if size == 0 { continue; }
                        let at = section_start.checked_add(offset).ok_or("Vendor ramdisk table offset overflow")?;
                        ranges.push((at, at + size, index));
                        let name_field = bytes.get(base + 12..base + 44).ok_or("Truncated vendor ramdisk name")?;
                        let name_end = name_field.iter().position(|byte| *byte == 0).unwrap_or(name_field.len());
                        let raw_name = std::str::from_utf8(&name_field[..name_end]).ok().filter(|name| !name.is_empty() && *name != "." && *name != ".." && !name.contains('/') && !name.contains('\\'));
                        let base_name = raw_name.map(str::to_string).unwrap_or_else(|| format!("ramdisk-{index}"));
                        let mut unique = base_name.clone();
                        if used.contains(&unique) { unique = format!("{base_name}-{index}"); }
                        let mut suffix = 2usize;
                        while used.contains(&unique) { unique = format!("{base_name}-{index}-{suffix}"); suffix += 1; }
                        used.insert(unique.clone());
                        add_member_range(&mut members, bytes, format!("vendor_ramdisk/{unique}"), at, size)?;
                    }
                    ranges.sort_by_key(|range| range.0);
                    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) { return Err("Vendor ramdisk table entries overlap".into()); }
                    let total = ranges.iter().map(|range| range.1 - range.0).sum::<usize>();
                    if total != ramdisk_size { limitations.push("Vendor ramdisk section contains bytes outside declared table fragments.".into()); }
                }
            }
            cursor = align_extent(table_end, page)?;
            if bootconfig_size > 0 {
                let end = span_end(cursor, bootconfig_size, "vendor bootconfig")?;
                add_member_range(&mut members, bytes, "bootconfig".into(), cursor, bootconfig_size)?;
                data_end = data_end.max(end);
                align_extent(end, page)?;
            }
        }
        if data_end > bytes.len() { return Err("Vendor boot components extend beyond the file".into()); }
        if bytes.len() > data_end { limitations.push(format!("{} trailing byte(s) after the declared vendor_boot components were not interpreted.", bytes.len() - data_end)); }
        Ok(ContainerRead { members, coverage: "complete", limitations })
    } else {
        Err("Android boot image magic is not ANDROID! or VNDRBOOT".into())
    }
}

fn read_dfuse(bytes: &[u8]) -> Result<ContainerRead, String> {
    const SUFFIX: usize = 16;
    const TARGET_PREFIX: usize = 274;
    const MAX_ELEMENTS: usize = 65_536;
    if bytes.len() > 128 * 1024 * 1024 { return Err("DfuSe input exceeds the fixed 128 MiB reader ceiling".into()); }
    if bytes.len() < 27 || !bytes.starts_with(b"DfuSe\x01") { return Err("DfuSe prefix or suffix is truncated".into()); }
    let suffix = bytes.len() - SUFFIX;
    if bytes.get(suffix + 8..suffix + 11) != Some(b"UFD") || read_le16(bytes, suffix + 6) != Some(0x011a) || bytes[suffix + 11] != 16 {
        return Err("DfuSe requires a DFU 1.1a UFD suffix".into());
    }
    let declared_image_size = read_le32(bytes, 6).ok_or("Truncated DfuSe image size")?;
    if declared_image_size != suffix && declared_image_size != bytes.len() { return Err("DfuSe declared image size does not match its suffix or file length".into()); }
    let declared_crc = read_le32(bytes, suffix + 12).ok_or("Truncated DfuSe CRC")? as u32;
    let observed_crc = !crc32(&bytes[..bytes.len() - 4]);
    let target_count = bytes[10] as usize;
    let mut offset = 11usize;
    let mut element_count = 0usize;
    let mut members = Vec::new();
    let mut limitations = Vec::new();
    let mut ranges: Vec<(u8, u64, u64, String)> = Vec::new();
    for target_index in 0..target_count {
        if offset.checked_add(TARGET_PREFIX).filter(|end| *end <= suffix).is_none() { return Err(format!("DfuSe target {target_index} prefix is truncated")); }
        if bytes.get(offset..offset + 6) != Some(b"Target") { return Err(format!("DfuSe target {target_index} has no Target signature")); }
        let alternate = bytes[offset + 6];
        let named = read_le32(bytes, offset + 7).unwrap_or(0) != 0;
        let target_name_bytes = &bytes[offset + 11..offset + 266];
        let name_end = target_name_bytes.iter().position(|byte| *byte == 0).unwrap_or(target_name_bytes.len());
        let target_name: String = target_name_bytes[..name_end].iter().copied().map(char::from).collect();
        let body_size = read_le32(bytes, offset + 266).ok_or("Truncated DfuSe target size")?;
        let count = read_le32(bytes, offset + 270).ok_or("Truncated DfuSe element count")?;
        let body_start = offset + TARGET_PREFIX;
        let body_end = span_end(body_start, body_size, "DfuSe target body")?;
        if body_end > suffix { return Err(format!("DfuSe target {target_index} exceeds the image")); }
        let mut cursor = body_start;
        for element_index in 0..count {
            if cursor.checked_add(8).filter(|end| *end <= body_end).is_none() { return Err(format!("DfuSe target {target_index} element {element_index} header is truncated")); }
            let address = read_le32(bytes, cursor).ok_or("Truncated DfuSe element address")? as u64;
            let size = read_le32(bytes, cursor + 4).ok_or("Truncated DfuSe element length")?;
            let data_start = cursor + 8;
            let data_end = span_end(data_start, size, "DfuSe element")?;
            if data_end > body_end { return Err(format!("DfuSe target {target_index} element {element_index} exceeds its target")); }
            let address_end = address.checked_add(size as u64).ok_or("DfuSe element address wraps" )?;
            if address_end > 0x1_0000_0000 { return Err(format!("DfuSe target {target_index} element {element_index} wraps the 32-bit address space")); }
            element_count += 1;
            if size > 0 {
                if members.len() >= MAX_ELEMENTS { return Err("DfuSe contains more than 65,536 non-empty elements".into()); }
                let path = format!("target-{target_index}/element-{element_index}-0x{address:08x}-0x{:08x}", address_end - 1);
                add_member_range(&mut members, bytes, path.clone(), data_start, size)?;
                ranges.push((alternate, address, address_end, path));
            }
            cursor = data_end;
        }
        if cursor != body_end { return Err(format!("DfuSe target {target_index} body has {} unaccounted byte(s)", body_end - cursor)); }
        if count == 0 { limitations.push(format!("DfuSe target {target_index} (alternate setting {alternate}, name {}) declares no elements.", if named { target_name } else { String::new() })); }
        offset = body_end;
    }
    if offset != suffix { return Err("DfuSe target extents do not end at the DFU suffix".into()); }
    ranges.sort_by_key(|range| (range.0, range.1));
    let mut prior: Option<(u8, u64, u64, String)> = None;
    for range in &ranges {
        if let Some(previous) = &prior {
            if previous.0 == range.0 && range.1 < previous.2 {
                limitations.push(format!("DfuSe element {} overlaps {} in alternate setting {}.", range.3, previous.3, range.0));
            }
            if previous.0 != range.0 || range.2 > previous.2 { prior = Some(range.clone()); }
        } else { prior = Some(range.clone()); }
    }
    if declared_crc != observed_crc {
        limitations.push(format!("DfuSe suffix CRC32 mismatch: declared 0x{declared_crc:08x}, observed 0x{observed_crc:08x}; element bytes remain observed-untrusted."));
    }
    limitations.push(format!("DfuSe declared {target_count} target(s), {element_count} element(s), and {} non-empty address regions; device-memory semantics and firmware execution are not inferred.", members.len()));
    Ok(ContainerRead { members, coverage: "complete", limitations })
}

fn looks_like_esp_image(bytes: &[u8]) -> bool {
    if bytes.len() < 32 || bytes[0] != 0xe9 || !(1..=16).contains(&bytes[1]) { return false; }
    let mut cursor = 24usize;
    for _ in 0..bytes[1] {
        let Some(size) = read_le32(bytes, cursor + 4) else { return false };
        let Some(end) = cursor.checked_add(8).and_then(|start| start.checked_add(size)) else { return false };
        if end > bytes.len() { return false; }
        cursor = end;
    }
    true
}

#[derive(Clone)]
struct EspPartition { label: String, label_hex: Option<String>, label_valid: bool, type_code: usize, subtype: usize, flags: usize, offset: usize, size: usize, index: usize }

fn esp_partition_table(bytes: &[u8], table_at: usize) -> Option<(Vec<EspPartition>, usize)> {
    const ENTRY_BYTES: usize = 32;
    const ENTRY_LIMIT: usize = 96;
    let mut partitions = Vec::new();
    for slot in 0..ENTRY_LIMIT {
        let at = table_at.checked_add(slot.checked_mul(ENTRY_BYTES)?)?;
        let entry = bytes.get(at..at.checked_add(ENTRY_BYTES)?)?;
        match read_le16(entry, 0)? {
            0x50aa => {
                let label_bytes = &entry[12..28];
                let label_end = label_bytes.iter().position(|byte| *byte == 0).unwrap_or(label_bytes.len());
                let label_valid = std::str::from_utf8(&label_bytes[..label_end]).is_ok();
                let label = std::str::from_utf8(&label_bytes[..label_end]).unwrap_or("").to_owned();
                let label_hex = (!label_valid).then(|| super::hex(&label_bytes[..label_end]));
                partitions.push(EspPartition {
                    label, label_hex, label_valid,
                    type_code: entry[2] as usize,
                    subtype: entry[3] as usize,
                    flags: read_le32(entry, 28)?,
                    offset: read_le32(entry, 4)?,
                    size: read_le32(entry, 8)?,
                    index: partitions.len(),
                });
            }
            0xebeb => (),
            0xffff if entry[2] == 0xff && entry[3] == 0xff && !partitions.is_empty() => {
                return Some((partitions, (slot + 1) * ENTRY_BYTES));
            }
            _ => return None,
        }
    }
    None
}

fn esp_table_md5(bytes: &[u8], table_at: usize, table_length: usize) -> Result<(String, Json, Json, usize), String> {
    const ENTRY: usize = 32;
    let mut stored = None;
    let mut computed = None;
    let mut checksum_slot = None;
    let mut after = 0usize;
    let mut repeated = false;
    for slot in 0..(table_length / ENTRY) {
        let at = table_at.checked_add(slot * ENTRY).ok_or("ESP partition table offset overflows")?;
        let row = bytes.get(at..at + ENTRY).ok_or("ESP partition table entry is truncated")?;
        match read_le16(row, 0) {
            Some(0xebeb) => {
                if checksum_slot.is_some() { repeated = true; }
                else {
                    checksum_slot = Some(slot);
                    stored = Some(super::hex(&row[16..32]));
                    let region = bytes.get(table_at..at).ok_or("ESP partition table MD5 range is truncated")?;
                    computed = Some(super::compression::md5_hex(region)?);
                }
            }
            Some(0x50aa) if checksum_slot.is_some() => after += 1,
            _ => (),
        }
    }
    let status = if repeated || stored.as_ref() != computed.as_ref() && stored.is_some() { "invalid" }
        else if stored.is_some() { "valid" } else { "absent" };
    Ok((status.to_owned(), stored.map(string).unwrap_or(Null), computed.map(string).unwrap_or(Null), after))
}

fn esp_type_name(kind: usize) -> Option<&'static str> {
    match kind { 0 => Some("app"), 1 => Some("data"), 2 => Some("bootloader"), 3 => Some("partition_table"), _ => None }
}

fn esp_subtype_name(kind: usize, subtype: usize) -> Option<String> {
    match kind {
        0 => match subtype { 0 => Some("factory".into()), 0x20 => Some("test".into()), 0x30 => Some("tee_0".into()), 0x31 => Some("tee_1".into()), 0x10..=0x1f => Some(format!("ota_{}", subtype - 0x10)), _ => None },
        1 => match subtype { 0 => Some("ota".into()), 1 => Some("phy".into()), 2 => Some("nvs".into()), 3 => Some("coredump".into()), 4 => Some("nvs_keys".into()), 5 => Some("efuse".into()), 6 => Some("undefined".into()), 0x80 => Some("esphttpd".into()), 0x81 => Some("fat".into()), 0x82 => Some("spiffs".into()), 0x83 => Some("littlefs".into()), 0x90 => Some("tee_ota".into()), _ => None },
        2 => match subtype { 0 => Some("primary".into()), 1 => Some("ota".into()), 2 => Some("recovery".into()), _ => None },
        3 => match subtype { 0 => Some("primary".into()), 1 => Some("ota".into()), _ => None },
        _ => None,
    }
}

fn esp_partition_metadata(partition: &EspPartition, bytes: &[u8]) -> Json {
    let end = partition.offset.checked_add(partition.size).unwrap_or(usize::MAX).min(bytes.len());
    let start = partition.offset.min(bytes.len());
    let available = bytes.get(start..end).unwrap_or(&[]);
    let mut first = None;
    let mut last = None;
    let mut written = 0usize;
    for (index, byte) in available.iter().enumerate() {
        if *byte != 0xff {
            written += 1;
            first.get_or_insert(index);
            last = Some(index);
        }
    }
    let (written_offset, written_end) = match (first, last) {
        (Some(first), Some(last)) => (number(first), number(last + 1)),
        _ => (Null, Null),
    };
    obj(vec![
        ("kind", string("esp-flash-partition")), ("index", number(partition.index)),
        ("label", if partition.label_valid { string(&partition.label) } else { Null }),
        ("label_hex", partition.label_hex.clone().map(string).unwrap_or(Null)),
        ("type", number(partition.type_code)), ("subtype", number(partition.subtype)),
        ("type_name", esp_type_name(partition.type_code).map(string).unwrap_or(Null)),
        ("subtype_name", esp_subtype_name(partition.type_code, partition.subtype).map(string).unwrap_or(Null)),
        ("flash_address", number(partition.offset)), ("size", number(partition.size)),
        ("encrypted", Json::Bool(partition.flags & 1 != 0)), ("readonly", Json::Bool(partition.flags & 2 != 0)),
        ("unknown_flags", number(partition.flags & !3)), ("written_offset", written_offset),
        ("written_end", written_end), ("written_bytes", number(written)),
    ])
}

fn esp_crc32_seeded(bytes: &[u8], seed: u32) -> u32 {
    let mut crc = !seed;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 { crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1))); }
    }
    !crc
}

fn esp_chip_name(chip_id: usize) -> Option<&'static str> {
    match chip_id {
        0 => Some("ESP32"), 2 => Some("ESP32-S2"), 5 => Some("ESP32-C3"), 9 => Some("ESP32-S3"),
        12 => Some("ESP32-C2"), 13 => Some("ESP32-C6"), 15 => Some("ESP32-H2"), 16 => Some("ESP32-P4"),
        18 => Some("ESP32-C5"), 20 => Some("ESP32-C61"), 21 => Some("ESP32-H21"), _ => None,
    }
}

fn esp_image_facts(bytes: &[u8]) -> Option<Json> {
    if !looks_like_esp_image(bytes) { return None; }
    let segment_count = *bytes.get(1)? as usize;
    let chip_id = read_le16(bytes, 12)?;
    let mut cursor = 24usize;
    let mut checksum = 0xefu8;
    let mut app = None;
    for _ in 0..segment_count {
        let size = read_le32(bytes, cursor + 4)?;
        let data_at = cursor.checked_add(8)?;
        let end = data_at.checked_add(size)?;
        let segment = bytes.get(data_at..end)?;
        for byte in segment { checksum ^= *byte; }
        if app.is_none() && segment.len() >= 176 {
            for relative in 0..=segment.len() - 176 {
                if read_le32(segment, relative) != Some(0xabcd_5432) { continue; }
                let c_string = |at: usize, size: usize| -> Option<String> {
                    let raw = segment.get(relative.checked_add(at)?..relative.checked_add(at)?.checked_add(size)?)?;
                    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
                    std::str::from_utf8(&raw[..end]).ok().map(str::to_owned)
                };
                app = Some(obj(vec![
                    ("secure_version", number(read_le32(segment, relative + 4)?)),
                    ("version", c_string(16, 32).map(string).unwrap_or(Null)),
                    ("project_name", c_string(48, 32).map(string).unwrap_or(Null)),
                    ("build_time", c_string(80, 16).map(string).unwrap_or(Null)),
                    ("build_date", c_string(96, 16).map(string).unwrap_or(Null)),
                    ("idf_version", c_string(112, 32).map(string).unwrap_or(Null)),
                    ("app_elf_sha256", segment.get(relative + 144..relative + 176).map(|raw| string(super::hex(raw))).unwrap_or(Null)),
                ]));
                break;
            }
        }
        cursor = end;
    }
    let checksum_at = align_extent(cursor.saturating_add(1), 16).ok()?.saturating_sub(1);
    let checksum_valid = bytes.get(checksum_at).is_some_and(|byte| *byte == checksum);
    let appended_hash = bytes.get(23).is_some_and(|flags| flags & 1 != 0);
    let hash_status = if appended_hash {
        let digest_at = checksum_at.checked_add(1)?;
        let stored = bytes.get(digest_at..digest_at.checked_add(32)?)?;
        Some(Json::Bool(super::sha256(&bytes[..digest_at]) == super::hex(stored)))
    } else { None };
    Some(obj(vec![
        ("kind", string("esp-image")), ("chip_id", number(chip_id)),
        ("chip_name", esp_chip_name(chip_id).map(string).unwrap_or(Null)),
        ("segment_count", number(segment_count)), ("entry_address", number(read_le32(bytes, 4)?)),
        ("flash_mode", number(*bytes.get(2)?)), ("flash_size_frequency", number(*bytes.get(3)?)),
        ("minimum_chip_revision", number(*bytes.get(14)?)),
        ("minimum_chip_revision_full", read_le16(bytes, 15).map(number).unwrap_or(Null)),
        ("maximum_chip_revision_full", read_le16(bytes, 17).map(number).unwrap_or(Null)),
        ("appended_sha256", Json::Bool(appended_hash)),
        ("checksum_valid", Json::Bool(checksum_valid)),
        ("appended_sha256_valid", hash_status.unwrap_or(Null)),
        ("app_descriptor", app.unwrap_or(Null)),
    ]))
}

fn esp_ota_record(bytes: &[u8], index: usize) -> Json {
    let sequence_bytes = &bytes[..4];
    let sequence = read_le32(bytes, 0).unwrap_or(0) as u32;
    let state = read_le32(bytes, 24).unwrap_or(0) as u32;
    let crc = read_le32(bytes, 28).unwrap_or(0) as u32;
    let crc_matches = esp_crc32_seeded(sequence_bytes, u32::MAX) == crc;
    let state_name = match state { 0 => Some("new"), 1 => Some("pending-verify"), 2 => Some("valid"), 3 => Some("invalid"), 4 => Some("aborted"), u32::MAX => Some("undefined"), _ => None };
    obj(vec![
        ("index", number(index)), ("ota_seq", number(sequence)), ("seq_label", string(super::hex(&bytes[4..24]))),
        ("ota_state", number(state)), ("state_name", state_name.map(string).unwrap_or(Null)), ("crc", number(crc)),
        ("crc_matches", Json::Bool(crc_matches)),
        ("valid", Json::Bool(sequence != u32::MAX && state != 3 && state != 4 && crc_matches)),
    ])
}

fn esp_flash_metadata(bytes: &[u8]) -> Result<Json, String> {
    const TABLE_AT: usize = 0x8000;
    const TABLE_SECTOR: usize = 0x1000;
    let (partitions, table_length) = esp_partition_table(bytes, TABLE_AT).ok_or("ESP flash image has no bounded partition table at the default 0x8000 offset")?;
    let (md5_status, md5_stored, md5_computed, entries_after_checksum) = esp_table_md5(bytes, TABLE_AT, table_length)?;
    let bootloader_end = TABLE_AT.min(bytes.len());
    let bootloader_image = bytes.get(0x1000..bootloader_end).and_then(esp_image_facts).map(|facts| obj(vec![
        ("flash_address", number(0x1000)), ("size", number(bootloader_end.saturating_sub(0x1000))),
        ("image", facts),
    ]));
    let mut apps = Vec::new();
    let mut chip_ids = Vec::new();
    if let Some(Obj(fields)) = &bootloader_image {
        if let Some(Obj(image)) = fields.get("image") {
            if let Some(Num(id)) = image.get("chip_id") { if let Ok(id) = id.parse::<usize>() { chip_ids.push(id); } }
        }
    }
    for partition in partitions.iter().filter(|partition| partition.type_code == 0) {
        let Some(end) = partition.offset.checked_add(partition.size).filter(|end| *end <= bytes.len()) else { continue };
        let Some(image) = esp_image_facts(&bytes[partition.offset..end]) else { continue };
        if let Obj(fields) = &image { if let Some(Num(id)) = fields.get("chip_id") { if let Ok(id) = id.parse::<usize>() { chip_ids.push(id); } } }
        apps.push(obj(vec![
            ("partition_index", number(partition.index)),
            ("label", if partition.label_valid { string(&partition.label) } else { Null }),
            ("type", number(partition.type_code)), ("subtype", number(partition.subtype)),
            ("flash_address", number(partition.offset)), ("size", number(partition.size)),
            ("image", image),
        ]));
    }
    chip_ids.sort_unstable();
    chip_ids.dedup();
    let chip = if chip_ids.len() == 1 {
        let id = chip_ids[0];
        obj(vec![("chip_id", number(id)), ("name", esp_chip_name(id).map(string).unwrap_or(Null)), ("consistency", string("all observed images agree"))])
    } else if chip_ids.len() > 1 {
        obj(vec![("chip_id", Null), ("name", Null), ("observed_chip_ids", Json::Arr(chip_ids.into_iter().map(number).collect())), ("consistency", string("images disagree"))])
    } else { Null };
    let mut factory = None;
    let mut otadata = None;
    let mut ota_slots = BTreeMap::<usize, usize>::new();
    let mut ota_app_count = 0usize;
    for partition in &partitions {
        if partition.type_code == 0 && partition.subtype == 0 { factory = Some(partition.index); }
        if partition.type_code == 1 && partition.subtype == 0 { otadata = Some(partition); }
        if partition.type_code == 0 && (0x10..=0x1f).contains(&partition.subtype) {
            ota_slots.insert(partition.subtype - 0x10, partition.index);
            ota_app_count += 1;
        }
    }
    let mut records = Vec::new();
    if let Some(data_part) = otadata {
        for index in 0..2 {
            let offset = index * 0x1000;
            if offset + 32 > data_part.size { continue; }
            let absolute = data_part.offset.checked_add(offset).ok_or("ESP OTA data offset overflows")?;
            if let Some(record) = bytes.get(absolute..absolute + 32) { records.push(esp_ota_record(record, index)); }
        }
    }
    let table_rejected = md5_status == "invalid";
    let mut basis;
    let mut active_record = Null;
    let mut slot = Null;
    let mut selected_index = Null;
    let mut assumptions = Vec::<String>::new();
    if table_rejected {
        basis = "none";
    } else if otadata.is_none() || otadata.is_some_and(|part| part.offset == 0) {
        basis = "no-otadata";
        selected_index = factory.map(number).unwrap_or(Null);
        assumptions.extend(["Anti-rollback, which compares the app's secure_version with eFuse, is not applied.".into(),
            "The selected app is not checked for a loadable image; the bootloader falls back to other partitions when it fails to load or is not declared.".into(),
            "Factory-reset and test-app GPIO holds and a wake from deep sleep, which can override the selection, are not applied.".into()]);
    } else if otadata.is_some_and(|part| part.size < 0x2000) {
        basis = "none";
    } else {
        let fallback = if let Some(index) = factory { basis = "factory-fallback"; selected_index = number(index); }
            else { basis = "ota_0-fallback"; slot = number(0); selected_index = ota_slots.get(&0).copied().map(number).unwrap_or(Null); };
        let _ = fallback;
        if ota_app_count > 0 {
            let valid = records.iter().filter(|record| matches!(record, Obj(fields) if fields.get("valid") == Some(&Json::Bool(true)))).collect::<Vec<_>>();
            if records.len() < 2 { basis = "unknown"; active_record = Null; slot = Null; selected_index = Null; }
            else if !valid.is_empty() {
                let chosen = if valid.len() > 1 {
                    let seq0 = match &valid[0] { Obj(fields) => fields.get("ota_seq").and_then(|value| if let Num(n) = value { n.parse::<u32>().ok() } else { None }).unwrap_or(0), _ => 0 };
                    let seq1 = match &valid[1] { Obj(fields) => fields.get("ota_seq").and_then(|value| if let Num(n) = value { n.parse::<u32>().ok() } else { None }).unwrap_or(0), _ => 0 };
                    if seq1 > seq0 { valid[1] } else { valid[0] }
                } else { valid[0] };
                if let Obj(fields) = chosen {
                    let seq = fields.get("ota_seq").and_then(|value| if let Num(n) = value { n.parse::<u32>().ok() } else { None }).unwrap_or(0);
                    let rec = fields.get("index").cloned().unwrap_or(Null);
                    let chosen_slot = seq.wrapping_sub(1) as usize % ota_app_count;
                    basis = "otadata"; active_record = rec; slot = number(chosen_slot); selected_index = ota_slots.get(&chosen_slot).copied().map(number).unwrap_or(Null);
                }
            }
        }
        if basis != "unknown" {
            assumptions.push("Records are used as written: the bootloader may first mark a pending-verify record aborted when app rollback is enabled.".into());
            assumptions.extend(["Anti-rollback, which compares the app's secure_version with eFuse, is not applied.".into(),
                "The selected app is not checked for a loadable image; the bootloader falls back to other partitions when it fails to load or is not declared.".into(),
                "Factory-reset and test-app GPIO holds and a wake from deep sleep, which can override the selection, are not applied.".into()]);
        }
    }
    let otadata_json = otadata.map(|part| obj(vec![("partition_index", number(part.index)), ("records", Json::Arr(records.clone()))])).unwrap_or(Null);
    let mut covered = vec![(TABLE_AT, TABLE_AT + TABLE_SECTOR)];
    if bytes.get(0x1000..TABLE_AT).is_some_and(looks_like_esp_image) { covered.push((0x1000usize, TABLE_AT)); }
    for partition in &partitions {
        let end = partition.offset.saturating_add(partition.size).min(bytes.len());
        if end > partition.offset { covered.push((partition.offset, end)); }
    }
    covered.sort_unstable();
    let mut gaps = Vec::new(); let mut cursor = 0usize;
    for (start, end) in covered {
        if start > cursor { gaps.push((cursor, start.min(bytes.len()))); }
        cursor = cursor.max(end);
    }
    if cursor < bytes.len() { gaps.push((cursor, bytes.len())); }
    let undescribed = gaps.into_iter().filter_map(|(start, end)| {
        bytes.get(start..end).and_then(|gap| gap.iter().position(|byte| *byte != 0xff).map(|first| obj(vec![("offset", number(start + first)), ("length", number(end.saturating_sub(start + first)))])))
    }).collect::<Vec<_>>();
    Ok(obj(vec![
        ("kind", string("esp-flash-image")), ("flash_offset", obj(vec![("value", number(0)), ("source", string("default"))])),
        ("chip", chip), ("bootloader", bootloader_image.unwrap_or(Null)),
        ("partition_table", obj(vec![("flash_address", number(TABLE_AT)), ("method", string("default")), ("partition_count", number(partitions.len())),
            ("md5", obj(vec![("status", string(md5_status)), ("stored", md5_stored), ("computed", md5_computed), ("entries_after_checksum", number(entries_after_checksum))]))])),
        ("partitions_outside_dump", Json::Arr(Vec::new())), ("apps", Json::Arr(apps)), ("otadata", otadata_json),
        ("boot_selection", obj(vec![("basis", string(basis)), ("active_record", active_record), ("slot", slot),
            ("partition_index", selected_index), ("assumptions", Json::Arr(assumptions.into_iter().map(Json::Str).collect())),
            ("running_partition", string("unknown"))])),
        ("undescribed", Json::Arr(undescribed)),
    ]))
}

fn looks_like_esp_flash_image(bytes: &[u8]) -> bool {
    esp_partition_table(bytes, 0x8000).is_some()
}

fn read_esp_flash_image(bytes: &[u8]) -> Result<ContainerRead, String> {
    const TABLE_OFFSET: usize = 0x8000;
    const TABLE_SECTOR: usize = 0x1000;
    const MEMBER_LIMIT: usize = 64 * 1024 * 1024;
    const EXPANSION_LIMIT: usize = 512 * 1024 * 1024;
    let (partitions, table_length) = esp_partition_table(bytes, TABLE_OFFSET).ok_or("ESP flash image has no bounded partition table at the default 0x8000 offset")?;
    let mut members = Vec::new();
    let (md5_status, _md5_stored, _md5_computed, entries_after_checksum) = esp_table_md5(bytes, TABLE_OFFSET, table_length)?;
    let mut limitations = vec![
        "ESP partition table facts, bootloader and app image headers, app descriptors, chip IDs, otadata, and boot-selection evidence are inventoried. Secure boot acceptance, flash encryption, rollback, anti-rollback, eFuse state, and runtime behavior are not established.".into(),
    ];
    let mut coverage_unknown = false;
    if md5_status == "invalid" {
        coverage_unknown = true;
        limitations.push("ESP partition table MD5 is invalid; ESP-IDF's bootloader rejects the table.".into());
    }
    if entries_after_checksum > 0 {
        coverage_unknown = true;
        limitations.push(format!("{entries_after_checksum} partition entry or entries follow the ESP partition table MD5 record and are outside its checksum coverage."));
    }
    let boot_start = 0x1000usize;
    if bytes.get(boot_start..).is_some_and(looks_like_esp_image) {
        let boot_end = TABLE_OFFSET.min(bytes.len());
        if boot_end > boot_start { members.push(ContainerMember::file("bootloader.bin".into(), bytes[boot_start..boot_end].to_vec())); }
    }
    let table_end = TABLE_OFFSET.checked_add(TABLE_SECTOR).ok_or("ESP partition table extent overflows")?;
    let observed_table_end = table_end.min(bytes.len());
    members.push(ContainerMember::file("partition-table.bin".into(), bytes.get(TABLE_OFFSET..observed_table_end).ok_or("ESP partition table bytes are truncated")?.to_vec()));
    if table_length < TABLE_SECTOR { limitations.push(format!("ESP partition table terminates after {table_length} bytes; the remaining table sector is not declared.")); }
    let mut labels = HashMap::<String, usize>::new();
    for partition in &partitions { if partition.label_valid && !partition.label.is_empty() { *labels.entry(partition.label.to_ascii_lowercase()).or_default() += 1; } }
    let mut expanded = 0usize;
    for partition in partitions {
        let safe_label = partition.label_valid && !partition.label.is_empty()
            && partition.label.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            && (partition.label.as_bytes()[0].is_ascii_alphanumeric() || partition.label.as_bytes()[0] == b'_')
            && labels.get(&partition.label.to_ascii_lowercase()) == Some(&1)
            && !matches!(partition.label.to_ascii_lowercase().split('.').next(), Some("con" | "prn" | "aux" | "nul" | "com1" | "com2" | "com3" | "com4" | "com5" | "com6" | "com7" | "com8" | "com9" | "lpt1" | "lpt2" | "lpt3" | "lpt4" | "lpt5" | "lpt6" | "lpt7" | "lpt8" | "lpt9"));
        let path = if safe_label { format!("partitions/{}.bin", partition.label) } else { format!("partitions/{}.bin", partition.index) };
        let end = partition.offset.checked_add(partition.size).ok_or_else(|| format!("ESP partition {path} range overflows"))?;
        let available_end = end.min(bytes.len());
        let available = if partition.offset < bytes.len() { available_end.saturating_sub(partition.offset) } else { 0 };
        if available != partition.size { coverage_unknown = true; }
        if available > MEMBER_LIMIT { coverage_unknown = true; limitations.push(format!("ESP partition {path} holds {available} bytes, above the 64 MiB per-member retention ceiling.")); continue; }
        expanded = expanded.checked_add(available).filter(|total| *total <= EXPANSION_LIMIT).ok_or("ESP flash member bytes exceed the 512 MiB retention ceiling")?;
        let data = if available == 0 { Vec::new() } else { bytes.get(partition.offset..partition.offset + available).ok_or("ESP partition range is truncated")?.to_vec() };
        let mut member = ContainerMember::file(path, data);
        member.declared_size = Some(available as u64);
        member.format_metadata = Some(esp_partition_metadata(&partition, bytes));
        members.push(member);
        if end > bytes.len() { limitations.push(format!("ESP partition {} is truncated: the dump holds {available} of its {} declared bytes.", if partition.label_valid { partition.label.clone() } else { format!("#{}", partition.index) }, partition.size)); }
    }
    if bytes.len() < table_end { coverage_unknown = true; }
    Ok(ContainerRead { members, coverage: if coverage_unknown { "unknown" } else { "complete" }, limitations })
}

fn read_esp_image(bytes: &[u8]) -> Result<ContainerRead, String> {
    if !looks_like_esp_image(bytes) { return Err("ESP image header or declared segments are malformed".into()); }
    let segment_count = bytes[1] as usize;
    let mut cursor = 24usize;
    let mut members = Vec::new();
    let mut checksum = 0xefu8;
    for index in 0..segment_count {
        let address = read_le32(bytes, cursor).ok_or("Truncated ESP segment load address")?;
        let size = read_le32(bytes, cursor + 4).ok_or("Truncated ESP segment size")?;
        let data = cursor + 8;
        let end = span_end(data, size, "ESP image segment")?;
        if end > bytes.len() { return Err(format!("ESP image segment {index} extends beyond the file")); }
        if size > 0 {
            add_member_range(&mut members, bytes, format!("segment-{index:02}.bin"), data, size)?;
            for byte in &bytes[data..end] { checksum ^= *byte; }
        }
        let _load_address = address;
        cursor = end;
    }
    let checksum_at = align_extent(cursor.saturating_add(1), 16)?.saturating_sub(1);
    if checksum_at >= bytes.len() { return Err("ESP image checksum byte is missing".into()); }
    let checksum_valid = bytes[checksum_at] == checksum;
    let has_appended_hash = bytes[23] & 1 != 0;
    let mut limitations = vec![
        "ESP image segments are retained as stored bytes; flash encryption, secure boot, target memory mapping, and execution are not established.".into(),
    ];
    if !checksum_valid { limitations.push(format!("ESP image checksum byte at offset {checksum_at} does not match the segment XOR (observed 0x{:02x}, computed 0x{checksum:02x}).", bytes[checksum_at])); }
    if has_appended_hash {
        let hash_start = checksum_at + 1;
        if hash_start.checked_add(32).filter(|end| *end <= bytes.len()).is_none() { return Err("ESP image declares an appended SHA-256 digest that is truncated".into()); }
        let calculated = super::sha256(&bytes[..hash_start]);
        if calculated != super::hex(&bytes[hash_start..hash_start + 32]) { limitations.push("ESP image appended SHA-256 digest does not match the stored image bytes.".into()); }
    }
    let coverage = if checksum_valid { "complete" } else { "unknown" };
    Ok(ContainerRead { members, coverage, limitations })
}

#[derive(Clone, Copy)]
struct ProtoField<'a> {
    number: u64,
    wire: u8,
    scalar: u64,
    bytes: &'a [u8],
}

fn number(value: impl ToString) -> Json { Json::Num(value.to_string()) }
fn string(value: impl Into<String>) -> Json { Json::Str(value.into()) }
fn obj(fields: Vec<(&str, Json)>) -> Json {
    super::object(fields)
}

fn proto_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*cursor).ok_or("Truncated Android OTA protobuf varint")?;
        *cursor += 1;
        if shift == 63 && byte > 1 { return Err("Android OTA protobuf varint overflows u64".into()); }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 { return Ok(value); }
    }
    Err("Android OTA protobuf varint exceeds ten bytes".into())
}

fn proto_fields(bytes: &[u8]) -> Result<Vec<ProtoField<'_>>, String> {
    let mut cursor = 0usize;
    let mut fields = Vec::new();
    while cursor < bytes.len() {
        let key = proto_varint(bytes, &mut cursor)?;
        let number = key >> 3;
        let wire = (key & 7) as u8;
        if number == 0 { return Err("Android OTA protobuf uses field number zero".into()); }
        let mut scalar = 0u64;
        let mut payload = &[][..];
        match wire {
            0 => scalar = proto_varint(bytes, &mut cursor)?,
            1 => { let end = cursor.checked_add(8).ok_or("Android OTA protobuf offset overflow")?; payload = bytes.get(cursor..end).ok_or("Truncated Android OTA fixed64 field")?; cursor = end; }
            2 => { let length = usize::try_from(proto_varint(bytes, &mut cursor)?).map_err(|_| "Android OTA protobuf length exceeds the host range")?; let end = cursor.checked_add(length).ok_or("Android OTA protobuf length overflow")?; payload = bytes.get(cursor..end).ok_or("Truncated Android OTA length-delimited field")?; cursor = end; }
            5 => { let end = cursor.checked_add(4).ok_or("Android OTA protobuf offset overflow")?; payload = bytes.get(cursor..end).ok_or("Truncated Android OTA fixed32 field")?; cursor = end; }
            _ => return Err(format!("Android OTA protobuf uses unsupported wire type {wire}")),
        }
        fields.push(ProtoField { number, wire, scalar, bytes: payload });
        if fields.len() > 1_500_000 { return Err("Android OTA protobuf exceeds the parser field budget".into()); }
    }
    Ok(fields)
}

fn pb_last_varint(bytes: &[u8], number: u64) -> Result<Option<u64>, String> {
    let mut found = None;
    for field in proto_fields(bytes)? {
        if field.number == number {
            if field.wire != 0 { return Err(format!("Android OTA protobuf field {number} is not a varint")); }
            found = Some(field.scalar);
        }
    }
    Ok(found)
}

fn pb_first_bytes<'a>(fields: &'a [ProtoField<'a>], number: u64) -> Result<Option<&'a [u8]>, String> {
    for field in fields {
        if field.number == number {
            if field.wire != 2 { return Err(format!("Android OTA protobuf field {number} is not length-delimited")); }
            return Ok(Some(field.bytes));
        }
    }
    Ok(None)
}

fn ota_text(fields: &[ProtoField<'_>], number: u64) -> Result<Option<String>, String> {
    pb_first_bytes(fields, number)?
        .map(|bytes| std::str::from_utf8(bytes).map(str::to_owned)
            .map_err(|_| format!("Android OTA protobuf field {number} is not valid UTF-8")))
        .transpose()
}

fn ota_partition_info(bytes: Option<&[u8]>) -> Result<Json, String> {
    let (size, hash) = if let Some(bytes) = bytes {
        let fields = proto_fields(bytes)?;
        let hash = fields.iter().find(|field| field.number == 2).map(|field| {
            if field.wire == 2 { Ok(super::hex(field.bytes)) }
            else { Err("Android OTA partition hash is not length-delimited".to_string()) }
        }).transpose()?;
        (pb_last_varint(bytes, 1)?.map(number).unwrap_or(Null), hash.map(string).unwrap_or(Null))
    } else { (Null, Null) };
    Ok(obj(vec![("size", size), ("hash_hex", hash)]))
}

fn ota_operation_name(code: usize) -> &'static str {
    match code {
        0 => "REPLACE", 1 => "REPLACE_BZ", 2 => "MOVE", 3 => "BSDIFF",
        4 => "SOURCE_COPY", 5 => "SOURCE_BSDIFF", 6 => "ZERO", 7 => "DISCARD",
        8 => "REPLACE_XZ", 9 => "PUFFDIFF", 10 => "BROTLI_BSDIFF", 11 => "ZUCCHINI",
        12 => "LZ4DIFF_BSDIFF", 13 => "LZ4DIFF_PUFFDIFF", 14 => "REPLACE_ZSTD",
        _ => "unknown",
    }
}

fn ota_operation_counts(operations: &[&ProtoField<'_>]) -> Result<Vec<Json>, String> {
    let mut counts = BTreeMap::<usize, usize>::new();
    for operation in operations {
        if operation.wire != 2 { return Err("Android OTA partition has a malformed operation".into()); }
        let code = usize::try_from(pb_last_varint(operation.bytes, 1)?.unwrap_or(u64::MAX))
            .map_err(|_| "Android OTA operation type exceeds the host range")?;
        *counts.entry(code).or_default() += 1;
    }
    Ok(counts.into_iter().map(|(code, count)| obj(vec![
        ("type", string(ota_operation_name(code))),
        ("type_code", number(code)),
        ("count", number(count)),
    ])).collect())
}

fn ota_extent_metadata(bytes: &[u8]) -> Result<Json, String> {
    let start_block = pb_last_varint(bytes, 1)?
        .map(|value| Json::Num(value.to_string()))
        .unwrap_or(Null);
    let num_blocks = pb_last_varint(bytes, 2)?
        .map(|value| Json::Num(value.to_string()))
        .unwrap_or_else(|| Json::Num("0".into()));
    Ok(obj(vec![
        ("start_block", start_block),
        ("num_blocks", num_blocks),
    ]))
}

fn ota_operation_metadata(operation: &ProtoField<'_>) -> Result<(usize, Json), String> {
    if operation.wire != 2 { return Err("Android OTA partition has a malformed operation".into()); }
    let fields = proto_fields(operation.bytes)?;
    let code = usize::try_from(pb_last_varint(operation.bytes, 1)?.unwrap_or(u64::MAX))
        .map_err(|_| "Android OTA operation type exceeds the host range")?;
    let mut src_extents = Vec::new();
    let mut dst_extents = Vec::new();
    for field in &fields {
        let destination = match field.number {
            4 => Some(&mut src_extents),
            6 => Some(&mut dst_extents),
            _ => None,
        };
        let Some(destination) = destination else { continue };
        if field.wire != 2 { return Err("Android OTA operation extent is not length-delimited".into()); }
        destination.push(ota_extent_metadata(field.bytes)?);
    }
    let data_hash = fields.iter().filter(|field| field.number == 8).last();
    let data_hash_hex = match data_hash {
        Some(field) if field.wire != 2 => return Err("Android OTA operation data_sha256_hash is not length-delimited".into()),
        Some(field) if !field.bytes.is_empty() && field.bytes.len() != 32 => {
            return Err("Android OTA operation data_sha256_hash must be 32 bytes or empty".into());
        }
        Some(field) if !field.bytes.is_empty() => Some(super::hex(field.bytes)),
        _ => None,
    };
    let data_offset = pb_last_varint(operation.bytes, 2)?.unwrap_or(0);
    let data_length = pb_last_varint(operation.bytes, 3)?.unwrap_or(0);
    let metadata = obj(vec![
        ("type", string(ota_operation_name(code))),
        ("type_code", number(code)),
        ("data_offset", Json::Num(data_offset.to_string())),
        ("data_length", Json::Num(data_length.to_string())),
        ("data_hash_hex", data_hash_hex.map(|value| string(&value)).unwrap_or(Null)),
        ("src_extents", Json::Arr(src_extents)),
        ("dst_extents", Json::Arr(dst_extents)),
    ]);
    Ok((code, metadata))
}

fn ota_unsupported_operation_error(partition: &str, code: usize) -> Json {
    obj(vec![
        ("_tag", string("AndroidOtaPayloadUnsupportedOperation")),
        ("message", string(&format!(
            "Android OTA partition {partition} uses unsupported operation {}",
            ota_operation_name(code),
        ))),
        ("typeCode", number(code)),
    ])
}

fn ota_unimplemented_operation(code: usize) -> bool {
    !matches!(code, 0 | 6 | 14)
}

fn ota_member_path(name: &str, index: usize) -> String {
    let stem: String = name.chars().map(|ch| {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') { ch } else { '_' }
    }).collect();
    let stem = stem.trim_start_matches('.');
    let stem = if stem.is_empty() { format!("partition-{index}") } else { stem.to_owned() };
    if stem.ends_with(".img") { stem } else { format!("{stem}.img") }
}

fn ota_source_partitions(value: Option<&Json>) -> Result<HashMap<String, Vec<u8>>, String> {
    let Some(value) = value else { return Ok(HashMap::new()) };
    let Obj(paths) = value else { return Err("source_partitions must be an object mapping partition names to file paths".into()); };
    let mut sources = HashMap::new();
    let mut total_size = 0usize;
    for (name, path) in paths {
        let path = path.text().map_err(|_| format!("source_partitions[{name:?}] must be a file path"))?;
        if name.is_empty() || name.contains('/') || name.contains('\\') { return Err(format!("Invalid source partition name {name:?}")); }
        let bytes = super::read_regular_file(path, 2 * 1024 * 1024 * 1024usize)
            .map_err(|error| format!("Could not read source partition {name:?}: {error}"))?;
        total_size = total_size.checked_add(bytes.len()).filter(|size| *size <= 2 * 1024 * 1024 * 1024usize)
            .ok_or("Android OTA source partition inputs exceed the 2 GiB aggregate reader ceiling")?;
        if sources.insert(name.to_ascii_lowercase(), bytes).is_some() { return Err(format!("Source partition name {name:?} collides without case sensitivity")); }
    }
    Ok(sources)
}

fn ota_read_extents(source: &[u8], fields: &[ProtoField<'_>], source_length: Option<usize>, block_size: usize, ceiling: usize, label: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    for extent in fields.iter().filter(|field| field.number == 4) {
        if extent.wire != 2 { return Err(format!("{label} source extent is malformed")); }
        let start_block = pb_last_varint(extent.bytes, 1)?.unwrap_or(u64::MAX);
        let blocks = usize::try_from(pb_last_varint(extent.bytes, 2)?.unwrap_or(u64::MAX)).map_err(|_| format!("{label} source length exceeds the host range"))?;
        let length = blocks.checked_mul(block_size).ok_or_else(|| format!("{label} source length overflows"))?;
        let next_len = data.len().checked_add(length).filter(|size| *size <= ceiling).ok_or_else(|| format!("{label} source bytes exceed the {ceiling}-byte operation ceiling"))?;
        data.reserve(next_len.saturating_sub(data.len()));
        if start_block == u64::MAX {
            data.resize(next_len, 0);
        } else {
            let start_block = usize::try_from(start_block).map_err(|_| format!("{label} source offset exceeds the host range"))?;
            let start = start_block.checked_mul(block_size).ok_or_else(|| format!("{label} source offset overflows"))?;
            let end = span_end(start, length, "Android OTA source extent")?;
            if end > source.len() { return Err(format!("{label} source extent lies outside the supplied partition image")); }
            data.extend_from_slice(&source[start..end]);
        }
    }
    if let Some(length) = source_length {
        if length > data.len() { return Err(format!("{label} source_length exceeds its selected source extents")); }
        data.truncate(length);
    }
    Ok(data)
}

fn ota_has_complete_extent_coverage(extents: &[(usize, usize)], needed_blocks: usize) -> bool {
    if needed_blocks == 0 { return true; }
    let mut ordered = extents.to_vec();
    ordered.sort_unstable();
    let mut covered_until = 0usize;
    for (start, end) in ordered {
        if start > covered_until { return false; }
        covered_until = covered_until.max(end);
        if covered_until >= needed_blocks { return true; }
    }
    false
}

fn bsdiff_offset(bytes: &[u8]) -> Option<i64> {
    if bytes.len() != 8 { return None; }
    let mut value = i64::from(bytes[7] & 0x7f);
    for byte in bytes[..7].iter().rev() { value = value.checked_mul(256)?.checked_add(i64::from(*byte))?; }
    Some(if bytes[7] & 0x80 != 0 { -value } else { value })
}

fn apply_bsdiff(source: &[u8], patch: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if patch.get(..8) != Some(b"BSDIFF40") || patch.len() < 32 { return Err("Android OTA BSDIFF payload has an invalid BSDIFF40 header".into()); }
    let control_length = usize::try_from(bsdiff_offset(&patch[8..16]).ok_or("Android OTA BSDIFF control length is invalid")?)
        .map_err(|_| "Android OTA BSDIFF control length is negative")?;
    let diff_length = usize::try_from(bsdiff_offset(&patch[16..24]).ok_or("Android OTA BSDIFF diff length is invalid")?)
        .map_err(|_| "Android OTA BSDIFF diff length is negative")?;
    let output_length = usize::try_from(bsdiff_offset(&patch[24..32]).ok_or("Android OTA BSDIFF output length is invalid")?)
        .map_err(|_| "Android OTA BSDIFF output length is negative")?;
    if output_length > limit || control_length > patch.len().saturating_sub(32) || diff_length > patch.len().saturating_sub(32 + control_length) {
        return Err("Android OTA BSDIFF block extents exceed their declared or configured limits".into());
    }
    let control_at = 32usize;
    let diff_at = control_at.checked_add(control_length).ok_or("Android OTA BSDIFF diff offset overflows")?;
    let extra_at = diff_at.checked_add(diff_length).ok_or("Android OTA BSDIFF extra offset overflows")?;
    let control = super::compression::decode_bzip2(&patch[control_at..diff_at], None, 64 * 1024 * 1024)?;
    let diff = super::compression::decode_bzip2(&patch[diff_at..extra_at], None, limit)?;
    let extra = super::compression::decode_bzip2(&patch[extra_at..], None, limit)?;
    let mut output = vec![0u8; output_length];
    let (mut control_cursor, mut diff_cursor, mut extra_cursor) = (0usize, 0usize, 0usize);
    let (mut old_cursor, mut new_cursor) = (0i64, 0usize);
    while new_cursor < output_length {
        let control_end = control_cursor.checked_add(24).filter(|end| *end <= control.len()).ok_or("Android OTA BSDIFF control stream is truncated")?;
        let add_length = bsdiff_offset(&control[control_cursor..control_cursor + 8]).ok_or("Android OTA BSDIFF add length is invalid")?;
        let copy_length = bsdiff_offset(&control[control_cursor + 8..control_cursor + 16]).ok_or("Android OTA BSDIFF copy length is invalid")?;
        let seek = bsdiff_offset(&control[control_cursor + 16..control_end]).ok_or("Android OTA BSDIFF seek offset is invalid")?;
        control_cursor = control_end;
        let add_length = usize::try_from(add_length).map_err(|_| "Android OTA BSDIFF add length is negative")?;
        let copy_length = usize::try_from(copy_length).map_err(|_| "Android OTA BSDIFF copy length is negative")?;
        let add_end = diff_cursor.checked_add(add_length).filter(|end| *end <= diff.len()).ok_or("Android OTA BSDIFF diff stream is truncated")?;
        let new_add_end = new_cursor.checked_add(add_length).filter(|end| *end <= output_length).ok_or("Android OTA BSDIFF output add range exceeds the output")?;
        for index in 0..add_length {
            let old_index = old_cursor.checked_add(index as i64).ok_or("Android OTA BSDIFF old cursor overflows")?;
            let old = usize::try_from(old_index).ok().and_then(|index| source.get(index)).copied().unwrap_or(0);
            output[new_cursor + index] = diff[diff_cursor + index].wrapping_add(old);
        }
        diff_cursor = add_end;
        new_cursor = new_add_end;
        old_cursor = old_cursor.checked_add(add_length as i64).ok_or("Android OTA BSDIFF old cursor overflows")?;
        let extra_end = extra_cursor.checked_add(copy_length).filter(|end| *end <= extra.len()).ok_or("Android OTA BSDIFF extra stream is truncated")?;
        let new_copy_end = new_cursor.checked_add(copy_length).filter(|end| *end <= output_length).ok_or("Android OTA BSDIFF output copy range exceeds the output")?;
        output[new_cursor..new_copy_end].copy_from_slice(&extra[extra_cursor..extra_end]);
        extra_cursor = extra_end;
        new_cursor = new_copy_end;
        old_cursor = old_cursor.checked_add(seek).ok_or("Android OTA BSDIFF old cursor overflows")?;
    }
    if control_cursor != control.len() || diff_cursor != diff.len() || extra_cursor != extra.len() {
        return Err("Android OTA BSDIFF patch has unused decoded control or data bytes".into());
    }
    Ok(output)
}

fn ota_signature_count(bytes: &[u8]) -> Result<usize, String> {
    Ok(proto_fields(bytes)?.iter().filter(|field| field.number == 1 && field.wire == 2).count())
}

fn android_ota_metadata(bytes: &[u8]) -> Result<Json, String> {
    const HEADER: usize = 24;
    if bytes.len() < HEADER || !bytes.starts_with(b"CrAU") { return Err("Android OTA CrAU header is truncated or malformed".into()); }
    let major = read_be64(bytes, 4).ok_or("Truncated Android OTA major version")?;
    if major != 2 { return Err(format!("Unsupported Android OTA major version {major}; only version 2 has a decoded manifest layout")); }
    let manifest_size = usize::try_from(read_be64(bytes, 12).ok_or("Truncated Android OTA manifest size")?)
        .map_err(|_| "Android OTA manifest length exceeds the host range")?;
    let metadata_signature_size = read_be32(bytes, 20).ok_or("Truncated Android OTA metadata signature size")?;
    let manifest_end = span_end(HEADER, manifest_size, "Android OTA manifest")?;
    if manifest_end > bytes.len() { return Err("Android OTA manifest is truncated".into()); }
    let blob_offset = span_end(manifest_end, metadata_signature_size, "Android OTA metadata signature")?;
    if blob_offset > bytes.len() { return Err("Android OTA metadata signature extends beyond the file".into()); }
    let manifest = &bytes[HEADER..manifest_end];
    let fields = proto_fields(manifest)?;
    let block_size = pb_last_varint(manifest, 3)?.unwrap_or(4096);
    if block_size == 0 { return Err("Android OTA manifest block_size is zero".into()); }
    let minor_version = pb_last_varint(manifest, 12)?.unwrap_or(0);
    let signatures_offset = pb_last_varint(manifest, 4)?.map(|value| usize::try_from(value).map_err(|_| "Android OTA signature offset exceeds the host range")) .transpose()?;
    let signatures_size = pb_last_varint(manifest, 5)?.map(|value| usize::try_from(value).map_err(|_| "Android OTA signature size exceeds the host range")) .transpose()?;
    let mut blob_truncated = false;
    if let (Some(offset), Some(size)) = (signatures_offset, signatures_size) {
        let end = offset.checked_add(size).ok_or("Android OTA payload signature range overflows")?;
        blob_truncated |= blob_offset.checked_add(end).is_none_or(|absolute| absolute > bytes.len());
    }
    let mut partition_metadata = Vec::new();
    let mut operation_data_end = 0usize;
    let mut partition_names = HashSet::new();
    for (index, part) in fields.iter().filter(|field| field.number == 13).enumerate() {
        if part.wire != 2 { return Err("Android OTA partition declaration is not length-delimited".into()); }
        let part_fields = proto_fields(part.bytes)?;
        let name = ota_text(&part_fields, 1)?.ok_or("Android OTA partition has no name")?;
        let new_info = ota_partition_info(pb_first_bytes(&part_fields, 7)?)?;
        let old_info = pb_first_bytes(&part_fields, 6)?.map(|value| ota_partition_info(Some(value))).transpose()?.unwrap_or(Null);
        let operations = part_fields.iter().filter(|field| field.number == 8).collect::<Vec<_>>();
        let counts = ota_operation_counts(&operations)?;
        let mut data_length = 0usize;
        let mut operation_extractable = !operations.is_empty();
        let mut operation_metadata = Vec::with_capacity(operations.len());
        let mut unsupported_operation = None;
        let mut original_unsupported_operation = None;
        for operation in &operations {
            let (code, metadata) = ota_operation_metadata(operation)?;
            operation_metadata.push(metadata);
            if !matches!(code, 0 | 6 | 14) && original_unsupported_operation.is_none() {
                original_unsupported_operation = Some(code);
            }
            if !matches!(code, 0 | 6 | 14) {
                operation_extractable = false;
                if unsupported_operation.is_none() { unsupported_operation = Some(code); }
            }
            let length = usize::try_from(pb_last_varint(operation.bytes, 3)?.unwrap_or(0))
                .map_err(|_| "Android OTA operation data length exceeds the host range")?;
            let offset = usize::try_from(pb_last_varint(operation.bytes, 2)?.unwrap_or(0))
                .map_err(|_| "Android OTA operation data offset exceeds the host range")?;
            data_length = data_length.checked_add(length).ok_or("Android OTA total operation data length overflows")?;
            operation_data_end = operation_data_end.max(offset.checked_add(length).ok_or("Android OTA operation data range overflows")?);
        }
        if let Some(size) = pb_last_varint(pb_first_bytes(&part_fields, 7)?.unwrap_or(&[]), 1)? {
            operation_extractable &= size <= 512 * 1024 * 1024;
        } else { operation_extractable = false; }
        let operation_path = ota_member_path(&name, index);
        if !partition_names.insert(operation_path.to_ascii_lowercase()) {
            return Err(format!("Android OTA partitions collide after safe path mapping: {operation_path}"));
        }
        let refusal_operation = unsupported_operation.and(original_unsupported_operation);
        let partition = obj(vec![
            ("index", number(index)), ("name", string(name.clone())), ("path", string(&operation_path)),
            ("new_partition_info", new_info.clone()), ("old_partition_info", old_info.clone()),
            ("version", ota_text(&part_fields, 17)?.map(string).unwrap_or(Null)),
            ("run_postinstall", pb_last_varint(part.bytes, 2)?.map(|value| Json::Bool(value != 0)).unwrap_or(Null)),
            ("postinstall_path", ota_text(&part_fields, 3)?.map(string).unwrap_or(Null)),
            ("filesystem_type", ota_text(&part_fields, 4)?.map(string).unwrap_or(Null)),
            ("operation_counts", Json::Arr(counts.clone())), ("total_data_length", number(data_length)),
            ("operations", Json::Arr(operation_metadata)),
            ("merge_operation_count", number(part_fields.iter().filter(|field| field.number == 18 && field.wire == 2).count())),
            ("estimate_cow_size", pb_last_varint(part.bytes, 19)?.map(number).unwrap_or(Null)),
            ("extractable", Json::Bool(operation_extractable)),
            ("extract_refusal", unsupported_operation.map(|_| string("unsupported_operations")).unwrap_or(Null)),
            ("extract_refusal_error", refusal_operation.map(|code| ota_unsupported_operation_error(&name, code)).unwrap_or(Null)),
        ]);
        partition_metadata.push((name, operation_path, new_info, old_info, counts, data_length, operation_extractable, partition));
    }
    let mut payload_signature_count = Null;
    if let (Some(offset), Some(size)) = (signatures_offset, signatures_size) {
        let start = blob_offset.checked_add(offset).ok_or("Android OTA payload signature offset overflows")?;
        let length = size;
        if let Some(end) = start.checked_add(length).filter(|end| *end <= bytes.len()) {
            payload_signature_count = number(ota_signature_count(&bytes[start..end])?);
        }
    }
    let metadata_signature_count = if metadata_signature_size == 0 { None }
        else { Some(ota_signature_count(&bytes[manifest_end..blob_offset])?) };
    let dynamic_bytes = fields.iter().find(|field| field.number == 15 && field.wire == 2).map(|field| field.bytes).unwrap_or(&[]);
    let dynamic_fields = proto_fields(dynamic_bytes)?;
    let mut groups = Vec::new();
    for group in dynamic_fields.iter().filter(|field| field.number == 1) {
        let group_fields = proto_fields(group.bytes)?;
        let names = proto_fields(group.bytes)?.into_iter().filter(|field| field.number == 3).map(|field| {
            if field.wire == 2 { std::str::from_utf8(field.bytes).map(string).map_err(|_| "Android OTA dynamic partition name is not UTF-8".to_string()) }
            else { Err("Android OTA dynamic partition name is not length-delimited".to_string()) }
        }).collect::<Result<Vec<_>, _>>()?;
        groups.push(obj(vec![
            ("name", ota_text(&group_fields, 1)?.map(string).unwrap_or_else(|| string(""))),
            ("size", pb_last_varint(group.bytes, 2)?.map(number).unwrap_or(Null)),
            ("partition_names", Json::Arr(names)),
        ]));
    }
    let mut apex = Vec::new();
    for item in fields.iter().filter(|field| field.number == 17) {
        if item.wire != 2 { return Err("Android OTA APEX declaration is malformed".into()); }
        let item_fields = proto_fields(item.bytes)?;
        let safe_signed = |field: u64| -> Result<Json, String> {
            let Some(value) = pb_last_varint(item.bytes, field)? else { return Ok(Null) };
            let signed = value as i64;
            if signed.unsigned_abs() <= 9_007_199_254_740_991 { Ok(number(signed)) } else { Ok(Null) }
        };
        apex.push(obj(vec![
            ("package_name", ota_text(&item_fields, 1)?.map(string).unwrap_or(Null)),
            ("version", safe_signed(2)?),
            ("is_compressed", pb_last_varint(item.bytes, 3)?.map(|value| Json::Bool(value != 0)).unwrap_or(Null)),
            ("decompressed_size", safe_signed(4)?),
        ]));
    }
    let max_timestamp = pb_last_varint(manifest, 14)?.map(|value| value as i64)
        .filter(|value| value.unsigned_abs() <= 9_007_199_254_740_991).map(number).unwrap_or(Null);
    if operation_data_end > bytes.len().saturating_sub(blob_offset) { blob_truncated = true; }
    Ok(obj(vec![
        ("kind", string("android-ota-payload")), ("magic", string("CrAU")), ("major_version", number(2)),
        ("manifest_size", number(manifest_size)), ("metadata_signature_size", number(metadata_signature_size)),
        ("manifest_offset", number(HEADER)), ("blob_offset", number(blob_offset)), ("block_size", number(block_size)),
        ("minor_version", number(minor_version)), ("payload_kind", string(if minor_version == 0 { "full" } else { "delta" })),
        ("max_timestamp", max_timestamp),
        ("partial_update", pb_last_varint(manifest, 16)?.map(|value| Json::Bool(value != 0)).unwrap_or(Null)),
        ("security_patch_level", ota_text(&fields, 18)?.map(string).unwrap_or(Null)),
        ("signatures_offset", signatures_offset.map(number).unwrap_or(Null)),
        ("signatures_size", signatures_size.map(number).unwrap_or(Null)),
        ("metadata_signature_blob_size", number(metadata_signature_size)),
        ("metadata_signature_count", metadata_signature_count.map(number).unwrap_or(Null)),
        ("payload_signature_blob_size", signatures_size.map(number).unwrap_or(Null)),
        ("payload_signature_count", payload_signature_count), ("signatures_verified", Json::Bool(false)),
        ("snapshot_enabled", pb_last_varint(dynamic_bytes, 2)?.map(|value| Json::Bool(value != 0)).unwrap_or(Null)),
        ("vabc_enabled", pb_last_varint(dynamic_bytes, 3)?.map(|value| Json::Bool(value != 0)).unwrap_or(Null)),
        ("vabc_compression_param", ota_text(&dynamic_fields, 4)?.map(string).unwrap_or(Null)),
        ("blob_truncated", Json::Bool(blob_truncated)),
        ("partitions", Json::Arr(partition_metadata.into_iter().map(|entry| entry.7).collect())),
        ("dynamic_partition_groups", Json::Arr(groups)), ("apex_info", Json::Arr(apex)),
    ]))
}

fn read_android_ota(bytes: &[u8], source_partitions_value: Option<&Json>) -> Result<ContainerRead, String> {
    const HEADER: usize = 24;
    const MAX_MANIFEST: usize = 16 * 1024 * 1024;
    const MAX_PARTITIONS: usize = 4096;
    const MAX_PARTITION_BYTES: usize = 512 * 1024 * 1024;
    const MAX_TOTAL_PARTITION_BYTES: usize = 1024 * 1024 * 1024;
    if bytes.len() < HEADER || !bytes.starts_with(b"CrAU") { return Err("Android OTA CrAU header is truncated or malformed".into()); }
    let major = read_be64(bytes, 4).ok_or("Truncated Android OTA major version")?;
    if major != 2 { return Err(format!("Unsupported Android OTA major version {major}; only version 2 has a decoded manifest layout")); }
    let manifest_len = usize::try_from(read_be64(bytes, 12).ok_or("Truncated Android OTA manifest size")?).map_err(|_| "Android OTA manifest length exceeds the host range")?;
    let signature_len = read_be32(bytes, 20).ok_or("Truncated Android OTA metadata signature size")?;
    if manifest_len > MAX_MANIFEST { return Err("Android OTA manifest exceeds the fixed 16 MiB parser ceiling".into()); }
    let manifest_end = span_end(HEADER, manifest_len, "Android OTA manifest")?;
    if manifest_end > bytes.len() { return Err("Android OTA manifest is truncated".into()); }
    let blob_start = span_end(manifest_end, signature_len, "Android OTA metadata signature")?;
    if blob_start > bytes.len() { return Err("Android OTA metadata signature extends beyond the file".into()); }
    let manifest = &bytes[HEADER..manifest_end];
    let root_fields = proto_fields(manifest)?;
    let block_size = pb_last_varint(manifest, 3)?.unwrap_or(4096);
    let delta_payload = pb_last_varint(manifest, 12)?.unwrap_or(0) != 0;
    let block_size = usize::try_from(block_size).map_err(|_| "Android OTA block size exceeds the host range")?;
    if block_size == 0 || block_size > 1024 * 1024 { return Err("Android OTA block size is zero or above the 1 MiB parser ceiling".into()); }
    let mut partitions = Vec::new();
    for field in root_fields.iter().filter(|field| field.number == 13) {
        if field.wire != 2 { return Err("Android OTA partition declaration is not length-delimited".into()); }
        if partitions.len() >= MAX_PARTITIONS { return Err("Android OTA manifest exceeds the 4,096-partition reader ceiling".into()); }
        partitions.push(field.bytes);
    }
    let mut members = Vec::new();
    let root_metadata = android_ota_metadata(bytes)?;
    let partition_metadata = match &root_metadata {
        Obj(fields) => match fields.get("partitions") { Some(Arr(items)) => items, _ => return Err("Android OTA partition metadata was not constructed".into()) },
        _ => return Err("Android OTA root metadata is malformed".into()),
    };
    let source_partitions = ota_source_partitions(source_partitions_value)?;
    let mut limitations = vec!["Android OTA signatures are reported as declared facts and are not verified; reconstructed partition bytes are not executed.".into()];
    let mut coverage_unknown = false;
    let mut total_ops = 0usize;
    let mut total_materialized = 0usize;
    for (partition_index, partition_bytes) in partitions.iter().enumerate() {
        let fields = proto_fields(partition_bytes)?;
        let name_bytes = pb_first_bytes(&fields, 1)?.ok_or("Android OTA partition has no name")?;
        let name = std::str::from_utf8(name_bytes).map_err(|_| "Android OTA partition name is not valid UTF-8")?;
        if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." { return Err(format!("Android OTA partition {partition_index} has an unsafe name")); }
        let operation_fields: Vec<&ProtoField<'_>> = fields.iter().filter(|field| field.number == 8).collect();
        let unsupported_operation = operation_fields.iter().find_map(|operation| {
            pb_last_varint(operation.bytes, 1).ok().flatten()
                .and_then(|code| usize::try_from(code).ok())
                .filter(|code| ota_unimplemented_operation(*code))
        });
        if unsupported_operation.is_some() {
            total_ops = total_ops.checked_add(operation_fields.len()).ok_or("Android OTA operation count overflows")?;
            if total_ops > 65_536 { return Err("Android OTA manifest exceeds the 65,536-operation reader ceiling".into()); }
            coverage_unknown = true;
            let limitation = "Delta and compressed operations other than REPLACE_ZSTD are not applied; those partitions cannot be reconstructed.";
            if !limitations.iter().any(|current| current == limitation) { limitations.push(limitation.into()); }

            // The original reader inventories each partition even when its
            // operations cannot be applied. Keep the declared entry and its
            // exact typed refusal so selecting it reaches the same
            // content-unavailable path instead of silently dropping it.
            let metadata = partition_metadata.get(partition_index)
                .ok_or("Android OTA partition metadata does not match the manifest")?;
            let (declared_size, compressed_size, format_metadata, refusal_error) = match metadata {
                Obj(fields) => {
                    let declared_size = fields.get("new_partition_info")
                        .and_then(|info| match info { Obj(info) => info.get("size"), _ => None })
                        .and_then(|size| match size { Json::Num(value) => value.parse::<u64>().ok(), _ => None });
                    let compressed_size = fields.get("total_data_length")
                        .and_then(|value| match value { Json::Num(value) => value.parse::<u64>().ok(), _ => None });
                    let refusal_error = fields.get("extract_refusal_error")
                        .filter(|value| !matches!(value, Null))
                        .cloned()
                        .ok_or("Android OTA unsupported partition has no typed refusal metadata")?;
                    let mut child = fields.clone();
                    child.remove("path");
                    child.insert("kind".into(), string("android-ota-partition"));
                    (declared_size, compressed_size, Obj(child), refusal_error)
                }
                _ => return Err("Android OTA partition metadata is malformed".into()),
            };
            let mut member = ContainerMember::unavailable_file(
                ota_member_path(name, partition_index),
                declared_size,
                format_metadata,
                refusal_error,
                limitation.to_string(),
            );
            member.compressed_size = compressed_size;
            members.push(member);
            continue;
        }
        let info_bytes = pb_first_bytes(&fields, 7)?;
        let (partition_size, partition_hash) = if let Some(info) = info_bytes {
            let size = pb_last_varint(info, 1)?.and_then(|value| usize::try_from(value).ok());
            let hash = proto_fields(info)?.into_iter().find(|field| field.number == 2).and_then(|field| (field.wire == 2).then_some(field.bytes));
            (size, hash)
        } else { (None, None) };
        let Some(partition_size) = partition_size else {
            limitations.push(format!("Android OTA partition {name} has no representable new_partition_info size and was not reconstructed."));
            coverage_unknown = true;
            continue;
        };
        if partition_size > MAX_PARTITION_BYTES {
            limitations.push(format!("Android OTA partition {name} is {partition_size} bytes, above the fixed 512 MiB reconstruction ceiling; manifest metadata was retained without materializing the partition."));
            coverage_unknown = true;
            continue;
        }
        if total_materialized.checked_add(partition_size).is_none_or(|size| size > MAX_TOTAL_PARTITION_BYTES) {
            limitations.push(format!("Android OTA partition {name} would exceed the aggregate 1 GiB materialization ceiling; manifest metadata was retained without materializing the partition."));
            coverage_unknown = true;
            continue;
        }
        let mut image = vec![0u8; partition_size];
        if let Some(source) = source_partitions.get(&name.to_ascii_lowercase()) {
            let copy = source.len().min(image.len());
            image[..copy].copy_from_slice(&source[..copy]);
        }
        let mut reconstructable = true;
        let mut operation_count = 0usize;
        let mut destination_coverage = Vec::<(usize, usize)>::new();
        let needed_blocks = partition_size.checked_add(block_size - 1).ok_or("Android OTA partition block count overflows")? / block_size;
        for operation_field in fields.iter().filter(|field| field.number == 8) {
            if operation_field.wire != 2 { return Err(format!("Android OTA partition {name} has a malformed operation")); }
            total_ops += 1;
            operation_count += 1;
            if total_ops > 65_536 { return Err("Android OTA manifest exceeds the 65,536-operation reader ceiling".into()); }
            let operation_fields = proto_fields(operation_field.bytes)?;
            let operation_type = pb_last_varint(operation_field.bytes, 1)?.unwrap_or(u64::MAX);
            let declared_hash = operation_fields.iter().filter(|field| field.number == 8 && field.wire == 2).last().map(|field| field.bytes);
            let declared_hash = match declared_hash {
                Some(hash) if !hash.is_empty() => {
                    if hash.len() != 32 { return Err("Android OTA operation data_sha256_hash must be 32 bytes or empty".into()); }
                    Some(hex(hash))
                }
                _ => None,
            };
            let data_offset = pb_last_varint(operation_field.bytes, 2)?;
            let data_length = pb_last_varint(operation_field.bytes, 3)?;
            let declared_data_length = data_length.map(|value| usize::try_from(value).map_err(|_| "Android OTA data length exceeds the host range")).transpose()?.unwrap_or(0);
            let encoded = if operation_type == 6 {
                None
            } else {
                let offset = usize::try_from(data_offset.unwrap_or(0)).map_err(|_| "Android OTA data offset exceeds the host range")?;
                let source_start = blob_start.checked_add(offset).ok_or("Android OTA operation data offset overflows")?;
                let source_end = span_end(source_start, declared_data_length, "Android OTA operation data")?;
                if source_end > bytes.len() {
                    reconstructable = false;
                    None
                } else {
                    Some(&bytes[source_start..source_end])
                }
            };
            if let (Some(expected), Some(blob)) = (declared_hash.as_deref(), encoded) {
                let observed = super::sha256(blob);
                if expected != observed {
                    return Err(format!("Android OTA partition {name} operation {} data hash mismatch", operation_count - 1));
                }
            }
            let dst_extents: Vec<&[u8]> = operation_fields.iter().filter(|field| field.number == 6).map(|field| {
                if field.wire == 2 { Ok(field.bytes) } else { Err(format!("Android OTA partition {name} has a malformed destination extent")) }
            }).collect::<Result<Vec<_>, _>>()?;
            if dst_extents.is_empty() { reconstructable = false; continue; }
            if !matches!(operation_type, 0 | 6 | 14) { reconstructable = false; continue; }
            let mut destinations = Vec::new();
            let mut total_length = 0usize;
            let mut raw_minimum_length = 0usize;
            for extent in dst_extents {
                let start_block = usize::try_from(pb_last_varint(extent, 1)?.unwrap_or(u64::MAX)).map_err(|_| "Android OTA destination block exceeds the host range")?;
                let blocks = usize::try_from(pb_last_varint(extent, 2)?.unwrap_or(u64::MAX)).map_err(|_| "Android OTA destination length exceeds the host range")?;
                if blocks == 0 {
                    destinations.push((0, 0));
                    continue;
                }
                let block_end = start_block.checked_add(blocks).ok_or("Android OTA destination block range overflows")?;
                if start_block >= needed_blocks || block_end > needed_blocks { return Err(format!("Android OTA destination extent exceeds partition {name}")); }
                destination_coverage.push((start_block, block_end));
                let start = start_block.checked_mul(block_size).ok_or("Android OTA destination offset overflows")?;
                let length = blocks.checked_mul(block_size).ok_or("Android OTA destination length overflows")?;
                let end = span_end(start, length, "Android OTA destination extent")?;
                let visible_length = end.min(partition_size).saturating_sub(start);
                raw_minimum_length = raw_minimum_length.max(total_length.checked_add(visible_length)
                    .ok_or("Android OTA visible destination length overflows")?);
                total_length = total_length.checked_add(length).ok_or("Android OTA destination length overflows")?;
                destinations.push((start, end));
            }
            if operation_type == 6 {
                for (start, end) in destinations {
                    let image_len = image.len();
                    if start < image_len { image[start..end.min(image_len)].fill(0); }
                }
                continue;
            }
            let mut decoded = if matches!(operation_type, 2 | 4) {
                let source = if operation_type == 2 {
                    if delta_payload && !source_partitions.contains_key(&name.to_ascii_lowercase()) { None } else { Some(&image) }
                } else { source_partitions.get(&name.to_ascii_lowercase()) };
                let Some(source) = source else { reconstructable = false; continue };
                let source_length = pb_last_varint(operation_field.bytes, 5)?.map(|value| usize::try_from(value).map_err(|_| "Android OTA src_length exceeds the host range")) .transpose()?;
                ota_read_extents(source, &operation_fields, source_length, block_size, MAX_PARTITION_BYTES, name)?
            } else {
                let Some(encoded) = encoded else { reconstructable = false; continue };
                match operation_type {
                    0 => {
                        if encoded.len() < raw_minimum_length || encoded.len() > total_length { reconstructable = false; continue; }
                        encoded.to_vec()
                    }
                    3 | 5 => {
                        let source = if operation_type == 3 {
                            if delta_payload && !source_partitions.contains_key(&name.to_ascii_lowercase()) { None } else { Some(&image) }
                        } else { source_partitions.get(&name.to_ascii_lowercase()) };
                        let Some(source) = source else { reconstructable = false; continue };
                        let source_length = pb_last_varint(operation_field.bytes, 5)?.map(|value| usize::try_from(value).map_err(|_| "Android OTA src_length exceeds the host range")) .transpose()?;
                        let old = ota_read_extents(source, &operation_fields, source_length, block_size, MAX_PARTITION_BYTES, name)?;
                        apply_bsdiff(&old, encoded, total_length)?
                    }
                    8 => super::compression::decode_xz(encoded, None, MAX_PARTITION_BYTES)?,
                    10 => {
                        let Some(source) = source_partitions.get(&name.to_ascii_lowercase()) else { reconstructable = false; continue };
                        let patch = super::compression::decode_brotli_bounded(encoded, MAX_PARTITION_BYTES)?;
                        let source_length = pb_last_varint(operation_field.bytes, 5)?.map(|value| usize::try_from(value).map_err(|_| "Android OTA src_length exceeds the host range")) .transpose()?;
                        let old = ota_read_extents(source, &operation_fields, source_length, block_size, MAX_PARTITION_BYTES, name)?;
                        apply_bsdiff(&old, &patch, total_length)?
                    }
                    14 => super::compression::decode_zstd(encoded, total_length, MAX_PARTITION_BYTES)?,
                    _ => { reconstructable = false; continue; }
                }
            };
            if decoded.len() > total_length { return Err(format!("Android OTA operation for {name} decodes beyond its destination extents")); }
            decoded.resize(total_length, 0);
            let mut decoded_cursor = 0usize;
            for (start, end) in destinations {
                let length = end - start;
                let visible_end = end.min(image.len());
                if start < visible_end {
                    let visible_length = visible_end - start;
                    let next = span_end(decoded_cursor, visible_length, "Android OTA decoded operation cursor")?;
                    image[start..visible_end].copy_from_slice(&decoded[decoded_cursor..next]);
                }
                decoded_cursor = span_end(decoded_cursor, length, "Android OTA decoded operation cursor")?;
            }
        }
        if operation_count == 0 { reconstructable = false; }
        if reconstructable && !ota_has_complete_extent_coverage(&destination_coverage, needed_blocks) {
            reconstructable = false;
            coverage_unknown = true;
            limitations.push(format!("Android OTA partition {name} destination extents do not cover the full {partition_size}-byte image; it was not materialized."));
        }
        if reconstructable {
            let materialized_size = image.len();
            let mut member = ContainerMember::file(ota_member_path(name, partition_index), image);
            member.compressed_size = Some(fields.iter().filter(|field| field.number == 8).filter_map(|operation| {
                (operation.wire == 2).then(|| pb_last_varint(operation.bytes, 3).ok().flatten().unwrap_or(0))
            }).sum());
            if let Some(hash) = partition_hash {
                if hash.len() == 32 { member.declared_sha256 = Some(super::hex(hash)); }
                else { limitations.push(format!("Android OTA partition {name} declares a {}-byte new_partition_info hash; only SHA-256 values are comparable in this reader.", hash.len())); }
            }
            if let Some(Obj(fields)) = partition_metadata.get(partition_index) {
                let mut child = fields.clone();
                child.remove("path");
                child.insert("kind".into(), string("android-ota-partition"));
                member.format_metadata = Some(Obj(child));
            }
            total_materialized = total_materialized.saturating_add(materialized_size);
            members.push(member);
        } else {
            coverage_unknown = true;
            let source_needed = fields.iter().filter(|field| field.number == 8 && field.wire == 2).any(|operation| {
                pb_last_varint(operation.bytes, 1).ok().flatten().is_some_and(|code| matches!(code, 2 | 3 | 4 | 5 | 10))
            });
            limitations.push(if source_needed && !source_partitions.contains_key(&name.to_ascii_lowercase()) {
                format!("Android OTA partition {name} requires its old partition image; supply it as source_partitions[{name:?}] to apply its copy or delta operations.")
            } else {
                format!("Android OTA partition {name} includes unsupported operations, missing data extents, or an extent that could not be reconstructed; it was not materialized.")
            });
        }
    }
    if members.len() != partitions.len() { coverage_unknown = true; }
    Ok(ContainerRead { members, coverage: if coverage_unknown { "unknown" } else { "complete" }, limitations })
}

fn read_godot_pck(bytes: &[u8]) -> Result<ContainerRead, String> {
    if bytes.len() < 40 || !bytes.starts_with(b"GDPC") { return Err("Godot PCK header is truncated or has invalid magic".into()); }
    let version = read_le32(bytes, 4).ok_or("Truncated Godot PCK version")?;
    if !(1..=4).contains(&version) { return Err(format!("Unsupported Godot PCK format version {version}")); }
    let flags = if version == 1 { 0 } else { read_le32(bytes, 20).ok_or("Truncated Godot PCK flags")? };
    if flags & !7 != 0 { return Err(format!("Godot PCK declares unsupported flags 0x{flags:x}")); }
    let header_end = match version { 1 => 84, 2 => 96, _ => 104 };
    if bytes.len() < header_end { return Err("Godot PCK fixed header is truncated".into()); }
    let file_base = if version == 1 { 0 } else { usize::try_from(read_le64(bytes, 24).ok_or("Truncated Godot PCK file base")?).map_err(|_| "Godot PCK file base exceeds the host range")? };
    let directory = if version >= 3 {
        usize::try_from(read_le64(bytes, 32).ok_or("Truncated Godot PCK directory offset")?).map_err(|_| "Godot PCK directory offset exceeds the host range")?
    } else { header_end };
    if directory < header_end || directory.checked_add(4).filter(|end| *end <= bytes.len()).is_none() { return Err("Godot PCK directory lies outside the pack".into()); }
    let count = read_le32(bytes, directory).ok_or("Truncated Godot PCK file count")?;
    if count > 65_536 { return Err("Godot PCK directory exceeds the 65,536-entry reader limit".into()); }
    let mut limitations = vec!["Godot PCK member bytes and declared MD5 values are observed; the MD5 values, scripts, resources, and runtime behavior are not verified or decoded.".into()];
    if flags & 1 != 0 {
        return Ok(ContainerRead { members: Vec::new(), coverage: "unknown", limitations: vec!["Godot PCK directory is encrypted; member identities and contents remain unknown.".into()] });
    }
    if flags & 4 != 0 {
        return Ok(ContainerRead { members: Vec::new(), coverage: "unknown", limitations: vec!["Godot PCK sparse-bundle member bytes are external and were not traversed.".into()] });
    }
    let mut cursor = directory + 4;
    let mut rows: Vec<(String, usize, usize, bool)> = Vec::new();
    for index in 0..count {
        let path_bytes = read_le32(bytes, cursor).ok_or("Truncated Godot PCK path length")?;
        cursor = cursor.checked_add(4).ok_or("Godot PCK directory offset overflow")?;
        if path_bytes > 1_048_576 { return Err("Godot PCK path exceeds the 1 MiB parser limit".into()); }
        let fixed = if version == 1 { 32 } else { 36 };
        let path_end = span_end(cursor, path_bytes, "Godot PCK path")?;
        let fixed_end = span_end(path_end, fixed, "Godot PCK directory row")?;
        if fixed_end > bytes.len() { return Err(format!("Godot PCK directory row {index} is truncated")); }
        let raw_path = bytes.get(cursor..path_end).ok_or("Truncated Godot PCK path")?;
        let path_end_trimmed = raw_path.iter().rposition(|byte| *byte != 0).map(|last| last + 1).unwrap_or(0);
        let source_path = std::str::from_utf8(&raw_path[..path_end_trimmed]).map_err(|_| "Godot PCK member path is not valid UTF-8")?;
        if source_path.is_empty() || source_path.as_bytes().contains(&0) { return Err("Godot PCK member path is empty or contains NUL".into()); }
        let offset = usize::try_from(read_le64(bytes, path_end).ok_or("Truncated Godot PCK entry offset")?).map_err(|_| "Godot PCK member offset exceeds the host range")?;
        let size = usize::try_from(read_le64(bytes, path_end + 8).ok_or("Truncated Godot PCK entry size")?).map_err(|_| "Godot PCK member size exceeds the host range")?;
        let entry_flags = if version == 1 { 0 } else { read_le32(bytes, path_end + 32).ok_or("Truncated Godot PCK entry flags")? };
        if entry_flags & !1 != 0 { return Err(format!("Godot PCK member {source_path} declares unsupported flags 0x{entry_flags:x}")); }
        rows.push((source_path.to_string(), offset, size, entry_flags & 1 != 0));
        cursor = fixed_end;
        let _ = index;
    }
    let directory_end = cursor;
    let mut members = Vec::new();
    let mut encrypted_count = 0usize;
    for (source_path, offset, size, encrypted) in rows {
        if file_base > bytes.len() || offset > bytes.len() - file_base { return Err(format!("Godot PCK member offset exceeds the pack: {source_path}")); }
        let start = file_base + offset;
        let end = span_end(start, size, "Godot PCK member")?;
        if end > bytes.len() { return Err(format!("Godot PCK member exceeds the pack: {source_path}")); }
        if size > 0 && start < directory_end && end > directory { return Err(format!("Godot PCK member overlaps its directory: {source_path}")); }
        if encrypted {
            encrypted_count += 1;
            limitations.push(format!("Encrypted Godot PCK member {source_path} was inventoried as declared but not extracted."));
        } else {
            let logical = source_path.strip_prefix("res://").unwrap_or(&source_path).to_string();
            add_member_range(&mut members, bytes, logical, start, size)?;
        }
    }
    Ok(ContainerRead { members, coverage: if encrypted_count > 0 { "unknown" } else { "complete" }, limitations })
}

fn read_wxapkg(bytes: &[u8]) -> Result<ContainerRead, String> {
    if bytes.starts_with(b"V1MMWX") {
        return Ok(ContainerRead { members: Vec::new(), coverage: "unknown", limitations: vec!["V1MMWX wxapkg package is encrypted; member identities and bytes remain unknown.".into()] });
    }
    if bytes.len() < 18 || bytes[0] != 0xbe || bytes[13] != 0xed { return Err("wxapkg header magic is malformed".into()); }
    let index_length = read_be32(bytes, 5).ok_or("Truncated wxapkg index length")?;
    let data_length = read_be32(bytes, 9).ok_or("Truncated wxapkg data length")?;
    let file_count = read_be32(bytes, 14).ok_or("Truncated wxapkg member count")?;
    if file_count == 0 || file_count > 65_536 { return Err("wxapkg member count is zero or exceeds the 65,536-entry limit".into()); }
    let table_len = if index_length >= 4 && index_length - 4 >= file_count.saturating_mul(12) { index_length - 4 } else { index_length };
    if table_len < file_count.saturating_mul(12) { return Err("wxapkg member table is too small for its declared count".into()); }
    let table_start = 18usize;
    let table_end = span_end(table_start, table_len, "wxapkg member table")?;
    if table_end > bytes.len() { return Err("wxapkg member table extends beyond the file".into()); }
    let data_end = span_end(table_end, data_length, "wxapkg data region")?;
    if data_end > bytes.len() { return Err("wxapkg declared data region extends beyond the file".into()); }
    let mut cursor = table_start;
    let mut members = Vec::new();
    let mut paths = HashSet::new();
    for index in 0..file_count {
        let name_len = read_be32(bytes, cursor).ok_or("Truncated wxapkg row length")?;
        cursor = cursor.checked_add(4).ok_or("wxapkg table cursor overflow")?;
        if name_len == 0 || name_len > 64 * 1024 || span_end(cursor, name_len + 8, "wxapkg member row")? > table_end { return Err(format!("wxapkg member row {index} is malformed")); }
        let raw_path = std::str::from_utf8(&bytes[cursor..cursor + name_len]).map_err(|_| "wxapkg member path is not valid UTF-8")?;
        cursor += name_len;
        let offset = read_be32(bytes, cursor).ok_or("Truncated wxapkg member offset")?;
        let size = read_be32(bytes, cursor + 4).ok_or("Truncated wxapkg member size")?;
        cursor += 8;
        let path = raw_path.strip_prefix('/').unwrap_or(raw_path).to_string();
        if path.is_empty() || path.as_bytes().contains(&0) { return Err("wxapkg member path is empty or contains NUL".into()); }
        let end = span_end(offset, size, "wxapkg member")?;
        if offset < table_end || end > data_end { return Err(format!("wxapkg member {path} exceeds the declared data region")); }
        if !paths.insert(path.clone()) { return Err(format!("wxapkg contains duplicate member path {path}")); }
        add_member_range(&mut members, bytes, path, offset, size)?;
    }
    if cursor > table_end { return Err("wxapkg member rows exceed the declared index".into()); }
    Ok(ContainerRead { members, coverage: "complete", limitations: vec!["wxapkg member data is stored verbatim; source reconstruction, encrypted package contents, and runtime behavior are not established.".into()] })
}

fn decode_lz4_block(encoded: &[u8], expected: usize, ceiling: usize) -> Result<Vec<u8>, String> {
    if expected > ceiling { return Err(format!("LZ4 block declares {expected} bytes, above the {ceiling}-byte decode ceiling")); }
    let mut output = Vec::with_capacity(expected);
    let mut input = 0usize;
    while input < encoded.len() {
        let token = encoded[input];
        input += 1;
        let mut literal_length = usize::from(token >> 4);
        if literal_length == 15 {
            loop {
                let extension = *encoded.get(input).ok_or("Truncated LZ4 literal length")?;
                input += 1;
                literal_length = literal_length.checked_add(usize::from(extension)).ok_or("LZ4 literal length overflow")?;
                if extension != 255 { break; }
            }
        }
        let literal_end = input.checked_add(literal_length).ok_or("LZ4 literal range overflow")?;
        let literals = encoded.get(input..literal_end).ok_or("Truncated LZ4 literals")?;
        if output.len().checked_add(literals.len()).filter(|end| *end <= expected).is_none() { return Err("LZ4 literals exceed the declared decoded size".into()); }
        output.extend_from_slice(literals);
        input = literal_end;
        if input == encoded.len() { break; }
        let distance = read_le16(encoded, input).ok_or("Truncated LZ4 match distance")?;
        input += 2;
        if distance == 0 || distance > output.len() { return Err("Invalid LZ4 match distance".into()); }
        let mut match_length = usize::from(token & 0x0f) + 4;
        if token & 0x0f == 15 {
            loop {
                let extension = *encoded.get(input).ok_or("Truncated LZ4 match length")?;
                input += 1;
                match_length = match_length.checked_add(usize::from(extension)).ok_or("LZ4 match length overflow")?;
                if extension != 255 { break; }
            }
        }
        if output.len().checked_add(match_length).filter(|end| *end <= expected).is_none() { return Err("LZ4 match exceeds the declared decoded size".into()); }
        for _ in 0..match_length {
            let byte = output[output.len() - distance];
            output.push(byte);
        }
    }
    if output.len() != expected { return Err(format!("LZ4 block produced {} bytes, declared {expected}", output.len())); }
    Ok(output)
}

fn unity_cstring(bytes: &[u8], cursor: &mut usize, end: usize) -> Result<String, String> {
    if *cursor >= end { return Err("Truncated UnityFS string".into()); }
    let start = *cursor;
    let remaining = bytes.get(start..end).ok_or("Invalid UnityFS string extent")?;
    let length = remaining.iter().take(1025).position(|byte| *byte == 0).ok_or("UnityFS string is unterminated or exceeds 1,024 bytes")?;
    let value = std::str::from_utf8(&remaining[..length]).map_err(|_| "UnityFS string is not valid UTF-8")?.to_string();
    *cursor = start + length + 1;
    Ok(value)
}

fn read_unityfs(bytes: &[u8]) -> Result<ContainerRead, String> {
    const TABLE_LIMIT: usize = 16 * 1024 * 1024;
    const BLOCK_LIMIT: usize = 64 * 1024 * 1024;
    const EXPANSION_LIMIT: usize = 512 * 1024 * 1024;
    if bytes.len() < 20 || !bytes.starts_with(b"UnityFS\0") { return Err("UnityFS header is truncated or malformed".into()); }
    let mut cursor = 8usize;
    let version = read_be32(bytes, cursor).ok_or("Truncated UnityFS format version")?;
    cursor += 4;
    if !(6..=8).contains(&version) { return Err(format!("Unsupported UnityFS format version {version}")); }
    let player_version = unity_cstring(bytes, &mut cursor, bytes.len())?;
    let engine_version = unity_cstring(bytes, &mut cursor, bytes.len())?;
    let fixed_end = cursor.checked_add(20).ok_or("UnityFS header extent overflows")?;
    if fixed_end > bytes.len() { return Err("Truncated UnityFS fixed header".into()); }
    let declared_size = usize::try_from(read_be64(bytes, cursor).ok_or("Truncated UnityFS declared size")?).map_err(|_| "UnityFS declared size exceeds the host range")?;
    let compressed_info_size = read_be32(bytes, cursor + 8).ok_or("Truncated UnityFS compressed table size")?;
    let uncompressed_info_size = read_be32(bytes, cursor + 12).ok_or("Truncated UnityFS table size")?;
    let flags = read_be32(bytes, cursor + 16).ok_or("Truncated UnityFS flags")?;
    cursor = fixed_end;
    if declared_size > bytes.len() || declared_size < cursor { return Err("UnityFS declared size is outside the selected file".into()); }
    if compressed_info_size > TABLE_LIMIT || uncompressed_info_size > TABLE_LIMIT { return Err("UnityFS blocks-info table exceeds its 16 MiB reader ceiling".into()); }
    let engine_revision = engine_version.split(|ch| ch == '.' || ch == 'a' || ch == 'b' || ch == 'f' || ch == 'p').filter_map(|part| part.parse::<u32>().ok()).take(3).collect::<Vec<_>>();
    let modern_padding = engine_revision.as_slice() >= [2020, 3, 34].as_slice() || engine_revision.first().is_some_and(|major| *major > 2022);
    let aligned_header = version >= 7 || engine_revision.as_slice() >= [2019, 4, 15].as_slice();
    let data_padding = modern_padding && flags & 0x200 != 0;
    let compression = flags & 0x3f;
    let mut limitations = vec!["UnityFS data hash, executable semantics, and serialized Unity objects are not decoded; member bytes are exposed as stored after bounded block decoding.".into()];
    if flags & 0x1400 != 0 || (flags & 0x200 != 0 && !modern_padding && version < 7) {
        return Ok(ContainerRead { members: Vec::new(), coverage: "unknown", limitations: vec!["UnityFS declares bundle encryption; member identities and contents remain unknown.".into()] });
    }
    if engine_revision.is_empty() && flags & 0x200 != 0 && version < 7 {
        return Ok(ContainerRead { members: Vec::new(), coverage: "unknown", limitations: vec!["UnityFS producer revision is unknown and flag 0x200 can indicate either padding or encryption; member layout is ambiguous.".into()] });
    }
    if !matches!(compression, 0 | 1 | 2 | 3) { return Ok(ContainerRead { members: Vec::new(), coverage: "unknown", limitations: vec![format!("UnityFS blocks-info compression {compression} is unsupported; member identities remain unknown.")] }); }
    let after_header = if aligned_header { align_extent(cursor, 16)? } else { cursor };
    if after_header > declared_size { return Err("UnityFS declared size excludes its padded header".into()); }
    let blocks_info_at_end = flags & 0x80 != 0;
    let info_offset = if blocks_info_at_end { declared_size.checked_sub(compressed_info_size).ok_or("UnityFS blocks-info table exceeds the declared file")? } else { after_header };
    let info_end = span_end(info_offset, compressed_info_size, "UnityFS blocks-info table")?;
    if info_offset < after_header || info_end > declared_size { return Err("UnityFS blocks-info table lies outside the declared file".into()); }
    let raw_info = bytes.get(info_offset..info_end).ok_or("Truncated UnityFS blocks-info table")?;
    let table = if compression == 0 {
        if raw_info.len() != uncompressed_info_size { return Err("UnityFS plain blocks-info size disagrees with its declaration".into()); }
        raw_info.to_vec()
    } else if compression == 1 {
        super::compression::decode_unity_lzma(raw_info, uncompressed_info_size, BLOCK_LIMIT)
            .map_err(|error| format!("Could not decode UnityFS LZMA block table: {error}"))?
    } else {
        decode_lz4_block(raw_info, uncompressed_info_size, BLOCK_LIMIT)?
    };
    if table.len() < 24 { return Err("UnityFS blocks-info table is truncated".into()); }
    let data_start_unaligned = if blocks_info_at_end { after_header } else { info_end };
    let data_start = if data_padding { align_extent(data_start_unaligned, 16)? } else { data_start_unaligned };
    let data_end = if blocks_info_at_end { info_offset } else { declared_size };
    if data_start > data_end { return Err("UnityFS data area is inverted".into()); }
    let block_count = read_be32(&table, 16).ok_or("Truncated UnityFS block count")?;
    if block_count > 65_536 { return Err("UnityFS block count exceeds the 65,536-entry structural limit".into()); }
    let mut table_cursor = 20usize;
    let mut stream_start = 0usize;
    let mut compressed_start = 0usize;
    let mut blocks = Vec::new();
    for index in 0..block_count {
        let uncompressed = read_be32(&table, table_cursor).ok_or("Truncated UnityFS block row")?;
        let compressed = read_be32(&table, table_cursor + 4).ok_or("Truncated UnityFS block row")?;
        let block_flags = read_le16(&table, table_cursor + 8).ok_or("Truncated UnityFS block flags")?;
        table_cursor += 10;
        if uncompressed > BLOCK_LIMIT || compressed > BLOCK_LIMIT + BLOCK_LIMIT / 255 + 16 { return Err(format!("UnityFS block {index} exceeds its bounded decoder allowance")); }
        if stream_start.checked_add(uncompressed).filter(|end| *end <= EXPANSION_LIMIT).is_none() { return Err("UnityFS decoded block stream exceeds the 512 MiB reader ceiling".into()); }
        if compressed_start.checked_add(compressed).filter(|end| data_start + *end <= data_end).is_none() { return Err("UnityFS compressed blocks exceed the data region".into()); }
        let block_compression = block_flags & 0x3f;
        if block_compression == 0 && uncompressed != compressed { return Err(format!("UnityFS plain block {index} size disagrees with its declaration")); }
        if compressed == 0 && uncompressed > 0 { return Err(format!("UnityFS compressed block {index} declares no stored bytes")); }
        blocks.push((stream_start, uncompressed, compressed_start, compressed, block_compression));
        stream_start += uncompressed;
        compressed_start += compressed;
    }
    let node_count = read_be32(&table, table_cursor).ok_or("UnityFS node count is missing")?;
    table_cursor += 4;
    if node_count > 262_144 { return Err("UnityFS node count exceeds the 262,144-entry structural limit".into()); }
    let mut rows = Vec::new();
    for index in 0..node_count {
        let offset = usize::try_from(read_be64(&table, table_cursor).ok_or("Truncated UnityFS node offset")?).map_err(|_| "UnityFS node offset exceeds the host range")?;
        let size = usize::try_from(read_be64(&table, table_cursor + 8).ok_or("Truncated UnityFS node size")?).map_err(|_| "UnityFS node size exceeds the host range")?;
        let node_flags = read_be32(&table, table_cursor + 16).ok_or("Truncated UnityFS node flags")?;
        table_cursor += 20;
        let path = unity_cstring(&table, &mut table_cursor, table.len()).map_err(|_| format!("UnityFS node {index} path is truncated"))?;
        if path.is_empty() { return Err("UnityFS node path is empty".into()); }
        if span_end(offset, size, "UnityFS node")? > stream_start { return Err(format!("UnityFS member exceeds decoded block stream: {path}")); }
        rows.push((path, offset, size, node_flags));
    }
    let mut members = Vec::new();
    for (path, offset, size, node_flags) in rows {
        if node_flags & 1 != 0 { members.push(ContainerMember::directory(path, None)); continue; }
        let mut output = Vec::with_capacity(size);
        let range_end = offset + size;
        let mut available = true;
        for &(stream_offset, plain_size, stored_offset, stored_size, block_compression) in &blocks {
            let block_end = stream_offset + plain_size;
            let from = offset.max(stream_offset);
            let to = range_end.min(block_end);
            if to <= from { continue; }
            if !matches!(block_compression, 0 | 1 | 2 | 3) { available = false; break; }
            let encoded_start = data_start.checked_add(stored_offset).ok_or("UnityFS data offset overflows")?;
            let encoded_end = span_end(encoded_start, stored_size, "UnityFS compressed block")?;
            let encoded = bytes.get(encoded_start..encoded_end).ok_or("UnityFS compressed block is truncated")?;
            let decoded;
            let plain = match block_compression {
                0 => encoded,
                1 => { decoded = super::compression::decode_unity_lzma(encoded, plain_size, BLOCK_LIMIT)?; decoded.as_slice() }
                2 | 3 => { decoded = decode_lz4_block(encoded, plain_size, BLOCK_LIMIT)?; decoded.as_slice() }
                _ => { available = false; break; }
            };
            output.extend_from_slice(&plain[from - stream_offset..to - stream_offset]);
        }
        if !available {
            limitations.push(format!("UnityFS member {path} uses unsupported compression; no content hash or child artifact was produced."));
            continue;
        }
        if output.len() != size { return Err(format!("UnityFS member {path} has incomplete block coverage")); }
        members.push(ContainerMember::file(path, output));
    }
    let coverage = if limitations.len() > 1 { "unknown" } else { "complete" };
    let _ = player_version;
    Ok(ContainerRead { members, coverage, limitations })
}

fn read_varint7(bytes: &[u8], cursor: &mut usize) -> Result<usize, String> {
    let mut value = 0usize;
    for shift in (0..=28).step_by(7) {
        let byte = *bytes.get(*cursor).ok_or("Truncated length-prefixed bundle string")?;
        *cursor += 1;
        if shift == 28 && byte > 7 { return Err("Bundle string length exceeds the signed 32-bit range".into()); }
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 { return Ok(value); }
    }
    Err("Bundle string length has an invalid 7-bit encoding".into())
}

fn read_bundle_string(bytes: &[u8], cursor: &mut usize, maximum: usize) -> Result<String, String> {
    let length = read_varint7(bytes, cursor)?;
    if length > maximum { return Err(format!("Bundle string length {length} exceeds its {maximum}-byte reader limit")); }
    let end = cursor.checked_add(length).ok_or("Bundle string extent overflows")?;
    let value = std::str::from_utf8(bytes.get(*cursor..end).ok_or("Bundle string extends beyond its manifest")?)
        .map_err(|_| "Bundle path is not valid UTF-8")?.to_owned();
    *cursor = end;
    Ok(value)
}

fn portable_member_path(path: &str, format: &str) -> Result<String, String> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || path.as_bytes().contains(&0) {
        return Err(format!("{format} member has an empty, absolute, or NUL-containing path"));
    }
    let normalized = path.replace('\\', "/");
    if normalized.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
        return Err(format!("{format} member has an unsafe path: {path:?}"));
    }
    Ok(normalized)
}

fn read_dotnet_bundle(bytes: &[u8]) -> Result<ContainerRead, String> {
    const SIGNATURE: &[u8] = &[0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];
    let marker = bytes.windows(SIGNATURE.len()).enumerate().find_map(|(index, window)| (window == SIGNATURE).then_some(index));
    let marker = marker.ok_or("Selected file has no .NET bundle marker")?;
    let header = marker.checked_sub(8).and_then(|at| read_le64(bytes, at)).ok_or(".NET bundle marker has no preceding header offset")?;
    let header = usize::try_from(header).map_err(|_| ".NET bundle header offset exceeds the host range")?;
    if header == 0 || header >= bytes.len() { return Err(".NET bundle header offset is outside the host file".into()); }
    let mut cursor = header;
    let major = read_le32(bytes, cursor).ok_or("Truncated .NET bundle major version")?;
    let minor = read_le32(bytes, cursor + 4).ok_or("Truncated .NET bundle minor version")?;
    cursor += 8;
    if !matches!(major, 1 | 2 | 6) || minor != 0 { return Err(format!("Unsupported .NET bundle header {major}.{minor}; supported versions are 1.0, 2.0 and 6.0")); }
    let signed_count = i32::from_le_bytes(bytes.get(cursor..cursor + 4).ok_or("Truncated .NET bundle file count")?.try_into().map_err(|_| "Truncated .NET bundle file count")?);
    cursor += 4;
    if signed_count < 0 || signed_count > 65_536 { return Err(".NET bundle file count is negative or exceeds the 65,536-entry reader limit".into()); }
    let count = signed_count as usize;
    let minimum_entry = if major == 6 { 26usize } else { 18usize };
    let after_bundle_id = (if major >= 2 { 40usize } else { 0 }).checked_add(count.checked_mul(minimum_entry).ok_or(".NET bundle table size overflows")?).ok_or(".NET bundle manifest size overflows")?;
    let _bundle_id = read_bundle_string(bytes, &mut cursor, 1 << 20)?;
    if cursor.checked_add(after_bundle_id).filter(|end| *end <= bytes.len()).is_none() { return Err(".NET bundle manifest is too short for its declared table".into()); }
    let mut configurations = Vec::new();
    if major >= 2 {
        for file_type in [3u8, 4u8] {
            let config_offset = i64::from_le_bytes(bytes.get(cursor..cursor + 8).ok_or("Truncated .NET bundle configuration range")?.try_into().map_err(|_| "Truncated .NET bundle configuration range")?);
            let config_size = i64::from_le_bytes(bytes.get(cursor + 8..cursor + 16).ok_or("Truncated .NET bundle configuration range")?.try_into().map_err(|_| "Truncated .NET bundle configuration range")?);
            cursor += 16;
            if config_offset < 0 || config_size < 0 { return Err(".NET bundle configuration range is negative".into()); }
            configurations.push((file_type, config_offset as u64, config_size as u64));
        }
        let bundle_flags = read_le64(bytes, cursor).ok_or("Truncated .NET bundle flags")?;
        cursor += 8;
        if bundle_flags > 1 { return Err(format!("Unsupported .NET bundle flags: {bundle_flags}")); }
    }
    let mut members = Vec::new();
    let mut ranges = Vec::new();
    let mut expanded = 0usize;
    let mut manifest_files = Vec::new();
    for index in 0..count {
        let offset_raw = i64::from_le_bytes(bytes.get(cursor..cursor + 8).ok_or("Truncated .NET bundle entry offset")?.try_into().map_err(|_| "Truncated .NET bundle entry offset")?);
        let size_raw = i64::from_le_bytes(bytes.get(cursor + 8..cursor + 16).ok_or("Truncated .NET bundle entry size")?.try_into().map_err(|_| "Truncated .NET bundle entry size")?);
        cursor += 16;
        let compressed_raw = if major == 6 {
            let value = i64::from_le_bytes(bytes.get(cursor..cursor + 8).ok_or("Truncated .NET bundle compressed size")?.try_into().map_err(|_| "Truncated .NET bundle compressed size")?);
            cursor += 8;
            value
        } else { 0 };
        let file_type = *bytes.get(cursor).ok_or("Truncated .NET bundle file type")?;
        cursor += 1;
        if offset_raw < 0 || size_raw < 0 || compressed_raw < 0 { return Err(format!(".NET bundle entry {index} has a negative offset or size")); }
        let path = portable_member_path(&read_bundle_string(bytes, &mut cursor, 1 << 20)?, ".NET bundle")?;
        let offset = usize::try_from(offset_raw).map_err(|_| ".NET bundle entry offset exceeds the host range")?;
        let size = usize::try_from(size_raw).map_err(|_| ".NET bundle entry size exceeds the host range")?;
        let compressed = usize::try_from(compressed_raw).map_err(|_| ".NET bundle compressed size exceeds the host range")?;
        let stored = if compressed == 0 { size } else { compressed };
        let end = span_end(offset, stored, ".NET bundle entry")?;
        if end > header { return Err(format!(".NET bundle entry crosses its manifest: {path}")); }
        if size > 64 * 1024 * 1024 || stored > 64 * 1024 * 1024 { return Err(format!(".NET bundle entry exceeds the 64 MiB reader ceiling: {path}")); }
        expanded = expanded.checked_add(size).filter(|total| *total <= 512 * 1024 * 1024).ok_or(".NET bundle decoded bytes exceed the 512 MiB reader ceiling")?;
        if stored > 0 { ranges.push((offset, end, path.clone())); }
        manifest_files.push((file_type, offset as u64, size as u64, compressed));
        let stored_bytes = bytes.get(offset..end).ok_or("Truncated .NET bundle member")?;
        let decoded = if compressed == 0 {
            stored_bytes.to_vec()
        } else if super::compression::zlib_wrapped(stored_bytes) {
            // Bundle members are raw DEFLATE. A stream that also matches a zlib
            // header stays on the raw decoder so that wrapper is not stripped.
            super::compression::inflate_raw(stored_bytes, size, 64 * 1024 * 1024)
                .map_err(|error| format!("Could not decode .NET bundle member {path}: {error}"))?
        } else {
            super::compression::inflate_auto(stored_bytes, size, 64 * 1024 * 1024)
                .map_err(|error| format!("Could not decode .NET bundle member {path}: {error}"))?
        };
        let mut member = ContainerMember::file(path, decoded);
        if compressed != 0 { member.compressed_size = Some(compressed as u64); }
        members.push(member);
    }
    for (file_type, offset, size) in configurations {
        if (offset != 0 || size != 0) && !manifest_files.iter().any(|(kind, file_offset, file_size, compressed)| *kind == file_type && *file_offset == offset && *file_size == size && *compressed == 0) {
            return Err(".NET bundle configuration range disagrees with its file table".into());
        }
    }
    ranges.sort_by_key(|range| range.0);
    let mut occupied = 0usize;
    for (start, end, path) in ranges {
        if start < occupied { return Err(format!("Overlapping .NET bundle entries: {path}")); }
        occupied = end;
    }
    let limitations = vec![".NET bundle file type declarations are retained only as bytes; assemblies are not loaded, bundle configuration is not interpreted, and no host code is executed.".into()];
    Ok(ContainerRead { members, coverage: "complete", limitations })
}

fn read_pyinstaller_pyz(bytes: &[u8]) -> Result<ContainerRead, String> {
    let members = super::pyinstaller::read_pyz(bytes)?
        .into_iter()
        .map(|(path, content)| ContainerMember::file(path, content))
        .collect();
    Ok(ContainerRead {
        members,
        coverage: "complete",
        limitations: vec!["PYZ modules are decompressed and listed as bytecode; Python bytecode, imports, and runtime behavior are not interpreted.".into()],
    })
}

fn read_pyinstaller(bytes: &[u8]) -> Result<ContainerRead, String> {
    const MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    const COOKIE_SEARCH: usize = 16 * 1024 * 1024;
    const TOC_LIMIT: usize = 32 * 1024 * 1024;
    let search_start = bytes.len().saturating_sub(COOKIE_SEARCH);
    let mut from = bytes.len();
    let mut selected = None;
    while from >= MAGIC.len() {
        let Some(relative) = bytes.get(search_start..from).and_then(|tail| tail.windows(MAGIC.len()).rposition(|window| window == MAGIC)) else { break };
        let cookie = search_start + relative;
        for cookie_size in [88usize, 24usize] {
            let Some(end) = cookie.checked_add(cookie_size).filter(|end| *end <= bytes.len()) else { continue };
            let package_length = read_be32(bytes, cookie + 8).unwrap_or(usize::MAX);
            let toc_offset = read_be32(bytes, cookie + 12).unwrap_or(usize::MAX);
            let toc_length = read_be32(bytes, cookie + 16).unwrap_or(usize::MAX);
            if cookie_size == 24 && read_be32(bytes, cookie + 20).is_none() { continue; }
            if cookie_size == 88 && end.checked_sub(64).is_none() { continue; }
            if toc_length > TOC_LIMIT || toc_offset.checked_add(toc_length).and_then(|total| total.checked_add(cookie_size)) != Some(package_length) { continue; }
            if package_length > end { continue; }
            let archive_start = end - package_length;
            if archive_start.checked_add(package_length).filter(|value| *value <= bytes.len()).is_none() { continue; }
            if toc_offset.checked_add(toc_length).filter(|value| *value <= package_length - cookie_size).is_none() { continue; }
            selected = Some((cookie, cookie_size, archive_start, toc_offset, toc_length));
            break;
        }
        if selected.is_some() { break; }
        from = search_start + relative;
    }
    let Some((_cookie, _cookie_size, archive_start, toc_offset, toc_length)) = selected else { return Err("PyInstaller CArchive cookie was not found in the bounded 16 MiB tail scan".into()); };
    let toc_start = archive_start.checked_add(toc_offset).ok_or("PyInstaller TOC offset overflows")?;
    let toc_end = span_end(toc_start, toc_length, "PyInstaller TOC")?;
    let table = bytes.get(toc_start..toc_end).ok_or("PyInstaller TOC extends beyond the archive")?;
    let mut cursor = 0usize;
    let mut members = Vec::new();
    let mut ranges = Vec::new();
    let mut count = 0usize;
    while cursor < table.len() {
        if count >= 100_000 { return Err("PyInstaller TOC exceeds the 100,000-entry reader limit".into()); }
        let record_length = read_be32(table, cursor).ok_or("Truncated PyInstaller TOC record length")?;
        if record_length < 18 { return Err(format!("PyInstaller TOC record {count} is shorter than its 18-byte header")); }
        let record_end = span_end(cursor, record_length, "PyInstaller TOC record")?;
        let record = table.get(cursor..record_end).ok_or("PyInstaller TOC record extends beyond the table")?;
        let offset = read_be32(record, 4).ok_or("Truncated PyInstaller member offset")?;
        let compressed = read_be32(record, 8).ok_or("Truncated PyInstaller compressed size")?;
        let size = read_be32(record, 12).ok_or("Truncated PyInstaller member size")?;
        let compression = record[16];
        let role = record[17];
        if compression > 1 { return Err(format!("PyInstaller record {count} declares unsupported compression flag {compression}")); }
        if !matches!(role, 0x20..=0x7e) { return Err(format!("PyInstaller record {count} has a non-printable type code")); }
        let name_bytes = &record[18..];
        let name_end = name_bytes.iter().position(|byte| *byte == 0).ok_or("PyInstaller TOC name is not NUL-terminated")?;
        if name_end == 0 || name_bytes[name_end + 1..].iter().any(|byte| *byte != 0) { return Err("PyInstaller TOC name is empty or not NUL-padded".into()); }
        let name = std::str::from_utf8(&name_bytes[..name_end]).map_err(|_| "PyInstaller TOC name is not valid UTF-8")?;
        let path = portable_member_path(name, "PyInstaller")?;
        if matches!(role, b'o' | b'd') && (compressed != 0 || size != 0 || compression != 0) { return Err(format!("PyInstaller declaration {path:?} unexpectedly owns bytes")); }
        if compression == 0 && compressed != size { return Err(format!("PyInstaller stored member size disagrees for {path:?}")); }
        if offset > toc_offset { return Err(format!("PyInstaller member offset exceeds its TOC: {path}")); }
        let stored_end = offset.checked_add(compressed).ok_or("PyInstaller member range overflows")?;
        if stored_end > toc_offset { return Err(format!("PyInstaller member crosses its TOC: {path}")); }
        if compressed > 0 { ranges.push((offset, stored_end, path.clone())); }
        let absolute = archive_start.checked_add(offset).ok_or("PyInstaller member position overflows")?;
        let stored_end = span_end(absolute, compressed, "PyInstaller member")?;
        let stored = bytes.get(absolute..stored_end).ok_or("PyInstaller member extends beyond its carrier")?;
        let decoded = if compression == 0 {
            if stored.len() != size { return Err(format!("PyInstaller stored member size disagrees for {path:?}")); }
            stored.to_vec()
        } else if super::compression::zlib_wrapped(stored) {
            super::compression::inflate_auto(stored, size, 64 * 1024 * 1024)
                .map_err(|error| format!("Could not decode PyInstaller member {path}: {error}"))?
        } else {
            super::compression::inflate_zlib(stored, Some(size), 64 * 1024 * 1024)
                .map_err(|error| format!("Could not decode PyInstaller member {path}: {error}"))?
        };
        let mut member = ContainerMember::file(path, decoded);
        if compression != 0 { member.compressed_size = Some(compressed as u64); }
        members.push(member);
        cursor = record_end;
        count += 1;
    }
    ranges.sort_by_key(|range| range.0);
    let mut occupied = 0usize;
    for (start, end, path) in ranges {
        if start < occupied { return Err(format!("Overlapping PyInstaller members: {path}")); }
        occupied = end;
    }
    let limitations = vec!["PyInstaller CArchive and PYZ member bytes are decompressed; Python bytecode, imports, and runtime behavior are not interpreted.".into()];
    Ok(ContainerRead { members, coverage: "complete", limitations })
}

fn fit_string_metadata(value: Option<&[u8]>) -> (Json, Option<String>, bool) {
    let Some(value) = value else { return (Null, None, false); };
    let valid = value.last() == Some(&0) && !value[..value.len().saturating_sub(1)].contains(&0);
    if !valid { return (Null, None, true); }
    match std::str::from_utf8(&value[..value.len() - 1]) {
        Ok(text) => (super::text(text), Some(text.to_owned()), false),
        Err(_) => (Null, None, true),
    }
}

fn fit_address_metadata(value: Option<&[u8]>) -> (Json, Option<String>, bool) {
    let Some(value) = value else { return (Null, None, false); };
    if !matches!(value.len(), 4 | 8) { return (Null, None, true); }
    let mut address = 0u64;
    for byte in value { address = (address << 8) | u64::from(*byte); }
    let text = format!("0x{address:x}");
    (super::text(&text), Some(text), false)
}

fn read_fit(bytes: &[u8]) -> Result<ContainerRead, String> {
    const FDT_HEADER_BYTES: usize = 40;
    const FDT_LIMIT: usize = 16 * 1024 * 1024;
    const FDT_BEGIN_NODE: usize = 1;
    const FDT_END_NODE: usize = 2;
    const FDT_PROP: usize = 3;
    const FDT_NOP: usize = 4;
    const FDT_END: usize = 9;
    #[derive(Default)]
    struct Node { name: String, parent: Option<usize>, children: Vec<usize>, properties: HashMap<String, Vec<u8>> }
    if read_be32(bytes, 0) != Some(0xd00d_feed) || bytes.len() < FDT_HEADER_BYTES { return Err("FIT device-tree header is truncated or malformed".into()); }
    let totalsize = read_be32(bytes, 4).ok_or("Truncated FIT device-tree size")?;
    let structure_at = read_be32(bytes, 8).ok_or("Truncated FIT structure offset")?;
    let strings_at = read_be32(bytes, 12).ok_or("Truncated FIT strings offset")?;
    let version = read_be32(bytes, 20).ok_or("Truncated FIT device-tree version")?;
    let strings_size = read_be32(bytes, 32).ok_or("Truncated FIT strings size")?;
    let structure_size = read_be32(bytes, 36).ok_or("Truncated FIT structure size")?;
    if totalsize < FDT_HEADER_BYTES || totalsize > bytes.len() { return Err("FIT device-tree total size exceeds the selected file".into()); }
    if totalsize > FDT_LIMIT { return Err(format!("FIT device-tree size {totalsize} exceeds the 16 MiB reader ceiling")); }
    if version < 16 { return Err(format!("Unsupported FIT device-tree version {version}")); }
    let structure_end = span_end(structure_at, structure_size, "FIT structure block")?;
    let strings_end = span_end(strings_at, strings_size, "FIT strings block")?;
    if structure_at < FDT_HEADER_BYTES || structure_end > totalsize || strings_end > totalsize { return Err("FIT device-tree blocks lie outside totalsize".into()); }
    let strings = bytes.get(strings_at..strings_end).ok_or("FIT strings block is truncated")?;
    let mut nodes = Vec::<Node>::new();
    let mut stack = Vec::<usize>::new();
    let mut cursor = structure_at;
    let mut saw_end = false;
    while cursor < structure_end {
        let token = read_be32(bytes, cursor).ok_or("Truncated FIT structure token")?;
        cursor += 4;
        match token {
            FDT_BEGIN_NODE => {
                let remaining = bytes.get(cursor..structure_end).ok_or("Invalid FIT node name extent")?;
                let name_len = remaining.iter().position(|byte| *byte == 0).ok_or("Unterminated FIT node name")?;
                let name = std::str::from_utf8(&remaining[..name_len]).map_err(|_| "FIT node name is not valid UTF-8")?.to_owned();
                let parent = stack.last().copied();
                let index = nodes.len();
                if index >= 262_144 { return Err("FIT node count exceeds the 262,144-entry reader limit".into()); }
                nodes.push(Node { name, parent, ..Node::default() });
                if let Some(parent) = parent { nodes[parent].children.push(index); }
                stack.push(index);
                cursor = align_extent(cursor.checked_add(name_len + 1).ok_or("FIT node name extent overflows")?, 4)?;
                if cursor > structure_end { return Err("FIT node name padding exceeds its structure block".into()); }
            }
            FDT_END_NODE => { if stack.pop().is_none() { return Err("FIT END_NODE has no open node".into()); } }
            FDT_PROP => {
                let length = read_be32(bytes, cursor).ok_or("Truncated FIT property length")?;
                let name_offset = read_be32(bytes, cursor + 4).ok_or("Truncated FIT property name offset")?;
                cursor += 8;
                let value_end = span_end(cursor, length, "FIT property")?;
                if value_end > structure_end { return Err("FIT property exceeds its structure block".into()); }
                let name_tail = strings.get(name_offset..).ok_or("FIT property name offset exceeds the strings block")?;
                let name_len = name_tail.iter().position(|byte| *byte == 0).ok_or("FIT property name is unterminated")?;
                let name = std::str::from_utf8(&name_tail[..name_len]).map_err(|_| "FIT property name is not valid UTF-8")?.to_owned();
                let node = *stack.last().ok_or("FIT property is outside a node")?;
                if nodes[node].properties.contains_key(&name) { return Err(format!("FIT node declares property {name:?} more than once")); }
                nodes[node].properties.insert(name, bytes.get(cursor..value_end).ok_or("FIT property data is truncated")?.to_vec());
                cursor = align_extent(value_end, 4)?;
                if cursor > structure_end { return Err("FIT property padding exceeds its structure block".into()); }
            }
            FDT_NOP => (),
            FDT_END => { if !stack.is_empty() { return Err("FIT END token occurs before all nodes are closed".into()); } saw_end = true; break; }
            other => return Err(format!("Unsupported FIT structure token {other}")),
        }
    }
    if !saw_end { return Err("FIT structure has no END token".into()); }
    let root = nodes.first().ok_or("FIT structure has no root node")?;
    if root.name != "" { return Err("FIT root node has a non-empty name".into()); }
    let images_index = root.children.iter().copied().find(|index| nodes[*index].name == "images").ok_or("FIT root has no /images node")?;
    let mut members = Vec::new();
    let mut limitations = vec!["FIT stored image bytes and supported declared digests are inventoried; image compression, signatures, device-tree semantics, load addresses, and runtime behavior are not interpreted.".into()];
    for image_index in nodes[images_index].children.iter().copied() {
        if members.len() >= 1024 { return Err("FIT image count exceeds the 1,024-entry reader limit".into()); }
        let image = &nodes[image_index];
        let inline = image.properties.get("data");
        let offset = image.properties.get("data-offset");
        let position = image.properties.get("data-position");
        if usize::from(inline.is_some()) + usize::from(offset.is_some()) + usize::from(position.is_some()) != 1 {
            return Err(format!("FIT image {} must declare exactly one data source", image.name));
        }
        let data = if let Some(inline) = inline { inline.clone() } else {
            let data_size = image.properties.get("data-size").ok_or_else(|| format!("FIT image {} has an external data source without data-size", image.name))?;
            if data_size.len() != 4 { return Err(format!("FIT image {} data-size is not a single 32-bit cell", image.name)); }
            let size = read_be32(data_size, 0).ok_or("Truncated FIT data-size")?;
            let source = if let Some(value) = offset { value } else { position.ok_or("FIT image has no data source")? };
            if source.len() != 4 { return Err(format!("FIT image {} data offset is not a single 32-bit cell", image.name)); }
            let declared = read_be32(source, 0).ok_or("Truncated FIT data offset")?;
            let absolute = if offset.is_some() { align_extent(totalsize, 4)?.checked_add(declared).ok_or("FIT data-offset overflows")? } else { declared };
            let end = span_end(absolute, size, "FIT image data")?;
            if end > bytes.len() { return Err(format!("FIT image {} data lies outside its host", image.name)); }
            bytes.get(absolute..end).ok_or("FIT image data is truncated")?.to_vec()
        };
        let path = portable_member_path(&format!("images/{}.bin", image.name), "FIT")?;
        let mut member = ContainerMember::file(path.clone(), data);
        let mut supported_hash = false;
        let mut hash_nodes = 0usize;
        let mut hash_algorithms = Vec::new();
        let mut hashes_verified = 0usize;
        let mut hashes_unverified = 0usize;
        let mut metadata_fields = vec![
            ("kind", super::text("fit-image")),
            ("index", super::integer(members.len())),
            ("name", super::text(&image.name)),
        ];
        let mut unreadable_fields = Vec::new();
        for field in ["description", "type", "arch", "os", "compression"] {
            let (value, _, unreadable) = fit_string_metadata(image.properties.get(field).map(Vec::as_slice));
            if unreadable { unreadable_fields.push(field.to_string()); }
            metadata_fields.push((field, value));
        }
        for field in ["load", "entry"] {
            let (value, _, unreadable) = fit_address_metadata(image.properties.get(field).map(Vec::as_slice));
            if unreadable { unreadable_fields.push(field.to_string()); }
            metadata_fields.push((field, value));
        }
        let (data_source, declared_offset) = if inline.is_some() {
            ("embedded", Null)
        } else if let Some(value) = offset {
            ("data-offset", super::integer(read_be32(value, 0).unwrap_or(0) as usize))
        } else {
            ("data-position", super::integer(position.and_then(|value| read_be32(value, 0)).unwrap_or(0) as usize))
        };
        metadata_fields.push(("data_source", super::text(data_source)));
        metadata_fields.push(("declared_offset", declared_offset));
        let image_data_property = image.properties.get("image-data");
        let (image_data, _, image_data_unreadable) = fit_string_metadata(image_data_property.map(Vec::as_slice));
        if image_data_unreadable { limitations.push(format!("FIT image {} image-data is not a NUL-terminated UTF-8 string.", image.name)); }
        metadata_fields.push(("image_data", image_data));
        let cipher_index = image.children.iter().copied().find(|index| nodes[*index].name == "cipher");
        metadata_fields.push(("cipher_present", Bool(cipher_index.is_some())));
        let (cipher_algo, _, cipher_algo_unreadable) = cipher_index
            .map(|index| fit_string_metadata(nodes[index].properties.get("algo").map(Vec::as_slice)))
            .unwrap_or((Null, None, false));
        if cipher_algo_unreadable { unreadable_fields.push("cipher_algo".to_string()); }
        metadata_fields.push(("cipher_algo", cipher_algo));
        for hash_index in image.children.iter().copied().filter(|index| nodes[*index].name.starts_with("hash")) {
            hash_nodes += 1;
            if hash_nodes > 8 { return Err(format!("FIT image {} exceeds the eight-hash-node reader limit", image.name)); }
            let hash = &nodes[hash_index];
            let (_, algo, _) = fit_string_metadata(hash.properties.get("algo").map(Vec::as_slice));
            let digest = hash.properties.get("value");
            if let Some(algo) = algo.as_ref() { hash_algorithms.push(algo.clone()); }
            if algo.as_deref() == Some("sha256") {
                if let Some(digest) = digest.filter(|value| value.len() == 32) {
                    member.declared_sha256 = Some(super::hex(digest));
                    supported_hash = true;
                    if super::hex(digest) == super::sha256(&member.bytes) { hashes_verified += 1; }
                    else { hashes_unverified += 1; }
                } else { return Err(format!("FIT image {} SHA-256 hash value is not 32 bytes", image.name)); }
            } else {
                hashes_unverified += 1;
                limitations.push(format!("FIT image {} declares a hash that this bounded reader does not verify.", image.name));
            }
        }
        if hash_nodes == 0 { limitations.push(format!("FIT image {} has no supported declared hash; its stored bytes are identified by their observed SHA-256 only.", image.name)); }
        if let Some(compression) = image.properties.get("compression") {
            let value = compression.strip_suffix(&[0]).and_then(|text| std::str::from_utf8(text).ok());
            if value.is_some_and(|value| value != "none") { limitations.push(format!("FIT image {} declares compression; bytes remain stored and were not decompressed.", image.name)); }
        }
        let signature_nodes: Vec<usize> = image.children.iter().copied().filter(|index| nodes[*index].name.starts_with("signature")).collect();
        let mut signature_algorithms = Vec::new();
        let mut signatures_unreadable = 0usize;
        for signature_index in &signature_nodes {
            let (_, algo, unreadable) = fit_string_metadata(nodes[*signature_index].properties.get("algo").map(Vec::as_slice));
            if let Some(algo) = algo { signature_algorithms.push(algo); }
            if unreadable || nodes[*signature_index].properties.get("algo").is_none() { signatures_unreadable += 1; }
        }
        unreadable_fields.sort();
        metadata_fields.extend([
            ("unreadable_fields", super::strings(unreadable_fields)),
            ("hash_algorithms", super::strings(hash_algorithms)),
            ("hashes_verified", super::integer(hashes_verified)),
            ("hashes_unverified", super::integer(hashes_unverified)),
            ("signature_count", super::integer(signature_nodes.len())),
            ("signatures_unreadable", super::integer(signatures_unreadable)),
            ("signature_algorithms", super::strings(signature_algorithms)),
        ]);
        member.format_metadata = Some(super::object(metadata_fields));
        let _ = supported_hash;
        members.push(member);
    }
    Ok(ContainerRead { members, coverage: "complete", limitations })
}

const UEFI_FFS2_GUID: &str = "8c8ce578-8a3d-4f1c-9935-896185c32dd3";
const UEFI_FFS3_GUID: &str = "5473c07a-3dcb-4dca-bd6f-1e9689e7349a";

#[derive(Clone)]
struct FirmwareVolume {
    offset: usize,
    length: usize,
    header_length: usize,
    fs_guid: String,
    erase_polarity: bool,
    header_checksum_valid: bool,
}

fn uefi_guid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 { return None; }
    let a = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let b = u16::from_le_bytes(bytes[4..6].try_into().ok()?);
    let c = u16::from_le_bytes(bytes[6..8].try_into().ok()?);
    Some(format!("{a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
}

fn uefi_volumes(bytes: &[u8]) -> Vec<FirmwareVolume> {
    let mut volumes = Vec::new();
    let mut search = 0usize;
    while search.checked_add(4).is_some_and(|end| end <= bytes.len()) && volumes.len() < 256 {
        let Some(relative) = bytes.get(search..).and_then(|tail| tail.windows(4).position(|word| word == b"_FVH")) else { break };
        let signature_at = search + relative;
        search = signature_at.saturating_add(4);
        let Some(offset) = signature_at.checked_sub(4) else { continue };
        if offset.checked_add(56).is_none_or(|end| end > bytes.len()) { continue; }
        let Some(length_raw) = read_le64(bytes, offset + 32) else { continue };
        let Ok(length) = usize::try_from(length_raw) else { continue };
        let Some(header_length) = read_le16(bytes, offset + 48) else { continue };
        if length < header_length || header_length < 56 || header_length > 1024 * 1024 { continue; }
        let Some(end) = offset.checked_add(length).filter(|end| *end <= bytes.len()) else { continue };
        if read_le32(bytes, offset + 40) != Some(0x4856_465f) { continue; }
        let Some(fs_guid) = bytes.get(offset + 16..offset + 32).and_then(uefi_guid) else { continue };
        let header = &bytes[offset..offset + header_length];
        let checksum_sum = header.chunks_exact(2).fold(0u16, |sum, pair| sum.wrapping_add(u16::from_le_bytes([pair[0], pair[1]])));
        let attributes = read_le32(bytes, offset + 44).unwrap_or(0);
        volumes.push(FirmwareVolume {
            offset,
            length: end - offset,
            header_length,
            fs_guid,
            erase_polarity: attributes & 0x800 != 0,
            header_checksum_valid: checksum_sum == 0,
        });
    }
    volumes
}

fn looks_like_uefi(bytes: &[u8]) -> bool { !uefi_volumes(bytes).is_empty() }

fn uefi_state_names(raw: u8, erase_polarity: bool) -> Vec<Json> {
    let state = if erase_polarity { raw } else { !raw };
    [(0x01, "header-construction"), (0x02, "header-valid"), (0x04, "data-valid"),
        (0x08, "marked-for-update"), (0x10, "deleted"), (0x20, "header-invalid")]
        .into_iter().filter_map(|(mask, name)| (state & mask != 0).then(|| super::text(name))).collect()
}

fn uefi_file_type_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "raw", 0x02 => "freeform", 0x03 => "pei-core", 0x04 => "dxe-core",
        0x05 => "pei-module", 0x06 => "dxe-driver", 0x07 => "combined-peim-driver",
        0x08 => "application", 0x09 => "mm", 0x0a => "firmware-volume-image",
        0x0b => "combined-smm-dxe", 0x0c => "mm-core", 0xf0 => "padding",
        _ => "oem-or-unknown",
    }
}

fn uefi_utf16_text(bytes: &[u8]) -> String {
    String::from_utf16_lossy(&bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>())
}

fn uefi_file_alignment(attributes: u8) -> usize {
    const ALIGNMENTS: [usize; 16] = [
        1, 16, 128, 512, 1024, 4096, 32768, 65536,
        131072, 262144, 524288, 1048576, 2097152, 4194304, 8388608, 16777216,
    ];
    let value = usize::from((attributes & 0x38) >> 3) | (usize::from(attributes & 0x02) << 2);
    ALIGNMENTS[value]
}

fn uefi_section_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "compression", 0x02 => "guid-defined", 0x03 => "disposable", 0x10 => "pe32",
        0x11 => "pic", 0x12 => "te", 0x13 => "dxe-depex", 0x14 => "version", 0x15 => "user-interface",
        0x16 => "compatibility16", 0x17 => "firmware-volume-image", 0x18 => "freeform-subtype-guid",
        0x19 => "raw", 0x1b => "pei-depex", 0x1c => "mm-depex", _ => "unknown",
    }
}

fn uefi_section_member(path: String, payload: &[u8], kind: u8, index: usize, source_offset: Option<usize>, extra: Vec<(&str, Json)>) -> ContainerMember {
    let mut facts = vec![
        ("kind", string("uefi-section")), ("section_index", number(index)),
        ("section_type", number(kind)), ("section_type_name", string(uefi_section_name(kind))),
        ("payload_size", number(payload.len())),
        ("source_offset", source_offset.map(number).unwrap_or(Null)),
    ];
    facts.extend(extra);
    let mut member = ContainerMember::file(path, payload.to_vec());
    member.format_metadata = Some(obj(facts));
    member
}

fn expand_uefi_sections(
    stream: &[u8], prefix: &str, source_base: Option<usize>, depth: usize,
    members: &mut Vec<ContainerMember>, limitations: &mut Vec<String>, unknown: &mut bool,
    section_count: &mut usize, expanded_bytes: &mut usize,
) -> Result<(), String> {
    const SECTION_LIMIT: usize = 100_000;
    const EXPANSION_LIMIT: usize = 512 * 1024 * 1024;
    if depth > 32 { *unknown = true; limitations.push(format!("UEFI section nesting at {prefix} exceeds the 32-level reader limit.")); return Ok(()); }
    let mut cursor = 0usize;
    let mut index = 0usize;
    while cursor.checked_add(4).is_some_and(|end| end <= stream.len()) {
        if stream[cursor..].iter().all(|byte| matches!(*byte, 0x00 | 0xff)) { break; }
        let small_size = (stream[cursor] as usize) | ((stream[cursor + 1] as usize) << 8) | ((stream[cursor + 2] as usize) << 16);
        let kind = stream[cursor + 3];
        let header_size = if small_size == 0x00ff_ffff { 8usize } else { 4usize };
        let size = if header_size == 8 {
            let Some(value) = read_le32(stream, cursor + 4) else { *unknown = true; limitations.push(format!("UEFI extended section at {prefix}/section-{index:04} is truncated.")); break };
            value
        } else { small_size };
        let Some(end) = cursor.checked_add(size).filter(|end| size >= header_size && *end <= stream.len()) else {
            *unknown = true;
            limitations.push(format!("UEFI section {prefix}/section-{index:04} has an invalid or truncated extent."));
            break;
        };
        *section_count += 1;
        if *section_count > SECTION_LIMIT { *unknown = true; limitations.push(format!("UEFI section expansion reached the {SECTION_LIMIT}-section limit.")); return Ok(()); }
        let section = &stream[cursor..end];
        let payload = &section[header_size..];
        let label = format!("{prefix}/section-{index:04}-{}", uefi_section_name(kind));
        let payload_source = source_base.and_then(|base| base.checked_add(cursor).and_then(|at| at.checked_add(header_size)));
        match kind {
            0x01 => {
                if payload.len() < 5 { *unknown = true; limitations.push(format!("UEFI compression section {label} has a truncated header.")); }
                else {
                    let expected = read_le32(payload, 0).unwrap_or(usize::MAX);
                    let algorithm = payload[4];
                    let encoded = &payload[5..];
                    let algorithm_name = match algorithm { 0 => "EFI_NOT_COMPRESSED", 1 => "EFI_STANDARD_COMPRESSION", _ => "unknown" };
                    let decoded = match algorithm {
                        0 if expected == encoded.len() => Ok(std::borrow::Cow::Borrowed(encoded)),
                        0 => Err(format!("uncompressed section has {} bytes; its header declares {expected}", encoded.len())),
                        1 => super::compression::decode_uefi_standard(encoded, expected, EXPANSION_LIMIT).map(std::borrow::Cow::Owned),
                        _ => Err(format!("compression type {algorithm} has no decoder")),
                    };
                    match decoded {
                        Ok(decoded) => {
                            if let Some(total) = expanded_bytes.checked_add(decoded.len()).filter(|value| *value <= EXPANSION_LIMIT) {
                                *expanded_bytes = total;
                                let child_base = if algorithm == 0 {
                                    payload_source.and_then(|at| at.checked_add(5))
                                } else {
                                    None
                                };
                                expand_uefi_sections(&decoded, &label, child_base, depth + 1, members, limitations, unknown, section_count, expanded_bytes)?;
                            } else {
                                *unknown = true;
                                limitations.push(format!("UEFI expanded section {label} exceeds the cumulative 512 MiB reader limit; the FFS source member retains its bytes."));
                            }
                        }
                        Err(error) => {
                            *unknown = true;
                            limitations.push(format!("UEFI compression section {label} could not be expanded: {error}."));
                            let path = format!("{label}-compressed.bin");
                            members.push(uefi_section_member(path, encoded, kind, index, payload_source.and_then(|at| at.checked_add(5)), vec![
                                ("compression_type", number(algorithm)), ("compression_type_name", string(algorithm_name)),
                                ("expected_uncompressed_size", number(expected)), ("content_state", string("stored-compressed")),
                            ]));
                        }
                    }
                }
            }
            0x02 => {
                if payload.len() < 20 { *unknown = true; limitations.push(format!("UEFI GUID-defined section {label} has a truncated header.")); }
                else {
                    let guid = uefi_guid(&payload[..16]).unwrap_or_else(|| "unknown-guid".into());
                    let data_offset = read_le16(payload, 16).unwrap_or(0) as usize;
                    let attributes = read_le16(payload, 18).unwrap_or(0);
                    if data_offset < header_size + 20 || data_offset > section.len() {
                        *unknown = true;
                        limitations.push(format!("UEFI GUID-defined section {label} has an invalid DataOffset."));
                    } else if attributes & 1 == 0 {
                        let nested = &section[data_offset..];
                        if let Some(total) = expanded_bytes.checked_add(nested.len()).filter(|value| *value <= EXPANSION_LIMIT) {
                            *expanded_bytes = total;
                            expand_uefi_sections(nested, &label, source_base.and_then(|base| base.checked_add(cursor + data_offset)), depth + 1, members, limitations, unknown, section_count, expanded_bytes)?;
                        } else {
                            *unknown = true;
                            limitations.push(format!("UEFI guided section {label} exceeds the cumulative 512 MiB reader limit; its containing FFS source member retains its bytes."));
                        }
                    } else {
                        *unknown = true;
                        limitations.push(format!("UEFI GUID-defined section {label} requires an unregistered processor for GUID {guid}; its bytes remain stored."));
                        members.push(uefi_section_member(format!("{label}-guided.bin"), &section[data_offset..], kind, index,
                            source_base.and_then(|base| base.checked_add(cursor + data_offset)), vec![
                                ("definition_guid", string(guid)), ("attributes", number(attributes)), ("processing_required", Json::Bool(true)),
                                ("content_state", string("stored-guided-data")),
                            ]));
                    }
                }
            }
            0x03 => expand_uefi_sections(payload, &label, payload_source, depth + 1, members, limitations, unknown, section_count, expanded_bytes)?,
            _ => {
                if let Some(total) = expanded_bytes.checked_add(payload.len()).filter(|value| *value <= EXPANSION_LIMIT) {
                    *expanded_bytes = total;
                } else {
                    *unknown = true;
                    limitations.push(format!("UEFI section {label} exceeds the cumulative 512 MiB retention limit; its containing FFS source member retains its bytes."));
                    cursor = end.checked_add(3).ok_or("UEFI section alignment overflows")? & !3;
                    index += 1;
                    continue;
                }
                let mut extra = Vec::new();
                if kind == 0x14 && payload.len() >= 2 {
                    extra.push(("version", number(read_le16(payload, 0).unwrap_or(0))));
                    extra.push(("version_text", string(uefi_utf16_text(&payload[2..]))));
                }
                if kind == 0x15 { extra.push(("user_interface_name", string(uefi_utf16_text(payload)))); }
                members.push(uefi_section_member(format!("{label}.bin"), payload, kind, index, payload_source, extra));
            }
        }
        cursor = end.checked_add(3).ok_or("UEFI section alignment overflows")? & !3;
        index += 1;
    }
    Ok(())
}

fn read_uefi(bytes: &[u8]) -> Result<ContainerRead, String> {
    const FFS_LIMIT: usize = 100_000;
    let volumes = uefi_volumes(bytes);
    if volumes.is_empty() { return Err("No bounded UEFI firmware volume with a valid _FVH signature was found".into()); }
    let mut members = Vec::new();
    let mut limitations = Vec::new();
    let mut unknown = false;
    let mut files_seen = 0usize;
    for volume in volumes {
        let volume_path = format!("firmware-volume-0x{:x}", volume.offset);
        let mut volume_member = ContainerMember::directory(volume_path.clone(), None);
        volume_member.format_metadata = Some(obj(vec![
            ("kind", string("uefi-firmware-volume")),
            ("offset", number(volume.offset)),
            ("length", number(volume.length)),
            ("header_length", number(volume.header_length)),
            ("file_system_guid", string(&volume.fs_guid)),
            ("erase_polarity", Json::Bool(volume.erase_polarity)),
            ("header_checksum_valid", Json::Bool(volume.header_checksum_valid)),
        ]));
        members.push(volume_member);
        if volume.offset.checked_add(volume.length).is_none_or(|end| end > bytes.len()) {
            unknown = true;
            limitations.push(format!("UEFI volume at 0x{:x} is truncated.", volume.offset));
            continue;
        }
        if !volume.header_checksum_valid {
            unknown = true;
            limitations.push(format!("UEFI volume at 0x{:x} has an invalid header checksum.", volume.offset));
        }
        if !matches!(volume.fs_guid.as_str(), UEFI_FFS2_GUID | UEFI_FFS3_GUID) {
            unknown = true;
            limitations.push(format!("UEFI volume at 0x{:x} declares unsupported PI firmware file system {} and has no FFS file inventory.", volume.offset, volume.fs_guid));
            continue;
        }
        let volume_end = volume.offset + volume.length;
        let Some(mut cursor) = volume.offset.checked_add(volume.header_length)
            .and_then(|value| value.checked_sub(volume.offset))
            .and_then(|relative| relative.checked_add(7).map(|aligned| (aligned & !7) + volume.offset)) else {
            return Err("UEFI volume file offset overflows".into());
        };
        while cursor.checked_add(24).is_some_and(|end| end <= volume_end) && files_seen < FFS_LIMIT {
            let header = bytes.get(cursor..cursor + 24).ok_or("Truncated UEFI FFS header")?;
            if header.iter().all(|byte| *byte == if volume.erase_polarity { 0xff } else { 0x00 }) { break; }
            let file_type = header[18];
            let attributes = header[19];
            let small_size = (header[20] as usize) | ((header[21] as usize) << 8) | ((header[22] as usize) << 16);
            let large_file = attributes & 0x01 != 0;
            let (header_size, file_size) = if large_file {
                if cursor.checked_add(32).is_none_or(|end| end > volume_end) {
                    unknown = true;
                    limitations.push(format!("UEFI extended FFS header at 0x{cursor:x} is truncated."));
                    break;
                }
                let size = usize::try_from(read_le64(bytes, cursor + 24).ok_or("Truncated extended UEFI FFS size")?)
                    .map_err(|_| "UEFI extended FFS size exceeds the host range")?;
                if small_size != 0 {
                    unknown = true;
                    limitations.push(format!("UEFI extended FFS header at 0x{cursor:x} has a nonzero 24-bit Size field."));
                }
                (32usize, size)
            } else { (24usize, small_size) };
            if file_size < header_size || cursor.checked_add(file_size).is_none_or(|end| end > volume_end) {
                unknown = true;
                limitations.push(format!("UEFI FFS header at 0x{cursor:x} declares an invalid or truncated file extent."));
                break;
            }
            let file_end = cursor + file_size;
            let body = &bytes[cursor + header_size..file_end];
            let guid = uefi_guid(&header[0..16]).unwrap_or_else(|| "unknown-guid".into());
            let file_index = files_seen;
            let path_prefix = format!("{volume_path}/ffs-file-{guid}-{file_index:06}");
            let path = format!("{path_prefix}.bin");
            let active_state = if volume.erase_polarity { header[23] } else { !header[23] };
            let header_sum = header.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
                .wrapping_add(if large_file {
                    bytes.get(cursor + 24..cursor + 32).unwrap_or(&[]).iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
                } else { 0 })
                .wrapping_sub(header[17])
                .wrapping_sub(header[23]);
            let header_checksum_valid = header_sum == 0;
            let file_checksum_valid = if attributes & 0x40 != 0 {
                body.iter().fold(header[17], |sum, byte| sum.wrapping_add(*byte)) == 0
            } else {
                header[17] == 0xaa
            };
            let data_valid = active_state & 0x04 != 0;
            if active_state & 0x02 != 0 && !header_checksum_valid {
                unknown = true;
                limitations.push(format!("UEFI FFS file {guid} at 0x{cursor:x} has an invalid header checksum."));
            }
            if data_valid && !file_checksum_valid {
                unknown = true;
                limitations.push(format!("UEFI FFS file {guid} at 0x{cursor:x} has an invalid data checksum."));
            }
            let mut file_member = ContainerMember::file(path, bytes[cursor..file_end].to_vec());
            file_member.format_metadata = Some(obj(vec![
                ("kind", string("uefi-ffs-file")),
                ("file_guid", string(&guid)),
                ("file_index", number(file_index)),
                ("file_type", number(file_type)),
                ("file_type_name", string(uefi_file_type_name(file_type))),
                ("attributes", number(attributes)),
                ("large_file_header", Json::Bool(large_file)),
                ("header_size", number(header_size)),
                ("file_size", number(file_size)),
                ("body_size", number(body.len())),
                ("body_offset", number(cursor + header_size)),
                ("state", number(active_state)),
                ("state_names", Arr(uefi_state_names(header[23], volume.erase_polarity))),
                ("header_checksum_valid", Json::Bool(header_checksum_valid)),
                ("file_checksum_valid", Json::Bool(file_checksum_valid)),
                ("file_data_alignment", number(uefi_file_alignment(attributes))),
                ("data_valid", Json::Bool(data_valid)),
            ]));
            members.push(file_member);
            if data_valid && file_type != 0x01 && file_type != 0xf0 {
                let mut section_count = 0usize;
                let mut expanded_bytes = 0usize;
                expand_uefi_sections(
                    body, &format!("{path_prefix}/sections"), Some(cursor + header_size),
                    0, &mut members, &mut limitations, &mut unknown, &mut section_count, &mut expanded_bytes,
                )?;
            } else if !data_valid && file_type != 0xf0 {
                unknown = true;
                limitations.push(format!("UEFI FFS file {guid} at 0x{cursor:x} is not in data-valid state; its stored bytes were retained without section expansion."));
            }
            files_seen += 1;
            cursor = file_end.checked_sub(volume.offset)
                .and_then(|relative| relative.checked_add(7).map(|aligned| (aligned & !7) + volume.offset))
                .ok_or("UEFI FFS aligned extent overflows")?;
        }
        if files_seen >= FFS_LIMIT {
            unknown = true;
            limitations.push(format!("UEFI inventory reached its {FFS_LIMIT}-file structural limit."));
            break;
        }
    }
    Ok(ContainerRead { members, coverage: if unknown { "unknown" } else { "complete" }, limitations })
}

fn make_node(bytes: &[u8], format: &str, state: &str) -> (String, Json) {
    let digest = super::sha256(bytes);
    let id = artifact_id(&digest);
    let node = super::object(vec![
        ("artifact_id", super::text(&id)),
        ("format", super::text(format)),
        ("sha256", super::text(&digest)),
        ("size", super::integer(bytes.len())),
        ("media_type", Null),
        ("architecture", Null),
        ("content_state", super::text(state)),
        ("limitations", Arr(Vec::new())),
    ]);
    (id, node)
}

fn content_unavailable_message(refusal: &ContentUnavailable) -> &str {
    refusal.cause.get("message").ok().and_then(|value| value.text().ok())
        .unwrap_or("Artifact member content is unavailable")
}

fn content_unavailable_details(refusal: &ContentUnavailable) -> Json {
    super::object(vec![
        ("reason", super::text("unavailable")),
        ("message", super::text(content_unavailable_message(refusal))),
        ("limitation", super::text(&refusal.limitation)),
        ("traversal", super::object(vec![
            ("status", super::text("unknown")),
            ("limitations", super::strings([refusal.limitation.clone()])),
        ])),
        ("cause", refusal.cause.clone()),
    ])
}

fn content_unavailable_failure(refusal: &ContentUnavailable) -> String {
    super::structured_error_with_action(
        "content_unavailable",
        "unavailable",
        content_unavailable_message(refusal),
        &refusal.limitation,
        false,
        Some(content_unavailable_details(refusal)),
    )
}

fn make_unavailable_node(
    root_artifact: &str,
    path: &str,
    format: &str,
    size: Option<u64>,
    refusal: &ContentUnavailable,
) -> (String, Json) {
    let id = identity("art_", &super::object(vec![
        ("root_artifact_id", super::text(root_artifact)),
        ("logical_path", super::text(path)),
        ("refusal", refusal.cause.clone()),
    ]));
    let node = super::object(vec![
        ("artifact_id", super::text(&id)),
        ("format", super::text(format)),
        ("sha256", Null),
        ("size", size.map(number).unwrap_or(Null)),
        ("media_type", Null),
        ("architecture", Null),
        ("content_state", super::text("unavailable")),
        ("limitations", super::strings([refusal.limitation.clone()])),
    ]);
    (id, node)
}

fn classify_kind(format: &str, path: &str) -> &'static str {
    if format == "directory" { return "container"; }
    if format == "symlink" { return "symlink"; }
    if matches!(format, "zip" | "apk" | "ipa" | "msix" | "appx" | "hap" | "hsp" | "app-pack" | "asar" | "mach-o-universal" | "ines" | "uf2" | "intel-hex" | "srec" | "uimage" | "android-boot-image" | "android-ota-payload" | "godot-pck" | "unityfs" | "unity-serialized-file" | "ntfs-mft" | "wxapkg" | "dfuse" | "esp-image" | "esp-flash-image" | "fit" | "pyinstaller" | "node-sea" | "dotnet-bundle" | "bun-standalone" | "deno-standalone" | "dmg" | "pkg" | "uefi") { return "container"; }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".node") { return "native-addon"; }
    if lower.ends_with(".so") || lower.ends_with(".dylib") || lower.ends_with(".dll") { return "dynamic-library"; }
    if lower.ends_with(".map") { return "source-map"; }
    if format == "javascript-bundle" { return "javascript"; }
    if matches!(format, "pe" | "elf" | "mach-o" | "ines") { return "executable"; }
    "resource"
}

fn make_occurrence(
    id: &str,
    parent: Option<&str>,
    path: &str,
    kind: &str,
    format: &str,
    size: Option<u64>,
    root: bool,
    executable: bool,
    encrypted: bool,
) -> Json {
    let artifact_kind = if root && matches!(format, "zip" | "apk" | "ipa" | "msix" | "appx" | "hap" | "hsp" | "app-pack" | "asar" | "mach-o-universal" | "ines" | "uf2" | "intel-hex" | "srec" | "uimage" | "android-boot-image" | "android-ota-payload" | "godot-pck" | "unityfs" | "unity-serialized-file" | "ntfs-mft" | "wxapkg" | "dfuse" | "esp-image" | "esp-flash-image" | "fit" | "pyinstaller" | "node-sea" | "dotnet-bundle" | "bun-standalone" | "deno-standalone" | "dmg" | "pkg" | "uefi") {
        "container"
    } else {
        classify_kind(format, path)
    };
    super::object(vec![
        ("occurrence_id", super::text(id)),
        ("artifact_id", if root { Null } else { Null }),
        ("parent_occurrence_id", parent.map(super::text).unwrap_or(Null)),
        ("relationship_coverage", super::text(if encrypted || kind == "symlink" { "unknown" } else { "complete" })),
        ("logical_path", super::text(path)),
        ("entry_kind", super::text(kind)),
        ("artifact_kind", super::text(artifact_kind)),
        ("artifact_format", super::text(format)),
        ("declared_size", size.map(number).unwrap_or(Null)),
        ("compressed_size", Null),
        ("executable", Bool(executable || (root && matches!(format, "pe" | "elf" | "mach-o")))),
        ("encrypted", Bool(encrypted)),
        ("hash_status", super::text(if encrypted { "unavailable" } else if kind == "symlink" { "not-hashed" } else { "verified" })),
        ("source_location", Null),
        ("limitations", Arr(Vec::new())),
    ])
}

fn materialize_directory_nodes(nodes: &mut Vec<Json>, occurrences: &mut [Json], edges: &mut [Json]) -> Result<(), String> {
    let mut directories: Vec<usize> = occurrences.iter().enumerate().filter_map(|(index, occurrence)| {
        (occurrence.get("entry_kind").ok().and_then(|value| value.text().ok()) == Some("directory")).then_some(index)
    }).collect();
    directories.sort_by(|left, right| {
        let left_path = occurrences[*left].get("logical_path").ok().and_then(|value| value.text().ok()).unwrap_or("");
        let right_path = occurrences[*right].get("logical_path").ok().and_then(|value| value.text().ok()).unwrap_or("");
        right_path.matches('/').count().cmp(&left_path.matches('/').count()).then_with(|| right_path.cmp(left_path))
    });
    let mut known: HashSet<String> = nodes.iter().filter_map(|node| node.get("artifact_id").ok().and_then(|value| value.text().ok()).map(str::to_owned)).collect();
    for index in directories {
        let occurrence_id = occurrences[index].get("occurrence_id")?.text()?.to_owned();
        let path = occurrences[index].get("logical_path")?.text()?.to_owned();
        let prefix = format!("{path}/");
        let mut children: Vec<(String, Json)> = Vec::new();
        for child in occurrences.iter() {
            if child.get("parent_occurrence_id").ok().and_then(|value| value.text().ok()) != Some(occurrence_id.as_str()) { continue; }
            let child_path = child.get("logical_path")?.text()?;
            let name = child_path.strip_prefix(&prefix).ok_or_else(|| format!("Directory child path does not extend its parent: {child_path}"))?;
            let summary = super::object(vec![
                ("name", super::text(name)),
                ("artifact_id", child.get("artifact_id")?.clone()),
                ("entry_kind", child.get("entry_kind")?.clone()),
            ]);
            children.push((name.to_owned(), summary));
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        let listing = super::object(vec![
            ("kind", super::text("directory")),
            ("children", Arr(children.into_iter().map(|(_, value)| value).collect())),
        ]);
        let digest = canonical_digest(&listing);
        let artifact = identity("art_", &super::object(vec![
            ("sha256", super::text(&digest)),
            ("content_state", super::text("virtual")),
        ]));
        if let Obj(fields) = &mut occurrences[index] { fields.insert("artifact_id".into(), super::text(&artifact)); }
        if known.insert(artifact.clone()) {
            nodes.push(super::object(vec![
                ("artifact_id", super::text(&artifact)),
                ("format", super::text("directory")),
                ("sha256", super::text(&digest)),
                ("size", super::integer(0)),
                ("media_type", Null),
                ("architecture", Null),
                ("content_state", super::text("virtual")),
                ("limitations", Arr(Vec::new())),
            ]));
        }
    }
    for edge in edges {
        let Obj(fields) = edge else { continue };
        let occurrence_id = fields.get("occurrence_id").and_then(|value| value.text().ok()).ok_or("Containment edge has no occurrence ID")?;
        let child = occurrences.iter().find(|item| item.get("occurrence_id").ok().and_then(|value| value.text().ok()) == Some(occurrence_id))
            .ok_or_else(|| format!("Containment edge refers to a missing occurrence: {occurrence_id}"))?;
        let parent_id = child.get("parent_occurrence_id")?.text()?;
        let parent = occurrences.iter().find(|item| item.get("occurrence_id").ok().and_then(|value| value.text().ok()) == Some(parent_id))
            .ok_or_else(|| format!("Containment edge refers to a missing parent occurrence: {parent_id}"))?;
        let parent_artifact = parent.get("artifact_id")?.text()?;
        let child_artifact = child.get("artifact_id")?.text()?;
        let path = child.get("logical_path")?.text()?;
        let edge_id = identity("edge_", &super::object(vec![
            ("parent_artifact_id", super::text(parent_artifact)),
            ("child_artifact_id", super::text(child_artifact)),
            ("relation", super::text("contains")),
            ("occurrence_id", super::text(occurrence_id)),
            ("logical_path", super::text(path)),
        ]));
        fields.insert("parent_artifact_id".into(), super::text(parent_artifact));
        fields.insert("edge_id".into(), super::text(&edge_id));
    }
    Ok(())
}

fn graph(path: &str, args: &Json) -> Result<InventoryGraph, String> {
    let root_bytes = super::read_regular_file(path, MAX_ARTIFACT_BYTES)?;
    let root_sha = super::sha256(&root_bytes);
    let root_format = format_for(path, &root_bytes).to_string();
    let (root_format_metadata, format_limitations) = if root_format == "ntfs-mft" {
        let (metadata, limitations) = super::ntfs::read_mft(&root_bytes)?;
        (Some(metadata), limitations)
    } else {
        (format_metadata(&root_format, path, &root_bytes)?, Vec::new())
    };
    let root_node_format = if matches!(root_format.as_str(), "apk" | "ipa" | "msix" | "appx" | "hap" | "hsp" | "app-pack") { "zip" }
        else if root_format == "asar" { "file" }
        else { root_format.as_str() };
    let (root_artifact, root_node) = make_node(&root_bytes, root_node_format, "materialized");
    let root_occurrence = occurrence_id(&root_artifact, ".", "file", 0);
    let mut nodes = vec![root_node];
    let mut occurrences = vec![make_occurrence(
        &root_occurrence,
        None,
        ".",
        "file",
        &root_format,
        Some(root_bytes.len() as u64),
        true,
        matches!(root_format.as_str(), "pe" | "elf" | "mach-o"),
        false,
    )];
    if let Obj(fields) = occurrences.last_mut().unwrap() {
        fields.insert("artifact_id".into(), super::text(&root_artifact));
        if let Some(metadata) = root_format_metadata.clone() {
            fields.insert("format_metadata".into(), metadata);
        }
    }
    let mut edges = Vec::new();
    let mut files = Vec::new();
    let mut seen_nodes = HashSet::new();
    seen_nodes.insert(root_artifact.clone());
    let mut ines_inventory = None;
    if let Some(root_reader) = archive_members(&root_format, &root_bytes, Some(path), Some(args))? {
        if root_format == "ines" {
            ines_inventory = Some(ines_inventory_observation(&root_bytes, &root_sha, &root_reader.members)?);
        }
        let mut coverage_known = root_reader.coverage == "complete";
        let mut limitations = root_reader.limitations;
        let mut pending = Vec::new();
        for member in root_reader.members.into_iter().rev() {
            pending.push((root_occurrence.clone(), root_artifact.clone(), ".".to_string(), member));
        }
        let mut duplicate_paths: HashMap<String, usize> = HashMap::new();
        let mut entries_by_path: HashMap<String, (String, String)> = HashMap::new();
        let mut integrity_mismatches = Vec::new();
        while let Some((container_occurrence, container_artifact, container_path, mut member)) = pending.pop() {
            let logical_path = if container_path == "." { member.path.clone() } else { format!("{container_path}!/{}", member.path) };
            let (parent_occurrence, parent_artifact) = if let Some(local_parent) = member.parent_path.as_deref() {
                let parent_key = if container_path == "." { local_parent.to_string() } else { format!("{container_path}!/{local_parent}") };
                entries_by_path.get(&parent_key).cloned().unwrap_or((container_occurrence.clone(), container_artifact.clone()))
            } else {
                (container_occurrence.clone(), container_artifact.clone())
            };
            let duplicate = duplicate_paths.entry(logical_path.clone()).or_default();
            let current_duplicate = *duplicate;
            *duplicate = duplicate.saturating_add(1);
            let content_unavailable = member.content_unavailable.clone();
            let member_bytes = member.bytes;
            let format = match member.kind {
                "file" => format_for(&logical_path, &member_bytes),
                "symlink" => "file",
                _ => "directory",
            }.to_string();
            // A JVM class file shares its magic with a universal Mach-O container,
            // and it is not one. It is inventoried as stored bytes, and the
            // occurrence says so by name rather than leaving the reader to guess
            // what the member holds.
            if member.kind == "file" {
                if let Some((major, minor)) = java_class_file_version(&member_bytes) {
                    member.limitations.push(format!(
                        "This member is a JVM class file of class file version {major}.{minor}; the inventory records its bytes and digest and does not decode its class structure."
                    ));
                }
            }
            let node_format = if matches!(format.as_str(), "apk" | "ipa" | "msix" | "appx") { "zip" }
                else if matches!(format.as_str(), "javascript-bundle" | "asar") { "file" }
                else { format.as_str() };
            let state = if matches!(member.kind, "directory" | "symlink") { "virtual" } else { "embedded" };
            let no_artifact = member.encrypted || member.kind == "symlink";
            let (child_artifact, node) = if no_artifact {
                (String::new(), Null)
            } else if let Some(refusal) = content_unavailable.as_ref() {
                make_unavailable_node(&root_artifact, &logical_path, node_format, member.declared_size, refusal)
            } else {
                make_node(&member_bytes, node_format, state)
            };
            if !no_artifact && member.kind != "directory" && seen_nodes.insert(child_artifact.clone()) { nodes.push(node); }
            let child_occurrence = occurrence_id(&root_artifact, &logical_path, member.kind, current_duplicate);
            let declared_size = if member.kind == "directory" { None } else { member.declared_size };
            let mut occurrence = make_occurrence(
                &child_occurrence,
                Some(&parent_occurrence),
                &logical_path,
                member.kind,
                &format,
                declared_size,
                false,
                member.executable || matches!(format.as_str(), "pe" | "elf" | "mach-o"),
                member.encrypted,
            );
            if let Obj(fields) = &mut occurrence {
                if let Some(metadata) = match member.format_metadata.clone() {
                    Some(metadata) => Some(metadata),
                    None => match format_metadata(&format, &logical_path, &member_bytes) {
                        Ok(metadata) => metadata,
                        Err(reason) => {
                            // One member whose metadata cannot be read must not end
                            // the inventory of the container that holds it.
                            let note = format!("The member's format metadata was not read: {reason}");
                            member.limitations.push(note.clone());
                            limitations.push(note);
                            None
                        }
                    },
                } {
                    fields.insert("format_metadata".into(), metadata);
                }
            }
            let observed_sha256 = member.declared_sha256.as_ref().map(|_| super::sha256(&member_bytes));
            let mismatch = member.declared_sha256.as_ref().zip(observed_sha256.as_ref()).is_some_and(|(declared, observed)| declared != observed);
            if let Obj(fields) = &mut occurrence {
                if let Some(source_path) = member.source_path.as_deref() {
                    fields.insert("source_path".into(), super::text(source_path));
                }
                fields.insert("artifact_id".into(), if no_artifact { Null } else { super::text(&child_artifact) });
                if !member.limitations.is_empty() {
                    fields.insert("limitations".into(), super::strings(member.limitations.clone()));
                }
                if let Some(refusal) = content_unavailable.as_ref() {
                    fields.insert("content_state".into(), super::text("unavailable"));
                    fields.insert("limitations".into(), super::strings([refusal.limitation.clone()]));
                    fields.insert("content_unavailable".into(), content_unavailable_details(refusal));
                }
                if let Some(compressed_size) = member.compressed_size {
                    fields.insert("compressed_size".into(), number(compressed_size));
                }
                if member.kind == "file" && member.declared_sha256.is_some() {
                    if member.from_asar { fields.insert("unpacked".into(), Bool(member.unpacked)); }
                    fields.insert("declared_integrity".into(), member.declared_sha256.as_ref().map(|digest| super::object(vec![
                        ("algorithm", super::text("sha256")), ("digest", super::text(digest)),
                    ])).unwrap_or(Null));
                    if mismatch { fields.insert("hash_status".into(), super::text("mismatched")); }
                    let mut occurrence_limitations = Vec::new();
                    if member.from_asar && member.block_integrity {
                        occurrence_limitations.push("ASAR block integrity declarations were not validated. Whole-file digest comparison does not establish block integrity or Electron runtime acceptance.".to_string());
                    }
                    if mismatch {
                        occurrence_limitations.push("Declared integrity metadata contradicts observed bytes.".to_string());
                        integrity_mismatches.push(IntegrityMismatch {
                            occurrence_id: child_occurrence.clone(),
                            parent_occurrence_id: parent_occurrence.clone(),
                            path: logical_path.clone(),
                            declared_sha256: member.declared_sha256.clone().unwrap_or_default(),
                            observed_sha256: observed_sha256.clone().unwrap_or_default(),
                            unpacked: member.unpacked,
                        });
                    }
                    fields.insert("limitations".into(), super::strings(occurrence_limitations));
                }
            }
            let occurrence_slot = occurrences.len();
            occurrences.push(occurrence);
            if !no_artifact {
                edges.push(super::object(vec![
                    ("edge_id", super::text(&identity("edge_", &super::object(vec![
                        ("parent_artifact_id", super::text(&parent_artifact)), ("child_artifact_id", super::text(&child_artifact)),
                        ("relation", super::text("contains")), ("occurrence_id", super::text(&child_occurrence)),
                        ("logical_path", super::text(&logical_path)),
                    ])))),
                    ("ordinal", super::integer(edges.len())),
                    ("parent_artifact_id", super::text(&parent_artifact)),
                    ("relation", super::text("contains")),
                    ("occurrence_id", super::text(&child_occurrence)),
                    ("producer", Null),
                ]));
            }
            entries_by_path.entry(logical_path.clone()).or_insert((child_occurrence.clone(), child_artifact.clone()));
            if member.kind == "file" && !member.encrypted {
                files.push(FileOccurrence {
                    id: child_occurrence.clone(), path: logical_path.clone(), bytes: member_bytes.clone(),
                    parent_id: parent_occurrence.clone(), parent_artifact: parent_artifact.clone(),
                    content_unavailable: content_unavailable.clone(),
                });
            }
            if member.kind == "file" && !member.encrypted && content_unavailable.is_none() && !matches!(root_format.as_str(), "ines" | "fit") {
                match archive_members(&format, &member_bytes, None, None) {
                    Ok(Some(children)) => {
                        coverage_known &= children.coverage == "complete";
                        limitations.extend(children.limitations);
                        for child in children.members.into_iter().rev() {
                            pending.push((child_occurrence.clone(), child_artifact.clone(), logical_path.clone(), child));
                        }
                    }
                    Ok(None) => {}
                    Err(reason) => {
                        // One member that cannot be expanded as a container must not
                        // end the inventory of the container that holds it. The
                        // member keeps its bytes and its digest, and the reason it
                        // was not expanded is named on the member and on the
                        // container.
                        let note = format!("The member was not expanded as a container: {reason}");
                        if let Obj(fields) = &mut occurrences[occurrence_slot] {
                            let mut notes = match fields.get("limitations") {
                                Some(Arr(items)) => items.clone(),
                                _ => Vec::new(),
                            };
                            notes.push(super::text(&note));
                            fields.insert("limitations".into(), Arr(notes));
                        }
                        coverage_known = false;
                        limitations.push(note);
                    }
                }
            }
        }
        materialize_directory_nodes(&mut nodes, &mut occurrences, &mut edges)?;
        for file in &mut files {
            if let Some(parent) = occurrences.iter().find(|item| item.get("occurrence_id").ok().and_then(|value| value.text().ok()) == Some(file.parent_id.as_str())) {
                file.parent_artifact = parent.get("artifact_id")?.text()?.to_owned();
            }
        }
        edges.sort_by(|left, right| left.get("edge_id").ok().and_then(|value| value.text().ok()).cmp(&right.get("edge_id").ok().and_then(|value| value.text().ok())));
        for (ordinal, edge) in edges.iter_mut().enumerate() {
            if let Obj(fields) = edge { fields.insert("ordinal".into(), super::integer(ordinal)); }
        }
        integrity_mismatches.sort_by(|left: &IntegrityMismatch, right: &IntegrityMismatch| left.path.cmp(&right.path));
        let contradiction_values = Arr(integrity_mismatches.iter().map(|issue| {
            let parent_artifact = occurrences.iter()
                .find(|item| item.get("occurrence_id").ok().and_then(|value| value.text().ok()) == Some(issue.parent_occurrence_id.as_str()))
                .and_then(|item| item.get("artifact_id").ok())
                .and_then(|value| value.text().ok())
                .unwrap_or("");
            let contradiction_id = identity("ic_", &super::object(vec![
                ("root_artifact_id", super::text(&root_artifact)),
                ("logical_path", super::text(&issue.path)),
                ("declared_sha256", super::text(&issue.declared_sha256)),
                ("observed_sha256", super::text(&issue.observed_sha256)),
            ]));
            super::object(vec![
                ("contradiction_id", super::text(&contradiction_id)),
                ("occurrence_id", super::text(&issue.occurrence_id)),
                ("parent_artifact_id", super::text(parent_artifact)),
                ("logical_path", super::text(&issue.path)),
                ("entry_kind", super::text("file")),
                ("unpacked", Bool(issue.unpacked)),
                ("trust", super::text("observed-untrusted")),
                ("provenance", super::text("container-integrity-metadata-versus-observed-bytes")),
                ("limitations", Arr(vec![super::text("Observed bytes contradict declared integrity metadata and cannot support equivalence.")])),
                ("declared_sha256", super::text(&issue.declared_sha256)),
                ("observed_sha256", super::text(&issue.observed_sha256)),
            ])
        }).collect());
        if !integrity_mismatches.is_empty() {
            limitations.push(format!("{} integrity contradiction(s) were recorded; mismatched content is observed-untrusted.", integrity_mismatches.len()));
        }
        nodes.sort_by(|left, right| left.get("artifact_id").ok().and_then(|value| value.text().ok()).cmp(&right.get("artifact_id").ok().and_then(|value| value.text().ok())));
        let archive_coverage = super::object(vec![("scope", super::text("container-entries")), ("status", super::text(if coverage_known { "complete" } else { "unknown" }))]);
        let graph_value = super::object(vec![
            ("nodes", Arr(nodes.clone())), ("occurrences", Arr(occurrences.clone())),
            ("edges", Arr(edges.clone())), ("integrity_contradictions", contradiction_values.clone()),
        ]);
        let graph_sha = canonical_digest(&graph_value);
        let manifest_id = identity("agm_", &super::object(vec![
            ("root_artifact_id", super::text(&root_artifact)), ("graph_sha256", super::text(&graph_sha)),
        ]));
        let manifest = super::object(vec![
            ("manifest_id", super::text(&manifest_id)), ("root_artifact_id", super::text(&root_artifact)),
            ("root_sha256", super::text(&root_sha)), ("root_format", super::text(&root_format)),
            ("graph_sha256", super::text(&graph_sha)), ("node_count", super::integer(nodes.len())),
            ("occurrence_count", super::integer(occurrences.len())), ("edge_count", super::integer(edges.len())),
        ]);
        let mut inventory_fields = vec![
            ("manifest", manifest.clone()), ("nodes", Arr(nodes)), ("occurrences", Arr(occurrences)), ("edges", Arr(edges)),
            ("provenance", Arr(Vec::new())), ("integrity_contradictions", contradiction_values),
            ("coverage", archive_coverage.clone()), ("limitations", super::strings(limitations.clone())),
        ];
        if let Some(ines) = ines_inventory { inventory_fields.push(("ines", ines)); }
        let inventory_normalized = super::object(inventory_fields);
        let params = inventory_evidence_parameters(args);
        let inner = super::evidence(
            path, &root_format, None, &root_sha,
            "rea-artifact-graph", "REA safe artifact graph provider", super::text("1"),
            "inventory_artifact", params, inventory_normalized.clone(), limitations.clone(), Vec::new(),
        );
        let outer_normalized = artifact_inspection_envelope(&inventory_normalized, inner)?;
        let extractable = root_format != "uefi";
        return Ok(InventoryGraph { root_sha, root_format, root_artifact, manifest, coverage: archive_coverage, limitations, normalized: outer_normalized, files, extractable });
    }

    let coverage = super::object(vec![("scope", super::text("root")), ("status", super::text("complete"))]);
    let mut limitations = vec!["The selected regular file was read and digested; nested formats are not interpreted as archive entries unless an included reader recognizes them.".to_string()];
    limitations.extend(format_limitations);
    let contradiction_values = Arr(Vec::new());
    let graph_value = super::object(vec![
        ("nodes", Arr(nodes.clone())),
        ("occurrences", Arr(occurrences.clone())),
        ("edges", Arr(edges.clone())),
        ("integrity_contradictions", contradiction_values.clone()),
    ]);
    let graph_sha = canonical_digest(&graph_value);
    let manifest_id = identity("agm_", &super::object(vec![
        ("root_artifact_id", super::text(&root_artifact)),
        ("graph_sha256", super::text(&graph_sha)),
    ]));
    let manifest = super::object(vec![
        ("manifest_id", super::text(&manifest_id)),
        ("root_artifact_id", super::text(&root_artifact)),
        ("root_sha256", super::text(&root_sha)),
        ("root_format", super::text(&root_format)),
        ("graph_sha256", super::text(&graph_sha)),
        ("node_count", super::integer(nodes.len())),
        ("occurrence_count", super::integer(occurrences.len())),
        ("edge_count", super::integer(edges.len())),
    ]);
    let manifest_copy = manifest.clone();
    let inventory_normalized = super::object(vec![
        ("manifest", manifest),
        ("nodes", Arr(nodes)),
        ("occurrences", Arr(occurrences)),
        ("edges", Arr(edges)),
        ("provenance", Arr(Vec::new())),
        ("integrity_contradictions", contradiction_values),
        ("coverage", coverage.clone()),
        ("limitations", super::strings(limitations.clone())),
    ]);
    let params = inventory_evidence_parameters(args);
    let inner = super::evidence(
        path, &root_format, None, &root_sha,
        "rea-artifact-graph", "REA safe artifact graph provider", super::text("1"),
        "inventory_artifact", params, inventory_normalized.clone(), limitations.clone(), Vec::new(),
    );
    let outer_normalized = artifact_inspection_envelope(&inventory_normalized, inner)?;
    let _ = args;
    Ok(InventoryGraph { root_sha, root_format, root_artifact, manifest: manifest_copy, coverage, limitations, normalized: outer_normalized, files, extractable: false })
}

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    let path = super::optional_string(args, "path").map(str::to_owned).or_else(|| {
        crate::session_db::active_document().map(|document| document.path.to_string_lossy().into_owned())
    });
    let Some(path) = path else {
        return Err(super::structured_error(
            "target_unavailable", "unavailable",
            "No document is open. Pass 'path' or call open_binary with a local path.",
            false, None,
        ));
    };
    let inventory = graph(&path, args)?;
    let limitations = inventory.normalized.get("limitations")?.array()?.iter()
        .map(|value| value.text().map(str::to_owned)).collect::<Result<Vec<_>, _>>()?;
    Ok(super::evidence(
        &path, &inventory.root_format, None, &inventory.root_sha,
        "rea-artifact-graph", "REA safe artifact graph provider", super::text("1"),
        "inspect_artifact", input_parameters(args, &path, &[]), inventory.normalized,
        limitations, vec![super::object(vec![("kind", super::text("artifact-path")), ("path", super::text(&path))])],
    ))
}

fn selection_ids(args: &Json) -> Result<Option<HashSet<String>>, String> {
    match args.get("occurrence_ids") {
        Err(_) => Ok(None),
        Ok(value) => {
            let mut ids = HashSet::new();
            for entry in value.array()? {
                let id = entry.text()?.to_string();
                if !ids.insert(id.clone()) { return Err(format!("occurrence_ids contains duplicate {id}")); }
            }
            Ok(Some(ids))
        }
    }
}

fn output_root(args: &Json) -> Result<PathBuf, String> {
    if let Some(value) = optional_string(args, "output_root") {
        let path = PathBuf::from(value);
        if !path.is_absolute() { return Err("output_root must be absolute".into()); }
        return Ok(path);
    }
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|error| error.to_string())?.as_nanos();
    let scratch = crate::root_hygiene::runtime_scratch_root();
    std::fs::create_dir_all(&scratch).map_err(|error| format!("Could not create the scratch root {}: {error}", scratch.display()))?;
    Ok(scratch.join(format!("artifact-extract-{stamp}")))
}

fn reader_limit_group(defaults: &[(&str, u64)], selected: Option<&Json>) -> Json {
    let fields = defaults.iter().map(|(key, default)| {
        let value = selected
            .and_then(|group| group.get(*key).ok())
            .map(super::with_canonical_numbers)
            .unwrap_or_else(|| super::integer(*default as usize));
        (*key, value)
    }).collect();
    super::object(fields)
}

/// Resolved producer admissions. Omitted groups keep the original defaults.
/// A selected `expanded_bytes` is re-emitted in JavaScript number form, so
/// `1e2` and `100` publish the same effective limit.
fn effective_reader_limits(selected: &Json) -> Json {
    const BUN: &[(&str, u64)] = &[
        ("payload_bytes", 256 * 1024 * 1024),
        ("module_count", 100_000),
        ("representation_bytes", 256 * 1024 * 1024),
        ("metadata_read_bytes", 256 * 1024 * 1024),
        ("recognition_table_bytes", 1024 * 1024),
        ("recognition_load_command_bytes", 16 * 1024 * 1024),
        ("path_parts", 256),
        ("path_nodes", 250_000),
    ];
    const DOTNET: &[(&str, u64)] = &[
        ("metadata_bytes", 16 * 1024 * 1024),
        ("entry_count", 100_000),
        ("string_bytes", 64 * 1024),
        ("path_parts", 256),
        ("path_nodes", 250_000),
        ("member_bytes", 512 * 1024 * 1024),
        ("expanded_bytes", 2 * 1024 * 1024 * 1024),
    ];
    const NODE_SEA: &[(&str, u64)] = &[
        ("blob_bytes", 256 * 1024 * 1024),
        ("asset_count", 100_000),
        ("asset_name_bytes", 8 * 1024 * 1024),
        ("argument_count", 4096),
        ("argument_bytes", 1024 * 1024),
        ("recognition_header_count", 4096),
        ("recognition_load_command_bytes", 8 * 1024 * 1024),
    ];
    const GODOT: &[(&str, u64)] = &[("directory_bytes", 64 * 1024 * 1024)];
    let mut fields = vec![
        ("bun", reader_limit_group(BUN, selected.get("bun").ok())),
        ("dotnet_bundle", reader_limit_group(DOTNET, selected.get("dotnet_bundle").ok())),
        ("node_sea", reader_limit_group(NODE_SEA, selected.get("node_sea").ok())),
        ("godot", reader_limit_group(GODOT, selected.get("godot").ok())),
    ];
    if let Ok(expanded) = selected.get("expanded_bytes") {
        fields.push(("expanded_bytes", super::with_canonical_numbers(expanded)));
    }
    super::object(fields)
}

fn extract_parameters(args: &Json, output_root: &str) -> Json {
    const KEYS: &[&str] = &["artifact_limits", "integrity_policy", "output_root", "occurrence_ids"];
    let mut fields = Vec::new();
    for key in KEYS {
        if args.get(key).is_err() {
            continue;
        }
        let value = if *key == "output_root" {
            super::text(output_root)
        } else {
            // The caller lexeme is not the published number. 1e2 and 100 are
            // the same JSON value, and the original emits 100 in parameters.
            super::with_canonical_numbers(args.get(key).unwrap_or(&Null))
        };
        fields.push((*key, value));
    }
    super::object(fields)
}

pub(super) fn extract(args: &Json) -> Result<Json, String> {
    let path = optional_string(args, "path").map(str::to_owned).or_else(|| {
        crate::session_db::active_document().map(|document| document.path.to_string_lossy().into_owned())
    });
    let Some(path) = path else {
        return Err(super::structured_error(
            "target_unavailable", "unavailable",
            "No document is open. Pass 'path' or call open_binary with a local path.",
            false, None,
        ));
    };
    let selection = selection_ids(args)?;
    let inventory = graph(&path, args)?;
    if !inventory.extractable {
        let reason = format!("Artifact format has no extraction reader: {}", inventory.root_format);
        let message = format!("Unsupported target for extract_artifact at {}: {reason}", path);
        return Err(super::structured_error_with_action(
            "unsupported_target", "unsupported_target", &message,
            "Select a target supported by this operation or choose an operation supporting the reported target format.",
            false,
            Some(super::object(vec![
                ("operation", super::text("extract_artifact")),
                ("path", super::text(&path)),
                ("reason", super::text(&reason)),
            ])),
        ));
    }
    let mut selected_files: Vec<&FileOccurrence> = inventory.files.iter()
        .filter(|file| selection.as_ref().map(|ids| ids.contains(&file.id)).unwrap_or(true))
        .collect();
    if let Some(ids) = &selection {
        for id in ids {
            if !selected_files.iter().any(|file| &file.id == id) {
                return Err(format!("Unknown or non-extractable occurrence_id: {id}"));
            }
        }
    }
    if let Some(refusal) = selected_files.iter().find_map(|file| file.content_unavailable.as_ref()) {
        return Err(content_unavailable_failure(refusal));
    }
    let requested = output_root(args)?;
    if requested.exists() { return Err(format!("output_root already exists: {}", requested.display())); }
    if !requested.parent().map(Path::exists).unwrap_or(false) {
        return Err("output_root parent must already exist".into());
    }
    selected_files.sort_by(|left, right| left.path.cmp(&right.path).then_with(|| left.id.cmp(&right.id)));
    let mut selected_ids: Vec<String> = selected_files.iter().map(|file| file.id.clone()).collect();
    selected_ids.sort();
    fs::create_dir(&requested).map_err(|error| format!("Could not create output_root {}: {error}", requested.display()))?;
    let root = fs::canonicalize(&requested).map_err(|error| error.to_string())?;
    let mut records = Vec::new();
    for file in &selected_files {
        let member = crate::ipa::Member { path: file.path.clone(), bytes: file.bytes.clone() };
        let written_records = super::write_zip_members(&requested, &[member])?;
        let output_path = written_records
            .first()
            .ok_or("Archive member write did not report an output path")?
            .get("output_path")?
            .text()?
            .to_owned();
        let parent = Path::new(&output_path).parent().ok_or("Archive member has no parent directory")?;
        if !fs::canonicalize(parent).map_err(|error| error.to_string())?.starts_with(&root) {
            return Err(format!("Archive member escapes output_root: {}", file.path));
        }
        let written = super::read_regular_file(&output_path, file.bytes.len())?;
        let digest = super::sha256(&file.bytes);
        if written.len() != file.bytes.len() || super::sha256(&written) != digest {
            return Err(format!("Extracted artifact did not verify after publication: {output_path}"));
        }
        records.push(super::object(vec![
            ("artifact_id", super::text(&artifact_id(&digest))),
            ("relative_path", super::text(&file.path)),
            ("sha256", super::text(&digest)),
            ("bytes_written", super::integer(file.bytes.len())),
            ("created", Bool(true)),
        ]));
    }
    let records_digest = canonical_digest(&Arr(records.clone()));
    let source_manifest_id = inventory.manifest.get("manifest_id")?.text()?.to_string();
    let extraction_manifest = super::object(vec![
        ("extraction_id", super::text(&identity("aex_", &super::object(vec![
            ("source_manifest_id", super::text(&source_manifest_id)),
            ("selected_occurrence_ids", super::strings(selected_ids.clone())),
            ("files_sha256", super::text(&records_digest)),
            ("output_root_alias", super::text("$OUTPUT_ROOT")),
        ])))),
        ("source_manifest_id", super::text(&source_manifest_id)),
        ("selected_occurrence_ids", super::strings(selected_ids)),
        ("files_sha256", super::text(&records_digest)),
        ("output_root_alias", super::text("$OUTPUT_ROOT")),
    ]);
    let mut limitations = inventory.limitations.clone();
    limitations.sort_by_key(|item| !item.starts_with("ZIP central directory does not account for"));
    if !inventory.files.is_empty() {
        let coverage_complete = inventory.coverage.get("status").and_then(|value| value.text()).ok() == Some("complete");
        limitations.push(if selection.is_some() {
            "Only caller-selected regular occurrences exposed by the active artifact reader were materialized; unselected entries and nested archive members were not extracted. Inventory integrity checks still cover the full input.".into()
        } else if inventory.files.iter().any(|file| file.content_unavailable.is_some()) {
            "All selected available regular files exposed by the active reader were materialized; source traversal coverage is unknown, so the output is not established as a complete source copy.".into()
        } else if coverage_complete {
            "All regular files exposed by the active artifact reader were materialized.".into()
        } else {
            "All inventoried regular files exposed by the active reader were materialized; source traversal coverage is unknown, so the output is not established as a complete source copy.".into()
        });
        limitations.push("Publication verifies the selected inventoried regular files; it does not establish complete content decoding.".into());
    }
    let output_root_text = requested.to_string_lossy().into_owned();
    let mut normalized_fields = vec![
        ("manifest", inventory.manifest.clone()),
        ("extraction_manifest", extraction_manifest),
        ("output_root", super::text(&output_root_text)),
        ("artifacts", Arr(records)),
        ("containment_verified", Bool(true)),
        ("cleanup", super::object(vec![("attempted", Bool(false)), ("verified", Bool(true)), ("residual_paths", Arr(Vec::new()))])),
        ("coverage", inventory.coverage.clone()),
        ("provenance", Arr(Vec::new())),
        ("integrity_contradictions", Arr(Vec::new())),
        ("limitations", super::strings(limitations.clone())),
    ];
    if let Ok(limits) = args.get("artifact_limits") {
        normalized_fields.push(("effective_limits", effective_reader_limits(limits)));
    }
    let normalized = super::object(normalized_fields);
    // Evidence parameters are the caller-selected fields only. The active
    // document supplies the bytes and is not added as input_path. A supplied
    // output_root is the destination; an omitted one stays out of parameters
    // even when a temporary directory was created for the write.
    let parameters = extract_parameters(args, &output_root_text);
    Ok(super::evidence(
        &path, &inventory.root_format, None, &inventory.root_sha,
        "rea-artifact-graph", "REA safe artifact graph provider", super::text("1"),
        "extract_artifact", parameters, normalized, limitations,
        Vec::new(),
    ))
}


#[cfg(test)]
mod member_walk_totals {
    use super::inspect;
    use crate::{Json, JsonObject};

    fn synth_stored_zip(entry_name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut crc: u32 = 0xffff_ffff;
        for &b in payload {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
            }
        }
        let crc = !crc;
        let len = payload.len() as u32;
        let mut z = Vec::new();
        z.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(entry_name);
        z.extend_from_slice(payload);
        let cd_off = z.len() as u32;
        z.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(entry_name);
        let cd_size = (z.len() as u32) - cd_off;
        z.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    fn write_fixture(tag: &str, name: &str, bytes: &[u8]) -> (std::path::PathBuf, String) {
        let dir = crate::root_hygiene::test_fixture_root(tag);
        let file = dir.join(name);
        std::fs::write(&file, bytes).expect("write zip fixture");
        (dir, file.to_string_lossy().into_owned())
    }

    fn inspect_args(path: &str) -> Json {
        let mut args = JsonObject::new();
        args.insert("path".to_string(), Json::Str(path.to_string()));
        Json::Obj(args)
    }

    /// A member whose bytes begin with the fat-Mach-O magic but whose fat
    /// table does not parse must not abort the whole member walk: the walk
    /// types the member and keeps going. S1 finding RF-1 (DebugProbesKt.bin,
    /// 1728 bytes, cafebabe00000034 - the JVM class version 52 collides with
    /// the fat slice count).
    #[test]
    fn fat_macho_magic_member_completes_the_walk() {
        let mut payload = vec![0u8; 1728];
        payload[..8].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34]);
        let zip = synth_stored_zip(b"DebugProbesKt.bin", &payload);
        let (dir, path) = write_fixture("t4-rf1", "rf1_fat_macho_magic.zip", &zip);
        let rendered = match inspect(&inspect_args(&path)) {
            Ok(value) => value.string(),
            Err(error) => panic!("inspect aborted on the fat-macho-magic member: {error}"),
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            rendered.contains("DebugProbesKt.bin"),
            "the completed inventory must name the walked member: {rendered}"
        );
    }

    /// A member whose name carries a colon must list and walk: S1 finding
    /// RF-2 (META-INF/org.fdroid.fdroid.libs:download.kotlin_module from the
    /// F-Droid client APK). The pre-fix check_name rejected ':' and the
    /// rejection aborted the whole inventory.
    #[test]
    fn colon_member_name_completes_the_walk() {
        let zip = synth_stored_zip(b"org.fdroid.fdroid.libs:download.kotlin_module", b"");
        let (dir, path) = write_fixture("t4-rf2", "rf2_colon_member.zip", &zip);
        let rendered = match inspect(&inspect_args(&path)) {
            Ok(value) => value.string(),
            Err(error) => panic!("inspect aborted on the colon-named member: {error}"),
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            rendered.contains("org.fdroid.fdroid.libs:download.kotlin_module"),
            "the completed inventory must name the walked member: {rendered}"
        );
    }
}
