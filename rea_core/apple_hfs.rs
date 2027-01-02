//! Apple HFS+ volume inspection (Apple remainder cluster).
//!
//! An HFS+ volume is a 512-byte volume header sitting 1024 bytes into the
//! volume region, followed by five BTreeInfo slots that describe the special
//! files; the catalog is the third slot, at header offset 272. Real DMG
//! carriers often prefix the volume with a boot or partition area, so the
//! volume is located by a bounded 512-aligned scan that validates the header
//! geometry instead of trusting the two-byte signature: a signature inside
//! ciphertext or a compressed stream is refused by the geometry checks, and
//! a failed candidate never hides a valid volume that follows it. The
//! catalog B-tree is read through its own fork extents, and a bounded
//! leaf-chain walk lists the catalog entries (folders, files and threads)
//! with their identifiers, parent identifiers and logical sizes. Fork
//! entries whose inline extents cover fewer blocks than the fork declares
//! are reported honestly as needing extent-overflow records.
//!
//! The reader is bounded end to end: every walk is clamped to its containing
//! range and to leaf and entry caps, and every unsupported or unreadable
//! form is reported as an honest limitation instead of being guessed at.

use super::*;

/// Largest container file read into memory for inspection (default budget).
const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
/// Hard ceiling on the inspected file size.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// The volume header sits this many bytes into the volume region.
const HEADER_OFFSET: u64 = 1024;
/// The volume header is this many bytes.
const HEADER_SIZE: u64 = 512;
/// Bounded auto-scan window for a volume header.
const SCAN_WINDOW: u64 = 4 * 1024 * 1024;
/// Cap on catalog leaf nodes walked in one inventory.
const MAX_CATALOG_LEAVES: usize = 4096;
/// Cap on catalog entries listed in one inventory.
const MAX_CATALOG_ENTRIES: usize = 4096;
/// The five BTreeInfo slot offsets inside the volume header.
const SLOT_OFFSETS: [usize; 5] = [112, 192, 272, 352, 432];
/// The catalog is the third BTreeInfo slot (verified on real volumes).
const CATALOG_SLOT: usize = 2;
/// The B-tree node descriptor is this many bytes.
const NODE_DESCRIPTOR_SIZE: usize = 14;
/// Widest node a header node may declare (HFS+ node sizes run 512..=32768).
const MAX_NODE_SIZE: u16 = 65535;

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// One BTreeInfo slot (or file fork): a logical size, a block allocation and
/// up to eight inline extents.
pub(super) struct HfsFork {
    logical_size: u64,
    total_blocks: u32,
    extents: [(u32, u32); 8],
}

/// A located and geometry-validated HFS+ volume.
pub(super) struct HfsVolume {
    /// Offset of the volume region inside the file.
    pub offset: u64,
    /// "H+" or "HX".
    pub signature: &'static str,
    pub version: u32,
    pub attributes: u32,
    pub last_mounted: String,
    pub file_count: u32,
    pub folder_count: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    /// The five BTreeInfo slots at header offsets 112/192/272/352/432;
    /// index 2 is the catalog.
    pub slots: [HfsFork; 5],
}

fn fork_at(bytes: &[u8], at: usize) -> HfsFork {
    HfsFork {
        logical_size: be64(bytes, at),
        total_blocks: be32(bytes, at + 12),
        extents: std::array::from_fn(|index| {
            let offset = at + 16 + index * 8;
            (be32(bytes, offset), be32(bytes, offset + 4))
        }),
    }
}

fn mounted_version(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    let slice = &bytes[..end];
    if slice.is_empty() {
        return "(empty)".into();
    }
    if slice.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        String::from_utf8_lossy(slice).into_owned()
    } else {
        slice.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// Read and validate one volume header at a volume-region offset. Every
/// rejection names its exact reason so a fixture can pin it.
fn parse_volume_header(bytes: &[u8], offset: u64) -> Result<HfsVolume> {
    let header = offset
        .checked_add(HEADER_OFFSET)
        .ok_or_else(|| format!("the volume offset {offset} overflows"))?;
    if header + HEADER_SIZE > bytes.len() as u64 {
        return Err(format!(
            "the HFS+ volume header at offset {offset} is truncated: \
             the file ends before the 512-byte header completes"
        ));
    }
    let at = header as usize;
    let signature: &'static str = match &bytes[at..at + 2] {
        b"H+" => "H+",
        b"HX" => "HX",
        b"BD" => "BD",
        // The scan path only tests candidates that carry a signature; the
        // explicit-offset path does not, so a non-signature lands here.
        _ => {
            return Err(format!(
                "no HFS+ volume header at offset {offset}: the bytes there are not an HFS+ signature"
            ));
        }
    };
    if signature == "BD" {
        return Err(format!(
            "the volume at offset {offset} is HFS Standard (BD); \
             only HFS+ and HFSX volumes are read"
        ));
    }
    let version = u32::from(be16(bytes, at + 2));
    let expected = if signature == "H+" { 4 } else { 5 };
    if version != expected {
        return Err(format!(
            "the volume header at offset {offset} carries version {version}, \
             which does not match its {signature} signature"
        ));
    }
    let attributes = be32(bytes, at + 4);
    let last_mounted = mounted_version(&bytes[at + 8..at + 28]);
    let file_count = be32(bytes, at + 32);
    let folder_count = be32(bytes, at + 36);
    let block_size = be32(bytes, at + 40);
    let total_blocks = be32(bytes, at + 44);
    let free_blocks = be32(bytes, at + 48);
    if block_size < 512 || !block_size.is_power_of_two() {
        return Err(format!(
            "the volume header at offset {offset} has an invalid geometry: \
             the block size {block_size} is not a power of two of at least 512 bytes"
        ));
    }
    if free_blocks > total_blocks {
        return Err(format!(
            "the volume header at offset {offset} has an invalid geometry: \
             {free_blocks} free blocks exceed {total_blocks} total blocks"
        ));
    }
    let allocation = u64::from(block_size) * u64::from(total_blocks);
    let region = bytes.len() as u64 - offset;
    if allocation < HEADER_OFFSET + HEADER_SIZE || allocation > region {
        return Err(format!(
            "the volume header at offset {offset} has an invalid geometry: \
             {total_blocks} blocks x {block_size} bytes = {allocation} bytes \
             falls outside the {region}-byte region"
        ));
    }
    let slots =
        std::array::from_fn(|index| fork_at(bytes, at + SLOT_OFFSETS[index]));
    Ok(HfsVolume {
        offset,
        signature,
        version,
        attributes,
        last_mounted,
        file_count,
        folder_count,
        block_size,
        total_blocks,
        free_blocks,
        slots,
    })
}

/// Locate the volume: an explicit offset is read directly, otherwise a
/// bounded 512-aligned scan accepts the first header that passes the
/// geometry checks. A candidate that fails never hides a valid volume that
/// follows it; the first failure reason is kept for the final error.
pub(super) fn probe_volume(bytes: &[u8], explicit: Option<u64>) -> Result<HfsVolume> {
    let region = bytes.len() as u64;
    if let Some(offset) = explicit {
        if offset % 512 != 0 {
            return Err(format!("volume_offset {offset} is not a multiple of 512"));
        }
        return parse_volume_header(bytes, offset);
    }
    let window = region.min(SCAN_WINDOW);
    let mut first_failure: Option<String> = None;
    let mut offset = 0u64;
    while offset + HEADER_OFFSET + HEADER_SIZE <= window {
        let at = (offset + HEADER_OFFSET) as usize;
        if matches!(&bytes[at..at + 2], b"H+" | b"HX" | b"BD") {
            match parse_volume_header(bytes, offset) {
                Ok(volume) => return Ok(volume),
                Err(reason) => {
                    if first_failure.is_none() {
                        first_failure = Some(reason);
                    }
                }
            }
        }
        offset += 512;
    }
    Err(first_failure.unwrap_or_else(|| {
        format!(
            "no HFS+ volume header found in the first {window} bytes at 512-byte alignment"
        )
    }))
}

// ---------------------------------------------------------------------------
// Fork geometry: inline extents mapped onto file offsets.
// ---------------------------------------------------------------------------

struct ForkRanges {
    /// (file offset, length) per inline extent.
    ranges: Vec<(u64, u64)>,
    blocks: u32,
    /// The inline extents cover fewer blocks than the fork declares; the
    /// rest live in extent-overflow records this reader does not follow.
    overflow: bool,
}

fn fork_ranges(volume: &HfsVolume, fork: &HfsFork) -> Result<ForkRanges> {
    let block_size = u64::from(volume.block_size);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut blocks = 0u32;
    for (start, count) in fork.extents {
        if count == 0 {
            if start != 0 {
                return Err(format!(
                    "an unused extent has a nonzero start block {start}"
                ));
            }
            continue;
        }
        let end = start
            .checked_add(count)
            .ok_or_else(|| format!("the extent at block {start} overflows"))?;
        if end > volume.total_blocks {
            return Err(format!(
                "the extent {} + {count} blocks falls outside the {}-block volume",
                start, volume.total_blocks
            ));
        }
        let relative = u64::from(start) * block_size;
        if relative < HEADER_OFFSET + HEADER_SIZE {
            return Err(format!(
                "the extent at block {start} overlaps the volume header"
            ));
        }
        let offset = volume.offset + relative;
        let length = u64::from(count) * block_size;
        if ranges
            .iter()
            .any(|&(other, span)| other < offset + length && offset < other + span)
        {
            return Err(format!(
                "the extent at block {start} overlaps an earlier extent"
            ));
        }
        ranges.push((offset, length));
        blocks = blocks
            .checked_add(count)
            .ok_or_else(|| "the extent block counts overflow".to_string())?;
    }
    if blocks > fork.total_blocks {
        return Err(format!(
            "the inline extents cover {blocks} blocks but the fork declares {}",
            fork.total_blocks
        ));
    }
    if fork.logical_size > u64::from(fork.total_blocks) * block_size {
        return Err(format!(
            "the fork logical size {} exceeds its {}-block allocation",
            fork.logical_size, fork.total_blocks
        ));
    }
    Ok(ForkRanges {
        ranges,
        blocks,
        overflow: blocks < fork.total_blocks,
    })
}

/// Copy `length` bytes at a logical offset inside a fork's inline extents.
fn read_fork_bytes(
    ranges: &[(u64, u64)],
    bytes: &[u8],
    logical: u64,
    length: usize,
) -> Option<Vec<u8>> {
    let mut offset = logical;
    let mut out = vec![0u8; length];
    let mut filled = 0usize;
    for &(start, span) in ranges {
        if offset >= span {
            offset -= span;
            continue;
        }
        let take = (span - offset).min((length - filled) as u64) as usize;
        let source = start as usize + offset as usize;
        if source + take > bytes.len() {
            return None;
        }
        out[filled..filled + take].copy_from_slice(&bytes[source..source + take]);
        filled += take;
        offset = 0;
        if filled == length {
            return Some(out);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The catalog B-tree.
// ---------------------------------------------------------------------------

struct CatalogHeader {
    depth: u32,
    root: u32,
    records: u32,
    first_leaf: u32,
    last_leaf: u32,
    node_size: usize,
    nodes: u32,
}

struct CatalogEntry {
    name: String,
    kind: String,
    parent_id: u32,
    id: Option<u32>,
    size: Option<u64>,
    inline_blocks: Option<u32>,
    total_blocks: Option<u32>,
}

struct CatalogWalk {
    entries: Vec<CatalogEntry>,
    leaves_walked: usize,
    records_parsed: usize,
    malformed: usize,
    first_malformed: Option<String>,
    leaves_truncated: bool,
    entries_truncated: bool,
    chain_end: Option<u32>,
}

/// Parse one catalog record (key plus data) into an inventory entry.
fn parse_catalog_entry(
    node_id: u32,
    record_index: usize,
    data: &[u8],
) -> Result<CatalogEntry> {
    if data.len() < 8 {
        return Err(format!(
            "record {record_index} on node {node_id} is truncated ({} bytes)",
            data.len()
        ));
    }
    let key_len = usize::from(be16(data, 0));
    let parent_id = be32(data, 2);
    let name_len = usize::from(be16(data, 6));
    if name_len > 255 || key_len != 6 + name_len * 2 || data.len() < 2 + key_len {
        return Err(format!(
            "record {record_index} on node {node_id} carries an invalid name length \
             {name_len} (key length {key_len})"
        ));
    }
    let name_bytes = &data[8..2 + key_len];
    let mut units = [0u16; 256];
    if name_len > 256 {
        return Err(format!(
            "record {record_index} on node {node_id} carries a name of \
             {name_len} UTF-16 units, beyond the 256-unit reader window"
        ));
    }
    for index in 0..name_len {
        units[index] = be16(name_bytes, index * 2);
    }
    let name = String::from_utf16_lossy(&units[..name_len]);
    let record = &data[2 + key_len..];
    if record.is_empty() {
        return Err(format!(
            "record {record_index} on node {node_id} carries no data after its key"
        ));
    }
    match be16(record, 0) {
        1 => {
            if record.len() < 12 {
                return Err(format!(
                    "the folder record {record_index} on node {node_id} is truncated"
                ));
            }
            Ok(CatalogEntry {
                name,
                kind: "folder".into(),
                parent_id,
                id: Some(be32(record, 8)),
                size: None,
                inline_blocks: None,
                total_blocks: None,
            })
        }
        2 => {
            if record.len() < 96 {
                return Err(format!(
                    "the file record {record_index} on node {node_id} is truncated \
                     ({} bytes)",
                    record.len()
                ));
            }
            let size = be64(record, 88);
            let (inline_blocks, total_blocks) = if record.len() >= 168 {
                let fork = fork_at(record, 88);
                let inline: u32 = fork
                    .extents
                    .iter()
                    .filter(|(_, count)| *count != 0)
                    .map(|(_, count)| *count)
                    .sum();
                (Some(inline), Some(fork.total_blocks))
            } else {
                (None, None)
            };
            Ok(CatalogEntry {
                name,
                kind: "file".into(),
                parent_id,
                id: Some(be32(record, 8)),
                size: Some(size),
                inline_blocks,
                total_blocks,
            })
        }
        3 | 4 => Ok(CatalogEntry {
            name,
            kind: "thread".into(),
            parent_id,
            id: None,
            size: None,
            inline_blocks: None,
            total_blocks: None,
        }),
        other => Ok(CatalogEntry {
            name,
            kind: format!("type {other}"),
            parent_id,
            id: None,
            size: None,
            inline_blocks: None,
            total_blocks: None,
        }),
    }
}

/// Read the catalog header node (node 0) through the catalog fork and
/// validate the B-tree header fields against the fork allocation.
fn open_catalog(
    bytes: &[u8],
    volume: &HfsVolume,
    ranges: &ForkRanges,
) -> Result<(CatalogHeader, Vec<(u64, u64)>)> {
    if ranges.ranges.is_empty() {
        if volume.slots[CATALOG_SLOT].total_blocks == 0
            && volume.slots[CATALOG_SLOT].logical_size == 0
        {
            return Err("the catalog fork is empty".into());
        }
        return Err(format!(
            "the catalog fork declares {} blocks but carries no inline extents; \
             extent-overflow records would be required before the catalog could be read",
            volume.slots[CATALOG_SLOT].total_blocks
        ));
    }
    let window = ranges
        .ranges
        .first()
        .map(|(_, span)| (*span).min(MAX_NODE_SIZE as u64) as usize)
        .unwrap_or(0)
        .max(NODE_DESCRIPTOR_SIZE + 38);
    let header_node = read_fork_bytes(&ranges.ranges, bytes, 0, window)
        .ok_or_else(|| "the catalog header node could not be read through the catalog extents".to_string())?;
    if header_node[8] != 1 || header_node[9] != 0 {
        return Err(format!(
            "the catalog header node at node 0 carries an unexpected descriptor \
             (kind {}, height {}); a header node carries kind 1 and height 0",
            header_node[8], header_node[9]
        ));
    }
    let node_size = be16(&header_node, NODE_DESCRIPTOR_SIZE + 18);
    if !node_size.is_power_of_two() || node_size < 512 || node_size > MAX_NODE_SIZE {
        return Err(format!(
            "the catalog node size {node_size} is not a power of two between 512 and {MAX_NODE_SIZE} bytes"
        ));
    }
    let header = CatalogHeader {
        depth: u32::from(be16(&header_node, NODE_DESCRIPTOR_SIZE)),
        root: be32(&header_node, NODE_DESCRIPTOR_SIZE + 2),
        records: be32(&header_node, NODE_DESCRIPTOR_SIZE + 6),
        first_leaf: be32(&header_node, NODE_DESCRIPTOR_SIZE + 10),
        last_leaf: be32(&header_node, NODE_DESCRIPTOR_SIZE + 14),
        node_size: usize::from(node_size),
        nodes: be32(&header_node, NODE_DESCRIPTOR_SIZE + 22),
    };
    if header.nodes == 0 {
        return Err("the catalog B-tree declares zero nodes".into());
    }
    let product = u64::from(header.nodes) * header.node_size as u64;
    if product != volume.slots[CATALOG_SLOT].logical_size {
        return Err(format!(
            "the catalog B-tree header disagrees with its fork allocation: \
             {} nodes x {} bytes = {product} bytes but the fork declares {} bytes",
            header.nodes,
            header.node_size,
            volume.slots[CATALOG_SLOT].logical_size
        ));
    }
    for (label, id) in [
        ("root", header.root),
        ("first leaf", header.first_leaf),
        ("last leaf", header.last_leaf),
    ] {
        if id >= header.nodes {
            return Err(format!(
                "the catalog header names {label} node {id}, which falls outside \
                 the {}-node B-tree",
                header.nodes
            ));
        }
    }
    Ok((header, ranges.ranges.clone()))
}

/// Walk the leaf chain from the first leaf, parsing every catalog record.
/// Every departure from a clean chain is recorded; nothing is guessed.
fn walk_catalog(
    bytes: &[u8],
    ranges: &[(u64, u64)],
    header: &CatalogHeader,
) -> CatalogWalk {
    let mut walk = CatalogWalk {
        entries: Vec::new(),
        leaves_walked: 0,
        records_parsed: 0,
        malformed: 0,
        first_malformed: None,
        leaves_truncated: false,
        entries_truncated: false,
        chain_end: None,
    };
    let mut visited: Vec<u32> = Vec::new();
    let mut node_id = header.first_leaf;
    loop {
        if visited.contains(&node_id) {
            walk.chain_end = Some(node_id);
            return walk;
        }
        visited.push(node_id);
        let Some(node) =
            read_fork_bytes(ranges, bytes, u64::from(node_id) * header.node_size as u64, header.node_size)
        else {
            walk.chain_end = Some(node_id);
            return walk;
        };
        walk.leaves_walked += 1;
        let kind = node[8];
        let height = node[9];
        if kind != 255 || height != 1 {
            walk.chain_end = Some(node_id);
            return walk;
        }
        let count = usize::from(be16(&node, 10));
        let table_start = node.len().saturating_sub((count + 1) * 2);
        if table_start < NODE_DESCRIPTOR_SIZE {
            walk.chain_end = Some(node_id);
            return walk;
        }
        let mut offsets: Vec<usize> = Vec::with_capacity(count + 1);
        for index in 0..=count {
            offsets.push(usize::from(be16(&node, node.len() - (index + 1) * 2)));
        }
        if offsets[0] != NODE_DESCRIPTOR_SIZE
            || offsets[count] > table_start
            || offsets.windows(2).any(|pair| pair[0] >= pair[1])
            || offsets.iter().any(|offset| offset % 2 != 0)
        {
            walk.chain_end = Some(node_id);
            return walk;
        }
        for index in 0..count {
            walk.records_parsed += 1;
            match parse_catalog_entry(node_id, index, &node[offsets[index]..offsets[index + 1]]) {
                Ok(entry) => {
                    if walk.entries.len() < MAX_CATALOG_ENTRIES {
                        walk.entries.push(entry);
                    } else {
                        walk.entries_truncated = true;
                    }
                }
                Err(reason) => {
                    walk.malformed += 1;
                    if walk.first_malformed.is_none() {
                        walk.first_malformed = Some(reason);
                    }
                }
            }
        }
        let next = be32(&node, 0);
        if next == 0 {
            walk.chain_end = Some(node_id);
            return walk;
        }
        if walk.leaves_walked >= MAX_CATALOG_LEAVES {
            walk.leaves_truncated = true;
            return walk;
        }
        node_id = next;
    }
}

fn hex_head(bytes: &[u8], maximum: usize) -> String {
    bytes
        .iter()
        .take(maximum)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn slot_summary(fork: &HfsFork) -> String {
    if fork.logical_size == 0 && fork.total_blocks == 0 && fork.extents.iter().all(|(_, count)| *count == 0)
    {
        return "empty (logical size 0; no blocks)".into();
    }
    let mut text = format!(
        "logical size {} bytes; {} blocks",
        fork.logical_size, fork.total_blocks
    );
    let extents: Vec<String> = fork
        .extents
        .iter()
        .filter(|(_, count)| *count != 0)
        .map(|(start, count)| format!("{count} blocks from block {start}"))
        .collect();
    if extents.is_empty() {
        text.push_str("; no inline extents");
    } else {
        text.push_str(&format!("; extents: {}", extents.join("; ")));
    }
    if fork.total_blocks > 0 {
        let inline: u32 = fork
            .extents
            .iter()
            .filter(|(_, count)| *count != 0)
            .map(|(_, count)| *count)
            .sum();
        if inline < fork.total_blocks {
            text.push_str(&format!(
                " ({} of {} blocks inline; extent-overflow records required)",
                inline, fork.total_blocks
            ));
        }
    }
    text
}

pub(super) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let max_file_bytes =
        bounded_u64(args, "max_file_bytes", MAX_INPUT_BYTES, 4096, MAX_FILE_BYTES)?;
    let volume_offset = optional_u64(args, "volume_offset")?;

    let (bytes, len, digest) = super::apple_img4::read_source(&path, max_file_bytes)?;
    note_account(ReadAccount {
        length: len,
        digest: digest.clone(),
        examined: len,
        complete: true,
        limitations: Vec::new(),
    });

    let mut limitations: Vec<String> = Vec::new();
    let volume = match probe_volume(&bytes, volume_offset) {
        Ok(volume) => volume,
        Err(error) => return Err(error),
    };

    let mut out = String::new();
    out.push_str("Apple HFS+ volume inspection\n");
    out.push_str(&format!("source: {}\n", path.display()));
    out.push_str(&format!("source length: {len} bytes\n"));
    out.push_str(&format!("source sha256: {digest}\n"));
    if volume.offset == 0 {
        out.push_str("volume offset: 0 (the volume starts the file)\n");
    } else {
        out.push_str(&format!(
            "volume offset: {} (behind a {}-byte prefix)\n",
            volume.offset, volume.offset
        ));
        out.push_str(&format!("prefix head: {}\n", hex_head(&bytes, 32)));
    }

    out.push_str("volume header:\n");
    out.push_str(&format!(
        "  signature: {} ({})\n",
        volume.signature,
        if volume.signature == "H+" { "HFS+" } else { "HFSX" }
    ));
    out.push_str(&format!("  version: {}\n", volume.version));
    out.push_str(&format!("  attributes: {:#010x}\n", volume.attributes));
    out.push_str(&format!(
        "  last mounted version: \"{}\"\n",
        volume.last_mounted
    ));
    out.push_str(&format!("  file count: {}\n", volume.file_count));
    out.push_str(&format!("  folder count: {}\n", volume.folder_count));
    out.push_str(&format!("  block size: {} bytes\n", volume.block_size));
    out.push_str(&format!("  total blocks: {}\n", volume.total_blocks));
    out.push_str(&format!("  free blocks: {}\n", volume.free_blocks));
    if volume.attributes & (1 << 13) != 0 && volume.attributes & (1 << 8) == 0 {
        let reason = "the volume header asks for journal replay; \
                      the private journal is not read here"
            .to_string();
        note_limit(&reason);
        limitations.push(reason);
    }

    out.push_str("metadata slots:\n");
    for index in 0..5 {
        let label = if index == CATALOG_SLOT {
            format!("slot @{} (catalog)", SLOT_OFFSETS[index])
        } else {
            format!("slot @{}", SLOT_OFFSETS[index])
        };
        out.push_str(&format!(
            "  {}: {}\n",
            label,
            slot_summary(&volume.slots[index])
        ));
    }

    let catalog = &volume.slots[CATALOG_SLOT];
    let ranges = match fork_ranges(&volume, catalog) {
        Ok(ranges) => ranges,
        Err(reason) => {
            let reason = format!("the catalog fork is not readable: {reason}");
            out.push_str("catalog B-tree (slot @272):\n");
            out.push_str(&format!("  {reason}\n"));
            note_limit(&reason);
            limitations.push(reason);
            if !limitations.is_empty() {
                out.push_str("limitations:\n");
                for item in &limitations {
                    out.push_str(&format!("  - {item}\n"));
                }
            }
            return Ok(out);
        }
    };
    if ranges.overflow {
        let reason = format!(
            "the catalog fork declares {} blocks but its inline extents cover {}; \
             the walk covers only the inline extents",
            catalog.total_blocks, ranges.blocks
        );
        note_limit(&reason);
        limitations.push(reason);
    }

    let (header, fork_ranges) = match open_catalog(&bytes, &volume, &ranges) {
        Ok(pair) => pair,
        Err(error) => {
            out.push_str("catalog B-tree (slot @272):\n");
            out.push_str(&format!("  {error}\n"));
            note_limit(&error);
            limitations.push(error);
            if !limitations.is_empty() {
                out.push_str("limitations:\n");
                for item in &limitations {
                    out.push_str(&format!("  - {item}\n"));
                }
            }
            return Ok(out);
        }
    };

    out.push_str("catalog B-tree (slot @272):\n");
    out.push_str(&format!(
        "  header node: depth {}; root node {}; records {}; first leaf {}; last leaf {}\n",
        header.depth, header.root, header.records, header.first_leaf, header.last_leaf
    ));
    out.push_str(&format!(
        "  node size {} bytes; {} nodes; {} x {} = {} bytes matches the fork logical size\n",
        header.node_size,
        header.nodes,
        header.nodes,
        header.node_size,
        u64::from(header.nodes) * header.node_size as u64
    ));

    let walk = walk_catalog(&bytes, &fork_ranges, &header);
    out.push_str("catalog inventory:\n");
    out.push_str(&format!(
        "  leaves walked: {}; records parsed: {} of {} ({} malformed)\n",
        walk.leaves_walked, walk.records_parsed, header.records, walk.malformed
    ));
    for (index, entry) in walk.entries.iter().enumerate() {
        match entry.kind.as_str() {
            "folder" => out.push_str(&format!(
                "  [{index}] folder \"{}\" (id {}, parent {})\n",
                entry.name,
                entry.id.unwrap_or(0),
                entry.parent_id
            )),
            "file" => {
                let mut line = format!(
                    "  [{index}] file \"{}\" (id {}, parent {}; {} bytes",
                    entry.name,
                    entry.id.unwrap_or(0),
                    entry.parent_id,
                    entry.size.unwrap_or(0)
                );
                if let (Some(inline), Some(total)) = (entry.inline_blocks, entry.total_blocks) {
                    if total > 0 && inline < total {
                        line.push_str(&format!(
                            "; {inline} of {total} blocks inline; extent-overflow records required"
                        ));
                    }
                }
                line.push_str(")\n");
                out.push_str(&line);
            }
            "thread" => out.push_str(&format!(
                "  [{index}] thread (parent {})\n",
                entry.parent_id
            )),
            other => out.push_str(&format!(
                "  [{index}] {other} record \"{}\" (parent {})\n",
                entry.name, entry.parent_id
            )),
        }
    }

    if let Some(reason) = walk.first_malformed {
        let reason = format!(
            "{reason} ({} malformed records in total)",
            walk.malformed
        );
        note_limit(&reason);
        limitations.push(reason);
    }
    if walk.leaves_truncated {
        let reason = format!(
            "the leaf walk stopped at {MAX_CATALOG_LEAVES} leaves; the chain continues"
        );
        note_limit(&reason);
        limitations.push(reason);
    }
    if walk.entries_truncated {
        let reason = format!(
            "the catalog inventory was truncated at {MAX_CATALOG_ENTRIES} entries; \
             the chain holds {} records",
            walk.records_parsed
        );
        note_limit(&reason);
        limitations.push(reason);
    }
    if let Some(end) = walk.chain_end {
        if end != header.last_leaf {
            let reason = format!(
                "the leaf chain ended at node {end} but the header names node {} \
                 as the last leaf",
                header.last_leaf
            );
            note_limit(&reason);
            limitations.push(reason);
        }
    }
    if walk.records_parsed != header.records as usize {
        let reason = format!(
            "the inventory parsed {} records but the header names {}",
            walk.records_parsed, header.records
        );
        note_limit(&reason);
        limitations.push(reason);
    }

    if !limitations.is_empty() {
        out.push_str("limitations:\n");
        for item in &limitations {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    Ok(out)
}