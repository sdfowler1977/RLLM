//! Reading one member out of a `.jar` or `.zip` archive.
//!
//! The archive reader is written here: the central directory is parsed
//! directly, stored members are copied out of the file, and deflated members
//! are inflated with REA's own bounded DEFLATE decoder,
//! `application::compression::inflate_capped` — the inflater the tree already
//! ships for its other archive readers. No archive library and no external
//! program is involved.

use super::Result;

/// Largest number of central-directory entries one archive may hold.
pub const MAX_ENTRIES: usize = 65_536;
/// Largest size one extracted member may have.
pub const MAX_MEMBER_BYTES: usize = 4 * 1024 * 1024;
/// Largest number of bytes one archive may hold.
pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

const END_OF_CENTRAL_DIRECTORY: u32 = 0x0605_4b50;
const CENTRAL_FILE_HEADER: u32 = 0x0201_4b50;
const LOCAL_FILE_HEADER: u32 = 0x0403_4b50;

/// One central-directory entry.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    /// The compression method: 0 is stored, 8 is deflated.
    pub method: u16,
    pub compressed_size: usize,
    pub uncompressed_size: usize,
    pub local_offset: usize,
}

/// True when the bytes are a ZIP-family archive.
pub fn looks_like_archive(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..2] == b"PK"
}

/// Parse the central directory of an archive.
pub fn central_directory(bytes: &[u8]) -> Result<Vec<Entry>> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err("Archive is larger than the reader bound.".into());
    }
    let end = find_end_of_central_directory(bytes)?;
    let total = read_u16(bytes, end + 10)? as usize;
    let directory_offset = read_u32(bytes, end + 16)? as usize;
    if total > MAX_ENTRIES {
        return Err("Archive holds more members than the reader bound.".into());
    }
    let mut entries = Vec::with_capacity(total);
    let mut at = directory_offset;
    for _ in 0..total {
        if read_u32(bytes, at)? != CENTRAL_FILE_HEADER {
            return Err("Archive central directory is malformed.".into());
        }
        let method = read_u16(bytes, at + 10)?;
        let compressed = read_u32(bytes, at + 20)? as usize;
        let uncompressed = read_u32(bytes, at + 24)? as usize;
        let name_length = read_u16(bytes, at + 28)? as usize;
        let extra_length = read_u16(bytes, at + 30)? as usize;
        let comment_length = read_u16(bytes, at + 32)? as usize;
        let local_offset = read_u32(bytes, at + 42)? as usize;
        let name_start = at + 46;
        let name_bytes = bytes
            .get(name_start..name_start + name_length)
            .ok_or("Archive central directory is truncated.")?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if compressed == 0xFFFF_FFFF || uncompressed == 0xFFFF_FFFF || local_offset == 0xFFFF_FFFF {
            return Err(format!("Archive member {name} uses the ZIP64 extension, which this reader does not decode."));
        }
        entries.push(Entry {
            name,
            method,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            local_offset,
        });
        at = name_start + name_length + extra_length + comment_length;
    }
    Ok(entries)
}

/// The names of every class member in an archive.
pub fn class_entries(bytes: &[u8]) -> Result<Vec<String>> {
    Ok(central_directory(bytes)?
        .into_iter()
        .map(|entry| entry.name)
        .filter(|name| name.ends_with(".class"))
        .collect())
}

/// Extract one member of an archive by name.
pub fn extract(bytes: &[u8], name: &str) -> Result<Vec<u8>> {
    let entries = central_directory(bytes)?;
    let entry = entries
        .iter()
        .find(|entry| entry.name == name)
        .ok_or_else(|| format!("Archive holds no member named {name}."))?;
    if entry.uncompressed_size > MAX_MEMBER_BYTES {
        return Err(format!("Archive member {name} is larger than the reader bound."));
    }
    if read_u32(bytes, entry.local_offset)? != LOCAL_FILE_HEADER {
        return Err(format!("Archive member {name} has a malformed local header."));
    }
    let name_length = read_u16(bytes, entry.local_offset + 26)? as usize;
    let extra_length = read_u16(bytes, entry.local_offset + 28)? as usize;
    let data_start = entry.local_offset + 30 + name_length + extra_length;
    let data_end = data_start
        .checked_add(entry.compressed_size)
        .ok_or("Archive member offset overflow.")?;
    let data = bytes
        .get(data_start..data_end)
        .ok_or_else(|| format!("Archive member {name} is truncated."))?;
    match entry.method {
        0 => {
            if entry.compressed_size != entry.uncompressed_size {
                return Err(format!("Archive member {name} is stored but its sizes disagree."));
            }
            Ok(data.to_vec())
        }
        8 => crate::application::compression::inflate_capped(
            data,
            entry.uncompressed_size,
            MAX_MEMBER_BYTES,
            MAX_ARCHIVE_BYTES,
        )
        .map_err(|error| format!("Archive member {name} could not be inflated: {error}")),
        other => Err(format!("Archive member {name} uses compression method {other}, which this reader does not decode.")),
    }
}

fn find_end_of_central_directory(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 22 {
        return Err("Archive is too short to hold a central directory.".into());
    }
    let earliest = bytes.len().saturating_sub(22 + 65_535);
    let mut at = bytes.len() - 22;
    loop {
        if read_u32(bytes, at)? == END_OF_CENTRAL_DIRECTORY {
            let comment_length = read_u16(bytes, at + 20)? as usize;
            if at + 22 + comment_length <= bytes.len() {
                return Ok(at);
            }
        }
        if at == 0 || at <= earliest {
            break;
        }
        at -= 1;
    }
    Err("Archive holds no end-of-central-directory record.".into())
}

fn read_u16(bytes: &[u8], at: usize) -> Result<u16> {
    let slice = bytes.get(at..at + 2).ok_or("Archive is truncated.")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32> {
    let slice = bytes.get(at..at + 4).ok_or("Archive is truncated.")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
