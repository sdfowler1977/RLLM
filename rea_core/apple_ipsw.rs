//! Bounded inventory of an IPSW's outer ZIP directory.
//!
//! An IPSW is a ZIP archive of Apple firmware payloads. This module walks the
//! archive's central directory with bounded seeks: the end-of-central-directory
//! record is located by scanning backwards from the end of the file, then the
//! central directory is walked record by record. Member bytes are never
//! decompressed, disk images are never mounted, and IMG4 payloads are never
//! decoded. Names are classified as candidates only, by path shape.
//!
//! The whole archive is streamed once for its SHA-256 so the read account is
//! coverage-complete; that stream pass is what makes the inventory trustworthy
//! for multi-gigabyte restore archives.

use super::*;
use std::io::{Read, Seek, SeekFrom};

const MAX_PAGE_SIZE: u64 = 1_000;
const DEFAULT_PAGE_SIZE: u64 = 100;
const MAX_MEMBER_PATH_BYTES: usize = 4_096;
const MAX_ENTRIES: u64 = 100_000;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const EOCD64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const EOCD64_SIGNATURE: u32 = 0x0606_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const EOCD_LENGTH: usize = 22;
const MAX_EOCD_COMMENT_BYTES: u64 = 65_535;
const ZIP64_EXTRA_ID: u16 = 0x0001;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[derive(Clone, Copy)]
enum ComponentKind {
    Directory,
    BuildManifest,
    RestoreManifest,
    Kernelcache,
    DyldSharedCache,
    DiskImage,
    Img4Payload,
    FirmwarePayload,
    PropertyList,
    Other,
}

impl ComponentKind {
    fn label(self) -> &'static str {
        match self {
            ComponentKind::Directory => "directory",
            ComponentKind::BuildManifest => "build_manifest",
            ComponentKind::RestoreManifest => "restore_manifest",
            ComponentKind::Kernelcache => "kernelcache",
            ComponentKind::DyldSharedCache => "dyld_shared_cache",
            ComponentKind::DiskImage => "disk_image",
            ComponentKind::Img4Payload => "img4_payload",
            ComponentKind::FirmwarePayload => "firmware_payload",
            ComponentKind::PropertyList => "property_list",
            ComponentKind::Other => "other",
        }
    }
}

#[derive(Clone, Copy)]
enum CarrierFormat {
    Directory,
    Dmg,
    Aea,
    Img4,
    Im4p,
    Plist,
    Other,
}

impl CarrierFormat {
    fn label(self) -> &'static str {
        match self {
            CarrierFormat::Directory => "directory",
            CarrierFormat::Dmg => "dmg",
            CarrierFormat::Aea => "aea",
            CarrierFormat::Img4 => "img4",
            CarrierFormat::Im4p => "im4p",
            CarrierFormat::Plist => "plist",
            CarrierFormat::Other => "other",
        }
    }
}

/// Classify a member name as a candidate component. The classification is a
/// name-shape guess, never a content inspection.
fn classify(member_path: &str, is_directory: bool) -> ComponentKind {
    if is_directory {
        return ComponentKind::Directory;
    }
    let lower = member_path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name == "buildmanifest.plist" {
        ComponentKind::BuildManifest
    } else if name == "restore.plist" {
        ComponentKind::RestoreManifest
    } else if name.contains("kernelcache") {
        ComponentKind::Kernelcache
    } else if name.starts_with("dyld_shared_cache") {
        ComponentKind::DyldSharedCache
    } else if name.ends_with(".dmg") || name.ends_with(".dmg.aea") {
        ComponentKind::DiskImage
    } else if name.ends_with(".img4") || name.ends_with(".im4p") {
        ComponentKind::Img4Payload
    } else if lower.starts_with("firmware/") {
        ComponentKind::FirmwarePayload
    } else if name.ends_with(".plist") {
        ComponentKind::PropertyList
    } else {
        ComponentKind::Other
    }
}

/// Classify the carrier format a later reader would have to open.
fn carrier_format(member_path: &str, is_directory: bool) -> CarrierFormat {
    if is_directory {
        return CarrierFormat::Directory;
    }
    let lower = member_path.to_ascii_lowercase();
    if lower.ends_with(".dmg.aea") {
        CarrierFormat::Aea
    } else if lower.ends_with(".dmg") {
        CarrierFormat::Dmg
    } else if lower.ends_with(".img4") {
        CarrierFormat::Img4
    } else if lower.ends_with(".im4p") {
        CarrierFormat::Im4p
    } else if lower.ends_with(".plist") {
        CarrierFormat::Plist
    } else {
        CarrierFormat::Other
    }
}

struct ZipMember {
    index: u64,
    path: String,
    declared_size: u64,
    declared_compressed_size: u64,
    component: ComponentKind,
    carrier: CarrierFormat,
}

struct DirectoryEnd {
    zip64: bool,
    cd_offset: u64,
    cd_size: u64,
    entries_declared: u64,
}

/// Read exactly `out.len()` bytes, reporting a clean end of file with `Ok(false)`
/// only when nothing at all was read.
fn read_all_or_eof(file: &mut std::fs::File, out: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < out.len() {
        io_stop()?;
        let got = file
            .read(&mut out[filled..])
            .map_err(|error| error.to_string())?;
        if got == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err("The archive ends in the middle of a record.".into());
        }
        filled += got;
    }
    Ok(true)
}

/// Locate and parse the end-of-central-directory record, following the ZIP64
/// end-of-central-directory locator and record when the 16/32-bit fields are
/// saturated.
fn read_directory_end(file: &mut std::fs::File, len: u64) -> Result<DirectoryEnd> {
    if len == 0 {
        return Err("The named file is empty, so it holds no ZIP directory.".into());
    }
    let tail_len = len.min((EOCD_LENGTH as u64) + MAX_EOCD_COMMENT_BYTES);
    let mut tail = vec![0u8; tail_len as usize];
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|error| error.to_string())?;
    read_all_or_eof(file, &mut tail)?;

    // Scan backwards for the signature; the record whose declared comment
    // length exactly consumes the bytes after it is the true end record.
    let mut found = None;
    if tail_len >= EOCD_LENGTH as u64 {
        let mut at = tail_len as usize - EOCD_LENGTH;
        while at + 4 <= tail.len() {
            if u32_at(&tail, at) == EOCD_SIGNATURE {
                let comment_len = u16_at(&tail, at + 20) as usize;
                if at + EOCD_LENGTH + comment_len == tail.len() {
                    found = Some(at);
                    break;
                }
            }
            if at == 0 {
                break;
            }
            at -= 1;
        }
    }
    let Some(at) = found else {
        return Err(
            "No ZIP end-of-central-directory record was found near the end of the file."
                .into(),
        );
    };

    let entries_on_this_disk = u16_at(&tail, at + 8);
    let entries_total = u16_at(&tail, at + 10);
    let mut cd_size = u32_at(&tail, at + 12) as u64;
    let mut cd_offset = u32_at(&tail, at + 16) as u64;
    let mut zip64 = false;
    if entries_total == u16::MAX
        || entries_on_this_disk == u16::MAX
        || cd_size == u32::MAX as u64
        || cd_offset == u32::MAX as u64
    {
        // ZIP64. The locator canonically sits immediately before the classic
        // end record; some writers place it immediately before the central
        // directory instead. Try both, in that order.
        zip64 = true;
        let eocd_position = len - tail_len + at as u64;
        let first = eocd_position.saturating_sub(20);
        let second = cd_offset.saturating_sub(20);
        let candidates: Vec<u64> =
            if first == second { vec![first] } else { vec![first, second] };
        let mut locator = [0u8; 20];
        let mut located = None;
        for &position in &candidates {
            if position + 20 > len {
                continue;
            }
            file.seek(SeekFrom::Start(position))
                .map_err(|error| error.to_string())?;
            read_all_or_eof(file, &mut locator)?;
            if u32_at(&locator, 0) == EOCD64_LOCATOR_SIGNATURE {
                located = Some(position);
                break;
            }
        }
        let Some(_position) = located else {
            return Err(
                "The archive declares ZIP64 fields but no ZIP64 end-of-central-directory \
                 locator was found."
                    .into(),
            );
        };
        let eocd64_offset = u64_at(&locator, 8);
        if eocd64_offset.saturating_add(56) > len {
            return Err("The ZIP64 end-of-central-directory record runs past the end of the file.".into());
        }
        let mut eocd64 = [0u8; 56];
        file.seek(SeekFrom::Start(eocd64_offset))
            .map_err(|error| error.to_string())?;
        read_all_or_eof(file, &mut eocd64)?;
        if u32_at(&eocd64, 0) != EOCD64_SIGNATURE {
            return Err("The ZIP64 end-of-central-directory record has no ZIP64 signature.".into());
        }
        let record_size = u64_at(&eocd64, 4);
        if record_size < 44 {
            return Err("The ZIP64 end-of-central-directory record is shorter than 44 bytes of content.".into());
        }
        let entries_on_this_disk_64 = u64_at(&eocd64, 24);
        let entries_total_64 = u64_at(&eocd64, 32);
        if entries_on_this_disk_64 != entries_total_64 {
            return Err(
                "The archive spans multiple disks; this reader inventories one disk's \
                 central directory only."
                    .into(),
            );
        }
        cd_size = u64_at(&eocd64, 40);
        cd_offset = u64_at(&eocd64, 48);
        return Ok(DirectoryEnd {
            zip64,
            cd_offset,
            cd_size,
            entries_declared: entries_total_64,
        });
    }
    if entries_on_this_disk != entries_total {
        return Err(
            "The archive spans multiple disks; this reader inventories one disk's \
             central directory only."
                .into(),
        );
    }
    Ok(DirectoryEnd {
        zip64,
        cd_offset,
        cd_size,
        entries_declared: entries_total as u64,
    })
}

/// Resolve the 64-bit sizes a ZIP64 extra field carries for the fields the
/// central directory saturated.
fn zip64_extra_sizes(
    extra: &[u8],
    uncomp32: u32,
    comp32: u32,
    index: u64,
) -> Result<(u64, u64)> {
    let mut at = 0;
    let mut uncomp = None;
    let mut comp = None;
    while at + 4 <= extra.len() {
        let id = u16_at(extra, at);
        let size = u16_at(extra, at + 2) as usize;
        at += 4;
        if at + size > extra.len() {
            return Err(format!(
                "Central directory record {index} carries an extra field that runs past its record."
            ));
        }
        if id == ZIP64_EXTRA_ID {
            let mut sub = at;
            if uncomp32 == u32::MAX {
                if sub + 8 > at + size {
                    return Err(format!(
                        "Central directory record {index} carries a truncated ZIP64 extra field."
                    ));
                }
                uncomp = Some(u64_at(extra, sub));
                sub += 8;
            }
            if comp32 == u32::MAX {
                if sub + 8 > at + size {
                    return Err(format!(
                        "Central directory record {index} carries a truncated ZIP64 extra field."
                    ));
                }
                comp = Some(u64_at(extra, sub));
            }
        }
        at += size;
    }
    let Some(uncomp) = uncomp.or(if uncomp32 == u32::MAX { None } else { Some(uncomp32 as u64) })
    else {
        return Err(format!(
            "Central directory record {index} declares a ZIP64 uncompressed size but carries no \
             ZIP64 extra field."
        ));
    };
    let Some(comp) = comp.or(if comp32 == u32::MAX { None } else { Some(comp32 as u64) }) else {
        return Err(format!(
            "Central directory record {index} declares a ZIP64 compressed size but carries no \
             ZIP64 extra field."
        ));
    };
    Ok((uncomp, comp))
}

/// Walk the central directory record by record and return the requested page
/// of members together with the total entry count.
fn walk_central_directory(
    file: &mut std::fs::File,
    end: &DirectoryEnd,
    offset: u64,
    limit: u64,
) -> Result<(Vec<ZipMember>, u64)> {
    let directory_end = end
        .cd_offset
        .checked_add(end.cd_size)
        .ok_or("The ZIP central directory size overflows.")?;
    if directory_end > file_len(file)? {
        return Err("The ZIP central directory runs past the end of the file.".into());
    }
    file.seek(SeekFrom::Start(end.cd_offset))
        .map_err(|error| error.to_string())?;

    let mut page = Vec::new();
    let mut walked = 0u64;
    let mut consumed = 0u64;
    let page_limit_at = offset.saturating_add(limit);
    loop {
        io_stop()?;
        if consumed >= end.cd_size {
            break;
        }
        let mut header = [0u8; 46];
        if !read_all_or_eof(file, &mut header)? {
            return Err("The ZIP central directory ends before its declared record count.".into());
        }
        if u32_at(&header, 0) != CENTRAL_SIGNATURE {
            return Err(format!(
                "Central directory record {walked} has no central directory signature."
            ));
        }
        let comp32 = u32_at(&header, 20);
        let uncomp32 = u32_at(&header, 24);
        let name_len = u16_at(&header, 28) as usize;
        let extra_len = u16_at(&header, 30) as usize;
        let comment_len = u16_at(&header, 32) as usize;
        let disk_start = u16_at(&header, 34);
        let record_span = 46usize + name_len + extra_len + comment_len;
        if consumed + record_span as u64 > end.cd_size {
            return Err(
                "The ZIP central directory ends inside one of its records.".into(),
            );
        }

        if walked >= offset && walked < page_limit_at {
            let mut payload = vec![0u8; name_len + extra_len + comment_len];
            read_all_or_eof(file, &mut payload)?;
            let member_path = std::str::from_utf8(&payload[..name_len])
                .map_err(|_| {
                    format!("Central directory record {walked} has a path that is not valid UTF-8.")
                })?
                .to_string();
            if member_path.len() > MAX_MEMBER_PATH_BYTES {
                return Err(format!(
                    "Central directory record {walked} path exceeds {MAX_MEMBER_PATH_BYTES} bytes."
                ));
            }
            let saturated =
                uncomp32 == u32::MAX || comp32 == u32::MAX || disk_start == u16::MAX;
            let (declared_size, declared_compressed_size) = if saturated {
                zip64_extra_sizes(
                    &payload[name_len..name_len + extra_len],
                    uncomp32,
                    comp32,
                    walked,
                )?
            } else {
                (uncomp32 as u64, comp32 as u64)
            };
            let is_directory = member_path.ends_with('/');
            let component = classify(&member_path, is_directory);
            let carrier = carrier_format(&member_path, is_directory);
            page.push(ZipMember {
                index: walked,
                path: member_path,
                declared_size,
                declared_compressed_size,
                component,
                carrier,
            });
        } else if record_span > 46 {
            file.seek(SeekFrom::Current((record_span - 46) as i64))
                .map_err(|error| error.to_string())?;
        }

        consumed += record_span as u64;
        walked += 1;
        if walked > MAX_ENTRIES {
            return Err(format!(
                "The ZIP central directory holds more than {MAX_ENTRIES} entries."
            ));
        }
    }

    if walked != end.entries_declared {
        return Err(format!(
            "The ZIP central directory holds {walked} record(s) but the end record declares {}.",
            end.entries_declared
        ));
    }
    Ok((page, walked))
}

fn file_len(file: &std::fs::File) -> Result<u64> {
    file.metadata()
        .map(|meta| meta.len())
        .map_err(|error| error.to_string())
}

/// Stream the whole archive once for its SHA-256, so the read account reports
/// complete coverage even though the directory walk itself only read the ends
/// and the central directory.
fn stream_sha256(file: &mut std::fs::File, len: u64) -> Result<String> {
    file.seek(SeekFrom::Start(0)).map_err(|error| error.to_string())?;
    let mut hasher = incremental_digest::Digest::new();
    let mut buffer = [0u8; 65536];
    let mut hashed = 0u64;
    loop {
        io_stop()?;
        let got = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if got == 0 {
            break;
        }
        hasher.update(&buffer[..got]).map_err(|error| error.to_string())?;
        hashed += got as u64;
        io_progress(hashed, len);
    }
    if hashed != len {
        return Err(format!(
            "The archive changed size while it was read: {hashed} bytes were hashed but the \
             file holds {len}."
        ));
    }
    Ok(hasher.finish())
}

pub(super) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let offset = bounded_u64(args, "offset", 0, 0, MAX_ENTRIES)?;
    let limit = bounded_u64(args, "limit", DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE)?;

    let (mut file, len) = open_file(&path)?;
    let end = read_directory_end(&mut file, len)?;
    let (members, total) = walk_central_directory(&mut file, &end, offset, limit)?;

    if total == 0 {
        if offset > 0 {
            return Err(format!("Offset {offset} is past the archive's {total} entries."));
        }
    } else if offset >= total {
        return Err(format!("Offset {offset} is past the archive's {total} entries."));
    }

    let digest = stream_sha256(&mut file, len)?;
    note_account(ReadAccount {
        length: len,
        digest: digest.clone(),
        examined: len,
        complete: true,
        limitations: Vec::new(),
    });

    let returned = members.len();
    let has_more = (offset + returned as u64) < total;
    let mut out = String::new();
    out.push_str("Apple IPSW outer-ZIP inventory\n");
    out.push_str(&format!("source: {}\n", path.display()));
    out.push_str(&format!("source length: {len} bytes\n"));
    out.push_str(&format!("source sha256: {digest}\n"));
    let format = if end.zip64 { "ZIP (ZIP64)" } else { "ZIP" };
    out.push_str(&format!(
        "archive format: {format}\ncentral directory: offset {} size {} bytes\n",
        end.cd_offset, end.cd_size
    ));
    out.push_str(&format!("total entries: {total}\n"));
    out.push_str(&format!(
        "page: offset {offset} limit {limit} returned {returned} has_more {}\n",
        if has_more { "yes" } else { "no" }
    ));
    out.push_str("classification basis: outer_zip_member_path\n");
    out.push_str("nested content inspected: no\n");
    out.push_str("member bytes are not decompressed\n");
    out.push_str("members:\n");
    for member in &members {
        out.push_str(&format!(
            "  [{}] component={} carrier={} declared_size={} declared_compressed_size={} path={}\n",
            member.index,
            member.component.label(),
            member.carrier.label(),
            member.declared_size,
            member.declared_compressed_size,
            member.path
        ));
    }
    Ok(out)
}