//! inspect_uniffi_library — UniFFI (Rust FFI binding) library reader.
//!
//! Reads a PE or ELF library built with UniFFI: recovers the exported
//! scaffolding symbols (uniffi_<ns>_fn_<kind>_*, ffi_<ns>_*, checksum_* and the
//! UNIFFI_META_* metadata records), decodes the embedded `uniffi_meta` records,
//! and assembles the named namespaces, objects and callables they describe.
//! Pure std, self-contained: PE/ELF headers, export tables and the VA-to-file
//! byte reader are all local to this module.

use crate::Json::*;
use crate::{obj, s, Json, Result};
use std::collections::HashMap;

// ---------------------------------------------------------------- constants

pub(super) const UNIFFI_LIBRARY_FORMAT: &str = "uniffi-library";

const METADATA_WINDOW_BYTES: usize = 1024;
const BODY_WINDOW_BYTES: usize = 16;

const DEFAULT_MAX_FILE_BYTES: usize = 256 * 1024 * 1024;
const MIN_MAX_FILE_BYTES: usize = 64;
const MAX_FILE_BYTES: usize = 1024 * 1024 * 1024;
const DEFAULT_MAX_ENTRIES: usize = 262_144;
const MIN_MAX_ENTRIES: usize = 1;
const MAX_ENTRIES: usize = 1_000_000;
const DEFAULT_MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;
const MIN_MAX_TEXT_BYTES: usize = 1;
const MAX_TEXT_BYTES: usize = 256 * 1024 * 1024;
const EXPORT_ISSUES_LISTED: usize = 8;
const DEFAULT_NATIVE_STRUCTURE_BYTES: usize = 16 * 1024 * 1024;

const X86_ARCHITECTURES: [&str; 6] = ["amd64", "x86_64", "x86", "386", "i386", "i686"];
const ARM64_ARCHITECTURES: [&str; 2] = ["arm64", "aarch64"];

// Last byte of the CET indirect-branch landing-pad prefix F3 0F 1E FA/FB.
const ENDBR: [u8; 2] = [0xfa, 0xfb];

const HASH_MODULUS: u64 = 1_000_000_007;
const HASH_BASES: [u64; 2] = [131, 257];
const HASH_KEY_RADIX: u64 = 0x200000;

const AXIS_COUNT: usize = 2;

// ------------------------------------------------------------ small helpers

/// Read an optional numeric request field, clamped to `[min, max]`.
fn number_arg(args: &Json, key: &str, default: usize, min: usize, max: usize) -> usize {
    let raw = match args.get(key) {
        Ok(Num(text)) => Some(text.clone()),
        Ok(Str(text)) => Some(text.clone()),
        _ => None,
    };
    match raw.and_then(|text| text.parse::<f64>().ok()) {
        Some(value) if value.is_finite() => {
            let floored = value.floor();
            if floored < min as f64 {
                min
            } else if floored > max as f64 {
                max
            } else {
                floored as usize
            }
        }
        _ => default,
    }
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Some(u64::from_le_bytes(raw))
}

fn u32le_at(bytes: &[u8], offset: usize) -> Option<u32> {
    le_u32(bytes, offset)
}

/// NUL-terminated byte string starting at `offset`, bounded by `limit`.
fn cstring_at(bytes: &[u8], offset: usize, limit: usize) -> Option<Vec<u8>> {
    let end = offset.checked_add(limit)?.min(bytes.len());
    let slice = bytes.get(offset..end)?;
    let nul = slice.iter().position(|byte| *byte == 0).unwrap_or(slice.len());
    Some(slice[..nul].to_vec())
}

/// Strict UTF-8 decode with a leading UTF-8 BOM stripped; `None` on bad bytes.
fn decode_utf8(bytes: &[u8]) -> Option<String> {
    let body = if bytes.len() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf {
        &bytes[3..]
    } else {
        bytes
    };
    std::str::from_utf8(body).ok().map(|text| text.to_string())
}

/// Self-contained SHA-256 of `data`, lowercase hex.
pub(super) fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (index, word) in w.iter_mut().take(16).enumerate() {
            let base = index * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

// ------------------------------------------------------------ image parsing

const MAX_PE_SECTIONS: usize = 96;
const MAX_SYMBOL_NAME_BYTES: usize = 512;

#[derive(Clone)]
struct Section {
    va: u64,
    span: u64,
    offset: usize,
    raw: usize,
    executable: bool,
}

struct Image {
    format: &'static str,
    architecture: String,
    sections: Vec<Section>,
    exports: Vec<(String, u64)>,
    omissions: Vec<String>,
}

/// Read `length` bytes at the virtual address `address`; virtual padding reads as zero.
fn read_sections(
    sections: &[Section],
    bytes: &[u8],
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(length.min(4096));
    let mut cursor = address;
    let mut remaining = length;
    while remaining > 0 {
        let section = sections.iter().find(|section| {
            cursor >= section.va && cursor < section.va.saturating_add(section.span)
        })?;
        let inner = (cursor - section.va) as usize;
        let span_left = (section.span as usize).saturating_sub(inner);
        let take = remaining.min(span_left);
        if take == 0 {
            return None;
        }
        if inner < section.raw {
            let raw_left = (section.raw - inner).min(take);
            let start = section.offset.checked_add(inner)?;
            let chunk = bytes.get(start..start.checked_add(raw_left)?)?;
            out.extend_from_slice(chunk);
            if take > raw_left {
                out.resize(out.len() + (take - raw_left), 0);
            }
        } else {
            out.resize(out.len() + take, 0);
        }
        cursor = cursor.checked_add(take as u64)?;
        remaining -= take;
    }
    Some(out)
}

fn read_image(image: &Image, bytes: &[u8], address: u64, length: usize) -> Option<Vec<u8>> {
    read_sections(&image.sections, bytes, address, length)
}

fn read_cstring(sections: &[Section], bytes: &[u8], address: u64, cap: usize) -> Option<String> {
    let mut raw = Vec::new();
    let mut cursor = address;
    while raw.len() < cap {
        let byte = read_sections(sections, bytes, cursor, 1)?;
        if byte[0] == 0 {
            break;
        }
        raw.push(byte[0]);
        cursor = cursor.checked_add(1)?;
    }
    if raw.is_empty() {
        return None;
    }
    decode_utf8(&raw)
}

fn parse_image(bytes: &[u8], max_entries: usize) -> Result<Image> {
    if bytes.len() >= 4 && bytes[0] == 0x7f && &bytes[1..4] == b"ELF" {
        parse_elf(bytes, max_entries)
    } else if bytes.len() >= 2 && bytes[0] == b'M' && bytes[1] == b'Z' {
        parse_pe(bytes, max_entries)
    } else {
        Err("input is neither a PE (MZ) nor an ELF image".to_string())
    }
}

fn parse_pe(bytes: &[u8], max_entries: usize) -> Result<Image> {
    let pe_offset = le_u32(bytes, 0x3c).ok_or("PE: e_lfanew outside the file")? as usize;
    let signature = bytes
        .get(pe_offset..pe_offset + 4)
        .ok_or("PE: PE header outside the file")?;
    if signature != b"PE\0\0" {
        return Err("PE: missing PE signature".to_string());
    }
    let machine = le_u16(bytes, pe_offset + 4).ok_or("PE: truncated COFF header")?;
    let section_count = le_u16(bytes, pe_offset + 6).ok_or("PE: truncated COFF header")? as usize;
    let optional_size = le_u16(bytes, pe_offset + 20).ok_or("PE: truncated COFF header")? as usize;
    let optional = pe_offset + 24;
    let magic = le_u16(bytes, optional).ok_or("PE: truncated optional header")?;
    let (image_base, directory_base) = match magic {
        0x10b => (
            le_u32(bytes, optional + 28).ok_or("PE: truncated optional header")? as u64,
            optional.checked_add(96).ok_or("PE: optional header overflow")?,
        ),
        0x20b => (
            le_u64(bytes, optional + 24).ok_or("PE: truncated optional header")?,
            optional.checked_add(112).ok_or("PE: optional header overflow")?,
        ),
        other => return Err(format!("PE: unsupported optional header magic {:#x}", other)),
    };
    let architecture = match machine {
        0x8664 => "x86_64",
        0x014c => "i386",
        0xaa64 => "aarch64",
        other => return Err(format!("PE: unsupported machine {:#x}", other)),
    }
    .to_string();

    let table = optional
        .checked_add(optional_size)
        .ok_or("PE: section table overflow")?;
    let kept_sections = section_count.min(MAX_PE_SECTIONS);
    let mut sections = Vec::with_capacity(kept_sections);
    for index in 0..kept_sections {
        let base = table
            .checked_add(index * 40)
            .ok_or("PE: section table overflow")?;
        let virtual_size = le_u32(bytes, base + 8).ok_or("PE: truncated section table")? as u64;
        let virtual_address = le_u32(bytes, base + 12).ok_or("PE: truncated section table")? as u64;
        let raw_size = le_u32(bytes, base + 16).ok_or("PE: truncated section table")? as usize;
        let raw_pointer = le_u32(bytes, base + 20).ok_or("PE: truncated section table")? as usize;
        let characteristics = le_u32(bytes, base + 36).ok_or("PE: truncated section table")?;
        let span = if virtual_size > 0 {
            virtual_size
        } else {
            raw_size as u64
        }
        .max(raw_size as u64);
        sections.push(Section {
            va: virtual_address,
            span,
            offset: raw_pointer,
            raw: raw_size,
            executable: characteristics & 0x2000_0000 != 0,
        });
    }

    let mut exports: Vec<(String, u64)> = Vec::new();
    let mut omissions: Vec<String> = Vec::new();
    if section_count > kept_sections {
        omissions.push(format!(
            "PE section table truncated at {} of {} sections",
            kept_sections, section_count
        ));
    }
    let export_rva = le_u32(bytes, directory_base).unwrap_or(0);
    let export_size = le_u32(bytes, directory_base + 4).unwrap_or(0);
    if export_rva == 0 || export_size == 0 {
        omissions.push("PE image has no export directory".to_string());
    } else if let Some(directory) = read_sections(&sections, bytes, export_rva as u64, 40) {
        let number_of_names = le_u32(&directory, 24).unwrap_or(0) as usize;
        let functions = le_u32(&directory, 28).unwrap_or(0) as u64;
        let names = le_u32(&directory, 32).unwrap_or(0) as u64;
        let ordinals = le_u32(&directory, 36).unwrap_or(0) as u64;
        let kept = number_of_names.min(max_entries);
        if number_of_names > kept {
            omissions.push(format!(
                "PE export names capped at {} of {}",
                kept, number_of_names
            ));
        }
        for index in 0..kept {
            let step = index as u64;
            let name_rva = read_sections(&sections, bytes, names + step * 4, 4)
                .and_then(|raw| le_u32(&raw, 0))
                .unwrap_or(0);
            let ordinal = read_sections(&sections, bytes, ordinals + step * 2, 2)
                .and_then(|raw| le_u16(&raw, 0))
                .unwrap_or(0xffff) as u64;
            let function_rva = read_sections(&sections, bytes, functions + ordinal * 4, 4)
                .and_then(|raw| le_u32(&raw, 0))
                .unwrap_or(0);
            if function_rva == 0 || name_rva == 0 {
                continue;
            }
            let name = match read_cstring(&sections, bytes, name_rva as u64, MAX_SYMBOL_NAME_BYTES)
            {
                Some(text) => text,
                None => continue,
            };
            let forwarder = export_rva <= function_rva
                && function_rva < export_rva.saturating_add(export_size);
            if forwarder {
                omissions.push(format!("PE forwarder export {} skipped", name));
                continue;
            }
            exports.push((name, image_base + function_rva as u64));
        }
    } else {
        omissions.push("PE export directory lies outside the image".to_string());
    }

    let mut absolute = Vec::with_capacity(sections.len());
    for section in sections {
        absolute.push(Section {
            va: section.va + image_base,
            ..section
        });
    }
    Ok(Image {
        format: "pe",
        architecture,
        sections: absolute,
        exports,
        omissions,
    })
}

fn parse_elf(bytes: &[u8], max_entries: usize) -> Result<Image> {
    let class = *bytes.get(4).ok_or("ELF: truncated identification")?;
    let data = *bytes.get(5).ok_or("ELF: truncated identification")?;
    if data != 1 {
        return Err("ELF: big-endian image unsupported".to_string());
    }
    let machine = le_u16(bytes, 0x12).ok_or("ELF: truncated file header")?;
    let architecture = match machine {
        0x3e => "x86_64",
        0x03 => "i386",
        0xb7 => "aarch64",
        other => return Err(format!("ELF: unsupported machine {:#x}", other)),
    }
    .to_string();
    let sixty_four = match class {
        2 => true,
        1 => false,
        other => return Err(format!("ELF: unsupported class {}", other)),
    };
    let (shoff, shentsize, shnum, _shstrndx) = if sixty_four {
        (
            le_u64(bytes, 0x28).ok_or("ELF: truncated file header")? as usize,
            le_u16(bytes, 0x3a).ok_or("ELF: truncated file header")? as usize,
            le_u16(bytes, 0x3c).ok_or("ELF: truncated file header")? as usize,
            le_u16(bytes, 0x3e).ok_or("ELF: truncated file header")? as usize,
        )
    } else {
        (
            le_u32(bytes, 0x20).ok_or("ELF: truncated file header")? as usize,
            le_u16(bytes, 0x2e).ok_or("ELF: truncated file header")? as usize,
            le_u16(bytes, 0x30).ok_or("ELF: truncated file header")? as usize,
            le_u16(bytes, 0x32).ok_or("ELF: truncated file header")? as usize,
        )
    };
    let header_size = if sixty_four { 64 } else { 40 };
    if shentsize < header_size {
        return Err("ELF: section header entry size too small".to_string());
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut dynsym: Option<(usize, usize, usize, usize)> = None;
    let mut omissions: Vec<String> = Vec::new();
    let mut kept_shnum = shnum;
    if shnum * shentsize + shoff > bytes.len() {
        let fit = bytes.len().saturating_sub(shoff) / shentsize.max(1);
        omissions.push(format!(
            "ELF section header table truncated at {} of {} entries",
            fit, shnum
        ));
        kept_shnum = fit;
    }
    for index in 0..kept_shnum {
        let base = shoff + index * shentsize;
        let (name, kind, flags, address, offset, size, link, entsize) = if sixty_four {
            (
                le_u32(bytes, base).unwrap_or(0),
                le_u32(bytes, base + 4).unwrap_or(0),
                le_u64(bytes, base + 8).unwrap_or(0),
                le_u64(bytes, base + 16).unwrap_or(0),
                le_u64(bytes, base + 24).unwrap_or(0) as usize,
                le_u64(bytes, base + 32).unwrap_or(0) as usize,
                le_u32(bytes, base + 40).unwrap_or(0) as usize,
                le_u64(bytes, base + 56).unwrap_or(0) as usize,
            )
        } else {
            (
                le_u32(bytes, base).unwrap_or(0),
                le_u32(bytes, base + 4).unwrap_or(0),
                le_u32(bytes, base + 8).unwrap_or(0) as u64,
                le_u32(bytes, base + 12).unwrap_or(0) as u64,
                le_u32(bytes, base + 16).unwrap_or(0) as usize,
                le_u32(bytes, base + 20).unwrap_or(0) as usize,
                le_u32(bytes, base + 24).unwrap_or(0) as usize,
                le_u32(bytes, base + 36).unwrap_or(0) as usize,
            )
        };
        let _ = name;
        if address != 0 && size != 0 {
            let raw = if kind == 8 { 0 } else { size };
            sections.push(Section {
                va: address,
                span: size as u64,
                offset,
                raw,
                executable: flags & 0x4 != 0,
            });
        }
        if kind == 11 && dynsym.is_none() {
            dynsym = Some((offset, size, entsize, link));
        }
    }

    let mut exports: Vec<(String, u64)> = Vec::new();
    match dynsym {
        None => omissions.push("ELF image has no dynamic symbol table".to_string()),
        Some((offset, size, entsize, link)) => {
            let strtab = sections_link_strtab(bytes, shoff, shentsize, sixty_four, link);
            let entry_size = if entsize != 0 { entsize } else if sixty_four { 24 } else { 16 };
            let count = if entry_size == 0 { 0 } else { size / entry_size };
            let kept = count.min(max_entries);
            if count > kept {
                omissions.push(format!(
                    "ELF dynamic symbols capped at {} of {}",
                    kept, count
                ));
            }
            for index in 0..kept {
                let entry = offset + index * entry_size;
                let (name_offset, info, shndx, value) = if sixty_four {
                    (
                        le_u32(bytes, entry).unwrap_or(0),
                        *bytes.get(entry + 4).unwrap_or(&0),
                        le_u16(bytes, entry + 6).unwrap_or(0),
                        le_u64(bytes, entry + 8).unwrap_or(0),
                    )
                } else {
                    (
                        le_u32(bytes, entry).unwrap_or(0),
                        *bytes.get(entry + 12).unwrap_or(&0),
                        le_u16(bytes, entry + 14).unwrap_or(0),
                        le_u32(bytes, entry + 4).unwrap_or(0) as u64,
                    )
                };
                if shndx == 0 || value == 0 || name_offset == 0 {
                    continue;
                }
                if info >> 4 == 0 {
                    continue;
                }
                let name_bytes = match strtab.and_then(|table| {
                    cstring_at(table, name_offset as usize, MAX_SYMBOL_NAME_BYTES)
                }) {
                    Some(raw) => raw,
                    None => continue,
                };
                let name = match decode_utf8(&name_bytes) {
                    Some(text) if !text.is_empty() => text,
                    _ => continue,
                };
                exports.push((name, value));
            }
        }
    }

    Ok(Image {
        format: "elf",
        architecture,
        sections,
        exports,
        omissions,
    })
}

fn sections_link_strtab<'a>(
    bytes: &'a [u8],
    shoff: usize,
    shentsize: usize,
    sixty_four: bool,
    link: usize,
) -> Option<&'a [u8]> {
    let base = shoff.checked_add(link.checked_mul(shentsize)?)?;
    let (offset, size) = if sixty_four {
        (
            le_u64(bytes, base + 24)? as usize,
            le_u64(bytes, base + 32)? as usize,
        )
    } else {
        (
            le_u32(bytes, base + 16)? as usize,
            le_u32(bytes, base + 20)? as usize,
        )
    };
    bytes.get(offset..offset.checked_add(size)?)
}

// ------------------------------------------------------- constant returns

/// The constant a minimal UniFFI body returns: `mov eax, imm32` or
/// `mov ax, imm16` then `ret` on x86, `movz w0, #imm16` then `ret` on arm64,
/// after an optional CET `endbr64`/`endbr32` prefix. `None` for any other
/// body shape (a real computation, a truncated window, an unknown arch).
fn constant_return(bytes: Option<&[u8]>, architecture: &str) -> Option<u32> {
    let bytes = bytes?;
    if X86_ARCHITECTURES.contains(&architecture) {
        let mut at = 0usize;
        if bytes.len() >= 4
            && bytes[0] == 0xf3
            && bytes[1] == 0x0f
            && bytes[2] == 0x1e
            && ENDBR.contains(&bytes[3])
        {
            at = 4;
        }
        if bytes.len() >= at + 6 && bytes[at] == 0xb8 && bytes[at + 5] == 0xc3 {
            return le_u32(bytes, at + 1);
        }
        if bytes.len() >= at + 5
            && bytes[at] == 0x66
            && bytes[at + 1] == 0xb8
            && bytes[at + 4] == 0xc3
        {
            return le_u16(bytes, at + 2).map(u32::from);
        }
        return None;
    }
    if ARM64_ARCHITECTURES.contains(&architecture) && bytes.len() >= 8 {
        let move_word = le_u32(bytes, 0)?;
        if (move_word & 0xffe0_001f) == 0x5280_0000 && le_u32(bytes, 4) == Some(0xd65f_03c0) {
            return Some((move_word >> 5) & 0xffff);
        }
    }
    None
}

// ------------------------------------------------------ uniffi_meta records

/// The kind name and ordered string fields of one `uniffi_meta` code.
fn metadata_fields(code: u8) -> Option<(&'static str, &'static [&'static str])> {
    match code {
        6 => Some(("namespace", &["crate_name", "name"])),
        8 => Some(("udl_file", &["module_path", "namespace", "file_stub"])),
        _ => None,
    }
}

/// A `uniffi_meta` buffer's kind code and, for the kinds decoded, its strings.
struct MetadataBuffer {
    kind_code: Option<u8>,
    kind: Option<&'static str>,
    fields: Vec<(&'static str, String)>,
    /// A buffer that could not be read, or a decoded kind whose fields did not fit.
    failed: bool,
}

impl MetadataBuffer {
    fn unavailable(kind_code: Option<u8>) -> MetadataBuffer {
        MetadataBuffer {
            kind_code,
            kind: None,
            fields: Vec::new(),
            failed: true,
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| *field == name)
            .map(|(_, text)| text.as_str())
    }

    fn field_values(&self) -> impl Iterator<Item = &str> {
        self.fields.iter().map(|(_, text)| text.as_str())
    }
}

fn metadata_buffer(bytes: Option<&[u8]>) -> MetadataBuffer {
    let bytes = match bytes {
        Some(bytes) if !bytes.is_empty() => bytes,
        _ => return MetadataBuffer::unavailable(None),
    };
    let code = bytes[0];
    let (kind, names) = match metadata_fields(code) {
        Some(found) => found,
        None => {
            return MetadataBuffer {
                kind_code: Some(code),
                kind: None,
                fields: Vec::new(),
                failed: false,
            }
        }
    };
    let mut fields: Vec<(&'static str, String)> = Vec::new();
    let mut at = 1usize;
    for name in names {
        // Metadata strings are a one-byte length and UTF-8.
        if at >= bytes.len() {
            return MetadataBuffer::unavailable(Some(code));
        }
        let length = bytes[at] as usize;
        let end = match at.checked_add(1 + length) {
            Some(end) => end,
            None => return MetadataBuffer::unavailable(Some(code)),
        };
        let text = match bytes.get(at + 1..end) {
            Some(raw) => decode_utf8(raw),
            None => None,
        };
        match text {
            Some(text) => {
                fields.push((name, text));
                at = end;
            }
            None => return MetadataBuffer::unavailable(Some(code)),
        }
    }
    MetadataBuffer {
        kind_code: Some(code),
        kind: Some(kind),
        fields,
        failed: false,
    }
}

/// One metadata buffer as the report spells it: the symbol that pointed at it
/// and whatever the buffer's kind and fields decoded to.
fn metadata_json(symbol: &str, decoded: &MetadataBuffer) -> Json {
    let kind_code = match decoded.kind_code {
        Some(code) => Num(code.to_string()),
        None => Null,
    };
    let kind = match decoded.kind {
        Some(kind) => s(kind),
        None => Null,
    };
    let mut fields: Vec<(&str, Json)> = Vec::new();
    for (name, text) in &decoded.fields {
        fields.push((name, s(text)));
    }
    obj(vec![
        ("symbol", s(symbol)),
        ("kind_code", kind_code),
        ("kind", kind),
        ("fields", obj(fields)),
    ])
}

// ------------------------------------------------------------- prefix index

/// Two polynomial hashes of a text span, combined into one key.
fn hash_key(first: u64, second: u64) -> u64 {
    first * HASH_KEY_RADIX + (second % HASH_KEY_RADIX)
}

/// Known words indexed by their hashes, so the words that start a text at a
/// given position are found in one pass over the text: the cost grows with
/// the text's length, and the index holds one entry per word.
struct PrefixIndex {
    words: HashMap<u64, Vec<String>>,
}

/// A predicate over the text that follows a candidate span.
type EndsWell<'a> = &'a dyn Fn(&[char]) -> bool;

impl PrefixIndex {
    fn new<I, S>(words: I) -> PrefixIndex
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut index = PrefixIndex {
            words: HashMap::new(),
        };
        for word in words {
            index.add(word.into());
        }
        index
    }

    fn add(&mut self, word: String) {
        let mut first = 0u64;
        let mut second = 0u64;
        for ch in word.chars() {
            let code = ch as u64;
            first = (first * HASH_BASES[0] + code) % HASH_MODULUS;
            second = (second * HASH_BASES[1] + code) % HASH_MODULUS;
        }
        let bucket = self.words.entry(hash_key(first, second)).or_default();
        if !bucket.contains(&word) {
            bucket.push(word);
        }
    }

    /// Up to `limit` stored words that `text` spells from `start` and follows
    /// with an underscore, or ends after when `at_end` allows; longest first.
    /// `ends_well` sees the text after a candidate span before any comparison.
    fn words_at(
        &self,
        text: &str,
        start: usize,
        at_end: bool,
        limit: usize,
        ends_well: EndsWell<'_>,
    ) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        let mut hits: Vec<(usize, u64)> = Vec::new();
        let mut first = 0u64;
        let mut second = 0u64;
        let mut at = start;
        loop {
            let end = at == chars.len();
            if at > start && (if end { at_end } else { chars[at] == '_' }) && ends_well(&chars[at..])
            {
                let key = hash_key(first, second);
                if self.words.contains_key(&key) {
                    hits.push((at, key));
                }
            }
            if end {
                break;
            }
            let code = chars[at] as u64;
            first = (first * HASH_BASES[0] + code) % HASH_MODULUS;
            second = (second * HASH_BASES[1] + code) % HASH_MODULUS;
            at += 1;
        }
        // Only the longest few matches are confirmed, so a long text with many
        // short known prefixes is still compared once per reported word.
        let mut found: Vec<String> = Vec::new();
        for index in (0..hits.len()).rev() {
            let (end, key) = hits[index];
            let span = &chars[start..end];
            let matched = self.words.get(&key).and_then(|bucket| {
                bucket
                    .iter()
                    .find(|candidate| {
                        candidate.chars().count() == end - start
                            && candidate.chars().eq(span.iter().copied())
                    })
                    .cloned()
            });
            if let Some(word) = matched {
                found.push(word);
                if found.len() >= limit {
                    break;
                }
            }
        }
        found
    }
}

// ----------------------------------------------------- scaffolding symbol tails

const CALLABLE_KINDS: [&str; 7] = [
    "func",
    "method",
    "constructor",
    "free",
    "clone",
    "init_callback_vtable",
    "init_callback",
];
const CHECKSUM_KINDS: [&str; 3] = ["func", "method", "constructor"];

/// Split `text` after one of the known kinds and its underscore, with a
/// non-empty remainder. Kinds are tried in order, so the longest spelling of
/// `init_callback_vtable` wins over the `init_callback` prefix of it.
fn split_kind<'a>(text: &'a str, kinds: &[&'static str]) -> Option<(&'a str, &'a str)> {
    for kind in kinds {
        if let Some(after) = text.strip_prefix(kind) {
            if let Some(rest) = after.strip_prefix('_') {
                if !rest.is_empty() {
                    return Some((&text[..kind.len()], rest));
                }
            }
        }
    }
    None
}

// ------------------------------------------------------- namespace discovery

const SCAFFOLDING_SHAPES: [&str; 2] = ["_fn_", "_checksum_"];

/// True when the text after a candidate span opens one of the scaffolding
/// shapes, so a namespace ending in `_fn` cannot take another namespace's
/// `fn_` symbols.
fn scaffolding_shape(after: &[char]) -> bool {
    SCAFFOLDING_SHAPES.iter().any(|shape| {
        let shape: Vec<char> = shape.chars().collect();
        after.len() >= shape.len() && after[..shape.len()] == shape[..]
    })
}

/// The known namespace `name` starts with after `prefix`: the longest one
/// whose remainder has a scaffolding shape when the prefix is `uniffi_`,
/// falling back to the longest plain prefix match.
fn namespace_after(name: &str, prefix: &str, index: &PrefixIndex) -> Option<String> {
    if !name.starts_with(prefix) {
        return None;
    }
    if prefix == "uniffi_" {
        if let Some(found) = index
            .words_at(name, prefix.len(), false, 1, &scaffolding_shape)
            .into_iter()
            .next()
        {
            return Some(found);
        }
    }
    index
        .words_at(name, prefix.len(), false, 1, &|_: &[char]| true)
        .into_iter()
        .next()
}

// ---------------------------------------------------- metadata owner lookup

const METADATA_PREFIXES: [&str; 3] = [
    "UNIFFI_META_",
    "UNIFFI_META_NAMESPACE_",
    "UNIFFI_META_UDL_",
];

/// A metadata symbol names its namespace right after `UNIFFI_META_`, or
/// after the NAMESPACE or UDL kind that leads it. The longest known
/// upper-cased namespace that ends the symbol wins.
fn metadata_owner(
    symbol: &str,
    upper_namespaces: &PrefixIndex,
    upper_names: &HashMap<String, String>,
) -> Option<String> {
    let mut owner: Option<String> = None;
    for prefix in METADATA_PREFIXES {
        if !symbol.starts_with(prefix) {
            continue;
        }
        for candidate in upper_namespaces.words_at(symbol, prefix.len(), true, 2, &|_: &[char]| true)
        {
            let longer = match &owner {
                Some(current) => candidate.chars().count() > current.chars().count(),
                None => true,
            };
            if longer {
                owner = Some(candidate);
            }
        }
    }
    owner.and_then(|name| upper_names.get(&name).cloned())
}

// -------------------------------------------------------------- the decoder

/// One namespace's decoded scaffolding, before assembly into the report.
struct Draft {
    contract: Option<u32>,
    metadata: Vec<Json>,
    callables: Vec<Callable>,
    checksums: HashMap<String, Option<u32>>,
    runtime: usize,
    unclassified: Vec<String>,
}

/// One scaffolding symbol that spelled a kind and the remainder after it.
struct Callable {
    kind: String,
    rest: String,
    symbol: String,
    address: u64,
}

/// One object as the decoder assembles it: its members and the two presence
/// flags its free and clone functions set.
struct ObjectDraft {
    name: String,
    constructors: Vec<Json>,
    methods: Vec<Json>,
    free: bool,
    clone: bool,
}

/// One function, method or constructor entry as the report spells it.
fn callable_json(name: &str, symbol: &str, checksum: Option<u32>) -> Json {
    obj(vec![
        ("name", s(name)),
        ("symbol", s(symbol)),
        (
            "checksum",
            match checksum {
                Some(value) => Num(value.to_string()),
                None => Null,
            },
        ),
    ])
}

/// One object entry as the report spells it.
fn object_json(object: &ObjectDraft) -> Json {
    obj(vec![
        ("name", s(&object.name)),
        ("constructors", Arr(object.constructors.clone())),
        ("methods", Arr(object.methods.clone())),
        ("free", Bool(object.free)),
        ("clone", Bool(object.clone)),
    ])
}

/// The report's text budget: every name the report carries is charged, and a
/// report needing more than the caller's limit fails instead of growing.
struct TextBudget {
    used: usize,
    limit: usize,
}

impl TextBudget {
    fn charge(&mut self, values: &[&str]) -> Result<()> {
        for value in values {
            self.used += value.len();
        }
        if self.used > self.limit {
            return Err(format!(
                "{UNIFFI_LIBRARY_FORMAT}: the report needs more than max_text_bytes={} bytes of text",
                self.limit
            ));
        }
        Ok(())
    }
}

/// The namespace a `uniffi_<ns>_fn_...` or `_checksum_` name spells.
fn scaffolding_namespace(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("uniffi_")?;
    for (at, _) in rest.char_indices().skip(1) {
        let tail = &rest[at..];
        if tail.starts_with("_fn_") || tail.starts_with("_checksum_") {
            return Some(&rest[..at]);
        }
    }
    None
}

/// The namespace a `ffi_<ns>_uniffi_contract_version` name spells.
fn contract_namespace(name: &str) -> Option<&str> {
    let inner = name
        .strip_prefix("ffi_")?
        .strip_suffix("_uniffi_contract_version")?;
    if inner.is_empty() {
        None
    } else {
        Some(inner)
    }
}

/// Record a namespace once, keeping discovery order and the prefix index.
fn add_namespace(
    name: &str,
    names: &mut Vec<String>,
    seen: &mut HashMap<String, ()>,
    index: &mut PrefixIndex,
) {
    if seen.contains_key(name) {
        return;
    }
    seen.insert(name.to_string(), ());
    index.add(name.to_string());
    names.push(name.to_string());
}

/// What the decoder returns: the assembled namespaces, the coverage summary
/// and the limitations the report must carry.
struct Decoded {
    namespaces: Vec<Json>,
    status: &'static str,
    exports: usize,
    uniffi_exports: usize,
    limitations: Vec<String>,
}

/// Group a library's UniFFI exports by namespace: objects with their
/// constructors and methods, functions, callback interfaces, the contract
/// version and each item's checksum, and the metadata buffers it embeds.
/// Nothing is called: a constant is read from a body that returns only it.
fn decode_uniffi_library(
    image: &Image,
    bytes: &[u8],
    max_text_bytes: usize,
    export_omissions: &[String],
) -> Result<Decoded> {
    let mut budget = TextBudget {
        used: 0,
        limit: max_text_bytes,
    };
    // Namespaces come from their contract-version function, else from the
    // first `_fn_` or `_checksum_` scaffolding name.
    let mut seen_names: HashMap<String, ()> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    let mut namespace_index = PrefixIndex::new(Vec::<String>::new());
    for (name, _) in &image.exports {
        if let Some(found) = contract_namespace(name) {
            add_namespace(found, &mut names, &mut seen_names, &mut namespace_index);
        }
    }
    for (name, _) in &image.exports {
        if let Some(found) = scaffolding_namespace(name) {
            if namespace_after(name, "uniffi_", &namespace_index).is_none() {
                add_namespace(found, &mut names, &mut seen_names, &mut namespace_index);
            }
        }
    }
    let ordered = names;
    for name in &ordered {
        budget.charge(&[name])?;
    }
    // Upper-cased namespaces, as UNIFFI_META symbol names spell them.
    let mut upper_names: HashMap<String, String> = HashMap::new();
    for name in &ordered {
        upper_names.insert(name.to_uppercase(), name.clone());
    }
    let upper_namespaces = PrefixIndex::new(upper_names.keys().cloned());
    let mut drafts: HashMap<String, Draft> = HashMap::new();
    for name in &ordered {
        drafts.insert(
            name.clone(),
            Draft {
                contract: None,
                metadata: Vec::new(),
                callables: Vec::new(),
                checksums: HashMap::new(),
                runtime: 0,
                unclassified: Vec::new(),
            },
        );
    }
    let mut uniffi_exports = 0usize;
    let mut unreadable_metadata = 0usize;
    let mut unsupported_metadata = 0usize;
    let mut unassigned_metadata = 0usize;
    let mut unreadable_constants = 0usize;
    for (name, address) in &image.exports {
        let address = *address;
        if name.starts_with("UNIFFI_META_") {
            uniffi_exports += 1;
            let window = read_image(image, bytes, address, METADATA_WINDOW_BYTES);
            let decoded = metadata_buffer(window.as_deref());
            if decoded.failed {
                unreadable_metadata += 1;
            } else if decoded.kind.is_none() {
                unsupported_metadata += 1;
            }
            let owner = decoded
                .field("namespace")
                .or_else(|| decoded.field("name"))
                .map(str::to_string)
                .or_else(|| metadata_owner(name, &upper_namespaces, &upper_names));
            let draft = match owner.as_ref().and_then(|owner| drafts.get_mut(owner)) {
                Some(draft) => draft,
                None => {
                    unassigned_metadata += 1;
                    continue;
                }
            };
            let mut values: Vec<&str> = vec![name.as_str()];
            values.extend(decoded.field_values());
            budget.charge(&values)?;
            draft.metadata.push(metadata_json(name, &decoded));
            continue;
        }
        let namespace = match namespace_after(name, "uniffi_", &namespace_index)
            .or_else(|| namespace_after(name, "ffi_", &namespace_index))
        {
            Some(found) => found,
            None => continue,
        };
        let draft = match drafts.get_mut(&namespace) {
            Some(draft) => draft,
            None => continue,
        };
        uniffi_exports += 1;
        let ffi_prefix = format!("ffi_{namespace}_");
        if let Some(rest) = name.strip_prefix(&ffi_prefix) {
            if rest == "uniffi_contract_version" {
                draft.contract = constant_return(
                    read_image(image, bytes, address, BODY_WINDOW_BYTES).as_deref(),
                    &image.architecture,
                );
                if draft.contract.is_none() {
                    unreadable_constants += 1;
                }
            } else {
                draft.runtime += 1;
            }
            continue;
        }
        let tail_prefix = format!("uniffi_{namespace}_");
        let tail = match name.strip_prefix(&tail_prefix) {
            Some(tail) => tail,
            None => continue,
        };
        if let Some(checksum_tail) = tail.strip_prefix("checksum_") {
            if let Some((kind, rest)) = split_kind(checksum_tail, &CHECKSUM_KINDS) {
                let value = constant_return(
                    read_image(image, bytes, address, BODY_WINDOW_BYTES).as_deref(),
                    &image.architecture,
                );
                if value.is_none() {
                    unreadable_constants += 1;
                }
                draft.checksums.insert(format!("{kind}_{rest}"), value);
                continue;
            }
        }
        if let Some(callable_tail) = tail.strip_prefix("fn_") {
            if let Some((kind, rest)) = split_kind(callable_tail, &CALLABLE_KINDS) {
                draft.callables.push(Callable {
                    kind: kind.to_string(),
                    rest: rest.to_string(),
                    symbol: name.clone(),
                    address,
                });
                continue;
            }
        }
        budget.charge(&[name.as_str()])?;
        draft.unclassified.push(name.clone());
    }
    // Objects are named by their free and clone functions; a method or
    // constructor belongs to the longest object name its symbol starts with.
    let mut namespaces: Vec<(String, Json)> = Vec::new();
    let mut ambiguous_owners = 0usize;
    let mut unclassified_total = 0usize;
    for name in &ordered {
        let draft = match drafts.get(name) {
            Some(draft) => draft,
            None => continue,
        };
        let mut object_names: Vec<String> = Vec::new();
        for callable in &draft.callables {
            if (callable.kind == "free" || callable.kind == "clone")
                && !object_names.contains(&callable.rest)
            {
                object_names.push(callable.rest.clone());
            }
        }
        object_names.sort_by(|left, right| right.len().cmp(&left.len()));
        let object_index = PrefixIndex::new(object_names.iter().cloned());
        let mut objects: Vec<ObjectDraft> = object_names
            .iter()
            .map(|object| ObjectDraft {
                name: object.clone(),
                constructors: Vec::new(),
                methods: Vec::new(),
                free: false,
                clone: false,
            })
            .collect();
        let mut functions: Vec<Json> = Vec::new();
        let mut callbacks: Vec<Json> = Vec::new();
        let mut unclassified = draft.unclassified.clone();
        for callable in &draft.callables {
            budget.charge(&[callable.symbol.as_str(), callable.rest.as_str()])?;
            if callable.kind == "free" || callable.kind == "clone" {
                if let Some(object) = objects.iter_mut().find(|object| object.name == callable.rest)
                {
                    if callable.kind == "free" {
                        object.free = true;
                    } else {
                        object.clone = true;
                    }
                }
                continue;
            }
            if callable.kind == "init_callback_vtable" || callable.kind == "init_callback" {
                callbacks.push(obj(vec![
                    ("name", s(&callable.rest)),
                    ("symbol", s(&callable.symbol)),
                ]));
                continue;
            }
            let checksum = draft
                .checksums
                .get(&format!("{}_{}", callable.kind, callable.rest))
                .copied()
                .flatten();
            if callable.kind == "func" {
                functions.push(callable_json(&callable.rest, &callable.symbol, checksum));
                continue;
            }
            // Names alone cannot tell `a_b_c` apart as object `a` method `b_c`
            // or object `a_b` method `c`; the longest is chosen and counted.
            let owners = object_index.words_at(&callable.rest, 0, false, 2, &|_: &[char]| true);
            if owners.len() > 1 {
                ambiguous_owners += 1;
            }
            let owner = match owners.first() {
                Some(owner) => owner.clone(),
                None => {
                    unclassified.push(callable.symbol.clone());
                    continue;
                }
            };
            let member = callable
                .rest
                .get(owner.len() + 1..)
                .unwrap_or_default()
                .to_string();
            let item = callable_json(&member, &callable.symbol, checksum);
            if let Some(object) = objects.iter_mut().find(|object| object.name == owner) {
                if callable.kind == "method" {
                    object.methods.push(item);
                } else {
                    object.constructors.push(item);
                }
            }
        }
        budget.charge(&[name.as_str()])?;
        objects.sort_by(|left, right| left.name.cmp(&right.name));
        unclassified_total += unclassified.len();
        namespaces.push((
            name.clone(),
            obj(vec![
                ("name", s(name)),
                (
                    "contract_version",
                    match draft.contract {
                        Some(value) => Num(value.to_string()),
                        None => Null,
                    },
                ),
                ("metadata", Arr(draft.metadata.clone())),
                ("objects", Arr(objects.iter().map(object_json).collect())),
                ("functions", Arr(functions)),
                ("callback_interfaces", Arr(callbacks)),
                ("runtime_symbols", Num(draft.runtime.to_string())),
                (
                    "unclassified_symbols",
                    Arr(unclassified.iter().map(|value| s(value)).collect()),
                ),
            ]),
        ));
    }
    namespaces.sort_by(|left, right| left.0.cmp(&right.0));

    // Coverage starts complete and each condition below that hides part of
    // the library records an omission, which makes it partial.
    let mut limitations: Vec<String> = Vec::new();
    let mut status: &'static str = "complete";
    if namespaces.is_empty() {
        limitations.push(
            "No UniFFI scaffolding exports were found; the library may not use UniFFI or may hide its symbols."
                .to_string(),
        );
    }
    if unreadable_constants > 0 {
        limitations.push(format!(
            "{} contract version or checksum function(s) do not compile to a single constant return this reader decodes; their values are null.",
            unreadable_constants
        ));
        status = "partial";
    }
    if unassigned_metadata > 0 {
        limitations.push(format!(
            "{} UNIFFI_META symbol(s) name no namespace found in the exports and are not listed.",
            unassigned_metadata
        ));
        status = "partial";
    }
    if unclassified_total > 0 {
        limitations.push(format!(
            "{} namespace symbol(s) follow no known UniFFI scaffolding shape and are listed unclassified.",
            unclassified_total
        ));
        status = "partial";
    }
    if unsupported_metadata > 0 {
        limitations.push(
            "Metadata buffers other than NAMESPACE and UDL_FILE are listed by kind code; their fields are not decoded."
                .to_string(),
        );
    }
    if unreadable_metadata > 0 {
        limitations.push(format!(
            "{} UNIFFI_META buffer(s) could not be read or decoded where their symbols point.",
            unreadable_metadata
        ));
        status = "partial";
    }
    for reason in export_omissions {
        limitations.push(format!("The export table was read in part: {}", reason));
        status = "partial";
    }
    if ambiguous_owners > 0 {
        limitations.push(format!(
            "{} method(s) or constructor(s) start with more than one object name; each is listed under the longest, which the symbol names alone cannot confirm.",
            ambiguous_owners
        ));
        status = "partial";
    }
    Ok(Decoded {
        namespaces: namespaces.into_iter().map(|(_, json)| json).collect(),
        status,
        exports: image.exports.len(),
        uniffi_exports,
        limitations,
    })
}

// ------------------------------------------------------------------ entry

/// Read a PE or ELF library and return the uniffi library report as JSON.
/// Budgets come from the request: `max_file_bytes`, `max_entries` and
/// `max_text_bytes` clamp to their documented ranges.
pub(super) fn report(args: &Json) -> Result<String> {
    let path = args.get("path")?.text()?.to_string();
    let max_file_bytes = number_arg(
        args,
        "max_file_bytes",
        DEFAULT_MAX_FILE_BYTES,
        MIN_MAX_FILE_BYTES,
        MAX_FILE_BYTES,
    );
    let max_entries = number_arg(
        args,
        "max_entries",
        DEFAULT_MAX_ENTRIES,
        MIN_MAX_ENTRIES,
        MAX_ENTRIES,
    );
    let max_text_bytes = number_arg(
        args,
        "max_text_bytes",
        DEFAULT_MAX_TEXT_BYTES,
        MIN_MAX_TEXT_BYTES,
        MAX_TEXT_BYTES,
    );

    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("cannot read {path}: {error}"))?;
    let declared = metadata.len();
    if declared > max_file_bytes as u64 {
        return Err(format!(
            "{path} is {declared} bytes, over the {} byte limit",
            max_file_bytes
        ));
    }
    let bytes = std::fs::read(&path).map_err(|error| format!("cannot read {path}: {error}"))?;
    if bytes.len() > max_file_bytes {
        return Err(format!(
            "{path} is {} bytes, over the {} byte limit",
            bytes.len(),
            max_file_bytes
        ));
    }

    let image = parse_image(&bytes, max_entries)?;
    let decoded = decode_uniffi_library(&image, &bytes, max_text_bytes, &image.omissions)?;
    let digest = sha256_hex(&bytes);

    let artifact_fields: Vec<(&str, Json)> = vec![
        ("path", s(&path)),
        ("sha256", s(&digest)),
        ("bytes", Num(bytes.len().to_string())),
    ];
    let coverage_fields: Vec<(&str, Json)> = vec![
        ("status", s(decoded.status)),
        ("exports", Num(decoded.exports.to_string())),
        ("uniffi_exports", Num(decoded.uniffi_exports.to_string())),
    ];
    let limitations = Arr(decoded.limitations.iter().map(|line| s(line)).collect());
    let fields: Vec<(&str, Json)> = vec![
        ("artifact", obj(artifact_fields)),
        ("format", s(image.format)),
        ("architecture", s(&image.architecture)),
        ("namespaces", Arr(decoded.namespaces)),
        ("coverage", obj(coverage_fields)),
        ("limitations", limitations),
    ];
    Ok(obj(fields).string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    fn hex_bytes(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        digits
            .chunks(2)
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).expect("hex") as u8;
                let low = (pair[1] as char).to_digit(16).expect("hex") as u8;
                (high << 4) | low
            })
            .collect()
    }

    #[test]
    fn constant_return_reads_real_return_bodies_and_skips_cet_prefix() {
        let body = hex_bytes("b8 18 00 00 00 c3");
        assert_eq!(constant_return(Some(&body), "x86_64"), Some(24));
        let cet = hex_bytes("f3 0f 1e fa b8 19 00 00 00 c3");
        assert_eq!(constant_return(Some(&cet), "amd64"), Some(25));
        let short = hex_bytes("66 b8 2a 00 c3");
        assert_eq!(constant_return(Some(&short), "x86"), Some(42));
        // arm64: movz w0, #26 ; ret
        let arm = hex_bytes("40 03 80 52 c0 03 5f d6");
        assert_eq!(constant_return(Some(&arm), "aarch64"), Some(26));
    }

    #[test]
    fn constant_return_refuses_computed_and_truncated_bodies() {
        // mov eax, 24 ; add eax, 1 ; ret — a real computation, not a constant.
        let computed = hex_bytes("b8 18 00 00 00 83 c0 01 c3");
        assert_eq!(constant_return(Some(&computed), "x86_64"), None);
        assert_eq!(constant_return(Some(&[0xb8, 0x18]), "x86_64"), None);
        assert_eq!(constant_return(None, "x86_64"), None);
        // 26 is the constant; the second word is not `ret`.
        let arm_not_ret = hex_bytes("40 03 80 52 00 00 00 00");
        assert_eq!(constant_return(Some(&arm_not_ret), "arm64"), None);
    }

    #[test]
    fn metadata_buffer_decodes_namespace_record_and_reports_truncation() {
        // code 6 = namespace { crate_name, name }
        let record = b"\x06\x04demo\x07mycrate";
        let decoded = metadata_buffer(Some(record));
        assert!(!decoded.failed);
        assert_eq!(decoded.kind_code, Some(6));
        assert_eq!(decoded.kind, Some("namespace"));
        assert_eq!(decoded.field("crate_name"), Some("demo"));
        assert_eq!(decoded.field("name"), Some("mycrate"));
        assert_eq!(
            decoded.field_values().collect::<Vec<_>>(),
            ["demo", "mycrate"]
        );

        let truncated = metadata_buffer(Some(b"\x06\x04demo\x09my"));
        assert!(truncated.failed);
        assert_eq!(truncated.kind_code, Some(6));
        assert_eq!(truncated.field("crate_name"), None);

        let unknown = metadata_buffer(Some(b"\x63\x01a"));
        assert!(!unknown.failed);
        assert_eq!(unknown.kind_code, Some(99));
        assert_eq!(unknown.kind, None);

        let empty = metadata_buffer(Some(b""));
        assert!(empty.failed);
        assert_eq!(empty.kind_code, None);
    }

    #[test]
    fn split_kind_prefers_the_longest_spelling_and_needs_a_remainder() {
        assert_eq!(
            split_kind("init_callback_vtable_x", &CALLABLE_KINDS),
            Some(("init_callback_vtable", "x"))
        );
        assert_eq!(
            split_kind("init_callback_x", &CALLABLE_KINDS),
            Some(("init_callback", "x"))
        );
        assert_eq!(
            split_kind("checksum_func_x", &CHECKSUM_KINDS),
            None,
            "checksum_ is not a callable kind"
        );
        assert_eq!(split_kind("func_", &CALLABLE_KINDS), None);
        assert_eq!(split_kind("funcname", &CALLABLE_KINDS), None);
    }

    /// Named mutation-proof witness for D1: change the `0xc3` return-byte test
    /// in `constant_return` (to `0xc2`, or to a test that always passes) and
    /// this test fails.
    #[test]
    fn witness_constant_return_needs_the_ret_byte_and_reads_the_constant() {
        let real = hex_bytes("b8 18 00 00 00 c3");
        assert_eq!(constant_return(Some(&real), "x86_64"), Some(24));
        let moved = hex_bytes("b8 18 00 00 00 c2");
        assert_eq!(constant_return(Some(&moved), "x86_64"), None);
        let trailing = hex_bytes("b8 18 00 00 00 c3 90 90 90");
        assert_eq!(constant_return(Some(&trailing), "x86_64"), Some(24));
    }

    #[test]
    fn sha256_hex_matches_the_published_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }

    #[test]
    fn scaffolding_and_contract_namespaces_strip_their_own_affixes() {
        assert_eq!(scaffolding_namespace("uniffi_demo_fn_func_add"), Some("demo"));
        assert_eq!(scaffolding_namespace("uniffi_demo_checksum_func_add"), Some("demo"));
        assert_eq!(scaffolding_namespace("uniffi_demo_ns_fn_method_thing_x"), Some("demo_ns"));
        assert_eq!(scaffolding_namespace("uniffi_demo_fn_"), Some("demo"));
        assert_eq!(scaffolding_namespace("uniffi__fn_x"), None);
        assert_eq!(scaffolding_namespace("ffi_demo_uniffi_contract_version"), None);
        assert_eq!(scaffolding_namespace("uniffi_demo_plain"), None);

        assert_eq!(contract_namespace("ffi_demo_uniffi_contract_version"), Some("demo"));
        assert_eq!(contract_namespace("ffi_demo_ns_uniffi_contract_version"), Some("demo_ns"));
        assert_eq!(contract_namespace("ffi__uniffi_contract_version"), None);
        assert_eq!(contract_namespace("uniffi_demo_plain"), None);
    }

    #[test]
    fn number_arg_clamps_and_falls_back_on_unusable_requests() {
        let args = parse(r#"{"max_entries":"7.9","max_text_bytes":0,"max_file_bytes":-4,"x":"nan"}"#)
            .expect("json");
        assert_eq!(number_arg(&args, "max_entries", 99, 1, 10), 7);
        assert_eq!(number_arg(&args, "max_text_bytes", 99, 1, 10), 1);
        assert_eq!(number_arg(&args, "max_file_bytes", 99, 1, 10), 1);
        assert_eq!(number_arg(&args, "missing", 99, 1, 10), 99);
        assert_eq!(number_arg(&args, "x", 99, 1, 10), 99);
        let high = parse(r#"{"max_entries":5000}"#).expect("json");
        assert_eq!(number_arg(&high, "max_entries", 99, 1, 10), 10);
    }
}
