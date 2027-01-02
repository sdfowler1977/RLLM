//! Apple Image4 container inspection and payload decoding — the first unit of
//! the Apple firmware cluster (IMG4/IM4P).
//!
//! Novel Rust; the reference design is the zword img4 modules (Apache-2.0,
//! bloat/research/zword) and no code is copied from it. An IMG4 or IM4P is a
//! DER SEQUENCE. The IMG4 form wraps an IM4P plus an optional IM4M manifest
//! and IM4R receipt; the IM4P holds an IA5 type, an IA5 description, the
//! payload OCTET STRING and, optionally, a keybag, compression metadata and
//! PAYP payload properties. The DER walk is bounded: high-tag-number tags,
//! long-form lengths of one to eight bytes, minimal length encodings, and
//! every element clamped to its containing range.
//!
//! A keybag makes the payload AES-CBC ciphertext. Each keybag entry carries
//! an IV and key wrapped by the device GID key, so neither is usable
//! directly; the wrapped values are reported as observed bytes and keys are
//! never searched for or recovered. Supplying an unwrapped IV and key
//! decrypts the payload, which is accepted only when the plaintext is a
//! recognized format (complzss, LZFSE, Mach-O, iBoot-family banner, SEP
//! firmware, DeviceTree, trust cache). A wrong key therefore yields an
//! explicit failed state instead of bytes that would be analysed as code. In
//! CBC only the first block depends on the IV, and every recognized kind
//! except the iBoot-family banner and the SEP markers checks magic bytes
//! inside block 0, so those two leave the IV unverified and say so.
//!
//! A plaintext complzss payload is expanded with an Okumura-style LZSS
//! decoder over the 384-byte Apple header and its Adler-32 field verified.
//! The trailing partial block of an encrypted payload (payload length not a
//! multiple of 16) is stored unencrypted and reported, never decrypted.

use super::*;
use std::io::Read;

/// Largest container read into memory for inspection or decryption.
const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXPANDED_DEFAULT: u64 = 512 * 1024 * 1024;
const MAX_COMPONENTS: usize = 64;
const MAX_DESCRIPTION_BYTES: u64 = 256;
const MAX_KEYBAGS: usize = 8;
const MAX_KEY_BYTES: usize = 32;
const LZSS_HEADER_LENGTH: u64 = 384;
const MAX_EXPANDED_LENGTH: u64 = 1024 * 1024 * 1024;
const WINDOW_LENGTH: usize = 4096;
const WINDOW_MASK: usize = WINDOW_LENGTH - 1;
const INITIAL_WINDOW_POSITION: usize = WINDOW_LENGTH - 18;
const SEP_MARKER_WINDOW: usize = 64 * 1024;
const MAX_PROPERTIES_PER_NODE: u32 = 4096;
const MAX_CHILDREN_PER_NODE: u32 = 65_536;

const KNOWN_FAMILIES: [&str; 9] = [
    "iBoot",
    "iBSS",
    "iBEC",
    "LLB",
    "SecureROM",
    "AVPBooter",
    "iBootStage1",
    "iBootStage2",
    "iBootData",
];

const ENCRYPTED_NOTE: &str = "The payload is AES-CBC ciphertext. Keybag IV and key are \
     wrapped by the device GID key and cannot be used directly. Supply an unwrapped \
     IV+key to decrypt; keys are never searched for or recovered.";
const PLAINTEXT_NOTE: &str = "No keybag: the payload bytes are stored in plaintext.";
const UNRECOGNIZED_DETAIL: &str = "The decrypted bytes match no known payload format \
     (complzss, LZFSE, Mach-O, iBoot/SecureROM banner, SEP firmware, DeviceTree, trust \
     cache). The IV or key is most likely wrong; nothing was published.";
const IV_UNVERIFIED_WARNING: &str = "first_block_unverified: the recognized banner or \
     marker lies past the first 16 bytes, so a wrong IV with the right key would corrupt \
     bytes 0..16 (the reset vector) without detection";

const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

// ---------------------------------------------------------------------------
// Bounded DER TLV walk.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Tlv {
    tag: u8,
    offset: u64,
    data: u64,
    end: u64,
}

impl Tlv {
    fn length(&self) -> u64 {
        self.end - self.data
    }
}

fn read_header_byte(bytes: &[u8], position: &mut u64, end: u64) -> Result<u8> {
    if *position >= end {
        return Err("truncated Image4 DER header".into());
    }
    let byte = bytes[*position as usize];
    *position += 1;
    Ok(byte)
}

fn read_tlv(bytes: &[u8], offset: u64, parent_end: u64) -> Result<Tlv> {
    let mut position = offset;
    let tag = read_header_byte(bytes, &mut position, parent_end)?;
    if tag & 0x1f == 0x1f {
        let first = read_header_byte(bytes, &mut position, parent_end)?;
        if first & 0x7f == 0 || first < 31 {
            return Err("invalid Image4 DER tag".into());
        }
        let mut byte = first;
        // Seven base-128 groups comfortably hold the private Image4 fourcc tags.
        for _ in 0..6 {
            if byte & 0x80 == 0 {
                break;
            }
            byte = read_header_byte(bytes, &mut position, parent_end)?;
        }
        if byte & 0x80 != 0 {
            return Err("Image4 DER tag exceeds inspection limit".into());
        }
    }
    let lead = read_header_byte(bytes, &mut position, parent_end)?;
    let length = if lead < 0x80 {
        u64::from(lead)
    } else {
        let count = lead & 0x7f;
        if !(1..=8).contains(&count) {
            return Err("invalid Image4 DER length width".into());
        }
        let first = read_header_byte(bytes, &mut position, parent_end)?;
        if first == 0 {
            return Err("nonminimal Image4 DER length".into());
        }
        let mut length = u64::from(first);
        for _ in 1..count {
            length = (length << 8) | u64::from(read_header_byte(bytes, &mut position, parent_end)?);
        }
        if length < 128 {
            return Err("nonminimal Image4 DER length".into());
        }
        length
    };
    let end = position
        .checked_add(length)
        .ok_or_else(|| "Image4 DER length overflows".to_string())?;
    if end > parent_end {
        return Err("Image4 DER element exceeds containing range".into());
    }
    Ok(Tlv {
        tag,
        offset,
        data: position,
        end,
    })
}

fn read_at(bytes: &[u8], offset: u64, output: &mut [u8]) -> Result<()> {
    let start = offset as usize;
    let end = start
        .checked_add(output.len())
        .ok_or_else(|| "Image4 read overflows".to_string())?;
    if end > bytes.len() {
        return Err("truncated Image4 DER element".into());
    }
    output.copy_from_slice(&bytes[start..end]);
    Ok(())
}

fn sequence_marker(bytes: &[u8], root: &Tlv) -> Result<Option<[u8; 4]>> {
    if root.tag != 0x30 || root.length() < 6 {
        return Ok(None);
    }
    let inner = read_tlv(bytes, root.data, root.end)?;
    if inner.tag != 0x16 || inner.length() != 4 {
        return Ok(None);
    }
    let mut magic = [0; 4];
    read_at(bytes, inner.data, &mut magic)?;
    Ok(Some(magic))
}

fn wrapper_kind(bytes: &[u8], root: &Tlv) -> Result<Option<&'static str>> {
    Ok(match sequence_marker(bytes, root)? {
        Some(marker) if marker == *b"IMG4" => Some("img4"),
        Some(marker) if marker == *b"IM4P" => Some("im4p"),
        _ => None,
    })
}

fn wrapped_marker(bytes: &[u8], wrapper: &Tlv, expected: &[u8; 4]) -> Result<bool> {
    let inner = read_tlv(bytes, wrapper.data, wrapper.end)?;
    Ok(inner.end == wrapper.end && sequence_marker(bytes, &inner)?.as_ref() == Some(expected))
}

fn read_ia5(bytes: &[u8], node: &Tlv) -> Result<String> {
    let mut out = vec![0; node.length() as usize];
    read_at(bytes, node.data, &mut out)?;
    if !out.is_ascii() {
        return Err("invalid IM4P IA5 string".into());
    }
    Ok(String::from_utf8(out).unwrap_or_default())
}

fn read_unsigned(bytes: &[u8], node: &Tlv) -> Result<Option<u64>> {
    if !(1..=9).contains(&node.length()) {
        return Ok(None);
    }
    let mut out = [0; 9];
    let out = &mut out[..node.length() as usize];
    read_at(bytes, node.data, out)?;
    if out[0] & 0x80 != 0 || (out.len() > 1 && out[0] == 0 && out[1] & 0x80 == 0) {
        return Ok(None);
    }
    let mut value = 0u64;
    for &byte in out.iter() {
        let Some(next) =
            value.checked_mul(256).and_then(|value| value.checked_add(u64::from(byte)))
        else {
            return Ok(None);
        };
        value = next;
    }
    Ok(Some(value))
}

fn has_keybag_entry(bytes: &[u8], octets: &Tlv) -> Result<bool> {
    let sequence = read_tlv(bytes, octets.data, octets.end)?;
    if sequence.tag != 0x30 || sequence.end != octets.end || sequence.length() == 0 {
        return Ok(false);
    }
    let entry = read_tlv(bytes, sequence.data, sequence.end)?;
    if entry.tag != 0x30 || entry.length() == 0 {
        return Ok(false);
    }
    let identifier = read_tlv(bytes, entry.data, entry.end)?;
    if identifier.tag != 0x02 || identifier.length() == 0 || identifier.end == entry.end {
        return Ok(false);
    }
    let iv = read_tlv(bytes, identifier.end, entry.end)?;
    if iv.tag != 0x04 || iv.length() != 16 || iv.end == entry.end {
        return Ok(false);
    }
    let key = read_tlv(bytes, iv.end, entry.end)?;
    Ok(key.tag == 0x04
        && matches!(key.length(), 16 | 24 | 32)
        && key.end == entry.end)
}

fn read_compression_metadata(bytes: &[u8], parent: &Tlv) -> Result<Option<(u64, u64)>> {
    if parent.length() == 0 {
        return Ok(None);
    }
    let version = read_tlv(bytes, parent.data, parent.end)?;
    if version.tag != 0x02 || version.end == parent.end {
        return Ok(None);
    }
    let size = read_tlv(bytes, version.end, parent.end)?;
    if size.tag != 0x02 || size.end != parent.end {
        return Ok(None);
    }
    Ok(
        read_unsigned(bytes, &version)?
            .zip(read_unsigned(bytes, &size)?),
    )
}

fn is_payload_properties(bytes: &[u8], wrapper: &Tlv) -> Result<bool> {
    if wrapper.length() == 0 {
        return Ok(false);
    }
    let sequence = read_tlv(bytes, wrapper.data, wrapper.end)?;
    if sequence.end != wrapper.end || sequence_marker(bytes, &sequence)? != Some(*b"PAYP") {
        return Ok(false);
    }
    let marker = read_tlv(bytes, sequence.data, sequence.end)?;
    if marker.end == sequence.end {
        return Ok(false);
    }
    // Keep the property values opaque. Only the container and its span are observed.
    let properties = read_tlv(bytes, marker.end, sequence.end)?;
    Ok(properties.tag == 0x31 && properties.end == sequence.end)
}

// ---------------------------------------------------------------------------
// Container inspection.
// ---------------------------------------------------------------------------

struct ComponentRecord {
    kind: &'static str,
    offset: u64,
    length: u64,
}

struct ComponentScan {
    records: Vec<ComponentRecord>,
    scanned: usize,
    truncated: bool,
    partial: bool,
}

impl ComponentScan {
    fn new(partial: bool) -> Self {
        Self {
            records: Vec::new(),
            scanned: 0,
            truncated: false,
            partial,
        }
    }

    fn can_scan(&mut self) -> bool {
        if self.scanned < MAX_COMPONENTS {
            return true;
        }
        self.partial = true;
        self.truncated = true;
        false
    }

    fn push(&mut self, kind: &'static str, node: &Tlv) {
        self.scanned += 1;
        if kind == "unknown" {
            self.partial = true;
        }
        if self.records.len() == MAX_COMPONENTS {
            self.truncated = true;
            return;
        }
        self.records.push(ComponentRecord {
            kind,
            offset: node.offset,
            length: node.length(),
        });
    }
}

struct PayloadInfo {
    component_type: String,
    description: Option<String>,
    offset: u64,
    length: u64,
    keybag_present: bool,
    compression_signature: Option<&'static str>,
    declared_compression_version: Option<u64>,
    declared_uncompressed_length: Option<u64>,
    payload_properties: bool,
}

struct Inspection {
    kind: &'static str,
    root_offset: u64,
    root_end: u64,
    trailing_bytes: u64,
    payload: PayloadInfo,
    components: Vec<ComponentRecord>,
    components_truncated: bool,
    metadata_partial: bool,
}

fn inspect_container(bytes: &[u8]) -> Result<Inspection> {
    let end = bytes.len() as u64;
    let root = read_tlv(bytes, 0, end)?;
    let kind = wrapper_kind(bytes, &root)?
        .ok_or_else(|| "the file does not start with an IMG4 or IM4P DER marker".to_string())?;
    let mut scan = ComponentScan::new(root.end != end);
    let payload_node = if kind == "img4" {
        let magic = read_tlv(bytes, root.data, root.end)?;
        let inner = read_tlv(bytes, magic.end, root.end)?;
        if wrapper_kind(bytes, &inner)? != Some("im4p") {
            return Err("the IMG4 is missing its IM4P payload wrapper".into());
        }
        scan.push("im4p", &inner);
        inner
    } else {
        root
    };
    let payload = read_payload(bytes, &payload_node, &mut scan)?;
    if kind == "img4" {
        let mut offset = payload_node.end;
        while offset < root.end && scan.can_scan() {
            let node = read_tlv(bytes, offset, root.end)?;
            let name = if node.tag == 0xa0 && wrapped_marker(bytes, &node, b"IM4M")? {
                "im4m"
            } else if node.tag == 0xa1 && wrapped_marker(bytes, &node, b"IM4R")? {
                "im4r"
            } else {
                "unknown"
            };
            scan.push(name, &node);
            offset = node.end;
        }
    }
    Ok(Inspection {
        kind,
        root_offset: root.offset,
        root_end: root.end,
        trailing_bytes: end - root.end,
        payload,
        components: scan.records,
        components_truncated: scan.truncated,
        metadata_partial: scan.partial,
    })
}

fn read_payload(bytes: &[u8], parent: &Tlv, scan: &mut ComponentScan) -> Result<PayloadInfo> {
    let magic = read_tlv(bytes, parent.data, parent.end)?;
    let type_node = read_tlv(bytes, magic.end, parent.end)?;
    if type_node.tag != 0x16 || type_node.length() != 4 {
        return Err("invalid IM4P type".into());
    }
    let component_type = read_ia5(bytes, &type_node)?;
    let description_node = read_tlv(bytes, type_node.end, parent.end)?;
    if description_node.tag != 0x16 {
        return Err("invalid IM4P description tag".into());
    }
    let description = if description_node.length() <= MAX_DESCRIPTION_BYTES {
        Some(read_ia5(bytes, &description_node)?)
    } else {
        scan.partial = true;
        None
    };
    let octets = read_tlv(bytes, description_node.end, parent.end)?;
    if octets.tag != 0x04 {
        return Err("invalid IM4P payload tag".into());
    }
    let mut prefix = [0; 8];
    let prefix = &mut prefix[..octets.length().min(8) as usize];
    read_at(bytes, octets.data, prefix)?;
    let compression_signature = if prefix.starts_with(b"complzss") {
        Some("complzss")
    } else if [b"bvx1", b"bvx2", b"bvx-", b"bvxn"]
        .iter()
        .any(|magic| prefix.starts_with(*magic))
    {
        Some("lzfse")
    } else {
        None
    };
    let mut payload = PayloadInfo {
        component_type,
        description,
        offset: octets.data,
        length: octets.length(),
        keybag_present: false,
        compression_signature,
        declared_compression_version: None,
        declared_uncompressed_length: None,
        payload_properties: false,
    };
    let mut offset = octets.end;
    while offset < parent.end && scan.can_scan() {
        let node = read_tlv(bytes, offset, parent.end)?;
        if node.tag == 0x04
            && offset == octets.end
            && node.length() != 0
            && has_keybag_entry(bytes, &node)?
        {
            payload.keybag_present = true;
            scan.push("keybag", &node);
        } else if node.tag == 0x30 && payload.declared_compression_version.is_none() {
            match read_compression_metadata(bytes, &node)? {
                Some((version, size)) => {
                    payload.declared_compression_version = Some(version);
                    payload.declared_uncompressed_length = Some(size);
                    scan.push("compression_metadata", &node);
                }
                None => scan.push("unknown", &node),
            }
        } else if node.tag == 0xa0 && node.end == parent.end && is_payload_properties(bytes, &node)?
        {
            payload.payload_properties = true;
            scan.push("payload_properties", &node);
        } else {
            scan.push("unknown", &node);
        }
        offset = node.end;
    }
    Ok(payload)
}

struct KeybagEntry {
    index: usize,
    kind: u64,
    wrapped_iv: String,
    wrapped_key: String,
    key_bits: u32,
}

/// Parse a keybag component (the whole OCTET STRING TLV) into its entries.
/// Any layout the reader does not recognize yields an empty list, which the
/// encryption state then reports as `unknown`.
fn parse_keybags(field: &[u8]) -> Vec<KeybagEntry> {
    let octets = match read_tlv(field, 0, field.len() as u64) {
        Ok(node) => node,
        Err(_) => return Vec::new(),
    };
    if octets.tag != 0x04 {
        return Vec::new();
    }
    let sequence = match read_tlv(field, octets.data, octets.end) {
        Ok(node) => node,
        Err(_) => return Vec::new(),
    };
    if sequence.tag != 0x30 || sequence.length() == 0 {
        return Vec::new();
    }
    let mut keybags = Vec::new();
    let mut position = sequence.data;
    while position < sequence.end {
        if keybags.len() >= MAX_KEYBAGS {
            return Vec::new();
        }
        let entry = match read_tlv(field, position, sequence.end) {
            Ok(node) => node,
            Err(_) => return Vec::new(),
        };
        if entry.tag != 0x30 || entry.length() == 0 {
            return Vec::new();
        }
        let mut cursor = entry.data;
        let kind = match read_tlv(field, cursor, entry.end) {
            Ok(node) => node,
            Err(_) => return Vec::new(),
        };
        cursor = kind.end;
        let iv = match read_tlv(field, cursor, entry.end) {
            Ok(node) => node,
            Err(_) => return Vec::new(),
        };
        cursor = iv.end;
        let key = match read_tlv(field, cursor, entry.end) {
            Ok(node) => node,
            Err(_) => return Vec::new(),
        };
        if kind.tag != 0x02 || kind.length() == 0 {
            return Vec::new();
        }
        let Some(kind_value) = read_unsigned(field, &kind).unwrap_or(None) else {
            return Vec::new();
        };
        if iv.tag != 0x04 || iv.length() != 16 || key.tag != 0x04 || !matches!(key.length(), 16 | 24 | 32) {
            return Vec::new();
        }
        let mut iv_bytes = vec![0; iv.length() as usize];
        if read_at(field, iv.data, &mut iv_bytes).is_err() {
            return Vec::new();
        }
        let mut key_bytes = vec![0; key.length() as usize];
        if read_at(field, key.data, &mut key_bytes).is_err() {
            return Vec::new();
        }
        keybags.push(KeybagEntry {
            index: keybags.len(),
            kind: kind_value,
            wrapped_iv: hex_encode(&iv_bytes),
            wrapped_key: hex_encode(&key_bytes),
            key_bits: key.length() as u32 * 8,
        });
        position = entry.end;
    }
    keybags
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Plaintext recognition (the decryption acceptance gate).
// ---------------------------------------------------------------------------

fn c_string(bytes: &[u8], offset: usize, limit: usize) -> Option<String> {
    let window = bytes.get(offset..bytes.len().min(offset + limit))?;
    let end = window.iter().position(|&byte| byte == 0)?;
    let text = &window[..end];
    if text.is_empty() || !text.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return None;
    }
    Some(String::from_utf8_lossy(text).into_owned())
}

struct BannerInfo {
    family: String,
    family_known: bool,
    target: Option<String>,
    banner: String,
    banner_offset: u64,
    build_style: Option<String>,
    build_tag: Option<String>,
}

fn banner_at(bytes: &[u8], offset: usize) -> Option<BannerInfo> {
    let banner = c_string(bytes, offset, 0x40)?;
    let (family, rest) = banner.split_once(" for ")?;
    if family.is_empty() || family.contains(' ') || !banner.contains("Apple") {
        return None;
    }
    let target = rest
        .split(|character| character == ',' || character == ' ')
        .next()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);
    Some(BannerInfo {
        family_known: KNOWN_FAMILIES.contains(&family),
        family: family.to_owned(),
        target,
        banner,
        banner_offset: offset as u64,
        build_style: c_string(bytes, offset + 0x40, 0x40),
        build_tag: c_string(bytes, offset + 0x80, 0x80),
    })
}

fn identify_banner(bytes: &[u8]) -> Option<BannerInfo> {
    // Current iBoot-family images moved the banner block by 0x80; style and
    // tag follow the banner at +0x40 and +0x80 in both layouts.
    [0x200usize, 0x280]
        .iter()
        .find_map(|&offset| banner_at(bytes, offset))
}

fn looks_like_sep_firmware(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(SEP_MARKER_WINDOW)];
    window
        .windows(b"Built by legion2".len())
        .any(|found| found == b"Built by legion2")
        || window
            .windows(b"AppleSEPROM".len())
            .any(|found| found == b"AppleSEPROM")
}

fn u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

struct DtProperty {
    name: String,
    value_offset: usize,
    length: u32,
}

/// Read the root node of a header-less DeviceTree struct block (the IM4P
/// payload form). Returns the property and child counts and the properties.
fn read_root_node(bytes: &[u8]) -> Option<(u32, u32, Vec<DtProperty>)> {
    let property_count = u32_le(bytes, 0)?;
    let child_count = u32_le(bytes, 4)?;
    if property_count > MAX_PROPERTIES_PER_NODE || child_count > MAX_CHILDREN_PER_NODE {
        return None;
    }
    let mut position = 8usize;
    let mut properties = Vec::with_capacity(property_count as usize);
    for _ in 0..property_count {
        let name_window = bytes.get(position..position + 32)?;
        let end = name_window.iter().position(|&byte| byte == 0).unwrap_or(32);
        if end == 0 || !name_window[..end].iter().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let raw_length = u32_le(bytes, position + 32)?;
        let length = raw_length & 0x7fff_ffff;
        let value_offset = position + 36;
        let padded = ((length as usize) + 3) / 4 * 4;
        if value_offset.checked_add(padded)? > bytes.len() {
            return None;
        }
        properties.push(DtProperty {
            name: String::from_utf8_lossy(&name_window[..end]).into_owned(),
            value_offset,
            length,
        });
        position = value_offset + padded;
    }
    Some((property_count, child_count, properties))
}

fn property_is_single_string(bytes: &[u8], property: &DtProperty) -> bool {
    let end = property.value_offset + property.length as usize;
    let Some(value) = bytes.get(property.value_offset..end) else {
        return false;
    };
    let trimmed = value.strip_suffix(&[0]).unwrap_or(value);
    if trimmed.is_empty()
        || !trimmed
            .iter()
            .all(|&byte| byte == 0 || (0x20..0x7f).contains(&byte))
        || trimmed.windows(2).any(|pair| pair == [0, 0])
        || trimmed[0] == 0
    {
        return false;
    }
    trimmed.split(|&byte| byte == 0).count() == 1
}

fn looks_like_devicetree(bytes: &[u8]) -> bool {
    let Some((property_count, child_count, properties)) = read_root_node(bytes) else {
        return false;
    };
    property_count >= 1
        && child_count >= 1
        && properties
            .iter()
            .any(|property| {
                property.name == "name" && property_is_single_string(bytes, property)
            })
}

fn looks_like_trustcache(bytes: &[u8]) -> bool {
    if bytes.len() < 24 {
        return false;
    }
    let Some(version) = u32_le(bytes, 0) else {
        return false;
    };
    let Some(count) = u32_le(bytes, 20) else {
        return false;
    };
    let entry_size = match version {
        0 => 20,
        1 => 22,
        2 => 24,
        _ => return false,
    };
    let expected = (count as u64)
        .checked_mul(entry_size as u64)
        .and_then(|size| size.checked_add(24));
    expected == Some(bytes.len() as u64) && count != 0
}

fn recognize_plaintext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"complzss") {
        return Some("complzss");
    }
    if [b"bvx1", b"bvx2", b"bvx-", b"bvxn"]
        .iter()
        .any(|magic| bytes.starts_with(*magic))
    {
        return Some("lzfse");
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce"
        )
    {
        return Some("macho");
    }
    if identify_banner(bytes).is_some() {
        return Some("iboot_family");
    }
    if looks_like_sep_firmware(bytes) {
        return Some("sep_firmware");
    }
    if looks_like_devicetree(bytes) {
        return Some("devicetree");
    }
    if looks_like_trustcache(bytes) {
        return Some("trust_cache");
    }
    None
}

// ---------------------------------------------------------------------------
// AES (FIPS-197) block cipher and CBC mode, in safe Rust.
// ---------------------------------------------------------------------------

const fn gf_mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

const fn gf_inverse(value: u8) -> u8 {
    // value^254 is the multiplicative inverse in GF(2^8); 0 maps to 0.
    if value == 0 {
        return 0;
    }
    let mut result = 1_u8;
    let mut base = value;
    let mut exponent = 254_u32;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

const fn build_sbox() -> [u8; 256] {
    let mut table = [0_u8; 256];
    let mut index = 0;
    while index < 256 {
        let b = gf_inverse(index as u8);
        table[index] = b
            ^ b.rotate_left(1)
            ^ b.rotate_left(2)
            ^ b.rotate_left(3)
            ^ b.rotate_left(4)
            ^ 0x63;
        index += 1;
    }
    table
}

const fn build_inverse_sbox(sbox: &[u8; 256]) -> [u8; 256] {
    let mut table = [0_u8; 256];
    let mut index = 0;
    while index < 256 {
        table[sbox[index] as usize] = index as u8;
        index += 1;
    }
    table
}

const AES_SBOX: [u8; 256] = build_sbox();
const AES_INV_SBOX: [u8; 256] = build_inverse_sbox(&AES_SBOX);

struct Aes {
    rounds: usize,
    round_keys: [[u8; 16]; 15],
}

impl Aes {
    /// Expand a 16-, 24- or 32-byte key.
    fn new(key: &[u8]) -> Option<Self> {
        let words = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = words + 6;
        let total = 4 * (rounds + 1);
        let mut schedule = [[0_u8; 4]; 60];
        for (index, chunk) in key.chunks(4).enumerate() {
            schedule[index].copy_from_slice(chunk);
        }
        let mut rcon = 1_u8;
        for index in words..total {
            let mut word = schedule[index - 1];
            if index % words == 0 {
                word.rotate_left(1);
                for byte in &mut word {
                    *byte = AES_SBOX[*byte as usize];
                }
                word[0] ^= rcon;
                rcon = gf_mul(rcon, 2);
            } else if words > 6 && index % words == 4 {
                for byte in &mut word {
                    *byte = AES_SBOX[*byte as usize];
                }
            }
            for (byte, previous) in word.iter_mut().zip(schedule[index - words]) {
                *byte ^= previous;
            }
            schedule[index] = word;
        }
        let mut round_keys = [[0_u8; 16]; 15];
        for (round, round_key) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            for column in 0..4 {
                round_key[4 * column..4 * column + 4]
                    .copy_from_slice(&schedule[4 * round + column]);
            }
        }
        Some(Self { rounds, round_keys })
    }

    fn key_bits(&self) -> u32 {
        ((self.rounds - 6) * 32) as u32
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0]);
        for round in 1..=self.rounds {
            for byte in block.iter_mut() {
                *byte = AES_SBOX[*byte as usize];
            }
            shift_rows(block);
            if round != self.rounds {
                mix_columns(block);
            }
            add_round_key(block, &self.round_keys[round]);
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[self.rounds]);
        for round in (0..self.rounds).rev() {
            inverse_shift_rows(block);
            for byte in block.iter_mut() {
                *byte = AES_INV_SBOX[*byte as usize];
            }
            add_round_key(block, &self.round_keys[round]);
            if round != 0 {
                inverse_mix_columns(block);
            }
        }
    }

    /// Decrypt whole 16-byte blocks in CBC mode in place. A trailing partial
    /// block is left unchanged: Image4 encrypts only whole blocks.
    fn cbc_decrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut previous = *iv;
        for chunk in data.chunks_exact_mut(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            let ciphertext = block;
            self.decrypt_block(&mut block);
            let mut forward = block;
            self.encrypt_block(&mut forward);
            if forward != ciphertext {
                // The forward cipher does not invert this block. Restore
                // the ciphertext before the CBC xor so the failed
                // plaintext is not published.
                block = ciphertext;
            }
            add_round_key(&mut block, &previous);
            chunk.copy_from_slice(&block);
            previous = ciphertext;
        }
    }
}

fn add_round_key(block: &mut [u8; 16], key: &[u8; 16]) {
    for (byte, key) in block.iter_mut().zip(key) {
        *byte ^= key;
    }
}

fn shift_rows(block: &mut [u8; 16]) {
    let old = *block;
    for row in 0..4 {
        for column in 0..4 {
            block[row + 4 * column] = old[row + 4 * ((column + row) % 4)];
        }
    }
}

fn inverse_shift_rows(block: &mut [u8; 16]) {
    let old = *block;
    for row in 0..4 {
        for column in 0..4 {
            block[row + 4 * ((column + row) % 4)] = old[row + 4 * column];
        }
    }
}

fn mix_columns(block: &mut [u8; 16]) {
    for column in block.chunks_exact_mut(4) {
        let [a, b, c, d] = [column[0], column[1], column[2], column[3]];
        column[0] = gf_mul(a, 2) ^ gf_mul(b, 3) ^ c ^ d;
        column[1] = a ^ gf_mul(b, 2) ^ gf_mul(c, 3) ^ d;
        column[2] = a ^ b ^ gf_mul(c, 2) ^ gf_mul(d, 3);
        column[3] = gf_mul(a, 3) ^ b ^ c ^ gf_mul(d, 2);
    }
}

fn inverse_mix_columns(block: &mut [u8; 16]) {
    for column in block.chunks_exact_mut(4) {
        let [a, b, c, d] = [column[0], column[1], column[2], column[3]];
        column[0] = gf_mul(a, 14) ^ gf_mul(b, 11) ^ gf_mul(c, 13) ^ gf_mul(d, 9);
        column[1] = gf_mul(a, 9) ^ gf_mul(b, 14) ^ gf_mul(c, 11) ^ gf_mul(d, 13);
        column[2] = gf_mul(a, 13) ^ gf_mul(b, 9) ^ gf_mul(c, 14) ^ gf_mul(d, 11);
        column[3] = gf_mul(a, 11) ^ gf_mul(b, 13) ^ gf_mul(c, 9) ^ gf_mul(d, 14);
    }
}

// ---------------------------------------------------------------------------
// complzss expansion (Okumura-style LZSS with the Adler-32 header field).
// ---------------------------------------------------------------------------

struct ExpandedPayload {
    compressed_offset: u64,
    compressed_length: u64,
    expanded_length: u64,
    adler32: u32,
    output: Vec<u8>,
}

enum ExpandOutcome {
    Expanded(ExpandedPayload),
    Unsupported(&'static str),
    Corrupt(String),
}

fn decode_complzss(bytes: &[u8], payload: &PayloadInfo, max_output: u64) -> ExpandOutcome {
    let available = match payload.length.checked_sub(LZSS_HEADER_LENGTH) {
        Some(value) => value,
        None => return ExpandOutcome::Corrupt("truncated IM4P complzss header".into()),
    };
    let start = payload.offset as usize;
    let header_end = start + LZSS_HEADER_LENGTH as usize;
    if header_end > bytes.len() {
        return ExpandOutcome::Corrupt("truncated IM4P complzss header".into());
    }
    let header = &bytes[start..header_end];
    if &header[..8] != b"complzss" {
        return ExpandOutcome::Corrupt("IM4P complzss magic changed".into());
    }
    let expected_adler = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let expanded_length = u64::from(u32::from_be_bytes(header[12..16].try_into().unwrap()));
    let compressed_length = u64::from(u32::from_be_bytes(header[16..20].try_into().unwrap()));
    if compressed_length > available {
        return ExpandOutcome::Corrupt("IM4P complzss stream exceeds payload range".into());
    }
    if compressed_length != available {
        // Whole-block padding or a suffix: the stream does not fill the payload.
        return ExpandOutcome::Unsupported("im4p_complzss_payload_suffix");
    }
    if let Some(declared) = payload.declared_uncompressed_length {
        if declared != expanded_length {
            return ExpandOutcome::Corrupt("IM4P complzss size disagrees with DER metadata".into());
        }
    }
    if expanded_length > MAX_EXPANDED_LENGTH.min(max_output) {
        return ExpandOutcome::Unsupported("im4p_expanded_length_exceeds_limit");
    }
    let compressed_start = header_end;
    let compressed_end = compressed_start + compressed_length as usize;
    if compressed_end > bytes.len() {
        return ExpandOutcome::Corrupt("IM4P complzss stream exceeds payload range".into());
    }
    let mut output = Vec::new();
    if output.try_reserve_exact(expanded_length as usize).is_err() {
        return ExpandOutcome::Unsupported("im4p_expanded_length_exceeds_limit");
    }
    match decode_lzss(
        &bytes[compressed_start..compressed_end],
        expanded_length,
        expected_adler,
        &mut output,
    ) {
        Ok(adler32) => ExpandOutcome::Expanded(ExpandedPayload {
            compressed_offset: payload.offset + LZSS_HEADER_LENGTH,
            compressed_length,
            expanded_length,
            adler32,
            output,
        }),
        Err(error) => ExpandOutcome::Corrupt(error),
    }
}

fn decode_lzss(input: &[u8], expanded_length: u64, expected_adler: u32, output: &mut Vec<u8>) -> Result<u32> {
    // The history is initialized only up to the initial cursor; references to
    // uninitialized history are rejected, including mid-token reads.
    let mut history = [b' '; WINDOW_LENGTH];
    let mut position = INITIAL_WINDOW_POSITION;
    let mut remaining = expanded_length;
    let mut flags = 0u8;
    let mut flag_bits = 0usize;
    let mut consumed = 0usize;
    let mut adler = (1u32, 0u32);
    while remaining != 0 {
        if flag_bits == 0 {
            if consumed >= input.len() {
                return Err("IM4P LZSS stream ended inside its flags".into());
            }
            flags = input[consumed];
            consumed += 1;
            flag_bits = 8;
        }
        let mut token = [0u8; 2];
        let literal = flags & 1 != 0;
        let token_length = if literal { 1 } else { 2 };
        if consumed + token_length > input.len() {
            return Err("IM4P LZSS stream ended inside a token".into());
        }
        token[..token_length].copy_from_slice(
            &input[consumed..consumed + token_length],
        );
        consumed += token_length;
        flags >>= 1;
        flag_bits -= 1;

        let match_start = usize::from(token[0]) | (usize::from(token[1] & 0xf0) << 4);
        let count = if literal { 1 } else { (token[1] & 0x0f) + 3 };
        if u64::from(count) > remaining {
            return Err("IM4P LZSS token exceeds expanded length".into());
        }
        for displacement in 0..usize::from(count) {
            let byte = if literal {
                token[0]
            } else {
                let index = (match_start + displacement) & WINDOW_MASK;
                if expanded_length - remaining < 18 && index >= position {
                    return Err("IM4P LZSS token references uninitialized history".into());
                }
                history[index]
            };
            history[position] = byte;
            position = (position + 1) & WINDOW_MASK;
            remaining -= 1;
            output.push(byte);
            if output.len() % WINDOW_LENGTH == 0 {
                let from = output.len() - WINDOW_LENGTH;
                update_adler(&mut adler, &output[from..]);
            }
        }
    }
    if consumed != input.len() {
        return Err("IM4P LZSS stream extends beyond expanded length".into());
    }
    let tail_from = output.len() - output.len() % WINDOW_LENGTH;
    update_adler(&mut adler, &output[tail_from..]);
    let adler32 = (adler.1 << 16) | adler.0;
    if adler32 != expected_adler {
        return Err("IM4P complzss Adler-32 mismatch".into());
    }
    Ok(adler32)
}

fn update_adler(adler: &mut (u32, u32), bytes: &[u8]) {
    // At most 4096 additions keep both accumulators within u32.
    for &byte in bytes {
        adler.0 += u32::from(byte);
        adler.1 += adler.0;
    }
    adler.0 %= 65_521;
    adler.1 %= 65_521;
}

// ---------------------------------------------------------------------------
// User-supplied IV+key decryption.
// ---------------------------------------------------------------------------

fn parse_hex_bytes(text: &str, maximum: usize) -> Result<Vec<u8>> {
    let text = text.trim();
    let text = text.strip_prefix("0x").unwrap_or(text);
    let mut high: Option<u8> = None;
    let mut out: Vec<u8> = Vec::new();
    for character in text.bytes() {
        if matches!(character, b' ' | b':' | b'-') {
            continue;
        }
        let Some(value) = (character as char).to_digit(16) else {
            return Err("the supplied text holds a character that is not a hex digit".into());
        };
        let value = value as u8;
        match high.take() {
            None => high = Some(value),
            Some(high) => {
                if out.len() >= maximum {
                    return Err(format!("the supplied bytes exceed {maximum}"));
                }
                out.push(high << 4 | value);
            }
        }
    }
    if high.is_some() {
        return Err("the supplied hex text has an odd number of digits".into());
    }
    Ok(out)
}

struct DecryptResult {
    status: &'static str,
    reason: String,
    cipher: String,
    unencrypted_tail_bytes: u64,
    plaintext_kind: Option<&'static str>,
    iv_verified: bool,
    banner: Option<BannerInfo>,
    expansion: Option<ExpandOutcome>,
    output: Vec<u8>,
}

fn decrypt_payload(
    bytes: &[u8],
    inspection: &Inspection,
    iv: &[u8; 16],
    key: &[u8],
    max_output: u64,
) -> DecryptResult {
    let payload = &inspection.payload;
    let Some(cipher) = Aes::new(key) else {
        return DecryptResult {
            status: "unsupported",
            reason: "aes_key_length_unsupported".into(),
            cipher: String::new(),
            unencrypted_tail_bytes: 0,
            plaintext_kind: None,
            iv_verified: false,
            banner: None,
            expansion: None,
            output: Vec::new(),
        };
    };
    if !payload.keybag_present {
        return DecryptResult {
            status: "unsupported",
            reason: "im4p_has_no_keybag".into(),
            cipher: format!("aes-{}-cbc", cipher.key_bits()),
            unencrypted_tail_bytes: 0,
            plaintext_kind: None,
            iv_verified: false,
            banner: None,
            expansion: None,
            output: Vec::new(),
        };
    }
    let start = payload.offset as usize;
    let end = start + payload.length as usize;
    if end > bytes.len() {
        return DecryptResult {
            status: "failed",
            reason: "the payload range exceeds the source bytes".into(),
            cipher: format!("aes-{}-cbc", cipher.key_bits()),
            unencrypted_tail_bytes: 0,
            plaintext_kind: None,
            iv_verified: false,
            banner: None,
            expansion: None,
            output: Vec::new(),
        };
    }
    let mut plaintext = bytes[start..end].to_vec();
    cipher.cbc_decrypt(iv, &mut plaintext);
    let tail = plaintext.len() % 16;
    let cipher_name = format!("aes-{}-cbc", cipher.key_bits());
    let Some(kind) = recognize_plaintext(&plaintext) else {
        return DecryptResult {
            status: "failed",
            reason: UNRECOGNIZED_DETAIL.into(),
            cipher: cipher_name,
            unencrypted_tail_bytes: tail as u64,
            plaintext_kind: None,
            iv_verified: false,
            banner: None,
            expansion: None,
            output: Vec::new(),
        };
    };
    let banner = if kind == "iboot_family" {
        identify_banner(&plaintext)
    } else {
        None
    };
    // In CBC an IV error corrupts only plaintext block 0. Every recognized
    // kind except iBoot-family banners and SEP markers checks magic bytes
    // inside block 0, so only those two leave the IV unverified.
    let iv_verified = !matches!(kind, "iboot_family" | "sep_firmware");
    match kind {
        "complzss" | "lzfse" => {
            let mut compressed = plaintext.as_slice();
            if kind == "complzss" && compressed.len() >= 20 {
                // Whole-block encryption pads the stream; trim to the declared end.
                let declared =
                    u32::from_be_bytes(compressed[16..20].try_into().unwrap()) as usize;
                let stop = LZSS_HEADER_LENGTH as usize + declared;
                if stop <= compressed.len() && compressed.len() - stop < 16 {
                    compressed = &compressed[..stop];
                }
            }
            if kind == "lzfse" {
                return DecryptResult {
                    status: "decrypted",
                    reason: String::new(),
                    cipher: cipher_name,
                    unencrypted_tail_bytes: tail as u64,
                    plaintext_kind: Some("lzfse"),
                    iv_verified,
                    banner,
                    expansion: None,
                    output: plaintext,
                };
            }
            // The decrypted stream is its own source: the header sits at 0.
            let shifted = PayloadInfo {
                component_type: payload.component_type.clone(),
                description: payload.description.clone(),
                offset: 0,
                length: compressed.len() as u64,
                keybag_present: false,
                compression_signature: Some("complzss"),
                declared_compression_version: payload.declared_compression_version,
                declared_uncompressed_length: payload.declared_uncompressed_length,
                payload_properties: payload.payload_properties,
            };
            let expansion = decode_complzss(compressed, &shifted, max_output);
            // Every arm reads the outcome; the move into the result happens only
            // after all borrows of `expansion` have ended.
            let (status, reason, output) = match &expansion {
                ExpandOutcome::Expanded(expanded) => {
                    ("decrypted", String::new(), expanded.output.clone())
                }
                ExpandOutcome::Unsupported(reason) => (
                    "failed",
                    format!("decrypted_stream_not_expandable: {reason}"),
                    Vec::new(),
                ),
                ExpandOutcome::Corrupt(error) => (
                    "failed",
                    format!(
                        "decrypted_stream_corrupt: {error}. The compressed stream failed its \
                         integrity checks; the IV or key is most likely wrong."
                    ),
                    Vec::new(),
                ),
            };
            DecryptResult {
                status,
                reason,
                cipher: cipher_name,
                unencrypted_tail_bytes: tail as u64,
                plaintext_kind: Some("complzss"),
                iv_verified,
                banner,
                expansion: Some(expansion),
                output,
            }
        }
        _ => {
            if plaintext.len() as u64 > max_output {
                return DecryptResult {
                    status: "failed",
                    reason: "decrypted payload exceeds the output limit".into(),
                    cipher: cipher_name,
                    unencrypted_tail_bytes: tail as u64,
                    plaintext_kind: Some(kind),
                    iv_verified,
                    banner,
                    expansion: None,
                    output: Vec::new(),
                };
            }
            DecryptResult {
                status: "decrypted",
                reason: String::new(),
                cipher: cipher_name,
                unencrypted_tail_bytes: tail as u64,
                plaintext_kind: Some(kind),
                iv_verified,
                banner,
                expansion: None,
                output: plaintext,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The catalog tool.
// ---------------------------------------------------------------------------

pub(super) fn read_source(path: &std::path::Path, limit: u64) -> Result<(Vec<u8>, u64, String)> {
    let (mut file, len) = open_file(path)?;
    if len > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    let mut hasher = incremental_digest::Digest::new();
    let mut out = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        io_stop()?;
        let got = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if got == 0 {
            break;
        }
        hasher.update(&buffer[..got]).map_err(|error| error.to_string())?;
        out.extend_from_slice(&buffer[..got]);
        io_progress(out.len() as u64, len);
    }
    if out.len() as u64 != len {
        return Err(format!("{} changed size while it was read", path.display()));
    }
    Ok((out, len, hasher.finish()))
}

pub(super) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let max_file_bytes = bounded_u64(args, "max_file_bytes", MAX_INPUT_BYTES, 4096, MAX_FILE_BYTES)?;
    let max_expanded_bytes = bounded_u64(args, "max_expanded_bytes", MAX_EXPANDED_DEFAULT, 4096, MAX_FILE_BYTES)?;
    let iv_text = optional_text(args, "iv")?;
    let key_text = optional_text(args, "key")?;
    if iv_text.is_some() != key_text.is_some() {
        return Err("iv and key must be supplied together".into());
    }
    let output = output_arg(args, false)?;

    let (bytes, len, digest) = read_source(&path, max_file_bytes)?;
    note_account(ReadAccount {
        length: len,
        digest: digest.clone(),
        examined: len,
        complete: true,
        limitations: Vec::new(),
    });

    let inspection = inspect_container(&bytes)?;
    let payload = &inspection.payload;

    // Encryption state: a keybag component makes the payload ciphertext; an
    // unrecognized keybag layout is the `unknown` state.
    let mut keybag_field = false;
    let mut keybags = Vec::new();
    for component in &inspection.components {
        if component.kind != "keybag" {
            continue;
        }
        keybag_field = true;
        // The component record stores the tag-byte offset and the content
        // length; re-read the TLV so parse_keybags receives the whole
        // OCTET STRING TLV it expects.
        if (component.offset as usize) < bytes.len() {
            if let Ok(node) = read_tlv(&bytes, component.offset, bytes.len() as u64) {
                keybags = parse_keybags(&bytes[component.offset as usize..node.end as usize]);
            }
        }
    }
    let (state, note) = match (keybag_field, keybags.is_empty()) {
        (false, _) => ("plaintext", PLAINTEXT_NOTE),
        (true, false) => ("encrypted", ENCRYPTED_NOTE),
        (true, true) => ("unknown", ENCRYPTED_NOTE),
    };

    let mut out = String::new();
    out.push_str("Apple Image4 container inspection\n");
    out.push_str(&format!("source: {}\n", path.display()));
    out.push_str(&format!("source length: {len} bytes\n"));
    out.push_str(&format!("source sha256: {digest}\n"));
    out.push_str(&format!(
        "container: {} at offset {} length {} bytes\n",
        inspection.kind, inspection.root_offset, inspection.root_end
    ));
    if inspection.trailing_bytes > 0 {
        out.push_str(&format!(
            "trailing bytes after the container: {}\n",
            inspection.trailing_bytes
        ));
    }
    out.push_str("components:\n");
    for component in &inspection.components {
        out.push_str(&format!(
            "  {} offset {} length {}\n",
            component.kind, component.offset, component.length
        ));
    }
    if inspection.components_truncated {
        out.push_str(&format!(
            "  (component list truncated at {MAX_COMPONENTS} records)\n"
        ));
    }
    out.push_str(&format!("payload type: {}\n", payload.component_type));
    out.push_str(&format!(
        "payload description: {}\n",
        payload.description.as_deref().unwrap_or("(none)")
    ));
    out.push_str(&format!(
        "payload offset: {} length: {}\n",
        payload.offset, payload.length
    ));
    out.push_str(&format!(
        "compression signature: {}\n",
        payload.compression_signature.unwrap_or("none")
    ));
    if let (Some(version), Some(size)) = (
        payload.declared_compression_version,
        payload.declared_uncompressed_length,
    ) {
        out.push_str(&format!(
            "declared compression metadata: version {version} uncompressed length {size}\n"
        ));
    }
    out.push_str(&format!(
        "payload properties: {}\n",
        if payload.payload_properties {
            "PAYP present"
        } else {
            "none"
        }
    ));
    out.push_str(&format!("keybag entries: {}\n", keybags.len()));
    for keybag in &keybags {
        let kind_name = match keybag.kind {
            1 => "production",
            2 => "development",
            _ => "unknown",
        };
        out.push_str(&format!(
            "  entry {}: type {} ({kind_name}), {}-bit key\n",
            keybag.index, keybag.kind, keybag.key_bits
        ));
        out.push_str(&format!("    wrapped IV (GID-wrapped): {}\n", keybag.wrapped_iv));
        out.push_str(&format!(
            "    wrapped key (GID-wrapped): {}\n",
            keybag.wrapped_key
        ));
    }
    out.push_str(&format!("encryption state: {state}\n"));
    out.push_str(&format!("  {note}\n"));
    if inspection.metadata_partial {
        out.push_str("metadata: partial (an element does not span its containing range)\n");
    }
    if inspection.components_truncated {
        out.push_str("metadata: component scan truncated\n");
    }

    let mut publishable: Option<Vec<u8>> = None;
    let mut behavior = String::new();
    match (&iv_text, &key_text) {
        (Some(iv_text), Some(key_text)) => {
            let iv_bytes = parse_hex_bytes(iv_text, 16)?;
            if iv_bytes.len() != 16 {
                return Err(format!(
                    "iv must be 16 bytes of hex ({} bytes given)",
                    iv_bytes.len()
                ));
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&iv_bytes);
            let key_bytes = parse_hex_bytes(key_text, MAX_KEY_BYTES)?;
            if !matches!(key_bytes.len(), 16 | 24 | 32) {
                return Err(format!(
                    "key must be 16, 24 or 32 bytes of hex ({} bytes given)",
                    key_bytes.len()
                ));
            }
            let result = decrypt_payload(&bytes, &inspection, &iv, &key_bytes, max_expanded_bytes);
            behavior.push_str(&format!("decryption with the supplied IV+key:\n"));
            behavior.push_str(&format!("  cipher: {}\n", result.cipher));
            behavior.push_str(&format!(
                "  status: {}\n",
                result.status
            ));
            if !result.reason.is_empty() {
                behavior.push_str(&format!("  reason: {}\n", result.reason));
            }
            if result.status == "decrypted" {
                behavior.push_str(&format!(
                    "  unencrypted tail bytes: {}\n",
                    result.unencrypted_tail_bytes
                ));
                behavior.push_str(&format!(
                    "  plaintext kind: {}\n",
                    result.plaintext_kind.unwrap_or("unknown")
                ));
                if let Some(banner) = &result.banner {
                    behavior.push_str(&format!(
                        "  banner: {} at {:#x} (family {})\n",
                        banner.banner, banner.banner_offset, banner.family
                    ));
                    if let Some(target) = &banner.target {
                        behavior.push_str(&format!("  target: {target}\n"));
                    }
                    if let Some(style) = &banner.build_style {
                        behavior.push_str(&format!("  build style: {style}\n"));
                    }
                    if let Some(tag) = &banner.build_tag {
                        behavior.push_str(&format!("  build tag: {tag}\n"));
                    }
                }
                behavior.push_str(&format!(
                    "  iv_verified: {}\n",
                    result.iv_verified
                ));
                if !result.iv_verified {
                    behavior.push_str(&format!(
                        "  warning: {}\n",
                        IV_UNVERIFIED_WARNING
                    ));
                }
                match &result.expansion {
                    Some(ExpandOutcome::Expanded(expanded)) => {
                        behavior.push_str(&format!(
                            "  complzss expansion: expanded {} bytes; Adler-32 {:08x} verified; compressed stream at offset {} length {}\n",
                            expanded.expanded_length, expanded.adler32, expanded.compressed_offset, expanded.compressed_length
                        ));
                    }
                    Some(ExpandOutcome::Unsupported(reason)) => {
                        behavior.push_str(&format!("  expansion not performed: {reason}\n"));
                    }
                    Some(ExpandOutcome::Corrupt(error)) => {
                        behavior.push_str(&format!("  expansion failed: {error}\n"));
                    }
                    None if result.plaintext_kind == Some("lzfse") => {
                        behavior.push_str(
                            "  the plaintext is an LZFSE stream; this build carries no LZFSE \
                             decoder, so it is reported but not expanded\n",
                        );
                        note_limit("lzfse payload not expanded: no LZFSE decoder in this build");
                    }
                    None => {}
                }
                if result.status == "decrypted" {
                    publishable = Some(result.output);
                }
            }
        }
        (None, None) if !payload.keybag_present => {
            match payload.compression_signature {
                Some("complzss") => {
                    if inspection.metadata_partial || inspection.components_truncated {
                        behavior.push_str(
                            "expansion refused: im4p_metadata_partial\n",
                        );
                        note_limit("complzss not expanded: IM4P metadata partial or truncated");
                    } else {
                        match decode_complzss(&bytes, payload, max_expanded_bytes) {
                            ExpandOutcome::Expanded(expanded) => {
                                behavior.push_str(&format!(
                                    "complzss expansion:\n  expanded {} bytes; Adler-32 {:08x} verified; compressed stream at offset {} length {}\n",
                                    expanded.expanded_length, expanded.adler32, expanded.compressed_offset, expanded.compressed_length
                                ));
                                publishable = Some(expanded.output.clone());
                            }
                            ExpandOutcome::Unsupported(reason) => {
                                behavior.push_str(&format!("expansion not performed: {reason}\n"));
                                note_limit(&format!("complzss not expanded: {reason}"));
                            }
                            ExpandOutcome::Corrupt(error) => {
                                behavior.push_str(&format!("expansion failed: {error}\n"));
                                note_limit("complzss expansion failed its integrity checks");
                            }
                        }
                    }
                }
                Some("lzfse") => {
                    behavior.push_str(
                        "the payload is an LZFSE stream; this build carries no LZFSE decoder, \
                         so it is reported but not expanded\n",
                    );
                    note_limit("lzfse payload not expanded: no LZFSE decoder in this build");
                }
                _ => {}
            }
        }
        (None, None) => {
            behavior.push_str(
                "the payload stays encrypted; supply an unwrapped iv and key to decrypt it\n",
            );
        }
        _ => unreachable!("iv and key validated together above"),
    }
    if !behavior.is_empty() {
        out.push_str(&behavior);
    }

    if let Some(path) = &output {
        match &publishable {
            Some(final_bytes) => {
                std::fs::write(path, final_bytes)
                    .map_err(|error| format!("Cannot write the output file: {error}"))?;
                out.push_str(&format!(
                    "output: wrote {} bytes to {}\n",
                    final_bytes.len(),
                    path.display()
                ));
            }
            None => {
                out.push_str("output: not written (no published payload)\n");
                note_limit("output not written: no published payload");
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Container preparation shared with the Apple kernelcache reader.
//
// The kernelcache cluster needs the same unwrap -> decrypt -> expand pipeline
// this module already owns, so it is exposed once here instead of being
// duplicated. The expansion below is deliberately suffix-tolerant: real
// kernelcache IM4Ps declare a compressed length that does not fill the payload
// (whole-block padding follows the stream), which the strict decoder above
// refuses. The declared compressed length bounds the input and any trailing
// padding is reported, never decoded.
// ---------------------------------------------------------------------------

/// Largest leading region scanned for a complzss stream in a non-IMG4/IM4P
/// file (a restore kernelcache carries an ASCII banner before the stream).
const RAW_COMPLZSS_SCAN_WINDOW: usize = 64 * 1024;

/// One expanded complzss stream. `suffix_bytes` counts the trailing padding
/// between the end of the compressed stream and the end of its region.
struct ExpandedStream {
    output: Vec<u8>,
    expanded_length: u64,
    compressed_length: u64,
    adler32: u32,
    suffix_bytes: u64,
}

/// Expand the complzss stream whose magic sits at `magic_offset`. The stream
/// is bounded by its declared compressed length, not by `region_end`; the gap
/// to `region_end` is reported as padding. The Adler-32 field is verified.
fn expand_complzss_stream(
    bytes: &[u8],
    magic_offset: usize,
    region_end: usize,
    max_output: u64,
) -> Result<ExpandedStream> {
    if magic_offset.saturating_add(LZSS_HEADER_LENGTH as usize) > bytes.len() {
        return Err("truncated complzss header".into());
    }
    let header = &bytes[magic_offset..magic_offset + LZSS_HEADER_LENGTH as usize];
    if &header[..8] != b"complzss" {
        return Err("complzss magic changed".into());
    }
    let expected_adler = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let expanded_length = u64::from(u32::from_be_bytes(header[12..16].try_into().unwrap()));
    let compressed_length = u64::from(u32::from_be_bytes(header[16..20].try_into().unwrap()));
    let data_start = magic_offset + LZSS_HEADER_LENGTH as usize;
    let available = region_end.saturating_sub(data_start) as u64;
    if compressed_length > available {
        return Err(format!(
            "the declared complzss stream of {compressed_length} bytes exceeds the {available} bytes available"
        ));
    }
    if expanded_length > MAX_EXPANDED_LENGTH.min(max_output) {
        return Err("complzss expanded length exceeds the limit".into());
    }
    let data_end = data_start + compressed_length as usize;
    let mut output = Vec::new();
    if output.try_reserve_exact(expanded_length as usize).is_err() {
        return Err("complzss expanded length exceeds the limit".into());
    }
    let adler32 = decode_lzss(&bytes[data_start..data_end], expanded_length, expected_adler, &mut output)?;
    Ok(ExpandedStream {
        output,
        expanded_length,
        compressed_length,
        adler32,
        suffix_bytes: available - compressed_length,
    })
}

/// The payload of an Apple container file after unwrap, optional decryption
/// and optional complzss expansion. `container` names the outermost form that
/// was recognized; `payload` holds the bytes a kernelcache reader parses.
pub(super) struct PreparedPayload {
    pub container: &'static str,
    pub component_type: String,
    pub description: Option<String>,
    pub compression: &'static str,
    pub encryption_state: &'static str,
    pub keybag_count: usize,
    pub expanded: bool,
    pub expanded_length: u64,
    pub compressed_length: u64,
    pub adler32: Option<u32>,
    pub suffix_bytes: u64,
    pub payload: Vec<u8>,
    pub limitations: Vec<String>,
}

fn prepared(container: &'static str, payload: Vec<u8>, mut limitations: Vec<String>) -> PreparedPayload {
    let expanded = !payload.is_empty();
    PreparedPayload {
        container,
        component_type: String::new(),
        description: None,
        compression: "none",
        encryption_state: "plaintext",
        keybag_count: 0,
        expanded,
        expanded_length: payload.len() as u64,
        compressed_length: 0,
        adler32: None,
        suffix_bytes: 0,
        payload,
        limitations: std::mem::take(&mut limitations),
    }
}

/// A container summary for sibling readers that only need to identify an
/// IMG4/IM4P carrier and hand the file to `inspect_apple_img4` (the DMG
/// reader uses it to name its container branch without unwrapping payloads).
pub(super) struct ContainerSummary {
    pub kind: &'static str,
    pub component_type: String,
    pub description: Option<String>,
    pub payload_length: u64,
    pub encrypted: bool,
}

/// Identify an IMG4 or IM4P carrier without expanding or decrypting it.
pub(super) fn describe_container(bytes: &[u8]) -> Result<ContainerSummary> {
    let inspection = inspect_container(bytes)?;
    Ok(ContainerSummary {
        kind: inspection.kind,
        component_type: inspection.payload.component_type.clone(),
        description: inspection.payload.description.clone(),
        payload_length: inspection.payload.length,
        encrypted: inspection.payload.keybag_present,
    })
}

/// Recognize and unwrap an Apple container file, returning the bytes a
/// kernelcache reader parses. IMG4/IM4P containers are unwrapped and their
/// complzss payload expanded (or reported encrypted when a keybag is present
/// and no unwrapped iv+key is supplied). A non-IMG4/IM4P file is accepted only
/// as a raw Mach-O or as a file carrying a complzss stream after a banner.
pub(super) fn prepare_apple_container(
    bytes: &[u8],
    iv: Option<&[u8; 16]>,
    key: Option<&[u8]>,
    max_expanded: u64,
) -> Result<PreparedPayload> {
    if let Ok(inspection) = inspect_container(bytes) {
        let payload = &inspection.payload;
        let component_type = payload.component_type.clone();
        let description = payload.description.clone();
        let keybag_count = inspection.components.iter().filter(|c| c.kind == "keybag").count();
        let container = inspection.kind;
        let encryption_state = if !payload.keybag_present {
            "plaintext"
        } else if keybag_count == 0 {
            "unknown"
        } else {
            "encrypted"
        };
        let mut limitations: Vec<String> = Vec::new();
        if payload.keybag_present {
            return match (iv, key) {
                (Some(iv), Some(key)) => {
                    let result = decrypt_payload(bytes, &inspection, iv, key, max_expanded);
                    if result.status != "decrypted" {
                        limitations.push(format!(
                            "decryption with the supplied iv and key did not yield a usable payload: {}",
                            result.reason
                        ));
                        Ok(PreparedPayload {
                            container,
                            component_type,
                            description,
                            compression: payload.compression_signature.unwrap_or("none"),
                            encryption_state,
                            keybag_count,
                            expanded: false,
                            expanded_length: 0,
                            compressed_length: 0,
                            adler32: None,
                            suffix_bytes: 0,
                            payload: Vec::new(),
                            limitations,
                        })
                    } else {
                        let mut result = result;
                        let expanded = result.plaintext_kind == Some("complzss");
                        let compression = if expanded { "complzss" } else { "none" };
                        if result.iv_verified == false && matches!(result.plaintext_kind, Some("iboot_family") | Some("sep_firmware")) {
                            limitations.push("the first plaintext block is not verified against a magic inside it".into());
                        }
                        Ok(PreparedPayload {
                            container,
                            component_type,
                            description,
                            compression,
                            encryption_state,
                            keybag_count,
                            expanded,
                            expanded_length: result.output.len() as u64,
                            compressed_length: 0,
                            adler32: None,
                            suffix_bytes: 0,
                            payload: std::mem::take(&mut result.output),
                            limitations,
                        })
                    }
                }
                _ => {
                    limitations.push(
                        "the payload stays encrypted; supply an unwrapped iv and key to decrypt it".into(),
                    );
                    Ok(PreparedPayload {
                        container,
                        component_type,
                        description,
                        compression: payload.compression_signature.unwrap_or("none"),
                        encryption_state,
                        keybag_count,
                        expanded: false,
                        expanded_length: 0,
                        compressed_length: 0,
                        adler32: None,
                        suffix_bytes: 0,
                        payload: Vec::new(),
                        limitations,
                    })
                }
            };
        }
        let start = payload.offset as usize;
        let end = (payload.offset + payload.length).min(bytes.len() as u64) as usize;
        match payload.compression_signature {
            Some("complzss") => {
                let stream = expand_complzss_stream(bytes, start, end, max_expanded)
                    .map_err(|error| format!("complzss expansion failed: {error}"))?;
                if stream.suffix_bytes > 0 {
                    limitations.push(format!(
                        "the complzss stream carries {} bytes of trailing padding that is not compressed data",
                        stream.suffix_bytes
                    ));
                }
                return Ok(PreparedPayload {
                    container,
                    component_type,
                    description,
                    compression: "complzss",
                    encryption_state,
                    keybag_count,
                    expanded: true,
                    expanded_length: stream.expanded_length,
                    compressed_length: stream.compressed_length,
                    adler32: Some(stream.adler32),
                    suffix_bytes: stream.suffix_bytes,
                    payload: stream.output,
                    limitations,
                })
            }
            Some("lzfse") => {
                limitations.push(
                    "the payload is an LZFSE stream; this build carries no LZFSE decoder, so it \
                     is reported but not expanded"
                        .into(),
                );
                let mut prepared = prepared(container, bytes[start..end].to_vec(), limitations);
                prepared.component_type = component_type;
                prepared.description = description;
                prepared.compression = "lzfse";
                prepared.encryption_state = encryption_state;
                prepared.keybag_count = keybag_count;
                prepared.expanded = false;
                prepared.expanded_length = 0;
                prepared.compressed_length = payload.length;
                return Ok(prepared);
            }
            _ => {
                let mut prepared = prepared(container, bytes[start..end].to_vec(), limitations);
                prepared.component_type = component_type;
                prepared.description = description;
                prepared.encryption_state = encryption_state;
                prepared.keybag_count = keybag_count;
                return Ok(prepared);
            }
        }
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce"
        )
    {
        return Ok(prepared("raw_macho", bytes.to_vec(), Vec::new()));
    }
    let scan = bytes.len().min(RAW_COMPLZSS_SCAN_WINDOW);
    if let Some(position) = bytes[..scan].windows(8).position(|window| window == b"complzss") {
        let stream = expand_complzss_stream(bytes, position, bytes.len(), max_expanded)
            .map_err(|error| format!("complzss expansion failed: {error}"))?;
        let mut limitations = vec![format!(
            "the file is not an IMG4/IM4P container; a complzss stream was found at offset \
             {position} after a {position} byte prefix"
        )];
        if stream.suffix_bytes > 0 {
            limitations.push(format!(
                "the complzss stream carries {} bytes of trailing padding that is not compressed data",
                stream.suffix_bytes
            ));
        }
        Ok(PreparedPayload {
            container: "raw_complzss",
            component_type: String::new(),
            description: None,
            compression: "complzss",
            encryption_state: "plaintext",
            keybag_count: 0,
            expanded: true,
            expanded_length: stream.expanded_length,
            compressed_length: stream.compressed_length,
            adler32: Some(stream.adler32),
            suffix_bytes: stream.suffix_bytes,
            payload: stream.output,
            limitations,
        })
    } else {
        Err(
            "the file is not an IMG4/IM4P container, a raw Mach-O, or a file carrying a complzss \
             stream"
                .into(),
        )
    }
}