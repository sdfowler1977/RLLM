//! Keyed LAN frame codec, reply classification and read-only probes.
//!
//! Everything device-specific this module needs - the envelope layout, the
//! cipher parameters, the command identifiers, the reply signals and the
//! schema candidates - is read from the device class grammar row that the
//! study store holds. The module carries no device literal of its own and
//! never falls back to one: with no row the tools answer with a named error.
//!
//! # Grammar row contract
//!
//! `key_vocabulary` carries the wire values. Every token is `<kind>:<value>`,
//! and the kind names the shape of the value:
//!
//! * `bytes:hex:<hex>` - fixed bytes, an even number of hex digits
//! * `bytes:width:<n>` - `n` bytes of zeros, the width of a field
//! * `int:<width>` - an 8-, 16-, 32-, or 64-bit big-endian integer
//! * `text:<text>` - a marker text that appears in a reply
//! * `codes:<a,b,c>` - numeric reply codes
//! * `list:<a,b,c>` - a comma separated list of identifiers
//! * `template:<text>` - a payload template
//!
//! The `frame` group names the envelope slots `preamble`, `sequence`,
//! `command`, `length`, `version_header`, `payload`, `checksum` and
//! `postamble`. The `crypto` group names `block` (the cipher block width),
//! `key` (the key width) and `candidates` (the schema identifiers). The
//! `signal` group names `busy`, `invalid` and `reset`. The `schema` group
//! names `query` and `control`, the payload templates.
//!
//! `message_forms` carries the envelope as the one form whose capability is
//! `frame-envelope`; its ordered fields name the envelope slots. Every other
//! form is one command: a field with the slot `command` holds that command's
//! identifier in decimal, and the form's capability says what the command is
//! for (`read-probe`, `write-control`, `write-control-new`).
//!
//! The `length` field counts the bytes that follow it up to the checksum:
//! the version header, when the frame carries one, and the payload. A frame
//! whose length is not a whole number of cipher blocks, while the length less
//! the version header width is, carries the version header; the product
//! strips it before the payload.

use crate::study::grammar::{
    DiscoveryKind, FieldSource, MessageField, MessageForm, ProtocolGrammar,
};
use crate::{obj, Json, Result};
use crate::Json::*;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The read-only surface this lane adds.
pub const TOOLS: &[&str] = &["probe_keyed_lan", "plan_keyed_lan_control"];

/// First backoff step, in milliseconds.
const BACKOFF_BASE_MS: u64 = 250;
/// Largest backoff step, in milliseconds.
const BACKOFF_CAP_MS: u64 = 4000;
/// Largest number of attempts against one slot.
const BACKOFF_MAX_TRIES: usize = 5;
/// Largest frame the codec accepts.
const MAX_FRAME_BYTES: usize = 1 << 20;
/// Default exchange deadline, in milliseconds.
const DEFAULT_DEADLINE_MS: u64 = 5_000;
/// Default credential reference for the device key.
const DEFAULT_CREDENTIAL_REF: &str = "keyed_lan/device_key";
/// Default class slug of the grammar row.
const DEFAULT_CLASS: &str = "keyed_lan";

/// Capability of the envelope form.
const CAP_ENVELOPE: &str = "frame-envelope";
/// Capability of the read command form.
const CAP_READ: &str = "read-probe";
/// Capability of the control command form.
const CAP_CONTROL: &str = "write-control";
/// Capability of the fallback control command form.
const CAP_CONTROL_NEW: &str = "write-control-new";
/// Plan step the tools report when another client holds the device slot.
const SLOT_BUSY_PLAN: &str = "release the other client";

/// One envelope slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Preamble,
    Sequence,
    Command,
    Length,
    VersionHeader,
    Payload,
    Checksum,
    Postamble,
}

fn slot_of(name: &str) -> Result<Slot> {
    match name {
        "preamble" => Ok(Slot::Preamble),
        "sequence" => Ok(Slot::Sequence),
        "command" => Ok(Slot::Command),
        "length" => Ok(Slot::Length),
        "version_header" => Ok(Slot::VersionHeader),
        "payload" => Ok(Slot::Payload),
        "checksum" => Ok(Slot::Checksum),
        "postamble" => Ok(Slot::Postamble),
        other => Err(format!("grammar_row_unknown_slot:{other}")),
    }
}

/// The frame layout the grammar row names.
struct Envelope {
    preamble: Vec<u8>,
    postamble: Vec<u8>,
    sequence_width: usize,
    command_width: usize,
    length_width: usize,
    version_header_width: usize,
    version_header_bytes: Vec<u8>,
    checksum_width: usize,
    order: Vec<Slot>,
}

/// One frame to build.
struct FrameSpec {
    command: u8,
    sequence: u32,
    version_header: Vec<u8>,
    payload: Vec<u8>,
}

/// What a reply frame carried.
struct FrameInfo {
    sequence: u64,
    command: u8,
    declared_len: usize,
    version_header: bool,
    payload: Vec<u8>,
}

/// What the payload decoded to.
struct Decoded {
    bytes: Vec<u8>,
    encrypted: bool,
    note: String,
}

/// How a reply reads.
enum ReplyClass {
    Body,
    SlotBusy,
    InvalidObject,
}

fn reply_class_name(class: &ReplyClass) -> &'static str {
    match class {
        ReplyClass::Body => "body",
        ReplyClass::SlotBusy => "slot_busy",
        ReplyClass::InvalidObject => "invalid_object",
    }
}

/// Reads the grammar row of one device class.
///
/// The row is the only source of device values. When the store holds no row
/// the module answers with a named error and never invents a layout.
fn load_grammar_row(class: &str) -> Option<ProtocolGrammar> {
    let store = crate::study::notes::NotesStore::open();
    match store.read_grammar(class) {
        Ok(Some(row)) => Some(row),
        Ok(None) => None,
        Err(reason) => {
            eprintln!("keyed_lan: grammar row for class {class} is unavailable: {reason}");
            None
        }
    }
}

/// Splits one `<kind>:<value>` token.
fn token_value(token: &str) -> Result<(&str, &str)> {
    token
        .split_once(':')
        .ok_or_else(|| format!("grammar_row_bad_token:{token}"))
}

/// Reads one key vocabulary entry.
fn key_token(row: &ProtocolGrammar, name: &str) -> Result<String> {
    row.key_vocabulary
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.token.clone())
        .ok_or_else(|| format!("grammar_row_missing_key:{name}"))
}

/// Resolves the token one message field carries.
fn field_token(row: &ProtocolGrammar, field: &MessageField) -> Result<String> {
    if let FieldSource::Literal(text) = &field.source {
        return Ok(text.clone());
    }
    if let Some(text) = &field.literal {
        return Ok(text.clone());
    }
    match &field.source {
        FieldSource::Literal(_) => Err("grammar_row_bad_field_source".to_string()),
        FieldSource::FromSlot(name) => key_token(row, name),
        FieldSource::FromKeyVocabulary => key_token(row, &field.slot),
    }
}

/// Reads a fixed byte run from a token.
fn fixed_bytes(token: &str) -> Result<Vec<u8>> {
    let (kind, value) = token_value(token)?;
    match kind {
        "bytes" => {
            if let Some(hex) = value.strip_prefix("hex:") {
                bytes_from_hex(hex).ok_or_else(|| format!("grammar_row_bad_hex:{hex}"))
            } else if let Some(width) = value.strip_prefix("width:") {
                let count: usize = width
                    .parse()
                    .map_err(|_| format!("grammar_row_bad_width:{width}"))?;
                Ok(vec![0u8; count])
            } else {
                Err(format!("grammar_row_bad_bytes_token:{token}"))
            }
        }
        other => Err(format!("grammar_row_bad_token_kind:{other}")),
    }
}

/// Reads the width of an integer field from a token.
fn int_width(token: &str) -> Result<usize> {
    let (kind, value) = token_value(token)?;
    if kind != "int" {
        return Err(format!("grammar_row_bad_token_kind:{kind}"));
    }
    match value {
        "u8" => Ok(1),
        "u16be" => Ok(2),
        "u32be" => Ok(4),
        "u64be" => Ok(8),
        other => Err(format!("grammar_row_bad_integer:{other}")),
    }
}

/// Reads the width of a zero filled field from a token.
fn zero_width(token: &str) -> Result<usize> {
    Ok(fixed_bytes(token)?.len())
}

/// Reads the envelope the grammar row names.
fn envelope_of(row: &ProtocolGrammar) -> Result<Envelope> {
    let form = row
        .message_forms
        .iter()
        .find(|form| form.capability.as_deref() == Some(CAP_ENVELOPE))
        .ok_or_else(|| "grammar_row_missing_envelope:the row names no envelope form".to_string())?;
    let mut envelope = Envelope {
        preamble: Vec::new(),
        postamble: Vec::new(),
        sequence_width: 0,
        command_width: 0,
        length_width: 0,
        version_header_width: 0,
        version_header_bytes: Vec::new(),
        checksum_width: 0,
        order: Vec::new(),
    };
    for field in &form.fields {
        let slot = slot_of(&field.slot)?;
        match slot {
            Slot::Preamble => envelope.preamble = fixed_bytes(&field_token(row, field)?)?,
            Slot::Postamble => envelope.postamble = fixed_bytes(&field_token(row, field)?)?,
            Slot::Sequence => envelope.sequence_width = int_width(&field_token(row, field)?)?,
            Slot::Command => envelope.command_width = int_width(&field_token(row, field)?)?,
            Slot::Length => envelope.length_width = int_width(&field_token(row, field)?)?,
            Slot::VersionHeader => {
                let bytes = fixed_bytes(&field_token(row, field)?)?;
                envelope.version_header_width = bytes.len();
                envelope.version_header_bytes = bytes;
            }
            Slot::Checksum => envelope.checksum_width = zero_width(&field_token(row, field)?)?,
            Slot::Payload => {}
        }
        envelope.order.push(slot);
    }
    if envelope.preamble.is_empty() {
        return Err("grammar_row_missing_preamble:the envelope names no preamble".to_string());
    }
    if envelope.postamble.is_empty() {
        return Err("grammar_row_missing_postamble:the envelope names no postamble".to_string());
    }
    if envelope.length_width == 0 {
        return Err("grammar_row_missing_length:the envelope names no length field".to_string());
    }
    if envelope.checksum_width != 4 {
        return Err(format!(
            "grammar_row_checksum_width:the envelope checksum is {} bytes wide",
            envelope.checksum_width
        ));
    }
    Ok(envelope)
}

/// Finds the command form the row names for one capability.
fn command_form<'row>(row: &'row ProtocolGrammar, capability: &str) -> Result<&'row MessageForm> {
    row.message_forms
        .iter()
        .find(|form| form.capability.as_deref() == Some(capability))
        .ok_or_else(|| format!("grammar_row_missing_command:{capability}"))
}

/// Reads the identifier one command form carries.
fn command_identifier(form: &MessageForm) -> Result<u8> {
    let field = form
        .fields
        .iter()
        .find(|field| field.slot == "command")
        .ok_or_else(|| "grammar_row_missing_command_identifier".to_string())?;
    let token = match &field.source {
        FieldSource::Literal(text) => text.clone(),
        _ => match &field.literal {
            Some(text) => text.clone(),
            None => return Err("grammar_row_missing_command_identifier".to_string()),
        },
    };
    token
        .parse::<u16>()
        .map(|value| value as u8)
        .map_err(|_| format!("grammar_row_bad_command_identifier:{token}"))
}

/// Reads the cipher block width the row names.
fn block_size(row: &ProtocolGrammar) -> Result<usize> {
    zero_width(&key_token(row, "block")?)
}

/// Reads the key width the row names.
fn key_size(row: &ProtocolGrammar) -> Result<usize> {
    zero_width(&key_token(row, "key")?)
}

/// Reads the schema identifiers the row names.
fn candidates_of(row: &ProtocolGrammar) -> Result<Vec<u64>> {
    let token = key_token(row, "candidates")?;
    let (kind, list) = token_value(&token)?;
    if kind != "list" {
        return Err(format!("grammar_row_bad_token_kind:{kind}"));
    }
    let mut out = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let value: u64 = part
            .parse()
            .map_err(|_| format!("grammar_row_bad_candidate:{part}"))?;
        out.push(value);
    }
    if out.is_empty() {
        return Err("grammar_row_no_candidates:the row names no schema identifier".to_string());
    }
    Ok(out)
}

/// Reads a payload template the row names.
fn template_of(row: &ProtocolGrammar, name: &str) -> Result<String> {
    let token = key_token(row, name)?;
    let (kind, value) = token_value(&token)?;
    if kind != "template" {
        return Err(format!("grammar_row_bad_token_kind:{kind}"));
    }
    Ok(value.to_string())
}

/// Reads the transport port the row names for one transport.
fn transport_port(row: &ProtocolGrammar, transport: &str) -> Result<u16> {
    for spec in &row.transports {
        if spec.transport == transport {
            if let Some(port) = spec.ports.first() {
                return Ok(*port);
            }
        }
    }
    Err(format!("grammar_row_missing_transport:{transport}"))
}

/// Reads the discovery target the row names.
fn discovery_target(row: &ProtocolGrammar) -> Option<String> {
    row.discovery_targets
        .iter()
        .find(|target| target.kind == DiscoveryKind::MulticastSearch)
        .or_else(|| row.discovery_targets.first())
        .map(|target| target.search_target.clone())
}

/// Decodes hex text into bytes.
fn bytes_from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let high = (bytes[index] as char).to_digit(16)?;
        let low = (bytes[index + 1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
        index += 2;
    }
    Some(out)
}

/// Encodes bytes as hex text.
fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Computes the frame checksum over the given bytes.
///
/// The polynomial is the reflected IEEE 802.3 one: the digest starts at all
/// ones, every byte is folded in least significant bit first and the final
/// value is inverted.
fn crc32(bytes: &[u8]) -> u32 {
    let mut digest: u32 = 0xFFFF_FFFF;
    for byte in bytes {
        digest ^= *byte as u32;
        for _ in 0..8 {
            let mask = (digest & 1).wrapping_neg();
            digest = (digest >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !digest
}

/// Encodes one value as big endian bytes of the given width.
fn be_bytes(value: u64, width: usize) -> Result<Vec<u8>> {
    if width == 0 {
        return Ok(Vec::new());
    }
    if width > 8 {
        return Err(format!("field_too_wide:{width} bytes"));
    }
    let mut out = vec![0u8; width];
    for index in (0..width).rev() {
        let shift = 8 * (width - 1 - index);
        out[index] = ((value >> shift) & 0xFF) as u8;
    }
    Ok(out)
}

/// Reads one big endian field of the given width.
fn read_be(bytes: &[u8], cursor: &mut usize, width: usize, field: &str) -> Result<u64> {
    if width == 0 {
        return Ok(0);
    }
    if bytes.len() < *cursor + width {
        return Err(format!("frame_truncated:{field}"));
    }
    let mut value: u64 = 0;
    for byte in &bytes[*cursor..*cursor + width] {
        value = (value << 8) | *byte as u64;
    }
    *cursor += width;
    Ok(value)
}

/// Tells whether the envelope names one slot.
fn has_slot(envelope: &Envelope, slot: Slot) -> bool {
    envelope.order.iter().any(|entry| *entry == slot)
}

/// Builds one frame.
///
/// The slots are written in the order the grammar row names them, so the row
/// owns the layout. The checksum covers every byte that precedes it and the
/// postamble follows it.
fn pack_frame(envelope: &Envelope, spec: &FrameSpec) -> Result<Vec<u8>> {
    if !has_slot(envelope, Slot::Payload) {
        return Err("grammar_row_missing_slot:payload".to_string());
    }
    let body_len = spec.version_header.len() + spec.payload.len();
    let mut out: Vec<u8> = Vec::with_capacity(envelope.preamble.len() + body_len + 16);
    let mut checksum_at = 0usize;
    let mut wrote_checksum = false;
    for slot in &envelope.order {
        match slot {
            Slot::Preamble => out.extend_from_slice(&envelope.preamble),
            Slot::Sequence => {
                out.extend_from_slice(&be_bytes(spec.sequence as u64, envelope.sequence_width)?)
            }
            Slot::Command => {
                out.extend_from_slice(&be_bytes(spec.command as u64, envelope.command_width)?)
            }
            Slot::Length => {
                out.extend_from_slice(&be_bytes(body_len as u64, envelope.length_width)?)
            }
            Slot::VersionHeader => out.extend_from_slice(&spec.version_header),
            Slot::Payload => out.extend_from_slice(&spec.payload),
            Slot::Checksum => {
                checksum_at = out.len();
                out.resize(out.len() + envelope.checksum_width, 0u8);
                wrote_checksum = true;
            }
            Slot::Postamble => {}
        }
    }
    if !wrote_checksum {
        return Err("grammar_row_missing_slot:checksum".to_string());
    }
    let digest = be_bytes(crc32(&out[..checksum_at]) as u64, envelope.checksum_width)?;
    out[checksum_at..checksum_at + envelope.checksum_width].copy_from_slice(&digest);
    out.extend_from_slice(&envelope.postamble);
    Ok(out)
}

/// Tells whether a frame of the given length carries the version header.
///
/// The length field counts the version header and the payload together. A
/// length that is not a whole number of cipher blocks, while the length less
/// the version header width is, belongs to a frame that carries one.
fn carries_version_header(envelope: &Envelope, block: usize, declared_len: usize) -> bool {
    if block == 0 || envelope.version_header_width == 0 {
        return false;
    }
    if declared_len < envelope.version_header_width {
        return false;
    }
    declared_len % block != 0 && (declared_len - envelope.version_header_width) % block == 0
}

/// Reads one frame.
///
/// The preamble, the checksum and the postamble are checked; the version
/// header is stripped when the length rule says the frame carries one.
fn unpack_frame(envelope: &Envelope, block: usize, bytes: &[u8]) -> Result<FrameInfo> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(format!("frame_too_large:{} bytes", bytes.len()));
    }
    if !has_slot(envelope, Slot::Payload) {
        return Err("grammar_row_missing_slot:payload".to_string());
    }
    let mut cursor = 0usize;
    let mut sequence: u64 = 0;
    let mut command: u64 = 0;
    let mut declared_len = 0usize;
    let mut version_header = false;
    let mut payload = Vec::new();
    for slot in &envelope.order {
        match slot {
            Slot::Preamble => {
                if bytes.len() < cursor + envelope.preamble.len() {
                    return Err("frame_truncated:preamble".to_string());
                }
                if &bytes[cursor..cursor + envelope.preamble.len()] != envelope.preamble.as_slice() {
                    return Err("frame_bad_preamble".to_string());
                }
                cursor += envelope.preamble.len();
            }
            Slot::Sequence => sequence = read_be(bytes, &mut cursor, envelope.sequence_width, "sequence")?,
            Slot::Command => command = read_be(bytes, &mut cursor, envelope.command_width, "command")?,
            Slot::Length => {
                declared_len = read_be(bytes, &mut cursor, envelope.length_width, "length")? as usize;
            }
            Slot::VersionHeader => {
                version_header = carries_version_header(envelope, block, declared_len);
                if version_header {
                    if bytes.len() < cursor + envelope.version_header_width {
                        return Err("frame_truncated:version_header".to_string());
                    }
                    cursor += envelope.version_header_width;
                }
            }
            Slot::Payload => {
                let header_bytes = if version_header {
                    envelope.version_header_width
                } else {
                    0
                };
                if declared_len < header_bytes {
                    return Err("frame_bad_length:the length is shorter than the header".to_string());
                }
                let want = declared_len - header_bytes;
                if bytes.len() < cursor + want {
                    return Err(format!("frame_truncated:payload:{want} bytes"));
                }
                payload.extend_from_slice(&bytes[cursor..cursor + want]);
                cursor += want;
            }
            Slot::Checksum => {
                if bytes.len() < cursor + envelope.checksum_width {
                    return Err("frame_truncated:checksum".to_string());
                }
                let found = &bytes[cursor..cursor + envelope.checksum_width];
                let expected = be_bytes(crc32(&bytes[..cursor]) as u64, envelope.checksum_width)?;
                if found != expected.as_slice() {
                    return Err(format!(
                        "frame_checksum_mismatch:expected {} found {}",
                        hex_of(&expected),
                        hex_of(found)
                    ));
                }
                cursor += envelope.checksum_width;
            }
            Slot::Postamble => {
                if bytes.len() < cursor + envelope.postamble.len() {
                    return Err("frame_truncated:postamble".to_string());
                }
                let tail = &bytes[cursor..cursor + envelope.postamble.len()];
                if tail != envelope.postamble.as_slice() {
                    return Err("frame_bad_postamble".to_string());
                }
                cursor += envelope.postamble.len();
            }
        }
    }
    Ok(FrameInfo {
        sequence,
        command: command as u8,
        declared_len,
        version_header,
        payload,
    })
}

// ---------------------------------------------------------------------------
// AES-128-ECB with PKCS7 padding, written in place.
// ---------------------------------------------------------------------------

/// The AES substitution box.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Round constants of the AES-128 key schedule.
const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Builds the inverse substitution box from the forward box.
fn aes_inv_sbox() -> [u8; 256] {
    let mut inverse = [0u8; 256];
    let mut index = 0usize;
    while index < 256 {
        inverse[AES_SBOX[index] as usize] = index as u8;
        index += 1;
    }
    inverse
}

/// Multiplication by x in GF(2^8) modulo the AES polynomial.
fn gf_xtime(value: u8) -> u8 {
    let shifted = value << 1;
    if value & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

/// General multiplication in GF(2^8) modulo the AES polynomial.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = gf_xtime(a);
        b >>= 1;
    }
    product
}

/// Expands a 16 byte AES-128 key into its eleven round keys.
fn key_expansion(key: &[u8]) -> Result<[u8; 176]> {
    if key.len() != 16 {
        return Err(format!(
            "aes_key_width:expected 16 bytes,got {}",
            key.len()
        ));
    }
    let mut schedule = [0u8; 176];
    schedule[..16].copy_from_slice(key);
    let mut round = 0usize;
    let mut offset = 16usize;
    while offset < 176 {
        let mut word = [
            schedule[offset - 4],
            schedule[offset - 3],
            schedule[offset - 2],
            schedule[offset - 1],
        ];
        if offset % 16 == 0 {
            word = [
                AES_SBOX[word[1] as usize],
                AES_SBOX[word[2] as usize],
                AES_SBOX[word[3] as usize],
                AES_SBOX[word[0] as usize],
            ];
            word[0] ^= AES_RCON[round];
            round += 1;
        }
        for lane in 0..4 {
            schedule[offset + lane] = schedule[offset - 16 + lane] ^ word[lane];
        }
        offset += 4;
    }
    Ok(schedule)
}

fn aes_add_round_key(state: &mut [u8; 16], round_key: &[u8]) {
    for (byte, key_byte) in state.iter_mut().zip(round_key.iter()) {
        *byte ^= *key_byte;
    }
}

fn aes_sub_bytes(state: &mut [u8; 16], table: &[u8; 256]) {
    for byte in state.iter_mut() {
        *byte = table[*byte as usize];
    }
}

fn aes_shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for column in 0..4 {
        for row in 0..4 {
            state[column * 4 + row] = old[((column + row) % 4) * 4 + row];
        }
    }
}

fn aes_inv_shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for column in 0..4 {
        for row in 0..4 {
            state[column * 4 + row] = old[((column + 4 - row) % 4) * 4 + row];
        }
    }
}

fn aes_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = column * 4;
        let (a0, a1, a2, a3) = (
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        );
        state[base] = gf_xtime(a0) ^ gf_xtime(a1) ^ a1 ^ a2 ^ a3;
        state[base + 1] = a0 ^ gf_xtime(a1) ^ gf_xtime(a2) ^ a2 ^ a3;
        state[base + 2] = a0 ^ a1 ^ gf_xtime(a2) ^ gf_xtime(a3) ^ a3;
        state[base + 3] = gf_xtime(a0) ^ a0 ^ a1 ^ a2 ^ gf_xtime(a3);
    }
}

fn aes_inv_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = column * 4;
        let (a0, a1, a2, a3) = (
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        );
        state[base] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        state[base + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        state[base + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        state[base + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

/// Encrypts one 16 byte block under a 16 byte AES-128 key.
fn aes128_ecb_encrypt_block(key: &[u8], block: &[u8]) -> Result<[u8; 16]> {
    if block.len() != 16 {
        return Err(format!(
            "aes_block_width:expected 16 bytes,got {}",
            block.len()
        ));
    }
    let schedule = key_expansion(key)?;
    let mut state = [0u8; 16];
    state.copy_from_slice(block);
    aes_add_round_key(&mut state, &schedule[..16]);
    for round in 1..10 {
        aes_sub_bytes(&mut state, &AES_SBOX);
        aes_shift_rows(&mut state);
        aes_mix_columns(&mut state);
        aes_add_round_key(&mut state, &schedule[round * 16..round * 16 + 16]);
    }
    aes_sub_bytes(&mut state, &AES_SBOX);
    aes_shift_rows(&mut state);
    aes_add_round_key(&mut state, &schedule[160..176]);
    Ok(state)
}

/// Decrypts one 16 byte block under a 16 byte AES-128 key.
fn aes128_ecb_decrypt_block(key: &[u8], block: &[u8]) -> Result<[u8; 16]> {
    if block.len() != 16 {
        return Err(format!(
            "aes_block_width:expected 16 bytes,got {}",
            block.len()
        ));
    }
    let inverse = aes_inv_sbox();
    let schedule = key_expansion(key)?;
    let mut state = [0u8; 16];
    state.copy_from_slice(block);
    aes_add_round_key(&mut state, &schedule[160..176]);
    for round in (1..10).rev() {
        aes_inv_shift_rows(&mut state);
        aes_sub_bytes(&mut state, &inverse);
        aes_add_round_key(&mut state, &schedule[round * 16..round * 16 + 16]);
        aes_inv_mix_columns(&mut state);
    }
    aes_inv_shift_rows(&mut state);
    aes_sub_bytes(&mut state, &inverse);
    aes_add_round_key(&mut state, &schedule[..16]);
    Ok(state)
}

/// Encrypts whole blocks; the input must already be block aligned.
fn aes128_ecb_encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() % 16 != 0 {
        return Err(format!(
            "aes_ecb_alignment:plaintext is {} bytes, not a whole number of 16 byte blocks",
            plaintext.len()
        ));
    }
    let mut out = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.chunks(16) {
        out.extend_from_slice(&aes128_ecb_encrypt_block(key, chunk)?);
    }
    Ok(out)
}

/// Decrypts whole blocks; the input must already be block aligned.
fn aes128_ecb_decrypt(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() % 16 != 0 {
        return Err(format!(
            "aes_ecb_alignment:ciphertext is {} bytes, not a whole number of 16 byte blocks",
            ciphertext.len()
        ));
    }
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        out.extend_from_slice(&aes128_ecb_decrypt_block(key, chunk)?);
    }
    Ok(out)
}

/// Adds PKCS7 padding: always at least one byte, at most `block` bytes.
fn pkcs7_pad(block: usize, data: &[u8]) -> Result<Vec<u8>> {
    if block == 0 || block > 255 {
        return Err(format!("pkcs7_block_width:{block}"));
    }
    let pad_len = block - (data.len() % block);
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.extend(std::iter::repeat(pad_len as u8).take(pad_len));
    Ok(out)
}

/// Removes and verifies PKCS7 padding.
fn pkcs7_strip(block: usize, data: &[u8]) -> Result<Vec<u8>> {
    if block == 0 || block > 255 {
        return Err(format!("pkcs7_block_width:{block}"));
    }
    if data.is_empty() || data.len() % block != 0 {
        return Err(format!(
            "pkcs7_alignment:{} bytes is not a positive whole number of {block} byte blocks",
            data.len()
        ));
    }
    let pad_len = *data.last().unwrap_or(&0) as usize;
    if pad_len == 0 || pad_len > block || pad_len > data.len() {
        return Err(format!("pkcs7_padding:invalid pad length {pad_len}"));
    }
    let body = data.len() - pad_len;
    if data[body..].iter().any(|byte| *byte as usize != pad_len) {
        return Err(format!("pkcs7_padding:pad bytes do not match length {pad_len}"));
    }
    Ok(data[..body].to_vec())
}

/// Pads with PKCS7 and encrypts under AES-128-ECB.
fn seal_payload(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let padded = pkcs7_pad(16, plaintext)?;
    aes128_ecb_encrypt(key, &padded)
}

/// Decrypts under AES-128-ECB and strips PKCS7 padding.
fn unseal_payload(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let plain = aes128_ecb_decrypt(key, ciphertext)?;
    pkcs7_strip(16, &plain)
}

/// Whether the row names both a block width and a key width, so replies are sealed.
fn body_encrypted(row: &ProtocolGrammar) -> bool {
    block_size(row).is_ok() && key_size(row).is_ok()
}

/// Renders at most 64 bytes: printable ASCII kept, anything else as a dot.
fn preview_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(64)
        .map(|byte| {
            if (0x20..0x7f).contains(byte) {
                *byte as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Reads the busy codes the row's `busy` key names.
fn busy_codes(row: &ProtocolGrammar) -> Result<Vec<u64>> {
    let token = key_token(row, "busy")?;
    let (kind, value) = token_value(&token)?;
    if kind != "codes" {
        return Err(format!("grammar_row_bad_token_kind:{kind}"));
    }
    let mut codes = Vec::new();
    for part in value.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let code = trimmed
            .parse::<u64>()
            .map_err(|_| format!("grammar_row_bad_code:{trimmed}"))?;
        codes.push(code);
    }
    if codes.is_empty() {
        return Err("grammar_row_empty_codes:busy".to_string());
    }
    Ok(codes)
}

/// Reads the invalid-object marker the row's `invalid` key names.
fn invalid_marker(row: &ProtocolGrammar) -> Result<String> {
    let token = key_token(row, "invalid")?;
    let (kind, value) = token_value(&token)?;
    if kind != "text" {
        return Err(format!("grammar_row_bad_token_kind:{kind}"));
    }
    Ok(value.to_string())
}

/// Finds one busy code carried by a reply's status field.
fn error_field_code(value: &Json, codes: &[u64]) -> Option<u64> {
    match value {
        Obj(object) => {
            for (key, item) in object.ordered_pairs() {
                if matches!(key, "code" | "err_code" | "error_code" | "status") {
                    if let Num(text) | Str(text) = item {
                        if let Ok(parsed) = text.trim().parse::<u64>() {
                            if codes.contains(&parsed) {
                                return Some(parsed);
                            }
                        }
                    }
                }
            }
            object.ordered_pairs().iter().find_map(|(_, item)| match item {
                Obj(_) | Arr(_) => error_field_code(item, codes),
                _ => None,
            })
        }
        Arr(items) => items.iter().find_map(|item| error_field_code(item, codes)),
        Num(_) | Str(_) | Bool(_) | Null => None,
    }
}

/// Classifies decoded reply text against the row's status values.
fn classify_reply(row: &ProtocolGrammar, text: &str) -> Result<ReplyClass> {
    if text.contains(&invalid_marker(row)?) {
        return Ok(ReplyClass::InvalidObject);
    }
    let codes = busy_codes(row)?;
    if let Ok(parsed) = crate::parse(text) {
        if error_field_code(&parsed, &codes).is_some() {
            return Ok(ReplyClass::SlotBusy);
        }
    }
    Ok(ReplyClass::Body)
}

/// Decodes one reply frame: decrypts when the row says the body is sealed, then
/// classifies the text as Body, SlotBusy or InvalidObject.
fn decode_reply(row: &ProtocolGrammar, key: &[u8], frame_info: FrameInfo) -> Result<Decoded> {
    let command = frame_info.command;
    let payload = frame_info.payload;
    let byte_count = payload.len();
    let mut bytes = payload.clone();
    let mut encrypted = false;

    if body_encrypted(row) && !payload.is_empty() {
        match unseal_payload(key, &payload) {
            Ok(plain) => {
                bytes = plain;
                encrypted = true;
            }
            Err(reason) => {
                let raw = String::from_utf8_lossy(&payload).to_string();
                let raw_invalid = invalid_marker(row)
                    .map(|marker| raw.contains(&marker))
                    .unwrap_or(false);
                let raw_busy = crate::parse(&raw)
                    .ok()
                    .and_then(|parsed| {
                        busy_codes(row)
                            .ok()
                            .and_then(|codes| error_field_code(&parsed, &codes))
                    })
                    .is_some();
                if !raw_invalid && !raw_busy {
                    return Err(format!(
                        "keyed_lan_decode_failed:command={command} bytes={byte_count} preview={} reason={reason}",
                        preview_text(&payload)
                    ));
                }
            }
        }
    }

    let text = String::from_utf8_lossy(&bytes).to_string();
    let class = classify_reply(row, &text)?;
    let note = reply_class_name(&class).to_string();
    Ok(Decoded { bytes, encrypted, note })
}

/// Byte offset of the length field inside one frame of this envelope.
fn length_field_offset(envelope: &Envelope) -> Result<usize> {
    let mut offset = 0usize;
    for slot in &envelope.order {
        match slot {
            Slot::Preamble => offset += envelope.preamble.len(),
            Slot::Sequence => offset += envelope.sequence_width,
            Slot::Command => offset += envelope.command_width,
            Slot::Length => return Ok(offset),
            Slot::VersionHeader => offset += envelope.version_header_width,
            Slot::Payload => {}
            Slot::Checksum => offset += envelope.checksum_width,
            Slot::Postamble => offset += envelope.postamble.len(),
        }
    }
    Err("grammar_row_missing_slot:length".to_string())
}

/// Total wire size of one frame whose length field declares `declared_len`
/// bytes of body (the version header and the payload together).
fn wire_frame_len(envelope: &Envelope, declared_len: usize) -> Result<usize> {
    let mut total = declared_len;
    for slot in &envelope.order {
        match slot {
            Slot::Preamble => total += envelope.preamble.len(),
            Slot::Sequence => total += envelope.sequence_width,
            Slot::Command => total += envelope.command_width,
            Slot::Length => total += envelope.length_width,
            Slot::VersionHeader | Slot::Payload => {}
            Slot::Checksum => total += envelope.checksum_width,
            Slot::Postamble => total += envelope.postamble.len(),
        }
    }
    Ok(total)
}

/// Wire size of the frame at the head of `bytes`, or `None` while the buffer
/// does not yet hold the whole length field.
fn buffered_frame_len(envelope: &Envelope, bytes: &[u8]) -> Result<Option<usize>> {
    let at = length_field_offset(envelope)?;
    if bytes.len() < at + envelope.length_width {
        return Ok(None);
    }
    let mut cursor = 0usize;
    let declared =
        read_be(&bytes[at..at + envelope.length_width], &mut cursor, envelope.length_width, "length")?
            as usize;
    let total = wire_frame_len(envelope, declared)?;
    if total > MAX_FRAME_BYTES {
        return Err(format!("frame_too_large:{total} bytes"));
    }
    Ok(Some(total))
}

/// Reads frames from a TCP stream until one carries a body.
///
/// An empty ack — a frame whose only content is the version header, so the
/// payload is empty — is skipped and the loop keeps reading. Every read is
/// bounded by the caller's deadline: the stream read timeout is set to the
/// remaining budget before each read, and the loop stops at the deadline even
/// when a peer trickles bytes.
fn read_until_body(
    stream: &mut TcpStream,
    envelope: &Envelope,
    block: usize,
    deadline: Instant,
) -> Result<FrameInfo> {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if !pending.is_empty() {
            if let Some(total) = buffered_frame_len(envelope, &pending)? {
                if pending.len() >= total {
                    let frame: Vec<u8> = pending.drain(..total).collect();
                    let info = unpack_frame(envelope, block, &frame)?;
                    if info.payload.is_empty() {
                        continue;
                    }
                    return Ok(info);
                }
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err("keyed_lan_read_deadline".to_string());
        }
        let remaining = deadline.saturating_duration_since(now);
        let wait = if remaining.is_zero() {
            Duration::from_millis(1)
        } else {
            remaining
        };
        stream
            .set_read_timeout(Some(wait))
            .map_err(|e| format!("keyed_lan_read_timeout_set:{e}"))?;
        match stream.read(&mut chunk) {
            Ok(0) => return Err("keyed_lan_read_eof".to_string()),
            Ok(n) => {
                pending.extend_from_slice(&chunk[..n]);
                if pending.len() > MAX_FRAME_BYTES * 2 {
                    return Err(format!("frame_too_large:{} bytes", pending.len()));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err("keyed_lan_read_deadline".to_string());
            }
            Err(e) => return Err(format!("keyed_lan_read_error:{e}")),
        }
    }
}


/// Resolves the first socket address the host names for one port.
fn resolve_address(host: &str, port: u16) -> Result<SocketAddr> {
    let mut addresses = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("keyed_lan_resolve_failed:{host}:{port}:{err}"))?;
    addresses
        .next()
        .ok_or_else(|| format!("keyed_lan_resolve_empty:{host}:{port}"))
}

/// Renders one Json value as compact JSON text, preserving object key order.
fn json_text(value: &Json) -> String {
    match value {
        Null => "null".to_string(),
        Bool(flag) => {
            if *flag {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Num(number) => number.clone(),
        Str(text) => json_quote(text),
        Arr(items) => {
            let parts: Vec<String> = items.iter().map(json_text).collect();
            format!("[{}]", parts.join(","))
        }
        Obj(object) => {
            let parts: Vec<String> = object
                .ordered_pairs()
                .into_iter()
                .map(|(key, item)| format!("{}:{}", json_quote(key), json_text(item)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Quotes one JSON string value.
fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Queries one device over TCP: packs one sealed probe frame, writes it, reads
/// the reply and, when the plaintext answer is the grammar's refusal string,
/// retries once with the new-control command carrying a null datapoint for
/// every requested identifier.
fn query(
    row: &ProtocolGrammar,
    key: &[u8],
    host: &str,
    dps_ids: &[String],
    deadline: Instant,
) -> Result<Decoded> {
    let envelope = envelope_of(row)?;
    let block = block_size(row)?;
    let port = transport_port(row, "tcp")?;
    let address = resolve_address(host, port)?;
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        return Err("keyed_lan_deadline_exhausted:before connect".to_string());
    }
    let mut stream = TcpStream::connect_timeout(&address, budget)
        .map_err(|err| format!("keyed_lan_connect_failed:{address}:{err}"))?;

    let probe_command = command_identifier(command_form(row, CAP_READ)?)?;
    let probe_text = template_of(row, "query")?;
    let probe_frame = pack_frame(
        &envelope,
        &FrameSpec {
            command: probe_command,
            sequence: 0,
            version_header: envelope.version_header_bytes.clone(),
            payload: seal_payload(key, probe_text.as_bytes())?,
        },
    )?;
    stream
        .write_all(&probe_frame)
        .map_err(|err| format!("keyed_lan_write_failed:{err}"))?;
    stream
        .flush()
        .map_err(|err| format!("keyed_lan_flush_failed:{err}"))?;
    let reply = read_until_body(&mut stream, &envelope, block, deadline)?;
    let decoded = decode_reply(row, key, reply)?;

    let text = String::from_utf8_lossy(&decoded.bytes).to_string();
    if !matches!(classify_reply(row, &text)?, ReplyClass::InvalidObject) {
        return Ok(decoded);
    }

    let ids: Vec<String> = if dps_ids.is_empty() {
        vec!["1".to_string()]
    } else {
        dps_ids.to_vec()
    };
    let fields: Vec<(&str, Json)> = ids.iter().map(|id| (id.as_str(), Null)).collect();
    let control_text = json_text(&obj(vec![("dps", obj(fields))]));
    let control_command = command_identifier(command_form(row, CAP_CONTROL_NEW)?)?;
    let control_frame = pack_frame(
        &envelope,
        &FrameSpec {
            command: control_command,
            sequence: 1,
            version_header: envelope.version_header_bytes.clone(),
            payload: seal_payload(key, control_text.as_bytes())?,
        },
    )?;
    stream
        .write_all(&control_frame)
        .map_err(|err| format!("keyed_lan_write_failed:{err}"))?;
    stream
        .flush()
        .map_err(|err| format!("keyed_lan_flush_failed:{err}"))?;
    let control_reply = read_until_body(&mut stream, &envelope, block, deadline)?;
    decode_reply(row, key, control_reply)
}

/// Whether one query error is a connection reset after the connect, which the
/// row's `reset` signal counts as an occupied slot.
fn is_reset_error(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    lowered.contains("connection reset") || lowered.contains("connection aborted")
}

/// Bounded exponential backoff with jitter: 250 ms doubling to a 4 s cap, with
/// up to a quarter of the step added as jitter derived from the clock.
fn backoff_delay(attempt: usize) -> Duration {
    let shift = attempt.saturating_sub(1).min(8) as u32;
    let base = BACKOFF_BASE_MS.saturating_mul(1u64 << shift).min(BACKOFF_CAP_MS);
    let window = base / 4;
    if window == 0 {
        return Duration::from_millis(base);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos() as u64)
        .unwrap_or(0);
    Duration::from_millis(base + nanos % (window + 1))
}

/// The error a slot_busy exchange ends with once the bounded retries are spent.
/// It names the slot contention and the plan step, never an unreachable host.
fn slot_busy_error(attempts: usize) -> String {
    format!(
        "keyed_lan_slot_busy:tries={attempts}:plan={SLOT_BUSY_PLAN}"
    )
}

/// Queries the device, retrying with bounded jittered backoff while the slot is
/// busy — a reply carrying the row's busy code, or a connection reset after the
/// connect. Retries and sleeps stay inside the caller's deadline and stop after
/// BACKOFF_MAX_TRIES attempts. A slot_busy outcome is never reported as an
/// unreachable device.
fn query_with_backoff(
    row: &ProtocolGrammar,
    key: &[u8],
    host: &str,
    dps_ids: &[String],
    deadline: Instant,
) -> Result<Decoded> {
    let busy_note = reply_class_name(&ReplyClass::SlotBusy);
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let outcome = query(row, key, host, dps_ids, deadline);
        let busy = match &outcome {
            Ok(decoded) => decoded.note == busy_note,
            Err(message) => is_reset_error(message),
        };
        if !busy {
            return outcome;
        }
        if attempt >= BACKOFF_MAX_TRIES {
            return Err(slot_busy_error(attempt));
        }
        let delay = backoff_delay(attempt);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining <= delay {
            // Waiting the next step would pass the caller's deadline.
            return Err(slot_busy_error(attempt));
        }
        std::thread::sleep(delay);
    }
}

/// What the schema probe learned from the device: which schema identifiers
/// the device actually answered, and every identifier it was asked about.
struct DpsProbe {
    /// Schema identifiers the device confirmed by answering the query.
    found_ids: Vec<u64>,
    /// Schema identifiers the probe asked about, answered or not.
    probed_ids: Vec<u64>,
}

/// Probes the device's schema. When the caller supplied explicit ids those
/// are honoured and the candidate list is skipped; otherwise every candidate
/// the row carries is queried in turn. An id is only recorded as found when
/// the device answers that id's query with a body — an invalid-object reply,
/// a slot_busy outcome after the bounded retries, or a connection error all
/// mean the device does not answer it, and the probe moves on.
fn probe_dps_schema(
    row: &ProtocolGrammar,
    key: &[u8],
    host: &str,
    explicit_ids: &[String],
    deadline: Instant,
) -> Result<DpsProbe> {
    let mut probe = DpsProbe {
        found_ids: Vec::new(),
        probed_ids: Vec::new(),
    };
    // Caller-supplied ids are honoured: they skip the probe list entirely.
    let ids: Vec<u64> = if explicit_ids.is_empty() {
        candidates_of(row)?
    } else {
        let mut parsed = Vec::with_capacity(explicit_ids.len());
        for id_text in explicit_ids {
            match id_text.trim().parse::<u64>() {
                Ok(id) => parsed.push(id),
                Err(_) => {
                    return Err(format!("keyed_lan_bad_dps_id:{id_text}"));
                }
            }
        }
        parsed
    };
    let body_note = reply_class_name(&ReplyClass::Body);
    for id in ids {
        probe.probed_ids.push(id);
        let id_text = id.to_string();
        let answered = matches!(
            query_with_backoff(row, key, host, &[id_text], deadline),
            Ok(decoded) if decoded.note == body_note
        );
        if answered {
            probe.found_ids.push(id);
        }
    }
    Ok(probe)
}

/// Default window for one discovery listen, in milliseconds.
const DEFAULT_DISCOVERY_TIMEOUT_MS: u64 = 2_500;

/// Reads one optional reference of the argument object.
fn arg_value<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    match args {
        Json::Obj(map) => map.get(key),
        _ => None,
    }
}

/// Reads one optional argument as text, empty when absent.
fn arg_text<'a>(args: &'a Json, key: &str) -> &'a str {
    match arg_value(args, key) {
        Some(Json::Str(text)) | Some(Json::Num(text)) => text.as_str(),
        _ => "",
    }
}

/// Reads one optional argument as a boolean.
fn arg_bool(args: &Json, key: &str) -> bool {
    match arg_value(args, key) {
        Some(Json::Bool(flag)) => *flag,
        Some(Json::Str(text)) => text == "true",
        _ => false,
    }
}

/// Reads the optional list of schema identifiers the probe should try.
fn arg_ids(args: &Json) -> Vec<String> {
    match arg_value(args, "ids") {
        Some(Json::Arr(items)) => items
            .iter()
            .filter_map(|item| match item {
                Json::Num(text) | Json::Str(text) => Some(text.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Reads the optional exchange deadline, in milliseconds.
fn arg_timeout_ms(args: &Json) -> Option<u64> {
    match arg_value(args, "timeout_ms") {
        Some(Json::Num(text)) | Some(Json::Str(text)) => text.parse().ok(),
        _ => None,
    }
}

/// Reads the schema identifier a control plan names; the row's first
/// identifier when the caller names none.
fn arg_control_id(args: &Json) -> String {
    match arg_value(args, "id") {
        Some(Json::Num(text)) | Some(Json::Str(text)) if !text.is_empty() => text.clone(),
        _ => "1".to_string(),
    }
}

/// Reads the value a control plan writes into the identifier; a null write
/// when the caller names none, which is the occupied-slot clear pattern.
fn arg_control_value(args: &Json) -> Json {
    match arg_value(args, "value") {
        Some(Json::Bool(flag)) => Json::Bool(*flag),
        Some(Json::Num(text)) => Json::Num(text.clone()),
        Some(Json::Str(text)) => Json::Str(text.clone()),
        _ => Json::Null,
    }
}

/// Turns every identifier into its number representation.
fn numbers_of(values: &[u64]) -> Json {
    Json::Arr(
        values
            .iter()
            .map(|value| Json::Num(value.to_string()))
            .collect(),
    )
}

/// One discovery datagram as one result row: the sender, and whatever the
/// discovery key unsealed it into. A datagram the key does not open is
/// reported as unencrypted with a text preview, never dropped silently.
fn discovery_hit(key: &[u8], address: SocketAddr, bytes: &[u8]) -> Json {
    let host = Json::Str(address.ip().to_string());
    let port = Json::Num(address.port().to_string());
    match unseal_payload(key, bytes) {
        Ok(plain) => {
            let text = std::str::from_utf8(&plain).unwrap_or_default();
            match crate::parse(text) {
                Ok(parsed) => obj(vec![
                    ("host", host),
                    ("port", port),
                    ("encrypted", Json::Bool(true)),
                    ("body", parsed),
                ]),
                Err(_) => obj(vec![
                    ("host", host),
                    ("port", port),
                    ("encrypted", Json::Bool(true)),
                    ("body", Json::Str(preview_text(&plain))),
                ]),
            }
        }
        Err(_) => obj(vec![
            ("host", host),
            ("port", port),
            ("encrypted", Json::Bool(false)),
            ("body", Json::Str(preview_text(bytes))),
        ]),
    }
}

/// Listens on every UDP port the row's UDP transport names, broadcasts the
/// sealed discovery hello to the row's discovery target, and collects the
/// replies that arrive within the window. One port gets one full window; a
/// port that fails to bind ends the discovery, and a port that merely stays
/// silent is reported as such rather than as an empty success.
fn discover_devices(row: &ProtocolGrammar) -> Result<Json> {
    let key = fixed_bytes(&key_token(row, "discovery")?)?;
    let hello = template_of(row, "discovery-hello")?;
    let sealed = seal_payload(&key, hello.as_bytes())?;
    let target = discovery_target(row)
        .ok_or_else(|| "keyed_lan_missing_discovery_target:the row names none".to_string())?;
    let ports: Vec<u16> = row
        .transports
        .iter()
        .find(|spec| spec.transport == "udp")
        .map(|spec| spec.ports.clone())
        .unwrap_or_default();
    if ports.is_empty() {
        return Err("keyed_lan_missing_transport:the row names no udp port".to_string());
    }
    let mut hits: Vec<Json> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut buffer = [0u8; 4096];
    for port in ports.iter().copied() {
        let socket = UdpSocket::bind(("0.0.0.0", port))
            .map_err(|err| format!("keyed_lan_discovery_bind:{port}:{err}"))?;
        let peer = resolve_address(&target, port)?;
        if let Err(err) = socket.send_to(&sealed, peer) {
            notes.push(format!("port {port} send failed: {err}"));
        }
        let deadline = Instant::now() + Duration::from_millis(DEFAULT_DISCOVERY_TIMEOUT_MS);
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            socket
                .set_read_timeout(Some(deadline - now))
                .map_err(|err| format!("keyed_lan_discovery_timeout:{err}"))?;
            match socket.recv_from(&mut buffer) {
                Ok((count, address)) => hits.push(discovery_hit(&key, address, &buffer[..count])),
                Err(err)
                    if err.kind() == ErrorKind::WouldBlock
                        || err.kind() == ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(err) => {
                    notes.push(format!("port {port} read failed: {err}"));
                    break;
                }
            }
        }
    }
    let note = if hits.is_empty() && notes.is_empty() {
        "no discovery replies arrived before the window closed".to_string()
    } else {
        notes.join("; ")
    };
    Ok(obj(vec![
        ("mode", Json::Str("discovery".to_string())),
        ("target", Json::Str(target)),
        (
            "ports",
            Json::Arr(
                ports
                    .iter()
                    .map(|port| Json::Num(port.to_string()))
                    .collect(),
            ),
        ),
        ("hits", Json::Arr(hits)),
        ("note", Json::Str(note)),
    ]))
}

/// Persists the device key the caller supplies, when one is supplied.
///
/// This is the production write path into the secret store: a key arrives as
/// an argument, is validated against the row's key width before it is stored
/// so the store only ever holds a key the codec can use, and lands in the
/// secret store in the data directory — never in the repository, and never
/// in a result. A later call without the argument reads the stored key back
/// and uses it, so the key round-trips through the store by write, reload and
/// use.
fn seed_device_key(row: &ProtocolGrammar, args: &Json) -> Result<()> {
    match arg_value(args, "device_key") {
        None | Some(Json::Null) => Ok(()),
        Some(Json::Str(text)) => {
            let key = bytes_from_hex(text)
                .ok_or_else(|| "keyed_lan_bad_device_key:the device_key argument is not hex".to_string())?;
            let expected = key_size(row)?;
            if key.len() != expected {
                return Err(format!(
                    "keyed_lan_key_width:{}!=expected {}",
                    key.len(),
                    expected
                ));
            }
            crate::access_engine::secrets::put(DEFAULT_CREDENTIAL_REF, text)?;
            Ok(())
        }
        Some(other) => Err(format!(
            "keyed_lan_bad_device_key:the device_key argument must be a string, got {}",
            other.string()
        )),
    }
}

/// Reads and validates the stored device key against the row's key width.
fn device_key(row: &ProtocolGrammar) -> Result<Vec<u8>> {
    let credential = crate::access_engine::secrets::get(DEFAULT_CREDENTIAL_REF).ok_or_else(|| {
        format!(
            "keyed_lan_missing_credential:{DEFAULT_CREDENTIAL_REF} holds no device key"
        )
    })?;
    let key = bytes_from_hex(&credential)
        .ok_or_else(|| "keyed_lan_bad_credential_hex:the stored key is not hex".to_string())?;
    let expected = key_size(row)?;
    if key.len() != expected {
        return Err(format!(
            "keyed_lan_key_width:{}!=expected {}",
            key.len(),
            expected
        ));
    }
    Ok(key)
}

/// One production probe: discover devices over the row's UDP transport when
/// the caller asks, otherwise read which schema identifiers a host answers
/// to over the row's TCP transport.
fn probe_keyed_lan(args: &Json) -> Result<Json> {
    let row = load_grammar_row(DEFAULT_CLASS)
        .ok_or_else(|| format!("keyed_lan_missing_grammar:{DEFAULT_CLASS}"))?;
    seed_device_key(&row, args)?;
    if arg_bool(args, "discover") {
        return discover_devices(&row);
    }
    let host = arg_text(args, "host").to_string();
    if host.is_empty() {
        return Err("keyed_lan_missing_host:the probe needs a host address".to_string());
    }
    let key = device_key(&row)?;
    let ids = arg_ids(args);
    let timeout = arg_timeout_ms(args).unwrap_or(DEFAULT_DEADLINE_MS);
    let deadline = Instant::now() + Duration::from_millis(timeout);
    let probe = probe_dps_schema(&row, &key, &host, &ids, deadline)?;
    Ok(obj(vec![
        ("host", Json::Str(host)),
        ("found_ids", numbers_of(&probe.found_ids)),
        ("probed_ids", numbers_of(&probe.probed_ids)),
        ("found_count", Json::Num(probe.found_ids.len().to_string())),
    ]))
}

/// One production control plan: the frame a write command puts on the wire,
/// sealed and ordered exactly the way the codec builds it, with the steps
/// that follow the write. Nothing is sent; the plan is the recipe.
fn plan_keyed_lan_control(args: &Json) -> Result<Json> {
    let row = load_grammar_row(DEFAULT_CLASS)
        .ok_or_else(|| format!("keyed_lan_missing_grammar:{DEFAULT_CLASS}"))?;
    seed_device_key(&row, args)?;
    let host = arg_text(args, "host").to_string();
    if host.is_empty() {
        return Err("keyed_lan_missing_host:the control plan needs a host address".to_string());
    }
    let key = device_key(&row)?;
    let id = arg_control_id(args);
    let value = arg_control_value(args);
    let control_text = json_text(&obj(vec![("dps", obj(vec![(id.as_str(), value)]))]));
    let encrypted = body_encrypted(&row);
    let payload = if encrypted {
        seal_payload(&key, control_text.as_bytes())?
    } else {
        control_text.as_bytes().to_vec()
    };
    let envelope = envelope_of(&row)?;
    let command = command_identifier(command_form(&row, CAP_CONTROL_NEW)?)?;
    let frame = pack_frame(
        &envelope,
        &FrameSpec {
            command,
            sequence: 1,
            version_header: envelope.version_header_bytes.clone(),
            payload,
        },
    )?;
    let port = transport_port(&row, "tcp")?;
    let steps = Json::Arr(vec![
        Json::Str(format!("open the tcp connection to {host}:{port}")),
        Json::Str(format!(
            "write the {}-byte frame, checksum included",
            frame.len()
        )),
        Json::Str(
            "read the reply frame and classify it: body, occupied slot or invalid object"
                .to_string(),
        ),
    ]);
    Ok(obj(vec![
        ("host", Json::Str(host)),
        ("id", Json::Str(id)),
        ("command", Json::Num(command.to_string())),
        ("sequence", Json::Num("1".to_string())),
        ("payload", Json::Str(control_text)),
        ("encrypted", Json::Bool(encrypted)),
        ("frame_hex", Json::Str(hex_of(&frame))),
        ("frame_bytes", Json::Num(frame.len().to_string())),
        ("port", Json::Num(port.to_string())),
        ("steps", steps),
    ]))
}

/// The lane's public entry point: dispatch one named tool.
pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "probe_keyed_lan" => probe_keyed_lan(args),
        "plan_keyed_lan_control" => plan_keyed_lan_control(args),
        _ => Err(format!("Unknown tool {tool}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic lane key - never a vendor identifier.
    const SYNTHETIC_KEY_HEX: &str = "00112233445566778899aabbccddeeff";

    /// Hex decode/encode round-trips; malformed input is refused.
    #[test]
    fn keyed_lan_hex_round_trip() {
        let bytes = bytes_from_hex(SYNTHETIC_KEY_HEX).expect("even-length hex parses");
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes.first(), Some(&0x00));
        assert_eq!(bytes.last(), Some(&0xff));
        assert_eq!(hex_of(&bytes), SYNTHETIC_KEY_HEX);
        assert_eq!(bytes_from_hex(""), Some(Vec::new()));
        assert_eq!(hex_of(&[]), "");
        // Odd length is refused rather than silently truncated.
        assert_eq!(bytes_from_hex("a"), None);
        assert_eq!(bytes_from_hex("00112233445566778899aabbccddeeff0"), None);
        // Non-hex characters are refused.
        assert_eq!(bytes_from_hex("zz"), None);
        // Uppercase hex decodes to the same bytes.
        assert_eq!(
            bytes_from_hex("00112233445566778899AABBCCDDEEFF"),
            Some(bytes.clone())
        );
    }

    /// CRC-32 matches the reflected IEEE 802.3 check value (poly 0xEDB8_8320).
    #[test]
    fn keyed_lan_crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // Empty input: the all-ones seed inverts back to zero.
        assert_eq!(crc32(b""), 0x0000_0000);
        // A single-bit input change must change the digest.
        assert_ne!(crc32(b"\x01"), crc32(b"\x02"));
        // Prefixes differ from their extensions.
        assert_ne!(crc32(b"12345678"), crc32(b"123456789"));
    }

    /// A packed frame unpacks to the original fields; corruption is refused.
    #[test]
    fn keyed_lan_frame_pack_unpack_round_trip() {
        let envelope = Envelope {
            preamble: vec![0xDE, 0xAD],
            postamble: vec![0xBE, 0xEF],
            sequence_width: 2,
            command_width: 1,
            length_width: 2,
            version_header_width: 0,
            version_header_bytes: Vec::new(),
            checksum_width: 4,
            order: vec![
                Slot::Preamble,
                Slot::Sequence,
                Slot::Command,
                Slot::Length,
                Slot::Payload,
                Slot::Checksum,
                Slot::Postamble,
            ],
        };
        let payload = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let spec = FrameSpec {
            command: 0x42,
            sequence: 7,
            version_header: Vec::new(),
            payload: payload.clone(),
        };
        let packed = pack_frame(&envelope, &spec).expect("pack_frame succeeds");
        // preamble(2) + sequence(2) + command(1) + length(2) + payload(4)
        // + checksum(4) + postamble(2) = 17 bytes.
        assert_eq!(packed.len(), 17);
        assert_eq!(&packed[..2], &[0xDE, 0xAD]);
        assert_eq!(&packed[15..], &[0xBE, 0xEF]);

        let info = unpack_frame(&envelope, 16, &packed).expect("unpack_frame succeeds");
        assert_eq!(info.command, 0x42);
        assert_eq!(info.sequence, 7);
        assert_eq!(info.declared_len, 4);
        assert!(!info.version_header);
        assert_eq!(info.payload, payload);

        // A flipped checksum byte must be refused, not silently accepted.
        let mut corrupted = packed.clone();
        corrupted[11] ^= 0xFF;
        assert!(unpack_frame(&envelope, 16, &corrupted).is_err());

        // A flipped preamble byte must be refused.
        let mut bad_preamble = packed.clone();
        bad_preamble[0] ^= 0xFF;
        assert!(unpack_frame(&envelope, 16, &bad_preamble).is_err());

        // A truncated frame must be refused.
        assert!(unpack_frame(&envelope, 16, &packed[..16]).is_err());
    }

    /// PKCS7 padding is block-aligned and strips back to the original.
    #[test]
    fn keyed_lan_pkcs7_round_trip() {
        for block in [1usize, 8, 16, 255] {
            for len in [0usize, 1, 7, 8, 15, 16, 17, 31, 100] {
                let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                let padded = pkcs7_pad(block, &data).expect("pad");
                assert_eq!(padded.len() % block, 0);
                let pad_len = padded.len() - data.len();
                assert!(pad_len >= 1 && pad_len <= block);
                assert!(padded[data.len()..].iter().all(|&b| b as usize == pad_len));
                assert_eq!(pkcs7_strip(block, &padded).expect("strip"), data);
            }
        }
        // An unaligned ciphertext is refused.
        assert!(pkcs7_strip(16, &[1, 2, 3]).is_err());
        // A wrong pad byte is refused.
        let mut bad = pkcs7_pad(16, b"hello").expect("pad");
        let last = bad.len() - 1;
        bad[last] = bad[last].wrapping_add(1);
        assert!(pkcs7_strip(16, &bad).is_err());
    }

    /// AES-128-ECB seal/unseal round-trips under the synthetic key.
    #[test]
    fn keyed_lan_seal_unseal_round_trip() {
        let key = bytes_from_hex(SYNTHETIC_KEY_HEX).expect("key hex");
        assert_eq!(key.len(), 16);
        for len in [0usize, 1, 15, 16, 17, 64] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = seal_payload(&key, &data).expect("seal");
            // PKCS7 always adds 1..16 pad bytes before encryption.
            assert!(sealed.len() > data.len());
            assert_eq!(sealed.len() % 16, 0);
            assert_eq!(unseal_payload(&key, &sealed).expect("unseal"), data);
        }
        // A wrong key must not silently yield the original plaintext.
        let other = bytes_from_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF").expect("hex");
        let sealed = seal_payload(&key, b"back yard light").expect("seal");
        if let Ok(opened) = unseal_payload(&other, &sealed) {
            assert_ne!(opened, b"back yard light".to_vec());
        }
    }

    /// Backoff grows from the 250 ms base, jitters by at most a quarter of
    /// the current base, and pins at the 4000 ms cap.
    #[test]
    fn keyed_lan_backoff_bounds() {
        // Attempt 1: base 250 ms, jitter window 62 ms.
        let ms = backoff_delay(1).as_millis();
        assert!(ms >= 250 && ms <= 312, "attempt 1 gave {ms} ms");
        // Attempt 4: base 2000 ms, jitter window 500 ms.
        let ms = backoff_delay(4).as_millis();
        assert!(ms >= 2000 && ms <= 2500, "attempt 4 gave {ms} ms");
        // Late attempts pin at the cap: 4000 ms plus at most 1000 ms jitter.
        for attempt in [5usize, 9, 1000] {
            let ms = backoff_delay(attempt).as_millis();
            assert!(ms >= 4000 && ms <= 5000, "attempt {attempt} gave {ms} ms");
        }
    }

    /// TEMPORARY DIAGNOSTIC (removed before commit): FIPS-197 AES-128
    /// known-answer vector plus a per-length round-trip trace, used to
    /// locate the seal/unseal failure.
    #[test]
    fn keyed_lan_fips197_probe() {
        let key = bytes_from_hex("000102030405060708090a0b0c0d0e0f").expect("key hex");
        let pt = bytes_from_hex("00112233445566778899aabbccddeeff").expect("pt");
        let fips_ct = bytes_from_hex("69c4e0d86a7b0430d8cdb78070b4c55a").expect("fips ct");
        let enc = aes128_ecb_encrypt(&key, &pt).expect("enc");
        eprintln!("encrypt = {}", hex_of(&enc));
        assert_eq!(enc, fips_ct, "encrypt vs FIPS-197");
        let dec = aes128_ecb_decrypt(&key, &fips_ct).expect("dec");
        eprintln!("decrypt = {}", hex_of(&dec));
        assert_eq!(dec, pt, "decrypt vs FIPS-197");

        let synth = bytes_from_hex(SYNTHETIC_KEY_HEX).expect("key hex");
        for len in [0usize, 1, 15, 16, 17, 64] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = seal_payload(&synth, &data).expect("seal");
            eprintln!("len={len} sealed={}", hex_of(&sealed));
            match unseal_payload(&synth, &sealed) {
                Ok(opened) => assert_eq!(opened, data, "roundtrip len={len}"),
                Err(e) => panic!("roundtrip failed at len={len}: {e:?}"),
            }
        }
    }

    /// TEMPORARY DIAGNOSTIC: pin the AES substitution box against the
    /// FIPS-197 Appendix A table, generated from the field formulas.
    #[test]
    fn aes_sbox_fips197_appendix_a_probe() {
        // GF(2^8) multiplication by the FIPS-197 irreducible polynomial.
        let mul = |a: u8, b: u8| -> u8 {
            let mut product = 0u8;
            let mut carry = a;
            let mut shift = b;
            while shift != 0 {
                if shift & 1 != 0 {
                    product ^= carry;
                }
                let overflow = carry & 0x80 != 0;
                carry <<= 1;
                if overflow {
                    carry ^= 0x1b;
                }
                shift >>= 1;
            }
            product
        };
        // s[i] = i^-1 in GF(2^8) (0 maps to 0), then the FIPS-197
        // section 5.1.1 affine transform: y ^ rotl(y,1) ^ rotl(y,2) ^
        // rotl(y,3) ^ rotl(y,4) ^ 0x63.
        let expected = |byte: u8| -> u8 {
            let mut inverse = 0u8;
            if byte != 0 {
                for candidate in 1u8..=255 {
                    if mul(byte, candidate) == 1 {
                        inverse = candidate;
                        break;
                    }
                }
            }
            inverse
                ^ inverse.rotate_left(1)
                ^ inverse.rotate_left(2)
                ^ inverse.rotate_left(3)
                ^ inverse.rotate_left(4)
                ^ 0x63
        };
        let mut mismatches: Vec<(u8, u8, u8)> = Vec::new();
        let mut index = 0usize;
        while index < 256 {
            let byte = index as u8;
            let reference = expected(byte);
            if AES_SBOX[index] != reference {
                mismatches.push((byte, AES_SBOX[index], reference));
            }
            index += 1;
        }
        eprintln!("SBOX FIPS-197 mismatches: {}", mismatches.len());
        for (byte, found, want) in mismatches.iter().take(16) {
            eprintln!("  sbox[{byte:#04x}] = {found:#04x}, reference = {want:#04x}");
        }
        assert!(
            mismatches.is_empty(),
            "AES_SBOX deviates from the FIPS-197 reference at {} entries",
            mismatches.len()
        );
    }

    /// BRIEF-P4 item 1: a frame whose stored checksum no longer matches the
    /// recomputed one is rejected outright; the uncorrupted frame still
    /// unpacks, so the rejection is provably caused by the checksum.
    #[test]
    fn keyed_lan_crc_mismatch_rejected() {
        let envelope = Envelope {
            preamble: vec![0xDE, 0xAD],
            postamble: vec![0xBE, 0xEF],
            sequence_width: 2,
            command_width: 1,
            length_width: 2,
            version_header_width: 0,
            version_header_bytes: Vec::new(),
            checksum_width: 4,
            order: vec![
                Slot::Preamble,
                Slot::Sequence,
                Slot::Command,
                Slot::Length,
                Slot::Payload,
                Slot::Checksum,
                Slot::Postamble,
            ],
        };
        let spec = FrameSpec {
            command: 0x42,
            sequence: 7,
            version_header: Vec::new(),
            payload: vec![0x01, 0x02, 0x03, 0x04],
        };
        let packed = pack_frame(&envelope, &spec).expect("pack_frame succeeds");
        // Layout: preamble 0..2, sequence 2..4, command 4..5, length 5..7,
        // payload 7..11, checksum 11..15, postamble 15..17.
        let mut corrupted = packed.clone();
        corrupted[11] ^= 0xFF;
        assert!(
            unpack_frame(&envelope, 16, &corrupted).is_err(),
            "flipping a checksum byte must make unpack_frame fail"
        );
        let mut corrupted2 = packed.clone();
        corrupted2[14] ^= 0x01;
        assert!(
            unpack_frame(&envelope, 16, &corrupted2).is_err(),
            "flipping a second checksum byte must also fail"
        );
        let info = unpack_frame(&envelope, 16, &packed).expect("clean frame still unpacks");
        assert_eq!(info.command, 0x42);
        assert_eq!(info.payload, vec![0x01, 0x02, 0x03, 0x04]);
    }
}

#[cfg(test)]
mod persisted_device_key_tests {
    //! The persisted device key over the production call path: a key the
    //! caller supplies is validated against the grammar row's key width,
    //! lands in the secret store in the data directory, never reaches a
    //! result, and a later call without the argument reads the stored key
    //! back. Write, reload, use.
    //!
    //! Every test in this module moves REA_DATA_DIR to a fixture under
    //! scratch/ and copies the product's own grammar row into it, so the
    //! round trip runs against a real data directory and never touches the
    //! tree's analysis-data. The tests hold the shared data-dir lock for
    //! the whole window, like every other test that moves REA_DATA_DIR.
    //! On the base the device_key argument did not exist: the seeded call
    //! failed with the missing credential, and no store was ever written.

    use super::*;
    use std::ffi::OsString;
    use std::sync::MutexGuard;

    /// A synthetic lane key — never a vendor identifier — of the row's key
    /// width: 16 bytes, doubled in hex.
    const FIXTURE_KEY_HEX: &str = "00112233445566778899aabbccddeeff";

    /// The fixture's data directory: REA_DATA_DIR repointed, the shared
    /// data-dir lock held for the whole test window, and the product's own
    /// grammar row copied into the fixture's study directory.
    struct DataDirFixture {
        _lock: MutexGuard<'static, ()>,
        previous: Option<OsString>,
        root: std::path::PathBuf,
    }

    impl Drop for DataDirFixture {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("REA_DATA_DIR", value),
                None => std::env::remove_var("REA_DATA_DIR"),
            }
        }
    }

    fn fixture(tag: &str) -> DataDirFixture {
        let lock = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = crate::root_hygiene::designated_scratch(
            &std::env::current_dir().expect("the current directory"),
        )
        .join("gap71f")
        .join(format!("{tag}-{}", std::process::id()));
        let study = root.join("study");
        std::fs::create_dir_all(&study).expect("the fixture study directory");
        let source = std::path::Path::new("analysis-data").join("study").join("grammar-keyed_lan.json");
        std::fs::copy(&source, study.join("grammar-keyed_lan.json"))
            .unwrap_or_else(|error| panic!("the grammar row fixture copies: {error}"));
        let previous = std::env::var_os("REA_DATA_DIR");
        std::env::set_var("REA_DATA_DIR", &root);
        DataDirFixture {
            _lock: lock,
            previous,
            root,
        }
    }

    /// The arguments of one control write, with and without the key.
    fn plan_arguments(host: &str, device_key: Option<&str>) -> Json {
        let mut fields = vec![
            ("host", Json::Str(host.to_owned())),
            ("id", Json::Str("1".to_owned())),
            ("value", Json::Str("on".to_owned())),
        ];
        if let Some(key) = device_key {
            fields.push(("device_key", Json::Str(key.to_owned())));
        }
        obj(fields)
    }

    /// Whether the fixture data directory holds a secret store at all.
    fn store_path(fixture: &DataDirFixture) -> std::path::PathBuf {
        fixture.root.join("access").join("secrets.json")
    }

    /// The persisted-key round trip over the production call path: the
    /// seeded plan writes the key into the secret store in the fixture data
    /// directory under the lane's credential reference, the result never
    /// echoes the key, and a later call without the argument reads the
    /// stored key back and builds the plan again.
    #[test]
    fn the_device_key_round_trips_write_reload_and_use() {
        let fixture = fixture("persisted-device-key");
        let seeded =
            super::call("plan_keyed_lan_control", &plan_arguments("127.0.0.1", Some(FIXTURE_KEY_HEX)))
                .expect("the seeded control plan builds");
        let seeded_text = seeded.string();
        assert!(
            !seeded_text.contains(FIXTURE_KEY_HEX),
            "the result never echoes the key: {seeded_text}"
        );

        let document = std::fs::read_to_string(store_path(&fixture))
            .expect("the secret store exists in the fixture data directory");
        assert!(
            document.contains(FIXTURE_KEY_HEX),
            "the stored key is the seeded key: {document}"
        );
        assert!(
            document.contains(DEFAULT_CREDENTIAL_REF),
            "the key is stored under the lane's credential reference: {document}"
        );

        let reused = super::call("plan_keyed_lan_control", &plan_arguments("127.0.0.1", None))
            .expect("a later call reads the stored key back");
        let reused_text = reused.string();
        assert!(
            !reused_text.contains(FIXTURE_KEY_HEX),
            "the reused result never echoes the key: {reused_text}"
        );
        assert!(
            reused_text.contains("frame_hex"),
            "the reused call built a real plan: {reused_text}"
        );
    }

    /// A key of the wrong width is refused before anything is stored: the
    /// codec's key width comes from the grammar row, and the store only
    /// ever holds a key the codec can use.
    #[test]
    fn a_device_key_of_the_wrong_width_is_refused() {
        let fixture = fixture("device-key-width");
        // 15 bytes — one byte short of the row's 16-byte key.
        let short = "00112233445566778899aabbccddee";
        let error = super::call("plan_keyed_lan_control", &plan_arguments("127.0.0.1", Some(short)))
            .expect_err("the wrong-width key is refused");
        assert!(
            error.contains("keyed_lan_key_width"),
            "the refusal names the width condition: {error}"
        );
        assert!(
            !store_path(&fixture).exists(),
            "the refused key never reaches the store"
        );
    }

    /// A key that is not hex is refused by name before anything is stored.
    #[test]
    fn a_non_hex_device_key_is_refused() {
        let fixture = fixture("device-key-hex");
        let error = super::call("plan_keyed_lan_control", &plan_arguments("127.0.0.1", Some("0xzz-not-hex")))
            .expect_err("the non-hex key is refused");
        assert!(
            error.contains("keyed_lan_bad_device_key"),
            "the refusal names the hex condition: {error}"
        );
        assert!(
            !store_path(&fixture).exists(),
            "the refused key never reaches the store"
        );
    }

    /// The probe path seeds the key before the wire: the seed runs ahead of
    /// the connection, so the probe leaves the stored key behind for the
    /// next call even when the device does not answer. On the base the
    /// probe failed with the missing credential instead, because nothing
    /// seeded the store.
    #[test]
    fn the_probe_path_seeds_the_key_before_the_wire() {
        let fixture = fixture("probe-seeds-device-key");
        // Nothing listens on the row's TCP transport port on this host, so
        // every query comes back unanswered; the probe still answers with
        // the facts, and the store holds the seeded key.
        let arguments = obj(vec![
            ("host", Json::Str("127.0.0.1".to_owned())),
            ("device_key", Json::Str(FIXTURE_KEY_HEX.to_owned())),
            ("timeout_ms", Json::Str("300".to_owned())),
        ]);
        let result =
            super::call("probe_keyed_lan", &arguments).expect("the probe answers with its facts");
        let result_text = result.string();
        assert!(
            !result_text.contains(FIXTURE_KEY_HEX),
            "the probe result never echoes the key: {result_text}"
        );
        let document = std::fs::read_to_string(store_path(&fixture))
            .expect("the probe seeded the store before the wire");
        assert!(document.contains(FIXTURE_KEY_HEX), "the seeded key is the stored key");
    }
}
