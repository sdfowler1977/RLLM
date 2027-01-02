//! Capture reading for the USB driver synthesis lane.
//!
//! The container is read here for exactly two facts the dissection does not
//! carry: the link type, so a non-USB capture is refused by name, and the
//! file's own identity, its byte length and SHA-256. Everything about the
//! URBs themselves — endpoint addresses, transfer types, control setup
//! fields, timestamps and payload bytes — comes from the shipped URB
//! walkers in core/dissect.rs (USBPcap linktype 249, Linux usbmon linktype
//! 189 and 220) through `inspect_packet_capture`, so this lane re-implements
//! no USB decoding of its own.
//!
//! The capture is opened read-only. Nothing here writes; the lane writes
//! only into the artifact directory the caller names or the product scratch
//! root provides.

use crate::s;
use crate::Json;
use crate::Json::*;
use std::path::Path;

/// The reading budget for one capture, matching the dissection's own file
/// ceiling: a larger file is refused rather than silently truncated.
pub const CAPTURE_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

/// One control setup packet as recovered from the capture.
#[derive(Clone, Debug)]
pub struct Setup {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

/// One URB record recovered from the capture, in capture order.
#[derive(Clone, Debug)]
pub struct Urb {
    /// The capture frame number this record came from.
    pub frame: u64,
    /// The frame timestamp in nanoseconds since the epoch, when the capture
    /// carries timestamps.
    pub ts_ns: Option<u128>,
    pub bus: u16,
    pub device: u16,
    /// The endpoint address byte, direction bit included.
    pub endpoint: u8,
    /// True when the record travels device to host (usbmon completion or the
    /// USBPcap PDO-to-FDO direction bit).
    pub from_device: bool,
    /// 0 isochronous, 1 interrupt, 2 control, 3 bulk.
    pub transfer: u8,
    /// The USBPcap control stage byte, when the capture carries it.
    pub control_stage: Option<u8>,
    /// The setup packet, when the record carries one.
    pub setup: Option<Setup>,
    /// The captured payload bytes, empty when the record carries none.
    pub data: Vec<u8>,
    /// The usbmon event type, when the capture is usbmon.
    pub urb_type: Option<char>,
    /// The usbmon status, when the capture is usbmon.
    pub status: Option<i64>,
}

/// Everything the lane recovered from one capture file.
pub struct CaptureFacts {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    /// "pcapng" or "pcap".
    pub format: String,
    pub linktype: u16,
    /// The human name of the link type.
    pub linktype_name: String,
    /// The packets the dissection returned.
    pub packets: u64,
    /// The URB records recovered from those packets.
    pub urbs: Vec<Urb>,
    pub gaps: Vec<String>,
}

/// The link types this lane reads, with their names.
pub fn linktype_name(linktype: u16) -> &'static str {
    match linktype {
        249 => "USBPcap pcapng",
        189 => "Linux usbmon (48-byte header)",
        220 => "Linux usbmon (64-byte header)",
        _ => "not a USB link type",
    }
}

/// The container format and the link type of a capture file, read from the
/// container itself: the first pcapng block walk or the classic pcap global
/// header. No payload of any packet is interpreted here.
fn container_facts(bytes: &[u8]) -> Result<(String, u16), String> {
    if bytes.len() >= 8 && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == 0x0A0D_0D0A {
        // pcapng: walk blocks to the first interface description block.
        let mut offset = 0usize;
        while offset + 8 <= bytes.len() {
            let block_type = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
            let block_len = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
            if block_len < 12 || block_len % 4 != 0 || offset + block_len > bytes.len() {
                return Err(format!(
                    "The pcapng block at byte offset {offset} is malformed (length {block_len})."
                ));
            }
            if block_type == 0x0000_0001 {
                // Interface description block: linktype at body offset 0.
                let linktype = u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]);
                return Ok(("pcapng".into(), linktype));
            }
            offset += block_len;
        }
        return Err("The pcapng section carries no interface description block.".into());
    }
    if bytes.len() >= 24 {
        // Classic pcap: the magic selects the byte order of the rest.
        let (format, little) = match [bytes[0], bytes[1], bytes[2], bytes[3]] {
            [0xD4, 0xC3, 0xB2, 0xA1] => ("pcap", true),
            [0xA1, 0xB2, 0xC3, 0xD4] => ("pcap", false),
            _ => {
                return Err(format!(
                    "The capture is neither a pcapng section nor a classic pcap file (first four bytes {:02x?}).",
                    &bytes[..4]
                ));
            }
        };
        let linktype = if little {
            u16::from_le_bytes([bytes[20], bytes[21]])
        } else {
            u16::from_be_bytes([bytes[20], bytes[21]])
        };
        return Ok((format.into(), linktype));
    }
    Err("The capture file is too short to carry a container header.".into())
}

/// The fields requested from the dissection: every URB fact the protocol
/// model needs, and nothing else.
const URB_FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_epoch",
    "usb.src",
    "usb.dst",
    "usb.bus_id",
    "usb.device_address",
    "usb.endpoint_address",
    "usb.endpoint_address.number",
    "usb.endpoint_address.direction",
    "usb.transfer_type",
    "usb.transfer_type.name",
    "usb.control_stage",
    "usb.bmRequestType",
    "usb.setup.bRequest",
    "usb.setup.wValue",
    "usb.setup.wIndex",
    "usb.setup.wLength",
    "usb.capdata",
    "usb.urb_type",
    "usb.urb_status",
    "usb.data_len",
];

fn field_text(row: &Json, name: &str) -> Option<String> {
    let values = row.get(name).ok()?.array().ok()?;
    match values.first() {
        Some(Json::Str(text)) => Some(text.clone()),
        _ => None,
    }
}

fn parse_hex_u8(text: &str) -> Option<u8> {
    u8::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

fn parse_hex_u16(text: &str) -> Option<u16> {
    u16::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

fn parse_dec_u16(text: &str) -> Option<u16> {
    text.trim().parse::<u16>().ok()
}

/// "SECONDS.FRACTION" (nine fraction digits) to nanoseconds since the epoch.
fn parse_epoch_ns(text: &str) -> Option<u128> {
    let (whole, fraction) = match text.split_once('.') {
        Some(parts) => parts,
        None => (text, ""),
    };
    let seconds: u128 = whole.trim().parse().ok()?;
    let mut scaled = String::from(fraction);
    scaled.truncate(9);
    while scaled.len() < 9 {
        scaled.push('0');
    }
    let nanos: u128 = scaled.parse().ok()?;
    Some(seconds.saturating_mul(1_000_000_000) + nanos)
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    crate::tls_keylog::unhex(text).ok()
}

/// Read one capture file and recover every URB record it carries.
pub fn read_capture(path: &Path) -> Result<CaptureFacts, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("the capture cannot be opened: {error}"))?;
    if !metadata.is_file() {
        return Err("the capture path is not a file.".into());
    }
    if metadata.len() > CAPTURE_BUDGET_BYTES {
        return Err(format!(
            "the capture is {} bytes, past the {} byte reading budget.",
            metadata.len(),
            CAPTURE_BUDGET_BYTES
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("the capture cannot be read: {error}"))?;
    let sha256 = crate::tls_keylog::sha256_hex(&bytes);
    let (format, linktype) = container_facts(&bytes)?;
    if !matches!(linktype, 249 | 189 | 220) {
        return Err(format!(
            "link type {linktype} is not a USB capture link type: USB-REA reads USBPcap (249) and Linux usbmon (189, 220) captures."
        ));
    }
    let text = path.to_string_lossy().into_owned();
    let args = crate::obj(vec![
        ("path", s(&text)),
        (
            "fields",
            Arr(URB_FIELDS.iter().map(|field| s(field)).collect()),
        ),
        ("match_limit", Null),
    ]);
    let result = crate::dissect::call("inspect_packet_capture", &args)?;
    let packets = result
        .get("normalized_result")
        .and_then(|value| value.get("packets"))
        .and_then(|value| value.array())
        .map_err(|error| format!("the dissection returned no packet rows: {error}"))?
        .clone();
    let mut urbs = Vec::new();
    let mut gaps = Vec::new();
    for row in &packets {
        match urb_from_row(row) {
            Some(urb) => urbs.push(urb),
            None => gaps.push(format!(
                "frame {} carries fields this lane could not read as a URB record.",
                field_text(row, "frame.number").unwrap_or_else(|| "?".into())
            )),
        }
    }
    if urbs.is_empty() {
        return Err(format!(
            "the capture is a {} file but carries no USB URB records.",
            linktype_name(linktype)
        ));
    }
    Ok(CaptureFacts {
        path: text,
        sha256,
        bytes: bytes.len() as u64,
        format,
        linktype,
        linktype_name: linktype_name(linktype).to_string(),
        packets: packets.len() as u64,
        urbs,
        gaps,
    })
}

/// One dissected packet row to one URB record. A row with no endpoint and no
/// setup is not a URB record this lane can use.
fn urb_from_row(row: &Json) -> Option<Urb> {
    let frame: u64 = field_text(row, "frame.number")?.trim().parse().ok()?;
    let endpoint_text = field_text(row, "usb.endpoint_address")?;
    let endpoint = parse_hex_u8(&endpoint_text)?;
    let bus: u16 = field_text(row, "usb.bus_id")?.trim().parse().ok()?;
    let device: u16 = field_text(row, "usb.device_address")?.trim().parse().ok()?;
    let dst = field_text(row, "usb.dst")?;
    let from_device = dst == "host";
    let transfer = parse_hex_u8(&field_text(row, "usb.transfer_type")?)?;
    let ts_ns = field_text(row, "frame.time_epoch")
        .and_then(|text| parse_epoch_ns(&text));
    let control_stage = field_text(row, "usb.control_stage")
        .and_then(|text| text.trim().parse::<u8>().ok());
    let setup = if field_text(row, "usb.bmRequestType").is_some() {
        let bm_request_type = parse_hex_u8(&field_text(row, "usb.bmRequestType")?)?;
        let b_request: u8 = field_text(row, "usb.setup.bRequest")?.trim().parse().ok()?;
        let w_value = parse_hex_u16(&field_text(row, "usb.setup.wValue")?)?;
        let w_index = parse_dec_u16(&field_text(row, "usb.setup.wIndex")?)?;
        let w_length = parse_dec_u16(&field_text(row, "usb.setup.wLength")?)?;
        Some(Setup { bm_request_type, b_request, w_value, w_index, w_length })
    } else {
        None
    };
    let data = field_text(row, "usb.capdata").and_then(|text| unhex(&text)).unwrap_or_default();
    let urb_type = field_text(row, "usb.urb_type").and_then(|text| text.chars().next());
    let status = field_text(row, "usb.urb_status").and_then(|text| text.trim().parse::<i64>().ok());
    Some(Urb {
        frame,
        ts_ns,
        bus,
        device,
        endpoint,
        from_device,
        transfer,
        control_stage,
        setup,
        data,
        urb_type,
        status,
    })
}