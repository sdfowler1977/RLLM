//! GAP-7.1(e): USB-REA driver synthesis — the headline capability.
//!
//! One tool, one job: read a USB capture, recover the protocol model, emit a
//! buildable Linux kernel driver that carries the recovered facts, and prove
//! the emission by compiling it.
//!
//! The pipeline is the product:
//!   capture in  — a USBPcap pcapng (linktype 249) or a Linux usbmon
//!                 (linktype 189 or 220) capture, read read-only through the
//!                 shipped URB walkers in core/dissect.rs;
//!   model       — endpoints with their transfer types, the control request
//!                 inventory, the descriptor responses, the payload structure
//!                 of each data endpoint, and the interrupt polling period;
//!   emission    — a Linux kernel module source whose every protocol value
//!                 is a recovered value, its Kbuild makefile, and a protocol
//!                 report that records the facts and the inference rules;
//!   build proof — the emitted source compiled against the running kernel's
//!                 build tree, or the toolchain gate named honestly when the
//!                 tree is absent.
//!
//! Nothing here controls a device: the emitted driver is a source artifact,
//! and the build proof compiles what it emits. The capture is never written;
//! the lane writes only into the artifact directory the caller names or the
//! product scratch root provides.
//!
//! The reference this lane implements is the published capability
//! "USB-REA generates a Linux driver for your Windows-only USB gadget"
//! (cnx-software, 2026-11-27). The environment gate is reported per stage:
//! when the host carries no Windows-only gadget capture, the capability is
//! proven on a fixture capture and the live-device row stays open with the
//! reason recorded.

use crate::{obj, s, Json, Result};
use crate::Json::*;
use std::path::{Path, PathBuf};

#[path = "usb_driver/capture.rs"]
mod capture;
#[path = "usb_driver/emitter.rs"]
mod emitter;
#[path = "usb_driver/model.rs"]
mod model;

/// The names this lane answers to.
pub const TOOLS: &[&str] = &["synthesize_usb_driver"];

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "synthesize_usb_driver" => synthesize(args),
        _ => Err(format!("Unknown tool {tool}")),
    }
}

fn synthesize(args: &Json) -> Result<Json> {
    let capture_path = required_text(args, "capture")?;
    if !Path::new(&capture_path).is_absolute() {
        return Err(format!("capture must be an absolute local path: {capture_path}"));
    }
    let output_dir = match optional_text(args, "output_dir") {
        None => None,
        Some(text) if text.is_empty() => None,
        Some(text) => {
            if !Path::new(&text).is_absolute() {
                return Err(format!("output_dir must be an absolute local path: {text}"));
            }
            Some(text)
        }
    };
    let build_proof = match value(args, "build_proof") {
        None | Some(Null) => true,
        Some(Bool(flag)) => *flag,
        Some(other) => return Err(format!("build_proof must be true or false, got {}", other.string())),
    };

    let facts = capture::read_capture(Path::new(&capture_path))?;
    let protocol = model::build(&facts);

    let directory = match output_dir {
        Some(text) => PathBuf::from(text),
        None => default_output_dir(&facts),
    };

    let artifacts = emitter::emit(&protocol, &directory)?;
    let proof = if build_proof {
        emitter::build_proof(&directory)
    } else {
        skipped_proof(&directory)
    };

    let mut result = vec![
        ("tool", s("synthesize_usb_driver")),
        ("capture", capture_json(&facts)),
        ("model", model_json(&protocol)),
        (
            "artifacts",
            obj(vec![
                ("output_dir", s(&directory.to_string_lossy())),
                ("files", Arr(artifacts.iter().map(artifact_json).collect())),
            ]),
        ),
        ("build_proof", build_proof_json(&proof)),
        ("gaps", Arr(protocol.gaps.iter().map(|gap| s(gap)).collect())),
    ];
    result.push(("read_scope", s("capture-opened-read-only")));
    Ok(obj(result))
}

/// The artifact directory when the caller names none: the product scratch
/// root, under one directory per capture identity.
fn default_output_dir(facts: &capture::CaptureFacts) -> PathBuf {
    let stem = Path::new(&facts.path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("capture");
    let identity = &facts.sha256[..12.min(facts.sha256.len())];
    crate::root_hygiene::runtime_scratch_root()
        .join("usb-driver")
        .join(format!("{stem}-{identity}"))
}

fn skipped_proof(directory: &Path) -> emitter::BuildProof {
    emitter::BuildProof {
        status: "skipped".into(),
        kernel_release: String::new(),
        kernel_build_dir: String::new(),
        kernel_build_dir_present: false,
        command: String::new(),
        exit_code: None,
        module_path: None,
        module_sha256: None,
        module_bytes: None,
        detail: format!("the caller set build_proof to false; the artifacts are in {}", directory.display()),
    }
}

fn required_text(args: &Json, key: &str) -> Result<String> {
    match value(args, key) {
        Some(Str(text)) if !text.trim().is_empty() => Ok(text.trim().to_string()),
        Some(Null) | None => Err(format!("{key} must be the absolute path of a USB capture.")),
        Some(other) => Err(format!("{key} must be text, got {}", other.string())),
    }
}

fn optional_text(args: &Json, key: &str) -> Option<String> {
    match value(args, key) {
        Some(Str(text)) => Some(text.trim().to_string()),
        _ => None,
    }
}

fn value<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    match args {
        Obj(map) => map.get(key),
        _ => None,
    }
}

fn capture_json(facts: &capture::CaptureFacts) -> Json {
    obj(vec![
        ("path", s(&facts.path)),
        ("sha256", s(&facts.sha256)),
        ("bytes", Num(facts.bytes.to_string())),
        ("format", s(&facts.format)),
        ("linktype", Num(facts.linktype.to_string())),
        ("linktype_name", s(&facts.linktype_name)),
        ("packets", Num(facts.packets.to_string())),
        ("urb_records", Num(facts.urbs.len().to_string())),
    ])
}

fn artifact_json(artifact: &emitter::Artifact) -> Json {
    obj(vec![
        ("name", s(&artifact.name)),
        ("path", s(&artifact.path)),
        ("sha256", s(&artifact.sha256)),
        ("bytes", Num(artifact.bytes.to_string())),
    ])
}

fn build_proof_json(proof: &emitter::BuildProof) -> Json {
    let mut rows = vec![
        ("status", s(&proof.status)),
        ("kernel_release", s(&proof.kernel_release)),
        ("kernel_build_dir", s(&proof.kernel_build_dir)),
        ("kernel_build_dir_present", Bool(proof.kernel_build_dir_present)),
        ("command", s(&proof.command)),
        ("exit_code", proof.exit_code.map(|code| Num(code.to_string())).unwrap_or(Null)),
        ("detail", s(&proof.detail)),
    ];
    if let Some(path) = &proof.module_path {
        rows.push(("module_path", s(path)));
    }
    if let Some(sha) = &proof.module_sha256 {
        rows.push(("module_sha256", s(sha)));
    }
    if let Some(bytes) = proof.module_bytes {
        rows.push(("module_bytes", Num(bytes.to_string())));
    }
    obj(rows)
}

/// The protocol model as JSON: every recovered fact, in the shape the wire
/// consumer reads.
fn model_json(protocol: &model::ProtocolModel) -> Json {
    let device = obj(vec![
        ("vendor_id", hex_or_null(protocol.device.vendor_id)),
        ("product_id", hex_or_null(protocol.device.product_id)),
        ("bcd_usb", hex_or_null(protocol.device.bcd_usb)),
        (
            "class_subclass_protocol",
            obj(vec![
                ("class", protocol.device.device_class.map_or(Null, |v| Num(v.to_string()))),
                ("subclass", protocol.device.device_subclass.map_or(Null, |v| Num(v.to_string()))),
                ("protocol", protocol.device.device_protocol.map_or(Null, |v| Num(v.to_string()))),
            ]),
        ),
        ("max_packet_size0", protocol.device.max_packet_size0.map_or(Null, |v| Num(v.to_string()))),
        (
            "configuration",
            match &protocol.device.configuration {
                Some(config) => obj(vec![
                    ("value", Num(config.value.to_string())),
                    ("total_length", Num(config.total_length.to_string())),
                    ("interfaces", Num(config.interfaces.to_string())),
                    ("max_power_ma", Num(config.max_power_ma.to_string())),
                    (
                        "endpoints",
                        Arr(
                            config
                                .endpoints
                                .iter()
                                .map(|endpoint| {
                                    obj(vec![
                                        ("address", Str(format!("{:#04x}", endpoint.address))),
                                        ("attributes", Str(format!("{:#04x}", endpoint.attributes))),
                                        ("max_packet_size", Num(endpoint.max_packet_size.to_string())),
                                        ("interval", Num(endpoint.interval.to_string())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]),
                None => Null,
            },
        ),
        (
            "strings",
            Arr(
                protocol
                    .device
                    .strings
                    .iter()
                    .map(|text| obj(vec![("index", Num(text.index.to_string())), ("text", s(&text.text))]))
                    .collect(),
            ),
        ),
    ]);
    let endpoints = Arr(
        protocol
            .endpoints
            .iter()
            .map(|endpoint| {
                let mut rows = vec![
                    ("address", Str(format!("{:#04x}", endpoint.address))),
                    ("number", Num(endpoint.number.to_string())),
                    ("direction", s(if endpoint.direction_in { "in" } else { "out" })),
                    ("transfer_type", s(&endpoint.transfer_type)),
                    ("transfers", Num(endpoint.transfers.to_string())),
                    ("payload_records", Num(endpoint.data_samples.to_string())),
                    ("payload_bytes", Num(endpoint.data_bytes.to_string())),
                    ("min_payload_len", endpoint.min_payload_len.map_or(Null, |v| Num(v.to_string()))),
                    ("max_payload_len", endpoint.max_payload_len.map_or(Null, |v| Num(v.to_string()))),
                ];
                rows.push((
                    "payload_structure",
                    match &endpoint.payload {
                        Some(payload) => obj(vec![
                            ("samples", Num(payload.samples.to_string())),
                            ("fixed_length", payload.fixed_length.map_or(Null, |v| Num(v.to_string()))),
                            (
                                "constant_prefix",
                                s(&payload.constant_prefix.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<String>>().join(" ")),
                            ),
                            (
                                "counter",
                                match &payload.counter {
                                    Some(counter) => obj(vec![
                                        ("offset", Num(counter.offset.to_string())),
                                        ("width", Num(counter.width.to_string())),
                                        ("monotonic_increasing", Bool(counter.monotonic_increasing)),
                                        ("first", Num(counter.first.to_string())),
                                        ("last", Num(counter.last.to_string())),
                                    ]),
                                    None => Null,
                                },
                            ),
                            (
                                "crc",
                                match &payload.crc {
                                    Some(crc) => obj(vec![
                                        ("algorithm", s(&crc.algorithm)),
                                        ("offset", Num(crc.offset.to_string())),
                                        ("width", Num(crc.width.to_string())),
                                        ("coverage", Num(crc.coverage.to_string())),
                                    ]),
                                    None => Null,
                                },
                            ),
                            ("varying_offsets_total", Num(payload.varying_offsets_total.to_string())),
                            (
                                "varying_offsets",
                                Arr(payload.varying_offsets.iter().map(|offset| Num(offset.to_string())).collect()),
                            ),
                        ]),
                        None => Null,
                    },
                ));
                obj(rows)
            })
            .collect(),
    );
    let control_requests = Arr(
        protocol
            .control_requests
            .iter()
            .map(|request| {
                obj(vec![
                    ("bmRequestType", Str(format!("{:#04x}", request.bm_request_type))),
                    ("bRequest", Str(format!("{:#04x}", request.b_request))),
                    ("direction", s(if request.direction_in { "device-to-host" } else { "host-to-device" })),
                    ("request_type", s(request.request_type)),
                    ("standard_name", request.standard_name.map(s).unwrap_or(Null)),
                    ("observations", Num(request.observations.to_string())),
                    ("w_values", Arr(request.w_values.iter().map(|v| Str(format!("{v:#06x}"))).collect())),
                    ("w_indices", Arr(request.w_indices.iter().map(|v| Str(format!("{v:#06x}"))).collect())),
                    ("w_lengths", Arr(request.w_lengths.iter().map(|v| Num(v.to_string())).collect())),
                    ("frames", Arr(request.frames.iter().map(|f| Num(f.to_string())).collect())),
                ])
            })
            .collect(),
    );
    let enumeration = Arr(
        protocol
            .enumeration
            .iter()
            .map(|event| obj(vec![("frame", Num(event.frame.to_string())), ("action", s(&event.action))]))
            .collect(),
    );
    let interrupt = Arr(
        protocol
            .interrupt
            .iter()
            .map(|facts| {
                obj(vec![
                    ("endpoint", Str(format!("{:#04x}", facts.endpoint))),
                    ("samples", Num(facts.samples.to_string())),
                    ("median_period_ms", facts.median_period_ms.map_or(Null, |v| Num(v.to_string()))),
                    ("periods_ms", Arr(facts.periods_ms.iter().map(|p| Num(p.to_string())).collect())),
                ])
            })
            .collect(),
    );
    obj(vec![
        ("device", device),
        ("endpoints", endpoints),
        ("control_requests", control_requests),
        ("enumeration", enumeration),
        ("interrupt", interrupt),
    ])
}

fn hex_or_null(value: Option<u16>) -> Json {
    // The recovered identity is a hexadecimal figure (vendor 1234, product
    // abcd, bcdUSB 0200). JSON has no literal for hex, so it travels as text;
    // a Json::Num would be emitted raw and "abcd" is not a number.
    match value {
        Some(value) => Str(format!("{value:04x}")),
        None => Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc16_xmodem(data: &[u8]) -> u16 {
        let mut crc: u16 = 0;
        for &byte in data {
            crc ^= (byte as u16) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 {
                    (crc << 1) ^ 0x1021
                } else {
                    crc << 1
                };
            }
        }
        crc
    }

    fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
        let pad = (4 - (body.len() % 4)) % 4;
        let len = (12 + body.len() + pad) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&block_type.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(body);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&len.to_le_bytes());
        out
    }

    fn synthetic_usbpcap_capture() -> Vec<u8> {
        let base_ns: u64 = 1_767_225_600u64 * 1_000_000_000u64;
        let mut irp: u64 = 0x1000;
        let mut usbpcap = |device: u16, endpoint: u8, transfer: u8, info: u8, body: &[u8], stage: Option<u8>| -> Vec<u8> {
            let header_len: u16 = if stage.is_some() { 28 } else { 27 };
            let mut h = Vec::with_capacity(header_len as usize + body.len());
            h.extend_from_slice(&header_len.to_le_bytes());
            h.extend_from_slice(&irp.to_le_bytes());
            irp += 1;
            h.extend_from_slice(&0u32.to_le_bytes()); // USBD_STATUS_SUCCESS
            h.extend_from_slice(&0x000Au16.to_le_bytes());
            h.push(info);
            h.extend_from_slice(&1u16.to_le_bytes()); // bus
            h.extend_from_slice(&device.to_le_bytes());
            h.push(endpoint);
            h.push(transfer);
            h.extend_from_slice(&(body.len() as u32).to_le_bytes());
            if let Some(st) = stage {
                h.push(st);
            }
            h.extend_from_slice(body);
            h
        };
        let setup_pkt = |bm: u8, req: u8, val: u16, idx: u16, len: u16| -> [u8; 8] {
            let mut b = [0u8; 8];
            b[0] = bm;
            b[1] = req;
            b[2..4].copy_from_slice(&val.to_le_bytes());
            b[4..6].copy_from_slice(&idx.to_le_bytes());
            b[6..8].copy_from_slice(&len.to_le_bytes());
            b
        };
        let epb = |at_ms: u64, pkt: &[u8]| -> Vec<u8> {
            let ts = base_ns + at_ms * 1_000_000;
            let mut body = Vec::with_capacity(20 + pkt.len());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
            body.extend_from_slice(&(ts as u32).to_le_bytes());
            body.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            body.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            body.extend_from_slice(pkt);
            pcapng_block(6, &body)
        };
        let bulk_frame = |counter: u16, status: u8| -> Vec<u8> {
            let mut body = vec![0x52, 0x45, 0x41];
            body.extend_from_slice(&counter.to_le_bytes());
            body.push(status);
            let crc = crc16_xmodem(&body);
            body.extend_from_slice(&crc.to_le_bytes());
            body
        };

        let mut shb_body = Vec::new();
        shb_body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        shb_body.extend_from_slice(&1u16.to_le_bytes());
        shb_body.extend_from_slice(&0u16.to_le_bytes());
        shb_body.extend_from_slice(&u64::MAX.to_le_bytes());
        let shb = pcapng_block(0x0A0D_0D0A, &shb_body);

        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&249u16.to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        idb_body.extend_from_slice(&262_144u32.to_le_bytes());
        idb_body.extend_from_slice(&9u16.to_le_bytes());
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.extend_from_slice(&[9, 0, 0, 0]);
        let idb = pcapng_block(1, &idb_body);

        let dev_desc: [u8; 18] = [
            0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40,
            0x34, 0x12, 0xCD, 0xAB, 0x00, 0x01, 0x01, 0x02, 0x00, 0x01,
        ];
        let cfg_desc: [u8; 39] = [
            0x09, 0x02, 0x27, 0x00, 0x01, 0x01, 0x00, 0xC0, 0x64,
            0x09, 0x04, 0x00, 0x00, 0x03, 0xFF, 0x00, 0x00, 0x00,
            0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00,
            0x07, 0x05, 0x82, 0x02, 0x00, 0x02, 0x00,
            0x07, 0x05, 0x86, 0x03, 0x40, 0x00, 0x08,
        ];
        let mut str_desc = vec![0x12u8, 0x03];
        for ch in "REA Labs".encode_utf16() {
            str_desc.extend_from_slice(&ch.to_le_bytes());
        }

        let mut out = Vec::new();
        out.extend_from_slice(&shb);
        out.extend_from_slice(&idb);
        let frames = vec![
            epb(0, &usbpcap(0, 0x00, 2, 0, &setup_pkt(0x00, 0x05, 0x0002, 0, 0), Some(0))),
            epb(1, &usbpcap(2, 0x80, 2, 0, &setup_pkt(0x80, 0x06, 0x0112, 0, 0x0012), Some(0))),
            epb(2, &usbpcap(2, 0x80, 2, 1, &dev_desc, Some(1))),
            epb(3, &usbpcap(2, 0x80, 2, 0, &setup_pkt(0x80, 0x06, 0x0227, 0, 0x0027), Some(0))),
            epb(4, &usbpcap(2, 0x80, 2, 1, &cfg_desc, Some(1))),
            epb(5, &usbpcap(2, 0x80, 2, 0, &setup_pkt(0x80, 0x06, 0x0301, 0x0409, 0x00FF), Some(0))),
            epb(6, &usbpcap(2, 0x80, 2, 1, &str_desc, Some(1))),
            epb(7, &usbpcap(2, 0x00, 2, 0, &setup_pkt(0x00, 0x09, 0x0001, 0, 0), Some(0))),
            epb(8, &usbpcap(2, 0x00, 2, 0, &[], Some(2))),
            epb(9, &usbpcap(2, 0x80, 2, 0, &setup_pkt(0xC0, 0xB2, 0x0001, 0, 4), Some(0))),
            epb(10, &usbpcap(2, 0x80, 2, 1, b"REA!", Some(1))),
            epb(20, &usbpcap(2, 0x02, 3, 0, &bulk_frame(0x0100, 0x0A), None)),
            epb(30, &usbpcap(2, 0x02, 3, 0, &bulk_frame(0x0200, 0x14), None)),
            epb(40, &usbpcap(2, 0x02, 3, 0, &bulk_frame(0x0300, 0x1E), None)),
            epb(45, &usbpcap(2, 0x82, 3, 1, b"REA ST\x00\x00", None)),
            epb(50, &usbpcap(2, 0x86, 1, 1, &[1, 0, 0, 0], None)),
            epb(58, &usbpcap(2, 0x86, 1, 1, &[2, 0, 0, 0], None)),
            epb(66, &usbpcap(2, 0x86, 1, 1, &[3, 0, 0, 0], None)),
        ];
        for f in frames {
            out.extend_from_slice(&f);
        }
        out
    }

    #[test]
    fn synthesize_usb_driver_recovers_model_and_emits_artifacts() {
        let dir = crate::root_hygiene::runtime_scratch_root()
            .join(format!("usb-driver-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test scratch dir");
        let capture = dir.join("fixture.pcapng");
        let out_dir = dir.join("out");
        std::fs::write(&capture, synthetic_usbpcap_capture()).expect("write capture");

        let res = call(
            "synthesize_usb_driver",
            &obj(vec![
                ("capture", s(&capture.to_string_lossy())),
                ("output_dir", s(&out_dir.to_string_lossy())),
                ("build_proof", Bool(false)),
            ]),
        )
        .expect("synthesize_usb_driver succeeds");

        let model = res.get("model").expect("model present");
        let dev = model.get("device").expect("device present");
        assert_eq!(dev.get("vendor_id").and_then(|v| v.text()).ok(), Some("1234"));
        assert_eq!(dev.get("product_id").and_then(|v| v.text()).ok(), Some("abcd"));
        let eps = model.get("endpoints").and_then(|v| v.array()).expect("endpoints array");
        assert!(eps.len() >= 3, "expected bulk out/in and interrupt endpoints, got {}", eps.len());
        let src = std::fs::read_to_string(out_dir.join("rea_usb_driver.c")).expect("driver source");
        assert!(src.contains("0x1234") && src.contains("0xabcd"), "driver source carries VID/PID");
        assert!(out_dir.join("Makefile").is_file(), "Makefile emitted");
        assert!(out_dir.join("PROTOCOL.md").is_file(), "PROTOCOL.md emitted");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn synthesize_usb_driver_rejects_non_usb_capture() {
        let dir = crate::root_hygiene::runtime_scratch_root()
            .join(format!("usb-driver-nonusb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test scratch dir");
        let capture = dir.join("eth.pcap");
        // Classic LE pcap with linktype = 1 (Ethernet)
        let mut hdr = vec![0xD4, 0xC3, 0xB2, 0xA1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 1, 0, 0, 0];
        hdr.resize(24, 0);
        std::fs::write(&capture, hdr).expect("write eth pcap");
        let err = call(
            "synthesize_usb_driver",
            &obj(vec![
                ("capture", s(&capture.to_string_lossy())),
                ("build_proof", Bool(false)),
            ]),
        )
        .expect_err("non-USB capture must be rejected");
        assert!(err.contains("USB") || err.contains("link"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}