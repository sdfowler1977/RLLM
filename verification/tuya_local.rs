//! Native twin of the local Tuya device protocol.
//!
//! The checks cover the AES-128 implementation in both directions against the
//! FIPS-197 known answer, the PKCS#7 padding, the IEEE CRC-32 known answer,
//! the 55AA framing, the protocol 3.3 version header rule and a real loopback
//! device that answers DP_QUERY and CONTROL over a real socket. The device is
//! not the module under test: it decrypts the request with its own key, reads
//! the JSON the client produced and answers with its own encrypted body.
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_cabi_stub.rs"]
mod rea_cabi_stub;
include!("../core/lib.rs");
pub fn exchange(root: &std::path::Path, line: &str) -> String {
    rea_cabi_stub::exchange(root, line)
}

#[path = "twin/check_report.rs"]
mod check_report;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

/// The key the loopback device holds.
const DEVICE_KEY: &str = "0123456789abcdef";
/// A key that is the right length but not the device key.
const WRONG_KEY: &str = "ffffffffffffffff";

struct Report {
    passed: usize,
    failed: Vec<String>,
}

impl Report {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            self.passed += 1;
        } else {
            self.failed.push(what.to_string());
        }
    }

    fn finish(self, name: &str) {
        for line in &self.failed {
            println!("FAILED: {line}");
        }
        println!(
            "{name}: {} checks passed, {} failed",
            self.passed,
            self.failed.len()
        );
        if !self.failed.is_empty() {
            std::process::exit(1);
        }
        check_report::publish_count(name, self.passed);
    }
}

/// Read one frame from a stream, the way a device reads a request.
fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).ok()?;
    let length = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    if length < 8 {
        return None;
    }
    let mut trailer = vec![0u8; (length - 8) as usize + 8];
    stream.read_exact(&mut trailer).ok()?;
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&trailer);
    Some(bytes)
}

/// The loopback device: it decrypts the request, reads it and answers.
fn serve(listener: TcpListener, records: Sender<String>) {
    let mut key = [0u8; 16];
    for (index, byte) in DEVICE_KEY.as_bytes().iter().enumerate() {
        key[index] = *byte;
    }
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else { break };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Some(request) = read_frame(&mut stream) else { continue };
        let Ok(frame) = tuya_local::unpack_frame(&request) else { continue };
        let mut body = frame.payload.as_slice();
        if tuya_local::carries_version_header(frame.cmd)
            && body.len() >= tuya_local::VERSION_HEADER_LEN
        {
            body = &body[tuya_local::VERSION_HEADER_LEN..];
        }
        let plain = tuya_local::decrypt_payload(&key, body).ok();
        let text = plain
            .as_ref()
            .map(|bytes| String::from_utf8_lossy(bytes).to_string())
            .unwrap_or_default();
        let _ = records.send(text.clone());
        let request_value = parse(&text).ok();
        let device_id = request_value
            .as_ref()
            .and_then(|value| value.get("devId").ok())
            .and_then(|value| value.text().ok())
            .unwrap_or("")
            .to_string();
        if device_id == "device-silent" {
            continue;
        }
        let dps = request_value
            .as_ref()
            .and_then(|value| value.get("dps").ok())
            .map(|value| value.string())
            .unwrap_or_else(|| "{\"1\":true}".to_string());
        let (return_code, with_version) = match device_id.as_str() {
            "device-fail" => (1u32, false),
            "device-noversion" => (0u32, false),
            _ => (0u32, true),
        };
        let reply_text = if return_code == 0 {
            format!("{{\"devId\":{},\"dps\":{}}}", quote(&device_id), dps)
        } else {
            String::new()
        };
        let mut payload = return_code.to_be_bytes().to_vec();
        if with_version {
            payload.extend_from_slice(&tuya_local::version_header("3.3").unwrap_or_default());
        }
        if !reply_text.is_empty() {
            payload.extend_from_slice(&tuya_local::encrypt_payload(&key, reply_text.as_bytes()));
        }
        let reply = tuya_local::pack_frame(frame.seq + 1, frame.cmd, &payload);
        let _ = stream.write_all(&reply);
        let _ = stream.flush();
    }
}

/// Take the next request body the device read.
fn take(records: &Receiver<String>) -> String {
    records
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default()
}

/// The device that answers a discovery broadcast.
fn discovery_responder() -> (u16, thread::JoinHandle<bool>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind the discovery responder");
    let port = socket.local_addr().expect("read the discovery port").port();
    let handle = thread::spawn(move || {
        let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
        let mut buffer = [0u8; 4096];
        let Ok((count, from)) = socket.recv_from(&mut buffer) else {
            return false;
        };
        let Ok(frame) = tuya_local::unpack_frame(&buffer[..count]) else {
            return false;
        };
        let payload = b"{\"ip\":\"127.0.0.1\",\"gwId\":\"gw-1\",\"uid\":\"uid-1\",\"t\":1700000000,\"encrypted\":true,\"productKey\":\"pk-1\",\"devId\":\"dev-1\"}";
        let reply = tuya_local::pack_frame(frame.seq + 1, tuya_local::CMD_UDP_NEW, payload);
        socket.send_to(&reply, from).is_ok()
    });
    (port, handle)
}

fn main() {
    use rea_owned::{arr, get, n};
    let mut report = Report {
        passed: 0,
        failed: Vec::new(),
    };

    // --- AES-128 against the FIPS-197 known answer ---
    let kat_key: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let kat_plain: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let kat_cipher: [u8; 16] = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5,
        0x5a,
    ];
    let encrypted = tuya_local::aes128_encrypt_block(&kat_key, &kat_plain);
    report.check(
        encrypted == kat_cipher,
        "AES-128 encrypts the FIPS-197 known answer",
    );
    let decrypted = tuya_local::aes128_decrypt_block(&kat_key, &kat_cipher);
    report.check(
        decrypted == kat_plain,
        "AES-128 decrypts the FIPS-197 known answer",
    );
    let round_trip = tuya_local::aes128_decrypt_block(&kat_key, &encrypted);
    report.check(
        round_trip == kat_plain,
        "AES-128 decryption undoes AES-128 encryption",
    );

    // --- PKCS#7 padding ---
    let padded = tuya_local::pkcs7_pad(b"0123456789abcdef");
    report.check(
        padded.len() == 32 && padded[16..].iter().all(|byte| *byte == 16),
        "PKCS#7 pads a whole block with a whole block of padding",
    );
    let padded = tuya_local::pkcs7_pad(b"");
    report.check(
        padded.len() == 16 && padded.iter().all(|byte| *byte == 16),
        "PKCS#7 pads an empty body with a whole block of padding",
    );
    let padded = tuya_local::pkcs7_pad(b"abcde");
    report.check(
        padded.len() == 16 && padded[5..].iter().all(|byte| *byte == 11),
        "PKCS#7 pads a short body with the missing bytes",
    );
    let body = b"the body that travels to the device";
    report.check(
        tuya_local::pkcs7_unpad(&tuya_local::pkcs7_pad(body)).as_deref() == Ok(body),
        "PKCS#7 padding round trips",
    );
    let mut broken = tuya_local::pkcs7_pad(body);
    let last = broken.len() - 1;
    broken[last] = 3;
    report.check(
        tuya_local::pkcs7_unpad(&broken).is_err(),
        "PKCS#7 padding with a broken pad byte is refused",
    );

    // --- AES-128 in ECB mode ---
    let first: [u8; 16] = *b"0123456789abcdef";
    let second: [u8; 16] = *b"fedcba9876543210";
    let two_blocks = [first, second].concat();
    let mut expected = tuya_local::aes128_encrypt_block(&kat_key, &first).to_vec();
    expected.extend_from_slice(&tuya_local::aes128_encrypt_block(&kat_key, &second));
    let ciphertext = tuya_local::encrypt_payload(&kat_key, &two_blocks);
    report.check(
        ciphertext.len() == 48 && ciphertext[..32] == expected[..],
        "AES-128 encrypts one block per block",
    );
    report.check(
        tuya_local::decrypt_payload(&kat_key, &ciphertext).as_deref() == Ok(&two_blocks[..]),
        "the encrypted body decrypts back to the two blocks",
    );

    // --- CRC-32 ---
    report.check(
        tuya_local::crc32(b"123456789") == 0xcbf4_3926,
        "CRC-32 matches the IEEE known answer",
    );
    report.check(
        tuya_local::crc32(b"") == 0,
        "CRC-32 of an empty run is zero",
    );
    report.check(
        tuya_local::crc32(b"The quick brown fox jumps over the lazy dog") == 0x414f_a339,
        "CRC-32 matches the second known answer",
    );

    // --- 55AA framing ---
    let payload = b"hello frame".to_vec();
    let frame = tuya_local::pack_frame(7, tuya_local::CMD_CONTROL, &payload);
    let parsed = tuya_local::unpack_frame(&frame).expect("the frame unpacks");
    report.check(
        parsed.seq == 7
            && parsed.cmd == tuya_local::CMD_CONTROL
            && parsed.payload == payload,
        "a packed frame unpacks to the same sequence, command and payload",
    );
    report.check(
        parsed.length as usize == payload.len() + 8,
        "the length field counts the payload plus the eight byte trailer",
    );
    report.check(
        &frame[..4] == [0x00, 0x00, 0x55, 0xaa],
        "the frame starts with 000055AA",
    );
    report.check(
        &frame[frame.len() - 4..] == [0x00, 0x00, 0xaa, 0x55],
        "the frame ends with 0000AA55",
    );
    report.check(
        frame.len() == payload.len() + 24,
        "the frame is twenty four bytes longer than its payload",
    );
    let mut broken = frame.clone();
    let checksum_at = broken.len() - 8;
    broken[checksum_at] ^= 0xff;
    report.check(
        tuya_local::unpack_frame(&broken).is_err(),
        "a frame with a broken checksum is refused",
    );
    let mut broken = frame.clone();
    broken[0] = 0x01;
    report.check(
        tuya_local::unpack_frame(&broken).is_err(),
        "a frame that does not start with 000055AA is refused",
    );
    let mut broken = frame.clone();
    let end = broken.len() - 1;
    broken[end] ^= 0xff;
    report.check(
        tuya_local::unpack_frame(&broken).is_err(),
        "a frame that does not end with 0000AA55 is refused",
    );

    // --- the protocol 3.3 version header rule ---
    report.check(
        tuya_local::carries_version_header(tuya_local::CMD_CONTROL),
        "CONTROL carries the version header",
    );
    report.check(
        tuya_local::carries_version_header(tuya_local::CMD_CONTROL_NEW),
        "CONTROL_NEW carries the version header",
    );
    report.check(
        !tuya_local::carries_version_header(tuya_local::CMD_DP_QUERY),
        "DP_QUERY does not carry the version header",
    );
    report.check(
        !tuya_local::carries_version_header(tuya_local::CMD_DP_QUERY_NEW),
        "DP_QUERY_NEW does not carry the version header",
    );
    report.check(
        !tuya_local::carries_version_header(tuya_local::CMD_UPDATEDPS),
        "UPDATEDPS does not carry the version header",
    );
    report.check(
        !tuya_local::carries_version_header(tuya_local::CMD_HEART_BEAT),
        "HEART_BEAT does not carry the version header",
    );
    let request_body = "{\"devId\":\"device-ok\"}";
    let control_payload =
        tuya_local::build_payload(tuya_local::CMD_CONTROL, "3.3", &kat_key, request_body)
            .expect("the control payload builds");
    let mut expected_header = b"3.3".to_vec();
    expected_header.extend_from_slice(&[0u8; 12]);
    report.check(
        control_payload.len() == 15 + 32 && control_payload[..15] == expected_header[..],
        "a CONTROL payload starts with the fifteen byte 3.3 header",
    );
    let query_payload =
        tuya_local::build_payload(tuya_local::CMD_DP_QUERY, "3.3", &kat_key, request_body)
            .expect("the query payload builds");
    report.check(
        &query_payload[..3] != &b"3.3"[..],
        "a DP_QUERY payload does not start with the version header",
    );
    report.check(
        query_payload == tuya_local::encrypt_payload(&kat_key, request_body.as_bytes()),
        "a DP_QUERY payload is the ciphertext alone",
    );
    report.check(
        tuya_local::decrypt_payload(&kat_key, &control_payload[15..]).as_deref()
            == Ok(request_body.as_bytes()),
        "the CONTROL payload decrypts to the body once the version header is stripped",
    );

    // --- the local key rule ---
    let refused = tuya_local::run(
        "tuya_status",
        &obj(vec![
            ("target", s("127.0.0.1")),
            ("device_id", s("device-ok")),
            ("local_key", s("short")),
        ]),
    );
    report.check(
        refused.is_err(),
        "a local key that is not sixteen bytes is refused",
    );
    report.check(
        refused
            .as_ref()
            .err()
            .map(|reason| reason.contains("16 bytes"))
            .unwrap_or(false),
        "the refused local key names the sixteen byte rule",
    );
    let refused = tuya_local::run(
        "tuya_status",
        &obj(vec![
            ("target", s("127.0.0.1")),
            ("device_id", s("device-ok")),
            ("local_key", s("0123456789abcdefg")),
        ]),
    );
    report.check(
        refused.is_err(),
        "a local key that is seventeen bytes is refused",
    );
    let refused = tuya_local::run(
        "tuya_status",
        &obj(vec![
            ("target", s("127.0.0.1")),
            ("device_id", s("device-ok")),
            ("local_key", s("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}")),
        ]),
    );
    report.check(
        refused.is_err(),
        "a local key that is not ASCII is refused",
    );

    // --- the tool surface ---
    for name in ["tuya_discover", "tuya_status", "tuya_control"] {
        report.check(
            tuya_local::TOOLS.iter().any(|(tool, _)| *tool == name),
            &format!("the module names the {name} tool"),
        );
    }
    let definitions = tuya_local::definitions();
    report.check(
        definitions.len() == 3,
        "every tool of the module has a definition",
    );
    report.check(
        definitions
            .iter()
            .all(|definition| !matches!(get(definition, "name"), Json::Null)),
        "every definition carries a name",
    );
    report.check(
        definitions
            .iter()
            .all(|definition| !matches!(get(definition, "inputSchema"), Json::Null)),
        "every definition carries an input schema",
    );
    let status_schema = tuya_local::input_schema("tuya_status").expect("the status schema");
    let required = arr(get(&status_schema, "required"));
    let properties = get(&status_schema, "properties");
    report.check(
        required.is_empty()
            && ["target", "device_id", "local_key", "name"]
                .iter()
                .all(|field| !matches!(get(properties, field), Json::Null)),
        "the status schema offers target, device id, local key and name, none required since saved devices fill them",
    );
    let control_schema = tuya_local::input_schema("tuya_control").expect("the control schema");
    report.check(
        arr(get(&control_schema, "anyOf")).len() == 2,
        "the control schema accepts a dps object or a power value",
    );
    report.check(
        tuya_local::input_schema("tuya_nothing").is_err(),
        "an unknown tool name has no schema",
    );
    report.check(
        tuya_local::run("tuya_nothing", &obj(vec![])).is_err(),
        "an unknown tool name is refused",
    );

    // --- the loopback device ---
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the loopback device");
    let device_port = listener.local_addr().expect("read the device port").port();
    let (records_tx, records_rx) = mpsc::channel::<String>();
    let device = thread::spawn(move || serve(listener, records_tx));

    let base = vec![
        ("target", s("127.0.0.1")),
        ("port", n(device_port)),
        ("uid", s("uid-1")),
        ("local_key", s(DEVICE_KEY)),
    ];
    let mut status_args = base.clone();
    status_args.push(("device_id", s("device-ok")));
    let status_answer = tuya_local::run("tuya_status", &obj(status_args));
    report.check(
        status_answer.is_ok(),
        "the status request is answered by the loopback device",
    );
    if let Ok(answer) = &status_answer {
        report.check(
            get(answer, "dps") == &obj(vec![("1", Bool(true))]),
            "the status answer reports the datapoints of the device",
        );
        report.check(
            get(get(answer, "reply"), "return_code").string() == "0",
            "the status answer reports the return code of the device",
        );
        report.check(
            get(get(answer, "request"), "cmd").string() == "10",
            "the status answer reports the request as a DP_QUERY frame",
        );
        report.check(
            get(get(answer, "request"), "version_header").string() == "false",
            "the DP_QUERY request carries no version header",
        );
        report.check(
            get(get(answer, "reply"), "version_header").string() == "true",
            "the reply that carries the version header is decoded",
        );
        report.check(
            get(answer, "request_body").text().unwrap_or("").contains("\"gwId\""),
            "the DP_QUERY request body carries the gateway id",
        );
        let request_digest = get(get(answer, "request"), "frame_sha256").text().unwrap_or("");
        let reply_digest = get(get(answer, "reply"), "frame_sha256").text().unwrap_or("");
        report.check(
            request_digest.len() == 64 && request_digest != reply_digest,
            "the status answer carries the digest of the bytes sent and received",
        );
    }
    let received = take(&records_rx);
    report.check(
        received.contains("\"devId\":\"device-ok\"") && received.contains("\"gwId\""),
        "the device received the DP_QUERY body the client built",
    );

    let mut status_args = base.clone();
    status_args.push(("device_id", s("device-noversion")));
    let status_answer = tuya_local::run("tuya_status", &obj(status_args));
    report.check(
        status_answer.is_ok(),
        "a reply without the version header is decoded",
    );
    if let Ok(answer) = &status_answer {
        report.check(
            get(get(answer, "reply"), "version_header").string() == "false",
            "the reply without the version header is reported as such",
        );
        report.check(
            get(answer, "dps") == &obj(vec![("1", Bool(true))]),
            "the reply without the version header still carries the datapoints",
        );
    }
    let _ = take(&records_rx);

    let mut control_args = base.clone();
    control_args.push(("device_id", s("device-ok")));
    control_args.push(("dps", obj(vec![("1", Bool(false))])));
    let control_answer = tuya_local::run("tuya_control", &obj(control_args));
    report.check(
        control_answer.is_ok(),
        "the control request is answered by the loopback device",
    );
    if let Ok(answer) = &control_answer {
        report.check(
            get(get(answer, "request"), "cmd").string() == "7",
            "the control answer reports the request as a CONTROL frame",
        );
        report.check(
            get(get(answer, "request"), "version_header").string() == "true",
            "the CONTROL request carries the version header",
        );
        report.check(
            get(answer, "dps_sent") == &obj(vec![("1", Bool(false))]),
            "the control answer reports the datapoints it set",
        );
    }
    let received = take(&records_rx);
    report.check(
        received.contains("\"dps\":{\"1\":false}"),
        "the device received the dps object the caller asked for",
    );

    let mut control_args = base.clone();
    control_args.push(("device_id", s("device-ok")));
    control_args.push(("power", s("on")));
    let control_answer = tuya_local::run("tuya_control", &obj(control_args));
    report.check(
        control_answer.is_ok(),
        "a power request is answered by the loopback device",
    );
    let received = take(&records_rx);
    report.check(
        received.contains("\"dps\":{\"1\":true}"),
        "a power request of on sets datapoint 1 to true",
    );

    let mut control_args = base.clone();
    control_args.push(("device_id", s("device-ok")));
    control_args.push(("power", s("off")));
    let control_answer = tuya_local::run("tuya_control", &obj(control_args));
    report.check(
        control_answer.is_ok(),
        "a power request of off is answered by the loopback device",
    );
    let received = take(&records_rx);
    report.check(
        received.contains("\"dps\":{\"1\":false}"),
        "a power request of off sets datapoint 1 to false",
    );

    let mut failing = base.clone();
    failing.push(("device_id", s("device-fail")));
    let failing_answer = tuya_local::run("tuya_status", &obj(failing));
    report.check(
        failing_answer.is_err(),
        "a device that answers with a non-zero return code is a failure",
    );
    report.check(
        failing_answer
            .as_ref()
            .err()
            .map(|reason| reason.contains("return code 1"))
            .unwrap_or(false),
        "the failed answer names the return code of the device",
    );
    let _ = take(&records_rx);

    let mut wrong = base.clone();
    wrong.push(("device_id", s("device-ok")));
    wrong.push(("local_key", s(WRONG_KEY)));
    let wrong_answer = tuya_local::run("tuya_status", &obj(wrong));
    report.check(
        wrong_answer.is_err(),
        "a wrong local key is a reported failure, not a silent success",
    );
    let _ = take(&records_rx);

    let mut silent = base.clone();
    silent.push(("device_id", s("device-silent")));
    let silent_answer = tuya_local::run("tuya_status", &obj(silent));
    report.check(
        silent_answer.is_err(),
        "a device that does not answer is a reported failure",
    );
    let _ = take(&records_rx);

    // --- saved device keys ---
    const FAKE_KEY: &str = "00112233445566778899aabbccddeeff";
    let saved_root = std::env::temp_dir().join(format!("rllm_tuya_saved_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&saved_root);
    let learned = saved_root.join("rllm").join("learned");
    std::fs::create_dir_all(&learned).expect("create the scratch learned directory");
    let prior_xdg = std::env::var_os("XDG_DATA_HOME");
    let prior_local = std::env::var_os("LOCALAPPDATA");
    std::env::set_var("XDG_DATA_HOME", &saved_root);
    std::env::set_var("LOCALAPPDATA", &saved_root);
    let inventory = obj(vec![
        ("note", s("scratch inventory for the saved-key checks")),
        ("devices", Arr(vec![
            obj(vec![
                ("name", s("Loopback Lamp")), ("device_id", s("device-ok")), ("ip", s("127.0.0.1")),
                ("port", n(device_port)), ("version", s("3.3")), ("local_key", s(DEVICE_KEY)),
                ("dps", obj(vec![("1", Bool(false))])),
            ]),
            obj(vec![
                ("name", s("Fake Key Plug")), ("device_id", s("device-fake")), ("ip", s("127.0.0.1")),
                ("version", s("3.3")), ("local_key", s(FAKE_KEY)),
            ]),
        ])),
    ]);
    std::fs::write(learned.join(tuya_local::SAVED_DEVICES_FILE), inventory.string()).expect("write the scratch inventory");
    let leaks = |rendered: &str| rendered.contains(DEVICE_KEY) || rendered.contains(FAKE_KEY);
    let render = |answer: &Result<Json>| match answer { Ok(value) => value.string(), Err(reason) => reason.clone() };

    let by_id = tuya_local::run("tuya_status", &obj(vec![("device_id", s("device-ok")), ("uid", s("uid-1"))]));
    report.check(by_id.is_ok(), "a status request naming only a saved device_id loads its key, target and port");
    if let Ok(answer) = &by_id {
        report.check(rea_owned::text(answer, "key_source") == "saved" && rea_owned::text(answer, "target") == "127.0.0.1"
            && rea_owned::text(answer, "device_name") == "Loopback Lamp", "the answer says the key came from the saved inventory");
        report.check(get(answer, "dps") == &obj(vec![("1", Bool(true))]), "the saved-key status reads the device datapoints");
    }
    report.check(!leaks(&render(&by_id)), "the saved-key status answer never carries the local key");
    let received = take(&records_rx);
    report.check(received.contains("\"devId\":\"device-ok\""), "the device decrypted the request made with the saved key");

    let by_name = tuya_local::run("tuya_status", &obj(vec![("name", s("loopback lamp"))]));
    report.check(by_name.as_ref().map(|a| rea_owned::text(a, "key_source") == "saved").unwrap_or(false), "a saved device name alone resolves the device");
    report.check(!leaks(&render(&by_name)), "the name-resolved answer never carries the local key");
    let _ = take(&records_rx);

    let by_name_control = tuya_local::run("tuya_control", &obj(vec![("name", s("Loopback Lamp")), ("power", s("on"))]));
    report.check(by_name_control.as_ref().map(|a| rea_owned::text(a, "key_source") == "saved").unwrap_or(false), "a control request resolves its key from the saved inventory");
    report.check(!leaks(&render(&by_name_control)), "the saved-key control answer never carries the local key");
    let _ = take(&records_rx);

    let ambiguous = tuya_local::run("tuya_status", &obj(vec![("target", s("127.0.0.1"))]));
    report.check(ambiguous.as_ref().err().map(|r| r.contains("2 saved devices")).unwrap_or(false), "a target shared by two saved devices is refused as ambiguous");
    report.check(!leaks(&render(&ambiguous)), "the ambiguity error never carries a local key");

    let bad_saved = tuya_local::run("tuya_status", &obj(vec![("device_id", s("device-fake"))]));
    report.check(bad_saved.as_ref().err().map(|r| r.contains("16 bytes")).unwrap_or(false), "a saved key of the wrong length is refused");
    report.check(!leaks(&render(&bad_saved)), "the refused saved key is never echoed in the error");

    let unknown = tuya_local::run("tuya_status", &obj(vec![("device_id", s("device-unknown"))]));
    report.check(unknown.as_ref().err().map(|r| r.contains("no saved device")).unwrap_or(false), "an unknown device without a key names the missing saved entry");
    report.check(!leaks(&render(&unknown)), "the missing-entry error never carries a local key");

    let mut explicit = base.clone();
    explicit.push(("device_id", s("device-ok")));
    let explicit_answer = tuya_local::run("tuya_status", &obj(explicit));
    report.check(explicit_answer.as_ref().map(|a| rea_owned::text(a, "key_source") == "request").unwrap_or(false), "a caller-supplied key is used as given");
    report.check(!leaks(&render(&explicit_answer)), "a caller-supplied key is not echoed either");
    let _ = take(&records_rx);

    match prior_xdg { Some(v) => std::env::set_var("XDG_DATA_HOME", v), None => std::env::remove_var("XDG_DATA_HOME") }
    match prior_local { Some(v) => std::env::set_var("LOCALAPPDATA", v), None => std::env::remove_var("LOCALAPPDATA") }
    let _ = std::fs::remove_dir_all(&saved_root);

    // --- discovery ---
    let (discovery_port, responder) = discovery_responder();
    let discovery_answer = tuya_local::run(
        "tuya_discover",
        &obj(vec![
            ("peers", Arr(vec![s(&format!("127.0.0.1:{discovery_port}"))])),
            ("timeout_ms", n(1500)),
        ]),
    );
    report.check(
        discovery_answer.is_ok(),
        "the discovery broadcast is answered by the loopback responder",
    );
    if let Ok(answer) = &discovery_answer {
        report.check(
            get(answer, "ports") == &Arr(vec![n(6666), n(6667)]),
            "the discovery answer reports the probed ports",
        );
        let replies = arr(get(answer, "replies"));
        report.check(
            replies.len() == 1,
            "the discovery answer carries the discovery reply once",
        );
        if let Some(reply) = replies.first() {
            report.check(
                get(reply, "source_ip").text().unwrap_or("") == "127.0.0.1",
                "the discovery reply carries its source address",
            );
            report.check(
                get(get(reply, "reply"), "devId").text().unwrap_or("") == "dev-1",
                "the discovery reply carries the device that answered",
            );
            report.check(
                matches!(get(get(reply, "reply"), "localKey"), Json::Null)
                    && matches!(get(get(reply, "reply"), "local_key"), Json::Null),
                "the discovery reply does not pretend to carry a local key",
            );
            report.check(
                get(reply, "frame_sha256").text().unwrap_or("").len() == 64,
                "the discovery reply carries the digest of its frame",
            );
        }
    }
    let responder_result = responder.join().unwrap_or(false);
    report.check(
        responder_result,
        "the loopback responder answers the discovery broadcast",
    );

    drop(device);
    report.finish("tuya_local");
}
