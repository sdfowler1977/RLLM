//! Local network control for Tuya-compatible devices.
//!
//! The client speaks the device LAN protocol directly on the local network: a
//! 55AA framed TCP session on port 6668 for status and control, and a UDP
//! discovery broadcast on ports 6666 and 6667. Everything here is written
//! against the protocol description with the Rust standard library only. No
//! third-party device library is linked, vendored or downloaded.
//!
//! Security notes:
//!
//! * The payload cipher is AES-128 in ECB mode with PKCS#7 padding and the
//!   device `local_key` used directly as its sixteen ASCII bytes. ECB is what
//!   the protocol specifies; it exposes equal plaintext blocks, so the key is
//!   the only secret on the wire.
//! * The 3.4 and 3.5 session-key and AES-GCM variants are deliberately not
//!   implemented. A device that demands them is reported as unsupported rather
//!   than talked to with the wrong cipher.
//! * The local key is never returned by an answer and never written to a log
//!   line. Only digests of the bytes that were sent and received are reported.
//!
//! Every answer carries the digest of the bytes that were sent and received
//! together with the exact frame fields, so a caller can verify the exchange.
//! A frame that was not answered is never reported as a success, and a device
//! that answers with a non-zero return code is reported as a failure.
use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Frame prefix that opens every 55AA frame.
pub const PREFIX: u32 = 0x0000_55AA;
/// Frame suffix that closes every 55AA frame.
pub const SUFFIX: u32 = 0x0000_AA55;
/// TCP port the device listens on for status and control.
pub const DEVICE_PORT: u16 = 6668;
/// UDP ports probed during discovery: the 3.1 style and the 3.2/3.3 style port.
pub const DISCOVERY_PORTS: [u16; 2] = [6666, 6667];

/// Control the device state.
pub const CMD_CONTROL: u32 = 7;
/// Device pushed status.
pub const CMD_STATUS: u32 = 8;
/// Device heartbeat.
pub const CMD_HEART_BEAT: u32 = 9;
/// Query the datapoint state.
pub const CMD_DP_QUERY: u32 = 10;
/// Control the device state, newer command id.
pub const CMD_CONTROL_NEW: u32 = 13;
/// Query the datapoint state, newer command id.
pub const CMD_DP_QUERY_NEW: u32 = 16;
/// Device pushed datapoint update.
pub const CMD_UPDATEDPS: u32 = 18;
/// UDP discovery request.
pub const CMD_UDP_NEW: u32 = 19;

/// Length of the plaintext version header that precedes the ciphertext.
pub const VERSION_HEADER_LEN: usize = 15;
/// Largest reply frame this client accepts.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Default timeout for one exchange.
pub const DEFAULT_TIMEOUT_MS: u64 = 3000;
/// Largest timeout a caller may ask for.
pub const MAX_TIMEOUT_MS: u64 = 60_000;
/// Largest frame body that is also rendered as hex in an answer.
pub const MAX_HEX_BYTES: usize = 8192;

/// The tools this module answers for.
pub const TOOLS: &[(&str, &str)] = &[
    ("tuya_discover", "Discover Tuya-compatible devices on the local network with a UDP broadcast on ports 6666 and 6667. Returns every reply with its source address, the probed ports and the digest of each frame. Needs no device key."),
    ("tuya_status", "Read the datapoint state of a Tuya-compatible device over the local TCP session on port 6668. Sends an encrypted DP_QUERY, decrypts the reply and returns the dps object with the digest of the bytes sent and received."),
    ("tuya_control", "Set datapoints on a Tuya-compatible device over the local TCP session on port 6668. Sends an encrypted CONTROL carrying a dps object or a power on/off value and returns the device reply with the digest of the bytes sent and received."),
];

// ---------------------------------------------------------------------------
// AES-128 (FIPS-197)
// ---------------------------------------------------------------------------

/// Multiply two bytes in GF(2^8) with the AES polynomial.
const fn gmul(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut x = a;
    let mut y = b;
    let mut bit = 0;
    while bit < 8 {
        if y & 1 == 1 {
            result ^= x;
        }
        let carry = x & 0x80;
        x <<= 1;
        if carry != 0 {
            x ^= 0x1b;
        }
        y >>= 1;
        bit += 1;
    }
    result
}

/// Double a byte in GF(2^8).
const fn xtime(a: u8) -> u8 {
    let value = a as u16;
    let shifted = value << 1;
    let reduced = shifted ^ if value & 0x80 != 0 { 0x1b } else { 0 };
    reduced as u8
}

/// Multiplicative inverse in GF(2^8); zero maps to zero.
const fn ginv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exponent = 254u32;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = gmul(result, base);
        }
        base = gmul(base, base);
        exponent >>= 1;
    }
    result
}

/// Rotate a byte left by `amount` bits, where `amount` is 1 to 7.
const fn rotl8(value: u8, amount: u32) -> u8 {
    (value << amount) | (value >> (8 - amount))
}

/// The AES substitution box, built from the GF(2^8) inverse and the affine map.
const fn build_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut index = 0usize;
    while index < 256 {
        let inverse = ginv(index as u8);
        table[index] = inverse
            ^ rotl8(inverse, 1)
            ^ rotl8(inverse, 2)
            ^ rotl8(inverse, 3)
            ^ rotl8(inverse, 4)
            ^ 0x63;
        index += 1;
    }
    table
}

/// The inverse substitution box.
const fn build_inv_sbox() -> [u8; 256] {
    let forward = build_sbox();
    let mut table = [0u8; 256];
    let mut index = 0usize;
    while index < 256 {
        table[forward[index] as usize] = index as u8;
        index += 1;
    }
    table
}

const SBOX: [u8; 256] = build_sbox();
const INV_SBOX: [u8; 256] = build_inv_sbox();
const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Expand a 128 bit key into the eleven AES-128 round keys.
fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut words = [[0u8; 4]; 44];
    for index in 0..4 {
        words[index] = [
            key[4 * index],
            key[4 * index + 1],
            key[4 * index + 2],
            key[4 * index + 3],
        ];
    }
    for index in 4..44 {
        let mut temp = words[index - 1];
        if index % 4 == 0 {
            temp = [
                SBOX[temp[1] as usize] ^ RCON[index / 4],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
                SBOX[temp[0] as usize],
            ];
        }
        for byte in 0..4 {
            words[index][byte] = words[index - 4][byte] ^ temp[byte];
        }
    }
    let mut round_keys = [[0u8; 16]; 11];
    for round in 0..11 {
        for word in 0..4 {
            for byte in 0..4 {
                round_keys[round][4 * word + byte] = words[4 * round + word][byte];
            }
        }
    }
    round_keys
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for index in 0..16 {
        state[index] ^= round_key[index];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INV_SBOX[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let mut out = [0u8; 16];
    for col in 0..4 {
        for row in 0..4 {
            out[4 * col + row] = state[4 * ((col + row) % 4) + row];
        }
    }
    *state = out;
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let mut out = [0u8; 16];
    for col in 0..4 {
        for row in 0..4 {
            out[4 * col + row] = state[4 * ((col + 4 - row) % 4) + row];
        }
    }
    *state = out;
}

fn mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let a0 = state[4 * col];
        let a1 = state[4 * col + 1];
        let a2 = state[4 * col + 2];
        let a3 = state[4 * col + 3];
        state[4 * col] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        state[4 * col + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        state[4 * col + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        state[4 * col + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let a0 = state[4 * col];
        let a1 = state[4 * col + 1];
        let a2 = state[4 * col + 2];
        let a3 = state[4 * col + 3];
        state[4 * col] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        state[4 * col + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        state[4 * col + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        state[4 * col + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
}

/// Encrypt one 16 byte block with AES-128.
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let round_keys = expand_key(key);
    let mut state = *block;
    add_round_key(&mut state, &round_keys[0]);
    for round in 1..10 {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, &round_keys[round]);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[10]);
    state
}

/// Decrypt one 16 byte block with AES-128.
pub fn aes128_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let round_keys = expand_key(key);
    let mut state = *block;
    add_round_key(&mut state, &round_keys[10]);
    for round in (1..10).rev() {
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, &round_keys[round]);
        inv_mix_columns(&mut state);
    }
    inv_shift_rows(&mut state);
    inv_sub_bytes(&mut state);
    add_round_key(&mut state, &round_keys[0]);
    state
}

/// Pad a body to a whole number of AES blocks with PKCS#7.
pub fn pkcs7_pad(body: &[u8]) -> Vec<u8> {
    let padding = 16 - (body.len() % 16);
    let mut out = body.to_vec();
    out.extend(std::iter::repeat(padding as u8).take(padding));
    out
}

/// Remove the PKCS#7 padding of a decrypted body.
pub fn pkcs7_unpad(body: &[u8]) -> Result<Vec<u8>> {
    if body.is_empty() || body.len() % 16 != 0 {
        return Err("The padded body is not a whole number of AES blocks".into());
    }
    let padding = *body.last().unwrap_or(&0) as usize;
    if padding == 0 || padding > 16 || padding > body.len() {
        return Err("The decrypted body carries no valid PKCS#7 padding".into());
    }
    if body[body.len() - padding..].iter().any(|byte| *byte as usize != padding) {
        return Err("The decrypted body carries no valid PKCS#7 padding".into());
    }
    Ok(body[..body.len() - padding].to_vec())
}

/// Encrypt a body with AES-128 in ECB mode and PKCS#7 padding.
pub fn encrypt_payload(key: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(body);
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        out.extend_from_slice(&aes128_encrypt_block(key, &block));
    }
    out
}

/// Decrypt an AES-128 ECB body and strip the PKCS#7 padding.
pub fn decrypt_payload(key: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err("The ciphertext is not a whole number of AES blocks".into());
    }
    let mut plain = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        plain.extend_from_slice(&aes128_decrypt_block(key, &block));
    }
    pkcs7_unpad(&plain)
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

/// Read a big-endian u32 from a byte slice.
fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The standard IEEE 802.3 CRC-32 of a byte run.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

/// One 55AA frame.
#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    /// The frame sequence number.
    pub seq: u32,
    /// The command identifier.
    pub cmd: u32,
    /// The frame payload.
    pub payload: Vec<u8>,
    /// The checksum carried by the frame.
    pub crc: u32,
    /// The length field, which counts the payload plus the eight byte trailer.
    pub length: u32,
}

/// Build a 55AA frame around a payload.
pub fn pack_frame(seq: u32, cmd: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + payload.len());
    out.extend_from_slice(&PREFIX.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&cmd.to_be_bytes());
    out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(payload);
    let checksum = crc32(&out);
    out.extend_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(&SUFFIX.to_be_bytes());
    out
}

/// Read the first 55AA frame in a byte run.
pub fn unpack_frame(bytes: &[u8]) -> Result<Frame> {
    if bytes.len() < 20 {
        return Err(format!("A frame needs at least 20 bytes, got {}", bytes.len()));
    }
    let prefix = read_u32(bytes, 0);
    if prefix != PREFIX {
        return Err(format!("The frame does not start with 000055AA (got {prefix:08x})"));
    }
    let seq = read_u32(bytes, 4);
    let cmd = read_u32(bytes, 8);
    let length = read_u32(bytes, 12);
    if length < 8 {
        return Err(format!("The frame length field {length} is below the eight byte trailer"));
    }
    let payload_len = (length - 8) as usize;
    let total = 16 + payload_len + 8;
    if bytes.len() < total {
        return Err(format!("The frame needs {total} bytes, got {}", bytes.len()));
    }
    let payload = bytes[16..16 + payload_len].to_vec();
    let checksum = read_u32(bytes, 16 + payload_len);
    let suffix = read_u32(bytes, 20 + payload_len);
    if suffix != SUFFIX {
        return Err(format!("The frame does not end with 0000AA55 (got {suffix:08x})"));
    }
    let computed = crc32(&bytes[..16 + payload_len]);
    if computed != checksum {
        return Err(format!("The frame checksum {checksum:08x} does not match the computed {computed:08x}"));
    }
    Ok(Frame {
        seq,
        cmd,
        payload,
        crc: checksum,
        length,
    })
}

/// The plaintext version header that precedes the ciphertext of a command.
pub fn version_header(version: &str) -> Result<Vec<u8>> {
    let bytes = version.as_bytes();
    if bytes.is_empty() {
        return Err("A protocol version is required".into());
    }
    if bytes.len() > VERSION_HEADER_LEN {
        return Err(format!("The protocol version {version} does not fit in the {VERSION_HEADER_LEN} byte header"));
    }
    let mut header = vec![0u8; VERSION_HEADER_LEN];
    header[..bytes.len()].copy_from_slice(bytes);
    Ok(header)
}

/// Whether a command carries the version header in front of its ciphertext.
///
/// The query, update and heartbeat commands carry their body directly. The
/// control commands carry the version header.
pub fn carries_version_header(cmd: u32) -> bool {
    !matches!(
        cmd,
        CMD_DP_QUERY | CMD_DP_QUERY_NEW | CMD_UPDATEDPS | CMD_HEART_BEAT
    )
}

/// Build the frame payload of one command: the version header when the
/// command carries it, followed by the AES-128 ciphertext of the body.
pub fn build_payload(cmd: u32, version: &str, key: &[u8; 16], body: &str) -> Result<Vec<u8>> {
    let ciphertext = encrypt_payload(key, body.as_bytes());
    if !carries_version_header(cmd) {
        return Ok(ciphertext);
    }
    let mut payload = version_header(version)?;
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

/// Build the complete request frame of one command.
pub fn build_request(seq: u32, cmd: u32, version: &str, key: &[u8; 16], body: &str) -> Result<Vec<u8>> {
    let payload = build_payload(cmd, version, key, body)?;
    Ok(pack_frame(seq, cmd, &payload))
}

/// Whether a reply body starts with a plaintext version header.
fn looks_like_version_header(bytes: &[u8]) -> bool {
    if bytes.len() < VERSION_HEADER_LEN {
        return false;
    }
    if bytes[3..VERSION_HEADER_LEN].iter().any(|byte| *byte != 0) {
        return false;
    }
    bytes[0].is_ascii_digit() && bytes[1] == b'.' && bytes[2].is_ascii_digit()
}

/// A decoded device reply.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The reply sequence number.
    pub seq: u32,
    /// The reply command identifier.
    pub cmd: u32,
    /// The return code the device reported.
    pub return_code: u32,
    /// Whether the reply carried a plaintext version header.
    pub version_header: bool,
    /// The decoded reply body, when the reply carried one.
    pub body: Option<Json>,
    /// The decoded reply body as text.
    pub body_text: String,
    /// The raw reply payload.
    pub payload: Vec<u8>,
}

/// Decode a device reply: the return code, an optional version header and the
/// ciphertext that follows it.
pub fn decode_reply(frame: &Frame, key: &[u8; 16]) -> Result<Reply> {
    if frame.payload.len() < 4 {
        return Err(format!(
            "The reply payload is {} bytes, too short for the four byte return code",
            frame.payload.len()
        ));
    }
    let return_code = read_u32(&frame.payload, 0);
    let mut rest = &frame.payload[4..];
    let mut has_version = false;
    if looks_like_version_header(rest) {
        has_version = true;
        rest = &rest[VERSION_HEADER_LEN..];
    } else if rest.len() > VERSION_HEADER_LEN && rest.len() % 16 != 0 && (rest.len() - VERSION_HEADER_LEN) % 16 == 0 {
        // "device22" style firmware prefixes CONTROL_NEW answers with a
        // header whose bytes are not the plain version string; the length
        // still shows the header is there.
        has_version = true;
        rest = &rest[VERSION_HEADER_LEN..];
    }
    if rest.is_empty() {
        return Ok(Reply {
            seq: frame.seq,
            cmd: frame.cmd,
            return_code,
            version_header: has_version,
            body: None,
            body_text: String::new(),
            payload: frame.payload.clone(),
        });
    }
    let plain = decrypt_payload(key, rest)
        .map_err(|failure| format!("The reply payload did not decrypt: {failure}"))?;
    let text = String::from_utf8(plain)
        .map_err(|_| "The reply payload decrypted to text that is not UTF-8".to_string())?;
    let value = parse(&text).map_err(|failure| { let preview: String = text.chars().take(64).map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '.' }).collect(); format!("The reply payload did not decode as JSON: {failure} (cmd {}, {} plaintext bytes, starts {preview:?})", frame.cmd, text.len()) })?;
    Ok(Reply {
        seq: frame.seq,
        cmd: frame.cmd,
        return_code,
        version_header: has_version,
        body: Some(value),
        body_text: text,
        payload: frame.payload.clone(),
    })
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

/// The current time in whole seconds since the Unix epoch.
pub fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

/// The device local key, which must be exactly sixteen ASCII bytes.
fn local_key(args: &Json) -> Result<[u8; 16]> {
    let raw = text(args, "local_key");
    if raw.is_empty() {
        return Err("A device local_key is required".into());
    }
    if raw.len() != 16 {
        return Err(format!(
            "The device local_key must be exactly 16 bytes, got {}",
            raw.len()
        ));
    }
    if !raw.is_ascii() {
        return Err("The device local_key must be 16 ASCII bytes".into());
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(raw.as_bytes());
    Ok(key)
}

// ---------------------------------------------------------------------------
// Saved device keys
// ---------------------------------------------------------------------------

/// File name of the saved device inventory under the learned directory. It is
/// kept apart from the playbook registry so playbook saves never rewrite it.
pub const SAVED_DEVICES_FILE: &str = "tuya_devices.json";

/// Candidate locations of the saved device inventory, in the product data
/// directory order: XDG_DATA_HOME, then LOCALAPPDATA, then ~/.local/share.
pub fn saved_devices_paths() -> Vec<std::path::PathBuf> {
    let mut bases = Vec::new();
    for var in ["XDG_DATA_HOME", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(var) {
            if !base.is_empty() && !base.contains('\0') { bases.push(std::path::PathBuf::from(base)); }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() { bases.push(std::path::PathBuf::from(home).join(".local").join("share")); }
    }
    let mut paths: Vec<_> = bases.into_iter().map(|base| base.join("rllm").join("learned").join(SAVED_DEVICES_FILE)).collect();
    // The shared learned directory is already one of the candidates on desktop
    // when LOCALAPPDATA, XDG_DATA_HOME, or HOME is set. Append it only when it
    // is new, so that order stays put. On Android the app files directory is
    // the one the inventory must be read from, so it leads the list.
    if let Ok(learned) = super::peer_sync::learned_dir() {
        let extra = learned.join(SAVED_DEVICES_FILE);
        if let Some(index) = paths.iter().position(|path| path == &extra) {
            if cfg!(target_os = "android") && index != 0 {
                let path = paths.remove(index);
                paths.insert(0, path);
            }
        } else if cfg!(target_os = "android") {
            paths.insert(0, extra);
        } else {
            paths.push(extra);
        }
    }
    paths
}

/// The saved device entries from the first inventory that exists.
fn saved_devices() -> Vec<Json> {
    for path in saved_devices_paths() {
        let Ok(raw) = std::fs::read_to_string(&path) else { continue };
        let Ok(parsed) = parse(&raw) else { continue };
        return match parsed {
            Json::Arr(items) => items,
            other => match get(&other, "devices") { Json::Arr(items) => items.clone(), _ => Vec::new() },
        };
    }
    Vec::new()
}

/// A request with any missing device_id, target or local_key filled from the
/// saved inventory, and where the key came from. The key itself is never
/// copied into an answer or an error.
pub struct Resolved {
    pub args: Json,
    pub key_source: &'static str,
    pub device_name: String,
}

fn entry_id(entry: &Json) -> &str {
    let id = text(entry, "device_id");
    if id.is_empty() { text(entry, "id") } else { id }
}
fn entry_ip(entry: &Json) -> &str {
    let ip = text(entry, "ip");
    if ip.is_empty() { text(entry, "target") } else { ip }
}

/// Fill a request from the saved device inventory when it omits the device
/// identifier, the target address or the local key.
pub fn resolve_saved(args: &Json, tool: &str) -> Result<Resolved> {
    let mut filled = args.clone();
    let mut target = text(args, "target").trim().to_string();
    if target.is_empty() { target = text(args, "ip").trim().to_string(); }
    let device_id = text(args, "device_id").trim().to_string();
    let name = text(args, "name").trim().to_string();
    let supplied_key = !text(args, "local_key").is_empty();
    if !target.is_empty() { put_field(&mut filled, "target", s(&target)); }
    if supplied_key && !device_id.is_empty() && !target.is_empty() {
        return Ok(Resolved { args: filled, key_source: "request", device_name: name });
    }
    if device_id.is_empty() && target.is_empty() && name.is_empty() {
        return Err(format!("{tool} needs a device_id, a target address or a saved device name"));
    }
    let devices = saved_devices();
    let pick = |matches: Vec<&Json>, by: &str| -> Result<Option<Json>> {
        match matches.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some((*one).clone())),
            many => Err(format!("{tool}: {} saved devices match that {by}: {}", many.len(),
                many.iter().map(|e| format!("{} ({})", text(e, "name"), entry_ip(e))).collect::<Vec<_>>().join(", "))),
        }
    };
    let mut entry = None;
    if !device_id.is_empty() { entry = pick(devices.iter().filter(|e| entry_id(e) == device_id).collect(), "device_id")?; }
    if entry.is_none() && !target.is_empty() { entry = pick(devices.iter().filter(|e| entry_ip(e) == target).collect(), "target")?; }
    if entry.is_none() && !name.is_empty() {
        let wanted = name.to_lowercase();
        entry = pick(devices.iter().filter(|e| text(e, "name").trim().to_lowercase() == wanted).collect(), "name")?;
    }
    let Some(entry) = entry else {
        let what = if !device_id.is_empty() { format!("device_id {device_id}") } else if !target.is_empty() { format!("target {target}") } else { format!("name {name}") };
        return Err(if supplied_key {
            format!("{tool} needs both a device_id and a target address; no saved device matched {what}")
        } else {
            format!("{tool}: no local_key was given and no saved device in {SAVED_DEVICES_FILE} matched {what}")
        });
    };
    if device_id.is_empty() { put_field(&mut filled, "device_id", s(entry_id(&entry))); }
    if target.is_empty() { put_field(&mut filled, "target", s(entry_ip(&entry))); }
    let key_source = if supplied_key { "request" } else {
        put_field(&mut filled, "local_key", s(text(&entry, "local_key")));
        "saved"
    };
    if text(args, "version").trim().is_empty() && !text(&entry, "version").is_empty() {
        put_field(&mut filled, "version", s(text(&entry, "version")));
    }
    if num(args, "port") == 0 && num(&entry, "port") != 0 { put_field(&mut filled, "port", get(&entry, "port").clone()); }
    if matches!(get(args, "dps_ids"), Json::Null) {
        if let Json::Obj(fields) = get(&entry, "dps") {
            if !fields.is_empty() { put_field(&mut filled, "dps_ids", Arr(fields.keys().map(|k| s(k)).collect())); }
        }
    }
    Ok(Resolved { args: filled, key_source, device_name: text(&entry, "name").to_string() })
}

fn put_field(v: &mut Json, k: &str, x: Json) {
    if let Json::Obj(fields) = v { fields.insert(k.into(), x); }
}

/// The device port, defaulting to the protocol port.
fn port_of(args: &Json) -> Result<u16> {
    let value = num(args, "port");
    if value == 0 {
        return Ok(DEVICE_PORT);
    }
    if value > u64::from(u16::MAX) {
        return Err(format!("A port above 65535 cannot be used, got {value}"));
    }
    Ok(value as u16)
}

/// The protocol version, defaulting to 3.3.
fn version_of(args: &Json) -> String {
    let version = text(args, "version").trim();
    if version.is_empty() {
        "3.3".to_string()
    } else {
        version.to_string()
    }
}

/// The exchange timeout and whether the caller's value was clamped.
fn timeout_of(args: &Json) -> (Duration, bool) {
    let requested = num(args, "timeout_ms");
    if requested == 0 {
        return (Duration::from_millis(DEFAULT_TIMEOUT_MS), false);
    }
    if requested > MAX_TIMEOUT_MS {
        return (Duration::from_millis(MAX_TIMEOUT_MS), true);
    }
    (Duration::from_millis(requested), false)
}

/// The device identifier, which every request body carries.
fn device_id_of(args: &Json, tool: &str) -> Result<String> {
    let device_id = text(args, "device_id").trim().to_string();
    if device_id.is_empty() {
        return Err(format!("{tool} needs a device_id"));
    }
    Ok(device_id)
}

/// The target address of the device.
fn target_of(args: &Json, tool: &str) -> Result<String> {
    let target = text(args, "target").trim().to_string();
    if target.is_empty() {
        return Err(format!("{tool} needs a target address"));
    }
    Ok(target)
}

/// Resolve a target name or address into a socket address.
fn resolve(target: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addresses = (target, port)
        .to_socket_addrs()
        .map_err(|failure| format!("Could not resolve {target}: {failure}"))?;
    addresses
        .next()
        .ok_or_else(|| format!("Could not resolve {target}"))
}

// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

/// The body of a datapoint query.
pub fn dp_query_body(device_id: &str, uid: &str, timestamp: u64) -> String {
    format!(
        "{{\"devId\":{},\"uid\":{},\"t\":{},\"gwId\":{}}}",
        super::quote(device_id),
        super::quote(uid),
        timestamp,
        super::quote(device_id)
    )
}

/// The body of a control request.
pub fn control_body(device_id: &str, uid: &str, timestamp: u64, dps: &Json) -> String {
    format!(
        "{{\"devId\":{},\"uid\":{},\"t\":{},\"dps\":{}}}",
        super::quote(device_id),
        super::quote(uid),
        timestamp,
        dps.string()
    )
}

/// Read exactly the wanted number of bytes, bounded by a deadline.
fn read_exact(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> Result<()> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err("The device did not answer within the timeout".into());
        }
        let remaining = deadline - now;
        stream
            .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
            .map_err(|failure| format!("Could not bound the read: {failure}"))?;
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err("The device closed the connection before the frame was complete".into());
            }
            Ok(count) => filled += count,
            Err(failure)
                if failure.kind() == std::io::ErrorKind::WouldBlock
                    || failure.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    return Err("The device did not answer within the timeout".into());
                }
            }
            Err(failure) => return Err(format!("Could not read the reply: {failure}")),
        }
    }
    Ok(())
}

/// Read one frame from a stream, bounded by a deadline and a size cap.
fn read_frame(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>> {
    let mut header = [0u8; 16];
    read_exact(stream, &mut header, deadline)?;
    let length = read_u32(&header, 12);
    if length < 8 {
        return Err(format!("The reply length field {length} is below the eight byte trailer"));
    }
    let payload_len = (length - 8) as usize;
    if payload_len + 24 > MAX_RESPONSE_BYTES {
        return Err(format!(
            "The reply frame of {} bytes exceeds the {MAX_RESPONSE_BYTES} byte cap",
            payload_len + 24
        ));
    }
    let mut trailer = vec![0u8; payload_len + 8];
    read_exact(stream, &mut trailer, deadline)?;
    let mut bytes = Vec::with_capacity(16 + trailer.len());
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(&trailer);
    Ok(bytes)
}

/// One completed exchange: the bytes that were sent and the bytes that came back.
struct Exchange {
    request: Vec<u8>,
    request_payload: Vec<u8>,
    reply_bytes: Vec<u8>,
    reply: Frame,
}

/// Send one request frame and read the reply frame.
fn exchange(
    target: &str,
    port: u16,
    timeout: Duration,
    seq: u32,
    cmd: u32,
    payload: &[u8],
) -> Result<Exchange> {
    let address = resolve(target, port)?;
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|failure| format!("Could not connect to {address}: {failure}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|failure| format!("Could not bound the write: {failure}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|failure| format!("Could not bound the read: {failure}"))?;
    let request = pack_frame(seq, cmd, payload);
    stream
        .write_all(&request)
        .map_err(|failure| format!("Could not send the frame to {address}: {failure}"))?;
    stream
        .flush()
        .map_err(|failure| format!("Could not flush the frame to {address}: {failure}"))?;
    let reply_bytes = read_frame(&mut stream, deadline)?;
    let reply = unpack_frame(&reply_bytes)?;
    Ok(Exchange {
        request,
        request_payload: payload.to_vec(),
        reply_bytes,
        reply,
    })
}

/// The hex of a frame body, omitted when the frame is too large to render.
fn frame_hex(bytes: &[u8]) -> String {
    if bytes.len() > MAX_HEX_BYTES {
        return String::new();
    }
    hex(bytes)
}

/// The report of the bytes that were sent.
fn request_report(seq: u32, cmd: u32, exchange: &Exchange, version_header: bool) -> Json {
    obj(vec![
        ("seq", n(seq)),
        ("cmd", n(cmd)),
        ("version_header", Bool(version_header)),
        ("frame_bytes", n(exchange.request.len())),
        ("frame_sha256", s(&digest(&exchange.request))),
        ("frame_hex", s(&frame_hex(&exchange.request))),
        ("frame_hex_omitted", Bool(exchange.request.len() > MAX_HEX_BYTES)),
        ("payload_bytes", n(exchange.request_payload.len())),
        ("payload_sha256", s(&digest(&exchange.request_payload))),
    ])
}

/// The report of the bytes that came back.
fn reply_report(exchange: &Exchange, reply: &Reply) -> Json {
    obj(vec![
        ("seq", n(reply.seq)),
        ("cmd", n(reply.cmd)),
        ("return_code", n(reply.return_code)),
        ("version_header", Bool(reply.version_header)),
        ("frame_bytes", n(exchange.reply_bytes.len())),
        ("frame_sha256", s(&digest(&exchange.reply_bytes))),
        ("frame_hex", s(&frame_hex(&exchange.reply_bytes))),
        ("frame_hex_omitted", Bool(exchange.reply_bytes.len() > MAX_HEX_BYTES)),
        ("payload_bytes", n(reply.payload.len())),
        ("payload_sha256", s(&digest(&reply.payload))),
        ("body_sha256", s(&digest(reply.body_text.as_bytes()))),
    ])
}

/// A short description of a failed exchange.
fn failure_detail(exchange: &Exchange, reply: &Reply) -> String {
    format!(
        "seq={} cmd={} return_code={} frame_sha256={}",
        reply.seq,
        reply.cmd,
        reply.return_code,
        digest(&exchange.reply_bytes)
    )
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

/// The plaintext some 3.3 firmware sends instead of a DP_QUERY answer.
const DATA_UNVALID: &str = "json obj data unvalid";

/// The datapoints a CONTROL_NEW status query names, each set to null.
fn query_dps(args: &Json) -> Json {
    let mut ids: Vec<String> = match get(args, "dps_ids") {
        Json::Arr(values) => values.iter().filter_map(|v| match v { Json::Str(t) => Some(t.clone()), Json::Num(t) => Some(t.clone()), _ => None }).collect(),
        _ => Vec::new(),
    };
    if ids.is_empty() { ids.push("1".into()); }
    let mut fields = Vec::new();
    for id in &ids { fields.push((id.as_str(), Null)); }
    obj(fields)
}

/// Send one request and read frames until one decodes with a body, skipping
/// empty acknowledgements.
fn exchange_until_body(target: &str, port: u16, timeout: Duration, seq: u32, cmd: u32, payload: &[u8], key: &[u8; 16]) -> Result<Exchange> {
    let address = resolve(target, port)?;
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|failure| format!("Could not connect to {address}: {failure}"))?;
    stream.set_write_timeout(Some(timeout)).map_err(|failure| format!("Could not bound the write: {failure}"))?;
    stream.set_read_timeout(Some(timeout)).map_err(|failure| format!("Could not bound the read: {failure}"))?;
    let request = pack_frame(seq, cmd, payload);
    let mut last = String::new();
    stream.write_all(&request).map_err(|failure| format!("Could not send the frame to {address}: {failure}"))?;
    stream.flush().map_err(|failure| format!("Could not flush the frame to {address}: {failure}"))?;
    loop {
        let reply_bytes = read_frame(&mut stream, deadline)?;
        let reply = unpack_frame(&reply_bytes)?;
        match decode_reply(&reply, key) {
            Ok(Reply { body: Some(_), .. }) => {
                return Ok(Exchange { request, request_payload: payload.to_vec(), reply_bytes, reply });
            }
            Ok(_) => {}
            Err(failure) => last = failure,
        }
        if Instant::now() >= deadline {
            return Err(format!("The device acknowledged the query but sent no datapoint body before the deadline{}", if last.is_empty() { String::new() } else { format!(" (last reply: {last})") }));
        }
    }
}

/// Read the datapoint state of a device.
fn status(args: &Json) -> Result<Json> {
    let resolved = resolve_saved(args, "tuya_status")?;
    let args = &resolved.args;
    let target = target_of(args, "tuya_status")?;
    let device_id = device_id_of(args, "tuya_status")?;
    let key = local_key(args)?;
    let uid = text(args, "uid").to_string();
    let port = port_of(args)?;
    let version = version_of(args);
    let (timeout, clamped) = timeout_of(args);
    let seq = 1u32;
    let body = dp_query_body(&device_id, &uid, now_seconds());
    let payload = build_payload(CMD_DP_QUERY, &version, &key, &body)?;
    let mut command = CMD_DP_QUERY;
    let mut body = body;
    let mut sent = exchange(&target, port, timeout, seq, CMD_DP_QUERY, &payload)?;
    let reply = match decode_reply(&sent.reply, &key) {
        Ok(reply) => reply,
        // Some 3.3 firmware ("device22" style) refuses DP_QUERY with this
        // plaintext; it answers a CONTROL_NEW that names the datapoints with
        // null values instead.
        Err(failure) if failure.contains(DATA_UNVALID) => {
            command = CMD_CONTROL_NEW;
            body = control_body(&device_id, &uid, now_seconds(), &query_dps(args));
            let payload = build_payload(command, &version, &key, &body)?;
            sent = exchange_until_body(&target, port, timeout, seq, command, &payload, &key)?;
            decode_reply(&sent.reply, &key)?
        }
        Err(failure) => return Err(failure),
    };
    let exchange = sent;
    if reply.return_code != 0 {
        return Err(format!(
            "The device answered with return code {} ({})",
            reply.return_code,
            failure_detail(&exchange, &reply)
        ));
    }
    let (dps, present) = match &reply.body {
        Some(value) => {
            let found = matches!(value, Json::Obj(fields) if fields.contains_key("dps"));
            (get(value, "dps").clone(), found)
        }
        None => (Null, false),
    };
    Ok(obj(vec![
        ("ok", Bool(true)),
        ("tool", s("tuya_status")),
        ("target", s(&target)),
        ("port", n(port)),
        ("device_id", s(&device_id)),
        ("uid", s(&uid)),
        ("version", s(&version)),
        ("command", n(command)),
        ("timeout_ms", n(timeout.as_millis())),
        ("timeout_clamped", Bool(clamped)),
        ("request", request_report(seq, command, &exchange, carries_version_header(command))),
        ("request_body", s(&body)),
        ("reply", reply_report(&exchange, &reply)),
        ("reply_body", s(&reply.body_text)),
        ("dps", dps),
        ("dps_present", Bool(present)),
        ("key_source", s(resolved.key_source)),
        ("device_name", s(&resolved.device_name)),
    ]))
}

/// The datapoints a control request sets.
fn control_dps(args: &Json) -> Result<Json> {
    let supplied = get(args, "dps");
    if matches!(supplied, Json::Obj(_)) {
        return Ok(supplied.clone());
    }
    match get(args, "power") {
        Json::Str(value) => match value.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => Ok(obj(vec![("1", Bool(true))])),
            "off" | "false" | "0" => Ok(obj(vec![("1", Bool(false))])),
            other => Err(format!("A power value must be on or off, got {other}")),
        },
        Json::Null => Err("tuya_control needs a dps object or a power value".into()),
        other => Err(format!(
            "tuya_control needs a dps object or a power value, got {}",
            other.string()
        )),
    }
}

/// Set datapoints on a device.
fn control(args: &Json) -> Result<Json> {
    let resolved = resolve_saved(args, "tuya_control")?;
    let args = &resolved.args;
    let target = target_of(args, "tuya_control")?;
    let device_id = device_id_of(args, "tuya_control")?;
    let key = local_key(args)?;
    let uid = text(args, "uid").to_string();
    let port = port_of(args)?;
    let version = version_of(args);
    let (timeout, clamped) = timeout_of(args);
    let dps = control_dps(args)?;
    let seq = 1u32;
    let body = control_body(&device_id, &uid, now_seconds(), &dps);
    let payload = build_payload(CMD_CONTROL, &version, &key, &body)?;
    let exchange = exchange(&target, port, timeout, seq, CMD_CONTROL, &payload)?;
    let reply = decode_reply(&exchange.reply, &key)?;
    if reply.return_code != 0 {
        return Err(format!(
            "The device answered with return code {} ({})",
            reply.return_code,
            failure_detail(&exchange, &reply)
        ));
    }
    Ok(obj(vec![
        ("ok", Bool(true)),
        ("tool", s("tuya_control")),
        ("target", s(&target)),
        ("port", n(port)),
        ("device_id", s(&device_id)),
        ("uid", s(&uid)),
        ("version", s(&version)),
        ("command", n(CMD_CONTROL)),
        ("timeout_ms", n(timeout.as_millis())),
        ("timeout_clamped", Bool(clamped)),
        ("request", request_report(seq, CMD_CONTROL, &exchange, carries_version_header(CMD_CONTROL))),
        ("request_body", s(&body)),
        ("reply", reply_report(&exchange, &reply)),
        ("reply_body", s(&reply.body_text)),
        ("dps_sent", dps),
        ("key_source", s(resolved.key_source)),
        ("device_name", s(&resolved.device_name)),
    ]))
}

/// One discovery peer: an address and the port to probe it on.
struct Peer {
    address: Ipv4Addr,
    port: Option<u16>,
}

/// The discovery peers the caller named.
fn peers_of(args: &Json) -> Result<Vec<Peer>> {
    let mut peers = Vec::new();
    for entry in arr(get(args, "peers")) {
        let raw = match entry {
            Json::Str(value) => value.trim().to_string(),
            other => {
                return Err(format!(
                    "A discovery peer must be an IPv4 address, got {}",
                    other.string()
                ))
            }
        };
        if raw.is_empty() {
            continue;
        }
        let (host, port) = match raw.split_once(':') {
            Some((host, port)) => (
                host.to_string(),
                Some(port.parse::<u16>().map_err(|_| {
                    format!("The discovery peer port must be a number, got {port}")
                })?),
            ),
            None => (raw.clone(), None),
        };
        let address = host
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("The discovery peer must be an IPv4 address, got {host}"))?;
        peers.push(Peer { address, port });
    }
    Ok(peers)
}

/// The JSON body of a discovery reply, with the return code when one is present.
fn discovery_body(payload: &[u8]) -> Result<(Option<u32>, Json)> {
    let text = String::from_utf8_lossy(payload);
    if let Ok(value) = parse(text.trim()) {
        return Ok((None, value));
    }
    if payload.len() > 4 {
        let return_code = read_u32(payload, 0);
        let rest = String::from_utf8_lossy(&payload[4..]);
        if let Ok(value) = parse(rest.trim()) {
            return Ok((Some(return_code), value));
        }
    }
    Err("The discovery reply payload is not JSON".into())
}

/// Discover devices on the local network.
fn discover(args: &Json) -> Result<Json> {
    let (timeout, clamped) = timeout_of(args);
    let peers = peers_of(args)?;
    let body = "{\"gwId\":\"\",\"uid\":\"\",\"t\":0}";
    let payload = body.as_bytes().to_vec();
    let frame = pack_frame(0, CMD_UDP_NEW, &payload);
    let deadline = Instant::now() + timeout;

    let mut sockets: Vec<UdpSocket> = Vec::new();
    let mut requests: Vec<Json> = Vec::new();
    let mut failures: Vec<Json> = Vec::new();
    let mut sent = 0usize;
    let mut destinations_sent: Vec<SocketAddr> = Vec::new();
    for port in DISCOVERY_PORTS {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .map_err(|failure| format!("Could not bind a discovery socket: {failure}"))?;
        if let Err(failure) = socket.set_broadcast(true) {
            failures.push(obj(vec![
                ("port", n(port)),
                ("stage", s("broadcast")),
                ("error", s(&failure.to_string())),
            ]));
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|failure| format!("Could not bound the discovery read: {failure}"))?;
        let mut destinations = vec![SocketAddr::from((Ipv4Addr::BROADCAST, port))];
        for peer in &peers {
            destinations.push(SocketAddr::from((
                peer.address,
                peer.port.unwrap_or(port),
            )));
        }
        for destination in destinations {
            if destinations_sent.contains(&destination) {
                continue;
            }
            destinations_sent.push(destination);
            match socket.send_to(&frame, destination) {
                Ok(count) => {
                    sent += 1;
                    requests.push(obj(vec![
                        ("port", n(port)),
                        ("destination", s(&destination.to_string())),
                        ("bytes", n(count)),
                        ("frame_sha256", s(&digest(&frame))),
                        ("payload_sha256", s(&digest(&payload))),
                    ]));
                }
                Err(failure) => failures.push(obj(vec![
                    ("port", n(port)),
                    ("stage", s("send")),
                    ("destination", s(&destination.to_string())),
                    ("error", s(&failure.to_string())),
                ])),
            }
        }
        sockets.push(socket);
    }
    if sent == 0 {
        let detail = failures
            .iter()
            .map(|entry| entry.string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!("The discovery broadcast could not be sent: {detail}"));
    }

    let mut replies: Vec<Json> = Vec::new();
    let mut unparsed: Vec<Json> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut buffer = vec![0u8; 65_536];
    while Instant::now() < deadline {
        for socket in &sockets {
            match socket.recv_from(&mut buffer) {
                Ok((count, from)) => {
                    let bytes = &buffer[..count];
                    let frame = match unpack_frame(bytes) {
                        Ok(frame) => frame,
                        Err(failure) => {
                            unparsed.push(obj(vec![
                                ("source", s(&from.to_string())),
                                ("bytes", n(count)),
                                ("frame_sha256", s(&digest(bytes))),
                                ("error", s(&failure)),
                            ]));
                            continue;
                        }
                    };
                    let (return_code, value) = match discovery_body(&frame.payload) {
                        Ok(parsed) => parsed,
                        Err(failure) => {
                            unparsed.push(obj(vec![
                                ("source", s(&from.to_string())),
                                ("bytes", n(count)),
                                ("frame_sha256", s(&digest(bytes))),
                                ("error", s(&failure)),
                            ]));
                            continue;
                        }
                    };
                    let identity = format!("{}|{}", from, digest(&frame.payload));
                    if seen.contains(&identity) {
                        continue;
                    }
                    seen.push(identity);
                    replies.push(obj(vec![
                        ("source", s(&from.to_string())),
                        ("source_ip", s(&from.ip().to_string())),
                        ("source_port", n(from.port())),
                        ("seq", n(frame.seq)),
                        ("cmd", n(frame.cmd)),
                        ("return_code", match return_code {
                            Some(code) => n(code),
                            None => Null,
                        }),
                        ("frame_bytes", n(bytes.len())),
                        ("frame_sha256", s(&digest(bytes))),
                        ("frame_hex", s(&frame_hex(bytes))),
                        ("payload_bytes", n(frame.payload.len())),
                        ("payload_sha256", s(&digest(&frame.payload))),
                        ("reply", value),
                    ]));
                }
                Err(failure)
                    if failure.kind() == std::io::ErrorKind::WouldBlock
                        || failure.kind() == std::io::ErrorKind::TimedOut => {}
                Err(failure) => {
                    failures.push(obj(vec![
                        ("stage", s("recv")),
                        ("error", s(&failure.to_string())),
                    ]));
                }
            }
        }
    }

    Ok(obj(vec![
        ("ok", Bool(true)),
        ("tool", s("tuya_discover")),
        ("ports", Arr(DISCOVERY_PORTS.iter().map(|port| n(*port)).collect())),
        ("timeout_ms", n(timeout.as_millis())),
        ("timeout_clamped", Bool(clamped)),
        ("peers", Arr(peers
            .iter()
            .map(|peer| s(&peer.address.to_string()))
            .collect())),
        ("request_body", s(body)),
        ("requests", Arr(requests)),
        ("reply_count", n(replies.len())),
        ("replies", Arr(replies)),
        ("unparsed", Arr(unparsed)),
        ("failures", Arr(failures)),
    ]))
}

/// One input schema per tool.
pub fn input_schema(name: &str) -> Result<Json> {
    let connection = vec![
        (
            "target",
            obj(vec![
                ("type", s("string")),
                ("description", s("IPv4 address or host name of the device; may be omitted when device_id or name names a saved device")),
            ]),
        ),
        (
            "name",
            obj(vec![
                ("type", s("string")),
                ("description", s("Saved device name, used to look up target, device_id and local_key when they are omitted")),
            ]),
        ),
        (
            "device_id",
            obj(vec![
                ("type", s("string")),
                ("description", s("Device identifier sent in the request")),
            ]),
        ),
        (
            "local_key",
            obj(vec![
                ("type", s("string")),
                ("description", s("Device local key, exactly 16 ASCII bytes. Omit it to use the key saved for this device in the learned device inventory; it is never echoed back")),
            ]),
        ),
        (
            "uid",
            obj(vec![
                ("type", s("string")),
                ("description", s("User identifier; empty when the device does not use one")),
            ]),
        ),
        (
            "port",
            obj(vec![
                ("type", s("integer")),
                ("description", s("Device TCP port; defaults to 6668")),
            ]),
        ),
        (
            "timeout_ms",
            obj(vec![
                ("type", s("integer")),
                ("description", s("How long to wait for the device; defaults to 3000 and is capped at 60000")),
            ]),
        ),
        (
            "version",
            obj(vec![
                ("type", s("string")),
                ("description", s("Protocol version header; defaults to 3.3")),
            ]),
        ),
    ];
    match name {
        "tuya_discover" => Ok(obj(vec![
            ("type", s("object")),
            ("additionalProperties", Bool(true)),
            ("properties", obj(vec![
                (
                    "timeout_ms",
                    obj(vec![
                        ("type", s("integer")),
                        ("description", s("How long to collect discovery replies; defaults to 3000 and is capped at 60000")),
                    ]),
                ),
                (
                    "peers",
                    obj(vec![
                        ("type", s("array")),
                        ("items", obj(vec![("type", s("string"))])),
                        ("description", s("Extra IPv4 addresses to probe besides the broadcast address, each optionally with its own port")),
                    ]),
                ),
            ])),
            ("required", Arr(vec![])),
        ])),
        "tuya_status" => Ok(obj(vec![
            ("type", s("object")),
            ("additionalProperties", Bool(true)),
            ("properties", obj(connection)),
            ("required", Arr(vec![])),
        ])),
        "tuya_control" => {
            let mut properties = connection;
            properties.push((
                "dps",
                obj(vec![
                    ("type", s("object")),
                    ("description", s("Datapoints to set, for example {\"1\":true}")),
                ]),
            ));
            properties.push((
                "power",
                obj(vec![
                    ("type", s("string")),
                    ("description", s("on or off, which sets datapoint 1 to true or false")),
                ]),
            ));
            Ok(obj(vec![
                ("type", s("object")),
                ("additionalProperties", Bool(true)),
                ("properties", obj(properties)),
                ("required", Arr(vec![])),
                ("anyOf", Arr(vec![
                    obj(vec![("required", Arr(vec![s("dps")]))]),
                    obj(vec![("required", Arr(vec![s("power")]))]),
                ])),
            ]))
        }
        _ => Err(format!("Unknown tuya operation {name}")),
    }
}

/// Tool definitions in the shape the tool registry expects.
pub fn definitions() -> Vec<Json> {
    TOOLS
        .iter()
        .map(|(name, description)| {
            obj(vec![
                ("name", s(name)),
                ("description", s(description)),
                (
                    "inputSchema",
                    input_schema(name).unwrap_or_else(|_| obj(vec![("type", s("object"))])),
                ),
            ])
        })
        .collect()
}

/// Tool entry point.
pub fn run(name: &str, args: &Json) -> Result<Json> {
    match name {
        "tuya_discover" => discover(args),
        "tuya_status" => status(args),
        "tuya_control" => control(args),
        _ => Err(format!("Unknown tuya operation {name}")),
    }
}
